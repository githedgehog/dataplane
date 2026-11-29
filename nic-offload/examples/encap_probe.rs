// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Probe VXLAN encapsulation in the NIC through the template API (slice 2's hardware walls).
//!
//! Egress, as slice 2 would install it:
//!
//! - group 0: TX metadata with the encap flag (bit 31) jumps to group 1; anything else leaves as it is;
//! - group 1: one rule per context, matching the whole TX metadata (flag, bank bit 30, context id),
//!   counting and prepending the context's outer headers (per-rule `raw_encap`);
//! - group 1, behind them: a catch-all counting and dropping flagged frames without a context.
//!
//! `encap_probe <pci>` transmits [`FRAMES`] inner frames for each case, in order:
//!
//! 1. context 1 of bank A;
//! 2. context 1 of bank B (other outer headers);
//! 3. a flagged id with no context (must not leave);
//! 4. no flag (leaves unencapsulated);
//! 5. context 1 of bank A again, after its rule's encap data was updated in place (new outer MAC
//!    and VTEP).
//!
//! It prints each rule's counters after each case: bytes per packet say whether egress counting sees
//! the inner or the outer frame. What left the port is for a capture on its link partner to say:
//! every frame carries the case number in its payload. Requires DPDK device privileges;
//! `dv_flow_en=2`, as the gateway runs.

use std::net::Ipv4Addr;
use std::time::Duration;

use dpdk::dev::{DevConfig, RxOffload, TxOffloadConfig};
use dpdk::flow::template::{
    Pattern, RuleArg, TableConfig, TemplateAction, TemplateFlows, TemplateRule, TemplateTable,
};
use dpdk::flow::{Egress, FlowGroup, Priority};
use dpdk::mem::{MbufArray, PoolConfig, PoolParams};
use dpdk::queue::rx::{RxQueueConfig, RxQueueIndex};
use dpdk::queue::tx::{TxQueueConfig, TxQueueIndex};
use dpdk::socket;
use net::buffer::Append;

/// The TX metadata bit that sends a frame to the encap group.
const FLAG: u32 = 1 << 31;
/// The TX metadata bit of bank B.
const BANK_B: u32 = 1 << 30;
/// Frames sent per case.
const FRAMES: usize = 16;
/// Bytes of outer headers: Ethernet, IPv4 without options, UDP, VXLAN.
const OUTER: usize = 14 + 20 + 8 + 8;
const ENCAP_GROUP: FlowGroup = FlowGroup(1);

/// Outer headers for a VXLAN tunnel over IPv4: the NIC fills the IPv4 total length and checksum
/// and the UDP length; a UDP source port of 0 asks it for a hash of the inner flow.
fn outer(dst_mac: [u8; 6], src_mac: [u8; 6], src: Ipv4Addr, dst: Ipv4Addr, vni: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(OUTER);
    h.extend_from_slice(&dst_mac);
    h.extend_from_slice(&src_mac);
    h.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4: version 4, IHL 5; length, id 0; DF; TTL 64, UDP; checksum 0 (the NIC's).
    h.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0]);
    h.extend_from_slice(&src.octets());
    h.extend_from_slice(&dst.octets());
    // UDP: source 0 (the NIC's hash), destination 4789, length 0, checksum 0.
    h.extend_from_slice(&[0, 0]);
    h.extend_from_slice(&4789u16.to_be_bytes());
    h.extend_from_slice(&[0, 0, 0, 0]);
    // VXLAN: I flag, then the VNI.
    h.extend_from_slice(&[0x08, 0, 0, 0]);
    h.extend_from_slice(&(vni << 8).to_be_bytes());
    assert_eq!(h.len(), OUTER);
    h
}

/// An inner Ethernet/IPv4/UDP frame of 74 bytes whose payload names `case` and `n`; its UDP source
/// port varies with `n`, so that the NIC's source-port hash has flows to tell apart.
fn inner(case: u8, n: u16) -> Vec<u8> {
    let payload = format!("encap-probe case {case} frame {n:03}");
    let mut f = Vec::new();
    f.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x02]);
    f.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let total = u16::try_from(20 + 8 + payload.len()).unwrap_or(u16::MAX);
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&[10, 0, 1, 2]);
    ip[16..20].copy_from_slice(&[10, 0, 2, 2]);
    let sum = ip
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = !u16::try_from((sum & 0xffff) + (sum >> 16)).unwrap_or(u16::MAX);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&(1024 + n).to_be_bytes());
    f.extend_from_slice(&5000u16.to_be_bytes());
    f.extend_from_slice(&(total - 20).to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(payload.as_bytes());
    f
}

/// Say a rule's counters.
fn counts(name: &str, rule: &TemplateRule<'_>) {
    match rule.counts() {
        Ok(c) => {
            let per = if c.packets == 0 {
                0.0
            } else {
                #[allow(clippy::cast_precision_loss)] // a few frames
                {
                    c.bytes as f64 / c.packets as f64
                }
            };
            println!(
                "    {name:24} {:4} packet(s) {:6} byte(s) ({per:.1} per packet)",
                c.packets, c.bytes
            );
        }
        Err(e) => println!("    {name:24} counts unavailable: {e}"),
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let pci = std::env::args().nth(1).expect("usage: encap_probe <pci>");
    let eal = dpdk::eal::init([
        "--in-memory".to_string(),
        "--lcores".to_string(),
        dpdk::eal::main_lcore_arg(),
        "--no-huge".to_string(),
        "-m".to_string(),
        "1024".to_string(),
        "-a".to_string(),
        format!("{pci},dv_flow_en=2"),
        "--log-level=pmd.net.mlx5:error".to_string(),
    ]);
    let index = eal
        .dev
        .iter()
        .find(|d| d.name().is_ok_and(|name| name == pci))
        .expect("the port")
        .index();
    let mut dev = DevConfig {
        num_rx_queues: 1,
        num_tx_queues: 1,
        num_hairpin_queues: 0,
        tx_offloads: TxOffloadConfig::none(),
        rx_offloads: RxOffload::NONE,
        mtu: None,
        rss: None,
        rx_interrupts: false,
    }
    .apply(eal.claim(index).expect("the port, unclaimed"))
    .map_err(|e| e.error)
    .expect("a configured port");
    dev.isolate().expect("isolated mode");
    dev.configure_templates(&dataplane_nic_offload::mlx5::RESOURCES)
        .expect("templates");
    let pool = eal
        .mem
        .new_pkt_pool(
            PoolConfig::new(
                "encap-probe".to_string(),
                PoolParams {
                    size: 1023,
                    cache_size: 0,
                    ..Default::default()
                },
            )
            .expect("a pool config"),
        )
        .expect("a pool");
    dev.new_rx_queue(RxQueueConfig {
        queue_index: RxQueueIndex(0),
        num_descriptors: 256,
        socket_preference: socket::Preference::Dev(index),
        offloads: RxOffload::NONE,
        pool: pool.clone(),
    })
    .expect("an RX queue");
    dev.new_tx_queue(TxQueueConfig {
        queue_index: TxQueueIndex(0),
        num_descriptors: 256,
        socket_preference: socket::Preference::Dev(index),
        config: (),
    })
    .expect("a TX queue");
    let dev = dev.start().map_err(|e| e.error).expect("a started port");
    let flows = TemplateFlows::new(&dev).expect("template flows");

    // Group 0: flagged frames to the encap group.
    let root_pattern = Pattern::new().meta(FLAG, FLAG);
    let root_pt = flows
        .pattern_template::<Egress, _>(&root_pattern)
        .expect("the root pattern template");
    let root_at = flows
        .actions_template::<Egress>(&[TemplateAction::Jump(ENCAP_GROUP)])
        .expect("the root actions template");
    let root_table: TemplateTable<'_, Egress> = flows
        .table(
            TableConfig {
                group: FlowGroup(0),
                priority: Priority(0),
                capacity: 4,
            },
            &[&root_pt],
            &[&root_at],
        )
        .expect("the root table");
    let root = root_table
        .insert(0, &root_pattern, 0, &[])
        .expect("the root rule");

    // Group 1: a rule per context, then a catch-all.
    let context_pattern = |meta: u32| Pattern::new().meta(meta, u32::MAX);
    let context_pt = flows
        .pattern_template::<Egress, _>(&context_pattern(0))
        .expect("the context pattern template");
    let encap = [
        TemplateAction::Count,
        TemplateAction::EncapPerRule { size: OUTER },
    ];
    let context_at = flows
        .actions_template::<Egress>(&encap)
        .expect("the encap actions template");
    let shared_at = flows
        .actions_template::<Egress>(&[
            TemplateAction::CountShared,
            TemplateAction::EncapPerRule { size: OUTER },
        ])
        .expect("the encap actions template with a shared counter");
    let context_table: TemplateTable<'_, Egress> = flows
        .table(
            TableConfig {
                group: ENCAP_GROUP,
                priority: Priority(0),
                capacity: 64,
            },
            &[&context_pt],
            &[&context_at, &shared_at],
        )
        .expect("the context table");
    let any = Pattern::new().meta(0, 0);
    let any_pt = flows
        .pattern_template::<Egress, _>(&any)
        .expect("the catch-all pattern template");
    let drop_at = flows
        .actions_template::<Egress>(&[TemplateAction::Count, TemplateAction::Drop])
        .expect("the drop actions template");
    let catch_all_table: TemplateTable<'_, Egress> = flows
        .table(
            TableConfig {
                group: ENCAP_GROUP,
                priority: Priority(1),
                capacity: 1,
            },
            &[&any_pt],
            &[&drop_at],
        )
        .expect("the catch-all table");
    let catch_all = catch_all_table
        .insert(0, &any, 0, &[])
        .expect("the catch-all rule");

    let gw_mac = [0x02, 0xbf, 0, 0, 0, 0x01];
    let (mac1, mac2) = ([0x02, 0xcc, 0, 0, 0, 0x01], [0x02, 0xcc, 0, 0, 0, 0x02]);
    let local = Ipv4Addr::new(10, 99, 0, 1);
    let a1 = FLAG | 1;
    let b1 = FLAG | BANK_B | 1;
    let a1_outer = outer(mac1, gw_mac, local, Ipv4Addr::new(10, 99, 250, 1), 300);
    let b1_outer = outer(mac1, gw_mac, local, Ipv4Addr::new(10, 99, 250, 2), 400);
    let a1_moved = outer(mac2, gw_mac, local, Ipv4Addr::new(10, 99, 250, 3), 300);
    let mut a1_rule = context_table
        .insert(0, &context_pattern(a1), 0, &[RuleArg::Encap(&a1_outer)])
        .expect("context A1");
    let b1_rule = context_table
        .insert(0, &context_pattern(b1), 0, &[RuleArg::Encap(&b1_outer)])
        .expect("context B1");
    println!("installed: root, contexts A1 and B1, catch-all");
    // Let a capture on the link partner start.
    std::thread::sleep(Duration::from_secs(2));

    let mut queues = dev.take_queues().expect("the queues");
    let mut tx = queues.take_tx(TxQueueIndex(0)).expect("the TX queue");
    let mut send = |case: u8, meta: Option<u32>| {
        let mut sent = 0;
        let mut batch = MbufArray::new_empty();
        for mut mbuf in pool.alloc_bulk(FRAMES).expect("mbufs").drain_all() {
            let frame = inner(case, u16::try_from(sent).unwrap_or(0));
            let len = u16::try_from(frame.len()).unwrap_or(0);
            mbuf.append(len)
                .expect("room for the frame")
                .copy_from_slice(&frame);
            if let Some(meta) = meta {
                mbuf.set_tx_meta(meta);
            }
            sent += 1;
            assert!(batch.try_push(mbuf).is_ok(), "room in the batch");
        }
        let unsent = tx.transmit(batch);
        println!(
            "case {case}: sent {} frame(s), meta {meta:#x?}",
            sent - unsent.len()
        );
        // mlx5 refreshes HWS counters in the background, about every second.
        std::thread::sleep(Duration::from_millis(1500));
    };
    let report = |a1_rule: &TemplateRule<'_>| {
        counts("context A1", a1_rule);
        counts("context B1", &b1_rule);
        counts("catch-all (dropped)", &catch_all);
    };

    send(1, Some(a1));
    report(&a1_rule);
    send(2, Some(b1));
    report(&a1_rule);
    send(3, Some(FLAG | 7));
    report(&a1_rule);
    send(4, None);
    report(&a1_rule);
    match context_table.update(&mut a1_rule, 0, &[RuleArg::Encap(&a1_moved)]) {
        Ok(()) => println!("context A1 updated in place: outer MAC and VTEP moved"),
        Err(e) => println!("context A1: in-place update FAILED: {e}"),
    }
    send(5, Some(a1));
    report(&a1_rule);

    // A shared counter: contexts A2 and B2 (both banks) count into it, across an in-place update
    // of A2 and its removal.
    let counter = flows.counter::<Egress>().expect("a shared counter");
    let shared = |what: &str| match counter.counts() {
        Ok(c) => println!(
            "    shared counter ({what}): {} packet(s) {} byte(s)",
            c.packets, c.bytes
        ),
        Err(e) => println!("    shared counter ({what}): unavailable: {e}"),
    };
    let (a2, b2) = (FLAG | 2, FLAG | BANK_B | 2);
    let a2_outer = outer(mac1, gw_mac, local, Ipv4Addr::new(10, 99, 250, 4), 500);
    let a2_moved = outer(mac2, gw_mac, local, Ipv4Addr::new(10, 99, 250, 5), 500);
    let b2_outer = outer(mac1, gw_mac, local, Ipv4Addr::new(10, 99, 250, 6), 600);
    let mut a2_rule = context_table
        .insert(
            0,
            &context_pattern(a2),
            1,
            &[RuleArg::Counter(&counter), RuleArg::Encap(&a2_outer)],
        )
        .expect("context A2, counting into the shared counter");
    let b2_rule = context_table
        .insert(
            0,
            &context_pattern(b2),
            1,
            &[RuleArg::Counter(&counter), RuleArg::Encap(&b2_outer)],
        )
        .expect("context B2, counting into the shared counter");
    shared("A2 and B2 installed");
    send(6, Some(a2));
    shared("16 through A2: expect 16");
    match context_table.update(
        &mut a2_rule,
        1,
        &[RuleArg::Counter(&counter), RuleArg::Encap(&a2_moved)],
    ) {
        Ok(()) => println!("context A2 updated in place"),
        Err(e) => println!("context A2: in-place update FAILED: {e}"),
    }
    send(7, Some(a2));
    shared("16 more through A2 after its update: expect 32");
    send(8, Some(b2));
    shared("16 through B2, the other bank: expect 48");
    match a2_rule.destroy() {
        Ok(()) => println!("context A2 removed"),
        Err(e) => println!("context A2: removal FAILED: {e}"),
    }
    send(9, Some(b2));
    shared("16 more through B2 after A2's removal: expect 64");
    send(10, Some(a2));
    shared("16 through A2's id, now without a rule (dropped): expect 64");
    counts("catch-all (dropped)", &catch_all);
    drop(b2_rule);
    shared("every rule using it removed: expect 64");
    std::thread::sleep(Duration::from_secs(1));
    drop(root);
}
