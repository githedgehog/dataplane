// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Probe transmit-drain evidence for retiring an encap context (slice 2).
//!
//! A frame carries its context id in its TX metadata from the moment software posts it until the
//! NIC fetches it. Retiring the id's rule while such frames wait makes them hit the catch-all
//! (dropped, counted); reusing the id for another context sends them into the wrong tunnel. The
//! evidence under test: the queue reporting no pending descriptor (`TxQueue::pending(0)`, mlx5's
//! `rte_eth_tx_descriptor_status`) before the rule goes.
//!
//! Each round fills the TX ring with frames for context id 1 (counting into the shared counter
//! `old`), then removes its rule, in one of four arms:
//!
//! - `immediate`: at once;
//! - `evidence`: once the queue reports nothing pending;
//! - `immediate-reuse` / `evidence-reuse`: likewise, then installs another context on id 1,
//!   counting into `new`; nothing is sent for it, so anything `new` counts leaked.
//!
//! `drain_probe <pci> <frame bytes> <descriptors> [<extra mlx5 devargs>]`, e.g.
//! `,txqs_min_inline=0` to make mlx5 inline whole frames. `DRAIN_EVIDENCE=count` waits on
//! `TxQueue::used` (`rte_eth_tx_queue_count`), `DRAIN_EVIDENCE=mark` on an mlx5 drain mark
//! (`TxQueue::mlx5_drain_mark`/`mlx5_drained`) instead of descriptor status; `DRAIN_LOAD=1` keeps
//! posting frames for no context while waiting, as a busy worker would.

use std::time::{Duration, Instant};

use dpdk::dev::{DevConfig, RxOffload, TxOffloadConfig};
use dpdk::flow::template::{
    Counter, Pattern, RuleArg, TableConfig, TemplateAction, TemplateFlows, TemplateTable,
};
use dpdk::flow::{Egress, FlowGroup, Priority};
use dpdk::mem::{MbufArray, PoolConfig, PoolParams};
use dpdk::queue::rx::{RxQueueConfig, RxQueueIndex};
use dpdk::queue::tx::{TxQueueConfig, TxQueueIndex};
use dpdk::socket;
use net::buffer::Append;

const FLAG: u32 = 1 << 31;
const OUTER: usize = 14 + 20 + 8 + 8;
const ENCAP_GROUP: FlowGroup = FlowGroup(1);
const ROUNDS: usize = 20;
/// Bytes of each frame written: its headers.
const HEAD: usize = 64;
/// How long to wait for drain evidence.
const WAIT: Duration = Duration::from_millis(200);
const SETTLE: Duration = Duration::from_millis(20);

/// VXLAN outer headers to `remote` (last octet) with `vni`; the NIC fills lengths and checksum.
fn outer(remote: u8, vni: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(OUTER);
    h.extend_from_slice(&[0x02, 0xcc, 0, 0, 0, 0x01]);
    h.extend_from_slice(&[0x02, 0xbf, 0, 0, 0, 0x01]);
    h.extend_from_slice(&0x0800u16.to_be_bytes());
    h.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0]);
    h.extend_from_slice(&[10, 99, 0, 1, 10, 99, 250, remote]);
    h.extend_from_slice(&[0, 0]);
    h.extend_from_slice(&4789u16.to_be_bytes());
    h.extend_from_slice(&[0, 0, 0, 0, 0x08, 0, 0, 0]);
    h.extend_from_slice(&(vni << 8).to_be_bytes());
    assert_eq!(h.len(), OUTER);
    h
}

/// An Ethernet/IPv4/UDP frame of `len` bytes (checksums not filled: nobody checks them).
fn inner(len: usize) -> Vec<u8> {
    let mut f = vec![0u8; len];
    f[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x02]);
    f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    let total = u16::try_from(len - 14).unwrap_or(u16::MAX);
    f[16..18].copy_from_slice(&total.to_be_bytes());
    f[22] = 64;
    f[23] = 17;
    f[26..30].copy_from_slice(&[10, 0, 1, 2]);
    f[30..34].copy_from_slice(&[10, 0, 2, 2]);
    f[34..36].copy_from_slice(&1024u16.to_be_bytes());
    f[36..38].copy_from_slice(&5000u16.to_be_bytes());
    f[38..40].copy_from_slice(&(total - 20).to_be_bytes());
    f
}

#[derive(Debug, Clone, Copy)]
enum Arm {
    Immediate,
    Evidence,
    ImmediateReuse,
    EvidenceReuse,
}

fn packets(counter: &Counter<'_, Egress>) -> u64 {
    counter.counts().map_or(u64::MAX, |c| c.packets)
}

fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: drain_probe <pci> <frame bytes> <descriptors> [<extra devargs>]";
    let pci = args.get(1).expect(usage).clone();
    let frame_len: usize = args.get(2).expect(usage).parse().expect(usage);
    let descriptors: u16 = args.get(3).expect(usage).parse().expect(usage);
    let extra = args.get(4).cloned().unwrap_or_default();
    // Evidence: `count` (rte_eth_tx_queue_count) or, by default, descriptor status.
    let evidence = std::env::var("DRAIN_EVIDENCE").unwrap_or_default();
    let by_count = evidence == "count";
    let by_mark = evidence == "mark";
    // Keep posting frames for no context while waiting for the evidence.
    let load = std::env::var("DRAIN_LOAD").is_ok_and(|v| v == "1");
    let eal = dpdk::eal::init([
        "--in-memory".to_string(),
        "--lcores".to_string(),
        dpdk::eal::main_lcore_arg(),
        "--no-huge".to_string(),
        "-m".to_string(),
        "4096".to_string(),
        "-a".to_string(),
        format!("{pci},dv_flow_en=2{extra}"),
        format!(
            "--log-level=pmd.net.mlx5:{}",
            std::env::var("DRAIN_LOG").unwrap_or_else(|_| "error".to_string())
        ),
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
        mtu: Some(u16::try_from(frame_len.max(1514) - 14).expect("an MTU")),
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
                "drain-probe".to_string(),
                PoolParams {
                    size: (1 << 14) - 1,
                    cache_size: 0,
                    data_size: u16::try_from(frame_len.max(1514) + 256)
                        .expect("a frame under 64 KiB"),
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
        num_descriptors: descriptors,
        socket_preference: socket::Preference::Dev(index),
        config: (),
    })
    .expect("a TX queue");
    let dev = dev.start().map_err(|e| e.error).expect("a started port");
    let flows = TemplateFlows::new(&dev).expect("template flows");

    let root_pattern = Pattern::new().meta(FLAG, FLAG);
    let root_pt = flows
        .pattern_template::<Egress, _>(&root_pattern)
        .expect("root pattern template");
    let root_at = flows
        .actions_template::<Egress>(&[TemplateAction::Jump(ENCAP_GROUP)])
        .expect("root actions template");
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
        .expect("root table");
    let root = root_table
        .insert(0, &root_pattern, 0, &[])
        .expect("root rule");
    let context = Pattern::new().meta(FLAG | 1, u32::MAX);
    let context_pt = flows
        .pattern_template::<Egress, _>(&context)
        .expect("context pattern template");
    let context_at = flows
        .actions_template::<Egress>(&[
            TemplateAction::CountShared,
            TemplateAction::EncapPerRule { size: OUTER },
        ])
        .expect("context actions template");
    let context_table: TemplateTable<'_, Egress> = flows
        .table(
            TableConfig {
                group: ENCAP_GROUP,
                priority: Priority(0),
                capacity: 8,
            },
            &[&context_pt],
            &[&context_at],
        )
        .expect("context table");
    let any = Pattern::new().meta(0, 0);
    let any_pt = flows
        .pattern_template::<Egress, _>(&any)
        .expect("catch-all pattern template");
    let drop_at = flows
        .actions_template::<Egress>(&[TemplateAction::Count, TemplateAction::Drop])
        .expect("drop actions template");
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
        .expect("catch-all table");
    let catch_all = catch_all_table
        .insert(0, &any, 0, &[])
        .expect("catch-all rule");
    let old = flows.counter::<Egress>().expect("counter old");
    let new = flows.counter::<Egress>().expect("counter new");
    let (old_outer, new_outer) = (outer(1, 300), outer(2, 400));
    let frame = inner(frame_len);
    let frame_bytes = u16::try_from(frame_len).expect("a frame under 64 KiB");

    let mut queues = dev.take_queues().expect("the queues");
    let mut tx = queues.take_tx(TxQueueIndex(0)).expect("the TX queue");

    let dropped = || catch_all.counts().map_or(u64::MAX, |c| c.packets);

    println!(
        "frame {frame_len} B, {descriptors} descriptors, devargs '{extra}', {ROUNDS} rounds per arm, evidence by {}",
        if by_mark {
            "mlx5 drain mark"
        } else if by_count {
            "queue count"
        } else {
            "descriptor status"
        }
    );
    for arm in [
        Arm::Immediate,
        Arm::Evidence,
        Arm::ImmediateReuse,
        Arm::EvidenceReuse,
    ] {
        std::thread::sleep(Duration::from_millis(1500));
        let (old0, new0, drop0) = (packets(&old), packets(&new), dropped());
        let mut posted = 0;
        let mut pending_after_fill = 0;
        let mut full = 0;
        let mut timeouts = 0;
        let mut last_used = None;
        let mut background = 0usize;
        let mut drain_us = Vec::new();
        let mut destroy_us = Vec::new();
        for _ in 0..ROUNDS {
            let rule = context_table
                .insert(
                    0,
                    &context,
                    0,
                    &[RuleArg::Counter(&old), RuleArg::Encap(&old_outer)],
                )
                .expect("context 1 (old)");
            std::thread::sleep(SETTLE);
            // Post frames for context 1 until the ring refuses one.
            let mut round = 0;
            loop {
                let mut batch: MbufArray<'_, 64> = MbufArray::new_empty();
                for mut mbuf in pool.alloc_bulk(64).expect("mbufs").drain_all() {
                    // Headers only: the payload's bytes don't matter, and copying them would
                    // make posting slower than the wire.
                    mbuf.append(frame_bytes).expect("room for the frame")[..HEAD]
                        .copy_from_slice(&frame[..HEAD]);
                    mbuf.set_tx_meta(FLAG | 1);
                    assert!(batch.try_push(mbuf).is_ok(), "room in the batch");
                }
                let sent = tx.transmit_from(&mut batch);
                round += sent;
                if sent < 64 {
                    full += 1;
                    break;
                }
                if round >= 4 * usize::from(descriptors) {
                    break;
                }
            }
            posted += round;
            if tx.pending(0) == Some(true) {
                pending_after_fill += 1;
            }
            if matches!(arm, Arm::Evidence | Arm::EvidenceReuse) {
                let start = Instant::now();
                let mark = if by_mark {
                    Some(tx.mlx5_drain_mark().expect("an mlx5 queue"))
                } else {
                    None
                };
                loop {
                    let busy = match mark {
                        Some(mark) => !tx.mlx5_drained(mark).expect("an mlx5 queue"),
                        None if by_count => tx.used().is_none_or(|n| n > 0),
                        None => tx.pending(0) == Some(true),
                    };
                    if !busy || start.elapsed() >= WAIT {
                        break;
                    }
                    if load {
                        // Keep the queue busy with frames for no context, as a worker would.
                        let mut batch: MbufArray<'_, 64> = MbufArray::new_empty();
                        for mut mbuf in pool.alloc_bulk(64).expect("mbufs").drain_all() {
                            mbuf.append(frame_bytes).expect("room for the frame")[..HEAD]
                                .copy_from_slice(&frame[..HEAD]);
                            assert!(batch.try_push(mbuf).is_ok(), "room in the batch");
                        }
                        background += tx.transmit_from(&mut batch);
                    }
                }
                if start.elapsed() >= WAIT {
                    timeouts += 1;
                    last_used = tx.used();
                }
                drain_us.push(start.elapsed().as_micros());
            }
            let start = Instant::now();
            rule.destroy().expect("context 1 removed");
            destroy_us.push(start.elapsed().as_micros());
            if matches!(arm, Arm::ImmediateReuse | Arm::EvidenceReuse) {
                let reused = context_table
                    .insert(
                        0,
                        &context,
                        0,
                        &[RuleArg::Counter(&new), RuleArg::Encap(&new_outer)],
                    )
                    .expect("context 1 reused");
                std::thread::sleep(SETTLE);
                reused.destroy().expect("reused context removed");
            }
            std::thread::sleep(SETTLE);
        }
        std::thread::sleep(Duration::from_millis(1500));
        let delivered = packets(&old) - old0;
        let leaked = packets(&new) - new0;
        let caught = dropped() - drop0;
        let med = |v: &mut Vec<u128>| {
            v.sort_unstable();
            v.get(v.len() / 2).copied()
        };
        println!(
            "{arm:?}: posted {posted}, delivered {delivered}, caught {caught}, leaked {leaked}, \
             unaccounted {}; ring filled in {full}/{ROUNDS} rounds, pending right after the fill in {pending_after_fill}; \
             drain wait median {:?} us (max {:?}), {timeouts} timed out (count then {last_used:?}), {background} background frames; \
             rule removal median {:?} us",
            i128::from(u32::try_from(posted).unwrap_or(u32::MAX))
                - i128::from(delivered)
                - i128::from(caught)
                - i128::from(leaked),
            med(&mut drain_us),
            drain_us.last(),
            med(&mut destroy_us),
        );
    }
    drop(root);
}
