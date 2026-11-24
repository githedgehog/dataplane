// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The pipeline stage.

use crate::classify::Classify;
use crate::counts::Counts;
use crate::drops::Dropped;
use crate::rules::{Action, Enforcement, RateLimitReader, RateLimits};
use concurrency::sync::Arc;
use config::external::overlay::ratelimit::ColorAction;
use net::buffer::PacketBufferMut;
use net::headers::{Net, TryIpMut};
use net::ip::dscp::Dscp;
use net::packet::{DoneReason, Packet};
use net::vxlan::Vni;
use pipeline::NetworkFunction;
use policer::{Color, LocalMeter};
use std::collections::HashMap;

/// One worker's lease on one meter component.
#[derive(Debug)]
struct Local {
    enforcement: Arc<Enforcement>,
    meter: LocalMeter,
    counts: Arc<Counts>,
}

impl Local {
    fn new(enforcement: &Arc<Enforcement>) -> Local {
        Local {
            enforcement: Arc::clone(enforcement),
            meter: enforcement.meter.local(),
            counts: enforcement.counter(),
        }
    }
}

/// A worker's policing stage, following the rules published through a [`RateLimitReader`].
///
/// See the [rate-limit configuration](config::external::overlay::ratelimit) for matching and action
/// order, and [`policer::SharedMeter`] for token leasing.
pub struct RateLimiter<C> {
    reader: RateLimitReader<C>,
    /// The rules `locals` was made for.
    current: Option<Arc<RateLimits<C>>>,
    /// One lease per meter component, shared by every matching rule on this worker.
    locals: Vec<[Option<Local>; 2]>,
    /// This worker's counts of what drop rules dropped, by source VPC, across configurations.
    dropped: HashMap<Vni, Arc<Dropped>>,
    /// The count each drop rule of the current configuration adds to, by rule index: resolved
    /// when the configuration is, so a flood's drops cost no lookup.
    rule_drops: Vec<Option<Arc<Dropped>>>,
}

impl<C> RateLimiter<C> {
    /// A stage enforcing what `reader` publishes.
    #[must_use]
    pub fn new(reader: RateLimitReader<C>) -> Self {
        RateLimiter {
            reader,
            current: None,
            locals: Vec::new(),
            dropped: HashMap::new(),
            rule_drops: Vec::new(),
        }
    }

    /// Follow `limits`, keeping this worker's lease and counts of every meter that carries over.
    fn follow(&mut self, limits: &Arc<RateLimits<C>>) {
        if self
            .current
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, limits))
        {
            return;
        }
        let mut previous: Vec<Local> = std::mem::take(&mut self.locals)
            .into_iter()
            .flatten()
            .flatten()
            .collect();
        self.locals = limits
            .meters
            .iter()
            .map(|meter| {
                std::array::from_fn(|i| {
                    meter.components[i].as_ref().map(|component| {
                        let enforcement = &component.enforcement;
                        if let Some(index) = previous
                            .iter()
                            .position(|local| local.enforcement.shares_counts(enforcement))
                        {
                            let mut local = previous.swap_remove(index);
                            if !Arc::ptr_eq(&local.enforcement, enforcement) {
                                local.meter = enforcement.meter.local();
                                local.enforcement = Arc::clone(enforcement);
                            }
                            local
                        } else {
                            Local::new(enforcement)
                        }
                    })
                })
            })
            .collect();
        self.rule_drops = limits
            .rules
            .iter()
            .map(|rule| match (rule.action, rule.from) {
                (Action::Drop, Some(vni)) => Some(Arc::clone(
                    self.dropped
                        .entry(vni)
                        .or_insert_with(|| limits.drops.counter(vni)),
                )),
                _ => None,
            })
            .collect();
        self.current = Some(Arc::clone(limits));
    }
}

/// Rewrite the packet's DSCP. Nothing needs a refresh: the IPv4 header folds the change into its own
/// checksum, IPv6 has none, and no transport checksum covers DSCP.
fn remark<Buf: PacketBufferMut>(packet: &mut Packet<Buf>, dscp: Dscp) {
    match packet.try_ip_mut() {
        Some(Net::Ipv4(ip)) => {
            ip.set_dscp(dscp);
        }
        Some(Net::Ipv6(ip)) => {
            ip.set_dscp(dscp);
        }
        None => {}
    }
}

impl<Buf: PacketBufferMut, C: Classify> NetworkFunction<Buf> for RateLimiter<C> {
    fn process_burst(&mut self, burst: &mut Vec<Packet<Buf>>) {
        let limits = self.reader.load();
        self.follow(&limits);
        if limits.rules.is_empty() {
            return;
        }
        let now = clock::now();
        for packet in burst
            .iter_mut()
            .filter(|packet| !packet.is_done() && packet.meta().is_overlay())
        {
            let Some(index) = limits.classifier.classify(packet) else {
                continue;
            };
            let rule = &limits.rules[index];
            let meter_index = match rule.action {
                // Do not charge rules on SYNs for the SYNs that the SYN proxy rebuilt from a
                // client's ACK echoing a cookie: the client's own SYN was charged already, and the
                // client proved its address since. Other rules charge them in place of the ACK
                Action::Police(_) if rule.syns && packet.meta().syn_proxy.is_some() => continue,
                Action::Police(meter) => meter,
                Action::Drop => {
                    if let Some(Some(dropped)) = self.rule_drops.get(index) {
                        dropped.add();
                    }
                    packet.done(DoneReason::IngressDropped);
                    continue;
                }
            };
            let Some(bytes) = C::BILLING.bytes(packet) else {
                continue;
            };
            let meter = &limits.meters[meter_index];
            let mut color = Color::Green;
            for unit in crate::rules::Unit::ALL {
                let i = unit.index();
                let Some(component) = meter.components[i].as_ref() else {
                    continue;
                };
                let Some(local) = self.locals[meter_index][i].as_mut() else {
                    continue;
                };
                color = local.meter.color(now, unit.cost(bytes), color);
                local.counts.add(color, bytes);
                match component.action(color) {
                    ColorAction::Pass => {}
                    ColorAction::Remark(dscp) => remark(packet, dscp),
                    ColorAction::Drop => {
                        packet.done(DoneReason::RateLimited);
                        break;
                    }
                }
            }
            // Tell the SYN proxy about SYNs over a committed rate. Only rules on SYNs count: the
            // excess of a meter on all traffic says nothing about new connections
            if rule.syns && color != Color::Green && !packet.is_done() {
                packet.meta_mut().set_syn_over_rate(true);
            }
        }
    }
}
