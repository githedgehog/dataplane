// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Router events and eventlog

use crate::IfState;
use crate::bmp::bmp_render::BgpNeighEvent;
use crate::event::EventLog;
use crate::interfaces::iftablerw::IfChange;
use crate::interfaces::interface::RouterInterfaceSpec;
use crate::router::cpi::CpiStatus;
use common::cliprovider::PrettyDuration;
use net::eth::mac::SourceMac;
use net::interface::{InterfaceName, Mtu};

use config::GenId;
use config::internal::status::BgpNeighborSessionState;
use std::cell::RefCell;
use std::fmt::Display;

pub enum RouterEvent {
    Started,
    CpiStatusChange(CpiStatus),
    CpiRefreshRequested,

    GotConfigRequest(GenId),
    ConfigSuceeded(GenId),
    ConfigFailed(GenId),

    FrrmiConnectSucceeded,
    FrrmiDisconnected,
    FrrmiPeerLeft,

    FrrConfigApplyRequested(GenId),
    FrrConfigApplySuccess(GenId),
    FrrConfigApplyFailure(GenId),

    IfCreated(RouterInterfaceSpec, Option<u32>, Option<u32>),
    IfRemoved(InterfaceName),

    IfAdmChange(InterfaceName, IfChange<IfState>),
    IfOperChange(
        InterfaceName,        // interface
        IfChange<IfState>,    // oper state change
        Option<&'static str>, // reason
        Option<u32>,          // carrier up counts
        Option<u32>,          // carrier down counts
    ),
    IfNameChange(InterfaceName, IfChange<InterfaceName>),
    IfMacChange(InterfaceName, IfChange<Option<SourceMac>>),
    IfMtuChange(InterfaceName, IfChange<Option<Mtu>>),

    BgpNeighStateChange(BgpNeighEvent),
}

fn fmt_opt<T: Display>(f: &mut std::fmt::Formatter<'_>, value: Option<T>) -> std::fmt::Result {
    match value {
        Some(value) => write!(f, "{value}"),
        None => write!(f, "--"),
    }
}

fn fmt_carrier_counts(
    f: &mut std::fmt::Formatter<'_>,
    ups: Option<u32>,
    downs: Option<u32>,
) -> std::fmt::Result {
    if let (Some(up), Some(down)) = (ups, downs) {
        write!(f, " (carrier up:{up} down:{down})")?;
    }
    Ok(())
}

impl Display for RouterEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RouterEvent::Started => write!(f, "Started!")?,
            RouterEvent::CpiStatusChange(status) => write!(f, "CPI status changed to {status}")?,
            RouterEvent::CpiRefreshRequested => write!(f, "Requested refresh to FRR")?,

            RouterEvent::GotConfigRequest(genid) => {
                write!(f, "Router config request received for generation {genid}")?;
            }
            RouterEvent::ConfigSuceeded(genid) => {
                write!(f, "Router config request for generation {genid} SUCCEEDED")?;
            }
            RouterEvent::ConfigFailed(genid) => {
                write!(f, "Router config request for generation {genid} FAILED")?;
            }

            RouterEvent::FrrmiConnectSucceeded => write!(f, "Connected to frr-agent")?,
            RouterEvent::FrrmiDisconnected => write!(f, "Disconnected from frr-agent")?,
            RouterEvent::FrrmiPeerLeft => write!(f, "Frr-agent left!")?,

            RouterEvent::FrrConfigApplyRequested(genid) => {
                write!(f, "Requested FRR configuration for generation {genid}")?;
            }
            RouterEvent::FrrConfigApplySuccess(genid) => {
                write!(f, "FRR configuration for generation {genid} SUCCEEDED")?;
            }
            RouterEvent::FrrConfigApplyFailure(genid) => {
                write!(f, "FRR configuration for generation {genid} FAILED")?;
            }
            RouterEvent::IfCreated(spec, ups, downs) => {
                write!(f, "{}: was created {spec}", spec.name)?;
                fmt_carrier_counts(f, *ups, *downs)?;
            }
            RouterEvent::IfRemoved(ifname) => {
                write!(f, "{ifname}: was removed")?;
            }
            RouterEvent::IfOperChange(ifname, s, reason, ups, downs) => {
                write!(f, "{ifname}: oper state changed {} -> {}", s.old, s.new)?;
                if let Some(reason) = reason {
                    write!(f, " ({reason})")?;
                }
                fmt_carrier_counts(f, *ups, *downs)?;
            }
            RouterEvent::IfAdmChange(ifname, s) => {
                write!(f, "{ifname}: adm state changed {} -> {}", s.old, s.new)?;
            }
            RouterEvent::IfNameChange(ifname, name) => {
                write!(f, "{ifname}: was renamed {} -> {}", name.old, name.new)?;
            }
            RouterEvent::IfMacChange(ifname, mac) => {
                write!(f, "{ifname}: MAC changed ")?;
                fmt_opt(f, mac.old)?;
                write!(f, " -> ")?;
                fmt_opt(f, mac.new)?;
            }
            RouterEvent::IfMtuChange(ifname, mtu) => {
                write!(f, "{ifname}: MTU changed ")?;
                fmt_opt(f, mtu.old)?;
                write!(f, " -> ")?;
                fmt_opt(f, mtu.new)?;
            }
            RouterEvent::BgpNeighStateChange(bgp_ev) => {
                let peer_key = &bgp_ev.peer_key;
                let peer_router_id = &bgp_ev.peer_router_id;
                let peer_asn = bgp_ev.peer_asn;
                let prev = bgp_ev.prev;
                let new = bgp_ev.new;

                write!(
                    f,
                    "Status of BGP peer {peer_key} (id:{peer_router_id} ASN:{peer_asn}) changed: {prev} -> {new}"
                )?;
                if new != BgpNeighborSessionState::Established {
                    let last_reset_reason = bgp_ev.last_reset_reason.as_deref().unwrap_or("none");
                    write!(f, " reason: {last_reset_reason}")?;
                } else if let Some(downtime) = &bgp_ev.last_downtime {
                    let downtime = PrettyDuration::new(*downtime);
                    write!(f, " (downtime of {downtime})")?;
                }
            }
        }
        Ok(())
    }
}

make_event_log!(ROUTER_EVENTS, RouterEvent, 2000);

macro_rules! revent {
    ($item:expr) => {
        ROUTER_EVENTS.with(|evlog| evlog.borrow_mut().add($item))
    };
}

pub(crate) use revent;
