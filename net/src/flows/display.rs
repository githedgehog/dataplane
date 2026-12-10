// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Flow keys

use super::flow_info::{FlowInfo, FlowInfoLocked};
use super::flow_key::FlowKey;
use crate::flows::nat_state::{
    MasqueradeState, Nat, NatAction, NatFlowState, NatPort, PortFwState,
};

use concurrency::sync::Weak;
use std::fmt::{self, Display};

impl Display for FlowKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(vpcd) = self.src_vpcd() {
            write!(f, "from {vpcd},")?;
        }
        let ports = self.ports();
        let proto = self.proto();
        let src_ip = self.src_ip();
        let dst_ip = self.dst_ip();
        if let Some((src_port, dst_port)) = ports {
            write!(f, "{src_ip}:{src_port} -> {dst_ip}:{dst_port} {proto}")?;
        } else {
            write!(f, "{src_ip} -> {dst_ip} {proto}")?;
        }
        if let Some(id) = self.icmp_id() {
            write!(f, " id:{id}")?;
        }
        Ok(())
    }
}

impl Display for FlowInfoLocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(data) = &self.dst_vpcd {
            writeln!(f, "      dst-vpcd:{data}")?;
        }
        match &self.nat {
            NatFlowState::None => {}
            NatFlowState::PortForward(_) => writeln!(f, "      port-forwarding:{}", self.nat)?,
            NatFlowState::Masquerade(_) => writeln!(f, "      masquerading:{}", self.nat)?,
            NatFlowState::StaticNat => writeln!(f, "      static-nat:{}", self.nat)?,
            NatFlowState::Tracked => writeln!(f, "      no-nat")?,
        }
        Ok(())
    }
}

impl Display for FlowInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let expires_at = self.expires_at();
        let expires_in = expires_at.saturating_duration_since(clock::now());
        let genid = self.genid();
        let has_related = self
            .related
            .as_ref()
            .and_then(Weak::upgrade)
            .map_or("no", |_| "yes");

        match self.locked.try_read() {
            Some(info) => write!(f, "{info}")?,
            None => writeln!(f, "      (locked)")?,
        }
        write!(
            f,
            "      status: {:?}, expires in {}s, related: {has_related}, genid: {genid}",
            self.status(),
            expires_in.as_secs(),
        )?;
        if let Some(conn_state) = self.conn_state() {
            write!(f, ", connection: {}", conn_state.load())?;
        }
        writeln!(f)
    }
}

pub struct FlowInfoOneLiner<'a>(&'a FlowInfo);
struct FlowInfoLockedOneLiner<'a>(&'a FlowInfoLocked);

impl Display for FlowInfoLockedOneLiner<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let locked = self.0;
        if let Some(data) = &locked.dst_vpcd {
            write!(f, "dst-vpcd:{data} ")?;
        }
        match &locked.nat {
            NatFlowState::None => {}
            NatFlowState::PortForward(_) => write!(f, "port-forwarding:{} ", locked.nat)?,
            NatFlowState::Masquerade(_) => write!(f, "masquerading:{} ", locked.nat)?,
            NatFlowState::StaticNat => write!(f, "static-nat:{} ", locked.nat)?,
            NatFlowState::Tracked => write!(f, "no-nat ")?,
        }
        Ok(())
    }
}

impl Display for FlowInfoOneLiner<'_> {
    // display of `FlowInfo` as one line, suitable for logs.
    // Note: `FlowInfo` contains lock-protected data. So displaying it requires taking a read lock.
    // A blocking read could deadlock behind a waiting writer. To avoid that, this display is best
    // effort: if a writer holds or awaits the lock the lock-protected part won't be displayed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let flow_info = self.0;
        let genid = flow_info.genid();
        let key = flow_info.flowkey();
        let r = flow_info
            .related
            .as_ref()
            .and_then(Weak::upgrade)
            .map_or("no", |_| "yes");

        match flow_info.locked.try_read() {
            Some(info) => write!(
                f,
                "{key} {} related:{r} genid:{genid}",
                FlowInfoLockedOneLiner(&info)
            )?,
            None => write!(f, "{key} (locked) related:{r} genid:{genid}")?,
        }
        if let Some(conn_state) = flow_info.conn_state() {
            write!(f, " connection:{}", conn_state.load())?;
        }
        Ok(())
    }
}

impl FlowInfo {
    pub fn logfmt(&self) -> FlowInfoOneLiner<'_> {
        FlowInfoOneLiner(self)
    }
}

impl Display for NatAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NatAction::DstNat => write!(f, "dnat"),
            NatAction::SrcNat => write!(f, "snat"),
        }
    }
}

impl Display for NatPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NatPort::Port(port) => write!(f, "port:{}", port.get()),
            NatPort::Identifier(id) => write!(f, "id:{id}"),
        }
    }
}

impl Display for Nat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ip:{} {} idle timeout: {}",
            self.action,
            self.use_ip.inner(),
            self.use_port,
            self.idle_timeout.as_secs(),
        )
    }
}

impl Display for MasqueradeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, " {}", self.nat)?;
        if self.mapping.is_some() {
            write!(f, " (allocated)")?;
        }
        Ok(())
    }
}

impl Display for PortFwState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, " {} (rules version {})", self.nat, self.version)
    }
}

impl Display for NatFlowState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => Ok(()),
            Self::Masquerade(m) => write!(f, "{m}"),
            Self::PortForward(p) => write!(f, "{p}"),
            Self::StaticNat | Self::Tracked => write!(f, " tracked"),
        }
    }
}
