// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Display of the overlay map and the reports

use crate::overlay::Reports;
use crate::overlay::masq::MasqPorts;
use crate::overlay::{OverlayMap, PeeringId};
use crate::raft::display::{fmt_cluster_heading, or_dash};
use common::cliprovider::{CliSource, Heading};
use std::fmt::{self, Display, Formatter};

impl CliSource for OverlayMap {}
impl CliSource for Reports {}

macro_rules! PEERING_TBL_FMT {
    () => {
        " {:<12} {:<12} {:<12} {:<40} {:<18}"
    };
}
fn fmt_peering_heading(f: &mut Formatter<'_>) -> fmt::Result {
    writeln!(
        f,
        "{}",
        format_args!(
            PEERING_TBL_FMT!(),
            "disc", "disc", "group", "leader ip", "leader rmac"
        )
    )
}

macro_rules! MASQ_TBL_FMT {
    () => {
        " {:<12} {:<43} {:<12} {:<12} {:<40} {:<18}"
    };
}
fn fmt_masq_heading(f: &mut Formatter<'_>) -> fmt::Result {
    writeln!(
        f,
        "{}",
        format_args!(
            MASQ_TBL_FMT!(),
            "src disc", "prefix", "ports", "group", "leader ip", "leader rmac"
        )
    )
}

macro_rules! GW_TBL_FMT {
    () => {
        " {:<40} {:<20}"
    };
}

impl Display for OverlayMap {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Heading(format!("Peerings ({})", self.peerings.len())).fmt(f)?;
        fmt_peering_heading(f)?;
        let mut peerings: Vec<_> = self.peerings.iter().collect();
        peerings.sort();
        for (PeeringId((a, b)), index) in peerings {
            let entry = &self.groups[*index];
            writeln!(
                f,
                "{}",
                format_args!(
                    PEERING_TBL_FMT!(),
                    a.to_string(),
                    b.to_string(),
                    entry.group,
                    or_dash(entry.leader_vtep_ip),
                    or_dash(entry.leader_rmac)
                )
            )?;
        }

        let mut masq: Vec<_> = self
            .masq
            .iter()
            .flat_map(|(src, prefix, MasqPorts(ports))| {
                ports
                    .iter()
                    .map(move |(range, index)| (src, prefix, *range, *index))
            })
            .collect();
        masq.sort_by_key(|(src, prefix, range, _)| (*src, *prefix, range.map(|r| r.start())));

        writeln!(f)?;
        Heading(format!("Masquerade endpoints ({})", masq.len())).fmt(f)?;
        fmt_masq_heading(f)?;
        for (src, prefix, range, index) in masq {
            let entry = &self.groups[index];
            writeln!(
                f,
                "{}",
                format_args!(
                    MASQ_TBL_FMT!(),
                    src.to_string(),
                    prefix.to_string(),
                    range.map_or_else(|| "all".to_string(), |r| r.to_string()),
                    entry.group,
                    or_dash(entry.leader_vtep_ip),
                    or_dash(entry.leader_rmac)
                )
            )?;
        }

        writeln!(f)?;
        Heading("Gateway ips (VTEP)").fmt(f)?;
        writeln!(f, "{}", format_args!(GW_TBL_FMT!(), "ip", "gateway"))?;
        if let Some(ip) = self.gw_ips.our_ip {
            writeln!(f, "{}", format_args!(GW_TBL_FMT!(), ip.inner(), "(us)"))?;
        }
        for (ip, node) in self.gw_ips.iter() {
            writeln!(f, "{}", format_args!(GW_TBL_FMT!(), ip, node))?;
        }
        Ok(())
    }
}

impl Display for Reports {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Heading(format!("Clusters ({})", self.len())).fmt(f)?;
        fmt_cluster_heading(f)?;
        for report in self.iter() {
            writeln!(f, "{report}")?;
        }
        Ok(())
    }
}
