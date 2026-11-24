// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Display of the election state

use crate::ids::NodeId;
use crate::raft::model::ClusterReport;
use common::cliprovider::PrettyDuration;
use std::fmt::{self, Display, Formatter};

pub(crate) fn or_dash(value: Option<impl Display>) -> String {
    value.map_or_else(|| "--".to_string(), |v| v.to_string())
}

/// A leader's address as `ip|mac`, or a dash if we know neither
pub(crate) fn ip_mac(ip: Option<impl Display>, mac: Option<impl Display>) -> String {
    if ip.is_none() && mac.is_none() {
        return "--".to_string();
    }
    format!("{}|{}", or_dash(ip), or_dash(mac))
}

macro_rules! CLUSTER_TBL_FMT {
    () => {
        " {:<16} {:<12} {:<16} {:<28} {:>10}    {:<13} {}"
    };
}

/// The heading of the table of cluster reports
pub(crate) fn fmt_cluster_heading(f: &mut Formatter<'_>) -> fmt::Result {
    writeln!(
        f,
        "{}",
        format_args!(
            CLUSTER_TBL_FMT!(),
            "group", "our-role", "leader", "leader IP|MAC", "last-term", "last-change", "followers"
        )
    )
}

/// A row of the table of cluster reports, with how long ago it last changed
impl Display for ClusterReport {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let age = clock::system_now()
            .duration_since(self.changed)
            .unwrap_or_default();
        let followers: Vec<_> = self.followers.iter().map(NodeId::as_str).collect();
        let followers = if followers.is_empty() {
            "--".to_string()
        } else {
            followers.join(",")
        };
        write!(
            f,
            "{}",
            format_args!(
                CLUSTER_TBL_FMT!(),
                self.clusterid,
                format!("{:?}", self.role),
                or_dash(self.leader.as_ref()),
                ip_mac(self.leader_vtep_ip, self.leader_rmac),
                self.term,
                PrettyDuration::new(age).to_string(),
                followers
            )
        )
    }
}
