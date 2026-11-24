// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Display of the election state

use crate::raft::model::ClusterReport;
use common::cliprovider::PrettyDuration;
use std::fmt::{self, Display, Formatter};

pub(crate) fn or_dash(value: Option<impl Display>) -> String {
    value.map_or_else(|| "--".to_string(), |v| v.to_string())
}

macro_rules! CLUSTER_TBL_FMT {
    () => {
        " {:<16} {:<12} {:<16} {:<16} {:<18} {:>10}    {}"
    };
}

/// The heading of the table of cluster reports
pub(crate) fn fmt_cluster_heading(f: &mut Formatter<'_>) -> fmt::Result {
    writeln!(
        f,
        "{}",
        format_args!(
            CLUSTER_TBL_FMT!(),
            "group", "our-role", "leader", "address", "rmac", "last-term", "last-change"
        )
    )
}

/// A row of the table of cluster reports, with how long ago it last changed
impl Display for ClusterReport {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let age = clock::system_now()
            .duration_since(self.changed)
            .unwrap_or_default();
        write!(
            f,
            "{}",
            format_args!(
                CLUSTER_TBL_FMT!(),
                self.clusterid,
                format!("{:?}", self.role),
                or_dash(self.leader.as_ref()),
                or_dash(self.leader_vtep_ip),
                or_dash(self.leader_rmac),
                self.term,
                PrettyDuration::new(age)
            )
        )
    }
}
