// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Display of the election state

use crate::raft::model::ClusterReport;
use common::cliprovider::Heading;
use std::fmt::{self, Display, Formatter};

pub(crate) fn or_dash(value: Option<impl Display>) -> String {
    value.map_or_else(|| "--".to_string(), |v| v.to_string())
}

impl Display for ClusterReport {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Heading(format!("Cluster {}", self.clusterid)).fmt(f)?;
        writeln!(f, " leader:      {}", or_dash(self.leader.as_ref()))?;
        writeln!(f, " ip:          {}", or_dash(self.leader_vtep_ip))?;
        writeln!(f, " rmac:        {}", or_dash(self.leader_rmac))?;
        writeln!(f, " our role:    {:?}", self.role)?;
        writeln!(f, " last term:   {}", self.term)?;
        writeln!(
            f,
            " last change: {}",
            or_dash(clock::to_timestamp(self.changed))
        )
    }
}
