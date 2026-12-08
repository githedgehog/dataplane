// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Dataplane configuration model: vpc

#![allow(clippy::missing_errors_doc)]

use net::vxlan::Vni;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
#[allow(unused)]
use tracing::{debug, error, warn};

use crate::external::loadbalancer::ValidatedLbPeering;
use crate::external::names::GroupName;
use crate::external::overlay::VpcManifest;
use crate::external::overlay::VpcPeeringTable;
use crate::external::overlay::acl::{Acl, ValidatedAcl};
use crate::external::overlay::vpcpeering::ValidatedManifest;
use crate::external::overlay::vpcpeering::VpcExposeNatConfig;
use crate::external::overlay::vpcrouting::VpcRouteTable;
use crate::internal::interfaces::interface::InterfaceConfigTable;
use crate::{ConfigError, ConfigResult};

#[cfg(doc)]
use crate::external::overlay::vpcpeering::VpcPeering;

/// This is nearly identical to [`VpcPeering`], but with some subtle differences.
/// [`Peering`] is owned by a Vpc while [`VpcPeering`] remains in the [`VpcPeeringTable`].
/// Most importantly, [`Peering`] has a notion of local and remote, while [`VpcPeering`] is symmetrical.
#[derive(Clone, Debug, PartialEq)]
pub struct Peering {
    pub name: String,        /* name of peering */
    pub local: VpcManifest,  /* local manifest */
    pub remote: VpcManifest, /* remote manifest */
    pub remote_id: VpcId,    /* Id of peer */
    pub remote_vni: Vni,     /* Vni of peer -- should be vpc discriminant in future */
    pub gwgroup: GroupName,  /* gateway group serving this peering */
    pub acl: Option<Acl>,    /* optional ACL for this peering */
    pub no_multipath: bool,
}

impl Peering {
    pub fn validate(&self) -> Result<ValidatedPeering, ConfigError> {
        debug!(
            "Validating manifest of VPC {} in peering {}",
            self.local.name, self.name
        );

        if self.local.default_expose().is_some() && self.remote.default_expose().is_some() {
            return Err(ConfigError::Forbidden(
                "A default expose cannot be peered with another default expose",
            ));
        }

        let local = self.local.validate()?;
        let remote = self.remote.validate()?;
        let acl = if let Some(acl) = &self.acl {
            Some(acl.validate(&local, &remote)?)
        } else {
            None
        };

        let valid_peering_candidate = ValidatedPeering {
            name: self.name.clone(),
            local,
            remote,
            remote_id: self.remote_id.clone(),
            remote_vni: self.remote_vni,
            gwgroup: self.gwgroup.clone(),
            acl,
            no_multipath: self.no_multipath,
        };
        valid_peering_candidate.validate_ip_version()?;
        valid_peering_candidate.validate_nat_combinations()?;

        Ok(valid_peering_candidate)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ValidatedPeering {
    name: String,              /* name of peering */
    local: ValidatedManifest,  /* local manifest */
    remote: ValidatedManifest, /* remote manifest */
    remote_id: VpcId,          /* Id of peer */
    remote_vni: Vni,           /* Vni of peer -- should be vpc discriminant in future */
    gwgroup: GroupName,        /* gateway group serving this peering */
    acl: Option<ValidatedAcl>, /* optional ACL for this peering */
    no_multipath: bool,
}

impl ValidatedPeering {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn local(&self) -> &ValidatedManifest {
        &self.local
    }

    #[must_use]
    pub fn remote(&self) -> &ValidatedManifest {
        &self.remote
    }

    #[must_use]
    pub fn remote_id(&self) -> &VpcId {
        &self.remote_id
    }

    #[must_use]
    pub fn remote_vni(&self) -> Vni {
        self.remote_vni
    }

    #[must_use]
    pub fn gwgroup(&self) -> &GroupName {
        &self.gwgroup
    }

    #[must_use]
    pub fn acl(&self) -> &Option<ValidatedAcl> {
        &self.acl
    }

    #[must_use]
    pub fn is_v4(&self) -> bool {
        // This is a validated object, we checked at validation time that both manifests use the
        // same IP version, so we only need to look at one of them.
        //
        // We also know that at least one of the manifests has a non-default expose, so we can
        // always tell the IP version in use from one of them.
        if self.local.is_default_only() {
            self.remote.is_v4()
        } else {
            self.local.is_v4()
        }
    }

    fn validate_ip_version(&self) -> ConfigResult {
        if self.local.is_default_only() {
            return Ok(());
        }
        if self.remote.is_default_only() {
            return Ok(());
        }
        if self.local.is_v4() == self.remote.is_v4() {
            return Ok(());
        }
        Err(ConfigError::Forbidden(
            "The two manifests of a peering must contain expose blocks of the same IP version",
        ))
    }

    fn validate_nat_combinations(&self) -> ConfigResult {
        // Stateful NAT cannot appear on both sides; static NAT is compatible with every mode.
        let mut local_has_masquerading = false;
        let mut local_has_port_forwarding = false;
        for expose in self.local.valexp() {
            match expose.nat_config() {
                Some(VpcExposeNatConfig::Masquerade { .. }) => {
                    local_has_masquerading = true;
                }
                Some(VpcExposeNatConfig::PortForwarding { .. }) => {
                    local_has_port_forwarding = true;
                }
                Some(VpcExposeNatConfig::Static { .. }) | None => {}
            }
        }

        // No NAT or static NAT only is compatible with all other modes on the other side
        if !(local_has_masquerading || local_has_port_forwarding) {
            return Ok(());
        }

        // Allowed:
        //
        // - no NAT ------------ *
        // - static NAT -------- *
        //
        // Disallowed (some of them may be supported in the future):
        //
        // - masquerading ------ masquerading
        // - masquerading ------ port forwarding
        // - port forwarding --- port forwarding
        for remote_expose in self.remote.valexp() {
            if remote_expose.has_masquerade() || remote_expose.has_port_forwarding() {
                return Err(ConfigError::IncompatibleNatModes(self.name.clone()));
            }
        }
        Ok(())
    }

    #[must_use]
    /// Tell if a peering is stateful. A peering is stateful if either of the manifests on each side
    /// are stateful (have at least a stateful expose) or it has a stateful ACL.
    pub fn is_stateful(&self) -> bool {
        self.local().is_stateful()
            || self.remote().is_stateful()
            || self.acl().as_ref().is_some_and(ValidatedAcl::is_stateful)
    }

    #[must_use]
    pub fn no_multipath(&self) -> bool {
        self.no_multipath
    }
}

#[derive(Clone, Debug, PartialEq, Ord, PartialOrd, Eq)]
/// Type for a fixed-sized VPC unique id
pub struct VpcId(pub(crate) [char; 5]);
impl VpcId {
    #[must_use]
    pub fn new(chars: [char; 5]) -> Self {
        Self(chars)
    }
}
impl TryFrom<&str> for VpcId {
    type Error = ConfigError;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        const ID_LEN: usize = 5;
        if value.len() != ID_LEN {
            return Err(ConfigError::BadVpcId(value.to_owned()));
        }
        if !value.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(ConfigError::BadVpcId(value.to_owned()));
        }
        let mut chars = value.chars().take(ID_LEN);
        // unwrap cannot fail here because we checked the length earlier
        Ok(VpcId::new(
            [(); 5].map(|()| chars.next().unwrap_or_else(|| unreachable!())),
        ))
    }
}

struct VpcSummary {
    vpcid: VpcId,
    vni: Vni,
}
impl From<&Vpc> for VpcSummary {
    fn from(vpc: &Vpc) -> Self {
        Self {
            vpcid: vpc.id.clone(),
            vni: vpc.vni,
        }
    }
}
type VpcMap = BTreeMap<String, VpcSummary>;

/// Representation of a VPC from the RPC
#[derive(Clone, Debug)]
pub struct Vpc {
    pub name: String,                     /* name of vpc, used as key */
    pub id: VpcId,                        /* internal Id, unique*/
    pub vni: Vni,                         /* mandatory */
    pub interfaces: InterfaceConfigTable, /* user-defined interfaces in this VPC */
    pub peerings: Vec<Peering>,           /* peerings of this VPC (collected) */
}
impl Vpc {
    pub fn new(name: &str, id: &str, vni: u32) -> Result<Self, ConfigError> {
        let vni = Vni::new_checked(vni).map_err(|_| ConfigError::InvalidVpcVni(vni))?;
        Ok(Self {
            name: name.to_owned(),
            id: VpcId::try_from(id)?,
            vni,
            interfaces: InterfaceConfigTable::new(),
            peerings: vec![],
        })
    }

    /// Collect all peerings from the [`VpcPeeringTable`] table this vpc participates in
    fn set_peerings(&mut self, peering_table: &VpcPeeringTable, idmap: &VpcMap) {
        debug!("Collecting peerings for vpc '{}'...", self.name);
        self.peerings = peering_table
            .peerings_vpc(&self.name)
            .map(|p| {
                let (local, remote) = p.get_peering_manifests(&self.name);
                let remote_vpc = idmap.get(&remote.name).unwrap_or_else(|| unreachable!());
                Peering {
                    name: p.name.clone(),
                    local: local.clone(),
                    remote: remote.clone(),
                    remote_id: remote_vpc.vpcid.clone(),
                    remote_vni: remote_vpc.vni,
                    gwgroup: p.gwgroup.clone(),
                    acl: p.acl.clone(),
                    no_multipath: p.no_multipath,
                }
            })
            .collect();

        if !self.peerings.is_empty() {
            debug!("Vpc '{}' has {} peerings", self.name, self.peerings.len());
        }
    }

    /// Check that a [`Vpc`] does not peer more than once with another.
    fn check_peering_count(&self) -> ConfigResult {
        debug!("Checking peering duplicates for for VPC {}...", self.name);
        // We use the VPC Ids to identify peer VPCs.
        let mut peers = BTreeSet::new();
        for peering in &self.peerings {
            if !peers.insert(peering.remote_id.clone()) {
                error!(
                    "VPC {} peers more than once with peer {}",
                    self.name, peering.remote.name
                );
                return Err(ConfigError::DuplicateVpcPeerings(peering.name.clone()));
            }
        }
        Ok(())
    }

    /// Validate a [`Vpc`] and produce a [`ValidatedVpc`] if it passes validation.
    ///
    /// # Errors
    ///
    /// Returns an error if the VPC configuration is invalid.
    pub fn validate(&self) -> Result<ValidatedVpc, ConfigError> {
        debug!("Validating config for VPC {}...", self.name);
        self.check_peering_count()?;

        debug!("Checking peerings of VPC {}...", self.name);
        let validated_peerings: Vec<ValidatedPeering> = self
            .peerings
            .iter()
            .map(Peering::validate)
            .collect::<Result<_, _>>()?;

        let route_table = VpcRouteTable::build(&validated_peerings)?;

        let validated_vpc = ValidatedVpc {
            name: self.name.clone(),
            id: self.id.clone(),
            vni: self.vni,
            interfaces: self.interfaces.clone(),
            peerings: validated_peerings,
            lb_peerings: Vec::new(),
            route_table,
        };
        Ok(validated_vpc)
    }
}

#[derive(Debug)]
pub struct ValidatedVpc {
    name: String,                         /* name of vpc, used as key */
    id: VpcId,                            /* internal Id, unique*/
    vni: Vni,                             /* mandatory */
    interfaces: InterfaceConfigTable,     /* user-defined interfaces in this VPC */
    peerings: Vec<ValidatedPeering>,      /* peerings of this VPC - NOT set via gRPC */
    lb_peerings: Vec<ValidatedLbPeering>, /* load-balancer peerings involving this VPC */
    route_table: VpcRouteTable,
}

impl ValidatedVpc {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn id(&self) -> &VpcId {
        &self.id
    }

    #[must_use]
    pub fn vni(&self) -> Vni {
        self.vni
    }

    #[must_use]
    pub fn interfaces(&self) -> &InterfaceConfigTable {
        &self.interfaces
    }

    #[must_use]
    pub fn peerings(&self) -> &[ValidatedPeering] {
        &self.peerings
    }

    #[must_use]
    pub fn lb_peerings(&self) -> &[ValidatedLbPeering] {
        &self.lb_peerings
    }

    #[must_use]
    pub fn route_table(&self) -> &VpcRouteTable {
        &self.route_table
    }

    /// Tell how many peerings this VPC has
    #[must_use]
    pub fn num_peerings(&self) -> usize {
        self.peerings.len()
    }

    /// Provide an iterator over all peerings that have either masquerade or port-forwarding
    /// exposes locally.
    pub fn local_stateful_nat_peerings(&self) -> impl Iterator<Item = &ValidatedPeering> {
        self.peerings().iter().filter(|p| {
            p.local()
                .valexp()
                .iter()
                .any(|e| e.has_port_forwarding() || e.has_masquerade())
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct VpcTable {
    vpcs: BTreeMap<String, Vpc>,
    vnis: BTreeSet<Vni>,
    ids: BTreeMap<VpcId, String>, // name of vpc
}
impl VpcTable {
    /// Create new vpc table
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Number of VPCs in [`VpcTable`]
    #[must_use]
    pub fn len(&self) -> usize {
        self.vpcs.len()
    }
    /// Tells if [`VpcTable`] is empty
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vpcs.is_empty()
    }

    /// Add a [`Vpc`] to the vpc table
    pub fn add(&mut self, vpc: Vpc) -> ConfigResult {
        if self.vnis.contains(&vpc.vni) {
            return Err(ConfigError::DuplicateVpcVni(vpc.vni.as_u32()));
        }
        if self.ids.contains_key(&vpc.id) {
            return Err(ConfigError::DuplicateVpcId(vpc.id));
        }
        if self.vpcs.contains_key(&vpc.name) {
            return Err(ConfigError::DuplicateVpcName(vpc.name.clone()));
        }
        self.vnis.insert(vpc.vni);
        self.ids.insert(vpc.id.clone(), vpc.name.clone());
        self.vpcs.insert(vpc.name.clone(), vpc);
        Ok(())
    }

    /// Build a `VpcMap`
    #[must_use]
    fn vpc_map(&self) -> VpcMap {
        debug!("Building a VPC map...");
        let id_map: VpcMap = self
            .values()
            .map(|vpc| (vpc.name.clone(), VpcSummary::from(vpc)))
            .collect();
        id_map
    }

    /// Get a [`Vpc`] from the vpc table by name
    #[must_use]
    pub fn get_vpc(&self, vpc_name: &str) -> Option<&Vpc> {
        self.vpcs.get(vpc_name)
    }

    /// Iterate over [`Vpc`]s in a [`VpcTable`]
    pub fn values(&self) -> impl Iterator<Item = &Vpc> {
        self.vpcs.values()
    }

    /// Iterate over [`Vpc`]s in a [`VpcTable`] mutably
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut Vpc> {
        self.vpcs.values_mut()
    }

    /// Iterate over all of the [`Peering`]s of all [`Vpc`]s immutably
    pub fn peerings(&self) -> impl Iterator<Item = &Peering> {
        self.vpcs.values().flat_map(|vpc| vpc.peerings.iter())
    }

    /// Collect peerings for all [`Vpc`]s in this [`VpcTable`]
    pub(crate) fn collect_peerings(&self, peering_table: &VpcPeeringTable) -> VpcTable {
        let vpc_map = self.vpc_map();
        debug!("Collecting peerings for all VPCs..");
        let mut new_table = self.clone();
        new_table
            .values_mut()
            .for_each(|vpc| vpc.set_peerings(peering_table, &vpc_map));
        new_table
    }

    /// Validate the [`VpcTable`] and produce a [`ValidatedVpcTable`] if it passes validation.
    ///
    /// # Errors
    ///
    /// Returns an error if any [`Vpc`] fails validation.
    pub fn validate(&self) -> Result<ValidatedVpcTable, ConfigError> {
        let validated_vpcs = self
            .vpcs
            .iter()
            .map(|(name, vpc)| vpc.validate().map(|vpc| (name.clone(), vpc)))
            .collect::<Result<_, _>>()?;
        Ok(ValidatedVpcTable {
            vpcs: validated_vpcs,
            ids: self.ids.clone(),
        })
    }
}

#[derive(Debug, Default)]
pub struct ValidatedVpcTable {
    vpcs: BTreeMap<String, ValidatedVpc>,
    ids: BTreeMap<VpcId, String>, // name of vpc
}

impl ValidatedVpcTable {
    #[must_use]
    pub fn len(&self) -> usize {
        self.vpcs.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vpcs.is_empty()
    }

    pub fn values(&self) -> impl Iterator<Item = &ValidatedVpc> {
        self.vpcs.values()
    }

    #[must_use]
    pub fn get_vpc(&self, vpc_name: &str) -> Option<&ValidatedVpc> {
        self.vpcs.get(vpc_name)
    }

    fn get_vpc_by_vpcid(&self, vpcid: &VpcId) -> Option<&ValidatedVpc> {
        match self.ids.get(vpcid) {
            Some(name) => self.vpcs.get(name),
            None => None,
        }
    }

    /// Set the load-balancer peerings of the [`ValidatedVpc`]s, by VPC name
    pub(crate) fn set_lb_peerings(
        &mut self,
        mut lb_peerings: BTreeMap<String, Vec<ValidatedLbPeering>>,
    ) {
        for (name, vpc) in &mut self.vpcs {
            vpc.lb_peerings = lb_peerings.remove(name).unwrap_or_default();
        }
    }

    #[must_use]
    pub fn get_remote_vni(&self, peering: &ValidatedPeering) -> Vni {
        self.get_vpc_by_vpcid(peering.remote_id())
            .unwrap_or_else(|| unreachable!())
            .vni
    }

    /// Iterate over all of the [`Peering`]s of all [`Vpc`]s immutably
    pub fn peerings(&self) -> impl Iterator<Item = &ValidatedPeering> {
        self.vpcs.values().flat_map(|vpc| vpc.peerings.iter())
    }
}
