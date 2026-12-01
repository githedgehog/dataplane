// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Type for configuration / validation failures
//! Any result returned by the validation or configuration builder methods returned
//! in this crate is a `ConfigError`.

use crate::external::GenId;
use crate::external::names::{GatewayName, GroupName};
use crate::external::overlay::vpc::VpcId;
use crate::external::overlay::vpcpeering::VpcExpose;

use net::ip::UnicastIpAddr;
use std::net::IpAddr;

use lpm::prefix::{Prefix, PrefixWithOptionalPorts, PrefixWithPortsSize};
use net::eth::mac::Mac;
use thiserror::Error;

/// The reasons why we may reject a configuration
#[derive(Clone, Debug, Error, PartialEq)]
pub enum ConfigError {
    #[error("A VPC with name '{0}' already exists")]
    DuplicateVpcName(String),
    #[error("A VPC with id '{0}' already exists")]
    DuplicateVpcId(VpcId),
    #[error("VNI '{0}' is already in use")]
    DuplicateVpcVni(u32),
    #[error("A VPC peering with id '{0}' already exists")]
    DuplicateVpcPeeringId(String),
    #[error("Peering '{0}' refers to a VPC for which a peering already exists")]
    DuplicateVpcPeerings(String),
    #[error("Duplicated gateway group {0}")]
    DuplicateGroup(GroupName),
    #[error("Duplicated gateway group member {0}")]
    DuplicateMember(GatewayName),
    #[error("Duplicated gateway group member address {0}")]
    DuplicateMemberAddress(UnicastIpAddr),
    #[error("Inconsistent group address {0}: should match VTEP IP {1}")]
    InconsistentMemberAddress(UnicastIpAddr, UnicastIpAddr),
    #[error("A VPC peering object refers to non-existent VPC '{0}'")]
    NoSuchVpc(String),
    #[error("'{0}' is not a valid VNI")]
    InvalidVpcVni(u32),
    #[error("Config with id {0} not found")]
    NoSuchConfig(GenId),
    #[error("Failure applying config: {0}")]
    FailureApply(String),
    #[error("Forbidden: {0}")]
    Forbidden(&'static str),
    #[error("Not supported yet: {0}")]
    Unsupported(&'static str),
    #[error("Bad VPC Id")]
    BadVpcId(String),
    #[error("Bad VTEP local address {0}: {1}")]
    BadVtepLocalAddress(IpAddr, &'static str),
    #[error("Bad VTEP mac address {0}: {1}")]
    BadVtepMacAddress(Mac, &'static str),
    #[error("Missing identifier: {0}")]
    MissingIdentifier(&'static str),
    #[error("Missing mandatory parameter: {0}")]
    MissingParameter(&'static str),
    #[error("Multiple instances of {0} found, expected {1}")]
    TooManyInstances(&'static str, usize),
    #[error("Internal error: {0}")]
    InternalFailure(String),

    // Peering and VpcExpose validation
    #[error("All prefixes are excluded in VpcExpose: {0}")]
    ExcludedAllPrefixes(Box<VpcExpose>),
    #[error("VPC prefixes overlap: {0} and {1}")]
    OverlappingPrefixes(PrefixWithOptionalPorts, PrefixWithOptionalPorts),
    #[error("Inconsistent IP version in VpcExpose: {0}")]
    InconsistentIpVersion(Box<VpcExpose>),
    #[error(
        "Prefix {0} overlaps a special-use/reserved range ({1}) and cannot be used in a VpcExpose"
    )]
    SpecialUsePrefix(Prefix, &'static str),
    #[error("Invalid ACL configuration: {0}")]
    InvalidAcl(String),
    // Rate limits
    #[error("Invalid rate limit configuration: {0}")]
    InvalidRateLimit(String),
    #[error("Rate limit '{limit}' refers to non-existent VPC '{vpc}'")]
    RateLimitNoSuchVpc { limit: String, vpc: String },
    #[error("Invalid ingress policy: {0}")]
    InvalidIngressPolicy(String),
    // NAT-specific
    #[error(
        "Mismatched sizes for static NAT: the exposed prefixes and the range they translate to \
         must cover the same number of address-port pairs (they cover {0:?} and {1:?})"
    )]
    MismatchedPrefixSizes(PrefixWithPortsSize, PrefixWithPortsSize),
    #[error(
        "Mismatched prefix lengths for port forwarding: /{private} exposed and /{public} \
         translated to; a rule maps addresses one for one, so the two must be the same length"
    )]
    MismatchedPrefixLengths { private: u8, public: u8 },
    #[error(
        "Mismatched port range sizes for port forwarding: {private} ports exposed and {public} \
         translated to; a rule maps ports one for one, so the two must be the same size"
    )]
    MismatchedPortRangeSizes { private: usize, public: usize },
    #[error("Peering {0} has manifests using incompatible NAT modes")]
    IncompatibleNatModes(String),
    #[error("Vpc {0} has a peering with no exposes")]
    NoExposes(String),

    // Interface addresses
    #[error("Invalid interface address format: {0}")]
    InvalidFormat(String),
    #[error("Invalid IP address interface address: {0}")]
    InvalidIpAddress(String),
    #[error("Invalid mask length in interface address: {0}")]
    InvalidMaskLength(String),
    #[error("Invalid configuration: {0}")]
    Invalid(String),

    // tracing
    #[cfg(unix)]
    #[error("Failed to set tracing configuration: {0}")]
    Tracing(#[from] tracectl::TraceCtlError),
    #[cfg(not(unix))]
    #[error("Failed to set tracing configuration: {0}")]
    Tracing(String),

    // Community mappings
    #[error("No BGP community exists for rank {0}")]
    NoCommunityAvailable(usize),

    #[error("Community {0} is mapped from distinct priorities")]
    DuplicateCommunity(String),

    #[error("Failed to apply port-forwarding configuration: {0}")]
    PortForwarding(String),

    #[error("Name {0} exceeds the maximum length allowed ({1} chars)")]
    NameTooLong(String, usize),

    #[error("Missing name")]
    NoName,
}

/// Result-like type for configurations
pub type ConfigResult = Result<(), ConfigError>;

#[must_use]
pub fn stringify(conf_result: &ConfigResult) -> String {
    match conf_result {
        Ok(()) => "Ok".to_string(),
        Err(e) => format!("FAILED: {e}"),
    }
}
