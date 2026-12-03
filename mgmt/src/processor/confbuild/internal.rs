// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Methods to build internal configurations

#[allow(unused)]
use tracing::{debug, error, warn};

/// Whether a vpc's routing configuration imports routes from the vrfs it peers with.
///
/// Compile-time false, so `vpc_import_prefix_list_for_peer` and the two other sites
/// guarded by it are unreachable today.
///
/// It does not gate how IPv6 is handled. `ExternalConfig::validate` refuses a peering that
/// carries IPv6 whatever this is set to, so neither `reject_ipv6` call can fire through
/// a validated configuration; flipping this on only adds a second backstop.
const IMPORT_VRFS: bool = false;

use config::external::ValidatedExternalConfig;
use config::external::communities::PriorityCommunityTable;
use config::external::gwgroup::GwGroupTable;
use config::external::names::GatewayName;
use config::external::overlay::ValidatedOverlay;
use config::external::overlay::vpc::{ValidatedPeering, ValidatedVpc};
use config::external::overlay::vpcpeering::ValidatedManifest;
use config::external::underlay::Underlay;
use config::internal::interfaces::interface::{InterfaceConfig, InterfaceType};
use config::{ConfigError, ConfigResult};

use lpm::prefix::{Prefix, PrefixWithOptionalPorts};
use net::interface::{InterfaceAddress, InterfaceName};
use net::route::RouteTableId;
use net::vxlan::Vni;
use std::net::Ipv4Addr;

use crate::processor::confbuild::namegen::{VpcConfigNames, VpcInterfacesNames};
use config::internal::routing::bfd::BfdPeer;
use config::internal::routing::bgp::{AfIpv4Ucast, AfL2vpnEvpn, BgpNeighAF, NeighSendCommunities};
use config::internal::routing::bgp::{BgpConfig, BgpNeighCapabilities, BgpOptions, VrfImports};
use config::internal::routing::bgp::{BgpNeighType, BgpNeighbor};
use config::internal::routing::bmp::BmpOptions;
use config::internal::routing::prefixlist::{
    IpVer, PrefixList, PrefixListAction, PrefixListEntry, PrefixListMatchLen, PrefixListPrefix,
};
use config::internal::routing::routemap::{
    Community, MatchingPolicy, RouteMap, RouteMapEntry, RouteMapMatch, RouteMapSetAction,
};
use config::internal::routing::statics::StaticRoute;
use config::internal::routing::vrf::VrfConfig;
use config::{InternalConfig, ValidatedGwConfig};

/// Populate a prefix list to import routes into a vpc vrf
fn vpc_import_prefix_list_for_peer(
    vpc: &ValidatedVpc,
    rmanifest: &ValidatedManifest,
) -> Result<PrefixList, ConfigError> {
    let mut plist = PrefixList::new(
        &vpc.import_plist_peer(rmanifest.name()),
        IpVer::V4,
        Some(vpc.import_plist_peer_desc(rmanifest.name())),
    );
    for expose in rmanifest.valexp() {
        reject_ipv6(expose.ips().iter().map(PrefixWithOptionalPorts::prefix))?;
        // allow native prefixes, natted or not
        let native_prefixes = expose.ips().iter().map(|prefix_with_ports| {
            PrefixListEntry::new(
                PrefixListAction::Permit,
                PrefixListPrefix::Prefix(prefix_with_ports.prefix()),
                Some(PrefixListMatchLen::Ge(prefix_with_ports.prefix().length())),
            )
        });
        plist.add_entries(native_prefixes)?;
    }
    Ok(plist)
}

/// Backstop for the IPv4-only limitation that `ExternalConfig::validate` enforces.
///
/// This used to be where an IPv6 peering was refused, which made it a refusal at apply
/// time: the configuration was accepted, reported good, and then rejected as a whole
/// when the routing config was built, taking its IPv4 vpcs with it. Anything accepted
/// at validation has to apply cleanly, so `check_peerings_are_ipv4` now turns such a peering
/// away at submit time and nothing reaching here can carry IPv6.
///
/// It is kept because the alternative to refusing by name is what this replaced: the
/// advertise list failed `is_version_compatible` and came back as an `InternalFailure`,
/// and the import list dropped v6 prefixes in silence. Neither is a thing to fall back
/// to if the validation ever loosens.
///
/// TODO: Properly support IPv6 peerings (see: [#1815](https://github.com/githedgehog/dataplane/issues/1815))
fn reject_ipv6(prefixes: impl IntoIterator<Item = Prefix>) -> ConfigResult {
    if prefixes.into_iter().any(|prefix| prefix.is_ipv6()) {
        return Err(ConfigError::Unsupported(
            "IPv6 prefixes in a vpc peering: the routing configuration built from a peering is \
             IPv4-only, so such a peering cannot be rendered",
        ));
    }
    Ok(())
}

/// Build AF l2vpn EVPN config for a VPC VRF
#[must_use]
fn vpc_bgp_af_l2vpn_evpn(vpc: &ValidatedVpc) -> AfL2vpnEvpn {
    AfL2vpnEvpn::new()
        .set_adv_all_vni(false)
        .set_adv_default_gw(false)
        .set_adv_svi_ip(false)
        .set_adv_ipv4_unicast(true)
        .set_adv_ipv4_unicast_rmap(vpc.adv_rmap())
}

/// Build BGP options for a VPC VRF
#[must_use]
fn vpc_bgp_options() -> BgpOptions {
    BgpOptions::new()
        .set_network_import_check(false)
        .set_ebgp_requires_policy(false)
        .set_bgp_default_unicast(false)
        .set_supress_duplicates(true)
        .set_always_compare_med(true)
        .set_bestpath_aspath_relax(true)
}

struct VpcRoutingConfigIpv4 {
    /* imports */
    import_rmap: RouteMap,          /* import route-map, one entry per peer */
    import_plists: Vec<PrefixList>, /* import prefix list per peer */
    vrf_imports: VrfImports,        /* import config summary */

    /* advertise */
    adv_nets: Vec<Prefix>,
    adv_rmap: RouteMap,
    adv_plist: Vec<PrefixList>,

    /* static routes */
    sroutes: Vec<StaticRoute>,
}
impl VpcRoutingConfigIpv4 {
    #[must_use]
    fn new(vpc: &ValidatedVpc) -> Self {
        Self {
            import_rmap: RouteMap::new(&vpc.import_rmap_ipv4()),
            import_plists: Vec::with_capacity(vpc.num_peerings()),
            vrf_imports: VrfImports::new().set_routemap(&vpc.import_rmap_ipv4()),
            adv_nets: vec![],
            adv_rmap: RouteMap::new(&vpc.adv_rmap()),
            adv_plist: vec![],
            sroutes: vec![],
        }
    }

    /// Compute the networks to be advertised to a vpc for a given peering
    fn vpc_peering_adv_nets(peering: &ValidatedPeering) -> Vec<Prefix> {
        /* remote manifest */
        let rmanifest = peering.remote();
        let mut nets: Vec<Prefix> = rmanifest
            .valexp()
            .iter()
            .flat_map(|e| e.adv_prefixes())
            .collect();

        /* sort and remove duplicates */
        nets.sort_unstable();
        nets.dedup();
        nets
    }

    /// Tell the `IpVer` (ip version) of a manifest (all of its exposes)
    fn vpc_peering_manifest_ip_ver(peering: &ValidatedPeering) -> IpVer {
        if peering.is_v4() {
            IpVer::V4
        } else {
            IpVer::V6
        }
    }

    /// Determine the community with which all of the prefixes in a peering should be
    /// advertised with. If a peering is stateless, all gateways in the gateway group
    /// the peering is mapped to will advertise with the community corresponding to the
    /// highest preference, except if the peering is marked as not multipath, in which
    /// case the community corresponding to the actual gateway rank will be used.
    fn determine_peering_adv_community(
        peering: &ValidatedPeering,
        rank: usize, // the order or rank this gw has in the gw group serving this peering
        commtable: &PriorityCommunityTable,
    ) -> Result<Community, ConfigError> {
        let is_stateful = peering.is_stateful();
        let no_multipath = peering.no_multipath();
        let name = peering.name();
        debug!(
            "Peering {name} is {}",
            if is_stateful { "stateful" } else { "stateless" }
        );

        // get the rank of the gw to select the community. If peering is stateful or
        // multipath has been disabled, use the natural rank. Else, use rank 0.
        let use_rank = if is_stateful || no_multipath { rank } else { 0 };
        if use_rank != rank {
            debug!("Using rank {use_rank} instead of {rank} to promote multipath");
            debug_assert!(use_rank == 0);
        }

        /* Get the community for the rank (should never fail due to validation) */
        let community = commtable
            .get_community(use_rank)
            .ok_or(ConfigError::NoCommunityAvailable(use_rank))?;

        debug!("Will map prefixes of peering {name} to community {community} (rank {use_rank})");
        Ok(Community::String(community.clone()))
    }

    /// Build the routing config for a VPC, for a single peering
    fn build_routing_config_vpc_peering(
        &mut self,
        vpc: &ValidatedVpc,
        peer: &ValidatedPeering,
        gwname: &GatewayName,
        grouptable: &GwGroupTable,
        commtable: &PriorityCommunityTable,
    ) -> ConfigResult {
        debug!(
            "Building routing config for VPC {} for peering {}...",
            vpc.name(),
            peer.name()
        );

        /* Get this gw's rank in the gw group this peering is mapped to */
        let Some(rank) = grouptable.get_group_member_rank(peer.gwgroup(), gwname) else {
            debug!("This GW {gwname} does not handle peering {}", peer.name());
            return Ok(());
        };

        /* Determine the community with which all of the prefixes in this peering will be advertised to the vpc */
        let community = Self::determine_peering_adv_community(peer, rank, commtable)?;

        /* remote manifest */
        let rmanifest = peer.remote();

        /* create import route-map entry (currently DISABLED) */
        if IMPORT_VRFS {
            /* we import from this vrf */
            self.vrf_imports
                .add_vrf(peer.remote_id().vrf_name().as_ref());

            /* build prefix list for the peer from its remote manifest */
            let plist = vpc_import_prefix_list_for_peer(vpc, rmanifest)?;

            let import_rmap_e = RouteMapEntry::new(MatchingPolicy::Permit)
                .add_match(RouteMapMatch::Ipv4AddressPrefixList(plist.name.clone()))
                .add_match(RouteMapMatch::SrcVrf(
                    peer.remote_id().vrf_name().to_string(),
                ));

            /* add entry */
            self.import_rmap.add_entry(None, import_rmap_e)?;

            /* add prefix list to vector */
            self.import_plists.push(plist);
        }

        /* remote prefixes on this peering */
        let nets: Vec<Prefix> = Self::vpc_peering_adv_nets(peer);

        /* is this Ipv4 or IPv6 peering? */
        let ipver = Self::vpc_peering_manifest_ip_ver(peer);

        reject_ipv6(nets.iter().copied())?;

        /* build adv prefix list */
        let mut adv_plist = PrefixList::new(
            &vpc.adv_plist(rmanifest.name()),
            ipver,
            Some(vpc.adv_plist_desc(rmanifest.name())),
        );
        let pl_entries = nets.iter().map(|p| {
            PrefixListEntry::new(PrefixListAction::Permit, PrefixListPrefix::Prefix(*p), None)
        });
        adv_plist.add_entries(pl_entries)?;

        /* create adv route-map entry matching on prefix list and setting communities */
        let mut adv_rmape = RouteMapEntry::new(MatchingPolicy::Permit);
        adv_rmape = adv_rmape
            .add_match(RouteMapMatch::Ipv4AddressPrefixList(adv_plist.name.clone()))
            .add_action(RouteMapSetAction::Community(vec![community], true));

        /* set list of prefixes to advertise to VPC */
        self.adv_nets.extend(nets);

        /* register prefix list */
        self.adv_plist.push(adv_plist);

        /* add route-map entry */
        self.adv_rmap.add_entry(None, adv_rmape)?;

        debug!(
            "Built config for VPC {}, peering {}",
            vpc.name(),
            peer.name()
        );
        Ok(())
    }

    /// Build the routing config for a VPC
    fn build_routing_config_vpc(
        &mut self,
        gwname: &GatewayName,
        vpc: &ValidatedVpc,
        grouptable: &GwGroupTable,
        commtable: &PriorityCommunityTable,
    ) -> ConfigResult {
        for peer in vpc.peerings().iter() {
            self.build_routing_config_vpc_peering(vpc, peer, gwname, grouptable, commtable)?;
        }
        Ok(())
    }
}

/// Build BGP config for a VPC VRF (bmp is applied elsewhere)
fn vpc_vrf_bgp_config(vpc: &ValidatedVpc, asn: u32, router_id: Option<Ipv4Addr>) -> BgpConfig {
    let mut bgp = BgpConfig::new(asn).set_vrf_name(vpc.vrf_name());
    if let Some(router_id) = router_id {
        bgp.set_router_id(router_id);
    }
    bgp.set_bgp_options(vpc_bgp_options());
    bgp
}

/// Build VRF config for a VPC
fn vpc_vrf_config(vpc: &ValidatedVpc) -> Result<VrfConfig, ConfigError> {
    debug!("Building VRF config for vpc '{}'", vpc.name());
    /* build vrf config */
    let mut vrf_cfg = VrfConfig::new(&vpc.vrf_name(), Some(vpc.vni()), false)
        .set_vpc_id(vpc.id().clone())
        .set_vpcname(vpc.name());

    // Here we set the table-id for the VRF. This is the table-id that will be used to create a VRF net device.
    // Table ids should be unique per VRF. We could track them and pick unused ones. Alternatively, we need
    // a 1:1 mapping to VNIs which are guaranteed to be unique. The easiest is to let table ids match the Vni,
    // except for Vnis that could match reserved table ids such as 253-255
    let table_id = match vpc.vni().as_u32() {
        253_u32 => Vni::MAX + 1, // local
        254_u32 => Vni::MAX + 2, // main
        255_u32 => Vni::MAX + 3, // default
        _ => vpc.vni().as_u32(),
    };
    let table_id = RouteTableId::try_from(table_id).map_err(|_| {
        let emsg = format!(
            "Could not create RouteTableId from {table_id} for VPC {}",
            vpc.name()
        );
        error!(emsg);
        ConfigError::InternalFailure(emsg)
    })?;

    vrf_cfg = vrf_cfg.set_table_id(table_id);
    Ok(vrf_cfg)
}

fn vpc_bgp_af_ipv4_unicast(vpc_rconf: &VpcRoutingConfigIpv4) -> AfIpv4Ucast {
    let mut af = AfIpv4Ucast::new();
    if IMPORT_VRFS {
        af.set_vrf_imports(vpc_rconf.vrf_imports.clone());
    }
    af.add_networks(vpc_rconf.adv_nets.clone());
    af
}

fn build_vpc_internal_config(
    vpc: &ValidatedVpc,
    asn: u32,
    router_id: Option<Ipv4Addr>,
    internal: &mut InternalConfig,
) -> ConfigResult {
    debug!("Building internal config for vpc '{}'", vpc.name());

    /* build VRF config */
    let mut vrf_cfg = vpc_vrf_config(vpc)?;

    /* build bgp config */
    let mut bgp = vpc_vrf_bgp_config(vpc, asn, router_id);

    if vpc.num_peerings() > 0 {
        let mut vpc_rconfig = VpcRoutingConfigIpv4::new(vpc); // fixme build from scratch / no mut
        vpc_rconfig.build_routing_config_vpc(
            &internal.gwname,
            vpc,
            &internal.gwgrouptable,
            &internal.commtable,
        )?;
        bgp.set_af_ipv4unicast(vpc_bgp_af_ipv4_unicast(&vpc_rconfig));
        bgp.set_af_l2vpn_evpn(vpc_bgp_af_l2vpn_evpn(vpc));

        if IMPORT_VRFS {
            internal.add_route_map(vpc_rconfig.import_rmap.clone());
            internal.add_prefix_lists(vpc_rconfig.import_plists.clone());
        }

        internal.add_route_map(vpc_rconfig.adv_rmap.clone());
        internal.add_prefix_lists(vpc_rconfig.adv_plist.clone());
        vrf_cfg.add_static_routes(vpc_rconfig.sroutes.clone());
    }

    /* set bgp config */
    vrf_cfg.set_bgp(bgp);
    internal.add_vrf_config(vrf_cfg)?;
    Ok(())
}

fn build_internal_overlay_config(
    overlay: &ValidatedOverlay,
    asn: u32,
    router_id: Option<Ipv4Addr>,
    internal: &mut InternalConfig,
) -> ConfigResult {
    debug!(
        "Building overlay config ({} VPCs)",
        overlay.vpc_table().len()
    );

    /* Vpcs and peerings */
    for vpc in overlay.vpc_table().values() {
        build_vpc_internal_config(vpc, asn, router_id, internal)?;
    }
    Ok(())
}

pub(crate) const EVPN_RMAP_NO_ADV_COMM: &str = "EVPN-ROUTE-MAP-NO-ADV-COMM";

/// Create a route-map that adds community "no-advertise" to all routes
fn route_map_add_noadv_comm() -> RouteMap {
    let mut rmap = RouteMap::new(EVPN_RMAP_NO_ADV_COMM);
    let entry = RouteMapEntry::new(MatchingPolicy::Permit).add_action(
        RouteMapSetAction::Community(vec![Community::NoAdvertise], true),
    );
    rmap.add_entry(Some(1), entry)
        .unwrap_or_else(|_| unreachable!());
    rmap
}

fn ifname(name: &str) -> Result<InterfaceName, ConfigError> {
    InterfaceName::try_from(name).map_err(|e| ConfigError::InternalFailure(e.to_string()))
}

fn build_underlay_interface_config(underlay: &Underlay, vrf: &mut VrfConfig) -> ConfigResult {
    // loopback always declared
    let mut lo = InterfaceConfig::new(ifname("lo")?, InterfaceType::Loopback);

    // loopback gets vtep address
    if let Some(vtep) = &underlay.vtep {
        let vtep_ip = InterfaceAddress::host(vtep.address);
        lo = lo.add_address(vtep_ip);
    }
    vrf.add_interface_config(lo);

    // ethernet interfaces on default vrf
    for spec in &underlay.interfaces {
        let mut iface = InterfaceConfig::new(spec.ifname.clone(), InterfaceType::Ethernet);
        for address in &spec.addresses {
            iface = iface.add_address(*address);
        }
        if let Some(mtu) = spec.mtu {
            iface = iface.set_mtu(mtu);
        }
        if let Some(pci) = &spec.pci {
            iface = iface.set_pci(pci.clone());
        }
        vrf.add_interface_config(iface);
    }
    Ok(())
}

/// Build the default VRF from the underlay and add it to the internal config.
/// This includes the BGP configuration and BMP (if given) and the interfaces and vtep.
/// With no underlay (blank config), the default VRF is empty.
fn build_underlay_config(
    external: &ValidatedExternalConfig,
    bmp: Option<BmpOptions>,
    internal: &mut InternalConfig,
) -> ConfigResult {
    // create default VRF. Nothing else needs to be created without underlay.
    let mut vrf = VrfConfig::new("default", None, true);
    let Some(underlay) = external.underlay() else {
        return internal.add_vrf_config(vrf);
    };

    // add interfaces to default VRF
    build_underlay_interface_config(underlay, &mut vrf)?;

    // BGP underlay: IPv4 unicast AF config
    let mut af_ipv4unicast = AfIpv4Ucast::new();
    if let Some(vtep) = &underlay.vtep {
        // advertise loopback / vtep address
        af_ipv4unicast.add_network(Prefix::from(vtep.address.inner()));
    }

    // BGP underlay: L2VPN EVPN AF config
    let af_l2vpnevpn = AfL2vpnEvpn::new()
        .set_adv_all_vni(true)
        .set_adv_default_gw(true)
        .set_adv_svi_ip(true)
        .set_adv_ipv4_unicast(true)
        .set_adv_ipv6_unicast(false)
        .set_default_originate_ipv4(false)
        .set_default_originate_ipv6(false);

    // BGP underlay instance
    let mut bgp = BgpConfig::new(underlay.asn);
    bgp.set_router_id(underlay.router_id);
    bgp.set_af_ipv4unicast(af_ipv4unicast);
    bgp.set_af_l2vpn_evpn(af_l2vpnevpn);

    // BGP neighbors
    for spec in &underlay.bgp_neighbors {
        let mut neighbor = match &spec.ntype {
            BgpNeighType::Host(address) => BgpNeighbor::new_host(*address),
            BgpNeighType::Interface(ifname) => BgpNeighbor::new_interface(ifname.clone()),
            BgpNeighType::PeerGroup(group) => BgpNeighbor::new_peer_group(group),
        }
        .set_remote_as(spec.asn)
        .set_update_source(spec.update_source.clone())
        .set_bfd(underlay.fabric_bfd);

        neighbor.update_capabilities(BgpNeighCapabilities::default());
        neighbor.update_send_community(NeighSendCommunities::Both);
        neighbor.ipv4_unicast_activate(BgpNeighAF::default());
        neighbor.ipv6_unicast_activate(BgpNeighAF::default());
        neighbor.l2vpn_evpn_activate(BgpNeighAF::with_rmap_in(EVPN_RMAP_NO_ADV_COMM));

        // add a BFD peer config if BFD is enabled
        if let Some(bfd_peer) = BfdPeer::from_neigh(&neighbor) {
            internal.add_bfd_peer(bfd_peer);
        }

        // add neighbor to bgp object
        bgp.add_neighbor(neighbor);
    }

    // Set BMP, with a view of every VPC VRF
    if let Some(mut bmp) = bmp {
        for vpc in external.overlay().vpc_table().values() {
            bmp.push_import_vrf_view(vpc.vrf_name());
        }
        bgp.set_bmp_options(bmp);
    }

    // route-map to add "no-advertise" community to the EVPN routes learnt from underlay neighbors
    internal
        .rmap_table
        .add_route_map(route_map_add_noadv_comm());

    // add BGP object to vrf
    vrf.set_bgp(bgp);

    // add vrf to internal config
    internal.add_vrf_config(vrf)
}

/// Public entry — build with BMP (global options injected into default VRF and import views)
pub fn build_internal_config(
    config: &ValidatedGwConfig,
    bmp: Option<BmpOptions>,
) -> Result<InternalConfig, ConfigError> {
    let genid = config.genid();

    debug!("Building internal config for gen {genid}");

    let external = config.external();
    let mut internal = InternalConfig::new(external.gwname(), external.device().clone());

    // Build underlay config and add to internal config
    build_underlay_config(external, bmp, &mut internal)?;

    // set vtep, gateway groups and community table
    internal.vtep = external.vtep().cloned();
    internal.gwgrouptable = external.gwgroups().clone();
    internal.commtable = external.communities().clone();

    // Build overlay config
    if let Some(underlay) = external.underlay() {
        if !external.overlay().vpc_table().is_empty() {
            build_internal_overlay_config(
                external.overlay(),
                underlay.asn,
                Some(underlay.router_id),
                &mut internal,
            )?;
        } else {
            debug!("The configuration does not specify any VPCs...");
        }
    }
    debug!("Successfully built internal config for genid {genid}");
    Ok(internal)
}

#[cfg(test)]
mod chain_properties {
    use super::*;
    use config::{ExternalConfig, GenId};
    use k8s_intf::bolero::AddressFamily;

    /// How many cases a run needs before a health check may assert on a rate.
    ///
    /// Under miri and under qemu a property gets a handful of cases, so a fraction of
    /// them says nothing and a threshold on it is pure flake.
    // Instrumented and emulated runs cannot clear this, deliberately.
    //
    // 200 was a plain count, and a plain count is the one shape that lets a
    // coverage run through: emulation buys a handful of cases and closes the gate
    // on its own, but instrumentation buys a couple of hundred, which *clears*
    // 200 and then asserts a rate computed from almost nothing. The gate is
    // supposed to make the property skip; a bare count makes it lie. Same
    // reasoning, and the same shape, as `mgmt::tests::mgmt::ENOUGH_CASES`.
    //
    // Half the range rather than `usize::MAX`, which clippy reads as an absurd
    // comparison and rejects at the call sites.
    const ENOUGH_CASES: usize = if cfg!(instrumented) || cfg!(emulated) || cfg!(sanitized) {
        usize::MAX / 2
    } else {
        200
    };
    use k8s_intf::bolero::crd::{GatewayAgentBuilder, GatewayAgents};
    use k8s_intf::gateway_agent_crd::GatewayAgent;
    use routing::Render;
    use std::collections::BTreeSet;

    fn ipv4_agents() -> GatewayAgents {
        GatewayAgentBuilder::new()
            .families(vec![AddressFamily::V4])
            .build()
    }

    fn chain(agent: &GatewayAgent) -> Option<(GenId, ValidatedGwConfig, InternalConfig)> {
        let external = ExternalConfig::try_from(agent)
            .unwrap_or_else(|e| panic!("a schema-legal CRD did not convert: {e}"));
        let validated = external.validate().ok()?;
        let genid = validated.genid();
        let internal = build(&validated);
        Some((genid, validated, internal))
    }

    /// Build, without treating any failure as a skip.
    ///
    /// This used to fold `ConfigError::Unsupported` into a `None` that each caller
    /// quietly returned on. It stood ready to turn a real "the validator accepted what
    /// the builder refuses" defect into an invisible skip, and nothing counted how often
    /// it was taken. There is no such defect to hide any more -- validation refuses an
    /// IPv6 peering itself -- but that is a reason to state the invariant, not to keep
    /// a skip that would swallow the next one.
    fn build(validated: &ValidatedGwConfig) -> InternalConfig {
        build_internal_config(validated, None).unwrap_or_else(|e| {
            panic!("a validated configuration would not build: {e}\n{validated:#?}")
        })
    }

    /// Assert every prefix a peering advertises survives into the rendered configuration,
    /// and report how many there were.
    ///
    /// This is the only check here that depends on the per-peering half of the build
    /// having run. Without it that half can return early and every other assertion in
    /// this module still holds, because they all read the per-vpc and underlay half.
    ///
    /// Only peerings this gateway actually handles count. `build_routing_config` renders
    /// a peer when the gateway is a member of the group the peering names and a community
    /// exists for its rank in that group; a peering failing either is legitimately absent
    /// from the output, and demanding its prefixes would be asserting a bug into place.
    ///
    /// The prefixes come from the validated configuration rather than the CRD, because
    /// validation collapses and normalises them and the collapsed form is what renders.
    fn advertised_prefixes_reach(validated: &ValidatedGwConfig, text: &str) -> usize {
        let external = validated.external();
        let (gwname, groups, communities) = (
            external.gwname(),
            external.gwgroups(),
            external.communities(),
        );
        let mut count = 0;
        for vpc in external.overlay().vpc_table().values() {
            for peering in vpc.peerings().iter() {
                let handled = groups
                    .get_group_member_rank(peering.gwgroup(), gwname)
                    .is_some_and(|rank| communities.get_community(rank).is_some());
                if !handled {
                    continue;
                }
                for expose in peering.remote().valexp() {
                    for prefix in expose.adv_prefixes() {
                        count += 1;
                        assert!(
                            text.contains(&prefix.to_string()),
                            "{prefix} is advertised by a peering this gateway handles but never \
                             reaches the rendered config"
                        );
                    }
                }
            }
        }
        count
    }

    #[test]
    fn whatever_validates_builds_and_renders() {
        use concurrency::process_global::atomic::{AtomicUsize, Ordering};
        static SEEN: AtomicUsize = AtomicUsize::new(0);
        static ADVERTISED: AtomicUsize = AtomicUsize::new(0);

        bolero::check!()
            .with_generator(ipv4_agents())
            .for_each(|agent| {
                SEEN.fetch_add(1, Ordering::Relaxed);
                let Some((genid, validated, internal)) = chain(agent) else {
                    return;
                };
                let text = internal.render(&genid).to_string();
                assert!(
                    text.contains(&format!("! config for gen {genid}")),
                    "the rendered config does not say which generation it is for"
                );
                ADVERTISED.fetch_add(
                    advertised_prefixes_reach(&validated, &text),
                    Ordering::Relaxed,
                );
            });

        let seen = SEEN.load(Ordering::Relaxed);
        let advertised = ADVERTISED.load(Ordering::Relaxed);
        println!("{advertised} advertised prefixes checked across {seen} configurations");
        if seen > ENOUGH_CASES {
            assert!(
                advertised > 0,
                "no configuration advertised anything, so the per-peering half of the build \
                 was never checked"
            );
        }
    }

    #[test]
    fn every_vpc_gets_a_vrf_and_no_more() {
        bolero::check!()
            .with_generator(ipv4_agents())
            .for_each(|agent| {
                let external = ExternalConfig::try_from(agent)
                    .unwrap_or_else(|e| panic!("a schema-legal CRD did not convert: {e}"));
                let Ok(validated) = external.validate() else {
                    return;
                };
                let internal = build(&validated);

                let wanted: BTreeSet<u32> = validated
                    .external()
                    .overlay()
                    .vpc_table()
                    .values()
                    .map(|vpc| vpc.vni().as_u32())
                    .collect();
                let built: BTreeSet<u32> = internal
                    .vrfs
                    .iter_by_name()
                    .filter_map(|vrf| vrf.vni.map(|vni| vni.as_u32()))
                    .collect();
                assert_eq!(built, wanted, "vrfs do not match the vpcs they come from");

                // Matching the set of vnis leaves almost everything about a vrf unchecked:
                // two vrfs sharing a vni collapse into one element, and name, description,
                // vpc id and table id are never looked at. Pointing every vrf at the wrong
                // kernel routing table passed this.
                let mut table_ids = BTreeSet::new();
                for vpc in validated.external().overlay().vpc_table().values() {
                    let vrf = internal
                        .vrfs
                        .iter_by_name()
                        .find(|vrf| vrf.vni == Some(vpc.vni()))
                        .unwrap_or_else(|| panic!("no vrf carries the vni of {}", vpc.name()));

                    assert_eq!(vrf.name, vpc.vrf_name(), "vrf name");
                    assert_eq!(vrf.vpc_id.as_ref(), Some(vpc.id()), "vrf vpc id");
                    assert_eq!(vrf.vpcname.as_deref(), Some(vpc.name()), "vpc name");

                    // A vrf's route table is the vpc's vni, so that an operator can reach
                    // it by the number they already know. The exception is a vni that
                    // collides with a table id the kernel reserves, which is moved above
                    // the vni space instead.
                    let tableid = vrf
                        .tableid
                        .unwrap_or_else(|| panic!("the vrf for {} has no route table", vpc.name()));
                    let vni = vpc.vni().as_u32();
                    let expected = match vni {
                        253..=255 => Vni::MAX + (vni - 252),
                        _ => vni,
                    };
                    assert_eq!(
                        u32::from(tableid),
                        expected,
                        "the vrf for {} points at the wrong route table",
                        vpc.name()
                    );
                    assert!(
                        !matches!(u32::from(tableid), 253..=255),
                        "the vrf for {} claims a route table the kernel reserves",
                        vpc.name()
                    );
                    assert!(
                        table_ids.insert(tableid),
                        "two vrfs share route table {tableid:?}, so one of them will not exist"
                    );
                }
            });
    }

    #[test]
    fn the_properties_are_not_vacuous() {
        use concurrency::process_global::atomic::{AtomicUsize, Ordering};
        static SEEN: AtomicUsize = AtomicUsize::new(0);
        static VALIDATED: AtomicUsize = AtomicUsize::new(0);
        static VPCS: AtomicUsize = AtomicUsize::new(0);
        static PEERINGS: AtomicUsize = AtomicUsize::new(0);
        static ACLS: AtomicUsize = AtomicUsize::new(0);

        bolero::check!()
            .with_generator(ipv4_agents())
            .for_each(|agent| {
                SEEN.fetch_add(1, Ordering::Relaxed);
                let external = ExternalConfig::try_from(agent)
                    .unwrap_or_else(|e| panic!("a schema-legal CRD did not convert: {e}"));
                if let Ok(validated) = external.validate() {
                    VALIDATED.fetch_add(1, Ordering::Relaxed);
                    let table = validated.external().overlay().vpc_table();
                    VPCS.fetch_add(table.len(), Ordering::Relaxed);
                    PEERINGS.fetch_add(
                        table
                            .values()
                            .map(|vpc| vpc.peerings().len())
                            .sum::<usize>(),
                        Ordering::Relaxed,
                    );
                    ACLS.fetch_add(
                        table
                            .values()
                            .flat_map(|vpc| vpc.peerings())
                            .filter(|peering| peering.acl().is_some())
                            .count(),
                        Ordering::Relaxed,
                    );
                }
            });

        let seen = SEEN.load(Ordering::Relaxed);
        let validated = VALIDATED.load(Ordering::Relaxed);
        let vpcs = VPCS.load(Ordering::Relaxed);
        let peerings = PEERINGS.load(Ordering::Relaxed);
        let acls = ACLS.load(Ordering::Relaxed);
        println!(
            "{validated}/{seen} validated, carrying {vpcs} vpcs, {peerings} peerings, {acls} acls"
        );
        assert!(seen > 0, "no configurations were generated");
        // Everything past this point is a rate, and a rate needs a sample behind it.
        // Under miri and under qemu this property gets a handful of cases, where these
        // thresholds measure nothing and are pure flake. The counts above still print, and
        // coverage data is the thing to watch when the sample is this small.
        if seen > ENOUGH_CASES {
            assert!(
                validated * 2 >= seen,
                "only {validated} of {seen} configurations validated: the properties above are \
                 checking much less than they look like they are"
            );
            assert!(vpcs > validated, "validated configurations carry no vpcs");
            assert!(
                peerings > 0,
                "no validated configuration carries a peering, so nothing downstream of \
                 validation has seen the exposes or the NAT"
            );
            // Measured near 51%. A gateway with no groups is a legal shape that carries no
            // peering, and so no acl, so this cannot be held near half without narrowing
            // the generator. A quarter is a tripwire for acls vanishing altogether.
            assert!(
                acls * 4 >= validated,
                "only {acls} of {validated} validated configurations carry an ACL: most generated \
                 ACLs are being refused for something other than what they say"
            );
        }
    }

    #[test]
    fn the_chain_is_deterministic() {
        bolero::check!()
            .with_generator(ipv4_agents())
            .for_each(|agent| {
                let Some((genid, _, once)) = chain(agent) else {
                    return;
                };
                let (_, _, twice) = chain(agent).unwrap_or_else(|| {
                    panic!("the same CRD validated once and not the second time")
                });
                assert_eq!(
                    once.render(&genid).to_string(),
                    twice.render(&genid).to_string(),
                    "the configuration chain is not deterministic"
                );
            });
    }
}
