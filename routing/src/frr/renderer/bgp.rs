// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

use crate::frr::renderer::builder::{ConfigBuilder, MARKER, Render, Rendered};
use config::internal::routing::bgp::BgpConfig;
use config::internal::routing::bgp::BgpNeighType;
use config::internal::routing::bgp::BgpNeighbor;
use config::internal::routing::bgp::BgpOptions;
use config::internal::routing::bgp::BgpUpdateSource;
use config::internal::routing::bgp::NeighSendCommunities;
use config::internal::routing::bgp::Redistribute;
use config::internal::routing::bgp::VrfImports;
use config::internal::routing::bgp::{AfIpv4Ucast, AfIpv6Ucast, AfL2vpnEvpn};
use config::internal::routing::bgp::{BgpNeighCapabilities, Protocol};
use config::internal::routing::bmp::{BmpOptions, BmpSource};

/* impl Display */
impl Rendered for BgpNeighType {
    /// The name FRR keys this neighbor by: an address for a numbered peer, the
    /// group name for a peer group, and the interface name for an unnumbered
    /// peer. Every per-neighbor line uses it, both under `router bgp` and in the
    /// `neighbor <name> activate` lines of each address family.
    fn rendered(&self) -> String {
        match self {
            BgpNeighType::Host(address) => address.to_string(),
            BgpNeighType::PeerGroup(group) => group.clone(),
            BgpNeighType::Interface(ifname) => ifname.to_string(),
        }
    }
}
impl Rendered for BgpUpdateSource {
    fn rendered(&self) -> String {
        match self {
            BgpUpdateSource::Address(address) => address.to_string(),
            BgpUpdateSource::Interface(ifname) => ifname.clone(),
        }
    }
}
impl Rendered for NeighSendCommunities {
    fn rendered(&self) -> String {
        match self {
            NeighSendCommunities::All => "all".to_string(),
            NeighSendCommunities::Both => "both".to_string(),
            NeighSendCommunities::Extended => "extended".to_string(),
            NeighSendCommunities::Large => "large".to_string(),
            NeighSendCommunities::Standard => "standard".to_string(),
        }
    }
}
impl Rendered for Protocol {
    fn rendered(&self) -> String {
        match self {
            Protocol::Connected => "connected".to_string(),
            Protocol::Local => "local".to_string(),
            Protocol::Static => "static".to_string(),
            Protocol::ISIS => "isis".to_string(),
            Protocol::OSPF => "ospf".to_string(),
        }
    }
}

#[allow(clippy::ignored_unit_patterns)]
#[allow(clippy::format_push_string)]
impl Render for BmpOptions {
    type Context = ();
    type Output = ConfigBuilder;
    fn render(&self, _: &Self::Context) -> Self::Output {
        let mut cfg = ConfigBuilder::new();
        cfg += MARKER;
        cfg += format!("bmp targets {}", self.target_name);

        // connect line (FRR: `bmp connect HOST port <PORT> [min-retry ... max-retry ...] [source-interface IFNAME]`)
        let mut connect = format!(
            " bmp connect {} port {}",
            self.connect_host,
            self.port.as_u16()
        );
        if let (Some(minr), Some(maxr)) = (self.min_retry, self.max_retry) {
            connect.push_str(&format!(
                " min-retry {} max-retry {}",
                minr.as_millis(),
                maxr.as_millis()
            ));
        }
        if let Some(BmpSource::Interface(ifn)) = &self.source {
            connect.push_str(&format!(" source-interface {ifn} "));
        }
        cfg += connect;

        // mirror
        if self.mirror {
            cfg += " bmp mirror";
        }

        // monitors
        if self.monitor_ipv4_pre {
            cfg += " bmp monitor ipv4 unicast pre-policy";
        }
        if self.monitor_ipv4_post {
            cfg += " bmp monitor ipv4 unicast post-policy";
        }
        if self.monitor_ipv6_pre {
            cfg += " bmp monitor ipv6 unicast pre-policy";
        }
        if self.monitor_ipv6_post {
            cfg += " bmp monitor ipv6 unicast post-policy";
        }

        // stats (FRR: `bmp stats interval <ms>`)
        cfg += format!(" bmp stats interval {}", self.stats_interval.as_millis());

        // import-vrf-view lines (rendered only under default VRF)
        for vrf in &self.import_vrf_views {
            cfg += format!(" bmp import-vrf-view {vrf}");
        }

        cfg += "exit";
        cfg += MARKER;
        cfg
    }
}

/* utils to render BGP neighbor configs */

/// Render the line that defines a neighbor, which every other `neighbor <name>
/// ...` line then refines. One of:
///
/// ```text
///  neighbor SPINES peer-group
///  neighbor 172.30.128.22 remote-as 65100
///  neighbor 172.30.128.22 peer-group SPINES
///  neighbor enp2s1np0 interface remote-as 65100
/// ```
///
/// The `interface` keyword marks an unnumbered peer and must sit between the
/// name and the `remote-as`/`peer-group` clause, which is why this cannot be
/// built from the same string as the other per-neighbor lines.
///
/// # Panics
///
/// Panics if a neighbor that is not a peer group has neither a peer group nor a
/// remote ASN.
fn bgp_neigh_minimal(neigh: &BgpNeighbor) -> String {
    let mut out = match neigh.ntype() {
        BgpNeighType::PeerGroup(group) => {
            let mut out = format!(" neighbor {group} peer-group");
            // remote-as is optional for peer-groups, but goes on separate line
            if let Some(asn) = neigh.remote_as {
                out += format!("\n neighbor {group} remote-as {asn}").as_str();
            }
            return out;
        }
        BgpNeighType::Host(address) => {
            format!(" neighbor {address}")
        }
        BgpNeighType::Interface(ifname) => {
            format!(" neighbor {ifname} interface")
        }
    };

    if let Some(peer_group) = &neigh.peer_group {
        out += format!(" peer-group {peer_group}").as_str();
    } else if let Some(remote_as) = neigh.remote_as {
        out += format!(" remote-as {remote_as}").as_str();
    } else {
        panic!("Missing peer-group or ASN");
    }
    out
}
#[allow(clippy::option_map_unit_fn)]
fn bgp_neigh_options(neigh: &BgpNeighbor, prefix: &str) -> ConfigBuilder {
    let mut cfg = ConfigBuilder::new();

    /* description */
    neigh
        .description
        .as_ref()
        .map(|d| cfg += format!(" {prefix} description {d}"));

    /* update source */
    neigh
        .update_source
        .as_ref()
        .map(|source| cfg += format!(" {} update-source {}", prefix, source.rendered()));

    /* route-map in */
    neigh
        .route_map_in
        .as_ref()
        .map(|rmap| cfg += format!(" {prefix} route-map {rmap} in"));

    /* route-map out */
    neigh
        .route_map_out
        .as_ref()
        .map(|rmap| cfg += format!(" {prefix} route-map {rmap} out"));

    /* weight */
    neigh
        .weight
        .as_ref()
        .map(|weight| cfg += format!(" {prefix} weight {weight}"));

    /* send communities */
    neigh
        .send_community
        .as_ref()
        .map(|com| cfg += format!(" {} send-community {}", prefix, com.rendered()));

    /* ebgp multihop */
    neigh
        .ebgp_multihop
        .as_ref()
        .map(|max_hops| cfg += format!(" {prefix} ebgp-multihop {max_hops}"));

    /* ttl security */
    neigh
        .ttl_sec_hops
        .as_ref()
        .map(|hops| cfg += format!(" {prefix} ttl-security hops {hops}"));

    /* advertisement interval */
    neigh
        .advertisement_interval
        .as_ref()
        .map(|interval| cfg += format!(" {prefix} advertisement-interval {interval}"));

    /* connect timer */
    neigh
        .timer_connect
        .as_ref()
        .map(|timer| cfg += format!(" {prefix} timers connect {timer}"));

    /* delay-open timer */
    neigh
        .timer_delay_open
        .as_ref()
        .map(|timer| cfg += format!(" {prefix} timers delayopen {timer}"));

    /* max prefixes in */
    neigh
        .maximum_prefix
        .as_ref()
        .map(|num| cfg += format!(" {prefix} maximum-prefix {num}"));

    /* max prefixes out */
    neigh
        .maximum_prefix_out
        .as_ref()
        .map(|num| cfg += format!(" {prefix} maximum-prefix-out {num}"));

    /* TCP MSS  */
    neigh
        .tcp_mss
        .as_ref()
        .map(|mss| cfg += format!(" {prefix} tcp-mss {mss}"));

    cfg
}
fn bgp_neigh_bool_switches(neigh: &BgpNeighbor, prefix: &str) -> ConfigBuilder {
    let mut cfg = ConfigBuilder::new();

    /* passive */
    if neigh.passive {
        cfg += format!(" {prefix} passive");
    }

    /* as override */
    if neigh.as_override {
        cfg += format!(" {prefix} as-override");
    }

    /* strict-capability-match */
    if neigh.strict_capability_match {
        cfg += format!(" {prefix} strict-capability-match");
    }
    /* strict-capability-match */
    if neigh.dont_capability_negotiate {
        cfg += format!(" {prefix} dont-capability-negotiate");
    }

    /* allow as in */
    if neigh.allow_as_in {
        if let Some(max) = neigh.allow_as_in_max {
            cfg += format!(" {prefix} allowas-in {max}");
        } else {
            cfg += format!(" {prefix} allowas-in");
        }
    }

    /* extended link bw */
    if neigh.extended_link_bandwidth {
        cfg += format!(" {prefix} extended-link-bandwidth");
    }

    /* extended link bw */
    if neigh.next_hop_self {
        cfg += format!(" {prefix} next-hop-self");
    }

    /* extended link bw */
    if neigh.remove_private_as {
        cfg += format!(" {prefix} remove-private-AS");
    }

    /* extended link bw */
    if neigh.rr_client {
        cfg += format!(" {prefix} route-reflector-client");
    }

    /* default originate */
    if neigh.default_originate {
        cfg += format!(" {prefix} default-originate");
    }

    /* bfd */
    if neigh.bfd {
        cfg += format!(" {prefix} bfd");
    }
    cfg
}
fn bgp_neigh_capabilities(capa: &BgpNeighCapabilities, prefix: &str) -> ConfigBuilder {
    let mut cfg = ConfigBuilder::new();
    if capa.dynamic {
        cfg += format!(" {prefix} capability dynamic");
    }
    if capa.ext_nhop {
        cfg += format!(" {prefix} capability extended-nexthop");
    }
    if capa.fqdn {
        cfg += format!(" {prefix} capability fqdn");
    }
    if capa.software_ver {
        cfg += format!(" {prefix} capability software-version");
    }
    cfg
}

/* impl Render */
impl Render for Redistribute {
    type Context = ();
    type Output = ConfigBuilder;
    fn render(&self, (): &Self::Context) -> Self::Output {
        let mut redist = format!(" redistribute {}", self.protocol.rendered());
        if let Some(metric) = self.metric {
            redist += format!(" metric {metric}").as_str();
        }
        if let Some(rmap) = &self.rmap {
            redist += format!(" route-map {rmap}").as_str();
        }
        ConfigBuilder::from_string(redist)
    }
}
impl Render for VrfImports {
    type Context = ();
    type Output = ConfigBuilder;
    #[allow(clippy::option_map_unit_fn)]
    fn render(&self, (): &Self::Context) -> ConfigBuilder {
        let mut cfg = ConfigBuilder::new();
        self.routemap
            .as_ref()
            .map(|rmap| cfg += format!(" import vrf route-map {rmap}"));
        self.from_vrf
            .iter()
            .for_each(|vrf| cfg += format!(" import vrf {vrf}"));
        cfg
    }
}
impl Render for AfIpv4Ucast {
    type Context = BgpConfig;
    type Output = ConfigBuilder;
    #[allow(clippy::option_map_unit_fn)]
    fn render(&self, bgp: &BgpConfig) -> ConfigBuilder {
        let mut cfg = ConfigBuilder::new();
        cfg += MARKER;
        cfg += "address-family ipv4 unicast";

        /* activate neighbors in AF */
        bgp.neighbors
            .iter()
            .filter(|neigh| neigh.ipv4_unicast.is_some())
            .for_each(|neigh| {
                cfg += format!(" neighbor {} activate", neigh.ntype().rendered());
                if let Some(rmap) = neigh.ipv4_unicast_rmap_in() {
                    cfg += format!(" neighbor {} route-map {rmap} in", neigh.ntype().rendered());
                }
                if let Some(rmap) = neigh.ipv4_unicast_rmap_out() {
                    cfg += format!(
                        " neighbor {} route-map {rmap} out",
                        neigh.ntype().rendered()
                    );
                }
            });

        /* redistribution */
        self.redistribute
            .iter()
            .for_each(|redist| cfg += redist.render(&()));

        /* networks */
        self.networks
            .iter()
            .filter(|prefix| prefix.is_ipv4())
            .for_each(|prefix| cfg += format!(" network {prefix}"));

        /* VRF imports */
        self.imports
            .as_ref()
            .map(|imports| cfg += imports.render(&()));

        cfg += "exit-address-family";
        cfg += MARKER;
        cfg
    }
}
impl Render for AfIpv6Ucast {
    type Context = BgpConfig;
    type Output = ConfigBuilder;
    #[allow(clippy::option_map_unit_fn)]
    fn render(&self, bgp: &BgpConfig) -> ConfigBuilder {
        let mut cfg = ConfigBuilder::new();
        cfg += MARKER;
        cfg += "address-family ipv6 unicast";

        /* activate neighbors in AF */
        bgp.neighbors
            .iter()
            .filter(|neigh| neigh.ipv6_unicast.is_some())
            .for_each(|neigh| {
                cfg += format!(" neighbor {} activate", neigh.ntype().rendered());
                if let Some(rmap) = neigh.ipv6_unicast_rmap_in() {
                    cfg += format!(" neighbor {} route-map {rmap} in", neigh.ntype().rendered());
                }
                if let Some(rmap) = neigh.ipv6_unicast_rmap_out() {
                    cfg += format!(
                        " neighbor {} route-map {rmap} out",
                        neigh.ntype().rendered()
                    );
                }
            });

        /* redistribution */
        self.redistribute
            .iter()
            .for_each(|redist| cfg += redist.render(&()));

        /* networks */
        self.networks
            .iter()
            .filter(|prefix| prefix.is_ipv6())
            .for_each(|prefix| cfg += format!(" network {prefix}"));

        /* VRF imports */
        self.imports
            .as_ref()
            .map(|imports| cfg += imports.render(&()));

        cfg += "exit-address-family";
        cfg += MARKER;
        cfg
    }
}
impl Render for AfL2vpnEvpn {
    type Context = BgpConfig;
    type Output = ConfigBuilder;
    #[allow(clippy::option_map_unit_fn)]
    fn render(&self, bgp: &BgpConfig) -> ConfigBuilder {
        let mut cfg = ConfigBuilder::new();
        cfg += MARKER;
        cfg += "address-family l2vpn evpn";

        /* activate neighbors in AF */
        bgp.neighbors
            .iter()
            .filter(|neigh| neigh.l2vpn_evpn.is_some())
            .for_each(|neigh| {
                cfg += format!(" neighbor {} activate", neigh.ntype().rendered());
                if let Some(rmap) = neigh.l2vpn_evpn_rmap_in() {
                    cfg += format!(" neighbor {} route-map {rmap} in", neigh.ntype().rendered());
                }
                if let Some(rmap) = neigh.l2vpn_evpn_rmap_out() {
                    cfg += format!(
                        " neighbor {} route-map {rmap} out",
                        neigh.ntype().rendered()
                    );
                }
            });

        if self.adv_all_vni {
            cfg += " advertise-all-vni";
        }
        if self.adv_default_gw {
            cfg += " advertise-default-gw";
        }
        if self.adv_svi_ip {
            cfg += " advertise-svi-ip";
        }
        if self.adv_ipv4_unicast {
            if let Some(rmap) = &self.adv_ipv4_unicast_rmap {
                cfg += format!(" advertise ipv4 unicast route-map {rmap}");
            } else {
                cfg += " advertise ipv4 unicast";
            }
        }
        if self.adv_ipv6_unicast {
            if let Some(rmap) = &self.adv_ipv6_unicast_rmap {
                cfg += format!(" advertise ipv6 unicast route-map {rmap}");
            } else {
                cfg += " advertise ipv6 unicast";
            }
        }
        if self.default_originate_ipv4 {
            cfg += " default-originate ipv4";
        }
        if self.default_originate_ipv6 {
            cfg += " default-originate ipv6";
        }

        cfg += "exit-address-family";
        cfg += MARKER;
        cfg
    }
}
impl Render for BgpNeighbor {
    type Context = ();
    type Output = ConfigBuilder;
    fn render(&self, (): &Self::Context) -> ConfigBuilder {
        let mut cfg = ConfigBuilder::new();
        let neigh_name = self.ntype().rendered();
        cfg += bgp_neigh_minimal(self);
        let neigh_prefix = format!("neighbor {neigh_name}");

        cfg += bgp_neigh_capabilities(&self.capabilities, &neigh_prefix);
        cfg += bgp_neigh_options(self, &neigh_prefix);
        cfg += bgp_neigh_bool_switches(self, &neigh_prefix);
        cfg
    }
}
impl Render for BgpOptions {
    type Context = ();
    type Output = ConfigBuilder;
    #[allow(clippy::option_map_unit_fn)]
    fn render(&self, (): &Self::Context) -> ConfigBuilder {
        let mut cfg = ConfigBuilder::new();
        if !self.network_import_check {
            cfg += " no bgp network import-check";
        }
        if !self.ebgp_requires_policy {
            cfg += " no bgp ebgp-requires-policy";
        }
        if !self.bgp_default_unicast {
            cfg += " no bgp default ipv4-unicast";
        }
        if self.supress_fib_pending {
            cfg += " bgp suppress-fib-pending";
        }
        if !self.supress_duplicates {
            cfg += " no bgp suppress-duplicates";
        }
        if self.always_compare_med {
            cfg += " bgp always-compare-med";
        }
        if self.bestpath_aspath_relax {
            cfg += " bgp bestpath as-path multipath-relax";
        }
        if !self.fast_external_failover {
            cfg += " no bgp fast-external-failover";
        }

        self.minimum_holdtime
            .as_ref()
            .map(|time| cfg += format!(" bgp minimum-holdtime {time}"));

        self.listen_range
            .as_ref()
            .map(|(prefix, group)| cfg += format!(" bgp listen range {prefix} peer-group {group}"));

        self.listen_limit
            .as_ref()
            .map(|limit| cfg += format!(" bgp listen limit {limit}"));

        cfg
    }
}
impl Render for BgpConfig {
    type Context = ();
    type Output = ConfigBuilder;
    #[allow(clippy::option_map_unit_fn)]
    fn render(&self, (): &Self::Context) -> ConfigBuilder {
        let mut config = ConfigBuilder::new();

        /* main heading */
        let mut heading = format!("router bgp {}", self.asn);
        if let Some(vrf) = &self.vrf {
            heading += format!(" vrf {vrf}").as_str();
        }
        config += heading;

        /* router id */
        if let Some(router_id) = &self.router_id {
            config += format!(" bgp router-id {router_id}");
        }

        /* BGP options: todo */
        config += self.options.render(&());

        /* BGP neighbors */
        self.neighbors.iter().for_each(|n| config += n.render(&()));

        /* Address family ipv4 unicast */
        self.af_ipv4unicast
            .as_ref()
            .map(|evpn| config += evpn.render(self));

        /* Address family ipv6 unicast */
        self.af_ipv6unicast
            .as_ref()
            .map(|evpn| config += evpn.render(self));

        /* Address family l2vpn evpn */
        self.af_l2vpnevpn
            .as_ref()
            .map(|evpn| config += evpn.render(self));

        /* BMP options: only emit under the default VRF (global BGP context) */
        if self.vrf.is_none() {
            if let Some(bmp) = &self.bmp {
                config += bmp.render(&());
            }
        }

        config += "exit";
        config += MARKER;
        config
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub mod tests {
    use super::*;
    use clock::Duration;
    use config::internal::routing::bgp::{
        AfL2vpnEvpn, BgpConfig, BgpNeighAF, BgpNeighbor, NeighSendCommunities, Protocol,
        Redistribute, VrfImports,
    };
    use config::internal::routing::bmp::{BmpOptions, BmpSource};
    use lpm::prefix::Prefix;
    use net::interface::InterfaceName;
    use net::tcp::TcpPort;
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;

    /// An unnumbered neighbor must render as `neighbor <ifname> interface
    /// remote-as <asn>`: the `interface` keyword is what tells FRR to peer over
    /// the interface's IPv6 link-local rather than treating the name as an
    /// address. Every other per-neighbor line keys on the bare interface name,
    /// exactly as it keys on the address for a numbered peer.
    #[test]
    fn test_bgp_render_unnumbered_neighbor() {
        let mut bgp = BgpConfig::new(65000);

        let mut neigh = BgpNeighbor::new_interface(
            InterfaceName::try_from("eth0").expect("bad test interface name"),
        )
        .set_remote_as(65100)
        .set_description("Unnumbered fabric peer")
        .set_bfd(true);
        neigh.ipv4_unicast_activate(BgpNeighAF::default());
        neigh.l2vpn_evpn_activate(BgpNeighAF::with_rmap_in("RM-EVPN-IN"));
        bgp.add_neighbor(neigh);
        bgp.set_af_ipv4unicast(AfIpv4Ucast::new());
        bgp.set_af_l2vpn_evpn(AfL2vpnEvpn::new());

        let rendered = bgp.render(&()).to_string();
        let lines: Vec<&str> = rendered.lines().collect();

        assert!(
            lines.contains(&" neighbor eth0 interface remote-as 65100"),
            "missing unnumbered neighbor line in:\n{rendered}"
        );
        assert!(lines.contains(&" neighbor eth0 description Unnumbered fabric peer"));
        assert!(lines.contains(&" neighbor eth0 bfd"));
        assert!(lines.contains(&" neighbor eth0 activate"));
        assert!(lines.contains(&" neighbor eth0 route-map RM-EVPN-IN in"));
        /* the `interface` keyword belongs on the defining line only */
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains(" interface"))
                .collect::<Vec<_>>(),
            vec![&" neighbor eth0 interface remote-as 65100"],
            "`interface` leaked onto a non-defining line in:\n{rendered}"
        );
        /* unnumbered peers get no update-source: `interface` already binds it */
        assert!(!rendered.contains("update-source"));
    }

    /// A numbered neighbor must keep rendering exactly as before, with no
    /// `interface` keyword.
    #[test]
    fn test_bgp_render_numbered_neighbor_unchanged() {
        let mut bgp = BgpConfig::new(65000);
        bgp.add_neighbor(
            BgpNeighbor::new_host(IpAddr::from_str("172.30.128.1").expect("Bad address"))
                .set_remote_as(65100)
                .set_update_source_interface("eth0"),
        );

        let rendered = bgp.render(&()).to_string();
        let lines: Vec<&str> = rendered.lines().collect();

        assert!(lines.contains(&" neighbor 172.30.128.1 remote-as 65100"));
        assert!(lines.contains(&" neighbor 172.30.128.1 update-source eth0"));
        assert!(
            !rendered.contains("interface remote-as"),
            "numbered peer must not be rendered as unnumbered:\n{rendered}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn test_bgp_render() {
        let mut bgp = BgpConfig::new(65000);
        bgp.set_router_id(Ipv4Addr::from_str("7.0.0.100").expect("Bad address"));

        let options = BgpOptions::new()
            .set_bgp_default_unicast(false)
            .set_ebgp_requires_policy(false)
            .set_network_import_check(false)
            .set_supress_duplicates(true)
            .set_minimum_holdtime(20)
            .set_supress_fib_pending(false)
            .set_listen_range(Prefix::expect_from(("7.0.0.0", 24)), "SPINES".to_owned())
            .set_listen_limit(256);

        bgp.set_bgp_options(options);

        let bmp = BmpOptions::new(
            "bmp1",
            "127.0.0.1",
            TcpPort::try_from(5000).expect("Bad port"),
        )
        .set_retry(Duration::from_secs(1), Duration::from_secs(20))
        .set_stats_interval(Duration::from_mins(1))
        .monitor_ipv4(true, true)
        .monitor_ipv6(false, false);
        let bmp = BmpOptions {
            source: Some(BmpSource::Interface("lo".to_string())),
            ..bmp
        }
        .add_import_vrf_view("VPC-2")
        .add_import_vrf_view("VPC-3");
        bgp.set_bmp_options(bmp);

        let n1 = BgpNeighbor::new_host(IpAddr::from_str("7.0.0.3").expect("Bad address"))
            .set_remote_as(65001)
            .set_description("A neighbor that does not belong to a peer group")
            .set_update_source_address(IpAddr::from_str("7.0.0.3").expect("Bad address"));

        let n2 = BgpNeighbor::new_host(IpAddr::from_str("8.0.0.4").expect("Bad address"))
            .set_peer_group("SPINES")
            .set_description("A neighbor that belongs to peer group SPINES")
            .set_update_source_interface("lo");

        /* a peer group */
        let mut group = BgpNeighbor::new_peer_group("SPINES")
            .set_peer_group("Spines")
            .set_remote_as(65002)
            .set_description("Fabric spine nodes")
            .set_update_source_interface("lo");

        group.ipv4_unicast_activate(BgpNeighAF::default());

        /* neighbor capabilities */
        let capas = BgpNeighCapabilities {
            dynamic: true,
            ext_nhop: true,
            fqdn: true,
            software_ver: true,
        };

        /* a neighbor with lots of tuning */
        let mut full = BgpNeighbor::new_host(IpAddr::from_str("66.66.66.66").expect("Bad address"))
            .set_remote_as(65000)
            .set_capabilities(capas)
            .set_update_source_interface("lo")
            .set_description("A tuned neighbor")
            .set_route_map_in("MY-INBOUND-POLICY")
            .set_route_map_out("MY-OUTBOUND-POLICY")
            .set_weight(2000)
            .set_send_community(NeighSendCommunities::Both)
            .set_ebgp_multihop(10)
            .set_ttl_security(15)
            .set_advertisement_interval(30)
            .set_maximum_prefix(100)
            .set_maximum_prefix_out(10)
            .set_timer_connect(20)
            .set_timer_delay_open(7)
            .set_tcp_mss(4092)
            .set_passive(true)
            .set_as_override(true)
            .set_strict_capability_match(true)
            .set_dont_capability_negotiate(true)
            .set_allow_as_in(true)
            .set_extended_link_bandwidth(true)
            .set_next_hop_self(true)
            .set_remove_private_as(true)
            .set_rr_client(true)
            .set_default_originate(true);

        /* Activate AFs for neighbor */
        full.ipv4_unicast_activate(BgpNeighAF::default());
        full.ipv6_unicast_activate(BgpNeighAF::default());
        full.l2vpn_evpn_activate(BgpNeighAF::default());

        /* add neighs */
        bgp.add_neighbor(n1);
        bgp.add_neighbor(n2);
        bgp.add_neighbor(group);
        bgp.add_neighbor(full);

        /* AF l2vp-2vpn */
        let af_evpn = AfL2vpnEvpn::new()
            .set_adv_all_vni(true)
            .set_adv_default_gw(true)
            .set_adv_svi_ip(true)
            .set_adv_ipv4_unicast(true)
            .set_adv_ipv4_unicast_rmap("Route-map-adv-IPv4".to_string())
            .set_adv_ipv6_unicast(true)
            .set_adv_ipv6_unicast_rmap("Route-map-adv-IPv6".to_string())
            .set_default_originate_ipv4(true)
            .set_default_originate_ipv6(true);
        bgp.set_af_l2vpn_evpn(af_evpn);

        /* AF ipv4 unicast */
        let mut af_ipv4 = AfIpv4Ucast::new();

        /* configure ipv4 vrf imports */
        let mut imports = VrfImports::new().set_routemap("Import-into-vrf-1");
        imports.add_vrf("VPC-2");
        imports.add_vrf("VPC-3");
        imports.add_vrf("VPC-4");
        af_ipv4.set_vrf_imports(imports);

        /* redistribution */
        af_ipv4.redistribute(Redistribute::new(Protocol::Connected, None, None));
        af_ipv4.redistribute(Redistribute::new(
            Protocol::Static,
            Some(1000),
            Some("RM-redist-static".to_owned()),
        ));

        /* add some networks */
        af_ipv4.add_network(Prefix::expect_from("13.13.13.13/32"));
        af_ipv4.add_network(Prefix::expect_from("19.19.19.19/32"));

        /* set the IPv4 unicast config */
        bgp.set_af_ipv4unicast(af_ipv4);

        /* AF ipv6 unicast */
        let mut af_ipv6 = AfIpv6Ucast::new();

        /* configure ipv6 vrf imports */
        let mut imports = VrfImports::new().set_routemap("Import-into-vrf-1-ipv6");
        imports.add_vrf("VPC-2");
        imports.add_vrf("VPC-3");
        imports.add_vrf("VPC-4");

        /* set the imports for IPv6 */
        af_ipv6.set_vrf_imports(imports);

        /* add some network */
        af_ipv6.add_network(Prefix::expect_from("3001:a:b::/80"));

        /* set the IPv6 unicast config */
        bgp.set_af_ipv6unicast(af_ipv6);

        println!("\n{}", bgp.render(&()));
    }
}
