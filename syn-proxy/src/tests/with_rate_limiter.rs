// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Connections through the SYN proxy with the gateway's rate limiter in the pipeline.

use super::*;
use acl::table::Backend;
use config::external::overlay::acl::{AclPattern, AclProtoMatch, AclTcpFlagsMatch};
use config::external::overlay::ratelimit::{
    ColorActions, Meter, MeterProfile, RateLimitRule, RateLimitTables,
};
use config::external::overlay::vpcpeering::VpcExpose;
use config::external::overlay::vpcpeering::contract::{LOCAL_VNI, REMOTE_VNI, overlay_between};
use lpm::prefix::{Prefix, PrefixWithOptionalPorts};
use pipeline::nf_dyn;
use policer::{Profile, Rate};
use rate_limit::{PeeringRules, RateLimitWriter, RateLimiter, RateLimits};
use std::num::{NonZeroU64, NonZeroUsize};

impl Gateway {
    // A gateway with the proxy in auto mode, and a rate limiter enforcing `limits` between the ACL
    // stage and the proxy, as in the gateway's pipeline.
    fn auto_with_rate_limits(limits: &RateLimitWriter<PeeringRules>) -> Self {
        Self::build(
            Some(nf_dyn(RateLimiter::new(limits.reader()))),
            SynProxyMode::Auto,
        )
    }
}

// A rate limiter on the SYNs from the client to the server, with a packet meter that lets
// `committed` SYNs through green and `excess` more yellow, then drops them, red.
fn syn_rate_limits(committed: u64, excess: u64) -> RateLimitWriter<PeeringRules> {
    assert_eq!(client_vpcd(), vpcd(LOCAL_VNI));
    assert_eq!(server_vpcd(), vpcd(REMOTE_VNI));
    let expose = |prefix: &str| VpcExpose::empty().ip(prefix.parse::<Prefix>().unwrap().into());
    let server_prefix: Prefix = "10.1.0.0/16".parse().unwrap();
    let rate = Rate::new(NonZeroU64::MIN);
    let rule = RateLimitRule {
        peering: "VPC-1--VPC-2".into(),
        from: "VPC-1".into(),
        to: "VPC-2".into(),
        pattern: AclPattern {
            dst: [PrefixWithOptionalPorts::from(server_prefix)].into(),
            proto: AclProtoMatch::Tcp(
                AclTcpFlagsMatch::ANY
                    .require(TcpFlags::SYN, true)
                    .require(TcpFlags::ACK, false),
            ),
            ..AclPattern::default()
        },
        meter: "syns".into(),
    };
    let meter = Meter {
        bytes: None,
        packets: Some(MeterProfile {
            profile: Profile::new(rate, committed, None, excess).unwrap(),
            actions: ColorActions::default(),
        }),
    };
    let overlay = overlay_between(
        vec![expose("10.0.0.0/24")],
        vec![expose("10.1.0.0/16")],
        "default",
    )
    .unwrap()
    .with_rate_limits(RateLimitTables {
        meters: [("syns".into(), meter)].into(),
        rules: vec![rule],
    })
    .validate()
    .unwrap();
    let limits = RateLimitWriter::new(RateLimits::empty(), NonZeroUsize::MIN);
    limits.apply(&overlay, Backend::Reference).unwrap();
    limits
}

// With the rate limiter of the gateway: in auto mode, the proxy answers the SYNs that a meter
// colors yellow, and the handshake completes. SYNs within the committed rate go through, and the
// proxy never answers SYNs that the meter drops.
#[tokio::test(start_paused = true)]
async fn auto_mode_with_rate_limiter() {
    let limits = syn_rate_limits(1, 1);
    let mut gw = Gateway::auto_with_rate_limits(&limits);
    let proxy = gw.proxy.clone();
    let counters = proxy.counters();

    // Green: the SYN goes through
    assert_eq!(answered(&mut gw, client_syn_on_port(40001)), None);
    assert_eq!(gw.flows(), 2);

    // Yellow: the proxy answers with a cookie
    let cookie = answered(&mut gw, client_syn_on_port(40002)).unwrap();
    assert_eq!(counter(&counters.cookies_over_rate), 1);
    assert_eq!(gw.flows(), 2);

    // The ACK echoing the cookie becomes a SYN before the rate limiter, which does not charge the
    // client again: the proxy sends the SYN to the server
    let syn = gw.process_one(client_ack_on_port(40002, cookie));
    assert_eq!(tcp(&syn).flags(), TcpFlags::SYN);
    assert_eq!(tcp(&syn).sequence_number(), CLIENT_ISN);
    assert_eq!(counter(&counters.cookies_accepted), 1);
    assert_eq!(gw.flows(), 4);

    // Red: the meter drops the SYN, and the proxy does not answer it
    assert!(gw.process(client_syn_on_port(40003)).is_empty());
    assert_eq!(counter(&counters.cookies_sent), 1);

    // The meter only matches SYNs: the rest of the connection goes through
    let data = segment_on_port(
        40001,
        true,
        TcpFlags::ACK,
        CLIENT_ISN + 1,
        1,
        512,
        &[],
        b"x",
    );
    assert_eq!(gw.process_one(data).payload_len(), 1);
}
