<!--
SPDX-License-Identifier: Apache-2.0
Copyright Open Network Fabric Authors
-->

# Flow export (experimental, design)

> [!WARNING]
> This is a design proposal for a `gateway.alpha.githedgehog.com/flow-export` annotation.
> The annotation is an experiment and is not a committed API.
> We may change its format or behavior, or remove it.
> We reserve parts of the schema for later and reject them today (see [What v0 accepts]).

The gateway samples the packets it forwards and sends the samples to collectors.
We label each sample with the VPCs its packet belongs to.
The first use case is sFlow for the traffic arriving at the gateway.
We label each of those samples with its **destination VPC**, because the packet as we receive it does not show it.

## Design

The configuration splits into three separate questions so that we can extend each one without changing the others.

1. **Which packets to observe**: a sampler's `direction`, `from`, `to` and `sampling`.
2. **What to say about them**: the sampler's `record` and `annotate`.
3. **Where to send them, and in which protocol**: the `exporters`.

Each sampler lists its exporters by name, so the same samples can go to several collectors and in several protocols.
Attributes have protocol-neutral names such as `dstVpc`, and each exporter encodes them in the native format of its
protocol (see [Attributes]).
If we add IPFIX or OTLP later, we only need a new kind of exporter and the rest of the configuration stays the same.

We intend to move this structure unchanged into the real API as a `flowExport` field of the `Gateway` spec,
without the `version` field.

### Selection and capture are different things

- `direction` says **where we capture the packet**, and that decides what the sampled header shows.
  - `ingress` captures the packet as we receive it from the source VPC, before NAT.
  - `egress` captures the packet as we send it to the destination VPC, after NAT.
- `from` and `to` select **which traffic** the sampler covers by source and destination VPC name, the same way the
  rate-limit rules do.
  You can give either one, both, or neither.

For example, to sample traffic from `internet` to `prod` as it arrived, you use
`"direction": "ingress", "from": "internet", "to": "prod"`.

The source and destination VPCs belong to the packet and do not depend on where we capture it.
The source VPC is the VPC the packet entered the gateway from, and the destination VPC is the VPC it leaves into.
`from`, `to`, `srcVpc` and `dstVpc` mean the same thing in both directions,
so an `egress` sample still names the VPC its packet came from even though we captured it after NAT.

### Samplers are an ordered, first-match list

We check each packet against the samplers for its direction in order, and the first sampler that matches decides how
we sample it.
The ingress policy and the rate limits use the same rule.
It gives every packet exactly one sampling rate, which sFlow collectors need because they scale each sample by its rate
to estimate traffic volumes.
A sampler with an empty `sampling` list still matches packets but samples none of them, so you can use it to exclude
traffic from the samplers that come after it.

A sampler with `to` can only match once we know the destination VPC.
If we drop a packet before that, for example by the ingress policy, it matches only samplers without `to`.

### Sampling strategies

`sampling` is a list of strategies.
Each strategy selects packets independently, and we sample a packet if any strategy selects it.
Today the only strategy is `uniform`, which samples 1 in `rate` packets at random using randomized skip counts as sFlow
requires.

We made it a list so that we can add strategies that are not uniform later.
One example is sampling the first packet of every flow in each time window, which would catch slow flows that a uniform
rate misses.
Those samples cannot go in the same stream as uniform samples, because collectors would scale them by a rate that does
not apply to them, and that would inflate every volume estimate.
Each exporter will need a way to keep them apart.
sFlow can use a separate data source, IPFIX can use the selector algorithm (PSAMP), and OTLP can use a reason
attribute.

## Schema

```json
{
  "version": 0,
  "exporters": {
    "<name>": {
      "sflow": {
        "agent": { "address": "<IP>", "subAgentId": 0 },
        "collectors": [{ "address": "<IP>", "port": 6343 }]
      }
    }
  },
  "samplers": [
    {
      "direction": "ingress",
      "from": "<VPC>",
      "to": "<VPC>",
      "sampling": [{ "uniform": { "rate": 1000 } }],
      "record": { "packet": { "headerBytes": 128, "header": "inner" } },
      "annotate": ["dstVpc"],
      "exporters": ["<name>"]
    }
  ]
}
```

| Field                                  | Meaning                                                                      | Default                  |
|----------------------------------------|------------------------------------------------------------------------------|--------------------------|
| `version`                              | Schema version: `0`                                                          | required                 |
| `exporters`                            | Named exporters; each has exactly one protocol key                           | required                 |
| `exporters.*.sflow.agent.address`      | The agent address in each datagram                                           | the gateway's protocolIP |
| `exporters.*.sflow.agent.subAgentId`   | The sub-agent ID                                                             | `0`                      |
| `exporters.*.sflow.collectors`         | Where datagrams go; at least one                                             | required                 |
| `exporters.*.sflow.collectors[].port`  | Collector UDP port                                                           | `6343`                   |
| `samplers`                             | Ordered list; first match wins                                               | required                 |
| `samplers[].direction`                 | `ingress` (sampled before NAT) or `egress` (sampled after NAT)               | required                 |
| `samplers[].from`, `samplers[].to`     | Source and destination VPC names                                             | any VPC                  |
| `samplers[].sampling`                  | Strategies; empty samples nothing                                            | required                 |
| `samplers[].record.packet.headerBytes` | Bytes of the header copied into each sample                                  | `128`                    |
| `samplers[].record.packet.header`      | `inner`: the VPC packet, decapsulated; `outer`: the frame with its VXLAN     | `inner`                  |
| `samplers[].annotate`                  | Attributes to attach to each sample                                          | `[]`                     |
| `samplers[].exporters`                 | Exporter names; at least one unless `sampling` is empty                      | required                 |

`record` defaults to `{ "packet": {} }`.
We reject unknown fields, unknown versions, unknown VPC names and unknown exporter names.

### Attributes

| Attribute | sFlow                                                       | IPFIX (later)                         | OTLP (later)               |
|-----------|-------------------------------------------------------------|---------------------------------------|----------------------------|
| `dstVpc`  | Output ifIndex of the VPC, and `extended_vni_egress` record | `egressVRFID` or `layer2SegmentId`    | `hedgehog.vpc.destination` |
| `srcVpc`  | Input ifIndex of the VPC, and `extended_vni_ingress` record | `ingressVRFID` or `layer2SegmentId`   | `hedgehog.vpc.source`      |
| `nat`     | `extended_nat` and `extended_nat_port` records              | `postNATSourceIPv4Address` and others | `hedgehog.nat.*`           |

In sFlow, we represent each VPC as a logical interface, so collectors that report by input and output interface show
VPCs without knowing anything about Hedgehog.
The VNI records also give the VPC identity explicitly.
If the gateway drops a sampled packet before we know its destination VPC, we use the sFlow "discarded" output format
with a reason.

`nat` gives the packet's addresses and ports on the other side of its translation so that a sample has both sides.
A sample at `ingress` shows the packet before NAT, and `nat` adds what the packet becomes after NAT.
A sample at `egress` shows the packet after NAT, and `nat` adds what the packet was before NAT.
It covers every kind of NAT the gateway does.
That includes source and destination NAT, with or without ports.
If the gateway does not translate a packet, the sample has no `nat` data.

Each encoding has to make clear which side is which, since the header can show either side.
IPFIX does this by name.
Its `postNAT*` and `postNAPT*` elements always hold the translated side, and the usual address and port elements hold
the original side, no matter which side the gateway captured.
sFlow's `extended_nat` only says that it holds the "translated" addresses of a packet whose header is "as seen at the
data source".
That reading makes sense at `ingress` but does not fit `egress` well (see [Open questions]).

## What v0 accepts

v0 implements the first use case and rejects the rest of the schema as not implemented yet.
We reject these fields instead of ignoring them so that implementing them later does not silently change what an
existing annotation does.
v0 accepts only the following:

- exporters: `sflow` only
- `direction`: `ingress` only
- `sampling`: `uniform` only, or empty
- `record`: `packet` with `header: "inner"` only
- `annotate`: `dstVpc` only

## Examples

In every example, `ingress` samplers capture packets as we receive them, **before NAT**, and `egress` samplers capture
them as we send them, **after NAT**.
The addresses in a sample are the ones at its capture point, regardless of the attributes.

### Destination VPC of internet traffic

This samples 1 in 1000 packets arriving from `internet` and labels each sample with the VPC its packet is going to.

```yaml
apiVersion: gateway.githedgehog.com/v1alpha1
kind: Gateway
metadata:
  annotations:
    gateway.alpha.githedgehog.com/flow-export: |
      {
        "version": 0,
        "exporters": {
          "noc": { "sflow": { "collectors": [{ "address": "172.30.1.10" }] } }
        },
        "samplers": [
          {
            "direction": "ingress",
            "from": "internet",
            "sampling": [{ "uniform": { "rate": 1000 } }],
            "annotate": ["dstVpc"],
            "exporters": ["noc"]
          }
        ]
      }
```

### A closer look at one destination

This samples traffic from `internet` to `prod` at 1 in 100 and the rest of the traffic from `internet` at 1 in 2000.
It samples nothing else.
The specific sampler comes first because the general one would shadow it otherwise.

```json
{
  "version": 0,
  "exporters": {
    "noc": { "sflow": { "collectors": [{ "address": "172.30.1.10" }] } }
  },
  "samplers": [
    {
      "direction": "ingress", "from": "internet", "to": "prod",
      "sampling": [{ "uniform": { "rate": 100 } }],
      "annotate": ["dstVpc"], "exporters": ["noc"]
    },
    {
      "direction": "ingress", "from": "internet",
      "sampling": [{ "uniform": { "rate": 2000 } }],
      "annotate": ["dstVpc"], "exporters": ["noc"]
    }
  ]
}
```

### Everything but one pair, to two collectors

This samples all arriving traffic at 1 in 1000, except traffic from `backup` to `storage`, and sends the samples to a
NOC collector and a security collector.

```json
{
  "version": 0,
  "exporters": {
    "noc":      { "sflow": { "collectors": [{ "address": "172.30.1.10" }] } },
    "security": { "sflow": { "collectors": [{ "address": "172.30.2.20", "port": 6344 }] } }
  },
  "samplers": [
    { "direction": "ingress", "from": "backup", "to": "storage", "sampling": [] },
    {
      "direction": "ingress",
      "sampling": [{ "uniform": { "rate": 1000 } }],
      "annotate": ["dstVpc"], "exporters": ["noc", "security"]
    }
  ]
}
```

### Both directions of internet traffic, as the internet sees them

This samples traffic from `internet` to every VPC and labels it with the VPC it is going to.
It also samples traffic from every VPC to `internet` and labels it with the VPC it came from.
Both samplers show the addresses that `internet` sees.
This example needs `egress`, `srcVpc` and `nat`, which v0 does not accept yet.

```json
{
  "version": 0,
  "exporters": {
    "noc": { "sflow": { "collectors": [{ "address": "172.30.1.10" }] } }
  },
  "samplers": [
    {
      "direction": "ingress", "from": "internet",
      "sampling": [{ "uniform": { "rate": 1000 } }],
      "annotate": ["dstVpc"], "exporters": ["noc"]
    },
    {
      "direction": "egress", "to": "internet",
      "sampling": [{ "uniform": { "rate": 1000 } }],
      "annotate": ["srcVpc", "nat"], "exporters": ["noc"]
    }
  ]
}
```

- The first sampler captures packets arriving from `internet` before NAT, so their addresses are the ones `internet`
  used.
  The destination is a public address, such as a NAT address, and the sample does not show the private address we
  translate it to.
  `dstVpc` names the VPC the packet goes to.
- The second sampler captures packets leaving into `internet` after NAT, so their addresses are again the ones
  `internet` sees.
  The source is the public address the gateway translated to, and that address no longer identifies the VPC.
  `srcVpc` names the VPC the packet entered the gateway from, and that is the only way left to tell which VPC sent it.
  In sFlow, that VPC is the sample's input interface, and its VNI is in an `extended_vni_ingress` record.
- `nat` on the second sampler adds the private source address and port the packet had before NAT,
  so each outbound sample identifies the host that sent it as well as its VPC.

The two samplers cannot overlap because they have different directions.
`ingress` samplers and `egress` samplers form separate first-match lists, and each list can sample a packet once.

If you want to see the outbound traffic before NAT instead, with its private source address, make the second sampler
`ingress`.
`srcVpc` then tells you which VPC that private address belongs to, which matters when VPCs reuse address ranges,
and `nat` adds the public address we translate the packet to.

### Later: other directions, attributes and protocols

v0 does not accept this example.
We show it to check that the schema has room for these additions.
It samples packets at egress, after NAT, labels them with both VPCs, and sends them to an IPFIX collector.

```json
{
  "version": 0,
  "exporters": {
    "flows": { "ipfix": { "collectors": [{ "address": "172.30.3.30", "port": 4739, "transport": "udp" }] } }
  },
  "samplers": [
    {
      "direction": "egress", "to": "prod",
      "sampling": [{ "uniform": { "rate": 500 } }],
      "annotate": ["srcVpc", "dstVpc"], "exporters": ["flows"]
    }
  ]
}
```

Other likely additions are an `otlp` exporter, a `flow` record aggregated per flow with timeouts (IPFIX and OTLP
only), a `newFlow` sampling strategy, and a `match` on addresses and ports that uses the ACL syntax.

## Open questions

- **Reaching collectors**: should we reach collectors only through the host's routing (management or underlay
  network), or also inside a VPC?
  Reaching them inside a VPC would add a `vpc` field to collectors.
- **VPC ifIndex**: using the VNI is simplest, and it fits under sFlow's 2^30 limit.
  But it would collide with physical ports if we export those later, and an offset avoids that.
- **sFlow data sources**: when samplers with different rates cover the same VPC, which data source does a sample
  belong to (the sampled VPC, or one per sampler)?
- **sFlow NAT records at egress**: `extended_nat` and `extended_nat_port` say they hold the translated addresses and
  ports, but an egress header is already translated.
  If we put the original addresses there at egress, we follow the intent of the records, which is to give the other
  side of the translation.
  Collectors may assume something else, though.
  We should check what collectors do before we decide, or use an enterprise record instead.
- **Packets dropped in the NIC**: if the NIC enforces the ingress policy or rate limits, the software never sees the
  packets the NIC drops.
  Ingress samples then undercount those packets unless the NIC samples too.

[What v0 accepts]: #what-v0-accepts
[Attributes]: #attributes
[Open questions]: #open-questions
