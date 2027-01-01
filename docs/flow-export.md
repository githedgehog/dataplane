<!--
SPDX-License-Identifier: Apache-2.0
Copyright Open Network Fabric Authors
-->

# Flow export (experimental)

> [!WARNING]
> The `gateway.alpha.githedgehog.com/flow-export` annotation is an experiment and is not a committed API.
> We may change its format or behavior, or remove it.
> This page describes the whole design.
> v0 implements only part of it and rejects the rest (see [What v0 accepts]).

The gateway samples the packets it forwards and sends the samples to collectors.
We label each sample with the VPCs its packet belongs to.
The first use case is sFlow for the traffic arriving at the gateway.
We label each of those samples with its **destination VPC** if we know it, because the packet as we receive it does not
show it.

## Quick start

You configure flow export by annotating the `Gateway` with a JSON or YAML document.
YAML lets you add comments.
The example below samples 1 in 1000 packets arriving from the VPC `internet` and sends the samples to an sFlow
collector.
We label each sample with the VPC its packet is going to, if we know it.

```yaml
apiVersion: gateway.githedgehog.com/v1alpha1
kind: Gateway
metadata:
  annotations:
    gateway.alpha.githedgehog.com/flow-export: |
      version: 0
      exporters:
        noc:
          sflow:
            # The agent address defaults to the gateway's protocolIP, the port to 6343.
            collectors:
              - address: 172.30.1.10
      samplers:
        # First match wins: put specific samplers before general ones.
        - direction: ingress     # as received, before NAT
          from: internet
          sampling:
            - uniform: { rate: 1000 }
          annotate: [dstVpc]
          exporters: [noc]
```

You can then run `show flow-export` on the gateway's CLI to see what the gateway samples and what it has exported
(see [Watching it work]).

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

We know a packet's destination VPC once a peering admits the packet.
Some packets have no destination VPC.
These are the packets the gateway denies (by the ingress policy, or because no peering lets their source reach the
destination), and the packets of a flow that is no longer active or that became stale after a configuration change.
These packets belong only to their source VPC, and they match only samplers without `to`.
A sampler with `to` matches only packets where we know the destination VPC.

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

The annotation's value is a JSON or YAML document.
If the value is valid JSON, we always read it as JSON.
`record` defaults to `{ "packet": {} }`.
`headerBytes` must be from 64 to 256.
We reject unknown fields, unknown versions, unknown VPC names and unknown exporter names.
Two sFlow exporters that send to the same collector need different agent addresses or sub-agent IDs.
Otherwise the collector would see two sequences of datagrams from the same agent.

### Attributes

| Attribute | sFlow                                                       | IPFIX (later)                         | OTLP (later)               |
|-----------|-------------------------------------------------------------|---------------------------------------|----------------------------|
| `dstVpc`  | Output ifIndex of the VPC, and `extended_vni_egress` record | `egressVRFID` or `layer2SegmentId`    | `hedgehog.vpc.destination` |
| `srcVpc`  | Input ifIndex of the VPC, and `extended_vni_ingress` record | `ingressVRFID` or `layer2SegmentId`   | `hedgehog.vpc.source`      |
| `nat`     | `extended_nat` and `extended_nat_port` records              | `postNATSourceIPv4Address` and others | `hedgehog.nat.*`           |

In sFlow, we represent each VPC as a logical interface, so collectors that report by input and output interface show
VPCs without knowing anything about Hedgehog.
The VNI records also give the VPC identity explicitly.
If the gateway drops a sampled packet, we use the sFlow "discarded" output format with a reason.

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

For now, each sampler can have at most one strategy.

## sFlow, as v0 sends it

The gateway sends sFlow version 5 datagrams that contain expanded flow samples.

- **Each source VPC is a data source** and also a logical interface, with ifIndex 2^24 + the VPC's VNI.
  The offset keeps VPC indices apart from physical port indices in case we export physical ports too.
  It also makes the indices too large for the compact encoding, which is why we send expanded samples.
  Each data source has its own sample sequence numbers, sample pool and drop count, which we total across the
  gateway's workers.
  These keep counting across configuration changes for as long as some sampler covers the VPC.
- **Input interface**: always the source VPC's ifIndex, since the source VPC is also the data source.
  Every sample also has the source VPC's VNI in an `extended_vni_ingress` record, with no attribute to ask for it.
- **Output interface** with `dstVpc`: the destination VPC's ifIndex if the gateway forwarded the packet to it.
  If the gateway dropped the packet, the output is "discarded" with a reason (ACL for policy drops, rate limit, TTL
  exceeded, unreachable for routing failures, no buffer space for resource exhaustion, and unknown for the rest).
  The output is "internal" for packets addressed to the gateway and for packets the gateway answers directly, such as
  a SYN that the SYN proxy answers.
  Whenever we know the destination VPC (see [Samplers are an ordered, first-match list]), we put its VNI in an
  `extended_vni_egress` record, whether or not the gateway dropped the packet.
  For a packet the gateway answers, the destination VPC is the VPC the packet was addressed to.
  Without `dstVpc`, the output interface is unknown for packets the gateway forwarded.
  Dropped packets are still "discarded", and packets the gateway answers or that are addressed to it are still
  "internal".
- **Sampled header**: the decapsulated Ethernet frame as the source VPC sent it, up to `headerBytes` bytes.
  The frame length includes the 4 bytes of the frame check sequence as sFlow requires, and the "stripped" field says
  so.
- **Sampling**: each worker draws random 1-in-`rate` skip counts with mean `rate`, separately for each sampler and
  source VPC.
  The sample pool counts every packet that a sampler with a rate looked at, whether we sampled it or not.
  If we lose a sample before export because there is no free buffer or no room in a queue, we count it in the drops of
  its data source, and its packet stays in the pool.
- **Datagrams** hold up to 1400 bytes, which leaves room for the IP and UDP headers in a 1500-byte MTU.
  We send each datagram at most one second after we add its first sample.
  Each exporter has its own datagram sequence and sends each datagram to each of its collectors.
  The sequence continues across configuration changes as long as the exporter keeps its name, agent address and
  sub-agent ID, even if its collectors change.
- **Collectors**: we reach them through the gateway host's routing, from a source address the host chooses.
  They have to be on a network the host itself can reach, such as the management network.
  We never send samples through a VPC.
  The agent address in the datagrams is the one you configure, which defaults to the gateway's protocolIP.

## Watching it work

`show flow-export` on the gateway's CLI shows the exporters and samplers as the gateway applied them.
It then shows what the gateway did for each source VPC.

```text
exporter noc: sFlow, agent 10.0.0.1 sub-agent 0, to 172.30.1.10:6343
sampler 0: from VNI 3000 to any VPC, 1 in 1000, 128 header bytes, with the destination VPC, to noc

source VNI          packets      samples         lost        NIC drops
      3000          1250000         1250            0            48000

exported 1250 samples in 32 datagrams; 0 send errors; dropped 0 stale and 0 too large samples
```

`NIC drops` counts the packets the NIC dropped from that VPC, which `packets` does not include (see
[Sampling what the NIC drops]).

We count a sample as exported when we add it to a datagram, once for each exporter, even if sending that datagram
then fails.

The `/metrics` endpoint has the same counts, except for the number of exported samples.

| Metric                                       | Counts                                                                                           |
|----------------------------------------------|--------------------------------------------------------------------------------------------------|
| `flow_export_packets_total{vni}`             | Packets a sampler with a rate considered, sampled or not, by source VNI                          |
| `flow_export_samples_total{vni}`             | Packets selected for a sample, by source VNI                                                     |
| `flow_export_lost_samples_total{vni}`        | Samples lost before the exporter's queue, by source VNI                                          |
| `flow_export_nic_dropped_packets_total{vni}` | Packets the NIC dropped from a VPC whose drops it samples, by source VNI                         |
| `flow_export_nic_picked_packets_total{vni}`  | Packets the NIC sent to the software for a sample instead of dropping them, by source VNI        |
| `flow_export_failed_lookups_total`           | Packets we could not match against the samplers because of an internal error, normally 0         |
| `flow_export_datagrams_total`                | Datagrams sent, once per collector                                                               |
| `flow_export_send_errors_total`              | Datagrams that could not be sent                                                                 |
| `flow_export_dropped_samples_total{reason}`  | Samples the exporter dropped: `stale`, of a VPC or exporter no longer configured, or `too_large` |

The workers count packets, samples and lost samples directly, so the counts stay correct even when the exporter is
stuck or gone.
They also stay current for a VPC that we rarely sample.
Losing a sample never loses the packet, because the gateway forwards a packet whether or not we send its sample.

## Limitations

- **We have not tested sampling in the NIC on real hardware.** If the NIC refuses the rules that pick samples, we do
  not sample the packets it drops, and the sample pools do not count them.
  The gateway logs a warning when this happens.
  To sample those packets anyway, turn offload off with `gateway.alpha.githedgehog.com/attempt-offloads: "false"` on
  the `Gateway`.
  The software then has to handle all of the traffic the NIC would have dropped.
- **Some samples differ from the packet the source VPC sent.** An ingress policy that changes a packet's DSCP does so
  before we sample it, so the sample shows the new DSCP.
  We also translate ICMP errors for flows with NAT before we sample them, so their samples show the addresses after
  NAT, both in the outer header and in the packet the error quotes.
- If a configuration stops sampling a VPC and a later configuration samples it again, the VPC's data source starts
  over and its sequence numbers restart from 1.
- We identify VPCs by VNI in the samples and in `show flow-export`.
  Collectors that want VPC names need a mapping from VNI to name.

## Sampling what the NIC drops

On mlx5 NICs, the gateway tries to enforce the ingress policy, ACL denies and rate limits in the NIC (see
[NIC offload]).
The NIC only ever drops packets.
Everything else still goes to the software, which samples it as usual.

To sample the drops too, the NIC lets a random few of the packets it is about to drop through to the software.
The software stays the only place that builds samples:

1. **The NIC picks at the point where it drops.**
   A rule that drops a packet of a sampled VPC sends it to a pick step instead.
   That step marks a random few packets and sends them to the software, and it counts and drops the rest.
   Each packet gets one chance to be sampled, either in the NIC because the NIC would drop it or in the software
   because the NIC passed it on.
2. **The software processes a marked packet like any other.**
   It applies the whole policy to the packet, and the sample reports what the software did with it.
   For ACL denies and ingress `drop` rules, the software drops the packet as the NIC would have.
   A packet over a rate limit in the NIC may still be within the software's limit.
   The gateway then forwards the packet and the sample says so.
3. **The mark decides whether we sample the packet**, and not the software's own count of packets to skip.
   Otherwise a packet would have to be picked twice, and we would sample far fewer packets than configured.
4. **The sample pool includes the NIC's drops.**
   The NIC counts the packets it drops for each source VPC, and we add that count to the VPC's sample pool.
   The NIC's counters lag by up to a second or so, and so does the pool.

**Sampling rates**: the NIC can only pick 1 in a power of two, up to 1 in 65536.
It picks somewhat more packets than we need, and the software discards the extra ones at random.
For a rate of 1000, the NIC picks 1 in 512 and the software keeps 512 out of every 1000 of those on average.
The samples then have exactly the configured rate.
This also works when a VPC has samplers with different rates, because the NIC picks for the lowest `rate` and the
software applies the rate of the sampler that matches.

**Floods**: the NIC never picks more than 1 in 256 packets, so that sampling does not send a flood back to the
software.
If a sampler asks for more than that, its samples of packets the NIC would have dropped report a rate of 256, which is
the rate we took them at.
sFlow carries the rate in each sample, so collectors still scale these samples correctly.

**If the NIC refuses the rules that pick samples**, it drops the packets without sampling them.
We only give up sampling for the VPCs whose rules it refused, unless the refused rule serves every VPC.
Sampling never turns offload off.

The drop counters of the NIC's own rules, such as `acl_nic_dropped_packets_total`, also count the few packets that the
NIC picked.
The software drops and counts those packets again.

The NIC does not always know which VPC a packet it drops was going to.
If some samplers of a VPC sample nothing, the VPC's sample pool can therefore count some packets that no sampler with
a rate looked at.

## Examples

In every example, `ingress` samplers capture packets as we receive them, **before NAT**, and `egress` samplers capture
them as we send them, **after NAT**.
The addresses in a sample are the ones at its capture point, regardless of the attributes.

### Destination VPC of internet traffic

This samples 1 in 1000 packets arriving from `internet` and labels each sample with the VPC its packet is going to, if
we know it.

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

This samples traffic from `internet` to every VPC and labels it with the VPC it is going to, if we know it.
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

- **Reaching collectors inside a VPC**: v0 reaches collectors through the host's routing.
  To reach a collector inside a VPC, we would add a `vpc` field to collectors.
- **sFlow data sources** when samplers with different rates cover the same source VPC: v0 keeps one data source per
  source VPC, so the samples of one data source can have different rates, which sFlow allows.
  If collectors have trouble with that, the alternative is a data source per sampler.
- **sFlow NAT records at egress**: `extended_nat` and `extended_nat_port` say they hold the translated addresses and
  ports, but an egress header is already translated.
  If we put the original addresses there at egress, we follow the intent of the records, which is to give the other
  side of the translation.
  Collectors may assume something else, though.
  We should check what collectors do before we decide, or use an enterprise record instead.

[What v0 accepts]: #what-v0-accepts
[Watching it work]: #watching-it-work
[Sampling what the NIC drops]: #sampling-what-the-nic-drops
[NIC offload]: rate-limiting.md#nic-offload
[Samplers are an ordered, first-match list]: #samplers-are-an-ordered-first-match-list
[Attributes]: #attributes
[Open questions]: #open-questions
