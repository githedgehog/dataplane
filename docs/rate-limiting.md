<!--
SPDX-License-Identifier: Apache-2.0
Copyright Open Network Fabric Authors
-->

# Rate limiting and ingress policy (experimental)

> [!WARNING]
> Everything here is configured through `gateway.alpha.githedgehog.com/*` annotations.
> It is an experiment, not an API commitment: the format and the behavior may change or go away.

There are two kinds of policy, for two different goals:

1. **The peering policy** controls what flows between two peered VPCs, and how much of it:
   the peering's ACL decides what may pass, and its rate limits, set with the `rate-limits` annotation, decide how much.
   You set it on each `GatewayPeering`.
   With its rate limits, you can:
   - cap the traffic between the two VPCs, in bandwidth, packet rate, or both, in one direction or both;
   - cap one service, such as HTTPS to a set of servers, separately from the rest;
   - mark traffic over a committed rate with a DSCP value instead of dropping it, up to a second, higher rate.

   Start with [Limiting traffic between peered VPCs].
2. **The ingress policy** protects the gateway itself.
   You set it once, on the `Gateway`, and it applies to everything a VPC sends as soon as it arrives, before the peering policy.
   It can drop traffic outright, like a gateway-wide ACL, or police it.
   With it, you can drop traffic you never want, such as reflected NTP floods from an "internet" VPC, and cap the rest of what a VPC sends.

   Start with [Protecting the gateway from floods].

In the gateway, the ingress policy applies first, then the peering policy.
On gateways with mlx5 NICs, both are enforced in the NIC when possible, so that the gateway's CPUs never see the dropped traffic.

| Annotation                                       | Goes on            | Use it for                                     |
|--------------------------------------------------|--------------------|------------------------------------------------|
| `gateway.alpha.githedgehog.com/rate-limits`      | a `GatewayPeering` | [Limiting traffic between peered VPCs]         |
| `gateway.alpha.githedgehog.com/ingress-policy`   | the `Gateway`      | [Protecting the gateway from floods]           |
| `gateway.alpha.githedgehog.com/attempt-offloads` | the `Gateway`      | Turning [NIC offload] off, with `"false"`      |

## Contents

- [Peering policy: limiting traffic between peered VPCs][Limiting traffic between peered VPCs]
  - [A basic limit]
  - [Allowing bursts and marking excess traffic]
  - [Limiting a service separately from the rest]
  - [Using rate limits with ACLs]
- [Ingress policy: protecting the gateway from floods][Protecting the gateway from floods]
- [Reference]
  - [Match syntax]
- [How it works]
- [Recipes and pitfalls]
- [Observability]
- [Known gaps and caveats]

## Peering policy: limiting traffic between peered VPCs

A peering's policy is what its `GatewayPeering` says about the traffic between its two VPCs:
its ACL decides what may pass, and its rate limits, set with the `gateway.alpha.githedgehog.com/rate-limits` annotation, decide how much of it.
This section covers the rate limits, and how they work with the ACL.

### A basic limit

Say `vpc-1` and `vpc-2` are peered by a `GatewayPeering` named `vpc-1--vpc-2`,
and you want `vpc-1` to send no more than 500 Mb/s to `vpc-2`.
Add this annotation to the peering:

```yaml
# rate-limits-patch.yaml
# Applies to kind: GatewayPeering
---
metadata:
  annotations:
    gateway.alpha.githedgehog.com/rate-limits: |
      {
        "version": 0,
        "meters": {
          "uplink": { "bits": { "rate": "500M" } }
        },
        "rules": [
          { "from": "vpc-1", "meter": "uplink" }
        ]
      }
```

To apply the changes to the `vpc-1--vpc-2` via a `kubectl patch` command:

```bash
kubectl patch gatewaypeering vpc-1--vpc-2 -n default --type=merge --patch-file rate-limits-patch.yaml
```

This annotation has two parts:

- A **meter** is a budget: here, `uplink` allows 500 Mb/s (`500M` is 500,000,000 bits per second).
- A **rule** says which traffic draws on which meter: here, everything `vpc-1` sends to `vpc-2` draws on `uplink`.
  `to` is left out, because a peering has only two VPCs: it can only be `vpc-2`.

With this in place:

- As long as `vpc-1` never sends faster than 500 Mb/s, all of its packets pass unchanged.
- When it sends more, the packets over the budget are dropped, so the traffic that gets through averages 500 Mb/s.
- Traffic from `vpc-2` to `vpc-1` is not limited: no rule matches it.

A meter does not cut traffic at exactly 500 Mb/s at every instant.
It holds a small reserve, the **burst**, 100 ms worth of traffic by default (500 Mb/s × 100 ms = 6.25 MB).
After a quiet period, `vpc-1` can send up to that much at full speed before the limit applies, which absorbs the short bursts that TCP produces.
See [Allowing bursts and marking excess traffic] to change it.

#### Limiting the other direction, or both

| You want                                      | Write                                                                     |
|-----------------------------------------------|---------------------------------------------------------------------------|
| Only `vpc-2` → `vpc-1` limited                | One rule with `"from": "vpc-2"`                                           |
| Each direction limited on its own             | Two rules, one per direction, each naming **its own** meter               |
| Both directions together limited to one total | One rule with neither `from` nor `to`, or two rules naming the same meter |

For example, to give each direction its own 500 Mb/s:

```json
{
  "version": 0,
  "meters": {
    "uplink":   { "bits": { "rate": "500M" } },
    "downlink": { "bits": { "rate": "500M" } }
  },
  "rules": [
    { "from": "vpc-1", "meter": "uplink" },
    { "from": "vpc-2", "meter": "downlink" }
  ]
}
```

Two rules that name the same meter share its budget instead.
For example, to cap the traffic of the peering at 500 Mb/s in total, in whichever direction it flows:

```json
{
  "version": 0,
  "meters": {
    "peering-total": { "bits": { "rate": "500M" } }
  },
  "rules": [
    { "from": "vpc-1", "meter": "peering-total" },
    { "from": "vpc-2", "meter": "peering-total" }
  ]
}
```

Both directions now draw on the same 500 Mb/s:

- If `vpc-1` sends 400 Mb/s, `vpc-2` can send only about 100 Mb/s before its packets are dropped.
- If `vpc-1` sends nothing, `vpc-2` can use the whole 500 Mb/s.
- The meter does not split the budget fairly: whichever direction sends more takes more of it, and a busy direction can leave little for the other.

One rule with neither `from` nor `to` does the same thing.
Two rules are useful when the directions need different matches but one budget,
for example to count only HTTPS from `vpc-1` to `vpc-2`, but everything from `vpc-2`.

#### Limiting packets per second

Small packets cost the gateway as much as large ones, so a bandwidth limit alone does not protect against a flood of small packets.
A meter can also limit the packet rate, with a `pkts` component, on its own or together with `bits`:

```json
"meters": {
  "uplink": { "bits": { "rate": "500M" }, "pkts": { "rate": "100k" } }
}
```

Traffic through `uplink` must then stay within both 500 Mb/s **and** 100,000 packets per second.
A packet over either limit is dropped.

#### Meters belong to their peering

Each peering's annotation has its own meters.
A rule can only name a meter of the same annotation, and two peerings that both have a meter called `uplink` have two independent budgets.
To give several peerings one common budget, see [Known gaps and caveats]: that is not possible today.

#### Each gateway has its own budget

A meter's budget is **per gateway**, not shared across the gateways that serve a peering.
Every gateway serving the peering gets the same annotation, and enforces each meter on the traffic **it** carries.

For example, say the `vpc-1--vpc-2` peering is served by a group of two gateways, and `vpc-1`'s traffic is spread across both:

- Each gateway lets through up to 500 Mb/s of what it carries, so `vpc-1` can send up to about **1 Gb/s** in total.
- If one gateway goes down and the other carries everything, the total drops back to 500 Mb/s.
- If the traffic is spread unevenly, the busier gateway can drop traffic while the other still has budget left.

To aim for a total across the group, set the rate to the total divided by the number of gateways carrying the traffic,
and expect the total to be lower whenever a gateway is down or the traffic is uneven.

### Allowing bursts and marking excess traffic

Each component of a meter (`bits` or `pkts`) can also have a `burst` and an `excess`:

```json
"meters": {
  "web": {
    "bits": {
      "rate": "200M",
      "burst": "50ms",
      "excess": { "rate": "100M", "setDSCP": 10 }
    }
  }
}
```

This meter sorts the traffic that draws on it into three **colors**:

- **Green**: up to 200 Mb/s, the **committed rate**.
  These packets pass unchanged.
- **Yellow**: the next 100 Mb/s, the **excess rate**, so from 200 to 300 Mb/s.
  These packets pass, with their DSCP set to 10 (AF11), so that the network beyond the gateway can deprioritize them under congestion.
  Without `setDSCP`, yellow packets pass unchanged.
- **Red**: anything above 300 Mb/s.
  These packets are dropped.

Without `excess`, there is no yellow: traffic is green up to the committed rate, and red above it.
Red packets are always dropped: there is no "mark only" mode.

`burst` sets how long a burst each rate absorbs: here, 50 ms at 200 Mb/s for the committed rate (1.25 MB), and 50 ms at 100 Mb/s for the excess rate (625 kB).
A longer burst is more forgiving of bursty traffic, and lets more through at once after a quiet period.
The default is 100 ms.

> [!IMPORTANT]
> In a meter with both `bits` and `pkts`, a packet that `bits` colors yellow must also fit within the **excess** rate of `pkts`.
> So if you set `excess` on `bits`, set it on `pkts` too.
> Otherwise, every packet over the committed bandwidth is dropped, even though `bits.excess` would have allowed it.
> See [Meters with both components](#meters-with-both-components).

### Limiting a service separately from the rest

A `match` narrows a rule to some of the traffic, such as one protocol, port or prefix.
Say HTTPS from `vpc-1` to `vpc-2` gets 200 Mb/s, and everything else from `vpc-1` gets 1 Gb/s:

```json
{
  "version": 0,
  "meters": {
    "web":  { "bits": { "rate": "200M" } },
    "bulk": { "bits": { "rate": "1G" }, "pkts": { "rate": "200k" } }
  },
  "rules": [
    { "from": "vpc-1", "match": { "proto": "tcp", "dst": [{ "ports": ["443"] }] }, "meter": "web" },
    { "from": "vpc-1", "meter": "bulk" }
  ]
}
```

The gateway tries the rules in order, and uses **only the first rule that matches** a packet:

- An HTTPS packet from `vpc-1` matches the first rule, and draws on `web` only.
  It does not also draw on `bulk`, even if `web` drops it.
- Any other packet from `vpc-1` matches the second rule, and draws on `bulk`.

So put specific rules before general ones.
With the two rules above swapped, every packet would match the general rule first, and `web` would never apply.

Addresses in a `match` are the ones the sending VPC uses, before any NAT.
For example, if `vpc-2` exposes its servers through static NAT, write the public (`as`) prefix that `vpc-1` sends to, not the servers' private prefix.
A `match` can select traffic by protocol, source and destination prefix or VPC subnet, ports, and TCP flags:
see [Match syntax] for the details, and [Matching](#matching) for how addresses are matched.

These two rules overlap (HTTPS matches both) and name different meters, so on a NIC that can offload, this peering is enforced in software only.
See [Variant 3](#variant-3-a-separate-meter-for-one-service).

### Using rate limits with ACLs

A peering's rate limits apply **after** its ACL.
So the ACL decides what may pass, and the rate limits decide how much of it.

#### Example: block SSH, cap the rest

`vpc-1` holds clients and `vpc-2` holds servers.
You want to block SSH from `vpc-1` to `vpc-2`, and cap everything else `vpc-1` sends at 500 Mb/s.

```yaml
# no-ssh-patch.yaml
# Applies to kind: GatewayPeering
---
metadata:
  annotations:
    gateway.alpha.githedgehog.com/rate-limits: |
      {
        "version": 0,
        "meters": { "uplink": { "bits": { "rate": "500M" } } },
        "rules": [ { "from": "vpc-1", "meter": "uplink" } ]
      }
spec:
  acl:
    default: deny-unless-exposed
    rules:
      - name: no-ssh
        from: vpc-1
        action: deny
        match: { proto: tcp, dst: [{ ports: ["22"] }] }
```

Then to apply it to the `vpc-1--vpc-2` peering:

```bash
kubectl patch gatewaypeering vpc-1--vpc-2 -n default --type=merge --patch-file no-ssh-patch.yaml
```

What happens to traffic from `vpc-1`:

| Traffic                          | ACL    | `uplink` meter                     | Result                 |
|----------------------------------|--------|------------------------------------|------------------------|
| SSH to `vpc-2`                   | denied | not charged                        | dropped                |
| HTTPS to `vpc-2`, under 500 Mb/s | passes | charged, green                     | passes                 |
| HTTPS to `vpc-2`, over 500 Mb/s  | passes | charged, red                       | dropped                |
| Replies from `vpc-2`             | passes | not charged (no rule for `vpc-2`)  | passes, not limited    |

This order is useful in two ways:

- **Denied traffic does not use up the budget.**
  A client hammering port 22 gets nothing through, and takes nothing away from the 500 Mb/s that the other clients share.
- **Rate-limit rules can stay simple.**
  The ACL already narrows what passes, so a single "everything from `vpc-1`" rule caps exactly the allowed traffic.

It also means that a rate limit never lets anything through that the ACL denies, and that it does not shield the gateway from denied traffic:
the gateway still has to look at each denied packet before dropping it.
To shield it from a flood, have the NIC drop the traffic (see below),
or use the [ingress policy](#ingress-policy-protecting-the-gateway-from-floods), which applies before the ACL.

#### What runs in the NIC

On a gateway with mlx5 NICs, the gateway tries to enforce each peering's policy in the NIC, before the traffic reaches its CPUs (see [NIC offload]).
A peering is offloaded **whole or not at all**: its ACL denies and its rate limits, in both directions.
Whatever is not offloaded is still enforced, in software.
So offload mostly changes the cost to the gateway, not what traffic passes,
with one exception: for small packets, the NIC's byte limits can be stricter than software's
(see [Byte limits in the NIC and in software](#byte-limits-in-the-nic-and-in-software)).

##### How the gateway decides

The gateway offloads a decision only if the NIC can make it as software would.
For matching, that means exactly: the NIC drops a packet only if software would drop it too.
Rate limits are the exception: the NIC's meters are approximate.
They are set looser than software's, so that software still applies the exact limit,
but for small packets they can drop traffic that software would pass
(see [Byte limits in the NIC and in software](#byte-limits-in-the-nic-and-in-software)).

With today's offload support, two kinds of decisions are never offloaded:

- **Decisions that need flow state.**
  The NIC does not track flows today, so it cannot tell, for example, that a packet is the reply of a connection the ACL allowed.
- **Decisions that depend on the order of two overlapping rules.**
  For ACLs and peering rate limits, the gateway installs only denies and meters in the NIC, not allows, and with no order between them.

These are limits of the current offload software, not of the hardware, and later releases may lift them.
Of the conditions below, only running out of NIC resources is a hardware limit.

A peering stays **whole** in software (both directions, its ACL denies and its rate limits) if any of these hold:

- **The ACL has `default: deny`** (software limit).
  Rate limits must not be charged for what the ACL drops, so the NIC would have to drop what matches no allow rule first.
  That takes flow state for the replies of `flow`-scoped allows, and the order of the allows before the default in any case.
  Today, the gateway keeps every default-deny peering in software, even when all its allows are `packet`-scoped, or when it has no rate limits.
- **An ACL deny follows an allow that matches some of the same packets** (software limit).
  The NIC gets only the deny, so it would also drop the packets that the allow lets through.
- **A rate-limit rule follows one with another meter that matches some of the same packets** (software limit).
  The gateway installs the NIC's rules with no order between them, so the packets both rules match could be charged to the wrong meter.
- **An ACL rule has `log: true`** (software limit).
  Logging is done in software, so it needs every packet of the peering there, even one a NIC meter would drop.
- **An ACL deny or rate-limit rule matches a port range** (software limit).
  For peering rules, the gateway installs only single ports or any port in the NIC.
  It does install port ranges for ingress rules.
- **The peering has rate limits, and the NIC enforces an ingress `police` rule on the sending VPC** (software limit).
  The NIC's ingress meters are set looser than software's, so they pass some packets that software's ingress meter drops,
  and the NIC's peering meters would be charged for them.
  A peering with ACL denies only is not affected.
- **The sending VPC has no IPv4 VTEP** (software limit).
  Offload supports an IPv4 underlay only.
- **The NIC refuses one of the peering's rules, or runs out of meters** (hardware limit).

These do **not** keep a peering in software:

- ACL allow rules, of either scope: they need no NIC rule, since what the NIC does not drop goes to software anyway.
- ACL denies of either scope, `flow` or `packet`: a packet that matches a deny is dropped whatever the flow state.
- TCP flag matches, and static NAT on the peer.

Even in an offloaded peering, some traffic always goes to software:

- Replies toward a masqueraded client: only the client's connections identify them, which takes flow state.
- Traffic to a port-forwarding address: its translation is per connection, which takes flow state, and it covers only some ports of the address.
- Fragments, and frames with a VLAN tag inside the VXLAN (software limit).
- Traffic matching an ingress rule that the gateway cannot install exactly in the NIC (software limit):
  the NIC sends it to software, past the peering's NIC rules too.

To see which peerings are offloaded, see [Observability].

##### The example, offloaded

For the example above, the whole peering is offloaded:

- The NIC drops SSH from `vpc-1`, so the gateway's CPUs never see it.
- The NIC drops most of the traffic over 500 Mb/s.
  Its meter is set slightly looser than software's, which still meters what the NIC lets through and drops the rest of the excess.
  For streams of small packets, the NIC can instead drop below 500 Mb/s:
  see [Byte limits in the NIC and in software](#byte-limits-in-the-nic-and-in-software).
- Replies from `vpc-2` need no NIC rule: nothing limits them.

Small changes to the policy can keep the whole peering in software.

##### Variant 1: an allow-list ACL

A common, stricter ACL denies by default, and allows only HTTPS:

```yaml
  acl:
    default: deny
    rules:
      - { name: web, from: vpc-1, action: allow, match: { proto: tcp, dst: [{ ports: ["443"] }] } }
```

- The ACL still applies before the rate limits: only HTTPS is charged to `uplink`.
- The replies of HTTPS connections pass, because the rule's default scope is `flow`: the gateway remembers the connections it allowed.
  Like all traffic, they are charged if a rate-limit rule matches them: add a rule for `vpc-2` to cap them.
- **This peering is enforced in software only**, because of its default deny.
  Its allow rule is `flow`-scoped, so whether a packet that no rule matches may pass depends on the connections the gateway remembers.
  That is flow state, which the NIC does not track today.

##### Variant 2: an allow before a deny

```yaml
  acl:
    default: deny-unless-exposed
    rules:
      - name: admin-ssh
        from: vpc-1
        action: allow
        match: { proto: tcp, src: [{ cidr: 10.1.0.0/24 }], dst: [{ ports: ["22"] }] }
      - name: no-ssh
        from: vpc-1
        action: deny
        match: { proto: tcp, dst: [{ ports: ["22"] }] }
```

In software, first match wins: the admin subnet's SSH matches `admin-ssh` and passes, and everyone else's matches `no-ssh`.
But the gateway installs only the deny in the NIC, so in the NIC, `no-ssh` would drop the admin subnet's SSH too.
So **this peering is enforced in software only**, a limit of today's offload software.
A deny that no earlier allow overlaps can be offloaded.

##### Variant 3: a separate meter for one service

The rules of [Limiting a service separately from the rest] give HTTPS a `web` meter, and everything else a `bulk` meter.
HTTPS matches both rules, and only their order says it goes to `web`.
The gateway installs the NIC's rules with no order between them today, so **this peering is enforced in software only**.
Rules that name the same meter, or that cannot match the same packets (for example different destination prefixes or ports), can be offloaded.

## Ingress policy: protecting the gateway from floods

Peering rate limits apply late, after the gateway has looked up flows and checked ACLs.
To protect the gateway itself, use the **ingress policy**, which applies to traffic as soon as it arrives from a VPC.
Say an `internet` VPC sends you reflected NTP floods, and you want to cap everything else it sends at 2 million packets per second and 20 Gb/s.
Add this annotation to the `Gateway`:

```yaml
apiVersion: gateway.githedgehog.com/v1alpha1
kind: Gateway
metadata:
  annotations:
    gateway.alpha.githedgehog.com/ingress-policy: |
      {
        "version": 0,
        "meters": { "inbound": { "pkts": { "rate": "2M" }, "bits": { "rate": "20G" } } },
        "rules": [
          { "from": "internet", "match": { "proto": "udp", "src": [{ "ports": ["123"] }] }, "action": "drop" },
          { "from": "internet", "action": "police", "meter": "inbound" }
        ]
      }
```

- The first rule **drops** all UDP traffic from source port 123 (NTP replies) that `internet` sends.
- The second rule **polices** everything else that `internet` sends with the `inbound` meter.
- Traffic from other VPCs is not affected.

Unlike peering rate limits, the ingress policy:

- applies to everything a VPC sends, including traffic that an ACL would drop later on: a flood of denied traffic still uses up the meter, which is the point;
- matches on the source VPC only, since the gateway has not decided where a packet goes yet;
- can drop traffic outright, with no meter;
- counts the packet as it arrives, VXLAN encapsulation included;
- on mlx5 NICs, is usually enforced by the NIC, before the gateway's CPUs see the packets (see [NIC offload]).

A rule without `from` applies to every VPC.
Its `match` takes the same fields as in peering rate limits (see [Match syntax]), except that it has no destination VPC.
A meter that several rules name is one budget for all of them, even across VPCs: give each VPC its own meter to limit them separately.

Ingress meters work like peering meters: they also take a `burst` and an `excess` (see [Allowing bursts and marking excess traffic]).
A burst lets a VPC's normal short bursts through, and an `excess` with `setDSCP` marks the traffic above the committed rate instead of dropping it.
As for peering rate limits, [each gateway has its own budget](#each-gateway-has-its-own-budget):
with the policy above, every gateway lets through up to 2 million packets per second and 20 Gb/s from `internet`.

## Reference

### Common rules

- Values are JSON strings, and each policy carries `"version": 0`.
  Any other version is rejected.
- Parsing is strict.
  Unknown fields, unknown `gateway.alpha.githedgehog.com/` keys, and annotations on the wrong object are all errors.
  For example, `rate-limits` on the `Gateway` is rejected, and so is `ingress-policy` or `attempt-offloads` on a peering.
  Annotations outside the `gateway.alpha.githedgehog.com/` prefix are ignored.
- **An invalid annotation rejects the whole configuration, not just the rate limit.**
  The gateway keeps running its last good configuration, ACLs and peerings included.
  The gateway logs `Failed to convert K8sGatewayAgent to ExternalConfig: ...` or `Failed to apply the config for genid ...`,
  and the applied generation in the `GatewayAgent` status does not advance.
  The configuration validator runs the same checks, so tooling built on it catches these errors before they reach a gateway.
- Fabric copies the `githedgehog.com/` annotations of the `Gateway` and of each `GatewayPeering` into the `GatewayAgent`,
  so every gateway serving a peering gets that peering's annotations.

### Meters

A meter has a `bits` component (bandwidth), a `pkts` component (packet rate), or both.
At least one is required.

| Field            | Required | Meaning                                                                                                    |
|------------------|----------|------------------------------------------------------------------------------------------------------------|
| `rate`           | yes      | Committed rate, in bits/s for `bits` (a multiple of 8, see below) and packets/s for `pkts`.                |
| `burst`          | no       | How long a burst each rate absorbs, as a duration. Default `100ms`.                                        |
| `excess.rate`    | no       | Excess rate, in the same unit as `rate`. Without `excess`, nothing is ever yellow.                         |
| `excess.setDSCP` | no       | DSCP (0–63, as a number or a numeric string) written into yellow packets. Without it, they pass unchanged. |

**Rates** use [Kubernetes Quantity] syntax: `500M` (500 × 10⁶), `1.5G`, `1Gi` (2³⁰), `8e6`, or a bare JSON number.
They are exact, with no floating point involved, and must be positive.

- A `bits` rate is written in **bits** per second, but the meter counts whole **bytes** per second.
  So the value, once its suffix is applied, must be a multiple of 8.
  For example, `"8"` (1 byte/s), `"1k"` (125 bytes/s) and `"500M"` are accepted.
  `"9"` and `"1.5k"` (1500 bits/s, or 187.5 bytes/s) are rejected with `rate must resolve to whole bytes per second`.
  This applies to `excess.rate` too.
- A `pkts` rate must be a whole number of packets per second.
- The limit is 2^63 − 1.

**Bursts** use [Go duration] syntax (`100ms`, `0.05s`, `1m30s`).
The amount a rate absorbs is the rate times the duration, for the committed and the excess rate alike.
With the default burst, small amounts are rounded up to hold at least one packet: 9216 bytes for `bits`, 1 packet for `pkts`.
An explicit `burst` too short for that is rejected.

### Peering rate limits

On a `GatewayPeering`, `gateway.alpha.githedgehog.com/rate-limits` holds:

- `meters` (required): the meters of this peering, by name; see [Meters](#meters).
  A meter that no rule names is allowed: it shows in the CLI, but charges nothing.
- `rules` (required, ordered): each rule has these fields.
  - `from`, `to`: VPC names, which must be the peering's two VPCs.
    - With both set, the rule applies in that direction.
    - With one set, the other is inferred.
    - With **neither** set, the rule applies in **both directions with one shared meter**, so the meter limits the sum of both directions.
  - `match` (optional): see [Match syntax].
    Without it, the rule matches all traffic in its direction.
  - `meter` (required): the name of a meter of this annotation.

### Ingress policy

On the `Gateway`, `gateway.alpha.githedgehog.com/ingress-policy` holds:

- `meters` (optional, required if a rule polices): see [Meters](#meters).
  There is one ingress policy per gateway, so a meter is shared by every rule that names it, whatever the VPC.
- `rules` (required, ordered, first match wins): each rule has these fields.
  - `from` (optional): a source VPC name.
    Without it, the rule applies to every VPC known when the configuration is applied, and they all draw on the same meter.
  - `match` (optional): see [Match syntax].
    There is **no `to`**, because the destination VPC is only decided later.
    `vpcSubnet` is allowed in `src` only, and only when `from` is set.
    Addresses are not bounded by any peering, so an empty side means every address of the family.
    A rule naming no address matches both IPv4 and IPv6.
  - `action`: `"drop"` (no meter allowed) or `"police"` (`meter` required).
- Packets that match no rule continue unaffected.
- `setDSCP` rewrites the DSCP of the VPC's packet, not of the VXLAN encapsulation.
- A `police` rule does not charge packets that did not arrive VXLAN-encapsulated, since they have no outer length: they pass.
  `drop` rules apply to them regardless.

| Aspect         | Peering rate limits                               | Ingress policy                                                         |
|----------------|---------------------------------------------------|------------------------------------------------------------------------|
| Configured on  | `GatewayPeering`                                  | `Gateway`                                                              |
| Applies        | after the flow filter and ACLs, before NAT        | first, before flow lookup and ACLs                                     |
| Sees           | only traffic the ACL allowed, toward a known peer | everything a VPC sends to the gateway, including traffic later dropped |
| Matches on     | source VPC, destination VPC, 5-tuple, TCP flags   | source VPC, 5-tuple, TCP flags                                         |
| Address bounds | clipped to the peering's exposes                  | none                                                                   |
| Actions        | police                                            | drop, or police                                                        |
| Bytes counted  | the VPC's IP packet                               | the **outer** IP packet, VXLAN included                                |
| Meters shared  | within the peering                                | across the whole gateway                                               |

### Match syntax

Both policies accept this subset of the peering ACL `match`:

```json
"match": {
  "proto": "tcp",
  "src": [{ "cidr": "10.1.0.0/16", "ports": ["1024-65535"] }, { "vpcSubnet": "frontend" }],
  "dst": [{ "ports": ["443", "8443"] }],
  "tcpFilters": { "flags": { "syn": true, "ack": false } }
}
```

- `proto`: `"tcp"`, `"udp"`, or a protocol number such as `"1"` for ICMP or `"58"` for ICMPv6.
  Names such as `"icmp"` are rejected.
  Without it, any protocol matches.
- `ports` (a list of single ports or `a-b` ranges) requires `proto` `tcp` or `udp`.
  An empty list is an error; leave the field out to match all ports.
- Each `src` or `dst` entry has `cidr` or `vpcSubnet` (not both), `ports`, or an address and `ports`.
  An entry with only `ports` matches those ports on any address the rule can match (see [Matching](#matching)).
- `tcpFilters.flags` requires `proto: "tcp"`.
  `true` means the flag must be set, `false` means it must be clear, and a flag left out is not checked.
- Unlike the ACL `match` on the CRD, unknown fields are rejected, so a typo cannot silently widen a match.
- **Fragments**: fragments after the first carry no ports.
  They never match a `proto` such as `tcp`, `udp` or `1`, nor a `ports` filter.

### Matching

These apply to peering rate limits.

- **First match wins.**
  At most one rule, and so at most one meter, applies to a packet.
  A packet that matches no rule is not rate limited.
  An earlier rule with a broad match shadows a later, more specific one, even when the later prefix is longer.
  A packet never falls through to a later rule, even if the meter of the rule it matched lacks a component.
- Addresses are matched **before NAT**, as the sending VPC sees them:
  - `src` is the sender's **private** address, which must be within what the sending VPC exposes in this peering.
  - `dst` is the destination the sender addresses: the peer's public (exposed, `as`) address, or its private address if the peer uses no NAT.
- Prefixes are bounded by the peering, as for ACLs:
  - A `src` or `dst` left out, or an entry with only `ports`, means "everything this side exposes in the peering".
  - A prefix partly outside the peering is silently clipped to it.
  - A prefix entirely outside the peering is an error, and the configuration is rejected.
  - A peer with a default expose (`default: true`, for example an "internet" VPC) makes "everything" mean any address.
- `vpcSubnet` in `src` names a subnet of the `from` VPC.
  In `dst`, it names a subnet of the `to` VPC, which is a private address.
  Behind NAT, that is not what the sender addresses, so it is clipped or rejected: use `cidr` with the public prefix instead.
- Some packets match no rule, so they pass unlimited:
  packets of the other IP family than the rules, non-IP packets, and packets whose upper-layer protocol cannot be determined.

| Peering setup                          | `src` matches           | `dst` matches                            |
|----------------------------------------|-------------------------|------------------------------------------|
| No NAT                                 | sender's private prefix | peer's private prefix                    |
| Static NAT on the peer                 | sender's private prefix | peer's `as` (public) prefix              |
| Masquerade on the sender (client side) | sender's private prefix | peer's address                           |
| Replies toward a masqueraded client    | server's address        | the client's masquerade (public) address |
| Port forwarding on the peer            | sender's private prefix | the forwarded public address and port    |

The ingress policy sees the same pre-NAT addresses, since it applies even earlier.
It is not bounded by a peering, so a match on any address is accepted.

One exception: ICMP errors (such as "destination unreachable") about a masqueraded or port-forwarded connection.
The gateway translates them before the peering rate limits apply, so peering rules see their translated addresses,
while the ingress policy sees them as they arrive.
For example, an ICMP error sent toward a masqueraded client has the client's private address,
so a rule matching the client's public masquerade address does not match it.

### Byte limits in the NIC and in software

When a peering is [offloaded](#what-runs-in-the-nic), its `bits` meters run twice: first in the NIC, then in software.
The two do not count the same bytes:

- Software counts the VPC's IP packet, after VXLAN decapsulation.
- The NIC meters the packet before decapsulation, so it also counts up to 72 bytes of headers per packet:
  the outer Ethernet, IPv4, UDP and VXLAN headers, an outer VLAN tag, the VPC's Ethernet header, and the FCS.

To make up for these extra bytes, the NIC's rate is set about 14% higher than the configured one, which is exact for 512-byte packets.
Below that size, the NIC limits first, below the configured rate.
Above it, the NIC is looser, and software limits at the configured rate.

For example, with `{"bits": {"rate": "500M"}}` on an offloaded peering:

| Packet size (IP bytes) | NIC counts | NIC allows | Effective limit | Set by   |
|------------------------|------------|------------|-----------------|----------|
| 64                     | 136        | 268 Mb/s   | **268 Mb/s**    | NIC      |
| 128                    | 200        | 365 Mb/s   | **365 Mb/s**    | NIC      |
| 256                    | 328        | 445 Mb/s   | **445 Mb/s**    | NIC      |
| 512                    | 584        | 500 Mb/s   | 500 Mb/s        | both     |
| 1024                   | 1096       | 533 Mb/s   | 500 Mb/s        | software |
| 1500                   | 1572       | 544 Mb/s   | 500 Mb/s        | software |
| 9000                   | 9072       | 566 Mb/s   | 500 Mb/s        | software |

These figures assume the NIC counts all 72 bytes and are before hardware rounding: a NIC that counts fewer allows more.
The rates are in the VPC's IP bytes, as software counts them.

What this means:

- For typical traffic, with mostly large packets, the configured rate is what applies.
- A stream of small packets, such as a flood of TCP SYNs or small UDP packets, is limited below the configured rate, down to about half for 64-byte packets.
- The packets the NIC drops are counted only in the NIC counters (`rate_limit_nic_packets_total`), not in the software rate-limit counters.
  So when the NIC limits, the software counters show less over-limit traffic than was actually dropped.
- If exact limits for small packets matter more than offload, set `attempt-offloads: "false"` on the `Gateway`.

Only peering `bits` meters are affected.
`pkts` meters count packets, which are the same in the NIC and in software.
Ingress `bits` meters count the outer IP packet in software too, and the NIC allows enough for any packet size, so it never limits below the configured rate.

> [!NOTE]
> This discrepancy will be fixed as VXLAN decapsulation moves into the NIC.
> The NIC will then meter the VPC's packet after decapsulation, counting the same bytes as software.

## How it works

This section explains the gateway's behavior in more detail, for tuning and troubleshooting.

### Colors in detail

Each component is a color-aware, two-bucket marker in the MEF 10 coupled style ([RFC 2697] when there is no `excess`; see the `policer` crate).

- The committed bucket holds rate × burst tokens (bytes for `bits`, packets for `pkts`), and refills at the committed rate.
  A packet that finds enough tokens in it is green.
- The excess bucket holds excess rate × burst tokens, and refills at the excess rate.
  A packet that does not fit the committed bucket but fits the excess bucket is yellow.
  Committed tokens that overflow a full committed bucket also feed the excess bucket ("coupled").
- A packet that fits neither is red.
- A new meter starts with full buckets.

### Meters with both components

The `bits` component runs first, then the `pkts` component.
The second component is color-aware: it can keep a packet's color or make it worse, never better.
So a packet that `bits` colors yellow must fit the `pkts` excess bucket, which is empty without `pkts.excess`.

- A packet dropped by `bits` is not charged to `pkts`.
- A packet that passes `bits` but is dropped by `pkts` has already used its `bits` tokens.
- If both components mark a packet yellow, the `pkts` component's `setDSCP` is applied last and wins.

### What is counted

- A peering `bits` meter counts the VPC's IP packet as the VPC sent it: IP header and payload.
  VXLAN, Ethernet, FCS, preamble and gap are not counted.
  So a 1G limit carries more than 1 Gb/s on the wire.
  If the frame carries a trailer after the IP packet (beyond the 60-byte minimum frame), the trailer is counted too, because it gets forwarded.
- An ingress `bits` meter counts the outer IP packet, VXLAN encapsulation included.

### Accuracy and sharing across workers

- A meter is one budget for every rule that names it, across all worker threads of one gateway.
- Meters are **not** shared between gateways.
  When a gateway group has several gateways and traffic is spread across them,
  the total allowed rate is roughly the configured rate times the number of gateways carrying traffic.
- Workers lease tokens in small batches to avoid contention.
  A lease is about 100 µs of tokens, capped at a quarter of the bucket divided among the workers.
  As a result, a burst can exceed the bucket by up to one lease per worker, and tokens one worker holds are briefly unavailable to the others.
  The long-term rate is never exceeded.

### Where enforcement happens

```mermaid
flowchart LR
    rx[decap] --> ing[ingress policy]
    ing --> icmp[ICMP error handler] --> fl[flow lookup] --> ff[flow filter]
    ff --> cookie[SYN cookie checker] --> acl[ACL filter] --> rl[peering rate limits]
    rl --> syn[SYN proxy] --> snat[static NAT] --> pf[port forwarding] --> masq[masquerade] --> ft[flow tracker]
```

With [NIC offload], an mlx5 NIC may apply the ingress policy, ACL denies and peering rate limits before any of this.

### ACLs

- Peering rate limits apply **after** the ACL.
  Packets the ACL denies, including by its default action, are never charged.
- Rate limits apply to **every packet**, whatever the ACL scope.
  This includes replies that a `scope: flow` ACL allows because of flow state.
  To limit replies, write a rule for the reverse direction, or leave out `from` and `to` (one shared meter for both directions).
- A rate limit never allows traffic.
  It can only pass or drop what the ACL already allowed.
- The ingress policy applies **before** ACLs, so it charges and drops traffic that the ACL or flow filter would drop later anyway.

### Peerings and the flow filter

- A peering rate-limit rule matches on the source and destination VPC, as decided by the flow filter.
  Packets the flow filter drops (no route to a peer) never reach it.
- When a VPC has several peerings, each peering's rules apply only to traffic sent to that peering's remote VPC.
- Rules exist only while the peering does: removing a peering removes its rate limits and meters.

### SYN proxy

- The SYN cookie checker runs before the ACLs and rate limits.
  When a client's ACK echoes a valid cookie, the rate limiter sees the reconstructed SYN, not the ACK.
  A `tcpFilters: { flags: { syn: true } }` rule therefore sees that SYN.
- The SYN proxy runs after the rate limiter.
  SYNs the rate limiter drops get no proxied answer.
  Segments the proxy creates itself, such as its SYN-ACKs, are not charged to peering meters.

### NIC offload

On a gateway whose ports use mlx5 NICs with the DPDK driver, the gateway tries by default to enforce part of this policy in the NIC, before software.
`gateway.alpha.githedgehog.com/attempt-offloads: "false"` on the `Gateway` turns this off.
The only valid values are `"true"` (the default) and `"false"`.

The NIC is an **accelerator, not a replacement**:

- It only ever drops packets, and never rewrites one.
  It drops only what it judges red.
- Green and yellow packets continue to software, which applies the full policy again, including its own meters and DSCP rewrites.
  Software is still the authority.
- NIC meters are configured slightly **looser** than software, by rounding up and adding margins for encapsulation overhead and lease slack.
  For typical traffic, the software meter is what actually limits.

What is offloaded:

- **Peering policy is offloaded whole or not at all, per peering** (both directions, ACL denies and rate limits together).
  See [How the gateway decides](#how-the-gateway-decides) for when a peering stays in software,
  and which of its traffic goes to software even when it is offloaded.
  For peering meters with both components, only the `bits` component is enforced in the NIC.
- **The ingress policy is offloaded per rule.**
  A rule the gateway cannot install exactly in the NIC passes to software, together with the peering stage behind it.
  Ingress meters with both components are chained in the NIC.
  Unlike peering rules, ingress rules may match port ranges in the NIC.

> [!CAUTION]
> NIC byte meters count encapsulation and L2 overhead that software does not count.
> Peering `bits` meters are sized for packets of about 512 bytes or more.
> For a stream of small packets, the NIC may drop below the configured rate.
> It allows about 0.54× the configured rate for 64-byte packets, and about 1.09× for 1500-byte packets.
> Those drops appear only in the NIC counters (`rate_limit_nic_packets_total`), not in software's.
> If this matters for a deployment, set `attempt-offloads: "false"`.
> See [Byte limits in the NIC and in software](#byte-limits-in-the-nic-and-in-software) for a worked example.
> This will be fixed as VXLAN decapsulation moves into the NIC.

- NIC meters are per port.
  With several offloading ports, the NIC's combined allowance grows with the port count, and software still enforces the configured total.
- Offload state is visible only in metrics and logs, not the CLI (see [Observability]).
  If the NIC's state becomes unknown, the gateway turns offload off on that port until it restarts, and software enforces everything.
  In rare cases, the NIC may keep enforcing its old policy: see [Known gaps and caveats].

### Configuration changes

- A changed configuration is applied atomically per policy: workers pick up the new rules on their next packet burst.
- A meter whose name **and** profile (rates, bursts) are unchanged keeps its state.
  You can reorder or edit rules without resetting it.
- A meter whose profile changes starts again with full buckets, which allows one extra burst when the change is applied.
  Its counters carry over.
- Renaming a meter is the same as deleting it and creating a new one.
  Software Prometheus counters stay monotonic in both cases.
- Changing `setDSCP` alone keeps the meter's state.

## Recipes and pitfalls

The examples below show only the annotation's `meters` and `rules`, for a peering of `vpc-1` and `vpc-2`.

### A specific rule after a general one

```json
"rules": [
  { "from": "vpc-1", "meter": "all" },
  { "from": "vpc-1", "match": { "proto": "tcp", "dst": [{ "ports": ["443"] }] }, "meter": "web" }
]
```

The `web` rule never matches: HTTPS matches the first rule, and first match wins.
Put the specific rule first:

```json
"rules": [
  { "from": "vpc-1", "match": { "proto": "tcp", "dst": [{ "ports": ["443"] }] }, "meter": "web" },
  { "from": "vpc-1", "meter": "all" }
]
```

On a NIC that can offload, this peering then stays in software:
see [Variant 3](#variant-3-a-separate-meter-for-one-service).

### Several services share one budget

To give HTTPS and DNS 300 Mb/s between them:

```json
"meters": { "services": { "bits": { "rate": "300M" } } },
"rules": [
  { "from": "vpc-1", "match": { "proto": "tcp", "dst": [{ "ports": ["443", "8443"] }] }, "meter": "services" },
  { "from": "vpc-1", "match": { "proto": "udp", "dst": [{ "ports": ["53"] }] }, "meter": "services" }
]
```

All the traffic these rules match draws on `services`, whichever rule it matches, on all workers of the gateway.
Since the rules name the same meter, they can be offloaded.

### Traffic the ACL denies

In [Example: block SSH, cap the rest](#example-block-ssh-cap-the-rest), the ACL denies SSH from `vpc-1`.
An SSH flood from `vpc-1` is not charged to `uplink`, so the other traffic of `vpc-1` keeps its full 500 Mb/s.

Now say the `Gateway` also has this ingress policy:

```json
"rules": [ { "from": "vpc-1", "action": "police", "meter": "inbound" } ]
```

The ingress policy applies before the ACL, so the same SSH flood **is** charged to `inbound`, and can use up its budget.
To keep a flood that the ACL denies from using up an ingress meter, drop it with an ingress `drop` rule before the `police` rule.

### A masquerade peering

Say `vpc-1`'s clients reach a server at 10.2.0.5 in `vpc-2`, masqueraded as 203.0.113.10:

```json
"meters": {
  "requests": { "bits": { "rate": "200M" } },
  "replies":  { "bits": { "rate": "1G" } }
},
"rules": [
  { "from": "vpc-1", "match": { "dst": [{ "cidr": "10.2.0.5/32" }] }, "meter": "requests" },
  { "from": "vpc-2", "match": { "dst": [{ "cidr": "203.0.113.10/32" }] }, "meter": "replies" }
]
```

- Requests are matched with `dst` set to the server's address, as the clients send them.
- Replies are matched with `dst` set to the clients' **public** masquerade address, since rate limits apply before NAT.
  Without the second rule, replies are not limited.
- The replies always go through software, since only the clients' connections identify them.
  See [How the gateway decides](#how-the-gateway-decides).

### Static NAT on the destination

Say `vpc-2` exposes its servers, 10.2.0.0/24, as 192.0.2.0/24:

```json
"rules": [ { "from": "vpc-1", "match": { "dst": [{ "cidr": "192.0.2.0/24" }] }, "meter": "uplink" } ]
```

Write the public prefix, which `vpc-1` sends to.
With `"cidr": "10.2.0.0/24"`, the rule would name addresses outside what `vpc-1` sends to, so the configuration is rejected.

### A two-component meter with `excess` only on `bits`

```json
"meters": {
  "uplink": {
    "bits": { "rate": "500M", "excess": { "rate": "200M", "setDSCP": 10 } },
    "pkts": { "rate": "100k" }
  }
}
```

Traffic over 500 Mb/s is not marked and passed, as `bits.excess` suggests: it is dropped, because `pkts` has no excess.
Add `excess` to `pkts` as well, for example `"pkts": { "rate": "100k", "excess": { "rate": "40k" } }`.
See [Meters with both components](#meters-with-both-components).

### A low rate with large packets

```json
"meters": { "trickle": { "bits": { "rate": "8" } } }
```

This meter allows 1 byte per second, but with the default burst, it still holds 9216 bytes.
So a single jumbo frame passes after a quiet period, and then the meter takes over 2 hours to refill.
With an explicit burst too short for 9216 bytes, such as `"burst": "1s"`, the annotation is rejected.

### A total across several gateways

To cap `vpc-1` at about 1 Gb/s in total on a peering served by two gateways that share its traffic, give each gateway half:

```json
"meters": { "uplink": { "bits": { "rate": "500M" } } },
"rules": [ { "from": "vpc-1", "meter": "uplink" } ]
```

When a gateway is down, the total drops to 500 Mb/s.
See [Each gateway has its own budget](#each-gateway-has-its-own-budget).

### A typo in the annotation

```json
"meters": { "uplink": { "bits": { "rate": "500M", "burts": "50ms" } } }
```

`burts` is not a known field, so the annotation is invalid, and the **whole configuration is rejected**.
The gateway keeps its previous configuration, ACLs and peerings included, until the annotation is fixed.
Check the dataplane logs and the `GatewayAgent` status generation, or run the configuration validator first.
See [Common rules](#common-rules).

## Observability

In the CLI and in metrics, a meter's name is qualified by where it is defined:
`<peering name>/<meter name>` for a peering meter (for example `vpc-1--vpc-2/uplink`), and `ingress/<meter name>` for an ingress meter.

### CLI

`show rate-limits` lists every **peering** meter, with its rates and bursts in tokens (bytes or packets),
and its conforming, excess and over-limit packet and byte counts.
It then lists the rules in match order.
The ingress policy is not shown in the CLI.

### Prometheus

Software:

- `rate_limit_packets_total` and `rate_limit_bytes_total`: metering results per meter component.
  Labels: `policy` (`peering` or `ingress`), `meter`, `unit` (`bits` or `pkts`), `result` (`conforming`, `excess` or `over_limit`).
- `ingress_policy_dropped_packets_total{vni}`: packets that ingress `drop` rules dropped in software.

NIC (see [NIC offload]):

- `rate_limit_nic_packets_total`: NIC metering results.
  Labels: `port`, `policy`, `meter`, `unit`, `result` (`conforming` or `over_limit`).
- `nic_offload_ingress_dropped_packets_total{port,vni}`: packets that ingress `drop` rules dropped in the NIC.
- `acl_nic_dropped_packets_total{port}`: ACL denies enforced in the NIC.
- `nic_offload_vpcs`, `nic_offload_peerings_in_software`, `nic_offload_poisoned`, `nic_offload_stale_policy` (by `port`): offload state.
  `nic_offload_peerings_in_software` also counts peerings that need no NIC rule, so it is not a count of refusals.

For a meter with both components, a packet is counted in both, once per component.
Its `pkts` counts include only packets that `bits` did not drop.

Packet drop reasons in the packet statistics: `Dropped by rate limit` (a meter colored the packet red) and `Dropped by ingress policy` (an ingress `drop` rule).

## Known gaps and caveats

- **These are experimental annotations, not CRD fields.**
  The CRD schema does not check them: only the dataplane's converter does, on the gateway or in the validator.
  So a mistake shows up only when the configuration is applied, and rejects all of it: validate annotations before applying them.
  See [Common rules](#common-rules).
- **A meter's red action is always drop.**
  There is no "mark only" or "count only" mode, so you cannot try out a limit without dropping traffic.
  To see what a limit would do, start with a high rate, or with an `excess` rate that marks instead, and watch the counters.
  See [Allowing bursts and marking excess traffic] and [Observability].
- **Peerings cannot share a meter.**
  You cannot cap the total of several peerings, such as all the traffic of one VPC to its peers, with one meter.
  See [Meters belong to their peering](#meters-belong-to-their-peering).
- **Byte rates count IP bytes, not wire bytes.**
  A `bits` rate of 1G carries more than 1 Gb/s on the wire, once Ethernet and VXLAN headers are added.
  Leave room for this when sizing a rate against a link's capacity.
  See [What is counted](#what-is-counted).
- **Meters are per gateway, not per gateway group.**
  With several gateways sharing a peering's traffic, the total allowed is about the rate times the number of gateways, and drops when one fails.
  See [Each gateway has its own budget](#each-gateway-has-its-own-budget).
- **The ingress policy has no CLI view, and no per-rule counters.**
  To see what it does, use the Prometheus metrics: meter results per meter, and `drop` rule drops per source VNI only.
  See [Observability].
- **Common, stricter configurations are not offloaded today.**
  An allow-list ACL (`default: deny`), or overlapping rules with different meters, keep the whole peering in software,
  so the gateway's CPUs handle all of its traffic, including what is dropped.
  These are limits of the current offload software, not of the NIC.
  See [How the gateway decides](#how-the-gateway-decides).
- **NIC offload limits small packets harder.**
  On an offloaded peering, a stream of small packets is limited below the configured rate, down to about half for 64-byte packets,
  and those drops show only in the NIC counters.
  This will be fixed as VXLAN decapsulation moves into the NIC.
  See [Byte limits in the NIC and in software](#byte-limits-in-the-nic-and-in-software).
- **If the gateway loses track of a NIC's state, the NIC may keep enforcing an old policy.**
  When the gateway can no longer tell what rules a NIC port holds, it turns offload off on that port until the port restarts,
  and removes the port's NIC rules so that software enforces everything.
  In rare cases, it cannot remove them.
  The NIC may then keep enforcing the policy it had, and drop traffic the current policy allows, until the port restarts.
  To tell whether a port is in this state:
  - `nic_offload_stale_policy{port}` is 1 for that port (and `nic_offload_poisoned{port}`, which only says offload is off, is 1 too);
  - the dataplane logs an error containing `the NIC may enforce`.

  Restart the dataplane to clear it.
  See [Observability].
- **NIC offload covers mlx5 NICs with an IPv4 underlay only, and has been qualified on BlueField-3 and ConnectX-7.**
  On other NICs, everything is enforced in software.
  See [NIC offload].

[Limiting traffic between peered VPCs]: #peering-policy-limiting-traffic-between-peered-vpcs
[A basic limit]: #a-basic-limit
[Allowing bursts and marking excess traffic]: #allowing-bursts-and-marking-excess-traffic
[Limiting a service separately from the rest]: #limiting-a-service-separately-from-the-rest
[Using rate limits with ACLs]: #using-rate-limits-with-acls
[Protecting the gateway from floods]: #ingress-policy-protecting-the-gateway-from-floods
[Reference]: #reference
[How it works]: #how-it-works
[Recipes and pitfalls]: #recipes-and-pitfalls
[Observability]: #observability
[Known gaps and caveats]: #known-gaps-and-caveats
[NIC offload]: #nic-offload
[Match syntax]: #match-syntax
[Kubernetes Quantity]: https://pkg.go.dev/k8s.io/apimachinery/pkg/api/resource#Quantity
[Go duration]: https://pkg.go.dev/time#ParseDuration
[RFC 2697]: https://www.rfc-editor.org/rfc/rfc2697
