<!--
SPDX-License-Identifier: Apache-2.0
Copyright Open Network Fabric Authors
-->

# SYN proxy settings (experimental)

> [!WARNING]
> These settings are configured through a `gateway.alpha.githedgehog.com/*` annotation.
> It is an experiment, not an API commitment: the format and the behavior may change or go away.

The SYN proxy answers the SYNs of TCP clients with SYN cookies, and only
creates flows for the clients that complete the handshake. It protects the flow
table from SYN floods. It has three modes:

- `off` (the default): the proxy lets SYNs through.
- `on`: the proxy answers all SYNs of connections that get flows.
- `auto`: the proxy answers SYNs under pressure only:
  all of them while the flow table is nearly full,
  and those that a rate limit on SYNs lets through over its committed rate
  (see [Rate limiting](rate-limiting.md)).

## Setting the mode and the flow table thresholds

Add this annotation to the `Gateway`:

```yaml
apiVersion: gateway.githedgehog.com/v1alpha1
kind: Gateway
metadata:
  annotations:
    gateway.alpha.githedgehog.com/syn-proxy: |
      {
        "version": 0,
        "mode": "auto",
        "flowTable": { "onPercent": 10, "offPercent": 5, "minActive": "10s" }
      }
```

The value can be JSON, as in this example, or YAML if you want to add comments.

- `version` (required): `0`.
- `mode` (optional): `off`, `on` or `auto`. Default `off`.
- `flowTable` (optional): when the flow table turns the proxy on and off, in
  auto mode.
  - `onPercent` (required):
    the proxy turns on when the flow table reaches this percentage of its
    capacity, from 1 to 100. Default `80`.
  - `offPercent` (required):
    the proxy turns off again when the flow table is below this percentage of
    its capacity, from 1 to below `onPercent`. Default `70`.
  - `minActive` (optional):
    how long the proxy stays on at least, once the flow table turned it on, as
    a [Go duration] (`10s`, `1m30s`), up to a year. Default `60s`.

Without `flowTable`, or without the annotation, the defaults apply. Low
thresholds, or a small flow table capacity (`flowTableCapacity` in the
`Gateway` spec), make it easy to see auto mode at work in a test environment.

## The annotation and the CLI

The CLI can change the mode too, with `syn-proxy on`, `syn-proxy off` and
`syn-proxy auto`, and `show syn-proxy` shows the current mode and thresholds.

The gateway applies a setting from the annotation when the dataplane starts,
and then only when the setting changes. A mode set from the CLI stays until the
dataplane restarts or the `mode` in the annotation changes; other changes to
the configuration, including to `flowTable`, leave it alone. Removing a setting
from the annotation brings its default back.

The dataplane logs each change of mode or thresholds, and where it came from.

[Go duration]: https://pkg.go.dev/time#ParseDuration
