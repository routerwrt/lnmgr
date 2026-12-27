# Link Manager design

## Core principles

- Intent is explicit and exportable.
- Kernel reality is observed separately.
- Activation is one-shot, not continuous reconciliation.
- Readiness and activation are independent.
- Protocol and implementation are distribution-independent.
- Policy remains external.

## Responsibilities

- Linux: netdevices, protocol data paths, driver capabilities, routing
  tables and notifications.
- Link Manager: configured graph, dependency ordering, native link setup,
  static addresses/routes, observation and readiness/change notification.
- External components: DHCP, DNS, Wi-Fi and VPN sessions, dynamic routing,
  reachability measurement, routing/firewall policy, service supervision
  and user interfaces.

The daemon is an executor and event source, not a replacement for every
networking service. It can replace many interface setup scripts and
external command invocations without taking over their policy decisions.

See [architecture](architecture.md), [auto-up semantics](auto.md) and
[scope](non-goals.md).
