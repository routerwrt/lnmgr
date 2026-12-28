# Scope and non-goals

Link Manager manages explicitly configured topology and local static
network configuration, and observes runtime state. It is not a policy engine.

The following remain outside v1.0:

- Automatic selection of a "best" link, WAN failover or reachability probing.
- DHCP, DNS, SLAAC/RA protocol policy, sysctl management, routing
  protocols, policy-routing rules and firewall rules.
- Wi-Fi authentication, VPN key/session management and IPsec SAs.
- Packet processing in userspace, tc shaping/classification rules and
  hardware offload policy beyond explicitly configured interface features.
- Interfaces or graph nodes inferred from discovered devices.
- Continuous drift correction, automatic kernel teardown on DELETE or
  FLUSH, and atomic kernel transactions or rollback. Multi-node graph
  changes are validated before acceptance; activation is separate.
- Network namespace placement, a GUI or desktop connection management.

Link Manager is suitable for embedded systems, servers, labs and Linux
installations using explicit network topology. It can coexist with
other managers when interface ownership is deliberately separated.
It is not a drop-in replacement for every ifupdown-ng executor or a
complete desktop network management suite.

See [getting started](getting-started.md) and [the configuration reference](configuration.md).
