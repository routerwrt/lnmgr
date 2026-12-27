# Release notes

## v0.6

A milestone for Link Manager as a general-purpose Linux interface setup
and observation daemon, not just a RouterWRT component.

- Separate configuration intent, one-shot activation and observed readiness.
- Scalable epoll-based WAIT/WATCH handling, configurable listener budget,
  selective subscriptions and level/change conditions.
- Runtime graph ADD, DELETE and same-type REPLACE, intent export and
  offline validation with useful source diagnostics.
- Native static IPv4/IPv6 address and route configuration, observation,
  explicit routing tables, preferred source and onlink support.
- Bridges and VLAN filtering, Wi-Fi AP attachment, dummy/veth, bonding
  including LACP, MACVLAN/IPVLAN, VRF and stacked topology.
- Native IPv4/IPv6 tunnels, VXLAN/GENEVE, VTI/VTI6/XFRM, persistent
  TUN/TAP, IFB, WireGuard and upstream OpenVPN DCO netdevices.
- Generic link attributes and nine configurable/observable ethtool
  offload groups.
- CAN controller/CAN FD configuration, VCAN/VXCAN and CAN observation.
- Explicit external boolean signals for integration with independent
  monitoring, VPN and service processes.

Configuration and protocol versions remain 1. No automatic migration to
a different file format is required. Review feature-specific restrictions
and use offline check before deployment.

Development testing included a MIPS/musl Archer C50 RouterWRT target and
a Linux VM. A representative RouterWRT package at this milestone was
57,008 bytes compressed; this is not an installed-size or memory benchmark.
Physical CAN controller behavior, actual VPN sessions and device-specific
kernel/driver capabilities require appropriate additional testing.
