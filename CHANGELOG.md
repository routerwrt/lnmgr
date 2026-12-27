# Release notes

## v0.7

A reliability, scripting and wireless observation milestone, building on
the device coverage introduced in v0.6.

- Nonblocking control connections and bounded, on-demand reply buffers;
  stalled or incomplete commands expire, and slow WATCH consumers are
  disconnected instead of blocking the event loop.
- Robust newline-delimited CLI framing handles split and coalesced
  responses, including large snapshots and intent exports.
- On-demand `stats [NODE]` reads eight unsigned 64-bit interface counters
  (RX/TX packets, bytes, errors and drops) without adding counters to
  STATUS, WATCH or SAVE. No periodic statistics collection.
- Successful CLI requests no longer print routine command traces to stderr.
- Optional `wait --timeout SECONDS`, with independent monotonic deadlines
  in the existing epoll loop. Timeout exits with status 124; zero checks
  once, and omission retains indefinite blocking.
- Four read-only nl80211 station signals: `sta_mode`, `sta_authenticated`,
  `sta_associated` and `sta_authorized`, available to STATUS, WATCH and
  WAIT. Unknown values remain unknown; AP activation is unchanged.
- Partial wireless RTNL notifications no longer overwrite complete link
  observations, preserving attributes, membership and lifecycle state.

Configuration and control protocol versions remain 1. SAVE still exports
intent, not runtime observations. These additions require no periodic
polling. Wireless authentication remains the responsibility of an external
supplicant. Authorization changes without a corresponding kernel event
may only become visible on later activity.

Development validation included automated control-stream, statistics,
deadline and wireless observation regression tests, as well as repeated
station reconnects using mac80211_hwsim on a Linux VM. Wireless
notification coverage can vary with drivers and supplicants.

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
