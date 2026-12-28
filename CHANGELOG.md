# Release notes

## v1.0

First stable release, building on the device coverage and event-driven
control protocol of v0.7. Configuration and protocol versions remain 1.

### Configuration and observation

- Read-only IPv6 SLAAC provenance and RA M/O flag signals
  (`slaac`, `ra_managed`, `ra_other`) for STATUS, WATCH and WAIT.
  IPv6 protocol and sysctl policy remain external.
- Native BATMAN-adv mesh and hard-interface setup: 11 mesh settings,
  three hard-interface settings, native membership, actual hard-interface
  activity and observation. BATMAN_IV and BATMAN_V are supported when
  available in the target kernel; VLAN uppers and bridge membership work
  with the same graph model.
- Ethernet channels, rings and pause configuration (4 + 4 + 3 attributes),
  with current values and maximum counts in STATUS/WATCH. Settings follow
  ethtool naming and remain subject to driver support.
- Expanded bridge and bridge-port configuration and observation: nine
  additional bridge attributes and ten port attributes, including STP, timers,
  learning, isolation, flooding and multicast settings; actual STP
  port state is observed separately from graph readiness.

### Runtime graph management

- `add -f FILE` accepts a single node or a versioned topology fragment.
  The daemon stages and validates the entire resulting graph, including
  forward references, before changing live intent.
- `flush` removes all graph nodes without changing kernel devices.
  A version-1 JSON envelope with `"flush": true` validates a replacement
  graph before discarding the old graph; failure leaves old intent intact.
  New activation remains one-shot and is not a kernel transaction.
  Old WAIT lifecycles end; WATCH reports graph deletion/addition; SAVE
  continues to export only current intent.

### Robustness

- Hardened graph dependency validation, cycle detection, evaluation
  ordering and failure propagation.
- Bounded Netlink requests using monotonic receive deadlines; interrupted,
  truncated or incomplete observations are not silently accepted as
  complete. Resynchronization is bounded and event-driven.
- Safer daemon startup/shutdown and descriptor cleanup; mandatory socket
  failures terminate the daemon rather than spin. Exclusive flock-based
  control-socket ownership, stale-socket detection, inode-checked cleanup
  and distinct diagnostics for an existing daemon and pathname conflicts.
- Checked allocation and serialization failures, cleanup of staged graph
  state, observation invalidation on incomplete data, and bounded client
  buffering. Allocation failure is not treated as an ordinary signal
  change or successful configuration update.
- Each asynchronous Netlink receiver processes at most 32 receive
  attempts per dispatch, so control requests, shutdown and WAIT deadlines
  get opportunities to run during sustained kernel activity. No periodic
  polling or new timer loop is introduced.

### Deployment and validation

The Linux kernel must provide UNIX sockets, epoll and file locking
(`CONFIG_FILE_LOCKING=y`). See [kernel requirements](docs/kernel-requirements.md)
for the rationale and optional feature dependencies. Link Manager still
requires no iproute2, ethtool, batctl or distribution-specific executor at
runtime for the supported configuration operations.

Development validation included a Linux VM and RouterWRT on an Archer C50,
including isolated veth RA/SLAAC tests, bridge/STP observation, Ethernet
parameters, runtime graph validation and flush, and a 100,000-operation
Netlink event stress test during which a two-second WAIT expired with
status 124. Device, driver and kernel capabilities vary; these tests do
not establish support for every hardware combination.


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
