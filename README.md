# Link Manager (lnmgr)

**A small, event-driven network link and interface configuration manager for Linux.**

Link Manager is a standalone project, originally developed alongside RouterWRT.
It runs on ordinary Linux distributions and embedded systems without an
OpenWrt, UCI, systemd or other distribution-specific runtime dependency.

Link Manager provides a declarative, dependency-aware alternative to
many of the interface setup operations traditionally performed by ifupdown
and its external executors. The daemon uses Linux netlink and ioctls directly;
it does not need to launch ip, bridge, iw, ethtool or batctl to configure
supported features. Those tools remain useful for independent inspection
and debugging.

**v1.0** is the first stable release: native Linux interface configuration,
event-driven observation, validated runtime topology changes and hardened
graph, Netlink, daemon and control-socket handling. The configuration and
control protocol remain at version 1.

## Features

- Physical Ethernet, loopback, DSA and Wi-Fi AP bridge ports; hot-plug and
  externally managed interfaces (including PPP).
- Event-driven Wi-Fi station mode, authentication, association and port
  authorization observations.
- VLAN-aware bridges with STP, multicast and port settings (including
  learning and isolation); 802.1Q VLAN devices, all seven bonding modes,
  VRFs, dummy, veth, MACVLAN and IPVLAN.
- BATMAN-adv mesh and hard-interface configuration/observation, including
  BATMAN_IV and BATMAN_V when supported by the kernel.
- GRE, GRETAP, IPIP, SIT, IP6GRE, IP6GRETAP and IP6TNL; VXLAN and GENEVE;
  VTI, VTI6 and XFRM interfaces.
- Persistent TUN/TAP, IFB, WireGuard and upstream OpenVPN DCO netdevices.
- SocketCAN controller setup, CAN FD, VCAN and VXCAN pairs.
- MTU, Ethernet MAC address, alias, nine ethtool offload groups, Ethernet
  channel counts, ring sizes and pause configuration, multiple static
  IPv4/IPv6 addresses and routes, including explicit routing tables.
- IPv6 SLAAC and RA M/O flag observations, without configuring sysctls
  or implementing an address-acquisition protocol.
- Offline configuration validation with file, location and node diagnostics.
- JSON status and bounded, nonblocking event streams, one-shot readiness/change
  waits with optional timeouts, external boolean signals and runtime
  add/delete/replace of configuration nodes, including whole topology
  files and validated graph replacement via flush.
- On-demand 64-bit interface statistics, without polling or status/watch noise.

## Three distinct concepts

| Concept | Meaning |
| --- | --- |
| Intent | What is configured in the dependency graph; exported by `save`. |
| Activation | Optional, one-shot configuration of an enabled node with `auto: true`. |
| Observation/readiness | What the kernel and external signal producers report; exposed through `status`, `watch` and `wait`. |

An interface can be operational without having been activated by Link Manager.
Manual changes are observed, not continuously reverted. Removing a node from
the graph (including flushing the entire graph) does not delete or bring
down the kernel interface. Link Manager does not run DHCP, DNS, authentication, VPN key exchange, routing protocols,
firewalling, sysctl policy or failover policy; these remain separate components.

## Build and try

On Linux, in the source checkout:

```sh
make
./lnmgr check examples/basic_virtual.json
```

A C compiler, GNU make, libc development files and compatible Linux UAPI
headers are needed. Python 3 is used by some tests. Kernel support for a
specific virtual device or driver feature is needed only to use that feature.
The daemon requires Linux UNIX sockets, epoll and file locking; see the
[kernel requirements](docs/kernel-requirements.md) for the baseline, optional
drivers and the rationale for retaining flock on embedded targets.

Start with an isolated VM or other disposable Linux test environment.
Use the [getting started guide](docs/getting-started.md) for a self-contained
dummy interface example, manual installation and service setup, including
coexistence with other network managers.

## Command reference

| Command | Purpose |
| --- | --- |
| `lnmgr check FILE` | Validate a configuration offline, without kernel actions. |
| `lnmgr status [NODE]` | Current observations and activation diagnostics. |
| `lnmgr stats [NODE]` | On-demand 64-bit interface packet, byte, error and drop counters. |
| `lnmgr watch [NODE]` | Initial snapshot followed by JSON events. |
| `lnmgr wait NODE [CONDITION] [--timeout SECONDS]` | Wait for a level or change condition; optional deadline (exit 124). |
| `lnmgr dump` | Inspect graph structure, action availability and master information. |
| `lnmgr save` | Export current configuration intent to stdout. |
| `lnmgr add 'JSON'` or `lnmgr add -f FILE` | Validate and add a node or topology fragment; an envelope with `"flush": true` replaces the graph. |
| `lnmgr replace 'JSON'` | Replace one existing node's complete intent (same type). |
| `lnmgr delete NODE` | Remove a node from the graph only. |
| `lnmgr flush` | Remove all graph intent and observations; leave kernel devices untouched. |
| `lnmgr signal NODE NAME true\|false\|unset` | Publish an external boolean observation. |

The daemon normally runs as root; reading status/statistics, waiting and watching
do not require root. Mutating commands require the daemon's effective UID.
See the [security model](docs/security.md) before deploying on a multi-user host.

## Documentation

- [Getting started on Linux](docs/getting-started.md): build, install, configure,
  run and integrate with services.
- [Kernel requirements](docs/kernel-requirements.md): required Linux facilities,
  optional drivers and embedded build considerations.
- [Configuration reference](docs/configuration.md): JSON fields, device
  types, supported features and examples.
- [Auto-up semantics](docs/auto.md): activation, readiness and lifecycle.
- [Signals](docs/signals.md): kernel and external observations.
- [Control protocol and commands](docs/protocol.md): wire format, wait
  conditions, runtime graph changes and status fields.
- [Architecture and device-specific details](docs/architecture.md).
- [Design](docs/design.md), [scope and non-goals](docs/non-goals.md),
  [security](docs/security.md).
- [Configuration examples](examples/).
- [Release notes](CHANGELOG.md).
