# Linux kernel requirements

Link Manager is Linux-native. Both executables use libc and Linux interfaces;
they do not require a separate netlink library, iproute2, ethtool, batctl,
iw, UCI, procd or any particular init system to perform their supported
operations. External tools remain useful for diagnosis, and external services
remain necessary for the protocols and policies they own.

## Baseline kernel configuration

For a normal IPv4-capable deployment, including a small RouterWRT image,
enable:

```text
CONFIG_NET=y
CONFIG_UNIX=y
CONFIG_INET=y
CONFIG_EPOLL=y
CONFIG_FILE_LOCKING=y
```

| Option | Why |
| --- | --- |
| `CONFIG_NET` | Linux networking, including rtnetlink and generic netlink, used for configuration and observation. |
| `CONFIG_UNIX` | The local AF_UNIX stream control socket, including kernel-provided peer credentials for authorization. |
| `CONFIG_INET` | IPv4 address and routing support; the native link and ethtool ioctl paths also open IPv4 datagram sockets. |
| `CONFIG_EPOLL` | Readiness-driven handling of Netlink, client connections, WAIT/WATCH and the shutdown signal pipe. No periodic observation polling is needed. |
| `CONFIG_FILE_LOCKING` | Exclusive flock-based daemon ownership of the control socket and safe restart handling. |

Build these into the kernel (or make applicable modular facilities
available before starting the daemon). IPv6 is optional on IPv4-only
systems: enable `CONFIG_IPV6` for IPv6 configuration, routes, SLAAC/RA
observations and IPv6 tunnel endpoints. Availability of individual attributes
also depends on the running kernel and driver. No single minimum kernel
version guarantees the entire feature set.

## Why file locking is required

The daemon acquires an exclusive, nonblocking `flock()` on
`/run/lnmgr.sock.lock` before binding or attempting stale-socket cleanup
at `/run/lnmgr.sock`. The lock descriptor stays open until shutdown.
A second cooperating daemon cannot acquire the same lock inode, even
if it runs in a different network or PID namespace sharing the same
runtime directory. The kernel releases the lock when the last descriptor
holding it is closed, including after process termination.

Unlike a PID file or a simple existence test, this does not depend on
PID visibility, PID reuse or manually deleting stale locks. The lock
file may legitimately remain after shutdown. Do not remove it while
lnmgrd may be running: replacing the file would create a different inode
and defeat the exclusion mechanism.

A separate pathname check protects against conflicts with an unrelated
socket or file. lnmgrd distinguishes an already-running instance from
a live endpoint conflict or an unexpected file at its socket path. It
only removes an owned socket that refuses a connection and whose inode
still matches, and only unlinks its own socket on cleanup. These checks
assume a trusted runtime directory; they are not protection against
privileged processes deliberately replacing its files.

On embedded kernels `CONFIG_FILE_LOCKING` can be disabled to save space,
but lnmgrd deliberately requires it rather than implementing a second
locking mechanism. The small kernel cost buys reliable ownership and
crash/restart behavior. There is no unsafe fallback if flock is unavailable.

If running multiple namespace-isolated instances, give each a separate
runtime directory (for example via mount namespace isolation), with the
fixed socket path visible to its intended clients. A network namespace
alone does not isolate a shared filesystem path. Link Manager does not
create or manage network namespaces.

## Optional feature support

Enable only the kernel facilities and drivers needed by your topology.
The following are representative upstream Kconfig names, not a complete
configuration fragment: dependencies, naming and available options can
vary by kernel release and downstream tree. Optional tristate drivers
may be modules; ensure they are available when configuring the device.

| Feature | Kernel facility / typical Kconfig options |
| --- | --- |
| Physical Ethernet, switch ports | Appropriate NIC, PHY and switch driver; DSA or switchdev as appropriate for the hardware |
| Bridge and bridge VLAN filtering | `CONFIG_BRIDGE`, `CONFIG_BRIDGE_VLAN_FILTERING` (multicast settings also depend on bridge multicast support) |
| 802.1Q VLAN devices | `CONFIG_VLAN_8021Q` |
| Bonding | `CONFIG_BONDING` |
| Dummy and veth | `CONFIG_DUMMY`, `CONFIG_VETH` |
| MACVLAN / IPVLAN | `CONFIG_MACVLAN`, `CONFIG_IPVLAN` |
| VRF | `CONFIG_NET_VRF` and its L3 master/routing-table dependencies |
| IPv4 GRE / GRETAP, IPIP, SIT | `CONFIG_NET_IPGRE`, `CONFIG_NET_IPIP`, `CONFIG_IPV6_SIT`, respectively |
| IPv6 GRE / GRETAP, IP6TNL | `CONFIG_IPV6_GRE`, `CONFIG_IPV6_TUNNEL` |
| VXLAN / GENEVE | `CONFIG_VXLAN`, `CONFIG_GENEVE` |
| VTI / VTI6, XFRM | `CONFIG_NET_IPVTI`, `CONFIG_IPV6_VTI`, `CONFIG_XFRM_INTERFACE` |
| TUN / TAP | `CONFIG_TUN` and access to `/dev/net/tun` |
| IFB | `CONFIG_IFB`; tc classifiers/actions/qdiscs are separate facilities |
| WireGuard | `CONFIG_WIREGUARD` |
| OpenVPN DCO | Upstream ovpn driver (`CONFIG_OVPN` where available), not the legacy out-of-tree ovpn-dco interface |
| CAN / VCAN / VXCAN | `CONFIG_CAN`, appropriate controller driver and CAN device support, `CONFIG_CAN_VCAN`, `CONFIG_CAN_VXCAN` |
| BATMAN-adv | `CONFIG_BATMAN_ADV`; `CONFIG_BATMAN_ADV_BATMAN_V` for BATMAN_V; optional BLA, DAT and multicast support |
| Wi-Fi AP/STA observation | Appropriate radio/firmware and `CONFIG_CFG80211` (nl80211); `CONFIG_MAC80211` for drivers using that framework |
| Ethernet parameters and offloads | Driver support for the ethtool ioctls; `CONFIG_ETHTOOL_NETLINK` for the ethtool monitor notification family |
| IPv6 RA / SLAAC observation | `CONFIG_IPV6`, plus kernel support for the observed address provenance and RA flags |

BATMAN_IV is available without BATMAN_V. BLA, DAT and multicast features
depend on `CONFIG_BATMAN_ADV_BLA`, `CONFIG_BATMAN_ADV_DAT` and
`CONFIG_BATMAN_ADV_MCAST` respectively. Do not configure settings requiring
a compiled-out algorithm or feature. The kernel can reject the operation.

The ethtool configuration backend uses native ioctls, not the ethtool
program. Asynchronous ethtool observation uses its optional Generic Netlink
monitor group, with targeted reads of actual settings. Driver support for
channel counts, rings, pause or individual offload flags is not implied by
the presence of an interface. Similarly, missing optional notification
families or attributes can limit observations.

Use `lnmgr check FILE` to validate the configuration before activation,
but remember that it cannot probe the target hardware or kernel. Inspect
STATUS for any rejected operations. Unknown or unavailable observations
are not fabricated from intent.

## Embedded and general-purpose deployments

- No kernel modules for unused virtual devices need be shipped solely
  because the parser recognizes their node types.
- Provide a writable, trusted /run and run lnmgrd with the privileges
  required to configure networking (normally as root).
- Keep protocol policy external: lnmgrd does not read or write sysctls,
  run a DHCP client, authenticate Wi-Fi, manage VPN keys or install
  firewall rules. Kernel forwarding, RA acceptance and routing policy
  belong to the system administrator or external components.
- Keep interface ownership separate from other network managers. Native
  control and observation do not imply continuous enforcement.
- Use the existing process supervisor to restart after fatal daemon
  errors. A daemon exit does not tear down the configured netdevices.

See [getting started](getting-started.md), [configuration](configuration.md),
[architecture](architecture.md) and [security](security.md).
