# lnmgr Architecture

This document describes the core invariants and responsibilities of lnmgr.
It also documents the supported device-specific behavior and observation limits.

## Core model

lnmgr separates **intent**, **activation**, and **readiness**.

- **Intent**: whether to monitor a node (enabled) and permit initial actions (auto)
- **Activation**: optional one-time administrative action (e.g. `ip link set up`)
- **Readiness**: operational usability from observed presence, signals and explicit dependencies

These concepts are distinct: dependencies can gate activation, but
a successful activation is neither necessary nor sufficient for readiness.

## Node lifecycle

A node progresses through the following logical states:

- `INACTIVE`  – disabled or not yet evaluated
- `WAITING`   – enabled, but not ready
- `ACTIVE`    – ready for use
- `FAILED`    – activation failed (explicit error)

### State transitions

- `INACTIVE → WAITING`
  - caused by enable intent when the node is not ready
  - no activation implied

- `WAITING → ACTIVE`
  - observed presence (for netdevices), required signals and explicit dependencies are satisfied

- `ACTIVE → WAITING`
  - presence, a required signal or an explicit dependency is lost

Signals **never** cause deactivation.

## Activation rules

- Activation is **idempotent**
- Automatic activation happens **once per device lifecycle**, only if `auto: true`
- Activation does not require carrier; device-specific prerequisites (such as AP mode) still apply
- Loss of signals does **not** trigger deactivation

Graph DELETE, FLUSH, disabling a node and passive REPLACE do not
deactivate an interface. Pure observation does not administratively change it.

## Signals

Signals represent **operational conditions**, not commands.

Examples include kernel carrier, administrative state and AP mode, plus
custom observations such as tunnel availability or SLA reachability
published by an external producer.

Signals may change frequently. They do not cause deactivation or
continuous reconciliation. A prerequisite becoming satisfied can permit
the initial activation attempt of a dependent node.

## Netlink handling

- Request/response paths validate kernel sender, message framing and
  request sequence. A shared receive helper uses a one-second absolute
  monotonic deadline for a request, including multipart replies and
  interrupted receives. Waiting for socket readability is not periodic
  polling of device state.
- Complete dumps establish observation baselines; interrupted, truncated
  or lost observations are invalidated rather than interpreted as empty
  state. Resynchronization on kernel activity is bounded (up to three
  snapshot passes per observation cycle for RTNL).
- Partial RTNL notifications preserve unrelated known link attributes;
  missing observations do not manufacture false values.
- Each asynchronous RTNL, nl80211, ethtool or BATMAN-adv receive handler
  processes at most 32 receive attempts per dispatch, including retries.
  Whole datagrams are processed, not split at the batch boundary.
  Level-triggered epoll reports unread messages again, allowing pending
  control work, deadlines and shutdown to make progress between batches.
- Runtime events trigger evaluation and notifications reporting effective
  state, not a replay of every intermediate event. There are no periodic
  device queries. Silent changes can remain unobserved until a relevant
  kernel event or resync.

These limits bound individual receive waits and event draining, not the
total latency of every graph evaluation or multi-operation activation.

## Graph and daemon robustness

Startup and runtime ADD/REPLACE share the parser and dependency validator.
New nodes are staged, checked for duplicate IDs, missing dependencies and
cycles, and installed only after successful validation. Structural
dependencies and explicit readiness requirements retain distinct roles.
FLUSH discards graph ownership and runtime observations only. ADD with
flush validates against a separate, empty graph before committing a new
graph. Kernel operations occur afterwards, without rollback.

Allocation failures are checked through graph construction, observer
storage and control serialization. Incomplete observations are invalidated;
failed staging is cleaned up rather than installed. Errors are propagated
rather than treated as successful actions. Memory consumption still depends
on actual configured topology, address/route sets and subscriber snapshots.

The daemon uses nonblocking control I/O, epoll with close-on-exec,
a signal pipe for shutdown, finite command/reply budgets and independent
monotonic WAIT deadlines. Slow subscribers are disconnected; ordinary
reply buffering is allocated on demand and bounded. Mandatory socket
failure exits for supervisor recovery; optional observation sources can
become unavailable without taking down the service. An exclusive flock
protects the control socket lifecycle. See [protocol limits](protocol.md#12-listener-budget),
[security](security.md) and [kernel requirements](kernel-requirements.md).

## Layering

- `src/graph.c` resolves dependencies and evaluates the graph
- `src/actions/` and `src/kernel/` perform activation and kernel operations
- `lnmgrd` observes kernel state and reports status
- Policy is explicitly outside the graph

If these boundaries blur, bugs follow.

## Externally created netdevices

Type `netdev` observes any existing kernel netdevice by its configured
interface name, without requiring a type-specific driver or protocol
implementation. The old type name `link` is accepted as an alias; SAVE
writes `netdev`. Type `ppp` uses the same lifecycle and observation
mechanism for PPP interfaces. It does not negotiate PPP, create devices,
or start pppd. Neither type asserts the actual kernel link kind.

Typically these nodes use `enabled: true, auto: false`. Presence,
administrative state, carrier, addresses, routes, actual master and
custom signals work through the existing observation and WAIT/WATCH
interfaces. Deletion clears the old kernel observations; reappearance
starts a new lifecycle, even if the interface name is reused.

An explicit `auto: true` permits supported configured attributes, offload, static address and route
actions once the external interface appears, but does not bring it up
administratively or create it. The producer owns its administrative
state. Use a typed L2 node for configured bridge or VLAN-parent intent;
the generic type does not promise Ethernet capability. See
`examples/external_netdevs.json`.

## VLAN interfaces

A node of type `vlan` specifies a configured lower-link `parent` and
`vid` (1–4094). It creates an 802.1Q netdevice, then activates it once its
parent's activation has succeeded, or an externally managed parent has
been observed present. Parent carrier is not a materialization
prerequisite. Operational readiness still follows the VLAN's own RTNL
signals. Existing VLAN interfaces are reused only when their parent, VID and
protocol match the requested configuration.

VLAN interfaces can join a VRF but cannot themselves be enslaved to a
bridge in this release. Bridge VLAN filtering and membership are separate operations.
Automatic rematerialization on deletion of a virtual interface is not
implemented. Passive virtual interfaces are observed without creation.

## VLAN-aware bridges

A bridge optionally has a `bridge` feature with `vlan_filtering: true`
and a `vlans` array. The latter describes bridge-local (`self`) membership.
A member interface has `master: "br-lan"` and optionally a `bridge-port`
feature with its own `vlans` array, as in `examples/bridge_vlan.json`.

Each entry has a VID (1–4094), with optional boolean `pvid` (ingress
classification) and `untagged` (egress tag removal). Both default to false,
so `{"vid": 100}` means tagged membership, without a PVID. Only one PVID
per device is allowed. Explicit membership is not inherited from the bridge;
port membership does not imply bridge-local membership.

By default an aware bridge is created with `vlan_default_pvid 0` to avoid
implicit VLAN 1 entries. An explicit `vlan_default_pvid` (0–4094) overrides
this creation policy, so a nonzero value opts into kernel-created
default VLAN memberships. Explicit membership is installed before
administrative activation.
With default PVID 0, a port without memberships on an aware bridge will
not switch VLAN traffic.
Plain bridges retain Linux defaults unless explicitly configured. A VLAN netdevice such as `br-lan.100`
is separate from membership; for host access on an aware bridge configure
the corresponding bridge-local VID too.

SAVE serializes the configured VLAN memberships and filtering policy.
Existing bridges are accepted only with matching filtering policy (and
default PVID 0 for aware bridges unless explicitly overridden; an explicit
default PVID must match even on an unaware bridge). Activation adds requested memberships;
it does not remove stale memberships on existing devices or reconcile
live configuration changes. Test changed VLAN configurations on a clean
bridge or after reboot.

### Bridge and bridge-port parameters

The bridge feature retains explicitly configured STP, FDB ageing and
multicast settings. Timers are unsigned seconds and converted to kernel
clock units with `_SC_CLK_TCK` (overflow checked). Bridge attributes are
sent via RTNL after materialization, before self VLAN membership and UP.
Bridge-port attributes are sent after attachment and before VLAN membership
and UP (including Wi-Fi ports, whose administrative state stays external).
Only selected fields are sent; explicit false/zero is distinct from omission.
Kernel/driver errors surface as `bridge_set` or `bridge_port_set` and
stop that activation attempt. Kernel STP controls actual forwarding state;
lnmgr does not implement STP or manage FDB/MDB entries.
STATUS/WATCH decode actual bridge and bridge-port parameters from the
existing RTNL link snapshots (including actual slave kind). AF_BRIDGE
NEWLINK PROTINFO updates merge port attributes, including STP port state,
without touching general link state. VLAN-only and AF_BRIDGE DELLINK
notifications do not imply device removal. The link revision changes
only when observed values change; no bridge-specific requests or polling
are needed. SAVE retains intent.

## Action errors

A failed action retains its positive errno, operation name and, for VLAN
creation or membership, VID. Negative RTNL ACKs are preserved; errors from
local checks and system calls use the same errno convention. STATUS (all
or one node) and SUBSCRIBE (snapshot and events) expose these details on
failed nodes. The message is the libc strerror text, not an extended
netlink ACK. SAVE remains configuration intent only.

Failure policy is unchanged: no automatic retry, rollback or hardware
fallback is introduced. A partial kernel configuration may remain after
a failed operation. WAIT keeps its existing node-failed response.

## Wi-Fi AP bridge ports

An existing wireless netdevice can be configured with type `wifi` and
`master` pointing to a bridge. The normal bridge-port VLAN feature applies
unchanged. See `examples/basic_wifi_bridge.json` and
`examples/bridge_wifi.json`.

A Wi-Fi bridge port requires both `ap_mode` and `admin_up` before
attachment. nl80211 config multicast notifications and asynchronous
GET_INTERFACE requests determine the interface type, without invoking iw. Existing APs are
discovered at startup; later mode changes and RTNL link events cause
re-evaluation. A station-mode or unknown interface waits for AP mode;
an AP that is administratively down waits for hostapd, rather than
failing an attempted bridge attachment. A bridge must have
activated, but need not have carrier before its AP port can join.

hostapd owns AP configuration and admin UP/DOWN. lnmgr only attaches the
AP port and applies its explicit VLAN membership. No hostapd process
control, SSID configuration or credentials belong in the link graph.

The Wi-Fi observer also exposes station mode, authentication, association
and authorization signals on Wi-Fi nodes, independently of the AP bridge
prerequisite. It uses asynchronous GET_STATION snapshots and MLME events
on the same nl80211 socket. Multipart station dumps are serialized and
discarded when invalidated by a newer connection event. No scan is
initiated and no timer is introduced. Additional wireless modes
(including four-address STA bridging), virtual interface creation and
proactive detachment when the mode changes remain future work. The nl80211
family must be available to establish AP eligibility.

## Master membership observation

RTNL link observations track the kernel ifindex and IFLA_MASTER
independently of the configured topology. An absent IFLA_MASTER on a
complete AF_UNSPEC link notification means no master. AF_BRIDGE VLAN
notifications are not link observations.

A master change is an observation, not an activation trigger. STATUS,
DUMP and SUBSCRIBE expose the observed master and whether it matches the
configured master, independently of operational readiness. SAVE continues
to contain configuration only. A manually detached or moved port is left
as the user configured it.

Auto-up retains its one-shot-per-device-lifecycle semantics. Neither
master loss, carrier loss, administrative down/up nor an AP mode change
resets activation. A real device disappearance and subsequent reappearance
(or a replacement with a different ifindex) follows the existing physical
device lifecycle rules and can activate again. For Wi-Fi, that new
activation still waits for AP mode and administrative UP.

A hostapd restart that retains the same netdevice does not by itself
establish a new lifecycle. If hostapd removes bridge membership, lnmgr
reports it but does not restore it. Any future enforcement policy must be
explicitly opted into and separate from the existing auto flag.

## Dummy and veth interfaces

`dummy` creates a standalone software Ethernet netdevice.
`veth` creates a pair of Ethernet netdevices in the current network
namespace; its required `peer` is the other interface name, not a graph
dependency. The peer need not be a graph node. If both endpoints are
declared as `veth`, their peer names must be reciprocal. Each endpoint
can be activated, addressed and monitored independently, and an endpoint
can be a bridge port. An undeclared or passive peer is created by the
kernel but not administratively raised by lnmgr.

Creation uses RTNL with exclusive creation flags. Existing dummy devices
are reused only when their kernel kind matches; existing veths must have
the expected kind and reciprocal peer ifindexes in the same namespace.
Conflicts and unsupported kernel kinds are reported as activation errors.
There is no interface replacement or deletion on conflict. Graph DELETE
leaves both devices untouched, and external removal does not trigger
automatic recreation. SAVE retains the declared peer, not observed state.

See `examples/basic_virtual.json`. Kernel support for dummy/veth (built-in
or available modules) is required. Network namespace placement is not supported; common link attributes
are supported as described below.

## Common link attributes

Optional per-netdevice fields use iproute2 names:

- `mtu`: a positive integer in bytes. Actual device limits are checked by Linux.
- `address`: a six-octet colon-separated Ethernet MAC address. The plural
  `addresses` continues to mean configured IPv4/IPv6 addresses.
- `alias`: interface description (up to 255 bytes), not an alternate name
  or a graph identifier. `""` explicitly clears the alias; omission leaves it
  unchanged. As elsewhere in the current configuration parser, JSON escape
  sequences are not supported; plain spaces and raw UTF-8 are accepted.

On an enabled auto-managed node, attributes are applied after materialization
and before link-specific activation (including admin UP), then static IP
addresses and routes. Existing-only nodes wait for the interface to appear.
A passive node does not apply the attributes. Unsupported attributes or
out-of-range values are kernel errors, not reasons to bring a device down.
There is one ACK per changed attribute; a later error does not roll back
earlier successful actions.

The attributes are read once before applying them, so an unchanged MAC
does not cause a redundant write on an already-up device. Manual changes
are not corrected during normal monitoring. A new activation (including
restart or explicit REPLACE) applies the configured differences again.
SAVE retains only configured values. See `examples/link_attributes.json`.

### Observed link attributes

STATUS and WATCH (including the initial snapshot) expose the current kernel
values as a separate object, for example:

`"link": { "mtu": 1450, "address": "02:00:00:00:00:10", "alias": "Manual change" }`

The object is null while presence is unknown or the device is absent.
Individual unknown fields are null; a known empty alias is the empty string.
Only six-octet link-layer addresses are reported as MAC addresses.
Missing alias in a full AF_UNSPEC link observation means empty, not unknown.
Aliases from the kernel are JSON-escaped; valid UTF-8 is preserved.

The existing RTM_GETLINK dump and RTM_NEWLINK notifications supply these
observations without additional queries or polling. AF_BRIDGE partial
notifications are ignored. Abbreviated WEXT RTM_NEWLINK notifications
(IFLA_WIRELESS without IFLA_MTU) do not replace the link snapshot or
change presence, membership or flags; link activity still triggers the
existing nl80211 refresh. Duplicate observations do not produce new WATCH
events. Link removal/rename clears old values, and lost notifications make
the object unknown until the existing resync completes. REPLACE preserves
actual observations. Attribute changes neither alter readiness nor trigger
activation, and are never copied into SAVE. An operation that changes a
kernel attribute without emitting a full RTNL link notification can only
be seen on a later notification or existing resync.

## Bonding

A `bond` node creates a native Linux bonding device. Members name it with
`master`, just like bridge ports. The bond is an L2 producer: a VLAN may
use it as its parent, and a bond may itself be a bridge port (including
explicit bridge VLAN membership). Members can be Ethernet-like devices
or virtual veths; nested bonds, Wi-Fi and VLAN members are outside the
supported scope.

The optional `bond` intent object accepts five attributes:
- `mode`: balance-rr, active-backup, balance-xor, broadcast, 802.3ad,
  balance-tlb or balance-alb.
- `miimon`: MII monitoring interval, in milliseconds.
- `xmit_hash_policy`: layer2, layer3+4, layer2+3, encap2+3,
  encap3+4 or vlan+srcmac.
- `lacp_rate`: slow or fast.
- `min_links`: minimum link count.
Unspecified settings use kernel defaults; save only emits configured
attributes. The kernel handles monitoring, member selection, distribution
and LACP. No new polling or daemon timers are used. Configure an LACP peer
for operational 802.3ad; physical carrier alone does not establish LACP.

Creation is exclusive. An already existing bond is adopted only if its
kernel kind and explicitly configured attributes match. A conflicting
live configuration fails instead of silently taking the bond down or
changing its mode. Member attachment is idempotent and refuses to detach
an existing foreign master; the kernel decides whether the unattached
member can be enslaved. The daemon does not force the member down.
A new bond can initially have an all-zero MAC. VLAN uppers wait for a
usable MAC from existing link observations. For a bond joining a bridge,
materialization and generic attributes happen first, so bond members may
attach before the bond itself joins the bridge. Neither step requires
carrier.

Normal `auto`, graph-only deletion, explicit replacement and action-error
semantics apply. Bond-specific observation is described below, in addition
to generic link/carrier/master observation.

See `examples/basic_bond.json` (independent veth pairs, VLAN on a bond,
and a separate bond in a bridge) and `examples/bond_lacp.json`. Kernel
bonding support (built in or available as a module) is required.

### Bond observation

`status` and `watch` report the observed `bond` object independently of
the configured intent in `save`. In addition to the five supported options,
it reports the kernel's active member name and ifindex (`active_slave`,
`active_slave_ifindex`) and, when available, the current 802.3ad
`ad_aggregator`, `ad_num_ports`, `ad_actor_key`, `ad_partner_key` and
`ad_partner_mac`. Missing kernel attributes are not invented; an absent or
unknown bond observation is null, an unresolvable active member name is
null, and an unavailable LACP aggregator's fields are omitted. An explicit
zero ifindex means no active member.

The initial RTM_GETLINK dump and RTM_NEWLINK messages supply the observed
attributes. Bond member notifications (including unconfigured members
reporting their master ifindex) can indicate an active-member or LACP
change even when the bond's own carrier is unchanged. The daemon coalesces
these notifications into at most one read-only RTM_GETLINK per affected
bond per processed event batch. A failed read clears the bond observation
rather than publishing stale data; a subsequent notification or resync
can restore it. No timer, polling, or new readiness signal is introduced.
Observation is limited to kernel-notified changes; silent changes are
not guaranteed to be detected until the next relevant event or resync.

### MACVLAN and IPVLAN

These virtual links use the same `parent` dependency as VLAN devices, not
`master`. The lower link needs to be available (and activated if managed with
`auto: true`), not necessarily have carrier. A bond lower link also needs a
usable MAC address. Creation uses native RTM_NEWLINK and kernel ACKs;
existing named devices are adopted only if kind, lower link and settings match.

```json
{"id":"mac0","type":"macvlan","enabled":true,"auto":true,
 "parent":"eth0","macvlan":{"mode":"bridge"}}
{"id":"ipv0","type":"ipvlan","enabled":true,"auto":true,
 "parent":"eth1","ipvlan":{"mode":"l2","flag":"bridge"}}
```

- MACVLAN: `private`, `vepa` (default), `bridge`, `passthru`;
  `nopromisc` (boolean, passthru only, default false).
- IPVLAN: `l2`, `l3` (default), `l3s`; `flag` is one of
  `bridge` (default), `private`, `vepa`.
- Generic link attributes, addresses and routes work as with other link
  types, except IPVLAN inherits its MAC and cannot specify `address`.
- MACVLAN/IPVLAN support creates standalone upper links; direct MACVLAN/IPVLAN on
  another MACVLAN/IPVLAN and enslavement of these types are not supported.
  Normal Ethernet-like, VLAN, veth and bond lower links are supported when
  accepted by Linux. Kernel restrictions still apply.
- IPVLAN mode and flags are shared by all siblings on a lower link. Offline
  validation rejects conflicting enabled auto intents, as well as a shared
  MACVLAN passthru lower link or mixed MACVLAN/IPVLAN lower. Creation checks
  existing IPVLAN/IPVTAP siblings in the current network namespace once,
  failing rather than changing their settings. This is not atomic against
  concurrent external changes, and siblings moved to another network
  namespace cannot be checked by this single-namespace daemon.
- `auto: false` remains passive; `delete` removes graph intent only.
  SAVE preserves only the configured settings, not defaults or observed
  kernel state. Generic link/address/route observation is unchanged.

STATUS and WATCH additionally expose actual kernel settings, for example:

```json
"macvlan": { "mode": "bridge", "nopromisc": false, "parent_ifindex": 5 }
"ipvlan": { "mode": "l2", "flag": "bridge", "parent_ifindex": 6 }
```

These are populated from RTM_GETLINK snapshots and RTM_NEWLINK events,
including for passive generic netdev nodes with either actual kernel kind.
Unknown values are null (unrecognized enum values are numeric); the actual
lower ifindex is null when it is unknown or lives in another namespace.
Externally configured MACVLAN source mode is observable, without enabling
source-mode creation; other MACVLAN flag bits are exposed as numeric
`flags` if present.

IPVLAN mode/flag observations describe the shared lower port. A notification
from any IPVLAN/IPVTAP sibling on the same local lower link updates tracked
IPVLAN siblings, even when the originating interface is not tracked.
There are no extra queries, timers or polling for these observations; no
repairs or activation are triggered by a setting change. As with other link
observations, silent changes cannot be guaranteed to be noticed until a
relevant kernel event or resync. Cross-namespace sibling propagation is
intentionally excluded. SAVE continues to serialize intent only.

See `examples/basic_macipvlan.json` for an isolated veth-backed setup covering
all seven modes. It requires the kernel MACVLAN, IPVLAN and VETH drivers.

### VRF

A VRF is a native kernel netdevice with a Layer 3 routing table. The
existing `vrf` kind participates in normal netdev presence, readiness and
one-time activation. Its required intent object is `"vrf": {"table": 1000}`.
The table is a numeric unsigned 32-bit ID; zero and the reserved
default/main/local IDs (253–255) are rejected. Use different tables for
independent routing domains. Table sharing and policy routing are left
to Linux.

Ethernet, dummy, veth, VLAN, bridge and bond nodes can specify
`"master": "vrf-blue"`. The ordinary graph master dependency applies.
A VRF cannot itself have a master. Other member kinds are outside the
initial scope. The lower-link and L2 master relationships retain their
existing meaning: a bridge or bond may have its own members while
joining a VRF; a VLAN on a bridge or bond may join a VRF independently
of its lower link. Bridge self VLAN configuration is retained.

Creation uses an exclusive RTM_NEWLINK request, with IFLA_VRF_TABLE
inside IFLA_INFO_DATA. Restart adoption requires the existing device's
kind and table to match. Enslavement checks the actual master's table
and does not detach an interface from a different master or force it
down. Membership is installed before ordinary link activation, static
addresses and routes, since Linux migrates connected/local routes on
attachment and may remove other routes. Kernel errors are reported
as `vrf_create` or `vrf_add_port`.

Use an explicit `table` on every configured route of a VRF or its direct
members; missing tables are rejected during configuration checking.
The existing route mechanism sends the specified table, without
inference or rewriting (normally use the VRF's own table). Existing
non-VRF route defaults are unchanged. Linux handles the first VRF's
l3mdev rules and connected routes. No policy rules, unreachable fallback
routes, service/socket binding or sysctls are implicitly installed.
A VRF without a suitable default/fallback route should not be assumed
to provide strict traffic isolation.

Passive nodes remain passive; manual changes do not trigger corrective
activation. SAVE stores the original VRF table intent. STATUS and WATCH report
the actual VRF table from RTNL, including an externally created VRF
outside the graph. The existing full link dump and notifications maintain
a small cache of VRF ifindexes; no additional polling or queries are
introduced. The default-route predicates select the actual direct VRF's
table, or main for a non-VRF interface. They remain per-output-interface,
not an aggregate over all members of a VRF. Bridge ports, bond slaves
and VLAN lower links do not inherit an indirect VRF membership.

See `examples/basic_vrf.json` for two VRFs, overlapping address prefixes,
a VLAN-aware bridge, a bond, a VLAN on a separate bond, a dummy and
veth pairs. Use a disposable VM with kernel VRF, bonding, bridge, VLAN,
dummy and veth support. The example uses routing tables 1000 and 2000.

## Native IPv4 tunnels

`gre`, `gretap`, `ipip` and `sit` use a shared `tunnel` feature and
native RTM_NEWLINK. GRE transports L3 packets, GRETAP Ethernet frames,
IPIP IPv4 and SIT IPv6. All use IPv4 outer endpoints. GRETAP can be a
port of a VLAN-filtering bridge, including tagged VLAN membership.
Existing common MTU/alias/address/route features compose with creation;
the Ethernet MAC feature applies only to GRETAP. L3 tunnels can be
VRF members with explicit route tables.

The optional nested `dev` references a node in the graph and becomes
a lower-link dependency, without a carrier requirement. It participates
in cycle detection, graph deletion and runtime replacement checks.
No `parent` field is emitted for a tunnel. If `dev` is omitted,
Linux chooses the underlay according to the routing table.
A fixed unicast IPv4 `remote` is required; `local` is optional
(omitted or `"any"` / `"0.0.0.0"` lets Linux choose). Endpoints,
keys and flags are encoded with the kernel's required byte order.

Optional fields are `ttl` (0–255 or `"inherit"`, default inherit),
`tos` (0–255 or `"inherit"`, default 0), and boolean `pmtudisc`
(default true). A fixed TTL with disabled PMTU discovery is rejected.
GRE/GRETAP alone support `key`, `ikey`, `okey` (unsigned 32-bit
numbers or dotted-quad strings, including key zero) and boolean
`csum`/`icsum`/`ocsum`, `seq`/`iseq`/`oseq`. A bidirectional
option and its directional variants cannot be mixed in one definition.
The low bit of numeric TOS has the kernel's inherit semantics.
SAVE emits only supplied fields, canonicalizing equivalent values
(e.g. dotted-quad keys as numbers and TTL zero as inherit).

Auto activation creates once or verifies an existing tunnel's kind,
endpoints, binding, protocol and attributes. A mismatch fails rather
than destroying or changing an existing tunnel; all kernel errors are
reported through the existing action error mechanism (`tunnel_create`).
Passive typed nodes may omit the tunnel object. STATUS and WATCH expose
a runtime-only `tunnel` object decoded from existing RTNL link dumps
and notifications (including generic `netdev` nodes). Its `kind`
identifies the actual driver, independent of configured intent.
It reports local/remote IPv4 endpoints, `dev_ifindex`, TTL, TOS,
PMTUDISC, directional GRE keys/checksum/sequence and numeric payload
protocol for IPIP/SIT. Unknown fields are omitted; an unbound or
unresolvable underlay has null dev_ifindex. A GRE key without the key
flag is null, distinct from an explicitly enabled key zero.
Runtime values are never written to SAVE. Attribute changes emit
WATCH events without changing activation; identical reports are
suppressed. Device removal clears observed attributes, and an
observation gap hides them until a fresh link report.
No additional polling, remote reachability probes, encryption, or
automatic reconciliation.
FOU/GUE, collect-metadata mode, multipoint/multicast tunnels, ignore-df,
alternative IPIP/SIT payload modes, ISATAP and 6rd are not configured here.

See `examples/basic_tunnels.json` for all four devices, a veth underlay
and a tagged GRETAP bridge port. The example uses documentation/isolated
addresses and has no remote peer configured; link activation does not
prove end-to-end tunnel connectivity.

## Native IPv6 tunnels

The same `tunnel` feature supports `ip6gre`, `ip6gretap` and
`ip6tnl`. Outer endpoints must be IPv6 (fixed unicast remote,
optional local), with a graph `dev` dependency for link-local
endpoints. IPv4 and IPv6 endpoint families cannot be mixed.
IP6GRETAP is an Ethernet link and supports the existing bridge-port
and VLAN features; the other two are L3 links.

IPv6 uses these options in place of TTL/TOS/PMTUDISC:

- `hoplimit`: 0–255 or `"inherit"` (default 64).
- `tclass`: 0–255 or `"inherit"` (default 0).
- `flowlabel`: 0–1048575 or `"inherit"` (default 0).
- `encaplimit`: 0–255 or `"none"` (default 4).
- `mode`: `"ipip6"`, `"ip6ip6"` or `"any"` (default any;
  IP6TNL only).

Numeric values are JSON integers (decimal). GRE6 devices share the
existing directional keys, checksums and sequence configuration.
The native encoder uses 16-byte endpoints, a network-order packed
traffic class/flow label and host-order IPv6 tunnel flags. Restart
adoption compares the configured attributes, ignoring only the
kernel-derived capability bits in those flags. It does not change
an existing mismatched tunnel. SAVE preserves explicit intent.

See `examples/basic_tunnels6.json` for IPv6 GRE, tagged IP6GRETAP
bridge membership, and all three IP6TNL payload modes.
As with IPv4 tunnels, no remote peer is required for activation;
this does not verify connectivity.

STATUS and WATCH use the same event-driven observer as IPv4 tunnels.
The observed `tunnel` object reports actual IPv6 endpoints, underlay
ifindex, hoplimit, traffic class, flow label, encapsulation limit and
directional GRE options. IP6TNL reports the named `mode` when recognized
and the numeric `proto`. Numeric values are decimal, with "inherit"
and "none" distinguished by the kernel's flags. Partial reports omit
unknown fields, and kernel-derived capability flag changes do not
generate tunnel attribute events. Observations never change SAVE
or trigger activation, and require no extra polling.

## Native UDP overlays

VXLAN and GENEVE are Ethernet link types with shared native RTNL
creation/adoption. Each has a matching feature object (`vxlan` or
`geneve`). They can be used as a bridge port, including explicit VLAN
membership, and use the existing address, route and link attributes.

Both feature objects accept:

- `id`: VNI, 0–16777215 (required).
- `remote`: fixed unicast IPv4 or IPv6 endpoint (required, except VXLAN group).
- `dstport`: 1–65535 (default 4789 for VXLAN, 6081 for GENEVE).
- `ttl`: 0–255, "auto" (zero), or "inherit".
- `tos`: 0–255 or "inherit"; numeric 1 is the kernel inheritance sentinel.
- `df`: "unset", "set" or "inherit".
- `flowlabel`: 0–1048575 (IPv6).
- `udpcsum`: boolean (IPv4); `udp6zerocsumtx` and
  `udp6zerocsumrx`: booleans (IPv6).

VXLAN additionally accepts `local` (same family, or "any"),
`dev` (a graph underlay), `group` (multicast, instead of remote,
requires dev), `learning` (boolean), `ageing` (seconds),
`maxaddress` (FDB limit), and `srcport` (two-element inclusive
port range). IPv6 link-local endpoints require an explicit underlay.
GENEVE uses routing to select its underlay in this initial implementation.
Unspecified optional tunables use kernel defaults. The default destination
port is specified explicitly to avoid legacy VXLAN port defaults.

On restart existing devices are adopted only if their kind, endpoint,
port, VNI, applicable underlay and explicitly configured tunables
match. Known unsupported modes are rejected. Unspecified tunables
are not reconciled; mismatches do not delete or reconfigure devices.
SAVE exports intent, not kernel defaults or observed attributes.
Passive typed nodes may omit the feature object. Overlay-specific
observation is separate from configuration intent.

See `examples/basic_overlays.json` for IPv4/IPv6 unicast VXLAN and
GENEVE in a VLAN-filtering bridge, plus two multicast VXLAN examples
on an isolated veth underlay. This tests creation and port membership,
not remote reachability. FDB management, metadata/external mode,
GBP/GPE, and GENEVE option/control-plane management are not included.

STATUS and WATCH expose an observed `vxlan` or `geneve` object named
after the actual kernel kind, also for generic `netdev` nodes.
The shared decoder reads existing RTNL link dumps and notifications:
VNI, remote/group and local endpoints, UDP destination port, TTL,
TOS, DF, flowlabel, checksum flags, and VXLAN's underlay ifindex,
learning, ageing, FDB limit and source port range.
The reported fields are the actual kernel values, including defaults
if reported by the kernel; missing attributes are omitted.
TTL 0 is distinct from "inherit" (which requires a reported
inheritance flag); VXLAN multicast endpoints are reported as
`group` rather than `remote`. A VXLAN with no known local underlay
index uses `dev_ifindex: null`. A reported metadata mode is indicated
by `external: true`, but is not supported as configuration intent.
Typed absent or invalidated nodes report null; removal clears the
observation. Identical notifications do not emit duplicate events.
No polling, FDB monitoring, or reconciliation is added. SAVE retains
the original intent, regardless of observed values.

## IPsec-related netdevs

The native `vti` and `vti6` types reuse the `tunnel` feature, with IPv4
and IPv6 outer endpoints respectively. Supported fields are `local`,
`remote`, `dev`, `key` (or separate `ikey`/`okey`) and `fwmark`.
Unspecified endpoints (including `"any"`) use the kernel's zero endpoint;
the kernel decides whether the requested combination can be created.
The VTI keys are policy lookup marks, not cryptographic material.
GRE-specific and other tunnel options are rejected for VTI devices.

An `xfrm` node uses an `xfrm` object containing a nonzero `if_id` and
optional `dev`, or `"external": true` without either of those fields.
A configured lower device is a graph dependency, not a carrier
requirement. Normal XFRM interfaces need no configured endpoint and
can carry both IPv4 and IPv6. External metadata mode requires kernel
support and an external producer of per-packet metadata.

All three types use RTM_NEWLINK and check matching existing devices
with RTM_GETLINK. They support generic link attributes (except Ethernet
MAC), addresses, routes and VRF membership. A mismatching existing link
is rejected without changing or deleting it. Passive nodes may omit
their creation feature. SAVE preserves configured attributes; the
kind-specific runtime observer uses existing RTM_NEWLINK notifications and
GETLINK dumps. STATUS/WATCH report VTI/VTI6 endpoints, lower ifindex,
directional keys and fwmark in the tunnel object, and XFRM interface ID,
external mode and lower ifindex in the xfrm object. Values come from the
kernel rather than configured intent. Attribute-only changes produce events
without reactivation, and absence or invalidation clears/hides observations.
No additional polling or XFRM policy/SA subscription is required.

See `examples/basic_ipsec.json`: the independent veth underlay, VTI/VTI6,
bound and unbound XFRM interfaces, external mode and explicit VRF routes
can be tested without an IPsec peer. No XFRM policies, SAs, IKE, or
cryptographic material are installed. An interface being up does not
imply an established encrypted session; the IPsec daemon owns that
state. Use matching interface IDs in its CHILD_SA configuration.

### Persistent TUN/TAP and IFB

Nodes of type `tun` (Layer 3) or `tap` (Layer 2) share the
`tuntap` feature. Optional `user` and `group` are numeric IDs;
omitting them leaves the kernel owner/group unset. `pi`,
`vnet_hdr` and `multi_queue` are optional booleans, default false.
Explicit values, including false and zero, are preserved by SAVE.
Creation uses an exclusive TUNSETIFF through /dev/net/tun, optional
owner/group ioctls, then TUNSETPERSIST; the descriptor is closed
immediately. Failure before persistence closes the only queue. Existing
devices are adopted only if mode, persistence, flags and ownership
match, using read-only RTNL. No userspace packet processing is performed.
Externally managed nonpersistent devices can be monitored with auto:false.

TAP can join a VLAN-filtering bridge. TUN cannot join an L2 master;
both can join a VRF. An unattached persistent TUN/TAP can be admin-up
and activated but lack carrier until a userspace application attaches.

IFB uses the existing simple RTNL virtual-link creator, with no
type-specific configuration. It is intended for external tc redirection
and shaping, not bridge/bond membership. All three use ordinary link
attributes (no Ethernet MAC on TUN). See examples/basic_tuntap.json.
Full RTNL link dumps and notifications populate the runtime `tuntap`
object in STATUS/WATCH (including generic netdev nodes): actual type,
numeric user/group, pi, vnet_hdr, multi_queue, persist, numqueues and
numdisabled. Unset ownership and unreported flags/counts are null;
zero is a reported count or numeric ID. Linux reports queue counts
only for multiqueue devices. Observations describe the last received
kernel snapshot: some ioctl changes may not emit a link notification,
so per-queue updates are not guaranteed on every kernel. No extra
polling or queue attachment is performed. SAVE retains only configured
intent; IFB uses the existing generic runtime link observation.

### WireGuard and OpenVPN DCO

`wireguard` and upstream `ovpn` are Layer 3 native virtual links,
created via the same exclusive RTNL path as dummy and IFB. The optional
`ovpn` feature accepts `{"mode":"p2p"}` or `{"mode":"mp"}`; omitting the
feature selects the kernel's default point-to-point mode. Restart adopts
only a matching kernel type and, for OVPN, a matching mode. No peer
configuration or cryptographic state is read or written.

Both support MTU/alias, static addresses and routes, and VRF membership
(with explicit route tables); neither supports an Ethernet MAC, bridge,
bond membership or an Ethernet VLAN upper. Use `auto:false` when an
external tool owns the netdev lifecycle. In particular, OpenVPN may
manage its own DCO device; pre-creation does not imply that it will
adopt it. Use the upstream ovpn kernel driver, not the legacy DCO ABI.

WireGuard keys, allowed IPs and endpoints belong to wg; OpenVPN peer
and session management belongs to OpenVPN. Readiness is still observed
kernel link state, not authenticated VPN connectivity. OVPN p2p can
lack carrier until a peer is installed, whereas mp has carrier even
without peers. `activated` is useful for consumers waiting for device
configuration. SAVE contains only configured mode, never protocol
state. See examples/basic_vpn.json.

STATUS and WATCH report actual OVPN mode as `"ovpn":{"mode":"p2p"}`
or `"ovpn":{"mode":"mp"}`, including on a generic passive netdev node.
Absent or unknown mode on an OVPN node is `"ovpn":null`. The mode is
read from existing AF_UNSPEC RTNL link observations, with no new sockets,
queries or timers. Duplicate observations are suppressed; removal or
replacement clears stale mode state. WireGuard continues to use generic
link observation only. SAVE remains configured intent.

### Ethernet and software offloads

A netdev node can optionally specify an `offload` object with boolean
settings named like ethtool -K:

    "offload": { "gro": false, "gso": false, "tso": false, "lro": false,
                 "rx": true, "tx": true, "rxvlan": true, "txvlan": true,
                 "sg": true }

Only include features wanted on that particular device; omitted keys are
not requested. Supported netdev capabilities depend on the driver.
The object is validated offline (names and booleans, no kernel I/O).
On activation, after link creation/attachment/administrative UP and
before static addresses/routes, a short-lived ioctl socket discovers
kernel feature names and batches the requested changes. Grouped features
(tx checksums, TCP segmentation and scatter-gather) use the ethtool
shorthand groups; only changeable members are requested. The group is
effectively on if at least one member is active, off if none are active.
Already-satisfied fixed groups are no-ops; unknown groups and effective
state that cannot satisfy explicit intent fail activation with errno and
operation offload_set. Kernel feature dependencies can change additional
flags; there is no rollback or forced link cycle. Earlier activation
actions may already have succeeded.

No ethtool binary, additional process or periodic task is required.

Actual offload state is independently observed for all monitored netdevs,
including passive nodes. The same nine groups are reported by status/watch
as effective booleans (a group is on if any member is active). Unknown
groups are null; if no feature information is available the object is null.
The initial snapshot, new device lifecycles and ethtool generic-netlink
FEATURES_NTF notifications trigger a read-only ioctl snapshot. Duplicate
notifications in one event batch coalesce, and unchanged observations
do not produce events. No periodic polling or enforcement occurs.
This observation requires the kernel ethtool netlink monitor family;
when unavailable, configuration still works via ioctl and observation
is null. SAVE retains only configured intent.
As with other intent, auto:false never changes driver flags, and manual
changes after activation are not reverted. SAVE contains only configured
flags; runtime feature observation is separate.

### Ethernet channels, rings and pause

Optional independent `channels`, `rings` and `pause` objects share the
ethtool ioctl backend. After link activation and before offloads and
static addresses/routes, explicitly configured groups are read, updated
only if needed, and verified once with a readback. Unspecified fields are
copied from the GET reply; hardware dependencies and driver validation
remain authoritative. Unsupported groups or mismatches fail activation;
there is no automatic link-down cycle, rollback or retry. Offline
validation checks types and key names without hardware I/O. Passive
nodes never apply settings. No extra process or polling is used, and
SAVE preserves only intent.

STATUS and WATCH expose current channels, rings and pause settings
from GET ioctls and the reported maximum channel/ring counts in a nested
`max` object. Pause flags are booleans. A failed GET leaves the affected
group unknown (null); unsupported count categories report null current
counts when both current and maximum are zero. The maximum retains the
reported numeric value. Observation uses the existing ethtool multicast
socket, with a read on discovery/resync and one GET per affected group
per notification batch. Identical replies do not emit WATCH events;
maximum-only changes do. No periodic refresh or extra polling is used.
If the monitor is unavailable, the observed groups remain unknown.

### CAN, VCAN and VXCAN

Physical SocketCAN controllers (`type: can`) are supplied by the kernel
driver; lnmgr does not create them. Optional `can` attributes use the
ip link CAN naming:

    "can": {
      "bitrate": 500000, "sample-point": 0.875,
      "dbitrate": 2000000, "dsample-point": 0.800,
      "restart-ms": 100, "termination": 120,
      "loopback": false, "listen-only": false,
      "triple-sampling": false, "one-shot": false,
      "berr-reporting": true, "fd": true, "fd-non-iso": false,
      "presume-ack": false, "cc-len8-dlc": false
    }

Only explicitly configured attributes are requested. Sample points
are decimal fractions with up to three fractional digits (zero means
automatic); each requires its corresponding bitrate. To enable FD,
specify both nominal and data bitrates and fd:true. Data timing and
fd-non-iso:true require explicit fd:true. Termination is in ohms,
restart-ms in milliseconds (zero disables automatic bus-off restart).
Driver capabilities and timing feasibility are checked by the kernel.

Controller configuration precedes administrative UP. A read-only
RTNL GETLINK during activation verifies the kind and avoids rewriting
already satisfied attributes. No forced down/up cycle is performed:
a configuration change requiring a down interface may fail if the
controller is already up. Actual timing may be rounded by the driver;
a requested sample point or bitrate differing from the effective
value may therefore require a down interface even on restart.
FD timing and mode are requested in one RTNL transaction. Unspecified
control-mode bits are not requested, but kernel dependencies can
affect effective settings. No userspace CAN protocol, timer or
automatic bus-off recovery is implemented.

VCAN is a simple virtual link. VXCAN uses reciprocal peer creation
and adoption like VETH, with a distinct native kernel kind and
same-namespace peer validation. Both support CAN MTU 16 or CAN FD
MTU 72, and alias; a physical controller's MTU follows its CAN mode.
None of the three support Ethernet MAC intent, IP addresses/routes,
VLAN parents, master membership or Ethernet offload configuration.
With auto:false, no creation or configuration occurs.

SAVE retains CAN configuration and virtual peer intent only. See
examples/basic_can.json; lmcan0 is an intentionally absent physical
controller on a typical VM. Actual physical CAN testing needs a
compatible controller, not a VCAN substitute.

STATUS and WATCH report a runtime `can` object decoded from existing
RTNL link dumps and notifications, including on generic netdev nodes.
For physical CAN it contains actual controller state (ERROR-ACTIVE,
ERROR-WARNING, ERROR-PASSIVE, BUS-OFF, STOPPED or SLEEPING), nominal and
data bitrates/sample points, restart-ms, termination and all nine
effective controller flags, using the same names as configuration.
The controller's TX/RX error counters are reported as
`"berr-counter":{"tx":...,"rx":...}`; cumulative controller statistics
are in `stats` (re-started, bus-errors, arbit-lost, error-warn,
error-pass, bus-off), using the iproute2 text labels. Missing attributes
are null, not inferred zero/false. A reported data timing describes
the last kernel snapshot, not proof that FD is enabled.

VCAN and VXCAN report only the actual kind in the CAN object, without
invented hardware state or counters; MTU and readiness remain in the
generic link/signals fields. A missing CAN device or invalid observation
epoch shows can:null on configured CAN nodes. As with other link
observations, unchanged snapshots do not emit events; removal clears
the observation. No new sockets, queries or timers are used. Drivers
need not send RTNL updates for every error-counter or controller-state
change; these fields are last observed values, not live samples on
STATUS. CAN state is independent of graph readiness and never causes
reconfiguration. SAVE remains configured intent.
