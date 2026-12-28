# Configuration reference (v1.0)

The file format and socket protocol remain at **version 1** independently
of the software release number. The daemon takes a configuration filename
as its argument. Validate with `lnmgr check FILE` or `lnmgrd --check FILE`
before running it.

## Document and common node fields

```json
{
  "version": 1,
  "nodes": [
    {
      "id": "lo",
      "type": "loopback",
      "enabled": true,
      "auto": false
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `id` | Unique graph ID; for a netdevice this is its Linux interface name. |
| `type` | Node kind (see below). |
| `enabled` | Enable participation in readiness/activation; defaults to false. |
| `auto` | Permit initial activation actions; defaults to false. |
| `signals` | Optional array of explicit boolean readiness requirements. Standard link requirements are implicit. |
| `requires` | Optional array of node IDs that must be ready. |
| `master` | Configured bridge, bond, BATMAN-adv or VRF membership, where supported. |
| `parent` | Lower interface for VLAN, MACVLAN and IPVLAN. |
| `peer` | Peer interface name for VETH or VXCAN; it need not be a graph node. |

Use plain JSON with unique keys, no comments or escaped strings. Use
ordinary Linux interface names (at most 15 bytes), not descriptions or
aliases. References must resolve to configured nodes (except peer names);
startup files need not be in dependency order. Parent, master and requires
cycles are rejected. Runtime ADD validates a single node or all nodes in
a topology fragment against the resulting graph, including forward
references. REPLACE validates one existing same-type node. For a graph
replacement, use the optional top-level boolean `flush` in an ADD
envelope (see below).

The `requires` edges express readiness dependencies. Structural edges
express kernel setup ordering, without automatically requiring lower-link
carrier. A monitored interface can be ready without any activation.
See [auto-up semantics](auto.md) for lifecycle and retry behavior.

## Device types

The following table covers the implemented netdevice families and the
generic monitoring type. Feature objects are placed directly in a node,
not in a separate global section. Examples use test names and addresses;
review them before starting the daemon.

| Node type(s) | Configuration and scope | Example |
| --- | --- | --- |
| `netdev` (alias `link`), `ppp` | Observe external devices; optionally apply supported attributes/addresses/routes without creating or raising the interface. | [external_netdevs.json](../examples/external_netdevs.json) |
| `loopback`, `ethernet` | Existing devices; generic link attributes, static IP and routes. | [basic.json](../examples/basic.json) |
| `wifi`, `dsa-port` | Existing interfaces; Wi-Fi AP bridge attachment, Ethernet-like DSA port attachment where supported (no standalone DSA-specific link-up action). No wireless or switch driver management. | [bridge_wifi.json](../examples/bridge_wifi.json) |
| `bridge` | `bridge` object: VLAN filtering, bridge-local VLANs, STP and multicast settings; members use master and optional bridge-port attributes. | [bridge_vlan.json](../examples/bridge_vlan.json) |
| `vlan` | `parent`, `vid` (1–4094), native 802.1Q interface. | [basic_vlan.json](../examples/basic_vlan.json) |
| `dummy`, `veth` | Standalone software interfaces and peer pairs. | [basic_virtual.json](../examples/basic_virtual.json) |
| `bond` | `bond` object: mode, miimon, xmit_hash_policy, lacp_rate, min_links. Supports VLAN uppers and bridge membership. | [basic_bond.json](../examples/basic_bond.json), [bond_lacp.json](../examples/bond_lacp.json) |
| `batadv` | `batadv` mesh settings and `master` + `batadv-hardif` on Ethernet-like transport interfaces. Supports VLAN uppers and bridge membership. | [basic_batadv.json](../examples/basic_batadv.json) |
| `macvlan`, `ipvlan` | `parent` and respective feature object with mode and flags. | [basic_macipvlan.json](../examples/basic_macipvlan.json) |
| `vrf` | `vrf.table`, explicit routing tables on member routes. Stacked bridge/bond/VLAN devices supported. | [basic_vrf.json](../examples/basic_vrf.json) |
| `gre`, `gretap`, `ipip`, `sit` | Shared `tunnel` feature, IPv4 outer endpoints. GRETAP supports bridge VLAN membership. | [basic_tunnels.json](../examples/basic_tunnels.json) |
| `ip6gre`, `ip6gretap`, `ip6tnl` | Shared tunnel feature, IPv6 outer endpoints; IP6GRETAP supports bridges. | [basic_tunnels6.json](../examples/basic_tunnels6.json) |
| `vxlan`, `geneve` | Respective feature object with VNI, IPv4/IPv6 endpoints and encapsulation options. | [basic_overlays.json](../examples/basic_overlays.json) |
| `vti`, `vti6`, `xfrm` | VTI tunnel endpoint/mark configuration; XFRM interface ID or external mode. IPsec protocol and SAs are external. | [basic_ipsec.json](../examples/basic_ipsec.json) |
| `tun`, `tap`, `ifb` | Persistent TUN/TAP with ownership and flags; TAP bridge membership; IFB for external traffic shaping. | [basic_tuntap.json](../examples/basic_tuntap.json) |
| `wireguard`, `ovpn` | Native WireGuard netdevice and upstream OpenVPN DCO (p2p/mp). Peer keys and sessions are external. | [basic_vpn.json](../examples/basic_vpn.json) |
| `can`, `vcan`, `vxcan` | Existing CAN controllers, CAN FD timing/control-mode configuration, virtual CAN and peer pairs. | [basic_can.json](../examples/basic_can.json) |

See [device-specific architecture](architecture.md) for the full attribute
lists, modes, defaults, feature compatibility, adoption checks and runtime
observations. Not every combination of device types is supported. Recognized
logical graph kinds such as service nodes and reserved team/lag names are
not implementations of their respective services or kernel device creators.

## Common link attributes

On compatible device types, the optional fields are:

| Field | Value |
| --- | --- |
| `mtu` | Positive integer, in bytes. |
| `address` | Six-octet Ethernet MAC address (not an IP address). |
| `alias` | Interface description up to 255 bytes; empty string clears it. |
| `offload` | Object of explicit boolean ethtool-style feature settings. |
| `channels` | Optional unsigned `rx`, `tx`, `other`, `combined` counts (ethtool -L). |
| `rings` | Optional unsigned `rx`, `rx-mini`, `rx-jumbo`, `tx` descriptor counts (ethtool -G). |
| `pause` | Optional booleans `autoneg`, `rx`, `tx` (ethtool -A). |

The nine offload keys are `gro`, `gso`, `tso`, `lro`, `rx`, `tx`,
`rxvlan`, `txvlan`, and `sg`. Only explicitly requested settings are
changed; fixed and unsupported features are subject to kernel validation.
STATUS/WATCH report effective groups, not desired settings. See
[link attributes](architecture.md#common-link-attributes) and
[offload details](architecture.md#ethernet-and-software-offloads).

The three ethtool parameter objects are independent of `offload`. Include
only fields supported and wanted on the target device. The daemon reads
current values, preserves omitted fields in the request, skips unchanged
settings, and verifies the requested values after SET. Zero counts are
allowed where supported by the driver. Driver errors fail activation with
`channels_set`, `rings_set` or `pause_set`. A driver's own changes to
dependent parameters remain possible. No interface is forced down and no
runtime enforcement is performed. SAVE contains configured keys only;
STATUS/WATCH expose the effective values of these groups, even if not
configured. `channels` and `rings` also include a read-only `max` object
with the same count keys. A zero maximum with a zero current count is
reported as a null current value (not supported); a supported current
count of zero remains zero. An unavailable group is null. The observed
`max` object is not a configuration key.

See [ethtool_params.json](../examples/ethtool_params.json) for all eleven
fields (passive example; adapt to driver capabilities before enabling AUTO).
For example, `"channels": {"tx": 1}` replaces `ethtool -L wan tx 1`
without making an RX channel request. Adjusting channels or rings can
disrupt traffic; use a local console or spare interface for testing.

## Static addressing and routing

For example, an administrator migrating a static Ethernet stanza from
ifupdown could express its addresses and default routes like this.
Replace the interface name and documentation-only addresses with the
actual configuration; do not activate it on a live management link
without local recovery access.

```json
{
  "version": 1,
  "nodes": [
    {
      "id": "enp1s0",
      "type": "ethernet",
      "enabled": true,
      "auto": true,
      "addresses": ["192.0.2.10/24", "2001:db8:1::10/64"],
      "routes": [
        {"dst": "default", "via": "192.0.2.1", "metric": 100},
        {"dst": "default", "via": "2001:db8:1::1", "metric": 100}
      ]
    }
  ]
}
```

- `addresses`: zero or more IPv4/IPv6 CIDR strings; each must have a prefix.
- `routes`: array of unicast static routes, with the output device implicit.
- `dst`: network prefix, host address or default (with gateway).
- `via`: optional gateway, same address family as destination.
- `metric`: route priority; default 0 for IPv4, 1024 for IPv6.
- `table`: numeric routing table, defaults to 254 (main). Explicitly specify
  it for VRF nodes and their direct members.
- `src`: optional preferred local source address, without prefix.
- `onlink`: optional boolean; requires a gateway when true.

A direct default uses `0.0.0.0/0` or `::/0` without via. No policy rules,
DHCP lease handling, DNS or routing protocol configuration is implied.
Link Manager adds configured addresses/routes without flushing others.
See [static addresses](protocol.md#13-static-local-addresses-configuration)
and [static routes](protocol.md#19-static-routes-configuration).

## VLAN-aware topology

This small example uses virtual peers rather than physical ports.
An access port is untagged/PVID 100; the bridge's own VLAN membership
allows a separate host-facing VLAN device. The device names must be
unused on the test host.

```json
{
  "version": 1,
  "nodes": [
    {
      "id": "lm-demo-br",
      "type": "bridge",
      "enabled": true,
      "auto": true,
      "bridge": {"vlan_filtering": true, "vlans": [{"vid": 100}]}
    },
    {
      "id": "lm-demo-a",
      "type": "veth",
      "enabled": true,
      "auto": true,
      "peer": "lm-demo-b",
      "master": "lm-demo-br",
      "bridge-port": {"vlans": [{"vid": 100, "pvid": true, "untagged": true}]}
    },
    {
      "id": "lm-demo-b",
      "type": "veth",
      "enabled": true,
      "auto": true,
      "peer": "lm-demo-a"
    },
    {
      "id": "lm-demo-br.100",
      "type": "vlan",
      "enabled": true,
      "auto": true,
      "parent": "lm-demo-br",
      "vid": 100,
      "addresses": ["198.51.100.1/24"]
    }
  ]
}
```

The configured bridge-local membership and VLAN interface are separate
operations; per-port membership alone does not grant host access.
See [VLAN-aware bridges](architecture.md#vlan-aware-bridges).

### Bridge settings

Optional attributes of `bridge` (in addition to `vlan_filtering` and `vlans`):

| Attribute | Type / meaning |
| --- | --- |
| `vlan_default_pvid` | 0–4094; omitted defaults to 0 for aware bridges, Linux defaults otherwise. |
| `stp_state` | Boolean; kernel spanning tree. |
| `priority` | Unsigned bridge priority (16-bit). |
| `forward_delay`, `hello_time`, `max_age` | Unsigned STP timer values in seconds. |
| `ageing_time` | Unsigned FDB ageing time in seconds. |
| `mcast_snooping`, `mcast_querier` | Booleans. |

An explicit nonzero default PVID enables automatic default-VLAN memberships.
Existing bridges must match the requested filtering/default-PVID policy;
use a clean bridge to test policy changes. Other settings are applied at
activation. Kernel and driver restrictions remain authoritative.

Optional attributes of `bridge-port` (in addition to `vlans`):

| Attribute | Type / meaning |
| --- | --- |
| `learning`, `isolated`, `hairpin` | Booleans for MAC learning, port isolation and ingress-port forwarding. |
| `flood`, `mcast_flood`, `bcast_flood` | Boolean flooding controls. |
| `priority`, `cost` | STP port priority (16-bit) and path cost (unsigned 32-bit). |
| `guard`, `root_block` | Boolean BPDU guard and root guard. |

Use JSON booleans, not strings or numeric switches. Omitted values are
unchanged (except the existing filtering/default-PVID creation policy).
SAVE contains configured values, never hardware or kernel readbacks.
See [bridge_params.json](../examples/bridge_params.json) for all settings
on test-only virtual links. STP may delay actual forwarding after link-up.

STATUS and WATCH expose the actual attributes in `bridge` and
`bridge-port` objects, including on passively monitored interfaces.
They report all the above attributes, plus `bridge.vlan_filtering`
and `bridge-port.state` (disabled, listening, learning, forwarding
or blocking; unknown future states are numeric). The nested port state
is the kernel STP state, not the top-level lnmgr readiness state.
Observed `bridge.stp_state` is the kernel's numeric mode (0 disabled,
1 kernel STP, 2 userspace STP), whereas intent accepts a boolean.
Observed timers are seconds, including fractional seconds when needed.
Missing fields are null; when the expected kind or membership is absent
or unknown the corresponding observation object is null. Observed
membership uses the existing `master_ifindex` and `master_matches`.
VLAN membership lists remain intent-only. No additional polling is used.

## Passive monitoring and runtime changes

To monitor a PPP interface that may appear later:

```json
{
  "version": 1,
  "nodes": [
    {"id": "ppp0", "type": "ppp", "enabled": true, "auto": false}
  ]
}
```

A service may wait for presence, readiness, address or default route on
this same node. No extra IPv6 device or separate DHCP graph node is needed.
External PPP setup remains the responsibility of the PPP software.

The same node fields are accepted by runtime ADD and REPLACE. ADD also
accepts a versioned topology fragment, for example
`lnmgr add -f examples/runtime_add_bridge.json`. A fragment with no
`flush` field or `"flush": false` adds new IDs to existing intent;
duplicate IDs are rejected.

### Replace the entire graph

A document intended for runtime graph replacement can use:

```json
{
  "version": 1,
  "flush": true,
  "nodes": [
    {"id": "lo", "type": "loopback", "enabled": true, "auto": false}
  ]
}
```

With `sudo lnmgr add -f FILE`, the daemon stages and validates all nodes
against an empty graph. References must resolve within the replacement
graph (except peer names). If validation or staging fails, the old graph
is unchanged. An empty nodes array is allowed with flush true. Reusing an
old ID starts a new graph lifecycle, not a same-node REPLACE.
The startup parser also accepts the boolean directive; it has no effect
when starting with an empty graph.

Standalone `lnmgr flush` discards all nodes, and DELETE discards a single
unreferenced node. Neither operation deletes, downs or detaches any kernel
interface, nor removes its addresses, routes or VLAN memberships.
A successful replacement may perform new one-shot activation actions
after the graph swap. Kernel actions are not transactional.

SAVE produces a startup-compatible version-1 document without a flush
directive. It never imports discovered addresses, routes, master membership
or flags. Runtime changes are not persisted automatically.
See [runtime configuration](protocol.md#15-runtime-node-configuration).

## Validation and failures

Offline checking validates configuration shape, fields, ranges and
the dependency graph. It does not probe kernel support, current devices
or driver constraints. Startup and graph edits can encounter kernel
errors; STATUS reports errno and operation, with failed address/route
or VID where applicable. Partial actions can remain installed. There is
no rollback or continuous retry. See [protocol and diagnostics](protocol.md).

### BATMAN-adv

A `batadv` node creates a mesh interface. Its transport links reference it
with `master`; optional `batadv-hardif` settings apply after attachment.
Supported initial transports are Ethernet, DSA ports, Wi-Fi, veth,
GRETAP, IPv6 GRETAP and generic netdev (the kernel validates the latter).
Configure IP addresses and routes on the mesh interface or its upper
devices, not on the hard interfaces.

| Mesh setting | Value |
|---|---|
| `routing_algo` | `BATMAN_IV` or `BATMAN_V`; selected when creating the interface |
| `orig_interval` | Milliseconds, positive integer within the kernel range |
| `hop_penalty` | Integer 0–255 |
| `aggregation`, `fragmentation`, `bonding` | Boolean |
| `bridge_loop_avoidance`, `distributed_arp_table` | Boolean |
| `multicast_forceflood` | Boolean |
| `multicast_fanout` | Unsigned integer |
| `ap_isolation` | Boolean (untagged mesh only) |

| Hard-interface setting | Value |
|---|---|
| `hop_penalty` | Integer 0–255 |
| `elp_interval` | Positive integer milliseconds, BATMAN_V only |
| `throughput_override` | Integer kbit/s in multiples of 100, BATMAN_V only; 0 selects automatic estimation |

Kernel feature availability depends on the kernel build (including BLA,
DAT, multicast and BATMAN_V). Omitted options retain kernel defaults
or existing values. Configured options are verified using generic Netlink;
unsupported options and mismatched creation-time algorithms fail activation.
Existing foreign masters are not detached. Configuration does not require
batctl or sysfs writes. Wireless mesh creation, channel selection and security
remain external (for example, iw/hostapd/wpa_supplicant). Mesh routing,
forwarding and neighbour discovery remain in the kernel.
`STATUS` and `WATCH` report observed `batadv` mesh attributes and
`batadv-hardif` settings, actual `mesh_ifindex`, and the driver's
`active` flag. Missing optional attributes are null (for example,
BATMAN_V-specific attributes on a BATMAN_IV-only kernel). A missing or
unreadable mesh/hardif observation is null on configured nodes.
Snapshots are refreshed at discovery, on relevant RTNL link changes,
and on BATMAN-adv configuration multicast notifications. There is no
periodic polling. Internal activity transitions without a kernel
notification may therefore remain stale until the next relevant event.
`SAVE` returns configured intent only.
