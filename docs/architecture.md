# lnmgr Architecture

This document describes the core invariants and responsibilities of lnmgr.
It is intentionally short. If this grows, something went wrong.

## Core model

lnmgr separates **intent**, **activation**, and **readiness**.

- **Intent**: whether a node is enabled (admin decision)
- **Activation**: one-time administrative action (e.g. `ip link set up`)
- **Readiness**: operational usability, determined by signals

These concepts are strictly independent.

## Node lifecycle

A node progresses through the following logical states:

- `INACTIVE`  – disabled by intent
- `WAITING`   – enabled, activated, but not ready
- `ACTIVE`    – ready for use
- `FAILED`    – activation failed (explicit error)

### State transitions

- `INACTIVE → WAITING`
  - caused by enable intent
  - triggers activation exactly once

- `WAITING → ACTIVE`
  - all required signals are satisfied

- `ACTIVE → WAITING`
  - any required signal becomes unsatisfied

Signals **never** cause deactivation.

## Activation rules

- Activation is **idempotent**
- Activation happens **once per enable**
- Activation does **not** depend on readiness signals
- Loss of signals does **not** trigger deactivation

Deactivation only occurs on explicit intent change
(e.g. disable, config removal, daemon shutdown).

## Signals

Signals represent **operational conditions**, not commands.

Examples:
- carrier
- association
- tunnel up
- SLA reachability

Signals may change frequently.
They must never cause administrative state changes.

## Netlink handling

- Netlink dumps are treated as streams, not snapshots
- After an initial dump, the graph is re-evaluated once to converge
- Runtime events trigger re-evaluation
- Status is emitted only on effective state changes

## Layering

- `graph/` implements the pure state machine
- `actions/` perform side effects (activation / deactivation)
- `lnmgrd` observes kernel state and reports status
- Policy is explicitly outside the graph

If these boundaries blur, bugs follow.

## VLAN interfaces

A node of type `vlan` specifies a configured lower-link `parent` and
`vid` (1–4094). It creates an 802.1Q netdevice, then activates it once its
parent's activation has succeeded. Parent carrier is not a materialization
prerequisite. Operational readiness still follows the VLAN's own RTNL
signals. Existing VLAN interfaces are reused only when their parent, VID and
protocol match the requested configuration.

For this milestone, VLAN interfaces cannot themselves be enslaved to a
bridge. Bridge VLAN filtering and membership are separate operations.
Automatic rematerialization on deletion of a virtual interface is not
implemented.

## VLAN-aware bridges

A bridge optionally has a `bridge` feature with `vlan_filtering: true`
and a `vlans` array. The latter describes bridge-local (`self`) membership.
A member interface has `master: "br-lan"` and optionally a `bridge-port`
feature with its own `vlans` array, as in `examples/bridge_vlan.json`.

Each entry has a VID (1–4094), with optional boolean `pvid` (ingress
classification) and `untagged` (egress tag removal). Both default to false,
so `{"vid": 100}` means tagged membership, without a PVID. Only one PVID
per device is allowed. No membership is inherited from the bridge; port
membership does not imply bridge-local membership.

An aware bridge is created with `vlan_default_pvid 0` to avoid implicit
VLAN 1 entries. Membership is installed before administrative activation.
A port without memberships on an aware bridge will not switch VLAN traffic.
Plain bridges retain Linux defaults. A VLAN netdevice such as `br-lan.100`
is separate from membership; for host access on an aware bridge configure
the corresponding bridge-local VID too.

SAVE serializes the configured VLAN memberships and filtering policy.
Existing bridges are accepted only with matching filtering policy (and
default PVID 0 for aware bridges). This milestone adds requested memberships;
it does not remove stale memberships on existing devices or reconcile
live configuration changes. Test changed VLAN configurations on a clean
bridge or after reboot.
