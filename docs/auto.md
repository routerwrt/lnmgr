# Auto-Up Semantics

This document defines the exact semantics of the `auto` flag in lnmgr.

The goal is to provide predictable, non-intrusive behavior that works
correctly for routers, hot-plug devices, and long-running systems.

---

## Terminology

- **present**  
  The kernel reports that the device exists (RTM_NEWLINK received).
  This is `kernel_present` internally, distinct from eligibility to
  materialize a configured virtual device.

- **absent**  
  The kernel reports that the device no longer exists (RTM_DELLINK received).

- **auto**  
  Configuration intent: lnmgr may attempt to bring the node up automatically.
  Omitted or false means passive observation.

- **auto_latched**  
  Internal flag preventing repeated auto-activation attempts for the same
  device lifecycle.

---

## Design Principles

1. lnmgr must **never fight the user**
2. Kernel state is authoritative
3. Auto-up is **edge-triggered**, not level-triggered
4. Device lifecycles are explicit and observable
5. Behavior must be deterministic and restart-safe

---

## Auto-Up Rules

### Rule 1: Presence-gated

Auto-up requires an existing device or eligibility to materialize a
configured virtual device.

Externally provided physical devices, generic `netdev` nodes and
`ppp` nodes must exist in the kernel first. For the latter two, auto
permits supported configured attributes, offloads and static address/route
actions, not netdevice creation or administrative link-up.
Supported virtual netdevices (including bridges, VLANs, bonds, tunnels,
VRFs and peer pairs) can be materialized before observed kernel presence,
subject to their configured topology prerequisites.

---

### Rule 2: One-shot per lifecycle

Auto-up is attempted **once per device appearance**.

- First appearance → auto-up may run
- Subsequent evaluations → auto-up will not repeat
- Auto-up is **latched** after the first attempt

---

### Rule 3: Reset on disappearance

When a device disappears (RTM_DELLINK):

- `auto_latched` is cleared
- `activated` is cleared
- The node returns to `NODE_INACTIVE`

If the device later reappears, auto-up may run again.

---

### Rule 4: No reaction to manual admin changes

Manual actions such as:

- `ip link set down`
- `ip link set up`
- `ip link set lan2 nomaster`

do **not** reset auto-up state.

lnmgr observes the new reality but does not re-assert intent. Carrier
changes and Wi-Fi mode changes also do not start a new device lifecycle.

---

### Rule 5: Auto does not mean "ensure up"

Auto-up means:

> *“Try to bring this node up once when it appears.”*

It does **not** mean:

- Keep it up forever
- Re-enable it after manual shutdown
- Fight user or kernel decisions

---

### Rule 6: Readiness is independent of activation

An enabled node is monitored whether or not `auto` is set. Its configured
signals and explicit dependencies determine readiness; netdevices must
also be observed present in the kernel. A manually configured interface
can be `up` while `activated` is false. An activation error remains sticky.
Neither manual admin changes nor master changes trigger activation.

### Explicit graph changes

Same-type REPLACE can reset activation for the selected node. DELETE and
FLUSH discard old graph state without undoing kernel configuration. An ADD
replacement envelope with flush true starts fresh lifecycles for all new
nodes, including reused IDs. The new intent is validated before the old
graph is discarded. Existing kernel interfaces are then observed and may
be configured under the ordinary one-shot activation rules.

## State Transitions

### On device appearance
absent → present
auto_latched = false
activated    = false
state        = NODE_INACTIVE

Graph evaluation determines readiness, independently of whether auto-up
is permitted.

---

### On auto-up trigger

Conditions:
- enabled == true
- auto == true
- existing device present or eligible virtual device materialization
- auto_latched == false
- activation prerequisites satisfied
- activated == false
- no sticky failure

Action: latch the attempt, run activation, set `activated` on success
or record the failure. Readiness is evaluated independently.
---

### On device disappearance
present → absent
auto_latched = false
activated    = false
state        = NODE_INACTIVE

Enabled absent netdevices report waiting during graph evaluation.
Managed virtual devices are not automatically recreated just because they
were deleted. Explicit REPLACE or daemon restart can apply intent again.
---

## Non-Goals

Auto-up explicitly does **not**:

- Track history
- Retry failed activations indefinitely
- Enforce policy against the kernel
- Provide "auto-down" semantics

---

## Rationale

This model matches real-world router behavior:

- Fixed PHYs come up once at boot
- USB / hot-plug devices auto-configure on insertion
- Manual admin actions are respected
- The daemon remains passive and robust

This design intentionally favors **stability over cleverness**.
