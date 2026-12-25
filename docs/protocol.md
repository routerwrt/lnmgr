# lnmgr protocol

Version: **1**

This document defines the **external control and observation protocol** for `lnmgrd`.

The protocol is intentionally minimal and stable.
It exposes **state**, **intent**, and **structure** — not policy.

---

## 1. Transport

- UNIX domain socket
- Type: `SOCK_STREAM`
- Default path: `/run/lnmgr.sock`
- Server: `lnmgrd`
- Clients: CLI, UI, automation tools

Socket filesystem permissions control connectivity. ADD, DELETE and REPLACE additionally
check Unix peer credentials (see section 15).

---

## 2. Session model

- One request → one response
- Requests are **line-based ASCII**
- Responses are **single JSON objects**
- No multiplexing
- No implicit state between requests

The daemon does **not** retain client state.

---

## 3. Version negotiation

Client → daemon:
HELLO 1

Daemon → client:
{ "type": "hello", "version": 1 }

If the version is unsupported:
{ "error": "unsupported-version", "supported": [1] }

The client MUST send HELLO before any other command.

---

## 4. Command format

COMMAND [ARG...]

- Commands are uppercase
- Arguments are space-separated
- One command per line
- Trailing newline required

Unknown commands return an error.

---

## 5. Core commands (v1)

STATUS
DUMP
SAVE
LOAD
FLUSH

---

## 6. Node state model

States: inactive, waiting, active, failed
Explain: none, disabled, blocked, signal, failed

---

## 7. Errors

Errors are always returned as JSON.

---

## 8. Compatibility rules

- Protocol version is mandatory
- Fields may be added, never removed
- Enums may be extended, never redefined

---

## 9. Blocking readiness checks

`WAIT <node> [condition]` is a one-shot, read-only command. The default
condition is `up`. It checks the current state and, if necessary, retains
the connection until a later graph/signal update satisfies the condition.
It does not activate or alter the node.

| Condition | Meaning |
| --- | --- |
| `up` | Enabled node is graph-active (observed operational readiness, independent of activation) |
| `activated` | Enabled node has successfully completed its optional activation step; stays false for purely passive nodes |
| `present` | RTNL has observed the interface in the kernel |
| `ipv4` | At least one usable global-scope IPv4 address |
| `ipv6` | At least one usable global-scope IPv6 address |
| any other name | Corresponding node signal is true (e.g. admin_up, carrier, running, associated) |

Signals need not exist yet; a future event can register them. Unknown
node IDs and malformed requests return errors immediately. Disabled or
failed nodes return errors for `up` and `activated`; raw observed signals
and presence remain independent of admin intent.

Success is exactly:
```json
{ "type": "wait", "result": "ok" }
```

The daemon closes the connection after the single response. Pending WAIT
and SUBSCRIBE (WATCH) connections share a default limit of 32. The daemon
allocates their state only on demand and removes disconnected listeners
using level-triggered epoll. A write-half-closed client remains valid.
There is no timeout or periodic polling. The CLI exits zero only after receiving
a complete success response; a daemon error, connection failure or EOF
without success returns nonzero.

Examples: `lnmgr wait wan`, `lnmgr wait wan carrier`,
`lnmgr wait br-lan activated`.

---

## 10. Observed master membership

STATUS (single node or all nodes), DUMP, SUBSCRIBE snapshots and
SUBSCRIBE events may include runtime-only fields:

- `master_ifindex`: actual kernel master interface index, or `0` for
  an observed link with no master. `null` means the link has not been
  observed or is absent (for a node with a configured master). Omitted
  for unobserved nodes without a configured master.
- `master_matches`: for a node with a configured master, whether the
  observed master equals the configured master's observed ifindex.
  `null` means the comparison is not yet possible because one of the
  interfaces has not been observed. Omitted without a configured master.

For example, after a manual detach with carrier still present:

```json
{ "type": "event", "id": "lan2", "state": "up", "master_ifindex": 0, "master_matches": false }
```

Master observations are not activation triggers or implicit readiness
signals. Subscribers receive changed snapshots at graph evaluation
boundaries (multiple kernel notifications in one batch can coalesce).
The fields are never written to SAVE.

---

## 11. Consistent node status

STATUS <node>, STATUS, SUBSCRIBE snapshots and events share the same
node status fields: `id`, string `state`, optional string `code`,
`present`, `activated`, observed master fields, signals and any failure
diagnostic. Snapshot entries retain their existing node-kind `type`
field; the top-level `type` identifies the message.

For example, a manually configured interface with auto omitted:

```json
{ "type": "status", "id": "eth0", "state": "up", "present": true, "activated": false, "master_ifindex": 0, "signals": {"running": true, "admin_up": true, "carrier": true} }
```

All-node STATUS uses the same fields inside its `nodes` array. The
single-node response now uses the same string state/code instead of
the former numeric state/explain fields. An unknown node returns an
error, not a synthetic UP state.

`present` is observed kernel existence (not virtual materialization
eligibility); `activated` describes completion of the daemon's own
activation step. Neither is written to SAVE. A passive node can satisfy
WAIT up without satisfying WAIT activated.

---

## 12. Listener budget

Set `LNMGR_MAX_LISTENERS` to a positive integer in the daemon's
environment at startup to change the combined WAIT/WATCH limit. For
example, a runit service on a larger system could use:

```sh
export LNMGR_MAX_LISTENERS=1024
exec lnmgrd /etc/lnmgr.json
```

The default is 32. The limit does not preallocate any slots, and
immediate WAIT replies and other one-shot requests do not consume
listener slots. Each connection still requires a file descriptor and
kernel memory; WATCH also retains per-node snapshots. Ensure the
process open-file limit leaves room for the daemon's own descriptors
and transient requests. The epoll event batch size is independent of
the configured limit.

The budget limits retained listeners, not all potential local denial
of service: the control socket still uses synchronous command reads
and filesystem permissions. Restrict its access to trusted clients.

---

## 13. Static local addresses (configuration)

An existing node may specify an `addresses` array of IPv4 and/or IPv6
address strings with explicit CIDR prefix lengths, for example:

```json
{
    "id": "br-lan",
    "type": "bridge",
    "enabled": true,
    "auto": true,
    "addresses": ["192.168.1.1/24", "192.168.2.1/24", "fd00:100::1/64"]
}
```

This applies to real netdevices (including loopback, Ethernet, bridges
and VLAN interfaces). Input order is preserved and SAVE emits normalized
CIDR strings. Invalid strings/prefixes and exact duplicate entries are
rejected before activation. Omitting the feature preserves existing
behavior; an empty array makes no address changes.

Auto activation adds addresses after link-specific creation and setup,
without waiting for carrier, subject to the node's existing dependencies
and activation prerequisites. Existing-only devices must first be
observed. It uses RTM_NEWADDR with CREATE and EXCL, with ordinary kernel
scope defaults (host for loopback addresses, link for IPv6 link-local).
An existing local address is accepted only when its prefix matches;
nothing is replaced or flushed. No explicit routes, gateway, DHCP, DNS,
peer address, broadcast override or address lifetime is configured.

The node's `activated` flag is set only after every requested address
has been acknowledged. The first failed operation stops activation and
reports its kernel errno, operation `address_add` and failed CIDR string
in the runtime `address` field. Prior successful operations are not
rolled back. Neither the diagnostics nor actual kernel addresses are
included in SAVE.

`auto: false` never assigns addresses. An address removed manually is
not restored on admin/carrier changes. A real device disappearance
ends the activation lifecycle; a subsequently observed device with
the same name can be activated again. Deleted virtual links are not
automatically recreated merely because they were removed.

`WAIT <node> activated` can gate a service needing the configured
addresses, even without carrier. This confirms successful kernel
assignment, not IPv6 Duplicate Address Detection completion. Kernel
assignment is distinct from observed address readiness (see below);
STATUS/up retains its existing link-readiness meaning.


---

## 14. Address observation

The daemon subscribes to RTM_NEWADDR and RTM_DELADDR for both IPv4 and
IPv6 on its existing RTNL socket. A startup RTM_GETADDR snapshot covers
addresses assigned before the daemon starts. Lost netlink messages
trigger a fresh link/address snapshot; newly observed interface names
also trigger an address snapshot. Interrupted dumps are retried once;
a failed snapshot invalidates the address view until the next successful
resync. No periodic polling is introduced.

STATUS (all or one node), WATCH snapshots and WATCH events contain the
actual observed local CIDR strings in `addresses`, including link-local,
host-scope and tentative addresses. Point-to-point interfaces report
their local address, not the peer. The order is deterministic (family,
local address, prefix), independent of netlink notification order.

Two read-only derived signals are exposed in `signals`: `ipv4` and
`ipv6`. Each is true when the interface has at least one global-scope
address of the corresponding family, excluding link-local ranges and
addresses flagged tentative or dadfailed. RFC1918 IPv4 and IPv6 ULAs
count; a deprecated but otherwise valid address also counts. The
signals are independent of carrier, activation, enabled state, routing
and DNS. They are reserved: they cannot be supplied as configurable
required signals or overridden via SIGNAL.

```sh
lnmgr wait wan ipv4
lnmgr wait wan ipv6
```

These conditions do not require `up` and do not imply Internet access.
A caller can wait for both address and link readiness if necessary.

WATCH reports an address-set change even when both readiness signals
and the node state remain unchanged. DAD transitions that change
readiness also produce events. Identical notifications and changes
only to address lifetimes/metadata that do not alter readiness are not
reported. Multiple notifications in a batch can coalesce into one
observed snapshot; no DHCP, SLAAC or other protocol-specific logic is
involved.

SAVE still serializes only configured static address intent and existing
graph configuration, never the observed address set or these derived
signals. Address deletion does not re-arm auto activation or replace
externally assigned addresses.

---

## 15. Runtime node configuration

Add one complete node object using the same fields as a startup
configuration node, or delete an existing node by ID:

```sh
lnmgr add '{"id":"wan.35","type":"vlan","parent":"wan","vid":35,"auto":true,"enabled":true}'
lnmgr delete wan.35
```

Wire requests are `ADD <JSON object>` and `DELETE <id>`. Commands are
newline-terminated, with a maximum line length of 16384 bytes. The CLI
also accepts pretty-printed JSON as a single shell argument and converts
line breaks outside strings to spaces. The existing 2048-token parser
budget applies per ADD. Runtime JSON must contain a complete object
with unique keys, without escapes in strings (the shared parser copies
strings verbatim). New IDs and signal names must be nonempty,
whitespace-free printable ASCII and at most 63 bytes.

ADD rejects an existing ID and any invalid intent or unknown structural
dependency. The new node is validated and resolved without rebuilding
the existing graph. On acceptance the daemon takes a fresh kernel
observation snapshot and evaluates the normal one-shot activation
rules. An absent physical interface can be monitored until it appears.
Omitting auto creates a passive monitor (set enabled true to participate
in readiness). Kernel failures after acceptance are reported in STATUS
and WATCH; the accepted intent remains in the graph.

DELETE rejects an unknown ID or a node referenced as a configured
parent, master or explicit requirement, even by a disabled node. It
removes graph intent and observations only: no kernel link deletion,
admin-down, address removal, detachment or VLAN changes are performed.
Pending WAIT requests on that ID terminate with "unknown node". Other
nodes and waiters retain their state.

Success is exactly:
```json
{ "type": "add", "result": "ok" }
{ "type": "delete", "result": "ok" }
```

An ADD acknowledgement means accepted intent, not successful activation.
Use WAIT activated or STATUS for the outcome. Both CLI commands return
nonzero for an error or missing complete acknowledgement.

WATCH reports an added node using the ordinary full node event with
`"change": "add"`; deletion emits only
`{ "type": "event", "change": "delete", "id": "wan.35" }`.
These graph membership events are distinct from kernel presence changes.
A subsequent add of the same ID starts fresh observations.

Only clients whose Unix peer UID matches the daemon's effective UID
(usually root) can ADD, DELETE or REPLACE. An invalid startup graph does not
accept runtime edits. Other existing commands keep their access rules.

Changes are in-memory only, with no automatic file writes. SAVE exports
the current intent; to persist changes, explicitly save it to the startup
configuration file. Multi-node transactions are not yet implemented.


---

## 16. Replacing node intent

```sh
lnmgr replace '{"id":"wan.35","type":"vlan","parent":"wan","vid":35,"enabled":true,"auto":true,"addresses":["198.51.100.35/24"]}'
```

The wire command is `REPLACE <JSON object>`, with the same parser,
request bounds and peer-credential check as ADD. An existing ID is
required. This is a complete replacement of the node's configured intent,
not a partial JSON merge or a DELETE followed by ADD. Missing optional
fields use the startup configuration defaults. The node's concrete type
must remain the same; a change of type needs an explicit delete/add.

The candidate is parsed, resolved and validated separately before making
any changes to the graph. Incoming parent, master and requires references
remain attached to the original node; outgoing references are replaced.
Introduced dependency cycles (including mixed parent/master/requires
cycles), invalid dependencies and incompatible dependent port VLAN
configurations are rejected. A rejected request leaves the original
intent, observations, activation state and diagnostics unchanged.

An accepted replacement retains the node identity, list position,
observed kernel ifindex, master ifindex, address list and current link
signals. Observed custom signals that are omitted from the new intent
remain observable but stop being readiness requirements. Kernel link
signals retain their implicit readiness role; AP-mode observation
continues for bridged Wi-Fi. Omitted, never-observed custom requirements
are removed. SAVE excludes the removed requirements.

The daemon resets the replaced node's activation latch, activated flag
and old action error, refreshes observations and evaluates the new intent.
Enabled `auto:true` permits one new activation attempt, even if the new
intent is identical. Enabled `auto:false` is passive; disabled intent
also makes no kernel changes to the replaced device. Neither operation
invokes deactivation. Existing waiters continue to track their conditions
on the same node (normal disabled/failed-condition rules still apply).
Other nodes' activation latches and diagnostics are not reset.

Omitting previously configured addresses, master membership or VLAN
entries does **not** remove them from Linux. REPLACE uses the existing
activation actions, not a destructive reconcile or automatic rollback.
In particular, an existing VLAN with an incompatible parent or VID, or
an existing bridge with incompatible filtering, can fail the normal
kernel compatibility checks; REPLACE does not destroy and recreate
such a device. Kernel failure leaves the newly accepted intent in the
graph with its diagnostic.

Success is exactly:
```json
{ "type": "replace", "result": "ok" }
```

This acknowledges accepted intent, not successful kernel activation.
Use WAIT activated or STATUS afterward. WATCH sends a full node event
with `"change": "replace"` after evaluation, even if observed state is
unchanged. Subsequent kernel observations produce ordinary events.
SAVE serializes the new intent, not the previously configured or
currently observed addresses. Changes remain in memory until explicitly
saved.
