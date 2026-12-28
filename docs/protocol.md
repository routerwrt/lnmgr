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

Socket filesystem permissions control connectivity. ADD, DELETE, REPLACE,
FLUSH and SIGNAL additionally check Unix peer credentials (see section 15 and
[security](security.md)).

---

## 2. Session model

Requests are newline-terminated text commands; responses are newline-delimited
JSON objects. There is no multiplexing. HELLO, STATUS, STATS and DUMP can be
followed by another request on the same connection. Read the complete
response before sending the next command; close the connection when done.
SAVE and graph/signal mutation commands end their request session.
WAIT retains a pending connection for one response; SUBSCRIBE retains
a connection for a snapshot and subsequent events.

---

## 3. Protocol discovery

Client:

```text
HELLO
```

Daemon:

```json
{"type":"hello","version":1,"features":["status","stats","dump","save","subscribe","subscribe-node","wait","wait-timeout","add","delete","replace","signal","flush"]}
```

HELLO takes no argument and is optional at the wire level. The CLI
normally sends it automatically. Clients can inspect the reported version
and features. There is no version-selection request.

---

## 4. Command format

Commands are uppercase; arguments are space-separated (ADD and REPLACE
take one JSON object spanning the remainder of the line). A trailing
newline is required. Unknown commands return JSON errors if the connection
allows a response. The maximum runtime command length is 16384 bytes.

---

## 5. Core commands (v1)

| CLI | Wire request | Response |
| --- | --- | --- |
| status [node] | STATUS [node] | Current node status, or all-node status |
| stats [node] | STATS [node] | Fresh 64-bit network interface counters |
| dump | DUMP | Graph IDs, kinds, enabled/auto intent, requirements, action availability and master observation |
| save | SAVE | Startup-compatible JSON intent |
| watch [node] | SUBSCRIBE [node] | Initial snapshot, then events |
| wait node [condition] [--timeout seconds] | WAIT node [condition] [--timeout seconds] | One success, timeout or error |
| add JSON / add -f file | ADD JSON | Accepted node, topology fragment or graph replacement, or error |
| replace JSON | REPLACE JSON | Accepted intent or error |
| delete node | DELETE node | Graph removal or error |
| flush | FLUSH | Removal of all graph intent or error |
| signal node name value | SIGNAL node name value | Observation update or error |
| check file | (offline) | Local validation via lnmgrd --check |

The CLI dump also prints the HELLO reply. DUMP is not a configuration
export or full runtime status listing. Use SAVE to export intent. The
CLI does not print routine command traces. JSON responses go to stdout;
error diagnostics (including failed mutation and WAIT requests) use stderr.


### Interface statistics

`STATS` requests one RTM_GETLINK dump, filtered to graph nodes.
`STATS wan` instead queries the named interface directly. For example:

```json
{"type":"stats","id":"wan","stats":{"rx_packets":1234,"tx_packets":567,"rx_bytes":987654,"tx_bytes":123456,"rx_errors":0,"tx_errors":0,"rx_dropped":0,"tx_dropped":0}}
```

The all-node form returns `{"type":"stats","nodes":[...]}` with each row
containing its `id` and `stats` object (or null). An existing graph node
without a kernel interface or IFLA_STATS64 data, including non-netdev
nodes, has `stats: null`; an unknown graph ID returns an error.

The eight counters are unsigned 64-bit values from IFLA_STATS64, with no
32-bit fallback, rate calculation, wrap correction or reset detection.
A snapshot is sampled on demand and is not included in STATUS, WATCH or
SAVE, or retained in the daemon. A multi-interface dump is not an atomic
sample across devices. The request uses a separate kernel socket with
a one-second receive deadline; a failed, truncated or interrupted dump
returns an error rather than publishing an incomplete snapshot.

---

## 6. Node state model

The public state names include `up`, `waiting`, `failed` and `disabled`.
The status enums also define `admin-down` and `unknown`; ordinary
interface admin-down observations appear as waiting with signal false.
Optional code values include signal, failed, blocked, disabled and admin.
Internal graph state names (inactive, waiting, active, failed) are not
the public readiness representation.

---

## 7. Errors

When a command can be parsed and a response can be delivered, errors are
JSON objects with an error field. Transport failures and incomplete
responses are separate errors. WAIT and mutation commands use a success
acknowledgement to determine CLI exit status; consumers of STATUS and
other inspection output should inspect JSON for an error, not rely only
on the CLI exit status.

---

## 8. Compatibility rules

The protocol and configuration version remain 1 in v1.0.
Clients should handle optional/new fields and unknown enum values.
JSON field order is not a contract. No automatic kernel mutation
is implied by a new observation.

---

## 9. Blocking readiness checks

`WAIT <node> [condition] [--timeout seconds]` is a one-shot, read-only command. The default
condition is `up`. It checks the current state and, if necessary, retains
the connection until a later graph/signal update satisfies the condition.
It does not activate or alter the node.

The optional node `signals` array specifies explicit readiness
requirements. Standard link signals and AP mode on Wi-Fi bridge ports
remain implicit requirements. A newly observed custom signal is not a
readiness requirement unless explicitly configured. STATUS, WATCH and
WAIT still observe it. SAVE emits only explicitly configured signal
names, not implicit requirements or discovered observations.

### Level conditions (positive and negative)

| Condition | Meaning |
| --- | --- |
| `up` | Enabled node is graph-active (observed operational readiness, independent of activation) |
| `activated` | Enabled node has successfully completed its optional activation step; stays false for purely passive nodes |
| `present` / `absent` | Netdevice is known to exist / known not to exist |
| `admin_up` / `admin_down` | Observed administrative flag is set / clear |
| `carrier` / `no_carrier` | Observed carrier flag is set / clear |
| `ipv4` / `no_ipv4` | At least one / no usable global-scope IPv4 address |
| `ipv6` / `no_ipv6` | At least one / no usable global-scope IPv6 address |
| `default4` / `no_default4` | At least one / no observed ordinary IPv4 default route in the selected routing table on this node |
| `default6` / `no_default6` | At least one / no observed ordinary IPv6 default route in the selected routing table on this node |
| any other signal name | Corresponding observed node signal is true (e.g. running, ap_mode, sta_authorized) |

Level conditions return immediately if already satisfied. Unknown observations
satisfy neither polarity. A configured signal's initial false value is not
an observation. An absent interface has no known carrier or admin flag;
a complete observation of its absence establishes an empty address set.
Address readiness and its negation require a complete address view.

### Change conditions

| Condition | Observed change |
| --- | --- |
| `present_changed` | Netdevice appeared or disappeared |
| `carrier_changed` | Carrier flag changed on an existing netdevice |
| `master_changed` | Actual kernel master ifindex changed on an existing netdevice |
| `ipv4_changed` | Observed IPv4 address/prefix set changed |
| `ipv6_changed` | Observed IPv6 address/prefix set changed |
| `default4_changed` | Observed selected-table IPv4 default-route set changed |
| `default6_changed` | Observed selected-table IPv6 default-route set changed |
| `routes_changed` | Observed route set on the node changed (both families, all observed tables) |
| `state_changed` | Reported graph state (e.g. waiting/up/failed) changed |

Change conditions never complete from the current observation alone.
Each waiter records its own baseline at registration, or at the first
subsequent known observation if the value is initially unknown. A later
known change completes the request once. After a lost or incomplete
observation, the next complete observation establishes a new baseline.
Carrier and master observations also rebase on a new netdevice lifecycle.

Address changes include additions and removals, including transitions
between an empty and nonempty set and link-local address changes. An
identical address renewal or a change only to flags (including IPv6 DAD)
does not change the address/prefix set; readiness can still change.
Change conditions are evaluated at the same event-batch boundaries as
WATCH. They are not a replay of every intermediate kernel event.

Signals need not exist yet; a future event can register them. Unknown
node IDs and malformed requests return errors immediately. Disabled or
failed nodes return errors for `up` and `activated`; raw observed signals,
presence and change conditions remain independent of admin intent.

Success is exactly:
```json
{ "type": "wait", "result": "ok" }
```

The daemon closes the connection after the single response. Pending WAIT
and SUBSCRIBE (WATCH) connections share a default limit of 32. The daemon
allocates their state only on demand and removes disconnected listeners
using level-triggered epoll. A write-half-closed client remains valid.
By default a WAIT has no deadline. The optional `--timeout SECONDS`
takes decimal whole seconds (0 through 4294967295). It may follow the
node directly when the condition is omitted. A zero timeout checks the
condition once, returning immediate success, a terminal error, or
timeout without retaining a listener.

A positive timeout is an independent absolute monotonic deadline set
when the daemon registers the waiter. The existing epoll loop wakes at
the earliest pending command or timed WAIT deadline; indefinite WAIT
and WATCH connections do not introduce a deadline. An expired waiter
is closed and its listener slot released. A condition evaluated at or
after its deadline cannot win over expiration. Kernel/graph processing
and scheduling can delay delivery; this is not a hard real-time limit.
No periodic polling is performed.

The timeout reply is exactly:

```json
{ "type": "wait", "result": "timeout" }
```

The CLI exits 0 on a complete success reply, 124 on a complete timeout
reply for a timed WAIT, or 1 on other errors including EOF or an
incomplete response. Both successful and timed-out waits leave stdout
empty; timeout diagnostics go to stderr.

Examples: `lnmgr wait wan`, `lnmgr wait wan no_carrier`,
`lnmgr wait br-lan activated`, `lnmgr wait wan ipv4_changed`,
`lnmgr wait usb-eth present_changed`,
`lnmgr wait wan ipv4 --timeout 30`,
`lnmgr wait wan --timeout 0`.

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

Ordinary control connections have a separate, fixed budget of 16 pending
clients. Incomplete requests and stalled replies expire after five seconds
(from acceptance or the last completed command). Partial input does not
extend the deadline. The daemon uses nonblocking socket I/O and waits for
read/write readiness in epoll; no periodic timer is needed when idle.
Registered WAIT/WATCH listeners are not subject to this five-second
command deadline. Timed WAIT listeners use their own optional deadlines.

When a one-shot reply cannot be sent immediately, the unsent suffix is
queued on demand (up to 256 KiB per client, 1 MiB of allocated reply
buffers across pending clients). A reply exceeding available space is
aborted by closing the connection, rather than blocking the daemon.
WATCH snapshots and events remain best-effort: a subscriber that cannot
accept output is disconnected, not given an unbounded event queue.

The CLI assembles complete newline-delimited frames, preserving surplus
bytes across HELLO and subsequent replies. It grows its buffer for large
snapshots and exports. Truncated input is an error and is not printed as
a complete JSON frame; a WATCH ending at a frame boundary after at least
one response retains its normal EOF behavior. Consumers should reconnect
and obtain a fresh snapshot after a disconnect.

Netlink notification handlers also limit each dispatch to 32 receive
attempts per source. Observations and WAIT conditions are evaluated at
batch boundaries; deadlines are not hard real-time guarantees during
other synchronous work.

These bounds reduce socket backpressure risks, but do not guarantee
protection against local denial of service. Restrict access to trusted
clients.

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
nothing is replaced or flushed. Routes are configured separately (see
section 19). No DHCP, DNS, peer address, broadcast override or address
lifetime is configured.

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

Add a complete node object or a versioned topology fragment using the
same node fields as startup configuration, or remove graph intent:

```sh
lnmgr add '{"id":"wan.35","type":"vlan","parent":"wan","vid":35,"auto":true,"enabled":true}'
lnmgr add -f examples/runtime_add_bridge.json
lnmgr delete wan.35
lnmgr flush
```

Wire requests are `ADD <JSON object>`, `DELETE <id>` and `FLUSH`. Commands are
newline-terminated, with a maximum line length of 16384 bytes. The CLI
also accepts pretty-printed JSON as a single shell argument or reads it
from a file with `add -f FILE`, converting line breaks outside strings
to spaces. A file must fit the same request limit (16380 bytes, excluding
the ADD prefix). The existing 2048-token parser budget applies per ADD.
Runtime JSON must contain a complete object with unique keys, without
escapes in strings (the shared parser copies
strings verbatim). New IDs and signal names must be nonempty,
whitespace-free printable ASCII and at most 63 bytes.

ADD accepts either a single node or a version 1 envelope containing
`version`, `nodes` and optionally a boolean `flush`. With flush omitted
or false, the nodes array must be nonempty. Forward references within
the fragment and dependencies on already configured nodes are allowed.
Existing IDs, duplicates within the fragment, cycles, unknown structural
dependencies and invalid topology are rejected.

For additive ADD, all new nodes are staged and validated together against
the resulting graph.
On failure no new node is installed, no reverse edge is changed and no
kernel operation is attempted. On acceptance the daemon commits all new
nodes, takes a fresh kernel observation snapshot and evaluates the normal
one-shot activation rules. Kernel activation is not transactional.
An absent physical interface can be monitored until it appears.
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
Use WAIT activated or STATUS for the outcome. All three mutation commands return
nonzero for an error or missing complete acknowledgement.

WATCH reports an added node using the ordinary full node event with
`"change": "add"`; deletion emits only
`{ "type": "event", "change": "delete", "id": "wan.35" }`.
These graph membership events are distinct from kernel presence changes.
A subsequent add of the same ID starts fresh observations.

Only clients whose Unix peer UID matches the daemon's effective UID
(usually root) can ADD, DELETE, REPLACE, FLUSH or publish SIGNAL. An invalid startup
graph does not accept runtime node edits. STATUS, STATS, DUMP, SAVE,
SUBSCRIBE and WAIT remain readable by other users.

### FLUSH and validated replacement

`FLUSH` takes no arguments and removes all graph nodes, features,
observations, custom signals and activation latches. It does not
perform kernel teardown. STATUS returns an empty nodes array and SAVE
returns `{"version":1,"nodes":[]}`. Success:

```json
{ "type": "flush", "result": "ok" }
```

ADD may instead carry a replacement document:

```json
{"version":1,"flush":true,"nodes":[{"id":"lo","type":"loopback","enabled":true,"auto":false}]}
```

This stages and validates the complete new graph against an empty graph,
not against existing intent. It allows an empty nodes array and reuse of
old IDs. A validation or staging failure leaves the live graph unchanged.
Once accepted, it discards old intent, installs the new graph, refreshes
observations and evaluates activation as for normal ADD. Its response is
the normal ADD acknowledgement. No kernel changes are made by the flush
itself; new activation can change kernel configuration and may fail.
There is no kernel rollback.

Both forms end old node lifecycles. Pending WAITs on removed IDs receive
`"unknown node"`; those on IDs retained in the replacement receive
`"graph flushed"`. Already-expired wait deadlines take precedence.
WATCH emits deletion events for its old tracked nodes and ADD emits new
node events, even for reused IDs. A selective subscription remains
filtered by name. Runtime-only signals and change baselines are not
carried into replacement nodes.

FLUSH requires the same peer UID authorization as ADD. Changes are
in-memory only, with no automatic file writes. SAVE exports the current
intent without a flush directive; to persist changes, validate and
explicitly install the exported configuration as the startup file.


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

Omitting previously configured addresses, routes, master membership or VLAN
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

---

## 17. Selective WATCH

```sh
lnmgr watch
lnmgr watch wan.35
```

The wire commands are `SUBSCRIBE` and `SUBSCRIBE <id>`. The original
unfiltered command is unchanged. The optional selector is one complete,
case-sensitive node ID (1–63 printable ASCII bytes, excluding whitespace,
quotes and backslashes). The server advertises the `subscribe-node`
capability in HELLO.

The filtered stream uses exactly the same JSON message format as the
global stream. Its initial snapshot contains just the selected node,
or an empty nodes array if the ID has not been registered yet:

```json
{ "type": "snapshot", "nodes": [] }
```

The subscription follows the graph ID, not a particular allocation or
kernel interface lifecycle. It receives ordinary changes and the
selected node's add, replace and delete events. Deletion frees the
subscriber's cached node state but does not close the subscription.
A later ADD with the same ID emits a fresh add event. This allows
subscribing before runtime registration and through deletion/re-addition.
Changes to unrelated nodes are not emitted; changes to a selected
node's own derived status or master observations still are.

Filtered subscribers retain state for at most one node, and use a
direct graph ID lookup instead of visiting every graph node at each
notification boundary. Both modes use the same epoll listener handling,
best-effort output and shared WAIT/WATCH budget. No new polling,
timer or separate kernel subscription is introduced.

The first line remains a snapshot and subsequent lines are events,
so scripts can consume either stream one line at a time. This does
not change WAIT conditions or provide event replay.

## 18. Offline configuration check

```sh
lnmgr check /etc/lnmgr.json
# Equivalent, with no CLI binary required:
lnmgrd --check /etc/lnmgr.json
```

This command uses the same file parser and graph preparation as daemon
startup. It exits before signal setup, control socket creation, netlink
initialization or activation. It does not need a running daemon, root
privileges, carrier or even the configured network devices to exist.
An existing daemon and its configuration are untouched.

Exit status 0 means the file passed intent validation; nonzero means it
could not be read, parsed or prepared. Diagnostics go to stderr. JSON structure and field errors use
`file:line:column` (1-based byte column) and identify the affected node
when its ID is available. If an incomplete document ends inside an
object or array, the diagnostic also identifies the unclosed delimiter.
A syntax error may be detected after the actual mistake, for example
when a closing bracket is seen instead of a missing brace. Nested
feature validation reports the containing field; graph preparation
reports the offending node or reference.

The checks cover the version and node array, known node/feature names,
parameter types/ranges, duplicate IDs and JSON keys, address and route prefixes,
VLAN memberships, resolvable graph references and cycles through parent,
master or requires edges (including mixed cycles). File parsing remains
permissive about omitted commas between array entries and trailing
commas; other malformed structure and unsupported escaped strings are
rejected. Runtime ADD/REPLACE remain strict.

The check cannot prove that the target kernel, drivers or hardware will
accept the requested operations. Resource exhaustion, device existence,
driver capabilities and conflicting live kernel configuration are runtime
concerns, not reasons to activate or probe during check. This validates
intent, not a transactional dry run of kernel changes.

---

## 19. Static routes (configuration)

A netdevice node may include a `routes` array, for example:

```json
{
    "id": "wan",
    "type": "ethernet",
    "enabled": true,
    "auto": true,
    "addresses": ["192.0.2.2/24", "2001:db8:7::2/64"],
    "routes": [
        {"dst": "default", "via": "192.0.2.1", "metric": 100},
        {"dst": "10.20.0.0/16", "via": "192.0.2.254"},
        {"dst": "198.51.100.0/24"},
        {"dst": "default", "via": "fe80::1", "metric": 100}
    ]
}
```

The keys follow iproute2 terminology:

- `dst` is required: a network prefix, a bare host address (/32 or /128),
  or `default`. Network prefixes must have zero host bits.
- `via` is an optional literal gateway of the same address family.
  With `default`, it determines the family. For a direct default
  route, use `0.0.0.0/0` or `::/0` without `via`.
- `metric` is an optional unsigned 32-bit route priority. The effective
  default is 0 for IPv4 and 1024 for IPv6 (IPv6 metric 0 is also
  normalized to 1024, matching Linux).
- `table` is an optional numeric routing table ID (1 through 4294967295).
  The default is 254 (main). Table names and policy routing rules are not
  interpreted; use numeric IDs. Creating a route in another table does
  not create a rule selecting that table.
- `src` is an optional preferred local source address of the same family
  as the destination, without a prefix. It does not assign that address
  or change forwarded packets. Linux validates its usability.
- `onlink` is an optional boolean, default false. True requires a gateway
  and tells Linux to treat that gateway as directly attached, even if it
  is outside the configured subnet. It does not test reachability.
- The output device is implicit: the containing node. Routes are unicast,
  protocol static. Policy rules and multipath are not configured here.

For example, with `192.0.2.2/24` configured on WAN:

```json
{"dst":"default","via":"198.51.100.1","src":"192.0.2.2","table":1000,"metric":100,"onlink":true}
```

Routes with the same destination/prefix, table and effective metric on
one node are rejected rather than interpreted as ECMP. Distinct metrics
or tables are allowed. SAVE emits normalized destinations (including
explicit default prefixes), effective metrics and numeric tables in
configured order, with configured preferred sources and true onlink
flags.

Auto activation adds routes after link setup and configured local
addresses, in array order. It does not wait for carrier or IPv6 DAD;
the kernel decides whether a requested gateway is reachable. A
compatible existing route is accepted after a read-only compatibility
check on EEXIST. Table, onlink and explicit preferred source must
match, in addition to the destination, output interface, gateway,
scope and metric. An omitted preferred source does not constrain an
existing route's source selection. A conflicting route is not replaced
or removed.

A kernel rejection stops activation and reports the original errno,
operation `route_add` and the failed `route` object. Previously
successful operations are left intact. `WAIT <node> activated` confirms
that all configured operations were accepted, not gateway or Internet
reachability.

Passive nodes never install routes. Graph-only DELETE and omitted
routes in REPLACE leave kernel routes untouched. An explicit active
REPLACE, fresh daemon startup or new device lifecycle can apply intent
again; there is no continuous reconciliation. Route observation is
independent of static intent (see section 20).

---

## 20. Route observation

The daemon subscribes to IPv4 and IPv6 RTM_NEWROUTE / RTM_DELROUTE
notifications on the existing rtnetlink socket. An initial RTM_GETROUTE
snapshot discovers routes installed before daemon startup, including
kernel-connected routes. Only routes on configured netdevices are
stored. A newly discovered device, runtime ADD/REPLACE, or lost
notifications refresh the snapshot. Potentially ambiguous route
replacements are resolved by a read-only dump. Ordinary additions and
deletions do not require a dump. There is no polling.

STATUS and WATCH include an observed `routes` array, for example:

```json
"routes": [
    {"dst": "0.0.0.0/0", "via": "192.0.2.1", "metric": 100, "table": 254, "proto": 4, "scope": 0, "onlink": false},
    {"dst": "192.0.2.0/24", "src": "192.0.2.2", "metric": 0, "table": 254, "proto": 2, "scope": 253, "onlink": false},
    {"dst": "::/0", "via": "fe80::1", "metric": 1024, "table": 254, "proto": 9, "scope": 0, "onlink": false}
]
```

Fields follow iproute2 terminology. Destinations use explicit CIDR
prefixes; `via` and preferred `src` appear only when present. Table,
protocol and scope use numeric kernel values, e.g. table 254 is main,
protocol 2 is kernel and 4 is static. The boolean `onlink` reports
RTNH_F_ONLINK. Output order is deterministic.
The node identifies the output interface. Observations are limited to
ordinary IPv4/IPv6 single-nexthop unicast routes with an explicit output
interface, in any routing table. Policy rules, source-specific and
TOS-specific routes, multipath, nexthop objects, encapsulation, special
route types (local, blackhole, etc.) and cloned routes are not observed
in this version. Route lifetimes, offload flags and MTU are not tracked.

The read-only signals `default4` and `default6` reflect the presence
of at least one such default route on the node in its selected table:
the observed VRF's table for a VRF or its direct member, otherwise main.
These predicates remain per-output-interface, not per routing domain.
For instance, a default via a VRF member satisfies that member's predicate,
not the VRF master's predicate. All observed tables remain in `routes`.

STATUS and WATCH include `"vrf": {"table": 1000}` for an actual VRF and
`"vrf": {"table": 1000, "master_ifindex": 15}` for a direct member;
the master need not belong to the configured graph. A known VRF with
an unknown table reports `table: null`; configured VRF nodes and
members without observed attachment report `vrf: null`. A passive
non-VRF node with no VRF attachment omits the field. An unresolved
routing context makes the default signals unknown, without hiding
the observed route list.
They do not require admin-up, carrier, an address or successful
activation, and do not test gateway reachability or predict the FIB
lookup result. They cannot be supplied as configured or custom signals.

An incomplete snapshot is unknown (`routes: null`, both default
signals null), not an empty set. Once presence and the route snapshot
are both known, an absent device has an empty route set. Lost
notifications invalidate change-wait baselines; an interrupted dump is
retried once, with failed snapshots retried on later kernel activity.
Repeated interleaved changes are bounded to three snapshot passes per
observation cycle; sustained churn leaves the view unknown until a
later kernel event permits a complete snapshot.

`WAIT default4/default6` and their negative `no_default4/no_default6`
forms require known route and VRF context observations. `default4_changed` and
`default6_changed` compare the respective observed selected-table default
sets, including gateway, metric, table, protocol, scope, preferred
source and onlink. A known change of selected table changes the default
set if either table has a default for that family. Unknown intervals
establish a fresh baseline. `routes_changed` wakes on changes in any supported route on
that node, regardless of origin or address family. Identical route
renewals do not emit changes. A first complete observation establishes
a baseline; changes are evaluated at event-batch boundaries, not replayed.

SAVE continues to serialize only configured route intent, and none of
these observations or derived signals. Removing an observed route does
not trigger automatic restoration or change the node's activation latch.


## IPv6 RA / SLAAC observations

STATUS and WATCH expose `slaac`, `ra_managed` and `ra_other` in
`signals` as booleans or null. Each is a positive WAIT condition;
unknown never satisfies WAIT. They are observations only, not
configured requirements. See [signals](signals.md#ipv6-slaac-and-router-advertisement-observations)
for provenance and RA flag limitations. No sysctl access or protocol
execution is involved.

## External custom signal updates

```sh
lnmgr signal wan gateway_reachable true
```

Wire request: `SIGNAL <node> <signal> <true|false|unset>`. Both identifiers must
be nonempty, at most 63 bytes, printable ASCII without whitespace,
double quotes or backslashes. Only exact keywords `true`, `false`, and `unset` are accepted;
extra arguments are rejected. The node must exist in the graph.

The daemon checks the kernel-supplied Unix peer UID against its effective
UID before inspecting the request. Unauthorized clients receive
`{ "error": "permission denied" }`. Read-only commands remain unrestricted.
External producers cannot set `running`, `admin_up`, `carrier`, `ap_mode`,
`sta_mode`, `sta_authenticated`, `sta_associated`, `sta_authorized`,
`ipv4`, `ipv6`, `default4`, `default6`, `slaac`, `ra_managed`, `ra_other`,
or any other built-in WAIT
predicate name; these are rejected as read-only signals, even for root.

A successful update returns:

```json
{ "type": "signal", "node": "wan", "signal": "gateway_reachable", "value": true, "changed": true }
```

Unsetting a signal returns the same response with `"value": null`.
For a runtime-only signal its entry and subscriber cache are removed;
the next full WATCH event and STATUS no longer contain its name.
For a configured signal its observation becomes unknown, shown as
`null`, while the configured readiness requirement remains. Unknown
never satisfies WAIT or a required signal. Repeated unset of a missing
or already unknown signal succeeds with `"changed": false`.
No kernel operation is performed to undo previous activation.

The first observation counts as a change even if false. An identical
subsequent observation returns `"changed": false` without notifying
subscribers or re-evaluating the graph. Changes are visible to STATUS,
WATCH and WAIT. They affect graph readiness only for explicitly required
custom signals. The CLI returns nonzero for errors, mismatched replies
or EOF without a complete acknowledgement. SAVE retains configured
signal requirements only, not published values.

### Offload observation

STATUS and SUBSCRIBE snapshots/events include an `offload` object for
observed netdevs. Its nine keys use the ethtool -K names:
`gro`, `gso`, `tso`, `lro`, `rx`, `tx`, `rxvlan`, `txvlan`, `sg`.
Values are actual effective booleans, or null if a group is unknown.
The whole object is null for absent devices or unavailable observation.
A change to any effective group generates a WATCH event even when
readiness is unchanged. No offload-specific WAIT conditions are added.
SAVE exports only explicitly configured offload values.

---

## Device-specific observations

STATUS and WATCH may contain additional runtime objects depending on the
actual device kind. These are populated from kernel observations, not
copied from intent. Generic netdev nodes can also expose supported
kind-specific observations.

| Runtime object | Contents |
| --- | --- |
| link | MTU, Ethernet address (or null), alias |
| bond | Effective bonding options, active member/ifindex and available LACP aggregator information |
| macvlan / ipvlan | Actual mode, flags and parent ifindex |
| vrf | Actual VRF table and direct member master ifindex where applicable |
| tunnel | Native IPv4/IPv6 tunnel and VTI attributes, including endpoints, underlay, keys/marks and applicable flags |
| vxlan / geneve | Actual VNI, endpoints, encapsulation options and supported flags |
| xfrm | External mode, interface ID, underlying device ifindex |
| tuntap | Mode, ownership, effective flags, persistence and available queue counts |
| ovpn | Actual p2p or mp mode |
| offload | Effective booleans for all nine supported ethtool feature groups |
| can | Actual CAN kind, physical controller state/timing/flags, available error counters and statistics |

See [architecture](architecture.md) for the exact names, device restrictions,
missing attributes and event behavior. In particular, VCAN/VXCAN report
kind only in the CAN object, while physical controller observations
may include `berr-counter` and `stats`. Missing values are not fabricated;
they may be null or omitted depending on the field. These snapshots are
not a guarantee that every driver-internal change generates a netlink
notification. SAVE contains none of this runtime state.
