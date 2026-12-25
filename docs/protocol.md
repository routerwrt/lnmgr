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

Access control is provided **only** by filesystem permissions on the socket.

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
