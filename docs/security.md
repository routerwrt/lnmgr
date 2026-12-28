# Security model

The daemon configures Linux networking directly and normally runs as root.
Offline configuration checking needs no elevated privileges or daemon.

The local UNIX stream socket is `/run/lnmgr.sock`. By default the daemon
sets its mode to 0666. Read-only HELLO, STATUS, STATS, DUMP, SAVE, SUBSCRIBE and
WAIT are therefore available to local users able to reach the socket.

ADD, DELETE, REPLACE, FLUSH and SIGNAL additionally use Linux SO_PEERCRED:
the peer UID must match the daemon's effective UID (normally root).
Socket access alone does not authorize mutation. Kernel-derived signals
cannot be overwritten even by authorized clients. No TCP listener,
internal ACL, per-node privilege separation or remote authentication exists.

Read access includes the configured topology, addresses and route intent.
Do not place authentication credentials or other secrets in this graph.
A user with socket access can retain WAIT/WATCH listeners up to the shared
limit (32 by default). This bounds those listener allocations; it does not
guarantee protection from denial of service or malicious local clients.
Incomplete command connections have a separate budget (16 pending clients)
and five-second deadline; ordinary replies have on-demand queues bounded
to 256 KiB per client and 1 MiB across pending clients. A slow WATCH
consumer is disconnected instead of blocking the event loop. These
measures do not isolate expensive graph or kernel operations or guarantee
service when all client slots are occupied. Do not expose the protocol to
untrusted clients or forward it over a network without appropriate isolation.

For multi-user hosts with untrusted accounts, arrange isolation or access
control at deployment time. Post-start chmod alone is not a permanent
access-control policy: the socket is recreated with default permissions on
restart. Prefer a trusted local environment unless the deployment provides
a reliable boundary.

## Local daemon ownership

The daemon holds an exclusive nonblocking flock on
`/run/lnmgr.sock.lock` for its control socket lifetime. The lock is a
regular file owned by the daemon UID, opened without following symlinks.
Keep the lock inode in place, including after daemon exit: the kernel
releases ownership when the descriptor closes. This is not a PID file
and does not rely on PID visibility across namespaces.

Keep the runtime directory trusted and writable only by appropriate
administrators. A second cooperating daemon cannot take the same lock.
After acquiring it, lnmgrd only removes an owned socket that refuses a
connection and still matches the checked inode. It refuses to delete
regular files or symlinks at the socket path. Cleanup only unlinks the
socket it owns. The lock does not protect against privileged processes
which deliberately remove or replace files in the runtime directory,
nor does it make shared interface ownership safe.

See [kernel requirements](kernel-requirements.md) for the locking
requirement and the namespace implications.

## Validation versus authorization

Configuration approval is separate from runtime authorization. Check
does not guarantee that an authorized operation will be accepted by Linux.
Graph replacement is validated before flush, but kernel actions are not
transactional. FLUSH and DELETE leave existing kernel configuration intact. See [protocol](protocol.md) for
limits and error semantics.
