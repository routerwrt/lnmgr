# Security model

The daemon configures Linux networking directly and normally runs as root.
Offline configuration checking needs no elevated privileges or daemon.

The local UNIX stream socket is `/run/lnmgr.sock`. By default the daemon
sets its mode to 0666. Read-only HELLO, STATUS, STATS, DUMP, SAVE, SUBSCRIBE and
WAIT are therefore available to local users able to reach the socket.

ADD, DELETE, REPLACE and SIGNAL additionally use Linux SO_PEERCRED:
the peer UID must match the daemon's effective UID (normally root).
Socket access alone does not authorize mutation. Kernel-derived signals
cannot be overwritten even by authorized clients. No TCP listener,
internal ACL, per-node privilege separation or remote authentication exists.

Read access includes the configured topology, addresses and route intent.
Do not place authentication credentials or other secrets in this graph.
A user with socket access can retain WAIT/WATCH listeners up to the shared
limit (32 by default). This bounds those listener allocations; it does not
guarantee protection from denial of service or malicious local clients.
Incomplete command connections have a separate bounded budget and deadline;
ordinary replies have bounded, on-demand output queues. A slow WATCH
consumer is disconnected instead of blocking the event loop. These
measures do not isolate expensive graph or kernel operations or guarantee
service when all client slots are occupied. Do not expose the protocol to
untrusted clients or forward it over a network without appropriate isolation.

For multi-user hosts with untrusted accounts, arrange isolation or access
control at deployment time. Post-start chmod alone is not a permanent
access-control policy: the socket is recreated with default permissions on
restart. Prefer a trusted local environment unless the deployment provides
a reliable boundary.

Configuration approval is separate from runtime authorization. Check
does not guarantee that an authorized operation will be accepted by Linux,
and actions are not transactional. See [protocol](protocol.md) for
limits and error semantics.
