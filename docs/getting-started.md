# Getting started on Linux

Link Manager consists of two executables: `lnmgrd`, the foreground daemon,
and `lnmgr`, its local command-line client. It is not tied to RouterWRT
or a particular init system.

## 1. Build

Use a Linux machine or Linux VM with a C compiler, GNU make, libc and Linux
UAPI development headers. For example, on a Debian-family development host:

```sh
sudo apt install build-essential linux-libc-dev python3
make
make test-check test-wait
```

Cross-compilation is supported through the normal Makefile variables:
`CC`, `CFLAGS`, `CPPFLAGS` and `LDFLAGS`. Use headers from the target
toolchain. The build is based on Linux APIs, not a macOS or BSD networking API.
Different kernels and drivers support different device kinds and options;
passing an offline check does not establish runtime support. See
[kernel requirements](kernel-requirements.md) for the baseline kernel
options, optional device families and embedded deployment guidance.

## 2. First configuration

Use a disposable VM, not the interface providing remote access to a production
machine. The following file monitors the existing loopback device and configures
a new dummy device with documentation-only IP prefixes. Ensure the name and
addresses are unused. The Linux dummy driver must be available.

Save as `demo.json`:

```json
{
  "version": 1,
  "nodes": [
    {
      "id": "lo",
      "type": "loopback",
      "enabled": true,
      "auto": false
    },
    {
      "id": "lm-demo0",
      "type": "dummy",
      "enabled": true,
      "auto": true,
      "mtu": 1400,
      "alias": "Link Manager demo",
      "addresses": ["192.0.2.10/32", "2001:db8::10/128"]
    }
  ]
}
```

Validate without privileges or a running daemon:

```sh
./lnmgr check demo.json
```

In terminal 1, start the foreground daemon:

```sh
sudo ./lnmgrd demo.json
```

In terminal 2, inspect it:

```sh
./lnmgr status
./lnmgr wait lm-demo0 activated
./lnmgr status lm-demo0
./lnmgr stats lm-demo0
./lnmgr save
./lnmgr watch lm-demo0
```

STATS reads fresh interface counters only when requested. It is not a
periodic monitoring loop, and does not change STATUS, WATCH or configuration.

WATCH sends an initial snapshot, then changes as newline-delimited JSON.
A slow WATCH consumer may be disconnected; reconnect for a fresh snapshot.
In another terminal, with iproute2 available for independent testing:

```sh
sudo ip link set lm-demo0 mtu 1450
./lnmgr status lm-demo0
./lnmgr save
```

The observed MTU should become 1450; the saved intent remains 1400.
Stop WATCH and the foreground daemon with Ctrl+C in their respective
terminals. The daemon does not tear down the configuration on exit.
Clean up only your test interface:

```sh
sudo ip link del lm-demo0
```

## 3. Install

There is no required distribution-specific installer. From a successful
build:

```sh
sudo install -Dm755 lnmgr /usr/bin/lnmgr
sudo install -Dm755 lnmgrd /usr/sbin/lnmgrd
```

Prepare `/etc/lnmgr.json` using [the configuration reference](configuration.md)
and validate it with `lnmgr check /etc/lnmgr.json` before starting the service.

Run only one daemon for the intended network namespace and control socket.
The socket path is fixed at `/run/lnmgr.sock`; ensure /run exists and is writable
by the daemon. The persistent `/run/lnmgr.sock.lock` file is locked with
flock for the daemon lifetime. Do not remove it to restart the daemon;
the kernel releases the lock on exit. A second instance reports that
another instance is already running. A different live socket or conflicting
file at the path is reported separately. Stop the existing service or
resolve the pathname conflict, rather than deleting a live endpoint.

For namespace-isolated instances, also isolate the runtime directory:
separate network namespaces that share /run must not share the control
socket and lock. See [kernel requirements](kernel-requirements.md).

## 4. Start at boot

The daemon runs in the foreground, suitable for a process supervisor.

### systemd example

Create `/etc/systemd/system/lnmgrd.service`:

```ini
[Unit]
Description=Link Manager
After=local-fs.target
Before=network.target

[Service]
Type=simple
ExecStartPre=/usr/sbin/lnmgrd --check /etc/lnmgr.json
ExecStart=/usr/sbin/lnmgrd /etc/lnmgr.json
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

After testing the configuration manually and stopping the foreground instance:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now lnmgrd.service
```

Starting the daemon is not proof that any particular interface has carrier,
an address or a route. Use explicit wait conditions in dependent services.

### runit example

Create an executable service `run` file:

```sh
#!/bin/sh
set -e
/usr/sbin/lnmgrd --check /etc/lnmgr.json
exec /usr/sbin/lnmgrd /etc/lnmgr.json
```

Enable it according to the distribution's runit service layout.
Other supervisors can invoke the same foreground command.

## 5. Coexist with existing network tools

Choose an owner for each device's configuration. NetworkManager,
systemd-networkd, ifupdown, DHCP clients and VPN daemons can all change
kernel state. Multiple managers configuring the same interface can undo
one another's work. Link Manager intentionally does not fight them.

For example, to keep NetworkManager away from test devices named
`lm-demo*`, a host administrator can use a configuration snippet such as
`/etc/NetworkManager/conf.d/99-lnmgr-demo.conf`:

```ini
[device-lnmgr-demo]
match-device=interface-name:lm-demo*
managed=0
```

Reload the manager and verify the devices really are unmanaged (e.g.
`nmcli device status`); existing devices may require recreation or a
controlled restart. Also check any networkd or other configuration matching
those names. Do not disable your host's networking indiscriminately.
For an interface deliberately owned by another tool, use `auto: false`.

## 6. Coordinate services without embedding policy

For a supervised DHCP client, a run script can first wait for carrier:

```sh
#!/bin/sh
set -e
lnmgr wait wan up
exec udhcpc -f -i wan
```

This example assumes a configured node named wan and an installed udhcpc.
The client's own script is responsible for applying DHCP leases. Another
service can wait for `lnmgr wait wan ipv4` or `lnmgr wait wan default4`
without Link Manager needing to know which client obtained the lease.
For static configuration use `wait NODE activated` to gate on acknowledged
actions. These predicates are separate, not a combined transactional check.

External health monitors can publish custom signals using `lnmgr signal`.
They choose the targets, thresholds and probe schedule; Link Manager merely
records the boolean observation. See [signals](signals.md).

## 7. Make and persist runtime changes

Use ADD for a new ID or topology fragment; REPLACE for a complete
same-type node; DELETE for graph removal. FLUSH removes all graph intent. Commands acknowledge accepted intent, not successful
kernel actions. Inspect status or wait for activated before relying on
an active change. No command automatically rewrites the startup file.

For a new topology fragment, use the daemon's runtime validation:

```sh
sudo lnmgr add -f examples/runtime_add_bridge.json
lnmgr wait lmaddbr.100 activated --timeout 10
```

Run examples only in a test environment, without conflicting names.
To replace all intent, use a version-1 document with
`"flush": true` and the desired nodes, and submit it with `add -f FILE`.
The replacement is validated before the old graph is discarded.
Alternatively, `sudo lnmgr flush` simply empties the graph.
Both operations leave pre-existing kernel configuration intact during
flush; a replacement can subsequently configure its new nodes.
They are not interface shutdown or cleanup commands. Save a backup first
if you need the previous intent, and explicitly clean up obsolete
interfaces with the appropriate external tools when safe.

Export into a separate file first (run the following as a user with
permission to write the destination):

```sh
lnmgr save > lnmgr.new.json
lnmgr check lnmgr.new.json
```

Review the file and install it as the startup configuration when satisfied.
Keep a backup. Never redirect directly over the only working configuration:
a connection failure or incomplete response could destroy it.

An optional WAIT deadline is useful for scripts that must not block
forever, without requiring an external timeout utility:

```sh
lnmgr wait wan ipv4 --timeout 30
case $? in
    0)   echo "WAN ready" ;;
    124) echo "WAN timed out" ;;
    *)   echo "Link Manager error" ;;
esac
```

Without `--timeout`, WAIT remains indefinite. With zero seconds it checks
once. Other subscribers and waiters remain independent.

For all wait conditions, listener limits, JSON protocol and mutation
semantics see [the protocol reference](protocol.md).

## 8. Regression tests

The source includes standalone tests for graph/configuration, feature
parsing and observations, protocol framing, socket ownership, Netlink
deadlines and event batches. For example:

```sh
make test-check test-wait test-netlink-wait test-netlink-batch
make test-control-socket test-daemon-lifecycle
```

`make test-protocol` is an integration test against a running daemon
at /run/lnmgr.sock; it is not a standalone offline test. Run live
device tests only in a disposable environment. Missing target kernel
features or driver capabilities can prevent a valid topology from
activating.
