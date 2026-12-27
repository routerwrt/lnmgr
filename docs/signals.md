# lnmgr signals

Signals are observed boolean conditions. Readiness requirements and
current observations are distinct.

## Implicit link readiness

- `carrier`: kernel LOWER_UP (rtnetlink)
- `admin_up`: IFF_UP
- `running`: IFF_RUNNING
- `ap_mode`: AP interface type (nl80211, currently Wi-Fi bridge ports)

These do not need to be listed in configuration. They are read-only
for external producers: only the kernel observers may update them.

## Read-only observations

- `ipv4`, `ipv6`: usable local addresses
- `default4`, `default6`: ordinary unicast default routes in the actual direct VRF table (main otherwise)

These are independent of node readiness. They cannot be supplied as
configured requirements or injected through SIGNAL; WAIT can observe them.

## Explicit requirements and external signals

The optional node `signals` array declares additional boolean
readiness requirements. A newly observed custom signal is observational
by default. It affects readiness only when explicitly required, and
remains available to STATUS, WATCH and WAIT regardless. For example:

```json
"signals": ["gateway_reachable"]
```

SAVE emits only names explicitly declared in configuration. Discovered
link signals, AP-mode prerequisites and runtime custom signals do not
become intent. REPLACE may add or remove a custom readiness requirement
without losing its current observation.

## Publishing a custom signal

External monitors can publish a boolean observation without managing the
link themselves:

```sh
lnmgr signal wan gateway_reachable true
lnmgr signal wan gateway_reachable false
lnmgr signal wan gateway_reachable unset
lnmgr wait wan gateway_reachable
lnmgr watch wan
```

Publishing requires the daemon's effective UID (normally root), checked
using Unix socket peer credentials. Reading observations via STATUS,
WATCH and WAIT remains available to other users. The kernel-derived
signals and built-in WAIT predicate names are reserved even for root.
Only `true`, `false` and `unset` are accepted. Unset withdraws the
observation rather than reporting false. A runtime-only signal is
removed from STATUS and WATCH; a configured requirement remains
with value null (unknown) and readiness waits for a new true value.
Repeated identical updates or unsets succeed without another event.
Custom values are runtime observations, never persisted by SAVE.

## Future signal producers

Potential additional observations include station association and
authorization, tunnel availability, and external gateway/SLA monitors.
Beaconing, association and connection-specific Wi-Fi observation are
not implemented yet. Probing and policy remain outside the link manager.

## Integrating an independent monitor

A monitor may observe reachability, VPN/session state or other application
conditions, publish true or false on change, and withdraw its last
observation with unset when it can no longer make that determination.
The daemon does not send probes or select alternative routes. A configured
custom requirement may affect readiness; activation is not retried just
because an observed condition changes. See the [service examples](getting-started.md#6-coordinate-services-without-embedding-policy)
and [wait conditions](protocol.md#9-blocking-readiness-checks).
