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

## Wi-Fi station observations

For configured `wifi` nodes, nl80211 provides four read-only signals:

- `sta_mode`: actual interface type is station (managed).
- `sta_authenticated`: the infrastructure peer is 802.11 authenticated.
- `sta_associated`: the station is associated with its AP.
- `sta_authorized`: the controlled port permits regular data traffic.

These are not implicit readiness requirements. They are available via
STATUS, WATCH and WAIT; an explicit configured requirement may use them.
Unknown and inapplicable observations are null, not false. The mode is
false for a known non-STA type; connection flags are then unknown.
A known STA disconnect or admin-down reports false connection flags.
Successful CONNECT/ROAM establishes authentication and association, not
authorization. Roaming invalidates the previous peer authorization.

The observer receives config and (when available) mlme multicast
notifications. It asynchronously queries interface type and station
flags on startup and relevant kernel activity, not on a timer.
Only masked, reported station flags are used; a TDLS peer or ambiguous
peer cannot establish infrastructure readiness. Drivers that omit
peer identification may require a connection event before a station
dump can establish peer state. Incomplete dumps do not manufacture
negative observations. Lost notifications invalidate the cached state.

Not every driver/supplicant emits a port-authorization notification.
A later link or MLME event can refresh the station flags, but a change
without a kernel notification may not be observed immediately (or at
all until further activity). Neither carrier nor association is used
as a substitute for authorization. These are link observations, not
proof that DHCP, Internet or an encrypted tunnel is operational.

```sh
lnmgr wait wlan0 sta_authorized --timeout 60
lnmgr watch wlan0
```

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

Potential additional observations include AP beaconing, tunnel availability
and external gateway/SLA monitors. Probing and policy remain outside
the link manager.

## Integrating an independent monitor

A monitor may observe reachability, VPN/session state or other application
conditions, publish true or false on change, and withdraw its last
observation with unset when it can no longer make that determination.
The daemon does not send probes or select alternative routes. A configured
custom requirement may affect readiness; activation is not retried just
because an observed condition changes. See the [service examples](getting-started.md#6-coordinate-services-without-embedding-policy)
and [wait conditions](protocol.md#9-blocking-readiness-checks).
