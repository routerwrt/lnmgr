# lnmgr signals

Signals are observed boolean conditions. Readiness requirements and
current observations are distinct.

## Implicit link readiness

- `carrier`: kernel LOWER_UP (rtnetlink)
- `admin_up`: IFF_UP
- `running`: IFF_RUNNING
- `ap_mode`: AP interface type (nl80211, currently Wi-Fi bridge ports)

These do not need to be listed in configuration.

## Read-only observations

- `ipv4`, `ipv6`: usable local addresses
- `default4`, `default6`: ordinary unicast default routes in the main table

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

## Future signal producers

Potential additional observations include station association and
authorization, tunnel availability, and external gateway/SLA monitors.
Beaconing, association and connection-specific Wi-Fi observation are
not implemented yet. Probing and policy remain outside the link manager.
