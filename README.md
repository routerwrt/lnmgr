# lnmgr – Link Manager

lnmgr is a deterministic, event-driven link manager for Linux.

It manages the administrative state and lifecycle of network links
(physical and virtual) based on a declarative dependency graph and
observed system signals.

lnmgr does **not** manage routing, firewalling, policy, preference,
or user intent.

## What lnmgr does
- Brings links up and down explicitly
- Reacts to kernel and userspace events
- Manages virtual link constructs (bridges, VLANs, tunnels)
- Assigns static IPv4/IPv6 addresses and routes
- Emits observable state changes

## What lnmgr does not do
- Choose between links
- Infer dependencies
- Run routing protocols or manage firewall rules
- Implement network policy

## Check a configuration

```sh
lnmgr check /etc/lnmgr.json
```

Validates the configuration offline using the same parser and graph
preparation as daemon startup; no interfaces or running daemon are modified.

## Documentation

See [`docs/`](docs/) for design and protocol documentation.
