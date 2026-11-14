# Resolver Inspector 0.0.14

Resolver Inspector is a read-only LinSpectacles applet for Linux name-resolution configuration and resolver state.

Views:
- Global
- Links
- Domains
- Cache
- Statistics

Primary backend is the already-running `org.freedesktop.resolve1` D-Bus service. The applet checks ownership through the bus manager and does not intentionally start `systemd-resolved`. Conventional `/etc/resolv.conf` and `/etc/nsswitch.conf` remain available as fallback/context when resolved is not active. Detailed cache contents are read only on an explicit Cache scan, using `resolvectl show-cache` after resolved has been observed running. Ordinary scans suppress authentication with `--no-ask-password`; the optional Initramfs-style Privileged control requires prior confirmation before permitting systemd-resolved PolicyKit authentication. Its On/Authorizing/Off states and amber provenance represent the Cache authorization mode, not an elevated GUI or persistent helper. Leaving Cache or disabling that mode clears the authorized dataset. Cache statistics still use D-Bus directly.

The applet never changes DNS servers, domains, protocol modes, DNSSEC, cache contents, statistics, NSS, or resolv.conf, and it never runs `resolvectl monitor` or performs background query capture.

## Project identity

- **Suite:** LinSpectacles — Linux Inspection Suite
- **Tagline:** Expose. Explore. Explain.
- **Applet ID:** `linspectacles-resolver-inspector`
- **Python package:** `linspectacles_resolver_inspector`
- **Organisation ID:** `linspectacles`
- **Author / editor / publisher:** `brunonlinespace`
- **Organisation:** https://github.com/linspectacles/
- **Repository:** https://github.com/linspectacles/resolver-inspector

GPL-3.0-or-later.
