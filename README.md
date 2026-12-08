# Resolver Inspector

**Expose. Explore. Explain.**

Resolver Inspector is a read-only view of Linux name-resolution configuration and resolver state, with systemd-resolved data when already active and conventional resolver/NSS context as fallback.

Current release: **0.0.14**

Repository: <https://github.com/linspectacles/resolver-inspector>

<p align="center">
  <a href="https://github.com/linspectacles/linspectacles/blob/main/screenshots/applets/resolver-inspector.png">
    <img
      src="https://raw.githubusercontent.com/linspectacles/linspectacles/main/screenshots/applets/resolver-inspector.png"
      alt="Resolver Inspector screenshot"
      width="900"
    >
  </a>
</p>

## Overview

Resolver Inspector shows what the system resolver is configured to use and, where `systemd-resolved` is already running, what its manager/link interfaces report.

The applet first checks ownership of `org.freedesktop.resolve1`; it does not intentionally activate `systemd-resolved` merely to populate the interface. `/etc/resolv.conf` and `/etc/nsswitch.conf` remain useful fallback/context sources.

## Highlights

- Five views: **Global, Links, Domains, Cache and Statistics**.
- Global and per-link DNS servers plus current DNS server where reported.
- Search/routing domains, default-route state and link association.
- Protocol and DNSSEC state from `org.freedesktop.resolve1` where available.
- Fallback/context from `/etc/resolv.conf` when systemd-resolved is not active.
- NSS `hosts:` context from `/etc/nsswitch.conf`.
- Detailed cache contents via the official read-only `resolvectl show-cache` interface only after resolved has already been observed running.
- Cache/statistics state does not subscribe to or capture live DNS queries.
- Direct D-Bus statistics/property acquisition through `libsystemd` sd-bus.
- No DNS/NSS/resolver mutation.

## Views

### Global

Summarises resolver backend, global DNS servers/current server, search domains, protocols and DNSSEC state where the active backend exposes them.

### Links

Shows per-link DNS servers, current server, domains, default-route state, protocols and DNSSEC information.

### Domains

Presents search and routing-domain relationships by scope/link with current DNS context.

### Cache

Detailed cache contents are requested through `resolvectl show-cache` only when `systemd-resolved` has already been observed running. The command is used as the service’s official read-only cache presentation interface, not as a mechanism to start the service or monitor queries.

### Statistics

Shows resolver/cache/DNSSEC metrics exposed by the backend with concise meaning text.

## Data sources and acquisition

Primary resolved backend:

- `org.freedesktop.resolve1` D-Bus manager/link interfaces via `libsystemd` sd-bus

Fallback/context:

- `/etc/resolv.conf`
- `/etc/nsswitch.conf`
- `resolvectl show-cache` for detailed cache contents only under the conditions described above

## Interface

The View selector, Search/filter row, table and Metadata Details follow the common inspector model. Refresh updates the active snapshot. Options provides Appearance, Sources, Export and About.

## Read-only and scope boundaries

Resolver Inspector never changes DNS servers, domains, routing/default-route state, protocol modes, DNSSEC, cache contents, statistics, NSS or `resolv.conf`. It never runs `resolvectl monitor` and performs no background query capture.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Show / hide Metadata Details | `F3` |
| Toggle Horizontal / Vertical details layout | `Ctrl+L` |
| Refresh active inventory / snapshot | `Shift+F5` |
| Options | `Ctrl+/` |

The in-application interface remains authoritative for context-specific actions that do not have a global shortcut.

## Running from source

The current source is directly runnable on Linux. Runtime requirements are deliberately kept separate from distribution packaging:

- Python 3.
- PyQt6 for the graphical interface.
- Linux resolver configuration.
- `libsystemd.so.0` for direct sd-bus access to systemd-resolved when available.
- `resolvectl` is optional and used only for the detailed Cache view after resolved is confirmed running.

A local virtual environment is a straightforward way to run the applet without installing its Python GUI dependency into the system Python environment:

The standalone launcher imports the `linspectacles_resolver_inspector` package. If your extracted source folder has a different name (for example, `resolver-inspector-main` after downloading from GitHub), rename it to `linspectacles_resolver_inspector` first. Run the following commands from its parent directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_resolver_inspector/standalone.py
```

If PyQt6 is already provided by the Python environment you intend to use, the virtual-environment step is optional.

The standalone launcher is the canonical direct source entrypoint in this source package.

## LinSpectacles Hub

This applet can run independently, but it can also be installed and used inside **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**.

LinSpectacles Hub is the optional workbench for the LinSpectacles applet family. It provides shared applet discovery, navigation and management while each inspector remains independently runnable.

To install a portable or user applet through the Hub, open **Configuration... → Applets** and add the applet ZIP. Once discovered, the applet can be enabled and opened from the Hub navigation.

System-installed applets are discovered by the Hub from its system applet store and remain managed by the system package manager.

## Source layout and LinSpectacles integration

The applet source is contained in:

```text
linspectacles_resolver_inspector/
├── __init__.py
├── applet.json
├── LICENSE
├── README.md
├── standalone.py
└── resolver_inspector/
    ├── __init__.py
    ├── _support.py
    ├── applet.py
    ├── icon.png
    ├── README.md
    └── resolver_backend.py
```

`applet.json` provides the LinSpectacles applet identity and entrypoint metadata, while `create_applet()` in `applet.py` provides the host-loadable widget factory. `standalone.py` launches the same applet as an independent window.

## Configuration

UI preferences are stored through Qt `QSettings` under the `brunonlinespace` organisation and the applet’s application name. Resolver Inspector saves the selected view, per-view filters, column widths, visibility and sorting, splitter sizes for each layout, and Metadata Details visibility and layout.

The applet does not use configuration persistence as a path to modify the inspected Linux subsystem.

## Scope

Resolver Inspector owns resolver configuration/state inspection. It is not a DNS query tool, packet monitor, cache editor or network configuration utility.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- LinSpectacles Fedora COPR: <https://copr.fedorainfracloud.org/coprs/brunonlinespace/linspectacles/>
- Repository: <https://github.com/linspectacles/resolver-inspector>
- Issues: <https://github.com/linspectacles/resolver-inspector/issues>

<p align="center">
  <a href="https://github.com/linspectacles/resolver-inspector">
    <img
      src="resolver_inspector/icon.png"
      alt="Resolver Inspector"
      width="256"
    >
  </a>
</p>
