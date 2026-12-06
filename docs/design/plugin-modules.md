# Plugin modules

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The system is a small core plus plugins. Each feature is one plugin, with a server half and an agent half that share one manifest. You can build, test, enable or drop each one on its own.

**Core (always present):** enrollment, identity and roles, device registry, policy engine and signing, content store, MQTT bus, audit log, plugin registry.

**Each plugin provides:**

- A manifest: id, version, platforms, the setting types it owns, the commands it handles, MQTT topics and required permissions.
- A JSON Schema per setting type. The console builds its forms from this schema, so new plugins need no hand-written UI.
- Server hooks (optional): database migrations under its own table prefix, API routes, scheduled jobs.
- Agent hooks: apply, check (for drift), inventory, handle\_command.
  - Dependencies: what the plugin needs on the server and on the device, each with a check and an optional setup step (see Dependency checks and automatic setup).

| Plugin | Setting types / commands | Windows | Linux | Android |
| --- | --- | --- | --- | --- |
| `password` | password | ✓ | ✓ | ✓ |
| `screen-lock` | screen\_lock | ✓ | ✓ | ✓ |
| `hardening` | CIS-style baseline rules, Windows group policy (registry, admx/pol), Linux config-file rules | ✓ | ✓ | ✓ |
| `firewall` | firewall | ✓ | ✓ | — |
| `wifi` | wifi, wired\_8021x (incl. WPA-Enterprise / EAP) | ✓ | ✓ | ✓ |
| `certificates` | ca\_cert, client\_cert (SCEP/EST or built-in CA) | ✓ | ✓ | ✓ |
| `apps` | app install/remove | ✓ | ✓ | ✓ |
| usb-control | usb\_control (monitoring, class rules, VID:PID allow/block lists) | ✓ | ✓ | ✓ (monitoring and class rules only) |
| location | location tracking, shutdown and last-gasp reports, lost mode, power-off locking | ✓ | ✓ | ✓ (not on BYOD) |
| compliance | CIS-based compliance profiles: checks, remediation, scoring, actions | ✓ | ✓ | ✓ |
| time-sync | time\_sync (time servers, NTS, offset limit, time zone) | ✓ | ✓ | ✓ (fully managed; clock set from signed time) |
| app-control | `desktop.app_control@1`, `android.app_control@1` (allow and block lists, training, audit; see "Application allow and block lists") | ✓ | ✓ | ✓ |
| app-store | company portal catalog, install requests | ✓ | ✓ | ✓ |
| kiosk | kiosk profile, QR provisioning | — | — | ✓ |
| `os-updates` | os\_update, maintenance window, windows\_update\_source | ✓ | ✓ | ✓ (defer only) |
| `remote-actions` | lock, wipe, reboot, sync, password reset, account unlock, local admin password rotation, unenroll (now or on next connection) | ✓ | ✓ | ✓ |
| `messaging` | user messages and receipts | ✓ | ✓ | ✓ |
| `inventory` | hardware and software facts | ✓ | ✓ | ✓ |
| `mesh-vpn` | Headscale or Tailscale join, device mesh records, ACLs, DERP map | ✓ | ✓ | ✓ |
| `remote-assist` | remote\_assistance, remote\_session commands, Guacamole sessions, recordings | ✓ | ✓ | ✓ (view first) |
| `content-mirror` (server only) | apt/dnf mirrors, .msu cache, bundle import | — | — | — |
| `ldap-sync` (server only) | user and group sync | — | — | — |
| wu-sync (server only) | Windows update catalog from wsusscn2.cab, in the mdm-updates service | — | — | — |
| oidc (server only) | sign-in, group-to-policy mapping | — | — | — |

**How plugins are loaded:**

- **Rust agent:** plugins are crates compiled in and switched on by cargo features. Each implements a shared `Plugin` trait. No runtime loading of native libraries, so every agent binary stays one signed file. A WebAssembly host (wasmtime) can be added later for sandboxed third-party plugins.
- **Rust server:** plugins register themselves with the core at startup and are enabled per install in config. Out-of-process plugins over gRPC are an option for later.
- **Android:** one app with plugins as Java modules behind the same interface. In AMAPI mode the same app runs as an AMAPI extension app and the plugins that Android Device Policy covers hand their settings to the AMAPI translation instead.
- **Policy routing:** the engine sends each setting to the plugin that owns its type. An agent reports "unsupported" for types it lacks, so one policy can serve devices with different plugin sets.
