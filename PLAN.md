# Offline-First MDM — Architecture & Build Plan

Nov 25, 2026 · @Lo Yat Piu

## Goals and scope

Build a self-hosted MDM for Windows, Android and Linux that keeps working with no internet connection. Devices take every app, patch and policy from servers on the local network.

- **App management:** push, update and remove apps from a local catalog.
- **Versioned policies:** every change is a new signed version you can diff, roll out in stages and roll back.
- **Security hardening and group policy:** password rules, screen lock, firewall, disk encryption, CIS-style baselines and Windows group policy, managed together as one baseline with matching config-file rules on Linux.
- **Network:** Wi-Fi profiles, firewall rules, proxy and DNS.
- **OS updates and patches:** approved updates served from a local mirror on a schedule.

* **User and group management:** local users and groups, optional sync from Active Directory or LDAP, and admin roles (owner, admin, helpdesk, read-only).
* **Device management:** enrollment, inventory, tags and device groups, lock, wipe, retire, and per-device compliance status.

**Out of scope for v1:** iOS and macOS, remote screen control.

## Architecture

One on-premises server holds all state and content. An optional edge cache serves each site, and agents never need the internet.

&#91;embedded content: system architecture · online staging, on-prem server, edge cache, three agents\]

Only the staging machine ever touches the internet, and anything it passes in must be signed. Agents pull policies and content, apply them, and send compliance reports back the same way. When the server is unreachable, agents keep enforcing the last policy they received.

## Rust-first server, fewer services

The server is one Docker container, `mdm`, running a set of small Rust services as separate processes, plus PostgreSQL. Together they replace about ten third-party containers. Only the WireGuard mesh and RADIUS still use third-party services, and both are optional.

| Function | Before | Now | Notes |
| --- | --- | --- | --- |
| TLS termination and routing | Caddy or Traefik | `mdm-gateway` | rustls; checks device certificates and routes to internal services |
| Admin API and console | Go `api` + static container | `mdm-api` | Serves the console's static files; web UI stays TypeScript |
| Device API, enrollment, sync | Go `api` | `mdm-device` | Kept apart from admin traffic |
| Background jobs, webhooks | Go `worker` | `mdm-worker` |  |
| MQTT broker | Mosquitto or EMQX | `mdm-broker` (rumqttd library) | Certificate auth and per-device ACLs in our code; Mosquitto stays a fallback if load tests fail |
| Certificate authority | step-ca | `mdm-pki` (rcgen) | Only process that can read CA keys |
| Policy and command signing | Inside the API | `mdm-signer` | Only process that can use the Ed25519 policy and command keys (see Key inventory and rotation) |
| Content store | Volume or MinIO | `mdm-content` | Files by SHA-256, app and agent downloads |
| Linux mirrors | aptly, reposync, nginx | `mdm-mirror` | apt and dnf; partial mirrors re-signed with the MDM's repo key |
| Windows updates | .NET `wu-sync` and `wu-server` | `mdm-updates` + agent | See Windows updates from the WSUS catalog; `mdm-updates` can also act as a WSUS endpoint for Windows Update Agent |
| Fetching from the internet | Scripts on the staging machine | `mdm-staging` | Feeds, update catalog, mirrors upstream, Chocolatey internalizing, bundle export |
| Container registry | registry:2 | Removed | Images travel in bundles via `docker save` / `docker load` |
| Database | PostgreSQL | PostgreSQL (kept) | Not worth rebuilding |
| Mesh control server | Headscale + derper | Headscale (optional), with its embedded DERP | Rebuilding the Tailscale control protocol is too large and fragile |
| RADIUS | FreeRADIUS | FreeRADIUS (optional) | An EAP-TLS server is a big project of its own |
| Identity provider | Keycloak or Authentik | Not needed | Local users and LDAP sync in `mdm-api`; OIDC stays optional |
| Google Android Management API | n/a | `mdm-amapi` (optional) | Only for sites that allow outbound HTTPS to Google; see Google Android Management API (AMAPI) compatibility |
| Time source for devices | None (no internet time offline) | mdm-time (ntpd-rs), optional | NTP and NTS from GPS, an internal source or the server clock |
| User file sync | SMB or NFS shares only | mdm-files (optional) | Chunked, versioned per-user file sync over HTTPS; storage on a local volume, a server-mounted NAS or S3-compatible store |

**One language for most of the system:** server, Windows and Linux agent, Linux UI core and admin tools are all Rust, sharing crates. Java remains for the Android agent, C++/WinRT with WinUI 3 for the Windows user app (linking the Rust UI core), and TypeScript for the web console.

**Trade-offs:** fewer moving parts to deploy, patch and secure, and one place to debug. In exchange, the MDM owns more code: the MQTT, PKI and mirror modules need their own tests and the security review covers them.

**How the services fit together:**

- **One container, one image:** all services are binaries in one Cargo workspace sharing crates (`mdm-core` for types and schemas, `mdm-db`, `mdm-auth`, `mdm-crypto`), shipped in one small static image.
- **Supervisor:** a small Rust process, `mdm-supervisor`, is the container's entry point. It starts each service, restarts any that crash with backoff, passes on shutdown signals, merges logs with a service prefix, and reports one combined health status.
- **Roles from one image:** `MDM_ROLE=server` starts all services; `edge` starts only gateway, content and mirror; `staging` starts only `mdm-staging`. The same image runs everywhere.
- **Exposed ports:** 443 (`mdm-gateway`) and 8883 (`mdm-broker`), plus NTP 123/UDP and NTS 4460 when the optional time service is on. Services talk to each other over Unix sockets inside the container, not over a network.
- **Service-to-service checks:** each service runs as its own Unix user. Every socket checks the caller's user ID, so for example only `mdm-api` and `mdm-device` may ask `mdm-signer` to sign.
- **Keys stay put:** CA keys sit in a directory only the `mdm-pki` user can read, and the policy and command signing keys in one only `mdm-signer` can read (the policy key can instead sit on a hardware token). The signer checks with the database that a publish or wipe was approved before signing it.
- **Events:** written to the PostgreSQL outbox and announced with `LISTEN/NOTIFY`, so no message bus is needed.
- **Database access:** each service connects with its own PostgreSQL role, limited to the tables it needs.
- **Hardening:** the supervisor starts as root only to drop each service to its own user; the file system is read-only except data volumes; no extra Linux capabilities.
- **Scaling:** run three or more nodes as a cluster (see Clustering and high availability).
- **Smallest installs:** the supervisor can also start PostgreSQL inside the same container, giving a true single-container install for small sites or labs. Production keeps PostgreSQL in its own container for easier backups and upgrades.

## Plugin modules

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

## Dependency checks and automatic setup

Before any option is turned on, the MDM checks what it depends on, on the server and on each device, sets up whatever it safely can, and blocks the rest with a clear reason. Nothing is half-enabled.

**Declared dependencies:** every plugin and server feature lists its requirements in its manifest, each with a check, an optional setup action, and whether setup needs a restart. For example:

| Option | Server-side dependencies | Device-side dependencies |
| --- | --- | --- |
| Network home folders (Linux, SMB) | File share defined; NAS helper reachable over SSH | `cifs-utils` and `pam_mount` (or `autofs`) installed; share reachable |
| Windows Offline Files | File share defined | Offline Files service enabled (restart needed); Pro edition or above |
| `mdm-files` cloud files | `mdm-files` service running; storage back end reachable with free space | Windows 10 1809+ for the Cloud Files API; Linux `fuse3`; cache space within the storage budget |
| eBPF app control | None | Kernel with BTF; BPF LSM enabled (boot setting, restart needed) |
| Time sync | `mdm-time` running with a time source | chrony or systemd-timesyncd on Linux; Windows Time service |
| Location | Site map for Wi-Fi locations (optional) | Location service enabled; GPS present for satellite fixes |
| Lost mode with disk recovery | Recovery key escrowed | BitLocker or LUKS active with TPM unlock |
| Mesh VPN | Headscale running; DERP relay reachable | Tailscale client installed from the catalog |
| Android shared devices | None | Fully managed mode; model supports several users |
| Compliance with CIS content | Rules imported from your CIS membership | Platform and edition match the profile |

**Capabilities from devices:** agents report a capability list at enrollment and whenever it changes: OS edition and build, kernel features, TPM and GPS, desktop environment, installed packages and Windows features that plugins care about, Android API level, management mode and model limits. The server predicts readiness from this without asking each device.

**What happens when an admin turns an option on:**

1. **Preflight in the console:** before publishing, a readiness report shows, per device and group: ready, will be set up automatically (and whether a restart is needed), or blocked, with the reason and the fix. Server-side gaps are shown first.
2. **Server setup:** `mdm-supervisor` starts the optional services needed (for example `mdm-time` or `mdm-files`), creates CAs or keys, runs migrations and checks connections to NAS, storage or the identity provider. Host-level changes it can't make itself, such as opening a firewall port, are listed as steps for the admin.
3. **Device setup:** the agent checks again locally, installs missing packages from the MDM's mirror or catalog, enables Windows features or services, and sets boot options. Steps run in dependency order, each verified afterwards.
4. **Restarts:** setup that needs a restart goes through the normal install prompt with snooze limits and a deadline; the option turns on after the restart.
5. **Enable:** only when every dependency is verified does the option itself apply.

**States per device and option:** requested → checking → setting up → waiting for restart → enabled, or blocked (reason) / failed (retried with backoff). Blocked devices are reported separately from non-compliant ones, so a missing TPM isn't treated like a policy violation.

**Turning an option off:** the agent removes what the MDM installed for it (tracked as installed-by-MDM), unless something else still needs it; anything that existed before is left alone.

**Controls per group:** automatic setup on or off; approval required before installing packages or changing boot settings (useful on servers); whether restarts for setup are allowed; and a preflight-only mode that reports readiness without changing anything.

## Offline content

All binaries live in one content-addressed store: each file is saved under its SHA-256 hash, and policies point to hashes, not URLs. Agents check the hash and the bundle signature before installing anything. That makes the source irrelevant: server, edge cache or USB stick.

| Content | Windows | Android | Linux |
| --- | --- | --- | --- |
| Apps | MSI, MSIX, EXE with silent switches; optional private winget REST source; MSI/MSP/EXE also through the WSUS channel where possible | APK files, installed silently by the device-owner agent | Local apt (aptly) or dnf (reposync + createrepo) mirror, plus .deb/.rpm uploads |
| OS updates and patches | Cumulative .msu files from the Microsoft Update Catalog, installed by the agent or through the WSUS channel (built-in endpoint or your existing WSUS) | Only what the phone maker publishes; the agent can defer or schedule, not supply | Same local mirror; agent runs the upgrade in the maintenance window |
| Security definitions | Defender offline definition packages | n/a | ClamAV database mirror, if used |
| Agent itself | Signed MSI | Signed APK | Signed .deb / .rpm |

**Getting content in without internet** works in one of two modes:

1. **Connected mirror:** one staging machine with internet downloads approved items on a schedule and syncs them to the server.
2. **Fully air-gapped:** the staging machine exports a signed bundle (files + manifest + signature) to removable media. The server imports it only if the signature verifies.

**Limits to plan around:**

- Android OS updates come from the phone maker. Fully offline Android devices stay on their current OS unless you use AOSP builds you control, or carry the OTA file in by hand.
- WSUS is deprecated by Microsoft but still ships. Plan on serving .msu files yourself.
- Android enrollment by QR code downloads the agent from a URL you choose, so it can point at the local server. Some Google-certified phones also want an internet check during setup; test your models early.

### Pass-through downloads (proxy instead of storing)

Asked for by the owner (3 Dec 2026; plan only, the spec needs the owner's approval before code). For **online** installs (connected staging), the MDM can stream a package to a device straight from where it came from instead of keeping a copy in the content store. It saves disk; installs then depend on the internet link while they run.

- **Setting** (category `content`): `content.pass_through` `off` (default) | `on`, Admin, and `content.pass_through_auto_below_gb` (default 50, 0 = never): while the content volume has less than this many GB free, pass-through is on whatever the first setting says, and it goes off again once free space is back above the threshold plus 10 % (so it doesn't flap). Each switch is audited (`content.pass_through_auto`, with the free space) and shown as a banner on the Settings page and in the sizing panel. The supervisor's `/system/v1/resources` already reports the free space (`disk.free_gb`).
- **What it covers:** only content that has an upstream address staging can fetch again and check: feed packages (Chocolatey, NuGet, winget, apt, rpm, Alpine, F-Droid), Windows update files (Microsoft's download links in the catalog) and drivers (Microsoft Update Catalog). Uploads by an admin, agent releases, branding images, web app icons, boot images and anything from an air-gapped bundle are always stored: they have nowhere else to come from.
- **How it works:** devices change nothing. They still ask `GET /device/v1/content/{sha256}` and check the hash. When the blob isn't stored and the item is marked `pass_through` (`content_blobs.location = 'upstream'`, with the upstream address and the expected size; additive column), `mdm-device` asks `mdm-staging` over its local socket for the file (only staging reaches the internet). Staging downloads it through `mdm_feeds::net` (same network rules, proxy and feed credential), streams it on while hashing, and ends the stream with an error if the SHA-256 or size doesn't match. The device then throws it away, because it checks the hash itself. Byte ranges are passed through where the upstream server supports them (Delivery Optimization and resumed downloads).
- **Small cache:** a bounded cache on disk (`content.pass_through_cache_gb`, default 5) keeps the most recently requested items, so a group installing the same package at once downloads it from the internet once. Concurrent requests for the same hash share one upstream download.
- **What still needs the file:** conversion (reading MSI or .deb metadata), signature checks (Authenticode, rpm, apk, F-Droid) and the malware scan still download the whole file once into a temporary file on staging. After the checks only the hash, size, scan results and upstream address are kept and the file is deleted. A version is approved on those results like any other.
- **When the upstream file changes or disappears:** the hash no longer matches, or the download fails. The device reports the setting `pending` (download failed, retried) and the console shows the item as *upstream changed*. The admin can then fetch and store it (one click turns that item back into a stored blob) or roll back. An item is stored automatically again when free space recovers and pass-through goes off (stored in the background, approved items first).
- **Offline and edge sites:** no internet, no pass-through: the option is hidden on air-gapped installs, and edge servers (`MDM_ROLE=edge`) always store what they serve.
- **Sizing:** the sizing panel lists it as a feature (about 64 MB for buffers, no disk, internet ≥ 20 Mbit/s) and flags it once free space is below the threshold (`console/src/sizing.ts`, `autoBelowFreeGb`).
- **Older agents:** nothing changes for them (same endpoint, same hash check). Slower first downloads only.
- **Tests (when built):** a mock upstream serving a package, a changed file (hash mismatch ends the stream), the switch at 50 GB with hysteresis, concurrent requests sharing one download, range requests, and items that must always be stored.

## Windows updates from the WSUS catalog

The MDM reads Microsoft's update catalog on the staging side, and the Rust agent scans and installs approved updates on each device. No WSUS server and no .NET services are needed. Where possible, the same approved updates and Windows apps are also offered through the WSUS channel (below).

1. **Catalog (staging, online):** `mdm-s`taging downloads Microsoft's signed `wsusscn2.cab` offline scan file each month, checks its signature and parses it: update ID, KB number, title, products, classification, severity, supersedence and download links. Results go to `os_updates`.
2. **Approve:** admins approve updates per ring in the console; superseded updates are hidden by default.
3. **Download and bundle:** staging downloads only approved .msu and .cab files from Microsoft's download servers, hashes them into the content store and adds them to the signed bundle.
4. **Scan and install (device):** the agent runs a Windows Update Agent offline scan against the same cab to find which approved updates the device needs, sends that list to the server for verification (see Scalability), and once approved installs them from the local cache with `wusa` or DISM during the maintenance window.
5. **Report and force:** the agent reports installed, missing and pending-restart updates. Admins can trigger "scan and install now" by command, overriding the window.

**Limit:** the offline scan file covers security updates, including the monthly cumulative updates, but not optional, feature or driver updates. Those come through the full update metadata synced for the WSUS channel (MS-WSUSSS on staging, see below), and devices can then install them through the agent or the WSUS channel.

**Risk:** the phase 7 spike checks that the cab covers your Windows 10, 11 and Server builds before relying on it.

### Distribution through the WSUS channel

Where it is possible, Windows content also reaches devices through the WSUS channel: the Windows Update Agent built into every Windows device pulls approved items from an update server, exactly as it would from WSUS. The agent path above stays the fallback, so nothing depends on WSUS being available.

**No Windows server, no WSUS:** the WSUS channel is served by the MDM itself, from the `mdm` Linux container. Every step (catalog sync, metadata, signing of locally published updates, serving content, reporting) is Rust code on Linux. An existing WSUS server is only used if a site already has one and wants to keep it; the MDM never asks you to install WSUS or Windows Server.

**Every Windows content source, and how it reaches devices:**

| Source | Brought in by | Through WSUS where possible | Integrated with the Windows agent (always available) |
| --- | --- | --- | --- |
| Windows cumulative and security updates | Staging: `wsusscn2.cab` and full Microsoft Update metadata | Yes | Agent offline scan, `wusa` / DISM |
| Optional, feature and driver updates | Staging: full Microsoft Update metadata (MS-WSUSSS) | Yes | Agent installs the same packages; feature updates via the Windows setup media in the content store |
| Microsoft apps on Microsoft Update (Office MSI, Edge, .NET, Visual C++, SQL Server) | Staging: Microsoft Update metadata | Yes | Agent installs the same files |
| Microsoft 365 Apps (Click-to-Run) | Staging: Office Deployment Tool and channel files | No (Microsoft doesn't publish them to WSUS) | Agent runs the Office Deployment Tool from a local source |
| Defender definitions | Staging: offline definition packages | Yes | Agent |
| Third-party apps from Chocolatey and NuGet feeds | Staging: internalized and converted packages | Yes, when converted to a single MSI, MSP or EXE with silent switches and a detection rule | Agent; packages that keep an install script go through the agent only |
| Third-party apps from winget | Staging: manifest and installer, hash-checked | Yes for MSI, MSP and EXE installers | Agent; MSIX and user-scope installers through the agent only |
| Manually imported installers | Console upload or air-gap bundle | Yes for MSI, MSP and EXE | Agent; MSIX through the agent only |
| The MDM agent itself | Release bundle | Yes, so a broken agent is reinstalled by Windows Update | Agent self-update |

The rule: anything WSUS can carry (Microsoft Update content, and MSI, MSP or EXE installers that run silently with a detection rule) is offered through the WSUS channel for groups that use it. Anything it can't carry (MSIX, user-scoped installs, script-based packages, Click-to-Run, items with dependency steps or user prompts) is installed by the Windows agent, from the same approved catalog and the same content-store files. Admins see one catalog and one approval; the route is chosen per item and per device.

**Two ways to use the channel:**

| | Built-in WSUS endpoint (`mdm-updates`, default) | Existing WSUS server (`wsus-publisher` plugin, optional) |
| --- | --- | --- |
| What serves Windows Update Agent | The MDM itself: `mdm-updates` implements the client side of the WSUS protocol (MS-WUSP: `SimpleAuthWebService`, `ClientWebService`, reporting and content download) behind `mdm-gateway` | Your own WSUS server, unchanged |
| How MDM content gets there | Already in the content store | The MDM agent on the WSUS server runs a `wsus-publisher` plugin that publishes items locally through WSUS's own administration API (PowerShell `UpdateServices` module), and creates and approves them per computer group |
| Needs a Windows server | No: runs in the `mdm` Linux container | Only the WSUS server the site already has, enrolled as a managed device |
| Microsoft update metadata | Full update metadata, synced on staging with a Rust MS-WSUSSS client and carried in the signed bundle (needed for WUSP, and also covers optional, feature and driver updates) | WSUS syncs from Microsoft or an upstream WSUS as it does today; the MDM mirrors approvals |
| Best for | Every site; the default | Sites that already run WSUS and don't want to retire it yet |

**What goes through the channel and what doesn't:**

| Content | Through WSUS | Otherwise |
| --- | --- | --- |
| Microsoft security, cumulative, optional, feature and driver updates | Yes | Agent offline scan and `wusa` / DISM (above) |
| MSI and MSP apps, and EXE apps with silent switches and detection rules | Yes, as locally published updates signed with the MDM's WSUS publishing certificate | Agent installs from the content store |
| The MDM agent's own MSI | Yes, so a device whose agent is broken or removed still gets it back through Windows Update | Agent self-update |
| Defender definition packages | Yes | Agent |
| MSIX, Store apps, user-scoped installs, scripts, items with MDM dependency steps, anything requiring a user prompt the agent shows | No | Agent only |

**How it fits the MDM's rules:**

- **Approval stays in the MDM:** admins approve per ring in the console as before. The MDM maps rings and device groups to WSUS target groups (client-side targeting), sets deadlines from maintenance windows, and the WSUS side never holds approvals of its own.
- **Device setting:** a `windows_update_source` setting per device group chooses `wsus_preferred` (default: the built-in endpoint when reachable, otherwise the agent), `wsus_builtin`, `wsus_existing` or `agent`. The agent writes the Windows Update policy values (`WUServer`, `WUStatusServer`, `UpdateServiceUrlAlternate`, target group, `AcceptTrustedPublisherCerts`) itself, so devices don't need Active Directory or Group Policy.
- **Trust:** WSUS traffic uses HTTPS only, with a server certificate from the MDM's Server TLS CA (the agent installs the root). Locally published updates are signed with a certificate from the MDM's code-signing CA, installed in each device's Trusted Publishers store before it is used.
- **Integrity:** every file served over the channel is the same content-store blob, by SHA-256, as the agent path. Windows Update Agent checks the publisher signature; the MDM agent also checks the hashes of what Windows installed when it reports.
- **Reporting:** results come from WSUS reporting (built-in endpoint) or the WSUS database (existing server), plus the agent reading Windows Update history, merged into the device record and compliance state, so the console looks the same whichever channel delivered an update.
- **Bandwidth:** edge caches serve WSUS content downloads too (`UpdateServiceUrlAlternate` points at the nearest edge), and Delivery Optimization can share between peers on a site.
- **Fallback:** if the WSUS channel fails for an item (not offered within a set time, install error, endpoint unreachable), the agent installs it directly and reports which path succeeded.
- **Versioning:** the WUSP endpoints are versioned by Microsoft's protocol and stay compatible with Windows 10, 11 and Server releases the MDM supports; MDM-side paths follow Versioned APIs and backward compatibility.

**Limits and risks:**

- Microsoft has deprecated WSUS (no new features), but it still ships and Windows Update Agent still supports it. Treat the channel as optional and keep the agent path complete.
- The built-in endpoint means implementing MS-WUSP and MS-WSUSSS in Rust; a spike in phase 7 proves a Windows 10, 11 and Server VM can scan, download and install from it before the full build in phase 14.

**Windows-specific work done on Linux:**

| Task | How it runs in the Linux container |
| --- | --- |
| Verify Microsoft's signatures on `wsusscn2.cab`, .msu and .cab files | Authenticode verification in Rust against Microsoft's roots shipped with the MDM |
| Sync Microsoft Update metadata | Rust MS-WSUSSS client on staging (SOAP over HTTPS) |
| Serve Windows Update Agent | Rust MS-WUSP endpoints in `mdm-updates` |
| Sign locally published updates (apps, agent MSI) | `mdm-pki` signs the update package with the WSUS publishing certificate (Authenticode in Rust, as osslsigncode does) |
| Read MSI product codes, versions and detection data | MSI database parsing in Rust (`msi` crate); EXE version resources read from the PE file |
| Internalize Chocolatey packages | Install scripts are parsed, never run, on staging |
| winget manifests | YAML parsing and installer download in Rust |
| Microsoft 365 Apps files | Rust downloader for the Office content delivery layout of the approved channel and build (spike in phase 7). Fallback if that layout proves unworkable: one managed Windows PC with internet access runs the Office Deployment Tool download as an agent job and uploads the result to the content store; no server is involved |
| Windows feature updates | Setup media (ESD/ISO) downloaded on staging and stored by hash; the agent runs setup on the device |
| Defender definitions | Plain file downloads |

Only the devices themselves run Windows. The server, edge caches and staging are the same Linux image everywhere.
- WSUS accepts one publishing certificate at a time; rotating it means pushing the new certificate to Trusted Publishers first and re-signing published items (see Key inventory and rotation).
- Linux and Android have no WSUS equivalent; their mirrors and content store are unchanged.

### Driver updates from Windows Update (planned 1 Dec 2026; built on branch `feature/driver-updates`, 2 Dec 2026, Windows 11 lab VM 10/10)

Goal: drivers and firmware that Windows Update has for the fleet's hardware show up in the MDM's update catalog as kind **driver**, are approved and rolled out per group like other Windows updates, and can be rolled back.

**Owner's decisions (1 Dec 2026):** devices **never reach Microsoft or Windows Update directly** for drivers; they get approved drivers only from the MDM's content store. The server keeps a cache of approved drivers only, behind a size cap, and skips anything that would need excessive disk space.

**Options looked at**

| Option | Verdict |
| --- | --- |
| A. The agent searches Windows Update (`IUpdateSearcher`, `Type='Driver'`) and installs from Microsoft | **Not used**: needs devices to reach Microsoft (owner's decision) |
| B. Server cache of approved drivers, devices install from the MDM | **The plan**, below |
| C. Microsoft Update Catalog (`catalog.update.microsoft.com`) lookups by hardware ID, from staging | **Used for discovery**, from staging only (the one component allowed on the internet). No published API: HTML search pages, detail pages and a download dialog. Spike done 1 Dec 2026 (findings below): workable for search, details and download; paging and sorting are not. Manual upload of a catalog .cab stays available for air-gapped sites |
| D. Full driver metadata through MS-WSUSSS (Drivers classification) | **Not now**: very large; Microsoft has long advised against syncing all drivers into WSUS, announced the end of WSUS driver synchronization for April 2025, then postponed it indefinitely. It is deprecated and may still go. Later, at most filtered to hardware IDs seen in the fleet, as a second discovery source if the catalog pages prove unworkable |
| E. Windows Update for Business deployment service (Graph driver approvals) | Out of scope: cloud, needs Entra ID devices and Microsoft licences, devices talk to Microsoft |
| F. OEM catalogs (Dell Command Update, HP Image Assistant, Lenovo System Update) | Later, as app feeds in `mdm-feeds` (also BIOS and driver packs); same cache and cap |

**Built (branch `feature/driver-updates`, 2 Dec 2026):** `mdm_feeds::msucatalog` (search, details, download dialog; fixtures and a live test), inventory section `pnp_devices` (`mdm_core::drivers`, agent `drivers.rs`), migration `20261202000110` (`driver_lookups`, `driver_updates`, `driver_managed_policies`, approval item kind `driver`), settings `drivers.discovery`, `drivers.recheck_days`, `drivers.cache_max_gb`, `drivers.cache_max_file_mb`, `/api/v1/drivers` (list, detail, lookups, approve or roll back per group within the cap), managed policy `Drivers: <group>` at priority 0 (read-only elsewhere, synced after approvals and in the update engine's round), staging round (`mdm-staging/src/drivers.rs`: lookups this year then last year, 2 s apart; downloads of approved drivers checked against the catalog's SHA-256 and SHA-1), agent plugin `windows.driver_updates@1` (installs only where a device fits and runs an older driver, after checking the cabinet and `.cat` are signed by Microsoft; `pnputil /add-driver /install`; rollback removes the published `oemNN.inf` only while the previous driver is in the store; only fitting drivers are downloaded), console **Driver updates** page. Differences from the plan below: no per-group `defer_days` or classes setting yet (approvals are manual; the setting carries `exclude_from_windows_update` and the approved list); devices count only where the driver's architecture fits, OS product isn't matched (Windows refuses a driver for another build at install). Server-side signature check (spec approved by the owner 2 Dec 2026, branch `feature/driver-signature`): `mdm_feeds::authenticode` checks every driver `.cab` before staging keeps it, and every manual upload: signed-cabinet layout, the cabinet digest as Windows computes it, the PKCS#7 signer, the chain to pinned Microsoft Root Certificate Authority 2010 and 2011 (`schema/drivers/roots/`, SHA-256 pinned), code signing or WHQL purpose, validity at an RFC 3161 timestamp's time; SHA-1-only refused; files kept before the check are checked once and failures marked (`driver.signature_failed`), not removed; migration `20261202000112`. Real drivers pass (Intel network driver, Broadcom display driver). Not yet: the WSUS channel for drivers. Since 2 Dec 2026 (branch `feature/driver-updates-2`) the agent streams packages to disk with the hash checked on the way (up to 16 GB), so large graphics drivers work.

**Optional drivers for users to choose** (owner, 1 Dec 2026: "deliver it as optional updates shown to the user over app store or wsus"). Built through the App store: an admin can **Offer** a driver instead of approving it as required (approval action `optional`, setting item action `optional`). Staging keeps its file like an approved one, and the agent lists it in the tray's App store (`agent_local@1` store entry with id `driver:<update id>` and the new optional field `kind: "driver"`; older trays show it like an app and install it the same way) only on PCs where it fits a device and is newer than the driver in use, shown as an update of that driver's version. It is downloaded and installed (same checks as a required driver) only when a user picks it. Through WSUS: not yet. Windows Update shows drivers under Optional updates only from update metadata (`WindowsDriver` applicability: hardware ID, driver date and version, class), which the catalog pages don't give; the MDM would have to publish each driver as a locally published update signed with the WSUS publishing certificate, which waits for that certificate work in phase 14 ("Locally published MDM apps ... signed with the WSUS publishing certificate"). Then an `optional` driver approval would also be offered there (AutoSelect 0), with the App store as the fallback.

**Lab run on the Windows 11 VM (2 Dec 2026, `server/deploy/lab-win-drivers-run.sh up` then `lab-win-drivers-test.py <vm ip>`, second agent copy against a branch test server, staging on the real catalog):** 10/10. The VM's display adapter (VMware SVGA, running Microsoft Basic Display) was found in the catalog, Broadcom's display driver 9.17.11.4 (28 MB) downloaded by staging, offered to users without installing, installed from the MDM when required (Windows then used VMware SVGA 3D 9.17.11.4) and rolled back to Basic Display. Found and fixed on the way: a COMPUTER\{GUID} ID got an odd catalog answer that stopped every lookup (such IDs aren't looked up any more, and a suspected page change is confirmed with a known-good search first); a one-off `mdm-agent sync` didn't read the hardware before downloading; `Win32_PnPSignedDriver` still listed the old driver after `pnputil` replaced it (the agent now reads live device properties); the catalog now pages with a `p` query parameter (searches without a year read up to 4 pages).

**How it works**

1. **Inventory (device):** a new optional inventory section `pnp_devices` lists each present device: instance ID, class, hardware IDs and compatible IDs, the driver in use (published `oem*.inf` name, provider, version, date, signer) and its problem code. Read through SetupAPI / `Win32_PnPSignedDriver`; nothing is sent to Microsoft. Older agents don't send it, so their devices count as "not reported" (rule 5), never as missing drivers; a new agent leaves the section out of enrollment and drops it on an older server's `400` (`inventory::NEWER_SECTIONS`).
2. **Discovery (staging):** staging collects the distinct hardware IDs the fleet reports (a few hundred for 5 to 10 PC models; only IDs, never device names or users) and looks each up in the Microsoft Update Catalog on a schedule (default weekly, and when a new hardware ID first appears). Each hardware ID is searched with the current and previous year added to the query (keeps results to one page; see the spike findings), then the detail page of each new update ID is read. It stores candidate metadata only: update ID, title, class, provider, company (the submitter), driver version and date, size, architecture, supported products (Windows 10/11/Server builds), the full list of supported hardware IDs, restart behaviour. The catalog shows no supersedence for drivers, so a higher `DriverVer` for the same hardware ID, provider and product replaces the older candidate. **No files are downloaded at this step.** Candidates become `os_updates` rows of kind `driver`, with the count of devices whose hardware ID matches and whose current driver is older. Admins can turn discovery off per class (e.g. `Firmware`) or provider, and can upload a .cab by hand instead (air-gapped sites; same checks as below).
3. **Approval:** per group, like other Windows updates, never automatic by default (drivers and feature updates are never approved automatically), with optional rules such as "auto-approve class X from provider Y after N days". An approval is refused, with the reason in the console, when the driver's size would take the cache over `drivers.cache_max_gb` or over `drivers.cache_max_file_mb`.
4. **Fetch (staging, only on approval):** staging downloads the approved driver's .cab from the catalog's download links, accepting only HTTPS on Microsoft's download hosts, checks the .cab's Authenticode signature chains to Microsoft (Rust, as for .msu files), opens it and checks that the INF lists the approved hardware IDs and `DriverVer` and that the `.cat` signs every file, then stores it by SHA-256 in the content store (and the air-gap bundle). A failed check leaves the approval pending with the reason.
5. **Policy:** a new setting type `windows.driver_updates@1` (older agents report it `unsupported`) carries `approved`: per driver its update ID, hardware IDs, `driver_ver`, class, SHA-256 and size, written by the server at publish (like `approved_at` for Windows updates), plus `defer_days` (default 7), `classes_excluded` and the maintenance window. With the setting present the agent also sets `ExcludeWUDriversInQualityUpdate`, so Windows never fetches drivers on its own (and puts the old value back when the setting is dropped).
6. **Install (device decides):** in the maintenance window the agent installs an approved driver only where a present device matches one of its hardware or compatible IDs and the new driver ranks above the one in use (Windows' own ranking: better ID match, then signer, then date and version). It fetches `/device/v1/content/{sha256}`, checks the hash, extracts the .cab, checks the `.cat` signature (Windows checks kernel-mode drivers again at install), records the device's current driver package, and runs `pnputil /add-driver <inf> /install`. It reports installed (with the version the device now uses), failed, reboot needed or `not_applicable` (no matching device, or the device already has an equal or better driver), never failed for the last.
7. **Rollback:** an `uninstall` approval makes the agent put back the recorded package (`pnputil /add-driver … /install` on the kept `oem*.inf` in the driver store) and then remove the new one with `pnputil /delete-driver`. Works offline. The agent never removes a package a device still uses without one to replace it.
8. **Cleanup:** cached drivers count as referenced content while approved; the nightly cleanup retires superseded approvals and drops their files after `cleanup.content_grace_days`, keeping `updates.keep_previous_approved` versions for rollback, as for app versions. When the WSUS endpoint later carries driver metadata (option D), the same blobs can be offered there.

**Storage estimates** (rough, to check in the lab): candidate metadata is a few KB per driver, well under 100 MB even for a varied fleet; the `pnp_devices` section is about 20 to 100 KB per device. Files exist only for approved drivers of hardware the fleet has: most driver .cab files are 1 to 100 MB, firmware capsules 10 to 50 MB, graphics drivers 0.5 to 1.5 GB each. A fleet of 5 to 10 PC models needs roughly 50 to 150 packages, about 5 to 25 GB, up to twice that while one previous version is kept. A full driver catalog would be terabytes and is never fetched. Server settings: `drivers.cache_max_gb` (default 20; 0 turns driver delivery off), `drivers.cache_max_file_mb` (default 2048), `drivers.discovery` (on/off, schedule), all in `mdm_db::settings::REGISTRY`. The console shows cache use against the cap on the update catalog page.

**Licensing:** drivers on Windows Update are hardware makers' packages that Microsoft distributes to licensed Windows devices. Caching approved packages for an organization's own devices is what WSUS and the catalog import have always done; the MDM never offers them outside the tenant's own devices or publishes them. The owner should read the Microsoft Update Catalog terms before relying on automated lookups. This is not legal advice.

**Risks to check before building:**

- **Catalog lookups, spike results (1 Dec 2026, by hand with curl from the dev PC; about 15 requests, one 280 KB driver downloaded and deleted):**
  - **Search** `GET https://www.catalog.update.microsoft.com/Search.aspx?q=<hardware ID>` returns HTML, 25 rows per page, about 135 KB: update ID, title, products, classification (`Drivers (Networking)`), last-updated date, driver version, size. Matching is full-text, not exact: `PCI\VEN_8086&DEV_15BB&SUBSYS_00008086` (Intel I219) gave 748 results, without `SUBSYS` 1000 (the catalog's cap), `PCI\VEN_15AD&DEV_07B0` (VMware VMXNET3) 42. Rows are not sorted by date or version, and **paging and sorting are ASP.NET postbacks that sent every attempt to the error page**, so only page 1 is usable. Adding words narrows the search (all words must match): the hardware ID plus `2026` gave the 2 newest entries (12.19.2.68), plus `"version 24H2"` gave 94. So staging searches hardware ID + this year, then + last year, and only goes wider when both are empty.
  - **Details** `GET ScopedViewInline.aspx?updateid=<id>` (about 75 KB) has architecture, supported products, company, driver manufacturer, class, model names, provider, version, version date, restart behaviour, "may request user input" and the full **Supported Hardware IDs** list (lower case). No supersedence.
  - **Download** `POST DownloadDialog.aspx` with `updateIDs=[{"size":0,"languages":"","uidInfo":"<id>","updateID":"<id>"}]` returns the file URL on `catalog.s.download.windowsupdate.com` (HTTPS) and its SHA-1 digest (base64; the file name also ends in the hex SHA-1). The test .cab matched the SHA-1, its Authenticode signature was valid from *Microsoft Windows Hardware Compatibility Publisher*, and it held the INF (`DriverVer` matching the catalog), `.sys`, `.dll` and a `.cat` signed by the same publisher. So staging checks SHA-1 against the dialog, then Authenticode, then the INF, then stores by SHA-256.
  - **Many entries per driver version:** the same Intel 12.19.2.66 appears 20+ times, one per OEM submission (company e.g. a board maker) and per product. Windows Update targets these to the OEM's own computer models (CHIDs), which the catalog does not show. Staging picks, per hardware ID, product and version, the entry whose company matches the device's manufacturer from inventory, else the one submitted by the driver's provider, else the newest; the console shows the others on request. Because the CHID targeting is lost, drivers that Windows Update offers only to certain models (above all firmware and OEM-customised audio and graphics drivers) need the admin's judgement: those classes are never auto-approved.
  - **Load:** about 0.3 to 0.5 MB of HTML per hardware ID per run (one or two searches, a few detail pages); 300 hardware IDs weekly is roughly 150 MB of traffic and nothing stored but metadata. No throttling seen at this low rate; staging spaces requests (default one per 2 s), backs off on errors and caches detail pages by update ID forever (they don't change).
  - **Fragility:** it is screen-scraping. The parser lives in one module of `mdm-feeds` (`msucatalog.rs`) with hand-written pages shaped like the catalog's as fixtures. Built (owner, 1 Dec 2026: "handle failure in case the webpage changes"): every parser returns a parse error, never "no drivers", when a page doesn't look as expected (a search page with neither result rows nor the no-results text, a detail page without its update ID, a dialog without files). Staging tells three kinds apart (`mdm-staging/src/drivers.rs` `Failure`): a changed page stops the round, keeps the lookup due and records it in `driver_catalog_status` (migration `20261202000111`); an unreachable catalog (network, proxy, error status) stops the round and retries at the next; a missing page or file affects only that item. The console's Driver updates page then shows a warning with the error. Drivers already kept keep reaching devices (nothing on the device path reads the catalog), and an admin can add a driver by hand from a `.cab` uploaded to the content store (`POST /api/v1/drivers/manual`, form on the same page), approved like any other. Since the lookups themselves are the check, a change is noticed at the latest when the next lookup is due (`drivers.recheck_days`). If the pages change for good, the fallback beyond manual upload is option D filtered by fleet hardware IDs.
- The ranking on the device must match what Windows would pick, so the agent doesn't report a driver applicable that PnP then ignores; `pnputil /install` only installs where it ranks better, so the agent's report follows its result.
- Firmware (UEFI capsule) drivers are excluded by default and need BitLocker suspended for one restart (the agent already manages BitLocker).
- Drivers whose INF needs a co-installer or a vendor setup program (some graphics and audio packages) may not install through `pnputil` alone; they are reported `failed` with the reason and can be delivered as apps instead.

## App lifecycle and internal app store

Apps uploaded to the MDM become a per-platform catalog. Admins can make an app required (installed and kept updated automatically) or available (users install it themselves from the internal app store).

**Catalog and upload:**

- Upload an MSI, MSIX, EXE, .deb, .rpm or APK. The server reads name, version, publisher and icon from the package, hashes it into the content store and keeps every version.
- Each app has a detection rule so the MDM knows it is installed: Windows product code or uninstall registry key, Linux package name, Android package name plus version code.
- **Processor architecture** (2 Dec 2026, branch `feature/app-arch`; `mdm_core::arch`): every app setting says what its package is built for: `mdm.architectures` (`x86_64`, `aarch64`, `i686`) on `desktop.applications@1`, `desktop.store_app@1` and `desktop.app_upgrade@1`, `mdm.abis` (native code ABIs) on `android.applications@1`. `mdm-api` writes it at publish from the file itself (MSI summary Template, .deb and .rpm Architecture, the APK's `lib/<abi>/` folders) and never trusts the request for those; an EXE doesn't say, so the admin's or the feed's value stays (winget's Architecture, Chocolatey's 32/64-bit choice). Rollouts carry it with the package. Devices decide: a package for another processor is never downloaded or installed and is reported `unsupported` with "built for …; this device's processor is …" (compliant, not a failure), and the app stores hide it (tray and Android). Windows on Arm also runs x64 and x86 packages and 64-bit Windows runs x86; Linux runs its own architecture only; Android runs an APK when one of its ABIs is in `Build.SUPPORTED_ABIS`. No list, an empty list or only unknown names means every processor. Agents older than this ignore the field and try the install as before.
- Store fields: description, category, screenshots, release notes, and whether installing needs admin approval.
- **Full-screen store** (2 Dec 2026, branch `feature/store-app`, owner's request; contract §25): the tray menu has one **Open App Store** entry and never lists apps (a store may offer thousands). The store is a full-screen app with search, All / Installed / Available / Updates filters with counts, categories (`category` on `desktop.store_app@1`, `mdm.category` on `android.applications@1`) and one page at a time: the agent pages and searches what the held policy offers (`agent_local@1` `store_list`), so it stays quick and works offline. It always shows installed and available apps. Windows 10 1809 and later: a WinUI 3 app in C++/WinRT (`ui/mdm-store`, unpackaged and self-contained, no .NET; owner asked for WinUI 3 wherever possible and chose C++ on 2 Dec 2026); Linux and older Windows: the web store the tray serves on loopback (`ui/mdm-tray/src/store.rs`), opened as an Edge or Chromium app window or in the default browser; Android: `StoreActivity`. Icons come from the app catalogue (`mdm.icon`, stamped at publish, fetched ahead into the content cache). **Unapproved apps:** only approved (offered) apps are listed by default; `mdm.agent_ui@1` `store_show_unapproved` adds a **Show unapproved apps** switch that searches the server's cached feed catalogues for the device's platform (`GET /device/v1/store/catalog`); such apps can only be requested (`POST /device/v1/store/requests`, with a reason), and the console's **App store requests** (Apps & updates page) approves (tracks the package: quarantine, version approval, Add to a policy) or denies with a note the device shows. Processor filtering is unchanged (packages for another CPU are never listed).

**Windows apps from Chocolatey and NuGet feeds:**

Besides uploading installers, admins can add Windows apps from the Chocolatey community repository or any NuGet-format feed (a company Chocolatey repo on Nexus, ProGet, Azure Artifacts or GitHub Packages). The packages are pulled on the staging side and served offline like any other app.

1. **Search and pick (console):** admins search configured feeds, see each package's versions, description and install script, and add it to the catalog.
2. **Fetch (staging, online):** the staging machine downloads the `.nupkg` and its dependencies. Many community packages download the real installer from the vendor at install time, which fails offline; staging "internalizes" these by downloading each installer referenced in the install script, checking its checksum, and rewriting the package to use the local copy. Packages that can't be internalized automatically are flagged for manual upload.
3. **Store and bundle:** packages go into the content store by hash and travel in the signed bundle.
4. **Install (device):** the agent installs the converted MDM package like any other app (see below). Chocolatey is never installed on the device.
5. **Updates:** staging checks the feeds daily for new versions. New versions wait for approval, then follow the normal rules: required, available, update selected, force now or pin.

- **Inventory:** the agent reads the Windows uninstall registry and its own install records, so converted apps match the catalog like uploaded ones.
- **Safety:** install scripts run as SYSTEM, so only approved package versions install. The console shows the script and its changes since the last version before approval.
- **Community repository terms:** it rate-limits heavy use and asks organizations to internalize packages rather than install directly from it, which this design does.
- **NuGet libraries:** plain NuGet packages are .NET code libraries, not apps. Here NuGet means NuGet-format feeds holding Chocolatey-style app packages; .NET command-line tools (`dotnet tool`) could be added the same way if needed.

**Windows apps from winget:**

winget (Windows Package Manager) is a third source, alongside Chocolatey/NuGet feeds and manual upload, and follows the same fetch → store → offline install flow.

1. **Search and pick (console):** admins search the community `winget-pkgs` repository (synced on staging) or a private winget REST source, and add a package to the catalog.
2. **Fetch (staging, online):** staging reads the package manifest, downloads the installer for each architecture and scope from the vendor URL, and checks it against the manifest's SHA-256. Installer type (MSI, MSIX, EXE with its silent switches, Inno, Nullsoft, WiX, Burn), product code and detection data come from the manifest.
3. **Store and convert:** the installer goes into the content store by hash and becomes a native MDM app package with silent arguments and detection rules, like a converted Chocolatey package. Dependencies listed in the manifest (for example the Visual C++ runtime) are fetched and added as catalog dependencies.
4. **Install (device):** the agent installs it like any other app, or it goes through the WSUS channel where the installer type allows (see Distribution through the WSUS channel). The winget client is not needed on the device, so it also works on Windows Server and LTSC editions where winget isn't present.
5. **Updates:** staging checks the manifests daily; new versions wait for approval as for other feeds.

**Upstream updates: quarantine, then automatic or manual approval:**

Apps added from Chocolatey, NuGet-format feeds or winget can be *tracked*: staging watches the feed for new versions, and each new version waits out a quarantine period after its upstream release before it can reach devices. Admins choose per app, and per device group, whether a version that passes quarantine is approved and rolled out automatically or waits for a person.

The quarantine is there because malicious or broken releases of popular packages are usually found and pulled within days. Waiting a few days, and re-checking the feed during the wait, means devices only get versions that stayed published. It costs nothing in features: the app keeps working on the version devices already have.

| Term | Meaning |
| --- | --- |
| Feed | A configured source: `nuget_v2` (Chocolatey community repository or a company Chocolatey/NuGet v2 feed on Nexus, ProGet, Artifactory), `nuget_v3` (NuGet v3 feeds such as Azure Artifacts or GitHub Packages), `winget_github` (the community `winget-pkgs` repository, or a fork) or `winget_rest` (a private winget REST source). Optional credentials, a poll interval (default 6 hours) and whether the feed's own publish dates are trusted |
| Tracked app | A catalog app linked to one package on one feed (`7zip`, `Microsoft.PowerToys`), with its preferred architecture and scope, quarantine period (default 7 days), approval mode (`manual` or `automatic`, default manual), and whether pre-release versions count (default no) |
| Upstream version | One version staging has seen on the feed, with its upstream publish time (when the feed gives one), when staging first saw it, its converted package and its status |
| Group rule | Optional per device group and tracked app: its own approval mode, extra days on top of the quarantine (rings: pilot 0, everyone else 7), or a pinned version |


**Malware scan of staged packages before approval** (owner, 1 Dec 2026; spec approved 3 Dec 2026, not built yet): an option to scan every package staging converts (installers, `.nupkg`, `.deb`, APKs, Windows update files) with ClamAV and/or VirusTotal, so a version can't be approved, automatically or by hand, until the scan says it is clean, or only with a warning, as the admin chooses.

- *Where:* staging, after the download and before `set_converted` writes the version, on the spooled file (never loaded into memory). Server and devices never scan or call out; air-gapped sites scan on the connected staging side and the result travels with the package in the signed bundle.
- *ClamAV:* staging streams the file to a `clamd` (`INSTREAM` over a Unix socket or TCP, address in the settings), with the file size within clamd's `StreamMaxLength`. Archives are scanned by clamd itself (zip, cab, MSI, .deb); a "heuristic" or "limits exceeded" answer counts as not clean. The MDM image doesn't ship ClamAV (the image stays one container + PostgreSQL); a compose profile `scan` adds the official `clamav/clamav` container next to staging, and its `freshclam` keeps signatures current on the connected side (offline sites import signature updates like other content).
- *ClamAV on or off by default* (owner, 1 Dec 2026: "depends on the size of the integration"): the code in staging is small (a socket client, a few hundred lines), but clamd itself is not light: it holds the whole signature set in memory, about 1–1.5 GB of RAM (briefly about twice that while it reloads new signatures, unless concurrent reload is turned off), plus a few hundred MB of disk for the image and signature database, and it needs `freshclam` to reach the internet. So scanning stays **off by default**; the `scan` compose profile and the console's Settings page turn it on in one step, and the first-run setup offers it on connected staging hosts with at least 4 GB of free memory. These figures are estimates to check on the lab before the spec is approved.
- *Public and private feeds* (owner, 1 Dec 2026): every feed is classified `public` or `private` (`app_feeds.visibility`), which decides what may leave the site. The default comes from the feed: `private` when it has a credential, when its host is an intranet name or resolves to a private, loopback or link-local address (RFC 1918, RFC 4193, the `mdm_feeds::net` lab and private-address checks), or when it is a lab feed; otherwise `public` (Chocolatey community, nuget.org, winget community, Debian/Ubuntu mirrors, f-droid.org). An admin can mark a public-looking feed private; marking a feed public that has a credential or a private address needs an Owner and is audited.
- *VirusTotal:* the API key is a secret setting (`scan.virustotal_api_key`, Owner), sealed to the feed-credential key like the proxy password, with two values during a change (rule 2) and a rotation entry in the key inventory. Rate limits (4 requests a minute on a free key) queue scans instead of failing them. VirusTotal is reached through staging's network rules and proxy (`mdm_feeds::net`). What staging sends depends on the feed:
  - *every feed:* a hash lookup (SHA-256 of the file, `GET /api/v3/files/{sha256}`); only the hash leaves the site. The verdict counts as detected at or above a configurable number of engines (default 3; 1 for engines the admin lists as trusted).
  - *public feeds only:* when VirusTotal has no record of the hash, staging submits the file's public download URL (`POST /api/v3/urls`, the URL the feed or manifest gave, never a URL carrying a credential or pointing at a private address), so VirusTotal fetches and scans the file itself; then it looks the hash up again. On by default for public feeds when a key is set.
  - *public feeds only, opt-in:* uploading the file (`POST /api/v3/files`, large-file upload URL above 32 MB) when neither the hash nor the URL gave a verdict. Off by default (an upload shares the file with VirusTotal's customers).
  - *private feeds:* hash lookup only; never a URL submission or an upload, whatever the switches say. A private package whose hash VirusTotal doesn't know is `unknown`, which `scan.require_result` treats like `pending` (review) unless the admin accepts ClamAV's verdict alone for private feeds.
- *Results:* per upstream version and file: scanner, engine and signature versions, verdict (`clean`, `detected` with names, `unknown` (VirusTotal has no record), `error`, `pending`), time, and a link to the VirusTotal report. Stored insert-only, audited (`app_update.scanned`), shown on the version row of the App updates page and in the approval dialog, and counted on the dashboard.
- *Policy (settings, per tracked app or feed override):* `scan.mode` `off` (default), `warn` (a detection is a review note; approval still possible) or `block` (a detection rejects the version, audited; no override except by an Owner with a reason). `scan.require_result`: automatic approval waits until every configured scanner answered (`pending`/`error`/`unknown` hold it in review); a manual approval of an unscanned version needs a reason. A rescan happens before automatic approval when the last scan is older than `scan.max_age_hours` (default 24, so signatures that arrived during the quarantine count), and on demand from the console. A version approved earlier and detected on a later rescan halts rollout and asks for a rollback (the same path as a pulled version).
- *Older agents:* nothing changes on devices; the scan only decides whether a version is approved. Contracts unchanged.
- *Tests:* a mock clamd (INSTREAM protocol) and a mock VirusTotal API with the EICAR test file; block, warn, rate limit, key rotation and the air-gapped bundle path.
- *Spec* (approved by the owner 3 Dec 2026 with all five decisions below as recommended). Contracts and devices are unchanged; everything is staging, `mdm-api`, one migration and the console.
  - **Settings** (`mdm_db::settings::REGISTRY`, category `scan`): `scan.mode` `off` (default) \| `warn` \| `block` (Admin); `scan.clamd` address `unix:/run/clamav/clamd.sock` or `tcp://host:3310`, empty = ClamAV off (Owner, locked by `MDM_CLAMD` when set); `scan.clamd_max_mb` (default 100, at most clamd's `StreamMaxLength`; a larger file is `error: too_large`, never "clean"); `scan.virustotal_api_key` (Secret, Owner, sealed to the feed key and copied to staging like `network.proxy_password`; two values during a change: `scan.virustotal_api_key_next`); `scan.virustotal_threshold` (engines that must detect, default 3), `scan.virustotal_trusted_engines` (list; one of them is enough); `scan.virustotal_submit_url` (default on, public feeds only), `scan.virustotal_upload` (default off, public feeds only, Owner); `scan.virustotal_per_minute` (default 4); `scan.require_result` (default on); `scan.private_clamav_only` (default off: a private package VirusTotal doesn't know waits for review); `scan.max_age_hours` (default 24). Per tracked app `app_sources.scan_mode` (null = the setting) and per feed `app_feeds.visibility` `public` \| `private` (default computed as above; making a feed `public` that has a credential or a private address needs `setting.edit_security` and is audited `app_feed.visibility`).
  - **Migration** (next free number, expand only): `app_feeds.visibility text` (null = computed), `app_sources.scan_mode text`, insert-only `package_scans (tenant_id, id, version_id → app_upstream_versions, sha256, scanner clamav|virustotal, engine_version, signature_version, verdict clean|detected|unknown|error|pending, names text[], detections int, engines int, report_url, detail, scanned_at)`; `mdm_staging` gets `INSERT` on it (`mdm_db::roles`). No new `app_upstream_versions.status` value: a detection under `block` sets `rejected` with `status_reason` `malware: <names>`; under `warn`, and a missing result under `require_result`, add a `review` note (the existing `needs_review` path).
  - **When staging scans:** after `fetch::download_to` and the existing signature and hash checks, before `set_converted`, on the spooled file (streamed to clamd in 64 KiB `INSTREAM` chunks; VirusTotal gets only the SHA-256, the public URL or an upload as allowed). Again before automatic approval when the newest result is older than `scan.max_age_hours`, and on request: `POST /api/v1/app-updates/versions/{id}/rescan` (`app.feed.manage`, `202`, picked up by staging through `feed_lookups`-style queue rows). Windows update files and drivers are out of scope for v1 (they come signed by Microsoft and are checked by Authenticode).
  - **Failure cases:** clamd unreachable, timeout (60 s per file) or `limits exceeded` → `error` (never clean); VirusTotal `429` → `pending`, retried in order within the per-minute budget; `401`/`403` → `error: key`, console warning, the `_next` key tried once; VirusTotal down → `pending`, retried with backoff up to a day, then `error`. Under `require_result`, `pending`, `error` and `unknown` hold automatic approval; a manual approval of such a version needs a reason (audited). Under `block` a detection can only be approved by an Owner with a reason (`app_update.approved_despite_detection`). A version approved earlier and detected on a rescan halts the app's rollouts (same path as a withdrawn version) and is audited `app_update.detected_after_approval`.
  - **API and console:** `GET /api/v1/app-updates/versions/{id}/scans` (`app.view`), `scan` summary (`verdict`, `names`, `scanned_at`, `report_url`) on every version in the App updates lists, a **Scan** column and filter there, the verdict in the approval dialog, settings on the Settings page (generated), `mydmctl apps scans <source> <version>` and `rescan`. Air-gapped bundles carry the `package_scans` rows of their versions, signed with the bundle.
  - **Sizing:** `console/src/sizing.ts` `FEATURES` gets `clamav` (about 1.5 GB memory, 3 GB while signatures reload, 400 MB disk; numbers to measure on the lab before the build ends) and the `scan` compose profile with `clamav/clamav:<pinned digest>`.
  - **Older agents and servers:** devices see no change. An older `mdm-staging` beside a newer `mdm-api` leaves versions unscanned: under `require_result` they wait for review, so mixed versions never approve something unscanned.
  - **Decisions (owner, 3 Dec 2026: all as recommended):** (1) ClamAV off by default, turned on with the `scan` compose profile (recommended, as planned); (2) VirusTotal URL submission on by default for public feeds when a key is set (recommended), upload off; (3) `scan.mode` default `off` until an admin picks `warn` or `block` (recommended), or `warn` once a scanner is configured; (4) v1 scans app packages only, not Windows update and driver files (recommended); (5) detections rename nothing on disk: a rejected version's file stays in the content store until the nightly cleanup (recommended), or is deleted at once.

**Package browser and apt repositories** (owner, 30 Nov 2026; branch `feature/package-browser`): a console page that lists what the feeds offer and the Windows Update products of the imported catalog, with an allow-list box (name suggestions, several picks from several feeds) that tracks the picked packages as tracked apps (quarantine, approval and blocklist unchanged), and list import from any feed.
- *apt feeds* (`FeedKind::Apt`, `mdm_feeds::apt`): one repository suite per feed (base URL, suite, components, architecture), HTTPS only like every feed. Integrity never rests on TLS: `InRelease` (or `Release` + `Release.gpg`) must carry a valid OpenPGP signature from the armored keys in `options.signed_by` (primary keys and subkeys; `pgp` crate), an expired `Valid-Until` is refused, each `Packages` index (`.xz`, `.gz` or plain, size-capped) must match the SHA-256 in the signed `Release`, and each `.deb` the SHA-256 in the index. `options.trusted` reads an unsigned repository and puts every version in review. A changed key counts as a readdressed feed (its apps halt).
- Staging reads each enabled apt feed's index at the feed's poll interval or on request (`feed_indexes.requested_at`), keeps it in memory between rounds, and writes the newest version of each package to `feed_packages` (migration `20261130000102`) only when the signed `Release` changed, so the server browses and suggests without reaching the internet. apt has no per-package publish date: quarantine counts from staging's first sighting.
- A tracked apt package converts to `desktop.applications@1` with `format` `deb`, `package_name` and `version` (read from the `.deb` by `mdm-pkginfo`); the agent already installs a local `.deb` with `apt-get install` (dependencies from the device's own repositories). No agent, contract or setting schema change; older agents treat it like any `.deb` setting.
- Other feeds are browsed through staging's lookups (`feed_lookups.feed_id`, `skip`; NuGet v2 `Search()` with `IsLatestVersion`, 40 per page; NuGet v3 `skip`; winget answers searches only).
- Windows Update products: `GET /api/v1/os-updates/products` (branch `feature/wsus-products`, on top of `feature/wsus-approvals`) from the imported catalog; the console tab appears only when the server has it.
- *rpm feeds* (`FeedKind::Rpm`, `mdm_feeds::rpm`; branch `feature/feed-search-cache`, 1 Dec 2026): one yum/dnf repository per feed, as a `.repo` file's `baseurl` names it (the folder holding `repodata/`), for one architecture plus `noarch` (`options.architecture`, default `x86_64`). `repodata/repomd.xml` must carry a valid detached signature (`repomd.xml.asc`) from the armored keys in `options.signed_by` (the repository's `gpgkey`); `repomd.xml` gives the checksum (SHA-256 or SHA-512) of the `primary` metadata (`.gz`, `.xz` or `.zst`, size-capped, read streaming with quick-xml), and `primary` the SHA-256 of each `.rpm`. Distributions that sign only their packages (`repo_gpgcheck=0`, e.g. Fedora and EPEL; Rocky, Alma and Microsoft's repositories do sign `repomd.xml`) set `options.package_signatures` (branch `feature/rpm-feeds`, 2 Dec 2026): `repomd.xml` may then be unsigned, and staging accepts a downloaded `.rpm` only when its signature header holds an OpenPGP signature (tags 267/268, or rpm 6's 278) over the main header from a key in `signed_by`, and the payload digest in that signed header (`PAYLOADDIGEST`, SHA-256 or SHA-512) matches the rest of the file (`mdm_feeds::rpm::verify_package`, streamed; packages from rpm older than 4.14 have no payload digest and are refused). A failure puts the version in review with the reason. The index itself is then only as trustworthy as TLS (it decides which versions exist, not what gets installed). Without either, a repository is read only with `options.trusted`, and every version then needs review. Versions compare epoch first. A tracked package converts to `desktop.applications@1` with `format` `rpm`, `package_name` and `version` (read from the `.rpm` header by `mdm-pkginfo`); the agent installs a local `.rpm` with `dnf`, `yum` (EL7, Amazon Linux 2) or `zypper` (SUSE; `--allow-unsigned-rpm`, so a package signed by an unknown key is still refused), bare `rpm -U` only without any of them, so dependencies come from the device's repositories; no contract or schema change. `dnf list installed` output can be pasted into **Import a list of packages** (the `.arch` suffix is dropped). Staging keeps the index in memory like apt's and writes `feed_packages` only when `repomd.xml` changed.
- *Alpine feeds* (`FeedKind::Alpine`, `mdm_feeds::alpine` and `mdm_feeds::adb`; branch `feature/apk-feeds`, 2 Dec 2026; owner asked for apk support, OpenWrt devices not needed): one Alpine repository per feed as a line of `/etc/apk/repositories` names it (e.g. `https://dl-cdn.alpinelinux.org/alpine/v3.23/main`), for one architecture plus `noarch` (`options.architecture`, default `x86_64`). Two index formats: **v2** `<url>/<arch>/APKINDEX.tar.gz` (every Alpine release, including 3.23 with apk-tools 3): two gzip members, a signature (`.SIGN.RSA`, `.SIGN.RSA256` or `.SIGN.RSA512` + key name: RSA PKCS#1 v1.5 over the second member's compressed bytes with SHA-1, SHA-256 or SHA-512) and the index (`K:value` records); **v3** `packages.adb` (apk-tools 3's ADB format, `options.index: "v3"`, or a URL ending in `.adb`): an ADB signed with the same RSA keys (SHA-512 over schema, signature header and the ADB's own digest), read without apk-tools. `options.signed_by` holds the repository's PEM public keys (the `.rsa.pub` files of `/etc/apk/keys`); `options.trusted` reads an unsigned index and puts every version in review. A downloaded `.apk` is checked before it is kept (`alpine::verify_package`): a v2 package's control member must have the index's SHA-1 (`C:Q1…`), carry the SHA-256 of its data member (`datahash`, checked) and be signed by a configured key (otherwise a review note, since SHA-1 alone is not enough to approve on); a v3 package's ADB must have the index's SHA-256 and every file the digest the ADB lists. Presets: Alpine 3.22, 3.23 and edge, `main` and `community`, with Alpine's x86_64, aarch64 and x86 keys (pinned by SPKI SHA-256 in `mdm_feeds::presets::KEYS`). Search, package browser, offline cache (`feed_packages`), quarantine, approval and rollout work as for apt and rpm.
- A tracked Alpine package converts to the new setting type `linux.apk_package@1` (`name`, `action` install/remove, `package_name`, `version`, `uninstall_on_removal`, `mdm.sha256`/`size`/`app_id`/`architectures`), not to a new `format` of `desktop.applications@1`: an older agent reports an unknown setting type `unsupported`, whereas an unknown format would be `failed` (AGENTS.md rule 5). The agent installs it with `apk add` (dependencies from the device's own repositories; a package signed by a key the device doesn't hold is retried with `--allow-untrusted`, since its SHA-256 came in the signed policy), detects it with `apk info -e -v` and removes it with `apk del`; Linux devices without `apk` report `unsupported`. Rollout rewrites it like the other app types (`ROLLOUT_TYPES`); **Add to a policy** offers only *install* for Alpine packages. Not done: OpenWrt devices (procd, MIPS builds: not wanted), an app store type for Alpine packages, uploading a `.apk` by hand under Apps.
- *Offline search cache* (owner, 1 Dec 2026; branch `feature/feed-search-cache`): the package browser and the allow-list box search only what the server holds, so feeds without an index are copied too. Staging copies the catalog of Chocolatey/NuGet v2 feeds (`Packages()?$filter=IsLatestVersion` with `$select`, every page through `rel="next"`, 1.5 s between pages, about 260 pages for the community repository) and of the winget community repository (the winget client's own source index, `https://cdn.winget.microsoft.com/cache/source2.msix`, about 4 MB, `Public/index.db` read by a small pure-Rust SQLite reader `mdm_feeds::sqlite`: ids, names, monikers, tags, newest versions; no GitHub API calls, so no rate limit; a fork needs `options.index_url`) into `feed_packages` (`keywords` column for tags and monikers, migration `20261201000070`). Metadata only, never packages: a few MB in PostgreSQL. A separate staging task checks every minute and reads a catalog when `updates.catalog_refresh_hours` (default 24) passed or an admin asked (**Read the index now**); `updates.catalog_cache` (default on) turns it off. Unchanged catalogs (same SHA-256) are not rewritten; a catalog over 100,000 packages (nuget.org) is refused and the feed keeps live search. A cached catalog only finds packages: versions, installers and their hashes still come from the feed when an app is tracked, so the catalog needs no signature (`feed_indexes.signed` false). NuGet v3 and private winget REST sources keep live search.
- Matching (`mdm_db::feed_packages::search`, `suggest`): `pg_trgm` GIN index on `lower(package_id || name || keywords)`; every word of the query as a substring of the id, name, keywords or summary, or the whole query (3+ characters) as a near miss (`<%`, word similarity 0.6), ranked exact, prefix, substring, summary, near miss. So "zip" finds 7-Zip and NanaZip, "nanzip" still finds NanaZip, and "archiver" finds them by tag, on every cached feed (apt, rpm and F-Droid too).
- *Feed presets* (owner, 1 Dec 2026; branch `feature/feed-search-cache`): `schema/feeds/presets.json` with the publishers' keys in `schema/feeds/keys/` (embedded by `mdm_feeds::presets`, fingerprints pinned in code and listed in `schema/feeds/README.md`): Chocolatey, winget, Debian 11/12/13 and Ubuntu 22.04/24.04 with their updates and security suites, Rocky 8/9, Alma 9, EPEL 9 and 10, Fedora 44 and 45 with their updates (package signatures checked, `package_signatures`), Microsoft (Debian, Ubuntu, RHEL), Visual Studio Code, Docker, Google Chrome (apt and rpm), F-Droid. `GET /api/v1/app-feeds/presets` (`app.view`) serves them with `signed_by` filled in; the console's add-feed form has **Start from a preset**. Picking one only fills the form; the admin adds the feed. One architecture per feed (amd64/x86_64 by default) keeps the stored lists small. The keys are trust anchors: changing one needs the owner's review.
- Not yet: zypper (SUSE) repositories as feeds (their `repomd.xml` works as an rpm feed where it is signed; SUSE's `content` file and `media.1` are not read), apt `by-hash` and `Acquire-By-Hash`, a mirror of an apt or rpm repository's dependencies for offline sites, several architectures in one feed (add the repository once per architecture), opkg/apk (OpenWrt) feeds and `.ipk` installs. Google Play and F-Droid: see below.

**App catalog import from Google Play and F-Droid** (owner, 1 Dec 2026; branch `feature/android-app-sources`; spec waiting for the owner's approval, built on the most likely reading): Android apps in the package browser, through the same tracked-app, quarantine, approval and rollout path as the desktop feeds.
- *F-Droid feeds* (`FeedKind::Fdroid`, `mdm_feeds::fdroid`): any repository made with fdroidserver (f-droid.org, IzzyOnDroid, a company's own), read from its index v2. Integrity never rests on TLS: `entry.jar` must be signed (JAR v1 signature, one RSA signer of at least 2048 bits, SHA-256 or stronger; `mdm_feeds::jar`) by the certificate whose SHA-256 the admin configured (`options.fingerprint`; the console fills in f-droid.org's `43238D51…C9CCAB`). `entry.json` inside names the SHA-256 of `index-v2.json`; the index names the SHA-256 and signing certificate of every APK. An index older than the one read before is refused (stale mirror or replay). Staging reads the index like an apt index (poll interval or **Read the index now**; only `entry.jar` while it is unchanged) and stores the newest version of each app in `feed_packages`, now with the app's `name` (migration `20261201000040`), so the browser lists and searches F-Droid by app name without reaching the internet.
- Versions are F-Droid's version names; ABI splits (one APK per ABI under one version name, 579 apps on f-droid.org) are one version, and staging picks the APK by the tracked app's `prefs.abis` (default arm64-v8a, armeabi-v7a, x86_64, x86; a universal APK always first). Release channels (Beta) count as pre-release. `KnownVuln` and a signer other than the app's `preferredSigner` put a version in review; other anti-features (Ads, Tracking, NonFreeNet…) are shown, not blocking. A signer different from the last approved version's also puts it in review.
- Conversion: staging downloads the APK (size-capped, SHA-256 from the signed index), then `mdm-apk` reads package name, version code and signer from the file; any mismatch with the index is a review note. The result is an `android.applications@1` value (`packageName`, `installType` `FORCE_INSTALLED`, `mdm.versionCode`, `sha256`, `size`, `signingCertSha256`, `app_id`). `android.applications@1` joins the rollout types: a rollout replaces only the `mdm` APK fields and keeps the admin's install type, permissions and managed configuration. Devices install from the content store as for uploaded APKs, so no agent change and older agents work unchanged.
- *Google Play* (`POST|GET /api/v1/apps/play`, `mdm-api/src/play.rs`): Google offers no public catalog API, and copying Play APKs isn't allowed, so the server never contacts Google Play. Admins paste package names or Play links (`play.google.com/store/apps/details?id=…`, `market://details?id=…`); each becomes a catalog app (`apps.identifier` `play:<package>`, audited `app.play_added`) with a suggested policy value. Name and icon are the admin's; listing metadata is not scraped.
- New setting type `android.play_app@1` (rule 5: a new type rather than an `android.applications@1` without an APK, which older agents would report `failed`): `packageName`, `installType` `AVAILABLE` / `FORCE_INSTALLED` / `BLOCKED`, `minimumVersionCode`, `defaultPermissionPolicy`, `managedConfiguration`, `mdm.name`, `mdm.signingCertSha256`, `mdm.uninstallBlocked`; `x-amapi` `applications[]`. Offline mode (`PlayApps.java`): the Play Store installs, the agent only asks: a required app that is missing (or older than `minimumVersionCode`) raises a notification at most once a day that opens its Play Store page, and stays `pending`; offered apps show in the app store screen with an **Install** button that opens Google Play; blocked apps are removed like any blocked app; an installed copy from another signer is `failed`; without the Play Store the setting is `unsupported`. AMAPI mode (phase 13): managed Google Play installs it silently, and the console can embed the managed Google Play iframe for searching once `mdm-amapi` binds an enterprise.
- Not yet: the managed Google Play iframe and AMAPI translation (phase 13), F-Droid repository mirrors (`mirrors[]`), index diffs, per-device ABI choice (today one ABI per tracked app), F-Droid icons other than the app icon, a lab run of an F-Droid app on the emulator.

**Lifecycle of an upstream version:**

1. **Discovered:** staging lists the package's versions on every poll. A new version is recorded with `first_seen_at` (staging's clock) and `published_at` (the feed's `Published` date for NuGet feeds, the merge time of the manifest for winget; none for REST sources).
2. **Quarantined:** staging fetches and converts the version straight away (installer download, checksum check, Chocolatey script parsing, product code and silent switches), so a version that can't be converted is flagged early. Nothing reaches devices yet.
3. **Ready:** the quarantine has passed. It counts from `published_at` when the feed is trusted for dates and reports one, otherwise from `first_seen_at`. Whatever the feed says, staging must itself have watched the version for at least `min_watch_hours` (default 24) before it is ready, so a back-dated publish time can't skip the re-checks; the exception is the versions already on the feed when the app was first tracked (the baseline), which only need the date check.
4. **Approved:** automatically (tracked app or group in `automatic` mode, audited with the actor `system:app-updates` and the rule that allowed it) or by an admin with `app.update.approve`, who may approve a version early (audited with a reason) or reject it. Approval never skips the checks in step 2.
5. **Rolled out:** see below.

A version is **withdrawn**, and never approved automatically, when it disappears from the feed or is unlisted during quarantine, or when the Chocolatey community repository no longer shows it as moderation-approved. It goes to **needs review** (manual approval only) when it can't be converted to a single silent installer, the feed gives no SHA-256 or SHA-512 for an installer (MD5 and SHA-1 aren't enough on their own), a checksum doesn't match, the installer type changes between versions, the install script changed since the last approved version beyond version numbers and checksums, the installer now downloads from a different host, or, once Authenticode checks land on staging, the installer's signer differs from the previous approved version. If a version that was already approved is later withdrawn upstream, rollout of that app stops for every group still waiting, the console and an alert say so, and admins can roll groups back to the previous approved version in one action; the MDM doesn't downgrade on its own, because installers don't always downgrade cleanly.

**Rollout through policies:** a tracked app is placed in a policy as an ordinary `desktop.applications@1` setting whose `mdm.app_id` names the tracked app. For each device group, the target version is the newest approved version that is older than the group's extra delay, unless the group pins one. When a group's target differs from what its assigned policy version holds, `mdm-api` publishes a new version of that policy based on the one the group is on, with only that setting changed (version, package hash, product code, silent switches), assigns it to the groups whose target it is, and signs new group manifests. Groups in `manual` mode show "update available" and move when an admin clicks **Roll out**. Because the rollout only changes the values of a setting type every Windows and Linux agent already supports, devices on older agents stay compliant and need nothing new. Packages that keep an install script need a new setting type (`desktop.script_package@1`, later); older agents report it `unsupported` rather than failing. Script steps after the install call (PATH shims, file associations, messages) and checks before it (running programs, helper scripts) are left out of the conversion and listed for the admin, since devices never get Chocolatey's helpers; a step that changes the install arguments sends the version to review.

**Detecting EXE installs:** the agent compares the version Windows lists under Apps and features with the setting's version, so an EXE needs the right installed name and version. Staging takes them from the source (winget `AppsAndFeaturesEntries`), else the installer's version resource, else the package version, and a version whose installed name is only a guess goes to review. Admins can set the installed name and where the version comes from once per tracked app, after checking one device.

**Air-gapped sites:** the bundle carries each upstream version with its `published_at` and `first_seen_at`, and the server applies the same quarantine from those dates. A withdrawal only arrives with the next bundle, so the quarantine at such sites should be longer than the interval between bundles.

**App and update management in the console (spec approved by the owner, 30 Nov 2026):**

One page, **Apps & updates**, lists everything that can be installed on devices from one catalog, with the same approval model for third-party apps and Microsoft updates. It builds on the upstream app updates above and on the Windows update catalog (`mdm-wsus`), and feeds the WSUS endpoint (`mdm-updates`), which owns no approvals of its own.

*What the list holds (one row per version):*

| Kind | Where it comes from |
| --- | --- |
| App version | Tracked apps (Chocolatey, NuGet, winget, apt, F-Droid), manual uploads (MSI, EXE, .deb, .rpm, APK), Google Play apps by package name (`android.play_app@1`), later plain URLs (catalog import, `TODO.md` §3) |
| Windows update | The offline catalog (`wsusscn2.cab`) now, the full Microsoft Update metadata later (phase 14): security, critical, cumulative, definition, driver, feature and optional updates, with KB, severity, products and supersedence |

*Filters* (combinable, kept in the URL so a filtered view can be bookmarked): status (unapproved: in quarantine, ready, needs review; approved; rejected; withdrawn; superseded), kind (apps, system updates, security updates only), platform, architecture (x64, x86, arm64, neutral), pinned (any group pinned to it), source (feed, upload, Microsoft), product or app, severity and classification for updates, delivery route, required or optional, and free text. Lists page with 10/25/50/100 rows and sort by release date, name or status.

*Actions:* approve or reject (one or many), approve for chosen rings or groups only, set **required** (installed by the deadline) or **optional** (offered: the user installs it from the company portal or from Windows Update's optional updates), pin or unpin a group, roll out or back, and see per version which groups have it, are waiting or pinned elsewhere.

*Automatic sync:* staging fetches the catalog on a schedule (feeds as today; Microsoft's catalog monthly plus out-of-band), and new items appear as unapproved.

*Automatic approval rules* (`approval_rules`, evaluated by the engine, each decision audited with its rule):

- per tracked app (as today), or **based on past approvals**: approve a new version automatically once the app (or the update's product and classification) has had at least *N* versions approved by a person with none rejected or withdrawn, after the quarantine;
- for Windows updates by classification and severity (e.g. security and critical after 3 days; definition updates at once; drivers and feature updates never automatically), and approve automatically any update that supersedes one already approved for the same products;
- a rule can target rings: e.g. auto-approve to the pilot ring, the rest follows after *N* days unless someone rejects.

*Delivery route per item and group:* `auto` (default: WSUS channel where the item can go through it and the group uses it, otherwise the agent), `wsus` or `agent`. Optional items go through WSUS as optional updates (they show under Windows Update's optional updates) or through the agent as available apps in the company portal. Route and required/optional are stored with the approval, which `mdm-updates` reads (`wsus::offers`) and the agent receives in signed policy (`desktop.applications@1`, `windows.updates@1`), so the WSUS channel and the agent never disagree.

*Compatibility:* new tables and endpoints only; devices see only the existing setting types, and an older agent ignores optional items it can't show (no store) instead of failing.

*Permissions:* viewing needs `app.view`; approving `app.update.approve` (early or despite review, `policy.publish`); rules `app.feed.manage`; delivery to groups `policy.publish` + `group.assign` within scope, as for app updates.

**Installed apps linked to feed packages (spec approved by the owner 30 Nov 2026; on main since 30 Nov 2026, from `feature/app-discovery`):**

- *Find:* the console's installed-apps view (agents' `apps` inventory section, already collected from every agent version) shows per Windows/Linux app whether it is tracked, the newest approved version and how many devices run an older one, and filters to apps not tracked yet.
- *Search:* `POST /api/v1/installed-apps/lookups` queues a search (`feed_lookups`); only staging reaches the feeds, so it answers in the background, woken by `NOTIFY mdm_feed_lookup` (or on its tick). It searches every enabled feed for the installed name without versions and architectures (also without a leading publisher word), tries likely winget ids (`Publisher.App`; the community repository has no name search), and ranks packages by name, id and publisher (`mdm_feeds::matching`; portable and deprecated packages lower). At most 20 searches wait per tenant (`429`); finished ones are kept a day. Offline servers type the package ID.
- *Link:* `POST /api/v1/installed-apps/links` links an installed app (platform + `app_key`) to a tracked app, tracking the package first with the default approval and quarantine (`updates.*` settings) when it isn't tracked on that feed yet (`app_inventory_links`). One installed entry links once; several entries (x86, x64) may share a tracked app. Unlinking keeps the tracked app. Searching and linking need `app.feed.manage` and an unscoped caller; reading needs `app.view`, and device counts follow the caller's scope. Audited (`feed_lookup.request`, `installed_app.link`, `installed_app.unlink`).
- *Upgrade (approved by the owner 30 Nov 2026):* through the existing rollout, with the app in a policy as `desktop.applications@1` (every device of the group), `desktop.store_app@1` (app store) or the new `desktop.app_upgrade@1`: the same package fields plus `detect` (`display_names` with `match` prefix/exact on Windows, since MSI product codes change per version; `package_name` on Linux). The agent installs the package only where an older version is installed (numeric version compare, epoch ignored), never fresh, never over a newer or unknown version, and never uninstalls when the setting goes. Older agents report the type `unsupported` (compliant) and their copies just aren't upgraded. `POST /api/v1/app-updates/sources/{id}/add-to-policy` (`policy_id`, `mode` install/upgrade/store; `policy.publish`) publishes the policy's next version with the newest approved package, detect names taken from the linked installed apps; the rollout engine then moves it like the other two types.
- *Details:* a tracked app's catalog entry takes the newest version's description (nuspec summary or description, winget `ShortDescription`) and icon (nuspec `<icon>` file in the package or `iconUrl`, winget `Icons`). Staging stores the icon in the content store (PNG, JPEG, GIF, WebP or ICO by their first bytes, at most 256 KB; never SVG), fetches a linked icon like any feed-supplied link (public addresses only) and again only when the feed names another; apps tracked earlier are filled once on their next check. `app_sources.sync_details` (on by default) keeps an admin's own text when off. `GET /api/v1/apps/{id}/icon` serves it with `nosniff` and `default-src 'none'`; the console fetches it with the session token. Audited as `app.details_synced`. Migration `20261130000077`.
- *Bulk import and blocklist (owner, 30 Nov 2026):* `POST /api/v1/app-updates/sources/import` (`feed_id`, `text`: one id per line, up to 200, `#` comments; `track`: fields of each new tracked app) answers per line `added`, `exists`, `blocked` (with the pattern) or `invalid`, and wakes staging (`NOTIFY mdm_feed_lookup` also runs a feed round), so new packages are checked within seconds; one the feed lacks shows its error on the tracked app. Imported apps are named after the package title when staging first reads it. `package_blocklist` (migration `20261130000078`): ids or `*` patterns, per feed or all, with a reason; `create_source` refuses a match (so single tracking, linking and import all do), search results mark it `blocked`; adding a block reports packages already tracked but leaves them. `GET|POST /api/v1/app-updates/blocklist`, `DELETE …/{id}`; writes need `app.feed.manage`, unscoped; audited (`package_block.add`, `package_block.remove`, `app_source.import`).
- *Pause and roll back (owner, 30 Nov 2026):* `POST /api/v1/app-updates/sources/{id}/pause` (`reason`) halts automatic approval and rollout of the app for every group (the existing halt, now also by hand), `…/resume` lifts it. `POST …/versions/{version}/rollback` (`reason`, `pause` default true) moves every group on that approved version to the newest approved version older than it through the normal rollout (signed policy versions, `group.assign` within scope), marks it `rejected` ("rolled back by …") so the engine never returns to it, and pauses; groups with no older approved version stay and are listed. All three need `app.update.approve` and an unscoped caller; audited (`app_update.pause`, `app_update.resume`, `app_update.rollback`). The source page reports `installed` (devices per version, from linked installed apps, scoped). Windows updates: `update_approvals.action` gains `uninstall` (migration `20261130000079`) for the WSUS endpoint to offer removal; older readers ignore it.
- *Older agents:* nothing new on devices; apps come from the inventory every agent already sends.

**Internet access through a proxy (spec):**

Only staging (and the optional `mdm-amapi`) reach the internet, and many sites allow that only through a proxy.

- Global settings `network.proxy_url`, `network.no_proxy`, `network.proxy_username` and `network.proxy_password` (Settings page, Owner only), which `MDM_PROXY` and friends override; the password is sealed under the KEK like every secret setting and, in the same transaction, sealed again to the feed-credential key for staging (`staging_secrets`). Formerly only `MDM_PROXY` (`http://host:port` or `https://host:port`) on staging, and `MDM_NO_PROXY` (hosts, `.domains` and CIDRs reached directly, e.g. a company NuGet feed). Per feed, `options.proxy` overrides it: `none` to go direct, or another proxy URL. Environment variables such as `HTTP_PROXY` are never picked up implicitly. PAC files aren't supported.
- Proxy credentials (basic auth) come from the settings above, or `MDM_PROXY_USER` and `MDM_PROXY_PASSWORD` on staging; never in the URL or the logs. New app sources take their approval mode, quarantine and watch time from `updates.*`. They go only to the default proxy, never to a per-feed proxy. Changing them is a staging restart.
- TLS stays end to end through `CONNECT`; the proxy can't read or change content, and checksums and signatures are checked as before. A proxy that intercepts TLS needs its CA added to staging's trust store explicitly (`MDM_PROXY_CA`), never by turning verification off.
- The public-address rule for feed-supplied links still applies: with a proxy the name is resolved by staging first and refused if it points inside, before the request goes to the proxy.
- The console shows the proxy setting per feed and the last connection error.
- `mdm-amapi`, the other process allowed out, will take the same settings when it is built.

**Settings:** feed poll interval (per feed, default 6 h), quarantine days (per tracked app, default 7, 0–90), minimum watch time (default 24 h), approval mode (per tracked app and per group), group extra delay (0–90 days), number of upstream versions kept per app (default 20).

**Security:**

- Only `mdm-staging` talks to feeds. Its network rules: `https://` only (plain HTTP only for a lab feed on the loopback address, judged on the parsed host); no user names or passwords in URLs; the feed credential goes only to the configured host and port (plus the GitHub API host for `winget_github`), on requests that follow redirects only to that same host and port; a redirect elsewhere (a package CDN) and every link the feed hands out (package downloads, registration pages, installers) are fetched without the credential and only from public addresses, names and IP literals alike, so a feed can't steer staging into the internal network; metadata responses are capped at 32 MB, manifests at 4 MB, and YAML anchors and aliases are refused. A `429` (or GitHub's `403` with no requests left) is waited out inside the request when it asks for at most 20 seconds, at most twice (`Retry-After`, else `X-RateLimit-Reset`); a longer or repeated limit is reported as `FeedError::RateLimited` and the version is tried again at a later check. With a GitHub token on a `winget_github` feed, manifests come through the API's contents endpoint (the token's limit) instead of `raw.githubusercontent.com`, which limits by address and answered `429` during conversions (1 Dec 2026).
- Feed credentials (API keys, a GitHub token for `winget_github`) are sealed (`vault_seal@1`) to an X25519 **feed-credential key**: `mdm-api` holds only its public half and can store a credential but never read one; only staging holds the private half, so staging never needs the server's KEK. Two values are tried during a change. A credential never follows a feed to another host: changing a feed's address (or its GitHub API address) drops the credential unless a new one is given in the same change.
- Changing a feed's address halts automatic approval and rollout of its tracked apps, withdraws the versions still waiting (they came from the old address) and records a fresh baseline; an admin checks the new feed and resumes.
- Permissions are split. Feeds and tracked apps, including the approval mode and quarantine, need `app.feed.manage` (Owner and Admin). Approving or rejecting versions needs `app.update.approve` (also App manager). Moving groups (group rules, **Roll out**, roll back) changes what devices install, so it needs `policy.publish` and `group.assign`, and every group must be in the caller's device-group scope. Automatic approval is an admin's standing decision recorded on the tracked app; automatic rollout follows group rules set by someone who may publish and assign. Every automatic step is audited with the rule that allowed it, and staging's own writes (versions seen, listing changes, conversions, content, credential re-seals) are audited as `system:staging`.
- The rollout signs policies with the online policy key exactly as a publish by an admin would.
- Feed-supplied MSI properties that apply transforms or patches, change the action or point at other locations (`TRANSFORMS`, `PATCH`, `ACTION`, UNC paths, URLs…) send a version to review.

**Manual import:** any MSI, MSP, MSIX or EXE (with silent switches and a detection rule) can be uploaded in the console or included in an air-gap bundle, as described under the app catalog above, and follows the same delivery routes.

**Microsoft apps:**

| App | Source | Delivery |
| --- | --- | --- |
| Microsoft 365 Apps (Click-to-Run) | Office Deployment Tool and the release channel's files, downloaded on staging into the content store | Agent runs the Office Deployment Tool against a local source on the edge cache; updates from the same local source on the approved build. Not available through WSUS |
| Office MSI editions (2016 and similar), Visual C++ runtimes, .NET, SQL Server and other products Microsoft publishes to Microsoft Update | Microsoft Update metadata (MS-WSUSSS on staging) | WSUS channel, or agent installs the same .msu/.msp/.cab files |
| Microsoft Edge | Edge enterprise MSI and its updates (published to Microsoft Update) | WSUS channel, or agent installs the MSI; Edge's own updater pointed at nothing, so versions stay under MDM control |
| Microsoft Teams, PowerToys, Visual Studio Code and other apps in winget | winget | Like any winget app |
| Defender definitions | Offline definition packages | WSUS channel or agent |

**Chocolatey stays invisible to devices and users:**

Chocolatey is only used on the staging side as a source. Devices and users only ever see ordinary apps under their own names.

1. **Convert on staging:** after internalizing, staging turns each package into a native MDM app package: the real installer (MSI, MSIX or EXE), its silent install and uninstall arguments, and detection rules (MSI product code, uninstall registry key or file version), read from the package's install script and metadata.
2. **Script fallback:** packages that do more than run one installer (unzip files, add shortcuts, set PATH or environment variables) keep their install script. The agent runs it with its own small PowerShell helper module that provides the common Chocolatey helper commands, from a temporary folder in the agent's data directory that is deleted afterwards. Chocolatey's helper module is Apache 2.0 licensed, so parts can be reused with attribution.
3. **Unconvertible packages** are flagged on staging for an admin to repackage or upload manually; they never reach devices.

**What this means on the device:**

- No `choco.exe`, no `C:\ProgramData\chocolatey` folder, and no Chocolatey entry in installed apps or in the PATH.
- Apps appear in Windows Settings and in the company portal under the vendor's name, icon and description; admins can edit these in the catalog.
- The company portal, notifications and agent logs never mention Chocolatey. The package source is visible only to admins in the console.
- Updates and uninstalls use the native installer's commands, or the package's uninstall script through the same helper module.

**App inventory:**

- The `inventory` plugin reports every installed app, managed or not. Sources: Windows uninstall registry keys plus Appx packages; dpkg or rpm on Linux; PackageManager on Android.
- The console matches installed versions to the catalog and shows, per app and per device: up to date, outdated, missing, or unmanaged.

**Updates and forced installs:**

| Action | Scope | What happens |
| --- | --- | --- |
| Update all outdated | Device, group or whole fleet | Every managed app with a newer approved version is updated in the next maintenance window |
| Update selected apps | Chosen apps × chosen devices or groups | Only those apps are updated |
| Force now | Any of the above | MQTT command; installs immediately, ignoring the window, optionally closing the running app after a warning |
| Pin version | App per group | Holds devices on a tested version until unpinned |
| Uninstall or block | App per group | Removes it and reinstalls nothing; Android can also hide or block the package |

App assignments are policy settings (`app` type), so they are versioned, rolled out by ring and can be rolled back to the previous app version.

**One place for apps and updates (owner, 30 Nov 2026):**

Apps and operating-system updates are managed together in one catalog view, from import to rollout. The build is in the upstream app updates work (`feature/app-upstream-updates`, `TODO.md`); this is the target it grows into.

- **Import:** upload (MSI, MSP, MSIX, EXE, .deb, .rpm, APK, metadata read from the file), Chocolatey and NuGet feeds, winget, a URL fetched on staging, Google Play listings (Android), web apps (see "Web apps as installable apps"), and Windows updates from the WSUS catalog and Microsoft Update metadata.
- **Automatic sync:** staging polls every source on a schedule (feeds and winget daily by default, the update catalog when Microsoft publishes it, every number a setting) and records each new version as *pending* with its release notes, script changes and file hashes. Nothing reaches a device without an approval.
- **Approval:** per app, publisher, source or update classification, one of three modes: *manual*; *automatic* after a safety delay (quarantine, default 3 days, matching `windows.updates@1` `defer_days`); or *automatic based on past approvals*: a new version of an item is approved after the safety delay when an admin approved its last N versions (default 3) without rejecting one, and none of them was rolled back or failed on more than a set share of devices in the pilot ring. A rejection, rollback or failure-rate breach switches that item back to manual until an admin re-enables it. Every automatic approval is signed and audited with the rule that made it, follows the rings (pilot first) and can be undone like a manual one.
- **List and filters:** one list of every catalog item and version, with filters for kind (apps, system updates, drivers, definitions), classification (security, critical, feature, update rollup, optional), severity, platform, source, approval state (pending, quarantined, approved, rejected, auto-approved), rollout state, required or optional, and devices affected (missing, installed, failed). Saved filters, paging (10/25/50/100), CSV export.
- **Delivery route:** per item and device, the WSUS channel or the agent (`windows_update_source`, "Distribution through the WSUS channel"); Linux and Android always through the agent. **Optional updates** are offered, never forced: through the WSUS channel they show as optional in Windows Update, through the agent they show in the company portal and the tray (and the Android store screen), and the user installs them when they choose. Required items keep the deadlines, maintenance windows and force-now actions in the table above.
- **Older agents:** new approval modes and filters live on the server; anything new sent to devices uses new setting types or optional fields (AGENTS.md §2 rule 5), so an older agent keeps installing what it understands and reports the rest `unsupported`.

**Allow lists and block lists:** allow-list mode lets only listed apps run; block-list mode stops only the listed ones; a training mode watches what runs and suggests a list, and audit mode reports what would be blocked. Full design: "Application allow and block lists (app control)" below.

**Internal app store (company portal):**

- **Windows and Linux:** a desktop app, built with WinUI 3 on Windows and natively per desktop environment on Linux (GTK for GNOME, Qt for KDE), running in the user's session alongside the agent's helper. Users browse, search and install available apps. Installs are carried out by the agent, so users never need admin rights.
- **Android:** a store screen inside the agent app; installs are silent through the device-owner agent. In kiosk mode the store is hidden unless the kiosk profile allows it.
- **Who sees what:** the store shows only apps assigned as available to the user's groups and the device's platform, including the user's OIDC groups.
- **Requests:** apps marked "needs approval" create a request; an admin approves in the console and the install is pushed by MQTT.
- **Offline:** the store reads the catalog from the server or edge cache, and installs come from the local content store.

## Application allow and block lists (app control)

(Owner, 2 Dec 2026; go-ahead to build the same day, branch `feature/app-control`, with the defaults under "Decisions" below. Security path: execution control, agent self-protection, new device endpoints and local-socket requests; the owner reviews it. **Built 2 Dec 2026** except: eBPF (fanotify is used), AppLocker (programs are ended as they start), Android usage-access training (installed apps only) and the Android status-screen card (Request approval is on the block notification), hash rules following feed versions, signed WDAC policies. Lab runs (2 Dec 2026, branch test server `server/deploy/lab-appctl-run.sh`): Windows 11 VM 13/13 (`server/deploy/lab-win-appctl-test.py`), Ubuntu 24.04 VM 13/13 (`lab-linux-appctl-test.py`), Android API 35 emulator 13/13 (`android/scripts/appctl-emulator-test.sh`). Contract §24, guide `docs/APP-CONTROL.md`.)

Admins decide per policy which programs may run on Windows, Linux and Android devices. A list is either an **allow list** (only listed apps run, everything else is blocked) or a **block list** (listed apps are blocked, everything else runs). Admins build lists by picking apps the fleet's inventory has already seen, so nobody types hashes or signer names by hand. A **training mode** watches what devices actually run for a while and proposes a list; **audit mode** then reports what the list would block; only after that does the admin switch to **enforce**. Admins (and, if the policy says so, the device's user) are told when a listed app is used or blocked.

### Lists, modes and where they live

- **App lists are server objects** (`app_lists`, versioned like policies: each change is a new immutable version with an author and a note). A list has a kind (`allow` or `block`), a platform (`windows`, `linux`, `android`) and entries. One list can be used by many policies; a policy names a list version or "latest approved".
- **The policy carries the list.** Two new setting types (rule 5: new types, not new values in existing ones):
  - `desktop.app_control@1` (Windows and Linux): `mode` (`off`, `train`, `audit`, `enforce`), `list_kind` (`allow` / `block`), `lists` (ids of app lists; the server fills `entries` at publish from the named list versions, the way `windows.admin_templates@1` fills `values`; server-filled fields are always overwritten, never trusted from the request), `training` (duration, what to record), `notify` (admin and user notification rules, below), `enforcement` per OS (Windows: `wdac` / `applocker` / `auto`; Linux: `ebpf` / `fanotify` / `packages_only` / `auto`), `exceptions_allowed` (users may ask for an exception), `always_allow` (extra entries that are never blocked, e.g. a line-of-business tool during roll-out).
  - `android.app_control@1`: the same `mode`, `list_kind`, `lists`, `notify`, plus `block_action` (`suspend`, `hide`, `uninstall`), `allow_install_sources` and the personal-side list for company-owned work-profile devices. `x-amapi`: block entries map to `applications[].installType: BLOCKED`, an allow list to `playStoreMode` in its allow-list value plus `applications[]`; training and notifications are MDM-only (`mdm` namespace, `unsupported in AMAPI mode`).
- **Several lists at once:** a device's merged policy may hold several app control settings (base list from one policy, department additions from another). The merge takes the strictest mode, unions allow entries, unions block entries, and a block entry always wins over an allow entry for the same app. The merged result is what the agent enforces and what the console shows as the device's effective list.
- **Rollout like any policy:** rings, pilot group first, rollback by reassigning the previous version. Switching a group from `audit` to `enforce` is a policy change, so it is signed, audited and reversible.

### Entries: how an app is identified

Each entry has a display name, the inventory app it came from (`app_key`), one **match rule**, an optional minimum (or exact) version, `notify_on_use` and `notify_on_block` flags, and a note. Match rules, strongest first:

| Platform | Match rules | Notes |
| --- | --- | --- |
| Windows | Publisher (signer certificate chain + product name + optional file name and minimum version, as WDAC "FilePublisher"); MSIX/Store package family name; file hash (SHA-256 Authenticode hash); path (only folders that standard users cannot write, checked by the agent) | Publisher rules survive app updates; hash rules break on every update and are offered only for unsigned files |
| Linux | Package (name + the repository signing key it came from: distribution, vendor or the MDM's own feed); file hash (SHA-256); path (only root-owned files and folders not writable by others) | Package rules cover every executable the package installed, checked against the package database's own file digests |
| Android | Package name + signing certificate SHA-256 | A package name without a certificate is refused for allow lists (anyone can reuse a name) |

- **Picking from inventory:** the console's list editor has an **Add from inventory** picker over a fleet-wide catalog of apps seen (`device_apps` plus training observations), searchable by name, publisher, package or path, with the number of devices, versions seen, signer and whether it is in the app catalog. Picking an app adds the strongest rule its inventory data allows (publisher for signed Windows apps, package for packaged Linux apps, package + certificate on Android) and shows which other apps the rule would also cover. Apps from the MDM's own catalog (tracked feeds, uploads) can be added in one click by catalog id, and their rule follows new approved versions.
- **Inventory fields this needs** (additive, optional, rule 5): the `apps` section gains optional `signer` (subject, issuer, thumbprint), `package_family`, `main_exe` (path, SHA-256), `repo_key` (Linux) and `signing_cert_sha256` (Android) in its `extra` fields. An older agent leaves them out; the picker then offers only the rules its data supports and says so.
- **Built-in entries that can never be blocked:** the MyDM agent, tray, sign-in tile and updater; on Windows the base of Microsoft's "Default Windows" policy (Windows components signed by Microsoft); on Linux the packages the system needs to boot and log in (`essential`/`required` priority on Debian-family, `@core` on RHEL-family) and the shells and tools the agent itself runs; on Android system packages that Android refuses to suspend. They are listed read-only in the editor, and a block entry that matches one is refused at publish with the reason.

### Training mode: watch first, then suggest a list

Training records what runs on devices without blocking anything, then turns that into a proposed list.

- **Turning it on:**
  - **For a policy's groups:** `mode: train` with `training.duration` (default 14 days, at most 90); afterwards the agent falls back to the policy's `training.then` (`audit` by default, or `off`), so a forgotten training run never stays on.
  - **For one device for a set duration** (owner, 2 Dec 2026): from the device page, **Start training** with a duration (1 hour to 30 days, default 7 days) and an optional note. This sends a signed command `app_control_train` (`duration`, `until`, optional `record` options) to that device only. The device trains for that time **on top of** whatever its policy says: if the policy enforces a list, enforcement stays on and the device records what runs (including what was blocked); if the policy has no app control, the device only records. The device counts the time by uptime and clock, whichever ends first, so a wrong clock can't stretch it, and stops by itself offline. **Stop training** sends `app_control_train` with `duration: 0`. The device page shows "training until …", the command is audited, and it needs `app_control.train`. Useful for profiling one reference PC per department, or a device whose user reports a blocked tool. An older agent reports the command `unsupported`; the console disables the button for agents that don't list `app_control_train` in the `mdm` section's `capabilities`.
- **What the agent records** (counts per program per day, never file contents or arguments by default):
  - Windows: an App Control (WDAC) policy in audit mode with the Default Windows base, so Code Integrity writes event 3076 for every program and DLL that an enforcing list would block (file, SHA-256, signer, product, version); where WDAC isn't available, process-start events (ETW kernel process provider) with the agent hashing the image and reading its Authenticode signer. Scripts run by PowerShell, the Windows Script Host and MSI custom actions are recorded with the host that ran them.
  - Linux: an eBPF tracepoint on program execution (`sched_process_exec`) where the kernel has BTF, otherwise fanotify `FAN_OPEN_EXEC` notifications (not permission events, so nothing waits), otherwise the audit subsystem's `execve` records. The agent resolves each file to its package and checks the package's own digest; files that belong to no package are hashed. Interpreters (python, perl, bash, node, java) are recorded with the script path they ran when the command line names one, since an exec hook alone sees only the interpreter.
  - Android: installed packages and their signers, plus launches from usage statistics where the agent has usage access (the user's Usage access switch, or granted when the device is set up; built 2 Dec 2026 on `feature/app-control-more`: each foreground start counts as a run; otherwise the inventory of installed packages is all training sees, and the console says so). Work-profile devices record only work apps; personal apps are never recorded (see Android management modes).
- **Sending it:** batched observations go to a new optional endpoint `POST /device/v1/app-control/observations` (counts per identity per day, at most once an hour, size-capped, kept on the device up to 30 days when offline). Against an older server that answers 404 the agent keeps the newest observations within its cap and drops the rest; it never fails the sync.
- **The suggestion:** when training ends (or any time during it), **Suggest a list** groups what was seen across the training devices:
  - one publisher rule per signed vendor and product, one package rule per packaged Linux app, one package + certificate rule per Android app, hashes only for unsigned, unpackaged files;
  - each suggestion shows how many devices ran it, how often, first and last seen, and flags that need a human look: unsigned, runs from a folder users can write (Downloads, `%TEMP%`, `/tmp`, home folders), seen on one device only, known tools from the security tools catalog (`schema/inventory/security-tools.json`), remote-access tools, and apps already on a block list elsewhere;
  - the admin ticks what to keep, edits rules and saves the result as a new app list version (allow list), or picks apps from the same view to start a block list.
### Approving apps: automatic rules, and adding or linking an app to the list

(Owner, 2 Dec 2026.) Every app seen in training, in inventory or in a block or audit event has an **approval state** per list: `pending` (seen, not decided), `approved` (on the allow list), `blocked` (on the block list) or `ignored` (decided not to list, e.g. a one-off installer). Apps can reach `approved` by hand or automatically.

- **Auto-approve rules** (per list, `app_list_rules`, evaluated by the server whenever new observations or inventory arrive, and on **Suggest a list**). Each rule says which apps are approved without asking, and whether it applies only during training or also to apps that first appear later (in audit mode, as `would_block` events):
  - *Publisher:* anything signed by a listed publisher (e.g. Microsoft, Adobe, the company's own code-signing certificate), optionally limited to products.
  - *Catalog:* anything installed from the MDM's own app catalog or a tracked feed package (it was approved there already), so every app the MDM deploys is allowed automatically. On by default for new allow lists.
  - *Linux repositories:* anything from packages signed by a listed repository key (distribution, vendor, the MDM's mirror).
  - *Android:* anything signed by a listed certificate, or installed by the agent.
  - *Spread:* an app seen on at least N devices (or N % of the training group) for at least D days, signed or packaged, with none of the review flags (unsigned, user-writable path, remote-access tool, on another block list). Off by default.
  - Apps the rules don't cover stay `pending` for an admin. A rule never approves an app that matches a block entry or carries the remote-access or unsigned flag; an admin can still approve those by hand. Every automatic approval is a new list version, audited with the rule that made it, and shown in a "approved automatically" filter, so it can be reviewed and undone. A setting per list chooses whether automatic approvals reach devices at once (`publish: auto`) or wait for an admin to publish the collected version (`publish: manual`, the default).
- **Add or link an app to the list by hand,** from anywhere the app shows up: the training results, the fleet catalog of apps seen, a device's installed apps, an event in the Events list (blocked or would-block), an exception request, and the app catalog / tracked feed packages. Each has **Add to allow list** / **Add to block list** with a list picker (several lists at once), creating the strongest rule the data allows. **Link to an existing entry** attaches another identity to an entry already on the list (e.g. the x86 and x64 builds, a renamed EXE, the Store and desktop editions of one app, or a new signing certificate after a vendor changed it), so one entry covers them all and the console counts them together. Bulk actions on multi-select (approve all pending from one publisher, block all from a search).
- **Match to a feed package for automatic updates** (owner, 2 Dec 2026). When an app is added to an allow list, or approved automatically, the server tries to match it to a package in the app feeds, reusing "Installed apps linked to feed packages" above: the background lookup (`POST /api/v1/installed-apps/lookups`, staging searches Chocolatey, NuGet, winget, apt, rpm and F-Droid feeds; `mdm_feeds::matching` ranks by name, id and publisher) and the link (`installed-apps/links`, tracking the package with the default quarantine and approval). The list editor shows per entry: linked package and feed, newest approved version, how many devices run older ones, and **Link to feed package** / **Choose another match** when the match is unsure. Then:
  - the linked tracked app's updates follow the normal quarantine and approval, and an admin can add it to a policy as `desktop.app_upgrade@1` (upgrade where installed) with one click from the list (**Keep updated**), or as `desktop.store_app@1` so users can install it from the app store;
  - **an approved feed version is approved on the list too**: for publisher and package rules nothing changes; for a hash rule the server adds the new version's hashes when staging converts it (from the package's installer and its known executables), so updates never get blocked by the allow list. Apps without a feed match keep hash rules and are flagged "updates need a list change";
  - a list setting `auto_link` (default on) runs the lookup for every newly approved app; offline servers can link by typing the package id, as today.
  - Android: matching to F-Droid packages or Google Play package names (`android.play_app@1`), by package name and signing certificate; only an exact certificate match links automatically.

- **Coverage before enforce:** for any list, **Check against training data** replays the recorded runs of the last N days and shows which devices would have had which programs blocked. Switching a group to `enforce` warns when this replay shows blocks on more than a set share of devices (setting `app_control.enforce_warn_percent`, default 5).

### Enforcement per OS

The agent picks the best mechanism the device supports (`enforcement: auto`), reports which one it used in the inventory (`mdm` section, e.g. "app control: WDAC (enforce), 2 policies"), and reports the setting `unsupported` with the reason where nothing fits, never `failed` on a device that simply can't do it.

**Windows**

- **App Control for Business (WDAC), the default.** The agent builds a base policy (Microsoft's Default Windows template, the MyDM agent's own publisher and the built-in entries) once, and one **supplemental policy** per merged list, using the multiple-policy format (Windows 10 1903 and later). Block lists become deny rules in a supplemental policy on top of an "allow all" base. Policies are compiled on the device from XML with Windows' own App Control cmdlets (`ConvertFrom-CIPolicy`) and activated with `CiTool --update-policy` (Windows 11 22H2 and later) or by copying to `CiPolicies\Active` and refreshing (older builds); the server never needs Windows (AGENTS.md "Windows distribution"). A compiler for the binary policy format in Rust on the server is a later option (open decision 1). Audit mode uses the same policies with the audit option set.
- **Policy signing (later):** unsigned App Control policies can be removed by a local administrator; the agent detects that and re-applies (drift), and reports it. Signed policies, which survive even an administrator until the signed removal policy arrives, need a code-signing certificate from `mdm-pki`; that is a new key type, so it ships with its `kid`, rotation procedure, inventory entry and drill (rule 2) and is a separate step (open decision 2). Removing a signed policy always goes through a signed "allow all" replacement first, so a device is never left unbootable.
- **AppLocker** where an admin asks for it or where the site already uses it. Windows 11 enforces AppLocker on every edition since KB5024351 (owner, 2 Dec 2026); Windows 10 only on Enterprise, Education and Server, elsewhere `applocker` reports `unsupported`. Built (branch `feature/app-control-more`, 2 Dec 2026): the agent writes the machine's local AppLocker policy with `Set-AppLockerPolicy` (no Group Policy editor, so Home works), keeps the policy that was there and puts it back when the setting goes, starts the Application Identity service and restores its start type. Collections Exe, MSI, Script and packaged apps (DLL off: it slows every start). The Application Identity service is protected (`sc.exe config` is refused even to administrators), so its start type is set in the registry. Lab: AppLocker on the Windows 11 VM 17/17 (`server/deploy/lab-win-appctl-test.py --applocker`, programs started by a standard user through a scheduled task) and Android training from launches 14/14 on the API 35 emulator (2 Dec 2026). Allow list: the Windows folder (without its user-writable folders), Windows' own packaged apps, the agent's folder, listed paths and families, and rules Windows generates for listed files found on the PC (`Get-AppLockerFileInformation | New-AppLockerPolicy`: publisher, else hash; widened to any file name and version, and any product where the entry names none). Block list: everything allowed, listed apps denied. Elevated administrators may run anything (Microsoft's default rules do the same; an unelevated admin token doesn't count). Audit and training use `AuditOnly`; AppLocker's logs (8003/8004, 8006/8007, 8021/8022) feed events and training. AppLocker also covers per-user rules, which WDAC does not (open decision 3). The kiosk's multi-app mode keeps using AppLocker as it does today.
- **Smart App Control:** where it is on, the agent's policies add to it; the agent never turns it off.
- **Installed blocked apps:** in a block list, `block_action: uninstall` additionally removes a blocked app the agent finds through its silent uninstaller (the same code as `windows.remove_apps@1`); the default only stops it from running.

**Linux**

- **Packages:** a blocked package is removed (optional, `block_action`) and pinned so the package manager can't install it again (apt preferences `Pin-Priority: -1`, dnf `excludepkgs` in a MyDM drop-in), undone when the entry is dropped. This works on every distribution and needs no kernel feature; it is `packages_only` mode.
- **Execution control with eBPF:** a BPF LSM program on `bprm_check_security` (program execution) checks each executable against the list (see "Linux enforcement with eBPF"): by package ownership with the agent's verified digest cache, by file hash, or by path. Denied runs fail with `EPERM` in the kernel and the event goes to the agent through a ring buffer. Needs BPF LSM active (`lsm=…,bpf`); the policy option to add it to the boot settings applies here too.
- **Fallback: fanotify** permission events (`FAN_OPEN_EXEC_PERM`) answered by the agent, with a short timeout that **allows** on agent failure for block lists and **denies** for allow lists only when `fail_closed` is set (default allow, so a crashed agent never stops the machine from booting).
- **Interpreters:** an allow list can name which interpreters may run scripts from where (e.g. python only from root-owned paths), since blocking a script needs the interpreter to be listed; the console explains this when an allow list contains an interpreter.
- **Never blocked:** init, the login path, the agent and its children (identified by the agent's cgroup), and the built-in entries above. A recovery path exists regardless (below).

**Android**

- **Block list (device owner):** listed packages are suspended (`setPackagesSuspended`, the user sees "blocked by your IT admin" with the reason), hidden (`setApplicationHidden`) or uninstalled, per `block_action`; their reinstall is blocked through the agent's install policy. Work profile: work apps only. Company-owned work profile: a separate personal-side block list where Android allows it (Android 11+ parent-profile rules), never reported per app.
- **Allow list (device owner):** every launchable package not on the list and not required by the system is hidden, installs from unknown sources are off (`DISALLOW_INSTALL_UNKNOWN_SOURCES` and the device-wide variant), and only the agent installs apps. Kiosk mode already narrows apps further and is unchanged.
- **AMAPI mode:** translated to the policy fields named above; only what AMAPI can carry.
- `DpcBackend` records what it suspended or hid (`AgentStore.backendState()`) and undoes it when the entry or the setting is dropped (AGENTS.md §6).

### Notifications

- **Events:** the agent reports `app_control.blocked` (a run was blocked), `app_control.would_block` (audit mode), and `app_control.used` (a run of an app whose entry has `notify_on_use`, e.g. a remote-access tool allowed but watched). Each event carries device, time, app identity, rule, mode, and the user only where the policy's `notify.include_user` allows (off by default on BYOD and work-profile devices). Sent through the same endpoint (`POST /device/v1/app-control/events`), batched, rate-limited per app (at most one event per app per device per `notify.min_interval`, default 10 minutes, with a count of repeats), and pushed at once over MQTT `status` when `notify_on_block` is set, so admins hear within seconds when online.
- **Admins:** a console **App control → Events** list (filters by group, device, app, mode, outcome), a per-device section, the device's compliance page, and alerts: in-console notifications, webhook events `app_control.blocked` / `app_control.used` / `app_control.would_block` (with the webhook `api_version`), and email through the alerting channel once it exists (phase 8). Alerts can be immediate or a digest (hourly or daily), per list and per admin, so a noisy audit run doesn't flood anyone.
- **Users: notification, dialog box and tray** (owner, 2 Dec 2026: a blocked app, whether on a block list or simply not on the allow list, is shown to the user). Policy field `notify.user_style` picks one or more of `notification`, `dialog` and `tray` (default `notification` + `tray`; an empty list turns user messages off). The same three, and the request flow below, also serve USB control ("Blocked items: what users see and how they ask for approval").
  - **Notification** each time a program is blocked: Windows toast from the tray, Linux desktop notification (freedesktop notifications from the tray process), Android notification. It names the app, says why ("blocked by your organisation" / "not on the list of allowed apps"), shows the policy's message and the helpdesk contact (`mdm.helpdesk@1`), and offers **Request approval** when `exceptions_allowed`. Repeats of the same app are collapsed (one per app per `notify.min_interval`).
  - **Dialog box** instead of or beside the notification, for sites that want a block to be impossible to miss: a small window from the tray (Windows: a native dialog like the temporary admin request dialog; Linux: the tray's dialog, kdialog/zenity as for the startup PIN; Android: an activity over the blocked app, or the system's "blocked by your IT admin" dialog for suspended apps carrying the policy's support message). It shows the app's name and icon, the reason, the policy's message and helpdesk contact, and the buttons **Request approval** (when `exceptions_allowed`) and **Close**. **Request approval** opens a reason field and a duration choice (the durations the policy offers, e.g. once, 1 day, 7 days, always) and sends the request; the dialog then says "Request sent" and the outcome arrives later as a notification. At most one dialog at a time; repeats of the same app within `notify.min_interval` only bring the open dialog to the front.
  - **Tray entry** on Windows and Linux: a **Blocked apps** item in the tray menu (with a count while there are recent blocks) lists the last blocks on this device (app, time, reason, **Request approval**, request state: pending, approved until …, denied). The tray icon's tone stays as it is (a block is not a compliance failure). Android: the same list as a **Blocked apps** card on the agent's status screen.
  - Users are never told about `would_block` (training and audit stay invisible). Text goes through the translation catalogs (`mdm_ui_core::i18n`, Android string resources) in every shipped language.
- **Exceptions:** **Request approval** (from the notification, the dialog box or the tray's list) creates a request (app identity, device, user, reason, wanted duration) through the shared flow in "Blocked items: what users see and how they ask for approval"; an admin approves it for that device for a set time or adds the app to a list version. A device exception is a signed command `app_control_allow` with `until`, enforced by the device and expiring offline, like temporary admin rights.

### Blocked items: what users see and how they ask for approval

(Owner, 2 Dec 2026.) One user-facing piece serves both app control and USB device control ("USB device control"), and any later control that blocks something on a device.

- **User messages:** per policy `notify.user_style` (in `desktop.app_control@1`, `android.app_control@1` and the USB setting): `notification`, `dialog`, `tray`, any combination (default `notification` + `tray`). Notification and dialog box as described above for apps; for USB the dialog shows the device's name (from the bundled USB ID database), vendor and product, the class (storage, phone, camera…) and what was refused (whole device, or writing to it when storage is read-only).
- **Tray:** a **Blocked** item in the tray menu (Windows and Linux) with two tabs, **Apps** and **USB devices**, listing the last 50 blocks of each kind with the time, the reason, **Request approval** and the request's state. Android: a **Blocked** card on the status screen (apps; USB attach events where the device is in host mode).
- **Local socket** (`agent_local@1`, additive, rule 1): read-only `blocked_items` (`kind`: `app` | `usb`, newest first, only the caller's own blocks for apps; USB blocks are per device and shown to the signed-in user), new blocks pushed on the socket's event stream, and `request_approval` (`block_id`, reason, wanted duration). The item's identity (app rule match, or VID:PID, serial and class) comes from the agent's own record of that block, never from the client; the requesting user comes from the connection (peer uid, pipe client token), never from a request field. An older tray doesn't show the item; a newer tray hides it when the service answers `unknown request`. Changes here are security-relevant (AGENTS.md "Local agent socket and user apps").
- **Requests reuse the temporary admin rights flow** ("Temporary admin rights"): the same request queue model and console pattern (pending requests with device, user, item, reason and duration; **Approve** with a time limit, **Deny** with a message), auto-approve lists (e.g. any encrypted company-issued stick by serial, or any app from a named publisher), expiry of unanswered requests (`request_expiry_minutes`), and the outcome sent back to the user as a notification. An approval is a signed command the device enforces and ends by itself offline: `app_control_allow` (app, `until`) or `usb_allow` (VID:PID and serial, or this exact device, `until`), or, by the admin's choice, a new list version or USB allow rule for everyone. Requests and decisions are audited. Permissions: `app_control.exception` for apps, `usb.exception` for USB devices (Owner, Admin, Helpdesk).
- **Console:** **Requests** shows admin-rights, app and USB requests in one queue with a kind filter, alongside the pages of each feature.

### Safety and recovery

- **Never lock out the device or the agent:** the built-in entries are always allowed, the agent refuses a merged list that would block one of them and reports `failed` with the reason, and the console refuses to publish such a list.
- **Staged switch:** `train` → `audit` → `enforce`; the console shows the replay result before the switch and recommends a pilot ring.
- **Emergency off:** a signed command `app_control_suspend` (duration) turns enforcement into audit on a device or group; offline, the offline unlock code gets a new action `suspend_app_control` (a contract addition to `unlock@1`, additive; older agents never enforce lists, so they never need it). Both are audited.
- **Drift:** a removed or changed WDAC policy, an unloaded eBPF program or a removed apt pin is detected on the next round, put back, and reported as tampering in the inventory change log.

### Server, API and RBAC

- **Tables** (one migration, next free number): `app_lists`, `app_list_versions` (insert-only, signed into policies by reference), `app_list_entries` (with the linked tracked app, if any), `app_list_rules` (auto-approve rules), `app_list_decisions` (approval state per app identity and list, insert-only history); `app_control_observations` (per device, identity and day: counts; retention setting `app_control.observation_days`, default 90); `app_control_events` (insert-only, partitioned like reports; retention `app_control.event_days`, default 180); `app_control_exceptions`; `app_control_training` (device, started, until, by whom, from command or policy). Every table carries `tenant_id`.
- **Admin API** (`/api/v1`, every route in `rbac.rs`): `app-lists` (CRUD, versions, diff), `app-control/catalog` (apps seen, for the picker), `app-control/suggest` (training → proposed entries), `app-control/replay` (what a list would block), `app-control/events`, `app-control/exceptions`, `devices/{id}/app-control/training` (start/stop, sends the command). Permissions: `app_control.view` (Helpdesk, Auditor, Read-only and up), `app_control.manage` (lists; Owner, Admin, Policy author), `app_control.train` (Owner, Admin, Policy author, Helpdesk), `app_control.exception` (approve exceptions; Owner, Admin, Helpdesk). Device-group scopes apply. Every write audited.
- **Device API** (additive in `/device/v1`): `POST app-control/observations`, `POST app-control/events`; commands `app_control_train`, `app_control_allow`, `app_control_suspend`; inventory capability names for each. A new contract section in `docs/contracts/v1.md` (next free number) for the owner's approval.
- **`mydmctl`:** `app-lists` (list, show, create, add-from-inventory, publish), `app-control events|suggest|replay`, `devices train <id> --for 7d` / `--stop`.
- **Console:** page **App control** with tabs Lists, Training (active runs, per-device runs with time left, suggestions), Events and Exceptions; a section on the device page (effective list, mode, enforcement mechanism, training until, recent blocks, **Start training** with a duration picker); the policy editor shows `desktop.app_control@1` and `android.app_control@1` with a list picker rather than the generated form (`x-editor: app_control`).

### Older agents and older servers (rule 5)

- An agent without the feature reports both setting types `unsupported` (compliant); the console lists such devices as "not enforced: agent too old" and leaves them out of block and coverage counts, never "non-compliant".
- Older agents never send the new `apps` fields or observations; the picker and the suggestion work with what they send and say which devices didn't contribute.
- A new agent against an older server: the new endpoints answer 404, so the agent keeps observations and events within their caps and drops the oldest; enforcement from the held policy is unaffected.
- Tests: an agent that sends none of the new fields, and a server without the endpoints.

### Build steps and exit tests

1. Inventory identity fields on all three agents, fleet catalog of apps seen, app list objects and the list editor with **Add from inventory**, add/link from every place an app shows, auto-approve rules, and matching to feed packages for updates.
2. Training: per policy and per device for a set duration (`app_control_train`), observations endpoint, suggestions, replay.
3. Windows: WDAC audit then enforce (base + supplemental policies, `CiTool`), drift, AppLocker option. Lab: Windows 11 VM trains for a day, the suggested allow list blocks an unlisted portable EXE from Downloads and allows every app that ran during training; block list stops a named app; the notification, the dialog box and the tray's **Blocked apps** entry show the block; **Request approval** from the dialog reaches the console and the approval unblocks the app on that device.
4. Linux: package block and pin, fanotify, then BPF LSM. Lab: Ubuntu 24.04 and Rocky 9 VMs, an unlisted binary in `/tmp` blocked with eBPF and with fanotify (phase 6 exit test), a blocked package can't be installed.
5. Android: block (suspend, hide, uninstall) and allow list in `DpcBackend`, training from installed packages and usage access. Lab: API 35 emulator, a blocked app shows the IT dialog, an unlisted app sideloaded by adb is hidden.
6. Notifications and exceptions: events, MQTT push, webhooks, digests; the shared user messages and request flow (notification, dialog box with **Request approval**, the tray's **Blocked** list; `blocked_items` and `request_approval` on the local socket) on Windows, Linux and Android, in every shipped language. Built once and reused by USB control.

User guide (written ahead of the build, marked planned): `docs/APP-CONTROL.md`.

### Decisions (defaults; the owner can change any)

The owner said go on 2 Dec 2026 ("Continue planned items"); the build takes every recommendation below as the default, and each can still be changed.

1. Windows policy compilation: on the device with Windows' own cmdlets (recommended to start, nothing on the server needs Windows) or a Rust compiler of the binary policy format on the server later.
2. Signed WDAC policies: worth the new code-signing key type and its rotation drill now, or after v1 (recommended: after v1; unsigned policies with drift repair first).
3. Windows default mechanism: WDAC everywhere (recommended), AppLocker only on request.
4. Linux allow lists: trust every package from the distribution's signed repositories by default (recommended: yes, so an allow list only has to name extra software), or require each package to be listed.
5. User messages on block: decided by the owner (2 Dec 2026): shown by default as a notification and in the tray, or as a dialog box with **Request approval** (`notify.user_style`); the same for USB devices.
6. Per-device training default duration: 7 days (recommended) and maximum 30 days.
7. Automatic approvals: collected for an admin to publish (recommended) or published at once; the *Catalog* rule on by default (recommended) and the *Spread* rule off by default (recommended).

## Web apps as installable apps

Admins can add an internal or external web site to the app catalog as a **web app**: on Windows, Linux and Android it then looks and acts like an installed app. It has its own name, icon and window, appears in the Start menu, the app grid or the launcher, can be uninstalled the normal way, and the MDM tracks it like any other app. (Owner, 30 Nov 2026. Wire spec: `docs/contracts/v1.md` §28, approved by the owner 3 Dec 2026 with all seven decisions as recommended (§28.8). The spec makes it one setting per web app, `desktop.web_app@1` and `android.web_app@1`, instead of the list types sketched below.)

**Catalog item:**

- A catalog entry of kind `web`, beside packages: display name, short name, description, publisher, category, start URL, scope (the URL prefix that stays inside the app window; links outside it open in the normal browser), display mode (`standalone`, `minimal-ui`, `browser`), theme and background colours, and a version that the server raises on every edit.
- Icon: an uploaded square PNG (at least 512 × 512) or SVG. The server rasterises an SVG once (no script, no external references), makes every size the platforms need (16–512 px PNG, a Windows `.ico`, Android adaptive and maskable icons with a safe zone) and stores them in the content store by SHA-256. Devices never fetch icons from the site.
- From the entry the server writes a W3C Web App Manifest (`name`, `short_name`, `start_url`, `scope`, `display`, `icons`, `theme_color`, `background_color`, `id`), so every platform gets the same metadata. **Import from a site:** `mdm-staging` fetches the site's own manifest and icons, the admin reviews and edits them, and the result is stored like an upload; the server itself never calls the site.
- Required or available like other apps (available ones show in the app store, Android and desktop), rings and approvals unchanged, audit entries for every change, RBAC under the App manager role.
- Rules: `https://` start URLs only (plain `http://` only for hosts an admin lists as internal), no credentials or tokens in the URL, length limits on every text field, a stable `app_id` per entry (it never changes after the first publish, so a renamed app updates in place).

**Settings (new types, so older agents report them `unsupported`, which counts as compliant: AGENTS.md §2 rule 5):**

- `desktop.web_apps@1` for Windows and Linux, and `android.web_apps@1` for Android, each a list of `{app_id, version, manifest, icons (by SHA-256), install_type (required | available), engine}`. The Android schema follows AMAPI's `WebApp` resource (`title`, `startUrl`, `icons`, `displayMode`, `versionCode`), so AMAPI mode passes it straight through (`x-amapi`).
- `engine` picks how a device runs it; `auto` uses the best one the device has.

**Windows:** the agent installs a per-machine app wrapper: a Start menu shortcut with the generated icon and an AppUserModelID of its own (so the window groups under its own taskbar icon) that starts Microsoft Edge in app mode (`msedge --app=<start URL>`; Chrome when the policy names it), plus an entry under *Installed apps* (`Uninstall` registry key with name, icon, publisher, version and size). Its uninstall command goes through the tray helper and the local agent socket, so a user can remove an *available* web app without admin rights, while a *required* one is refused with a message and put back if deleted by hand. Edge's own `WebAppInstallForceList` is a second engine (`edge_pwa`), for sites that serve their own manifest and are reachable when installing. Shortcut arguments are quoted, never built by concatenating admin text.

**Linux:** the agent writes a `.desktop` file under `/usr/share/applications` (`Name`, `Comment`, `Icon`, `Categories`, `StartupWMClass` so the window groups correctly, `Exec` running Chromium, Chrome or Edge with `--app=` and a class name; Firefox has no app mode and falls back to a normal window) and the icons into the `hicolor` theme at every size, then refreshes the desktop and icon caches. Every field is escaped by the Desktop Entry rules, so admin text can't inject a command. Later step: wrap it in a small generated `.deb`/`.rpm` so it shows and uninstalls in GNOME Software and Discover as well.

**Android:** in offline mode the agent runs web apps in its own `WebAppActivity` (a Custom Tab where a browser supports it, otherwise a locked-down WebView kept to the app's scope), as a separate task with its own label and icon in Recents. It adds a pinned and a dynamic shortcut through `ShortcutManager`; as device owner and with the MDM launcher the shortcut appears as an app icon without a prompt. Removing an available web app removes the shortcut; a required one is put back. In AMAPI mode Google's Android Device Policy installs it as a WebAPK from the `webApps` policy. Later option: a generated wrapper APK built from a signed template, which needs a per-tenant APK signing key with its `kid`, rotation (APK signature scheme v3 lineage) and a place in the rotation drill (AGENTS.md §2 rule 2).

**Tracking:** agents report installed web apps in the inventory (`app_id`, version, engine, installed or removed by the user, last launched where the platform can tell) and in compliance like packages; a user removal of an available app is recorded, a required one is reinstalled and reported. The console shows web apps in the catalog with a preview of the icon at each size and of the Start menu, app grid and launcher entry. Unenrolling removes every web app the agent installed.

**Offline:** installing needs only the MDM (manifest and icons come through the content store and the signed policy); using the app needs the site to be reachable, which for internal sites means the local network only.

**Build order:** phase 7 with the desktop app store (Windows and Linux), Android with the agent's app store screen; AMAPI pass-through in phase 13.

## Device inventory and change history

The MDM keeps a current copy of every device's inventory and a permanent log of every change to it, so admins can see what a device looks like now, what it looked like on any past date, and when each app version arrived or left.

**What is collected:**

| Section | Examples |
| --- | --- |
| Hardware | Model, serial, CPU, memory, disks, TPM, battery health, MAC addresses |
| Operating system | Version, build, patch level, installed updates, last boot |
| Apps | Name, version, publisher, install date, install source, size; managed (from the catalog) or unmanaged |
| Security state | Disk encryption, firewall, antivirus, compliance per setting |
| Security tools | Anti-malware, EDR, SIEM and log agents, vulnerability scanners and NAC clients: product, version, running, protection on, signature version and date, out-of-date flag |
| Container engines | Docker and Podman engines (version, rootful or rootless, Docker Desktop, Podman machine and its VM: WSL, Hyper-V, QEMU) and their containers (name, image, state, ports, created, compose project or pod) and images (tags, size) |
| Network and certificates | Wi-Fi profiles, IP addresses, installed CA and client certificates with expiry |
| Users | Local accounts, signed-in and primary user |
| MDM state | Agent version, policy revision, management mode, last check-in |

**Hardware details, where the platform makes them available:**

| Component | Windows (WMI/CIM) | Linux | Android |
| --- | --- | --- | --- |
| System | Maker, model, serial, BIOS/UEFI version and date, motherboard, Secure Boot state | DMI data from `/sys/class/dmi/id` (maker, model, serial, firmware), Secure Boot state | Maker, model, device and board names; serial and IMEI on fully managed and company-owned devices only |
| CPU | Model, cores, threads, speed | Model, cores, threads, flags | CPU architecture, core count |
| Memory | Total, plus each module: slot, size, speed, maker, part number | Total, plus modules via `dmidecode` (root) | Total memory |
| Storage | Each disk: model, serial, size, type (SSD/HDD/NVMe), health status; volumes and free space | Each disk via `lsblk` and sysfs; SMART health for SATA and NVMe; volumes and free space | Internal storage total and free; SD card if present |
| Graphics and displays | GPUs and driver versions; connected monitors (model, serial) | GPUs via PCI list; monitors from EDID | Screen size, resolution, density |
| Network hardware | Adapters, MAC addresses, Wi-Fi and Bluetooth chips | Adapters and MAC addresses | Wi-Fi MAC (fully managed), SIM and carrier (fully managed) |
| Security chips | TPM version, maker, firmware, ready state | TPM presence and version | Hardware-backed key store, StrongBox if present |
| Battery | Design vs full-charge capacity (health %), cycle count where reported | Capacity, health and cycles from power-supply sysfs | Health, temperature, charge cycles (Android 14+) |
| Peripherals (optional) | USB and PCI devices | USB and PCI devices | n/a |

- **Missing data is normal:** fields a platform, OS version or management mode doesn't expose are recorded as "not available", not as errors. VMs report virtual hardware.
- **Component tracking:** memory modules, disks, monitors and batteries are stored as separate components (`device_hardware` table: type, slot, model, serial, capacity, first seen, last seen), so a swapped disk or added memory module shows as its own change in the device timeline.
- **Hardware alerts:** disk health warnings, battery health below a threshold (default 70%), a changed system serial or motherboard, a removed TPM, or Secure Boot turned off.
**Security tools** (inventory section `security_tools`, catalog `schema/inventory/security-tools.json`):

- **What is found:** anti-malware (Microsoft Defender, Trend Micro, CrowdStrike, SentinelOne, Sophos, ESET, Kaspersky, Trellix, Bitdefender, ClamAV and others), EDR sensors, SIEM and log agents (Splunk, Wazuh, Elastic, QRadar WinCollect, NXLog, Azure Monitor, Sysmon, osquery), vulnerability scanners (Tenable, Qualys, Rapid7) and NAC clients (Cisco Secure Client/ISE posture, Forescout, ClearPass OnGuard, FortiClient, Ivanti). The catalog is data: adding a product needs no code change.
- **Windows:** every product registered in Windows Security Center (on/off and "definitions out of date" flags, client editions), `Get-MpComputerStatus` for Defender (real-time protection, passive mode, tamper protection, signature version and date), and the catalog's services with the version of their binary. Unknown products registered in Security Center are still listed.
- **Linux:** the catalog's systemd units (running or not) and packages (version), `mdatp health` for Defender for Endpoint, and the build date of ClamAV's `daily` database.
- **Android:** installed security apps by package name; other apps can't read their state, so running and signatures are "not reported".
- **Signatures:** stale when the product says so or when older than a limit (default 7 days, chosen per view). Products that don't expose their definitions show "not reported".
- **Fleet view:** coverage per platform (devices running anti-malware, EDR, SIEM, vulnerability scanning and NAC), products with device counts, versions and stale signatures, and lists of devices without a category. Devices whose agent doesn't report security tools (an older release, or the last release for an older OS) are counted as "not reporting", never as unprotected or non-compliant.

**Container engines** (inventory section `containers`, Windows and Linux agents; `mdm_core::containers`):

- **What is found:** Docker and Podman engines with their version, API version, how each runs (`service`: the system engine; `user`: a rootless engine of one account; `docker_desktop`; `podman_machine`), rootless or rootful, the VM an engine runs in (`wsl`, `hyperv`, `qemu`) and, where the engine says, its OS, kernel, storage driver, processors and memory. Every container, running or not (name, short ID, image, image ID, state, published ports as `docker ps` shows them, created, compose project or Podman pod) and every image (short ID, tags, size, created). Stopped Podman machines and an installed but stopped Docker Desktop or Docker service are listed with `running: false`.
- **Read-only, and never wakes anything:** the agent uses the Docker Engine API (which Podman also serves) on a socket or named pipe only when its engine already runs, and Podman's own list commands (`podman info|ps -a|images --format json`); it never starts, stops, pulls or removes anything. On Linux, Docker's socket is used only while a `dockerd` (or Docker Desktop's backend) process of that account runs, because `docker.socket` is systemd-activated and a connection would start the daemon. Rootful Podman is read only when its store `/var/lib/containers/storage` exists (otherwise just `podman --version`), rootless Podman only for accounts whose runtime directory `/run/user/<uid>/libpod` exists (Podman has run in their session), through `runuser`. On Windows the engine pipes (`docker_engine`, `dockerDesktopLinuxEngine`, `dockerDesktopWindowsEngine`, `podman-<machine>`) exist only while their engine runs; Podman machines are read from each profile's machine configs, so stopped ones show too. A Docker Engine that a user runs inside their own WSL distribution is not visible to the service.
- **Stable values only:** the container state (`running`, `exited`), not the "Up 3 hours" status text, so the section's hash changes only when something changed. The change log has one item per engine (`engine:<key>`), container (`container:<engine>/<name>`) and image (`image:<engine>/<id>`).
- **Bounds:** at most 50 engines, 2,000 containers, 2,000 images and 64 ports per container per device; the whole section within the 1 MB section limit.
- **Older agents and servers:** agents before this section never send it; the console shows nothing for them (no section), never "no containers". A new agent leaves the section out of enrollment and drops it when an older server refuses the report with `400`; servers since the security tools inventory ignore sections they don't know. Inventory sections are not part of the frozen `/device/v1` contract (`docs/contracts/v1.md`): the report's `sections` map is open and must-ignore.
- **Console:** the device page's inventory shows a **Containers** section: engines, then containers and images in searchable tables. `mdm-agent inventory containers` prints what a device would report.
- **Later:** a fleet view (engines and images across devices, e.g. which devices run an image with a known vulnerability), and compliance conditions on engines (e.g. Docker Desktop not allowed).

- **Hardware reports:** fleet views by model, age (from BIOS date or first seen), memory, disk type and battery health, useful for replacement planning.

**How it is collected:**

- The agent sends a full inventory at enrollment, then only the sections that changed, checked by a hash per section, so daily reports stay small.
- App changes are reported as they happen: Windows watches the uninstall registry keys, Linux hooks into dpkg and rpm, Android listens for package added, updated and removed events.
- A full rescan runs daily and on admin request, catching anything the event hooks missed.
- Offline devices queue their changes and send them later, each with the time it happened on the device and the time the server received it.
- BYOD work profiles report only work apps and basic device facts, never personal apps.

**How it is stored:**

- **Current copy:** one row per device per section, plus a `device_apps` table with one row per installed app (app key, name, version, publisher, source, first seen, last seen).
- **Change log:** `inventory_changes` records every add, remove and change with device, time, section, item, old value and new value. It is append-only and partitioned by month.
- **App identity:** each app gets a stable key (MSI product code, package name or Android package) so versions of the same app line up over time and match the catalog.
- **Snapshots:** a full copy of each device is saved monthly, so the inventory on any past date can be rebuilt quickly from the nearest snapshot plus the changes since.
- **Retention:** changes are kept 2 years by default, set per tenant.

**What admins can do with it:**

- **Device timeline:** "Chrome 130 → 131 on 20 Nov", "memory 8 → 16 GB", "disk encryption turned off", with who or what caused it where known (MDM install, user, OS update).
- **Fleet questions:** which devices ran a given app version on a given date, when an app first appeared, how many copies of a paid app are installed, which apps are unmanaged.
- **As-of view:** a device's full inventory as it was on any past date.
- **Alerts and webhooks:** `inventory.changed` events with filters, for example a new unmanaged app, a blocked app found, or a changed serial number or disk, which can mean tampering.
- **Export:** CSV and the REST API, filtered by group, platform, app or date range.

## Replace device

An admin can replace a device with new hardware and keep everything configured for it. The device record stays the same; only the hardware behind it changes, so every assignment carries over without copying anything.

**What carries over:**

- Name and hostname, device groups, tags, custom attributes and notes
- Primary user and that user's groups
- Policies, including any assigned directly to this device, and the management mode (for example fully managed or kiosk)
- Required apps, and optionally the available apps the old device had installed (taken from its inventory history)
- Kiosk profile, Wi-Fi and 802.1X profiles, certificate templates, mesh access rules, maintenance windows, pinned versions

**What is new on the replacement:**

- Device certificates, client certificates, offline unlock secret and rotating local admin password. Keys are never copied between devices.
- A new mesh VPN node with the same name and access rules.
- User files and app data aren't moved by the MDM; that stays with your sync or backup tools.

**How it works:**

1. **Start:** the admin opens the old device and chooses Replace. The console previews what will carry over and flags anything the new hardware may not support (for example a different OS version or a phone without a work-profile feature).
2. **Link the new hardware**, in one of three ways:
   - a replacement QR code or enrollment link that only works for this device, or
   - the new device's serial number entered in advance, so it links itself when it enrolls, or
   - for OIDC enrollment, the user picks "replacing my old device" and the admin approves.
3. **Enroll:** the new device enrolls, receives the device's existing policy revision and apps, and reports compliance. The console shows progress until it is compliant.
4. **Retire the old hardware:** chosen at the start: wipe now, wipe when it next connects, retire without wiping, or keep both active for an overlap period (default 7 days) before wiping. Its certificates are revoked when it's wiped or the overlap ends.

**Details:**

- **Same platform by default:** Windows to Windows, Android to Android. Switching platform is allowed with a warning, carrying over only settings the new platform supports.
- **Recovery keys:** the old disk's BitLocker or LUKS recovery key is kept for 90 days after replacement, in case data must be recovered from the old drive.
- **Timeline:** the device's inventory history continues, with a "hardware replaced: serial A → serial B" entry.
- **Quotas:** the old and new hardware count as one device during the overlap.
- **Bulk refresh:** a CSV of old serial → new serial replaces many devices at once, for hardware refresh projects.
- **Access and audit:** needs the `device.replace` permission; optional second-admin approval; logged, with a `device.replaced` webhook event and REST API endpoint.
- **Database:** `device_hardware` gains the hardware instance (serial, active from, active to), and `device_replacements` records each replacement (old hardware, new hardware, method, status, started, completed).

## Unenrollment: user requests and remote unenroll

A device can leave management in three ways: the user requests it from the agent, an admin unenrolls it remotely (carried out the next time it connects), or someone uses the offline challenge-response code at the device.

**User request from the agent:**

- The settings view and company portal offer "Request removal from management" with a reason field. The request appears in the console for an admin to approve or decline; the user sees the decision as a notification.
- On approval, the device unenrolls on its next connection using the mode the admin chose, after showing the user a notice and a short countdown.
- Per group, admins choose whether users may request removal and whether requests are approved automatically (useful for BYOD).
- On BYOD phones the user can always remove the work profile in Android settings too; the request path just makes it clean and recorded.

**Remote unenroll (on next connection):**

1. An admin selects one or more devices (or a group, or a CSV) and chooses Unenroll and a mode.
2. The server queues a signed unenroll command with a long expiry (default 90 days). It is delivered by MQTT if the device is online, or picked up on its next HTTPS check-in, however long it has been away. Until then the console shows "Unenroll pending" and the admin can still cancel.
3. The device acknowledges, carries out the mode, sends a final report, and removes itself.
4. The server keeps the device's certificate valid until the acknowledgement arrives, so the device can still connect to receive the command. If no acknowledgement arrives before the deadline, the device is marked "unenrolled, not confirmed" and limited to the recovery path, so it still unenrolls if it comes back later, even with an expired certificate (see Expired certificates and reconnecting).

**Modes:**

| Mode | Windows and Linux | Android fully managed | Android work profile |
| --- | --- | --- | --- |
| Release | Remove MDM controls; leave apps, settings and data in place | Give up device owner, remove restrictions; data stays (test the deprecated release call on your models) | Remove the work profile |
| Retire | Also remove managed apps, CA and client certificates, Wi-Fi and VPN profiles, mesh client and the managed local admin account; optionally restore recorded pre-enrollment settings | Also remove managed apps, certificates and Wi-Fi profiles before releasing | Remove the work profile |
| Wipe | Reset the device | Factory reset | Remove the work profile (company-owned: optional factory reset) |

In every mode the agent then uninstalls itself, deletes its keys, secrets and local data, and leaves kiosk and lost mode.

**Keeping the hardening (Windows and Linux; built 30 Nov 2026, `docs/contracts/v1.md` §21):** the desktop form of Release is the `unenroll` option `params.settings: "keep"` ("Keep the security hardening" in the console's unenroll panel, default remove). Password and lockout rules, screen lock, firewall, registry, group policy, Administrative Templates, security policy, sysctl, time, Start layout, removed apps and enforce-mode compliance fixes stay; the MDM's update source, CA certificates, Wi-Fi profiles and admin grants are still removed. The values found before the MDM's first change are kept in `kept-settings.json` in the agent's state folder, so `mdm-agent restore-settings` can undo the hardening later without a server. Nothing corrects drift after unenrollment; the vault-rotated admin password and BitLocker keys stay as they are and stay viewable on the retired record. Offered only to agents that report the capability `unenroll_keep_settings`. Keeping the agent installed (`keep_agent`) is a separate choice.

**Records and control:**

- The device record and its inventory history are kept for the retention period, marked unenrolled; certificates are revoked and the mesh node removed.
- Needs the `device.unenroll` permission; wipe and bulk unenrolls need a second admin's approval.
- Webhook events `device.unenroll_requested`, `device.unenroll_pending` and `device.unenrolled`.
- **Database:** `unenroll_requests` (device, requested by user or admin, reason, mode, status, decided by, created, decided, completed).

## Roaming, metered networks and user pause

Devices hold back large downloads on roaming or metered connections, and users can pause downloads and updates themselves for up to 7 days. Small management traffic always continues, so devices stay reachable and secure.

**Detecting the connection:**

|  | Roaming | Metered |
| --- | --- | --- |
| Android | Network capabilities (not-roaming flag) | Network capabilities (not-metered flag) |
| Windows | Connection cost API roaming flag | Connection cost API (fixed or variable cost) |
| Linux | ModemManager registration state, where a mobile modem is present | NetworkManager metered setting |

**What pauses and what doesn't:**

| Traffic | Roaming (default) | Metered (default) | User pause |
| --- | --- | --- | --- |
| App installs and updates | Paused | Allowed up to 50 MB per item | Paused |
| OS updates and patches | Paused | Paused | Paused |
| Agent self-updates | Paused | Paused | Paused |
| Updates marked critical by an admin | Allowed | Allowed | Allowed, if the admin set them to override pauses |
| Policy sync, commands, messages, inventory changes | Always allowed (small) | Always allowed | Always allowed |

**User pause on demand:**

- From the company portal (Windows and Linux tray, Android settings or app store screen): "Pause downloads and updates" for 1 hour, 1 day, 3 days or 7 days. Users can resume at any time.
- The screen shows how long is left and what is waiting. A notification warns before the pause ends, then downloads resume with a random delay so devices don't all start at once.
- Admins set per group whether users may pause, the longest pause allowed (7 days at most), and how many pauses are allowed per month. In kiosk mode it is hidden unless the kiosk profile allows it.
- "Force now" commands and critical updates can be set to override a user pause or to wait for it to end.

**In the console:** paused devices show "paused by user until …" or "held back: roaming", with pending items listed. Compliance has a grace period while paused, so a short pause doesn't make a device non-compliant. Every pause and resume is in the device timeline.

## Policy model

A policy is a document with a name, a version number and a list of typed settings. Admins write it through schema-driven forms or as YAML, but it is stored and signed as canonical JSON (RFC 8785), so the signed bytes are the same on every platform. Once published, a version is never changed; edits always create the next version.

- **Settings are typed:** `password`, `screen_lock`, `firewall`, `wifi`, `app`, `os_update`, `registry` (Windows), `sysctl` and `file` (Linux), `restriction` (Android). Each type has a JSON Schema, so the console validates it before saving.
- **Platform filters:** each setting says which OS it applies to, so one policy can cover a mixed group.
- **Assignment:** policies attach to device groups and user groups with a priority. When two policies set the same value, the higher priority wins and the console shows the conflict.
- **Signing:** on publish, the server signs each policy version once with the tenant's policy signing key, naming the key version (`kid`); devices merge their groups' signed policies locally and the server verifies the result by hash (see Scalability). Agents refuse anything unsigned or older than what they already hold, which blocks downgrade attacks.
- **Staged rollout:** publish to a pilot ring first, then broad. Rollback means reassigning the previous version, which is just another signed publish.
- **Deleting:** a policy no device group has assigned can be deleted (`DELETE /api/v1/policies/{id}`, 3 Dec 2026). It is archived, not removed: its signed versions stay readable for group manifests, rollouts and history, its name is freed by renaming, and it can't be published, renamed or assigned again. The managed `Settings:` and `Drivers:` policies can't be deleted.
- **Compliance:** agents re-check every setting on a timer, fix drift, and report each setting's state. Reports queue locally when the server is unreachable.
- **Audit:** every publish, assignment and admin action is logged with who, when and a diff.

### Compare and merge policies

(Owner, 1 Dec 2026; console only, `console/src/policyCompare.tsx`, `policyMerge.ts`.) The console
compares two sources side by side: any policy version or any policy template (`schema/templates`,
including the bundled CIS templates). Settings are matched by `type` and `id` (missing id =
`default`); value, platforms and scope are compared as canonical JSON, so key order never counts.
Each setting is *same*, *different*, *left only* or *right only*. The admin picks left, right or
leave out per setting (presets: union with left or right winning, one side only, common only); a
choice for a side that lacks the setting counts as leave out. The result is published through the
existing endpoints as a new policy (`POST /policies`, then `POST /policies/{id}/versions`) or as the
next version of an existing, non-managed policy, so it is signed, validated against the setting
schemas and audited like any edit. No server or device change: older agents see an ordinary policy
version. Not yet: field-level merging inside one setting (a merged setting is copied whole from one
side), and merging more than two sources at once.

**Export for review:** a policy's or template's settings, a comparison and a merge result export to
CSV (RFC 4180, UTF-8 with BOM, formula-like text prefixed with `'`) or `.xlsx` (written in the
browser by `console/src/sheet.ts`: stored zip, inline strings, frozen and filterable header), one row
per field with the schema's title, platforms and framework references (CIS in its own column);
compliance profile rules one row each.

## Configurable settings

Every number, time limit and default in this plan is a setting admins can change, not a constant in the code. Each one is defined once in a settings registry with its type, default, allowed range, the levels it can be set at, and the role needed to change it.

**Levels, most specific wins:** provider → tenant → device group → device. Each level can only narrow what the level above allows, for example a tenant can lower the maximum user pause but not raise it above the provider's limit.

**Examples of values that are now settings:**

| Area | Setting | Default | Range |
| --- | --- | --- | --- |
| Connectivity | Backoff start / cap | 1 minute / 3 days | 30 s–10 min / 1 hour–14 days |
| Connectivity | HTTPS poll interval when MQTT is down | 5 minutes | 1–60 minutes |
| Compliance | Drift check interval | 15 minutes | 5 minutes–24 hours |
| Downloads | User pause allowed / maximum length | On / 7 days | Off–on / 1 hour–7 days |
| Downloads | Metered download limit per item | 50 MB | 0–5 GB |
| Kiosk | Exit duration | 30 minutes | 0–1,440 minutes |
| Offline unlock | Challenge lifetime / failures before lockout | 15 minutes / 5 | 5–60 minutes / 3–10 |
| Certificates | Device certificate lifetime / renewal point | 1 year / 70% | 30 days–3 years / 50–90% |
| Inventory | Change history retention | 2 years | 90 days–10 years |
| Backups | Retention (daily / weekly / monthly) | 7 / 4 / 12 | 1–365 each |
| Replace device | Overlap / old recovery key kept | 7 days / 90 days | 0–90 days / 0–365 days |
| Upgrades | Manual rollback window | 7 days | 1–90 days |
| Webhooks | Retry cap | 3 days | 1 hour–14 days |
| Battery alert | Health threshold | 70% | 50–95% |

**How settings reach devices:** device-side settings travel in the signed policy as an `agent_config` setting, so they are versioned, rolled out by ring and can be rolled back like any policy. Server-side settings are stored in the database with version history.

**In the console:** a Settings page generated from the registry, with search, each value's default and source level, and the effective value for any group or device. Changes need the role the setting names, sensitive ones (pinning mode, key lifetimes, retention) need a second admin's approval, and every change is audited. Settings can be exported and imported as a file, for example to copy a tested setup to another tenant.

### Global server settings page (first build, 30 Nov 2026)

The first piece of the settings registry is the **Settings** page in the web console for server-side settings of the tenant, including the web console's own sign-in settings. Device-side settings (`agent_config`), group and device levels, the provider level, two-admin approval and export/import follow later on the same registry and tables.

**Inventory: where configuration lives today, and what may change at runtime**

| Today | Examples | Decision |
| --- | --- | --- |
| Environment, infrastructure | `MDM_DATABASE_URL`, `MDM_*_LISTEN`, `MDM_ROLE`, `MDM_BIN_DIR`, `MDM_CONTENT_DIR`, `MDM_CONSOLE_DIR`, `MDM_TLS_CERT`/`KEY`/`NAMES`, `MDM_BROKER_LISTEN`, netboot paths | **Stays in the environment.** Shown read-only on the page ("restart to change"); a wrong value would stop the service from starting or lock everyone out, and it has to be known before the database is reachable |
| Environment, secrets | `MDM_KEK`, `MDM_ADMIN_TOKENS`, `MDM_FEED_KEYS` | **Never in the database, never shown.** The page shows only that they are set and the KEK's key IDs (never the key) |
| Environment, addresses | `MDM_PUBLIC_URL`, `MDM_BOOTSTRAP_URL`, `MDM_CA_SHA256`, `MDM_CONSOLE_URL` | **Read-only for now.** Changing them breaks enrolled devices' pinned address or every registered security key (WebAuthn relying party); moving them needs a guided migration (first-run setup and recovery in the web admin), not a text field |
| Environment, policy | `MDM_VAULT_APPROVAL`, `MDM_VAULT_RETENTION_DAYS`, `MDM_VAULT_KEEP_MIN`, `MDM_CONTENT_MAX_MB` | **Editable on the page**; when the environment variable is set it wins and the page shows the setting as locked by the environment, so an installation that pinned a value keeps it |
| Constants in code | session length (12 h), step-up window (5 min), password length (10), lockout (10 failures / 15 min), vault request lifetime (24 h) and approval use window (60 min), enrollment token lifetime (24 h) and uses (1), command expiry (7 days), online key lifetimes (730 / 365 days), device poll interval (300 s), device certificate lifetime (365 days) | **Editable on the page**, with the same values as defaults, so nothing changes until an admin changes it |
| Not configurable yet | idle session timeout, branding, helpdesk contact, default language, proxy for internet access, app update defaults | **New settings.** Those that belong to other work are registered here and marked *not in use yet* until that work reads them (see below) |

**Settings on the page** (category, key, default, range; permission to change):

| Category | Settings | Who may change |
| --- | --- | --- |
| Sign-in and sessions | `auth.session_hours` 12 (1–168), `auth.idle_minutes` 0 = off (0–1440), `auth.password_min_length` 10 (8–128), `auth.lockout_failures` 10 (3–100), `auth.lockout_minutes` 15 (1–1440), `auth.step_up_minutes` 5 (1–15), `auth.require_second_factor` on (off lets local accounts skip setting up a second step at sign-in; audited) | Owner (`setting.edit_security`) |
| Credential vault | `vault.approval_required` off (env `MDM_VAULT_APPROVAL`), `vault.request_hours` 24, `vault.approval_minutes` 60, `vault.retention_days` 365 (env), `vault.keep_min` 10 (env) | Owner |
| Signing and keys | `signing.policy_key_days` 730, `signing.command_key_days` 365 (30–3650), `devices.cert_days` 365 (30–1095) | Owner |
| Enrollment and devices | `enrollment.token_hours` 24 (1–720), `enrollment.token_max_uses` 1 (1–10000), `commands.expiry_days` 7 (1–90), `devices.poll_secs` 300 (60–3600), `content.max_upload_mb` 4096 (env `MDM_CONTENT_MAX_MB`) | Owner or Admin (`setting.edit`) |
| Branding | `branding.product_name` "MyDM", `branding.organization`, `branding.accent_color` (#rrggbb, empty = theme), `branding.sign_in_message` | Owner or Admin; public (sign-in page) |
| Helpdesk | `helpdesk.name`, `email`, `phone`, `url`, `hours` | Owner or Admin; public. Shown on the console sign-in page now; the tray and Android status screens get it from the tray thread's `agent_ui` work (default for `support_contact`) |
| Language | `locale.default` "en" (BCP 47 tag) | Owner or Admin; public. Read by the multi-language work |
| Internet access | `network.proxy_url` (http/https, no credentials in the URL), `network.no_proxy`, `network.proxy_username`, `network.proxy_password` (secret) | Owner. Read by `mdm-staging` for feeds in the upstream app updates work |
| App updates | `updates.approval` manual/automatic, `updates.quarantine_days` 7 (0–90), `updates.min_watch_hours` 24 (0–720): defaults for new app sources | Owner or Admin. Read by the upstream app updates work |

**Rules**

- **One registry in code** (`mdm_db::settings::REGISTRY`): key, category, type (integer with unit and range, boolean, choice, text, multi-line text, URL, e-mail, colour, language tag, secret), default, permission, whether it is public, the environment variable that locks it, and whether it is *live* or *not in use yet* (registered for work that hasn't merged). Every number keeps today's value as its default. Keys are never renamed or re-typed (rule 1): a changed meaning is a new key.
- **Precedence:** environment variable (locked) → value stored for the tenant → registry default. Readers go through `mdm_db::settings::Values`, cached for 10 seconds per process and dropped at once on a change in the same process, so every service picks up a change within 10 seconds without a restart.
- **Storage:** `server_settings` (current value per tenant and key, with a version counter) and `server_setting_versions` (insert-only history: who, when, old and new value, or "reset"). Values from a newer release that this release doesn't know are kept and ignored (must-ignore), so a rollback never loses them.
- **Secrets** (`network.proxy_password`, later SMTP and similar) are sealed under the rollable KEK (`<kek kid>$…`, bound to tenant and key as associated data), never returned by the API (only "set", by whom, when), never written to the audit log or the history, and re-wrapped under the newest KEK when `mdm-api` starts (audited as `setting.rewrapped`). Without `MDM_KEK` secret settings can't be set (503). A service that can't hold the KEK (staging) gets its own sealed copy, the way feed credentials do.
- **RBAC:** `setting.view` (every built-in role) reads the page; `setting.edit` (Owner, Admin) changes ordinary settings; `setting.edit_security` (Owner only) changes sign-in, vault, signing and proxy settings. API tokens can't be Owners, so security settings change only through an Owner's session or the bootstrap token. The console disables what the caller can't change; the server checks anyway.
- **Audit:** each changed key is one `setting.changed` or `setting.reset` entry (`setting:<key>`, old and new value; for secrets only that it changed), in the same transaction as the change.
- **Edits:** `PATCH /api/v1/settings` changes several keys in one transaction (`null` resets to the default); every value is validated against the registry, and the version the editor saw is checked so two admins can't overwrite each other unseen (`409`). `GET /api/v1/settings` returns the registry, effective values, sources and the read-only server configuration; `GET /api/v1/settings/history?key=` the history; the public `GET /api/v1/auth/branding` only the public settings, for the sign-in page.
- **Lock-out safety:** limits are bounded so an admin can't lock everyone out from the page (no zero-hour sessions, at most 15 minutes for step-up, lockout at least 3 failures); the bootstrap token always works, whatever the settings say.
- **Older agents:** nothing on the device API changes shape; `devices.poll_secs` is the value already sent in `poll_interval_secs`, and `devices.cert_days` only changes how long new certificates last.

### Device-side settings and group levels (approved and built 30 Nov 2026)

The next piece of the Settings page: the device-side numbers in `mdm.agent_config@1` (check-in interval, backoff, drift check, unlock challenge) set once for the tenant and, where needed, per device group. **No contract change:** it reuses the existing signed `mdm.agent_config@1` setting type, signed policy versions and the group manifest merge (`docs/contracts/v1.md` §5.3), so agents need nothing new.

- **Registry:** the six `mdm.agent_config@1` fields become registry entries in a new category "Devices: agent timing" (`agent.poll_interval_secs` and so on), with the schema's ranges and defaults, `Edit::Admin`, and a flag that marks them as delivered to devices rather than read by the server.
- **Group level:** `server_setting_overrides (tenant_id, device_group_id, key, value, version, updated_by, updated_at)` plus insert-only history, edited from the Settings page (pick a group, "Override for this group", "Use the tenant value"). Levels, most specific wins: group override, then tenant value, then registry default. A group can only set values inside the registry's range (the provider level comes with multi-tenancy).
- **Delivery:** for each device group the server keeps one *managed policy* `Settings: <group>` holding a single `mdm.agent_config@1` setting with the fully resolved values (tenant plus that group's overrides, so a group override never drops the tenant's other values). Saving tenant or group values publishes a new signed version of each affected managed policy and a new group manifest, exactly like publishing any policy (audited, rolled back by reassigning the previous version, visible on the Policies page but read-only there). It is assigned at priority 0, so a policy an admin writes with its own `mdm.agent_config@1` at a higher priority still wins as a whole (§5.3 merges whole settings, not fields); the page then shows that group as "set by policy <name>".
- **When nothing differs from the defaults**, no managed policy exists, so groups and agents see nothing new.
- **Overlap with `devices.poll_secs`:** the server-side `devices.poll_secs` (the `poll_interval_secs` hint in sync answers) stays, labelled "Check-in interval hint for agents without agent timing"; `agent.poll_interval_secs` is what agents that apply `mdm.agent_config@1` use. When an admin changes one, the page offers to set the other to the same value.
- **Older agents:** the Rust desktop agent doesn't apply `mdm.agent_config@1` yet and reports it `unsupported`, which counts as compliant (rule 5); Android applies it today. Adding it to the desktop agent is its own small change.
- **Effective view:** "Show values for a device" on the page resolves the device's groups, the merged policy and the source of each value (default, tenant, group override, or an admin's policy).
- **Not in this step:** a device level (policies are assigned to groups; a per-device level needs a contract change, a device-specific manifest), the provider level, and device-side settings other than agent timing (each future device-side number goes into a new `mdm.agent_config` major or a new `mdm.` type, never an edit of `@1`).
- **Security:** managed policies are signed with the policy key like any policy; changing tenant values needs `setting.edit`, group overrides also `group.edit` within the caller's group scope; every change is audited (`setting.changed`, `setting.override_changed`, `policy.published`).

## Storage limits and logging controls

Logs, monitoring data and cached app data have a storage budget on the server and on every device. By default the MDM may use at most 80% of the free space on its volume; when it reaches the budget, it deletes the oldest data first. Every log and monitoring source can be switched and tuned on its own.

**Storage budget:**

- **Default:** the MDM's own data plus 80% of the volume's current free space, recalculated hourly, so at least 20% of free space always stays free for everything else. Admins can set a fixed size or a different percentage instead, and a minimum free space that is never used (default 2 GB).
- **Watermarks:** pruning starts at 90% of the budget and stops at 80%, so it doesn't run constantly. If free space falls below the minimum, non-essential collection pauses and admins are alerted.
- **Where it applies:** the server (logs, event and monitoring history, inventory history, cached content and old app versions, local backups) and every agent (logs, offline queue, downloaded installers, local state).

**What goes first (oldest first within each step):**

1. Caches: installers already installed, app versions no longer assigned, old mirror files, and cached Windows updates no longer needed (see below)
2. Debug and trace logs
3. Info and warning logs
4. Monitoring events: USB, process, file and network activity
5. Inventory change history older than its minimum retention
6. Local backups beyond the minimum number kept
7. Audit log segments, only if allowed: each segment is first archived to the backup target with a signed checkpoint, so the hash chain stays verifiable

Never pruned: current device state, policies and versions in use, keys and certificates, and audit records not yet archived.

**Cached Windows updates:**

| Where | Kept | Removed first |
| --- | --- | --- |
| Server and edge caches | Approved updates that at least one device still needs; the current and previous month's scan catalog (`wsusscn2.cab`) | Superseded updates once every device reports a newer one installed; updates no device needs; older scan catalogs |
| Windows devices (agent cache) | Downloaded updates waiting for install or for the restart that completes them | Update files once installed and confirmed after restart; if space is short, pending downloads are dropped and fetched again later from the edge cache |
| Windows itself (optional) |  | After a cumulative update succeeds, the agent can run the Windows component store cleanup (DISM) to free space held by replaced system files; on by default, per-group setting |

- Cached updates count toward the MDM's storage budget on both server and devices, and appear as their own category on the Storage page.
- Approved updates still needed by a device are never pruned on the server; if the budget can't be met without them, admins are alerted instead.
- The same rules apply to Linux package caches (apt and dnf) on devices and old packages in the server mirrors.

**On devices that are offline for long:** the agent's queue keeps the latest inventory state, security events and audit records, drops the oldest monitoring events first, and reports "N events dropped" when it reconnects.

**Every log and monitoring source is controllable:**

| Source | Controls |
| --- | --- |
| Agent logs (per platform) | On/off, level (error to trace), max size, retention |
| Server service logs (per service) | Level, max size, retention |
| Inventory sections (hardware, apps, network, certificates, users) | On/off per section, scan interval |
| USB monitoring | On/off, which events, retention |
| eBPF process, file and network monitoring | On/off/audit per type, paths and programs included, rate limit, retention |
| Compliance check history | Detail level, retention |
| Install prompts, pauses and user choices | On/off, retention |
| MQTT, sync and webhook delivery logs | Level, retention |
| Admin audit log | Always on for admin actions; retention and archiving configurable |

- **Per scope:** each control can be set for provider, tenant, device group or a single device, like any other setting.
- **Temporary debug:** turn on debug logging for one device or group for a set time (for example 2 hours); it switches back by itself.
- **Forwarding:** any source can also be sent to a syslog server or SIEM (RFC 5424 or JSON) on the local network.
- **Console:** a Storage page shows usage per category, per tenant and per device, the current budget and a projection of when pruning will start.

## Compliance configuration

A compliance configuration is a versioned set of rules, built from CIS Benchmark recommendations, that the MDM can apply to devices and test them against. Each device gets a pass/fail result per rule, a score and an overall compliance state, with actions when it falls short.

**Building a compliance profile:**

- **Starting points:** CIS Level 1 and Level 2 for Windows 11, Windows Server, Ubuntu LTS, RHEL 9 and Android. Each rule carries its CIS recommendation number so auditors can trace it.
- **CIS hardening templates (built 1 Dec 2026, `feature/cis-templates`):** MyDM ships its own Level 1 and Level 2 hardening policies for Windows 11, Windows Server member servers, Ubuntu 24.04 (server and workstation), the RHEL 9 family (server and workstation) and Android as policy templates (`schema/templates/cis-*.json`, user guide `docs/CIS-HARDENING.md`). Each desktop template pairs enforcing settings (`windows.security_policy@1`, `windows.group_policy@1`, `windows.registry@1`; `linux.sysctl@1`, `desktop.password@1`, `desktop.screen_lock@1`) with a `desktop.compliance_profile@1` in audit mode that tests every included recommendation; recommendations without a MyDM setting are report-only. Titles and checks are MyDM's own wording and logic; rules carry only the CIS recommendation number and level of a named benchmark version, never CIS text, and the templates say they are not produced, certified or endorsed by CIS (owner to confirm this is acceptable under the CIS terms before release; the licensed XCCDF/OVAL import below stays the way to get full CIS content). The files are generated from one definition per recommendation in `schema/templates/cis/*.mjs` (`node schema/templates/cis/build.mjs`; CI checks them with `--check`), so the enforced value and its check can't drift apart; `mdm-api/tests/cis_templates.rs` evaluates each profile against a simulated device holding the enforced values. Follow-ups: setting types for what Linux can only report today (kernel module blacklist, sshd and sudo drop-ins, mount options, file permissions, auditd rules), a mount check "only if mounted" so optional-partition options can move back to Level 1, Android compliance checks, Windows Server domain controller and Debian templates.
- **Where rule content comes from:** CIS's machine-readable content requires a CIS SecureSuite membership, and shipping CIS content inside a product needs a CIS vendor agreement. The MDM therefore imports it from your own membership (XCCDF/OVAL or Build Kit files) through the staging bundle. Open alternatives can be imported too: ComplianceAsCode/SCAP Security Guide (CIS-aligned profiles for Linux), Microsoft Security Baselines and DISA STIGs. Check the CIS licensing terms for your use.
- **Tailoring:** admins turn rules off, change values (for example password length 14 instead of 12) and record a reason for each deviation; the profile shows how far it differs from the benchmark.
- **Exceptions:** per device or group, with a reason, an approver and an expiry date.
- **Versioning:** profiles are signed, versioned, rolled out by ring and can be rolled back, like policies.

**What each rule contains:** ID and title, benchmark reference, platform and level, severity, the **check** (how to test it) and the **remediation** (the setting that fixes it, applied through the existing plugins).

**Check types the agent understands:** registry value, local security and audit policy, service state, file presence, permissions and content, sysctl value, package installed or absent, mount options, firewall state, Android policy state (passcode, encryption, restrictions, patch level), and a restricted set of read-only commands. Imported XCCDF/OVAL content is converted into these types on the server; rules that can't be converted are flagged for manual review.

**Two modes per assignment:**

- **Audit:** test and report only, nothing changes. The usual first step.
- **Enforce:** test, apply the remediation for failing rules, test again and report.

**When devices are tested:** after every profile or policy change, daily, and on demand from the console. Offline devices test themselves on schedule, apply local actions and report when they reconnect.

**Overall compliance state** combines the profile result with other conditions admins choose: minimum OS version, maximum age of missing updates, disk encryption on, agent checked in recently, antivirus running, and on Android a basic integrity check (bootloader and verified boot state; Google's online integrity service isn't available offline).

**Actions when a device isn't compliant** (each with its own grace period):

1. Notify the user with what to fix
2. Mark non-compliant in the console and send a webhook
3. Restrict access: move it to a quarantine VLAN through RADIUS, block it from the mesh VPN, or pause work apps on Android
4. Lock the device after a set number of days

**Reporting:**

- Fleet dashboard: compliance rate by profile, group and platform, with the trend over time
- Rules failing most often, with the affected devices
- Per device: every rule's result with the actual value found, and changes in its timeline
- Signed, timestamped evidence reports (CSV and PDF) for auditors

**Database:** `compliance_profiles`, `compliance_rules`, `profile_versions`, `rule_exceptions` and `compliance_results` (device, profile version, rule, result, actual value, checked at), partitioned by month and covered by the storage budget.

## Platform implementation

The agent applies each setting type with the platform's native mechanism, listed below.

| Setting | Windows (agent as SYSTEM) | Android (fully managed; work-profile limits in Android management modes) | Linux (agent as root) |
| --- | --- | --- | --- |
| Password rules | Local security policy via secedit; MDM DeviceLock CSP later | setRequiredPasswordComplexity | PAM pwquality, login.defs |
| Screen lock timeout | Registry policy (InactivityTimeoutSecs) | setMaximumTimeToLock | GNOME dconf lock settings; TMOUT for shells |
| Hardening and group policy | Agent writes local Registry.pol files natively; registry, auditpol, Defender settings | User restrictions (no USB debugging, no unknown sources) | sysctl, sshd\_config, auditd, CIS checks; config-file rules stand in for group policy |
| Firewall | netsh advfirewall / PowerShell NetSecurity | n/a without VPN app | nftables or firewalld |
| Wi-Fi | netsh wlan add profile (XML), including 802.1X EAP | addNetwork via device-owner Wi-Fi config, WifiEnterpriseConfig for EAP | nmcli connection add, with 802-1x settings for EAP |
| CA certificates | Machine stores (system scope) or the user's policy store (user scope) | installCaCert | update-ca-certificates / update-ca-trust |
| Apps | msiexec / Add-AppxPackage / silent EXE | PackageInstaller session, silent | apt / dnf from local mirror |
| OS updates | wusa.exe with cached .msu, maintenance window | setSystemUpdatePolicy (window or postpone) | apt upgrade / dnf upgrade from mirror |
| Lock / wipe | Lock workstation; wipe via reset (BitLocker key escrowed) | lockNow, wipeData | Lock session; wipe = LUKS key destroy (optional) |
| Inventory | WMI / CIM | Build, device and app lists from Android APIs | /etc/os-release, dpkg/rpm, lshw |

The Windows column uses a plain agent first, because native Windows MDM enrollment is the hardest piece. Native enrollment can be added after v1 for organizations that need it.

## Windows group policy without a domain

No Windows Server or Active Directory is needed. Every Windows PC has local group policy, and the agent writes it directly; the MDM replaces the domain as the way policy is distributed.

**How the agent applies it:**

- **Administrative Template settings:** the agent writes the local `Registry.pol` files (machine and user, under `C:\Windows\System32\GroupPolicy`) itself, using Microsoft's documented file format, then triggers a policy refresh. No LGPO tool is needed, and settings show up in the Local Group Policy Editor and `gpresult` as normal policy.
- **Per-user targeting:** on Pro and above, separate local policies for administrators, non-administrators and specific users (multiple local group policy objects), so one shared PC can have different rules per user or per MDM group.
- **Security settings:** password and lockout policy, user rights and security options through a security template (`secedit`); audit policy through `auditpol`.
- **Startup, shutdown, logon and logoff scripts:** through local policy.

**Policy refresh (gpupdate) without a domain:**

- `gpupdate` and background refresh work on non-domain PCs; they process the local policy the agent writes.
- After each change the agent triggers the refresh itself through the same Windows function `gpupdate` uses (`RefreshPolicyEx`): machine policy from the agent service, user policy from the user-session helper in each signed-in session. An admin can also trigger "refresh policy now" from the console.
- The background refresh interval (default 90 minutes with a random offset) can be set through local policy like any other setting.
- Settings that only apply at sign-in or restart (for example folder redirection) go through the normal install prompt, with snooze limits and a deadline.
- The agent's own drift check runs regardless, so a policy changed locally is put back even between refreshes.

**Keeping policy definitions current by syncing them from clients:**

- Each Windows agent reports the ADMX and ADML template files in its `C:\Windows\PolicyDefinitions` folder, by hash. Windows updates and some app installs add or update these, so clients often have newer templates than any central copy.
- New or changed templates are uploaded once (deduplicated by hash) into a central template store per tenant, recording which Windows builds and app versions provide each one.
- The console always offers the newest definitions, and each policy shows where it is supported: for example "available on 85% of this group; missing on Windows 10 21H2 devices", taken from the templates' own supported-on data and the reported files.
- When templates for the same policy differ between versions, the newest is used for editing, and older devices only receive the parts they understand.
- Templates can also be added through the staging bundle: Microsoft's Windows, Edge and Office template packages, Chrome, Firefox and other vendors' templates. The console's language follows the tenant, falling back to English.

**Syncing existing policy from clients:**

- The agent reports each device's current policy: local `Registry.pol` contents, security template export, audit policy and, on domain-joined PCs, the domain's resulting policy (`gpresult`).
- **Capture as MDM policy:** an admin picks a well-configured reference PC and turns its current local policy into a new signed MDM policy in one step.
- **Drift and conflicts:** the console shows where devices differ from their MDM policy, and flags settings a domain policy overrides on domain-joined PCs.

**Importing GPOs:** backups from an existing domain (GPMC backups) and Microsoft's security baselines, which ship as GPO backups, can be imported and converted into MDM policy.

**What local policy can't do, and what replaces it:**

- **Group Policy Preferences** (mapped drives, printers, shortcuts, scheduled tasks, environment variables, files) only work from a domain, so the agent provides them as its own settings, applied by the service or the user-session helper.
- **Windows Home** doesn't process local group policy; only some registry-based policies work there, and the console marks this.
- **Domain-joined PCs:** domain policy overrides local policy; conflicts are flagged rather than fought over.

**Console:** a group policy editor with the familiar folder tree, explanations and supported-on details from the synced templates, search across all policies, and per-device resulting policy views.

## Windows service hardening

(Owner, 3 Dec 2026: plan asked for; the owner approved the plan and all seven decisions below as recommended the same day. Wire spec: contract §26 (`docs/contracts/v1.md`), awaiting the owner's approval; not built yet. Security path: service permissions, agent self-protection, a new setting type that can stop parts of Windows; the owner reviews the spec and the code. Builds on the CIS hardening templates, the compliance engine's `service` check, the app allow and block lists, and the unenroll that keeps the hardening.)

Two parts: **(A)** a setting type that hardens Windows services on managed PCs (start type, state, recovery, service SID, permissions), with ready-made baselines and per-service overrides, and **(B)** hardening of MyDM's own Windows service against being stopped, reconfigured or removed by anyone but the agent itself or a signed update. Linux systemd units are out of scope here (follow-up: `linux.systemd_unit@1` and sandboxing options for `mydm-agent.service`).

### What exists today

- The CIS templates set service start types with `windows.registry@1` (`HKLM\SYSTEM\CurrentControlSet\Services\<name>\Start = 4`) and test them with the compliance engine's `service` check (`expect.start`, `absent_ok`). That works but has gaps: a registry `Start` change only takes effect after a reboot and leaves a running service running; nothing reports `pending_reboot`; a service that doesn't exist gets a stray key unless the template marks it not `fixable`; recovery options, service SIDs and service permissions can't be set at all; undo puts back a registry value, not the service's state.
- The agent service `MyDMAgent` is installed by the MSI (`agent/packaging/mdm-agent.wxs`: `ServiceInstall` own process, automatic, LocalSystem) with Windows' default service permissions (Administrators may stop, reconfigure and delete it), no failure recovery actions (a crash leaves it stopped until the next boot), no service SID, and the default ACLs on `C:\Program Files\MyDM` and the state folder under `%ProgramData%`. A local administrator can stop or disable it with one command, and nothing reports that until the PC goes silent.

### A. Setting type `windows.service@1`

**One setting per service.** The setting's `id` is the service's short name in lower case (`spooler`, `remoteregistry`), so the existing merge (contract §5.3: identity `(type, id, scope)`, highest priority wins) gives per-service overrides for free: a baseline policy at low priority disables Print Spooler on every PC, and the print servers' group carries a higher-priority `windows.service@1` with id `spooler` and `startup: automatic`. No new merge rule, no list merging, and the console's group view shows which policy won for each service.

Fields (all optional except `name`; unset means "leave as it is"):

| Field | Values | Notes |
| --- | --- | --- |
| `name` | service short name | Must equal the setting id (case-insensitive); checked at publish |
| `startup` | `disabled`, `manual`, `automatic`, `automatic_delayed` | `ChangeServiceConfigW`; delayed start through `SERVICE_CONFIG_DELAYED_AUTO_START_INFO` |
| `state` | `stopped`, `running` | Enforced each round; `stopped` with `startup: disabled` is the usual pair. Stopping also stops dependent services only when `stop_dependents: true` (default false: the setting is then `failed` with the dependents named) |
| `absent` | `ok` (default), `report` | A service that isn't installed is compliant with `ok`; never creates a service or a stray registry key |
| `recovery` | `{first, second, subsequent: none\|restart\|reboot, reset_days, restart_delay_secs, on_non_crash_exit}` | `SERVICE_CONFIG_FAILURE_ACTIONS` and `_FLAG`. **"Run a program" is not offered** (it would be a way to run code as SYSTEM through a policy) |
| `sid_type` | `none`, `unrestricted`, `restricted` | `SERVICE_CONFIG_SERVICE_SID_INFO`; `restricted` only on an allow-list of services known to work with it (catalogue flag), otherwise refused at publish |
| `permissions` | `{preset: default\|locked\|custom, sddl?}` | The service object's DACL (`SetServiceObjectSecurity`). `locked` = SYSTEM full, Administrators query and start only, Interactive and Service query only. `custom` takes SDDL, parsed and checked at publish: must keep SYSTEM with full control, may not grant write, change-config or delete to Everyone, Users, Authenticated Users or Interactive |
| `os` | `{min_build?, max_build?, editions?, roles?}` | Where the setting applies: Windows build range, editions (`pro`, `enterprise`, `education`, `server`…) and roles (`workstation`, `server`, `domain_controller`). Elsewhere it is reported `not_applicable` (compliant). Lets one baseline cover Windows 7 to 11 and Server |

**Kernel drivers** (type `kernel`/`file_system` services) are in scope only for `startup: disabled` and only for a short list in the catalogue (e.g. `mrxsmb10`, the SMB 1 client on Windows 7 to 8.1); anything else of driver type is refused at publish, because disabling the wrong driver stops the PC from booting.

**Never disabled** (refused at publish, and refused again by the agent): services Windows can't run or stay manageable without (`RpcSs`, `DcomLaunch`, `RpcEptMapper`, `LSM`, `SamSs`, `EventLog`, `PlugPlay`, `Power`, `ProfSvc`, `BFE`, `mpssvc`, `CryptSvc`, `Dhcp`, `Dnscache`, `nsi`, `Winmgmt`, `Schedule`, `TrustedInstaller`, `msiserver`), MyDM's own service, and `Netlogon` on domain members. **Warned** at publish (an admin confirms): `WinDefend` and other security products' services (the security tools inventory tells whether another product protects the PC), `wuauserv`/`UsoSvc`/`BITS` (Windows updates and the WSUS route stop), `LanmanWorkstation`, `TermService` where remote assistance uses RDP, `W32Time` where `desktop.time@1` is set. The lists live in a catalogue (below) shared by server and agent.

**Protected services.** Some services refuse `ChangeServiceConfig` even from SYSTEM (`WinDefend`, `Sense`, `SecurityHealthService`, `WdNisSvc`, `AppIDSvc`, `WaaSMedicSvc`…). For `startup` the agent then writes the `Start` registry value (as the AppLocker work already does for `AppIDSvc`) and reports `pending_reboot` until a restart shows the new start type; if the registry key itself is owned by TrustedInstaller and refuses SYSTEM, the setting is `failed` with reason `protected`. The agent never takes ownership of a key or service to force a change.

**How the agent applies it** (new plugin `plugins/services.rs`, Windows only; Linux reports `unsupported`):

1. Read the current configuration through the Service Control Manager (windows-rs, never PowerShell or WMI, so it is the same on Windows 7's PowerShell 2.0) and record an undo entry the first time the agent changes anything: start type, delayed flag, state, failure actions, SID type, DACL.
2. Apply only what drifted, in the order permissions, SID type, recovery, startup, state.
3. Report per setting: `compliant`, `drifted` (put back this round), `pending_reboot`, `not_applicable`, `absent`, `failed` with a reason (`protected`, `dependents_running`, `access_denied`, `refused_critical`).
4. **Safe apply:** after a round that changed a service's startup or state, the agent watches the next sync. If the server can't be reached for `safe_apply_minutes` (default 30) and it could before the change, it undoes that round's service changes, reports `rolled_back` once it reconnects, and leaves those settings alone until a new policy version arrives (the same idea as the self-update watchdog). Off with `safe_apply: false` per setting.
5. Dropping the setting puts back the recorded values. Unenroll that keeps the hardening (contract §21) keeps `windows.service` (added to `KEEP_ON_UNENROLL`), with the undo records in `kept-settings.json` for `mydm-agent restore-settings`.

**Older agents and older servers (rule 5):** an agent without the plugin reports `windows.service@1` `unsupported` (compliant), so assigning a baseline never makes an older agent non-compliant, least of all the last Windows 7 agent release if it predates the type. The console shows "not applied: agent too old" per device so the admin knows the hardening isn't there.

### Inventory section `services` and the services catalogue

- **Inventory section `services`** (optional, `inventory::NEWER_SECTIONS`, older servers drop it): every service and driver with name, display name, type, start type, delayed flag, state, account, binary path, whether the binary is signed and by whom, SID type, and two findings: **unquoted path with spaces** and **binary or folder writable by non-administrators** (both classic local privilege-escalation paths), reported for every service, managed or not. Diffed per service in the change log, so a service that appears, changes account or changes binary shows up as an `inventory.changed` event.
- **Catalogue `schema/inventory/windows-services.json`** (embedded by `mdm-core`, like the security tools catalogue): known services with display name, what stops working when disabled, Windows versions that have it, default start type per version, flags (`critical`, `warn`, `protected`, `restricted_sid_ok`, `driver_disable_ok`) and references to the CIS recommendation number and Microsoft's guidance on disabling services. Written in our own words, as the CIS templates are.

### Baselines and templates

- **CIS templates switch to `windows.service@1`.** `schema/templates/cis/windows.mjs` section 5 generates `windows.service@1` settings (`startup: disabled`, `state: stopped`, `absent: ok`) instead of `windows.registry@1` `Start` values, and the "not fixable" distinction disappears (absent services are simply compliant). The compliance profile's `service` checks stay as they are. Policies already created from the old templates keep their registry values and keep working; the console offers **Compare and merge** against the new template (rule 7 note in `docs/UPGRADING.md`).
- **New templates** (`schema/templates/`): `windows-services-workstation` (Microsoft's and CIS's "safe to disable" list for Windows 10/11 workstations: Xbox services, Remote Registry, Fax, Retail Demo, Maps, Geolocation where not needed, SSDP/UPnP host, Internet Connection Sharing, Windows Media Player network sharing, Bluetooth only in a stricter "L2" variant), `windows-services-server` (Microsoft's guidance for Server with Desktop Experience, plus Print Spooler off on servers that aren't print servers; the domain controller role is excluded through `os.roles`), and `windows-services-legacy` for Windows 7 to 8.1 (HomeGroup Listener and Provider, Media Center services, SMB 1 client and server, Remote Registry, SSDP). Each template sets `recovery` for nothing and `permissions` for nothing: they only turn services off.
- **Per-service overrides** are a higher-priority policy on the group that needs the service, made from the console with one click on the service ("Keep enabled for group…").

### B. Hardening MyDM's own Windows service

Applied by the agent itself, at install and at every start, and checked every round; reported in a new inventory section `agent_protection` (each protection: on, off, drifted, unsupported), so tampering lands in the change log and fires `inventory.changed`.

| Protection | How | Default |
| --- | --- | --- |
| Recovery actions | Restart after 1 min, 1 min, 5 min; reset after 1 day; also on a non-crash exit (`SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`) | Always on (harmless) |
| Service SID | `unrestricted`, giving the identity `NT SERVICE\MyDMAgent` for ACLs | Always on |
| Folder ACLs | `C:\Program Files\MyDM`: Administrators and SYSTEM full (the MSI needs it), Users read and run. State folder: `NT SERVICE\MyDMAgent` and SYSTEM full, Administrators **read only**, nobody else. The device key and vault material are already sealed; the ACL keeps admins from editing state and policy caches by hand | Always on |
| Service lock | Service DACL preset `locked` on `MyDMAgent`: Administrators may query and start, not stop, pause, reconfigure or delete it. SYSTEM (and so the agent, signed updates and `msiexec` running as the Windows Installer service) keeps full control | On through `mdm.agent_protection@1` |
| Watchdog task | Scheduled task `\MyDM\Agent watchdog` as SYSTEM at boot and every 15 minutes: starts the service if stopped, sets its start type back to automatic | On through `mdm.agent_protection@1` |
| Tray and Ask IT tile | Binaries under Program Files only; the Ask IT DLL registered only while its setting is on (as today); the agent's pipe DACL unchanged | As today |

**Account:** the service stays **LocalSystem**: it manages services, BitLocker, local accounts, user profiles (loading `NTUSER.DAT`), drivers and S4U tokens for Ask IT, which a lesser account can't. To narrow it, a later step sets `SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO` to the privileges the agent really uses (measured in the lab across every plugin first: at least `SeTcbPrivilege`, `SeAssignPrimaryTokenPrivilege`, `SeIncreaseQuotaPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeSecurityPrivilege`, `SeShutdownPrivilege`, `SeTakeOwnershipPrivilege` only if a plugin proves it needs it), so a compromised agent process holds fewer privileges. Protected Process Light is out of reach (it needs an ELAM driver and Microsoft's signature).

**Setting `mdm.agent_protection@1`** (Windows now, Linux later): `service_lock` (bool), `watchdog` (bool), `uninstall_code` (bool, see open decision 5), `report_only` (bool: report drift without putting it back). Absent setting: the always-on protections only, so behaviour for sites that don't opt in changes only by recovery, SID and ACLs.

**What it can't do, said plainly in the guide:** a local administrator can still take ownership of the service or its key and remove the agent; the protections raise the bar, put it back where they can, and make it visible (change log event, the device's last report shows what was changed, then silence). The server already shows devices that stop checking in.

**Upgrades (rule 7):** the first agent release with these protections applies them on its first start after the update; `docs/UPGRADING.md` says so, and how to undo (`mdm.agent_protection@1` with everything off returns the service DACL and folder ACLs to Windows' defaults; uninstalling the MSI removes the task). The MSI's `ServiceControl` keeps working because `msiexec` runs as SYSTEM.

### Windows 7, 8 and 8.1

- All the APIs used exist since Vista (failure actions and their flag, delayed start, SID type, required privileges, `SetServiceObjectSecurity`); service triggers (7+) are not used. The plugin calls the SCM directly, so PowerShell 2.0 on Windows 7 doesn't matter.
- The service catalogue differs: no Xbox, Maps or Retail Demo services; HomeGroup, Media Center and SMB 1 exist; Remote Registry's default start type differs. The `os.min_build`/`max_build` fields and the `windows-services-legacy` template cover this; settings for services a version doesn't have are `absent` (compliant).
- Fewer protected services (no `WaaSMedicSvc`, `SecurityHealthService`), so fewer `pending_reboot` registry fallbacks.
- Ships with the Windows 7 to 8.1 agent build on `feature/win7-agent` once that is merged; until then those PCs report the type `unsupported`.

### Compliance reporting

- Per-setting states as above in the normal compliance report; `pending_reboot` counts as "needs attention" (amber), `not_applicable` and `absent` as compliant, `rolled_back` and `failed` as non-compliant with the reason.
- The compliance engine's `service` check is unchanged, so CIS profiles in audit mode keep reporting; the profile and the setting agree because they read the same SCM values.
- Console **Compliance** gets a "Services" tile: devices with drifted, failed or rolled-back service settings, and the privilege-escalation findings from the inventory (unquoted paths, writable binaries) as report-only findings.

### Console, API and CLI

- **Policy editor:** `windows.service@1` gets a dedicated editor (`x-editor: "services"`): pick several services at once from the catalogue or from what the fleet reports, each with what it does and what breaks when it's off; it writes one setting per service. Presets "Turn off", "Keep on", "Lock permissions".
- **Device page:** a **Services** section from the inventory (search, filter by start type, state, managed or not, findings), with the policy that manages each service and its state.
- **Fleet view:** `GET /api/v1/services` (services seen across devices with counts per start type and state; `device.view`), `GET /api/v1/services/{name}/devices`; `mydmctl services list|devices`. Overrides are made through the normal policy API; no other new write endpoints.
- RBAC: editing the settings needs `policy.edit` like any setting; `mdm.agent_protection@1` turning protections **off** is audited with a warning in the console.

### Build steps and exit tests

1. Contract §26 (setting types `windows.service@1` and `mdm.agent_protection@1`, inventory sections `services` and `agent_protection`, report states) for the owner's approval; schemas with `x-impact`; catalogue file.
2. Agent plugin with undo and safe apply; `FakeSys` tests for every field and refusal; server publish checks (name = id, never-disable list, driver list, SDDL rules) with tests; `tests/e2e.rs` case.
3. Inventory sections, change log, console editor, device section, fleet endpoint, `mdmctl`.
4. Agent self-protection (always-on part, then `mdm.agent_protection@1`), `docs/UPGRADING.md` entry.
5. CIS generator switched, new templates, `docs/CIS-HARDENING.md` and a new `docs/SERVICE-HARDENING.md`.
6. Later: required-privileges list from a lab measurement; uninstall code if decision 5 says so.

**Exit (lab):** Windows 11 VM: the workstation template turns off its services immediately (no reboot), a service started by hand is stopped again next round, Print Spooler stays on for a group with an override, a protected service reports `pending_reboot` then compliant after a restart, dropping the policy restores every start type, recovery and DACL; disabling `Dnscache` is refused at publish, and a policy that cuts the PC off (a test service set the lab makes critical to networking) is rolled back by safe apply; as a standard admin, `sc stop MyDMAgent` and `sc config MyDMAgent start= disabled` are refused with the lock on, a killed agent process is back within a minute, and the change log shows each attempt. Windows Server 2022/2025 VM with the server template. Windows 7 VM with the legacy template (SMB 1 off, HomeGroup off) once `feature/win7-agent` is on main. An older agent with the template assigned stays compliant (`unsupported`).

### Decisions (approved by the owner on 3 Dec 2026 as recommended, in bold)

1. **Scope:** services on managed PCs plus MyDM's own service, Windows only; Linux units later. **As written.**
2. **Shape:** **one setting per service (overrides through the existing merge)** vs one list setting with its own merge rule.
3. **Always-on agent protections** (recovery, service SID, folder ACLs) **on for every agent from the release that brings them**; the service lock and watchdog opt-in through `mdm.agent_protection@1`, **turned on in the new templates**.
4. **Kernel drivers:** **disable only for a short catalogue list (SMB 1)**, vs not at all.
5. **Uninstall code:** asking for an offline unlock code before the MSI removes the agent needs an MSI custom action, which msitools' wixl may not support. **Spike later; don't promise it now.**
6. **Required privileges:** **measure in the lab and add as step 6**, not in the first release (a missing privilege silently breaks a plugin).
7. **CIS templates:** **regenerate with `windows.service@1`**; policies made from the old templates stay as they are.

## USB device control

A `usb-control` plugin logs every USB device that is plugged in and can block devices by class or allow only listed devices by vendor and product ID (VID:PID), optionally down to a single serial number.

**Rules (`usb_control` setting):**

- **Modes:** monitor only; block listed devices; or block everything except the allow list. Each can start in audit mode, which logs what would be blocked.
- **Rule matches:** `vid:pid` (for example `0781:5583`), a whole vendor (`0781:*`), a serial number for one specific stick, or a device class (mass storage, phones over MTP/PTP, wireless adapters, printers, cameras).
- **Storage options:** block, read-only or allow for mass storage, separately from other classes.
- **Exceptions:** per user group, or time-limited for one device. Users ask for one with **Request approval** in the block notification, the dialog box or the tray's **Blocked → USB devices** list; an admin approves it in the same request flow as temporary admin rights (owner, 2 Dec 2026; "Blocked items: what users see and how they ask for approval").
- **Safety default:** keyboards, mice and hubs stay allowed unless a rule names them, so a policy can't lock users out. An optional strict mode also blocks unknown keyboards, against fake-keyboard attacks.

**How each platform enforces it:**

|  | Monitoring | Enforcement by VID:PID | Class and storage rules |
| --- | --- | --- | --- |
| Windows | Device arrival notifications in the agent service | Device installation restriction policies with allow and deny lists of device IDs, also applied to devices already installed | Device class restrictions; removable storage read or write deny |
| Linux | udev events read by the Rust agent | The kernel's USB authorization: new devices start unauthorized and the agent authorizes only allowed ones, the same mechanism USBGuard uses, with no extra service | Per-interface authorization; writes to USB storage refused by an eBPF hook, or storage mounted read-only where eBPF isn't available |
| Android | USB attach events (host mode) logged by the agent | Not available: Android doesn't let management apps block USB devices by ID (some phone makers offer their own APIs) | USB file transfer and external media restrictions; USB data turned off entirely where the hardware supports it |

**What users and admins see:**

- Users are told when a device is blocked, in the way the policy picks (`notify.user_style`: notification, dialog box, tray; default notification + tray), naming the device and offering **Request approval** (same pieces as app control, "Blocked items: what users see and how they ask for approval").
- The console lists every USB event (device, VID:PID, name, serial, class, user, time, allowed or blocked) and a fleet-wide catalog of devices ever seen, with names from the bundled USB ID database. An event can be turned into an allow rule in one click.
- Connected USB devices are part of the inventory and its change history; `usb.blocked` and `usb.connected` webhook events support alerting.
- **Database:** `usb_events` (device, time, vid, pid, serial, class, user, result); rules live in the signed policy like any other setting.

## Location, lost mode and power-off protection

A `location` plugin reports where devices are, sends a last location when a device shuts down or its battery is nearly empty, and puts lost devices into a locked lost mode. Power-off can be restricted so a thief can't simply switch a device off.

**Where the location comes from (works offline):**

|  | Satellite (GPS) | Network location |
| --- | --- | --- |
| Android | GPS through the platform location service; the device owner keeps location switched on | Known Wi-Fi networks and cell towers |
| Windows | Built-in GPS where present (Windows location service) | Known Wi-Fi networks and subnets |
| Linux | GPS through ModemManager or gpsd where present | Known Wi-Fi networks and subnets |

**Network location without internet:** online positioning services aren't reachable offline, so admins map their own Wi-Fi access points (BSSIDs), SSIDs and subnets to sites, buildings and floors. Devices then report "Warehouse B, floor 2" even without GPS.

**When locations are sent:**

- On a schedule when location tracking is on (default every 15 minutes), and after significant movement or a network change
- **At shutdown and power-off:** the agent sends its last known location and state the moment shutdown starts (Windows pre-shutdown notice, a systemd unit ordered before shutdown on Linux, the shutdown broadcast on Android). It sends the cached position at once rather than waiting for a new GPS fix, because shutdown leaves only seconds.
- **Last gasp:** when the battery drops below a set level (default 5%)
- **In lost mode:** every 2 minutes
- Offline devices queue locations and send them when they reconnect.

**Lost mode:**

|  | Android (fully managed and company-owned) | Windows | Linux |
| --- | --- | --- | --- |
| Lock | Full-screen lost-mode screen in lock task: message and phone number, nothing else usable | Locks immediately; only admins can sign in; message shown before sign-in | Locks sessions; user logins disabled; message on the login screen |
| Location | Frequent updates; on Android 13+ also through Android's own lost-mode location API | Frequent updates | Frequent updates |
| Extra protection | Sound at full volume on request; airplane mode and safe boot blocked | Optionally forces BitLocker recovery at next boot, so the disk can't be read without the recovery key | Optionally removes the TPM unlock from LUKS, so the next boot needs the recovery passphrase |
| Wipe | Optional automatic wipe after a set time in lost mode | Optional | Optional |

Lost mode is turned off by an admin, or offline with the challenge-response code (a new `EXIT_LOST` action).

**Locking power-off:**

|  | What can be locked | What can't |
| --- | --- | --- |
| Android | In kiosk and lost mode the power menu is hidden, so power-off and restart aren't offered; safe mode is blocked | Outside kiosk and lost mode Android offers no way to hide the power menu; holding the power button for a forced restart can't be blocked |
| Windows | Shut down and restart removed from Start, the sign-in screen and Ctrl+Alt+Del; shutdown right limited to admins; power button set to do nothing | Holding the power button cuts power in hardware |
| Linux | Power-off and reboot denied to non-admins by policy rules; power key ignored; desktop power options hidden (GNOME and KDE) | Holding the power button cuts power in hardware |

Because a hardware power cut can't be prevented, the shutdown and last-gasp reports exist so the last location is known anyway.

**Privacy and control:**

- Location tracking is off by default and turned on per group; lost mode and power-off locking are separate settings.
- BYOD work profiles never report location. Company-owned work profiles report it only in lost mode, as Android requires.
- Users see in the agent UI when location is being collected.
- Viewing locations needs the `device.locate` permission, every view is audited, and lost mode can require a second admin's approval. Check local privacy and employment law before turning tracking on.
- Location history is kept 30 days by default, within the storage budget.

**Console:** a map of current and past locations, using map tiles from a local OpenStreetMap extract imported through the bundle (optional), or site and floor names where no map is loaded. Webhook events `device.location` and `device.lost_mode`. **Database:** `device_locations` (device, time, latitude, longitude, accuracy, source, site, trigger) and `location_sites` (BSSIDs, SSIDs, subnets → site, building, floor).

## Built-in certificate authority

On first setup the MDM generates its own root CA and intermediate CAs, and every device receives the root during enrollment. No external PKI is needed, although the MDM can chain to one if you have it.

**Hierarchy (created by the setup wizard):**

| CA | Signs | Lifetime | Key kept |
| --- | --- | --- | --- |
| Root CA | The intermediate CAs only | 15 years | Offline: exported to encrypted removable media or a hardware token after setup, and removed from the server |
| Device identity CA | Device client certificates for mTLS (API, MQTT, sync) | 5 years | On the server, encrypted |
| Server TLS CA | Certificates for the console, API, MQTT, edge caches, Headscale, DERP relays, RADIUS | 5 years | On the server, encrypted |
| Network CA | Wi-Fi and wired 802.1X client certificates for devices and users | 5 years | On the server, encrypted |
| Code-signing CA (optional) | The WSUS publishing certificate for locally published updates, when the WSUS channel is used | 5 years | On the server, encrypted |

The Ed25519 keys that sign policies, commands and releases stay separate from this hierarchy, so a leaked TLS key still can't forge a policy (see Key inventory and rotation).

**Engine:** the `mdm-pki` service, built on the rcgen crate and the only process that can read the CA keys. It issues and renews device, server and network certificates and publishes CRLs. It also runs an ACME server for all platforms (see ACME for all platforms below), and a SCEP endpoint only if an outside system requires it.

**Distribution at enrollment:**

1. **First contact is pinned, never trust-on-first-use:** Android gets the root's hash in the QR code; Windows and Linux installers built by the MDM embed it; OIDC enrollment links include it.
2. The enrollment response includes the root and intermediate certificates. The agent checks them against the pinned hash before using them.
3. The agent installs the root into the device's trust store, so browsers and other apps also trust the MDM's internal services (console, app store, mirrors):
   - Windows: local machine Trusted Root store (plus Trusted Publishers for the code-signing CA, if enabled)
   - Linux: system trust store via `update-ca-certificates` or `update-ca-trust`
   - Android fully managed: system-wide through the device-owner API; work profile: inside the work profile only
4. The device then gets its own identity certificate from the Device identity CA, with its key created on the device (TPM or Android Keystore where available).

**Android caveat:** apps built for Android 7 and later ignore CAs added by an admin unless they opt in. The MDM agent pins the root itself, and Chrome accepts admin-installed CAs, but other third-party apps that must reach internal services may need a network security config that trusts them.

**Running it:**

- **Server certificates** renew automatically through ACME, every 90 days.
- **Device certificates** last 1 year and renew automatically at 70% of their lifetime over mTLS; retired devices are revoked at once.
- **Revocation:** CRLs are published at a URL on the MDM and checked by the API, the MQTT broker and RADIUS. OCSP is optional.
- **Rotation:** a new intermediate or root is pushed to devices in a signed policy before it is used (the pin set in Certificate pinning holds old and new). A root change needs the offline root key and two admins.
- **Corporate PKI option:** instead of a self-made root, the MDM's intermediates can be signed by your corporate root, so existing devices already trust them.
- **Console:** a PKI page shows the hierarchy, expiry dates, issued and revoked certificates, and lets admins download the root for devices the MDM doesn't manage.
- **Database:** `cert_authorities` (role, certificate, encrypted key reference, not\_after, parent) alongside `issued_certs`.

**ACME for all platforms:**

`mdm-pki` also runs an ACME server (the protocol Let's Encrypt uses, RFC 8555), so any machine on the network can get and renew certificates from the internal CA automatically.

- **Clients:** standard ACME clients work unchanged: win-acme or Posh-ACME on Windows, certbot, acme.sh, Caddy or Traefik on Linux. The MDM agent also has a built-in ACME client on Windows, Linux and Android, driven by an `acme_cert` policy setting.
- **Built-in client use:** the agent requests a certificate for the names in the policy, installs it where the policy says (Windows certificate store and IIS binding, a file path for nginx or Apache on Linux, the KeyChain on Android for apps that need it), renews it at two-thirds of its lifetime, and reports expiry.
- **Who may ask:** ACME accounts must be bound to the MDM with external account binding keys. Enrolled devices get theirs automatically; other servers get one from an admin. Unknown clients are refused.
- **Which names:** each binding has a name policy, for example `*.site-a.corp.lan` for one group, so a device can't request a certificate for another team's server.
- **Challenges:** HTTP-01 and TLS-ALPN-01 work inside the offline network because the CA reaches hosts directly. DNS-01 works with internal DNS servers that accept dynamic updates (RFC 2136). For enrolled devices, the MDM's own device identity can stand in for a challenge, since it already knows which device owns which name.
- **Lifetimes:** 90 days by default, shorter if wanted; revocation through ACME or the console, published in the CRL.
- **Issued from:** the Server TLS CA, so every device that trusts the MDM root trusts these certificates.
- **Security:** ACME is off until an admin enables it, and every issuance is in the audit log.

## Expired certificates and reconnecting

A device that has been offline for a long time may come back with an expired device certificate, a wrong clock, or a server that has since rotated its CAs. The MDM handles each case so the device can still renew, receive commands and be unenrolled, without weakening normal security.

**Prevention:** device certificates renew at 70% of their lifetime and immediately on reconnect if overdue. The console lists devices whose certificates will expire while they are offline, so admins can act early.

**Recovery endpoint for expired device certificates:**

- The gateway accepts an expired device certificate only on a restricted recovery path (`/device/v1/recover`), and only if it was issued by one of the MDM's CAs (current or retired), isn't revoked, belongs to a device that isn't retired, and the device proves it holds the original private key.
- The grace window is 180 days after expiry by default (configurable). Within it the device gets a new certificate at once and carries on as normal.
- Through the recovery path the device can only renew, report and receive pending unenroll or wipe commands; everything else requires a valid certificate.
- **Beyond the grace window:** the agent shows "Re-enrollment needed". The device re-enrolls into its existing record, keeping its configuration, either by the user signing in with OIDC or with a re-enrollment code or QR from an admin; it must also prove it holds its old key.

**Unenrollment never gets stuck on certificates:**

- Unenroll and wipe commands are signed with the command signing key, so their validity doesn't depend on the TLS certificate.
- A device with a pending unenroll can always collect it through the recovery path, even after the grace window, unless an admin has explicitly blocked it.
- At the unenroll deadline the device is marked "unenrolled, not confirmed" and limited to the recovery path, rather than cut off completely, so a late device still unenrolls when it returns.
- The offline challenge-response code and a signed unenroll file on USB work with no network at all.

**Server and CA changes while a device was away:**

- New CAs are cross-signed by the previous ones and the root lives 15 years, so a device that missed a rotation still validates the server through its old pin and then receives the new pin set.
- Retired intermediate CAs stay known to the server for recovery, though they no longer issue certificates.

**Wrong device clocks:** a reset clock (for example a dead CMOS battery showing the year 2000) makes valid certificates look expired or not yet valid. The agent detects an impossible time (earlier than its last known good time or its own build date) and uses its last known good time for validation until it can sync. The server includes a signed timestamp in every response, and the agent can set the system clock from it when no other time source is available.

**Devices that never come back:** per group, admins choose what an agent does after a long time without contact (default 365 days): keep enforcing (default), show a notice, lock, release itself or wipe.

**Console:** a certificate health view with expired, expiring-while-offline and in-recovery devices, and actions to extend one device's grace window, issue a re-enrollment code, or unenroll.

## Time synchronization (optional)

Offline networks can't reach public time servers, and certificates, logs and schedules all depend on correct clocks. The MDM can therefore act as the network's time source and configure devices to sync with it. It is off by default and turned on per group.

**Time service on the server:** an optional `mdm-time` service in the `mdm` container, built on ntpd-rs (an open-source NTP implementation in Rust), serves NTP (UDP 123) and secure NTS (TCP 4460 for key exchange). Its own time comes, in order of preference, from:

1. A GPS or PPS receiver attached to the server
2. An existing internal time source (a network time appliance or domain controllers)
3. Its own clock, kept in agreement across cluster nodes, with a console warning that drift isn't corrected

**How each platform is configured (`time_sync` setting):**

|  | Sync method | Secure NTS | Notes |
| --- | --- | --- | --- |
| Windows | Windows Time service pointed at the MDM's time servers | No (Windows Time doesn't support NTS) | Sync interval and max correction set by policy |
| Linux | chrony where installed, otherwise systemd-timesyncd | Yes with chrony | The agent writes the server list and restarts the service |
| Android (fully managed) | Automatic network time where the phone has cellular time; otherwise the agent sets the clock from the MDM's signed time | n/a | Android doesn't let management apps change its NTP server; setting the clock directly requires automatic time to be off, which the policy can choose |
| Android (work profile) | Not managed | n/a | The phone keeps its own time settings |

- **Signed time fallback:** on every platform, if normal sync fails, the agent can still correct a badly wrong clock using the signed timestamp in MDM responses (see Expired certificates and reconnecting).
- **Time zone (optional):** the same setting can set the device time zone (Windows `tzutil`, Linux `timedatectl`, Android device-owner API).
- **Monitoring:** each device reports its clock offset and sync source; "clock within N seconds" can be a compliance condition (default 5 minutes), and large offsets raise an alert.
- **Configurable:** time servers, NTS on/off, poll interval, maximum allowed offset, whether Android automatic time is turned off, time zone.

## Certificates and WPA-Enterprise (802.1X / RADIUS)

The MDM deploys trusted CA certificates, issues client certificates, and configures Wi-Fi and wired networks that use 802.1X with a RADIUS server. EAP-TLS with device or user certificates is the recommended method; PEAP and EAP-TTLS with passwords are also supported.

**CA certificates (`ca_cert` setting):**

- Root and intermediate certificates, each referenced by hash from the content store.
- `purpose`: `system` (trusted by the whole OS and browsers) or `wifi` (used only to check the RADIUS server). On Android, Wi-Fi-only CAs are not added to the system trust store, which keeps the device's trust list small.

**Windows: system and user certificates:**

On Windows, CA and client certificates can go into the machine's stores (system) or into a specific user's stores (user), chosen per setting with `scope: system | user`.

|  | System scope | User scope |
| --- | --- | --- |
| Trusted CAs | Local machine Trusted Root, Intermediate, Trusted Publishers or Trusted People | The user's policy certificate store (the same place Group Policy uses), so no confirmation prompt appears |
| Client certificates | Local machine Personal store, key in the TPM where available; for machine Wi-Fi/802.1X, VPN and services | The user's Personal store, key in the user's TPM-backed key store; for user Wi-Fi/802.1X, VPN, browser sign-in and email |
| Who installs it | The agent service (runs as SYSTEM) | The user-session helper, running as that user; it installs at sign-in and on policy change |
| Who it applies to | Everyone on the machine | Only users whose OIDC or local groups match the policy |
| Removal | When the policy is removed or the device is retired | Also when the user leaves the group or the account is removed |

- **Targeting:** user-scoped certificates follow the user, so on a shared PC each user gets only their own.
- **Why the policy store for user CAs:** adding a root to a user's own Trusted Root store makes Windows ask the user to confirm. The policy store avoids that prompt and stops users from removing the certificate.
- **Reporting:** the console shows per device which certificates are installed for the machine and for each user, with expiry dates.
- **Linux and Android:** Linux has a system trust store, and per-user browser stores can be added later if needed; Android already separates device-wide from work-profile certificates.

**Client certificates (`client_cert` setting):**

- The MDM runs a separate issuing CA for network certificates, apart from the CA that signs device mTLS certificates. Alternatively it can request certificates from an existing PKI over SCEP or EST, for example Microsoft AD CS through NDES, or step-ca.
- Templates define subject and SAN (device ID, hostname, user email or UPN from OIDC), key type, validity and whether the certificate is per device or per user.
- The private key is generated on the device and never leaves it: Windows TPM-backed key storage where available, a root-only key file or keyring on Linux, and the Android KeyChain through the device-owner or profile-owner API.
- Certificates renew automatically at 70% of their lifetime. Retiring a device or removing a user revokes them; the MDM publishes a CRL that the RADIUS server checks.

**Network profiles (`wifi` and `wired_8021x` settings):**

| Field | Values |
| --- | --- |
| Security | open, WPA2/WPA3 personal (PSK/SAE), WPA2/WPA3 enterprise |
| EAP method | EAP-TLS, PEAP, EAP-TTLS |
| Inner method (PEAP/TTLS) | MSCHAPv2, PAP, GTC |
| Identity | Outer anonymous identity, inner identity from user or device variables |
| Server validation | CA certificate(s) by hash + RADIUS server domain name, both required |
| Client certificate | Template name (EAP-TLS) |
| Other | Hidden SSID, auto-connect, machine vs user authentication (Windows), proxy |

**How each platform applies it:**

|  | Windows | Linux | Android |
| --- | --- | --- | --- |
| CA certificates | Root or intermediate store | System trust store; Wi-Fi CAs stored only in the connection | System store via device owner, or Wi-Fi config only |
| Client certificate | Key created via certificate enrollment API, TPM where present | Key file readable only by root, referenced from the connection | `installKeyPair` into KeyChain, referenced by alias |
| Wi-Fi 802.1X | WLAN profile XML with EAP config, `netsh wlan add profile` | NetworkManager connection with `802-1x.*` settings via `nmcli` | `WifiEnterpriseConfig` with CA, domain match and client key |
| Wired 802.1X | Wired AutoConfig service, `netsh lan add profile` | NetworkManager ethernet with 802.1X | n/a |
| Machine auth before sign-in | Yes (machine certificate) | Yes (system connection) | n/a |

**Rules and limits:**

- The policy is refused unless it names both a server CA and a server domain. Skipping server validation lets fake access points capture credentials, and Android 11 and later refuse it anyway.
- PEAP passwords: the MDM never stores users' directory passwords. Users type them once on the device, or a per-device service account password is used.
- On BYOD work profiles, Android limits what the work profile can configure for Wi-Fi; test your models, and prefer EAP-TLS with the certificate in the work profile.
- For fully offline sites, an optional FreeRADIUS container can run alongside the MDM. It trusts the MDM's issuing CA, checks its CRL and assigns VLANs from MDM groups. An existing RADIUS server such as Microsoft NPS works the same way.
- **Database:** `cert_templates`, `issued_certs` (serial, device or user, template, not\_after, revoked\_at) and `network_profiles`.

## Android management modes

The Android agent supports three modes, chosen per enrollment: fully managed for company devices and kiosks, a work profile on personal phones (BYOD), and a work profile on company-owned phones that staff may also use personally.

|  | Fully managed | Work profile on personal device (BYOD) | Work profile on company-owned device |
| --- | --- | --- | --- |
| Agent role | Device owner | Profile owner of the work profile only | Profile owner with organization-owned rights (Android 11+) |
| Enrollment | QR on a factory-reset device | User installs the company portal and signs in with OIDC; the app creates the work profile | QR on a factory-reset device; the agent picks work-profile mode during setup |
| Passcode and screen timeout | Device | Separate work passcode, plus minimum device screen lock and timeout | Work passcode and device-wide rules |
| Apps and app store | Whole device | Work profile only, shown with a briefcase badge | Work profile; personal apps can be blocked by list |
| Allow and block lists | Whole device | Work profile only | Work profile, plus a block list for the personal side |
| Wi-Fi, CA certificates, VPN | Device-wide | Used by work apps only | Work apps; some device-wide Wi-Fi rules |
| OS updates | Schedule and defer | None | Schedule and defer |
| Hardening | Full set | Work profile restrictions, such as no copy-paste or sharing from work to personal | Work restrictions plus device-wide ones, such as camera or USB |
| Inventory the admin sees | All apps and device details | Work apps and basic device facts only, never personal apps or location | Work apps and device facts; personal apps not listed |
| Kiosk mode | Yes | No | No |
| Remote wipe | Factory reset | Remove the work profile only | Remove the work profile or factory reset |
| Unenrollment | Offline code (see kiosk section) | The user can always remove the work profile in Settings | Offline code; user cannot remove it alone |

**How it fits the rest of the design:**

- **Policies:** settings carry a `scope` of `device`, `work_profile` or `personal`. The agent applies each to the right side and reports "not allowed in this mode" rather than failing, so one policy can target all three kinds of device.
- **Device groups by mode:** the console creates a group per mode automatically, so BYOD phones can get lighter policies than company ones.
- **Privacy notice:** on BYOD, the company portal shows what the admin can and can't see before enrollment, and the console hides personal data by design.
- **Compliance:** a non-compliant BYOD phone loses access to work apps (they are paused) until it complies. On company-owned phones, the personal apps can also be paused after a grace period.
- **Offline:** BYOD phones get the agent APK from the company portal link on the local network, or from Google Play where it is reachable. Work profile apps install from the local content store as in other modes.
- **Removal detection:** Android doesn't reliably tell the server when a user removes the work profile, so a removed profile and a phone that is simply offline look the same. A BYOD phone silent for longer than the backoff cap is first shown as offline, like any device. Only after a longer, separate window (default 30 days, configurable per group) is it marked "work profile likely removed": its mesh access is removed and its certificate is limited to the recovery path rather than revoked, so a phone that was merely away still reconnects and carries on. The record becomes unenrolled after the unenroll deadline (default 90 days) or at once if an admin confirms it.
- **Database:** `devices` gains `management_mode` (`fully_managed`, `byod_work_profile`, `cope_work_profile`).

## Android kiosk mode and QR provisioning

Both are Android-only plugins (`kiosk`, `provisioning`). Admins set them up in the console; forms are built from each plugin's schema.

**Kiosk mode (`kiosk` setting type):**

| Console option | How the agent applies it |
| --- | --- |
| Mode: single app or multi-app launcher | Single: `setLockTaskPackages` + `startLockTask` on that app. Multi: the agent's own launcher shows only allowed apps |
| Allowed apps | Lock-task allow list; all other apps hidden |
| System UI: home, recents, notifications, status bar, power menu | `setLockTaskFeatures`, `setStatusBarDisabled` |
| Keyguard (lock screen) off | `setKeyguardDisabled` |
| Screen always on while charging | Global setting `stay_on_while_plugged_in` |
| Block safe boot, factory reset, USB file transfer, adding users | User restrictions via `addUserRestriction` |
| Start on boot | Agent set as the persistent home app |
| Admin exit PIN | Hidden gesture + PIN, stored as a hash; exit is logged and reported |
| Branding | Wallpaper, title, colors from the content store |

Kiosk profiles are policies like any other: versioned, signed, assigned to device groups, with rollback. Turning kiosk off is a new policy version.

**Kiosk launcher app:**

- The kiosk launcher is a fork of AOSP Launcher3, the open-source launcher the Pixel Launcher is built on, so it looks and feels like a Pixel home screen. It is set as the persistent home screen while kiosk is on and shows only the allowed apps; nothing else can be opened, and Back and Recents do nothing.
- Single-app mode starts the one allowed app straight away and relaunches it if it closes.
- After a reboot, the launcher comes back automatically and locks the device again.
- A hidden gesture (7 quick taps in the top-left corner) opens the admin unlock screen.

**Pixel look, built on Launcher3:**

- **Why not the Pixel Launcher itself:** it is Google's closed-source app and can't be modified or redistributed. Launcher3 (Apache 2.0 licence) gives the same layout, animations and Material You colours from the wallpaper.
- **Not Lawnchair:** it is a popular Pixel-style fork, but it is GPLv3 and past versions were reported to include decompiled Pixel Launcher code. Forking Launcher3 directly avoids both issues.
- **What we change:** the home screen and app drawer show only allowed apps; editing, widgets, wallpaper picker, settings and search are removed; the layout is locked. Kiosk title, wallpaper and icon grid come from the kiosk profile.
- **What we leave out:** the Recents/gesture-navigation part of the Pixel launcher only works when built into the system image, and kiosk mode disables Recents anyway.
- **Hidden admin gesture** and the unlock screen are added as a small module, keeping changes to Launcher3's own code minimal so it is easy to update.
- **Keeping current:** rebase on Launcher3 from each new Android release. Budget 2–3 extra weeks in phase 4, plus a few days per Android release.

**Optional settings view and app store button (all Android screens):**

Every Android screen the MDM provides can show two optional entry points: "Device settings", a read-only view of what the MDM has configured, and "App store", which opens the internal app store. Admins turn each on or off in the console with an `agent_ui` policy setting, per device group.

| Screen | Where the buttons appear | App store opens |
| --- | --- | --- |
| Kiosk launcher (multi-app) | Small icons in the top bar, or as tiles in the app grid | Only apps that are both available in the store and in the kiosk allow list |
| Kiosk launcher (single-app) | Not shown by default; can be reached through the admin gesture | Not available |
| Fully managed, no kiosk | MDM app icon in the normal launcher | Full store for the user's groups |
| Work profile (BYOD and company-owned) | Company portal app, with the work badge | Work apps only, installed into the work profile |

**What the settings view shows** (each part can be hidden by the admin):

- **Device:** device ID, management mode, enrolled user, groups, MDM server, support contact.
- **Status:** policy revision, last check-in, channel (MQTT or HTTPS polling) and current backoff, overall compliance.
- **Settings applied:** passcode rules, screen timeout, restrictions, kiosk profile, allow or block lists, update schedule, each with its compliance state and a short reason when it fails.
- **Network and certificates:** Wi-Fi networks with their security type and EAP method, installed CA and client certificates with expiry dates, mesh VPN status.
- **Apps:** managed apps with installed and target version, pending updates.
- **Privacy (work profile):** what the organization can and can't see on this phone.
- **Actions:** "Sync now", "Pause downloads and updates" (up to 7 days), "Request removal from management" and "Send logs to IT", each of which can also be turned off.

**Rules:**

- Read-only: nothing can be changed from the settings view.
- Secrets are never shown: no Wi-Fi passwords, private keys, offline secrets or reset tokens.
- Both entry points open inside lock task in kiosk mode, so they can't be used to leave the kiosk.
- `agent_ui` options: `show_settings` (off / basic / full), `show_app_store` (on / off), `show_sync_button`, `show_send_logs`, `support_contact`.

**Offline unlock with a device-unique code:**

Each device gets a random 32-byte secret at enrollment, sent over mTLS (never in the QR) and kept encrypted with a hardware-backed Android Keystore key. The server stores its copy encrypted.

1. The unlock screen shows the device ID, a random 8-digit challenge and two actions: exit kiosk mode, or remove the device from the MDM.
2. The user reads the device ID and challenge to an admin, who enters them in the console's offline unlock page.
3. The console computes an 8-digit response from the device secret, the action, the device ID and the challenge (HMAC-SHA256, truncated as in HOTP). The request is logged with the admin's name.
4. The device computes the same value and compares. It works with no network on either side of the phone call.

- **Unique and single-use:** a code only works for one device, one action and one challenge. The challenge changes after every attempt and expires after 15 minutes.
- **Brute-force protection:** after 5 wrong codes, the screen locks for 1 minute, doubling up to 1 hour.
- **Exit kiosk:** lasts the time set in the profile (for example 30 minutes), then kiosk mode returns by itself. Setting 0 keeps it off until the next policy.
- **Local admin PIN (optional):** a profile can set a PIN, stored as a salted PBKDF2 hash. It can exit kiosk mode but can never unenroll.
- **Unenroll:** the profile chooses "release" (removes all controls and gives up device owner, keeping data) or "wipe" (factory reset). Release relies on an Android call that Google has deprecated, so test it on your device models.
- **Audit:** every exit, unenroll and failed attempt is stored on the device and uploaded at the next sync; the console flags devices that were unlocked offline.
- **Database:** `devices` gains `offline_secret_enc`; `audit_log` records each code an admin generates.

**QR provisioning:**

1. In the console, the admin picks a device group, token expiry and maximum uses, and optionally Wi-Fi (SSID, security type, password, hidden) and a kiosk profile to apply on first boot.
2. The server builds the standard Android provisioning JSON and shows it as a QR code to print or display.
3. On a factory-reset device, tapping the welcome screen 6 times opens the QR scanner. The device joins the Wi-Fi from the QR, downloads the agent from the local server, checks its signature checksum and makes it device owner.
4. The agent reads the enrollment token and server details from the admin extras, enrolls over mTLS and pulls its policy.

The QR carries these fields:

```json
{
  "android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME": "org.example.mdm/.AdminReceiver",
  "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION": "http://mdm.lan/agent/mdm-agent.apk",
  "android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM": "<base64url SHA-256 of the APK signing cert>",
  "android.app.extra.PROVISIONING_WIFI_SSID": "Warehouse",
  "android.app.extra.PROVISIONING_WIFI_SECURITY_TYPE": "WPA",
  "android.app.extra.PROVISIONING_WIFI_PASSWORD": "…",
  "android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED": true,
  "android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE": {
    "server_url": "https://mdm.lan",
    "enroll_token": "…",
    "ca_sha256": "…",
    "kiosk_profile": "front-desk"
  }
}
```

- **Wi-Fi fields are optional.** Leave them out when the device already has network, for example over Ethernet.
- **Trust:** a new device does not trust your local CA. Serve the APK from a plain HTTP URL on the LAN or with a publicly trusted certificate; the signature checksum protects integrity. The optional `ca_sha256` extra lets the agent pin your CA once installed. Test both on your phone models.
- **The QR is a secret:** it holds a Wi-Fi password and an enrollment token. Tokens expire, have a use limit and are scoped to one device group; printed kiosk QR codes should use a short-lived token or a guest Wi-Fi.
- **Database:** `enrollment_tokens` gains `max_uses`, `use_count`, `wifi_profile_id` and `kiosk_profile_id`. Wi-Fi passwords stay encrypted at rest and only appear in the generated QR.

## Google Android Management API (AMAPI) compatibility

The Android agent works in two ways from one Java codebase, chosen per enrollment: **offline mode** (the default), where it is its own device owner and talks only to the MDM, and **AMAPI mode**, for sites that can reach Google, where Google's Android Management API and its Android Device Policy app manage the device and the MDM drives them. Policies, the console and reporting are the same in both modes; only the path to the device changes.

**Why both:** AMAPI is Google's supported way for EMMs to manage Android, gives access to managed Google Play and Google's integrity checks, and avoids maintaining device-owner code for every Android release. But it needs the internet and Google's cloud for every change, so it can't serve air-gapped sites. Offline mode stays the default and the only mode for offline sites.

| | Offline mode (default) | AMAPI mode (optional, per tenant or device group) |
| --- | --- | --- |
| Device or profile owner | The MDM's Java agent (custom DPC) | Android Device Policy (Google) |
| Role of the MDM's Java app | Agent: applies every setting itself | Extension app through the AMAPI SDK: company portal, settings view, app store screen, inventory extras, MQTT messages, local commands; kiosk launcher as the kiosk app |
| Enrollment | QR with the local server, token or OIDC | AMAPI enrollment token in the QR (`afw#setup`, zero-touch or QR from the console), then the extension app signs in to the MDM |
| Policy path | Signed MDM policy, pulled from the MDM | MDM policy translated to an AMAPI `Policy` resource and patched through the API; Android Device Policy enforces it |
| Commands | Signed, over MQTT or HTTPS polling | AMAPI `devices.issueCommand` (lock, reset password, reboot, lost mode, clear app data, relinquish ownership) and `devices.delete` for wipe; MDM-only actions go to the extension app over MQTT |
| Status and compliance | Agent reports to the MDM | AMAPI device resource and Pub/Sub notifications, plus the extension app's own reports, merged in the device record |
| Apps | APKs from the local content store | Managed Google Play, private apps published through it, and the MDM's content store for apps the extension app installs where AMAPI allows |
| Works offline | Yes | Device keeps enforcing its last policy; changes need Google |
| Offline unlock codes, Launcher3 kiosk, eBPF-style local controls | Yes | Kiosk via AMAPI kiosk settings with the MDM launcher as the kiosk custom launcher; offline unlock codes not available (Android Device Policy owns the device) |

**One app, two backends:**

- The Java app has a `PolicyBackend` interface with two implementations: `DpcBackend` (offline mode, calls `DevicePolicyManager` directly) and `AmapiBackend` (AMAPI mode, hands enforcement to Android Device Policy and keeps only what an extension app may do).
- Two build flavours: `offline`, with no Google libraries, safe for AOSP builds and devices without Google Play services; and `gms`, which adds the AMAPI SDK. Both are signed with the release key and served from the content store.

**Policy compatibility (both modes):**

- The Android setting JSON Schemas follow AMAPI `Policy` field names and enum values wherever they overlap (for example `passwordPolicies`, `applications`, `openNetworkConfiguration`, `systemUpdate`, `kioskCustomization`, user restrictions), so one MDM policy maps to AMAPI with no loss for those fields.
- The offline agent applies the same AMAPI-shaped settings with `DevicePolicyManager`. Settings with no AMAPI equivalent (offline unlock, MQTT, signed time, location reports to the MDM, USB rules) stay MDM settings under an `mdm` namespace and are delivered to the extension app in AMAPI mode where it can carry them out, or reported as `unsupported in AMAPI mode`.
- **Import and export:** admins can paste or upload an AMAPI `Policy` JSON to create an MDM policy draft, and export any Android policy as AMAPI JSON. Unknown fields are kept and passed through in AMAPI mode, so new AMAPI features work before the console has a form for them.
- Each Android setting schema declares the AMAPI `Policy` field it maps to (or none) and which AMAPI API version it was checked against. Settings with no AMAPI field are shown as "not supported in AMAPI mode" in the console's preflight; a CI test validates the translation against AMAPI's published discovery document.

**Server side (`mdm-amapi`):**

- An optional service, off by default, that holds the tenant's Google Cloud service account, binds an AMAPI enterprise (signup URL flow in the console), patches policies, issues commands, creates enrollment tokens and receives Pub/Sub notifications.
- It is the only server component that calls Google. It runs in the `server` role where outbound HTTPS to Google is allowed, or in the `staging` role with an mTLS link to the server where it isn't. Offline-only installs never start it.
- Translation runs from the merged, signed MDM policy for each device group, so versioning, rings, rollback and audit stay the same. The AMAPI policy name records the MDM policy version it came from.
- **Database:** `tenants` gains `amapi_enterprise_id`; `devices` gains `management_backend` (`dpc` or `amapi`) and `amapi_name`; `amapi_enterprises` (tenant, enterprise name, encrypted service account key reference with `kid`, Pub/Sub subscription) and `amapi_policies` (group set, MDM merged-policy hash, AMAPI policy name, version).

**Security and trust in AMAPI mode:**

- Google and Android Device Policy are inside the trust boundary for these devices: the MDM's Ed25519 signatures protect the extension app's commands and settings, but what Android Device Policy enforces is trusted because it came from Google's API.
- The service account key is a managed secret with its own rotation (see Key inventory and rotation), held encrypted by `mdm-amapi` only.
- The extension app is pinned in the AMAPI policy by its signing certificate hash (`extensionConfig`), and talks to the MDM with its own device certificate over mTLS, as in offline mode.

**Switching a device between modes** needs a factory reset (fully managed) or removing and re-creating the work profile, because only one app can own the device. The Replace device flow carries the configuration across.

## Client agents

The Windows and Linux agent is one Rust codebase compiled to a single static binary per OS. Android uses a separate Java app, because only an app can become device owner; the same app also runs as an AMAPI extension app (see Google Android Management API (AMAPI) compatibility).

- **Core (shared):** tokio runtime, rustls for mTLS, rumqttc for MQTT, reqwest for HTTPS pulls, ed25519-dalek for signature checks, serde for policies, SQLite (rusqlite) for local state and queued reports.
- **Platform modules:** one `Applier` trait per setting type, implemented in `windows/` (windows-rs for registry, services, WMI) and `linux/` (files, systemd, nmcli, package manager). Shared code never calls OS APIs directly.
- **Running as a service:** Windows service via the windows-service crate; systemd unit on Linux.
- **User-session helper:** a small second process per logged-in user shows messages and lock prompts. Windows uses toast notifications; Linux uses the desktop notification service (D-Bus). The service and helper talk over a local named pipe or Unix socket.
- **Self-update:** the agent downloads a signed new binary, checks the signature, swaps it in and rolls back if it fails to check in within 10 minutes.
- **Build:** every desktop agent and tray for three architectures, x86\_64, aarch64 and i686 (32-bit x86): cargo targets `<arch>-pc-windows-msvc` for release exes (MinGW-w64 and llvm-mingw cross-builds in GitLab CI) and `<arch>-unknown-linux-musl` (one static binary per architecture inside the .deb and .rpm), packaged as MSI (x64, Arm64, Intel), .deb (amd64, arm64, i386), .rpm and static binary in CI; on Linux the agent package is headless and the tray is the separate add-on `mdm-agent-desktop` (keys `<deb|rpm|suse>-desktop-<arch>`, always released together with the agent), one job per OS and architecture. Package keys `<deb|rpm|suse|static|msi>-<x86_64|aarch64|i686>`; the install scripts pick the device's architecture and the agent updates within its own. The Android APK is pure Java (no native libraries) and installs on every ABI; CI checks that (`:app:checkApkAbis`).

**Optional settings view and app store (Windows and Linux):**

The desktop agent app (the WinUI 3 company portal on Windows, and a native app per desktop environment on Linux, see below) offers the same two optional entry points as Android: "Device settings", a read-only view of what the MDM has configured, and "App store". The same `agent_ui` policy setting turns each on or off per device group.

| Where | Windows | Linux desktop | Linux without a desktop |
| --- | --- | --- | --- |
| Tray icon with menu (Settings, App store, Sync now) | Notification area | Tray via AppIndicator; GNOME needs the AppIndicator extension | n/a |
| App menu entry | Start menu | Applications menu (.desktop file) | n/a |
| Command line | `mdm-agent status` | `mdm-agent status` | `mdm-agent status` and `mdm-agent apps` |

**What the settings view shows** (each part can be hidden by the admin):

- **Device, status, settings, apps:** the same as Android: device ID, user and groups, last check-in and channel, backoff, policy revision, each setting with its compliance state, managed app versions.
- **Windows extras:** hardening and group policy results, firewall state, Windows Update status and pending restarts, BitLocker on/off (never the recovery key), app allow/block mode.
- **Linux extras:** hardening results, firewall state, pending package updates from the local mirror, disk encryption on/off (never the LUKS key).
- **Network and certificates:** Wi-Fi and wired 802.1X profiles with their EAP method, CA and client certificates with expiry dates, mesh VPN status and pinning mode.
- **Actions** (each can be turned off): Sync now, Check for updates, Pause downloads and updates (up to 7 days), Restart to finish updates (within the policy's rules), Send logs to IT, Request removal from management.

**How it works:**

- The app runs as the signed-in user and reads everything from the agent service over the local named pipe or Unix socket. It never gets admin rights itself.
- The service only answers with that device's data, filtered by the `agent_ui` options, and refuses anything that would change settings.
- Secrets are never shown: no passwords, private keys, offline secrets or recovery keys.
- The app store installs through the agent service, so users never need admin rights; installs that need approval create a request as on Android.
- Notifications for user messages, pending restarts and failed installs appear through the same app.

**Windows: a native WinUI 3 app**

The Windows company portal is a WinUI 3 app on the Windows App SDK, using WinRT APIs for notifications, theming and shell integration, so it looks and behaves like a current Windows 11 app.

- **Starting point:** Microsoft's open-source WinUI 3 Gallery app (MIT licence) is the reference for layout, controls and code patterns: a navigation pane shell with Mica background, and standard controls for each screen.
- **Language:** C++ with C++/WinRT, Microsoft's supported C++ projection for WinUI 3. No .NET runtime is needed, and the app links the shared Rust \`mdm-ui-core\` library directly through a C++ bridge (the \`cxx\` crate), so Windows and Linux UIs share the same client logic. The WinUI 3 Gallery is written in C#, so it serves as the design and control reference, with its patterns rewritten in C++/WinRT rather than copied.
- **Talks to the agent:** over the local named pipe, as a thin client; it holds no admin rights and no secrets.

| Screen or feature | WinUI 3 building blocks |
| --- | --- |
| Shell | NavigationView with Home, App store, Device settings, Files, Messages, Help |
| App store | Grid of app cards, details page with screenshots and release notes, install and request buttons |
| Device settings | Expanders and info bars per area with compliance state |
| Install prompts | ContentDialog with Install now, Install and restart, Install and shut down, Later, plus a deadline countdown |
| Progress | App notifications with a progress bar (Windows App SDK notifications), taskbar progress, progress rings in the app |
| Status and errors | InfoBar banners, teaching tips for first use |
| Tray icon | Notification-area icon and menu (WinUI 3 has none built in, so the app adds it directly with the Win32 notification-icon API) |
| Look and access | Follows Windows light/dark mode, accent color, text size and high contrast; Narrator support from the standard controls; translations in resource files |

- **Packaging:** shipped self-contained with the Windows App SDK runtime included, so offline PCs need nothing downloaded; installed with the agent's MSI. Requires Windows 10 1809 or later.
- **Cloud files:** the Cloud Files API sync provider for `mdm-files` runs in the same user-session process.

**Linux: a native UI agent per desktop environment**

On Linux the user-facing app is built natively for each desktop environment, so it looks, behaves and notifies like the rest of that desktop. All of them share one Rust core library (`mdm-ui-core`) that talks to the agent service and provides status, the app catalog, actions and live progress; each front end is a thin native layer on top.

| Desktop | UI agent | Tray / status | Notifications and progress | Dialogs |
| --- | --- | --- | --- | --- |
| GNOME | `mdm-ui-gnome`: GTK4 + libadwaita (gtk4-rs) | GNOME has no tray: an optional MDM Shell extension adds a top-bar menu with status and progress; without it, the app runs as a background app | GNOME notifications with actions; progress shown in the Shell extension menu and in the app | libadwaita alert dialogs |
| KDE Plasma | `mdm-ui-kde`: Qt 6 + Kirigami (cxx-qt) | System tray icon (StatusNotifierItem) | KDE notifications with actions; native job progress in the tray | Kirigami dialogs |
| Xfce, Cinnamon, MATE, Budgie | `mdm-ui-gnome` app (GTK fits these desktops) | Tray via StatusNotifierItem / AppIndicator | Desktop notifications with actions and a progress value where supported | GTK dialogs |
| Other desktops and Wayland compositors | `mdm-portal` (Tauri), a cross-desktop fallback | Tray where available | Desktop notifications, percent in text | Portal dialogs |
| No desktop | None | n/a | `mdm-agent status --watch` and the system journal | n/a |

- **Picking the right one:** a small launcher, `mdm-ui`, starts at login through XDG autostart, reads the session's desktop name, and starts the matching UI agent; admins can force one per group.
- **Packaging:** separate `mdm-ui-gnome`, `mdm-ui-kde` and `mdm-portal` packages (.deb and .rpm), installed by the agent package according to the desktops present.
- **Same features everywhere:** settings view, app store, pause, install prompts and progress behave identically; only the look differs. Light/dark mode, accent colors, fonts and language follow the desktop.
- **Accessibility:** GTK and Qt both expose the UI to screen readers through the standard Linux accessibility bus.
- **Testing:** the VMware lab gets GNOME, KDE Plasma and Xfce VMs, and every UI change is checked on each.

## Embedded Linux (Yocto Project)

Devices built with the Yocto Project (poky or any OpenEmbedded-Core distribution) run the same Linux agent; there is no second agent. The Yocto layer `yocto/meta-mydm` (built 1 Dec 2026, branch `feature/yocto`; usage in `yocto/README.md`) packages it.

- **Same binary:** the recipe installs the static (musl) `mdm-agent` that the MDM ships as package flavour `static-<arch>`, checked against `MDM_AGENT_SHA256`, so no Rust toolchain is needed in the image build and every supported Yocto release (scarthgap 5.0 LTS to wrynose 6.0 LTS) works. A source recipe with the `cargo` class is a later option.
- **Service:** systemd units or a SysV init script (POSIX shell, BusyBox is enough, restarts the agent after a failure), chosen by `DISTRO_FEATURES`.
- **Enrollment:** by hand (`mdm-agent enroll`) or unattended by `mdm-provision` at boot from a provisioning file in the state directory, on the boot partition or baked into the image (separate package `mdm-agent-enroll`). The file is parsed, never run; the token is deleted after use where writable; a `provisioned` marker survives unenroll so a device never enrolls itself again until its state is wiped.
- **State:** `MDM_STATE_DIR` (default `/var/lib/mdm`) must be persistent and writable; images with a read-only root put it on a data partition and get `/var/lib/mdm` as a link.
- **Image marker** `/usr/lib/mdm/built-in`: the agent then never updates itself (flavour `image-<arch>`, which no release lists; the image's OTA updater or a reflash brings new agents), never removes its own files on unenroll (it stops and waits), and reports the inventory section `image` (build system, machine, distro and layer revisions from `/etc/buildinfo`, build stamp, device-tree board model, read-only root, OTA updater state from RAUC, Mender or SWUpdate). Older servers ignore the section; older agents don't send it (AGENTS.md rule 5).
- **Embedded differences handled in the agent:** installed software also from `opkg`; reboot without `shutdown` (BusyBox) and messages without `wall`. Settings whose tools are missing from an image report `failed` or `unsupported` as on any Linux; settings that write `/etc` need a writable `/etc` on read-only images.
- **Later:** AArch64 (and 32-bit ARM) static builds in CI; settings for the OTA updaters (install a RAUC bundle or SWUpdate image from the content store, with the MDM's approval and rollout); OTA state in compliance conditions.

## Linux enforcement with eBPF

Where the kernel supports it, the Linux agent enforces and monitors through eBPF programs loaded into the kernel, written in Rust with the Aya framework (no C toolchain, one build for many kernels through BTF). Each feature falls back to a standard kernel interface when eBPF isn't available, so nothing depends on it.

| Feature | eBPF approach | Fallback |
| --- | --- | --- |
| App allow and block lists | BPF LSM hook on program execution checks each binary against the policy (by file hash where the kernel provides it, otherwise by file identity with a hash cache); denied runs are blocked in the kernel | fanotify execution permission events handled by the agent |
| USB storage read-only | BPF LSM hook on file writes refuses writes to removable-media mounts | Mount removable media read-only |
| USB device allow lists | Not suitable: device authorization stays with the kernel's USB authorization interface | n/a |
| Per-app network rules and connection inventory | cgroup socket hooks see which program connects where, and can block connections per app or per destination | nftables rules (not per app) |
| Process and file activity monitoring | Tracepoints for program starts and for changes to sensitive files (`/etc/sudoers`, SSH keys, agent config), filtered in the kernel and streamed through a ring buffer | auditd rules |
| Agent self-protection | BPF LSM hooks refuse attempts to kill or trace the agent and to change its files, except by the agent itself or a signed upgrade | systemd restarts the agent; file integrity checks on every start |

**Requirements and detection:**

- eBPF monitoring needs a kernel with BTF type information (Ubuntu 20.10+ and RHEL 8.2+ kernels have it).
- Blocking through BPF LSM needs kernel 5.7 or later, built with BPF LSM support and with `bpf` in the active security modules list. A policy option lets the agent add it to the boot settings, which takes effect after the next restart.
- At start-up the agent detects what the kernel supports, uses the best option for each feature, and reports it in the inventory (for example "eBPF: yes, BPF LSM: off, app control via fanotify").

**Care points:**

- **Performance:** events are filtered in the kernel and rate-limited, so only matching events reach the agent.
- **Kernel variety:** the verifier differs between kernel versions; the CI tests every program on each supported distribution kernel (Ubuntu LTS, RHEL 9 family) in the VMware lab, with Secure Boot on and off.
- **Root can still unload:** a root user can remove eBPF programs, so self-protection raises the bar rather than making the agent untouchable; removal is detected and reported.
- **Privacy:** activity monitoring is off by default and turned on per group; only the event types the policy names are collected.
- **Configurable:** every eBPF feature can be turned on, set to audit or turned off per group (`linux_ebpf` settings).

## Progress and notifications on devices

Every agent shows what it is doing through the operating system's own notifications: a progress bar, what is happening, how much is done in properly formatted sizes, and buttons where they help. Nothing uses a custom pop-up window.

**What a progress notification shows:**

- **Activity and item:** "Installing Zoom 6.2.1", "Downloading security update KB5048685", "Applying Wi-Fi settings".
- **Progress bar and percent**, or an indeterminate bar while the size is unknown.
- **Sizes and time:** "45.2 MB of 120 MB", with speed and time remaining once a few seconds of data exist. Sizes are formatted by the OS's own formatter so units match the rest of the system (Android `Formatter`, Windows `StrFormatByteSizeEx`, GLib `g_format_size` on Linux).
- **State:** queued ("2 more waiting"), paused (roaming or user pause), waiting for Wi-Fi, verifying, installing, needs restart, done or failed with a short reason.
- **Buttons:** Pause/Resume, Details (opens the company portal on that item), and Restart now / Later for updates that need it.

**Per platform:**

|  | How progress is shown | Notes |
| --- | --- | --- |
| Android | Notification with a progress bar from a foreground service; on Android 16 and later the progress-style notification with steps (download → verify → install) | Separate channels (Downloads, Updates, Security, Messages) so users can tune each; updates are silent after the first alert; test Android's time limits on background data services |
| Android kiosk | Banner with progress bar inside the kiosk launcher | The status bar and notifications are usually hidden in kiosk mode |
| Windows | Toast notification with the built-in progress bar, updated in place; taskbar progress on the company portal window when it's open | Shown by the user-session helper, because the SYSTEM service can't show UI; the portal registers its app ID so toasts carry its name and icon; respects Do Not Disturb |
| Linux (KDE Plasma) | Native job progress in the system tray | Uses KDE's job progress service |
| Linux (GNOME and others) | Desktop notification updated in place, with a progress value where the notification server supports it; percent in the text where it doesn't; dock progress on Ubuntu | GNOME shows no progress bar in notifications, so the text carries the percent |
| Linux without a desktop | `mdm-agent status --watch` shows a terminal progress bar; everything also goes to the system journal |  |

**Keeping it calm:**

- Batches share one grouped notification ("Updating 5 apps — 2 of 5") instead of one per app.
- Progress updates at most about once a second and never makes a sound after the first alert.
- Background security updates show only a small summary unless they need a restart.
- Text follows the device's language and number format, and screen readers get the percent and item name.

**Configurable** (`agent_ui.notifications`, per group): full, important only (restarts, failures, actions needed) or silent (for servers and shared screens). Completed-item notices can be turned off separately.

**Install prompts: install now, restart or shut down**

When updates or apps are ready and need the user's timing (a restart, or closing an app in use), the agent asks with a native prompt instead of acting without warning.

| Choice | What happens | Windows | Linux | Android |
| --- | --- | --- | --- | --- |
| Install now | Installs straight away; closes the affected app after asking the user to save | Yes | Yes | Yes |
| Install and restart | Installs, then restarts with a short countdown | Yes | Yes | Yes (fully managed and company-owned) |
| Install and shut down | Installs, then powers off; good at the end of the day | Yes | Yes | No: Android doesn't let management apps power off a phone |
| Install at next shutdown | Installs when the user shuts down normally | Yes, by holding shutdown briefly while installing | Yes, as an offline update on the next restart | No |
| Later | Snooze for 1 hour, 4 hours or until tomorrow, within the deadline | Yes | Yes | Yes |

**How the prompt looks:**

- **Windows:** a toast with buttons that stays on screen until answered; near the deadline, a native-style dialog from the company portal with a countdown.
- **Linux:** a desktop notification with action buttons (on desktops that support them), plus a company portal dialog; headless machines follow the admin schedule only.
- **Android:** a notification with action buttons; near the deadline, a full-screen prompt from the agent. In kiosk mode the prompt appears in the kiosk launcher, or installs follow the admin schedule only.
- The prompt names what is waiting ("3 updates, 1 needs a restart"), the download size if not yet downloaded, and the deadline.

**Deadlines and good manners:**

- Admins set per group how many times users can snooze and a final deadline (for example 3 snoozes, 72 hours). After the deadline the agent installs and restarts on its own, after a 15-minute countdown that can't be dismissed.
- No prompts during quiet hours, presentations or full-screen apps (on Windows, the OS's busy state is checked); they wait until the user is free.
- A restart or shutdown needs the charger connected, or battery above a set level.
- Before restarting, apps are asked to close gracefully so users can save work.
- The interaction level per group is one of: silent and automatic, notify only, prompt with deadline (default), or prompt without deadline.
- The console shows each prompt, the user's choice and snooze history per device; all values above are settings in the registry.

## Messaging and push (MQTT)

MQTT replaces cloud push services such as Firebase, so commands, messages and update signals reach devices with no internet. MQTT only carries small signals; policies and files are still pulled over HTTPS and signature-checked.

| Topic | Direction | Carries | QoS |
| --- | --- | --- | --- |
| `mdm/v1/{tenant}/dev/{device_id}/cmd` | Server → device | Signed commands: lock, wipe, sync now, reboot | 1 |
| `mdm/v1/{tenant}/dev/{device_id}/msg` | Server → device | Messages for the user, shown as a notification | 1 |
| `mdm/v1/{tenant}/grp/{group_id}/notify` | Server → group | "Policy v42 ready", "Update approved": device then pulls | 1 |
| `mdm/v1/{tenant}/dev/{device_id}/ack` | Device → server | Command results, message read receipts | 1 |
| `mdm/v1/{tenant}/dev/{device_id}/status` | Device → server | Online/offline, kept by the broker; offline set by last-will message | 1, retained |

- **Broker:** the `mdm-broker` service, built on the rumqttd library, with certificate auth and ACLs in our code. Load-test it at 2× the fleet; Mosquitto is the fallback if it falls short.
- **Topic names:** every topic starts with a protocol version and the tenant (`mdm/v1/{tenant}/…`); see Versioned APIs and backward compatibility.
- **Auth:** devices connect with the same client certificate used for HTTPS. The broker ACL lets each device read and write only its own topics and its groups' notify topics.
- **Missed messages:** persistent sessions keep QoS 1 messages for offline devices. Every message also lands in the database, so a device catching up after days still gets it on its next sync, over MQTT or HTTPS.
- **Updates via MQTT:** when an app or OS update is approved for a ring, the server publishes to that ring's groups. Agents download from the edge cache, install in the maintenance window and report on `ack`.
- **Android:** the agent keeps the MQTT connection in a foreground service with a 5–15 minute keep-alive. Test battery impact on your models; Doze mode can delay delivery on idle phones.

**HTTPS fallback polling (all agents):**

MQTT is the fast path, not a requirement. Windows, Linux and Android agents all fall back to polling over HTTPS (same mTLS certificate) whenever MQTT is down, so firewalls that block port 8883 or a failed broker never cut a device off.

- **When it starts:** after MQTT has been disconnected for 2 minutes, or if MQTT never connects after enrollment.
- **What it calls:** `GET /device/v1/sync?cursor=…`, which returns the current policy revision, the current key manifest version, pending commands, pending messages and a new cursor. The agent pulls the policy only if the revision changed. Commands and messages are the same signed items MQTT would carry, so nothing is lost and nothing runs twice; the device acknowledges each by ID.
- **Healthy interval:** every 5 minutes while the server answers but MQTT stays down. Admins can set this per device group.
- **Back to MQTT:** the agent keeps retrying MQTT in the background and stops polling once it reconnects, after one final sync to close any gap.

**Exponential backoff, capped at 3 days:**

When the server can't be reached at all, both MQTT reconnects and HTTPS polls back off: the wait starts at 1 minute and doubles after each failure, with ±20% random jitter so a site's devices don't all retry together.

| Failed attempts in a row | Wait before next try |
| --- | --- |
| 1 | 1 minute |
| 4 | 8 minutes |
| 7 | about 1 hour |
| 10 | about 8.5 hours |
| 12 | about 34 hours |
| 13 and after | 3 days (cap) |

- **Reset:** one successful sync resets the wait to 1 minute.
- **Retry early:** a network change (new Wi-Fi, cable plugged in, VPN or mesh up) triggers an immediate attempt instead of waiting out the backoff. Agents listen for this through Windows network notifications, NetworkManager on Linux and ConnectivityManager on Android.
- **Policy keeps working:** during backoff the agent still enforces its last policy and fixes drift on its local timer. Reports and acknowledgements queue on the device and upload on the next success.
- **Android:** the poll runs as a scheduled background job, which Android may delay further in battery-saving modes. The foreground MQTT service is not needed while polling.
- **Server side:** the console shows each device's last check-in, its channel (MQTT or HTTPS) and current backoff. Devices silent for more than 3 days plus a margin are flagged as offline.

## Database structure

One PostgreSQL database. The core tables, in the 7 areas below, are listed here; features and plugins add their own tables (named in their sections) under their own prefix, and the complete list is generated from the migrations rather than kept by hand. Policy bodies are stored as JSONB; published versions and audit rows are insert-only.

| Area | Tables | Key columns and rules |
| --- | --- | --- |
| Identity | `users`, `groups`, `group_members`, `roles`, `role_bindings` | users: id, username, email, password\_hash, mfa\_secret, source (local/ldap), disabled. role\_bindings: user or group → role, optional scope (device group) |
| Devices | `devices`, `device_groups`, `device_group_members`, `device_users`, `device_inventory` | devices: id, platform, os\_version, serial, hostname, status (pending/active/lost/retired), last\_seen, cert\_fingerprint. Inventory: current copy per device plus a full change log (see Device inventory and change history) |
| Enrollment | `enrollment_tokens`, `device_certs` | tokens: hash, device\_group\_id, expires\_at, used\_at. certs: serial, device\_id, not\_after, revoked\_at |
| Policies | `policies`, `policy_versions`, `policy_assignments`, `rings` | policy\_versions: policy\_id, version, body JSONB, sha256, signature, published\_by, published\_at, unique (policy\_id, version). assignments: target group, policy\_version\_id, priority, ring |
| Compliance | `device_policy_state`, `compliance_results` | Applied version per device; one row per setting: state (ok/drift/error), detail, checked\_at. Partition compliance\_results by month |
| Content | `content_blobs`, `apps`, `app_versions`, `app_assignments`, `os_updates`, `update_approvals`, `bundles`, `maintenance_windows` | blobs: sha256 (primary key), size, storage\_path. app\_versions: app\_id, version, platform, blob\_sha256, install\_args. bundles: imported air-gap bundles with signature and manifest |
| Messaging and audit | `commands`, `command_results`, `messages`, `message_receipts`, `audit_log` | commands: device\_id, type, payload, signature, status. audit\_log: actor, action, target, diff JSONB, prev\_hash, hash |

**Migrations** run with a versioned migration tool (sqlx migrations) when the server container starts. Rollback of a policy never deletes rows; it points the assignment at an older version.

## Server deployment (Docker)

The whole server runs as one Docker Compose stack on a single Linux host for v1. The same images can move to Kubernetes later.

| Container | Runs | Exposed | Data |
| --- | --- | --- | --- |
| `mdm` | `mdm-supervisor` plus the services: gateway, api, device, broker, pki, signer, content, mirror, updates, worker | 443, 8883 | `content`, `mirror`, `mqtt` volumes; `pki` and `signer` volumes readable only by their service user |
| `db` | PostgreSQL 17 (or inside `mdm` for small installs) | Internal | `pgdata` volume |
| `headscale` (optional, external) | Mesh control server with embedded DERP; the default `mdm` image can run it built in instead (`mesh` layer) | 443/UDP 3478 | `headscale` volume |
| `freeradius` (optional) | 802.1X where no RADIUS exists | 1812/1813 | Config generated by `mdm-api` |

- **Offline install and upgrade:** CI exports all images with `docker save` into the signed bundle. On the server, `docker load` then `docker compose up -d`. Database migrations run on start.
- **Keys:** never inside a container image. Offline keys (trust root, root CA, release signing key, backup private key) never touch the server. Online keys (intermediates, command key, and the policy key unless it is on a hardware token) live on the `pki` and `signer` volumes, encrypted with a key-encryption key that is unlocked at start-up by a TPM-sealed key or an operator passphrase. A hardware token (PKCS#11) can hold any online key instead. The same rules apply on every cluster node (see Key inventory and rotation).
- **Backups:** nightly `pg_dump` plus a copy of the `content` and certificate volumes. Test a restore every quarter.
- **Health:** the supervisor restarts crashed services and marks the container unhealthy if one keeps failing; Docker restarts the container and the database. Expose Prometheus metrics per service for queue depth, devices online and failed applies.
- **Image layers:** the default `mdm` image is built in stages `base` → `remote` (`guacd`) → `mesh` (`tailscaled`, `headscale`); the default tag carries all three and the supervisor starts the extras only when their plugin is on; `-base` is the slim tag ("Remote assistance (Apache Guacamole)" → "Plugin and image layers"). Optional volumes: `headscale`, and storage mapped under `/recordings` for session recordings.
- **Edge caches and staging:** the same `mdm` image with `MDM_ROLE=edge` (gateway, content and mirror only) or `MDM_ROLE=staging`.

## Scalability: device-side decisions, queues and server pools

The architecture is arranged so devices do the expensive work of deciding what they need, the server only verifies and records, and all traffic flows through queues that any server in a pool can drain.

**1. Devices decide, the server verifies**

1. **Shared, cacheable manifests:** the server publishes signed manifests that are the same for every device in a group: group policy versions, the app catalog (versions and hashes), the Windows update catalog and mirror metadata. They change rarely, are fetched with ETags, and are served from edge caches, so thousands of devices read the same few files.
2. **Device-side evaluation:** each agent merges its groups' policies locally by priority (a deterministic merge shared between agent and server), compares the app catalog with its inventory, runs the Windows update scan or the package manager's check locally, and evaluates compliance rules itself.
3. **Compact plan to the server:** the device sends a small plan: its merged-policy hash and the exact items it intends to install or change, each with version and hash.
4. **Server verification:** the server checks the plan against cheap indexed lookups (approval, ring, eligibility, maintenance window, quota, revocation). The expected merged-policy hash is cached per combination of groups, so devices with the same groups share one calculation. It then returns a short-lived signed approval naming exactly those items.
5. **Apply and report:** the device downloads by hash from the nearest edge cache, verifies hashes and the approval, applies, and reports the result.

The server never computes applicability for each device across the whole catalog, and a tampered or stale plan is refused at step 4. This replaces signing a separate policy document for every device: policies are signed per group version, and the merged result is verified by hash.

**2. Everything is queued**

- **Check-ins and reports** are accepted by the gateway into an ingest queue and acknowledged at once (`202 Accepted`); workers process them in batches. A burst of devices coming online after an outage just lengthens the queue for a while.
- **Commands and messages** to devices sit in a per-device outbox and are delivered by MQTT or picked up at the next poll.
- **Rollouts are paced:** the rollout scheduler releases approvals in waves, limited per site and per edge cache, and devices add random jitter.
- **Back-pressure:** when queues grow, responses tell agents to come back later (`Retry-After` and a suggested next check-in time), so load flattens instead of piling up.
- **Fairness:** queues are partitioned by tenant with per-tenant rate limits, so one tenant can't starve others.
- **Where the queues live:** in PostgreSQL, as partitioned append-only tables claimed in batches with `FOR UPDATE SKIP LOCKED`, so no extra message broker is needed and any worker on any node can take the next batch.

**3. A pool of servers**

- Several `mdm` nodes can run active-active against the same database, before or without full high availability (which phase 10 adds).
- **Device distribution:** agents receive the node list and pick a home node by consistent hashing on their device ID, which spreads MQTT connections and check-ins evenly and keeps each device on one node; they move to the next node if theirs fails. Admin traffic can use DNS or a load balancer.
- **Shared work:** ingest workers, schedulers and webhook senders on every node claim from the same queues, so adding a node adds capacity without configuration.
- **Node roles:** busy sites can give some nodes only content and mirror duties.
- **Design targets, to be confirmed by load tests:** around 10,000 devices per node and 50,000 per three-node pool, with check-ins every 15 minutes.

**4. Threads and cores**

- **Server:** each Rust service runs a multi-threaded async runtime sized to the CPU cores it's allotted. CPU-heavy work (hashing, chunking, signature checks, catalog parsing, compression) runs on a separate bounded worker pool, so it never blocks request handling.
- **CPU shares:** the supervisor gives each service a share of the container's cores and a memory limit (cgroups), adjustable in the settings registry, so a busy ingest worker can't starve the gateway.
- **No global locks:** shared in-memory state is sharded; work passes through bounded channels, which apply back-pressure instead of growing without limit; signatures are verified in batches.
- **Agents:** run at low CPU and disk priority (Windows background mode, Linux `nice` and I/O class, Android scheduled jobs), with a configurable CPU cap (default one core), so management never slows the user's work.

**5. Database pooling and minimal locking**

- **Pools:** each service has its own connection pool. The supervisor divides PostgreSQL's connection limit between services and nodes, so adding nodes can't exhaust it; its local database socket can also pool transactions.
- **Append, don't update:** reports, events, inventory changes, locations, USB events and audit records are only ever inserted, using batched `COPY`, into tables partitioned by time and tenant, so writers never block each other.
- **One row per device for current state:** updated with upserts keyed by device; no shared rows that many devices write to.
- **No hot counters:** totals for dashboards are computed in the background and stored in summary tables, not updated on every event.
- **Short transactions:** no transaction waits on the network or a device; default isolation is read-committed, with serializable used only for approvals and signing.
- **Optimistic edits:** admin edits use version numbers (ETag / If-Match) instead of row locks.
- **Audit chain without contention:** one writer task per tenant appends audit records in batches, so the hash chain never becomes a lock.
- **Reads off the primary:** console reports and dashboards read from replicas where they exist.
- **Maintenance:** partitions are dropped by age instead of deleting rows, and autovacuum is tuned for append-heavy tables.

## Clustering and high availability

The supervisor also runs the cluster: three or more `mdm` nodes elect a leader, keep PostgreSQL replicated with automatic failover, and share content, so losing one node doesn't stop management. A single node stays the default; clustering is turned on per install.

**Cluster layer in `mdm-supervisor`:**

- **Membership and leader election:** supervisors form a Raft group (openraft crate) over mutual TLS, using node certificates from the built-in CA. Raft holds cluster membership, the current leader and the PostgreSQL primary.
- **Quorum:** 3 nodes tolerate 1 failure, 5 tolerate 2. With only two servers, a small `MDM_ROLE=witness` node on any third machine provides the tie-break vote.
- **Split-brain safety:** a node that loses quorum stops writing: it keeps serving content and cached data but stops signing, publishing and running jobs until it rejoins.

**How each part runs in a cluster:**

| Part | Mode | How |
| --- | --- | --- |
| Gateway, admin API, device API | Active on every node | Stateless; any node answers |
| Background jobs, webhooks | Active on every node | Jobs are claimed from the database with row locks, so each runs once; schedules fire only on the leader |
| MQTT broker | Active on every node | Each node pushes to the devices connected to it; every message is also in the database, so a device that moves node or falls back to HTTPS still gets it |
| PKI and signer | Active on every node | Online keys copied encrypted to each node and unlocked at start-up (TPM-sealed or operator passphrase), or held on a hardware token per node; offline keys are never on any node. CRL publishing runs on the leader only |
| Content and mirrors | Active on every node | Files are stored by hash, so nodes pull any missing file from a peer; optional shared storage instead |
| PostgreSQL | One primary, others streaming replicas | The supervisor sets up replication, promotes a replica when the primary fails, and fences the old one. One synchronous replica means no confirmed write is lost. Services reach the current primary through a local socket the supervisor keeps pointed at it |

**How devices and admins find a working node:**

- Agents receive the list of all node addresses at enrollment and in policies, and switch to the next one if a node stops answering, with the usual backoff.
- Admins reach the console through DNS with several records, or a load balancer if you have one.
- Edge caches sync from any healthy node.

**Operations:**

- **Rolling upgrades:** upgrade one node at a time; database migrations run once, from the leader, and must stay compatible with the previous version during the roll-out.
- **Adding or removing nodes:** from the console or `mdm-supervisor cluster join|leave`; Raft membership changes one node at a time.
- **Ports between nodes:** cluster traffic and PostgreSQL replication, both mTLS, on a dedicated network if possible.
- **Backups:** unchanged, taken from a replica so the primary isn't slowed.
- **Alternative:** sites that already run a managed or Patroni-based PostgreSQL cluster can point the services at it and let the supervisor handle only the MDM layer.

**Risk:** automatic database failover is the hardest part of this design to get right. It needs fault-injection tests (killing nodes, cutting networks, filling disks) before anyone relies on it.

## Backup, upgrade and rollback

The supervisor also takes backups, applies upgrades and rolls them back. Every upgrade starts with a backup and can be undone without losing data.

**Backups (`mdm-supervisor backup`):**

| What | How | Default schedule |
| --- | --- | --- |
| PostgreSQL | Base backup plus continuous WAL archiving, so it can restore to any minute | Nightly base, WAL continuous |
| Content and mirrors | Incremental by hash: only new files are copied | Nightly |
| PKI and signer keys | Encrypted separately; the offline root key is never in the backup | On every change |
| Configuration and Headscale state | Full copy | Nightly |

- **Targets:** a local disk, an NFS or SMB share, USB media for an offline copy, or an S3-compatible store on the local network.
- **Encryption:** every backup is encrypted with a backup public key (age format, Rust `age` crate); the private key is kept offline, so a stolen backup can't be read. Each backup has a signed manifest of file hashes.
- **Retention:** by default 7 daily, 4 weekly and 12 monthly.
- **Verification:** once a week the supervisor restores the latest backup into a scratch database, checks it, and reports the result in the console. A failed check alerts owners.
- **Restore:** `mdm-supervisor restore --at <time>` restores to the same host or a new one. Restoring keys needs the offline backup key and two admins.
- **Clusters:** backups are taken from a replica, so the primary isn't slowed.

**Server upgrades:**

1. **Delivery:** a new version arrives as a signed upgrade bundle (container image, manifest, release notes), through the normal staging bundle. The supervisor refuses unsigned bundles or versions that skip a required step.
2. **Pre-checks:** health, free disk space, replica lag, and a fresh backup taken right before the upgrade. The upgrade doesn't start if any fails.
3. **Apply:** the supervisor stops services gracefully, starts the new image and runs database migrations. A single node is down for a few minutes, and agents ride it out with their normal retry and backoff. A cluster upgrades one node at a time with no downtime.
4. **Health checks:** each service must report healthy and a test device check-in must pass within 10 minutes.

**Rollback:**

- **Automatic:** if health checks fail, the supervisor switches back to the previous image on its own and reports why.
- **Manual:** an owner can roll back from the console within a set window (default 7 days), with a second admin's approval.
- **Why the database usually doesn't need restoring:** migrations in an upgrade only add things (new tables, new columns). Removing old columns or tables happens in a later release, once the previous version is no longer needed, so the old version keeps working against the upgraded database.
- **Last resort:** if a change must be fully undone, restore the pre-upgrade backup to the minute before the upgrade.

**Agents and devices:**

- **Rings:** new agent versions roll out to a pilot ring first, then to everyone, like policies.
- **Self-rollback:** an agent that doesn't check in within 10 minutes after updating switches back to its previous version on its own.
- **Version pinning:** admins can hold any group on a version or roll a ring back from the console.
- **Compatibility:** the server supports agents up to two versions older, so upgrades never strand devices.

**Console:** an Upgrades page shows the current and available versions, release notes, pre-check results, progress and history, plus backup status and the last restore test.

**Database:** `backups` (type, target, size, started, finished, verified\_at) and `upgrades` (from, to, status, started, finished, rolled\_back).

## First-run setup, recovery and system status in the web admin

Asked for by the owner (30 Nov 2026): every server lifecycle task is done in the browser, and **the admin never runs a script or a command** for it. The admin starts the `mdm` container (Podman or Docker Desktop, `compose up`, or an appliance VM image), opens the address it prints, and the web admin takes over: a new install, adding a high-availability node, restoring from a backup, and repairing or upgrading a server. The web admin also shows boot and upgrade progress, even while the API and the database are down. Status: planned; needs the owner's approval of the open decisions below, and a security review (setup, key ceremonies, the unauthenticated status and setup endpoints).

### Who serves the page when nothing else runs

The admin API (`mdm-api`) needs the database and the unlocked KEK, so it can't serve setup, boot or repair. `mdm-supervisor` (PID 1 of the container) serves them itself, on the console port:

- **Supervisor states:** `unconfigured` → `setup` → `starting` → `running`, plus `locked` (waiting for the KEK to be unlocked), `upgrading`, `restoring`, `joining`, `repair` and `degraded`. The state and the step history are persisted in the supervisor's own volume (`/var/lib/mdm/system/`), so they survive restarts.
- **Routing:** while the state isn't `running`, the supervisor answers on 8080 itself: the setup wizard or the status page (a small static app built with the console, sharing its look), `/system/v1/*` and `/setup/v1/*`. Once `running`, it hands the port to `mdm-api` (or proxies to it) and serves only `/system/v1/status` beside it. Both APIs are versioned like the others (AGENTS.md rule 1).
- **`GET /system/v1/status`** (public, no secrets): state, version, current step and its progress (`step`, `of`, a percentage when known, e.g. "Migrating the database: 12 of 31", "Copying content: 4.2 of 18 GB"), recent step log lines, health of each service, and for a cluster each node's state. **`GET /system/v1/events`** streams the same as server-sent events. The console shows a status banner and an **Upgrades and system** page from these, and switches to the full-screen status page whenever the API stops answering, then back to the console when it returns.
- **Authentication without the API:** setup uses a one-time **setup code**. Afterwards, actions on the status page (unlock, repair, roll back) need an Owner sign-in checked by the supervisor against a copy of the Owner accounts it holds (Argon2id hash and TOTP or WebAuthn, kept current by `mdm-api`), or the **break-glass recovery code** from the recovery kit. All of them are audited (into the database once it is back, into the supervisor log before then).

### Getting in the first time

- On first start, the supervisor makes a one-time **setup code** (12 characters, valid until setup finishes) and prints it, with the setup URL and the TLS certificate fingerprint, in the container log. Podman Desktop and Docker Desktop show that log with a click. The code is also stored in the supervisor volume, and appliance images show it on their console screen. The code is never in a URL.
- The wizard is served over HTTPS with a self-signed bootstrap certificate (fingerprint shown beside the code), or over plain HTTP from `localhost` only. Before the code is entered, the setup API accepts only the code, rate-limited.
- Instead of the code, a site can preset `MDM_SETUP_CODE` in the compose file (for appliance images and labs).

### Choice 1: new server

The wizard's steps, each with a plain-language explanation and a summary before anything is written:

1. **Setup code**, then a choice: *New server*, *Add to an existing cluster*, *Restore from a backup*.
2. **Owner account:** name, password (10+ characters) and a required second factor (TOTP or a security key), the same as console accounts. Optional single sign-on can be set up later in the console.
3. **Organisation:** name of the first tenant, time zone, language.
4. **Addresses:** the host names and IPs devices and admins will use (suggested from the container's network). TLS choice: certificates from the built-in server TLS CA (default), an uploaded certificate and key, or ACME against a local CA.
5. **Database:** the built-in PostgreSQL container from the compose file (default, found and tested automatically), or an external PostgreSQL URL with a connection test.
   Then **Size this server** (owner, 1 Dec 2026): the sizing panel from "Server sizing and feature recommendations" below, fed by the supervisor's `/system/v1/resources` (it needs no admin API), with the memory target (4 GB suggested, 2 GB minimum), the number of devices and the internet, LAN and disk speeds. The admin keeps or changes the recommended feature set; the wizard saves the five `sizing.*` values and the chosen features with the rest of setup, and the supervisor starts only those features' services (see "Turning features on and off at runtime").
6. **How the server unlocks its keys at each start** (the KEK): a passphrase typed into the status page after each restart (most secure, needs a person), TPM-sealed where the host offers a TPM, or an unlock file kept in a separate volume (small sites and labs, weakest). The choice can be changed later.
7. **Offline keys ceremony, in the browser** (see below): trust root, root CA, release signing key and backup key are made in the admin's browser and never sent to the server. The browser signs the first key manifest and the intermediate CA requests the server prepared.
8. **Backups:** target (local volume, NFS or SMB share, S3-compatible store on the LAN) with a test write, schedule and retention. The backup public key from step 7 is used.
9. **Review and apply:** a progress list with every step (database created and migrated, keys generated and wrapped, CAs issued, services started, test check-in), then the console opens signed in as the Owner.
10. **Recovery kit:** a download the wizard won't let the admin skip, and a printable sheet. It holds the encrypted offline keys (passphrase-protected, age format), the backup private key, the break-glass recovery code, the Owner's recovery codes, the server addresses and the root fingerprints. The wizard asks the admin to confirm one value from the sheet before it finishes.

**Offline keys without a command line:** the ceremony code is `mdm-keytool` compiled to WebAssembly and run in the setup page (Ed25519 for the trust root and release key, P-256 for the root CA, X25519/age for the backup key). Keys exist only in the browser tab's memory and leave it only in the encrypted recovery kit. Later ceremonies (key rotation, signing an agent release, revoking a key, issuing a new intermediate) use the same page in the console: the admin opens the recovery kit file in the browser, types its passphrase, and the browser signs what the server prepared. Two-admin rules still apply: the second admin approves in their own session before the browser is allowed to sign. For sites that want the offline keys never to touch a networked PC, the same ceremony page can be downloaded as one self-contained HTML file and run on an offline laptop, moving requests and signatures by USB stick or QR codes. This replaces running `mdm-keytool` by hand; the CLI stays for automation.

### Choice 2: add a high-availability server

- On a running server: **System → Servers → Add server** creates a **join code** (single use, valid 1 hour, bound to the intended role: full node or witness) and shows it with the cluster's address and fingerprint, also as a QR code.
- On the new node's first-run page: *Add to an existing cluster*, then paste or scan the join code. The new node shows the cluster's fingerprint; the admin confirms it matches. The node sends a CSR and receives a node certificate from the cluster CA.
- An existing admin approves the join in the console (it shows the new node's fingerprint and address). Then the node joins the Raft group, gets the online keys wrapped to its own node key (or asks for the KEK passphrase, per the unlock choice), takes a PostgreSQL base backup from a replica and starts streaming, and pulls content by hash from its peers.
- **Both sides show progress** (certificate, Raft membership, database copy in GB, content copy, health), and the console's server list shows the new node turning healthy. A two-server site is offered a witness node in the same way.
- Removing a node is **System → Servers → Remove**, one node at a time, with a check that quorum remains.

### Backups in the web admin

The backup engine is the supervisor's (see "Backup, upgrade and rollback" above). This is how it is set up, watched and kept safe from the console, with no scripts or cron jobs.

**What a backup holds:**

| Part | How | Default schedule |
| --- | --- | --- |
| PostgreSQL | Base backup plus continuous WAL archiving, so it can be restored to any minute | Base nightly, WAL streamed continuously (shipped at least every 5 minutes) |
| Content store and mirrors | Incremental by SHA-256: only files the target doesn't have yet are copied | Nightly, after the base backup |
| Online keys (KEK-wrapped data keys, intermediate CA keys, policy and command keys) | Encrypted again for the backup; offline keys (trust root, root CA, release key, backup private key) are never in a backup | With every base backup and on every key change |
| Configuration and supervisor state | Addresses, TLS settings, unlock mode, cluster membership, active release, setup history | With every base backup |
| Release payloads | Only the active and previous payload, so a restore can start the matching version | When they change |

**Format and integrity:** each backup is a directory (or object prefix) with a manifest listing every part with its SHA-256, size and the server version, schema version and `backup_format` version (versioned like other formats, AGENTS.md rule 1). The manifest is signed with the command key, whose public key and key manifest are inside the backup, chained to the trust root. A restore checks the signature against the trust-root fingerprint on the recovery-kit sheet before it trusts anything else in the backup.

**Encryption and key rotation:**

- Every backup has its own random data key. All parts are encrypted with it (age format, chunked so large content files stream). The data key is wrapped to every active **backup public key** (X25519/age), each named by its `kid`.
- The backup private key is made in the browser at setup (or later) and lives only in the recovery kit. The server holds public keys only, so a stolen backup or a stolen server can't decrypt backups.
- **Rotation (rule 2):** **System → Backups → Keys** adds a new backup key in the browser ceremony; for an overlap period the data keys are wrapped to both, then the old key is retired. Old backups stay readable with the old kit, and the console lists which backups need which key. A key believed lost or leaked is revoked at once and a fresh full backup is taken under the new key.
- **One copy first** (owner, 30 Nov 2026): the backup private key lives in the single recovery kit, kept by the Owner (the wizard asks them to store it away from the server, e.g. on a USB stick in a safe, and to confirm one value from it). A second copy for another person and splitting the key between people (e.g. 2 of 3) are later additions, built only when asked for; the kit format leaves room for them (`kid`s, versioned format).

**Targets** (several at once, each with its own schedule and retention):

- A local volume or USB disk (mounted into the container as `backups`), an NFS or SMB share, or an S3-compatible store on the LAN (MinIO, a NAS, or a cloud bucket at sites that allow internet access).
- Each target is added in the console with a connection test (write, read back, delete, and the free space).
- **Protection against ransomware and mistakes:** the server's credentials for a target should be able to write but not delete or overwrite. With S3 Object Lock or a WORM share, backups are made immutable for their retention period. Retention pruning is then done by the store's lifecycle rules, and the console shows that the target is "immutable".
- **Offline copy:** **Copy to removable media** writes a chosen backup, or the newest full chain, to a USB disk plugged into the host, with progress. The console reminds the admin when no offline copy is newer than a set age (default 30 days).

**Schedules and retention:** the defaults are a nightly base at a quiet hour, continuous WAL, and keeping 7 daily, 4 weekly and 12 monthly backups. Every value is a setting in the console, using the duration picker. A cluster backs up from a replica, never the primary. A backup always runs before an upgrade, a restore, a key ceremony or a node removal, whatever the schedule.

**Verification:** after every backup the supervisor re-reads each part from the target and checks its hash. Once a week (by default) it restores the newest backup into a scratch database inside the container and checks it: migrations, row counts per table, audit-chain verification, a sample of content hashes, and that the signed manifest verifies. The console shows **last verified restore** for each target. A backup that fails verification is marked and doesn't count towards retention, so good backups aren't pruned in its favour.

**In the console:**

- **System → Backups:** a status summary at the top (last successful backup per target, the newest point in time that can be restored, the last verified restore, space used and free, offline copy age), then the list of backups with size, duration, parts, verification result and the backup key `kid`s.
- **Back up now** with live progress (database, WAL, content files and GB, keys, upload to each target), and **Cancel**.
- Targets, schedules, retention and keys, each with its own tab. **Restore** opens the restore flow below (also offered on a fresh server's first-run page).
- **Download** a backup through the browser (small installs), or copy it to removable media.
- **Alerts:** a missed or failed backup, a WAL gap (the restorable point falling behind by more than a set time, default 1 hour), a failed verification, a target running out of space, and no offline copy. These show as a banner in the console, as events for webhooks, and in the status API.

**Permissions and audit:** new permissions are `backup.view` (Owner, Admin, Auditor), `backup.manage` (targets, schedules, back up now: Owner, Admin) and `backup.restore` and `backup.keys` (Owner only, and a second Owner or Admin must approve). Every action is audited. The status page's repair mode can also start a restore with the break-glass code.

**API and database:** `/api/v1/backups` (list, start, cancel, verify, download), `/api/v1/backup-targets`, `/api/v1/backup-schedules`, `/api/v1/backup-keys`, and progress through `/system/v1/events`. Tables extend `backups` (adding target, parts, manifest hash, key `kid`s, verification result and time, immutable-until) with `backup_targets`, `backup_schedules`, `backup_keys` (kid, public key, status next/active/retiring/retired/revoked, created) and `backup_verifications`.

**Tests:** CI backs up a seeded server to a MinIO container and a local volume, restores to a point in time in a fresh container, and checks the data, audit chain and content. It also checks that a tampered manifest or content file is refused, rotates the backup key with old and new backups both restoring, and blocks deletes on an Object Lock bucket.

### Choice 3: restore from a backup

- On a fresh server's first-run page: *Restore from a backup*. Sources are the same targets as backups (share, S3 on the LAN, a volume holding USB media), or a browser upload for small installs. The page lists the backups found, with their dates, sizes, versions and verification results.
- **Decryption without handing over the backup key:** each backup's data key is wrapped to the backup public key. The admin opens the recovery kit in the browser; the browser unwraps only the data key of the chosen backup and sends that to the server. The backup private key never leaves the browser.
- Choose a point in time (any minute within the WAL archive), see the pre-checks (backup version against server version, disk space, target address the same or new), then follow the progress: base backup, WAL replay to the chosen minute, content files, keys, migrations when restoring into a newer version, verification.
- **After the restore** the admin signs in with an Owner account from the backup (with its second factor). If the server's address changed, the page explains how devices will find it: the old name in DNS, or the address list devices already hold (cluster address lists in policy). Key restores keep the two-admin rule: a second admin from the backup must confirm within 24 hours before the server signs anything new; until then it serves devices read-only.

### Choice 4: repair and upgrade

**Upgrades from the console** (extends "Server upgrades" above):

- **System → Upgrades** shows the current version, available versions from the staging bundle or an uploaded upgrade bundle (drag and drop; checked against the release key and refused if unsigned or if it skips a required version), release notes, pre-checks and history.
- **How the container upgrades itself without a script:** the image carries the supervisor and a payload, and versioned payloads (service binaries, console, migrations) live in the data volume under `/var/lib/mdm/releases/<version>`. An upgrade unpacks and verifies the new payload, takes the pre-upgrade backup, switches the active release, and restarts the services under the supervisor. The container itself keeps running. A new base image (OS security fixes, a new supervisor) is the only case that needs a new container image; the console then says so and shows how to pull it in Podman or Docker Desktop. No container-engine socket is ever mounted into the container.
- **Progress** on the status page and the console: pre-checks, backup, payload switch, each migration by name, each service's health, test check-in, then done. Automatic rollback to the previous payload if health checks fail within 10 minutes, shown in the same view. For a cluster, the page shows each node's turn in the rolling upgrade.

**Repair mode:** when a boot step fails (KEK can't be unlocked, database unreachable or damaged, a migration fails, disk full, a payload fails its hash check, a service keeps crashing), the supervisor stops in `repair` instead of restart-looping. The status page shows what failed, in plain words with the log lines, and offers only the actions that fit, each behind an Owner sign-in or the break-glass code:

- retry the step, or unlock with the passphrase (`locked` state);
- roll back to the previous payload;
- free disk space (prune old payloads, old WAL past retention, content no longer referenced);
- point at a moved database, or re-run a failed migration after a fix;
- restore the last verified backup (the restore flow above);
- download a diagnostics bundle (logs, versions, step history, health; secrets and personal data removed).

**First-run repair** of a broken install: on a fresh container pointed at an existing data volume or database, the first-run page detects the existing install and offers *Repair this server* (re-run setup checks and finish an interrupted step) instead of *New server*.

### Security rules for these pages

- The setup API exists only in `unconfigured` and `setup`; it is gone once setup finishes, and the setup code is deleted.
- `/system/v1/status` and `/system/v1/events` reveal no secrets, tenant data or device data: state, version, step and health only. Sites can make them Owner-only.
- Join codes, setup codes and break-glass codes are stored only as hashes, are single-use where it applies, and are rate-limited.
- Every lifecycle action is audited with who did it, from which address, and the result.
- The browser ceremony page carries a strict Content-Security-Policy and Subresource Integrity, and loads nothing from outside the server. Its WebAssembly module's hash is shown so it can be checked against the release notes.

### Build order (suggested)

1. Status page and `/system/v1` (boot steps, migration progress, service health, KEK unlock prompt), plus the console's maintenance view. Useful on its own straight away.
2. New-server wizard, without the browser ceremony at first (the existing `lab-setup.sh` path stays for development).
3. Browser key ceremony (keytool in WebAssembly), recovery kit, ceremonies in the console for rotation and release signing.
4. Payload-based upgrades with progress and automatic rollback.
5. Backups in the UI (targets, schedules, retention, keys and rotation, verification, alerts, offline copy), then restore with browser-side unwrapping of the data key.
6. Repair mode and diagnostics bundle.
7. High-availability join and witness (after clustering, phase 10).

**Tests:** each flow is driven end to end in CI against the container (a headless browser running the wizard, as `console/scripts/screenshots.mjs` does): a new install, an upgrade with a deliberately failing migration that must roll back, a restore to a point in time, a repair after a full disk, and on the lab two-node cluster a join and a node loss.

### Open decisions for the owner

1. **Browser key ceremony:** is making and using the offline keys in the admin's browser acceptable as the default, with the offline-laptop HTML as the stricter option? (The alternative keeps a separate offline tool, which means running something besides the web admin.)
2. **Setup code delivery:** the container log (visible in Podman or Docker Desktop), an optional preset in the compose file, and the appliance console screen. Enough, or is another channel wanted?
3. **Default key unlock at restart:** passphrase (secure, needs a person after every restart), TPM where available, or an unlock file (unattended, weakest)?
4. **Upgrades as payloads in the data volume**, keeping the image stable, rather than mounting the container engine's socket (which would give the container control of the host)?
5. **Restore and the two-admin rule:** read-only until a second admin from the backup confirms, as proposed?
6. ~~Backup key custody~~ **Decided (owner, 30 Nov 2026): one copy first.** A single recovery kit; a second copy or splitting between people comes later if asked for.
7. **Default backup targets:** a local `backups` volume only, with network targets added in the console (proposed), or require a network or removable target before setup can finish?

## Server sizing and feature recommendations

Asked for by the owner (1 Dec 2026): the web admin tells the admin how much memory, disk and network each optional feature needs and recommends which to turn on or off so the server stays within its memory target and fits its disk and links. **Target 2–4 GB by default:** the default feature set fits in 2 GB, and 4 GB is the recommended default target. Status: the panel is built (Settings → Server sizing, branch `feature/server-sizing`); runtime switching of features is designed below and not built yet; the first-run wizard uses the same panel when it is built.

**What the server measures** (`mdm-supervisor/src/resources.rs`, `GET /system/v1/resources`, served on the console port also while the admin API is down, `v` 1, fields only added): the container's memory limit and use from its cgroup (v2 `memory.max`/`memory.current`, v1 `memory.limit_in_bytes`), the host's memory, the resident memory of each service the supervisor runs, size, free space and write speed of the content volume (a 32 MiB write with `fsync` 30 s after start, file removed), and the fastest link speed the kernel reports for a non-loopback interface. Only coarse figures leave (MB, GB, Mbit/s): no paths, interface names, process IDs or command lines. It is unauthenticated like `/system/v1/status`, so it is part of the security review of the status and setup endpoints. The internet speed is never measured (that would need a download, and only staging may reach the internet): the admin enters it.

**Settings** (category `sizing`, `mdm_db::settings`): `sizing.memory_target_mb` (default 4096, 0 = the container's limit or the host's memory; a lower container limit always wins), `sizing.devices` (default 500), `sizing.internet_mbps` (0 = unknown), `sizing.lan_mbps` and `sizing.disk_mbps` (0 = use what the server measured). They are read only by the console's sizing panel.

**Estimates** (`console/src/sizing.ts`, labelled as estimates on the page): idle memory measured in the lab container on 1 Dec 2026 (mdm-api 20 MB, mdm-device 12 MB, mdm-broker 8 MB, mdm-supervisor 10 MB, mdm-staging 130 MB; PostgreSQL 17 about 270 MB with 128 MB shared buffers and a 54 MB database), plus room for peaks, plus per-device growth. Where a feature's service runs, the measured figure replaces the estimate when it is higher.

| Feature | Memory (estimate) | Disk | Needs | Switch |
| --- | --- | --- | --- | --- |
| Core services (API, device API, MQTT, supervisor) | 128 MB + 30 KB per device | 2 GB + 0.5 MB per device | – | always on |
| PostgreSQL on this host | 384 MB + 100 KB per device | 1 GB + 5 MB per device | disk ≥ 20 MB/s | its own container; off when the database is elsewhere |
| App feeds (staging) | 192 MB | 10 GB | internet ≥ 2 Mbit/s | service (`MDM_STAGING=connected`) |
| Linux package repositories (apt) | 256 MB while reading an index | 5 GB | staging, internet ≥ 5 Mbit/s | on demand |
| Android repositories (F-Droid) | 160 MB while reading an index | 3 GB | staging, internet ≥ 2 Mbit/s | on demand |
| Windows updates (catalog, WSUS endpoint) | 384 MB while importing | 30 GB | internet ≥ 10 Mbit/s, disk ≥ 30 MB/s | on demand |
| Network boot | 48 MB | 20 GB | LAN ≥ 100 Mbit/s | inside mdm-device (restart) |
| Pass-through downloads (planned) | 64 MB | none (saves disk) | staging, internet ≥ 20 Mbit/s; recommended, and switched on by the server, below 50 GB free | inside mdm-staging and mdm-device (setting) |
| Malware scanning (ClamAV, planned) | 1.25 GB (1–1.5 GB, about twice while reloading) | 1 GB | internet ≥ 1 Mbit/s | its own container (compose profile `scan`) |
| Remote assistance (guacd, planned) | 160 MB (about 50 MB per session) | 1 GB | LAN ≥ 10 Mbit/s | service |
| Mesh VPN (Headscale, planned) | 96 MB + 50 KB per device | 1 GB | – | service |
| Google AMAPI (planned) | 48 MB | – | internet | service (`mdm-amapi`) |

Defaults on: core, PostgreSQL, staging, apt, F-Droid, Windows updates (about 1.6 GB for 500 devices, under 2 GB minus headroom). ClamAV fits only with the 4 GB target.

**Recommendations:** 15 % of the target (at least 256 MB) stays free for peaks and the page cache. When the features that are on exceed the rest, the panel marks the least important optional ones *Turn off* until they fit (priority order: ClamAV, planned services, network boot, F-Droid, apt, staging, Windows updates, PostgreSQL); features inside the mdm container are also checked against the container's own limit. Features that are on but can't work (a needed feature off, not enough disk) are marked *Turn off*. Features that are off are marked *Turn on* (default features that fit), *Fits if needed* or *Leave off* (with the reason: not enough memory or disk). Each feature lists its own problems in plain words: internet or LAN slower than it needs, disk writes slower than it needs, disk space short, internet speed unknown. The page shows a vertical stacked memory bar (one segment per feature, the target line, the headroom band, the container limit if lower), the toggles (a plan; they change the estimate, not the server), **Apply recommendations**, **Defaults** and **What runs now**.

### Turning features on and off at runtime

Asked by the owner (1 Dec 2026): can features be loaded and unloaded, so the sizing toggles actually free memory? What is possible:

- **Separate services can be stopped and started without rebuilding the image.** Every service is its own process under `mdm-supervisor`, so stopping one frees all of its memory. Today the set of services is fixed at container start from `MDM_ROLE` and `MDM_STAGING` (`services_for` in `mdm-supervisor/src/main.rs`), so changing it means changing the environment and restarting the container. Services that can be switched this way: `mdm-staging`, and later `mdm-amapi`, guacd, Headscale, `mdm-mirror`, `mdm-files`, `mdm-time`.
- **Features inside a service** (network boot and the WSUS endpoint in `mdm-device`, catalog import in `mdm-api`) are switched by configuration and need that service to restart, not the container. Most of them use memory only while they work (an index read, a catalog import), so leaving them on costs little when idle.
- **Containers beside mdm** (PostgreSQL, ClamAV through the compose profile `scan`) are started and stopped by the container engine, not by the supervisor; the console can only say how.
- **Compiled-in plugins can't be loaded or unloaded.** Server plugins and agent plugins are cargo features compiled into the binaries. Rust has no stable ABI for loading native code at runtime, and loading code would also bypass the release signature. A later option is WebAssembly plugins signed with the release key and run in a sandbox (wasmtime), which could be loaded and unloaded at runtime; not planned before go-live.

**Design for runtime switching (not built yet; needs the owner's approval and a security review):**

1. The supervisor keeps the wanted feature set in its volume (`/var/lib/mdm/system/features.json`, versioned like its other state) and starts the union of the role's required services and the services of the features turned on. Environment variables such as `MDM_STAGING` stay as overrides that lock the feature (shown read-only, as for settings).
2. `mdm-api` gets `PUT /api/v1/system/features` (Owner, two-admin when `settings.two_admin` is on, audited) and forwards the change to the supervisor over its local socket with a peer-UID check (the per-service Unix sockets planned for phase 9), never over TCP or the public port.
3. The supervisor starts or stops the affected services at once (stop: SIGTERM, 10 s, then kill; start: the normal restart loop). Features inside a service restart only that service, after the API has written their configuration. The status page shows each step.
4. In first-run setup the wizard writes the chosen set before the services first start, so a small server never starts what it doesn't use.
5. The sizing panel's toggles then become real switches for features with a `service` or `restart` switch; `on_demand` features keep their own pages; `external` ones keep showing how.
6. Older agents are unaffected: devices never see which server features run, and a feature that is off answers its device API paths with `404` or `410` exactly as a server without it, so the fallback rules of rule 1 hold.

## Private mesh network (WireGuard)

Yes, this is feasible without writing a VPN from scratch. Run [Headscale](https://github.com/juanfont/headscale) (open-source Tailscale control server) next to the MDM, use the open-source Tailscale clients, and let the MDM own every setting.

| Option | What you build | Effort | Verdict |
| --- | --- | --- | --- |
| Headscale + Tailscale clients | MDM integration only: keys, ACLs, DERP map, client config | 3–4 weeks | Recommended |
| NetBird self-hosted | Same integration against NetBird's API | 3–5 weeks | Good alternative, own relay instead of DERP |
| Own mesh in Rust (boringtun + custom coordination and relay) | Key exchange, NAT traversal, relay, clients for 3 OSes | 4–6+ months | Only if you must own everything |

**How the MDM drives it:**

1. **Enrollment:** the MDM creates a matching Headscale user for the device owner and a one-time pre-auth key tagged with the device's groups.
2. **Client config:** the MDM installs the Tailscale client from its own app catalog and writes its system policies: `LoginURL` points at your Headscale, `AuthKey` joins the device with no user action. Windows reads these from the registry under HKLM\\SOFTWARE\\Policies\\Tailscale; Android reads them from a managed configuration, which the device-owner agent can set; Linux uses a policy file. [Tailscale system policies](https://tailscale.com/docs/features/tailscale-system-policies)
3. **Access rules:** the MDM turns user groups and device groups into Headscale ACLs, so moving a user between groups changes network access too. ACLs are versioned and signed like any other policy.
4. **Removal:** retiring or wiping a device in the MDM expires its Headscale node immediately.

**DERP relays, two modes, set in the console:**

- **Built into the MDM:** turn on Headscale's embedded DERP server, served from the MDM host. It needs HTTPS and a UDP port for STUN. [Headscale DERP docs](https://github.com/juanfont/headscale/blob/main/docs/ref/derp.md)
- **Additional DERP hosts:** admins add relay hosts (name, region, hostname, ports) in the MDM console. The MDM serves the merged DERP map as JSON at its own URL, and Headscale loads it from there, so the MDM stays the single source of truth. Tailscale's public relays are left out by default for a closed network.
- **Relay security:** keep client verification on, so only your own devices can use the relays.

**Fits the offline design:** on the local network, devices connect directly and no relay is used. Relays only matter for devices off-site. Remote devices can also reach the MDM itself over the mesh, so the server never needs a public port except DERP.

**Additions to the rest of the plan:**

- Docker: `headscale` and `tailscaled` ship in the `mesh` layer of the default `mdm` image (see "Remote assistance (Apache Guacamole)" → "Plugin and image layers") and are started by the supervisor when the mesh is on; an external Headscale or Tailscale's own service works too. The embedded DERP relay covers most sites, and extra relay hosts run a small `derper` only where needed.
- Database: `mesh_controls`, `mesh_nodes`, `mesh_preauth_keys`, `mesh_acl_versions` (below) and `derp_relays` (region\_id, hostname, ports, enabled).
- Test early: whether the Tailscale client applies system policies the same way against Headscale as against Tailscale's own service. Tailscale documents system policies as a paid-plan feature on its service; behavior with Headscale needs checking.

### Tailscale and Headscale details in the MDM (owner, 1 Dec 2026)

The MDM keeps, for every tenant, which mesh it uses and, for every device, which node on it belongs
to that device, so remote assistance, the console and retirement can rely on it.

- **Control server, per tenant** (`mesh.mode` on the Settings page): `off` (default);
  `headscale_builtin` (the supervisor runs `headscale` from the image, data in the `headscale`
  volume, embedded DERP); `headscale_external` (its URL and an API key); `tailscale` (Tailscale's own
  service: tailnet name and an OAuth client). Tailscale's service is on the internet, so its API is
  called only from `mdm-staging` in connected mode (like feeds), never from the server role;
  offline-only installs use Headscale. API keys and OAuth secrets are KEK-sealed secret settings with
  a `kid`, two valid during a change (rule 2), in the key inventory; the Headscale API key is rolled by
  making a new one through the API and expiring the old one after the overlap.
- **Per device: `mesh_nodes`**: device, control server, node ID, node name and hostname, node key
  and machine key (public keys only; private keys never leave the device), mesh IPv4 and IPv6, tags,
  mesh user, client version and OS, online, last seen, direct or relayed (and through which DERP
  region), key expiry, the pre-auth key that registered it, and a state (`pending`, `joined`,
  `mismatch`, `expired`, `removed`). One row of current state per node, updated by upsert; changes go
  to the inventory change history like other inventory.
- **How a node is tied to a device**, checked from both sides:
  1. **Joining:** the agent fetches a one-time pre-auth key over its mTLS device API
     (`GET /device/v1/mesh/join`; single use, 1 hour, tagged with `tag:mdm-device` and the device's
     group tags, bound to this device). It is never put in a policy (policies are signed, not
     encrypted), never logged, and stored only as a hash with the control server's key ID
     (`mesh_preauth_keys`). The client's login server and options still come from the signed policy.
  2. **The agent reports** a new optional inventory section `mesh` (from `tailscale status --json`:
     node key, IPs, login server, tailnet, online, current path), so the device itself says which node
     it is.
  3. **The server reconciles** with the control server's API (Headscale node list; Tailscale devices
     API through staging) every few minutes: a node whose key matches a device's report is `joined`;
     a key mismatch, a node registered with a device's pre-auth key that the device doesn't report,
     or a node with `tag:mdm-device` that no device claims is flagged on the console **Mesh** page and
     audited, and remote assistance won't use the mesh route to it.
  4. **Android:** the Tailscale app gets its settings as a managed configuration; the DPC can't read
     its status, so Android nodes are tied by their pre-auth key and hostname only and marked so.
- **Lifecycle:** group changes update the node's tags through the API; retiring, wiping or
  unenrolling a device deletes its node on the control server and marks the row `removed` (audited);
  tagged nodes don't expire on Headscale, and on Tailscale the MDM re-keys before expiry with a new
  pre-auth key.
- **The server as a node:** with the mesh on, the supervisor runs `tailscaled` in the container as
  `tag:mdm-server`, recorded in `mesh_nodes` with role `server`. It needs `/dev/net/tun` and the
  `NET_ADMIN` capability (documented in the Compose file) for `guacd` to reach mesh addresses; without
  them `tailscaled` runs in userspace mode, the Settings page says the mesh route is unavailable and
  sessions use the tunnel.
- **ACLs:** generated from device groups and stored as insert-only versions (`mesh_acl_versions`,
  hash, who pushed it), pushed to Headscale (policy API, or the policy file for the built-in one) or
  to Tailscale's ACL API; always including the rule that only `tag:mdm-server` reaches
  `tag:mdm-device` on the remote assistance ports.
- **Console:** a **Mesh** page (control server status, nodes with their devices, unmatched nodes,
  DERP relays, ACL versions) and a mesh section on each device page (IPs, online, direct or relayed,
  client version, expiry).
- **Older agents** (rule 5): the `mesh` inventory section is optional; a device without it shows
  "not reported", is never non-compliant, and gets only the tunnel route.
- **RBAC and audit:** `mesh.view` (all roles except Read-only), `mesh.manage` (Owner, Admin);
  control server credentials are Owner-only (`setting.edit_security`). Node created, matched, flagged
  and removed, tags changed, pre-auth key issued, ACL pushed and credentials rotated are all audited.

### Rust instead of Headscale (owner, 1 Dec 2026)

The owner asked for a Rust Headscale as well. What exists (checked 1 Dec 2026; to be confirmed
again before the work starts):

- **No Rust implementation of a Tailscale-compatible control server is known.** Headscale (Go,
  BSD-3) is the only open one in wide use, and it follows Tailscale's control protocol by reading
  the open-source client, since Tailscale doesn't publish it as a stable specification (Noise-based
  "ts2021" transport, map requests and responses, capability versions that change with client
  releases).
- Rust building blocks exist for the data plane: `boringtun` (Cloudflare, BSD-3, WireGuard in
  userspace) and other Rust WireGuard projects (their control protocols aren't Tailscale's).
- Devices keep the official Tailscale clients either way (Go, BSD-3; the Android app is Tailscale's
  own). Only the control server and the DERP relay could be Rust.

**Plan:** phase 16 uses Headscale from the `mesh` layer (or an external Headscale or Tailscale),
driven only through its API, behind a `MeshControl` interface in the `mesh-vpn` plugin, so
nothing else in the MDM depends on Headscale. Phase 17 adds **`mdm-mesh`**, our own Rust control
server, with Headscale's source as the reference: Noise transport, node registration with pre-auth
keys, map responses (peers, DNS, DERP map, packet filter from the ACLs), key expiry, and a Rust DERP
relay (the DERP protocol is small). Because `mdm-mesh` lives inside the MDM, node records, tags and
ACLs come straight from the database, with no API sync and no second store. Exit test: current
Tailscale clients on Windows, Linux and Android join, find each other directly and through the
relay, the remote assistance mesh route works, and a CI job tests against every Tailscale client
release the MDM supports (current and two older), so a new client release that changes the protocol
is caught before devices update. `mesh.mode` gains `builtin` (Rust); `headscale_builtin` stays until
`builtin` has passed a pilot. Risk: Tailscale can change its protocol at any time; Headscale absorbs
that work today, and with `mdm-mesh` we would. That is why Headscale stays the fallback.

## Remote unlock and password reset

Admins can reset a device passcode, unlock or reset a local account, and give out a rotating local admin password, from the console. These are new commands in the `remote-actions` plugin. No platform lets the MDM unlock a screen directly; instead it sets a temporary password the user signs in with and must then change.

| Action | Windows | Linux | Android fully managed | Android work profile |
| --- | --- | --- | --- | --- |
| Reset device passcode or user password | Local accounts: new temporary password, must change at next sign-in | Local accounts: `chpasswd`, then `passwd -e` to force a change | Clear or set a new passcode with a reset token (`resetPasswordWithToken`) | Work passcode only; the personal passcode can't be touched |
| Unlock a locked-out account | Clear the lockout flag on the local account | `faillock --reset` | n/a | n/a |
| Rotating local admin password | Agent sets a random admin password, escrows it to the server and rotates it after it is viewed | Same for a local admin or root account | n/a | n/a |
| Disk recovery key | BitLocker key from escrow | LUKS key from escrow | n/a | n/a |
| Lock now | Yes | Yes | Yes | Locks the work profile |

**Online:** the admin clicks Reset in the console; the server sends a signed command over MQTT, or the device picks it up on its next HTTPS poll. The temporary password is generated on the server, shown only to that admin, sent to the device encrypted, and expires after 24 hours if unused.

**Offline (device can't reach the server):**

- **Windows and Linux:** the admin reads out the escrowed local admin password from the console. The user signs in with it and the agent rotates it at the next check-in, so each one works once.
- **Android:** the offline unlock screen gets a third action, "Reset passcode", using the same challenge-response code. On success the agent clears the passcode with its stored reset token, and the user must set a new one. The screen has to open from the lock screen, so it must run before the phone is first unlocked after a reboot; test this on your device models.
- **Windows sign-in screen:** a "forgot password" link on the Windows sign-in screen would need a custom credential provider, a large add-on. It is left out of v1; use the escrowed admin password instead.

**Accounts outside the device:** passwords and MFA for OIDC users are reset in the identity provider, not the MDM. Local MDM console accounts can be reset by an owner, which also resets their MFA.

**Security controls:**

- Needs the helpdesk role or higher; resets for admin accounts and all wipes need a second admin's approval.
- Every reset, password view and offline code is in the audit log with who, when and which device. Users get a notification on the device when their password was reset.
- The Android reset token is set at enrollment and only activates once the user has entered their passcode, so set it before the user adds a passcode where possible.
- **Database:** a `device_secrets` table holds escrowed items (local admin password, Android reset token, BitLocker and LUKS keys), each encrypted, with `rotated_at` and `last_viewed_by`.

## Temporary admin rights

Users of managed Windows and Linux computers sometimes need administrator rights for a short time
(a driver, a developer tool). Instead of a permanent admin account, they ask for rights for a while,
an admin approves, and the agent takes the rights away again by itself. Contract:
`docs/contracts/v1.md` §18; setting `desktop.temporary_admin@1`.

- **Asking:** from the tray app (**Request admin rights…**: duration and reason) or
  `mdm-agent admin request --minutes 30 --reason "…"`. The agent service names the user from the
  local socket connection, never from the request, so nobody can ask for someone else.
- **Deciding:** the request appears on the console's **Admin rights** page and the device's page;
  an Admin or Helpdesk user approves (may change the length, add a note) or denies. Approval travels
  as a signed `grant_admin` command, pushed over MQTT. Accounts and groups listed in the policy's
  auto-approve lists get rights at once, decided on the device from the signed policy, so this works
  offline too. Admins can also grant rights to an account by name from the device page. A request
  nobody decides closes after `request_expiry_minutes` (default a day; 5 minutes to a week), on the
  device and the server alike, and the user can ask again.
- **Granting:** Windows adds the account to the local Administrators group (by SID, so domain and
  Entra ID accounts work); Linux writes a sudoers rule for the uid, which sudo applies at once. Users
  on Windows confirm with their own password in the administrator prompt or sign out and in again.
- **Ending:** when the time is up (counted by the agent's uptime as well as the clock, so turning
  the clock back doesn't help), when the user gives the rights back, when an admin revokes them
  (`revoke_admin`), when the setting leaves the policy, or at unenroll. The agent records a grant
  before it changes the group, so a crash or reboot still ends it.
- **On demand, wait then queue (30 Nov 2026):** asking waits up to a minute for an answer; with
  none the request stays queued and the rights arrive by themselves once approved. Linux users can
  run `mdm-agent admin sudo -- <command>`: without an answer in time the exact command is queued
  with the request, shown to the approver, and run once as root on approval (program on the system
  path, owned by root, hash checked again; no shell; output to a root-only log and the console).
  Optionally (`sudo_wrapper`) a `sudo` in /usr/local/bin makes plain `sudo <command>` do the same.
  Windows users get a right-click **Run as administrator (ask IT)** on programs and installers: the
  tray asks, waits, and opens the program with Windows' own administrator prompt, or queues it and
  opens it once approved. With `uac_tile` (owner's choice, option C, 30 Nov 2026) Windows' own
  administrator prompt gets an **Ask IT for admin rights** tile, first in the list: the user gives
  a reason and a length, the agent reads the program from the prompt itself (never from the user),
  and once approved the agent starts that program as the user with an elevated token (S4U logon,
  no password anywhere); during a grant later prompts start their program at once. The tile is a
  Rust credential provider DLL registered only while the setting is on. Spec: the Claude Doc "Ask
  IT tile in the Windows administrator prompt"; contract §18. The approval names the command by
  its digest, so a command added or changed after the approver looked never runs.
- **Limits:** programs started as administrator during the grant keep running, and on Windows a
  session signed in during the grant keeps its admin token until sign-out. An administrator can, in
  principle, undo anything; the feature is for convenience with an audit trail. Never for system,
  service or built-in accounts, never for accounts that are administrators already.
- **Audit:** every request, decision, grant, removal and failure is in the hash-chained audit log,
  with the reason and the account. Permission `device.admin_access` (Owner, Admin, Helpdesk) to
  decide; `device.view` to see the queue.

## Remote assistance (Apache Guacamole)

Planned 1 Dec 2026 at the owner's request; nothing built yet. A device user asks IT for help from
the tray (beside **Request admin rights…**), or a helpdesk admin offers it from the device page, and
the admin then sees or controls the desktop in the web console through Apache Guacamole's `guacd`,
over RDP, VNC or SSH. Contract: `docs/contracts/v1.md` §22 (to be written and approved before code);
settings `desktop.remote_assistance@1` and `android.remote_assistance@1`.

Owner's answers (1 Dec 2026): remote assistance is a **plugin** (`remote-assist`), shipped by default
in a **layered `mdm` image** that already contains `guacd`; **Tailscale or Headscale** is a second
route to devices, and the MDM stores and associates every device's mesh details ("Private mesh
network" → "Tailscale and Headscale details in the MDM"); **recording is optional** and is kept
either locally or on a mapped container storage path chosen in the admin UI. The other
recommendations stand unless the owner says otherwise (see Decisions at the end of this section).

### Plugin and image layers

- **Plugin `remote-assist`** (see Plugin modules). Server half: the routes `/api/v1/remote/*` and
  `/device/v1/remote/*`, tables prefixed `remote_`, the permissions `remote.*`, the server settings
  `remote.*`, the recording clean-up job and the console page, all registered from the plugin
  manifest. Agent half: the cargo feature `remote-assist` in `mdm-agent` (tunnel, consent, one-time
  accounts, protocol servers) with its session helper, and an Android module in the offline flavour.
  Manifest dependencies (Dependency checks and automatic setup): on the server, `guacd` answering on
  `127.0.0.1:4822`; on devices, an RDP server (Windows Pro and up), OpenSSH server, `x11vnc` or
  `xrdp` (installed from the MDM's own mirror only when the policy sets `install_servers`). The
  plugin is off until an Owner or Admin turns on `remote.enabled` in **Settings**; while it is off
  its routes answer `404 {"error":{"code":"plugin_disabled"}}`, the supervisor doesn't start `guacd`
  and agents report the setting types `unsupported`.
- **Layered image** (`deploy/Containerfile` stages; every stage `FROM` the one before, so the
  layers below are shared and pulled once):

  | Stage and tag | Adds | Started by the supervisor |
  | --- | --- | --- |
  | `base`, `mydm/mdm:<version>-base` | Today's image: supervisor, Rust services, console | always |
  | `remote` | `guacd` built in a `guacd-build` stage from the Apache Guacamole server release tarball (pinned by SHA-256) on the same Debian release, with only its runtime libraries: FreeRDP, libvncclient, libssh2, Pango and Cairo for the SSH terminal, libwebp | `guacd`, as Unix user `guacd`, only while `remote.enabled` is on |
  | `mesh`, `mydm/mdm:<version>` and `latest` (**default**) | `tailscaled` / `tailscale` and `headscale` static binaries (BSD-3), pinned by hash | `headscale` when `mesh.mode` is `headscale_builtin`; `tailscaled` when the server joins the mesh |

  The default tag carries everything, so remote assistance and the mesh are a setting away; the
  `-base` tag is for sites that want the smallest image and none of the C code. Compose stays one
  `mdm` container plus PostgreSQL (no `guacd` container). CI builds and tests both tags; the image
  test checks that `guacd -v` reports the pinned version. Upgrading `guacd` is a new image release
  in the signed offline bundle, like every other component.
- **`guacd` inside the container:** listens only on `127.0.0.1:4822`, never published. `guacd` only
  speaks TCP, so other services in the container could reach it, but it holds no credentials of its
  own: every connection needs the credentials `mdm-api` hands it for one session. Recording files
  go to the recording store (see Recording and audit).

### Rust instead of `guacd` (owner, 1 Dec 2026)

The owner asked for a Rust port of Guacamole or a Rust Guacamole library instead of the C `guacd`.
What exists (checked 1 Dec 2026; licences and activity to be confirmed again at the spike):

| Project | What it is | Fit |
| --- | --- | --- |
| `rustguac` (sol1, Apache-2.0) | A Rust web front end that relays the Guacamole protocol between browsers and `guacd` | Not a `guacd` replacement: it still needs the C `guacd` behind it. Useful as a reference for the relay `mdm-api` does |
| `guacamole-client` crate | Client for the Guacamole web application's REST API | Not relevant (we don't run the web application) |
| IronRDP (Devolutions, MIT/Apache-2.0) | RDP client and server libraries in Rust, including NLA/CredSSP and a WebAssembly web client | The RDP back end |
| `russh` (Apache-2.0) | SSH client and server in Rust | The SSH back end; certificates through `ssh-key` |
| VNC (RFB) | Small, documented protocol (RFC 6143); Rust client crates exist but are young | Write our own RFB client; we write an RFB server for the Windows helper anyway (D3) |

**There is no Rust port of `guacd`.** The Guacamole protocol itself is documented and simple (text
instructions over one stream: handshake, `size`, `img`/`blob` for screen updates, `key`, `mouse`,
`clipboard`, file streams), so the plan is our own Rust service **`mdm-guac`** that speaks it to
`guacamole-common-js` in the console, with one back end per protocol:

- **VNC** first (own RFB client; screen updates encoded as PNG or WebP tiles for the browser),
- **SSH** next (`russh` with the session certificate, a terminal emulator crate such as `vt100` or
  `alacritty_terminal`, glyphs drawn with a pure-Rust font rasteriser),
- **RDP** last (IronRDP's client, its bitmap updates re-encoded as image tiles; clipboard and file
  transfer through IronRDP's virtual channels).

`mdm-guac` writes recordings in the Guacamole format itself (the instruction stream it sends), so
playback in the console is unchanged. It runs under the supervisor as its own Unix user on a Unix
socket that only `mdm-api` may connect to (peer-UID check, which the TCP-only C `guacd` can't offer),
and it holds credentials only for the session it serves.

**How we get there:** `mdm-api` talks to a `GuacEngine` interface with two implementations, the C
`guacd` in the `remote` image layer and `mdm-guac`, chosen per protocol by the server setting
`remote.engine.<vnc|ssh|rdp>` (`guacd` or `rust`). Phase 16 ships on `guacd` so the feature exists;
phase 17 builds `mdm-guac` protocol by protocol, each switched to `rust` once it passes the same lab
tests (Windows UAC session, Linux X11 and Wayland, SSH with certificates, recording and playback).
When all three run on Rust, the `remote` layer drops `guacd` and its C libraries and the image is
Rust-only again. If the owner prefers Rust from the start instead, phase 16 waits for phase 17's VNC
and SSH back ends (about 4–6 weeks more) and RDP follows later.

### How the pieces fit

```
browser (console)                 mdm container                          device
guacamole-common-js  --WSS-->  mdm-api /api/v1/remote/sessions/{id}/tunnel
                                  |  Guacamole protocol, 127.0.0.1:4822
                               guacd (remote layer of the mdm image, own Unix user)
                                  |  RDP / VNC / SSH to 127.0.0.1:<session port>
                               mdm-remote (tunnel endpoint)  <==WSS, mTLS==  mdm-agent
                                                                          |  127.0.0.1:3389 / :5900 / :22
                                                                       RDP, VNC or SSH server on the device
```

- **The console is the Guacamole client.** It embeds `guacamole-common-js` (Apache 2.0, bundled
  with the console, no CDN) for the display, keyboard, mouse, clipboard and file transfer. We do
  **not** run the Guacamole web application (Java, Tomcat, its own users and database): `mdm-api`
  speaks the Guacamole protocol to `guacd` itself, so sign-in, RBAC, scopes, approvals and the audit
  log stay the MDM's, and no second user database exists. The browser never learns a device
  credential: `mdm-api` passes it to `guacd` in the connect handshake.
- **Devices are reached through a reverse tunnel the agent opens**, never by the server connecting
  in. Devices sit behind NAT, at home or on networks the MDM can't route to, and the agent already
  holds a pinned mTLS connection to the server. On a signed `remote_session` command (pushed over
  MQTT, or picked up at the next poll) the agent opens one WebSocket to
  `/device/v1/remote/tunnel/{session_id}` with its device certificate and the session's single-use
  tunnel token, and splices it to one loopback port on the device. `mdm-remote` (interim inside
  `mdm-device`, like netboot, until the gateway exists) gives that stream a loopback port on the
  server for the session, and `guacd` connects there. No inbound firewall rule, port forward or VPN
  is needed on the device, and the RDP, VNC or SSH server on the device listens on loopback only
  where it can.
- **No pivoting:** the tunnel carries only one TCP stream to `127.0.0.1` and the one port the signed
  command names, checked against the protocols the device's policy allows. The agent never connects
  to another host for the server, so a compromised server can't use devices to reach the LAN
  behind them.
- **Mesh route (Tailscale or Headscale):** where the mesh is on and both the server and the device
  are nodes on it, a session can use it instead of the tunnel (`route`: `tunnel`, `mesh` or `auto`,
  per session, limited by the policy's `routes`). `guacd` connects to the device's mesh address,
  taken from the device's mesh record in the MDM ("Tailscale and Headscale details in the MDM"),
  never from the request. The agent starts the protocol server for that session only and binds it
  to its own mesh address, never to every interface, and the ACL the MDM writes lets only the
  server's node (`tag:mdm-server`) reach devices (`tag:mdm-device`) on the remote assistance ports.
  `auto` uses the mesh when the device's node was seen online in the last minutes and its record
  matches what the agent reports, otherwise the tunnel. The mesh gives direct WireGuard paths (less
  latency for screen traffic) and works where a site blocks the device's HTTPS to the MDM but lets
  the mesh through its relays. Plain LAN connections without the mesh stay out of scope.
- **Clusters:** a tunnel ends on one node. `remote_sessions.node` records which, and the API on any
  other node forwards the browser's WebSocket there (phase 10 work).

### Asking for help and consent

- **The user asks:** tray **Get help from IT…** (Windows, Linux; Android status screen **Get help**):
  what's wrong, how to reach them, and whether IT may only watch or also control. The tray sends it
  over `agent_local@1` (new action `request_assistance`, additive); the agent names the user from
  the socket connection (peer uid, pipe client token), never from a request field, as for admin
  rights, and forwards it to `POST /device/v1/remote/requests`. Requests queue on a new console page
  **Remote assistance** and on the device page, with a notification to the helpdesk (webhook or
  e-mail once phase 8 lands). The user sees "waiting for IT" in the tray and can cancel.
- **The admin connects:** from the request, or from the device page without a request (admin
  initiated). The admin picks the protocol and view or control, gives a reason (required, kept in the
  audit) and passes a fresh second-factor check (step-up, as for vault views). `mdm-api` creates the
  session and queues a signed `remote_session` command.
- **The device decides** (`ARCHITECTURE.md` §2): the agent checks the command against the held,
  verified `desktop.remote_assistance@1` setting (protocol allowed, control allowed, hours, unattended
  rules) and refuses with a reason otherwise.
- **Consent on the device:** with someone signed in, the tray shows "*Name* from IT wants to see
  your screen / control your computer: Allow, Deny", with the reason, for `consent_timeout_seconds`
  (default 60). Deny or no answer ends the session. A request the user made themselves still asks
  once, so they know the moment it starts. While a session runs the user sees a banner or coloured
  frame with the admin's name, **End now**, and on Android a persistent notification. The user can
  end it at any time; the agent closes the tunnel at once and reports it.
- **Unattended** (no one signed in, the screen locked, kiosks, servers): only if the policy says
  `unattended: when_nobody_signed_in` or `always`, and the admin holds `remote.connect_unattended`.
  The user still gets a notice at the next sign-in ("IT connected on … for … minutes").
- **Limits on every session:** `max_session_minutes` (policy, default 120), idle timeout (default
  15), an expiry on the command (default 10 minutes to be accepted), one session per device at a
  time, and the agent ends a session when its policy changes to disallow it or the device unenrolls.

### Per platform

| | Attended help (the user's own screen) | Separate session | Shell |
| --- | --- | --- | --- |
| Windows 10/11 Pro, Enterprise, Education | VNC from the agent's session helper (below) | RDP to the machine with a one-time account; on client Windows this locks out the console user, so only when nobody is signed in or they agree | SSH where OpenSSH Server is installed (optional feature) |
| Windows Home | VNC from the session helper | none (Windows Home has no RDP server) | as above |
| Linux, X11 | `x11vnc` on the user's display, loopback, one session | `xrdp` (separate session) | OpenSSH with short-lived certificates |
| Linux, Wayland (GNOME, KDE) | Desktop portal RemoteDesktop/ScreenCast (the desktop asks the user itself) through `gnome-remote-desktop` or KDE `krdp`/`krfb`, VNC or RDP on loopback | `xrdp` or GNOME's headless RDP | as above |
| Android, device owner | View: screen capture through MediaProjection (the system asks the user every session) into a small RFB server in the agent; control: through an accessibility service the user turns on (the DPC can allow it but can't turn it on) | none | none |
| Android, work profile; AMAPI mode | not offered (reported `unsupported`) | none | none |

- **Windows attended help:** Guacamole can't shadow a Windows console session (shadowing and
  Windows Remote Assistance use their own protocol extensions that FreeRDP doesn't drive), and
  connecting over RDP as the signed-in user takes their session over. So attended help needs a VNC
  (RFB) server on the user's desktop. The agent service starts a helper in the user's session for
  the length of the session only, on `127.0.0.1` with a one-time password. To see and answer UAC
  prompts (the secure desktop) the helper has to run as SYSTEM on the user's session's
  `WinSta0`, switching between the `Default` and `Winlogon` desktops; a helper started as the user
  sees a black screen during the prompt. Either we build this helper in Rust (DXGI Desktop
  Duplication for capture, `SendInput` for input, RFB with the usual encodings) or we ship an
  existing VNC server for the session only (D3).
- **Windows RDP:** the agent turns RDP on for the session only (`fDenyTSConnections`, NLA required),
  without any firewall rule since the tunnel arrives on loopback, and puts the values back
  afterwards. The account is a one-time local account `mdm-assist-<n>` made by the agent with a
  random password (in Remote Desktop Users, or Administrators when the admin asked for it and holds
  `remote.connect_admin`), written down before it is created and removed when the session ends,
  after a crash or a reboot, like a temporary admin grant. Its password goes to the server sealed to
  the session's one-time X25519 key, is held only in `mdm-api`'s memory to hand to `guacd`, and is
  never stored, logged or shown. Domain admins may instead type their own credentials into the RDP
  sign-in screen.
- **Linux SSH:** short-lived OpenSSH user certificates from a new **SSH user CA** key (role
  `ssh_user_ca`, Ed25519, `kid`, listed in the key manifest; rule 2). The policy writes
  `TrustedUserCAKeys` (current and next CA) and an `AuthorizedPrincipalsFile` mapping the session
  principal `mdm-session-<id>` to an account the policy names (or a one-time account, as on Windows).
  `mdm-api` makes a key pair per session in memory, has `mdm-signer` sign a certificate valid for
  5 minutes with that principal and the options `no-port-forwarding`, `no-agent-forwarding` and
  `no-X11-forwarding`, and hands it to `guacd`. The device never accepts a certificate whose principal
  doesn't match an open session it agreed to (`AuthorizedPrincipalsCommand` asks the agent).
- **Linux VNC and xrdp:** started by the agent for the session only, bound to loopback, with a
  one-time password; packages come from the MDM's own mirror, never the internet, and are only
  installed where the policy asks for them (`install_servers: true`).
- **Android:** last phase. MediaProjection consent can't be skipped, and control without an
  accessibility service isn't possible, so start with view-only plus the admin's pointer drawn on
  the user's screen as a guide.

### Recording and audit

- **Recording is optional** (owner, 1 Dec 2026). The server setting `remote.recording` is `off`
  (default), `per_policy` (the device's `desktop.remote_assistance@1` `record` decides) or `always`;
  an admin connecting may also tick **Record this session** where the setting allows it. `guacd`
  writes the session in the Guacamole protocol format, and SSH sessions also as a typescript; the
  user is told on the consent prompt and the session banner when a session is recorded.
- **Where recordings are kept**, chosen on the **Settings** page (`remote.recording_storage`):
  - `local` (default): `mdm-api` encrypts the finished file with a new data key wrapped under the
    KEK (versioned, `kid`, re-wrapped by the background job like every secret at rest), stores it in
    the content store by SHA-256 and deletes the plain file.
  - `path`: a directory inside the container that the admin maps to host or network storage
    (`volumes:` in Compose, `-v` in Podman, e.g. a NAS share mounted on the host), entered as
    `remote.recording_path`. To keep the admin UI from writing anywhere the service can, the path
    must sit under one of the roots in the environment variable `MDM_RECORDING_ROOTS` (default
    `/recordings`, the mount point the Compose file documents), must be a directory that exists,
    isn't a symlink out of the root and is writable by `mdm-api`; the Settings page shows the
    check, free space and the recordings it holds. Files are encrypted the same way by default
    (`remote.recording_encrypt`, Owner only, can turn this off for sites whose storage is encrypted
    and that want to play recordings with other tools), named by session ID, and listed in
    `remote_sessions` with their path and SHA-256 so a changed or missing file is reported.
  - Changing the storage applies to new recordings; existing ones stay where they are and keep
    playing back.
- **Playback and retention:** the console plays recordings back with guacamole-common-js's
  session-recording player from either store. Watching or downloading one needs
  `remote.recording_view`, a reason and a step-up, and is audited. Retention is
  `remote.recording_retention_days` (default 90, `0` = keep); the nightly cleanup deletes older
  recordings in both stores (audited). A recording that failed to write never stops the session; the
  console marks it and the audit says why.
- **Audit:** every request, cancel, decision, consent or refusal, start, end (who ended it and why),
  failed tunnel, account created and removed, certificate issued (with its serial), recording stored,
  viewed and deleted, in the hash-chained audit log with the admin, device, protocol, mode and
  reason. The agent also keeps its own record and reports it (`POST /device/v1/remote/events`), so a
  session the server lost track of still shows up.

### RBAC and settings

| Permission | Default roles | Allows |
| --- | --- | --- |
| `remote.view` | every role except Read-only | See requests, sessions and their audit |
| `remote.connect` | Owner, Admin, Helpdesk | Attended sessions (view, control) with the user's consent |
| `remote.connect_unattended` | Owner, Admin | Sessions with nobody signed in, per policy |
| `remote.connect_admin` | Owner, Admin | RDP or SSH with administrator rights on the device |
| `remote.recording_view` | Owner, Auditor | Play back and download recordings |
| `remote.manage` | Owner, Admin | End anyone's session, change the remote assistance server settings |

Device-group scopes apply as on every device route. Optional four-eyes for unattended or admin
sessions (`remote.approval: off|unattended|always`, Owner-only setting). Server settings in the
registry: `remote.enabled`, `remote.recording`, `remote.recording_storage`, `remote.recording_path`,
`remote.recording_encrypt`, `remote.recording_retention_days`, `remote.max_session_minutes`,
`remote.step_up`, `remote.approval`, `remote.default_route`.

`desktop.remote_assistance@1` (Windows and Linux): `enabled`, `user_can_request`, `protocols`
(`screen`, `rdp`, `ssh`, `session` for xrdp), `allow_control`, `consent` (`ask`, or `notify` for
shared kiosks), `consent_timeout_seconds`, `unattended` (`never` default, `when_nobody_signed_in`,
`always`), `max_session_minutes`, `idle_minutes`, `hours` (when connections are allowed),
`ssh_accounts`, `install_servers`, `routes` (`tunnel`, `mesh`), `record` (used when the server setting
is `per_policy`). `android.remote_assistance@1`: `enabled`, `user_can_request`,
`allow_control`, `max_session_minutes` (`x-amapi`: none). Neither is in `KEEP_ON_UNENROLL`: unenroll
turns everything it opened off again.

### Versions, keys and older agents

- New device API routes `/device/v1/remote/requests|tunnel/{id}|events`, new command types
  `remote_session` and `remote_session_end`, new local socket action `request_assistance`, new setting
  types: all additive in v1 (rule 1). The console offers remote assistance only for devices whose `mdm`
  inventory lists the capability `remote_assistance` (like `unenroll_keep_settings`); older agents
  show "agent too old for remote assistance" and are never counted as non-compliant (rule 5). An older
  agent that gets the setting anyway reports it `unsupported`.
- Keys and secrets with a `kid` and a rotation procedure, in the key inventory and the phase 9 drill:
  the SSH user CA (staged next/active with both in `TrustedUserCAKeys`), the recording data keys
  under the KEK, and the per-session X25519 keys and tunnel tokens (single use, minutes long, nothing
  to rotate, hashed at rest).
- The `guacd` image is versioned and upgraded in the offline bundle; `mdm-api` checks the Guacamole
  protocol version `guacd` reports and refuses an untested major.

### Database

`remote_requests` (device, user, text, mode wanted, state, created/decided), `remote_sessions`
(device, admin, request, protocol, mode, route (`tunnel` or `mesh`, and the mesh node used), state,
node, reason, started/ended, ended_by, recording store, path or SHA-256, and `kid`), `remote_session_events` (insert-only, from the server and the agent).
One row of current state per session, updated by upsert; events insert-only.

### Delivery

1. **Spike (about 1 week, lab):** the `remote` image layer with `guacd`, a console page with
   guacamole-common-js, `mdm-api` relaying the Guacamole protocol, RDP to the Windows 11 VM and SSH to
   the Ubuntu VM over the LAN. Checks: RDP and NLA over a loopback connection on Windows client SKUs,
   recording to the content store and to a mapped path, playback, image size of each layer.
2. **Tunnel and SSH (about 2 weeks):** contract §22, `remote_session` command, the agent's tunnel,
   `mdm-remote` in `mdm-device`, the SSH user CA and the policy pieces on Linux, consent in the tray,
   requests from the tray, console page and device section, RBAC, audit, recordings. Lab: Ubuntu and
   Rocky VMs behind NAT.
3. **Windows (about 2–3 weeks):** session helper with VNC (D3) including the secure desktop; RDP
   with the one-time account; lab on the Windows 11 VM (attended with a signed-in user, UAC prompt,
   unattended at the sign-in screen, crash and reboot cleanup).
4. **Linux desktops (about 1–2 weeks):** X11 `x11vnc`, Wayland through the portal on GNOME and KDE,
   `xrdp`; lab on a desktop VM.
5. **Android (about 2 weeks):** view-only MediaProjection RFB in the offline flavour, request and
   consent screens, then control through the accessibility service; emulator lab.
6. **Mesh route (about 2 weeks, with the `mesh-vpn` plugin):** the `mesh` layer, Headscale built in
   or external and Tailscale, device mesh records and matching, the server as a node, ACLs, the
   `mesh` and `auto` routes; lab with the Ubuntu VM on the mesh.
7. **Later:** file transfer limits per policy, clustering, four-eyes.

**Exit (phases 2–4):** a user on a NAT-ed Windows 11 VM asks for help from the tray, a Helpdesk admin
connects from the console after the user allows it, works through a UAC prompt, the user ends the
session from the banner, and the recording plays back for an Auditor; an Admin opens an SSH session
on a Rocky VM with a 5-minute certificate; every step is in the audit log; an older agent shows "too
old" and stays compliant.

### Decisions

- **D1, decided (owner, 1 Dec 2026):** a plugin, with `guacd` inside the default `mdm` image as a
  layer (no second container); a `-base` tag without it.
- **D2 (recommended, taken unless the owner says otherwise):** the console is the Guacamole client
  through `mdm-api`; no Guacamole web application.
- **D3 (recommended, taken unless the owner says otherwise):** our own Rust VNC helper on Windows,
  including the secure desktop, rather than a bundled TightVNC or UltraVNC.
- **D4 (recommended, taken unless the owner says otherwise):** consent always asked when someone is
  signed in; unattended only when nobody is and the policy allows it.
- **D5, decided (owner, 1 Dec 2026):** recording optional (off by default), kept in the content
  store or on a mapped storage path chosen in the admin UI.
- **D6 (recommended, taken unless the owner says otherwise):** Android in scope, view-only first.
- **Mesh, decided (owner, 1 Dec 2026):** Tailscale or Headscale as a second route, with the MDM
  storing and associating each device's mesh details.
- **Rust engines, decided (owner, 1 Dec 2026):** own Rust `mdm-guac` and `mdm-mesh` ("Rust instead
  of `guacd`", "Rust instead of Headscale"), built in a later phase (17); `guacd` and Headscale are
  the interim engines and the fallback. Open: ship phase 16 on `guacd` first (recommended), or wait
  for the Rust back ends.

## Credential vault: rotating device admin accounts

The MDM keeps a vault of privileged credentials on managed devices and rotates them, so no shared or
long-lived admin password exists anywhere (LAPS-style, for Windows, Linux and the MDM's own break-glass
accounts). It builds on the escrow in Remote unlock and password reset above and replaces the plain
`device_secrets` row for passwords with a versioned history.

**What it manages** (a `desktop.credential_rotation@1` setting per account, scoped like any policy):

- The built-in local administrator (Windows) and `root` or a named sudo account (Linux), plus any
  other local account the policy lists; optionally a dedicated per-device admin account the agent
  creates and the built-in one disabled.
- Service and device accounts the agent can set locally (for example a kiosk auto-logon account).
- On Android, the passcode reset token (already escrowed) follows the same versioning.

**Rotation:**

- The agent generates the password on the device (length, character classes and passphrase style
  are settings; default 24 characters), so it never travels from the server to the device.
- Order of operations: escrow first, then change. The agent sends the new password, sealed to the
  tenant's vault public key (X25519, versioned with a `kid`), as version *n+1* with the rotation
  counter; only after the server confirms it is stored does the agent set it on the account, then
  reports success. If the local change fails the server marks *n+1* as never applied and keeps *n*
  current. A password is never set on a device without a stored copy.
- Rotates on a schedule (default 30 days), after every view (once the grace period, default 8 hours,
  has passed or the viewer signs off), on demand from the console or API, after an unexpected local
  change (the agent checks the account's password-last-set time), and after a rollback (below).
- Offline devices rotate on schedule only if they can escrow; otherwise they keep the current
  password and rotate as soon as they reconnect, so the server always holds the live one.

**Rollback and restore** (VM snapshots, disk images, backups):

- The vault keeps the full history: every version with its rotation counter, the time it was set and
  the device's boot and state identifiers at that moment, not just the latest password.
- The agent keeps a monotonic **rotation counter** and a random **state epoch** in its local state.
  At every check-in it reports both; the server compares them with what it last saw. A counter lower
  than the server's, an unknown epoch, or a boot or machine identifier that went backwards means the
  device was rolled back to a snapshot or restored from a backup.
- After a rollback the console shows "restored from an earlier state" on the device and offers the
  password version that matches the reported counter, so an admin can still sign in to the restored
  machine; the agent is told to rotate at once, and the result becomes the next version (counters
  never reuse a number: the server issues the next free one).
- A restored backup of the server itself is handled the same way from the other side: after a
  server restore, devices report counters newer than the vault knows, the server marks those
  accounts "password unknown to the vault" and asks the agents to rotate, which brings the vault
  current again. The vault never discards a version it can't prove is obsolete.
- History is kept for a configurable window (default 1 year, at least the longest VM snapshot or
  backup retention on the site) and pruned by count and age; pruning is audited.

**Access:**

- Viewing a password needs the `secret.view_admin_password` permission, scoped by device group; for
  admin and server accounts it needs a second admin's approval (four-eyes) and a fresh second factor.
- Every view, copy, rotation, failed rotation and rollback detection goes to the hash-chained audit
  log with who, when, which device, which version and why. Viewers can be required to state a reason
  or ticket number.
- Checkout mode (optional): a password is checked out for a time window and rotated when it is
  checked back in or the window ends.

**Keys:** the vault private key is an online key under the KEK (rule 2: `kid`, two valid versions
during rotation, background re-sealing of every stored version to the new key, a rotation drill in
phase 9). Agents learn the vault public key from the signed key manifest, so a forged server can't
collect passwords.

**API:** `GET /api/v1/devices/{id}/credentials` (accounts and versions, no secrets), `POST
/api/v1/devices/{id}/credentials/{account}/view` (returns one version, audited, approval-gated),
`POST …/rotate`; device side `POST /device/v1/credentials/escrow` and `/applied`.

**Database:** `credential_versions` (tenant, device, account, version, counter, epoch, sealed
password with `kid`, created\_at, applied\_at, failed\_at, superseded\_at, rollback\_of) and
`credential_views` (who, when, version, reason, approval).

## Remote user profiles and network home folders

Admins can add extra user profiles to a device remotely, for example for shift workers sharing a PC or a shared tablet, and on Windows and Linux can place each user's home folder on a configured network share.

**Provisioning profiles:**

|  | What the MDM can create | Notes |
| --- | --- | --- |
| Windows | Local user accounts with group membership (Users or Administrators), a one-time password the user must change, and the profile created at first sign-in | Removing a profile can delete it or archive it to the share first |
| Linux | Local users with groups and a home directory, created by the agent | Same removal options |
| Android (fully managed) | Secondary users on devices that support several users, and ephemeral users whose data is erased when they sign out, for shared tablets | Many phones allow only one user; the console shows each model's limit. Not available on work-profile devices |

- Profiles can be assigned per device, or per group through a `user_profiles` policy setting (for example "every shared PC gets profiles for the Night Shift group").
- With OIDC, a profile can be created for a user the moment they're assigned to a device; unassigning removes or archives it.

**Network home folders (Windows and Linux):**

|  | Options |
| --- | --- |
| Windows | Home folder on an SMB share (mapped to a drive letter); folder redirection of Documents, Desktop, Pictures and Downloads to the share, with Offline Files so they stay usable when the share is unreachable; roaming profile path for the whole profile (Pro editions and above) |
| Linux | Home directory mounted from the share at sign-in: NFS through autofs, or SMB through pam\_mount; local cache of recent files optional |
| Android | Not applicable |

- **File shares** are defined once in the console (server, share, protocol, path template such as `\\files\home\{username}`, how users authenticate) and referenced by profiles and policies.
- **Authentication without a domain:** the share must accept the same user name and password as the device account. Where there's no directory, the MDM creates a matching account on the NAS with its own random password, stored on the device by the agent (see Creating home folders on a Linux NAS).
- **Creating folders:** the MDM creates each user's folder on the share with the right permissions when the profile is provisioned (see below).

**Which file servers work:** any SMB server, not only Windows Server: a Linux server running Samba, or a NAS (for example Synology, QNAP or TrueNAS) with SMB 2 or 3 enabled. Folder redirection, Offline Files and home drives work with all of them. For roaming profiles, the share must allow each user to own their folder; if the NAS can't keep Windows ownership, the agent turns off Windows' ownership check for roaming profile folders. Linux devices use the same NAS over NFS or SMB.

**Creating home folders on a Linux NAS:**

- **Done by the server, not the devices:** `mdm-worker` creates each user's folder when a profile is provisioned, so no device ever holds an admin credential for the NAS.
- **How it connects:** over SSH with a key limited to one forced command, a small `mdm-homes` helper script installed on the NAS that can only create, set permissions on, set quotas for, archive and remove user folders under the configured base path. Vendor APIs (Synology DSM, TrueNAS) can be used instead where available.
- **What it sets up:** the folder (for example `/volume1/homes/{username}`), owner and permissions so only that user (and backup) can read it, an optional per-user quota, and the matching Samba account on the NAS.
- **Credentials without a directory:** the MDM generates a random share password per user, sets it on the NAS through the helper, and the agent stores it in the device's credential store (Windows Credential Manager, or a root-only key file used by the Linux mount). Users never type it, and it's independent of their device password, so a password change on the device doesn't break the share. The MDM rotates it on a schedule.
- **Removal:** when a profile is removed, the folder is archived to a configured path or deleted, after the final sync.
- **Where a directory exists:** with Active Directory or LDAP, the NAS uses that for authentication and the helper only creates folders.

**Generic sync when SMB or NFS isn't suitable:**

Where SMB or NFS home folders don't fit (the NAS can't support them properly, or devices are often off-site), files live on the MDM's own file service and devices keep only a local cache. The remote copy is the master; the device holds what the user has opened recently or pinned, and fetches the rest on demand.

**Remote storage, `mdm-files`:** a service in the `mdm` container that stores each user's files as content-defined chunks, kept once by hash, with file versions. Chunks live on a local volume, on a NAS mounted by the server (one service account, so the NAS only needs to be plain storage), or on an S3-compatible store on the NAS.

**Windows: Files On-Demand through the Cloud Files API**

The agent's user-session helper registers `mdm-files` as a Windows cloud sync provider using the Cloud Files API, the same Windows interface that OneDrive's Files On-Demand is built on. This doesn't use Microsoft's OneDrive service, which would need the internet; it gives the MDM's own storage the same experience:

- Every file appears in File Explorer as a placeholder with its real name, size and dates, and status icons: online-only, available locally, or always kept on this device.
- Opening an online-only file downloads it on the spot, with progress shown by Windows; apps see a normal file.
- "Always keep on this device" and "Free up space" are on the right-click menu; admins can pin folders by policy (for example Desktop and Documents on laptops).
- Documents, Desktop and Pictures are moved into the sync root (known-folder move), so apps save there as usual.
- Windows Search can still find files by name and properties, including online-only ones.
- **Offline Files is different:** Windows Offline Files works only with SMB shares, so it stays the offline cache for the SMB option and isn't used with `mdm-files`.

**Linux: the same model through FUSE**

The agent mounts the user's remote files as a folder (Rust `fuser`), backed by a local cache. Opened files download on demand, folders can be pinned for offline use, and file managers see ordinary files.

**The local cache:**

- Holds recently used files, pinned folders and any changes not yet uploaded.
- Its size comes from the storage budget (default share of the 80% rule, settable per group). When it fills, the least recently used files that are already safely uploaded are freed first; pinned files and unsynced changes are never freed.
- **Offline:** cached and pinned files keep working and edits queue for upload; online-only files show as unavailable until the server is reachable again. Laptops should therefore pin their working folders.

**Sync behaviour:**

- Only changed chunks travel, so editing part of a large file sends only that part; transfers resume after interruptions and follow the roaming, metered and user-pause rules.
- **Conflicts:** if a file changed in two places, both are kept, and the second gets a name like "Report (conflict from PC-12, 25 Nov).docx"; the user is notified.
- **Version history and recycle bin:** 30 days by default; users restore from the company portal or Explorer's version list, admins from the console.
- **Quotas and exclusions:** per-user quotas, exclude patterns for caches and temp files, bandwidth limits.
- **App settings:** selected application settings folders can sync at sign-in and sign-out; a full Windows roaming profile (including the registry hive) still needs an SMB share.
- **Security:** each user reaches only their own files, using the device certificate plus the user's token; optional per-user encryption at rest; restores and admin access are audited.

**Which to choose:** `mdm-files` is the most portable and easiest to secure, since it needs nothing from the NAS beyond disk space and reuses the MDM's certificates, roles, audit and storage controls. SMB with Offline Files stays the choice when full Windows roaming profiles are required.

**Roaming profile compared with cloud files:**

A roaming profile copies a user's whole Windows profile to and from a share at sign-in and sign-out; cloud files sync only the user's files, continuously.

|  | Roaming profile (SMB) | Cloud files (`mdm-files`) |
| --- | --- | --- |
| App and Windows settings in the registry (theme, wallpaper, app preferences, per-user drives and printers) | Yes | No |
| App data in AppData\\Roaming | Yes | Only selected folders, synced at sign-in and sign-out |
| AppData\\Local (for example Chrome's profile, caches) | No | No |
| User certificates and saved credentials | Yes | No; the MDM pushes certificates by policy |
| Documents, Desktop, Pictures | Yes, unless redirected | Yes |
| Other folders | Only inside the profile | Any folder chosen |
| When it syncs | Sign-in (download) and sign-out (upload) | Continuously, file by file |
| Large data | Slow sign-ins, everything copies | Files download only when opened |
| Offline | Cached copy, upload at next sign-out | Pinned and cached files work, edits queue |
| Same user on two PCs at once | The last sign-out overwrites the other | Changes merge; clashing edits kept as two copies |
| Version history and recycle bin | No | Yes, 30 days by default |
| Off-site | Needs the share reachable (or VPN) | Works over HTTPS, edge caches and the mesh |
| Mixed Windows versions | Profiles move badly between versions | No issue |
| Needs | SMB server or NAS | Only the MDM |

**Recommendation:**

- Use cloud files for user data in most cases.
- Let MDM policies set Wi-Fi, certificates, printers and app configuration, which makes every device consistent anyway; optionally sync a few app-settings folders at sign-in and sign-out.
- Use a roaming profile only where users move between shared PCs and need their full personal desktop and app settings to follow them, and pair it with folder redirection or cloud files so the profile stays small and sign-in stays fast.

**When the share isn't available:**

Users must still be able to sign in and work when the file server or network is down, without losing changes. Each platform keeps a local copy and syncs when the share returns.

| Situation | Windows | Linux |
| --- | --- | --- |
| Recommended setup | Folder redirection with Offline Files in always-offline mode: users always work on the local copy, which syncs in the background. Full roaming profiles only on each user's primary computers | Sync mode (default): a normal local home directory that the agent syncs to the share in both directions. Mount mode only for desktops on a reliable network |
| Share down at sign-in | The locally cached profile and offline folders are used; sign-in doesn't wait longer than a set time (default 30 seconds) | Sync mode: nothing changes for the user. Mount mode: the agent falls back to a local home and merges it back when the share returns |
| First sign-in with the share down | Normally Windows would use a temporary profile that is discarded at sign-out. The agent prevents this by creating the profile while the share is reachable at provisioning time; temporary profiles can be refused by policy | A local home is created and uploaded when the share comes back |
| Changes while offline | Kept in the local copy and uploaded automatically when the share returns | Same, by the agent's sync |
| Same file changed in two places | Conflicts appear in Windows Sync Center and as an agent notification; both versions are kept | The newer file wins and the other is kept as a conflict copy next to it |
| Share down at sign-out | Roaming profile upload is retried at the next sign-in or in the background; the local copy is kept, never deleted | Sync retries with the usual backoff |

**Making it visible:**

- Users get a native notification: "Working offline — your files will sync when the file server is back", and a notice if conflicts need a decision.
- The settings view shows last successful sync, pending changes and conflicts.
- The console lists users whose profiles or folders haven't synced for longer than a set time (default 3 days), with alerts and a webhook event.

**Safeguards:**

- The local cache is never deleted while it holds unsynced changes; it counts toward the storage budget, and the console warns before it gets full.
- Removing a profile with unsynced changes waits for a final sync, or needs an admin to confirm data loss.
- **Configurable per group:** recommended or full roaming mode, sync or mount mode on Linux, sign-in wait time, whether temporary profiles are allowed, conflict handling, and the unsynced-alert threshold.

**APIs:**

- `POST /api/v1/devices/{id}/profiles` — create a profile (user name, display name, groups, password mode, home folder settings)
- `GET`, `PATCH`, `DELETE /api/v1/devices/{id}/profiles/{profile}` — list, change (for example move the home folder to another share) and remove
- `GET`, `POST`, `PATCH /api/v1/file-shares` — manage share definitions
- Webhook events `device.profile_created`, `device.profile_removed`

**Control:** needs the `device.profiles` permission; creating admin-level profiles needs a second admin's approval; passwords are never stored after the one-time handover; every change is audited and appears in the device timeline.

## One-line enrollment scripts for Windows and Linux

The console's Enroll page gives admins a single command to paste into an elevated PowerShell window or a root shell. It installs the agent that fits the machine and enrolls it into the chosen device group, with no installer to copy around.

**In the console:**

1. The admin picks a device group, the enrollment method (token, or OIDC sign-in by the user) and the token's lifetime and use limit (default 1 hour, 1 use; up to 7 days and many uses for bulk rollouts).
2. The page detects the admin's own browser platform (User-Agent Client Hints, with the user-agent string as fallback) and opens the matching tab first: **Windows (PowerShell)** or **Linux (bash)**. The admin can switch tabs, since the target machine is often not the one in front of them.
3. On the Linux tab, the distribution is detected on the target machine by the script itself (a browser can't tell Ubuntu from Rocky). The tab shows which distributions and architectures are supported and lets the admin force a package type if needed.
4. A copy button puts the one-liner on the clipboard. The token is masked on screen, and the command is marked as a secret.
5. The same page has an Android tab with the enrollment QR, so all three platforms are enrolled from one place.

**What the commands look like:**

Linux (bash, as root or with sudo):

```bash
curl -fsSL http://mdm.lan/mdm/install.sh -o /tmp/mdm-install.sh && echo "<sha256>  /tmp/mdm-install.sh" | sha256sum -c - && sudo sh /tmp/mdm-install.sh --server https://mdm.lan --ca-sha256 <root-hash> --token <token>
```

Windows (PowerShell 5.1 or 7, run as administrator):

```powershell
$f="$env:TEMP\mdm-install.ps1"; iwr http://mdm.lan/mdm/install.ps1 -UseBasicParsing -OutFile $f; if((Get-FileHash $f -Algorithm SHA256).Hash -eq '<SHA256>'){ powershell -NoProfile -ExecutionPolicy Bypass -File $f -Server https://mdm.lan -CaSha256 <root-hash> -Token <token> } else { Write-Error 'MDM bootstrap hash mismatch' }
```

With OIDC enrollment, `--token` / `-Token` is replaced by `--oidc` / `-Oidc`: the agent then opens the browser (PKCE), or shows a device code on headless Linux.

**Trust without trust-on-first-use:**

- A new machine doesn't trust the MDM's CA yet. So the bootstrap script is fetched over plain HTTP on the LAN (or HTTPS when the server has a publicly or corporately trusted certificate), and its SHA-256 hash is written into the one-liner by the console the admin already trusts. A changed script fails the hash check and nothing runs.
- The bootstrap script for each agent release contains the SHA-256 of every agent package it can install. It is signed with the release key when built, and the console only offers hashes of scripts whose signature verified.
- The enrollment token and the root CA hash are passed only as arguments. The token is never in a URL, so it isn't in web server or proxy logs; the agent sends it only over TLS pinned to the root hash, exactly as an MDM-built installer would.
- When the server's certificate pinning mode is "system trust", the console offers HTTPS URLs and keeps the hash check.
- **Why not `curl --pinnedpubkey … | bash`:** pinning the server's TLS public key breaks every time ACME renews the certificate (every 90 days) or a cluster node answers with its own key, and a piped script runs before it can be checked. A hash of the script itself is stable for the whole agent release and is checked before anything runs.

**What the bootstrap script does:**

| Step | Linux (`/mdm/install.sh`, POSIX sh) | Windows (`/mdm/install.ps1`) |
| --- | --- | --- |
| Check privileges | Must run as root | Must run elevated; otherwise stops with a clear message |
| Detect the platform | `/etc/os-release` (`ID`, `ID_LIKE`, `VERSION_ID`), `uname -m` (x86\_64, aarch64, i686; on Debian-family systems `dpkg --print-architecture`), init system (systemd required), package manager | Edition, build, architecture (x64, arm64, x86; the OS's, also from a 32-bit PowerShell), PowerShell version, TPM presence |
| Pick the package | Debian, Ubuntu and derivatives → .deb with `apt`; RHEL, Rocky, AlmaLinux, Fedora, Oracle Linux → .rpm with `dnf`; openSUSE and SLES → .rpm with `zypper`, from the MDM's mirror repo when enabled; the headless `mdm-agent` package everywhere, plus the desktop add-on `mdm-agent-desktop` (tray, status window) only where a graphical desktop is found (`--desktop yes|no` overrides); any other systemd distribution → static agent binary with a systemd unit (no desktop UI); no systemd → stops and names the supported list | MSI for the architecture (includes the WinUI 3 portal) |
| Download | Package by hash from the content store (server or edge), verified against the hash in the script | Same, plus the MSI's Authenticode signature checked before install |
| Install | Local package install; desktop UI packages added for the desktops present; MDM mirror added as a package source when the mirror is enabled | `msiexec /qn` with logging |
| Enroll | `mdm-agent enroll --server … --ca-sha256 … --token …` (or `--oidc`) | `mdm-agent.exe enroll …` |
| Report | Prints the device ID, group and status, then exits non-zero on any failure with the reason; a log is kept under `/var/log/mdm/enroll.log` | Same, log under `%ProgramData%\MDM\enroll.log` |

- **Idempotent and repairing:** running the command again on an enrolled machine never enrolls it twice: it reports its status and repairs a broken install (missing service, damaged binary, wrong version) in place. `--reenroll` re-enrolls into the existing device record, as in Expired certificates and reconnecting.
- **Offline-friendly:** the script uses only tools present on a minimal install (`curl` or `wget` on Linux, built-in cmdlets on Windows) and never reaches the internet.
- **Mass rollout:** the same command works from Ansible, SSH loops, Intune or Group Policy startup scripts, and remote PowerShell, with a multi-use token scoped to one group.

**Server side:**

- **Readable, fixed URLs:** the scripts are always at `/mdm/install.sh` and `/mdm/install.ps1`, the same file for every tenant and group; tenant, group and token come only from the arguments. These paths serve the current release. Versioned copies stay at `/mdm/v1/install.sh` and `/mdm/v1/install.ps1` (and so on) for every supported agent release, for automation that must not change, following Versioned APIs and backward compatibility.
- After a server upgrade, an old copied command fails its hash check with "bootstrap hash mismatch, get a new command from the console" rather than running a script it didn't expect.
- The console builds the one-liner through `POST /api/v1/enrollment/one-liners` (device group, method, platform, token lifetime and uses), which creates the token and returns both commands. It needs the `enrollment.create` permission and is audited.
- Each token use records the platform and distribution the script detected (stored in `devices.enrollment_detected`), so the console shows which machines enrolled with which command.

## Network boot installs and recovery (PXE)

A PC with no OS, a wiped disk or a broken install boots from the network and comes back as a managed device: the OS installs unattended, the agent installs and enrolls, and the device's policy brings back its settings, accounts and apps. The boot menu is netboot.xyz, either the official release preconfigured by the MDM or a customised build made on staging.

**What it covers:**

- **Known device, reinstall approved:** reinstalls the OS and recovers the device to its last known state: same device group, name, policy revision, required apps and accounts (see Replace device).
- **New hardware registered in advance** (serial, SMBIOS UUID or MAC entered or imported by CSV, with a boot profile): installs with no one at the keyboard.
- **Unknown hardware:** boots a small menu that asks for an enrolment code, or shows a pairing code that an admin approves in the console while picking the boot profile and device group.
- **Everything else** boots from its local disk. A MAC address alone never wipes a disk.

### Boot chain

1. The firmware asks DHCP for a boot file. Either the site's DHCP gives options 66/67 (next server = the MDM, file = the netboot.xyz loader) or `mdm-netboot` answers as a **proxyDHCP** (UDP 67 and 4011): it only adds the boot file to PXE clients' offers and never hands out addresses, so it can sit beside any DHCP server.
2. TFTP sends the netboot.xyz loader that fits the firmware: `netboot.xyz.kpxe` (BIOS), `netboot.xyz.efi` (UEFI x64), `netboot.xyz-snp.efi` (UEFI with a broken NIC driver), arm64 variants later. Loaders are content-store blobs pinned by SHA-256.
3. The loader's embedded script sees that it came from a TFTP server and loads `local-vars.ipxe`, `MAC-<hex>.ipxe` and `menu.ipxe` from it, before ever trying boot.netboot.xyz. `mdm-netboot` generates these files: `local-vars.ipxe` sets `live_endpoint` to the MDM's content path and `boot_timeout`; `menu.ipxe` chains to the MDM's own menu over HTTP with the machine's facts:
   `chain http://<mdm>/boot/v1/menu.ipxe?mac=${mac:hexhyp}&uuid=${uuid}&serial=${serial:uristring}&asset=${asset:uristring}&manufacturer=${manufacturer:uristring}&product=${product:uristring}&platform=${platform}&arch=${buildarch}`
4. `mdm-device` (`/boot/v1`) matches the machine to a boot host (SMBIOS UUID first, then a meaningful serial, then MAC) and returns an iPXE script for one of the cases below.

**Two ways to run netboot.xyz:**

| | Preconfigured (default) | Customised build |
| --- | --- | --- |
| Loader | Official release binaries, unchanged, imported by hash (staging fetches them with netboot.xyz's published SHA-256 list) | Built on staging from the netboot.xyz repo with `user_overrides.yml`: `boot_domain` = the MDM, the MDM's root CA added to iPXE's trusted certificates, upstream entries off or pointed at `mdm-mirror`, `live_endpoint` = MDM content |
| Menu transport | TFTP for the first files, then plain HTTP on the LAN | HTTPS pinned to the MDM root (current + next CA, rebuilt when the root rolls) |
| Enrolment code at boot | Sent with iPXE `params` (HTTP POST) when the loader supports it; otherwise only pairing | POST over HTTPS |
| Admin sign-in at boot | Not offered (a password must never cross plain HTTP): use pairing | Local console account, password + TOTP, over HTTPS |
| netboot.xyz's own menu (live CDs, tools) | "Tools" entry, only when the site allows internet (`netboot.upstream_menu`) | Same, or local copies from the mirror |

**Secure Boot:** iPXE and wimboot are not signed for Secure Boot. Until a signed path exists, PXE installs need Secure Boot off during the install (the profile can turn it back on through firmware tools where the vendor allows). Later: a signed chain where proxyDHCP hands the distribution's signed shim and GRUB (Linux) or Microsoft's `bootmgfw.efi` with a BCD (Windows, WDS style) instead of iPXE, with the same `/boot/v1` decisions behind it.

### What the MDM menu decides

| Machine | Default (after a countdown, 10 s) | Other entries |
| --- | --- | --- |
| Known device with an armed reinstall (admin chose **Reinstall** on the device page; single use, expires in 24 h by default) | Install with the device's boot profile, then recover | Local disk, cancel |
| Registered hardware with a boot profile, no device yet | Install | Local disk |
| Known device, nothing armed | Local disk | Request reinstall (pairing, marked as a reinstall), tools |
| Unknown hardware | Local disk after 60 s | Pairing, enrolment code, admin sign-in (customised build), tools |

- **Pairing:** the menu shows a six-digit pairing number plus the machine's model, serial and MAC, and polls `/boot/v1/pair/{id}` every few seconds. The console lists waiting machines; an admin with `boot.approve` checks the number and facts, picks a boot profile (which names the device group), optionally sets the host name, and approves. The menu then continues with the install. The pairing number is not a secret: it only helps the admin pick the right row.
- **Enrolment code:** made in the console for one boot profile (default 1 hour, 1 use; up to 7 days and many uses for a rollout room), shown as `XXXX-XXXX-XX` (base32, 50 bits, rate-limited). Typed at the menu and sent in a POST body, never in a URL.
- **Admin sign-in:** customised build only; the account must hold `boot.approve`; the menu lists that admin's boot profiles.

### Boot images and profiles

- **Boot images** are vendor installation media uploaded once to the content store: Ubuntu live-server, Debian netinst/DVD, Rocky/Alma/RHEL DVD, Windows 10/11 and Server ISOs. The server indexes the ISO (ISO 9660 with Rock Ridge and Joliet; UDF for Windows media) and serves single files from it at `/boot/v1/images/{image}/{path}`, with byte ranges, so the kernel, initrd, `boot.wim` and the package tree come straight from the one ISO by hash. Admins can also upload kernel/initrd pairs for other installers.
- A **boot profile** (`boot_profile@1`, JSON validated against a schema, versioned like a setting type) holds: OS family and image, device group to enroll into, locale, keyboard and time zone, disk layout (wipe the first disk; Linux LVM; encryption is left to the agent's policy so its key is escrowed), host name rule (`{serial}`, `{prefix}-{n}`, or given at pairing), local accounts, and an optional install timeout.
- **Apps and settings** are not part of the profile: they come from the device group's policy once the agent enrolls (`desktop.applications@1` and every other setting type), so a PXE install and a one-liner enrollment end in the same state.
- **Local accounts:** the profile lists accounts (name, full name, administrator or standard). No password ever goes into an answer file. The administrator account is created locked (Linux) or with no password and network logon refused for blank passwords (Windows default), and the credential vault rotation sets its password, escrowed first, right after enrollment. Standard accounts must set a password at first sign-in. A later setting type, `desktop.local_users@1`, keeps accounts in place after install (create, groups, disable, remove) under the usual undo rules; its spec needs approval.

### Answer files per OS

| OS | Boot | Answer file | Agent and enrollment |
| --- | --- | --- | --- |
| Ubuntu 22.04 / 24.04 | `casper/vmlinuz` + `casper/initrd` from the ISO, `url=` the ISO, `autoinstall ds=nocloud-net;s=http://<mdm>/boot/v1/s/{session}/` | Subiquity autoinstall (`user-data`, `meta-data`); progress through its `reporting` webhook to `/boot/v1/s/{session}/events` | `late-commands` copy the hash-checked `install.sh`, the agent package and a root-only token file into the target and enable a one-shot first-boot unit that runs the one-liner's install script, then deletes the token |
| Rocky / Alma / RHEL 8–10 | `images/pxeboot/vmlinuz` + `initrd.img`, `inst.repo=` the ISO tree served by the MDM, `inst.ks=…/ks.cfg` | Kickstart | `%post` writes the same first-boot unit and token file |
| Debian 12 / 13 | netboot kernel/initrd from the image | Preseed | `late_command`, same first-boot unit |
| Windows 10 / 11 / Server | `wimboot` with `bootmgr`, `BCD`, `boot.sdi` and `boot.wim` from the ISO; wimboot injects `winpeshl.ini` and `mdm-agent.exe` into the WinPE RAM disk | Generated `unattend.xml` (specialize and OOBE passes: computer name, locale, OOBE skipped, accounts) | `mdm-agent.exe pe-install` in WinPE partitions the disk (GPT: EFI, MSR, Windows; MBR on BIOS), downloads `install.wim`/`install.esd` by hash from the ISO over HTTP, applies the edition with DISM, runs `bcdboot`, stages the MSI, the unattend file and a token file, and writes `SetupComplete.cmd`, which installs the MSI and enrolls. No SMB share and no Windows server needed |

- The first boot enrolls with a **single-use enrollment token** made for the session: scoped to the profile's device group, expiring with the session, limited to the platform, and bound to the session's hardware (the enrolling device must report the same serial). For a recovery it also names the device it replaces (`replaces_device_id`), so the new record takes over the old one's host name and group, links to it, and the old record is retired with its certificates revoked.
- Enrollment then runs exactly like the one-liner: pinned TLS to the root hash, device-made key, certificate, policy sync. The install is finished when the first compliance report comes in.

### Recovering a known device

"Last known state" is what the MDM holds for the device, not a disk image:

- **Restored:** device group and therefore the policy revision, host name, required apps (reinstalled by the agent from the content store), local accounts from the profile and from `desktop.local_users@1`, Wi-Fi and 802.1X profiles, certificates (newly issued), BitLocker or LUKS enabled again by policy with a new escrowed key. Optionally the available apps the old install had (from its inventory history), as in Replace device.
- **New:** keys, device certificate, offline unlock secret and the rotated admin password; the old record's vault history and recovery keys stay viewable for at least 90 days for the old disk.
- **Not restored:** user files and app data, which belong to file sync (phase 12) or the site's backup tool. The console says so before an admin arms a reinstall.
- **Timeline:** the device's history shows "reinstalled over the network" with who approved it, the boot profile and image hash.
- First step: a reinstall creates a new device record linked to the old one (the re-enrollment path already retires the old record by serial). Once Replace device keeps one record across hardware changes, reinstall uses the same mechanism and the record stays the same.

### Progress, audit and RBAC

- **Sessions:** each install is a `boot_sessions` row: host, profile, image, kind (`install` or `recover`), state (`menu`, `approved`, `installing`, `first_boot`, `enrolled`, `compliant`, `failed`, `expired`, `cancelled`) and an insert-only event list from the installers. The console shows waiting machines, running installs and failures with the installer's last message.
- **Permissions:** `boot.read` (Read-only, Auditor), `boot.manage` for images, profiles, registered hardware and enrolment codes (Owner, Admin), `boot.approve` for pairing approvals and reinstalls, which wipe disks (Owner, Admin, Helpdesk). Optional second-admin approval for reinstalls of devices in chosen groups.
- **Audit:** `boot.profile.*`, `boot.host.*`, `boot.pairing.approved`, `boot.reinstall.armed`, `boot.session.started|finished|failed`, `boot.code.created|used`; webhook events `boot.session.*`.

### Security

- PXE, TFTP and the first HTTP steps are unauthenticated and can be watched or spoofed on the LAN. So everything served at boot is either public installation media and loaders (checked by hash where the client can) or tied to a session that an admin decision created.
- **No disk is wiped without an admin decision:** an armed reinstall, registered hardware, a pairing approval or a valid enrolment code. A known device's default is always its local disk.
- **Session URLs** carry a 128-bit session ID, accepted only from the client address that booted, only while the session is open (4 h by default), and only a few times. They carry no enrollment token: the answer file holds a separate single-use token, bound to the session's hardware and group, that the agent sends only over TLS pinned to the root hash. Someone on the LAN who reads the answer file can at most race to enroll one machine into that group while the session is open, and the console shows the hardware that used it. Sites that need more use the customised build (HTTPS from the first menu on) or register hardware in advance.
- **No passwords in answer files**; enrolment codes and admin sign-ins travel only in POST bodies, and admin sign-ins only over HTTPS.
- **Rate limits** on pairing and code attempts per client address; codes lock after 5 wrong tries per boot.
- Boot traffic is read-only for the TFTP server; `mdm-netboot` binds UDP 67/69/4011 with `CAP_NET_BIND_SERVICE` only and never writes to the database except through `mdm-device`.

### Server side

- **`mdm-netboot`** (new service in the `mdm` image, server and edge roles): TFTP (RFC 1350 with blksize, tsize and windowsize options) for loaders and the generated iPXE files, optional proxyDHCP. Edge caches run it per site, with boot images from their content cache. Interim: the listeners run inside `mdm-device` when `MDM_NETBOOT_TFTP_LISTEN` is set.
- **`/boot/v1`** on `mdm-device` (device-facing, versioned like `/device/v1`): `menu.ipxe`, `pair`, `code`, `signin`, `s/{session}/…` (answer files, events, `boot.ipxe`), `images/{image}/{path}`.
- **`/api/v1/boot`** on `mdm-api`: `images`, `profiles`, `hosts` (registered and seen hardware, CSV import), `pairings` (list, approve, reject), `codes`, `sessions`, and `POST /api/v1/devices/{id}/reinstall` (arm, with profile and expiry) / `DELETE` (disarm).
- **Tenancy:** boot requests carry no credential, so each `mdm-netboot` listener and `/boot/v1` address belongs to one tenant (`MDM_NETBOOT_TENANT`, default the only tenant). Providers with several tenants on one network give each its own boot address or VLAN.
- **Tables:** `boot_images`, `boot_profiles` (+ immutable versions), `boot_hosts`, `boot_pairings`, `boot_codes`, `boot_sessions`, `boot_session_events`; `enrollment_tokens` gains `boot_session_id`, `bound_serial` and `replaces_device_id`.
- **Compatibility:** all of this is additive. Agents of every supported version enroll with the token the session makes, because the token check happens on the server; nothing changes for devices that never network-boot, and compliance of older agents is untouched.
- **Offline:** loaders, images and answer files all come from the MDM; nothing at boot needs the internet unless the site turns on netboot.xyz's upstream menu.
- **Keys:** no new key type. Session IDs and enrolment codes are stored hashed (`s1$`). The customised build pins the MDM's root CA set, so a root rollover rebuilds the loader with current + next before the switch (phase 9 rotation drill).


**Processor architectures** (owner, 2 Dec 2026; branch `feature/netboot-arch`): a boot image records its architecture (`boot_images.arch`: `x86_64`, `aarch64`, `i686`; read from the ISO's `EFI/BOOT` loaders, x64 winning over a bundled 32-bit loader, or Debian's `install.amd|386|a64` path; admins can set or correct it). Machines report theirs at the menu: `${buildarch}` on UEFI, and on BIOS a `cpuid --ext 29` check because BIOS always runs the 32-bit loader. An image fits a machine of its own architecture, and a 32-bit image also fits a 64-bit BIOS machine; unknown on either side fits (images from before, hardware registered in advance). The console offers only fitting profiles when approving a pairing or arming a reinstall, and the API refuses the rest there and on host updates; the boot menu explains a mismatch instead of installing. Windows PE gets the agent from `msi-<arch>` and the answer file's `processorArchitecture` follows the image; Windows on Arm64 is refused until a wimboot for Arm64 is available. DHCP picks the loader by option 93 (BIOS `netboot.xyz.kpxe`, x64 UEFI `netboot.xyz.efi`, Arm64 UEFI `netboot.xyz-arm64.efi`; 32-bit UEFI has no netboot.xyz loader).

## Branding images

Requested by the owner on 2 Dec 2026, built on branch `feature/branding-images`. Admins put the organization's look on devices: wallpapers, lock screens, a Windows screensaver, the Windows "About" logo and a Linux boot logo. Each image is either uploaded or created in the console.

**Settings.** Two new setting types, so older agents report them `unsupported` (compliant, rule 5):

| Setting | Platforms | Parts |
| --- | --- | --- |
| `desktop.branding@1` | Windows, Linux | `wallpaper` (image, placement), `lock_screen`, `screensaver` (Windows: image, idle minutes, password on resume), `boot_logo` (Linux Plymouth: logo, background colour), `about` (Windows OEM information: BMP logo, organization, support website, phone, hours), `prevent_changes` |
| `android.branding@1` | Android | `home_screen`, `lock_screen` (the home image is used for both when it is left out), `prevent_changes` (`DISALLOW_SET_WALLPAPER`, AMAPI `setWallpaperDisabled`) |

An image is `{sha256, size, name}` in the content store. The agents cache every object under an `image` or `logo` key (`agent/mdm-agent/src/content.rs`), check the format by its first bytes (PNG, JPEG, BMP) and copy it to a folder every user can read (`C:\Windows\Web\MyDM`, `/usr/share/mydm/branding`). Publishing refuses an image the tenant's content store doesn't hold.

**How each platform does it.**

- **Windows:** wallpaper through the Desktop Wallpaper user policy in the local `Registry.pol` for all users (every edition; `NoChangingWallPaper` when locked); lock screen: the Enterprise/Education policy `LockScreenImage` (with `NoChangingLockScreen` on those editions) for the whole device, and on every edition the user's own lock screen, set by the tray running as the user (`ui/mdm-tray/src/lockscreen.rs`, WinRT `LockScreen.SetImageFileAsync`) from `lockscreen.<ext>`, put back when changed and restored to the user's earlier picture when the setting goes. Found on the Windows 11 Pro lab VM (2 Dec 2026): the Personalization CSP's registry values give a black lock screen outside a real MDM enrollment, and its WMI bridge answers status 7 on Pro; `NoChangingLockScreen` also stops the tray, so it is set only on Enterprise and Education. The first screen after a restart, before anyone signs in, shows the organization's picture only on Enterprise and Education; screensaver: the tray program copied as `MyDM.scr` beside `screensaver.<ext>`, chosen by the screensaver user policies (`SCRNSAVE.EXE`, `ScreenSaveTimeOut`, `ScreenSaverIsSecure`); `MyDM.scr` decodes the image with WIC and fills every monitor. "About": `HKLM\…\OEMInformation`. Every value records what it replaced and comes back when the setting is dropped. User policy reaches signed-in users at their next sign-in or policy refresh.
- **Linux:** a system dconf database `60-mydm-branding` for GNOME, Cinnamon and MATE (locks when `prevent_changes`), the LightDM GTK greeter background, KDE's lock screen (`/etc/xdg/kscreenlockerrc`, only when nobody else wrote it). Recent GNOME shows a blurred wallpaper on its lock screen; GDM's own background needs a rebuilt gresource and is left alone. KDE's desktop wallpaper is per user and not set yet.
- **Android:** `WallpaperManager.setBitmap` for the home and lock screen (images kept in the app's files, so a changed wallpaper comes back offline); the wallpaper id Android returns tells when the user changed it. Device owner blocks the picker; the device owner may still set it under the restriction.

**Boot screens (assessed 2 Dec 2026).**

- **Linux: done.** A Plymouth script theme `mydm` (logo in the middle of a plain background, the LUKS password prompt and boot messages under it, text in black or white to suit the background) chosen in `/etc/plymouth/plymouthd.conf` and, on Debian and Ubuntu, as the `default.plymouth` alternative (their initramfs hook reads only that), then the initramfs is rebuilt (`update-initramfs -u` or `dracut -f`). A graphical theme needs Plymouth's script and label plugins and, on Debian/Ubuntu, fontconfig: without fontconfig the hook fails and with it every later initramfs build, kernel updates included (found on the Ubuntu 24.04 server VM, 2 Dec 2026). So the agent checks these first and leaves Plymouth alone with a note where they are missing (servers and cloud images; `plymouth-themes` brings them), and if a rebuild still fails it puts the previous theme back, rebuilds, reports failed and doesn't try that logo again. It shows only where the kernel command line has `splash` and no serial console (`console=ttyS0`, as cloud images have, makes Plymouth draw text), and where the initramfs has a display driver early (UEFI machines with simpledrm; a BIOS VM shows text until the graphics driver loads); the agent reports the first two and never edits the boot loader. Seen on the Ubuntu 24.04 lab VM with `plymouth-themes` (2 Dec 2026): theme in the initramfs, the logo on its background with the disk password prompt (`docs/images/linux-branding-plymouth.png`); the agent does not edit the boot loader. Removing the setting puts `plymouthd.conf` back and rebuilds again.
- **Windows: not possible from an MDM.** The boot logo is the firmware's (UEFI BGRT); Windows only shows it. Replacing it means a firmware update from the PC maker or editing signed boot files (`bootres.dll`), which breaks Secure Boot. Sites that want their logo there order it from the OEM. The agent reports this as a note, not a failure. The closest place it can put the logo is "About" (OEM information).
- **Android: not possible for a device owner.** The boot animation is in the read-only system or OEM partition; only the device maker (or a custom ROM) can change it. Documented in `docs/ANDROID-MANAGEMENT.md`.

**Images in the console.** Every image field (`x-editor: "image"`, size and formats in `x-image`) offers **Upload image** (converted in the browser when the format or size doesn't suit: a BMP for the About logo, logos fitted into their box) or **Create a branded image**: original artwork drawn from code (`console/src/brandImage.ts`): by default broad green rolling hills under a blue sky with soft clouds (other palettes: Dawn, Meadow, Dusk, Slate, and one made from the console's accent colour), drawn from a seed (**Other hills** draws another), with the organization's name (and an optional second line) in the middle; logos are the name as text, or initials on a rounded tile for square ones. **Start from an industry** (owner, 2 Dec 2026): eleven presets in the same style (`INDUSTRIES` in `brandImage.ts`: General, Healthcare, Education, Finance, Retail, Manufacturing, Logistics, Hospitality, Government, Technology, Transport), each a palette and a generic line-art symbol (`drawMotif`) above the name and, on wallpapers, the same symbol large and faint in the sky (`overlay`), beside it in wide logos and on the tile of square ones; no trademarks or protected emblems (healthcare uses a pulse line, not a cross). Uploads go to `POST /api/v1/content/images` (`policy.edit`: images only, by their first bytes, at most 50 MB), previews come from `GET /api/v1/content/images/{sha256}` (`policy.view`, served only when the blob is an image, `nosniff`).

## Device users

The people who use managed devices, kept apart from console accounts (owner, 30 Nov 2026: "one end user owns one or more devices"; "devices should be enrolled without a user, but later assigned and the user created"). Built on on main since 30 Nov 2026, from `feature/device-users`.

- **Enrollment never names a user.** Devices enroll with an enrollment token as before; an admin creates the user later (one by one, or a CSV import the console parses and sends as JSON) and assigns devices. No device API, contract or agent change, so agents of every version are unaffected (AGENTS.md §2 rule 5).
- **Model:** table `end_users` (username unique per tenant regardless of case, display name, email, department, employee ID, notes, `source` `local` for now; `ldap` and `oidc` when those syncs land, then the OIDC enrollment below can fill it too) and `devices.primary_user_id`. One user, many devices; a device has at most one primary user. Shared devices keep no primary user.
- **Re-enrollment:** a record that replaces an older one of the same hardware (same platform and serial, or a network reinstall) keeps the older record's user, audited as `device.assign_user` by the new device.
- **Delete:** the user's devices stay enrolled and become unassigned. Disabling keeps the assignments and hides the user from pickers.
- **API:** `GET|POST /api/v1/end-users` (search `q`, `hide_disabled`, cursor paging, `device_count` per user), `GET|PATCH|DELETE /api/v1/end-users/{id}`, `POST /api/v1/end-users/import` (`{"users": [...]}`, at most 5000; existing usernames left unchanged, invalid rows reported, one audit entry), `PATCH /api/v1/devices/{id}` `{"primary_user_id": <id>|null}`, `GET /api/v1/devices?primary_user_id=&unassigned=true`; the device search `q` also matches the user's username, name and email.
- **RBAC:** `user.view` (every built-in role) and `user.manage` (Owner, Admin, Helpdesk); assigning a device needs `device.command` (the route) and `user.manage`. Audited: `end_user.create|update|delete|import`, `device.assign_user|unassign_user`. Callers scoped to device groups see the user list (users aren't in groups) but devices only through their groups; `device_count` counts all of a user's devices.
- **Later:** targeting policies, apps and store visibility at a user's devices (the "device groups + primary user's groups" merge in the OIDC section) needs per-device manifests or user groups in the group manifest merge, so it gets its own spec; LDAP/SCIM sync; showing the user on the device (tray, Android status screen).

## User sign-in on enrolled devices and kiosk hardening

Branch `feature/user-signin`. **Decided by the owner, 1 Dec 2026:** the sign-in screen route (credential provider on Windows, PAM module on Linux), not an enrolment-user desktop; "ensure that the apps are installed fully during first login with all hardening"; "deploy this only if no user account provisioned". So:

- **Only until the first account exists.** The MyDM sign-in is offered only while it hasn't provisioned an account on the device (the agent's `signin-accounts.json` is empty). Accounts that were there before (an image's setup account, the vault-managed admin account, a kiosk account) don't stop it, so a freshly imaged or cloud-image device still offers it. Once the first person's account exists, the Windows tile disappears and the PAM module steps aside; that person (and anyone else) signs in with the normal Windows or Linux sign-in, and the local password is the device's own from then on (no sync). An admin can offer it again by removing the account (`remove_on_unassign`) or with a new device.
- **Fully set up before the first sign-in completes.** After the server accepts the person, the agent runs a full round and waits until every setting of the held policy is applied and every required app (`desktop.applications@1`, kiosk apps) is installed, showing progress on the sign-in screen ("Setting up your device: 3 of 7 apps"). Only then does it create the account and let the person in. If something fails it says which setting, retries, and lets the person in only once the device is compliant (or an admin's offline unlock code allows it).

 Owner's asks, 1 Dec 2026: "login using enrolment user, which prompts user for user id and password which then provisions an account to the device"; "the enrolment desktop must be fully hardened"; "preconfigured kiosk hardening templates"; "an autologin variant of the template for kiosk operation".

A device enrolls without a user as today (see Device users). When its policy turns on user sign-in, the first person to use it signs in with their **MyDM user ID and password**. The server checks them, makes that person the device's primary user, and the agent creates a matching local account. Nothing before that point gives the person a desktop, a shell or a browser.

### Where the person signs in

| Platform | Sign-in surface (proposed) | Why it is hardened |
| --- | --- | --- |
| Windows | A MyDM **credential provider** on the Windows sign-in screen ("Sign in with your work account"), beside Windows' own password tile | It runs on Winlogon's secure desktop before any user session exists: there is no Explorer, Task Manager, browser, Run box or file dialog to escape to. Ctrl+Alt+Del, the Ease of Access button and the power menu are Windows' own and keep their usual protections (the template removes Ease of Access tools that open other programs) |
| Linux (GDM, LightDM, SDDM, text console) | A PAM module `pam_mydm` in the `auth` stack of the display manager and `login` only (never `sshd`) | The greeter is the only thing on screen; no session starts until the account exists and the password checked out |
| Linux headless | `mdm-agent user-signin` on the local console (root only) | No network service is opened for it |
| Android (fully managed) | A sign-in screen in the agent's provisioning flow, shown in lock task mode before setup finishes | The launcher, notifications, status bar and Settings are out of reach until it completes. Android has no local accounts: the device is assigned to the person and their name shows on the status screen |

**Alternative (Windows and Linux): a hardened "enrolment user" session.** The device signs in automatically as a local account `mydm-enrol` whose only program is a full-screen MyDM sign-in app (Windows: the account's shell is the app, Assigned Access on Enterprise and Education; Linux: the `cage` Wayland kiosk compositor). Hardening: no Explorer or desktop, Task Manager, Run, command prompt, PowerShell, registry editor, Control Panel and Settings blocked for that account, Ctrl+Alt+Del options and fast user switching hidden, removable storage refused, Edge and other browsers blocked by AppLocker (Windows) or simply absent from the session (Linux), Ease of Access shortcuts off, VT switching off. After the person signs in, auto-logon is turned off, the session signs out and Windows or the greeter shows the new account. This is closest to the wording "enrolment user" but has more ways out to close (any program the shell app can open, any Windows key shortcut, any accessibility tool), and on Windows Pro the account shell replacement and AppLocker are weaker than on Enterprise. The credential provider and PAM module avoid a session altogether, so they are the proposal; the kiosk machinery below is still built and also serves this alternative if the owner prefers it.

### Passwords

- **Device users get a MyDM password.** `end_users` gains `password_hash` (Argon2id `a2id$`, the same scheme as local console accounts), `password_set_at`, `must_change`, `failed_attempts`, `locked_until`. An admin sets a first password in the console (typed, or generated and shown once) or the CSV import generates them; it is always a one-time password the person must change at their first sign-in. Disabled users can't sign in.
- **What the device does with it** (proposed: "sync at online sign-in"): the person types their MyDM ID and password on the device. The agent sends them over the device's pinned mTLS channel to `POST /device/v1/user-signin`; the server checks them (rate limited per user and per device, lockout after `user_signin.max_failures`, audited) and, if `must_change`, asks for a new password, which the device collects and sends in the same exchange. On success the agent creates the local account and sets its password to the one the person just typed, through the OS (`Sys::run_input`, never a command-line argument, never logged or stored by the agent). The server never sends a password to a device; the device only ever holds the one the person typed.
- **Later sign-ins** (superseded by the owner's decision above: after the first account the OS's own sign-in is used and the passwords are not kept in step): while the server is reachable, each sign-in through the credential provider or PAM module checks the MyDM password first and, if the person changed it elsewhere, updates the local password; while it isn't, Windows or Linux check the local password as usual, so devices keep working offline. A password change on the device (Ctrl+Alt+Del, `passwd`) goes to the server through the same endpoint (old and new password) so both stay the same.
- **Other choices the owner may prefer:** (b) check the MyDM password once, then the local password lives on its own (simpler, no sync, but two passwords drift apart); (c) the admin hands out a one-time sign-in code instead of a password and the person picks a device-only password at first sign-in (the server never learns any password the person keeps, but nothing is shared between devices).

### Accounts and policy

- New setting type `desktop.user_signin@1` (Windows and Linux; `android.user_signin@1` for Android): `enabled`, `who` (`assigned_only`: only the device's assigned primary user, or anyone when unassigned and they become primary; `any_user`: any enabled MyDM user may sign in and gets an account, for shared PCs; the first one becomes primary only if none is set), `account_type` (`standard` default, or `administrator`; temporary admin rights stay the way to elevate a standard user), `username_format` (`username`, or `username` with a prefix), `remove_on_unassign` (`never`, `disable`, `remove_keep_profile`, `remove`).
- Account names come from the MyDM username, checked against the OS's rules; names of built-in, system, service or vault-managed accounts and of existing accounts the agent didn't create are refused (the agent never takes over an account it didn't make).
- Older agents report the new setting types `unsupported` (compliant), and devices without them behave exactly as today (AGENTS.md §2 rule 5). The device API endpoint is new and additive; older servers answer `404` and the agent then shows "sign-in isn't available, ask your administrator" and offers only Windows' or the greeter's own sign-in.

### Kiosk hardening and templates

- **One app or several** (owner, 1 Dec 2026): every kiosk setting has `mode` `single_app` (the app fills the screen and is restarted if it closes) or `multi_app` (a locked-down launcher shows only the listed apps). Windows: single-app is Assigned Access (Store app) or the app as the account's shell (desktop program); multi-app is an Assigned Access multi-app configuration with a restricted Start menu and taskbar, and on editions without it the MyDM launcher as the shell with AppLocker allowing only the listed programs. Linux: single-app runs the app alone in `cage`; multi-app runs the MyDM launcher in `cage`, which starts only the listed `.desktop` entries. Android: `android.kiosk@1` already takes one app or several (lock task with the MyDM launcher). **Apps are preconfigured in the profile** (owner, 1 Dec 2026): the kiosk setting itself lists each app with its package from the app catalog (content store, by SHA-256) and how to start it, and the agent installs the packages before it switches the device to kiosk mode; nobody picks or adds apps on the device. Built-in programs (Edge in kiosk mode, Chromium, a Store app by its family name) can be listed without a package. A device whose apps failed to install stays out of kiosk mode and reports the setting `failed` with the reason.
- New setting types: `windows.kiosk@1` (kiosk account, `mode`, the app or apps it runs; restrictions: Task Manager, Run, command prompt, PowerShell, registry editor, Control Panel and Settings, Ctrl+Alt+Del options, fast user switching, removable storage, Windows key shortcuts, notifications and toasts, Ease of Access tools, Edge; `autologon`) and `linux.kiosk@1` (kiosk account, `mode`, the app or apps, `cage` as the session, restrictions: VT switching, other sessions in the greeter, removable media, `sudo`; `autologon`). Each restriction is undone when the setting is dropped.
- **Auto-logon:** the kiosk account gets a random password made on the device and escrowed in the credential vault first (the vault's escrow-first rule, account name under `kiosk:` in the vault), stored for Windows auto-logon as the LSA secret `DefaultPassword` (never in plain text in the registry) or, on Linux, as the display manager's auto-login for that account (no password needed). Rotated like other vault accounts. *As built (2 Dec 2026, owner's security review):* Windows uses Assigned Access's own `AutoLogonAccount`, which Windows creates and signs in, so no kiosk password exists at all; the Linux kiosk account has no password and is signed in by GDM or LightDM. Nothing kiosk-related is in the vault.
- **Offline exit** (owner, 1 Dec 2026: "allow an offline way to exit from the kiosk"): the same `unlock@1` codes as Android kiosks, action `exit_kiosk`, from the console's offline unlock page. Windows: an **Admin unlock** tile on the sign-in screen (third COM class in `mdm-credprov.dll`, never a credential) shows the device ID and a challenge and takes the code. Linux: the **MyDM unlock console** on tty6 (Ctrl+Alt+F6; `mdm-agent kiosk-unlock` under `mydm-kiosk-unlock.service`; `cage -s` may switch only there because logind starts no other login prompts). A right code pauses the kiosk for `offline_exit_minutes` (default 30, 0 = off): Assigned Access, automatic sign-in and the cage session are taken off from the held policy at once, and come back by themselves afterwards. Challenges last 15 minutes and are spent on every try; five wrong codes lock the prompt (1 minute, doubling to an hour), counted on disk (`kiosk-unlock.json`).
- **Templates** (`schema/templates/`): `windows-kiosk-hardened` and `windows-kiosk-autologon`, `linux-kiosk-hardened` and `linux-kiosk-autologon`, `android-kiosk-hardened` (Android kiosks are always unattended; the variant locks the status bar, keyguard, safe boot, factory reset, USB file transfer, debugging and adding users through `android.kiosk@1` and `android.restrictions@1`). The non-auto-logon variants expect a person to sign in (with their MyDM account when `desktop.user_signin@1` is on) and then get only the kiosk app.

### Server and API

- `POST /device/v1/user-signin` (device certificate required, not the bearer fallback): `{username, password, new_password?}` → `{result: ok|must_change|bad_credentials|locked|not_allowed|disabled, user: {id, username, display_name}, account: {name, type}}`; same answer for an unknown user and a wrong password. `POST /device/v1/user-password` for changes made on the device. The device must have a policy with user sign-in on.
- Admin API: `POST /api/v1/end-users/{id}/password` (set or generate a one-time password; `user.manage`), import option `generate_passwords`; device page shows which local accounts sign-in created.
- Audit: `end_user.password_set`, `device.user_signin` (ok and failures), `device.assign_user` (by the sign-in), `end_user.locked`. Server settings: `user_signin.max_failures` (default 10), `user_signin.lockout_minutes` (15), `user_signin.password_min_length` (12).
- Security review needed (authentication, local accounts, credential provider, PAM module, kiosk escape paths).

### Not in this step

OIDC sign-in at the same surfaces (the section below), LDAP or Active Directory accounts, Windows Hello, roaming profiles and home folders (Remote user profiles).

## OIDC user enrollment and group-based policies

Users enroll a device by signing in with your identity provider (Keycloak, Authentik, Entra ID and so on). The groups in their sign-in token decide which policies, apps and store items the device gets.

**Enrollment flows:**

| Device | Flow | Notes |
| --- | --- | --- |
| Windows and Linux desktop | Authorization code with PKCE; the agent opens the browser and listens on a local loopback address | Standard for native apps |
| Headless Linux | Device authorization grant: the agent shows a code, the user signs in on another device | No browser needed on the server |
| Windows and Linux from a one-liner | The console's PowerShell or bash command installs the agent, then runs either flow above | See One-line enrollment scripts for Windows and Linux |
| Android (user device) | QR without a token, then sign-in in a Custom Tab with PKCE | QR only carries server URL and optional Wi-Fi |
| Android kiosk, shared devices | Enrollment token in the QR, no user | Device groups only |

1. The agent gets an authorization code and hands it, with its PKCE verifier and a certificate signing request, to the MDM server.
2. The server exchanges the code with the identity provider and validates the ID token: signature against cached keys, issuer, audience, nonce and age.
3. The server creates or updates the user (just-in-time), reads the groups claim, issues the device certificate and links the device to the user.

**Groups to policies:**

- Admins map OIDC group values to MDM user groups in the console, for example `it-staff` → IT Staff. Unmapped groups are ignored, so the identity provider can't create MDM groups by itself.
- Policies, app assignments, store visibility and mesh ACLs are assigned to MDM groups. A device's effective policy = its device groups + its primary user's groups, merged by priority.
- Groups are re-checked at each sign-in, at each token refresh by the agent or company portal, and on a server schedule if the provider has an admin API or SCIM. When a user leaves a group, the next policy revision removes those settings and apps.
- The console shows, per device, which OIDC group produced each policy, so admins can see why a setting applies.
- Entra ID sends group object IDs, and leaves groups out when a user is in too many; map by ID and plan for that limit.

**Offline:** devices must reach the identity provider when they enroll. For a fully air-gapped site, run Keycloak or Authentik on-premises (one more container) and federate it with the corporate identity provider where a link exists. Admin console sign-in uses the same OIDC setup, with roles mapped from groups.

**Database:** add `oidc_providers` (issuer, client ID, encrypted secret, groups claim name, scopes) and `oidc_group_mappings` (provider, claim value, MDM group). `users` gains `oidc_issuer`, `oidc_subject` and `groups_synced_at`; `groups` gains `source` (local, ldap, oidc).

## Role-based access control for admins

Every admin action in the console and API is checked against a permission, and each permission is granted through a role limited to a scope. Nothing is allowed unless a role grants it.

**Permissions** are named `area.action`, for example `policy.publish`, `device.wipe`, `app.upload`, `secret.view_admin_password`, `kiosk.offline_code`. Each plugin declares its own permissions in its manifest, so new features add new permissions automatically.

**Built-in roles** (cannot be deleted; copy one to make a custom role):

| Role | Devices | Policies and apps | Remote actions | Secrets and offline codes | Users, roles, settings |
| --- | --- | --- | --- | --- | --- |
| Owner | Full | Full | All | All | Full, including roles and signing keys |
| Admin | Full | Create, edit, publish | All; wipe needs approval | All | Users and groups, not roles |
| Policy author | View | Create and edit drafts; cannot publish | None | None | None |
| App manager | View | Upload apps, manage store and app lists | Install and update apps | None | None |
| Helpdesk | View, lock, sync | View | Lock, password reset, account unlock, messages | Offline codes, view local admin password | None |
| Auditor | View | View, including history and diffs | None | None | View audit log only |
| Read-only | View | View | None | None | None |

**Scopes:** a role binding applies to everything, or only to chosen device groups, platforms or sites. For example, a site's helpdesk can reset passwords only on that site's devices. Scopes combine with permissions: both must match.

**Who gets roles:**

- Roles are bound to users or to user groups. OIDC and LDAP groups map to admin roles the same way they map to policies, for example `mdm-helpdesk-site-a` → Helpdesk, scoped to Site A.
- API tokens for scripts and integrations get their own role and scope, an expiry date, and can be revoked.
- **Break-glass:** one local owner account with a long random password kept offline, usable when the identity provider is down. Every sign-in with it alerts all owners.

**Approvals (four-eyes):** selected permissions need a second admin to approve before they run: publishing to the broad ring, wiping devices, bulk actions over 50 devices, viewing admin passwords for admin accounts, and changing roles. The requester can't approve their own request. Owners choose which permissions need approval.

**Guard rails:**

- Admins can't grant a permission or scope they don't hold themselves, and the last owner can't be removed.
- Sensitive actions (wipe, secret views, role changes) ask for MFA again if the last check is more than 15 minutes old.
- The console hides what a user can't do, but the server checks every request; the hidden UI is a convenience, not the control.
- Every allow and deny for sensitive permissions goes to the hash-chained audit log, with the role and scope that allowed it.

**Database:** `roles` (built-in flag), `permissions` (from plugin manifests), `role_permissions`, `role_bindings` (user or group, role, scope type, scope ID), `approval_requests` (permission, target, requester, approver, status, expires\_at) and `api_tokens` (hash, role, scope, expires\_at, revoked\_at).

## Languages and translations

Every app speaks the user's language (owner, 30 Nov 2026: "multiple language support across all apps", each app defaulting to the system language; users and admins pick their own). Priority languages (owner, 30 Nov 2026): US, UK and Singapore English, Simplified and Traditional Chinese, Japanese, Korean, Malay and Indonesian; German shipped first as the proof language and stays. Built on on main since 30 Nov 2026, from `feature/i18n`.

**Matching a system language to a shipped one** (the same rule in the console's `matchLanguage`, `mdm_ui_core::i18n::matched` and Android's resource folders): Chinese with script Hant or region TW, HK or MO is Traditional (`zh-TW`, Android `b+zh+Hant`), any other Chinese is Simplified (`zh-CN`, `b+zh+Hans`); English in GB, UK, IE, AU or NZ is `en-GB`, in SG or MY `en-SG`, otherwise US; `in` is the old code for Indonesian. English variants are overlays that hold only the strings that differ (spelling such as "enrolment", "catalogue", "organisation"); `en-SG` falls back to `en-GB`, then to the US source text. Chinese, Japanese, Korean, Malay and Indonesian have one plural form.

**Which language.** Each app follows the system language by default and falls back to English. People can override it for themselves:

| App | Default | Override | Fallback order |
| --- | --- | --- | --- |
| Web console | Browser language | Language picker on the sign-in page and in the side bar; saved in the browser and on the admin's account (`PUT /api/v1/me/preferences`, returned in `GET /api/v1/me` as `preferences.locale`), so it follows the person to other browsers | choice, browser language, server default (setting `locale.default`, public through `GET /api/v1/auth/branding`), English |
| Android agent | System language | Language on the status screen; on Android 13+ this is the platform's per-app language (also under Settings > Apps, via `res/xml/locales_config.xml`) | choice, system, English |
| Windows and Linux tray | Windows display language; `LC_ALL`, `LC_MESSAGES`, `LANG`, `LANGUAGE` on Linux | Language submenu, saved per user in `%APPDATA%\MyDM\tray.json` or `$XDG_CONFIG_HOME/mydm/tray.json` | choice, `MDM_LANG`, system, English |

**How text is written.** English text in the source is the key, so untranslated text shows in English and nothing breaks when a catalog lags behind.
- Console: `t("…")`, `tn(n, "{n} device", "{n} devices")` for counts, `tj("… {link} …", { link: <a/> })` for sentences with inline elements; catalogs `console/src/locales/<tag>.json`. `scripts/i18n-check.mjs` lists unwrapped text, `scripts/i18n-fix.mjs` wraps it, `scripts/i18n-extract.mjs --write` keeps the catalogs in step; `npm test` fails on unwrapped text, a missing or unused key, or a lost placeholder or plural form.
- Desktop: `mdm_ui_core::i18n::{tr, trf, trn}` with the same JSON format in `ui/mdm-ui-core/locales/<tag>.json` (embedded in the binary); a test fails when a string in `text.rs` or the tray has no translation.
- Android: string resources (`res/values/strings.xml`, `values-<tag>/`), plurals as `<plurals>`; `StringsTest` fails when a language misses a string or a placeholder.
- Dates and numbers use the language's format (`Intl` in the console, `chrono` local time on desktops, Android's formatters).

**Adding a language:** add `console/src/locales/<tag>.json` (import and `LANGUAGES` entry in `console/src/i18n.ts`, a rule in `matchLanguage` if needed), `ui/mdm-ui-core/locales/<tag>.json` (`catalogs!` and `LANGUAGES` in `i18n.rs`, `plural_forms` if it doesn't have English's two forms), and `android/app/src/main/res/values-<qualifier>/strings.xml` with its `res/xml/locales_config.xml` and `Lang.SUPPORTED` entries. `node scripts/i18n-extract.mjs --write` seeds the console catalog; the tests list every missing string.

**Not translated (yet):** text the server sends (API error messages, setting schema titles and descriptions shown in policy forms, audit details), the agent's command line and logs, and the install scripts. A later step can add `x-i18n` to the setting schemas and a language per device group (`locale.default` per group, or a new setting type such as `mdm.locale@1` so older agents report it `unsupported`), which needs the owner's spec approval.

**Older agents and consoles:** the preference field is additive; older consoles ignore `preferences`, and an older server without `/me/preferences` or `/auth/branding` leaves the console on the browser's language.

## Console look and feel: icons and layout

The console should be quick to scan: icons where they carry meaning, plain language everywhere, and
no dependency on anything outside the MDM (offline sites get the same console).

**Icons:**

- **Navigation and actions:** one bundled SVG icon set (an open-source line-icon set such as Lucide,
  shipped inside the console build, never loaded from a CDN), used for the side navigation (devices,
  groups, policies, enrollment, apps, keys, access, audit), command buttons (lock, sync, restart,
  message, wipe, unenroll) and status (compliant, failed, pending, offline, retired).
- **Platforms:** Android, Windows and Linux badges on devices, settings, policies and app rows,
  with a distribution mark for Linux devices (Ubuntu, Rocky, Debian…) from the inventory.
- **App icons:** taken from the package when it is uploaded or first reported, stored in the content
  store by SHA-256 and served from `/api/v1/app-icons/{sha256}`: Android from the APK's launcher icon
  (adaptive icons rendered to PNG), Windows from the MSI's or EXE's icon resource, Linux from the
  package's desktop file icon or a generic package icon. The agents report an icon hash with each
  app in the inventory and upload the icon once on request, so the server never fetches icons from
  the internet. Apps without one get a coloured letter tile.
- **Device models:** a small device-type icon (phone, tablet, laptop, desktop, server, VM) from the
  inventory's form factor and hypervisor detection.

**Layout:**

- Dashboard home: device counts by platform and compliance, devices not seen for a while,
  certificates and keys expiring, pending approvals, recent failed commands.
- Lists with filters as chips, saved views, column chooser, CSV export, and bulk actions with a
  confirmation that names the count.
- Device page in tabs (overview, settings and compliance, apps, inventory, commands, history) with
  the identity block (serial, asset tag, IMEIs, model) at the top.
- Dark mode following the browser setting, with QR codes always on white (AGENTS.md rule).
- Keyboard shortcuts for search and navigation; accessible colours and labels (WCAG 2.1 AA).

## Console sign-in: local accounts and second factors

Admins sign in to the console with the organisation's identity provider (OIDC), or with a **local
account** (username and password) where there is no identity provider, on offline sites, and for
the break-glass owner. Local accounts always need a second factor; OIDC users get theirs from the
identity provider, and the MDM can require its own on top (per role).

**Second factors** (an account can have several; at least two are recommended so one can be lost):

| Factor | Standard | Notes |
| --- | --- | --- |
| Authenticator app, time-based | TOTP (RFC 6238), SHA-1/SHA-256, 6 or 8 digits, 30 s | Enrolled by QR code (`otpauth://`); accepts one step of clock skew; a code is accepted once |
| Hardware token, counter-based | HOTP (RFC 4226) | For tokens without a clock (e.g. YubiKey OTP slot in HOTP mode); look-ahead window of 10 with resynchronisation from two consecutive codes |
| Security key or passkey | WebAuthn / FIDO2, including older U2F keys through WebAuthn's U2F compatibility (`appid` extension) | Phishing-resistant; user verification (PIN or biometric) required for owners; attestation recorded, with an optional allow-list of key models (AAGUIDs) |
| Recovery codes | 10 single-use codes, shown once | Only for when every other factor is lost; using one alerts the account's owners |

**Rules:**

- Passwords: at least 10 characters (owner, 30 Nov 2026; was 12), checked against a local breached-password list shipped with the release (no internet lookup), hashed with Argon2id (scheme-prefixed like other secrets, so the parameters can be raised later); 10 failures lock the account for 15 minutes; every number is a setting.
- TOTP/HOTP secrets and WebAuthn credential data are stored encrypted under the KEK with a `kid` and re-wrapped when the KEK rolls (rule: every secret rotates). Users can re-enrol a factor at any time; owners can reset another user's factors, which is audited and needs a second admin.
- Roles can require a phishing-resistant factor (security key or passkey): by default Owner and Admin when no identity provider enforces one.
- Step-up: sensitive actions ask for a second factor again after 15 minutes (see Guard rails above), with any enrolled factor.
- Sessions are the same hashed, short-lived `mdmses_` sessions as OIDC sign-in; the factor used is recorded on the session and in the audit log.
- Fully offline: everything above works without any outside service; the console serves its own WebAuthn origin (`https://<server>`), so security keys bind to the MDM's address.

**API:** `POST /api/v1/auth/login` (username and password, returns a pending challenge listing allowed factors), `POST /api/v1/auth/login/totp|hotp|webauthn|recovery`, `GET|POST|DELETE /api/v1/me/factors` (enrol, list, remove), `POST /api/v1/users/{id}/factors/reset` (owner, four-eyes).

**Database:** `users` gains `password_hash` (scheme-prefixed), `locked_until`, `require_phishing_resistant`; new `user_factors` (id, user, kind `totp|hotp|webauthn|recovery`, label, secret or credential encrypted under the KEK with `kid`, HOTP counter, WebAuthn sign count and AAGUID, created\_at, last\_used\_at) and `login_challenges` (pending sign-ins, 5 minutes).

## REST API and webhooks

The MDM is API-first: the web console uses the same public REST API that scripts and other systems use, so anything an admin can do in the console can be automated. Webhooks push events out to other systems as they happen.

**REST API (`/api/v1`):**

- **Spec:** an OpenAPI 3.1 file is generated from the server code and served at `/api/v1/openapi.json`, with a built-in docs page. Plugins add their own routes and they appear in the spec.
- **Authentication:** admins use OIDC bearer tokens; scripts use API tokens. Both are checked by RBAC with their role and scope, so a token scoped to Site A only sees Site A's devices.
- **Devices use a separate path** (`/device/v1`) that accepts only device certificates (mTLS), so admin and device traffic never share endpoints.
- **Conventions:** JSON, cursor pagination, filtering and sorting on list endpoints, `Idempotency-Key` on create calls so retries never duplicate, and `ETag` / `If-Match` on policy edits so two admins can't overwrite each other.
- **Bulk and slow actions** (wipe 200 devices, sync an app to a group) return `202 Accepted` with a job ID to poll or watch by webhook.
- **Limits:** per-token rate limits, with clear `429` responses and retry hints. Every write is in the audit log with the token or user that made it.
- **Versioning:** breaking changes go in `/api/v2`; `/api/v1` stays for at least 12 months after that, with `Deprecation` and `Sunset` headers. Rules for every interface are in Versioned APIs and backward compatibility.

| Resource | Main endpoints |
| --- | --- |
| Devices | list, get, update tags and groups, inventory, compliance, commands (lock, wipe, sync, reset password) |
| Users and groups | list, create, update, group membership, OIDC/LDAP mappings |
| Policies | create, edit draft, diff versions, publish to ring, assign, roll back |
| Apps and store | upload, versions, assignments, allow/block lists, install requests |
| Updates | Windows update catalog, approvals, Linux mirror status |
| Enrollment | tokens, QR codes, Android work-profile settings |
| Access | roles, role bindings, API tokens, approval requests |
| Events and audit | event history, audit log export |
| Webhooks | subscriptions, delivery log, test, replay |

**Webhooks:**

- **Events:** `device.enrolled`, `device.unenrolled`, `device.offline`, `device.compliance_changed`, `policy.published`, `command.completed`, `command.failed`, `app.install_failed`, `update.installed`, `approval.requested`, `offline_code.issued`, `role.changed`. Plugins can add event types.
- **Subscriptions:** each webhook has a URL, the event types it wants, and optional filters by device group, platform or site. Creating one needs the `webhook.manage` permission.
- **Payload:** JSON with event ID, type, time, a sequence number and the affected object. Receivers should treat delivery as at-least-once and ignore event IDs they've already seen.
- **Signing:** each request carries a timestamp and an HMAC-SHA256 signature over timestamp + body, using a secret per webhook. Receivers reject requests older than 5 minutes, which blocks replays.
- **Retries:** failed deliveries (timeouts or non-2xx) retry with the same exponential backoff as agents, up to 3 days, then go to a dead-letter list. Admins can see every attempt and replay any event from the console.
- **Reliability:** events are written to an outbox table in the same database transaction as the change, so an event is never lost if the server restarts.
- **Offline networks:** webhooks normally point at systems inside the same network, such as a SIEM, ticketing system or chat server. Outbound targets are limited to an allow list set by owners.

**Admin command line (`mydmctl`, `server/tools/mdmctl`, user guide `docs/ADMIN-CLI.md`; 1 Dec 2026):** one Rust binary for Windows, Linux and macOS that calls only the public `/api/v1`, like the console, so RBAC, group scopes and the audit log apply unchanged and it needs no server change. Sign-in: a local console account (password + TOTP/HOTP/recovery code through `/api/v1/auth/login` and `/login/verify`, giving a normal `mdmses_` session), or an API token for scripts and for accounts that must use a security key. Tokens are kept per profile in the user's own config file (owner-only), taken from `MYDMCTL_TOKEN` or a token file, and never accepted as an argument. Output: tables, `wide` or the server's JSON unchanged; names accepted wherever a group, policy, profile or device user is expected; `--all` follows cursors; exit codes 0/1/2/3 (not signed in or not allowed)/4 (not found); destructive commands need `--yes` or a typed confirmation. `mydmctl api` reaches any endpoint. Not yet: single sign-on (OIDC device-code flow) and viewing vault secrets (needs the step-up, kept in the console).

**Database:** `events` (outbox: ID, type, payload, created\_at), `webhooks` (URL, event types, filters, encrypted secret, enabled) and `webhook_deliveries` (event, webhook, attempt, status code, next\_retry\_at).

## Versioned APIs and backward compatibility

Every interface between parts of the MDM carries a version, and every new release keeps talking to older peers. A device that has been in a drawer for a year, an agent two releases behind, or a script written against last year's API must keep working, or fail in a clear and recoverable way, never silently.

**What is versioned:**

| Interface | Version carried in | Supported range |
| --- | --- | --- |
| Admin REST API | Path (`/api/v1`, `/api/v2`) | Each major version for at least 12 months after the next one ships |
| Device API | Path (`/device/v1`, `/device/v2`) and the `Mdm-Agent-Version` header | Every version used by any agent the server still supports (current agent release and two older ones), and at least 18 months after a newer one ships |
| Enrollment, recovery and unenroll paths | Path, per device API version | Kept for every device API version ever released, until no device of that version remains in the registry, so an old device can always renew or unenroll |
| MQTT topics and payloads | Topic prefix (`mdm/v1/{tenant}/…`) and a `v` field in each payload | Broker serves every topic version in use; the server publishes to each version its connected devices understand |
| Signed envelope (policies, commands, approvals, manifests, bundles) | `format` field, plus `kid` naming the key | Agents accept every format they were built with; the server can still produce the oldest format any supported agent needs |
| Setting types | `type@major` (for example `password@2`) in each setting, declared per plugin | Agents report the majors they support in their capability list |
| Plugin manifests | `manifest_version` and the plugin's own semantic version | Server loads current and previous manifest versions |
| Local agent socket (UI apps, `mdm-agent` CLI) | Version in the handshake | Agent serves the current and previous version, so a UI package updated on its own still works |
| Webhooks | `api_version` set per subscription | Each subscription keeps its version until an admin moves it |
| Content bundles, upgrade bundles and backups | `bundle_format` / `backup_format` in the signed manifest | Import and restore accept every format released in the last 3 years |
| Database schema | Migration number | Expand-then-contract: a release only adds; removals wait until the previous release is out of support (see Backup, upgrade and rollback) |

**Rules within a version (additive change only):**

- New fields, endpoints, enum values, setting types, commands and event types may be added without a new major version. Nothing may be removed, renamed, re-typed or given a new meaning.
- **Must-ignore:** every reader ignores fields it doesn't know. Unknown enum values map to an explicit `unknown` case, never to an error or a default that changes behaviour.
- New optional request fields have defaults that keep the old behaviour.
- Signatures are computed over the exact bytes received (canonical JSON, RFC 8785), so adding a field never breaks verification for older readers.
- Contract tests in CI replay recorded requests and responses from every supported older agent and API client against the current server.

**How agents negotiate and fall back:**

1. **Discovery:** the agent calls `GET /device/discovery` (unversioned, mTLS), which returns the server's supported device API versions, MQTT topic versions, envelope formats and setting-type majors, as a signed document. Agents cache it.
2. **Pick the highest common version** for each interface. The agent sends its own supported list in the `Mdm-Agent-Version` header (`<agent semver>; device-api=2,1`) and in its capability report; every response names the version it was served with in an `Mdm-Api-Version` header.
3. **Fallback on mismatch:** if a call returns `404`, `410` or `426 Upgrade Required`, or the discovery document can't be fetched, the agent retries with the next lower version it supports, down to the version it enrolled with. Enrollment, recovery and unenroll are always tried on the version the agent was built for first, then the oldest.
4. **Upgrade path, not dead end:** if no common version exists (an agent older than the support window), the server still answers on that agent's recovery path with a signed agent-upgrade command pointing at a compatible agent build in the content store, so the device can update itself and carry on.
5. **Deprecation signals:** responses on an old version carry `Deprecation` and `Sunset` headers; the console's Upgrades page lists devices and API tokens still using deprecated versions, so admins see who will break before it happens.

**Settings across agent versions:**

- When a policy uses a newer setting-type major than a device supports, the server down-converts it to the older major when the conversion is lossless; the converted form is signed with the group version.
- If it can't be represented, the device reports `unsupported (needs agent ≥ x.y)` instead of failing, and the console flags the gap during preflight, before publishing.
- Agents never apply a setting major they don't know.

**Server-to-server and edge:**

- Edge caches, staging and cluster nodes exchange a version in the cluster and sync handshakes. During a rolling upgrade, nodes run mixed versions; the newer node speaks the older protocol until every node is upgraded and the leader raises the cluster's protocol level.
- An edge cache on an older release keeps serving content by hash; it only needs a newer release for new edge features.

**Where this is defined:** the versioning rules, the discovery document and the compatibility matrix are part of the phase 0 contracts, and every later contract change states which versions it affects.

## Multi-tenancy

One installation can host many tenants, such as customers of a service provider or separate departments. Each tenant has its own admins, devices, policies, apps, certificates and signing key, and can't see or affect any other tenant. A single-organization install is simply one default tenant, with no extra screens.

**Levels of admin:**

- **Provider admins** manage the installation: tenants, quotas, shared catalogs, mirrors, upgrades and backups. They can't see inside a tenant by default.
- **Support access:** a provider admin who needs to work inside a tenant requests time-limited access, optionally approved by the tenant's owner; every action is logged in both the provider's and the tenant's audit logs.
- **Tenant admins** have the full RBAC model inside their tenant only: roles, scopes, approvals, API tokens, webhooks.

**How tenants are kept apart:**

| Area | Isolation |
| --- | --- |
| Database | Every tenant table has a `tenant_id`; PostgreSQL row-level security enforces it, so a bug in a query still can't return another tenant's rows. High-isolation tenants can get their own database instead |
| Devices | The tenant comes from the device certificate's issuing CA, never from the request, so a device can't claim another tenant |
| Certificates | Each tenant gets its own root and intermediate CAs at creation, or imports its corporate CA. Devices trust only their tenant's root |
| Signing keys | Each tenant has its own trust root, policy, command and release keys and key manifest; agents trust only their tenant's root, so a leaked key affects one tenant |
| MQTT | Topics are prefixed with the version and tenant (`mdm/v1/{tenant}/dev/{id}/…`) and the broker's ACLs check the certificate's tenant |
| Identity | Each tenant has its own local users, OIDC providers, LDAP sync and group mappings |
| Content | Each tenant's uploaded apps are stored in its own space, so one tenant can't tell what another uploaded. Public content (Microsoft updates, Linux mirrors, shared catalog apps) is stored once and shared |
| Audit log | A separate hash chain per tenant, plus one for provider actions |
| Mesh VPN | One Headscale instance per tenant that uses the mesh, so tailnets never mix |
| RADIUS | Per-tenant realms, each trusting only that tenant's network CA |

**Provider features:**

- **Tenant lifecycle:** create (generates CAs and keys, first owner invite), suspend, export and delete. Deleting a tenant destroys its keys, so its encrypted data in older backups becomes unreadable.
- **Shared catalogs:** the provider can publish apps, hardening baselines and policy templates that tenants subscribe to and approve for themselves.
- **Shared update sources:** one Windows update catalog and one set of Linux mirrors serve every tenant; each tenant approves updates for its own rings.
- **Quotas and fairness:** limits per tenant on devices, storage, API rate and webhook volume; background jobs are queued per tenant so one busy tenant can't starve others.
- **Branding:** per-tenant name, logo, colors and support contact in the console, company portal, kiosk and agent UI.
- **Usage reporting:** device counts and storage per tenant through the API, for billing or chargeback.
- **Per-tenant export:** a tenant's data, apps and settings can be exported to move it to its own installation.

**Enrollment:** each tenant gets its own enrollment address (for example `tenant.mdm.example.lan`) or token, so QR codes, installers and OIDC links always point devices at the right tenant and its CA pin.

**Testing:** a cross-tenant test suite tries every API endpoint, MQTT topic and device call with another tenant's credentials and must fail every time; it runs in CI on every change.

## Security design

The MDM can run code as admin on every device, so a compromised server is a compromised fleet. These controls are part of v1, not later hardening.

- **Device identity:** each device gets a client certificate from the MDM's own CA at enrollment. All agent traffic uses mutual TLS.
- **Enrollment tokens:** one-time, expiring, tied to a device group. A leaked token can enroll one device, not many.
- **Two trust hierarchies, kept apart:** the built-in CA hierarchy (offline root, online intermediates) signs certificates. A separate Ed25519 hierarchy signs everything devices act on: an offline trust root signs a key manifest naming the policy key (hardware token recommended), the online command key and the offline release key, each limited to its own payload types (see Key inventory and rotation).
- **Every key rotates:** each key has a version, a lifetime and a tested rotation path, routine or emergency, that doesn't strand devices.
- **Signed everything:** policies, content bundles and agent updates are all signature-checked by the agent before use.
- **Admin access:** role-based permissions with scopes, MFA for the console, and approval by a second admin for sensitive actions (see Role-based access control for admins).
- **Audit log:** append-only, with each entry hash-chained to the previous one so tampering is detectable.
- **Secrets on devices:** Wi-Fi passwords and recovery keys are encrypted for the target device only; BitLocker and LUKS recovery keys are escrowed to the server.
- **Supply chain:** pin dependencies, build agents reproducibly, and sign release binaries.
- **Quiet to strangers:** callers without a credential get a bare 404 on everything but the public paths, failed sign-ins and enrollments are rate limited per address, repeat offenders are banned, and internal APIs answer only registered clients (see Quiet answers to unrecognised traffic).

**Certificate pinning (optional):**

By default, agents trust only the MDM's own CA when they connect to the server, so no other certificate authority can intercept them. Pinning can be turned off where the server needs a publicly trusted or corporate certificate.

| Mode | Agent trusts for server connections | Use when |
| --- | --- | --- |
| Pinned (default) | Only the pinned MDM CA certificate(s) | Normal offline deployments with the MDM's own CA |
| System trust | Any certificate the OS trusts, with hostname check | Server uses a public certificate (for example Let's Encrypt) or a corporate PKI |
| System trust + pin | OS trust, and the chain must also include a pinned CA | Corporate PKI, but only one specific issuing CA allowed |

- **Where it applies:** HTTPS sync and fallback polling, MQTT, enrollment, the company portal and edge caches, on all platforms.
- **Set per group:** a server-wide default, overridable per device group through a signed `server_trust` policy setting.
- **Downgrade protection:** switching a group from pinned to system trust needs the owner role and a second admin's approval, and is logged.
- **Rotation:** a pin set holds the current and the next CA hash, pushed in a signed policy before the CA changes, so devices don't lose contact during rotation.
- **Still protected without pinning:** devices still present client certificates (mTLS), and every policy and command is still checked against the tenant's Ed25519 signing keys. An attacker with a valid server certificate still can't forge policies or commands. Pinning adds protection for the connection itself and for enrollment.
- **Proxies:** a proxy that inspects TLS breaks mutual TLS. Device traffic must bypass inspection whichever mode is used.
- **Android enrollment:** the `ca_sha256` value in the QR is optional. With it, the agent pins your CA from the first connection; without it, the server must have a certificate the phone already trusts.
- **Outbound connections:** the same optional pin can be set for the identity provider, LDAP and each webhook target.

### Quiet answers to unrecognised traffic

Owner's request, 2 Dec 2026: the server says nothing useful to callers it doesn't recognise, bans repeat offenders like fail2ban, and only registered clients reach the internal APIs. Built on branch `feature/quiet-api` (`mdm_http::guard`, `mdm_db::bans`).

**Bare 404 for strangers.** A request to the admin API (`/api/v1`) without a bearer credential, or to the device API (`/device/v1`) with neither a bearer credential nor a client certificate, gets `404` with no body and no MyDM headers. The answer is the same whether the route exists or not and whatever the method. The gate runs before routing (`mdm-api` `authenticate`, `mdm-device` `device_gate`), and both nested routers have their own fallback, so unknown paths go through the gate too. A wrong credential still gets `401` on every path, known or not: the console uses it to go back to sign-in, and agents use it to start certificate recovery. A presented client certificate counts as a credential, so expired-certificate recovery keeps working. `405 Method Not Allowed` (which lists methods in `Allow`) becomes the bare 404 everywhere, and `Allow` is removed from fallback answers. Open as before: `/api/v1/auth/*`, `/api/versions`, `/healthz`, the console's static files, `/device/discovery`, `/device/v1/enroll`, `/device/v1/recover/*` with a client certificate, install scripts and agent packages, CRLs, network boot and the WSUS endpoint.

**No answer at all** (owner, 2 Dec 2026): the setting `protection.answer` (Owner) chooses what those callers and banned addresses get: `drop` (default) closes the connection without sending a byte, `not_found` sends the bare 404. The services are served by `mdm_http::serve` (and the TLS listener through `mdm_http::serve::service`) instead of `axum::serve`: a response marked `guard::Silence` makes the connection's service fail, and hyper then closes the connection without writing (HTTP/1) or resets the stream (HTTP/2). Behind the supervisor, `mdm-api` answers the internal hop with the 404 and the header `Mdm-Quiet: drop`; the supervisor removes the header and drops its client's connection, rather than taking a closed connection as the API being down. Trade-off: behind a site's own reverse proxy a dropped connection becomes `502 Bad Gateway`, which itself tells a scanner something is there, so such sites choose `not_found`; a dropped connection also looks like a network fault to a confused but legitimate client (use a diagnostics key). The supervisor's own few routes (`/system/v1/resources` without a sign-in, unknown methods) answer the bare 404: it has no database to read the setting from.

Older agents: they always send a credential or a certificate to the routes that need one, so nothing changes for them (rule 5). Only callers with no credential see the change.

**Rate limits per client address** (token buckets in each process; IPv6 per /64; settings `protection.*`, Owner):

| Class | Routes | Counts | Default | Over the limit |
| --- | --- | --- | --- | --- |
| Sign-in | `/api/v1/auth/login`, `/login/verify`, `/oidc/callback` | failed attempts only | 20 a minute | `429` with `Retry-After`, then a ban |
| Enrollment | `/device/v1/enroll`, `/device/v1/recover/*` | failed attempts only | 30 a minute | `429` with `Retry-After`, then a ban |
| Public | `/device/discovery`, `/mdm/install.*`, `/api/versions`, `/api/v1/auth/branding`, `/auth/oidc`, `/auth/oidc/login` | every request | 300 a minute | `429` only, never a ban (a rollout behind one NAT) |
| Probes | bare 404s and wrong credentials | every one | 30 a minute | a ban |

Successful sign-ins and enrollments never count, so a mass rollout behind one NAT is never slowed. 0 turns a limit off.

**Bans (fail2ban-style).** Going over a sign-in or enrollment limit, or the probe limit, is a strike. Each strike bans the address: the first for `protection.ban_minutes` (15), each further one twice as long as the one before, up to `protection.ban_max_hours` (24). Strikes are forgotten after `protection.forget_hours` (24) without a new one. A banned address gets the bare 404 for every route of `mdm-api` and `mdm-device`. Bans live in PostgreSQL (`address_bans`, server-wide since a ban is decided before any tenant is known; migration `20261202000140`), so both services share them; each process re-reads the list every 10 s. Never banned: loopback and the `protection.allowlist` ranges (`Kind::AddressList`, validated on save). Every ban is audited (`address.banned`, actor `system`, default tenant) and logged as one line, `MDM-BAN client=<address> reason=<login|enroll|probe> strikes=<n> until=<time>`, which `deploy/fail2ban/` turns into a host firewall ban for sites that run fail2ban. `protection.ban` off: limits only delay.

**Banned clients in Settings.** The Settings page lists them under "Unrecognised traffic and bans" (address, reason, ban count, banned until, last strike) with **Unban**; `GET /api/v1/blocked-addresses` (`setting.view`), `DELETE /api/v1/blocked-addresses/{address}` (`setting.edit`: Owner and Admin; audited `address.unbanned`; forgets the strikes); `mydmctl bans list|unban`.

**Forged proxy headers** (owner, 2 Dec 2026): a request that carries a header only a proxy may set (`Forwarded`, `X-Forwarded-For`/`-Host`/`-Proto`/`-Port`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `Mdm-Internal-Key`, `Mdm-Spoofed`; `guard::PROXY_HEADERS`) from a peer that isn't a trusted proxy gets the quiet answer on every route, public ones included, and counts as a probe against its real address, even with a diagnostics key. The supervisor checks its own clients the same way: its `/system/v1/*` routes answer the bare 404, and a proxied request is passed on without the forged `X-Forwarded-For` and flagged with `Mdm-Spoofed: 1` (removed when a client sends it), so `mdm-api` answers quietly. A site with a reverse proxy or load balancer in front lists it in `MDM_TRUSTED_PROXIES`, or every request through it would be refused.

**Client address.** The connection's peer, or, when the peer is a trusted proxy (loopback, i.e. the supervisor, or `MDM_TRUSTED_PROXIES`), the right-most `X-Forwarded-For` entry that isn't itself trusted.

**Internal APIs: only registered clients.**

| Internal API | Who may call it | How it is locked down |
| --- | --- | --- |
| `mdm-api`'s internal listener (`MDM_API_INTERNAL_LISTEN`, 127.0.0.1:8079) behind the supervisor | the supervisor only | The supervisor makes a fresh random key at every start and passes it to `mdm-api` only (`MDM_INTERNAL_KEY`); it adds the key (`Mdm-Internal-Key`) to every proxied request and drops any copy a client sent. Without it, every route answers the bare 404, so another process on the host can't reach the API around the supervisor or forge `X-Forwarded-For`. |
| Supervisor health port (`MDM_SUPERVISOR_LISTEN`, 127.0.0.1:8090) | `/healthz`: anyone who can reach it (container health check); `/status`: loopback only | Bound to loopback by default; `/status` (services, restarts, exits) answers the bare 404 to any other peer even if the port is bound wider; other paths the bare 404. |
| `/system/v1/resources` on the console port | a signed-in admin | The supervisor checks the caller's bearer credential against `/api/v1/me`; anyone else gets the bare 404. `/system/v1/status` and `/system/v1/events` stay public on purpose: the status page shows them before anyone can sign in, and they carry only the state and progress messages. |
| MQTT broker (`mdm-broker`, 8883) | enrolled devices | Mutual TLS with a device certificate from the device identity CA; per-device topic ACLs. Unchanged. |
| PostgreSQL | the services | Not published by `deploy/compose.yml`; `mdm-staging` runs as the restricted role `mdm_staging`. Per-service roles and Unix sockets with peer-UID checks for every service remain planned (ARCHITECTURE.md). |

**Diagnostics keys for admins.** To test the API by hand: `MDM_DIAGNOSTIC_KEYS` (comma-separated, at least 32 characters each, several at once so a key rolls) and the header `Mdm-Diagnostics: <key>`, accepted only from loopback or the allowlist. With a valid key the quiet answers become the normal ones (`401` with a reason for a missing credential, `405` with `Allow`) and the address is never limited or banned. A diagnostics key grants no access: calls still need a bearer credential (a bootstrap token from `MDM_ADMIN_TOKENS`, an API token made on the console's Access page, or `mydmctl login`). Its use is logged and audited (`diagnostics.used`, at most once an hour per key per process); the key itself is never logged. For simply calling the API, `mydmctl` or an API token is the better tool; the diagnostics key is for seeing why a request fails.

Trade-offs: a missing token now looks like a wrong URL (use a diagnostics key, or the debug log: `RUST_LOG=mdm_http=debug` logs every unrecognised request and every 429); an admin's own typos to unknown `/api/v1` paths count as probes (put the admins' network on the allowlist); bans are per address, so a NAT many devices share should be on the allowlist (many agents with a credential the server no longer knows would otherwise add up to probing).

## Key inventory and rotation

Every key and secret in the MDM has a version, a planned lifetime and a rotation procedure that doesn't strand devices. Each signature and each encrypted item names the key version that produced it (`kid`), and devices accept old and new key versions side by side during an overlap window, so any key can be rolled routinely or in an emergency.

**Signing keys and the trust root:**

Agents no longer trust single hard-coded signing keys. They trust one **tenant trust root**, and learn every other signing key from a signed **key manifest**. This follows the approach of The Update Framework (TUF): an offline root delegates to online keys by role.

| Key (per tenant, Ed25519) | Signs | Held | Default lifetime |
| --- | --- | --- | --- |
| Trust root | Key manifests only | Offline: hardware token or encrypted removable media; 2-of-N admins to use | 10 years |
| Policy signing key | Policy versions, group manifests, `agent_config`, `server_trust`, mesh ACLs, compliance profiles | `mdm-signer`; hardware token (PKCS#11) recommended, since publishing has an admin present | 2 years |
| Command signing key | Commands, per-device plan approvals, signed timestamps, discovery documents | `mdm-signer`, always online | 1 year |
| Release signing key | Agent binaries and packages, upgrade bundles, content and update bundles | Offline, in the build pipeline and on staging, never on the server | 3 years |

- **Key manifest:** lists each active key by `kid` with its role, valid-from and valid-until dates, and any revoked `kid`s. It is versioned, signed by the trust root and pinned into every agent at enrollment. Agents refuse a manifest with a lower version than they hold.
- **Role separation:** an agent accepts a signature only from a key whose role covers that payload type. A leaked command key can't publish a policy, and can't sign an agent update.
- **Why commands use their own key:** commands and approvals are signed continuously and need an online key. Policies are signed when an admin publishes, so their key can sit on a hardware token. Splitting them lets the policy key stay on a hardware token, or offline, without blocking wipes, locks and unenrolls.

**Rotating a signing key (routine):**

1. Generate the new key version (on the hardware token where used) and add it to a new key manifest as "next", valid from a future date. The trust root signs the manifest in a two-admin ceremony.
2. The manifest goes to devices in the next sync, on MQTT and HTTPS alike; the console shows how many devices have it.
3. When enough of the fleet has the new manifest (default 95% of active devices, or the overlap window has passed, default 30 days), the signer switches to the new key.
4. The old key stays valid for verification for a second overlap window (default 90 days, and always longer than the command expiry and backoff cap), then is marked retired in the next manifest.
5. Devices that missed everything catch up on reconnect: they get the latest manifest first, which is signed by the trust root they already hold, and then everything signed by the new key verifies.

**Rotating the trust root:** the new root is signed by the old root (a cross-signed manifest), so a device holding only the old root can step forward through each root it missed. Requires the offline old root and two admins. Old roots are kept in the chain for at least the longest time a device may stay offline and still recover (default 3 years).

**Emergency rotation (suspected compromise):** the same steps with no overlap: a manifest revoking the compromised `kid` is signed by the trust root and pushed at once; the server re-signs every live policy version and pending command with the new key; agents reject the revoked `kid` as soon as they hold the manifest. The trust root itself can be revoked only by a pre-generated, offline-stored successor root, created at setup and held separately by a second owner.

**Certificate hierarchy:**

| Key | Rotation | How devices keep working |
| --- | --- | --- |
| Root CA | Every 15 years, or on compromise; new root cross-signed by the old | Pin set (current + next) pushed in a signed `server_trust` policy before use |
| Intermediates (device identity, server TLS, network, code-signing) | Every 5 years, started 1 year before expiry | New intermediate cross-signed; old one stays known for recovery and CRLs until its last certificate expires |
| Server TLS certificates (gateway, broker, edge, Headscale, DERP, RADIUS) | ACME, every 90 days | Chain to the pinned root; nothing to push |
| Cluster node certificates | Yearly, automatic | Issued by the server TLS CA; nodes accept old and new during roll |
| Device identity keys and certificates | Certificate renews at 70% of its life; the key pair is replaced at every second renewal (or on demand) with a new CSR through `POST /device/v1/credential/rotate` | Renewal over mTLS; the old credential keeps working until the new one is first used, or for 7 days; recovery path if expired |
| Network (802.1X) client certificates | At 70% of their life; new key each time | RADIUS trusts the network CA, not the certificate |
| ACME account binding keys | Yearly, or when a device or server leaves | Enrolled devices get the new key in a policy |

**Other keys and secrets:**

| Item | Rotation | Notes |
| --- | --- | --- |
| Key-encryption key for secrets at rest (escrowed keys, offline secrets, Wi-Fi passwords, IdP and webhook secrets) | Yearly; envelope encryption with versioned data keys, re-wrapped in the background | Unlocked at start-up by TPM-sealed key or operator passphrase; old versions kept until every item is re-wrapped |
| WSUS publishing certificate | Every 2 years, from the code-signing CA | New certificate pushed to Trusted Publishers on every device first; then WSUS switches and published items are re-signed; old one removed after the overlap |
| Mirror repo key (apt/dnf) | Every 2 years | New key published in a signed policy and installed on devices before the mirror switches; both keys trusted during overlap |
| Per-device offline secret | Every 12 months and after every use of an offline code, sent over mTLS | Device keeps the previous secret for 7 days in case the console used it |
| Android reset token | When the passcode changes and after every use | Re-armed by the agent |
| Rotating local admin passwords, BitLocker and LUKS recovery keys | After each view, and on a schedule (default 30 days for admin passwords) | Already in Remote unlock and password reset; versioned history and rollback handling in Credential vault |
| Credential vault key (X25519, seals escrowed passwords) | Yearly, or at once if exposed | New key announced in the key manifest; old one kept to open older versions while every stored version is re-sealed in the background |
| Backup encryption key (age) | Every 3 years | New public key for new backups; old private keys kept offline as long as the backups they open |
| Webhook secrets | On demand, or yearly | Two secrets valid at once during rotation; requests carry both signatures |
| API tokens | Expiry required (default 1 year) | Rotate by issuing a new token with an overlap, then revoking the old one |
| Console session signing key | Monthly, automatic | Two keys valid during overlap |
| Google service account key (AMAPI mode) | Yearly, or on demand: create a new key, switch `mdm-amapi` to it, then delete the old one in Google Cloud | Held encrypted by `mdm-amapi` only |
| OIDC client secrets, LDAP bind passwords | On demand; console warns before expiry | Two values tried during the change |
| App feed credentials (private Chocolatey/NuGet API keys, winget REST keys, GitHub token for `winget_github`) | On demand, or when the feed owner expires them; set the new value as current, the old one stays as previous until the feed accepts the new one, then staging forgets it (audited `app_feed.previous_credential_retired`) | Sealed to the feed-credential key (below); staging tries current, then previous, on a 401 or 403; dropped when the feed's address moves to another host |
| Feed-credential key (X25519, `kid`) | Yearly, or at once if staging is exposed: `mdm-staging --new-feed-key <kid>` makes a pair; put the private half in front of `MDM_FEED_KEYS` on staging and the public half in `MDM_FEED_SEAL_KEY` on `mdm-api`. Staging re-seals credentials still under the older key on its next poll (audited `app_feed.credential_resealed`); then drop the old key | Private half only on staging, never in the database or on the server; the server holds the public half |
| VirusTotal API key (malware scan, `scan.virustotal_api_key`) | On demand, or when VirusTotal or the owner expires it: enter the new key as **Next VirusTotal API key**, check scans still answer, move it to the main key and clear the next one | Two values tried during the change (a refused key falls back to the next one once); sealed under the KEK and copied sealed to the feed-credential key for staging; devices never see it |
| PostgreSQL role passwords between services | On every upgrade, set by the supervisor | Services never see a password the admin chose |
| Headscale pre-auth keys and node keys | Pre-auth keys are single-use; node key expiry set by policy | Handled by Headscale and the Tailscale client |
| Break-glass owner password | After every use, and yearly | Sign-in alerts all owners |

**Running it:**

- **Key inventory page** in the console: every key and secret, its `kid`, age, next rotation date, holder and how many devices still depend on the previous version.
- **Schedules:** routine rotations are planned by `mdm-worker` and appear as tasks; online keys rotate on their own, offline ones remind owners ahead of time.
- **Audit:** every generation, activation, retirement and revocation goes to the audit log; rotation of signing keys and roots needs two admins.
- **Drills:** rotation of every key class, including an emergency signing-key revocation and a root rotation, is tested in phase 9 and after every major release.
- **Stored hashes and chains are versioned too:** stored secret hashes carry a scheme prefix (for example `s1$…`), and audit rows a `hash_version`, so hashing schemes can be upgraded without breaking verification of older rows.
- **Database:** `signing_keys` (tenant, role, kid, public key, key reference, status: next, active, retiring, retired or revoked, valid\_from, valid\_until, revoked\_at), `key_manifests` (tenant, version, body, signature) and `secret_keys` (kid, purpose, wrapped key, created, retired).

## Native Windows MDM: MS-MDE2 enrollment and MS-MDM (OMA-DM)

Asked for by the owner (30 Nov 2026): support Windows' built-in MDM client where feasible, beside the agent. Windows enrolls with the **Mobile Device Enrollment Protocol** ([MS-MDE2], version 2; [MS-MDE] version 1 was Windows Phone 8.0 and isn't needed for Windows 10/11) and is then managed over the **Mobile Device Management Protocol** ([MS-MDM], OMA-DM 1.2 SyncML over HTTPS) through Configuration Service Providers (CSPs). Status: planned, after v1 (ARCHITECTURE.md §13 #10, §14); needs a spec the owner approves and a security review (new enrollment path, new device credential).

**Why:** some settings only take effect through a real MDM enrollment and are ignored when the agent writes them into the policy store directly, for example `./Device/Vendor/MSFT/Policy/Config/Start/ConfigureStartPins` (seen on the Windows 11 25H2 lab VM, 29 Nov 2026), and many Policy CSP areas have no Group Policy equivalent. Native MDM also lets a PC be managed before the agent is installed, and the PC shows as managed in Settings > Accounts > Access work or school.

**What stays the same:** the Rust agent remains the primary Windows path and the fallback for everything. Native MDM is one more route on Windows, like the WSUS channel: one signed policy, one approval, the route chosen per setting and device. Nothing in the server needs Windows: MS-MDE2 (SOAP, WS-Trust with MS-XCEP and MS-WSTEP) and MS-MDM (SyncML) are implemented in Rust in a new crate `mdm-winmdm`, served by `mdm-device`. No Microsoft cloud service is needed: no Entra ID, Intune, Autopilot or WNS on the default path.

**Enrollment:**

- **By the agent (default, silent):** the agent enrolls its own PC with `RegisterDeviceWithManagement` (mdmregistration.dll) using a one-time token from `/device/v1`, so no user sees a prompt. The MDM enrollment is bound to the agent's device ID, and unenrolling either one removes both (`UnregisterDeviceWithManagement`).
- **By the user or a provisioning package:** Settings > Access work or school > Enroll only in device management, or a `.ppkg`, with the Federated auth policy: the enrollment web page signs the user in through the configured OIDC provider and issues a short-lived token (never in a URL, same rule as enrollment one-liners). Discovery needs `EnterpriseEnrollment.<UPN domain>` in local DNS pointing at the MDM. OnPremise (username and password) auth is not offered.
- **Endpoints:** Microsoft fixes the discovery path (`/EnrollmentServer/Discovery.svc`), so it can't carry a `/vN` path. The protocol version lives in the protocol itself (MS-MDE2 discovery versions, SyncML DTD 1.2). Everything we choose ourselves is versioned: the policy and enrollment service URLs returned by discovery and the DM server URL are under `/device/winmdm/v1/`. Older clients are served for as long as the device-API rules (AGENTS.md §2 rule 1) require.
- **Device certificate:** the CSR made by the Windows client (key in the TPM where available) is signed by the existing device identity CA with the server-assigned device ID; it is accepted for mTLS by exact SHA-256 like agent certificates. It renews through the CertificateStore CSP (renew on behalf of) before 70 % of its lifetime, and CA rotation follows the existing cross-sign and pin-set rules (rule 2). No new key type: the server's TLS certificate and the device identity CA are already in the key inventory.

**Management sessions:** the client starts every OMA-DM session over mTLS. Without WNS the server can't push, so sessions come from the DMClient CSP poll schedule (`Poll` settings, e.g. every 15 minutes) and from the agent, which on an MQTT nudge starts the enrollment's `EnterpriseMgmt` scheduled task to sync at once. WNS push is an optional extra for sites that allow internet access, off by default, like AMAPI mode.

**Policy and trust:** OMA-DM can't carry our Ed25519 envelopes, so integrity rests on mTLS plus checks on both sides. `mdm-device` only sends CSP commands that it translates from the signed, merged policy version the device's group manifest names (versioning, rings, rollback and audit unchanged). Where the agent is present it verifies the signed policy as today, reads the applied CSP values back (MDM bridge WMI provider, `root\cimv2\mdm\dmmap`, or the PolicyManager registry) and reports drift, so a tampered server-to-client path still shows up. A PC without the agent is marked "MDM only: not verified on device" in the console.

**Setting types:** a setting declares in its schema the route it can use (`x-windows-routes`: `agent`, `mdm`, both, with a preferred one), so existing types gain an MDM route without a new major, and the console shows the route per device. MDM-only abilities are new setting types (e.g. `windows.start_layout@1` through ConfigureStartPins), so older agents report them `unsupported` (rule 5). Setting a value through both routes at once is refused at publish time.

**Feasible through CSPs (first candidates):** Policy CSP areas (DeviceLock, Start, Update, Defender, Experience, Privacy, Browser and more), BitLocker CSP (with recovery keys still escrowed through the agent's vault path), Firewall CSP, WiFi CSP, RootCATrustedCertificates, ClientCertificateInstall (SCEP from `mdm-pki`), EnterpriseModernAppManagement (MSIX and Store apps from the content store), EnterpriseDesktopAppManagement (MSI by URL from `/device/v1/content/{sha256}` with its hash checked), ApplicationControl (App Control for Business / WDAC policies), Reboot, RemoteWipe, RemoteLock where the edition supports it, and DevDetail / DeviceStatus inventory.

**Not feasible or out of scope:** Win32 app and script deployment through the Intune Management Extension (Intune only: the agent keeps doing this), Autopilot and Entra join (Microsoft cloud), CSPs that need an Entra-joined device, Windows Home (no MDM enrollment), and Windows LAPS backup (it backs up only to Entra ID or AD, so the agent's credential vault stays). Where a CSP and the agent can both do a job, the agent's way stays the default until the CSP path has passed the lab tests.

**Database:** `winmdm_enrollments` (tenant, device, enrollment ID, client certificate hash, OS build, state, created, unenrolled) and `winmdm_commands` (insert-only: SyncML command ID, CSP URI, verb, value hash, status code, session); current applied state per device and CSP URI by upsert.

**Lab:** the Windows 11 VM enrolled by the agent and, separately, by a user in Settings against a local DNS name; ConfigureStartPins, DeviceLock and an MSI through EnterpriseDesktopAppManagement applied and reported; unenroll from either side; everything with the VM cut off from the internet.

## Agent and server updates from the console

**Release versions** (owner, 2 Dec 2026): releases are named by date, `yy.m.d` in Singapore time without leading zeros (`26.12.2`, tag `v26.12.2`), one per day; the agent, every package, the signed index and the image carry it, and versions compare part by part as numbers (`mdm_core::release::parse_version`). The first release, `v26.12.2`, was published on GitHub on 2 Dec 2026 with images on GHCR (`ghcr.io/yplo/mydm`) and Docker Hub (`yplo/mydm`). How to cut one: AGENTS.md §5 "Releases and publishing".

Owner's request (1 Dec 2026): update the MyDM server and the agents from the web admin, either automatically or on demand, and in container deployments download agent packages automatically when they are first needed instead of shipping every build in the image. Built on branch `feature/agent-server-updates`.

**The agent index (master list).** The project publishes, with every release, `agent-index.json` (`agent_index@1`, `mdm_core::updates`): every agent package (flavour `<msi|deb|rpm|suse|static>-<x86_64|aarch64|i686>`, SHA-256, size, download URL, OS limits), the older versions kept (newest five), and the server image (repository, digest, `min_from`). It is signed with a detached Ed25519 signature (`agent-index.json.sig`, `{kid, sig}` over the file's exact bytes) by the **index key**, which is not a tenant key: it only decides which downloads a server accepts. Devices still trust nothing but the tenant's offline-signed `agent_release@1` (contract §14). Servers pin the publisher keys in the setting `agent_source.keys` (`kid:key`, several at once while the publisher rolls its key; the image's default comes from `MDM_AGENT_INDEX_KEYS`), refuse an index older (by `serial`) than the one they hold, or expired. Key commands: `mydmctl keytool index-key-new | index-make | index-sign`. Rotation: publish with the new kid while both are pinned (the image default and the setting list both), then drop the old one.

**Packages on demand.** `mdm-staging` reads the index (`agent_source.url`, default `MDM_AGENT_INDEX_URL`, every `agent_source.check_hours` or on **Check now**) and lists its packages (`agent_source_packages`, state `available`). A package is downloaded only when something wants it: a device or install script asks for its hash at `/mdm/agent/{sha256}` (the install scripts name the newest listed package of a flavour the server has none of, and `mdm-device` waits up to two minutes for it), a signed release names it, an admin clicks **Fetch**, or `agent_source.prefetch` is on. It is stored only when its SHA-256 and size match the verified index, then registered as an agent release (current for its flavour unless a newer one is). Offline sites upload an **offline bundle** on the Updates page (`POST /api/v1/agent-source/bundle`: a `.tar` or `.tar.gz` with `agent-index.json`, its `.sig` and the packages it lists, checked against the pinned keys before anything is stored; the release publishes one per architecture, `mydm-agents-<version>-<arch>.tar.gz`, and one with all), or use the `-agents` image instead: the same packages and signed index bundled in one extra layer (`deploy/Containerfile.agents`, `MDM_AGENT_BUNDLE_DIR`), copied by `mdm-api` into the content store when first needed. Trade-off: the `-agents` image is larger (all architectures, roughly 15 packages of a few MB each) and changes with every release, but works with no internet access; the plain image stays small and fetches only what the fleet uses.

**Desktop add-on.** Linux packages are split into the headless agent (`<deb|rpm|suse>-<arch>`) and the desktop add-on with the tray (`<deb|rpm|suse>-desktop-<arch>`, package `mdm-agent-desktop`). A release lists both; the agent's updater installs the add-on together with the agent where it is already installed (or where an old combined package left `/usr/bin/mdm-tray`), so headless machines get only the agent.

**Agent rollout.** `GET /device/v1/agent-release` lists only the releases rolled out to the device (`mdm_core::updates::offered`): settings `agent_updates.mode` (`automatic` default, `manual`, `paused`), `delay_hours` and `spread_days` (each device has a fixed bucket 0–99 from its ID; the share grows from 1 % to 100 % over the spread, the same devices first every time); per group `agent_update_groups` (mode override, extra delay, pin = never above that version); **Update now** (`agent_update_targets` for devices or groups) offers a version whatever the mode except paused, and sends `update_agent` to agents listing the capability `update_agent_command` (others get `sync` and find it within the hour); **Halt** stops offering a release to anyone. Withholding a release only delays it; agents never go down. Older agents need nothing new.

**Trial, A/B and gradual deployment** (owner, 1 Dec 2026; global settings under Settings, Agent updates). In automatic mode a release moves through phases kept by `mdm-api`'s rollout engine (every 5 minutes; `agent_release_rollouts`, migration `20261201000071`; logic in `mdm_core::updates::next_phase` / `offered_in_phase`): **waiting** (`delay_hours`) → **trial** (only the devices of `agent_updates.trial_group`, for `trial_hours`, until `trial_min_devices` of them run it) → **A/B test** (`ab_percent` of the fleet by bucket gets it for `ab_hours`; the console compares rollbacks and the compliant share of B, the devices on the new version, against A, the rest) → **waiting for Promote** (when `require_promotion` is on; **Promote** on the Updates page) → **gradual** (`stages`, e.g. `5,25,50,100`, each taking an equal part of `spread_days`; linear without stages) → **complete**. Each part is optional: no trial group, no A/B share, no promotion and no stages give the plain delay and spread. In every phase the engine counts devices running the release and rollbacks the agents report (`agent_update_failed`), and halts the release when more than `max_failure_percent` of the devices that tried it rolled back (at least two). Update now targets, pins and paused or manual groups work as before; a group's extra wait counts from the start of the gradual phase. Phases are audited (`agent_release.phase`, `.promote`, `.halt` by `system:rollout`). Agents need nothing new.

**The same for app versions and Windows updates** (owner, 1 Dec 2026). Settings `app_rollout.*` and `os_update_rollout.*` (Settings, App deployment / Windows update deployment: trial group, trial hours and devices, A/B share and hours, Promote by hand, stages, spread days, halt threshold) put every newly approved app version and Windows update through the same phases, kept by `mdm-api`'s deployment engine (`deployment_rollouts`, migration `20261201000072`, `mdm-api/src/deployments.rs`; it also runs before the app engine moves groups). **Apps move per device group**, because a policy belongs to a group: the trial group, then the groups whose bucket falls in the A/B share or the stage; `app_updates::plan_rollout` targets only versions the phase allows for the group, while pins and rollouts an admin starts by hand are not held back. The A/B guardrail compares the compliant share of devices in B groups with the rest and halts the tracked app when B is worse by more than the threshold. **Windows updates move per device** through the built-in WSUS endpoint (`mdm-device/src/wsus.rs` `gate_shared`): a shared install or optional approval reaches a device only when the phase includes it; failed installs the endpoint recorded count towards the halt. With no option set nothing is held back, exactly as before. `GET /api/v1/deployments`, `POST /api/v1/deployments/{app|os_update}/{item}/promote` (`app.update.approve`), audited as `deployment.phase`, `.promote`, `.halt`. **Roll out now** (owner, 1 Dec 2026): a button per agent release, app version and Windows update skips the remaining phases (`POST /api/v1/agent-updates/releases/{version}/rollout-now`, `/api/v1/deployments/{kind}/{item}/rollout-now`; audited `.rollout_now`): the item goes to every device or group its rules allow at once (apps move in the same request; agents that know `update_agent` are told to look now). Paused and manual groups, pins and halted items are respected. Not covered yet: Windows updates that reach devices only through `windows.updates@1` in a policy (the agent path) and Android apps' Play-store side.

**Server updates.** The server never replaces its own container (it has no access to the container engine, and must not). The console shows the running version and the newest image in the verified index; an Owner approves it (**Update now**), or in `server_updates.mode = automatic` it is approved at `server_updates.hour_utc`. The host updater `deploy/mdm-host-update.sh` (systemd timer, API token with `server.update`) polls `GET /api/v1/server-update/plan`, reports `started`, backs up the database, pulls the image **by digest**, tags it, sets `MDM_VERSION`, recreates the container, waits for the supervisor to report the new version running, and otherwise goes back to the previous version (`rolled_back`; migrations only add, so the old image runs on the newer schema; the dump is the last resort). A version with `min_from` above the running one must be reached through the versions between.

**Release pipeline.** `.github/workflows/release.yml`: on a `v*` tag, after ci succeeded, it collects every architecture's packages, builds and signs the index (repository secret `MDM_INDEX_KEY`), creates the GitHub Release with the packages, `agent-index.json`, `.sig` and `SHA256SUMS` (so `releases/latest/download/agent-index.json` is always the master list), and pushes `ghcr.io/<owner>/mydm:<version>-agents` and `latest-agents`.

**API and audit.** `/api/v1/agent-updates` (overview), `…/groups/{id}`, `…/now`, `…/releases/{v}/halt|resume`, `/api/v1/agent-source/refresh`, `…/packages/{sha256}/fetch` (`agent_update.manage`: Owner, Admin; viewing `app.view`); `/api/v1/server-update` (view `setting.view`, approve `server.update`: Owner), `…/{id}/cancel`, `…/plan`, `…/{id}/report`. Every change is audited (`agent_update.*`, `agent_release.halt|resume`, `agent_source.*`, `server_update.*`). Tables: migration `20261201000050`. Test: `agent/mdm-agent/tests/updates.rs`.

## Backlog: requested changes

Asked for by the owner and not designed in full yet. Each gets a short spec the owner approves before code (AGENTS.md §7); status is tracked in `TODO.md`. Every item follows the versioning, key-rotation and older-agent rules (AGENTS.md §2).

- **Server sizing and feature recommendations** (owner, 1 Dec 2026). Memory, disk and network per feature with recommendations to stay within a 2–4 GB target; built: the Settings panel and `/system/v1/resources`; planned: runtime switching of features through the supervisor and the sizing step of first-run setup. Design: "Server sizing and feature recommendations".
- **First-run setup, recovery and system status in the web admin** (owner, 30 Nov 2026). New server, adding a high-availability node, restore from backup, repair and upgrade, all in the browser with no scripts; boot and upgrade progress shown in the web admin. Includes the backup system in the console (targets incl. immutable S3 and offline USB copies, schedules, retention, per-backup data keys wrapped to rotatable backup keys, weekly verified restores, alerts). Design and open decisions (6 decided: one recovery-kit copy first): "First-run setup, recovery and system status in the web admin".

- **Agent package metadata from the binary.** When a desktop agent release is uploaded, the server reads version, architecture, package flavour and OS requirements from the file itself (MSI Property table and PE version resource, `.deb` control, `.rpm` header through `mdm-pkginfo`; Android through `mdm-apk`) and fills the form; manual input is only a confirmation, and a mismatch with the signed `agent_release@1` envelope refuses the upload.
- **User management in the console.** Pages to create, import (CSV with a dry run), modify and delete users: console admins (local accounts, roles, scopes, second factors, forced security keys, password reset, sessions revoked on delete) and device users (device users built on main (from `feature/device-users`, merged 30 Nov 2026): see "Device users"; console admin accounts still to do). Deleting or demoting the last Owner is refused. Every change is audited and guarded by new RBAC permissions (`users.view`, `users.manage`).
- **App catalog import.** Add apps from Google Play (package name; the device installs from the Play Store, or in AMAPI mode managed Google Play does; built on `feature/android-app-sources`, see "App catalog import from Google Play and F-Droid"), from F-Droid repositories (same branch), from a URL (downloaded on `mdm-staging`, hashed into the content store, never fetched by devices), and from Chocolatey, NuGet and winget (the `mdm-feeds` clients from upstream app updates). Imported items land unapproved in the catalog.
- **Upstream app updates.** New versions from Chocolatey, NuGet and winget are fetched on staging, held in quarantine for a safety delay, then approved automatically or by an admin per app or ring (on main since 30 Nov 2026, from `feature/app-upstream-updates`).
- **Malware scan before approval.** Staging scans every converted package with ClamAV (a site-run clamd) and/or VirusTotal (hash lookup for every feed; for public feeds also the download URL, and an upload when turned on; private feeds never send more than the hash) before a version can be approved; block or warn, results on the App updates page. Design: "Malware scan of staged packages before approval" (owner, 1 Dec 2026).
- **Paging on every list.** Every console list offers 10, 25, 50 or 100 rows per page (remembered per list in the browser) over the API's cursor pagination, with next/previous and a total where the API can count cheaply.
- **Signing key revocation guard.** Revoking or retiring a signing key is refused when no other key of the same role and tenant would remain valid (`active`, or `next` listed in a published manifest); the console explains why and offers to activate a replacement first. The emergency path still revokes at once once a replacement exists.
- **Native Windows MDM (MS-MDE2 and MS-MDM) where feasible.** Windows' built-in MDM client enrolled silently by the agent or by the user, managed over OMA-DM through CSPs as one more route beside the agent; Rust only, no Microsoft cloud. Design: "Native Windows MDM: MS-MDE2 enrollment and MS-MDM (OMA-DM)".
- **Web apps as installable apps.** Wrap a web site as an app on Windows, Linux and Android with a proper name, icon and manifest, uninstallable the normal way and tracked in the MDM like other apps. Design sketch in "Web apps as installable apps" (owner, 30 Nov 2026).
- **Embedded Linux (Yocto Project).** The Linux agent in Yocto images through the layer `yocto/meta-mydm` (built 1 Dec 2026 on `feature/yocto`; design in "Embedded Linux (Yocto Project)"). Still to do: AArch64 builds, OTA updater settings.
- **On-request admin rights with optional autogrant.** Users ask for temporary local admin rights from the tray; an admin approves, or policy grants automatically for chosen users, groups or durations, always audited and expiring offline (on main since 30 Nov 2026, from `feature/temporary-admin`, contract §18).
- **Remote assistance through Apache Guacamole** (owner, 1 Dec 2026). Users ask IT for help from the tray; admins see or control the desktop from the console over RDP, VNC or SSH through `guacd`, reaching devices behind NAT through a tunnel the agent opens, with consent, short-lived credentials, recording and audit. A plugin in the layered default image, with Tailscale or Headscale as a second route and optional recording to the content store or a mapped path (owner, 1 Dec 2026). Design: "Remote assistance (Apache Guacamole)" and "Tailscale and Headscale details in the MDM"; build plan phase 16.
- **Application allow and block lists** (owner, 2 Dec 2026). Per-policy allow or block lists for Windows, Linux and Android built from apps the inventory has seen; training per group or for one device for a set time, then a suggested list; auto-approve rules and add/link from training, inventory and events; listed apps matched to feed packages so they stay updated; audit then enforce (App Control for Business / AppLocker, eBPF BPF LSM with fanotify fallback and package pins, Android device-owner suspend/hide); notifications to admins and optionally users; exceptions. Design: "Application allow and block lists (app control)".

## Build plan

The phased build guide, moved here from `README.md` on 30 Nov 2026 (older notes and code comments that say "README phase N" mean the phases below). Nov 25, 2026 · @Lo Yat Piu

The MDM is built in fifteen phases by AI agents, with one person reviewing. The admin console, Android agent, app distribution and configuration still come first, with the Android pilot ending in week 21. Go-live follows after week 42 on one AI track, or after week 32 with two tracks in parallel; clustering, multi-tenant provider features and file sync follow in about 3 more weeks, side by side. Android AMAPI mode (phase 13) is an optional 3–4 weeks after the Android pilot, on either track, and the built-in WSUS endpoint (phase 14) an optional 3–4 weeks after phase 7. Each phase ends with something tested on the Android emulator or VMware VMs. The design behind every phase is in Doc.

**Stack:** Rust for the server (services from one Cargo workspace: supervisor, gateway, API, device, broker, PKI, signer, content, mirror, updates, worker, staging) and for the Windows and Linux agent; PostgreSQL; a TypeScript web console; Java for the Android agent; C++/WinRT with WinUI 3 for the Windows company portal; Headscale for the optional mesh.

### Timeline

Android is usable after the pilot ends in week 21, and everything is live after week 42 on a single AI build track.

&#91;embedded content: build timeline · Android first, one AI build track\]

The core platform and the two agent phases are the longest at 5 weeks each, because they now carry tenancy, PKI, recovery, compliance and location. Running two AI tracks in parallel brings the Android pilot to week 16 and go-live to week 32 (see the last section). These are estimates; review time and real-device testing set the pace, not code generation.

### Review findings and changes in this revision

The scope has roughly doubled since the first timeline, so the old 29-week plan no longer held. This revision re-sizes and re-orders the phases; the Android-first order stays.

| Finding | Change |
| --- | --- |
| Phases 1, 3, 5 and 6 each carried 2–3× the work their weeks allowed (multi-tenancy, PKI, recovery, storage, compliance, location, eBPF, USB, native Linux UIs were all added later) | Split into 12 phases with new estimates: Android pilot ends week 21, go-live after week 42 on one track; week 32 with two tracks |
| Some tasks sat in the wrong phase (time service under the desktop agent, Android USB rules under desktop, "all platforms" recovery under Android) | Each task now sits with the component that builds it; cross-platform work is split per agent |
| Console work for new features was missing (storage, settings, certificate health, compliance, location map, inventory timeline) | Console screens are listed in the phase that delivers each feature |
| The phase 0 spikes didn't cover the newest risks | Added spikes for the embedded MQTT broker under load, BPF LSM on target kernels, Android foreground-service limits and Launcher3 builds |
| The security review didn't name the newest attack surfaces | Phase 9 now covers tenant isolation, the recovery endpoint, the supervisor, eBPF programs and the USB and compliance engines |
| Stale references: Mosquitto in the repository layout, the desktop portal as Tauri-only, "nine phases" | Repository layout, lead and timeline updated |
| The test lab lacked KDE and Xfce desktops, USB passthrough, GPS simulation, clock changes and a multi-node cluster | Added to the test lab |
| Clustering and multi-tenant provider features were scheduled together after go-live | Kept after go-live, as phases 10 and 11, running in parallel |

### Month 1: Android MVP

In 4 weeks with Claude Max, the realistic target is a working Android prototype for lab or internal use: admin console, fully managed Android agent, basic configuration and app distribution. It is a thin slice through phases 0–4, not a release; it is not safe for real fleets until the security review in phase 9.

| Week | Build | Done when |
| --- | --- | --- |
| 1 | Day 1: fix the device API contract, policy schema and signing format. One mdm container with the supervisor and the gateway, api, device, pki, signer and content services, plus PostgreSQL: enrollment tokens, MDM CA and device certificates, signed policies, `/device/v1/sync` with HTTPS polling. Console skeleton with admin sign-in and 2 roles (Admin, Read-only) | A test client enrolls, gets a certificate and pulls a signed policy |
| 2 | Android agent, fully managed mode only: QR provisioning with optional Wi-Fi, polling with backoff, passcode, screen timeout, restrictions, Wi-Fi (WPA2/WPA3 personal), CA certificate, silent APK install, lock and wipe | An emulator enrolls by QR and applies a policy set in the database |
| 3 | Console: devices list and detail, policy forms from schemas, publish and roll back, QR generator, app upload with required/available assignment. Android: app store screen, simple kiosk with its own basic launcher (allowed apps only, admin PIN exit) | An admin configures a phone and pushes an app entirely from the console |
| 4 | Testing on emulators and 1–2 real phones, with the server network cut off; fix what breaks; short admin guide; demo | Checklist below passes |

**End-of-month checklist:**

- [ ] A factory-reset phone enrolls by QR with Wi-Fi from the QR, and no internet
- [ ] Passcode, screen timeout, restrictions, Wi-Fi and CA certificate apply and re-apply after drift
- [ ] A required app installs silently; an available app installs from the store screen; an update reaches selected phones
- [ ] A multi-app kiosk survives a reboot and exits with the admin PIN
- [ ] A tampered or older policy is refused
- [ ] Lock and wipe work from the console

**Left for after month 1:**

- Work profiles (BYOD and company-owned)
- MQTT push (polling only in month 1)
- OIDC, full RBAC and approvals
- Offline unlock codes and the Launcher3-based kiosk
- 802.1X and client certificates
- Windows, Linux, WSUS and mirrors
- Webhooks, mesh VPN and the security review

**Running it with Claude Max:**

- Use 3 parallel Claude Code sessions, one each for the server, the console and the Android app, each in its own git worktree, all built against the day-1 contract.
- Have each session write tests before code, and run the emulator tests from scripts after every change.
- Plan work around Max's usage limits: queue long jobs such as emulator test runs so a limit doesn't stall all three sessions at once.
- Spend your own time on reviewing changes to signing, certificates and enrollment, and on testing with real phones.

After month 1, continue with the remaining items of phases 1–4, then the Android pilot, as in the timeline above.

### Working rules

AI agents write all the code, tests, documentation and test runs. One person sets priorities, approves specs, reviews security-relevant changes and makes the go/no-go calls. Every phase follows the same loop.

1. **Spec first:** an AI agent drafts a short spec per feature (inputs, outputs, failure cases) and the JSON Schema for any new setting type; the person approves it.
2. **Tests next:** the agent writes tests from the spec before the code. Tests on security paths (signing, mTLS, RBAC, offline codes, secret storage) are reviewed by the person.
3. **Small changes:** one plugin or one API area per pull request. A second AI agent reviews every change; the person also reviews anything on a security path.
4. **Automated device tests:** every change runs against the emulator and VMware VMs from scripts (see the test lab below), not only unit tests.
5. **Done means:** tests pass in CI, the feature works with the network cut off, the audit log records it, RBAC guards it, and the API spec documents it.

Because AI does the building, the schedule is limited by review, device testing and pilots, not by typing speed. Week numbers below assume that setup.

**Repository layout:** `server/` (Rust workspace: supervisor, one crate per service, shared crates), `agent/` (Rust workspace: core, plugin API, one crate per plugin, eBPF programs), `android/` (Java agent and Launcher3 fork), `console/` (web UI), `ui/` (`mdm-ui-core`, Windows WinUI 3 app in C++/WinRT, GTK app, Qt app, GNOME Shell extension), `deploy/` (Docker Compose, FreeRADIUS and Headscale options), `schema/` (policy and setting schemas), `docs/`.

**Test lab (ready in phase 0):**

| Target | Environment | How the AI agents drive it |
| --- | --- | --- |
| Android | Android Emulator: Google APIs images at several API levels (oldest supported to latest), plus a Google Play image for BYOD | Headless emulator in CI, `adb`, UI Automator tests, snapshot reset before each test; `dpm set-device-owner` for fast setup; QR flow through the emulator's virtual camera scene |
| Windows | VMware Workstation: Windows 11 with virtual TPM (needs VM encryption), Windows 10, Windows Server | `vmrun` to revert snapshots, start VMs, copy files and run PowerShell inside the guest |
| Linux | VMware Workstation: Ubuntu LTS with GNOME, Ubuntu server, Rocky or AlmaLinux | `vmrun` or SSH; snapshot per test |
| Server | Docker Compose on the host or in a Linux VM | `docker compose`, API test suite |
| Offline network | VMware host-only network with no internet; the emulator reaches the server through host port forwarding | Scripts switch the host firewall to simulate offline and flaky links |
| 802.1X | FreeRADIUS container and `eapol_test` in a Linux VM | Checks EAP-TLS and PEAP sign-in without a radio |
| Linux desktops | VMware: GNOME, KDE Plasma and Xfce VMs | UI automation through the accessibility bus; screenshots compared per desktop |
| USB, location, clocks | VMware USB passthrough of test sticks; emulator GPS simulation; VM and emulator clock changes | Scripts attach and detach USB devices, replay GPS tracks and move clocks past certificate expiry |
| Cluster and file shares | Three server VMs plus a witness; a Samba/NFS file server VM for user profile shares | Fault injection by stopping VMs and cutting virtual networks |

**What the emulator and VMs can't prove** (checked on real hardware in the Android pilot and phase 8):

- Real Wi-Fi joining a WPA-Enterprise network: the emulator only has a simulated network, and VMs only see wired networking.
- Phone-maker differences (for example Samsung and rugged devices), battery-saving effects on MQTT and shutdown broadcasts.
- Scanning a printed QR code with a real camera.
- A physical TPM, BitLocker and Secure Boot on real firmware.
- Real GPS, power-button behaviour and last-gasp reports on low battery.
- USB control with real phones, keyboards and storage plugged into physical ports.
- eBPF on the physical kernels you deploy.
- Speed on low-end phones.

### Phase 0 — Foundations and risk spikes (weeks 1–3)

Set up the project and prove the riskiest assumptions before building on them. A failed spike changes the plan now, not in month 6.

- [ ] Monorepo and CI for Rust, Java and web; release signing for APK, MSI, .deb and .rpm
- [ ] Contracts fixed: policy envelope (canonical JSON, `format` and `kid` fields), setting JSON Schemas with `type@major` versions, `/device/v1` OpenAPI spec and `/device/discovery` document, versioned MQTT topic list (`mdm/v1/{tenant}/…`), versioning and fallback rules with a compatibility matrix, key manifest format and key roles, offline unlock algorithm with shared test vectors
- [ ] Test lab ready (see Working rules)
- [ ] **Spike:** QR provisioning from a local HTTP URL with Wi-Fi in the QR, fully managed and company-owned work profile, on the emulator
- [ ] **Spike:** BYOD work profile created by the company portal app; silent APK install in each mode
- [ ] **Spike:** AMAPI on a Google Play emulator image: bind a test enterprise, enroll with an AMAPI token, patch a policy, run the Java app as an extension app (AMAPI SDK) and receive a Pub/Sub status
- [ ] **Spike:** Launcher3 fork builds outside the AOSP tree and runs as the home app
- [ ] **Spike:** `clearDeviceOwnerApp`, `resetPasswordWithToken` and foreground-service time limits on current Android versions
- [ ] **Spike:** embedded MQTT broker (rumqttd) holding 2× the target device count with certificate auth
- [ ] **Spike:** BPF LSM availability and an Aya test program on Ubuntu LTS and RHEL 9 kernels, Secure Boot on and off

**Exit:** contracts reviewed and frozen; every spike has a written pass/fail and, where it failed, the fallback chosen.

### Phase 1 — Core platform (weeks 4–8)

Build the server foundation every later phase relies on. Cross-cutting pieces (tenancy, settings, storage limits) go in now because retrofitting them is far more expensive.

- [ ] `mdm` container: `mdm-supervisor` (start, restart, logs, health, roles) and the gateway, api, device, broker, pki, signer and worker services from one Cargo workspace; Unix sockets with per-service users; PostgreSQL with a role per service; migrations on start
- [ ] Tenant-ready data model: `tenant_id` and row-level security on every table; one default tenant
- [ ] Built-in PKI: setup wizard with offline root and intermediates, device certificates, CRLs, cross-signed rotation, per-tenant CA; per-tenant trust root, key manifest and policy, command and release signing keys, each with a `kid` and a rotation procedure; key-encryption key for secrets at rest with versioned data keys
- [ ] Enrollment tokens with use limits; device registry; per-device offline secret
- [ ] Policy store: drafts, immutable versions signed once per group version, group assignment with priority, scopes; deterministic merge crate shared with agents; plan verification with merged-policy hash cache per group set and short-lived signed approvals; cacheable manifests with ETags
- [ ] Device API, sync endpoint, MQTT topics and ACLs, signed commands with expiry (command key), version negotiation and fallback through `/device/discovery`, shared backoff library; ingest queue (partitioned, claimed with SKIP LOCKED in batches), per-device outbox, rollout pacing and Retry-After back-pressure; per-service connection pools and CPU shares from the supervisor; append-only partitioned tables, batched COPY, summary tables instead of counters
- [ ] Recovery endpoint for expired certificates; signed server timestamps
- [ ] Settings registry with levels and roles; `agent_config` delivery; dependency framework (declared requirements, checks, setup steps, states) with supervisor-run server setup and a console readiness report
- [ ] Storage budget and log controls library (shared with agents)
- [ ] Users, groups, MFA, break-glass owner; RBAC with built-in roles and scopes; OIDC for admins and BYOD enrollment
- [ ] REST API with OpenAPI spec; hash-chained audit log; events outbox
- [ ] Nightly backups with WAL archiving and weekly restore test

**Exit:** a test client enrolls, pulls a signed policy, gets a command over MQTT and by polling with the broker stopped, renews an expired certificate through the recovery path; a Read-only token can't publish; a backup restores into a scratch database.

### Phase 2 — Admin console MVP (weeks 9–10)

Give admins a working console early, so every later feature is configured and tested from the UI.

- [ ] OIDC sign-in; role-aware navigation (the server still checks every request)
- [ ] Console look and feel: bundled icon set, platform badges, app icons from packages, dashboard, tabs (PLAN.md, Console look and feel)
- [ ] Local accounts with second factors: TOTP, HOTP, WebAuthn/FIDO2 security keys (U2F keys included) and recovery codes (PLAN.md, Console sign-in)
- [ ] Devices: list, filters, detail page with status, compliance per setting, last check-in and channel
- [ ] Policies: forms generated from schemas, draft → publish, history and diff, assign, roll back
- [ ] Enrollment: tokens, QR generator with optional Wi-Fi and mode choice, BYOD link; Enroll page with Windows (PowerShell) and Linux (bash) tabs, the tab matching the browser's platform opened first (one-liners go live with the desktop agent in phase 5)
- [ ] Users, groups, OIDC mappings, roles and scopes
- [x] Settings page generated from the registry (server settings and the console's own sign-in settings: built 30 Nov 2026 on main (from `feature/server-settings`, merged 30 Nov 2026), see "Global server settings page"; two-admin approval and export/import built; device-side agent timing with device-group levels built, see "Device-side settings and group levels"; a device level and the provider level still to do); Storage page; certificate health view
- [ ] Remote actions: lock, sync, wipe, message, unenroll (queued until next connection) and the unenrollment request queue; offline unlock page

**Exit:** an admin builds a passcode policy, assigns it and generates an enrollment QR entirely in the console; a Helpdesk user can lock a device but not edit policies.

### Phase 3 — Android agent and configuration (weeks 11–15)

Build the Java agent for all three Android modes with the full configuration set. Each Android setting schema declares its AMAPI `Policy` field and uses AMAPI names and values where they overlap, so the same policies work in AMAPI mode later (phase 13).

- [ ] QR provisioning with optional Wi-Fi and CA pin; provisioning activities; enrollment by token or OIDC
- [ ] Modes: fully managed, BYOD work profile, company-owned work profile; settings applied per scope
- [ ] Configuration: passcode, screen timeout, restrictions, CA and client certificates, Wi-Fi with WPA-Enterprise/EAP, system update policy, pinning mode, time and time zone
- [ ] MQTT in a foreground service, HTTPS polling as a scheduled job, backoff and network-change retry
- [ ] Remote actions: lock, wipe, passcode reset, remove work profile, unenroll (release, retire, wipe); user unenrollment requests
- [ ] Offline unlock screen (exit kiosk, unenroll, reset passcode, exit lost mode) with lockout and audit upload
- [ ] Recovery behaviour: expired-certificate path, impossible-clock detection, "Re-enrollment needed" screen, action after long loss of contact
- [ ] Compliance checks on Android: passcode, encryption, restrictions, patch level, verified boot; audit and enforce; actions
- [ ] Inventory with hardware details and event-driven app changes; capability reporting and on-device dependency setup for Android options
- [ ] UI: settings view, native progress notifications, install prompts with snooze and deadline, storage budget and log controls
- [ ] USB: attach monitoring and class restrictions

**Exit:** an emulator per mode enrolls, gets its policy, EAP-TLS profile and certificate (authentication checked with `eapol_test`), fixes drift, shows progress and an install prompt, and recovers after its clock is moved past certificate expiry.

### Phase 4 — Android kiosk, location and app distribution (weeks 16–19), then Android pilot (weeks 20–21)

Finish everything the Android MVP needs, then pilot it.

- [ ] Kiosk launcher (Launcher3 fork): allowed apps only, locked layout, single- and multi-app, admin gesture, timed exit and re-entry, progress banner, optional settings and store buttons
- [ ] Location: GPS and Wi-Fi site mapping, scheduled, shutdown and last-gasp reports, lost mode, power menu hidden in kiosk and lost mode; console map
- [ ] Shared devices: secondary and ephemeral users on devices that support them, provisioned remotely
- [ ] Content store and signed bundle import/export
- [ ] App catalog: APK upload, versions, detection; required and available assignments; update all, update selected, force now, pin, uninstall; allow and block lists (`android.app_control@1`: suspend, hide or uninstall, allow list by hiding, training from installed packages; see "Application allow and block lists")
- [ ] App store screen in every Android UI with install requests and approvals
- [ ] Roaming and metered detection, download rules, user pause up to 7 days
- [ ] Inventory history: current copy, change log, hardware components, monthly snapshots; console timeline and as-of view
- [ ] Replace device for Android
- [ ] `PolicyBackend` interface in the Java app with the `DpcBackend` implementation, and `offline` / `gms` build flavours (the `offline` flavour has no Google libraries), so AMAPI mode can be added in phase 13 without touching the settings code
- [ ] Catalog accepts desktop formats (MSI, MSIX, EXE, .deb, .rpm) for later phases

**Android pilot (2 weeks):** 10–15 emulators across all modes plus 2–3 real phones with friendly users; fix what it finds before desktop work starts.

**Exit:** a required app installs silently with no internet; a forced update reaches selected phones within one sync; a kiosk survives reboot; lost mode reports location; a replaced phone gets its predecessor's configuration.

### Phase 5 — Windows and Linux agent (weeks 22–26)

Build the Rust agent for desktops and servers on top of the server, console and catalog proven with Android.

- [ ] Core: policy verify, downgrade refusal, local state, content cache, MQTT, HTTPS polling, backoff, network-change triggers, pinning modes, recovery path, clock checks, storage budget; capability reporting and dependency setup (packages from the mirror, Windows features, boot settings, restarts through install prompts, clean-up of MDM-installed dependencies)
- [ ] Enrollment: token and OIDC (browser with PKCE, device code on headless Linux); keys in the TPM where present; one-line enrollment: hash-checked `/mdm/install.sh` (detects Debian/Ubuntu, RHEL family, Fedora, openSUSE/SLES and architecture) and `/mdm/install.ps1` (edition, architecture, elevation), `POST /api/v1/enrollment/one-liners`
- [ ] Plugins: password, screen-lock, hardening and Windows group policy, firewall, certificates with Windows system and user scopes, Wi-Fi and wired 802.1X, inventory with hardware details, apps, app-control, time sync, location and lost mode, power-off locking
- [ ] Windows group policy without a domain: native `Registry.pol` writer, per-user local policies, ADMX/ADML sync from clients into a central template store with supported-on reporting, staging import of vendor templates, capture of a reference PC's policy, GPO backup import, preference replacements (drives, printers, shortcuts, tasks), console policy editor
- [ ] Remote actions: lock, password reset, account unlock, rotating local admin password, unenroll with self-uninstall
- [ ] Credential vault: device admin accounts rotated with escrow-before-change, versioned history, rollback and backup-restore detection, audited and approval-gated views (PLAN.md, Credential vault)
- [ ] User profiles: create and remove local user profiles remotely; home folder, roaming profile and folder redirection to a configured network share (SMB on Windows; NFS or SMB on Linux); REST API for profiles and file shares; offline handling (Windows Offline Files in always-offline mode, profiles created while the share is reachable, Linux sync mode with conflict copies, unsynced-change alerts); home folder creation on a Linux NAS by mdm-worker over SSH with a restricted mdm-homes helper (folder, permissions, quota, Samba account, random per-user share password stored by the agent); test with a Samba VM and by stopping it mid-session
- [ ] Disk encryption status and key escrow (BitLocker with virtual TPM, LUKS)
- [ ] Replace device for Windows and Linux
- [ ] Windows service, systemd unit; MSI, .deb, .rpm; signed self-update with rollback; local socket API; `mdm-agent status`, `apps`

**Exit:** a Rocky VM enrolls by pasting the console's bash one-liner and a Windows Server VM by the PowerShell one-liner; a tampered bootstrap script is refused; Windows 11 and Ubuntu VMs enroll with OIDC, apply the baseline, install a catalog app, get a provisioned user whose Documents folder lives on the lab file share, and keep enforcing with the network disconnected.

### Phase 6 — Compliance engine, USB control and Linux eBPF (weeks 27–29)

Add the deeper security controls for desktops once the base agent is stable.

- [ ] Compliance engine on Windows and Linux: registry, security and audit policy, service, file, sysctl, package and mount checks; remediation through plugins; audit and enforce; tailoring and exceptions
  - Core library done in `mdm_core::compliance` (rule model, evaluation, score, tailoring, exceptions, remediation plan)
  - Agent probes for registry, file, service, sysctl and package checks and a local audit command `mdm-agent compliance <profile.json>` (on main since 30 Nov 2026, from `feature/compliance-probes`, 30 Nov 2026), and profiles from the server as `desktop.compliance_profile@1` (contract §20): audit and enforce, schedule, check on request, results API, import endpoint; framework references (CIS, PCI DSS 4.0, NIST 800-53) and checks for security/audit policy, user rights, mount options, kernel modules and regex file lines, Windows and Linux baseline templates; console Compliance page and device section; lab run on Ubuntu 24.04 13/13 (`server/deploy/lab-compliance-test.sh`, 30 Nov 2026); still to do: security/audit policy and mount checks, evidence reports, compliance actions, a Windows VM run of enforce mode
- [ ] Rule import: XCCDF/OVAL (CIS content from your SecureSuite membership, ComplianceAsCode, Microsoft baselines, STIGs) converted on the server
  - Import stub in `mdm_core::compliance::scap`: single-test OVAL definitions convert, everything else goes to manual review
- [ ] Compliance actions including RADIUS quarantine VLAN; fleet dashboard, failing-rule report, signed evidence reports
- [ ] `usb-control`: event logging, class rules, VID:PID and serial allow/block lists, audit mode, exception requests through the shared notification / dialog / tray and approval flow (Windows installation restrictions, Linux kernel USB authorization)
- [ ] App control on Windows and Linux ("Application allow and block lists"; built on `feature/app-control` 2 Dec 2026, lab runs on Windows 11 and Ubuntu 13/13 each; eBPF still to do): training per group and per device for a set time, suggested lists, auto-approve rules, feed matching, WDAC audit and enforce, Linux package pins, notifications and exceptions
- [ ] Linux eBPF (Aya): kernel detection; BPF LSM execution control and USB write blocking; per-app network rules and connection inventory; activity monitoring; agent self-protection; fanotify, mount and nftables fallbacks

**Exit:** a CIS Level 1 profile in audit mode scores both VMs, enforce mode raises the score, a blocked USB stick is refused and logged, and an unlisted program is blocked on Ubuntu with eBPF and with the fanotify fallback.

### Phase 7 — Updates, app feeds, mirrors and desktop UIs (weeks 30–34)

Bring OS updates, desktop app sources and the desktop user apps online.

- [ ] **Spike first:** parse `wsusscn2.cab` in Rust; offline scan and install of a cumulative update on Windows 10, 11 and Server VMs
- [ ] **Spike:** minimal MS-WUSP endpoint in `mdm-updates`, running in the Linux container, that a Windows 10, 11 and Server VM scans, downloads from and installs one cumulative update and one locally published MSI (signed in Rust) from
- [ ] **Spike:** download a Microsoft 365 Apps build from the Office content delivery network in Rust on Linux; otherwise fall back to an agent job on one managed Windows PC
- [ ] Optional, for sites that already run WSUS: `wsus-publisher` agent plugin on the WSUS host (local publishing of MSI/MSP/EXE apps and the agent MSI, signed with the code-signing CA; target groups and approvals mirrored from rings); `windows_update_source` setting; agent writes Windows Update policy values; results merged with agent reports; fallback to agent install
- [ ] `mdm-updates`: catalog parsing, supersedence, approvals per ring, .msu download on staging; agent offline scan and install; cached update pruning and component store cleanup
- [ ] Chocolatey and NuGet-format feeds: search, internalize, convert to native packages with helper-module fallback; nothing Chocolatey on devices
- [ ] winget source: sync `winget-pkgs` and private REST sources on staging, download and hash-check installers, convert to native packages with dependencies; no winget client needed on devices
- [ ] Microsoft apps: Microsoft 365 Apps through the Office Deployment Tool from a local source; Edge, Office MSI, .NET and Visual C++ from Microsoft Update metadata
- [ ] `mdm-mirror` for apt and dnf with the MDM's repo key; maintenance windows; edge and staging roles
- [ ] Windows company portal in WinUI 3 (C++/WinRT, linking mdm-ui-core through cxx, Windows App SDK self-contained, WinUI 3 Gallery as the design reference; app notifications with progress, ContentDialog prompts, Win32 tray icon; built on a Windows CI runner with Visual Studio build tools) and Linux UI agents (GTK4/libadwaita with optional GNOME Shell extension, Qt 6/Kirigami for KDE, Tauri fallback) on a shared `mdm-ui-core`
- [ ] Desktop progress notifications, install prompts (now, restart, shut down, at next shutdown, later) with deadlines, quiet hours and battery checks; user pause
- [ ] Console: update approvals and dashboards, desktop app assignments
- [ ] Driver updates (Windows updates "Driver updates from Windows Update"; devices never reach Microsoft; built on `feature/driver-updates` 2 Dec 2026, Windows 11 VM 10/10): spike of Microsoft Update Catalog lookups by hardware ID on staging; inventory section `pnp_devices`; candidate drivers as catalog kind `driver`; approval per group; staging fetches and checks only approved drivers into the content store under `drivers.cache_max_gb`; `windows.driver_updates@1` with install by `pnputil` where the driver ranks better, and rollback through the driver store

**Exit:** on the isolated network a Windows VM installs an approved cumulative update, a second Windows VM gets the same update and a catalog MSI through a lab WSUS server driven by the MDM, an Ubuntu VM patches from the mirror, a converted Chocolatey app installs with no trace of Chocolatey, a winget app and Microsoft 365 Apps install offline, and a user installs an app from the portal on GNOME, KDE and Windows.

### Phase 8 — Integrations, mesh, ACME and time service (weeks 35–37)

Add the features that connect the MDM to other systems and off-site devices.

- [ ] Webhooks: subscriptions, filters, signatures, retries, dead-letter, replay
- [ ] Approvals (four-eyes), custom roles, API token management, LDAP/AD sync
- [ ] **Spike first:** Tailscale client joins Headscale through system policies on a Windows VM and the emulator
- [ ] Mesh: Headscale, pre-auth keys at enrollment, `mesh-vpn` plugin, ACLs from groups, DERP relays
- [ ] ACME server in `mdm-pki` with account binding and name policies; built-in ACME clients
- [ ] `mdm-time` (ntpd-rs) with NTP and NTS; clock offset reporting
- [ ] FreeRADIUS option for offline sites
- [ ] Syslog/SIEM forwarding

**Exit:** a webhook receiver gets signed events; a wipe waits for a second admin; a VM on a separate network reaches the MDM through your relay; win-acme and certbot get certificates from the internal CA.

### Phase 9 — Security review, drills, full pilot and go-live (weeks 38–40, then pilot weeks 41–42)

Prove the system is safe and works on real hardware before it manages real devices.

- [ ] AI-run security review, every finding reviewed by a person: signing and keys, mTLS and pinning, the recovery endpoint, RBAC and approvals, tenant isolation, offline codes, secret storage, the supervisor and service sockets, eBPF programs, USB and compliance engines, upgrade bundles
- [ ] External penetration test; all high findings fixed
- [ ] Drills: backup and point-in-time restore, upgrade and automatic rollback, routine rotation of every key class in the key inventory, emergency revocation of a signing key, trust-root and CA rotation with devices that were offline throughout, an agent two releases old falling back to older API versions, expired-certificate recovery
- [ ] Load test with simulated devices at 2× the expected fleet and against the design targets (10,000 devices per node, 50,000 per three-node pool), including a mass reconnect after an outage
- [ ] Real-hardware check of everything the emulator and VMs can't prove (list in Working rules)
- [ ] Admin runbook and user guides
- [ ] Full pilot: 10–20 devices across all platforms and modes for 2 weeks

**Exit (go-live gate):** no open high-severity findings, all drills passed, real-hardware gaps closed, pilot devices stayed compliant, owner sign-off.

### Phase 10 — Clustering (weeks 43–45, after go-live)

Add clustering once a single node has run in production; it can move before go-live at the cost of about 3 weeks.

- [ ] Raft in `mdm-supervisor`: membership, leader election, mTLS between nodes, witness role
- [ ] PostgreSQL replication and automatic failover with fencing; one synchronous replica; local socket that always points at the primary
- [ ] Jobs claimed with row locks; leader-only schedules and CRL publishing; MQTT fan-out per node; content replication by hash
- [ ] Agents pick a home node by consistent hashing and fail over between nodes, as do edge caches (an active-active pool sharing one database can ship before full failover if load requires it); rolling upgrades with backward-compatible migrations
- [ ] Fault-injection tests: kill nodes, split the network, fill a disk, pull the primary mid-write

**Exit:** killing any one of three nodes, including the primary, loses no confirmed change; devices keep checking in; a minority node refuses to sign or publish.

### Phase 11 — Multi-tenant provider features (weeks 43–45, alongside phase 10)

The data model has been tenant-ready since phase 1; this phase adds the provider-facing side.

- [ ] Provider console: create tenants (CAs, keys, first owner), suspend, export, delete with key destruction
- [ ] Provider and tenant admin levels; time-limited support access with tenant approval and dual audit
- [ ] Per-tenant OIDC, LDAP, branding, enrollment addresses, MQTT prefixes, Headscale instances and RADIUS realms
- [ ] Shared catalogs, templates, update catalog and mirrors with per-tenant approvals
- [ ] Quotas, per-tenant job queues, usage reporting API
- [ ] Cross-tenant isolation test suite in CI

**Exit:** two tenants each enroll devices, push apps and publish policies; every cross-tenant test fails as it should; deleting one tenant leaves the other untouched.

### Phase 12 — File sync (about 3 weeks; after go-live, or before it if SMB shares aren't an option)

Add the agent's own sync engine for sites where SMB or NFS home folders don't fit.

- [ ] `mdm-files` service: chunked, deduplicated storage by hash; versions; recycle bin; per-user quotas; local volume, server-mounted NAS or S3-compatible back end
- [ ] Windows Cloud Files API provider in the user-session helper: sync root registration, placeholders, on-demand download with progress, pin and free-up-space, status icons, known-folder move
- [ ] Linux FUSE mount (`fuser`) with on-demand download and pinned folders
- [ ] Local cache within the storage budget: LRU eviction of uploaded files only; pinned files and unsynced changes kept
- [ ] Sync engine: change tracking, chunk upload and download, resume, conflict copies, exclusions, bandwidth limits, roaming and pause rules; optional app-settings sync
- [ ] Portal and console: version restore, recycle bin, usage and unsynced-change alerts

**Exit:** two VMs share a user's Documents through `mdm-files` with the network cut and restored, a conflict produces two copies, a deleted file is restored from the portal, an online-only file opens on demand from Explorer, "Free up space" empties the cache without losing anything, and only changed chunks cross the network.

### Phase 13 — Android AMAPI mode (about 3–4 weeks; after the Android pilot)

Add Google's Android Management API as a second Android backend for sites that can reach Google. Offline own-DPC mode stays the default. It can run on the agents track alongside desktop work, or after go-live.

- [ ] `mdm-amapi` service: tenant's Google credentials, AMAPI enterprise binding from the console, policy translation from the signed merged MDM policy per group set, commands, enrollment tokens, Pub/Sub device state; runs only where outbound internet is allowed (server role, or staging role with an mTLS link)
- [ ] `AmapiBackend` in the Java app's `gms` flavour, running as an AMAPI SDK extension app: company portal, settings view, app store screen, inventory extras, MQTT messages and local commands
- [ ] Mode chosen per enrollment (and per device group default); "not supported in AMAPI mode" shown in preflight for settings with no AMAPI field
- [ ] AMAPI `Policy` JSON import and export; translation test against AMAPI's discovery document in CI
- [ ] Kiosk in AMAPI mode with the MDM launcher as the kiosk custom launcher
- [ ] Service account key in the key inventory with its rotation drill

**Exit:** a Google Play emulator image and one real phone enroll in AMAPI mode, receive a passcode policy and a managed Google Play app from the console, report state back through Pub/Sub and the extension app, and an offline-mode phone in the same group keeps working unchanged.

### Phase 14 — Built-in WSUS endpoint (about 3–4 weeks; after phase 7)

Let Windows Update Agent use the MDM itself as its WSUS server, served from the `mdm` Linux container, so no site needs WSUS or Windows Server. This becomes the default Windows update source once it passes its exit test; until then devices use the agent path. Builds on the phase 7 spike.

- [ ] MS-WSUSSS client on staging: full update metadata for approved products and classifications (security, cumulative, optional, feature, driver), carried in the signed bundle
- [x] MS-WUSP endpoints: authorization, sync, update metadata, reporting; content served from the content store (`UpdateServiceUrlAlternate` settable). Interim in `mdm-device` (`feature/wsus-endpoint`, 30 Nov 2026); moves to `mdm-updates` behind `mdm-gateway`
- [x] `windows.update_source@1` points Windows Update at the MDM; the agent reports the Windows Update client ID
- [x] Approvals from `update_approvals` and the `os_updates` catalog table (with the app management work), optional updates and deadlines offered (`feature/wsus-approvals`, 30 Nov 2026; behaviour on a real client still to check)
- [ ] Rollback (`uninstall`) approvals; staging fetches approved update files
- [ ] Locally published MDM apps and the agent MSI offered through the endpoint, signed with the WSUS publishing certificate; then optional driver updates as locally published driver updates (Windows Update's Optional updates), beside the App store route built on `feature/driver-updates`
- [ ] Client-side targeting from rings and device groups; deadlines from maintenance windows; `wsus_builtin` and `wsus_preferred` sources
- [ ] Console: channel per device and per update, WSUS reporting merged into compliance
- [ ] Publishing certificate rotation drill

**Exit:** on the isolated network, Windows 10, 11 and Server VMs pointed at the MDM by the agent scan, download from the nearest edge cache and install an approved cumulative update, a driver update and a catalog MSI with no WSUS server present; blocking the endpoint makes the agent install the same items itself.

### Phase 15 — Network boot installs and recovery (about 3 weeks; after phase 5)

Install Windows and Linux over the network with the agent, the device's accounts and its apps, and bring a known device back to its last known state (PLAN.md, Network boot installs and recovery).

- [x] `mdm-netboot`: TFTP and optional proxyDHCP (TFTP done, proxyDHCP open); official netboot.xyz loaders imported by hash, generated `local-vars.ipxe`, `MAC-*.ipxe` and `menu.ipxe`
- [x] `/boot/v1` menu decisions: armed reinstall, registered hardware, known device (local disk), unknown hardware (pairing, enrolment code) (on main 30 Nov 2026; security review pending)
- [x] Boot images from vendor ISOs (ISO 9660 and UDF index, files and byte ranges by path), boot profiles (`boot_profile@1`), sessions with installer progress
- [x] Answer files (Debian preseed open): Ubuntu autoinstall, Rocky/RHEL kickstart, Debian preseed, Windows `unattend.xml` with `mdm-agent pe-install` in WinPE via wimboot; first-boot enrollment with a session token bound to the hardware
- [x] Recovery: reinstall armed from the device page, new record linked to the old one, apps and accounts back from policy; later the same record once Replace device keeps one
- [x] Console: boot images, profiles, registered hardware with CSV import, waiting machines with pairing approval, enrolment codes, running installs (built on main (from `feature/netboot`, merged 30 Nov 2026) except CSV import)
- [ ] Customised netboot.xyz build on staging (HTTPS pinned to the MDM root, admin sign-in at boot); `desktop.local_users@1`; Secure Boot path through signed shim/bootmgfw

**Exit:** on the isolated lab network, an empty Rocky VM and an empty Windows 11 VM PXE-boot, are paired from the console and come up enrolled with their accounts and catalog app; a registered Ubuntu VM installs with nobody at the keyboard; an enrolled VM whose disk was wiped boots, is reinstalled after an admin arms it and is compliant again under the same name and group; an unarmed known device boots its local disk.

### Phase 16 — Remote assistance (about 6–9 weeks; after phase 7 desktop UIs, Android part after phase 4)

Users ask IT for help from the tray; admins see or control the desktop from the console through Apache Guacamole (PLAN.md, Remote assistance (Apache Guacamole)). D1, D5 and the mesh decided by the owner (1 Dec 2026); D2–D4 and D6 as recommended unless the owner says otherwise. Needs contract §22 approved first; security review (tunnel, one-time accounts, SSH CA, recordings, mesh credentials).

- [ ] Plugin `remote-assist` and the layered image (`base`, `remote` with `guacd`, `mesh`; default tag carries all)
- [ ] Spike: console Guacamole client through `mdm-api`, RDP and SSH to lab VMs on the LAN, recording to the content store and to a mapped path, playback
- [ ] Contract §22, `remote_session` commands, agent reverse tunnel, `mdm-remote` (interim in `mdm-device`), consent and requests in the tray, console page, RBAC, audit, encrypted recordings
- [ ] Linux SSH with short-lived certificates from the SSH user CA (key inventory, rotation test)
- [ ] Windows: session helper for attended VNC with the secure desktop (D3), RDP with a one-time account
- [ ] Linux desktops: X11 `x11vnc`, Wayland portal (GNOME, KDE), `xrdp`
- [ ] Android: view-only MediaProjection, then control through an accessibility service
- [ ] Mesh route: Headscale (built in or external) and Tailscale, device mesh records and matching, server node, ACLs, `auto` route

**Exit:** see "Remote assistance (Apache Guacamole)" → Delivery.

### Phase 17 — Rust engines for remote assistance and the mesh (about 8–12 weeks; after phase 16)

Replace the C `guacd` and the Go Headscale with Rust services inside the MDM (PLAN.md, "Rust instead of `guacd`" and "Rust instead of Headscale"). Security review: both are network-facing parsers.

- [ ] `mdm-guac`: Guacamole protocol to the console over a Unix socket, recordings in the Guacamole format; back ends VNC (own RFB client), SSH (`russh`, terminal emulator, font rasteriser), RDP (IronRDP); `remote.engine.<protocol>` switch per protocol
- [ ] Same lab tests as phase 16 on the Rust engine for each protocol, then `guacd` and its libraries leave the `remote` layer
- [ ] `mdm-mesh`: Tailscale-compatible control server (Noise transport, registration, map responses, ACL packet filter, key expiry) and a Rust DERP relay, reading node records and ACLs from the database
- [ ] CI against every supported Tailscale client release; pilot with `mesh.mode = builtin`, Headscale kept as the fallback

**Exit:** a Windows 11 VM (attended, through a UAC prompt) and a Linux VM (VNC and SSH) are helped over the Rust engine with recordings playing back; Tailscale clients on Windows, Linux and the emulator join `mdm-mesh`, reach each other directly and through the Rust relay, and the mesh route works; no `guacd` in the image.

### Running two AI tracks in parallel

Two groups of AI agents can work at once, one on the server and console and one on the agents. The Android pilot then ends in week 16 and go-live follows after week 32, provided the reviewer keeps up with two streams of changes.

| Weeks | Track A: server and console | Track B: agents |
| --- | --- | --- |
| 1–3 | Phase 0 together | Phase 0 together |
| 4–8 | Phase 1 core platform | Phase 3 Android agent, against a mock server until week 8 |
| 9–10 | Phase 2 console MVP | Phase 3 finish |
| 11–14 | Phase 4 server side: content, catalog, assignments, inventory history, location map | Phase 4 Android side: kiosk launcher, location, installs, store screen, pause |
| 15–16 | Android pilot together | Android pilot together |
| 17–21 | Phase 7 server side: update catalog, app feeds, mirrors, edge and staging | Phase 5 Windows and Linux agent |
| 22–24 | Phase 8 integrations, mesh, ACME, time service | Phase 6 compliance, USB, eBPF |
| 25–27 | Phase 6 server side: rule import, dashboards, evidence reports | Phase 7 desktop UIs: Windows portal, GTK and Qt apps |
| 28–30 | Phase 9 together: security review, drills | Phase 9 together |
| 31–32 | Full pilot and go-live gate | Full pilot |

Phases 10 and 11 then run in parallel, one per track, in weeks 33–35.

**Contract between the tracks:** the `/device/v1` OpenAPI spec, the versioned MQTT topic list, the setting schemas and the key manifest format, fixed in phase 0. Changes must be additive within a version (see Versioned APIs and backward compatibility in `PLAN.md`). Changes need the reviewer's approval before either track builds on them.

## Risks and open decisions

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Server or signing key compromised | Attacker controls every device | Offline trust root and release key, policy key on a hardware token, role-limited command key, emergency key revocation through the key manifest, MFA, two-admin approval, audit chain |
| Bad policy bricks devices | Lockouts, lost access | Pilot ring first, agent keeps last-known-good policy, local break-glass admin |
| Android phone models behave differently | Features fail on some devices | Test 2–3 target models from phase 0; prefer Android Enterprise Recommended devices |
| Offline Android OS updates | Phones fall behind on patches | Choose AOSP-based or OEM devices with offline OTA support, or accept manual updates |
| Windows patch size and supersedence | Storage growth, wrong patches | Keep only the latest cumulative update per build; prune on a schedule |
| AI-written code with subtle bugs | Security holes in a high-trust system | Tests for every setting type, code review on security paths, external pen test before rollout |

**Open decisions:**

- [ ] Is one connected staging machine allowed?
- [ ] Which Android devices: Google-certified phones, rugged devices or AOSP builds?
- [ ] Which sites, if any, may reach Google and use AMAPI mode, and does the organization need registration in Google's Android Enterprise programme?
- [ ] Windows: agent only, or native MDM enrollment as well?
- [ ] Identity source: built-in users only, or sync from Active Directory/LDAP?
- [ ] Expected fleet size, which sets the server and edge-cache sizing
