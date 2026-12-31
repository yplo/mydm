# TODO — outstanding work

The single list of open work, so any new session or agent can pick it up. **Update this file whenever a task finishes, starts, or gets blocked** (AGENTS.md §2 rule 6). Designs live in [`docs/design/`](docs/design/README.md), the order of the phases in [`PLAN.md`](PLAN.md); every work item is a checkbox here, the feature overview in `FEATURES.md` and `README.md`, rules in `AGENTS.md`, the test lab in [`docs/LAB-SETUP.md`](docs/LAB-SETUP.md), repo-level working notes in `MEMORY.md`.

Finished and superseded work leaves this file in the change that finishes it, so there are no ticked checkboxes here: `CHANGELOG.md`, `FEATURES.md` and main's history (`git log --merges main`) keep the record. A partly built item lists only what is still open. When a whole phase is finished, its section goes here and in `PLAN.md`, and its open leftovers move to section 5.

_Last updated: 27 Dec 2026 (finished phases and items removed after checking them against main)._

Status words: **review** = done and tested, waiting for the owner's review and a merge; **in progress** = a thread is working on it; **blocked** = waiting on the owner; **not started** = asked for, no code yet.

<!-- toc:begin -->
**Contents**

- [1. Branches in progress](#1-branches-in-progress)
- [2. Work in progress on main](#2-work-in-progress-on-main)
  - [Lab servers off the Windows host (owner, 8 Dec 2026)](#lab-servers-off-the-windows-host-owner-8-dec-2026)
- [3. Planned work by phase](#3-planned-work-by-phase)
  - [Phase 4 — Android kiosk, location and app distribution (weeks 16–19), then Android pilot (weeks 20–21)](#phase-4--android-kiosk-location-and-app-distribution-weeks-1619-then-android-pilot-weeks-2021)
  - [Phase 5 — Windows and Linux agent (weeks 22–26)](#phase-5--windows-and-linux-agent-weeks-2226)
  - [Phase 6 — Compliance engine, USB control and Linux eBPF (weeks 27–29)](#phase-6--compliance-engine-usb-control-and-linux-ebpf-weeks-2729)
  - [Phase 7 — Updates, app feeds, mirrors and desktop UIs (weeks 30–34)](#phase-7--updates-app-feeds-mirrors-and-desktop-uis-weeks-3034)
  - [Phase 8 — Integrations, mesh, ACME and time service (weeks 35–37)](#phase-8--integrations-mesh-acme-and-time-service-weeks-3537)
  - [Phase 9 — Security review, drills, full pilot and go-live (weeks 38–40, then pilot weeks 41–42)](#phase-9--security-review-drills-full-pilot-and-go-live-weeks-3840-then-pilot-weeks-4142)
  - [Phase 10 — Clustering (weeks 43–45, after go-live)](#phase-10--clustering-weeks-4345-after-go-live)
  - [Phase 11 — Multi-tenant provider features (weeks 43–45, alongside phase 10)](#phase-11--multi-tenant-provider-features-weeks-4345-alongside-phase-10)
  - [Phase 12 — File sync (about 3 weeks; after go-live, or before it if SMB shares aren't an option)](#phase-12--file-sync-about-3-weeks-after-go-live-or-before-it-if-smb-shares-arent-an-option)
  - [Phase 13 — Android AMAPI mode (about 3–4 weeks; after the Android pilot)](#phase-13--android-amapi-mode-about-34-weeks-after-the-android-pilot)
  - [Phase 14 — Built-in WSUS endpoint (about 3–4 weeks; after phase 7)](#phase-14--built-in-wsus-endpoint-about-34-weeks-after-phase-7)
  - [Phase 16 — Remote assistance (about 6–9 weeks; after phase 7 desktop UIs, Android part after phase 4)](#phase-16--remote-assistance-about-69-weeks-after-phase-7-desktop-uis-android-part-after-phase-4)
  - [Phase 17 — Rust engines for remote assistance and the mesh (about 8–12 weeks; after phase 16)](#phase-17--rust-engines-for-remote-assistance-and-the-mesh-about-812-weeks-after-phase-16)
- [4. Backlog: asked for, not yet in a phase](#4-backlog-asked-for-not-yet-in-a-phase)
- [5. Follow-ups from finished features](#5-follow-ups-from-finished-features)
  - [Core platform](#core-platform)
  - [Android](#android)
  - [Network boot](#network-boot)
  - [Branch sites and remote staging](#branch-sites-and-remote-staging)
  - [FreeBSD](#freebsd)
  - [Lab runs not done yet](#lab-runs-not-done-yet)
  - [Screenshots](#screenshots)
  - [Apps, feeds and updates](#apps-feeds-and-updates)
  - [Business hours and update timing](#business-hours-and-update-timing)
  - [App control](#app-control)
  - [Icons and branding](#icons-and-branding)
  - [Identity, single sign-on and sign-in security](#identity-single-sign-on-and-sign-in-security)
  - [Policies](#policies)
  - [Signing](#signing)
  - [Admin command line `mydmctl`](#admin-command-line-mydmctl)
  - [Agent and server updates](#agent-and-server-updates)
  - [Server](#server)
  - [Web console](#web-console)
  - [Translations](#translations)
- [6. Asked for, not started](#6-asked-for-not-started)
- [7. Merge hazards](#7-merge-hazards)
<!-- toc:end -->

## 1. Branches in progress

Every branch below is on GitLab and not on main yet (checked 27 Dec 2026); most have their own folder beside the main checkout (never switch the branch of `E:\Development\mydm`). Merge order matters: see section 7. What each one still needs is in the branch's own `TODO.md` and design.

- [ ] Container images under the app update rules ([design](docs/design/helm-and-container-updates.md), approved 20 Dec 2026; contract §61; Helm apps are on main, no open branch). The registry digest in the image inventory and "update available" for containers are on `feature/container-image-updates` (28 Dec 2026). `linux.container_update@1` is built on `feature/container-update` (29 Dec 2026, contract §80; lab run and the owner's security review left). Left: the mark for copies that aren't the official one, and an offline image cache (planned; the owner asked 23 Dec 2026: staging downloads each approved image of a container app or Helm chart once into the content store and the agent loads it into the engine or cluster, so offline clusters update without a registry)
- [ ] `feature/app-signatures`: folder and signature of installed Windows apps (new device data, waiting for the owner's yes)
- [ ] `feature/signin-screen` (owner approved 30 Dec 2026, next release; contract §83, design `docs/design/signin-screen.md` on the branch): only the device's assigned person on the Windows sign-in screen, everyone else behind MyDM's **Other user** tile. Built and tested except the tile: in the lab LogonUI loads `mydm-credprov.dll` but shows no Other user (10/11). Find why, then the lab run, the owner's security review and the merge
- [ ] `feature/app-elevation` (owner approved 30 Dec 2026, risk accepted; next release): chosen apps run as administrator without Windows' prompt. Trial with the real tools (CPU-Z and HWMonitor downloaded; GPU-Z must come from the owner), the build, a Windows 10 run and the owner's security review
- [ ] Follow-ups of the App Store listing the apps a policy installs (merged 26 Dec 2026, contract §25): look at it on Windows (WinUI) and on Android with a picture of each. Web apps from policies aren't listed on desktops
- [ ] Follow-ups of a policy's waiting apps (merged 25 Dec 2026): replacing the EXE copy of an app with its MSI (spec first, on the uninstall work of `feature/remove-installed-apps`); the folder and signature of unknown apps (`feature/app-signatures`)

Security reviews the owner still owes on code already on main (flagged in commits, not yet recorded as reviewed): the credential vault (secret storage), the compliance engine, and network boot (enrollment path, unauthenticated `/boot/v1`).

## 2. Work in progress on main

| Item | Status | Next step |
| --- | --- | --- |
| User settings sync (contract §36, merged 6 Dec 2026) | on main; lab runs passed on Windows 11 (22/22), Ubuntu GNOME (17/17) and the API 35 emulator (11/11); choices per provider and shared bookmarks (`feature/sync-choices`, merged 6 Dec 2026 with the owner's security review): Windows 11 15/15, Ubuntu GNOME 12/12, emulator 16/16 | Firefox profiles saved by Firefox as lab fixtures (with a primary password, an old 3DES profile) and the primary password asked in the tray window; profile choices and **Create it** in the tray window; several Firefox installations; Android **My settings**: Keystore-held key, pictures and the KeePass folder, and its entry on the status screen as a screenshot (`SHOTS=docs/images` in `usersync-emulator-test.sh`); lab checks of Paint.NET's value names, KDE on a desktop VM, GNOME in a real graphical session, Outlook signature encodings |
| User sign-in and kiosks | on main | Linux multi-app kiosk (needs a MyDM launcher), `remove_on_unassign`; kiosk fields the agent doesn't act on yet (`docs/KIOSK.md` "What is not done yet"): `idle_reset_minutes`, the Windows restrictions one by one (only `removable_storage`), the Linux restrictions other than removable media and SysRq, a MyDM-made Windows kiosk account without automatic sign-in, a fallback shell on Windows Home |
| Agent UI and temporary admin: deferred hardening | on main | A report of admin changes made during a grant (agent side), per-caller socket rate limits |
| Built-in WSUS endpoint (phase 14) | on main | Removing updates without an uninstall behaviour through the agent with DISM, optional updates on a real client, published apps (publishing certificate), MS-WSUSSS, `mdm-updates` as its own service |
| Releases on GitHub | `v26.12.31` (31 Dec 2026) | **The release MSIs are unsigned**: signing through Azure Artifact Signing or SignPath is on main; the owner opens an account with one of them and adds its variables and secret (docs/design/key-inventory-and-rotation.md "Signing the Windows agent"). Until then the setting **Allow an unsigned Windows agent** lets enrollment go on. Not yet tried: the host updater `deploy/mdm-host-update.sh` against a real image digest |
| Windows GitLab runner (job `store-windows`) | working since 3 Dec 2026 | Check that the next main pipeline's `agent-packages-windows` MSIs contain the `store` folder; the owner updates GitLab Runner on the VM from 18.10.0 to 19.0.x; set `WINDOWS_RUNNER` to `0` if the runner goes offline for long |
| Time service and wrong clocks (contract §84) | on main: `mdm-device` answers NTP with `MDM_NTP_LISTEN`, `desktop.hosts_entries@1`, the clock tile on the home page and the `clock` filter of the device list | A lab run on a Windows and a Linux VM: time from MyDM, the hosts entries following MyDM's address, and a device with a wrong clock counted on the home page |
| Install all updates in the App Store (contract §85, 31 Dec 2026) | on main in every store; lab runs passed 31 Dec 2026 with the real agents: Windows 11 (`server/deploy/lab-win-store-update-all-test.py`, MSI 26.12.31, the WinUI 3 store; finished by hand after the script's start of the store failed, since fixed) and the Android emulator 10/10 (`android/scripts/store-update-all-emulator-test.py`) | A Linux run (GNOME, KDE, Xfce), the WinUI 3 picture in dark mode, a full scripted Windows run, the web store tried in a browser, and the owner's review of the local socket and web store calls. Android: Refresh says "Nothing new" right above a waiting update the round before brought |
| Webhooks and the events outbox (phase 8) | paused | Resume when the open branches are merged |

### Lab servers off the Windows host (owner, 8 Dec 2026)

- [ ] Network boot and Windows 7 lab servers in the VM `mdm-labhost`: the VM is made, both servers start there and the netboot server has its old database and content (9 Dec 2026). `lab-pxe-dhcp.ps1` ran as administrator and an empty BIOS VM installed Rocky 9.9 from the server and enrolled compliant in 15 minutes (16 Dec 2026). Left: remove `C:\Users\yplo\.cache\mydm-netboot-target` (its `KEEP.txt` is for the old host server), the database `mdm_win7_pxe` and the folder `mydm-win7`
- [ ] Remove cached host server programs (`C:\Users\yplo\.cache\mydm-*-target`) once each replacement works and its thread agrees

## 3. Planned work by phase

The open work items of each phase of [`PLAN.md`](PLAN.md); remove one when it is done (on main, tested as the item says). A phase is done when no item is left and its exit test passed. Designs: [`docs/design/`](docs/design/README.md).

### Phase 4 — Android kiosk, location and app distribution (weeks 16–19), then Android pilot (weeks 20–21)

- [ ] Kiosk launcher: **built** ([design](docs/design/android-kiosk-launcher3.md); `android.kiosk_home@1`, progress banner, wallpaper and grid; emulator run 54/54 on 28 Dec 2026). Left: a run on a real phone.
- [ ] Location and lost mode: **built** (contract §42; the map is on main since 23 Dec 2026). Left: last-gasp and scheduled reports on a real device, street tiles from an imported OpenStreetMap extract.
- [ ] Shared devices: secondary and ephemeral users on devices that support them, provisioned remotely
- [ ] Roaming and metered detection, download rules, user pause: **built** (contract §45; emulator 72/72, 18 Dec 2026). Left: roaming on a real phone, since the emulator's mobile data never comes up
  - [ ] Agent self-update held back by the metered limit, once Android has one
- [ ] Replace device: available apps carried over (`carry_available_apps`): needs a device command that installs an available app (contract change)
- [ ] Exit test: a required app installs silently with no internet; a forced update reaches selected phones within one sync; a kiosk survives reboot; lost mode reports location; a replaced phone gets its predecessor's configuration.

### Phase 5 — Windows and Linux agent (weeks 22–26)

- [ ] Core. Left: pinning modes; dependency setup beyond Linux packages (Windows features, boot settings, restarts through install prompts)
- [ ] Enrollment: token and OIDC (browser with PKCE, device code on headless Linux); keys in the TPM where present; one-line enrollment: hash-checked `/mdm/install.sh` (detects Debian/Ubuntu, RHEL family, Fedora, openSUSE/SLES and architecture) and `/mdm/install.ps1` (edition, architecture, elevation), `POST /api/v1/enrollment/one-liners`
- [ ] Plugins. Left: certificates in the Windows user scope, location and lost mode, power-off locking
- [ ] Windows group policy without a domain. Left: template sync from clients with supported-on reporting, staging import of vendor templates, capture of a reference PC's policy, preference replacements for printers and scheduled tasks
- [ ] User profiles: create and remove local user profiles remotely; home folder, roaming profile and folder redirection to a configured network share (SMB on Windows; NFS or SMB on Linux); REST API for profiles and file shares; offline handling (Windows Offline Files in always-offline mode, profiles created while the share is reachable, Linux sync mode with conflict copies, unsynced-change alerts); home folder creation on a Linux NAS by mdm-worker over SSH with a restricted mdm-homes helper (folder, permissions, quota, Samba account, random per-user share password stored by the agent); test with a Samba VM and by stopping it mid-session
- [ ] Exit test: a Rocky VM enrolls by pasting the console's bash one-liner and a Windows Server VM by the PowerShell one-liner; a tampered bootstrap script is refused; Windows 11 and Ubuntu VMs enroll with OIDC, apply the baseline, install a catalog app, get a provisioned user whose Documents folder lives on the lab file share, and keep enforcing with the network disconnected.

### Phase 6 — Compliance engine, USB control and Linux eBPF (weeks 27–29)

- [ ] Compliance engine on Windows and Linux: registry, security and audit policy, service, file, sysctl, package and mount checks; remediation through plugins; audit and enforce; tailoring and exceptions. Left: a Windows VM run of enforce mode
- [ ] Rule import: XCCDF/OVAL (CIS content from your SecureSuite membership, ComplianceAsCode, Microsoft baselines, STIGs) converted on the server
- [ ] Listening ports on Windows and Linux, later: FreeBSD (`pf`), a webhook event for a new port, rules of domain group policies in the port's state
- [ ] USB control on Windows and Linux, later: the bundled `usb.ids` names, webhook events `usb.blocked`/`usb.connected`, "Allow this device" into a policy draft from an event
- [ ] Windows endpoint security platform (WESP): tamper protection for the agent, once Microsoft admits apps that aren't antivirus products ([spec and trial](docs/design/windows-endpoint-security-platform.md); check Microsoft's developer page at each release)
- [ ] Linux eBPF (Aya): kernel detection; BPF LSM execution control and USB write blocking; per-app network rules and connection inventory; activity monitoring; agent self-protection; fanotify, mount and nftables fallbacks
  - [ ] Later specs: per-app network rules and connection inventory, activity monitoring, agent self-protection
- [ ] Exit test: a CIS Level 1 profile in audit mode scores both VMs, enforce mode raises the score, a blocked USB stick is refused and logged, and an unlisted program is blocked on Ubuntu with eBPF and with the fanotify fallback.

### Phase 7 — Updates, app feeds, mirrors and desktop UIs (weeks 30–34)

- [ ] **Spike:** download a Microsoft 365 Apps build from the Office content delivery network in Rust on Linux; otherwise fall back to an agent job on one managed Windows PC
- [ ] Optional, for sites that already run WSUS: `wsus-publisher` agent plugin on the WSUS host (local publishing of MSI/MSP/EXE apps and the agent MSI, signed with the code-signing CA; target groups and approvals mirrored from rings); `windows_update_source` setting; agent writes Windows Update policy values; results merged with agent reports; fallback to agent install
- [ ] `mdm-updates`: catalog parsing, supersedence, approvals per ring, .msu download on staging; agent offline scan and install; cached update pruning and component store cleanup
- [ ] Chocolatey and NuGet-format feeds. Left: packages with scripts ([design](docs/design/archive-apps-and-script-packages.md), part 2)
- [ ] Microsoft apps: Microsoft 365 Apps through the Office Deployment Tool from a local source; Edge, Office MSI, .NET and Visual C++ from Microsoft Update metadata
- [ ] `mdm-mirror` for apt and dnf with the MDM's repo key; maintenance windows; edge and staging roles
- [ ] Windows company portal and Linux UI agents. Built for Linux: apps for GNOME, KDE and Xfce ([design](docs/design/native-linux-apps.md)). Left: an optional GNOME Shell extension; the WinUI 3 app linking `mdm-ui-core` (it takes its words from `mydm-tray --store-strings` today)
- [ ] Desktop progress notifications, install prompts with deadlines, business hours and battery checks are on main (merged 25 Dec 2026, contract §56.6). Left: shut down and at next shutdown as answers, user pause on desktops
- [ ] Console: update approvals and dashboards, desktop app assignments
- [ ] Linux firmware updates through fwupd, later ([design](docs/design/linux-firmware-updates-fwupd.md#build-spec)): rollout in stages, the ML-DSA signature
- [ ] Driver cleanup on Windows (owner, 25 Dec 2026; `docs/design/driver-cleanup.md`, contract §76): merged 28 Dec 2026 with the option `remove_device_records` (off by default); left is a run on real hardware and on Windows 10
- [ ] Exit test: on the isolated network a Windows VM installs an approved cumulative update, a second Windows VM gets the same update and a catalog MSI through a lab WSUS server driven by the MDM, an Ubuntu VM patches from the mirror, a converted Chocolatey app installs with no trace of Chocolatey, a winget app and Microsoft 365 Apps install offline, and a user installs an app from the portal on GNOME, KDE and Windows.

### Phase 8 — Integrations, mesh, ACME and time service (weeks 35–37)

- [ ] Webhooks: subscriptions, filters, signatures, retries, dead-letter, replay
- [ ] Other approvals (four-eyes), LDAP/AD sync (API token management, and a second admin for roles, accounts, API tokens and single sign-on, are on main)
- [ ] **Spike first:** Tailscale client joins Headscale through system policies on a Windows VM and the emulator
- [ ] Mesh: Headscale, pre-auth keys at enrollment, `mesh-vpn` plugin, ACLs from groups, DERP relays
- [ ] ACME server in `mdm-pki` with account binding and name policies; built-in ACME clients
- [ ] `mdm-time` (ntpd-rs) with NTS (plain NTP from `mdm-device` and the clock offset report are on main)
- [ ] FreeRADIUS option for offline sites
- [ ] Log forwarding ([design](docs/design/syslog-and-siem-forwarding.md)): on main; lab run against rsyslog over TLS, TCP and UDP 22/22 (22 Dec 2026, `server/deploy/lab-syslog-test.py`). Left: a run against the Wazuh manager; service logs beside the audit log are not planned yet
- [ ] Exit test: a webhook receiver gets signed events; a wipe waits for a second admin; a VM on a separate network reaches the MDM through your relay; win-acme and certbot get certificates from the internal CA.

### Phase 9 — Security review, drills, full pilot and go-live (weeks 38–40, then pilot weeks 41–42)

- [ ] AI-run security review, every finding reviewed by a person: signing and keys, mTLS and pinning, the recovery endpoint, RBAC and approvals, tenant isolation, offline codes, secret storage, the supervisor and service sockets, eBPF programs, USB and compliance engines, upgrade bundles
- [ ] External penetration test; all high findings fixed
- [ ] Drills left: the key drill on a real installation, backup and point-in-time restore with `mark-restored` and an agent that holds newer numbers, an agent two releases old falling back to older API versions, expired-certificate recovery
- [ ] Rotation tests for the key classes marked "No test yet" in the drill table of `docs/design/key-inventory-and-rotation.md` (release key, network CA and others)
- [ ] Agents walk down to a lower device API version on 404, 410 or 426 (`mdm_core::versions::fallback_order` isn't used by them yet); must be in released agents before a device API v2
- [ ] Load test on a three-node pool, once phase 10 has one (one node: every limit met with 20,000 devices, 29 Dec 2026, [figures](docs/design/scalability-device-side-decisions-queues-and-server-pools.md#build-spec-load-test-with-simulated-devices); a run holds the build lock for 60 to 90 minutes)
- [ ] Device API in a rush: `device_gate` asks the database who the device is before it checks for a free slot, so requests that will be turned away wait up to 28 s for a pool connection (load test, 28 Dec 2026). Turn them away first (security path: the device API's sign-in)
- [ ] Real-hardware check of everything the emulator and VMs can't prove (list in Working rules)
- [ ] Full pilot: 10–20 devices across all platforms and modes for 2 weeks

### Phase 10 — Clustering (weeks 43–45, after go-live)

- [ ] Raft in `mdm-supervisor`: membership, leader election, mTLS between nodes, witness role
- [ ] PostgreSQL replication and automatic failover with fencing; one synchronous replica; local socket that always points at the primary
- [ ] Jobs claimed with row locks; leader-only schedules and CRL publishing; MQTT fan-out per node; content replication by hash
- [ ] Agents pick a home node by consistent hashing and fail over between nodes, as do edge caches (an active-active pool sharing one database can ship before full failover if load requires it); rolling upgrades with backward-compatible migrations
- [ ] Fault-injection tests: kill nodes, split the network, fill a disk, pull the primary mid-write
- [ ] Exit test: killing any one of three nodes, including the primary, loses no confirmed change; devices keep checking in; a minority node refuses to sign or publish.

### Phase 11 — Multi-tenant provider features (weeks 43–45, alongside phase 10)

- [ ] Provider console: create tenants (CAs, keys, first owner), suspend, export, delete with key destruction
- [ ] Provider and tenant admin levels; time-limited support access with tenant approval and dual audit
- [ ] Per-tenant OIDC, LDAP, branding, enrollment addresses, MQTT prefixes, Headscale instances and RADIUS realms
- [ ] Shared catalogs, templates, update catalog and mirrors with per-tenant approvals
- [ ] Quotas, per-tenant job queues, usage reporting API
- [ ] Cross-tenant isolation tests for `/staging/v1`, `/edge/v1`, `/sso`, the built-in WSUS endpoint and network boot, which the OpenAPI documents don't list
- [ ] Exit test: two tenants each enroll devices, push apps and publish policies; every cross-tenant test fails as it should; deleting one tenant leaves the other untouched.

### Phase 12 — File sync (about 3 weeks; after go-live, or before it if SMB shares aren't an option)

- [ ] `mdm-files` service: chunked, deduplicated storage by hash; versions; recycle bin; per-user quotas; local volume, server-mounted NAS or S3-compatible back end
- [ ] Windows Cloud Files API provider in the user-session helper: sync root registration, placeholders, on-demand download with progress, pin and free-up-space, status icons, known-folder move
- [ ] Linux FUSE mount (`fuser`) with on-demand download and pinned folders
- [ ] Local cache within the storage budget: LRU eviction of uploaded files only; pinned files and unsynced changes kept
- [ ] Sync engine: change tracking, chunk upload and download, resume, conflict copies, exclusions, bandwidth limits, roaming and pause rules; optional app-settings sync
- [ ] Portal and console: version restore, recycle bin, usage and unsynced-change alerts
- [ ] Exit test: two VMs share a user's Documents through `mdm-files` with the network cut and restored, a conflict produces two copies, a deleted file is restored from the portal, an online-only file opens on demand from Explorer, "Free up space" empties the cache without losing anything, and only changed chunks cross the network.

### Phase 13 — Android AMAPI mode (about 3–4 weeks; after the Android pilot)

- [ ] `mdm-amapi` service: tenant's Google credentials, AMAPI enterprise binding from the console, policy translation from the signed merged MDM policy per group set, commands, enrollment tokens, Pub/Sub device state; runs only where outbound internet is allowed (server role, or staging role with an mTLS link)
- [ ] `AmapiBackend` in the Java app's `gms` flavour, running as an AMAPI SDK extension app: company portal, settings view, app store screen, inventory extras, MQTT messages and local commands
- [ ] Mode chosen per enrollment (and per device group default); "not supported in AMAPI mode" shown in preflight for settings with no AMAPI field
- [ ] AMAPI `Policy` JSON import and export; translation test against AMAPI's discovery document in CI
- [ ] Kiosk in AMAPI mode with the MDM launcher as the kiosk custom launcher
- [ ] Service account key in the key inventory with its rotation drill
- [ ] Exit test: a Google Play emulator image and one real phone enroll in AMAPI mode, receive a passcode policy and a managed Google Play app from the console, report state back through Pub/Sub and the extension app, and an offline-mode phone in the same group keeps working unchanged.

### Phase 14 — Built-in WSUS endpoint (about 3–4 weeks; after phase 7)

- [ ] MS-WSUSSS client on staging: full update metadata for approved products and classifications (security, cumulative, optional, feature, driver), carried in the signed bundle
- [ ] Approved update files (setting `os_catalog.download_files`): a run against Microsoft's servers (are the catalog's paths there on the HTTPS hosts, which cabinets fail the signature check), then a Windows VM installing one from MyDM
- [ ] Locally published MDM apps and the agent MSI offered through the endpoint, signed with the WSUS publishing certificate; then optional driver updates as locally published driver updates (Windows Update's Optional updates)
- [ ] Client-side targeting from rings and device groups; deadlines from maintenance windows; `wsus_builtin` and `wsus_preferred` sources
- [ ] Console: channel per device and per update, WSUS reporting merged into compliance
- [ ] Publishing certificate rotation drill
- [ ] Exit test: on the isolated network, Windows 10, 11 and Server VMs pointed at the MDM by the agent scan, download from the nearest edge cache and install an approved cumulative update, a driver update and a catalog MSI with no WSUS server present; blocking the endpoint makes the agent install the same items itself.

### Phase 16 — Remote assistance (about 6–9 weeks; after phase 7 desktop UIs, Android part after phase 4)

- [ ] Plugin `remote-assist` and the layered image (`base`, `remote` with `guacd`, `mesh`; default tag carries all)
- [ ] Spike: console Guacamole client through `mdm-api`, RDP and SSH to lab VMs on the LAN, recording to the content store and to a mapped path, playback
- [ ] Contract for remote sessions (the plan calls it §22, a number now taken: pick the next free one), `remote_session` commands, agent reverse tunnel, `mdm-remote` (interim in `mdm-device`), consent and requests in the tray, console page, RBAC, audit, encrypted recordings
- [ ] Linux SSH with short-lived certificates from the SSH user CA (key inventory, rotation test)
- [ ] Windows: session helper for attended VNC with the secure desktop (D3), RDP with a one-time account
- [ ] Linux desktops: X11 `x11vnc`, Wayland portal (GNOME, KDE), `xrdp`
- [ ] Android: view-only MediaProjection, then control through an accessibility service
- [ ] Mesh route: Headscale (built in or external) and Tailscale, device mesh records and matching, server node, ACLs, `auto` route; mesh VPN block as a compliance action
- [ ] Exit test: see "Remote assistance (Apache Guacamole)" → Delivery.

### Phase 17 — Rust engines for remote assistance and the mesh (about 8–12 weeks; after phase 16)

- [ ] `mdm-guac`: Guacamole protocol to the console over a Unix socket, recordings in the Guacamole format; back ends VNC (own RFB client), SSH (`russh`, terminal emulator, font rasteriser), RDP (IronRDP); `remote.engine.<protocol>` switch per protocol
- [ ] Same lab tests as phase 16 on the Rust engine for each protocol, then `guacd` and its libraries leave the `remote` layer
- [ ] `mdm-mesh`: Tailscale-compatible control server (Noise transport, registration, map responses, ACL packet filter, key expiry) and a Rust DERP relay, reading node records and ACLs from the database
- [ ] CI against every supported Tailscale client release; pilot with `mesh.mode = builtin`, Headscale kept as the fallback
- [ ] Exit test: a Windows 11 VM (attended, through a UAC prompt) and a Linux VM (VNC and SSH) are helped over the Rust engine with recordings playing back; Tailscale clients on Windows, Linux and the emulator join `mdm-mesh`, reach each other directly and through the Rust relay, and the mesh route works; no `guacd` in the image.

## 4. Backlog: asked for, not yet in a phase

Requests from the owner that have a short description but no phase yet. Each gets a spec the owner approves before code (AGENTS.md §7); sketches are in `PLAN.md` "Backlog: requested changes" and the designs.

- [ ] **Screenshots for every feature and complete user guides** (owner, 6 Dec 2026). The pictures, guides, demo data and the tables per operating system are on main; left:
  - [ ] Waiting devices and pairing codes (owner, 6 Dec 2026: "also add emulators to the pre-existing devices list, i.e. android emulator devices, windows emulator devices, linux emulator devices so that a user can simply link the pairing code and launch into the demo"; design in `docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md` "Demo devices waiting for an emulator or VM"): pre-staged device slots (name, group, user, policies) with a one-time pairing code that an agent enters (or shows) to enroll into the slot; demo mode adds *Android emulator*, *Windows VM* and *Linux VM*. Spec in [`waiting-devices-and-pairing-codes.md`](docs/design/waiting-devices-and-pairing-codes.md). On main since 23 Dec 2026 with the owner's approval of the spec and the security review; left: the lab run (emulator and one VM from a demo server).
  - [ ] Console pictures that still show the old navigation, because they need a lab machine or data a demo server lacks (`feature/console-tree`, 7 Dec 2026, recaptured the others): `console-netboot-*`, `console-kiosk-device`, `console-kiosk-offline-code`, `console-enroll-qr` (an uploaded Android agent), `console-device-rpm-app`, `console-app-updates-rpm-tracked`, `console-device-user-signin-password`, `console-user-sync`, `console-store-requests`, `console-installed-apps-link`, `console-admx-policy` (imported templates), `console-branding`, `console-branding-industries`, `console-settings-approval`, `console-account` (a local account) and `console-drivers` (with the Driver updates form change).
  - [ ] Found while capturing the Linux trays: (1) on Rocky 9 GNOME (AppIndicator extension 49) the first menu rows once showed language names instead of the status, until the tray was restarted; the tray sends two `LayoutUpdated` signals within a millisecond at start (status, then admin rights: `ui/mdm-tray/src/linux.rs` `handle.update`), cause not confirmed; (2) on Cinnamon a left-click on the icon does nothing, only a right-click opens the menu. The KDE Plasma wallpaper is set since 22 Dec 2026 (`feature/kde-wallpaper`); a run on a Plasma VM is left.
  - [ ] Device-side follow-ups: Android store and unlock shots once `android/scripts/ui.sh` reads the screen again.
- [ ] **Server sizing** (owner, 1 Dec 2026; [design](docs/design/server-sizing-and-feature-recommendations.md)). Built: the sizing page under **Settings** (measured memory, disk and network from `GET /system/v1/resources`, estimates and recommendations per feature, `console/src/sizingPanel.tsx`, settings `sizing.*`). Left: turning features on and off at runtime through the supervisor (design "Turning features on and off at runtime", not built; needs the owner's approval and a security review), which makes the page's toggles real switches.
- [ ] **First-run setup, recovery and system status in the web admin** (owner, 30 Nov 2026; design "First-run setup, recovery and system status in the web admin"). Built: the first-run wizard (setup code, administrator, organization, device administrator and sign-in, sign-in security, feeds, groups, Windows updates, review; `docs/FIRST-RUN.md`), the key setup and recovery kit in the browser, the backups page (backups checked by a restore into a scratch database) and the upgrade wizard. Left: adding a high-availability node, a restore and a repair from the browser; backup targets (immutable S3, offline USB copies) and per-backup data keys in the console.
  - [ ] Wizard, later steps (each exists as a page of its own already, except addresses and TLS): addresses and TLS (`MDM_PUBLIC_URL`, root CA hash) instead of variables; the key setup, backups and sizing inside the wizard; agent packages; enrollment tokens shown at the end (today the done page points to the Enrollment page); the optional Linux ISO download; demo mode running through the wizard's API. Screenshots of every step are in `docs/FIRST-RUN.md` (`console/scripts/wizard-screenshots.mjs` against a new server; retake them when a step changes).
- [ ] **Agent package metadata from the binary**: left: OS limits (they live in the signed `agent_release@1`) and the Android APK path.
- [ ] **App catalog import from more sources**: Google Play and F-Droid are on main, left there: an emulator run and the managed Google Play iframe (AMAPI, phase 13).
  - [ ] Apps from an address: through a paired remote staging machine (the work bundles don't carry `app_downloads` yet)
  - [ ] A screenshot of **From an address** for `docs/WEB-ADMIN.md`
- [ ] **Paging on every list**: other lists that can outgrow one request, as they appear.
- [ ] **Native Windows MDM (MS-MDE2 enrollment, MS-MDM / OMA-DM) where feasible** (owner, 30 Nov 2026): after v1; spec and security review needed. Suggested first step: a spike in which the agent enrolls the Windows 11 VM with `RegisterDeviceWithManagement` against a throwaway Rust responder and applies `ConfigureStartPins`.
- [ ] **Embedded Linux (Yocto Project)**: AArch64 builds, OTA updater settings, a systemd image run.
- [ ] **Company administrator and MyDM sign-in by default** (owner, 15 Dec 2026; merged 23 Dec 2026 with the owner's security review; [`docs/design/company-admin-and-default-sign-in.md`](docs/design/company-admin-and-default-sign-in.md)); left:
  - [ ] A lab run of network installs with **Make the administrator from the group's policies** (`managed_admin`), on Linux and Windows: the account is made, the agent takes it over from the first boot's note and its password reaches the vault. Never lab-run
  - [ ] The live server's boot profiles moved from the hand-made administrator to that option: after a release that has it runs there, and only once the owner has agreed to change the live server
- [ ] **ChromeOS** (owner, 4 Dec 2026): spec in [`docs/design/chromeos.md`](docs/design/chromeos.md), waiting for the owner's approval (four decisions).
- [ ] **App provenance tracing** (owner, 3 Dec 2026; spec approved 3 Dec 2026, every decision as recommended): where each installed app came from, the usual provenance per app across the fleet, alerts when an install differs and touches sensitive areas. Design: [`docs/design/app-provenance-tracing.md`](docs/design/app-provenance-tracing.md). On main since 7 Dec 2026: install-origin trust in app control, the trace of the agent's own Windows installs, origins of other apps on Windows, Linux and Android, and the chain in the console. The app's page shows the usual origin and the installs that differ (branch `feature/usual-origin`, 23 Dec 2026; compared on the server on request). Left: what the catalog expects as part of it, the typical traces sent to devices, alerts and the activity graph; lab runs of the Linux and Android collectors, AppLocker hash rules and the Windows 7 build. Collector gaps: no account from `dnf history`, no setuid files, WMI subscriptions, local administrators or MSIX apps, no signer for MyDM's own MSI installs.
- [ ] **Games in the inventory** (owner, 4 Dec 2026): games installed through launchers and stores in an optional inventory section, so admins can find and block them. On main for Steam, Epic Games, GOG, Xbox and Android ([`docs/design/games-inventory.md`](docs/design/games-inventory.md)); approved by the owner 23 Dec 2026; left: a lab run with the real launchers (their downloads need the owner's yes), then Heroic, Lutris, Flatpak, Ubisoft Connect, EA app and Battle.net.

## 5. Follow-ups from finished features

What is still missing from features that are otherwise built and on `main`.

### Core platform

Left from phase 1 (finished; exit test 19/19 on 14 Dec 2026).

- [ ] `mdm-gateway`, `mdm-pki`, `mdm-signer` and `mdm-worker` as their own services (libraries inside api and device today), Unix sockets with per-service users
- [ ] Release signing for .deb, .rpm and the MSIs: the owner creates the signing keys and adds the release secrets (`docs/RELEASING.md`), then a tagged release checks every signature
- [ ] The next root CA: a lab run on the Windows, Linux and Android test devices; a root made with other tools whose name uses another text type can be followed by neither the browser nor `ca-root-next`
- [ ] Device API: batched `COPY` ([design](docs/design/scalability-device-side-decisions-queues-and-server-pools.md), "Later steps")
- [ ] REST API: the events outbox (paused with webhooks, phase 8)
- [ ] Typed answers for the four local sign-in steps in `accounts.rs` (`login`, `verify`, `add_factor`, `start_step_up`): left as free-form JSON on purpose, since their keys depend on the sign-in state (security path: change them only with a review)

### Android

Left from phase 3 (finished).

- [ ] Company Wi-Fi: joining a real company network with a phone; Android 8 to 11 (no emulator run)
- [ ] Certificate pinning mode as a setting
- [ ] On-device dependency setup for Android options
- [ ] Compliance: verified boot on a real phone, the attestation checked by the server
- [ ] USB (`android.usb@1`, contract §58): a real phone for data signaling and host devices; the API 35 emulator turns USB data signaling off, so the fallback to restrictions ran only in the JVM tests
- [ ] Phase 3's exit test in one run: its parts passed one by one, but not together, and no emulator run moves the clock past certificate expiry (`android/scripts/recovery-e2e.sh` marks the certificate expired in the database): an emulator per mode enrolls, gets its policy, EAP-TLS profile and certificate, fixes drift, shows progress and an install prompt, and recovers after its clock is moved past certificate expiry

### Network boot

Left from phase 15 (finished; Ubuntu, Rocky and Windows 11 installed on empty VMs, and an armed reinstall brought a device back). Its security review is still owed (section 1).

- [ ] A run on each real router; Ubuntu and Windows 11 installed through a real router's DHCP options (13 Dec 2026); Windows 10, Windows 7 and Arm64 left
- [ ] proxyDHCP (`MDM_NETBOOT_PROXYDHCP_LISTEN`, tested with packets only): try it on a real network: BIOS, x64 and Arm64 firmware beside a router's DHCP, a DHCP relay, a server with two networks
- [ ] Starting from the network once (`network_boot_once`) on PCs whose firmware has network boot turned off, or starts through a legacy BIOS: only through the makers' tools (Dell Command | Configure, HP BIOS Configuration Utility, Lenovo's WMI interface), often with the BIOS password, which MyDM would have to keep in the vault. Needs real Dell, HP and Lenovo PCs to test on; turn it back to what it was after the reinstall
- [ ] Starting from the network once: a trial where MyDM's menu answers and the reinstall runs to its end, and one with BitLocker on
- [ ] Debian on Arm64, and Debian 12: built for, not tried
- [ ] Customised netboot.xyz build on staging (HTTPS pinned to the MDM root, admin sign-in at boot); `desktop.local_users@1`; Secure Boot path through signed shim/bootmgfw
- [ ] Erase a Debian computer: its installer needs the ISO's loop driver as a second initrd, which the agent's GRUB entry doesn't load; until then `mdm-api` refuses Debian boot profiles for an erase (the installer's drive overwrite is written for it)
- [ ] Windows erase by network reinstall: overwrite every internal drive block by block from Windows PE before installing, as the Linux erase does (BitLocker isn't a sound basis, since the reset keeps C: and its key). The owner chose the drive-cleaning reset on 23 Dec 2026 ("Change to dowipeprotected"); ask before building it

### Branch sites and remote staging

Left from the network edge project ([design](docs/design/network-edge-and-staging-sites.md); its phases 1 and 2 are on main).

- [ ] Edge content cache: a lab run with a branch VM (`server/deploy/lab-edge-test.py` passed against containers only, 9 Dec 2026)
- [ ] Optional: edge relay of the device API for branches offline from the WAN (the design's phase 3)
- [ ] The upgrade check `legacy_edge` goes once no supported older image writes `edge.legacy_running`

### FreeBSD

Left from phase 18 (finished; lab run on FreeBSD 14.5 68/68 on 15 Dec 2026).

- [ ] Lab runs of features merged after the agent: the business-hours gate holding `freebsd.updates@1` (with `hw.acpi.acline`), `pam_mydm` on OpenPAM

### Lab runs not done yet

- [ ] One DNS name, later parts (owner, 24 Dec 2026: "Do not mislead with a dns name that is not resolvable"; install commands, network installs, the personal phones' link and error messages name the console since `feature/one-dns-name`, merged 25 Dec 2026 with the owner's approval): a console check that the address given to Windows Update answers; install commands that outlive a new agent package (the command would name its script by hash, and the server keep the scripts of tokens still valid).
- [ ] Force now for an Android app on the emulator (contract §45.2)
- [ ] An Android device through a reverse proxy on 443 (`docs/REVERSE-PROXY.md`)
- [ ] Virtual machine guests: Windows with RedHat.VirtIO
- [ ] TortoiseGit and RabbitVCS from the development templates on a lab VM
- [ ] The MyDM Start menu icons with a full agent MSI on a VM (a test MSI passed, 16 Dec 2026)
- [ ] Untrusted Certificates (`docs/design/untrusted-certificates.md`, approved 29 Dec 2026): in work on branch `feature/untrusted-certificates`, on top of `feature/rsa-codesign`; Windows lab runs and the owner's security review are left
- [ ] Code signing: RSA 4096 CA beside the ECDSA one, in case ECDSA turns out weak (owner, 29 Dec 2026): design in `docs/design/rsa-code-signing.md` approved for building 29 Dec 2026, in work on branch `feature/rsa-codesign`; the merge needs the owner's review
- [ ] Code signing: SmartScreen on a device cut off from the internet
- [ ] CIS templates on Red Hat Enterprise Linux and AlmaLinux themselves (Rocky Linux passed)
- [ ] Silent sign-in on the Windows 11 VM again with the longer wait for the tray (240 seconds; one check missed on 9 Dec 2026)
- [ ] App control's fanotify watcher on an Arm device (`O_LARGEFILE` corrected there, not tested)
- [ ] Ubuntu 26.04: the GNOME desktop with the tray
- [ ] Windows update optional/deadline behaviour on the VM
- [ ] Microsoft baseline domain controller template (needs a domain)
- [ ] Business hours on an Ubuntu desktop VM (an idle inhibitor holds an app upgrade; also a session bus inhibitor, merged 12 Dec 2026, MR !37, and KDE)
- [ ] Android passcode reset token (credential vault) on the emulator
- [ ] Security tools inventory on the lab VMs and the emulator
- [ ] Dual signing: Windows and Linux agents and the emulator with a manifest that requires ML-DSA
- [ ] Quiet reporting on the Windows 11 and Ubuntu VMs (rebuild loop, elevated run, copy out of the project)
- [ ] Runtime templates: lab run on the Windows 8.1 VM, with a restart after .NET Framework (`server/deploy/lab-win7-runtimes-test.py`)
- [ ] Container inventory, RKE2: 5 of 11 checks on `mdm-ubuntu`, because the lab cluster's CNI never started (the agent reported that correctly); find out why, with an RKE2 run on a fresh VM
- [ ] Container inventory, not lab-run: containerd on Windows, Docker Desktop and Rancher Desktop with Kubernetes on, k3d, MicroShift, rootless containerd, LXD, a worker node
- [ ] Container hosts, still to run: a k3s update and the Rocky VM; WSL and Rancher Desktop on the Windows 11 VM
- [ ] Container hosts, later: more nodes and the runner's token from MyDM (both need secrets delivered to devices), a feed kind for GitHub releases so k3s updates are found
- [ ] Application templates applied on the Windows 11 and Ubuntu VMs and installed from the App Store
- [ ] Web apps on the Windows 11 and Ubuntu VMs
- [ ] Offline codes: the Windows Admin unlock tile
- [ ] GNOME/KDE tray and the Linux tray dialogs on a desktop VM (sign-in security window with zenity and kdialog); the Plymouth boot logo on a desktop VM
- [ ] Tray icon kept visible on Windows 10 and 11; sign-in tile offer and switching person on the Android emulator
- [ ] Windows 7 and 8.1: a Windows 11 network-install regression run, a Windows 7 network install with the new first boot (`winsat formal`), the service hardening run with `windows-services-legacy`, icon sets and per-group icon overrides on real devices ([`docs/LAB-SETUP.md`](docs/LAB-SETUP.md#windows-7-and-81-vms))
- [ ] Demo mode: start the rebuilt image with `MDM_DEMO=1` on a fresh lab database, sign in as `demo`, see Notepad++, WinMerge, Geany and Meld reach the App Store, the kiosk and Windows clean-up policies after the key setup, and a boot image upload with its demo install profile
- [ ] Recreate lab and branch-test databases made before the baseline release (sqlx refuses a database that lists migrations the code no longer has)

### Screenshots

- [ ] `docs/REPLACE-AND-RESET.md`: a phone's replacement QR code and Windows' Reset this PC
- [ ] The offline code tiles on the Windows and Linux sign-in for `docs/OFFLINE-CODES.md`; `docs/APP-CONTROL.md`: approving suggested apps by an auto-approve rule; `windows-11-factor-tray.png` again (taken 6 Dec 2026, shows Windows' own wallpaper)

### Apps, feeds and updates

- [ ] What a policy does with an app's versions ([design](docs/design/app-version-choices.md), branch `feature/app-version-choices`): lab runs on Windows 10, SUSE, Alpine, FreeBSD and a phone with a work profile
- [ ] Alpine and FreeBSD feeds: check an unchanged index again after an admin changes the feed's keys. `fetch_index` in `mdm-feeds` `alpine.rs` and `freebsd.rs` compares the file's hash with the index held in memory before it checks the signature, so while a feed with a tracked app holds its index whole, the unchanged file passes with keys that don't fit it (security path; found 29 Dec 2026). Either check the signature first or let go of the held index when a feed's options change, with a test.
- [ ] Remove installed apps through a policy (branch `feature/remove-installed-apps`, [design](docs/design/remove-installed-apps.md)): merged 25 Dec 2026 with the owner's yes; lab runs Windows 11 17/17, Ubuntu 24.04 10/10 (`server/deploy/lab-remove-apps-test.py`); left: Rocky and the Android emulator
- [ ] Remove antivirus trials that PC makers preinstall (owner, 25 Dec 2026; on main since 27 Dec 2026): Norton, Avast, AVG, Kaspersky, ESET, Bitdefender and McAfee go through the person at the PC, since they refuse a silent removal (template `windows-remove-antivirus-trials`, table in docs/ANTIVIRUS.md); lab runs on `mdm-win11-av` with the agent, 26 and 27 Dec 2026: all six offered to the person, nothing forced; left: a person clicking through such an uninstaller from the MyDM menu, a real McAfee trial
- [ ] Signer continuity: check the certificate chain against pinned public roots
- [ ] Script packages (`desktop.script_package@1`, part 2 of the same design), once an app is found that needs one
- [ ] Apps without an installer in the App Store: a store setting type of their own
- [ ] Malware scan: VirusTotal upload (`scan.virustotal_upload`; sends files outside), measure clamd's memory in the lab
- [ ] Pass-through downloads: Windows update files. Staging downloads them now, but passing files of several GB on to Windows Update (byte ranges, the 5 GB cache) needs a run with a real client first
- [ ] Application templates: Edge and Microsoft 365 Apps catalogue entries if wanted
- [ ] Application templates of the admin's own: a look at the console at phone width, screenshots for the guide
- [ ] App versions released as **Urgent** count as security updates (shorter deferral limit): waiting for the owner (needs a new field in `desktop.applications@1`, a frozen contract)
- [ ] Flathub (Flatpak) as a feed, so Linux desktop apps from there join their app's catalog entry (needs a feed kind and an agent setting type)
- [ ] Windows update catalog: put its download into the work export of remote staging (staging without a database)
- [ ] Web apps: available web apps in the App Store (`StoreApp.kind` `web`, `uninstall_web_app` on the local socket), inventory section `web_apps`
- [ ] Web apps on Android: file uploads in the web view, web apps on the kiosk screen, and shortcuts without a prompt once there is an MDM launcher

### Business hours and update timing

- [ ] Android agent self-update, when it exists: ask the gate (kind `agent`)

- [x] App Store installs that need a restart ([design](docs/design/restarts-for-app-store-installs.md), `feature/store-restart`): built 25 Dec 2026, lab runs with real restarts on Windows 7, 8.1 and 11 done 28 Dec 2026
- [ ] App Store installs that need a restart, still to try on a device: a start after a shutdown with fast startup (Windows 8 and later; the lab VMs start normally instead), an installer that wants a restart first on Windows 8.1, Windows 10, and a real restart on Linux
- [ ] App Store history ([design](docs/design/app-lifecycle-and-internal-app-store.md#history), `feature/store-history`): built 26 Dec 2026; the page seen on Windows 11 with sample data, an install checked on the Android emulator; open: the window for Windows 7 and 8 on those versions (seen on Windows 11), real installs on Windows and Linux devices, and a guide picture with real app icons for Linux
- [ ] Restart state in the App Store for optional drivers and firmware
- [ ] Install an app as soon as its own download is done, instead of after all downloads of the round (`agent/mdm-agent/src/agent.rs`); today a small app waits for a large one ([design](docs/design/progress-and-notifications-on-devices.md))
- [ ] Windows 7: `winsat formal`, which the agent runs so Aero can turn on (`aero.rs`), found no Direct3D device when run as SYSTEM in `mdm-win7` (27 Dec 2026, exit 1, score 0; Aero was on there already). Run it in the signed-in person's session instead

### App control

- [ ] An Android status-screen card, hash rules updated from feed versions, signed WDAC policies (after v1)

### Icons and branding

- [ ] Release notes of an app's versions in the App Stores' details (the console shows them already)
- [ ] The real icon of an unapproved app that is tracked already, in the App Stores: `mdm-device` would need to read the picture store (new database rights) and devices to load an icon that no policy of theirs names. Left out on purpose (27 Dec 2026)
- [ ] Real icons of Google Play apps: Google's Android Management API gives an icon's address with each app (`enterprises.applications.get`: `iconUrl`, `smallIconUrl`; checked 26 Dec 2026). MyDM doesn't talk to that API yet, so this comes with `mdm-amapi` (phase 13): read the picture once, keep it like a feed icon, with the rules for pictures from outside (allowed hosts, size, no SVG), and check Google's terms for keeping it. Until then a Play app shows its bundled icon or the one for its kind
- [ ] Real icons for Linux apps whose package holds none (found 26 Dec 2026 on a demo server, 11 of 22 entries): the `.desktop` file is in the app's package and the icon in one it depends on. On Ubuntu: `vlc` → `vlc-data`, `wireshark` → `wireshark-common`; `libreoffice` is an empty package that only names others. The staging server could read the package named `<app>-data` or `-common` among the dependencies of the same version, or MyDM could use the icon the same app has from another feed (VLC, Wireshark and Thunderbird have one from EPEL or Rocky). Ubuntu's `thunderbird` only installs the snap, and `7zip`, `git` and `python3` have no menu entry, so only another feed or a stand-in helps there
- [ ] Small icons drawn for their size on the other screens (owner, 25 Dec 2026; done for the Windows agent and App Store and the Linux tray icon, `docs/design/icon-styles.md` "Small sizes"): the console's browser tab, the Linux launcher and tray menu, and Android.
- [ ] Status icons in the tray's notification icon and toasts, the WinUI 3 store's buttons and Android menus in the icon sets
- [ ] App Store window icon on GNOME and KDE: MyDM (or branded) icon in the window and dock (owner, 3 Dec 2026; the Windows app has it)
- [ ] Windows 7 sign-in backgrounds per screen shape (`background1024x768.jpg` etc.): written on `feature/small-followups` (24 Dec 2026; the picture script checked by hand; built and tested 25 Dec 2026); left: a look at the sign-in screen of the Windows 7 VM at 1024x768 and 1440x900, since the sizes Windows looks for come from community lists

### Identity, single sign-on and sign-in security

Design: [`docs/design/identity-sso-and-sign-in-security.md`](docs/design/identity-sso-and-sign-in-security.md) "Build order"; steps 1 to 6 are on main (step 4, Linux sign-in with directory accounts, merged 6 Dec 2026 from `feature/linux-directory-signin` with the owner's security review: contract §39, guide `docs/LINUX-DIRECTORY-SIGNIN.md`; lab runs on `mdm-ubuntu` with Himmelblau 5.0 nightly and authd 0.7.2, and in Fedora 45 containers with SSSD idp and Himmelblau, all against Keycloak; step 5, the work account on the Windows sign-in tile, merged 6 Dec 2026 from `feature/work-account-tile` with the owner's security review: contract §23.8, Windows 11 VM 12/12 against Keycloak, `server/deploy/lab-win-workaccount-test.py`; step 6, the SAML 2.0 service provider, merged 6 Dec 2026 from `feature/saml-sp` with the owner's security review: crate `mdm-saml`, `/api/v1/saml*`, Keycloak container test `server/deploy/lab-saml-keycloak.sh`).

- [ ] Lab run against a test Entra tenant (app roles, overage with more than 200 groups)
- [ ] Sign-in broker: the page in an Android Custom Tab during provisioning; MQTT nudge when a request is decided (the agent polls every 3 s); a lab run on the Ubuntu and Windows 11 VMs with a real IdP; `bind_user` from the tray
- [ ] Sign-in factors by hand on Windows: "Other user" tile, a wrong password after a right code, Remote Desktop with NLA, the setting dropped while the sign-in screen shows, the PIN tile hidden with `require_factor`
- [ ] Sign-in factors: a phone app scanning the QR and the capture exclusion checked; GDM
- [ ] Remote password reset: the graphical sign-in screens (the VM runs changed the password through `NetUserChangePassword` and `su`) and the end of an unused temporary password after its 24 hours on a real device
- [ ] Remote password reset: sending the temporary password by email (MyDM has no mail code; needs an SMTP setting and the owner's decision), FreeBSD accounts, console screenshots
- [ ] SSO for web apps: run the OpenID Foundation's conformance suite (Basic OP, RP-initiated and back-channel logout)
- [ ] SSO for web apps: a SAML identity provider behind the sign-in page (not offered yet: its answer is a cross-site POST without the page's SameSite=Lax cookie, so it needs a step that ties the answer to the browser); console screenshots; apps in the App Store
- [ ] Silent sign-in on managed devices: signing out of Windows and switching users with a TPM key (passed with software keys), unlocking with a factor, screenshots of the tray menu. The key in a virtual TPM ran on 7 Dec 2026 with Edge and Chrome: it found that the tray never deleted TPM keys (fixed and merged 7 Dec 2026). GNOME on the Ubuntu VM passed the same day, 38/38 (`server/deploy/lab-linux-devsso-test.py`)
- [ ] Silent sign-in on managed devices: Android (`setKeyPairCertificate`, `onChoosePrivateKeyAlias`), FreeBSD, Firefox, snap Chromium, `tpm2-pkcs11` keys on Linux, `DOMAIN\name` and `AzureAD\name` accounts, deleting the key at the OS sign-out itself
- [ ] `pam_mydm` on FreeBSD (OpenPAM), and reading the offline code key itself when the agent is down
- [ ] Security keys with a real FIDO2 key (PIN) and a U2F-only key on Windows 11 and Ubuntu (USB passthrough, a YubiKey), screenshots of the PIN field and the tray dialogs; a real OATH token (HOTP and TOTP) through the tray
- [ ] Linux directory sign-in: Entra ID mode on a VM (needs a tenant)
- [ ] Linux directory sign-in: an Entra tenant run of all three providers (needs a test tenant; the owner has none yet)
- [ ] Linux directory sign-in: lab runs on `mdm-rocky` with authselect, and authd on Ubuntu 26.04
- [ ] Linux directory sign-in: the client secret for `sssd_idp` sealed to the device (vault key) instead of in the policy
- [ ] Work account at the Linux sign-in: the same through `pam_mydm` (code and address as PAM text, then the password) and the GDM greeter
- [ ] SAML follow-ups: a lab run with Keycloak's assertion encryption on, IdP-initiated sign-in (if ever wanted), single logout, Entra ID and AD FS lab runs
- [ ] Steps 7 to 9, 11 and 12 of the build order (steps 10 and 13 are on main; what they still miss is above)

### Policies

- [ ] Policies on every device group: a screenshot for the guide (the combined **Device groups** card of `feature/group-card`), and `console-store-13-group` again from the docs server: the card, its list and the page's menu changed
- [ ] DISA STIG templates: lab run on Windows 11 and Rocky 9 and 10 (Credential Guard's UEFI lock: use a throwaway VM or a snapshot); later Windows Server and Ubuntu
- [ ] NIST and PCI DSS templates: lab run on Windows 11, Ubuntu, Rocky and the emulator (control numbers checked against published sources on 7 Dec 2026, see `schema/templates/frameworks/map.mjs`)
- [ ] `desktop.signin_factor@1` lists FreeBSD in `x-platforms` but its agent plugin runs on Windows and Linux only, so FreeBSD devices report it `unsupported` (found 7 Dec 2026; `docs/os-support.json` has it right; needs `pam_mydm` on OpenPAM). `mdm.script@1`, `mdm.signed_time@1` and `mdm.content_sources@1` run on FreeBSD since `feature/freebsd-next` (lab-run 13 Dec 2026), and `scripts/os-support.py --check` compares the schemas too.
- [ ] User groups: a lab run on the Android emulator
- [ ] User groups: the daily check at the directory ([design](docs/design/user-groups.md#the-daily-check-at-the-directory)): a run against a real Entra tenant

### Signing

- [ ] The publisher's agent index signed with ML-DSA too: the owner makes the key and adds the secret `MDM_INDEX_PQ_KEY`, and after the next release the variable `MDM_AGENT_INDEX_PQ_KEYS` (docs/design/key-inventory-and-rotation.md, "The agent index's second signature")

### Admin command line `mydmctl`

- [ ] Single sign-on through the browser (`mydmctl login --sso`): a run in a real browser with an identity provider, a screenshot of the approval page for `docs/ADMIN-CLI.md`
- [ ] Viewing vault secrets

### Agent and server updates

- [ ] A real run of the host updater (the release workflow has published every release since 26.12.2)
- [ ] Tray by default: lab run on a Linux desktop VM (Windows 11 passed 21 Dec 2026). No tray yet on FreeBSD desktops and with the static Linux agent (Bazzite and other image-based desktops): it needs a package key that older servers accept in the index
- [x] Tray watch (owner, 26 Dec 2026; `feature/tray-watch`, no migration; security path: the service starts a program in people's sessions, merge approved by the owner 26 Dec 2026; agent/README.md "Tray icon"): the icon back after Explorer or the panel crashed, a stopped tray started again. Lab: `server/deploy/lab-win-tray-watch-test.py`, `lab-linux-tray-watch-test.py`, `lab-linux-tray-panel-test.sh`. Passed 26 to 28 Dec 2026: Windows 11, 7 and 8.1 14/14 each, Ubuntu GNOME 9/9, panels of Xfce, KDE and GNOME 10/10. Not run: Windows 10
- [ ] Agent variants: the MSIs stay unsigned until the owner sets up a code-signing provider (`docs/RELEASING.md`); the Android app is signed since 26.12.18. Not lab-run: the FreeBSD i686 package.
- [ ] Staging's internet path tested only through the bundle path's shared code

### Server

- [ ] Requests that hold a database connection or transaction while they ask the pool for another (AGENTS.md "One connection per request"): fixed 26 Dec 2026 for the console's reads and the device sync; the ones left are changes made one at a time by an admin (`app_discovery.rs` `add_app_setting`, `apps.rs` `add_to_policy`, `app_removal.rs`, `pki.rs`, `password_resets.rs`, `vault.rs`), background rounds, `plan_rollout`, and on the device API `vault.rs` escrow, `admin_access.rs` report, `sso.rs` factor and `boot.rs`. Consider a check in CI that finds new ones.
- [ ] Prepare the setting schemas at the server's start: today the first policy publish does it on a request thread (`validators()` in `mdm-api/src/policy.rs`; 0.1 to 0.4 s in a release build, over 2 s in a debug build, when the health check fails for a moment; found 28 Dec 2026)
- [ ] Mandatory mTLS
- [ ] Two-admin approval of key operations: a console screenshot for the guide, and SSO, SAML and code-signing keys, which it doesn't cover
- [ ] Other four-eyes approvals
- [ ] MQTT push: nudge for commands that are waiting already, when a device subscribes to its command topic and once right after the broker starts to listen for notifications. Today a command sent while push is down waits for the device's next normal sync (5 minutes by default on computers, about 15 on Android)

### Web console

- [ ] Phase 2's exit test in one run, never recorded: an admin builds a passcode policy, assigns it and generates an enrollment QR entirely in the console; a Helpdesk user can lock a device but not edit policies
- [ ] App icons in every size, read from a queue and refreshed (merged 26 Dec 2026): a try on a real PC and phone
- [ ] App icons that agents report from installed apps (contract §62, on main): lab runs on Windows 11, Ubuntu and the emulator ([design](docs/design/console-look-and-feel-icons-and-layout.md#build-spec-icons-of-installed-apps))
- [ ] Owner to decide: approving or denying an App Store request by its ID (`POST /api/v1/store-requests/{id}/approve|deny`) still works for a caller limited to device groups on another group's request; the list follows the groups since `feature/dashboard-attention`. A decision tracks or refuses the package for every device, so limiting it changes what scoped App managers can do (security path: RBAC)
- [ ] Settings at the device level and the provider level; Storage page per tenant (provider level, with multi-tenancy)
- [ ] Driver updates: the number under **Devices** opens the list of those PCs (done on `feature/small-followups`, 25 Dec 2026); left: the Linux and FreeBSD packages there still show only a number, since the server has no list for them
- [ ] Four-eyes approvals

### Translations

- [ ] A native speaker checks the machine-made zh, ja, ko, ms and id translations

## 6. Asked for, not started

Nothing waiting: a new ask goes here as a checkbox until it gets a phase, a backlog line or a branch.

## 7. Merge hazards

- **Migration numbers:** a new migration takes a number after the highest in `server/crates/mdm-db/migrations/` on main and on the open branches above (check with `git ls-tree` on each); a branch that merges after another with a higher number renumbers its own. sqlx applies a lower, unapplied number too, but keep them in order. Main's highest is `20261230001100_approval_follows_setting` (27 Dec 2026).
- **Contract section numbers:** §70 is the last on main. Renumber when branches merge in another order.
- Branches behind main merge main in first (or are merged with a merge commit); re-run `cargo test --workspace`, the Android JVM tests and the console tests after each merge.
- **Android screens** are Material 3: a branch that changes one uses `AgentActivity` and the `Ui` helpers and keeps every word in `res/values*/strings.xml`.
- **New console text** must be wrapped in `t()` and translated (`node scripts/i18n-extract.mjs --write`), or the console's `npm test` fails.
- Design changes go into the matching `docs/design/<file>.md` (index: `docs/design/README.md`), work items into this file.
- AGENTS.md and this file are edited on almost every branch: resolve their conflicts by keeping both sides' facts.
