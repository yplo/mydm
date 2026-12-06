# TODO — outstanding work

The single list of open work, so any new session or agent can pick it up. **Update this file whenever a task finishes, starts, or gets blocked** (AGENTS.md §2 rule 6). Designs live in [`docs/design/`](docs/design/README.md), the order of the phases in [`PLAN.md`](PLAN.md); every work item is a checkbox here, the feature overview in `FEATURES.md` and `README.md`, rules in `AGENTS.md`, the test lab in [`docs/LAB-SETUP.md`](docs/LAB-SETUP.md), repo-level working notes in `MEMORY.md`.

Finished work leaves this file: what a merged branch built is in main's history (`git log --merges main`), `FEATURES.md` and `AGENTS.md` §8. Phase items keep their ticked checkbox (PLAN.md's progress counts them) but only a short name; partly built items list only what is still open.

_Last updated: 6 Dec 2026 (finished and superseded items removed, partly built items cut down to their open steps, lab setup moved to `docs/LAB-SETUP.md`)._

Status words: **review** = done and tested, waiting for the owner's review and a merge; **in progress** = a thread is working on it; **blocked** = waiting on the owner; **not started** = asked for, no code yet.

<!-- toc:begin -->
**Contents**

- [1. Branches in progress](#1-branches-in-progress)
- [2. Work in progress on main](#2-work-in-progress-on-main)
- [3. Planned work by phase](#3-planned-work-by-phase)
  - [Phase 0 — Foundations and risk spikes (weeks 1–3)](#phase-0--foundations-and-risk-spikes-weeks-13)
  - [Phase 1 — Core platform (weeks 4–8)](#phase-1--core-platform-weeks-48)
  - [Phase 2 — Admin console MVP (weeks 9–10)](#phase-2--admin-console-mvp-weeks-910)
  - [Phase 3 — Android agent and configuration (weeks 11–15)](#phase-3--android-agent-and-configuration-weeks-1115)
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
  - [Phase 15 — Network boot installs and recovery (about 3 weeks; after phase 5)](#phase-15--network-boot-installs-and-recovery-about-3-weeks-after-phase-5)
  - [Phase 16 — Remote assistance (about 6–9 weeks; after phase 7 desktop UIs, Android part after phase 4)](#phase-16--remote-assistance-about-69-weeks-after-phase-7-desktop-uis-android-part-after-phase-4)
  - [Phase 17 — Rust engines for remote assistance and the mesh (about 8–12 weeks; after phase 16)](#phase-17--rust-engines-for-remote-assistance-and-the-mesh-about-812-weeks-after-phase-16)
  - [Network edge and staging sites (owner, 5 Dec 2026; spec approved: `docs/design/network-edge-and-staging-sites.md`; phase 1 merged 5 Dec 2026, MR !23; phase 2 on branch `feature/staging-remote`)](#network-edge-and-staging-sites-owner-5-dec-2026-spec-approved-docsdesignnetwork-edge-and-staging-sitesmd-phase-1-merged-5-dec-2026-mr-23-phase-2-on-branch-featurestaging-remote)
  - [Phase 18 — FreeBSD agent (about 3–4 weeks; after phase 5)](#phase-18--freebsd-agent-about-34-weeks-after-phase-5)
- [4. Backlog: asked for, not yet in a phase](#4-backlog-asked-for-not-yet-in-a-phase)
- [5. Follow-ups from finished features](#5-follow-ups-from-finished-features)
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

Every branch below is pushed to GitLab and has its own folder beside the main checkout (never switch the branch of `D:\Development\mydm`). Merge order matters: see section 7.

| Branch | Folder | What it holds | Status |
| --- | --- | --- | --- |
| `feature/signed-discovery` | `mydm-signed-discovery` | Signed discovery, busy answers with `Retry-After`, a shared backoff (contract §37) | **in progress** |
| `feature/staging-remote` | `mydm-staging` | Network edge and staging sites phase 2: staging over HTTPS, bundles | **in progress** |
| `feature/sync-choices` | `mydm-syncchoice` | Settings sync: choices per provider, changes made while a provider is off | **in progress** |
| `feature/linux-directory-signin` | `mydm-dirsignin` | Linux sign-in with directory accounts (authd, SSSD idp), Fedora device in the lab scripts | **in progress** |
| `feature/work-account-tile` | `mydm-worktile` | Windows work-account tile: sign-in broker QR and code on the sign-in screen | **in progress** (WIP) |
| `feature/screenshots` | `mydm-shots` | Guide screenshots, one image per screen (owner, 6 Dec 2026) | **in progress** |
| `feature/app-provenance` | (GitLab only) | App provenance (spec approved by the owner 3 Dec 2026) | **in progress** |
| `feature/pause-work-apps` | (GitLab only) | Android: `pause_work_apps`, `pause_kiosk` and app control commands, emulator run | **in progress** |

The folder `D:\Development\mydm-win7` (branch `feature/win7-agent`, merged) is kept: it runs the lab netboot server ([`docs/LAB-SETUP.md`](docs/LAB-SETUP.md)).

Security reviews the owner still owes on code already on main (flagged in commits, not yet recorded as reviewed): the credential vault (secret storage), the compliance engine, and network boot (enrollment path, unauthenticated `/boot/v1`).

## 2. Work in progress on main

| Item | Status | Next step |
| --- | --- | --- |
| User settings sync (contract §36, merged 6 Dec 2026) | on main; lab runs passed on Windows 11 (22/22), Ubuntu GNOME (17/17) and the API 35 emulator (11/11) | Firefox profiles saved by Firefox as lab fixtures (with a primary password, an old 3DES profile) and the primary password asked in the tray window; profile choices and **Create it** in the tray window; several Firefox installations; Android **My settings**: Keystore-held key, pictures and the KeePass folder, and its entry on the status screen as a screenshot (`SHOTS=docs/images` in `usersync-emulator-test.sh`); lab checks of Paint.NET's value names, KDE on a desktop VM, GNOME in a real graphical session, Outlook signature encodings |
| User sign-in and kiosks | on main | Linux multi-app kiosk (needs a MyDM launcher), `remove_on_unassign`; kiosk fields the agent doesn't act on yet (`docs/KIOSK.md` "What is not done yet"): `idle_reset_minutes`, the Windows restrictions one by one (only `removable_storage`), the Linux restrictions other than removable media and SysRq, a MyDM-made Windows kiosk account without automatic sign-in, a fallback shell on Windows Home |
| Agent UI and temporary admin: deferred hardening | on main | A report of admin changes made during a grant (agent side), per-caller socket rate limits |
| Built-in WSUS endpoint (phase 14) | on main | Removing updates without an uninstall behaviour through the agent with DISM, optional updates on a real client, published apps (publishing certificate), MS-WSUSSS, `mdm-updates` as its own service |
| Releases on GitHub | `v26.12.2` published | Next release: AGENTS.md §5 "Releases and publishing". Not yet tried: a server picking up the published index (`agent_source.url`), the host updater `deploy/mdm-host-update.sh` against a real image digest |
| Windows GitLab runner (job `store-windows`) | working since 3 Dec 2026 | Check that the next main pipeline's `agent-packages-windows` MSIs contain the `store` folder; the owner updates GitLab Runner on the VM from 18.10.0 to 19.0.x; set `WINDOWS_RUNNER` to `0` if the runner goes offline for long |
| About lines and licence rows | on main | Android status screen screenshots in `docs/ANDROID-MANAGEMENT.md` still show the old rows (retake with `android/scripts/screenshots.sh`); no guide shows the About entries yet |
| Webhooks and the events outbox (phase 8) | paused | Resume when the open branches are merged |

## 3. Planned work by phase

Every planned work item, under the phase of [`PLAN.md`](PLAN.md) it belongs to; tick it when it is done (on main, tested as the item says). A phase is done when all its items and its exit test are ticked. Designs: [`docs/design/`](docs/design/README.md).

### Phase 0 — Foundations and risk spikes (weeks 1–3)

- [ ] Monorepo and CI for Rust, Java and web; release signing for APK, MSI, .deb and .rpm. Left: the owner creates the signing keys and adds the release secrets (AGENTS.md §5), then a tagged release checks every signature
- [x] Contracts fixed
- [x] Test lab ready
- [ ] **Spike:** QR provisioning from a local HTTP URL with Wi-Fi in the QR, fully managed and company-owned work profile, on the emulator
- [ ] **Spike:** BYOD work profile created by the company portal app; silent APK install in each mode
- [ ] **Spike:** AMAPI on a Google Play emulator image: bind a test enterprise, enroll with an AMAPI token, patch a policy, run the Java app as an extension app (AMAPI SDK) and receive a Pub/Sub status
- [ ] **Spike:** Launcher3 fork builds outside the AOSP tree and runs as the home app
- [ ] **Spike:** `clearDeviceOwnerApp`, `resetPasswordWithToken` and foreground-service time limits on current Android versions
- [x] **Spike:** embedded MQTT broker holding 2× the target device count with certificate auth (20,000 held)
- [ ] **Spike:** BPF LSM availability and an Aya test program on Ubuntu LTS and RHEL 9 kernels, Secure Boot on and off
- [ ] Exit test: contracts reviewed and frozen; every spike has a written pass/fail and, where it failed, the fallback chosen.

### Phase 1 — Core platform (weeks 4–8)

- [ ] `mdm` container services. Left: `mdm-gateway`, `mdm-pki`, `mdm-signer` and `mdm-worker` as their own services (libraries inside api and device today), Unix sockets with per-service users, a DB role per service
- [x] Tenant-ready data model with row-level security
- [ ] Built-in PKI. Left: the setup wizard (browser key ceremony) and cross-signed CA rotation
- [x] Enrollment tokens with use limits; device registry; per-device offline secret
- [x] Policy store
  - [x] Policy drafts
  - [x] Install plans and short-lived signed approvals (contract §38)
- [ ] Device API and sync. Left: the ingest queue (partitioned, SKIP LOCKED batches), rollout pacing with `Retry-After` on sync, a shared backoff library and signed discovery (the last three on `feature/signed-discovery`), per-service connection pools and CPU shares from the supervisor, append-only partitioned tables, batched COPY, summary tables
- [x] Recovery endpoint for expired certificates; signed server timestamps
  - [ ] Signed time lab run on FreeBSD
- [ ] Settings registry and dependencies. Left: the dependency framework (declared requirements, checks, states) and the console readiness report
- [x] Storage budget and log controls library (shared with agents)
  - [ ] Agent pruning job (installer cache, logs, offline queue), log controls as settings, per-device usage on the Storage page, pruning of server history tables and local backups
- [ ] Users and RBAC. Left: break-glass owner account, BYOD enrollment through OIDC, custom roles
- [ ] REST API, OpenAPI and audit. Left: request and response schemas in the generated OpenAPI spec, the events outbox (paused with webhooks, phase 8)
- [ ] Nightly backups with WAL archiving and weekly restore test
  - [ ] The backup warning on the supervisor's status page
- [ ] Exit test: a test client enrolls, pulls a signed policy, gets a command over MQTT and by polling with the broker stopped, renews an expired certificate through the recovery path; a Read-only token can't publish; a backup restores into a scratch database.

### Phase 2 — Admin console MVP (weeks 9–10)

- [x] OIDC sign-in; role-aware navigation
- [ ] Console look and feel: bundled icon set, platform badges, app icons from packages, dashboard, tabs (PLAN.md, Console look and feel)
- [x] Local accounts with second factors
- [x] Devices: list, filters, detail page
- [x] Policies: forms, draft → publish, history and diff, assign, roll back
- [ ] Enrollment: tokens, QR generator with optional Wi-Fi and mode choice, BYOD link; Enroll page with Windows (PowerShell) and Linux (bash) tabs, the tab matching the browser's platform opened first
- [ ] Users, groups, OIDC mappings, roles and scopes
- [x] Settings page generated from the registry
  - [ ] Settings at the device level and the provider level; Storage page per category, tenant and device; certificate health view
- [ ] Remote actions: lock, sync, wipe, message, unenroll (queued until next connection) and the unenrollment request queue; offline unlock page
- [ ] Exit test: an admin builds a passcode policy, assigns it and generates an enrollment QR entirely in the console; a Helpdesk user can lock a device but not edit policies.

### Phase 3 — Android agent and configuration (weeks 11–15)

- [ ] QR provisioning with optional Wi-Fi and CA pin; provisioning activities; enrollment by token or OIDC
- [ ] Modes: fully managed, BYOD work profile, company-owned work profile. Left (docs/design/android-management-modes.md "Not in this release"): pause compliance while the work profile is off, automatic groups per mode, detect a work profile removed by the person, Wi-Fi for work apps only, OIDC sign-in during BYOD setup
- [ ] Configuration: passcode, screen timeout, restrictions, CA and client certificates, Wi-Fi with WPA-Enterprise/EAP, system update policy, pinning mode, time and time zone
- [x] MQTT in a foreground service, HTTPS polling, backoff and network-change retry
- [ ] Remote actions: lock, wipe, passcode reset, remove work profile, unenroll (release, retire, wipe); user unenrollment requests
- [ ] Offline unlock screen (exit kiosk, unenroll, reset passcode, exit lost mode) with lockout and audit upload
- [ ] Recovery behaviour: expired-certificate path, impossible-clock detection, "Re-enrollment needed" screen, action after long loss of contact
- [ ] Compliance checks on Android: passcode, encryption, restrictions, patch level, verified boot; audit and enforce; actions
- [ ] Inventory with hardware details and event-driven app changes; capability reporting and on-device dependency setup for Android options
- [ ] UI: settings view, native progress notifications, install prompts with snooze and deadline, storage budget and log controls
- [ ] USB: attach monitoring and class restrictions
- [ ] Exit test: an emulator per mode enrolls, gets its policy, EAP-TLS profile and certificate (authentication checked with `eapol_test`), fixes drift, shows progress and an install prompt, and recovers after its clock is moved past certificate expiry.

### Phase 4 — Android kiosk, location and app distribution (weeks 16–19), then Android pilot (weeks 20–21)

- [ ] Kiosk launcher (Launcher3 fork): allowed apps only, locked layout, single- and multi-app, admin gesture, timed exit and re-entry, progress banner, optional settings and store buttons
- [ ] Location: GPS and Wi-Fi site mapping, scheduled, shutdown and last-gasp reports, lost mode, power menu hidden in kiosk and lost mode; console map
- [ ] Shared devices: secondary and ephemeral users on devices that support them, provisioned remotely
- [ ] Content store and signed bundle import/export
- [ ] App catalog: APK upload, versions, detection; required and available assignments; update all, update selected, force now, pin, uninstall (allow and block lists are on main)
- [x] App store screen in every Android UI with install requests and approvals
- [ ] Roaming and metered detection, download rules, user pause up to 7 days
- [ ] Inventory history: current copy, change log, hardware components, monthly snapshots; console timeline and as-of view
- [ ] Replace device for Android
- [x] `PolicyBackend` interface with `DpcBackend`, `offline` / `gms` build flavours
- [ ] Catalog accepts desktop formats (MSI, MSIX, EXE, .deb, .rpm) for later phases
- [ ] Exit test: a required app installs silently with no internet; a forced update reaches selected phones within one sync; a kiosk survives reboot; lost mode reports location; a replaced phone gets its predecessor's configuration.

### Phase 5 — Windows and Linux agent (weeks 22–26)

- [ ] Core: policy verify, downgrade refusal, local state, content cache, MQTT, HTTPS polling, backoff, network-change triggers, pinning modes, recovery path, clock checks, storage budget; capability reporting and dependency setup (packages from the mirror, Windows features, boot settings, restarts through install prompts, clean-up of MDM-installed dependencies)
- [ ] Enrollment: token and OIDC (browser with PKCE, device code on headless Linux); keys in the TPM where present; one-line enrollment: hash-checked `/mdm/install.sh` (detects Debian/Ubuntu, RHEL family, Fedora, openSUSE/SLES and architecture) and `/mdm/install.ps1` (edition, architecture, elevation), `POST /api/v1/enrollment/one-liners`
- [ ] Plugins: password, screen-lock, hardening and Windows group policy, firewall, certificates with Windows system and user scopes, Wi-Fi and wired 802.1X, inventory with hardware details, apps, app-control, time sync, location and lost mode, power-off locking
- [ ] Windows group policy without a domain: native `Registry.pol` writer, per-user local policies, ADMX/ADML sync from clients into a central template store with supported-on reporting, staging import of vendor templates, capture of a reference PC's policy, GPO backup import, preference replacements (drives, printers, shortcuts, tasks), console policy editor
- [ ] Remote actions: lock, password reset, account unlock, rotating local admin password, unenroll with self-uninstall
- [x] Credential vault
- [ ] User profiles: create and remove local user profiles remotely; home folder, roaming profile and folder redirection to a configured network share (SMB on Windows; NFS or SMB on Linux); REST API for profiles and file shares; offline handling (Windows Offline Files in always-offline mode, profiles created while the share is reachable, Linux sync mode with conflict copies, unsynced-change alerts); home folder creation on a Linux NAS by mdm-worker over SSH with a restricted mdm-homes helper (folder, permissions, quota, Samba account, random per-user share password stored by the agent); test with a Samba VM and by stopping it mid-session
- [ ] Disk encryption status and key escrow. Left: LUKS key escrow (LUKS is only reported)
- [ ] Replace device for Windows and Linux
- [x] Windows service, systemd unit; MSI, .deb, .rpm; signed self-update with rollback; local socket API
- [ ] Exit test: a Rocky VM enrolls by pasting the console's bash one-liner and a Windows Server VM by the PowerShell one-liner; a tampered bootstrap script is refused; Windows 11 and Ubuntu VMs enroll with OIDC, apply the baseline, install a catalog app, get a provisioned user whose Documents folder lives on the lab file share, and keep enforcing with the network disconnected.

### Phase 6 — Compliance engine, USB control and Linux eBPF (weeks 27–29)

- [ ] Compliance engine on Windows and Linux: registry, security and audit policy, service, file, sysctl, package and mount checks; remediation through plugins; audit and enforce; tailoring and exceptions. Left: a Windows VM run of enforce mode
- [ ] Rule import: XCCDF/OVAL (CIS content from your SecureSuite membership, ComplianceAsCode, Microsoft baselines, STIGs) converted on the server
- [x] Compliance actions including RADIUS quarantine VLAN
- [x] Signed evidence reports
- [ ] Fleet dashboard, failing-rule report
- [ ] `usb-control`: event logging, class rules, VID:PID and serial allow/block lists, audit mode, exception requests through the shared notification / dialog / tray and approval flow (Windows installation restrictions, Linux kernel USB authorization)
- [x] App control on Windows and Linux
- [ ] Linux eBPF (Aya): kernel detection; BPF LSM execution control and USB write blocking; per-app network rules and connection inventory; activity monitoring; agent self-protection; fanotify, mount and nftables fallbacks
- [ ] Exit test: a CIS Level 1 profile in audit mode scores both VMs, enforce mode raises the score, a blocked USB stick is refused and logged, and an unlisted program is blocked on Ubuntu with eBPF and with the fanotify fallback.

### Phase 7 — Updates, app feeds, mirrors and desktop UIs (weeks 30–34)

- [x] **Spike first:** parse `wsusscn2.cab` in Rust; offline scan and install
- [x] **Spike:** minimal MS-WUSP endpoint
- [ ] **Spike:** download a Microsoft 365 Apps build from the Office content delivery network in Rust on Linux; otherwise fall back to an agent job on one managed Windows PC
- [ ] Optional, for sites that already run WSUS: `wsus-publisher` agent plugin on the WSUS host (local publishing of MSI/MSP/EXE apps and the agent MSI, signed with the code-signing CA; target groups and approvals mirrored from rings); `windows_update_source` setting; agent writes Windows Update policy values; results merged with agent reports; fallback to agent install
- [ ] `mdm-updates`: catalog parsing, supersedence, approvals per ring, .msu download on staging; agent offline scan and install; cached update pruning and component store cleanup
- [ ] Chocolatey and NuGet-format feeds. Left: packages that need scripts (wait for `desktop.script_package@1`)
- [ ] winget source. Left: dependencies converted with the app
- [ ] Microsoft apps: Microsoft 365 Apps through the Office Deployment Tool from a local source; Edge, Office MSI, .NET and Visual C++ from Microsoft Update metadata
- [ ] `mdm-mirror` for apt and dnf with the MDM's repo key; maintenance windows; edge and staging roles
- [ ] Windows company portal and Linux UI agents. Left: Linux UI agents (GTK4/libadwaita with optional GNOME Shell extension, Qt 6/Kirigami for KDE, Tauri fallback) on `mdm-ui-core`; the WinUI 3 app linking `mdm-ui-core` (it takes its words from `mydm-tray --store-strings` today)
- [ ] Desktop progress notifications, install prompts (now, restart, shut down, at next shutdown, later) with deadlines, business hours and battery checks; user pause
- [ ] Console: update approvals and dashboards, desktop app assignments
- [x] Driver updates
- [ ] Exit test: on the isolated network a Windows VM installs an approved cumulative update, a second Windows VM gets the same update and a catalog MSI through a lab WSUS server driven by the MDM, an Ubuntu VM patches from the mirror, a converted Chocolatey app installs with no trace of Chocolatey, a winget app and Microsoft 365 Apps install offline, and a user installs an app from the portal on GNOME, KDE and Windows.

### Phase 8 — Integrations, mesh, ACME and time service (weeks 35–37)

- [ ] Webhooks: subscriptions, filters, signatures, retries, dead-letter, replay
- [ ] Approvals (four-eyes), custom roles, API token management, LDAP/AD sync
- [ ] **Spike first:** Tailscale client joins Headscale through system policies on a Windows VM and the emulator
- [ ] Mesh: Headscale, pre-auth keys at enrollment, `mesh-vpn` plugin, ACLs from groups, DERP relays
- [ ] ACME server in `mdm-pki` with account binding and name policies; built-in ACME clients
- [ ] `mdm-time` (ntpd-rs) with NTP and NTS; clock offset reporting
- [ ] FreeRADIUS option for offline sites
- [ ] Syslog/SIEM forwarding
- [ ] Exit test: a webhook receiver gets signed events; a wipe waits for a second admin; a VM on a separate network reaches the MDM through your relay; win-acme and certbot get certificates from the internal CA.

### Phase 9 — Security review, drills, full pilot and go-live (weeks 38–40, then pilot weeks 41–42)

- [ ] AI-run security review, every finding reviewed by a person: signing and keys, mTLS and pinning, the recovery endpoint, RBAC and approvals, tenant isolation, offline codes, secret storage, the supervisor and service sockets, eBPF programs, USB and compliance engines, upgrade bundles
- [ ] External penetration test; all high findings fixed
- [ ] Drills: backup and point-in-time restore, upgrade and automatic rollback, routine rotation of every key class in the key inventory (ML-DSA keys included), emergency revocation of a signing key, trust-root and CA rotation with devices that were offline throughout, an agent two releases old falling back to older API versions, expired-certificate recovery
- [ ] Load test with simulated devices at 2× the expected fleet and against the design targets (10,000 devices per node, 50,000 per three-node pool), including a mass reconnect after an outage
- [ ] Real-hardware check of everything the emulator and VMs can't prove (list in Working rules)
- [ ] Admin runbook and user guides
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
- [ ] Cross-tenant isolation test suite in CI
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
- [x] MS-WUSP endpoints (moves to `mdm-updates` behind `mdm-gateway` later)
- [x] `windows.update_source@1`; the agent reports the Windows Update client ID
- [x] Approvals from `update_approvals` and the `os_updates` catalog (behaviour on a real client still to check)
- [ ] Staging fetches approved update files (rollback approvals are on main)
- [ ] Locally published MDM apps and the agent MSI offered through the endpoint, signed with the WSUS publishing certificate; then optional driver updates as locally published driver updates (Windows Update's Optional updates)
- [ ] Client-side targeting from rings and device groups; deadlines from maintenance windows; `wsus_builtin` and `wsus_preferred` sources
- [ ] Console: channel per device and per update, WSUS reporting merged into compliance
- [ ] Publishing certificate rotation drill
- [ ] Exit test: on the isolated network, Windows 10, 11 and Server VMs pointed at the MDM by the agent scan, download from the nearest edge cache and install an approved cumulative update, a driver update and a catalog MSI with no WSUS server present; blocking the endpoint makes the agent install the same items itself.

### Phase 15 — Network boot installs and recovery (about 3 weeks; after phase 5)

- [x] `mdm-netboot` TFTP and loaders. Left: optional proxyDHCP
- [x] `/boot/v1` menu decisions (security review pending, section 1)
- [x] Boot images from vendor ISOs, boot profiles, sessions with installer progress
- [x] Answer files. Left: Debian preseed
- [x] Recovery: reinstall armed from the device page. Later: the same record once Replace device keeps one
- [x] Console for network boot. Left: CSV import of registered hardware
- [ ] Customised netboot.xyz build on staging (HTTPS pinned to the MDM root, admin sign-in at boot); `desktop.local_users@1`; Secure Boot path through signed shim/bootmgfw
- [ ] Exit test: on the isolated lab network, an empty Rocky VM and an empty Windows 11 VM PXE-boot, are paired from the console and come up enrolled with their accounts and catalog app; a registered Ubuntu VM installs with nobody at the keyboard; an enrolled VM whose disk was wiped boots, is reinstalled after an admin arms it and is compliant again under the same name and group; an unarmed known device boots its local disk.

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

### Network edge and staging sites (owner, 5 Dec 2026; spec approved: `docs/design/network-edge-and-staging-sites.md`; phase 1 merged 5 Dec 2026, MR !23; phase 2 on branch `feature/staging-remote`)

- [x] Spec with the owner's decisions
- [ ] Phase 1, edge content cache. Left: a lab run with a branch VM
- [x] Devices report misbehaving edges and the server revokes them
- [ ] Phase 2, staging over HTTPS and bundles (branch `feature/staging-remote`): staging certificate and pairing, `/staging/v1` work, results and blobs, staging without database access; bundle key, export, import (console, `mydmctl bundle import`), request bundles; tests; lab run
- [ ] Phase 3 (optional): edge relay of the device API for branches offline from the WAN
- [ ] Today's `MDM_ROLE=edge` with a database URL: deprecation warning for one release, then removed (docs/UPGRADING.md)

### Phase 18 — FreeBSD agent (about 3–4 weeks; after phase 5)

- [x] `freebsd` platform value on the server, console and device API
- [x] Agent on FreeBSD with its setting types
- [ ] Inventory on FreeBSD. Left: check disks (GELI) and network from the sysinfo crate in the lab
- [ ] One-line install, rc.d script, `pkg` package, self-update and self-removal. Left: a lab run of self-update
- [ ] Cross-build for `x86_64-unknown-freebsd` and `aarch64-unknown-freebsd` and CI jobs
- [ ] FreeBSD pkg repositories as app feeds on staging
- [ ] FreeBSD lab runs of features merged after the agent: signed time, remote scripts, the business-hours gate for `freebsd.updates@1` (with `hw.acpi.acline`), `pam_mydm` on OpenPAM
- [x] Lab run on a FreeBSD 14 VM
- [ ] Exit test: as in PLAN.md phase 18.

## 4. Backlog: asked for, not yet in a phase

Requests from the owner that have a short description but no phase yet. Each gets a spec the owner approves before code (AGENTS.md §7); sketches are in `PLAN.md` "Backlog: requested changes" and the designs.

- [ ] **Server sizing** (owner, 1 Dec 2026): runtime switching of features through the supervisor and the sizing step of first-run setup (`docs/design/server-sizing-and-feature-recommendations.md`).
- [ ] **First-run setup, recovery and system status in the web admin** (owner, 30 Nov 2026): new server, adding a high-availability node, restore from backup, repair and upgrade, all in the browser; backup targets (immutable S3, offline USB copies) and per-backup data keys in the console. Design: "First-run setup, recovery and system status in the web admin".
- [ ] **Agent package metadata from the binary**: left: OS limits (they live in the signed `agent_release@1`) and the Android APK path.
- [ ] **App catalog import from more sources**: any URL (downloaded on staging, hashed into the content store); Google Play and F-Droid are on main, left there: an emulator run and the managed Google Play iframe (AMAPI, phase 13).
- [ ] **Paging on every list**: other lists that can outgrow one request, as they appear.
- [ ] **Native Windows MDM (MS-MDE2 enrollment, MS-MDM / OMA-DM) where feasible** (owner, 30 Nov 2026): after v1; spec and security review needed. Suggested first step: a spike in which the agent enrolls the Windows 11 VM with `RegisterDeviceWithManagement` against a throwaway Rust responder and applies `ConfigureStartPins`.
- [ ] **Embedded Linux (Yocto Project)**: AArch64 builds, OTA updater settings, a systemd image run.
- [ ] **Remote assistance through Apache Guacamole** (owner, 1 Dec 2026): planned as phases 16 and 17; next: the remote sessions contract for the owner's approval, then the spike.
- [ ] **ChromeOS** (owner, 4 Dec 2026): spec in [`docs/design/chromeos.md`](docs/design/chromeos.md), waiting for the owner's approval (four decisions).
- [ ] **Games in the inventory** (owner, 4 Dec 2026): games installed through launchers and stores (Steam, Epic, Battle.net, GOG Galaxy, EA app, Ubisoft Connect, Xbox and Microsoft Store on Windows; Steam, Lutris, Heroic and Flatpak on Linux; Android by Play category) in a new optional inventory section (rule 5), so admins can find and block them. Needs a spec first.

## 5. Follow-ups from finished features

What is still missing from features that are otherwise built and on `main`.

### Lab runs not done yet

- [ ] Compliance enforce mode on a Windows VM
- [ ] An apt-tracked app installed on a Linux VM
- [ ] Windows update optional/deadline behaviour on the VM
- [ ] RHEL 9 CIS templates
- [ ] Microsoft baseline domain controller template (needs a domain)
- [ ] Business hours on an Ubuntu desktop VM (an idle inhibitor holds an app upgrade)
- [ ] Android passcode reset token (credential vault) on the emulator
- [ ] Security tools inventory on the lab VMs and the emulator
- [ ] Dual signing: Windows and Linux agents and the emulator with a manifest that requires ML-DSA
- [ ] Quiet reporting on the Windows 11 and Ubuntu VMs (rebuild loop, elevated run, copy out of the project)
- [ ] Application templates applied on the Windows 11 and Ubuntu VMs and installed from the App Store
- [ ] Web apps on the Windows 11 and Ubuntu VMs
- [ ] Offline codes: the Windows Admin unlock tile
- [ ] GNOME/KDE tray and the Linux tray dialogs on a desktop VM (sign-in security window with zenity and kdialog); the Plymouth boot logo on a desktop VM
- [ ] Tray icon kept visible on Windows 10 and 11; sign-in tile offer and switching person on the Android emulator
- [ ] Windows 7 and 8.1: a Windows 11 network-install regression run, a Windows 7 network install with the new first boot (`winsat formal`), the service hardening run with `windows-services-legacy`, icon sets and per-group icon overrides on real devices ([`docs/LAB-SETUP.md`](docs/LAB-SETUP.md#windows-7-and-81-vms))
- [ ] Demo mode: start the rebuilt image with `MDM_DEMO=1` on a fresh lab database, sign in as `demo`, see Notepad++, WinMerge, Geany and Meld reach the App Store, the kiosk and Windows clean-up policies after the key setup, and a boot image upload with its demo install profile
- [ ] Recreate lab and branch-test databases made before the baseline release (sqlx refuses a database that lists migrations the code no longer has)

### Screenshots

- [ ] `docs/OFFLINE-CODES.md` (the tiles), `docs/SCRIPTS.md`, `docs/APP-CONTROL.md` (training, suggested apps, approving them by hand and by an auto-approve rule), the Effective policy tab in `docs/WEB-ADMIN.md` (needs two policies on a group); the rest is on `feature/screenshots`

### Apps, feeds and updates

- [ ] Offline mirror of a .deb's dependencies
- [ ] Air-gapped bundle transport (with `feature/staging-remote`), scan results in bundles
- [ ] Authenticode signer continuity
- [ ] Script packages (`desktop.script_package@1`)
- [ ] Malware scan: automatic rescans before automatic approval (`scan.max_age_hours`), VirusTotal upload, measure clamd's memory in the lab
- [ ] Pass-through downloads: Windows update files once staging downloads them; console list of changed upstream items with **Store**, and the `mydmctl` commands
- [ ] Application templates: Edge and Microsoft 365 Apps catalogue entries if wanted, admin-made templates (later, as decided)
- [ ] Category filters (owner, 4 Dec 2026): left: App Store requests, tracked apps, installed apps, app lists and application templates
- [ ] App versions released as **Urgent** count as security updates (shorter deferral limit)
- [ ] Web apps: available web apps in the App Store (`StoreApp.kind` `web`, `uninstall_web_app` on the local socket), inventory section `web_apps`, Android `android.web_app@1` with `WebAppActivity` and pinned shortcuts

### Business hours and update timing

- [ ] Linux: inhibitors on the session bus (GNOME session manager, freedesktop screensaver) are not seen; only logind's
- [ ] Android agent self-update, when it exists: ask the gate (kind `agent`)
- [ ] Install prompts with snoozes ([Progress and notifications on devices](docs/design/progress-and-notifications-on-devices.md)) respect the same schedule
- [ ] Remote scripts: wire `when: allowed` to the gate

### App control

- [ ] An Android status-screen card, hash rules updated from feed versions, signed WDAC policies (after v1)

### Icons and branding

- [ ] Status icons in the tray's notification icon and toasts, the WinUI 3 store's buttons and Android menus in the icon sets
- [ ] App Store window icon (owner, 3 Dec 2026): MyDM (or branded) icon in the title bar, taskbar, Alt-Tab and task switcher on Windows and in the window and dock on GNOME and KDE
- [ ] Windows 7 sign-in backgrounds per screen shape (`background1024x768.jpg` etc.)

### Identity, single sign-on and sign-in security

Design: [`docs/design/identity-sso-and-sign-in-security.md`](docs/design/identity-sso-and-sign-in-security.md) "Build order"; steps 1 to 3 are on main.

- [ ] Console fields for `subject_mode`, `roles_claim`, `graph_tenant_id`, `graph_base_url` (today `PUT /api/v1/oidc` only)
- [ ] Lab run against a test Entra tenant (app roles, overage with more than 200 groups)
- [ ] Graph connector with a certificate instead of the client secret
- [ ] Sign-in broker: the page in an Android Custom Tab during provisioning; MQTT nudge when a request is decided (the agent polls every 3 s); console column for a device user's `idp_groups`; IdP group to device group mapping (`identity_group_mappings`); a lab run on the Ubuntu and Windows 11 VMs with a real IdP; `bind_user` from the tray
- [ ] Sign-in factors by hand on Windows: "Other user" tile, a wrong password after a right code, Remote Desktop with NLA, the setting dropped while the sign-in screen shows, the PIN tile hidden with `require_factor`
- [ ] Sign-in factors: a phone app scanning the QR and the capture exclusion checked; GDM
- [ ] `pam_mydm` on FreeBSD (OpenPAM), and reading the offline code key itself when the agent is down
- [ ] Security keys with a real FIDO2 key (PIN) and a U2F-only key on Windows 11 and Ubuntu (USB passthrough, a YubiKey), screenshots of the PIN field and the tray dialogs; a real OATH token (HOTP and TOTP) through the tray
- [ ] Steps 4 to 13 of the build order

### Policies

- [ ] Effective policy fleet view: which devices hold which effective policy (by merged hash), and user-group assignments once they exist
- [ ] Policies targeted at a user's devices (needs its own spec: user groups in the manifest merge)

### Signing

- [ ] The publisher's agent index (`agent_index@1`) signed with ML-DSA too (separate key, not the tenant's manifest)

### Admin command line `mydmctl`

- [ ] OIDC sign-in
- [ ] Viewing vault secrets

### Agent and server updates

- [ ] A real run of the host updater and of the release workflow
- [ ] Staging's internet path tested only through the bundle path's shared code

### Server

- [ ] Mandatory mTLS
- [ ] Two-admin approval of key operations and other four-eyes approvals
- [ ] Per-service DB roles (`mdm-api`, `mdm-device`, `mdm-broker` each their own login; staging already has `mdm_staging`)
- [ ] Partitioning

### Web console

- [ ] Four-eyes approvals
- [ ] Compliance dashboards beyond the Compliance page
- [ ] Location map

### Translations

- [ ] A native speaker checks the machine-made zh, ja, ko, ms and id translations

## 6. Asked for, not started

Nothing waiting: a new ask goes here as a checkbox until it gets a phase, a backlog line or a branch.

## 7. Merge hazards

- **Migration numbers:** a new migration takes a number after the highest in `server/crates/mdm-db/migrations/` on main and on the open branches above (check with `git ls-tree` on each); a branch that merges after another with a higher number renumbers its own. sqlx applies a lower, unapplied number too, but keep them in order.
- **Contract section numbers:** §38 install plans is the last on main; §37 (`feature/signed-discovery`) is taken. Renumber when branches merge in another order.
- Branches behind main merge main in first (or are merged with a merge commit); re-run `cargo test --workspace`, the Android JVM tests and the console tests after each merge.
- **Android screens** are Material 3: a branch that changes one uses `AgentActivity` and the `Ui` helpers and keeps every word in `res/values*/strings.xml`.
- **New console text** must be wrapped in `t()` and translated (`node scripts/i18n-extract.mjs --write`), or the console's `npm test` fails.
- Design changes go into the matching `docs/design/<file>.md` (index: `docs/design/README.md`), work items into this file.
- AGENTS.md and this file are edited on almost every branch: resolve their conflicts by keeping both sides' facts.
