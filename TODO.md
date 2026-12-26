# TODO — outstanding work

The single list of open work, so any new session or agent can pick it up. **Update this file whenever a task finishes, starts, or gets blocked** (AGENTS.md §2 rule 6). Designs live in [`docs/design/`](docs/design/README.md), the order of the phases in [`PLAN.md`](PLAN.md); every work item is a checkbox here, the feature overview in `FEATURES.md` and `README.md`, rules in `AGENTS.md`, the test lab in [`docs/LAB-SETUP.md`](docs/LAB-SETUP.md), repo-level working notes in `MEMORY.md`.

Finished work leaves this file: what a merged branch built is in main's history (`git log --merges main`), `FEATURES.md` and `AGENTS.md` §8. Phase items keep their ticked checkbox (PLAN.md's progress counts them) but only a short name; partly built items list only what is still open.

_Last updated: 19 Dec 2026 (every entry checked against the code on main; finished ones removed or ticked)._

Status words: **review** = done and tested, waiting for the owner's review and a merge; **in progress** = a thread is working on it; **blocked** = waiting on the owner; **not started** = asked for, no code yet.

<!-- toc:begin -->
**Contents**

- [1. Branches in progress](#1-branches-in-progress)
- [2. Work in progress on main](#2-work-in-progress-on-main)
  - [Lab servers off the Windows host (owner, 8 Dec 2026)](#lab-servers-off-the-windows-host-owner-8-dec-2026)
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
  - [Network edge and staging sites (owner, 5 Dec 2026; spec approved: `docs/design/network-edge-and-staging-sites.md`; phase 1 merged 5 Dec 2026, MR !23; phase 2 merged 13 Dec 2026)](#network-edge-and-staging-sites-owner-5-dec-2026-spec-approved-docsdesignnetwork-edge-and-staging-sitesmd-phase-1-merged-5-dec-2026-mr-23-phase-2-merged-13-dec-2026)
  - [Phase 18 — FreeBSD agent (about 3–4 weeks; after phase 5)](#phase-18--freebsd-agent-about-34-weeks-after-phase-5)
- [4. Backlog: asked for, not yet in a phase](#4-backlog-asked-for-not-yet-in-a-phase)
- [5. Follow-ups from finished features](#5-follow-ups-from-finished-features)
  - [Lab runs not done yet](#lab-runs-not-done-yet)
  - [Services](#services)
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

Every branch below is on GitLab and not on main yet (checked 24 Dec 2026); most have their own folder beside the main checkout (never switch the branch of `F:\Development\mydm`). Merge order matters: see section 7. What each one still needs is in the branch's own `TODO.md` and design.

- [ ] `feature/app-workload-updates`: Helm apps and containers under the app update rules ([design](docs/design/helm-and-container-updates.md), approved 20 Dec 2026; contract §61), on top of `feature/container-runtimes` (merges after it). Helm first (owner): tracking charts, `linux.helm_release@1`, Track and Manage on the device page, guide and the lab test `lab-linux-helm-test.py` are written; tests pass and the owner approved the security review of the code (23 Dec 2026); left: lab run, merge. Then images: the registry digest in the agent's image inventory, `linux.container_update@1`, the filter Form, the mark for copies that aren't the official one, and an offline image cache (planned; the owner asked 23 Dec 2026: staging downloads each approved image of a container app or Helm chart once into the content store and the agent loads it into the engine or cluster, so offline clusters update without a registry)
- [ ] `feature/app-workload-updates`: updates of containers and Helm apps
- [ ] `feature/process-diagrams`: diagrams of each page's process behind an info icon (the owner approved `GET /me/roles` on 26 Dec 2026)
- [ ] `feature/desktop-erase`: erasing Windows and Linux devices (security path: the owner's review)
- [ ] Follow-ups of the App Store listing the apps a policy installs (merged 26 Dec 2026, contract §25): look at it on Windows (WinUI) and on Android with a picture of each; the native Linux stores (`feature/linux-native-apps`) leave the button out for `required` too. Web apps from policies aren't listed on desktops
- [ ] Follow-ups of a policy's waiting apps (merged 25 Dec 2026): replacing the EXE copy of an app with its MSI (spec first, on the uninstall work of `feature/remove-installed-apps`); Track and Link to package in a device's software list, and the folder and signature of unknown apps (`feature/device-app-links`)

Security reviews the owner still owes on code already on main (flagged in commits, not yet recorded as reviewed): the credential vault (secret storage), the compliance engine, and network boot (enrollment path, unauthenticated `/boot/v1`).

## 2. Work in progress on main

| Item | Status | Next step |
| --- | --- | --- |
| User settings sync (contract §36, merged 6 Dec 2026) | on main; lab runs passed on Windows 11 (22/22), Ubuntu GNOME (17/17) and the API 35 emulator (11/11); choices per provider and shared bookmarks (`feature/sync-choices`, merged 6 Dec 2026 with the owner's security review): Windows 11 15/15, Ubuntu GNOME 12/12, emulator 16/16 | Firefox profiles saved by Firefox as lab fixtures (with a primary password, an old 3DES profile) and the primary password asked in the tray window; profile choices and **Create it** in the tray window; several Firefox installations; Android **My settings**: Keystore-held key, pictures and the KeePass folder, and its entry on the status screen as a screenshot (`SHOTS=docs/images` in `usersync-emulator-test.sh`); lab checks of Paint.NET's value names, KDE on a desktop VM, GNOME in a real graphical session, Outlook signature encodings |
| User sign-in and kiosks | on main | Linux multi-app kiosk (needs a MyDM launcher), `remove_on_unassign`; kiosk fields the agent doesn't act on yet (`docs/KIOSK.md` "What is not done yet"): `idle_reset_minutes`, the Windows restrictions one by one (only `removable_storage`), the Linux restrictions other than removable media and SysRq, a MyDM-made Windows kiosk account without automatic sign-in, a fallback shell on Windows Home |
| Agent UI and temporary admin: deferred hardening | on main | A report of admin changes made during a grant (agent side), per-caller socket rate limits |
| Built-in WSUS endpoint (phase 14) | on main | Removing updates without an uninstall behaviour through the agent with DISM, optional updates on a real client, published apps (publishing certificate), MS-WSUSSS, `mdm-updates` as its own service |
| Releases on GitHub | `v26.12.27` (27 Dec 2026) | **The release MSIs are unsigned**: signing through Azure Artifact Signing or SignPath is on main; the owner opens an account with one of them and adds its variables and secret (docs/design/key-inventory-and-rotation.md "Signing the Windows agent"). Until then the setting **Allow an unsigned Windows agent** lets enrollment go on. Not yet tried: the host updater `deploy/mdm-host-update.sh` against a real image digest |
| Windows GitLab runner (job `store-windows`) | working since 3 Dec 2026 | Check that the next main pipeline's `agent-packages-windows` MSIs contain the `store` folder; the owner updates GitLab Runner on the VM from 18.10.0 to 19.0.x; set `WINDOWS_RUNNER` to `0` if the runner goes offline for long |
| About lines and licence rows | on main | Android status screen screenshots in `docs/ANDROID-MANAGEMENT.md` still show the old rows (retake with `android/scripts/screenshots.sh`); no guide shows the About entries yet |
| Webhooks and the events outbox (phase 8) | paused | Resume when the open branches are merged |

### Lab servers off the Windows host (owner, 8 Dec 2026)

- [ ] Network boot and Windows 7 lab servers in the VM `mdm-labhost`: the VM is made, both servers start there and the netboot server has its old database and content (9 Dec 2026). `lab-pxe-dhcp.ps1` ran as administrator and an empty BIOS VM installed Rocky 9.9 from the server and enrolled compliant in 15 minutes (16 Dec 2026). Left: remove `C:\Users\yplo\.cache\mydm-netboot-target` (its `KEEP.txt` is for the old host server), the database `mdm_win7_pxe` and the folder `mydm-win7`
- [ ] Remove cached host server programs (`C:\Users\yplo\.cache\mydm-*-target`) once each replacement works and its thread agrees

## 3. Planned work by phase

Every planned work item, under the phase of [`PLAN.md`](PLAN.md) it belongs to; tick it when it is done (on main, tested as the item says). A phase is done when all its items and its exit test are ticked. Designs: [`docs/design/`](docs/design/README.md).

### Phase 0 — Foundations and risk spikes (weeks 1–3)

- [ ] Monorepo and CI for Rust, Java and web; release signing for APK, MSI, .deb and .rpm. Left: the owner creates the signing keys and adds the release secrets (AGENTS.md §5), then a tagged release checks every signature
- [x] Contracts fixed
- [x] Test lab ready
- [x] **Spike:** QR provisioning with Wi-Fi in the QR code, fully managed and company-owned work profile: pass ([results](docs/design/android-kiosk-mode-and-qr-provisioning.md))
- [x] **Spike:** BYOD work profile created by the company portal app: pass (`android/scripts/work-profile-emulator-test.sh`, 39/39, 14 Dec 2026). Installs by mode: `android/scripts/app-install-modes-emulator-test.py` on the API 35 emulator (22 Dec 2026): fully managed silent; in work profiles (BYOD and COPE) the first install asks, and updates of apps the agent installed are silent, since the agent lifts the unknown-sources block for that one install (28/28)
- [x] **Spike:** Launcher3 fork outside the AOSP tree: fails; fallback chosen by the owner: the Android 13 version, kept at that release ([results](docs/design/android-launcher3-spike.md))
- [x] **Spike:** `clearDeviceOwnerApp`, `resetPasswordWithToken` and foreground-service time limits: pass on Android 15, 16 and 17 ([results](docs/design/android-device-owner-spike.md))
- [x] **Spike:** embedded MQTT broker holding 2× the target device count with certificate auth (20,000 held)
- [x] **Spike:** BPF LSM and Aya on Ubuntu LTS and RHEL 9: pass, but Ubuntu needs `lsm=…,bpf` and a reboot; fanotify stays the default ([results](docs/design/linux-bpf-lsm-spike.md))
- [ ] Exit test: contracts reviewed and frozen; every spike has a written pass/fail and, where it failed, the fallback chosen.

The spike of the Android Management API was taken off this phase by the owner (19 Dec 2026). Offline mode (`DpcBackend`), which needs no Google account, is what the Android agent rests on; AMAPI mode stays phase 13.

### Phase 1 — Core platform (weeks 4–8)

- [ ] `mdm` container services. Left: `mdm-gateway`, `mdm-pki`, `mdm-signer` and `mdm-worker` as their own services (libraries inside api and device today), Unix sockets with per-service users. A database role per service is on main since 22 Dec 2026 (docs/design/database-roles-per-service.md; security path: owner's review due before the merge)
- [x] Tenant-ready data model with row-level security
- [x] Built-in PKI with root CA rotation
  - [x] The next root CA made in the browser, and CA files as PEM, CER, DER and P12 (merged 21 Dec 2026 with the owner's approval; browser lab 33/33)
  - [ ] Follow-ups: a lab run on the Windows, Linux and Android test devices; a root made with other tools whose name uses another text type can be followed by neither the browser nor `ca-root-next`
  - [x] A reminder before the root ends
- [x] Enrollment tokens with use limits; device registry; per-device offline secret
- [x] Policy store
  - [x] Policy drafts
  - [x] Install plans and short-lived signed approvals (contract §38)
- [ ] Device API and sync. Left ([design](docs/design/scalability-device-side-decisions-queues-and-server-pools.md), "Later steps"): batched `COPY`. Download pacing per group is done (merged 20 Dec 2026); connection pools and CPU shares from the supervisor too (merged 22 Dec 2026)
- [x] Recovery endpoint for expired certificates; signed server timestamps
  - [x] Signed time lab run on FreeBSD
- [x] Settings registry and dependencies, with automatic setup on Linux
  - [x] Declared requirements and the readiness report
- [x] Storage budget and log controls library (shared with agents)
  - [x] Agent pruning job on every platform, log controls, per-device usage, pruning of server history
- [x] Users and RBAC
  - [x] Custom roles
  - [x] Emergency Owner account
- [ ] REST API, OpenAPI and audit. Left: the events outbox (paused with webhooks, phase 8)
  - [x] Request, query and answer schemas in the OpenAPI spec
  - [x] API documentation page in the console
  - [x] Typed answers for most handlers
  - [x] Typed answers for the rest
  - [ ] Typed answers for the four local sign-in steps in `accounts.rs` (`login`, `verify`, `add_factor`, `start_step_up`): left as free-form JSON on purpose, since their keys depend on the sign-in state (security path: change them only with a review)
- [x] Nightly backups with WAL archiving and weekly restore test (later, phase 9: S3 targets, restore from the console)
  - [x] The backup warning on the supervisor's status page
- [x] Exit test (`server/deploy/lab-phase1-exit-test.py`, 19/19, 14 Dec 2026)

### Phase 2 — Admin console MVP (weeks 9–10)

- [x] OIDC sign-in; role-aware navigation
- [x] Console look and feel, with app icons taken from packages (19 Dec 2026, branch `feature/package-icons`)
  - [x] Small icons replaced by a larger one of the same app (20 Dec 2026, branch `feature/sharper-icons`, "Build spec: sharper icons" in the same design)
  - [ ] App icons in every size, read from a queue and refreshed (25 Dec 2026, branch `feature/app-store-icons`, "Build spec: icon queue, sizes and refresh" in the same design): built, the owner approved the signing step (26 Dec 2026); the merge and a try on a real PC and phone are left
  - [ ] App icons that agents report from installed apps (branch `feature/installed-app-icons`, 22 Dec 2026, migration `20261223000600`, contract §62): built; the owner's approval of the spec, the lab runs on Windows 11, Ubuntu and the emulator, and the merge are left ([design](docs/design/console-look-and-feel-icons-and-layout.md#build-spec-icons-of-installed-apps))
  - [ ] Owner to decide: approving or denying an App Store request by its ID (`POST /api/v1/store-requests/{id}/approve|deny`) still works for a caller limited to device groups on another group's request; the list follows the groups since `feature/dashboard-attention`. A decision tracks or refuses the package for every device, so limiting it changes what scoped App managers can do (security path: RBAC)
- [x] Local accounts with second factors
- [x] Devices: list, filters, detail page
- [x] Policies: forms, draft → publish, history and diff, assign, roll back
- [x] Enrollment page: tokens, QR code with Wi-Fi and mode, BYOD link, Windows and Linux commands
- [x] Users, groups, identity provider mappings, roles and scopes
- [x] Settings page generated from the registry
  - [ ] Settings at the device level and the provider level; Storage page per tenant (provider level, with multi-tenancy)
  - [x] Storage page per category and per device
  - [x] Certificate health view
  - [ ] Certificate health for server certificates made from `MDM_TLS_NAMES`: they aren't stored today (each service issues and renews its own in memory, `mdm_http::tls::keep_issued`), so recording them means changing how they are issued (security path: certificates, owner's review)
- [x] Remote actions: the unenrollment request queue (`feature/removal-requests`, contract §51)
- [ ] Exit test: an admin builds a passcode policy, assigns it and generates an enrollment QR entirely in the console; a Helpdesk user can lock a device but not edit policies.

### Phase 3 — Android agent and configuration (weeks 11–15)

- [x] QR provisioning and enrollment by token or sign-in. A link that requires signing in: emulator 22/22 with Keycloak (22 Dec 2026, `android/scripts/byod-signin-emulator-test.py` against `server/deploy/lab-byod-signin-run.sh`; it found that a new work profile has no browser, so the app turns on the built-in one, and that the setup screen lost the link when made again)
- [x] Modes: fully managed, BYOD work profile, company-owned work profile
- [ ] Configuration, with company Wi-Fi (WPA-Enterprise, certificates from the network CA) and time settings (merged 21 Dec 2026; emulator 22/22, RADIUS lab 16/16). Left: joining a real company network with a phone, Android 8 to 11 (no emulator run), pinning mode
- [x] Command results over MQTT have the same consequences as over HTTPS: a finished unenroll or wipe retires the device, admin rights, password resets and script runs are closed (`fix/mqtt-acks`, 23 Dec 2026; none of our agents reports over MQTT today; security path: the broker's database rights)
- [x] MQTT in a foreground service, HTTPS polling, backoff and network-change retry
- [x] Remote actions: people asking for their device to be removed (`feature/removal-requests`, contract §51)
- [x] Offline unlock screen with lockout and audit upload
- [x] Recovery behaviour. Enrolling again into the existing record (merged 20 Dec 2026); the notice on Android (19 Dec 2026) and on Windows, Linux and FreeBSD (`feature/reenroll-desktop`, merged 21 Dec 2026); the notice and lock after a long loss of contact (`feature/contact-loss`, emulator 21/21, owner approved and merged 21 Dec 2026; [spec](docs/design/expired-certificates-and-reconnecting.md))
- [x] Compliance checks on Android: passcode, encryption, restrictions, patch level, verified boot; audit and enforce; actions (contract §55; emulator 25/25, merged 21 Dec 2026). Follow-ups: verified boot on a real phone, the attestation checked by the server
- [ ] Inventory, with app changes sent when they happen (merged 20 Dec 2026). Left: on-device dependency setup for Android options
- [x] UI. Install prompts with snooze and deadline: built 20 Dec 2026 on `feature/install-prompts` (contract §56, [design](docs/design/progress-and-notifications-on-devices.md#build-spec-install-prompts-on-android)); emulator 44/44, merged 21 Dec 2026
- [ ] USB: `android.usb@1` (file transfer or all USB data off, contract §58) and the inventory section `usb` for what is plugged in (merged 22 Dec 2026; Android can't block devices by class or ID). Emulator 12/12 (22 Dec 2026, `android/scripts/usb-emulator-test.py`; the API 35 emulator turns USB data signaling off, so the fallback to restrictions ran only in the JVM tests). Left: a real phone for data signaling and host devices, the owner's review of contract §58 if it isn't recorded yet
- [ ] Exit test: an emulator per mode enrolls, gets its policy, EAP-TLS profile and certificate (authentication checked with `eapol_test`), fixes drift, shows progress and an install prompt, and recovers after its clock is moved past certificate expiry.

### Phase 4 — Android kiosk, location and app distribution (weeks 16–19), then Android pilot (weeks 20–21)

- [x] Home app chooser asking after a kiosk policy (fixed)
- [ ] Kiosk launcher ([design](docs/design/android-kiosk-launcher3.md)). Left: progress banner for installs, wallpaper and grid from the profile (built 22 Dec 2026 on `feature/kiosk-home`; the owner's approval, an emulator run and the merge are left, [design](docs/design/android-kiosk-launcher3.md#build-spec-kiosk-home-screen-options)), a real phone
- [ ] Location and lost mode (contract §42). Left: last-gasp and scheduled reports on a real device, street tiles from an imported OpenStreetMap extract (the map itself is on main, 23 Dec 2026)
- [ ] Shared devices: secondary and ephemeral users on devices that support them, provisioned remotely
- [x] Content store and signed bundle import and export (`mydmctl staging`)
- [x] App catalog, with update all and update selected (20 Dec 2026, `feature/update-selected-apps`)
- [x] One catalog row per app name, with its packages inside and a row menu (25 Dec 2026, `feature/catalogue-groups`)
- [x] App store screen in every Android UI with install requests and approvals
- [ ] Roaming and metered detection, download rules, user pause (contract §45; emulator 72/72, 18 Dec 2026). Left: roaming on a real phone, since the emulator's mobile data never comes up
  - [ ] Agent self-update held back by the metered limit, once Android has one
- [x] Inventory history and timeline (20 Dec 2026, `feature/timeline-noise`: free disk space and reordered addresses no longer fill it)
- [x] Replace device for Android
  - [ ] Second admin's approval (`devices.replace_approval`): built 22 Dec 2026 on `feature/replace-approval`, approved by the owner 23 Dec 2026 (it guards enrollment and wipes). Left after it: `carry_available_apps`, which needs a device command that installs an available app (contract change)
  - [x] Emulator run (`android/scripts/replace-emulator-test.py`, 21/21 on the API 35 emulator, 22 Dec 2026). It found that fully managed phones never sent their serial (the agent didn't hold READ_PHONE_STATE); fixed. The emulator can't finish a factory reset (init's setup-bcb fails), so the test checks that the agent started it
  - [ ] Left: available apps carried over, approval by a second admin
- [x] `PolicyBackend` interface with `DpcBackend`, `offline` / `gms` build flavours
- [ ] Catalog accepts desktop formats. Left: MSIX
- [ ] Exit test: a required app installs silently with no internet; a forced update reaches selected phones within one sync; a kiosk survives reboot; lost mode reports location; a replaced phone gets its predecessor's configuration.

### Phase 5 — Windows and Linux agent (weeks 22–26)

- [ ] Core. Network-change triggers are built (`feature/network-change-sync`, 22 Dec 2026; a lab run on Windows and Linux is left). Left: pinning modes; dependency setup beyond Linux packages (Windows features, boot settings, restarts through install prompts)
- [ ] Enrollment: token and OIDC (browser with PKCE, device code on headless Linux); keys in the TPM where present; one-line enrollment: hash-checked `/mdm/install.sh` (detects Debian/Ubuntu, RHEL family, Fedora, openSUSE/SLES and architecture) and `/mdm/install.ps1` (edition, architecture, elevation), `POST /api/v1/enrollment/one-liners`
- [ ] Plugins. Left: certificates in the Windows user scope, location and lost mode, power-off locking
- [ ] Windows group policy without a domain. Left: template sync from clients with supported-on reporting, staging import of vendor templates, capture of a reference PC's policy, preference replacements (drives, printers, shortcuts, tasks)
- [x] Remote actions
- [x] Credential vault
- [ ] User profiles: create and remove local user profiles remotely; home folder, roaming profile and folder redirection to a configured network share (SMB on Windows; NFS or SMB on Linux); REST API for profiles and file shares; offline handling (Windows Offline Files in always-offline mode, profiles created while the share is reachable, Linux sync mode with conflict copies, unsynced-change alerts); home folder creation on a Linux NAS by mdm-worker over SSH with a restricted mdm-homes helper (folder, permissions, quota, Samba account, random per-user share password stored by the agent); test with a Samba VM and by stopping it mid-session
- [x] Disk encryption status and key escrow (BitLocker and LUKS2)
- [x] Replace device for Windows and Linux (the server part is shared with Android): lab run 19 Dec 2026 on branch `feature/replace-desktop-lab` (`server/deploy/lab-replace-test.py`): Linux VMs 42/42, Windows 11 VM 40/40, server-side wipe timing and a contained wipe 19/19; it found and fixed the user carried over to reused hardware (owner's review: enrollment path). Left: desktop agents answer `wipe` with `unsupported`, so a wipe choice leaves a desktop replacement `enrolled` (the console preselects `retire` for computers since 19 Dec 2026; erasing them is its own item). Guide: `docs/REPLACE-AND-RESET.md`; left there: a picture of a phone's replacement QR code and of Windows' Reset this PC
- [x] Windows service, systemd unit; MSI, .deb, .rpm; signed self-update with rollback; local socket API
- [ ] Exit test: a Rocky VM enrolls by pasting the console's bash one-liner and a Windows Server VM by the PowerShell one-liner; a tampered bootstrap script is refused; Windows 11 and Ubuntu VMs enroll with OIDC, apply the baseline, install a catalog app, get a provisioned user whose Documents folder lives on the lab file share, and keep enforcing with the network disconnected.

### Phase 6 — Compliance engine, USB control and Linux eBPF (weeks 27–29)

- [ ] Compliance engine on Windows and Linux: registry, security and audit policy, service, file, sysctl, package and mount checks; remediation through plugins; audit and enforce; tailoring and exceptions. Left: a Windows VM run of enforce mode
- [ ] Rule import: XCCDF/OVAL (CIS content from your SecureSuite membership, ComplianceAsCode, Microsoft baselines, STIGs) converted on the server
- [x] Compliance actions including RADIUS quarantine VLAN
- [x] Signed evidence reports
- [x] Fleet dashboard
- [x] Fleet dashboard trend over time
- [x] Failing-rule report
- [ ] `usb-control`: event logging, class rules, VID:PID and serial allow/block lists, audit mode, exception requests through the shared notification / dialog / tray and approval flow (Windows installation restrictions, Linux kernel USB authorization). Built 21 Dec 2026 on `feature/usb-control` (`desktop.usb_control@1`, contract §59, migration `20261227000100`, guide `docs/USB-CONTROL.md`; spec approved by the owner 21 Dec 2026). Done: Rust build and tests, Linux lab runs (`server/deploy/lab-usb-test.py`, Ubuntu and Rocky under QEMU, 23 Dec 2026). Windows 11 under QEMU with emulated sticks (owner's choice): 22/22 on 24 Dec 2026, after removing every stick the agent kept out before the rescan (Windows keeps a refused install per instance ID). Main merged in 24 Dec 2026, workspace clippy and tests pass. Left: owner's security review, merge. Later: the bundled `usb.ids` names, webhook events `usb.blocked`/`usb.connected`, "Allow this device" into a policy draft from an event
- [x] App control on Windows and Linux
- [ ] Windows endpoint security platform (WESP): tamper protection for the agent, once Microsoft admits apps that aren't antivirus products ([spec and trial](docs/design/windows-endpoint-security-platform.md); check Microsoft's developer page at each release)
- [ ] Linux eBPF (Aya): kernel detection; BPF LSM execution control and USB write blocking; per-app network rules and connection inventory; activity monitoring; agent self-protection; fanotify, mount and nftables fallbacks
  - [x] Foundation, exec control and USB write blocking built on `feature/linux-ebpf` (22 Dec 2026; docs/design/linux-enforcement-with-ebpf.md "As built")
  - [x] Owner chose: eBPF where available, Linux APIs (fanotify, udev) where not (22 Dec 2026); `auto` does that, `ebpf_only` added
  - [x] Build the BPF object in both CIs for the x86_64 and aarch64 Linux packages (jobs `ebpf-object` on GitLab, `ebpf` on GitHub)
  - [x] Lab runs (`server/deploy/lab-ebpf-test.py`, QEMU, 23 Dec 2026): Ubuntu with `ebpf_boot` 12/12 and Rocky 12/12: the listed program refused in the kernel, other programs run, a read-only stick refuses writes even after root's `blockdev --setrw`, everything back when the setting is dropped. The fanotify and udev fallbacks passed in the USB and app control lab runs
  - [ ] Owner's security review, then merge
  - [ ] Later specs: per-app network rules and connection inventory, activity monitoring, agent self-protection
- [ ] Exit test: a CIS Level 1 profile in audit mode scores both VMs, enforce mode raises the score, a blocked USB stick is refused and logged, and an unlisted program is blocked on Ubuntu with eBPF and with the fanotify fallback.

### Phase 7 — Updates, app feeds, mirrors and desktop UIs (weeks 30–34)

- [x] **Spike first:** parse `wsusscn2.cab` in Rust; offline scan and install
- [x] **Spike:** minimal MS-WUSP endpoint
- [ ] **Spike:** download a Microsoft 365 Apps build from the Office content delivery network in Rust on Linux; otherwise fall back to an agent job on one managed Windows PC
- [ ] Optional, for sites that already run WSUS: `wsus-publisher` agent plugin on the WSUS host (local publishing of MSI/MSP/EXE apps and the agent MSI, signed with the code-signing CA; target groups and approvals mirrored from rings); `windows_update_source` setting; agent writes Windows Update policy values; results merged with agent reports; fallback to agent install
- [ ] `mdm-updates`: catalog parsing, supersedence, approvals per ring, .msu download on staging; agent offline scan and install; cached update pruning and component store cleanup
- [ ] Chocolatey and NuGet-format feeds. Left: packages with scripts ([design](docs/design/archive-apps-and-script-packages.md), part 2)
- [x] winget source
- [x] App dependencies, Windows and Linux
- [ ] Microsoft apps: Microsoft 365 Apps through the Office Deployment Tool from a local source; Edge, Office MSI, .NET and Visual C++ from Microsoft Update metadata
- [ ] `mdm-mirror` for apt and dnf with the MDM's repo key; maintenance windows; edge and staging roles
- [ ] Windows company portal and Linux UI agents. Left: Linux UI agents (GTK4/libadwaita with optional GNOME Shell extension, Qt 6/Kirigami for KDE, Tauri fallback) on `mdm-ui-core`; the WinUI 3 app linking `mdm-ui-core` (it takes its words from `mydm-tray --store-strings` today)
- [ ] Desktop progress notifications, install prompts (now, restart, shut down, at next shutdown, later) with deadlines, business hours and battery checks; user pause
- [ ] Console: update approvals and dashboards, desktop app assignments
- [x] Driver updates
- [x] Driver updates: **Add by hand**
- [x] Driver lookups recognise a catalog outage
- [x] Linux firmware updates through fwupd (owner, 8 Dec 2026: "Add to plan to support fwupdmgr"; build spec with the setting's schema in [`docs/design/linux-firmware-updates-fwupd.md`](docs/design/linux-firmware-updates-fwupd.md#build-spec), 24 Dec 2026; building approved by the owner that day). Written on `feature/linux-firmware`. Lab run with fwupd's emulated test device passed on Ubuntu, Rocky and openSUSE (`server/deploy/lab-fwupd-test.py`, 24 Dec 2026; emulated only, owner); merge approved by the owner 25 Dec 2026. Later: rollout in stages, the ML-DSA signature
- [ ] Exit test: on the isolated network a Windows VM installs an approved cumulative update, a second Windows VM gets the same update and a catalog MSI through a lab WSUS server driven by the MDM, an Ubuntu VM patches from the mirror, a converted Chocolatey app installs with no trace of Chocolatey, a winget app and Microsoft 365 Apps install offline, and a user installs an app from the portal on GNOME, KDE and Windows.

### Phase 8 — Integrations, mesh, ACME and time service (weeks 35–37)

- [ ] Webhooks: subscriptions, filters, signatures, retries, dead-letter, replay
- [ ] Approvals (four-eyes; also for changes of custom roles), API token management, LDAP/AD sync
- [ ] **Spike first:** Tailscale client joins Headscale through system policies on a Windows VM and the emulator
- [ ] Mesh: Headscale, pre-auth keys at enrollment, `mesh-vpn` plugin, ACLs from groups, DERP relays
- [ ] ACME server in `mdm-pki` with account binding and name policies; built-in ACME clients
- [ ] `mdm-time` (ntpd-rs) with NTP and NTS; clock offset reporting
- [ ] FreeRADIUS option for offline sites
- [ ] Log forwarding (branch `feature/syslog-forwarding`, [design](docs/design/syslog-and-siem-forwarding.md)): lab run against the Wazuh manager (rsyslog over TLS, TCP and UDP: `server/deploy/lab-syslog-test.py`); service logs beside the audit log are not planned yet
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

- [x] Router setup in the guide (`docs/NETBOOT.md`)
  - [ ] A run on each real router; Arm64. Ubuntu and Windows 11 installed through a real router's DHCP options (13 Dec 2026); Windows 10, Windows 7 and Arm64 left
- [x] `mdm-netboot` TFTP and loaders
  - [ ] Optional proxyDHCP
- [x] `/boot/v1` menu decisions (security review pending, section 1)
- [x] Boot images from vendor ISOs, boot profiles, sessions with installer progress
- [x] Answer files, Debian's preseed included (22 Dec 2026)
  - [ ] Debian on Arm64, and Debian 12: built for, not tried
- [x] Recovery: reinstall armed from the device page. Replace device (contract §43) also makes a new record, linked to the retired one
- [x] Console for network boot, with CSV import of registered hardware
- [x] Assign boot profiles to machines that already booted and to enrolled devices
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

### Network edge and staging sites (owner, 5 Dec 2026; spec approved: `docs/design/network-edge-and-staging-sites.md`; phase 1 merged 5 Dec 2026, MR !23; phase 2 merged 13 Dec 2026)

- [x] Spec with the owner's decisions
- [ ] Phase 1, edge content cache. Left: a lab run with a branch VM (`server/deploy/lab-edge-test.py` passed against containers only, 9 Dec 2026)
- [x] Devices report misbehaving edges and the server revokes them
- [x] Phase 2, staging over HTTPS and bundles
- [ ] Phase 3 (optional): edge relay of the device API for branches offline from the WAN
- [x] Deprecation warning for `MDM_ROLE=edge` with a database URL
- [x] The database-connected edge removed (branch `feature/remove-database-edge`); the upgrade check `legacy_edge` goes once no supported older image writes `edge.legacy_running`

### Phase 18 — FreeBSD agent (about 3–4 weeks; after phase 5)

- [x] `freebsd` platform value on the server, console and device API
- [x] Agent on FreeBSD with its setting types
- [x] Inventory on FreeBSD (GELI and network checked in the lab, 13 Dec 2026)
- [x] One-line install, rc.d script, `pkg` package, self-update and self-removal
- [x] Cross-build for x86_64 and aarch64 with CI jobs
- [x] FreeBSD pkg repositories as app feeds
- [x] Lab run on FreeBSD 14.5 (68/68, 15 Dec 2026)
- [ ] FreeBSD lab runs of features merged after the agent: the business-hours gate holding `freebsd.updates@1` (with `hw.acpi.acline`), `pam_mydm` on OpenPAM. Done 13 Dec 2026: signed time, remote scripts, `mdm.update_schedule@1` and `mdm.content_sources@1` applied
- [x] Lab run on a FreeBSD 14 VM
- [x] Policy templates for FreeBSD: CIS FreeBSD 14 Level 1 and 2, NIST SP 800-53, PCI DSS, compliance baseline, basic hardening, pf firewall, automatic updates (`feature/freebsd-templates`, 20 Dec 2026)
  - [x] Lab run on FreeBSD 14.5 and 15.2 with the 26.12.19 agent (`server/deploy/lab-freebsd-cis-test.py --agent vm`, 22 Dec 2026): baseline, hardening and firewall applied with SSH kept up; it found the pf rules cutting open connections (now `flags any keep state (sloppy)`) and three false failures of the script
  - [x] Rerun with an agent built from the branch (22 Dec 2026): FreeBSD 14.5 58/58 with the firewall undo, FreeBSD 15.2 57/58, the one failure the script reading pf "loaded but disabled" after undo as different from "not loaded" (fixed in the script; the agent's `kldload -n pf` leaves the module loaded)
  - [x] (built 22 Dec 2026, approved by the owner 23 Dec 2026; lab run on FreeBSD 14.5 69/69 the same day) `desktop.password@1` `min_length` on FreeBSD writes login.conf `minpasswordlen`, which FreeBSD 14 no longer reads (the check moved to `pam_passwdqc`): set `minlen` in `/etc/pam.d/passwd` instead (found on mdm-fbsd14, 21 Dec 2026; the templates don't rely on it)
- [x] (built 22 Dec 2026; lab run on FreeBSD 14.5 passed 23 Dec 2026) `freebsd.rc_conf@1` writes `<service>_enable` even where the rc.d script reads another variable (`nfsd`: `nfs_server_enable`, `ypserv`: `nis_server_enable`, `automountd`: `autofs_enable`): ask `service <name> rcvar`. The templates set both until then
- [ ] Exit test: as in PLAN.md phase 18.

## 4. Backlog: asked for, not yet in a phase

Requests from the owner that have a short description but no phase yet. Each gets a spec the owner approves before code (AGENTS.md §7); sketches are in `PLAN.md` "Backlog: requested changes" and the designs.

- [ ] **Screenshots for every feature and complete user guides** (owner, 6 Dec 2026). The pictures, guides, demo data and the tables per operating system are on main; left:
  - [ ] Waiting devices and pairing codes (owner, 6 Dec 2026: "also add emulators to the pre-existing devices list, i.e. android emulator devices, windows emulator devices, linux emulator devices so that a user can simply link the pairing code and launch into the demo"; design in `docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md` "Demo devices waiting for an emulator or VM"): pre-staged device slots (name, group, user, policies) with a one-time pairing code that an agent enters (or shows) to enroll into the slot; demo mode adds *Android emulator*, *Windows VM* and *Linux VM*. Spec in [`waiting-devices-and-pairing-codes.md`](docs/design/waiting-devices-and-pairing-codes.md), revised 22 Dec 2026 (no agent or contract change), waiting for the owner's approval. Security path (enrollment): owner's review before merge; then a lab run with the emulator and one VM. **Built 22 Dec 2026 on `feature/waiting-devices`; the owner's approval of the spec and security review, and the lab run (emulator and one VM from a demo server), are left.**
  - [x] Sections per OS release in the guides (owner, 6 Dec 2026): `docs/NETBOOT.md`, `docs/WINDOWS-LINUX.md` ("By system release") and `docs/APP-STORE.md` ("What users see"), 22 Dec 2026
  - [ ] Console pictures that still show the old navigation, because they need a lab machine or data a demo server lacks (`feature/console-tree`, 7 Dec 2026, recaptured the others): `console-netboot-*`, `console-kiosk-device`, `console-kiosk-offline-code`, `console-enroll-qr` (an uploaded Android agent), `console-device-rpm-app`, `console-app-updates-rpm-tracked`, `console-device-user-signin-password`, `console-user-sync`, `console-store-requests`, `console-installed-apps-link`, `console-admx-policy` (imported templates), `console-branding`, `console-branding-industries`, `console-settings-approval`, `console-account` (a local account) and `console-drivers` (with the Driver updates form change).
  - [ ] Found while capturing the Linux trays: (1) on Rocky 9 GNOME (AppIndicator extension 49) the first menu rows once showed language names instead of the status, until the tray was restarted; the tray sends two `LayoutUpdated` signals within a millisecond at start (status, then admin rights: `ui/mdm-tray/src/linux.rs` `handle.update`), cause not confirmed; (2) on Cinnamon a left-click on the icon does nothing, only a right-click opens the menu. The KDE Plasma wallpaper is set since 22 Dec 2026 (`feature/kde-wallpaper`); a run on a Plasma VM is left.
  - [ ] Device-side follow-ups: Android store and unlock shots once `android/scripts/ui.sh` reads the screen again.
- [ ] **Server sizing** (owner, 1 Dec 2026): runtime switching of features through the supervisor and the sizing step of first-run setup (`docs/design/server-sizing-and-feature-recommendations.md`).
- [ ] **First-run setup, recovery and system status in the web admin** (owner, 30 Nov 2026): new server, adding a high-availability node, restore from backup, repair and upgrade, all in the browser; backup targets (immutable S3, offline USB copies) and per-backup data keys in the console. Design: "First-run setup, recovery and system status in the web admin".
  - [ ] Wizard, later steps: addresses and TLS (`MDM_PUBLIC_URL`, root CA hash) instead of variables; the browser key ceremony and recovery kit (step 7 and 10); backups (step 8); sizing; agent packages; enrollment tokens shown at the end (today the done page points to the Enrollment page); the optional Linux ISO download; demo mode running through the wizard's API. Screenshots of every step are in `docs/FIRST-RUN.md` (`console/scripts/wizard-screenshots.mjs` against a new server; retake them when a step changes).
- [ ] **Agent package metadata from the binary**: left: OS limits (they live in the signed `agent_release@1`) and the Android APK path.
- [ ] **App catalog import from more sources**: any URL (downloaded on staging, hashed into the content store); Google Play and F-Droid are on main, left there: an emulator run and the managed Google Play iframe (AMAPI, phase 13).
- [ ] **Paging on every list**: other lists that can outgrow one request, as they appear.
- [ ] **Native Windows MDM (MS-MDE2 enrollment, MS-MDM / OMA-DM) where feasible** (owner, 30 Nov 2026): after v1; spec and security review needed. Suggested first step: a spike in which the agent enrolls the Windows 11 VM with `RegisterDeviceWithManagement` against a throwaway Rust responder and applies `ConfigureStartPins`.
- [ ] **Embedded Linux (Yocto Project)**: AArch64 builds, OTA updater settings, a systemd image run.
- [ ] **Remote assistance through Apache Guacamole** (owner, 1 Dec 2026): planned as phases 16 and 17; next: the remote sessions contract for the owner's approval, then the spike.
- [ ] **Company administrator and MyDM sign-in by default** (owner, 15 Dec 2026; merged 23 Dec 2026 with the owner's security review; [`docs/design/company-admin-and-default-sign-in.md`](docs/design/company-admin-and-default-sign-in.md)); left:
  - [ ] A lab run of network installs with **Make the administrator from the group's policies** (`managed_admin`), on Linux and Windows: the account is made, the agent takes it over from the first boot's note and its password reaches the vault. Never lab-run
  - [ ] The live server's boot profiles moved from the hand-made administrator to that option: after a release that has it runs there, and only once the owner has agreed to change the live server
- [ ] **ChromeOS** (owner, 4 Dec 2026): spec in [`docs/design/chromeos.md`](docs/design/chromeos.md), waiting for the owner's approval (four decisions).
- [ ] **App provenance tracing** (owner, 3 Dec 2026; spec approved 3 Dec 2026, every decision as recommended): where each installed app came from, the usual provenance per app across the fleet, alerts when an install differs and touches sensitive areas. Design: [`docs/design/app-provenance-tracing.md`](docs/design/app-provenance-tracing.md). On main since 7 Dec 2026: install-origin trust in app control, the trace of the agent's own Windows installs, origins of other apps on Windows, Linux and Android, and the chain in the console. The app's page shows the usual origin and the installs that differ (branch `feature/usual-origin`, 23 Dec 2026; compared on the server on request). Left: what the catalog expects as part of it, the typical traces sent to devices, alerts and the activity graph; lab runs of the Linux and Android collectors, AppLocker hash rules and the Windows 7 build. Collector gaps: no account from `dnf history`, no setuid files, WMI subscriptions, local administrators or MSIX apps, no signer for MyDM's own MSI installs.
- [ ] **Games in the inventory** (owner, 4 Dec 2026): games installed through launchers and stores in an optional inventory section, so admins can find and block them. Built on `feature/games-inventory` for Steam, Epic Games, GOG, Xbox and Android ([`docs/design/games-inventory.md`](docs/design/games-inventory.md)); approved by the owner 23 Dec 2026; left: a lab run with the real launchers (their downloads need the owner's yes), then Heroic, Lutris, Flatpak, Ubisoft Connect, EA app and Battle.net.

## 5. Follow-ups from finished features

What is still missing from features that are otherwise built and on `main`.

### Lab runs not done yet

- [x] Tell Windows Update when its server changed (built 24 Dec 2026 on `feature/wsus-notify`): the agent restarts Windows Update's service after a change, never while Windows installs updates. Lab run on Windows 11 29/29 (25 Dec 2026, `server/deploy/lab-win-wsusname-test.py`): new address without a restart of the PC, KB5127690 downloaded and installed over https, no service restart during the install.
- [ ] One DNS name, later parts (owner, 24 Dec 2026: "Do not mislead with a dns name that is not resolvable"; install commands, network installs, the personal phones' link and error messages name the console since `feature/one-dns-name`, merged 25 Dec 2026 with the owner's approval): a console check that the address given to Windows Update answers; install commands that outlive a new agent package (the command would name its script by hash, and the server keep the scripts of tokens still valid).
- [ ] Force now for an Android app on the emulator (contract §45.2)
- [ ] An Android device through a reverse proxy on 443 (`docs/REVERSE-PROXY.md`)
- [x] Virtual machine guests on Hyper-V: Ubuntu 24.04 and Rocky 10 36/36 (25 Dec 2026, `server/deploy/lab-hyperv-guest-test.py`)
- [ ] Virtual machine guests: Windows with RedHat.VirtIO
- [ ] TortoiseGit and RabbitVCS from the development templates on a lab VM
- [ ] The MyDM Start menu icons with a full agent MSI on a VM (a test MSI passed, 16 Dec 2026)
- [ ] Code signing: SmartScreen with a file downloaded from the internet, and a device cut off from the internet
- [ ] CIS templates on Red Hat Enterprise Linux and AlmaLinux themselves (Rocky Linux passed)
- [ ] Silent sign-in on the Windows 11 VM again with the longer wait for the tray (240 seconds; one check missed on 9 Dec 2026)
- [ ] App control's fanotify watcher on an Arm device (`O_LARGEFILE` corrected there, not tested)
- [ ] The new Windows one-liner (`feature/ps-oneliner`) on the Windows 11 VM after its merge
- [ ] Ubuntu 26.04: the GNOME desktop with the tray
- [ ] Compliance enforce mode on a Windows VM
- [ ] Windows update optional/deadline behaviour on the VM
- [ ] Microsoft baseline domain controller template (needs a domain)
- [ ] Business hours on an Ubuntu desktop VM (an idle inhibitor holds an app upgrade; also a session bus inhibitor, merged 12 Dec 2026, MR !37, and KDE)
- [ ] Scripts with `when: allowed` held by the update schedule on the Windows 11 and Ubuntu VMs (MR !30)
- [ ] Local accounts reaching the console within 10 minutes of a change, on the Windows 11 and Ubuntu VMs (MR !35)
- [ ] Android passcode reset token (credential vault) on the emulator
- [ ] Security tools inventory on the lab VMs and the emulator
- [ ] Dual signing: Windows and Linux agents and the emulator with a manifest that requires ML-DSA
- [ ] Quiet reporting on the Windows 11 and Ubuntu VMs (rebuild loop, elevated run, copy out of the project)
- [ ] Runtime templates: lab run on the Windows 8.1 VM, with a restart after .NET Framework (`server/deploy/lab-win7-runtimes-test.py`; branch `feature/runtime-lab-runs`). Done 15 Dec 2026: Windows 7 14/14 (same script), Windows 11 13/13 (`lab-win-runtimes-test.py`), .NET 10 on Ubuntu 24.04 10/10 (`lab-linux-runtimes-test.py`)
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

### Services


### Screenshots

- [ ] `docs/OFFLINE-CODES.md` (the tiles), `docs/SCRIPTS.md`, `docs/APP-CONTROL.md` (training, suggested apps, approving them by hand and by an auto-approve rule), the Effective policy tab in `docs/WEB-ADMIN.md` (needs two policies on a group); the rest is on `feature/screenshots`

### Apps, feeds and updates

- [ ] Remove installed apps through a policy (branch `feature/remove-installed-apps`, [design](docs/design/remove-installed-apps.md)): merged 25 Dec 2026 with the owner's yes; lab runs Windows 11 17/17, Ubuntu 24.04 10/10 (`server/deploy/lab-remove-apps-test.py`); left: Rocky and the Android emulator
- [ ] Remove Windows programs without a silent uninstaller (part 2 of the same design): waiting for the owner's approval of the spec
- [ ] App dependencies: `apk` packages (Alpine) with their set; F-Droid has none
- [ ] Authenticode signer continuity
- [x] Apps from zip files and single programs (`windows.archive_app@1`), branch `feature/archive-apps` ([design](docs/design/archive-apps-and-script-packages.md)): lab run on Windows 11 18/18, merge approved by the owner 25 Dec 2026
- [ ] Script packages (`desktop.script_package@1`, part 2 of the same design), once an app is found that needs one
- [ ] Apps without an installer in the App Store: a store setting type of their own
- [ ] Malware scan: VirusTotal upload (`scan.virustotal_upload`; sends files outside), measure clamd's memory in the lab
- [ ] Pass-through downloads: Windows update files once staging downloads them
- [ ] Application templates: Edge and Microsoft 365 Apps catalogue entries if wanted, admin-made templates (later, as decided)
- [ ] App versions released as **Urgent** count as security updates (shorter deferral limit): waiting for the owner (needs a new field in `desktop.applications@1`, a frozen contract)
- [ ] Flathub (Flatpak) as a feed, so Linux desktop apps from there join their app's catalog entry (needs a feed kind and an agent setting type)
- [ ] Windows update catalog: move policies with `windows.updates@1` to the newest catalog (they keep the one they were published with), and put this job into the work export of `feature/staging-remote` (staging without a database)
- [ ] Web apps: available web apps in the App Store (`StoreApp.kind` `web`, `uninstall_web_app` on the local socket), inventory section `web_apps`
- [ ] Web apps on Android: file uploads in the web view, web apps on the kiosk screen, and shortcuts without a prompt once there is an MDM launcher

### Business hours and update timing

- [ ] Android agent self-update, when it exists: ask the gate (kind `agent`)
- [x] Install prompts with snoozes ([Progress and notifications on devices](docs/design/progress-and-notifications-on-devices.md)) respect the same schedule. On Android (contract §56), and on Windows and Linux with the rules of `mdm_core::install_prompts` ([build spec](docs/design/progress-and-notifications-on-devices.md#build-spec-install-prompts-on-windows-and-linux) approved 23 Dec 2026; `feature/desktop-prompts-tray`: lab runs on Windows 11 and Ubuntu GNOME 30/30 each, merge approved by the owner 25 Dec 2026)

### App control

- [ ] An Android status-screen card, hash rules updated from feed versions, signed WDAC policies (after v1)

### Icons and branding

- [ ] Small icons drawn for their size on the other screens (owner, 25 Dec 2026; done for the Windows agent and App Store and the Linux tray icon, `docs/design/icon-styles.md` "Small sizes"): the console's browser tab, the Linux launcher and tray menu, and Android.
- [ ] Status icons in the tray's notification icon and toasts, the WinUI 3 store's buttons and Android menus in the icon sets
- [ ] App Store window icon on GNOME and KDE: MyDM (or branded) icon in the window and dock (owner, 3 Dec 2026; the Windows app has it)
- [ ] Windows 7 sign-in backgrounds per screen shape (`background1024x768.jpg` etc.): written on `feature/small-followups` (24 Dec 2026; the picture script checked by hand; built and tested 25 Dec 2026); left: a look at the sign-in screen of the Windows 7 VM at 1024x768 and 1440x900, since the sizes Windows looks for come from community lists

### Identity, single sign-on and sign-in security

Design: [`docs/design/identity-sso-and-sign-in-security.md`](docs/design/identity-sso-and-sign-in-security.md) "Build order"; steps 1 to 6 are on main (step 4, Linux sign-in with directory accounts, merged 6 Dec 2026 from `feature/linux-directory-signin` with the owner's security review: contract §39, guide `docs/LINUX-DIRECTORY-SIGNIN.md`; lab runs on `mdm-ubuntu` with Himmelblau 5.0 nightly and authd 0.7.2, and in Fedora 45 containers with SSSD idp and Himmelblau, all against Keycloak; step 5, the work account on the Windows sign-in tile, merged 6 Dec 2026 from `feature/work-account-tile` with the owner's security review: contract §23.8, Windows 11 VM 12/12 against Keycloak, `server/deploy/lab-win-workaccount-test.py`; step 6, the SAML 2.0 service provider, merged 6 Dec 2026 from `feature/saml-sp` with the owner's security review: crate `mdm-saml`, `/api/v1/saml*`, Keycloak container test `server/deploy/lab-saml-keycloak.sh`).

- [ ] Lab run against a test Entra tenant (app roles, overage with more than 200 groups)
- [ ] Graph connector with a certificate instead of the client secret
- [ ] Sign-in broker: the page in an Android Custom Tab during provisioning; MQTT nudge when a request is decided (the agent polls every 3 s); console column for a device user's `idp_groups` (done: merged 11 Dec 2026, MR !34); IdP group to user group mapping (built with [User groups](docs/design/user-groups.md)); a lab run on the Ubuntu and Windows 11 VMs with a real IdP; `bind_user` from the tray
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
- [ ] SAML follow-ups: encrypted assertions, IdP-initiated sign-in (if ever wanted), single logout, Entra ID and AD FS lab runs
- [ ] Steps 7 to 13 of the build order

### Policies

- [ ] Assign an admin's policy to every device group, future ones included. Only the built-in **MyDM roots** and **MyDM connection** do that now, so a policy such as an organization's own root CA has to be assigned to each new group by hand (found 24 Dec 2026 on the owner's server).
- [ ] DISA STIG templates: lab run on Windows 11 and Rocky 9 and 10 (Credential Guard's UEFI lock: use a throwaway VM or a snapshot); later Windows Server and Ubuntu
- [ ] NIST and PCI DSS templates: lab run on Windows 11, Ubuntu, Rocky and the emulator (control numbers checked against published sources on 7 Dec 2026, see `schema/templates/frameworks/map.mjs`)
- [ ] `desktop.signin_factor@1` lists FreeBSD in `x-platforms` but its agent plugin runs on Windows and Linux only, so FreeBSD devices report it `unsupported` (found 7 Dec 2026; `docs/os-support.json` has it right; needs `pam_mydm` on OpenPAM). `mdm.script@1`, `mdm.signed_time@1` and `mdm.content_sources@1` run on FreeBSD since `feature/freebsd-next` (lab-run 13 Dec 2026), and `scripts/os-support.py --check` compares the schemas too.
- [ ] Effective policy fleet view: which devices hold which effective policy (by merged hash): merged for device groups 12 Dec 2026 (MR !38); user-group assignments still to come, once they exist
- [x] Policies targeted at a user's devices ([User groups](docs/design/user-groups.md)): `feature/user-groups` (server, console, `mydmctl`); lab runs on Windows 11 and Ubuntu 13/13 each, merge approved by the owner 25 Dec 2026
- [ ] User groups: a lab run on the Android emulator
- [ ] User groups: a daily check of people's groups at the directory (Microsoft Graph first), so leaving a group counts before the next sign-in

### Signing

- [ ] The publisher's agent index (`agent_index@1`) signed with ML-DSA too (separate key, not the tenant's manifest)

### Admin command line `mydmctl`

- [ ] OIDC sign-in
- [ ] Viewing vault secrets

### Agent and server updates

- [x] Agent packages page lists packages the index offers but nobody downloaded yet, **Update agents** sends a signed release to a group or every group, signed releases and the release key's public half can be added in the console (branch `feature/agent-packages-list`, merged 7 Dec 2026 with the owner's approval of the release key form; console only)
- [x] Replaced agent packages from the publisher removed by the nightly cleanup (merged 22 Dec 2026; no migration; `mdm_db::agent_retention`, docs/UPDATES.md "Replaced packages are removed"). With `feature/service-db-roles`, the role of `mdm-api` needs `DELETE` on `agent_releases` and `UPDATE` on `agent_source_packages`
- [x] Agents report their version and sync in full at the first round after an update (owner, 17 Dec 2026: "Report and sync any new policies or functionality that the agent brings")
- [x] Demo mode makes a release key too, so a demo server's agent updates only need signing (built on `feature/demo-release-key`, 23 Dec 2026, no migration; security path: keys, demo mode only, merge approved by the owner 25 Dec 2026)
- [ ] A real run of the host updater and of the release workflow
- [ ] Tray by default: lab run on the Windows 11 VM and a Linux desktop VM. No tray yet on FreeBSD desktops and with the static Linux agent (Bazzite and other image-based desktops): it needs a package key that older servers accept in the index
- [ ] Agent variants: the MSIs stay unsigned until the owner sets up a code-signing provider (AGENTS.md §5); the Android app is signed since 26.12.18. Not lab-run: the FreeBSD i686 package. The first release with the new names still has to be checked
- [ ] Staging's internet path tested only through the bundle path's shared code

### Server

- [ ] Requests that hold a database connection or transaction while they ask the pool for another (AGENTS.md "One connection per request"): fixed 26 Dec 2026 for the console's reads and the device sync; the ones left are changes made one at a time by an admin (`app_discovery.rs` `add_app_setting`, `apps.rs` `add_to_policy`, `app_removal.rs`, `pki.rs`, `password_resets.rs`, `vault.rs`), background rounds, `plan_rollout`, and on the device API `vault.rs` escrow, `admin_access.rs` report, `sso.rs` factor and `boot.rs`. Consider a check in CI that finds new ones.
- [ ] Mandatory mTLS
- [ ] Two-admin approval of key operations and other four-eyes approvals
- [x] Per-service DB roles (merged 22 Dec 2026)
- [x] Partitioning of the large history tables by month (migration `20261219000100`)

### Web console

- [ ] Driver updates: the number under **Devices** opens the list of those PCs (done on `feature/small-followups`, 25 Dec 2026); left: the Linux and FreeBSD packages there still show only a number, since the server has no list for them
- [ ] Four-eyes approvals
- [ ] Compliance dashboards beyond the Compliance page
- [x] Location map (on main, 23 Dec 2026)

### Translations

- [ ] A native speaker checks the machine-made zh, ja, ko, ms and id translations

## 6. Asked for, not started

Nothing waiting: a new ask goes here as a checkbox until it gets a phase, a backlog line or a branch.

## 7. Merge hazards

- **Migration numbers:** a new migration takes a number after the highest in `server/crates/mdm-db/migrations/` on main and on the open branches above (check with `git ls-tree` on each); a branch that merges after another with a higher number renumbers its own. sqlx applies a lower, unapplied number too, but keep them in order. Main's highest is `20261218000100_driver_blocks` (19 Dec 2026); `feature/driver-platforms` adds `20261223000500`.
- **Contract section numbers:** §52 (Linux systemd units) is the last on main; §51 is taken by `feature/removal-requests`. Renumber when branches merge in another order.
- Branches behind main merge main in first (or are merged with a merge commit); re-run `cargo test --workspace`, the Android JVM tests and the console tests after each merge.
- **Android screens** are Material 3: a branch that changes one uses `AgentActivity` and the `Ui` helpers and keeps every word in `res/values*/strings.xml`.
- **New console text** must be wrapped in `t()` and translated (`node scripts/i18n-extract.mjs --write`), or the console's `npm test` fails.
- Design changes go into the matching `docs/design/<file>.md` (index: `docs/design/README.md`), work items into this file.
- AGENTS.md and this file are edited on almost every branch: resolve their conflicts by keeping both sides' facts.
