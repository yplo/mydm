# TODO — outstanding work

The single list of open work, so any new session or agent can pick it up. **Update this file whenever a task finishes, starts, or gets blocked** (AGENTS.md §2 rule 6). Designs live in [`docs/design/`](docs/design/README.md), the order of the phases in [`PLAN.md`](PLAN.md); every work item is a checkbox here, the feature overview in `FEATURES.md` and `README.md`, rules in `AGENTS.md`, the test lab in [`docs/LAB-SETUP.md`](docs/LAB-SETUP.md), repo-level working notes in `MEMORY.md`.

Finished work leaves this file: what a merged branch built is in main's history (`git log --merges main`), `FEATURES.md` and `AGENTS.md` §8. Phase items keep their ticked checkbox (PLAN.md's progress counts them) but only a short name; partly built items list only what is still open.

_Last updated: 12 Dec 2026 (the open branches merged on the owner's instruction, see section 1)._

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

Every branch below is pushed to GitLab and has its own folder beside the main checkout (never switch the branch of `F:\Development\mydm`). Merge order matters: see section 7.

- [ ] `feature/unsigned-agent-msi` (folder `F:\Development\mydm-unsigned-msi`, 17 Dec 2026; security path: enrollment and signature checks, **owner's review needed before merge**; no migration): setting `enrollment.allow_unsigned_windows_agent` (Owner, off) lets the Windows one-liner install an MSI without a signature, with a warning; the console says beforehand when the command would stop. Design: `docs/design/one-line-enrollment-scripts-for-windows-and-linux.md` "Unsigned agent packages".

Merged 16 Dec 2026 with the owner's review ("Approve" in the project chat): `feature/cert-health` (certificate health, read-only) and `feature/failing-rules` (failing compliance rules, read-only), then `feature/fleet-dashboard` (the overview as the console's start page, read-only), no migration; and `feature/ca-cert-extensions` (issuer and CRL addresses in issued certificates, organization names; and, after a lab run on Windows 11, Linux and Android, RSA and P-384 chains, the roots in device trust stores, 47-day server certificates and withdrawing a CA; migration `20261216000400`) after its own security reviews ("Approve"). Also merged: `fix/key-setup-pin-wrap`, `feature/edge-role-deprecation`, `feature/storage-by-category` and the FreeBSD base system download over 16 connections.

Merged 16 Dec 2026 with the owner's security review ("approve all" in the project chat): `feature/force-install` (force now for an Android app, contract §45.2 `mdm.forced_version`, no migration; not run on an emulator yet) and `feature/scan-rescan` (an app is scanned again before automatic approval when its last scan is old, no migration).

Merged 16 Dec 2026: `fix/feed-retry-wait` (migration `20261216000100`), `feature/mydmctl-sso` and `feature/pause-reminder` with the owner's approval ("Approve" in their thread), then `feature/kiosk-pause`, `feature/pass-through-list` and `feature/default-policy-lab` (no migration). Not run on an emulator yet: the pause reminder and the kiosk pause. The default policies passed on the Windows 11 VM (`server/deploy/lab-win-default-policy-test.py`).

- [x] `feature/vcs-templates` (TortoiseGit and RabbitVCS in both development templates; no migration): merged 16 Dec 2026. Not installed on a lab VM.

Merged 15 Dec 2026 with the owner's security review ("Approve and continue" in the project chat): `feature/luks-tpm-lab` (TPM unlock of encrypted Linux drives, contract §48, no migration; lab runs Ubuntu 26.04 and Rocky 10 23/23 each), `feature/vm-guest` (virtual machine guests, contract §49, docs/design/virtual-machine-guests.md, migration `20261212000600`; KVM 35/35, VMware 27/28, the miss in the test's own check), `feature/device-content-scope` (a device downloads only files its own policies, commands, script runs or current agent packages use).

- [x] `fix/start-menu-icons` (the Windows Start menu entries show the MyDM icon instead of a blank page; installer only, no migration): merged 16 Dec 2026. A full agent MSI on a VM is still to do. Windows 11 lab VM, 16 Dec 2026: a test MSI made from the old and then the new `mdm-agent.wxs`, blank icons after the first, the MyDM icon after the update, nothing left after removal.
- [x] `fix/staging-pool` (staging no longer runs out of database connections when it records a new app version, a bug in 26.12.16; staging only, no migration; needed for 26.12.17): merged 16 Dec 2026. The staging tests pass (the new check fails without the fix); on a lab server Notepad++ (Chocolatey) and LLVM (winget) got their versions from the real feeds, 16 Dec 2026.
- [ ] Virtual machine guests: lab run on Hyper-V (needs the Hyper-V feature on the PC) and Windows with RedHat.VirtIO.

Merged 13 Dec 2026 on the owner's instruction ("Deploy with this config"): `feature/device-proxy-443` (devices through a reverse proxy on 443, optionally with only the console's name in DNS; guide `docs/REVERSE-PROXY.md`; real agents behind Nginx Proxy Manager 10/10, `server/deploy/lab-proxy443-test.sh`; still to do: an Android device through the proxy) and `feature/wizard-preset-code`.

Merged 13 Dec 2026 with the owner's security review ("Approve" in its thread): `feature/impersonate` (Owners and Admins sign in as another console account, Admins not as Owners or other Admins, `mdm-api/src/impersonate.rs`, migration `20261212000100`; and **Don't ask me again** for setting up two-step sign-in).

Merged 13 Dec 2026 with the owner's approval ("Approve", after the security review notes in the thread): `feature/device-setup` (automatic setup of what settings need, contract §48, no migration), `feature/staging-remote` (remote staging, migrations `20261209000500` to `000520`) and `feature/page-numbers` (numbered pages in console lists).

Merged 14 Dec 2026 with the owner's security review ("Approve" in its thread, 13 Dec 2026): `feature/ransomware-protection` (ransomware protection, `desktop.ransomware_protection@1`, contract §47, migration `20261212000400`; lab runs Ubuntu 23/23 and Windows 11 22/23, the miss was the test's own check, since fixed; the incidents screenshot added).

Merged 15 Dec 2026 with the owner's security review ("Approve" in its thread, 13 Dec 2026), after `feature/app-dependencies` and `feature/runtime-templates`: `feature/container-hosts` (k3s and Helm chart settings `linux.k3s@1` and `linux.k3s_app@1`, kind `package` in `desktop.runtime@1`, container host, GitLab Runner and build tools templates; no migration; guide `docs/CONTAINER-HOSTS.md`). Lab runs still open (section 5).

Merged 12 Dec 2026 on the owner's instruction ("check gitlab for un-merged branches and merge them to main"): `feature/installed-app-categories` (!41), `feature/effective-policy-devices` (!38), `feature/linux-session-inhibitors` (!37), `feature/location-android` (!40), `feature/train-installs` (with `feature/allowed-files` and `feature/file-deviations`; migrations `20261209000200` and `000300`), `feature/ps-oneliner`, `feature/backup-status-warning`, and the design document of `feature/readiness-setup` (still a proposal: no code before the owner approves it). Their lab runs still due are in section 5. Second round the same day: `feature/pause-work-apps` (compliance plans and **Pause work apps** on Android; migration `20261209000400`), `feature/agent-storage` (`mdm.agent_storage@1`: agent storage job and log limits, usage per device) `feature/track-all-platforms` (**All platforms** also takes packages known only by name) and `feature/server-version` (images built from `main` report the commit's date version; goes out with the next GitHub sync).

Merged 10 and 11 Dec 2026 (merge requests on GitLab): !25 contracts §42, §43 and §45, !26 inventory history (§44), !27 replace device (§43), !28 single sign-on console fields, !29 application templates category filter, !30 scripts wait for business hours, !31 Apps catalog and App Store requests category filters, !32 location and lost mode (§42, server side), !33 directory accounts table, !34 device users' identity provider groups, !35 local accounts sent sooner, !36 download rules (§45).
The folder `F:\Development\mydm-win7` (branch `feature/win7-agent`, merged) can go now that the netboot server in `mdm-labhost` has installed a VM (16 Dec 2026), once nobody needs its agent packages in `agent/dist` ([`docs/LAB-SETUP.md`](docs/LAB-SETUP.md)).

- [x] `feature/codesign` (code signing of unsigned EXE and MSI uploads with a certificate under the MyDM root, local RFC 3161 time stamps, publisher trust on Windows devices; migration `20261216000600`; `docs/design/code-signing.md`): merged 16 Dec 2026 with the owner's review ("Test first", then "Approve"), after the Windows 11 lab run (24/24).
- [x] `feature/roots-every-device` (a built-in **MyDM roots** policy on every device group, and the group **Devices without a group** for devices that have none; migration `20261217000100`; `docs/design/default-agent-policies.md`): merged 16 Dec 2026 with the owner's review ("Merge"), after lab runs on Windows, Linux and Android.
- [x] `feature/agents-drop-left-groups` (signed `group_membership@1` list, contract §7; agents drop the policies of groups they left; migration `20261217000200`): merged 16 Dec 2026, approved by the owner.
- [x] `fix/win7-import-check` (the Windows 7 build checks every import against Windows 7 SP1's exports; the tray starts on Windows 7, 8 and 8.1 again; no migration): merged 17 Dec 2026.
- [x] `feature/dashboard-attention` (the home page's **Needs attention**: certificates and keys ending, approvals waiting, failed commands; App Store and password view requests follow the caller's device groups; no migration): merged 17 Dec 2026, approved by the owner.
- [x] `feature/compliance-trend` (**Compliance → Over time**: a daily summary per group, platform and profile; migration `20261216000200`): merged 17 Dec 2026, security review approved by the owner.
- [x] `feature/dashboard-links` (every figure of the home page opens what it counts: device tiles and rows open **All devices** filtered by `compliance`, `seen` or `platform`, profile rows open that profile on **Compliance**; `GET /api/v1/devices` filters `compliance` and `seen` with the home page's SQL, and a caller limited to device groups may list all its groups without naming one; `mydmctl devices list --compliance --seen`; no migration; security path: RBAC, the scoped list): merged 17 Dec 2026, access change approved by the owner.
- [x] `feature/console-links` (on top of `feature/dashboard-links`; owner's request 17 Dec 2026 "check other pages and set up links where possible": numbers on All devices, Compliance → Profiles and Services, Security tools and a group's page open exactly what they count, through additive filters sharing the SQL of each count (`profile_results`, `services`, `security` on `GET /api/v1/devices`; `platform`, `state=unknown`, `total` on `/compliance/results`); names of devices, groups, policies, apps, people and scripts link only where the caller may open them (`navTree.ts` `mayOpen`), also in clickable rows and the audit log; no migration, no permission change): merged 17 Dec 2026. Left without a link: Apps → Updates' Versions waiting and Rollouts halted, Driver updates, Settings sync's People syncing and a group's In sync / Not yet applied / Not reported (no list or filter of exactly those yet).
- [x] `fix/linux-public-files` (wallpapers, icons and other files people must read are readable on Linux and FreeBSD; leftover run scripts are deleted at the next start; no migration): merged 17 Dec 2026, security review approved by the owner.
- [x] `feature/freebsd-ca-trust` (MyDM's root certificates in the trust store of every FreeBSD device, through `certctl`; no migration): merged 17 Dec 2026, approved by the owner; lab run on FreeBSD 14.5 and 15.2 passed.
- [x] `feature/ca-revocation-devices` (agents refuse a revoked server CA by certificate and by key, contract §50.6; no migration): merged 17 Dec 2026, approved by the owner.

Security reviews the owner still owes on code already on main (flagged in commits, not yet recorded as reviewed): the credential vault (secret storage), the compliance engine, and network boot (enrollment path, unauthenticated `/boot/v1`).

## 2. Work in progress on main

| Item | Status | Next step |
| --- | --- | --- |
| User settings sync (contract §36, merged 6 Dec 2026) | on main; lab runs passed on Windows 11 (22/22), Ubuntu GNOME (17/17) and the API 35 emulator (11/11); choices per provider and shared bookmarks (`feature/sync-choices`, merged 6 Dec 2026 with the owner's security review): Windows 11 15/15, Ubuntu GNOME 12/12, emulator 16/16 | Firefox profiles saved by Firefox as lab fixtures (with a primary password, an old 3DES profile) and the primary password asked in the tray window; profile choices and **Create it** in the tray window; several Firefox installations; Android **My settings**: Keystore-held key, pictures and the KeePass folder, and its entry on the status screen as a screenshot (`SHOTS=docs/images` in `usersync-emulator-test.sh`); lab checks of Paint.NET's value names, KDE on a desktop VM, GNOME in a real graphical session, Outlook signature encodings |
| User sign-in and kiosks | on main | Linux multi-app kiosk (needs a MyDM launcher), `remove_on_unassign`; kiosk fields the agent doesn't act on yet (`docs/KIOSK.md` "What is not done yet"): `idle_reset_minutes`, the Windows restrictions one by one (only `removable_storage`), the Linux restrictions other than removable media and SysRq, a MyDM-made Windows kiosk account without automatic sign-in, a fallback shell on Windows Home |
| Agent UI and temporary admin: deferred hardening | on main | A report of admin changes made during a grant (agent side), per-caller socket rate limits |
| Built-in WSUS endpoint (phase 14) | on main | Removing updates without an uninstall behaviour through the agent with DISM, optional updates on a real client, published apps (publishing certificate), MS-WSUSSS, `mdm-updates` as its own service |
| Releases on GitHub | `v26.12.18` published with the signed APK (17 Dec 2026); it takes the place of `v26.12.17`, which stopped at signing the APK (only the server image went out) | **The release MSIs are unsigned**, so `install.ps1` refuses them ("agent MSI signature is not valid", seen on a real PC, 15 Dec 2026): signing through Azure Artifact Signing or SignPath is built on `feature/cloud-signing` (owner, 17 Dec 2026): the owner opens an account with one of them and adds its variables and secret (docs/design/key-inventory-and-rotation.md "Signing the Windows agent"); until then the setting **Allow an unsigned Windows agent** (merged 17 Dec 2026) lets enrollment go on. Install scripts offering old agents after a server update: fixed in 26.12.17. Not yet tried: the host updater `deploy/mdm-host-update.sh` against a real image digest |
| Windows GitLab runner (job `store-windows`) | working since 3 Dec 2026 | Check that the next main pipeline's `agent-packages-windows` MSIs contain the `store` folder; the owner updates GitLab Runner on the VM from 18.10.0 to 19.0.x; set `WINDOWS_RUNNER` to `0` if the runner goes offline for long |
| About lines and licence rows | on main | Android status screen screenshots in `docs/ANDROID-MANAGEMENT.md` still show the old rows (retake with `android/scripts/screenshots.sh`); no guide shows the About entries yet |
| Webhooks and the events outbox (phase 8) | paused | Resume when the open branches are merged |

### Lab servers off the Windows host (owner, 8 Dec 2026)

- [x] `server/deploy/lab.sh` and `labs/<topic>.env`: branch test servers in containers. Plans and webapps ran side by side (8 Dec 2026); install plans on the Rocky VM 10/10 (9 Dec 2026). The other labs' device tests have not been run this way yet
- [x] Edge (10/10), single sign-on (all checks) and silent sign-in on the Windows 11 VM (Edge only, without the Chrome and remote desktop steps: 35 of 36) ran against servers in containers (9 Dec 2026). The missed check looked for the tray within 60 seconds of the first sign-in; the wait is now 240 seconds, not run again
- [ ] Network boot and Windows 7 lab servers in the VM `mdm-labhost`: the VM is made, both servers start there and the netboot server has its old database and content (9 Dec 2026). `lab-pxe-dhcp.ps1` ran as administrator and an empty BIOS VM installed Rocky 9.9 from the server and enrolled compliant in 15 minutes (16 Dec 2026). Left: remove `C:\Users\yplo\.cache\mydm-netboot-target` (its `KEEP.txt` is for the old host server), the database `mdm_win7_pxe` and the folder `mydm-win7`
- [x] One container host: the Podman machine (on F:, the disk that was E: until 15 Dec 2026), with the shared server on 8080; `lab.sh` refuses when the database port leads elsewhere
- [x] `F:\Development\mydm-lab` with `AGENTS.md`, and `STATUS.md` and `server.txt` per lab (secrets and content stay in each worktree's `.lab-<topic>`)
- [ ] Remove cached host server programs (`C:\Users\yplo\.cache\mydm-*-target`) once each replacement works and its thread agrees

## 3. Planned work by phase

Every planned work item, under the phase of [`PLAN.md`](PLAN.md) it belongs to; tick it when it is done (on main, tested as the item says). A phase is done when all its items and its exit test are ticked. Designs: [`docs/design/`](docs/design/README.md).

### Phase 0 — Foundations and risk spikes (weeks 1–3)

- [ ] Monorepo and CI for Rust, Java and web; release signing for APK, MSI, .deb and .rpm. Left: the owner creates the signing keys and adds the release secrets (AGENTS.md §5), then a tagged release checks every signature
- [x] Contracts fixed
- [x] Test lab ready
- [x] **Spike:** QR provisioning from a local HTTP URL with Wi-Fi in the QR, fully managed and company-owned work profile, on the emulator (14 Dec 2026, `android/scripts/qr-provisioning-emulator-test.sh`; found and fixed the unquoted SSID and APK downloads that could not resume; docs/design/android-kiosk-mode-and-qr-provisioning.md "QR spike results")
- [ ] **Spike:** BYOD work profile created by the company portal app; silent APK install in each mode
- [ ] **Spike:** AMAPI on a Google Play emulator image: bind a test enterprise, enroll with an AMAPI token, patch a policy, run the Java app as an extension app (AMAPI SDK) and receive a Pub/Sub status
- [x] **Spike:** Launcher3 fork builds outside the AOSP tree and runs as the home app. Result 14 Dec 2026 (branch `feature/launcher3-spike`, [spike](docs/design/android-launcher3-spike.md)): fails as planned, since no release builds outside AOSP and Android 17's Launcher3 is mostly Kotlin. Owner's choice (14 Dec 2026): fork Launcher3 from Android 13 (Java, Gradle) and keep it at that release
- [x] **Spike:** `clearDeviceOwnerApp`, `resetPasswordWithToken` and foreground-service time limits on current Android versions (14 Dec 2026, branch `feature/android-dpm-spike`: all pass on Android 15, 16 and 17 emulators, no fallback needed; a server unenroll now releases fully managed phones; [results](docs/design/android-device-owner-spike.md))
- [x] **Spike:** embedded MQTT broker holding 2× the target device count with certificate auth (20,000 held)
- [x] **Spike:** BPF LSM availability and an Aya test program on Ubuntu LTS and RHEL 9 kernels, Secure Boot on and off (14 Dec 2026, branch `feature/bpf-lsm-spike`, [results](docs/design/linux-bpf-lsm-spike.md)): passes on Ubuntu 24.04 and Rocky 9.9 with Secure Boot on and off; on by default on RHEL 9, Ubuntu needs `lsm=…,bpf` and a reboot; an attach there succeeds but never runs, so the agent must check the active LSM list. fanotify stays the default
- [ ] Exit test: contracts reviewed and frozen; every spike has a written pass/fail and, where it failed, the fallback chosen.

### Phase 1 — Core platform (weeks 4–8)

- [ ] `mdm` container services. Left: `mdm-gateway`, `mdm-pki`, `mdm-signer` and `mdm-worker` as their own services (libraries inside api and device today), Unix sockets with per-service users, a DB role per service
- [x] Tenant-ready data model with row-level security
- [x] Built-in PKI. Root CA rotation (contract §50, `feature/ca-rotation`, [design](docs/design/root-ca-rotation.md) approved by the owner 15 Dec 2026; security path: the owner approved the code 15 Dec 2026)
  - [ ] Follow-ups: a lab run on the Windows, Linux and Android test devices; making the next root in the browser from the recovery kit
  - [x] A reminder before the root ends: the certificate health banner (branch `feature/cert-health`, 16 Dec 2026)
- [x] Enrollment tokens with use limits; device registry; per-device offline secret
- [x] Policy store
  - [x] Policy drafts
  - [x] Install plans and short-lived signed approvals (contract §38)
- [ ] Device API and sync. Done 6 Dec 2026: signed discovery, busy answers with `Retry-After` and a shared backoff library (contract §37, `feature/signed-discovery`, merged with the owner's security review). The ingest queue (build spec in docs/design/scalability-device-side-decisions-queues-and-server-pools.md, approved by the owner 7 Dec 2026, migration `20261207001300`) was merged 9 Dec 2026 (load run with 10,000 devices in the design). Left: rollout pacing per group, per-service connection pools and CPU shares from the supervisor, append-only partitioned tables, batched COPY, summary tables
- [x] Recovery endpoint for expired certificates; signed server timestamps
  - [x] Signed time lab run on FreeBSD (13 Dec 2026, FreeBSD 14.5: a clock in 2000 still syncs)
- [x] Settings registry and dependencies. Step 2 of docs/design/dependency-checks-and-automatic-setup.md (automatic setup on Linux, contract §48, approved by the owner 12 Dec 2026) merged 13 Dec 2026; the disk encryption recipes lab-run on branch `feature/luks-tpm-lab` (`server/deploy/lab-luks-tpm-test.py`, KVM with a software TPM 2.0 and a LUKS2 root opened by dracut, 14 Dec 2026: Ubuntu 26.04 23/23 (both recipes installed by automatic setup) and Rocky 10 23/23 (neither needed: systemd has `systemd-cryptenroll`, dracut requires `tpm2-tools`)). The run found two agent gaps, fixed on the branch (security path, owner's review): a start-up image rebuild that was cut short was never redone while the setting said compliant, and dropping the setting removed `tpm2-tools` and `systemd-cryptsetup` while the drive still opened with the TPM, so every later `dracut -f` failed
  - [x] Declared requirements (`x-requires`), server checks and the readiness report in the console and `mydmctl` (step 1, approved by the owner and merged 6 Dec 2026)
- [x] Storage budget and log controls library (shared with agents)
  - [x] Agent pruning job (installer cache, logs, offline queue), log controls as settings, per-device usage on the Storage page, pruning of server history tables and local backups. Server history and local backups done 14 Dec 2026 (branch `feature/history-pruning`: settings `history.*`, `mdm_db::cleanup::HISTORY`, migration `20261214000100`; local backups were already kept by `backup.keep_*`). Windows, Linux and FreeBSD agents done 12 Dec 2026 (`feature/agent-storage`: setting `mdm.agent_storage@1`, `agent/mdm-agent/src/storage.rs`). Android done 14 Dec 2026 (branch `feature/android-storage`: `backend/StorageJob`, core `Storage` against `schema/test-vectors/storage-plan.json`; API 35 emulator 19/19 with `android/scripts/storage-emulator-test.sh`, 14 Dec 2026). The offline queue needs nothing: no agent keeps a queue of its own beyond the Android ones that have their own limits
- [ ] Users and RBAC. Left: BYOD enrollment through OIDC
  - [x] Custom roles (merged 7 Dec 2026)
  - [x] Emergency Owner account (break-glass, merged 9 Dec 2026 with the owner's security review)
- [ ] REST API, OpenAPI and audit. Left: the events outbox (paused with webhooks, phase 8)
  - [x] Request, query and answer schemas in the generated OpenAPI spec (branch `feature/openapi-schemas`)
  - [x] API documentation page in the console (merged 9 Dec 2026)
  - [x] Typed answers for most handlers that returned free-form JSON (merged 9 Dec 2026; the JSON is unchanged)
  - [x] Typed answers for the rest (14 Dec 2026, branch `feature/typed-answers-rest`; the JSON is unchanged): `app_control`, `app_discovery`, `app_approve`, `policy`, `tokens`, `settings`, `agent_settings`, `roles`, `backups`, `effective`, `readiness`, `setting_support`, `app_block`, `baselines`, `play`, and the account list and import
  - [ ] Typed answers for the four local sign-in steps in `accounts.rs` (`login`, `verify`, `add_factor`, `start_step_up`): left as free-form JSON on purpose, since their keys depend on the sign-in state (security path: change them only with a review)
- [x] Nightly backups with WAL archiving and weekly restore test (built on `feature/backups`, merged 5 Dec 2026; lab run again on main db1aaccb, 14 Dec 2026: `server/deploy/lab-backup-test.sh` 14/14, including the restore check into a scratch database and a point-in-time restore. Later: S3 targets and restore from the console, phase 9 drills)
  - [x] The backup warning on the supervisor's status page
- [x] Exit test: a test client enrolls, pulls a signed policy, gets a command over MQTT and by polling with the broker stopped, renews an expired certificate through the recovery path; a Read-only token can't publish; a backup restores into a scratch database. Scripted as `server/deploy/lab-phase1-exit-test.py` (the mdm image, PostgreSQL 17 and an Ubuntu 24.04 client with the static agent on a podman network of their own; the broker is cut off by the client's firewall, the certificate expired in `issued_certs`): 19/19 on main, 14 Dec 2026.

### Phase 2 — Admin console MVP (weeks 9–10)

- [x] OIDC sign-in; role-aware navigation
- [ ] Console look and feel: bundled icon set, platform badges, app icons from packages, dashboard, tabs (PLAN.md, Console look and feel). Dashboard home built on `feature/fleet-dashboard` (16 Dec 2026): devices by platform and compliance, not seen, compliance profile rates. "Needs attention" (branch `feature/dashboard-attention`, 16 Dec 2026): certificates and signing keys ending, approvals waiting per kind, recently failed commands, each only for callers who may see its page
  - [ ] Owner to decide: approving or denying an App Store request by its ID (`POST /api/v1/store-requests/{id}/approve|deny`) still works for a caller limited to device groups on another group's request; the list follows the groups since `feature/dashboard-attention`. A decision tracks or refuses the package for every device, so limiting it changes what scoped App managers can do (security path: RBAC)
- [x] Local accounts with second factors
- [x] Devices: list, filters, detail page
- [x] Policies: forms, draft → publish, history and diff, assign, roll back
- [ ] Enrollment: tokens, QR generator with optional Wi-Fi and mode choice, BYOD link; Enroll page with Windows (PowerShell) and Linux (bash) tabs, the tab matching the browser's platform opened first
- [ ] Users, groups, OIDC mappings, roles and scopes
- [x] Settings page generated from the registry
  - [ ] Settings at the device level and the provider level; Storage page per tenant (provider level, with multi-tenancy) and the projection of when pruning starts
  - [x] Storage page per category and per device (per device since the agent storage job; per category on branch `feature/storage-by-category`, 16 Dec 2026)
  - [x] Certificate health view (branch `feature/cert-health`, 16 Dec 2026; docs/WEB-ADMIN.md "Certificate authorities")
  - [ ] Certificate health for server certificates made from `MDM_TLS_NAMES`: they aren't stored today (each service issues and renews its own in memory, `mdm_http::tls::keep_issued`), so recording them means changing how they are issued (security path: certificates, owner's review)
- [ ] Remote actions: lock, sync, wipe, message, unenroll (queued until next connection) and the unenrollment request queue; offline unlock page
- [ ] Exit test: an admin builds a passcode policy, assigns it and generates an enrollment QR entirely in the console; a Helpdesk user can lock a device but not edit policies.

### Phase 3 — Android agent and configuration (weeks 11–15)

- [ ] QR provisioning with optional Wi-Fi and CA pin; provisioning activities; enrollment by token or OIDC
- [ ] Modes: fully managed, BYOD work profile, company-owned work profile. The five follow-ups (work apps off, a group per mode, a removed profile, Wi-Fi from the work profile, sign-in for BYOD links; docs/design/android-work-profile-follow-ups.md, approved 14 Dec 2026) are built on `feature/work-profile-next` (14 Dec 2026). Server, console and Android tests pass; API 35 emulator 39/39 (14 Dec 2026, `android/scripts/work-profile-emulator-test.sh` with `NOTICES=1`: the personal side's notice key, work apps off and on, a removed profile retiring the phone, Wi-Fi only with the opt-in; it also found that Android refused BYOD setup without internet, now asked for offline with `EXTRA_PROVISIONING_ALLOW_OFFLINE`). Not lab-run: the sign-in-only link on a phone (tested on the server). The owner approved the security review of parts 4 and 5 (notice keys, sign-in-only links) on 14 Dec 2026; merged 15 Dec 2026 (migration renumbered to `20261214000800_work_profile_notices`, since `20261214000100` was taken by history pruning). Not built from the design: compliance plan timers and the offline alert skipping work-off time, the "likely removed" mark limiting the certificate to the recovery path and removing mesh access, per-group overrides of the two day settings, an admin's **Confirm removed**, the notice key hand-over on company-owned work profiles (the personal side makes the key only at BYOD setup)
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

- [x] Home app chooser (bug, found 15 Dec 2026 by the kiosk launcher's emulator run): a phone with the agent could ask which home app to use, also after a kiosk policy was dropped. Fixed on `fix/home-chooser` (`backend/HomeScreens`: each of the agent's home screens is on only while its feature holds the phone); API 35 emulator: kiosk 33/33, sign-in 7/7, lost mode 30/30. Merged 15 Dec 2026 with the owner's approval.
- [ ] Kiosk launcher (Launcher3 fork from Android 13, `android/launcher3`): the home screen of multi-app kiosks since 15 Dec 2026 (`docs/design/android-kiosk-launcher3.md`; allowed apps only, locked layout, admin gesture, timed exit and re-entry, settings and store buttons, fallback to the basic grid; API 35 emulator 32/32). Left: progress banner for installs, wallpaper and icon size from the profile, a real phone
- [ ] Location (server, console and `mydmctl` merged 11 Dec 2026, MR !32, contract §42; the Android agent (reports and their queue, lost-mode screen, offline `exit_lost_mode`, `locate`) merged 12 Dec 2026, MR !40; emulator run 30/30 on 15 Dec 2026 with `android/scripts/location-emulator-test.sh`, which found and fixed a report every minute and the missing shutdown report; left: last-gasp and scheduled reports on a device, the console map): GPS and Wi-Fi site mapping, scheduled, shutdown and last-gasp reports, lost mode, power menu hidden in kiosk and lost mode; console map
- [ ] Shared devices: secondary and ephemeral users on devices that support them, provisioned remotely
- [ ] Content store and signed bundle import/export
- [ ] App catalog: APK upload, versions, detection; required and available assignments; update all, update selected, force now, pin, uninstall (allow and block lists are on main)
- [x] App store screen in every Android UI with install requests and approvals
- [ ] Roaming and metered detection, download rules, user pause up to 7 days (spec: contract §45, approved by the owner 9 Dec 2026; merged 11 Dec 2026, MR !36: setting `mdm.download_rules@1`, `core/DownloadRules` with JVM tests, Android `DownloadGate`, status-screen pause, inventory section `downloads`, device page line, device list filter, timeline events, `mydmctl devices list --downloads-held`; left: the emulator run on the dev PC with `android/scripts/download-rules-emulator-test.sh`)
  - [x] Reminder notification an hour before a pause ends (branch `feature/pause-reminder`, 16 Dec 2026: decisions in `core/DownloadRules` with JVM tests, `DownloadGate.remindIfDue`, `PauseReminderReceiver`, strings in every language)
    - [ ] Emulator run: pause for a day, move the clock to an hour before the end, check the notification once, tap it, resume removes it (add to `android/scripts/download-rules-emulator-test.sh`)
  - [x] Pause in the kiosk store (`user_pause.in_kiosk`; branch `feature/kiosk-pause`, 16 Dec 2026, on `feature/pause-reminder`: Pause and Resume in the store's menu, the status screen in a kiosk follows `in_kiosk`, the reminder's tap opens only what the kiosk's buttons open; decisions in `core/DownloadRules` with JVM tests)
    - [ ] Emulator run: a multi-app kiosk with `in_kiosk` on and off (store menu, Device settings), the reminder tapped in lock task with each home (fork, basic grid, single app) stays in the kiosk (add to `android/scripts/download-rules-emulator-test.sh`)
  - [x] Console **force now** install
  - [ ] Hold back branding images over the metered limit; agent self-update once Android has one
- [x] Inventory history: current copy, change log, hardware components, past inventories (full section copies instead of monthly snapshots, owner approved 9 Dec 2026; contract §44), console timeline and as-of view (merged 10 Dec 2026, MR !26)
- [x] Replace device for Android (server, console, `mydmctl`; contract §43, merged 10 Dec 2026, MR !27). Left: emulator run `android/scripts/replace-emulator-test.sh`, carry available apps, second-admin approval
- [x] `PolicyBackend` interface with `DpcBackend`, `offline` / `gms` build flavours
- [ ] Catalog accepts desktop formats (MSI, MSIX, EXE, .deb, .rpm) for later phases
- [ ] Exit test: a required app installs silently with no internet; a forced update reaches selected phones within one sync; a kiosk survives reboot; lost mode reports location; a replaced phone gets its predecessor's configuration.

### Phase 5 — Windows and Linux agent (weeks 22–26)

- [ ] Core: policy verify, downgrade refusal, local state, content cache, MQTT, HTTPS polling, backoff, network-change triggers, pinning modes, recovery path, clock checks, storage budget; capability reporting and dependency setup (packages from the mirror, Windows features, boot settings, restarts through install prompts, clean-up of MDM-installed dependencies)
- [ ] Enrollment: token and OIDC (browser with PKCE, device code on headless Linux); keys in the TPM where present; one-line enrollment: hash-checked `/mdm/install.sh` (detects Debian/Ubuntu, RHEL family, Fedora, openSUSE/SLES and architecture) and `/mdm/install.ps1` (edition, architecture, elevation), `POST /api/v1/enrollment/one-liners`
- [ ] Plugins: password, screen-lock, hardening and Windows group policy, firewall, certificates with Windows system and user scopes, Wi-Fi and wired 802.1X, inventory with hardware details, apps, app-control, time sync, location and lost mode, power-off locking
- [ ] Windows group policy without a domain: native `Registry.pol` writer, per-user local policies, ADMX/ADML sync from clients into a central template store with supported-on reporting, staging import of vendor templates, capture of a reference PC's policy, GPO backup import, preference replacements (drives, printers, shortcuts, tasks), console policy editor
- [ ] Remote actions. Left: the password reset's emulator run (merged 7 Dec 2026)
- [x] Credential vault
- [ ] User profiles: create and remove local user profiles remotely; home folder, roaming profile and folder redirection to a configured network share (SMB on Windows; NFS or SMB on Linux); REST API for profiles and file shares; offline handling (Windows Offline Files in always-offline mode, profiles created while the share is reachable, Linux sync mode with conflict copies, unsynced-change alerts); home folder creation on a Linux NAS by mdm-worker over SSH with a restricted mdm-homes helper (folder, permissions, quota, Samba account, random per-user share password stored by the agent); test with a Samba VM and by stopping it mid-session
- [ ] Disk encryption status and key escrow. Left: LUKS key escrow (LUKS is only reported)
- [ ] Replace device for Windows and Linux (the server part is shared with Android and done; left: a VM lab run)
- [x] Windows service, systemd unit; MSI, .deb, .rpm; signed self-update with rollback; local socket API
- [ ] Exit test: a Rocky VM enrolls by pasting the console's bash one-liner and a Windows Server VM by the PowerShell one-liner; a tampered bootstrap script is refused; Windows 11 and Ubuntu VMs enroll with OIDC, apply the baseline, install a catalog app, get a provisioned user whose Documents folder lives on the lab file share, and keep enforcing with the network disconnected.

### Phase 6 — Compliance engine, USB control and Linux eBPF (weeks 27–29)

- [ ] Compliance engine on Windows and Linux: registry, security and audit policy, service, file, sysctl, package and mount checks; remediation through plugins; audit and enforce; tailoring and exceptions. Left: a Windows VM run of enforce mode
- [ ] Rule import: XCCDF/OVAL (CIS content from your SecureSuite membership, ComplianceAsCode, Microsoft baselines, STIGs) converted on the server
- [x] Compliance actions including RADIUS quarantine VLAN
- [x] Signed evidence reports
- [x] Fleet dashboard: compliance rate by profile, group and platform on the console home page (branch `feature/fleet-dashboard`, 16 Dec 2026)
- [x] Fleet dashboard trend over time (branch `feature/compliance-trend`, 16 Dec 2026, migration `20261216000200`): daily summary `compliance_daily` per tenant, day, group, platform and profile, written once a day after `cleanup.hour_utc`, pruned by `history.compliance_trend_days`; **Compliance → Over time** with group and platform filters, `GET /api/v1/compliance/trend`, `mydmctl compliance trend`
- [x] Failing-rule report: fleet-wide with group and platform filters, the devices behind each rule, export (branch `feature/failing-rules`, 16 Dec 2026)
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
- [x] winget source
- [x] App dependencies, Windows and Linux (owner, 12 Dec 2026; `docs/design/app-dependencies.md`, branch `feature/app-dependencies`)
- [ ] Microsoft apps: Microsoft 365 Apps through the Office Deployment Tool from a local source; Edge, Office MSI, .NET and Visual C++ from Microsoft Update metadata
- [ ] `mdm-mirror` for apt and dnf with the MDM's repo key; maintenance windows; edge and staging roles
- [ ] Windows company portal and Linux UI agents. Left: Linux UI agents (GTK4/libadwaita with optional GNOME Shell extension, Qt 6/Kirigami for KDE, Tauri fallback) on `mdm-ui-core`; the WinUI 3 app linking `mdm-ui-core` (it takes its words from `mydm-tray --store-strings` today)
- [ ] Desktop progress notifications, install prompts (now, restart, shut down, at next shutdown, later) with deadlines, business hours and battery checks; user pause
- [ ] Console: update approvals and dashboards, desktop app assignments
- [x] Driver updates
- [x] Driver updates: **Add by hand** rebuilt (branch `feature/driver-manual-ui`, 7 Dec 2026): the form is filled in from the package, checks per field, remove, `mydmctl drivers`
- [ ] Linux firmware updates through fwupd (owner, 8 Dec 2026: "Add to plan to support fwupdmgr"; sketch in `docs/design/linux-firmware-updates-fwupd.md`): spec and setting schema approved by the owner, inventory section `firmware`, LVFS metadata and downloads on staging, approval per group, agent install with `fwupdmgr local-install`, console and `mydmctl`, run on real hardware
- [ ] Exit test: on the isolated network a Windows VM installs an approved cumulative update, a second Windows VM gets the same update and a catalog MSI through a lab WSUS server driven by the MDM, an Ubuntu VM patches from the mirror, a converted Chocolatey app installs with no trace of Chocolatey, a winget app and Microsoft 365 Apps install offline, and a user installs an app from the portal on GNOME, KDE and Windows.

### Phase 8 — Integrations, mesh, ACME and time service (weeks 35–37)

- [ ] Webhooks: subscriptions, filters, signatures, retries, dead-letter, replay
- [ ] Approvals (four-eyes; also for changes of custom roles), API token management, LDAP/AD sync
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

- [x] Router setup in the guide: UniFi, pfSense, OPNsense, OpenWrt, NAS and reverse proxy (`docs/NETBOOT.md` "Setting up your router", 12 Dec 2026). DHCP answers tested with dnsmasq and Kea in containers, boot chain in QEMU (BIOS and x64 UEFI). Left: a run on each real router, Arm64
- [x] `mdm-netboot` TFTP and loaders. Left: optional proxyDHCP
- [x] `/boot/v1` menu decisions (security review pending, section 1)
- [x] Boot images from vendor ISOs, boot profiles, sessions with installer progress
- [x] Answer files. Left: Debian preseed
- [x] Recovery: reinstall armed from the device page. Replace device (contract §43) also makes a new record, linked to the retired one
- [x] Console for network boot. Left: CSV import of registered hardware
- [x] Assign boot profiles to machines that already booted and to enrolled devices, one or several (owner, 8 Dec 2026; merged 9 Dec 2026)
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
- [ ] Phase 1, edge content cache. Left: a lab run with a branch VM
- [x] Devices report misbehaving edges and the server revokes them
- [x] Phase 2, staging over HTTPS and bundles
- [ ] Phase 3 (optional): edge relay of the device API for branches offline from the WAN
- [x] Today's `MDM_ROLE=edge` with a database URL: deprecation warning in the log and for admins (upgrade check `legacy_edge` from the audit entry `edge.legacy_running`; branch `feature/edge-role-deprecation`, 16 Dec 2026; docs/UPGRADING.md, docs/BRANCH-SITES.md "Moving off the old edge")
- [ ] Remove the database-connected edge (`services_for_with` in `mdm-supervisor`, the warning in `mdm-device` `main.rs` and the `legacy_edge` check) one release after the warning shipped

### Phase 18 — FreeBSD agent (about 3–4 weeks; after phase 5)

- [x] `freebsd` platform value on the server, console and device API
- [x] Agent on FreeBSD with its setting types
- [x] Inventory on FreeBSD (GELI and network checked in the lab, 13 Dec 2026)
- [x] One-line install, rc.d script, `pkg` package, self-update and self-removal (self-update 0.9.1 to 0.9.2 and the rollback of a broken 0.9.3 lab-run on 14.5, 13 Dec 2026)
- [x] Cross-build for `x86_64-unknown-freebsd` and `aarch64-unknown-freebsd` and CI jobs (`agent/packaging/build-freebsd-cross.sh`, GitLab `agent-packages-freebsd`, GitHub `packages`; both packages built 13 Dec 2026, the x86_64 one lab-run and checked to install under ABI FreeBSD:15)
- [x] FreeBSD pkg repositories as app feeds on staging (12 Dec 2026, branch `feature/freebsd-next`; new pinned signing fingerprint, approved by the owner 12 Dec 2026)
- [x] Branch `feature/freebsd-next` (merged 14 Dec 2026): lab run on FreeBSD 14.5, 68 of 68 on 15 Dec 2026 on a rebuilt VM (the test now allows 60 signed-time requests per hour, as the Linux clock test does)
- [ ] FreeBSD lab runs of features merged after the agent: the business-hours gate holding `freebsd.updates@1` (with `hw.acpi.acline`), `pam_mydm` on OpenPAM. Done 13 Dec 2026: signed time, remote scripts, `mdm.update_schedule@1` and `mdm.content_sources@1` applied
- [x] Lab run on a FreeBSD 14 VM
- [ ] Exit test: as in PLAN.md phase 18.

## 4. Backlog: asked for, not yet in a phase

Requests from the owner that have a short description but no phase yet. Each gets a spec the owner approves before code (AGENTS.md §7); sketches are in `PLAN.md` "Backlog: requested changes" and the designs.

- [ ] **Screenshots for every feature and complete user guides** (owner, 6 Dec 2026: "add screenshots to all features, and review and revise all screenshots to account for all menu items. de-duplicate screenshots. add user guides and screenshots where feasible"; "include realistic apps", "use apps from the actual feeds", "use the localhost:8080 instance", "use demo mode and add various configuration to demo mode (except for the VMs themselves)"; the owner approved rebuilding the lab image from main for it). Branch `feature/screenshots` (folder `F:\Development\mydm-shots`, pushed to GitLab; `CARGO_TARGET_DIR=C:/Users/yplo/.cache/mydm-shots-target`). Handed to another agent on 6 Dec 2026.
  - [x] Inventory (6 Dec 2026): 172 images in `docs/images`, no byte-identical duplicates; unused: `android-store-approved.png`, `windows-11-branding-screensaver.png`. Every console screenshot shows the old, shorter menu (it now has 25 pages in Fleet, Configuration, Security, Server). Console pages with no screenshot at all: Scripts, Sites, Web apps, Driver updates, Signing keys, Updates, About, Your account. Guides with no screenshots: `docs/SCRIPTS.md`, `docs/SERVICE-HARDENING.md`, `docs/CIS-HARDENING.md`, `docs/FREEBSD.md`, `docs/ADMIN-CLI.md` (terminal), and `docs/OFFLINE-CODES.md` has one.
  - [x] Demo mode extended (code written 6 Dec 2026, compiled and tested the same day; `server/services/mdm-api/src/setup.rs`, README "Trying it out: demo mode"): apps from the real feeds through four application templates (`DEMO_APP_SETS`: winget on Windows; Ubuntu 24.04 main and universe, Rocky 9 AppStream, EPEL 9 on Linux), four F-Droid apps (`DEMO_FDROID_APPS`), hand-written policies **Workstation security** and **Phone security** (`demo_custom_policies`, unit test `demo_settings_validate`), the Windows and Linux compliance baselines, and a new step `demo_library` (scripts, web apps, the site **Branch office**, app lists). No devices: demo mode never adds devices. `mdm-device/tests/setup_flow.rs` updated (sample apps checked by presence, library counts, custom policy assignments).
  - [ ] Demo sets up what it needs (owner, 6 Dec 2026: "update the demo to setup things that are required"): a demo server should work end to end without the manual steps. Today these are manual: (1) the Ed25519 trust root, key manifest v1, and the policy and command keys (`lab-setup.sh`; until then every demo policy waits unpublished and no command can be signed); (2) the X.509 root CA and the device identity, server TLS and edge intermediates (device certificates, HTTPS device API, the MQTT broker); (3) `MDM_PUBLIC_URL` / `MDM_CA_SHA256` for the one-liners and QR codes; (4) staging connected so the feeds fill; (5) agent packages to enroll with (`agent_source.url` or the `-agents` image); (6) enrollment tokens for each demo group (Enrollment page), and the vault key for the credential vault. **Decided** (owner, 6 Dec 2026: "setup the signing keys as part of the demo first-run wizard"): demo mode's run of the wizard makes the keys, as in the design's "Signing keys in demo mode", and the wizard's *New server* choice makes them for a real installation too (owner: "it also sets up for the actual environment if the user selects new setup"; offline halves only in the encrypted recovery kit, never on the server); owner's review before merge. Background: offline keys and roots are never generated or held by the server (AGENTS.md rule 2, "Signing and content"). Proposal to put to the owner: a one-shot demo step outside `mdm-api` that does what `lab-setup.sh` does with `mydmctl keytool` (e.g. the supervisor running it when `MDM_DEMO=1` and the database is new, or a compose profile `demo`), writing the offline halves to a clearly named demo folder in the data volume with a warning in the log and on the console's About page that this server's roots are demo roots and must never manage real devices; the server itself still only receives public halves and signed manifests. Everything else (enrollment tokens per demo group, vault key, a demo `MDM_PUBLIC_URL` default for a local test) through the admin API as the other demo steps do. Test in `mdm-device/tests/setup_flow.rs` (policies published without a manual step) and update README "Trying it out: demo mode". **Every one of these steps is also a step of the first-run wizard** (owner, 6 Dec 2026: "for the steps to setup, also ensure that those are in the first-run-wizard"): listed in `docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md` "Everything a working server needs"; demo mode first runs the wizard itself through its setup API with the suggested answers (initial configuration), then adds the demo add-ons (owner, 6 Dec 2026: "the demo should attempt to use first-run-wizard to do initial config, then do the add-on config"); until the wizard is built, only the add-ons are demo steps (the wizard itself is the backlog item "First-run setup, recovery and system status in the web admin" below). **Built 6 Dec 2026** (commit 8be16975; compiled, tested and run in the demo lab 6 Dec 2026): stage 1 of demo mode (supervisor `demo.rs` runs the `mydmctl keytool` ceremony once on a new database with a per-start demo token, offline halves in `demo-offline-keys/` on the data volume, warning in the log and on the About page; internet check, every feed preset, `demo`/`demo`, addresses, staging, agent source, enrollment token per demo group), each step in `setup_steps` with progress lines. Security path: owner's review before merge.
  - [ ] First-run wizard and demo mode, owner's additions (6 Dec 2026; written into `docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md` "Everything a working server needs"): check internet access (directly or through the proxy) and fetch the app feeds kept or picked in the wizard, all preset feeds in demo mode; let the wizard create and name the first administrator, optionally a second administrator and/or two-step sign-in for administrators, demo mode `demo` / `demo` with both off; a progress list for the initial setup and the demo add-ons, and resuming at the first unfinished step after a container restart. Demo add-ons that exist today already resume through `setup_steps`; add progress reporting (`mdm_db::report_progress`, `MDM-PROGRESS` lines the supervisor's status page shows) to each.
  - [ ] User guide for the first start (owner, 6 Dec 2026: "also document the first-run wizard in user guides"): `docs/FIRST-RUN.md` with a screenshot of every wizard step and the progress list, how to resume after a restart, demo mode (what it sets up with which defaults, then its add-ons) and, until the wizard is built, today's first start (README "First start", `MDM_DEMO`, the key setup); linked from README "Running it", `FEATURES.md` (One container server, System status page) and `docs/WEB-ADMIN.md` "Signing in". Written with the wizard, in the same branch.
  - [ ] Optional download of the supported Linux ISOs for network boot (owner, 6 Dec 2026: "also prompt for optional download of the supported linux isos for preboot pxe"; design "Boot images for network installs" in the first-run design): a wizard step, off by default; staging downloads and checks each against the distribution's signed checksums (keys pinned in the repo like `schema/feeds/keys`), stores boot images; known releases bundled in `schema/boot-images/presets.json` (ISO URL or mirror path, signed checksum list, pinned key) and downloaded by demo mode **by default** (owner, 6 Dec 2026: "MDM_DEMO_BOOT_IMAGES should be for additional images, bundle known image iso paths where necessary and make it available via demo mode by default"); `MDM_DEMO_BOOT_IMAGES` adds images beyond the bundled ones; never Windows ISOs. New variable goes into AGENTS.md §5 and `server/README.md`. **Built 6 Dec 2026** (commit 522e6d2e; compiled, tested and run in the demo lab 6 Dec 2026: Alma 9 and 10, Debian 13, Fedora 45 and Ubuntu 24.04 downloaded and checked; downloads interrupted by a restart are queued again, and large ISOs no longer hit a fixed total timeout): `schema/boot-images/` presets and pinned keys, `mdm_feeds::boot_images` (signed checksum lists), table `boot_image_downloads` (migration `20261206000700`), staging's `boot_image_round`, `mdm-api` `/boot/image-presets`, `/boot/downloads` and the step `demo_boot_images`; `MDM_DEMO_BOOT_IMAGES` in AGENTS.md §5 and `server/README.md`.
  - [x] Demo helpdesk, region and made-up names (owner, 6 Dec 2026: "configure it support desk and phone for demo mode", "and website", "use an appropriate number for the region configured. Add region configuration in first run wizard and settings. Auto detect from the user's browser settings", "mock names include user names and company names for the demo"; the coordinator steered away from tweaked real brands, so every name is made up): setting `locale.region` (`MDM_REGION`), filled in by the console from the first admin's browser (`console/src/region.ts`, **Use this browser's region** on Settings) and step 3 of the wizard design; demo step `demo_region` picks eight people, a company name and the helpdesk for the region from `schema/demo/regions.json` (16 regions; fiction-reserved numbers or extension 4357), the demo policies carry the stored helpdesk as `mdm.helpdesk@1`. Built and tested 6 Dec 2026 (`setup_flow`, `every_region_has_demo_data`, `region.test.ts`).
  - [ ] Waiting devices and pairing codes (owner, 6 Dec 2026: "also add emulators to the pre-existing devices list, i.e. android emulator devices, windows emulator devices, linux emulator devices so that a user can simply link the pairing code and launch into the demo"; design in `docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md` "Demo devices waiting for an emulator or VM"): pre-staged device slots (name, group, user, policies) with a one-time pairing code that an agent enters (or shows) to enroll into the slot; demo mode adds *Android emulator*, *Windows VM* and *Linux VM*. Security path (enrollment): write the spec (contract change to `/device/v1/enroll` or a new pairing endpoint, Android and desktop agent UI, console Devices page, `mydmctl`), owner approval and review before code; then a lab run with the emulator and one VM.
  - [x] Build and test: `cargo clippy -j6 -p mdm-api -p mdm-device --all-targets -- -D warnings`, `cargo test -j6 -p mdm-api setup::`, `DATABASE_URL=… cargo test -j6 -p mdm-device --test setup_flow` (one heavy job at a time; BelowNormal priority). Fix what fails (likely: field names of `scripts::create`, `web_apps::create` (`Fields`), `app_control` rule JSON, `create_source` body), run `cargo fmt`. **Done 6 Dec 2026**: clippy clean, `setup::` and `setup_flow` 6/6 pass, `cargo fmt` run.
  - [x] Lab server: `sh server/deploy/lab-container.sh build` from this folder, then start `mydm-lab` on a **new database** `mdm_demo` with demo mode (`MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/mdm_demo MDM_DEMO=1 sh server/deploy/lab-container.sh up`, after `CREATE DATABASE mdm_demo OWNER mdm` in `mdm-db`), so the lab database `mdm` stays as it is; then `API=http://127.0.0.1:8080 ADMIN=$(cat .lab/admin.txt) sh server/deploy/lab-setup.sh` for signing keys, so the demo policies publish. Let staging fetch the demo apps (the feeds' first versions). Switch back to `mdm` afterwards (`lab-container.sh up` without the variables) and say so in MEMORY.md while the lab runs `mdm_demo`. **Done 6 Dec 2026**: `mydm-lab` runs demo mode on `mdm_demo` with `LAB=F:\Development\mydm\.lab-demo` (the demo ceremony made the keys, so `lab-setup.sh` is not needed); MEMORY.md says so. Switch back before the merge request.
  - [x] Devices for the device pages: run `python server/deploy/lab-docs-seed.py` against the demo-mode lab server (owner, 6 Dec 2026: "update the lab setup to use more accurate fictional devices"): twelve fictional devices modelled on real hardware and current OS releases (Windows 11 25H2, Ubuntu 24.04.3, Rocky 9.6, FreeBSD 14.3, Android 15 and 16), assigned to the demo groups and device users, with apps, security tools, containers and Windows devices for the driver lookups; documentation addresses only. Demo mode itself never adds devices. Where a page needs a real agent's reports (compliance results, script runs, app control events), enroll a lab VM or the emulator too, one at a time. **Done 6 Dec 2026**: 12 devices enrolled (credentials in `.lab-demo/fleet.json`). No VM or emulator enrolled yet, so pages that need a real agent's reports keep their earlier images.
  - [x] Recapture every console screenshot (`node console/scripts/screenshots.mjs`, `CONSOLE_URL=http://127.0.0.1:8080`, light theme) at a size that shows the whole menu (about `WIDTH=1440 HEIGHT=1350`; check the sidebar fits), keeping file names so links stay; add the missing pages above, each page's main tabs (device: inventory, compliance, security tools, effective policy, scripts; group: effective policy; app control: lists, training, events, quiet reporting; settings: groups, approvals, sizing, banned clients). **Done 6 Dec 2026** (commit 57b7ab17): every page and the listed tabs and sections, plus `console-end-user`, `console-device-effective`, `console-group-effective`, `console-settings-banned`. Pages empty in the demo (compliance, security tools, admin rights, settings sync, app control training, events, requests and quiet reporting, BitLocker, the approval queue) kept their lab-run images; recapture them once a VM reports.
  - [x] De-duplicate (rule: one image per screen and layout): Package browser shots `web-store-4-browse-chocolatey` / `appstore-search-chocolatey`, `web-store-5-browse-winget` / `appstore-search-winget`, `web-store-6-browse-apt-picks` / `appstore-allowlist-picks`, `web-package-browser` / `web-package-browser-apt` / `appstore-search-apt`; `web-apps` / `web-store-11-android-apk`; `console-device-owner` / `console-device-user` / `web-device`; keep one per screen, point every guide at it, delete the rest and the two unused images. **Done 6 Dec 2026** (commit 3cff7200).
  - [x] New guides with screenshots: `docs/DRIVER-UPDATES.md` (Driver updates page, approve/offer/roll back, manual .cab, catalog warning), `docs/UPDATES.md` (agent and server updates: Updates page, rollout rules, Update now, host updater), `docs/BRANCH-SITES.md` (Sites page, adding an edge, join token, `MDM_ROLE=edge`, from `docs/design/network-edge-and-staging-sites.md`), `docs/WEB-APPS.md` (catalogue, icon sets, policy picker); sections in `docs/WEB-ADMIN.md` for Scripts, Sites, Web apps, Driver updates, App control, Updates, Your account and About, each linking its guide; screenshots in `docs/SCRIPTS.md`, `docs/SERVICE-HARDENING.md`, `docs/CIS-HARDENING.md`, `docs/OFFLINE-CODES.md`. **Done 6 Dec 2026** (commits a338dc93, 57b7ab17, 3c3441f6).
  - [ ] Sections per OS release (owner, 6 Dec 2026: "also update the user guides and feature list to add a section based on microsoft-win7-win8, e.t.c instead of win7-xxx"): in `FEATURES.md` and the guides (`docs/WINDOWS-LINUX.md` "Older Windows versions", `docs/APP-STORE.md`, `docs/NETBOOT.md`), group the release-specific material by OS release (Microsoft Windows 7, Windows 8 and 8.1, Windows 10, Windows 11, Windows Server; likewise the Linux distributions, FreeBSD and Android versions) with what works on each and its screenshots, instead of items named after the Windows 7 build (`win7-…`). Image names follow the OS too: done 6 Dec 2026 (owner: "for image name make it consistent throughout the repo"; scheme in AGENTS.md §5, 137 images renamed, every reference changed).
  - [ ] Supported OS table per feature (owner, 6 Dec 2026: "similarly for other os. if possible for each feature have a os supported table and a link to the user guides if any"; "readme -> features -> user guides"): every `FEATURES.md` section gets a small table of the OS releases it works on (Windows 7, 8/8.1, 10, 11, Server; Linux distributions; FreeBSD; Android versions; per platform: supported, partly, not, with a word on what differs), taken from the code (plugin `platforms()`/`unavailable`, `winver::needs_windows_10`, schema `x-platforms`, Android `DpcBackend` API levels), and a link to its user guide section where one exists. Navigation runs one way: `README.md` lists the features and links into `FEATURES.md`; each `FEATURES.md` section links to its user guide; guides link back to their feature. Check `README.md` and `FEATURES.md` follow that order. A second path by OS (owner, 6 Dec 2026: "also a readme -> os -> features -> user guides"): `README.md` links to a new `OPERATING-SYSTEMS.md` at the top level (owner: "maybe README -> OPERATING-SYSTEM.md -> ..."; pick the exact name with the owner, beside `FEATURES.md`), which lists the supported OSes (Windows 7, 8 and 8.1, 10, 11, Windows Server; each Linux family; FreeBSD; Android; Yocto images), each with a section that lists the features available on that OS (with any limits there) and links each feature to its `FEATURES.md` section and user guide. Generate the per-OS lists from the same data as the per-feature OS tables, so the two views can't disagree (e.g. a data file read by a script like `scripts/doc-tables.py`, with a `--check` in CI). **Generator done 6 Dec 2026**: `OPERATING-SYSTEMS.md` (owner approved the name) and the FEATURES.md setting type table and per-section OS blocks are written by `scripts/os-support.py` from `docs/os-support.json`, checked against the agents' plugins in CI (`--check`). Still to do: guide links and images for the new guides once written.
  - [x] Screenshots in `FEATURES.md`: one per feature section where a screen exists (link the guide's image, no copies). **Done 6 Dec 2026**: through the `images` field of `docs/os-support.json`; sections with no screen of their own (APIs, MQTT, languages, cleanup, storage, certificates, clocks, WSUS) have none.
  - [x] Device-side screens where feasible (one VM or the emulator at a time): the tray menu with every current entry on Windows 11 and a Linux desktop, the Android status screen with its current rows. **Done 6 Dec 2026**: `android-status.png` and `android-status-tablet.png` (emulator, demo server), `windows-11-tray-menu.png` (`server/deploy/lab-win-tray-shot.py` on mdm-win11), `linux-gnome-tray-menu.png` (mdm-ubuntu with GNOME installed inside a snapshot, reverted afterwards). Left as they were: the tray details windows (a lab copy shows the lab URL), the Android store and unlock shots (`screenshots.sh` failed to read the screen there).
  - [x] Tray and App Store with the demo policies, step by step as GIFs (owner, 6 Dec 2026: "update windows and linux tray screenshots with the demo policy with background and different linux", "animated gif with each step shown"). **Done 7 Dec 2026**: Windows 11 (`server/deploy/lab-win-tour.py`), Ubuntu GNOME, KDE Plasma, Cinnamon and Rocky Linux GNOME (`server/deploy/lab-linux-tour.py`, containers), console Apps and Settings (`console/scripts/tour.mjs`).
  - [ ] Console pictures that still show the old navigation, because they need a lab machine or data a demo server lacks (`feature/console-tree`, 7 Dec 2026, recaptured the others): `console-netboot-*`, `console-kiosk-device`, `console-kiosk-offline-code`, `console-enroll-qr` (an uploaded Android agent), `console-device-rpm-app`, `console-app-updates-rpm-tracked`, `console-device-user-signin-password`, `console-user-sync`, `console-store-requests`, `console-installed-apps-link`, `console-admx-policy` (imported templates), `console-branding`, `console-branding-industries`, `console-settings-approval`, `console-account` (a local account), `console-end-user` (a server image with the SSO routes) and `console-drivers` (with the Driver updates form change).
  - [ ] Found while capturing the Linux trays: (1) on Rocky 9 GNOME (AppIndicator extension 49) the first menu rows once showed language names instead of the status, until the tray was restarted; the tray sends two `LayoutUpdated` signals within a millisecond at start (status, then admin rights: `ui/mdm-tray/src/linux.rs` `handle.update`), cause not confirmed; (2) on Cinnamon a left-click on the icon does nothing, only a right-click opens the menu; (3) `desktop.branding@1` doesn't set the KDE Plasma wallpaper, only its lock screen.
  - [ ] Device-side follow-ups: Android store and unlock shots once `android/scripts/ui.sh` reads the screen again.
  - [x] Plain names for every setting type on the desktop and Android (checked 16 Dec 2026): `mdm_core::local::setting_title` names every desktop type since 6 Dec 2026 (`desktop.compliance_profile@1`, `mdm.offline_codes@1` and `mdm.update_schedule@1` included), and every `mdm-ui-core` catalog translates them. Tests that read `schema/settings` keep it so: `every_desktop_setting_type_has_a_name` and the catalog check in `ui/mdm-ui-core/src/i18n.rs`, and Android's `StringsTest.everyAndroidSettingTypeHasALabel` (`desktop.compliance_profile@1` doesn't reach Android)
  - [ ] Wrap up: `python3 scripts/md-toc.py --write`, `python3 scripts/doc-tables.py --write` (new files need a top comment), `docs/check-links.py`, AGENTS.md §1 guide list, README feature table links, then a merge request.
- [ ] **Server sizing** (owner, 1 Dec 2026): runtime switching of features through the supervisor and the sizing step of first-run setup (`docs/design/server-sizing-and-feature-recommendations.md`).
- [ ] **First-run setup, recovery and system status in the web admin** (owner, 30 Nov 2026): new server, adding a high-availability node, restore from backup, repair and upgrade, all in the browser; backup targets (immutable S3, offline USB copies) and per-backup data keys in the console. Design: "First-run setup, recovery and system status in the web admin".
  - [x] New-server wizard, first part (6 Dec 2026, branch `feature/first-run-wizard`; `mdm-api/src/wizard.rs`, `console/src/wizard.tsx`, `mdm-device/tests/wizard_flow.rs`, guide `docs/FIRST-RUN.md` "The first-run wizard"): setup code in the log or `MDM_SETUP_CODE`, the Owner and an optional second Owner, organization name, region (from the browser), time zone (new setting `locale.time_zone`), default language, two-step sign-in on or off, the preset feeds to keep (unticked ones disabled) and the proxy, an empty device group per platform, review, one transaction, then the normal sign-in enrols the second step. Only on a new installation and never in demo mode (step `first_run_wizard`, recorded as skipped on existing ones). It runs in `mdm-api` behind the supervisor rather than in the supervisor itself, since the API already holds the database and the KEK; moving it into the supervisor comes with the steps that must run before the services (database choice, KEK unlock).
  - [ ] Wizard, later steps: addresses and TLS (`MDM_PUBLIC_URL`, root CA hash) instead of variables; the browser key ceremony and recovery kit (step 7 and 10); backups (step 8); sizing; the internet check's result shown in the wizard; agent packages; enrollment tokens shown at the end (today the done page points to the Enrollment page); the optional Linux ISO download; demo mode running through the wizard's API. Screenshots of every step are in `docs/FIRST-RUN.md` (`console/scripts/wizard-screenshots.mjs` against a new server; retake them when a step changes).
- [ ] **Agent package metadata from the binary**: left: OS limits (they live in the signed `agent_release@1`) and the Android APK path.
- [ ] **App catalog import from more sources**: any URL (downloaded on staging, hashed into the content store); Google Play and F-Droid are on main, left there: an emulator run and the managed Google Play iframe (AMAPI, phase 13).
- [ ] **Paging on every list**: other lists that can outgrow one request, as they appear.
- [ ] **Native Windows MDM (MS-MDE2 enrollment, MS-MDM / OMA-DM) where feasible** (owner, 30 Nov 2026): after v1; spec and security review needed. Suggested first step: a spike in which the agent enrolls the Windows 11 VM with `RegisterDeviceWithManagement` against a throwaway Rust responder and applies `ConfigureStartPins`.
- [ ] **Embedded Linux (Yocto Project)**: AArch64 builds, OTA updater settings, a systemd image run.
- [ ] **Remote assistance through Apache Guacamole** (owner, 1 Dec 2026): planned as phases 16 and 17; next: the remote sessions contract for the owner's approval, then the spike.
- [ ] **ChromeOS** (owner, 4 Dec 2026): spec in [`docs/design/chromeos.md`](docs/design/chromeos.md), waiting for the owner's approval (four decisions).
- [ ] **App provenance tracing** (owner, 3 Dec 2026; spec approved 3 Dec 2026, every decision as recommended): where each installed app came from, the usual provenance per app across the fleet, alerts when an install differs and touches sensitive areas. Design: [`docs/design/app-provenance-tracing.md`](docs/design/app-provenance-tracing.md). On main since 7 Dec 2026: install-origin trust in app control, the trace of the agent's own Windows installs, origins of other apps on Windows, Linux and Android, and the chain in the console. Left: the usual provenance, alerts and the activity graph; lab runs of the Linux and Android collectors, AppLocker hash rules and the Windows 7 build. Collector gaps: no account from `dnf history`, no setuid files, WMI subscriptions, local administrators or MSIX apps, no signer for MyDM's own MSI installs.
- [x] **Learnt traces in policy** (owner, 7 Dec 2026: "allow updated traces to be automatically updated to policy after sufficient training"): merged 8 Dec 2026 (rule `trace`, **Update policies by itself**, console, `mydmctl`, guide; design "Learnt traces in policy" in [`docs/design/app-provenance-tracing.md`](docs/design/app-provenance-tracing.md)). Security review: owner, 7 Dec 2026: "Allow auto approval as option, default off"; both switches are off by default. Not run on lab machines: it is server only, and the hash entries it makes are the ones the Windows 11 and Linux lab runs of app control cover.
- [x] **Approved files** (owner, 7 Dec 2026: "Provenance should show the merged tree of file paths, versions, etc. App control should show a list of file paths tied to the app."): built on `feature/allowed-files` (both views from one set of data, warnings for files no entry approves; design "Approved files" in `docs/design/app-provenance-tracing.md`). Merged with `feature/train-installs`; contract §24 `places` approved by the owner 8 Dec 2026
- [x] **Deviations blocked until approved** (owner, 7 Dec 2026: "warnings for deviations outside of training, which action is to auto block until approved"): the agent approves the programs found in an app's folder right after the install by hash instead of the folder as a whole; new or changed files wait for an admin, the learning rule, or (owner, 7 Dec 2026: "Allow block to end once anti-malware scan passes after x days of quarantine and no malware warning") the end of a quarantine with a clean scan. Built on `feature/file-deviations`. Merged with `feature/train-installs`; approved by the owner 8 Dec 2026; Windows 11 run 9 Dec 2026
- [x] **Training group** (owner, 7 Dec 2026: "Auto train for approved tracked apps via auto install"): built on `feature/train-installs`, on top of `feature/file-deviations` (design "Training group"). Merged with `feature/train-installs`; approved by the owner 8 Dec 2026; Windows 11 run 9 Dec 2026
- [x] **Apps that update themselves** (owner, 7 Dec 2026: "Also add exclusions for self-update as option, such as all major browsers.", "Exclusion should be generic solution"): built on `feature/train-installs` (design "Apps that update themselves"), for any app, from the signer and product its install reported. Merged with `feature/train-installs`; approved by the owner 8 Dec 2026; Firefox updated itself on Windows 11 under AppLocker (26/26) and App Control, 9 Dec 2026 (`server/deploy/lab-win-files-test.py`)
- [ ] **Games in the inventory** (owner, 4 Dec 2026): games installed through launchers and stores (Steam, Epic, Battle.net, GOG Galaxy, EA app, Ubisoft Connect, Xbox and Microsoft Store on Windows; Steam, Lutris, Heroic and Flatpak on Linux; Android by Play category) in a new optional inventory section (rule 5), so admins can find and block them. Needs a spec first.

## 5. Follow-ups from finished features

What is still missing from features that are otherwise built and on `main`.

### Lab runs not done yet

- [x] Ransomware protection on the Windows 11 and Ubuntu VMs (`server/deploy/lab-ransomware-test.py` with the harmless simulators `lab-ransomware-sim.cs` and `.py`; 14 Dec 2026: Ubuntu 23/23, Windows 22/23)
- [ ] App control's fanotify watcher on an Arm device (`O_LARGEFILE` corrected there, not tested)
- [x] Android location and lost mode on the emulator (`android/scripts/location-emulator-test.sh`, 30/30, 15 Dec 2026)
- [ ] The new Windows one-liner (`feature/ps-oneliner`) on the Windows 11 VM after its merge
- [x] Desktop apps: an MSI that only runs an EXE and registers no product (Mozilla's Firefox MSI) is installed again in every round, because its product code never shows up; report it instead and fall back to the display name (found on the Windows 11 VM, 8 Dec 2026). Done, merged 16 Dec 2026 (`fix/msi-no-product`): the agent learns the Apps and features entry the install added (`msi_display_name` in the setting's record), or reports it and doesn't run that package again until the admin sets `display_name`; unit tests in `plugins/applications.rs`. Lab check on the Windows 11 VM (16 Dec 2026): Firefox 162.0.1's MSI exits 0 with no product under its code, and the only Apps and features entry it adds is "Mozilla Firefox (x64 en-US)", the name the agent learns (read through the agent's own PowerShell command)
- [ ] Ubuntu 26.04: the GNOME desktop with the tray
- [x] Code signing on the Windows 11 VM (16 Dec 2026, `server/deploy/lab-win-codesign-test.py` against `lab.sh up codesign`, 24/24): the unsigned 7-Zip 25.01 EXE and MSI uploaded, signed and time-stamped by the lab server; on the VM `Get-AuthenticodeSignature` UnknownError before and Valid (with MyDM's time stamp) once `windows.code_signing_trust@1` put the root, CA and publisher in place; both installed through policy and were removed again; unenrolling took the certificates away. Not yet: SmartScreen with a file downloaded from the internet, and a run with the device cut off from the internet.
- [ ] Compliance enforce mode on a Windows VM
- [x] An apt-tracked and a dnf-tracked app installed with their package sets on devices without any repository (13 Dec 2026, Ubuntu 24.04 and Rocky 9 containers, `server/deploy/lab-linux-appdeps-test.py`, 32/32)
- [x] App dependencies on the Windows 11 VM: a Chocolatey app that needs a runtime, on a clean machine (14 Dec 2026, `server/deploy/lab-win-appdeps-test.py`: KeePassXC from Chocolatey with the Visual C++ runtime tracked from winget, 16/16)
- [ ] Windows update optional/deadline behaviour on the VM
- [x] CIS templates of the RHEL 9 family, on Rocky Linux 9 (8 Dec 2026; Red Hat Enterprise Linux and AlmaLinux themselves not run)
- [ ] Microsoft baseline domain controller template (needs a domain)
- [ ] Business hours on an Ubuntu desktop VM (an idle inhibitor holds an app upgrade; also a session bus inhibitor, merged 12 Dec 2026, MR !37, and KDE)
- [ ] Scripts with `when: allowed` held by the update schedule on the Windows 11 and Ubuntu VMs (MR !30)
- [ ] Local accounts reaching the console within 10 minutes of a change, on the Windows 11 and Ubuntu VMs (MR !35)
- [ ] Android passcode reset token (credential vault) on the emulator
- [ ] Security tools inventory on the lab VMs and the emulator
- [ ] Dual signing: Windows and Linux agents and the emulator with a manifest that requires ML-DSA
- [ ] Quiet reporting on the Windows 11 and Ubuntu VMs (rebuild loop, elevated run, copy out of the project)
- [x] App updates: when a feed asks to wait (GitHub's limit without a token, e.g. 52 s), the app is next checked after the feed's `poll_minutes` (6 hours by default), so a newly tracked winget app can stay without a version that long. Use the wait it asked for as the next check (`mdm_db::app_updates::due_sources`, `mark_polled`; found in the runtime lab runs, 15 Dec 2026) Done on branch `fix/feed-retry-wait` (16 Dec 2026, migration `20261216000100`): the next check comes after the wait the feed asked for, at least 30 s and at most the feed's `poll_minutes`; test `mdm-staging/tests/feed_retry_wait.rs`
- [x] Windows 7 build: check the imports of the built programs against a list known to exist on Windows 7 in `build-win7.ps1`. `IsProcessCritical` (Windows 8.1) came in with the ransomware protection and kept the agent from starting on Windows 7; only a lab run showed it (fixed 15 Dec 2026, branch `feature/runtime-lab-runs`). Done on branch `fix/win7-import-check` (16 Dec 2026): `agent/packaging/win7-imports.ps1` and `win7-exports.txt` (from Windows 7 SP1, its last public rollup and the Windows 7 SDK/WDK libraries); its first run found the tray importing `SetProcessDpiAwarenessContext` (`--preview-password-dialog`, since 5 Dec 2026, so the Windows 7 tray didn't start), fixed on the same branch
- [ ] Runtime templates: lab run on the Windows 8.1 VM, with a restart after .NET Framework (`server/deploy/lab-win7-runtimes-test.py`; branch `feature/runtime-lab-runs`). Done 15 Dec 2026: Windows 7 14/14 (same script), Windows 11 13/13 (`lab-win-runtimes-test.py`), .NET 10 on Ubuntu 24.04 10/10 (`lab-linux-runtimes-test.py`)
- [x] Container hosts on the Ubuntu 24.04 VM (15 Dec 2026, `server/deploy/lab-linux-k3s-test.py`, 19/19): k3s v1.37.3+k3s1 from the content store, node ready without Traefik, the GitLab Runner chart waiting for its token secret, installed with a stand-in secret in its own namespace with its pod quota, the value in no agent output or state file, chart, namespace and k3s removed again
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

- [ ] Linux systemd units: inventory section and a setting type (start at boot, running or stopped), so Compliance, Services covers Linux too; today it is Windows only

### Screenshots

- [ ] `docs/OFFLINE-CODES.md` (the tiles), `docs/SCRIPTS.md`, `docs/APP-CONTROL.md` (training, suggested apps, approving them by hand and by an auto-approve rule), the Effective policy tab in `docs/WEB-ADMIN.md` (needs two policies on a group); the rest is on `feature/screenshots`

### Apps, feeds and updates

- [x] A .deb's and .rpm's dependencies offline (package sets, branch `feature/app-dependencies`)
- [ ] App dependencies: `apk` packages (Alpine) with their set; F-Droid has none
- [x] Air-gapped bundle transport with scan results in bundles: merged 13 Dec 2026 with `feature/staging-remote`
- [ ] Authenticode signer continuity
- [ ] Script packages (`desktop.script_package@1`)
- [x] Malware scan: automatic rescans before automatic approval (`scan.max_age_hours`; branch `feature/scan-rescan`, 16 Dec 2026, security path, owner approved 16 Dec 2026)
- [ ] Malware scan: VirusTotal upload (`scan.virustotal_upload`; sends files outside), measure clamd's memory in the lab
- [x] Pass-through downloads: console list of changed upstream items with **Store** (Settings → Storage and cleanup → Content storage, `console/src/passThrough.tsx`) and `mydmctl pass-through show|changed|store` (branch `feature/pass-through-list`, 16 Dec 2026; existing routes)
- [ ] Pass-through downloads: Windows update files once staging downloads them
- [ ] Application templates: Edge and Microsoft 365 Apps catalogue entries if wanted, admin-made templates (later, as decided)
- [x] Category filters (owner, 4 Dec 2026): Apps catalog and App Store requests merged 11 Dec 2026 (MR !31), application templates merged 11 Dec 2026 (MR !29); installed apps on devices (the linked catalog app's category, unlinked apps under Other) and app list entries (their tracked app's catalog category) merged 12 Dec 2026 (MR !41)
- [ ] App versions released as **Urgent** count as security updates (shorter deferral limit): waiting for the owner (needs a new field in `desktop.applications@1`, a frozen contract)
- [x] App details owned by the app (owner, 6 Dec 2026): name, category, publisher, description and platform kept on the catalog app, package fields (size, architecture, checksum) filled from the upload or feed and read-only in the policy editor; migration and UPGRADING note, device contract unchanged (branch `feature/app-details`)
- [x] Settings with tree navigation (owner, 6 Dec 2026): every configuration item under Settings, a tree for quick access to each section on every configuration page, old addresses redirect (branch `feature/settings-tree`, 6 Dec 2026: `console/src/settingsTree.ts`, guide WEB-ADMIN "Settings"; screenshots wait for the lab container)
- [ ] Flathub (Flatpak) as a feed, so Linux desktop apps from there join their app's catalog entry (needs a feed kind and an agent setting type)
- [x] Windows update catalog: staging downloads `wsusscn2.cab` itself, weekly (configurable), by hand only, or from a button (owner, 12 Dec 2026; branch `feature/wsus-catalog-download`, `docs/design/windows-updates-from-the-wsus-catalog.md` "Downloading the catalog")
- [x] Choose the Windows Update server for every group (not managed, MyDM's WSUS function, an own WSUS server), with driver updates, in the first-run wizard and Settings (owner, 12 Dec 2026; same branch, design "Choosing the update server")
- [ ] Windows update catalog: move policies with `windows.updates@1` to the newest catalog (they keep the one they were published with), and put this job into the work export of `feature/staging-remote` (staging without a database)
- [ ] Web apps: available web apps in the App Store (`StoreApp.kind` `web`, `uninstall_web_app` on the local socket), inventory section `web_apps`
- [ ] Web apps on Android: file uploads in the web view, web apps on the kiosk screen, and shortcuts without a prompt once there is an MDM launcher
- [x] Web app icons found on the site (manifest, apple-touch-icon, favicon), uploaded or replaced, on the shortcuts of Windows, Linux and Android; existing web apps get theirs after the upgrade (branch `feature/web-app-icons`, 7 Dec 2026; security path: MyDM signs policy versions with the new icon by itself, owner approved 7 Dec 2026). Lab runs (7 Dec 2026, `server/deploy/lab-webapps-run.sh` and `lab-webapps-test.py`, icons from real sites): API 35 emulator 16/16, Windows 11 VM 10/10, Ubuntu 24.04 VM 9/9 (a static agent built before this branch, which changes nothing on Linux)

### Business hours and update timing

- [x] Linux: inhibitors on the session bus (GNOME session manager, freedesktop screensaver, KDE): merged 12 Dec 2026 (MR !37; lab run on the Ubuntu desktop VM still due, KDE untested, see Lab runs)
- [ ] Android agent self-update, when it exists: ask the gate (kind `agent`)
- [ ] Install prompts with snoozes ([Progress and notifications on devices](docs/design/progress-and-notifications-on-devices.md)) respect the same schedule
- [x] Remote scripts: wire `when: allowed` to the gate (merged 11 Dec 2026, MR !30; lab run on the Windows 11 and Ubuntu VMs still due, see Lab runs)

### App control

- [ ] An Android status-screen card, hash rules updated from feed versions, signed WDAC policies (after v1)

### Icons and branding

- [ ] Status icons in the tray's notification icon and toasts, the WinUI 3 store's buttons and Android menus in the icon sets
- [ ] App Store window icon (owner, 3 Dec 2026): MyDM (or branded) icon in the title bar, taskbar, Alt-Tab and task switcher on Windows and in the window and dock on GNOME and KDE
- [ ] Windows 7 sign-in backgrounds per screen shape (`background1024x768.jpg` etc.)

### Identity, single sign-on and sign-in security

Design: [`docs/design/identity-sso-and-sign-in-security.md`](docs/design/identity-sso-and-sign-in-security.md) "Build order"; steps 1 to 6 are on main (step 4, Linux sign-in with directory accounts, merged 6 Dec 2026 from `feature/linux-directory-signin` with the owner's security review: contract §39, guide `docs/LINUX-DIRECTORY-SIGNIN.md`; lab runs on `mdm-ubuntu` with Himmelblau 5.0 nightly and authd 0.7.2, and in Fedora 45 containers with SSSD idp and Himmelblau, all against Keycloak; step 5, the work account on the Windows sign-in tile, merged 6 Dec 2026 from `feature/work-account-tile` with the owner's security review: contract §23.8, Windows 11 VM 12/12 against Keycloak, `server/deploy/lab-win-workaccount-test.py`; step 6, the SAML 2.0 service provider, merged 6 Dec 2026 from `feature/saml-sp` with the owner's security review: crate `mdm-saml`, `/api/v1/saml*`, Keycloak container test `server/deploy/lab-saml-keycloak.sh`).

- [x] Console fields for `subject_mode`, `roles_claim`, `graph_tenant_id`, `graph_base_url` (Access → Single sign-on; merged 11 Dec 2026, MR !28)
- [ ] Lab run against a test Entra tenant (app roles, overage with more than 200 groups)
- [ ] Graph connector with a certificate instead of the client secret
- [ ] Sign-in broker: the page in an Android Custom Tab during provisioning; MQTT nudge when a request is decided (the agent polls every 3 s); console column for a device user's `idp_groups` (done: merged 11 Dec 2026, MR !34); IdP group to device group mapping (`identity_group_mappings`); a lab run on the Ubuntu and Windows 11 VMs with a real IdP; `bind_user` from the tray
- [ ] Sign-in factors by hand on Windows: "Other user" tile, a wrong password after a right code, Remote Desktop with NLA, the setting dropped while the sign-in screen shows, the PIN tile hidden with `require_factor`
- [ ] Sign-in factors: a phone app scanning the QR and the capture exclusion checked; GDM
- [x] Remote password reset: lab runs on Windows 11 (26/26) and Ubuntu (24/24), 7 Dec 2026 (`server/deploy/lab-pwreset-test.py`)
- [x] Remote password reset: emulator run 13/13 (7 Dec 2026, `android/scripts/passcode-reset-emulator-test.py`, API 35)
- [ ] Remote password reset: the graphical sign-in screens (the VM runs changed the password through `NetUserChangePassword` and `su`) and the end of an unused temporary password after its 24 hours on a real device
- [x] Remote password reset: an account made after enrollment shows up in the console only with the next inventory (up to 6 hours); send `local_accounts` sooner when the accounts change (done: merged 11 Dec 2026, MR !35: every 10 minutes, the section alone when it changed; lab run still due)
- [ ] Remote password reset: sending the temporary password by email (MyDM has no mail code; needs an SMTP setting and the owner's decision), FreeBSD accounts, console screenshots
- [ ] SSO for web apps: run the OpenID Foundation's conformance suite (Basic OP, RP-initiated and back-channel logout)
- [ ] SSO for web apps: a SAML identity provider behind the sign-in page (not offered yet: its answer is a cross-site POST without the page's SameSite=Lax cookie, so it needs a step that ties the answer to the browser); console screenshots; apps in the App Store
- [x] Silent sign-in on managed devices: Windows 11 VM run (7 Dec 2026, `server/deploy/lab-win-devsso-test.py`; software keys, Edge and Chrome, fast user switching, remote desktop, Windows sign-out): every check passed
- [ ] Silent sign-in on managed devices: signing out of Windows and switching users with a TPM key (passed with software keys), unlocking with a factor, screenshots of the tray menu. The key in a virtual TPM ran on 7 Dec 2026 with Edge and Chrome: it found that the tray never deleted TPM keys (fixed and merged 7 Dec 2026). GNOME on the Ubuntu VM passed the same day, 38/38 (`server/deploy/lab-linux-devsso-test.py`)
- [ ] Silent sign-in on managed devices: Android (`setKeyPairCertificate`, `onChoosePrivateKeyAlias`), FreeBSD, Firefox, snap Chromium, `tpm2-pkcs11` keys on Linux, `DOMAIN\name` and `AzureAD\name` accounts, deleting the key at the OS sign-out itself
- [ ] `pam_mydm` on FreeBSD (OpenPAM), and reading the offline code key itself when the agent is down
- [ ] Security keys with a real FIDO2 key (PIN) and a U2F-only key on Windows 11 and Ubuntu (USB passthrough, a YubiKey), screenshots of the PIN field and the tray dialogs; a real OATH token (HOTP and TOTP) through the tray
- [x] Linux directory sign-in: Himmelblau 4.0.10 in a Fedora 45 container against Keycloak, 19/19 with ana signing in and her admin group (7 Dec 2026, `server/deploy/lab-linux-dirsignin-test.py`)
- [ ] Linux directory sign-in: Entra ID mode on a VM (needs a tenant)
- [ ] Linux directory sign-in: an Entra tenant run of all three providers (needs a test tenant; the owner has none yet)
- [ ] Linux directory sign-in: lab runs on `mdm-rocky` with authselect, and authd on Ubuntu 26.04
- [x] Linux directory sign-in: console table for the `directory_accounts` section with the source as a pill (merged 11 Dec 2026, MR !33)
- [ ] Linux directory sign-in: the client secret for `sssd_idp` sealed to the device (vault key) instead of in the policy
- [ ] Work account at the Linux sign-in: the same through `pam_mydm` (code and address as PAM text, then the password) and the GDM greeter
- [ ] SAML follow-ups: encrypted assertions, IdP-initiated sign-in (if ever wanted), single logout, Entra ID and AD FS lab runs
- [x] `mydmctl saml` and `mydmctl sso` (apps, client secrets, sessions, signing keys; SAML provider and MyDM's SAML keys) over the public `/api/v1` routes (branch `feature/mydmctl-sso`, 16 Dec 2026; `tools/mdmctl/src/cli/sso.rs`, test `manages_sso_apps_and_saml`)
- [ ] Steps 7 to 13 of the build order

### Policies

- [x] DISA STIG templates for Windows 11, RHEL 9 and RHEL 10 (owner, 7 Dec 2026; merged 9 Dec 2026; `docs/CIS-HARDENING.md` "DISA STIG")
- [ ] DISA STIG templates: lab run on Windows 11 and Rocky 9 and 10 (Credential Guard's UEFI lock: use a throwaway VM or a snapshot); later Windows Server and Ubuntu
- [x] NIST SP 800-53 Rev. 5 and PCI DSS 4.0 templates and the "stricter wins" merge (owner, 7 Dec 2026; merged 7 Dec 2026; `docs/CIS-HARDENING.md`)
- [ ] NIST and PCI DSS templates: lab run on Windows 11, Ubuntu, Rocky and the emulator (control numbers checked against published sources on 7 Dec 2026, see `schema/templates/frameworks/map.mjs`)
- [x] Platforms of policies and templates (owner, 7 Dec 2026; branch `feature/template-platforms`): a policy shows the platforms its settings are sent to; compliance, CIS and Microsoft baseline templates and demo mode's Workstation security and Phone security name their platforms
- [ ] `desktop.signin_factor@1` lists FreeBSD in `x-platforms` but its agent plugin runs on Windows and Linux only, so FreeBSD devices report it `unsupported` (found 7 Dec 2026; `docs/os-support.json` has it right; needs `pam_mydm` on OpenPAM). `mdm.script@1`, `mdm.signed_time@1` and `mdm.content_sources@1` run on FreeBSD since `feature/freebsd-next` (lab-run 13 Dec 2026), and `scripts/os-support.py --check` compares the schemas too. `android.web_app@1` likewise: the Android agent doesn't have it yet
- [ ] Effective policy fleet view: which devices hold which effective policy (by merged hash): merged for device groups 12 Dec 2026 (MR !38); user-group assignments still to come, once they exist
- [ ] Policies targeted at a user's devices (needs its own spec: user groups in the manifest merge)

### Signing

- [ ] The publisher's agent index (`agent_index@1`) signed with ML-DSA too (separate key, not the tenant's manifest)

### Admin command line `mydmctl`

- [ ] OIDC sign-in
- [ ] Viewing vault secrets

### Agent and server updates

- [x] Agent packages page lists packages the index offers but nobody downloaded yet, **Update agents** sends a signed release to a group or every group, signed releases and the release key's public half can be added in the console (branch `feature/agent-packages-list`, merged 7 Dec 2026 with the owner's approval of the release key form; console only)
- [ ] Demo mode makes no release key, so a demo server can't send agent updates until one is made by hand
- [ ] A real run of the host updater and of the release workflow
- [ ] Staging's internet path tested only through the bundle path's shared code

### Server

- [ ] Mandatory mTLS
- [ ] Two-admin approval of key operations and other four-eyes approvals
- [ ] Per-service DB roles (`mdm-api`, `mdm-device`, `mdm-broker` each their own login; staging already has `mdm_staging`)
- [ ] Partitioning

### Web console

- [x] Layout for phones and tablets; feed names instead of feed ids (branch `feature/console-responsive`, 7 Dec 2026)
- [ ] Four-eyes approvals
- [ ] Compliance dashboards beyond the Compliance page
- [ ] Location map

### Translations

- [ ] A native speaker checks the machine-made zh, ja, ko, ms and id translations

## 6. Asked for, not started

Nothing waiting: a new ask goes here as a checkbox until it gets a phase, a backlog line or a branch.

## 7. Merge hazards

- **Migration numbers:** a new migration takes a number after the highest in `server/crates/mdm-db/migrations/` on main and on the open branches above (check with `git ls-tree` on each); a branch that merges after another with a higher number renumbers its own. sqlx applies a lower, unapplied number too, but keep them in order. Main's highest is `20261209000400_compliance_pause_apps`; `feature/staging-remote` carries `20261209000500` to `000520`.
- **Contract section numbers:** §45 roaming, metered networks and user pause is the last on main (§44 inventory history, §43 replace device, §42 location and lost mode). Renumber when branches merge in another order.
- Branches behind main merge main in first (or are merged with a merge commit); re-run `cargo test --workspace`, the Android JVM tests and the console tests after each merge.
- **Android screens** are Material 3: a branch that changes one uses `AgentActivity` and the `Ui` helpers and keeps every word in `res/values*/strings.xml`.
- **New console text** must be wrapped in `t()` and translated (`node scripts/i18n-extract.mjs --write`), or the console's `npm test` fails.
- Design changes go into the matching `docs/design/<file>.md` (index: `docs/design/README.md`), work items into this file.
- AGENTS.md and this file are edited on almost every branch: resolve their conflicts by keeping both sides' facts.
