# MyDM build plan

How MyDM gets built: the goals, the order of the phases and the rules every phase follows. This file says **in which order** work is done; [`TODO.md`](TODO.md) holds **every work item with a checkbox**, grouped by the phases below, and [`docs/design/`](docs/design/README.md) holds **how each part works** (the designs that were in this file until 4 Dec 2026). [`ARCHITECTURE.md`](ARCHITECTURE.md) is the structure, [`FEATURES.md`](FEATURES.md) what is built.

<!-- toc:begin -->
**Contents**

- [Goals and scope](#goals-and-scope)
- [Architecture](#architecture)
- [Phases in order](#phases-in-order)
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
  - [Phase 18 — FreeBSD agent (about 3–4 weeks; after phase 5)](#phase-18--freebsd-agent-about-34-weeks-after-phase-5)
- [Working rules](#working-rules)
- [Risks and open decisions](#risks-and-open-decisions)
<!-- toc:end -->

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

## Phases in order

Each phase lists what it delivers and when it is done. Its work items, and whether each is done, are in [`TODO.md` "Planned work by phase"](TODO.md#3-planned-work-by-phase). The progress figure counts those checkboxes.

### Phase 0 — Foundations and risk spikes (weeks 1–3)

Set up the project and prove the riskiest assumptions before building on them. A failed spike changes the plan now, not in month 6.


**Done when:** contracts reviewed and frozen; every spike has a written pass/fail and, where it failed, the fallback chosen.

Progress: 8 of 9 work items done; see [`TODO.md`](TODO.md#phase-0--foundations-and-risk-spikes-weeks-13).

### Phase 1 — Core platform (weeks 4–8)

Build the server foundation every later phase relies on. Cross-cutting pieces (tenancy, settings, storage limits) go in now because retrofitting them is far more expensive.


**Done when:** a test client enrolls, pulls a signed policy, gets a command over MQTT and by polling with the broker stopped, renews an expired certificate through the recovery path; a Read-only token can't publish; a backup restores into a scratch database.

Progress: 9 of 12 work items done; see [`TODO.md`](TODO.md#phase-1--core-platform-weeks-48).

### Phase 2 — Admin console MVP (weeks 9–10)

Give admins a working console early, so every later feature is configured and tested from the UI.


**Done when:** an admin builds a passcode policy, assigns it and generates an enrollment QR entirely in the console; a Helpdesk user can lock a device but not edit policies.

Progress: 9 of 9 work items done; see [`TODO.md`](TODO.md#phase-2--admin-console-mvp-weeks-910).

### Phase 3 — Android agent and configuration (weeks 11–15)

Build the Java agent for all three Android modes with the full configuration set. Each Android setting schema declares its AMAPI `Policy` field and uses AMAPI names and values where they overlap, so the same policies work in AMAPI mode later (phase 13).


**Done when:** an emulator per mode enrolls, gets its policy, EAP-TLS profile and certificate (authentication checked with `eapol_test`), fixes drift, shows progress and an install prompt, and recovers after its clock is moved past certificate expiry.

Progress: 8 of 11 work items done; see [`TODO.md`](TODO.md#phase-3--android-agent-and-configuration-weeks-1115).

### Phase 4 — Android kiosk, location and app distribution (weeks 16–19), then Android pilot (weeks 20–21)

Finish everything the Android MVP needs, then pilot it.


**Android pilot (2 weeks):** 10–15 emulators across all modes plus 2–3 real phones with friendly users; fix what it finds before desktop work starts.

**Done when:** a required app installs silently with no internet; a forced update reaches selected phones within one sync; a kiosk survives reboot; lost mode reports location; a replaced phone gets its predecessor's configuration.

Progress: 7 of 12 work items done; see [`TODO.md`](TODO.md#phase-4--android-kiosk-location-and-app-distribution-weeks-1619-then-android-pilot-weeks-2021).

### Phase 5 — Windows and Linux agent (weeks 22–26)

Build the Rust agent for desktops and servers on top of the server, console and catalog proven with Android.


**Done when:** a Rocky VM enrolls by pasting the console's bash one-liner and a Windows Server VM by the PowerShell one-liner; a tampered bootstrap script is refused; Windows 11 and Ubuntu VMs enroll with OIDC, apply the baseline, install a catalog app, get a provisioned user whose Documents folder lives on the lab file share, and keep enforcing with the network disconnected.

Progress: 5 of 10 work items done; see [`TODO.md`](TODO.md#phase-5--windows-and-linux-agent-weeks-2226).

### Phase 6 — Compliance engine, USB control and Linux eBPF (weeks 27–29)

Add the deeper security controls for desktops once the base agent is stable.

  - Core library done in `mdm_core::compliance` (rule model, evaluation, score, tailoring, exceptions, remediation plan)
  - Agent probes for registry, file, service, sysctl and package checks and a local audit command `mdm-agent compliance <profile.json>` (on main since 30 Nov 2026, from `feature/compliance-probes`, 30 Nov 2026), and profiles from the server as `desktop.compliance_profile@1` (contract §20): audit and enforce, schedule, check on request, results API, import endpoint; framework references (CIS, PCI DSS 4.0, NIST 800-53) and checks for security/audit policy, user rights, mount options, kernel modules and regex file lines, Windows and Linux baseline templates; console Compliance page and device section; lab run on Ubuntu 24.04 13/13 (`server/deploy/lab-compliance-test.sh`, 30 Nov 2026); still to do: security/audit policy and mount checks, evidence reports, compliance actions, a Windows VM run of enforce mode
  - Import stub in `mdm_core::compliance::scap`: single-test OVAL definitions convert, everything else goes to manual review

**Done when:** a CIS Level 1 profile in audit mode scores both VMs, enforce mode raises the score, a blocked USB stick is refused and logged, and an unlisted program is blocked on Ubuntu with eBPF and with the fanotify fallback.

Progress: 6 of 11 work items done; see [`TODO.md`](TODO.md#phase-6--compliance-engine-usb-control-and-linux-ebpf-weeks-2729).

### Phase 7 — Updates, app feeds, mirrors and desktop UIs (weeks 30–34)

Bring OS updates, desktop app sources and the desktop user apps online.

Added 8 Dec 2026 (owner): firmware updates on Linux through fwupd (`fwupdmgr`), approved per device group and installed from MyDM ([design](docs/design/linux-firmware-updates-fwupd.md)).


**Done when:** on the isolated network a Windows VM installs an approved cumulative update, a second Windows VM gets the same update and a catalog MSI through a lab WSUS server driven by the MDM, an Ubuntu VM patches from the mirror, a converted Chocolatey app installs with no trace of Chocolatey, a winget app and Microsoft 365 Apps install offline, and a user installs an app from the portal on GNOME, KDE and Windows.

Progress: 7 of 17 work items done; see [`TODO.md`](TODO.md#phase-7--updates-app-feeds-mirrors-and-desktop-uis-weeks-3034).

### Phase 8 — Integrations, mesh, ACME and time service (weeks 35–37)

Add the features that connect the MDM to other systems and off-site devices.


**Done when:** a webhook receiver gets signed events; a wipe waits for a second admin; a VM on a separate network reaches the MDM through your relay; win-acme and certbot get certificates from the internal CA.

Progress: 0 of 8 work items done; see [`TODO.md`](TODO.md#phase-8--integrations-mesh-acme-and-time-service-weeks-3537).

### Phase 9 — Security review, drills, full pilot and go-live (weeks 38–40, then pilot weeks 41–42)

Prove the system is safe and works on real hardware before it manages real devices.

User guides must be complete before go-live: every console page and every feature has a guide section with current screenshots (whole menu visible, one image per screen), taken from a demo-mode server with real feed apps; work items in [`TODO.md`](TODO.md#4-backlog-asked-for-not-yet-in-a-phase), "Screenshots for every feature and complete user guides" (owner, 6 Dec 2026).


**Exit (go-live gate):** no open high-severity findings, all drills passed, real-hardware gaps closed, pilot devices stayed compliant, owner sign-off.

Progress: 0 of 7 work items done; see [`TODO.md`](TODO.md#phase-9--security-review-drills-full-pilot-and-go-live-weeks-3840-then-pilot-weeks-4142).

### Phase 10 — Clustering (weeks 43–45, after go-live)

Add clustering once a single node has run in production; it can move before go-live at the cost of about 3 weeks.


**Done when:** killing any one of three nodes, including the primary, loses no confirmed change; devices keep checking in; a minority node refuses to sign or publish.

Progress: 0 of 5 work items done; see [`TODO.md`](TODO.md#phase-10--clustering-weeks-4345-after-go-live).

### Phase 11 — Multi-tenant provider features (weeks 43–45, alongside phase 10)

The data model has been tenant-ready since phase 1; this phase adds the provider-facing side.


**Done when:** two tenants each enroll devices, push apps and publish policies; every cross-tenant test fails as it should; deleting one tenant leaves the other untouched.

Progress: 0 of 6 work items done; see [`TODO.md`](TODO.md#phase-11--multi-tenant-provider-features-weeks-4345-alongside-phase-10).

### Phase 12 — File sync (about 3 weeks; after go-live, or before it if SMB shares aren't an option)

Add the agent's own sync engine for sites where SMB or NFS home folders don't fit.


**Done when:** two VMs share a user's Documents through `mdm-files` with the network cut and restored, a conflict produces two copies, a deleted file is restored from the portal, an online-only file opens on demand from Explorer, "Free up space" empties the cache without losing anything, and only changed chunks cross the network.

Progress: 0 of 6 work items done; see [`TODO.md`](TODO.md#phase-12--file-sync-about-3-weeks-after-go-live-or-before-it-if-smb-shares-arent-an-option).

### Phase 13 — Android AMAPI mode (about 3–4 weeks; after the Android pilot)

Add Google's Android Management API as a second Android backend for sites that can reach Google. Offline own-DPC mode stays the default. It can run on the agents track alongside desktop work, or after go-live.


**Done when:** a Google Play emulator image and one real phone enroll in AMAPI mode, receive a passcode policy and a managed Google Play app from the console, report state back through Pub/Sub and the extension app, and an offline-mode phone in the same group keeps working unchanged.

Progress: 0 of 6 work items done; see [`TODO.md`](TODO.md#phase-13--android-amapi-mode-about-34-weeks-after-the-android-pilot).

### Phase 14 — Built-in WSUS endpoint (about 3–4 weeks; after phase 7)

Let Windows Update Agent use the MDM itself as its WSUS server, served from the `mdm` Linux container, so no site needs WSUS or Windows Server. This becomes the default Windows update source once it passes its exit test; until then devices use the agent path. Builds on the phase 7 spike.


**Done when:** on the isolated network, Windows 10, 11 and Server VMs pointed at the MDM by the agent scan, download from the nearest edge cache and install an approved cumulative update, a driver update and a catalog MSI with no WSUS server present; blocking the endpoint makes the agent install the same items itself.

Progress: 3 of 9 work items done; see [`TODO.md`](TODO.md#phase-14--built-in-wsus-endpoint-about-34-weeks-after-phase-7).

### Phase 15 — Network boot installs and recovery (about 3 weeks; after phase 5)

Install Windows and Linux over the network with the agent, the device's accounts and its apps, and bring a known device back to its last known state (PLAN.md, Network boot installs and recovery).


**Done when:** on the isolated lab network, an empty Rocky VM and an empty Windows 11 VM PXE-boot, are paired from the console and come up enrolled with their accounts and catalog app; a registered Ubuntu VM installs with nobody at the keyboard; an enrolled VM whose disk was wiped boots, is reinstalled after an admin arms it and is compliant again under the same name and group; an unarmed known device boots its local disk.

Progress: 8 of 9 work items done; see [`TODO.md`](TODO.md#phase-15--network-boot-installs-and-recovery-about-3-weeks-after-phase-5).

### Phase 16 — Remote assistance (about 6–9 weeks; after phase 7 desktop UIs, Android part after phase 4)

Users ask IT for help from the tray; admins see or control the desktop from the console through Apache Guacamole (PLAN.md, Remote assistance (Apache Guacamole)). D1, D5 and the mesh decided by the owner (1 Dec 2026); D2–D4 and D6 as recommended unless the owner says otherwise. Needs contract §22 approved first; security review (tunnel, one-time accounts, SSH CA, recordings, mesh credentials).


**Done when:** see "Remote assistance (Apache Guacamole)" → Delivery.

Progress: 0 of 8 work items done; see [`TODO.md`](TODO.md#phase-16--remote-assistance-about-69-weeks-after-phase-7-desktop-uis-android-part-after-phase-4).

### Phase 17 — Rust engines for remote assistance and the mesh (about 8–12 weeks; after phase 16)

Replace the C `guacd` and the Go Headscale with Rust services inside the MDM (PLAN.md, "Rust instead of `guacd`" and "Rust instead of Headscale"). Security review: both are network-facing parsers.


**Done when:** a Windows 11 VM (attended, through a UAC prompt) and a Linux VM (VNC and SSH) are helped over the Rust engine with recordings playing back; Tailscale clients on Windows, Linux and the emulator join `mdm-mesh`, reach each other directly and through the Rust relay, and the mesh route works; no `guacd` in the image.

Progress: 5 of 11 work items done; see [`TODO.md`](TODO.md#phase-17--rust-engines-for-remote-assistance-and-the-mesh-about-812-weeks-after-phase-16).

### Phase 18 — FreeBSD agent (about 3–4 weeks; after phase 5)

FreeBSD servers and appliances managed like Linux machines with the same Rust agent: `freebsd` platform, one-line install, rc.d service, `pkg` packages, settings for sysctl, rc.conf, pf, packages and updates, inventory, console and guides (docs/design/freebsd-agent.md). Asked for by the owner (4 Dec 2026, work started 5 Dec 2026). Security path: enrollment script and a new package kind.


**Done when:** a FreeBSD 14 VM in VMware enrolls by the one-liner, applies every FreeBSD setting with drift put back and undo on drop, installs a package from the content store, escrows a rotated root password, reports its inventory and compliance, and unenrolls removing the agent; an older agent and server are unaffected.

Progress: 10 of 11 work items done; see [`TODO.md`](TODO.md#phase-18--freebsd-agent-about-34-weeks-after-phase-5).

## Working rules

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
| Server | The `mdm` image with PostgreSQL in containers (Podman machine), or in the Linux VM `mdm-labhost` where lab VMs must reach it directly (network boot); never as programs on the Windows host (owner, 8 Dec 2026) | `server/deploy/lab.sh` per branch, the shared lab server on 8080, API test suite |
| Offline network | VMware host-only network with no internet; the emulator reaches the server through host port forwarding | Scripts switch the host firewall to simulate offline and flaky links |
| 802.1X | FreeRADIUS container and `eapol_test` in a Linux VM | Checks EAP-TLS and PEAP sign-in without a radio |
| Linux desktops | VMware: GNOME, KDE Plasma and Xfce VMs | UI automation through the accessibility bus; screenshots compared per desktop |
| USB, location, clocks | VMware USB passthrough of test sticks; emulator GPS simulation; VM and emulator clock changes | Scripts attach and detach USB devices, replay GPS tracks and move clocks past certificate expiry |
| Cluster and file shares | Three server VMs plus a witness; a Samba/NFS file server VM for user profile shares | Fault injection by stopping VMs and cutting virtual networks |

The lab runs on one PC shared by several threads: lab VMs in `E:\VirtualMachines\mydm-lab`, up to two VMs, or the emulator, or one heavy build at a time, one Podman machine for every container. How to set it up and the rules: [`docs/LAB-SETUP.md`](docs/LAB-SETUP.md) and `AGENTS.md` §5.

**What the emulator and VMs can't prove** (checked on real hardware in the Android pilot and phase 8):

- Real Wi-Fi joining a WPA-Enterprise network: the emulator only has a simulated network, and VMs only see wired networking.
- Phone-maker differences (for example Samsung and rugged devices), battery-saving effects on MQTT and shutdown broadcasts.
- Scanning a printed QR code with a real camera.
- A physical TPM, BitLocker and Secure Boot on real firmware.
- Real GPS, power-button behaviour and last-gasp reports on low battery.
- USB control with real phones, keyboards and storage plugged into physical ports.
- eBPF on the physical kernels you deploy.
- Speed on low-end phones.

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
