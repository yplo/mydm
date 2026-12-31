# MyDM features

What MyDM does today: everything below is built and on `main`. What is planned, and in which order, is in [`TODO.md`](TODO.md) and [`PLAN.md`](PLAN.md); how each part works is in [`docs/design/`](docs/design/README.md); how to use it is in the [user guides](README.md#user-guides).

<!-- toc:begin -->
**Contents**

- [At a glance](#at-a-glance)
- [Supported platforms](#supported-platforms)
- [Server and platform](#server-and-platform)
  - [One container server](#one-container-server)
  - [Updates from the console](#updates-from-the-console)
  - [Branch sites and edges](#branch-sites-and-edges)
  - [Versioned APIs](#versioned-apis)
  - [MQTT push](#mqtt-push)
  - [Languages](#languages)
- [Enrollment and provisioning](#enrollment-and-provisioning)
  - [One-line install for Windows and Linux](#one-line-install-for-windows-and-linux)
  - [Android enrollment](#android-enrollment)
  - [Agent self-update](#agent-self-update)
  - [Older Windows versions](#older-windows-versions)
  - [Waiting devices](#waiting-devices)
  - [Unenroll keeping the hardening](#unenroll-keeping-the-hardening)
  - [Removal requests](#removal-requests)
  - [Sign in with a MyDM account](#sign-in-with-a-mydm-account)
  - [Linux sign-in with directory accounts](#linux-sign-in-with-directory-accounts)
  - [Kiosks](#kiosks)
- [Network boot](#network-boot)
  - [Network boot installs](#network-boot-installs)
  - [Reinstall and recovery](#reinstall-and-recovery)
  - [Device names](#device-names)
  - [Replace device](#replace-device)
  - [Boot menu with IPv4 and IPv6](#boot-menu-with-ipv4-and-ipv6)
- [Policies and hardening](#policies-and-hardening)
  - [Policies and groups](#policies-and-groups)
  - [Windows and Linux settings](#windows-and-linux-settings)
  - [Network drives and shortcuts](#network-drives-and-shortcuts)
  - [Android settings and commands](#android-settings-and-commands)
  - [Setting types by platform](#setting-types-by-platform)
  - [Policy templates](#policy-templates)
  - [CIS hardening templates](#cis-hardening-templates)
  - [Administrative Templates](#administrative-templates)
  - [Compare and merge policies](#compare-and-merge-policies)
  - [Effective policy](#effective-policy)
  - [Policy drafts](#policy-drafts)
  - [Stacked policies](#stacked-policies)
  - [Untrusted device template](#untrusted-device-template)
  - [Network troubleshooter](#network-troubleshooter)
  - [Install plans](#install-plans)
  - [Readiness report](#readiness-report)
  - [Automatic setup](#automatic-setup)
  - [Virtual machines](#virtual-machines)
  - [Branding images](#branding-images)
  - [Icon styles](#icon-styles)
- [Apps and updates](#apps-and-updates)
  - [App store and install progress](#app-store-and-install-progress)
  - [Remove installed apps](#remove-installed-apps)
  - [Desktop applications](#desktop-applications)
  - [Web apps](#web-apps)
  - [Upstream app updates](#upstream-app-updates)
  - [Application templates](#application-templates)
  - [Container hosts and GitLab runners](#container-hosts-and-gitlab-runners)
  - [Package browser](#package-browser)
  - [F-Droid and Google Play apps](#f-droid-and-google-play-apps)
  - [Windows updates from the offline catalog](#windows-updates-from-the-offline-catalog)
  - [Built-in WSUS endpoint](#built-in-wsus-endpoint)
  - [Driver updates](#driver-updates)
  - [Business hours and update timing](#business-hours-and-update-timing)
  - [Ask before updates and restarts](#ask-before-updates-and-restarts)
  - [Apps in a policy](#apps-in-a-policy)
  - [Restarts for App Store installs](#restarts-for-app-store-installs)
  - [Roaming, metered networks and pauses](#roaming-metered-networks-and-pauses)
  - [Nightly cleanup](#nightly-cleanup)
  - [Storage budget](#storage-budget)
- [Security](#security)
  - [Signing and key rotation](#signing-and-key-rotation)
  - [Certificates and mutual TLS](#certificates-and-mutual-tls)
  - [Code signing](#code-signing)
  - [Wrong device clocks](#wrong-device-clocks)
  - [Time service](#time-service)
  - [Devices out of contact](#devices-out-of-contact)
  - [Credential vault](#credential-vault)
  - [Remote password reset](#remote-password-reset)
  - [BitLocker recovery keys](#bitlocker-recovery-keys)
  - [Disk encryption and startup PIN](#disk-encryption-and-startup-pin)
  - [Offline codes and break-glass codes](#offline-codes-and-break-glass-codes)
  - [Settings sync](#settings-sync)
  - [Temporary admin rights](#temporary-admin-rights)
  - [App allow and block lists](#app-allow-and-block-lists)
  - [USB device control](#usb-device-control)
  - [Listening ports](#listening-ports)
  - [Ransomware protection](#ransomware-protection)
  - [Windows service hardening](#windows-service-hardening)
  - [Access control and sign-in](#access-control-and-sign-in)
  - [Single sign-on for web apps](#single-sign-on-for-web-apps)
  - [Silent sign-in to web apps on managed devices](#silent-sign-in-to-web-apps-on-managed-devices)
  - [Quiet to strangers and bans](#quiet-to-strangers-and-bans)
  - [Audit log](#audit-log)
  - [Log forwarding](#log-forwarding)
- [Inventory and compliance](#inventory-and-compliance)
  - [Device inventory](#device-inventory)
  - [Security tools inventory](#security-tools-inventory)
  - [Container inventory](#container-inventory)
  - [Games inventory](#games-inventory)
  - [Compliance profiles](#compliance-profiles)
- [Admin tools](#admin-tools)
  - [Admin command line](#admin-command-line)
  - [Web console](#web-console)
  - [Scripts and commands](#scripts-and-commands)
  - [Settings page](#settings-page)
  - [System status page](#system-status-page)
  - [Device users](#device-users)
  - [Desktop tray app](#desktop-tray-app)
<!-- toc:end -->

## At a glance

Each name links to its description below.

| Area | Features |
| --- | --- |
| [Server and platform](#server-and-platform) | [One container server](#one-container-server) · [Updates from the console](#updates-from-the-console) · [Branch sites and edges](#branch-sites-and-edges) · [Versioned APIs](#versioned-apis) · [MQTT push](#mqtt-push) · [Languages](#languages) |
| [Enrollment and provisioning](#enrollment-and-provisioning) | [One-line install for Windows and Linux](#one-line-install-for-windows-and-linux) · [Android enrollment](#android-enrollment) · [Removal requests](#removal-requests) · [Waiting devices](#waiting-devices) · [Agent self-update](#agent-self-update) · [Older Windows versions](#older-windows-versions) · [Unenroll keeping the hardening](#unenroll-keeping-the-hardening) · [Sign in with a MyDM account](#sign-in-with-a-mydm-account) · [Linux sign-in with directory accounts](#linux-sign-in-with-directory-accounts) · [Kiosks](#kiosks) |
| [Network boot](#network-boot) | [Network boot installs](#network-boot-installs) · [Reinstall and recovery](#reinstall-and-recovery) · [Device names](#device-names) · [Replace device](#replace-device) · [Boot menu with IPv4 and IPv6](#boot-menu-with-ipv4-and-ipv6) |
| [Policies and hardening](#policies-and-hardening) | [Policies and groups](#policies-and-groups) · [Windows and Linux settings](#windows-and-linux-settings) · [Network drives and shortcuts](#network-drives-and-shortcuts) · [Android settings and commands](#android-settings-and-commands) · [Setting types by platform](#setting-types-by-platform) · [Policy templates](#policy-templates) · [CIS hardening templates](#cis-hardening-templates) · [Administrative Templates](#administrative-templates) · [Compare and merge policies](#compare-and-merge-policies) · [Effective policy](#effective-policy) · [Policy drafts](#policy-drafts) · [Stacked policies](#stacked-policies) · [Untrusted device template](#untrusted-device-template) · [Network troubleshooter](#network-troubleshooter) · [Install plans](#install-plans) · [Readiness report](#readiness-report) · [Automatic setup](#automatic-setup) · [Virtual machines](#virtual-machines) · [Branding images](#branding-images) · [Icon styles](#icon-styles) |
| [Apps and updates](#apps-and-updates) | [App store and install progress](#app-store-and-install-progress) · [Remove installed apps](#remove-installed-apps) · [Desktop applications](#desktop-applications) · [Upstream app updates](#upstream-app-updates) · [Application templates](#application-templates) · [Package browser](#package-browser) · [F-Droid and Google Play apps](#f-droid-and-google-play-apps) · [Windows updates from the offline catalog](#windows-updates-from-the-offline-catalog) · [Built-in WSUS endpoint](#built-in-wsus-endpoint) · [Driver updates](#driver-updates) · [Business hours and update timing](#business-hours-and-update-timing) · [Ask before updates and restarts](#ask-before-updates-and-restarts) · [Roaming, metered networks and pauses](#roaming-metered-networks-and-pauses) · [Nightly cleanup](#nightly-cleanup) · [Storage budget](#storage-budget) |
| [Security](#security) | [Signing and key rotation](#signing-and-key-rotation) · [Certificates and mutual TLS](#certificates-and-mutual-tls) · [Wrong device clocks](#wrong-device-clocks) · [Time service](#time-service) · [Devices out of contact](#devices-out-of-contact) · [Credential vault](#credential-vault) · [Remote password reset](#remote-password-reset) · [BitLocker recovery keys](#bitlocker-recovery-keys) · [Disk encryption and startup PIN](#disk-encryption-and-startup-pin) · [Offline codes and break-glass codes](#offline-codes-and-break-glass-codes) · [Settings sync](#settings-sync) · [Temporary admin rights](#temporary-admin-rights) · [App allow and block lists](#app-allow-and-block-lists) · [USB device control](#usb-device-control) · [Ransomware protection](#ransomware-protection) · [Windows service hardening](#windows-service-hardening) · [Access control and sign-in](#access-control-and-sign-in) · [Audit log](#audit-log) · [Quiet to strangers and bans](#quiet-to-strangers-and-bans) · [Log forwarding](#log-forwarding) |
| [Inventory and compliance](#inventory-and-compliance) | [Device inventory](#device-inventory) · [Security tools inventory](#security-tools-inventory) · [Container inventory](#container-inventory) · [Games inventory](#games-inventory) · [Compliance profiles](#compliance-profiles) |
| [Admin tools](#admin-tools) | [Web console](#web-console) · [Admin command line](#admin-command-line) · [Scripts and commands](#scripts-and-commands) · [Settings page](#settings-page) · [System status page](#system-status-page) · [Device users](#device-users) · [Desktop tray app](#desktop-tray-app) |

## Supported platforms

| Platform | Status | Agent |
| --- | --- | --- |
| Windows 10 and 11, Windows Server (lab-tested on 2022 and 2025) | Supported | Rust agent (MSI), tray, WinUI 3 App Store |
| Linux: Debian, Ubuntu, RHEL family, Fedora, openSUSE, Alpine, Yocto Project images | Supported | Rust agent (.deb, .rpm, static), tray |
| Android 8 and later | Supported | Java agent (device owner; AMAPI mode planned) |
| FreeBSD 14 and later | Lab-tested, no CI build yet ([guide](docs/FREEBSD.md), [design](docs/design/freebsd-agent.md)) | Rust agent built for FreeBSD: pkg, rc.d, pf, sysctl |
| ChromeOS (managed Chromebooks) | Planned ([design](docs/design/chromeos.md)) | The Android agent in ChromeOS's Android environment, plus Chrome policies through a policy export |

## Server and platform

### One container server

One container (`mdm-supervisor` running the API, device API, MQTT broker and console) plus PostgreSQL 17; Rust throughout, no Windows needed on the server. Tenants and device groups are built in from the start. A new installation starts with every public app feed preset already added, and demo mode (`MDM_DEMO=1`) adds a `demo` / `demo` console account, made-up device users, company name and IT helpdesk for the organization's region (from the first admin's browser, or `MDM_REGION`), a group per platform, sample App Store apps, ready kiosk groups, the Windows clean-up policies and network boot install profiles for trying MyDM out ([README, First start](README.md#first-start)).

<!-- os:one-container-server:begin -->
Runs on the server: works the same for devices of every operating system.

**Guide:** [The first start of a server](docs/FIRST-RUN.md)
<!-- os:one-container-server:end -->

### Updates from the console

The server's container image is approved in the console, or updated automatically, by a host updater that backs up the database, pulls the image by digest and rolls back on failure. Windows and Linux agents roll out automatically (delay, spread over days, per group, pinned versions) or with **Update now**; agent packages for any architecture are downloaded from the publisher's signed list only when first needed, or bundled in the `-agents` image for offline sites.

<!-- os:updates-from-the-console:begin -->
Runs on the server: works the same for devices of every operating system.

**Guide:** [Agent and server updates](docs/UPDATES.md)

![Updates from the console](docs/images/console-updates.png)
<!-- os:updates-from-the-console:end -->

### Branch sites and edges

Content caches for branch offices: an edge is the same image started with `MDM_ROLE=edge` on the branch network. It joins with a one-time token, downloads ahead of time what its site's devices need (apps, Windows updates, drivers, agent packages) within a cache limit, and keeps serving while the link to the server is down. Devices of the site's groups download from it first and from the server when it doesn't answer; every file is still checked against the signed policy. An edge that serves bad files to several devices is revoked by itself. Managed on the **Sites** page; design [network edge and staging sites](docs/design/network-edge-and-staging-sites.md).

<!-- os:branch-sites-and-edges:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**Guide:** [Branch sites and edges](docs/BRANCH-SITES.md) · **Setting types:** `mdm.content_sources@1`

![Branch sites and edges](docs/images/console-sites.png)
<!-- os:branch-sites-and-edges:end -->

### Versioned APIs

Versioned, backward-compatible APIs (`/api/v1`, `/device/v1`, `type@major` settings), so older agents keep working with newer servers. A new feature never makes an older agent fail or turn non-compliant: data it doesn't send counts as "not reported". The admin API describes itself as OpenAPI 3.1 at `/api/v1/openapi.json`, with request and answer types, cut down to what the caller may use, and the console shows it as a searchable page ([guide](docs/WEB-ADMIN.md#api-documentation)).

<!-- os:versioned-apis:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
<!-- os:versioned-apis:end -->

### MQTT push

MQTT push nudges devices in about 1.6 s; devices also poll, and every command waits in an outbox, so a lost message is never a lost command.

<!-- os:mqtt-push:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
<!-- os:mqtt-push:end -->

### Languages

The console, the Android agent and the Windows/Linux tray in US, UK and Singapore English, Simplified and Traditional Chinese, Japanese, Korean, Malay, Indonesian and German, following the system language, with a language picker for each person.

<!-- os:languages:begin -->
Runs on the server: works the same for devices of every operating system.
<!-- os:languages:end -->

## Enrollment and provisioning

### One-line install for Windows and Linux

One-line, hash-checked install and enrollment (PowerShell and POSIX sh) with a signed MSI, .deb, .rpm or static binary. The enrollment token never goes in a URL. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md#enrolling-one-line-install).

<!-- os:one-line-install-for-windows-and-linux:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | — |

**Guide:** [Windows and Linux devices](docs/WINDOWS-LINUX.md)

![One-line install for Windows and Linux](docs/images/console-enroll-oneliner.png)
<!-- os:one-line-install-for-windows-and-linux:end -->

### Android enrollment

Enrollment of the Android agent (Java, offline flavour without Google libraries) as a fully managed phone or a company-owned phone with a work profile by QR code on a factory-reset phone (adb in the lab), or as a personal phone with a work profile from a link or QR code the person opens (BYOD). Personal phones never send personal apps, location, serial number, IMEI or networks, and can't be wiped: only their work profile is removed. Guide: [Enrolling Android devices](docs/ANDROID-ENROLLMENT.md).

Location and lost mode on Android: fully managed phones report where they are on a schedule, after moving, after a network change, at shutdown and on a nearly empty battery, with the Wi-Fi networks they see mapped to your sites; reports wait on the phone while it is offline. Lost mode shows your message and phone number on a locked screen that survives restarts, hides the power menu, blocks safe boot and airplane mode, reports every 2 minutes, and can wipe the phone after a set time; an offline code ends it. Guide: [Location and lost mode](docs/ANDROID-MANAGEMENT.md#location-and-lost-mode).

<!-- os:android-enrollment:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| — | — | — | — | — | — | — | — | ✓ |

**Guide:** [Enrolling Android devices](docs/ANDROID-ENROLLMENT.md)

![Android enrollment](docs/images/console-enroll-qr.png)
<!-- os:android-enrollment:end -->

### Agent self-update

Signed self-update of the Windows and Linux agent with automatic rollback when the new version doesn't sync; releases can be limited to the OS versions they support, so older systems stay on their last agent.

<!-- os:agent-self-update:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ |

**Guide:** [Agent and server updates](docs/UPDATES.md)
<!-- os:agent-self-update:end -->

### Older Windows versions

A separate build of the Windows agent and tray for Windows 7 SP1, 8 and 8.1 (Rust's Windows 7 targets; package keys `msi-win7_x86_64` and `msi-win7_i686`), picked by the one-line install. Settings that need Windows 10 are reported unsupported, never failed; agents list the setting types they can run, so the policy editor warns about settings some devices can't run and hides those none can. Guide: [Older Windows versions](docs/WINDOWS-LINUX.md#older-windows-versions).

<!-- os:older-windows-versions:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| — | ✓ | — | — | — | — | — | — | — |

**Guide:** [Windows and Linux devices](docs/WINDOWS-LINUX.md)

![Older Windows versions](docs/images/windows-7-store.png)
<!-- os:older-windows-versions:end -->

### Waiting devices

Prepare a device before it is handed out: name, group, user and Android mode. A short one-time pairing code, which any agent accepts in place of an enrollment token, hands them to the device that enrolls with it. Demo mode adds three for an emulator and two VMs. Guide: [Waiting devices](docs/WEB-ADMIN.md#waiting-devices).

<!-- os:waiting-devices:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md)
<!-- os:waiting-devices:end -->

### Unenroll keeping the hardening

Harden a machine through the MDM, unenroll it to run offline and keep the hardening, then undo it later with `mydm-agent restore-settings`; the default unenroll still removes every setting.

<!-- os:unenroll-keeping-the-hardening:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — |
<!-- os:unenroll-keeping-the-hardening:end -->

### Removal requests

People ask on their device to take it out of management, where a policy allows it: from the tray menu, the Android status screen or `mydm-agent request-removal`. An admin approves or declines in the console; requests from personal phones can be approved automatically. After an approval the device gives notice before it leaves. Guide: [Removal requests](docs/WEB-ADMIN.md#removal-requests).

<!-- os:removal-requests:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ✓ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md) · **Setting types:** `mdm.removal_request@1`
<!-- os:removal-requests:end -->

### Sign in with a MyDM account

A newly enrolled Windows, Linux or Android device shows a hardened sign-in (the Windows sign-in screen, the Linux greeter, an Android lock-task screen) until the first person signs in with their MyDM username and password. The device then installs every app and applies all hardening before it creates their account and lets them in. Device users get one-time passwords in the console. Awaiting lab runs on VMs and the emulator.

On Windows the tile can also take the organisation's own account (`work_account`): it shows a QR code and a short code, the person approves on their phone at the identity provider through MyDM's sign-in broker, then chooses the PC's password. Guide: [Signing in with the organisation's account](docs/WINDOWS-LINUX.md#signing-in-with-the-organisations-account-qr-code).

<!-- os:sign-in-with-a-mydm-account:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | ✓ | — | — | — | ✓ |

**Setting types:** `desktop.user_signin@1`, `android.user_signin@1`

![Sign in with a MyDM account](docs/images/windows-11-signin-tile.png)
<!-- os:sign-in-with-a-mydm-account:end -->

### Linux sign-in with directory accounts

People sign in to Linux with their Microsoft Entra ID or OpenID Connect (Keycloak and others) account through a maintained client MyDM installs and sets up: Himmelblau (recommended), authd on Ubuntu, or SSSD's idp provider. NSS and PAM are switched with the distribution's own tool, admin groups get sudo rights, SSH and unlisted sign-in screens keep directory accounts out, and dropping the setting undoes it all. The inventory lists local and directory accounts and the client that made them. Guide: [LINUX-DIRECTORY-SIGNIN.md](docs/LINUX-DIRECTORY-SIGNIN.md). Signed in end to end against Keycloak in the lab; not yet run against Entra ID.

<!-- os:linux-sign-in-with-directory-accounts:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| — | — | ✓ | ✓ | ✓ | — | — | — | — |

**Guide:** [Linux sign-in with directory accounts](docs/LINUX-DIRECTORY-SIGNIN.md) · **Setting types:** `linux.directory_signin@1`
<!-- os:linux-sign-in-with-directory-accounts:end -->

### Kiosks

`windows.kiosk@1` (Assigned Access, one app or several, Windows' own automatic sign-in) and `linux.kiosk@1` (one app in a cage session, automatic sign-in), apps set in the profile; templates for hardened and unattended kiosks on Windows, Linux and Android; `pause_kiosk` pauses one from the console. Guide: [Kiosks](docs/KIOSK.md).

<!-- os:kiosks:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ◐ | — | ◐ | ◐ | ◐ | ◐ | ◐ | — | ✓ |

**Guide:** [Kiosks](docs/KIOSK.md) · **Setting types:** `windows.kiosk@1`, `linux.kiosk@1`, `android.kiosk@1`, `android.kiosk_home@1`

![Kiosks](docs/images/windows-11-kiosk-edge.png)
<!-- os:kiosks:end -->

## Network boot

Walkthrough with screenshots: [Installing and recovering PCs from the network](docs/NETBOOT.md).

<p>
<img src="docs/images/netboot-menu-new.png" alt="MyDM boot menu on a new machine" width="32%">
<img src="docs/images/netboot-pairing.png" alt="Pairing number on the machine" width="32%">
<img src="docs/images/netboot-install-start.png" alt="Boot profile and OS shown before the install" width="32%">
</p>
<p>
<img src="docs/images/console-netboot-waiting.png" alt="Approving a waiting machine in the console" width="49%">
<img src="docs/images/netboot-installs-recovered.png" alt="Installs: a new install and a reinstall, both compliant" width="49%">
</p>

### Network boot installs

PXE boot through netboot.xyz into unattended installs: Ubuntu autoinstall, Windows 10/11 through WinPE, Rocky/Alma/RHEL kickstart, and Bazzite and other bootc container images (Fedora netinstall ISO, kickstart `ostreecontainer`, signature-checked updates afterwards). Unknown machines pair from the console, take an enrollment code or get a boot profile assigned from the hardware list (several at once), and enroll at the end of the install. Tested on Ubuntu 24.04 and Windows 11 VMs. The router names the boot loader, or MyDM tells each machine the right one for its firmware itself (proxyDHCP, optional, not tried on a real network yet).

<!-- os:network-boot-installs:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | — | — | — | — | — |

**Guide:** [Installing and recovering PCs from the network](docs/NETBOOT.md)

![Network boot installs](docs/images/console-netboot-profiles.png)
<!-- os:network-boot-installs:end -->

### Reinstall and recovery

Known devices reinstall back to their group, name, apps and accounts (same OS family); the old device record is retired. On UEFI computers the agent restarts the PC into the network install by itself, once, without changing its boot order.

<!-- os:reinstall-and-recovery:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | — | — | — | — | — |

**Guide:** [Installing and recovering PCs from the network](docs/NETBOOT.md)

![Reinstall and recovery](docs/images/console-netboot-reinstall-armed.png)
<!-- os:reinstall-and-recovery:end -->

### Device names

Give a device a name of your own that shows everywhere in MyDM and stays when the device reports in. On Windows, Linux and FreeBSD the computer's own host name can change with it. New devices are named by themselves, by user and model or another template; policies set it per device group. Guide: [Rename a device](docs/WEB-ADMIN.md#rename-a-device), [Name devices by themselves](docs/WEB-ADMIN.md#name-devices-by-themselves).

<!-- os:device-names:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md) · **Setting types:** `mdm.device_naming@1`
<!-- os:device-names:end -->

### Replace device

New hardware takes over a device's group, user and management mode, by a one-use QR code or command or by its serial number; the old device is wiped when the new one enrolls, at once, after an overlap, or retired without a wipe. [Guide](docs/REPLACE-AND-RESET.md), which also says how to reset an old PC. Windows 10 and 11 reset themselves and Linux computers that start with GRUB reinstall themselves from a boot profile, after an admin typed the device's name; others are only retired, with the reason shown.

<!-- os:replace-device:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | ✓ |

**Guide:** [Replacing and resetting devices](docs/REPLACE-AND-RESET.md)
<!-- os:replace-device:end -->

### Boot menu with IPv4 and IPv6

The boot menu has numbered choices and shows the machine's IPv4 and IPv6 configuration, also shown on the console's machine cards; IPv6 clients get IPv6 URLs (`MDM_NETBOOT_URL6`).

<!-- os:boot-menu-with-ipv4-and-ipv6:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | — | — | — | — | — |

**Guide:** [Installing and recovering PCs from the network](docs/NETBOOT.md)

![Boot menu with IPv4 and IPv6](docs/images/netboot-menu-network.png)
<!-- os:boot-menu-with-ipv4-and-ipv6:end -->

## Policies and hardening

### Policies and groups

Policies with forms generated from the setting JSON Schemas, published as immutable signed versions; device groups with signed manifests and one-click rollback.

Every installation comes with a built-in default policy per platform (Windows, Linux, Android, FreeBSD) that only keeps the MyDM agent loaded and running (on Windows with the agent watchdog), on a default group that devices enrolled without a group join. Admins edit and extend them; they can't be deleted ([guide](docs/WEB-ADMIN.md#built-in-default-policies)).

**On every device group**: a policy can go to every device group at once, also to groups made later and devices without a group, with exceptions ([guide](docs/WEB-ADMIN.md#a-policy-on-every-device-group)).

<!-- os:policies-and-groups:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md)

![Policies and groups](docs/images/console-policies.png)
<!-- os:policies-and-groups:end -->

### Windows and Linux settings

Password and screen lock rules, firewall (Windows Defender Firewall, nftables), trusted CA certificates, time servers and time zone, Wi-Fi and wired 802.1X, sysctl, registry, local group policy (native Registry.pol writer), Windows security policy, removing preinstalled Windows apps and taskbar pins. The agent keeps enforcing its held policy offline. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md).

<!-- os:windows-and-linux-settings:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | — |

**Guide:** [Windows and Linux devices](docs/WINDOWS-LINUX.md) · **Setting types:** `desktop.password@1`, `desktop.screen_lock@1`, `desktop.firewall@1`, `windows.registry@1`, `linux.sysctl@1`

![Windows and Linux settings](docs/images/console-policy.png)
<!-- os:windows-and-linux-settings:end -->

### Network drives and shortcuts

Shared folders connected to drive letters for everyone who signs in to a Windows PC, with the person's own sign-in and no stored password; shortcuts to programs, files, shares and web addresses on everyone's desktop and in the Start menu. Drives and shortcuts people made themselves are never touched. Guide: [Network drives and shortcuts](docs/WINDOWS-LINUX.md#network-drives-and-shortcuts).

<!-- os:network-drives-and-shortcuts:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | — | — | — | — | — | — | — |

**Guide:** [Windows and Linux devices](docs/WINDOWS-LINUX.md) · **Setting types:** `windows.mapped_drives@1`, `windows.shortcuts@1`
<!-- os:network-drives-and-shortcuts:end -->

### Android settings and commands

Passcode, screen lock, restrictions, system updates, Wi-Fi (also company Wi-Fi with a certificate MyDM issues to each phone), time zone, CA certificates, kiosk mode and silent app installs, scoped to the work profile or the personal side on work-profile phones, plus work profile rules (copy and paste, sharing, contacts); lock, reboot, message, wipe and remove work profile commands; offline unlock codes that work without a network; compliance reports. Guide: [Managing Android devices](docs/ANDROID-MANAGEMENT.md).

<!-- os:android-settings-and-commands:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| — | — | — | — | — | — | — | — | ✓ |

**Guide:** [Managing Android devices](docs/ANDROID-MANAGEMENT.md) · **Setting types:** `android.password@1`, `android.screen_lock@1`, `android.restrictions@1`, `android.usb@1`

![Android settings and commands](docs/images/android-status.png)
<!-- os:android-settings-and-commands:end -->

### Setting types by platform

Every setting a policy can carry and the operating systems that carry it out, with notes per type: [Setting types by platform](SETTING-TYPES.md).

### Policy templates

Ready-made policies: Windows debloat (remove preinstalled apps, OneDrive/Office/Copilot, telemetry, tips and ads, standard taskbar pins) Windows, Linux and FreeBSD compliance baselines, and basic hardening, a pf firewall and automatic updates for FreeBSD.

<!-- os:policy-templates:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ◐ | ✓ | ✓ | ◐ | ◐ | ◐ | ✓ | ✓ |

![Policy templates](docs/images/console-kiosk-templates.png)
<!-- os:policy-templates:end -->

### CIS hardening templates

CIS-aligned hardening templates at Level 1 and Level 2 for Windows 11, Windows Server, Ubuntu 24.04 and 26.04, Rocky Linux 9 and 10, the RHEL 9 family, FreeBSD 14 and Android: settings enforce what MyDM can change, and a compliance profile tests every recommendation by its CIS number. Microsoft's security baselines too: ready-made templates for Windows 11 and Windows Server 2025 (member server, domain controller), import of any Security Compliance Toolkit release, and compliance by framework (Microsoft, CIS, PCI DSS, NIST, DISA STIG) with an export for auditors. Templates for NIST SP 800-53 Rev. 5 and PCI DSS 4.0 for Windows 11, Windows Server, Ubuntu 24.04, the RHEL 9 family, FreeBSD 14 and Android, every rule naming the controls it serves. DISA STIG templates for Windows 11 and the RHEL 9 and RHEL 10 families (also Rocky Linux), every rule with its STIG ID. Guide: [CIS hardening templates](docs/CIS-HARDENING.md).

<!-- os:cis-hardening-templates:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | — | — | — | ✓ | ✓ |

**Guide:** [CIS hardening templates](docs/CIS-HARDENING.md)

![CIS hardening templates](docs/images/console-cis-templates.png)
<!-- os:cis-hardening-templates:end -->

### Administrative Templates

Administrative Templates (ADMX) import and an editor that browses them like the Group Policy editor; Windows update deferral.

<!-- os:administrative-templates:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | — | — | — | — | — | — | — |

**Setting types:** `windows.admin_templates@1`

![Administrative Templates](docs/images/console-admx-templates.png)
<!-- os:administrative-templates:end -->

### Compare and merge policies

Two policies, policy versions or templates (for example a CIS template and your own baseline) side by side; take each setting from the left or right, let the stricter value win field by field, or leave it out, and save the result as a new policy or a new version. Settings, comparisons and merge results export to Excel or CSV for review, with CIS control IDs.

<!-- os:compare-and-merge-policies:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

![Compare and merge policies](docs/images/console-policy-merge.png)
<!-- os:compare-and-merge-policies:end -->

### Effective policy

When several policies are assigned to a group, the **Effective policy** tab on the group and on each device shows the merged result the devices apply: every setting with its value, the policy and policy version it comes from and its priority, and the values of the other policies it overrode with the reason each lost (lower priority, or the tie-break on equal priority). Per platform on a group; on a device, with whether the device already holds that merged policy and the state it reported for each setting. Exports to Excel or CSV. ([guide](docs/WEB-ADMIN.md#effective-policy))

<!-- os:effective-policy:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md)

![Effective policy](docs/images/console-group-effective.png)
<!-- os:effective-policy:end -->

### Policy drafts

Policy changes can be saved as a draft that no device sees until it is published: Policy authors save drafts, an Owner or Admin publishes them as the next signed version. Drafts are checked when saved, autosaved by the editor, and refused at publish when another version came out in between ([guide](docs/WEB-ADMIN.md#drafts)).

<!-- os:policy-drafts:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md)
<!-- os:policy-drafts:end -->

### Stacked policies

A policy can be built on templates and other policies, with its own settings on top and exceptions that relax what the layers set: leave a setting out, change its fields, or take entries out of a list or add them, each with a reason kept in the policy and the audit log. The server resolves the stack into one ordinary signed policy, so agents need nothing new; compliance checks of what an exception relaxes are turned off in the result. A policy's **Dependencies** show what it is built from and what is built on it, and **Refresh dependent policies** brings them all up to date, as drafts or published ([guide](docs/STACKED-POLICIES.md)).

<!-- os:stacked-policies:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**Guide:** [Stacked policies and the untrusted device template](docs/STACKED-POLICIES.md)
<!-- os:stacked-policies:end -->

### Untrusted device template

**Untrusted device (full hardening)**: one template for Windows, Linux, FreeBSD and Android with everything the CIS Level 2 benchmarks and the DISA STIGs ask for and compliance profiles that check it, in named areas (camera, Remote Desktop, user rights, each service by its name) so it can be relaxed step by step with exceptions as a device earns trust ([guide](docs/STACKED-POLICIES.md#the-untrusted-device-template)).

<!-- os:untrusted-device-template:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | — | — | — | ✓ | ✓ |

**Guide:** [Stacked policies and the untrusted device template](docs/STACKED-POLICIES.md)
<!-- os:untrusted-device-template:end -->

### Network troubleshooter

The built-in policy **MyDM connection**, on every device group at the highest priority, keeps the agent able to reach MyDM through any firewall other policies set: outbound only, only to MyDM's own addresses, resolved, pinned or both. When a device has lost MyDM anyway, its agent checks the network (link, gateway, names, route, proxy, TLS, captive portal, firewall) and relaxes MyDM's own network settings one area at a time until MyDM answers, each step optional and on by default, everything back after the next sync or two hours. **Troubleshoot connection…** in the tray, reports on the device page ([guide](docs/NETWORK-TROUBLESHOOTER.md)).

<!-- os:network-troubleshooter:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | ✓ | — | — | ✓ | — |

**Guide:** [Network troubleshooter and the MyDM connection](docs/NETWORK-TROUBLESHOOTER.md)
<!-- os:network-troubleshooter:end -->

### Install plans

With the setting `mdm.install_plan@1`, a device asks the server before it installs a new version of an app, a Windows update, a driver or the agent: the server checks each item against the policy the device holds, the current approvals, halted rollouts and rollout phases, and answers with a signed approval valid for a few hours. A version whose approval was revoked or whose rollout was halted after the policy went out is held and reported pending. `prefer` installs anyway while the server can't be reached; `require` waits for an approval. The device page shows the last plan and why items were held ([guide](docs/WEB-ADMIN.md#install-plans)).

<!-- os:install-plans:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ◐ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ✓ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md) · **Setting types:** `mdm.install_plan@1`
<!-- os:install-plans:end -->

### Readiness report

Before a policy is published, **Check readiness** in the policy editor shows, for each setting, how many of the devices it would reach can carry it out, how many lack something (a TPM, a Windows edition, an OS version, an agent that knows the setting) and what to do about it, with server gaps such as a missing vault key listed first. It works from what devices already report, asks no device and never holds a publish back; devices that don't report a fact are counted apart, never as blocked. A device's Effective policy tab lists what keeps it from its settings. Setting schemas declare what they need in `x-requires` ([guide](docs/WEB-ADMIN.md#readiness)).

<!-- os:readiness-report:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md)
<!-- os:readiness-report:end -->

### Automatic setup

When a Linux device lacks a package that a setting needs (nftables for the firewall, tpm2-tools and systemd-cryptsetup for unlocking an encrypted drive with the TPM), `mdm.device_setup@1` lets the agent install it: after an admin's approval or by itself within the allowed hours. By default it only reports the gap. The agent knows a fixed list of packages, and a policy can never name others; it removes what it installed once no setting needs it ([guide](docs/WEB-ADMIN.md#automatic-setup-of-what-settings-need)).

<!-- os:automatic-setup:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| — | — | ✓ | ✓ | ✓ | — | — | — | — |

**Guide:** [The web admin console](docs/WEB-ADMIN.md) · **Setting types:** `mdm.device_setup@1`
<!-- os:automatic-setup:end -->

### Virtual machines

MyDM sees whether a device is a physical computer, a virtual machine (Proxmox VE and other KVM hosts, VMware ESXi and Workstation, Hyper-V, VirtualBox) or a container (LXC, Docker), and installs the guest tools that fit: on Linux from the distribution's packages (QEMU guest agent, Open VM Tools, Hyper-V services, VirtualBox Guest Additions), on Windows as tracked apps that go to virtual machines of that host only. A serial console setting puts the boot menu, the start messages and a sign-in prompt on a serial port, for Proxmox VE's xterm.js console, and Linux network installs can use it from the start ([guide](docs/WINDOWS-LINUX.md#virtual-machines)).

<!-- os:virtual-machines:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | — | ◐ | — | — |

**Guide:** [Windows and Linux devices](docs/WINDOWS-LINUX.md), [Installing and recovering PCs from the network](docs/NETBOOT.md) · **Setting types:** `linux.vm_guest_tools@1`, `windows.vm_guest_app@1`, `desktop.serial_console@1`
<!-- os:virtual-machines:end -->

### Branding images

Your organization's wallpaper, lock screen, Windows screensaver, Windows "About" logo and a Linux boot logo (Plymouth), and the Android home and lock screen wallpaper, with users optionally kept from changing them. Upload an image, or create one in the console: a soft rolling-hills landscape in your colours with the organization's name in the middle, or a text logo, from eleven industry starting points (healthcare, education, finance, retail and more). The Windows boot logo (firmware) and the Android boot animation (system image) are out of an MDM's reach.

<!-- os:branding-images:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ◐ | ◐ | ◐ | ◐ | ◐ | — | ✓ |

**Setting types:** `desktop.branding@1`, `android.branding@1`

![Branding images](docs/images/windows-11-branding-desktop.png)
<!-- os:branding-images:end -->

### Icon styles

MyDM's own icons in six sets: modern iOS (flat squircles), iOS classic (glossy tiles), Windows 7 (glossy shapes in several colours and gradients, no box), Metro (flat square tiles), Windows 11 (soft Fluent shapes) and Material (tonal circles, as Android's themed icons), plus one set per Linux desktop: GNOME (Adwaita), KDE Plasma (Breeze), Xfce (Tango), Cinnamon (Mint-Y) and MATE (Menta), picked automatically from the desktop each person runs, a retro Windows 3.1 set (32 x 32 pixels in 16 colours), a hand-drawn Comic set, a Wacky set with a cartoon person acting the icons out and a Blocks set of blocks with the symbol built from little cubes. Each set ships as one icon package; an overview of every icon is in the style guide. An admin can also replace any icon with a picture of their own, or the whole set with an icon package of their own, for the groups a policy reaches. The App Store's category icons (apps, office, development, graphics, media, internet, communication, security, utilities, education, games, science, AI and machine learning, business, health, travel, shopping, weather, sports, books) and status and app icons (store, compliant, not compliant, warning, error, information, notification, message, settings, camera, payment, phone, password, calendar, maps, news, photo, support, contacts, calculator, notes, IoT, network, files, mail, user, admin, install, uninstall, delete, permission, request, admin elevation, update, music, share, microphone, clipboard, text, add, keyboard, mouse, USB, services, emoji, switch, lock, unlock) come in every set, and the Windows tray menu, the native Windows 7/8/8.1 store (a list on 7, an icon grid on 8 and 8.1, as each OS's own store) and the sign-in account pictures use them; an admin picks the set per device group with a preview in the console, and the automatic choice suits each device. Rules for every style and for adding icons: [Icon styles](docs/design/icon-styles.md). Drivers, firmware and Windows updates in the App Store show the icon of their category (graphics card, sound, network, printer, security update and so on).

<!-- os:icon-styles:begin -->
Runs on the server: works the same for devices of every operating system.
<!-- os:icon-styles:end -->

## Apps and updates

### App store and install progress

A full-screen company app store on every device (WinUI 3 on Windows, a web store from the tray on Linux, the agent app on Android), opened from **Open App Store** in the tray: every offered app, installed or not, with search, filters, categories and paging for thousands of apps; optionally unapproved apps from your feeds that people can request for an admin to approve. Install progress shows in each desktop's own notifications (Windows progress toast, KDE Plasma job view, GNOME, Xfce and Android notifications updated in place). Apps built for another processor (an x64-only package on an Arm64 Linux PC, an Arm APK on an x86 tablet) are left out of the store and never installed; the server reads each package's architecture when it publishes the policy. Guide with screenshots for every platform: [App store management](docs/APP-STORE.md#what-users-see). **History** lists what was installed, updated and removed on the device in the last year.

<!-- os:app-store-and-install-progress:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | — | ◐ | — | ◐ |

**Guide:** [App store management](docs/APP-STORE.md) · **Setting types:** `desktop.store_app@1`, `android.applications@1`

![App store and install progress](docs/images/windows-11-store.png)
<!-- os:app-store-and-install-progress:end -->

### Remove installed apps

**Remove via policy** at any installed app, in the list of installed apps and on a device's page, also for apps that aren't in your catalog: choose the policy, see which devices it reaches, and its devices uninstall the app and keep it uninstalled. On Windows it covers programs with a silent uninstaller and, with switches you confirm once, those whose uninstaller asks questions; antivirus trials that refuse that (Norton, Avast, AVG, Kaspersky, ESET, McAfee) are left to the person at the PC, who opens the uninstaller from the MyDM menu; a policy template covers them all. On Linux and FreeBSD it covers packages, on Android everything but system apps. MyDM's own agent can't be removed this way. Guide: [Remove an installed app through a policy](docs/WEB-ADMIN.md#remove-an-installed-app-through-a-policy).

<!-- os:remove-installed-apps:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | ✓ | — | — | ✓ | ✓ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md) · **Setting types:** `windows.remove_apps@1`, `desktop.applications@1`, `freebsd.pkg_package@1`, `android.applications@1`

![Remove installed apps](docs/images/console-remove-app-policy.png)
<!-- os:remove-installed-apps:end -->

### Desktop applications

Required applications on Windows and Linux (MSI, silent EXE, .deb, .rpm) from the server's content store; import detects NSIS, Inno Setup and WiX installers, installs for all users and can remove added desktop shortcuts. Packages are uploaded, tracked from a feed, or downloaded by the server from a public https address. Upgrade-only settings update apps where an older version is installed.

<!-- os:desktop-applications:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ✓ | — |

**Guide:** [App store management](docs/APP-STORE.md) · **Setting types:** `desktop.applications@1`, `windows.archive_app@1`, `windows.msix_app@1`, `windows.app_elevation@1`, `desktop.runtime@1`, `linux.apk_package@1`, `freebsd.pkg_package@1`

![Desktop applications](docs/images/console-apps.png)
<!-- os:desktop-applications:end -->

### Web apps

Web sites installed on devices as apps, with their own name, icon and window, a Start menu or app grid entry and, on Windows, an **Installed apps** entry. Kept in a catalogue on the **Web apps** page (the icon found on the site, uploaded, or drawn in the theme colour) and put on devices with the **Web app** setting; the window runs in Edge, Chrome or Chromium in app mode, on Android behind a home screen shortcut. Contract §28.

<!-- os:web-apps:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ◐ | ◐ | ◐ | ◐ | ◐ | — | ◐ |

**Guide:** [Web apps](docs/WEB-APPS.md) · **Setting types:** `desktop.web_app@1`, `android.web_app@1`

![Web apps](docs/images/console-web-apps.png)
<!-- os:web-apps:end -->

### Upstream app updates

Upstream app updates from Chocolatey, NuGet, winget, apt and yum/dnf repositories and F-Droid with a quarantine delay, manual or automatic approval (also from past approvals) and staged rollout per group, which can be paused, resumed or rolled back; apps found installed on PCs are linked to feed packages; an "Apps & updates" page lists every version with filters; feeds can go through a proxy. One Apps page follows the admin's order (feeds, add apps, catalog, add to policy, assign to groups); the catalog lists only the apps, with filters, the policies that use each one, **Add to policy** and **Block** (app control's block list, published to the policies that use it); each policy shows its apps with pause, resume, urgent push and remove, and its device groups. An app's name, category, publisher and description are edited once on its page and reach every policy that uses it, with the package's size and version filled from the file. Windows apps that come as a zip file or a single program are unpacked by the agent itself, without running anything from the package ([guide](docs/APP-STORE.md#apps-without-an-installer)). The same app from several feeds and platforms is one entry in the catalog, tracked on every platform or only the ones you pick, and **Untrack** stops following it without touching devices or policies ([guide](docs/APP-STORE.md#one-app-on-several-platforms)).

Apps bring what they need: MyDM reads from the feed what every version depends on (Visual C++ and .NET runtimes on Windows, libraries on Linux) and devices install what they lack together with the app, Linux devices in one step without any repository. A dependency that is new in a version holds automatic approval until it is approved, one that is gone stops being brought, and versions from before work as they did; the app's page shows it all under **What it needs** ([guide](docs/APP-STORE.md#what-an-app-needs)).

Optional malware scan of every converted package before approval, with ClamAV (a clamd you run, e.g. the `scan` compose profile) and/or VirusTotal (private feeds only ever send a file's hash): **Warn** turns a detection into a review note, **Block** rejects the version; failed or missing scans never count as clean, and only an Owner can approve a detected version ([guide](docs/APP-STORE.md#malware-scan-of-new-versions)).

<!-- os:upstream-app-updates:begin -->
Runs on the server: works the same for devices of every operating system.

**Guide:** [App store management](docs/APP-STORE.md)

![Upstream app updates](docs/images/console-app-updates.png)
<!-- os:upstream-app-updates:end -->

### Application templates

Ready-made sets of free apps applied to a device group in one step: development (VS Code or VSCodium, IntelliJ IDEA, Eclipse, LLVM, build tools, TortoiseGit, WinMerge, hex editors, Notepad++ and their Linux equivalents), office (LibreOffice and the ArtCraft apps), graphics and design, audio and video, entertainment, games (Steam, Epic, Ubisoft, EA, GOG, Heroic), engineering and CAD, IT and administration, science, and local AI (Ollama, llama.cpp, Jan, GPT4All, ComfyUI, Unsloth, LM Studio), each as an open-source and, where it differs, a free-of-charge set. Every app is linked to its official page. Applying tracks each app from your own feeds with automatic approval, links copies already installed and offers the apps in the group's App Store once their first version has passed the quarantine; an urgent patch can be released at once. Runtime templates (Visual C++, .NET with .NET Framework, ASP.NET Core) install the latest runtime on every device of the group instead, each release the version made for it, down to Windows 7. Make templates of your own: from scratch, as a copy, from tracked apps or from what a group's App Store offers, and share them as files. [Guide](docs/APP-STORE.md#application-templates)

<!-- os:application-templates:begin -->
Runs on the server: works the same for devices of every operating system.

**Guide:** [App store management](docs/APP-STORE.md)
<!-- os:application-templates:end -->

### Container hosts and GitLab runners

Templates that turn a Linux or Windows machine into a container host. Linux: a single-node Kubernetes (k3s) from the MDM's content store, updated one minor version at a time, plus Docker or Podman from the distribution. Windows 10 and 11: WSL and Rancher Desktop with the Docker engine and k3s. An add-on puts a GitLab Runner on k3s that starts a pod per job up to a limit, with an image that holds the build tools; another installs build tools on the machine itself. The runner's token never enters MyDM: it is put on the cluster once, and MyDM waits for it.

Helm apps someone installed by hand are found too, on any Kubernetes whose control plane is the device. **Track** watches the publisher's chart for new versions, and **Manage** updates the app under the same quarantine, approval and rollout rules as other apps. The settings it was installed with stay as they are and never leave the cluster, running GitLab jobs finish first, and when the new version isn't ready in time the old one comes back.

<!-- os:container-hosts-and-gitlab-runners:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ◐ | — | — | — | — |

**Guide:** [Container hosts and GitLab runners](docs/CONTAINER-HOSTS.md) · **Setting types:** `linux.k3s@1`, `linux.k3s_app@1`, `linux.helm_release@1`, `linux.container_update@1`, `desktop.runtime@1`
<!-- os:container-hosts-and-gitlab-runners:end -->

### Package browser

List and search what Chocolatey, NuGet, winget, apt repositories (Debian, Ubuntu, vendor), rpm repositories (Rocky, Alma, RHEL, Fedora, EPEL; yum/dnf, with each package's own signature checked where the repository signs only its packages) and Alpine repositories (apk; APKINDEX.tar.gz and apk-tools 3's packages.adb, installed on Alpine devices with `apk add`) and FreeBSD repositories (pkg, with the package list's own signature checked) offer, signature and SHA-256 checked, and the Windows Update products. Staging keeps copies of the catalogs, so search works offline and finds any part of a name, tags or a near miss. Filter a feed by category (Office, Development, Graphics, Games…), worked out from the package's section or tags. Pick the apps you allow with name suggestions and multi-select, or paste a list; picks become tracked apps under the same quarantine, approval and blocklist rules. Feeds are refreshed from Settings in the background, with progress and the number of apps each provides; **All feeds** lists every feed at once, and **Add** puts an app in the catalog in one click. The Windows update catalog is imported from the same page. Guide with search examples: [App store management](docs/APP-STORE.md#finding-apps).

<!-- os:package-browser:begin -->
Runs on the server: works the same for devices of every operating system.

**Guide:** [App store management](docs/APP-STORE.md)

![Package browser](docs/images/console-package-browser.png)
<!-- os:package-browser:end -->

### F-Droid and Google Play apps

F-Droid repositories (f-droid.org or your own) as feeds, read from their signed index and checked against the repository key's fingerprint, every APK checked by hash, package, version code and signer, then tracked and rolled out like other apps. Google Play apps are added by package name or link and installed on the phone from the Play Store; the server never contacts Google. Guide: [App store management](docs/APP-STORE.md#searching-f-droid).

<!-- os:f-droid-and-google-play-apps:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| — | — | — | — | — | — | — | — | ◐ |

**Guide:** [App store management](docs/APP-STORE.md) · **Setting types:** `android.applications@1`, `android.play_app@1`

![F-Droid and Google Play apps](docs/images/console-package-browser-search-fdroid.png)
<!-- os:f-droid-and-google-play-apps:end -->

### Windows updates from the offline catalog

Windows updates from the offline wsusscn2.cab catalog, installed through Windows Update with the files served by MyDM; works with the PC cut off from the internet. The server downloads the catalog from Microsoft every week, on a schedule of your choice or at the press of a button, and checks Microsoft's signature before it imports it. Policies move to the newest catalog at the press of a button, or by themselves if you turn that on. Guide: [The Windows update catalog](docs/WEB-ADMIN.md#the-windows-update-catalog).

<!-- os:windows-updates-from-the-offline-catalog:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | — | — | — | — | — | — | — |

**Setting types:** `windows.updates@1`
<!-- os:windows-updates-from-the-offline-catalog:end -->

### Built-in WSUS endpoint

Windows Update itself uses MyDM as its update server and installs only the approved updates, with no WSUS or Windows server. Approvals are shared with the agent path. Where you already run WSUS, MyDM can point PCs at your server instead: choose either in the first-run setup or under Settings, Windows and driver updates.

<!-- os:built-in-wsus-endpoint:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | — | — | — | — | — | — | — |

**Setting types:** `windows.update_source@1`
<!-- os:built-in-wsus-endpoint:end -->

### Driver updates

Driver updates for the hardware Windows devices report, found on staging in the Microsoft Update Catalog and approved or rolled back per group on the **Driver updates** page. MyDM downloads only approved drivers, within a size cap (20 GB by default), and devices install them from MyDM where the driver fits their hardware and is newer: they never contact Microsoft for drivers. Drivers can be blocked per group or everywhere (one driver, a class or maker such as NVIDIA graphics drivers, or all), and the drivers' dates decide which one is newer, however different the version numbers of the maker and Windows Update are. A working driver that didn't come from Windows, such as one from NVIDIA's own installer, is never replaced ([how it decides](docs/DRIVER-UPDATES.md#which-drivers-get-replaced)). If the catalog's pages change, lookups stop with a warning on the page, approved drivers keep reaching devices, and drivers can be added by hand from a downloaded .cab, whose name, version and hardware IDs MyDM reads from the package. A driver can also be **offered** instead of required: it then shows in the tray's App store on PCs it fits, and installs when the user picks it. Tested on a Windows 11 lab VM: a display driver found, installed from MyDM and rolled back. The server keeps a driver file only when it is signed by Microsoft, checked in Rust against Microsoft's pinned root certificates. Linux and FreeBSD devices report their PCI and USB hardware too, and get driver packages from your own apt, dnf and FreeBSD feeds: packages that declare the hardware they serve, or that you link to it by hand, approved, rolled back or blocked (held) per group, each platform on its own ([guide](docs/DRIVER-UPDATES.md#linux-and-freebsd)). Linux PCs with `fwupd` also get **firmware updates** for docks, disks, mainboards and other parts: signed releases of the Linux Vendor Firmware Service, matched on your server so nobody outside learns your hardware, approved per group, and written only with enough power and when an encrypted drive can still be opened ([guide](docs/DRIVER-UPDATES.md#firmware-of-linux-devices)).

On Windows 10 and later MyDM also shows which driver packages a PC no longer needs (older versions, also of drivers whose hardware is long gone) with the space they take, and removes them on the device's page or by policy ([how](docs/DRIVER-UPDATES.md#remove-drivers-a-pc-no-longer-needs)). It keeps every driver in use, the previous version, what Windows needs to start and whatever the PC can't tell about; Windows' own drivers are never touched.

<!-- os:driver-updates:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | ✓ | — | — | ✓ | — |

**Guide:** [Driver updates](docs/DRIVER-UPDATES.md) · **Setting types:** `windows.driver_updates@1`, `windows.driver_cleanup@1`, `desktop.driver_package@1`, `linux.firmware_updates@1`

![Driver updates](docs/images/console-drivers.png)
<!-- os:driver-updates:end -->

### Business hours and update timing

Per policy, and so per device group, admins choose when devices may install app, OS, driver and MyDM agent updates and restart: business hours (the MDM's quiet hours) (for example weekdays 08:00 to 18:00), optional maintenance windows, and holding back while the person at the device is typing, presenting, in a call or on battery. Every update still lands: after the maximum deferral (72 hours by default, 24 for security updates) it goes ahead. Optionally the agent restarts the device itself after updates that need it, with a warning, and a **Restart when allowed** command waits for the same schedule. The device decides on its own clock, also offline; held updates show as pending with the reason. Design: [docs/design/business-hours-and-activity-aware-updates.md](docs/design/business-hours-and-activity-aware-updates.md).

<!-- os:business-hours-and-update-timing:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | ◐ | ◐ |

**Setting types:** `mdm.update_schedule@1`
<!-- os:business-hours-and-update-timing:end -->

### Ask before updates and restarts

The device asks before an update closes an app somebody may be using, and before a restart: now, or later up to a few times, until a deadline with a last countdown. When nobody uses the device, updates install quietly; a restart never happens unasked before the deadline while somebody is signed in. Business hours come first, critical apps don't ask, and the device's timeline shows each question and answer. On Windows and Linux the tray icon asks (on desktops, not on servers or kiosks). Design: [docs/design/progress-and-notifications-on-devices.md](docs/design/progress-and-notifications-on-devices.md#build-spec-install-prompts-on-android); contract §56.

<!-- os:ask-before-updates-and-restarts:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | — | — | — | ✓ |

**Guide:** [Managing Android devices](docs/ANDROID-MANAGEMENT.md), [Windows and Linux devices](docs/WINDOWS-LINUX.md) · **Setting types:** `mdm.install_prompts@1`

![Ask before updates and restarts](docs/images/android-install-prompt-notification.png)
<!-- os:ask-before-updates-and-restarts:end -->

### Apps in a policy

One list shows a policy's apps and settings, with what is live, changed, new or removed in the next version. For each app, or several at once, four questions decide what devices do: when the app is missing, when an older version is there, when a newer one is there, and when someone uninstalls it. The questions are the same on every platform, and a limit of one platform is said beside the choice. Going back to an older version deletes the app's data on Android, so it needs a confirmation. A policy with nothing changed can't be signed as a new version. Design: [docs/design/app-version-choices.md](docs/design/app-version-choices.md); contract §81. Guide: [What happens with an app on devices](docs/WEB-ADMIN.md#what-happens-with-an-app-on-devices)

<!-- os:apps-in-a-policy:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | — | ◐ | — | ◐ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md) · **Setting types:** `desktop.applications@1`, `desktop.app_upgrade@1`, `desktop.store_app@1`, `android.applications@1`
<!-- os:apps-in-a-policy:end -->

### Restarts for App Store installs

An app from the App Store whose installer needs a restart waits for it and goes on after it. A setting makes the computer restart by itself after a warning, again while the system still asks for it (at most three more times), and on Windows, from Windows 7 on, finish before the sign-in, behind a full-screen view with a progress bar for the app and one for all apps. The same setting can sync at every start and install missing required apps and Windows updates before anyone signs in; a start with nothing to install isn't held up. The view always ends by itself. Design: [docs/design/restarts-for-app-store-installs.md](docs/design/restarts-for-app-store-installs.md); contract §71.

<!-- os:restarts-for-app-store-installs:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | — |

**Guide:** [App store management](docs/APP-STORE.md) · **Setting types:** `desktop.startup_install@1`
<!-- os:restarts-for-app-store-installs:end -->

### Roaming, metered networks and pauses

Phones hold back app installs and updates while they are roaming, and on a metered network everything over a size limit (50 MB per item by default) waits for Wi-Fi. Sync, commands, reports and push messages always go through, so the phone stays reachable. Admins can let people pause downloads from the status screen for 1 hour up to 7 days, a few times a month; apps marked critical go anyway, and **Force now** on an app's page does that for its current version on the groups you pick. The device page shows what waits and why ("Paused by the user until …", "Held back: roaming"), the device list filters on it and the timeline shows each pause. Android only so far. Design: [docs/design/roaming-metered-networks-and-user-pause.md](docs/design/roaming-metered-networks-and-user-pause.md); contract §45.

<!-- os:roaming-metered-networks-and-pauses:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| — | — | — | — | — | — | — | — | ◐ |

**Guide:** [Managing Android devices](docs/ANDROID-MANAGEMENT.md) · **Setting types:** `mdm.download_rules@1`
<!-- os:roaming-metered-networks-and-pauses:end -->

### Nightly cleanup

Once a day MyDM revokes approvals of Windows updates that newer approved updates replaced, retires old approved app versions, deletes the publisher's agent packages that newer versions replaced (keeping the current one, one to go back to and any still in use) and lists (or, if allowed, deletes) content-store files nothing uses any more.

<!-- os:nightly-cleanup:begin -->
Runs on the server: works the same for devices of every operating system.
<!-- os:nightly-cleanup:end -->

### Storage budget

Every hour the server checks the content store against a storage budget (by default what it holds plus 80% of the free space, keeping at least 2 GB free). The Settings page shows usage, how much each kind of content takes (apps, Windows updates and their catalogs, drivers, agent packages, boot images and more), unused files, the database's largest tables and, after a week of measuring, the day the budget is expected to be reached; when the budget is reached it warns, or, if allowed, deletes unused files oldest first until usage is back under the stop mark. Files in use are never deleted.

<!-- os:storage-budget:begin -->
Runs on the server: works the same for devices of every operating system.
<!-- os:storage-budget:end -->

## Security

### Signing and key rotation

Offline trust root, signed key manifests, role-limited policy, command and release keys, every key rollable to a new version (`kid` on every signature); secrets at rest under a rollable key-encryption key.

<!-- os:signing-and-key-rotation:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

![Signing and key rotation](docs/images/console-keys.png)
<!-- os:signing-and-key-rotation:end -->

### Certificates and mutual TLS

Built-in X.509 CA: device certificates from device-made CSRs, mutual TLS, CRLs and a recovery path for expired certificates. The root CA can be replaced without losing a device: the next root is announced in a signed list, cross-signed by the old one, and devices that were away through the whole change still find the server. Guide: [Certificate authorities](docs/WEB-ADMIN.md#certificate-authorities).

<!-- os:certificates-and-mutual-tls:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
<!-- os:certificates-and-mutual-tls:end -->

### Code signing

Unsigned Windows EXE and MSI packages uploaded to the console are signed with Authenticode by a code-signing certificate under the MyDM root, and time-stamped by the server's own time-stamping authority, so it works offline; a public time-stamping service can be used instead. Windows devices trust the MyDM publisher through their managed settings. Already-signed files are left alone. MyDM can sign with RSA 4096 and with ECDSA, each under its own root, and if one of the two is ever broken, sign the files again with the other and stop trusting the broken one on Windows devices. A certificate authority whose key leaked can be revoked and blocked: Windows devices then refuse what it signed. Guides: [Code signing](docs/WEB-ADMIN.md#code-signing), [Blocking a revoked CA](docs/WEB-ADMIN.md#blocking-a-revoked-ca).

<!-- os:code-signing:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | — | — | — | — | — | — | — |

**Guide:** [The web admin console](docs/WEB-ADMIN.md) · **Setting types:** `windows.code_signing_trust@1`, `windows.untrusted_certificates@1`
<!-- os:code-signing:end -->

### Wrong device clocks

A device whose clock reset (dead battery, a VM restored from an old snapshot) or drifted keeps working: the agent spots an impossible clock (earlier than its build date or the last time it knew to be right), checks certificates on the last good time instead, asks the server for a timestamp signed with the command key and bound to the device and a fresh nonce, and sets the clock where `mdm.signed_time@1` allows, never against a working time source. The difference and any correction show in the inventory (`os.clock`) and on the device page under Operating system, Clock. Contract §33.

<!-- os:wrong-device-clocks:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**Setting types:** `mdm.signed_time@1`
<!-- os:wrong-device-clocks:end -->

### Time service

MyDM can be the network's time server, also where no public time server is reachable: with `MDM_NTP_LISTEN` set, it answers NTP on port 123 from the server's own clock. Policies point devices at it in two ways: **Time and time zone** names MyDM as the time server, or **Names that lead to MyDM** makes the names Windows and Linux ask by default, such as `time.windows.com` and `pool.ntp.org`, lead to MyDM's address on the device. That entry follows MyDM's address by itself, looked up every round, because hosts files hold addresses only. Machines without the agent (printers, cameras) reach it through the same names in the network's own DNS. Android keeps its own time and is corrected by signed server time.

<!-- os:time-service:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — |

**Guide:** [Windows and Linux devices](docs/WINDOWS-LINUX.md) · **Setting types:** `desktop.time@1`, `desktop.hosts_entries@1`
<!-- os:time-service:end -->

### Devices out of contact

A device whose certificate ended while it was away renews it by itself for 180 days. After that it keeps its settings, says **Re-enrollment needed**, and shows up on the home page: one press on **Let it reconnect** gives it a new certificate, and it goes on as the same device with its group, user and history. The setting **Long time without contact** tells the person after a number of days without contact, and can lock a fully managed phone until it reaches the server or an offline code is entered. Nothing is ever wiped because the server can't be reached.

<!-- os:devices-out-of-contact:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md) · **Setting types:** `mdm.contact_loss@1`
<!-- os:devices-out-of-contact:end -->

### Credential vault

Rotating local admin passwords on Windows and Linux, escrowed before they change, with step-up viewing, four-eyes approval and checkout. Both setup wizards offer a local administrator named after the organization for every device, and disable the built-in Windows Administrator once it works. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md).

<!-- os:credential-vault:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ✓ | — |

**Guide:** [Windows and Linux devices](docs/WINDOWS-LINUX.md) · **Setting types:** `desktop.credential_rotation@1`
<!-- os:credential-vault:end -->

### Remote password reset

Reset a forgotten password of a local Windows or Linux account from the console: a temporary password shown once, sent sealed to the device's own key, changed by the person at the next sign-in and replaced by an unknown one when unused. Second admin for administrator accounts, sign-in factors reset in the same step, passcode reset on fully managed Android phones. Guide: [Web console](docs/WEB-ADMIN.md#devices).

<!-- os:remote-password-reset:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ◐ | ✓ | ✓ | ✓ | ◐ | ◐ | — | ◐ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md)
<!-- os:remote-password-reset:end -->

### BitLocker recovery keys

BitLocker recovery keys escrowed into the vault the same way, replaced after a view, and searchable by key ID in the console.

<!-- os:bitlocker-recovery-keys:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | — | — | — | — | — | — | — |

**Setting types:** `windows.bitlocker@1`

![BitLocker recovery keys](docs/images/console-bitlocker-device.png)
<!-- os:bitlocker-recovery-keys:end -->

### Disk encryption and startup PIN

BitLocker turned on with the recovery key escrowed first, TPM or TPM + startup PIN, the PIN chosen and later changed by the user in the tray (and, on Windows 11 builds that have it, in Windows' own PIN window for standard users), with optional limits on PIN changes and PINs on PCs without a keyboard at start-up; on Linux a LUKS2 root gets its recovery key escrowed and a TPM or TPM + PIN unlock; Android encryption checked.

<!-- os:disk-encryption-and-startup-pin:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ◐ | ◐ | ◐ | — | ◐ | — | ◐ |

**Setting types:** `mdm.disk_encryption@1`

![Disk encryption and startup PIN](docs/images/windows-11-bitlocker-preboot-pin.png)
<!-- os:disk-encryption-and-startup-pin:end -->

### Offline codes and break-glass codes

Leave a kiosk or unenroll a Windows, Linux or Android device with no network and whatever its clock says: a code IT makes from the challenge the device shows, or a per-device break-glass code made on the device, kept in the credential vault, shown only with a second factor and good for one use. Setting `mdm.offline_codes@1`. Guide: [Offline codes and break-glass codes](docs/OFFLINE-CODES.md).

<!-- os:offline-codes-and-break-glass-codes:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ |

**Guide:** [Offline codes and break-glass codes](docs/OFFLINE-CODES.md) · **Setting types:** `mdm.offline_codes@1`, `mdm.kiosk_unlock@1`

![Offline codes and break-glass codes](docs/images/android-unlock-breakglass.png)
<!-- os:offline-codes-and-break-glass-codes:end -->

### Settings sync

A person's chosen settings and credentials follow them between their enrolled devices, end-to-end encrypted with a key made on the device from their own sync password: git and GitHub or GitLab credentials, environment tokens, Firefox and Edge settings, bookmarks and Firefox logins (every profile), KeePass databases, Windows Credential Manager entries, Windows settings with taskbar and Start pins, wallpaper and pictures, WinMerge, terminal tools (PuTTY, Tera Term, WinSCP, DBeaver, MobaXterm, Windows Terminal, OpenSSH, Termix), VS Code and JetBrains settings, and apps an admin adds as signed definitions. Only allow-listed files sync; changes merge item by item and real conflicts keep both copies. 10 MB per person by default, changeable for the server, a device group or a person. The server can never read the data; a forgotten password means a reset, or the recovery code. Settings `desktop.user_sync@1` and `android.user_sync@1`, contract §36, design [user settings sync](docs/design/user-settings-sync.md). Being built on `feature/user-sync`: server storage, device and admin API, the agent relay, admin app definitions, `mydmctl user-sync`, the tray's Settings sync tab and the `mydm-sync` client (merge engine, git credential helper, environment tokens, app definitions, Chromium and Firefox bookmarks and settings, Thunderbird settings, Windows Credential Manager, Windows settings with languages and keyboards, taskbar and Start pins, wallpaper, and app definitions for git, editors, IDEs, terminals, GNOME, KDE, Outlook signatures, package registries, Docker and Podman logins, and the AWS, Azure, Google Cloud and Kubernetes command lines) are done; Firefox logins, KeePass, other browser profiles, the lock screen and account picture, the Android screen and the console page come next. Guide: [Settings sync](docs/USER-SYNC.md). Branding can also let people replace the wallpaper and lock screen (`person_override`).

<!-- os:settings-sync:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | ✓ | ◐ | — | — | ✓ |

**Guide:** [Settings sync](docs/USER-SYNC.md) · **Setting types:** `desktop.user_sync@1`, `android.user_sync@1`

![Settings sync](docs/images/console-user-sync.png)
<!-- os:settings-sync:end -->

### Temporary admin rights

On-request temporary admin rights on Windows and Linux: users ask from the tray or from the **Ask IT** tile on the Windows administrator prompt, admins approve in the console (or a policy grants at once), and rights end on time even offline.

<!-- os:temporary-admin-rights:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ◐ | ✓ | ✓ | ✓ | ◐ | ◐ | — | — |

**Setting types:** `desktop.temporary_admin@1`

![Temporary admin rights](docs/images/windows-11-uac-ask-it.png)
<!-- os:temporary-admin-rights:end -->

### App allow and block lists

Allow and block lists for Windows, Linux and Android, built from the apps devices reported (programs that change all the time, such as developer builds and self-updating apps, are grouped and reported only when it matters: [quiet reporting](docs/APP-CONTROL.md#quiet-reporting)): train on a group or on one device for a set time, approve what ran (or let auto-approve rules do it), match listed apps to feed packages so they stay updated, have apps you add to the catalog approved by themselves as MyDM installs them ([Apps from the catalog](docs/APP-CONTROL.md#apps-from-the-catalog)), learn their later updates once enough devices report the same programs ([App updates learned from devices](docs/APP-CONTROL.md#app-updates-learned-from-devices)), check the list against what devices ran, then audit and enforce. Windows uses App Control for Business or, on request, AppLocker (every Windows 11 edition), Linux fanotify and package pins, Android suspends or hides apps and, with usage access, trains on the apps people open. Users see a notification, a dialog box or the tray's Blocked apps list and can request approval. Guide: [Application allow and block lists](docs/APP-CONTROL.md). **Approved files** lists each app's file paths with version, hash and what approves them, and warns about files no entry approves.

<!-- os:app-allow-and-block-lists:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | ◐ | ◐ | ◐ | — | ✓ |

**Guide:** [Application allow and block lists](docs/APP-CONTROL.md) · **Setting types:** `desktop.app_control@1`, `android.app_control@1`

![App allow and block lists](docs/images/console-app-control-list.png)
<!-- os:app-allow-and-block-lists:end -->

### USB device control

Records the USB devices plugged into Windows and Linux PCs and blocks them by kind (storage, phones and cameras, wireless and network adapters, printers, audio, video, smart card readers), by maker or model, or down to one stick's serial number, with read-only storage as a third choice. Keyboards, mice and hubs always keep working unless a rule names them; a stick that also claims to be a keyboard loses only its storage. Start in monitor or audit mode, then enforce. People see why a device was blocked and can request approval for a while; an admin approves it for that one stick on that PC, allows a device by its IDs or suspends blocking on a PC for up to 7 days. Windows uses its own device installation restrictions, Linux the kernel's USB authorization. Guide: [USB device control](docs/USB-CONTROL.md).

<!-- os:usb-device-control:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ◐ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — |

**Guide:** [USB device control on Windows and Linux](docs/USB-CONTROL.md) · **Setting types:** `desktop.usb_control@1`
<!-- os:usb-device-control:end -->

### Listening ports

Shows which programs on Windows and Linux devices wait for connections from other machines, and marks ports that are new. Devices first train: they record which ports are used, by which program and from which networks, and close nothing. MyDM then proposes exceptions, and an admin turns closing on for one device group at a time. From then on a device turns away every incoming connection without an exception, while outgoing connections, and so the one to MyDM, stay as they are. Opening the ports again takes one click. Guide: [Listening ports](docs/LISTENING-PORTS.md).

<!-- os:listening-ports:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | ✓ | ◐ | ◐ | — | — |

**Guide:** [Listening ports on Windows and Linux](docs/LISTENING-PORTS.md) · **Setting types:** `desktop.port_exceptions@1`

![Listening ports](docs/images/console-ports.png)
<!-- os:listening-ports:end -->

### Ransomware protection

Ends and blocks a program that destroys many files on a Windows or Linux PC, with decoy files, a list of allowed programs and, if you want, a cut-off from the network. It starts by only reporting. Incidents show the program, why it was caught and the files, with a warning on every console page until someone has looked. It limits the damage and is no substitute for backups. Guide: [Ransomware protection](docs/RANSOMWARE-PROTECTION.md).

<!-- os:ransomware-protection:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ | — | — |

**Guide:** [Ransomware protection](docs/RANSOMWARE-PROTECTION.md) · **Setting types:** `desktop.ransomware_protection@1`

![Ransomware protection](docs/images/console-ransomware-incidents.png)
<!-- os:ransomware-protection:end -->

### Windows service hardening

Turn Windows services off or on, keep them stopped or running, set their recovery actions, service SID and permissions, one setting per service so a group can keep a single service on. Critical services can't be turned off, a change that cuts a PC off is undone by itself, and the fleet's services are listed with the PCs and groups that have each, unquoted paths and programs users can overwrite, and go into a policy from the list. The MyDM agent restarts itself after a crash and can be locked against local administrators. Guide: [Windows service hardening](docs/SERVICE-HARDENING.md). On Linux the setting **Linux service** turns systemd services, sockets and timers on or off, or blocks them so nothing can start them ([Linux services](docs/SERVICE-HARDENING.md#linux-services)).

<!-- os:windows-service-hardening:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | — | ◐ | — | — |

**Guide:** [Windows service hardening](docs/SERVICE-HARDENING.md) · **Setting types:** `windows.service@1`, `linux.systemd_unit@1`, `mdm.agent_protection@1`

![Windows service hardening](docs/images/console-policy-services.png)
<!-- os:windows-service-hardening:end -->

### Access control and sign-in

Role-based access (Owner, Admin, Policy author, App manager, Helpdesk, Auditor, Read-only, and your own roles made by ticking permissions) with device-group scopes, API tokens, single sign-on (OIDC or SAML 2.0) and local accounts with TOTP, HOTP, recovery codes and WebAuthn security keys. Authenticator apps are set up by scanning a QR code; two-step sign-in can be required or made optional on the Settings page. An emergency Owner account with a printed password gets you back in when single sign-on is down or every second step is lost; every Owner sees when it is used. Owners, and Admins for everyone below Admin, can use the console with another account's role and device groups for a limited time (**Sign in as**), with a banner on every page and the audit log under their own name. Where two-step sign-in is optional, each person can choose not to be asked to set it up again.

<!-- os:access-control-and-sign-in:begin -->
Runs on the server: works the same for devices of every operating system.

**Guide:** [The web admin console](docs/WEB-ADMIN.md)

![Access control and sign-in](docs/images/console-access.png)
<!-- os:access-control-and-sign-in:end -->

### Single sign-on for web apps

MyDM as the identity provider of your web apps (OpenID Connect, code flow with PKCE): one sign-in with the MyDM password and an optional second factor or passkey, apps limited to device groups, roles per group, templates for Grafana, GitLab, Nextcloud and oauth2-proxy, two client secrets during a change, sign-out that reaches the apps, and signing keys published before they are used. Off by default. Guide: [Web console](docs/WEB-ADMIN.md#single-sign-on-for-web-apps).

<!-- os:single-sign-on-for-web-apps:begin -->
Runs on the server: works the same for devices of every operating system.

**Guide:** [The web admin console](docs/WEB-ADMIN.md)
<!-- os:single-sign-on-for-web-apps:end -->

### Silent sign-in to web apps on managed devices

A person who signed in to their managed Windows or Linux device is signed in to the organisation's web apps too: Edge, Chrome and Chromium open them without a sign-in page, and a second factor used at the device counts there. A certificate in the person's own key store (in the TPM on Windows) proves the device and account. It ends when they sign out of the device, when somebody else takes the screen, with **Sign out of work apps** in the tray, and when the device is unassigned, unenrolled or not compliant. Off by default. Guide: [Web console](docs/WEB-ADMIN.md#signing-in-silently-on-managed-devices).

<!-- os:silent-sign-in-to-web-apps-on-managed-devices:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | ✓ | — | — | — | — |

**Guide:** [The web admin console](docs/WEB-ADMIN.md) · **Setting types:** `desktop.device_sso@1`
<!-- os:silent-sign-in-to-web-apps-on-managed-devices:end -->

### Quiet to strangers and bans

Callers without a credential get no answer at all (the connection is simply closed; a bare 404 is a setting for sites behind a reverse proxy) on everything but sign-in, discovery, enrollment and the other public paths, so the API can't be mapped by probing. Failed sign-ins and enrollments are limited per address, and repeat offenders are banned fail2ban-style for 15 minutes, doubling up to a day, with an allowlist and an Unban button under Settings. Internal APIs answer only the supervisor or a signed-in admin. Admins test the API with their token and an optional diagnostics key ([`server/README.md`](server/README.md)); `deploy/fail2ban/` lets a host fail2ban act on the bans too.

<!-- os:quiet-to-strangers-and-bans:begin -->
Runs on the server: works the same for devices of every operating system.

![Quiet to strangers and bans](docs/images/console-settings-banned.png)
<!-- os:quiet-to-strangers-and-bans:end -->

### Audit log

Hash-chained audit log of every change.

<!-- os:audit-log:begin -->
Runs on the server: works the same for devices of every operating system.

![Audit log](docs/images/console-audit.png)
<!-- os:audit-log:end -->

### Log forwarding

The audit log goes to a syslog server or SIEM on your network as it is written, over TLS, TCP or UDP, as JSON or CEF. Entries wait while the server is away, carry their number and hash so that gaps show, and older ones can be sent afterwards. MyDM sends only to private addresses.

<!-- os:log-forwarding:begin -->
Runs on the server: works the same for devices of every operating system.
<!-- os:log-forwarding:end -->

## Inventory and compliance

### Device inventory

Readable device inventory in the web console (hardware, disks, operating system, network, software, security), with searchable, paged tables and **View as JSON**; audit details and policy values are shown the same way. The hardware is named as its firmware does ("Venus series", "ThinkPad X1 Carbon Gen 9"), and a PC whose maker left a placeholder such as `Default string` as its serial number shows the mainboard's number or the system UUID instead, and says so. Inventory history: hardware components (memory, disks, monitors, batteries and more) tracked as they come and go, the whole inventory **as it was on** any past date, and a device **Timeline** of inventory changes, commands and admin actions (contract §44; server and console only, so it works with every agent).

<!-- os:device-inventory:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

![Device inventory](docs/images/console-device-inventory.png)
<!-- os:device-inventory:end -->

### Security tools inventory

Anti-malware, EDR, SIEM, vulnerability and network access agents found on Windows, Linux and Android devices, with signature freshness; devices with older agents count as "not reported". On Windows, home and business products are told apart, a trial that ended or a paused product is not counted as protection, and a compliance rule can ask that any antivirus protects the PC, not only Microsoft Defender.

<!-- os:security-tools-inventory:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | ✓ | ✓ |

**Guide:** [Antivirus products](docs/ANTIVIRUS.md)

![Security tools inventory](docs/images/console-security-tools.png)
<!-- os:security-tools-inventory:end -->

### Container inventory

Container engines on Windows and Linux (Docker, Podman, containerd, CRI-O, LXC, LXD, Incus, systemd-nspawn and Apptainer; system-wide, rootless per person, Docker Desktop, Rancher Desktop, Podman machines) with their containers and images, and Kubernetes clusters (K3s, RKE2, kubeadm, MicroK8s, k0s, MicroShift, kind, k3d, minikube and others) with their nodes, Helm apps, workloads and pods. Read without ever starting, stopping or changing anything.

<!-- os:container-inventory:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | — | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | — |
<!-- os:container-inventory:end -->

### Games inventory

Games installed through Steam, Epic Games, GOG, the Xbox app and Android, which the app list often doesn't have, across the fleet with the devices that have each one, and **Block** through an app control list (the game's folder or package, or its launcher). Off until an admin turns it on, shown to the device's people while it is on, and never on personal phones. Devices that don't report and launchers that could not be read are counted apart.

<!-- os:games-inventory:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ◐ | ✓ | ✓ | ✓ | — | — | — | ✓ |

**Guide:** [The web admin console](docs/WEB-ADMIN.md)

![Games inventory](docs/images/console-games.png)
<!-- os:games-inventory:end -->

### Compliance profiles

Compliance profiles on Windows, Linux, FreeBSD and Android (audit or enforce; on phones the age of the security patch, screen lock, encryption, verified boot, developer options, restrictions and apps) with baselines mapped to CIS, PCI DSS 4.0 and NIST 800-53, XCCDF/OVAL benchmark import, a Compliance page and per-device results, signed evidence reports (CSV and PDF) that auditors check offline against the trust root, and actions per device group for devices that stay non-compliant (tell the user, quarantine network through your RADIUS server or NAC, pause the work apps on Android phones until they are compliant again, lock).

<!-- os:compliance-profiles:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | ✓ | ✓ |

**Guide:** [CIS hardening templates](docs/CIS-HARDENING.md), [Managing Android devices](docs/ANDROID-MANAGEMENT.md) · **Setting types:** `desktop.compliance_profile@1`, `android.compliance_profile@1`

![Compliance profiles](docs/images/console-compliance.png)
<!-- os:compliance-profiles:end -->

## Admin tools

### Admin command line

`mydmctl` for Windows, Linux and macOS over the same public API as the console: sign in with a console account, through the console in the browser (single sign-on, security keys) or with an API token, devices and remote actions, groups, policies and templates, enrollment one-liners and QR codes, apps, Windows updates, network boot, device users, settings and audit, as tables or JSON. Guide: [docs/ADMIN-CLI.md](docs/ADMIN-CLI.md).

<!-- os:admin-command-line:begin -->
Runs on the server: works the same for devices of every operating system.

**Guide:** [The admin command line (`mydmctl`)](docs/ADMIN-CLI.md)
<!-- os:admin-command-line:end -->

### Web console

Web console in a light and a dark theme, for desktop, tablet and phone screens: devices, policies, groups, commands, apps, enrollment QR codes and one-liners, signing keys, access and audit. An info icon beside each page's title opens a diagram of how the page's process works, with the steps you can do, those you can't and which roles can. Guide: [The web admin console](docs/WEB-ADMIN.md).

<!-- os:web-console:begin -->
Runs on the server: works the same for devices of every operating system.

**Guide:** [The web admin console](docs/WEB-ADMIN.md)

![Web console](docs/images/console-devices.png)
<!-- os:web-console:end -->

### Scripts and commands

A script library for Windows, Linux and FreeBSD with numbered versions and, if the Owner turns it on, approval by a second admin; run a script or a typed command now on a device or a group, or through a policy once, at every startup, at every sign-in or on a schedule (also offline). Scripts run as SYSTEM/root or as each signed-in user, with a time limit that stops the whole process tree; every run, its exit code and its output (stored encrypted, kept 90 days) are in the history. Helpdesk can run approved scripts only. Not on Android. Setting `mdm.script@1`. Guide: [Scripts and commands](docs/SCRIPTS.md).

<!-- os:scripts-and-commands:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ◐ | ✓ | ✓ | ✓ | ◐ | ◐ | ✓ | — |

**Guide:** [Scripts and commands](docs/SCRIPTS.md) · **Setting types:** `mdm.script@1`

![Scripts and commands](docs/images/console-scripts.png)
<!-- os:scripts-and-commands:end -->

### Settings page

Server-wide settings: console sign-in (session length, idle timeout, password length, lockout), credential vault, signing and enrollment defaults, branding and sign-in message, helpdesk contact, default language, internet proxy and app update defaults; secrets sealed under the KEK, every change audited, agent timing overridable per device group. **Server sizing:** a memory target (4 GB recommended, 2 GB minimum for the default features), fleet size and link and disk speeds, with a stacked memory bar per feature and recommendations of which features to turn on or off, based on what the container measures (memory limit, memory per service, free disk and write speed, link speed). **Waiting reports:** while many devices report at once, their reports are queued and applied in order, with the backlog and any failed report shown here.

![Server sizing](docs/images/console-settings-sizing.png)

<!-- os:settings-page:begin -->
Runs on the server: works the same for devices of every operating system.

![Settings page](docs/images/console-settings-sizing.png)
<!-- os:settings-page:end -->

### System status page

While the server starts or a service is down, the console port shows a status page with each service's progress instead of an error. A server that is only slow isn't reported as down: the console shows that it is loading, waits, and keeps what you typed.

<!-- os:system-status-page:begin -->
Runs on the server: works the same for devices of every operating system.

**Guide:** [The first start of a server](docs/FIRST-RUN.md)
<!-- os:system-status-page:end -->

### Device users

The people who use your devices, created or imported from CSV after enrollment and assigned to one or more devices; shown, filtered and searched on the device list.

**User groups** hold policies that follow people: every device of a person in the group gets them beside its device group's, and loses them when the person leaves the group or the device goes to somebody else. Groups are filled by hand or from the identity provider's groups, which MyDM can check every day at Microsoft Entra ID. Needs agent 26.12.17 or newer; settings about the device itself, such as disk encryption, stay with device groups ([guide](docs/WEB-ADMIN.md#user-groups)).

<!-- os:device-users:begin -->
Runs on the server: works the same for devices of every operating system.

![Device users](docs/images/console-device-users.png)
<!-- os:device-users:end -->

### Desktop tray app

The MyDM tray icon on Windows (notification area) and Linux (StatusNotifierItem) shows whether the device meets its policy, syncs on request, and opens the app store and admin rights requests. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md#what-users-see-the-mydm-tray-icon).

<!-- os:desktop-tray-app:begin -->
| Windows 10/11 | Windows 7–8.1 | Debian, Ubuntu | RHEL, Fedora | SUSE | Alpine | Yocto | FreeBSD | Android |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | — | — | — |

**Guide:** [Windows and Linux devices](docs/WINDOWS-LINUX.md)

![Desktop tray app](docs/images/windows-11-tray-menu.png)
<!-- os:desktop-tray-app:end -->

