# MyDM features

What MyDM does today: everything below is built and on `main`. What is planned, and in which order, is in [`TODO.md`](TODO.md) and [`PLAN.md`](PLAN.md); how each part works is in [`docs/design/`](docs/design/README.md); how to use it is in the [user guides](README.md#user-guides).

<!-- toc:begin -->
**Contents**

- [At a glance](#at-a-glance)
- [Supported platforms](#supported-platforms)
  - [Server and platform](#server-and-platform)
  - [One container server](#one-container-server)
  - [Updates from the console](#updates-from-the-console)
  - [Versioned APIs](#versioned-apis)
  - [MQTT push](#mqtt-push)
  - [Languages](#languages)
- [Enrollment and provisioning](#enrollment-and-provisioning)
  - [One-line install for Windows and Linux](#one-line-install-for-windows-and-linux)
  - [Android enrollment](#android-enrollment)
  - [Agent self-update](#agent-self-update)
  - [Older Windows versions](#older-windows-versions)
  - [Unenroll keeping the hardening](#unenroll-keeping-the-hardening)
  - [Sign in with a MyDM account](#sign-in-with-a-mydm-account)
  - [Kiosks](#kiosks)
- [Network boot](#network-boot)
  - [Network boot installs](#network-boot-installs)
  - [Reinstall and recovery](#reinstall-and-recovery)
  - [Boot menu with IPv4 and IPv6](#boot-menu-with-ipv4-and-ipv6)
- [Policies and hardening](#policies-and-hardening)
  - [Policies and groups](#policies-and-groups)
  - [Windows and Linux settings](#windows-and-linux-settings)
  - [Android settings and commands](#android-settings-and-commands)
  - [Setting types by platform](#setting-types-by-platform)
  - [Policy templates](#policy-templates)
  - [CIS hardening templates](#cis-hardening-templates)
  - [Administrative Templates](#administrative-templates)
  - [Compare and merge policies](#compare-and-merge-policies)
  - [Effective policy](#effective-policy)
  - [Policy drafts](#policy-drafts)
  - [Install plans](#install-plans)
  - [Branding images](#branding-images)
  - [Icon styles](#icon-styles)
- [Apps and updates](#apps-and-updates)
  - [App store and install progress](#app-store-and-install-progress)
  - [Desktop applications](#desktop-applications)
  - [Upstream app updates](#upstream-app-updates)
  - [Application templates](#application-templates)
  - [Package browser](#package-browser)
  - [F-Droid and Google Play apps](#f-droid-and-google-play-apps)
  - [Windows updates from the offline catalog](#windows-updates-from-the-offline-catalog)
  - [Built-in WSUS endpoint](#built-in-wsus-endpoint)
  - [Driver updates](#driver-updates)
  - [Business hours and update timing](#business-hours-and-update-timing)
  - [Nightly cleanup](#nightly-cleanup)
  - [Storage budget](#storage-budget)
- [Security](#security)
  - [Signing and key rotation](#signing-and-key-rotation)
  - [Certificates and mutual TLS](#certificates-and-mutual-tls)
  - [Wrong device clocks](#wrong-device-clocks)
  - [Credential vault](#credential-vault)
  - [BitLocker recovery keys](#bitlocker-recovery-keys)
  - [Disk encryption and startup PIN](#disk-encryption-and-startup-pin)
  - [Offline codes and break-glass codes](#offline-codes-and-break-glass-codes)
  - [Settings sync](#settings-sync)
  - [Temporary admin rights](#temporary-admin-rights)
  - [App allow and block lists](#app-allow-and-block-lists)
  - [Windows service hardening](#windows-service-hardening)
  - [Access control and sign-in](#access-control-and-sign-in)
  - [Quiet to strangers and bans](#quiet-to-strangers-and-bans)
  - [Audit log](#audit-log)
- [Inventory and compliance](#inventory-and-compliance)
  - [Device inventory](#device-inventory)
  - [Security tools inventory](#security-tools-inventory)
  - [Container inventory](#container-inventory)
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
| [Server and platform](#server-and-platform) | [One container server](#one-container-server) · [Updates from the console](#updates-from-the-console) · [Versioned APIs](#versioned-apis) · [MQTT push](#mqtt-push) · [Languages](#languages) |
| [Enrollment and provisioning](#enrollment-and-provisioning) | [One-line install for Windows and Linux](#one-line-install-for-windows-and-linux) · [Android enrollment](#android-enrollment) · [Agent self-update](#agent-self-update) · [Older Windows versions](#older-windows-versions) · [Unenroll keeping the hardening](#unenroll-keeping-the-hardening) · [Sign in with a MyDM account](#sign-in-with-a-mydm-account) · [Kiosks](#kiosks) |
| [Network boot](#network-boot) | [Network boot installs](#network-boot-installs) · [Reinstall and recovery](#reinstall-and-recovery) · [Boot menu with IPv4 and IPv6](#boot-menu-with-ipv4-and-ipv6) |
| [Policies and hardening](#policies-and-hardening) | [Policies and groups](#policies-and-groups) · [Windows and Linux settings](#windows-and-linux-settings) · [Android settings and commands](#android-settings-and-commands) · [Setting types by platform](#setting-types-by-platform) · [Policy templates](#policy-templates) · [CIS hardening templates](#cis-hardening-templates) · [Administrative Templates](#administrative-templates) · [Compare and merge policies](#compare-and-merge-policies) · [Effective policy](#effective-policy) · [Policy drafts](#policy-drafts) · [Install plans](#install-plans) · [Branding images](#branding-images) · [Icon styles](#icon-styles) |
| [Apps and updates](#apps-and-updates) | [App store and install progress](#app-store-and-install-progress) · [Desktop applications](#desktop-applications) · [Upstream app updates](#upstream-app-updates) · [Application templates](#application-templates) · [Package browser](#package-browser) · [F-Droid and Google Play apps](#f-droid-and-google-play-apps) · [Windows updates from the offline catalog](#windows-updates-from-the-offline-catalog) · [Built-in WSUS endpoint](#built-in-wsus-endpoint) · [Driver updates](#driver-updates) · [Business hours and update timing](#business-hours-and-update-timing) · [Nightly cleanup](#nightly-cleanup) · [Storage budget](#storage-budget) |
| [Security](#security) | [Signing and key rotation](#signing-and-key-rotation) · [Certificates and mutual TLS](#certificates-and-mutual-tls) · [Wrong device clocks](#wrong-device-clocks) · [Credential vault](#credential-vault) · [BitLocker recovery keys](#bitlocker-recovery-keys) · [Disk encryption and startup PIN](#disk-encryption-and-startup-pin) · [Offline codes and break-glass codes](#offline-codes-and-break-glass-codes) · [Settings sync](#settings-sync) · [Temporary admin rights](#temporary-admin-rights) · [App allow and block lists](#app-allow-and-block-lists) · [Windows service hardening](#windows-service-hardening) · [Access control and sign-in](#access-control-and-sign-in) · [Audit log](#audit-log) · [Quiet to strangers and bans](#quiet-to-strangers-and-bans) |
| [Inventory and compliance](#inventory-and-compliance) | [Device inventory](#device-inventory) · [Security tools inventory](#security-tools-inventory) · [Container inventory](#container-inventory) · [Compliance profiles](#compliance-profiles) |
| [Admin tools](#admin-tools) | [Web console](#web-console) · [Admin command line](#admin-command-line) · [Scripts and commands](#scripts-and-commands) · [Settings page](#settings-page) · [System status page](#system-status-page) · [Device users](#device-users) · [Desktop tray app](#desktop-tray-app) |

## Supported platforms

| Platform | Status | Agent |
| --- | --- | --- |
| Windows 10 and 11, Windows Server (lab-tested on 2022 and 2025) | Supported | Rust agent (MSI), tray, WinUI 3 App Store |
| Linux: Debian, Ubuntu, RHEL family, Fedora, openSUSE, Alpine, Yocto Project images | Supported | Rust agent (.deb, .rpm, static), tray |
| Android 8 and later | Supported | Java agent (device owner; AMAPI mode planned) |
| FreeBSD 14 and later | Lab-tested, no CI build yet ([guide](docs/FREEBSD.md), [design](docs/design/freebsd-agent.md)) | Rust agent built for FreeBSD: pkg, rc.d, pf, sysctl |
| ChromeOS (managed Chromebooks) | Planned ([design](docs/design/chromeos.md)) | The Android agent in ChromeOS's Android environment, plus Chrome policies through a policy export |

### Server and platform

### One container server

One container (`mdm-supervisor` running the API, device API, MQTT broker and console) plus PostgreSQL 17; Rust throughout, no Windows needed on the server. Tenants and device groups are built in from the start. A new installation starts with every public app feed preset already added, and demo mode (`MDM_DEMO=1`) adds a `demo` / `demo` console account, sample device users, a group per platform, sample App Store apps, ready kiosk groups, the Windows clean-up policies and network boot install profiles for trying MyDM out ([README, First start](README.md#first-start)).

### Updates from the console

The server's container image is approved in the console, or updated automatically, by a host updater that backs up the database, pulls the image by digest and rolls back on failure. Windows and Linux agents roll out automatically (delay, spread over days, per group, pinned versions) or with **Update now**; agent packages for any architecture are downloaded from the publisher's signed list only when first needed, or bundled in the `-agents` image for offline sites.

### Versioned APIs

Versioned, backward-compatible APIs (`/api/v1`, `/device/v1`, `type@major` settings), so older agents keep working with newer servers. A new feature never makes an older agent fail or turn non-compliant: data it doesn't send counts as "not reported".

### MQTT push

MQTT push nudges devices in about 1.6 s; devices also poll, and every command waits in an outbox, so a lost message is never a lost command.

### Languages

The console, the Android agent and the Windows/Linux tray in US, UK and Singapore English, Simplified and Traditional Chinese, Japanese, Korean, Malay, Indonesian and German, following the system language, with a language picker for each person.

## Enrollment and provisioning

### One-line install for Windows and Linux

One-line, hash-checked install and enrollment (PowerShell and POSIX sh) with a signed MSI, .deb, .rpm or static binary. The enrollment token never goes in a URL. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md#enrolling-one-line-install).

### Android enrollment

Enrollment of the Android agent (Java, offline flavour without Google libraries) as a fully managed phone or a company-owned phone with a work profile by QR code on a factory-reset phone (adb in the lab), or as a personal phone with a work profile from a link or QR code the person opens (BYOD). Personal phones never send personal apps, location, serial number, IMEI or networks, and can't be wiped: only their work profile is removed. Guide: [Enrolling Android devices](docs/ANDROID-ENROLLMENT.md).

### Agent self-update

Signed self-update of the Windows and Linux agent with automatic rollback when the new version doesn't sync; releases can be limited to the OS versions they support, so older systems stay on their last agent.


### Older Windows versions

A separate build of the Windows agent and tray for Windows 7 SP1, 8 and 8.1 (Rust's Windows 7 targets; package keys `msi-win7_x86_64` and `msi-win7_i686`), picked by the one-line install. Settings that need Windows 10 are reported unsupported, never failed; agents list the setting types they can run, so the policy editor warns about settings some devices can't run and hides those none can. Guide: [Older Windows versions](docs/WINDOWS-LINUX.md#older-windows-versions).
### Unenroll keeping the hardening

Harden a machine through the MDM, unenroll it to run offline and keep the hardening, then undo it later with `mydm-agent restore-settings`; the default unenroll still removes every setting.

### Sign in with a MyDM account

A newly enrolled Windows, Linux or Android device shows a hardened sign-in (the Windows sign-in screen, the Linux greeter, an Android lock-task screen) until the first person signs in with their MyDM username and password. The device then installs every app and applies all hardening before it creates their account and lets them in. Device users get one-time passwords in the console. Awaiting lab runs on VMs and the emulator.

### Kiosks

`windows.kiosk@1` (Assigned Access, one app or several, Windows' own automatic sign-in) and `linux.kiosk@1` (one app in a cage session, automatic sign-in), apps set in the profile; templates for hardened and unattended kiosks on Windows, Linux and Android; `pause_kiosk` pauses one from the console. Guide: [Kiosks](docs/KIOSK.md).

## Network boot

Walkthrough with screenshots: [Installing and recovering PCs from the network](docs/NETBOOT.md).

<p>
<img src="docs/images/netboot-menu-new.png" alt="MyDM boot menu on a new machine" width="32%">
<img src="docs/images/netboot-pairing.png" alt="Pairing number on the machine" width="32%">
<img src="docs/images/netboot-install-start.png" alt="Boot profile and OS shown before the install" width="32%">
</p>
<p>
<img src="docs/images/netboot-console-waiting.png" alt="Approving a waiting machine in the console" width="49%">
<img src="docs/images/netboot-installs-recovered.png" alt="Installs: a new install and a reinstall, both compliant" width="49%">
</p>

### Network boot installs

PXE boot through netboot.xyz into unattended installs: Ubuntu autoinstall, Windows 10/11 through WinPE, Rocky/Alma/RHEL kickstart, and Bazzite and other bootc container images (Fedora netinstall ISO, kickstart `ostreecontainer`, signature-checked updates afterwards). Unknown machines pair from the console or take an enrollment code, and enroll at the end of the install. Tested on Ubuntu 24.04 and Windows 11 VMs.

### Reinstall and recovery

Known devices reinstall back to their group, name, apps and accounts (same OS family); the old device record is retired.

### Boot menu with IPv4 and IPv6

The boot menu has numbered choices and shows the machine's IPv4 and IPv6 configuration, also shown on the console's machine cards; IPv6 clients get IPv6 URLs (`MDM_NETBOOT_URL6`).

## Policies and hardening

### Policies and groups

Policies with forms generated from the setting JSON Schemas, published as immutable signed versions; device groups with signed manifests and one-click rollback.

### Windows and Linux settings

Password and screen lock rules, firewall (Windows Defender Firewall, nftables), trusted CA certificates, time servers and time zone, Wi-Fi and wired 802.1X, sysctl, registry, local group policy (native Registry.pol writer), Windows security policy, removing preinstalled Windows apps and taskbar pins. The agent keeps enforcing its held policy offline. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md).

### Android settings and commands

Passcode, screen lock, restrictions, system updates, Wi-Fi, CA certificates, kiosk mode and silent app installs, scoped to the work profile or the personal side on work-profile phones, plus work profile rules (copy and paste, sharing, contacts); lock, reboot, message, wipe and remove work profile commands; offline unlock codes that work without a network; compliance reports. Guide: [Managing Android devices](docs/ANDROID-MANAGEMENT.md).

### Setting types by platform

Every setting a policy can carry, and where the agents carry it out. Taken from the setting schemas (`schema/settings/`, their `x-platforms`), the desktop agent's plugins (`agent/mdm-agent`, each plugin's `platforms()`) and the Android agent's `DpcBackend`. A device that gets a setting it can't carry out reports it `unsupported`, which counts as compliant, never `failed`; the server also drops settings meant for other platforms when it merges a policy.

✓ supported · ◐ partly, or only where the tools named in the notes are installed · — not available (reported `unsupported`, or not for that platform)

| Setting type | Windows 10/11, Server | Windows 7, 8, 8.1 ¹ | Debian, Ubuntu | RHEL family, Fedora | SUSE | Alpine | Yocto images ² | FreeBSD ³ | Android | Notes |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | --- |
| **Security** |  |  |  |  |  |  |  |  |  |  |
| `mdm.script@1` scripts once, at startup, at sign-in or on a schedule | ✓ | ◐ | ✓ | ✓ | ✓ | ◐ | ◐ | ✓ | — | Windows PowerShell, PowerShell 7 or cmd; Linux and FreeBSD sh, bash or Python 3 (each only if installed). As SYSTEM/root or as each signed-in user. Windows 7 to 8.1 once their agent ships; Alpine and Yocto images often lack bash and Python 3 |
| `desktop.password@1` account passwords and lockout | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | ◐ | — | Windows: local security policy (`secedit`). Linux: pam_pwquality, pwhistory, faillock and login.defs; a rule whose PAM module isn't enabled reports `failed`. FreeBSD: `login.conf` (length, mixed case, maximum age); history, minimum age and lockout report `failed` |
| `desktop.screen_lock@1` lock when idle | ✓ | ✓ | ◐ | ◐ | ◐ | ◐ | ◐ | — | — | Linux: GNOME only (locked dconf keys); without dconf `unsupported` |
| `desktop.credential_rotation@1` rotating local admin password | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ✓ | — | Escrowed in the vault before the password changes; Linux needs `chpasswd`; FreeBSD: `pw usermod -h 0` |
| `desktop.temporary_admin@1` temporary admin rights | ✓ | ◐ | ✓ | ✓ | ✓ | ◐ | ◐ | — | — | Windows: Administrators group, Ask IT tile on the administrator prompt (not on Windows 7 to 8.1). Linux: a sudoers rule, needs `sudo` and `visudo` |
| `desktop.user_signin@1` sign in with a MyDM account | ✓ | — | ✓ | ✓ | ✓ | — | — | — | — | Linux: `pam_mydm.so` in GDM, LightDM, SDDM and `login`; the module ships only in the .deb and .rpm packages |
| `desktop.signin_factor@1` second factor at the OS sign-in | ✓ | — | ✓ | ✓ | ✓ | — | — | — | — | Linux: `pam_mydm.so factor` after the password check of the listed surfaces (GDM, LightDM, SDDM, `login`, screen lockers, `sshd`, `sudo`, polkit, xrdp); Windows: a wrapper of the password provider on the sign-in and unlock screens (and Remote Desktop), with a filter hiding the unwrapped one; Windows Hello and smart cards are not wrapped, and `windows_hello: require_factor` hides them (for every account on the PC); the agent checks TOTP, HOTP and recovery codes offline (contract §35); hardware OATH tokens imported from PSKC or CSV and assigned by serial (§35.8); FIDO2 and U2F security keys, registered in the tray and checked by the agent over HID, with their PIN (§35.9). FreeBSD still to come |
| `desktop.compliance_profile@1` compliance profile | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | ✓ | — | Package checks need dpkg or rpm; the rest (files, services, sysctl, registry) work everywhere; FreeBSD: `pkg`, rc.d services, `sysctl`, `mount -p`, `kldstat` |
| `windows.bitlocker@1` BitLocker recovery keys | ✓ | ✓ | — | — | — | — | — | — | — | Escrows and rotates each encrypted drive's recovery password |
| `windows.security_policy@1` security settings | ✓ | ✓ | — | — | — | — | — | — | — | Account policies, user rights, advanced audit policy, security options |
| `mdm.disk_encryption@1` disk encryption and startup PIN | ✓ | — | ◐ | ◐ | ◐ | — | ◐ | — | ◐ | Windows: BitLocker turned on after the recovery key is escrowed, TPM or TPM + PIN. Linux: a LUKS2 root that is already encrypted gets its recovery key escrowed and a TPM or TPM + PIN unlock (needs TPM 2.0 and `systemd-cryptenroll`); the agent never encrypts a running system. Android: check only (storage encryption and a secure lock screen) |
| `mdm.kiosk_unlock@1` offline unlock | — | — | — | — | — | — | — | — | ✓ | Settings for the offline unlock screen |
| `mdm.offline_codes@1` offline codes and break-glass codes | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | Which actions an offline code may carry out (leave the kiosk, unenroll; Android also passcode reset and lost mode) and which get a break-glass code kept in the vault. Windows: the Admin unlock tile; Linux: `mydm-agent offline-unlock` |
| `mdm.signed_time@1` wrong device clocks | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | When the agent may set the clock from the server's signed time: only when it is impossible (default), also when it is off with no time source, or never. Windows: `SetSystemTime`; Linux: `date` and `hwclock`; FreeBSD: `date -f %s`; Android 9+: as device owner, only with automatic date and time off |
| `android.password@1` passcode | — | — | — | — | — | — | — | — | ✓ |  |
| `android.screen_lock@1` screen lock | — | — | — | — | — | — | — | — | ✓ |  |
| `android.user_signin@1` sign in with a MyDM account | — | — | — | — | — | — | — | — | ✓ |  |
| **Network** |  |  |  |  |  |  |  |  |  |  |
| `desktop.firewall@1` firewall | ✓ | — | ✓ | ✓ | ✓ | ✓ | ◐ | — | — | Windows Defender Firewall; Linux: an nftables table per setting (needs `nft`) |
| `desktop.ca_certificates@1` trusted CA certificates | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ✓ | — | Linux: `update-ca-certificates` or `update-ca-trust`; FreeBSD: `certctl rehash` |
| `desktop.network@1` Wi-Fi and wired 802.1X | ◐ | ◐ | ◐ | ◐ | ◐ | ◐ | ◐ | — | — | Windows: open, WPA2 and WPA3 personal Wi-Fi only; enterprise Wi-Fi and wired 802.1X `unsupported`. Linux: needs NetworkManager (Ubuntu Server doesn't have it) |
| `android.wifi@1` Wi-Fi network | — | — | — | — | — | — | — | — | ◐ | Needs device owner |
| `android.ca_certificate@1` trusted CA certificate | — | — | — | — | — | — | — | — | ✓ |  |
| `freebsd.pf@1` firewall (pf) | — | — | — | — | — | — | — | ✓ | — | Rules in the pf anchor `mydm`, checked with `pfctl -n` first; the site's own pf.conf rules stay |
| **Device** |  |  |  |  |  |  |  |  |  |  |
| `desktop.time@1` time servers and time zone | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | ✓ | — | Linux: chrony or systemd-timesyncd; the time zone needs `timedatectl` (systemd); FreeBSD: ntpd and `tzsetup` |
| `desktop.branding@1` branding images | ✓ | ✓ | ◐ | ◐ | ◐ | ◐ | ◐ | — | — | Windows: wallpaper, lock screen, screensaver, About logo; the firmware boot logo is not touched. Linux: GNOME, Cinnamon and MATE (dconf), LightDM GTK greeter, KDE lock screen, Plymouth boot logo |
| `linux.sysctl@1` kernel parameters | — | — | ✓ | ✓ | ✓ | ✓ | ✓ | — | — |  |
| `linux.kiosk@1` kiosk | — | — | ◐ | ◐ | ◐ | ◐ | ◐ | — | — | One app in a `cage` session with automatic sign-in (GDM or LightDM); several apps report `failed` until the MyDM launcher exists |
| `windows.kiosk@1` kiosk | ◐ | — | — | — | — | — | — | — | — | Assigned Access on Pro, Enterprise and Education; one app or several; a desktop program as the single app from Windows 11 24H2 |
| `windows.registry@1` registry values | ✓ | ✓ | — | — | — | — | — | — | — |  |
| `windows.group_policy@1` local group policy | ✓ | ✓ | — | — | — | — | — | — | — | Native Registry.pol writer, shows in `gpresult` |
| `windows.admin_templates@1` Administrative Templates | ✓ | ✓ | — | — | — | — | — | — | — | Resolved to registry values on the server from imported ADMX files |
| `android.restrictions@1` device restrictions | — | — | — | — | — | — | — | — | ✓ |  |
| `android.kiosk@1` kiosk | — | — | — | — | — | — | — | — | ✓ |  |
| `android.work_profile@1` work profile | — | — | — | — | — | — | — | — | ◐ | Phones with a work profile only (fully managed: `not_allowed`); the time-off limit only on company-owned phones with Android 11+ |
| `android.branding@1` wallpaper | — | — | — | — | — | — | — | — | ✓ | Keeping users from changing it needs device or profile owner |
| `freebsd.sysctl@1` kernel parameters | — | — | — | — | — | — | — | ✓ | — | Loaded again at boot by the agent's rc.d script |
| `freebsd.rc_conf@1` rc.conf and services | — | — | — | — | — | — | — | ✓ | — | `sysrc`; services started, stopped or restarted to match |
| **Apps** |  |  |  |  |  |  |  |  |  |  |
| `desktop.applications@1` application | ✓ | ✓ | ✓ | ✓ | ✓ | — | ◐ | — | — | MSI and silent EXE on Windows; .deb with apt, .rpm with dnf, yum or zypper. Yocto: only images with dpkg or rpm (not ipk). Alpine uses `linux.apk_package@1` |
| `desktop.store_app@1` app store app | ✓ | ✓ | ✓ | ✓ | ✓ | — | ◐ | — | — | Same packages as above, installed when a user asks. Store window: WinUI 3 on Windows 10 1809 and later, the tray's web store elsewhere |
| `desktop.app_upgrade@1` upgrade where installed | ✓ | ✓ | ✓ | ✓ | ✓ | — | ◐ | — | — | Same packages as above; never installs fresh |
| `desktop.web_app@1` web app | ✓ | — | ◐ | ◐ | ◐ | ◐ | ◐ | — | — | A web site as an app: Start menu shortcut and Installed apps entry on Windows, `.desktop` file and icons on Linux; needs Edge, Chrome or Chromium (Firefox opens a normal window). Required apps only so far; available ones aren't in the store yet |
| `linux.apk_package@1` Alpine package | — | — | — | — | — | ✓ | — | — | — | `apk add` of a package from an Alpine feed |
| `desktop.app_control@1` allow and block lists | ✓ | — | ✓ | ✓ | ◐ | ◐ | ◐ | — | — | Windows: App Control for Business (several policies need 10 1903), or AppLocker (Enterprise, Education, Server and every Windows 11 edition). Linux: fanotify everywhere; package pins only with apt or dnf |
| `windows.remove_apps@1` remove apps | ✓ | — | — | — | — | — | — | — | — | Store apps and desktop programs |
| `windows.pinned_apps@1` taskbar pins | ✓ | — | — | — | — | — | — | — | — |  |
| `android.applications@1` managed app (APK) | — | — | — | — | — | — | — | — | ◐ | Silent installs need device owner |
| `android.play_app@1` app from Google Play | — | — | — | — | — | — | — | — | ◐ | Needs device owner |
| `android.web_app@1` web app | — | — | — | — | — | — | — | — | — | Not built yet in the Android agent (reported `unsupported`) |
| `android.app_control@1` allow and block lists | — | — | — | — | — | — | — | — | ✓ | Suspends, hides or removes apps |
| `freebsd.pkg_package@1` FreeBSD package | — | — | — | — | — | — | — | ✓ | — | `pkg add` of a package from the content store, locked against `pkg upgrade` |
| **Updates** |  |  |  |  |  |  |  |  |  |  |
| `windows.updates@1` Windows updates | ✓ | ✓ | — | — | — | — | — | — | — | Offline scan against wsusscn2.cab, approved updates installed through Windows Update |
| `windows.update_source@1` WSUS channel | ✓ | ✓ | — | — | — | — | — | — | — | Points Windows Update at the built-in WSUS endpoint |
| `windows.driver_updates@1` driver updates | ✓ | — | — | — | — | — | — | — | — | Managed by the server (`Drivers: <group>` policy) |
| `mdm.install_plan@1` ask the server before installing new versions | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | Apps, store apps, upgrades, Windows updates, drivers and agent updates wait for a signed, short-lived approval (`require`) or ask and go ahead offline (`prefer`). Android: APKs only |
| `mdm.update_schedule@1` business hours and update timing | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | — | ◐ | Holds app, OS, driver and agent updates and restarts during business hours or while the user is busy, up to a deadline. Windows: idle time, full screen and calls through the tray. Linux: logind idle and inhibitors. Android: app updates only (screen, calls, battery) |
| `windows.service@1` one Windows service | ✓ | ✓ | — | — | — | — | — | — | — | Start type, running or stopped, recovery, service SID and permissions; one setting per service. Services Windows protects change at the next restart; critical services are refused |
| `mdm.agent_protection@1` protect the MyDM agent | ✓ | ✓ | — | — | — | — | — | — | — | Service lock against administrators and a watchdog task; recovery, service SID and state folder permissions are always on |
| `android.system_update@1` system updates | — | — | — | — | — | — | — | — | ✓ |  |
| `freebsd.updates@1` FreeBSD updates | — | — | — | — | — | — | — | ✓ | — | `freebsd-update` (or pkgbase) and `pkg upgrade` in a maintenance window |
| **Agent** |  |  |  |  |  |  |  |  |  |  |
| `mdm.agent_config@1` agent timing | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Managed by the server from the Settings page (`Settings: <group>` policy) |
| `mdm.agent_ui@1` agent app on the device | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ✓ | Desktop: needs the tray (Linux add-on package `mydm-agent-desktop`); FreeBSD has no tray yet |
| `mdm.helpdesk@1` helpdesk details | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ✓ | Desktop: tray menu and Device status; Android: the status screen's Help card (tap to call, email or open the site); FreeBSD has no tray yet |
| `mdm.content_sources@1` branch edges | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Kept by the server from Sites (`Edges: <site>`); devices download content from their site's edges first, then the server; the hash still decides |
| Setting type | Windows 10/11, Server | Windows 7, 8, 8.1 ¹ | Debian, Ubuntu | RHEL family, Fedora | SUSE | Alpine | Yocto images ² | Android | Notes |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | --- |
| **Security** | | | | | | | | | |
| `desktop.password@1` account passwords and lockout | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | — | Windows: local security policy (`secedit`). Linux: pam_pwquality, pwhistory, faillock and login.defs; a rule whose PAM module isn't enabled reports `failed` |
| `desktop.screen_lock@1` lock when idle | ✓ | ✓ | ◐ | ◐ | ◐ | ◐ | ◐ | — | Linux: GNOME only (locked dconf keys); without dconf `unsupported` |
| `desktop.credential_rotation@1` rotating local admin password | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | — | Escrowed in the vault before the password changes; Linux needs `chpasswd` |
| `desktop.temporary_admin@1` temporary admin rights | ✓ | ◐ | ✓ | ✓ | ✓ | ◐ | ◐ | — | Windows: Administrators group, Ask IT tile on the administrator prompt (not on Windows 7 to 8.1). Linux: a sudoers rule, needs `sudo` and `visudo` |
| `desktop.user_signin@1` sign in with a MyDM account | ✓ | — | ✓ | ✓ | ✓ | — | — | — | Linux: `pam_mydm.so` in GDM, LightDM, SDDM and `login`; the module ships only in the .deb and .rpm packages |
| `desktop.user_sync@1` settings sync, end-to-end encrypted | ✓ | — | ✓ | ✓ | ✓ | ◐ | — | — | Opt-in per person with their own sync password; the server stores only ciphertext. Windows 7 to 8.1 and Yocto images report `unsupported`; on Alpine only the providers whose tools are installed |
| `android.user_sync@1` settings sync, end-to-end encrypted | — | — | — | — | — | — | — | ✓ | Same vault as the desktop setting; Android carries the providers it can reach (tokens and bookmarks in the agent's own store) |
| `desktop.compliance_profile@1` compliance profile | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | — | Package checks need dpkg or rpm; the rest (files, services, sysctl, registry) work everywhere |
| `windows.bitlocker@1` BitLocker recovery keys | ✓ | ✓ | — | — | — | — | — | — | Escrows and rotates each encrypted drive's recovery password |
| `windows.security_policy@1` security settings | ✓ | ✓ | — | — | — | — | — | — | Account policies, user rights, advanced audit policy, security options |
| `mdm.disk_encryption@1` disk encryption and startup PIN | ✓ | — | ◐ | ◐ | ◐ | — | ◐ | ◐ | Windows: BitLocker turned on after the recovery key is escrowed, TPM or TPM + PIN. Linux: a LUKS2 root that is already encrypted gets its recovery key escrowed and a TPM or TPM + PIN unlock (needs TPM 2.0 and `systemd-cryptenroll`); the agent never encrypts a running system. Android: check only (storage encryption and a secure lock screen) |
| `mdm.kiosk_unlock@1` offline unlock | — | — | — | — | — | — | — | ✓ | Settings for the offline unlock screen |
| `mdm.offline_codes@1` offline codes and break-glass codes | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Which actions an offline code may carry out (leave the kiosk, unenroll; Android also passcode reset and lost mode) and which get a break-glass code kept in the vault. Windows: the Admin unlock tile; Linux: `mydm-agent offline-unlock` |
| `android.password@1` passcode | — | — | — | — | — | — | — | ✓ | |
| `android.screen_lock@1` screen lock | — | — | — | — | — | — | — | ✓ | |
| `android.user_signin@1` sign in with a MyDM account | — | — | — | — | — | — | — | ✓ | |
| **Network** | | | | | | | | | |
| `desktop.firewall@1` firewall | ✓ | — | ✓ | ✓ | ✓ | ✓ | ◐ | — | Windows Defender Firewall; Linux: an nftables table per setting (needs `nft`) |
| `desktop.ca_certificates@1` trusted CA certificates | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | — | Linux: `update-ca-certificates` or `update-ca-trust` |
| `desktop.network@1` Wi-Fi and wired 802.1X | ◐ | ◐ | ◐ | ◐ | ◐ | ◐ | ◐ | — | Windows: open, WPA2 and WPA3 personal Wi-Fi only; enterprise Wi-Fi and wired 802.1X `unsupported`. Linux: needs NetworkManager (Ubuntu Server doesn't have it) |
| `android.wifi@1` Wi-Fi network | — | — | — | — | — | — | — | ◐ | Needs device owner |
| `android.ca_certificate@1` trusted CA certificate | — | — | — | — | — | — | — | ✓ | |
| **Device** | | | | | | | | | |
| `desktop.time@1` time servers and time zone | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | — | Linux: chrony or systemd-timesyncd; the time zone needs `timedatectl` (systemd) |
| `desktop.branding@1` branding images | ✓ | ✓ | ◐ | ◐ | ◐ | ◐ | ◐ | — | Windows: wallpaper, lock screen, screensaver, About logo; the firmware boot logo is not touched. Linux: GNOME, Cinnamon and MATE (dconf), LightDM GTK greeter, KDE lock screen, Plymouth boot logo |
| `linux.sysctl@1` kernel parameters | — | — | ✓ | ✓ | ✓ | ✓ | ✓ | — | |
| `linux.kiosk@1` kiosk | — | — | ◐ | ◐ | ◐ | ◐ | ◐ | — | One app in a `cage` session with automatic sign-in (GDM or LightDM); several apps report `failed` until the MyDM launcher exists |
| `windows.kiosk@1` kiosk | ◐ | — | — | — | — | — | — | — | Assigned Access on Pro, Enterprise and Education; one app or several; a desktop program as the single app from Windows 11 24H2 |
| `windows.registry@1` registry values | ✓ | ✓ | — | — | — | — | — | — | |
| `windows.group_policy@1` local group policy | ✓ | ✓ | — | — | — | — | — | — | Native Registry.pol writer, shows in `gpresult` |
| `windows.admin_templates@1` Administrative Templates | ✓ | ✓ | — | — | — | — | — | — | Resolved to registry values on the server from imported ADMX files |
| `android.restrictions@1` device restrictions | — | — | — | — | — | — | — | ✓ | |
| `android.kiosk@1` kiosk | — | — | — | — | — | — | — | ✓ | |
| `android.branding@1` wallpaper | — | — | — | — | — | — | — | ✓ | Keeping users from changing it needs device or profile owner |
| **Apps** | | | | | | | | | |
| `desktop.applications@1` application | ✓ | ✓ | ✓ | ✓ | ✓ | — | ◐ | — | MSI and silent EXE on Windows; .deb with apt, .rpm with dnf, yum or zypper. Yocto: only images with dpkg or rpm (not ipk). Alpine uses `linux.apk_package@1` |
| `desktop.store_app@1` app store app | ✓ | ✓ | ✓ | ✓ | ✓ | — | ◐ | — | Same packages as above, installed when a user asks. Store window: WinUI 3 on Windows 10 1809 and later, the tray's web store elsewhere |
| `desktop.app_upgrade@1` upgrade where installed | ✓ | ✓ | ✓ | ✓ | ✓ | — | ◐ | — | Same packages as above; never installs fresh |
| `desktop.web_app@1` web app | ✓ | — | ◐ | ◐ | ◐ | ◐ | ◐ | — | A web site as an app: Start menu shortcut and Installed apps entry on Windows, `.desktop` file and icons on Linux; needs Edge, Chrome or Chromium (Firefox opens a normal window). Required apps only so far; available ones aren't in the store yet |
| `linux.apk_package@1` Alpine package | — | — | — | — | — | ✓ | — | — | `apk add` of a package from an Alpine feed |
| `desktop.app_control@1` allow and block lists | ✓ | — | ✓ | ✓ | ◐ | ◐ | ◐ | — | Windows: App Control for Business (several policies need 10 1903), or AppLocker (Enterprise, Education, Server and every Windows 11 edition). Linux: fanotify everywhere; package pins only with apt or dnf |
| `windows.remove_apps@1` remove apps | ✓ | — | — | — | — | — | — | — | Store apps and desktop programs |
| `windows.pinned_apps@1` taskbar pins | ✓ | — | — | — | — | — | — | — | |
| `android.applications@1` managed app (APK) | — | — | — | — | — | — | — | ◐ | Silent installs need device owner |
| `android.play_app@1` app from Google Play | — | — | — | — | — | — | — | ◐ | Needs device owner |
| `android.web_app@1` web app | — | — | — | — | — | — | — | — | Not built yet in the Android agent (reported `unsupported`) |
| `android.app_control@1` allow and block lists | — | — | — | — | — | — | — | ✓ | Suspends, hides or removes apps |
| **Updates** | | | | | | | | | |
| `windows.updates@1` Windows updates | ✓ | ✓ | — | — | — | — | — | — | Offline scan against wsusscn2.cab, approved updates installed through Windows Update |
| `windows.update_source@1` WSUS channel | ✓ | ✓ | — | — | — | — | — | — | Points Windows Update at the built-in WSUS endpoint |
| `windows.driver_updates@1` driver updates | ✓ | — | — | — | — | — | — | — | Managed by the server (`Drivers: <group>` policy) |
| `windows.service@1` one Windows service | ✓ | ✓ | — | — | — | — | — | — | Start type, running or stopped, recovery, service SID and permissions; one setting per service. Services Windows protects change at the next restart; critical services are refused |
| `mdm.agent_protection@1` protect the MyDM agent | ✓ | ✓ | — | — | — | — | — | — | Service lock against administrators and a watchdog task; recovery, service SID and state folder permissions are always on |
| `android.system_update@1` system updates | — | — | — | — | — | — | — | ✓ | |
| **Agent** | | | | | | | | | |
| `mdm.agent_config@1` agent timing | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Managed by the server from the Settings page (`Settings: <group>` policy) |
| `mdm.agent_ui@1` agent app on the device | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Desktop: needs the tray (Linux add-on package `mydm-agent-desktop`) |
| `mdm.helpdesk@1` helpdesk details | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Desktop: tray menu and Device status; Android: the status screen's Help card (tap to call, email or open the site) |

¹ The Windows 7 SP1, 8 and 8.1 agent is on branch `feature/win7-agent`, not on `main` yet and not run in the lab: this column is what that agent reports (settings needing Windows 10 report `unsupported`).
² Yocto images run the static Linux agent; a setting works where the image has the tools it needs, and with a read-only root file system settings that write to `/etc` need a writable `/etc` (see [`yocto/README.md`](yocto/README.md)).
³ The FreeBSD agent (14 and 15, x86_64 and aarch64; [guide](docs/FREEBSD.md), [design](docs/design/freebsd-agent.md)), lab-run 49/49 on FreeBSD 14.3 on 5 Dec 2026. No CI build for FreeBSD yet: packages are built on FreeBSD with `agent/packaging/build-freebsd.sh`.

Android settings apply in offline mode (the agent is device owner or work profile owner); on phones with a work profile each setting's scope decides whether it reaches the work profile or the personal side, and one with no place in the phone's mode reports `not_allowed`, counted compliant. The AMAPI mode is designed but not built.

### Policy templates

Ready-made policies: Windows debloat (remove preinstalled apps, OneDrive/Office/Copilot, telemetry, tips and ads, standard taskbar pins) and Windows and Linux compliance baselines.

### CIS hardening templates

CIS-aligned hardening templates at Level 1 and Level 2 for Windows 11, Windows Server, Ubuntu 24.04, the RHEL 9 family and Android: settings enforce what MyDM can change, and a compliance profile tests every recommendation by its CIS number. Microsoft's security baselines too: ready-made templates for Windows 11 and Windows Server 2025 (member server, domain controller), import of any Security Compliance Toolkit release, and compliance by framework (Microsoft, CIS, PCI DSS, NIST) with an export for auditors. Guide: [CIS hardening templates](docs/CIS-HARDENING.md).

### Administrative Templates

Administrative Templates (ADMX) import and an editor that browses them like the Group Policy editor; Windows update deferral.

### Compare and merge policies

Two policies, policy versions or templates (for example a CIS template and your own baseline) side by side; take each setting from the left or right or leave it out, and save the result as a new policy or a new version. Settings, comparisons and merge results export to Excel or CSV for review, with CIS control IDs.

### Effective policy

When several policies are assigned to a group, the **Effective policy** tab on the group and on each device shows the merged result the devices apply: every setting with its value, the policy and policy version it comes from and its priority, and the values of the other policies it overrode with the reason each lost (lower priority, or the tie-break on equal priority). Per platform on a group; on a device, with whether the device already holds that merged policy and the state it reported for each setting. Exports to Excel or CSV. ([guide](docs/WEB-ADMIN.md#effective-policy))

### Policy drafts

Policy changes can be saved as a draft that no device sees until it is published: Policy authors save drafts, an Owner or Admin publishes them as the next signed version. Drafts are checked when saved, autosaved by the editor, and refused at publish when another version came out in between ([guide](docs/WEB-ADMIN.md#drafts)).

### Install plans

With the setting `mdm.install_plan@1`, a device asks the server before it installs a new version of an app, a Windows update, a driver or the agent: the server checks each item against the policy the device holds, the current approvals, halted rollouts and rollout phases, and answers with a signed approval valid for a few hours. A version whose approval was revoked or whose rollout was halted after the policy went out is held and reported pending. `prefer` installs anyway while the server can't be reached; `require` waits for an approval. The device page shows the last plan and why items were held ([guide](docs/WEB-ADMIN.md#install-plans)).

### Branding images

Your organization's wallpaper, lock screen, Windows screensaver, Windows "About" logo and a Linux boot logo (Plymouth), and the Android home and lock screen wallpaper, with users optionally kept from changing them. Upload an image, or create one in the console: a soft rolling-hills landscape in your colours with the organization's name in the middle, or a text logo, from eleven industry starting points (healthcare, education, finance, retail and more). The Windows boot logo (firmware) and the Android boot animation (system image) are out of an MDM's reach.

### Icon styles

MyDM's own icons in six sets: modern iOS (flat squircles), iOS classic (glossy tiles), Windows 7 (glossy shapes in several colours and gradients, no box), Metro (flat square tiles), Windows 11 (soft Fluent shapes) and Material (tonal circles, as Android's themed icons), plus one set per Linux desktop: GNOME (Adwaita), KDE Plasma (Breeze), Xfce (Tango), Cinnamon (Mint-Y) and MATE (Menta), picked automatically from the desktop each person runs, a retro Windows 3.1 set (32 x 32 pixels in 16 colours), a hand-drawn Comic set, a Wacky set with a cartoon person acting the icons out and a Blocks set of blocks with the symbol built from little cubes. Each set ships as one icon package; an overview of every icon is in the style guide. An admin can also replace any icon with a picture of their own, or the whole set with an icon package of their own, for the groups a policy reaches. The App Store's category icons (apps, office, development, graphics, media, internet, communication, security, utilities, education, games, science, AI and machine learning, business, health, travel, shopping, weather, sports, books) and status and app icons (store, compliant, not compliant, warning, error, information, notification, message, settings, camera, payment, phone, password, calendar, maps, news, photo, support, contacts, calculator, notes, IoT, network, files, mail, user, admin, install, uninstall, delete, permission, request, admin elevation, update, music, share, microphone, clipboard, text, add, keyboard, mouse, USB, services, emoji, switch, lock, unlock) come in every set, and the Windows tray menu, the native Windows 7/8/8.1 store (a list on 7, an icon grid on 8 and 8.1, as each OS's own store) and the sign-in account pictures use them; an admin picks the set per device group with a preview in the console, and the automatic choice suits each device. Rules for every style and for adding icons: [Icon styles](docs/design/icon-styles.md).

## Apps and updates

### App store and install progress

A full-screen company app store on every device (WinUI 3 on Windows, a web store from the tray on Linux, the agent app on Android), opened from **Open App Store** in the tray: every offered app, installed or not, with search, filters, categories and paging for thousands of apps; optionally unapproved apps from your feeds that people can request for an admin to approve. Install progress shows in each desktop's own notifications (Windows progress toast, KDE Plasma job view, GNOME, Xfce and Android notifications updated in place). Apps built for another processor (an x64-only package on an Arm64 Linux PC, an Arm APK on an x86 tablet) are left out of the store and never installed; the server reads each package's architecture when it publishes the policy. Guide with screenshots for every platform: [App store management](docs/APP-STORE.md#what-users-see).

### Desktop applications

Required applications on Windows and Linux (MSI, silent EXE, .deb, .rpm) from the server's content store; import detects NSIS, Inno Setup and WiX installers, installs for all users and can remove added desktop shortcuts. Upgrade-only settings update apps where an older version is installed.

### Upstream app updates

Upstream app updates from Chocolatey, NuGet, winget, apt and yum/dnf repositories and F-Droid with a quarantine delay, manual or automatic approval (also from past approvals) and staged rollout per group, which can be paused, resumed or rolled back; apps found installed on PCs are linked to feed packages; an "Apps & updates" page lists every version with filters; feeds can go through a proxy.

Optional malware scan of every converted package before approval, with ClamAV (a clamd you run, e.g. the `scan` compose profile) and/or VirusTotal (private feeds only ever send a file's hash): **Warn** turns a detection into a review note, **Block** rejects the version; failed or missing scans never count as clean, and only an Owner can approve a detected version ([guide](docs/APP-STORE.md#malware-scan-of-new-versions)).

### Application templates

Ready-made sets of free apps applied to a device group in one step: development (VS Code or VSCodium, IntelliJ IDEA, Eclipse, LLVM, build tools, WinMerge, hex editors, Notepad++ and their Linux equivalents), office (LibreOffice and the ArtCraft apps), graphics and design, audio and video, entertainment, games (Steam, Epic, Ubisoft, EA, GOG, Heroic), engineering and CAD, IT and administration, science, and local AI (Ollama, llama.cpp, Jan, GPT4All, ComfyUI, Unsloth, LM Studio), each as an open-source and, where it differs, a free-of-charge set. Every app is linked to its official page. Applying tracks each app from your own feeds with automatic approval, links copies already installed and offers the apps in the group's App Store once their first version has passed the quarantine; an urgent patch can be released at once. [Guide](docs/APP-STORE.md#application-templates)

### Package browser

List and search what Chocolatey, NuGet, winget, apt repositories (Debian, Ubuntu, vendor), rpm repositories (Rocky, Alma, RHEL, Fedora, EPEL; yum/dnf, with each package's own signature checked where the repository signs only its packages) and Alpine repositories (apk; APKINDEX.tar.gz and apk-tools 3's packages.adb, installed on Alpine devices with `apk add`) offer, signature and SHA-256 checked, and the Windows Update products. Staging keeps copies of the catalogs, so search works offline and finds any part of a name, tags or a near miss. Filter a feed by category (Office, Development, Graphics, Games…), worked out from the package's section or tags. Pick the apps you allow with name suggestions and multi-select, or paste a list; picks become tracked apps under the same quarantine, approval and blocklist rules. Guide with search examples: [App store management](docs/APP-STORE.md#finding-apps).

### F-Droid and Google Play apps

F-Droid repositories (f-droid.org or your own) as feeds, read from their signed index and checked against the repository key's fingerprint, every APK checked by hash, package, version code and signer, then tracked and rolled out like other apps. Google Play apps are added by package name or link and installed on the phone from the Play Store; the server never contacts Google. Guide: [App store management](docs/APP-STORE.md#searching-f-droid).

### Windows updates from the offline catalog

Windows updates from the offline wsusscn2.cab catalog, installed through Windows Update with the files served by MyDM; works with the PC cut off from the internet.

### Built-in WSUS endpoint

Windows Update itself uses MyDM as its update server and installs only the approved updates, with no WSUS or Windows server. Approvals are shared with the agent path.

### Driver updates

Driver updates for the hardware Windows devices report, found on staging in the Microsoft Update Catalog and approved or rolled back per group on the **Driver updates** page. MyDM downloads only approved drivers, within a size cap (20 GB by default), and devices install them from MyDM where the driver fits their hardware and is newer: they never contact Microsoft for drivers. If the catalog's pages change, lookups stop with a warning on the page, approved drivers keep reaching devices, and drivers can be added by hand from a downloaded .cab. A driver can also be **offered** instead of required: it then shows in the tray's App store on PCs it fits, and installs when the user picks it. Tested on a Windows 11 lab VM: a display driver found, installed from MyDM and rolled back. The server keeps a driver file only when it is signed by Microsoft, checked in Rust against Microsoft's pinned root certificates.

### Business hours and update timing

Per policy, and so per device group, admins choose when devices may install app, OS, driver and MyDM agent updates and restart: business hours (the MDM's quiet hours) (for example weekdays 08:00 to 18:00), optional maintenance windows, and holding back while the person at the device is typing, presenting, in a call or on battery. Every update still lands: after the maximum deferral (72 hours by default, 24 for security updates) it goes ahead. Optionally the agent restarts the device itself after updates that need it, with a warning, and a **Restart when allowed** command waits for the same schedule. The device decides on its own clock, also offline; held updates show as pending with the reason. Design: [docs/design/business-hours-and-activity-aware-updates.md](docs/design/business-hours-and-activity-aware-updates.md).

### Nightly cleanup

Once a day MyDM revokes approvals of Windows updates that newer approved updates replaced, retires old approved app versions and lists (or, if allowed, deletes) content-store files nothing uses any more.

### Storage budget

Every hour the server checks the content store against a storage budget (by default what it holds plus 80% of the free space, keeping at least 2 GB free). The Settings page shows usage, unused files and the database's largest tables; when the budget is reached it warns, or, if allowed, deletes unused files oldest first until usage is back under the stop mark. Files in use are never deleted.

## Security

### Signing and key rotation

Offline trust root, signed key manifests, role-limited policy, command and release keys, every key rollable to a new version (`kid` on every signature); secrets at rest under a rollable key-encryption key.

### Certificates and mutual TLS

Built-in X.509 CA: device certificates from device-made CSRs, mutual TLS, CRLs and a recovery path for expired certificates.

### Wrong device clocks

A device whose clock reset (dead battery, a VM restored from an old snapshot) or drifted keeps working: the agent spots an impossible clock (earlier than its build date or the last time it knew to be right), checks certificates on the last good time instead, asks the server for a timestamp signed with the command key and bound to the device and a fresh nonce, and sets the clock where `mdm.signed_time@1` allows, never against a working time source. The difference and any correction show in the inventory (`os.clock`) and on the device page under Operating system, Clock. Contract §33.

### Credential vault

Rotating local admin passwords on Windows and Linux, escrowed before they change, with step-up viewing, four-eyes approval and checkout. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md).

### BitLocker recovery keys

BitLocker recovery keys escrowed into the vault the same way, replaced after a view, and searchable by key ID in the console.

### Disk encryption and startup PIN

BitLocker turned on with the recovery key escrowed first, TPM or TPM + startup PIN, the PIN chosen and later changed by the user in the tray (and, on Windows 11 builds that have it, in Windows' own PIN window for standard users), with optional limits on PIN changes and PINs on PCs without a keyboard at start-up; on Linux a LUKS2 root gets its recovery key escrowed and a TPM or TPM + PIN unlock; Android encryption checked.

### Offline codes and break-glass codes

Leave a kiosk or unenroll a Windows, Linux or Android device with no network and whatever its clock says: a code IT makes from the challenge the device shows, or a per-device break-glass code made on the device, kept in the credential vault, shown only with a second factor and good for one use. Setting `mdm.offline_codes@1`. Guide: [Offline codes and break-glass codes](docs/OFFLINE-CODES.md).

### Settings sync

A person's chosen settings and credentials follow them between their enrolled devices, end-to-end encrypted with a key made on the device from their own sync password: git and GitHub or GitLab credentials, environment tokens, Firefox and Edge settings, bookmarks and Firefox logins (every profile), KeePass databases, Windows Credential Manager entries, Windows settings with taskbar and Start pins, wallpaper and pictures, WinMerge, terminal tools (PuTTY, Tera Term, WinSCP, DBeaver, MobaXterm, Windows Terminal, OpenSSH, Termix), VS Code and JetBrains settings, and apps an admin adds as signed definitions. Only allow-listed files sync; changes merge item by item and real conflicts keep both copies. 10 MB per person by default, changeable for the server, a device group or a person. The server can never read the data; a forgotten password means a reset, or the recovery code. Settings `desktop.user_sync@1` and `android.user_sync@1`, contract §36, design [user settings sync](docs/design/user-settings-sync.md). Being built on `feature/user-sync`: server storage, device and admin API, the agent relay, admin app definitions, `mydmctl user-sync`, the tray's Settings sync tab and the `mydm-sync` client (merge engine, git credential helper, environment tokens, app definitions, Chromium and Firefox bookmarks and settings, Thunderbird settings, Windows Credential Manager, Windows settings with languages and keyboards, taskbar and Start pins, wallpaper, and app definitions for git, editors, IDEs, terminals, GNOME, KDE, Outlook signatures, package registries, Docker and Podman logins, and the AWS, Azure, Google Cloud and Kubernetes command lines) are done; Firefox logins, KeePass, other browser profiles, the lock screen and account picture, the Android screen and the console page come next. Guide: [Settings sync](docs/USER-SYNC.md). Branding can also let people replace the wallpaper and lock screen (`person_override`).

### Temporary admin rights

On-request temporary admin rights on Windows and Linux: users ask from the tray or from the **Ask IT** tile on the Windows administrator prompt, admins approve in the console (or a policy grants at once), and rights end on time even offline.

### App allow and block lists

Allow and block lists for Windows, Linux and Android, built from the apps devices reported (programs that change all the time, such as developer builds and self-updating apps, are grouped and reported only when it matters: [quiet reporting](docs/APP-CONTROL.md#quiet-reporting)): train on a group or on one device for a set time, approve what ran (or let auto-approve rules do it), match listed apps to feed packages so they stay updated, check the list against what devices ran, then audit and enforce. Windows uses App Control for Business or, on request, AppLocker (every Windows 11 edition), Linux fanotify and package pins, Android suspends or hides apps and, with usage access, trains on the apps people open. Users see a notification, a dialog box or the tray's Blocked apps list and can request approval. Guide: [Application allow and block lists](docs/APP-CONTROL.md).


### Windows service hardening

Turn Windows services off or on, keep them stopped or running, set their recovery actions, service SID and permissions, one setting per service so a group can keep a single service on. Critical services can't be turned off, a change that cuts a PC off is undone by itself, and the fleet's services are listed with unquoted paths and programs users can overwrite. The MyDM agent restarts itself after a crash and can be locked against local administrators. Guide: [Windows service hardening](docs/SERVICE-HARDENING.md).
### Access control and sign-in

Role-based access (Owner, Admin, Policy author, App manager, Helpdesk, Auditor, Read-only) with device-group scopes, API tokens, single sign-on (OIDC) and local accounts with TOTP, HOTP, recovery codes and WebAuthn security keys. Authenticator apps are set up by scanning a QR code; two-step sign-in can be required or made optional on the Settings page.

### Quiet to strangers and bans

Callers without a credential get no answer at all (the connection is simply closed; a bare 404 is a setting for sites behind a reverse proxy) on everything but sign-in, discovery, enrollment and the other public paths, so the API can't be mapped by probing. Failed sign-ins and enrollments are limited per address, and repeat offenders are banned fail2ban-style for 15 minutes, doubling up to a day, with an allowlist and an Unban button under Settings. Internal APIs answer only the supervisor or a signed-in admin. Admins test the API with their token and an optional diagnostics key ([`server/README.md`](server/README.md)); `deploy/fail2ban/` lets a host fail2ban act on the bans too.

### Audit log

Hash-chained audit log of every change.

## Inventory and compliance

### Device inventory

Readable device inventory in the web console (hardware, disks, operating system, network, software, security), with searchable, paged tables and **View as JSON**; audit details and policy values are shown the same way.

### Security tools inventory

Anti-malware, EDR, SIEM, vulnerability and network access agents found on Windows, Linux and Android devices, with signature freshness; devices with older agents count as "not reported".

### Container inventory

Docker and Podman engines on Windows and Linux (native, rootless per user, Docker Desktop, Podman machines on WSL or Hyper-V) with their containers (name, image, state, ports, created) and images, read without ever starting or stopping anything.

### Compliance profiles

Compliance profiles on Windows and Linux (audit or enforce) with baselines mapped to CIS, PCI DSS 4.0 and NIST 800-53, XCCDF/OVAL benchmark import, a Compliance page and per-device results, signed evidence reports (CSV and PDF) that auditors check offline against the trust root, and actions per device group for devices that stay non-compliant (tell the user, quarantine network through your RADIUS server or NAC, lock).

## Admin tools

### Admin command line

`mydmctl` for Windows, Linux and macOS over the same public API as the console: sign in with a console account or API token, devices and remote actions, groups, policies and templates, enrollment one-liners and QR codes, apps, Windows updates, network boot, device users, settings and audit, as tables or JSON. Guide: [docs/ADMIN-CLI.md](docs/ADMIN-CLI.md).

### Web console

Web console in a light and a dark theme: devices, policies, groups, commands, apps, enrollment QR codes and one-liners, signing keys, access and audit. Guide: [The web admin console](docs/WEB-ADMIN.md).

### Scripts and commands

A script library for Windows, Linux and FreeBSD with numbered versions and, if the Owner turns it on, approval by a second admin; run a script or a typed command now on a device or a group, or through a policy once, at every startup, at every sign-in or on a schedule (also offline). Scripts run as SYSTEM/root or as each signed-in user, with a time limit that stops the whole process tree; every run, its exit code and its output (stored encrypted, kept 90 days) are in the history. Helpdesk can run approved scripts only. Not on Android. Setting `mdm.script@1`. Guide: [Scripts and commands](docs/SCRIPTS.md).

### Settings page

Server-wide settings: console sign-in (session length, idle timeout, password length, lockout), credential vault, signing and enrollment defaults, branding and sign-in message, helpdesk contact, default language, internet proxy and app update defaults; secrets sealed under the KEK, every change audited, agent timing overridable per device group. **Server sizing:** a memory target (4 GB recommended, 2 GB minimum for the default features), fleet size and link and disk speeds, with a stacked memory bar per feature and recommendations of which features to turn on or off, based on what the container measures (memory limit, memory per service, free disk and write speed, link speed).

![Server sizing](docs/images/web-settings-sizing.png)

### System status page

While the server starts or a service is down, the console port shows a status page with each service's progress instead of an error.

### Device users

The people who use your devices, created or imported from CSV after enrollment and assigned to one or more devices; shown, filtered and searched on the device list.

### Desktop tray app

The MyDM tray icon on Windows (notification area) and Linux (StatusNotifierItem) shows whether the device meets its policy, syncs on request, and opens the app store and admin rights requests. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md#what-users-see-the-mydm-tray-icon).

