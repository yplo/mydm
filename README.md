# MyDM — offline-first device management

MyDM (My Device Management) is a self-hosted MDM for **Windows, Linux and Android** that keeps working without the internet. One container plus PostgreSQL runs the server; devices verify everything they receive (Ed25519-signed policies, commands and updates under an offline trust root) and keep enforcing their policy when the server is out of reach.

![Devices in the web console](docs/images/web-devices.png)

## Contents

- [Features at a glance](#features-at-a-glance)
- [User guides](#user-guides)
- [Features in detail](#features-in-detail)
  - [Server and platform](#server-and-platform)
  - [Enrollment and provisioning](#enrollment-and-provisioning)
  - [Network boot](#network-boot)
  - [Policies and hardening](#policies-and-hardening)
  - [Apps and updates](#apps-and-updates)
  - [Security](#security)
  - [Inventory and compliance](#inventory-and-compliance)
  - [Admin tools](#admin-tools)
  - [Planned](#planned)
- [Running it](#running-it)
  - [Ports](#ports)
  - [Custom ports](#custom-ports)
  - [Docker Compose](#docker-compose)
  - [The -agents image for offline sites](#the--agents-image-for-offline-sites)
  - [docker run](#docker-run)
- [Current status](#current-status)
- [Documents](#documents)

## Features at a glance

Each name links to its description below. Everything listed is built and on `main`; what is designed but not built yet is under [Planned](#planned).

| Area | Features |
| --- | --- |
| [Server and platform](#server-and-platform) | [One container server](#one-container-server) · [Updates from the console](#updates-from-the-console) · [Versioned APIs](#versioned-apis) · [MQTT push](#mqtt-push) · [Languages](#languages) |
| [Enrollment and provisioning](#enrollment-and-provisioning) | [One-line install for Windows and Linux](#one-line-install-for-windows-and-linux) · [Android enrollment](#android-enrollment) · [Agent self-update](#agent-self-update) · [Unenroll keeping the hardening](#unenroll-keeping-the-hardening) · [Sign in with a MyDM account](#sign-in-with-a-mydm-account) · [Kiosks](#kiosks) |
| [Network boot](#network-boot) | [Network boot installs](#network-boot-installs) · [Reinstall and recovery](#reinstall-and-recovery) · [Boot menu with IPv4 and IPv6](#boot-menu-with-ipv4-and-ipv6) |
| [Policies and hardening](#policies-and-hardening) | [Policies and groups](#policies-and-groups) · [Windows and Linux settings](#windows-and-linux-settings) · [Android settings and commands](#android-settings-and-commands) · [Setting types by platform](#setting-types-by-platform) · [Policy templates](#policy-templates) · [CIS hardening templates](#cis-hardening-templates) · [Administrative Templates](#administrative-templates) · [Compare and merge policies](#compare-and-merge-policies) · [Branding images](#branding-images) |
| [Apps and updates](#apps-and-updates) | [App store and install progress](#app-store-and-install-progress) · [Desktop applications](#desktop-applications) · [Upstream app updates](#upstream-app-updates) · [Package browser](#package-browser) · [F-Droid and Google Play apps](#f-droid-and-google-play-apps) · [Windows updates from the offline catalog](#windows-updates-from-the-offline-catalog) · [Built-in WSUS endpoint](#built-in-wsus-endpoint) · [Driver updates](#driver-updates) · [Nightly cleanup](#nightly-cleanup) |
| [Security](#security) | [Signing and key rotation](#signing-and-key-rotation) · [Certificates and mutual TLS](#certificates-and-mutual-tls) · [Credential vault](#credential-vault) · [BitLocker recovery keys](#bitlocker-recovery-keys) · [Disk encryption and startup PIN](#disk-encryption-and-startup-pin) · [Temporary admin rights](#temporary-admin-rights) · [App allow and block lists](#app-allow-and-block-lists) · [Access control and sign-in](#access-control-and-sign-in) · [Audit log](#audit-log) · [Quiet to strangers and bans](#quiet-to-strangers-and-bans) |
| [Inventory and compliance](#inventory-and-compliance) | [Device inventory](#device-inventory) · [Security tools inventory](#security-tools-inventory) · [Container inventory](#container-inventory) · [Compliance profiles](#compliance-profiles) |
| [Admin tools](#admin-tools) | [Web console](#web-console) · [Admin command line](#admin-command-line) · [Settings page](#settings-page) · [System status page](#system-status-page) · [Device users](#device-users) · [Desktop tray app](#desktop-tray-app) |

## User guides

| Guide | What it covers |
| --- | --- |
| [The web admin console](docs/WEB-ADMIN.md) | Signing in (single sign-on, local accounts with TOTP or security keys), every console page: devices, policies, groups, apps, enrollment, keys, access, audit |
| [The admin command line](docs/ADMIN-CLI.md) | `mydmctl`: sign in, manage devices, groups, policies and templates, enrollment, apps, updates, network boot, users and settings from a terminal or script |
| [Enrolling Android devices](docs/ANDROID-ENROLLMENT.md) | QR code on a factory-reset phone, adb for the lab, what happens after enrollment, troubleshooting |
| [Managing Android devices](docs/ANDROID-MANAGEMENT.md) | Policies, groups and rollback, apps, kiosk, remote actions, offline unlock codes, compliance and inventory |
| [Windows and Linux devices](docs/WINDOWS-LINUX.md) | One-line install and enrollment, the tray, the settings the desktop agent applies, temporary admin rights, the vault and BitLocker keys |
| [App store management](docs/APP-STORE.md) | Adding apps from Chocolatey, NuGet, winget, apt repositories, yum/dnf (rpm) repositories, Alpine (apk) repositories, F-Droid and Google Play; searching feeds and type-ahead suggestions (`zip` finds NanaZip, 7-Zip…); offering apps in the store; what users see while an app installs on Windows, GNOME, KDE Plasma, Xfce and Android |
| [Kiosks](docs/KIOSK.md) | Locking Windows, Linux and Android devices to one app or a few: templates, the kiosk settings, who gets the kiosk, automatic sign-in, leaving a kiosk from the console or offline with a code, troubleshooting |
| [Application allow and block lists](docs/APP-CONTROL.md) | Allow and block lists per policy, training on a group or one device to get a suggested list, approving and linking apps, keeping listed apps updated through the feeds, notifications and exceptions |
| [CIS hardening templates](docs/CIS-HARDENING.md) | The Level 1 and Level 2 templates per platform, what they enforce and what they only check |
| [Installing and recovering PCs from the network](docs/NETBOOT.md) | PXE boot through netboot.xyz: pairing a new machine from the console, enrollment codes, Ubuntu and Windows installs, reinstalling a known device back to its group, apps and accounts |
| [Upgrading](docs/UPGRADING.md) | Moving an existing server to a newer release: migrations, new variables, proxies, agent package changes, rolling back |
| [Wire contracts](docs/contracts/v1.md) | For developers: canonical JSON, signed envelopes, key manifests, policies, commands, the device API |

<p>
<img src="docs/images/web-policy.png" alt="Policy editor" width="49%">
<img src="docs/images/web-enroll-qr.png" alt="QR enrollment" width="49%">
</p>
<p>
<img src="docs/images/android-status.png" alt="Android agent status screen" width="24%">
<img src="docs/images/android-kiosk.png" alt="Android kiosk" width="24%">
<img src="docs/images/android-store.png" alt="Android app store" width="24%">
<img src="docs/images/android-unlock.png" alt="Android offline unlock" width="24%">
</p>

## Features in detail

Outstanding work and branches waiting for review are in [`TODO.md`](TODO.md); the full design is in [`PLAN.md`](PLAN.md).

### Server and platform

#### One container server

One container (`mdm-supervisor` running the API, device API, MQTT broker and console) plus PostgreSQL 17; Rust throughout, no Windows needed on the server. Tenants and device groups are built in from the start.

#### Updates from the console

The server's container image is approved in the console, or updated automatically, by a host updater that backs up the database, pulls the image by digest and rolls back on failure. Windows and Linux agents roll out automatically (delay, spread over days, per group, pinned versions) or with **Update now**; agent packages for any architecture are downloaded from the publisher's signed list only when first needed, or bundled in the `-agents` image for offline sites.

#### Versioned APIs

Versioned, backward-compatible APIs (`/api/v1`, `/device/v1`, `type@major` settings), so older agents keep working with newer servers. A new feature never makes an older agent fail or turn non-compliant: data it doesn't send counts as "not reported".

#### MQTT push

MQTT push nudges devices in about 1.6 s; devices also poll, and every command waits in an outbox, so a lost message is never a lost command.

#### Languages

The console, the Android agent and the Windows/Linux tray in US, UK and Singapore English, Simplified and Traditional Chinese, Japanese, Korean, Malay, Indonesian and German, following the system language, with a language picker for each person.

### Enrollment and provisioning

#### One-line install for Windows and Linux

One-line, hash-checked install and enrollment (PowerShell and POSIX sh) with a signed MSI, .deb, .rpm or static binary. The enrollment token never goes in a URL. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md#enrolling-one-line-install).

#### Android enrollment

Device-owner enrollment of the Android agent (Java, offline flavour without Google libraries) by QR code on a factory-reset phone, or by adb in the lab. Guide: [Enrolling Android devices](docs/ANDROID-ENROLLMENT.md).

#### Agent self-update

Signed self-update of the Windows and Linux agent with automatic rollback when the new version doesn't sync; releases can be limited to the OS versions they support, so older systems stay on their last agent.

#### Unenroll keeping the hardening

Harden a machine through the MDM, unenroll it to run offline and keep the hardening, then undo it later with `mydm-agent restore-settings`; the default unenroll still removes every setting.

#### Sign in with a MyDM account

A newly enrolled Windows, Linux or Android device shows a hardened sign-in (the Windows sign-in screen, the Linux greeter, an Android lock-task screen) until the first person signs in with their MyDM username and password. The device then installs every app and applies all hardening before it creates their account and lets them in. Device users get one-time passwords in the console. Awaiting lab runs on VMs and the emulator.

#### Kiosks

`windows.kiosk@1` (Assigned Access, one app or several, Windows' own automatic sign-in) and `linux.kiosk@1` (one app in a cage session, automatic sign-in), apps set in the profile; templates for hardened and unattended kiosks on Windows, Linux and Android; `pause_kiosk` pauses one from the console. Guide: [Kiosks](docs/KIOSK.md).

### Network boot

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

#### Network boot installs

PXE boot through netboot.xyz into unattended installs: Ubuntu autoinstall, Windows 10/11 through WinPE, and Rocky/Alma/RHEL kickstart. Unknown machines pair from the console or take an enrollment code, and enroll at the end of the install. Tested on Ubuntu 24.04 and Windows 11 VMs.

#### Reinstall and recovery

Known devices reinstall back to their group, name, apps and accounts (same OS family); the old device record is retired.

#### Boot menu with IPv4 and IPv6

The boot menu has numbered choices and shows the machine's IPv4 and IPv6 configuration, also shown on the console's machine cards; IPv6 clients get IPv6 URLs (`MDM_NETBOOT_URL6`).

### Policies and hardening

#### Policies and groups

Policies with forms generated from the setting JSON Schemas, published as immutable signed versions; device groups with signed manifests and one-click rollback.

#### Windows and Linux settings

Password and screen lock rules, firewall (Windows Defender Firewall, nftables), trusted CA certificates, time servers and time zone, Wi-Fi and wired 802.1X, sysctl, registry, local group policy (native Registry.pol writer), Windows security policy, removing preinstalled Windows apps and taskbar pins. The agent keeps enforcing its held policy offline. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md).

#### Android settings and commands

Passcode, screen lock, restrictions, system updates, Wi-Fi, CA certificates, kiosk mode and silent app installs; lock, reboot, message and wipe commands; offline unlock codes that work without a network; compliance reports. Guide: [Managing Android devices](docs/ANDROID-MANAGEMENT.md).

#### Setting types by platform

Every setting a policy can carry, and where the agents carry it out. Taken from the setting schemas (`schema/settings/`, their `x-platforms`), the desktop agent's plugins (`agent/mdm-agent`, each plugin's `platforms()`) and the Android agent's `DpcBackend`. A device that gets a setting it can't carry out reports it `unsupported`, which counts as compliant, never `failed`; the server also drops settings meant for other platforms when it merges a policy.

✓ supported · ◐ partly, or only where the tools named in the notes are installed · — not available (reported `unsupported`, or not for that platform)

| Setting type | Windows 10/11, Server | Windows 7, 8, 8.1 ¹ | Debian, Ubuntu | RHEL family, Fedora | SUSE | Alpine | Yocto images ² | Android | Notes |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | --- |
| **Security** | | | | | | | | | |
| `desktop.password@1` account passwords and lockout | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | — | Windows: local security policy (`secedit`). Linux: pam_pwquality, pwhistory, faillock and login.defs; a rule whose PAM module isn't enabled reports `failed` |
| `desktop.screen_lock@1` lock when idle | ✓ | ✓ | ◐ | ◐ | ◐ | ◐ | ◐ | — | Linux: GNOME only (locked dconf keys); without dconf `unsupported` |
| `desktop.credential_rotation@1` rotating local admin password | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | — | Escrowed in the vault before the password changes; Linux needs `chpasswd` |
| `desktop.temporary_admin@1` temporary admin rights | ✓ | ◐ | ✓ | ✓ | ✓ | ◐ | ◐ | — | Windows: Administrators group, Ask IT tile on the administrator prompt (not on Windows 7 to 8.1). Linux: a sudoers rule, needs `sudo` and `visudo` |
| `desktop.user_signin@1` sign in with a MyDM account | ✓ | — | ✓ | ✓ | ✓ | — | — | — | Linux: `pam_mydm.so` in GDM, LightDM, SDDM and `login`; the module ships only in the .deb and .rpm packages |
| `desktop.compliance_profile@1` compliance profile | ✓ | ✓ | ✓ | ✓ | ✓ | ◐ | ◐ | — | Package checks need dpkg or rpm; the rest (files, services, sysctl, registry) work everywhere |
| `windows.bitlocker@1` BitLocker recovery keys | ✓ | ✓ | — | — | — | — | — | — | Escrows and rotates each encrypted drive's recovery password |
| `windows.security_policy@1` security settings | ✓ | ✓ | — | — | — | — | — | — | Account policies, user rights, advanced audit policy, security options |
| `mdm.disk_encryption@1` disk encryption and startup PIN | ✓ | — | ◐ | ◐ | ◐ | — | ◐ | ◐ | Windows: BitLocker turned on after the recovery key is escrowed, TPM or TPM + PIN. Linux: a LUKS2 root that is already encrypted gets its recovery key escrowed and a TPM or TPM + PIN unlock (needs TPM 2.0 and `systemd-cryptenroll`); the agent never encrypts a running system. Android: check only (storage encryption and a secure lock screen) |
| `mdm.kiosk_unlock@1` offline unlock | — | — | — | — | — | — | — | ✓ | Settings for the offline unlock screen |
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
| `android.system_update@1` system updates | — | — | — | — | — | — | — | ✓ | |
| **Agent** | | | | | | | | | |
| `mdm.agent_config@1` agent timing | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Managed by the server from the Settings page (`Settings: <group>` policy) |
| `mdm.agent_ui@1` agent app on the device | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Desktop: needs the tray (Linux add-on package `mydm-agent-desktop`) |
| `mdm.helpdesk@1` helpdesk details | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | Desktop: tray menu and Device status; Android: the status screen's Help card (tap to call, email or open the site) |

¹ The Windows 7 SP1, 8 and 8.1 agent is on branch `feature/win7-agent`, not on `main` yet and not run in the lab: this column is what that agent reports (settings needing Windows 10 report `unsupported`).
² Yocto images run the static Linux agent; a setting works where the image has the tools it needs, and with a read-only root file system settings that write to `/etc` need a writable `/etc` (see [`yocto/README.md`](yocto/README.md)).

Android settings apply in offline (device owner) mode only; settings scoped to a work profile report `unsupported`, and the AMAPI mode is designed but not built.

#### Policy templates

Ready-made policies: Windows debloat (remove preinstalled apps, OneDrive/Office/Copilot, telemetry, tips and ads, standard taskbar pins) and Windows and Linux compliance baselines.

#### CIS hardening templates

CIS-aligned hardening templates at Level 1 and Level 2 for Windows 11, Windows Server, Ubuntu 24.04, the RHEL 9 family and Android: settings enforce what MyDM can change, and a compliance profile tests every recommendation by its CIS number. Guide: [CIS hardening templates](docs/CIS-HARDENING.md).

#### Administrative Templates

Administrative Templates (ADMX) import and an editor that browses them like the Group Policy editor; Windows update deferral.

#### Compare and merge policies

Two policies, policy versions or templates (for example a CIS template and your own baseline) side by side; take each setting from the left or right or leave it out, and save the result as a new policy or a new version. Settings, comparisons and merge results export to Excel or CSV for review, with CIS control IDs.

#### Branding images

Your organization's wallpaper, lock screen, Windows screensaver, Windows "About" logo and a Linux boot logo (Plymouth), and the Android home and lock screen wallpaper, with users optionally kept from changing them. Upload an image, or create one in the console: a soft rolling-hills landscape in your colours with the organization's name in the middle, or a text logo, from eleven industry starting points (healthcare, education, finance, retail and more). The Windows boot logo (firmware) and the Android boot animation (system image) are out of an MDM's reach.

### Apps and updates

#### App store and install progress

A full-screen company app store on every device (WinUI 3 on Windows, a web store from the tray on Linux, the agent app on Android), opened from **Open App Store** in the tray: every offered app, installed or not, with search, filters, categories and paging for thousands of apps; optionally unapproved apps from your feeds that people can request for an admin to approve. Install progress shows in each desktop's own notifications (Windows progress toast, KDE Plasma job view, GNOME, Xfce and Android notifications updated in place). Apps built for another processor (an x64-only package on an Arm64 Linux PC, an Arm APK on an x86 tablet) are left out of the store and never installed; the server reads each package's architecture when it publishes the policy. Guide with screenshots for every platform: [App store management](docs/APP-STORE.md#what-users-see).

#### Desktop applications

Required applications on Windows and Linux (MSI, silent EXE, .deb, .rpm) from the server's content store; import detects NSIS, Inno Setup and WiX installers, installs for all users and can remove added desktop shortcuts. Upgrade-only settings update apps where an older version is installed.

#### Upstream app updates

Upstream app updates from Chocolatey, NuGet, winget, apt and yum/dnf repositories and F-Droid with a quarantine delay, manual or automatic approval (also from past approvals) and staged rollout per group, which can be paused, resumed or rolled back; apps found installed on PCs are linked to feed packages; an "Apps & updates" page lists every version with filters; feeds can go through a proxy.

Optional malware scan of every converted package before approval, with ClamAV (a clamd you run, e.g. the `scan` compose profile) and/or VirusTotal (private feeds only ever send a file's hash): **Warn** turns a detection into a review note, **Block** rejects the version; failed or missing scans never count as clean, and only an Owner can approve a detected version ([guide](docs/APP-STORE.md#malware-scan-of-new-versions)).

#### Package browser

List and search what Chocolatey, NuGet, winget, apt repositories (Debian, Ubuntu, vendor), rpm repositories (Rocky, Alma, RHEL, Fedora, EPEL; yum/dnf, with each package's own signature checked where the repository signs only its packages) and Alpine repositories (apk; APKINDEX.tar.gz and apk-tools 3's packages.adb, installed on Alpine devices with `apk add`) offer, signature and SHA-256 checked, and the Windows Update products. Staging keeps copies of the catalogs, so search works offline and finds any part of a name, tags or a near miss. Pick the apps you allow with name suggestions and multi-select, or paste a list; picks become tracked apps under the same quarantine, approval and blocklist rules. Guide with search examples: [App store management](docs/APP-STORE.md#finding-apps).

#### F-Droid and Google Play apps

F-Droid repositories (f-droid.org or your own) as feeds, read from their signed index and checked against the repository key's fingerprint, every APK checked by hash, package, version code and signer, then tracked and rolled out like other apps. Google Play apps are added by package name or link and installed on the phone from the Play Store; the server never contacts Google. Guide: [App store management](docs/APP-STORE.md#searching-f-droid).

#### Windows updates from the offline catalog

Windows updates from the offline wsusscn2.cab catalog, installed through Windows Update with the files served by MyDM; works with the PC cut off from the internet.

#### Built-in WSUS endpoint

Windows Update itself uses MyDM as its update server and installs only the approved updates, with no WSUS or Windows server. Approvals are shared with the agent path.

#### Driver updates

Driver updates for the hardware Windows devices report, found on staging in the Microsoft Update Catalog and approved or rolled back per group on the **Driver updates** page. MyDM downloads only approved drivers, within a size cap (20 GB by default), and devices install them from MyDM where the driver fits their hardware and is newer: they never contact Microsoft for drivers. If the catalog's pages change, lookups stop with a warning on the page, approved drivers keep reaching devices, and drivers can be added by hand from a downloaded .cab. A driver can also be **offered** instead of required: it then shows in the tray's App store on PCs it fits, and installs when the user picks it. Tested on a Windows 11 lab VM: a display driver found, installed from MyDM and rolled back. The server keeps a driver file only when it is signed by Microsoft, checked in Rust against Microsoft's pinned root certificates.

#### Nightly cleanup

Once a day MyDM revokes approvals of Windows updates that newer approved updates replaced, retires old approved app versions and lists (or, if allowed, deletes) content-store files nothing uses any more.

### Security

#### Signing and key rotation

Offline trust root, signed key manifests, role-limited policy, command and release keys, every key rollable to a new version (`kid` on every signature); secrets at rest under a rollable key-encryption key.

#### Certificates and mutual TLS

Built-in X.509 CA: device certificates from device-made CSRs, mutual TLS, CRLs and a recovery path for expired certificates.

#### Credential vault

Rotating local admin passwords on Windows and Linux, escrowed before they change, with step-up viewing, four-eyes approval and checkout. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md).

#### BitLocker recovery keys

BitLocker recovery keys escrowed into the vault the same way, replaced after a view, and searchable by key ID in the console.

#### Disk encryption and startup PIN

BitLocker turned on with the recovery key escrowed first, TPM or TPM + startup PIN, the PIN chosen by the user in the tray; on Linux a LUKS2 root gets its recovery key escrowed and a TPM or TPM + PIN unlock; Android encryption checked.

#### Temporary admin rights

On-request temporary admin rights on Windows and Linux: users ask from the tray or from the **Ask IT** tile on the Windows administrator prompt, admins approve in the console (or a policy grants at once), and rights end on time even offline.

#### App allow and block lists

Allow and block lists for Windows, Linux and Android, built from the apps devices reported: train on a group or on one device for a set time, approve what ran (or let auto-approve rules do it), match listed apps to feed packages so they stay updated, check the list against what devices ran, then audit and enforce. Windows uses App Control for Business or, on request, AppLocker (every Windows 11 edition), Linux fanotify and package pins, Android suspends or hides apps and, with usage access, trains on the apps people open. Users see a notification, a dialog box or the tray's Blocked apps list and can request approval. Guide: [Application allow and block lists](docs/APP-CONTROL.md).

#### Access control and sign-in

Role-based access (Owner, Admin, Policy author, App manager, Helpdesk, Auditor, Read-only) with device-group scopes, API tokens, single sign-on (OIDC) and local accounts with TOTP, HOTP, recovery codes and WebAuthn security keys. Authenticator apps are set up by scanning a QR code; two-step sign-in can be required or made optional on the Settings page.

#### Quiet to strangers and bans

Callers without a credential get no answer at all (the connection is simply closed; a bare 404 is a setting for sites behind a reverse proxy) on everything but sign-in, discovery, enrollment and the other public paths, so the API can't be mapped by probing. Failed sign-ins and enrollments are limited per address, and repeat offenders are banned fail2ban-style for 15 minutes, doubling up to a day, with an allowlist and an Unban button under Settings. Internal APIs answer only the supervisor or a signed-in admin. Admins test the API with their token and an optional diagnostics key ([`server/README.md`](server/README.md)); `deploy/fail2ban/` lets a host fail2ban act on the bans too.

#### Audit log

Hash-chained audit log of every change.

### Inventory and compliance

#### Device inventory

Readable device inventory in the web console (hardware, disks, operating system, network, software, security), with searchable, paged tables and **View as JSON**; audit details and policy values are shown the same way.

#### Security tools inventory

Anti-malware, EDR, SIEM, vulnerability and network access agents found on Windows, Linux and Android devices, with signature freshness; devices with older agents count as "not reported".

#### Container inventory

Docker and Podman engines on Windows and Linux (native, rootless per user, Docker Desktop, Podman machines on WSL or Hyper-V) with their containers (name, image, state, ports, created) and images, read without ever starting or stopping anything.

#### Compliance profiles

Compliance profiles on Windows and Linux (audit or enforce) with baselines mapped to CIS, PCI DSS 4.0 and NIST 800-53, XCCDF/OVAL benchmark import, a Compliance page and per-device results.

### Admin tools

#### Admin command line

`mydmctl` for Windows, Linux and macOS over the same public API as the console: sign in with a console account or API token, devices and remote actions, groups, policies and templates, enrollment one-liners and QR codes, apps, Windows updates, network boot, device users, settings and audit, as tables or JSON. Guide: [docs/ADMIN-CLI.md](docs/ADMIN-CLI.md).

#### Web console

Web console in a light and a dark theme: devices, policies, groups, commands, apps, enrollment QR codes and one-liners, signing keys, access and audit. Guide: [The web admin console](docs/WEB-ADMIN.md).

#### Settings page

Server-wide settings: console sign-in (session length, idle timeout, password length, lockout), credential vault, signing and enrollment defaults, branding and sign-in message, helpdesk contact, default language, internet proxy and app update defaults; secrets sealed under the KEK, every change audited, agent timing overridable per device group. **Server sizing:** a memory target (4 GB recommended, 2 GB minimum for the default features), fleet size and link and disk speeds, with a stacked memory bar per feature and recommendations of which features to turn on or off, based on what the container measures (memory limit, memory per service, free disk and write speed, link speed).

![Server sizing](docs/images/web-settings-sizing.png)

#### System status page

While the server starts or a service is down, the console port shows a status page with each service's progress instead of an error.

#### Device users

The people who use your devices, created or imported from CSV after enrollment and assigned to one or more devices; shown, filtered and searched on the device list.

#### Desktop tray app

The MyDM tray icon on Windows (notification area) and Linux (StatusNotifierItem) shows whether the device meets its policy, syncs on request, and opens the app store and admin rights requests. Guide: [Windows and Linux devices](docs/WINDOWS-LINUX.md#what-users-see-the-mydm-tray-icon).

### Planned

Designed in [`PLAN.md`](PLAN.md), not built yet: Google Android Management API (AMAPI) mode as an option, native Windows MDM enrollment (MS-MDE2 / MS-MDM), USB control, Linux eBPF enforcement, mesh VPN, clustering, file sync.

## Running it

MyDM is one container image plus PostgreSQL 17. CI publishes the image to the GitHub Container Registry as `ghcr.io/yplo/mydm` and to Docker Hub as `docker.io/yplo/mydm` (the same tags: `latest` for the newest release, each version such as `26.12.2`, and `<version>-agents` with every agent package bundled for sites without internet access). The examples below use GHCR; `yplo/mydm` from Docker Hub works the same way. Agent packages and the signed agent index are on the [GitHub releases page](https://github.com/yplo/mydm/releases).

### Verifying the image

Every published image is signed with [cosign](https://docs.sigstore.dev/) (keyless, by the GitHub Actions workflow that built it) and carries an SBOM and build provenance. Check an image before you run it (the same works for `docker.io/yplo/mydm`):

```sh
cosign verify ghcr.io/yplo/mydm:26.12.2 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/yplo/mydm/\.github/workflows/(ci|release|sign-images)\.yml@refs/(heads/main|tags/v.+)$'
```

### Ports

| Port | Protocol | Who connects | What it carries |
| --- | --- | --- | --- |
| 8080 | TCP (HTTP) | Admins' browsers, `mydmctl`, scripts | Web console and the admin API `/api/v1`; the status page while the server starts. Put a TLS reverse proxy in front outside a lab, and list it in `MDM_TRUSTED_PROXIES` |
| 8081 | TCP (HTTP) | Devices, PXE clients, Windows Update | Enrollment scripts `/mdm/install.sh` and `install.ps1` (hash-checked), `/device/discovery`, agent and app downloads by SHA-256, network boot files `/boot/v1`, the built-in WSUS endpoint |
| 8443 | TCP (HTTPS, client certificates) | Devices | The device API `/device/v1` over TLS pinned to your root CA: enrollment, sync, reports, recovery |
| 8883 | TCP (MQTT over TLS) | Devices | Push nudges, so commands arrive in seconds; devices also poll, so this port is optional |
| 69 | UDP (TFTP) | PXE clients | Network boot loaders and menus, only when `MDM_NETBOOT_TFTP_LISTEN` is set |
| 5432 | TCP | The `mdm` container only | PostgreSQL; never expose it |

MyDM doesn't run DHCP: for network boot, point your DHCP server's PXE options (next-server and boot file) at the MyDM host ([guide](docs/NETBOOT.md)). The server never calls the internet, except `mdm-staging` (with `MDM_STAGING=connected`) reaching app feeds, the Microsoft Update Catalog and the agent index over HTTPS (443), directly or through a proxy.

### Custom ports

Every port can move. Inside the container each listener is an environment variable: `MDM_PUBLIC_LISTEN` (console, `0.0.0.0:8080`), `MDM_DEVICE_LISTEN` (`0.0.0.0:8081`), `MDM_DEVICE_TLS_LISTEN` (`0.0.0.0:8443`), `MDM_BROKER_LISTEN` (`0.0.0.0:8883`) and `MDM_NETBOOT_TFTP_LISTEN`. When only the host side of a port changes (`-p 9443:8443`), tell devices the outside address:

- `MDM_PUBLIC_URL` (enrollment and sync, e.g. `https://mdm.example:9443`), `MDM_BOOTSTRAP_URL` (install scripts), `MDM_NETBOOT_URL` (network boot), `MDM_WSUS_URL` (Windows Update) and `MDM_CONSOLE_URL` (security-key sign-in) carry the port in the address.
- The push port is the setting **Push port (MQTT)** (`agent.mqtt_port`, Settings page, per device group too; default 8883). Devices learn it in their next policy. Agents older than the release that adds this setting keep using 8883 and fall back to polling if it is closed.
- TFTP stays on 69/udp on the host side, because PXE firmware always asks there; inside the container it can listen anywhere.

### Docker Compose

Save as `compose.yml` next to an `mdm.env` file that you never commit:

```yaml
services:
  db:
    image: docker.io/library/postgres:17
    environment:
      POSTGRES_USER: mdm
      POSTGRES_PASSWORD: ${MDM_DB_PASSWORD:?set MDM_DB_PASSWORD}
      POSTGRES_DB: mdm
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "mdm"]
      interval: 10s
    restart: unless-stopped
  mdm:
    image: ghcr.io/yplo/mydm:${MDM_VERSION:-latest}
    depends_on:
      db:
        condition: service_healthy
    environment:
      MDM_DATABASE_URL: postgres://mdm:${MDM_DB_PASSWORD}@db:5432/mdm
      MDM_KEK: ${MDM_KEK:?set MDM_KEK}
      MDM_ADMIN_TOKENS: ${MDM_ADMIN_TOKENS:?set MDM_ADMIN_TOKENS}
      MDM_PUBLIC_URL: ${MDM_PUBLIC_URL:-}          # e.g. https://mdm.example:8443
      MDM_CONSOLE_URL: ${MDM_CONSOLE_URL:-}        # e.g. https://mdm.example
      MDM_TLS_NAMES: ${MDM_TLS_NAMES:-}            # e.g. mdm.example
      MDM_DEVICE_TLS_LISTEN: 0.0.0.0:8443
      # Optional: app feeds, driver lookups and agent downloads from GitHub releases
      MDM_STAGING: ${MDM_STAGING:-off}             # connected
      MDM_STAGING_DB_PASSWORD: ${MDM_STAGING_DB_PASSWORD:-}
      MDM_AGENT_INDEX_URL: https://github.com/yplo/mydm/releases/latest/download/agent-index.json
    ports:
      - "8080:8080"
      - "8081:8081"
      - "8443:8443"
      - "8883:8883"
    volumes:
      - mdmdata:/var/lib/mdm
    restart: unless-stopped
volumes:
  pgdata:
  mdmdata:
```

```sh
# mdm.env (example values; make your own)
MDM_DB_PASSWORD=<random>
MDM_KEK=kek-1:<base64url of 32 random bytes>        # e.g. kek-1:$(openssl rand 32 | basenc --base64url | tr -d =)
MDM_ADMIN_TOKENS=<random, 32+ characters>
MDM_PUBLIC_URL=https://mdm.example:8443

docker compose --env-file mdm.env up -d               # or: podman compose --env-file mdm.env up -d
```

Then open `http://<host>:8080`, sign in with the admin token ([web admin guide](docs/WEB-ADMIN.md)), then set up the offline trust root, signing keys and certificates ([server README, "Keys and secrets"](server/README.md#keys-and-secrets)). The published image already carries the publisher's agent-index key, so the Updates page can fetch agent packages from GitHub releases when staging is connected; offline sites use the `-agents` image or upload a bundle from the release page.

### The -agents image for offline sites

`<version>-agents` (and `latest-agents`) is the same server image with one extra layer: every agent package of that release (Windows MSIs, `.deb`, `.rpm` and static Linux builds for x86_64, aarch64 and i686, with the Linux desktop add-on) and the publisher's signed `agent-index.json` in `/usr/share/mdm/agents` (`MDM_AGENT_BUNDLE_DIR`).

| | Plain image (`latest`, `26.12.2`) | `-agents` image (`latest-agents`, `26.12.2-agents`) |
| --- | --- | --- |
| Server, console, device API | Same | Same |
| Agent packages | Downloaded from GitHub releases when first needed (needs `MDM_STAGING=connected` and internet access), or uploaded as an offline bundle on the **Updates** page | Inside the image; checked against the signed index at start and copied into the content store when a device, an install script or a rollout first needs one |
| Size | About 200 MB unpacked | About 120 MB more (the agent packages) |
| Use it for | Servers that can reach github.com | Air-gapped or offline sites, labs without internet |

Run it exactly like the plain image; only the tag changes, and nothing else needs setting:

```yaml
  mdm:
    image: ghcr.io/yplo/mydm:latest-agents      # or docker.io/yplo/mydm:26.12.2-agents
```

Updating the server also updates the bundled agents; devices still install only agent releases you have approved and rolled out, signed by your own offline release key.

### docker run

```sh
docker network create mydm
docker run -d --name mydm-db --network mydm --restart unless-stopped \
  -e POSTGRES_USER=mdm -e POSTGRES_PASSWORD="$MDM_DB_PASSWORD" -e POSTGRES_DB=mdm \
  -v mydm-pgdata:/var/lib/postgresql/data docker.io/library/postgres:17
docker run -d --name mydm --network mydm --restart unless-stopped \
  -e MDM_DATABASE_URL="postgres://mdm:$MDM_DB_PASSWORD@mydm-db:5432/mdm" \
  -e MDM_KEK -e MDM_ADMIN_TOKENS -e MDM_PUBLIC_URL -e MDM_DEVICE_TLS_LISTEN=0.0.0.0:8443 \
  -p 8080:8080 -p 8081:8081 -p 8443:8443 -p 8883:8883 \
  -v mydm-data:/var/lib/mdm ghcr.io/yplo/mydm:latest
```

For network boot add `-e MDM_NETBOOT_URL=http://<host>:8081 -e MDM_NETBOOT_TFTP_LISTEN=0.0.0.0:69 -p 69:69/udp`, or run the container with `--network host` (simplest for TFTP). Every variable is listed in [`server/README.md`](server/README.md).

### From this repository

`deploy/compose.yml` builds the image from source (`podman compose -f deploy/compose.yml --env-file deploy/mdm.env up -d`). On the development PC the lab server runs the same image: `sh server/deploy/lab-container.sh build && sh server/deploy/lab-container.sh up`. Building from source: Rust in `server/` (`cargo test --workspace`), the console in `console/` (`npm install && npm test && npm run build`), Android in `android/` (`./gradlew :core:test :app:assembleOfflineDebug` with JDK 17). Details in [`AGENTS.md`](AGENTS.md) §5.

## Current status

First release: **26.12.2** (2 Dec 2026), on the [GitHub releases page](https://github.com/yplo/mydm/releases) with images `ghcr.io/yplo/mydm` and `yplo/mydm` on Docker Hub; releases are named by date (`yy.m.d`). Since then on main: the App Store app (WinUI 3 on Windows, web store on Linux and older Windows, Android), app allow and block lists, Alpine and yum/dnf feeds, driver updates, branding, quiet answers to unrecognised traffic, a configurable push port and `mydm-` names on devices. Waiting: the Windows 7/8/8.1 agent and Material Design on Android (see [`TODO.md`](TODO.md)). As of 1 Dec 2026: phases 0 and 1 are done; phases 3 and 5 are largely built and tested in the lab; phases 6, 7, 14 and 15 have started (compliance profiles, the built-in WSUS endpoint and network boot installs are on main). On 30 Nov 2026 the agent UI and app store, temporary admin rights, upstream app updates with app discovery and rollout control, policy templates, languages, the Settings page, device users, compliance profiles, network boot, container inventory and the built-in WSUS endpoint were merged; on 1 Dec 2026 the CIS hardening templates, policy compare and merge, disk encryption with the startup PIN, install progress, unenroll keeping the hardening, the Ask IT tile, the system status page, F-Droid and Google Play apps and the network boot redesign. App allow and block lists were built on 2 Dec 2026 (branch `feature/app-control`, tested on Windows 11, Ubuntu and Android lab machines). Still on branches: see [`TODO.md`](TODO.md). The phased build plan, with timeline, working rules and each phase's exit tests, is in [`PLAN.md`](PLAN.md) "Build plan".

## Documents

| File | What it holds |
| --- | --- |
| [`PLAN.md`](PLAN.md) | The full design and the phased build plan |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Components, trust boundaries, flows, resolved and open decisions |
| [`TODO.md`](TODO.md) | All outstanding work |
| [`AGENTS.md`](AGENTS.md) | Rules and conventions for the AI agents that build MyDM |
| [`LICENSE`](LICENSE) | Licence: GNU LGPL version 3 only |
| [`LICENSE.GPL-3.0`](LICENSE.GPL-3.0) | The GNU GPL version 3, which the LGPL version 3 builds on |
| [`NOTICE`](NOTICE) | Copyright, the additional attribution terms (GPL v3 section 7(b)) every copy must keep, third-party material |
