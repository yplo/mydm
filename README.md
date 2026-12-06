# MyDM — offline-first device management

MyDM (My Device Management) is a self-hosted MDM for **Windows, Linux and Android** that keeps working without the internet. One container plus PostgreSQL runs the server; devices verify everything they receive (Ed25519-signed policies, commands and updates under an offline trust root) and keep enforcing their policy when the server is out of reach.

![Devices in the web console](docs/images/web-devices.png)

<!-- toc:begin -->
**Contents**

- [Supported platforms](#supported-platforms)
- [Features](#features)
  - [A device's life in MyDM](#a-devices-life-in-mydm)
- [User guides](#user-guides)
- [Running it](#running-it)
  - [Verifying the image](#verifying-the-image)
  - [Ports](#ports)
  - [Custom ports](#custom-ports)
  - [Docker Compose](#docker-compose)
  - [First start](#first-start)
  - [The -agents image for offline sites](#the--agents-image-for-offline-sites)
  - [docker run](#docker-run)
  - [From this repository](#from-this-repository)
- [Current status](#current-status)
- [Documents](#documents)
<!-- toc:end -->

## Supported platforms

| Platform | Status |
| --- | --- |
| Windows 10 and 11, Windows Server (lab-tested on 2022 and 2025) | Supported |
| Linux: Debian, Ubuntu, RHEL family, Fedora, openSUSE, Alpine, Yocto Project images | Supported |
| Android 8 and later | Supported |
| FreeBSD 14 and later | Lab-tested, no CI build yet ([design](docs/design/freebsd-agent.md), [guide](docs/FREEBSD.md)) |
| ChromeOS (managed Chromebooks) | Planned ([design](docs/design/chromeos.md)) |

## Features

Everything listed is built and on `main`; each name links to its description in [`FEATURES.md`](FEATURES.md). Planned work: [`TODO.md`](TODO.md).

| Area | Features |
| --- | --- |
| [Server and platform](FEATURES.md#server-and-platform) | [One container server](FEATURES.md#one-container-server) · [Updates from the console](FEATURES.md#updates-from-the-console) · [Versioned APIs](FEATURES.md#versioned-apis) · [MQTT push](FEATURES.md#mqtt-push) · [Languages](FEATURES.md#languages) |
| [Enrollment and provisioning](FEATURES.md#enrollment-and-provisioning) | [One-line install for Windows and Linux](FEATURES.md#one-line-install-for-windows-and-linux) · [Android enrollment](FEATURES.md#android-enrollment) · [Agent self-update](FEATURES.md#agent-self-update) · [Older Windows versions](FEATURES.md#older-windows-versions) · [Unenroll keeping the hardening](FEATURES.md#unenroll-keeping-the-hardening) · [Sign in with a MyDM account](FEATURES.md#sign-in-with-a-mydm-account) · [Kiosks](FEATURES.md#kiosks) |
| [Network boot](FEATURES.md#network-boot) | [Network boot installs](FEATURES.md#network-boot-installs) · [Reinstall and recovery](FEATURES.md#reinstall-and-recovery) · [Boot menu with IPv4 and IPv6](FEATURES.md#boot-menu-with-ipv4-and-ipv6) |
| [Policies and hardening](FEATURES.md#policies-and-hardening) | [Policies and groups](FEATURES.md#policies-and-groups) · [Windows and Linux settings](FEATURES.md#windows-and-linux-settings) · [Android settings and commands](FEATURES.md#android-settings-and-commands) · [Setting types by platform](FEATURES.md#setting-types-by-platform) · [Policy templates](FEATURES.md#policy-templates) · [CIS hardening templates](FEATURES.md#cis-hardening-templates) · [Administrative Templates](FEATURES.md#administrative-templates) · [Compare and merge policies](FEATURES.md#compare-and-merge-policies) · [Branding images](FEATURES.md#branding-images) · [Icon styles](FEATURES.md#icon-styles) |
| [Apps and updates](FEATURES.md#apps-and-updates) | [App store and install progress](FEATURES.md#app-store-and-install-progress) · [Desktop applications](FEATURES.md#desktop-applications) · [Upstream app updates](FEATURES.md#upstream-app-updates) · [Application templates](FEATURES.md#application-templates) · [Package browser](FEATURES.md#package-browser) · [F-Droid and Google Play apps](FEATURES.md#f-droid-and-google-play-apps) · [Windows updates from the offline catalog](FEATURES.md#windows-updates-from-the-offline-catalog) · [Built-in WSUS endpoint](FEATURES.md#built-in-wsus-endpoint) · [Driver updates](FEATURES.md#driver-updates) · [Business hours and update timing](FEATURES.md#business-hours-and-update-timing) · [Nightly cleanup](FEATURES.md#nightly-cleanup) |
| [Security](FEATURES.md#security) | [Signing and key rotation](FEATURES.md#signing-and-key-rotation) · [Certificates and mutual TLS](FEATURES.md#certificates-and-mutual-tls) · [Wrong device clocks](FEATURES.md#wrong-device-clocks) · [Credential vault](FEATURES.md#credential-vault) · [BitLocker recovery keys](FEATURES.md#bitlocker-recovery-keys) · [Disk encryption and startup PIN](FEATURES.md#disk-encryption-and-startup-pin) · [Settings sync](FEATURES.md#settings-sync) · [Temporary admin rights](FEATURES.md#temporary-admin-rights) · [App allow and block lists](FEATURES.md#app-allow-and-block-lists) · [Windows service hardening](FEATURES.md#windows-service-hardening) · [Access control and sign-in](FEATURES.md#access-control-and-sign-in) · [Audit log](FEATURES.md#audit-log) · [Quiet to strangers and bans](FEATURES.md#quiet-to-strangers-and-bans) |
| [Inventory and compliance](FEATURES.md#inventory-and-compliance) | [Device inventory](FEATURES.md#device-inventory) · [Security tools inventory](FEATURES.md#security-tools-inventory) · [Container inventory](FEATURES.md#container-inventory) · [Compliance profiles](FEATURES.md#compliance-profiles) |
| [Admin tools](FEATURES.md#admin-tools) | [Web console](FEATURES.md#web-console) · [Admin command line](FEATURES.md#admin-command-line) · [Scripts and commands](FEATURES.md#scripts-and-commands) · [Settings page](FEATURES.md#settings-page) · [System status page](FEATURES.md#system-status-page) · [Device users](FEATURES.md#device-users) · [Desktop tray app](FEATURES.md#desktop-tray-app) |

### A device's life in MyDM

From enrollment to retirement; each step links to the guide with its own, more detailed lifecycle
diagram.

```mermaid
flowchart LR
  E["Enroll<br/>one-liner, QR, network boot"] --> M["Managed<br/>signed policies, apps,<br/>commands, reports"]
  M --> M
  M --> U["Unenroll or wipe<br/>command, or offline code"]
  M --> R["Re-enrolled or reinstalled<br/>(same hardware)"]
  U --> X["Retired<br/>certificates revoked"]
  R --> X
```

Lifecycle diagrams by feature: [enrollment and device records](ARCHITECTURE.md#72-flows),
[certificates](ARCHITECTURE.md#73-certificate-lifecycle), [policies and rollouts](ARCHITECTURE.md#91-policy-pipeline),
[commands](ARCHITECTURE.md#93-commands), [key rotation](ARCHITECTURE.md#12-key-rotation),
[apps and app store](docs/APP-STORE.md#how-an-app-reaches-the-store), [app control](docs/APP-CONTROL.md#the-safe-way-to-start),
[temporary admin rights](docs/WINDOWS-LINUX.md#temporary-admin-rights), [local admin passwords and BitLocker keys](docs/WINDOWS-LINUX.md#managing),
[offline codes](docs/OFFLINE-CODES.md#using-a-code-for-the-challenge), [network boot](docs/NETBOOT.md#the-network-boot-page) and [its Bazzite installs](docs/NETBOOT.md#bazzite-and-other-bootc-images),
[compliance actions](docs/WEB-ADMIN.md#compliance-actions-and-network-quarantine) and
[agent updates](docs/design/agent-and-server-updates-from-the-console.md).

## User guides

| Guide | What it covers |
| --- | --- |
| [The web admin console](docs/WEB-ADMIN.md) | Signing in (single sign-on, local accounts with TOTP or security keys), every console page: devices, policies, groups, apps, enrollment, keys, access, audit |
| [Windows service hardening](docs/SERVICE-HARDENING.md) | Turning Windows services off with templates or by hand, overrides per group, protected and critical services, safe apply, the fleet's services and their findings, protecting the MyDM agent |
| [The admin command line](docs/ADMIN-CLI.md) | `mydmctl`: sign in, manage devices, groups, policies and templates, enrollment, apps, updates, network boot, users and settings from a terminal or script |
| [Enrolling Android devices](docs/ANDROID-ENROLLMENT.md) | QR code on a factory-reset phone, adb for the lab, what happens after enrollment, troubleshooting |
| [Managing Android devices](docs/ANDROID-MANAGEMENT.md) | Policies, groups and rollback, apps, kiosk, remote actions, offline unlock codes, compliance and inventory |
| [Windows and Linux devices](docs/WINDOWS-LINUX.md) | One-line install and enrollment, the tray, the settings the desktop agent applies, temporary admin rights, the vault and BitLocker keys |
| [FreeBSD devices](docs/FREEBSD.md) | One-line install on FreeBSD, the rc.d service, pf, sysctl, rc.conf, packages and system updates (in development) |
| [App store management](docs/APP-STORE.md) | Adding apps from Chocolatey, NuGet, winget, apt repositories, yum/dnf (rpm) repositories, Alpine (apk) repositories, F-Droid and Google Play; searching feeds and type-ahead suggestions (`zip` finds NanaZip, 7-Zip…); offering apps in the store; what users see while an app installs on Windows, GNOME, KDE Plasma, Xfce and Android |
| [Scripts and commands](docs/SCRIPTS.md) | The script library with versions and second-admin approval, running scripts and free commands on devices and groups, policy scripts at startup, sign-in or on a schedule, run history and output |
| [Settings sync](docs/USER-SYNC.md) | Letting people sync their own settings, bookmarks and developer logins between their devices, end-to-end encrypted: policy, linking, limits, conflicts, resets, `mydmctl user-sync` |
| [Offline codes and break-glass codes](docs/OFFLINE-CODES.md) | Leaving a kiosk or unenrolling with no network and a wrong clock: codes for the challenge, break-glass codes in the vault |
| [Kiosks](docs/KIOSK.md) | Locking Windows, Linux and Android devices to one app or a few: templates, the kiosk settings, who gets the kiosk, automatic sign-in, leaving a kiosk from the console or offline with a code, troubleshooting |
| [Application allow and block lists](docs/APP-CONTROL.md) | Allow and block lists per policy, training on a group or one device to get a suggested list, approving and linking apps, keeping listed apps updated through the feeds, notifications and exceptions |
| [CIS hardening templates](docs/CIS-HARDENING.md) | The Level 1 and Level 2 templates per platform, what they enforce and what they only check |
| [Installing and recovering PCs from the network](docs/NETBOOT.md) | PXE boot through netboot.xyz: pairing a new machine from the console, enrollment codes, Ubuntu, Rocky, Bazzite (bootc) and Windows installs, reinstalling a known device back to its group, apps and accounts |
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
      MDM_DEFAULT_FEEDS: ${MDM_DEFAULT_FEEDS:-all} # new installation: every public feed preset; none
      MDM_DEMO: ${MDM_DEMO:-0}                     # 1: demo data and a demo / demo Owner (trying out only)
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

### First start

On the first start of a new installation (no console account, device, group or policy yet), `mdm-api` adds every public feed preset as a feed (Chocolatey, winget, Debian, Ubuntu, Rocky, Alma, EPEL, Fedora, Alpine, the Microsoft, VS Code, Docker and Google Chrome repositories, F-Droid), as **Start from a preset** on the App updates page would. Feeds need `MDM_STAGING=connected` before anything is downloaded; once staging is connected it reads each feed's index on its poll interval (6 hours), a few hundred MB in all, so delete or disable the feeds you don't use. Private repositories that need a password or token are never added: add those by hand. `MDM_DEFAULT_FEEDS=none` starts without feeds. Feeds you delete don't come back, and an upgraded installation gets none.

#### Trying it out: demo mode

`MDM_DEMO=1` on a new installation adds, once:

- the console account **demo** with the password **demo**, an Owner; two-step sign-in becomes optional (Settings, **Require two-step sign-in**) so it signs in with the password alone;
- eight fictional device users (`alice.tan` to `hana.sato`, addresses at `example.org`);
- three empty device groups, **Windows devices**, **Linux devices** and **Android devices**, each waiting for that platform's devices: create an enrollment token (one-liner or QR code) for the group and its platform on the **Enrollment** page.
- sample apps for the App Store: **Notepad++** and **WinMerge** on the Windows group, and their Linux equivalents **Geany** and **Meld** on the Linux group (from the application template *Development (open source)*), tracked from the winget, Ubuntu 24.04 universe and EPEL 9 feeds with automatic approval and no quarantine. They appear in the App Store once staging is connected and has fetched a first version;
- three kiosk groups, **Windows kiosks**, **Linux kiosks** and **Android kiosks**. Each gets its kiosk policy from the kiosk templates (Windows and Linux auto-logon kiosk, hardened Android kiosk) as soon as you have set up the signing keys; until then the policies wait unpublished. Change the kiosk app in the policy before you enroll a kiosk.
- the Windows clean-up policies on the **Windows devices** group, from the existing templates: **Remove preinstalled apps**, **Remove OneDrive, Office and Copilot** and **Turn off telemetry**, also published once the signing keys are set up. Apps they remove don't come back when you drop the policy.
- a theme, the **MyDM theme** policy on the three device groups: a wallpaper of hills under a blue sky with the MyDM mark (drawn by MyDM), used as desktop wallpaper, lock screen (on Windows 7: the sign-in background) and screensaver, and as home and lock screen on Android, published with the other policies once the signing keys are set up;
- service hardening on **Windows devices** and **Windows kiosks**: the template **Turn off unneeded services (Windows workstations)** turns off services such as Remote Registry, UPnP and the Xbox services and locks the MyDM agent against local administrators, with its watchdog ([Windows service hardening](docs/SERVICE-HARDENING.md)); published with the other policies once the signing keys are set up. Dropping it puts the services and the agent's permissions back.
- network boot install profiles: MyDM ships no installation media, so the first boot image of each OS family you upload on the **Network boot** page (Ubuntu, Rocky or Debian; Windows) gets an install profile with default settings, and machines installed with it join **Linux devices** or **Windows devices**. Network boot itself needs `MDM_NETBOOT_URL` and your DHCP server's PXE options ([guide](docs/NETBOOT.md)).

Demo mode is for evaluating MyDM on a test machine: never expose a demo server, and before real use delete the `demo` account and turn two-step sign-in back on. While the variable is set, every start logs a warning as long as the account is enabled; on an existing installation the variable adds nothing.

```sh
MDM_DEMO=1 docker compose --env-file mdm.env up -d   # then sign in at http://<host>:8080 as demo / demo
```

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
| [`FEATURES.md`](FEATURES.md) | What MyDM does, feature by feature |
| [`PLAN.md`](PLAN.md) | The build plan: goals, phases in order, working rules |
| [`docs/design/`](docs/design/README.md) | How each part works: one design document per area |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Components, trust boundaries, flows, resolved and open decisions |
| [`TODO.md`](TODO.md) | Every work item with a checkbox, by phase; branches waiting to merge |
| [`AGENTS.md`](AGENTS.md) | Rules and conventions for the AI agents that build MyDM |
| [`LICENSE`](LICENSE) | Licence: GNU LGPL version 3 only |
| [`LICENSE.GPL-3.0`](LICENSE.GPL-3.0) | The GNU GPL version 3, which the LGPL version 3 builds on |
| [`NOTICE`](NOTICE) | Copyright, the additional attribution terms (GPL v3 section 7(b)) every copy must keep, third-party material |
