# MyDM — offline-first device management

MyDM (My Device Management) is a self-hosted MDM for **Windows, Linux and Android** that keeps working without the internet. One container plus PostgreSQL runs the server; devices verify everything they receive (Ed25519-signed policies, commands and updates under an offline trust root) and keep enforcing their policy when the server is out of reach.

![Devices in the web console](docs/images/console-devices.png)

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
| FreeBSD 14 and later | Lab-tested on 14.5, packages built in CI ([design](docs/design/freebsd-agent.md), [guide](docs/FREEBSD.md)) |
| ChromeOS (managed Chromebooks) | Planned ([design](docs/design/chromeos.md)) |

## Features

Everything listed is built and on `main`; each name links to its description in [`FEATURES.md`](FEATURES.md). What works on each operating system, release by release: [`OPERATING-SYSTEMS.md`](OPERATING-SYSTEMS.md); every setting type and where it works: [`SETTING-TYPES.md`](SETTING-TYPES.md). Planned work: [`TODO.md`](TODO.md).

| Area | Features |
| --- | --- |
| [Server and platform](FEATURES.md#server-and-platform) | [One container server](FEATURES.md#one-container-server) · [Updates from the console](FEATURES.md#updates-from-the-console) · [Versioned APIs](FEATURES.md#versioned-apis) · [MQTT push](FEATURES.md#mqtt-push) · [Languages](FEATURES.md#languages) |
| [Enrollment and provisioning](FEATURES.md#enrollment-and-provisioning) | [One-line install for Windows and Linux](FEATURES.md#one-line-install-for-windows-and-linux) · [Android enrollment](FEATURES.md#android-enrollment) · [Removal requests](FEATURES.md#removal-requests) · [Agent self-update](FEATURES.md#agent-self-update) · [Older Windows versions](FEATURES.md#older-windows-versions) · [Unenroll keeping the hardening](FEATURES.md#unenroll-keeping-the-hardening) · [Sign in with a MyDM account](FEATURES.md#sign-in-with-a-mydm-account) · [Kiosks](FEATURES.md#kiosks) |
| [Network boot](FEATURES.md#network-boot) | [Network boot installs](FEATURES.md#network-boot-installs) · [Reinstall and recovery](FEATURES.md#reinstall-and-recovery) · [Boot menu with IPv4 and IPv6](FEATURES.md#boot-menu-with-ipv4-and-ipv6) |
| [Policies and hardening](FEATURES.md#policies-and-hardening) | [Policies and groups](FEATURES.md#policies-and-groups) · [Windows and Linux settings](FEATURES.md#windows-and-linux-settings) · [Network drives and shortcuts](FEATURES.md#network-drives-and-shortcuts) · [Android settings and commands](FEATURES.md#android-settings-and-commands) · [Setting types by platform](FEATURES.md#setting-types-by-platform) · [Policy templates](FEATURES.md#policy-templates) · [CIS hardening templates](FEATURES.md#cis-hardening-templates) · [Administrative Templates](FEATURES.md#administrative-templates) · [Compare and merge policies](FEATURES.md#compare-and-merge-policies) · [Branding images](FEATURES.md#branding-images) · [Icon styles](FEATURES.md#icon-styles) |
| [Apps and updates](FEATURES.md#apps-and-updates) | [App store and install progress](FEATURES.md#app-store-and-install-progress) · [Desktop applications](FEATURES.md#desktop-applications) · [Upstream app updates](FEATURES.md#upstream-app-updates) · [Application templates](FEATURES.md#application-templates) · [Container hosts and GitLab runners](FEATURES.md#container-hosts-and-gitlab-runners) · [Package browser](FEATURES.md#package-browser) · [F-Droid and Google Play apps](FEATURES.md#f-droid-and-google-play-apps) · [Windows updates from the offline catalog](FEATURES.md#windows-updates-from-the-offline-catalog) · [Built-in WSUS endpoint](FEATURES.md#built-in-wsus-endpoint) · [Driver updates](FEATURES.md#driver-updates) · [Business hours and update timing](FEATURES.md#business-hours-and-update-timing) · [Nightly cleanup](FEATURES.md#nightly-cleanup) |
| [Security](FEATURES.md#security) | [Signing and key rotation](FEATURES.md#signing-and-key-rotation) · [Certificates and mutual TLS](FEATURES.md#certificates-and-mutual-tls) · [Wrong device clocks](FEATURES.md#wrong-device-clocks) · [Devices out of contact](FEATURES.md#devices-out-of-contact) · [Credential vault](FEATURES.md#credential-vault) · [Remote password reset](FEATURES.md#remote-password-reset) · [BitLocker recovery keys](FEATURES.md#bitlocker-recovery-keys) · [Disk encryption and startup PIN](FEATURES.md#disk-encryption-and-startup-pin) · [Settings sync](FEATURES.md#settings-sync) · [Temporary admin rights](FEATURES.md#temporary-admin-rights) · [App allow and block lists](FEATURES.md#app-allow-and-block-lists) · [Windows service hardening](FEATURES.md#windows-service-hardening) · [Access control and sign-in](FEATURES.md#access-control-and-sign-in) · [Audit log](FEATURES.md#audit-log) · [Single sign-on for web apps](FEATURES.md#single-sign-on-for-web-apps) · [Silent sign-in to web apps on managed devices](FEATURES.md#silent-sign-in-to-web-apps-on-managed-devices) · [Quiet to strangers and bans](FEATURES.md#quiet-to-strangers-and-bans) |
| [Inventory and compliance](FEATURES.md#inventory-and-compliance) | [Device inventory](FEATURES.md#device-inventory) · [Security tools inventory](FEATURES.md#security-tools-inventory) · [Container inventory](FEATURES.md#container-inventory) · [Games inventory](FEATURES.md#games-inventory) · [Compliance profiles](FEATURES.md#compliance-profiles) |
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
[compliance actions](docs/WEB-ADMIN.md#compliance-actions-and-network-quarantine), [driver updates](docs/DRIVER-UPDATES.md#which-drivers-get-replaced) and
[agent updates](docs/design/agent-and-server-updates-from-the-console.md).

## User guides

| Guide | What it covers |
| --- | --- |
| [The web admin console](docs/WEB-ADMIN.md) | Signing in (single sign-on, local accounts with TOTP or security keys), every console page: devices, policies, groups, apps, enrollment, keys, access, audit |
| [Listening ports](docs/LISTENING-PORTS.md) | See which programs on Windows and Linux wait for other machines, learn which ports are used, and close the rest |
| [Admin runbook](docs/ADMIN-RUNBOOK.md) | For the person who runs the server: what to check every day, week, month and year, routine work with a key calendar, and what to do when something goes wrong, from a server that doesn't start to a lost device, a leaked key and a restore |
| [Ransomware protection](docs/RANSOMWARE-PROTECTION.md) | Stopping programs that destroy files: reporting first, allowed programs, decoy files, cutting a device off, incidents and what to do after an attack |
| [Antivirus products](docs/ANTIVIRUS.md) | PCs protected by Norton, Kaspersky, ClamAV or another product than Defender: what MyDM shows, the compliance rule, suites with their own firewall, when a product blocks the agent |
| [Windows service hardening](docs/SERVICE-HARDENING.md) | Turning Windows services off with templates or by hand, overrides per group, protected and critical services, safe apply, the fleet's services and their findings, protecting the MyDM agent |
| [The admin command line](docs/ADMIN-CLI.md) | `mydmctl`: sign in, manage devices, groups, policies and templates, enrollment, apps, updates, network boot, users and settings from a terminal or script |
| [Enrolling Android devices](docs/ANDROID-ENROLLMENT.md) | QR code on a factory-reset phone, adb for the lab, what happens after enrollment, troubleshooting |
| [Managing Android devices](docs/ANDROID-MANAGEMENT.md) | Policies, groups and rollback, apps, kiosk, remote actions, offline unlock codes, compliance and inventory |
| [Windows and Linux devices](docs/WINDOWS-LINUX.md) | One-line install and enrollment, the tray, the settings the desktop agent applies, temporary admin rights, the vault and BitLocker keys |
| [Linux sign-in with directory accounts](docs/LINUX-DIRECTORY-SIGNIN.md) | Entra ID or OpenID Connect accounts on Linux through Himmelblau, authd or SSSD: the app registration, the setting, admins and SSH, undoing it |
| [Container hosts and GitLab runners](docs/CONTAINER-HOSTS.md) | k3s on Linux, Rancher Desktop on Windows, Docker and Podman, a GitLab Runner with a pod per job, the runner's token, build tools, updates, limits |
| [FreeBSD devices](docs/FREEBSD.md) | One-line install on FreeBSD, the rc.d service, pf, sysctl, rc.conf, packages and system updates |
| [App store management](docs/APP-STORE.md) | Adding apps from Chocolatey, NuGet, winget, apt repositories, yum/dnf (rpm) repositories, Alpine (apk) repositories, FreeBSD (pkg) repositories, F-Droid and Google Play; searching feeds and type-ahead suggestions (`zip` finds NanaZip, 7-Zip…); offering apps in the store; what users see while an app installs on Windows, GNOME, KDE Plasma, Xfce and Android |
| [First start and demo mode](docs/FIRST-RUN.md) | What a new server sets up by itself, the signing keys and the rest you set up, demo mode's two stages and following or resuming them |
| [Agent and server updates](docs/UPDATES.md) | The publisher's agent index, signed agent releases, rollout per group, trial, A/B test, Promote and stages, server image updates |
| [Driver updates](docs/DRIVER-UPDATES.md) | Drivers for Windows PCs from the Microsoft Update Catalog through MyDM, and driver packages for Linux and FreeBSD from your feeds: approve, offer, roll back or block per group, add by hand |
| [Branch sites and edges](docs/BRANCH-SITES.md) | Content caches on branch networks: sites, adding and running an edge, reports from devices and revoking |
| [Ports and firewall](docs/PORTS.md) | Every port, opening only PXE, HTTPS and MQTT, custom ports, what happens when one is closed |
| [Behind your own reverse proxy](docs/REVERSE-PROXY.md) | Console and devices on port 443 through Nginx Proxy Manager |
| [Web apps](docs/WEB-APPS.md) | Web sites installed as apps: the catalogue, icons, the Web app setting, what devices do |
| [Scripts and commands](docs/SCRIPTS.md) | The script library with versions and second-admin approval, running scripts and free commands on devices and groups, policy scripts at startup, sign-in or on a schedule, run history and output |
| [Settings sync](docs/USER-SYNC.md) | Letting people sync their own settings, bookmarks and developer logins between their devices, end-to-end encrypted: policy, linking, limits, conflicts, resets, `mydmctl user-sync` |
| [Stacked policies and the untrusted device template](docs/STACKED-POLICIES.md) | Building a policy on templates and other policies, exceptions with reasons, relaxed compliance checks, dependencies and refreshing them, the untrusted device template |
| [Network troubleshooter and the MyDM connection](docs/NETWORK-TROUBLESHOOTER.md) | Keeping devices able to reach MyDM, resolved or pinned addresses, what the agent checks and relaxes when MyDM is lost, reports |
| [Offline codes and break-glass codes](docs/OFFLINE-CODES.md) | Leaving a kiosk or unenrolling with no network and a wrong clock: codes for the challenge, break-glass codes in the vault |
| [Replacing and resetting devices](docs/REPLACE-AND-RESET.md) | Moving a person to a new PC or phone with the same setup, clearing an old one: wiping a phone, Reset this PC on Windows, reinstalling from the network, what to save first |
| [Kiosks](docs/KIOSK.md) | Locking Windows, Linux and Android devices to one app or a few: templates, the kiosk settings, who gets the kiosk, automatic sign-in, leaving a kiosk from the console or offline with a code, troubleshooting |
| [Application allow and block lists](docs/APP-CONTROL.md) | Allow and block lists per policy, training on a group or one device to get a suggested list, approving and linking apps, keeping listed apps updated through the feeds, notifications and exceptions |
| [CIS hardening templates](docs/CIS-HARDENING.md) | The CIS Level 1 and Level 2, Microsoft baseline, NIST SP 800-53, PCI DSS and DISA STIG templates per platform, what they enforce and what they only check, and merging two so the stricter value wins |
| [Installing and recovering PCs from the network](docs/NETBOOT.md) | PXE boot through netboot.xyz: pairing a new machine from the console, enrollment codes, Ubuntu, Rocky, Bazzite (bootc) and Windows installs, reinstalling a known device back to its group, apps and accounts |
| [Wire contracts](docs/contracts/v1.md) | For developers: canonical JSON, signed envelopes, key manifests, policies, commands, the device API |

<p>
<img src="docs/images/console-policy.png" alt="Policy editor" width="49%">
<img src="docs/images/console-enroll-qr.png" alt="QR enrollment" width="49%">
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

Every published image is signed with [cosign](https://docs.sigstore.dev/) (keyless, by the GitHub Actions workflow that built it) and, from 26.12.15 on, carries an SBOM. Check an image before you run it (the same works for `docker.io/yplo/mydm`):

```sh
cosign verify ghcr.io/yplo/mydm:26.12.2 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/yplo/mydm/\.github/workflows/(ci|release|sign-images)\.yml@refs/(heads/main|tags/v.+)$'
```

### Ports

| Port | Protocol | Who connects | What it carries |
| --- | --- | --- | --- |
| 8080 | TCP (HTTP) | Admins' browsers and `mydmctl`, through a TLS reverse proxy outside a lab | Web console, first-run wizard and the admin API `/api/v1`; the status page while the server starts |
| 8081 | TCP (HTTP) | The reverse proxy, PXE clients, Windows Update | Enrollment scripts and agent downloads, certificate and revocation list addresses, network boot files `/boot/v1`, the built-in WSUS endpoint |
| 8443 | TCP (HTTPS, client certificates) | Devices, branch edges, remote staging | The device API over TLS pinned to your root CA: enrollment, sync, app downloads, reports, recovery. Not needed when devices come through your reverse proxy on 443 |
| 8883 | TCP (MQTT over TLS) | Devices | Push, so changes arrive in seconds. Optional: without it devices ask every 5 minutes |
| 69 | UDP (TFTP) | PXE clients | Network boot loaders and menus, only when `MDM_NETBOOT_TFTP_LISTEN` is set |
| 67, 4011 | UDP (proxyDHCP) | PXE clients | Which boot loader fits the machine, only when `MDM_NETBOOT_PROXYDHCP_LISTEN` is set |
| 5432 | TCP | The `mdm` container only | PostgreSQL; never expose it |

**To open only PXE, HTTPS and MQTT,** put a reverse proxy in front and open 443 and 8883, plus 69/udp and 8081 on the network you install machines on. 8080 and 8443 then stay internal, and the first run and web admin work over HTTPS: [how to set it up](docs/PORTS.md#only-pxe-https-and-mqtt). The same guide has a diagram of what happens [when a port is closed](docs/PORTS.md#when-a-port-is-closed).

MyDM doesn't run DHCP: for network boot, point your DHCP server's PXE options (next-server and boot file) at the MyDM host ([guide](docs/NETBOOT.md)). If it can't, MyDM can tell the machines itself ([proxyDHCP](docs/NETBOOT.md#letting-mydm-answer-proxydhcp), optional). The server never calls the internet, except `mdm-staging` (with `MDM_STAGING=connected`) reaching app feeds, the Microsoft Update Catalog and the agent index over HTTPS (443), directly or through a proxy.

### Custom ports

Every port can move, except that TFTP stays on 69/udp outside, because PXE firmware always asks there. When only the host side changes (`-p 9443:8443`), tell MyDM the outside address: `MDM_PUBLIC_URL` for the device API, `MDM_CONSOLE_URL` for the console, the setting **Push port (MQTT)** for push. Devices keep the address they enrolled with, so move the device port before you enroll them or keep the old one open. Every port with its variables: [Custom ports](docs/PORTS.md#custom-ports).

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
      MDM_ADMIN_TOKENS: ${MDM_ADMIN_TOKENS:-}      # optional; the first-run wizard makes the first Owner
      MDM_PUBLIC_URL: ${MDM_PUBLIC_URL:-}          # e.g. https://mdm.example:8443
      MDM_CONSOLE_URL: ${MDM_CONSOLE_URL:-}        # e.g. https://mdm.example
      MDM_TLS_NAMES: ${MDM_TLS_NAMES:-}            # e.g. mdm.example
      MDM_DEVICE_TLS_LISTEN: 0.0.0.0:8443
      # Behind a reverse proxy (HTTPS for the console and devices on 443): its address, or it gets no answer
      MDM_TRUSTED_PROXIES: ${MDM_TRUSTED_PROXIES:-}
      MDM_BOOTSTRAP_URL: ${MDM_BOOTSTRAP_URL:-}
      MDM_DEVICE_PROXY_KEYS: ${MDM_DEVICE_PROXY_KEYS:-}
      MDM_DEVICE_PROXY_CERT_DIR: ${MDM_DEVICE_PROXY_CERT_DIR:-}
      # Optional: app feeds, driver lookups and agent downloads from GitHub releases
      MDM_STAGING: ${MDM_STAGING:-off}             # connected
      MDM_DEFAULT_FEEDS: ${MDM_DEFAULT_FEEDS:-all} # new installation: every public feed preset; none
      MDM_DEMO: ${MDM_DEMO:-0}                     # 1: demo data and a demo / demo Owner (trying out only)
      # MDM_REGION: SG                               # organization's region; unset: from the first admin's browser
      # MDM_SETUP_CODE: lab1-lab2-lab3              # preset first-run setup code; unset: a new one in the log at each start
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
MDM_PUBLIC_URL=https://mdm.example:8443

docker compose --env-file mdm.env up -d               # or: podman compose --env-file mdm.env up -d
```

Then open `http://<host>:8080`, or your `https://` address if a reverse proxy is in front ([set `MDM_TRUSTED_PROXIES` first](docs/PORTS.md#first-run-and-web-admin-over-https)): a new installation shows the **first-run wizard**, which asks for the setup code from the container's log and creates the first administrator ([first start guide](docs/FIRST-RUN.md#the-first-run-wizard)). Sign in with that account ([web admin guide](docs/WEB-ADMIN.md)), then set up the offline trust root, signing keys and certificates ([server README, "Keys and secrets"](server/README.md#keys-and-secrets)). The published image already carries the publisher's agent-index key, so **Settings → Agent and server updates** can fetch agent packages from GitHub releases when staging is connected; offline sites use the `-agents` image or upload a bundle from the release page.

### First start

On the first start of a new installation (no console account, device, group or policy yet), `mdm-api` adds every public feed preset as a feed (Chocolatey, winget, Debian, Ubuntu, Rocky, Alma, EPEL, Fedora, Alpine, FreeBSD, the Microsoft, VS Code, Docker and Google Chrome repositories, F-Droid), as **Start from a preset** on the App updates page would. Feeds need `MDM_STAGING=connected` before anything is downloaded; once staging is connected it reads each feed's index on its poll interval (6 hours), a few hundred MB in all, so delete or disable the feeds you don't use. Private repositories that need a password or token are never added: add those by hand. `MDM_DEFAULT_FEEDS=none` starts without feeds. Feeds you delete don't come back, and an upgraded installation gets none.

#### Trying it out: demo mode

`MDM_DEMO=1` on a new installation sets up a complete demo server by itself, in two stages. The status page shows each step while it runs, and `GET /api/v1/setup` lists what each did; a restart carries on where it stopped.

**Stage 1: what any new server needs.**

- **Signing keys and certificates.** The supervisor runs the key ceremony itself, as `server/deploy/lab-setup.sh` does in the lab: an offline trust root and key manifest v1, the policy, command and vault keys, a root CA and the device identity, server TLS and edge intermediates. A release key for agent updates is made with them. The offline halves (trust root, root CA, release key) are made by `mydmctl keytool` outside `mdm-api` and kept in `demo-offline-keys/` on the data volume, so the server holds DEMO keys: never let a demo server manage real devices. Then it restarts the services with the CA pin and the device address `https://localhost:8443` (set `MDM_PUBLIC_URL` and `MDM_TLS_NAMES` yourself for devices on other machines). The log and the console's **About** page say that this is a demo server.
- **Internet access.** Staging reads every feed preset (Chocolatey, winget, Debian, Ubuntu, Rocky, Alma, EPEL, Fedora, Alpine, FreeBSD, F-Droid and the vendors' repositories), directly or through the proxy in `MDM_PROXY`, and records whether it got through.
- **The administrator** **demo** with the password **demo**, an Owner; two-step sign-in and the second administrator for Owner settings are off (Settings, **Require two-step sign-in**), so it signs in with the password alone.
- **Agent packages** from the project's signed agent index on GitHub (unless the image or the settings name another), and an **enrollment command per demo group**: the Windows and Linux one-liners are in `demo-offline-keys/enrollment-*.txt` on the data volume, valid for 7 days and 20 devices.

**Stage 2: the demo itself.**

- eight fictional device users, a fictional company name (Settings, **Organization**) and a fictional IT helpdesk, picked at random for the organization's **region** (Settings, **Language**, `locale.region`): the console fills the region in from your browser when you first sign in, or set `MDM_REGION` (e.g. `MDM_REGION=SG`) beforehand. Names come from `schema/demo/regions.json` (made up for each region, never real people or companies; addresses at `example.org`). The helpdesk number comes from a range the region's regulator reserves for fiction (for example +1 312 555 0142 in the US, +44 20 7946 0123 in the UK), or is the internal extension 4357 where a region has none. Until the region is known these, and the policies that show the helpdesk, wait. The helpdesk appears on the sign-in page (Settings, **Helpdesk**) and, through the **Workstation security** and **Phone security** policies, in the tray menu, the Device status window and the Android status screen's Help card;
- three device groups, **Windows devices**, **Linux devices** and **Android devices**, each waiting for that platform's devices (more enrollment tokens and QR codes on the **Enrollment** page);
- sample apps for the App Store from the real feeds, from the application templates: **Notepad++**, **WinMerge**, **Git**, **Python**, **LibreOffice**, **Firefox**, **Thunderbird**, **KeePassXC**, **7-Zip**, **VLC**, **PuTTY** and **Wireshark** on the Windows group (winget), and their Linux equivalents (Geany, Meld and the same apps where Linux has them) on the Linux group (Ubuntu 24.04 main and universe, Rocky 9 AppStream, EPEL 9), tracked with automatic approval and no quarantine; on Android, **Fennec**, **VLC**, **F-Droid** and **Nextcloud** tracked from F-Droid. They appear in the App Store once staging has fetched a first version;
- three kiosk groups, **Windows kiosks**, **Linux kiosks** and **Android kiosks**, each with its kiosk policy from the kiosk templates (Windows and Linux auto-logon kiosk, hardened Android kiosk). Change the kiosk app in the policy before you enroll a kiosk;
- the Windows clean-up policies on **Windows devices**: **Remove preinstalled apps**, **Remove OneDrive, Office and Copilot** and **Turn off telemetry**. Apps they remove don't come back when you drop the policy;
- a theme, the **MyDM theme** policy on the three device groups: a wallpaper of hills under a blue sky with the MyDM mark (drawn by MyDM), used as desktop wallpaper, lock screen (on Windows 7: the sign-in background) and screensaver, and as home and lock screen on Android;
- service hardening on **Windows devices** and **Windows kiosks**: the template **Turn off unneeded services (Windows workstations)** turns off services such as Remote Registry, UPnP and the Xbox services and locks the MyDM agent against local administrators, with its watchdog ([Windows service hardening](docs/SERVICE-HARDENING.md)). Dropping it puts the services and the agent's permissions back;
- the **Workstation security** policy on **Windows devices** and **Linux devices** (12-character passwords with lockout, screen lock after 10 minutes, firewall blocking inbound except Remote Desktop and SSH from `192.0.2.0/24`, a local admin password rotated every 30 days into the credential vault, temporary admin rights on request with the **Ask IT** tile, offline codes and a break-glass code for unenrolling, updates outside business hours 08:00 to 18:00 on weekdays) and the **Windows compliance baseline** and **Linux compliance baseline** templates; **Phone security** on **Android devices** (screen lock with a PIN or password, lock after 5 minutes, no factory reset, USB file transfer or extra users);
- three [waiting devices](docs/WEB-ADMIN.md#waiting-devices), **Android emulator**, **Windows VM** and **Linux VM**, each with its group and user: start an emulator (new or wiped) or a VM, choose **New code** under **Devices**, **Waiting devices**, and enroll it with the QR code or command shown there;
- a script library (**Clear the print queue**, **Free disk space**, **Disk usage report**, **Restart the network**, **Pending package updates**), three web apps (the MyDM project page, Wikipedia, OpenStreetMap), the branch site **Branch office** for the Windows and Linux groups (its edge is yours to install), and app control lists: **Blocked tools** (AnyDesk and qBittorrent, by publisher) and an empty allow list per desktop platform to train;
- **Linux boot images**: staging downloads the bundled netinstall images (Ubuntu 24.04 and 26.04 LTS, Debian 13, Rocky Linux 9 and 10, AlmaLinux 9 and 10, Fedora 45; about 13 GB, listed in `schema/boot-images/presets.json`), each checked against its distribution's signed checksum list with the signing key pinned in `schema/boot-images/keys/`, and adds them on the **Network boot** page. Windows media are never downloaded: upload your own. `MDM_DEMO_BOOT_IMAGES` adds images (`family|https ISO URL|SHA-256 or signed checksum list URL`, comma-separated) or, set to `none`, downloads none;
- three sample devices that show where apps came from (**SAMPLE-LAPTOP-1**, **SAMPLE-LAPTOP-2**, **sample-desktop-1**; asset tag `DEMO-SAMPLE`), added once Notepad++, WinMerge, 7-Zip and a Linux app are in the App Store (after 12 hours with whatever is there): open an app's page, **From policy to program**, or a sample device's **Where apps came from**. Feed, policy and installer are the demo's own; the devices and times are made up. What Notepad++, WinMerge and 7-Zip wrote was recorded from real installs on a Windows 11 PC; when the feed has a newer package than the recorded one, the program hashes are left out. One device is like an older agent that reports no traces, and each also has an app somebody installed by hand. They never sync, so commands to them stay waiting;
- network boot install profiles: the first boot image of each OS family (Ubuntu, Rocky or Debian; Windows) gets an install profile with default settings, and machines installed with it join **Linux devices** or **Windows devices**. Network boot itself needs `MDM_NETBOOT_URL` and your DHCP server's PXE options ([guide](docs/NETBOOT.md)).

Policies are published and assigned as soon as the signing keys exist, which on a demo server is a minute or two after the first start.

Demo mode is for evaluating MyDM on a test machine: never expose a demo server, never enroll real devices into it, and before real use start a new installation without `MDM_DEMO` (the demo's keys and root CA can't be turned into real ones). While the variable is set, every start logs a warning as long as the account is enabled; on an existing installation the variable adds nothing.

```sh
MDM_DEMO=1 MDM_STAGING=connected docker compose --env-file mdm.env up -d   # then sign in at http://<host>:8080 as demo / demo
```

The sample apps, agent packages and boot images need `MDM_STAGING=connected`: without it nothing is downloaded and those steps keep waiting. Set it later and start the containers again, and they carry on.

### The -agents image for offline sites

`<version>-agents` (and `latest-agents`) is the same server image with one extra layer: every agent package of that release (Windows MSIs, `.deb`, `.rpm` and static Linux builds for x86_64, aarch64 and i686, with the Linux desktop add-on) and the publisher's signed `agent-index.json` in `/usr/share/mdm/agents` (`MDM_AGENT_BUNDLE_DIR`).

| | Plain image (`latest`, `26.12.2`) | `-agents` image (`latest-agents`, `26.12.2-agents`) |
| --- | --- | --- |
| Server, console, device API | Same | Same |
| Agent packages | Downloaded from GitHub releases when first needed (needs `MDM_STAGING=connected` and internet access), or uploaded as an offline bundle under **Settings → Agent and server updates** | Inside the image; checked against the signed index at start and copied into the content store when a device, an install script or a rollout first needs one |
| Size | About 200 MB unpacked | About 120 MB more (the agent packages) |
| Use it for | Servers that can reach github.com | Air-gapped or offline sites, labs without internet |

Run it exactly like the plain image; only the tag changes, and nothing else needs setting ([moving an existing installation](docs/UPDATES.md#switch-to-the-image-with-the-agents-inside)):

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
  -e MDM_KEK -e MDM_PUBLIC_URL -e MDM_DEVICE_TLS_LISTEN=0.0.0.0:8443 \
  -p 8080:8080 -p 8081:8081 -p 8443:8443 -p 8883:8883 \
  -v mydm-data:/var/lib/mdm ghcr.io/yplo/mydm:latest
```

For network boot add `-e MDM_NETBOOT_URL=http://<host>:8081 -e MDM_NETBOOT_TFTP_LISTEN=0.0.0.0:1069 -p 69:1069/udp -e MDM_NETBOOT_DIR=/netboot -v <folder with the loaders>:/netboot:ro` (the container is not root, so it can't open port 69 itself everywhere); the loaders and the settings for UniFi, pfSense, OPNsense and OpenWrt are in the [network boot guide](docs/NETBOOT.md#setting-up-your-router). Every variable is listed in [`server/README.md`](server/README.md).

### From this repository

`deploy/compose.yml` builds the image from source (`MDM_AGENT_VERSION="$(sh scripts/server-version.sh)" podman compose -f deploy/compose.yml --env-file deploy/mdm.env up -d`; the variable is the version the server reports). On the development PC the lab server runs the same image: `sh server/deploy/lab-container.sh build && sh server/deploy/lab-container.sh up`. Building from source: Rust in `server/` (`cargo test --workspace`), the console in `console/` (`npm install && npm test && npm run build`), Android in `android/` (`./gradlew :core:test :app:assembleOfflineDebug` with JDK 17). Details in [`AGENTS.md`](AGENTS.md) §5.

## Current status

Releases are named by date (`yy.m.d`) and published on the [GitHub releases page](https://github.com/yplo/mydm/releases) with the images `ghcr.io/yplo/mydm` and `yplo/mydm` on Docker Hub. Installations from **26.12.15** (the baseline release) on upgrade in place: [`docs/UPGRADING.md`](docs/UPGRADING.md); what changed in each release is in [`CHANGELOG.md`](CHANGELOG.md).

Where the build plan stands (27 Dec 2026; [`PLAN.md`](PLAN.md) lists only the phases that still have open work):

- **Built and tested in the lab:** the core platform, the admin console, the Android agent (fully managed, personal and company-owned work profiles, kiosk, company Wi-Fi, compliance checks, install prompts), the Windows and Linux agent with the App Store and the tray, the FreeBSD agent, network boot installs, and the compliance engine with CIS, NIST, PCI DSS, STIG and Microsoft baseline templates.
- **Partly built:** updates and app feeds (Windows updates through the built-in WSUS endpoint, driver updates, Chocolatey, winget, apt, dnf, Alpine and F-Droid feeds), branch-site edges and remote staging.
- **Not started:** webhooks and the mesh network, the security review and go-live, clustering, multi-tenant provider features, file sync, Android AMAPI mode and remote assistance.

What is being built now, what waits on a review and every open item: [`TODO.md`](TODO.md).

## Documents

| File | What it holds |
| --- | --- |
| [`FEATURES.md`](FEATURES.md) | What MyDM does, feature by feature |
| [`OPERATING-SYSTEMS.md`](OPERATING-SYSTEMS.md) | What MyDM does on each operating system and release |
| [`SETTING-TYPES.md`](SETTING-TYPES.md) | Every setting type a policy can carry and the operating systems that carry it out |
| [`PLAN.md`](PLAN.md) | The build plan: goals, the phases with open work, working rules |
| [`docs/design/`](docs/design/README.md) | How each part works: one design document per area |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Components, trust boundaries, flows, resolved and open decisions |
| [`TODO.md`](TODO.md) | Every open work item, by phase and area; branches waiting to merge |
| [`AGENTS.md`](AGENTS.md) | Rules and conventions for the AI agents that build MyDM |
| [`docs/BUILD-NOTES.md`](docs/BUILD-NOTES.md) | What was built, feature by feature, with lab results |
| [`docs/ENVIRONMENT.md`](docs/ENVIRONMENT.md) | Every environment variable of the server, agent and tray |
| [`LICENSE`](LICENSE) | Licence: GNU LGPL version 3 only |
| [`LICENSE.GPL-3.0`](LICENSE.GPL-3.0) | The GNU GPL version 3, which the LGPL version 3 builds on |
| [`NOTICE`](NOTICE) | Copyright, the additional attribution terms (GPL v3 section 7(b)) every copy must keep, third-party material |
