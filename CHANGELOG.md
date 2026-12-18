# Changelog

What changed in each MyDM release, newest first. Releases are named by date (`yy.m.d`, Singapore
time; [`AGENTS.md`](AGENTS.md) §5 "Releases and publishing"). What an admin must do when upgrading
is in [`docs/UPGRADING.md`](docs/UPGRADING.md); the full list of features is in
[`FEATURES.md`](FEATURES.md). The GitHub Release of each version starts with its section here.

<!-- toc:begin -->
**Contents**

- [26.12.19](#261219)
- [26.12.18](#261218)
- [26.12.16](#261216)
- [26.12.15](#261215)
<!-- toc:end -->

## 26.12.19

New Windows computers can be enrolled again while the agent's installers are unsigned, the home
page shows what needs attention, and devices refuse a server authority whose key leaked.

Upgrading from 26.12.18 runs by itself, with one database migration. To enroll Windows computers,
an Owner turns on one setting, described first below; the details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261219).

**Enrolling Windows computers**

- The Windows install command stopped with `agent MSI signature is not valid (NotSigned)`, because
  the release's MSIs carry no Authenticode signature. This release's MSIs are unsigned too. An
  Owner can now turn on **Allow an unsigned Windows agent** under **Settings → Devices → Enrollment
  and check-in** (off by default), then generate a new Windows command. The command still installs
  only a file whose SHA-256 the server wrote into it, and refuses a signature that is present but
  not valid.
- The console says so beforehand when a Windows command would stop, and the upgrade wizard checks
  it.

**Server and console**

- Needs attention on the home page: certificates and keys that end soon, approvals that wait, and
  commands that failed, with pages for failed commands and for password views to approve.
- Compliance over time: a daily summary per group, platform and profile, as a chart and a table.
  It starts empty after the upgrade.
- Numbers on the home page, the compliance pages and Security tools open the devices they count,
  and names of devices, groups, policies, apps, people and scripts are links where your role may
  open them. The device list can be filtered by group.
- App Store requests and password view requests show only the devices in your device groups.

**Agents**

- Windows, Linux and Android: a server certificate authority revoked because its key leaked is
  refused by its certificate and by its key.
- Linux and FreeBSD: files the agent writes for people can be read by them. GNOME now shows the
  wallpaper and lock screen and enforces the screen lock it already reported; people may have to
  sign out and in again. Scripts the agent runs now use umask 022.
- Windows: people can read the icons of web apps.
- Windows 7, 8 and 8.1: the tray starts again.
- FreeBSD: MyDM's root certificates are installed in the trust store.

## 26.12.18

The release planned as 26.12.17, with a signed Android app added. Of 26.12.17 only the server image
was published, without agents; use 26.12.18 instead.

Upgrading from 26.12.16 needs nothing by hand for most servers; the details are in
[`docs/UPGRADING.md`](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#261218).

**Server and console**

- The console opens on a home page: devices by platform and compliance, devices not seen for a
  while, and compliance profile rates.
- The root certificate authority can be replaced without losing a device, and the console shows
  when each authority and certificate ends and warns in time.
- Certificates MyDM issues carry the addresses of their issuer and revocation list, and the
  organization's name.
- Failing compliance rules across the whole fleet, with the devices behind each rule.
- Storage use per kind of content, and changed pass-through downloads in the console.
- Force an Android app's install now, from the console or `mydmctl`.
- Tracked apps get new versions again. In 26.12.16 they stopped with the error `pool timed out
  while waiting for an open connection`.
- Unsigned EXE and MSI uploads can be signed with a certificate from your own MyDM authority, and
  Windows devices trust it. It starts once you create the code-signing intermediate.
- New certificate authorities use stronger keys (ECDSA P-384), with an optional RSA 4096 chain for
  clients that need it. An authority can be withdrawn, and the server's own certificates last 47
  days and renew by themselves.
- MyDM's root certificates reach every Windows, Linux and Android device, in any group or none.
- An app's malware scan is repeated before automatic approval when the last one is old, and a feed
  that limits requests is checked again after the wait it asks for.
- The one-line enrollment commands install the newest agent right after a server update.
- Default agent policies are made without waiting for the first-run wizard.
- `mydmctl` commands for single sign-on and SAML; TortoiseGit and RabbitVCS in the development
  templates.

**Agents**

- Windows: MyDM and MyDM App Store have their icon in the Start menu again, and an MSI that
  registers no product (such as Firefox's) is no longer installed at every sync.
- Devices drop the policies of a group they are no longer in.
- Windows 7 and 8: the agent starts again. The agents of 26.12.15 and 26.12.16 don't start there.
- Android: the release has the agent app signed with MyDM's release key
  (`mydm-agent-26.12.18-offline-release.apk`).
- Android: kiosks with several apps get a new home screen, Android no longer asks which home app to
  use, location reports no longer come every minute, and downloads can be paused from the App Store,
  with a reminder before the pause ends.

## 26.12.16

The first full release since the baseline: server images, agent packages and the `-agents` image.
26.12.15 was published only as a server image, so this release also brings everything listed
under [26.12.15](https://github.com/yplo/mydm/blob/main/CHANGELOG.md#261215). Servers and devices
on 26.12.2 are reinstalled, not upgraded
([Baseline](https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md#baseline)).

**Server and console**

- Security fix: a device can download only the files that its own policies, commands and script
  runs name, or a current agent package. Before, a device that knew a file's hash could fetch
  another group's file.
- Serial console as an option in Linux network boot profiles, and guest tools as a way to add an
  app to a policy.
- Docker images carry an SBOM and a signature, and no build provenance.

**Agents**

- Virtual machines: the inventory shows whether a device is a virtual machine and on which host;
  new settings install the guest tools on Linux and Windows and turn on a serial console.
- TPM unlock of encrypted Linux drives: an interrupted rebuild of the start-up image is done
  again, and the packages it needs stay installed while it is in use.
- Windows: apps whose EXE installer only wraps an MSI can be removed again.

## 26.12.15

The **baseline release**. Its database starts from one baseline migration, and its agents and
packages carry only the `mydm-` names (`mydm-agent`, `mydm-tray`, `mydm-sync`, `MyDMAgent`,
`/var/lib/mydm`). Servers and devices on 26.12.2 are reinstalled, not upgraded
([Baseline](docs/UPGRADING.md#baseline)).

**Server and console**

- First-run wizard with a setup code, key setup in the browser (trust root and root CA made in the
  browser, recovery kit) and an upgrade wizard that shows these notes after an upgrade.
- A built-in default group and policy per platform (Windows, Linux, Android, FreeBSD) for
  devices enrolled without a group.
- Demo mode (`MDM_DEMO=1`) with sample users, groups, apps, kiosks and policies per region.
- Devices behind your own reverse proxy on port 443, and device addresses that need no DNS record.
- Remote staging machines (HTTPS or a carried folder for air-gapped sites), branch-site edges.
- Custom roles, an emergency Owner account, signing in as another console account, single sign-on
  with OpenID Connect and SAML 2.0 (Entra ID groups and app roles), and MyDM as an identity
  provider for web apps with silent sign-in on managed devices.
- Policy drafts, effective policy per device and group, compare and merge with "stricter wins",
  readiness checks and automatic setup of what settings need.
- Apps: catalog, feeds (Chocolatey, NuGet, winget, apt, yum/dnf, Alpine, F-Droid, FreeBSD pkg),
  application templates, dependencies and package sets, approval by install origin and install
  traces, apps that update themselves, quarantine and staged rollouts.
- Windows updates: built-in WSUS endpoint, catalog download by staging, shared approvals, driver
  updates from the Microsoft Update Catalog, or your own WSUS server.
- Compliance: CIS, Microsoft security baseline, NIST SP 800-53, PCI DSS and DISA STIG templates,
  compliance by framework and actions (notify, quarantine through RADIUS or NAC, lock, pause work
  apps).
- Inventory history, device locations and lost mode, replace device, storage budget, ingest queue
  and back-pressure for large fleets, encrypted backups with point-in-time restore.
- The console works at phone width, has a navigation tree, numbered pages, an API documentation
  page, and signs out after inactivity; the Enrollment page shows each system's one-liner with its
  own script hash.
- Admin command line `mydmctl` for everything in `/api/v1`.

**Agents**

- Windows and Linux on x86_64, aarch64 and i686, FreeBSD on x86_64 and aarch64, a separate agent
  for Windows 7, 8 and 8.1, and Yocto Project images.
- Full-screen App Store (WinUI 3 on Windows, web store elsewhere, Android), settings sync between
  a person's devices, temporary admin rights, offline unlock, unenroll and break-glass codes that
  don't trust the clock, signed server time.
- Credential vault, BitLocker recovery keys, disk encryption with a startup PIN, remote password
  reset, second factors and security keys at the OS sign-in, work accounts on the sign-in screen,
  Linux sign-in with directory accounts.
- App allow and block lists (App Control for Business, AppLocker, fanotify, Android), ransomware
  protection, service hardening, business hours for updates, install plans, download rules.
- Android work profiles for personal and company-owned phones, kiosk launcher, web app shortcuts,
  branding, location and lost mode.
- Container hosts (k3s, Helm charts, build tools) and runtimes (Visual C++, .NET).
