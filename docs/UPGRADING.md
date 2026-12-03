# Upgrading MyDM

What to do when you move an existing installation to a newer release. Every release adds a section
at the top: what changes for a running server, its devices and its settings, and anything you must
do by hand. Releases are named by date (`yy.m.d`, see [`AGENTS.md`](../AGENTS.md) §5 "Releases and
publishing").

## Next release (not released yet)

On `main` after 26.12.2.

- **New licence: LGPL version 3 with attribution terms** (3 Dec 2026). MyDM moves from the LGPL
  2.1 only to the LGPL 3.0 only, plus additional terms under section 7(b) of the GPL v3 (in
  `NOTICE`): copies and derivatives must keep the source file headers and `NOTICE`, and name
  MyDM with its link in any legal notices they display. Releases up to 26.12.2 stay under the
  LGPL 2.1. The image now carries `LICENSE`, `LICENSE.GPL-3.0` and `NOTICE` in
  `/usr/share/doc/mydm/`, the .deb packages in `/usr/share/doc/<package>/`, the .rpm packages in
  `/usr/share/licenses/<package>/` and the MSI in `C:\Program Files\MyDM\` (`NOTICE.txt`,
  `LICENSE.txt`, `LICENSE.GPL-3.0.txt`, a new component of its own); the .rpm package's licence
  field reads `LGPL-3.0-only`.
  - **Runs by itself:** nothing changes in how the server, agents or packages work.
  - **By hand:** nothing. If you redistribute MyDM or a modified copy, read `NOTICE`.
  - **Rollback:** not affected; an older image or agent keeps the licence it shipped with.

- **The agent is now `mydm-agent`** (packages, files and services had the generic `mdm` name).
  Windows: `C:\Program Files\MyDM\mydm-agent.exe`, `mydm-tray.exe`, `mydm-credprov.dll` (service
  still `MyDMAgent`, same MSI product). Linux: packages `mydm-agent` and `mydm-agent-desktop`,
  `/usr/bin/mydm-agent` (`/usr/bin/mdm-agent` stays as a link), `mydm-agent.service`, tray
  `mydm-tray`. Release files `mydm-agent-<version>-…`; the Yocto recipe `mydm-agent`; the Android
  APK file `mydm-agent-<flavour>-<type>.apk`. State and log folders `C:\ProgramData\MyDM`,
  `/var/lib/mydm`, `/var/log/mydm` (install logs `enroll.log` there too); the Windows App Store
  finds the renamed tray. Yocto: `mydm-provision` and `/usr/lib/mydm/built-in`, state default
  `/var/lib/mydm`. The admin command line is `mydmctl` (below). Enrollment, the local sockets and
  the server are unchanged.
  - **Runs by itself:** approving the release on **Updates** moves agents over: the MSI upgrades in
    place, the .deb/.rpm replace `mdm-agent`, the old unit is stopped and removed, and a rollback
    still hands the device back to the older agent. The new service moves the old state and log
    folders to their new names at its first start and leaves a link (a junction on Windows) under
    each old name. Install scripts, manual agent uploads and `mydmctl keytool index-make` take
    both names.
  - **By hand:** scripts, monitoring checks and allow lists outside MyDM that name `mdm-agent`,
    `mdm-agent.service`, `mdm-tray.exe` or `mdm-credprov.dll`; static Linux installs (no .deb or
    .rpm) keep the old names until the one-line install is run again; Yocto images change at their
    next build (an image that keeps its state on a partition mounted at `/var/lib/mdm` sets
    `MDM_STATE_DIR = "/var/lib/mdm"`); Linux devices whose upgrade rolled back need the one-line
    install once the release is fixed. Tools that read `C:\ProgramData\MDM` or `/var/lib/mdm`
    keep working through the links; point them at the new folders when you can.
  - **Rolling back:** as for any agent release (halt it on **Updates**; a device that fails the
    health check returns to its older agent by itself).
  - Details per platform: [Windows and Linux guide](WINDOWS-LINUX.md#upgrading-from-v26122-or-older-agent-renamed-to-mydm-agent).
- **The admin command line is now `mydmctl`** (was `mdmctl`). Saved sign-ins carry over by
  themselves (`mdmctl.json` is read and copied to `mydmctl.json`), and the old `MDMCTL_*`
  variables still work beside the new `MYDMCTL_*`. By hand: install the new binary and change
  scripts that call `mdmctl` (or keep a link named `mdmctl`). Rolling back: the old binary still
  reads its own `mdmctl.json`. [Details](ADMIN-CLI.md#upgrading-from-mdmctl).
- New setting type `linux.apk_package@1` (Alpine packages from Alpine feeds). Older agents report
  it as not supported.
- **The app store is a full-screen app.** The tray menu's **App store** submenu is replaced by
  **Open App Store**: the WinUI 3 store (`C:\Program Files\MyDM\store\`, in MSIs built on Windows)
  on Windows 10 1809 and later, otherwise a web store the tray serves on a local address. Migration
  `20261202000160` adds the table `store_requests` (runs by itself). New optional setting fields
  that older agents ignore: `category`, `publisher`, `description` on `desktop.store_app@1`,
  `mdm.category` on `android.applications@1`, and `store_show_unapproved` on `mdm.agent_ui@1` (off
  by default: nothing changes unless you turn it on). Icons and descriptions come from the app
  catalogue the next time you publish a policy with store apps. Nothing to do by hand; older agents
  keep their tray menu. Rolling back the server leaves the new table unused.
- Feed presets for EPEL, Fedora and Alpine with their publishers' signing keys pinned; yum/dnf
  feeds can check each package's own signature.
- App allow and block lists on Windows now also write AppLocker rules, and Android learns from app
  launches in training mode.
- New setting **Push port (MQTT)** (`agent.mqtt_port`, default 8883; field `mqtt_port` of `mdm.agent_config@1`) for servers whose 8883 is mapped to another port outside. Nothing to do if you keep 8883. Agents released before this setting always use 8883. The managed `Settings: <group>` policies get the new field once, so every device syncs one new policy version after the upgrade.
- **Web apps** (contract §28; server part): migration `20261203000130` adds the table `web_apps`
  (runs by itself, expand only), new setting **Hosts allowed over plain http**
  (`web_apps.http_hosts`, Owner, empty) and the setting types `desktop.web_app@1` and
  `android.web_app@1`. Agents that don't know them report them unsupported (compliant); Windows
  and Linux agents from this release install required web apps. Nothing to
  do by hand. Rolling back leaves the table unused; an older server refuses to publish policies
  with the new types.
- **Policies can be deleted** (`DELETE /api/v1/policies/{id}`, **Delete policy** on the policy
  page, `mdmctl policies delete`). Migration `20261203000120` adds `policies.deleted_at` and
  `deleted_by` (runs by itself, expand only). A deleted policy is archived, not removed: refused
  while a device group has it assigned, and for the managed `Settings:` and `Drivers:` policies;
  its signed versions stay readable and its name is free again. Nothing to do by hand. Rolling
  back the server leaves the columns unused: an older server lists deleted policies again, as
  normal policies under their changed names (`<name> (deleted <time> <id>)`).
- `GET /api/v1/devices?counts=true` also returns `counts` (total, compliant, non-compliant, not
  seen for a day) for the whole filter; the console's Devices and Device users pages now page
  through the server instead of loading the first 200. Without `counts=true` the answer is
  unchanged.
- **Malware scan of staged packages** (off by default): migration `20261203000140` adds
  `app_feeds.visibility`, `app_sources.scan_mode` and the insert-only table `package_scans`, and
  migration `20261203000150` the rescan queue `package_scan_requests` (both run by itself, expand only; `mdm_staging` gets `SELECT, INSERT` on `package_scans` and full rights on the queue: on a separate staging
  host run `mdm-staging --db-grants <role>` again). New settings under **Malware scan**
  (`scan.*`) and the optional variable `MDM_CLAMD` (clamd address, locks `scan.clamd`). Nothing
  changes until an admin sets `scan.mode` to `warn` or `block` and gives a clamd address or a
  VirusTotal key. Rolling back leaves the columns and table unused; versions rejected for malware
  stay rejected. `deploy/compose.yml` has a new optional profile `scan` (a ClamAV container,
  started only with `--profile scan`) and passes `MDM_CLAMD` through.
- Images: `latest` now names the newest release only; builds of `main` are tagged `main`. Images are signed (cosign, keyless) with an SBOM and provenance; see the README, "Verifying the image".

## Every upgrade

1. **Back up the database** (`pg_dump -Fc`) and the content volume (`/var/lib/mdm`). The host
   updater `deploy/mdm-host-update.sh` does this for you and rolls back when the new image doesn't
   come up.
2. **Pull the new image** (`ghcr.io/yplo/mydm:<version>` or `yplo/mydm:<version>` on Docker Hub) and
   restart the `mdm` container. Database migrations run by themselves when `mdm-api` starts; they
   only add tables and columns (expand, then contract a release later), so the previous release
   keeps working against the migrated database if you have to roll back.
3. **Agents need nothing.** A newer server never breaks older agents: they keep their policy, and
   settings they don't know show as "not supported", never as failed. Roll the new agent out from
   the console's **Updates** page when you are ready.

## 26.12.2 (2 Dec 2026), from the 30 Nov 2026 build

The first release on the GitHub releases page. Earlier installs ran images built from `main`
(version `0.1.0`).

**Database.** 41 migrations, from `20261128000055_admx_templates` to `20261202000150_boot_image_arch`
(server settings, app updates and discovery, WSUS approvals, device users, compliance, user sign-in,
agent and server updates, feed search cache, driver updates, app allow and block lists, address
bans, boot image architectures). All additive; they run at start-up and take a few seconds on a lab
database. Back up first.

**Network and proxies.**
- Callers without a credential now get no answer on `/api/v1` and `/device/v1` (the connection is
  closed; setting `protection.answer`, default `drop`) or a bare `404` (`not_found`). Public routes
  (sign-in, enrollment, install scripts, discovery, network boot, WSUS) answer as before, under
  per-address limits; going over them bans the address for a while (**Settings → Banned clients**).
- **If a reverse proxy or load balancer sits in front of MyDM, list it in `MDM_TRUSTED_PROXIES`**
  (addresses or CIDR ranges). Requests that carry `X-Forwarded-For` or similar headers from any
  other address get the quiet answer and count as probing. Loopback is always trusted.
- Ports are unchanged: 8080 (console and API), 8081 (device HTTP, network boot, WSUS), 8443
  (device HTTPS), 8883 (MQTT), optional 69/udp (TFTP). See the [README](../README.md#ports).

**New environment variables** (all optional): `MDM_TRUSTED_PROXIES`, `MDM_DIAGNOSTIC_KEYS`
(see why a request is refused), `MDM_STAGING_DB_PASSWORD` (staging's own restricted database login,
recommended with `MDM_STAGING=connected`), `MDM_DRIVER_CATALOG_URL`, `MDM_AGENT_INDEX_URL` and
`MDM_AGENT_INDEX_KEYS` (the published image already carries the GitHub defaults). Every variable is
in [`server/README.md`](../server/README.md).

**Settings that used to be constants** are now on the console's **Settings** page with the old
values as defaults (session length, password rules, vault, enrollment, poll interval, branding,
proxy, app updates, cleanup, sizing). Nothing changes until you edit them. Values set through
environment variables (`MDM_VAULT_APPROVAL`, `MDM_VAULT_RETENTION_DAYS`, `MDM_VAULT_KEEP_MIN`,
`MDM_CONTENT_MAX_MB`) still win and lock the setting.

**Agent packages.**
- Versions jump from `0.x` to the date scheme (`26.12.2`). Agents compare versions part by part as
  numbers, so every older agent sees 26.12.2 as newer; nothing else changes.
- Packages are per processor (`x86_64`, `aarch64`, `i686`), with keys `<kind>-<arch>` (for example
  `msi-x86_64`, `deb-aarch64`); a release lists one package per architecture.
- On Linux the tray moved into its own package, `mdm-agent-desktop`, beside the headless
  `mdm-agent`; a signed release must list both.
- Servers can download agent packages from the publisher's signed index on GitHub when they are
  first needed (staging connected), or take them from the `-agents` image (`26.12.2-agents`) or an
  offline bundle from the release page (`mydm-agents-26.12.2-<arch|all>.tar.gz`), uploaded on the
  **Updates** page.

**Keys and secrets.** No new key a server holds. Releases are checked against the publisher's index
key (`index-1`), pinned in the image; you only set `agent_source.keys` if you publish your own
agents. Devices still trust only your own offline-signed agent releases.

**Rolling back.** Start the previous image against the backed-up database (or the migrated one: the
migrations only add). Agents that already updated stay on 26.12.2 until you publish an older
release for them; downgrades are never automatic.
