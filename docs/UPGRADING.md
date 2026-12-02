# Upgrading MyDM

What to do when you move an existing installation to a newer release. Every release adds a section
at the top: what changes for a running server, its devices and its settings, and anything you must
do by hand. Releases are named by date (`yy.m.d`, see [`AGENTS.md`](../AGENTS.md) §5 "Releases and
publishing").

## Next release (not released yet)

On `main` after 26.12.2; no new migrations so far.

- **The agent is now `mydm-agent`** (packages, files and services had the generic `mdm` name).
  Windows: `C:\Program Files\MyDM\mydm-agent.exe`, `mydm-tray.exe`, `mydm-credprov.dll` (service
  still `MyDMAgent`, same MSI product). Linux: packages `mydm-agent` and `mydm-agent-desktop`,
  `/usr/bin/mydm-agent` (`/usr/bin/mdm-agent` stays as a link), `mydm-agent.service`, tray
  `mydm-tray`. Release files `mydm-agent-<version>-…`; the Yocto recipe `mydm-agent`; the Android
  APK file `mydm-agent-<flavour>-<type>.apk`. Enrollment, state (`/var/lib/mdm`,
  `C:\ProgramData\MDM`) and the server are unchanged.
  - **Runs by itself:** approving the release on **Updates** moves agents over: the MSI upgrades in
    place, the .deb/.rpm replace `mdm-agent`, the old unit is stopped and removed, and a rollback
    still hands the device back to the older agent. Install scripts, manual agent uploads and
    `mdmctl keytool index-make` take both names.
  - **By hand:** scripts, monitoring checks and allow lists outside MyDM that name `mdm-agent`,
    `mdm-agent.service`, `mdm-tray.exe` or `mdm-credprov.dll`; static Linux installs (no .deb or
    .rpm) keep the old names until the one-line install is run again; Yocto images change at their
    next build; Linux devices whose upgrade rolled back need the one-line install once the release
    is fixed.
  - **Rolling back:** as for any agent release (halt it on **Updates**; a device that fails the
    health check returns to its older agent by itself).
  - Details per platform: [Windows and Linux guide](WINDOWS-LINUX.md#upgrading-from-v26122-or-older-agent-renamed-to-mydm-agent).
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
