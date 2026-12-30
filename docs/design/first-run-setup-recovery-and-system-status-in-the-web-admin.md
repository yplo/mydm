# First-run setup, recovery and system status in the web admin

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [Who serves the page when nothing else runs](#who-serves-the-page-when-nothing-else-runs)
- [Slow is not down](#slow-is-not-down)
- [Getting in the first time](#getting-in-the-first-time)
- [Choice 1: new server](#choice-1-new-server)
- [Choice 2: add a high-availability server](#choice-2-add-a-high-availability-server)
- [Backups in the web admin](#backups-in-the-web-admin)
- [Choice 3: restore from a backup](#choice-3-restore-from-a-backup)
- [Choice 4: repair and upgrade](#choice-4-repair-and-upgrade)
- [Security rules for these pages](#security-rules-for-these-pages)
- [Build order (suggested)](#build-order-suggested)
- [Open decisions for the owner](#open-decisions-for-the-owner)
<!-- toc:end -->

Asked for by the owner (30 Nov 2026): every server lifecycle task is done in the browser, and **the admin never runs a script or a command** for it. The admin starts the `mdm` container (Podman or Docker Desktop, `compose up`, or an appliance VM image), opens the address it prints, and the web admin takes over: a new install, adding a high-availability node, restoring from a backup, and repairing or upgrading a server. The web admin also shows boot and upgrade progress, even while the API and the database are down. Build spec for the key ceremony and the upgrade wizard: [Key setup and upgrade wizards](key-setup-and-upgrade-wizards.md) (approved 13 Dec 2026). Status: step 1 (status page) and the first part of step 2 (the new-server wizard's setup code, Owner accounts, organization and sign-in security; `mdm-api/src/wizard.rs`, served by `mdm-api` behind the supervisor for now) are built; the rest is planned and needs the owner's approval of the open decisions below, and a security review (setup, key ceremonies, the unauthenticated status and setup endpoints).

## Who serves the page when nothing else runs

The admin API (`mdm-api`) needs the database and the unlocked KEK, so it can't serve setup, boot or repair. `mdm-supervisor` (PID 1 of the container) serves them itself, on the console port:

- **Supervisor states:** `unconfigured` → `setup` → `starting` → `running`, plus `locked` (waiting for the KEK to be unlocked), `upgrading`, `restoring`, `joining`, `repair` and `degraded`. The state and the step history are persisted in the supervisor's own volume (`/var/lib/mdm/system/`), so they survive restarts.
- **Routing:** while the state isn't `running`, the supervisor answers on 8080 itself: the setup wizard or the status page (a small static app built with the console, sharing its look), `/system/v1/*` and `/setup/v1/*`. Once `running`, it hands the port to `mdm-api` (or proxies to it) and serves only `/system/v1/status` beside it. Both APIs are versioned like the others (AGENTS.md rule 1).
- **A late answer is not an outage** (29 Dec 2026): the supervisor asks the API once a second (`front::Watch`). Once it has answered, requests go to it however long it takes; only a refused connection (its process has gone) or 30 seconds without an answer count as down, and then requests get `503` and the status is `degraded`. Before, a single check later than 2 seconds refused every request, which on a server short of memory happened many times an hour.
- **`GET /system/v1/status`** (public, no secrets): state, the version (only for a signed-in admin or API token), current step and its progress (`step`, `of`, a percentage when known, e.g. "Migrating the database: 12 of 31", "Copying content: 4.2 of 18 GB"), recent step log lines, health of each service, and for a cluster each node's state. **`GET /system/v1/events`** streams the same as server-sent events, without the version. The console shows a status banner and an **Upgrades and system** page from these, and covers the page with the server's status when the server is down ([Slow is not down](#slow-is-not-down)), then goes on when it returns.
- **Authentication without the API:** setup uses a one-time **setup code**. Afterwards, actions on the status page (unlock, repair, roll back) need an Owner sign-in checked by the supervisor against a copy of the Owner accounts it holds (Argon2id hash and TOTP or WebAuthn, kept current by `mdm-api`), or the **break-glass recovery code** from the recovery kit. All of them are audited (into the database once it is back, into the supervisor log before then).

## Slow is not down

Added 29 Dec 2026 (`console/src/serverWatch.ts`, `api.ts`, `systemStatus.tsx`; owner: "It should show busy loading indicators instead of saying server down"). A server that is short of memory or processor time answers some requests seconds late, and the supervisor then refuses requests with `503 unavailable` although nothing has stopped. The console used to say "The server isn't working properly" at the first such answer, and to reload the page as soon as the server answered again, which started the slow load anew and threw away what somebody had typed.

When a request gets no answer (`503` from the supervisor, which always carries `Retry-After`; a broken connection; `502` or `504` from a proxy), the console asks `/system/v1/status` and decides (`judge`, `watch`):

```mermaid
stateDiagram-v2
  ok --> checking: a request got no answer
  checking --> ok: the API answers
  checking --> busy: mdm-api runs but is late
  checking --> down: starting, stopping or stopped
  checking --> down: nothing answers for 3 s
  busy --> ok: the API answers
  busy --> down: silent for 45 s
  down --> ok: the API answers
```

- **Reads wait** in every state and are asked again by themselves, spread out, at most 20 times (3 times after broken connections). A page that asks again every few seconds joins the read that already waits.
- **Changes are never sent twice.** The form says that the change may not have gone through, and keeps its fields.
- **What the person sees:** a bar at the top after 1 second, "Still loading…" after 6, "The server is busy. Still loading…" while busy, and the overlay with the supervisor's steps only while down.
- **The page is never reloaded by itself.** When the server came back with another version of the console, a note offers the reload.
- `503 unavailable` without `Retry-After` comes from `mdm-api` itself (an identity provider that doesn't answer, no key-encryption key) and stays an error of that request.

Lab: `console/scripts/slow-load-test.mjs` pauses `mdm-api` in a container and stops the whole server.

## Getting in the first time

- On first start, the supervisor makes a one-time **setup code** (12 characters, valid until setup finishes) and prints it, with the setup URL and the TLS certificate fingerprint, in the container log. Podman Desktop and Docker Desktop show that log with a click. The code is also stored in the supervisor volume, and appliance images show it on their console screen. The code is never in a URL.
- The wizard is served over HTTPS with a self-signed bootstrap certificate (fingerprint shown beside the code), or over plain HTTP from `localhost` only. Before the code is entered, the setup API accepts only the code, rate-limited.
- Instead of the code, a site can preset `MDM_SETUP_CODE` in the compose file (for appliance images and labs).

## Choice 1: new server

The wizard's steps, each with a plain-language explanation and a summary before anything is written:

1. **Setup code**, then a choice: *New server*, *Add to an existing cluster*, *Restore from a backup*.
2. **Owner account:** name, password (10+ characters) and a required second factor (TOTP or a security key), the same as console accounts. Optional single sign-on can be set up later in the console.
3. **Organisation:** name of the first tenant, **region** (setting `locale.region`, filled in from the browser's language and region settings, owner, 6 Dec 2026: "add region configuration in first run wizard and settings. Auto detect from the user's browser settings"), time zone, language. Until the wizard exists, the console sets an empty region from the first admin's browser at sign-in (`console/src/region.ts`), and demo mode waits for it (step `demo_region`).
4. **Addresses:** the host names and IPs devices and admins will use (suggested from the container's network). TLS choice: certificates from the built-in server TLS CA (default), an uploaded certificate and key, or ACME against a local CA.
5. **Database:** the built-in PostgreSQL container from the compose file (default, found and tested automatically), or an external PostgreSQL URL with a connection test.
   Then **Size this server** (owner, 1 Dec 2026): the sizing panel from "Server sizing and feature recommendations" below, fed by the supervisor's `/system/v1/resources` (it needs no admin API), with the memory target (4 GB suggested, 2 GB minimum), the number of devices and the internet, LAN and disk speeds. The admin keeps or changes the recommended feature set; the wizard saves the five `sizing.*` values and the chosen features with the rest of setup, and the supervisor starts only those features' services (see "Turning features on and off at runtime").
6. **How the server unlocks its keys at each start** (the KEK): a passphrase typed into the status page after each restart (most secure, needs a person), TPM-sealed where the host offers a TPM, or an unlock file kept in a separate volume (small sites and labs, weakest). The choice can be changed later.
7. **Offline keys ceremony, in the browser** (see below): trust root, root CA, release signing key and backup key are made in the admin's browser and never sent to the server. The browser signs the first key manifest and the intermediate CA requests the server prepared.
8. **Backups:** target (local volume, NFS or SMB share, S3-compatible store on the LAN) with a test write, schedule and retention. The backup public key from step 7 is used.
9. **Review and apply:** a progress list with every step (database created and migrated, keys generated and wrapped, CAs issued, services started, test check-in), then the console opens signed in as the Owner.
10. **Recovery kit:** a download the wizard won't let the admin skip, and a printable sheet. It holds the encrypted offline keys (passphrase-protected, age format), the backup private key, the break-glass recovery code, the Owner's recovery codes, the server addresses and the root fingerprints. The wizard asks the admin to confirm one value from the sheet before it finishes.

**Everything a working server needs** (owner, 6 Dec 2026: the steps a server needs before it works must all be in the wizard, and demo mode sets up the same things). Besides the steps above, the wizard covers, each with a skip that leaves a reminder on the console's start page:

- **Device identity and server TLS intermediates** and the **edge** intermediate, signed in the step 7 ceremony (device certificates, the HTTPS device API, MQTT push, branch edges).
- **Signing keys:** the policy and command keys (and the ML-DSA ones), key manifest v1 signed in step 7, keys activated, and the **vault key** for the credential vault and BitLocker escrow.
- **Device addresses:** `MDM_PUBLIC_URL`, `MDM_BOOTSTRAP_URL` and the root CA hash the one-liners and QR codes carry (step 4 suggests them).
- **App feeds and staging:** connected staging (or the air-gapped bundle route), the default feed presets to keep, a proxy if the site needs one.
- **Agent packages:** the publisher's signed index (`agent_source.url`) or the bundled `-agents` image, so devices can enroll straight away.
- **First groups and enrollment:** a group per platform and an enrollment token, one-liner or QR code for each, shown at the end of the review.
- **Demo data** (optional): the demo mode of `mdm-api/src/setup.rs` (sample apps from the feeds, policies, scripts, web apps, a site, app lists) as a box to tick on a test server.

Demo mode (`MDM_DEMO=1`) works in two stages (owner, 6 Dec 2026: "the demo should attempt to use first-run-wizard to do initial config, then do the add-on config"): first it **runs the first-run wizard itself**, through the wizard's own setup API with the answers the wizard would suggest (no questions asked), so a demo server is set up exactly as a wizard-installed one; then, once the wizard has finished, it adds the **demo add-ons** (sample apps from the feeds, policies, scripts, web apps, a site, app lists, device users, kiosk groups, theme). Whatever demo mode needs for its initial setup that the wizard doesn't offer is a missing wizard step; the add-ons never set up anything a real server needs. Until the wizard exists, demo mode keeps its current one-time steps for the add-ons and leaves the initial setup to `lab-setup.sh`. Owner's additions for the wizard and demo mode (6 Dec 2026):

- **Internet access check:** both check whether the server (staging) reaches the internet, directly or through the proxy given in the wizard, and say so plainly; without it they offer the air-gapped route instead of failing later. Then they **fetch the app feeds**: the ones the admin kept or picked in the wizard, or **every** preset feed in demo mode, with each feed's first index read reported.
- **Administrator account:** the wizard creates the first administrator with a name and password the admin chooses (step 2), and optionally asks for a **second administrator** (two-admin approval of Owner-only settings and key ceremonies) and/or **two-step sign-in for administrators** (`auth.require_second_factor`). Demo mode creates `demo` / `demo` and turns both off.
- **Progress and resume:** the initial setup and the demo add-ons show a progress list (each step: waiting, running, done, failed with the reason, skipped), in the wizard and on the status page, and each step is recorded when it finishes (`setup_steps`) so that after a container restart setup **resumes at the first unfinished step** instead of starting again; steps that can't be resumed half-way (a key ceremony) are made idempotent or rolled back and redone.

**Boot images for network installs** (owner, 6 Dec 2026: "also prompt for optional download of the supported linux isos for preboot pxe"): the wizard offers, as an optional step after the feeds, to download the installation ISOs of the Linux releases network boot supports (Ubuntu LTS, Debian, Rocky, AlmaLinux, the Fedora netinstall for Bazzite and other bootc images), each with its size, ticked off by default. Staging downloads them (the only part that reaches the internet), checks each against the distribution's signed checksum list (`SHA256SUMS` with its OpenPGP signature, keys pinned like the feed presets), stores them as boot images and the demo's install profiles follow (`demo_boot`). Windows ISOs are never downloaded (licence; the admin uploads them). The releases come from a bundled list in the repository (`schema/boot-images/presets.json`, embedded like the feed presets): per release its name, OS family, architecture, ISO URL (or the path inside the distribution's mirror, resolved against the mirror the admin picks), the signed checksum list's URL and the signing key's fingerprint (keys in `schema/boot-images/keys/`); a new release is a new line there. Demo mode downloads **every bundled release by default** (owner, 6 Dec 2026: "make it available via demo mode by default"), with progress and resume like its other add-ons, so its install profiles exist out of the box; `MDM_DEMO_BOOT_IMAGES` names **additional** images beyond the bundled ones (ISO URL, its SHA-256 or signed checksum list, OS family; comma-separated), checked the same way before they are stored. Network boot still needs `MDM_NETBOOT_URL` and the site's DHCP options, which the step explains.

**Demo devices waiting for an emulator or VM** (owner, 6 Dec 2026: "also add emulators to the pre-existing devices list, i.e. android emulator devices, windows emulator devices, linux emulator devices so that a user can simply link the pairing code and launch into the demo"). Demo mode adds, as one of its add-ons, a **waiting device** per platform: *Android emulator* (Android devices, fully managed), *Windows VM* (Windows devices) and *Linux VM* (Linux devices), each already named, in its group, assigned to a demo device user and covered by the demo policies, and each with a **pairing code** shown on its device page. The user starts the Android emulator, a Windows VM or a Linux VM, installs the agent (QR code or one-liner, both on the waiting device's page) and **enters the pairing code**, or the agent shows its own code and the user types it into the waiting device: the device enrolls **into that slot** (name, group, user and policies kept) and the demo is live on it. A waiting device counts as "waiting for its device", never as non-compliant or missing, and is listed apart on the Devices page. The same mechanism serves real use (pre-staging a device before it arrives: name, group and user set, then paired), so it is a feature, not a demo shortcut; network boot's machine pairing (`boot_pairings`, `mdm-device/src/boot.rs`) is the pattern. **Security path** (enrollment): pairing codes are one-time enrollment credentials, short-lived (setting), rate-limited per address like enrollment, never in a URL, bound to the platform (and the management mode on Android), audited, and revoked when the slot is deleted or paired; the owner reviews the spec before it is built. The fictional devices of `server/deploy/lab-docs-seed.py` stay lab-only (screenshots); demo mode adds no devices except these waiting slots.

**Signing keys in demo mode: decided** (owner, 6 Dec 2026: "setup the signing keys as part of the demo first-run wizard"): demo mode's run of the wizard sets up the signing keys itself, the step 7 ceremony with its defaults: trust root, key manifest v1, policy, command and vault keys activated, a release key (since 23 Dec 2026, so agent updates can be shown), root CA and the device identity, server TLS and edge intermediates, so the demo's policies publish and commands sign with no manual step. The offline halves (trust root, root CA) are made by the ceremony code outside `mdm-api`, never held by the API service, and kept in a clearly named demo folder of the data volume (`demo-offline-keys/`); the log and the console's About page say the server runs on demo roots and must never manage real devices. The same key step runs for a **real installation** when the admin picks *New server* in the wizard (owner, 6 Dec 2026: "it also sets up for the actual environment if the user selects new setup"): the wizard sets up every signing key and CA for production too, with no command line. The difference is only where the offline halves go: in demo mode they stay in `demo-offline-keys/`; on a real server they exist only during the ceremony (step 7, in the admin's browser or the offline ceremony page) and leave only in the encrypted recovery kit the admin must download and confirm (step 10), never stored on the server. Until the wizard exists, the demo's key step does the same through the code `lab-setup.sh` uses (`mydmctl keytool`), started by the supervisor when `MDM_DEMO=1` on a new database. Security path: the owner reviews the code before merge.

**Offline keys without a command line:** the ceremony code is `mdm-keytool` compiled to WebAssembly and run in the setup page (Ed25519 for the trust root and release key, P-256 for the root CA, X25519/age for the backup key). Keys exist only in the browser tab's memory and leave it only in the encrypted recovery kit. Later ceremonies (key rotation, signing an agent release, revoking a key, issuing a new intermediate) use the same page in the console: the admin opens the recovery kit file in the browser, types its passphrase, and the browser signs what the server prepared. Two-admin rules still apply: the second admin approves in their own session before the browser is allowed to sign. For sites that want the offline keys never to touch a networked PC, the same ceremony page can be downloaded as one self-contained HTML file and run on an offline laptop, moving requests and signatures by USB stick or QR codes. This replaces running `mdm-keytool` by hand; the CLI stays for automation.

## Choice 2: add a high-availability server

- On a running server: **System → Servers → Add server** creates a **join code** (single use, valid 1 hour, bound to the intended role: full node or witness) and shows it with the cluster's address and fingerprint, also as a QR code.
- On the new node's first-run page: *Add to an existing cluster*, then paste or scan the join code. The new node shows the cluster's fingerprint; the admin confirms it matches. The node sends a CSR and receives a node certificate from the cluster CA.
- An existing admin approves the join in the console (it shows the new node's fingerprint and address). Then the node joins the Raft group, gets the online keys wrapped to its own node key (or asks for the KEK passphrase, per the unlock choice), takes a PostgreSQL base backup from a replica and starts streaming, and pulls content by hash from its peers.
- **Both sides show progress** (certificate, Raft membership, database copy in GB, content copy, health), and the console's server list shows the new node turning healthy. A two-server site is offered a witness node in the same way.
- Removing a node is **System → Servers → Remove**, one node at a time, with a check that quorum remains.

## Backups in the web admin

The backup engine is the supervisor's (see "Backup, upgrade and rollback" above). This is how it is set up, watched and kept safe from the console, with no scripts or cron jobs.

**What a backup holds:**

| Part | How | Default schedule |
| --- | --- | --- |
| PostgreSQL | Base backup plus continuous WAL archiving, so it can be restored to any minute | Base nightly, WAL streamed continuously (shipped at least every 5 minutes) |
| Content store and mirrors | Incremental by SHA-256: only files the target doesn't have yet are copied | Nightly, after the base backup |
| Online keys (KEK-wrapped data keys, intermediate CA keys, policy and command keys) | Encrypted again for the backup; offline keys (trust root, root CA, release key, backup private key) are never in a backup | With every base backup and on every key change |
| Configuration and supervisor state | Addresses, TLS settings, unlock mode, cluster membership, active release, setup history | With every base backup |
| Release payloads | Only the active and previous payload, so a restore can start the matching version | When they change |

**Format and integrity:** each backup is a directory (or object prefix) with a manifest listing every part with its SHA-256, size and the server version, schema version and `backup_format` version (versioned like other formats, AGENTS.md rule 1). The manifest is signed with the command key, whose public key and key manifest are inside the backup, chained to the trust root. A restore checks the signature against the trust-root fingerprint on the recovery-kit sheet before it trusts anything else in the backup.

**Encryption and key rotation:**

- Every backup has its own random data key. All parts are encrypted with it (age format, chunked so large content files stream). The data key is wrapped to every active **backup public key** (X25519/age), each named by its `kid`.
- The backup private key is made in the browser at setup (or later) and lives only in the recovery kit. The server holds public keys only, so a stolen backup or a stolen server can't decrypt backups.
- **Rotation (rule 2):** **System → Backups → Keys** adds a new backup key in the browser ceremony; for an overlap period the data keys are wrapped to both, then the old key is retired. Old backups stay readable with the old kit, and the console lists which backups need which key. A key believed lost or leaked is revoked at once and a fresh full backup is taken under the new key.
- **One copy first** (owner, 30 Nov 2026): the backup private key lives in the single recovery kit, kept by the Owner (the wizard asks them to store it away from the server, e.g. on a USB stick in a safe, and to confirm one value from it). A second copy for another person and splitting the key between people (e.g. 2 of 3) are later additions, built only when asked for; the kit format leaves room for them (`kid`s, versioned format).

**Targets** (several at once, each with its own schedule and retention):

- A local volume or USB disk (mounted into the container as `backups`), an NFS or SMB share, or an S3-compatible store on the LAN (MinIO, a NAS, or a cloud bucket at sites that allow internet access).
- Each target is added in the console with a connection test (write, read back, delete, and the free space).
- **Protection against ransomware and mistakes:** the server's credentials for a target should be able to write but not delete or overwrite. With S3 Object Lock or a WORM share, backups are made immutable for their retention period. Retention pruning is then done by the store's lifecycle rules, and the console shows that the target is "immutable".
- **Offline copy:** **Copy to removable media** writes a chosen backup, or the newest full chain, to a USB disk plugged into the host, with progress. The console reminds the admin when no offline copy is newer than a set age (default 30 days).

**Schedules and retention:** the defaults are a nightly base at a quiet hour, continuous WAL, and keeping 7 daily, 4 weekly and 12 monthly backups. Every value is a setting in the console, using the duration picker. A cluster backs up from a replica, never the primary. A backup always runs before an upgrade, a restore, a key ceremony or a node removal, whatever the schedule.

**Verification:** after every backup the supervisor re-reads each part from the target and checks its hash. Once a week (by default) it restores the newest backup into a scratch database inside the container and checks it: migrations, row counts per table, audit-chain verification, a sample of content hashes, and that the signed manifest verifies. The console shows **last verified restore** for each target. A backup that fails verification is marked and doesn't count towards retention, so good backups aren't pruned in its favour.

**In the console:**

- **System → Backups:** a status summary at the top (last successful backup per target, the newest point in time that can be restored, the last verified restore, space used and free, offline copy age), then the list of backups with size, duration, parts, verification result and the backup key `kid`s.
- **Back up now** with live progress (database, WAL, content files and GB, keys, upload to each target), and **Cancel**.
- Targets, schedules, retention and keys, each with its own tab. **Restore** opens the restore flow below (also offered on a fresh server's first-run page).
- **Download** a backup through the browser (small installs), or copy it to removable media.
- **Alerts:** a missed or failed backup, a WAL gap (the restorable point falling behind by more than a set time, default 1 hour), a failed verification, a target running out of space, and no offline copy. These show as a banner in the console, as events for webhooks, and in the status API.

**Permissions and audit:** new permissions are `backup.view` (Owner, Admin, Auditor), `backup.manage` (targets, schedules, back up now: Owner, Admin) and `backup.restore` and `backup.keys` (Owner only, and a second Owner or Admin must approve). Every action is audited. The status page's repair mode can also start a restore with the break-glass code.

**API and database:** `/api/v1/backups` (list, start, cancel, verify, download), `/api/v1/backup-targets`, `/api/v1/backup-schedules`, `/api/v1/backup-keys`, and progress through `/system/v1/events`. Tables extend `backups` (adding target, parts, manifest hash, key `kid`s, verification result and time, immutable-until) with `backup_targets`, `backup_schedules`, `backup_keys` (kid, public key, status next/active/retiring/retired/revoked, created) and `backup_verifications`.

**Tests:** CI backs up a seeded server to a MinIO container and a local volume, restores to a point in time in a fresh container, and checks the data, audit chain and content. It also checks that a tampered manifest or content file is refused, rotates the backup key with old and new backups both restoring, and blocks deletes on an Object Lock bucket.

## Choice 3: restore from a backup

- On a fresh server's first-run page: *Restore from a backup*. Sources are the same targets as backups (share, S3 on the LAN, a volume holding USB media), or a browser upload for small installs. The page lists the backups found, with their dates, sizes, versions and verification results.
- **Decryption without handing over the backup key:** each backup's data key is wrapped to the backup public key. The admin opens the recovery kit in the browser; the browser unwraps only the data key of the chosen backup and sends that to the server. The backup private key never leaves the browser.
- Choose a point in time (any minute within the WAL archive), see the pre-checks (backup version against server version, disk space, target address the same or new), then follow the progress: base backup, WAL replay to the chosen minute, content files, keys, migrations when restoring into a newer version, verification.
- **After the restore** the admin signs in with an Owner account from the backup (with its second factor). If the server's address changed, the page explains how devices will find it: the old name in DNS, or the address list devices already hold (cluster address lists in policy). Key restores keep the two-admin rule: a second admin from the backup must confirm within 24 hours before the server signs anything new; until then it serves devices read-only.

## Choice 4: repair and upgrade

**Upgrades from the console** (extends "Server upgrades" above):

- **System → Upgrades** shows the current version, available versions from the staging bundle or an uploaded upgrade bundle (drag and drop; checked against the release key and refused if unsigned or if it skips a required version), release notes, pre-checks and history.
- **How the container upgrades itself without a script:** the image carries the supervisor and a payload, and versioned payloads (service binaries, console, migrations) live in the data volume under `/var/lib/mdm/releases/<version>`. An upgrade unpacks and verifies the new payload, takes the pre-upgrade backup, switches the active release, and restarts the services under the supervisor. The container itself keeps running. A new base image (OS security fixes, a new supervisor) is the only case that needs a new container image; the console then says so and shows how to pull it in Podman or Docker Desktop. No container-engine socket is ever mounted into the container.
- **Progress** on the status page and the console: pre-checks, backup, payload switch, each migration by name, each service's health, test check-in, then done. Automatic rollback to the previous payload if health checks fail within 10 minutes, shown in the same view. For a cluster, the page shows each node's turn in the rolling upgrade.

**Repair mode:** when a boot step fails (KEK can't be unlocked, database unreachable or damaged, a migration fails, disk full, a payload fails its hash check, a service keeps crashing), the supervisor stops in `repair` instead of restart-looping. The status page shows what failed, in plain words with the log lines, and offers only the actions that fit, each behind an Owner sign-in or the break-glass code:

- retry the step, or unlock with the passphrase (`locked` state);
- roll back to the previous payload;
- free disk space (prune old payloads, old WAL past retention, content no longer referenced);
- point at a moved database, or re-run a failed migration after a fix;
- restore the last verified backup (the restore flow above);
- download a diagnostics bundle (logs, versions, step history, health; secrets and personal data removed).

**First-run repair** of a broken install: on a fresh container pointed at an existing data volume or database, the first-run page detects the existing install and offers *Repair this server* (re-run setup checks and finish an interrupted step) instead of *New server*.

## Security rules for these pages

- The setup API exists only in `unconfigured` and `setup`; it is gone once setup finishes, and the setup code is deleted.
- `/system/v1/status` and `/system/v1/events` reveal no secrets, tenant data or device data: state, step and health only (the version only in `/system/v1/status` for a signed-in caller). Sites can make them Owner-only.
- Join codes, setup codes and break-glass codes are stored only as hashes, are single-use where it applies, and are rate-limited.
- Every lifecycle action is audited with who did it, from which address, and the result.
- The browser ceremony page carries a strict Content-Security-Policy and Subresource Integrity, and loads nothing from outside the server. Its WebAssembly module's hash is shown so it can be checked against the release notes.

## Build order (suggested)

1. Status page and `/system/v1` (boot steps, migration progress, service health, KEK unlock prompt), plus the console's maintenance view. Useful on its own straight away.
2. New-server wizard, without the browser ceremony at first (the existing `lab-setup.sh` path stays for development).
3. Browser key ceremony (keytool in WebAssembly), recovery kit, ceremonies in the console for rotation and release signing.
4. Payload-based upgrades with progress and automatic rollback.
5. Backups in the UI (targets, schedules, retention, keys and rotation, verification, alerts, offline copy), then restore with browser-side unwrapping of the data key.
6. Repair mode and diagnostics bundle.
7. High-availability join and witness (after clustering, phase 10).

**Tests:** each flow is driven end to end in CI against the container (a headless browser running the wizard, as `console/scripts/screenshots.mjs` does): a new install, an upgrade with a deliberately failing migration that must roll back, a restore to a point in time, a repair after a full disk, and on the lab two-node cluster a join and a node loss.

## Open decisions for the owner

1. ~~Browser key ceremony~~ **Decided (owner, 6 Dec 2026): the browser key ceremony is the default for real installations**, with the offline-laptop HTML as the stricter option and `mydmctl keytool` kept for automation.
2. **Setup code delivery:** the container log (visible in Podman or Docker Desktop), an optional preset in the compose file, and the appliance console screen. Enough, or is another channel wanted?
3. **Default key unlock at restart:** passphrase (secure, needs a person after every restart), TPM where available, or an unlock file (unattended, weakest)?
4. **Upgrades as payloads in the data volume**, keeping the image stable, rather than mounting the container engine's socket (which would give the container control of the host)?
5. **Restore and the two-admin rule:** read-only until a second admin from the backup confirms, as proposed?
6. ~~Backup key custody~~ **Decided (owner, 30 Nov 2026): one copy first.** A single recovery kit; a second copy or splitting between people comes later if asked for.
7. **Default backup targets:** a local `backups` volume only, with network targets added in the console (proposed), or require a network or removable target before setup can finish?
