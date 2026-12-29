# Backup, upgrade and rollback

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The supervisor also takes backups, applies upgrades and rolls them back. Every upgrade starts with a backup and can be undone without losing data.

**Backups (`mdm-supervisor backup`):**

| What | How | Default schedule |
| --- | --- | --- |
| PostgreSQL | Base backup plus continuous WAL archiving, so it can restore to any minute | Nightly base, WAL continuous |
| Content and mirrors | Incremental by hash: only new files are copied | Nightly |
| PKI and signer keys | Encrypted separately; the offline root key is never in the backup | On every change |
| Configuration and Headscale state | Full copy | Nightly |

- **Targets:** a local disk, an NFS or SMB share, USB media for an offline copy, or an S3-compatible store on the local network.
- **Encryption:** every backup is encrypted with a backup public key (age format, Rust `age` crate); the private key is kept offline, so a stolen backup can't be read. Each backup has a signed manifest of file hashes.
- **Retention:** by default 7 daily, 4 weekly and 12 monthly.
- **Verification:** once a week the supervisor restores the latest backup into a scratch database, checks it, and reports the result in the console. A failed check alerts owners.
- **Restore:** `mdm-supervisor restore --at <time>` restores to the same host or a new one. Restoring keys needs the offline backup key and two admins.
- **Clusters:** backups are taken from a replica, so the primary isn't slowed.

**Server upgrades:**

1. **Delivery:** a new version arrives as a signed upgrade bundle (container image, manifest, release notes), through the normal staging bundle. The supervisor refuses unsigned bundles or versions that skip a required step.
2. **Pre-checks:** health, free disk space, replica lag, and a fresh backup taken right before the upgrade. The upgrade doesn't start if any fails.
3. **Apply:** the supervisor stops services gracefully, starts the new image and runs database migrations. A single node is down for a few minutes, and agents ride it out with their normal retry and backoff. A cluster upgrades one node at a time with no downtime.
4. **Health checks:** each service must report healthy and a test device check-in must pass within 10 minutes.

**Rollback:**

- **Automatic:** if health checks fail, the supervisor switches back to the previous image on its own and reports why.
- **Manual:** an owner can roll back from the console within a set window (default 7 days), with a second admin's approval.
- **Why the database usually doesn't need restoring:** migrations in an upgrade only add things (new tables, new columns). Removing old columns or tables happens in a later release, once the previous version is no longer needed, so the old version keeps working against the upgraded database.
- **Last resort:** if a change must be fully undone, restore the pre-upgrade backup to the minute before the upgrade.

**Agents and devices:**

- **Rings:** new agent versions roll out to a pilot ring first, then to everyone, like policies.
- **Self-rollback:** an agent that doesn't check in within 10 minutes after updating switches back to its previous version on its own.
- **Version pinning:** admins can hold any group on a version or roll a ring back from the console.
- **Compatibility:** the server supports agents up to two versions older, so upgrades never strand devices.

**Console:** an Upgrades page shows the current and available versions, release notes, pre-check results, progress and history, plus backup status and the last restore test.

**Database:** `backups` (type, target, size, started, finished, verified\_at) and `upgrades` (from, to, status, started, finished, rolled\_back).

<!-- toc:begin -->
**Contents**

- [First build (approved by the owner 5 Dec 2026)](#first-build-approved-by-the-owner-5-dec-2026)
  - [Life of a backup run](#life-of-a-backup-run)
- [Numbers after a restore](#numbers-after-a-restore)
  - [After a restore: what an admin does](#after-a-restore-what-an-admin-does)
- [Upgrade and rollback drill](#upgrade-and-rollback-drill)
<!-- toc:end -->

## First build (approved by the owner 5 Dec 2026)

Scope of the first branch (`feature/backups`), the phase 1 item "Nightly backups with WAL archiving and weekly restore test". Everything below is additive; an installation that sets nothing takes no backups and behaves as today, apart from a warning on the status page.

- **What is backed up:** the database (`pg_dump` custom format, PostgreSQL 17 client in the image, from the PGDG repository), the content store (incremental by SHA-256: a file already in an earlier backup of the same target isn't copied again), and a configuration note (which environment variables are set, never their values). Continuous WAL archiving: `deploy/compose.yml` turns on `archive_mode` and archives WAL segments to a `wal` volume the `mdm` container also mounts; each nightly run moves the archived segments into the backup, encrypted, with a weekly `pg_basebackup`, so a restore can go to any minute since the last base backup.
- **Encryption:** every file is encrypted with [age](https://age-encryption.org) (X25519, Rust `age` crate) to the backup public keys in `MDM_BACKUP_RECIPIENTS` (`kid:age1…`, comma-separated; several at once so the key rolls). The private key never reaches the server: `mydmctl keytool backup-key-new --kid backup-1 --out backup-1.txt` makes it offline. A backup's `manifest.json` (kids used, every file's SHA-256 and size, database and app version) is stored with it and its SHA-256 recorded in the database and the audit log.
- **New key type (rule 2):** the backup key, with its `kid`, an entry in the key inventory (lifetime 3 years) and this rotation: add the new public key to `MDM_BACKUP_RECIPIENTS` beside the old one, the next backup is encrypted to both, then remove the old one; keep old private keys offline as long as the backups they open.
- **Where:** `MDM_BACKUP_DIR` (a mounted volume: local disk, NFS, SMB or USB mounted by the host). S3-compatible targets come later.
- **When and how long:** nightly at the setting `backup.hour_utc` (default 2); retention settings `backup.keep_daily` 7, `backup.keep_weekly` 4, `backup.keep_monthly` 12. `POST /api/v1/backups/run` (Owner) runs one now.
- **Verification without the private key:** before the dump is encrypted, the run restores it into a scratch database (`mdm_restore_check`, dropped afterwards) and compares row counts of every table; weekly by default, nightly when `backup.verify_every_run` is on. A failed check marks the backup `unverified` and warns on the console's Settings page and status page.
- **Restore:** `mdm-supervisor restore --from <backup folder> --identity <age key file> [--at <time>]` into an empty database and content store (same or a new host), then starts normally; see [Numbers after a restore](#numbers-after-a-restore). Restoring needs the offline key, so it is a deliberate step by an admin.
- **Records:** table `backups` (id, kind, target, started, finished, size, files, manifest SHA-256, status `running|done|failed|unverified`, verified_at, detail), insert-only except the row of a running backup; `GET /api/v1/backups` (`setting.view`), audited `backup.done`, `backup.failed`, `backup.verified`. `mydmctl backups list|run`.
- **Failure cases:** no recipients set → no backups, a warning; target missing, not writable or full → `failed` with the reason and nothing half-written left as `done` (files are written under a temporary name and renamed when complete); `pg_dump` or the copy fails → `failed`; a run still going when the next is due → the next is skipped and recorded.
- **Built so far** (branch `feature/backups`, 5 Dec 2026): crate `mdm-backup` (age encryption,
  manifest, shared content blobs, GFS retention, `check`, `restore_files`), `mdm-api/src/backups.rs`
  (nightly run, restore check into `mdm_restore_check`, `GET /api/v1/backups`,
  `POST /api/v1/backups/run`), migration `20261205000310_backups.sql`, settings `backup.*`,
  `mydmctl keytool backup-key-new`, `mydmctl backups list|run`, `mdm-supervisor restore`, the
  PostgreSQL 17 client in the image. WAL archiving and point-in-time restore: `deploy/compose.yml`
  turns `archive_mode` on only while `MDM_BACKUP_RECIPIENTS` is set (an archive nobody empties
  would fill the disk), `archive_command` copies each segment into the shared volume `pgwal`
  (written under a dot name, made readable, then renamed, so a half-copied segment is never
  taken), `deploy/postgres/pg_hba.conf` adds `replication` for the role `mdm`; each run moves the
  archived files into the backup (`wal/<segment>.age`, removed from the archive only after the
  backup folder is renamed into place) and every `backup.base_every_days` (default 7) adds a
  `pg_basebackup` tar (`base.tar.age`). Retention keeps the whole chain from the newest base
  backup at least `backup.keep_daily` days old, so a restore can always go back that far.
  `mdm-supervisor restore --at <time> --from <target> --identity <key> --pgdata-out <dir>
  [--wal-archive <dir>]` writes a data folder (base backup, the chain's WAL in
  `mydm_restore_wal/`, `recovery.signal`, `restore_command`, `recovery_target_time`,
  `recovery_target_action = 'promote'`) and restores the chain's content. Lab run in the image
  (5 Dec 2026, `server/deploy/lab-backup-test.sh`): 14/14 (WAL archived, base backup and WAL in
  encrypted backups, the archive emptied, the nightly copy restored into an empty database, a
  full database refused, and `--at` recovering a new data folder to a time between two changes).
  Warnings: the console's Settings page (`backupsPanel.tsx` `backupWarning`) and the
  supervisor's status page (branch `feature/backup-status-warning`, 6 Dec 2026): `mdm-api`
  prints `MDM-BACKUP {"state":…,"last_at":…,"last_good_at":…}` at start, after each run and
  whenever the state changes (`backups::report_state`, checked every five minutes); the
  supervisor keeps it (`status::parse_backup`) and adds `backup` and `backup_warning` to
  `/system/v1/status`. The status page needs no sign-in, so the line carries only the state and
  two times, never the target, the key IDs or an error message. Both warn when backups are off,
  the last run failed or was unverified, none was taken yet, or the last good one is more than
  36 hours old.
- **Not in this branch:** S3 targets, PKI and signer key backups (they already live encrypted in the database under the KEK; the KEK itself and the offline keys are the admin's), Headscale state, console restore, cluster replicas.

### Life of a backup run

Each run is one row in `backups`. `mdm-api/src/backups.rs` `run` creates it through `mdm_db::backups::start`: as `skipped` when `mdm_db::backups::running` finds another run still `running` that started less than 24 hours ago, otherwise as `running`. When the run's work ends, `run` calls `mdm_db::backups::finish`, which moves only a row that is still `running`: to `done` (audited `backup.done`, and `backup.verified` once the restore check passed), to `unverified` when the files were written but the restore check into `mdm_restore_check` failed, or to `failed` (audited `backup.failed`). A row left `running` by a crash stays so, but after 24 hours it no longer holds back new runs. The `kind` column only ever holds `full` so far.

```mermaid
stateDiagram-v2
    [*] --> running: nightly hour or Run now
    [*] --> skipped: previous run still going
    running --> done: files written and checked
    running --> unverified: restore check failed
    running --> failed: any error
    done --> [*]
    unverified --> [*]
    failed --> [*]
    skipped --> [*]
```

## Numbers after a restore

*Built on `feature/restore-revisions` (25 Dec 2026). Security path: signing and downgrade
protection. No contract, agent or migration change.*

Devices refuse anything numbered lower than what they hold, which is what stops someone from
replaying an old policy. A server restored from a backup used to count on from the backup, so
devices refused its next changes until its numbers had passed theirs. The devices' checks stay as
they are; the server now numbers its next versions above everything the lost copy gave out.

**Noticing a restore** (`mdm_db::restored::notice`, at each start of `mdm-api` and every minute).
The setup step `database_identity` names the copy: the transaction that wrote the row, the table's
object ID and PostgreSQL's WAL timeline. `pg_restore` changes the first two, a point-in-time
recovery the third. When they differ, the step `database_restored` gets the time and
`server.restored` goes into the audit log. `mdm-supervisor restore` sets that mark itself, for
backups of releases that didn't write the identity yet. A copied disk or virtual machine looks the
same as the original: run `mdm-supervisor mark-restored` there. Moving to a newer PostgreSQL through
a dump, and a standby that takes over, count as a restore too; that does no harm.

**Signing again** (`mdm-api/src/restored.rs`). Every group that has a manifest gets one more, with
the assignments of the backup and a new revision, so devices go back to the restored state at their
next sync without an admin. Without the key-encryption key or an active policy key the mark waits.

```mermaid
stateDiagram-v2
    [*] --> pending: another copy noticed, or mark-restored
    pending --> done: every group signed again
    done --> pending: restored once more
```

| Number a device, edge or staging machine holds | After a restore | What the server does |
| --- | --- | --- |
| Group manifest `revision` | Refused while lower | Follows the clock on every server (seconds since 1970, or one more than the last), and each group is signed again |
| Policy version | A lost number would be given out again with other content | Policies older than the restore go on at the restore's time as `YYMMDDHHMM`, e.g. 2612251430; the device's hash check then never meets two contents under one number |
| Key manifest version | A lower one is refused, and so is another one with the same number | The next draft starts at the restore's time. Only the offline trust root can sign it, so the upgrade wizard asks (`restored_key_manifest`) and its section under Settings, Signing keys says what to do |
| List of trusted server roots | As the key manifest | The next list starts at the restore's time. It is not published again by itself: that would take back a revocation made after the backup |
| Signed group list `counter` | Safe | Already follows the clock |
| Credential vault counters and epoch | Safe | A password the vault doesn't know is reported `unknown_to_vault` and changed at once (contract §13) |
| Settings sync `seq` | The device would miss changes until the counter passed what it saw | A device that asks from beyond the server's counter gets a higher `complete_since` and starts over, merging what it has |
| Settings sync `header_version` | Safe | Read anew each round. A sync password changed after the backup is the old one again |
| Commands | No order, only IDs and an expiry | Nothing. One the device ran already is not run again and stays open until it expires |
| Plan approvals, signed time, discovery | Safe | Answers to one request, or without an order |
| Offline unlock codes | Safe | Made from the device's own challenge |
| Agent releases | Safe | Compared by version; a release registered after the backup is missing |
| Script versions | Safe | The agent compares the content's hash as well |
| Staging work bundle number | Refused while lower | Raised to the restore's time |
| Edges | No such number | Nothing |

**What stays lost.** Everything written after the backup: policies, approvals, passwords escrowed
since, devices enrolled or whose certificate was renewed since (the server doesn't know the
certificate, so they need to enroll again), and keys made since. If a policy signing key was
activated after the backup, devices accept the restored server's signatures only while their newer
key manifest still lists the older key; the new manifest settles that as well.

**One server at a time.** A test start of a restored copy on a network devices can reach also signs
with new numbers. Then the original server's devices may follow the copy. Keep them apart, and never
start the old server again after a restore.

### After a restore: what an admin does

1. Stop the old server for good. Restore, then start MyDM.
2. Under **Settings → After the upgrade**, look at **Key manifest after a restore from a backup**. Repeat the
   key changes made since the backup (new, activated and revoked keys), then sign a new key manifest
   with the offline trust root. Do it also when you are not sure: a new manifest never does harm.
3. Repeat certificate authority changes made since: revoked authorities and replaced roots.
4. Look through open commands. One you cancelled after the backup is open again.
5. Repeat other changes since the backup: policies, approvals, blocked admins and API tokens, agent
   releases.
6. Enroll devices again that were added, or renewed their certificate, after the backup.

Tests: `mdm-device/tests/restore_flow.rs`.

## Upgrade and rollback drill

`server/deploy/lab-upgrade-drill.py` (phase 9; how to run it: [LAB-SETUP.md](../LAB-SETUP.md#container-and-load-tests)) plays an upgrade with the last release's image, an image of the current tree and the static Linux agents of the last two releases, in containers of its own. Run it before each release. **Written 27 Dec 2026, not run yet.**

```mermaid
flowchart TD
    A[Last release with sample data and two older agents] --> B[Backup]
    B --> C[New image]
    C --> D[Last release on the upgraded database]
    D --> E{Host updater}
    E -->|database backup fails| D2[Nothing changed]
    E -->|new image never ready| D3[Last release put back]
    E -->|new image ready| F[New image again]
    B --> G[Backup restored into an empty database, last release]
```

After each change of image it checks that every service runs, that no row of the tables that must not change is gone or different (policies, envelopes, key manifests, certificates, devices, reports, accounts, sessions, API tokens, the audit log), that the audit chain holds, that a session and an API token from before still work, that the log has no database errors, and that both agents apply a newly signed policy version, report it and carry out a signed command. The step back is the one that shows whether a migration really only added something.

The host updater (`deploy/mdm-host-update.sh`) is the real script. Only the container engine it calls is a stand-in, limited to the drill's containers, and the update is entered into the database directly, because a drill has no signed agent index to approve it from.

Not covered: the console, staging, edges, Android and Windows agents, agent self-update, MQTT push, and point-in-time restore (`lab-backup-test.sh` has that one).

What an admin should know after restoring a backup: devices may hold newer policy versions than the restored server knows. A release that has [Numbers after a restore](#numbers-after-a-restore) numbers its next versions above them. With an older release, like the last one in the drill's restore, devices keep what they hold until the server has published past it.
