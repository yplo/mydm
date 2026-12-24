# Storage limits and logging controls

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Logs, monitoring data and cached app data have a storage budget on the server and on every device. By default the MDM may use at most 80% of the free space on its volume; when it reaches the budget, it deletes the oldest data first. Every log and monitoring source can be switched and tuned on its own.

**Storage budget:**

- **Default:** the MDM's own data plus 80% of the volume's current free space, recalculated hourly, so at least 20% of free space always stays free for everything else. Admins can set a fixed size or a different percentage instead, and a minimum free space that is never used (default 2 GB).
- **Watermarks:** pruning starts at 90% of the budget and stops at 80%, so it doesn't run constantly. If free space falls below the minimum, non-essential collection pauses and admins are alerted.
- **Where it applies:** the server (logs, event and monitoring history, inventory history, cached content and old app versions, local backups) and every agent (logs, offline queue, downloaded installers, local state).

**What goes first (oldest first within each step):**

1. Caches: installers already installed, app versions no longer assigned, old mirror files, and cached Windows updates no longer needed (see below)
2. Debug and trace logs
3. Info and warning logs
4. Monitoring events: USB, process, file and network activity
5. Inventory change history older than its minimum retention
6. Local backups beyond the minimum number kept
7. Audit log segments, only if allowed: each segment is first archived to the backup target with a signed checkpoint, so the hash chain stays verifiable

Never pruned: current device state, policies and versions in use, keys and certificates, and audit records not yet archived.

**Cached Windows updates:**

| Where | Kept | Removed first |
| --- | --- | --- |
| Server and edge caches | Approved updates that at least one device still needs; the newest scan catalogs (`wsusscn2.cab`; setting `os_catalog.keep_files`, 2) | Superseded updates once every device reports a newer one installed; updates no device needs; older scan catalogs |
| Windows devices (agent cache) | Downloaded updates waiting for install or for the restart that completes them | Update files once installed and confirmed after restart; if space is short, pending downloads are dropped and fetched again later from the edge cache |
| Windows itself (optional) |  | After a cumulative update succeeds, the agent can run the Windows component store cleanup (DISM) to free space held by replaced system files; on by default, per-group setting |

- Cached updates count toward the MDM's storage budget on both server and devices, and appear as their own category on the Storage page.
- Approved updates still needed by a device are never pruned on the server; if the budget can't be met without them, admins are alerted instead.
- The same rules apply to Linux package caches (apt and dnf) on devices and old packages in the server mirrors.

**On devices that are offline for long:** the agent's queue keeps the latest inventory state, security events and audit records, drops the oldest monitoring events first, and reports "N events dropped" when it reconnects.

**Every log and monitoring source is controllable:**

| Source | Controls |
| --- | --- |
| Agent logs (per platform) | On/off, level (error to trace), max size, retention |
| Server service logs (per service) | Level, max size, retention |
| Inventory sections (hardware, apps, network, certificates, users) | On/off per section, scan interval |
| USB monitoring | On/off, which events, retention |
| eBPF process, file and network monitoring | On/off/audit per type, paths and programs included, rate limit, retention |
| Compliance check history | Detail level, retention |
| Install prompts, pauses and user choices | On/off, retention |
| MQTT, sync and webhook delivery logs | Level, retention |
| Admin audit log | Always on for admin actions; retention and archiving configurable |

- **Per scope:** each control can be set for provider, tenant, device group or a single device, like any other setting.
- **Temporary debug:** turn on debug logging for one device or group for a set time (for example 2 hours); it switches back by itself.
- **Forwarding:** any source can also be sent to a syslog server or SIEM (RFC 5424 or JSON) on the local network.
- **Console:** a Storage page shows usage per category, per tenant and per device, the current budget and a projection of when pruning will start.

**Use per category** (16 Dec 2026, branch `feature/storage-by-category`; read only, no migration): the storage check's answer (`GET /api/v1/storage`, `mydmctl storage show`) carries `categories`, the content store's files and bytes per kind of content, largest first, and the Storage panel shows them as a table with each one's share. `mdm_db::cleanup::content_by_category` sorts each file under the first thing that names it, in this order: `apps` (installers of tracked and uploaded app versions, the packages that go with Linux apps, app icons), `windows_updates`, `update_catalogs`, `drivers`, `agent_packages`, `boot_images` (with their downloads and the boot sessions that name them), `templates` (imported Administrative Templates), `scripts` (script library bodies), `images` (web app icon sets and their source pictures); `update_catalogs` also takes the catalog files `os_updates` and `os_catalog_sync` name. Everything else, such as branding images only a policy names and files nothing names, is `other`. Columns named `…sha256` that hash something other than a content-store file (certificates, policies, envelopes, device reports, feed indexes, backups, staging bundles) are left out on purpose; the list is in the function's comment. It decides nothing about use: what may be deleted stays `cleanup::in_use`, and reading never deletes. Per device was already there (`GET /api/v1/storage/devices`, from what each agent reports of its own storage job). Not built: per tenant and the provider level (multi-tenancy).

**Projection** (22 Dec 2026, branch `feature/storage-projection`, migration `20261222000900`): the hourly check and **Check now** keep one row a day of what the content store holds and what its volume has free (`storage_daily`, `mdm_db::storage_trend`; the day's last check wins, 400 days kept). From the last 30 days `mdm_core::storage::project` takes the daily growth of both (least squares, so one large upload doesn't stand for every day) and asks the check's own budget rule for each day ahead, up to a year, since a budget that follows the free space shrinks as the volume fills. The answer's `projection` has a `state`: `measuring` (the measurements span less than 7 days), `reached`, `expected` (with the day `on` and what is reached first, `limit` `budget` or `free_space`) or `not_soon`. It is an estimate for planning and decides nothing. Reading (`GET /api/v1/storage`) writes no measurement.

**Built so far (5 Dec 2026, branch `feature/storage-budget`):** the shared library `mdm_core::storage` (agent-safe, no I/O in the planning part): `BudgetConfig` (share of usable free space, fixed size, minimum free space, start and stop marks, all with the defaults above and safe clamping), `plan()` (whether to prune and which items, category first and oldest first, protected items never, audit segments only when archived and allowed, `pause_collection` below the minimum free space) and `RotatingLog` (a size-limited log file with a fixed number of rolled-over copies). The Windows agent's service log `agent.log` now rolls over at 10 MB, keeping three old files. Not yet: the agent job that measures usage and acts on `plan()`, the per-source log controls as settings, forwarding to syslog.

**Server storage check (6 Dec 2026, branch `feature/storage-jobs`; `mdm-api/src/storage.rs`):** every hour (first a few minutes after start) and on **Check now** (`POST /api/v1/storage/check`, `setting.edit`), `mdm-api` measures the volume of the content store (`MDM_CONTENT_DIR`: total and free space) and what the store holds (sizes from `content_blobs`), works out the budget from the settings `storage.free_percent` (80), `storage.fixed_gb` (0 = from free space), `storage.min_free_gb` (2), `storage.start_percent` (90) and `storage.stop_percent` (80), and asks `plan()` which files to delete. Only step 1, caches, applies on the server so far: files nothing uses, by the nightly cleanup's own test (`cleanup::in_use`: every `…sha256` column, approved update files, app versions in play, hashes inside live policy payloads), and only when older than a day, so an upload whose policy is still being written is safe. Everything in use is protected; when it alone passes the budget the check reports `still_over` and the panel says what to do. `storage.mode` (Owner) decides what happens at the start mark: `report` (default) warns in the panel and the log; `prune` deletes the planned files, oldest first, each audited as `content.deleted` with `storage_check`. Reading the panel (`GET /api/v1/storage`, `setting.view`) never deletes: it shows the last check, or makes a report-only one when there is none or it is over an hour old. The panel (Settings → Storage budget) also shows the database's size and largest tables (not budgeted: PostgreSQL normally has its own volume). The last check is kept in memory per `mdm-api` process.

<!-- toc:begin -->
**Contents**

- [Agent storage job](#agent-storage-job)
- [Build spec: pruning of server history](#build-spec-pruning-of-server-history)
<!-- toc:end -->

## Agent storage job

Built on branch `feature/agent-storage` (6 Dec 2026; the setting type `mdm.agent_storage@1` approved by the owner 7 Dec 2026). Windows, Linux and FreeBSD agents (`agent/mdm-agent/src/storage.rs`); Android below.

**Setting `mdm.agent_storage@1`** (new type, so older agents report it `unsupported`, which counts as compliant; every field optional, defaults as below):

| Field | Default | What it does |
| --- | --- | --- |
| `log_level` | `info` | `error`, `warn`, `info`, `debug` or `trace`; debug and trace apply to the agent's own code only, so the HTTP and TLS libraries don't drown it |
| `debug_until` | none | Temporary debug: the agent logs at debug until this time, then goes back to `log_level` by itself (the console sets it for one device or group like any setting) |
| `log_max_mb`, `log_keep` | 10, 3 | Size at which `agent.log` starts a new file and how many old files are kept (Windows; Linux and FreeBSD log to the journal or syslog, which have their own limits) |
| `log_retention_days` | 90 | Other `*.log` files in the agent's log folder (install and admin-rights run logs) older than this are deleted at the next check |
| `free_percent`, `fixed_mb`, `min_free_mb` | 80, 0, 2048 | The budget, as on the server: what the agent holds plus this share of the free space above the minimum, or a fixed size |

`MDM_LOG` in the service's environment still wins over the level (lab runs). The start and stop marks keep the design's 90 % and 80 %.

**The job** runs at the end of a sync round, at most once an hour (`storage.json` in the state folder records the time): it measures the state and log folders and the free space of the state folder's volume, lists what could go and asks `plan()`:

```mermaid
flowchart TD
    A[Round ends] --> B{Checked in the last hour?}
    B -- yes --> Z[Nothing]
    B -- no --> C[Delete log files past log_retention_days]
    C --> D[Measure: state and log folders, free space]
    D --> E{At the start mark, or below min_free_mb?}
    E -- no --> R[Record the check]
    E -- yes --> F[Delete installers of settings carried out, oldest first]
    F --> G[Then old log files, oldest first]
    G --> H[Evicted installers recorded]
    H --> R
```

- **Installers** (category cache) may go only when every setting that names them was `compliant` or `applied` in this round; installers still waiting to install are protected. An evicted installer is not fetched again (`content::fetch` skips it) until a setting naming it is no longer carried out (an app removed by hand, a repair): then `storage::settle` forgets it before the next round's downloads, and the plugin reports `pending` ("waiting for the package to download") for that one round, never `failed`. With the server out of reach, such an app can't be put back until it is reachable again, which is why only a budget breach evicts anything.
- **Logs** (category info log): rolled-over `agent.log.N` and other `*.log` files; the current `agent.log` is protected. State, keys, the offline secret and the policy are never listed.
- **Report:** the last check is in the `mdm` inventory section as `storage` (`own_bytes`, `cache_bytes`, `log_bytes`, `free_bytes`, `limit_bytes`, `deleted`, `freed_bytes`, `expired_logs`, `still_over`, `low_space`); older servers keep it inside that section.
- **Per-device usage:** `GET /api/v1/storage/devices` (`mdm-api/src/storage.rs` `devices`, permission `device.view`, device-group scope applies) reads that field for every device that isn't retired: totals of what the agents hold, how many devices are low on space or over their budget, and the devices themselves, low space and over budget first, then the largest (`limit` and `offset`; `reporting` is the number of rows, so the console numbers the pages). Devices whose agent sends no `storage` field (older agents, or no check yet) are counted as not reporting, never as full or empty (rule 5). The console shows it under Settings → Storage as **Storage on devices**; `mydmctl storage devices` prints the same.

**Android** (14 Dec 2026, branch `feature/android-storage`; `backend/StorageJob`, core `Storage` checked against `schema/test-vectors/storage-plan.json`, which `mdm-core`'s vector test writes from `mdm_core::storage`): the same budget at the end of a round, at most once an hour, also without the setting (its defaults). It measures the app's data folder and the free space of its volume. The items are downloaded APKs (`cache/apk`) and branding pictures (`files/branding`), category cache; a file is protected while a setting naming its SHA-256 was not carried out this round, and an evicted file is downloaded again when a setting needs it (the APK cache is normally empty already, since an APK is deleted once installed). APKs no setting names any more, left from installs that never finished, go after 7 days whatever the budget says (`expired_installers` in the report). The log fields don't apply: Android's log buffer has its own limit. The report is the desktop's `storage` field in the `mdm` section, with `log_bytes` and `expired_logs` 0. Lab run on the API 35 emulator, 19/19 (14 Dec 2026, `android/scripts/storage-emulator-test.sh` against a branch server): an APK left 10 days ago expired and a new one stayed, the check reached **Storage on devices**, and with a 1 MB budget the oldest file went and pruning stopped at the stop mark.

Not yet: the offline queue (no agent keeps an event queue of its own today: the desktop agent sends inventory and reports from current state, and the Android queues (offline unlock events, location reports) have their own limits), Linux package caches, the Windows component store clean-up, monitoring sources, forwarding to syslog.

## Build spec: pruning of server history

Approved by the owner with these defaults and built 14 Dec 2026 (branch `feature/history-pruning`): the rest of the phase 1 item "pruning of server history tables and local backups". **Local backups** need nothing new: `mdm-backup` already keeps `backup.keep_daily`, `keep_weekly` and `keep_monthly` and deletes older backups after each run ([backups](backup-upgrade-and-rollback.md)). **Server history:** the nightly cleanup (`mdm-api/src/cleanup.rs`) already prunes past inventories, script output, device locations, ransomware incidents and app control events. These per-device history tables grow with every round and nothing prunes them yet:

| Table | What a row is | Proposed setting (default) | Always kept |
| --- | --- | --- | --- |
| `device_reports` | one settings report per round | `history.report_days` (90) | the newest report of each device |
| `compliance_results` | one rule result per check | `history.compliance_days` (365) | the newest result of each device, setting and rule (what evidence reports and the Compliance page read) |
| `device_commands` | a signed command and its ack | `history.command_days` (365), counted from the result or the expiry | commands still `queued` or `pending` |
| `script_runs` | a script run's record (output already goes after `scripts.output_retention_days`) | `history.script_run_days` (365) | runs not finished |
| `wsus_events` | a Windows Update client event | `history.wsus_event_days` (180) | none needed |
| `user_signin_events` | a MyDM sign-in at a device | `history.signin_event_days` (365) | none needed |
| `admin_access_requests`, `app_control_requests`, `store_requests`, `credential_requests`, `signin_requests`, `boot_sessions` | requests and sessions | `history.request_days` (365), counted from when they were decided, ended or expired | open ones |
| `inventory_changes` | one inventory change | `history.inventory_change_days` (0 = keep, as today) | the device timeline needs it; 0 keeps the current behaviour |

- **Settings:** each is an `int(0, 3650, "days")` entry in `mdm_db::settings::REGISTRY`, category `cleanup`, `Edit::Admin`, 0 meaning keep forever. They appear on the Settings page by themselves, and none is a security path. The audit log is never pruned here (archiving with signed checkpoints comes in phase 9).
- **How:** one function per table in `mdm_db::cleanup`, deleting at most 10,000 rows per statement in a loop, so a large first run never holds a long lock, each batch in its own transaction under the tenant's scope (row-level security). The counts go into the cleanup report (`GET /api/v1/cleanup`, `cleanup_runs`) and the preview (`GET /api/v1/cleanup/preview`), and one audit entry per table and run (`history.pruned` with the table, cutoff and count, actor `system` or the admin who ran it).
- **Indexes:** a new migration adds `(tenant_id, received_at)`-style indexes where a table has none on its time column (add only: expand, rule 1).
- **Older agents:** nothing changes for them; only server rows are deleted.
- **Upgrade path (docs/UPGRADING.md):** the first nightly cleanup after the upgrade deletes history older than the defaults. Admins who must keep more set the settings before upgrading, or right after (the cleanup runs at `cleanup.hour_utc`). The preview shows the counts first. Rollback: older releases ignore the settings; deleted rows come back only from a backup.
- **Tests:** `mdm-device/tests/history_prune_flow.rs`: rows on both sides of each cutoff, the "always kept" rows kept, 0 keeping everything, another tenant's rows untouched, the counts in the report and the audit entries.

**As built:** the rules are one table, `mdm_db::cleanup::HISTORY` (table, setting, condition, and what is always kept), pruned by `prune_history` and counted by `history_count`; `mdm-api/src/cleanup.rs` runs them after the other steps (script runs before commands, since a run keeps its command) and puts the counts in the run's `history_pruned` and the preview's `history`. Two kinds of rows stay beyond the table above, because other tables point at them without a cascade: commands named by a kept script run or password reset, and boot sessions an enrollment token names (a boot session's events go with it). Requests count as open while they can still be used: an app control approval until its `until`, a password view or sign-in request until it expires. The inventory change log has no default limit (owner, 14 Dec 2026). `device_reports` and `inventory_changes` were append-only by trigger; their triggers now allow a delete only inside a transaction that set `mdm.history_prune` (migration `20261214000110`), which only `prune_history` does, a batch of 10,000 rows per transaction. `audit_log` is never pruned. Since migration `20261219000100` these two tables and `compliance_results` are split by month, the flag's value for them is `partitioned`, and the nightly run first drops months that ended before every tenant's limit ([Build spec: monthly partitions](scalability-device-side-decisions-queues-and-server-pools.md#build-spec-monthly-partitions)).

```mermaid
flowchart TD
    A[Nightly cleanup] --> B{history setting is 0?}
    B -- yes --> K[Table kept]
    B -- no --> C[Cutoff = now minus the days]
    C --> M[Split tables, nightly run: drop months past every tenant's limit]
    M --> D[Delete up to 10,000 rows past the cutoff, except what the table always keeps]
    D --> E{10,000 deleted?}
    E -- yes --> D
    E -- no --> F[Audit history.pruned with the count]
```
