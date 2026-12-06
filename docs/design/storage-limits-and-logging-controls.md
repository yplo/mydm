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
| Server and edge caches | Approved updates that at least one device still needs; the current and previous month's scan catalog (`wsusscn2.cab`) | Superseded updates once every device reports a newer one installed; updates no device needs; older scan catalogs |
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

**Built so far (5 Dec 2026, branch `feature/storage-budget`):** the shared library `mdm_core::storage` (agent-safe, no I/O in the planning part): `BudgetConfig` (share of usable free space, fixed size, minimum free space, start and stop marks, all with the defaults above and safe clamping), `plan()` (whether to prune and which items, category first and oldest first, protected items never, audit segments only when archived and allowed, `pause_collection` below the minimum free space) and `RotatingLog` (a size-limited log file with a fixed number of rolled-over copies). The Windows agent's service log `agent.log` now rolls over at 10 MB, keeping three old files. Not yet: the agent job that measures usage and acts on `plan()`, the per-source log controls as settings, forwarding to syslog.

**Server storage check (6 Dec 2026, branch `feature/storage-jobs`; `mdm-api/src/storage.rs`):** every hour (first a few minutes after start) and on **Check now** (`POST /api/v1/storage/check`, `setting.edit`), `mdm-api` measures the volume of the content store (`MDM_CONTENT_DIR`: total and free space) and what the store holds (sizes from `content_blobs`), works out the budget from the settings `storage.free_percent` (80), `storage.fixed_gb` (0 = from free space), `storage.min_free_gb` (2), `storage.start_percent` (90) and `storage.stop_percent` (80), and asks `plan()` which files to delete. Only step 1, caches, applies on the server so far: files nothing uses, by the nightly cleanup's own test (`cleanup::in_use`: every `…sha256` column, approved update files, app versions in play, hashes inside live policy payloads), and only when older than a day, so an upload whose policy is still being written is safe. Everything in use is protected; when it alone passes the budget the check reports `still_over` and the panel says what to do. `storage.mode` (Owner) decides what happens at the start mark: `report` (default) warns in the panel and the log; `prune` deletes the planned files, oldest first, each audited as `content.deleted` with `storage_check`. Reading the panel (`GET /api/v1/storage`, `setting.view`) never deletes: it shows the last check, or makes a report-only one when there is none or it is over an hour old. The panel (Settings → Storage budget) also shows the database's size and largest tables (not budgeted: PostgreSQL normally has its own volume). The last check is kept in memory per `mdm-api` process.
