# Scalability: device-side decisions, queues and server pools

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The architecture is arranged so devices do the expensive work of deciding what they need, the server only verifies and records, and all traffic flows through queues that any server in a pool can drain.

**1. Devices decide, the server verifies**

1. **Shared, cacheable manifests:** the server publishes signed manifests that are the same for every device in a group: group policy versions, the app catalog (versions and hashes), the Windows update catalog and mirror metadata. They change rarely, are fetched with ETags, and are served from edge caches, so thousands of devices read the same few files.
2. **Device-side evaluation:** each agent merges its groups' policies locally by priority (a deterministic merge shared between agent and server), compares the app catalog with its inventory, runs the Windows update scan or the package manager's check locally, and evaluates compliance rules itself.
3. **Compact plan to the server:** the device sends a small plan: its merged-policy hash and the exact items it intends to install or change, each with version and hash.
4. **Server verification:** the server checks the plan against cheap indexed lookups (approval, ring, eligibility, maintenance window, quota, revocation). The expected merged-policy hash is cached per combination of groups, so devices with the same groups share one calculation. It then returns a short-lived signed approval naming exactly those items.
5. **Apply and report:** the device downloads by hash from the nearest edge cache, verifies hashes and the approval, applies, and reports the result.

The server never computes applicability for each device across the whole catalog, and a tampered or stale plan is refused at step 4. This replaces signing a separate policy document for every device: policies are signed per group version, and the merged result is verified by hash.

**2. Everything is queued**

- **Check-ins and reports** are accepted by the gateway into an ingest queue and acknowledged at once (`202 Accepted`); workers process them in batches. A burst of devices coming online after an outage just lengthens the queue for a while.
- **Commands and messages** to devices sit in a per-device outbox and are delivered by MQTT or picked up at the next poll.
- **Rollouts are paced:** the rollout scheduler releases approvals in waves, limited per site and per edge cache, and devices add random jitter.
- **Back-pressure:** when queues grow, responses tell agents to come back later (`Retry-After` and a suggested next check-in time), so load flattens instead of piling up. Built (6 Dec 2026, contract §37): each `mdm-device` process gives the scheduled device routes (check-in, sync, inventory, reports, acks, compliance results) at most `devices.max_concurrent` slots (`mdm-device/src/busy.rs`); beyond that it answers `503 busy` with `Retry-After` (`devices.busy_retry_secs` plus up to 20 % at random), and while more than three quarters full it adds `Mdm-Next-Check-In`. Agents share one backoff rule (`mdm_core::backoff`, Java `core/Backoff`, vectors `schema/test-vectors/backoff.json`) and wait at least what a busy answer names, at most 6 hours. Inventory, reports and compliance results that arrive while it is more than three quarters full are queued ("Build spec: ingest queue" below). Not built yet: the queue length itself as a signal and per-tenant shares.
- **Fairness:** queues are partitioned by tenant with per-tenant rate limits, so one tenant can't starve others.
- **Where the queues live:** in PostgreSQL, as partitioned append-only tables claimed in batches with `FOR UPDATE SKIP LOCKED`, so no extra message broker is needed and any worker on any node can take the next batch.

**3. A pool of servers**

- Several `mdm` nodes can run active-active against the same database, before or without full high availability (which phase 10 adds).
- **Device distribution:** agents receive the node list and pick a home node by consistent hashing on their device ID, which spreads MQTT connections and check-ins evenly and keeps each device on one node; they move to the next node if theirs fails. Admin traffic can use DNS or a load balancer.
- **Shared work:** ingest workers, schedulers and webhook senders on every node claim from the same queues, so adding a node adds capacity without configuration.
- **Node roles:** busy sites can give some nodes only content and mirror duties.
- **Design targets, to be confirmed by load tests:** around 10,000 devices per node and 50,000 per three-node pool, with check-ins every 15 minutes.

**4. Threads and cores**

- **Server:** each Rust service runs a multi-threaded async runtime sized to the CPU cores it's allotted. CPU-heavy work (hashing, chunking, signature checks, catalog parsing, compression) runs on a separate bounded worker pool, so it never blocks request handling.
- **CPU shares:** the supervisor gives each service a share of the container's cores and a memory limit (cgroups), adjustable in the settings registry, so a busy ingest worker can't starve the gateway.
- **No global locks:** shared in-memory state is sharded; work passes through bounded channels, which apply back-pressure instead of growing without limit; signatures are verified in batches.
- **Agents:** run at low CPU and disk priority (Windows background mode, Linux `nice` and I/O class, Android scheduled jobs), with a configurable CPU cap (default one core), so management never slows the user's work.

**5. Database pooling and minimal locking**

- **Pools:** each service has its own connection pool. The supervisor divides PostgreSQL's connection limit between services and nodes, so adding nodes can't exhaust it; its local database socket can also pool transactions.
- **Append, don't update:** reports, events, inventory changes, locations, USB events and audit records are only ever inserted, using batched `COPY`, into tables partitioned by time and tenant, so writers never block each other.
- **One row per device for current state:** updated with upserts keyed by device; no shared rows that many devices write to.
- **No hot counters:** totals for dashboards are computed in the background and stored in summary tables, not updated on every event.
- **Short transactions:** no transaction waits on the network or a device; default isolation is read-committed, with serializable used only for approvals and signing.
- **Optimistic edits:** admin edits use version numbers (ETag / If-Match) instead of row locks.
- **Audit chain without contention:** one writer task per tenant appends audit records in batches, so the hash chain never becomes a lock.
- **Reads off the primary:** console reports and dashboards read from replicas where they exist.
- **Maintenance:** partitions are dropped by age instead of deleting rows, and autovacuum is tuned for append-heavy tables.

<!-- toc:begin -->
**Contents**

- [Build spec: ingest queue](#build-spec-ingest-queue)
- [Build spec: connections and CPU](#build-spec-connections-and-cpu)
- [Build spec: monthly partitions](#build-spec-monthly-partitions)
- [Build spec: download pacing per group](#build-spec-download-pacing-per-group)
- [Build spec: load test with simulated devices](#build-spec-load-test-with-simulated-devices)
<!-- toc:end -->

## Build spec: ingest queue

Status: approved by the owner on 7 Dec 2026 (phase 1, "Device API and sync") with the recommended options: queue only when busy, on by default. Built (merged 9 Dec 2026): `mdm-device/src/ingest.rs` (`admit` decides, `spawn` starts the worker), `mdm_db::ingest`, `mdm-api/src/ingest.rs`, migration `20261207001300_ingest_queue`; tests `mdm-device/tests/ingest_flow.rs`.

**Goal.** After an outage or a big rollout many devices report at once. Today a device beyond
`devices.max_concurrent` gets `503 busy` and sends the same report again later. With the queue the
server takes the report, writes it down in one insert and works it off when it has room.

**Queue only when busy.** A report is processed in the request, as today, while the process is at
most three quarters busy (`busy::crowded`). Above that, or while the device still has reports
waiting, it goes to the queue. Small installations therefore see no change: a device page is current
the moment the device has reported. (Alternative: always queue, as "Everything is queued" above says.
It has one code path, but every report then shows up a moment later, and it needs a working worker
even for ten devices.)

**What can be queued**

| Route | Queued when busy | Why |
| --- | --- | --- |
| `POST /device/v1/inventory` | yes | The heaviest: parsed, compared and logged item by item |
| `POST /device/v1/reports` | yes, unless it carries an `offline_unlock…` or `security.…` event | Those events are audited, and an offline unenroll retires the device, before the device gets its answer |
| `POST /device/v1/compliance/results` | yes | Many rows per report |
| check-in, sync, acks | no | The device needs the answer, or a command's state depends on it |
| Command results over MQTT (`ack` topic) | always | `mdm-broker` writes them (`mdm_db::ingest::push_acks`) and `mdm-device` applies them with the same function as the acks route (`sync::apply_acks`): a result closes its command, so whoever records it must also do what follows, such as retiring an unenrolled device, and the broker has no rights for that. Only results for the device's own open commands are queued |

**No wire change.** Agents in the field read the answer, so it stays `200` with the same fields, not
`202`. A queued inventory answers the hashes stored so far, so a desktop agent sends those sections
again at its next inventory (6 hours later) and the server finds them unchanged; Android sends
everything once a day anyway. Reports answer the queue entry's number as `report_id` (neither agent
reads it). Contract, agents and Android stay as they are.

**Order and safety**

- Everything that can refuse a report runs before it is queued: the device's credential, size limits
  and validation. A bad report still gets its `400` at once.
- Personal phones: hardware IDs and networks are stripped before the entry is written (contract §31),
  so the queue never holds them.
- Entries of one device are applied in the order they arrived. Worker and request both take the
  device's row lock first (as `inventory::apply_report` does today). A report that must not wait
  first applies that device's waiting entries, then itself, in one transaction.
- An entry is deleted in the transaction that applies it, so a crash applies it exactly once.
- Entries of a device that has been retired meanwhile are dropped.

**Table** `ingest_queue` (one migration, forced row-level security): `id`, `tenant_id`, `device_id`,
`kind` (`inventory`, `report`, `compliance_results`, `acks`), `payload`, `received_at`, `attempts`,
`next_try_at`, `failed_at`, `error`, `overtaken`. A plain table rather than a partitioned one: rows live for
seconds, and partitions help tables that keep history (step 2).

**Worker.** A task in each `mdm-device` process (moves to `mdm-worker` when that becomes a service).
It claims devices with `FOR UPDATE SKIP LOCKED`, taking tenants in turn so one tenant can't starve
the others, and applies up to 50 entries of one device per transaction. It starts at once when this
process queues something, looks every second while others work on what is due and every 15 seconds
otherwise, and uses at most a quarter of the connection pool. It runs whatever `ingest.max_waiting`
says, so turning the queue off empties it.

The statuses below are read from the row: `attempts = 0` or a later `next_try_at` is waiting,
`failed_at` is failed (`mdm_db::ingest`: `push`, `done`, `failed`, `retry`, `purge`, `drop_device`).

```mermaid
stateDiagram-v2
  [*] --> waiting: report arrives while busy
  waiting --> [*]: applied and deleted
  waiting --> waiting: error, tried again after 1, 5, 15, 60 minutes
  waiting --> failed: fifth error
  failed --> waiting: Retry in the console
  failed --> [*]: deleted after 7 days
  waiting --> [*]: device retired, dropped
```

**A failed entry** stops nothing: the device's later entries go on. An entry that had an error never
brings old state back once a newer one of its kind was applied (`mdm_db::ingest::overtake`): older
inventory is dropped, because the device sends those sections again (see above), older compliance
results are dropped when they are for the same setting, and an older report is marked `overtaken` and
only adds its history line when a later try or Retry applies it.

**Settings** (Settings, Enrollment and devices): `ingest.max_waiting` (default 50,000 entries,
0 = never queue, which is the earlier behaviour). When the queue is full, devices get `503 busy` as
before. The count is per tenant and up to a second old.

**Console and API.** `GET /api/v1/ingest` (`setting.view`): waiting, oldest entry's age, failed
entries with device and error; `POST /api/v1/ingest/{id}/retry` (`setting.edit`, audited). Shown under
Settings, Server sizing; `mydmctl ingest show|retry`. Admins scoped to device groups see only their
devices' entries, and no answer ever holds an entry's content. A device page says how many reports wait
(`waiting_reports` in `GET /api/v1/devices/{id}`).

**Tests.** Flow tests on PostgreSQL: order per device, the event that must not wait, a crash between
claim and commit, two workers, a tenant with a long queue beside one with a short one, a retired
device, a poisoned entry, stripping on a personal phone, an agent of the previous release. A load run
of 10,000 simulated devices reporting at once, before and after, with the figures below.

**Load run** (9 Dec 2026, `ingest_flow.rs` `load`, release build). 10,000 devices send an inventory with
200 apps and a compliance report at the same moment. `devices.max_concurrent` is 400, the pool has 20
connections and five workers. Told that the server is busy, a simulated device tries again after one
second (a real one waits two minutes). The requests go straight to the router, without TLS. Server and
PostgreSQL 17 (in the Podman machine, on a USB hard disk) shared the dev PC with a running Windows VM,
so compare the two columns, not the figures with another machine.

| | Queue off (`ingest.max_waiting` 0) | Queue on (50,000) |
| --- | --- | --- |
| Every report taken after | 197 s | 128 s |
| Every report applied after | 197 s | 277 s |
| Slowest request of a device, median | 8.4 s | 4.1 s |
| Slowest request of a device, 95th percentile | 13.8 s | 10.5 s |
| Busy answers | 323,453 | 360,581 |

With the queue, devices were done about a third sooner and waited half as long in the median. The price is
extra work: each report is written twice, so the server showed all of them about 40 % later, and the
queue did not reduce the number of busy answers. No report was lost in either run. It was one run per
column.

**Upgrade.** One new table, nothing by hand. To roll back, set `ingest.max_waiting` to 0 and wait
until nothing is waiting; an older server ignores the table and would leave its entries unapplied.

**Later steps, each on its own:** (2) `device_reports`, `inventory_changes` and `compliance_results`
partitioned by month; (3) summary tables for the dashboards: not needed so far, measured 19 Dec 2026
with 10,000 devices and 6.6 million compliance results (the home page's fleet queries take 16 ms, the
failing rules 0.8 s; the framework view took 21 s and was rewritten to about 4 s); (4) rollout pacing per group; (5) pools
and CPU shares from the supervisor ([built](#build-spec-connections-and-cpu) 20 Dec 2026).

**Decided by the owner** (7 Dec 2026)

1. Queue only when busy (not always).
2. `ingest.max_waiting` is 50,000 by default (not 0, off until an admin turns it on).

## Build spec: connections and CPU

Step 5 of the later steps above, built 20 Dec 2026. Server only: no change to a contract, the database or
an agent.

**Connections.** Each service opens its own pool: 10 connections for `mdm-api`, 20 for `mdm-device`, 10 for
`mdm-broker`, 5 and one for each of its 4 listeners for `mdm-staging`. PostgreSQL allows 100 by default,
so a second node still fits and a third doesn't, and small managed databases often allow fewer than 49.

- `MDM_DB_CONNECTIONS` says how many one container may open. The supervisor (`shares.rs`) first gives every
  service the least it works with (4, 4, 3 and 2 + 4), then divides the rest in the proportion of the built-in
  numbers, and hands each its part as `MDM_DB_POOL`. The sum never exceeds the limit.
- Too small a number stops the supervisor with the smallest one that works. Unset, everything stays as it was.
- With several nodes, each gets its own number, and together they stay below PostgreSQL's `max_connections`
  with a few left for backups and `psql`.
- It is a variable and not a server setting: the pools are open before settings can be read.
- The ingest workers stay at a quarter of `mdm-device`'s pool.
- Not counted: the one connection a restore test or a backup opens for a while.

**CPU.** `mdm-staging` runs at niceness 10, and so does everything it starts. On busy cores it gets
about a tenth of the time of a service that answers devices or admins, and all of it on idle ones. Nothing to set.

**Not built:** memory limits and fixed CPU shares per service. Both need cgroups of the supervisor's own, which
a container without extra rights can't make; limit the whole container instead.

**Tests.** `shares.rs`: the built-in numbers come out of their own total, no total is exceeded, too few are
refused, and on Linux the priority a started program has. Lab run (22 Dec 2026, `lab.sh up poolshares` with
staging and `MDM_DB_CONNECTIONS=20`): the parts were 4, 5, 3 and 2, staging ran at niceness 10, and under 60
parallel API and device requests the services held at most 15 connections (api 4, device 3, broker 2, staging
6 with its listeners), counted per process from `/proc` in the container.

## Build spec: monthly partitions

Step 2 of the later steps above, written 19 Dec 2026, merged the same day (`feature/history-partitions`). Server only:
no change to the device API, the admin API or an agent.

**Why.** `device_reports`, `inventory_changes` and `compliance_results` are the three tables every device
keeps adding to. They are one heap each today, so the nightly cleanup deletes old rows one by one, the
space stays allocated and the indexes keep growing. Split by month, old months are dropped whole.

**Layout**

| Table | Split by | Limit (setting) |
| --- | --- | --- |
| `device_reports` | `received_at` | `history.report_days` (90) |
| `inventory_changes` | `received_at` | `history.inventory_change_days` (0, keeps everything) |
| `compliance_results` | `checked_at` | `history.compliance_days` (365) |

- One partition per calendar month (UTC), named `<table>_y2027m01`, made three months ahead, and one
  default partition for rows no month takes (a device's `checked_at` far in the future, the newest
  rows of a month that was dropped). Not split by tenant: every index already starts with the device or the tenant, and partitions
  per tenant would multiply the tables.
- The primary key becomes `(id, <split column>)`, because PostgreSQL needs the split column in it. `id`
  still comes from the same sequence. Nothing refers to these rows by a foreign key.
- Row-level security is enabled, forced and given the `mdm_tenant` policy on the table and on every
  partition, so `every_tenant_table_has_the_forced_policy` keeps holding for each of them.

**Upgrade.** The migration renames each table, makes the split table under the old name and attaches the
old one as the partition of everything up to the end of the current month. No row is copied. It reads each
table once (to check the range) and builds one index, during which the server is starting anyway; about a
minute per ten million rows on the dev PC is the figure to confirm. Nothing to do by hand.

**Making and dropping months.** A function in the database, `mdm_history_partitions()`, makes missing
months. `mdm-api` calls it at its start and with the nightly cleanup. It runs with the rights of the role
that owns the tables, so it works with a login per service (`feature/service-db-roles`), takes no
arguments, and can only make partitions of these three tables.

The nightly cleanup keeps its rules, above all that the newest report of each device, and its newest
result per rule, always stay:

1. Rows past the tenant's limit are deleted as today, in batches. Tenants can have different limits.
2. Before that, a month that has ended for more than the longest limit of any tenant is taken off the
   table, the rows that must stay are put into the default partition, and the month is dropped, in one
   transaction. Only the nightly run does this; a run started by a person deletes row by row. A
   limit of 0 for any tenant means no month of that table is dropped.

```mermaid
stateDiagram-v2
  [*] --> ahead: made three months before
  ahead --> current: its month starts
  current --> ended: its month ends
  ended --> [*]: past the longest limit, rows that must stay moved, dropped
```

**A trap this closes.** The cleanup picks rows by `ctid`, their place in the table's file. Every partition
has its own file, so on a split table that would delete unrelated rows that sit at the same place in
another month. The new cleanup names rows of these tables by their primary key. A server rolled back to the previous
release would still run the old statement, so the migration makes the guard triggers refuse it: they accept
the delete flag `mdm.history_prune` only with the new value, and `compliance_results` gets a guard against the old one.
The old release's nightly cleanup then stops at `device_reports`, the first history table, with an error
in the log, and prunes no history.

**Rollback.** The previous release reads and writes the split tables like before. Only its pruning of
history stops, as above, and months three months ahead run out into the default partition, which is
harmless: the next upgrade moves those rows into their month when it makes it.

**Failure cases**

- Making a month fails (no rights, no space): rows go to the default partition, the server log says so,
  and the next night tries again. The same when a month can't be dropped: its rows are deleted one by one. Reports are never refused.
- The default partition holds rows of a month that is about to be made: they are moved in the same
  transaction.
- The server stops while a month is being dropped: the transaction is undone and nothing is lost.

**Tests**

- The migration on a database of the previous release with rows in all three tables, in several months and
  for two tenants: every row is still there, with the same `id`, and the old release's statements still
  insert and read.
- The prune with rows of different months at the same `ctid`: only the old row goes (it fails with the old
  statement).
- The old statement is refused by the guard.
- A month past every limit is dropped, and the newest report of a silent device is still shown.
- Limits that differ per tenant, and a limit of 0: nothing is dropped too early.
- Requests of one tenant never see another tenant's rows through a partition.
- A row dated two years ahead, and the month made later.
- `EXPLAIN` of the device page's queries uses an index on every partition.

**Not in this step:** `audit_log` (its hash chain needs every row), batched `COPY`, summary tables, pacing
and connection pools. Each stays a step of its own.

## Build spec: download pacing per group

Step 4 of the later steps above, approved by the owner on 20 Dec 2026 with the recommended answers
(at the end). Additive to contract §37 (§37.1).

**Why.** Trial groups, A/B tests and stages decide *which* devices get a new version, and when. They
don't limit how many fetch it at once: an app version reaches a whole device group in one signed
policy, and every device of that group asks the server for the same installer at its next sync. A
300 MB installer for 200 devices is 60 GB in a few minutes over one link. An edge at a branch site
helps there, but not at the main office, at sites without an edge, or before the edge has the file.

**What an admin sets**

| Setting | Default | Meaning |
| --- | --- | --- |
| `content.downloads_at_once` (Settings, Content) | 0, no limit | Package downloads one device API process serves at the same time |
| `content.group_downloads_at_once` (Settings, Content) | 0, no limit | The same for each device group |
| On a group's page: **Downloads at once** | empty, as above | This group's own number, for example 3 for a site on a slow line |

With the defaults nothing changes for an existing installation.

**How it works**

1. A device asks for a file with the new request header `Mdm-Download: scheduled`, which says "I may be
   told to wait".
2. `mdm-device` takes one slot for the whole process and one for the device's group, and gives both back
   when the transfer ends, breaks off or has run for 30 minutes (so a stalled device can't block its
   group; its transfer goes on).
3. With no slot free the answer is `503 busy` with `Retry-After`, the same answer and backoff as §37:
   `devices.busy_retry_secs` plus up to 20 % at random.
4. The agent reports the setting `pending` with "waiting for its turn to download", applies everything
   else of the round, and tries again after the wait.

```mermaid
sequenceDiagram
  participant D as Device
  participant S as mdm-device
  D->>S: GET content, Mdm-Download scheduled
  alt a slot is free
    S-->>D: 200 and the file
    Note over S: slot given back at the end
  else the group or the server is full
    S-->>D: 503 busy, Retry-After
    Note over D: setting pending, held policy enforced
    D->>S: asks again after the wait
  end
```

**Never told to wait:** a download a person asked for in the App Store, **Force now** and `mdm.critical`
packages, Windows updates and their catalog, agent releases, scripts, icons, images under 5 MB or of
unknown size, and edges filling their cache. The agent leaves the header out for these, and the server never refuses a request without it.

**Older agents and servers (rule 5).** The header is what keeps older agents safe: today's Android agent
reports a failed download as a `failed` setting, so a `503` would make the phone non-compliant. An agent
without the header is always served, and still takes a slot, so newer devices make room for it. A new
agent against an older server sends a header that is ignored.

**Failure cases**

- The server restarts: the counters start at zero, transfers that were cut are asked for again.
- The group's number is lowered during transfers: they finish, and no new one starts until there is room.
- A device keeps meeting a full group: after 6 hours of waiting for the same file it leaves the header out
  once, so no device waits for ever.
- Two server processes: each counts for itself, as with `devices.max_concurrent`.

**Where it goes**

| Part | Change |
| --- | --- |
| `mdm-device` | `pacing.rs` (slots, held by the response stream), used by `content.rs` `device_download` |
| `mdm-db` | migration: table `group_pacing` (`tenant_id`, `device_group_id`, `downloads_at_once`) with row-level security; the two settings |
| `mdm-api` | `GET` and `PUT /api/v1/device-groups/{id}/pacing` (`group.view`, `group.edit`), audited as `group.pacing` |
| Agents | Rust `content.rs` and `agent.rs`; Android `HttpClient`, `AppInstaller` |
| Console, `mydmctl` | the two settings appear by themselves; the number on the group's page; `mydmctl groups pacing` |
| Documents | contract §37, `docs/UPDATES.md`, `docs/UPGRADING.md` (nothing to do by hand) |

**Tests:** slots given back at the end of a transfer, when the device disconnects and after 30 minutes; a
full group refused while another group is served; a request without the header always served; an
unchanged server with the defaults; the Rust and the Android agent report `pending`, never `failed`, and
finish after the wait; the header left out for each case above; another tenant's group is never read.
Lab: ten agents in containers and a group limit of 2, counting transfers at the same time.

**Decided** (owner, 20 Dec 2026)

1. Off by default, so an upgrade changes nothing.
2. Windows updates through the built-in WSUS endpoint are left out: Windows Update's own
   client fetches those, and an error there shows up as a failed update. They can be spread with
   **Settings, Windows update deployment**.

## Build spec: load test with simulated devices

Checks the design targets above: 10,000 devices per node and 50,000 per three-node pool, with a check-in
every 15 minutes. The tool is `server/services/mdm-device/examples/device_load/`, a lab program that is
in no package and not in the image; `server/deploy/lab-device-load.sh` runs it against a server and a
PostgreSQL of its own with limited CPU and memory ([how to run it](../LAB-SETUP.md#container-and-load-tests)).
Tool and script were written on 25 Dec 2026; the first runs were on 28 Dec 2026 (**Figures** below).
The connections to `mdm-broker` have their own load test
([Load spike](messaging-and-push-mqtt.md#load-spike)).

**A simulated device** follows the agent's code: HTTP/1.1 over one new TLS connection per round with its
own certificate, then `sync` with the last `ETag`, `acks` when there are commands (answered
`unsupported`), sign-in factors (not on Android) and a report with 40 settings, also after a `304`. At the
agent's rates it adds an inventory with 150 apps, one of them changed (every 6 hours), and asks for an
agent update (hourly). Of 20 devices 11 are Windows, 4 Linux, 4 Android and 1 FreeBSD.

**Phases**

| Phase | What happens | Limit (option) |
| --- | --- | --- |
| Enroll | Devices missing in the state file enroll, 64 at a time, and sync once | every device enrolls |
| Steady | Rounds spread evenly over the interval, compressed by `--speed` | 95th percentile of every route 1 s, 0.1 % errors, 1 % busy answers |
| Policy | A new policy version for every group, then every device at once, as after a push | all on the new policy within 900 s |
| Reconnect | Every device at the same moment, with four failed rounds behind it (a 15-minute outage) | all synced within 1,800 s |

The design names device counts and the 15-minute interval only. The other limits were chosen for this
test and can be changed with options: a policy change should be through within one interval. A reconnect
gets two, because a device that was away for 15 minutes and is turned away once waits up to 15 minutes
by its own backoff, whatever the server asks for. The reconnect is the worst case on purpose: real
devices come back spread over their backoff.

**Waits are real.** A device that is turned away (`503` with `Retry-After`) or gets no answer waits as
`mdm_core::backoff` says, in real seconds, also in a compressed steady phase.

**The tool must not measure itself**

- Signatures are checked by one device in 100 (`--verify-every`), with the agents' own code; the output
  says so. A bad one fails the run. The server's certificate chain is checked once and then compared
  byte by byte; its signature in the handshake is checked on every connection.
- Before it starts, it compares the open files it may have and the ports of its addresses with what the
  run needs, and refuses with exit code 3 if that is too little. Errors that mean this machine ran out of
  sockets or ports are counted apart from the server's, and make the result invalid.
- It measures how late its own timers are. More than 100 ms at the 99th percentile means the machine is
  overloaded: a missed limit is then "not valid" (exit code 3), a met one still counts.
- Times are those of served requests. Busy answers are counted beside them, since they are quick and
  would make a crowded server look fast.

**Safety.** The server's address has no default. An address that is neither this machine nor in a private
network is refused unless `--allow-public-address` is given. That doesn't recognise a real server in a
private network: never give it one. Tokens come from the environment or a file. The state file holds the
devices' keys, readable by its owner only, and belongs to one server.

**Figures** (28 Dec 2026, one lab PC running everything: server with 2 CPUs and 2 GB, PostgreSQL 17 with
1.5 CPUs and 2 GB). With 500 devices every limit is met. With 20,000 devices:

| Phase | Result | Limit |
| --- | --- | --- |
| Enroll | all in 549 s (36 a second), no errors | met |
| Steady, at the rate of 50,000 devices (55.5 rounds a second) | `sync` 47 ms and reports 6 ms at the 95th percentile, no busy answer, no error | met |
| Policy for all 20 groups at once | half after 183 s, 95 % after 336 s, all after 612 s | met (900 s) |
| Reconnect, all at the same moment | half after 905 s, 95 % after 1,822 s; 430 devices (2 %) not back when the tool gave up after 2,700 s | **missed** (1,800 s) |

The server used at most 1.2 GB of memory; PostgreSQL reached its 2 GB, file cache included. No wrong
signature. So one small node carries the everyday load of 50,000 devices, but not the return of 20,000
at once within two intervals. In both all-at-once phases about half of the `sync` requests were answered
busy, and some connections got no answer within 15 seconds (1,816 of 51,155 and 4,576 of 47,207). Each
such failure sends the device into its own backoff of up to 15 minutes, which is why devices come back in
waves with idle minutes between them.

**Why the reconnect was slow.** Two rules of the agents' own backoff, not the server's speed. The policy
phase was the same rush with heavier answers and ended after 612 s; the only difference was the four
failed rounds the devices had behind them in the reconnect.

- A device that was turned away waited the longer of the server's `Retry-After` (2 minutes) and its own
  backoff, which after the outage was 12 to 15 minutes. So nearly everybody missed the first quarter
  hour. Now only busy answers in a row lengthen the wait, and the first one starts the count again.
- At its cap the wait was cut to exactly 15 minutes for half of the devices, so 10,000 came back in the
  same second. Now the wait is spread over 12 to 15 minutes.

A model of the queue with the measured rates gives half after 895 s, 95 % after 1,832 s and 489 missing
for the old rules (measured: 905 s, 1,822 s and 430), and all back after about 915 s with both changes.

**Repeated on 29 Dec 2026 with the new waits**, same setup: every limit met.

| Phase | Before | With the new waits |
| --- | --- | --- |
| Policy for all 20 groups at once | 95 % after 336 s, all after 612 s | 95 % after 329 s, all after 354 s |
| Reconnect, all at the same moment | half after 905 s, 95 % after 1,822 s, 430 missing after 2,700 s | half after 170 s, 95 % after 843 s, all after 916 s |

Only new agents follow the new rules ([contract §37](../contracts/v1.md#37-back-pressure-shared-backoff-and-signed-discovery-additive-in-v1-6-dec-2026-phase-1-device-api-security-review-approved-by-the-owner-6-dec-2026)).

The long answers had another cause: `device_gate` looked the device up in the database before it checked
for a free slot, so in a rush thousands of requests waited for the pool's 20 connections (80,816 warnings
in the log, up to 28 s). That didn't decide when the fleet was back.

**Turned away before the lookup** (branch `fix/busy-before-database`; security path: the device API's
sign-in). A scheduled request is now refused before the database is asked whose it is:

```mermaid
flowchart TD
  A[Scheduled request] --> B{Credential or certificate sent?}
  B -- no --> C[Bare 404, no database]
  B -- yes --> D{Slots taken plus lookups running below the limit?}
  D -- no --> E[503 busy with Retry-After, no database]
  D -- yes --> F[Look the device up]
  F -- unknown --> G[401, counted as a probe]
  F -- known --> H{Slot free?}
  H -- no --> E
  H -- yes --> I[Serve it]
```

- **A caller nobody has checked yet never holds a slot.** Lookups are counted beside the slots
  (`busy::enter`), so made-up credentials can't keep known devices out for longer than their lookup takes,
  and each wrong one still counts towards a ban.
- **While the process is full, a wrong credential gets `503` too**, since nothing is looked up. It says no
  more than before: that something answers there. The `401` comes once there is room.
- **The limit is the default tenant's** at this point, because no tenant is known; the device's own tenant's
  limit still applies after the lookup.
- **One request reads settings again** when the copy of 10 seconds gets old (`mdm_db::settings::Cache`);
  the others go on with the copy they have, or all of them would wait for a connection after all.

**Not covered:** real networks, several nodes, content downloads, signed time, install plans, compliance
results, the MQTT connections, and an outage of the server itself (it isn't stopped; the devices come
back all at once).
