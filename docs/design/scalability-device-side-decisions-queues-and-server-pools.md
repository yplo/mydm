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
`kind` (`inventory`, `report`, `compliance_results`), `payload`, `received_at`, `attempts`,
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
partitioned by month; (3) summary tables for the dashboards; (4) rollout pacing per group; (5) pools
and CPU shares from the supervisor.

**Decided by the owner** (7 Dec 2026)

1. Queue only when busy (not always).
2. `ingest.max_waiting` is 50,000 by default (not 0, off until an admin turns it on).
