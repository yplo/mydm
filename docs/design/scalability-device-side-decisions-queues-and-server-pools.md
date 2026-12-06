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
- **Back-pressure:** when queues grow, responses tell agents to come back later (`Retry-After` and a suggested next check-in time), so load flattens instead of piling up.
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
