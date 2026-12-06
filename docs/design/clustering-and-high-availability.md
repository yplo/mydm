# Clustering and high availability

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The supervisor also runs the cluster: three or more `mdm` nodes elect a leader, keep PostgreSQL replicated with automatic failover, and share content, so losing one node doesn't stop management. A single node stays the default; clustering is turned on per install.

**Cluster layer in `mdm-supervisor`:**

- **Membership and leader election:** supervisors form a Raft group (openraft crate) over mutual TLS, using node certificates from the built-in CA. Raft holds cluster membership, the current leader and the PostgreSQL primary.
- **Quorum:** 3 nodes tolerate 1 failure, 5 tolerate 2. With only two servers, a small `MDM_ROLE=witness` node on any third machine provides the tie-break vote.
- **Split-brain safety:** a node that loses quorum stops writing: it keeps serving content and cached data but stops signing, publishing and running jobs until it rejoins.

**How each part runs in a cluster:**

| Part | Mode | How |
| --- | --- | --- |
| Gateway, admin API, device API | Active on every node | Stateless; any node answers |
| Background jobs, webhooks | Active on every node | Jobs are claimed from the database with row locks, so each runs once; schedules fire only on the leader |
| MQTT broker | Active on every node | Each node pushes to the devices connected to it; every message is also in the database, so a device that moves node or falls back to HTTPS still gets it |
| PKI and signer | Active on every node | Online keys copied encrypted to each node and unlocked at start-up (TPM-sealed or operator passphrase), or held on a hardware token per node; offline keys are never on any node. CRL publishing runs on the leader only |
| Content and mirrors | Active on every node | Files are stored by hash, so nodes pull any missing file from a peer; optional shared storage instead |
| PostgreSQL | One primary, others streaming replicas | The supervisor sets up replication, promotes a replica when the primary fails, and fences the old one. One synchronous replica means no confirmed write is lost. Services reach the current primary through a local socket the supervisor keeps pointed at it |

**How devices and admins find a working node:**

- Agents receive the list of all node addresses at enrollment and in policies, and switch to the next one if a node stops answering, with the usual backoff.
- Admins reach the console through DNS with several records, or a load balancer if you have one.
- Edge caches sync from any healthy node.

**Operations:**

- **Rolling upgrades:** upgrade one node at a time; database migrations run once, from the leader, and must stay compatible with the previous version during the roll-out.
- **Adding or removing nodes:** from the console or `mdm-supervisor cluster join|leave`; Raft membership changes one node at a time.
- **Ports between nodes:** cluster traffic and PostgreSQL replication, both mTLS, on a dedicated network if possible.
- **Backups:** unchanged, taken from a replica so the primary isn't slowed.
- **Alternative:** sites that already run a managed or Patroni-based PostgreSQL cluster can point the services at it and let the supervisor handle only the MDM layer.

**Risk:** automatic database failover is the hardest part of this design to get right. It needs fault-injection tests (killing nodes, cutting networks, filling disks) before anyone relies on it.
