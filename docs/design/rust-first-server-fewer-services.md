# Rust-first server, fewer services

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The server is one Docker container, `mdm`, running a set of small Rust services as separate processes, plus PostgreSQL. Together they replace about ten third-party containers. Only the WireGuard mesh and RADIUS still use third-party services, and both are optional.

| Function | Before | Now | Notes |
| --- | --- | --- | --- |
| TLS termination and routing | Caddy or Traefik | `mdm-gateway` | rustls; checks device certificates and routes to internal services |
| Admin API and console | Go `api` + static container | `mdm-api` | Serves the console's static files; web UI stays TypeScript |
| Device API, enrollment, sync | Go `api` | `mdm-device` | Kept apart from admin traffic |
| Background jobs, webhooks | Go `worker` | `mdm-worker` |  |
| MQTT broker | Mosquitto or EMQX | `mdm-broker` (rumqttd library) | Certificate auth and per-device ACLs in our code; Mosquitto stays a fallback if load tests fail |
| Certificate authority | step-ca | `mdm-pki` (rcgen) | Only process that can read CA keys |
| Policy and command signing | Inside the API | `mdm-signer` | Only process that can use the Ed25519 policy and command keys (see Key inventory and rotation) |
| Content store | Volume or MinIO | `mdm-content` | Files by SHA-256, app and agent downloads |
| Linux mirrors | aptly, reposync, nginx | `mdm-mirror` | apt and dnf; partial mirrors re-signed with the MDM's repo key |
| Windows updates | .NET `wu-sync` and `wu-server` | `mdm-updates` + agent | See Windows updates from the WSUS catalog; `mdm-updates` can also act as a WSUS endpoint for Windows Update Agent |
| Fetching from the internet | Scripts on the staging machine | `mdm-staging` | Feeds, update catalog, mirrors upstream, Chocolatey internalizing, bundle export |
| Container registry | registry:2 | Removed | Images travel in bundles via `docker save` / `docker load` |
| Database | PostgreSQL | PostgreSQL (kept) | Not worth rebuilding |
| Mesh control server | Headscale + derper | Headscale (optional), with its embedded DERP | Rebuilding the Tailscale control protocol is too large and fragile |
| RADIUS | FreeRADIUS | FreeRADIUS (optional) | An EAP-TLS server is a big project of its own |
| Identity provider | Keycloak or Authentik | Not needed | Local users and LDAP sync in `mdm-api`; OIDC stays optional |
| Google Android Management API | n/a | `mdm-amapi` (optional) | Only for sites that allow outbound HTTPS to Google; see Google Android Management API (AMAPI) compatibility |
| Time source for devices | None (no internet time offline) | mdm-time (ntpd-rs), optional | NTP and NTS from GPS, an internal source or the server clock |
| User file sync | SMB or NFS shares only | mdm-files (optional) | Chunked, versioned per-user file sync over HTTPS; storage on a local volume, a server-mounted NAS or S3-compatible store |

**One language for most of the system:** server, Windows and Linux agent, Linux UI core and admin tools are all Rust, sharing crates. Java remains for the Android agent, C++/WinRT with WinUI 3 for the Windows user app (linking the Rust UI core), and TypeScript for the web console.

**Trade-offs:** fewer moving parts to deploy, patch and secure, and one place to debug. In exchange, the MDM owns more code: the MQTT, PKI and mirror modules need their own tests and the security review covers them.

**How the services fit together:**

- **One container, one image:** all services are binaries in one Cargo workspace sharing crates (`mdm-core` for types and schemas, `mdm-db`, `mdm-auth`, `mdm-crypto`), shipped in one small static image.
- **Supervisor:** a small Rust process, `mdm-supervisor`, is the container's entry point. It starts each service, restarts any that crash with backoff, passes on shutdown signals, merges logs with a service prefix, and reports one combined health status.
- **Roles from one image:** `MDM_ROLE=server` starts all services; `edge` starts only gateway, content and mirror; `staging` starts only `mdm-staging`. The same image runs everywhere.
- **Exposed ports:** 443 (`mdm-gateway`) and 8883 (`mdm-broker`), plus NTP 123/UDP and NTS 4460 when the optional time service is on. Services talk to each other over Unix sockets inside the container, not over a network.
- **Service-to-service checks:** each service runs as its own Unix user. Every socket checks the caller's user ID, so for example only `mdm-api` and `mdm-device` may ask `mdm-signer` to sign.
- **Keys stay put:** CA keys sit in a directory only the `mdm-pki` user can read, and the policy and command signing keys in one only `mdm-signer` can read (the policy key can instead sit on a hardware token). The signer checks with the database that a publish or wipe was approved before signing it.
- **Events:** written to the PostgreSQL outbox and announced with `LISTEN/NOTIFY`, so no message bus is needed.
- **Database access:** each service connects with its own PostgreSQL role, limited to the tables it needs.
- **Hardening:** the supervisor starts as root only to drop each service to its own user; the file system is read-only except data volumes; no extra Linux capabilities.
- **Scaling:** run three or more nodes as a cluster (see Clustering and high availability).
- **Smallest installs:** the supervisor can also start PostgreSQL inside the same container, giving a true single-container install for small sites or labs. Production keeps PostgreSQL in its own container for easier backups and upgrades.
