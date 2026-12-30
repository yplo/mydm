# mdm-supervisor: PID 1 of the container

Starts the services of `MDM_ROLE` (`server`: `mdm-api`, `mdm-device`, `mdm-broker`, and `mdm-staging` with `MDM_STAGING=connected`; `edge`: `mdm-edge`; `staging`: `mdm-staging`), restarts them when they exit, and reports health on `MDM_SUPERVISOR_LISTEN` (default `127.0.0.1:8090`).

As PID 1 it runs as two processes: the first only starts the second, passes signals on to it and collects every process that ends (`init.rs`), so health checks that ran into their timeout don't pile up as zombies.

When `MDM_PUBLIC_LISTEN` is set (the image sets `0.0.0.0:8080`) it owns the console port: while `mdm-api` starts or is down it serves the status page (`status.html`) with the start-up steps services report as `MDM-PROGRESS {json}` lines, `503 starting` for `/api/…`, and always `/system/v1/status`, `/system/v1/events` and `/system/v1/resources` (memory per service, disk space and speed, link speed for the sizing panel). `mdm-api` reports how backups stand as `MDM-BACKUP {json}` lines (state `off`, `none`, `done`, `failed` or `unverified` and two times, nothing else since the page is public); the status document carries them as `backup` and `backup_warning`, and the page shows the warning when backups are off, failed, unverified, missing or more than 36 hours old. `MDM-KEK {"state":"missing"}` from `mdm-api` puts `keys_warning` there: stored secrets need a key that `MDM_KEK` lacks. Once the API answers it forwards to it with a fresh per-start `MDM_INTERNAL_KEY`. A late answer doesn't count as down: requests wait until the API answers. It counts as down when nothing listens any more or it has been silent for 30 seconds (`front::Watch`).

<!-- toc:begin -->
**Contents**

- [Run and test](#run-and-test)
- [Configuration](#configuration)
- [See also](#see-also)
- [Modules](#modules)
- [Routes](#routes)
<!-- toc:end -->

## Run and test

```sh
cd server
MDM_ROLE=server MDM_BIN_DIR=target/debug cargo run -p mdm-supervisor
cargo test -p mdm-supervisor     # unit tests in front.rs, status.rs, resources.rs, shares.rs; tests/init.rs (Linux)
```

## Configuration

`MDM_ROLE`, `MDM_BIN_DIR`, `MDM_SUPERVISOR_LISTEN`, `MDM_PUBLIC_LISTEN`, `MDM_API_INTERNAL_LISTEN`, `MDM_STAGING`, `MDM_DB_CONNECTIONS`. Every variable is described in [`AGENTS.md`](../../../AGENTS.md) §5 and [`server/README.md`](../../../server/README.md); numbers an admin may change are server settings (Settings page), not variables.

## See also

`PLAN.md` "First-run setup, recovery and system status in the web admin" and "Server sizing and feature recommendations"; [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §4 and §5.1.

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `db_login.rs` | A database login per service (docs/design/database-roles-per-service.md): each service gets a URL with its own role, and only `mdm-api` the owner's. |
| `demo.rs` | Demo mode's key ceremony (docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md, "Signing keys in demo mode"): the part of demo mode's initial setup that `mdm-api` must never do itself, because it makes **offline** … |
| `front.rs` | The public console port (`MDM_PUBLIC_LISTEN`, 8080 in the image): the supervisor answers it so the web admin can show boot and upgrade progress while `mdm-api` isn't running (PLAN.md, "First-run setup, recovery and system status in the web … |
| `init.rs` | PID 1 of the container: starts the supervisor proper as its child, passes signals on to it and collects every process that ends. |
| `main.rs` | `mdm-supervisor`: PID 1 of the `mdm` container (PLAN.md, "Server deployment (Docker)"; ARCHITECTURE.md §4). |
| `resources.rs` | What the container has to work with, for the sizing page in the web admin and the sizing step of first-run setup (PLAN.md, "Server sizing and feature recommendations"). |
| `restore.rs` | `mdm-supervisor restore --from <backup folder> --identity <key file> [--content-dir DIR]` (docs/design/backup-upgrade-and-rollback.md, "First build"): checks the backup against its manifest, decrypts it with the offline backup key, loads … |
| `shares.rs` | What each service gets of what they share (docs/design/ scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: connections and CPU"): |
| `status.rs` | System status for the web admin (PLAN.md, "First-run setup, recovery and system status in the web admin"): the supervisor's state, the step it is on with its progress, a short log and the services, served at `/system/v1/status` and … |
<!-- modules:end -->

## Routes

Generated from the service's routers (and, for `mdm-api`, the permissions in `rbac.rs`) by `python3 scripts/doc-tables.py --write`.

<!-- routes:begin -->
| Path | Methods | Handler module |
| --- | --- | --- |
| `/system/v1/status` | GET | `front` |
| `/system/v1/events` | GET | `front` |
| `/system/v1/resources` | GET | `front` |
| `/healthz` | GET | `main` |
| `/status` | GET | `main` |
<!-- routes:end -->
