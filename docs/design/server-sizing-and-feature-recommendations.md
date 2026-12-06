# Server sizing and feature recommendations

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Asked for by the owner (1 Dec 2026): the web admin tells the admin how much memory, disk and network each optional feature needs and recommends which to turn on or off so the server stays within its memory target and fits its disk and links. **Target 2–4 GB by default:** the default feature set fits in 2 GB, and 4 GB is the recommended default target. Status: the panel is built (Settings → Server sizing, branch `feature/server-sizing`); runtime switching of features is designed below and not built yet; the first-run wizard uses the same panel when it is built.

**What the server measures** (`mdm-supervisor/src/resources.rs`, `GET /system/v1/resources`, served on the console port also while the admin API is down, `v` 1, fields only added): the container's memory limit and use from its cgroup (v2 `memory.max`/`memory.current`, v1 `memory.limit_in_bytes`), the host's memory, the resident memory of each service the supervisor runs, size, free space and write speed of the content volume (a 32 MiB write with `fsync` 30 s after start, file removed), and the fastest link speed the kernel reports for a non-loopback interface. Only coarse figures leave (MB, GB, Mbit/s): no paths, interface names, process IDs or command lines. It is unauthenticated like `/system/v1/status`, so it is part of the security review of the status and setup endpoints. The internet speed is never measured (that would need a download, and only staging may reach the internet): the admin enters it.

**Settings** (category `sizing`, `mdm_db::settings`): `sizing.memory_target_mb` (default 4096, 0 = the container's limit or the host's memory; a lower container limit always wins), `sizing.devices` (default 500), `sizing.internet_mbps` (0 = unknown), `sizing.lan_mbps` and `sizing.disk_mbps` (0 = use what the server measured). They are read only by the console's sizing panel.

**Estimates** (`console/src/sizing.ts`, labelled as estimates on the page): idle memory measured in the lab container on 1 Dec 2026 (mdm-api 20 MB, mdm-device 12 MB, mdm-broker 8 MB, mdm-supervisor 10 MB, mdm-staging 130 MB; PostgreSQL 17 about 270 MB with 128 MB shared buffers and a 54 MB database), plus room for peaks, plus per-device growth. Where a feature's service runs, the measured figure replaces the estimate when it is higher.

| Feature | Memory (estimate) | Disk | Needs | Switch |
| --- | --- | --- | --- | --- |
| Core services (API, device API, MQTT, supervisor) | 128 MB + 30 KB per device | 2 GB + 0.5 MB per device | – | always on |
| PostgreSQL on this host | 384 MB + 100 KB per device | 1 GB + 5 MB per device | disk ≥ 20 MB/s | its own container; off when the database is elsewhere |
| App feeds (staging) | 192 MB | 10 GB | internet ≥ 2 Mbit/s | service (`MDM_STAGING=connected`) |
| Linux package repositories (apt) | 256 MB while reading an index | 5 GB | staging, internet ≥ 5 Mbit/s | on demand |
| Android repositories (F-Droid) | 160 MB while reading an index | 3 GB | staging, internet ≥ 2 Mbit/s | on demand |
| Windows updates (catalog, WSUS endpoint) | 384 MB while importing | 30 GB | internet ≥ 10 Mbit/s, disk ≥ 30 MB/s | on demand |
| Network boot | 48 MB | 20 GB | LAN ≥ 100 Mbit/s | inside mdm-device (restart) |
| Pass-through downloads (planned) | 64 MB | none (saves disk) | staging, internet ≥ 20 Mbit/s; recommended, and switched on by the server, below 50 GB free | inside mdm-staging and mdm-device (setting) |
| Malware scanning (ClamAV) | 1.25 GB (1–1.5 GB, about twice while reloading) | 1 GB | internet ≥ 1 Mbit/s | its own container (compose profile `scan`) |
| Remote assistance (guacd, planned) | 160 MB (about 50 MB per session) | 1 GB | LAN ≥ 10 Mbit/s | service |
| Mesh VPN (Headscale, planned) | 96 MB + 50 KB per device | 1 GB | – | service |
| Google AMAPI (planned) | 48 MB | – | internet | service (`mdm-amapi`) |

Defaults on: core, PostgreSQL, staging, apt, F-Droid, Windows updates (about 1.6 GB for 500 devices, under 2 GB minus headroom). ClamAV fits only with the 4 GB target.

**Recommendations:** 15 % of the target (at least 256 MB) stays free for peaks and the page cache. When the features that are on exceed the rest, the panel marks the least important optional ones *Turn off* until they fit (priority order: ClamAV, planned services, network boot, F-Droid, apt, staging, Windows updates, PostgreSQL); features inside the mdm container are also checked against the container's own limit. Features that are on but can't work (a needed feature off, not enough disk) are marked *Turn off*. Features that are off are marked *Turn on* (default features that fit), *Fits if needed* or *Leave off* (with the reason: not enough memory or disk). Each feature lists its own problems in plain words: internet or LAN slower than it needs, disk writes slower than it needs, disk space short, internet speed unknown. The page shows a vertical stacked memory bar (one segment per feature, the target line, the headroom band, the container limit if lower), the toggles (a plan; they change the estimate, not the server), **Apply recommendations**, **Defaults** and **What runs now**.

## Turning features on and off at runtime

Asked by the owner (1 Dec 2026): can features be loaded and unloaded, so the sizing toggles actually free memory? What is possible:

- **Separate services can be stopped and started without rebuilding the image.** Every service is its own process under `mdm-supervisor`, so stopping one frees all of its memory. Today the set of services is fixed at container start from `MDM_ROLE` and `MDM_STAGING` (`services_for` in `mdm-supervisor/src/main.rs`), so changing it means changing the environment and restarting the container. Services that can be switched this way: `mdm-staging`, and later `mdm-amapi`, guacd, Headscale, `mdm-mirror`, `mdm-files`, `mdm-time`.
- **Features inside a service** (network boot and the WSUS endpoint in `mdm-device`, catalog import in `mdm-api`) are switched by configuration and need that service to restart, not the container. Most of them use memory only while they work (an index read, a catalog import), so leaving them on costs little when idle.
- **Containers beside mdm** (PostgreSQL, ClamAV through the compose profile `scan`) are started and stopped by the container engine, not by the supervisor; the console can only say how.
- **Compiled-in plugins can't be loaded or unloaded.** Server plugins and agent plugins are cargo features compiled into the binaries. Rust has no stable ABI for loading native code at runtime, and loading code would also bypass the release signature. A later option is WebAssembly plugins signed with the release key and run in a sandbox (wasmtime), which could be loaded and unloaded at runtime; not planned before go-live.

**Design for runtime switching (not built yet; needs the owner's approval and a security review):**

1. The supervisor keeps the wanted feature set in its volume (`/var/lib/mdm/system/features.json`, versioned like its other state) and starts the union of the role's required services and the services of the features turned on. Environment variables such as `MDM_STAGING` stay as overrides that lock the feature (shown read-only, as for settings).
2. `mdm-api` gets `PUT /api/v1/system/features` (Owner, two-admin when `settings.two_admin` is on, audited) and forwards the change to the supervisor over its local socket with a peer-UID check (the per-service Unix sockets planned for phase 9), never over TCP or the public port.
3. The supervisor starts or stops the affected services at once (stop: SIGTERM, 10 s, then kill; start: the normal restart loop). Features inside a service restart only that service, after the API has written their configuration. The status page shows each step.
4. In first-run setup the wizard writes the chosen set before the services first start, so a small server never starts what it doesn't use.
5. The sizing panel's toggles then become real switches for features with a `service` or `restart` switch; `on_demand` features keep their own pages; `external` ones keep showing how.
6. Older agents are unaffected: devices never see which server features run, and a feature that is off answers its device API paths with `404` or `410` exactly as a server without it, so the fallback rules of rule 1 hold.
