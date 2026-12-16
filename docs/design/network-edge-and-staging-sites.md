# Network edge and staging sites

Design of one part of MyDM. The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).

**Status: spec approved by the owner, 5 Dec 2026** (owner: "start work on the network edge and staging setup"; decisions below). Building on branch `feature/edge-staging`.

<!-- toc:begin -->
**Contents**

- [Today](#today)
- [Goals](#goals)
- [Edge node](#edge-node)
- [Staging site](#staging-site)
  - [Remote staging: design (phase 2)](#remote-staging-design-phase-2)
  - [On the staging machine](#on-the-staging-machine)
  - [First run, updates and regular sync](#first-run-updates-and-regular-sync)
  - [Multipart transfers](#multipart-transfers)
- [Reports from devices](#reports-from-devices)
- [Keys and trust](#keys-and-trust)
- [Older agents and servers](#older-agents-and-servers)
- [Console and command line](#console-and-command-line)
- [Failure cases](#failure-cases)
- [Built so far](#built-so-far)
- [Phases](#phases)
- [Decisions](#decisions)
<!-- toc:end -->

## Today

- `MDM_ROLE=edge` runs `mdm-device` alone, connected **to the central database**. That is an interim stopgap: a branch site needs database access over the WAN, and it caches nothing.
- `MDM_ROLE=staging` runs `mdm-staging` alone, also **connected to the central database** (as the restricted role `mdm_staging`), and writes converted files into a content directory the server must share. Pass-through downloads need staging's fetch endpoint reachable from `mdm-device`.
- Devices fetch everything (policies, commands, content, install scripts, WSUS files) from the central server.

## Goals

1. **Edge node** at a branch site: devices there download content (apps, Windows and driver updates, agent packages, images) from a cache on their LAN, so the WAN carries each file once. The edge holds **no database and no keys**, and needs only outbound HTTPS to the server.
2. **Staging site**: the one internet-facing machine can live in a DMZ or another network with **no database access**, and a fully air-gapped install moves staged content on removable media as a **signed bundle**.
3. Offline first stays true: a branch keeps serving what it has cached while the WAN is down, and devices keep enforcing what they hold.

## Edge node

**What it is:** the same `mdm` image with `MDM_ROLE=edge`, running a new service `mdm-edge` (replacing today's `mdm-device` in that role). It serves, on the site's LAN:

| Path | What | Source |
| --- | --- | --- |
| `GET /device/v1/content/{sha256}` | Any content blob by hash | Its cache; on a miss, fetched from the server once (single flight), then served |
| `GET /mdm/agent/{sha256}`, `/mdm/agent/android/{sha256}.apk` | Agent packages | Cache, as above |
| WSUS file links (`/wsus/...` content) | Windows update files | Cache, as above |
| `GET /edge/v1/status` | Health, cache size, last sync, WAN state | Itself (loopback and LAN, no secrets) |

Everything else (enrollment, sync, policies, commands, reports, WSUS metadata, `/boot/v1`) stays with the central server: those need the database and keys. A later phase may relay them (see the decisions).

**Integrity:** devices already check every blob's SHA-256 against the signed policy, so an edge can't change what installs; a bad or stale blob fails the hash and the agent tries the next source. The edge itself checks the hash of everything it fetches before storing it.

**Joining:** an admin creates an edge in the console (**Settings → Sites → Add edge**), which gives a one-time join token (shown once, like an enrollment token). On the edge host: `MDM_ROLE=edge MDM_SERVER_URL=https://mdm.example MDM_CA_SHA256=… MDM_EDGE_TOKEN=…` (token through an env file, never on a command line). The edge makes a key pair, sends a CSR with the token over TLS pinned to the root hash, and gets an **edge certificate** from a new intermediate in the identity hierarchy (role `edge`, device ID = edge ID). From then on it authenticates to `/edge/v1/*` on the server with mTLS. The token is single use and expires (default 24 h).

**What it caches:** a new server endpoint `GET /edge/v1/wanted` lists the hashes the edge's site needs: every content hash referenced by the current policies assigned to groups linked to the site, current agent releases, approved Windows update and driver files for those groups. The edge prefetches them in the background within a size limit (`edge.cache_max_gb`, oldest unused evicted first, wanted items never evicted while wanted), and also fills on demand on a miss. Bandwidth: a schedule and a rate cap per edge (`edge.sync_window`, `edge.max_mbps`).

**How devices find it:** a new setting type `mdm.content_sources@1` (per group, server-filled at publish from the site's edges): an ordered list of `{url, ca_sha256?}`. The agent tries each in order for content, then the server. Rule 5: an agent that doesn't know the type reports it `unsupported` (compliant) and keeps using the server. Android uses the same list. Network boot clients get the edge's address in the generated scripts when the site has one.

**Sites:** a site is a name, its edges and the device groups (or IP ranges, later) it serves. One site may have several edges for load; agents spread by consistent hashing over the list (the existing clustering design) and fail over in order.

## Staging site

Three ways to run staging, chosen per installation:

| Mode | Staging reaches | Transfer | State |
| --- | --- | --- | --- |
| **Same host** (`MDM_STAGING=connected`) | Database (restricted role), local content directory | Direct | Built |
| **Paired over HTTPS** (new) | Only the server's `/staging/v1` API | Staging pushes finished items (metadata + blobs) over mTLS; the server pulls its work queue the same way | Proposed |
| **Air-gapped bundle** (new) | Nothing on the server's network | Staging writes a signed bundle to removable media; an admin imports it in the console | Proposed |

**Pairing** works like the edge: a one-time token from **Settings → Sites → Add staging**, a CSR, a **staging certificate** (role `staging`). The server keeps the work staging needs (feeds to poll, catalogs, driver lookups, approved items to fetch) in its database as today; staging asks `GET /staging/v1/work` and posts results to `POST /staging/v1/results` with the blobs uploaded by hash (`PUT /staging/v1/blobs/{sha256}`, resumable). Feed credentials keep their own key (`MDM_FEED_KEYS` on staging, public half on the server), so the server never sees a plaintext feed password. Pass-through downloads in this mode go through the server asking staging (`GET /staging/v1/fetch/...` reversed into a queued fetch), or are turned off.

**Bundles** (`bundle_format` 1, already reserved in rule 1): a tar of `manifest.json` (items, hashes, sizes, the work they answer, created, staging ID, the server's last known bundle number) plus the blobs, with a detached Ed25519 signature by the staging site's **bundle key** (`kid`, offline-made at pairing, rotatable). The server verifies the signature against the paired staging's registered keys, checks every blob's hash, refuses bundle numbers it has already imported (replay), and imports in one transaction. A "what to fetch" request can go the other way as a signed **request bundle** from the server, so an air-gapped staging knows what to download.

### Remote staging: design (phase 2)

Decided by the owner on 5 Dec 2026: remote staging keeps **its own local database** (the same
schema and migrations) and exchanges **signed bundles** with the server; the same bundles travel
over HTTPS (paired) or on removable media (air-gapped), so both modes share one code path. A remote
staging machine receives **hardware IDs only** for driver lookups (no device names, IDs, users or
other inventory), and its certificate comes from a new **`staging` intermediate**, signed offline
like the `edge` one.

**Two kinds of bundle** (`bundle_format` 1):

| Bundle | From → to | Carries |
| --- | --- | --- |
| **Work** | server → staging | What staging needs as input: tenants and the settings staging reads, feeds (`app_feeds`) with credentials still sealed to the feed key, tracked apps and sources (`apps`, `app_sources`), the block list and update rules, pending lookups (`feed_lookups`, `driver_lookups` as hardware IDs only), scan requests, approvals that ask staging to fetch files, and the server's last imported result number |
| **Results** | staging → server | What staging produced: new upstream versions (`app_upstream_versions`), catalog and index rows (`feed_packages`, `feed_indexes`), feed status columns, driver updates and catalog status, scans (`package_scans`), staging's audit entries, and the files themselves by SHA-256 |

**Format:** a tar file with `manifest.json` (format, kind, tenant, staging ID, bundle number, the
other side's last number it has imported, created, per table the rows, and the list of files with
SHA-256 and size), `manifest.sig` (detached Ed25519 over `mdm_bundle@1\n` and the manifest's exact bytes, with
its `kid`; the tag keeps a bundle signature from counting as an envelope signature of the same
command key), and `files/<sha256>`. Readers ignore unknown tables and columns (rule 1).

**Who is the authority for what:** the server owns every input row (work bundles overwrite them on
staging); staging owns the result rows and the result columns of shared tables (feed status, last
checked, errors), which results bundles overwrite on the server. Rows are matched by their primary
keys; a results row for something the server deleted meanwhile is dropped.

**Import rules** (`mdm_db::staging_bundles::import_results`, step c): every row is written under the
importing tenant whatever it says, and only into columns the table has; tables the server doesn't
know are listed as ignored. Per table:

| Table | Taken from staging | Never taken |
| --- | --- | --- |
| `content_blobs` | Rows of files whose bytes came in the bundle (stored first) | Pass-through columns; rows without their file |
| `apps` | Description, icon, details-synced time; the name only while it still equals the package id | New apps, platform, identifier |
| `app_sources` | Last poll, last error, baseline done; a halt only when none is set and staging set it after the work bundle it acknowledges was made (so a halt an admin cleared doesn't come back) | New sources, every admin setting |
| `app_upstream_versions` | New versions in `quarantined`, `needs_review`, `withdrawn` or `rejected`; on existing ones the feed's view (published, listed, moderated, prerelease, last checked) always, and the conversion (installer, size, setting, review notes) and a move to `withdrawn` or `rejected` only while the version is undecided (`quarantined`, `ready`, `needs_review`) | Approvals, `ready`, retirements, approval columns; versions of unknown sources |
| `feed_indexes`, `feed_packages` | Each feed with an index row: its read, and its package list replaced as a whole | The refresh request time; feeds the server doesn't have |
| `feed_lookups`, `driver_lookups` | Answers to lookups the server asked for (a feed lookup once) | New lookups, the query |
| `driver_updates`, `driver_catalog_status` | Staging's rows | |
| `package_scans` | New scans of known versions; requests a later scan answers are removed | |
| `audit_log` | Each entry, appended to the server's own chain as `staging:<id>` with staging's actor and time in the detail | Staging's hashes |

The work bundle (`WORK`) carries `server_settings` (none sealed under the KEK), `staging_secrets`,
`app_feeds`, `apps`, `app_sources`, `app_upstream_versions`, `package_blocklist`, pending
`feed_lookups`, `feed_indexes`, `driver_lookups` (filled from the fleet first, hardware IDs only),
`driver_updates`, live driver approvals (without their group) and `package_scan_requests`, without
admin names. Rollout rules and group IDs stay home: staging never rolls anything out.

**On the staging machine** (`mdm_db::staging_bundles::import_work`, `results_rows`,
`referenced_files`; step d builds the commands around them): a work bundle's rows are upserted by
primary key, the server being the authority, except the columns staging owns (`STAGING_OWNED`,
the mirror of the import rules above); an upstream version's status follows only the server's
decisions (approved, retired, rejected) or replaces one staging hasn't moved itself; a reference
to a file staging doesn't hold is left out; admin names it doesn't receive are filled with
`server`. With no fleet of its own, staging's driver discovery searches the hardware IDs the work
bundle brought (`mdm-staging/src/drivers.rs`). Its results bundle carries its rows of every
results table and every file they name (`sha256`, `icon_sha256`, `file_sha256`).

**Mirroring, end to end** (`mdm-staging/tests/staging_mirror.rs`): a server database and a
staging database of its own, two rounds of bundles: the tracked app and the fleet's hardware IDs
go out (no device), staging converts 1.0.0 from a local feed and looks the drivers up in a local
catalog, the server approves 1.0.0 and an admin approves a driver; the next work bundle carries
the approvals, staging converts 1.1.0 and fetches the signed driver, and the server rolls 1.1.0
out to a group with the installer and the driver cabinet byte for byte as staging fetched them. Nothing
about devices, groups or policies leaves the server.

One exchange, as built in step c (`staging_machines.rs` `export_work` and `import_results`; the
staging side comes in steps d and e):

```mermaid
sequenceDiagram
    participant A as Admin
    participant S as Server
    participant G as Staging machine
    A->>S: POST work
    S->>S: driver lookups from the fleet
    S->>S: next work number, rows of WORK
    S->>S: sign with the command key
    S-->>A: work bundle n
    A->>G: carry or send work bundle n
    G->>G: check against the key manifest
    G->>G: poll feeds, convert, scan
    G-->>A: results bundle m, acknowledges n
    A->>S: POST results
    S->>S: check bundle key, number above the last, files
    S->>S: files into the content store
    S->>S: rows by the import rules, one transaction
    S-->>A: summary of taken, dropped, ignored
```

**Signing and trust:**
- Results bundles are signed by the staging machine's **bundle key** (Ed25519, made on staging at
  pairing, its public half registered with the server under a `kid`; rotation: announce the next,
  switch, retire; two valid during the overlap). The server imports a results bundle only when its
  signature verifies against a registered, unrevoked key of that staging machine, every file
  matches its SHA-256, and its number is higher than the last imported (no replays).
- Work bundles are signed by the server's **command key** (online, already in the key manifest);
  staging verifies them against the key manifest it got at pairing (signed by the offline trust
  root, pinned at pairing) and refuses older numbers.
- Paired over HTTPS, staging signs in with its certificate from the `staging` CA (mTLS, exact
  SHA-256, immediate revocation), as edges do.

**Paired over HTTPS:** staging asks `GET /staging/v1/work` (the latest work bundle), and uploads
`/staging/v1/results/uploads` (a results bundle in resumable parts). **Air-gapped:**
an admin exports a work bundle in the console (or `mydmctl staging export-work`), carries it to
staging (`mdm-staging import-work <file>`), and brings back the results (`mdm-staging
export-results <file>`, then **Import** in the console or `mydmctl staging import <file>`).

**Build order:** (a) the bundle format with signing, checking and replay protection (done 5 Dec
2026: crate `mdm-bundle`, tests for round trip, replays, keys, files, kind, staging machine and
format); (b) pairing, the `staging` CA and keys (done 5 Dec 2026: migration `20261209000500_staging_machines`, `mdm_db::staging_machines`, `/api/v1/staging-machines` with `site.view`/`site.manage`, `/staging/v1` join, key announce and activate, certificate renewal; the overlap ended by `retire_old_keys` after 7 days; test `staging_pairing_flow.rs`); (c) work export and results import on the
server, table by table (done 5 Dec 2026: `mdm_db::staging_bundles` with the tables in `WORK` and
`RESULTS`, migration `20261209000510_staging_bundles` for the log, `POST /api/v1/staging-machines/{id}/work`
and `/results`, `GET …/bundles`, `site.manage`/`site.view`, `Signer::sign_bundle`; test
`staging_bundle_flow.rs`; rules below under "Import rules"); (d) staging's own database mode and its import and export, and (e) the HTTPS
transport (12 Dec 2026; "On the staging machine" below); (f) console and `mydmctl` (done); (g) a lab run: a staging container with no route to the
server's database, connected over HTTPS, then air-gapped with bundles on a shared folder.

### On the staging machine

`mdm-staging/src/remote.rs` and `remote_https.rs` (the machine's side), `mdm-exchange` (the
server's side, shared by `mdm-api` and `mdm-device`).

- **State:** `staging.json` in `MDM_STAGING_STATE_DIR` (readable by its owner only, replaced
  atomically): the pinned trust roots and the key manifest held, the bundle key, the credential and
  certificate, the last work number, and what the server has acknowledged. Beside the server there
  is no such file and staging shares the server's database as before. With it, staging uses a
  PostgreSQL database of its own: the server's schema, migrated by staging itself.
- **Commands:** `setup`, `status`, `sync`, `sync-folder`, `import-work`, `export-results`,
  `rotate-key` (docs/ADMIN-CLI.md "Remote staging: regular sync"). The service does the same on a
  timer (`MDM_STAGING_SYNC_SECS`). A PostgreSQL advisory lock allows one exchange at a time.
- **Taking in work:** the key manifests a work bundle carries are checked against the trust roots
  held, then the bundle's signature must be from a command key that is valid now. Rows the server no
  longer has (untracked feeds, removed settings) are removed here, and approvals it took back are
  revoked here.
- **Results carry what is new:** files the server hasn't acknowledged, the index and packages of
  feeds read since, audit entries since the last acknowledged bundle, and the small tables whole.
  Nothing is sent when nothing changed. `export-results --full` sends every file again, for a
  server restored from a backup.
- **Bundle key rotation:** `rotate-key` makes the next key. Results bundles name it, signed with the
  key in use; once the server has one, staging signs with the new key, and the first bundle signed
  with it makes the new key active on the server. The old key ends after 7 days.
- **Not carried by bundles yet:** agent packages, boot images and web app icons. A server without
  internet access gets them as before (offline agent bundle, uploaded images and icons).

```mermaid
stateDiagram-v2
    [*] --> Next: rotate-key
    Next --> Announced: named in a results bundle
    Announced --> Active: server acknowledged it
    Active --> Retiring: a newer key becomes active
    Retiring --> Retired: 7 days
    Active --> Revoked: revoked by an admin
    Retiring --> Revoked: revoked by an admin
```

### First run, updates and regular sync

Asked for by the owner (5 Dec 2026): setting up and updating a staging machine should be easy.

- **First run:** adding a machine (console **Sites → Staging machines**, or `mydmctl staging add`)
  offers a **setup file** (`setup_format` 1: name, staging and tenant IDs, the server's address and
  CA pin, the one-time join token and its expiry, the trust roots and the signed key manifest, the
  server's version) instead of a bare token. On the machine one command reads it
  (`mdm-staging setup <file>`, step d): it makes the bundle key, and **connected over HTTPS** joins
  by itself (`POST /staging/v1/join`, certificate when the `staging` CA is active); **air-gapped**
  it writes a **join request file** (the same body) that an admin imports
  (`POST /api/v1/staging-machines/{id}/join`, console **Import join request**, `mydmctl staging
  join`): the token must be that machine's and still valid, the key is registered and the machine
  is paired without any network path. The setup file holds the token, so it is a secret (the CLI
  creates it readable by its owner and never overwrites one). A machine that hasn't joined gets a
  new setup file (`POST …/{id}/join-token`; the old token stops working). It pins the trust roots
  from the setup file, so work bundles are checked from the first one.
- **Updates:** staging runs the same image as the server, so it updates the same way
  (`deploy/mdm-host-update.sh` on its host, or `podman load` of the image file on an air-gapped
  host). Bundles carry `sender_version`; the server records the machine's version from its join
  and its results (`staging_machines.version`) and the console flags a machine whose version
  differs from the server's. Bundle formats are numbered and readers ignore what they don't know
  (rule 1), so an older machine keeps working until it is updated; a newer `format` is refused
  with a message saying which side to update.
- **Regular sync:** paired over HTTPS, staging syncs on its own timer (step e: fetch work, post
  results in parts, no admin action). Air-gapped, each pass is one command on the server's side,
  `mydmctl staging sync <machine> --dir <folder>` (inbox in number order to `done/` or `failed/`,
  a new work bundle in `outbox/` once the last was taken), run by cron or Task Scheduler where the
  transfer folder lands; the staging side runs the mirror command `mdm-staging sync-folder <folder>`
  (docs/ADMIN-CLI.md, "Remote staging: regular sync").

### Multipart transfers

Asked for by the owner (5 Dec 2026): bundles travel in **parts of a fixed size**, so a large results
bundle (installers, driver packages) survives a broken connection and fits media with a file size
limit. Every part is exactly the part size except the last, which holds the rest
(`mdm_bundle::parts::{count, len}`).

- **Over HTTPS** (`mdm-api/src/staging_machines.rs`): `POST /api/v1/staging-machines/{id}/results/uploads`
  with the bundle's `size` (and optionally its `sha256` and `filename`) starts an upload; the
  answer fixes `part_size` (setting `staging.bundle_part_mb`, default 64 MB, or the client's own
  `part_size`, 1 MiB to 4 GiB; for FAT32 media at most 4095 MiB, its file size limit) and `parts`.
  The whole bundle may be up to `staging.bundle_max_gb` (default 64 GB); each file inside it is
  still limited by `content.max_upload_mb`.
  `PUT …/uploads/{upload}/parts/{n}` (from 0, any order, again to replace) takes one part, refused
  unless it is exactly its length and, with `Mdm-Part-Sha256`, its hash. `GET …/uploads` and
  `GET …/uploads/{upload}` list what arrived, so a client resumes with the missing parts.
  `POST …/uploads/{upload}/complete` (409 while a part is missing) reads the parts in place as one
  stream (`mdm_bundle::parts::Chain`: no joined copy, which 4 GiB parts would double), checks the
  whole against `sha256` when given, and imports exactly as `POST …/results` does (the bundle's own
  signature, number and file checks); the upload is then gone, imported or refused.
  `DELETE …/uploads/{upload}` discards one. Parts wait in the content store's `tmp/` folder;
  uploads not completed within `staging.upload_keep_hours` (default 168) are deleted by
  `mdm-api` every 10 minutes (`staging_machines::spawn`, which also ends key overlaps after
  7 days). Permissions: `site.manage` (reading: `site.view`). Table `staging_uploads` (migration
  `20261209000520`). The console uploads this way (parts up to 256 MB are hashed in the browser; larger ones are sent
  straight from the file without being read into memory); `mydmctl` streams every part from disk
  and reads a split bundle's parts in place after checking them against their index.
- **On removable media** (`mdm_bundle::parts::split` and `join`): `<bundle>.part0001…` and an index
  `<bundle>.parts.json` (`parts_format` 1: name, size, SHA-256, part size, each part's SHA-256).
  Joining checks every part first and names the first missing or damaged one, so only that file
  is copied again; the index isn't signed, since the joined bundle is checked as a whole.
- Work bundles carry rows only and stay one download.

```mermaid
stateDiagram-v2
    [*] --> open: POST uploads
    open --> open: PUT part n
    open --> open: complete with a part missing, 409
    open --> [*]: complete, imported
    open --> [*]: complete, refused
    open --> [*]: DELETE
    open --> [*]: expired, staging_machines spawn
```

## Reports from devices

Asked for by the owner (5 Dec 2026): devices report a misbehaving edge, and the server revokes it
when needed.

- **What devices report** (`POST /device/v1/edge-reports`, at most 50 per request, sent at the end
  of a download round): the edge's address, the kind and the file's SHA-256. Kinds:
  `hash_mismatch` (the edge served bytes that don't match the signed policy's hash: since an edge
  checks every file itself, this means tampering or a failing disk), `unreachable` (no
  connection) and `http_error`. After a hash mismatch the device doesn't ask that edge again until
  its next round.
- **What the server does:** reports are kept per edge (`edge_reports`, insert-only). When
  `edge.revoke_after_mismatch_devices` different devices (default 3; 0 = never) report a hash
  mismatch for the same edge within 24 hours, the edge is revoked at once (credential and
  certificates), audited as `system:edge-reports`, and within a minute `mdm-api` republishes the
  site's `Edges:` policy without it. Counting different devices means one compromised or broken
  device can't take an edge out. Unreachable and HTTP errors never revoke; they show on the Sites
  page with the hash mismatches ("Device reports (24 h)"), where an admin can revoke by hand.
- **Older agents and servers:** an older agent never sends reports; an older server answers 404
  and the agent drops them.

## Keys and trust

New, each with `kid`, lifetime, rotation and a place in the rotation drill (rule 2):

| Key | Held by | Rotation |
| --- | --- | --- |
| Edge identity certificate (P-256) | Edge, issued by a new `edge` intermediate | Renewed at 70 % of life like device certificates; revoked in the console (exact SHA-256 check, immediate) |
| Staging identity certificate (P-256) | Staging, `staging` intermediate | Same |
| Staging bundle signing key (Ed25519) | Staging (offline-made) | Announce next, switch, retire, like release keys; two valid during an overlap |
| Join tokens | Server (hashed, `s1$…`) | Single use, expire |

The X.509 and Ed25519 hierarchies stay apart; edges and staging never hold policy, command, release or vault keys.

## Older agents and servers

- Agents without `mdm.content_sources@1` keep downloading from the server; nothing they hold changes.
- A newer agent talking to an older server never sees the setting and uses the server.
- Edges and staging speak versioned APIs (`/edge/v1`, `/staging/v1`, `bundle_format`); a server serves the previous majors as rule 1 says.
- Today's `MDM_ROLE=edge` with a database URL keeps working for one release with a deprecation warning, then is removed (the new edge needs no database). The warning (16 Dec 2026): the supervisor and `mdm-device` log it at start, and `mdm-device` writes the audit entry `edge.legacy_running` (`mdm_db::edges::note_legacy_edge`, at its start and daily while it runs, at most once per host and 12 hours) to the central database it is connected to; the upgrade check `legacy_edge` (`mdm-api/src/upgrade.rs`) names the hosts seen within 7 days, so Owners and Admins see it in the upgrade wizard and its banner.

## Console and command line

- **Settings → Sites:** sites, their edges and staging, join tokens, status (last seen, cache fill, WAN, bundle number), revoke.
- **Apps & updates:** where an item is cached (server, which edges).
- `mydmctl sites|edges|staging …` for the same, and `mydmctl bundle import <file>`.
- Server sizing (`console/src/sizing.ts`): edge and staging entries.

## Failure cases

- WAN down: the edge serves its cache; misses fail and agents fall back to the server (which also fails) and retry later, as today.
- Edge disk full: evict unused, refuse new prefetch, report in status; never evict a wanted item for an unwanted one.
- Hash mismatch from the server or a bundle: drop the blob, report, retry from the server (edge) or reject the bundle (import).
- Revoked edge or staging: their certificate stops working at once; agents skip an edge that fails and use the next source.
- Replayed or out-of-order bundle: refused; the console shows the expected number.

## Built so far

Phase 1, server side (5 Dec 2026, branch `feature/edge-staging`): migration `20261205000400_edge_sites` (`sites`, `site_groups`, `edges`, with row-level security policies), `mdm_db::edges`, the console API `/api/v1/sites` and `/api/v1/edges` (`mdm-api/src/sites.rs`; permissions `site.view`, `site.manage`; setting `edge.join_token_hours`), `/edge/v1` on `mdm-device` (`mdm-device/src/edge.rs`: `join`, `wanted`, `content/{sha256}` with byte ranges, `status`, `credential/rotate`), `mydmctl sites …`, and the test `mdm-device/tests/edge_flow.rs`. **Interim:** edges authenticate with a bearer credential (hashed, rotatable, two valid during a rotation) until the edge certificate. The `mdm-edge` service (5 Dec 2026, `server/services/mdm-edge`): join, prefetch of the wanted list smallest first within `MDM_EDGE_CACHE_GB`, single-flight on-demand fill **only for hashes the site wants**, least-recently-used eviction that never drops a wanted item, byte ranges, status reports, serving its cache while the WAN is down; root pinned by `MDM_CA_SHA256` as the agents do; `MDM_ROLE=edge` runs it when `MDM_SERVER_URL` is set (the database-connected interim edge otherwise, with a deprecation warning); test `mdm-edge/tests/edge_cache.rs`. **Devices don't authenticate to the edge** (it can't check their credentials without the database): a blob's 256-bit hash is the key to it, and the edge never fetches a hash its site doesn't want. `mdm.content_sources@1` (5 Dec 2026): schema, one managed policy per site `Edges: <site>` (`mdm-api` `sites::sync_site`, migration `20261205000410`) with the addresses of the site's edges that aren't revoked, assigned at priority 0 to its groups and taken off groups that leave, a new version only when the list changes; the Windows and Linux agent (`content::sources`, `Client::at`) and Android (`HttpClient.setEdges`, set by the sync) try the edges in order without the device's credential, then the server, the hash deciding. Console **Sites** page (5 Dec 2026, `console/src/sites.tsx`): sites, their groups (checkboxes), edges with their state, cache and last report, adding an edge (the join token shown once with Copy), a new join token, revoking, deleting a site; every word translated. Edge certificates (5 Dec 2026; owner's decision: a separate `edge` intermediate, made like the others and signed offline): migration `20261205000420_edge_certs` (role `edge`, `issued_certs.edge_id`), `mdm_pki::issue_edge_cert`, a CSR at `join` and `POST /edge/v1/certificate/renew`; the gate takes the certificate first (exact SHA-256, active edge), and revoking the edge, a new join token or deleting its site revokes its certificates; `mdm-edge` makes its key, keeps the certificate (`edge-cert.pem`, `edge-key.pem`), signs in with it over https and no longer sends the bearer, and renews at 70 % of the lifetime (`devices.cert_days`). Without an active `edge` CA, or over plain http, the bearer credential stays. Tests: `edge_flow.rs` `edges_sign_in_with_their_certificate`, `mdm-edge/tests/edge_mtls.rs` (real TLS). Lab run 10/10 (5 Dec 2026; `server/deploy/lab-edge-run.sh up`, then `python server/deploy/lab-edge-test.py <static agent> <mdm-edge>`): the real `mdm-edge` behind a cuttable "WAN" (`lab-tcp-forward.py`) and an Alpine container as the device; the edge joined and prefetched, the device got the file from the edge with the server's copy deleted, the edge kept serving it with the WAN cut and reported the server unreachable, and a corrupted edge copy made the device fall back to the server, report the mismatch and get the edge revoked and shut out. Still to do in phase 1: a run with VMs on a separate branch network and https with the edge certificate, the user guide with screenshots.

Phase 2, remote staging (5 to 12 Dec 2026, branch `feature/staging-remote`; migrations `20261209000500` to `000520`): pairing with bundle keys and the `staging` CA (`mdm-api/src/staging_machines.rs`, `mdm-device/src/staging.rs` `/staging/v1`), the bundle format (crate `mdm-bundle`), the server's side of the exchange (crate `mdm-exchange`, `mdm_db::staging_bundles`), multipart transfers, and the machine's side with a PostgreSQL database of its own (`mdm-staging/src/remote.rs`, `remote_https.rs`; commands `setup`, `status`, `sync`, `sync-folder`, `import-work`, `export-results`, `rotate-key`). Tests: `staging_bundle_flow.rs` and `staging_pairing_flow.rs` in `mdm-device`, `staging_mirror.rs` in `mdm-staging`. Lab script with the real binaries and the real Chocolatey feed: `server/deploy/lab-staging-test.py`.

## Phases

1. **Edge content cache:** sites, join, edge certificate, `/edge/v1/wanted`, prefetch and on-demand fill, `mdm.content_sources@1`, agent (Windows, Linux, Android) source list, console Sites page, tests with a mock WAN cut. Lab: a branch VM as edge, a Windows and an Ubuntu VM installing a catalog MSI and a Windows update through it with the WAN to the server blocked after prefetch.
2. **Staging paired over HTTPS and air-gapped bundles, together** (owner's decision; design in "Remote staging: design (phase 2)"): staging certificate, `/staging/v1` work/results/blobs, staging without database access; bundle key, export on staging, import in the console and `mydmctl`, request bundles; tests against the existing staging flows.
3. (Optional) Edge relay of the device API for branches that must keep enrolling and syncing while the WAN is down.

## Decisions

Decided by the owner on 5 Dec 2026:

1. **Edge reach:** HTTPS only, with the edge's own certificate; never the database.
2. **What the edge serves:** content only in phase 1; the device API stays central (relay is the optional phase 3).
3. **Device discovery:** the server-filled signed setting `mdm.content_sources@1` per group.
4. **Staging:** paired over HTTPS and air-gapped bundles built **together** in phase 2.
