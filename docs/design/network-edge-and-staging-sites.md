# Network edge and staging sites

Design of one part of MyDM. The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).

**Status: spec approved by the owner, 5 Dec 2026** (owner: "start work on the network edge and staging setup"; decisions below). Building on branch `feature/edge-staging`.

<!-- toc:begin -->
**Contents**

- [Today](#today)
- [Goals](#goals)
- [Edge node](#edge-node)
- [Staging site](#staging-site)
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
- Today's `MDM_ROLE=edge` with a database URL keeps working for one release with a deprecation warning, then is removed (the new edge needs no database).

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

## Phases

1. **Edge content cache:** sites, join, edge certificate, `/edge/v1/wanted`, prefetch and on-demand fill, `mdm.content_sources@1`, agent (Windows, Linux, Android) source list, console Sites page, tests with a mock WAN cut. Lab: a branch VM as edge, a Windows and an Ubuntu VM installing a catalog MSI and a Windows update through it with the WAN to the server blocked after prefetch.
2. **Staging paired over HTTPS and air-gapped bundles, together** (owner's decision): staging certificate, `/staging/v1` work/results/blobs, staging without database access; bundle key, export on staging, import in the console and `mydmctl`, request bundles; tests against the existing staging flows.
3. (Optional) Edge relay of the device API for branches that must keep enrolling and syncing while the WAN is down.

## Decisions

Decided by the owner on 5 Dec 2026:

1. **Edge reach:** HTTPS only, with the edge's own certificate; never the database.
2. **What the edge serves:** content only in phase 1; the device API stays central (relay is the optional phase 3).
3. **Device discovery:** the server-filled signed setting `mdm.content_sources@1` per group.
4. **Staging:** paired over HTTPS and air-gapped bundles built **together** in phase 2.
