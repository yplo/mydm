# mdm-edge: branch-site content cache

The edge serves devices at a branch site the content their policies name (apps, updates, images, agent packages), so the WAN carries each file once. It has no database and no keys: it joins the server once with a one-time token from the console (**Sites**, or `mydmctl sites add-edge`), then over HTTPS asks what its site needs (`/edge/v1/wanted` on `mdm-device`), prefetches it within its size limit, and serves it on the LAN at the device paths (`/device/v1/content/{sha256}`, `/mdm/agent/{sha256}`, `/mdm/agent/android/{sha256}.apk`). Every file is checked against its SHA-256 as it arrives, and devices check it again against their signed policy. Design: [`docs/design/network-edge-and-staging-sites.md`](../../../docs/design/network-edge-and-staging-sites.md).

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
MDM_SERVER_URL=https://mdm.example:8443 MDM_CA_SHA256=<root hash> MDM_EDGE_TOKEN_FILE=join-token \
  MDM_EDGE_DIR=./edge cargo run -p mdm-edge      # in the image: MDM_ROLE=edge with the same variables
cargo test -p mdm-edge                          # tests/edge_cache.rs: join, prefetch, ranges, WAN cut
```

## Configuration

`MDM_SERVER_URL` (required), `MDM_CA_SHA256` (required for https the first time; the root is then kept in `server-root.pem`), `MDM_EDGE_TOKEN` or `MDM_EDGE_TOKEN_FILE` (first start only; never on a command line), `MDM_EDGE_DIR` (default `/var/lib/mdm/edge`: credential, root, cache), `MDM_EDGE_LISTEN` (default `0.0.0.0:8081`), `MDM_EDGE_CACHE_GB` (default 50), `MDM_EDGE_SYNC_SECS` (default 600). `GET /edge/status` shows the cache on the LAN; the same report reaches the console.

## See also

[`mdm-device`](../mdm-device/README.md) (`/edge/v1`), [`mdm-api`](../mdm-api/README.md) (`/api/v1/sites`, `/api/v1/edges`), [`docs/ADMIN-CLI.md`](../../../docs/ADMIN-CLI.md) "Sites and edges".

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | The branch-site edge (docs/design/network-edge-and-staging-sites.md, phase 1; `MDM_ROLE=edge`): a content cache with no database and no keys. |
| `main.rs` | `mdm-edge`: the branch-site content cache (`MDM_ROLE=edge` with `MDM_SERVER_URL`), configured from the environment: |
| `tls.rs` | The HTTPS client of an edge (and of a remote staging machine, `mdm-staging` `remote.rs`), trusting the server only through the tenant root CA, as the agents do (`mdm-agent` `net.rs`, mirrored here because the server image doesn't build the … |
<!-- modules:end -->

## Routes

What devices at the site reach on the edge's LAN address (no credential: a blob's SHA-256 is its key, and only hashes the site wants are fetched from the server).

<!-- routes:begin -->
| Path | Methods | Handler module |
| --- | --- | --- |
| `/device/v1/content/{sha256}` | GET | `lib` |
| `/mdm/agent/{sha256}` | GET | `lib` |
| `/mdm/agent/android/{file}` | GET | `lib` |
| `/healthz` | GET | `lib` |
| `/edge/status` | GET | `lib` |
<!-- routes:end -->
