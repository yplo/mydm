# mdm-exchange: the server's side of staging bundles

Makes work bundles for a paired remote staging machine and takes its results bundles in, whichever way they travel: `mdm-api` uses it for bundles an admin carries, `mdm-device` for `/staging/v1`, where the machine syncs by itself. It signs work with the command key, keeps bundle numbers moving forward, checks results against the machine's registered bundle keys before any row or file is used, receives large bundles in resumable parts of a fixed size, and follows the machine's bundle key rotation. The bundle format is in [`mdm-bundle`](../mdm-bundle/README.md), the rows and import rules in `mdm_db::staging_bundles`. Design: [`docs/design/network-edge-and-staging-sites.md`](../../../docs/design/network-edge-and-staging-sites.md), "Remote staging: design (phase 2)".

<!-- toc:begin -->
**Contents**

- [Run and test](#run-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Run and test

Tested through the services that use it:

```sh
cd server
DATABASE_URL=… cargo test -p mdm-device --test staging_bundle_flow --test staging_pairing_flow
DATABASE_URL=… cargo test -p mdm-staging --test staging_mirror
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | The server's side of exchanging bundles with a paired remote staging machine (docs/design/network-edge-and-staging-sites.md, "Remote staging: design (phase 2)"), shared by `mdm-api` (an admin carries the bundles) and `mdm-device` … |
<!-- modules:end -->
