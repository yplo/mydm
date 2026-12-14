# mdm-bundle: staging bundles

Signed **work** and **results** bundles (`bundle_format` 1) between the server and a remote staging machine, over HTTPS or on removable media: a tar of `manifest.json` (tables of rows, the files by SHA-256 and size, the bundle number), `manifest.sig` (Ed25519 over `mdm_bundle@1\n` followed by the manifest's exact bytes, with its `kid`; the tag keeps a bundle signature from passing as any other signature of the same key, since the server signs work bundles with its command key) and `files/<sha256>`. Reading checks the whole bundle before anything is used: the signature against the caller's keys, the kind, tenant and staging machine, the number against the last imported (no replays), and every file against its SHA-256 and size; a refused bundle leaves nothing behind. `parts`: bundles in parts of a fixed size (every part but the last exactly that size): the arithmetic the server's resumable upload uses, and `split` / `join` with a `<bundle>.parts.json` index for removable media (joining names the first missing or damaged part). Design: [`docs/design/network-edge-and-staging-sites.md`](../../../docs/design/network-edge-and-staging-sites.md), "Remote staging: design (phase 2)".

<!-- toc:begin -->
**Contents**

- [Run and test](#run-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Run and test

```sh
cd server
cargo test -p mdm-bundle
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | Staging bundles (`bundle_format` 1; docs/design/network-edge-and-staging-sites.md, "Remote staging: design (phase 2)"): what the server and a remote staging machine exchange, over HTTPS or on removable media. |
| `parts.rs` | Bundles in fixed-size parts (docs/design/network-edge-and-staging-sites.md, "Multipart transfers"): every part is exactly `part_size` bytes except the last, which holds the rest. |
<!-- modules:end -->
