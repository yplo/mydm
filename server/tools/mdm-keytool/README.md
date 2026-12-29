# mdm-keytool: offline keys

The keys that never live on a server, as a library run through `mydmctl keytool <command>` (the `mdm-keytool` binary stays as an alias for scripts): the Ed25519 trust root (`root-new`, `manifest-show`, `manifest-sign`), the release key and signed agent releases (`release-key-new`, `release-sign`, with OS limits or `--from-index`), the agent index keys (Ed25519 and ML-DSA-65) and index (`index-key-new`, `index-make`, `index-sign`, `index-verify`) and the X.509 root CA (`ca-root-new`, `ca-sign-intermediate`). Run it on an offline machine; it needs no sign-in and sends nothing.

<!-- toc:begin -->
**Contents**

- [Run and test](#run-and-test)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Run and test

```sh
cd server
cargo run -p mdmctl -- keytool help
cargo test -p mdm-keytool
```

## See also

[`docs/ADMIN-CLI.md`](../../../docs/ADMIN-CLI.md) "Offline keys"; `PLAN.md` "Key inventory and rotation"; [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §10.1 and §12.

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | Offline key tool, run as `mydmctl keytool <command>` (the `mdm-keytool` binary is a compatibility alias for scripts). |
| `main.rs` | `mdm-keytool`: compatibility alias of `mydmctl keytool` for scripts written before the offline commands moved into the admin command line. |
<!-- modules:end -->
