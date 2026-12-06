# mdm-wsus: Windows update catalog and MS-WUSP

Microsoft's offline update catalog (`wsusscn2.cab`) read on Linux in pure Rust: a sequential cabinet and LZX reader, `package.xml` (updates, classifications, products, supersedence, bundles, files), per-revision metadata, and `import` into catalog rows. `wusp` is the server side of MS-WUSP that the built-in WSUS endpoint in `mdm-device` speaks to Windows Update.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api` (catalog import), `mdm-device` (WSUS endpoint).

```sh
cd server
cargo test -p mdm-wsus
cargo run -p mdm-wsus --example summary   # whole catalog in about 30 s
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `cabx.rs` | A sequential cabinet (MS-CAB) reader. |
| `import.rs` | The catalog as a list of updates an admin can approve (PLAN.md, "One place for apps and updates"): one row per top-level update (a bundle, or a leaf no bundle contains) that has a classification, with its title, KB, severity, products, … |
| `lib.rs` | Microsoft's offline update catalog, `wsusscn2.cab`, read in Rust on the Linux server (PLAN.md, "Windows updates from the WSUS catalog"; README phase 7 spike; AGENTS.md: no Windows tools on the server). |
| `wusp.rs` | Server side of the Windows Update client protocol (MS-WUSP), the part that needs no database: which catalog revisions to offer, reading the client's SOAP requests and writing the answers (PLAN.md, "Distribution through the WSUS channel"; … |
<!-- modules:end -->
