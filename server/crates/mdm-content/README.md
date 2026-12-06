# mdm-content: content store

Files by SHA-256 on disk (`MDM_CONTENT_DIR`): writes that hash as they go and adoption of files already downloaded to disk. Policies reference content only by hash; devices check it again. Interim library until the `mdm-content` service.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api`, `mdm-device`, `mdm-staging`.

```sh
cd server
cargo test -p mdm-content
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | Content store (PLAN.md, "Offline content"): every binary is a file named by its SHA-256, and policies reference hashes, never URLs. |
<!-- modules:end -->
