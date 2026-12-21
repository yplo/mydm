# mdm-apk: APK reader

Reads an Android APK on the server in pure Rust: package name, version code and name, SDK levels, the label from `resources.arsc` and the v2/v3 signing certificates, so uploads and F-Droid packages can be checked and listed without Android tools.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api`, `mdm-staging`.

```sh
cd server
cargo test -p mdm-apk
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | Read an APK's identity on the server (PLAN.md, "App lifecycle and internal app store": "the server reads name, version, publisher… from the package"). |
| `xml.rs` | Binary XML files of an APK (icons, vector drawings) as a small tree, and the values of a resource in every configuration. |
<!-- modules:end -->
