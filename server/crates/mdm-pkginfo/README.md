# mdm-pkginfo: desktop package reader

Reads desktop installers on the server in pure Rust: the MSI Property table (with `ALLUSERS` scope and the architecture from the summary template), MSIX and APPX packages and bundles (manifest, and that the publisher signed it), `.deb` control, `.rpm` header, and EXE version resources with the installer kind (NSIS, Inno Setup, WiX bundle) and its silent arguments. `build` makes minimal valid packages for tests.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api`, `mdm-device`, `mdm-staging`.

```sh
cd server
cargo test -p mdm-pkginfo
cargo run -p mdm-pkginfo --example inspect -- <file>
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `build.rs` | Small but valid packages for tests and lab tools: a `.deb` with only its control file, an `.rpm` with only its lead and headers, and an MSI with only its Property table and summary information, and signed MSIX packages and bundles with … |
| `inf.rs` | What a Windows driver package says about itself: the INF files of a driver `.cab` read for provider, class, version, date, processors and hardware IDs, so an admin adding a driver by hand never types them … |
| `lib.rs` | Read what the console needs from a desktop package when it is uploaded, so an admin never types a product code or package name by hand (PLAN.md, App catalog; README phase 5): the MSI Property table (ProductCode, ProductName, … |
| `msix.rs` | MSIX and APPX packages and bundles (docs/design/msix-apps.md, "What the server checks"). |
<!-- modules:end -->
