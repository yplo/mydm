# mdm-pkgicon: app icons from packages

Reads an app's icon out of its package on the server, in pure Rust: APK (ready-made pictures and adaptive icons, which it draws), EXE, MSI, `.deb` and `.rpm`. In an installer (NSIS, Inno Setup, WiX, 7-Zip, cabinets, zip) it searches every program for the one with the most different icons. The answer is always square PNGs that this crate drew itself, one for each size in the package, at most 512 pixels, the largest first. Design: [Build spec: app icons from packages](../../../docs/design/console-look-and-feel-icons-and-layout.md#build-spec-app-icons-from-packages).

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Rules](#rules)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api` (`package_icons.rs`, which reads every package in a process of its own with the limits of `limits.rs`, and `web_app_icons.rs` for its SVG check and `.ico` pictures).

```sh
cd server
cargo test -p mdm-pkgicon
cargo run --release -p mdm-pkgicon --example icon -- <folder for the pictures> <package>...
python crates/mdm-pkgicon/tests/fixtures/make_fixture.py   # makes the test packages again
```

## Rules

- Packages come from outside. Check every size before using it, read archives as a stream with a limit, and never hand out a file from a package as it is.
- A drawing becomes SVG made of numbers, colours and checked path data only. Never copy text from a package into it.
- Nothing is drawn before it passed `svg.rs`'s gate, and a new kind of element or limit comes with a test there.
- Everything unpacked is read through `Search::metered`, which ends a search that takes too long or too much. A new kind of installer gets a reader beside `nsis.rs`, a case in `inside.rs`, and a test package that `make_fixture.py` makes.
- Ask for memory through `Held` before a decoder or an archive inside another takes it, and never make room for a number that a package states. `tests/bombs.rs` holds the small files that once took gigabytes: a new reader gets its own there.
- What can't be read gives no icon. An upload never fails because of its icon.

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `apk.rs` | The launcher icon of an APK: `android:icon` in the manifest names a resource with a picture per screen density and, since Android 8, an adaptive icon of two layers. |
| `inno.rs` | Installers made with Inno Setup: the files are packed one after another into a stream that starts with its own mark. |
| `inside.rs` | What is inside an installer: an EXE that installs an app carries it in an archive (NSIS, Inno Setup, a 7-Zip, cabinet or zip archive, an MSI), which is found by its first bytes. |
| `lib.rs` | An app's icon from its package, on the server (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: app icons from packages"): APK, EXE, MSI, .deb and .rpm in, a square PNG of at most 512 pixels out, and the smaller sizes … |
| `limits.rs` | Reading a package in a process of its own, with limits that end it: running out of memory or of stack, and a decoder that never ends, can't be caught inside a process. |
| `linux.rs` | The icon of a .deb or .rpm: the one its first visible desktop file names. |
| `msi_icon.rs` | The icon of an MSI is that of a program it installs, out of the cabinet inside it: the one with the most different icons, which is the app itself rather than a tool beside it. |
| `nsis.rs` | Installers made with NSIS: after the program comes a header and then every file, each behind its length, either packed together in one stream or one by one. |
| `pe.rs` | The first icon group of a Windows program, put together as an `.ico` file, and how many different icons the program has. |
| `raster.rs` | Pictures from packages and sites: PNG, WebP, `.ico`, bitmaps, XPM and SVG read into pixels, with every size checked before anything is decoded, and the finished icon written as a new PNG. |
| `sevenz.rs` | 7-Zip archives: a header at the end says how the files were packed. |
| `svg.rs` | The gate every SVG passes before it is drawn. |
| `vector.rs` | Android's vector drawings written as SVG, so resvg can draw them: groups, paths, clip paths and gradients. |
| `xpm.rs` | XPM pictures, the older icon format of Linux desktops: C source text with a size line, a line per colour and a line per row, each in quotes. |
| `zipped.rs` | Zip archives and APKs. |
<!-- modules:end -->
