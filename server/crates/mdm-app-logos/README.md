# mdm-app-logos: icons that come with MyDM

Reads `schema/app-logos`, the sharp icons for well-known apps: which package of which public feed each is for, and its picture in the sizes MyDM keeps. A feed an admin added by its address never matches, and a name never counts. Design: [Build spec: substitute icons](../../../docs/design/console-look-and-feel-icons-and-layout.md#build-spec-substitute-icons).

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api` (`substitute_icons.rs`, which puts the icon of a tracked app into the picture store) and `mdm-device` (`catalog_icons.rs`, for the unapproved apps in a device's App Store). The files are read from the folder `MDM_APP_LOGOS_DIR` at run time, never built into a program, so each keeps its own licence.

```sh
cd server
cargo test -p mdm-app-logos
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | The sharp icons that come with MyDM for well-known apps (`schema/app-logos`; docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: substitute icons"): the list, which package each is for, and drawing them. |
<!-- modules:end -->
