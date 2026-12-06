# mdm-admx: Administrative Templates

ADMX and ADML files read on the server (UTF-8 or UTF-16), a catalog to search and browse by category, and `resolve()`, which turns Enabled or Disabled plus options into the registry values the Group Policy editor would write. Devices only ever receive the resolved values in `windows.admin_templates@1`. Microsoft's template files are imported by the admin, never committed.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api`.

```sh
cd server
cargo test -p mdm-admx
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `gpo.rs` | Import of Microsoft's security baselines (PLAN.md, "Compliance configuration", Microsoft security baselines): an admin uploads a Security Compliance Toolkit zip or one GPO backup folder, and this module turns the GPOs in it into a policy … |
| `lib.rs` | Administrative Templates (ADMX/ADML) on the server, in pure Rust (docs/contracts/v1.md §16; PLAN.md, "Windows group policy without a domain"). |
| `model.rs` | What an ADMX file says, with string references left as ids (texts come from ADML files). |
| `parse.rs` | ADMX and ADML readers (schema: "Group Policy ADMX Syntax", PolicyDefinitions 2006/07). |
| `resolve.rs` | A policy choice (Enabled or Disabled, element values) → the registry values the Group Policy editor would write into Registry.pol (docs/contracts/v1.md §16). |
<!-- modules:end -->
