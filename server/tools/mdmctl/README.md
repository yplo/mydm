# mdmctl: the mydmctl command line

`mydmctl` (cargo package `mdmctl`) manages a MyDM server from a terminal over the public admin API `/api/v1`, never the database or a private route. Sign in with a local account and TOTP or an API token; profiles live in the user's config file; output as a table, wide or JSON. `mydmctl api` calls any endpoint; `mydmctl keytool` runs the offline key commands of `mdm-keytool`; `mydmctl about` and `mydmctl notices` print the version, copyright and licence notice without signing in.

When an endpoint is added or a request body changes, add or adjust its command in `src/cli.rs`. Never take a token or password as an argument: environment, token file, stdin or prompt.

<!-- toc:begin -->
**Contents**

- [Run and test](#run-and-test)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Run and test

```sh
cd server
cargo run -p mdmctl -- login --server https://mdm.example.com
DATABASE_URL=… cargo test -p mdmctl     # tests/cli.rs runs the binary against mdm-api and mdm-device
```

## See also

[`docs/ADMIN-CLI.md`](../../../docs/ADMIN-CLI.md) (every command), `MYDMCTL_SERVER`, `MYDMCTL_TOKEN`, `MYDMCTL_PROFILE`, `MYDMCTL_CA_CERT`, `MYDMCTL_CONFIG`.

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `cli.rs` | Command definitions and what each one sends. |
| `cli/agent_updates.rs` | `mydmctl agent-updates`: which devices get which agent release (docs/UPDATES.md, "Rollout of agent releases"), over `/api/v1/agent-updates`, like the console's Updates page. |
| `cli/app_rollout.rs` | The rollout part of `mydmctl apps`: which groups have which version of a tracked app, move them, pause, resume and roll back (docs/WEB-ADMIN.md, "Pause and roll back"), over `/api/v1/app-updates/sources/{id}`. |
| `cli/browser_login.rs` | `mydmctl login --sso`: signs in through the web console, in whatever way the person signs in there (identity provider, password, security key). |
| `cli/keys.rs` | `mydmctl keys`: signing keys and key manifests (docs/design/key-inventory-and-rotation.md), over `/api/v1/keys` and `/api/v1/key-manifests`. |
| `cli/pass_through.rs` | `mydmctl pass-through`: pass-through downloads (docs/design/offline-content.md, "Pass-through downloads"): whether new files are passed through and why, the files kept only at their source whose source changed or failed, and Store (keep a … |
| `cli/sso.rs` | `mydmctl sso` (MyDM as the identity provider of web apps: apps, client secrets, sessions, signing keys) and `mydmctl saml` (the console's SAML identity provider and MyDM's SP keys), over the public `/api/v1/sso/*` and `/api/v1/saml*` … |
| `cli/staging.rs` | `mydmctl staging`: remote staging machines (docs/design/network-edge-and-staging-sites.md, "Remote staging: design (phase 2)"): adding one with its setup file, an air-gapped machine's join request, keys, work export, results import in … |
| `cli/user_groups.rs` | `mydmctl user-groups`: groups of device users whose policies follow them to their devices (docs/design/user-groups.md), over `/api/v1/user-groups`. |
| `client.rs` | HTTP client for the admin API (`/api/v1`). |
| `config.rs` | Saved sign-ins: one file of named profiles, each a server address and the token to send. |
| `csv.rs` | A small CSV reader (RFC 4180: commas, double-quoted fields, `""` for a quote, CRLF or LF) for `mydmctl users import`, which takes the same file as the console's import. |
| `main.rs` | `mydmctl`: manage a MyDM server from the command line through the admin API (`/api/v1`). |
| `output.rs` | Printing answers: `table` (default, readable columns), `wide` (no truncation) or `json` (the server's answer exactly as received, for scripts and `jq`). |
<!-- modules:end -->
