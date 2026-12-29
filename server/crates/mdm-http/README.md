# mdm-http: shared HTTP pieces

What every HTTP service shares: `ApiError` and `ApiResult` (errors as `{"error":{"code","message"}}`), bearer parsing, `check_len`, paging limits, version and deprecation headers, tracing and shutdown, the quiet-answer guard (`guard`: bare 404 for strangers, per-address limits, bans shared through `address_bans`, internal and diagnostics keys) and `serve`, which every service uses instead of `axum::serve` so silenced answers can drop the connection.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api`, `mdm-device`, `mdm-broker`, `mdm-staging`, `mdm-supervisor`.

```sh
cd server
cargo test -p mdm-http
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `codesign.rs` | The code-signing and time-stamping certificates in use (docs/design/code-signing.md), shared by `mdm-api` (signing uploads) and `mdm-device` (the public time-stamping address). |
| `guard.rs` | Quiet answers for unrecognised traffic, per-address rate limits and fail2ban-style bans (PLAN.md, "Quiet answers to unrecognised traffic"). |
| `lib.rs` | Helpers shared by the HTTP services (`mdm-api`, `mdm-device`). |
| `proxy_cert.rs` | Device client certificates passed on by a reverse proxy that ends TLS on port 443 (docs/design/device-api-behind-a-reverse-proxy.md). |
| `serve.rs` | Serving a router so that a response marked [`Silence`] is never sent: the connection is closed without a byte instead (PLAN.md, "Quiet answers to unrecognised traffic"; `protection.answer` = `drop`). |
| `served.rs` | What a service says about the server certificate it shows (docs/design/root-ca-rotation.md, "Certificate health"): public facts only, never the key. |
| `tls.rs` | TLS for services that answer browsers and devices themselves until `mdm-gateway` does (ARCHITECTURE.md §7): a server certificate from the built-in CA or from files, and optional client certificates. |
<!-- modules:end -->
