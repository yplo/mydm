# mdm-pki: built-in certificate authority

The X.509 side (P-256, rcgen): intermediates made on the server under the offline root (device identity, server TLS, network), device certificates from device-made CSRs carrying the server-assigned device ID, server certificates for `MDM_TLS_NAMES`, and CRLs. The root itself is made offline with `mydmctl keytool ca-root-new`; keys are sealed under the KEK. Kept apart from the Ed25519 hierarchy.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api`, `mdm-device`, `mdm-broker`, `mdm-keytool`.

```sh
cd server
cargo test -p mdm-pki
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `cert_name.rs` | What a certificate is called, read from the certificate itself (docs/design/built-in-certificate-authority.md, "Certificate names"): its common name, else its first subject alternative name, its organization, or the start of its SHA-256. |
| `lib.rs` | Built-in certificate authority (PLAN.md, "Built-in certificate authority"). |
<!-- modules:end -->
