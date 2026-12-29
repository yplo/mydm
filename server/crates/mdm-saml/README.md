# mdm-saml: SAML 2.0 service provider core

Everything MyDM needs to be a SAML 2.0 service provider for console sign-in and the sign-in broker page, in pure Rust: a strict XML reader, exclusive canonicalization, XML signature checks, opening encrypted assertions, response and metadata handling, and the signed HTTP-Redirect `AuthnRequest`. It accepts only the narrow profile MyDM uses (SP-initiated Web Browser SSO, responses by HTTP-POST) and refuses everything else. Design and the reasons for writing it rather than using xmlsec: [docs/design/identity-sso-and-sign-in-security.md](../../../docs/design/identity-sso-and-sign-in-security.md) "SAML 2.0".

**Security path:** changes here need the owner's review.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api`. The feature `test-idp` adds a tiny identity provider (metadata and signed responses, with knobs to break each rule) for tests.

```sh
cd server
cargo test -p mdm-saml
```

`tests/response.rs` covers what passes and every refusal: unsigned, tampered after signing, signature wrapping (two assertions, a moved assertion, a duplicate ID, a reference to another element), comments inside a signed value, Destination, Recipient, Audience, Issuer, InResponseTo, time limits with two minutes of skew, step-up freshness, failure status, DTDs, and certificate changes (two certificates accepted at once). `tests/encrypted.rs` covers encrypted assertions: every accepted cipher and key transport, a key change, and the refusals (unsigned, wrong key, changed ciphertext, AES-CBC without a signed response, PKCS #1 v1.5, wrapping, references, limits).

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `c14n.rs` | Exclusive XML canonicalization without comments (W3C `xml-exc-c14n`), the only canonicalization the SAML signature checks accept (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"). |
| `dsig.rs` | XML signatures as SAML uses them, and nothing more ( docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"): an enveloped signature that is a direct child of the element it signs, with exactly one reference to that element's `ID`, … |
| `lib.rs` | SAML 2.0 service provider core for console sign-in and the sign-in broker page (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"): a strict XML reader, exclusive canonicalization, XML signature checks, opening encrypted … |
| `metadata.rs` | SAML metadata: reading an identity provider's (entity ID, single sign-on address for the HTTP-Redirect binding, signing certificates) and writing ours ( docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"). |
| `request.rs` | The `AuthnRequest` and the signed HTTP-Redirect address that carries it, plus the service provider's key (RSA, PKCS #8; it signs, and opens encrypted assertions) and its self-signed certificate for the metadata … |
| `response.rs` | Checking a SAML `Response` received by HTTP-POST at the assertion consumer service (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"). |
| `test_idp.rs` | A tiny identity provider for tests (feature `test-idp`): metadata and signed responses made with the same canonicalization the checks use, with knobs to break each rule, and assertions encrypted to a service provider's certificate in every … |
| `xml.rs` | A strict XML reader for SAML messages: a small tree with namespace prefixes kept (exclusive canonicalization needs them), built from quick-xml events ( docs/design/identity-sso-and-sign-in-security.md, "Security review points"). |
| `xmlenc.rs` | Opening an `EncryptedAssertion` (docs/design/identity-sso-and-sign-in-security.md, "Encrypted assertions"): one shape of XML encryption, an `EncryptedData` whose `KeyInfo` holds the one `EncryptedKey`, with RSA-OAEP key transport and … |
<!-- modules:end -->
