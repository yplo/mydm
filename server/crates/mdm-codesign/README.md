# mdm-codesign: Authenticode signing and time stamps

Signs Windows EXE and MSI files with Authenticode (PKCS#7 SignedData with `SpcIndirectDataContent`, SHA-256) and makes and checks RFC 3161 time stamps, in pure Rust: no `signtool`, no OpenSSL. Used to sign unsigned desktop packages that admins upload, with a certificate from the built-in `code_signing` CA, and to answer time-stamp requests from the server's own time-stamping certificate (docs/design/code-signing.md). `publisher.rs` reads who signed a downloaded installer, so that a new version signed by somebody else waits for an admin.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-http`, `mdm-api`, `mdm-feeds`, `mdm-staging`, `mdm-device` (tests).

```sh
cd server
cargo test -p mdm-codesign
# Check real files with osslsigncode (signs copies in a temporary folder):
MDM_CODESIGN_TEST_FILES=/path/a.exe:/path/b.msi cargo test -p mdm-codesign --test sign -- --ignored
# Name the signers of real signed files (separated by `;`):
MDM_CODESIGN_SIGNED_FILES='C:/path/a.msi;C:/path/b.exe' cargo test -p mdm-codesign --test publisher -- --ignored --nocapture
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `appx.rs` | Reading the signature of an MSIX or APPX package (`AppxSignature.p7x`): an Authenticode PKCS#7 whose digest is a list of hashes, one of them that of the package's block map (docs/design/msix-apps.md, "What the server checks"). |
| `cms.rs` | PKCS#7 / CMS `SignedData` with one signer: Authenticode signatures and time-stamp tokens. |
| `der.rs` | The little DER this crate writes and reads: definite lengths only, no BER. |
| `key.rs` | A signer: its certificate, the chain sent with it, and its private key (ECDSA P-256 or RSA). |
| `lib.rs` | Authenticode signing of Windows programs and installers with the MyDM code-signing certificate, and the local RFC 3161 time-stamping authority (docs/design/code-signing.md; owner, 16 Dec 2026: sign uploaded EXEs and MSIs that arrive … |
| `msi.rs` | Authenticode for Windows Installer packages (MSI, MSP, MST): compound files whose signature is the `\x05DigitalSignature` stream of the root storage. |
| `oids.rs` | Object identifiers used here. |
| `pe.rs` | Authenticode for PE files (EXE, DLL, SYS): the image digest, and the signature appended as a `WIN_CERTIFICATE` in the certificate table (Microsoft, "Windows Authenticode Portable Executable Signature Format"; byte for byte as osslsigncode … |
| `publisher.rs` | Who signed a downloaded EXE or MSI, and whether a new version comes from the same company (docs/design/app-lifecycle-and-internal-app-store.md, "Signer continuity"). |
| `testing.rs` | Files, certificates and signatures for tests elsewhere in the workspace (without a Windows toolchain). |
| `tsa.rs` | RFC 3161 time stamps: the request a signer sends, reading the answer, and the local time-stamping authority (TSA) that answers with the MyDM time-stamping certificate, so signing works without reaching a public TSA (owner, 16 Dec 2026: … |
| `verify.rs` | Checking a signature with a certificate's public key (ECDSA P-256 or RSA, SHA-256). |
<!-- modules:end -->
