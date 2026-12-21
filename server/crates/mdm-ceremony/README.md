# mdm-ceremony: offline keys made in the browser

The code behind the console's key setup page ([design](../../../docs/design/key-setup-and-upgrade-wizards.md)): it makes the trust root and the root CA in the admin's browser tab, signs the key manifest and the intermediate CAs there, and puts the private halves in an encrypted recovery kit (`recovery_kit@1`, age with a passphrase). The server only ever gets the public halves, through the same endpoints `mydmctl keytool` uses.

It builds as a WebAssembly module for the console (`wasm32-unknown-unknown`, `src/wasm.rs`) and as a normal library for tests and for `mydmctl keytool kit-open`. Its files are the ones `keytool` writes, so either side can continue what the other started.

It must stay free of C code and of `ring`: rcgen is used without its default features and signs through a pure-Rust P-256 key (`p256`), and the certificate request's signature is checked with `p256` too. Don't add a dependency on `mdm-pki` or `mdm-keytool` (both bring `ring`); `mdm-pki` is only a dev-dependency, so the tests can compare the certificates with what `keytool` makes.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: the console (`console/src/keySetup.tsx`, as WebAssembly), `mdm-keytool` (`kit-open`), the `mdm-device` test `key_setup_flow.rs`.

```sh
cd server
cargo test -p mdm-ceremony
# The console's module:
sh ../console/scripts/build-ceremony.sh   # into console/public/ceremony
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `ca.rs` | The offline root CA, the next root of a rotation and the signing of intermediate CAs, as `mydmctl keytool ca-root-new`, `ca-root-next` and `ca-sign-intermediate` do them (`mdm_pki::new_root`, `mdm_pki::next_root`, … |
| `formats.rs` | CA files in the formats other tools use (docs/design/root-ca-rotation.md, "Build spec: CA files as PEM, DER and PKCS#12"): reading certificates and root CAs with their key from PEM, CER/DER and P12/PFX files, and writing a root CA's key as … |
| `keys.rs` | Offline signing keys (trust roots, release keys) and the key manifest signature, in the same layout as `mydmctl keytool root-new` and `manifest-sign` (docs/contracts/v1.md §4 and §29), so a key made in the browser works with the command … |
| `kit.rs` | The recovery kit `recovery_kit@1` (docs/design/key-setup-and-upgrade-wizards.md, "The recovery kit"): the offline keys of one server in one JSON document, encrypted with age to a passphrase (scrypt), so `age -d` opens it on any machine and … |
| `lib.rs` | The offline key ceremony as a library that also compiles to WebAssembly (docs/design/key-setup-and-upgrade-wizards.md, "Part 1: signing keys and certificates in the browser"). |
| `wasm.rs` | What the console's key setup page calls (console/src/keySetup.tsx). |
<!-- modules:end -->
