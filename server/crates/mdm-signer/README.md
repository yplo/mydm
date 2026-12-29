# mdm-signer: online signing and the key-encryption key

`Kek`: rollable key-encryption keys (`MDM_KEK`, several `kid`s at once) that seal every secret at rest. `Signer`: the online policy and command keys (Ed25519), sealed under the KEK and named by `kid`. Drafting and publishing key manifests (the offline trust root signs them with `mydmctl keytool manifest-sign`) and re-sealing vault items under a new vault key.

Interim library: it becomes the `mdm-signer` service with its own Unix user and socket (`ARCHITECTURE.md` §5.2).

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api`, `mdm-device`, `mdm-broker`.

```sh
cd server
DATABASE_URL=… cargo test -p mdm-signer
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | Online signing and secrets at rest (PLAN.md, "Key inventory and rotation"; docs/contracts/v1.md §3-4). |
| `resign.rs` | Signing stored envelopes again when a policy or command key is replaced (docs/design/key-inventory-and-rotation.md, "Signing stored envelopes again"). |
<!-- modules:end -->
