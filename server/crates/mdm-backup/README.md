# mdm-backup: encrypted backups

Writes, checks, prunes and restores MyDM backups (`docs/design/backup-upgrade-and-rollback.md`, "First build"): every file encrypted with age (X25519) to the public keys in `MDM_BACKUP_RECIPIENTS`, a `manifest.json` (`mydm_backup@1`) with each file's SHA-256 and size, content-store blobs shared between backups of one target, and daily, weekly and monthly retention. The private backup key stays offline (`mydmctl keytool backup-key-new`).

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api` (nightly run, `/api/v1/backups`), `mdm-supervisor` (`restore`), `mdm-keytool` (`backup-key-new`).

```sh
cd server
cargo test -p mdm-backup
```

## Modules

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | Encrypted backups (docs/design/backup-upgrade-and-rollback.md, "First build"): every file is encrypted with age (X25519) to the backup public keys (`MDM_BACKUP_RECIPIENTS`, `kid:age1…`, several at once so the key rolls); the private keys … |
<!-- modules:end -->
