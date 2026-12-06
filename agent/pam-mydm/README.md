# pam-mydm: Linux sign-in with a MyDM account

`pam_mydm.so` lets Linux sign-in screens and `login` accept a MyDM account: it hands the user name and password to the agent's root-only sign-in socket (`agent_signin@1`), which checks them with the server and provisions the account only after a full round has applied every setting. `desktop.user_signin@1` wires it into the display manager's PAM stack; never into `sshd`. Passwords are never logged or stored.

<!-- toc:begin -->
**Contents**

- [Build and test](#build-and-test)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Build and test

```sh
cd server
cargo build -p pam-mydm --release   # target/release/libpam_mydm.so, packaged as pam_mydm.so
cargo test -p pam-mydm
```

## See also

Contract §23 in [`docs/contracts/v1.md`](../../docs/contracts/v1.md).

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | `pam_mydm.so`: sign in on a Linux device with a MyDM account (PLAN.md, "User sign-in on enrolled devices and kiosk hardening"). |
<!-- modules:end -->
