# mdm-credprov: Windows credential provider

A credential provider DLL (Rust COM with the `windows` crate; cargo builds `mdm_credprov.dll`, the MSI installs it as `mydm-credprov.dll`) with two tiles: **Ask IT** in the administrator prompt, which asks the agent for an approved elevation instead of an admin password (registered only while `desktop.temporary_admin@1` turns `uac_tile` on), and the work-account tile on the sign-in screen for MyDM accounts (registered by `desktop.user_signin@1`). What the person types goes only to the agent's SYSTEM-only sign-in socket. `text.rs` and `signin_text.rs` hold the platform-neutral, tested wording.

<!-- toc:begin -->
**Contents**

- [Build and test](#build-and-test)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Build and test

```sh
cd server
cargo test -p mdm-credprov      # text and logic; the COM parts build only for Windows
```

Security-relevant: changes need the owner's review (`AGENTS.md` §7).

## See also

Contracts §18 and §23 in [`docs/contracts/v1.md`](../../docs/contracts/v1.md).

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `factor_text.rs` | The Windows second-factor check's wording and its decisions (plain Rust, tested on every platform): what the wrapped password tile does after the agent's `factor_status`, `factor_check` and offline unlock answers (`agent_signin@1`, … |
| `factor_tile.rs` | The second factor at the Windows sign-in and unlock screens (`desktop.signin_factor@1`, contract §35.4, docs/design/identity-sso-and-sign-in-security.md "Second factors at the OS sign-in"). |
| `lib.rs` | The Ask IT tile in the Windows administrator prompt (`desktop.temporary_admin@1` `uac_tile`, docs/contracts/v1.md §18, PLAN.md "Temporary admin rights"): a credential provider that Windows loads into `consent.exe` (SYSTEM, secure desktop) … |
| `picture.rs` | The MyDM picture on the work-account tile (owner, 5 Dec 2026): `ui/assets/mydm-tile-flat.bmp` on Windows 10 and 11, the glossy `mydm-tile.bmp` in the Windows 7 to 8.1 build (192 x 192, 24-bit, drawn by `ui/assets/make-icon.py`), embedded … |
| `signin_text.rs` | The sign-in tile's wording and its conversation with the agent (plain Rust, tested on every platform). |
| `signin_tile.rs` | The "Sign in with your work account" tile on the Windows sign-in screen (PLAN.md, "User sign-in on enrolled devices and kiosk hardening"; `desktop.user_signin@1`). |
| `text.rs` | What the tile says, and what it tells the user after asking (plain Rust, tested on every platform). |
| `tile.rs` | The COM side: class factory, `ICredentialProvider` and one `ICredentialProviderCredential` (the tile). |
| `unlock_tile.rs` | The "Admin unlock" tile on the Windows sign-in screen of a kiosk (`windows.kiosk@1` `offline_exit_minutes`; `mdm_agent::kiosk_unlock`). |
<!-- modules:end -->
