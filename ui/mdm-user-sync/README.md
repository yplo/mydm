# mdm-user-sync: the settings sync client (mydm-sync)

The person's own settings sync client, shipped as `mydm-sync` (cargo builds `mdm-sync`; the packaging scripts rename it, like the agent and the tray). It runs as the signed-in person, never as a service: it derives the key from the person's sync password, encrypts and decrypts every item itself, merges changes from several devices against the last synced copy, and reads and writes the providers' local data. The agent service only relays ciphertext over `agent_local@1`, and the server only stores it, so neither can read what is synced.

Design: [`docs/design/user-settings-sync.md`](../../docs/design/user-settings-sync.md); contract §36 in [`docs/contracts/v1.md`](../../docs/contracts/v1.md).

<!-- toc:begin -->
**Contents**

- [Commands](#commands)
- [Test](#test)
- [Modules](#modules)
<!-- toc:end -->

## Commands

`mydm-sync status`, `link`, `setup`, `unlock [--recovery]`, `sync`, `watch`, `conflicts`, `resolve <id> mine|theirs`, `git-credential get|store|erase` (a git credential helper), `env [shell]`, `env list|set|unset`, `exec -- <command>`, `change-password`, `recovery`, `forget`, `reset --yes`, `about`. Passwords, recovery codes and token values are read without echo from the terminal, or from standard input with `--stdin`, never from an argument. `--remember` keeps the opened key in Credential Manager or the Secret Service when the policy allows it.

`git-credential` and `env` also work while the agent can't be reached, from the kept key and the local state; what they change is uploaded at the next round.

## Test

```sh
cd server
cargo test -p mdm-user-sync    # tests/engine.rs: two devices against an in-memory server
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `choices.rs` | The person's own choices of what syncs, within the policy (docs/design/user-settings-sync.md, "The person's own choices"). |
| `engine.rs` | The sync session: open or create the vault, unlock it, and run a round (docs/design/user-settings-sync.md, "Cryptography", "Conflicts and merging"). |
| `keystore.rs` | Remembering the opened sync key on this device (docs/design/user-settings-sync.md, "Remembering the key on a device"), so the person types their sync password once per device. |
| `lib.rs` | `mydm-sync`: the person's own settings sync client (docs/design/user-settings-sync.md, "Where the code runs"; contract docs/contracts/v1.md §36). |
| `main.rs` | `mydm-sync`: the settings sync command line, run as the signed-in person (docs/design/user-settings-sync.md, "Where the code runs"). |
| `providers/apps.rs` | `app.settings@1`: app settings described by app definitions (`user_sync_app@1`; docs/design/user-settings-sync.md, "Adding apps: definitions uploaded by admins"). |
| `providers/bookmarks.rs` | `browser.bookmarks@1` for the Chromium family: Microsoft Edge, Google Chrome and Chromium (docs/design/user-settings-sync.md, "Browser bookmarks"). |
| `providers/chromium_prefs.rs` | `chromium.prefs@1`: settings of Edge, Chrome and Chromium on an allow-list (docs/design/user-settings-sync.md, "Browser settings"). |
| `providers/cli_tokens.rs` | `cli.tokens@1`: the sign-in token of GitHub's `gh` and GitLab's `glab` per host (docs/design/user-settings-sync.md, "Developer credentials"). |
| `providers/env_tokens.rs` | `env.tokens@1`: environment variables such as `GITLAB_TOKEN` (docs/design/user-settings-sync.md, "Developer credentials"). |
| `providers/firefox.rs` | Firefox profiles (docs/design/user-settings-sync.md, "Browser profiles"): found only through `installs.ini` and `profiles.ini`, never by scanning folders. |
| `providers/firefox_logins.rs` | Saved Firefox logins, `firefox.logins@1` (docs/design/user-settings-sync.md, "Firefox logins"). |
| `providers/firefox_prefs.rs` | `firefox.prefs@1`: Firefox preferences on an allow-list (docs/design/user-settings-sync.md, "Browser settings"). |
| `providers/git.rs` | `git.credentials@1`: git logins over HTTPS (docs/design/user-settings-sync.md, "Developer credentials"). |
| `providers/keepass.rs` | `keepass.databases@1`: KeePass databases synced as they are (docs/design/user-settings-sync.md, "KeePass"). |
| `providers/mod.rs` | What is synced: one module per provider (docs/design/user-settings-sync.md, "Providers"). |
| `providers/pictures.rs` | `personal.pictures@1`: the desktop wallpaper, the lock screen picture and the account picture (docs/design/user-settings-sync.md, "Pictures"). |
| `providers/places.rs` | Firefox bookmarks in `places.sqlite` (docs/design/user-settings-sync.md, "Browser bookmarks"; decision 5: `rusqlite` with bundled SQLite, in `mydm-sync` only). |
| `providers/profiles.rs` | Browser profiles beyond the default one, `browser.profile@1` (docs/design/user-settings-sync.md, "Browser profiles"). |
| `providers/shared_bookmarks.rs` | One set of bookmarks for all browsers: `browser.bookmarks@1` with `bookmarks_scope: shared` (docs/design/user-settings-sync.md, "One set of bookmarks for all browsers"). |
| `providers/shell_layout.rs` | `windows.shell_layout@1`: the taskbar pins and the Windows 11 Start pins (docs/design/user-settings-sync.md, "Windows settings", `windows.shell_layout@1`). |
| `providers/thunderbird_prefs.rs` | `thunderbird.prefs@1`: Thunderbird preferences on an allow-list (docs/design/user-settings-sync.md, "Browser settings"; the same `prefs.js` handling as `firefox.prefs@1`). |
| `providers/win_credentials.rs` | `windows.credentials@1`: entries of Windows Credential Manager, through Windows' own API as the signed-in person, never by copying the DPAPI-protected vault files (docs/design/user-settings-sync.md, "Windows Credential Manager"). |
| `providers/win_settings.rs` | `windows.settings@1`: the person's own Windows settings on an allow-list, one item per registry value under `HKCU` (docs/design/user-settings-sync.md, "Windows settings"): light or dark mode, transparency and accent colour, mouse, keyboard … |
| `store.rs` | The device's local settings sync state, per device user (docs/design/user-settings-sync.md, "Conflicts and merging"): the vault it belongs to, the pull cursor, and for every item the **base** (the item as last synced, kept as the server's … |
| `summary.rs` | What the tray's **Settings sync** tab shows (`mdm_ui_core::info::SyncSummary`): whether sync is on, set up and open on this device, the last round, storage, conflicts, how many items of each kind are synced, which apps the policy describes … |
| `transport.rs` | The calls `mydm-sync` makes (contract docs/contracts/v1.md §36.4 and §36.5): relayed by the agent over `agent_local@1` ([`Agent`]), which fills in the caller's OS account, or answered by an in-memory server with the same compare-and-set … |
<!-- modules:end -->
