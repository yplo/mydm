# mdm-ui-core: client core of the user apps

Shared by the tray, the WinUI 3 store (through the tray) and the credential provider: the `agent_local@1` client with version fallback and the check that the other end really is the agent service (root-owned socket directory on Linux, session-0 pipe server on Windows), the wording every desktop app shows (`text`), the tray menu as data (`menu`), the store's words (`store`), the About text with version, copyright, licence and project link (`about`) and the translations in `locales/<tag>.json` (`i18n`), embedded at build time.

<!-- toc:begin -->
**Contents**

- [Test](#test)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Test

```sh
cd server
cargo test -p mdm-ui-core    # includes the catalog completeness test for every language
```

After adding text, translate the new keys in every `locales/*.json` (overlays `en-GB` and `en-SG` hold only what differs).

## See also

[`agent/README.md`](../../agent/README.md) "Local socket and the tray"; contract §19 in [`docs/contracts/v1.md`](../../docs/contracts/v1.md).

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `about.rs` | About MyDM: version, copyright, licence and the project's home, the same in every desktop app (tray menu, web store, WinUI 3 store through `--store-strings`). |
| `factors.rs` | The tray's **Sign-in security…** window, shared by every front end (contract §35.7, docs/design/identity-sso-and-sign-in-security.md "Second factors at the OS sign-in"): the words it shows, the agent's refusals in plain language, and the … |
| `i18n.rs` | Translations for the desktop user apps (PLAN.md, "Languages and translations"). |
| `info.rs` | The tray's information window as data (owner, 5 Dec 2026): tabs **Status**, **Settings**, **Settings sync** and **About**, built once here so every front end shows the same thing (the native Windows window, the WinUI 3 window through … |
| `info_icons.rs` | The icons of the information window's tabs and rows on older Windows and Xfce, drawn in code from lines and arcs at any size (Windows 7 has no icon font, and GTK 4 can't draw every icon of Xfce's themes). |
| `lib.rs` | Client core shared by the MyDM user apps (tray now; the company portal apps later): connects to the agent service's local socket and speaks `agent_local@1` (`mdm_core::local`), plus the plain-language text every front end shows (PLAN.md, … |
| `menu.rs` | The tray menu as data, built once here so every desktop shows the same entries in the same order: Windows (notification area), KDE Plasma, GNOME (AppIndicator), Xfce and the others that host a StatusNotifierItem. |
| `prompt.rs` | What the tray says before updates close an app or the computer restarts, and when it says it again (docs/design/progress-and-notifications-on-devices.md, "Build spec: install prompts on Windows and Linux"; contract §56.6). |
| `refresh.rs` | A check for changes that somebody asked for: **Refresh** in the stores, **Sync now** in the MyDM window and the tray (docs/design/progress-and-notifications-on-devices.md, "A check somebody asked for"). [`Check`] follows the agent's round … |
| `step.rs` | What an install does now, in words and as a bar (docs/design/ progress-and-notifications-on-devices.md, "The step of an install"). |
| `store.rs` | Text of the full-screen app store (PLAN.md, "Optional settings view and app store (Windows and Linux)"; `mdm_core::store`). |
| `text.rs` | What the user apps say, the same on every desktop: headlines, states, times. |
| `view.rs` | How a list of apps is shown: large icons, tiles, a list or details, as File Explorer's View menu has them. |
<!-- modules:end -->
