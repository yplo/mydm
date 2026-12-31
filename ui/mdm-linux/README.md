# Native Linux apps

The App Store and the MyDM window (status, settings, settings sync, about) as real apps, one program per desktop. They are a Cargo workspace of their own, because they link the desktop's toolkit, which the server and agent builds don't have or need.

| Folder | Program | Desktop | Toolkit |
| --- | --- | --- | --- |
| `gnome` | `mydm-gnome` | GNOME | GTK 4.8 and libadwaita 1.2 or newer |
| `kde` | `mydm-kde` | KDE Plasma 6 | Qt 6.4 or newer, Kirigami 6 |
| `xfce` | `mydm-xfce` | Xfce | GTK 4.8 or newer |
| `common` | | | requests to the agent, words for an app's state; with the `gtk` feature, what the two GTK apps share |

Every program takes the same arguments: `--store [--search <text>]`, `--info [tab]` and `--version`. A second start brings the open window to the front. `mydm-kde` ends with 3 when Kirigami is missing.

<!-- toc:begin -->
**Contents**

- [How they work](#how-they-work)
- [Build and try](#build-and-try)
<!-- toc:end -->

## How they work

- They run as the person and hold no secret. The store asks the agent over its local socket (`mdm_core::local`, `mdm-ui-core`). The MyDM window reads its tabs from `mydm-tray --info-json` and runs its buttons and switches with `mydm-tray --info-action`, so the tray must be installed beside them.
- **Install all updates** (contract §85, `docs/design/store-update-all.md`): a button at the top of All and Updates, with the number the agent counts in `policy_updates`, shown only when that is 1 or more (never on a category, the history or unapproved apps; older agents leave the count out and get no button). Pressing it sends `install_updates` and reloads. Whether it shows, its words and the request are `common::update_all` and `common::install_updates`, so the three apps only draw it.
- Every word comes from `mdm-ui-core`'s catalogs. A new string needs all of its translations.
- KDE: the windows are QML (`kde/qml`). `kde/cpp/window.cpp` starts Qt and carries JSON between the QML and Rust, and `kde/src/api.rs` answers it. There is no other C++.
- Xfce: icons are drawn from `mdm_ui_core::info_icons`, because GTK 4.22 leaves several icons of Xfce's own theme blank. Colours for good and bad are ours (`xfce/src/look.rs`), because the theme gives the usual style classes a background.

## Build and try

On Ubuntu 24.04 or Debian 12 and newer: `apt install libgtk-4-dev libadwaita-1-dev qt6-base-dev qt6-declarative-dev`, then `cargo build` here. Qt's `moc` and `rcc` are looked for in `/usr/lib/qt6/libexec`; set `QT_HOST_LIBEXECS` when they are elsewhere.

To try a window without an agent, start the stand-in and point the app at it:

```sh
FAKE_STORE=1 python3 agent/packaging/tray-fake-agent.py /tmp/agent.sock &
MDM_AGENT_SOCKET=/tmp/agent.sock mydm-kde --store
```

Checks: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
