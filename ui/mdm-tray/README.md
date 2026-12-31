# mdm-tray: the tray app

`mydm-tray` runs as the signed-in user with no rights: a Win32 notification-area icon on Windows and a StatusNotifierItem on Linux (no GTK), with the status, settings, helpdesk, temporary admin rights, the startup PIN, blocked apps, language and **About MyDM…** from the shared menu model. **Device status…** and **About MyDM…** open the information window (`info.rs`, content from `mdm_ui_core::info`): tabs Status, Settings, Settings sync (state, storage, conflicts, items per kind and apps found, names and counts only) and About; a native tabbed window on Windows 7 to 11 (`info_win.rs`), a page the tray serves on Linux (`store/info.*`, same launch token and cookie as the web store); `mydm-tray --info-json` prints it and `mydm-tray --info <tab>` opens the window alone (Windows; lab screenshots). **Open App Store** starts the WinUI 3 store where it runs, on other Windows a store window of the tray's own (`store_native.rs`), and on Linux desktops without a MyDM app the web store the tray serves on loopback (`store/`) with a one-time launch token and cookie, `Host` and `X-MyDM-Store` checks. While settings sync is on for the person it keeps `mydm-sync watch` running (`sync_runner.rs`, checked every five minutes and after **Sync now**). It also sets the per-user lock screen and, copied as `MyDM.scr`, is the branding screensaver.

`--store-strings` prints the store's words (and the About facts as `about.*`) as JSON for the WinUI 3 store; `--version` prints version, copyright, licence and the project link.

<!-- toc:begin -->
**Contents**

- [Build and test](#build-and-test)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Build and test

```sh
cd server
cargo run -p mdm-tray -- --print     # the status as text, without an icon
cargo test -p mdm-tray
```

Packaged in the MSI and the `mydm-agent-desktop` .deb/.rpm; `agent/packaging/tray-desktop.sh` shows it on a Linux desktop in a container.

## See also

[`docs/WINDOWS-LINUX.md`](../../docs/WINDOWS-LINUX.md); [`ui/mdm-store`](../mdm-store/README.md).

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `activity.rs` | What the signed-in user is doing, for business hours and activity holds (docs/design/business-hours-and-activity-aware-updates.md, "Activity per platform"). |
| `check_win.rs` | **Refresh** and **Sync now** in the older Windows windows (`store_native`, `info_win`): the button is off while the agent checks, and a line of text says how it goes (`mdm_ui_core::refresh`). |
| `classic.rs` | The look the two older windows share, the App Store (`store_native`) and the MyDM window (`info_win`), so they match each other and their Windows (owner, 4 and 25 Dec 2026): **Aero** on Windows 7 (a glass header with the title drawn … |
| `crisp.rs` | Pictures made small and still recognisable (owner, 25 Dec 2026): the icon sets and the apps' own icons are drawn large, and plain scaling to 16 pixels leaves a blur with a wide margin. |
| `drives.rs` | The network drives of `windows.mapped_drives@1` for the person this tray runs for (docs/design/windows-group-policy-without-a-domain.md, contract §74). |
| `elevated_start.rs` | `mydm-tray --start-elevated <program> [arguments]`: MyDM's launcher, which Windows starts in place of a program the policy lets start as administrator (`windows.app_elevation@1`; docs/design/app-elevation.md, contract §87). |
| `factors.rs` | **Sign-in security…**: the person's own second factors at the OS sign-in (contract §35.7). |
| `hidden.rs` | **Hide until next sign-in**: a mark for the agent, which otherwise starts a tray that stopped again (`agent/mdm-agent/src/tray_watch.rs`). |
| `icon.rs` | The tray icon, drawn in code at any size: a coloured disc with a white mark. |
| `info.rs` | The information window's content (owner, 5 Dec 2026): the agent's status over the local socket and the settings sync summary (`mdm_user_sync::summary`, names and counts only), turned into tabs by `mdm_ui_core::info`. |
| `info_win.rs` | The information window on Windows (owner, 5 Dec 2026): tabs **Status**, **Settings**, **Settings sync** and **About** (`mdm_ui_core::info`), opened from the tray's **Device status…** and **About MyDM…**. |
| `linux.rs` | Linux: a StatusNotifierItem over D-Bus (ksni, pure Rust, no GTK), shown by KDE Plasma, Xfce, Cinnamon, MATE, Budgie, and by GNOME with the AppIndicator extension (Ubuntu turns it on; the packages recommend it elsewhere). |
| `lockscreen.rs` | The user's lock screen picture for `desktop.branding@1` (PLAN.md, "Branding images"). |
| `main.rs` | `mydm-tray` (cargo package `mdm-tray`): the MyDM icon in the notification area (Windows) or the StatusNotifierItem tray (Linux: KDE Plasma, Xfce, Cinnamon, MATE, Budgie, and GNOME with the AppIndicator extension) (PLAN.md, "Optional … |
| `native.rs` | Linux: the App Store and the MyDM window as an app of the desktop itself (`ui/mdm-linux`; packages `mydm-agent-gnome`, `-kde`, `-xfce`). |
| `open_page.rs` | Linux: show a page of the tray's own server (`store.rs`), the App Store or the MyDM window. |
| `poll.rs` | Keeps the status current: asks the agent every few seconds (every second while a round or an app install runs), carries out the menu's actions, and says when something worth a notification happened. |
| `progress.rs` | Install progress of app store apps as notifications (PLAN.md, "Progress and notifications on devices"): which apps are being installed and what changed since the last status, so each desktop only shows, updates and removes its own kind of … |
| `screensaver.rs` | The MyDM screensaver (PLAN.md, "Branding images"): `desktop.branding@1` copies this program as `MyDM.scr` into `C:\Windows\Web\MyDM` beside `screensaver.<png\|jpg\|bmp>` and points the screensaver policy at it. |
| `sso.rs` | Silent sign-in to work apps, the person's part (docs/contracts/v1.md §41): the tray asks the agent whether this account is signed in to work apps, and keeps a certificate for the browsers in the person's own key store. |
| `sso_nss.rs` | The work apps certificate on Linux (`crate::sso`): Chrome, Chromium and Edge read the person's own NSS database. |
| `sso_win.rs` | The work apps certificate on Windows (`crate::sso`): a P-256 key in the person's CNG key store (the TPM through the Platform Crypto Provider, else Windows' software store), never exportable, and its certificate in the person's own … |
| `startup_view.rs` | `--startup-install`: the full-screen view while the agent finishes app store installs right after a restart (`desktop.startup_install@1` `before_sign_in`; docs/design/restarts-for-app-store-installs.md). |
| `store.rs` | Opening the full-screen app store from the tray (PLAN.md, "Optional settings view and app store (Windows and Linux)"; `mdm_core::store`). |
| `store_native.rs` | The App Store as a native Win32 window, for Windows 7, 8 and 8.1 (and Windows 10 before 1809), where the WinUI 3 store can't run and the browser may be Internet Explorer (contract §25, owner 4 Dec 2026). |
| `sync_runner.rs` | Keeps `mydm-sync watch` running while settings sync is on and open on this device (docs/design/user-settings-sync.md, "Where the code runs"). |
| `toast.rs` | Windows: app store installs as toast notifications with the built-in progress bar, updated in place (PLAN.md, "Progress and notifications on devices"). |
| `tray_promote.rs` | Keep the MyDM icon visible in the notification area (`mdm.agent_ui@1` `tray_icon_visible`, on by default; owner's request of 5 Dec 2026). |
| `wallpaper.rs` | The organisation's wallpaper as a default the person may change (`desktop.branding@1` `person_override: allowed`; docs/design/user-settings-sync.md, "Pictures"). |
| `win.rs` | Windows: a notification-area icon through the Win32 notification-icon API (WinUI 3 has none, PLAN.md "Windows: a native WinUI 3 app": tray icon), a popup menu, balloon notifications, and a task dialog for the details. |
| `store/info.js` | The information window as a page (Linux): tabs from /api/info (mdm_ui_core::info), drawn with textContent only. |
| `store/store.js` | MyDM App Store (web version): served by the tray on a loopback port (ui/mdm-tray/src/store.rs). |
<!-- modules:end -->
