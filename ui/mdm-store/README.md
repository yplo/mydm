# mdm-store: WinUI 3 App Store

The full-screen App Store for Windows 10 1809 and later, in C++/WinRT with WinUI 3 (no .NET; unpackaged and self-contained, the windows built in code). It talks only to the agent's local pipe (`agent_local@1`: `store_list`, `store_icon`, `store_catalog`, `store_request`) and takes its words and its About footer (version, copyright, licence, GitHub link) from `mydm-tray --store-strings`, so there is one translation. Older Windows uses the tray's native store window instead.

Both windows follow Microsoft's WinUI 3 Gallery (owner, 25 Dec 2026) and share their look: `Look.cpp` holds the frame (Mica, title bar in the content, navigation on the left), texts, cards and app pictures, `App.xaml` the styles. Colours come only from the theme resources in those styles, so light, dark and high contrast follow Windows. The MyDM icon has a light and a dark version (`MyDM.Store.rc`): the title bar follows the app mode, the taskbar button Windows' own mode.

Started as `MyDM.Store.exe --info <tab>` it shows the tray's **MyDM** window instead (Status, Settings, Settings sync, About): the content is `mydm-tray --info-json` (already translated), and its buttons run `mydm-tray --info-action sync_now|apply_now` or open the project link. The tray opens this window on Windows 10 1809 and later and its own Win32 window on older Windows (or with `MDM_INFO_WIN32` set).

<!-- toc:begin -->
**Contents**

- [Build](#build)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Build

Windows only, with the Visual Studio 2022 C++ tools and a Windows 10 SDK:

```powershell
powershell -File ui/mdm-store/build.ps1 -Platform x64   # or Win32, ARM64
```

`build.ps1` copies only what the app needs: Microsoft's own words for the languages in `ui/mdm-ui-core/locales` and US English (Windows falls back to it), and not the parts of the Windows App SDK it never loads (`$unused`). A new translation of MyDM brings its language files along by itself. After changing the list, or with a new Windows App SDK, run `server/deploy/lab-win-msi-upgrade-test.py`: it opens both windows, the lists and the request dialog.

CI builds it on the Windows runner (GitLab job `store-windows`, GitHub `agent-windows`); `build-msi.sh` installs the output as `<agent dir>\store\`.

## See also

Contract §25 in [`docs/contracts/v1.md`](../../docs/contracts/v1.md); [`docs/APP-STORE.md`](../../docs/APP-STORE.md).

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `Agent.cpp` | Client of the agent's local pipe (agent_local@1, mdm_core::local): one JSON object per line each way. |
| `App.xaml.cpp` | MyDM App Store (WinUI 3, C++/WinRT): entry point and application object. |
| `InfoWindow.cpp` | The MyDM window in WinUI 3 (see InfoWindow.h). |
| `Look.cpp` | The look the App Store and the MyDM window share (see Look.h). |
| `StoreWindow.cpp` | The store window (see StoreWindow.h). |
| `build.ps1` | Build the WinUI 3 App Store (C++/WinRT) and collect what it needs to run into one folder, which build-msi.sh installs as <agent dir>\store\ (STORE_DIR). powershell -File ui/mdm-store/build.ps1 [-Platform x64\|Win32\|ARM64] [-Out <folder>] … |
<!-- modules:end -->
