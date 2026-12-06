# Client agents

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The Windows and Linux agent is one Rust codebase compiled to a single static binary per OS. Android uses a separate Java app, because only an app can become device owner; the same app also runs as an AMAPI extension app (see Google Android Management API (AMAPI) compatibility).

- **Core (shared):** tokio runtime, rustls for mTLS, rumqttc for MQTT, reqwest for HTTPS pulls, ed25519-dalek for signature checks, serde for policies, SQLite (rusqlite) for local state and queued reports.
- **Platform modules:** one `Applier` trait per setting type, implemented in `windows/` (windows-rs for registry, services, WMI) and `linux/` (files, systemd, nmcli, package manager). Shared code never calls OS APIs directly.
- **Running as a service:** Windows service via the windows-service crate; systemd unit on Linux.
- **User-session helper:** a small second process per logged-in user shows messages and lock prompts. Windows uses toast notifications; Linux uses the desktop notification service (D-Bus). The service and helper talk over a local named pipe or Unix socket.
- **Self-update:** the agent downloads a signed new binary, checks the signature, swaps it in and rolls back if it fails to check in within 10 minutes.
- **Build:** every desktop agent and tray for three architectures, x86\_64, aarch64 and i686 (32-bit x86): cargo targets `<arch>-pc-windows-msvc` for release exes (MinGW-w64 and llvm-mingw cross-builds in GitLab CI) and `<arch>-unknown-linux-musl` (one static binary per architecture inside the .deb and .rpm), packaged as MSI (x64, Arm64, Intel), .deb (amd64, arm64, i386), .rpm and static binary in CI; on Linux the agent package is headless and the tray is the separate add-on `mdm-agent-desktop` (keys `<deb|rpm|suse>-desktop-<arch>`, always released together with the agent), one job per OS and architecture. Package keys `<deb|rpm|suse|static|msi>-<x86_64|aarch64|i686>`; the install scripts pick the device's architecture and the agent updates within its own. The Android APK is pure Java (no native libraries) and installs on every ABI; CI checks that (`:app:checkApkAbis`).

**Optional settings view and app store (Windows and Linux):**

The desktop agent app (the WinUI 3 company portal on Windows, and a native app per desktop environment on Linux, see below) offers the same two optional entry points as Android: "Device settings", a read-only view of what the MDM has configured, and "App store". The same `agent_ui` policy setting turns each on or off per device group.

| Where | Windows | Linux desktop | Linux without a desktop |
| --- | --- | --- | --- |
| Tray icon with menu (Settings, App store, Sync now) | Notification area | Tray via AppIndicator; GNOME needs the AppIndicator extension | n/a |
| App menu entry | Start menu | Applications menu (.desktop file) | n/a |
| Command line | `mdm-agent status` | `mdm-agent status` | `mdm-agent status` and `mdm-agent apps` |

**What the settings view shows** (each part can be hidden by the admin):

- **Device, status, settings, apps:** the same as Android: device ID, user and groups, last check-in and channel, backoff, policy revision, each setting with its compliance state, managed app versions.
- **Windows extras:** hardening and group policy results, firewall state, Windows Update status and pending restarts, BitLocker on/off (never the recovery key), app allow/block mode.
- **Linux extras:** hardening results, firewall state, pending package updates from the local mirror, disk encryption on/off (never the LUKS key).
- **Network and certificates:** Wi-Fi and wired 802.1X profiles with their EAP method, CA and client certificates with expiry dates, mesh VPN status and pinning mode.
- **Actions** (each can be turned off): Sync now, Check for updates, Pause downloads and updates (up to 7 days), Restart to finish updates (within the policy's rules), Send logs to IT, Request removal from management.

**How it works:**

- The app runs as the signed-in user and reads everything from the agent service over the local named pipe or Unix socket. It never gets admin rights itself.
- The service only answers with that device's data, filtered by the `agent_ui` options, and refuses anything that would change settings.
- Secrets are never shown: no passwords, private keys, offline secrets or recovery keys.
- The app store installs through the agent service, so users never need admin rights; installs that need approval create a request as on Android.
- Notifications for user messages, pending restarts and failed installs appear through the same app.

**Windows: a native WinUI 3 app**

The Windows company portal is a WinUI 3 app on the Windows App SDK, using WinRT APIs for notifications, theming and shell integration, so it looks and behaves like a current Windows 11 app.

- **Starting point:** Microsoft's open-source WinUI 3 Gallery app (MIT licence) is the reference for layout, controls and code patterns: a navigation pane shell with Mica background, and standard controls for each screen.
- **Language:** C++ with C++/WinRT, Microsoft's supported C++ projection for WinUI 3. No .NET runtime is needed, and the app links the shared Rust \`mdm-ui-core\` library directly through a C++ bridge (the \`cxx\` crate), so Windows and Linux UIs share the same client logic. The WinUI 3 Gallery is written in C#, so it serves as the design and control reference, with its patterns rewritten in C++/WinRT rather than copied.
- **Talks to the agent:** over the local named pipe, as a thin client; it holds no admin rights and no secrets.

| Screen or feature | WinUI 3 building blocks |
| --- | --- |
| Shell | NavigationView with Home, App store, Device settings, Files, Messages, Help |
| App store | Grid of app cards, details page with screenshots and release notes, install and request buttons |
| Device settings | Expanders and info bars per area with compliance state |
| Install prompts | ContentDialog with Install now, Install and restart, Install and shut down, Later, plus a deadline countdown |
| Progress | App notifications with a progress bar (Windows App SDK notifications), taskbar progress, progress rings in the app |
| Status and errors | InfoBar banners, teaching tips for first use |
| Tray icon | Notification-area icon and menu (WinUI 3 has none built in, so the app adds it directly with the Win32 notification-icon API) |
| Look and access | Follows Windows light/dark mode, accent color, text size and high contrast; Narrator support from the standard controls; translations in resource files |

- **Packaging:** shipped self-contained with the Windows App SDK runtime included, so offline PCs need nothing downloaded; installed with the agent's MSI. Requires Windows 10 1809 or later.
- **Cloud files:** the Cloud Files API sync provider for `mdm-files` runs in the same user-session process.

**Linux: a native UI agent per desktop environment**

On Linux the user-facing app is built natively for each desktop environment, so it looks, behaves and notifies like the rest of that desktop. All of them share one Rust core library (`mdm-ui-core`) that talks to the agent service and provides status, the app catalog, actions and live progress; each front end is a thin native layer on top.

| Desktop | UI agent | Tray / status | Notifications and progress | Dialogs |
| --- | --- | --- | --- | --- |
| GNOME | `mdm-ui-gnome`: GTK4 + libadwaita (gtk4-rs) | GNOME has no tray: an optional MDM Shell extension adds a top-bar menu with status and progress; without it, the app runs as a background app | GNOME notifications with actions; progress shown in the Shell extension menu and in the app | libadwaita alert dialogs |
| KDE Plasma | `mdm-ui-kde`: Qt 6 + Kirigami (cxx-qt) | System tray icon (StatusNotifierItem) | KDE notifications with actions; native job progress in the tray | Kirigami dialogs |
| Xfce, Cinnamon, MATE, Budgie | `mdm-ui-gnome` app (GTK fits these desktops) | Tray via StatusNotifierItem / AppIndicator | Desktop notifications with actions and a progress value where supported | GTK dialogs |
| Other desktops and Wayland compositors | `mdm-portal` (Tauri), a cross-desktop fallback | Tray where available | Desktop notifications, percent in text | Portal dialogs |
| No desktop | None | n/a | `mdm-agent status --watch` and the system journal | n/a |

- **Picking the right one:** a small launcher, `mdm-ui`, starts at login through XDG autostart, reads the session's desktop name, and starts the matching UI agent; admins can force one per group.
- **Packaging:** separate `mdm-ui-gnome`, `mdm-ui-kde` and `mdm-portal` packages (.deb and .rpm), installed by the agent package according to the desktops present.
- **Same features everywhere:** settings view, app store, pause, install prompts and progress behave identically; only the look differs. Light/dark mode, accent colors, fonts and language follow the desktop.
- **Accessibility:** GTK and Qt both expose the UI to screen readers through the standard Linux accessibility bus.
- **Testing:** the VMware lab gets GNOME, KDE Plasma and Xfce VMs, and every UI change is checked on each.
