# Web apps as installable apps

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Admins can add an internal or external web site to the app catalog as a **web app**: on Windows, Linux and Android it then looks and acts like an installed app. It has its own name, icon and window, appears in the Start menu, the app grid or the launcher, can be uninstalled the normal way, and the MDM tracks it like any other app. (Owner, 30 Nov 2026. Wire spec: `docs/contracts/v1.md` §28, approved by the owner 3 Dec 2026 with all seven decisions as recommended (§28.8). The spec makes it one setting per web app, `desktop.web_app@1` and `android.web_app@1`, instead of the list types sketched below.)

**Catalog item:**

- A catalog entry of kind `web`, beside packages: display name, short name, description, publisher, category, start URL, scope (the URL prefix that stays inside the app window; links outside it open in the normal browser), display mode (`standalone`, `minimal-ui`, `browser`), theme and background colours, and a version that the server raises on every edit.
- Icon: an uploaded square PNG (at least 512 × 512) or SVG. The server rasterises an SVG once (no script, no external references), makes every size the platforms need (16–512 px PNG, a Windows `.ico`, Android adaptive and maskable icons with a safe zone) and stores them in the content store by SHA-256. Devices never fetch icons from the site.
- From the entry the server writes a W3C Web App Manifest (`name`, `short_name`, `start_url`, `scope`, `display`, `icons`, `theme_color`, `background_color`, `id`), so every platform gets the same metadata. **Import from a site:** `mdm-staging` fetches the site's own manifest and icons, the admin reviews and edits them, and the result is stored like an upload; the server itself never calls the site.
- Required or available like other apps (available ones show in the app store, Android and desktop), rings and approvals unchanged, audit entries for every change, RBAC under the App manager role.
- Rules: `https://` start URLs only (plain `http://` only for hosts an admin lists as internal), no credentials or tokens in the URL, length limits on every text field, a stable `app_id` per entry (it never changes after the first publish, so a renamed app updates in place).

**Settings (new types, so older agents report them `unsupported`, which counts as compliant: AGENTS.md §2 rule 5):**

- `desktop.web_apps@1` for Windows and Linux, and `android.web_apps@1` for Android, each a list of `{app_id, version, manifest, icons (by SHA-256), install_type (required | available), engine}`. The Android schema follows AMAPI's `WebApp` resource (`title`, `startUrl`, `icons`, `displayMode`, `versionCode`), so AMAPI mode passes it straight through (`x-amapi`).
- `engine` picks how a device runs it; `auto` uses the best one the device has.

**Windows:** the agent installs a per-machine app wrapper: a Start menu shortcut with the generated icon and an AppUserModelID of its own (so the window groups under its own taskbar icon) that starts Microsoft Edge in app mode (`msedge --app=<start URL>`; Chrome when the policy names it), plus an entry under *Installed apps* (`Uninstall` registry key with name, icon, publisher, version and size). Its uninstall command goes through the tray helper and the local agent socket, so a user can remove an *available* web app without admin rights, while a *required* one is refused with a message and put back if deleted by hand. Edge's own `WebAppInstallForceList` is a second engine (`edge_pwa`), for sites that serve their own manifest and are reachable when installing. Shortcut arguments are quoted, never built by concatenating admin text.

**Linux:** the agent writes a `.desktop` file under `/usr/share/applications` (`Name`, `Comment`, `Icon`, `Categories`, `StartupWMClass` so the window groups correctly, `Exec` running Chromium, Chrome or Edge with `--app=` and a class name; Firefox has no app mode and falls back to a normal window) and the icons into the `hicolor` theme at every size, then refreshes the desktop and icon caches. Every field is escaped by the Desktop Entry rules, so admin text can't inject a command. Later step: wrap it in a small generated `.deb`/`.rpm` so it shows and uninstalls in GNOME Software and Discover as well.

**Android:** in offline mode the agent runs web apps in its own `WebAppActivity` (a Custom Tab where a browser supports it, otherwise a locked-down WebView kept to the app's scope), as a separate task with its own label and icon in Recents. It adds a pinned and a dynamic shortcut through `ShortcutManager`; as device owner and with the MDM launcher the shortcut appears as an app icon without a prompt. Removing an available web app removes the shortcut; a required one is put back. In AMAPI mode Google's Android Device Policy installs it as a WebAPK from the `webApps` policy. Later option: a generated wrapper APK built from a signed template, which needs a per-tenant APK signing key with its `kid`, rotation (APK signature scheme v3 lineage) and a place in the rotation drill (AGENTS.md §2 rule 2).

**Tracking:** agents report installed web apps in the inventory (`app_id`, version, engine, installed or removed by the user, last launched where the platform can tell) and in compliance like packages; a user removal of an available app is recorded, a required one is reinstalled and reported. The console shows web apps in the catalog with a preview of the icon at each size and of the Start menu, app grid and launcher entry. Unenrolling removes every web app the agent installed.

**Offline:** installing needs only the MDM (manifest and icons come through the content store and the signed policy); using the app needs the site to be reachable, which for internal sites means the local network only.

**Build order:** phase 7 with the desktop app store (Windows and Linux), Android with the agent's app store screen; AMAPI pass-through in phase 13.
