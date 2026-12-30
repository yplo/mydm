# Android kiosk launcher: the Launcher3 fork as the kiosk home screen

Build spec, 14 Dec 2026, **approved by the owner on 14 Dec 2026** with both recommended choices (the fork replaces the basic grid for multi-app kiosks with no new setting; the hotseat stays empty). It continues [Android kiosk mode and QR provisioning](android-kiosk-mode-and-qr-provisioning.md) ("Kiosk launcher app") and builds on the Launcher3 fork in `android/launcher3` (branch `feature/launcher3-fork`; [spike](android-launcher3-spike.md)). The order of work is in [`PLAN.md`](../../PLAN.md) phase 4, the open items in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [What it does](#what-it-does)
- [What stays the same](#what-stays-the-same)
- [How the agent switches it on and off](#how-the-agent-switches-it-on-and-off)
- [Changes to the launcher](#changes-to-the-launcher)
- [Fallback to the basic grid](#fallback-to-the-basic-grid)
- [Older agents, AMAPI mode and the contracts](#older-agents-amapi-mode-and-the-contracts)
- [Failure cases](#failure-cases)
- [Tests](#tests)
- [Left for later](#left-for-later)
- [Build spec: kiosk home screen options](#build-spec-kiosk-home-screen-options)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## What it does

A multi-app kiosk (`android.kiosk@1` with `mode: multi_app`) shows the Launcher3 fork as its home screen instead of the agent's basic grid (`ui/KioskActivity`). The person sees a Pixel-style home screen with only the allowed apps, in the order of the policy's `apps` list, and can't change it.

- **Allowed apps only:** the home screen and All apps list only launcher activities of packages in `apps`. The agent itself is never listed; the settings view and app store appear as the buttons described below.
- **Locked layout:** no dragging, no removing, no folders, no widgets, no wallpaper picker, no home settings. A long press does nothing.
- **Order:** the workspace is filled from `apps` in order, page by page, rebuilt whenever the list changes. The hotseat stays empty.
- **Top bar:** Launcher3's search bar is replaced by a bar with the kiosk title (`mdm.title`), and the **Device settings** and **App store** buttons when `mdm.agent_ui@1` turns them on. Both open inside lock task, as today.
- **Admin gesture:** seven quick taps on the left end of the top bar open the offline unlock screen (`ui/UnlockActivity`), as in `KioskActivity`.
- **Timed exit and re-entry:** unchanged. An offline unlock code pauses the kiosk for `mdm.exitMinutes` (`OfflineCodes`), and the fork is switched off for that time like the basic grid is today.
- **System UI:** `kioskCustomization` keeps mapping to lock task features (`KioskManager.lockTaskFeatures`). Back and Recents do nothing.

## What stays the same

- **Single-app kiosks** keep `KioskActivity`: it starts the one app and restarts it, and has no home screen to show. The fork is not used.
- The policy, its schema and the server: nothing changes there.
- Lock task, the persistent home activity, keep-screen-on, offline codes and the unlock screen work as they do now.

## How the agent switches it on and off

All in `backend/KioskManager`, running as device owner:

1. **On** (multi-app, not paused): enable `com.android.launcher3.Launcher` with `PackageManager.setComponentEnabledSetting(…, COMPONENT_ENABLED_STATE_ENABLED, DONT_KILL_APP)`. An app may switch its own components; no shell, no root. Then `addPersistentPreferredActivity` for HOME names the fork instead of `KioskActivity`, and the agent's package stays in `setLockTaskPackages`. The fork's activity has `lockTaskMode="if_whitelisted"`, so it starts in lock task by itself.
2. **List changed:** the new list is saved in the backend state as today. The agent then asks the running launcher to reload its model, through a non-exported broadcast inside its own package.
3. **Off** (kiosk dropped, paused by an offline code, or the device leaves device ownership): `release()` clears the persistent preferred activities as today, then disables the fork's activity again (`COMPONENT_ENABLED_STATE_DEFAULT`, which is "disabled" from the manifest).

Android's home role (`cmd package set-home-activity`) only takes exported activities, so the fork can only become home this way, as device owner. A phone that isn't a fully managed kiosk never offers the agent as a home app.

## Changes to the launcher

Our code goes into `android/launcher3/src` (MyDM's own files, package `net.yplo.mydm.launcher`), never into `upstream/`. Upstream changes are as few as possible, each marked "Changed by MyDM contributors" and listed in `android/launcher3/NOTICE.txt`:

| What | Where | How |
| --- | --- | --- |
| Allowed apps | `AppFilter.shouldShowApp` (upstream, one marked change) | Asks `KioskApps.allowed(ComponentName)`, which reads the agent's backend state in the same process. Empty or missing state: show nothing |
| Locked layout | `Launcher` long press, drop targets, `Workspace` edit mode (upstream, marked changes) | Ignored while `KioskApps.locked()`, always true in the agent |
| Order | `LauncherProvider` default layout | Our layout loader writes the workspace from `apps` (no XML file) and runs again on a reload |
| Top bar | the `search_container_workspace` view | Replaced through our own layout resource (the app's resource wins on a clash) with title, buttons and the gesture area |
| No widgets, wallpaper, settings | options popup, `SettingsActivity` | The popup offers nothing; `SettingsActivity` leaves the manifest |
| Model reload | new receiver class in our files | Registered at runtime with `RECEIVER_NOT_EXPORTED`, calls `LauncherAppState.getModel().forceReload()` |

Where Android 13's Launcher3 already has an override point (`ResourceBasedOverride` class names in `config.xml`), we use it instead of changing upstream code.

## Fallback to the basic grid

If the fork crashes three times within ten minutes, the agent puts `KioskActivity` back as the persistent home activity, disables the fork and reports the kiosk setting `applied` with the detail "basic kiosk screen in use: the home screen stopped three times". The next policy change or agent update tries the fork again. Crashes are counted on the time since boot (`SystemClock.elapsedRealtime`), never the wall clock.

## Older agents, AMAPI mode and the contracts

- **Older agents** keep the basic grid. Nothing on the server or in the schema changes, so there is no contract or migration change, and no `docs/UPGRADING.md` entry beyond "kiosks show the new home screen after the agent update".
- **AMAPI mode** is untouched. It uses Google's kiosk launcher (`kioskCustomLauncherEnabled`), as the schema's `x-amapi` says.
- **Offline flavour:** no Google library. `:app:checkOfflineHasNoGoogle` keeps checking that.

## Failure cases

| Case | What happens |
| --- | --- |
| Agent is not device owner | Same as today: `not_allowed`, "kiosk mode needs a fully managed device". The fork stays disabled |
| An allowed app is not installed yet | Not shown until installed. The model reloads on package changes as Launcher3 does |
| Every allowed app is missing | Empty home screen with the title bar, the admin gesture and the buttons |
| Reboot | The persistent preferred activity brings the fork back, and it starts in lock task |
| Agent update while in kiosk | The component state survives the update. The next sync applies the kiosk again |
| Fork crashes | Fallback above |
| Policy switches to `single_app` | The fork is disabled and `KioskActivity` becomes home again |

## Tests

- **JVM:** `KioskApps` (allowed and locked decisions, empty state, order) and the crash counter.
- **Emulator** (`android/scripts/kiosk-launcher3-emulator-test.sh`, API 35, needs the lab server): enroll as device owner, then:
  - publish a multi-app kiosk: the fork is home in lock task, shows exactly the allowed apps in order, and long press does nothing;
  - change the list: the home screen follows;
  - rotate and reboot: still locked;
  - seven taps open the unlock screen; the `pause_kiosk` command leaves the kiosk and brings it back;
  - force three crashes: falls back to the basic grid;
  - drop the kiosk: the system launcher is home and the fork is disabled.

  A device with an older agent in the same group keeps the basic grid.
- **Screenshot:** `docs/images/android-kiosk-home.png` for `docs/KIOSK.md`.
- **Result** (15 Dec 2026, API 35 emulator): 32 of 32. The pause was tested with the `pause_kiosk` command, not with an offline code, and a device with an older agent was not run. What the runs found and fixed: the old home screen must leave lock task before the new one starts, or Android closes both; a long press opened the app until the launcher counted it as handled. Once the kiosk is dropped, Android may still ask which home app to use (older bug, [TODO.md](../../TODO.md) phase 4, fixed on `fix/home-chooser`).

## Left for later

Progress banner for installs on the home screen; wallpaper and icon grid size from the kiosk profile; a multi-app kiosk on the parent profile of company-owned work profiles.

## Build spec: kiosk home screen options

*22 Dec 2026, built on branch `feature/kiosk-home`; not merged before the owner approves it. Carries out the first two items of "Left for later".*

**Setting.** A new type `android.kiosk_home@1`, since `android.kiosk@1` is published and never edited. It applies to multi-app kiosks:

| Field | Values | Default |
| --- | --- | --- |
| `wallpaper.image` | A picture from the content store, with the console's upload and generator | The phone's own, or that of `android.branding@1` |
| `columns` | 3 to 6 | As the launcher picks for the screen |
| `rows` | 3 to 8 | The same |
| `icon_size` | `small`, `medium`, `large` | `medium` |
| `show_installs` | on, off | on |

**Wallpaper.** The launcher draws it behind the apps itself. The phone's wallpaper isn't touched, so nothing has to be put back when the kiosk ends, and it wins over `android.branding@1` only while the kiosk is shown.

**Grid.** More columns than fit with icons a finger can hit (48 dp) are lowered to what fits. Apps keep their order when the grid changes and go on to further pages.

**Installs.** While the agent installs or updates one of the kiosk's apps, a bar at the bottom says so: "Installing Notes, 40 %", "Waiting for Wi-Fi", "Could not install Notes". It can't be tapped, takes no notification permission, and goes away 10 seconds after the last install. An app being updated stays in its place, greyed, instead of disappearing.

**Compatibility.** An older agent reports the type `unsupported`, which counts as compliant, and keeps its home screen. With a single-app kiosk or none, the setting is reported as applied and does nothing. After three crashes the basic grid takes over as today, without these options. No server migration.

**Tests.** Grid and order as JVM tests in `android/core`; emulator run in portrait and landscape: wallpaper, grid, an install from start to end, an update, dropping the setting, an agent without it.

**As built.** The agent works the setting out (`backend/KioskLookManager`) and hands it to the launcher in the kiosk's configuration under `home`. The launcher takes the grid and icon size in `InvariantDeviceProfile` and draws the picture (`launcher/KioskLook`); a change starts its activity anew. The limits and the bar's choices are in `android/core` (`KioskHome.grid`, `KioskInstalls`), the bar is the agent's (`ui/KioskInstallBar`). Without the setting nothing changes: the bar shows only with it. The percentage counts the download; while Android installs, the bar moves without a number. A fallback to the basic grid is tried again when this setting changes too.

**Lab run** (28 Dec 2026, API 35 emulator, `android/scripts/kiosk-launcher3-emulator-test.sh` with `TESTAPPS`): 54 of 54 checks passed. The picture is drawn behind the apps in portrait and landscape, three columns with large icons widen the cells, the setting is reported, and dropping it brings the phone's own wallpaper back. The bar showed the install of a kiosk app and its update, went away after both, and the app kept its place while it updated. Not run: an agent without the setting (an older APK) and a real phone.

**Decision for the owner:** build it as above (recommended), or leave the home screen as it is.

## Decisions for the owner

1. **The fork replaces the basic grid for every multi-app kiosk** once the agent is updated, with no setting to choose. The alternative is a new optional field, which would need a new schema major, since published schemas are never edited. Recommended: replace it, with the crash fallback above.
2. **The hotseat stays empty**, and every app is on the workspace pages. The alternative is the first four apps in the hotseat. Recommended: empty, so the order is easy to explain.
