<!-- SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
     SPDX-License-Identifier: LGPL-3.0-only
     Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE. -->
# Kiosk launcher (Launcher3 fork)

<!-- toc:begin -->
**Contents**

- [What it is](#what-it-is)
- [Layout](#layout)
- [Building](#building)
- [How it sits in the agent](#how-it-sits-in-the-agent)
- [Changing upstream code](#changing-upstream-code)
- [Known overlaps with the agent](#known-overlaps-with-the-agent)
- [Lab run](#lab-run)
<!-- toc:end -->

## What it is

The multi-app kiosk's home screen: a fork of AOSP Launcher3 from the release tag `android-13.0.0_r1`, the last all-Java Launcher3 with Gradle files. The owner chose this fork on 14 Dec 2026, and it stays at that release, maintained by us ([Launcher3 spike, "Decision"](../../docs/design/android-launcher3-spike.md#decision); kiosk design: [Android kiosk mode and QR provisioning](../../docs/design/android-kiosk-mode-and-qr-provisioning.md)). Quickstep, Recents and widgets are left out, since kiosk mode turns them off. Java only, like the rest of the agent.

## Layout

| Path | What |
| --- | --- |
| `launcher3/upstream/` | Launcher3's `src`, `src_plugins`, `src_build_config`, `src_shortcuts_overrides` (the AOSP build's choices), `src_ui_overrides` (without Quickstep), `res`, `protos`, `protos_overrides` and its two manifests, kept as published for reference; `plugin_core/src` is SystemUI's plugin interfaces from `frameworks/base` (Launcher3's build reads them as a prebuilt jar) |
| `launcher3/src/net/yplo/mydm/launcher/` | Our kiosk code (MyDM's licence headers): the allowed apps and title from the agent (`KioskApps`), the workspace written from the policy's list (`KioskLayout`), reload and exit broadcasts (`KioskHooks`), the grid, icon size and wallpaper of `android.kiosk_home@1` (`KioskLook`) |
| `launcher3/AndroidManifest.xml` | Our manifest: the components the kiosk needs, none exported |
| `launcher3/build.gradle` | Library module `:launcher3` (namespace `com.android.launcher3`), protos as protobuf-lite |
| `launcher3/NOTICE.txt` | Origin, archive hashes, the files we changed, the Apache License 2.0 |
| `launcher3-icons/upstream/` | `frameworks/libs/systemui/iconloaderlib/src` and `res` (its `src_full_lib`, SystemUI's own icon cache, is left out) |
| `launcher3-icons/` | Library module `:launcher3-icons` (namespace `com.android.launcher3.icons`) |

Files under `upstream/` carry the Android Open Source Project's Apache-2.0 headers, not MyDM's (`scripts/check-copyright.py` skips them).

## Building

The modules build with the agent: `./gradlew :app:assembleOfflineDebug` (JDK 17 or 21, AGENTS.md §5). `./gradlew :launcher3:assembleDebug` builds the library alone. Nothing comes from an AOSP checkout: AndroidX, `androidx.slice:slice-core` and `protobuf-javalite` come from Maven, so `checkOfflineHasNoGoogle` stays green (protobuf is not a Play services library).

## How it sits in the agent

The agent app depends on `:launcher3`, so the home screen is `com.android.launcher3.Launcher` inside the agent's package. It is declared `enabled="false"` and not exported: a phone not in kiosk mode never offers the agent as a home app. `backend/KioskManager` enables it and makes it the persistent home activity while a multi-app kiosk is on, and disables it again when the kiosk is dropped; `backend/KioskHomeGuard` falls back to the basic grid after three crashes in ten minutes ([design](../../docs/design/android-kiosk-launcher3.md)). Our own code lives in `src/net/yplo/mydm/launcher` (`KioskApps`, `KioskLayout`, `KioskHooks`), the rules it shares with the agent in `android/core` `KioskHome`. Android's home role (`cmd package set-home-activity`) takes only an exported activity, so the fork is made home only as device owner, with `addPersistentPreferredActivity`, as `backend/KioskManager` does for `KioskActivity`. The launcher's workspace provider uses the authority `<agent package>.settings` and is not exported; `BuildConfig.APPLICATION_ID` is read from the running process, so the offline and `gms` flavours both work.

## Changing upstream code

Keep changes to `upstream/` small, so the fork stays readable against the published release:

- Prefer a change outside `upstream/` (our manifest, `build.gradle`, a new class of ours) over an edit inside it.
- Where an upstream file must change, mark the change with a comment `Changed by MyDM contributors, <date>: <why>` beside it, and list the file in `NOTICE.txt` (Apache License 2.0, section 4(b)).
- Never copy code from later Launcher3 releases (mostly Kotlin) or from the Pixel Launcher (closed source).

## Known overlaps with the agent

Library and app resources share one table, and the app's win. Four names exist in both: `app_name` (the agent's name is the right one), `ic_apps` (only Launcher3's secondary-display layout uses it, and that launcher is left out) and `work_apps_paused_title` / `work_apps_paused_body` (shown only on the work tab of a work-profile phone, never in a kiosk). Check for new overlaps when the agent adds resources: a clash changes the launcher's text or icons without an error.

## Lab run

`APK=<offline debug APK> [SHOTS=<dir>] sh android/scripts/launcher3-emulator-test.sh` wipes and boots the API 35 emulator, checks the home activity ships disabled and is no home candidate, enables it (as root: Android lets the shell switch a single component only for test-only apps), starts it and checks the workspace, hotseat and All apps (with Settings and Chrome), a rotation, a restart of its process, no crash, and that disabling it leaves the system launcher home. 15/15 on 14 Dec 2026.
