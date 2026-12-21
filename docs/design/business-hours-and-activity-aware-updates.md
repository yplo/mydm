# Business hours and activity-aware updates

Admins set, per policy (and so per device group, through the groups the policy is assigned to), when devices may install app, OS, driver and agent updates and restart. During business hours (the MDM's quiet hours), outside maintenance windows where set, and while the person at the device is busy, the agent holds the update back; a maximum deferral and a shorter one for security updates make sure every update still lands. Built on branch `feature/quiet-hours` (5 Dec 2026).

<!-- toc:begin -->
**Contents**

- [What existed before](#what-existed-before)
- [Setting `mdm.update_schedule@1`](#setting-mdmupdate_schedule1)
- [The decision (`mdm_core::update_schedule`, Java `UpdateSchedule`)](#the-decision-mdm_coreupdate_schedule-java-updateschedule)
- [Activity per platform](#activity-per-platform)
- [Contracts and older agents](#contracts-and-older-agents)
- [Build steps and exit tests](#build-steps-and-exit-tests)
<!-- toc:end -->

## What existed before

- `windows.updates@1` `defer_days` (per policy, per update): how long after approval an update may install at all. It stays: business hours only decide *when in the day* an update that is already due may install.
- App rollouts (`app_rollout.*`, trial, A/B, gradual stages), agent update rollouts (`agent_updates.*`) and Windows update rollouts (`os_update_rollout.*`): server-side, *which devices* get a version *on which day*. Unchanged; business hours act on the device after the server has offered the version.
- `android.system_update@1` (`WINDOWED`, `POSTPONE`): Android's own window for OS updates, which Android installs itself. Unchanged; the new setting does not touch Android OS updates (the console note says to use `WINDOWED` with the same hours).
- The planned install prompts with snoozes and deadlines ([Progress and notifications on devices](progress-and-notifications-on-devices.md)) are not built yet; this setting is the schedule they will respect.

Nothing on the server had maintenance windows (`maintenance_windows` in [Database structure](database-structure.md) was never created), so this is a new setting type rather than an extension of a server table: the device decides (`ARCHITECTURE.md` §2, "devices decide, the server verifies") and it works offline.

## Setting `mdm.update_schedule@1`

One setting for Windows, Linux, FreeBSD and Android. A device in several groups uses the instance of the highest-priority policy (the merge keeps one per setting id; the agent uses the one of the highest-priority policy and reports every instance `compliant`, the one in use saying what it holds back).

| Field | Default | Meaning |
| --- | --- | --- |
| `business_hours` | none | Up to 14 windows `{days, start, end}` (`"HH:MM"`, device local time; `end` before `start` runs past midnight and belongs to the start day; `start` = `end` is the whole day). Nothing selected below installs or restarts inside them. |
| `maintenance_windows` | none | Optional: when set, updates install *only* inside one of these windows (and still never in business hours). |
| `applies_to` | all on | `app_updates`, `os_updates`, `driver_updates`, `agent_updates`, `restarts`: which kinds the schedule holds. |
| `hold_while.user_active_minutes` | 10 | Hold while there was keyboard or mouse input in the last N minutes (0 = off). |
| `hold_while.fullscreen` | true | Hold while a full-screen app, a presentation or "do not disturb" is on. |
| `hold_while.call` | true | Hold while the microphone or camera is in use, or a call is on (Android). |
| `hold_while.on_battery` | true | Hold while running on battery. |
| `max_deferral_hours` | 72 | After an update has been held this long, it installs at the next round whatever the schedule says. |
| `security_max_deferral_hours` | 24 | The same for security updates (Windows updates the scan marks security or critical, and updates approved with `defer_days` 0). |
| `restart` | `never` | `never`: the agent never restarts on its own (as before). `when_allowed`: after updates need a restart, the agent restarts when the schedule allows (restart kind) or once the restart has waited `max_deferral_hours`, with a warning of `restart_warning_minutes`. |
| `restart_warning_minutes` | 15 | How long the restart warning shows before the restart. |

What counts as an update, per kind:

- **App updates:** `desktop.applications@1` when an older version is installed (a first install is not an update and is never held), `desktop.app_upgrade@1`, `linux.apk_package@1` upgrades, Android app updates. App store installs a person asks for are never held: they asked. With `mdm.install_prompts@1` (Android, contract §56) a phone in use or on battery no longer holds an app update or a restart: the person is asked instead, after the hours and calls below.
- **OS updates:** approved updates of `windows.updates@1` (held ones are left out of the install list; the scan still runs). Linux has no OS update setting yet (phase 7, `mdm-mirror`); `freebsd.updates@1` asks it inside its own maintenance window: base system updates (security and errata fixes) as security updates, `pkg upgrade` as an app update, its restart as a restart.
- **Driver updates:** `windows.driver_updates@1`.
- **Agent updates:** the desktop self-update (`agent_release@1`), asked at each hourly release check. The Android agent has no self-update yet; when it gets one it asks the same gate.
- **Restarts:** restarts the agent starts itself (`restart: when_allowed`, Windows, Linux and FreeBSD: Windows' `RebootPending`/`RebootRequired` keys, `/run/reboot-required`, `needs-restarting -r`, on FreeBSD an installed kernel newer than the running one; at most once a day) and `reboot` commands sent with `params.when = "allowed"` (console **Restart when allowed**, `mydmctl devices reboot --when-allowed`; Android restarts at the start of a later round). A plain `reboot` command still restarts in a minute: an admin who sends it means now.

## The decision (`mdm_core::update_schedule`, Java `UpdateSchedule`)

For one item of one kind at one moment:

1. No setting, or the kind not in `applies_to`: go.
2. The item has been held since `since` (first time the agent wanted to install it and couldn't, kept in the agent's state). Past `since` + the deferral limit (security or normal): go, reason `deadline`.
3. Inside business hours: hold, until the window ends.
4. `maintenance_windows` set and none open: hold, until the next one opens.
5. Activity, only from facts the device actually reported (a fact that is not known never holds anything, rule 5): user input within `user_active_minutes`, full screen, call, on battery: hold.
6. Otherwise go.

Lifecycle of one held item (an update or a restart) on the device:

```mermaid
stateDiagram-v2
  [*] --> due: offered by the server (after rollout and defer_days)
  due --> installing: schedule allows it, kind not covered, first install, or asked for in the App Store
  due --> held: business hours, outside a maintenance window, user active, full screen, call, on battery
  held --> held: still not allowed (reported pending with the reason)
  held --> installing: allowed again
  held --> installing: deadline (held since + max deferral; security limit for security updates)
  held --> dropped: no longer offered, or not seen for 30 days
  installing --> [*]: installed (record forgotten)
  dropped --> [*]
```

The held-since record is per item (`kind:key`, e.g. `os:<update id>`, `app:<setting id>:<version>`, `agent:<version>`) and is dropped when the item installs or has not been seen for 30 days. Held items are reported `pending` with the reason and, where known, when the hold ends ("held: business hours until 18:00"), never `failed`. The clock is the device's wall clock; a device with a wrong clock installs at the wrong hour but still within the deferral limit, since `since` is on the same clock.

Shared vectors: `schema/test-vectors/update-schedule.json` (generated by `mdm-core`'s `vectors` test) holds cases both implementations must agree on.

## Activity per platform

| Fact | Windows | Linux | Android | FreeBSD |
| --- | --- | --- | --- | --- |
| Input idle | The tray (runs as the user) sends `GetLastInputInfo` over `agent_local@1` `activity` every minute | logind `IdleHint`/`IdleSinceHint` of active graphical sessions (`loginctl`) | Screen on and unlocked (`PowerManager.isInteractive`, keyguard) counts as active | Not known (no tray): never holds |
| Full screen, presentation | Tray: `SHQueryUserNotificationState` (busy, full-screen Direct3D, presentation mode, quiet time) | Idle inhibitors held by apps: logind's (`systemd-inhibit --list`, what `idle`, mode `block`) and those on each signed-in user's session bus (GNOME `org.gnome.SessionManager.IsInhibited(8)`, KDE `org.kde.Solid.PowerManagement.PolicyAgent.HasInhibition(4)`; both include `org.freedesktop.ScreenSaver.Inhibit`): video players, presentations, browsers in full screen | — | — |
| Call | Tray: microphone or camera in use (`CapabilityAccessManager\ConsentStore`, `LastUsedTimeStop` 0) | Not told apart: call apps that keep the screen awake count as full screen | `AudioManager` mode in call or in communication | — |
| On battery | `GetSystemPowerStatus` in the service | `/sys/class/power_supply` (`Battery` discharging, no `Mains` online) | `BatteryManager` | `hw.acpi.acline` (0 = on battery) |

Tray reports are kept per user for 3 minutes; any signed-in user who is active holds the update. The tray sends them once a minute only while `Status.activity_wanted` says the device's schedule uses them. An older tray sends none, so on Windows only business hours, maintenance windows and the battery hold apply until the tray is updated. A user can't hold updates forever by faking activity: the deferral limit wins. On Linux the agent also asks each active local graphical session's bus, as that user through `runuser` with a 5-second timeout, so apps that inhibit through GNOME's session manager or the freedesktop screensaver interface hold updates too. Other desktops (Xfce, MATE, Cinnamon) are asked nothing beyond logind.

## Contracts and older agents

- New setting type, additive (rule 1). Older agents report it `unsupported`, which counts as compliant, and install as before (rule 5).
- `agent_local@1`: new op `activity` with an optional `activity` object (`idle_secs`, `fullscreen`, `call`; `on_battery` is ignored, the service reads power itself), answered with an empty response, and `Status.activity_wanted`. Additive (contract §19). An older agent never sets `activity_wanted`, so newer trays don't send.
- `reboot` command: optional `params.when` (`now`, default, or `allowed`). An older agent ignores it and restarts in a minute; the console says so.
- No server change beyond the schema: the console form comes from the schema, the report detail carries the hold reason.

## Build steps and exit tests

1. `mdm_core::update_schedule` with unit tests and vectors; Java mirror in `android/core` tested against them.
2. Agent: `crate::schedule` (context, held-since store, activity on Windows and Linux), gates in `windows.updates@1`, `windows.driver_updates@1`, `desktop.applications@1` upgrades, `desktop.app_upgrade@1`, the self-update; pending restart and `reboot` `when: allowed`; plugin reporting the schedule.
3. Tray: `activity` reports on Windows.
4. Android: gate app updates and the agent's own update, `reboot` `when: allowed`; activity from screen, audio mode and battery.
5. Lab: Linux in a container, done 22/22 (5 Dec 2026, again after the rename; branch test server on ports 18894/18895, `server/deploy/lab-business-hours-test.py`: the agent under libfaketime so the deadline is reached by moving its clock, `shutdown` replaced by a script that writes down its arguments). Emulator 12/12 (5 Dec 2026, `android/scripts/business-hours-emulator-test.sh`: screen and call hold an app update, `reboot` when allowed waits for the screen to go off). Windows 11 VM 13/13 (5 Dec 2026, `server/deploy/lab-win-business-hours-test.py`: second agent copy against the container server, the lab user signed in through a temporary automatic sign-in: first install goes ahead, the tray's activity report holds the MSI upgrade, business hours hold it, the deadline installs it after the clock moves; it found that an MSI update with a new product code skipped the hold, fixed in `applications.rs` `msi_updating_from`). Not run: a Linux desktop session (logind idle and inhibitors); the parsing is unit-tested.
