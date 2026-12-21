# Roaming, metered networks and user pause

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Devices hold back large downloads on roaming or metered connections, and users can pause downloads and updates themselves for up to 7 days. Small management traffic always continues, so devices stay reachable and secure.

**Detecting the connection:**

|  | Roaming | Metered |
| --- | --- | --- |
| Android | Network capabilities (not-roaming flag) | Network capabilities (not-metered flag) |
| Windows | Connection cost API roaming flag | Connection cost API (fixed or variable cost) |
| Linux | ModemManager registration state, where a mobile modem is present | NetworkManager metered setting |

**What pauses and what doesn't:**

| Traffic | Roaming (default) | Metered (default) | User pause |
| --- | --- | --- | --- |
| App installs and updates | Paused | Allowed up to 50 MB per item | Paused |
| OS updates and patches | Paused | Paused | Paused |
| Agent self-updates | Paused | Paused | Paused |
| Updates marked critical by an admin | Allowed | Allowed | Allowed, if the admin set them to override pauses |
| Policy sync, commands, messages, inventory changes | Always allowed (small) | Always allowed | Always allowed |

**User pause on demand:**

- From the company portal (Windows and Linux tray, Android settings or app store screen): "Pause downloads and updates" for 1 hour, 1 day, 3 days or 7 days. Users can resume at any time.
- The screen shows how long is left and what is waiting. A notification warns before the pause ends, then downloads resume with a random delay so devices don't all start at once. Android (built 16 Dec 2026): an hour before the end, once per pause and not for a 1-hour pause, by trusted time (`core/DownloadRules.reminderAt`/`reminderDue`, the pause state's `reminded`; `DownloadGate.remindIfDue` from an alarm, each round and after boot).
- Admins set per group whether users may pause, the longest pause allowed (7 days at most), and how many pauses are allowed per month. In kiosk mode it is hidden unless the kiosk profile allows it (built 16 Dec 2026 on `feature/kiosk-pause`: `user_pause.in_kiosk` decides in the store's menu and on the status screen while a kiosk holds the phone, `DownloadRules.pauseControl`; Resume stays; the reminder's tap opens only a screen the kiosk's buttons open, `DownloadRules.reminderOpens`, inside lock task).
- "Force now" commands and critical updates can be set to override a user pause or to wait for it to end.

**In the console:** paused devices show "paused by user until …" or "held back: roaming", with pending items listed. Compliance has a grace period while paused, so a short pause doesn't make a device non-compliant. Every pause and resume is in the device timeline.

**Emulator run** (18 Dec 2026, API 35 emulator, 72/72, `android/scripts/download-rules-emulator-test.sh`): metered networks are the emulator's Wi-Fi marked metered, because its mobile data never comes up; roaming needs a real phone. It found two things the agent now does: the status screen and the store redraw when a pause ends while they are open (`ui/PauseEndWatch`, also on a clock change), and tapping the reminder opens the screen `DownloadRules.reminderOpens` chose even when another agent screen is on top of the agent's task (`CLEAR_TOP`).
