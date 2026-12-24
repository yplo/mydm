# Progress and notifications on devices

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Every agent shows what it is doing through the operating system's own notifications: a progress bar, what is happening, how much is done in properly formatted sizes, and buttons where they help. Nothing uses a custom pop-up window.

**What a progress notification shows:**

- **Activity and item:** "Installing Zoom 6.2.1", "Downloading security update KB5048685", "Applying Wi-Fi settings".
- **Progress bar and percent**, or an indeterminate bar while the size is unknown.
- **Sizes and time:** "45.2 MB of 120 MB", with speed and time remaining once a few seconds of data exist. Sizes are formatted by the OS's own formatter so units match the rest of the system (Android `Formatter`, Windows `StrFormatByteSizeEx`, GLib `g_format_size` on Linux).
- **State:** queued ("2 more waiting"), paused (roaming or user pause), waiting for Wi-Fi, verifying, installing, needs restart, done or failed with a short reason.
- **Buttons:** Pause/Resume, Details (opens the company portal on that item), and Restart now / Later for updates that need it.

**Per platform:**

|  | How progress is shown | Notes |
| --- | --- | --- |
| Android | Notification with a progress bar from a foreground service; on Android 16 and later the progress-style notification with steps (download → verify → install) | Separate channels (Downloads, Updates, Security, Messages) so users can tune each; updates are silent after the first alert; test Android's time limits on background data services |
| Android kiosk | Banner with progress bar inside the kiosk launcher | The status bar and notifications are usually hidden in kiosk mode |
| Windows | Toast notification with the built-in progress bar, updated in place; taskbar progress on the company portal window when it's open | Shown by the user-session helper, because the SYSTEM service can't show UI; the portal registers its app ID so toasts carry its name and icon; respects Do Not Disturb |
| Linux (KDE Plasma) | Native job progress in the system tray | Uses KDE's job progress service |
| Linux (GNOME and others) | Desktop notification updated in place, with a progress value where the notification server supports it; percent in the text where it doesn't; dock progress on Ubuntu | GNOME shows no progress bar in notifications, so the text carries the percent |
| Linux without a desktop | `mdm-agent status --watch` shows a terminal progress bar; everything also goes to the system journal |  |

**Keeping it calm:**

- Batches share one grouped notification ("Updating 5 apps — 2 of 5") instead of one per app.
- Progress updates at most about once a second and never makes a sound after the first alert.
- Background security updates show only a small summary unless they need a restart.
- Text follows the device's language and number format, and screen readers get the percent and item name.

**Configurable** (`agent_ui.notifications`, per group): full, important only (restarts, failures, actions needed) or silent (for servers and shared screens). Completed-item notices can be turned off separately.

**Install prompts: install now, restart or shut down**

When updates or apps are ready and need the user's timing (a restart, or closing an app in use), the agent asks with a native prompt instead of acting without warning.

| Choice | What happens | Windows | Linux | Android |
| --- | --- | --- | --- | --- |
| Install now | Installs straight away; closes the affected app after asking the user to save | Yes | Yes | Yes |
| Install and restart | Installs, then restarts with a short countdown | Yes | Yes | Yes (fully managed and company-owned) |
| Install and shut down | Installs, then powers off; good at the end of the day | Yes | Yes | No: Android doesn't let management apps power off a phone |
| Install at next shutdown | Installs when the user shuts down normally | Yes, by holding shutdown briefly while installing | Yes, as an offline update on the next restart | No |
| Later | Snooze for 1 hour, 4 hours or until tomorrow, within the deadline | Yes | Yes | Yes |

**How the prompt looks:**

- **Windows:** a toast with buttons that stays on screen until answered; near the deadline, a native-style dialog from the company portal with a countdown.
- **Linux:** a desktop notification with action buttons (on desktops that support them), plus a company portal dialog; headless machines follow the admin schedule only.
- **Android:** a notification with action buttons; near the deadline, a full-screen prompt from the agent. In kiosk mode the prompt appears in the kiosk launcher, or installs follow the admin schedule only.
- The prompt names what is waiting ("3 updates, 1 needs a restart"), the download size if not yet downloaded, and the deadline.

**Deadlines and good manners:**

- Admins set per group how many times users can snooze and a final deadline (for example 3 snoozes, 72 hours). After the deadline the agent installs and restarts on its own, after a 15-minute countdown that can't be dismissed.
- No prompts during business hours, presentations or full-screen apps (on Windows, the OS's busy state is checked); they wait until the user is free.
- A restart or shutdown needs the charger connected, or battery above a set level.
- Before restarting, apps are asked to close gracefully so users can save work.
- The interaction level per group is one of: silent and automatic, notify only, prompt with deadline (default), or prompt without deadline.
- The console shows each prompt, the user's choice and snooze history per device; all values above are settings in the registry.

<!-- toc:begin -->
**Contents**

- [Build spec: install prompts on Android](#build-spec-install-prompts-on-android)
- [Build spec: messages to device users in native notifications](#build-spec-messages-to-device-users-in-native-notifications)
<!-- toc:end -->

## Build spec: install prompts on Android

Status: approved by the owner and built 20 Dec 2026, with the defaults below. Phase 3 ("UI"); branch `feature/install-prompts`. Contract section: §56. No migration, no new route.

Lab results (21 Dec 2026): `android/scripts/install-prompts-emulator-test.py` against `lab.sh up prompts` passed 44 of 44 on the API 35 emulator: the question and its notification, **Later** with the screen off, a critical update going ahead, **Install now**, the deadline countdown without snoozes, business hours first, quiet installs on a phone nobody uses, a restart waiting for an unlocked phone and the charger, and nothing left once the setting is dropped. The earlier failures were the test's: Android groups an app's notifications and may show the prompt collapsed, without its buttons, under a group summary on the same channel.

**What is missing today.** An app update installs as soon as the phone has the package, and closes the app if the person is using it. [Business hours](business-hours-and-activity-aware-updates.md) can hold it back while the phone is in use, but nobody is told, and when the longest wait is over the update comes without warning. The same goes for a restart sent as **Restart when allowed**.

**Setting `mdm.install_prompts@1`** (Android first; `x-platforms` widened when Windows and Linux follow). A type of its own, so older agents report it `unsupported`, which counts as compliant, and go on as today. Without the setting nothing changes.

| Field | Default | Meaning |
| --- | --- | --- |
| `max_snoozes` | 3 | How often the person can put off what is waiting (0 to 10; 0 = the prompt has no **Later**) |
| `deadline_hours` | 72 | Hours after the first prompt at which it happens anyway (1 to 720) |
| `countdown_minutes` | 15 | The last warning before that, which can't be put off (1 to 60) |
| `restart_min_battery` | 30 | A restart needs the charger or at least this much battery, in percent (0 to 100) |

**What asks.**

| Waiting | Asks? |
| --- | --- |
| A newer version of a required app that is installed | Yes, while the phone is in use. When its screen has been off or locked for 10 minutes it installs quietly, since nothing is interrupted |
| A restart sent as **Restart when allowed** | Yes, always, and it never happens unasked before the deadline: until somebody unlocks a restarted phone, its alarms, calls by name and messages don't work |
| First install of an app, an install asked for in the App Store, a removal | No |
| An app marked critical or sent with **Force now** | No: it installs at once, as today |
| **Restart** without "when allowed", a wipe, a security command | No |
| A phone in a kiosk or in lost mode | No: what is waiting follows the schedule only |

**With business hours.** The schedule is asked first. During business hours, outside a maintenance window or in a call there is no prompt and the deadline doesn't start. A hold because the phone is in use or on battery no longer delays an app update silently: the person is asked instead. The schedule's own longest wait stays in force; when it ends while the phone is in use, the countdown comes first.

**The prompt.** One for everything that is waiting, never one per app:

- A notification in its own channel ("Updates ready: Zoom and 2 more"), with **Install now** and **Later**; for a restart **Restart now** and **Later**. Tapping it opens a screen with the list, the deadline and how many times it can still be put off.
- **Later** offers 1 hour, 4 hours and tomorrow at 08:00, only those before the deadline. A snooze holds everything in the prompt until it ends, also while the phone is locked. Something new that starts waiting during a snooze joins it and gets no deadline of its own that is later than the first.
- The countdown opens the screen by itself on a company-owned phone, with the time left and **Now**. In a work profile the agent may not open a screen by itself, so the countdown is the notification.
- With notifications switched off for the agent nobody can be asked: updates install when the phone isn't in use, and at the deadline.

```mermaid
stateDiagram-v2
  [*] --> waiting: update downloaded, or restart asked for
  waiting --> prompted: schedule allows it and the phone is in use, or it is a restart
  waiting --> done: app update, phone not in use
  prompted --> done: Install now, or app update and phone not in use
  prompted --> snoozed: Later, snoozes left
  snoozed --> prompted: snooze over
  prompted --> countdown: deadline near
  snoozed --> countdown: deadline near
  countdown --> done: Now, or time is up
  done --> [*]
```

The states are the decisions of `core/InstallPrompts.decide` (`ask`, `snoozed`, `countdown`, `go`; a restart may also be `needs_power`), kept and shown by `PromptGate`.

**Time.** Deadline and snooze are kept in the agent's own file (`install_prompts`) and survive a restart. A clock moved forward ends a snooze early; one moved back can't extend it beyond what was chosen (as for the pause in contract §45.3).

**What the server sees.** The app's setting stays `pending` with `waiting for the person (put off 1 of 3 times, until 14:00; deadline 22 Dec 09:00)`. Report events `install_prompt_shown`, `install_prompt_answered` (`now` or `later` with the chosen time) and `install_prompt_deadline` go to the device's timeline with the names of the apps. On a personal phone only what concerns the work profile is ever asked or reported, and restarts don't exist there.

**Code.** The decision (ask, install, wait, count down) is a pure function in `mdm_core::install_prompts` with its Java twin `core/InstallPrompts`, held together by `schema/test-vectors/install-prompts.json`, so Windows and Linux can use it later. Android: `backend/PromptGate` asked by `AppInstaller` and the restart after `UpdateGate`, `ui/InstallPromptActivity` and a receiver for the buttons (not exported). The texts in every language.

**Left out.** **Update all** in the App Store (a separate item), "Install at next shutdown" (Android can't), the interaction levels "silent" and "notify only" (silent is what happens without the setting), Windows and Linux.

**Tests.** The decision table in both languages. Emulator: an update of an app in use asks and doesn't install; **Later** holds it, also while locked; **Install now** installs; not in use installs quietly; no snooze left shows no **Later**; the countdown at the deadline; a restart waits for an answer; a critical update installs at once; business hours show no prompt; everything gone with the policy. An older agent reports the setting `unsupported` and stays compliant.

**Chosen by the owner.** The defaults (3 times, 72 hours, 15 minutes), and that a restart waits for an answer or the deadline instead of happening while the phone lies locked, as **Restart when allowed** does today.

## Build spec: messages to device users in native notifications

Asked for by the owner on 21 Dec 2026: "show messages using native notification or tray message style where possible, instead of unstyled dialog". Contract §60 (additive in `agent_local@1`, no device API or migration). Spec approved by the owner on 22 Dec 2026; the local socket change still needs their code review.

**Before:** the `message` command reached Windows through `msg.exe *` (a grey Win32 box titled "Message from <computer>"), Linux and FreeBSD through `wall` and `/dev/console`, so people at a desktop never saw it at all. The remote password reset (§40) told its person the same way. The tray's own outcome messages (admin rights, queued programs, sign-in security results, App Store errors) were `MessageBoxW` boxes on Windows and `zenity --info` / `kdialog --msgbox` windows on Linux.

**After, per platform:**

| Platform | First choice | Fallback |
| --- | --- | --- |
| Windows 10 and 11 | The tray's toast, sender "MyDM", scenario `reminder` with a **Dismiss** button so an IT message stays on screen until read, the helpdesk name as attribution | Windows 7 to 8.1 tray: a notification-area balloon. No tray for a minute: `msg.exe` as before |
| Linux desktops | The tray's freedesktop notification: urgency critical (stays until closed on GNOME and Plasma), `resident`, an **OK** action, category `x-mydm.message`, body escaped where the server takes markup | No tray: the agent sends the notification itself on each signed-in person's session bus (`/run/user/<uid>/bus`, as that person, through `runuser` or `su`); then `wall` and the console as before |
| FreeBSD | The tray isn't built for FreeBSD yet: once it is, as Linux | `wall` and the console |
| Android | A notification on a new channel **Messages from IT** (high importance, so it shows as a heads-up), category message, tapping opens the status screen; the same command sent again replaces its notification instead of stacking | none needed |

**How a message reaches the tray (desktop):**

- The agent writes each message to `messages.json` in its state folder: id (the command id, or `pwreset:<account>:<time>`), title, body, received time, the account it is for (password reset) or none (everyone), and per caller whether it was shown. It keeps a message for 24 hours, at most 20.
- `Status.messages` lists the caller's messages not shown yet (for everyone, or for the caller's own account as the connection names it: never another account's). Older trays ignore the field.
- The tray shows each new one once and answers `message_shown` with its id; the agent records it for that caller (`uid:<n>`, `session:<n>`). A tray started later the same day shows messages its person hasn't seen.
- The agent knows a tray is running from its `status` calls (every 5 seconds). When none has asked for a minute, or no tray marks a message shown within a minute, the agent uses the fallback once for that message and marks it so trays don't show it again.
- The command's acknowledgement says how it went out: `shown in the notification area of N session(s)`, `sent to the desktop of N session(s)`, or `sent through msg.exe` / `wall`. It is acknowledged when the command runs, with what was decided then; a later fallback is logged, not acknowledged again.

**Tray outcome messages:** information-only boxes become notifications: on Windows the App Store failing to open (a balloon, as Linux already did), and "Run as administrator (ask IT)" saying rights aren't available or the program is queued (a toast, since that runs without the icon; a box where Windows shows no toast). Boxes that ask something, that point at a field of an open dialog (a missing reason, PINs that differ), or that end a dialog flow the person is going through (sign-in security, which also shows recovery codes to copy) stay windows: they belong to the form.

**Never:** a message body in a log, a toast tag, a file name or the audit log beyond what the command already holds; one person's message (password reset) in another person's status; markup or links from the message turned into anything clickable.

**Older agents and trays:** an older tray against a new agent never sends `message_shown`, so after a minute the agent uses the fallback, as before. A new tray against an older agent finds no `messages` field and shows nothing new. Android keeps answering the command `done`.
