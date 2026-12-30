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

**The step of an install** (owner, 29 Dec 2026: the store said "Installing" during a download, and the notification "Waiting to start" after it; contract §19 `progress`):

- **The agent keeps one step per app** from the request until its installation ended (`agent/mdm-agent/src/progress.rs`). A round first downloads everything, apps a person asked for first, then installs one after another. The round notes what it has to do at its start and drops the notes when it ends, however it ends, so nothing stays behind after an error. The files an app needs count into its download.
- **All windows use the same words** (`ui/mdm-ui-core/src/step.rs`): the stores, the tray's notification and the start-up view. The WinUI store gets the sentences from the tray and picks one by phase and reason (`StepKind` in `ui/mdm-store/StoreWindow.cpp`).
- **"Waiting" always says for what.** Where the agent doesn't say, which is so for older ones, it is "Getting ready".
- **The bar** has a percent only while an app downloads. On Android the notification's title and the store's button follow the step too (`ui/InstallNotifications.java`).
- **An open store looks again by itself**: every second while something installs, else every 5 seconds, because an install can also start elsewhere (a required app, the tray).

```mermaid
stateDiagram-v2
  direction LR
  [*] --> starting: asked for in the store
  [*] --> queued: the policy brings it
  starting --> downloading
  starting --> queued: something is in the way
  queued --> downloading: its turn
  downloading --> verifying: all bytes are here
  verifying --> ready: hash is right
  ready --> installing: its turn
  installing --> finishing
  finishing --> [*]: installed or failed
  downloading --> queued: failed, tried again later
```

**A check somebody asked for** (owner, 29 Dec 2026: Refresh in the App Store and Sync now in the tray must show what they do; contract §19 `round` and `sync_now`):

- **Refresh and Sync now do the same**: they ask the agent for a round. If one runs already it is followed, and pressing again starts nothing new. The agent keeps its limits (one every 10 seconds, none where the policy hides the button) and says which one applied.
- **The check is done once the policy is read and saved** (`checked_at`), not when the round ends: installs may take minutes and show on the apps themselves. The store loads its list again at that moment.
- **One set of words** (`ui/mdm-ui-core/src/refresh.rs`): every window, the tray and `mydm-tray --check`, which the WinUI windows run and read line by line, so the rules aren't written a second time in C++. Android mirrors them.
- **In a window** the button is off and turns while the round really runs, never for a fixed time, and a line beside it names the step. A good result stays for 10 seconds, a failure until the next try. Screen readers read the line out. With animations off nothing turns; the button's word and the line say it.
- **In the tray** one notification says "Checking for changes…" and turns into the result. The menu entry is off meanwhile. A check started in a window shows no notification, and rounds the agent starts by itself stay silent.
- **Older agents** only say that a round runs: the button is busy without a step, and the result comes from the last sync and the last error.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> busy: Refresh or Sync now
  [*] --> refused: turned off, not enrolled
  busy --> busy: contacting, reading the policy
  busy --> done: policy read and saved
  busy --> failed: the round ended before that
  done --> [*]: after 10 seconds
  failed --> busy: next try
  refused --> busy: next try
```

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
- [Build spec: install prompts on Windows and Linux](#build-spec-install-prompts-on-windows-and-linux)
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

## Build spec: install prompts on Windows and Linux

Status: approved by the owner 23 Dec 2026. The agent is built on `feature/desktop-prompts`, the tray on `feature/desktop-prompts-tray` on top of the native messages (contract §60); lab runs are left. Contract: §56.6. No migration, no new route. Security path: a new operation on the local agent socket, so the code needs the owner's review.

**What is missing today.** On a PC an app update installs as soon as it is due and may close the program somebody is working in. [Business hours](business-hours-and-activity-aware-updates.md) can hold it back, but nobody is asked. A restart the agent starts itself gives a warning of a few minutes that can't be put off.

**Setting.** The same `mdm.install_prompts@1`, with the same four fields and defaults (3 times, 72 hours, 15 minutes, 30 % battery). Its `x-platforms` gets `windows` and `linux`. Older desktop agents report it `unsupported`, which counts as compliant, and go on as before. A policy published for Android only keeps its platforms, so nothing changes on PCs by itself.

**What asks.**

| Waiting | Asks? |
| --- | --- |
| A newer version of a required app that is installed (`desktop.applications@1`, `desktop.app_upgrade@1`) | Yes, while somebody uses the PC. After 10 minutes without input it installs quietly |
| A restart sent as **Restart when allowed**, or one the update schedule starts because updates need it | Yes, while anybody is signed in at the desktop, also when the screen is locked: open work would be lost |
| The same restart with nobody signed in | No: it restarts when the schedule allows, as today |
| First install, an install somebody asked for in the App Store, a removal | No |
| What an app needs, a shared runtime (Visual C++, .NET) or k3s | No: it follows the schedule only |
| An app marked critical or sent with **Force now** | No: it installs at once |
| Windows updates, drivers and the agent itself | No: they install in the background, and only the restart they need asks |
| **Restart** without "when allowed", a security command | No |
| A kiosk, a server without a desktop, FreeBSD | No: they follow the schedule only |

**Who is asked.** The service decides and keeps the time; the tray only shows the question and passes on the answer.

- Everybody signed in at the desktop sees the same question. **Now** or **Later** from any one of them counts for the PC, except that a restart waits for the others too: while a second person is signed in, **Restart now** says so and needs a second click.
- Signed in but no tray has asked for its status for 10 minutes: nobody can be asked. App updates install when the PC isn't in use. The deadline of 72 hours still runs, and the restart then comes with the operating system's own warning for the length of the countdown.
- Closing the notification is no answer. It is shown again after 4 hours and when the countdown begins, and the tray menu has an entry for it all the time.

**The prompt.** One for everything that waits, as on Android.

| | Question | Countdown |
| --- | --- | --- |
| Windows 10 and 11 | Toast with **Install now** or **Restart now** and a choice for **Later** | A window on top with the time left and **Now** |
| Windows 7 to 8.1 | A window with the same buttons (no toasts with buttons there) | The same window |
| Linux desktops | Notification with buttons where the server supports them, else the tray menu entry | A critical notification, updated every minute |

**Later** offers 1 hour, 4 hours and tomorrow at 08:00, only what ends before the countdown. No new question appears during a presentation, a full-screen program or a call, as far as the tray's activity report knows; the countdown does appear.

**With business hours.** As on Android: the schedule is asked first, and its hold for a PC in use becomes the question. The schedule's own longest wait stays in force, and when it ends the countdown comes first. The schedule's `restart_warning_minutes` applies only where this setting doesn't.

**Local socket** (`agent_local@1`, additive):

- `Status.prompt`, absent while nothing waits: `{id, names, restart, deadline, snoozes_left, later: [{kind, until}], countdown_until, snoozed_until, needs_power, others_signed_in}`. Sent only to callers signed in at the desktop.
- Operation `prompt_answer` with `id`, `answer` (`now` or `later`) and `later` (the `kind`), and `others_ok` for a restart while somebody else is signed in. The service works out the time from `kind`; the client never sends one. An `id` that no longer waits is refused with `gone`, so an old notification never accepts something new.
- The caller's account comes from the connection. Service accounts, remote callers and people not signed in at the desktop are refused.
- Older services answer `unsupported` and never send `prompt`; older trays ignore the field, which is the case "nobody can be asked" above. For that the tray says on `status` that it can show prompts (`prompts: true`).

**Reports.** The same three events as Android (§56.4), with `by`, the account that answered, in `install_prompt_answered`. The app's setting stays `pending` with the reason.

**Time.** The state is `mdm_core::install_prompts::State` in `install-prompts.json`, readable only by the service. A clock set back never makes a wait longer than was chosen. **Now** and the end of a countdown wake the service at once; it doesn't wait for the next round.

**Code.** `agent/mdm-agent/src/install_prompts.rs`, a gate beside `schedule` that `applications.rs` and `restart_round` ask after `schedule::check`, using the shared `decide` and `later` unchanged. Battery level: `GetSystemPowerStatus` and `/sys/class/power_supply/*/capacity`. The tray's activity report is also wanted while this setting applies. The words in every language in `mdm-ui-core`. The tray: `ui/mdm-tray/src/poll.rs` (when to show it, the answer and what a refusal means), `toast.rs` and `win.rs` (toast, window), `linux.rs` (notification and its buttons), and the words in `ui/mdm-ui-core/src/prompt.rs`. The menu entry is a submenu with the same text and answers, so the question can be answered where neither a notification nor a dialog program works. A window's **Close** is what Enter presses, so nobody restarts by typing on, and a countdown that was closed isn't put back every minute.

**Left out.** **Install and shut down**, **Install at next shutdown** and closing one app gently before its update; each can follow without changing what is above.

**Tests.** The gate with `FakeSys`: every row of the table, somebody else signed in, no tray, an old `id`, a caller who isn't at the desktop, the clock set back, a restart of the service during a countdown. Lab: Windows 11 VM and an Ubuntu GNOME VM with the test app: asked while in use, quiet when idle, **Later**, **Now**, the deadline, a restart with one and with two people signed in, and nothing left once the setting is dropped.

**Chosen by the owner.** What stands above: the same defaults as on Android, any signed-in person may answer for the PC, and a restart with nobody signed in doesn't wait.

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
