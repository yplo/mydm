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
