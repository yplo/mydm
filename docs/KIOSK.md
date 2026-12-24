# Kiosks

> **Built on 1 and 2 Dec 2026** (branch `feature/user-signin`), released in 26.12.2. Tested in the lab on 2 Dec 2026 on a Windows 11 25H2 VM (Edge full screen with Windows' own kiosk account, Pause kiosk), an Ubuntu 24.04 VM (Firefox in `cage`, the unlock console, an Exit kiosk code, Pause kiosk) and the Android API 35 emulator. The design behind it is in [the design, "User sign-in on enrolled devices and kiosk hardening"](design/user-sign-in-on-enrolled-devices-and-kiosk-hardening.md).

A kiosk is a device locked to one app, or a few: a sign-up screen in a lobby, a shared PC that only
runs the ordering system, a tablet on a shop counter. People using it can't reach the desktop,
settings, other apps or the files on the device.

In MyDM a kiosk is one setting in a policy. You list the apps in the setting, with the package to
install where an app isn't part of the system, assign the policy to a device group, and each device
switches itself to kiosk mode once its apps are installed. IT can take a device out of kiosk mode
for a while, from the console or, without any network, with a one-time code.

<!-- toc:begin -->
**Contents**

- [What each platform uses](#what-each-platform-uses)
- [Before you start](#before-you-start)
- [Setting up a kiosk in the console](#setting-up-a-kiosk-in-the-console)
- [The kiosk settings](#the-kiosk-settings)
  - [Windows and Linux (`windows.kiosk@1`, `linux.kiosk@1`)](#windows-and-linux-windowskiosk1-linuxkiosk1)
  - [Android (`android.kiosk@1`)](#android-androidkiosk1)
- [Who gets the kiosk on Windows and Linux](#who-gets-the-kiosk-on-windows-and-linux)
- [What happens on the device](#what-happens-on-the-device)
- [Leaving the kiosk](#leaving-the-kiosk)
  - [From the console (device online)](#from-the-console-device-online)
  - [On the device, with no network](#on-the-device-with-no-network)
- [Ending a kiosk for good](#ending-a-kiosk-for-good)
- [What is not done yet](#what-is-not-done-yet)
- [Troubleshooting](#troubleshooting)
- [Older agents and upgrading](#older-agents-and-upgrading)
- [From the command line](#from-the-command-line)
<!-- toc:end -->

## What each platform uses

| | Windows | Linux | Android |
| --- | --- | --- | --- |
| Setting type | `windows.kiosk@1` | `linux.kiosk@1` | `android.kiosk@1`, with `mdm.kiosk_unlock@1` for the offline unlock |
| How the device is locked | Windows' own **Assigned Access** | The app runs alone in the **`cage`** Wayland kiosk compositor as the account's only session | **Lock task**: the MyDM agent becomes the home screen and pins the allowed apps |
| One app | Edge on one website, a desktop program (.exe) or a Store app | A program by path, or a `.desktop` entry | One app, started and kept in front |
| Several apps | Assigned Access with a restricted Start menu and taskbar | Not yet (needs the MyDM launcher): reported `failed` | A home screen with only the allowed apps |
| Automatic sign-in | Windows creates and signs in its own kiosk account | GDM or LightDM signs in the kiosk account | Always: Android kiosks have no sign-in |
| Offline exit | **Admin unlock** tile on the sign-in screen | **MyDM unlock console** on Ctrl+Alt+F6 | Seven quick taps on the left of the top bar |
| Remote exit | **Pause kiosk** on the device page | **Pause kiosk** | **Pause kiosk** |

Ready-made policies are under **Policies → Start from a template**:

| Template | Platform | For |
| --- | --- | --- |
| *Hardened kiosk with sign-in* | Windows, Linux | Shared PCs: people sign in (with their MyDM account when [user sign-in](WINDOWS-LINUX.md#signing-in-with-a-mydm-account) is on) and get only the kiosk app. Administrators keep the normal desktop. |
| *Unattended kiosk with automatic sign-in* | Windows, Linux | Signs, displays and self-service PCs: the PC goes straight into the kiosk at every start |
| *Hardened kiosk* | Android | Phones and tablets: kiosk plus restrictions (no factory reset, safe boot, USB file transfer, status bar, lock screen, developer options) and updates at night |

Every template starts with a browser on `https://www.example.com` (Edge on Windows, Firefox on Linux,
Chrome on Android). Change the app before you assign the policy.

## Before you start

**Windows**

- **Edition:** Pro, Enterprise or Education. Windows Home has no Assigned Access; the setting is
  reported `failed` there.
- **Version:** Edge or a desktop program as the *single* app needs Windows 11 24H2 or later (the lab
  runs 25H2). A Store app as the single app, and several apps, work on earlier Windows 11 releases.
- **Agent package:** the offline exit tile lives in `mydm-credprov.dll`, which every MSI installs. If
  it is missing (a hand-copied agent), the setting fails with "isn't installed; update the MyDM agent
  package". Set **Offline exit pauses the kiosk for** to 0 if you really want no tile.

**Linux**

- A graphical sign-in screen: **GDM** (Ubuntu, RHEL, Rocky, Fedora) or **LightDM**. Server images
  without one can't show a kiosk.
- **`cage`**: the agent installs it with `apt-get` or `dnf` from the device's own repositories when
  it is missing (Ubuntu has it in *universe*; on RHEL and Rocky check that an enabled repository, such
  as EPEL, offers it). A device whose
  repositories don't have it reports the setting `failed`.
- One app only for now.

**Android**

- A **fully managed** device (the agent is device owner: QR or adb enrollment, see
  [Enrolling Android devices](ANDROID-ENROLLMENT.md)). On a work profile the setting is reported
  `not allowed`.
- The kiosk only *allows* apps; it doesn't install them. Put each app into the same policy with
  `android.applications@1` (or a Google Play app with `android.play_app@1` in AMAPI mode).

## Setting up a kiosk in the console

1. **Add the app's package** if the app isn't part of the system: upload it under **Apps**, or track
   it from a feed (see [App store management](APP-STORE.md)). Edge, a browser the image already has,
   or a Store app that is installed already need no package.
2. Go to **Policies → Start from a template** and pick the kiosk template for your platform. MyDM
   creates a policy with the template's settings and publishes version 1, unassigned.

   ![Choosing a kiosk template](images/console-kiosk-templates.png)

3. Open the policy and edit the kiosk setting (**Kiosk (Windows)**, **Kiosk (Linux)** or **Kiosk
   (Android)**):
   - **Kiosk type**: one app or several.
   - **Apps**: for each app its name and how it starts. On Windows choose the **Kind of app**: Edge
     with a **Website**, a **Desktop program** with its **Program path** (environment variables
     such as `%ProgramFiles%` are fine) and **Arguments**, or a **Store app** with its **App user
     model ID** (for example `Microsoft.WindowsCalculator_8wekyb3d8bbwe!App`; PowerShell's
     `Get-StartApps` lists them). On Linux give a **Program path** and **Arguments** (for example
     `/usr/bin/firefox` with `--kiosk`, `--private-window` and the address) or a **Desktop entry**
     (`org.gnome.Calculator.desktop`). On Android list package names; the first one is the app in
     single-app mode.
   - **Package to install first** (Windows and Linux): pick the package from the catalog, so the
     SHA-256 is filled in. For an EXE give its silent switches and the name it shows under Apps and
     features; for an MSI its product code.
   - **Who gets the kiosk** and **Sign in automatically**: see the next section.
   - **Offline exit pauses the kiosk for**: how long an Exit kiosk code opens the device (30 minutes
     by default, 0 turns the offline exit off). On Android this is **Kiosk options → Minutes an unlock
     code opens the kiosk for**.

   ![The Windows kiosk setting in the policy editor](images/console-kiosk-policy-windows.png)

4. **Publish** the new version and **assign** the policy to a device group. Try it on a group with
   one test device first.
5. On Android, also check **Offline unlock (Android)** (`mdm.kiosk_unlock@1`) if you want something
   other than the default: Exit kiosk and Unenroll (by wipe) allowed.

## The kiosk settings

### Windows and Linux (`windows.kiosk@1`, `linux.kiosk@1`)

| Field | Default | What it does |
| --- | --- | --- |
| Kiosk type (`mode`) | one app | `single_app`: the first app fills the screen. `multi_app`: only the listed apps (Windows only for now) |
| Who gets the kiosk (`applies_to`) | kiosk account | `kiosk_account` or `signed_in_users`, see below |
| Apps (`apps`) | | 1 to 32 apps, each with a name, how it starts and optionally a package |
| Sign in automatically (`autologon`) | off | Kiosk account only: the device signs in to the kiosk at every start |
| Kiosk account (`account.name`, `account.display_name`) | `kiosk`, "Kiosk" | Linux: the account the agent creates. Windows: the name shown for Windows' automatic kiosk account, or the existing account the kiosk applies to |
| Offline exit pauses the kiosk for (`offline_exit_minutes`) | 30 minutes | 0 turns the offline exit off (no tile, no unlock console) |
| Start the app again if it closes (`restart_app`) | on | Linux single app: the session starts the app again a second after it closes. Windows: Assigned Access always restarts the kiosk app |
| Start over after this much idle time (`idle_reset_minutes`) | 0 (never) | Not acted on yet, see [What is not done yet](#what-is-not-done-yet) |
| Restrictions (`restrictions`) | all on | See [What happens on the device](#what-happens-on-the-device) for what each one does today |

### Android (`android.kiosk@1`)

| Field | What it does |
| --- | --- |
| Kiosk type (`mode`) | `single_app` starts the first app and keeps it in front; `multi_app` shows a home screen with the allowed apps |
| Allowed apps (`apps`) | Package names. The MyDM agent is always allowed as well |
| System UI (`kioskCustomization`) | Power button menu, app error dialogs, navigation buttons (none, home only, home and overview), status bar (hidden, system info only, notifications too) and the Settings app. The names are those of Google's Android Management API, so a policy reads the same in AMAPI mode |
| Kiosk options (`mdm`) | Home screen title, keep the screen on while charging, and how many minutes an unlock code opens the kiosk for (default 30) |

`mdm.kiosk_unlock@1` decides what an offline unlock code may do on Android: leave the kiosk for a
while, unenroll (by wipe or by release), reset the passcode or end lost mode. Without it, Exit kiosk
and Unenroll (wipe) are allowed.

## Who gets the kiosk on Windows and Linux

**A dedicated kiosk account** (`applies_to: kiosk_account`) is for devices nobody signs in to.

- **With automatic sign-in** (the *Unattended* template): on Windows, Assigned Access's own
  automatic kiosk account. Windows creates the account and signs it in at every start, so there is
  no password anywhere, not on the PC and not in MyDM. On Linux the agent creates the account
  (`kiosk` unless you name it), with no password and no sudo, and sets GDM or LightDM to sign it in
  at every start. The agent never takes over an account it didn't make: if the name is taken, the
  setting fails with "an account named … already exists and wasn't made by MyDM".
- **Without automatic sign-in**: on Windows the kiosk applies to the existing local account named in
  **Kiosk account**, which you create yourself; the agent doesn't create it. On Linux the account the
  agent creates has no password, so nobody can sign in to it: use automatic sign-in, or the
  signed-in users option.

**Signed-in users** (`applies_to: signed_in_users`, the *Hardened kiosk with sign-in* template) is for
shared PCs where people sign in with their own MyDM account through
[user sign-in](WINDOWS-LINUX.md#signing-in-with-a-mydm-account) (`desktop.user_signin@1`). Every
standard account that the MyDM sign-in made on the device gets the kiosk. On Windows they are put
into the local group **MyDM Kiosk Users**, which Assigned Access applies to. Administrators, the
vault's admin account and accounts that existed before keep the normal desktop, so IT can still sign
in and work on the PC.

## What happens on the device

At its next sync the agent checks the setting, then:

1. **Installs the packages** listed under the apps, from the MDM's content store (the same way as
   `desktop.applications@1`). Until every package is installed the device stays as it is and reports
   the setting `pending` with "waiting for the kiosk apps to install: …". A package that keeps
   failing keeps the device out of kiosk mode.
2. **Switches to kiosk mode** and reports the setting applied. A change made by hand is put back at
   the next round: on Windows the agent compares with the configuration Windows holds, so Assigned
   Access cleared by hand comes back.

**Windows.** Assigned Access gives the kiosk account no desktop, Explorer, Task Manager, Run box or
other apps; only the kiosk app (or the restricted Start menu with the listed apps). For a dedicated
kiosk with automatic sign-in, USB drives, SD cards and phones are also refused as storage, machine
wide (**Refuse USB drives…**, on by default). The **Admin unlock** tile is added to the sign-in screen
while the offline exit is on. Windows applies Assigned Access at the next sign-in: a dedicated kiosk
with automatic sign-in shows the kiosk after the next restart (or sign-out).

![A Windows kiosk: Edge full screen, signed in by Windows' own kiosk account](images/windows-11-kiosk-edge.png)

**Linux.** The account's session is *MyDM Kiosk*: `cage` running only the app, restarted when it
closes. Besides that, with the restrictions on:

- USB drives, SD cards and phones aren't mounted for kiosk users (a polkit rule refuses udisks2).
- The magic SysRq key is off (`kernel.sysrq = 0`).
- With the offline exit on, no text console has a login prompt (logind starts none), and Ctrl+Alt+F6
  shows the MyDM unlock console instead.

**Android.** The agent sets the allowed apps as lock task apps, makes itself the persistent home
screen and starts the kiosk. Navigation, status bar, power menu and Settings follow **System UI**.
Back does nothing. The kiosk comes back locked after a restart. With **Keep the screen on while
charging** the screen stays on while plugged in.

With **Kiosk type** `multi_app` the home screen is a locked Pixel-style launcher (MyDM's fork of
Android 13's Launcher3, inside the agent app): only the allowed apps, in the order of the list, page
by page, also under All apps. Long presses do nothing, so nobody can move, remove or add icons,
widgets or wallpapers, and the bottom row stays empty. The bar at the top shows the **Home screen
title** and, when `mdm.agent_ui@1` turns them on, buttons for **Device settings** and the **App
store**; tapping the left part of the bar seven times quickly opens the offline unlock screen. A new
list reaches the home screen at once. If that home screen stops three times within ten minutes, the
agent switches to the basic grid below and says so in the setting's detail ("basic kiosk screen in
use"); a new kiosk policy or an agent update tries the launcher again. `single_app` kiosks are
unchanged.

Add **Kiosk home screen (Android)** (`android.kiosk_home@1`) to the policy for a wallpaper, a grid, an icon size and a bar about installs of its own: [Managing Android devices](ANDROID-MANAGEMENT.md#kiosk).

![Android multi-app kiosk home screen](images/android-kiosk-home.png)

The basic grid, used after the launcher stopped:

![Android kiosk home screen](images/android-kiosk.png)

On Android with [user sign-in](WINDOWS-LINUX.md#signing-in-with-a-mydm-account) (`android.user_signin@1`), the kiosk waits
until the first person has signed in (`pending`, "waits for the first person to sign in").

## Leaving the kiosk

Leaving the kiosk always means a **pause**: the device leaves kiosk mode for a set time, then goes
back by itself, even with no network. During a pause the setting is reported `pending` with "kiosk
paused … until" the time.

### From the console (device online)

On the device's page, **Pause kiosk** asks for minutes (1 to 1440) and queues a signed command. The
device runs it at its next sync, or at once when push (MQTT) reaches it, and takes the kiosk off.
**Pause kiosk** with 0 ends a pause early and puts the kiosk back.

![The device page with Pause kiosk among the actions](images/console-kiosk-device.png)

### On the device, with no network

The device shows its device ID and an 8-digit challenge. Someone at the device reads both to IT, IT
makes a one-time code in the console, and the person types it in.

1. **Open the unlock prompt on the device:**
   - **Windows:** press Ctrl+Alt+Del and **Sign out** (with automatic sign-in, sign out before Windows
     signs the kiosk in again), then choose the **Admin unlock** tile on the sign-in screen.
   - **Linux:** press **Ctrl+Alt+F6**. The *MyDM kiosk: offline unlock* console shows the device ID
     and the challenge. Ctrl+Alt+F1 goes back to the kiosk.
   - **Android:** tap the left end of the kiosk's top bar seven times within three seconds.

   ![The Linux kiosk's offline unlock console on Ctrl+Alt+F6](images/linux-kiosk-unlock.png)

   ![The Android offline unlock screen](images/android-unlock.png)

2. **Make the code in the console:** on the device's page, under **Offline unlock**, choose **Leave
   kiosk mode**, type the challenge and press **Get code**. The request is written to the audit log
   with your name. You need the permission `device.offline_code` (Owner, Admin and Helpdesk have it).
   Check that the device ID read to you is the device page you are on: a code works only on its own
   device.

   ![Offline unlock code on the device page](images/console-kiosk-offline-code.png)
3. **Type the code on the device.** The kiosk is paused for **Offline exit pauses the kiosk for**
   (Windows and Linux) or **Minutes an unlock code opens the kiosk for** (Android).
4. **Sign in as an administrator** on Windows or Linux (sign out of the kiosk session first, or
   restart). On Android the normal home screen comes back.

Rules for the codes:

- A challenge lasts 15 minutes and is used once, whether the code was right or wrong. Press Enter
  (Linux) or open the tile again (Windows) for a new one.
- After 5 wrong codes the prompt locks for 1 minute, then doubling up to an hour. Restarting the
  device doesn't reset the count.
- Codes are made from a secret the device received when it enrolled, so neither side needs a
  network. Nothing but the outcome is logged on the device.
- The code only pauses the kiosk. It never signs anyone in.
- None of this reads the device's date and time: the challenge, the lockout and the pause are counted
  from the time the device has been running, so a wrong clock doesn't matter.
- With the setting **Offline codes and break-glass codes** the same prompt can also unenroll the
  device, and a break-glass code from the vault works without a challenge. See
  [Offline codes and break-glass codes](OFFLINE-CODES.md).

## Ending a kiosk for good

Remove the kiosk setting from the policy (or assign the group a policy without it) and publish. At
its next sync the device undoes everything the setting did:

- **Windows:** Assigned Access cleared, the **Admin unlock** tile and the removable storage block
  removed, the **MyDM Kiosk Users** group deleted. Windows removes its own automatic kiosk account.
- **Linux:** the session, automatic sign-in, polkit rule, SysRq setting and unlock console removed,
  and the kiosk account the agent created deleted with its home folder.
- **Android:** lock task cleared and the normal launcher back as the home screen.

Apps installed for the kiosk stay installed unless the policy removes them.

## What is not done yet

The schema already carries these fields, and the templates set them, but the agent doesn't act on
them in this version. Plan around them:

- **Start over after idle time** (`idle_reset_minutes`) is not applied on Windows or Linux: sessions
  are not signed out after idle time.
- **Several apps on Linux** need the MyDM launcher, which doesn't exist yet. The setting is reported
  `failed` and changes nothing; use one app.
- **Windows restrictions** other than **Refuse USB drives…**: Task Manager, the Run box, the command
  prompt, PowerShell, the registry editor, Control Panel and Settings, Ctrl+Alt+Del options, Windows
  key shortcuts, notifications and other browsers are blocked for the kiosk account by Assigned
  Access itself, not one by one, so turning one of these off doesn't make it available. The
  Windows templates add AutoPlay, consumer features and other machine policies through
  `windows.group_policy@1`.
- **Linux restrictions** other than removable media and SysRq: other session types, sudo, terminals,
  other browsers and notifications aren't set one by one. The kiosk session only runs the listed
  app, the kiosk account has no sudo, and text consoles have no login prompt only while the offline
  exit is on: with **Offline exit pauses the kiosk for** at 0, Ctrl+Alt+F2 to F6 show the normal login
  prompts.
- **Windows: no MyDM-made kiosk account without automatic sign-in**; create the account yourself, or
  use automatic sign-in or signed-in users. Where Assigned Access isn't available (Windows Home),
  there is no fallback shell yet.

## Troubleshooting

| What you see | Why | What to do |
| --- | --- | --- |
| `pending`: "waiting for the kiosk apps to install: Shop" | The package for that app isn't installed yet, or its install fails | Look at the device's **Apps** list and the agent log; check the package and its silent switches, or the product code of an MSI |
| `pending`: "kiosk paused by an offline unlock code until …" | A pause is running (a code or **Pause kiosk**) | Wait, or send **Pause kiosk** with 0 to end it |
| `failed`: "Assigned Access (…)" | Windows refused the configuration: Windows Home, a Windows 11 release before 24H2 with Edge or a desktop program as the single app, or a wrong path or app user model ID | Check the edition and version under the device's inventory; use a Store app or several apps on older releases |
| `failed`: "… isn't installed; update the MyDM agent package" | `mydm-credprov.dll` is missing next to the agent | Install the agent from its MSI, or set the offline exit to 0 |
| `failed`: "the cage kiosk compositor isn't installed and couldn't be installed …" | The device's repositories don't offer `cage` | Ubuntu: enable *universe*. RHEL or Rocky: add a repository that has `cage`. Then sync again |
| `failed`: "an account named `kiosk` already exists and wasn't made by MyDM" | Linux: the kiosk account name is taken | Pick another **Account name**, or remove the old account |
| `failed`: "several apps on Linux need the MyDM kiosk launcher …" | `multi_app` on Linux | Use one app |
| `not_allowed`: "kiosk mode needs a fully managed device" | Android work profile | Enroll the device as fully managed |
| `unsupported` | The agent is older than the setting type | Update the agent from **Settings → Agent and server updates** |
| Windows signs the kiosk back in before you reach the tile | Automatic sign-in | Sign out and choose the tile at once; or send **Pause kiosk** while the device is online |
| The Linux unlock console says "Offline exit isn't turned on for this kiosk" | **Offline exit pauses the kiosk for** is 0 | Set it above 0 and sync, or use **Pause kiosk** |
| "Too many wrong codes. Try again in N minutes." | 5 or more wrong codes | Wait, then use a new challenge; make sure IT used the right device |
| The code is refused | The challenge was older than 15 minutes, already used, typed wrong, or the code is for another device or action | Get a new challenge and make the code for **Leave kiosk mode** on that device's page |
| After a pause the kiosk doesn't come back on Windows | Assigned Access takes effect at the next sign-in | Sign out or restart; the agent has already put the configuration back |

Each setting's state and detail are in the per-setting report on the device's page in the console,
and on the device in the tray's status window (Windows, Linux) or the MyDM app's status screen
(Android).

## Older agents and upgrading

- Kiosks on Windows and Linux, the offline exit and **Pause kiosk** came with 26.12.2. Agents older
  than that report `windows.kiosk@1` and `linux.kiosk@1` as `unsupported`, which counts as
  compliant, and answer **Pause kiosk** as unsupported. Nothing else changes for them.
- Android kiosks (`android.kiosk@1`) are older; the **Pause kiosk** command needs a 26.12.2 Android
  agent.

## From the command line

`mydmctl` (see [The admin command line](ADMIN-CLI.md)) does the same:

```sh
mydmctl devices command <device> pause_kiosk --params '{"minutes": 30}'
mydmctl devices command <device> pause_kiosk --params '{"minutes": 0}'      # end the pause
mydmctl devices unlock-code <device> --action exit_kiosk --challenge 12345678
mydmctl policies templates                                                  # lists the kiosk templates
```
