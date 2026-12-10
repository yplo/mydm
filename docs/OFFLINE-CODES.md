# Offline codes and break-glass codes

How to leave a kiosk or unenroll a device that can't reach the server, even when its date and time
are wrong, and how to keep an emergency code for each device. The design is in
[`docs/contracts/v1.md` §27](contracts/v1.md#27-offline-codes-that-dont-depend-on-the-clock-offline-unenroll-and-break-glass-codes-additive-in-v1-approved-by-the-owner-3-dec-2026-security-review-pending).

> **Built on 3 Dec 2026** (branch `feature/offline-codes`). Tested on 5 Dec 2026 on Linux and the Android emulator with the device clock ten years off; the Windows Admin unlock tile is not lab-run yet. Screenshots of the Windows tile and the Linux console still to take; the existing kiosk screenshots are in the [kiosk guide](KIOSK.md#on-the-device-with-no-network).

<!-- toc:begin -->
**Contents**

- [Two kinds of code](#two-kinds-of-code)
- [Turning it on](#turning-it-on)
- [Using a code for the challenge](#using-a-code-for-the-challenge)
- [Using a break-glass code](#using-a-break-glass-code)
- [Unenrolling with no network](#unenrolling-with-no-network)
- [A wrong date and time](#a-wrong-date-and-time)
- [Rules](#rules)
- [Older agents and upgrading](#older-agents-and-upgrading)
<!-- toc:end -->

## Two kinds of code

| | Code for the challenge | Break-glass code |
| --- | --- | --- |
| Looks like | 8 digits | 20 letters and digits, `ABCDE-FGHJK-MNPQR-STVWX` |
| Made by | The console, from the challenge the device shows | The device, and kept in the credential vault |
| Needs | Someone at the device to read the device ID and the challenge to IT | Only the code: nothing read back |
| Who can make or see it | Permission `device.offline_code` (Owner, Admin, Helpdesk) | Permission `secret.view_breakglass` (Owner, Admin) and a fresh second factor |
| Used | Once per challenge | Once; the device makes a new one at its next contact |

Both work with no network on either side and whatever the device's clock says. Both are written to
the audit log: making or viewing them in the console at once, using them on the device when it next
reaches the server.

## Turning it on

Leaving a kiosk with a code for the challenge works as before with no extra setting: it follows the
kiosk's **Offline exit pauses the kiosk for** (Windows and Linux) or `mdm.kiosk_unlock@1` (Android).

Everything else comes from the setting **Offline codes and break-glass codes**
(`mdm.offline_codes@1`), which you add to a policy for the device's group:

| Field | Default | What it does |
| --- | --- | --- |
| Actions an offline code may carry out | Leave the kiosk | Add **Unenroll the device** to allow an offline unenroll. Resetting the passcode and ending lost mode are Android only |
| Actions with a break-glass code | none | Each listed action gets its own break-glass code. Only actions listed above count |
| After an offline unenroll (Windows and Linux) | Remove the settings | Or keep the hardening, as the **Unenroll** command can ([Windows and Linux guide](WINDOWS-LINUX.md)) |
| Replace a viewed break-glass code after | 24 hours | A code read out to someone stays usable this long unless it is used first |

On Windows, allowing **Unenroll** puts the **Admin unlock** tile on the sign-in screen of every
device in the group, kiosk or not.

## Using a code for the challenge

1. **Open the unlock prompt on the device:**
   - **Windows:** the **Admin unlock** tile on the sign-in screen (Ctrl+Alt+Del, **Sign out** on a
     kiosk first).
   - **Linux:** on a kiosk, **Ctrl+Alt+F6**; on any device, `sudo mydm-agent offline-unlock` in a
     terminal or over a local console.
   - **Android:** tap the left end of the kiosk's top bar seven times within three seconds, or open
     **Offline unlock** from the agent's status screen.
2. **Pick what the code is for** in the list (Windows and Android) or menu (Linux): **Leave kiosk
   mode** or **Unenroll this device**.
3. **Read the device ID and the challenge to IT.** IT opens the device's page, chooses the same
   action under **Offline unlock code**, types the challenge and presses **Get code**.

   ![Offline unlock code on the device's page](images/console-device-offline-code.png)
4. **Type the 8-digit code.** The kiosk pauses, or the device unenrolls
   ([below](#unenrolling-with-no-network)).

```mermaid
sequenceDiagram
  autonumber
  actor P as Person at the device
  participant D as Device (agent)
  actor IT as IT (console)
  participant S as MyDM server
  P->>D: Open the unlock prompt, pick the action
  D-->>P: Device ID and challenge (valid 15 minutes of uptime)
  P->>IT: Read them out
  IT->>S: Get code (permission device.offline_code)
  S->>S: 8 digits from the device's offline secret, audited
  S-->>IT: Code
  IT->>P: Read it back
  P->>D: Type the code
  D->>D: Check it offline: kiosk pauses or device unenrolls<br/>(5 wrong codes lock the prompt)
  D->>S: At the next contact: report the use
  S-->>D: New offline secret
```

The console makes at most **Offline codes per device per hour** codes (setting
`offline_codes.max_per_hour` on the **Settings** page, default 10) for one device and for one admin;
after that it answers "try again later".

## Using a break-glass code

1. **Look up the code:** on the device's page, section **Break-glass codes**, press **Show
   break-glass code** on the action, give a reason and confirm with your second factor. With four-eyes
   approval turned on (`MDM_VAULT_APPROVAL=required`) a second admin approves first. The view is
   audited with your name.
2. **On the device**, open the unlock prompt as above and choose the break-glass entry:
   **Leave kiosk mode (break-glass code)** or **Unenroll this device (break-glass code)** on Windows
   and Linux, or turn on **Use a break-glass code** on Android (it shows only when the chosen action
   has one).
   ![The Android unlock screen with the break-glass choice](images/android-unlock-breakglass.png)

3. **Type the code.** Case, spaces and dashes don't matter; `I` and `L` count as `1` and `O` as `0`.

The code stops working the moment it is used, even before the device can tell the server. At its next
contact the device makes a new one and stores it in the vault; the section then shows the new version
with the reason "used on the device". A code that was viewed but not used is replaced after the grace
period, and one on a device restored from a snapshot or backup is replaced at once.

A break-glass code's life (`mdm-agent/src/kiosk_unlock.rs`):

```mermaid
stateDiagram-v2
  direction LR
  [*] --> escrowed: device makes it, stores it in the vault
  escrowed --> armed: vault confirms the copy
  armed --> viewed: admin views it (reason, second factor)
  armed --> used: typed on the device
  viewed --> used: typed on the device
  viewed --> replaced: grace period over (24 hours by default)
  armed --> replaced: device restored from a snapshot or backup
  used --> replaced: next contact
  replaced --> [*]: a new code takes its place
```

## Unenrolling with no network

A right **Unenroll** code (for the challenge or break-glass) unenrolls the device on the spot:

- **Windows and Linux:** the agent undoes its settings (or keeps the hardening, as the setting says),
  ends temporary admin rights, tries once to tell the server, forgets its enrollment and removes
  itself. When the server hears about it, the device is retired as after an **Unenroll** command; if
  the server is never reached, retire the device in the console yourself.
- **Android:** as before, by wipe or by release (`mdm.kiosk_unlock@1` **Unenroll by**).

## A wrong date and time

Nothing about offline codes reads the device's date and time:

- the challenge's 15 minutes, the lockout after wrong codes and the kiosk pause are counted from
  the time the device has been running;
- a clock set years off, or corrected while a code is in use, changes nothing;
- after a restart a lockout carries on with the time it had left; a kiosk pause carries on with what
  it had left on Windows and Linux (saved every minute) and ends on Android, so a restart never
  makes a pause longer.

The pause's end time shown on the device is worked out from the clock for display only.

## Rules

- A challenge is used once, right or wrong, and lasts 15 minutes. A restart discards it.
- After 5 wrong codes (either kind) the prompt locks for 1 minute, doubling up to an hour.
- After any code is used the device gets a new offline secret at its next contact, so a code read
  out before can't be used again.
- Codes work only on their own device: check that the device ID read to you is the page you're on.
- A code never signs anyone in.

## Older agents and upgrading

- Agents before this release report `mdm.offline_codes@1` as `unsupported` (counted as compliant),
  never get break-glass codes and offer only leaving the kiosk. Codes for the challenge work exactly as
  before with every console and agent.
- **Upgrading:** nothing to do by hand and no database migration. On the first start after the update
  the agent converts a pause or lockout an older agent wrote with clock times into time left (a pause
  at most a day, a lockout at most an hour). See [Upgrading](UPGRADING.md#next-release-not-released-yet).
- **Rolling back:** an older agent ignores the new setting and the break-glass codes; the vault keeps
  the stored codes, which then can't be used.
