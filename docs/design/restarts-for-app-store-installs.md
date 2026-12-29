# Restarts for App Store installs

Request of the owner, 25 Dec 2026: an app installed from the App Store that needs a restart waits for it and goes on after it; optionally everything happens by itself and before the desktop opens, with the progress on screen. Built on `feature/store-restart`; contract §71; guide [App store management](../APP-STORE.md#apps-that-need-a-restart). Tests on real machines: see "Checks" below.

<!-- toc:begin -->
**Contents**

- [What happens](#what-happens)
- [Who restarts](#who-restarts)
- [Before the sign-in (Windows)](#before-the-sign-in-windows)
- [Required apps and updates at every start (Windows)](#required-apps-and-updates-at-every-start-windows)
- [Windows 7, 8 and 8.1](#windows-7-8-and-81)
- [Decisions](#decisions)
- [Checks](#checks)
<!-- toc:end -->

## What happens

Until now a request from the App Store lived until the first attempt. An installer that answered "restart first" left the app as failed, and one that answered "installed, restart needed" showed it as installed while files were still waiting to be replaced.

Now a request is over only when the app is there, or when the agent gave up:

```mermaid
stateDiagram-v2
    [*] --> Requested: Install in the App Store
    Requested --> Installed: installer done, no restart needed
    Requested --> Failed: any other error
    Requested --> Finish: installed, restart needed (3010, 1641, 3011)
    Requested --> Retry: restart first (350, 1604, 3017, 3018)
    Finish --> Checked: the computer starts again
    Retry --> Requested: the computer starts again, at most 3 starts
    Checked --> Installed: the app is there
    Checked --> Requested: the app isn't there
    Retry --> Failed: after 3 starts
    Installed --> [*]
    Failed --> [*]: asked again from the App Store
```

- The request is in `app_requests.json` in the agent's state folder, with the starts of the computer it has been through. The computer's start is named by `Sys::boot_id`: the kernel's boot ID on Linux, a volatile registry key on Windows. That key is gone after a real restart and stays after a shutdown with fast startup, which finishes no installation either.
- Any other error counts as "restart first" when Windows already had a restart pending at that moment.
- On Linux an app waits for the restart when its installation made the system ask for one. Android installs never need a restart.
- The package stays in the cache, so the installation goes on without the server.

## Who restarts

| `restart` | What happens |
| --- | --- |
| no setting, or `ask` | The App Store shows that the app needs a restart, with **Restart now**. With other people signed in it asks once more |
| `automatic` | The computer restarts after a warning (`warning_minutes`). Business hours, activity and the question of [Ask before updates and restarts](progress-and-notifications-on-devices.md) come first, as for every restart MyDM starts |

After the restart the agent finishes the installs. In the automatic mode it then looks whether the system still asks for a restart, waits up to a minute for that to clear, and restarts again, **at most three more times**. After that it stops, and the setting's report on the device's page says so. Some programs set the flag at every start, so a limit is needed. With nobody signed in the further restart comes at once; otherwise with the warning.

## Before the sign-in (Windows)

With `before_sign_in` the agent starts `mydm-tray.exe --startup-install` as SYSTEM on the sign-in desktop, before anyone signs in. Where an account signs in by itself, the view covers that person's desktop instead. It shows two progress bars, the app being installed and all apps, and the number of the restart.

The view must never lock anyone out. It ends by itself when

- the agent says the installation is over,
- `max_minutes` are over (30 by default), whatever the installation does,
- the agent hasn't answered for 60 seconds.

It is shown once per start of the computer and never in a kiosk. It takes no input and starts no other program. The installation goes on in the background when the view ends early.

## Required apps and updates at every start (Windows)

Second request of the owner, 25 Dec 2026: sync at startup and install mandatory updates or apps. With `at_every_start` the agent syncs as soon as it starts. Once the policy is there it looks which required apps (`desktop.applications@1`, `windows.archive_app@1`) and approved Windows updates are missing (`plugins::due`):

- **Nothing missing, or no connection:** nobody notices. The sign-in screen is free while the agent syncs, and for at most a minute it keeps trying while the network comes up.
- **Something missing and nobody signed in:** the view covers the sign-in screen, from the download to the last installation, with the same time limit. Business hours and a busy computer hold nothing then, since nobody works yet. Approvals and install plans still count.
- **Somebody signed in first:** nothing covers their desktop; installs go on in the background under the ordinary rules.

An app or update that isn't there after three starts no longer shows the view (`startup-tried.json`); the ordinary rounds go on trying and report it. Another version counts afresh. With `restart: automatic`, an installation that needs a restart gets it at once, within the same limit of three further restarts.

Windows Update takes its own restart flag away some seconds into a start (seen on Windows 11, 27 Dec 2026). A flag that is there after an installation therefore only counts when it stays for a minute; an app that itself waits for a restart gets it at once.

Windows 8 and later don't start their services anew after a shutdown with fast startup: they wake from hibernation. The agent compares the clocks that count sleep and those that don't (`store_restart::woken`), and treats waking up with nobody signed in as a start.

Drivers, firmware and app store updates nobody asked for install in the same round, but nobody waits for them.

## Windows 7, 8 and 8.1

Third request of the owner, 25 Dec 2026. Everything here works there too: the view is drawn with GDI and needs nothing newer than Windows 7, and the App Store's native window has the restart state and **Restart now**.

## Decisions

- **The state for older App Store windows stays `installing`.** The restart is a field of its own, `StoreApp.restart`, which older clients ignore.
- **One setting for Windows and Linux**, not a part of `mdm.update_schedule@1`: it is about apps people ask for, which the schedule never holds.
- **Linux has no view**: apps finish in the background after the start.
- **Not covered:** optional drivers and firmware in the App Store, which have restart rules of their own.

## Checks

- Unit tests with a made-up system: `agent/mdm-agent/src/store_restart_tests.rs`.
- Lab runs with real restarts, 26 to 28 Dec 2026 (`server/deploy/lab-win-restart-test.py`; its head says what each part does):

| Windows | Passed with the final code | Passed with an earlier build of the branch |
| --- | --- | --- |
| 7 | All parts but the agent ended for good (53 checks) | The agent ended for good |
| 8.1 | Before the sign-in, a flag that never clears, automatic sign-in (20 checks) | Restart now, the time limit, the agent ended, every start |
| 11 | Restart now, automatic sign-in (15 checks) | An installer that wants a restart first, before the sign-in, a flag that never clears, the time limit, the agent ended, every start |

- Not tried on a device: fast startup (the lab VMs made a normal start after such a shutdown, so only unit tests cover it), an installer that wants a restart first on Windows 8.1 since that part was corrected, Windows 10, and a real restart on Linux.
