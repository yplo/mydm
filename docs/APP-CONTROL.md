# Application allow and block lists

> **Built on 2 Dec 2026** (branch `feature/app-control`). Tested in the lab on 2 Dec 2026 on a Windows 11 VM, an Ubuntu 24.04 VM and the Android emulator (training, audit, enforce, approval, undo). AppLocker and Android training from app launches followed the same day (branch `feature/app-control-more`). The design behind it is in [the design, "Application allow and block lists (app control)"](design/application-allow-and-block-lists-app-control.md).

App control decides which programs may run on your Windows, Linux and Android devices.

- An **allow list** lets only the listed apps run. Everything else is blocked.
- A **block list** stops only the listed apps. Everything else runs.

You don't type file hashes or signer names. You pick apps that your devices have already reported, or let MyDM watch what devices run and suggest a list.

<!-- toc:begin -->
**Contents**

- [The safe way to start](#the-safe-way-to-start)
- [Training: let MyDM suggest a list](#training-let-mydm-suggest-a-list)
- [Training one device for a set time](#training-one-device-for-a-set-time)
- [Approving apps](#approving-apps)
  - [Automatic approval](#automatic-approval)
  - [Adding or linking an app by hand](#adding-or-linking-an-app-by-hand)
- [Keeping listed apps up to date](#keeping-listed-apps-up-to-date)
- [Putting a list into a policy](#putting-a-list-into-a-policy)
- [Notifications](#notifications)
- [Exceptions and approval requests](#exceptions-and-approval-requests)
- [What each platform does](#what-each-platform-does)
  - [AppLocker instead of App Control for Business](#applocker-instead-of-app-control-for-business)
- [If something important gets blocked](#if-something-important-gets-blocked)
- [Quiet reporting](#quiet-reporting)
- [Older agents](#older-agents)
- [From the command line](#from-the-command-line)
<!-- toc:end -->

## The safe way to start

Every list goes through three modes. Each step is a normal policy change, so it is signed, audited and can be undone by assigning the previous policy version.

| Mode | What happens on the device | When to use it |
| --- | --- | --- |
| **Train** | Nothing is blocked. The agent records which programs run. | First, for one or two weeks, on a group or on a few reference devices |
| **Audit** | Nothing is blocked. The agent reports what the list *would* block. | After you have a list, to check it before it bites |
| **Enforce** | Programs the list doesn't allow are blocked. | Once audit shows no surprises, on a pilot group first |

```mermaid
stateDiagram-v2
  direction LR
  [*] --> train: policy sets Train
  train --> audit: training duration over, then Audit (default)
  train --> off: training duration over, then Off
  audit --> enforce: new policy version sets Enforce
  enforce --> audit: assign the previous version
  off --> [*]
```

Before you switch a group to enforce, use **Check against training data** on the list. It replays what devices ran in the last days and shows which devices would have had which programs blocked. MyDM warns you if more than 5 % of devices would see a block.

## Training: let MyDM suggest a list

1. Open **Policies**, add the setting **App control** (`desktop.app_control@1` for Windows and Linux, `android.app_control@1` for Android) and set **Mode** to **Train**.
2. Set **Training duration** (default 14 days, at most 90) and what happens afterwards (**Audit** by default, or **Off**). Training always ends by itself, even if you forget it.
3. Assign the policy to a group and wait.
4. Open **App control → Training** and choose **Suggest a list**.

The suggestion groups what ran into the fewest, strongest rules: one rule per signed vendor and product on Windows, one per package on Linux, one per package and signing certificate on Android. Unsigned files that belong to no package get a file-hash rule. Each line shows how many devices ran it, how often, and when it was first and last seen.

Some lines are flagged for a closer look:

- unsigned programs,
- programs that ran from a folder users can write (Downloads, Temp, `/tmp`, home folders),
- programs seen on only one device,
- remote-access tools,
- apps that are on a block list somewhere else.

Tick what to keep and save it as a new allow list, or pick apps from the same view to start a block list.

![A list with its entries and the suggestions from training](images/app-control-list.png)

The **Training** tab lists every training run, for groups and single devices:

![Training runs](images/app-control-training.png)

## Training one device for a set time

Sometimes you want to profile a single PC, for example one reference machine per department, or a device whose user says a tool stopped working.

1. Open the device's page and go to **App control**.
2. Choose **Start training**, pick a duration (1 hour to 30 days, 7 days by default) and add a note if you like.
3. The device page shows **Training until …**. Choose **Stop training** to end it early.

Training on one device runs on top of whatever its policy says. If the policy already enforces a list, enforcement stays on and the device also records what ran and what was blocked. The device stops training on its own when the time is up, even when it is offline.

You need the permission `app_control.train` (Owner, Admin, Policy author and Helpdesk have it).

![The App control section of a device page: training, suspension and the device's recent events](images/app-control-device.png)

## Approving apps

Every app MyDM has seen has a state for each list: **pending**, **approved**, **blocked** or **ignored** (for example a one-off installer you don't want listed).

```mermaid
stateDiagram-v2
  direction LR
  [*] --> pending: first seen (training, inventory, events)
  pending --> approved: by hand, auto-approve rule or approved request
  pending --> blocked: Add to block list
  pending --> ignored: Ignore
  approved --> blocked
  blocked --> approved
  ignored --> approved
```

Decisions are kept as a history (`app_list_decisions`, newest row wins), so any decision can be
changed later. An approval reaches devices with the next published list version.


### Automatic approval

Each list can have **auto-approve rules**, so you only decide the apps nobody has vouched for yet:

| Rule | Approves |
| --- | --- |
| **Catalog** (on by default) | Anything installed from MyDM's own app catalog or a tracked feed package |
| **Publisher** | Anything signed by the publishers you name (your own code-signing certificate, Microsoft, Adobe…), optionally only some products |
| **Linux repositories** | Packages signed by the repository keys you name |
| **Android signer** | Apps signed by the certificates you name, or installed by the agent |
| **Spread** (off by default) | Apps seen on at least N devices for at least D days, signed or packaged, with no warning flags |

Automatic approval never approves an unsigned program, a remote-access tool or anything on a block list; you can still approve those by hand. Each automatic approval is recorded with the rule that made it and shows under the filter **Approved automatically**, so you can review and undo it. By default, approvals are collected into a new list version that you publish when you are ready; you can choose to publish them at once instead.

### Adding or linking an app by hand

You can add an app to a list wherever it appears:

- the training results,
- **App control → Apps seen** (every app your fleet has reported),
- a device's installed apps,
- a blocked or would-block event,
- an exception request,
- the app catalog and tracked feed packages.

Each has **Add to allow list** and **Add to block list**, and you can pick several lists at once or select many apps together (for example, approve every pending app from one publisher).

**Link to an existing entry** attaches another form of the same app to an entry already on the list: the 32-bit and 64-bit builds, the Store and desktop editions, a renamed program file, or a vendor's new signing certificate. One entry then covers them all.

Some apps can never be blocked: the MyDM agent and tray, the Windows components Microsoft ships, the Linux packages needed to boot and sign in, and Android system packages. They are shown read-only in every list, and MyDM refuses a block entry that would match one.

## Keeping listed apps up to date

When you add an app to an allow list, MyDM looks for the same app in your app feeds (Chocolatey, NuGet, winget, apt and rpm repositories, F-Droid, Google Play) the same way it links installed apps to feed packages (see [App store management](APP-STORE.md)). The list shows, per entry, the matching package and feed, the newest approved version, and how many devices run an older one.

- If the match is unsure, choose **Choose another match** or **Link to feed package** yourself. On a server without internet access, type the package ID.
- Choose **Keep updated** to add the app to a policy as an upgrade (installed where an older version is present), or **Offer in the app store** so users can install it.
- New versions then go through the usual quarantine and approval. An approved new version is allowed by the list too, so an update never gets blocked.
- An app with no feed match is marked **Updates need a list change** when its rule is a file hash.

## Putting a list into a policy

Lists live on their own page (**App control → Lists**), so one list can be used by many policies. In the policy editor, the **App control** setting has a list picker instead of a form. A policy can use a fixed list version or always the latest published one.

When a device gets several app control settings from different policies, they are combined: the strictest mode wins, allow lists and block lists are added together, and a block always beats an allow for the same app. The device page shows the combined, effective list.

## Notifications

**For admins.** **App control → Events** lists every block, would-block and watched use, with filters by group, device, app and mode. You can also get:

- alerts in the console,
- webhook events `app_control.blocked`, `app_control.would_block` and `app_control.used`,
- email once the alerting channel exists.

Each alert can be immediate or a digest (hourly or daily), per list and per admin, so a noisy audit run doesn't flood anyone. Mark a list entry **Notify when used** to hear about an allowed app you want to watch, such as a remote-access tool. Repeated events for the same app on one device are collected into one event with a count (every 10 minutes by default).

**For users.** When a program is blocked, because it is on a block list or because it isn't on the allow list, the user is told. In the policy's **User messages** you choose one or more of these (a notification and the tray by default; choose none to turn user messages off):

- **Notification:** a Windows notification, a Linux desktop notification or an Android notification. It names the app, says why it was blocked, shows your message and the helpdesk contact, and offers **Request approval** if exceptions are allowed. If the same app is started again and again, the user gets one notification, not one per try.
- **Dialog box:** a small window that is hard to miss, with the app's name and icon, the reason, your message, the helpdesk contact and two buttons, **Request approval** and **Close**. **Request approval** asks for a reason and how long the app is needed (the choices your policy offers, such as once, 1 day, 7 days or always), sends the request and confirms "Request sent". The answer arrives later as a notification.
- **Blocked apps in the tray:** on Windows and Linux the tray menu gets a **Blocked apps** item, with a count. It lists the last blocked programs on that device with the time and what happened to each request (waiting for IT, allowed until …, not approved); choosing one shows what happened and offers **Request approval**. On Android, **Request approval** is a button on the block notification.

Each person sees only their own blocked programs on a shared computer.

How long training data, events and requests are kept, and when switching to enforce warns, are on the **Settings** page under **App control**.

How long training data, events and requests are kept, and when switching to enforce warns, are on the **Settings** page under **App control**. Users are never told about training or audit mode. Whether events sent to admins name the signed-in user is a policy choice, off by default on personal and work-profile devices.

## Exceptions and approval requests

When a user chooses **Request approval** in the notification, the dialog box or the tray, a request appears under **Requests** (and **App control → Exceptions**) with the app, device, user, reason and how long they need it. It works like requests for temporary admin rights, and blocked USB devices will use the same flow: requests nobody answers expire, the user is told the outcome, and you can let some items be approved automatically. You can:

- allow it on that device for a set time (the device ends the exception on its own, even offline), or
- add the app to a list version for everyone.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> pending: user picks Request approval
  pending --> approved: allow on this device for a time
  pending --> approved: add to an allow list (published now or later)
  pending --> denied: Deny
  pending --> expired: nobody decided in time
  approved --> [*]: device ends a timed exception by itself, even offline
```

A timed exception travels as a signed `app_control_allow` command with its end time
(`mdm-api/src/app_control.rs` `approve_request`).

Approving exceptions needs `app_control.exception` (Owner, Admin, Helpdesk).

**App control → Events** lists what was blocked or would have been blocked, on which device, by which method (`wdac`, `applocker`, `fanotify`, `dpc` for Android, `watch` for the agent's own process watch) and for which user:

![Blocked and would-be-blocked programs from a Windows PC and an Android phone](images/app-control-events.png)

## What each platform does

| | Windows | Linux | Android |
| --- | --- | --- | --- |
| How it blocks | App Control for Business (WDAC), built on the device from Microsoft's templates; or AppLocker when the policy asks for it (**Enforcement → Windows: AppLocker**; every Windows 11 edition, Home and Pro included); where neither can be used (Windows older than 1903) the agent ends blocked programs as they start | fanotify checks every program as it starts, before it runs; blocked packages are also pinned so apt and dnf can't install them | Blocked apps are suspended (the user sees "blocked by your IT admin"), hidden or uninstalled; for an allow list, unlisted apps are hidden and installs from other sources are off |
| Rules can match | Publisher and product, Store package, file hash, protected path | Package and its repository, file hash, protected path | Package name and signing certificate |
| How training sees programs | Every program that starts (the agent's process watch), with its signer, product and version; App Control's or AppLocker's audit events | Every program that starts (fanotify), with its package and repository | Installed apps, once a day; with **usage access** also every time an app is opened (the user turns it on under **Settings → Apps → Special app access → Usage access → MyDM**; without it training sees installed apps only, and the setting's detail says so) |
| Not covered | Store apps are matched by package family only when App Control can find them. Windows records a program in audit mode once until the next restart, so a program that ran during training shows no new would-block event | Scripts are blocked only through the interpreter that runs them; the system's own programs always run | On a personal phone with a work profile, only work apps; personal apps are never reported. Request approval is in the block notification |

### AppLocker instead of App Control for Business

Choose **Enforcement → Windows: AppLocker** in the setting when you want AppLocker, for example because the site already uses it. Windows 11 enforces AppLocker on every edition, Home and Pro included; Windows 10 only on Enterprise and Education. MyDM writes the PC's local AppLocker policy (no Group Policy editor needed), keeps the policy that was there before and puts it back when the setting goes, and turns on the Application Identity service that AppLocker needs. It covers programs, installers, scripts and packaged apps (not DLLs, which would slow every program start). One difference from App Control: **administrators running a program elevated** ("Run as administrator") may always run it, as in Microsoft's default AppLocker rules; their normal, unelevated programs follow the list like everyone else's.

The device page shows which method the device uses, for example "App control: WDAC (enforce)". A device that can't enforce a list reports the setting **unsupported**, not failed.

## If something important gets blocked

- **On one device or a group:** send **Suspend app control** with a duration. The device switches to audit until the time is up.
- **On a device that is offline:** use an offline unlock code with the action **Suspend app control**.
- **Everywhere:** assign the previous policy version, or set the list's mode back to **Audit**.

If someone removes MyDM's App Control policy, unloads its kernel program or removes a package pin, the agent puts it back at the next sync and records it as tampering in the device's change history.

## Quiet reporting

Some programs change all the time: every build a developer makes is a new file, Discord and Teams install each version in a new folder, installers unpack helpers to a temporary folder, and npm, pip or cargo put tools into user folders. Reporting each of them would fill the training data with entries nobody can approve. Under **Quiet reporting** in an app control setting, the agent groups them and reports a group only when:

- it is first seen, and once a day after it has stayed in use for **Report after** days (default 3);
- a file of the group is copied out of its folder (into Program Files, another user's profile, a startup folder);
- it runs elevated or as another account, or is blocked.

Everything else only counts in a daily summary per group kind, and at most **Groups reported per device per day** (default 50) are reported in full. Built-in groups: **Developer builds** (unsigned programs in a project's build output in the user's own profile, grouped per project and file), **Self-updating apps**, **Installer helpers**, **Package-manager tools**, and **Version churn in the inventory** (one inventory change per app and day). Add your own rules for in-house tools or lab instruments; paths start at `{profile}`, `{project}` or a full path, and system folders, Program Files and whole drives are refused.

Quiet reporting never changes what is blocked, with one exception you choose: **Developer builds under an allow list** can be **Allowed** or **Allowed, reported once per project and day**, but only for builds in the user's own project folders, never elevated, never as another account, never at boot, as a service or a scheduled task, and never from Downloads, removable media or network shares.

The **Quiet reporting** tab on the App control page shows, per group kind, how many devices grouped programs, the groups reported and what was only counted, and the reported groups with why each was reported. Suggestions never offer a grouped program (one build's hash would be no use on a list). As a backstop for older agents, the server stores at most `app_control.max_rows_per_device_day` new programs per device and day (Settings page, default 2000) and only counts the rest (shown as **Over the server's daily limit**).

## Older agents

Agents from before app control report the setting **unsupported**, which counts as compliant. The console lists those devices as "not enforced: agent too old" instead of counting them as failing. They also don't take part in training, and the suggestion says which devices didn't contribute.

## From the command line

`mydmctl` (see [Admin command line](ADMIN-CLI.md)) has these commands, among others:

```sh
mydmctl app-lists list
mydmctl app-lists add-from-inventory <list> --app <app key>
mydmctl app-control suggest <list> --days 14
mydmctl app-control replay <list> --days 14
mydmctl app-control train <device> --for 7d
mydmctl app-control train <device> --stop
```
