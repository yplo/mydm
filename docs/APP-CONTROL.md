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
  - [Apps from the catalog](#apps-from-the-catalog)
  - [Seeing which files are approved](#seeing-which-files-are-approved)
  - [App updates learned from devices](#app-updates-learned-from-devices)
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

![The suggestions from training on a list's page](images/console-app-control-list.png)

The **Training** page lists every training run, for groups and single devices:

![Training runs](images/console-app-control-training.png)

## Training one device for a set time

Sometimes you want to profile a single PC, for example one reference machine per department, or a device whose user says a tool stopped working.

1. Open the device's page and go to **App control**.
2. Choose **Start training**, pick a duration (1 hour to 30 days, 7 days by default) and add a note if you like.
3. The device page shows **Training until …**. Choose **Stop training** to end it early.

Training on one device runs on top of whatever its policy says. If the policy already enforces a list, enforcement stays on and the device also records what ran and what was blocked. The device stops training on its own when the time is up, even when it is offline.

You need the permission `app_control.train` (Owner, Admin, Policy author and Helpdesk have it).

![The App control section of a device page: training, suspension and the device's recent events](images/console-app-control-device.png)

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
| **Catalog** (on by default) | Every app in MyDM's catalog, as MyDM installs it ([Apps from the catalog](#apps-from-the-catalog)), and programs devices report under a catalog app's name unless they came from somewhere else |
| **Publisher** | Anything signed by the publishers you name (your own code-signing certificate, Microsoft, Adobe…), optionally only some products |
| **Linux repositories** | Packages signed by the repository keys you name |
| **Android signer** | Apps signed by the certificates you name, or installed by the agent |
| **Spread** (off by default) | Apps seen on at least N devices for at least D days, signed or packaged, with no warning flags |
| **Learned from install traces** (off by default; Windows and Linux) | New versions of catalog apps already approved on the list, once enough devices report the same programs ([App updates](#app-updates-learned-from-devices)) |

Automatic approval never approves an unsigned program, a remote-access tool or anything on a block list; you can still approve those by hand. Each automatic approval is recorded with the rule that made it and shows under the filter **Approved automatically**, so you can review and undo it. By default, approvals are collected into a new list version that you publish when you are ready; you can choose to publish them at once instead.

### Apps from the catalog

When you add an app to the catalog (from a feed, a template, Google Play or an uploaded APK), every allow list with the **App catalog** rule approves it. You don't add an entry yourself. The approval follows the app from its feed to the device:

- **Windows and Linux:** only the copy MyDM installed is approved. Another program with the same name, or the same app installed by hand, is not.
- **Android:** the app with the signer of its approved versions. A Google Play app is approved as long as Google Play installed it.

The app's page (**Apps → Catalog**, open the app) shows the chain under **App control**: its feed, the devices MyDM installed it on, and the lists that approve it. The device's **Software** list says **Installed by** MyDM, with a link to the app.

![The App control part of an app's page: its feed, the devices MyDM installed it on and the lists that approve it](images/console-app-control-app.png)

**From policy to program.** Below it, the app's page shows its way onto the devices: the feed version and who approved it, the policy version that installed it, the installer with its SHA-256, the install and the programs it wrote. An app that updates itself, such as a browser, keeps that way: **Updated outside MyDM** lists each update since, with its versions, when the device saw it, and whether the same publisher signed it. Devices that got the app the same way share one entry, with their number; the largest comes first, and the others say in what they differ, such as another policy version or a program with another hash. **Show devices** lists an entry's devices with their install dates and a search. A device's page has the same for all its apps under **Where apps came from**, with a search by app, program or hash. A device with an older agent shows only the app and its version.

**Usual origin.** The app's page also says where the app comes from on most devices: how it was installed, its source, who signed it and what its install changed. Below that it lists the installs that differ, for example a copy somebody downloaded from another site with another signature; one that also changed a sensitive place in an unusual way, such as adding a service, comes first. Something is usual when at least 80 % of the devices that report it agree (**Settings → App control → Usual when shared by**) and at least three devices report the app. A device whose agent doesn't report a value never differs in it. The list is for information: nothing is blocked and no one is notified. An app that MyDM installed and that updated itself since still counts as coming from MyDM. On the command line: `mydmctl apps usual-origin <app>`.

![Notepad++ from the winget feed through its policy and installer to its programs](images/console-app-origins.png)

**When devices get it.** If you may publish app lists and policies, adding the app publishes the list and the policies that use it. If you may not, or the list has other unpublished changes, the app's page says *Approved, not published yet*: publish the list, then the policies. Apps from F-Droid are approved within 15 minutes after their first version is approved, and those wait to be published too.

**Remove an approval** on the app's page or in the list. It stays removed until you choose **Approve again**. To approve apps only by hand, remove the **App catalog** rule from the list. On the command line: `mydmctl apps allow <app>` and `mydmctl apps unallow <app>`.

**Name in catalog, installed elsewhere** on a suggestion means a program has a catalog app's name but MyDM didn't install it. It waits for your decision. Agents from before this release don't report how an app was installed, so their programs are still approved by name.

### Seeing which files are approved

**Apps → App control → Approved files** lists, for each app of a list, the file paths your devices report with version and SHA-256, and what approves each file:

| Shown as | What devices check |
| --- | --- |
| File hash | The file has exactly this SHA-256: it was there right after MyDM installed the app, or the list has an entry for it |
| In the app's folder | The program lies in the app's own folder under Program Files, where only administrators can write (Windows; older agents, and folders too large to check file by file) |
| Unchanged file of the package | The file belongs to the installed package and matches its checksum (Linux) |
| Another entry | A signer, path or package entry of the list matches |
| Folder or hash | MyDM installed the app, but the device's agent is too old to say which of the two |
| Not approved | No entry covers this file. Devices block it where the list is enforced, and only record it in audit mode |

A file name alone never approves anything. Tick **Only files not approved** to see just the deviations.

![Approved files on a list: the programs of 7-Zip, each with its version and hash](images/console-app-control-files.png)

The app's own page (**Apps → Catalog**, then the app) shows the same files as one tree, merged from all devices, under **Files on all devices**, with every version found at each path and how many devices have it:

![The merged file tree of Notepad++ on its page](images/console-app-files.png)

**Files added or changed after the install** (Windows) are not covered by the app's approval. Devices block them where the list is enforced, and they appear here marked **Added or changed after the install**, usually within about an hour: the agent looks through the folders every hour and reports a new file at once. Click **Approve** to add the file's hash to the list, then publish the list and the policies that use it. **Refuse** keeps it blocked and ends the warning. With the rule **Learned from install traces** (next section), MyDM approves a file itself once enough devices have had it for long enough.

**Ending the block after a quarantine.** When you add the rule **Learned from install traces**, tick **Also approve after a quarantine, when malware scans find nothing** and set the days. MyDM then approves a file, even one that a single device has, once the days have passed and a malware scan after that is clean. The device scans with Microsoft Defender; with a VirusTotal key (Settings → malware scan) MyDM also looks up the file's hash. The file never leaves the device. One warning keeps the file blocked until you decide. So do a file nothing could scan, Defender signatures older than 3 days, and a version from another publisher or source. Devices allow the file after the list and its policies are published, which MyDM does itself only with **Update policies by itself**.

**Training on test devices.** Choose a **Training group** in the same rule to have MyDM install every tracked app on the list that has an approved version on the devices of that group, by itself, and learn the files that come with it. One install is enough, without waiting for the number of devices or days. Newer approved versions follow. Use clean test devices or virtual machines, not devices people work on: the group gets all the apps of the list. MyDM keeps the policy **Training: <list>** for this; to stop, remove the rule, and the policy leaves the group. Files that appear or change after the install aren't learned this way.

An app that updates itself, or downloads plugins into its own folder, therefore stops working after the change until the new files are approved. Turn such an app's own updater off and update it through MyDM, use the learning rule, or exclude it as follows. Try it in audit mode first.

**Excluding apps that update themselves,** such as browsers. Add the automatic rule **Apps that update themselves** to the allow list and tick the apps, or **Every app on this list**. MyDM reads from its own installs who signed the app's programs and which product they belong to, and adds entries for them, usually within a few hours of the first install. Check the entries, then publish the list and the policies that use it. New versions signed the same way then run at once, also when the app downloaded them itself. MyDM no longer puts the policy's older version back over such an update. The new versions skip the quarantine and the malware check, so choose only apps you trust to do that. Some updaters, such as Firefox's, also unpack small libraries that name no product or aren't signed. MyDM allows exactly the ones the app's approved installer unpacked while MyDM installed it under an audited or enforced list. If an updater brings other ones, they are blocked and listed under **App control → Events**, and the app's entry in Windows can be left incomplete. An app signed by someone else than before stays blocked, and a block list still wins. An unsigned app can't be excluded. For an app MyDM didn't install, such as a browser that came with Windows, approve its publisher under **Suggestions** first and use **Every app on this list**. To end it, remove the rule and publish again.

### App updates learned from devices

The **App catalog** rule approves the copy MyDM installed. Many apps then update themselves, and the new programs are no longer that copy. Add the rule **Learned from install traces** to an allow list, and MyDM learns these updates from your devices.

1. Open the list under **Apps → App control** and, under automatic approval, choose **Learned from install traces**.
2. Under **Approve when reached**, choose how many devices must have the same programs: **A number of devices** (5), or **A percentage of all devices on the platform** (10). Then set what percentage of the devices with that version must agree (80), and how many days must pass since the first report (3).
3. Tick **Update policies by itself** if learned versions should reach devices without you. You need the right to publish and assign policies for this. Leave it off to publish the list and its policies yourself.

**Versions learned from install traces** on the list's page shows each version, how many devices have it and which programs it has:

![Versions learned from install traces: one on the list, one that needs a decision because the signer changed, and others still learning](images/console-app-control-learned.png)

| State | What it means |
| --- | --- |
| learning | Too few devices, too little agreement or too few days so far |
| needs your decision | Enough devices have it, but something is unusual; the reason is below the state. **Approve** or **Refuse** it |
| on the list | Approved on the list; not in every policy yet |
| in policies | Every assigned policy that uses the list has it |
| replaced by newer versions | Two newer versions were learned and no device has this one any more, so its entry was removed |
| refused | You refused it or removed its entry. MyDM doesn't add it again unless you choose **Approve** |

**What is never learned by itself:** a version signed by someone else than before, or from another source; an unsigned program MyDM didn't install; a remote-access tool; anything on a block list; and any app that isn't an approved catalog app on this list.

**When a version waits.** MyDM publishes only its own additions. If the list has other unpublished changes, or a policy has a draft, the page says so. Publish them and the learned versions go along. Groups on an older version of a policy stay on it.

**Number or percentage.** The percentage counts every enrolled Windows (or Linux) device that isn't retired, also those without the app and those with an older agent. It is rounded up, is never fewer than 2 devices, and follows your fleet as it grows. An app that fewer devices have than the percentage asks for is never learned, so use a number for apps only some people have. To change the rule, remove it and add it again; what was learned stays.

**Choosing the numbers.** MyDM trusts what devices report once enough of them agree. With few devices, use a higher number of devices or keep **Update policies by itself** off. Devices with an older agent report no install traces and don't count. An agent reports which programs an app has at its inventory round, every 6 hours.

**To undo,** choose **Refuse** (or remove the entry) and publish the list and its policies, or assign the earlier policy version. Removing the rule stops the learning and leaves the entries. On the command line: `mydmctl app-lists learn`, `learnt` and `learnt-decide`.

A Windows or Linux package you upload straight into a policy is not in the catalog, so it is not approved by itself: give it an entry.

On Windows, approval covers the app's own folder below Program Files. For programs installed anywhere else, the agent records what the installer wrote and allows exactly those files. An app installed elsewhere that updates itself needs a publisher or path entry, because its new files are not the ones MyDM installed. While a list is enforced or audited, installers MyDM starts unpack their helper programs into a folder of the agent's own, which only administrators can write and the list always allows; it is removed after the install. An MSI whose own steps run unsigned programs from Windows' temporary folder can still be stopped: try such an app on a device in audit mode first.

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
- Once entries are linked to tracked apps whose catalog entry has a category, a **Category** list above the entries filters them by it; entries without one are under **Other** (`GET /api/v1/app-lists/{id}` gives each entry's `category`).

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

![Blocked and would-be-blocked programs from two Windows PCs](images/console-app-control-events.png)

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

**Apps → App control → Quiet reporting** shows, per group kind, how many devices grouped programs, the groups reported and what was only counted, and the reported groups with why each was reported. Suggestions never offer a grouped program (one build's hash would be no use on a list). As a backstop for older agents, the server stores at most `app_control.max_rows_per_device_day` new programs per device and day (Settings page, default 2000) and only counts the rest (shown as **Over the server's daily limit**).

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
