# App provenance tracing

Design of app provenance tracing (spec approved by the owner 3 Dec 2026, every decision as recommended; not built yet). Moved here from the branch's `PLAN.md` section when it merged on 6 Dec 2026, since `PLAN.md` no longer holds designs.


**Asked for by the owner** (3 Dec 2026): trace where each installed app came from, where feasible, and alert when an app's provenance differs significantly from what is normal for it **and** it touches sensitive areas of the device. **Status: spec approved by the owner 3 Dec 2026 ("Approve all": every decision below as recommended); not started: branch `feature/app-provenance` holds this spec only, no code (checked 6 Dec 2026). Install-origin trust in app control (below) comes first.** Security path (a new inventory section that names users and download addresses, and alerts): the owner reviews the spec and the code.

## Step 1: install-origin trust in app control (before the tracing)

Built with one departure (no Windows managed installer): see [As built](#as-built-catalog-apps-approved-when-they-are-added).

**Asked for by the owner** (6 Dec 2026, "Add to plan"), ahead of the full tracing below. A check of main on 6 Dec 2026 found that app control trusts apps by signer, package and repository, but not by **who installed them**:
- the **Catalog** auto-approve rule (on by default for allow lists) approves an app when its product or package *name* is in the catalog (`in_catalog` in `server/services/mdm-api/src/app_control.rs`), so an app with the same name installed from anywhere else is approved too;
- `docs/APP-CONTROL.md` and the app control design say the **Android signer** rule also approves apps "installed by the agent", but `AutoRule::AndroidSigner` only compares signing certificates and the Android agent never reads an app's install source (doc/code gap: fix the code, or the docs until it is fixed);
- Windows has no managed installer, so App Control for Business cannot tell apps the MDM installed from apps a user installed.

What step 1 adds:
1. **Windows: the agent as a WDAC managed installer.** The agent's install path (and the store's install helper it starts) is a managed installer: AppLocker's `ManagedInstaller` rule collection naming the agent's signed binaries, written into the local AppLocker policy with the same keep-and-restore code as `applocker.rs`, plus option `Enabled:Managed Installer` in the App Control policy the agent builds. Files written by an install the agent runs get the managed-installer origin claim, so an enforced allow list lets them run without a per-app rule, and the agent's self-update keeps working. Off by default per list (`trust_managed_installer`, default on for new allow lists once lab-tested); needs Windows 10 1703+ and the Application Identity service. The process watch and the Code Integrity events report the origin claim (`origin: managed_installer`) so the console can show it. ISG (`Enabled:Intelligent Security Graph Authorization`) stays an optional, off-by-default list option, documented with its cloud lookup.
2. **Real install-source checks behind the Catalog rule.** The agent reports, per installed app, whether the MDM installed it: Windows from the agent's own install record and the managed-installer claim; Linux from the agent's install record plus the package's repository (a catalog package from a configured repository counts, a hand-installed `.deb`/`.rpm` of the same name does not); Android from `PackageManager.getInstallSourceInfo()` (the installing package is the agent, or Play when the catalog app is a Play app). The Catalog rule then approves only when the name matches **and** the install source is the MDM (or the catalog's feed or store); a name match with another source stays **pending** with the flag *Name in catalog, installed elsewhere*. Devices whose agent doesn't report a source keep today's name-only behaviour, shown as such on the rule.
3. **Android "installed by the agent".** `AutoRule::AndroidSigner` gains `installed_by_agent` (true where the docs already promise it), fed by the install source from item 2.

Older agents: they send no install source, so the Catalog rule falls back to the name match for their devices (no change for existing installs); older servers ignore the new inventory field. Upgrade note for admins in the release notes and `docs/APP-CONTROL.md`. Tests: core rule matching with and without a source; agent parsing of the AppLocker managed-installer XML and the WDAC option; Android install source (Robolectric/emulator). Lab: Windows 11 VM with an enforced allow list (an app installed by the agent runs with no rule; the same installer run by a user is blocked), Ubuntu VM (a catalog package from the repository is approved, the same package as a local `.deb` is pending), Android emulator (an app installed by the agent vs by `adb install`).

The full provenance tracing below then builds on these install records instead of collecting them again.

### As built: catalog apps approved when they are added

**Status:** on `main` since 7 Dec 2026; security review approved by the owner 7 Dec 2026. The owner asked for it on 6 Dec 2026: adding an app to the catalog sets app control up for it, and the approval "tracks from feed to install to app list".

```mermaid
flowchart LR
  F[Feed or upload] --> C[App in the catalog]
  C --> E[Allow entry for the app]
  C --> I[Installed by the agent]
  I --> R[Record on the device]
  R --> L[Device app list]
  R --> D{Program starts}
  E --> D
  D -->|same catalog app| A[Runs]
  D -->|only the same name| P[Not approved by this entry]
```

**The entry.** Every allow list with the **Catalog** rule holds an entry per catalog app of its platform that MyDM can install (`mdm-api/src/app_approve.rs`, `reconcile`):

| Platform | Rule | What proves it on the device |
| --- | --- | --- |
| Linux | `origin` with the catalog app's ID | The program belongs, unchanged, to the package and version the agent installed for that app |
| Windows | `origin` with the catalog app's ID | The program is in the folder that app was installed to (a folder of its own below Program Files), or is the app's package in the agent's cache |
| Android, own packages | Package and signing certificate of the uploaded or approved versions | Android checks the signer; it also refuses an update from another one |
| Android, Google Play | `origin` with `channel: store` and the package | Google Play started the install (Android 11 and later; before that, the installer name) |

`origin` entries only allow. An app known only from devices has no entry, since MyDM can't install it. Nothing is done where no allow list exists: nothing is restricted there.

**When.** At once when an app is added (feed, import, template, store request, Play, APK upload) or a list gets the Catalog rule, and every 15 minutes: an F-Droid app's certificate is known only once a version is approved.

**Who may move devices.** An approval reaches devices only when the list is published and the policies using it get a new version. Adding an app does that only if the person adding it could do it by hand (`app_control.manage`, `policy.publish`, `group.assign`, no device-group scope) **and** the list holds no other unpublished change. Otherwise the entry waits in the list's draft. The 15-minute round never moves a policy; it publishes the list only where the list publishes by itself.

**Removing.** Removing the approval (app's page, list editor, `mydmctl apps unallow`) is remembered per list as the decision `ignored` under `app:<id>`, so no round and no name match brings it back. **Approve again** undoes it. A blocked app is never approved by itself.

**The Catalog rule by name** still approves what devices report under a catalog app's name, with two changes: never when a device reports a copy that came from somewhere else (flag *name in catalog, installed elsewhere*, stays pending), and not when every copy came from MyDM (the `origin` entry covers it). Programs of devices that report no origin are judged by name as before.

**The agent's record** (`agent/mdm-agent/src/app_origin.rs`, `app-origins.json` in the state folder): written when the agent's own installer succeeded, upgrades included; it holds for that version only and is dropped when another version or none is installed. Where it came from is asked at each start of a program, never kept with the cached identity.

**What is not built, and why:**
- **The Windows managed installer (item 1 above).** It trusts every file written by anything the agent installs, for as long as the file exists, so one app's approval couldn't be removed. The folder rule above is per app. The cost: an installer's helper programs need a place they may run from ([below](#installers-under-an-enforced-list)), and an app outside Program Files depends on its [install trace](#install-trace).
- A Linux package from a repository the device has configured counts as `repository`, not as MyDM's: it is judged by name and repository as before. An `.rpm` with any signature counts as `repository` too, because rpm doesn't keep where a file came from.

**Lab runs** (7 Dec 2026): Ubuntu 24.04 12/12 (`server/deploy/lab-linux-origin-test.py`), Windows 11 10/10 with an enforced App Control policy (`lab-win-origin-test.py`), API 35 emulator 18/18 (`android/scripts/appctl-emulator-test.sh`). On Ubuntu a new program was refused once, in the seconds between its install and the end of the agent's round.

**Limits.** On Windows an administrator can put a program into an approved app's folder; standard users can't write there. Before Android 11 the installer name can be chosen by someone with adb.



### Install trace

**Status:** on `main` since 7 Dec 2026; security review approved by the owner 7 Dec 2026. Asked for by the owner on 7 Dec 2026: "Build the tracing part and use that for app control in addition to scanning registry". Security path: traced programs of an approved app are allowed.

The registry names an app's folder, and only a folder of its own below Program Files can be trusted as a whole. The trace names the programs themselves, so it also covers apps elsewhere. Linux needs none: the package database lists a package's files with checksums.

```mermaid
flowchart TD
  S[Agent starts an MSI or EXE installer] --> T[Windows reports who writes which file]
  T --> Q{Events complete, and Windows Installer worked only for us?}
  Q -->|no| N[No trace, the registry folder is used alone]
  Q -->|yes| F[Programs made by the installer and nobody else]
  F --> H[Path, SHA-256 and Authenticode hashes kept per app]
  H --> W{In the app's own folder?}
  W -->|yes| P[Folder rule]
  W -->|no| R[Hash rule]
```

**How** (`agent/mdm-agent/src/install_trace.rs`). While an installer runs, the agent reads Windows' own event tracing (the kernel's process and file providers). The installer and everything it starts count, and for an MSI the Windows Installer service too. Only programs made during the install count, not ones that existed before. A file that any other process wrote, renamed or linked meanwhile is left out.

**Where a standard user could slip something in:** anyone can ask the Windows Installer service to install something for themselves at the same moment. Its log names the client of each install, so a client that isn't ours means no trace.

**When there is no trace:** Windows lost events, an event couldn't be read, or there were more than 4,000 programs. The install itself never depends on the trace.

**What is kept:** `app-traces.json` in the agent's state folder, per catalog app, for that package and version only. It goes when another version or none is installed. Nothing is sent to the server.

**In app control.** A program is the app's when its path and SHA-256 are in the trace. App Control for Business gets a hash rule per traced program outside the app's folder (programs and libraries), by SHA-1 and SHA-256 as Microsoft's own tool writes them (Windows 11 25H2 refused an unsigned program whose SHA-256 alone was allowed); AppLocker gets one per `.exe` and `.com`. Removing the app's approval removes them.

**Limits.** An app that updates itself outside MyDM has new programs with other hashes, which the trace doesn't cover. Files unpacked at the first start, not at install, aren't in it either. A hash rule allows the same file anywhere on the device.

### Installers under an enforced list

Found on the Windows 11 VM (8 Dec 2026): Firefox's EXE installer, approved and added while the list was already enforced, was refused twice. Its package had no rule yet, because the policy was built at the end of the round; and the `setup.exe` it unpacks to the temporary folder has none at all.

- *The package and what it has just written.* Right before an installer starts, `app_control::installing` puts the package into the policy. Installers also start programs they have just written (Firefox's registers its update service), whose hashes nobody knows yet. So until the round ends the policy allows what carries the package's own signer and product, in any version (the numeric version of Firefox's service installer is 1.0.0.0), and what lies in the app's folders where they are known. The policy built at the end of the round has only the lasting rules again. An unsigned installer's freshly written programs stay blocked until then.
- *What it unpacks.* While a list is enforced or audited, `install_trace::run` gives the installer `<the agent's folder>\unpack` as `TEMP`. Below Program Files only administrators can write, and the agent's folder is always allowed, so no rule is added and nothing in a folder people can write becomes runnable. The folder is removed after the install and never part of a trace.
- *Limit.* An MSI's custom actions run in the Windows Installer service with its own temporary folder; unsigned ones can still be refused.

**Lab run of the install trace** (7 Dec 2026): Windows 11 14/14 with an enforced App Control policy (`server/deploy/lab-win-origin-test.py`): the trace named exactly the two programs the MSI wrote, Windows computed the same hash, the one outside Program Files ran, a changed copy was refused. AppLocker's hash rules are covered by unit tests only, and an EXE installer by the test that traces a script (`cargo test -p mdm-agent --lib a_real_session -- --ignored`, as administrator).

### The chain in the console

**Status:** on `main` since 7 Dec 2026 (owner, 7 Dec 2026: "show the provenance trace from app policy to the installer to the exe in the admin ui"; the owner asked for the merge on 7 Dec 2026: "merge updated trace and display"). Windows 11 lab run 18/18 with the real Notepad++, WinMerge and 7-Zip packages from winget (7 Dec 2026, `server/deploy/lab-win-traces-test.py`); the Linux and Android collectors have unit tests but no lab run yet.

```mermaid
flowchart LR
  F[Feed version and who approved it] --> A[Catalog app] --> P[Policy version] --> I[Installer, SHA-256] --> D[Install on the device] --> U[Updates outside MyDM] --> E[Programs, SHA-256]
```

The app's page shows it for all its devices (**From policy to program**, see [One entry per path](#one-entry-per-path)), the device's page per app (**Where apps came from**, apps MyDM didn't install included). The device reports its end in the optional inventory section `app_provenance` (`mdm_core::provenance::Trace`, agent `provenance.rs`): the policy version that brought the package, its hash and up to 20 programs (Windows: from the install trace, else the program the app's entry names; Linux: the package's commands; Android: the app's package file, whose hash is the installer's). The server adds the feed, app, policy and package it holds itself (`mdm-api/src/provenance.rs`, `GET /api/v1/apps/{id}/provenance`, `GET /api/v1/devices/{id}/app-provenance`, `device.view`). What a device names is only looked up in its own tenant. Account names need `user.view`, and the section is left out of the general inventory answer and of the change history.

#### One entry per path

*Built 29 Dec 2026, branch `feature/app-paths`; owner: "try to show consolidated entry where possible, else if there are 1000 entries then list will be long".* `mdm-api/src/app_paths.rs`: `GET /api/v1/apps/{id}/provenance/paths` groups the devices in the database, the largest entry first, and `…/paths/{key}/devices` pages and searches the devices of one. The older `/provenance`, one entry per device, stays for API clients.

- **What makes a path:** installer hash, policy and its version, installed version, the version MyDM installed when something else updated the app since, whether another signer was among those updates, and the programs with their hashes. Feed, catalog app and package follow from these. The key is a hash of them, so an entry keeps its address while devices come and go.
- **What doesn't:** times and accounts; the updates in between, since devices see different ones; and what only some agents report (signer, installer file), or every agent version would have its own entry. The account folder in a program's path (`C:\Users\<name>`, `/home/<name>`) counts as one folder and is shown as `*`.
- **Differences** are named against the largest entry that has every step. Another version explains another installer and other programs, so those are named only where the versions are the same. What isn't known is `missing`, never a difference.
- **Older agents** that report no trace share an entry per version, which says so.
- The queries run with PostgreSQL's JIT off: it can't estimate how few rows come out of the reports, and compiling took longer than the query. 1,000 devices with 80 apps each take about half a second.

On Android (core `Provenance`, `backend/AppProvenance`) the channel comes from the package that started the install, the signer is the certificate's SHA-256, and `touched` lists the dangerous permissions, special access (usage access, installing apps, VPN, drawing over other apps) and roles (accessibility, notification access, device admin, default SMS and phone app) the app gained since its install, also when they were granted later. A work profile shows only its own apps.

**Updates outside MyDM** (owner, 8 Dec 2026: "Add Provenance tracking for self update apps too"; branch `feature/train-installs`). When an app that MyDM installed moves to another version by itself, the agent keeps the way it came: `first` names the catalog app, version, time, installer hash and policy version of MyDM's install, and `updates` lists up to 20 changes since (from, to, when the agent saw it, the signers of the new programs, and whether they are the signers known before). The server shows feed, policy and installer from `first`, then the updates, then the programs on the device now. An unknown signer is left out, never shown as the same. `channel` stays what the device can see (`user_installer`), because learning and app control decide by it; `first` is for showing only and approves nothing. Installing the app through MyDM again starts a new chain. Older agents send neither field.

Devices with an older agent show the app, the device and the version; the other steps say "Not reported by this device's agent".

**Learnt traces in policy** (owner, 7 Dec 2026: "allow updated traces to be automatically updated to policy after sufficient training"; merged 8 Dec 2026, migration `20261207001200`; security path: MyDM signs policy versions that allow more programs, approved as an option that is off by default, owner, 7 Dec 2026: "Allow auto approval as option, default off"). An allow list for Windows or Linux can have one more automatic rule, **Learned from install traces** (`trace`), off until an admin adds it. Code: `mdm-api/src/trace_learning.rs`, table `app_list_learnt` (`mdm_db::trace_learning`). It follows the updates of the catalog apps already approved on the list, and of no other app:

1. *Training.* Every 15 minutes the server counts, per app and version, the devices that report each program hash in `app_provenance`. A trace belongs to a catalog app when it names the app, or has the app key (the installed name or package) that MyDM's own installs of that one app have. A program is agreed when enough devices report it: at least `min_devices` (default 5, from 2) or, when the rule has `platform_percent` (1 to 100), that share of all devices of the list's platform that aren't retired, rounded up and never fewer than 2 (owner, 7 Dec 2026: "Make auto approval either fixed number or X percent of all platform users, either configurable"; counted anew every round). They must also be `min_percent` (default 80, from 51) of the devices with that version. The version is ready when it has agreed programs and each was first reported at least `min_days` (default 3, from 1) ago. A device that reports no hashes doesn't count either way.
2. *Checks.* Signer, channel and download source must be usual for the app: those of the versions learnt before, or, for the first one, of the version MyDM itself delivered (its package is an approved or uploaded one) to enough devices. An app's own updater leaves only a new version and the publisher's signature, so the agent reports it as `user_installer`; that is accepted when the usual publisher signed the program. Otherwise the version is *held* with its reasons: `signer_changed`, `signer_unknown`, `unsigned` (and not delivered by MyDM), `nothing_to_compare`, `source_changed`, `remote_access` or `blocked`.
3. *Entries.* A learnt version is one allow entry (source `auto:trace`) with the hashes of its agreed programs, which names the app. The two newest learnt versions always stay; an older one goes once no device reports it any more, so a device that updates late isn't blocked. An entry an admin removes makes its version `refused`, and it isn't learnt again. Entries made by hand are never touched. Removing the app's approval also removes what was learnt for it; removing the rule leaves the entries and stops learning.
4. *Policy.* With **Update policies by itself** (off by default; only an unscoped admin with `app_control.manage`, `policy.publish` and `group.assign` can turn it on) the server publishes the list and signs the next version of the policies that use it, for the groups on the policy's newest version. It does so only when the difference is nothing but its own entries (`Own::only`): a change made by hand on the list, or a list version nobody has put into the policy, is never carried along. A policy with a draft waits. In a policy only the app control entries are filled in again. The server tries again every round until no assigned policy is behind. Without the switch the entries wait in the list's draft (a list set to publish by itself gets a new version), and automatic catalog approvals then wait there with them.

The states below are those of `app_list_learnt.state`, moved by `round`, `publish` and `decide` in `trace_learning.rs`:

```mermaid
stateDiagram-v2
  [*] --> training: a device reports a new version
  training --> learnt: enough devices, agreement and days
  training --> held: signer or source changed, or a warning
  held --> training: devices no longer agree
  held --> learnt: an admin approves, or the reason is gone
  held --> refused: an admin refuses
  training --> refused: an admin refuses
  refused --> learnt: an admin approves
  learnt --> in_policy: list and policies updated
  learnt --> refused: entry removed or refused
  in_policy --> refused: entry removed or refused
  learnt --> replaced: two newer ones, and on no device
  in_policy --> replaced: two newer ones, and on no device
```

A version in training or held that no device reports for 90 days is forgotten.

*Trust.* The rule trusts what devices report once enough of them agree, including that MyDM delivered a package. Whoever controls the needed number of enrolled devices and makes up most of the devices with that version can teach a program, but only as a version of an app approved on the list, and only with the usual publisher's name in their reports. Higher numbers make that harder. Without the switch, an admin sees every learnt version before devices do.

*Audit.* `app_list.trace_learn` (versions learnt, held and dropped, with devices and reasons), `app_list.trace_publish` (list version and policies) by `system:trace-learning`, and `app_list.trace_decide` by the admin. To undo: refuse the version and publish, or assign the earlier policy version.

Older agents send no traces, so they never teach anything, and they read the entries as ordinary hash rules. Android stays with its signing certificates, which survive updates.

### Usual origin

*Built 23 Dec 2026, a first part of "Typical traces" below: compared on the server when somebody looks, nothing sent to devices and nobody alerted.* The app's page shows what most installs of a catalog app share (channel, source, signers, what started the installer, sensitive changes) and the installs that differ. `GET /api/v1/apps/{id}/usual-origin` (`device.view`, only the caller's device groups) reads the `app_provenance` reports of the devices that have the app, also installs MyDM didn't make where the installed app is linked to the catalog app, at most the newest 2,000. It counts them with `mdm_core::provenance::Sample`, takes as usual what at least `provenance.agreement_percent` (default 80) of the devices reporting that kind of value share, and compares each install with `compare`, the rule the agents will use.

- Fewer than three installs: nothing is usual and nothing differs.
- An install that differs in its origin **and** in a sensitive change (`Verdict::Alert`) is marked and comes first. It is a mark in the list, not an alert.
- An app MyDM installed that updated itself since counts as coming from MyDM (`Trace::as_installed`), with today's signer. Otherwise every self-updating browser would differ.
- A device without traces is in no number. A field a device doesn't report is no difference.
- Nothing is stored: no migration, no history.
- What the catalog expects (the approved package's signer and source) isn't compared yet, so a fleet that mostly has a copy from elsewhere shows that copy as usual.

### Approved files

Branch `feature/allowed-files` (owner, 7 Dec 2026: "Provenance should show the merged tree of file paths, versions, etc. App control should show a list of file paths tied to the app." and "These two data should be in sync. There should also be warnings for deviations"). One set of data, two views, so they can't differ (`mdm-api/src/allowed_files.rs`, `merged` and `Covers`):

- The app's page, **Files on all devices** (`GET /api/v1/apps/{id}/files`, `device.view`): every program path the devices report for the app, merged into one tree, with the builds found there (version, SHA-256, signer, who installed it, number of devices). Copies that updated themselves or came from elsewhere count too.
- App control, **Approved files** (`GET /api/v1/app-lists/{id}/files`, `app_control.view`): the same files for every catalog app of a list, the other entries with their rules, and hashes on the list that no device reports.

Each build says what approves it (`by`): `folder` (in the app's own folder), `hash`, `package` (Linux: an unchanged file of the installed package), `rule` (a signer, path or package entry) or `not_reported` (MyDM installed it, but an older agent doesn't say whether folder or hash decides). Without `by` no entry covers it: a *deviation*, counted and shown as a warning in both views. An enforced allow list already blocks such a file; a list in audit mode only records it.

For this the Windows agent adds `places` to a trace of an app MyDM installed: the app's own folders and the number of files outside them approved by hash. Both views are read-only and change nothing on devices. They answer only for the devices the admin may see.

### Changed and new files

Branch `feature/file-deviations` (owner, 7 Dec 2026: "There should also be warnings for deviations outside of training, which action is to auto block until approved."; security path: what app control allows on Windows, approved by the owner 8 Dec 2026). Until this change every program in the app's own folder was approved with the app, also one that an administrator or another program put there later.

1. *After the install.* The Windows agent looks through the app's own folders at the end of the round that installed it, and hashes every program and library (`agent/mdm-agent/src/app_files.rs`). From then on the app's approval covers exactly those files, and what the installer wrote elsewhere, each by path and hash (App Control and AppLocker hash rules). Apps installed before the agent had this are taken as they are at its first look. If a folder can't be read completely (more than 50,000 files or 4,000 programs, or a program that can't be hashed), the folder counts as a whole as before, and the console says so.
   When MyDM installs over an app that is there already, a program that lay in the folder before and that the installer didn't touch is approved only if it was the app's before (`app_files::untouched`, by the file system's change time). So an update never approves what somebody put into the folder.
2. *Later.* Once an hour the agent looks again. A program that is new or has another hash is reported with `later: true`. An enforced list blocks it at once, since no rule covers it; the hour is only about when admins see it. A list in audit mode records it.
3. *Updated by something else.* The agent's install record holds for one version, so an app that updated itself is no longer covered by its approval. The agent keeps looking through the folders it knew and reports every program of the new version, up to 200.
4. *Approval.* A deviation is approved by an admin (App control, **Approved files**, Approve: an entry with the file's hash joins the list's draft) or by the learning rule, which also adds files that came to a version already on the list once enough devices have had them for long enough. Refused files stay blocked, are no longer shown as a warning and are never learnt. A version with more files than devices report is held (`too_many_files`): deliver it through MyDM instead.

Code: `allowed_files.rs` `decide` (`POST /api/v1/app-lists/{id}/files`, `app_control.manage`, unscoped admins only; only hashes that a device reports for that app; audited `app_list.files_decide`), `trace_learning.rs` `grown`. A decision about a file is a row of `app_list_decisions` with the key `file:<app>:<sha256>`.

```mermaid
stateDiagram-v2
  [*] --> covered: in the folder after the install
  [*] --> deviation: added or changed later
  deviation --> approved: an admin approves, the rule learns it, or quarantine and clean scan
  deviation --> refused: an admin refuses
  refused --> approved: an admin approves
  approved --> deviation: its entry is removed
```

**Quarantine and malware scan** (owner, 7 Dec 2026: "Allow block to end once anti-malware scan passes after x days of quarantine and no malware warning"). The learning rule has the option `scan_days` (1 to 365, off by default). A file that no entry approves, however few devices have it, is then approved when:

1. `scan_days` have passed since a device first reported it for that version (the server's clock);
2. a scan after that is clean. The Windows agent has Microsoft Defender scan the folders once a day while they hold files no approval covers (`MpCmdRun -Scan -ScanType 3 -DisableRemediation`, which only looks), and reports the result per file with the date of Defender's signatures; signatures more than 3 days old at the scan don't count. Where the server has a VirusTotal key, staging looks the hash up (`file_lookups`, at most once a day, never the file itself). The lookup must then have been answered after the quarantine too: `clean` is enough by itself, `unknown`, and a `clean` from an analysis more than 3 days old, needs the device's clean scan. How many engines make a warning is the setting `scan.virustotal_threshold`;
3. nothing has ever warned about it. The server remembers a warning per file while it keeps the version's record, so a later clean scan doesn't take it back; an admin's decision about the file does. A warning also keeps a file from being approved by the number of devices, and holds the version (`malware`).

No scan, an error or an unclear answer never counts as clean. Publisher, source, remote-access and block-list checks stay as they are. A device's own scan is as trustworthy as the device: whoever controls an enrolled device can report a clean scan, so with this option one device and the quarantine are enough for a file of an approved app, signed or not as the app's own checks allow. An approved file that is flagged later is shown with the warning; its entry stays until an admin removes it. Linux agents don't scan; there only VirusTotal releases a file.

**Training group** (owner, 7 Dec 2026: "Auto train for approved tracked apps via auto install"; branch `feature/train-installs`, security path, approved by the owner 7 Dec 2026). The learning rule has the option `train_group` (a device group, off by default). `mdm-api/src/training.rs` then keeps one policy `Training: <list>` (`app_training_policies`, migration `20261209000300`), assigned to that group at priority 0:

- It installs every tracked app that is approved on the list and has an approved version, except apps on a block list, halted apps and apps another policy of the group installs already. Apps that leave the list leave the policy. Only the rule changes it; editing it by hand is refused.
- Newer approved versions come from the app-update engine as for any policy, so trial phases, pins and manual rollout of that group apply. To train before everyone else gets a version, choose the same group as the trial group (`app_rollout.trial_group`).
- A trace counts as a training install when the device is in the group, MyDM installed the app, and the installer's hash is a package approved for that app. One is enough, at once: the files that came with the install are learned for the version. Files added or changed later (`later`) go through the device count, the quarantine or an admin.
- A changed publisher, a malware warning, a refusal, remote-access tools and block lists hold it as before.
- Setting such a rule needs the rights to publish policies and assign groups.

What it trusts: a training device's own report. Who controls one can have its hashes learned for the list's apps, so the group should hold clean test devices.

With it, files that come to a version already on the list must also have the app's usual publisher and source, however many devices have them.

**Apps that update themselves** (owner, 7 Dec 2026: "Also add exclusions for self-update as option, such as all major browsers." and "Exclusion should be generic solution"; branch `feature/train-installs`, security path, approved by the owner 8 Dec 2026). The rule `self_update` (`AutoRule::SelfUpdate`, none by default, one per list) names catalog apps of the list, or none for everything on it. MyDM holds no list of known apps or publishers: what may update itself comes from the app's own install (`mdm-api/src/self_update.rs`).

- *Windows.* After an install the agent reads signer and product name of every `.exe` in the app's folders and of those the installer wrote elsewhere, such as a separate updater (`app_files.rs` `sign`), and reports them with the programs (`signed`). From installs that MyDM made with a package approved for the app, the server takes each pair of publisher and product, if the publisher is the app's own, and keeps a publisher entry for it on the list (source `auto:self_update`, with the new optional field `self_update`). Files that came later, files with a malware warning, remote-access tools, programs without a product name and product names of Windows itself give no entry.
- *Apps MyDM didn't install,* such as a browser that came with Windows: approve them by publisher as before. With the rule for the whole list, such entries get a copy with `self_update`.
- *Linux.* A package entry: the unchanged files of the app's package in any version, from the repositories set up on the device.
- *Reviewing.* The entries join the list's draft and wait for the admin to publish it (a list that publishes automatic approvals at once may publish them with those). Once an app has entries, another publisher is never added, so a changed signer still needs the admin. A removed entry stays removed until the rule is added again; removing the rule or the app's approval removes the entries.
- *App Control for Business* makes its rules from files. For these entries the agent makes them for the product name (or the publisher, where the entry names no product) instead of the file name, and allows the protected folder below Program Files the programs run from, because libraries often name another product or none. It finds the programs from the running ones, from App Paths in the registry, and from those it knew before (`self-updating.txt`).
- *AppLocker* checks no libraries, so it gets no folder (`Plan::update_paths`): a program somebody put into the app's folder stays blocked. Found on the Windows 11 VM (9 Dec 2026): the folder was allowed there too, and such a program ran.
- *What its updater unpacks.* Found on the Windows 11 VM (8 Dec 2026): Firefox updated itself and ran, but its signed `helper.exe`, which finishes the update, unpacks small libraries, signed by Mozilla but naming no product, to `C:\Windows\nsc….tmp`. The list refused them, and Firefox's entry in Windows' app list was left without a version and with a garbled name. Its installer unpacks the same files, so the agent remembers them while it runs an approved installer (`install_trace::Helpers`: DLLs up to 2 MB, 200 at most, in the agent's unpack folder, `Installed::helpers`) and allows exactly those hashes, only for apps with a `self_update` entry that names the app. They are kept after the app updated itself. Not covered: an app installed while no list was audited or enforced (nothing was unpacked there), and a new version whose updater brings other libraries.
- *The policy's version.* A policy names one version, and a device with another one is normally brought back to it. For an app this rule covers, the agent leaves a newer version alone when it wasn't the agent that installed it (`app_control::updates_itself`), reports the setting compliant with "updated itself to …", and installs only newer ones. Rolling back such an app needs a manual uninstall first. Apps without the rule are put back as before.
- *What it gives up.* A new file with that signer and product runs without quarantine, scan or approval, and with App Control so does any file an administrator puts into the app's folder. A malware warning about such a file is shown but doesn't stop it. Block lists still win.
- *Limits.* Unsigned apps can't be excluded this way, nor programs whose product name changes with every version. Apps in a person's profile run, but App Control may block their libraries signed by someone else. Older agents report no `signed`, so at least one device with a new agent must have had the app installed by MyDM; the entries then work on older agents as ordinary publisher entries.

Apps that keep changing their own folder, or update themselves, stop on enforced lists until somebody or the rule approves the new files. That is what the owner asked for; the guide says so. Scripts and other files that aren't Windows programs are not covered by hash rules. On Linux a package's files were always checked against the package's checksums; on Android the signing certificate decides.

Older agents keep approving the folder as a whole (`hashed` absent). An older server keeps the first 20 programs of a trace, which are the deviations.

**What a provenance trace is.** For each installed app (and each new install the agent sees happen) the agent records a *trace*: how it got onto the device, as far as the OS lets it see, with every field optional:

| Field | Windows | Linux | Android |
| --- | --- | --- | --- |
| `channel` | `mdm` (the agent installed it from the content store), `wsus`, `store` (Microsoft Store / MSIX), `winget`, `user_installer` (an installer a user ran), `unknown` | `mdm`, `package_repo`, `local_package` (a `.deb`/`.rpm` file installed by hand), `snap`, `flatpak`, `unknown` | `mdm`, `play`, `other_store`, `adb`, `sideload` |
| `origin` | the installer file's Mark of the Web (`Zone.Identifier`: zone, `HostUrl`, `ReferrerUrl`) when it still exists; the MDM content hash for `mdm` | the repository (origin, suite, signing key) from the package manager; the file path for a local package | the installing and initiating package (`getInstallSourceInfo`) |
| `installer` | file name, SHA-256, signer, whether signed; the process that started it (parent chain up to 3 levels: Explorer, a browser, a script host, the agent) | the package manager and the command's parent | — |
| `by` | the account that ran it, elevated or not (Windows Installer event log 1033/11707, AppX deployment log) | the user from the package manager's history (`/var/log/apt/history.log`, `dnf history`) | the user profile |
| `app_signer` | Authenticode signer of the main executable | package signing key | signing certificate SHA-256 |
| `when` | install time | install time | first install and last update time |

Feasibility: the MDM always knows its own installs exactly. Windows Installer, MSIX and the package managers keep enough history to fill most fields after the fact; the Mark of the Web lasts only while the downloaded installer exists, so it is captured when the agent sees the install happen (the app control process watch, or the inventory round right after) and is `unknown` for apps installed before the agent. Nothing is guessed: a field the OS doesn't say stays empty.

**Sensitive areas.** For each new install or update, the agent compares *persistence and trust points* before and after, so it doesn't need to watch every file write:
- Windows: services and drivers, scheduled tasks, Run and RunOnce keys and Startup folders, Winlogon, AppInit and Image File Execution Options values, WMI event subscriptions, trusted root and publisher certificates, Windows Defender exclusions, firewall rules, LSA and authentication packages, browser extensions installed for all users, local administrator group, hosts file.
- Linux: systemd units and timers, cron, `/etc/sudoers.d`, PAM configuration, `/etc/ld.so.preload`, kernel modules (loaded and `/etc/modules-load.d`), trusted CA bundle, SSH `authorized_keys` and daemon configuration, firewall rules, setuid files the package added; plus the package's maintainer scripts flagged when they fetch from the network.
- Android: dangerous permissions and roles granted (accessibility service, device admin, notification listener, VPN, default SMS or dialer, usage access, install other apps, background location).
Each change is attributed to the install it followed (same time window, same installer process tree where known) and listed in the trace as `touched` (area, item, added / changed / removed).

**What "differs significantly" means.** Each app has a *typical trace* learnt from a sample of clients (below): the channels, origins (download hosts, repositories), installer signers and app signers seen on most of them. A trace is an **anomaly** when, for the same app, one or more of these differ from the typical trace:
- a different or missing **signer** of the app or its installer (strongest signal);
- an **origin** never seen for this app (a download host other than the vendor's, a repository other than the configured ones, a sideload where every other device has it from the MDM or a store);
- a **channel** that is rare for this app (installed by a user's installer where 90 % of devices got it from the MDM);
- an installer **started by a script host or an Office app** rather than Explorer, a browser or the agent;
- an app the MDM delivered whose files no longer match the delivered package.
Each difference adds to a score; thresholds and weights are server settings (`provenance.*`) and travel to clients in the baseline document. An app whose sample isn't full yet, or that is marked varied, is judged on signer and origin alone.

**Typical traces: collected from a set number of clients, matched on each client** (owner, 3 Dec 2026). The usual provenance of an app is learnt from a configurable sample of clients and then handed to every client, which checks its own installs against it and raises the alert itself:
1. *Collection.* For each app (catalogue app, tracked app, or program identity: package, package family, or signer and product), the server takes full traces from the first `provenance.sample_clients` devices that install it (default 20, from 3 to 1,000), optionally only from a reference group (`provenance.sample_group`, e.g. the IT department's PCs, which an admin trusts more). Traces from the MDM's own channel count first. Until an app's sample is full, devices send its full trace as described above.
2. *Aggregation.* The server folds the sample into a *typical trace* per app: the channels, origins (download hosts, repositories, installing app), installer and app signers, installer parent kinds and the sensitive changes that installs of this app normally make (for example: 7-Zip from the MDM, signed by its publisher, adds an Explorer context-menu handler and no service), each with how many of the sampled clients showed it. A value seen on at least `provenance.agreement_percent` of the sample (default 80) is *typical*; an app whose sample agrees on nothing is marked *varied* and judged by signer and origin only. New versions get their own, smaller sample and are stored as differences from the version before ("Typical traces across versions" below); training refreshes an app on request.
3. *Publication.* The typical traces of all apps in a tenant form one document, `provenance_baseline@1` (canonical JSON: apps, each with its typical values and counts, the sample size and date), stored in the content store by SHA-256. A managed policy per group (`Provenance: <group>`, priority 0, like `Settings: <group>`) carries the setting `mdm.provenance_baseline@1` with that hash and the baseline's version, so the client gets it inside a signed policy, downloads it by hash and checks it; it never trusts a baseline from anywhere else. A new baseline is a new policy version, so it rolls out, rolls back and is audited like any policy. An admin can review each app's typical trace in the console, **pin** it (later samples don't change it until unpinned) or edit it (add an expected origin or signer).
4. *Matching on the client.* On each install or update the agent compares its trace with the app's typical trace, offline too:
   - **matches** (every field typical, sensitive changes all expected): nothing is sent beyond the daily count of matched installs;
   - **differs** (an untypical channel, origin, signer or installer parent; or a sensitive change the typical trace doesn't have): the agent sends its trace with the differences named and keeps the journal slice for the activity graph;
   - **differs and touches a sensitive area** the typical trace doesn't explain: the agent raises an **alert** itself (sent at once, queued while offline with the time it was raised), with the differences, the changes and a severity from the same weights the server uses (the weights travel in the baseline document);
   - **app not in the baseline** (new to the fleet, or still being sampled): the agent sends the full trace, which joins the sample.
   The server re-checks every alert a client raises against the current baseline (a stale client baseline can raise a false alert: the server marks it *superseded* and tells the admin why) and fetches the graph detail as above.
5. *Older agents.* An agent that doesn't know `mdm.provenance_baseline@1` reports it `unsupported` (counted as compliant) and keeps sending full traces; the server matches those against the same typical traces and raises their alerts itself.

Poisoning: a typical trace is only as good as its sample, so the sample can be limited to a trusted group, the MDM's own installs count first, values need the agreement threshold, a change to an app's typical signer or origin between two baselines is shown to admins before it is published (a *baseline change* note, held until approved when `provenance.approve_signer_changes` is on, default on), and admins can pin. Setting values and the baseline document are validated like any setting and content (JSON Schema `mdm.provenance_baseline@1`, size limit).

**Typical traces across versions, one file per app** (owner, 3 Dec 2026). A typical trace belongs to an app **version**, and all versions of an app live in **one provenance file per app**, with each version's changes aggregated into it:
- *The app's file.* The file holds the app's catalog link and expectation, a *base* (the full typical trace of the first version sampled), and one entry per later version listing only its changes *since version x*: the values added, changed or dropped (a new download host, a new signer, a service the installer now adds, a permission the app no longer asks for), each with its sample count. The typical trace of a version is the base plus the entries up to it. When the entries grow larger than the base, or versions fall out of use, the server compacts the file: it folds the old entries into a new base and keeps the file the same size class. There is never more than one file per app.
- *What clients send.* A client installing or updating to a version that has a typical trace matches against that version's trace. For a version without one yet, it matches against the newest version it knows and sends only what differs from that version's typical trace, labelled "since version x" (usually a new hash and version number, sometimes a new host or signer), never the full trace again. On an update, the agent also compares with the trace of the version it replaced on that device, so a self-update that changes its signer or download host is visible as such.
- *Updating a version's trace, two ways:*
  - **On a new version** (automatic): when staging sees or the MDM approves a new version, the server opens a sample for it. Because most fields carry over, the sample is small (`provenance.version_sample_clients`, default 5) and only the fields that changed need the agreement threshold; unchanged fields inherit their counts. A version whose differences are only its hash and version number is settled by the catalog expectation alone and needs no sample.
  - **Training** (on request): an admin starts provenance training on chosen devices for a set time (the signed command `provenance_train`, `duration`, like `app_control_train`), or for a group from the app's Provenance tab. Trained devices send full traces for every install and update during that time, and those traces settle new versions at once and can rebuild an app's base. Useful when an app is first rolled out, on a reference PC per department, or after a vendor changes its installer.
- *Files to clients.* Each app's file is a `provenance_app@1` document in the content store. `mdm.provenance_baseline@1` in the signed policy carries only an index: catalog app or program identity → the hash of its current file (and the scoring weights). A client downloads the files of the apps it has installed and of the apps its App Store offers, checks each by hash, and keeps them; when an app's file changes, only that file's hash changes in the index, so the client fetches that one file and nothing else. An install of an app whose file the client doesn't hold is matched once the file is fetched (or, offline, reported as unmatched when the device is back).

**Keeping server storage and work small:**
- *Counters, not traces.* While an app version is sampled, each arriving trace only increments counters per value (channel, host, signer, installer parent kind, sensitive change) in that app's row; the trace itself is not kept. When the sample is full, sampling for that version stops and its counters become the version's entry in the app's file. The work is a few counter updates per trace, never a recomputation over all devices.
- *Values stored once.* Hosts, signers, repositories and change descriptions are stored once in a value table and referenced by number, so a trace or a delta is a short list of numbers.
- *Only differences per device.* Per device the server keeps the app version and a pointer to the typical trace it matched; it stores a full trace only for anomalies and alerts (for `provenance.retention_days`), and the activity graph detail only while an alert is open plus 30 days.
- *Matching on the clients.* Matching runs on the devices; the server re-checks only alerts and traces from older agents.
- *One row per app.* The server stores one row per app: the current file (compressed), its hash, and the open sampling counters; it rewrites the row when a version's sample settles or the file is compacted, never accumulating rows per version or per device.
- *Pruning.* Entries of versions no device has had for `provenance.version_retention_days` (default 365) fold into the base at the next compaction.

Rough size for a tenant of 10,000 devices and 2,000 catalog apps with 10 versions each: 2,000 app files of a few KB each (base plus ten short entries), a few tens of MB with the per-device pointers, against several GB if every device's full trace per version were kept.

**Linked to the app catalog** (owner, 3 Dec 2026). Traces, typical traces, anomalies and alerts hang off the app catalog wherever the app can be matched to it, so provenance is managed where the app is:
- *Matching a trace to a catalog app:* in this order, the MDM's own install record (the agent installed it from a catalog version: exact), the installed-app links ("Installed apps linked to feed packages"), the tracked app's package (winget ID, Chocolatey or NuGet ID, apt or dnf package, F-Droid or Play package), the application template entry (winget ID, apt and dnf names), and for Android the package name. A trace that matches nothing stays keyed by its program identity and is listed under **Not in the catalog**, with **Link to catalog** (the existing link flow), after which its traces and typical trace move to that catalog app.
- *Expected provenance from the catalog:* for apps the MDM knows, the catalog says what provenance should be before any client is sampled: the feed or upload it came from, the package's SHA-256 per approved version, the installer's download host (from the converted Chocolatey or winget manifest), the installer's Authenticode signer (recorded by staging at conversion with `mdm_feeds::authenticode`, a new field on the version), the Android signing certificate (already stored per version) and the Linux repository key. This *catalog expectation* seeds the app's typical trace at once and takes precedence over the sample where they disagree on signer or origin (a sampled majority can't overrule what the MDM itself delivered); the sample still fills in what the catalog can't know, such as the sensitive changes a normal install makes. A device that has the app from somewhere else than the catalog's channel (a user's own download of an app the MDM offers in the App Store) is an anomaly by definition and says so.
- *In the console:* every catalog app's page (Apps, App updates, Web apps for their shortcuts) gets a **Provenance** tab: the catalog expectation, the sampled typical trace with counts, the devices whose install differs (with their differences), open alerts, and the activity graphs. The App provenance page lists apps by catalog entry, with **Not in the catalog** last. An alert names its catalog app, tracked app and application template, and links to each.
- *In the baseline document:* `provenance_baseline@1` carries each app's catalog app ID and its catalog expectation beside the sampled values, so a client matching offline knows which values come from the catalog.
- *Catalog changes:* a new approved version updates the catalog expectation (its hash, and its signer if it changed, which is shown as a baseline change to approve as above); retiring an app from the catalog keeps its typical trace for devices that still have it, marked retired.

**Alerts.** An anomaly **alone** is shown on the device and app pages (yellow, no alert). An alert is raised when an anomaly **and** a sensitive-area change come together on the same install: for example a 7-Zip installer from an unknown host that also adds a service, or a sideloaded Android app that the MDM normally delivers and that asks for accessibility. Alerts go through the existing admin notifications (console, e-mail, webhook), with the trace, what differs from the usual, and what was touched; an admin marks each one **Expected** (teaches the usual provenance), **Investigating** or **Resolved**, optionally with an app control block. Alerts are deduplicated per device and app, and rate-limited like app control events.

**Reporting cost.** Once an app's sample is full, a client that matches its typical trace sends nothing but a daily count; traces go to the server only while an app is being sampled, when an install differs, and for older agents. Traces are sent only for installs and updates, in the inventory round, not for each run; quiet-reporting rules (developer builds, self-updating apps) apply, and a self-update of an app whose channel, origin and signers are unchanged sends no new trace. Before-and-after snapshots of persistence points stay on the device; only the differences are sent.

**Server, API and console.** Inventory section `app_provenance` (optional, rule 5: devices that don't send it are "not reported", never anomalies), tables `provenance_values` (each host, signer, repository and change once), `provenance_apps` (one row per app: its provenance file with every version's changes, the file's hash and the open sampling counters), `provenance_device_apps` (per device and app: version and the typical trace it matched), `provenance_anomalies` (full traces of anomalies only) and `provenance_alerts`. `GET /api/v1/provenance` (usual provenance per app), `/provenance/anomalies`, `/provenance/alerts`, `PATCH /provenance/alerts/{id}` (`device.view` to read; `security.alert` to triage, a new permission for Owner, Admin and Helpdesk), `mydmctl provenance`. Console: a **Provenance** tab on the device's app list, an **App provenance** page (usual provenance per app, anomalies, alerts), and the trace beside each app in the app control views. Download addresses and account names are personal data: retention setting `provenance.retention_days` (default 180) and visibility only to roles that can see device users.

**Activity graph in the admin UI.** Each alert (and each anomaly, on request) opens a graph of the activities that led to it, read left to right in time:
- *Nodes:* the download (host, referrer, the browser or program that saved it), the installer file (name, hash, signer, Mark of the Web), each process in the install (installer, its children, script hosts it started, elevation prompt), the install itself (channel, product, version, account), each sensitive change (service added, scheduled task, Run key, certificate, sudoers file, Android permission granted), the installed app's first runs and the processes they started, any app control `would_block` or `blocked` event, and the alert. Every node shows its time, device and account, and marks what differs from the app's usual provenance in the alert colour.
- *Edges:* `downloaded`, `saved as`, `started`, `installed`, `changed`, `ran`, `blocked`, each with its time; an edge the agent inferred from timing rather than saw (a change attributed to an install by its time window) is drawn dashed and says so.
- *Use:* zoom and pan, collapse a process's children, filter by kind, a timeline strip below the graph, click a node for its details (with links to the device, the app, the tracked app and its usual provenance), **Mark expected** and **Block** from the graph, and **View as table** (the same nodes and edges as a list, for screen readers and for copying). Export as SVG, PNG and JSON for an incident report.
- *Drawing:* plain SVG in the console with a small layered left-to-right layout written for it (`console/src/activityGraph.tsx`, logic in `activityLayout.ts` with unit tests), colours from the theme variables in light and dark mode; no graph library is added (the console's only runtime libraries stay React and lucide-react).
- *Where the detail comes from:* routine reports stay small. The agent keeps a short local journal (default 48 hours, at most 20 MB) of what the trace needs: process starts with their parent and image hash (from the app control process watch and the install watch), file saves with a Mark of the Web, the persistence-point differences, and app control events. The routine trace carries only the install's summary. When an alert is raised, the server sends the device a signed command `provenance_detail` for that time window, and the agent answers with the journal slice: at most 2,000 nodes, process command lines only when `provenance.include_command_lines` is on (off by default: they can hold secrets). A device that is offline answers when it comes back; until then the graph shows the summary trace and says the detail is pending. An older agent that doesn't know the command reports it `unsupported` and the graph stays at the summary.
- *API:* `GET /api/v1/provenance/alerts/{id}/graph` and `/provenance/anomalies/{id}/graph` (`{nodes, edges, complete}`; `device.view` plus the personal-data rule above), `POST /provenance/alerts/{id}/detail` to ask for the device's journal slice again (`security.alert`). The command and each graph view are audited.

**Older agents and older servers.** An older agent sends no `app_provenance`; its devices count as "not reported" and never raise anomalies. A newer agent leaves the section out of enrollment and drops it when an older server answers `400` (`inventory::NEWER_SECTIONS`). One new setting type, `mdm.provenance_baseline@1` (the typical traces, below), which older agents report `unsupported`; collection is turned on and tuned in `mdm.agent_config@1` (`provenance.collect`, default on for the MDM's own channel and the package managers, and on for user installers once approved).

**Tests.** Core: score and thresholds, usual-provenance building, anomaly plus sensitive change makes an alert, dedup. Agent: Mark of the Web parsing, MSI and AppX log reading, apt and dnf history parsing, persistence snapshots and diffs (FakeSys), Android install source and permission changes. Server: section storage, older-agent devices not reported, alert triage and RBAC. Lab: Windows 11 VM installing 7-Zip from the MDM, then a different 7-Zip build from another host with a service added (alert); Ubuntu VM with a package from a configured repository versus a hand-installed `.deb` adding a systemd unit and a sudoers file (alert); Android emulator with an app from the MDM versus an `adb install` of a differently signed build requesting accessibility (alert).

**Decisions for the owner** (recommended first):
1. When the trace is collected: on every install and update the agent sees, plus a one-time pass over existing apps (recommended); or new installs only.
2. Sensitive areas: persistence and trust points before and after each install (recommended, light); or a continuous watch of writes to those areas (heavier: ETW on Windows, fanotify on Linux), later.
3. Alert rule: an anomaly together with a sensitive-area change (recommended); or every anomaly; or anomalies of signer and origin alone also alert.
4. Personal data: download addresses and account names kept 180 days and shown only to roles that see device users (recommended); or addresses reduced to the host name.
5. Response: alert and let the admin act (recommended); or optionally block the app at once through app control when an alert fires (per policy, off by default).
6. Activity graph detail: fetched from the device's local journal when an alert fires (recommended: small routine reports, full graph within minutes when the device is online); or sent with every install trace (graph always complete, more data on every install). Command lines in the graph: off by default (recommended), or on.
7. Typical traces: sample `provenance.sample_clients` = 20 devices per app from any group, values typical at 80 % agreement, published automatically with signer and origin changes held for an admin's approval, matched on each client (recommended); or a sample only from a reference group; or every baseline approved by an admin before publication.
8. Catalog link: the catalog's expectation (source, hashes, installer signer, download host, Android certificate, repository key) seeds each catalog app's typical trace and wins over the sample on signer and origin (recommended); or the catalog only labels traces and the sample alone decides what is typical.
9. Versions: typical traces per app version, kept in one file per app with each version's changes since an earlier version aggregated into it, new versions sampled from 5 devices (only changed fields need agreement), training on request, counters instead of stored traces (recommended; owner, 3 Dec 2026: store per app, aggregate changes into the same file across versions); or one typical trace per app regardless of version.
