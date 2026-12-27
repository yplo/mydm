# Remove installed apps through a policy

Asked for by the owner on 24 Dec 2026 ("For installed apps add option to remove via policy"). Part 1 is on branch `feature/remove-installed-apps`. Part 2 was approved by the owner on 25 Dec 2026 ("Build silent removal") and is on branch `feature/silent-uninstall`; merging it needs the owner's review. It extends [App lifecycle and internal app store](app-lifecycle-and-internal-app-store.md). Guide: [WEB-ADMIN.md](../WEB-ADMIN.md#remove-an-installed-app-through-a-policy). Open work is in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [Why](#why)
- [Part 1: from an installed app to a policy](#part-1-from-an-installed-app-to-a-policy)
  - [API](#api)
  - [What the server refuses](#what-the-server-refuses)
  - [When it ends](#when-it-ends)
- [Part 2: Windows programs without a silent uninstaller](#part-2-windows-programs-without-a-silent-uninstaller)
  - [The gap](#the-gap)
  - [How it works](#how-it-works)
  - [What stays out](#what-stays-out)
  - [Tests](#tests)
- [Part 3: antivirus trials that came with the PC](#part-3-antivirus-trials-that-came-with-the-pc)
  - [Order of ways](#order-of-ways)
  - [The person opens the product's own uninstaller](#the-person-opens-the-products-own-uninstaller)
  - [The attended step](#the-attended-step)
- [Exit tests](#exit-tests)
<!-- toc:end -->

## Why

Agents could already remove apps, but only an admin who knew the right setting, and typed the installed name or package name by hand, could ask for it. The lists of installed apps know both.

## Part 1: from an installed app to a policy

The admin presses **Remove via policy** at an installed app and picks a policy. The server writes the setting that removes the app into a new version of that policy, signed like every version. There is no new setting type, no agent change and no migration, so agents already in the field carry it out:

| Platform | Setting | What it looks for |
| --- | --- | --- |
| Windows 10 and later | `windows.remove_apps@1`, `programs` | The installed name; with **Also other versions**, the version in the name replaced by `*` |
| Linux (`deb`, `rpm`) | `desktop.applications@1`, `action: remove` | The package name |
| FreeBSD | `freebsd.pkg_package@1`, `action: remove` | The package name |
| Android | `android.applications@1`, `installType: BLOCKED` | The package name |

Settings merge by type and ID, and the policy with the highest priority wins. So **every removed app is a setting of its own**, with the ID `remove-<app>`: two policies that each remove an app then both count.

```mermaid
sequenceDiagram
  participant A as Admin
  participant C as Console
  participant S as mdm-api
  participant D as Device
  A->>C: Remove via policy, choose policy
  C->>S: installed-apps/remove, dry_run
  S-->>C: what it reaches, conflicts, groups
  A->>C: Remove app
  C->>S: installed-apps/remove
  S->>S: new signed version, groups moved if ticked
  D->>S: next sync
  D->>D: uninstall, checked again at every sync
```

### API

`POST /api/v1/installed-apps/remove` (`mdm-api/src/app_removal.rs`) with `platform`, `app_key`, `policy_id` and the optional `other_versions`, `replace`, `move_groups` and `dry_run`. It needs `policy.publish`, and `group.assign` where groups are moved. `dry_run` answers `200` with the same body and changes nothing; the console shows that preview before **Remove app** can be pressed. Audited as `installed_app.remove`. Command line: `mydmctl apps remove-installed`.

### What the server refuses

- MyDM's own agent. The agent refuses it too, so a hand-written `MyDM*` can't end management either: that is what unenrolling is for.
- Android apps that belong to the system, and Linux and FreeBSD packages MyDM takes for a part of it: those without a program in the desktop's menu that MyDM doesn't know and the catalog doesn't hold. The server can't tell a command-line tool from a library, so the admin says so by adding it to the catalog.
- An app that another policy of the same group installs: devices would install and remove it in turns. The answer names the policy.
- An app the chosen policy itself installs, unless `replace` is set, which takes that entry out.
- Policies MyDM manages itself, and stacked policies, whose settings come from their layers.

The other way round, **Add to policy** refuses an app the policy removes.

### When it ends

Taking the setting out stops the removal. It never reinstalls the app.

## Part 2: Windows programs without a silent uninstaller

### The gap

An agent runs an uninstaller only when it can do so without a window: Windows Installer packages, Office, OneDrive, and programs that registered a quiet uninstall command. On the one Windows 11 PC counted (24 Dec 2026, read only) that was 77 of 101 programs. The rest, such as VLC and Google Chrome, registered only an uninstaller that asks questions. The device then reports `no silent uninstaller` and the program stays.

### How it works

The admin says once, per program, which switches make its uninstaller silent. Agents report what kind of uninstaller each program has (`uninstall` in the inventory: `silent`, `nsis`, `asks`, `none`), so the console asks only where it is needed. It fills in `/S` for NSIS uninstallers and the switches of a short list of known programs (`known_switches`), and sends them only after the admin ticks **Run its uninstaller as SYSTEM with these switches**. A program the policy removes already can get switches later.

`windows.remove_apps@1` gets an optional field. An agent that doesn't know it ignores it and reports `no silent uninstaller` as today:

```json
{ "programs": ["VLC media player"],
  "silent_uninstall": [{ "program": "VLC media player", "args": ["/S"] }] }
```

**This is a security path**, since the agent runs a program found in the registry as SYSTEM with switches of the admin's choice. These rules apply (`mdm_core::uninstall`, agent `uninstall_guard.rs` and `plugins/remove_apps.rs`):

1. Only entries of the whole PC (`HKEY_LOCAL_MACHINE`), which need administrator rights to write. Entries of one person are left alone and reported.
2. Only an uninstaller with a full path to an `.exe` that ordinary users can't change: the access lists and owners of the file, its folder, every folder above it and the uninstall entry itself are read. Only SYSTEM, the Administrators group and Windows' installer service may change them; a link on the way, a network drive or a list that can't be read counts as changeable. Programs that open their folder to everybody, as Steam does, are refused with that reason. One exception: Windows itself lets the group TERMINAL SERVER USER (`S-1-5-13`) change the uninstall key. Nobody is in that group unless the PC runs Remote Desktop with relaxed security (`TSUserEnabled` is 1), so it is left out while that is off, and counts like everybody else while it is on.
3. The switches come only from the signed policy: at most 10, letters, digits and `-_/=.:` only. The parameters the program registered itself are kept only when they pass the same check.
4. The agent starts the program directly, never through a command prompt, and stops the whole process tree after 30 minutes.
5. It counts as removed only when its entry is gone. Some uninstallers copy themselves and return at once, so the agent looks again for up to 5 minutes. A failed attempt is tried again after a day, not at every sync, so a program that ignores the parameter can't open windows all day.
6. Never `cmd.exe`, `powershell.exe`, `msiexec.exe`, `rundll32.exe` or another program that runs others, and nothing in the Windows folder.

The checks of rule 2 also apply to the quiet uninstall commands of programs installed for the whole PC, which agents ran unchecked before. A program that leaves its files open to everybody is therefore no longer removed through its quiet command, but reported with the reason.

```mermaid
flowchart TD
  A[Program matches the policy] --> B{Windows Installer?}
  B -- yes --> R[Removed by msiexec]
  B -- no --> C{Quiet command?}
  C -- yes --> D{Only admins can change it?}
  D -- yes --> Q[Quiet command runs]
  D -- no --> F[Reported with the reason]
  C -- no --> S{Switches in the policy?}
  S -- no --> N[Reported, no silent uninstaller]
  S -- yes --> T{Failed within a day?}
  T -- yes --> F
  T -- no --> G{Only admins can change it?}
  G -- no --> F
  G -- yes --> U[Uninstaller runs with the switches]
  U --> V{Entry gone?}
  V -- yes --> R2[Removed]
  V -- no --> F
```

### What stays out

Steam games and other programs whose uninstaller only opens a launcher, programs installed for one person without a quiet uninstaller, and Microsoft Edge, which Windows protects.

### Tests

Unit tests for each rule. On the Windows 11 lab VM: VLC removed with `/S`, an uninstaller in a folder anybody can write refused, one that ignores the parameter reported and not repeated, and an older agent reporting `no silent uninstaller`.

## Part 3: antivirus trials that came with the PC

Asked for by the owner on 25 Dec 2026 ("common av bundled as trial from major vendors", "If necessary, download the uninstallers to fully remove such trial avs"). Being built on `feature/silent-uninstall`.

### Order of ways

1. **The product's own uninstaller**, silent, as in part 2. No home product below allows it from the agent; the policy template **Remove antivirus trials** removes only their Store packages this way.
2. **The product's own uninstaller, opened for the person at the PC** (`ask_person`), where it refuses to run silently. The template does this for every maker below.
3. **The maker's removal tool, opened for the person at the PC** (`removal_tools`), for when the uninstaller fails. McAfee's tool (`MCPR.exe`) asks the person to type the characters of a picture, so it can't run unattended.
4. **A clean Windows** through MyDM's network installation, which leaves every trial behind.

MyDM never gets around such a question, never uses a tool's undocumented options, never switches off a product's protection of itself and never deletes its drivers or files. A product whose own password protects its removal is reported with that reason.

What each home product did when the agent's way was tried on the lab VM `mdm-win11-av` (Windows 11, 25 Dec 2026, as SYSTEM, protection left on):

| Product | Silent removal | Way |
| --- | --- | --- |
| Bitdefender Total Security | Refused when the agent starts it: "Access is denied" (27 Dec 2026). By hand, as a scheduled task, it went after 92 s with `/silent`, and Bitdefender Agent after 25 s | `ask_person` |
| Norton 360 | Refused, exit code 46102 | `ask_person` |
| Avast Free Antivirus, AVG AntiVirus Free | Refused, exit code 46002. [Avast describes a flag in `Stats.ini`](https://www.avast.com/uninstall-utility) that allows it, but the product's self-defence keeps SYSTEM from writing the file | `ask_person` |
| Kaspersky | Refused: "You must close Kaspersky before proceeding". Its removal tool `kavremover` [can't run silently or without a captcha](https://support.kaspersky.com/common/uninstall/1464) | `ask_person` |
| ESET Security | Refused: "Enter a valid password to continue uninstallation", with no password set | `ask_person` |
| McAfee | Not tried: no trial at hand | `ask_person`, then `removal_tools` |

What the runs through a policy showed: Bitdefender Agent stays while the suite is there, so programs that need switches are removed in the order the policy names them. Bitdefender refuses the agent's start of its uninstaller, also when the process is made inside the agent's job from the start (`uninstall_guard.rs`), most likely because its self-protection doesn't trust a program that isn't signed; that was not proven. Starting it through another program that Bitdefender trusts would be getting around that protection, so MyDM doesn't: the person at the PC opens it.

### The person opens the product's own uninstaller

`ask_person` is a list of names written like `programs`. Where such a program is still there after the silent ways, the agent takes the uninstall command it registered, the one Windows' own list of installed apps starts, and checks it (`mdm_core::uninstall::attended`): a program of its own with a full path and plain parameters that only administrators can change (rule 2 of part 2), or Windows Installer with a package ID and nothing else but `REMOVE=ALL`. The tray then offers it exactly as it offers a maker's tool below. The agent never starts it.

### The attended step

For a maker's tool, `windows.remove_apps@1` gets the optional field `removal_tools`. Older agents ignore it and report the program as before:

```json
{ "programs": ["McAfee*"],
  "removal_tools": [{ "tool": "mcafee",
    "files": [{ "sha256": "…", "name": "MCPR.exe", "size": 12647224 }] }] }
```

- **Which tools**: a fixed list in `mdm_core::removal_tools` with the product's names, the maker's download address and the name in its signature. A policy names a tool from that list, never an address or a file.
- **Getting it** (table `removal_tools`; `mdm-api/src/removal_tools.rs`, `mdm-staging/src/removal_tools.rs`): the first policy that names a tool starts the download, and publishing answers "MyDM is downloading …: publish again in a minute" until staging has it. Staging keeps only a file signed in the maker's name. A copy older than 30 days is fetched again at the next publish and stays in use meanwhile. Where staging has no internet or a database of its own, an admin uploads the file. The server fills in `files` at publish, never from the request.
- **On the device**: the agent fetches the file by SHA-256, copies it to `C:\Program Files\MyDM\RemovalTools`, which only administrators can change, and offers it only when Windows finds the signature valid and from the maker named in the list.
- **Starting it**: never by itself, and never by the agent. While the program is there, the tray shows a message once a day and has the entry **Remove *program*…** in its menu, which opens the tool with Windows' own administrator prompt: an administrator confirms it, a standard user has IT type a password. The agent doesn't run the tool as SYSTEM on somebody's desktop, because its windows (such as "View logs") would then open other programs with full rights. No options are passed.
- **Afterwards** the agent looks at the program's entry again at its next round. Gone means removed, and the tool is deleted; otherwise the setting stays `pending` with "somebody at the PC has to finish McAfee's removal tool".
- **A restart** the tool asks for is left to the person.

```mermaid
stateDiagram-v2
  [*] --> pending: installed, no silent way, tool checked
  [*] --> failed: signature not valid or not the maker's
  pending --> pending: tool closed, entry still there
  pending --> compliant: entry gone, tool deleted
  compliant --> [*]
```

An attended step fits PCs somebody uses. On a PC nobody signs in to, the setting stays pending with that reason.

## Exit tests

- `mdm-device/tests/app_removal_flow.rs`: preview, publish, groups, conflicts, own entry and audit.
- `mdm-staging/tests/removal_tools.rs`: a tool signed by somebody else or changed is refused, and the copy that is there stays.
- Agent: `the_agent_itself_is_never_removed`, and the script's exclusion of MyDM's programs.
- Lab: a Windows Installer program, a program with a quiet uninstaller, one without, a Linux package, and the same app installed again by hand and removed at the next sync.
