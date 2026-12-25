# Remove installed apps through a policy

Asked for by the owner on 24 Dec 2026 ("For installed apps add option to remove via policy"). Part 1 is built on branch `feature/remove-installed-apps`. **Part 2 is a proposal and isn't built: it waits for the owner's approval.** It extends [App lifecycle and internal app store](app-lifecycle-and-internal-app-store.md). Guide: [WEB-ADMIN.md](../WEB-ADMIN.md#remove-an-installed-app-through-a-policy). Open work is in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [Why](#why)
- [Part 1: from an installed app to a policy](#part-1-from-an-installed-app-to-a-policy)
  - [API](#api)
  - [What the server refuses](#what-the-server-refuses)
  - [When it ends](#when-it-ends)
- [Part 2 (proposal): Windows programs without a silent uninstaller](#part-2-proposal-windows-programs-without-a-silent-uninstaller)
  - [The gap](#the-gap)
  - [The proposal](#the-proposal)
  - [What stays out](#what-stays-out)
  - [Tests](#tests)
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

## Part 2 (proposal): Windows programs without a silent uninstaller

### The gap

An agent runs an uninstaller only when it can do so without a window: Windows Installer packages, Office, OneDrive, and programs that registered a quiet uninstall command. On the one Windows 11 PC counted (24 Dec 2026, read only) that was 77 of 101 programs. The rest, such as VLC and Google Chrome, registered only an uninstaller that asks questions. The device then reports `no silent uninstaller` and the program stays.

### The proposal

The admin says once, per program, which parameters make its uninstaller silent. The console fills them in for uninstallers it recognises (`/S` for the common NSIS kind) and for a short list of known programs.

`windows.remove_apps@1` gets an optional field. An agent that doesn't know it ignores it and reports `no silent uninstaller` as today:

```json
{ "programs": ["VLC media player"],
  "silent_uninstall": [{ "program": "VLC media player", "args": ["/S"] }] }
```

**This is a security path**, since the agent runs a program found in the registry as SYSTEM with parameters of our choice. These rules apply:

1. Only entries of the whole PC (`HKEY_LOCAL_MACHINE`), which need administrator rights to write. Entries of one person are left alone and reported.
2. Only an uninstaller with a full path to an `.exe` that ordinary users can't change: the file and every folder above it are checked. Programs that open their folder to everybody, as Steam does, are refused with that reason.
3. The parameters come only from the signed policy: at most 10, letters, digits and `-_/=.:` only, never from the registry or the device's report. The registry's own parameters are kept only when they pass the same check.
4. The agent starts the program directly, never through a command prompt, and stops the whole process tree after 30 minutes.
5. It counts as removed only when its entry is gone. Some uninstallers copy themselves and return at once, so the agent looks again for up to 5 minutes. A failed attempt is tried again after a day, not at every sync, so a program that ignores the parameter can't open windows all day.
6. Never `cmd.exe`, `powershell.exe`, `msiexec.exe`, `rundll32.exe` or another script host as the uninstaller.

The checks of rule 2 would also apply to the quiet uninstall commands agents run today, which they don't check yet.

### What stays out

Steam games and other programs whose uninstaller only opens a launcher, programs installed for one person without a quiet uninstaller, and Microsoft Edge, which Windows protects.

### Tests

Unit tests for each rule. On the Windows 11 lab VM: VLC removed with `/S`, an uninstaller in a folder anybody can write refused, one that ignores the parameter reported and not repeated, and an older agent reporting `no silent uninstaller`.

## Exit tests

- `mdm-device/tests/app_removal_flow.rs`: preview, publish, groups, conflicts, own entry and audit.
- Agent: `the_agent_itself_is_never_removed`, and the script's exclusion of MyDM's programs.
- Lab: a Windows Installer program, a program with a quiet uninstaller, one without, a Linux package, and the same app installed again by hand and removed at the next sync.
