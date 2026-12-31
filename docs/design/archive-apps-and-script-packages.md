# Apps from archives and script packages

**Status:** approved by the owner on 24 Dec 2026. Part 1 (archive apps) is built and merged, contract §64; part 2 (script packages) isn't built. Security path: the agent writes programs into Program Files and changes the machine's `PATH` as SYSTEM, and script packages will run an admin's script as SYSTEM or root, so the owner reviews it before it is merged.

It replaces the idea of running Chocolatey's own install scripts on devices ("Script fallback" in [App lifecycle and internal app store](app-lifecycle-and-internal-app-store.md)).

<!-- toc:begin -->
**Contents**

- [Goal](#goal)
- [Why not run the package's script](#why-not-run-the-packages-script)
- [Part 1: archive apps](#part-1-archive-apps)
  - [Setting `windows.archive_app@1`](#setting-windowsarchive_app1)
  - [On the device](#on-the-device)
  - [What an archive must not do](#what-an-archive-must-not-do)
  - [Approval, app control and origin](#approval-app-control-and-origin)
  - [Reading the feeds (staging)](#reading-the-feeds-staging)
  - [Elsewhere in MyDM](#elsewhere-in-mydm)
  - [As built](#as-built)
- [Part 2: script packages](#part-2-script-packages)
- [Older agents and servers](#older-agents-and-servers)
- [Tests](#tests)
- [Build steps](#build-steps)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## Goal

An app that comes as a zip file or as a single program, without an installer, can be tracked, approved and installed like any other app. Today such versions stop in **needs review** with "installer type … isn't converted", in two feeds:

| Feed | What it offers | Today |
| --- | --- | --- |
| Chocolatey | `Install-ChocolateyZipPackage`, `Get-ChocolateyUnzip`, and packages that carry their programs in `tools\` with no install script | Review |
| winget | installer types `portable` (one program) and `zip` with a nested `portable` | Review |
| winget | installer type `zip` with a nested MSI or EXE installer | Review; needs no new setting, see step 1 |

## Why not run the package's script

- A community script would run as SYSTEM. MyDM parses these scripts and never runs them, and an admin approving a version can't be expected to audit PowerShell each time.
- With App Control enforced, PowerShell runs in Constrained Language Mode (Windows 11 lab run, 2 Dec 2026), so the helper module such scripts need would fail on the best protected PCs.
- Most of these packages do the same four things: unpack, put a command on the `PATH`, add a shortcut, register the app. Those can be declared, signed and undone exactly.

So there are two separate parts: **archive apps** (declared, no script) and, for the rest, **script packages** with a script the organization wrote itself.

## Part 1: archive apps

### Setting `windows.archive_app@1`

One setting per app. A new type, so older agents report it `unsupported` and stay compliant.

| Field | Meaning |
| --- | --- |
| `name`, `version` | As shown to people; `version` is required, since it names the folder |
| `action` | `install` (default) or `remove` |
| `folder` | Lowercase letters, digits and hyphens, at most 64: the app's folder. Set from the catalog app and never changed afterwards |
| `root` | Folder inside the archive that holds the app (`ripgrep-15.1.0-x86_64-pc-windows-msvc`); empty: the archive's top |
| `kind` | `zip`, or `program` for a single `.exe` |
| `commands` | At most 32 `{path, name}`: programs people can start by name in a terminal. `name` without `.exe` |
| `shortcuts` | At most 16 `{path, name, args}`: Start menu entries for all users |
| `uninstall_on_removal` | As in `desktop.applications@1`, default off |
| `mdm` | `sha256`, `size`, `architectures`, `app_id`, `components`, as in `desktop.applications@1` |

Paths are relative to `root`, with `/`, and must name a file of the archive. The server checks that at publish against the stored file.

### On the device

```text
C:\Program Files\MyDM Apps\<folder>\<version>\…     the unpacked files
C:\Program Files\MyDM Apps\<folder>\current         junction to the version in use
```

1. The package comes from the content store through the agent's cache; its SHA-256 is checked again right before unpacking.
2. The agent unpacks into `<version>.new` and renames it when every file is written, so a half unpacked version is never used.
3. It writes the change down, points `current` to the new version, then updates `PATH`, shortcuts and the entry under Installed apps. An interrupted change is finished or taken back in the next round.
4. The old version's folder is deleted when nothing in it is running any more, at the latest after a restart. **An update therefore never closes a program**, and a running one keeps its own files. The agent asks this by opening each file for writing, which Windows refuses for a program or library that is loaded; that a folder can be renamed says nothing (lab run, 25 Dec 2026).

Details:

- **`PATH`:** an app with `commands` gets one entry, `…\<folder>\current` (or the folder of its programs), at the **end** of the machine's `PATH`, so it can never take the place of a Windows program. A command whose name differs from its file is a hard link beside the file, so the program still finds its own libraries. If the machine's `PATH` would grow beyond 2047 characters, which some programs can't read, the setting is `failed` with that reason and `PATH` stays as it is.
- **Command names** another app of MyDM already uses are refused at publish with both apps named, and on the device the first one keeps the name.
- **Shortcuts and Installed apps** use the code of [web apps](web-apps-as-installable-apps.md) (`shortcut.rs`, `uninstall_values`).
- **Rights:** the folders inherit from Program Files, so people can read and run but not write.
- **Drift:** the agent keeps a list of the files with size, time and SHA-256. A missing or changed file is put back from the cache. Files an app wrote there itself are left alone and deleted with the version.
- **Updates** go through the update schedule, download rules and install plan gates like other apps. They need no question to the person, since nothing is closed.
- **Removal** takes away only what is written down: folders, the `PATH` entry, shortcuts and the entry under Installed apps.

```mermaid
stateDiagram-v2
  [*] --> unpacking: package checked
  unpacking --> ready: every file written, folder renamed
  unpacking --> [*]: failed, .new folder deleted
  ready --> current: junction, PATH and shortcuts moved
  current --> old: a newer version became current
  old --> [*]: nothing running in it, folder deleted
  current --> [*]: removed
```

### What an archive must not do

One check in `mdm-core` that staging, the server and the agent all run, before anything is written:

- no absolute paths, `..`, drive letters, `:` (alternate data streams), reserved names (`CON`, `NUL`, …), names ending in a dot or a space, or two names that differ only in case;
- no links and no encrypted entries; only stored and deflated files;
- at most 20,000 files, 4 GB unpacked and 200 characters per path. Sizes are counted while unpacking and not taken from the archive's own figures.

A `.7z` or `.tar.gz` stays in review; staging doesn't repack files, because the stored file should be the publisher's own.

### Approval, app control and origin

- The version page shows the archive's programs with their signatures, the commands and the shortcuts. Quarantine, malware scan, checksum rules and automatic approval work as today.
- **Needs review, never automatic:** a new version that adds a command or a shortcut, drops one, or whose main program loses its signature or changes its signer.
- The agent wrote every file itself, so the origin record and the list of approved programs are exact (`app_origin`, `app_files`), without an install trace. No folder rule is needed.

### Reading the feeds (staging)

- **Chocolatey** (`choco.rs`): `Install-ChocolateyZipPackage` with the checks for `Install-ChocolateyPackage`, `Get-ChocolateyUnzip` of a file in the package, and packages without a script that carry programs. `<program>.exe.ignore` means no command and `<program>.exe.gui` means a shortcut, as in Chocolatey. `Install-ChocolateyShortcut`, `Install-BinFile` and `Install-ChocolateyPath` with values the parser can read become shortcuts and commands. Anything else still goes to review with its reason.
- **winget** (`winget.rs`): `portable` with `Commands` or `PortableCommandAlias`; `zip` with `NestedInstallerType: portable` and `NestedInstallerFiles`.
- **Many programs, taken names** (Sysinternals Suite: 76 commands, 69 of them named like a 32-bit program beside the 64-bit one): a program whose name is another file of the archive keeps its own file name. Of more than 32 commands the list keeps one of each folder and those with another name than their file; the others lie in the same folders on `PATH` and start by their files' names. Agents check the limit of 32, so it stays. Versions read before that are read again (`READER` 5), approved ones too, with the same file.
- By hand: **Apps → Upload** takes a zip and asks for the root folder, commands and shortcuts, filled in from the archive.

### Elsewhere in MyDM

- Server: `ROLLOUT_TYPES`, `app_arch::DESKTOP_TYPES`, `app_details::apply`, `install_plan::named_items` and **Add to policy** learn the type.
- The App Store can't offer archive apps yet: `desktop.store_app@1` has a fixed list of formats, and a new value there would be `failed` on older agents. A store type for them follows if the owner wants it (decision 4).
- Windows 7 and later. Linux isn't covered: archives there have packages (`.deb`, `.rpm`) in almost every case.

### As built

Code: `mdm_core::archive_app` (the check, unpacking, the setting's rules), agent `archive.rs` and `plugins/archive_apps.rs`, `mdm_feeds::archive` (what a feed's package becomes), `mdm-api/src/archive_apps.rs` (publish check, upload by hand), console `archiveUpload.tsx`.

- A changed `PATH` reaches programs started after the person's next sign-in, or in a terminal opened after Windows reads it again; the agent doesn't restart anything for it.
- An app can come as an installer in one version and as a zip in the next. The setting type follows the version. A rollout never puts one in the other's place: the automatic one leaves the group where it is, and one started by hand says that the app has to be added to the policy again.
- Commands and shortcuts an admin changed in the policy are kept by a rollout, like silent switches. If the new version doesn't have such a program, the group stays on its version.
- The publish check reads the stored file. A file that is passed through from the feed isn't stored, so staging's check of the same file counts.
- A version an older staging left in review without a value is read once more (`reader` in `resolved`). It stays in review and says that MyDM can install it now; a person approves it.
- **Add to policy** offers these apps to install only, not in the App Store, as an upgrade or for virtual machines.

## Part 2: script packages

For the rest: an app whose installer needs steps of its own, written by the organization's admins. Setting `desktop.script_package@1`, for Windows and Linux:

| Field | Meaning |
| --- | --- |
| `name`, `version`, `action` | As above |
| `install`, `uninstall` | Approved versions from the [script library](remote-commands-and-scripts.md), stamped by the server with SHA-256 and size as for `mdm.script@1`. `uninstall` may be missing; the app can then not be removed, and the console says so |
| `detect` | How the device knows it is installed: a file with a minimum version, an Installed apps name, or a package name. Required |
| `timeout_minutes` | 5 to 120, default 30 |
| `mdm` | The package file the scripts use, `app_id`, `architectures` |

- The scripts run through the existing runner (`script_exec.rs`): own folder only SYSTEM or root can read, clean environment, whole process tree ended at the timeout. The package file lies beside the script, its path in `MYDM_PACKAGE`.
- **Success is the detection rule after the script**, not the exit code alone. Exit codes 3010 and 1641 mean a restart is needed.
- An install that fails is tried again after 1, 4 and 24 hours, then once a day, and never in every round.
- Permissions: `script.edit` as well as `policy.edit`, and the second admin's approval where `scripts.two_admin` is on.
- A feed never fills in this setting. **MyDM doesn't turn a community script into one**; the console shows the community script next to the empty form as reading material.

## Older agents and servers

- Older agents report both types `unsupported`, which counts as compliant. **Add to policy** says how many devices of the group have an agent that can't install the app yet (`setting_types` in the inventory).
- Apps now in review for this reason are read again once after the server update, so an admin finds them ready for approval. Nothing is approved by itself.
- No migration is expected: `app_upstream_versions` already keeps the converted setting as JSON. To be confirmed when building.

## Tests

- `mdm-core`: archives with every forbidden kind of name, wrong sizes, too many files, a zip bomb.
- `choco.rs` and `winget.rs`: fixtures of each shape, and ten popular packages by hand against the live feeds.
- Agent with `FakeSys`: install, update while a program runs, interruption at each step, drift, removal, a full `PATH`, a command name in use.
- Windows 11 lab VM: ripgrep (Chocolatey and winget), Sysinternals Suite and one app with a shortcut; update while running; App Control enforced; an ordinary user can't write there; removal leaves nothing behind. Windows 7: one app.
- Script packages: install, detection failing after exit code 0, timeout, retry times, removal, on Windows 11 and Ubuntu.

## Build steps

1. `zip` with a nested MSI or EXE installer in winget: staging takes the installer out of the archive and the app becomes an ordinary `desktop.applications@1`. No agent change.
2. Archive check, setting and agent plugin.
3. Chocolatey and winget conversion, upload by hand, console.
4. Script packages, as a change of its own.

## Decisions for the owner

1. **No community scripts on devices.** Recommended: yes, archives are declared and unpacked by the agent, and everything else needs a script of your own.
2. **Place and `PATH`.** Recommended: `C:\Program Files\MyDM Apps`, with commands on the machine's `PATH` for everyone, at its end.
3. **Script packages now or later.** Recommended: steps 1 to 3 first, step 4 once an app is found that needs it.
4. **Archive apps in the App Store.** Recommended: later, as a setting type of its own.
