# Ransomware protection

Stops programs that go through folders and destroy many files quickly: the agent notices the pattern, ends the program, blocks its file and reports to the console. Asked for by the owner on 12 Dec 2026 ("Block and terminate apps which attempts to iterate and write files with high cpu"). Windows 10/11 and Server, and Linux. Branch `feature/ransomware-protection`; contract §47; migration `20261212000400`. **Security path**: the agent ends and blocks programs by itself and can cut a device off the network; the owner reviews it before the merge.

<!-- toc:begin -->
**Contents**

- [What it can and can't do](#what-it-can-and-cant-do)
- [What is watched](#what-is-watched)
- [Signs and points](#signs-and-points)
- [Decoy files](#decoy-files)
- [What happens to the program](#what-happens-to-the-program)
- [Incidents on the server](#incidents-on-the-server)
- [Older agents](#older-agents)
- [Build steps and exit tests](#build-steps-and-exit-tests)
- [Decisions (defaults; the owner can change any)](#decisions-defaults-the-owner-can-change-any)
<!-- toc:end -->

## What it can and can't do

- It **limits the damage**. The first files are lost before a program gives itself away, usually some tens of files. It is not a backup and the guide says so.
- **High CPU use and many writes alone describe a compiler, a photo converter and a backup as well as ransomware.** So speed and CPU are two signs among several, and by default a program is stopped only when its files are also being destroyed. The option `stop_fast_writers` acts on speed and CPU alone, as the request was worded; it is off by default because it ends honest programs too.
- A program with administrator rights can stop the agent or its event session. Service protection (contract §26) and app control's allow lists make that harder; this is one more layer, not the only one.
- No kernel driver. A Windows minifilter could hold back each write, but needs a driver signed by Microsoft. The design keeps detection apart from the watcher, so one can be added later.

## What is watched

People's home folders (`C:\Users\*`, `/home/*`, `/root`) and the policy's `extra_folders`. Left out: the policy's `ignored_folders`, the agent's own folders, and folders programs use for themselves: caches, browser profiles, `AppData`, `node_modules`, `target`, `.git`, `.cargo`, dot folders in Linux homes, temporary folders.

| | Windows | Linux |
| --- | --- | --- |
| Source | ETW: the kernel's file and process providers, as the install trace uses (`install_trace.rs`), in a session of its own | fanotify `FAN_CLOSE_WRITE` on every real file system, `FAN_OPEN_EXEC` for process starts |
| Delay | about a second (the event buffers are handed over once a second) | milliseconds |
| Who did it | process ID of the open | process ID of the event; starts are remembered, since a short-lived program may be gone when its write is read |
| File content | read by path on the agent's worker | read through the event's own file descriptor |
| Not seen | content of files on network shares (the service has no access as the person); their names and speed are | renames without a write; writes to network mounts made by other machines |

Work is counted per **program group**: the same program started by the same parent, so worker processes and a script that starts `openssl` once per file count together.

## Signs and points

Only **critical files** count (owner, 12 Dec 2026): documents, tables, slides, mail, pictures, recordings, drawings, archives, databases, virtual disks, keys and password stores (`CRITICAL` in `mdm_core::ransomware`). **Development files don't**: source code, build output, scripts, settings files and logs, which compilers, formatters and `git` rewrite by the hundred. A file keeps the type it had before it was renamed: `plan.docx.locked` is a document, `main.rs.locked` is source code. The price: a program that destroys nothing but source code is only noticed when it changes a decoy file. `.json`, `.xml`, `.html` and `.sql` count as development files.

**Compilers don't count either** (owner, 12 Dec 2026): compilers, assemblers and linkers (`COMPILERS`), as long as they are signed or the distribution's own and lie where standard users can't write, since anybody can call a program `gcc`. Their files (`.o`, `.obj`, `.lib`, `.dll`, `.pdb`) never count, whoever writes them, which also covers toolchains in a person's folder such as rustup's. The exemption ends when documents are scrambled or a decoy is changed, which no compiler does. `make`, `cmake` and `msbuild` run scripts and are judged like any program.

Of those, only **existing files of a person** count: a document that was rewritten in place, replaced by another file while the original disappeared, or renamed. New files (a download, a build, an export) never count. `mdm_core::ransomware` holds the rules, without any OS code, so they are tested on every platform.

A group is looked at once it has changed `files` existing files within `window_seconds`, or 3 files when one was a decoy. A slower program is caught by a second window: four times as many files within ten minutes, of which 80 % were destroyed.

| Sign | Points |
| --- | --- |
| **Content destroyed** in at least half of the files read: the type's header is gone (a `.docx` that no longer starts like a ZIP, a text file that is no longer text) and what is there looks random | 50 |
| A **decoy** was changed | 40 |
| **New ending**: most files got an ending that isn't a known type; 35 when they all got the same one | 25–35 |
| The same **note** (`.txt`, `.html`, `.hta`) written into three or more folders | 15 |
| Changes in three or more **folders** (the walking) | 10 |
| **High CPU use**, from `cpu_percent` of one core | 10 |
| The program lies where **standard users can write** | 10 |

Acted on from 60 points; 75 at low sensitivity, 50 at high. At least one of the first three signs is needed, whatever the total, unless `stop_fast_writers` is on.

Compression is told apart by its header: `gzip` turns `notes.txt` into `notes.txt.gz`, which looks random but starts like a gzip file, so nothing was destroyed and the ending is a known one.

```mermaid
flowchart TD
  W[File changed] --> P{Existing file of a person,<br/>not in a left-out folder?}
  P -- no --> X[Ignored]
  P -- yes --> G{Enough files in the window,<br/>or a decoy?}
  G -- no --> X
  G -- yes --> A{Program allowed<br/>or part of MyDM?}
  A -- yes --> X
  A -- no --> S{Points reach the limit<br/>and files destroyed, renamed or decoy?}
  S -- yes --> M{Mode}
  S -- no --> F{Fast, high CPU, several folders,<br/>not installed for the computer?}
  F -- no --> X
  F -- "yes, stop_fast_writers" --> M
  F -- "yes, option off" --> R[Report only]
  M -- audit or learning --> R
  M -- enforce --> T[End, block, report, isolate if set]
```

## Decoy files

With `decoy_files` the agent puts decoys **where a scan starts** (owner, 12 Dec 2026): in each person's home folder, in Desktop, Documents, Downloads, Music, Pictures and Videos below it, and at the top of every folder in `extra_folders`. Each place gets two things, both hidden:

- three to six loose documents, for programs that do a folder's files before the folders in it. Three changed decoys are enough to act, so such a program can be stopped before it reaches a real file;
- a folder with four to seven documents, for programs that go into folders first.

**Everything is random** (owner, 12 Dec 2026): the names of files and folders, their number, content, size and dates, different on every device and in every place. Nothing in them names MyDM, so a program that knows MyDM can't pick them out by a name, a hash or a date. What stays recognisable: they are hidden, their names sort to the front, and the creation time Linux keeps and the date of the folder are the real ones.

Only the agent's list (`Decoy` in `ransomware.json`, in the state folder that only SYSTEM, administrators and root can read) says which files are decoys. A file goes on the list before it is made, so a crash leaves none behind that nobody knows. `mydm-agent decoys` prints the list to an administrator.

The names start with digits or signs that sort before letters, which is the order NTFS lists a folder in and many programs walk it in. Linux file systems such as ext4 list files in an order nobody can choose, so there a program that doesn't sort meets the decoys somewhere along the way. In a shared folder on Linux the decoys get its owner and rights, so a program running as any of its users can touch them. A place whose changes don't count (`ignored_folders`) gets none, and neither does a share on another machine.

The agent makes them through handles that don't follow links, only ever creates new files, removes only files whose content is still its own (by SHA-256), and takes them away when the setting goes. For a decoy that is missing or was changed it makes a new one under another name; the changed one is left as a trace of what happened.

## What happens to the program

1. **Suspend** the group, so it stops while the agent finds out what it is (SHA-256, signer or package, parent, person).
2. **End** it. The parent goes as well when it is the script or program that keeps starting workers. Never ended: the kernel, processes whose end stops the OS (Windows' critical processes, `init`, `systemd` and the session's own services) and the agent. If one of those is the source, the incident says **not stopped**.
3. **Block** its file with `block_program`: Windows denies execution in the file's permissions, Linux refuses the start with fanotify (`FAN_OPEN_EXEC_PERM`), and both end a copy with the same SHA-256 when it starts. System components and script interpreters (PowerShell, Python, `sh`) are ended, never blocked, because the OS or other software needs them; for an interpreter the incident names the script.
4. **Report** to the server at once, or when the device is next online.
5. **Cut off** the device with `isolate`: only MyDM's server and the name and address servers stay reachable. It ends after `isolate_minutes`, on an admin's release, or when the setting goes. It survives a restart. Windows uses block rules of the firewall, which win over allow rules, and checks that the firewall is on; Linux an nftables table of its own.

`audit` mode and the learning days do step 4 only. A program reported while learning is **not** allowed by itself: ransomware that is already on the device would otherwise teach the agent to let it through.

`controlled_folder_access` sets Microsoft Defender's own protection (`Set-MpPreference -EnableControlledFolderAccess`), reads back what Windows made of it, and puts the old value back when the setting goes. Where Defender isn't the active antivirus the setting says so.

## Incidents on the server

`POST /device/v1/ransomware/incidents` stores an incident once per ID in `ransomware_incidents`. It holds the program, what was done, the points with their reasons, the number of files and folders, up to ten example paths and the person's account. File names can be personal, so incidents have their own permission (`ransomware.view`), are kept for `ransomware.retention_days` (default 365) and never carry file contents or command lines.

```mermaid
stateDiagram-v2
  [*] --> open: device reports
  open --> resolved: admin resolves as malicious, false_alarm or test
  resolved --> open: admin reopens
```

Admins see a **warning on every console page** while incidents are open, and the page **Ransomware** lists them with the program, reasons, example files and device. From there, with `ransomware.manage`:

- **Release** the program on that device (after a false alarm), **cut off** or **reconnect** the device: signed command `ransomware_action`, audited.
- **Resolve** with a reason, or reopen.

MyDM has no e-mail or webhook alerts yet (docs/design/rest-api-and-webhooks.md). `GET /api/v1/ransomware/incidents?status=open` and `mydmctl ransomware list` serve monitoring systems until then.

## Older agents

A new setting type, so older agents report `unsupported`, which counts as compliant. A new agent on an older server keeps its incidents and tries again. Windows 7 to 8.1 and FreeBSD report `unsupported`.

## Build steps and exit tests

1. `mdm_core::ransomware`: rules, content check, wire types. Tests: encryptors (in place, copy and delete, rename, partial, slow), and what must not be caught (zip, gzip, git checkout, compiler, photo batch, log rotation, sync download).
2. Agent: watchers, response, decoys, isolation, Defender; plugin with undo.
3. Server, console, `mydmctl`, guide `docs/RANSOMWARE-PROTECTION.md`.
4. Lab on the Windows 11 and Ubuntu VMs with a harmless encryptor (`server/deploy/lab-ransomware-sim.*`) that works only in folders holding its own marker file: caught in enforce, reported in audit, released after a false alarm, isolation on and off, offline run reported later; `zip`, `git` and a compiler run untouched.

## Decisions (defaults; the owner can change any)

| Question | Default |
| --- | --- |
| Stop on speed and CPU alone? | No, report only. `stop_fast_writers` turns it on |
| Mode of a new policy | Only report |
| Files before it acts | 20 in 10 seconds |
| Cut the device off? | Off |
| Who may release a program | Owner, Admin, Helpdesk and Auditor may view; Owner and Admin may release, resolve, cut off |

Later: undo of lost files from shadow copies, commands that delete shadow copies or backups as a sign of their own, SMB shares watched on the server side, eBPF on Linux.
