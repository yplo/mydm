# Windows group policy without a domain

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


No Windows Server or Active Directory is needed. Every Windows PC has local group policy, and the agent writes it directly; the MDM replaces the domain as the way policy is distributed.

**How the agent applies it:**

- **Administrative Template settings:** the agent writes the local `Registry.pol` files (machine and user, under `C:\Windows\System32\GroupPolicy`) itself, using Microsoft's documented file format, then triggers a policy refresh. No LGPO tool is needed, and settings show up in the Local Group Policy Editor and `gpresult` as normal policy.
- **Per-user targeting:** on Pro and above, separate local policies for administrators, non-administrators and specific users (multiple local group policy objects), so one shared PC can have different rules per user or per MDM group.
- **Security settings:** password and lockout policy, user rights and security options through a security template (`secedit`); audit policy through `auditpol`.
- **Startup, shutdown, logon and logoff scripts:** through local policy.

**Policy refresh (gpupdate) without a domain:**

- `gpupdate` and background refresh work on non-domain PCs; they process the local policy the agent writes.
- After each change the agent triggers the refresh itself through the same Windows function `gpupdate` uses (`RefreshPolicyEx`): machine policy from the agent service, user policy from the user-session helper in each signed-in session. An admin can also trigger "refresh policy now" from the console.
- The background refresh interval (default 90 minutes with a random offset) can be set through local policy like any other setting.
- Settings that only apply at sign-in or restart (for example folder redirection) go through the normal install prompt, with snooze limits and a deadline.
- The agent's own drift check runs regardless, so a policy changed locally is put back even between refreshes.

**Keeping policy definitions current by syncing them from clients:**

- Each Windows agent reports the ADMX and ADML template files in its `C:\Windows\PolicyDefinitions` folder, by hash. Windows updates and some app installs add or update these, so clients often have newer templates than any central copy.
- New or changed templates are uploaded once (deduplicated by hash) into a central template store per tenant, recording which Windows builds and app versions provide each one.
- The console always offers the newest definitions, and each policy shows where it is supported: for example "available on 85% of this group; missing on Windows 10 21H2 devices", taken from the templates' own supported-on data and the reported files.
- When templates for the same policy differ between versions, the newest is used for editing, and older devices only receive the parts they understand.
- Templates can also be added through the staging bundle: Microsoft's Windows, Edge and Office template packages, Chrome, Firefox and other vendors' templates. The console's language follows the tenant, falling back to English.

**Syncing existing policy from clients:**

- The agent reports each device's current policy: local `Registry.pol` contents, security template export, audit policy and, on domain-joined PCs, the domain's resulting policy (`gpresult`).
- **Capture as MDM policy:** an admin picks a well-configured reference PC and turns its current local policy into a new signed MDM policy in one step.
- **Drift and conflicts:** the console shows where devices differ from their MDM policy, and flags settings a domain policy overrides on domain-joined PCs.

**Importing GPOs:** backups from an existing domain (GPMC backups) and Microsoft's security baselines, which ship as GPO backups, can be imported and converted into MDM policy.

**What local policy can't do, and what replaces it:**

- **Group Policy Preferences** (mapped drives, printers, shortcuts, scheduled tasks, environment variables, files) only work from a domain, so the agent provides them as its own settings, applied by the service or the user-session helper. Mapped drives and shortcuts: [build spec](#build-spec-network-drives-and-shortcuts) below; the others are not specified yet.
- **Windows Home** doesn't process local group policy; only some registry-based policies work there, and the console marks this.
- **Domain-joined PCs:** domain policy overrides local policy; conflicts are flagged rather than fought over.

**Console:** a group policy editor with the familiar folder tree, explanations and supported-on details from the synced templates, search across all policies, and per-device resulting policy views.

## Build spec: network drives and shortcuts

**Status: waiting for the owner's approval** (written and built 27 Dec 2026 on `feature/windows-drives-shortcuts`; not compiled or lab-run at that time). Security-relevant: new fields on the local socket, connections made with the person's sign-in, and files written into the folders for all users. Contract: [§74](../contracts/v1.md).

Two setting types for Windows, both a list, both off until a policy has them. Checks are in `mdm_core::mapped_drives` and `mdm_core::shortcuts`; the server runs them at publish and the agent again before it acts.

### Who does what, and why

| | Network drives | Shortcuts |
| --- | --- | --- |
| Done by | The tray, as the person | The service |
| Why | A drive letter belongs to one sign-in session, and only there does Windows use the person's own sign-in | Everyone gets the same ones, and only administrators can write the folders for all users |

Other ways to map drives, and why not:

- **`Network` keys written into each person's registry** take effect only at the next sign-in, miss people whose profile isn't loaded, look exactly like drives people made themselves, and stay behind when MyDM is removed.
- **The service borrowing the person's token** makes a SYSTEM process wait, for minutes, on servers a policy names.

### Network drives: `windows.mapped_drives@1`

| Input | Rule |
| --- | --- |
| `letter` | `D` to `Z`; never A, B or C; once per setting |
| `path` | `\\server\share` or a folder below it, at most 240 characters; a host name or IPv4 address; no `\\?\` or `\\.\`, no WebDAV (`server@SSL`, `DavWWWRoot`), no `IPC$`, `..`, variables or reserved names |
| `label` | Optional, at most 32 characters |
| `reconnect` | Default on: connect again when the drive was disconnected during the session. Off: once per sign-in |

1. The service passes the list from the verified policy to the tray (`Status.mapped_drives`). When several settings use a letter, the first one wins.
2. The tray checks each entry again and connects it with `WNetAddConnection2W`: no name, no password, no prompt, and `CONNECT_TEMPORARY`, so Windows saves neither the drive nor a sign-in, and signing out ends it whatever happens to the tray.
3. What it connected goes into `%LOCALAPPDATA%\MyDM\drives.json` under the number of the sign-in session. Only a drive that is listed there, still has the same address and isn't remembered by Windows is ever disconnected, and never by force.
4. The name in Explorer is the value `_LabelFromReg` of the person's own `MountPoints2` key. It is set once, a rename by the person stays, and the earlier value comes back with the setting gone.
5. The tray reports each letter's state (`drives_report`), and the setting's state follows from the reports of the last two and a half minutes.

```mermaid
stateDiagram-v2
  [*] --> connected: the share answers
  [*] --> letter_taken: a disk or the person's drive has the letter
  [*] --> unreachable: no answer
  [*] --> refused: sign-in or access refused
  unreachable --> connected: tried again after 1 to 15 minutes
  refused --> connected: tried again after 1 to 6 hours
  letter_taken --> connected: the letter is free again
  connected --> disconnected: taken away, reconnect off
  connected --> in_use: new address while files are open
  in_use --> connected: files closed
```

(`DriveState` in `mdm_core::mapped_drives`, moved by `Engine::one` in `ui/mdm-tray/src/drives.rs`.)

| Case | Setting's state |
| --- | --- |
| Connected; nobody signed in; no tray | `compliant` (the last two say so) |
| Share unreachable, or it refuses the person | `compliant`, with the letters in the detail: a laptop on the train isn't misconfigured |
| Letter in use by something else | `pending`, with the letter |
| Value the agent can't accept | `failed`, nothing changes |

The detail names letters only, never people. A refused sign-in is repeated once an hour at most, so nobody's account gets locked.

### Shortcuts: `windows.shortcuts@1`

| Input | Rule |
| --- | --- |
| `name` | One file name of at most 80 characters, no path, no reserved name; once per setting |
| `target` | A full local path, `\\server\share\…`, or an `https://` address without a user name. No variables |
| `arguments` | Only for a local `.exe`; at most 1000 characters |
| `icon`, `icon_index` | A local `.ico`, `.exe` or `.dll` |
| `places` | `desktop` (`C:\Users\Public\Desktop`), `start_menu` (the Start menu for all users); not the Startup folder, which would start programs |

- A local target becomes a `.lnk`. While the target isn't on the PC, nothing is written and the setting is `pending`.
- A share becomes a `.lnk` that hands the address to Explorer, so the service (SYSTEM) never contacts the share.
- A web address becomes a `.url` file.
- `%ProgramData%\MyDM\shortcuts.json` lists each file the agent made, with its setting and hash. A file is written down before it is made, so a crash leaves nothing without an owner; a new enrollment keeps the list, and any setting may then take those files over.
- A file that isn't in the list is never replaced or deleted: `failed`, and the other shortcuts are still made. A name another shortcuts setting holds: `pending`.
- A changed or missing file is written again in the next round.

### Undo, unenrolling, older agents

- Removing a setting or unenrolling disconnects the tray's drives and deletes the listed shortcuts. Neither type is hardening, so neither stays with "keep the hardening".
- Older agents report both `unsupported`, which counts as compliant. An older tray beside a newer service ignores the list; a newer tray beside an older service leaves drives alone.
- Windows 7: the tray loads `mpr.dll` when a policy first has drives, so no new import. Everything else it uses is in Windows 7.

### Not covered

- Variables such as the person's name in an address (home folders), drives or shortcuts for some people only (use groups that follow people), other accounts for a server, printers, scheduled tasks.
- Programs started as administrator don't see the drives: they have a sign-in session of their own, and MyDM doesn't change Windows' `EnableLinkedConnections`.
- Windows signs in to every server a policy names, as with any mapped drive. An address outside the organization's network is not refused.
