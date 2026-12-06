# Remote user profiles and network home folders

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Admins can add extra user profiles to a device remotely, for example for shift workers sharing a PC or a shared tablet, and on Windows and Linux can place each user's home folder on a configured network share.

**Provisioning profiles:**

|  | What the MDM can create | Notes |
| --- | --- | --- |
| Windows | Local user accounts with group membership (Users or Administrators), a one-time password the user must change, and the profile created at first sign-in | Removing a profile can delete it or archive it to the share first |
| Linux | Local users with groups and a home directory, created by the agent | Same removal options |
| Android (fully managed) | Secondary users on devices that support several users, and ephemeral users whose data is erased when they sign out, for shared tablets | Many phones allow only one user; the console shows each model's limit. Not available on work-profile devices |

- Profiles can be assigned per device, or per group through a `user_profiles` policy setting (for example "every shared PC gets profiles for the Night Shift group").
- With OIDC, a profile can be created for a user the moment they're assigned to a device; unassigning removes or archives it.

**Network home folders (Windows and Linux):**

|  | Options |
| --- | --- |
| Windows | Home folder on an SMB share (mapped to a drive letter); folder redirection of Documents, Desktop, Pictures and Downloads to the share, with Offline Files so they stay usable when the share is unreachable; roaming profile path for the whole profile (Pro editions and above) |
| Linux | Home directory mounted from the share at sign-in: NFS through autofs, or SMB through pam\_mount; local cache of recent files optional |
| Android | Not applicable |

- **File shares** are defined once in the console (server, share, protocol, path template such as `\\files\home\{username}`, how users authenticate) and referenced by profiles and policies.
- **Authentication without a domain:** the share must accept the same user name and password as the device account. Where there's no directory, the MDM creates a matching account on the NAS with its own random password, stored on the device by the agent (see Creating home folders on a Linux NAS).
- **Creating folders:** the MDM creates each user's folder on the share with the right permissions when the profile is provisioned (see below).

**Which file servers work:** any SMB server, not only Windows Server: a Linux server running Samba, or a NAS (for example Synology, QNAP or TrueNAS) with SMB 2 or 3 enabled. Folder redirection, Offline Files and home drives work with all of them. For roaming profiles, the share must allow each user to own their folder; if the NAS can't keep Windows ownership, the agent turns off Windows' ownership check for roaming profile folders. Linux devices use the same NAS over NFS or SMB.

**Creating home folders on a Linux NAS:**

- **Done by the server, not the devices:** `mdm-worker` creates each user's folder when a profile is provisioned, so no device ever holds an admin credential for the NAS.
- **How it connects:** over SSH with a key limited to one forced command, a small `mdm-homes` helper script installed on the NAS that can only create, set permissions on, set quotas for, archive and remove user folders under the configured base path. Vendor APIs (Synology DSM, TrueNAS) can be used instead where available.
- **What it sets up:** the folder (for example `/volume1/homes/{username}`), owner and permissions so only that user (and backup) can read it, an optional per-user quota, and the matching Samba account on the NAS.
- **Credentials without a directory:** the MDM generates a random share password per user, sets it on the NAS through the helper, and the agent stores it in the device's credential store (Windows Credential Manager, or a root-only key file used by the Linux mount). Users never type it, and it's independent of their device password, so a password change on the device doesn't break the share. The MDM rotates it on a schedule.
- **Removal:** when a profile is removed, the folder is archived to a configured path or deleted, after the final sync.
- **Where a directory exists:** with Active Directory or LDAP, the NAS uses that for authentication and the helper only creates folders.

**Generic sync when SMB or NFS isn't suitable:**

Where SMB or NFS home folders don't fit (the NAS can't support them properly, or devices are often off-site), files live on the MDM's own file service and devices keep only a local cache. The remote copy is the master; the device holds what the user has opened recently or pinned, and fetches the rest on demand.

**Remote storage, `mdm-files`:** a service in the `mdm` container that stores each user's files as content-defined chunks, kept once by hash, with file versions. Chunks live on a local volume, on a NAS mounted by the server (one service account, so the NAS only needs to be plain storage), or on an S3-compatible store on the NAS.

**Windows: Files On-Demand through the Cloud Files API**

The agent's user-session helper registers `mdm-files` as a Windows cloud sync provider using the Cloud Files API, the same Windows interface that OneDrive's Files On-Demand is built on. This doesn't use Microsoft's OneDrive service, which would need the internet; it gives the MDM's own storage the same experience:

- Every file appears in File Explorer as a placeholder with its real name, size and dates, and status icons: online-only, available locally, or always kept on this device.
- Opening an online-only file downloads it on the spot, with progress shown by Windows; apps see a normal file.
- "Always keep on this device" and "Free up space" are on the right-click menu; admins can pin folders by policy (for example Desktop and Documents on laptops).
- Documents, Desktop and Pictures are moved into the sync root (known-folder move), so apps save there as usual.
- Windows Search can still find files by name and properties, including online-only ones.
- **Offline Files is different:** Windows Offline Files works only with SMB shares, so it stays the offline cache for the SMB option and isn't used with `mdm-files`.

**Linux: the same model through FUSE**

The agent mounts the user's remote files as a folder (Rust `fuser`), backed by a local cache. Opened files download on demand, folders can be pinned for offline use, and file managers see ordinary files.

**The local cache:**

- Holds recently used files, pinned folders and any changes not yet uploaded.
- Its size comes from the storage budget (default share of the 80% rule, settable per group). When it fills, the least recently used files that are already safely uploaded are freed first; pinned files and unsynced changes are never freed.
- **Offline:** cached and pinned files keep working and edits queue for upload; online-only files show as unavailable until the server is reachable again. Laptops should therefore pin their working folders.

**Sync behaviour:**

- Only changed chunks travel, so editing part of a large file sends only that part; transfers resume after interruptions and follow the roaming, metered and user-pause rules.
- **Conflicts:** if a file changed in two places, both are kept, and the second gets a name like "Report (conflict from PC-12, 25 Nov).docx"; the user is notified.
- **Version history and recycle bin:** 30 days by default; users restore from the company portal or Explorer's version list, admins from the console.
- **Quotas and exclusions:** per-user quotas, exclude patterns for caches and temp files, bandwidth limits.
- **App settings:** selected application settings folders can sync at sign-in and sign-out; a full Windows roaming profile (including the registry hive) still needs an SMB share.
- **Security:** each user reaches only their own files, using the device certificate plus the user's token; optional per-user encryption at rest; restores and admin access are audited.

**Which to choose:** `mdm-files` is the most portable and easiest to secure, since it needs nothing from the NAS beyond disk space and reuses the MDM's certificates, roles, audit and storage controls. SMB with Offline Files stays the choice when full Windows roaming profiles are required.

**Roaming profile compared with cloud files:**

A roaming profile copies a user's whole Windows profile to and from a share at sign-in and sign-out; cloud files sync only the user's files, continuously.

|  | Roaming profile (SMB) | Cloud files (`mdm-files`) |
| --- | --- | --- |
| App and Windows settings in the registry (theme, wallpaper, app preferences, per-user drives and printers) | Yes | No |
| App data in AppData\\Roaming | Yes | Only selected folders, synced at sign-in and sign-out |
| AppData\\Local (for example Chrome's profile, caches) | No | No |
| User certificates and saved credentials | Yes | No; the MDM pushes certificates by policy |
| Documents, Desktop, Pictures | Yes, unless redirected | Yes |
| Other folders | Only inside the profile | Any folder chosen |
| When it syncs | Sign-in (download) and sign-out (upload) | Continuously, file by file |
| Large data | Slow sign-ins, everything copies | Files download only when opened |
| Offline | Cached copy, upload at next sign-out | Pinned and cached files work, edits queue |
| Same user on two PCs at once | The last sign-out overwrites the other | Changes merge; clashing edits kept as two copies |
| Version history and recycle bin | No | Yes, 30 days by default |
| Off-site | Needs the share reachable (or VPN) | Works over HTTPS, edge caches and the mesh |
| Mixed Windows versions | Profiles move badly between versions | No issue |
| Needs | SMB server or NAS | Only the MDM |

**Recommendation:**

- Use cloud files for user data in most cases.
- Let MDM policies set Wi-Fi, certificates, printers and app configuration, which makes every device consistent anyway; optionally sync a few app-settings folders at sign-in and sign-out.
- Use a roaming profile only where users move between shared PCs and need their full personal desktop and app settings to follow them, and pair it with folder redirection or cloud files so the profile stays small and sign-in stays fast.

**When the share isn't available:**

Users must still be able to sign in and work when the file server or network is down, without losing changes. Each platform keeps a local copy and syncs when the share returns.

| Situation | Windows | Linux |
| --- | --- | --- |
| Recommended setup | Folder redirection with Offline Files in always-offline mode: users always work on the local copy, which syncs in the background. Full roaming profiles only on each user's primary computers | Sync mode (default): a normal local home directory that the agent syncs to the share in both directions. Mount mode only for desktops on a reliable network |
| Share down at sign-in | The locally cached profile and offline folders are used; sign-in doesn't wait longer than a set time (default 30 seconds) | Sync mode: nothing changes for the user. Mount mode: the agent falls back to a local home and merges it back when the share returns |
| First sign-in with the share down | Normally Windows would use a temporary profile that is discarded at sign-out. The agent prevents this by creating the profile while the share is reachable at provisioning time; temporary profiles can be refused by policy | A local home is created and uploaded when the share comes back |
| Changes while offline | Kept in the local copy and uploaded automatically when the share returns | Same, by the agent's sync |
| Same file changed in two places | Conflicts appear in Windows Sync Center and as an agent notification; both versions are kept | The newer file wins and the other is kept as a conflict copy next to it |
| Share down at sign-out | Roaming profile upload is retried at the next sign-in or in the background; the local copy is kept, never deleted | Sync retries with the usual backoff |

**Making it visible:**

- Users get a native notification: "Working offline — your files will sync when the file server is back", and a notice if conflicts need a decision.
- The settings view shows last successful sync, pending changes and conflicts.
- The console lists users whose profiles or folders haven't synced for longer than a set time (default 3 days), with alerts and a webhook event.

**Safeguards:**

- The local cache is never deleted while it holds unsynced changes; it counts toward the storage budget, and the console warns before it gets full.
- Removing a profile with unsynced changes waits for a final sync, or needs an admin to confirm data loss.
- **Configurable per group:** recommended or full roaming mode, sync or mount mode on Linux, sign-in wait time, whether temporary profiles are allowed, conflict handling, and the unsynced-alert threshold.

**APIs:**

- `POST /api/v1/devices/{id}/profiles` — create a profile (user name, display name, groups, password mode, home folder settings)
- `GET`, `PATCH`, `DELETE /api/v1/devices/{id}/profiles/{profile}` — list, change (for example move the home folder to another share) and remove
- `GET`, `POST`, `PATCH /api/v1/file-shares` — manage share definitions
- Webhook events `device.profile_created`, `device.profile_removed`

**Control:** needs the `device.profiles` permission; creating admin-level profiles needs a second admin's approval; passwords are never stored after the one-time handover; every change is audited and appears in the device timeline.
