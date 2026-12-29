# Erase Windows and Linux devices

Build spec, **approved by the owner on 19 Dec 2026** with both recommended defaults; being built (contract §53). Owner, 19 Dec 2026: "Windows can use reset pc, while linux can do reimaging". Security path: it erases disks, so the code needs the owner's review too.

Today the Windows and Linux agents answer the command `wipe` with `unsupported`, so a replaced PC can only be retired: it loses its access, and keeps its accounts, files, settings and agent.

<!-- toc:begin -->
**Contents**

- [What it does](#what-it-does)
- [Where an admin meets it](#where-an-admin-meets-it)
- [How it runs](#how-it-runs)
- [What the reset leaves](#what-the-reset-leaves)
- [Compatibility](#compatibility)
- [Order of work](#order-of-work)
- [Decisions (owner, 19 Dec 2026)](#decisions-owner-19-dec-2026)
<!-- toc:end -->

## What it does

| | Windows 10 and 11 | Linux with GRUB (Debian, Ubuntu and RHEL families) |
| --- | --- | --- |
| How | Windows' own **Reset this PC, remove everything**, started by the agent | The agent restarts the PC once into the installer of a network boot profile |
| Removed | Every account, file, app and setting, MyDM included | The whole disk the profile installs on |
| Afterwards | Windows' first-start screens, not enrolled | A fresh system from the profile, enrolled as a new device in the profile's group |
| Needs | Windows' recovery environment turned on, mains power on a laptop | A boot profile for the same system, the MyDM server reachable, wired network |

Where that isn't possible (Windows Server, Windows 7 to 8.1, FreeBSD, image-based systems such as Yocto and bootc, other boot loaders, an older agent), the console says why and offers only **Retire without erasing**. A device that hasn't reported that it can be erased counts as "can't", never as failed.

All internal drives are overwritten once as well ([What the reset leaves](#what-the-reset-leaves)). That is still not a certified data erasure: an SSD keeps spare cells that no program can reach.

## Where an admin meets it

- **Replace device:** "erase now", "erase once the new one is enrolled" and "erase after the overlap" become real choices for PCs that can be erased. For the others only "retire" is offered.
- **Device page, Wipe:** the same, with the device's name typed to confirm. Linux asks for the boot profile.
- Permissions: `device.wipe`, and for Linux also `boot.approve`, because it starts an installation. Both within the caller's device groups.

## How it runs

```mermaid
sequenceDiagram
    participant A as Admin
    participant S as Server
    participant D as Old PC
    A->>S: Erase, device name typed
    S->>D: signed wipe command
    D->>D: checks (power, recovery, boot loader)
    alt a check fails
        D->>S: failed, with the reason
        S->>A: nothing was erased
    else ready
        D->>S: done: the erase is starting
        S->>S: record retired, certificate revoked
        D->>D: Windows resets, or Linux restarts into the installer
    end
```

1. The agent reports `erase` in its `mdm` inventory section: how it can be erased, or the reason why not. The server offers and sends the command only to devices that say how.
2. **Checks come first and change nothing.** If one fails the answer is `failed` with the reason, and the device stays enrolled.
3. The agent reports `done` **before** the point of no return, because afterwards it no longer exists. If that report can't be delivered, it doesn't start, removes what it prepared, and tries again at the next sync until the command expires.
4. **If the PC comes back** with its old certificate, the erase didn't finish. The server shows the retired record as **Erase not finished**. The agent repeats the last step by itself, three times in all within a day. (The approved spec had the server send the command again through the recovery path; as built the agent does it alone, so the server never has to accept a revoked certificate.)

**Windows:** the agent calls the reset through Windows' management interface (`MDM_RemoteWipe`, method `doWipeProtectedMethod`): **Remove everything** with **Clean the drive**. Microsoft says it fully cleans the internal drive, and unlike `doWipeMethod` Windows keeps trying after a power cut until the reset is done. Microsoft also warns that on some PCs it can leave the PC unable to start, and if an interrupted reset can't roll back, Windows must be reinstalled. Until 23 Dec 2026 the agent used `doWipeMethod` for that reason; the owner chose the drive-cleaning reset on 23 Dec 2026 ("Change to dowipeprotected"), after the measurements below. The overwrite after the reset stays as a second pass until a trial shows what the drive-cleaning reset leaves.

**Linux:** the signed command names the boot profile, the installer's kernel and initrd (SHA-256 and size) and its kernel options. When the PC is ready it makes the install's one-time key itself and gives the server only the key's hash, so no secret waits in a queued command and the install's 24 hours start only then. The agent checks both files, puts them under `/boot`, adds a GRUB entry for **one** start and restarts. If the installer doesn't start, the next restart brings the old system back. No network boot (PXE) is needed. The answers come from the existing `/boot/v1` install session, with the same approval and expiry as an armed reinstall.

## What the reset leaves

Owner, 19 Dec 2026: "Also validate reset this pc to ensure full wipe". Measured on a copy of the Windows 11 lab VM: marked files were planted, Windows reset itself through `doWipeMethod`, and the raw disk was searched afterwards. No old file could be opened any more, and the reset had also formatted a second partition. But it overwrites nothing: 189 of 200 MB of a person's documents, 183 of 200 MB of a folder on C:, 96 of 100 MB of program data and all 200 MB on the second partition could still be recovered. Microsoft's documentation agrees: the remote reset runs with **Clean data** off. An installer that only makes new partitions leaves as much.

So both erases overwrite every internal drive once. USB and network drives are left alone.

**Measured again on 23 Dec 2026**, with the overwrite below: the person's documents, the data partition, the second drive and 500 small files left nothing behind, but of the files on C: 36 of 200 MB in a folder at its root, 15 of 200 MB of a deleted file, 2 of 50 MB in Program Files and 1 of 50 MB in ProgramData could still be read. All of it lay in clusters that were free afterwards; sampling the free space found 2.3 GB that no pass had written, spread across the volume. The change journal showed nothing that large freed after the overwrite, and of the three reserve areas only one let the service write: the space Windows keeps back for updates is what stayed. The service now turns reserved storage off before it fills a volume (DISM `/Set-ReservedStorageState`) and on again afterwards, and it measures the free space left when nothing more could be written. Only when that is under 64 MB and reserved storage could be turned off does its log say "the erase is complete"; otherwise it says how much stayed. The console and the guide never call it a certified erasure.

Retest on 23 Dec 2026 with that change: everything read 0 except 22 sectors (11 KB) of the deleted file. They sat in file slack: two small Windows component files the reset wrote (323 and 851 bytes, in a WinSxS folder) landed on clusters of the deleted file, and the old bytes past each file's end stayed, since the overwrite fills only free space. This led to the drive-cleaning reset above. Its trial on 24 Dec 2026: a fresh Windows after 24 minutes, the reset itself wrote most of the drive (the VM's disk files grew 5 GB during MyDM's overwrite afterwards, against 42 GB the day before), and everything read 0 except 2 sectors (1 KB) of the deleted file, again in file slack: the last cluster of a font file the reset installed (`msyh.ttc`, 1.5 KB unused). File slack is the one place neither the reset nor the overwrite reaches.

- **Linux:** the installer runs from memory. Its first step on an erase (never on an ordinary install) discards and zeroes the drives, before it looks at them.
- **Windows:** the space can only be overwritten once the old files are gone, so after the reset. The agent puts itself and a script into `C:\Recovery\OEM`, where Windows' recovery runs the script at the end of a reset (the manufacturers' hook; a manufacturer's own script still runs). Microsoft allows such a script five minutes, so it only registers a one-time service, `MyDMErase`, in the fresh Windows. Ten minutes after the start the service fills all empty space with random data, also the free entries of NTFS' file table, where small files live, and frees it again. Three places need more than writing files until the drive is full:
  - **Space Windows keeps back for updates** ("reserved storage", about 7 GB): ordinary files never get it, so the service marks files of its own as belonging to it.
  - **Space that files of the fresh Windows hold but never wrote** (caches, logs): programs have them open, so the service moves that space to overwritten clusters, as defragmenting does, and overwrites where it was. The files themselves don't change.
  - **The page file:** Windows clears it at the next shutdown (`ClearPageFileAtShutdown`). At the start after that the service turns this off again and removes itself.

  What can stay is the unused end of the last 4 KB of a file that Windows' own setup wrote. Switched off in between, it starts over. It notes only that it ran, in `C:\Windows\Logs\mydm-erase.log`.
- If the hook can't be put in place, the reset doesn't start.

How long it takes depends on the drive: minutes per 100 GB on an SSD, about 15 minutes per 100 GB on a hard disk. The server can't show when a Windows PC is done, since the agent and its access are gone by then.

## Compatibility

- No new command type: `wipe` gets an optional field for Linux. Older agents never receive it, since they don't report `erase`.
- Android is unchanged. One migration (`20261231000600`) adds the table `device_erases` and the boot profile of a replacement; nothing to do by hand. A Linux erase needs `MDM_NETBOOT_URL` on `mdm-api` too, which the one-container image already passes to both.

## Order of work

1. **Trial on a throwaway copy of the Windows 11 lab VM:** does the reset work without an enrollment in Microsoft's own MDM? Microsoft's documentation doesn't say. If it doesn't, Windows uses the Linux way: a restart into Windows PE from a boot profile. The lab VMs themselves are never erased.
2. Server and console, then the Windows agent, then Linux.
3. Tests: every check that refuses, a report that can't be delivered, a PC that comes back, an older agent, scope and permissions; then both erases on throwaway copies of the lab VMs.

## Decisions (owner, 19 Dec 2026)

1. After a Linux erase the PC enrolls again as a spare in the boot profile's group.
2. Erasing needs one admin, with the device's name typed.
