# Driver updates

MyDM keeps the drivers of your Windows PCs up to date, and on Linux and FreeBSD installs driver packages from your own feeds ([Linux and FreeBSD](#linux-and-freebsd)). It keeps the drivers of Windows PCs current without the PCs ever contacting Microsoft. The agents report the hardware each PC has; MyDM's staging service looks those hardware IDs up in the Microsoft Update Catalog; you approve a driver for a device group, and the PCs that have that hardware and an older driver install it from MyDM. A driver that came from the maker's own installer is left alone. This guide shows how to work with the **Driver updates** page. The feature's summary is in [FEATURES.md](../FEATURES.md#driver-updates); the design is [Driver updates from Windows Update](design/windows-updates-from-the-wsus-catalog.md).

<!-- toc:begin -->
**Contents**

- [How it works](#how-it-works)
- [The Driver updates page](#the-driver-updates-page)
- [Approve, offer or roll back a driver](#approve-offer-or-roll-back-a-driver)
- [Which drivers get replaced](#which-drivers-get-replaced)
- [Block driver updates](#block-driver-updates)
  - [Graphics drivers with different version numbers](#graphics-drivers-with-different-version-numbers)
  - [Drivers that did not come from Windows](#drivers-that-did-not-come-from-windows)
- [Add a driver by hand](#add-a-driver-by-hand)
- [When the catalog can't be read](#when-the-catalog-cant-be-read)
- [Remove drivers a PC no longer needs](#remove-drivers-a-pc-no-longer-needs)
  - [Look first](#look-first)
  - [What may go](#what-may-go)
  - [Old device records](#old-device-records)
  - [Let a policy do it](#let-a-policy-do-it)
- [Settings](#settings)
- [What the PC does](#what-the-pc-does)
- [Linux and FreeBSD](#linux-and-freebsd)
- [Firmware of Linux devices](#firmware-of-linux-devices)
<!-- toc:end -->


With **your own WSUS server** (Settings, Windows and driver updates, Windows Update server), that server
handles drivers: MyDM looks nothing up and downloads nothing, and **Approve**, **Offer** and **Add by
hand** are greyed out. Rolling back a driver approved earlier still works.

## How it works

```mermaid
sequenceDiagram
    participant PC as Windows PC (agent)
    participant S as MyDM server
    participant St as Staging
    participant C as Microsoft Update Catalog
    PC->>S: inventory pnp_devices (hardware IDs, driver in use)
    St->>C: search the fleet's hardware IDs
    C-->>St: matching drivers
    St->>S: candidates shown on Driver updates
    Note over S: an admin approves a driver for a group
    St->>C: download the approved .cab
    St->>S: keep it if signed by Microsoft
    S->>PC: Drivers policy of the group (windows.driver_updates@1)
    PC->>S: download the .cab by SHA-256
    PC->>PC: pnputil install where it fits, is dated later and the driver in use came from Windows
```

- Only hardware IDs are sent to Microsoft, never device names or users.
- Only approved drivers are downloaded, and only within the space you allow for driver files.
- The server keeps a driver file only when it is signed by Microsoft, checked against Microsoft's root certificates that MyDM pins.
- You never add the driver setting to a policy yourself: MyDM keeps one policy per group, named `Drivers: <group>`, and updates it when you approve or roll back.

## The Driver updates page

Open **Apps → Driver updates**. The page shows:

![The Driver updates page](images/console-drivers.png)

- how many Windows devices report their hardware, and how many hardware IDs were looked up;
- the space taken by kept driver files, against the limit;
- the drivers found, each with its class, provider, version, size, the devices it fits and its state: **Not approved**, **Approved, downloading**, **Approved, kept for devices**, **Offered in the App store**, **Rolled back**, **Download failed** or **Signature check failed**. Click the number under **Devices** to see those devices, with the hardware the driver is for and the version each uses now.

Search by name, provider or hardware ID, and pick a group to see what is approved for it. **Only drivers some device needs** hides drivers no device in the fleet would install.

## Approve, offer or roll back a driver

Pick the group in **Approve for**, then on a driver's row:

- **Approve**: the PCs of that group that have the hardware and an older driver from Windows install it at their next sync (within the group's [business hours and update timing](WINDOWS-LINUX.md), if a policy sets them).
- **Offer**: the driver isn't installed by itself; it shows in the tray's **App store** on the PCs it fits, as an update of the driver in use, and installs when the person picks it.
- **Roll back**: the PCs of that group go back to the driver they had before (`pnputil` removes the newer package).

Every approval, offer and rollback is in the audit log.

## Which drivers get replaced

For every approved driver, the PC goes through these questions (`is_update_for` in `server/crates/mdm-core/src/drivers.rs`; the server uses the same rule to count devices on the page):

```mermaid
flowchart TD
    A[Approved driver] --> B{Blocked for the group?}
    B -- yes --> K[Keep the driver in use]
    B -- no --> C{Fits hardware in this PC?}
    C -- no --> K
    C -- yes --> D{Has the device a working driver?}
    D -- no --> I[Install the approved driver]
    D -- yes --> E{Where did the driver in use come from?}
    E -->|"maker's installer, PC maker's image, can't tell"| K
    E -->|"Windows, Windows Update, MyDM"| F{Which one fits the hardware more exactly?}
    F -- the approved one --> I
    F -- the one in use --> K
    F -- both the same --> G{Same version?}
    G -- yes --> K
    G -- no --> H{Is the approved one dated later?}
    H -- yes --> I
    H -- no --> K
```

So a PC with NVIDIA's own driver keeps it, and a PC with the driver from Windows only gets newer ones from Microsoft's catalog. Where a date is missing, the higher version number counts instead. The two rules are explained under [Graphics drivers with different version numbers](#graphics-drivers-with-different-version-numbers) and [Drivers that did not come from Windows](#drivers-that-did-not-come-from-windows).

## Block driver updates

Block drivers that MyDM and Windows Update should leave alone, for one device group or for all. **Block** on a driver's row starts from that driver; **Block drivers**, beside **Blocked drivers** at the bottom of the page, starts empty. Choose:

- **Only this driver**: one entry of the list. The maker's next version is a new entry and isn't blocked.
- **Every driver of a kind or maker, also later versions**: a class (`Display` for graphics drivers), a provider (such as `NVIDIA`), or both together.
- **All drivers**.

![Blocking driver updates](images/console-drivers-block.png)

A block wins over every approval: the drivers leave the group's policy, aren't installed or offered in the App store, can't be approved there, and no longer count under **Devices**. **Roll back** still works, and drivers already installed stay. **Lift block** brings approved drivers back. Blocks and lifted blocks are in the audit log (`driver.block`, `driver.unblock`).

A block also stops Windows Update from installing drivers by itself on those PCs. Windows can only turn that off for **all** drivers together, so approve the others on this page. When you lift the last block of a group that never had an approved driver, Windows Update installs drivers there again. People with administrator rights can still install a maker's own driver. Devices without a device group get no driver policy, so a block doesn't reach them.

With `mydmctl`: `drivers block --class Display --provider NVIDIA --group Laptops`, `drivers block --all-drivers --all-groups`, `drivers blocks`, `drivers unblock <block ID>`.

### Graphics drivers with different version numbers

Makers number the graphics drivers on their own site and those on Windows Update from different lines, so the driver on Windows Update can have the higher number and still be the older one, or the lower number and be the newer one. MyDM therefore goes by the drivers' dates, not by their version numbers, for every kind of driver:

- A driver with a later date than the one in use is an update, also when its version number is lower.
- A driver with the same or an earlier date isn't: it isn't counted, offered or installed on that PC.
- Of several approved drivers for the same hardware, the PC installs the one with the latest date.
- The version that is already in use is never installed again.

Drivers that didn't come from Windows are left alone whatever their date: see [the next section](#drivers-that-did-not-come-from-windows).

Two things come before the date, as in Windows itself: a driver made for exactly that hardware wins over a generic one, and a device without a working driver takes any approved driver that fits. The version number counts only where a date is missing, for example for a driver added by hand with a version other than the one in its package.

### Drivers that did not come from Windows

MyDM never replaces a working driver that came from somewhere else than Windows: the maker's own installer (NVIDIA, AMD, Intel), another program, or the image the PC maker installed. Windows' driver store remembers the folder each driver was installed from, and the agent goes by that:

| The driver in use | Replaced by a newer approved driver |
| --- | --- |
| Part of Windows | Yes |
| From Windows Update or your own WSUS server | Yes |
| Installed by MyDM | Yes |
| From anywhere else | No |
| The PC can't tell, for example for a driver carried over by an upgrade of Windows | No |
| Doesn't work or is missing (Device Manager code 28) | Yes |

Such PCs aren't counted as needing the driver. Under **Devices** the page says how many **keep a driver that isn't from Windows**, the PC's compliance report says that the driver was left out, and the App store doesn't offer it there. To hand such a device back to MyDM, remove the maker's driver on the PC (Device Manager, **Uninstall device**, with **Attempt to remove the driver for this device**); Windows then uses its own driver and the approved one follows. The counts on the page come from the PC's inventory, so a driver installed by hand shows there within 6 hours; the PC itself leaves the driver alone from its next round.

Agents up to 26.12.19 don't look at where a driver came from and still replace it.

Only where the driver came from is reported to the server, never the folder.

The other way round, MyDM never puts a maker's own driver over one from Windows: it only delivers packages from the Microsoft Update Catalog, also when you [add a driver by hand](#add-a-driver-by-hand), and both the server and the PC refuse a package Microsoft didn't sign. It doesn't stop a person with administrator rights, or an app you deploy, from running a maker's driver installer.

## Add a driver by hand

For sites without internet access, or while the catalog can't be read.

1. Find the driver in the [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/) on any PC with internet access and download its `.cab`. Makers' own downloads (`.exe`, `.zip`) can't be used: MyDM and the PCs accept only packages Microsoft signed.
2. On **Driver updates**, click **Add by hand** above the list, then **Choose a .cab file**. MyDM checks Microsoft's signature and reads the package: the form is filled in with its name, version, provider, class and hardware IDs, and says how many of your devices have the hardware and how many would get the driver as an update.
3. Check the fields and correct what you want to read differently in the list. Name, version and at least one hardware ID are needed; only PCs with one of the hardware IDs are offered the driver. If the package doesn't list its hardware IDs, take them from Device Manager on a PC (the device's **Details** tab, **Hardware Ids**).
4. Click **Add driver**. The list then shows the new driver, marked **Added by hand**: approve or offer it for a group like the others.

![Adding a driver by hand](images/console-drivers-add.png)

A package that was added before gets a warning, since adding it again makes a second entry. **Remove** takes a driver added by mistake off the list, as long as it isn't approved, offered or being rolled back for a group; its file goes with a later cleanup. MyDM keeps the file of every other driver you added by hand, approved or not, because it can't download it again.

On the command line: `mydmctl drivers add <file.cab>` ([ADMIN-CLI.md](ADMIN-CLI.md)).

## When the catalog can't be read

If the Microsoft Update Catalog changes its pages and MyDM can no longer read them, lookups stop and the page shows a warning. Drivers already approved and kept keep reaching devices, and you can still add drivers by hand. Lookups start again once MyDM is updated.

The catalog sometimes answers every search with "no results" for a while. MyDM notices that by searching for a driver it knows is there, and looks your hardware up again a few minutes later instead of taking the answer as "no drivers".

## Remove drivers a PC no longer needs

Windows keeps every driver package it was ever given: old versions, and drivers of docks, phones and printers that were connected once. MyDM shows which of them a PC on Windows 10 or later no longer needs, and removes them if you want. It never touches Windows' own drivers.

### Look first

Open a Windows device and choose **Unneeded drivers**. The PC reports this list by itself every few hours, without any policy, and at once when its **Driver cleanup** setting changes:

- **Unneeded drivers**: what could go, why, and how much space it takes.
- **Removed by MyDM**: what was removed and when.
- **Drivers that stay**: every other package from another maker, with the reason.

![Unneeded drivers on a device's page: older versions of drivers, each with its reason and size](images/console-driver-cleanup.png)

To remove some, tick them and choose **Remove chosen** (at most 25 at a time). You need the right to approve updates. The PC checks each package again right before removing it and keeps one that is needed by then.

### What may go

| Why it can go | When |
| --- | --- |
| **Older version** | A connected device uses a newer version of the same driver. The newest older version stays, so Windows can go back to it |
| **Its hardware is gone** | It is an older version of a driver whose devices haven't been connected for 90 days |

**The version an unplugged device last used stays.** Windows doesn't delete a driver while it still remembers a device that used it, also when that device was unplugged long ago. MyDM lists it under **Drivers that stay** with the reason **Windows still remembers its hardware**, and doesn't count it in the space you can free. To remove such drivers too, see [Old device records](#old-device-records).

If Windows refuses another package, it moves to **Drivers that stay** with the reason **Windows refused to remove it**, and MyDM tries again after a week.

![After a cleanup: what MyDM removed, and the drivers that stay, each with its reason](images/console-driver-cleanup-after.png)

Everything else stays: drivers a connected device, a printer or a Windows service uses, what Windows needs to start, firmware, drivers approved in MyDM or needed to roll one back, and every package the PC can't tell about. Network filters, VPN and antivirus drivers belong to that last kind, because they never belong to a device. While Windows waits for a restart, nothing is removed.

### Old device records

**Also remove Windows' record of that hardware** in the **Driver cleanup** setting is off unless you turn it on. With it on, MyDM also makes Windows forget devices that have been unplugged for the time you set (90 days by default), and then removes their driver.

**A device plugged in again is then set up as new.** It needs its driver again and may lose its own settings, such as its name, volume, COM port number or place among the monitors. Leave the option off where people use spare docks, monitors or measuring devices now and then.

The list on the device's page names the devices whose record would go, and MyDM asks before you remove them. It does this only for things people plug in, such as monitors, sound devices, cameras, input devices, serial adapters and graphics cards. Records of system, storage, network and Bluetooth devices stay, and so does every record the PC can't judge. Each removed record is in the audit log (`device.event.drivers.device_record_removed`).

![Unneeded drivers with the option on: the list names the unplugged dock whose record goes too](images/console-driver-cleanup-records.png)

### Let a policy do it

Add **Driver cleanup** (`windows.driver_cleanup@1`) to a policy:

| Field | Default | Meaning |
| --- | --- | --- |
| What to do | Only report | **Remove it, once a day** makes the PCs remove what the list shows |
| Older versions of a driver in use | On | Clean up older versions |
| Older versions to keep | 1 | How many of the newest older versions of each driver stay (1 to 5) |
| Drivers of hardware that is gone | On | Clean up older versions of drivers of absent hardware |
| Hardware counts as gone after | 90 days | From 30 days to 2 years. Choose a longer time where people use a dock or device only now and then |
| Also remove Windows' record of that hardware | Off | Removes [old device records](#old-device-records), so the drivers they hold can go. A device plugged in again is set up as new and may lose its own settings |

![The Driver cleanup setting in a policy, on Only report](images/console-driver-cleanup-policy.png)

Start with **Only report**, look at the lists of a few PCs, then switch to removing. Every removal is in the audit log (`device.event.drivers.removed`) and in the device's timeline.

Removed packages don't come back by themselves, also not when you remove the setting. Hardware connected again later gets its driver from Windows Update, MyDM or its maker, as on a new PC. On a PC without internet access, keep that in mind for docks and spare devices.

With `mydmctl`: `drivers store <device>` lists what could go (`--all` for everything), `drivers cleanup <device> [--package oem12.inf]` removes it.

Devices with an older agent or Windows 7 to 8.1 don't send the list. They report the setting as unsupported, which doesn't make them non-compliant. Linux and FreeBSD keep no such packages; why, and how it works inside, is in the [design](design/driver-cleanup.md).

## Settings

On **Settings → Windows and driver updates**, part **Driver updates**:

| Setting | Default | Meaning |
| --- | --- | --- |
| Look up driver updates | on | Off: no lookups; drivers already kept are still delivered |
| Look again after | 7 days | When a hardware ID is searched again; new hardware is searched at the next staging round |
| Space for driver files | 20 GB | Most space kept drivers may take; an approval that would go over it is refused; 0 turns delivery off |
| Largest driver file | 2048 MB | Larger drivers are not kept |

## What the PC does

The agent reads the drivers in use from the live device properties, installs an approved driver with `pnputil` only where the PC has hardware it fits and runs an older driver (one with an earlier [date](#graphics-drivers-with-different-version-numbers)) that [came from Windows](#drivers-that-did-not-come-from-windows), checks Microsoft's signatures first, and reports each driver in its compliance report. Windows Update stops installing drivers on its own on PCs that get the setting. Windows 7, 8 and 8.1 PCs report the setting `unsupported`.

## Linux and FreeBSD

Each platform has its own part of the **Driver updates** page (**Windows**, **Linux**, **FreeBSD**). A rule never crosses platforms: approving or blocking a package for hardware your Linux PCs report never touches a Windows PC with the same chip. The design is [Driver updates on every platform](design/driver-updates-on-every-platform.md).

- **Where drivers come from:** only the apt, dnf and FreeBSD feeds you added (Settings, App feeds), never a maker's `.run` installer. Debian and Ubuntu packages that list the hardware they serve (`Modaliases:`), and rpm packages that provide `modalias(...)` (ELRepo `kmod-*`, for example), are matched by themselves. For a package that says nothing, which is every FreeBSD package, use **Linked by hand**: choose the feed, the package and a hardware ID one of your devices reports (`pci:v000010ECd00008125sv*sd*bc*sc*i*`; `*` and `?` work as in modprobe).
- **What is listed:** a package appears only when an enrolled device of that platform, package format and distribution release has hardware it serves. **Devices** counts those it is an update for, and how many keep a driver from elsewhere.
- **Approve** downloads the package once (it is tracked under Apps like any feed package) and the group's `Drivers: <group>` policy carries it once staging has it. **Roll back** removes it only where MyDM installed it. Taking a package out of the policy leaves it installed.
- **Drivers from elsewhere are kept:** a working driver built by DKMS or akmod, or installed by a maker's installer, is never replaced. A driver of the distribution's kernel package or FreeBSD's base system can be.
- **Secure Boot:** a PC with Secure Boot on can only load kernel modules signed with a key its firmware trusts, and MyDM never enrolls a key. Mark a package **Signed for Secure Boot** only when its modules are signed that way (ELRepo's packages carry a key you can enroll yourself, for example); otherwise those PCs show the driver as pending and install nothing.
- **Block** holds the package on the devices (`apt-mark hold`, `dnf versionlock`, `zypper addlock`, `pkg lock`), so neither MyDM nor a normal upgrade changes it. On Rocky, RHEL and other systems with dnf 4 that needs dnf's versionlock plugin (`python3-dnf-plugin-versionlock`): install it, or allow **Automatic setup of what settings need**, whose recipe `dnf-versionlock` adds it for blocks only. MyDM never blacklists a kernel module, since that can stop a machine from starting.

From the command line: `mydmctl drivers packages --platform linux`, `mydmctl drivers package-approve --feed <id> <package> <version> --group <group>`, `mydmctl drivers link --platform freebsd --feed <id> <package> <hardware-id>`, and `mydmctl drivers block --platform linux --package <package> --group <group>`.

Agents older than this release don't report Linux or FreeBSD hardware: their devices aren't counted, and they report the setting `unsupported`.

## Firmware of Linux devices

The **Linux** part of the page also has a **Firmware** list: updates for the firmware inside docks, disks, mice, mainboards and other parts. They come from the [Linux Vendor Firmware Service](https://fwupd.org/) (LVFS), where the makers publish them, and the device installs them with `fwupd`, which most desktop distributions already have. MyDM doesn't install `fwupd`: a device without it reports the setting `unsupported`.

![Firmware of Linux devices: one release approved for a group, one not approved yet](images/console-firmware-updates.png)

```mermaid
sequenceDiagram
    participant D as Linux device (agent, fwupd)
    participant S as MyDM server
    participant St as Staging
    participant L as LVFS
    D->>S: inventory firmware (parts and versions)
    St->>L: once a day, the whole signed list
    St->>S: releases for the parts your devices have
    Note over S: an admin approves one for a group
    St->>L: download the approved .cab
    S->>D: Drivers policy of the group
    D->>D: check power and drive unlock, then fwupdmgr local-install
    D->>S: installed, waiting for a restart, or failed with the reason
```

- **Nobody outside learns your hardware.** Staging fetches the whole list and matches it itself. The inventory leaves out serial numbers.
- **Only signed firmware.** The list must carry the LVFS' signature, and each file must be the one the list names. A `.cab` you add by hand (**Add a .cab file**, for sites without internet) must carry the same signature.
- **Approve** installs it on the group's devices that have the part and an older version, within their [business hours](WINDOWS-LINUX.md). **Offer** shows it in the App store instead, and it installs when the person picks it. The arrow beside an approval takes it back; firmware already written stays.
- **Nothing is approved by itself**, not even firmware its maker calls critical: a bad firmware can make a device unusable. Try it on a small group first.
- **Tested on emulated devices only:** MyDM's own tests use fwupd's emulated test device (a webcam), not real hardware. It can't show a mainboard (UEFI) update being applied at a restart, or how an encrypted drive unlocks after one. Start with one PC you can spare, above all for mainboard firmware, and have the drive's recovery key at hand.
- **Before writing**, the device waits for mains power or enough battery (30%), and for other installations to finish.
- **Encrypted drives:** new system firmware changes what a TPM checks, so a drive the TPM unlocks may ask for its passphrase once at the next start. People signed in at a terminal get a message first. If the drive has no passphrase or recovery key, the device doesn't install the firmware and says why.
- **One attempt.** A failed update isn't repeated by itself. Approve the release again to give those devices one more try.
- **Go back** puts devices on an older release. You name the versions to go back from, so other devices are left alone. Makers can forbid going back, and `fwupd` then refuses.
- **The device's own sources are off** while a group has approved firmware, so its software center doesn't offer firmware nobody approved. They come back when the setting goes.

Kept files count towards **Space for driver files**. From the command line: `mydmctl firmware list --needed`, `mydmctl firmware approve <release> --group <group>`, `mydmctl firmware show <release>` and `mydmctl firmware revoke <approval>`.
