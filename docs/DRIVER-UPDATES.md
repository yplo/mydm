# Driver updates for Windows devices

MyDM keeps the drivers of your Windows PCs up to date without the PCs ever contacting Microsoft. The agents report the hardware each PC has; MyDM's staging service looks those hardware IDs up in the Microsoft Update Catalog; you approve a driver for a device group, and the PCs that have that hardware and an older driver install it from MyDM. This guide shows how to work with the **Driver updates** page. The feature's summary is in [FEATURES.md](../FEATURES.md#driver-updates); the design is [Driver updates from Windows Update](design/windows-updates-from-the-wsus-catalog.md).

<!-- toc:begin -->
**Contents**

- [How it works](#how-it-works)
- [The Driver updates page](#the-driver-updates-page)
- [Approve, offer or roll back a driver](#approve-offer-or-roll-back-a-driver)
- [Block driver updates](#block-driver-updates)
  - [Graphics drivers with different version numbers](#graphics-drivers-with-different-version-numbers)
- [Add a driver by hand](#add-a-driver-by-hand)
- [When the catalog can't be read](#when-the-catalog-cant-be-read)
- [Settings](#settings)
- [What the PC does](#what-the-pc-does)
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
    PC->>PC: pnputil install where it fits and is newer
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
- the drivers found, each with its class, provider, version, size, the devices it fits and its state: **Not approved**, **Approved, downloading**, **Approved, kept for devices**, **Offered in the App store**, **Rolled back**, **Download failed** or **Signature check failed**.

Search by name, provider or hardware ID, and pick a group to see what is approved for it. **Only drivers some device needs** hides drivers no device in the fleet would install.

## Approve, offer or roll back a driver

Pick the group in **Approve for**, then on a driver's row:

- **Approve**: the PCs of that group that have the hardware and an older driver install it at their next sync (within the group's [business hours and update timing](WINDOWS-LINUX.md), if a policy sets them).
- **Offer**: the driver isn't installed by itself; it shows in the tray's **App store** on the PCs it fits, as an update of the driver in use, and installs when the person picks it.
- **Roll back**: the PCs of that group go back to the driver they had before (`pnputil` removes the newer package).

Every approval, offer and rollback is in the audit log.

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

Makers number the graphics drivers on their own site and those on Windows Update from different lines, so the driver on Windows Update can have the higher number and still be the older one. MyDM therefore compares the drivers' dates too: at the same hardware match, a driver dated before the one in use is never an update, whatever its version number. Such a driver isn't counted, offered or installed on that PC. This works by itself; Windows ranks drivers the same way.

Where the driver from Windows Update is really newer but you want to keep the maker's own line (a studio driver, say), block the maker's `Display` drivers for the group.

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

## Settings

On **Settings → Windows and driver updates**, part **Driver updates**:

| Setting | Default | Meaning |
| --- | --- | --- |
| Look up driver updates | on | Off: no lookups; drivers already kept are still delivered |
| Look again after | 7 days | When a hardware ID is searched again; new hardware is searched at the next staging round |
| Space for driver files | 20 GB | Most space kept drivers may take; an approval that would go over it is refused; 0 turns delivery off |
| Largest driver file | 2048 MB | Larger drivers are not kept |

## What the PC does

The agent reads the drivers in use from the live device properties, installs an approved driver with `pnputil` only where the PC has hardware it fits and runs an older driver (a lower version, and not a later date), checks Microsoft's signatures first, and reports each driver in its compliance report. Windows Update stops installing drivers on its own on PCs that get the setting. Windows 7, 8 and 8.1 PCs report the setting `unsupported`.
