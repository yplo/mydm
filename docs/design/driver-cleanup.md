# Driver cleanup on Windows

Windows keeps every driver package it was ever given: each version of a graphics driver, and the drivers of docks and phones that were connected once. On a PC in use for some years that is often more than 100 packages and several gigabytes. MyDM shows which of them a PC no longer needs and, where an admin wants it, removes them. The admin's guide is [Driver updates](../DRIVER-UPDATES.md#remove-drivers-a-pc-no-longer-needs); the wire format is [contract §76](../contracts/v1.md).

<!-- toc:begin -->
**Contents**

- [Why removing drivers needs care](#why-removing-drivers-needs-care)
- [What may go](#what-may-go)
- [How the agent does it](#how-the-agent-does-it)
  - [What Windows refuses](#what-windows-refuses)
  - [Removing old device records](#removing-old-device-records)
- [Reporting and removing by hand](#reporting-and-removing-by-hand)
- [What it doesn't do](#what-it-doesnt-do)
- [Linux and FreeBSD](#linux-and-freebsd)
<!-- toc:end -->

## Why removing drivers needs care

A wrongly removed driver can leave a PC without network, without printing or unable to start. So:

- **Evidence, not absence.** "No device uses it" is not a reason to remove a package: network filters, antivirus, VPN and file system drivers never belong to a device. A package may go only when a newer version of the same driver is in use, or when the devices that used a newer version have been gone for long. Everything else is kept as "can't tell".
- **All or nothing.** If the packages or the devices can't be read completely, nothing is removed.
- **Windows has the last word.** Packages go through `pnputil /delete-driver oemNN.inf`, never with `/force` or `/uninstall`.
- **Off by default.** Without a setting, or with it on `report`, devices only report.
- **The device decides.** Neither the server nor a command can make it remove a package its own rules keep.

Windows' own drivers (without an `oemNN.inf` number) are never looked at.

## What may go

The rules are one pure function, `plan` in `server/crates/mdm-core/src/driver_store.rs`. For each package, in this order:

```mermaid
flowchart TD
    A[Third-party package] --> B{Used by a connected device, also as an extension?}
    B -- yes --> K[Stays]
    B -- no --> C{Needed to start, firmware, approved or needed by MyDM, printer driver, service?}
    C -- yes --> K
    C -- can't tell --> K
    C -- no --> D{Does an absent device's record name it?}
    D -- yes --> E{All of them gone for absent_days or longer?}
    E -- no --> K
    E -- yes --> L{Newest older version of a driver a connected device uses?}
    L -- yes --> K
    L -- no --> W{remove_device_records on, and every record may go?}
    W -- no --> K
    W -- yes --> X[May go, with the devices' records]
    D -- no --> F{Newer version of the same driver used by a connected device?}
    F -- yes --> G{Among the newest keep_previous older versions?}
    G -- yes --> K
    G -- no --> S[May go: older version]
    F -- no --> H{Newer version used only by devices gone for long?}
    H -- yes --> R[May go: hardware is gone]
    H -- no --> K
```

- **The same driver** means the same file name from the maker, the same provider and the same class. **Newer** goes by the date, as for [driver updates](windows-updates-from-the-wsus-catalog.md).
- When a device uses an older version although a newer one is there, Windows or a person went back to it. The newer one then stays.
- **Since when a device is gone** comes from Windows (`DEVPKEY_Device_LastRemovalDate`). Windows doesn't always have it; then the time counts from when the agent first saw the device absent. A date before 2015 or in the future comes from a wrong clock and doesn't count.
- While Windows or a device waits for a restart, nothing goes: what is loaded and what is installed differ then.

## How the agent does it

`agent/mdm-agent/src/driver_store.rs`:

1. It reads the packages with DISM's `Get-WindowsDriver`, their sizes from the driver database, the services that run from the driver store and the printer drivers. All of these are objects and registry values, not text, so they are the same in every language of Windows.
2. It reads all devices, connected or not, from the configuration manager itself (`agent/mdm-agent/src/pnp_nodes.rs`). CIM lists only connected ones.
3. It decides, writes down the package it is about to remove, and removes it.
4. It reads everything again. Only that says whether the package is gone, and it is also the check before the next one.

A package is matched by its number, file name and version, never by the number alone: Windows gives a freed `oemNN.inf` to the next package. For the same reason the agent takes a removed package out of what `windows.driver_updates@1` wrote down, whose rollback goes by the number. The driver to go back to from one MyDM installed and a device uses is always kept.

With `mode` `remove` this runs once a day, at most 10 packages in a round; the rest follow in the next rounds. A package Windows refuses to remove is left alone for a week, or until an admin asks for it. The state is in `driver-store.json`. When the setting changes, the PC sends its list again in the same round; otherwise the list goes with the inventory, every few hours.

### What Windows refuses

Checked on Windows 11 25H2 (26 Dec 2026) with virtual drives as devices, `pnputil /delete-driver` without `/force`:

| Package | Windows' answer |
| --- | --- |
| Older version that no device's record names | Deleted |
| Used by a connected device | Refused (`0xE000023D`) |
| Its device is unplugged, but Windows still has its record | Refused, the same code |

So the package an unplugged device's record names is never offered as removable: it is kept with the reason `device_record`, and doesn't count towards the space that could be freed. Older versions of the same driver, which no record names, may go.

Lab run on `mdm-win11` (27 Dec 2026, `server/deploy/lab-win-driver-cleanup-test.py`): every check passes. One package was removed by an admin and two by the policy; the drivers in use, the previous version, the extension, the undetermined package and what Windows needs to start all stayed. An earlier run (26 Dec 2026) had found that the console kept the list of the setting before; since then a changed setting sends the list at once.

Windows counts every driver of the class System from another maker among those it needs to start, so older chipset drivers stay.

### Removing old device records

An option of its own, `remove_device_records`: off by default, never implied by `absent_hardware`, and approved by the owner (27 Dec 2026). With it, the agent first removes Windows' record of the absent device (`pnputil /remove-device <instance ID>`, Windows 10 2004 and later, without `/subtree` and `/force`), then the driver.

In the same lab run the option removed exactly one record and its driver, both in the audit log. Plugged in again, the device was set up anew with Windows' own driver, and its driver could be installed again. With these checks the run is 38/38.

A record may go (`forgettable` in `driver_store.rs`) only when all of this holds:

- The device is not connected and has been gone for `absent_days` or longer.
- Its class is on a short list of things people plug in: monitors, sound, cameras and scanners, input devices, serial ports, modems, phones, graphics cards. Every other class stays, also one nobody thought of: system, storage, network, USB controllers, Bluetooth (its pairings).
- It isn't a device made by software or part of the mainboard (`ROOT`, `SWD`, `ACPI`, `HTREE`).
- Its record names exactly this package: the same number and the same driver version, since Windows reuses numbers. No extension package is applied to it.
- The package itself may go by every other rule.

If one of several records must stay, the driver and all of its records stay.

Right before each record the agent reads the PC's devices again. If the device came back, changed, or another connected device uses the package, it stops and tries in a later round. A record that is gone no longer tells how old its driver is, so the agent writes that down (`forgotten` in `driver-store.json`) until the driver is gone too. A stop in between loses neither the audit entry nor the reason. Older versions go before the version a record names.

What it costs: a device plugged in again is set up as new. It needs its driver again, and settings Windows kept for it (a friendly name, volume, COM port number, monitor arrangement) may be gone. The list on the device's page, the question before removing, the setting and the guide say so.

## Reporting and removing by hand

The inventory section `driver_store` lists every third-party package with its verdict and reason, also without the setting. The console shows it under **Unneeded drivers** on a device's page. `POST /api/v1/devices/{id}/driver-cleanup` sends the signed command `driver_cleanup` for packages the device reported as removable. It needs `app.update.approve`, the permission that decides which drivers devices get.

Each removal is an event `drivers.removed`, and each removed device record an event `drivers.device_record_removed`, which goes into the audit log with the reason and who asked for it (a policy or an admin). The device's timeline shows packages that came and went.

## What it doesn't do

- **Bring packages back.** Removing the setting ends the cleanup. Hardware connected again gets its driver as on a new PC.
- **Windows 7, 8 and 8.1.** They report the setting `unsupported` and send no section.
- **Linux and FreeBSD.** See below.

## Linux and FreeBSD

Looked at, not built. There is no store of old driver packages there: drivers are kernel modules inside the kernel's package, or packages of the distribution that are replaced when updated. What piles up is old kernels. Each has its modules, and with DKMS a build of every outside module. apt and dnf already remove those: `apt autoremove` keeps the running and the previous kernel, and dnf keeps `installonly_limit` kernels (3 by default). Removing the wrong one makes a machine unable to start, so a setting should only configure those two and never remove kernels itself. Driver packages for hardware that is gone could be found the way MyDM finds updates, but a distribution's package often serves many devices and other packages depend on it.
