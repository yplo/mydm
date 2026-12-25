# Driver updates on every platform (spec approved by the owner 21 Dec 2026)

Owner, 21 Dec 2026: "Driver updates triggers for all platforms for the identify hardware id", "It should be restricted to the identify platform", "Update only for known used platforms". Builds on [Driver updates from Windows Update](windows-updates-from-the-wsus-catalog.md#driver-updates-from-windows-update-planned-1-dec-2026-built-on-branch-featuredriver-updates-2-dec-2026-windows-11-lab-vm-1010) and the date and origin rules of `feature/driver-date-order`. Security path: the agent installs kernel drivers as root.

<!-- toc:begin -->
**Contents**

- [Goal](#goal)
- [Scope rules (the owner's three sentences)](#scope-rules-the-owners-three-sentences)
- [Linux](#linux)
- [FreeBSD](#freebsd)
- [Android](#android)
- [What older agents and servers see](#what-older-agents-and-servers-see)
- [Server changes](#server-changes)
- [Lab runs](#lab-runs)
- [Decisions](#decisions)
- [As built](#as-built)
  - [Install plans](#install-plans)
  - [Remote staging](#remote-staging)
  - [Lab runs](#lab-runs-1)
<!-- toc:end -->

## Goal

Today only Windows reports its hardware (`pnp_devices`) and only Windows gets driver approvals, blocks and offers. This extends the same flow (hardware reported, candidates found, approved or blocked per group, installed or held by the agent) to Linux and FreeBSD, keyed by the hardware ID each platform reports.

## Scope rules (the owner's three sentences)

1. **A hardware ID belongs to the platform that reported it.** Every reported device, candidate driver, approval and block carries `platform` (`windows`, `linux`, `freebsd`). A rule made for an ID seen on Linux never touches Windows PCs with the same chip, and the other way round. IDs keep each platform's own form (`PCI\VEN_8086&DEV_15BB` on Windows, `pci:v00008086d000015BB…` on Linux, `vendor=0x8086 device=0x15bb` on FreeBSD); no cross-platform matching.
2. **Only platforms where the hardware is in use.** Staging looks up candidates only for IDs at least one enrolled, not-retired device of that platform reported, the console lists a driver only under the platform it was found for, and a group's driver policy carries only items for platforms that group's devices run. An ID no device reports any more stops being looked up (its approvals stay, unused, as today).
3. **Same decisions as Windows.** `mdm_core::drivers::is_update_for` decides per platform: hardware match, then the driver's origin (never replace a working driver that didn't come from the OS or MyDM; unknown origin is kept), then date, then version. Blocks win over approvals.

## Linux

- **Inventory** (`pnp_devices`, `platform: linux`): PCI and USB devices from `/sys/bus/pci/devices` and `/sys/bus/usb/devices` (`modalias`, `class`, vendor and device names from `pci.ids`/`usb.ids` when present), the kernel module bound to each (`driver` link), its version (`modinfo -F version`, else the `srcversion`), the package owning the module file (`dpkg -S`, `rpm -qf`, `zypper`), and its origin: `os` (the distribution's kernel package), `mydm` (a package MyDM installed), `other` (DKMS, akmod or a vendor installer), `unknown`. Read-only, no device is opened.
- **Driver sources:** distribution and vendor feeds already in MyDM. Packages that declare the hardware they serve are matched by those declarations: Debian and Ubuntu `Modaliases:` in `Packages` (e.g. `nvidia-driver-*`, firmware), rpm `Provides: modalias(...)` (ELRepo `kmod-*`, RPM Fusion `akmod-*`). Staging stores the modalias patterns in `feed_packages` and matches them (shell-glob, as modprobe does) against reported IDs. Packages without declarations can be linked to a hardware ID by hand (`POST /api/v1/drivers/manual` with `platform: linux` and a package of a feed).
- **Delivery:** new setting type `linux.driver_packages@1` (a new type, so older agents report it `unsupported`, never `failed`), items naming the feed package by SHA-256 like `desktop.applications@1`. Install through the package manager, which pulls the distribution's own dependencies. Blocks become package holds (`apt-mark hold`, `dnf versionlock exclude`, `zypper addlock`) of the blocked package, so neither MyDM nor a normal upgrade installs it; MyDM never blacklists a kernel module (that can stop a machine from starting).
- **Secure Boot:** an out-of-tree module (DKMS, akmod) needs a key enrolled in the firmware. MyDM never enrols one. Where Secure Boot is on and the module would be unsigned, the item is `pending` with that reason and nothing is installed.
- **Rollback:** removing the package and reinstalling the one recorded before (the agent writes what was there first, as `device_setup` does).

## FreeBSD

- **Inventory:** `pciconf -lv` and `usbconfig` (vendor and device IDs, the driver attached), the owning package of a kernel module (`pkg which`), origin as on Linux.
- **Driver sources:** FreeBSD packages don't declare hardware, so drivers are linked by hand to a reported ID (`drm-kmod`, `nvidia-driver`, firmware packages); `devmatch`'s own hints are shown as a suggestion only.
- **Delivery:** the same `freebsd.pkg_package@1` items, with blocks as `pkg lock`.

## Android

Not included: Android has no installable drivers; they come with the system image, which `android.system_update` settings already control. Android reports no `pnp_devices`.

## What older agents and servers see

An agent that doesn't send `pnp_devices` on Linux or FreeBSD is "not reported" and never counted as needing a driver. A new agent leaves the section out of enrollment and drops it on an older server's `400` (`NEWER_SECTIONS`). Windows behaviour is unchanged.

## Server changes

- Migration: `platform` on driver lookups, candidates, approvals, blocks and kept files (existing rows `windows`), modalias patterns on `feed_packages`, RLS on any new table.
- `GET /api/v1/drivers` gets a `platform` filter; the console's **Driver updates** page gets a platform tab per platform in use.
- `mydmctl drivers` gains `--platform`.

## Lab runs

Ubuntu 24.04 VM with a VMware SVGA or e1000 device and a test package with a `Modaliases:` line from a lab feed; Rocky 10 VM with an ELRepo kmod; FreeBSD 14 VM with a hand-linked firmware package. Each: reported, found, approved, installed, blocked (held), rolled back, and a non-OS driver kept.

## Decisions

Owner, 21 Dec 2026: approved, with both answers as proposed: Android is left out, and Linux drivers come only from feeds already added, never from a maker's `.run` installer.

## As built

Branch `feature/driver-platforms`, 22 Dec 2026. Where it differs from the text above, this wins.

- **Shared rules** (`mdm_core::drivers`): `match_rank` compares a Windows ID exactly (no case) and a Linux or FreeBSD ID as a shell glob (`*`, `?`, `[...]`), as modprobe reads a modalias. A pattern with a backslash never matches a modalias, so rules never cross platforms. `is_package_update_for` and `keeps_own_package_driver` decide for packages: hardware fits, then origin (a working driver of origin `other` or `unknown` is kept; new origin `os` for the distribution's or base system's own), then the version in the package's own order (`PackageStyle` Deb, Rpm, Pkg).
- **Inventory** (agent `drivers_unix.rs`): Linux from `/sys/bus/{pci,usb}/devices` (`modalias`, `driver` link), `modinfo` and the owning package (`dpkg-query -S`, `rpm -qf`); FreeBSD from `pciconf -l` and `devinfo -v`, written in the same modalias shape (`pci:v00008086d000015BB…`) so one matcher serves both. Origin `mydm` comes from the agent's own record `driver-packages.json`.
- **Hardware of packages:** staging stores apt `Modaliases:` and rpm `modalias(...)` provides in `driver_package_hardware` (per feed, with the package style and distribution release); links made by hand are `driver_package_links` (FreeBSD's packages declare nothing). `mdm_db::driver_packages` lists offers only where an enrolled, not-retired device of that platform, package style and release reports fitting hardware.
- **Delivery:** setting type `desktop.driver_package@1` (platforms `linux` and `freebsd`; a new type, so older agents report it `unsupported`), one setting per package in the group's existing `Drivers: <group>` policy, beside Windows' `windows.driver_updates@1`. Approving (`POST /api/v1/drivers/packages/approve`, approval item `pkg:<feed>:<package>:<version>`) tracks the package as an app if it isn't, so staging fetches and checks it as for any tracked package; the setting appears once that version is converted.
- **Secure Boot:** an admin marks a package `signed_for_secure_boot` (`driver_package_options`). Without the mark, a device with Secure Boot on reports the item `pending` and installs nothing.
- **Blocks:** `driver_blocks.platform` and `.package`; a Linux or FreeBSD block of a package becomes `action: hold` on the devices (`apt-mark hold`, `dnf versionlock`, `zypper addlock`, `pkg lock`). Windows blocks are unchanged.
- **Removing** the setting leaves the package installed; `action: remove` (rollback) removes it only where MyDM installed it.
- **Routes:** `GET /api/v1/drivers/packages?platform=`, `POST /api/v1/drivers/packages/approve`, `GET|POST /api/v1/drivers/packages/links`, `DELETE /api/v1/drivers/packages/links/{id}` (`app.view` to read, `app.update.approve` to change). Console: Driver updates has Windows, Linux and FreeBSD parts. `mydmctl drivers packages|package-approve|links|link|unlink`, and `drivers block --platform --package`.

What the agent does with one `desktop.driver_package@1` setting (`agent/mdm-agent/src/plugins/driver_packages.rs` `apply`):

```mermaid
flowchart TD
    A[Setting arrives] --> B{action}
    B -->|hold| H[Package manager holds it]
    B -->|remove| R{MyDM installed it?}
    R -->|yes| RM[Remove package] --> D[applied]
    R -->|no| KN[Leave it] --> D
    B -->|install| F{Format and release fit?}
    F -->|no| U[unsupported or kept]
    F -->|yes| HW{Hardware here fits?}
    HW -->|no| NA[Nothing to do] --> D
    HW -->|yes| O{Working driver from elsewhere?}
    O -->|yes| K[Kept, not replaced] --> D
    O -->|no| V{Installed version older?}
    V -->|no| D
    V -->|yes| SB{Secure Boot on and package not marked signed?}
    SB -->|yes| P[pending]
    SB -->|no| G{Install plan and business hours allow?}
    G -->|no| P
    G -->|yes| I[Install through package manager, record it] --> D
```

### Install plans

A package setting names its approval in `mdm.approval` (`pkg:<feed>:<package>:<version>`, the `update_approvals` item), filled in by the server when it writes the Drivers policy. Agent and server both take the plan item's ID from `mdm_core::install_plan::driver_package_item`. The plan check holds a `pkg:` item that no approval carries, as **not approved**, so a package written into a policy by hand never installs where install plans are on, and holds one whose approval was revoked, as **approval revoked**. Holds and removals are never asked about. Without install plans, the Drivers policy alone follows approvals and revokes: a revoked approval drops the setting in the next policy version.

### Remote staging

A staging machine with its own database sends the hardware its feeds declare back in the results bundle (`staging_bundles::RESULTS`, table `driver_package_hardware`). The server replaces a feed's rows as a whole when the bundle carries that feed's index, as staging does when it reads one, and drops rows for feeds it doesn't have. `mdm-device` takes results bundles in, so it holds SELECT, INSERT and DELETE on that table and nothing on the other two driver package tables.

### Lab runs

`server/deploy/lab-linux-driverpkg-test.py` against `lab.sh up drvpkg` (a second agent copy on the VM, the package linked by hand to the VM's VMware SVGA display adapter, which runs the system's own driver):

- FreeBSD 14 on `mdm-fbsd14`, 23 Dec 2026: 19/19 with `sl` from the FreeBSD 14 quarterly preset: PCI hardware with its driver and origin, the offer only for FreeBSD and only for that hardware, links to absent hardware or the other platform refused, the Drivers policy carrying `desktop.driver_package@1` for FreeBSD once staging converted the package, installed and compliant, held by `pkg lock` while blocked and released when the block was lifted, removed on roll back. The first run found that a hold and the install after it shared a setting ID (`driver-<n>-<package>`), so the lock stayed: IDs are now `driver-hold-<package>` and `driver-pkg-<package>`, and the agent lifts a hold whose setting changes to anything else.
- Ubuntu 24.04 on `mdm-ubuntu`, 23 Dec 2026: 19/19 with `sl` from the Ubuntu 24.04 universe preset: the display adapter on `vmwgfx` from `linux-modules-<kernel>` (origin `os`), installed with dpkg, held with `apt-mark hold` and released, removed on roll back.
- Rocky 9 on a throwaway copy of `mdm-rocky`, 24 Dec 2026: 18/19 with `htop` from EPEL 9: installed with dnf and compliant, removed on roll back, but the block failed, because dnf 4 holds a package only through its versionlock plugin, which a minimal Rocky lacks, and the agent then tried every round to undo a hold that never was. Since then a block of an rpm package needs the automatic setup recipe `dnf-versionlock` (`python3-dnf-plugin-versionlock`; dnf 5 and zypper need nothing), reports `pending` while that recipe waits, names it when it fails, and has nothing to undo where the plugin is missing (branch `feature/driver-hold-dnf`).
- Rocky 9 again with that fix, 24 Dec 2026: 21/22. The block named the recipe, automatic setup installed `python3-dnf-plugin-versionlock`, `dnf versionlock` held `htop` and released it. The one failed check, `mdm.approval` in the setting, came from the lab server, which was built before the install plan fix reached main.

