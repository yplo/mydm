# Linux firmware updates (fwupd)

Design of one part of MyDM (added 8 Dec 2026, asked for by the owner: "Add to plan to support fwupdmgr"). The order in which work is done is in [`PLAN.md`](../../PLAN.md) (phase 7); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md). **Status: planned. This is a first sketch; the spec with the setting's schema needs the owner's approval before any code.**

<!-- toc:begin -->
**Contents**

- [Goal](#goal)
- [What fwupd offers](#what-fwupd-offers)
- [How it would work](#how-it-would-work)
- [Rules](#rules)
- [Not covered](#not-covered)
- [Tests](#tests)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## Goal

Firmware of Linux PCs and their parts (UEFI/BIOS, SSDs, docks, TPMs, keyboards and other devices [fwupd](https://fwupd.org/) supports) is listed in MyDM, approved per device group and installed from MyDM, like [driver updates](windows-updates-from-the-wsus-catalog.md) on Windows. Devices never need the internet: firmware comes from the content store, by SHA-256.

## What fwupd offers

`fwupd` is the firmware service most Linux distributions ship; `fwupdmgr` is its command line. Firmware comes from the Linux Vendor Firmware Service (LVFS), where makers upload signed `.cab` files. Checked on 8 Dec 2026 in the [fwupdmgr manual](https://github.com/fwupd/fwupd/blob/main/src/fwupdmgr.md) and the [LVFS page on offline firmware](https://lvfs.readthedocs.io/en/latest/offline.html):

- `--json` gives output meant for programs; the plain text is not stable between versions.
- `fwupdmgr local-install <file.cab>` installs a local file. With `OnlyTrusted` on in `fwupd.conf`, fwupd accepts only firmware signed with a key it trusts.
- `set-approved-firmware` limits only remotes with `ApprovalRequired=true`; it does not stop a manual install.
- The LVFS allows 1,000 downloads a day per address without a login, and the whole archive is about 50 GB. MyDM fetches only approved files for hardware the fleet has.

## How it would work

1. **Inventory:** the agent reads `fwupdmgr get-devices --json` and reports a new optional section `firmware` (name, maker, GUIDs, version, whether it can be updated, whether it needs a restart). No serial numbers of parts. A device without fwupd, or an older agent, counts as not reported.
2. **Discovery:** only staging reaches the LVFS. It reads the signed metadata, checks its signature against pinned LVFS keys, and keeps the releases that match the fleet's GUIDs (version, urgency, release notes, CVEs). Air-gapped sites upload a `.cab` by hand.
3. **Approval:** per device group, required or offered in the App Store, with the same rollout stages and halt as other updates. Staging downloads only approved files, within a size limit, and checks them against the metadata.
4. **Install:** a new setting type, working name `linux.firmware_updates@1`, names the approved files. The agent downloads the file, checks its hash and installs it with `fwupdmgr local-install`. It never turns off fwupd's own signature, version and power checks and never uses `--force`.
5. **Result:** the agent reads fwupd's result after the restart and reports the version that runs now. An update that waits for a restart is `pending`, not `failed`.

## Rules

- Firmware installs ask the update schedule and the install plan first, as every update does, and never restart a device outside what the schedule allows.
- A UEFI or TPM update can change the measurements a TPM-sealed LUKS key depends on, so the next start may ask for the passphrase. The agent checks how the drive unlocks and holds the update when no passphrase or recovery key is enrolled.
- No automatic downgrade. An admin can approve an older release where the maker allows it.
- Older agents report the new setting type `unsupported`, which counts as compliant.

## Not covered

Virtual machines mostly have no firmware to update. Windows firmware stays with driver updates. Yocto images keep their own image updates. FreeBSD can be looked at later.

## Tests

fwupd's own test device for the agent's unit and container tests, a small signed metadata fixture for staging, and one run on real hardware, since a lab VM can't show a real UEFI update.

## Decisions for the owner

1. Firmware approval is manual by default, with no automatic rule at first (recommended), because a bad firmware update can be hard to undo.
2. MyDM turns off the device's own LVFS remote while the setting applies, so only approved firmware is offered (recommended), or leaves it alone.
3. Which real PC may be used for the hardware run.
