# Linux firmware updates (fwupd)

Design of one part of MyDM (added 8 Dec 2026, asked for by the owner: "Add to plan to support fwupdmgr"). The order in which work is done is in [`PLAN.md`](../../PLAN.md) (phase 7); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md). **Status: the owner approved the [build spec](#build-spec) on 24 Dec 2026; it is being built on the branch `feature/linux-firmware`. Which real PC the hardware run may use is still open. Where the build spec differs from the sketch above it, the build spec wins.**

<!-- toc:begin -->
**Contents**

- [Goal](#goal)
- [What fwupd offers](#what-fwupd-offers)
- [How it would work](#how-it-would-work)
- [Rules](#rules)
- [Not covered](#not-covered)
- [Tests](#tests)
- [Build spec](#build-spec)
  - [Setting](#setting)
  - [Inventory section `firmware`](#inventory-section-firmware)
  - [Metadata on staging](#metadata-on-staging)
  - [Approvals](#approvals)
  - [What the agent does](#what-the-agent-does)
  - [Server and console](#server-and-console)
  - [Tests of the build](#tests-of-the-build)
- [As built](#as-built)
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

fwupd's own test device for the agent's unit and container tests, a small signed metadata fixture for staging, and a lab run with fwupd's emulated test device. No run on real hardware (owner, 24 Dec 2026: "Use emulator").

## Build spec

Written 24 Dec 2026. Security path: the agent writes firmware as root, and the server trusts a new publisher (the LVFS). Checked that day against the [fwupdmgr manual](https://github.com/fwupd/fwupd/blob/main/src/fwupdmgr.md), [`fwupd.conf`](https://github.com/fwupd/fwupd/blob/main/docs/fwupd.conf.md), the [remote file format](https://github.com/fwupd/fwupd/blob/main/docs/fwupd-remotes.d.md) and the live LVFS files.

### Setting

New type `linux.firmware_updates@1`, written by the server into the group's managed policy `Drivers: <group>`, beside the driver settings. Older agents report it `unsupported`, which counts as compliant. The schema file is added with the code:

```json
{
  "$id": "mdm:setting/linux.firmware_updates@1",
  "title": "Firmware updates (Linux)",
  "x-category": "Updates",
  "x-platforms": ["linux"],
  "type": "object",
  "properties": {
    "only_approved": {
      "type": "boolean", "default": true,
      "title": "Only firmware approved here",
      "description": "Turns off the device's own firmware sources (fwupd remotes) while the setting applies. They come back when it is removed."
    },
    "min_battery_percent": {
      "type": "integer", "minimum": 10, "maximum": 100, "default": 30,
      "title": "Battery needed", "x-stricter": "higher"
    },
    "firmware": {
      "type": "array", "maxItems": 500,
      "title": "Approved firmware",
      "description": "Written by the server from the approvals.",
      "items": {
        "type": "object",
        "required": ["release_id", "guids", "version", "version_format", "action", "sha256", "size"],
        "properties": {
          "release_id": {"type": "string", "minLength": 1, "maxLength": 200},
          "name": {"type": "string", "maxLength": 200},
          "vendor": {"type": "string", "maxLength": 200},
          "guids": {"type": "array", "minItems": 1, "maxItems": 200, "items": {"type": "string", "pattern": "^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"}},
          "version": {"type": "string", "minLength": 1, "maxLength": 100},
          "version_format": {"type": "string", "minLength": 1, "maxLength": 40},
          "from_versions": {"type": "array", "maxItems": 100, "items": {"type": "string", "maxLength": 100}, "title": "Go back only from these versions"},
          "action": {"enum": ["install", "optional", "downgrade"]},
          "approval": {"type": "string", "minLength": 1, "maxLength": 64},
          "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
          "size": {"type": "integer", "minimum": 1}
        }
      }
    }
  }
}
```

### Inventory section `firmware`

From `fwupdmgr get-devices --json`: per device `name`, `vendor`, `guids`, `version`, `version_raw`, `version_format`, `protocol`, `updatable`, `needs_restart`, `needs_power`, and the last result (`state`, `error`). Left out: serial numbers, fwupd's device ID and the physical path. fwupd hides serial numbers itself unless `ShowDevicePrivate` is on, and the agent drops them in any case.

- `answered: false` with a reason where fwupd is missing, too old or doesn't answer. That is "not reported", never "up to date".
- UEFI devices may show their version as a plain number until fwupd has seen metadata for them. The server then converts `version_raw` with the version format of the matching release, and offers nothing when it can't.
- At most 200 devices. The agent asks at enrollment and every 6 hours, after an install and after a restart, and doesn't start fwupd more often.
- Virtual machines report what fwupd finds, usually nothing.

### Metadata on staging

- Only `mdm-staging` calls the LVFS, once a day, and only if at least one device reports the section. It fetches `firmware.xml.zst` (about 2 MB) and its `.jcat` from `cdn.fwupd.org` with `If-None-Match`. No device data leaves the site: the whole list is fetched and matched here.
- **Signature:** the `.jcat` file holds detached PKCS#7 signatures. Staging accepts the metadata only when a signature chains to an LVFS root pinned in `schema/firmware/roots/`. There are two: the classic one (`LVFS-CA.pem`) and the ML-DSA one (`LVFS-CA-2025PQ.pem`). One valid classic signature is required. The ML-DSA signature is checked too once our PKCS#7 code reads it; until then its presence is only noted. A checksum alone is never enough. Older metadata than the one held is refused.
- **Matching:** only releases with a GUID that an enrolled, not-retired Linux device reports are kept: ID, name, maker, GUIDs, version, format, urgency, release notes as plain text, CVEs, size, SHA-256, required fwupd version, required current firmware, and whether the maker rolls it out in phases.
- A changed file layout is an error the console shows, never "no updates".
- **Files:** staging downloads a `.cab` only after its approval, checks size and SHA-256 against the signed metadata and puts it into the content store. They count towards `drivers.cache_max_gb`. The LVFS allows 1,000 downloads a day per address, so staging stops at 200.
- **Air-gapped sites:** a remote staging machine sends the matched releases and files in its bundle, as it does for drivers. Without one, an admin uploads a `.cab` by hand; its own signature is checked against the same roots.

### Approvals

As for drivers: per device group, `install` or `optional` (offered in the App Store), by hand, with the rollout stages and the automatic halt of `os_update_rollout.*`. `update_approvals.item_kind` gets the value `firmware`.

- `downgrade` is a separate action with its own confirmation. It names the versions it goes back from, so it never touches a device that has another one. The device's fwupd still refuses where the maker forbids it.
- Permissions: `app.view` to see, `app.update.approve` to approve, as for drivers.
- No automatic rule. A release marked critical by its maker is only shown first.

### What the agent does

For each approved item, only where a reported GUID fits:

```mermaid
flowchart TD
    A[Approved item] --> B{Device with a fitting GUID?}
    B -->|no| N[Nothing to do, compliant]
    B -->|yes| C{Installed version older, or downgrade from a named version?}
    C -->|no| N
    C -->|yes| D{Power, battery and drive unlock safe?}
    D -->|no| P[pending with the reason]
    D -->|yes| E{Install plan and business hours allow?}
    E -->|no| P
    E -->|yes| F[Download, check hash, local-install]
    F -->|fwupd refuses| X[failed with its reason, no retry for this file]
    F -->|done| G{Needs a restart?}
    G -->|no| R[Read the version again, compliant]
    G -->|yes| W[pending until the restart, then read the result]
```

- The file is installed with `fwupdmgr local-install <file> --no-reboot-check --assume-yes`, run directly and never through a shell, with no option that lowers a check. The command prints no JSON (read in the source of fwupd 1.9 on 24 Dec 2026), so the exit code and its error text tell a failure (2: nothing to do), and the result is read with `get-devices --json` afterwards. fwupd 1.9 writes `UpdateState` there as a number, later releases as a word; both are read. The agent refuses to install when `fwupd.conf` has `OnlyTrusted=false`, and says so.
- **Before writing:** mains power, or at least `min_battery_percent`; no other package or firmware job running; the item written down first, so a crash in the middle is reported and never repeated by itself.
- **Encrypted drives:** a system firmware, Secure Boot list or TPM update changes what a TPM checks. Where `disk_encryption::tpm_unlock_in_use` says the drive unlocks through the TPM, the agent goes ahead only if the LUKS header also has a passphrase or recovery key, and the person is told first that the next start may ask for it. MyDM never re-enrolls the TPM by itself.
- **Restarts** go through the update schedule and the questions of `mdm.install_prompts@1`. The agent never starts one for firmware alone outside them.
- **One attempt per file and device.** After a failure the item stays `failed` with fwupd's reason until an admin approves again or a newer version comes. The device counts attempts by file and `approval`, the ID of the approval.
- **`only_approved`:** the agent turns off the enabled remotes with `fwupdmgr disable-remote`, remembers which, and turns exactly those on again when the setting goes. A person with root rights can still install by hand; the inventory shows the new version.
- **Not where it can't work:** no fwupd, a version without `local-install`, a Yocto image or a read-only system without fwupd: `unsupported`. fwupd is not installed by MyDM at first.

### Server and console

- One migration, additive: `firmware_releases` (per tenant, row-level security), `firmware_catalog_status`, and the wider check on `update_approvals.item_kind`. Rights: staging writes the releases, `mdm-device` reads nothing new.
- `GET /api/v1/firmware`, `GET /api/v1/firmware/{release_id}` (which devices fit, their versions), `POST /api/v1/firmware/approve`, `POST /api/v1/firmware/revoke`, `POST /api/v1/firmware/files` (upload).
- Console: a **Firmware** part on the Driver updates page, and the devices' firmware in their inventory. `mydmctl firmware list|show|approve|revoke|upload`.
- Install plan kind `firmware`; an older server doesn't know it and the item stays `pending` where plans are required.
- Audit: approval, revoke, upload and each result. Timeline: version changes.

### Tests of the build

- `mdm-core`: version formats and comparison against fwupd's own test vectors, matching, downgrade only from named versions.
- Staging: a small metadata file signed with a throwaway root; wrong root, changed byte, checksum only, older file and changed layout all refused.
- Agent with `FakeSys`: each branch of the diagram, a crash while writing, TPM unlock without a passphrase, `OnlyTrusted=false`, remotes put back.
- Container lab run (`server/deploy/lab-fwupd-test.py`) on Ubuntu, Rocky and openSUSE with the test device built into their fwupd packages (`TestDevices=true`: a webcam at version 1.2.2). The real LVFS list carries signed firmware 1.2.4 for it, so the run covers the real list, its signature, the download, the approval, the install, going back, a failed write, a pending restart and taking everything back.
- **Lab run passed** (24 Dec 2026): Ubuntu 24.04 with fwupd 2.0.20 16/16, Rocky 10 with 2.1.6 and openSUSE Tumbleweed with 2.1.10 together 31/31. Files used, fetched by the lab's staging from the Linux Vendor Firmware Service with the owner's agreement of the same day:
  - the list `https://cdn.fwupd.org/downloads/firmware.xml.zst`, read 24 Dec 2026 13:30 UTC, signed by "fwupd.org 2025", 2,019,181 bytes, SHA-256 `5a035d313ab732d073e0a2d12746cf1baeae5e7205ab27fc190df5c7b626d7b7` (it changes with every new firmware);
  - `fakedevice124.cab` (version 1.2.4 for the test webcam), 42,481 bytes, SHA-256 `28d1bac4f5c22dad99de40efd065188bb2dfc7e29af5c7f2714362181375eacc`.
- Only emulated devices (owner, 24 Dec 2026: "Use emulator"). That leaves untested: a UEFI update applied at a real restart, the TPM unlock after it, and real parts.

## As built

24 Dec 2026, on `feature/linux-firmware`. Different from the spec above:

- Approvals are taken back through `DELETE /api/v1/update-approvals/{id}`, as for drivers, not `POST /api/v1/firmware/revoke`.
- Not built: rollout in stages with the automatic halt (drivers don't have it either; approve for a small group first), the LVFS' own phased rollout, and checking the ML-DSA signature.
- A third table, `firmware_lookups`, holds the parts to look for, so a remote staging machine without a fleet knows them.
- Checked against the real list on 24 Dec 2026 (4,565 device kinds, 11,368 releases). A part that many makers' PCs share, such as the Secure Boot key list, is told apart by the other parts the release requires (`needs_guids`): without them the release isn't for that PC. Releases whose maker stops the LVFS from handing them out are left out. Requirements on the PC model are shown, and fwupd checks them on the device.
- An approval that would undo another one for the same devices, and the other way round, is refused.

## Decisions for the owner

1. **Approval by hand only**, with no automatic rule (recommended): a bad firmware update can make a device unusable.
2. **`only_approved` on by default** (recommended), so the desktop's own software center doesn't offer firmware nobody approved.
3. **System firmware on drives that unlock through the TPM:** go ahead when a passphrase or recovery key exists (recommended), or never install it there.
4. **Which real PC** may be used for the hardware run: none, the test uses emulated devices (owner, 24 Dec 2026).
