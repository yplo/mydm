# Replace device

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


An admin can replace a device with new hardware and keep everything configured for it. The new hardware gets its own device record, which inherits the old one's group, user, mode and settings, and the old record is retired and linked to it (owner, 9 Dec 2026: certificates, signed manifests, commands and vault entries stay keyed to the hardware that produced them, so an old phone can never act as the new one). The console shows one timeline across both records. Wire details: `docs/contracts/v1.md` §43.

**What carries over:**

- Name and hostname, device groups, tags, custom attributes and notes
- Primary user and that user's groups
- Policies, including any assigned directly to this device, and the management mode (for example fully managed or kiosk)
- Required apps, and optionally the available apps the old device had installed (taken from its inventory history)
- Kiosk profile, Wi-Fi and 802.1X profiles, certificate templates, mesh access rules, maintenance windows, pinned versions

**What is new on the replacement:**

- Device certificates, client certificates, offline unlock secret and rotating local admin password. Keys are never copied between devices.
- A new mesh VPN node with the same name and access rules.
- User files and app data aren't moved by the MDM; that stays with your sync or backup tools.

**How it works:**

1. **Start:** the admin opens the old device and chooses Replace. The console previews what will carry over and flags anything the new hardware may not support (for example a different OS version or a phone without a work-profile feature).
2. **Link the new hardware**, in one of three ways:
   - a replacement QR code or enrollment link that only works for this device, or
   - the new device's serial number entered in advance, so it links itself when it enrolls, or
   - for OIDC enrollment, the user picks "replacing my old device" and the admin approves.
3. **Enroll:** the new device enrolls, receives the device's existing policy revision and apps, and reports compliance. The console shows progress until it is compliant.
4. **Retire the old hardware:** chosen at the start: wipe now, wipe when it next connects, retire without wiping, or keep both active for an overlap period (default 7 days) before wiping. Its certificates are revoked when it's wiped or the overlap ends.

**Details:**

- **Same platform by default:** Windows to Windows, Android to Android. Switching platform is allowed with a warning, carrying over only settings the new platform supports.
- **Recovery keys:** the old disk's BitLocker or LUKS recovery key is kept for 90 days after replacement, in case data must be recovered from the old drive.
- **Timeline:** the device's inventory history continues, with a "hardware replaced: serial A → serial B" entry.
- **Quotas:** the old and new hardware count as one device during the overlap.
- **Bulk refresh:** a CSV of old serial → new serial replaces many devices at once, for hardware refresh projects.
- **Access and audit:** needs the `device.replace` permission; optional second-admin approval (setting `devices.replace_approval`, built 22 Dec 2026: ask, approve, start); logged, with a `device.replaced` webhook event and REST API endpoint.
- **Database:** `device_hardware` gains the hardware instance (serial, active from, active to), and `device_replacements` records each replacement (old hardware, new hardware, method, status, started, completed).

**Windows and Linux, as run (19 Dec 2026):** `server/deploy/lab-replace-test.py` replaced a Linux VM by another, and device records by a Windows 11 VM, through both linking methods and confirmed what carries over and what is new (contract §43.6). Two things it found. First, a spare PC that was enrolled before brought the user of its own earlier record, because re-enrolling the same hardware keeps that user; the replaced device's user now wins, like its group (`mdm_db::devices::take_primary_user`). Second, the desktop agent doesn't carry out `wipe` (it answers `unsupported`), so on Windows and Linux only "retire without wiping" finishes by itself; with a wipe choice the replacement waits as `enrolled` until the old device is retired by hand. Offering only retire for desktops is the owner's decision.
