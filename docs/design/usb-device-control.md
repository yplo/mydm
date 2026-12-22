# USB device control

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


A `usb-control` plugin logs every USB device that is plugged in and can block devices by class or allow only listed devices by vendor and product ID (VID:PID), optionally down to a single serial number.

**Rules (`usb_control` setting):**

- **Modes:** monitor only; block listed devices; or block everything except the allow list. Each can start in audit mode, which logs what would be blocked.
- **Rule matches:** `vid:pid` (for example `0781:5583`), a whole vendor (`0781:*`), a serial number for one specific stick, or a device class (mass storage, phones over MTP/PTP, wireless adapters, printers, cameras).
- **Storage options:** block, read-only or allow for mass storage, separately from other classes.
- **Exceptions:** per user group, or time-limited for one device. Users ask for one with **Request approval** in the block notification, the dialog box or the tray's **Blocked → USB devices** list; an admin approves it in the same request flow as temporary admin rights (owner, 2 Dec 2026; "Blocked items: what users see and how they ask for approval").
- **Safety default:** keyboards, mice and hubs stay allowed unless a rule names them, so a policy can't lock users out. An optional strict mode also blocks unknown keyboards, against fake-keyboard attacks.

**How each platform enforces it:**

|  | Monitoring | Enforcement by VID:PID | Class and storage rules |
| --- | --- | --- | --- |
| Windows | Device arrival notifications in the agent service | Device installation restriction policies with allow and deny lists of device IDs, also applied to devices already installed | Device class restrictions; removable storage read or write deny |
| Linux | udev events read by the Rust agent | The kernel's USB authorization: new devices start unauthorized and the agent authorizes only allowed ones, the same mechanism USBGuard uses, with no extra service | Per-interface authorization; writes to USB storage refused by an eBPF hook, or storage mounted read-only where eBPF isn't available |
| Android | USB attach events (host mode) logged by the agent | Not available: Android doesn't let management apps block USB devices by ID (some phone makers offer their own APIs) | USB file transfer and external media restrictions; USB data turned off entirely where the hardware supports it |

**What users and admins see:**

- Users are told when a device is blocked, in the way the policy picks (`notify.user_style`: notification, dialog box, tray; default notification + tray), naming the device and offering **Request approval** (same pieces as app control, "Blocked items: what users see and how they ask for approval").
- The console lists every USB event (device, VID:PID, name, serial, class, user, time, allowed or blocked) and a fleet-wide catalog of devices ever seen, with names from the bundled USB ID database. An event can be turned into an allow rule in one click.
- Connected USB devices are part of the inventory and its change history; `usb.blocked` and `usb.connected` webhook events support alerting.
- **Database:** `usb_events` (device, time, vid, pid, serial, class, user, result); rules live in the signed policy like any other setting.

## Build spec: USB on Android

Status: approved by the owner 21 Dec 2026; built on `feature/android-usb` (contract §58). Phase 3 item "USB: attach monitoring and class restrictions".

Android can't block a USB device by class, vendor or product ID from a management app, so the Android part is smaller than the desktop one: what Android can turn off, and a record of what was plugged in. Blocking SD cards and USB storage, and USB file transfer, stay in `android.restrictions@1` as they are.

**Setting `android.usb@1`** (new type: older agents report it `unsupported`, which counts as compliant; `x-amapi` names `deviceConnectivityManagement.usbDataAccess`):

| Field | Values | What the agent does |
| --- | --- | --- |
| `usbDataAccess` | `ALLOW_USB_DATA_TRANSFER` (default), `DISALLOW_USB_FILE_TRANSFER`, `DISALLOW_USB_DATA_TRANSFER` (AMAPI's names) | File transfer off: the `DISALLOW_USB_FILE_TRANSFER` user restriction. Data off: `DevicePolicyManager.setUsbDataSignalingEnabled(false)` (Android 12 and later, fully managed or company-owned work profile, and only where `canUsbDataSignalingBeDisabled()` says the hardware can). Only charging works then, and Android also turns USB debugging off |
| `monitor` | `true` / `false` (default `false`) | Report USB devices and connections in the inventory as they change |

- **Where data can't be turned off** (older Android, a phone whose hardware can't, a personal phone): the agent turns file transfer and USB storage off instead and reports the setting `unsupported` with the reason and what it did instead, so the console shows the gap. A personal phone's work profile gets only the file-transfer restriction inside the profile (`ManagementMode` line: work profile).
- **Two settings, one restriction:** `android.restrictions@1` `usbFileTransferDisabled` and this setting may both turn file transfer off. The restriction stays on while either asks for it, and dropping one never turns it off for the other (`DpcBackend` keeps who set it).
- **Undo:** dropping the setting turns data signaling back on only if the agent turned it off.

**Monitoring: inventory section `usb`** (optional on both sides; older servers ignore it, devices that don't send it count as not reported):

- `connected_to_computer`, `functions` (`mtp`, `ptp`, `rndis`, `midi`, `adb`) from Android's sticky USB state broadcast;
- `devices` in host mode (`UsbManager.getDeviceList()`): vendor and product ID, class, maker and product names, and the serial where Android lets the agent read it (it needs the person's USB permission), on company-owned phones only;
- `accessories` (USB accessory mode): maker, model, version;
- `data_signaling`: `on`, `off` or `not_supported`.

While `monitor` is on, the push service listens for attach, detach and USB state changes and runs a round 20 to 60 seconds later, as app changes do, so the device's inventory history shows when each device was plugged in and taken out. No new table, route or migration: the generic inventory and its change history carry it, and `mdm_core::inventory::comparable` ignores the order of devices. On a personal phone nothing is collected (it is personal-side data), and the server strips the section again.

**Console:** a USB block in the device's inventory and its timeline lines; the setting form from the schema. Class and ID rules are shown as "not available on Android" when the desktop `usb_control` setting arrives in phase 6.

**Tests:** JVM tests for the decision (what is applied where, by mode, Android version and hardware), `StringsTest` labels in every language, a server test that a personal phone's `usb` section is stripped, and an emulator run (`android/scripts/usb-emulator-test.py`): file transfer restriction set and undone, the fallback reported where the emulator can't turn data off, USB state changes reported. A real phone run is left for data signaling and host devices, which the emulator lacks.
