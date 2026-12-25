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

<!-- toc:begin -->
**Contents**

- [Build spec: USB on Android](#build-spec-usb-on-android)
- [Build spec: USB control on Windows and Linux](#build-spec-usb-control-on-windows-and-linux)
  - [Setting `desktop.usb_control@1`](#setting-desktopusb_control1)
  - [How the agent enforces it](#how-the-agent-enforces-it)
  - [What the device sends](#what-the-device-sends)
  - [Server and console](#server-and-console)
  - [Tests and lab](#tests-and-lab)
  - [As built (21 Dec 2026)](#as-built-21-dec-2026)
  - [Decisions (owner, 21 Dec 2026: the first option of each)](#decisions-owner-21-dec-2026-the-first-option-of-each)
<!-- toc:end -->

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

## Build spec: USB control on Windows and Linux

Status: approved by the owner 21 Dec 2026 (the first option of each decision below). Security path: the agent blocks devices and changes kernel and Windows device policy. Branch `feature/usb-control`, contract §59 (additive in v1; §58 is Android's `android.usb@1`). Phase 6 item `usb-control`. The eBPF part is in [Linux enforcement with eBPF](linux-enforcement-with-ebpf.md#build-spec-ebpf-foundation-usb-write-blocking-and-exec-control).

### Setting `desktop.usb_control@1`

A new type (`x-platforms` windows, linux; FreeBSD reports it `unsupported`). Older agents report it `unsupported`, which counts as compliant (rule 5). Several policies: the first in merge order wins, like app control.

| Field | Values (default first) | Meaning |
| --- | --- | --- |
| `mode` | `monitor`, `audit`, `enforce` | `monitor` records devices plugged in and out; `audit` also records what would be blocked; `enforce` blocks. An unknown value counts as `monitor`: an agent never blocks in a mode it doesn't know |
| `default` | `allow`, `block` | What happens to a device no rule names. `block` = only the allow rules let devices in |
| `storage` | `allow`, `read_only`, `block` | USB mass storage (class 08) not named by a rule. Phones and cameras (MTP/PTP, class 06) are the class `phone_camera` below |
| `classes` | `{phone_camera, wireless, network, printer, audio, video, smart_card, other}` each `allow` or `block` | Class rules for devices no ID rule names. Absent = follows `default` |
| `rules` | `[{id, action allow\|block\|read_only, match {vendor_id, product_id?, serial?}, until?, note?}]`, at most 2000 | ID rules win over class rules. `vendor_id` alone = the whole vendor. `read_only` only makes sense for storage |
| `strict_input` | `false` | Off: keyboards, mice, other input devices and hubs are always allowed unless a rule names them, so a policy can never lock people out. On: an input device not present when the setting first applied is blocked until allowed (fake-keyboard attacks). Composite devices: only the input interface counts as input |
| `apply_to_connected` | `true` | Also block devices already plugged in when the setting arrives. Off: they keep working until unplugged |
| `report_serials` | `true` | Send serial numbers with events and inventory |
| `notify` | `{user_style: [notification, tray], can_request: true, durations_minutes: [60, 480, 1440, 10080]}` | As app control's `notify` (§24) |
| `fail_closed` | `false` | Linux only: keep new devices out while the agent isn't running (see below) |

Publish checks (`mdm-api`): IDs are four hex digits, serials 1 to 126 printable characters, `until` at most 90 days ahead; a rule `block` on vendor `1d6b` (Linux root hubs) is refused. The console warns when `default: block` and `strict_input` are both on.

### How the agent enforces it

**Windows** (agent plugin `usb_control.rs`; Windows' device installation restrictions, enforced by Plug and Play itself, so blocks hold while the agent is stopped):

- Writes `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`: `DenyDeviceIDs` (`USB\VID_xxxx&PID_yyyy`, and `USB\Class_08` style compatible IDs for class rules, never a setup class GUID, which would also take internal disks), `DenyInstanceIDs` for serials, `DenyDeviceIDsRetroactive` from `apply_to_connected`; `default: block` uses `DenyUnspecified` with `AllowDeviceIDs` / `AllowInstanceIDs` and `AllowDenyLayered` (Windows 10 2004 and later). Input devices, hubs and the USB host controllers always go on the allow side unless a rule or `strict_input` says otherwise.
- Windows 7, 8.1 and Windows 10 before 2004 have no layered evaluation: `default: block` with any block rule, and serial rules, are reported `unsupported` with the reason there; everything else works.
- Read-only storage: per device the agent sets the disk's read-only attribute when it arrives (`IOCTL_DISK_SET_DISK_ATTRIBUTES`, not persistent, so the stick is writable again in another PC) and remounts its volumes; `storage: read_only` also writes the removable disk `Deny_Write` policy, unless a rule allows writing to some device.
- Values that were there before are recorded and put back when the setting goes; then `pnputil /scan-devices` lets blocked devices install. A `windows.admin_templates@1` setting that also sets these values makes the plugin report `failed` with the conflict instead of fighting it.
- Events from device arrival notifications (`CM_Register_Notification`); a device stopped by the policy shows as `blocked`.

**Linux** (same plugin; the kernel's USB authorization, as USBGuard does, without another service):

- In `enforce` the agent sets `authorized_default` to 0 on every root hub, listens to kernel uevents (netlink, no libudev), and authorizes each new device, or each allowed interface of it (`interface_authorized_default`, per-interface `authorized`), so a stick that also claims to be a keyboard gets only its keyboard. Devices already present are checked at start and when the setting arrives; a blocked one is deauthorized.
- The agent decides within 1 second; a device it can't decide stays out and is reported.
- When the agent stops, its unit's `ExecStopPost` sets `authorized_default` back to 1, so a crashed or stopped agent never leaves a PC without a keyboard; systemd restarts it, and the stop shows in `agent_protection`. With `fail_closed` the value stays 0 (only devices already in use keep working). The kernel command line is never changed: at boot devices come up authorized and the agent checks them as it starts.
- Read-only storage: a udev rule the agent writes (`/etc/udev/rules.d/61-mydm-usb.rules`, only for USB disks the setting names, or all with `storage: read_only`) marks the block device read-only (`BLKROSET`) before the desktop can mount it; where BPF LSM runs, an eBPF program also refuses writes to it and turning it back to writable (eBPF spec).
- Undo: `authorized_default` back to 1, every device the agent deauthorized authorized again, the udev rule removed.

**Exceptions and stopping it:** commands `usb_control_allow` `{match, until, request_id?}` (at most 90 days; the device ends it itself, offline too) and `usb_control_suspend` `{minutes}` (0 ends; at most 10080; enforcement becomes audit), sent only through the USB endpoints below, never the generic commands endpoint.

### What the device sends

- **Inventory section `usb`** (Android's §58.2, extended additively): `devices` gain `interfaces` (`{class, subclass, protocol, authorized}`), `state` `allowed|blocked|read_only`, `rule` (the rule ID that decided) and `port`. Serial left out without `report_serials`.
- **`POST /device/v1/usb/events`** `{v, events: [{id, at, kind connected|disconnected|blocked|would_block|allowed_by_exception, device, user?, rule?, reason, mechanism, count}], requests: [{id, at, device, reason?, minutes, user?}]}` → `{accepted, decisions: [{id, state pending|approved|denied|expired, until?, message?}]}`, the same shape and caps as app control's events (2000 events, 50 requests, 30 days kept while the server answers `404`). Repeats of one device within a minute are counted, not repeated. A deferrable route (`busy::deferrable`).
- **Local socket (additive):** `Status.blocked.items` gain `kind` (`app` when absent, `usb`) and `device` (name, IDs); `request_approval` with a USB block's ID makes a USB request. The tray's Blocked list shows USB devices under their own heading; the user is the one at the active seat (Linux `loginctl`, Windows the console session).

### Server and console

- Migration: `usb_events` (split by month like `device_reports`, pruned through a `HistoryRule`, setting `history.usb_events_days`, default 180) and `usb_requests`, both with `tenant_id` and the forced RLS policy.
- Admin API: `GET /api/v1/usb/events`, `GET /api/v1/usb/devices` (every device seen across the fleet, with names from the bundled USB ID list, how many PCs, last seen), `GET /api/v1/usb/requests`, `POST /api/v1/usb/requests/{id}/approve|deny`, `POST /api/v1/devices/{id}/usb/allow|suspend`. Permissions `usb.view` (every role) and `usb.manage` (Owner, Admin, Helpdesk). Audited.
- USB names: `schema/usb-ids/usb.ids` from linux-usb.org (BSD-3-Clause option), packed like `schema/app-icons`; names only, used for display.
- Console: **USB devices** under Security (events, devices seen, requests; "Allow this device" adds an allow rule to a chosen policy as a draft), a USB block on the device page, the setting form from the schema. `mydmctl usb events|devices|requests|allow`.

### Tests and lab

- Unit: rule decisions in `mdm_core::usb_control` (one function used by both platforms and the server's "what would happen" preview), registry and sysfs writers against `FakeSys`, undo.
- Server: `mdm-device/tests/usb_flow.rs` (events, requests, decisions, an agent without the section, RLS).
- Lab, Linux: an Ubuntu 24.04 and a Rocky 10 VM in KVM on `mdm-labhost` with QEMU's emulated USB stick and keyboard hot-plugged by the script (`device_add usb-storage` / `usb-kbd`): blocked, allowed by ID and serial, read-only, request and approval, agent stopped (fail open and `fail_closed`), undo. Windows: the Windows 11 VM with a USB stick passed through by VMware (`usb.autoConnect` in the `.vmx`), or a Windows VM in QEMU on `mdm-labhost` with the same emulated devices if no stick is available.

### As built (21 Dec 2026)

Where the code differs from the spec above, and why:

- `usb_events` is a plain table pruned row by row (`HistoryRule`, setting `history.usb_event_days`, default 180), not split by month: the agent counts repeats of one device within a minute on one event, so it grows far slower than `device_reports`, and the monthly split's table list is fixed in a migration function.
- `POST /device/v1/usb/events` is not in `busy::deferrable`: like app control's events it carries requests a person waits for, and the agent calls it only when it has something to send.
- The fleet list is `GET /api/v1/usb/models` (one line per `vvvv:pppp`: devices, blocks, would-blocks, last seen). Names come from the devices' own descriptors; the bundled `usb.ids` list is left for later.
- Windows: the read-only attribute is set with `Set-Disk -IsReadOnly` and the volumes dismounted (`fsutil volume dismount`), through the agent's `Sys::run`, instead of the IOCTL; arrivals are found by polling the Configuration Manager's device ID lists every 2 seconds (calls that exist on Windows 7) instead of `CM_Register_Notification`.
- Linux: one netlink uevent socket per agent (no libudev); a full rescan every 30 seconds catches anything a lost uevent missed.
- A block reaches the console at once (the round is nudged) when `notify.admin_on_block` is on; a change in the devices plugged in sends the inventory section `usb` alone within a round.

### Decisions (owner, 21 Dec 2026: the first option of each)

1. Linux fails open when the agent stops (keyboards keep working), with `fail_closed` as the opt-in. Recommended.
2. `apply_to_connected` defaults to `true` (a stick already plugged in is blocked when the policy arrives). Recommended for security; `false` is gentler.
3. `report_serials` defaults to `true`.
4. Lab for Windows: a real USB stick passed through to the Windows 11 VM, or the QEMU route.
