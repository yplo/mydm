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
