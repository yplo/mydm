# USB device control on Windows and Linux

> **Built on 21 Dec 2026** (branch `feature/usb-control`, contract §59). Design: [USB device control](design/usb-device-control.md#build-spec-usb-control-on-windows-and-linux). Android phones have their own setting, `android.usb@1`: see [Managing Android devices](ANDROID-MANAGEMENT.md).

USB control records the USB devices people plug into Windows and Linux PCs, and can block them by kind (storage, phones and cameras, wireless adapters and so on) or by maker, model and serial number. People see why a device was blocked and can ask IT to allow it for a while.

<!-- toc:begin -->
**Contents**

- [The safe way to start](#the-safe-way-to-start)
- [What the policy decides](#what-the-policy-decides)
- [How each system enforces it](#how-each-system-enforces-it)
- [What people see](#what-people-see)
- [Requests and exceptions](#requests-and-exceptions)
- [Who may do what](#who-may-do-what)
- [History](#history)
<!-- toc:end -->

## The safe way to start

1. Add **USB control** (`desktop.usb_control@1`) to a policy with **Mode** set to **Monitor**. Devices plugged in show on **Security → USB devices** and on each device's page. Nothing is blocked.
2. Switch to **Audit**. Devices the policy would block are listed as **would block**, still working.
3. Add allow rules for what people need (the **Models** list shows each model seen and on how many PCs), then switch to **Enforce**.

Keyboards, mice and hubs are never blocked unless a rule names them, so a policy can't lock anyone out of a PC. **Strict input** blocks input devices that weren't there when the policy first applied, against sticks that pretend to be keyboards.

## What the policy decides

| Field | What it does |
| --- | --- |
| **Mode** | Monitor (record only), Audit (also record what would be blocked), Enforce (block) |
| **Default** | Allow or block a device no rule names. Block means only allow rules let devices in |
| **USB storage** | Allow, read-only or block for USB sticks and disks no rule names |
| **Classes** | Allow or block phones and cameras, wireless adapters, network adapters, printers, audio, video, smart card readers and everything else |
| **Rules** | Allow, block or read-only for a maker (`0781`), a model (`0781:5581`) or one stick (model and serial number), optionally until a date. A rule wins over the class rules; the narrowest rule wins |
| **Apply to connected** | Also block devices already plugged in when the policy arrives (on by default) |
| **Report serials** | Send serial numbers with events and inventory (on by default) |
| **Requests** | Whether people may ask for a blocked device, and for how long they may ask |
| **Fail closed** | Linux only: keep new devices out while the agent isn't running (off by default, so a stopped agent never leaves a PC without a keyboard) |

A device with several functions is decided per function: a stick that also claims to be a keyboard keeps its keyboard and loses its storage, and shows as **partial**.

## How each system enforces it

- **Windows 10 2004 and later** use Windows' own device installation restrictions, so a block holds while the agent is stopped. Read-only storage sets the disk's read-only attribute when it arrives. An administrator on the PC can clear that attribute, so where no device is allowed by a rule or an approval the agent also turns on Windows' own "deny write access to removable disks" policy. When a device that was kept out is let in (by a rule, an approval, or dropping the setting), the agent removes it from Windows' device list and scans again, because Windows otherwise keeps the refused installation (problem code 28) even after the restriction is gone. Windows 7, 8.1 and Windows 10 before 2004 have no layered rules: a policy that blocks a class and allows some models of it, or that names serial numbers, is reported **unsupported** there with the reason.
- **Linux** uses the kernel's USB authorization, as USBGuard does, without another service: new devices start unauthorised and the agent lets in only allowed ones, function by function. Read-only storage is a udev rule that marks the disk read-only before the desktop mounts it. When the agent stops, ports take new devices again unless **Fail closed** is on.
- **FreeBSD** reports the setting **unsupported**. Agents older than 21 Dec 2026 report it **unsupported** too, which counts as compliant.

If another policy (for example an Administrative Templates setting) already writes Windows' device installation restrictions, the setting reports **failed** and names the conflict instead of fighting it.

## What people see

A blocked device brings a notification naming it (or a dialog box, or the tray, as the policy's **Notify** says). It is listed in the tray's **Blocked apps** list with the time; **Request approval** asks IT, with a reason and one of the durations the policy offers. The answer appears in the same list, and an approved device works right away on that PC until the time ends, even offline.

## Requests and exceptions

```mermaid
stateDiagram-v2
    [*] --> pending: a person asks on the device
    pending --> approved: Approve
    pending --> denied: Deny
    pending --> expired: nobody decided in time
    approved --> [*]: the time ends on the device
```

The states are those of `usb_requests.status`, moved by `mdm-api/src/usb_control.rs` (`approve_request`, `deny_request`) and `mdm_db::usb_control::expire_requests`. A request waits `usb_control.request_expiry_hours` (Settings, default 24 hours).

- **Approve** sends that PC a signed command allowing that one stick (its serial number) for the time asked, or a time you choose; **any serial** allows the whole model.
- **Allow a device** on a device's page allows a model or one stick on that PC for a while without a request.
- **Suspend** turns blocking off on one PC for up to 7 days (blocks become would-blocks); 0 ends it early.
- To allow a device everywhere, add an allow rule to the policy.

Both commands are sent only through these USB actions, never the general **Send command**. Each one is in the audit log, and so is each request.

From the command line:

```sh
mydmctl usb events --kind blocked
mydmctl usb models --days 30
mydmctl usb requests
mydmctl usb approve <request id> --for 8h
mydmctl usb allow <device id> 0781:5581 --serial 4C530001 --for 1d
mydmctl usb suspend <device id> --for 1h
```

## Who may do what

| Permission | Roles | Allows |
| --- | --- | --- |
| `usb.view` | every role | USB events, models and requests |
| `usb.manage` | Owner, Admin, Helpdesk | approving and denying requests, allowing a device, suspending |

Changing the policy itself needs `policy.edit` and `policy.publish` as usual.

## History

USB events are kept for `history.usb_event_days` (default 180 days), closed requests for `history.request_days`; the nightly cleanup deletes older ones.
