# Removal requests: a person asks to take a device out of management

Build spec, approved by the owner on 15 Dec 2026 with both recommended choices, and built on `feature/removal-requests`. Wire format: [contract §51](../contracts/v1.md). It builds the part "User request from the agent" of [Unenrollment](unenrollment-user-requests-and-remote-unenroll.md). Security path: a request, once approved, ends management of a device. The order of work is in [`PLAN.md`](../../PLAN.md) phase 2.

<!-- toc:begin -->
**Contents**

- [What it does](#what-it-does)
- [Setting `mdm.removal_request@1`](#setting-mdmremoval_request1)
- [Life of a request](#life-of-a-request)
- [Server](#server)
- [On the device](#on-the-device)
- [Console and command line](#console-and-command-line)
- [When something goes wrong](#when-something-goes-wrong)
- [Tests](#tests)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## What it does

1. A person opens **Request removal from management** in the tray menu (Windows, Linux) or on the status screen (Android), gives a reason and sends it.
2. The request waits in the console under **Devices → Removal requests**. An admin approves it, choosing the same options as for **Unenroll** today, or declines it with a note.
3. The person sees the answer on the device. After an approval the device shows a notice, waits a few minutes and then unenrolls.

Nothing changes for a device until a policy allows requests. Unenrolling by an admin, by an offline code, or by removing the work profile in Android's settings works as before.

## Setting `mdm.removal_request@1`

A new setting type, so older agents report it `unsupported`, which counts as compliant. Platforms: Windows, Linux, FreeBSD, Android.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `allow` | true, false | `true` | People may send requests. Without the setting they may not |
| `decision` | `admin`, `automatic_personal` | `admin` | `automatic_personal`: requests from personal phones (BYOD work profile) are approved by the server at once; every other device still waits for an admin |
| `instructions` | text, at most 500 characters | empty | Shown above the reason field, for example where to hand the device in |
| `notice_minutes` | 0 to 60 | 5 | How long the notice shows before the device unenrolls |

FreeBSD has no tray: there the request is sent with `mydm-agent request-removal`, which Windows and Linux have too.

## Life of a request

Table `unenroll_requests`: tenant, device, the account's name, reason, state, note, options chosen, command, who decided, and the times. At most one open request per device.

```mermaid
stateDiagram-v2
  [*] --> pending: person sends it
  pending --> withdrawn: person takes it back
  pending --> declined: admin declines
  pending --> approved: admin approves, or automatic
  approved --> cancelled: admin cancels before the device ran it
  approved --> completed: device acknowledges the unenroll
  approved --> failed: command failed or expired
  pending --> closed: device retired in another way
```

## Server

- **Device API** (additive; an older server answers `404` and the agent says requests aren't available):
  - `GET /device/v1/removal-request`: the newest request, or none.
  - `POST /device/v1/removal-request` `{reason, user}`: makes one, or answers the open one. `403` unless a policy assigned to the device allows requests. A declined device can ask again after 24 hours, so nobody floods the queue.
  - `DELETE /device/v1/removal-request`: takes back a pending one.
- **Admin API:** `GET /api/v1/removal-requests?state=&device_id=` (`device.view`), `POST /api/v1/removal-requests/{id}/approve` `{settings, keep_agent, note}`, `/decline` `{note}` and `/cancel` (`device.wipe`, the permission unenrolling needs today). Device group scopes apply to all of them.
- **Approving** queues the ordinary signed `unenroll` command (90 days) through the same code and checks as the console's **Unenroll**, in one transaction with the decision. It is never a new way around those checks.
- **Audit:** `device.removal_requested`, `_withdrawn`, `_approved`, `_declined`, `_cancelled`. An automatic approval is recorded with the actor `system:removal-requests`.

## On the device

- **The account** is taken from the local socket's connection, never from the request. The agent sends the name for the admin to see; it gives no rights.
- **Local socket `agent_local@1`** (additive): ops `removal_request` `{reason}` and `removal_withdraw`; what the menu shows comes in the status answer's `removal`. Only the account that sent a request, or root, takes it back.
- **Notice:** `unenroll` gets an optional `notice_secs`. The agent shows the message, counts the time on its monotonic clock and then unenrolls. With nobody signed in it doesn't wait. The command stays unacknowledged meanwhile and runs only when the server hands it out again after the notice, so an admin can still take the approval back. Older agents ignore the field and unenroll at once.
- **Answers** arrive with the next sync round and show as a notification from the tray and on the Android status screen.

## Console and command line

- **Devices → Removal requests** with a count of pending ones: device, owner, person, reason, time, **Approve** and **Decline**. The device page shows an open request at the top.
- `mydmctl removal-requests list|approve|decline|cancel`.
- New texts in every shipped language. Guide: [Web console](../WEB-ADMIN.md), and the user's side in the Windows and Linux and the Android guides.

## When something goes wrong

| Case | What happens |
| --- | --- |
| Offline | The app says that a request needs a connection. Nothing is stored for later |
| Policy stops allowing requests | No new requests; a pending one stays for the admin |
| Device is replaced, wiped or unenrolled in another way | The request is closed |
| Command expires or the device reports a failure | `failed`, and an admin can approve again |
| Older agent | No menu entry; everything else as before |

## Tests

- Server: allowed only with the setting, one open request, the 24-hour wait, group scopes, permissions, automatic approval only for personal phones, approval and command in one transaction, every state above, an agent that never asks.
- Agent: the account from the connection, the notice across a restart, an older server.
- Console and language tests. Lab: the Windows 11 and Ubuntu VMs and the API 35 emulator, ending in a real unenroll.

## Decisions for the owner

Both decided as recommended (15 Dec 2026).

1. **Automatic approval only for personal phones.** The alternative is to let a policy allow it for company devices too, which lets anyone at the keyboard end management there. Recommended: personal phones only.
2. **Who decides:** the permission that unenrolling needs today (`device.wipe`, which the Helpdesk role lacks). The alternative is a new permission, so that Helpdesk can decide. Recommended: keep the same permission.

Second-admin approval for unenrolling many devices at once, and webhook events, stay with their own to-dos.
