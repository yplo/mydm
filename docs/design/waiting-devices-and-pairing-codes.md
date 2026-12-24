# Waiting devices and pairing codes

<!-- toc:begin -->
**Contents**

- [Purpose](#purpose)
- [What an admin does](#what-an-admin-does)
- [Pairing code](#pairing-code)
- [Data and API](#data-and-api)
- [Console](#console)
- [Demo mode](#demo-mode)
- [Failure cases](#failure-cases)
- [Older agents and servers](#older-agents-and-servers)
- [Security review points](#security-review-points)
- [Tests](#tests)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

**Status: built on `feature/waiting-devices` with the recommended options (22 Dec 2026); approved by the owner for merging 23 Dec 2026.** Written 6 Dec 2026, revised 22 Dec 2026 after a check against the code: the pairing code is an ordinary one-use enrollment token in a short form, so no agent and no contract changes. Security path (enrollment). Code: `mdm_core::pairing`, `mdm_db::waiting_devices`, `mdm-api/src/waiting_devices.rs`, `take_waiting` in `mdm-device`, console `waitingDevices.tsx`.

Asked for by the owner (6 Dec 2026: "also add emulators to the pre-existing devices list, i.e. android emulator devices, windows emulator devices, linux emulator devices so that a user can simply link the pairing code and launch into the demo"); background in [First-run setup](first-run-setup-recovery-and-system-status-in-the-web-admin.md) "Demo devices waiting for an emulator or VM".

## Purpose

A **waiting device** is made before the device exists: an admin sets its name, platform, group, device user and (on Android) management mode. It holds a one-time **pairing code**. The device that enrolls with that code takes over the name, group and user, so its policies apply at the first sync. This serves real use (a laptop prepared before it is handed out) and the demo (*Android emulator*, *Windows VM*, *Linux VM*).

## What an admin does

```mermaid
stateDiagram-v2
    [*] --> waiting: admin adds it
    [*] --> no_code: the demo adds it
    no_code --> waiting: new code
    waiting --> waiting: new code, old one revoked
    waiting --> paired: a device enrolls with the code
    waiting --> expired: code lifetime passes
    expired --> waiting: new code
    waiting --> deleted: admin deletes it, code revoked
    expired --> deleted: admin deletes it
    no_code --> deleted: admin deletes it
    paired --> [*]: an ordinary device from here on
    deleted --> [*]
```

1. **Devices → Waiting devices → Add waiting device**: name (it becomes the device's asset tag, since a hostname is always the one the device reports), platform, group, optional device user, and for Android fully managed or company-owned with a work profile. Personal phones are never prepared in advance.
2. The page shows the code once, how long it lasts, and the usual way to enroll that platform (QR code or one-line command) with the code already in it.
3. The person installs the agent with that command or QR code, or types the code where an enrollment token is asked for.

## Pairing code

The code **is** an enrollment token: a row in `enrollment_tokens` with one use, limited to the platform, group and management mode, as replacing a device makes one today. The agents and install scripts pass a token on without looking at its form (checked 22 Dec 2026: `install.sh`, `mydm-agent enroll`, the Android QR extras), so every agent already installed can use a code.

- **Form:** 12 characters from the sign-in broker's alphabet `ABCDEFGHJKMNPQRSTUVWXYZ23456789`, shown as `XXXX-XXXX-XXXX` (about 59 bits). Enrollment accepts it in any case, with or without hyphens; anything that doesn't have this form is looked up exactly as sent, as today.
- **Lifetime:** new setting `enrollment.pairing_code_hours`, 24 hours by default, 1 to 720.
- **Guessing:** a wrong code is a refused enrollment and counts towards the limit and bans per address that tokens have. At the default 30 refusals a minute, one address that was never banned would try 43,200 codes a day of about 5 × 10^17. The older idea of revoking a code after ten near misses is dropped: it would let anyone who knows the first characters destroy a code.
- **At rest:** only its hash is stored. A short code is weaker than a full token against someone who has copied the database, which is why it is short-lived, single-use and never reused.
- Never in a URL, a log or the audit log.

## Data and API

- New table `waiting_devices` (additive migration, tenant row-level security): `id`, `tenant_id`, `name`, `platform`, `management_mode`, `device_group_id`, `primary_user_id`, `token_id` (the current code), `created_by`, `created_at`, `paired_device_id`, `paired_at`, `deleted_at`. The status follows from these and the token's expiry; it is never stored.
- At enrollment, after the token is used, `mdm-device` looks for a waiting device with that `token_id` in the same transaction, as it does for a replacement (`take_waiting`), sets the asset tag and user, and marks it paired. The device gets an ID of its own, as always.
- `/api/v1/waiting-devices`: list, create (the only answer with the code), `POST /{id}/code`, `DELETE /{id}`. Seeing them needs `enrollment.view`, everything else `enrollment.create`, the permissions enrollment tokens have. Someone limited to device groups sees and adds waiting devices of these groups only. Preparing one for a device user also needs `user.manage`, as assigning a device does.
- Whoever changes a waiting device locks its token first and the row second, as enrollment does, so a new code, a deletion and an enrollment at the same moment can't block each other; the one that comes second is told that the list changed.
- Audited: `waiting_device.create`, `.code`, `.delete`, `.paired`.
- `mydmctl devices waiting list|add|code|delete`.
- Upgrade: a new table and a new setting; nothing by hand. On a roll back, codes still enroll devices into their group, without name and user.

## Console

A page of its own under Devices, **Waiting devices**. They are not devices yet, so they never count in the device list, compliance, dashboards or update rollouts. In the enrollment token list their tokens are called "Pairing code for" and the name.

## Demo mode

A demo step adds *Android emulator* (fully managed), *Windows VM* and *Linux VM*, each in its platform's demo group and assigned to one of the demo's people, who are drawn for the server's region. They start without a code, since a code can only be shown once and nobody is looking when the demo is set up: **New code** makes one when the emulator or VM runs. That also spares the demo codes that stay valid for a month.

An Android emulator still has to be wiped, or new, to become fully managed: the code replaces the token, not Android's own rules.

## Failure cases

| Case | What happens |
| --- | --- |
| Unknown, expired, used or revoked code; other platform or management mode | The refusal every bad token gets, `403 enrollment_denied`, which doesn't say why |
| Waiting device deleted while the agent enrolls | The token is revoked in the same transaction, so one of the two wins; never a half-paired device |
| The same hardware was enrolled before | The older record is retired as today; the waiting device's name and user win over the older record's |
| Enrollment with a sign-in | The person who signed in becomes the user, as today, and the audit entry says so |
| The group was deleted | Deleting a group revokes its enrollment tokens, so the code stops working. A new code is refused: delete the waiting device and add it again |

## Older agents and servers

Nothing on the device changes, so every supported agent can pair, also the last release for an older system. There is no change to `/device/v1` or its contract.

## Security review points

- The code gives what a one-use token gives: one device in one group. The console warns when that group's policies hand out Wi-Fi keys or certificates.
- Accepting codes in any case and without hyphens must not change how full tokens are compared: only an input of exactly the code's form is normalised.
- The answer to a wrong code must stay the same as for a wrong token, in text and in what is logged.

## Tests

- `mdm-device/tests/waiting_devices_flow.rs`: pair with the code as shown, in lower case and without hyphens; name, group and user kept; other platform, expired, used twice, deleted, replaced code; no code in the audit log or in lists; group limits and permissions. The tenant policy of the table is checked by `mdm-db`'s test for every tenant table.
- The enrollment requests in these tests carry only the fields the oldest agents send.
- `setup_flow.rs`: the demo adds three, once.
- Lab: the emulator and one VM paired from a demo server.

## Decisions for the owner

| Question | Recommended | Otherwise |
| --- | --- | --- |
| How long does a code last? | 24 hours (a setting) | Longer by default, for devices that travel by post |
| Who may add waiting devices? | Whoever may make enrollment tokens | A permission of its own, which could go to the helpdesk without tokens |
| Should a device also show a code that the admin types in? | Later, if wanted: it needs a new address open to devices nobody knows yet | Now, as part of the first build |
