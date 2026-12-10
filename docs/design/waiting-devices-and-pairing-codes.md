# Waiting devices and pairing codes

**Contents**

- [Purpose](#purpose)
- [What an admin does](#what-an-admin-does)
- [Inputs and outputs](#inputs-and-outputs)
- [Pairing code](#pairing-code)
- [Device API](#device-api)
- [Agents](#agents)
- [Console and mydmctl](#console-and-mydmctl)
- [Demo mode](#demo-mode)
- [Failure cases](#failure-cases)
- [Older agents and servers](#older-agents-and-servers)
- [Security review points](#security-review-points)
- [Tests](#tests)
- [Decisions for the owner](#decisions-for-the-owner)

Status: **spec awaiting the owner's approval** (6 Dec 2026). Security path (enrollment): no code before approval, owner's review before merge. Asked for by the owner (6 Dec 2026: "also add emulators to the pre-existing devices list, i.e. android emulator devices, windows emulator devices, linux emulator devices so that a user can simply link the pairing code and launch into the demo"); background in `first-run-setup-recovery-and-system-status-in-the-web-admin.md` "Demo devices waiting for an emulator or VM".

<!-- toc:begin -->
**Contents**

- [Purpose](#purpose)
- [What an admin does](#what-an-admin-does)
- [Inputs and outputs](#inputs-and-outputs)
- [Pairing code](#pairing-code)
- [Device API](#device-api)
- [Agents](#agents)
- [Console and mydmctl](#console-and-mydmctl)
- [Demo mode](#demo-mode)
- [Failure cases](#failure-cases)
- [Older agents and servers](#older-agents-and-servers)
- [Security review points](#security-review-points)
- [Tests](#tests)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## Purpose

A **waiting device** is a device record made before the device exists: name, platform, group, device user and (on Android) management mode are set by an admin. It holds a one-time **pairing code**. An agent that enrolls with that code becomes that device: it keeps the name, group and user, so the policies apply at the first sync. The same mechanism serves real use (pre-staging a laptop before it is handed out) and the demo (*Android emulator*, *Windows VM*, *Linux VM*).

## What an admin does

```mermaid
stateDiagram-v2
    [*] --> waiting: admin adds a waiting device
    waiting --> waiting: new code (old one revoked)
    waiting --> paired: agent enrolls with the code
    waiting --> expired: code lifetime passes
    expired --> waiting: new code
    waiting --> [*]: admin deletes it (code revoked)
    paired --> [*]: an ordinary device from here on
```

1. **Devices → Add waiting device**: name, platform, group, device user (optional), Android management mode (fully managed or company-owned work profile; BYOD is never pre-staged).
2. The page shows the pairing code, its expiry, and the platform's enrollment route (QR code or one-liner) with the code in place of a token.
3. On the device the person installs the agent and gives it the code. The waiting device turns into an enrolled device with the same ID.

## Inputs and outputs

- New table `device_slots` (migration, expand only, tenant RLS policy as every tenant table): `id` (becomes the device ID), `tenant_id`, `name`, `platform`, `device_group_id`, `end_user_id`, `management_mode`, `code_hash` (scheme-prefixed, `hash_secret`), `code_expires_at`, `code_attempts`, `created_by`, `created_at`, `paired_at`, `device_id`, `deleted_at`. Status follows from the columns: waiting, expired, paired, deleted.
- Admin API (`/api/v1/device-slots`): list, create (returns the code once), `POST …/{id}/code` (new code, old revoked), delete. Permission `device.enroll` (the one that makes enrollment tokens), group scope enforced like device routes. Audited: `device_slot.create`, `.code`, `.delete`, `.paired`. The code is never audited or logged.
- Devices page: waiting devices listed apart ("Waiting for its device"), never counted as non-compliant, missing or offline (rule 5 style: no reports = not reported).

## Pairing code

- 12 characters from Crockford base32 without look-alikes, shown as `XXXX-XXXX-XXXX` (60 bits). Typed by hand on a phone or a VM console, so it is short; strength comes from the lifetime and the limits below.
- Lifetime: server setting `enrollment.pairing_code_hours` (default 24, 1 to 720). Single use.
- Bound to the slot's platform, and on Android to its management mode: an agent of another platform or mode is refused.
- Never in a URL (AGENTS.md "Enrollment tokens never go in a URL"): passed in the request body, on standard input or in a root-only file, like tokens.
- Limits: failures count towards the existing per-address enrollment limit (`limit_enroll`, bans shared through `address_bans`); after `enrollment.pairing_max_attempts` failed tries against one code (default 10; a try is counted per slot when the code's first group matches) the code is revoked and the console shows why.

## Device API

Additive within `/device/v1` (rule 1): the enroll request gets an optional `pairing_code` field beside `token`. Exactly one of them. With a code the server hashes it, looks it up among live slots of the tenant (`hash_secret_all`, constant-time compare), checks platform and mode, then enrolls as today with three differences: the device row takes the slot's `id`, name, group and device user; the slot is marked paired in the same transaction; and the enrollment answer is unchanged in shape. Everything else (CSR, certificate, key manifest, offline secret) is exactly the token path.

Alternative left out of the first step: the agent shows its own code and the admin types it into the waiting device. It needs a polling endpoint for unenrolled agents; network boot's `boot_pairings` already does that for PXE clients and could be followed later.

## Agents

- Windows and Linux: `mydm-agent enroll --server … --pairing-code-file <file>` or the code on standard input (`--pairing-code-stdin`); `install.sh` / `install.ps1` gain the same option, so the console's one-liner for a waiting device carries the code where it carries a token today.
- Android: the QR code of a waiting device carries the code as the token extra (`t`) with a flag `c=1`; the enrollment screen of an already installed agent gets a **Pairing code** field. Fully managed devices still need the QR or adb provisioning; the code only replaces the token in it.

## Console and mydmctl

Devices page: **Add waiting device** dialog, a **Waiting** filter, and the waiting device's page (code, expiry, **New code**, enrollment routes, Delete). `mydmctl devices wait add|list|code|delete`.

## Demo mode

A demo step adds three waiting devices: *Android emulator* (Android devices, fully managed, user Alice Tan), *Windows VM* (Windows devices, Ben Lim), *Linux VM* (Linux devices, Chloe Ng), with codes valid for the demo's lifetime setting. Their pages show the codes; README "Trying it out: demo mode" tells the reader to start the emulator or a VM and enter the code.

## Failure cases

| Case | Answer |
| --- | --- |
| Unknown, expired, used or revoked code | `401 invalid_credential`, counted for the address limit |
| Platform or mode differs from the slot | `403 slot_mismatch` (no detail about the slot) |
| Slot deleted while the agent enrolls | the transaction sees it deleted: `401` |
| Same hardware enrolled before | the older device is retired as today (same serial) and the new one takes the slot's ID |
| Both `token` and `pairing_code` | `400` |
| Group deleted since | the device enrolls without a group, the slot page warned before |

## Older agents and servers

An older agent never sends `pairing_code` and keeps using tokens. A newer agent against an older server gets `400` for the unknown combination of a missing token; it then says the server is too old for pairing codes (no silent fallback, since there is no token to fall back to).

## Security review points

The code is an enrollment credential: hashed at rest, shown once, short-lived, single use, rate-limited, never in a URL or log, bound to platform and mode, revoked on delete, new code or too many tries. The slot fixes the device's group and user, so a leaked code enrolls a device into that group only; the console warns when a slot's group has policies that hand out secrets (Wi-Fi keys, certificates).

## Tests

`mdm-device/tests/slots_flow.rs` (create, enroll with the code, device keeps ID, name, group and user; wrong platform; expired; reused; deleted; attempt limit; audit has no code), `mdm-device/tests/setup_flow.rs` (demo adds three slots), agent e2e for `--pairing-code-stdin`, Android JVM test of the QR extras, lab: emulator and one VM paired from the demo.

## Decisions for the owner

1. Approve the spec (pairing code entered on the device first; the reverse flow later).
2. Code length 12 characters and default lifetime 24 hours (demo: 30 days)?
3. Permission `device.enroll` for managing waiting devices, or a new `device.prestage`?
