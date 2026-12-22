# Expired certificates and reconnecting

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


A device that has been offline for a long time may come back with an expired device certificate, a wrong clock, or a server that has since rotated its CAs. The MDM handles each case so the device can still renew, receive commands and be unenrolled, without weakening normal security.

**Prevention:** device certificates renew at 70% of their lifetime and immediately on reconnect if overdue. The console lists devices whose certificates will expire while they are offline, so admins can act early.

**Recovery endpoint for expired device certificates:**

- The gateway accepts an expired device certificate only on a restricted recovery path (`/device/v1/recover`), and only if it was issued by one of the MDM's CAs (current or retired), isn't revoked, belongs to a device that isn't retired, and the device proves it holds the original private key.
- The grace window is 180 days after expiry by default (configurable). Within it the device gets a new certificate at once and carries on as normal.
- Through the recovery path the device can only renew, report and receive pending unenroll or wipe commands; everything else requires a valid certificate.
- **Beyond the grace window:** the agent shows "Re-enrollment needed" (Android, 19 Dec 2026; Windows, Linux and FreeBSD, 20 Dec 2026: the server's refusal `reenrollment_needed` sets it, the next full round clears it, and the held policy is still applied). An admin lets it back into its existing record (build spec below); it must also prove it holds its old key.

**Unenrollment never gets stuck on certificates:**

- Unenroll and wipe commands are signed with the command signing key, so their validity doesn't depend on the TLS certificate.
- A device with a pending unenroll can always collect it through the recovery path, even after the grace window, unless an admin has explicitly blocked it.
- At the unenroll deadline the device is marked "unenrolled, not confirmed" and limited to the recovery path, rather than cut off completely, so a late device still unenrolls when it returns.
- The offline challenge-response code and a signed unenroll file on USB work with no network at all.

**Server and CA changes while a device was away:**

- New CAs are cross-signed by the previous ones and the root lives 15 years, so a device that missed a rotation still validates the server through its old pin and then receives the new pin set.
- Retired intermediate CAs stay known to the server for recovery, though they no longer issue certificates.

**Wrong device clocks:** a reset clock (for example a dead CMOS battery showing the year 2000) makes valid certificates look expired or not yet valid. The agent detects an impossible time (earlier than its last known good time or its own build date) and uses its last known good time for validation until it can sync. The agent asks the server for a signed timestamp bound to its own nonce (`POST /device/v1/time`, or `/device/v1/recover/time` while its certificate looks invalid) and can set the system clock from it when no other time source is available, never earlier than its last-known-good time. Design: `docs/contracts/v1.md` §33 (approved by the owner 5 Dec 2026; branch `feature/signed-time`).

How a round handles the clock (`agent/mdm-agent/src/clock.rs` `check`, `due`, `signed`; the decision is `mdm_core::signed_time::decide`, the server side `mdm-device/src/time.rs`; Android `sync/ClockGuard`):

```mermaid
sequenceDiagram
    participant A as Agent
    participant D as mdm-device
    participant S as Signer
    A->>A: check clock against build date and last good time
    Note over A: impossible clock means TLS and policy checks use the known floor
    A->>D: POST /device/v1/time with a fresh nonce
    alt certificate refused (401 or 403)
        A->>D: POST /device/v1/recover/time
    end
    D->>D: rate limit per device and hour
    D->>S: sign timestamp with the command key
    S-->>D: envelope with time, device ID and nonce
    D-->>A: timestamp envelope
    A->>A: verify at the payload's own time, device, nonce, not before last good time
    A->>A: estimate is time plus half the round trip
    A->>A: save the estimate as the new last good time
    A->>A: decide, set the clock or only report os.clock
    A->>D: sync as usual
```

Whether the agent sets the clock (`decide`; older servers answer 404 and nothing changes):

```mermaid
flowchart TD
    T[Verified timestamp] --> N{set_clock is never}
    N -- yes --> R[Report only]
    N -- no --> W{Working time source}
    W -- yes --> R
    W -- no --> K{Off by more than max_skew_seconds}
    K -- no --> R
    K -- yes --> I{Clock impossible}
    I -- yes --> C1[Set clock, reason impossible]
    I -- no --> M{set_clock is when_no_time_source}
    M -- yes --> C2[Set clock, reason skew]
    M -- no --> R
```

When setting is not allowed and the clock is impossible, the agent runs on the signed time (`clock::now`) without changing the system clock.

**Devices that never come back** (build spec below, 20 Dec 2026): per group, admins choose what an agent does after a long time without contact (default 365 days): keep enforcing (default), show a notice, lock, release itself or wipe.

**Console:** a certificate health view with expired, expiring-while-offline and in-recovery devices, and actions to extend one device's grace window, issue a re-enrollment code, or unenroll.

<!-- toc:begin -->
**Contents**

- [Build spec: letting a device back into its record](#build-spec-letting-a-device-back-into-its-record)
- [Build spec: what a device does after a long time without contact](#build-spec-what-a-device-does-after-a-long-time-without-contact)
- [Decided by the owner](#decided-by-the-owner)
<!-- toc:end -->

## Build spec: letting a device back into its record

Written and approved by the owner 20 Dec 2026 (with the recommended answers below), built the same
day on `feature/reconnect-spec`. Security path: the recovery path and device certificates, so the
owner reviews the code before it is merged. Code: `mdm_db::reconnect`, `mdm-device/src/recover.rs`
`renew`, `mdm-api/src/reconnect.rs`, console `reconnect.tsx`.

**Why.** A device whose certificate ended more than 180 days ago shows "Re-enrollment needed". Today
someone must run the install command or scan a QR code again. That makes a new record and retires the old
one, so its history, its assignments by hand and its place in reports stay on a retired record.

**What changes.** The device still has the private key of its old certificate and proves that in every
recovery connection. What is missing is only somebody's word that it may come back. So an admin gives
that word in the console, and the device gets a new certificate by itself at its next try. Nobody types
a code on the device.

1. The device asks `POST /device/v1/recover/renew`, as today, and is refused with `reenrollment_needed`.
   The server now notes the time of that try on the device.
2. The console shows **Devices asking to come back**: a notice on the device page, the device list's filter and the
   home page, with the date its certificate ended and the address it came from.
3. An admin with `device.reconnect` (new; Owner, Admin, Helpdesk) presses **Let it reconnect**. It holds
   for 7 days and for one new certificate. It can be taken back.
4. At its next try (within a day; at once after **Sync now**) the device gets its certificate and goes on
   as the same record: same group, user, history and held policy.

```mermaid
stateDiagram-v2
  [*] --> refused: certificate ended over 180 days ago, device asks
  refused --> allowed: admin presses Let it reconnect
  allowed --> refused: taken back, or 7 days without a try
  allowed --> [*]: new certificate, audited
```

**Optional second way, not built (decision 3):** the device's own user signs in. The device shows the code of a
sign-in request (contract §34); it counts only when the person who signs in is the user assigned to this
device. Setting `devices.reconnect_by_signin`.

**Never let back in:** a retired device, a revoked certificate, a certificate of a revoked CA, and a
device that can't prove its old key. Those enroll as new, as today. A pending unenroll or wipe is
delivered first and wins.

**Older agents (rule 5).** Agents since 19 Dec 2026 (Android) and `feature/reenroll-desktop` already ask
again on their own after the refusal, so nothing new is needed on the device for the first way. Older
ones ask at every round too; they only show an error until it works. The wire format doesn't change.

**Where it goes:** migration `20261220000500` (table `device_reconnects`);
`mdm-device` `recover.rs` `renew`; `mdm-api` `POST` and `DELETE /api/v1/devices/{id}/reconnect`; console;
`mydmctl devices reconnect`; contract, guide "Expired certificates", `docs/UPGRADING.md`.

**Tests:** refused without permission, let in with it, only once, not after 7 days, not for a revoked
certificate or a retired device; the same record and group afterwards; a pending wipe still wins;
another tenant's admin can't allow it; a role without the permission gets 403.

## Build spec: what a device does after a long time without contact

Written and approved by the owner 20 Dec 2026, built the same day on `feature/contact-loss` (contract
§57). Code: `mdm_core::contact_loss`, agent `contact_loss.rs`, Java `core/ContactLoss`, Android
`backend/ContactLossGuard` and `sync/ContactLossJob`. Security path: a lock without an admin's command,
so the owner reviews the code before it is merged.

**Why.** A lost or forgotten device keeps its last policy for ever. Some sites want it to do more once it
has not reached the server for months.

**Setting** `mdm.contact_loss@1` (new type, so older agents report it `unsupported`, which counts as
compliant):

| Field | Default | Meaning |
| --- | --- | --- |
| `notice_after_days` | 30 | Tell the person that the device has not reached the server since a date, and whom to ask |
| `lock_after_days` | off | Show only the notice until the device has contact or an offline unlock code is entered |

Without the setting nothing changes: the device keeps enforcing its policy.

**What counts as contact:** a full round with a verified answer from the server. A device without contact
gets no signed time either, so as built it counts the time that passed, not the date: the monotonic
clock while the machine runs or sleeps, and across a restart the system clock's difference, at most 7
days each time and never backwards. A clock that jumped ahead can't start the action. A device that lay
switched off for months therefore shows its notice some days after it is on again, not at once.

**The risk.** If the server is down, or its address or certificates break, *every* device loses contact
at the same time. So a mistake on the server side must never destroy devices:

- nothing is wiped or released by this setting (decision 2 below);
- the lock ends by itself at the next contact, and an offline unlock code ends it without any network;
- lock needs at least 14 days, and the person sees the notice at least 7 days before it;
- a phone without an offline secret never locks, because no code could open it; it says so in the
  setting's detail. (The spec had a warning at publish; refusing on the phone is safer, since the phone
  knows what it holds.)

**Where the lock works:** fully managed Android phones (the lost-mode screen). On Windows, Linux, FreeBSD
and work profiles only the notice is shown, and `lock_after_days` is reported as not supported there.

**Tests:** shared vectors for the day count (clock moved forward, back, reset to 2000) in Rust and Java;
notice and lock shown once; both gone after a round; unlock by code with the network off; the publish
check; an emulator run with the clock moved.

## Decided by the owner

20 Dec 2026, for both specs:

1. One press by an admin lets a device back in, with no code on the device.
2. Wipe and release stay out of the action after long loss of contact, because a broken server would
   then erase every device.
3. The user's own sign-in as a second way back in comes later.
