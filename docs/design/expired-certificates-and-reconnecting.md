# Expired certificates and reconnecting

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


A device that has been offline for a long time may come back with an expired device certificate, a wrong clock, or a server that has since rotated its CAs. The MDM handles each case so the device can still renew, receive commands and be unenrolled, without weakening normal security.

**Prevention:** device certificates renew at 70% of their lifetime and immediately on reconnect if overdue. The console lists devices whose certificates will expire while they are offline, so admins can act early.

**Recovery endpoint for expired device certificates:**

- The gateway accepts an expired device certificate only on a restricted recovery path (`/device/v1/recover`), and only if it was issued by one of the MDM's CAs (current or retired), isn't revoked, belongs to a device that isn't retired, and the device proves it holds the original private key.
- The grace window is 180 days after expiry by default (configurable). Within it the device gets a new certificate at once and carries on as normal.
- Through the recovery path the device can only renew, report and receive pending unenroll or wipe commands; everything else requires a valid certificate.
- **Beyond the grace window:** the agent shows "Re-enrollment needed". The device re-enrolls into its existing record, keeping its configuration, either by the user signing in with OIDC or with a re-enrollment code or QR from an admin; it must also prove it holds its old key.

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

**Devices that never come back:** per group, admins choose what an agent does after a long time without contact (default 365 days): keep enforcing (default), show a notice, lock, release itself or wipe.

**Console:** a certificate health view with expired, expiring-while-offline and in-recovery devices, and actions to extend one device's grace window, issue a re-enrollment code, or unenroll.
