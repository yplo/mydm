# Credential vault: rotating device admin accounts

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The MDM keeps a vault of privileged credentials on managed devices and rotates them, so no shared or
long-lived admin password exists anywhere (LAPS-style, for Windows, Linux and the MDM's own break-glass
accounts). It builds on the escrow in Remote unlock and password reset above and replaces the plain
`device_secrets` row for passwords with a versioned history.

**What it manages** (a `desktop.credential_rotation@1` setting per account, scoped like any policy):

- The built-in local administrator (Windows) and `root` or a named sudo account (Linux), plus any
  other local account the policy lists; optionally a dedicated per-device admin account the agent
  creates and the built-in one disabled.
- Service and device accounts the agent can set locally (for example a kiosk auto-logon account).
- On Android, the passcode reset token (already escrowed) follows the same versioning.

**Rotation:**

- The agent generates the password on the device (length, character classes and passphrase style
  are settings; default 24 characters), so it never travels from the server to the device.
- Order of operations: escrow first, then change. The agent sends the new password, sealed to the
  tenant's vault public key (X25519, versioned with a `kid`), as version *n+1* with the rotation
  counter; only after the server confirms it is stored does the agent set it on the account, then
  reports success. If the local change fails the server marks *n+1* as never applied and keeps *n*
  current. A password is never set on a device without a stored copy.
- Rotates on a schedule (default 30 days), after every view (once the grace period, default 8 hours,
  has passed or the viewer signs off), on demand from the console or API, after an unexpected local
  change (the agent checks the account's password-last-set time), and after a rollback (below).
- Offline devices rotate on schedule only if they can escrow; otherwise they keep the current
  password and rotate as soon as they reconnect, so the server always holds the live one.

**Rollback and restore** (VM snapshots, disk images, backups):

- The vault keeps the full history: every version with its rotation counter, the time it was set and
  the device's boot and state identifiers at that moment, not just the latest password.
- The agent keeps a monotonic **rotation counter** and a random **state epoch** in its local state.
  At every check-in it reports both; the server compares them with what it last saw. A counter lower
  than the server's, an unknown epoch, or a boot or machine identifier that went backwards means the
  device was rolled back to a snapshot or restored from a backup.
- After a rollback the console shows "restored from an earlier state" on the device and offers the
  password version that matches the reported counter, so an admin can still sign in to the restored
  machine; the agent is told to rotate at once, and the result becomes the next version (counters
  never reuse a number: the server issues the next free one).
- A restored backup of the server itself is handled the same way from the other side: after a
  server restore, devices report counters newer than the vault knows, the server marks those
  accounts "password unknown to the vault" and asks the agents to rotate, which brings the vault
  current again. The vault never discards a version it can't prove is obsolete.
- History is kept for a configurable window (default 1 year, at least the longest VM snapshot or
  backup retention on the site) and pruned by count and age; pruning is audited.

Each managed account's state on the server (`device_credentials.state`, `mdm-device/src/vault.rs`
`status`), from what the device reports every round, and the status of each escrowed version
(`credential_versions.status`):

```mermaid
stateDiagram-v2
  state "Account" as AC {
    [*] --> never: no version escrowed yet
    never --> ok: first version applied
    ok --> rollback: device holds an older version (snapshot, backup)
    ok --> unknown: version or epoch the vault never stored
    rollback --> ok: rotated again
    unknown --> ok: rotated again
  }
  state "Version" as VE {
    [*] --> v_pending: escrowed, not set yet
    v_pending --> applied: device set it
    v_pending --> failed: device couldn't set it
    v_pending --> uncertain: a newer escrow came first
    uncertain --> applied: device reports it holds it
    uncertain --> failed
  }
```

**Access:**

- Viewing a password needs the `secret.view_admin_password` permission, scoped by device group; for
  admin and server accounts it needs a second admin's approval (four-eyes) and a fresh second factor.
- Every view, copy, rotation, failed rotation and rollback detection goes to the hash-chained audit
  log with who, when, which device, which version and why. Viewers can be required to state a reason
  or ticket number.
- Checkout mode (optional): a password is checked out for a time window and rotated when it is
  checked back in or the window ends.

**Keys:** the vault private key is an online key under the KEK (rule 2: `kid`, two valid versions
during rotation, background re-sealing of every stored version to the new key, a rotation drill in
phase 9). Agents learn the vault public key from the signed key manifest, so a forged server can't
collect passwords.

**API:** `GET /api/v1/devices/{id}/credentials` (accounts and versions, no secrets), `POST
/api/v1/devices/{id}/credentials/{account}/view` (returns one version, audited, approval-gated),
`POST …/rotate`; device side `POST /device/v1/credentials/escrow` and `/applied`.

**Database:** `credential_versions` (tenant, device, account, version, counter, epoch, sealed
password with `kid`, created\_at, applied\_at, failed\_at, superseded\_at, rollback\_of) and
`credential_views` (who, when, version, reason, approval).
