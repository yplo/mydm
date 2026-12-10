# Remote unlock and password reset

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Admins can reset a device passcode, unlock or reset a local account, and give out a rotating local admin password, from the console. These are new commands in the `remote-actions` plugin. No platform lets the MDM unlock a screen directly; instead it sets a temporary password the user signs in with and must then change.

| Action | Windows | Linux | Android fully managed | Android work profile |
| --- | --- | --- | --- | --- |
| Reset device passcode or user password | Local accounts: new temporary password, must change at next sign-in | Local accounts: `chpasswd`, then `passwd -e` to force a change | Clear or set a new passcode with a reset token (`resetPasswordWithToken`) | Work passcode only; the personal passcode can't be touched |
| Unlock a locked-out account | Clear the lockout flag on the local account | `faillock --reset` | n/a | n/a |
| Rotating local admin password | Agent sets a random admin password, escrows it to the server and rotates it after it is viewed | Same for a local admin or root account | n/a | n/a |
| Disk recovery key | BitLocker key from escrow | LUKS key from escrow | n/a | n/a |
| Lock now | Yes | Yes | Yes | Locks the work profile |

**Online:** the admin clicks Reset in the console; the server sends a signed command over MQTT, or the device picks it up on its next HTTPS poll. The temporary password is generated on the server, shown only to that admin, sent to the device encrypted, and expires after 24 hours if unused (see "As built" below).

**Offline (device can't reach the server):**

- **Windows and Linux:** the admin reads out the escrowed local admin password from the console. The user signs in with it and the agent rotates it at the next check-in, so each one works once.
- **Android:** the offline unlock screen gets a third action, "Reset passcode", using the same challenge-response code. On success the agent clears the passcode with its stored reset token, and the user must set a new one. The screen has to open from the lock screen, so it must run before the phone is first unlocked after a reboot; test this on your device models.
- **Windows sign-in screen:** a "forgot password" link on the Windows sign-in screen would need a custom credential provider, a large add-on. It is left out of v1; use the escrowed admin password instead.

**Accounts outside the device:** passwords and MFA for OIDC users are reset in the identity provider, not the MDM. Local MDM console accounts can be reset by an owner, which also resets their MFA.

**Security controls:**

- Needs the helpdesk role or higher; resets for admin accounts and all wipes need a second admin's approval.
- Every reset, password view and offline code is in the audit log with who, when and which device. Users get a notification on the device when their password was reset.
- The Android reset token is set at enrollment and only activates once the user has entered their passcode, so set it before the user adds a passcode where possible.
- **Database** (superseded by the credential vault's tables): a `device_secrets` table holds escrowed items (local admin password, Android reset token, BitLocker and LUKS keys), each encrypted, with `rotated_at` and `last_viewed_by`.

## As built: online reset

Asked for by the owner on 6 Dec 2026, branch `feature/remote-password-reset`; wire format in [`docs/contracts/v1.md`](../contracts/v1.md) §40. Account unlock (`unlock_account`), the rotating admin password (credential vault) and the offline codes were built earlier.

- **Who:** local accounts on Windows and Linux, including the ones MyDM sign-in makes, and the passcode of fully managed Android devices. Refused: vault-managed, kiosk, disabled, Microsoft-linked and directory accounts, and accounts that may not change their own password.
- **The secret:** made on the server, shown once, sealed to a key only the device holds. Stored nowhere in the clear, so the server can't show it twice: a lost one means another reset.
- **Why the device's own key and not the vault key:** the vault key's private half is on the server, so a copy sealed to it could be opened there later. This one can't.
- **Two checks:** the server decides on what the device last reported, the agent again on the account as it is.
- **Administrators:** a second admin approves first (setting `password_reset.admin_approval`, on by default); only the requester then sees the password.
- **No email:** MyDM has no mail code, so the password isn't mailed to the person. Adding it needs an SMTP setting and a decision on mailing passwords at all (TODO.md).
- **MyDM password:** a reset changes the account on one device. The person's MyDM password, used for MyDM sign-in, is reset under Device users.

States of a reset (`password_resets.status`, moved by `mdm_db::password_resets` `insert`, `decide`, `sent`, `answered` and `finished`; `lapsed` and `not_delivered` are worked out when read):

```mermaid
stateDiagram-v2
  [*] --> awaiting_approval: administrator account
  [*] --> approved: other accounts, sent at once
  awaiting_approval --> approved: second admin
  awaiting_approval --> denied: denied or withdrawn
  awaiting_approval --> lapsed: nobody decided in time
  approved --> lapsed: not sent in time
  approved --> sent: requester's second factor
  sent --> set: device set it
  sent --> failed: device refused
  sent --> not_delivered: command expired
  set --> changed: person chose their own
  set --> expired: time ran out, random password
  sent --> replaced: newer reset
  set --> replaced: newer reset
```
