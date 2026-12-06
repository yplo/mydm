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

**Online:** the admin clicks Reset in the console; the server sends a signed command over MQTT, or the device picks it up on its next HTTPS poll. The temporary password is generated on the server, shown only to that admin, sent to the device encrypted, and expires after 24 hours if unused.

**Offline (device can't reach the server):**

- **Windows and Linux:** the admin reads out the escrowed local admin password from the console. The user signs in with it and the agent rotates it at the next check-in, so each one works once.
- **Android:** the offline unlock screen gets a third action, "Reset passcode", using the same challenge-response code. On success the agent clears the passcode with its stored reset token, and the user must set a new one. The screen has to open from the lock screen, so it must run before the phone is first unlocked after a reboot; test this on your device models.
- **Windows sign-in screen:** a "forgot password" link on the Windows sign-in screen would need a custom credential provider, a large add-on. It is left out of v1; use the escrowed admin password instead.

**Accounts outside the device:** passwords and MFA for OIDC users are reset in the identity provider, not the MDM. Local MDM console accounts can be reset by an owner, which also resets their MFA.

**Security controls:**

- Needs the helpdesk role or higher; resets for admin accounts and all wipes need a second admin's approval.
- Every reset, password view and offline code is in the audit log with who, when and which device. Users get a notification on the device when their password was reset.
- The Android reset token is set at enrollment and only activates once the user has entered their passcode, so set it before the user adds a passcode where possible.
- **Database:** a `device_secrets` table holds escrowed items (local admin password, Android reset token, BitLocker and LUKS keys), each encrypted, with `rotated_at` and `last_viewed_by`.
