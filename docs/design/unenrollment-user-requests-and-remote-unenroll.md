# Unenrollment: user requests and remote unenroll

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


A device can leave management in three ways: the user requests it from the agent, an admin unenrolls it remotely (carried out the next time it connects), or someone uses the offline challenge-response code at the device.

**User request from the agent:**

- The settings view and company portal offer "Request removal from management" with a reason field. The request appears in the console for an admin to approve or decline; the user sees the decision as a notification.
- On approval, the device unenrolls on its next connection using the mode the admin chose, after showing the user a notice and a short countdown.
- Per group, admins choose whether users may request removal and whether requests are approved automatically (useful for BYOD).
- On BYOD phones the user can always remove the work profile in Android settings too; the request path just makes it clean and recorded.

**Remote unenroll (on next connection):**

1. An admin selects one or more devices (or a group, or a CSV) and chooses Unenroll and a mode.
2. The server queues a signed unenroll command with a long expiry (default 90 days). It is delivered by MQTT if the device is online, or picked up on its next HTTPS check-in, however long it has been away. Until then the console shows "Unenroll pending" and the admin can still cancel.
3. The device acknowledges, carries out the mode, sends a final report, and removes itself.
4. The server keeps the device's certificate valid until the acknowledgement arrives, so the device can still connect to receive the command. If no acknowledgement arrives before the deadline, the device is marked "unenrolled, not confirmed" and limited to the recovery path, so it still unenrolls if it comes back later, even with an expired certificate (see Expired certificates and reconnecting).

**Modes:**

| Mode | Windows and Linux | Android fully managed | Android work profile |
| --- | --- | --- | --- |
| Release | Remove MDM controls; leave apps, settings and data in place | Give up device owner, remove restrictions; data stays (test the deprecated release call on your models) | Remove the work profile |
| Retire | Also remove managed apps, CA and client certificates, Wi-Fi and VPN profiles, mesh client and the managed local admin account; optionally restore recorded pre-enrollment settings | Also remove managed apps, certificates and Wi-Fi profiles before releasing | Remove the work profile |
| Wipe | Reset the device | Factory reset | Remove the work profile (company-owned: optional factory reset) |

In every mode the agent then uninstalls itself, deletes its keys, secrets and local data, and leaves kiosk and lost mode.

**Keeping the hardening (Windows and Linux; built 30 Nov 2026, `docs/contracts/v1.md` §21):** the desktop form of Release is the `unenroll` option `params.settings: "keep"` ("Keep the security hardening" in the console's unenroll panel, default remove). Password and lockout rules, screen lock, firewall, registry, group policy, Administrative Templates, security policy, sysctl, time, Start layout, removed apps and enforce-mode compliance fixes stay; the MDM's update source, CA certificates, Wi-Fi profiles and admin grants are still removed. The values found before the MDM's first change are kept in `kept-settings.json` in the agent's state folder, so `mdm-agent restore-settings` can undo the hardening later without a server. Nothing corrects drift after unenrollment; the vault-rotated admin password and BitLocker keys stay as they are and stay viewable on the retired record. Offered only to agents that report the capability `unenroll_keep_settings`. Keeping the agent installed (`keep_agent`) is a separate choice.

**Records and control:**

- The device record and its inventory history are kept for the retention period, marked unenrolled; certificates are revoked and the mesh node removed.
- Needs the `device.unenroll` permission; wipe and bulk unenrolls need a second admin's approval.
- Webhook events `device.unenroll_requested`, `device.unenroll_pending` and `device.unenrolled`.
- **Database:** `unenroll_requests` (device, requested by user or admin, reason, mode, status, decided by, created, decided, completed).
