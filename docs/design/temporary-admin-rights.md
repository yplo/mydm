# Temporary admin rights

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Users of managed Windows and Linux computers sometimes need administrator rights for a short time
(a driver, a developer tool). Instead of a permanent admin account, they ask for rights for a while,
an admin approves, and the agent takes the rights away again by itself. Contract:
`docs/contracts/v1.md` §18; setting `desktop.temporary_admin@1`.

- **Asking:** from the tray app (**Request admin rights…**: duration and reason) or
  `mdm-agent admin request --minutes 30 --reason "…"`. The agent service names the user from the
  local socket connection, never from the request, so nobody can ask for someone else.
- **Deciding:** the request appears on the console's **Admin rights** page and the device's page;
  an Admin or Helpdesk user approves (may change the length, add a note) or denies. Approval travels
  as a signed `grant_admin` command, pushed over MQTT. Accounts and groups listed in the policy's
  auto-approve lists get rights at once, decided on the device from the signed policy, so this works
  offline too. Admins can also grant rights to an account by name from the device page. A request
  nobody decides closes after `request_expiry_minutes` (default a day; 5 minutes to a week), on the
  device and the server alike, and the user can ask again.
- **Granting:** Windows adds the account to the local Administrators group (by SID, so domain and
  Entra ID accounts work); Linux writes a sudoers rule for the uid, which sudo applies at once. Users
  on Windows confirm with their own password in the administrator prompt or sign out and in again.
- **Ending:** when the time is up (counted by the agent's uptime as well as the clock, so turning
  the clock back doesn't help), when the user gives the rights back, when an admin revokes them
  (`revoke_admin`), when the setting leaves the policy, or at unenroll. The agent records a grant
  before it changes the group, so a crash or reboot still ends it.
- **On demand, wait then queue (30 Nov 2026):** asking waits up to a minute for an answer; with
  none the request stays queued and the rights arrive by themselves once approved. Linux users can
  run `mdm-agent admin sudo -- <command>`: without an answer in time the exact command is queued
  with the request, shown to the approver, and run once as root on approval (program on the system
  path, owned by root, hash checked again; no shell; output to a root-only log and the console).
  Optionally (`sudo_wrapper`) a `sudo` in /usr/local/bin makes plain `sudo <command>` do the same.
  Windows users get a right-click **Run as administrator (ask IT)** on programs and installers: the
  tray asks, waits, and opens the program with Windows' own administrator prompt, or queues it and
  opens it once approved. With `uac_tile` (owner's choice, option C, 30 Nov 2026) Windows' own
  administrator prompt gets an **Ask IT for admin rights** tile, first in the list: the user gives
  a reason and a length, the agent reads the program from the prompt itself (never from the user),
  and once approved the agent starts that program as the user with an elevated token (S4U logon,
  no password anywhere); during a grant later prompts start their program at once. The tile is a
  Rust credential provider DLL registered only while the setting is on. Spec: the Claude Doc "Ask
  IT tile in the Windows administrator prompt"; contract §18. The approval names the command by
  its digest, so a command added or changed after the approver looked never runs.
- **Limits:** programs started as administrator during the grant keep running, and on Windows a
  session signed in during the grant keeps its admin token until sign-out. An administrator can, in
  principle, undo anything; the feature is for convenience with an audit trail. Never for system,
  service or built-in accounts, never for accounts that are administrators already.
- **Approval safeguards** (deferred hardening from the 30 Nov review, 3 Dec 2026): nobody approves
  or grants rights for an account with their own name (`user:<name>` against the account without its
  domain); optional two-admin approval (`admin_access.two_admin`, Owner; migration
  `20261205000100`): the first approval keeps the request waiting, a different admin sends the grant
  with the shorter length, and an admin's own console grant waits for a second admin; per-device
  limits on waiting requests (`admin_access.max_open_per_device`, default 5) and requests per day
  (`admin_access.max_per_day`, default 20), refused at once with the reason. Older agents need
  nothing new: a refused request reaches them as an ordinary denial. Not yet: a report of admin
  changes made during a grant (agent side).
- **Audit:** every request, decision, grant, removal and failure is in the hash-chained audit log,
  with the reason and the account. Permission `device.admin_access` (Owner, Admin, Helpdesk) to
  decide; `device.view` to see the queue.
