# Device users

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The people who use managed devices, kept apart from console accounts (owner, 30 Nov 2026: "one end user owns one or more devices"; "devices should be enrolled without a user, but later assigned and the user created"). Built on on main since 30 Nov 2026, from `feature/device-users`.

- **Enrollment never names a user.** Devices enroll with an enrollment token as before; an admin creates the user later (one by one, or a CSV import the console parses and sends as JSON) and assigns devices. No device API, contract or agent change, so agents of every version are unaffected (AGENTS.md §2 rule 5).
- **Model:** table `end_users` (username unique per tenant regardless of case, display name, email, department, employee ID, notes, `source` `local` for now; `ldap` and `oidc` when those syncs land, then the OIDC enrollment below can fill it too) and `devices.primary_user_id`. One user, many devices; a device has at most one primary user. Shared devices keep no primary user.
- **Re-enrollment:** a record that replaces an older one of the same hardware (same platform and serial, or a network reinstall) keeps the older record's user, audited as `device.assign_user` by the new device.
- **Delete:** the user's devices stay enrolled and become unassigned. Disabling keeps the assignments and hides the user from pickers.
- **API:** `GET|POST /api/v1/end-users` (search `q`, `hide_disabled`, cursor paging, `device_count` per user), `GET|PATCH|DELETE /api/v1/end-users/{id}`, `POST /api/v1/end-users/import` (`{"users": [...]}`, at most 5000; existing usernames left unchanged, invalid rows reported, one audit entry), `PATCH /api/v1/devices/{id}` `{"primary_user_id": <id>|null}`, `GET /api/v1/devices?primary_user_id=&unassigned=true`; the device search `q` also matches the user's username, name and email.
- **RBAC:** `user.view` (every built-in role) and `user.manage` (Owner, Admin, Helpdesk); assigning a device needs `device.command` (the route) and `user.manage`. Audited: `end_user.create|update|delete|import`, `device.assign_user|unassign_user`. Callers scoped to device groups see the user list (users aren't in groups) but devices only through their groups; `device_count` counts all of a user's devices.
- **Later:** targeting policies, apps and store visibility at a user's devices (the "device groups + primary user's groups" merge in the OIDC section) needs per-device manifests or user groups in the group manifest merge, so it gets its own spec; LDAP/SCIM sync; showing the user on the device (tray, Android status screen).
