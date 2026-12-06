# Role-based access control for admins

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Every admin action in the console and API is checked against a permission, and each permission is granted through a role limited to a scope. Nothing is allowed unless a role grants it.

**Permissions** are named `area.action`, for example `policy.publish`, `device.wipe`, `app.upload`, `secret.view_admin_password`, `kiosk.offline_code`. Each plugin declares its own permissions in its manifest, so new features add new permissions automatically.

**Built-in roles** (cannot be deleted; copy one to make a custom role):

| Role | Devices | Policies and apps | Remote actions | Secrets and offline codes | Users, roles, settings |
| --- | --- | --- | --- | --- | --- |
| Owner | Full | Full | All | All | Full, including roles and signing keys |
| Admin | Full | Create, edit, publish | All; wipe needs approval | All | Users and groups, not roles |
| Policy author | View | Create and edit drafts; cannot publish | None | None | None |
| App manager | View | Upload apps, manage store and app lists | Install and update apps | None | None |
| Helpdesk | View, lock, sync | View | Lock, password reset, account unlock, messages | Offline codes, view local admin password | None |
| Auditor | View | View, including history and diffs | None | None | View audit log only |
| Read-only | View | View | None | None | None |

**Scopes:** a role binding applies to everything, or only to chosen device groups, platforms or sites. For example, a site's helpdesk can reset passwords only on that site's devices. Scopes combine with permissions: both must match.

**Who gets roles:**

- Roles are bound to users or to user groups. OIDC and LDAP groups map to admin roles the same way they map to policies, for example `mdm-helpdesk-site-a` → Helpdesk, scoped to Site A.
- API tokens for scripts and integrations get their own role and scope, an expiry date, and can be revoked.
- **Break-glass:** one local owner account with a long random password kept offline, usable when the identity provider is down. Every sign-in with it alerts all owners.

**Approvals (four-eyes):** selected permissions need a second admin to approve before they run: publishing to the broad ring, wiping devices, bulk actions over 50 devices, viewing admin passwords for admin accounts, and changing roles. The requester can't approve their own request. Owners choose which permissions need approval.

**Guard rails:**

- Admins can't grant a permission or scope they don't hold themselves, and the last owner can't be removed.
- Sensitive actions (wipe, secret views, role changes) ask for MFA again if the last check is more than 15 minutes old.
- The console hides what a user can't do, but the server checks every request; the hidden UI is a convenience, not the control.
- Every allow and deny for sensitive permissions goes to the hash-chained audit log, with the role and scope that allowed it.

**Database:** `roles` (built-in flag), `permissions` (from plugin manifests), `role_permissions`, `role_bindings` (user or group, role, scope type, scope ID), `approval_requests` (permission, target, requester, approver, status, expires\_at) and `api_tokens` (hash, role, scope, expires\_at, revoked\_at).
