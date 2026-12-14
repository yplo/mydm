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

<!-- toc:begin -->
**Contents**

- [Build spec: custom roles](#build-spec-custom-roles)
- [Build spec: break-glass owner account](#build-spec-break-glass-owner-account)
- [Build spec: signing in as another account](#build-spec-signing-in-as-another-account)
<!-- toc:end -->

## Build spec: custom roles

Status: approved by the owner 6 Dec 2026; merged 7 Dec 2026 (security path: RBAC, security review approved by the owner 7 Dec 2026). Code: `mdm-api/src/rbac.rs` (`CallerRole`, `assignable`), `mdm-api/src/roles.rs`, `mdm_db::custom_roles`, `console/src/roles.tsx`.

**What it is:** an Owner makes a role of their own, usually by copying a built-in one and ticking permissions on or off, and gives it to console accounts, API tokens and identity-provider group mappings exactly like a built-in role. Built-in roles stay as they are and can't be changed or deleted.

**Data:** table `custom_roles` (`id`, `tenant_id`, `key` = `custom:<slug>`, `name`, `description`, `permissions text[]`, `based_on`, `created_by`, `updated_by`, `updated_at`, `deleted_at`), with row-level security like every tenant table, and insert-only `custom_role_versions` for history. Accounts, tokens and mappings keep storing the role as text: a custom role is its key, so no existing row changes and an older release reading a `custom:` value refuses that caller (fails closed) instead of misreading it.

**How a request is checked:** the caller's role resolves to a permission set when the request is authenticated (built-in: the table in `rbac.rs`; custom: the stored list, read again for every request, so a change counts at once for API tokens too). `required()` and device-group scopes are unchanged. A permission this server doesn't know grants nothing, and a caller whose custom role was deleted is refused; it never falls back to anything broader. Keys are never used again, so a new role can't take over what an old one was given.

**Guard rails:**

- Only Owners create, edit or delete custom roles (new permission `role.manage`, Owner only). An Owner can't put `*` in a role.
- Owner-only permissions can't go into a custom role: `role.manage`, `key.manage`, `setting.edit_security`, `server.update` and `token.manage`. The last one covers accounts, API tokens and single sign-on, so whoever holds it could make an account an Owner or reset an Owner's password. The rule in the code is general (`rbac::assignable`): a custom role may hold only what some built-in role other than Owner holds, checked when the role is stored and again whenever it is used. So no custom role is equivalent to Owner, and the last-Owner rules stay as they are.
- Permissions are picked from the catalogue the server knows (`GET /api/v1/permissions`: every permission `required()` uses, with its area and plain words); unknown names are refused.
- A role in use (by an account, token or mapping) can't be deleted; the answer lists who uses it.
- Editing a role ends the sessions of the accounts holding it (as a role change on an account does today) and is audited with the permissions added and removed. Four-eyes approval of role changes comes with the approvals work, not here.

**API:** `GET/POST /api/v1/roles` (built-in and custom, with their permissions), `GET/PATCH/DELETE /api/v1/roles/{key}`, `GET /api/v1/roles/{key}/history`, `GET /api/v1/permissions`. Everything that takes a role today (accounts, API tokens, identity-provider mappings, account CSV import) also takes a custom role's key.

**Console and CLI:** **Settings → Roles** (in the group Console and access): the built-in roles read-only with **Copy**, custom roles with a permission grid grouped by area, who uses each role, and history. Role pickers list custom roles after the built-in ones. `mydmctl roles list|show|create|edit|delete` and `mydmctl permissions`.

**Upgrade:** one additive migration; nothing to do by hand. Rolling back to the previous release leaves accounts with a custom role unable to sign in until they are given a built-in role (noted in `docs/UPGRADING.md`).

**Failure cases:** a duplicate name or key (409), an empty permission list (400), a permission outside the catalogue or Owner-only (400), deleting a role in use (409 with the users), an Admin trying any of it (403).

**Life of a custom role** (`mdm-api/src/roles.rs` `create`, `update`, `delete`; `custom_role_versions.action` records each step, `custom_roles.deleted_at` marks the end):

```mermaid
stateDiagram-v2
    [*] --> Unused: Owner creates it
    Unused --> Held: given to an account, token or IdP group
    Held --> Held: permissions changed, sessions of its holders end
    Held --> Unused: last holder gets another role
    Unused --> Deleted: Owner deletes it, left-over sessions end
    Deleted --> [*]: history stays, key is never reused
    note right of Held: deleting is refused (409) and names the holders
```

## Build spec: break-glass owner account

Status: approved by the owner on 9 Dec 2026, without a second step (question 1). Merged 9 Dec 2026
after the owner's review of the code (security path: console sign-in).
Code: `mdm-api/src/break_glass.rs`, `mdm_db::break_glass`, migration `20261209000100`, console
`console/src/breakGlass.tsx`, test `mdm-device/tests/break_glass_flow.rs`.

**Goal.** The organisation can always get into its own console: when the identity provider is down, when
every Owner lost their second factor, or when the only Owner left. Today the way back in is the bootstrap
token (`MDM_ADMIN_TOKENS`), which sits in the server's environment for good and signs in without telling
anyone.

**What it is.** One local account per tenant, marked `break_glass`, with the Owner role. An Owner makes it under
Settings, Console accounts. The server makes the password (160 random bits as 32 letters and digits in groups of
four), shows it once with a page to print, and stores only its Argon2id hash. The sheet goes into a safe.

**Signing in**

- The normal sign-in page, with the account's name and password, also when single sign-on is the rule.
- No second step: it has to work when every second factor is lost, and the password can't be guessed.
- Wrong passwords never lock this account, or anyone could lock the organisation out of it. The limits and bans
  per address (`protection.*`) apply as everywhere.
- The session lasts one hour and is not extended.

**What it may do.** Everything an Owner may, except what asks for a second factor again (viewing device passwords
and recovery keys, two-admin approvals). For those the person first makes or repairs a normal account, which is what
the break-glass account is for.

**Every use is seen**

- Each sign-in, and each wrong password for this account, is in the audit log under its own action
  (`break_glass.sign_in`, `break_glass.sign_in_failed`).
- After a sign-in every Owner sees a warning on every console page: when, from which address, and a link to the
  audit entries of that session. It stays until an Owner with a normal account confirms it, giving a reason.
  Mail and webhooks follow with notifications (phase 8).
- A used password counts as spent: the warning also asks for a new one. It keeps working until it is replaced, so
  nobody is locked out halfway through an emergency.

**Rotation.** **Replace password** (Owner, fresh second factor) shows a new sheet. The old password and its sessions end at
once. Settings shows the password's age and reminds after `auth.break_glass_max_age_days` (default 365).

**Rules.** At most one per tenant. It can't get factors, another role or a device-group scope, can't be renamed by
import, and doesn't count as the last enabled Owner account that must stay. It can't confirm its own warning or
replace its own password. Removing it needs an Owner with a fresh second factor. API tokens can do none of this.

**Data and API** (additive). Migration: `admin_users.break_glass` (one per tenant by a partial unique index),
`password_set_at`; table `break_glass_uses` (time, address, session, confirmed by, reason; forced row-level
security). `GET|POST|DELETE /api/v1/break-glass`, `POST /api/v1/break-glass/password`,
`POST /api/v1/break-glass/uses/{id}/confirm`; permission `user.break_glass` (Owner only, never in a custom role).
`mydmctl break-glass show|confirm`; the password is never shown by the command line.

**Upgrade.** Existing installations get nothing by themselves. The console suggests making the account while there is none,
and then taking `MDM_ADMIN_TOKENS` out of the environment. An older release ignores the new columns: there the account
would be a normal local Owner that is asked to set up a second step, so remove it before rolling back.

**Tests.** Sign-in with single sign-on broken and with second factors required; wrong passwords don't lock it; the warning
reaches every Owner and only a normal Owner account confirms it; step-up actions refuse it; a replaced password and its
sessions end at once; the last-Owner rule ignores it; the password is in no table, log or audit entry.

**Decided**

1. Second step: none (owner, 9 Dec 2026). A security key kept in the safe beside the sheet would stop someone who only
   photographs the sheet, but the account would be useless when the key is lost or broken.

**As built.** What the spec left open:

- Making the account needs a fresh second factor too, like replacing its password and removing it.
- `GET /api/v1/break-glass` answers any Owner caller, tokens included; it holds no secret. Every change needs a person
  signed in with a normal account.
- An Owner account made during the emergency can confirm the use, or nobody could when the only Owner left. The audit
  log shows who made that account.
- The password is typed as printed, or without dashes, with spaces, or in lower case.
- Sign-in has the usual two calls: `login` answers `break_glass: true` with a challenge, and `verify` with `kind`
  `break_glass` opens the session.
- `GET /api/v1/audit` takes `actor`, `from` and `until`; the warning links to the session's entries that way.

A use, from `break_glass_uses.confirmed_at` (`break_glass::sign_in` and `confirm`), and the password it was made with
(`password_used` in the answer of `get`; `replace_password` and `remove`):

```mermaid
stateDiagram-v2
    state "Password in the safe" as fresh
    state "Password used" as used
    state "Use not confirmed, every Owner warned" as open
    state "Use confirmed" as done
    [*] --> fresh: an Owner makes the account
    fresh --> used: someone signs in
    used --> fresh: an Owner replaces the password
    fresh --> [*]: an Owner removes the account
    used --> [*]: an Owner removes the account
    [*] --> open: someone signs in
    open --> done: an Owner with a normal account gives the reason
    done --> [*]
```

Replacing the password or removing the account doesn't confirm its uses: their warnings stay.

## Build spec: signing in as another account

Status: asked for by the owner on 12 Dec 2026, for Admins too on 13 Dec 2026; built on branch `feature/impersonate`; security review (console sign-in and RBAC)
approved by the owner on 13 Dec 2026.
Code: `mdm-api/src/impersonate.rs`, `mdm_db::impersonation`, migration `20261212000100`, console
`console/src/impersonate.tsx`, test `mdm-device/tests/impersonate_flow.rs`.

**Goal.** An Owner or Admin sees the console as another admin sees it, for example to find out why that person misses a page
or a device group, without asking for their password.

**What it is.** A second session that borrows the other account's role and device groups. The person stays
themselves: the session's `subject` is their own, so the audit log, their preferences and their second factor are
theirs, and a request they made can't be approved by them under another name.

**Who.** Owners and Admins (permission `user.impersonate`). An Owner can use every account; an Admin every one whose role
is neither Owner nor Admin, custom roles included, which adds no rights: Admin holds every permission of the lesser
built-in roles and custom roles hold nothing beyond those (test `an_admin_holds_what_lesser_roles_hold`). No custom role
can hold the permission (`rbac::assignable`), since it could then borrow more than it was given.
Only from a signed-in session with a normal account: not with an API or bootstrap token, not with the emergency
account, not from inside another such session. The account must be another, enabled console account, not the emergency
account. Someone limited to device groups can't sign in as an account that reaches others, so nobody gains rights.
People who sign in through single sign-on have no console account of their own and can't be chosen.

**Limits while it lasts** (refused with `403 impersonating`, whatever the borrowed role allows): changing accounts,
API tokens, single sign-on, roles or the emergency account, starting another such session, and everything about
one's own sign-in steps. The other account's password and factors are never shown or used.

**Time.** `auth.impersonation_minutes` (default 60, at most 480, 0 turns the feature off; only Owners change it). The
session never outlives the person's own.

**Audit.** `admin.impersonate_start` (with the role, the end time and the optional reason) and
`admin.impersonate_end`. Every other entry written during the session has the person as its actor and
`acting_as: "user:<id>"` in its detail. A session that runs out leaves no entry of its own: its end time is in the
start entry.

**Console.** Settings → **Sign in as another account** lists the accounts one may use (Admins can't open Console
accounts); Owners also have **Sign in as** beside an account under Console accounts. A banner on every page names the account, its role
and the end time, with **Return to my account**. `mydmctl` has no command for it: it is for looking at the console.

**API:** `GET /api/v1/impersonation/accounts` (the accounts the caller may use), `POST /api/v1/users/{id}/impersonate` (optional `reason`; answers the session's token once, the role and
`expires_at`), `DELETE /api/v1/me/impersonation`; `GET /api/v1/me` gains `impersonating`.

**Life of the session** (`mdm_db::impersonation` `start` and `end`, checked at every request by
`mdm_db::oidc::live_session`):

```mermaid
stateDiagram-v2
    [*] --> Active: Owner or Admin presses Sign in as
    Active --> Returned: Return to my account
    Active --> Expired: time limit, or the own session runs out
    Active --> Revoked: own session ends, or the account is changed, disabled or deleted
    Returned --> [*]: own session goes on
    Expired --> [*]
    Revoked --> [*]
```

**Not asked again to set up a second step.** While `auth.require_second_factor` is off, the sign-in page offers to set
up a second step and lets the person skip. **Don't ask me again** keeps that choice on the account
(`admin_users.second_factor_prompt_off`). It counts only while skipping is allowed: once two-step sign-in is required,
for everyone or through a security key for the account, the person has to set one up. Resetting the account's password
clears the choice. A second step can be set up at any time under **Your account**.
