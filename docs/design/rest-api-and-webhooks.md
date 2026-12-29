# REST API and webhooks

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The MDM is API-first: the web console uses the same public REST API that scripts and other systems use, so anything an admin can do in the console can be automated. Webhooks push events out to other systems as they happen.

**REST API (`/api/v1`):**

- **Spec:** an OpenAPI 3.1 file is generated from the server code and served at `/api/v1/openapi.json`, with a built-in docs page in the console (`#/api-docs`, `console/src/apiDocsView.tsx`; read-only, it never sends a call). Plugins add their own routes and they appear in the spec.
  - **Types** (`scripts/openapi_schemas.py`, run by `scripts/doc-tables.py`): request bodies, query and path parameters and answers are described from the Rust types in the handlers' signatures, following their serde attributes. Schema names are the type's place in the code (`db.devices.Device`); where the form that is read differs from the one that is written, the request's is called `…-Input`.
  - **Open by design:** objects allow unknown fields and enums in answers allow unknown values, since a version only grows. A client generated from the document must ignore what it doesn't know.
  - **Not guessed:** what the code answers as free-form JSON is listed by its field names without types, or left undescribed; setting values are described by `schema/settings` (`GET /api/v1/setting-types`).
  - **Per caller:** a signed-in caller gets the operations their role may use and only the types those need.
- **Authentication:** admins use OIDC bearer tokens; scripts use API tokens. Both are checked by RBAC with their role and scope, so a token scoped to Site A only sees Site A's devices.
- **Devices use a separate path** (`/device/v1`) that accepts only device certificates (mTLS), so admin and device traffic never share endpoints.
- **Conventions:** JSON, cursor pagination, filtering and sorting on list endpoints (lists the console shows with numbered pages also take `offset` and answer `total`), `Idempotency-Key` on create calls so retries never duplicate, and `ETag` / `If-Match` on policy edits so two admins can't overwrite each other.
- **Bulk and slow actions** (wipe 200 devices, sync an app to a group) return `202 Accepted` with a job ID to poll or watch by webhook.
- **Limits:** per-token rate limits, with clear `429` responses and retry hints. Every write is in the audit log with the token or user that made it.
- **Versioning:** breaking changes go in `/api/v2`; `/api/v1` stays for at least 12 months after that, with `Deprecation` and `Sunset` headers. Rules for every interface are in Versioned APIs and backward compatibility.

| Resource | Main endpoints |
| --- | --- |
| Devices | list, get, update tags and groups, inventory, compliance, commands (lock, wipe, sync, reset password) |
| Users and groups | list, create, update, group membership, OIDC/LDAP mappings |
| Policies | create, edit draft, diff versions, publish to ring, assign, roll back |
| Apps and store | upload, versions, assignments, allow/block lists, install requests |
| Updates | Windows update catalog, approvals, Linux mirror status |
| Enrollment | tokens, QR codes, Android work-profile settings |
| Access | roles, role bindings, API tokens, approval requests |
| Events and audit | event history, audit log export |
| Webhooks | subscriptions, delivery log, test, replay |

**Webhooks:**

- **Events:** `device.enrolled`, `device.unenrolled`, `device.offline`, `device.compliance_changed`, `policy.published`, `command.completed`, `command.failed`, `app.install_failed`, `update.installed`, `approval.requested`, `offline_code.issued`, `role.changed`. Plugins can add event types.
- **Subscriptions:** each webhook has a URL, the event types it wants, and optional filters by device group, platform or site. Creating one needs the `webhook.manage` permission.
- **Payload:** JSON with event ID, type, time, a sequence number and the affected object. Receivers should treat delivery as at-least-once and ignore event IDs they've already seen.
- **Signing:** each request carries a timestamp and an HMAC-SHA256 signature over timestamp + body, using a secret per webhook. Receivers reject requests older than 5 minutes, which blocks replays.
- **Retries:** failed deliveries (timeouts or non-2xx) retry with the same exponential backoff as agents, up to 3 days, then go to a dead-letter list. Admins can see every attempt and replay any event from the console.
- **Reliability:** events are written to an outbox table in the same database transaction as the change, so an event is never lost if the server restarts.
- **Offline networks:** webhooks normally point at systems inside the same network, such as a SIEM, ticketing system or chat server. Outbound targets are limited to an allow list set by owners.

**Admin command line (`mydmctl`, `server/tools/mdmctl`, user guide `docs/ADMIN-CLI.md`; 1 Dec 2026):** one Rust binary for Windows, Linux and macOS that calls only the public `/api/v1`, like the console, so RBAC, group scopes and the audit log apply unchanged and it needs no server change. Sign-in: a local console account (password + TOTP/HOTP/recovery code through `/api/v1/auth/login` and `/login/verify`, giving a normal `mdmses_` session), the console itself (`mydmctl login --sso`: the person approves the command line in the browser, whatever way they sign in there; [role-based-access-control-for-admins.md](role-based-access-control-for-admins.md) "Build spec: signing in the command line"), or an API token for scripts. Tokens are kept per profile in the user's own config file (owner-only), taken from `MYDMCTL_TOKEN` or a token file, and never accepted as an argument. Output: tables, `wide` or the server's JSON unchanged; names accepted wherever a group, policy, profile or device user is expected; `--all` follows cursors; exit codes 0/1/2/3 (not signed in or not allowed)/4 (not found); destructive commands need `--yes` or a typed confirmation. `mydmctl api` reaches any endpoint. Not yet: viewing vault secrets (needs the step-up, kept in the console).

**Database:** `events` (outbox: ID, type, payload, created\_at), `webhooks` (URL, event types, filters, encrypted secret, enabled) and `webhook_deliveries` (event, webhook, attempt, status code, next\_retry\_at).
