# Database structure

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


One PostgreSQL database. The core tables, in the 7 areas below, are listed here; features and plugins add their own tables (named in their sections) under their own prefix, and the complete list is generated from the migrations rather than kept by hand. Policy bodies are stored as JSONB; published versions and audit rows are insert-only.

| Area | Tables | Key columns and rules |
| --- | --- | --- |
| Identity | `users`, `groups`, `group_members`, `roles`, `role_bindings` | users: id, username, email, password\_hash, mfa\_secret, source (local/ldap), disabled. role\_bindings: user or group → role, optional scope (device group) |
| Devices | `devices`, `device_groups`, `device_group_members`, `device_users`, `device_inventory` | devices: id, platform, os\_version, serial, hostname, status (pending/active/lost/retired), last\_seen, cert\_fingerprint. Inventory: current copy per device plus a full change log (see Device inventory and change history) |
| Enrollment | `enrollment_tokens`, `device_certs` | tokens: hash, device\_group\_id, expires\_at, used\_at. certs: serial, device\_id, not\_after, revoked\_at |
| Policies | `policies`, `policy_versions`, `policy_assignments`, `rings` | policy\_versions: policy\_id, version, body JSONB, sha256, signature, published\_by, published\_at, unique (policy\_id, version). assignments: target group, policy\_version\_id, priority, ring |
| Compliance | `device_policy_state`, `compliance_results` | Applied version per device; one row per setting: state (ok/drift/error), detail, checked\_at. Partition compliance\_results by month |
| Content | `content_blobs`, `apps`, `app_versions`, `app_assignments`, `os_updates`, `update_approvals`, `bundles`, `maintenance_windows` | blobs: sha256 (primary key), size, storage\_path. app\_versions: app\_id, version, platform, blob\_sha256, install\_args. bundles: imported air-gap bundles with signature and manifest |
| Messaging and audit | `commands`, `command_results`, `messages`, `message_receipts`, `audit_log` | commands: device\_id, type, payload, signature, status. audit\_log: actor, action, target, diff JSONB, prev\_hash, hash |

**Migrations** run with a versioned migration tool (sqlx migrations) when the server container starts. Rollback of a policy never deletes rows; it points the assignment at an older version.
