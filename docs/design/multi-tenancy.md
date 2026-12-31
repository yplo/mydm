# Multi-tenancy

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


One installation can host many tenants, such as customers of a service provider or separate departments. Each tenant has its own admins, devices, policies, apps, certificates and signing key, and can't see or affect any other tenant. A single-organization install is simply one default tenant, with no extra screens.

**Levels of admin:**

- **Provider admins** manage the installation: tenants, quotas, shared catalogs, mirrors, upgrades and backups. They can't see inside a tenant by default.
- **Support access:** a provider admin who needs to work inside a tenant requests time-limited access, optionally approved by the tenant's owner; every action is logged in both the provider's and the tenant's audit logs.
- **Tenant admins** have the full RBAC model inside their tenant only: roles, scopes, approvals, API tokens, webhooks.

**How tenants are kept apart:**

| Area | Isolation |
| --- | --- |
| Database | Every tenant table has a `tenant_id`; PostgreSQL row-level security enforces it, so a bug in a query still can't return another tenant's rows. High-isolation tenants can get their own database instead |
| Devices | The tenant comes from the device certificate's issuing CA, never from the request, so a device can't claim another tenant |
| Certificates | Each tenant gets its own root and intermediate CAs at creation, or imports its corporate CA. Devices trust only their tenant's root |
| Signing keys | Each tenant has its own trust root, policy, command and release keys and key manifest; agents trust only their tenant's root, so a leaked key affects one tenant |
| MQTT | Topics are prefixed with the version and tenant (`mdm/v1/{tenant}/dev/{id}/…`) and the broker's ACLs check the certificate's tenant |
| Identity | Each tenant has its own local users, OIDC providers, LDAP sync and group mappings |
| Content | Each tenant's uploaded apps are stored in its own space, so one tenant can't tell what another uploaded. Public content (Microsoft updates, Linux mirrors, shared catalog apps) is stored once and shared |
| Audit log | A separate hash chain per tenant, plus one for provider actions |
| Mesh VPN | One Headscale instance per tenant that uses the mesh, so tailnets never mix |
| RADIUS | Per-tenant realms, each trusting only that tenant's network CA |

**Provider features:**

- **Tenant lifecycle:** create (generates CAs and keys, first owner invite), suspend, export and delete. Deleting a tenant destroys its keys, so its encrypted data in older backups becomes unreadable.
- **Shared catalogs:** the provider can publish apps, hardening baselines and policy templates that tenants subscribe to and approve for themselves.
- **Shared update sources:** one Windows update catalog and one set of Linux mirrors serve every tenant; each tenant approves updates for its own rings.
- **Quotas and fairness:** limits per tenant on devices, storage, API rate and webhook volume; background jobs are queued per tenant so one busy tenant can't starve others.
- **Branding:** per-tenant name, logo, colors and support contact in the console, company portal, kiosk and agent UI.
- **Usage reporting:** device counts and storage per tenant through the API, for billing or chargeback.
- **Per-tenant export:** a tenant's data, apps and settings can be exported to move it to its own installation.

## Row-level security

Built 5 Dec 2026 (owner: "implement RLS on Postgres if available"; `mdm_db::tenant_scope`,
migration `20261205000900_row_level_security`). It is the second line behind the `tenant_id`
filter every query already has:

- **Policy:** every table with a `tenant_id` has row-level security enabled and **forced** (so the
  table owner is bound too) with one policy, `mdm_tenant`: a row is visible, changeable and
  insertable only while the connection's `mdm.tenant_id` setting is empty or equals the row's
  `tenant_id`. The setting is cast through `nullif(…, '')` (migration
  `20261219000300_row_level_security_empty_tenant`): PostgreSQL may evaluate the cast although the
  setting is empty, and only superusers never notice.
- **The request's tenant:** set once where the caller is known: `mdm-api` `authenticate` (the
  principal's tenant) and `mdm-device` `device_gate` (the device's tenant, from its credential).
  `tenant_scope::scope` keeps it in a task-local for the rest of the request.
- **Every connection:** the pool's `after_connect` hook (a connection opened for this request) and
  its `before_acquire` hook (one that was waiting in the pool; sqlx runs only one of the two for
  each) in `tenant_scope::guard`, used by `mdm_db::connect`, set `mdm.tenant_id` and, inside a request, switches to the role `mdm_app`
  (`SET ROLE`): no login, no superuser, no `BYPASSRLS`, the table rights the queries need. This
  matters because superusers skip every policy, and the services often log in as the database's
  first user. Outside a request (migrations, background engines, staging, sign-in before the
  caller is known, tasks spawned off a request) the setting is empty and the login role is used,
  so they see every tenant as before.
- **Where the role can't be made:** if the migrating user may not create roles (a managed
  database), the migration skips `mdm_app` and requests keep the login role; the forced policy
  still binds a table owner that isn't a superuser. `tenant_scope::status` reports which applies.
- **After a restore:** a backup is restored without roles and rights, so `mdm_db::migrate` checks
  `mdm_app` at every start (`roles::ensure_app_role`) and puts the role and its rights back.
- **New tables:** a new table with a `tenant_id` needs the same policy in its migration;
  `mdm-db` test `every_tenant_table_has_the_forced_policy` fails until it has it. `mdm_app` gets
  rights on new tables through default privileges.
- **Tests:** `mdm-db` `tests/row_level_security.rs` (a request reads, changes, deletes and adds
  only its tenant's rows, in transactions too, and the tenant never sticks to a pooled
  connection); the service, CLI and agent end-to-end tests run on guarded pools, so every flow
  runs as `mdm_app` under the policy.

**Enrollment:** each tenant gets its own enrollment address (for example `tenant.mdm.example.lan`) or token, so QR codes, installers and OIDC links always point devices at the right tenant and its CA pin.

**Testing:** a cross-tenant test suite tries every API endpoint, MQTT topic and device call with another tenant's credentials and must fail every time; it runs in CI on every change.

- **API and device calls:** `mdm-device/tests/tenant_isolation_flow.rs` makes real objects of every
  kind in tenant A and takes the operations from `schema/openapi/api-v1.json` and
  `device-v1.json`. Tenant B's Owner, or a device of B, calls each with A's IDs. B must be refused,
  no answer may hold an ID or name of A, and a digest of A's rows over every table must stay the
  same.
- **No false greens:** each request is sent as A too. An operation is proven only when A gets
  further than B with the same request; one that isn't must be in the test's `NOT_PROVEN` list with
  the reason. A new endpoint is covered by itself; a new path parameter fails the test until it
  names an object of A (`PATHS`, `ROWS`).
- **Twice:** once on the services' own pool and once without row-level security, so a missing
  `tenant_id` filter shows although row-level security would make up for it. That row-level
  security catches a missing filter is tested in `mdm-db`'s `tests/row_level_security.rs`.
- **Credentials:** B's bootstrap token, session and API token get `401` on every operation of A's
  console, and so do a device's credential there and an admin's on the device API.
- **MQTT:** `mdm-broker`'s `tests/broker.rs` (`another_tenants_topics_are_closed`).
- **Interfaces the OpenAPI documents don't list** have a test each: `/staging/v1` and `/edge/v1`
  (`tenant_isolation_flow.rs`, `staging_machines_and_edges_reach_only_their_tenant`), `/sso`
  (`sso_flow.rs`, `another_tenants_sign_in_is_unknown`), the built-in WSUS endpoint
  (`wsus_flow.rs`, `another_tenants_pc_gets_and_changes_nothing`) and network boot
  (`boot_flow.rs`, `another_tenants_boot_address_knows_nothing`). A new route there needs its line
  in the test by hand.
- **Windows Update clients** are told apart by the client ID they send, nothing else. An ID that
  PCs of two tenants report is served to neither (`mdm_db::wsus::device_for_client`); those PCs
  get their updates from the agent.
