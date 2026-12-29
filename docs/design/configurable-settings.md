# Configurable settings

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [Global server settings page (first build, 30 Nov 2026)](#global-server-settings-page-first-build-30-nov-2026)
- [Device-side settings and group levels (approved and built 30 Nov 2026)](#device-side-settings-and-group-levels-approved-and-built-30-nov-2026)
<!-- toc:end -->

Every number, time limit and default in this plan is a setting admins can change, not a constant in the code. Each one is defined once in a settings registry with its type, default, allowed range, the levels it can be set at, and the role needed to change it.

**Levels, most specific wins:** provider → tenant → device group → device. Each level can only narrow what the level above allows, for example a tenant can lower the maximum user pause but not raise it above the provider's limit.

**Examples of values that are now settings:**

| Area | Setting | Default | Range |
| --- | --- | --- | --- |
| Connectivity | Backoff start / cap | 1 minute / 3 days | 30 s–10 min / 1 hour–14 days |
| Connectivity | HTTPS poll interval when MQTT is down | 5 minutes | 1–60 minutes |
| Compliance | Drift check interval | 15 minutes | 5 minutes–24 hours |
| Downloads | User pause allowed / maximum length | On / 7 days | Off–on / 1 hour–7 days |
| Downloads | Metered download limit per item | 50 MB | 0–5 GB |
| Kiosk | Exit duration | 30 minutes | 0–1,440 minutes |
| Offline unlock | Challenge lifetime / failures before lockout | 15 minutes / 5 | 5–60 minutes / 3–10 |
| Certificates | Device certificate lifetime / renewal point | 1 year / 70% | 30 days–3 years / 50–90% |
| Inventory | Change history retention | 2 years | 90 days–10 years |
| Backups | Retention (daily / weekly / monthly) | 7 / 4 / 12 | 1–365 each |
| Replace device | Overlap / old recovery key kept | 7 days / 90 days | 0–90 days / 0–365 days |
| Upgrades | Manual rollback window | 7 days | 1–90 days |
| Webhooks | Retry cap | 3 days | 1 hour–14 days |
| Battery alert | Health threshold | 70% | 50–95% |

**How settings reach devices:** device-side settings travel in the signed policy as an `agent_config` setting, so they are versioned, rolled out by ring and can be rolled back like any policy. Server-side settings are stored in the database with version history.

**In the console:** a Settings page generated from the registry, with search, each value's default and source level, and the effective value for any group or device. Changes need the role the setting names, sensitive ones (pinning mode, key lifetimes, retention) need a second admin's approval, and every change is audited. Settings can be exported and imported as a file, for example to copy a tested setup to another tenant.

## Global server settings page (first build, 30 Nov 2026)

The first piece of the settings registry is the **Settings** page in the web console for server-side settings of the tenant, including the web console's own sign-in settings. Device-side settings (`agent_config`), group and device levels, the provider level, two-admin approval and export/import follow later on the same registry and tables.

**Inventory: where configuration lives today, and what may change at runtime**

| Today | Examples | Decision |
| --- | --- | --- |
| Environment, infrastructure | `MDM_DATABASE_URL`, `MDM_*_LISTEN`, `MDM_ROLE`, `MDM_BIN_DIR`, `MDM_CONTENT_DIR`, `MDM_CONSOLE_DIR`, `MDM_TLS_CERT`/`KEY`/`NAMES`, `MDM_BROKER_LISTEN`, netboot paths | **Stays in the environment.** Shown read-only on the page ("restart to change"); a wrong value would stop the service from starting or lock everyone out, and it has to be known before the database is reachable |
| Environment, secrets | `MDM_KEK`, `MDM_ADMIN_TOKENS` (optional), `MDM_FEED_KEYS` | **Never in the database, never shown.** The page shows only that they are set and the KEK's key IDs (never the key) |
| Environment, addresses | `MDM_PUBLIC_URL`, `MDM_BOOTSTRAP_URL`, `MDM_CA_SHA256`, `MDM_CONSOLE_URL` | **Read-only for now.** Changing them breaks enrolled devices' pinned address or every registered security key (WebAuthn relying party); moving them needs a guided migration (first-run setup and recovery in the web admin), not a text field |
| Environment, policy | `MDM_VAULT_APPROVAL`, `MDM_VAULT_RETENTION_DAYS`, `MDM_VAULT_KEEP_MIN`, `MDM_CONTENT_MAX_MB` | **Editable on the page**; when the environment variable is set it wins and the page shows the setting as locked by the environment, so an installation that pinned a value keeps it |
| Constants in code | session length (12 h), step-up window (5 min), password length (10), lockout (10 failures / 15 min), vault request lifetime (24 h) and approval use window (60 min), enrollment token lifetime (24 h) and uses (1), command expiry (7 days), online key lifetimes (730 / 365 days), device poll interval (300 s), device certificate lifetime (365 days) | **Editable on the page**, with the same values as defaults, so nothing changes until an admin changes it |
| Not configurable yet | idle session timeout, branding, helpdesk contact, default language, proxy for internet access, app update defaults | **New settings.** Those that belong to other work are registered here and marked *not in use yet* until that work reads them (see below) |

**Settings on the page** (category, key, default, range; permission to change):

| Category | Settings | Who may change |
| --- | --- | --- |
| Sign-in and sessions | `auth.session_hours` 12 (1–168), `auth.idle_minutes` 30 (0–1440, 0 = off; counts only use of the console, `X-MyDM-Idle`), `auth.idle_warn_minutes` 2 (1–60, warning before an automatic sign-out), `auth.password_min_length` 10 (8–128), `auth.lockout_failures` 10 (3–100), `auth.lockout_minutes` 15 (1–1440), `auth.step_up_minutes` 5 (1–15), `auth.require_second_factor` on (off lets local accounts skip setting up a second step at sign-in; audited) | Owner (`setting.edit_security`) |
| Credential vault | `vault.approval_required` off (env `MDM_VAULT_APPROVAL`), `vault.request_hours` 24, `vault.approval_minutes` 60, `vault.retention_days` 365 (env), `vault.keep_min` 10 (env) | Owner |
| Signing and keys | `signing.policy_key_days` 730, `signing.command_key_days` 365 (30–3650), `devices.cert_days` 365 (30–1095) | Owner |
| Enrollment and devices | `enrollment.token_hours` 24 (1–720), `enrollment.token_max_uses` 1 (1–10000), `commands.expiry_days` 7 (1–90), `devices.poll_secs` 300 (60–3600), `content.max_upload_mb` 4096 (env `MDM_CONTENT_MAX_MB`) | Owner or Admin (`setting.edit`) |
| Branding | `branding.product_name` "MyDM", `branding.organization`, `branding.accent_color` (#rrggbb, empty = theme), `branding.sign_in_message` | Owner or Admin; public (sign-in page) |
| Helpdesk | `helpdesk.name`, `email`, `phone`, `url`, `hours` | Owner or Admin; public. Shown on the console sign-in page. Devices show the contact of the setting `mdm.helpdesk@1` in their policy (tray menu, Device status, Android's Help card); demo mode fills in both |
| Language | `locale.default` "en" (BCP 47 tag) | Owner or Admin; public. Read by the multi-language work |
| Internet access | `network.proxy_url` (http/https, no credentials in the URL), `network.no_proxy`, `network.proxy_username`, `network.proxy_password` (secret) | Owner. Read by `mdm-staging` for feeds in the upstream app updates work |
| App updates | `updates.approval` manual/automatic/after_history: the rule of every tracked app that has none of its own; `updates.quarantine_days` 7 (0–90), `updates.min_watch_hours` 24 (0–720): defaults for new app sources | Owner or Admin. Read by the upstream app updates work |

**Rules**

- **One registry in code** (`mdm_db::settings::REGISTRY`): key, category, type (integer with unit and range, boolean, choice, text, multi-line text, URL, e-mail, colour, language tag, secret), default, permission, whether it is public, the environment variable that locks it, and whether it is *live* or *not in use yet* (registered for work that hasn't merged). Every number keeps today's value as its default. Keys are never renamed or re-typed (rule 1): a changed meaning is a new key.
- **Precedence:** environment variable (locked) → value stored for the tenant → registry default. Readers go through `mdm_db::settings::Values`, cached for 10 seconds per process and dropped at once on a change in the same process, so every service picks up a change within 10 seconds without a restart.
- **Storage:** `server_settings` (current value per tenant and key, with a version counter) and `server_setting_versions` (insert-only history: who, when, old and new value, or "reset"). Values from a newer release that this release doesn't know are kept and ignored (must-ignore), so a rollback never loses them.
- **Secrets** (`network.proxy_password`, later SMTP and similar) are sealed under the rollable KEK (`<kek kid>$…`, bound to tenant and key as associated data), never returned by the API (only "set", by whom, when), never written to the audit log or the history, and re-wrapped under the newest KEK with everything else ([A new KEK](key-inventory-and-rotation.md#a-new-kek)). Without `MDM_KEK` secret settings can't be set (503). A service that can't hold the KEK (staging) gets its own sealed copy, the way feed credentials do.
- **RBAC:** `setting.view` (every built-in role) reads the page; `setting.edit` (Owner, Admin) changes ordinary settings; `setting.edit_security` (Owner only) changes sign-in, vault, signing and proxy settings. API tokens can't be Owners, so security settings change only through an Owner's session or the bootstrap token. The console disables what the caller can't change; the server checks anyway.
- **Audit:** each changed key is one `setting.changed` or `setting.reset` entry (`setting:<key>`, old and new value; for secrets only that it changed), in the same transaction as the change.
- **Edits:** `PATCH /api/v1/settings` changes several keys in one transaction (`null` resets to the default); every value is validated against the registry, and the version the editor saw is checked so two admins can't overwrite each other unseen (`409`). `GET /api/v1/settings` returns the registry, effective values, sources and the read-only server configuration; `GET /api/v1/settings/history?key=` the history; the public `GET /api/v1/auth/branding` only the public settings, for the sign-in page.
- **Lock-out safety:** limits are bounded so an admin can't lock everyone out from the page (no zero-hour sessions, at most 15 minutes for step-up, lockout at least 3 failures); the bootstrap token always works, whatever the settings say.
- **Older agents:** nothing on the device API changes shape; `devices.poll_secs` is the value already sent in `poll_interval_secs`, and `devices.cert_days` only changes how long new certificates last.

## Device-side settings and group levels (approved and built 30 Nov 2026)

The next piece of the Settings page: the device-side numbers in `mdm.agent_config@1` (check-in interval, backoff, drift check, unlock challenge) set once for the tenant and, where needed, per device group. **No contract change:** it reuses the existing signed `mdm.agent_config@1` setting type, signed policy versions and the group manifest merge (`docs/contracts/v1.md` §5.3), so agents need nothing new.

- **Registry:** the six `mdm.agent_config@1` fields become registry entries in a new category "Devices: agent timing" (`agent.poll_interval_secs` and so on), with the schema's ranges and defaults, `Edit::Admin`, and a flag that marks them as delivered to devices rather than read by the server.
- **Group level:** `server_setting_overrides (tenant_id, device_group_id, key, value, version, updated_by, updated_at)` plus insert-only history, edited from the Settings page (pick a group, "Override for this group", "Use the tenant value"). Levels, most specific wins: group override, then tenant value, then registry default. A group can only set values inside the registry's range (the provider level comes with multi-tenancy).
- **Delivery:** for each device group the server keeps one *managed policy* `Settings: <group>` holding a single `mdm.agent_config@1` setting with the fully resolved values (tenant plus that group's overrides, so a group override never drops the tenant's other values). Saving tenant or group values publishes a new signed version of each affected managed policy and a new group manifest, exactly like publishing any policy (audited, rolled back by reassigning the previous version, visible on the Policies page but read-only there). It is assigned at priority 0, so a policy an admin writes with its own `mdm.agent_config@1` at a higher priority still wins as a whole (§5.3 merges whole settings, not fields); the page then shows that group as "set by policy <name>".
- **When nothing differs from the defaults**, no managed policy exists, so groups and agents see nothing new.
- **Overlap with `devices.poll_secs`:** the server-side `devices.poll_secs` (the `poll_interval_secs` hint in sync answers) stays, labelled "Check-in interval hint for agents without agent timing"; `agent.poll_interval_secs` is what agents that apply `mdm.agent_config@1` use. When an admin changes one, the page offers to set the other to the same value.
- **Older agents:** the Rust desktop agent doesn't apply `mdm.agent_config@1` yet and reports it `unsupported`, which counts as compliant (rule 5); Android applies it today. Adding it to the desktop agent is its own small change.
- **Effective view:** "Show values for a device" on the page resolves the device's groups, the merged policy and the source of each value (default, tenant, group override, or an admin's policy).
- **Not in this step:** a device level (policies are assigned to groups; a per-device level needs a contract change, a device-specific manifest), the provider level, and device-side settings other than agent timing (each future device-side number goes into a new `mdm.agent_config` major or a new `mdm.` type, never an edit of `@1`).
- **Security:** managed policies are signed with the policy key like any policy; changing tenant values needs `setting.edit`, group overrides also `group.edit` within the caller's group scope; every change is audited (`setting.changed`, `setting.override_changed`, `policy.published`).
