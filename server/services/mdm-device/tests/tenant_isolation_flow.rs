// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Cross-tenant isolation (docs/design/multi-tenancy.md, "Testing"): two tenants in one database,
//! real objects of every kind in tenant A, and every operation of the generated OpenAPI documents
//! called by tenant B with A's IDs. B must be refused, nothing of A may change, and no answer may
//! hold an ID or a name of A.
//!
//! The operations come from `schema/openapi/*.json`, so a new endpoint is covered by itself. A new
//! path parameter fails until [`PATHS`] says which object of A it names.
//!
//! A refusal alone proves little: the request may simply have been wrong. So each request is sent
//! as tenant A too, and an operation counts as proven only when A gets further than B. Everything
//! else is listed with its reason in [`NOT_PROVEN`]; the test fails for an operation that is
//! neither proven nor listed, and for a listed one that is proven after all. All findings of a run
//! are printed together.
//!
//! The same run happens twice: on the pool the services use (row-level security on) and on a plain
//! pool, where only the `tenant_id` filters of the queries stand between the tenants.
//! That row-level security catches a missing filter is tested in `mdm-db`'s
//! `tests/row_level_security.rs`. MQTT topics: `mdm-broker`'s `tests/broker.rs`.
//! Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    DEFAULT_TENANT_ID,
};
use serde_json::{json, Map, Value};
use sha2::Digest;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

const A_ADMIN: &str = "tenant-a-admin-token-0123456789abcdef01234567";
const B_ADMIN: &str = "tenant-b-admin-token-0123456789abcdef01234567";
const A_SESSION: &str = "mdmses_tenant_a_session_token_0123456789012345";
const B_SESSION: &str = "mdmses_tenant_b_session_token_0123456789012345";

/// In every name of tenant A's objects; must never reach tenant B.
const MARKER: &str = "zq7tenanta";

const API: &str = include_str!("../../../../schema/openapi/api-v1.json");
const DEVICE_API: &str = include_str!("../../../../schema/openapi/device-v1.json");
const SYNC_APP: &str = include_str!("../../../../schema/user-sync/apps/7-zip.json");

const ADMX: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<policyDefinitions revision="1.0" schemaVersion="1.0" xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions">
  <policyNamespaces><target prefix="zq" namespace="Zq7tenanta.Lab" /></policyNamespaces>
  <resources minRequiredRevision="1.0" />
  <categories><category name="Lab" displayName="$(string.Lab)" /></categories>
  <policies>
    <policy name="Camera" class="Machine" displayName="$(string.Camera)" explainText="$(string.Camera)"
        key="Software\Policies\Lab" valueName="NoCamera"><parentCategory ref="Lab" /></policy>
  </policies>
</policyDefinitions>"#;

const ADML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<policyDefinitionResources revision="1.0" schemaVersion="1.0" xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions">
  <displayName>Lab</displayName><description>Lab</description>
  <resources>
    <stringTable>
      <string id="Lab">zq7tenanta components</string>
      <string id="Camera">zq7tenanta camera</string>
    </stringTable>
  </resources>
</policyDefinitionResources>"#;

/// A 1x1 PNG, for the content store.
const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

// ---- What the requests are filled with ----

/// Which object of tenant A a path parameter names, by the path up to it (without `/api/v1`).
/// `{…}` is an entry of the ID book ([`World::ids`]); anything else is used as written.
const PATHS: &[(&str, &str)] = &[
    ("/admin-access/{rid}", "{admin_request}"),
    ("/admx/policies/{id}", "Zq7tenanta.Lab:Camera"),
    ("/admx/{file}", "zq7tenanta.admx"),
    ("/agent-source/packages/{sha256}", "{package_sha}"),
    ("/agent-updates/groups/{id}", "{group}"),
    ("/agent-updates/releases/{version}", "99.1.2"),
    ("/api-tokens/{id}", "{api_token}"),
    ("/app-control/requests/{rid}", "{app_request}"),
    ("/app-downloads/{id}", "{app_download}"),
    ("/app-feeds/{id}", "{feed}"),
    ("/app-lists/{id}", "{list}"),
    ("/app-lists/{id}/entries/{eid}", "{entry}"),
    ("/app-lists/{id}/learnt/{vid}", "{learnt}"),
    ("/app-lists/{id}/rules/{rid}", "{rule}"),
    ("/app-lists/{id}/versions/{version}", "1"),
    ("/app-templates/{id}", "own-zq7"),
    ("/app-updates/blocklist/{id}", "{blocked_package}"),
    ("/app-updates/sources/{id}", "{source}"),
    ("/app-updates/sources/{id}/rules/{group_id}", "{group}"),
    ("/app-updates/sources/{id}/versions/{version}", "1.2.3"),
    ("/approval-rules/{id}", "{approval_rule}"),
    ("/apps/{id}", "{app}"),
    // A path key is a hash of how the app got onto devices; the app (tenant A's) is what is checked.
    (
        "/apps/{id}/provenance/paths/{key}",
        "0123456789abcdef0123456789abcdef",
    ),
    ("/apps/{id}/waiting-policies/{policy_id}", "{policy}"),
    ("/blocked-addresses/{address}", "192.0.2.1"),
    ("/boot/codes/{id}", "{boot_code}"),
    ("/boot/hosts/{id}", "{boot_host}"),
    ("/boot/images/{id}", "{boot_image}"),
    ("/boot/pairings/{id}", "{boot_pairing}"),
    ("/boot/profiles/{id}", "{boot_profile}"),
    ("/boot/sessions/{id}", "{boot_session}"),
    ("/break-glass/uses/{id}", "{break_glass_use}"),
    ("/compliance/frameworks/{framework}", "cis"),
    ("/content/images/{sha256}", "{blob_sha}"),
    ("/content/{sha256}", "{blob_sha}"),
    ("/credential-requests/{rid}", "{credential_request}"),
    ("/deployments/{kind}", "os_update"),
    ("/deployments/{kind}/{item}", "{os_update}"),
    ("/device-groups/{id}", "{group}"),
    ("/devices/{id}", "{device}"),
    ("/devices/{id}/credentials/{account}", "zq7admin"),
    ("/devices/{id}/password-resets/{rid}", "{password_reset}"),
    (
        "/devices/{id}/ransomware/incidents/{incident_id}",
        "{incident}",
    ),
    ("/drivers/blocks/{id}", "{driver_block}"),
    ("/drivers/packages/links/{id}", "{driver_link}"),
    ("/drivers/{update_id}", "{driver}"),
    ("/edges/{id}", "{edge}"),
    ("/end-users/{id}", "{end_user}"),
    ("/enrollment-tokens/{id}", "{enrollment_token}"),
    ("/firmware/{release_id}", "fw-zq7"),
    ("/ingest/{id}", "900001"),
    ("/installed-apps/lookups/{id}", "{lookup}"),
    ("/key-requests/{id}", "{key_request}"),
    ("/removal-tools/{tool}", "mcafee"),
    ("/role-requests/{id}", "{role_request}"),
    ("/keys/{kid}", "{kid}"),
    ("/location-sites/{id}", "{location_site}"),
    ("/me/command-line/requests/{code}", "ZQ7ANTAB"),
    ("/me/command-line/sessions/{id}", "{cli_session}"),
    ("/me/factors/{id}", "{user_factor}"),
    ("/naming-rules/{id}", "{naming_rule}"),
    ("/oidc/client-keys/{kid}", "oidc-zq7"),
    ("/os-updates/{update_id}", "{os_update}"),
    ("/package-jobs/{package}", "{blob_sha}"),
    ("/pki/intermediates/{id}", "{intermediate}"),
    ("/pki/roots/{id}", "{root}"),
    ("/policies/{id}", "{policy}"),
    ("/policies/{id}/versions/{version}", "1"),
    ("/policy-templates/{id}", "windows-disable-telemetry"),
    ("/removal-requests/{id}", "{removal_request}"),
    ("/replacements/{id}", "{replacement}"),
    ("/roles/{key}", "custom:zq7tenanta"),
    ("/saml/sp-keys/{kid}", "saml-sp-zq7"),
    ("/scripts/runs/{run_id}", "{run}"),
    ("/scripts/{id}", "{script}"),
    ("/scripts/{id}/versions/{version}", "1"),
    ("/server-update/{id}", "{server_update}"),
    ("/services/{name}", "Spooler"),
    ("/settings/devices/{id}", "{device}"),
    ("/settings/groups/{id}", "{group}"),
    ("/settings/requests/{id}", "{setting_request}"),
    ("/signin-tokens/{id}", "{signin_token}"),
    ("/sites/{id}", "{site}"),
    ("/sso/apps/{id}", "{sso_app}"),
    ("/sso/apps/{id}/secrets/{secret}", "{sso_secret}"),
    ("/sso/keys/{key}", "sso-zq7"),
    ("/sso/sessions/{id}", "{sso_session}"),
    ("/staging-machines/{id}", "{staging}"),
    ("/staging-machines/{id}/keys/{kid}", "bundle-zq7"),
    (
        "/staging-machines/{id}/results/uploads/{upload}",
        "{upload}",
    ),
    (
        "/staging-machines/{id}/results/uploads/{upload}/parts/{n}",
        "0",
    ),
    ("/store-icons/packs/{set}", "color"),
    ("/store-icons/{set}", "color"),
    ("/store-icons/{set}/{kind}", "browser"),
    ("/store-requests/{id}", "{store_request}"),
    ("/update-approvals/{id}", "{update_approval}"),
    ("/usb/requests/{rid}", "{usb_request}"),
    ("/user-groups/{id}", "{user_group}"),
    ("/user-sync/apps/{id}", "zq7tenanta"),
    ("/users/{id}", "{user}"),
    ("/waiting-devices/{id}", "{waiting}"),
    ("/web-apps/{id}", "{web_app}"),
    // The device API.
    ("/device/v1/app-icons/{sha256}", "{script_sha}"),
    ("/device/v1/content/{sha256}", "{script_sha}"),
    ("/device/v1/enroll/signin-requests/{id}", "{signin_request}"),
    ("/device/v1/erase/{command_id}", "{erase_command}"),
    ("/device/v1/erase/{command_id}/{file}", "kernel"),
    ("/device/v1/factors/{id}", "{device_factor}"),
    ("/device/v1/recover/erase/{command_id}", "{erase_command}"),
    ("/device/v1/recover/erase/{command_id}/{file}", "kernel"),
    ("/device/v1/signin-requests/{id}", "{signin_request}"),
];

/// Where one operation needs another value than [`PATHS`] gives: (operation, parameter, value).
const PATHS_OF: &[(&str, &str, &str)] = &[
    // The parameter is an algorithm in these two, a key ID in the others.
    ("POST /sso/keys/{key}/next", "key", "ES256"),
    ("POST /sso/keys/{key}/emergency", "key", "ES256"),
    // Applying one looks its apps up in the feeds: the built-in one names real ones.
    ("POST /app-templates/{id}/apply", "id", "development-oss"),
    // Only a file that lives upstream can be asked for.
    ("POST /content/{sha256}/store", "sha256", "{upstream_sha}"),
];

/// Operations whose path names something every tenant has under the same name: a built-in
/// template, a feature, an algorithm, or a file name of the caller's own. Tenant B may use them;
/// that nothing of A is read or changed is checked all the same.
const SHARED: &[(&str, &str)] = &[
    ("GET /policy-templates/{id}", "built-in template"),
    (
        "GET /policy-templates/{id}/dependencies",
        "built-in template; the policies using it are the caller's",
    ),
    (
        "POST /policy-templates/{id}/refresh-dependents",
        "built-in template; the policies using it are the caller's",
    ),
    ("GET /compliance/frameworks/{framework}", "framework name"),
    ("GET /services/{name}/devices", "Windows service name"),
    ("GET /store-icons/packs/{set}", "built-in icons"),
    ("GET /store-icons/{set}/{kind}", "built-in icons"),
    ("POST /sso/keys/{key}/next", "algorithm name"),
    ("POST /sso/keys/{key}/emergency", "algorithm name"),
    (
        "PUT /admx/{file}",
        "a file name: each tenant has its own copy",
    ),
    (
        "PUT /removal-tools/{tool}",
        "a maker's tool from MyDM's own list: each tenant has its own copy",
    ),
    (
        "DELETE /blocked-addresses/{address}",
        "bans are for the whole installation, not a tenant's",
    ),
];

/// Operations a refusal of which proves nothing yet, with why. Keep it short: an entry means the
/// isolation of that operation rests on its code being read. They are still called as tenant B,
/// with the answer and A's rows checked.
const NOT_PROVEN: &[(&str, &str)] = &[
    (
        "POST /staging-machines/{id}/join",
        "the join token decides, and only its hash is stored",
    ),
    (
        "GET /device/v1/enroll/signin-requests/{id}",
        "the poll secret decides, before there is a device",
    ),
    (
        "PUT /device/v1/app-icons/{sha256}",
        "the hash is of the picture sent along; it names nothing of another tenant",
    ),
    (
        "POST /oidc/client-keys/{kid}/test",
        "asks the identity provider, which a test hasn't got; the key is looked up as to activate it",
    ),
];

/// Operations that are not called at all, with why.
const NOT_CALLED: &[(&str, &str)] = &[
    (
        "PUT /oidc",
        "contacts the identity provider named in the body",
    ),
    (
        "PUT /saml",
        "contacts the identity provider named in the body",
    ),
];

/// Operations without an ID in the path that take one in the body: B must be refused and A must
/// succeed with the very same request.
const BODY_IDS: &[&str] = &[
    "POST /api-tokens",
    "POST /app-updates/blocklist",
    "POST /approval-rules",
    "POST /boot/codes",
    "POST /boot/profiles",
    "POST /drivers/blocks",
    "POST /enrollment-tokens",
    "POST /installed-apps/lookups",
    "POST /sites",
    "POST /update-approvals",
    "POST /users",
    "POST /waiting-devices",
];

/// Lists that must show A its own objects, so that their absence for B means something.
const LISTS: &[&str] = &[
    "/api-tokens",
    "/app-feeds",
    "/app-lists",
    "/apps",
    "/audit",
    "/device-groups",
    "/devices",
    "/end-users",
    "/location-sites",
    "/policies",
    "/roles",
    "/scripts",
    "/signin-tokens",
    "/sites",
    "/staging-machines",
    "/users",
    "/waiting-devices",
    "/web-apps",
];

/// Body fields the generated request needs a better value for (merged over it), so that a handler
/// that checks its input first gets as far as looking the object up.
fn body_of(op: &str, ids: &BTreeMap<&'static str, String>) -> Value {
    let id = |k: &str| ids.get(k).cloned().unwrap_or_default();
    let factor = json!({"kind": "totp", "code": "000000"});
    let password = "Isolation test 1234";
    // Not the name the object made just before has.
    let new_name = if op.starts_with("PUT") {
        "probe-2"
    } else {
        "probe"
    };
    match op {
        "POST /app-lists/{id}/decisions" => json!({"keys": ["x"], "state": "ignored"}),
        "POST /app-lists/{id}/entries" => {
            json!({"name": "probe", "match": {"kind": "hash", "sha256": "d".repeat(64)}})
        }
        "PATCH /app-lists/{id}/entries/{eid}" => json!({"name": "probe"}),
        "POST /app-lists/{id}/entries/{eid}/link" => {
            json!({"match": {"kind": "hash", "sha256": "e".repeat(64)}})
        }
        "POST /app-lists/{id}/files" => json!({"files": [], "state": "approved"}),
        "POST /app-lists/{id}/learnt/{vid}" => json!({"state": "refused"}),
        "PATCH /app-lists/{id}" => json!({"description": "probe"}),
        "POST /app-updates/sources/{id}/add-to-policy" => json!({"mode": "install"}),
        "POST /app-updates/sources/{id}/rollout" => json!({"group_ids": [id("group")]}),
        "PUT /app-updates/sources/{id}/rules/{group_id}" => json!({"rollout": "manual"}),
        "PATCH /app-feeds/{id}" => json!({"poll_minutes": 60}),
        "PUT /app-templates/{id}" => json!({"app_template_format": 1, "name": new_name,
            "category": "development", "licensing": "other", "description": "probe",
            "apps": [{"key": "probe", "name": "Probe", "homepage": "https://example.org/",
                "licence": "MIT", "licence_kind": "open_source", "group": "Probe",
                "windows": {"winget": "Probe.Probe"}}]}),
        "PATCH /apps/{id}" => json!({"description": "probe"}),
        "POST /approval-rules" | "PUT /approval-rules/{id}" => {
            json!({"name": new_name, "action": "install", "route": "auto", "delay_days": 1,
                   "enabled": true, "deadline_days": 7,
                   "priority": 100, "group_id": id("group")})
        }
        "POST /boot/pairings/{id}/approve" | "POST /boot/pairings/{id}/reject" => {
            json!({"number": "42", "profile_id": id("boot_profile")})
        }
        "POST /boot/profiles" | "PUT /boot/profiles/{id}" => {
            json!({"name": new_name, "settings": {}})
        }
        "PUT /device-groups/{id}/compliance-actions" => {
            json!({"enabled": false, "steps": [{"after_hours": 1, "action": "quarantine"}]})
        }
        "PUT /device-groups/{id}/policies" => json!({"assignments": []}),
        "PATCH /devices/{id}" => json!({"asset_tag": "PROBE-1"}),
        "POST /devices/{id}/admin-access" => json!({"account": "probe", "minutes": 60}),
        "POST /devices/{id}/commands" => json!({"type": "lock"}),
        "POST /devices/{id}/ransomware/actions" => json!({"action": "reconnect"}),
        "POST /devices/{id}/ransomware/incidents/{incident_id}/resolve" => {
            json!({"resolution": "test"})
        }
        "POST /devices/{id}/run-command" | "POST /device-groups/{id}/run-command" => {
            json!({"body": "id", "interpreter": "sh"})
        }
        "POST /devices/{id}/signin-factors/reset" => {
            json!({"holder_id": id("device_holder"), "second_factor": factor})
        }
        "POST /devices/{id}/credentials/{account}/view"
        | "POST /end-users/{id}/signin-factors/reset" => json!({"second_factor": factor}),
        "POST /credential-requests/{rid}/approve"
        | "POST /devices/{id}/password-resets/{rid}/approve" => json!({"second_factor": factor}),
        "POST /devices/{id}/unlock-codes" => {
            json!({"action": "reset_passcode", "challenge": "12345678"})
        }
        "POST /devices/{id}/user-sync/links" => json!({"os_account": "zq7user"}),
        "POST /drivers/{update_id}/approve" => json!({"action": "install"}),
        "POST /end-users/{id}/password" => json!({"generate": true}),
        "PATCH /location-sites/{id}" => json!({"name": "probe", "lat": 1.0, "lon": 1.0}),
        "PATCH /policies/{id}" => json!({"description": "probe"}),
        "PATCH /roles/{key}" | "PATCH /scripts/{id}" => json!({"description": "probe"}),
        "POST /scripts/{id}/run" => json!({"device_id": id("device"), "group_id": null}),
        "POST /scripts/{id}/versions" => json!({"body": "id\n", "interpreter": "sh"}),
        "POST /server-update/{id}/report" => json!({"status": "started"}),
        "PATCH /settings/groups/{id}" => json!({"values": {"probe": 1}}),
        "POST /sites/{id}/edges" => json!({"url": "https://edge.example.org:8081"}),
        "POST /staging-machines/{id}/results/uploads" => json!({"size": 10}),
        "PATCH /users/{id}" => json!({"display": "probe"}),
        "PATCH /web-apps/{id}" => json!({"name": "probe"}),
        // References in the body of a new object (BODY_IDS).
        "POST /api-tokens" => json!({"role": "read_only", "ttl_days": 1}),
        "POST /drivers/blocks" => {
            json!({"all_drivers": true, "package": null, "group_id": id("group")})
        }
        "POST /update-approvals" => {
            json!({"item_kind": "os_update", "item_id": id("os_update"), "action": "install",
                   "route": "auto"})
        }
        "POST /users" => json!({"username": "probe", "role": "read_only", "password": password}),
        "POST /waiting-devices" => json!({"platform": "linux"}),
        // The device API.
        "DELETE /device/v1/factors/{id}" => json!({"account": "zq7user"}),
        "POST /device/v1/factors/{id}/confirm" => {
            json!({"account": "zq7user", "code": "000000"})
        }
        "POST /device/v1/acks" | "POST /device/v1/recover/acks" => {
            json!({"results": [{"command_id": id("command"), "status": "done"}]})
        }
        // The device makes these IDs itself, so they are its own here too.
        "POST /device/v1/app-control/events" => {
            let (at, program) = ("2026-12-25T00:00:00Z", json!({"path": "/tmp/probe"}));
            json!({"events": [{"id": Uuid::now_v7(), "at": at, "kind": "blocked", "mode": "enforce",
                               "program": program, "reason": {"kind": "not_listed"}}],
                   "requests": [{"id": Uuid::now_v7(), "at": at, "program": program,
                                 "minutes": 60}]})
        }
        "POST /device/v1/script-runs" => json!({"runs": [run_report(ids)]}),
        _ => json!({}),
    }
}

/// A device's report on tenant A's script run (contract §32).
fn run_report(ids: &BTreeMap<&'static str, String>) -> Value {
    let id = |k: &str| ids.get(k).cloned().unwrap_or_default();
    json!({"run_id": id("queued_run"), "script_id": id("script"), "script_version": 1,
           "sha256": id("script_sha"), "trigger": "manual", "state": "succeeded",
           "queued_at": "2026-12-25T00:00:00Z", "started_at": "2026-12-25T00:00:01Z",
           "finished_at": "2026-12-25T00:00:02Z", "exit_code": 0})
}

/// The state of A's objects an operation needs before each tenant calls it, where an earlier call changed it or
/// where a handler answers alike for "unknown" and "in the wrong state".
fn prime(op: &str) -> &'static [&'static str] {
    match op {
        "POST /agent-updates/releases/{version}/promote"
        | "POST /agent-updates/releases/{version}/rollout-now" => &[
            "UPDATE signed_agent_releases SET halted_at = NULL, halted_by = NULL WHERE tenant_id = '{t}'",
            "DELETE FROM agent_release_rollouts WHERE tenant_id = '{t}'",
            "INSERT INTO agent_release_rollouts (tenant_id, version, phase, phase_started_at) VALUES ('{t}', '99.1.2', 'awaiting_promotion', now())",
        ],
        "POST /deployments/{kind}/{item}/promote"
        | "POST /deployments/{kind}/{item}/rollout-now" => &[
            "DELETE FROM deployment_rollouts WHERE tenant_id = '{t}'",
            "INSERT INTO deployment_rollouts (tenant_id, kind, item_id, phase, phase_started_at) VALUES ('{t}', 'os_update', '{os_update}', 'awaiting_promotion', now())",
        ],
        "POST /devices/{id}/credentials/{account}/checkin" => &[
            "UPDATE device_credentials SET checked_out_by = 'admin:bootstrap-token', checked_out_at = now(), checked_out_until = now() + interval '1 hour' WHERE tenant_id = '{t}'",
        ],
        "DELETE /devices/{id}/reinstall" => &[
            "UPDATE boot_hosts SET device_id = '{device}', reinstall_profile_id = '{boot_profile}', reinstall_until = now() + interval '1 hour', reinstall_by = 'test' WHERE id = '{boot_host}'",
        ],
        "DELETE /policies/{id}/draft" => &[
            "INSERT INTO policy_drafts (tenant_id, policy_id, body, etag, created_by, updated_by) VALUES ('{t}', '{policy}', '{\"settings\": []}', 'x', 'test', 'test') ON CONFLICT DO NOTHING",
        ],
        "POST /policies/{id}/draft/publish" => &[
            "INSERT INTO policy_drafts (tenant_id, policy_id, body, etag, created_by, updated_by) VALUES ('{t}', '{policy}', '{\"settings\": []}', 'x', 'test', 'test') ON CONFLICT DO NOTHING",
        ],
        "POST /saml/sp-keys/{kid}/activate" => &[
            "UPDATE secret_keys SET status = 'next' WHERE tenant_id = '{t}' AND kid = 'saml-sp-zq7'",
        ],
        "POST /oidc/client-keys/{kid}/activate" | "POST /oidc/client-keys/{kid}/retire" => &[
            "UPDATE secret_keys SET status = 'next', wrapped_key = 'x' WHERE tenant_id = '{t}' AND kid = 'oidc-zq7'",
        ],
        "DELETE /sso/sessions/{id}" => &[
            "UPDATE sso_sessions SET ended_at = NULL, ended_reason = NULL WHERE id = '{sso_session}'",
        ],
        "DELETE /apps/{id}/waiting-policies/{policy_id}" => &[
            "INSERT INTO app_policy_adds (tenant_id, source_id, policy_id, mode, requested_by) VALUES ('{t}', '{source}', '{policy}', 'install', 'test') ON CONFLICT (tenant_id, source_id, policy_id) DO UPDATE SET status = 'waiting', done_at = NULL",
        ],
        "DELETE /apps/{id}/approve" => &[
            "INSERT INTO app_list_entries (list_id, id, name, action, rule, created_by) VALUES ('{list}', 'zq7-approved', '{m}', 'allow', '{\"kind\": \"origin\", \"app_id\": \"{app}\"}', 'test') ON CONFLICT DO NOTHING",
        ],
        "DELETE /apps/{id}/block" => &[
            "DELETE FROM app_list_entries WHERE list_id = '{block_list}'",
            "INSERT INTO app_list_entries (list_id, id, name, action, rule, app_source_id, created_by) VALUES ('{block_list}', 'zq7-block', '{m}', 'block', '{\"kind\": \"hash\", \"sha256\": \"{package_sha}\"}', '{source}', 'test')",
        ],
        "POST /saml/sp-keys/{kid}/retire" => &[
            "UPDATE secret_keys SET status = 'retiring' WHERE tenant_id = '{t}' AND kid = 'saml-sp-zq7'",
        ],
        "POST /server-update/{id}/cancel" | "POST /server-update/{id}/report" => &[
            "UPDATE server_update_requests SET status = 'approved' WHERE id = '{server_update}'",
        ],
        "POST /sso/keys/{key}/retire" => &[
            "UPDATE secret_keys SET status = 'next' WHERE tenant_id = '{t}' AND kid = 'sso-zq7'",
        ],
        "POST /staging-machines/{id}/join-token" => &[
            "UPDATE staging_machines SET status = 'pending' WHERE id = '{staging}'",
        ],
        "POST /staging-machines/{id}/results"
        | "POST /staging-machines/{id}/results/uploads"
        | "DELETE /staging-machines/{id}/keys/{kid}" => &[
            "UPDATE staging_machines SET status = 'active' WHERE id = '{staging}'",
        ],
        "DELETE /staging-machines/{id}/results/uploads/{upload}" => &[
            "INSERT INTO staging_uploads (id, tenant_id, staging_id, size, part_size, parts, created_by, expires_at) VALUES ('{upload}', '{t}', '{staging}', 5, 1048576, 1, 'test', now() + interval '1 day') ON CONFLICT DO NOTHING",
        ],
        _ => &[],
    }
}

/// Tenant A's objects that need no request to be made. `{t}` is the tenant, `{m}` the marker, any
/// other `{name}` an ID of [`SQL_IDS`] or of an object made through the API before.
const ROWS: &[&str] = &[
    "INSERT INTO end_users (id, tenant_id, username, display_name, created_by) VALUES ('{end_user}', '{t}', '{m}', '{m}', 'test')",
    "INSERT INTO admin_users (id, tenant_id, username, display, password_hash, role, created_by) VALUES ('{user}', '{t}', '{m}-user', '{m}', 'x', 'read_only', 'test')",
    "INSERT INTO admin_sessions (id, tenant_id, token_hash, subject, display, role, expires_at) VALUES ('{cli_session}', '{t}', '{m}-cli', 'local:{owner}', '{m}', 'owner', now() + interval '1 day')",
    "INSERT INTO cli_sign_ins (id, tenant_id, code, verifier_hash, hostname, expires_at) VALUES ('{cli_request}', '{t}', 'ZQ7ANTAB', 'x', '{m}', now() + interval '1 day')",
    "INSERT INTO cli_sign_ins (id, tenant_id, code, verifier_hash, status, hostname, expires_at, session_id) VALUES (gen_random_uuid(), '{t}', 'ZQ7ANTAC', 'x', 'collected', '{m}', now(), '{cli_session}')",
    "INSERT INTO key_requests (id, tenant_id, operation, target, body, digest, state, summary, requested_by, expires_at) VALUES ('{key_request}', '{t}', 'activate_key', '{m}', '{}', 'x', '{}', '[]', 'someone', now() + interval '1 day')",
    "INSERT INTO role_requests (id, tenant_id, operation, target, body, digest, state, summary, requested_by, expires_at) VALUES ('{role_request}', '{t}', 'delete_role', '{m}', '{}', 'x', '{}', '[]', 'someone', now() + interval '1 day')",
    "INSERT INTO own_app_templates (tenant_id, id, name, body, created_by, updated_by) VALUES ('{t}', 'own-zq7', '{m}', '{\"app_template_format\": 1, \"id\": \"own-zq7\", \"name\": \"{m}\", \"category\": \"development\", \"licensing\": \"other\", \"description\": \"{m}\", \"apps\": [{\"key\": \"probe\", \"name\": \"{m}\", \"homepage\": \"https://example.org/\", \"licence\": \"MIT\", \"licence_kind\": \"open_source\", \"group\": \"Probe\", \"windows\": {\"winget\": \"Probe.Probe\"}}]}', 'test', 'test')",
    "INSERT INTO device_groups (id, tenant_id, name, kind) VALUES ('{user_group}', '{t}', '{m} people', 'user')",
    "INSERT INTO user_group_members (tenant_id, group_id, end_user_id, added_by) VALUES ('{t}', '{user_group}', '{end_user}', 'test')",
    "INSERT INTO break_glass_uses (id, tenant_id, user_id, username, session_id, session_expires_at) VALUES ('{break_glass_use}', '{t}', '{user}', '{m}', '{nobody}', now() + interval '1 hour')",
    "INSERT INTO custom_roles (id, tenant_id, key, name, permissions, created_by, updated_by) VALUES ('{role}', '{t}', 'custom:zq7tenanta', '{m}', '{device.view}', 'test', 'test')",
    "INSERT INTO custom_role_versions (role_id, tenant_id, version, action, name, description, permissions, changed_by) VALUES ('{role}', '{t}', 1, 'create', '{m}', '{m}', '{device.view}', 'test')",
    // Apps and feeds.
    "INSERT INTO apps (id, tenant_id, platform, identifier, name, created_by) VALUES ('{app}', '{t}', 'windows', '{m}.app', '{m} app', 'test')",
    "INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) VALUES ('{feed}', '{t}', '{m} feed', 'nuget_v2', 'https://feed.example.org/', 'test')",
    "INSERT INTO app_sources (id, tenant_id, feed_id, package_id, app_id, created_by) VALUES ('{source}', '{t}', '{feed}', '{m}', '{app}', 'test')",
    "INSERT INTO app_upstream_versions (tenant_id, source_id, version, status) VALUES ('{t}', '{source}', '1.2.3', 'ready')",
    "INSERT INTO package_scans (id, tenant_id, source_id, version, scanned_hash, scanner, verdict) VALUES (gen_random_uuid(), '{t}', '{source}', '1.2.3', '{m}', 'clamav', 'clean')",
    "INSERT INTO app_update_rules (tenant_id, source_id, group_id, updated_by) VALUES ('{t}', '{source}', '{group}', 'test')",
    "INSERT INTO app_template_items (tenant_id, group_id, source_id, policy_id, template_id, app_key, created_by) VALUES ('{t}', '{group}', '{source}', '{policy}', 'development-oss', '{m}', 'test')",
    "INSERT INTO package_blocklist (id, tenant_id, pattern, created_by) VALUES ('{blocked_package}', '{t}', '{m}-blocked', 'test')",
    "INSERT INTO feed_lookups (id, tenant_id, query, requested_by) VALUES ('{lookup}', '{t}', '{m}', 'admin:bootstrap-token')",
    "INSERT INTO app_list_learnt (id, tenant_id, list_id, app_id, version) VALUES ('{learnt}', '{t}', '{list}', '{app}', '1.2.3')",
    "INSERT INTO app_control_requests (id, tenant_id, device_id, requested_at, expires_at, identity_key, program, minutes) VALUES ('{app_request}', '{t}', '{device}', now(), now() + interval '1 day', '{m}', '{\"path\": \"/tmp/zq7tenanta\"}', 60)",
    "INSERT INTO store_requests (id, tenant_id, device_id, feed_id, package_id, name) VALUES ('{store_request}', '{t}', '{device}', '{feed}', '{m}-wanted', '{m}')",
    "INSERT INTO web_apps (id, tenant_id, name, start_url, scope, created_by) VALUES ('{web_app}', '{t}', '{m}', 'https://app.example.org/', 'https://app.example.org/', 'test')",
    "INSERT INTO content_blobs (tenant_id, sha256, size, media_type, filename, created_by, location, upstream_kind, upstream_url) VALUES ('{t}', '{upstream_sha}', 5, 'application/octet-stream', '{m}.exe', 'test', 'upstream', 'feed', 'https://feed.example.org/x')",
    "INSERT INTO app_downloads (id, tenant_id, url, requested_by) VALUES ('{app_download}', '{t}', 'https://apps.example.org/{m}.msi', 'test')",
    "INSERT INTO package_jobs (tenant_id, package) VALUES ('{t}', '{blob_sha}') ON CONFLICT DO NOTHING",
    // Updates.
    "INSERT INTO firmware_releases (tenant_id, release_id, component_id, name, guids, version, version_format, cab_digest, size) VALUES ('{t}', 'fw-zq7', '{m}', '{m}', '{00000000-0000-4000-8000-000000000001}', '1.2.3', 'triplet', '{package_sha}', 5)",
    "INSERT INTO os_updates (tenant_id, update_id, revision_number, revision_id, title, catalog_sha256) VALUES ('{t}', '{os_update}', 1, 1, '{m}', '{package_sha}')",
    "INSERT INTO update_approvals (id, tenant_id, item_kind, item_id, action, approved_by) VALUES ('{update_approval}', '{t}', 'os_update', '{os_update}', 'install', 'test')",
    "INSERT INTO approval_rules (id, tenant_id, name, created_by, updated_by) VALUES ('{approval_rule}', '{t}', '{m}', 'test', 'test')",
    "INSERT INTO driver_updates (tenant_id, update_id, title, found_for) VALUES ('{t}', '{driver}', '{m}', 'PCI\\VEN_8086')",
    "INSERT INTO driver_blocks (id, tenant_id, driver_class, created_by) VALUES ('{driver_block}', '{t}', '{m}', 'test')",
    "INSERT INTO driver_package_links (id, tenant_id, platform, feed_id, package_id, hardware_id, style, created_by) VALUES ('{driver_link}', '{t}', 'linux', '{feed}', '{m}', 'pci:v00008086d*', 'deb', 'test')",
    "INSERT INTO agent_source_packages (tenant_id, sha256, version, flavour, size, url) VALUES ('{t}', '{package_sha}', '99.1.2', 'deb-x86_64', 5, 'https://agents.example.org/x.deb')",
    "INSERT INTO signed_agent_releases (id, tenant_id, version, kid, envelope, payload_sha256, expires_at, created_by) VALUES ('{release}', '{t}', '99.1.2', 'release-1', '{}', '{package_sha}', now() + interval '1 day', 'test')",
    "INSERT INTO server_update_requests (id, tenant_id, version, image, digest, from_version, created_by, status) VALUES ('{server_update}', '{t}', '99.1.2', '{m}', 'sha256:x', '1.0.0', 'test', 'approved')",
    // Devices.
    "INSERT INTO device_commands (id, tenant_id, device_id, type, envelope, kid, issued_at, expires_at, created_by) VALUES ('{command}', '{t}', '{device}', 'lock', '{}', 'k', now(), now() + interval '1 day', 'test')",
    "INSERT INTO admin_access_requests (id, tenant_id, device_id, account_name, minutes, first_minutes, requested_at, request_expires_at, status, requested_by) VALUES ('{admin_request}', '{t}', '{device}', '{m}', 60, 60, now(), now() + interval '1 day', 'pending', 'user')",
    "INSERT INTO device_credentials (tenant_id, device_id, account, current_counter, state) VALUES ('{t}', '{device}', 'zq7admin', 1, 'ok')",
    "INSERT INTO credential_versions (id, tenant_id, device_id, account, counter, epoch, vault_kid, sealed, status, reason) VALUES ('{credential_version}', '{t}', '{device}', 'zq7admin', 1, 'e', 'vault-1', '{}', 'applied', 'first')",
    "INSERT INTO credential_requests (id, tenant_id, device_id, account, reason, requested_by, expires_at) VALUES ('{credential_request}', '{t}', '{device}', 'zq7admin', '{m}', 'someone', now() + interval '1 day')",
    "INSERT INTO password_resets (id, tenant_id, device_id, account, reason, status, requested_by) VALUES ('{password_reset}', '{t}', '{device}', '{m}', '{m}', 'awaiting_approval', 'someone')",
    "INSERT INTO ransomware_incidents (id, tenant_id, device_id, at, verdict, action, data) VALUES ('{incident}', '{t}', '{device}', now(), 'ransomware', 'reported', '{\"id\": \"{incident}\", \"at\": \"2026-12-25T00:00:00Z\", \"verdict\": \"ransomware\", \"program\": {\"path\": \"/tmp/zq7tenanta\"}}')",
    "INSERT INTO usb_requests (id, tenant_id, device_id, requested_at, expires_at, usb_id, serial, usb_device, minutes) VALUES ('{usb_request}', '{t}', '{device}', now(), now() + interval '1 day', '1234:5678', '{m}', '{\"vendor_id\": \"1234\", \"product_id\": \"5678\", \"serial\": \"{m}\"}', 60)",
    "INSERT INTO unenroll_requests (id, tenant_id, device_id, reason) VALUES ('{removal_request}', '{t}', '{device}', '{m}')",
    "INSERT INTO device_replacements (id, tenant_id, old_device_id, method, serial, platform, retire_old, status, requested_by, expires_at) VALUES ('{replacement}', '{t}', '{device}', 'serial', '{m}', 'linux', 'retire', 'waiting_approval', 'someone', now() + interval '1 day')",
    "INSERT INTO device_network_reports (tenant_id, device_id, started_at, trigger, report) VALUES ('{t}', '{device}', now(), '{m}', '{\"started_at\": 0, \"trigger\": \"person\", \"checks\": []}')",
    "INSERT INTO ingest_queue (id, tenant_id, device_id, kind, payload, failed_at, error) OVERRIDING SYSTEM VALUE VALUES (900001, '{t}', '{device}', 'report', '{}', now(), '{m}')",
    "INSERT INTO compliance_action_plans (tenant_id, device_group_id, steps, updated_by) VALUES ('{t}', '{group}', '[]', 'test')",
    "INSERT INTO naming_rules (id, tenant_id, template, updated_by) VALUES ('{naming_rule}', '{t}', '{m}', 'test')",
    "INSERT INTO waiting_devices (id, tenant_id, name, platform, created_by) VALUES ('{waiting}', '{t}', '{m}', 'linux', 'test')",
    "INSERT INTO script_runs (run_id, tenant_id, device_id, script_id, script_version, sha256, trigger, state) VALUES ('{run}', '{t}', '{device}', '{script}', 1, '{script_sha}', 'manual', 'pending_approval')",
    "INSERT INTO script_runs (run_id, tenant_id, device_id, script_id, script_version, sha256, trigger, state) VALUES ('{queued_run}', '{t}', '{device}', '{script}', 1, '{script_sha}', 'manual', 'queued')",
    // Settings sync and sign-in.
    "INSERT INTO user_sync_links (tenant_id, device_id, os_account, end_user_id, linked_by) VALUES ('{t}', '{device}', 'zq7user', '{end_user}', 'test')",
    "INSERT INTO signin_factor_holders (id, tenant_id, end_user_id) VALUES ('{user_holder}', '{t}', '{end_user}')",
    "INSERT INTO signin_factor_holders (id, tenant_id, device_id, account) VALUES ('{device_holder}', '{t}', '{device}', 'zq7user')",
    "INSERT INTO signin_factor_bindings (tenant_id, holder_id, device_id, account) VALUES ('{t}', '{device_holder}', '{device}', 'zq7user')",
    "INSERT INTO signin_factors (id, tenant_id, holder_id, kind, label, status, credential_id, public_key, registered_device_id, expires_at) VALUES ('{device_factor}', '{t}', '{device_holder}', 'security_key', '{m}', 'pending', 'zq7', 'zq7', '{device}', now() + interval '1 day')",
    "INSERT INTO signin_requests (id, tenant_id, code, purpose, device_id, platform, poll_hash, expires_at) VALUES ('{signin_request}', '{t}', '{m}', 'bind_user', '{device}', 'linux', 'x', now() + interval '1 day')",
    "INSERT INTO signin_tokens (id, tenant_id, serial, kind, imported_by) VALUES ('{signin_token}', '{t}', '{m}', 'totp', 'test')",
    "INSERT INTO sso_apps (id, tenant_id, name, client_id, client_type, auth_method, created_by) VALUES ('{sso_app}', '{t}', '{m}', '{m}', 'confidential', 'client_secret_basic', 'test')",
    "INSERT INTO sso_app_secrets (id, tenant_id, app_id, hash) VALUES ('{sso_secret}', '{t}', '{sso_app}', 'x')",
    "INSERT INTO sso_sessions (id, tenant_id, end_user_id, cookie_hash, amr, auth_time, expires_at) VALUES ('{sso_session}', '{t}', '{end_user}', '{m}', '{pwd}', now(), now() + interval '1 day')",
    "INSERT INTO secret_keys (id, tenant_id, kid, purpose, algorithm, status) VALUES ('{saml_key}', '{t}', 'saml-sp-zq7', 'saml_sp', 'rsa', 'next')",
    "INSERT INTO identity_providers (tenant_id, issuer, client_id, redirect_uri, groups_claim, role_mappings, updated_by) VALUES ('{t}', 'http://127.0.0.1:9', '{m}', 'https://mdm.example.org/api/v1/auth/oidc/callback', 'groups', '[]', 'test')",
    "INSERT INTO secret_keys (id, tenant_id, kid, purpose, algorithm, status, wrapped_key) VALUES ('{oidc_key}', '{t}', 'oidc-zq7', 'oidc_client', 'rsa-2048', 'next', 'x')",
    "INSERT INTO secret_keys (id, tenant_id, kid, purpose, algorithm, status) VALUES ('{sso_key}', '{t}', 'sso-zq7', 'sso_oidc', 'ES256', 'next')",
    "INSERT INTO removal_tools (tenant_id, tool, status, error, requested_by) VALUES ('{t}', 'mcafee', 'failed', '{m}', 'test')",
    // Sites, edges, staging.
    "INSERT INTO sites (id, tenant_id, name) VALUES ('{site}', '{t}', '{m}')",
    "INSERT INTO edges (id, tenant_id, site_id, name, url, created_by) VALUES ('{edge}', '{t}', '{site}', '{m}', 'https://edge.example.org', 'test')",
    "INSERT INTO location_sites (id, tenant_id, name) VALUES ('{location_site}', '{t}', '{m}')",
    "INSERT INTO staging_machines (id, tenant_id, name, status, created_by) VALUES ('{staging}', '{t}', '{m}', 'active', 'test')",
    "INSERT INTO staging_keys (tenant_id, staging_id, kid, public_key, status) VALUES ('{t}', '{staging}', 'bundle-zq7', 'x', 'active')",
    "INSERT INTO staging_uploads (id, tenant_id, staging_id, size, part_size, parts, filename, created_by, expires_at) VALUES ('{upload}', '{t}', '{staging}', 5, 1048576, 1, '{m}', 'test', now() + interval '1 day')",
    "INSERT INTO staging_bundles (tenant_id, staging_id, kind, number, created, manifest_sha256, kid, by_actor) VALUES ('{t}', '{staging}', 'results', 1, now(), '{package_sha}', '{m}', 'test')",
    // Network boot.
    "INSERT INTO boot_images (id, tenant_id, name, os_family, sha256, size, created_by) VALUES ('{boot_image}', '{t}', '{m}', 'ubuntu', '{package_sha}', 5, 'test')",
    "INSERT INTO boot_profiles (id, tenant_id, name, image_id, created_by) VALUES ('{boot_profile}', '{t}', '{m}', '{boot_image}', 'test')",
    "INSERT INTO boot_hosts (id, tenant_id, serial, hostname) VALUES ('{boot_host}', '{t}', '{m}', '{m}')",
    "INSERT INTO boot_codes (id, tenant_id, code_hash, description, profile_id, max_uses, expires_at, created_by) VALUES ('{boot_code}', '{t}', '{m}', '{m}', '{boot_profile}', 1, now() + interval '1 day', 'test')",
    "INSERT INTO boot_pairings (id, tenant_id, host_id, key_hash, number, kind, client_ip, expires_at) VALUES ('{boot_pairing}', '{t}', '{boot_host}', '{m}', '42', 'new', '192.0.2.7', now() + interval '1 day')",
    "INSERT INTO boot_sessions (id, tenant_id, host_id, profile_id, image_id, image_sha256, kind, started_via, key_hash, client_ip, expires_at) VALUES ('{boot_session}', '{t}', '{boot_host}', '{boot_profile}', '{boot_image}', '{package_sha}', 'install', 'pairing', '{m}', '192.0.2.7', now() + interval '1 day')",
    // An erase that reinstalls Linux from an installer of A's (docs/contracts/v1.md §53.3): the
    // device fetches its kernel and initrd by the command's ID.
    "INSERT INTO boot_images (id, tenant_id, name, os_family, sha256, size, created_by) VALUES ('{erase_image}', '{t}', '{m}-erase', 'ubuntu', '{iso_sha}', 5, 'test')",
    "INSERT INTO boot_profiles (id, tenant_id, name, image_id, created_by) VALUES ('{erase_profile}', '{t}', '{m}-erase', '{erase_image}', 'test')",
    "INSERT INTO device_commands (id, tenant_id, device_id, type, params, envelope, kid, issued_at, expires_at, created_by) VALUES ('{erase_command}', '{t}', '{device}', 'wipe', '{\"reinstall\": {\"profile_id\": \"{erase_profile}\", \"kernel\": {\"sha256\": \"{package_sha}\", \"size\": 6}, \"initrd\": {\"sha256\": \"{package_sha}\", \"size\": 6}, \"cmdline\": \"mydm.key=x\"}}', '{}', 'k', now(), now() + interval '1 day', 'test')",
    // Settings waiting for a second admin.
    "INSERT INTO setting_change_requests (id, tenant_id, changes, versions, summary, reason, requested_by, expires_at) VALUES ('{setting_request}', '{t}', '{}', '{}', '[]', '{m}', 'someone', now() + interval '1 day')",
];

/// IDs made up here and used in [`ROWS`].
const SQL_IDS: &[&str] = &[
    "admin_request",
    "app",
    "app_download",
    "app_request",
    "approval_rule",
    "blocked_package",
    "boot_code",
    "boot_host",
    "boot_image",
    "boot_pairing",
    "boot_profile",
    "boot_session",
    "break_glass_use",
    "cli_request",
    "cli_session",
    "command",
    "credential_request",
    "credential_version",
    "device_factor",
    "device_holder",
    "driver",
    "driver_block",
    "driver_link",
    "edge",
    "erase_command",
    "erase_image",
    "erase_profile",
    "end_user",
    "feed",
    "incident",
    "key_request",
    "role_request",
    "learnt",
    "location_site",
    "lookup",
    "naming_rule",
    "nobody",
    "oidc_key",
    "os_update",
    "password_reset",
    "queued_run",
    "release",
    "removal_request",
    "replacement",
    "role",
    "run",
    "saml_key",
    "server_update",
    "setting_request",
    "signin_request",
    "signin_token",
    "site",
    "source",
    "sso_app",
    "sso_key",
    "sso_secret",
    "sso_session",
    "staging",
    "store_request",
    "update_approval",
    "upload",
    "usb_request",
    "user",
    "user_group",
    "user_holder",
    "waiting",
    "web_app",
];

/// Which entry of the ID book a UUID field or query parameter means, by its name.
fn id_for(name: &str) -> &'static str {
    match name {
        "app_id" | "with_app" | "apps" => "app",
        "app_source_id" | "source_id" => "source",
        "device_group_id" | "device_group_ids" | "group_id" | "group_ids" | "allowed_groups"
        | "train_group" => "group",
        "add_to_list" | "list_id" => "list",
        "feed_id" | "feeds_off" | "apt" | "chocolatey" | "dnf" | "winget" => "feed",
        "policy_id" | "policies" => "policy",
        "profile_id" | "profiles" => "boot_profile",
        "image_id" => "boot_image",
        "host_ids" => "boot_host",
        "end_user_id" | "primary_user_id" | "user_ids" => "end_user",
        "holder_id" => "user_holder",
        "factor_id" => "user_factor",
        "request_id" => "credential_request",
        "rule_id" => "naming_rule",
        "script_id" => "script",
        "job_id" => "run",
        "command_id" => "command",
        _ => "device",
    }
}

// ---- The operations ----

struct Op {
    /// `METHOD /path`, the path without `/api/v1`.
    name: String,
    method: String,
    path: String,
    /// `public`, `none (refused)`, `session` or the permission; empty for the device API.
    permission: String,
    query: Vec<(String, Value, bool)>,
    /// Content type and schema.
    body: Option<(String, Value)>,
}

struct Spec {
    ops: Vec<Op>,
    schemas: Value,
}

fn spec(text: &str) -> Spec {
    let mut doc: Value = serde_json::from_str(text).unwrap();
    let mut ops = vec![];
    for (path, methods) in doc["paths"].as_object().unwrap() {
        for (method, o) in methods.as_object().unwrap() {
            if !["get", "post", "put", "patch", "delete"].contains(&method.as_str()) {
                continue;
            }
            let method = method.to_uppercase();
            let short = path.strip_prefix("/api/v1").unwrap_or(path);
            let query = o["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|p| p["in"] == "query")
                .map(|p| {
                    (
                        p["name"].as_str().unwrap_or_default().to_string(),
                        p["schema"].clone(),
                        p["required"].as_bool().unwrap_or(false),
                    )
                })
                .collect();
            let body = o["requestBody"]["content"]
                .as_object()
                .and_then(|c| c.iter().next())
                .map(|(kind, c)| (kind.clone(), c["schema"].clone()));
            ops.push(Op {
                name: format!("{method} {short}"),
                method,
                path: path.clone(),
                permission: o["x-mydm-permission"].as_str().unwrap_or("").to_string(),
                query,
                body,
            });
        }
    }
    assert!(ops.len() > 50, "the OpenAPI document looks empty");
    Spec {
        ops,
        schemas: doc["components"]["schemas"].take(),
    }
}

impl Spec {
    fn resolve<'a>(&'a self, s: &'a Value) -> &'a Value {
        let mut s = s;
        for _ in 0..10 {
            let Some(r) = s["$ref"].as_str() else { break };
            s = &self.schemas[r.rsplit('/').next().unwrap_or_default()];
        }
        s
    }

    /// Whether a value of this schema can hold an ID.
    fn holds_id(&self, s: &Value, depth: u8) -> bool {
        if depth == 0 {
            return false;
        }
        let s = self.resolve(s);
        s["format"] == "uuid"
            || self.holds_id_in(&s["items"], depth)
            || ["allOf", "anyOf", "oneOf"].iter().any(|k| {
                s[*k]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| self.holds_id_in(x, depth)))
            })
            || s["properties"]
                .as_object()
                .is_some_and(|p| p.values().any(|x| self.holds_id_in(x, depth)))
    }

    fn holds_id_in(&self, s: &Value, depth: u8) -> bool {
        !s.is_null() && self.holds_id(s, depth - 1)
    }

    /// A value the schema accepts: the required fields, IDs of tenant A's objects, and with
    /// `all_ids` also every optional field that can hold an ID.
    fn value(
        &self,
        s: &Value,
        name: &str,
        ids: &BTreeMap<&'static str, String>,
        all_ids: bool,
        depth: u8,
    ) -> Value {
        if depth == 0 {
            return Value::Null;
        }
        let s = self.resolve(s);
        let next = |x: &Value, n: &str| self.value(x, n, ids, all_ids, depth - 1);
        if !s["const"].is_null() {
            return s["const"].clone();
        }
        if let Some(e) = s["enum"].as_array() {
            return e
                .iter()
                .find(|v| !v.is_null() && *v != "unknown")
                .cloned()
                .unwrap_or(Value::Null);
        }
        for k in ["anyOf", "oneOf"] {
            if let Some(a) = s[k].as_array() {
                return a
                    .iter()
                    .find(|x| self.resolve(x)["type"] != "null")
                    .map_or(Value::Null, |x| next(x, name));
            }
        }
        let mut out = Map::new();
        for part in s["allOf"].as_array().into_iter().flatten() {
            if let Value::Object(o) = next(part, name) {
                out.extend(o);
            }
        }
        let kind = match &s["type"] {
            Value::String(t) => t.as_str(),
            Value::Array(a) => a
                .iter()
                .filter_map(Value::as_str)
                .find(|t| *t != "null")
                .unwrap_or(""),
            _ if s["properties"].is_object() || !out.is_empty() => "object",
            _ => "",
        };
        match kind {
            "object" => {
                let required: Vec<&str> = s["required"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                for (k, p) in s["properties"].as_object().into_iter().flatten() {
                    if required.contains(&k.as_str()) || (all_ids && self.holds_id(p, 4)) {
                        out.insert(k.clone(), next(p, k));
                    }
                }
                Value::Object(out)
            }
            "array" => {
                if self.holds_id(&s["items"], 4) {
                    json!([next(&s["items"], name)])
                } else {
                    json!([])
                }
            }
            "string" => match s["format"].as_str() {
                Some("uuid") => json!(ids.get(id_for(name))),
                // Far ahead, so a date the server only takes up to a day ahead (ransomware
                // incidents' `at`) stays refused: 2027-01-01 came within a day on 31 Dec 2026.
                Some("date-time") => json!("2099-01-01T00:00:00Z"),
                Some("date") => json!("2099-01-01"),
                _ if name.contains("sha256") => json!(ids.get("blob_sha")),
                _ => json!("probe"),
            },
            "integer" => json!(s["minimum"].as_i64().unwrap_or(1).max(1)),
            "number" => json!(1.0),
            "boolean" => json!(false),
            _ => json!({}),
        }
    }
}

// ---- The two tenants ----

struct Answer {
    status: StatusCode,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }
    /// The handler looked and found nothing, in contrast to a path no route serves.
    fn not_found(&self) -> bool {
        self.status == StatusCode::NOT_FOUND && self.json()["error"]["code"] == "not_found"
    }
    fn short(&self) -> String {
        let text: String = self.text.chars().take(140).collect();
        format!("{} {}", self.status.as_u16(), text.replace('\n', " "))
    }
}

struct Call {
    method: String,
    uri: String,
    body: Option<(String, Vec<u8>)>,
}

impl Call {
    /// What the caller sent, to tell an echo from a leak.
    fn text(&self) -> String {
        let body = self
            .body
            .as_ref()
            .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        format!("{} {body}", self.uri).to_lowercase()
    }
}

/// The client certificate a device of the test calls the recovery routes with: an expired one of
/// its own, named by a hash of its bearer credential (`World::recovery_certs`).
fn recovery_cert(bearer: &str) -> String {
    hex::encode(sha2::Sha256::digest(bearer.as_bytes()))
}

async fn send(app: &Router, bearer: &str, c: &Call) -> Answer {
    let mut r = Request::builder()
        .method(c.method.as_str())
        .uri(&c.uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    let mut body = Body::empty();
    if let Some((kind, bytes)) = &c.body {
        r = r.header(header::CONTENT_TYPE, kind.as_str());
        body = Body::from(bytes.clone());
    }
    let mut req = r.body(body).unwrap();
    // Only the recovery routes that name an object get the certificate: the others have nothing
    // of A's to ask for, and a certificate would let them renew or acknowledge things.
    if c.uri.starts_with("/device/v1/recover/erase/") {
        req.extensions_mut()
            .insert(mdm_device::certs::PeerCertSha256(recovery_cert(bearer)));
    }
    let go = async {
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = match resp.into_body().collect().await {
            Ok(b) => b.to_bytes().to_vec(),
            Err(e) => format!("the body broke off: {e}").into_bytes(),
        };
        Answer {
            status,
            text: String::from_utf8_lossy(&bytes).into_owned(),
        }
    };
    tokio::time::timeout(Duration::from_secs(60), go)
        .await
        .unwrap_or(Answer {
            status: StatusCode::GATEWAY_TIMEOUT,
            text: "no answer within 60 seconds".into(),
        })
}

async fn api(app: &Router, bearer: &str, method: &str, path: &str, body: Value) -> Answer {
    let body = (!body.is_null()).then(|| ("application/json".to_string(), body.to_string().into()));
    let c = Call {
        method: method.into(),
        uri: format!("/api/v1{path}"),
        body,
    };
    send(app, bearer, &c).await
}

/// One hash per table over tenant A's rows and over every other row that names an object of A.
type Snapshot = BTreeMap<String, String>;

struct World {
    pool: PgPool,
    a: Router,
    b: Router,
    device: Router,
    /// Bearer credentials of a device of each tenant.
    a_device: String,
    b_device: String,
    /// Name in [`PATHS`] and [`ROWS`] -> value, for tenant A.
    ids: BTreeMap<&'static str, String>,
    /// Every ID of A's rows, for looking for them in B's answers and rows.
    a_ids: Vec<String>,
    digest_sql: String,
    /// Everything tenant B sent so far: its own audit log may repeat that.
    said: String,
    problems: Vec<String>,
    dir: std::path::PathBuf,
}

/// Replace `{name}` by the tenant, the marker or an ID; other braces (JSON, arrays) stay.
fn fill(sql: &str, ids: &BTreeMap<&'static str, String>) -> String {
    let mut out = sql
        .replace("{t}", &DEFAULT_TENANT_ID.to_string())
        .replace("{m}", MARKER);
    for (k, v) in ids {
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}

/// A trust root, a published key manifest, active policy and command keys and one policy key more
/// that is only listed for tenant A; returns that key's ID.
async fn keys(app: &Router, admin: &str, seed: u8) -> String {
    let root = SigningKey::from_bytes(&[seed; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let r = api(
        app,
        admin,
        "POST",
        "/key-manifests/trust-roots",
        json!({"public_key": pk}),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let root_kid = r.json()["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command", "policy"] {
        let r = api(app, admin, "POST", "/keys", json!({"role": role})).await;
        if kids.len() < 2 || r.status.is_success() {
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
            kids.push(r.json()["kid"].as_str().unwrap().to_string());
        }
        if kids.len() == 2 {
            let draft = api(app, admin, "GET", "/key-manifests/draft", Value::Null).await;
            let m: KeyManifest = serde_json::from_str(&draft.text).unwrap();
            let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
            let r = api(
                app,
                admin,
                "POST",
                "/key-manifests",
                json!({"envelope": env}),
            )
            .await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
            for kid in &kids {
                let r = api(
                    app,
                    admin,
                    "POST",
                    &format!("/keys/{kid}/activate"),
                    Value::Null,
                )
                .await;
                assert_eq!(r.status, StatusCode::OK, "{}", r.text);
            }
            if seed != 7 {
                break;
            }
        }
    }
    kids.pop().unwrap()
}

/// Enroll a Linux device in a group; its ID and credential.
async fn enroll(w: &World, app: &Router, admin: &str, group: &str, name: &str) -> (String, String) {
    let t = api(
        app,
        admin,
        "POST",
        "/enrollment-tokens",
        json!({"platform": "linux", "device_group_id": group}),
    )
    .await;
    assert_eq!(t.status, StatusCode::CREATED, "{}", t.text);
    let body = json!({"token": t.json()["token"], "platform": "linux", "serial": name,
                      "hostname": name});
    let c = Call {
        method: "POST".into(),
        uri: "/device/v1/enroll".into(),
        body: Some(("application/json".into(), body.to_string().into())),
    };
    let e = send(&w.device, "", &c).await;
    assert_eq!(e.status, StatusCode::CREATED, "{}", e.text);
    let e = e.json();
    (
        e["device_id"].as_str().unwrap().to_string(),
        e["device_credential"].as_str().unwrap().to_string(),
    )
}

/// A console account with the Owner role and a session of it.
async fn owner(pool: &PgPool, tenant: Uuid, name: &str, session: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO admin_users (id, tenant_id, username, display, password_hash, role, created_by)
         VALUES ($1, $2, $3, $3, 'x', 'owner', 'test')",
    )
    .bind(id)
    .bind(tenant)
    .bind(name)
    .execute(pool)
    .await
    .unwrap();
    let mut c = pool.acquire().await.unwrap();
    mdm_db::oidc::create_session(
        &mut c,
        tenant,
        &mdm_core::secrets::hash_secret(session),
        &format!("local:{id}"),
        name,
        "owner",
        None,
        chrono::Utc::now() + chrono::Duration::hours(8),
    )
    .await
    .unwrap();
    id
}

async fn world(pool: PgPool) -> World {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let second = Uuid::now_v7();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'second')")
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let dir = std::env::temp_dir().join(format!("mydm-tenants-{}", Uuid::now_v7()));
    let store = mdm_content::ContentStore::new(dir.clone());
    // The console of a tenant is its own `mdm-api` state over the same database.
    let state = |tenant: Uuid, token: &str| {
        mdm_api::AppState::new(pool.clone(), tenant, &[token.to_string()])
            .with_kek(kek.clone())
            .with_content(store.clone())
    };
    let (a, b) = (state(DEFAULT_TENANT_ID, A_ADMIN), state(second, B_ADMIN));
    for st in [&a, &b] {
        mdm_api::upgrade::record_start(st).await.unwrap();
    }
    let mut w = World {
        a: mdm_api::router(a.clone()),
        b: mdm_api::router(b),
        device: mdm_device::router(
            mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
                .with_kek(kek.clone())
                .with_content(store.clone()),
        ),
        pool,
        a_device: String::new(),
        b_device: String::new(),
        ids: BTreeMap::new(),
        a_ids: vec![],
        digest_sql: String::new(),
        said: String::new(),
        problems: vec![],
        dir,
    };
    // Both tenants are set up alike, so B is never refused only for lack of keys.
    let kid = keys(&w.a, A_ADMIN, 7).await;
    keys(&w.b, B_ADMIN, 8).await;
    w.ids.insert("kid", kid);
    let own = owner(&w.pool, DEFAULT_TENANT_ID, "zq7tenanta-owner", A_SESSION).await;
    w.ids.insert("owner", own.to_string());
    owner(&w.pool, second, "second-owner", B_SESSION).await;
    let g = api(
        &w.b,
        B_ADMIN,
        "POST",
        "/device-groups",
        json!({"name": "second"}),
    )
    .await;
    let g = g.json()["id"].as_str().unwrap().to_string();
    let (b_dev, cred) = enroll(&w, &w.b, B_ADMIN, &g, "second-pc").await;
    w.b_device = cred;
    w.objects().await;
    w.recovery_certs(second, &b_dev).await;
    // A new root is written into the policies in the background: done before the first look.
    mdm_api::default_policies::sync_roots(&a).await.unwrap();
    w.prepare_digest().await;
    w
}

impl World {
    /// An expired client certificate for each tenant's device, so the recovery routes are asked
    /// as a device of A and of B ([`recovery_cert`]). Its CA is retired, so nothing issues with it.
    async fn recovery_certs(&mut self, second: Uuid, b_dev: &str) {
        let a_dev = self.ids["device"].clone();
        for (tenant, dev, bearer) in [
            (DEFAULT_TENANT_ID, a_dev, self.a_device.clone()),
            (second, b_dev.to_string(), self.b_device.clone()),
        ] {
            let ca = Uuid::now_v7();
            self.sql(
                "recovery CA",
                &format!("INSERT INTO cert_authorities (id, tenant_id, role, status, created_by) VALUES ('{ca}', '{tenant}', 'device_identity', 'retired', 'test')"),
            )
            .await;
            self.sql(
                "recovery certificate",
                &format!("INSERT INTO issued_certs (sha256, tenant_id, ca_id, device_id, serial_hex, subject, not_before, not_after) VALUES ('{}', '{tenant}', '{ca}', '{dev}', '01', 'CN=x', now() - interval '3 years', now() - interval '2 years')", recovery_cert(&bearer)),
            )
            .await;
        }
    }

    /// Tenant A's objects: through the API where a signature or a file is involved, else as rows.
    async fn objects(&mut self) {
        for k in SQL_IDS {
            self.ids.insert(k, Uuid::now_v7().to_string());
        }
        self.ids.insert("package_sha", "c".repeat(64));
        self.ids.insert("upstream_sha", "f".repeat(64));
        // The installer an erase of A reinstalls from: a real ISO in the content store, so A's
        // device gets its kernel and B's gets nothing.
        let iso = mdm_netboot::iso::testing::build_iso(
            "casper",
            &[
                ("vmlinuz", b"KERNEL".as_slice()),
                ("initrd", b"INITRD".as_slice()),
            ],
        );
        let stored = mdm_content::ContentStore::new(self.dir.clone())
            .put_bytes(&iso, 1 << 30)
            .await
            .unwrap();
        self.ids.insert("iso_sha", stored.sha256);
        self.make("POST", "/device-groups", json!({"name": MARKER}))
            .await;
        let group = self
            .find(
                "group",
                "SELECT id::text FROM device_groups WHERE tenant_id = '{t}' AND name = '{m}'",
            )
            .await;
        let (dev, cred) = enroll(self, &self.a, A_ADMIN, &group, "zq7tenanta-pc").await;
        self.ids.insert("device", dev);
        self.a_device = cred;
        self.make("POST", "/enrollment-tokens", json!({"description": MARKER}))
            .await;
        self.find(
            "enrollment_token",
            "SELECT id::text FROM enrollment_tokens WHERE tenant_id = '{t}' AND description = '{m}'",
        )
        .await;
        self.make(
            "POST",
            "/api-tokens",
            json!({"name": MARKER, "role": "read_only"}),
        )
        .await;
        self.find(
            "api_token",
            "SELECT id::text FROM api_tokens WHERE tenant_id = '{t}'",
        )
        .await;

        // A signed policy, assigned to the group, with a draft of the next version.
        let settings = json!([{"type": "linux.sysctl@1", "id": MARKER,
                               "value": {"values": {"kernel.dmesg_restrict": "1"}}}]);
        self.make("POST", "/policies", json!({"name": MARKER}))
            .await;
        let policy = self
            .find(
                "policy",
                "SELECT id::text FROM policies WHERE tenant_id = '{t}' AND name = '{m}'",
            )
            .await;
        self.make(
            "POST",
            &format!("/policies/{policy}/versions"),
            json!({"settings": settings, "confirm_warnings": true}),
        )
        .await;
        self.make(
            "PUT",
            &format!("/device-groups/{group}/policies"),
            json!({"assignments": [{"policy_id": policy, "version": 1, "priority": 10}]}),
        )
        .await;
        self.make(
            "PUT",
            &format!("/policies/{policy}/draft"),
            // Another value than version 1: a draft that changes nothing isn't saved.
            json!({"settings": [{"type": "linux.sysctl@1", "id": MARKER,
                                 "value": {"values": {"kernel.dmesg_restrict": "0"}}}]}),
        )
        .await;

        let text = format!("# {MARKER}\nid\n");
        self.make(
            "POST",
            "/scripts",
            json!({"name": MARKER, "platform": "linux", "interpreter": "sh", "body": text}),
        )
        .await;
        self.find(
            "script",
            "SELECT id::text FROM scripts WHERE tenant_id = '{t}'",
        )
        .await;
        self.find(
            "script_sha",
            "SELECT sha256 FROM script_versions WHERE tenant_id = '{t}'",
        )
        .await;

        self.make(
            "POST",
            "/app-lists",
            json!({"name": MARKER, "platform": "windows", "kind": "allow"}),
        )
        .await;
        let list = self
            .find(
                "list",
                "SELECT id::text FROM app_lists WHERE tenant_id = '{t}'",
            )
            .await;
        self.make(
            "POST",
            &format!("/app-lists/{list}/entries"),
            json!({"name": MARKER, "match": {"kind": "hash", "sha256": "a".repeat(64)}}),
        )
        .await;
        self.find(
            "entry",
            "SELECT e.id FROM app_list_entries e JOIN app_lists l ON l.id = e.list_id WHERE l.tenant_id = '{t}'",
        )
        .await;
        self.find(
            "rule",
            "SELECT r.id::text FROM app_list_rules r JOIN app_lists l ON l.id = r.list_id WHERE l.tenant_id = '{t}'",
        )
        .await;
        self.make("POST", &format!("/app-lists/{list}/publish"), json!({}))
            .await;

        self.make(
            "PUT",
            "/admx/zq7tenanta.admx",
            json!({"admx": ADMX, "adml": {"en-US": ADML}}),
        )
        .await;
        let mut app: Value = serde_json::from_str(SYNC_APP).unwrap();
        app["id"] = json!(MARKER);
        app["name"] = json!(MARKER);
        self.make("POST", "/user-sync/apps", app).await;

        let (root, _) = mdm_pki::new_root("Zq7tenanta Root", 15).unwrap();
        self.make(
            "POST",
            "/pki/roots",
            json!({"certificate_pem": mdm_pki::der_to_pem(&root)}),
        )
        .await;
        self.find(
            "root",
            "SELECT id::text FROM cert_authorities WHERE tenant_id = '{t}' AND role = 'root'",
        )
        .await;
        self.make("POST", "/pki/intermediates", json!({"role": "network"}))
            .await;
        self.find(
            "intermediate",
            "SELECT id::text FROM cert_authorities WHERE tenant_id = '{t}' AND role = 'network'",
        )
        .await;

        self.make(
            "POST",
            "/app-lists",
            json!({"name": format!("{MARKER} blocked"), "platform": "windows", "kind": "block"}),
        )
        .await;
        self.find(
            "block_list",
            "SELECT id::text FROM app_lists WHERE tenant_id = '{t}' AND kind = 'block'",
        )
        .await;
        let r = api(
            &self.a,
            A_SESSION,
            "POST",
            "/me/factors",
            json!({"kind": "totp", "label": MARKER}),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        self.find(
            "user_factor",
            "SELECT id::text FROM user_factors WHERE tenant_id = '{t}'",
        )
        .await;

        let png = STANDARD.decode(PNG).unwrap();
        self.ids
            .insert("blob_sha", hex::encode(sha2::Sha256::digest(&png)));
        let up = Call {
            method: "POST".into(),
            uri: "/api/v1/content".into(),
            body: Some(("image/png".into(), png)),
        };
        let r = send(&self.a, A_ADMIN, &up).await;
        if !r.status.is_success() {
            self.problems
                .push(format!("fixture POST /content: {}", r.short()));
        }

        for sql in ROWS {
            self.sql("fixture", sql).await;
        }
    }

    async fn make(&mut self, method: &str, path: &str, body: Value) {
        let r = api(&self.a, A_ADMIN, method, path, body).await;
        if !r.status.is_success() {
            self.problems
                .push(format!("fixture {method} {path}: {}", r.short()));
        }
    }

    async fn sql(&mut self, what: &str, sql: &str) {
        let sql = fill(sql, &self.ids);
        if let Err(e) = sqlx::query(&sql).execute(&self.pool).await {
            self.problems
                .push(format!("{what}: {e}\n      {}", sql.replace('\n', " ")));
        }
    }

    /// Put the ID an earlier request made into the book.
    async fn find(&mut self, name: &'static str, sql: &str) -> String {
        let sql = fill(sql, &self.ids);
        let id: Option<String> = sqlx::query_scalar(&sql)
            .fetch_optional(&self.pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
        let id = id.unwrap_or_else(|| {
            self.problems
                .push(format!("fixture `{name}` was not made ({sql})"));
            Uuid::nil().to_string()
        });
        self.ids.insert(name, id.clone());
        id
    }

    /// Learn A's IDs from its rows and write the digest query from the tables there are, so a new
    /// table is covered by itself.
    async fn prepare_digest(&mut self) {
        let tables: Vec<(String, bool, bool)> = sqlx::query_as(
            "SELECT c.relname::text,
                    EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid
                               AND a.attname = 'tenant_id' AND NOT a.attisdropped),
                    EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid
                               AND a.attname = 'id' AND a.atttypid = 'uuid'::regtype
                               AND NOT a.attisdropped)
               FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relispartition
                AND c.relname NOT IN ('_sqlx_migrations', 'tenants')
              ORDER BY 1",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap();
        assert!(tables.len() > 150, "only {} tables", tables.len());
        let ids: Vec<String> = tables
            .iter()
            .filter(|(_, tenant, id)| *tenant && *id)
            .map(|(t, _, _)| {
                format!(
                    "SELECT id::text FROM public.\"{t}\" WHERE tenant_id = '{DEFAULT_TENANT_ID}'"
                )
            })
            .collect();
        let mut ids: BTreeSet<String> = sqlx::query_scalar(&ids.join(" UNION "))
            .fetch_all(&self.pool)
            .await
            .unwrap()
            .into_iter()
            .collect();
        // Values of A's own that aren't a row's `id`: run IDs and content hashes.
        for k in ["run", "queued_run", "blob_sha", "script_sha"] {
            ids.insert(self.ids[k].clone());
        }
        self.a_ids = ids.into_iter().collect();
        let of_table = |(t, tenant, _): &(String, bool, bool)| {
            // Another tenant's audit log says what was asked for, with the ID that was sent. Had the
            // request done something, the table it changed would show it.
            if t == "audit_log" {
                return format!(
                    "SELECT '{t}', count(*), md5(coalesce(string_agg(q::text, E'\\n' ORDER BY q::text), ''))
                       FROM public.audit_log q WHERE q.tenant_id = '{DEFAULT_TENANT_ID}'"
                );
            }
            let own = if *tenant {
                format!("q.tenant_id = '{DEFAULT_TENANT_ID}' OR ")
            } else {
                String::new()
            };
            format!(
                "SELECT '{t}', count(*), md5(coalesce(string_agg(x.r, E'\\n' ORDER BY x.r), ''))
                   FROM (SELECT q::text AS r FROM public.\"{t}\" q
                          WHERE {own}EXISTS (SELECT 1 FROM unnest($1::text[]) i
                                              WHERE strpos(q::text, i) > 0)) x"
            )
        };
        self.digest_sql = tables
            .iter()
            .map(of_table)
            .collect::<Vec<_>>()
            .join(" UNION ALL ");
    }

    async fn digest(&self) -> Snapshot {
        let rows: Vec<(String, i64, String)> = sqlx::query_as(&self.digest_sql)
            .bind(&self.a_ids)
            .fetch_all(&self.pool)
            .await
            .unwrap();
        rows.into_iter()
            .map(|(t, n, h)| (t, format!("{n} rows, {h}")))
            .collect()
    }

    /// The request for an operation, about tenant A's objects; `None` when a path parameter has no
    /// entry in [`PATHS`].
    fn request(&self, spec: &Spec, op: &Op, all_ids: bool) -> Option<Call> {
        let mut uri = String::new();
        let mut upto = String::new();
        let short = op.path.strip_prefix("/api/v1").unwrap_or(&op.path);
        for seg in short.split('/').skip(1) {
            upto = format!("{upto}/{seg}");
            uri.push('/');
            match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                Some(param) => {
                    let v = PATHS_OF
                        .iter()
                        .find(|(o, p, _)| *o == op.name && *p == param)
                        .map(|(_, _, v)| *v)
                        .or_else(|| PATHS.iter().find(|(p, _)| *p == upto).map(|(_, v)| *v))?;
                    uri.push_str(&fill(v, &self.ids));
                }
                None => uri.push_str(seg),
            }
        }
        if op.path.starts_with("/api/v1") {
            uri = format!("/api/v1{uri}");
        }
        let query: Vec<String> = op
            .query
            .iter()
            .filter_map(|(name, schema, required)| {
                let id = schema["format"] == "uuid" && name != "cursor" && all_ids;
                let v = match name.as_str() {
                    "os_account" => "zq7user".to_string(),
                    _ if id || (*required && schema["format"] == "uuid") => {
                        self.ids[id_for(name)].clone()
                    }
                    _ if !*required => return None,
                    "platform" => "windows".into(),
                    "type" => "linux.sysctl@1".into(),
                    _ => "probe".into(),
                };
                Some(format!("{name}={v}"))
            })
            .collect();
        if !query.is_empty() {
            uri = format!("{uri}?{}", query.join("&"));
        }
        let body = op.body.as_ref().map(|(kind, schema)| {
            if !kind.contains("json") {
                return (kind.clone(), b"probe".to_vec());
            }
            let mut v = spec.value(schema, "", &self.ids, all_ids, 10);
            if let (Value::Object(v), Value::Object(better)) =
                (&mut v, body_of(&op.name, &self.ids))
            {
                v.extend(better);
            }
            (kind.clone(), v.to_string().into_bytes())
        });
        Some(Call {
            method: op.method.clone(),
            uri,
            body,
        })
    }

    /// What of tenant A an answer holds that the caller didn't send.
    fn leak(&self, sent: &str, answer: &Answer) -> Option<String> {
        let got = answer.text.to_lowercase();
        std::iter::once(MARKER)
            .chain(self.a_ids.iter().map(String::as_str))
            .find(|x| got.contains(*x) && !sent.contains(*x))
            .map(str::to_string)
    }

    /// Call as tenant B: nothing of A in the answer, nothing of A changed.
    async fn as_b(
        &mut self,
        app: &Router,
        who: &str,
        op: &str,
        c: &Call,
        before: &mut Snapshot,
    ) -> Answer {
        let needs = prime(op);
        for sql in needs {
            self.sql(&format!("state for {op}"), sql).await;
        }
        if !needs.is_empty() {
            *before = self.digest().await;
        }
        let r = send(app, who, c).await;
        if c.uri.starts_with("/api/v1")
            && [StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS].contains(&r.status)
        {
            // Not a refusal for the tenant's sake: the credential must be good for its own.
            self.problems
                .push(format!("{op}: tenant B's own credential got {}", r.short()));
        }
        let mut sent = c.text();
        self.said.push_str(&sent);
        if op == "GET /audit" {
            sent.clone_from(&self.said);
        }
        if let Some(x) = self.leak(&sent, &r) {
            self.problems
                .push(format!("LEAK {op}: tenant B's answer holds `{x}` of A"));
        }
        if r.status.is_server_error() && r.status != StatusCode::SERVICE_UNAVAILABLE {
            self.problems
                .push(format!("{op}: tenant B got {}", r.short()));
        }
        if c.method != "GET" {
            let now = self.digest().await;
            let changed: Vec<&String> = now
                .iter()
                .filter(|(t, h)| before.get(*t) != Some(h))
                .map(|(t, _)| t)
                .collect();
            if !changed.is_empty() {
                self.problems.push(format!(
                    "CHANGED {op}: tenant B's call ({}) changed rows of A, or left rows that name \
                     its objects, in {changed:?}",
                    r.status.as_u16()
                ));
            }
            *before = now;
        }
        r
    }

    /// Whether A's answer to the same request shows that B was refused for being another tenant.
    fn proven(&self, c: &Call, a: &Answer, b: &Answer) -> bool {
        let reached = !a.status.is_server_error()
            && ![
                StatusCode::NOT_FOUND,
                StatusCode::UNAUTHORIZED,
                StatusCode::METHOD_NOT_ALLOWED,
                StatusCode::TOO_MANY_REQUESTS,
            ]
            .contains(&a.status);
        // B's object wasn't found and A's was, or B was refused and A's call worked, or both got
        // an answer and only A's holds something of A.
        (b.not_found() && reached)
            || (b.status.is_client_error() && a.status.is_success())
            || (a.status.is_success() && self.leak(&c.text(), a).is_some())
    }

    /// Compare what a run proved with the lists, and fail with everything found.
    fn finish(mut self, proven: &BTreeSet<String>, unproven: &BTreeMap<String, String>) {
        let _ = std::fs::remove_dir_all(&self.dir);
        for (op, how) in unproven {
            if !NOT_PROVEN.iter().any(|(o, _)| o == op) {
                self.problems.push(format!("NOT PROVEN {op}: {how}"));
            }
        }
        for (op, _) in NOT_PROVEN {
            if proven.contains(*op) {
                self.problems
                    .push(format!("{op} is proven: take it out of NOT_PROVEN"));
            }
        }
        println!("{} operations proven, {} not", proven.len(), unproven.len());
        assert!(
            self.problems.is_empty(),
            "{} problems:\n  - {}\n",
            self.problems.len(),
            self.problems.join("\n  - ")
        );
    }
}

/// Some operations are for a signed-in person, not a token.
fn needs_session(op: &Op) -> bool {
    ["/me/", "break-glass", "/key-requests", "/role-requests"]
        .iter()
        .any(|p| op.path.contains(p))
        || op.path.ends_with("impersonate")
}

fn listed(list: &[(&str, &str)], op: &Op) -> bool {
    list.iter().any(|(o, _)| *o == op.name)
}

/// The lists above name operations that exist, or a renamed one would drop out unnoticed.
fn check_lists(admin: &Spec, device: &Spec, problems: &mut Vec<String>) {
    let known: BTreeSet<&str> = admin
        .ops
        .iter()
        .chain(&device.ops)
        .map(|o| o.name.as_str())
        .collect();
    let named = [SHARED, NOT_PROVEN, NOT_CALLED]
        .into_iter()
        .flatten()
        .map(|(o, _)| *o)
        .chain(PATHS_OF.iter().map(|(o, _, _)| *o))
        .chain(BODY_IDS.iter().copied());
    for op in named {
        if !known.contains(op) {
            problems.push(format!("the test names {op}, which the API doesn't have"));
        }
    }
    for l in LISTS {
        if !known.contains(format!("GET {l}").as_str()) {
            problems.push(format!(
                "the test names GET {l}, which the API doesn't have"
            ));
        }
    }
}

async fn isolation(pool: PgPool) {
    let mut w = world(pool).await;
    let (admin, device) = (spec(API), spec(DEVICE_API));
    check_lists(&admin, &device, &mut w.problems);
    let mut proven = BTreeSet::new();
    let mut unproven = BTreeMap::new();
    let mut before = w.digest().await;

    // Tenant B first, while everything of A is as it was made.
    let mut asked: Vec<(&Op, Call, Answer)> = vec![];
    for op in &admin.ops {
        if op.permission.starts_with("none") || op.permission == "public" || listed(NOT_CALLED, op)
        {
            continue;
        }
        let by_path = op.path.contains('{');
        let by_body = BODY_IDS.contains(&op.name.as_str());
        let Some(c) = w.request(&admin, op, !by_path) else {
            w.problems.push(format!(
                "{} has a path parameter without an object of tenant A: add it to PATHS (and a \
                 row to ROWS)",
                op.name
            ));
            continue;
        };
        let who = if needs_session(op) {
            B_SESSION
        } else {
            B_ADMIN
        };
        let b = w.b.clone();
        let r = w.as_b(&b, who, &op.name, &c, &mut before).await;
        if by_path && c.method != "GET" && r.status.is_success() && !listed(SHARED, op) {
            w.problems.push(format!(
                "ACCEPTED {}: tenant B's change of A's object: {}",
                op.name,
                r.short()
            ));
        }
        if by_body && !r.status.is_client_error() {
            w.problems.push(format!(
                "ACCEPTED {}: tenant B's reference to A's object: {}",
                op.name,
                r.short()
            ));
        }
        if (by_path && !listed(SHARED, op)) || by_body {
            asked.push((op, c, r));
        }
        // A list without the filter by an ID of A, too.
        if !by_path && op.method == "GET" {
            if let Some(c) = w.request(&admin, op, false) {
                w.as_b(&b, who, &op.name, &c, &mut before).await;
            }
        }
    }

    // The device API with a device of tenant B.
    let sync = Call {
        method: "GET".into(),
        uri: "/device/v1/sync".into(),
        body: None,
    };
    let r = send(&w.device, &w.b_device, &sync).await;
    assert!(r.status.is_success(), "B's device can't sync: {}", r.text);
    let mut device_asked: Vec<(&Op, Call, Answer)> = vec![];
    for op in &device.ops {
        let Some(c) = w.request(&device, op, true) else {
            w.problems.push(format!(
                "{} has a path parameter without an object of tenant A: add it to PATHS",
                op.name
            ));
            continue;
        };
        let (app, who) = (w.device.clone(), w.b_device.clone());
        let r = w.as_b(&app, &who, &op.name, &c, &mut before).await;
        if op.path.contains('{') {
            device_asked.push((op, c, r));
        }
    }

    // Now A sends the same requests. Reads first, deletions last and the deepest first, so an
    // object is still there when its parts are asked for.
    let a = w.a.clone();
    for l in LISTS {
        let r = api(&a, A_ADMIN, "GET", l, Value::Null).await;
        if !r.text.to_lowercase().contains(MARKER) {
            w.problems.push(format!(
                "GET {l} shows tenant A nothing of its own, so B's empty answer means nothing: {}",
                r.short()
            ));
        }
    }
    let last = |op: &Op| ["/device-groups/{id}", "/end-users/{id}"].contains(&short(op));
    asked.sort_by_key(|(op, _, _)| match op.method.as_str() {
        "GET" => (0, 0),
        "DELETE" if last(op) => (3, 0),
        "DELETE" => (2, -(op.path.split('/').count() as i32)),
        _ => (1, 0),
    });
    device_asked.sort_by_key(|(op, _, _)| op.method == "DELETE");
    let device_app = w.device.clone();
    let device_cred = w.a_device.clone();
    let calls = device_asked
        .iter()
        .map(|x| (true, x))
        .chain(asked.iter().map(|x| (false, x)));
    for (is_device, (op, c, b)) in calls {
        for sql in prime(&op.name) {
            w.sql(&format!("state for {}", op.name), sql).await;
        }
        let r = if is_device {
            send(&device_app, &device_cred, c).await
        } else if needs_session(op) {
            send(&a, A_SESSION, c).await
        } else {
            send(&a, A_ADMIN, c).await
        };
        if w.proven(c, &r, b) {
            proven.insert(op.name.clone());
        } else {
            unproven.insert(
                op.name.clone(),
                format!("A got {}; B got {}", r.short(), b.short()),
            );
        }
    }
    w.finish(&proven, &unproven);
}

fn short(op: &Op) -> &str {
    op.path.strip_prefix("/api/v1").unwrap_or(&op.path)
}

/// As the services run: row-level security under the `tenant_id` filters.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn another_tenant_reaches_nothing(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    isolation(pool).await;
}

/// The queries' own `tenant_id` filters alone: on a plain pool (the owner's login, no tenant set)
/// row-level security hides nothing, so a filter it would make up for shows here.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn another_tenant_reaches_nothing_without_row_level_security(pool: PgPool) {
    isolation(pool).await;
}

/// A credential is good for its own tenant only: tenant B's bootstrap token, console session and
/// API token on every operation of tenant A's console, a device's credential on the admin API and
/// an admin's on the device API.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn credentials_of_another_tenant_are_refused_everywhere(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let mut w = world(pool).await;
    let t = api(
        &w.b,
        B_ADMIN,
        "POST",
        "/api-tokens",
        json!({"name": "second", "role": "admin"}),
    )
    .await;
    let token = t.json()["token"].as_str().unwrap().to_string();
    // They are good where they belong.
    for who in [B_ADMIN, B_SESSION, token.as_str()] {
        let r = api(&w.b, who, "GET", "/devices", Value::Null).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }
    let before = w.digest().await;
    let (admin, device) = (spec(API), spec(DEVICE_API));
    let mut tried = 0;
    for op in &admin.ops {
        if op.permission == "public" || op.permission.starts_with("none") {
            continue;
        }
        let Some(c) = w.request(&admin, op, false) else {
            continue; // reported by the other tests
        };
        for (what, who) in [
            ("bootstrap token", B_ADMIN),
            ("session", B_SESSION),
            ("API token", token.as_str()),
            ("device credential", w.a_device.as_str()),
        ] {
            let r = send(&w.a, who, &c).await;
            tried += 1;
            if r.status != StatusCode::UNAUTHORIZED {
                w.problems
                    .push(format!("{} took B's {what}: {}", op.name, r.short()));
            }
        }
    }
    for op in &device.ops {
        // These don't take a bearer credential of a device: enrollment has its token, recovery
        // the expired certificate, a personal phone's notice its own key.
        if op.path.contains("/enroll")
            || op.path.contains("/recover/")
            || op.path.ends_with("/work-profile/notice")
        {
            continue;
        }
        let Some(c) = w.request(&device, op, false) else {
            continue;
        };
        for who in [A_ADMIN, A_SESSION] {
            let r = send(&w.device, who, &c).await;
            tried += 1;
            if r.status != StatusCode::UNAUTHORIZED {
                w.problems.push(format!(
                    "{} took an admin's credential: {}",
                    op.name,
                    r.short()
                ));
            }
        }
    }
    assert!(tried > 1000, "only {tried} calls");
    let after = w.digest().await;
    let changed: Vec<&String> = after
        .iter()
        .filter(|(t, h)| before.get(*t) != Some(h))
        .map(|(t, _)| t)
        .collect();
    let _ = std::fs::remove_dir_all(&w.dir);
    assert!(changed.is_empty(), "rows of A changed in {changed:?}");
    assert!(
        w.problems.is_empty(),
        "{} problems:\n  - {}\n",
        w.problems.len(),
        w.problems.join("\n  - ")
    );
}

/// What a device reports about another tenant's command or script run is dropped, and counts when
/// the device they were sent to reports it.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_device_reports_only_on_its_own_commands(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let w = world(pool).await;
    let post = |path: &str, body: Value| Call {
        method: "POST".into(),
        uri: format!("/device/v1{path}"),
        body: Some(("application/json".into(), body.to_string().into())),
    };
    let ack = post("/acks", body_of("POST /device/v1/acks", &w.ids));
    let run = post("/script-runs", json!({"runs": [run_report(&w.ids)]}));
    let state = || async {
        let s: (String, String) = sqlx::query_as(&fill(
            "SELECT (SELECT status FROM device_commands WHERE id = '{command}'),
                    (SELECT state FROM script_runs WHERE run_id = '{queued_run}')",
            &w.ids,
        ))
        .fetch_one(&w.pool)
        .await
        .unwrap();
        s
    };
    let first = state().await;
    for c in [&ack, &run] {
        let r = send(&w.device, &w.b_device, c).await;
        assert!(r.status.is_success(), "{}: {}", c.uri, r.text);
    }
    assert_eq!(state().await, first, "tenant B's device changed them");
    for c in [&ack, &run] {
        let r = send(&w.device, &w.a_device, c).await;
        assert!(r.status.is_success(), "{}: {}", c.uri, r.text);
    }
    assert_eq!(state().await, ("done".into(), "succeeded".into()));
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// A staging machine or an edge that joined in one tenant: its credential.
async fn joined(w: &World, app: &Router, admin: &str, name: &str, kind: &str) -> String {
    let created = if kind == "staging" {
        api(
            app,
            admin,
            "POST",
            "/staging-machines",
            json!({"name": name}),
        )
        .await
    } else {
        let site = api(app, admin, "POST", "/sites", json!({"name": name})).await;
        assert!(site.status.is_success(), "{}", site.text);
        let path = format!("/sites/{}/edges", site.json()["id"].as_str().unwrap());
        let body = json!({"name": name, "url": "https://edge.example.org:8443"});
        api(app, admin, "POST", &path, body).await
    };
    assert!(created.status.is_success(), "{}", created.text);
    let mut body = json!({"token": created.json()["join_token"]});
    if kind == "staging" {
        let key = SigningKey::from_bytes(&[3; 32]);
        body["bundle_key"] =
            json!({"kid": name, "public_key": hex::encode(key.verifying_key().as_bytes())});
    }
    let c = site_call("POST", &format!("/{kind}/v1/join"), Some(body));
    let r = send(&w.device, "", &c).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    r.json()["credential"].as_str().unwrap().to_string()
}

fn site_call(method: &str, uri: &str, body: Option<Value>) -> Call {
    Call {
        method: method.into(),
        uri: uri.into(),
        body: body.map(|b| ("application/json".into(), b.to_string().into())),
    }
}

/// `/staging/v1` and `/edge/v1`, which the OpenAPI documents don't list: what tenant A's staging
/// machine and edge can do with A's upload, key and files, tenant B's can't, and none of their
/// credentials is good for the other interface or for a device's.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn staging_machines_and_edges_reach_only_their_tenant(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let mut w = world(pool).await;
    let a_staging = joined(&w, &w.a, A_ADMIN, "zq7tenanta-staging", "staging").await;
    let a_edge = joined(&w, &w.a, A_ADMIN, "zq7tenanta-edge", "edge").await;
    let b_staging = joined(&w, &w.b, B_ADMIN, "second-staging", "staging").await;
    let b_edge = joined(&w, &w.b, B_ADMIN, "second-edge", "edge").await;

    // An upload and a second key of A's machine, which only that machine may go on with.
    let start = site_call(
        "POST",
        "/staging/v1/results/uploads",
        Some(json!({"size": 5})),
    );
    let up = send(&w.device, &a_staging, &start).await;
    assert_eq!(up.status, StatusCode::CREATED, "{}", up.text);
    let upload = up.json()["id"].as_str().unwrap().to_string();
    let public = SigningKey::from_bytes(&[4; 32]);
    let public = hex::encode(public.verifying_key().as_bytes());
    let key = json!({"kid": "zq7tenanta-next", "public_key": public});
    let r = send(
        &w.device,
        &a_staging,
        &site_call("POST", "/staging/v1/keys", Some(key)),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let uploads = format!("/staging/v1/results/uploads/{upload}");
    let part = Call {
        method: "PUT".into(),
        uri: format!("{uploads}/parts/0"),
        body: Some(("application/octet-stream".into(), b"01234".to_vec())),
    };
    let blob = format!("/edge/v1/content/{}", w.ids["blob_sha"]);
    // What names an object of A, in an order in which A can do all of it.
    let named = [
        (&b_staging, &a_staging, part),
        (
            &b_staging,
            &a_staging,
            site_call("POST", "/staging/v1/keys/zq7tenanta-next/activate", None),
        ),
        (&b_staging, &a_staging, site_call("DELETE", &uploads, None)),
        (&b_edge, &a_edge, site_call("GET", &blob, None)),
    ];

    w.prepare_digest().await;
    w.a_ids.push(upload.clone());
    let before = w.digest().await;
    let complete = site_call("POST", &format!("{uploads}/complete"), None);
    let refused = named
        .iter()
        .map(|(b, _, c)| (*b, c))
        .chain([(&b_staging, &complete)]);
    for (who, c) in refused {
        let r = send(&w.device, who, c).await;
        if r.status != StatusCode::NOT_FOUND || w.leak(&c.uri, &r).is_some() {
            w.problems
                .push(format!("B: {} {}: {}", c.method, c.uri, r.short()));
        }
    }
    // What names nothing says nothing of A.
    for (who, uri) in [
        (&b_staging, "/staging/v1/status"),
        (&b_staging, "/staging/v1/work"),
        (&b_staging, "/staging/v1/results/uploads"),
        (&b_edge, "/edge/v1/wanted"),
    ] {
        let r = send(&w.device, who, &site_call("GET", uri, None)).await;
        if !r.status.is_success() || w.leak(uri, &r).is_some() {
            w.problems.push(format!("B: GET {uri}: {}", r.short()));
        }
    }
    // Each credential opens its own interface only.
    for (what, who) in [
        ("staging machine", &a_staging),
        ("edge", &a_edge),
        ("device", &w.a_device.clone()),
        ("console token", &A_ADMIN.to_string()),
    ] {
        for (owner, uri) in [
            ("staging machine", "/staging/v1/status"),
            ("edge", "/edge/v1/wanted"),
            ("device", "/device/v1/key-manifests"),
        ] {
            let r = send(&w.device, who, &site_call("GET", uri, None)).await;
            if (r.status == StatusCode::UNAUTHORIZED) == (what == owner) {
                w.problems
                    .push(format!("a {what}'s credential on {uri}: {}", r.short()));
            }
        }
    }
    let after = w.digest().await;
    let changed: Vec<&String> = after
        .iter()
        .filter(|(t, h)| before.get(*t) != Some(h))
        .map(|(t, _)| t)
        // The calls with A's own credentials note when it was last seen.
        .filter(|t| !["staging_machines", "edges", "devices"].contains(&t.as_str()))
        .collect();
    assert!(changed.is_empty(), "rows of A changed in {changed:?}");
    // The refusals mean something: A may do every one of them.
    for (_, who, c) in &named {
        let r = send(&w.device, who, c).await;
        if !r.status.is_success() {
            w.problems
                .push(format!("A: {} {}: {}", c.method, c.uri, r.short()));
        }
    }
    let _ = std::fs::remove_dir_all(&w.dir);
    assert!(
        w.problems.is_empty(),
        "{} problems:\n  - {}\n",
        w.problems.len(),
        w.problems.join("\n  - ")
    );
}
