// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Role-based access control for admins (PLAN.md, "Role-based access control for admins").
//!
//! Every `/api/v1` route needs a permission (`area.action`); a request is allowed only when the
//! caller's role grants it, and, for a token scoped to device groups, only for devices in those
//! groups. The route → permission table is in [`required`]; a route missing from it is refused, so a
//! new endpoint can't ship unguarded.
//!
//! Callers today: the bootstrap admin tokens (role Owner) and API tokens (`mdmapi_…`, stored as a
//! scheme-prefixed hash, with a role, optional device-group scope, expiry and revocation) and the
//! sessions of OIDC users and local accounts, all resolved to the same `Principal`. A role is
//! built-in ([`Role`]) or made by an Owner (`custom:<slug>`, [`CallerRole`], `roles.rs`). With
//! the setting `roles.two_admin` a second Owner approves changes of roles (`role_approval.rs`).

use axum::http::Method;
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Admin,
    PolicyAuthor,
    AppManager,
    Helpdesk,
    Auditor,
    ReadOnly,
}

impl Role {
    pub const ALL: [Role; 7] = [
        Role::Owner,
        Role::Admin,
        Role::PolicyAuthor,
        Role::AppManager,
        Role::Helpdesk,
        Role::Auditor,
        Role::ReadOnly,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Admin => "admin",
            Role::PolicyAuthor => "policy_author",
            Role::AppManager => "app_manager",
            Role::Helpdesk => "helpdesk",
            Role::Auditor => "auditor",
            Role::ReadOnly => "read_only",
        }
    }

    pub fn parse(s: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|r| r.as_str() == s)
    }

    /// Permissions of the built-in role (PLAN.md table). `*` = everything.
    pub fn permissions(self) -> &'static [&'static str] {
        const VIEW: &[&str] = &[
            "device.view",
            "group.view",
            "policy.view",
            "app.view",
            "enrollment.view",
            "setting.view",
            "boot.view",
            "user.view",
            "user_sync.view",
            "app_control.view",
            "usb.view",
            "script.view",
            "site.view",
            "sso.apps.view",
        ];
        match self {
            Role::Owner => &["*"],
            Role::Admin => &[
                "device.view",
                "device.command",
                "device.wipe",
                "device.replace",
                "device.locate",
                "device.lost_mode",
                "location.manage",
                "ransomware.view",
                "ransomware.manage",
                "device.offline_code",
                "device.admin_access",
                "device.password_reset",
                "device.reconnect",
                "device.setup",
                "secret.view_admin_password",
                "secret.view_recovery_key",
                "secret.view_breakglass",
                "group.view",
                "group.edit",
                "group.assign",
                "policy.view",
                "policy.edit",
                "policy.publish",
                "policy.app_elevation",
                "app.view",
                "app.upload",
                "app.feed.manage",
                "app.update.approve",
                "agent_release.upload",
                "agent_update.manage",
                "enrollment.view",
                "enrollment.create",
                "setting.view",
                "setting.edit",
                "key.view",
                "content.upload",
                "audit.view",
                "boot.view",
                "boot.manage",
                "boot.approve",
                "site.view",
                "site.manage",
                "user.view",
                "user.manage",
                "user.impersonate",
                "end_user.factors.manage",
                "end_user.tokens.import",
                "user_sync.view",
                "user_sync.manage",
                "user_sync.manage_apps",
                "app_control.view",
                "usb.view",
                "app_control.manage",
                "app_control.train",
                "app_control.exception",
                "usb.manage",
                "script.view",
                "script.view_output",
                "script.edit",
                "script.run",
                "script.run_adhoc",
                "script.approve",
                "sso.apps.view",
                "sso.apps.manage",
                "sso.sessions.manage",
            ],
            Role::PolicyAuthor => &[
                "device.view",
                "user.view",
                "user_sync.view",
                "group.view",
                "policy.view",
                "policy.edit",
                "app.view",
                "setting.view",
                "app_control.view",
                "usb.view",
                "app_control.manage",
                "app_control.train",
                "script.view",
                "script.edit",
            ],
            Role::AppManager => &[
                "device.view",
                "user.view",
                "user_sync.view",
                "group.view",
                "policy.view",
                "app.view",
                "app.upload",
                "app.update.approve",
                "content.upload",
                "setting.view",
                "app_control.view",
                "usb.view",
            ],
            Role::Helpdesk => &[
                "device.view",
                "ransomware.view",
                "user.view",
                "user.manage",
                "end_user.factors.manage",
                "user_sync.view",
                "user_sync.manage",
                "device.command",
                "device.offline_code",
                "device.admin_access",
                "device.password_reset",
                "device.reconnect",
                "secret.view_admin_password",
                "secret.view_recovery_key",
                "group.view",
                "policy.view",
                "app.view",
                "setting.view",
                "boot.view",
                "boot.approve",
                "app_control.view",
                "usb.view",
                "app_control.train",
                "app_control.exception",
                "usb.manage",
                "script.view",
                "script.run",
                "sso.apps.view",
                "sso.sessions.manage",
            ],
            Role::Auditor => &[
                "device.view",
                "ransomware.view",
                "user.view",
                "user_sync.view",
                "group.view",
                "policy.view",
                "app.view",
                "enrollment.view",
                "setting.view",
                "key.view",
                "audit.view",
                "boot.view",
                "app_control.view",
                "usb.view",
                "script.view",
                "sso.apps.view",
            ],
            Role::ReadOnly => VIEW,
        }
    }

    pub fn grants(self, perm: &str) -> bool {
        let p = self.permissions();
        p.contains(&"*") || p.contains(&perm)
    }
}

/// The role a caller holds: a built-in one, or a custom role with the permissions stored for it
/// when the request was authenticated (docs/design/role-based-access-control-for-admins.md,
/// "Build spec: custom roles").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerRole {
    BuiltIn(Role),
    Custom {
        key: String,
        name: String,
        permissions: Vec<String>,
    },
}

impl From<Role> for CallerRole {
    fn from(r: Role) -> Self {
        CallerRole::BuiltIn(r)
    }
}

impl CallerRole {
    /// The role as accounts, tokens and sessions store it.
    pub fn key(&self) -> &str {
        match self {
            CallerRole::BuiltIn(r) => r.as_str(),
            CallerRole::Custom { key, .. } => key,
        }
    }

    /// A custom role's name; built-in roles are named by the console.
    pub fn name(&self) -> Option<&str> {
        match self {
            CallerRole::BuiltIn(_) => None,
            CallerRole::Custom { name, .. } => Some(name),
        }
    }

    /// What the role grants. A stored permission a custom role may not hold (one this server
    /// doesn't know, or an Owner-only one) is left out, whatever the database says.
    pub fn permissions(&self) -> Vec<&str> {
        match self {
            CallerRole::BuiltIn(r) => r.permissions().to_vec(),
            CallerRole::Custom { permissions, .. } => permissions
                .iter()
                .map(String::as_str)
                .filter(|p| assignable(p))
                .collect(),
        }
    }

    pub fn grants(&self, perm: &str) -> bool {
        match self {
            CallerRole::BuiltIn(r) => r.grants(perm),
            CallerRole::Custom { permissions, .. } => {
                assignable(perm) && permissions.iter().any(|p| p == perm)
            }
        }
    }
}

/// Whether a custom role may hold `perm`: only what some built-in role other than Owner holds. So
/// everything that is Owner-only (`role.manage`, `token.manage`, with which an account could be
/// made an Owner, `key.manage`, `setting.edit_security`, `server.update`, and any later one) stays
/// with Owners, and no custom role can equal Owner. Signing in as another account is for Owners and
/// Admins only: a custom role holding it could borrow permissions it was not given. So is starting
/// apps as administrator without asking (docs/design/app-elevation.md): it hands out admin rights.
pub fn assignable(perm: &str) -> bool {
    perm != "user.impersonate"
        && perm != mdm_core::app_elevation::PERMISSION
        && Role::ALL
            .into_iter()
            .any(|r| r != Role::Owner && r.permissions().contains(&perm))
}

/// Who is calling, as resolved by the auth middleware.
#[derive(Debug, Clone)]
pub struct Principal {
    /// Written to the audit log: `admin:bootstrap-token` or `api_token:<id>:<name>`.
    pub actor: String,
    pub role: CallerRole,
    /// Device groups this caller is limited to; `None` = everything.
    pub device_groups: Option<Vec<Uuid>>,
    /// Session subject (`local:<user id>` or the IdP subject) for session callers.
    pub subject: Option<String>,
    /// The session (`admin_sessions.id`) for session callers, for step-up.
    pub session_id: Option<Uuid>,
    /// Set while the person uses another account's role and device groups (`impersonate.rs`);
    /// `actor` and `subject` stay their own.
    pub impersonating: Option<crate::impersonate::Impersonating>,
}

tokio::task_local! {
    pub static PRINCIPAL: Principal;
}

/// The current caller's audit actor (falls back to "system" outside a request).
pub fn actor() -> String {
    PRINCIPAL
        .try_with(|p| p.actor.clone())
        .unwrap_or_else(|_| "system".into())
}

/// Whether the current caller's role grants `perm` (for checks a handler makes beyond the
/// route's own permission). Outside a request: no.
pub fn grants(perm: &str) -> bool {
    PRINCIPAL.try_with(|p| p.role.grants(perm)).unwrap_or(false)
}

/// Device-group scope of the current caller.
pub fn scope() -> Option<Vec<Uuid>> {
    PRINCIPAL
        .try_with(|p| p.device_groups.clone())
        .unwrap_or(None)
}

/// Permission each route needs. Commands on devices are split: wipe and unenroll need
/// `device.wipe`; the others `device.command` (checked in the handler, which knows the type).
pub fn required(method: &Method, path: &str) -> Option<&'static str> {
    let get = method == Method::GET;
    Some(match path {
        "/api/v1/me"
        | "/api/v1/me/roles"
        | "/api/v1/me/preferences"
        | "/api/v1/me/impersonation" => "session",
        "/api/v1/me/command-line"
        | "/api/v1/me/command-line/requests/{code}"
        | "/api/v1/me/command-line/sessions/{id}" => "session",
        "/api/v1/users/{id}/impersonate" | "/api/v1/impersonation/accounts" => "user.impersonate",
        "/api/v1/sites" | "/api/v1/sites/{id}" | "/api/v1/sites/{id}/edges" => {
            if get {
                "site.view"
            } else {
                "site.manage"
            }
        }
        "/api/v1/edges/{id}" | "/api/v1/edges/{id}/join-token" => "site.manage",
        "/api/v1/staging-machines" => {
            if get {
                "site.view"
            } else {
                "site.manage"
            }
        }
        "/api/v1/staging-machines/{id}"
        | "/api/v1/staging-machines/{id}/keys/{kid}"
        | "/api/v1/staging-machines/{id}/work"
        | "/api/v1/staging-machines/{id}/join-token"
        | "/api/v1/staging-machines/{id}/join"
        | "/api/v1/staging-machines/{id}/results" => "site.manage",
        "/api/v1/staging-machines/{id}/bundles" => "site.view",
        "/api/v1/staging-machines/{id}/results/uploads"
        | "/api/v1/staging-machines/{id}/results/uploads/{upload}" => {
            if get {
                "site.view"
            } else {
                "site.manage"
            }
        }
        "/api/v1/staging-machines/{id}/results/uploads/{upload}/parts/{n}"
        | "/api/v1/staging-machines/{id}/results/uploads/{upload}/complete" => "site.manage",
        "/api/v1/device-groups" => {
            if get {
                "group.view"
            } else {
                "group.edit"
            }
        }
        "/api/v1/device-groups/{id}" => "group.edit",
        "/api/v1/device-groups/{id}/effective-policy" => "group.view",
        "/api/v1/device-groups/{id}/policies" => {
            if get {
                "group.view"
            } else {
                "group.assign"
            }
        }
        "/api/v1/enrollment-tokens" => {
            if get {
                "enrollment.view"
            } else {
                "enrollment.create"
            }
        }
        "/api/v1/enrollment-tokens/{id}" => "enrollment.create",
        // The handlers also check the caller's group scope, and user.manage for a device user.
        "/api/v1/waiting-devices" if get => "enrollment.view",
        "/api/v1/waiting-devices"
        | "/api/v1/waiting-devices/{id}"
        | "/api/v1/waiting-devices/{id}/code" => "enrollment.create",
        "/api/v1/enrollment/one-liners"
        | "/api/v1/enrollment/android-qr"
        | "/api/v1/enrollment/android-byod" => "enrollment.create",
        "/api/v1/devices/{id}" if !get => "device.command",
        "/api/v1/devices"
        | "/api/v1/devices/{id}"
        | "/api/v1/devices/{id}/inventory"
        | "/api/v1/devices/{id}/inventory/changes"
        | "/api/v1/devices/{id}/hardware"
        | "/api/v1/devices/{id}/timeline"
        | "/api/v1/inventory/changes"
        | "/api/v1/devices/{id}/apps"
        | "/api/v1/devices/{id}/app-provenance"
        | "/api/v1/apps/{id}/outcomes"
        | "/api/v1/apps/{id}/provenance"
        | "/api/v1/apps/{id}/provenance/paths"
        | "/api/v1/apps/{id}/provenance/paths/{key}/devices"
        | "/api/v1/apps/{id}/usual-origin"
        | "/api/v1/apps/{id}/files"
        | "/api/v1/apps/{id}/elevation-programs"
        | "/api/v1/devices/{id}/reports"
        | "/api/v1/devices/{id}/effective-policy"
        | "/api/v1/devices/{id}/install-plan"
        | "/api/v1/devices/{id}/erase"
        | "/api/v1/devices/{id}/helm-apps"
        | "/api/v1/devices/{id}/container-images"
        | "/api/v1/devices/{id}/readiness" => "device.view",
                "/api/v1/devices/{id}/replace/preview" => "device.view",
        "/api/v1/replacements" if get => "device.view",
        "/api/v1/devices/{id}/replace"
        | "/api/v1/replacements"
        | "/api/v1/replacements/{id}"
        | "/api/v1/replacements/{id}/approve"
        | "/api/v1/replacements/{id}/deny"
        | "/api/v1/replacements/{id}/start" => "device.replace",
        "/api/v1/devices/{id}/locations" | "/api/v1/devices/{id}/locate" | "/api/v1/locations/latest" => {
            "device.locate"
        }
        "/api/v1/devices/{id}/lost-mode" => "device.lost_mode",
        "/api/v1/ransomware/incidents" => "ransomware.view",
        // Network troubleshooter reports (docs/design/network-troubleshooter.md).
        "/api/v1/devices/{id}/network-reports" => "device.view",
        "/api/v1/devices/{id}/ransomware/incidents/{incident_id}/resolve"
        | "/api/v1/devices/{id}/ransomware/incidents/{incident_id}/reopen"
        | "/api/v1/devices/{id}/ransomware/actions" => "ransomware.manage",
        "/api/v1/devices/{id}/setup" => "device.setup",
        // Whoever decides which drivers devices get also decides which go.
        "/api/v1/devices/{id}/driver-cleanup" => "app.update.approve",
        "/api/v1/devices/{id}/rename" => "device.command",
        // The handlers also check device.command and the caller's group scope.
        "/api/v1/naming-rules" if get => "group.view",
        "/api/v1/naming-rules/example" => "group.view",
        "/api/v1/naming-rules"
        | "/api/v1/naming-rules/{id}/apply"
        | "/api/v1/naming-rules/preview" => "group.edit",
        "/api/v1/devices/{id}/reconnect" if get => "device.view",
        "/api/v1/devices/{id}/reconnect" => "device.reconnect",
        "/api/v1/location-sites" | "/api/v1/location-sites/{id}" => {
            if get {
                "device.locate"
            } else {
                "location.manage"
            }
        }
        "/api/v1/compliance/actions" | "/api/v1/nac/lookup" | "/api/v1/nac/quarantined" => {
            "device.view"
        }
        "/api/v1/compliance/actions/run" | "/api/v1/devices/{id}/quarantine" => "device.command",
        "/api/v1/device-groups/{id}/pacing" | "/api/v1/device-groups/{id}/compliance-actions" => {
            if get {
                "group.view"
            } else {
                "group.edit"
            }
        }
        "/api/v1/devices/{id}/commands" => {
            if get {
                "device.view"
            } else {
                "device.command"
            }
        }
        "/api/v1/devices/{id}/unlock-codes" => "device.offline_code",
        "/api/v1/devices/{id}/credentials" | "/api/v1/recovery-keys" => "device.view",
        "/api/v1/devices/{id}/credentials/{account}/view" => "secret.view_admin_password",
        "/api/v1/devices/{id}/credentials/{account}/rotate" => "device.command",
        "/api/v1/devices/{id}/credentials/{account}/checkin" => "secret.view_admin_password",
        "/api/v1/me/step-up" => "session",
        "/api/v1/app-lists"
        | "/api/v1/app-lists/{id}"
        | "/api/v1/app-lists/{id}/versions/{version}"
        | "/api/v1/app-lists/{id}/learnt"
        | "/api/v1/app-lists/{id}/files"
        | "/api/v1/app-control/catalog"
        | "/api/v1/app-control/suggest"
        | "/api/v1/app-control/replay"
        | "/api/v1/app-control/quiet"
        | "/api/v1/app-control/events"
        | "/api/v1/app-control/training"
        | "/api/v1/app-control/requests"
        | "/api/v1/devices/{id}/app-control"
            if get =>
        {
            "app_control.view"
        }
        "/api/v1/app-lists"
        | "/api/v1/app-lists/{id}"
        | "/api/v1/app-lists/{id}/entries"
        | "/api/v1/app-lists/{id}/entries/{eid}"
        | "/api/v1/app-lists/{id}/entries/{eid}/link"
        | "/api/v1/app-lists/{id}/entries/{eid}/feed"
        | "/api/v1/app-lists/{id}/publish"
        | "/api/v1/app-lists/{id}/rules"
        | "/api/v1/app-lists/{id}/rules/{rid}"
        | "/api/v1/app-lists/{id}/decisions"
        | "/api/v1/app-lists/{id}/learnt/{vid}"
        | "/api/v1/app-lists/{id}/files"
        | "/api/v1/app-lists/{id}/auto-approve" => "app_control.manage",
        "/api/v1/devices/{id}/app-control/training"
        | "/api/v1/devices/{id}/app-control/suspend" => "app_control.train",
        "/api/v1/app-control/requests/{rid}/approve"
        | "/api/v1/app-control/requests/{rid}/deny" => "app_control.exception",
        "/api/v1/usb/events" | "/api/v1/usb/models" | "/api/v1/usb/requests" if get => "usb.view",
        "/api/v1/usb/requests/{rid}/approve"
        | "/api/v1/usb/requests/{rid}/deny"
        | "/api/v1/devices/{id}/usb/allow"
        | "/api/v1/devices/{id}/usb/suspend" => "usb.manage",
        "/api/v1/scripts" | "/api/v1/scripts/{id}" => {
            if get {
                "script.view"
            } else {
                "script.edit"
            }
        }
        "/api/v1/scripts/{id}/versions" => "script.edit",
        "/api/v1/scripts/{id}/versions/{version}"
        | "/api/v1/scripts/runs"
        | "/api/v1/scripts/runs/{run_id}" => "script.view",
        "/api/v1/scripts/pending-approvals"
        | "/api/v1/scripts/{id}/versions/{version}/approve"
        | "/api/v1/scripts/{id}/versions/{version}/reject" => "script.approve",
        "/api/v1/scripts/{id}/run" | "/api/v1/scripts/runs/{run_id}/cancel" => "script.run",
        "/api/v1/devices/{id}/run-command" | "/api/v1/device-groups/{id}/run-command" => {
            "script.run_adhoc"
        }
        "/api/v1/removal-requests" => "device.view",
        "/api/v1/removal-requests/{id}/approve"
        | "/api/v1/removal-requests/{id}/decline"
        | "/api/v1/removal-requests/{id}/cancel" => "device.wipe",
        "/api/v1/admin-access" => "device.view",
        "/api/v1/admin-access/{rid}/approve"
        | "/api/v1/admin-access/{rid}/deny"
        | "/api/v1/admin-access/{rid}/revoke"
        | "/api/v1/devices/{id}/admin-access" => "device.admin_access",
        "/api/v1/devices/{id}/credentials/{account}/requests"
        | "/api/v1/credential-requests"
        | "/api/v1/credential-requests/{rid}/approve"
        | "/api/v1/credential-requests/{rid}/deny" => "secret.view_admin_password",
        "/api/v1/policies"
        | "/api/v1/policies/{id}"
        | "/api/v1/policies/{id}/draft"
        | "/api/v1/policies/{id}/versions/{version}" => {
            if get {
                "policy.view"
            } else {
                "policy.edit"
            }
        }
        "/api/v1/policies/{id}/versions" | "/api/v1/policies/{id}/draft/publish" => "policy.publish",
        "/api/v1/policies/{id}/setting-history" | "/api/v1/policies/{id}/unpublished" => {
            "policy.view"
        }
        // On every device group; the handler refuses callers limited to some groups.
        "/api/v1/policies/{id}/all-groups" => {
            if get {
                "policy.view"
            } else {
                "group.assign"
            }
        }
        // Stacked policies (docs/design/policy-stacking.md). Refreshing publishes only when asked,
        // and the handler then also checks policy.publish.
        "/api/v1/policies/{id}/dependencies" | "/api/v1/policy-templates/{id}/dependencies" => {
            "policy.view"
        }
        // Read-only, though a POST (the body is the stack to preview).
        "/api/v1/policy-stacks/resolve" => "policy.view",
        "/api/v1/policies/{id}/refresh-dependents"
        | "/api/v1/policy-templates/{id}/refresh-dependents" => "policy.edit",
        // Publishes the policy's next version with a tracked app in it.
        "/api/v1/app-updates/sources/{id}/add-to-policy"
        | "/api/v1/apps/{id}/add-to-policy"
        // The same for several apps; moving groups along also needs group.assign.
        | "/api/v1/apps/add-to-policy"
        | "/api/v1/apps/remove-from-policies"
        | "/api/v1/devices/{id}/helm-apps/manage"
        | "/api/v1/devices/{id}/container-images/manage"
        | "/api/v1/apps/{id}/waiting-policies/{policy_id}" => "policy.publish",
        // Puts the app on a block list, publishes it and the policies that use it (the handler
        // also checks group.assign before it moves groups).
        "/api/v1/apps/{id}/block" => "policy.publish",
        // Publishes the groups' policies with the app marked critical (or no longer); the handler
        // also checks group.assign and the caller's device-group scope.
        "/api/v1/apps/{id}/force-install" if get => "app.view",
        "/api/v1/apps/{id}/force-install" | "/api/v1/apps/{id}/force-install/end" => {
            "policy.publish"
        }
        // Puts the app on the allow lists (or takes it off), as for block.
        "/api/v1/apps/{id}/approve" => "policy.publish",
        // Pause, resume and roll back a rollout: approval rights; a rollback also moves groups,
        // so the handler checks group.assign as rollouts do.
        "/api/v1/app-updates/sources/{id}/pause"
        | "/api/v1/app-updates/sources/{id}/resume"
        | "/api/v1/app-updates/sources/{id}/versions/{version}/rollback" => "app.update.approve",
        // Which setting types devices report they can't run (counts and a few device names).
        "/api/v1/setting-types/support" => "device.view",
        // Read-only, though a POST (the body names the settings): docs/design/dependency-checks-and-automatic-setup.md.
        // The same for what a certificate says about itself (the policy editor).
        "/api/v1/readiness" | "/api/v1/certificates/inspect" => "policy.view",
        "/api/v1/setting-types" | "/api/v1/policy-templates" | "/api/v1/policy-templates/{id}" => {
            "setting.view"
        }
        // Global server settings: the handler also checks each setting's own permission
        // (`setting.edit` or the Owner-only `setting.edit_security`).
        "/api/v1/settings" => {
            if get {
                "setting.view"
            } else {
                "setting.edit"
            }
        }
        "/api/v1/settings/history" => "setting.view",
        // First-start setup steps and what each did (demo mode, the first-run wizard later).
        "/api/v1/setup" => "setting.view",
        // Banned client addresses: listed with the settings, lifted by Owners and Admins.
        "/api/v1/blocked-addresses" => "setting.view",
        "/api/v1/blocked-addresses/{address}" => "setting.edit",
        // Export holds the configuration (never secrets); import checks each setting again.
        "/api/v1/settings/export" | "/api/v1/settings/import" => "setting.edit",
        // Two-admin approval of security settings: deciding needs an Owner (the handler also
        // refuses the requester's own approval).
        "/api/v1/settings/requests" => "setting.view",
        // Device-side settings per group (the handlers also check the caller's group scope).
        "/api/v1/settings/groups/{id}" => {
            if get {
                "setting.view"
            } else {
                "setting.edit"
            }
        }
        "/api/v1/settings/devices/{id}" => "setting.view",
        "/api/v1/settings/requests/{id}/approve" | "/api/v1/settings/requests/{id}/deny" => {
            "setting.edit_security"
        }
        "/api/v1/admx" | "/api/v1/admx/{file}" => {
            if get {
                "policy.view"
            } else {
                "policy.edit"
            }
        }
        "/api/v1/admx/policies"
        | "/api/v1/admx/policies/{id}"
        | "/api/v1/admx/categories"
        | "/api/v1/admx/resolve" => "policy.view",
        "/api/v1/keys" | "/api/v1/key-manifests" | "/api/v1/key-manifests/draft" => {
            if get {
                "key.view"
            } else {
                "key.manage"
            }
        }
        "/api/v1/keys/unsigned" => "key.view",
        // Key operations waiting for a second admin (`key_approval.rs`).
        "/api/v1/key-requests" => "key.view",
        "/api/v1/key-requests/{id}/approve"
        | "/api/v1/key-requests/{id}/deny"
        | "/api/v1/keys/{kid}/activate"
        | "/api/v1/keys/{kid}/retire"
        | "/api/v1/keys/{kid}/revoke"
        | "/api/v1/key-manifests/trust-roots"
        | "/api/v1/key-manifests/offline-keys"
        | "/api/v1/key-manifests/publisher-keys" => "key.manage",
        "/api/v1/agent-releases/signed" => {
            if get {
                "app.view"
            } else {
                "agent_release.upload"
            }
        }
        "/api/v1/content" => {
            if get {
                "app.view"
            } else {
                "content.upload"
            }
        }
        // Branding images: policy authors upload what their policies show (images only).
        "/api/v1/content/images" => "policy.edit",
        "/api/v1/content/images/{sha256}" => "policy.view",
        "/api/v1/store-icons"
        | "/api/v1/store-icons/{set}/{kind}"
        | "/api/v1/store-icons/packs/{set}" => "policy.view",
        // Pass-through downloads: status for anyone who sees apps, Store for content uploaders.
        "/api/v1/content/pass-through" => "app.view",
        "/api/v1/content/{sha256}/store" => "content.upload",
        "/api/v1/apps" | "/api/v1/apps/{id}/icon" => "app.view",
        // Packages whose icon waits to be read.
        "/api/v1/package-jobs" | "/api/v1/package-jobs/{package}" => "app.view",
        "/api/v1/package-jobs/{package}/run" => "app.upload",
        "/api/v1/apps/{id}/family" => "app.upload",
        // An app's details (name, category, publisher, description): app managers edit them.
        "/api/v1/apps/{id}" => {
            if get {
                "app.view"
            } else {
                "app.upload"
            }
        }
        // Single sign-on for web apps (docs/design/identity-sso-and-sign-in-security.md).
        "/api/v1/sso/status" | "/api/v1/sso/templates" => "sso.apps.view",
        "/api/v1/sso/apps" | "/api/v1/sso/apps/{id}" => {
            if get {
                "sso.apps.view"
            } else {
                "sso.apps.manage"
            }
        }
        "/api/v1/sso/apps/{id}/secrets"
        | "/api/v1/sso/apps/{id}/secrets/{secret}"
        | "/api/v1/sso/apps/{id}/revoke-tokens" => "sso.apps.manage",
        "/api/v1/sso/sessions" => "sso.apps.view",
        "/api/v1/sso/sessions/{id}" | "/api/v1/end-users/{id}/sso/signout" => {
            "sso.sessions.manage"
        }
        "/api/v1/sso/keys" => "key.view",
        "/api/v1/sso/keys/{key}/next"
        | "/api/v1/sso/keys/{key}/emergency"
        | "/api/v1/sso/keys/{key}/activate"
        | "/api/v1/sso/keys/{key}/retire" => "key.manage",
        // Web app catalogue (docs/contracts/v1.md §28.7).
        "/api/v1/web-apps"
        | "/api/v1/web-apps/{id}"
        | "/api/v1/web-apps/{id}/icon"
        | "/api/v1/web-apps/{id}/icon/detect"
        | "/api/v1/web-apps/{id}/manifest" => {
            if get {
                "app.view"
            } else {
                "app.upload"
            }
        }
        // The package browser: reading what staging stored; a refresh makes staging read the
        // repository again.
        "/api/v1/app-feeds/{id}/packages"
        | "/api/v1/feed-packages"
        | "/api/v1/app-updates/suggest"
        | "/api/v1/app-updates/matches"
        | "/api/v1/app-updates/outdated"
        | "/api/v1/app-feeds/presets" => "app.view",
        "/api/v1/app-feeds/{id}/refresh" | "/api/v1/app-feeds/order" => "app.feed.manage",
        "/api/v1/app-feeds" | "/api/v1/app-feeds/{id}" => {
            if get {
                "app.view"
            } else {
                "app.feed.manage"
            }
        }
        "/api/v1/app-updates/sources" | "/api/v1/app-updates/sources/{id}" => {
            if get {
                "app.view"
            } else {
                "app.feed.manage"
            }
        }
        "/api/v1/app-updates/sources/{id}/versions/{version}/approve"
        | "/api/v1/app-updates/sources/{id}/versions/{version}/reject"
        | "/api/v1/app-updates/sources/{id}/versions/{version}/packages"
        | "/api/v1/app-updates/run"
        | "/api/v1/app-updates/versions/decide"
        | "/api/v1/app-updates/versions/rescan" => "app.update.approve",
        "/api/v1/app-updates/versions" | "/api/v1/app-updates/sources/{id}/dependencies" => {
            "app.view"
        }
        // A POST, since staging asks the feed; it changes nothing.
        "/api/v1/app-updates/sources/{id}/releases" => "app.view",
        "/api/v1/app-updates/sources/{id}/dependencies/track" => "app.feed.manage",
        "/api/v1/app-updates/sources/{id}/versions/{version}/scans" => "app.view",
        "/api/v1/store-requests" => "app.view",
        "/api/v1/store-requests/{id}/approve" | "/api/v1/store-requests/{id}/deny" => {
            "app.feed.manage"
        }
        "/api/v1/update-approvals" => {
            if get {
                "app.view"
            } else {
                "app.update.approve"
            }
        }
        "/api/v1/update-approvals/{id}" => "app.update.approve",
        // Firmware of Linux devices: as drivers.
        "/api/v1/firmware" | "/api/v1/firmware/{release_id}" => "app.view",
        "/api/v1/firmware/approve" | "/api/v1/firmware/files" => "app.update.approve",
        // Driver updates: read like apps, approve like other update approvals.
        "/api/v1/drivers" | "/api/v1/drivers/lookups" | "/api/v1/drivers/packages" => "app.view",
        // Linux and FreeBSD driver packages (docs/design/driver-updates-on-every-platform.md).
        "/api/v1/drivers/packages/links" => {
            if get {
                "app.view"
            } else {
                "app.update.approve"
            }
        }
        "/api/v1/drivers/packages/approve" | "/api/v1/drivers/packages/links/{id}" => {
            "app.update.approve"
        }
        "/api/v1/drivers/blocks/{id}" => "app.update.approve",
        // Removing a driver added by hand is as adding one; blocking decides on updates too.
        "/api/v1/drivers/{update_id}" | "/api/v1/drivers/blocks" => {
            if get {
                "app.view"
            } else {
                "app.update.approve"
            }
        }
        "/api/v1/drivers/{update_id}/approve"
        | "/api/v1/drivers/manual"
        | "/api/v1/drivers/inspect" => "app.update.approve",
        // Windows update catalog: read like apps, import and file mapping like approvals.
        "/api/v1/os-updates"
        | "/api/v1/os-updates/catalogs"
        | "/api/v1/os-updates/products"
        | "/api/v1/os-updates/{update_id}" => "app.view",
        "/api/v1/os-updates/import" | "/api/v1/os-updates/files" => "app.update.approve",
        // Its download from Microsoft, and that of update files: anyone who sees updates sees how
        // it goes.
        "/api/v1/os-updates/catalog-sync" | "/api/v1/os-updates/file-downloads" => {
            if get {
                "app.view"
            } else {
                "app.update.approve"
            }
        }
        // Policies on an older catalog; moving them publishes and assigns (the handler also checks
        // group.assign and the caller's group scope).
        "/api/v1/os-updates/catalog-policies" => {
            if get {
                "policy.view"
            } else {
                "policy.publish"
            }
        }
        // Backups: the list like settings; running one is the Owner's (it writes the whole
        // database to the backup target).
        "/api/v1/backups" => "setting.view",
        "/api/v1/backups/run" => "setting.edit_security",
        // Nightly cleanup: report and preview like settings, running it like changing them.
        "/api/v1/cleanup" | "/api/v1/cleanup/preview" => "setting.view",
        "/api/v1/cleanup/run" => "setting.edit",
        // Device reports waiting to be applied: reading like settings, Retry like changing them.
        "/api/v1/ingest" => "setting.view",
        "/api/v1/ingest/{id}/retry" => "setting.edit",
        // Storage budget: reading like settings; a check may delete unused files in prune mode.
        "/api/v1/storage" => "setting.view",
        "/api/v1/storage/check" => "setting.edit",
        // Log forwarding: its settings are Owner-only, and so is sending anything with them.
        "/api/v1/syslog" => "setting.view",
        "/api/v1/syslog/test" | "/api/v1/syslog/resend" => "setting.edit_security",
        // What each agent holds on its device: like the device list (group scope applies).
        "/api/v1/storage/devices" => "device.view",
        // Standing approvals: Owner and Admin (as feeds and tracked apps).
        "/api/v1/approval-rules" | "/api/v1/approval-rules/{id}" => {
            if get {
                "app.view"
            } else {
                "app.feed.manage"
            }
        }
        // Moving groups changes what devices install: the same as publishing a policy and
        // assigning it (the handler also checks group.assign and the caller's group scope).
        "/api/v1/app-updates/sources/{id}/rules/{group_id}"
        | "/api/v1/app-updates/sources/{id}/rollout"
        | "/api/v1/app-updates/update"
        // Urgent release: approve now and roll out now (the handler also checks
        // app.update.approve and group.assign).
        | "/api/v1/apps/urgent"
        | "/api/v1/app-updates/sources/{id}/versions/{version}/urgent" => "policy.publish",
        "/api/v1/installed-apps"
        | "/api/v1/installed-apps/devices"
        | "/api/v1/installed-apps/icon" => "device.view",
        "/api/v1/games" | "/api/v1/games/devices" => "device.view",
        "/api/v1/ports"
        | "/api/v1/ports/groups"
        | "/api/v1/ports/devices"
        | "/api/v1/ports/suggestions"
        | "/api/v1/devices/{id}/ports" => "device.view",
        "/api/v1/ports/review" => "policy.edit",
        // An app devices report, put into the catalog without a feed.
        "/api/v1/installed-apps/catalog" => "app.upload",
        "/api/v1/compliance/import" | "/api/v1/compliance/baselines/import" => "policy.edit",
        "/api/v1/dashboard"
        | "/api/v1/commands/failed"
        | "/api/v1/compliance/summary"
        | "/api/v1/compliance/trend"
        | "/api/v1/compliance/results"
        | "/api/v1/compliance/history"
        | "/api/v1/compliance/failing-rules"
        | "/api/v1/compliance/failing-rules/devices"
        | "/api/v1/compliance/frameworks"
        | "/api/v1/compliance/frameworks/{framework}"
        | "/api/v1/compliance/evidence" => "device.view",
        // Linking installed apps to feed packages (PLAN.md, "Installed apps linked to feed
        // packages"): searching makes staging reach the feeds, linking tracks a package.
        "/api/v1/installed-apps/links"
        | "/api/v1/installed-apps/lookups"
        | "/api/v1/installed-apps/lookups/{id}" => {
            if get {
                "app.view"
            } else {
                "app.feed.manage"
            }
        }
        // Publishes a policy that uninstalls the app (the handler also checks group.assign and the
        // caller's device-group scope before it moves groups).
        "/api/v1/installed-apps/remove" => "policy.publish",
        "/api/v1/removal-tools" => "app.view",
        "/api/v1/removal-tools/{tool}" => "app.feed.manage",
        // Matches are read-only, though a POST (the body names the apps).
        "/api/v1/installed-apps/matches" => "app.view",
        "/api/v1/app-updates/blocklist" => {
            if get {
                "app.view"
            } else {
                "app.feed.manage"
            }
        }
        "/api/v1/app-updates/blocklist/{id}"
        | "/api/v1/app-updates/sources/import"
        | "/api/v1/apps/approval-rule"
        | "/api/v1/app-updates/follow-approval" => "app.feed.manage",
        // Application templates: reading them is app.view; applying also checks policy.publish
        // and group.assign in the handler, since it publishes and assigns a policy.
        // Making, changing and deleting own templates needs what applying one needs first.
        "/api/v1/app-templates" | "/api/v1/app-templates/{id}" => {
            if get {
                "app.view"
            } else {
                "app.feed.manage"
            }
        }
        "/api/v1/app-templates/{id}/apply"
        | "/api/v1/app-templates/draft"
        | "/api/v1/app-templates/import" => "app.feed.manage",
        "/api/v1/app-templates/{id}/groups" => "group.view",
        "/api/v1/device-groups/{id}/app-templates" => "group.view",
        "/api/v1/security-tools"
        | "/api/v1/security-tools/devices"
        | "/api/v1/security-tools/gaps" => "device.view",
        // Windows services across the fleet (contract §26.4).
        "/api/v1/services" | "/api/v1/services/{name}/devices" => "device.view",
        "/api/v1/service-catalog" => "policy.view",
        "/api/v1/apps/android" | "/api/v1/apps/desktop" | "/api/v1/apps/archive" => "app.upload",
        // Installers fetched by their address: the same as an upload.
        "/api/v1/app-downloads" if get => "app.view",
        "/api/v1/app-downloads"
        | "/api/v1/app-downloads/{id}/cancel"
        | "/api/v1/app-downloads/{id}/add" => "app.upload",
        "/api/v1/app-downloads/{id}" => "app.view",
        // Agent and server updates (PLAN.md, "Agent and server updates from the console").
        "/api/v1/agent-updates" => "app.view",
        "/api/v1/deployments" => "app.view",
        "/api/v1/deployments/{kind}/{item}/promote"
        | "/api/v1/deployments/{kind}/{item}/rollout-now" => "app.update.approve",
        "/api/v1/agent-updates/groups/{id}"
        | "/api/v1/agent-updates/now"
        | "/api/v1/agent-updates/releases/{version}/halt"
        | "/api/v1/agent-updates/releases/{version}/resume"
        | "/api/v1/agent-updates/releases/{version}/promote"
        | "/api/v1/agent-updates/releases/{version}/rollout-now"
        | "/api/v1/agent-source/refresh"
        | "/api/v1/agent-source/bundle"
        | "/api/v1/agent-source/packages/{sha256}/fetch" => "agent_update.manage",
        "/api/v1/server-update" => {
            if get {
                "setting.view"
            } else {
                "server.update"
            }
        }
        "/api/v1/server-update/{id}/cancel"
        | "/api/v1/server-update/plan"
        | "/api/v1/server-update/{id}/report" => "server.update",
        // Google Play apps by package name (PLAN.md, "App catalog import from Google Play and
        // F-Droid"): listed like apps, added like uploads.
        "/api/v1/apps/play" => {
            if get {
                "app.view"
            } else {
                "app.upload"
            }
        }
        "/api/v1/agent-releases" => {
            if get {
                "app.view"
            } else {
                "agent_release.upload"
            }
        }
        "/api/v1/agent-releases/android" | "/api/v1/agent-releases/desktop" => {
            "agent_release.upload"
        }
        "/api/v1/api-tokens" | "/api/v1/api-tokens/{id}" => "token.manage",
        // Custom roles and the permission catalogue: Owners only.
        "/api/v1/roles"
        | "/api/v1/roles/{key}"
        | "/api/v1/roles/{key}/history"
        | "/api/v1/permissions"
        | "/api/v1/role-requests"
        | "/api/v1/role-requests/{id}/approve"
        | "/api/v1/role-requests/{id}/deny" => "role.manage",
        "/api/v1/audit" => "audit.view",
        "/api/v1/pki"
        | "/api/v1/pki/health"
        | "/api/v1/key-setup"
        | "/api/v1/key-encryption"
        | "/api/v1/code-signing"
        | "/api/v1/code-signing/files" => "key.view",
        "/api/v1/code-signing/renew"
        | "/api/v1/code-signing/sign-again"
        | "/api/v1/code-signing/stop-trusting"
        | "/api/v1/code-signing/trust-again" => "key.manage",
        "/api/v1/content/{sha256}/sign" => "app.upload",
        "/api/v1/upgrade" => "setting.view",
        "/api/v1/upgrade/acknowledge" => "setting.edit",
        // Publishes default policies; the handler also asks for what moving groups and changing
        // boot profiles needs.
        "/api/v1/upgrade/company-admin" => {
            if get {
                "policy.view"
            } else {
                "policy.publish"
            }
        }
        "/api/v1/upgrade/company-admin/not-now" => "setting.edit",
        "/api/v1/oidc"
        | "/api/v1/oidc/client-keys"
        | "/api/v1/oidc/client-keys/next"
        | "/api/v1/oidc/client-keys/{kid}/test"
        | "/api/v1/oidc/client-keys/{kid}/activate"
        | "/api/v1/oidc/client-keys/{kid}/retire" => "token.manage",
        "/api/v1/saml"
        | "/api/v1/saml/refresh"
        | "/api/v1/saml/sp-keys"
        | "/api/v1/saml/sp-keys/next"
        | "/api/v1/saml/sp-keys/{kid}/activate"
        | "/api/v1/saml/sp-keys/{kid}/retire" => "token.manage",
        "/api/v1/users"
        | "/api/v1/users/import"
        | "/api/v1/users/{id}"
        | "/api/v1/users/{id}/reset" => "token.manage",
        "/api/v1/break-glass"
        | "/api/v1/break-glass/password"
        | "/api/v1/break-glass/uses/{id}/confirm" => "user.break_glass",
        // Device users (PLAN.md, Device users). Assigning one to a device is
        // PATCH /devices/{id}, which also checks user.manage in the handler.
        "/api/v1/end-users" | "/api/v1/end-users/{id}" => {
            if get {
                "user.view"
            } else {
                "user.manage"
            }
        }
        "/api/v1/end-users/import" => "user.manage",
        // User groups (docs/design/user-groups.md): the handlers also refuse callers limited to
        // device groups, and changes of who is in a group with policies without group.assign.
        "/api/v1/user-groups" | "/api/v1/user-groups/{id}" => {
            if get {
                "user.view"
            } else {
                "user.manage"
            }
        }
        "/api/v1/user-groups/{id}/members" | "/api/v1/user-groups/{id}/mappings" => "user.manage",
        "/api/v1/user-groups/{id}/policies" => {
            if get {
                "group.view"
            } else {
                "group.assign"
            }
        }
        "/api/v1/user-groups/{id}/effective-policy" => "group.view",
        "/api/v1/identity-groups" | "/api/v1/end-users/{id}/user-groups" => "user.view",
        // The daily check of people's groups; turning it on is an Owner's setting.
        "/api/v1/directory-groups/check" => {
            if get {
                "user.view"
            } else {
                "user.manage"
            }
        }
        "/api/v1/end-users/{id}/password" => {
            if get {
                "user.view"
            } else {
                "user.manage"
            }
        }
        "/api/v1/devices/{id}/user-signin" => "device.view",
        // Remote password reset (contract §40): the handler also checks a fresh second factor, and
        // a second admin for administrator accounts.
        "/api/v1/devices/{id}/password-resets" if get => "device.view",
        "/api/v1/devices/{id}/password-resets"
        | "/api/v1/devices/{id}/password-resets/{rid}/approve"
        | "/api/v1/devices/{id}/password-resets/{rid}/deny" => "device.password_reset",
        // Sign-in factors of a device user (contract §35): the reset also needs a fresh second
        // factor, checked in the handler.
        "/api/v1/end-users/{id}/signin-factors" => "user.view",
        "/api/v1/end-users/{id}/signin-factors/reset" => "end_user.factors.manage",
        // The same for every holder on one device (local accounts without a device user too).
        "/api/v1/devices/{id}/signin-factors" => "device.view",
        "/api/v1/devices/{id}/signin-factors/reset" => "end_user.factors.manage",
        // Hardware tokens (contract §35.8): importing seeds is Owner and Admin only.
        "/api/v1/signin-tokens" => "user.view",
        "/api/v1/signin-tokens/import" => "end_user.tokens.import",
        "/api/v1/signin-tokens/{id}/assign" => "end_user.factors.manage",
        "/api/v1/signin-tokens/{id}/unassign" => "end_user.factors.manage",
        "/api/v1/signin-tokens/{id}/retire" => "end_user.factors.manage",
        // Settings sync (docs/design/user-settings-sync.md): the server holds only ciphertext.
        "/api/v1/user-sync" => "user_sync.view",
        "/api/v1/end-users/{id}/user-sync" | "/api/v1/devices/{id}/user-sync/links" => {
            if get {
                "user_sync.view"
            } else {
                "user_sync.manage"
            }
        }
        "/api/v1/end-users/{id}/user-sync/limit"
        | "/api/v1/end-users/{id}/user-sync/link-codes"
        | "/api/v1/device-groups/{id}/user-sync/limit" => "user_sync.manage",
        "/api/v1/user-sync/apps" | "/api/v1/user-sync/apps/{id}" => {
            if get {
                "user_sync.view"
            } else {
                "user_sync.manage_apps"
            }
        }
        "/api/v1/me/factors" | "/api/v1/me/factors/{id}" | "/api/v1/me/factors/{id}/confirm" => {
            "session"
        }
        "/api/v1/pki/roots"
        | "/api/v1/pki/roots/{id}/activate"
        | "/api/v1/pki/roots/{id}/retire"
        | "/api/v1/pki/intermediates"
        | "/api/v1/pki/intermediates/{id}/certificate"
        | "/api/v1/pki/intermediates/{id}/withdraw"
        | "/api/v1/pki/intermediates/{id}/block"
        | "/api/v1/pki/intermediates/{id}/unblock" => "key.manage",
        // Network boot (PLAN.md, Network boot installs and recovery): approving a machine or
        // arming a reinstall wipes a disk, so those need boot.approve.
        "/api/v1/boot/images"
        | "/api/v1/boot/images/{id}"
        | "/api/v1/boot/image-presets"
        | "/api/v1/boot/folder"
        | "/api/v1/boot/downloads"
        | "/api/v1/boot/profiles"
        | "/api/v1/boot/profiles/{id}"
        | "/api/v1/boot/hosts"
        | "/api/v1/boot/hosts/assign"
        | "/api/v1/boot/hosts/import"
        | "/api/v1/boot/hosts/{id}"
        | "/api/v1/boot/codes"
        | "/api/v1/boot/codes/{id}" => {
            if get {
                "boot.view"
            } else {
                "boot.manage"
            }
        }
        "/api/v1/devices/{id}/reinstall" if get => "boot.view",
        "/api/v1/boot/managed-admin" => "boot.view",
        "/api/v1/boot/pairings" | "/api/v1/boot/sessions" | "/api/v1/boot/sessions/{id}" => {
            "boot.view"
        }
        "/api/v1/boot/pairings/{id}/approve"
        | "/api/v1/boot/pairings/{id}/reject"
        | "/api/v1/boot/sessions/{id}/cancel"
        | "/api/v1/devices/{id}/reinstall" => "boot.approve",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_roles_follow_the_plan() {
        assert!(Role::Owner.grants("key.manage"));
        assert!(!Role::Admin.grants("key.manage"));
        assert!(!Role::Admin.grants("token.manage"));
        assert!(Role::Helpdesk.grants("device.command") && !Role::Helpdesk.grants("device.wipe"));
        assert!(!Role::Helpdesk.grants("policy.publish"));
        assert!(
            Role::PolicyAuthor.grants("policy.edit")
                && !Role::PolicyAuthor.grants("policy.publish")
        );
        assert!(!Role::ReadOnly.grants("policy.edit") && Role::ReadOnly.grants("device.view"));
        assert!(Role::Auditor.grants("audit.view") && !Role::Auditor.grants("device.command"));
        assert!(Role::Helpdesk.grants("secret.view_admin_password"));
        assert!(!Role::ReadOnly.grants("secret.view_admin_password"));
        assert!(!Role::Auditor.grants("secret.view_admin_password"));
        assert!(Role::Helpdesk.grants("secret.view_recovery_key"));
        assert!(Role::Admin.grants("secret.view_recovery_key"));
        assert!(!Role::ReadOnly.grants("secret.view_recovery_key"));
        // Break-glass codes (contract §27.3): Owner and Admin only.
        assert!(Role::Owner.grants("secret.view_breakglass"));
        assert!(Role::Admin.grants("secret.view_breakglass"));
        assert!(!Role::Helpdesk.grants("secret.view_breakglass"));
        assert!(Role::Helpdesk.grants("end_user.factors.manage"));
        assert!(!Role::Auditor.grants("end_user.factors.manage"));
        assert!(Role::Admin.grants("end_user.tokens.import"));
        assert!(!Role::Helpdesk.grants("end_user.tokens.import"));
        assert!(Role::Helpdesk.grants("device.password_reset"));
        assert!(Role::Admin.grants("device.password_reset"));
        assert!(!Role::Auditor.grants("device.password_reset"));
        assert!(!Role::PolicyAuthor.grants("device.password_reset"));
        // Installing packages on devices (contract §48): Owner and Admin only.
        assert!(
            Role::Helpdesk.grants("device.reconnect") && Role::Admin.grants("device.reconnect")
        );
        assert!(!Role::Auditor.grants("device.reconnect"));
        assert!(!Role::PolicyAuthor.grants("device.reconnect"));
        assert!(Role::Owner.grants("device.setup") && Role::Admin.grants("device.setup"));
        assert!(!Role::Helpdesk.grants("device.setup"));
        assert!(!Role::PolicyAuthor.grants("device.setup"));
        assert!(Role::Helpdesk.grants("device.admin_access"));
        assert!(Role::Admin.grants("device.admin_access"));
        assert!(!Role::Auditor.grants("device.admin_access"));
        assert!(!Role::PolicyAuthor.grants("device.admin_access"));
        assert!(
            Role::AppManager.grants("app.update.approve")
                && !Role::AppManager.grants("app.feed.manage")
                && !Role::AppManager.grants("policy.publish")
                && Role::Admin.grants("app.feed.manage")
        );
        assert!(
            !Role::Helpdesk.grants("app.update.approve")
                && !Role::PolicyAuthor.grants("app.feed.manage")
        );
        assert!(Role::Helpdesk.grants("boot.approve") && !Role::Helpdesk.grants("boot.manage"));
        assert!(Role::ReadOnly.grants("boot.view") && !Role::ReadOnly.grants("boot.approve"));
        assert!(Role::Admin.grants("boot.manage"));
        assert!(Role::Admin.grants("setting.edit") && !Role::Admin.grants("setting.edit_security"));
        assert!(Role::Owner.grants("setting.edit_security"));
        assert!(Role::ReadOnly.grants("setting.view") && !Role::ReadOnly.grants("setting.edit"));
        assert!(!Role::Helpdesk.grants("setting.edit") && !Role::AppManager.grants("setting.edit"));
        for r in Role::ALL {
            assert_eq!(Role::parse(r.as_str()), Some(r));
        }
    }

    #[test]
    fn custom_roles_never_hold_owner_rights() {
        for p in [
            "*",
            "role.manage",
            "user.break_glass",
            "user.impersonate",
            "token.manage",
            "key.manage",
            "setting.edit_security",
            "server.update",
            "session",
            "no.such",
        ] {
            assert!(!assignable(p), "{p}");
            // Even if the database held it.
            let r = CallerRole::Custom {
                key: "custom:x".into(),
                name: "X".into(),
                permissions: vec![p.into(), "device.view".into()],
            };
            assert!(!r.grants(p), "{p}");
            assert!(r.grants("device.view") && !r.grants("device.wipe"));
            assert_eq!(r.permissions(), ["device.view"]);
        }
        assert!(CallerRole::from(Role::Owner).grants("role.manage"));
        assert!(!CallerRole::from(Role::Admin).grants("role.manage"));
    }

    #[test]
    fn unknown_routes_have_no_permission() {
        assert_eq!(required(&Method::GET, "/api/v1/nope"), None);
        assert_eq!(
            required(&Method::POST, "/api/v1/policies/{id}/versions"),
            Some("policy.publish")
        );
        assert_eq!(
            required(&Method::GET, "/api/v1/policies/{id}"),
            Some("policy.view")
        );
    }
}
