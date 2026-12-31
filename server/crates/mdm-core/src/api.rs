// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Wire contract for `/device/v1` (enrollment, check-in, inventory).
//!
//! Compatibility rules within a version (see `versions`): fields are only ever
//! added, new request fields are optional with a default, and unknown fields
//! are ignored on both sides (no `deny_unknown_fields`), and unknown enum
//! values map to an explicit `Unknown` case, so an older agent and a newer
//! server, or the reverse, still understand each other.

use crate::envelope::{Envelope, RootKey};
use crate::policy::{CommandStatus, SettingState};
use crate::{DeviceStatus, Platform};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// `POST /device/v1/enroll`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// Enrollment token. Empty when `signin_ticket` is given (the ticket names the token the
    /// sign-in request was made with).
    #[serde(default)]
    pub token: String,
    pub platform: Platform,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub agent_version: Option<String>,
    /// Full inventory sent at enrollment (PLAN.md: "a full inventory at enrollment").
    #[serde(default)]
    pub inventory: Option<InventoryReport>,
    /// What the bootstrap script detected (`os=linux;distro=ubuntu;…`),
    /// recorded with the token use. Absent for non-script enrollments.
    #[serde(default)]
    pub detected: Option<String>,
    /// Android: `fully_managed`, `byod_work_profile` or `cope_work_profile`.
    #[serde(default)]
    pub management_mode: Option<String>,
    /// PKCS#10 request (PEM or base64 DER) for the device identity certificate; the key stays on
    /// the device (Keystore, TPM). Absent: the device gets only the interim bearer credential.
    #[serde(default)]
    pub csr: Option<String>,
    /// One-time ticket of an approved sign-in request (`purpose` `enroll`) instead of a token:
    /// the device enrolls for the person who signed in (contract §34). Older servers ignore it and
    /// refuse the empty token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signin_ticket: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub device_id: Uuid,
    pub tenant_id: Uuid,
    pub status: DeviceStatus,
    /// Interim bearer credential, shown once. Replaced by an mTLS client
    /// certificate from `mdm-pki` in a later step.
    pub device_credential: String,
    /// Tenant trust roots the agent pins (docs/contracts/v1.md §7). The agent
    /// must check `key_manifest` against them before storing anything.
    #[serde(default)]
    pub trust_roots: Vec<RootKey>,
    #[serde(default)]
    pub key_manifest: Option<Envelope>,
    /// Per-device offline-unlock secret, base64url of 32 bytes.
    #[serde(default)]
    pub offline_secret: Option<String>,
    #[serde(default)]
    pub poll_interval_secs: Option<u32>,
    /// Device identity certificate, then its intermediate (PEM), when a CSR was sent and the
    /// device identity CA is set up.
    #[serde(default)]
    pub certificate_chain: Vec<String>,
    /// Root CA certificates (PEM) the agent checks against its pin and installs as trusted.
    #[serde(default)]
    pub root_cas: Vec<String>,
    /// Enrollment by sign-in ticket: the device user the device was assigned to (contract §34).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<SigninUser>,
}

/// `POST /device/v1/inventory`, and optionally inside [`EnrollRequest`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InventoryReport {
    /// When the agent collected the data (device clock). Defaults to the
    /// server's receive time.
    #[serde(default)]
    pub observed_at: Option<DateTime<Utc>>,
    /// Section name → data. Only changed sections need to be sent.
    pub sections: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventoryReportResponse {
    pub changed: Vec<String>,
    pub unchanged: Vec<String>,
    /// The server's hash for every stored section, so the agent can skip
    /// unchanged sections next time.
    pub hashes: BTreeMap<String, String>,
    /// Sections this server doesn't know and skipped (must-ignore), e.g. a section a newer
    /// agent sends. Absent from older servers, which refuse such a report instead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored: Vec<String>,
    /// Icons from the app list the server doesn't have, by SHA-256: the agent sends each to
    /// `PUT /device/v1/app-icons/{sha256}`. Absent from older servers, which never ask.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub icons_wanted: Vec<String>,
}

/// `GET /device/v1/app-icons`: what the server still wants, after the agent sent some.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IconsWanted {
    #[serde(default)]
    pub icons_wanted: Vec<String>,
}

/// `POST /device/v1/checkin`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckinResponse {
    pub device_id: Uuid,
    pub status: DeviceStatus,
    pub server_time: DateTime<Utc>,
    pub inventory_hashes: BTreeMap<String, String>,
    /// Latest key manifest version; the agent fetches the manifest when it
    /// holds an older one. `None` until a manifest has been published.
    #[serde(default)]
    pub key_manifest_version: Option<i64>,
    /// Set when the device should rotate its credential (for example after
    /// the server's credential policy changed). Older agents ignore it.
    #[serde(default)]
    pub rotate_credential: bool,
}

/// `POST /device/v1/certificate/renew` (with the current certificate or credential).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewRequest {
    pub csr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewResponse {
    pub certificate_chain: Vec<String>,
    pub not_after: DateTime<Utc>,
}

/// `POST /device/v1/credential/rotate`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateCredentialResponse {
    pub device_credential: String,
    /// Until then the previous credential keeps working, in case this
    /// response is lost. It stops working as soon as the new one is used.
    pub previous_valid_until: DateTime<Utc>,
}

/// `GET /device/v1/sync?km=<held manifest version>&cursor=<opaque>`
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncQuery {
    #[serde(default)]
    pub km: Option<i64>,
    #[serde(default)]
    pub cursor: Option<String>,
    /// Version of the list of trusted roots the agent is done with (0: none); agents that don't
    /// know the list leave it out (contract §50).
    #[serde(default)]
    pub st: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncResponse {
    pub server_time: DateTime<Utc>,
    /// Manifests after the one the agent holds, oldest first.
    #[serde(default)]
    pub key_manifests: Vec<Envelope>,
    #[serde(default)]
    pub group_manifests: Vec<Envelope>,
    /// Every group the device is in now, signed for this device (`group_membership@1`, contract
    /// §7, 26.12.17): the agent drops the manifests it holds for any other group, so a device moved
    /// out of a group stops applying its policies. Only on a full sync answer from a server that
    /// can sign; absent on the recovery path and from older servers, where the agent keeps what it
    /// holds, as it does with a list that fails to verify, names another device or is older than
    /// the last one it took.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_membership: Option<Envelope>,
    /// Every policy version the group manifests reference.
    #[serde(default)]
    pub policies: Vec<Envelope>,
    /// Pending commands, oldest first. Repeated until acknowledged.
    #[serde(default)]
    pub commands: Vec<Envelope>,
    pub cursor: String,
    pub poll_interval_secs: u32,
    /// A newer list of trusted roots (`server_trust@1`, contract §50), only for agents that sent
    /// `st`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_trust: Option<Envelope>,
}

/// Capability in the `mdm` inventory section (`capabilities`, contract §21): the agent honours
/// `params.settings: "keep"` on `unenroll`. Older agents don't list it and would remove every
/// setting, so the server refuses `keep` for them.
pub const CAP_UNENROLL_KEEP_SETTINGS: &str = "unenroll_keep_settings";

/// Capability: the agent understands the `update_agent` command (contract §14). Older agents get
/// a `sync` instead and find the update at their next hourly check.
pub const CAP_UPDATE_AGENT_COMMAND: &str = "update_agent_command";
/// Takes agent versions from the publisher's index itself, when the key manifest lists the
/// publisher's key (docs/contracts/v1.md §14.1).
pub const CAP_PUBLISHER_RELEASES: &str = "publisher_releases";
/// Also takes them through MyDM's publisher key built into it, without that key in the key
/// manifest (`updates::BUILTIN_PUBLISHER_KEYS`, docs/contracts/v1.md §14.1).
pub const CAP_BUILTIN_PUBLISHER: &str = "publisher_releases_builtin";

/// Capability: the agent knows `existing` and `disable_builtin` in `desktop.credential_rotation@1`.
/// Older agents ignore both, so they would take over an account of the name that is already there
/// and leave the built-in Windows Administrator enabled (contract §13).
pub const CAP_ACCOUNT_EXISTING: &str = "account_existing";

/// Whether an `mdm` inventory section lists a capability (absent list: none).
pub fn has_capability(mdm_section: &serde_json::Value, cap: &str) -> bool {
    mdm_section["capabilities"]
        .as_array()
        .is_some_and(|a| a.iter().any(|c| c.as_str() == Some(cap)))
}

/// `POST /device/v1/acks`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckRequest {
    pub results: Vec<CommandResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandResult {
    pub command_id: Uuid,
    pub status: CommandStatus,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckResponse {
    pub accepted: usize,
}

/// `POST /device/v1/reports`
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ComplianceReport {
    #[serde(default)]
    pub observed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub merged_policy_sha256: Option<String>,
    #[serde(default)]
    pub settings: Vec<SettingReport>,
    #[serde(default)]
    pub events: Vec<DeviceEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingReport {
    #[serde(rename = "type")]
    pub setting_type: String,
    #[serde(default = "default_id")]
    pub id: String,
    #[serde(default)]
    pub scope: crate::policy::Scope,
    pub state: SettingState,
    #[serde(default)]
    pub detail: Option<String>,
}

fn default_id() -> String {
    "default".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    pub at: DateTime<Utc>,
    #[serde(default)]
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportResponse {
    pub report_id: i64,
    /// Whether the reported merged-policy hash matches what the server expects.
    #[serde(default)]
    pub policy_in_sync: Option<bool>,
}

/// `POST /device/v1/enroll/signin-requests` (before enrollment, with an enrollment token) and
/// `POST /device/v1/signin-requests` (an enrolled device): ask for a person to sign in on the web
/// page of the sign-in broker (contract §34; docs/design/identity-sso-and-sign-in-security.md).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SigninRequestCreate {
    /// `enroll` (before enrollment) or `bind_user` (an enrolled device names its user).
    #[serde(default)]
    pub purpose: String,
    /// Before enrollment: the enrollment token (checked, used only when the device enrolls).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_token: Option<String>,
    /// Before enrollment: what the device is, shown on the approval page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// Loopback address (`http://127.0.0.1:<port>/…`, `http://[::1]:<port>/…`,
    /// `http://localhost:<port>/…`) the browser goes back to after the decision, with
    /// `?status=approved|denied`. Never carries the ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
}

/// The answer to [`SigninRequestCreate`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigninRequestCreated {
    pub id: Uuid,
    /// 8 characters without look-alikes, shown as `ABCD-EFGH`.
    pub code: String,
    /// `https://<server>/s/<code>`: open it, or show it as a QR code.
    pub url: String,
    pub expires_at: DateTime<Utc>,
    /// Before enrollment: the bearer secret to poll with (shown once).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_key: Option<String>,
    /// How often to poll.
    #[serde(default)]
    pub interval_secs: u32,
}

/// The person a ticket names.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SigninUser {
    /// The device user, once the ticket is used (enrollment or `signin-tickets`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    /// The identity provider's subject (`oid:<tid>:<oid>` for Entra ID).
    pub subject: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Groups and app roles from the identity provider.
    #[serde(default)]
    pub groups: Vec<String>,
}

/// `GET /device/v1/enroll/signin-requests/{id}` (with the poll key) or
/// `GET /device/v1/signin-requests/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigninRequestStatus {
    /// `pending`, `authenticated` (signed in, not decided yet), `approved`, `denied`, `expired`
    /// or `used`; newer values may come.
    pub status: String,
    /// Once, in the first answer after the approval: the one-time ticket (2 minutes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_expires_at: Option<DateTime<Utc>>,
    /// Who signed in, with the ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<SigninUser>,
}

/// `POST /device/v1/signin-tickets`: an enrolled device uses a ticket of its own request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigninTicketUse {
    pub ticket: String,
}

/// `GET /device/v1/key-manifests?after=<version>`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyManifestsResponse {
    pub key_manifests: Vec<Envelope>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_are_ignored() {
        // A newer agent may send fields this server does not know yet.
        let req: EnrollRequest = serde_json::from_value(serde_json::json!({
            "token": "t", "platform": "linux", "future_field": {"x": 1}
        }))
        .unwrap();
        assert_eq!(req.platform, Platform::Linux);
        // An older agent reading a newer response: extra fields are fine.
        let resp: CheckinResponse = serde_json::from_value(serde_json::json!({
            "device_id": "00000000-0000-0000-0000-000000000001", "status": "active",
            "server_time": "2026-11-25T00:00:00Z", "inventory_hashes": {}, "something_new": true
        }))
        .unwrap();
        assert!(!resp.rotate_credential);
    }
}
