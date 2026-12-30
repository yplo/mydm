// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Install plans and short-lived approvals (`plan_approval@1`, docs/contracts/v1.md §38;
//! docs/design/policy-drafts-and-install-plans.md, "B. Install plans").
//!
//! Before installing new package versions a device sends `POST /device/v1/install-plans` with the
//! items it is about to install and the hash of the merged policy it holds. The server answers
//! with a `plan_approval` envelope signed by the **command** key that splits the items into
//! `approved` and `held`. The answer can only narrow what the signed policy allows: an item is
//! installed only when the policy names it *and* the approval does.
//!
//! Shared by the server and the Windows/Linux/FreeBSD agent; the Android twin is
//! `android/core` `InstallPlan`, checked against `schema/test-vectors/install-plan.json`.
//! [`named_items`] is the one place that says which items a merged policy names, so the agent
//! builds its plan and the server checks it from the same rule.

use crate::envelope::{parse_payload, unb64, Envelope, TrustStore, VerifyError};
use crate::keys::PayloadType;
use crate::policy::Setting;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use uuid::Uuid;

/// The device API route.
pub const PATH: &str = "/device/v1/install-plans";
/// The setting type of §38.1.
pub const SETTING: &str = "mdm.install_plan@1";
/// Payload format.
pub const FORMAT: &str = "plan_approval@1";
/// Request version.
pub const VERSION: u32 = 1;
/// Most items in one plan; the agent splits longer lists.
pub const MAX_ITEMS: usize = 200;
/// `approval_hours`: default and bounds.
pub const DEFAULT_APPROVAL_HOURS: u32 = 24;
pub const MIN_APPROVAL_HOURS: u32 = 1;
pub const MAX_APPROVAL_HOURS: u32 = 168;
/// Default for the server setting `install_plans.max_per_device_hour`.
pub const DEFAULT_MAX_PER_DEVICE_HOUR: i64 = 12;
/// Nonce length in bytes, before base64url (as for signed time, §33).
pub const NONCE_MIN: usize = 16;
pub const NONCE_MAX: usize = 64;
/// Longest `id` and `version` accepted.
pub const MAX_FIELD: usize = 512;

/// What an item is. Unknown values map to [`Kind::Unknown`] (must-ignore).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// `desktop.applications@1`, `desktop.runtime@1`, `linux.apk_package@1`, `freebsd.pkg_package@1`.
    App,
    /// `desktop.store_app@1`.
    StoreApp,
    /// `desktop.app_upgrade@1`.
    AppUpgrade,
    /// An update of `windows.updates@1` `install`.
    OsUpdate,
    /// A driver of `windows.driver_updates@1`.
    Driver,
    /// A firmware of `linux.firmware_updates@1`, by its release ID.
    Firmware,
    /// `android.applications@1` with an APK.
    AndroidApp,
    /// The agent's own update (§14).
    Agent,
    #[serde(other)]
    Unknown,
}

/// `mode` of `mdm.install_plan@1`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Don't ask (today's behaviour; the default).
    #[default]
    Off,
    /// Ask; without a usable answer go on within the signed policy.
    Prefer,
    /// Install a new version only with a valid approval.
    Require,
    /// A later value: treated as `prefer` (asks, never blocks an offline device).
    #[serde(other)]
    Unknown,
}

/// The value of `mdm.install_plan@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallPlanSetting {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default = "default_hours")]
    pub approval_hours: u32,
}

fn default_hours() -> u32 {
    DEFAULT_APPROVAL_HOURS
}

impl Default for InstallPlanSetting {
    fn default() -> Self {
        InstallPlanSetting {
            mode: Mode::Off,
            approval_hours: DEFAULT_APPROVAL_HOURS,
        }
    }
}

impl InstallPlanSetting {
    /// The setting as the merged policy carries it (the first `mdm.install_plan@1`), or the
    /// default. A value that doesn't parse counts as the default.
    pub fn from_settings<'a>(settings: impl IntoIterator<Item = &'a Setting>) -> Self {
        settings
            .into_iter()
            .find(|s| s.setting_type == SETTING)
            .and_then(|s| serde_json::from_value(s.value.clone()).ok())
            .unwrap_or_default()
    }
    /// `approval_hours` within its bounds.
    pub fn hours(&self) -> u32 {
        self.approval_hours
            .clamp(MIN_APPROVAL_HOURS, MAX_APPROVAL_HOURS)
    }
    /// Whether the agent asks at all.
    pub fn asks(&self) -> bool {
        self.mode != Mode::Off
    }
    /// Whether no usable answer holds new versions.
    pub fn requires(&self) -> bool {
        self.mode == Mode::Require
    }
}

/// One item of a plan.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PlanItem {
    pub kind: Kind,
    /// The setting's `id` for apps, the update ID for Windows updates and drivers, the package
    /// key for the agent.
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Lower-case hex SHA-256 of the content-store file, where the item is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

impl PlanItem {
    /// What identifies the item in an answer (the size is informational).
    pub fn key(&self) -> (Kind, &str, Option<&str>, Option<&str>) {
        (
            self.kind,
            self.id.as_str(),
            self.version.as_deref(),
            self.sha256.as_deref(),
        )
    }
}

/// `POST /device/v1/install-plans` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanRequest {
    #[serde(default = "one")]
    pub v: u32,
    pub nonce: String,
    pub merged_policy_sha256: String,
    pub items: Vec<PlanItem>,
}

fn one() -> u32 {
    VERSION
}

/// The answer: one envelope of type `plan_approval`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanResponse {
    pub approval: Envelope,
}

/// Why an item is held. Unknown values map to [`HoldReason::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldReason {
    StalePolicy,
    NotInPolicy,
    NotApproved,
    ApprovalRevoked,
    RolloutHalted,
    NotYet,
    WrongArchitecture,
    #[serde(other)]
    Unknown,
}

impl HoldReason {
    /// Plain words for the device's report (`pending` detail).
    pub fn describe(self) -> &'static str {
        match self {
            HoldReason::StalePolicy => {
                "the server has a newer policy for this device; syncing first"
            }
            HoldReason::NotInPolicy => "the server's policy does not name this version",
            HoldReason::NotApproved => "this version is not approved yet",
            HoldReason::ApprovalRevoked => "the approval of this version was withdrawn",
            HoldReason::RolloutHalted => "the rollout of this version is halted",
            HoldReason::NotYet => "this device's turn in the rollout has not come yet",
            HoldReason::WrongArchitecture => "this package is for another processor",
            HoldReason::Unknown => "the server held this install",
        }
    }
}

/// A held item in the answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeldItem {
    #[serde(flatten)]
    pub item: PlanItem,
    pub reason: HoldReason,
    /// For `not_yet`: when to ask again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<DateTime<Utc>>,
}

/// The signed payload (`plan_approval@1`). Readers ignore unknown fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanApproval {
    pub format: String,
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub nonce: String,
    pub merged_policy_sha256: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub approved: Vec<PlanItem>,
    pub held: Vec<HeldItem>,
}

/// Whether a nonce is base64url of 16 to 64 bytes.
pub fn valid_nonce(nonce: &str) -> bool {
    nonce.len() <= 100 && unb64(nonce).is_some_and(|b| (NONCE_MIN..=NONCE_MAX).contains(&b.len()))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The server's check of a plan's shape (`400` with this message otherwise).
pub fn validate(req: &PlanRequest) -> Result<(), String> {
    if req.v != VERSION {
        return Err(format!("unsupported plan version {}", req.v));
    }
    if !valid_nonce(&req.nonce) {
        return Err("`nonce` must be base64url of 16 to 64 bytes".into());
    }
    if !is_hex64(&req.merged_policy_sha256) {
        return Err("`merged_policy_sha256` must be 64 lower-case hex digits".into());
    }
    if req.items.is_empty() {
        return Err("a plan has at least one item".into());
    }
    if req.items.len() > MAX_ITEMS {
        return Err(format!("a plan has at most {MAX_ITEMS} items"));
    }
    let mut seen = BTreeSet::new();
    for i in &req.items {
        if i.id.is_empty() || i.id.len() > MAX_FIELD {
            return Err("an item's `id` must be 1 to 512 characters".into());
        }
        if i.version.as_ref().is_some_and(|v| v.len() > MAX_FIELD) {
            return Err("an item's `version` is at most 512 characters".into());
        }
        if i.sha256.as_deref().is_some_and(|h| !is_hex64(h)) {
            return Err("an item's `sha256` must be 64 lower-case hex digits".into());
        }
        if !seen.insert(i.key()) {
            return Err("an item is listed twice".into());
        }
    }
    Ok(())
}

fn text(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn hash(v: &Value) -> Option<String> {
    v.get("sha256")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
}

fn size(v: &Value) -> Option<u64> {
    v.get("size").and_then(Value::as_u64)
}

/// The plan item ID of a `desktop.driver_package@1` value: the approval it was written from
/// (`mdm.approval`, `pkg:<feed>:<package>:<version>`, the `update_approvals` item the server
/// checks), else `pkg:<package>:<version>`, which no approval carries, so the server holds it as
/// not approved (docs/design/driver-updates-on-every-platform.md). Agent and server both use this.
pub fn driver_package_item(v: &Value) -> Option<String> {
    if let Some(a) = v
        .get("mdm")
        .and_then(|m| m.get("approval"))
        .and_then(Value::as_str)
        .filter(|a| a.starts_with("pkg:"))
    {
        return Some(a.to_string());
    }
    Some(format!(
        "pkg:{}:{}",
        text(v, "package_name")?,
        text(v, "version")?
    ))
}

/// The installable items a list of (merged) settings names, in a stable order. Removals
/// (`action` `remove`/`absent`), Play-only Android apps and settings without a package are left
/// out: plans are only about installing a version.
pub fn named_items<'a>(settings: impl IntoIterator<Item = &'a Setting>) -> Vec<PlanItem> {
    let mut out = BTreeSet::new();
    for s in settings {
        let v = &s.value;
        let removing = matches!(
            v.get("action").and_then(Value::as_str),
            Some("remove" | "absent" | "uninstall")
        );
        let mdm = v.get("mdm").cloned().unwrap_or(Value::Null);
        let app = |kind: Kind, version: Option<String>| PlanItem {
            kind,
            id: s.id.clone(),
            version,
            sha256: hash(&mdm),
            size: size(&mdm),
        };
        match s.setting_type.as_str() {
            "desktop.applications@1"
            | "desktop.runtime@1"
            | "linux.k3s@1"
            | "linux.apk_package@1"
            | "freebsd.pkg_package@1"
            | "windows.archive_app@1"
            | "windows.msix_app@1"
                if !removing && hash(&mdm).is_some() =>
            {
                out.insert(app(Kind::App, text(v, "version")));
            }
            "desktop.store_app@1" if hash(&mdm).is_some() => {
                out.insert(app(Kind::StoreApp, text(v, "version")));
            }
            "desktop.app_upgrade@1" | "windows.vm_guest_app@1" | "linux.helm_release@1"
                if hash(&mdm).is_some() =>
            {
                out.insert(app(Kind::AppUpgrade, text(v, "version")));
            }
            // A container's image: its version is the tracked image's, under `mdm`.
            "linux.container_update@1" if hash(&mdm).is_some() => {
                out.insert(app(Kind::AppUpgrade, text(&mdm, "version")));
            }
            "android.applications@1" if hash(&mdm).is_some() => {
                let removing = matches!(
                    v.get("installType").and_then(Value::as_str),
                    Some("BLOCKED")
                );
                if !removing {
                    out.insert(app(Kind::AndroidApp, text(&mdm, "versionCode")));
                }
            }
            "windows.updates@1" => {
                for u in v
                    .get("install")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(id) = text(u, "update_id") {
                        out.insert(PlanItem {
                            kind: Kind::OsUpdate,
                            id: id.to_ascii_lowercase(),
                            version: None,
                            sha256: None,
                            size: None,
                        });
                    }
                }
            }
            // Linux and FreeBSD driver packages (docs/design/driver-updates-on-every-platform.md):
            // the agent asks for `pkg:<package>:<version>`.
            "desktop.driver_package@1" if !removing => {
                if let (Some(id), Some(ver)) = (driver_package_item(v), text(v, "version")) {
                    if v.get("action").and_then(Value::as_str) != Some("hold") {
                        out.insert(PlanItem {
                            kind: Kind::Driver,
                            id,
                            version: Some(ver),
                            sha256: hash(&mdm),
                            size: size(&mdm),
                        });
                    }
                }
            }
            crate::fwupd::SETTING_TYPE => {
                for f in v
                    .get("firmware")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(id) = text(f, "release_id") {
                        out.insert(PlanItem {
                            kind: Kind::Firmware,
                            id,
                            version: text(f, "version"),
                            sha256: hash(f),
                            size: size(f),
                        });
                    }
                }
            }
            "windows.driver_updates@1" => {
                for d in v
                    .get("drivers")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let installs = !matches!(
                        d.get("action").and_then(Value::as_str),
                        Some("rollback" | "remove" | "block" | "uninstall")
                    );
                    if let (true, Some(id)) = (installs, text(d, "update_id")) {
                        out.insert(PlanItem {
                            kind: Kind::Driver,
                            id: id.to_ascii_lowercase(),
                            version: text(d, "version"),
                            sha256: hash(d),
                            size: size(d),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    out.into_iter().collect()
}

/// Why an answer was not used (the agent then treats it as no answer, §38.5).
#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error("not a plan approval envelope")]
    WrongType,
    #[error("signature: {0}")]
    Verify(#[from] VerifyError),
    #[error("unsupported plan approval format {0}")]
    Format(String),
    #[error("the approval names another device")]
    Device,
    #[error("the approval echoes another nonce")]
    Nonce,
    #[error("the approval is for another policy")]
    Policy,
    #[error("the approval expired at {0}")]
    Expired(DateTime<Utc>),
    #[error("the approval leaves out an item of the plan, or lists one twice")]
    Incomplete,
    #[error("the approval lists an item that was not in the plan")]
    Extra,
}

/// Check an answer: signature by a key of the command role valid at `issued_at`, the device,
/// nonce and policy hash sent, not expired at `now` (the agent's time, §33), and every item of
/// `sent` in exactly one list with nothing added.
pub fn verify(
    trust: &TrustStore,
    env: &Envelope,
    device_id: Uuid,
    sent: &PlanRequest,
    now: DateTime<Utc>,
) -> Result<PlanApproval, PlanError> {
    if env.payload_type != PayloadType::PlanApproval {
        return Err(PlanError::WrongType);
    }
    // The key is checked at the payload's own issue time; trusted once the signature over these
    // same bytes verified at that time.
    let claimed: PlanApproval = parse_payload(&env.payload_bytes()?)?;
    let bytes = trust.verify(env, claimed.issued_at)?;
    let p: PlanApproval = parse_payload(&bytes)?;
    if p.format != FORMAT {
        return Err(PlanError::Format(p.format));
    }
    if p.device_id != device_id {
        return Err(PlanError::Device);
    }
    if p.nonce != sent.nonce {
        return Err(PlanError::Nonce);
    }
    if p.merged_policy_sha256 != sent.merged_policy_sha256 {
        return Err(PlanError::Policy);
    }
    if p.expires_at <= now || p.issued_at > p.expires_at {
        return Err(PlanError::Expired(p.expires_at));
    }
    let want: BTreeSet<_> = sent.items.iter().map(PlanItem::key).collect();
    let mut got = BTreeSet::new();
    for k in p
        .approved
        .iter()
        .map(PlanItem::key)
        .chain(p.held.iter().map(|h| h.item.key()))
    {
        if !want.contains(&k) {
            return Err(PlanError::Extra);
        }
        if !got.insert(k) {
            return Err(PlanError::Incomplete);
        }
    }
    if got.len() != want.len() {
        return Err(PlanError::Incomplete);
    }
    Ok(p)
}

/// What the agent does with one item of its plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Install,
    /// Report `pending` with this detail; ask again not before `retry_after`.
    Hold {
        detail: String,
        retry_after: Option<DateTime<Utc>>,
    },
}

/// The answer as the agent got it.
pub enum Answer<'a> {
    /// A verified approval.
    Verified(&'a PlanApproval),
    /// The server answered `404` (an older server).
    NotSupported,
    /// No answer, `429`, `5xx`, or an answer that failed [`verify`].
    Unavailable,
}

/// The decision for one item (§38.5). `asked_by_person`: an install a person asked for in the
/// store, never held under `prefer`.
pub fn decide(
    setting: &InstallPlanSetting,
    answer: &Answer,
    item: &PlanItem,
    asked_by_person: bool,
) -> Outcome {
    if !setting.asks() {
        return Outcome::Install;
    }
    match answer {
        Answer::Verified(p) => {
            if p.approved.iter().any(|a| a.key() == item.key()) {
                return Outcome::Install;
            }
            let held = p.held.iter().find(|h| h.item.key() == item.key());
            if !setting.requires() && asked_by_person {
                return Outcome::Install;
            }
            match held {
                Some(h) => Outcome::Hold {
                    detail: h.reason.describe().into(),
                    retry_after: h.retry_after,
                },
                None => Outcome::Hold {
                    detail: HoldReason::Unknown.describe().into(),
                    retry_after: None,
                },
            }
        }
        Answer::NotSupported if setting.requires() => Outcome::Hold {
            detail: "the server does not check install plans".into(),
            retry_after: None,
        },
        Answer::Unavailable if setting.requires() => Outcome::Hold {
            detail: "the server could not confirm this install".into(),
            retry_after: None,
        },
        _ => Outcome::Install,
    }
}

/// The server's answer before signing: `approved` and `held` from a per-item judgement.
#[allow(clippy::too_many_arguments)]
pub fn build_answer(
    tenant_id: Uuid,
    device_id: Uuid,
    req: &PlanRequest,
    issued_at: DateTime<Utc>,
    hours: u32,
    mut judge: impl FnMut(&PlanItem) -> Result<(), (HoldReason, Option<DateTime<Utc>>)>,
) -> PlanApproval {
    let mut approved = Vec::new();
    let mut held = Vec::new();
    for i in &req.items {
        match judge(i) {
            Ok(()) => approved.push(i.clone()),
            Err((reason, retry_after)) => held.push(HeldItem {
                item: i.clone(),
                reason,
                retry_after,
            }),
        }
    }
    PlanApproval {
        format: FORMAT.into(),
        tenant_id,
        device_id,
        nonce: req.nonce.clone(),
        merged_policy_sha256: req.merged_policy_sha256.clone(),
        issued_at,
        expires_at: issued_at
            + Duration::hours(hours.clamp(MIN_APPROVAL_HOURS, MAX_APPROVAL_HOURS) as i64),
        approved,
        held,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn s(t: &str, id: &str, value: Value) -> Setting {
        serde_json::from_value(json!({"type": t, "id": id, "value": value})).unwrap()
    }
    const H: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn driver_packages_are_named_by_their_approval() {
        let feed = "0b3c1f9e-6d1e-4a52-9a1e-2f7c3d4e5a6b";
        let approval = format!("pkg:{feed}:sl:5.02_1");
        let list = vec![
            s(
                "desktop.driver_package@1",
                "driver-pkg-sl",
                json!({"name": "sl", "action": "install", "format": "pkg", "version": "5.02_1",
                    "package_name": "sl", "hardware": ["pci:v000015ADd00000405*"],
                    "mdm": {"sha256": H, "size": 9, "approval": approval}}),
            ),
            // Written by hand: no approval, so the server can't find one and holds it.
            s(
                "desktop.driver_package@1",
                "own",
                json!({"name": "kmod", "action": "install", "format": "rpm", "version": "1-1",
                    "package_name": "kmod", "hardware": ["pci:v*"], "mdm": {"sha256": H}}),
            ),
            s(
                "desktop.driver_package@1",
                "driver-hold-x",
                json!({"name": "x", "action": "hold", "format": "deb", "package_name": "x"}),
            ),
            s(
                "desktop.driver_package@1",
                "gone",
                json!({"name": "y", "action": "remove", "format": "deb", "version": "2",
                    "package_name": "y", "mdm": {"sha256": H, "approval": "pkg:f:y:2"}}),
            ),
        ];
        let named = named_items(&list);
        let ids: Vec<&str> = named.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec![approval.as_str(), "pkg:kmod:1-1"], "{named:?}");
        assert!(named.iter().all(|i| i.kind == Kind::Driver));
        assert_eq!(named[0].sha256.as_deref(), Some(H));
        assert_eq!(named[0].size, Some(9));
        // A value naming something else as its approval is not trusted as one.
        let odd = json!({"package_name": "z", "version": "3", "mdm": {"approval": "app:1"}});
        assert_eq!(driver_package_item(&odd).as_deref(), Some("pkg:z:3"));
    }

    #[test]
    fn names_installs_not_removals() {
        let list = vec![
            s(
                "desktop.applications@1",
                "np",
                json!({"name": "Notepad++", "action": "install", "format": "msi", "version": "8.7", "mdm": {"sha256": H, "size": 5}}),
            ),
            s(
                "desktop.applications@1",
                "old",
                json!({"name": "Old", "action": "remove", "format": "msi", "mdm": {"sha256": H}}),
            ),
            s(
                "android.applications@1",
                "maps",
                json!({"packageName": "x", "installType": "FORCE_INSTALLED", "mdm": {"versionCode": 42, "sha256": H}}),
            ),
            s(
                "android.applications@1",
                "play",
                json!({"packageName": "y", "installType": "FORCE_INSTALLED"}),
            ),
            s(
                "windows.updates@1",
                "default",
                json!({"mdm": {"sha256": H}, "install": [{"update_id": "ABC", "files": []}]}),
            ),
            s("desktop.password@1", "default", json!({"min_length": 8})),
        ];
        let n = named_items(&list);
        assert_eq!(n.len(), 3, "{n:?}");
        assert!(n.iter().any(|i| i.kind == Kind::App
            && i.version.as_deref() == Some("8.7")
            && i.size == Some(5)));
        assert!(n
            .iter()
            .any(|i| i.kind == Kind::AndroidApp && i.version.as_deref() == Some("42")));
        assert!(n.iter().any(|i| i.kind == Kind::OsUpdate && i.id == "abc"));
    }

    #[test]
    fn unknown_values_are_kept_apart() {
        let i: PlanItem = serde_json::from_value(json!({"kind": "hologram", "id": "x"})).unwrap();
        assert_eq!(i.kind, Kind::Unknown);
        let s: InstallPlanSetting = serde_json::from_value(json!({"mode": "strict"})).unwrap();
        assert!(s.asks() && !s.requires());
        let r: HoldReason = serde_json::from_value(json!("quota")).unwrap();
        assert_eq!(r, HoldReason::Unknown);
    }

    #[test]
    fn validates_shape() {
        let mut r = PlanRequest {
            v: 1,
            nonce: crate::envelope::b64(&[1; 16]),
            merged_policy_sha256: H.into(),
            items: vec![PlanItem {
                kind: Kind::App,
                id: "a".into(),
                version: None,
                sha256: Some(H.into()),
                size: None,
            }],
        };
        assert!(validate(&r).is_ok());
        r.items.push(r.items[0].clone());
        assert!(validate(&r).unwrap_err().contains("twice"));
        r.items.truncate(1);
        r.items[0].sha256 = Some("AB".into());
        assert!(validate(&r).is_err());
        r.items = (0..=MAX_ITEMS)
            .map(|n| PlanItem {
                kind: Kind::App,
                id: n.to_string(),
                version: None,
                sha256: None,
                size: None,
            })
            .collect();
        assert!(validate(&r).is_err());
    }

    #[test]
    fn decisions_follow_the_mode() {
        let item = PlanItem {
            kind: Kind::App,
            id: "a".into(),
            version: Some("1".into()),
            sha256: Some(H.into()),
            size: None,
        };
        let off = InstallPlanSetting::default();
        let prefer = InstallPlanSetting {
            mode: Mode::Prefer,
            approval_hours: 24,
        };
        let require = InstallPlanSetting {
            mode: Mode::Require,
            approval_hours: 24,
        };
        assert_eq!(
            decide(&off, &Answer::Unavailable, &item, false),
            Outcome::Install
        );
        assert_eq!(
            decide(&prefer, &Answer::Unavailable, &item, false),
            Outcome::Install
        );
        assert_eq!(
            decide(&prefer, &Answer::NotSupported, &item, false),
            Outcome::Install
        );
        assert!(matches!(
            decide(&require, &Answer::Unavailable, &item, false),
            Outcome::Hold { .. }
        ));
        assert!(matches!(
            decide(&require, &Answer::NotSupported, &item, false),
            Outcome::Hold { .. }
        ));
        let p = build_answer(
            Uuid::nil(),
            Uuid::nil(),
            &PlanRequest {
                v: 1,
                nonce: "n".into(),
                merged_policy_sha256: H.into(),
                items: vec![item.clone()],
            },
            Utc::now(),
            24,
            |_| Err((HoldReason::RolloutHalted, None)),
        );
        let held = decide(&prefer, &Answer::Verified(&p), &item, false);
        assert_eq!(
            held,
            Outcome::Hold {
                detail: HoldReason::RolloutHalted.describe().into(),
                retry_after: None
            }
        );
        assert_eq!(
            decide(&prefer, &Answer::Verified(&p), &item, true),
            Outcome::Install
        );
        assert!(matches!(
            decide(&require, &Answer::Verified(&p), &item, true),
            Outcome::Hold { .. }
        ));
    }
}
