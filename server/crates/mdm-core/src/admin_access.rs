// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Temporary admin rights: users of a Windows or Linux device ask for local administrator rights
//! for a limited time, an admin approves (or the policy approves chosen accounts at once), the
//! agent adds the account to the local Administrators group (Linux: a sudo rule for the account) and takes
//! it out again when the time runs out (PLAN.md, "Temporary admin rights"; docs/contracts/v1.md
//! §18). Setting `desktop.temporary_admin@1`.
//!
//! Who decides what:
//! - The **device** decides when a grant starts and ends. An admin's approval reaches it as a
//!   signed `grant_admin` command, an early end as a signed `revoke_admin` command; an automatic
//!   approval comes from the signed policy. The agent counts the time down itself, so a grant ends
//!   on time with the server unreachable, and turning the clock back doesn't extend it.
//! - The **server** keeps the request queue and the record: every request, decision, grant and
//!   removal is in the audit log. It learns what happened on the device from
//!   `POST /device/v1/admin-access/report`, which also answers pending requests with the decision.
//!
//! Accounts are identified by `id`: the SID on Windows (`S-1-5-21-…` local or domain,
//! `S-1-12-1-…` Microsoft Entra ID), `uid:<n>` on Linux. The `name` is for people only.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Longest grant anyone can give (24 hours), whatever a setting or command says.
pub const MAX_MINUTES: u32 = 1440;
/// Shortest grant.
pub const MIN_MINUTES: u32 = 5;
/// A request nobody decided expires after this long, unless the setting says otherwise
/// (`request_expiry_minutes`) or the device names its own `request_expires_at`.
pub const REQUEST_HOURS: i64 = 24;
/// Bounds of `request_expiry_minutes`: 5 minutes to 7 days.
pub const MIN_REQUEST_EXPIRY: u32 = 5;
pub const MAX_REQUEST_EXPIRY: u32 = 7 * 1440;
/// Longest reason kept.
pub const MAX_REASON: usize = 500;
/// The well-known SID of the local Administrators group.
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// Lowest Linux uid treated as a person's account.
pub const LINUX_UID_MIN: u32 = 1000;

/// A user account on the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    /// SID (Windows) or `uid:<n>` (Linux).
    pub id: String,
    /// `DOMAIN\user`, `AzureAD\FirstLast` or the Linux user name; for people only.
    pub name: String,
}

/// Where a request stands, as the device reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    /// Waiting for an admin.
    Requested,
    /// The account is in the Administrators group now.
    Granted,
    /// Membership was taken away again (`removed_reason` says why).
    Removed,
    /// An admin said no.
    Denied,
    /// The device could not grant it (`detail` says why).
    Failed,
    /// The user withdrew the request before a decision.
    Cancelled,
    /// Nobody decided before the request expired (`request_expires_at`, default
    /// [`REQUEST_HOURS`]).
    Expired,
    #[serde(other)]
    Unknown,
}

impl GrantState {
    pub fn as_str(self) -> &'static str {
        match self {
            GrantState::Requested => "requested",
            GrantState::Granted => "granted",
            GrantState::Removed => "removed",
            GrantState::Denied => "denied",
            GrantState::Failed => "failed",
            GrantState::Cancelled => "cancelled",
            GrantState::Expired => "expired",
            GrantState::Unknown => "unknown",
        }
    }
    /// Nothing more will happen to it.
    pub fn is_final(self) -> bool {
        !matches!(self, GrantState::Requested | GrantState::Granted)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Approval {
    /// The policy's auto-approve list matched; the device granted it alone.
    Auto,
    /// An admin approved it in the console (a `grant_admin` command).
    Admin,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovedReason {
    /// The time ran out.
    Expired,
    /// An admin ended it early (`revoke_admin`).
    Revoked,
    /// The user ended it early.
    Ended,
    /// The policy no longer allows temporary admin rights.
    Policy,
    /// The device was unenrolled.
    Unenroll,
    #[serde(other)]
    Unknown,
}

impl RemovedReason {
    pub fn as_str(self) -> &'static str {
        match self {
            RemovedReason::Expired => "expired",
            RemovedReason::Revoked => "revoked",
            RemovedReason::Ended => "ended",
            RemovedReason::Policy => "policy",
            RemovedReason::Unenroll => "unenroll",
            RemovedReason::Unknown => "unknown",
        }
    }
}

/// One request and what became of it, as the device holds it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// Made by the agent for a user's request; taken from the command for a grant an admin
    /// started.
    pub request_id: Uuid,
    pub account: Account,
    /// Minutes asked for (or given, for an admin's grant).
    pub minutes: u32,
    #[serde(default)]
    pub reason: Option<String>,
    pub requested_at: DateTime<Utc>,
    pub state: GrantState,
    #[serde(default)]
    pub approval: Option<Approval>,
    /// The `grant_admin` command that carried an admin's approval.
    #[serde(default)]
    pub command_id: Option<Uuid>,
    #[serde(default)]
    pub granted_at: Option<DateTime<Utc>>,
    /// When the grant ends by the device's clock at grant time (the device counts down by its
    /// own uptime, so it may end earlier, never later).
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub removed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub removed_reason: Option<RemovedReason>,
    #[serde(default)]
    pub detail: Option<String>,
    /// When a request nobody decided expires (the policy's `request_expiry_minutes` after it was
    /// made). Absent from older agents: the server then uses [`REQUEST_HOURS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_expires_at: Option<DateTime<Utc>>,
    /// Linux: the command the user queued with the request, run once as root when it is approved
    /// (absent: no command; older agents never send it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<QueuedCommand>,
    /// Windows (`uac_tile`): programs the agent started for the user from the administrator
    /// prompt while this grant lasted, after the one in `command` (absent: none; older agents
    /// never send it).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub launches: Vec<Launch>,
}

/// Where a queued program came from: the Windows administrator prompt's Ask IT tile. The agent
/// itself starts such a program as the user, elevated, once the request is granted.
pub const VIA_UAC_PROMPT: &str = "uac_prompt";

/// Most programs started from the prompt that one grant records.
pub const MAX_LAUNCHES: usize = 50;

/// A program the agent started for the user from the administrator prompt during a grant
/// (Windows, `uac_tile`; docs/contracts/v1.md §18).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Launch {
    pub id: Uuid,
    /// Program (absolute path, as Windows named it in the prompt) and arguments.
    pub argv: Vec<String>,
    #[serde(default)]
    pub program_sha256: Option<String>,
    pub state: CommandRunState,
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    /// Why it didn't start.
    #[serde(default)]
    pub detail: Option<String>,
}

/// A command queued with a request (Linux): what the approver sees and what runs, as root, once.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueuedCommand {
    /// Program (absolute path, resolved by the agent on a fixed system PATH) and arguments.
    pub argv: Vec<String>,
    /// Working directory.
    #[serde(default)]
    pub cwd: Option<String>,
    /// SHA-256 of the program file when the command was queued; checked again before it runs.
    #[serde(default)]
    pub program_sha256: Option<String>,
    pub state: CommandRunState,
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// The last lines of its output (at most 2000 characters; the full log stays on the device).
    #[serde(default)]
    pub output_tail: Option<String>,
    /// Why it didn't run, or the log's path on the device.
    #[serde(default)]
    pub detail: Option<String>,
    /// Windows: not run by the agent; the user's tray opens it with the Windows administrator
    /// prompt once the request is approved ("Run as administrator (ask IT)"). Linux: false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub launch: bool,
    /// Where it came from: [`VIA_UAC_PROMPT`] = the Windows administrator prompt; the agent
    /// starts it as the user, elevated, once granted (absent: the command line or the tray).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

impl QueuedCommand {
    /// Started by the agent itself from the administrator prompt (Windows).
    pub fn from_prompt(&self) -> bool {
        self.via.as_deref() == Some(VIA_UAC_PROMPT)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandRunState {
    /// Waiting for the approval.
    Queued,
    Running,
    /// Ran; `exit_code` says how it went.
    Done,
    /// Couldn't run (program changed, request not approved, timeout).
    Failed,
    /// Not run: the request was denied, expired, withdrawn, or the user ran it themselves.
    Skipped,
    #[serde(other)]
    Unknown,
}

impl CommandRunState {
    pub fn as_str(self) -> &'static str {
        match self {
            CommandRunState::Queued => "queued",
            CommandRunState::Running => "running",
            CommandRunState::Done => "done",
            CommandRunState::Failed => "failed",
            CommandRunState::Skipped => "skipped",
            CommandRunState::Unknown => "unknown",
        }
    }
}

/// Longest queued command line (all arguments together) and most arguments.
pub const MAX_COMMAND_BYTES: usize = 4096;
pub const MAX_COMMAND_ARGS: usize = 64;
/// The system PATH queued commands are resolved on and run with (never the user's).
pub const SYSTEM_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// A queued command is stopped after this long.
pub const COMMAND_TIMEOUT_SECS: u64 = 3600;

/// Whether `argv` may be queued: 1-64 arguments, no NUL or newline, 4 KiB in all, the program
/// a plain name or an absolute path.
pub fn valid_argv(argv: &[String]) -> Result<(), &'static str> {
    if argv.is_empty() || argv.len() > MAX_COMMAND_ARGS {
        return Err("give a command of 1 to 64 words");
    }
    if argv.iter().map(|a| a.len() + 1).sum::<usize>() > MAX_COMMAND_BYTES {
        return Err("the command is longer than 4 KiB");
    }
    if argv.iter().any(|a| a.contains(['\0', '\n', '\r'])) {
        return Err("the command has a control character");
    }
    let p = &argv[0];
    if p.is_empty() || p.starts_with('-') || (p.contains('/') && !p.starts_with('/')) {
        return Err("the program must be a name on the system path or an absolute path");
    }
    Ok(())
}

/// What an approval of a request with a queued command is bound to: SHA-256 (hex) of the
/// canonical JSON `{"argv": [...], "program_sha256": ...}`. The console shows the command, the
/// approval carries this digest in the signed `grant_admin`, and the agent runs the command only
/// when it matches, so a command queued or changed after the approver looked never runs.
pub fn command_digest(c: &QueuedCommand) -> String {
    let mut v =
        serde_json::json!({"argv": c.argv, "program_sha256": c.program_sha256, "launch": c.launch});
    // Only when set, so digests of commands without it stay as they were.
    if let Some(via) = &c.via {
        v["via"] = serde_json::Value::String(via.clone());
    }
    let bytes = crate::canonical::canonicalize(&v).unwrap_or_default();
    crate::secrets::sha256_hex(&bytes)
}

/// The command as people read it: arguments with spaces or quotes are quoted.
pub fn display_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            if !a.is_empty()
                && a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./=:,+@%".contains(c))
            {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `POST /device/v1/admin-access/report`: the device's requests that changed since the last
/// report, and every one still waiting for a decision.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub items: Vec<Item>,
}

/// What the server decided about a request still `requested` on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionStatus {
    /// Still waiting for an admin.
    Pending,
    /// Approved: a signed `grant_admin` command is in the device's outbox.
    Approved,
    Denied,
    /// Nobody decided in time.
    Expired,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub request_id: Uuid,
    pub status: DecisionStatus,
    /// The admin's note to the user, if any.
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportResponse {
    /// How many items were stored.
    pub accepted: u32,
    /// One per reported item in state `requested`.
    #[serde(default)]
    pub decisions: Vec<Decision>,
}

/// `desktop.temporary_admin@1`, with the schema's defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// Users may ask for admin rights.
    pub allow_requests: bool,
    pub default_minutes: u32,
    pub max_minutes: u32,
    pub require_reason: bool,
    /// Accounts granted at once, without an admin (names or SIDs, case-insensitive).
    pub auto_approve_accounts: Vec<String>,
    /// Members of these groups are granted at once (names or SIDs).
    pub auto_approve_groups: Vec<String>,
    /// Longest automatic grant.
    pub auto_approve_max_minutes: u32,
    /// A request nobody decided expires after this many minutes.
    pub request_expiry_minutes: u32,
    /// Linux: users may queue a command with a request, run as root once it is approved.
    pub queued_commands: bool,
    /// Linux: a `sudo` in /usr/local/bin that asks for rights when the user has none, then hands
    /// over to the real /usr/bin/sudo.
    pub sudo_wrapper: bool,
    /// Windows: an Ask IT tile in the administrator prompt; the agent starts the approved
    /// program for the user.
    pub uac_tile: bool,
}

impl Default for Setting {
    fn default() -> Self {
        Setting {
            allow_requests: true,
            default_minutes: 60,
            max_minutes: 240,
            require_reason: true,
            auto_approve_accounts: vec![],
            auto_approve_groups: vec![],
            auto_approve_max_minutes: 60,
            request_expiry_minutes: (REQUEST_HOURS * 60) as u32,
            queued_commands: true,
            sudo_wrapper: false,
            uac_tile: false,
        }
    }
}

impl Setting {
    pub fn from_value(v: &Value) -> Setting {
        let d = Setting::default();
        let num = |k: &str, def: u32| {
            v.get(k)
                .and_then(|n| n.as_u64())
                .map(|n| (n.min(MAX_MINUTES as u64) as u32).max(MIN_MINUTES))
                .unwrap_or(def)
        };
        let list = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(|a| a.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .take(200)
                        .collect()
                })
                .unwrap_or_default()
        };
        let max_minutes = num("max_minutes", d.max_minutes);
        Setting {
            allow_requests: v
                .get("allow_requests")
                .and_then(|b| b.as_bool())
                .unwrap_or(d.allow_requests),
            default_minutes: num("default_minutes", d.default_minutes).min(max_minutes),
            max_minutes,
            require_reason: v
                .get("require_reason")
                .and_then(|b| b.as_bool())
                .unwrap_or(d.require_reason),
            auto_approve_accounts: list("auto_approve_accounts"),
            auto_approve_groups: list("auto_approve_groups"),
            auto_approve_max_minutes: num("auto_approve_max_minutes", d.auto_approve_max_minutes)
                .min(max_minutes),
            request_expiry_minutes: v
                .get("request_expiry_minutes")
                .and_then(|n| n.as_u64())
                .map(|n| n.clamp(MIN_REQUEST_EXPIRY as u64, MAX_REQUEST_EXPIRY as u64) as u32)
                .unwrap_or(d.request_expiry_minutes),
            queued_commands: v
                .get("queued_commands")
                .and_then(|b| b.as_bool())
                .unwrap_or(d.queued_commands),
            sudo_wrapper: v
                .get("sudo_wrapper")
                .and_then(|b| b.as_bool())
                .unwrap_or(d.sudo_wrapper),
            uac_tile: v
                .get("uac_tile")
                .and_then(|b| b.as_bool())
                .unwrap_or(d.uac_tile),
        }
    }

    /// Whether `account` (in `groups`, each a name or SID) is granted without an admin.
    /// `local_domain` is this computer's name (Windows): a name written without a domain
    /// (`ann`, `.\ann`) matches only a local account (`PC1\ann`), never `CONTOSO\ann`; write
    /// `CONTOSO\ann` or the SID for a domain account. Linux names have no domain.
    pub fn auto_approves(
        &self,
        account: &Account,
        groups: &[String],
        local_domain: Option<&str>,
    ) -> bool {
        let eq = |a: &str, b: &str| a.eq_ignore_ascii_case(b) || names_match(a, b, local_domain);
        self.auto_approve_accounts
            .iter()
            .any(|a| eq(a, &account.id) || eq(a, &account.name))
            || self
                .auto_approve_groups
                .iter()
                .any(|g| groups.iter().any(|m| eq(g, m)))
    }
}

/// `configured` (from the setting) names `actual` (from the device). Same user name, and either
/// the same domain, or `configured` has none (or `.`) and `actual` is a local account (its domain
/// is `local_domain`, or it has none).
fn names_match(configured: &str, actual: &str, local_domain: Option<&str>) -> bool {
    let split = |s: &str| match s.rsplit_once('\\') {
        Some((d, u)) => (Some(d.to_string()), u.to_string()),
        None => (None, s.to_string()),
    };
    let ((dc, uc), (da, ua)) = (split(configured), split(actual));
    if !uc.eq_ignore_ascii_case(&ua) {
        return false;
    }
    match (dc.as_deref(), da.as_deref()) {
        (Some(c), Some(a)) if c != "." => c.eq_ignore_ascii_case(a),
        (_, None) => true,
        (_, Some(a)) => {
            local_domain.is_some_and(|l| l.eq_ignore_ascii_case(a))
                || a == "."
                || a.eq_ignore_ascii_case("BUILTIN")
        }
    }
}

/// A Windows SID in string form.
pub fn valid_sid(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    s.len() <= 184
        && (2..=16).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 10 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// A Linux account id `uid:<n>`.
pub fn linux_uid(s: &str) -> Option<u32> {
    s.strip_prefix("uid:")
        .filter(|n| !n.is_empty() && n.len() <= 10 && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse().ok())
}

pub fn valid_account_id(s: &str) -> bool {
    valid_sid(s) || linux_uid(s).is_some()
}

/// Whether temporary admin rights may go to this account at all: people's accounts only, never
/// a service, built-in or system account, and not the built-in Administrator or Guest.
pub fn eligible_account_id(s: &str) -> bool {
    if let Some(uid) = linux_uid(s) {
        return uid >= LINUX_UID_MIN && uid != 65534;
    }
    if !valid_sid(s) {
        return false;
    }
    let rid = s.rsplit('-').next().unwrap_or("");
    let person = s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-");
    person && rid != "500" && rid != "501" && rid != "503" && rid != "504"
}

/// An account name as people write it: up to 256 characters, no control characters, no quotes
/// (the agent passes names to PowerShell in single quotes and to `getent` as one argument).
pub fn valid_account_name(s: &str) -> bool {
    !s.trim().is_empty()
        && s.chars().count() <= 256
        && !s.starts_with('-')
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\'' | '"'
                        | '`'
                        | '$'
                        | ';'
                        | '|'
                        | '&'
                        | '\u{2018}'
                        | '\u{2019}'
                        | '\u{201a}'
                        | '\u{201b}'
                        | '\u{201c}'
                        | '\u{201d}'
                        | '\u{201e}'
                )
        })
}

/// A Linux group name (`sudo`, `wheel`, `admin`).
pub fn valid_group_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// A reason as stored: trimmed, control characters dropped, at most [`MAX_REASON`] characters.
pub fn clean_reason(s: &str) -> Option<String> {
    let r: String = s
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_REASON)
        .collect();
    let r = r.trim().to_string();
    (!r.is_empty()).then_some(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn acct(id: &str, name: &str) -> Account {
        Account {
            id: id.into(),
            name: name.into(),
        }
    }

    #[test]
    fn account_ids() {
        assert!(valid_sid("S-1-5-21-1004336348-1177238915-682003330-1001"));
        assert!(valid_sid(ADMINISTRATORS_SID));
        assert!(!valid_sid("S-1-5-21-x"));
        assert!(!valid_sid("S-1-"));
        assert!(!valid_sid("s-1-5-18"));
        assert!(eligible_account_id(
            "S-1-5-21-1004336348-1177238915-682003330-1001"
        ));
        assert!(eligible_account_id(
            "S-1-12-1-1234567890-1234567890-1234567890-1234567890"
        ));
        // Built-in Administrator and Guest, SYSTEM, a built-in group.
        assert!(!eligible_account_id(
            "S-1-5-21-1004336348-1177238915-682003330-500"
        ));
        assert!(!eligible_account_id(
            "S-1-5-21-1004336348-1177238915-682003330-501"
        ));
        assert!(!eligible_account_id("S-1-5-18"));
        assert!(!eligible_account_id(ADMINISTRATORS_SID));
        assert!(eligible_account_id("uid:1000"));
        assert!(!eligible_account_id("uid:0"));
        assert!(!eligible_account_id("uid:999"));
        assert!(!eligible_account_id("uid:65534"));
        assert!(!eligible_account_id("uid:"));
        assert!(!eligible_account_id("uid:1x"));
    }

    #[test]
    fn names() {
        assert!(valid_account_name(r"CONTOSO\jürgen.müller"));
        assert!(valid_account_name(r"AzureAD\Ann Lee"));
        assert!(!valid_account_name("x'; Remove-Item"));
        assert!(!valid_account_name("$(evil)"));
        let v = |a: &[&str]| valid_argv(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(v(&["apt", "install", "-y", "htop"]).is_ok());
        assert!(v(&["/usr/bin/systemctl", "restart", "cups"]).is_ok());
        assert!(v(&[]).is_err());
        assert!(v(&["./evil"]).is_err());
        assert!(v(&["bin/evil"]).is_err());
        assert!(v(&["-x"]).is_err());
        assert!(v(&["echo", "a\nb"]).is_err());
        assert_eq!(
            display_argv(&["apt".into(), "install".into(), "my pkg".into()]),
            "apt install 'my pkg'"
        );
        assert!(!valid_account_name("o\u{2019}brien"));
        assert!(!valid_account_name("-rf"));
        assert!(!valid_account_name(" "));
        assert!(valid_group_name("wheel"));
        assert!(!valid_group_name("wheel;rm"));
        assert_eq!(
            clean_reason("  install\u{7}  driver "),
            Some("install  driver".into())
        );
        assert_eq!(clean_reason(" \n "), None);
    }

    #[test]
    fn setting_defaults_and_limits() {
        let s = Setting::from_value(&json!({}));
        assert_eq!(s, Setting::default());
        let s = Setting::from_value(&json!({
            "max_minutes": 99999, "default_minutes": 2, "auto_approve_max_minutes": 5000
        }));
        assert_eq!(s.max_minutes, MAX_MINUTES);
        assert_eq!(s.default_minutes, MIN_MINUTES);
        assert_eq!(s.auto_approve_max_minutes, MAX_MINUTES);
        assert_eq!(s.request_expiry_minutes, 1440);
        let s = Setting::from_value(&json!({"request_expiry_minutes": 30}));
        assert_eq!(s.request_expiry_minutes, 30);
        let s = Setting::from_value(&json!({"request_expiry_minutes": 1}));
        assert_eq!(s.request_expiry_minutes, MIN_REQUEST_EXPIRY);
        let s = Setting::from_value(&json!({"request_expiry_minutes": 99999}));
        assert_eq!(s.request_expiry_minutes, MAX_REQUEST_EXPIRY);
        let s = Setting::from_value(&json!({"max_minutes": 30, "default_minutes": 60}));
        assert_eq!(s.default_minutes, 30);
    }

    #[test]
    fn auto_approve_matching() {
        let s = Setting::from_value(&json!({
            "auto_approve_accounts": ["ann", "S-1-5-21-1-2-3-1105"],
            "auto_approve_groups": ["CONTOSO\\Developers"]
        }));
        let pc = Some("PC1");
        assert!(s.auto_approves(&acct("S-1-5-21-9-9-9-1001", r"PC1\Ann"), &[], pc));
        // A bare name never matches a domain account of the same name.
        assert!(!s.auto_approves(&acct("S-1-5-21-9-9-9-1001", r"CONTOSO\ann"), &[], pc));
        assert!(s.auto_approves(&acct("uid:1000", "ann"), &[], None));
        assert!(s.auto_approves(&acct("S-1-5-21-1-2-3-1105", r"CONTOSO\bob"), &[], pc));
        assert!(!s.auto_approves(&acct("S-1-5-21-1-2-3-1106", r"CONTOSO\carl"), &[], pc));
        assert!(s.auto_approves(
            &acct("S-1-5-21-1-2-3-1106", r"CONTOSO\carl"),
            &["contoso\\developers".into()],
            pc
        ));
        // Different domains with the same user name don't match.
        let s = Setting::from_value(&json!({"auto_approve_accounts": ["CONTOSO\\ann"]}));
        assert!(!s.auto_approves(&acct("S-1-5-21-9-9-9-1001", r"FABRIKAM\ann"), &[], pc));
        assert!(s.auto_approves(&acct("S-1-5-21-9-9-9-1001", r"contoso\ANN"), &[], pc));
    }

    #[test]
    fn wire_tolerates_unknowns() {
        let i: Item = serde_json::from_value(json!({
            "request_id": Uuid::nil(), "account": {"id": "uid:1000", "name": "ann"},
            "minutes": 30, "requested_at": "2026-11-29T10:00:00Z", "state": "teleported",
            "approval": "magic", "removed_reason": "gremlins", "future": 1
        }))
        .unwrap();
        assert_eq!(i.state, GrantState::Unknown);
        assert_eq!(i.approval, Some(Approval::Unknown));
        assert_eq!(i.removed_reason, Some(RemovedReason::Unknown));
        let d: Decision =
            serde_json::from_value(json!({"request_id": Uuid::nil(), "status": "later"})).unwrap();
        assert_eq!(d.status, DecisionStatus::Unknown);
    }
}
