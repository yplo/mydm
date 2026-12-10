// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! User sign-in on enrolled devices (PLAN.md, "User sign-in on enrolled devices and kiosk
//! hardening"; docs/contracts/v1.md §22, proposed).
//!
//! A device enrolls without a user. With `desktop.user_signin@1` (Windows, Linux) or
//! `android.user_signin@1` in its policy, the first person to use it signs in with their MyDM
//! username and password. The agent sends them to `POST /device/v1/user-signin` over its
//! authenticated channel; the server checks them, makes the person the device's primary user and
//! answers with the local account to create. The agent creates that account with the password the
//! person just typed: the server never sends a password to a device.
//!
//! Shared by the server and the agents, so it has no server-only dependencies.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Setting type for Windows and Linux.
pub const SETTING_DESKTOP: &str = "desktop.user_signin@1";
/// Setting type for Android (the device is assigned; Android has no local accounts to create).
pub const SETTING_ANDROID: &str = "android.user_signin@1";
/// Device API paths (additive in `/device/v1`).
pub const SIGNIN_PATH: &str = "/user-signin";
pub const PASSWORD_PATH: &str = "/user-password";
/// Sign-in with the work account through the sign-in broker (contract §23.8, added 6 Dec 2026):
/// the agent hands in the ticket of its own `bind_user` request (`crate::api::SigninTicketUse`)
/// and gets a [`SigninResponse`] like a password sign-in. Older servers answer `404`.
pub const TICKET_PATH: &str = "/user-signin/ticket";
/// Longest password accepted anywhere (bytes), so hashing can't be used to load the server.
pub const MAX_PASSWORD: usize = 256;
/// Longest MyDM username.
pub const MAX_USERNAME: usize = 128;
/// Longest local account name: Windows' SAM limit, which also fits every Linux distribution.
pub const MAX_ACCOUNT_NAME: usize = 20;

/// `POST /device/v1/user-signin`. `new_password` answers a `must_change` result (first sign-in
/// with a one-time password) in a second request with the same username and password.
#[derive(Clone, Serialize, Deserialize)]
pub struct SigninRequest {
    pub username: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_password: Option<String>,
}

/// Never prints a password.
impl std::fmt::Debug for SigninRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigninRequest")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field(
                "new_password",
                &self.new_password.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// `POST /device/v1/user-password`: the person changed their password on the device (Ctrl+Alt+Del,
/// `passwd` through the PAM module), so the MyDM password follows.
#[derive(Clone, Serialize, Deserialize)]
pub struct PasswordChangeRequest {
    pub username: String,
    pub old_password: String,
    pub new_password: String,
}

impl std::fmt::Debug for PasswordChangeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordChangeRequest")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigninResult {
    /// Signed in: `user` and `account` are set.
    Ok,
    /// Right password, but it is a one-time password: send it again with `new_password`.
    MustChange,
    /// Unknown user or wrong password (the same answer for both).
    BadCredentials,
    /// Too many failures for this user or this device: `retry_after_secs`.
    Locked,
    /// The user may not sign in on this device (disabled, another person's device, sign-in off).
    NotAllowed,
    /// `new_password` doesn't meet the rules (`message` says why).
    PasswordRejected,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedInUser {
    pub id: Uuid,
    pub username: String,
    #[serde(default)]
    pub display_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountType {
    #[default]
    Standard,
    Administrator,
    #[serde(other)]
    Unknown,
}

/// The local account the agent creates (or finds it created earlier) for the person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalAccount {
    pub name: String,
    #[serde(default)]
    pub account_type: AccountType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigninResponse {
    pub result: SigninResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<SignedInUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<LocalAccount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    /// Plain-language reason for `password_rejected` and `not_allowed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Shortest new password the server accepts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_min_length: Option<u32>,
}

impl SigninResponse {
    pub fn only(result: SigninResult) -> Self {
        SigninResponse {
            result,
            user: None,
            account: None,
            retry_after_secs: None,
            message: None,
            password_min_length: None,
        }
    }
}

/// Who may sign in on a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Who {
    /// The device's primary user; while it has none, any enabled user, who then becomes it.
    #[default]
    AssignedOnly,
    /// Any enabled user (shared PCs). The first one becomes primary only if none is set.
    AnyUser,
    #[serde(other)]
    Unknown,
}

/// When the sign-in is offered on a device (owner, 5 Dec 2026). Agents that don't know the field
/// (before 0.9.712) offer it only until the first account, as `until_first_account` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Offer {
    /// Only until it has set up the first person's account (the behaviour since 1 Dec 2026).
    #[default]
    UntilFirstAccount,
    /// Always: further people can sign in and get an account of their own on the same device
    /// (Android: the next person replaces the signed-in one).
    Always,
    /// A value from a newer server: treated as `until_first_account`.
    #[serde(other)]
    Unknown,
}

impl Offer {
    /// Whether the sign-in is still offered, given whether it has set up an account already.
    pub fn offered(self, has_account: bool) -> bool {
        self == Offer::Always || !has_account
    }
}

/// What happens to an account the sign-in created when its person is no longer allowed on the
/// device (unassigned, disabled, deleted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Removal {
    #[default]
    Never,
    Disable,
    RemoveKeepProfile,
    Remove,
    #[serde(other)]
    Unknown,
}

/// The value of `desktop.user_signin@1` / `android.user_signin@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub who: Who,
    #[serde(default)]
    pub account_type: AccountType,
    /// Put in front of the account name, e.g. `u-`.
    #[serde(default)]
    pub name_prefix: String,
    #[serde(default)]
    pub remove_on_unassign: Removal,
    #[serde(default)]
    pub offer: Offer,
    /// People may also sign in with their work account at the identity provider through the
    /// sign-in broker (QR code and code on the sign-in screen, approved on a phone; contract
    /// §23.8, added 6 Dec 2026). Agents and servers that don't know the field ignore it.
    #[serde(default)]
    pub work_account: bool,
    /// People may sign in with a MyDM username and password (the original way). Off leaves only
    /// the work account. Agents that don't know the field keep offering the password.
    #[serde(default = "yes")]
    pub mydm_password: bool,
}

fn yes() -> bool {
    true
}

/// Accounts the sign-in never creates or takes over, whatever the username.
pub const RESERVED_NAMES: &[&str] = &[
    "administrator",
    "admin",
    "guest",
    "defaultaccount",
    "wdagutilityaccount",
    "defaultuser0",
    "system",
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "nobody",
    "nogroup",
    "systemd-network",
    "systemd-resolve",
    "messagebus",
    "sshd",
    "polkitd",
    "gdm",
    "lightdm",
    "sddm",
    "mdm",
    "mdm-admin",
    "mydm",
    "mydm-enrol",
    "kiosk",
    "unlock",
];

/// The local account name for a MyDM username: the part before any `@`, lower case, every
/// character other than `a-z 0-9 _ -` turned into `-`, the prefix in front, at most 20 characters,
/// starting with a letter. `None` when nothing usable is left or the name is reserved.
pub fn account_name(prefix: &str, username: &str) -> Option<String> {
    let local = username.split('@').next().unwrap_or("");
    let mut s: String = format!("{prefix}{local}")
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let s: String = s.trim_matches('-').chars().take(MAX_ACCOUNT_NAME).collect();
    let s = s.trim_end_matches('-').to_string();
    if !valid_account_name(&s) {
        return None;
    }
    Some(s)
}

/// Whether the agent may create an account of this name: `^[a-z][a-z0-9_-]{0,19}$`, not reserved.
pub fn valid_account_name(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(f) if f.is_ascii_lowercase())
        && s.len() <= MAX_ACCOUNT_NAME
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && !RESERVED_NAMES.contains(&s)
}

/// A username as MyDM stores it: 1-128 characters, no control characters or spaces at the ends.
pub fn valid_username(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= MAX_USERNAME
        && s.trim() == s
        && !s.chars().any(char::is_control)
}

// ---- agent_signin@1: the privileged local socket of the sign-in surfaces ----
//
// The Windows credential provider (in LogonUI, as SYSTEM) and the Linux PAM module (in the display
// manager or `login`, as root) hand the typed username and password to the agent service here.
// Separate from `agent_local@1` so no user process can reach it: on Linux a 0600 root-owned socket
// whose peer must be uid 0, on Windows a pipe only SYSTEM may open. One JSON object per line each
// way, versioned like `agent_local@1` (`v`, error `version` with the majors served).

/// Protocol majors served, newest first.
pub const LOCAL_VERSIONS: &[u32] = &[1];
/// Unix socket on Linux (0600, root).
pub const LOCAL_SOCKET_PATH: &str = "/run/mdm/signin.sock";
/// The sign-in socket on FreeBSD, which has no `/run`.
pub const LOCAL_SOCKET_PATH_FREEBSD: &str = "/var/run/mdm/signin.sock";

/// The default sign-in socket path of the system this is built for.
pub const fn default_local_socket_path() -> &'static str {
    if cfg!(target_os = "freebsd") {
        LOCAL_SOCKET_PATH_FREEBSD
    } else {
        LOCAL_SOCKET_PATH
    }
}
/// Named pipe on Windows (SYSTEM only).
pub const LOCAL_PIPE_NAME: &str = r"\\.\pipe\MyDM.Signin";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalOp {
    /// Whether sign-in with a MyDM account is on (the surfaces show their tile or prompt only then).
    Status,
    /// Sign in: `username`, `password`, optional `new_password`.
    Signin,
    /// The person changed their password at the sign-in screen: `username`, `password` (old),
    /// `new_password`.
    ChangePassword,
    /// Offline kiosk exit: a fresh challenge and the device ID to read to IT (`unlock@1`).
    UnlockChallenge,
    /// Offline kiosk exit: `code` for `challenge` (action `exit_kiosk`, or `action`).
    Unlock,
    /// A break-glass code (contract §27.3): `code` for `action`, no challenge.
    Breakglass,
    /// Second factor (contract §35): after the password was accepted by the OS, what `username`
    /// must give on `surface` (answer `status` with `factor` and `factor_kinds`).
    FactorStatus,
    /// Second factor: check `code` (TOTP, HOTP or a recovery code) for `username`. Answers `ok`,
    /// `wrong_code`, `locked` (`retry_after_secs`) or `not_enabled` (nothing to check).
    FactorCheck,
    /// Second factor with a security key (contract §35.9, added 6 Dec 2026): the agent asks the
    /// keys plugged in for a signature by one of `username`'s credentials, with the key's `pin`
    /// when given. Answers like `factor_check`, or `key_problem` with `key_problem` set. Older
    /// agents answer `unknown`.
    FactorKey,
    /// Work account (contract §23.8, added 6 Dec 2026): the agent asks the server for a sign-in
    /// request of the broker and answers `waiting` with `broker` (code, page, expiry) for the
    /// surface to show as a QR code and a code. Older agents answer `unknown`.
    #[serde(rename = "signin_request")]
    BrokerRequest,
    /// Work account: how `request_id` stands. `waiting`, `approved` (the server accepted the
    /// person: `account`, `display_name`, `password_min_length`; the surface asks for the
    /// password the account gets), `denied`, `expired`, or a problem.
    #[serde(rename = "signin_poll")]
    BrokerPoll,
    /// Work account: set the device up and create the approved person's account with
    /// `new_password`. Answers like `signin`.
    #[serde(rename = "signin_complete")]
    BrokerComplete,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LocalRequest {
    pub v: u32,
    pub op: LocalOp,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_password: Option<String>,
    /// `unlock`: the challenge shown and the code IT read back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// `unlock_challenge`, `unlock`, `breakglass`: the `unlock@1` action (default `exit_kiosk`;
    /// contract §27.2). Older agents ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// `factor_status`, `factor_check`: where the person is signing in (contract §35; default
    /// `console`). Older agents ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<crate::signin_factor::Surface>,
    /// `factor_key`: the security key's PIN as the person typed it. Goes only to the key; never
    /// logged or stored (left out of `Debug`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    /// `signin_poll`, `signin_complete`: the work-account request the agent answered with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
}

impl std::fmt::Debug for LocalRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalRequest")
            .field("v", &self.v)
            .field("op", &self.op)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalResult {
    /// Signed in and the local account `account` is ready with the typed password.
    Ok,
    MustChange,
    BadCredentials,
    Locked,
    NotAllowed,
    PasswordRejected,
    /// Sign-in with a MyDM account isn't on for this device: the surface steps aside.
    NotEnabled,
    /// The server can't be reached. `account` names the local account this username had here
    /// before, if any: the surface signs in to it with the typed password, checked by the OS.
    Offline,
    /// The server said yes but the account couldn't be made (`message`).
    Failed,
    /// `status`: answered.
    Status,
    /// `unlock_challenge`: `device_id` and `challenge` to read to IT.
    Challenge,
    /// `unlock`: the kiosk is paused until `suspended_until`.
    Unlocked,
    /// `unlock`: the code is wrong or the challenge expired; a new challenge is needed.
    WrongCode,
    /// `factor_key`: the key couldn't be used (`key_problem` says why). Not a failed attempt.
    KeyProblem,
    /// Work account: the request waits for the person (`broker` while it is shown).
    Waiting,
    /// Work account: the person signed in and the server accepted them; ask for the password.
    Approved,
    /// Work account: the person turned the request down at the page.
    Denied,
    /// Work account: the request or its approval ran out; start again.
    Expired,
    #[serde(other)]
    Unknown,
}

/// What a work-account surface shows (contract §23.8): a QR code of `url` (dark modules on white
/// with a quiet zone) and `code` as `ABCD-EFGH`, which the page shows too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerShown {
    pub request_id: Uuid,
    pub code: String,
    pub url: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// How often to ask `signin_poll`.
    #[serde(default)]
    pub interval_secs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalResponse {
    pub v: u32,
    pub result: LocalResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_min_length: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    /// `status`: sign-in with a MyDM account is on.
    #[serde(default)]
    pub enabled: bool,
    /// `unlock_challenge`: the device and the challenge (8 digits).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    /// `unlock`: when the kiosk comes back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspended_until: Option<chrono::DateTime<chrono::Utc>>,
    /// `unlock_challenge`: the actions an offline code may carry out here (contract §27.2).
    /// Missing from older agents: only `exit_kiosk`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offline_actions: Vec<String>,
    /// `unlock_challenge`: the actions with an armed break-glass code (contract §27.3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub breakglass_actions: Vec<String>,
    /// `version` errors: the majors served.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<u32>,
    /// `factor_status`: what the account must give (contract §35). Missing from older agents:
    /// no factor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factor: Option<crate::signin_factor::Need>,
    /// `factor_status`: the kinds of factor the account holds here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub factor_kinds: Vec<crate::signin_factor::Kind>,
    /// `factor_status`: a security key must check its PIN (the setting's `require_pin`), so the
    /// surface asks for it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub key_pin: bool,
    /// `factor_key`: why the key couldn't be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_problem: Option<crate::signin_factor::KeyProblem>,
    /// `status`: the work account is offered (contract §23.8). `enabled` then says whether the
    /// MyDM password is offered too. Missing from older agents: no work account.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub work_account: bool,
    /// `signin_request`: what to show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker: Option<BrokerShown>,
}

impl LocalResponse {
    pub fn new(v: u32, result: LocalResult) -> Self {
        LocalResponse {
            v,
            result,
            account: None,
            display_name: None,
            message: None,
            password_min_length: None,
            retry_after_secs: None,
            enabled: false,
            device_id: None,
            challenge: None,
            suspended_until: None,
            offline_actions: vec![],
            breakglass_actions: vec![],
            versions: vec![],
            factor: None,
            factor_kinds: vec![],
            key_pin: false,
            key_problem: None,
            work_account: false,
            broker: None,
        }
    }
    pub fn message(mut self, m: impl Into<String>) -> Self {
        self.message = Some(m.into());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offer_defaults_to_until_the_first_account() {
        // A policy from a server that doesn't know the field, and one from a newer server.
        let old: Setting = serde_json::from_str(r#"{"enabled": true}"#).unwrap();
        assert_eq!(old.offer, Offer::UntilFirstAccount);
        assert!(old.offer.offered(false) && !old.offer.offered(true));
        let newer: Setting = serde_json::from_str(r#"{"offer": "on_tuesdays"}"#).unwrap();
        assert_eq!(newer.offer, Offer::Unknown);
        assert!(!newer.offer.offered(true));
        let always: Setting = serde_json::from_str(r#"{"offer": "always"}"#).unwrap();
        assert!(always.offer.offered(true) && always.offer.offered(false));
    }

    #[test]
    fn account_names() {
        assert_eq!(
            account_name("", "Jane.Doe@corp.example").unwrap(),
            "jane-doe"
        );
        assert_eq!(account_name("u-", "bob").unwrap(), "u-bob");
        assert_eq!(
            account_name("", "a very long user name here").unwrap(),
            "a-very-long-user-nam"
        );
        assert_eq!(account_name("", "1abc"), None);
        assert_eq!(account_name("", "Administrator"), None);
        assert_eq!(account_name("", "root@x"), None);
        assert_eq!(account_name("", "@@@"), None);
        assert_eq!(account_name("", "Zoë"), Some("zo".into()));
        assert!(account_name("", "averyveryverylongname-x").unwrap().len() <= 20);
        assert!(!account_name("", "abcdefghijklmnopqrs-t")
            .unwrap()
            .ends_with('-'));
    }

    #[test]
    fn unknown_values_are_kept_apart() {
        let r: SigninResponse = serde_json::from_str(r#"{"result":"new_thing","x":1}"#).unwrap();
        assert_eq!(r.result, SigninResult::Unknown);
        let s: Setting = serde_json::from_str(r#"{"who":"later","account_type":"x"}"#).unwrap();
        assert!(s.enabled);
        assert_eq!(s.who, Who::Unknown);
        assert_eq!(s.account_type, AccountType::Unknown);
    }

    #[test]
    fn debug_hides_passwords() {
        let r = SigninRequest {
            username: "jane".into(),
            password: "hunter2-secret".into(),
            new_password: Some("new-secret-9".into()),
        };
        let d = format!("{r:?}");
        assert!(!d.contains("hunter2") && !d.contains("new-secret"));
        let c = PasswordChangeRequest {
            username: "jane".into(),
            old_password: "old-secret".into(),
            new_password: "new-secret".into(),
        };
        assert!(!format!("{c:?}").contains("secret"));
    }
}
