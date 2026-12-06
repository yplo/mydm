// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Second factors at the OS sign-in (contract §35; docs/design/identity-sso-and-sign-in-security.md,
//! "Second factors at the OS sign-in", "Registering and removing factors", "Lost factors and
//! recovery"): the setting `desktop.signin_factor@1`, the rules the agent applies when it checks
//! a factor offline (TOTP, HOTP, recovery codes, lockout), and the `/device/v1/factors` wire types.
//!
//! The device checks factors itself, so a sign-in works without the server. Who holds a factor is
//! a *holder*: a device user (the same factors on every device they use, decision 5 of the design)
//! or one local account on one device when no device user is known for it.

use crate::otp;
use argon2::password_hash::{
    rand_core::OsRng as PhcRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use chrono::{DateTime, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const SETTING_TYPE: &str = "desktop.signin_factor@1";
/// The `unlock@1` action that lets one account sign in once without its factor.
pub const BYPASS_ACTION: &str = "bypass_signin_factor";
/// Recovery codes handed out with the first factor.
pub const RECOVERY_CODES: usize = 10;
/// Wrong factors before an account's sign-in locks.
pub const LOCK_AFTER: u32 = 5;
/// The first lock; each further wrong factor doubles it, up to `LOCK_MAX_SECS`.
pub const LOCK_FIRST_SECS: u64 = 60;
pub const LOCK_MAX_SECS: u64 = 3600;
/// A registration that wasn't confirmed with a code is dropped after this long.
pub const PENDING_MINUTES: i64 = 5;
/// The issuer shown in authenticator apps.
pub const ISSUER: &str = "MyDM";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// No factor is asked for (the setting is as good as absent).
    #[default]
    Off,
    /// Asked for when the person has registered one.
    Optional,
    /// Everyone covered needs one; a person without one registers within `grace_days`.
    Required,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Totp,
    Hotp,
    SecurityKey,
    /// A recovery code (one-time; not registered by people, handed out with the first factor).
    Recovery,
    #[serde(other)]
    Unknown,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Totp => "totp",
            Kind::Hotp => "hotp",
            Kind::SecurityKey => "security_key",
            Kind::Recovery => "recovery",
            Kind::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> Kind {
        serde_json::from_value(serde_json::Value::String(s.into())).unwrap_or(Kind::Unknown)
    }
    /// Kinds a person registers with a shared secret (an authenticator app or a token).
    pub fn is_otp(self) -> bool {
        matches!(self, Kind::Totp | Kind::Hotp)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Accounts {
    /// Every account that signs in interactively.
    #[default]
    AllInteractive,
    /// Only `account_names` and members of `account_groups`.
    Listed,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    /// The sign-in screen and the text console.
    Console,
    /// Unlocking a session that is already signed in.
    Unlock,
    /// Remote Desktop (asked after the connection, since NLA checks the password first).
    Rdp,
    /// The administrator prompt (Windows) or `sudo` (Linux).
    Elevation,
    /// `sshd` (Linux, FreeBSD); never on unless listed.
    Ssh,
    #[serde(other)]
    Unknown,
}

/// The value of `desktop.signin_factor@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default = "default_factors")]
    pub factors: Vec<Kind>,
    #[serde(default)]
    pub accounts: Accounts,
    #[serde(default)]
    pub account_names: Vec<String>,
    #[serde(default)]
    pub account_groups: Vec<String>,
    /// Accounts never asked (local names).
    #[serde(default)]
    pub exempt: Vec<String>,
    /// The vault-managed admin account (break-glass) is exempt unless this is off.
    #[serde(default = "yes")]
    pub exempt_vault_admin: bool,
    #[serde(default)]
    pub also_directory_accounts: bool,
    #[serde(default = "default_surfaces")]
    pub surfaces: Vec<Surface>,
    /// Unlocking a session may skip the factor for this long after the last one (0 = every time).
    #[serde(default)]
    pub remember_minutes: u32,
    /// `required`: how long a person without a factor may still sign in without one.
    #[serde(default = "default_grace")]
    pub grace_days: u32,
    /// Security keys must check their PIN (user verification).
    #[serde(default = "yes")]
    pub require_pin: bool,
    /// Windows: whether Windows Hello (PIN, face, fingerprint) and smart cards stay offered at the
    /// sign-in and unlock screens (added 6 Dec 2026; older agents ignore it and keep them).
    #[serde(default)]
    pub windows_hello: WindowsHello,
}

/// `windows_hello` of [`Setting`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsHello {
    /// Offered as Windows offers them, without a second factor (they are strong sign-ins).
    #[default]
    Allow,
    /// Hidden while the setting is on, so people sign in with their password and a factor.
    RequireFactor,
    /// A value a newer server sent: treated as `allow`.
    #[serde(other)]
    Unknown,
}

fn yes() -> bool {
    true
}
fn default_factors() -> Vec<Kind> {
    vec![Kind::Totp, Kind::SecurityKey]
}
fn default_surfaces() -> Vec<Surface> {
    vec![Surface::Console, Surface::Unlock]
}
fn default_grace() -> u32 {
    7
}

impl Default for Setting {
    fn default() -> Self {
        serde_json::from_str("{}").expect("defaults")
    }
}

/// What the account must do at a sign-in on `surface`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Need {
    /// Nothing more: not covered, exempt, or no factor and `optional`.
    None,
    /// A factor (or a recovery code, or an offline bypass code).
    Factor,
    /// `required`, no factor, grace over: register one now (the sign-in screen shows the QR).
    Register,
    /// `required`, no factor, still in grace: let in, and remind.
    RegisterSoon,
    #[serde(other)]
    Unknown,
}

/// Who is asked, on which surface (the agent's decision; pure so tests and every agent agree).
/// `groups` are the account's local groups; `has_factor` whether it holds an active factor
/// (recovery codes alone don't count); `grace_ends` when a person without one must register.
#[allow(clippy::too_many_arguments)]
pub fn need(
    s: &Setting,
    surface: Surface,
    account: &str,
    groups: &[String],
    directory_account: bool,
    vault_admin: bool,
    has_factor: bool,
    grace_ends: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Need {
    let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    if matches!(s.mode, Mode::Off | Mode::Unknown)
        || !s.surfaces.contains(&surface)
        || (directory_account && !s.also_directory_accounts)
        || (vault_admin && s.exempt_vault_admin)
        || s.exempt.iter().any(|e| same(e, account))
    {
        return Need::None;
    }
    let covered = match s.accounts {
        Accounts::AllInteractive => true,
        Accounts::Listed => {
            s.account_names.iter().any(|n| same(n, account))
                || s.account_groups
                    .iter()
                    .any(|g| groups.iter().any(|h| same(g, h)))
        }
        Accounts::Unknown => false,
    };
    if !covered {
        return Need::None;
    }
    if has_factor {
        return Need::Factor;
    }
    match s.mode {
        Mode::Required if grace_ends.is_some_and(|g| now >= g) => Need::Register,
        Mode::Required => Need::RegisterSoon,
        _ => Need::None,
    }
}

/// Seconds an account stays locked after `failures` wrong factors in a row (0 = not locked):
/// 1 minute at the fifth, doubling with each further one, at most an hour.
pub fn lock_secs(failures: u32) -> u64 {
    if failures < LOCK_AFTER {
        return 0;
    }
    let doublings = (failures - LOCK_AFTER).min(16);
    (LOCK_FIRST_SECS << doublings).min(LOCK_MAX_SECS)
}

/// A new TOTP or HOTP secret: 20 random bytes (160 bits, as RFC 4226 recommends), base32.
pub fn new_otp_secret() -> String {
    let mut b = [0u8; 20];
    rand::thread_rng().fill(&mut b);
    otp::base32_encode(&b)
}

/// The `otpauth://` URI an authenticator app scans (SHA-1, 6 digits, 30 s: what every app reads).
pub fn otpauth_uri(kind: Kind, account: &str, secret_b32: &str) -> String {
    let k = if kind == Kind::Hotp { "hotp" } else { "totp" };
    otp::otpauth_uri(k, ISSUER, account, secret_b32)
}

/// Check a TOTP code: `last_step` is the last step this device accepted (a code works once).
/// Returns the step to store.
pub fn check_totp(secret_b32: &str, code: &str, unix: i64, last_step: i64) -> Option<i64> {
    let secret = otp::base32_decode(secret_b32)?;
    otp::totp_verify(&secret, code.trim(), unix, last_step)
}

/// Check an HOTP code from `counter` on (look-ahead 10). Returns the next counter to store.
pub fn check_hotp(secret_b32: &str, code: &str, counter: u64) -> Option<u64> {
    let secret = otp::base32_decode(secret_b32)?;
    otp::hotp_verify(&secret, code.trim(), counter)
}

/// Resynchronise an HOTP token that ran ahead of the window: two consecutive codes within
/// `RESYNC_WINDOW` steps of `counter`. Returns the next counter to store.
pub fn resync_hotp(secret_b32: &str, first: &str, second: &str, counter: u64) -> Option<u64> {
    const RESYNC_WINDOW: u64 = 1000;
    let secret = otp::base32_decode(secret_b32)?;
    let eq = |a: &str, b: &str| crate::secrets::constant_time_eq(a.as_bytes(), b.as_bytes());
    (counter..counter + RESYNC_WINDOW)
        .find(|c| {
            eq(&otp::hotp(&secret, *c, otp::DIGITS), first.trim())
                && eq(&otp::hotp(&secret, c + 1, otp::DIGITS), second.trim())
        })
        .map(|c| c + 2)
}

const RECOVERY_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

/// Ten new recovery codes (`xxxx-xxxx`, no look-alike characters) and their Argon2id hashes.
pub fn new_recovery_codes() -> (Vec<String>, Vec<String>) {
    let mut rng = rand::thread_rng();
    let codes: Vec<String> = (0..RECOVERY_CODES)
        .map(|_| {
            let mut c = String::with_capacity(9);
            for i in 0..8 {
                if i == 4 {
                    c.push('-');
                }
                c.push(RECOVERY_ALPHABET[rng.gen_range(0..RECOVERY_ALPHABET.len())] as char);
            }
            c
        })
        .collect();
    let hashes = codes.iter().map(|c| hash_recovery(c)).collect();
    (codes, hashes)
}

/// A typed recovery code as hashed: lower case, without spaces and dashes.
pub fn normalize_recovery(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// `a2id$` + the PHC string of the normalised code (same scheme prefix as console passwords).
pub fn hash_recovery(code: &str) -> String {
    let salt = SaltString::generate(&mut PhcRng);
    let phc = Argon2::default()
        .hash_password(normalize_recovery(code).as_bytes(), &salt)
        .expect("argon2")
        .to_string();
    format!("a2id${phc}")
}

pub fn check_recovery(stored: &str, typed: &str) -> bool {
    let n = normalize_recovery(typed);
    if n.len() != 8 {
        return false;
    }
    let Some(phc) = stored.strip_prefix("a2id$") else {
        return false;
    };
    PasswordHash::new(phc)
        .is_ok_and(|h| Argon2::default().verify_password(n.as_bytes(), &h).is_ok())
}

// ---- /device/v1/factors (contract §35) ----

/// `POST /device/v1/factors`: start registering a factor for the local `account` (named by the
/// agent from the socket connection, never by the person).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactorStart {
    pub kind: Option<Kind>,
    pub account: String,
    #[serde(default)]
    pub label: String,
    /// A hardware token's serial number (added 6 Dec 2026, contract §35.8): start a factor from
    /// the token an admin assigned to the device's user; `kind` is the token's then. Older
    /// servers ignore it and start an authenticator app, which the agent then refuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// A security key the device registered (contract §35.9, added 6 Dec 2026): its credential
    /// ID and COSE public key (base64url, no padding). `kind` is `security_key` then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

/// Why a security key couldn't be used (contract §35.9): the sign-in socket's `key_problem`
/// and the local socket's error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyProblem {
    /// No security key is plugged in.
    NoKey,
    /// More than one is plugged in (adding a key).
    SeveralKeys,
    /// None of the keys holds the account's credentials.
    NotRegistered,
    /// Not touched in time.
    Timeout,
    PinRequired,
    PinInvalid,
    PinBlocked,
    /// The key has no PIN set and the policy asks for one.
    PinNotSet,
    /// The key can't check a PIN and the policy asks for one.
    NoPinSupport,
    /// This key is registered already.
    Excluded,
    /// Anything else (I/O, a key answering nonsense).
    Failed,
    #[serde(other)]
    Unknown,
}

impl KeyProblem {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyProblem::NoKey => "no_key",
            KeyProblem::SeveralKeys => "several_keys",
            KeyProblem::NotRegistered => "not_registered",
            KeyProblem::Timeout => "timeout",
            KeyProblem::PinRequired => "pin_required",
            KeyProblem::PinInvalid => "pin_invalid",
            KeyProblem::PinBlocked => "pin_blocked",
            KeyProblem::PinNotSet => "pin_not_set",
            KeyProblem::NoPinSupport => "no_pin_support",
            KeyProblem::Excluded => "excluded",
            KeyProblem::Failed => "failed",
            KeyProblem::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<KeyProblem> {
        serde_json::from_value(serde_json::Value::String(s.into()))
            .ok()
            .filter(|p| *p != KeyProblem::Unknown)
    }
}

impl From<&crate::fido::Error> for KeyProblem {
    fn from(e: &crate::fido::Error) -> Self {
        use crate::fido::Error as E;
        match e {
            E::NoDevice => KeyProblem::NoKey,
            E::SeveralKeys => KeyProblem::SeveralKeys,
            E::NoCredentials => KeyProblem::NotRegistered,
            E::Timeout => KeyProblem::Timeout,
            E::PinRequired => KeyProblem::PinRequired,
            E::PinInvalid { .. } => KeyProblem::PinInvalid,
            E::PinBlocked => KeyProblem::PinBlocked,
            E::PinNotSet => KeyProblem::PinNotSet,
            E::NoPinSupport => KeyProblem::NoPinSupport,
            E::Excluded => KeyProblem::Excluded,
            _ => KeyProblem::Failed,
        }
    }
}

/// The answer: the secret to show as a QR code until the person confirms it (5 minutes). For a
/// hardware token `secret` and `otpauth_uri` are empty and `serial` names it: the person types a
/// code the token shows.
#[derive(Clone, Serialize, Deserialize)]
pub struct FactorStarted {
    pub id: Uuid,
    pub kind: Kind,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub otpauth_uri: String,
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
}

impl FactorStarted {
    /// Whether this is a hardware token (no QR code to show).
    pub fn is_token(&self) -> bool {
        self.serial.is_some()
    }
}

impl std::fmt::Debug for FactorStarted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FactorStarted")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// The caller's own factors as the tray shows them (`agent_local@1` `factor_list`, contract
/// §35.7): never a secret or a code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyFactors {
    /// The account the factors are for, as the device names it.
    pub account: String,
    /// The policy's mode (`off` without the setting).
    pub mode: Mode,
    /// What this account must give at the console now.
    pub need: Need,
    /// Kinds the policy lets people add.
    #[serde(default)]
    pub allowed: Vec<Kind>,
    #[serde(default)]
    pub factors: Vec<MyFactor>,
    #[serde(default)]
    pub recovery_codes_left: u32,
    /// Grace time for adding a first factor ends then (`required` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register_by: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyFactor {
    pub id: Uuid,
    pub kind: Kind,
    #[serde(default)]
    pub label: String,
}

/// `POST /device/v1/factors/{id}/confirm`.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct FactorConfirm {
    pub account: String,
    pub code: String,
}

/// The answer: with the holder's first factor, its recovery codes, shown once.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct FactorConfirmed {
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_codes: Vec<String>,
}

impl std::fmt::Debug for FactorConfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FactorConfirmed")
            .field("id", &self.id)
            .field("recovery_codes", &self.recovery_codes.len())
            .finish()
    }
}

/// `DELETE /device/v1/factors/{id}` body: the agent checked the password and a factor first.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactorRemove {
    pub account: String,
}

/// One factor as a device holds it.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceFactor {
    pub id: Uuid,
    pub kind: Kind,
    #[serde(default)]
    pub label: String,
    /// TOTP/HOTP: the base32 secret (the device seals it at rest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// HOTP: the highest counter any device reported; the device never goes below it.
    #[serde(default)]
    pub counter: u64,
    /// Security keys: the credential ID and COSE public key (base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl std::fmt::Debug for DeviceFactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceFactor")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

/// A recovery code's hash (the code itself never leaves the server after it was shown).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryHash {
    pub id: Uuid,
    pub hash: String,
}

/// One holder's factors on this device: the local accounts they cover here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Holder {
    pub id: Uuid,
    /// The device user, when the holder is a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_user_id: Option<Uuid>,
    #[serde(default)]
    pub display_name: String,
    pub accounts: Vec<String>,
    pub factors: Vec<DeviceFactor>,
    #[serde(default)]
    pub recovery: Vec<RecoveryHash>,
    /// When the holder's grace to register a factor began (`required` mode), e.g. after a reset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_from: Option<DateTime<Utc>>,
}

/// `GET /device/v1/factors`: every holder bound to this device. The device replaces what it held
/// with this answer (anything missing was removed or reset).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceFactors {
    pub holders: Vec<Holder>,
}

/// `POST /device/v1/factors/usage`: what the device used since its last report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactorUsage {
    /// HOTP counters after use, so other devices stop accepting the same codes.
    #[serde(default)]
    pub hotp: Vec<HotpCounter>,
    /// Factors used to sign in (last use per factor).
    #[serde(default)]
    pub used: Vec<FactorUsed>,
    /// Recovery codes spent.
    #[serde(default)]
    pub recovery_used: Vec<FactorUsed>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotpCounter {
    pub id: Uuid,
    pub counter: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactorUsed {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    #[serde(default)]
    pub account: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn on(mode: Mode) -> Setting {
        Setting {
            mode,
            ..Setting::default()
        }
    }

    #[test]
    fn defaults_are_safe() {
        let s = Setting::default();
        assert_eq!(s.mode, Mode::Off);
        assert!(s.exempt_vault_admin);
        assert!(s.surfaces.contains(&Surface::Console));
        assert!(!s.surfaces.contains(&Surface::Ssh));
        let v: Setting = serde_json::from_str(r#"{"mode":"later","surfaces":["x"]}"#).unwrap();
        assert_eq!(v.mode, Mode::Unknown);
        assert_eq!(v.surfaces, vec![Surface::Unknown]);
    }

    #[test]
    fn who_is_asked() {
        let now = Utc::now();
        let n = |s: &Setting, acct: &str, has: bool, vault: bool, grace: Option<DateTime<Utc>>| {
            need(
                s,
                Surface::Console,
                acct,
                &[],
                false,
                vault,
                has,
                grace,
                now,
            )
        };
        assert_eq!(n(&on(Mode::Off), "ana", true, false, None), Need::None);
        assert_eq!(
            n(&on(Mode::Optional), "ana", true, false, None),
            Need::Factor
        );
        assert_eq!(
            n(&on(Mode::Optional), "ana", false, false, None),
            Need::None
        );
        assert_eq!(n(&on(Mode::Required), "ana", true, true, None), Need::None);
        let grace_over = Some(now - Duration::days(1));
        let in_grace = Some(now + Duration::days(1));
        assert_eq!(
            n(&on(Mode::Required), "ana", false, false, in_grace),
            Need::RegisterSoon
        );
        assert_eq!(
            n(&on(Mode::Required), "ana", false, false, grace_over),
            Need::Register
        );
        let mut s = on(Mode::Required);
        s.exempt = vec!["Kiosk".into()];
        assert_eq!(n(&s, "kiosk", true, false, None), Need::None);
        s.accounts = Accounts::Listed;
        s.account_groups = vec!["staff".into()];
        assert_eq!(n(&s, "ana", true, false, None), Need::None);
        let g = vec!["Staff".to_string()];
        assert_eq!(
            need(
                &s,
                Surface::Console,
                "ana",
                &g,
                false,
                false,
                true,
                None,
                now
            ),
            Need::Factor
        );
        assert_eq!(
            need(&s, Surface::Ssh, "ana", &g, false, false, true, None, now),
            Need::None,
            "ssh only when listed"
        );
        assert_eq!(
            need(
                &s,
                Surface::Console,
                "ana",
                &g,
                true,
                false,
                true,
                None,
                now
            ),
            Need::None,
            "directory accounts get MFA from their IdP"
        );
    }

    #[test]
    fn lockout_doubles_to_an_hour() {
        assert_eq!(lock_secs(4), 0);
        assert_eq!(lock_secs(5), 60);
        assert_eq!(lock_secs(6), 120);
        assert_eq!(lock_secs(10), 1920);
        assert_eq!(lock_secs(11), 3600);
        assert_eq!(lock_secs(400), 3600);
    }

    #[test]
    fn otp_and_resync() {
        let secret = otp::base32_encode(b"12345678901234567890");
        assert_eq!(check_hotp(&secret, "969429", 0), Some(4));
        // Codes 20 and 21 are past the look-ahead window; two in a row resync.
        let k = b"12345678901234567890";
        let (a, b) = (otp::hotp(k, 20, 6), otp::hotp(k, 21, 6));
        assert_eq!(check_hotp(&secret, &a, 0), None);
        assert_eq!(resync_hotp(&secret, &a, &b, 0), Some(22));
        assert_eq!(resync_hotp(&secret, &b, &a, 0), None);
        let step = check_totp(&secret, "287082", 59, 0).unwrap();
        assert_eq!(
            check_totp(&secret, "287082", 59, step),
            None,
            "once per device"
        );
        let uri = otpauth_uri(Kind::Totp, "ana", &secret);
        assert!(uri.starts_with("otpauth://totp/MyDM:ana?secret="));
        assert_eq!(new_otp_secret().len(), 32);
    }

    #[test]
    fn recovery_codes_work_once_and_ignore_formatting() {
        let (codes, hashes) = new_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        assert!(codes
            .iter()
            .all(|c| c.len() == 9 && c.as_bytes()[4] == b'-'));
        assert!(check_recovery(
            &hashes[0],
            &codes[0].to_uppercase().replace('-', " ")
        ));
        assert!(!check_recovery(&hashes[0], &codes[1]));
        assert!(!check_recovery("plain", &codes[0]));
    }

    #[test]
    fn secrets_stay_out_of_debug() {
        let f = FactorStarted {
            serial: None,
            id: Uuid::nil(),
            kind: Kind::Totp,
            secret: "JBSWY3DPEHPK3PXP".into(),
            otpauth_uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into(),
            expires_at: Utc::now(),
        };
        assert!(!format!("{f:?}").contains("JBSWY3DP"));
    }
}
