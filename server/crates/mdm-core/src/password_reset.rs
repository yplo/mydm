// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Remote password reset for local accounts (docs/design/remote-unlock-and-password-reset.md;
//! docs/contracts/v1.md §40): the inventory section `local_accounts` with the device's seal key,
//! the parameters of `reset_password`, who may be reset, and the device's report.
//!
//! The server makes the temporary password, shows it once to the admin and sends only a copy
//! sealed to the device's own X25519 key ([`crate::vault::seal`], `vault_seal@1`), bound to the
//! tenant, device, reset and account. The private half never leaves the device.

use crate::envelope::{b64, unb64};
use crate::vault::{self, Sealed};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Inventory section: the device's own accounts and the key a reset is sealed to. Its presence
/// says the agent carries out `reset_password`; older agents don't send it.
pub const SECTION: &str = "local_accounts";
/// Longest a `reset_password` command waits for its device. Agents keep a replaced seal key
/// longer than this ([`KEEP_KEY_DAYS`]).
pub const TTL_SECS: i64 = 7 * 86400;
pub const KEEP_KEY_DAYS: i64 = 8;
/// A seal key is replaced after a reset used it, and at this age.
pub const KEY_MAX_DAYS: i64 = 90;
/// Hours a temporary password works when the person never signs in with it.
pub const DEFAULT_VALID_HOURS: u32 = 24;
pub const MAX_VALID_HOURS: u32 = 168;
/// Length of the temporary password: letters and digits only, so it can be read out.
pub const LENGTH: usize = 16;
/// Most accounts in the section.
pub const MAX_ACCOUNTS: usize = 200;

/// The public half of the device's seal key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealKey {
    pub kid: String,
    /// `x25519`.
    pub alg: String,
    /// base64url without padding.
    pub public_key: String,
}

impl SealKey {
    pub fn of(secret: &[u8; 32]) -> SealKey {
        let pk = vault::public_key_of(secret);
        SealKey {
            kid: format!("dev-{}", &crate::secrets::sha256_hex(&pk)[..16]),
            alg: vault::VAULT_ALG.into(),
            public_key: b64(&pk),
        }
    }
    /// The key's bytes, when this is a key we can seal to.
    pub fn bytes(&self) -> Option<[u8; 32]> {
        (self.alg == vault::VAULT_ALG)
            .then(|| unb64(&self.public_key))
            .flatten()
            .and_then(|b| b.try_into().ok())
    }
}

/// One account kept on the device itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalAccount {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    /// `local`, `mydm` (made by MyDM sign-in) or `microsoft` (a Windows account linked to a
    /// Microsoft account).
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub admin: bool,
    /// It can sign in (not disabled or expired, has a login shell).
    #[serde(default)]
    pub enabled: bool,
    /// Signing in with a password is on.
    #[serde(default)]
    pub password: bool,
    /// The person may change the password themselves.
    #[serde(default)]
    pub can_change: bool,
    /// A password change is due at the next sign-in.
    #[serde(default)]
    pub must_change: bool,
    /// Its password rotates in the credential vault.
    #[serde(default)]
    pub vault: bool,
    /// A kiosk's own account.
    #[serde(default)]
    pub kiosk: bool,
    /// Windows' built-in Administrator, whatever its name (agents from before it leave it out).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub builtin: bool,
}

/// The inventory section [`SECTION`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_key: Option<SealKey>,
    #[serde(default)]
    pub accounts: Vec<LocalAccount>,
}

/// Why an account's password can't be reset by MyDM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    Vault,
    Kiosk,
    Microsoft,
    Disabled,
    NoPassword,
    CannotChange,
    NeedsApproval,
}

impl Refusal {
    pub fn text(self) -> &'static str {
        match self {
            Refusal::Vault => {
                "its password is managed by the credential vault: rotate it there instead"
            }
            Refusal::Kiosk => "it is a kiosk's own account, which has no password to reset",
            Refusal::Microsoft => {
                "it signs in with a Microsoft account: reset the password at Microsoft"
            }
            Refusal::Disabled => "the account is disabled",
            Refusal::NoPassword => "signing in with a password is off for this account",
            Refusal::CannotChange => {
                "the account isn't allowed to change its own password, so a temporary one would stay"
            }
            Refusal::NeedsApproval => {
                "it is an administrator account and no second admin approved the reset"
            }
        }
    }
}

/// Whether `a` may be reset; the server checks it on what the device reported, the device again
/// on the account as it is. `approved`: a reset of an administrator account is allowed.
pub fn check(a: &LocalAccount, approved: bool) -> Result<(), Refusal> {
    let no = |c: bool, r: Refusal| if c { Err(r) } else { Ok(()) };
    no(a.vault, Refusal::Vault)?;
    no(a.kiosk, Refusal::Kiosk)?;
    no(a.source == "microsoft", Refusal::Microsoft)?;
    no(!a.enabled, Refusal::Disabled)?;
    no(!a.password, Refusal::NoPassword)?;
    no(!a.can_change, Refusal::CannotChange)?;
    no(a.admin && !approved, Refusal::NeedsApproval)
}

/// An account name as Windows and Linux allow them, kept free of everything that has a meaning to
/// the tools it reaches (`name:password` lines, options, domain and directory forms).
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= 64
        && s.trim() == s
        && !s.starts_with('-')
        && !s
            .chars()
            .any(|c| c.is_control() || "\"/\\[]:;|=,+*?<>@".contains(c))
}

/// `params` of `reset_password` on Windows and Linux. Android takes no parameters but
/// `reset_id`: it removes the passcode with its own reset token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Params {
    pub reset_id: Uuid,
    pub account: String,
    pub sealed: Sealed,
    /// The account may be an administrator (a second admin approved it, or approval is off).
    #[serde(default)]
    pub allow_admin: bool,
    #[serde(default = "default_hours")]
    pub valid_hours: u32,
}

fn default_hours() -> u32 {
    DEFAULT_VALID_HOURS
}

/// Associated data of the sealed password: only this device, this reset and this account.
pub fn aad(tenant_id: Uuid, device_id: Uuid, reset_id: Uuid, account: &str) -> String {
    vault::aad(
        tenant_id,
        device_id,
        &format!("password_reset:{reset_id}:{account}"),
    )
}

/// What became of a temporary password after it was set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The person chose their own.
    Changed,
    /// Nobody changed it in time: the device replaced it with one nobody knows.
    Expired,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportItem {
    pub reset_id: Uuid,
    pub outcome: Outcome,
    pub at: DateTime<Utc>,
}

/// `POST /device/v1/password-resets/report`
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    #[serde(default)]
    pub items: Vec<ReportItem>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person() -> LocalAccount {
        LocalAccount {
            name: "alice".into(),
            source: "local".into(),
            enabled: true,
            password: true,
            can_change: true,
            ..Default::default()
        }
    }

    #[test]
    fn who_may_be_reset() {
        assert_eq!(check(&person(), false), Ok(()));
        let with = |f: fn(&mut LocalAccount)| {
            let mut a = person();
            f(&mut a);
            check(&a, true)
        };
        assert_eq!(with(|a| a.vault = true), Err(Refusal::Vault));
        assert_eq!(with(|a| a.kiosk = true), Err(Refusal::Kiosk));
        assert_eq!(
            with(|a| a.source = "microsoft".into()),
            Err(Refusal::Microsoft)
        );
        assert_eq!(with(|a| a.enabled = false), Err(Refusal::Disabled));
        assert_eq!(with(|a| a.password = false), Err(Refusal::NoPassword));
        assert_eq!(with(|a| a.can_change = false), Err(Refusal::CannotChange));
        assert_eq!(with(|a| a.admin = true), Ok(()));
        let mut a = person();
        a.admin = true;
        assert_eq!(check(&a, false), Err(Refusal::NeedsApproval));
    }

    #[test]
    fn names() {
        for n in ["alice", "Anna Müller", "svc$", "a.b_c-d"] {
            assert!(valid_name(n), "{n}");
        }
        for n in [
            "",
            "-x",
            "a:b",
            "CORP\\a",
            "a@corp.example",
            "a\nb",
            " a",
            "a/b",
        ] {
            assert!(!valid_name(n), "{n:?}");
        }
    }

    #[test]
    fn sealed_for_one_device_reset_and_account() {
        let secret = [7u8; 32];
        let key = SealKey::of(&secret);
        let (t, d, r) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let s = vault::seal(
            &key.kid,
            &key.bytes().unwrap(),
            &aad(t, d, r, "alice"),
            b"pw",
        );
        assert_eq!(
            vault::open(&secret, &s, &aad(t, d, r, "alice")).unwrap(),
            b"pw"
        );
        assert!(vault::open(&secret, &s, &aad(t, d, r, "root")).is_err());
        assert!(vault::open(&secret, &s, &aad(t, r, d, "alice")).is_err());
        assert!(vault::open(&secret, &s, &aad(t, d, Uuid::nil(), "alice")).is_err());
    }

    #[test]
    fn newer_fields_and_outcomes_are_read() {
        let r: Report = serde_json::from_str(
            r#"{"items":[{"reset_id":"00000000-0000-0000-0000-000000000001","outcome":"later","at":"2026-12-06T00:00:00Z","x":1}]}"#,
        )
        .unwrap();
        assert_eq!(r.items[0].outcome, Outcome::Unknown);
        assert!(serde_json::from_str::<Section>("{}")
            .unwrap()
            .accounts
            .is_empty());
    }
}
