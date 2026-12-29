// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Who can get into the console at a start (docs/design/role-based-access-control-for-admins.md,
//! "Starting without a bootstrap token"; security path): the bootstrap tokens are optional once an
//! Owner account or the emergency account can sign in, or while the first-run wizard is open.
//! Without any of these the server says so instead of starting locked.

use crate::AppState;
use mdm_db::{break_glass, users};

/// What stops the start when nobody could sign in.
const NOBODY: &str = "nobody could sign in: MDM_ADMIN_TOKENS is empty, and there is neither an \
     enabled Owner account nor an emergency account that can sign in. Set MDM_ADMIN_TOKENS to a random value of \
     at least 32 characters, start again, sign in with it and make the emergency account under Settings, \
     Console accounts. Then you can take the token out again. An Owner who comes through single \
     sign-on doesn't count, since the identity provider may be down";

/// Why Owner accounts didn't count, when that is the reason.
const NO_KEK: &str = "MDM_KEK is not set, and without it only the emergency account can sign in \
     with a password. Set MDM_KEK, to the value this server had before if it had one";

/// The bootstrap tokens from `MDM_ADMIN_TOKENS` (or `MDM_ADMIN_TOKEN`), comma-separated so old and
/// new can overlap. None is fine; one that is too short to be a secret isn't.
pub fn admin_tokens(get: impl Fn(&str) -> Option<String>) -> Result<Vec<String>, String> {
    let set = |k: &str| get(k).filter(|v| !v.trim().is_empty());
    let tokens: Vec<String> = set("MDM_ADMIN_TOKENS")
        .or_else(|| set("MDM_ADMIN_TOKEN"))
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(String::from)
        .collect();
    if tokens.iter().any(|t| t.len() < 32) {
        return Err(
            "every admin token in MDM_ADMIN_TOKENS must be at least 32 characters; leave the \
             variable empty for none"
                .into(),
        );
    }
    Ok(tokens)
}

/// Refuse the start when nobody could sign in. Runs after [`crate::wizard::open`].
pub async fn check(st: &AppState) -> anyhow::Result<()> {
    if !st.admin_token_hashes.is_empty() {
        return Ok(());
    }
    if break_glass::account(&st.pool, st.tenant_id)
        .await?
        .is_some_and(|u| u.disabled_at.is_none())
    {
        return Ok(());
    }
    // Password sign-in keeps second factors under the KEK, also for the account the wizard makes.
    if st.signer.is_none() {
        anyhow::bail!("{NOBODY}. {NO_KEK}");
    }
    if st.wizard.is_open()
        || users::owner_can_sign_in(&st.pool, st.tenant_id, st.webauthn_rp.is_some()).await?
    {
        return Ok(());
    }
    anyhow::bail!(NOBODY)
}

#[cfg(test)]
mod tests {
    use super::admin_tokens;

    #[test]
    fn tokens_are_optional_but_never_short() {
        let of = |tokens: &'static str, token: &'static str| {
            admin_tokens(|k| match k {
                "MDM_ADMIN_TOKENS" => Some(tokens.to_string()),
                "MDM_ADMIN_TOKEN" => Some(token.to_string()),
                _ => None,
            })
        };
        assert!(admin_tokens(|_| None).unwrap().is_empty());
        assert!(of("", " ").unwrap().is_empty());
        assert!(of(" , ", "").unwrap().is_empty());
        let (a, b) = (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        );
        assert_eq!(of("", a).unwrap(), [a]);
        assert_eq!(
            of(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ""
            )
            .unwrap(),
            [a, b]
        );
        assert!(of("short", a).is_err());
        assert!(of("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,short", "").is_err());
    }
}
