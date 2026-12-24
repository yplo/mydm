// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The local administrator named after the company, and sign-in with a MyDM username, in each
//! platform's default policy (docs/design/company-admin-and-default-sign-in.md).
//!
//! Here: the account name made from the organization's name (mirrored by the console's
//! `companyAdmin.ts`, both tested against `schema/test-vectors/company-admin.json`), what an admin
//! chose in the first-run or the upgrade wizard, and the settings those choices add to a policy.

use crate::policy::Setting;
use crate::user_signin::{valid_account_name, MAX_ACCOUNT_NAME};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The name without a usable organization name.
pub const FALLBACK_NAME: &str = "mydm-admin";
const ENDING: &str = "-admin";
/// Setting ids in the default policies.
pub const ADMIN_SETTING: &str = "company-admin";
pub const SIGNIN_SETTING: &str = "mydm-sign-in";
pub const ROTATION_TYPE: &str = "desktop.credential_rotation@1";
pub const SIGNIN_TYPE: &str = "desktop.user_signin@1";

/// Latin letters with an accent, and the letters they become.
const FOLD: &[(&str, &str)] = &[
    ("àáâãäåāăą", "a"),
    ("çćĉċč", "c"),
    ("ďđð", "d"),
    ("èéêëēĕėęě", "e"),
    ("ĝğġģ", "g"),
    ("ĥħ", "h"),
    ("ìíîïĩīĭįı", "i"),
    ("ĵ", "j"),
    ("ķ", "k"),
    ("ĺļľŀł", "l"),
    ("ñńņň", "n"),
    ("òóôõöøōŏő", "o"),
    ("ŕŗř", "r"),
    ("śŝşšș", "s"),
    ("ţťŧț", "t"),
    ("ùúûüũūŭůűų", "u"),
    ("ŵ", "w"),
    ("ýÿŷ", "y"),
    ("źżž", "z"),
    ("ß", "ss"),
    ("æ", "ae"),
    ("œ", "oe"),
    ("þ", "th"),
];

/// The administrator's account name for an organization: lower case, accents removed, every other
/// character a hyphen, `-admin` at the end, at most 20 characters (the organization's part is
/// cut). A name that starts with a digit gets `co-` in front, since account names start with a
/// letter. [`FALLBACK_NAME`] when nothing usable is left.
pub fn account_name(organization: &str) -> String {
    let mut s = String::new();
    for c in organization.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            s.push(c);
        } else if let Some((_, to)) = FOLD.iter().find(|(from, _)| from.contains(c)) {
            s.push_str(to);
        } else if !s.is_empty() && !s.ends_with('-') {
            s.push('-');
        }
    }
    if s.starts_with(|c: char| c.is_ascii_digit()) {
        s.insert_str(0, "co-");
    }
    s.truncate(MAX_ACCOUNT_NAME - ENDING.len());
    let s = s.trim_end_matches('-');
    let name = format!("{s}{ENDING}");
    if s.is_empty() || !valid_account_name(&name) {
        return FALLBACK_NAME.into();
    }
    name
}

/// What an admin chose, kept as the outcome of the setup step [`Choices::STEP`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Choices {
    /// Make the local administrator.
    pub admin: bool,
    /// Its name; empty: made from the organization's name when the policies are published.
    pub name: String,
    /// Disable the built-in Windows Administrator.
    pub disable_builtin: bool,
    /// Sign-in with a MyDM username.
    pub signin: bool,
}

impl Default for Choices {
    /// What new installations get unless somebody unticks it.
    fn default() -> Self {
        Choices {
            admin: true,
            name: String::new(),
            disable_builtin: true,
            signin: true,
        }
    }
}

impl Choices {
    /// The `setup_steps` entry that records the decision. While it is missing, nobody has been
    /// asked yet (an installation from before this existed) and the upgrade wizard asks.
    pub const STEP: &'static str = "company_admin";

    pub fn none() -> Self {
        Choices {
            admin: false,
            name: String::new(),
            disable_builtin: false,
            signin: false,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.name.is_empty() && !valid_account_name(&self.name) {
            return Err(format!(
                "`{}` can't be the administrator's name: use at most {MAX_ACCOUNT_NAME} lower-case \
                 letters, digits, - and _, starting with a letter, and not a built-in account",
                self.name
            ));
        }
        if self.disable_builtin && !self.admin {
            return Err(
                "the built-in administrator can only be disabled when devices get another one"
                    .into(),
            );
        }
        Ok(())
    }

    /// The settings to add to a platform's default policy. `name`: the account's name.
    pub fn settings(&self, platform: &str, name: &str) -> Vec<Value> {
        let mut out = vec![];
        if self.admin && matches!(platform, "windows" | "linux" | "freebsd") {
            let mut value =
                json!({"account": name, "create_if_missing": true, "existing": "refuse"});
            if platform == "windows" && self.disable_builtin {
                value["disable_builtin"] = json!(true);
            }
            out.push(json!({
                "type": ROTATION_TYPE,
                "id": ADMIN_SETTING,
                "platforms": [platform],
                "value": value,
            }));
        }
        if self.signin && matches!(platform, "windows" | "linux") {
            out.push(json!({
                "type": SIGNIN_TYPE,
                "id": SIGNIN_SETTING,
                "platforms": [platform],
                "value": {},
            }));
        }
        out
    }
}

/// The administrator a setting makes and keeps, for a network install to make beforehand: not the
/// built-in account, and a name every installer accepts.
pub fn made_by(s: &Setting) -> Option<&str> {
    if s.setting_type != ROTATION_TYPE || s.value["create_if_missing"] != json!(true) {
        return None;
    }
    s.value["account"]
        .as_str()
        .filter(|a| valid_account_name(a))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_the_shared_vectors() {
        let v: Value = serde_json::from_str(include_str!(
            "../../../../schema/test-vectors/company-admin.json"
        ))
        .unwrap();
        for c in v["names"].as_array().unwrap() {
            let org = c["organization"].as_str().unwrap();
            let name = account_name(org);
            assert_eq!(name, c["account"].as_str().unwrap(), "{org}");
            assert!(valid_account_name(&name), "{name}");
        }
    }

    #[test]
    fn choices() {
        // A request or record without the fields means the defaults.
        let c: Choices = serde_json::from_str("{}").unwrap();
        assert_eq!(c, Choices::default());
        c.validate().unwrap();
        let mut bad = c.clone();
        bad.name = "Administrator".into();
        assert!(bad.validate().is_err());
        let mut bad = c.clone();
        bad.admin = false;
        assert!(bad.validate().is_err());
        Choices::none().validate().unwrap();

        let of = |p: &str| -> Vec<Setting> {
            serde_json::from_value(Value::Array(c.settings(p, "acme-admin"))).unwrap()
        };
        let win = of("windows");
        assert_eq!(win.len(), 2);
        assert_eq!(made_by(&win[0]), Some("acme-admin"));
        assert_eq!(win[0].value["existing"], "refuse");
        assert_eq!(win[0].value["disable_builtin"], true);
        assert_eq!(made_by(&win[1]), None);
        assert!(of("linux")[0].value.get("disable_builtin").is_none());
        assert_eq!(of("freebsd").len(), 1);
        assert!(of("android").is_empty());
        assert!(Choices::none().settings("windows", "x").is_empty());
    }
}
