// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What is synced: one module per provider (docs/design/user-settings-sync.md, "Providers").
//!
//! A provider reads the person's local data as entries (a natural key and a JSON value), writes
//! synced items back, and says how a field both devices changed is merged ([`Rule`]). Providers
//! whose data lives nowhere else (git logins, environment tokens) keep it in the sync store
//! itself ([`Context::local`], sealed under the data key).

pub mod apps;
pub mod bookmarks;
pub mod chromium_prefs;
pub mod cli_tokens;
pub mod env_tokens;
pub mod firefox;
pub mod firefox_logins;
pub mod firefox_prefs;
pub mod git;
pub mod keepass;
pub mod pictures;
pub mod places;
pub mod profiles;
pub mod shared_bookmarks;
pub mod shell_layout;
pub mod thunderbird_prefs;
pub mod win_credentials;
pub mod win_settings;

use anyhow::Result;
use mdm_core::user_sync::merge::Rule;
use mdm_core::user_sync::ItemPlain;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Largest raw part of a file split into several items (pictures, KeePass databases): base64
/// makes it a third larger and the item must stay under the server's 256 KiB per encrypted item
/// (`user_sync.max_item_kb`).
pub const PART_BYTES: usize = 160 * 1024;

/// One local entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub key: String,
    pub value: Value,
    /// Values for this platform only (merged into the item's `value_by_platform`).
    pub value_by_platform: Option<Value>,
    /// Where the item applies; empty = everywhere.
    pub platforms: Vec<String>,
}

impl Entry {
    pub fn new(key: impl Into<String>, value: Value) -> Entry {
        Entry {
            key: key.into(),
            value,
            value_by_platform: None,
            platforms: vec![],
        }
    }
}

/// What a provider works with during a round.
pub struct Context<'a> {
    pub platform: &'a str,
    /// The merged policy setting (`desktop.user_sync@1`).
    pub setting: &'a Value,
    /// Vault-backed values: provider -> key -> value.
    pub local: &'a mut BTreeMap<String, BTreeMap<String, Value>>,
}

pub trait Provider {
    /// Name with its major, e.g. `git.credentials@1`.
    fn name(&self) -> &'static str;
    /// How a field (JSON pointer inside `value`) both sides changed is merged.
    fn rule(&self, _path: &str) -> Rule {
        Rule::NewerWins
    }
    /// Every local entry.
    fn read(&self, cx: &mut Context) -> Result<Vec<Entry>>;
    /// Writes a synced item (create or replace).
    fn write(&self, cx: &mut Context, item: &ItemPlain) -> Result<()>;
    /// Removes an entry deleted on another device.
    fn delete(&self, cx: &mut Context, key: &str) -> Result<()>;
    /// False while the app that owns the item with this key runs (writes wait).
    fn ready(&self, _key: &str) -> bool {
        true
    }
    /// False when this device has no place for the item (its browser isn't installed, its
    /// profile isn't matched here). Such items wait, and their absence is never taken for a
    /// delete; they are written once the place appears.
    fn holds(&self, _cx: &Context, _key: &str) -> bool {
        true
    }
}

/// A provider whose only local copy is the sync store.
pub struct VaultBacked {
    pub name: &'static str,
    pub rule: fn(&str) -> Rule,
}

impl Provider for VaultBacked {
    fn name(&self) -> &'static str {
        self.name
    }
    fn rule(&self, path: &str) -> Rule {
        (self.rule)(path)
    }
    fn read(&self, cx: &mut Context) -> Result<Vec<Entry>> {
        Ok(cx
            .local
            .get(self.name)
            .map(|m| m.iter().map(|(k, v)| Entry::new(k, v.clone())).collect())
            .unwrap_or_default())
    }
    fn write(&self, cx: &mut Context, item: &ItemPlain) -> Result<()> {
        cx.local
            .entry(self.name.to_string())
            .or_default()
            .insert(item.key.clone(), item.value.clone());
        Ok(())
    }
    fn delete(&self, cx: &mut Context, key: &str) -> Result<()> {
        if let Some(m) = cx.local.get_mut(self.name) {
            m.remove(key);
        }
        Ok(())
    }
}

/// Secrets are asked about; everything else: newer wins.
pub fn secret_rule(secret_fields: &'static [&'static str]) -> impl Fn(&str) -> Rule {
    move |path: &str| {
        if path.is_empty() || secret_fields.contains(&path) {
            Rule::Ask
        } else {
            Rule::NewerWins
        }
    }
}

/// Providers whose items are kept per browser profile.
const PER_PROFILE: [&str; 4] = [
    bookmarks::NAME,
    chromium_prefs::NAME,
    firefox_prefs::NAME,
    firefox_logins::NAME,
];

/// The providers this device runs: built in, filtered by the policy's `providers` list (empty:
/// all) and by the person's own choice (`chosen`, empty: all the policy allows).
pub fn enabled(setting: &Value, chosen: &[String]) -> Vec<Box<dyn Provider>> {
    let all: Vec<Box<dyn Provider>> = vec![
        git::provider(),
        env_tokens::provider(),
        Box::new(cli_tokens::CliTokens),
        Box::new(apps::Apps::from_setting(setting, apps::Env::from_os())),
        // Before the browser providers: it gives profiles their sync IDs in the same round.
        Box::new(profiles::Profiles::new(apps::Env::from_os())),
        Box::new(bookmarks::Bookmarks::new(apps::Env::from_os())),
        Box::new(chromium_prefs::ChromiumPrefs::new(apps::Env::from_os())),
        Box::new(win_credentials::WinCredentials::from_setting(setting)),
        Box::new(win_settings::WinSettings),
        Box::new(shell_layout::ShellLayout::from_os(
            crate::store::root()
                .unwrap_or_default()
                .join("taskbar-backup"),
        )),
        Box::new(pictures::Pictures::from_setting(
            setting,
            if cfg!(windows) { "windows" } else { "linux" },
            crate::store::root().unwrap_or_default().join("pictures"),
        )),
        Box::new(firefox_prefs::FirefoxPrefs::from_setting(
            setting,
            apps::Env::from_os(),
        )),
        Box::new(thunderbird_prefs::ThunderbirdPrefs::new(
            apps::Env::from_os(),
        )),
        Box::new(keepass::KeePass::from_setting(
            setting,
            apps::Env::from_os(),
        )),
    ];
    // Website passwords only where the policy names them.
    let mut all = all;
    if firefox_logins::listed(setting) {
        all.push(Box::new(firefox_logins::FirefoxLogins::new(
            apps::Env::from_os(),
        )));
    }
    let allowed: Vec<String> = setting["providers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    // Browser profiles run whenever a provider that keeps data per profile does.
    let wanted = |name: &str| {
        let on = |n: &str| {
            (allowed.is_empty() || allowed.iter().any(|a| a == n))
                && (chosen.is_empty() || chosen.iter().any(|c| c == n))
        };
        if name == profiles::NAME {
            PER_PROFILE.iter().any(|n| on(n))
        } else {
            on(name)
        }
    };
    let mut out: Vec<Box<dyn Provider>> = all.into_iter().filter(|p| wanted(p.name())).collect();
    // The person's choices themselves always sync (crate::choices).
    out.push(Box::new(VaultBacked {
        name: crate::choices::PROVIDER,
        rule: |_| Rule::NewerWins,
    }));
    out
}

/// `value_by_platform` of an item for this platform merged over its shared value.
pub fn effective_value(item: &ItemPlain, platform: &str) -> Value {
    match (&item.value, item.value_by_platform.get(platform)) {
        (Value::Object(shared), Some(Value::Object(own))) => {
            let mut m: Map<String, Value> = shared.clone();
            for (k, v) in own {
                m.insert(k.clone(), v.clone());
            }
            Value::Object(m)
        }
        (_, Some(own)) => own.clone(),
        (v, None) => v.clone(),
    }
}
