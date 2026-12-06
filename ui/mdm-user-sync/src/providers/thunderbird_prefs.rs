// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `thunderbird.prefs@1`: Thunderbird preferences on an allow-list (docs/design/user-settings-sync.md,
//! "Browser settings"; the same `prefs.js` handling as `firefox.prefs@1`).
//!
//! User-set preferences from the default profile's `prefs.js` (found through `profiles.ini` and
//! `installs.ini` under `%APPDATA%\Thunderbird` or `~/.thunderbird`), written back while
//! Thunderbird is closed. The list covers the message list and reading layout, composing
//! (HTML or plain text, spelling, quoting), fonts and languages, tabs, the start page and new-mail
//! alerts. Never accounts, identities, servers, address books, filters' folders, security,
//! proxies, add-ons, updates or telemetry, nor any value that looks like a file path. Accounts
//! differ between profiles and carry server names and logins, so they stay on each PC.
//! Item key `thunderbird|default|<pref>`, value `{"v": …}`.

use super::apps::{running, Env};
use super::firefox;
use super::firefox_prefs::{parse, path_like, rewrite, save};
use super::{Context, Entry, Provider};
use anyhow::{bail, Context as _, Result};
use mdm_core::user_sync::ItemPlain;
use serde_json::{json, Value};
use std::path::PathBuf;

pub const NAME: &str = "thunderbird.prefs@1";

pub const LIST: &[&str] = &[
    "mailnews.default_sort_order",
    "mailnews.default_sort_type",
    "mailnews.default_view_flags",
    "mailnews.default_news_sort_order",
    "mailnews.default_news_sort_type",
    "mailnews.start_page.enabled",
    "mailnews.mark_message_read.*",
    "mailnews.display.html_as",
    "mailnews.display.prefer_plaintext",
    "mailnews.message_display.disable_remote_image",
    "mail.pane_config.dynamic",
    "mail.uidensity",
    "mail.threadpane.*",
    "mail.tabs.*",
    "mail.biff.*",
    "mail.chat.show_desktop_notifications",
    "mail.spellcheck.inline",
    "mail.SpellCheckBeforeSend",
    "mail.warn_on_send_accel_key",
    "mail.compose.big_attachments.notify",
    "mail.compose.default_to_paragraph",
    "mail.compose.autosave",
    "mail.compose.autosaveinterval",
    "mail.default_send_format",
    "mail.forward_message_mode",
    "mail.reply_quote_inline",
    "mail.close_message_window.on_delete",
    "mail.delete_matches_sort_order",
    "msgcompose.font_face",
    "msgcompose.font_size",
    "msgcompose.text_color",
    "msgcompose.background_color",
    "spellchecker.dictionary",
    "font.name.*",
    "font.size.*",
    "font.minimum-size.*",
    "intl.accept_languages",
    "layout.spellcheckDefault",
    "calendar.view.*",
    "calendar.week.*",
    "calendar.timezone.local",
];

/// Never synced, whatever the list says.
const EXCLUDED: &[&str] = &[
    "mail.server.",
    "mail.identity.",
    "mail.account.",
    "mail.accountmanager.",
    "mail.smtpserver.",
    "mail.smtpservers",
    "mail.smtp.",
    "mail.root.",
    "ldap_2.",
    "mail.addr_book.",
    "mail.openpgp.",
    "mail.e2ee.",
    "security.",
    "network.proxy.",
    "extensions.",
    "app.update.",
    "toolkit.telemetry.",
    "datareporting.",
    "services.sync.",
];

fn matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(p) => name.starts_with(p),
        None => pattern == name,
    }
}

/// Whether `name` with value `v` syncs.
pub fn allowed(name: &str, v: &Value) -> bool {
    name.len() <= 200
        && !EXCLUDED.iter().any(|e| name.starts_with(e))
        && LIST.iter().any(|p| matches(p, name))
        && !path_like(v)
}

/// Thunderbird's own folder for this person.
pub fn base(env: &Env) -> Option<PathBuf> {
    if cfg!(windows) {
        Some(env.roots.get("APPDATA")?.join("Thunderbird"))
    } else {
        Some(env.home.join(".thunderbird"))
    }
}

pub struct ThunderbirdPrefs {
    env: Env,
}

impl ThunderbirdPrefs {
    pub fn new(env: Env) -> ThunderbirdPrefs {
        ThunderbirdPrefs { env }
    }

    fn file(&self) -> Option<PathBuf> {
        Some(firefox::default_profile_at(base(&self.env)?)?.join("prefs.js"))
    }
}

fn pref_of(key: &str) -> Option<&str> {
    key.strip_prefix("thunderbird|default|")
}

fn processes() -> Vec<String> {
    vec!["thunderbird".into()]
}

impl Provider for ThunderbirdPrefs {
    fn name(&self) -> &'static str {
        NAME
    }

    fn read(&self, _cx: &mut Context) -> Result<Vec<Entry>> {
        let Some(path) = self.file() else {
            return Ok(vec![]);
        };
        let Ok(text) = std::fs::read_to_string(&path) else {
            return Ok(vec![]);
        };
        Ok(parse(&text)
            .into_iter()
            .filter(|(n, v)| allowed(n, v))
            .map(|(n, v)| Entry::new(format!("thunderbird|default|{n}"), json!({ "v": v })))
            .collect())
    }

    fn write(&self, _cx: &mut Context, item: &ItemPlain) -> Result<()> {
        let name = pref_of(&item.key).context("bad Thunderbird setting key")?;
        let v = item.value.get("v").context("no value")?;
        if !(v.is_string() || v.is_number() || v.is_boolean()) || !allowed(name, v) {
            bail!("{name} isn't a Thunderbird setting that syncs");
        }
        let Some(path) = self.file() else {
            return Ok(());
        };
        save(&path, |t| rewrite(t, name, Some(v)))
    }

    fn delete(&self, _cx: &mut Context, key: &str) -> Result<()> {
        let Some(name) = pref_of(key) else {
            return Ok(());
        };
        if !LIST.iter().any(|p| matches(p, name)) {
            return Ok(());
        }
        let Some(path) = self.file().filter(|p| p.exists()) else {
            return Ok(());
        };
        save(&path, |t| rewrite(t, name, None))
    }

    fn holds(&self, _cx: &Context, _key: &str) -> bool {
        self.file()
            .and_then(|f| f.parent().map(|d| d.is_dir()))
            .unwrap_or(false)
    }

    fn ready(&self, _key: &str) -> bool {
        !running(&processes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_compose_sync_accounts_never() {
        let p = r#"user_pref("mail.pane_config.dynamic", 2);
user_pref("mail.server.server1.hostname", "imap.example.org");
user_pref("mail.identity.id1.useremail", "a@example.org");
user_pref("mail.default_send_format", 1);
user_pref("mail.biff.show_alert", false);
user_pref("font.name.serif.x-western", "Georgia");
user_pref("calendar.view.dayendhour", 19);
user_pref("mail.threadpane.listview", 1);
"#;
        let kept: Vec<String> = parse(p)
            .into_iter()
            .filter(|(n, v)| allowed(n, v))
            .map(|(n, _)| n)
            .collect();
        assert_eq!(
            kept,
            [
                "mail.pane_config.dynamic",
                "mail.default_send_format",
                "mail.biff.show_alert",
                "font.name.serif.x-western",
                "calendar.view.dayendhour",
                "mail.threadpane.listview"
            ]
        );
        assert!(!allowed("mail.server.server1.hostname", &json!("x")));
    }

    #[test]
    fn writes_into_the_default_profile() {
        let dir = std::env::temp_dir().join(format!("mydm-tb-{}", uuid::Uuid::new_v4()));
        let env = Env::under(&dir);
        let base = base(&env).unwrap();
        std::fs::create_dir_all(base.join("Profiles/abc.default-release")).unwrap();
        std::fs::write(
            base.join("profiles.ini"),
            "[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc.default-release\nDefault=1\n",
        )
        .unwrap();
        let tb = ThunderbirdPrefs::new(env);
        let item: ItemPlain = serde_json::from_value(json!({
            "provider": NAME, "key": "thunderbird|default|mail.uidensity",
            "value": {"v": 2}, "modified_at": "2026-12-05T00:00:00Z", "device": "d"
        }))
        .unwrap();
        let mut local = Default::default();
        let mut cx = Context {
            platform: crate::platform(),
            setting: &Value::Null,
            local: &mut local,
        };
        if !running(&processes()) {
            tb.write(&mut cx, &item).unwrap();
            let got = tb.read(&mut cx).unwrap();
            assert_eq!(got[0].key, "thunderbird|default|mail.uidensity");
        }
        let bad: ItemPlain = serde_json::from_value(json!({
            "provider": NAME, "key": "thunderbird|default|mail.server.server1.hostname",
            "value": {"v": "evil.example"}, "modified_at": "2026-12-05T00:00:00Z", "device": "d"
        }))
        .unwrap();
        assert!(tb.write(&mut cx, &bad).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
