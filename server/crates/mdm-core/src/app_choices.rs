// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a policy does with an app's older version, newer version and uninstalled copy
//! (docs/design/app-version-choices.md): the values, which mode and setting type has which choice,
//! and the default of each. Shared by server and agent. A choice nobody made isn't in the setting,
//! so policies nobody changed stay as they were.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const WHEN_OLDER: &str = "when_older";
pub const WHEN_NEWER: &str = "when_newer";
pub const WHEN_UNINSTALLED: &str = "when_uninstalled";
/// Android, in `mdm`: `nothing` offers the app only on devices that have it already.
pub const WHEN_MISSING: &str = "when_missing";
/// Android, in `mdm`: an admin confirmed that going back deletes the app's data on the device.
/// Neither server nor agent goes back without it.
pub const DATA_LOSS: &str = "downgrade_deletes_data";

/// The choices as an admin sends them; what is left out is the mode's default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppChoices {
    /// An older version is there: `update` (by itself) or `offer` (people update it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when_older: Option<String>,
    /// A newer version is there: `restore` (back to the approved one) or `keep`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when_newer: Option<String>,
    /// Someone uninstalls the app: `reinstall` or `block` (uninstalling is blocked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when_uninstalled: Option<String>,
    /// Going back to the approved version on Android deletes the app's data on the device: `true`
    /// confirms that. Android apps refuse `when_newer: restore` without it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub android_data_loss: bool,
}

/// Why an Android app's setting can't be published: going back without the confirmation.
pub fn problem(type_name: &str, value: &Value) -> Option<String> {
    let mdm = &value["mdm"];
    (type_name == "android.applications" && mdm[WHEN_NEWER] == "restore" && mdm[DATA_LOSS] != true)
        .then(|| UNCONFIRMED.to_string())
}

/// The package of an Android app's setting that goes back and deletes data, for the audit log.
pub fn deletes_data<'a>(type_name: &str, value: &'a Value) -> Option<&'a str> {
    let mdm = &value["mdm"];
    (type_name == "android.applications" && mdm[WHEN_NEWER] == "restore" && mdm[DATA_LOSS] == true)
        .then(|| value["packageName"].as_str().unwrap_or_default())
}

const UNCONFIRMED: &str = "going back to the approved version deletes the app's data on Android devices: confirm that, or keep the newer version";

fn one_of(field: &str, got: &Option<String>, known: [&str; 2]) -> Result<(), String> {
    match got.as_deref() {
        Some(v) if !known.contains(&v) => Err(format!("{field} is {} or {}", known[0], known[1])),
        _ => Ok(()),
    }
}

/// The default of `when_older` in a mode.
pub fn older_default(mode: &str) -> &'static str {
    if mode == "store" {
        "offer"
    } else {
        "update"
    }
}

/// The default of `when_newer`: only a PC app that goes on every device was ever put back.
pub fn newer_default(mode: &str, android: bool) -> &'static str {
    if !android && matches!(mode, "install" | "vm") {
        "restore"
    } else {
        "keep"
    }
}

impl AppChoices {
    /// Refuse a value there is no such choice for.
    pub fn check(&self) -> Result<(), String> {
        one_of(WHEN_OLDER, &self.when_older, ["update", "offer"])?;
        one_of(WHEN_NEWER, &self.when_newer, ["restore", "keep"])?;
        one_of(
            WHEN_UNINSTALLED,
            &self.when_uninstalled,
            ["reinstall", "block"],
        )
    }

    /// [`Self::check`] for an app of this kind: Android's going back needs its confirmation.
    pub fn check_for(&self, android: bool) -> Result<(), String> {
        self.check()?;
        if android && self.when_newer.as_deref() == Some("restore") && !self.android_data_loss {
            return Err(UNCONFIRMED.into());
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        *self == AppChoices::default()
    }

    /// These choices, with `other`'s where this one makes none.
    pub fn or(&self, other: &AppChoices) -> AppChoices {
        let pick = |a: &Option<String>, b: &Option<String>| a.clone().or_else(|| b.clone());
        AppChoices {
            when_older: pick(&self.when_older, &other.when_older),
            when_newer: pick(&self.when_newer, &other.when_newer),
            when_uninstalled: pick(&self.when_uninstalled, &other.when_uninstalled),
            android_data_loss: self.android_data_loss || other.android_data_loss,
        }
    }

    /// Put the choices into a setting of this type that is made for this mode. A choice
    /// the mode or the type doesn't have is left out; one that is the default stays, so it still holds
    /// when the app's mode changes later.
    pub fn put(&self, mode: &str, setting_type: &str, value: &mut Value) {
        let android = setting_type.starts_with("android.");
        let play = setting_type == "android.play_app@1";
        let everywhere = matches!(mode, "install" | "vm");
        let older = self.when_older.as_deref().filter(|_| !play);
        // Windows never puts an older app package over a newer one.
        let newer = self
            .when_newer
            .as_deref()
            .filter(|_| !play && setting_type != "windows.msix_app@1");
        // An unpacked zip file has no uninstaller to block.
        let gone = self
            .when_uninstalled
            .as_deref()
            .filter(|_| everywhere && setting_type != "windows.archive_app@1");
        let block = gone == Some("block");
        let Some(o) = value.as_object_mut() else {
            return;
        };
        let at: &mut Map<String, Value> = if android {
            if older.is_none() && newer.is_none() && !block {
                return;
            }
            match o
                .entry("mdm")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
            {
                Some(m) => m,
                None => return,
            }
        } else {
            o
        };
        if let Some(v) = older {
            at.insert(WHEN_OLDER.into(), v.into());
        }
        if let Some(v) = newer {
            at.insert(WHEN_NEWER.into(), v.into());
            if android && v == "restore" && self.android_data_loss {
                at.insert(DATA_LOSS.into(), true.into());
            }
        }
        match gone {
            Some(_) if android => {
                if block {
                    at.insert("uninstallBlocked".into(), true.into());
                }
            }
            Some(v) => {
                at.insert(WHEN_UNINSTALLED.into(), v.into());
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn all(older: &str, newer: &str, gone: &str) -> AppChoices {
        AppChoices {
            when_older: Some(older.into()),
            when_newer: Some(newer.into()),
            when_uninstalled: Some(gone.into()),
            android_data_loss: false,
        }
    }

    fn made(c: &AppChoices, mode: &str, setting_type: &str) -> Value {
        let mut v = json!({"name": "A"});
        c.put(mode, setting_type, &mut v);
        v
    }

    #[test]
    fn only_what_was_chosen_is_in_the_setting() {
        let app = "desktop.applications@1";
        assert_eq!(
            made(&AppChoices::default(), "install", app),
            json!({"name": "A"})
        );
        // Also a default: it holds when the mode changes later.
        assert_eq!(
            made(&all("update", "restore", "reinstall"), "install", app),
            json!({"name": "A", "when_older": "update", "when_newer": "restore", "when_uninstalled": "reinstall"})
        );
        assert_eq!(
            made(
                &all("offer", "keep", "block"),
                "store",
                "desktop.store_app@1"
            ),
            json!({"name": "A", "when_older": "offer", "when_newer": "keep"})
        );
    }

    #[test]
    fn a_choice_goes_where_the_type_has_it() {
        let c = all("offer", "keep", "block");
        assert_eq!(
            made(&c, "install", "desktop.applications@1"),
            json!({"name": "A", "when_older": "offer", "when_newer": "keep", "when_uninstalled": "block"})
        );
        assert_eq!(
            made(&c, "upgrade", "desktop.app_upgrade@1"),
            json!({"name": "A", "when_older": "offer", "when_newer": "keep"})
        );
        assert_eq!(
            made(&c, "install", "windows.msix_app@1"),
            json!({"name": "A", "when_older": "offer", "when_uninstalled": "block"})
        );
        assert_eq!(
            made(&c, "install", "windows.archive_app@1"),
            json!({"name": "A", "when_older": "offer", "when_newer": "keep"})
        );
        assert_eq!(
            made(
                &all("offer", "restore", "block"),
                "install",
                "android.applications@1"
            ),
            json!({"name": "A", "mdm": {"when_older": "offer", "when_newer": "restore", "uninstallBlocked": true}})
        );
        assert_eq!(
            made(&c, "install", "android.play_app@1"),
            json!({"name": "A", "mdm": {"uninstallBlocked": true}})
        );
    }

    #[test]
    fn android_goes_back_only_when_the_data_loss_is_confirmed() {
        let c = AppChoices {
            android_data_loss: true,
            ..all("update", "restore", "reinstall")
        };
        let app = "android.applications";
        let v = made(&c, "install", "android.applications@1");
        assert_eq!(v["mdm"][DATA_LOSS], true);
        assert!(c.check_for(true).is_ok() && problem(app, &v).is_none());
        assert_eq!(
            deletes_data(app, &json!({"packageName": "org.x", "mdm": v["mdm"]})),
            Some("org.x")
        );
        let c = all("update", "restore", "reinstall");
        assert!(c.check_for(false).is_ok() && c.check_for(true).is_err());
        let v = made(&c, "install", "android.applications@1");
        assert!(problem(app, &v).is_some() && deletes_data(app, &v).is_none());
        // Windows and Linux keep the app's data.
        let v = made(&c, "install", "desktop.applications@1");
        assert!(problem("desktop.applications", &v).is_none());
    }

    #[test]
    fn unknown_values_are_refused() {
        assert!(all("update", "keep", "block").check().is_ok());
        assert!(all("never", "keep", "block").check().is_err());
        assert!(AppChoices::default().check().is_ok());
    }
}
