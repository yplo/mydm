// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App details owned by the app (docs/design/app-lifecycle-and-internal-app-store.md, "App
//! details"): at publish, every app setting that names a catalog app in `mdm.app_id` takes the
//! app's name, category, publisher and description, and its package fields (size; on Android
//! also version code and signer) from the content store and the uploaded version, so a policy
//! can't drift from the catalog. A detail the app doesn't hold stays as the setting has it. The
//! wire format is unchanged: these are the fields the settings already carry.

use crate::AppState;
use mdm_core::policy::Setting;
use mdm_core::store::shorten;
use mdm_http::ApiResult;
use serde_json::{Map, Value};
use uuid::Uuid;

/// Setting types that carry an app (the same as `app_arch`).
const DESKTOP: [&str; 9] = crate::app_arch::DESKTOP_TYPES;
const ANDROID: &str = crate::app_arch::ANDROID_TYPE;

/// The app's details as the settings use them.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Details {
    pub name: Option<String>,
    pub category: Option<String>,
    pub publisher: Option<String>,
    pub description: Option<String>,
}

/// Cut to `max` characters after trimming; `None` when nothing is left.
fn cut(v: Option<&str>, max: usize) -> Option<String> {
    let t: String = v?.trim().chars().take(max).collect();
    (!t.is_empty()).then_some(t)
}

fn put(o: &mut Map<String, Value>, key: &str, v: &Option<String>) {
    if let Some(v) = v {
        o.insert(key.into(), Value::String(v.clone()));
    }
}

/// Write the details into one setting's value (the part that needs no database).
pub fn apply(setting_type: &str, value: &mut Value, d: &Details) {
    match setting_type {
        "desktop.store_app@1" => {
            let Some(o) = value.as_object_mut() else {
                return;
            };
            put(o, "name", &cut(d.name.as_deref(), 100));
            put(o, "category", &cut(d.category.as_deref(), 60));
            put(o, "publisher", &cut(d.publisher.as_deref(), 100));
            put(
                o,
                "description",
                &shorten(d.description.as_deref().unwrap_or_default(), 500),
            );
        }
        "desktop.applications@1"
        | "desktop.app_upgrade@1"
        | "desktop.runtime@1"
        | "windows.vm_guest_app@1"
        | "linux.apk_package@1"
        | "freebsd.pkg_package@1" => {
            if let Some(o) = value.as_object_mut() {
                put(o, "name", &cut(d.name.as_deref(), 100));
            }
        }
        mdm_core::archive_app::SETTING_TYPE | mdm_core::msix_app::SETTING_TYPE => {
            if let Some(o) = value.as_object_mut() {
                put(o, "name", &cut(d.name.as_deref(), 100));
                put(o, "publisher", &cut(d.publisher.as_deref(), 100));
            }
        }
        t if t == ANDROID => {
            if let Some(m) = value.get_mut("mdm").and_then(Value::as_object_mut) {
                put(m, "name", &cut(d.name.as_deref(), 200));
                put(m, "category", &cut(d.category.as_deref(), 60));
            }
        }
        _ => {}
    }
}

fn app_id(value: &Value) -> Option<Uuid> {
    value
        .pointer("/mdm/app_id")
        .and_then(Value::as_str)
        .and_then(|a| a.parse().ok())
}

/// Fill the app's details and package fields into the settings before they are validated.
pub async fn stamp(st: &AppState, settings: &mut [Setting]) -> ApiResult<()> {
    for s in settings.iter_mut() {
        let android = s.setting_type == ANDROID;
        if !android && !DESKTOP.contains(&s.setting_type.as_str()) {
            continue;
        }
        // Package fields from the stored file, whether or not the setting names a catalog app.
        let sha = s
            .value
            .pointer("/mdm/sha256")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(sha) = &sha {
            if let Some(blob) = mdm_db::apps::blob(&st.pool, st.tenant_id, sha).await? {
                if let Some(m) = s.value.get_mut("mdm").and_then(Value::as_object_mut) {
                    m.insert("size".into(), Value::from(blob.size));
                }
            }
        }
        // Android: the version code and signer of the uploaded APK with that hash.
        if android {
            if let Some(sha) = &sha {
                let row: Option<(i64, Option<String>)> = sqlx::query_as(
                    "SELECT version_code, signing_cert_sha256 FROM app_versions
                      WHERE tenant_id = $1 AND sha256 = $2 ORDER BY created_at DESC LIMIT 1",
                )
                .bind(st.tenant_id)
                .bind(sha)
                .fetch_optional(&st.pool)
                .await?;
                if let (Some((code, cert)), Some(m)) =
                    (row, s.value.get_mut("mdm").and_then(Value::as_object_mut))
                {
                    m.insert("versionCode".into(), Value::from(code));
                    if let Some(c) = cert.filter(|c| c.len() == 64) {
                        m.insert("signingCertSha256".into(), Value::String(c));
                    }
                }
            }
        }
        let Some(id) = app_id(&s.value) else { continue };
        let Some(app) = mdm_db::apps::get_app(&st.pool, st.tenant_id, id).await? else {
            continue;
        };
        let d = Details {
            // The identifier stands in for a name only until a real one is known.
            name: (app.name != app.identifier).then_some(app.name),
            category: app.category,
            publisher: app.publisher,
            description: app.description.or(app.borrowed_description),
        };
        apply(&s.setting_type, &mut s.value, &d);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn d() -> Details {
        Details {
            name: Some("  7-Zip ".into()),
            category: Some("Utilities".into()),
            publisher: None,
            description: Some("x".repeat(600)),
        }
    }

    #[test]
    fn store_offers_take_the_apps_details() {
        let mut v = json!({"name": "old", "publisher": "Igor Pavlov", "format": "msi", "mdm": {"sha256": "a"}});
        apply("desktop.store_app@1", &mut v, &d());
        assert_eq!(v["name"], "7-Zip");
        assert_eq!(v["category"], "Utilities");
        // A detail the app doesn't hold stays as the setting has it.
        assert_eq!(v["publisher"], "Igor Pavlov");
        assert_eq!(v["description"].as_str().unwrap().chars().count(), 500);
    }

    #[test]
    fn installs_take_the_name_and_android_its_mdm_fields() {
        let mut v = json!({"name": "old", "format": "msi"});
        apply("desktop.applications@1", &mut v, &d());
        assert_eq!(v, json!({"name": "7-Zip", "format": "msi"}));
        let mut a = json!({"packageName": "org.x", "mdm": {"sha256": "a"}});
        apply(ANDROID, &mut a, &d());
        assert_eq!(a["mdm"]["name"], "7-Zip");
        assert_eq!(a["mdm"]["category"], "Utilities");
        assert!(a.get("category").is_none());
    }

    #[test]
    fn nothing_held_changes_nothing() {
        let mut v = json!({"name": "old", "category": "Office"});
        let before = v.clone();
        apply("desktop.store_app@1", &mut v, &Details::default());
        assert_eq!(v, before);
    }
}
