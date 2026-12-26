// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! New app icons on their way to the App Stores (docs/design/console-look-and-feel-icons-and-
//! layout.md, "Build spec: icon queue, sizes and refresh"): an icon is read after the policy that
//! offers or installs the app was published, and changes with the feed or a new version. The assigned policies
//! then get a new signed version in which nothing but `mdm.icon` changes, as for web apps
//! ([`crate::web_app_detect`]).

use crate::store_requests::{icon_for, WITH_ICON};
use crate::web_app_detect::publish_changed;
use crate::AppState;
use mdm_core::policy::Setting;
use mdm_http::ApiResult;
use serde_json::Value;
use std::collections::{hash_map::Entry, HashMap};
use std::time::Duration;
use uuid::Uuid;

const ACTOR: &str = "system:app-icons";
/// How often policies are compared with the icons. Icons that change together go out together.
const EVERY: Duration = Duration::from_secs(300);

/// What an offer takes its icon from: the catalogue app and the package it names.
type Offer = (Option<Uuid>, Option<String>);

fn offer(s: &Setting) -> Option<Offer> {
    if !WITH_ICON.contains(&s.setting_type.as_str()) {
        return None;
    }
    let mdm = s.value.get("mdm")?.as_object()?;
    let text = |key: &str| mdm.get(key).and_then(Value::as_str);
    let of = (
        text("app_id").and_then(|a| a.parse().ok()),
        text("sha256").map(str::to_string),
    );
    (of.0.is_some() || of.1.is_some()).then_some(of)
}

/// Put the icons into the offers that carry another one; nothing else is touched, and an offer
/// whose app has no icon now keeps what it has. Returns whether anything changed.
fn put_icons(settings: &mut [Setting], icons: &HashMap<Offer, Value>) -> bool {
    let mut changed = false;
    for s in settings {
        let Some(icon) = offer(s).and_then(|o| icons.get(&o)) else {
            continue;
        };
        if s.value.pointer("/mdm/icon/sha256") != icon.get("sha256") {
            s.value["mdm"]["icon"] = icon.clone();
            changed = true;
        }
    }
    changed
}

/// Publish changed icons into the assigned policies that offer the apps. Returns how many policies
/// got a new version.
pub async fn publish(st: &AppState) -> ApiResult<usize> {
    let on = st.settings.get(&st.pool, st.tenant_id).await?;
    if st.signer.is_none() || !on.bool("app_icons.publish") {
        return Ok(0);
    }
    let mut icons: HashMap<Offer, Value> = HashMap::new();
    let mut differ = false;
    let mut conn = st.pool.acquire().await?;
    let policies = mdm_db::web_apps::assigned_latest(&mut conn, st.tenant_id).await?;
    drop(conn);
    for (_, _, envelope) in &policies {
        let mut settings = crate::app_updates::payload_of(envelope)?.settings;
        for o in settings.iter().filter_map(offer) {
            if let Entry::Vacant(e) = icons.entry(o) {
                let (app, package) = e.key();
                if let Some(i) = icon_for(st, *app, package.as_deref()).await? {
                    e.insert(i);
                }
            }
        }
        differ |= put_icons(&mut settings, &icons);
    }
    if !differ {
        return Ok(0);
    }
    let mut tx = st.pool.begin().await?;
    // Shared with app-update rollouts, which move the same assignments.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.app_updates.rollout'))")
        .execute(&mut *tx)
        .await?;
    let n = publish_changed(st, &mut tx, ACTOR, |s| put_icons(s, &icons)).await?;
    tx.commit().await?;
    Ok(n)
}

/// Whether small packages are still being read: their icons go out with the next round.
async fn reading(st: &AppState) -> sqlx::Result<bool> {
    let large = crate::package_icons::rules(st).await?.large_bytes;
    let due = mdm_db::package_jobs::due(&st.pool, st.tenant_id, large, false).await?;
    Ok(due.iter().any(|w| w.state == "queued"))
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut warned = false;
        let mut skipped = 0;
        loop {
            tokio::time::sleep(EVERY).await;
            // A long queue (after an upgrade) must not hold back every icon.
            if skipped < 3 && reading(&st).await.unwrap_or(false) {
                skipped += 1;
                continue;
            }
            skipped = 0;
            match publish(&st).await {
                Ok(n) => {
                    warned = false;
                    if n > 0 {
                        tracing::info!(policies = n, "new app icons published");
                    }
                }
                Err(e) if !warned => {
                    warned = true;
                    tracing::warn!(error = ?e, "app icons not published; trying again");
                }
                Err(_) => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_the_icon_of_an_offer_changes() {
        let s = |t: &str, mdm: Value| Setting {
            setting_type: t.into(),
            id: "x".into(),
            scope: Default::default(),
            value: json!({"name": "App", "mdm": mdm}),
            platforms: vec![],
        };
        let app = Uuid::now_v7();
        let mut all = vec![
            s(
                WITH_ICON[0],
                json!({"app_id": app, "sha256": "p", "icon": {"sha256": "old"}}),
            ),
            s(WITH_ICON[1], json!({"sha256": "q"})),
            // Not an app the store shows.
            s(
                "desktop.driver_package@1",
                json!({"app_id": app, "sha256": "p"}),
            ),
            // Nothing is known of it now.
            s(
                WITH_ICON[0],
                json!({"sha256": "r", "icon": {"sha256": "kept"}}),
            ),
        ];
        let before = all.clone();
        let icons = HashMap::from([
            (
                (Some(app), Some("p".to_string())),
                json!({"sha256": "new", "size": 5}),
            ),
            (
                (None, Some("q".to_string())),
                json!({"sha256": "other", "size": 6}),
            ),
        ]);
        assert!(put_icons(&mut all, &icons));
        assert_eq!(
            all[0].value,
            json!({"name": "App", "mdm": {"app_id": app, "sha256": "p", "icon": {"sha256": "new", "size": 5}}})
        );
        assert_eq!(all[1].value["mdm"]["icon"]["sha256"], "other");
        assert_eq!(
            all[2..].iter().map(|s| &s.value).collect::<Vec<_>>(),
            before[2..].iter().map(|s| &s.value).collect::<Vec<_>>()
        );
        assert!(!put_icons(&mut all, &icons), "nothing left to change");
        // Apps the policy installs or upgrades by itself get theirs too.
        for t in &WITH_ICON[2..] {
            let mut one = [s(t, json!({"app_id": app, "sha256": "p"}))];
            assert!(put_icons(&mut one, &icons), "{t}");
            assert_eq!(one[0].value["mdm"]["icon"]["sha256"], "new");
        }
    }
}
