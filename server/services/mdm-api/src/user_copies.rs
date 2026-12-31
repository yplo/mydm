// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The server setting `updates.remove_user_copies` (owner, 31 Dec 2026: "add a global
//! configuration to also set remove people's own copies"; docs/design/install-scope-mismatch.md,
//! "For every app at once"). While it is on, every Windows MSI or EXE app a policy installs or
//! upgrades removes the copies people installed only for themselves (`remove_user_copies`), except
//! where the setting leaves copies installed by hand alone (`leave_manual_copies`).
//!
//! - [`stamp`] (in `policy::check_settings`): at every publish.
//! - [`republish`] (after the setting was turned on): a new version of each policy it changes,
//!   signed through `policy::sign_policy_version`, so drafts are carried and each is audited.
//!   Stacked policies follow their layers and are left to them.
//!
//! Turning it off changes nothing that was published: each app keeps its own choice.

use mdm_core::platform::Platform;
use mdm_core::policy::Setting;
use serde_json::{json, Value};

use crate::AppState;
use mdm_http::ApiResult;

pub const KEY: &str = "updates.remove_user_copies";
const TYPES: &[&str] = &["desktop.applications", "desktop.app_upgrade"];

/// Whether a setting is one the server setting decides for.
pub fn applies(s: &Setting) -> bool {
    let v = &s.value;
    TYPES.contains(&s.type_name())
        && matches!(v["format"].as_str(), Some("msi" | "exe"))
        && (s.platforms.is_empty() || s.platforms.contains(&Platform::Windows))
        && v["action"].as_str() != Some("remove")
        && v["leave_manual_copies"].as_bool() != Some(true)
}

/// Turn it on for every setting it applies to; returns how many changed.
pub fn fill(settings: &mut [Setting]) -> usize {
    let mut n = 0;
    for s in settings.iter_mut().filter(|s| applies(s)) {
        if s.value["remove_user_copies"] != Value::Bool(true) {
            if let Some(o) = s.value.as_object_mut() {
                o.insert("remove_user_copies".into(), json!(true));
                n += 1;
            }
        }
    }
    n
}

/// At publish: while the server setting is on.
pub async fn stamp(st: &AppState, settings: &mut [Setting]) -> ApiResult<()> {
    if st.settings.get(&st.pool, st.tenant_id).await?.bool(KEY) {
        fill(settings);
    }
    Ok(())
}

/// After the setting was turned on: publish every policy it changes. Returns the policies.
pub async fn republish(st: &AppState, actor: &str) -> ApiResult<Vec<Value>> {
    let mut done = vec![];
    for p in mdm_db::policies::list(&st.pool, st.tenant_id).await? {
        if p.latest_version.is_none() || p.managed_group_id.is_some() {
            continue;
        }
        let mut tx = st.pool.begin().await?;
        if crate::stacks::latest_body(st, &mut tx, p.id)
            .await?
            .is_some()
        {
            continue;
        }
        let Some(env) = mdm_db::policies::latest_envelope(&st.pool, st.tenant_id, p.id).await?
        else {
            continue;
        };
        let mut settings = crate::app_updates::payload_of(&env)?.settings;
        let n = fill(&mut settings);
        if n == 0 {
            continue;
        }
        let published =
            crate::policy::sign_policy_version(st, &mut tx, p.id, settings, actor).await?;
        mdm_db::audit::append(
            &mut tx,
            st.tenant_id,
            actor,
            "policy.user_copies_removed_by_setting",
            &format!("policy:{}", p.id),
            json!({"version": published.version, "apps": n, "setting": KEY}),
        )
        .await?;
        tx.commit().await?;
        done.push(json!({"policy": p.id, "name": p.name, "version": published.version, "apps": n}));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(t: &str, v: Value) -> Setting {
        serde_json::from_value(json!({"type": t, "id": "x", "value": v})).unwrap()
    }

    #[test]
    fn only_windows_installers_that_keep_the_app_change() {
        let mut list = vec![
            s(
                "desktop.applications@1",
                json!({"format": "msi", "action": "install"}),
            ),
            s("desktop.app_upgrade@1", json!({"format": "exe"})),
            s(
                "desktop.applications@1",
                json!({"format": "msi", "action": "remove"}),
            ),
            s(
                "desktop.applications@1",
                json!({"format": "msi", "leave_manual_copies": true}),
            ),
            s("desktop.applications@1", json!({"format": "deb"})),
            s("desktop.store_app@1", json!({"format": "msi"})),
            s(
                "desktop.applications@1",
                json!({"format": "msi", "remove_user_copies": true}),
            ),
        ];
        assert_eq!(fill(&mut list), 2);
        assert_eq!(list[0].value["remove_user_copies"], true);
        assert_eq!(list[1].value["remove_user_copies"], true);
        for (i, s) in list.iter().enumerate().take(6).skip(2) {
            assert!(s.value.get("remove_user_copies").is_none(), "{i}");
        }
        // Once filled, nothing more to do.
        assert_eq!(fill(&mut list), 0);
    }
}
