// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Built-in default policy per platform (owner, 14 Dec 2026; docs/design/default-agent-policies.md).
//!
//! Every installation gets, for Windows, Linux, Android and FreeBSD, one policy that does only
//! what the MyDM agent itself needs (the agent app or tray loaded; on Windows the watchdog that
//! starts the agent's service again and sets it back to automatic), and one default group with
//! that policy assigned at priority 0. Devices enrolled with a token that names no group join
//! their platform's default group (`mdm_db::default_policies::group_for`, in `mdm-device`), so
//! they get a policy instead of none. Devices that already have a group are never moved.
//!
//! The policy and group are ordinary ones: admins see, edit and extend them on the Policies page,
//! assign more policies to the group, or point tokens elsewhere. Deleting either is refused, so
//! they aren't lost by accident. Signing uses the normal policy path
//! (`policy::sign_policy_version`, `policy::sign_group_assignments`): nothing new is signed and no
//! new key is involved.
//!
//! Run by the setup step `default_policies` (`setup::run_pending`), on new installations and on
//! upgrade alike, once the first-run wizard is done and signing keys exist (a migration can't
//! sign). A platform whose row exists is left alone, so an admin's later changes stay.
use crate::AppState;
use mdm_core::policy::Setting;
use mdm_db::{audit, default_policies as db, groups, policies};
use serde_json::{json, Value};
use uuid::Uuid;

pub const ACTOR: &str = "system:setup";

/// (platform, default group, default policy) names; a taken name gets " (2)" and so on.
pub const DEFAULTS: &[(&str, &str, &str)] = &[
    ("windows", "Windows (default)", "MyDM agent (Windows)"),
    ("linux", "Linux (default)", "MyDM agent (Linux)"),
    ("android", "Android (default)", "MyDM agent (Android)"),
    ("freebsd", "FreeBSD (default)", "MyDM agent (FreeBSD)"),
];

const DESCRIPTION: &str = "Built-in default policy: only what the MyDM agent needs to stay loaded and running. Devices enrolled without a group get it through their platform's default group. Edit or extend it as you like; it can't be deleted.";

/// The settings of a platform's default policy: the agent app (Android) or tray (desktop) with
/// its defaults, and on Windows the agent watchdog (no service lock, which would surprise local
/// administrators; admins can turn it on).
pub fn settings(platform: &str) -> Vec<Value> {
    let p = json!([platform]);
    let mut v = vec![json!({
        "type": "mdm.agent_ui@1",
        "id": "default-agent-ui",
        "platforms": p,
        "value": {}
    })];
    if platform == "windows" {
        v.push(json!({
            "type": "mdm.agent_protection@1",
            "id": "default-agent-watchdog",
            "platforms": p,
            "value": {"watchdog": true}
        }));
    }
    v
}

/// Whether an active policy signing key exists (the policies can be published).
pub async fn policy_key_ready(st: &AppState) -> anyhow::Result<bool> {
    let keys = mdm_db::keys::list(&st.pool, st.tenant_id).await?;
    Ok(keys
        .iter()
        .any(|k| k.role == "policy" && k.status == "active"))
}

/// Creates what is missing. Returns whether every platform has its default policy published.
pub async fn ensure(st: &AppState) -> anyhow::Result<bool> {
    let mut done = true;
    for (platform, group, policy) in DEFAULTS {
        if !ensure_one(st, platform, group, policy).await? {
            done = false;
        }
    }
    Ok(done)
}

async fn ensure_one(
    st: &AppState,
    platform: &str,
    group_name: &str,
    policy_name: &str,
) -> anyhow::Result<bool> {
    let mut conn = st.pool.acquire().await?;
    let row = match db::get(&mut conn, st.tenant_id, platform).await? {
        Some(r) => r,
        None => {
            drop(conn);
            create(st, platform, group_name, policy_name).await?
        }
    };
    let published = policies::get(&st.pool, st.tenant_id, row.policy_id)
        .await?
        .is_some_and(|p| p.latest_version.is_some());
    if published {
        return Ok(true); // published once: what happens to it now is the admins' choice
    }
    publish(st, &row).await?;
    Ok(true)
}

/// The group, the policy and the row, in their own transaction (signing reads the policy outside
/// it). A retry after a failed publish finds the row and only publishes.
async fn create(
    st: &AppState,
    platform: &str,
    group_name: &str,
    policy_name: &str,
) -> anyhow::Result<db::DefaultPolicy> {
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
        .execute(&mut *tx)
        .await?;
    if let Some(r) = db::get(&mut tx, st.tenant_id, platform).await? {
        return Ok(r); // made meanwhile by another process
    }
    let mut n = 1;
    let group = loop {
        let name = numbered(group_name, n);
        if let Some(g) = groups::create(&mut tx, st.tenant_id, &name).await? {
            break g;
        }
        n += 1;
        anyhow::ensure!(n <= 20, "no free name for the default group {group_name}");
    };
    let mut n = 1;
    let policy = loop {
        let name = numbered(policy_name, n);
        let mut sp = sqlx::Acquire::begin(&mut *tx).await?;
        match policies::create(&mut sp, st.tenant_id, &name, Some(DESCRIPTION), ACTOR).await {
            Ok(p) => {
                sp.commit().await?;
                break p;
            }
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() && n < 20 => {
                sp.rollback().await?;
                n += 1;
            }
            Err(e) => return Err(e.into()),
        }
    };
    db::insert(&mut tx, st.tenant_id, platform, policy.id, group.id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        ACTOR,
        "group.create",
        &format!("group:{}", group.id),
        json!({"name": group.name, "default_for": platform}),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        ACTOR,
        "policy.create",
        &format!("policy:{}", policy.id),
        json!({"name": policy.name, "default_for": platform, "device_group_id": group.id}),
    )
    .await?;
    tx.commit().await?;
    tracing::info!(platform, group = %group.name, policy = %policy.name, "default agent policy created");
    Ok(db::DefaultPolicy {
        platform: platform.into(),
        policy_id: policy.id,
        device_group_id: group.id,
    })
}

fn numbered(name: &str, n: u32) -> String {
    if n == 1 {
        name.to_string()
    } else {
        format!("{name} ({n})")
    }
}

/// Signs the first version and the group's assignments (keeping any it has) in one transaction,
/// so a missing signing key publishes nothing.
async fn publish(st: &AppState, row: &db::DefaultPolicy) -> anyhow::Result<()> {
    let settings: Vec<Setting> = serde_json::from_value(Value::Array(settings(&row.platform)))?;
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
        .execute(&mut *tx)
        .await?;
    let v = crate::policy::sign_policy_version(st, &mut tx, row.policy_id, settings, ACTOR)
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let mut items: Vec<(Uuid, i64, i32)> =
        policies::assignments(&mut tx, st.tenant_id, row.device_group_id)
            .await?
            .iter()
            .filter(|a| a.policy_id != row.policy_id)
            .map(|a| (a.policy_id, a.version, a.priority))
            .collect();
    items.push((row.policy_id, v.version, 0));
    crate::policy::sign_group_assignments(st, &mut tx, row.device_group_id, &items, ACTOR)
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    tx.commit().await?;
    tracing::info!(platform = %row.platform, version = v.version, "default agent policy published");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_default_setting_parses_and_names_its_platform() {
        for (platform, _, _) in DEFAULTS {
            let s: Vec<Setting> =
                serde_json::from_value(Value::Array(settings(platform))).expect("settings parse");
            assert!(!s.is_empty());
            for x in &s {
                assert_eq!(x.platforms.len(), 1);
                assert_eq!(x.platforms[0].as_str(), *platform);
            }
        }
        assert!(settings("windows")
            .iter()
            .any(|s| s["type"] == "mdm.agent_protection@1" && s["value"]["watchdog"] == true));
    }
}
