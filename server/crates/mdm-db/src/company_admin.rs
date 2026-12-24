// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The company administrator (docs/design/company-admin-and-default-sign-in.md): which local
//! administrator the published policies make, and the devices the upgrade wizard's review is about.
use mdm_core::company_admin::made_by;
use mdm_core::envelope::{parse_payload, Envelope};
use mdm_core::policy::{PolicyVersion, Setting};
use serde_json::Value;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// The settings inside a stored policy envelope (signed by this server; `None` when unreadable).
pub fn settings_of(envelope: Value) -> Option<Vec<Setting>> {
    let env: Envelope = serde_json::from_value(envelope).ok()?;
    let bytes = env.payload_bytes().ok()?;
    Some(parse_payload::<PolicyVersion>(&bytes).ok()?.settings)
}

/// Whether a setting is meant for a platform.
pub fn is_for(s: &Setting, platform: &str) -> bool {
    s.platforms.is_empty() || s.platforms.iter().any(|p| p.as_str() == platform)
}

/// The administrator that devices of a platform get from the policies of a group (`None`: the
/// platform's default group, which devices enrolled without a group join). The policy with the
/// highest priority decides. `None` when no policy makes one.
pub async fn managed_name(
    pool: &PgPool,
    tenant_id: Uuid,
    group_id: Option<Uuid>,
    platform: &str,
) -> sqlx::Result<Option<String>> {
    let group = match group_id {
        Some(g) => Some(g),
        None => {
            let mut conn = pool.acquire().await?;
            crate::default_policies::group_for(&mut conn, tenant_id, platform).await?
        }
    };
    let Some(group) = group else {
        return Ok(None);
    };
    let envelopes: Vec<Value> = sqlx::query_scalar(
        "SELECT v.envelope FROM group_policy_assignments a
           JOIN policy_versions v ON v.tenant_id = a.tenant_id AND v.policy_id = a.policy_id AND v.version = a.version
          WHERE a.tenant_id = $1 AND a.group_id = $2 ORDER BY a.priority DESC, a.policy_id",
    )
    .bind(tenant_id)
    .bind(group)
    .fetch_all(pool)
    .await?;
    Ok(envelopes.into_iter().filter_map(settings_of).find_map(|v| {
        v.iter()
            .filter(|s| is_for(s, platform))
            .find_map(|s| made_by(s).map(str::to_string))
    }))
}

/// Every administrator the newest versions of the policies make.
pub async fn names(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<String>> {
    let mut out: Vec<String> = crate::policies::latest_envelopes(pool, tenant_id)
        .await?
        .into_iter()
        .filter_map(|(_, _, _, e)| settings_of(e))
        .flatten()
        .filter_map(|s| made_by(&s).map(str::to_string))
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// A device that gets a policy version, with what its agent reported.
#[derive(Debug, Clone, FromRow)]
pub struct Device {
    pub id: Uuid,
    pub hostname: Option<String>,
    /// Inventory section `mdm` (its capabilities).
    pub mdm: Option<Value>,
    /// Inventory section `local_accounts`.
    pub local_accounts: Option<Value>,
}

/// The devices of one platform in the groups that have this version of a policy.
pub async fn devices_on(
    pool: &PgPool,
    tenant_id: Uuid,
    platform: &str,
    policy_id: Uuid,
    version: i64,
) -> sqlx::Result<Vec<Device>> {
    sqlx::query_as(
        "SELECT d.id, d.hostname, m.data AS mdm, l.data AS local_accounts
           FROM devices d
           LEFT JOIN device_inventory m ON m.device_id = d.id AND m.section = 'mdm'
           LEFT JOIN device_inventory l ON l.device_id = d.id AND l.section = 'local_accounts'
          WHERE d.tenant_id = $1 AND d.platform = $2 AND d.status <> 'retired'
            AND d.device_group_id IN (
                SELECT group_id FROM group_policy_assignments
                 WHERE tenant_id = $1 AND policy_id = $3 AND version = $4)
          ORDER BY d.hostname, d.id",
    )
    .bind(tenant_id)
    .bind(platform)
    .bind(policy_id)
    .bind(version)
    .fetch_all(pool)
    .await
}
