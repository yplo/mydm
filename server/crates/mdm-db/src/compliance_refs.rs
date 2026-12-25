// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance by framework (PLAN.md, "Compliance configuration", Microsoft security baselines):
//! the framework controls each rule of a published `desktop.compliance_profile@1` serves (its
//! `references`, e.g. `ms_security_baseline`, `cis`, `pci_dss_4`), indexed when the policy
//! version is published, and the fleet and device views built from the latest results.
//!
//! Devices whose agent doesn't report a profile are "not reporting", never failing (AGENTS.md
//! rule 5): they are counted from the groups a policy with such a profile is assigned to.

use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

struct Ref {
    profile_id: String,
    profile_version: i64,
    release: String,
    rule_id: String,
    framework: String,
    ref_id: String,
    title: String,
    expected: Option<String>,
}

/// The references in a policy version's payload (`{settings: [{type, value}]}`).
fn refs_of(payload: &Value) -> Vec<Ref> {
    let mut out = vec![];
    for s in payload["settings"].as_array().into_iter().flatten() {
        if !s["type"]
            .as_str()
            .is_some_and(mdm_core::compliance::setting::is_profile_setting)
        {
            continue;
        }
        let p = &s["value"]["profile"];
        let (Some(pid), Some(pver)) = (p["id"].as_str(), p["version"].as_i64()) else {
            continue;
        };
        let release = match (
            p["benchmark"]["title"].as_str(),
            p["benchmark"]["version"].as_str(),
        ) {
            (Some(t), Some(v)) => format!("{t} {v}"),
            (Some(t), None) => t.to_string(),
            _ => p["name"].as_str().unwrap_or(pid).to_string(),
        };
        for r in p["rules"].as_array().into_iter().flatten() {
            let Some(rid) = r["id"].as_str() else {
                continue;
            };
            let title = r["title"].as_str().unwrap_or(rid).to_string();
            let expected = r["check"].get("expect").map(|e| e.to_string());
            for x in r["references"].as_array().into_iter().flatten() {
                let (Some(f), Some(id)) = (x["framework"].as_str(), x["id"].as_str()) else {
                    continue;
                };
                out.push(Ref {
                    profile_id: pid.to_string(),
                    profile_version: pver,
                    release: release.clone(),
                    rule_id: rid.to_string(),
                    framework: f.to_string(),
                    ref_id: id.to_string(),
                    title: title.clone(),
                    expected: expected.clone(),
                });
            }
        }
    }
    out
}

/// Indexes one policy version (inside the publishing transaction). `envelope` is the stored
/// envelope@1; a version that doesn't decode is marked indexed with nothing in it.
pub async fn index_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    version: i64,
    envelope: &Value,
) -> sqlx::Result<()> {
    let payload = serde_json::from_value::<mdm_core::envelope::Envelope>(envelope.clone())
        .ok()
        .and_then(|e| e.payload_bytes().ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .unwrap_or(Value::Null);
    let refs = refs_of(&payload);
    for chunk in refs.chunks(2000) {
        let col = |f: fn(&Ref) -> String| chunk.iter().map(f).collect::<Vec<_>>();
        let versions: Vec<i64> = chunk.iter().map(|r| r.profile_version).collect();
        let expected: Vec<Option<String>> = chunk.iter().map(|r| r.expected.clone()).collect();
        sqlx::query(
            "INSERT INTO compliance_rule_refs (tenant_id, policy_id, policy_version, profile_id,
                 profile_version, release, rule_id, framework, ref_id, title, expected)
             SELECT $1, $2, $3, x.profile_id, x.profile_version, x.release, x.rule_id, x.framework,
                    x.ref_id, x.title, x.expected
               FROM unnest($4::text[], $5::bigint[], $6::text[], $7::text[], $8::text[], $9::text[],
                           $10::text[], $11::text[])
                 AS x(profile_id, profile_version, release, rule_id, framework, ref_id, title, expected)
             ON CONFLICT DO NOTHING",
        )
        .bind(tenant_id)
        .bind(policy_id)
        .bind(version)
        .bind(col(|r| r.profile_id.clone()))
        .bind(&versions)
        .bind(col(|r| r.release.clone()))
        .bind(col(|r| r.rule_id.clone()))
        .bind(col(|r| r.framework.clone()))
        .bind(col(|r| r.ref_id.clone()))
        .bind(col(|r| r.title.clone()))
        .bind(&expected)
        .execute(&mut *conn)
        .await?;
    }
    sqlx::query(
        "INSERT INTO compliance_ref_indexed (tenant_id, policy_id, policy_version)
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(version)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Indexes the policy versions published before the index existed (once; cheap afterwards).
/// Returns how many versions were read.
pub async fn backfill(pool: &PgPool) -> sqlx::Result<usize> {
    let mut done = 0;
    loop {
        let rows: Vec<(Uuid, Uuid, i64, Value)> = sqlx::query_as(
            "SELECT v.tenant_id, v.policy_id, v.version, v.envelope FROM policy_versions v
              WHERE NOT EXISTS (SELECT 1 FROM compliance_ref_indexed i
                                 WHERE i.tenant_id = v.tenant_id AND i.policy_id = v.policy_id
                                   AND i.policy_version = v.version)
              LIMIT 200",
        )
        .fetch_all(pool)
        .await?;
        if rows.is_empty() {
            return Ok(done);
        }
        let mut tx = pool.begin().await?;
        for (t, p, v, env) in &rows {
            index_version(&mut tx, *t, *p, *v, env).await?;
        }
        tx.commit().await?;
        done += rows.len();
    }
}

/// The latest stored results of in-scope, non-retired devices: device, setting, time and
/// profile. `$1` tenant, `$2` group scope (NULL =
/// all), `$3` one device (NULL = all).
///
/// Like `compliance::failing_rules` it starts from `device_compliance` (one row per device and
/// setting) and finds each newest result through `compliance_results_device_idx`, so older
/// results are never read and one device costs one device.
const LATEST: &str = "
    latest AS MATERIALIZED (
        SELECT c.device_id, c.setting_id, x.at, x.profile_id, x.profile_version
          FROM device_compliance c
          JOIN devices d ON d.id = c.device_id
          CROSS JOIN LATERAL (
              SELECT r.checked_at AS at, r.profile_id, r.profile_version FROM compliance_results r
               WHERE r.device_id = c.device_id AND r.setting_id = c.setting_id
               ORDER BY r.checked_at DESC LIMIT 1) x
         WHERE c.tenant_id = $1 AND d.status <> 'retired'
           AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
           AND ($3::uuid IS NULL OR c.device_id = $3))";

/// `latest` ([`LATEST`]) joined back to its results.
const RESULTS: &str = "
      FROM latest l
      JOIN compliance_results r ON r.device_id = l.device_id AND r.setting_id = l.setting_id
           AND r.checked_at = l.at AND r.tenant_id = $1";

/// The references of the results `r` of [`RESULTS`].
const REFS: &str = "
      JOIN compliance_rule_refs f ON f.tenant_id = r.tenant_id AND f.profile_id = r.profile_id
           AND f.profile_version = r.profile_version AND f.rule_id = r.rule_id";

/// One framework release across the fleet.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct FrameworkSummary {
    pub framework: String,
    pub release: String,
    /// Devices with a result for at least one of its controls.
    pub devices: i64,
    /// Of those, devices where every control checked passes (none failing).
    pub passing: i64,
    pub failing: i64,
    /// Devices in groups with a policy carrying it that report no result for it.
    pub not_reporting: i64,
    pub controls: i64,
    pub failing_controls: i64,
}

pub async fn frameworks(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Vec<FrameworkSummary>> {
    let user_groups = crate::user_groups::device_groups_sql();
    sqlx::query_as(&format!(
        "WITH {LATEST},
         refs AS MATERIALIZED (
            SELECT DISTINCT framework, release, profile_id, profile_version, rule_id, ref_id
              FROM compliance_rule_refs WHERE tenant_id = $1),
         rules AS MATERIALIZED (
            SELECT DISTINCT framework, release, profile_id, profile_version, rule_id FROM refs),
         -- What the fleet reported per rule, then per control: a few hundred rows to join, not
         -- one per device and rule.
         reported AS (
            SELECT r.profile_id, r.profile_version, r.rule_id, bool_or(r.outcome = 'fail') AS fail
              {RESULTS} GROUP BY 1, 2, 3),
         per_control AS (
            SELECT framework, release, count(DISTINCT ref_id) AS controls,
                   count(DISTINCT ref_id) FILTER (WHERE fail) AS failing_controls
              FROM refs JOIN reported USING (profile_id, profile_version, rule_id) GROUP BY 1, 2),
         bad AS (
            SELECT framework, release, count(DISTINCT x.device_id) AS failing
              FROM (SELECT r.device_id, r.profile_id, r.profile_version, r.rule_id
                      {RESULTS} WHERE r.outcome = 'fail') x
              JOIN rules USING (profile_id, profile_version, rule_id) GROUP BY 1, 2),
         -- Devices with a result for at least one of its rules.
         reporting AS MATERIALIZED (
            SELECT DISTINCT p.framework, p.release, l.device_id
              FROM (SELECT DISTINCT framework, release, profile_id, profile_version FROM rules) p
              JOIN latest l USING (profile_id, profile_version)
             WHERE EXISTS (
                SELECT 1 FROM compliance_results r
                  JOIN rules f ON f.framework = p.framework AND f.release = p.release
                       AND f.profile_id = r.profile_id AND f.profile_version = r.profile_version
                       AND f.rule_id = r.rule_id
                 WHERE r.device_id = l.device_id AND r.setting_id = l.setting_id
                   AND r.checked_at = l.at AND r.tenant_id = $1)),
         per AS (
            SELECT c.framework, c.release, n.devices, coalesce(b.failing, 0) AS failing,
                   c.controls, c.failing_controls
              FROM per_control c
              JOIN (SELECT framework, release, count(*) AS devices FROM reporting GROUP BY 1, 2) n
                   ON n.framework = c.framework AND n.release = c.release
              LEFT JOIN bad b ON b.framework = c.framework AND b.release = c.release),
         expected AS (
            SELECT DISTINCT f.framework, f.release, d.id AS device_id
              FROM compliance_rule_refs f
              JOIN group_policy_assignments a ON a.tenant_id = f.tenant_id
                   AND a.policy_id = f.policy_id AND a.version = f.policy_version
              JOIN (SELECT tenant_id, id AS device_id, device_group_id AS group_id FROM devices
                    UNION {user_groups}) x ON x.group_id = a.group_id AND x.tenant_id = f.tenant_id
              JOIN devices d ON d.id = x.device_id
             WHERE f.tenant_id = $1 AND d.status <> 'retired'
               AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))),
         silent AS (
            SELECT e.framework, e.release, count(*) AS n FROM expected e
             WHERE NOT EXISTS (SELECT 1 FROM reporting r WHERE r.device_id = e.device_id
                                 AND r.framework = e.framework AND r.release = e.release)
             GROUP BY 1, 2)
         SELECT k.framework, k.release, coalesce(p.devices, 0) AS devices,
                coalesce(p.devices, 0) - coalesce(p.failing, 0) AS passing,
                coalesce(p.failing, 0) AS failing, coalesce(s.n, 0) AS not_reporting,
                coalesce(p.controls, 0) AS controls,
                coalesce(p.failing_controls, 0) AS failing_controls
           FROM (SELECT framework, release FROM per UNION SELECT framework, release FROM silent) k
           LEFT JOIN per p ON p.framework = k.framework AND p.release = k.release
           LEFT JOIN silent s ON s.framework = k.framework AND s.release = k.release
          ORDER BY 1, 2"
    ))
    .bind(tenant_id)
    .bind(groups)
    .bind(None::<Uuid>)
    .fetch_all(pool)
    .await
}

/// One control of a framework release across the fleet.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ControlRow {
    pub release: String,
    pub ref_id: String,
    pub title: String,
    pub expected: Option<String>,
    pub failing: i64,
    pub passing: i64,
    pub rule_ids: Vec<String>,
}

/// Controls of a framework (optionally one release), failing on the most devices first.
pub async fn controls(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    framework: &str,
    release: Option<&str>,
    only_failing: bool,
    limit: i64,
) -> sqlx::Result<Vec<ControlRow>> {
    sqlx::query_as(&format!(
        "WITH {LATEST}
         SELECT f.release, f.ref_id, min(f.title) AS title, min(f.expected) AS expected,
                count(DISTINCT r.device_id) FILTER (WHERE r.outcome = 'fail') AS failing,
                count(DISTINCT r.device_id) FILTER (WHERE r.outcome = 'pass') AS passing,
                array_agg(DISTINCT f.rule_id) AS rule_ids
           {RESULTS}
           {REFS}
          WHERE f.framework = $4 AND ($5::text IS NULL OR f.release = $5)
          GROUP BY 1, 2
         HAVING NOT $6 OR count(*) FILTER (WHERE r.outcome = 'fail') > 0
          ORDER BY 5 DESC, 1, 2 LIMIT $7"
    ))
    .bind(tenant_id)
    .bind(groups)
    .bind(None::<Uuid>)
    .bind(framework)
    .bind(release)
    .bind(only_failing)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// A device's latest result for each control of a framework.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct DeviceControlRow {
    pub release: String,
    pub ref_id: String,
    pub rule_id: String,
    pub title: String,
    pub outcome: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
}

/// The caller checks the device is in scope.
pub async fn device_controls(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    framework: &str,
    release: Option<&str>,
    only_failing: bool,
) -> sqlx::Result<Vec<DeviceControlRow>> {
    sqlx::query_as(&format!(
        "WITH {LATEST}
         SELECT release, ref_id, rule_id, title, outcome, expected, actual FROM (
            SELECT DISTINCT f.release, f.ref_id, r.rule_id, f.title, r.outcome, f.expected, r.actual
              {RESULTS}
              {REFS}
             WHERE f.framework = $4 AND ($5::text IS NULL OR f.release = $5)
               AND (NOT $6 OR r.outcome = 'fail')) x
          ORDER BY (outcome = 'fail') DESC, release, ref_id, rule_id"
    ))
    .bind(tenant_id)
    .bind(None::<Vec<Uuid>>)
    .bind(device_id)
    .bind(framework)
    .bind(release)
    .bind(only_failing)
    .fetch_all(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_references_of_compliance_profiles_only() {
        let payload = json!({"settings": [
            {"type": "windows.registry@1", "id": "x", "value": {"profile": {"id": "no"}}},
            {"type": "desktop.compliance_profile@1", "id": "p", "value": {"profile": {
                "id": "ms-w11", "version": 3, "name": "W11",
                "benchmark": {"title": "Microsoft security baseline", "version": "Windows 11 25H2"},
                "rules": [
                    {"id": "r1", "title": "Camera", "check": {"type": "registry", "expect": {"op": "equals", "value": 1}},
                     "references": [{"framework": "ms_security_baseline", "id": "Windows 11 25H2 / a"},
                                    {"framework": "cis", "id": "18.1.1.1"}]},
                    {"id": "r2", "title": "No refs", "check": {"type": "file"}}
                ]}}}
        ]});
        let r = refs_of(&payload);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].release, "Microsoft security baseline Windows 11 25H2");
        assert_eq!(r[0].profile_version, 3);
        assert_eq!(
            r[0].expected.as_deref(),
            Some(r#"{"op":"equals","value":1}"#)
        );
        assert_eq!(r[1].framework, "cis");
    }
}
