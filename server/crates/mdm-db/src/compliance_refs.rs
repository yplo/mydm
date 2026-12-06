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

const PROFILE_TYPE: &str = "desktop.compliance_profile@";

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
            .is_some_and(|t| t.starts_with(PROFILE_TYPE))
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

/// The latest per-rule results of in-scope, non-retired devices joined with the references.
/// `$1` tenant, `$2` group scope (NULL = all).
const LATEST: &str = "
    latest AS (
        SELECT r.device_id, r.setting_id, max(r.checked_at) AS at FROM compliance_results r
          JOIN devices d ON d.id = r.device_id
         WHERE r.tenant_id = $1 AND d.status <> 'retired'
           AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
         GROUP BY 1, 2),
    res AS (
        SELECT DISTINCT r.device_id, r.rule_id, r.outcome, r.actual, f.framework, f.release,
               f.ref_id, f.title, f.expected
          FROM compliance_results r
          JOIN latest l ON l.device_id = r.device_id AND l.setting_id = r.setting_id
                       AND l.at = r.checked_at
          JOIN compliance_rule_refs f ON f.tenant_id = r.tenant_id AND f.profile_id = r.profile_id
                       AND f.profile_version = r.profile_version AND f.rule_id = r.rule_id
         WHERE r.tenant_id = $1)";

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
    sqlx::query_as(&format!(
        "WITH {LATEST},
         per AS (
            SELECT framework, release, count(DISTINCT device_id) AS devices,
                   count(DISTINCT device_id) FILTER (WHERE outcome = 'fail') AS failing,
                   count(DISTINCT ref_id) AS controls,
                   count(DISTINCT ref_id) FILTER (WHERE outcome = 'fail') AS failing_controls
              FROM res GROUP BY 1, 2),
         expected AS (
            SELECT DISTINCT f.framework, f.release, d.id AS device_id
              FROM compliance_rule_refs f
              JOIN group_policy_assignments a ON a.tenant_id = f.tenant_id
                   AND a.policy_id = f.policy_id AND a.version = f.policy_version
              JOIN devices d ON d.device_group_id = a.group_id AND d.tenant_id = f.tenant_id
             WHERE f.tenant_id = $1 AND d.status <> 'retired'
               AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))),
         silent AS (
            SELECT e.framework, e.release, count(*) AS n FROM expected e
             WHERE NOT EXISTS (SELECT 1 FROM res r WHERE r.device_id = e.device_id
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
         SELECT release, ref_id, min(title) AS title, min(expected) AS expected,
                count(DISTINCT device_id) FILTER (WHERE outcome = 'fail') AS failing,
                count(DISTINCT device_id) FILTER (WHERE outcome = 'pass') AS passing,
                array_agg(DISTINCT rule_id) AS rule_ids
           FROM res WHERE framework = $3 AND ($4::text IS NULL OR release = $4)
          GROUP BY 1, 2
         HAVING NOT $5 OR count(*) FILTER (WHERE outcome = 'fail') > 0
          ORDER BY 5 DESC, 1, 2 LIMIT $6"
    ))
    .bind(tenant_id)
    .bind(groups)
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
         SELECT release, ref_id, rule_id, title, outcome, expected, actual FROM res
          WHERE device_id = $3 AND framework = $4 AND ($5::text IS NULL OR release = $5)
            AND (NOT $6 OR outcome = 'fail')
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
