// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance by framework (`mdm_db::compliance_refs`): which results count, per release, per
//! control and for one device.
use mdm_db::compliance_refs::{controls, device_controls, frameworks};
use sqlx::PgPool;
use uuid::Uuid;

const T: Uuid = mdm_core::DEFAULT_TENANT_ID;

async fn device(pool: &PgPool, group: Option<Uuid>, status: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id, tenant_id, platform, hostname, serial, device_group_id, status)
         VALUES ($1, $2, 'linux', 'h', 'SN', $3, $4)",
    )
    .bind(id)
    .bind(T)
    .bind(group)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
    id
}

/// One report of a device, `days` ago: rules with their outcome.
async fn report(pool: &PgPool, device: Uuid, setting: &str, days: i32, rules: &[(&str, &str)]) {
    sqlx::query(
        "INSERT INTO device_compliance (device_id, tenant_id, setting_id, profile_id, profile_version,
             state, score, counts, results_sha256, checked_at, received_at)
         VALUES ($1, $2, $3, 'p', 1, 'non_compliant', 50, '{}', 'x', now(), now())
         ON CONFLICT DO NOTHING",
    )
    .bind(device)
    .bind(T)
    .bind(setting)
    .execute(pool)
    .await
    .unwrap();
    for (rule, outcome) in rules {
        sqlx::query(
            "INSERT INTO compliance_results (tenant_id, device_id, setting_id, profile_id,
                 profile_version, rule_id, outcome, actual, checked_at)
             VALUES ($1, $2, $3, 'p', 1, $4, $5, 'found',
                     date_trunc('day', now()) - make_interval(days => $6))",
        )
        .bind(T)
        .bind(device)
        .bind(setting)
        .bind(rule)
        .bind(outcome)
        .bind(days)
        .execute(pool)
        .await
        .unwrap();
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn only_the_latest_results_of_live_devices_count(pool: PgPool) {
    let group = Uuid::new_v4();
    sqlx::query("INSERT INTO device_groups (id, tenant_id, name) VALUES ($1, $2, 'office')")
        .bind(group)
        .bind(T)
        .execute(&pool)
        .await
        .unwrap();
    // Two policies carry the same profile: r1 and r2 both serve CIS 1.1, r2 also NIST AC-1.
    let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
    for (policy, rule, framework, id) in [
        (first, "r1", "cis", "1.1"),
        (first, "r2", "cis", "1.1"),
        (first, "r2", "nist", "AC-1"),
        (second, "r1", "cis", "1.1"),
    ] {
        sqlx::query(
            "INSERT INTO compliance_rule_refs (tenant_id, policy_id, policy_version, profile_id,
                 profile_version, release, rule_id, framework, ref_id, title)
             VALUES ($1, $2, 1, 'p', 1, 'bench', $3, $4, $5, 'title')",
        )
        .bind(T)
        .bind(policy)
        .bind(rule)
        .bind(framework)
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query("INSERT INTO policies (id, tenant_id, name, created_by) VALUES ($1, $2, 'p', 't')")
        .bind(first)
        .bind(T)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO policy_versions (tenant_id, policy_id, version, envelope, payload_sha256, kid, published_by)
         VALUES ($1, $2, 1, '{}', 'x', 'k', 't')",
    )
    .bind(T)
    .bind(first)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO group_policy_assignments (tenant_id, group_id, policy_id, version, priority)
         VALUES ($1, $2, $3, 1, 100)",
    )
    .bind(T)
    .bind(group)
    .bind(first)
    .execute(&pool)
    .await
    .unwrap();

    // d1 failed r1 once and passes it now, in a second setting too; d2 passes; the retired one
    // failed; d4 is in no group and reports r1 only; the last one of the group is silent.
    let d1 = device(&pool, Some(group), "active").await;
    report(&pool, d1, "s", 100, &[("r1", "fail"), ("r2", "pass")]).await;
    report(&pool, d1, "s", 1, &[("r1", "pass"), ("r2", "fail")]).await;
    report(&pool, d1, "s2", 5, &[("r1", "pass")]).await;
    let d2 = device(&pool, Some(group), "active").await;
    report(&pool, d2, "s", 2, &[("r1", "pass"), ("r2", "pass")]).await;
    let d3 = device(&pool, Some(group), "retired").await;
    report(&pool, d3, "s", 1, &[("r1", "fail"), ("r2", "fail")]).await;
    let d4 = device(&pool, None, "active").await;
    report(&pool, d4, "s", 1, &[("r1", "fail")]).await;
    device(&pool, Some(group), "active").await;

    let numbers = |rows: Vec<mdm_db::compliance_refs::FrameworkSummary>| {
        rows.into_iter()
            .map(|f| {
                (
                    f.framework,
                    [
                        f.devices,
                        f.passing,
                        f.failing,
                        f.not_reporting,
                        f.controls,
                        f.failing_controls,
                    ],
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        numbers(frameworks(&pool, T, None).await.unwrap()),
        [
            ("cis".to_string(), [3, 1, 2, 1, 1, 1]),
            ("nist".to_string(), [2, 1, 1, 1, 1, 1]),
        ]
    );
    // An admin limited to the group doesn't count the device outside it.
    assert_eq!(
        numbers(frameworks(&pool, T, Some(&[group])).await.unwrap())[0].1,
        [2, 1, 1, 1, 1, 1]
    );

    let c = controls(&pool, T, None, "cis", None, false, 10)
        .await
        .unwrap();
    assert_eq!(c.len(), 1);
    // d1 passes r1 and fails r2, so it counts on both sides.
    assert_eq!((c[0].failing, c[0].passing), (2, 2));
    assert_eq!(c[0].rule_ids, ["r1", "r2"]);

    let rows = device_controls(&pool, T, d1, "cis", None, false)
        .await
        .unwrap();
    let rows: Vec<_> = rows
        .iter()
        .map(|r| (r.rule_id.as_str(), r.outcome.as_str(), r.actual.as_deref()))
        .collect();
    assert_eq!(
        rows,
        [("r2", "fail", Some("found")), ("r1", "pass", Some("found"))]
    );
    assert_eq!(
        device_controls(&pool, T, d1, "cis", None, true)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(device_controls(&pool, T, d3, "cis", None, false)
        .await
        .unwrap()
        .is_empty());
}
