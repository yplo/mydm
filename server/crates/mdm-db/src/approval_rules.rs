// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Automatic approval rules for Windows updates (PLAN.md, "App and update management in the
//! console"). The matching is pure ([`decide`]) so the engine and tests share it; the facts about
//! each update come from the update catalog (`os_updates`, owned by the WSUS endpoint work).

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{FromRow, PgConnection, PgPool};
use std::collections::BTreeSet;
use uuid::Uuid;

/// Actor of approvals the rules make.
pub const SYSTEM: &str = "system:app-updates";

#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq)]
pub struct Rule {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub item_kind: String,
    pub classifications: Vec<String>,
    pub severities: Vec<String>,
    pub products: Vec<String>,
    pub superseding_only: bool,
    pub delay_days: i32,
    pub group_id: Option<Uuid>,
    pub action: String,
    pub route: String,
    pub deadline_days: Option<i32>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

/// What a rule looks at for one Windows update.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UpdateFacts {
    /// Lower-case update GUID (the `update_approvals.item_id`).
    pub update_id: String,
    pub title: String,
    /// Names and GUIDs of the classification (either may match a rule).
    pub classification: Vec<String>,
    pub severity: Option<String>,
    /// Names and GUIDs of the products.
    pub products: Vec<String>,
    pub published_at: Option<DateTime<Utc>>,
    /// Updates this one supersedes.
    pub supersedes: Vec<String>,
}

fn any_match(wanted: &[String], have: &[String]) -> bool {
    wanted.is_empty()
        || wanted
            .iter()
            .any(|w| have.iter().any(|h| h.eq_ignore_ascii_case(w)))
}

/// Whether `rule` approves `u` for the rule's target now. `approved` holds the update IDs
/// already approved for that target (for `superseding_only`).
pub fn matches(
    rule: &Rule,
    u: &UpdateFacts,
    approved: &BTreeSet<String>,
    now: DateTime<Utc>,
) -> bool {
    if !rule.enabled || rule.item_kind != "os_update" {
        return false;
    }
    let sev: Vec<String> = u.severity.clone().into_iter().collect();
    if !any_match(&rule.classifications, &u.classification)
        || !any_match(&rule.severities, &sev)
        || !any_match(&rule.products, &u.products)
    {
        return false;
    }
    if rule.superseding_only && !u.supersedes.iter().any(|s| approved.contains(s)) {
        return false;
    }
    // Without a release date the delay counts as not over, unless there is none.
    match u.published_at {
        Some(p) => p + Duration::days(rule.delay_days as i64) <= now,
        None => rule.delay_days == 0,
    }
}

/// The approval a set of rules gives an update for one target (`group`), if any: the first
/// enabled rule by priority (then name) that matches.
pub fn decide<'a>(
    rules: &'a [Rule],
    group: Option<Uuid>,
    u: &UpdateFacts,
    approved: &BTreeSet<String>,
    now: DateTime<Utc>,
) -> Option<&'a Rule> {
    let mut r: Vec<&Rule> = rules.iter().filter(|r| r.group_id == group).collect();
    r.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.name.cmp(&b.name)));
    r.into_iter().find(|r| matches(r, u, approved, now))
}

const COLS: &str = "id, name, enabled, priority, item_kind, classifications, severities, products, superseding_only, delay_days, group_id, action, route, deadline_days, created_by, created_at, updated_by, updated_at";

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Rule>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM approval_rules WHERE tenant_id = $1 ORDER BY priority, name"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Rule>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM approval_rules WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Fields an admin sets.
#[derive(Debug, Clone, Deserialize)]
pub struct RuleIn {
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "hundred")]
    pub priority: i32,
    #[serde(default)]
    pub classifications: Vec<String>,
    #[serde(default)]
    pub severities: Vec<String>,
    #[serde(default)]
    pub products: Vec<String>,
    #[serde(default)]
    pub superseding_only: bool,
    #[serde(default)]
    pub delay_days: i32,
    #[serde(default)]
    pub group_id: Option<Uuid>,
    #[serde(default = "install")]
    pub action: String,
    #[serde(default = "auto")]
    pub route: String,
    #[serde(default)]
    pub deadline_days: Option<i32>,
}

fn yes() -> bool {
    true
}
fn hundred() -> i32 {
    100
}
fn install() -> String {
    "install".into()
}
fn auto() -> String {
    "auto".into()
}

impl RuleIn {
    pub fn validate(&self) -> Result<(), String> {
        let n = self.name.trim().chars().count();
        if !(1..=100).contains(&n) {
            return Err("name is 1 to 100 characters".into());
        }
        for (what, list) in [
            ("classifications", &self.classifications),
            ("severities", &self.severities),
            ("products", &self.products),
        ] {
            if list.len() > 50 || list.iter().any(|x| x.trim().is_empty() || x.len() > 200) {
                return Err(format!("{what}: up to 50 names or GUIDs"));
            }
        }
        if !(0..=365).contains(&self.delay_days) {
            return Err("delay_days is 0 to 365".into());
        }
        if self.deadline_days.is_some_and(|d| !(0..=365).contains(&d)) {
            return Err("deadline_days is 0 to 365".into());
        }
        if !matches!(self.action.as_str(), "install" | "optional") {
            return Err("action is install or optional".into());
        }
        if self.action == "optional" && self.deadline_days.is_some() {
            return Err("an optional item has no deadline".into());
        }
        if !matches!(self.route.as_str(), "auto" | "wsus" | "agent") {
            return Err("route is auto, wsus or agent".into());
        }
        if !(-1000..=1000).contains(&self.priority) {
            return Err("priority is -1000 to 1000".into());
        }
        Ok(())
    }
}

pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &RuleIn,
    actor: &str,
) -> sqlx::Result<Rule> {
    sqlx::query_as(&format!(
        "INSERT INTO approval_rules (id, tenant_id, name, enabled, priority, classifications, severities, products,
            superseding_only, delay_days, group_id, action, route, deadline_days, created_by, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $15) RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(r.name.trim())
    .bind(r.enabled)
    .bind(r.priority)
    .bind(&r.classifications)
    .bind(&r.severities)
    .bind(&r.products)
    .bind(r.superseding_only)
    .bind(r.delay_days)
    .bind(r.group_id)
    .bind(&r.action)
    .bind(&r.route)
    .bind(r.deadline_days)
    .bind(actor)
    .fetch_one(conn)
    .await
}

pub async fn update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    r: &RuleIn,
    actor: &str,
) -> sqlx::Result<Option<Rule>> {
    sqlx::query_as(&format!(
        "UPDATE approval_rules SET name = $3, enabled = $4, priority = $5, classifications = $6, severities = $7,
            products = $8, superseding_only = $9, delay_days = $10, group_id = $11, action = $12, route = $13,
            deadline_days = $14, updated_by = $15, updated_at = now()
          WHERE tenant_id = $1 AND id = $2 RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(r.name.trim())
    .bind(r.enabled)
    .bind(r.priority)
    .bind(&r.classifications)
    .bind(&r.severities)
    .bind(&r.products)
    .bind(r.superseding_only)
    .bind(r.delay_days)
    .bind(r.group_id)
    .bind(&r.action)
    .bind(&r.route)
    .bind(r.deadline_days)
    .bind(actor)
    .fetch_optional(conn)
    .await
}

pub async fn delete(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    let r = sqlx::query("DELETE FROM approval_rules WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(r.rows_affected() == 1)
}

/// Apply the rules to the given updates: for every target a rule names (a group, or every
/// group) and every update with no active approval for that target, the deciding rule inserts
/// one, audited with the rule. Approvals made or revoked by a person are never touched (a
/// revoked one counts as a decision: the rule doesn't approve it again). Returns how many were
/// approved.
pub async fn apply(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    rules: &[Rule],
    updates: &[UpdateFacts],
    now: DateTime<Utc>,
) -> sqlx::Result<usize> {
    let targets: BTreeSet<Option<Uuid>> = rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.group_id)
        .collect();
    let mut made = 0;
    for target in targets {
        // Every update that has (or had) an approval for this target.
        let decided: Vec<(String, bool)> = sqlx::query_as(
            "SELECT item_id, revoked_at IS NULL FROM update_approvals
              WHERE tenant_id = $1 AND item_kind = 'os_update' AND group_id IS NOT DISTINCT FROM $2",
        )
        .bind(tenant_id)
        .bind(target)
        .fetch_all(&mut *conn)
        .await?;
        let mut approved: BTreeSet<String> = decided
            .iter()
            .filter(|d| d.1)
            .map(|d| d.0.clone())
            .collect();
        let touched: BTreeSet<String> = decided.into_iter().map(|d| d.0).collect();
        for u in updates {
            if touched.contains(&u.update_id) {
                continue;
            }
            let Some(rule) = decide(rules, target, u, &approved, now) else {
                continue;
            };
            let deadline = rule.deadline_days.map(|d| now + Duration::days(d as i64));
            let why = format!("rule \"{}\"", rule.name);
            let (row, _) = crate::update_approvals::put(
                &mut *conn,
                tenant_id,
                &crate::update_approvals::NewApproval {
                    item_kind: "os_update",
                    item_id: &u.update_id,
                    group_id: target,
                    action: &rule.action,
                    route: &rule.route,
                    deadline,
                    rule: Some(&why),
                },
                SYSTEM,
            )
            .await?;
            crate::audit::append(
                &mut *conn,
                tenant_id,
                SYSTEM,
                "update_approval.rule",
                &format!("os_update:{}", u.update_id),
                json!({"id": row.id, "rule_id": rule.id, "rule": rule.name, "group_id": target,
                       "action": rule.action, "route": rule.route, "deadline": deadline, "title": u.title}),
            )
            .await?;
            approved.insert(u.update_id.clone());
            made += 1;
        }
    }
    Ok(made)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, prio: i32) -> Rule {
        Rule {
            id: Uuid::now_v7(),
            name: name.into(),
            enabled: true,
            priority: prio,
            item_kind: "os_update".into(),
            classifications: vec![],
            severities: vec![],
            products: vec![],
            superseding_only: false,
            delay_days: 0,
            group_id: None,
            action: "install".into(),
            route: "auto".into(),
            deadline_days: None,
            created_by: "t".into(),
            created_at: Utc::now(),
            updated_by: "t".into(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn rules_match_by_classification_severity_delay_and_supersedence() {
        let now = Utc::now();
        let sec = UpdateFacts {
            update_id: "a".into(),
            classification: vec![
                "Security Updates".into(),
                "0fa1201d-4330-4fa8-8ae9-b877473b6441".into(),
            ],
            severity: Some("Critical".into()),
            products: vec!["Windows 11".into()],
            published_at: Some(now - Duration::days(4)),
            ..Default::default()
        };
        let driver = UpdateFacts {
            update_id: "d".into(),
            classification: vec!["Drivers".into()],
            published_at: Some(now - Duration::days(30)),
            ..Default::default()
        };
        let mut security = rule("security after 3 days", 10);
        security.classifications = vec!["security updates".into(), "Critical Updates".into()];
        security.delay_days = 3;
        let none = BTreeSet::new();
        assert!(matches(&security, &sec, &none, now));
        assert!(!matches(&security, &driver, &none, now));
        security.delay_days = 5;
        assert!(!matches(&security, &sec, &none, now));
        security.delay_days = 3;
        security.severities = vec!["Important".into()];
        assert!(!matches(&security, &sec, &none, now));
        security.severities = vec![];
        // By GUID too.
        let mut by_guid = rule("by guid", 10);
        by_guid.classifications = vec!["0FA1201D-4330-4FA8-8AE9-B877473B6441".into()];
        assert!(matches(&by_guid, &sec, &none, now));
        // Superseding only: matches once what it supersedes is approved.
        let newer = UpdateFacts {
            update_id: "b".into(),
            supersedes: vec!["a".into()],
            published_at: Some(now),
            ..Default::default()
        };
        let mut sup = rule("supersedes approved", 5);
        sup.superseding_only = true;
        assert!(!matches(&sup, &newer, &none, now));
        let approved: BTreeSet<String> = ["a".to_string()].into();
        assert!(matches(&sup, &newer, &approved, now));
        // Disabled and no-date cases.
        let mut off = rule("off", 1);
        off.enabled = false;
        assert!(!matches(&off, &sec, &none, now));
        let undated = UpdateFacts {
            update_id: "u".into(),
            ..Default::default()
        };
        assert!(matches(&rule("any", 1), &undated, &none, now));
        let mut delayed = rule("delayed", 1);
        delayed.delay_days = 1;
        assert!(!matches(&delayed, &undated, &none, now));
        // First by priority wins, per target only.
        let rules = vec![security.clone(), {
            let mut r = rule("optional", 1);
            r.action = "optional".into();
            r.group_id = Some(Uuid::from_u128(7));
            r
        }];
        assert_eq!(
            decide(&rules, None, &sec, &none, now).unwrap().name,
            "security after 3 days"
        );
        assert_eq!(
            decide(&rules, Some(Uuid::from_u128(7)), &sec, &none, now)
                .unwrap()
                .action,
            "optional"
        );
        assert!(decide(&rules, Some(Uuid::from_u128(8)), &sec, &none, now).is_none());
    }
}
