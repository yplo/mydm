// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Which of the publisher's agent packages the nightly cleanup removes, and which it only takes
//! off the list (docs/design/agent-and-server-updates-from-the-console.md, "Housekeeping").
//!
//! [`decide`] is a pure function over [`Facts`], per package key (`deb-x86_64`, …): a package goes
//! only when no rule in [`keep`] wants it. Packages uploaded by hand are never touched. A removed
//! package stays known as `superseded`, so it can be fetched again from the signed index.

use chrono::{DateTime, Utc};
use mdm_core::release::{
    compare_os_versions, is_newer, parse_version, AgentRelease, OsRequirement,
};
use mdm_core::updates::{flavour_platform, Phase};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use std::collections::{BTreeSet, HashSet};
use uuid::Uuid;

/// State of a package the cleanup removed or took off the list.
pub const SUPERSEDED: &str = "superseded";

/// One agent package the server stores, or the publisher's index lists.
#[derive(Debug, Clone, PartialEq)]
pub struct Pkg {
    pub sha256: String,
    pub flavour: String,
    pub version: String,
    pub size: i64,
    pub os: Vec<OsRequirement>,
    /// In the content store.
    pub stored: bool,
    /// From the publisher's index (`false`: uploaded by hand, never removed).
    pub publisher: bool,
    /// Being downloaded.
    pub wanted: bool,
    /// Off the list already (`superseded`).
    pub hidden: bool,
    /// The version install scripts, QR codes and network installs use for this package key.
    pub current: bool,
    /// When it was stored (again).
    pub stored_at: Option<DateTime<Utc>>,
}

/// A signed release devices can still be offered (not expired, not halted).
#[derive(Debug, Clone)]
pub struct Signed {
    pub version: String,
    /// Rolled out to everyone.
    pub complete: bool,
    /// Package key, SHA-256, OS limits.
    pub packages: Vec<(String, String, Vec<OsRequirement>)>,
}

#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub packages: Vec<Pkg>,
    pub releases: Vec<Signed>,
    /// Versions device groups are pinned to ("stay at or below").
    pub pins: Vec<String>,
    /// Platform and version of each Update now that some device hasn't installed yet.
    pub waiting: Vec<(String, String)>,
    /// Platform and agent version of every device that isn't retired.
    pub running: Vec<(String, String)>,
    /// Hashes live policies or other tables name.
    pub named: BTreeSet<String>,
}

/// A package the cleanup removes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Old {
    pub sha256: String,
    pub flavour: String,
    pub version: String,
    pub size: i64,
}

#[derive(Debug, Default, PartialEq)]
pub struct Decision {
    /// Stored packages to delete.
    pub remove: Vec<Old>,
    /// Listed packages (not stored) to take off the list.
    pub hide: Vec<String>,
    /// Packages off the list that something needs again.
    pub restore: Vec<String>,
}

/// Whether every system `old` supports is supported by `new` (no limits: every system).
fn covers(new: &[OsRequirement], old: &[OsRequirement]) -> bool {
    use std::cmp::Ordering::{Greater, Less};
    if new.is_empty() {
        return true;
    }
    !old.is_empty()
        && old.iter().all(|o| {
            new.iter().any(|n| {
                let low = match (&n.min_version, &o.min_version) {
                    (None, _) => true,
                    (Some(_), None) => false,
                    (Some(n), Some(o)) => compare_os_versions(n, o) != Greater,
                };
                let high = match (&n.max_version, &o.max_version) {
                    (None, _) => true,
                    (Some(_), None) => false,
                    (Some(n), Some(o)) => compare_os_versions(n, o) != Less,
                };
                n.id == o.id && low && high
            })
        })
}

/// Why a package stays, or `None`. `siblings`: the packages of the same key it is measured
/// against, itself included (for a stored one the stored ones, for a listed one all of them).
fn keep(p: &Pkg, siblings: &[&Pkg], f: &Facts, keep_previous: i64) -> Option<&'static str> {
    if p.current {
        return Some("current");
    }
    if parse_version(&p.version).is_none() {
        return Some("unknown version");
    }
    let reference = siblings
        .iter()
        .find(|s| s.current)
        .or_else(|| siblings.iter().max_by_key(|s| parse_version(&s.version)))?;
    if !is_newer(&reference.version, &p.version) {
        return Some("newest");
    }
    let between: HashSet<_> = siblings
        .iter()
        .filter(|s| is_newer(&s.version, &p.version) && is_newer(&reference.version, &s.version))
        .map(|s| parse_version(&s.version))
        .collect();
    if (between.len() as i64) < keep_previous {
        return Some("previous");
    }
    let platform = flavour_platform(&p.flavour);
    let same = |list: &[(String, String)]| {
        list.iter()
            .any(|(pl, v)| pl == platform && parse_version(v) == parse_version(&p.version))
    };
    if same(&f.running) {
        return Some("in use");
    }
    if same(&f.waiting) {
        return Some("update now");
    }
    // "Stay at or below": the newest version a pinned group may have.
    if f.pins.iter().any(|pin| {
        !is_newer(&p.version, pin)
            && !siblings
                .iter()
                .any(|s| is_newer(&s.version, &p.version) && !is_newer(&s.version, pin))
    }) {
        return Some("pinned");
    }
    // A signed release devices may still take: until a newer one for the same systems has
    // reached everyone, and, for a pinned group, the newest one at or below its pin.
    for r in &f.releases {
        let Some((_, _, os)) = r.packages.iter().find(|(_, sha, _)| *sha == p.sha256) else {
            continue;
        };
        let replaced = |allowed: &dyn Fn(&Signed) -> bool| {
            f.releases.iter().any(|n| {
                is_newer(&n.version, &r.version)
                    && allowed(n)
                    && n.packages
                        .iter()
                        .any(|(fl, _, n_os)| *fl == p.flavour && covers(n_os, os))
            })
        };
        if !replaced(&|n| n.complete) {
            return Some("signed release");
        }
        if f.pins
            .iter()
            .any(|pin| !is_newer(&r.version, pin) && !replaced(&|n| !is_newer(&n.version, pin)))
        {
            return Some("pinned");
        }
    }
    if !siblings
        .iter()
        .any(|s| is_newer(&s.version, &p.version) && covers(&s.os, &p.os))
    {
        return Some("last for a system");
    }
    f.named.contains(&p.sha256).then_some("named")
}

/// What to remove, hide and bring back. A stored package also waits until a newer one has been
/// stored since before `replaced_before`, and it has been stored that long itself (so a package
/// an admin or device fetched again isn't removed the next night).
pub fn decide(f: &Facts, keep_previous: i64, replaced_before: DateTime<Utc>) -> Decision {
    let mut d = Decision::default();
    for p in f.packages.iter().filter(|p| p.publisher) {
        let siblings: Vec<&Pkg> = f
            .packages
            .iter()
            .filter(|s| s.flavour == p.flavour && (s.stored || !p.stored))
            .collect();
        let kept = keep(p, &siblings, f, keep_previous).is_some();
        if p.stored {
            let replaced = siblings
                .iter()
                .filter(|s| is_newer(&s.version, &p.version))
                .filter_map(|s| s.stored_at)
                .min()
                .max(p.stored_at);
            if !kept && replaced.is_some_and(|at| at <= replaced_before) {
                d.remove.push(Old {
                    sha256: p.sha256.clone(),
                    flavour: p.flavour.clone(),
                    version: p.version.clone(),
                    size: p.size,
                });
            }
        } else if p.hidden && kept {
            d.restore.push(p.sha256.clone());
        } else if !p.hidden && !p.wanted && !kept {
            d.hide.push(p.sha256.clone());
        }
    }
    d.remove.sort_by(|a, b| {
        (parse_version(&a.version), &a.flavour).cmp(&(parse_version(&b.version), &b.flavour))
    });
    d
}

/// Read what [`decide`] needs. `named`: hashes used outside the agent package tables.
pub async fn facts(pool: &PgPool, tenant_id: Uuid, named: BTreeSet<String>) -> sqlx::Result<Facts> {
    #[derive(FromRow)]
    struct Row {
        sha256: String,
        flavour: String,
        version: String,
        size: i64,
        os: serde_json::Value,
        state: Option<String>,
        current: bool,
        stored_at: Option<DateTime<Utc>>,
        released: bool,
    }
    // A package that is in the index and was also uploaded by hand (state other than `cached`)
    // counts as uploaded by hand.
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT coalesce(p.sha256, r.sha256) AS sha256, coalesce(r.flavour, p.flavour) AS flavour,
                coalesce(r.version, p.version) AS version, coalesce(p.size, 0) AS size,
                coalesce(p.os, '[]') AS os, p.state, coalesce(r.is_current, false) AS current,
                greatest(r.created_at, p.cached_at) AS stored_at, r.sha256 IS NOT NULL AS released
           FROM (SELECT * FROM agent_source_packages WHERE tenant_id = $1) p
           FULL JOIN (SELECT * FROM agent_releases WHERE tenant_id = $1) r ON r.sha256 = p.sha256",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    let packages = rows
        .into_iter()
        .map(|r| {
            let state = r.state.as_deref().unwrap_or_default();
            let cached = state == "cached";
            Pkg {
                stored: cached || r.released,
                publisher: cached || !r.released,
                wanted: state == "wanted",
                hidden: state == SUPERSEDED,
                // Limits we can't read count as none, as for a package uploaded by hand.
                os: serde_json::from_value(r.os).unwrap_or_default(),
                sha256: r.sha256,
                flavour: r.flavour,
                version: r.version,
                size: r.size,
                current: r.current,
                stored_at: r.stored_at,
            }
        })
        .collect();
    let complete: HashSet<String> = crate::agent_updates::rollouts(pool, tenant_id)
        .await?
        .into_iter()
        .filter(|r| Phase::parse(&r.phase) == Phase::Complete)
        .map(|r| r.version)
        .collect();
    let envelopes: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT envelope FROM signed_agent_releases
          WHERE tenant_id = $1 AND expires_at > now() AND halted_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    let mut releases = vec![];
    for env in envelopes {
        let rel = serde_json::from_value::<mdm_core::envelope::Envelope>(env)
            .ok()
            .and_then(|e| e.payload_bytes().ok())
            .and_then(|b| serde_json::from_slice::<AgentRelease>(&b).ok())
            // A release we can't read: stop rather than remove a package it may name.
            .ok_or_else(|| sqlx::Error::Protocol("a signed agent release can't be read".into()))?;
        releases.push(Signed {
            complete: complete.contains(&rel.version),
            version: rel.version,
            packages: rel
                .packages
                .into_iter()
                .map(|p| (p.flavour, p.sha256, p.os))
                .collect(),
        });
    }
    let pins = sqlx::query_scalar(
        "SELECT DISTINCT u.pin_version FROM agent_update_groups u
           JOIN device_groups g ON g.tenant_id = u.tenant_id AND g.id = u.device_group_id
          WHERE u.tenant_id = $1 AND u.pin_version IS NOT NULL AND g.deleted_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    let running = sqlx::query_as(
        "SELECT DISTINCT platform, agent_version FROM devices
          WHERE tenant_id = $1 AND status <> 'retired' AND agent_version IS NOT NULL",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    // Every Update now a device was sent to, once per distinct case; only the highest one counts.
    let targets: Vec<(String, Option<String>, Vec<String>)> = sqlx::query_as(
        "SELECT DISTINCT platform, agent_version, versions FROM (
             SELECT d.platform, d.agent_version, array_agg(DISTINCT t.version ORDER BY t.version) AS versions
               FROM devices d
               JOIN agent_update_targets t ON t.tenant_id = d.tenant_id
                    AND (t.device_id = d.id OR t.device_group_id = d.device_group_id)
              WHERE d.tenant_id = $1 AND d.status <> 'retired'
              GROUP BY d.id, d.platform, d.agent_version) x",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    let waiting = targets
        .into_iter()
        .filter_map(|(platform, running, versions)| {
            let target = versions.into_iter().max_by_key(|v| parse_version(v))?;
            running
                .is_none_or(|r| is_newer(&target, &r))
                .then_some((platform, target))
        })
        .collect();
    Ok(Facts {
        packages,
        releases,
        pins,
        waiting,
        running,
        named,
    })
}

/// Forget a stored publisher package: its agent release goes, the package becomes `superseded`.
/// `false` (the caller rolls back) when it is the current version or no longer stored.
pub async fn remove(conn: &mut PgConnection, tenant_id: Uuid, sha256: &str) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE agent_source_packages SET state = $3, cached_at = NULL, wanted_by = NULL,
                wanted_at = NULL, error = NULL, attempts = 0
          WHERE tenant_id = $1 AND sha256 = $2 AND state = 'cached'",
    )
    .bind(tenant_id)
    .bind(sha256)
    .bind(SUPERSEDED)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if n == 0 {
        return Ok(false);
    }
    sqlx::query(
        "DELETE FROM agent_releases WHERE tenant_id = $1 AND sha256 = $2 AND NOT is_current",
    )
    .bind(tenant_id)
    .bind(sha256)
    .execute(&mut *conn)
    .await?;
    let current: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent_releases WHERE tenant_id = $1 AND sha256 = $2)",
    )
    .bind(tenant_id)
    .bind(sha256)
    .fetch_one(conn)
    .await?;
    Ok(!current)
}

/// Take listed packages off the list, and put back those something needs again.
pub async fn relist(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    hide: &[String],
    restore: &[String],
) -> sqlx::Result<()> {
    // `attempts` back to 0: a package wanted again later gets its full number of tries.
    for (from, to, hashes) in [
        (["available", "failed"], SUPERSEDED, hide),
        ([SUPERSEDED, SUPERSEDED], "available", restore),
    ] {
        sqlx::query(
            "UPDATE agent_source_packages SET state = $3, error = NULL, attempts = 0
              WHERE tenant_id = $1 AND sha256 = ANY($2) AND state = ANY($4)",
        )
        .bind(tenant_id)
        .bind(hashes)
        .bind(to)
        .bind(from.map(str::to_string).to_vec())
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn now() -> DateTime<Utc> {
        "2026-12-15T00:00:00Z".parse().unwrap()
    }

    /// `deb-x86_64` of `26.12.<day>`, stored on that day; the hash is the version.
    fn stored(day: i64) -> Pkg {
        Pkg {
            sha256: format!("26.12.{day}"),
            flavour: "deb-x86_64".into(),
            version: format!("26.12.{day}"),
            size: 1,
            os: vec![],
            stored: true,
            publisher: true,
            wanted: false,
            hidden: false,
            current: false,
            stored_at: Some(now() - Duration::days(100 - day)),
        }
    }

    fn listed(day: i64) -> Pkg {
        Pkg {
            stored: false,
            stored_at: None,
            ..stored(day)
        }
    }

    /// Versions 1 to 5 stored, 5 current.
    fn five() -> Facts {
        let mut f = Facts {
            packages: (1..=5).map(stored).collect(),
            ..Default::default()
        };
        f.packages[4].current = true;
        f
    }

    fn removed(f: &Facts) -> Vec<String> {
        decide(f, 1, now())
            .remove
            .into_iter()
            .map(|o| o.version)
            .collect()
    }

    fn signed(day: i64, complete: bool, os: &[OsRequirement]) -> Signed {
        Signed {
            version: format!("26.12.{day}"),
            complete,
            packages: vec![("deb-x86_64".into(), format!("26.12.{day}"), os.to_vec())],
        }
    }

    fn os(id: &str, min: Option<&str>, max: Option<&str>) -> OsRequirement {
        OsRequirement {
            id: id.into(),
            min_version: min.map(Into::into),
            max_version: max.map(Into::into),
        }
    }

    #[test]
    fn keeps_the_current_and_previous_versions() {
        assert_eq!(removed(&five()), ["26.12.1", "26.12.2", "26.12.3"]);
        assert_eq!(decide(&five(), 0, now()).remove.len(), 4);
        assert_eq!(decide(&five(), 9, now()).remove.len(), 0);
        // Numbers, not text: 26.12.10 is newer than 26.12.9.
        let mut f = Facts {
            packages: [9, 10, 11].map(stored).to_vec(),
            ..Default::default()
        };
        f.packages[2].current = true;
        assert_eq!(removed(&f), ["26.12.9"]);
        // An admin went back to 2 by hand: newer ones stay.
        let mut f = five();
        f.packages[4].current = false;
        f.packages[1].current = true;
        assert!(removed(&f).is_empty());
    }

    #[test]
    fn waits_until_a_newer_one_has_been_stored_long_enough() {
        let f = five();
        // 1 was replaced by 2, which was stored 98 days ago.
        assert!(decide(&f, 1, now() - Duration::days(99)).remove.is_empty());
        assert_eq!(decide(&f, 1, now() - Duration::days(98)).remove.len(), 1);
        // Fetched again just now: it starts over.
        let mut f = five();
        f.packages[0].stored_at = Some(now());
        assert_eq!(decide(&f, 1, now() - Duration::days(7)).remove.len(), 2);
    }

    #[test]
    fn never_removes_what_was_uploaded_by_hand_or_is_used() {
        let mut f = five();
        f.packages[0].publisher = false;
        assert_eq!(removed(&f), ["26.12.2", "26.12.3"]);
        let linux = |v: &str| ("linux".to_string(), v.to_string());
        let mut f = five();
        f.running = vec![linux("26.12.1"), ("windows".into(), "26.12.2".into())];
        assert_eq!(removed(&f), ["26.12.2", "26.12.3"]);
        let mut f = five();
        f.waiting = vec![linux("26.12.3")];
        assert_eq!(removed(&f), ["26.12.1", "26.12.2"]);
        let mut f = five();
        f.named = ["26.12.2".to_string()].into();
        assert_eq!(removed(&f), ["26.12.1", "26.12.3"]);
    }

    #[test]
    fn keeps_the_newest_version_a_pinned_group_may_have() {
        let mut f = five();
        f.pins = vec!["26.12.2".into()];
        assert_eq!(removed(&f), ["26.12.1", "26.12.3"]);
        // Only 1 is signed at or below the pin: devices there still take 1.
        f.releases = vec![signed(1, true, &[]), signed(5, true, &[])];
        assert_eq!(removed(&f), ["26.12.3"]);
    }

    #[test]
    fn keeps_signed_releases_until_a_newer_one_reached_everyone() {
        let mut f = five();
        f.releases = vec![signed(2, true, &[]), signed(5, false, &[])];
        assert_eq!(removed(&f), ["26.12.1", "26.12.3"]);
        f.releases[1].complete = true;
        assert_eq!(removed(&f), ["26.12.1", "26.12.2", "26.12.3"]);
    }

    #[test]
    fn keeps_the_last_package_for_a_system() {
        let old = os("ubuntu", Some("20.04"), None);
        let new = os("ubuntu", Some("22.04"), None);
        // 3 and later dropped Ubuntu 20.04; 2 is the last one with it.
        let mut f = five();
        for (i, p) in f.packages.iter_mut().enumerate() {
            p.os = vec![if i < 2 { old.clone() } else { new.clone() }];
        }
        assert_eq!(removed(&f), ["26.12.1", "26.12.3"]);
        // The same through the signed releases' own limits.
        let mut f = five();
        f.releases = vec![signed(2, true, &[old]), signed(5, true, &[new])];
        assert_eq!(removed(&f), ["26.12.1", "26.12.3"]);
    }

    #[test]
    fn os_limits_cover() {
        let r = |a, b| vec![os("ubuntu", a, b)];
        assert!(covers(&[], &r(None, None)));
        assert!(!covers(&r(None, None), &[]));
        assert!(covers(
            &r(Some("20.04"), None),
            &r(Some("22.04"), Some("24.04"))
        ));
        assert!(!covers(&r(None, Some("22.04")), &r(None, None)));
        assert!(!covers(&[os("debian", None, None)], &r(None, None)));
    }

    #[test]
    fn tidies_the_list_and_puts_back_what_is_needed() {
        // Nothing stored: the newest two stay listed; one being downloaded is left alone.
        let mut f = Facts {
            packages: (1..=5).map(listed).collect(),
            ..Default::default()
        };
        f.packages[0].wanted = true;
        let d = decide(&f, 1, now());
        assert_eq!(d.hide, ["26.12.2", "26.12.3"]);
        assert!(d.remove.is_empty() && d.restore.is_empty());
        // 5 is listed only, 4 is stored and current: both stay, and 3 as the previous one.
        let mut f = five();
        f.packages = vec![listed(2), listed(3), stored(4), listed(5)];
        f.packages[2].current = true;
        assert_eq!(decide(&f, 1, now()).hide, ["26.12.2"]);
        // Off the list, then pinned: back.
        f.packages[0].hidden = true;
        assert_eq!(decide(&f, 1, now()), Decision::default());
        f.pins = vec!["26.12.2".into()];
        assert_eq!(decide(&f, 1, now()).restore, ["26.12.2"]);
    }
}
