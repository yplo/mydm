// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The list of versions by app (docs/design/app-lifecycle-and-internal-app-store.md, "Approving by
//! app"): the versions one app has in several feeds stand together, grouped as the catalog groups
//! them (`app_family`), and a list is paged by app, so an app is never split over two pages. Groups
//! only show versions together: each keeps its own checks, decision and audit entry.

use crate::{app_family, AppState};
use mdm_core::linux_pkg::{self, Style};
use mdm_db::{app_updates as db, apps};
use mdm_feeds::{closure, version, FeedKind};
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// The app a version belongs to, and how it stands among that app's packages.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Of {
    /// Same key = same app. Opaque: compare it, nothing else.
    pub key: String,
    pub name: String,
    pub platform: &'static str,
    /// A newer version of the same package for the same devices, approved or ready for approval:
    /// from the same feed, or from another repository of the same distribution release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub newer: Option<Newer>,
    /// Whether a device reports the distribution release the feed is for; absent where the feed
    /// isn't for one release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_in_use: Option<bool>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Newer {
    pub source_id: Uuid,
    pub feed_name: String,
    pub version: String,
}

pub struct Page {
    pub rows: Vec<db::CatalogRow>,
    pub of: HashMap<(Uuid, String), Of>,
    /// Apps on every page.
    pub apps: i64,
    /// Versions on every page.
    pub total: i64,
}

/// The feeds for one distribution release that no device reports, e.g. Fedora 45 while every Fedora
/// device is on 44. Feeds that aren't for one release never count.
pub async fn unused_feeds(st: &AppState) -> sqlx::Result<Vec<Uuid>> {
    let used = used_releases(st).await?;
    Ok(db::feeds(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|f| {
            closure::release(FeedKind::parse(&f.kind), &f.url, &f.options)
                .is_some_and(|r| !used.contains(&r))
        })
        .map(|f| f.id)
        .collect())
}

async fn used_releases(st: &AppState) -> sqlx::Result<HashSet<String>> {
    let all = db::device_releases(&st.pool, st.tenant_id).await?;
    Ok(all.into_iter().map(|(_, r)| r).collect())
}

/// One page of apps with all their matching versions; `limit` and `offset` count apps.
pub async fn page(st: &AppState, f: &db::CatalogFilter) -> sqlx::Result<Page> {
    let order = db::catalog_order(&st.pool, st.tenant_id, f).await?;
    let catalog = apps::list_apps(&st.pool, st.tenant_id).await?;
    let sources = db::all_sources(&st.pool, st.tenant_id).await?;
    let facts = app_family::facts(&st.pool, st.tenant_id, &catalog, &sources).await?;
    let families = app_family::of(&catalog, &sources, &facts);
    let (apps, here) = cut(
        order.iter().map(|(source, app)| {
            let key = families.get(app).map(|f| f.key.clone());
            (*source, key.unwrap_or_else(|| app.to_string()))
        }),
        f.offset as usize,
        f.limit as usize,
    );
    if here.is_empty() {
        return Ok(Page {
            rows: vec![],
            of: HashMap::new(),
            apps: apps as i64,
            total: order.len() as i64,
        });
    }
    let on_page: Vec<Uuid> = here.keys().copied().collect();
    let all = db::CatalogFilter {
        sources: Some(on_page.clone()),
        limit: i64::MAX,
        offset: 0,
        ..f.clone()
    };
    let (mut rows, _) = db::catalog(&st.pool, st.tenant_id, &all).await?;
    // Stable: within an app the versions keep the list's order.
    rows.sort_by_key(|r| here.get(&r.source_id).map_or(usize::MAX, |(at, _)| *at));

    // Every feed of these apps counts for "newer", also one the filters leave out.
    let keys: HashSet<&str> = here.values().map(|(_, k)| k.as_str()).collect();
    let key_of = |s: &db::Source| {
        families
            .get(&s.app_id)
            .map_or_else(|| s.app_id.to_string(), |f| f.key.clone())
    };
    let feeds: HashMap<Uuid, db::Feed> = db::feeds(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|f| (f.id, f))
        .collect();
    let same: HashMap<Uuid, (&db::Source, String)> = sources
        .iter()
        .filter(|s| s.untracked_at.is_none())
        .map(|s| (s, key_of(s)))
        .filter(|(_, k)| keys.contains(k.as_str()))
        .map(|(s, k)| (s.id, (s, k)))
        .collect();
    let ids: Vec<Uuid> = same.keys().copied().collect();
    let mut offered: HashMap<(String, Line), Vec<Newer>> = HashMap::new();
    for (id, version) in db::deliverable_versions(&st.pool, st.tenant_id, &ids).await? {
        let (s, key) = &same[&id];
        let Some(feed) = feeds.get(&s.feed_id) else {
            continue;
        };
        offered
            .entry((key.clone(), Line::of(feed, s)))
            .or_default()
            .push(Newer {
                source_id: id,
                feed_name: feed.name.clone(),
                version,
            });
    }
    let used = used_releases(st).await?;
    let mut of = HashMap::new();
    for r in &rows {
        let Some((_, key)) = here.get(&r.source_id) else {
            continue;
        };
        let kind = FeedKind::parse(&r.feed_kind);
        let known = same
            .get(&r.source_id)
            .and_then(|(s, k)| Some((k, Line::of(feeds.get(&s.feed_id)?, s))));
        let newer = known
            .and_then(|(k, line)| offered.get(&(k.clone(), line)))
            .and_then(|l| newest(kind, l))
            .filter(|n| compare(kind, &r.version, &n.version).is_lt())
            .cloned();
        let release = feeds
            .get(&r.feed_id)
            .and_then(|f| closure::release(kind, &f.url, &f.options));
        of.insert(
            (r.source_id, r.version.clone()),
            Of {
                key: key.clone(),
                name: families
                    .get(&r.app_id)
                    .map_or_else(|| r.name.clone(), |f| f.name.clone()),
                platform: kind.platform(),
                newer,
                release_in_use: release.map(|r| used.contains(&r)),
            },
        );
    }
    Ok(Page {
        rows,
        of,
        apps: apps as i64,
        total: order.len() as i64,
    })
}

/// The apps in the order their first version comes: how many there are, and the feeds' entries of
/// those on the page with the place and key of their app.
fn cut(
    order: impl Iterator<Item = (Uuid, String)>,
    offset: usize,
    limit: usize,
) -> (usize, HashMap<Uuid, (usize, String)>) {
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut here = HashMap::new();
    for (source, key) in order {
        let next = at.len();
        let n = *at.entry(key.clone()).or_insert(next);
        if (offset..offset.saturating_add(limit)).contains(&n) {
            here.entry(source).or_insert((n, key));
        }
    }
    (at.len(), here)
}

/// What packages must share before one can take the other's place on a device. Unsure means apart:
/// a package then only competes with other versions from its own feed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Line {
    Feed(Uuid),
    /// Repositories of one distribution release and architecture, by the same distributor.
    Release {
        release: String,
        architecture: String,
        distributor: String,
        package: String,
    },
}

impl Line {
    fn of(feed: &db::Feed, s: &db::Source) -> Line {
        repositories(feed)
            .map(|(release, architecture, distributor)| Line::Release {
                release,
                architecture,
                distributor,
                package: s.package_id.clone(),
            })
            .unwrap_or(Line::Feed(feed.id))
    }
}

/// Release, architecture and distributor of a repository whose packages a device takes by version
/// alone. Backports and test repositories are asked for by name, so they stay apart, and so does a
/// vendor's repository for the same release.
fn repositories(feed: &db::Feed) -> Option<(String, String, String)> {
    let kind = FeedKind::parse(&feed.kind);
    let release = closure::release(kind, &feed.url, &feed.options)?;
    let architecture = feed.options["architecture"].as_str()?.to_lowercase();
    let address = format!(
        "{} {}",
        feed.url,
        feed.options["suite"].as_str().unwrap_or_default()
    )
    .to_lowercase();
    if ["backports", "proposed", "testing", "debug", "source"]
        .iter()
        .any(|w| address.contains(w))
    {
        return None;
    }
    let host = address.split("://").nth(1)?.split(['/', ':', ' ']).next()?;
    let mut labels: Vec<&str> = host.rsplit('.').take(2).collect();
    labels.reverse();
    // One mirror may carry several distributions of a release: Rocky and Alma are both el9.
    let distribution = [
        "epel", "rocky", "alma", "rhel", "centos", "oracle", "fedora", "ubuntu", "debian", "alpine",
    ]
    .into_iter()
    .find(|d| address.contains(d))
    .unwrap_or_default();
    Some((
        release,
        architecture,
        format!("{} {distribution}", labels.join(".")),
    ))
}

/// Version order as the feed's own package manager has it.
fn compare(kind: FeedKind, a: &str, b: &str) -> Ordering {
    let style = match kind {
        FeedKind::Apt => Style::Deb,
        FeedKind::Rpm => Style::Rpm,
        FeedKind::Alpine => Style::Apk,
        _ => return version::compare(a, b),
    };
    linux_pkg::compare(style, a, b)
}

fn newest(kind: FeedKind, l: &[Newer]) -> Option<&Newer> {
    l.iter()
        .max_by(|a, b| compare(kind, &a.version, &b.version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn feed(kind: &str, url: &str, options: Value) -> db::Feed {
        db::Feed {
            id: Uuid::now_v7(),
            name: "f".into(),
            kind: kind.into(),
            url: url.into(),
            options,
            credential_enc: None,
            credential_prev_enc: None,
            has_credential: false,
            poll_minutes: 60,
            trust_dates: true,
            enabled: true,
            created_by: "t".into(),
            created_at: Default::default(),
            visibility: None,
            position: None,
        }
    }

    #[test]
    fn repositories_of_one_release() {
        let deb = |host: &str, suite: &str| {
            repositories(&feed(
                "apt",
                &format!("https://{host}"),
                json!({"suite": suite, "architecture": "amd64"}),
            ))
        };
        let base = deb("deb.debian.org/debian", "bookworm");
        assert!(base.is_some());
        assert_eq!(
            base,
            deb("security.debian.org/debian-security", "bookworm-security")
        );
        // Another release, a vendor's repository, backports, and a suite that is no release.
        assert_ne!(base, deb("deb.debian.org/debian", "trixie"));
        assert_ne!(base, deb("download.docker.com/linux/debian", "bookworm"));
        assert_eq!(deb("deb.debian.org/debian", "bookworm-backports"), None);
        assert_eq!(deb("dl.google.com/linux/chrome/deb", "stable"), None);
        let rpm = |url: &str| {
            repositories(&feed(
                "rpm",
                &format!("https://{url}"),
                json!({"architecture": "x86_64"}),
            ))
        };
        let fedora = "dl.fedoraproject.org/pub/fedora/linux";
        let f44 = rpm(&format!("{fedora}/releases/44/Everything/x86_64/os/"));
        assert!(f44.is_some());
        assert_eq!(f44, rpm(&format!("{fedora}/updates/44/Everything/x86_64/")));
        assert_ne!(f44, rpm(&format!("{fedora}/updates/45/Everything/x86_64/")));
        // One company mirror with two distributions of the same release.
        assert_ne!(
            rpm("mirror.example.org/rocky/9/BaseOS/x86_64/os/"),
            rpm("mirror.example.org/almalinux/9/BaseOS/x86_64/os/")
        );
    }

    #[test]
    fn versions_in_the_package_managers_order() {
        use FeedKind::*;
        assert!(compare(Rpm, "0.83-4.fc44", "0.84-1.fc44").is_lt());
        assert!(compare(Apt, "0.78-2+deb12u1", "0.78-2+deb12u2").is_lt());
        // `~` sorts before the release, which a plain comparison doesn't know.
        assert!(compare(Apt, "1.0~rc1-1", "1.0-1").is_lt());
        assert!(compare(Alpine, "0.83-r0", "0.83-r1").is_lt());
        assert!(compare(NugetV2, "1.9.0", "1.10.0").is_lt());
    }

    #[test]
    fn a_page_counts_apps() {
        let id = |n: u128| Uuid::from_u128(n);
        let order = [(1, "a"), (2, "b"), (3, "a"), (1, "a"), (4, "c")];
        let list = || order.iter().map(|(n, k)| (id(*n), k.to_string()));
        let (apps, here) = cut(list(), 0, 2);
        assert_eq!((apps, here.len()), (3, 3));
        assert_eq!(here[&id(3)], (0, "a".to_string()));
        assert_eq!(here[&id(2)], (1, "b".to_string()));
        let (apps, here) = cut(list(), 2, 2);
        assert_eq!(
            (apps, here.keys().copied().collect::<Vec<_>>()),
            (3, vec![id(4)])
        );
        assert!(cut(list(), 9, 2).1.is_empty());
    }
}
