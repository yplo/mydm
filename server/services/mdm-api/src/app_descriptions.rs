// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Descriptions for apps that have none (docs/design/app-lifecycle-and-internal-app-store.md,
//! "Descriptions from elsewhere"): taken from the same app in its group, on another feed, or
//! under the same name in another group. The app's own description always goes first, and the
//! console says where a borrowed one is from.

use crate::app_family::{self, Family};
use crate::AppState;
use mdm_db::app_updates::{self, Source};
use mdm_db::apps::{self, App};
use mdm_db::feed_packages::{self, Described};
use mdm_feeds::FeedKind;
use std::collections::HashMap;
use uuid::Uuid;

/// As much as the store shows and an admin may write.
const MOST: usize = 500;

#[derive(Debug, Clone, PartialEq)]
struct Found {
    text: String,
    from: String,
}

/// Charts and images: anyone can publish one called nginx, so a shared name says nothing.
fn names_count(kind: FeedKind) -> bool {
    !matches!(kind, FeedKind::Helm | FeedKind::Oci | FeedKind::Unknown)
}

fn text_of(d: &str) -> Option<String> {
    let t: String = d.trim().chars().take(MOST).collect();
    (!t.is_empty()).then_some(t)
}

fn platform_name(p: &str) -> &str {
    match p {
        "windows" => "Windows",
        "linux" => "Linux",
        "android" => "Android",
        "freebsd" => "FreeBSD",
        other => other,
    }
}

struct Catalog<'a> {
    apps: &'a [App],
    sources: HashMap<Uuid, &'a Source>,
    families: &'a HashMap<Uuid, Family>,
}

impl Catalog<'_> {
    fn kind(&self, app: &App) -> Option<FeedKind> {
        let s = self.sources.get(&app.id)?;
        Some(FeedKind::parse(&s.feed_kind))
    }

    /// An app that takes, or gives, a description only because of its name.
    fn by_name(&self, app: &App) -> bool {
        self.kind(app).is_none_or(names_count)
            // Set apart by an admin, or put in a group by hand: it is not what its name says.
            && !self.families.get(&app.id).is_some_and(|f| f.custom)
    }

    fn found_in(&self, app: &App) -> Option<Found> {
        let place = match self.sources.get(&app.id) {
            Some(s) => &s.feed_name,
            None => platform_name(&app.platform),
        };
        Some(Found {
            text: text_of(app.description.as_deref()?)?,
            from: format!("{} · {place}", app.name),
        })
    }

    /// The best description for `app`: from its group, then from the same known app on a feed,
    /// then by name from another group, and last by name from a feed.
    fn choose(&self, app: &App, listed: &[Described]) -> Option<Found> {
        let family = self.families.get(&app.id);
        // One written by an admin goes first, then one for the same platform.
        let best = |apps: Vec<&App>| {
            apps.into_iter()
                .filter(|a| a.id != app.id && a.description.is_some())
                .min_by_key(|a| {
                    let other = a.platform != app.platform;
                    (a.details_edited_at.is_none(), other, a.created_at, a.id)
                })
                .and_then(|a| self.found_in(a))
        };
        let from_package = |d: &Described| {
            Some(Found {
                text: text_of(&d.description)?,
                from: format!(
                    "{} · {}",
                    d.name.as_deref().unwrap_or(&d.package_id),
                    d.feed_name
                ),
            })
        };
        let key = family.map(|f| f.key.as_str());
        let group =
            |a: &&App| key.is_some() && self.families.get(&a.id).map(|f| f.key.as_str()) == key;
        if let Some(f) = best(self.apps.iter().filter(group).collect()) {
            return Some(f);
        }
        let known = key.and_then(|k| k.strip_prefix("known:"));
        let mut same: Vec<&Described> = listed
            .iter()
            .filter(|d| {
                known.is_some()
                    && app_family::known_key(FeedKind::parse(&d.feed_kind), &d.package_id)
                        .as_deref()
                        == known
            })
            .collect();
        same.sort_by_key(|d| FeedKind::parse(&d.feed_kind).platform() != app.platform);
        if let Some(f) = same.into_iter().find_map(from_package) {
            return Some(f);
        }
        if !self.by_name(app) {
            return None;
        }
        let plain = app_family::plain_name(&app.name);
        let named = |a: &&App| self.by_name(a) && app_family::plain_name(&a.name) == plain;
        if let Some(f) = best(self.apps.iter().filter(named).collect()) {
            return Some(f);
        }
        let names = feed_packages::listed_names(&app.name);
        listed
            .iter()
            .filter(|d| {
                let kind = FeedKind::parse(&d.feed_kind);
                let name = d.name.as_deref().unwrap_or(&d.package_id).to_lowercase();
                names_count(kind) && kind.platform() == app.platform && names.contains(&name)
            })
            .find_map(from_package)
    }
}

/// Look again for every app without a description. Returns how many changed.
pub async fn round(st: &AppState) -> anyhow::Result<usize> {
    let all = apps::list_apps(&st.pool, st.tenant_id).await?;
    let wanting: Vec<&App> = all.iter().filter(|a| a.description.is_none()).collect();
    if wanting.is_empty() {
        return Ok(0);
    }
    let sources = app_updates::all_sources(&st.pool, st.tenant_id).await?;
    let facts = app_family::facts(&st.pool, st.tenant_id, &all, &sources).await?;
    let families = app_family::of(&all, &sources, &facts);
    let names: Vec<String> = wanting
        .iter()
        .flat_map(|a| feed_packages::listed_names(&a.name))
        .collect();
    let mut ids: Vec<String> = wanting
        .iter()
        .filter_map(|a| families.get(&a.id))
        .flat_map(|f| app_family::known_ids(&f.key))
        .map(|id| id.to_lowercase())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let listed = feed_packages::described(&st.pool, st.tenant_id, &names, &ids).await?;
    let catalog = Catalog {
        apps: &all,
        sources: sources.iter().map(|s| (s.app_id, s)).collect(),
        families: &families,
    };
    let mut changed = 0;
    for a in wanting {
        let found = catalog.choose(a, &listed);
        let now = found.as_ref().map(|f| (f.text.as_str(), f.from.as_str()));
        if now
            != a.borrowed_description
                .as_deref()
                .zip(a.borrowed_from.as_deref())
        {
            apps::set_borrowed_description(&st.pool, st.tenant_id, a.id, now).await?;
            changed += 1;
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(n: u128, platform: &str, name: &str, description: Option<&str>) -> App {
        App {
            id: Uuid::from_u128(n),
            platform: platform.into(),
            identifier: format!("feed:{n}"),
            name: name.into(),
            description: description.map(str::to_string),
            borrowed_description: None,
            borrowed_from: None,
            created_at: chrono::DateTime::UNIX_EPOCH,
            latest_version_code: None,
            icon_sha256: None,
            substitute_icon: None,
            category: None,
            publisher: None,
            details_edited_by: None,
            details_edited_at: None,
            family: None,
            untracked_at: None,
        }
    }

    fn family(key: &str, custom: bool) -> Family {
        Family {
            key: key.into(),
            name: key.into(),
            custom,
            similar: vec![],
        }
    }

    fn package(kind: &str, id: &str, name: Option<&str>, description: &str) -> Described {
        Described {
            feed_id: Uuid::nil(),
            feed_name: kind.into(),
            feed_kind: kind.into(),
            feed_url: String::new(),
            package_id: id.into(),
            name: name.map(str::to_string),
            description: description.into(),
        }
    }

    /// What the first of `apps` shows, and from where.
    fn first(
        apps: &[App],
        keys: &[(&str, bool)],
        listed: &[Described],
    ) -> Option<(String, String)> {
        let families = apps
            .iter()
            .zip(keys)
            .map(|(a, (k, custom))| (a.id, family(k, *custom)))
            .collect();
        let c = Catalog {
            apps,
            sources: HashMap::new(),
            families: &families,
        };
        c.choose(&apps[0], listed).map(|f| (f.text, f.from))
    }

    fn some(text: &str, from: &str) -> Option<(String, String)> {
        Some((text.into(), from.into()))
    }

    #[test]
    fn the_group_goes_first_and_what_an_admin_wrote_before_the_rest() {
        let mut apps = [
            app(1, "windows", "VLC", None),
            app(2, "android", "VLC", Some("Player for phones")),
            app(3, "windows", "VLC media player", Some("Player")),
            app(4, "windows", "VLC", Some("Another group")),
        ];
        let keys = [
            ("known:vlc", false),
            ("known:vlc", false),
            ("known:vlc", false),
            ("name:vlc", false),
        ];
        assert_eq!(
            first(&apps, &keys, &[]),
            some("Player", "VLC media player · Windows")
        );
        apps[1].details_edited_at = Some(chrono::Utc::now());
        assert_eq!(
            first(&apps, &keys, &[]),
            some("Player for phones", "VLC · Android")
        );
    }

    #[test]
    fn then_the_same_known_app_on_a_feed() {
        let apps = [
            app(1, "windows", "VLC", None),
            app(2, "linux", "VLC", Some("Another group")),
        ];
        let keys = [("known:vlc", false), ("name:vlc", false)];
        let listed = [
            package("apt", "vlc", None, "Multimedia player"),
            package(
                "nuget_v2",
                "vlc",
                Some("VLC media player"),
                "  Free player  ",
            ),
        ];
        assert_eq!(
            first(&apps, &keys, &listed),
            some("Free player", "VLC media player · nuget_v2")
        );
        assert_eq!(
            first(&apps, &keys, &listed[..1]),
            some("Multimedia player", "vlc · apt")
        );
    }

    #[test]
    fn then_the_same_name_in_another_group_or_on_a_feed_of_the_platform() {
        let mut apps = [
            app(1, "windows", "Inkloom", None),
            app(2, "android", "Inkloom", Some("Draw")),
        ];
        let keys = [("name:inkloom", false), ("name:inkloom~2", false)];
        let listed = [
            package("apt", "inkloom", None, "Not for Windows"),
            package("oci", "inkloom", None, "An image"),
            package(
                "nuget_v2",
                "inkloom.install",
                Some("Inkloom (Install)"),
                "Drawing",
            ),
        ];
        assert_eq!(
            first(&apps, &keys, &listed),
            some("Draw", "Inkloom · Android")
        );
        apps[1].description = None;
        assert_eq!(
            first(&apps, &keys, &listed),
            some("Drawing", "Inkloom (Install) · nuget_v2")
        );
        assert_eq!(first(&apps, &keys, &listed[..2]), None);
    }

    #[test]
    fn an_app_set_apart_takes_nothing_by_name() {
        let apps = [
            app(1, "windows", "Inkloom", None),
            app(2, "android", "Inkloom", Some("Draw")),
        ];
        assert_eq!(
            first(&apps, &[("app:1", true), ("name:inkloom", false)], &[]),
            None
        );
        assert_eq!(
            first(&apps, &[("name:inkloom", false), ("app:2", true)], &[]),
            None
        );
        // In one group by an admin's choice they are the same app.
        assert_eq!(
            first(&apps, &[("app:2", true), ("app:2", false)], &[]),
            some("Draw", "Inkloom · Android")
        );
    }

    #[test]
    fn long_and_empty_ones() {
        let long = "x".repeat(900);
        let apps = [
            app(1, "windows", "A", None),
            app(2, "windows", "A", Some(&long)),
        ];
        let keys = [("name:a", false), ("name:a", false)];
        assert_eq!(first(&apps, &keys, &[]).unwrap().0.len(), MOST);
        assert_eq!(text_of("  \n "), None);
    }
}
