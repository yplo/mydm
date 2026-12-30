// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Portable packages of the Windows feeds, and the installer version of the same app
//! (docs/design/app-lifecycle-and-internal-app-store.md, "Portable versions"): the list of packages
//! leaves a portable package out where the feeds surely have an installer of that app. Feeds don't
//! say what a package holds, so only names and proof count, and in doubt both are shown:
//! - portable: the ID ends in `.portable`, or the name says so;
//! - an installer: Chocolatey's `<name>.install`, or a winget package whose installers leave an
//!   entry in Windows' list of installed programs;
//! - the same app: the same ID without those endings in one feed, or the same group
//!   (`app_family`) with the same maker or both packages known. Chocolatey's names are free text (its
//!   `pulumictl` was called "Pulumi (Portable)" too), so there the ID must name the app as well.
//!
//! A package that is or was tracked is never left out.

use crate::{app_family, AppState};
use mdm_db::{app_discovery, app_updates, feed_packages};
use mdm_feeds::{matching, FeedKind};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// A feed and a package ID in lower case.
type At = (Uuid, String);

fn at(feed: Uuid, id: &str) -> At {
    (feed, id.to_ascii_lowercase())
}

fn is_windows(kind: FeedKind) -> bool {
    kind.platform() == "windows"
}

/// The ID without what marks a portable package.
fn stem(id: &str) -> Option<&str> {
    let cut = id.len().checked_sub(".portable".len())?;
    let (base, end) = (id.get(..cut)?, id.get(cut..)?);
    (!base.is_empty()
        && (end.eq_ignore_ascii_case(".portable") || end.eq_ignore_ascii_case("-portable")))
    .then_some(base)
}

/// Whether a feed's package says it is a portable version, by its ID or its name ("7-Zip
/// (Portable)", "Rufus Portable"). Many portable packages don't say so.
pub fn is_portable(kind: FeedKind, id: &str, name: Option<&str>) -> bool {
    let named = |n: &str| {
        let n = n.trim().to_lowercase();
        n.contains("(portable") || n.ends_with(" portable")
    };
    is_windows(kind) && (stem(id).is_some() || name.is_some_and(named))
}

/// The installer version of an app, to take instead of a portable one.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Installer {
    pub feed_id: Uuid,
    pub feed_name: String,
    pub package_id: String,
    pub name: String,
}

/// A portable package whose app surely has an installer version.
#[derive(Debug, Clone, PartialEq)]
pub struct Pair {
    pub feed_id: Uuid,
    /// As the feed writes it.
    pub package_id: String,
    pub category: String,
    pub installers: Vec<Installer>,
}

type Pairs = HashMap<At, Pair>;

/// Whether a package surely is an installer.
fn is_installer(p: &feed_packages::WindowsPackage) -> bool {
    let kind = FeedKind::parse(&p.feed_kind);
    !is_portable(kind, &p.package_id, p.name.as_deref())
        && if kind.is_nuget() {
            p.package_id.to_ascii_lowercase().ends_with(".install")
        } else {
            p.product
        }
}

/// Letters and digits only, in lower case.
fn squeezed(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Whether a portable package's ID names the app of this installer: `gpu-z` and `TechPowerUp.GPU-Z`.
fn id_fits(id: &str, installer: &feed_packages::WindowsPackage) -> bool {
    let id = squeezed(stem(id).unwrap_or(id));
    let lower = installer.package_id.to_ascii_lowercase();
    let whole = lower.strip_suffix(".install").unwrap_or(&lower);
    let product = whole.split_once('.').map_or(whole, |(_, p)| p);
    squeezed(whole) == id
        || squeezed(product) == id
        || installer.name.as_deref().is_some_and(|n| squeezed(n) == id)
}

fn pairs(all: &[feed_packages::WindowsPackage]) -> Pairs {
    let installers: Vec<&feed_packages::WindowsPackage> =
        all.iter().filter(|p| is_installer(p)).collect();
    let by_id: HashMap<At, &feed_packages::WindowsPackage> = installers
        .iter()
        .map(|p| (at(p.feed_id, &p.package_id), *p))
        .collect();
    let group = |p: &feed_packages::WindowsPackage| {
        app_family::group_of(
            FeedKind::parse(&p.feed_kind),
            &p.package_id,
            p.name.as_deref(),
            p.publisher.as_deref(),
        )
    };
    let mut by_group: HashMap<String, Vec<(&feed_packages::WindowsPackage, bool)>> = HashMap::new();
    for p in &installers {
        let (key, known) = group(p);
        by_group.entry(key).or_default().push((p, known));
    }
    let makers = |p: &feed_packages::WindowsPackage| -> Vec<String> {
        p.makers
            .iter()
            .cloned()
            .chain(p.publisher.clone())
            .collect()
    };
    let mut out = Pairs::new();
    for p in all {
        let kind = FeedKind::parse(&p.feed_kind);
        if !is_portable(kind, &p.package_id, p.name.as_deref()) {
            continue;
        }
        let mut found: Vec<&feed_packages::WindowsPackage> = vec![];
        if let Some(s) = stem(&p.package_id) {
            let id = if kind.is_nuget() {
                format!("{s}.install")
            } else {
                s.to_string()
            };
            found.extend(by_id.get(&at(p.feed_id, &id)));
        }
        let (key, known) = group(p);
        for (q, q_known) in by_group.get(&key).into_iter().flatten() {
            let same = ((known && *q_known)
                || matching::same_maker(&makers(p), &makers(q)) == Some(true))
                && (!kind.is_nuget() || id_fits(&p.package_id, q));
            if same && !found.iter().any(|f| std::ptr::eq(*f, *q)) {
                found.push(q);
            }
        }
        if found.is_empty() {
            continue;
        }
        let pair = Pair {
            feed_id: p.feed_id,
            package_id: p.package_id.clone(),
            category: p.category.clone(),
            installers: found
                .into_iter()
                .map(|q| Installer {
                    feed_id: q.feed_id,
                    feed_name: q.feed_name.clone(),
                    package_id: q.package_id.clone(),
                    name: q.name.clone().unwrap_or_else(|| q.package_id.clone()),
                })
                .collect(),
        };
        out.insert(at(p.feed_id, &p.package_id), pair);
    }
    out
}

/// The pairs of the stored lists. Finding them reads every Windows package, so they are kept while
/// the lists and feeds stay as they are, 5 minutes at most.
#[derive(Clone, Default)]
pub(crate) struct Cache(Arc<Mutex<HashMap<Uuid, Kept>>>);

/// What the lists and feeds looked like, when, and their pairs.
type Kept = (String, Instant, Arc<Pairs>);

const KEPT: Duration = Duration::from_secs(300);

async fn stored(st: &AppState) -> sqlx::Result<Arc<Pairs>> {
    let mut stamp: Vec<String> = app_updates::feeds(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|f| is_windows(FeedKind::parse(&f.kind)))
        .map(|f| format!("{} {} {}", f.id, f.enabled, f.name))
        .collect();
    stamp.extend(
        feed_packages::states(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .map(|s| {
                format!(
                    "{} {} {:?} {:?}",
                    s.feed_id, s.packages, s.release_sha256, s.refreshed_at
                )
            }),
    );
    stamp.sort();
    let stamp = stamp.join("\n");
    if let Ok(k) = st.portable.0.lock() {
        if let Some((s, when, p)) = k.get(&st.tenant_id) {
            if *s == stamp && when.elapsed() < KEPT {
                return Ok(p.clone());
            }
        }
    }
    let found = Arc::new(pairs(
        &feed_packages::windows_packages(&st.pool, st.tenant_id).await?,
    ));
    if let Ok(mut k) = st.portable.0.lock() {
        k.insert(st.tenant_id, (stamp, Instant::now(), found.clone()));
    }
    Ok(found)
}

/// The portable packages to leave out now, each with the installer version to take instead.
pub struct Hidden(HashMap<At, (Pair, Installer)>);

impl Hidden {
    /// Of all feeds' stored lists. `sources` holds untracked apps too: whatever is or was tracked
    /// stays in sight, and an installer version the blocklist covers is none.
    pub async fn load(
        st: &AppState,
        sources: &[app_updates::Source],
        blocks: &[app_discovery::Block],
    ) -> sqlx::Result<Hidden> {
        Ok(Self::of(&*stored(st).await?, sources, blocks))
    }

    /// Of the packages a search found on feeds whose list isn't stored.
    pub fn among(
        found: &[feed_packages::WindowsPackage],
        sources: &[app_updates::Source],
        blocks: &[app_discovery::Block],
    ) -> Hidden {
        Self::of(&pairs(found), sources, blocks)
    }

    fn of(
        pairs: &Pairs,
        sources: &[app_updates::Source],
        blocks: &[app_discovery::Block],
    ) -> Hidden {
        let used: HashSet<At> = sources
            .iter()
            .map(|s| at(s.feed_id, &s.package_id))
            .collect();
        Hidden(
            pairs
                .iter()
                .filter(|(k, _)| !used.contains(*k))
                .filter_map(|(k, p)| {
                    let i = p.installers.iter().find(|i| {
                        app_discovery::blocked_by(blocks, i.feed_id, &i.package_id).is_none()
                    })?;
                    Some((k.clone(), (p.clone(), i.clone())))
                })
                .collect(),
        )
    }

    /// The installer version to take instead of this package.
    pub fn installer(&self, feed: Uuid, id: &str) -> Option<&Installer> {
        self.0.get(&at(feed, id)).map(|(_, i)| i)
    }

    /// The packages themselves, of one feed or of all.
    pub fn packages(&self, feed: Option<Uuid>) -> Vec<&Pair> {
        self.0
            .values()
            .map(|(p, _)| p)
            .filter(|p| feed.is_none_or(|f| f == p.feed_id))
            .collect()
    }
}

/// Whether a search asks for portable packages by name: nothing is left out then, so the exact ID
/// or name of one always finds it.
pub fn asked_for(query: &str) -> bool {
    query.to_lowercase().contains("portable")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(
        feed: u128,
        kind: &str,
        id: &str,
        name: &str,
        maker: &str,
        product: bool,
    ) -> feed_packages::WindowsPackage {
        feed_packages::WindowsPackage {
            feed_id: Uuid::from_u128(feed),
            feed_name: format!("feed {feed}"),
            feed_kind: kind.into(),
            package_id: id.into(),
            name: Some(name.into()),
            publisher: Some(maker.into()),
            category: String::new(),
            product,
            makers: vec![],
        }
    }

    fn found(all: &[feed_packages::WindowsPackage]) -> Vec<(String, Vec<String>)> {
        let mut v: Vec<_> = pairs(all)
            .into_values()
            .map(|p| {
                (
                    p.package_id,
                    p.installers.into_iter().map(|i| i.package_id).collect(),
                )
            })
            .collect();
        v.sort();
        v
    }

    #[test]
    fn what_says_it_is_portable() {
        let (w, c) = (FeedKind::WingetGithub, FeedKind::NugetV2);
        assert!(is_portable(c, "7zip.portable", None));
        assert!(is_portable(w, "Contoso.Notes.Portable", Some("Notes")));
        assert!(is_portable(c, "cdi", Some("CrystalDiskInfo (Portable)")));
        assert!(is_portable(w, "A.B", Some("Notes Portable")));
        assert!(!is_portable(
            w,
            "PortableApps.Platform",
            Some("Portable Apps Platform")
        ));
        assert!(!is_portable(c, ".portable", None));
        assert!(!is_portable(
            FeedKind::Apt,
            "x-portable",
            Some("X (Portable)")
        ));
        // Not a character boundary: no panic.
        assert!(!is_portable(w, "éééééé", None));
    }

    #[test]
    fn a_pair_needs_proof_of_the_installer() {
        let choco = |id: &str| pkg(1, "nuget_v2", id, "Notes", "Contoso", false);
        assert_eq!(
            found(&[
                choco("notes"),
                choco("notes.install"),
                choco("Notes.Portable")
            ]),
            [(
                "Notes.Portable".to_string(),
                vec!["notes.install".to_string()]
            )]
        );
        // `notes` may be nothing but a pointer to the portable package.
        assert!(found(&[choco("notes"), choco("notes.portable")]).is_empty());
        // winget: only a package whose installers register with Windows is surely one.
        let winget =
            |id: &str, product| pkg(2, "winget_github", id, "Notes", "Contoso Ltd.", product);
        assert_eq!(
            found(&[
                winget("Contoso.Notes", true),
                winget("Contoso.Notes.Portable", false)
            ])
            .len(),
            1
        );
        assert!(found(&[
            winget("Contoso.Notes", false),
            winget("Contoso.Notes.Portable", false)
        ])
        .is_empty());
    }

    #[test]
    fn another_feed_counts_only_for_the_same_maker() {
        let portable = pkg(
            1,
            "nuget_v2",
            "inkpad.portable",
            "Inkpad (Portable)",
            "Contoso",
            false,
        );
        let same = pkg(
            2,
            "winget_github",
            "Contoso.Inkpad",
            "Inkpad",
            "Contoso Ltd.",
            true,
        );
        let other = pkg(2, "winget_github", "Acme.Inkpad", "Inkpad", "Acme", true);
        assert_eq!(found(&[portable.clone(), same]).len(), 1);
        assert!(found(&[portable, other]).is_empty());
    }

    #[test]
    fn a_chocolatey_name_alone_is_not_enough() {
        let app = pkg(
            2,
            "winget_github",
            "Pulumi.Pulumi",
            "Pulumi",
            "Pulumi",
            true,
        );
        let choco = |id: &str| pkg(1, "nuget_v2", id, "Pulumi (Portable)", "Pulumi", false);
        let all = [app, choco("pulumi"), choco("pulumictl")];
        assert_eq!(
            found(&all),
            [("pulumi".to_string(), vec!["Pulumi.Pulumi".to_string()])]
        );
    }

    #[test]
    fn only_a_portable_version_is_no_pair() {
        assert!(found(&[pkg(
            1,
            "nuget_v2",
            "solo.portable",
            "Solo",
            "Contoso",
            false
        )])
        .is_empty());
    }

    #[test]
    fn a_blocked_installer_hides_nothing() {
        let all = [
            pkg(1, "nuget_v2", "notes.install", "Notes", "Contoso", false),
            pkg(1, "nuget_v2", "notes.portable", "Notes", "Contoso", false),
        ];
        let feed = Uuid::from_u128(1);
        let h = Hidden::among(&all, &[], &[]);
        assert_eq!(
            h.installer(feed, "NOTES.portable").unwrap().package_id,
            "notes.install"
        );
        assert_eq!(h.packages(Some(feed)).len(), 1);
        assert!(h.packages(Some(Uuid::from_u128(9))).is_empty());
        let block = app_discovery::Block {
            id: Uuid::nil(),
            feed_id: None,
            pattern: "*.install".into(),
            reason: None,
            created_by: "t".into(),
            created_at: chrono::Utc::now(),
        };
        assert!(Hidden::among(&all, &[], &[block]).packages(None).is_empty());
    }

    #[test]
    fn a_search_for_portable_hides_nothing() {
        assert!(asked_for("7-Zip (Portable)") && asked_for("7zip.portable"));
        assert!(!asked_for("7-zip"));
    }
}
