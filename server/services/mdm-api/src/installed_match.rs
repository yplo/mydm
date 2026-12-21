// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Which catalog app or feed package an app found on devices is
//! (docs/design/app-lifecycle-and-internal-app-store.md, "Installed apps linked to feed packages"),
//! so the console can offer to track it in one step. Reads only the catalog and the package lists
//! staging keeps: nothing is tracked here and no feed is asked.

use crate::{app_family, AppState};
use axum::{extract::State, Json};
use mdm_db::{app_discovery, app_updates, apps, feed_packages, inventory};
use mdm_feeds::{matching, version, FeedKind, FeedPackage};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;

/// Apps asked about in one request, and packages read for one of them.
const MAX_APPS: usize = 100;
const CANDIDATES: i64 = 500;
/// A package whose name differs is offered from this score on ([`matching::score`]); below it the
/// admin searches.
const MIN_SCORE: u32 = 75;

/// One app as devices report it.
#[derive(Debug, Deserialize)]
pub struct AppRef {
    platform: String,
    app_key: String,
}

/// Body of `POST /api/v1/installed-apps/matches`.
#[derive(Debug, Deserialize)]
pub struct Ask {
    apps: Vec<AppRef>,
}

/// The feed package an installed app most likely is.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PackageMatch {
    pub feed_id: Uuid,
    pub feed_name: String,
    pub package_id: String,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    /// 0 to 100: how well it fits; 100 for the same package name or a package MyDM knows.
    pub score: u32,
    /// The tracked app, when this package is tracked already.
    pub source_id: Option<Uuid>,
    /// The blocklist pattern that keeps it from being tracked.
    pub blocked: Option<String>,
}

/// A catalog app that is the same app.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CatalogMatch {
    pub app_id: Uuid,
    pub name: String,
}

/// What one installed app was matched to; both are `null` when nothing fits.
#[derive(Debug, Serialize)]
pub struct InstalledMatch {
    pub platform: String,
    pub app_key: String,
    pub package: Option<PackageMatch>,
    pub catalog: Option<CatalogMatch>,
}

/// Where an installed Linux app's package format comes from ("deb:vlc" -> apt feeds).
fn linux_package(app_key: &str) -> Option<(FeedKind, &str)> {
    let (kind, name) = app_key.split_once(':')?;
    let kind = match kind {
        "deb" => FeedKind::Apt,
        "rpm" => FeedKind::Rpm,
        "apk" => FeedKind::Alpine,
        _ => return None,
    };
    Some((kind, name))
}

/// The processor a name or package id says it is for ("7-Zip 24.09 (x64)", `Adobe.Acrobat.Reader.32-bit`),
/// or `None` when it names none.
fn arch_of(text: &str) -> Option<&'static str> {
    let t = text.to_ascii_lowercase();
    let words: Vec<&str> = t
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .filter(|w| !w.is_empty())
        .collect();
    let has = |w: &[&str]| words.iter().any(|x| w.contains(x));
    if has(&["arm64", "aarch64"]) {
        Some("arm64")
    } else if has(&["x64", "amd64", "x86_64", "64-bit", "64bit", "win64"]) {
        Some("x64")
    } else if has(&["x86", "32-bit", "32bit", "win32", "i686"]) {
        Some("x86")
    } else {
        None
    }
}

/// Both publishers are known and share no word: then two apps of the same plain name ("MyDM Agent"
/// by MyDM contributors, "Docker Agent" by Docker) are different apps.
fn other_publisher(app: Option<&str>, package: Option<&str>) -> bool {
    match (app, package) {
        (Some(a), Some(b)) => {
            let (a, b) = (matching::words(a), matching::words(b));
            !a.is_empty() && !b.is_empty() && a.is_disjoint(&b)
        }
        _ => false,
    }
}

/// How many leading parts two versions share ("3.12.8" and "3.12" -> 2).
fn shared_version(a: Option<&str>, b: Option<&str>) -> usize {
    let parts = |v: &str| -> Vec<String> {
        v.split(|c: char| !c.is_alphanumeric())
            .map(str::to_string)
            .collect()
    };
    match (a, b) {
        (Some(a), Some(b)) => parts(a)
            .iter()
            .zip(parts(b).iter())
            .take_while(|(x, y)| x == y)
            .count(),
        _ => 0,
    }
}

/// The word to look a Windows app up by: the longest of its name that isn't the publisher's.
fn search_word(name: &str, publisher: Option<&str>) -> String {
    let all = matching::words(name);
    let maker = publisher.map(matching::words).unwrap_or_default();
    let longest = |w: Vec<&String>| w.into_iter().max_by_key(|w| w.len()).cloned();
    longest(all.difference(&maker).collect())
        .or_else(|| longest(all.iter().collect()))
        .unwrap_or_default()
}

/// The best package among `found` for an installed app, with its score.
fn best<'a>(
    app: &inventory::InstalledIdentity,
    found: &'a [feed_packages::Candidate],
    tracked: &HashMap<(Uuid, String), Uuid>,
) -> Option<(&'a feed_packages::Candidate, u32)> {
    let windows = app.platform == "windows";
    let linux = linux_package(&app.app_key);
    let key = app_family::installed_key(&app.name, app.publisher.as_deref());
    let scored = found.iter().filter_map(|c| {
        let kind = FeedKind::parse(&c.feed_kind);
        let score = if windows {
            if kind.platform() != "windows" {
                return None;
            }
            if other_publisher(app.publisher.as_deref(), c.publisher.as_deref()) {
                return None;
            }
            if app_family::package_key(c) == key {
                100
            } else {
                matching::score(
                    &app.name,
                    app.publisher.as_deref(),
                    &FeedPackage {
                        id: c.package_id.clone(),
                        name: c.name.clone().unwrap_or_else(|| c.package_id.clone()),
                        latest_version: c.version.clone(),
                        publisher: c.publisher.clone(),
                        description: None,
                    },
                )
            }
        } else {
            // A Linux package is its name: anything else is another package.
            let (want, name) = linux?;
            if !app_family::same_place(want, kind) || c.package_id != name {
                return None;
            }
            100
        };
        (score >= MIN_SCORE).then_some((c, score))
    });
    let wanted_arch = arch_of(&app.name);
    scored.max_by(|(a, sa), (b, sb)| {
        let rank = |c: &feed_packages::Candidate, score: u32| {
            let id = c.package_id.to_ascii_lowercase();
            let arch = arch_of(&c.package_id).or_else(|| c.name.as_deref().and_then(arch_of));
            (
                tracked.contains_key(&(c.feed_id, id.clone())),
                // 64-bit Acrobat is not the 32-bit package; a package that names none fits any.
                !matches!((wanted_arch, arch), (Some(w), Some(h)) if w != h),
                // One family can hold several lines (Visual C++ 2013 and 2015+): the one whose
                // major version is the installed one's.
                shared_version(app.version.as_deref(), c.version.as_deref()) > 0,
                score,
                // Python 3.12 and not 3.9; the repository of the release the package came from.
                shared_version(app.version.as_deref(), c.version.as_deref()),
                !id.ends_with(".portable"),
                // winget installs what the maker publishes.
                c.feed_kind.starts_with("winget"),
                Reverse(id.len()),
            )
        };
        rank(a, *sa)
            .cmp(&rank(b, *sb))
            .then_with(|| match (a.version.as_deref(), b.version.as_deref()) {
                (Some(x), Some(y)) => version::compare(x, y),
                _ => std::cmp::Ordering::Equal,
            })
            .then_with(|| b.feed_name.cmp(&a.feed_name))
            .then_with(|| b.package_id.cmp(&a.package_id))
    })
}

/// `POST /api/v1/installed-apps/matches`: the catalog app and the feed package each of these
/// installed apps most likely is (at most 100 at once). Read-only, though a POST: the body names
/// the apps. Apps no device in the caller's groups reports are left out.
pub async fn matches(
    State(st): State<AppState>,
    Json(b): Json<Ask>,
) -> ApiResult<Json<Vec<InstalledMatch>>> {
    if b.apps.len() > MAX_APPS {
        return Err(ApiError::BadRequest(format!(
            "ask about at most {MAX_APPS} apps at once"
        )));
    }
    for a in &b.apps {
        check_len("platform", Some(&a.platform), 20)?;
        check_len("app_key", Some(&a.app_key), 500)?;
    }
    let asked: Vec<(String, String)> = b
        .apps
        .into_iter()
        .map(|a| (a.platform, a.app_key))
        .collect();
    let groups: Option<Vec<Uuid>> = crate::rbac::scope().map(|s| s.into_iter().collect());
    let installed =
        inventory::installed_identities(&st.pool, st.tenant_id, groups.as_deref(), &asked).await?;

    let sources = app_updates::sources(&st.pool, st.tenant_id).await?;
    let tracked: HashMap<(Uuid, String), Uuid> = sources
        .iter()
        .map(|s| ((s.feed_id, s.package_id.to_ascii_lowercase()), s.id))
        .collect();
    // Tracked packages count even where their feed has no list to search.
    let own: Vec<feed_packages::Candidate> = sources
        .iter()
        .map(|s| feed_packages::Candidate {
            feed_id: s.feed_id,
            feed_name: s.feed_name.clone(),
            feed_kind: s.feed_kind.clone(),
            package_id: s.package_id.clone(),
            name: Some(s.name.clone()),
            version: s.approved_version.clone(),
            publisher: None,
        })
        .collect();
    let catalog = apps::list_apps(&st.pool, st.tenant_id).await?;
    let families = app_family::of(
        &catalog,
        &app_updates::all_sources(&st.pool, st.tenant_id).await?,
    );
    let blocks = app_discovery::blocklist(&st.pool, st.tenant_id).await?;

    // Linux packages are looked up by name, all at once.
    let names: BTreeSet<String> = installed
        .iter()
        .filter(|a| a.platform == "linux")
        .filter_map(|a| linux_package(&a.app_key))
        .map(|(_, n)| n.to_ascii_lowercase())
        .collect();
    let mut linux = if names.is_empty() {
        vec![]
    } else {
        let names: Vec<String> = names.into_iter().collect();
        feed_packages::candidates(&st.pool, st.tenant_id, &names, "", 20_000).await?
    };
    linux.extend(own.iter().cloned());

    // Each Windows app is its own search: four at once, kept in the order of the apps. The searches
    // own what they look for, so no future borrows the request.
    let jobs: Vec<Option<(Vec<String>, String)>> = installed
        .iter()
        .map(|a| {
            (a.platform == "windows").then(|| {
                let key = app_family::installed_key(&a.name, a.publisher.as_deref());
                (
                    app_family::known_ids(&key),
                    search_word(&a.name, a.publisher.as_deref()),
                )
            })
        })
        .collect();
    let mut searches: Vec<Option<Vec<feed_packages::Candidate>>> = Vec::with_capacity(jobs.len());
    for chunk in jobs.chunks(4) {
        let found = futures_util::future::try_join_all(chunk.iter().cloned().map(|job| {
            let (pool, tenant) = (st.pool.clone(), st.tenant_id);
            async move {
                match job {
                    None => Ok(None),
                    Some((ids, word)) => {
                        feed_packages::candidates(&pool, tenant, &ids, &word, CANDIDATES)
                            .await
                            .map(Some)
                    }
                }
            }
        }))
        .await?;
        searches.extend(found);
    }

    let mut out = Vec::with_capacity(installed.len());
    for (a, searched) in installed.into_iter().zip(searches) {
        let key = app_family::installed_key(&a.name, a.publisher.as_deref());
        let package = match a.platform.as_str() {
            "windows" => {
                let mut found = searched.unwrap_or_default();
                found.extend(own.iter().cloned());
                best(&a, &found, &tracked).map(|(c, s)| (c.clone(), s))
            }
            "linux" => best(&a, &linux, &tracked).map(|(c, s)| (c.clone(), s)),
            _ => None,
        }
        .map(|(c, score)| PackageMatch {
            source_id: tracked
                .get(&(c.feed_id, c.package_id.to_ascii_lowercase()))
                .copied(),
            blocked: app_discovery::blocked_by(&blocks, c.feed_id, &c.package_id)
                .map(|b| b.pattern.clone()),
            name: c.name.unwrap_or_else(|| c.package_id.clone()),
            feed_id: c.feed_id,
            feed_name: c.feed_name,
            package_id: c.package_id,
            version: c.version,
            publisher: c.publisher,
            score,
        });
        let pkg = linux_package(&a.app_key).map(|(_, n)| n);
        let catalog = catalog
            .iter()
            .filter(|c| c.platform == a.platform)
            .find(|c| {
                c.identifier == a.app_key
                    || Some(c.identifier.as_str()) == pkg
                    || c.name.eq_ignore_ascii_case(&a.name)
                    || (a.platform == "windows"
                        && families.get(&c.id).is_some_and(|f| f.key == key))
            })
            .map(|c| CatalogMatch {
                app_id: c.id,
                name: c.name.clone(),
            });
        out.push(InstalledMatch {
            platform: a.platform,
            app_key: a.app_key,
            package,
            catalog,
        });
    }
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(platform: &str, key: &str, name: &str, version: &str) -> inventory::InstalledIdentity {
        inventory::InstalledIdentity {
            platform: platform.into(),
            app_key: key.into(),
            name: name.into(),
            publisher: None,
            version: Some(version.into()),
        }
    }

    fn pkg(kind: &str, id: &str, name: &str, version: &str) -> feed_packages::Candidate {
        feed_packages::Candidate {
            feed_id: Uuid::now_v7(),
            feed_name: kind.into(),
            feed_kind: kind.into(),
            package_id: id.into(),
            name: Some(name.into()),
            version: Some(version.into()),
            publisher: None,
        }
    }

    #[test]
    fn windows_apps_find_their_package_whatever_the_version_in_the_name() {
        let found = vec![
            pkg("nuget_v2", "7zip.portable", "7-Zip (Portable)", "24.9.0"),
            pkg("nuget_v2", "peazip", "PeaZip", "10.0"),
            pkg("winget_github", "7zip.7zip", "7-Zip", "24.09"),
            pkg("apt", "7zip", "7zip", "24.09"),
        ];
        let a = app("windows", "win:7-Zip", "7-Zip 24.09 (x64)", "24.09");
        let (c, score) = best(&a, &found, &HashMap::new()).unwrap();
        assert_eq!((c.package_id.as_str(), score), ("7zip.7zip", 100));
        // The one already tracked goes first.
        let own = HashMap::from([(
            (found[0].feed_id, "7zip.portable".to_string()),
            Uuid::now_v7(),
        )]);
        assert_eq!(
            best(&a, &found, &own).unwrap().0.package_id,
            "7zip.portable"
        );
        let a = app("windows", "win:x", "Contoso Payroll 4", "4.0");
        assert!(best(&a, &found, &HashMap::new()).is_none());
    }

    #[test]
    fn several_lines_of_an_app_follow_the_installed_version() {
        let found = vec![
            pkg("winget_github", "Python.Python.3.9", "Python 3.9", "3.9.13"),
            pkg(
                "winget_github",
                "Python.Python.3.12",
                "Python 3.12",
                "3.12.10",
            ),
        ];
        let a = app("windows", "win:py", "Python 3.12.8 (64-bit)", "3.12.8150.0");
        let (c, _) = best(&a, &found, &HashMap::new()).unwrap();
        assert_eq!(c.package_id, "Python.Python.3.12");
    }

    #[test]
    fn linux_packages_match_by_name_in_their_own_format() {
        let found = vec![
            pkg("apt", "vlc", "vlc", "3.0.21-1"),
            pkg("apt", "vlc", "vlc", "3.0.20-3build6"),
            pkg("rpm", "vlc", "vlc", "3.0.20-3build6"),
            pkg("apt", "vlc-data", "vlc-data", "3.0.20-3build6"),
        ];
        let a = app("linux", "deb:vlc", "vlc", "3.0.20-3build6");
        let (c, _) = best(&a, &found, &HashMap::new()).unwrap();
        assert_eq!(
            (c.feed_kind.as_str(), c.version.as_deref()),
            ("apt", Some("3.0.20-3build6"))
        );
        assert!(best(
            &app("linux", "ipk:vlc", "vlc", "3"),
            &found,
            &HashMap::new()
        )
        .is_none());
    }

    #[test]
    fn the_publisher_is_not_what_to_search_for() {
        assert_eq!(
            search_word("Microsoft OneDrive", Some("Microsoft Corporation")),
            "onedrive"
        );
        assert_eq!(
            search_word("Git", Some("The Git Development Community")),
            "git"
        );
    }

    #[test]
    fn another_publisher_is_another_app() {
        let mut agent = pkg("winget_github", "Docker.Agent", "Agent", "1.0");
        agent.publisher = Some("Docker Inc.".into());
        let mut a = app("windows", "win:MyDM Agent", "MyDM Agent", "26.12.19");
        a.publisher = Some("MyDM contributors".into());
        assert!(best(&a, &[agent.clone()], &HashMap::new()).is_none());
        // The same publisher's package of that name is the app.
        let mut ours = pkg("winget_github", "MyDM.Agent", "MyDM Agent", "26.12.19");
        ours.publisher = Some("MyDM contributors".into());
        let found = [agent, ours];
        let (c, score) = best(&a, &found, &HashMap::new()).unwrap();
        assert_eq!((c.package_id.as_str(), score), ("MyDM.Agent", 100));
    }

    #[test]
    fn the_processor_in_the_name_picks_the_package() {
        let found = vec![
            pkg(
                "winget_github",
                "Adobe.Acrobat.Reader.32-bit",
                "Adobe Acrobat Reader DC",
                "25.1",
            ),
            pkg(
                "winget_github",
                "Adobe.Acrobat.Reader.64-bit",
                "Adobe Acrobat Reader DC (64-bit)",
                "25.1",
            ),
        ];
        let a = app(
            "windows",
            "win:Adobe Acrobat Reader (64-bit)",
            "Adobe Acrobat Reader (64-bit)",
            "25.1",
        );
        let (c, _) = best(&a, &found, &HashMap::new()).unwrap();
        assert_eq!(c.package_id, "Adobe.Acrobat.Reader.64-bit");
        assert_eq!(
            arch_of("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.42"),
            Some("x64")
        );
        assert_eq!(arch_of("Microsoft.VCRedist.2015+.arm64"), Some("arm64"));
        assert_eq!(arch_of("7zip.7zip"), None);
    }

    #[test]
    fn the_installed_major_version_picks_the_line() {
        let a = app("windows", "win:Foo Bar", "Foo Bar", "2.1.7");
        let found = vec![
            pkg("winget_github", "Foo.Bar.1", "Foo Bar", "1.9.0"),
            pkg("winget_github", "Foo.Bar.2", "Foo Bar", "2.3.0"),
            pkg("winget_github", "Foo.Bar.3", "Foo Bar", "3.0.0"),
        ];
        let (c, _) = best(&a, &found, &HashMap::new()).unwrap();
        assert_eq!(c.package_id, "Foo.Bar.2");
    }
}
