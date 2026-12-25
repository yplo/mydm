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
use std::collections::{BTreeSet, HashMap, HashSet};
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
    /// How sure it is the app: `sure` (its installer leaves the installed app's key, MyDM knows
    /// the package, or name and maker are the same), `likely` (name and version are the same, the
    /// maker isn't: an admin should look) or `name` (only the name fits).
    pub certainty: Certainty,
    /// The tracked app, when this package is tracked already.
    pub source_id: Option<Uuid>,
    /// The blocklist pattern that keeps it from being tracked.
    pub blocked: Option<String>,
}

/// How sure a match is, least first.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Certainty {
    Name,
    Likely,
    Sure,
}

/// What the feeds' lists say about the packages one app is compared with.
#[derive(Default)]
struct Facts {
    listed: HashMap<(Uuid, String), feed_packages::Listed>,
    /// The packages whose installers leave the app's own key.
    products: HashSet<(Uuid, String)>,
    /// Each feed's place among its platform's feeds.
    order: crate::feed_order::Order,
}

/// The key an installer left in Windows' list of installed programs, as the winget index has it.
fn product_key(app_key: &str) -> Option<String> {
    let k = app_key.strip_prefix("win:")?.trim().to_lowercase();
    (!k.is_empty()).then_some(k)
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

/// The best package among `found` for an installed app, with its score and how sure it is.
fn best<'a>(
    app: &inventory::InstalledIdentity,
    found: &'a [feed_packages::Candidate],
    tracked: &HashMap<(Uuid, String), Uuid>,
    facts: &Facts,
) -> Option<(&'a feed_packages::Candidate, u32, Certainty)> {
    let windows = app.platform == "windows";
    let linux = linux_package(&app.app_key);
    let key = app_family::installed_key(&app.name, app.publisher.as_deref());
    let maker: Vec<&str> = app.publisher.as_deref().into_iter().collect();
    let score_of = |c: &feed_packages::Candidate| {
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
    };
    let at = |c: &feed_packages::Candidate| (c.feed_id, c.package_id.clone());
    let same_maker = |c: &feed_packages::Candidate| {
        let listed = facts.listed.get(&at(c)).map(|l| l.makers.as_slice());
        let makers: Vec<&str> = listed
            .unwrap_or_default()
            .iter()
            .map(String::as_str)
            .chain(c.publisher.as_deref())
            .collect();
        matching::same_maker(&maker, &makers)
    };
    let on_windows =
        |c: &feed_packages::Candidate| FeedKind::parse(&c.feed_kind).platform() == "windows";
    let same_name = |c: &feed_packages::Candidate| app_family::package_key(c) == key;
    // By its id: a package that only has a known app's name can be someone else's.
    let known_as = |c: &feed_packages::Candidate| {
        app_family::known_key(FeedKind::parse(&c.feed_kind), &c.package_id)
    };
    // A product code is one installer's alone; other keys are names ("7-zip"), so the app's name
    // or maker has to agree.
    let by_product = |c: &feed_packages::Candidate| {
        facts.products.contains(&at(c))
            && (app.app_key.starts_with("win:{")
                || same_name(c)
                || same_maker(c) == Some(true)
                || score_of(c) >= MIN_SCORE)
    };
    let sure = |c: &feed_packages::Candidate| {
        by_product(c)
            || known_as(c).is_some_and(|k| key.strip_prefix("known:") == Some(k.as_str()))
            || (same_name(c) && same_maker(c) == Some(true))
    };
    // The versions the package that surely is the app has: another feed's package of the same name
    // in the same version probably is too, whoever it names as the maker.
    let versions: Vec<&str> = if windows {
        let own = app.version.as_deref();
        let twins = found.iter().filter(|c| on_windows(c) && sure(c));
        twins
            .filter_map(|c| c.version.as_deref())
            .chain(own)
            .collect()
    } else {
        vec![]
    };
    let scored = found.iter().filter_map(|c| {
        let (score, certainty) = if windows {
            if !on_windows(c) {
                return None;
            }
            if sure(c) {
                (100, Certainty::Sure)
            } else if same_maker(c) == Some(false) {
                let same = |v: &&str| app_family::same_version(Some(v), c.version.as_deref());
                if !same_name(c) || !versions.iter().any(same) {
                    // Two apps of one plain name ("MyDM Agent" by MyDM contributors, "Docker
                    // Agent" by Docker).
                    return None;
                }
                (90, Certainty::Likely)
            } else if same_name(c) {
                (100, Certainty::Name)
            } else {
                (score_of(c), Certainty::Name)
            }
        } else {
            // A Linux package is its name: anything else is another package.
            let (want, name) = linux?;
            if !app_family::same_place(want, FeedKind::parse(&c.feed_kind)) || c.package_id != name
            {
                return None;
            }
            (100, Certainty::Sure)
        };
        (score >= MIN_SCORE).then_some((c, score, certainty))
    });
    let wanted_arch = arch_of(&app.name);
    // Linux feeds have no place: all are equal.
    let place = |c: &feed_packages::Candidate| Reverse(facts.order.get(&c.feed_id).copied());
    scored.max_by(|(a, sa, ca), (b, sb, cb)| {
        let rank = |c: &feed_packages::Candidate, score: u32, certainty: Certainty| {
            let id = c.package_id.to_ascii_lowercase();
            let portable = id.ends_with(".portable");
            let arch = arch_of(&c.package_id).or_else(|| c.name.as_deref().and_then(arch_of));
            (
                tracked.contains_key(&(c.feed_id, id.clone())),
                certainty,
                by_product(c),
                // 64-bit Acrobat is not the 32-bit package; a package that names none fits any.
                !matches!((wanted_arch, arch), (Some(w), Some(h)) if w != h),
                // One family can hold several lines (Visual C++ 2013 and 2015+): the one whose
                // major version is the installed one's.
                shared_version(app.version.as_deref(), c.version.as_deref()) > 0,
                // Surely the app in several feeds: the order of feeds decides, but a portable
                // package never goes before one with an installer.
                (certainty == Certainty::Sure).then(|| (!portable, place(c))),
                score,
                // Python 3.12 and not 3.9; the repository of the release the package came from.
                shared_version(app.version.as_deref(), c.version.as_deref()),
                !portable,
                place(c),
                Reverse(id.len()),
            )
        };
        rank(a, *sa, *ca)
            .cmp(&rank(b, *sb, *cb))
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
    let all = app_updates::all_sources(&st.pool, st.tenant_id).await?;
    let app_facts = app_family::facts(&st.pool, st.tenant_id, &catalog, &all).await?;
    let families = app_family::of(&catalog, &all, &app_facts);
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

    // The packages whose installers leave the key an app has, whatever they are called.
    let keys: BTreeSet<String> = installed
        .iter()
        .filter(|a| a.platform == "windows")
        .filter_map(|a| product_key(&a.app_key))
        .collect();
    let mut products: HashMap<String, Vec<feed_packages::Candidate>> = HashMap::new();
    if !keys.is_empty() {
        let keys: Vec<String> = keys.into_iter().collect();
        for (key, c) in feed_packages::by_product(&st.pool, st.tenant_id, &keys).await? {
            products.entry(key).or_default().push(c);
        }
    }
    let looked: BTreeSet<(Uuid, String)> = searches
        .iter()
        .flatten()
        .flatten()
        .chain(products.values().flatten())
        .chain(&own)
        .filter(|c| FeedKind::parse(&c.feed_kind).platform() == "windows")
        .map(|c| (c.feed_id, c.package_id.clone()))
        .collect();
    let mut facts = Facts {
        listed: if looked.is_empty() {
            HashMap::new()
        } else {
            let looked: Vec<(Uuid, String)> = looked.into_iter().collect();
            feed_packages::listed(&st.pool, st.tenant_id, &looked).await?
        },
        products: HashSet::new(),
        order: crate::feed_order::order_of(&app_updates::feeds(&st.pool, st.tenant_id).await?),
    };

    let mut out = Vec::with_capacity(installed.len());
    for (a, searched) in installed.into_iter().zip(searches) {
        let key = app_family::installed_key(&a.name, a.publisher.as_deref());
        let package = match a.platform.as_str() {
            "windows" => {
                let mut found = searched.unwrap_or_default();
                let key = product_key(&a.app_key);
                let left = key.and_then(|k| products.get(&k)).cloned();
                let left = left.unwrap_or_default();
                facts.products = left
                    .iter()
                    .map(|c| (c.feed_id, c.package_id.clone()))
                    .collect();
                found.extend(left);
                found.extend(own.iter().cloned());
                best(&a, &found, &tracked, &facts).map(|(c, s, sure)| (c.clone(), s, sure))
            }
            "linux" => best(&a, &linux, &tracked, &facts).map(|(c, s, sure)| (c.clone(), s, sure)),
            _ => None,
        }
        .map(|(c, score, certainty)| PackageMatch {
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
            certainty,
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
                        && families
                            .get(&c.id)
                            .is_some_and(|f| app_family::plain_key(&f.key) == key)
                        && {
                            let listed = app_facts.get(&c.id).map(|l| l.makers.as_slice());
                            let makers: Vec<&str> = listed
                                .unwrap_or_default()
                                .iter()
                                .chain(&c.publisher)
                                .map(String::as_str)
                                .collect();
                            let maker: Vec<&str> = a.publisher.as_deref().into_iter().collect();
                            matching::same_maker(&maker, &makers) != Some(false)
                        })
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
        let (c, score, _) = best(&a, &found, &HashMap::new(), &Facts::default()).unwrap();
        assert_eq!((c.package_id.as_str(), score), ("7zip.7zip", 100));
        // The one already tracked goes first.
        let own = HashMap::from([(
            (found[0].feed_id, "7zip.portable".to_string()),
            Uuid::now_v7(),
        )]);
        assert_eq!(
            best(&a, &found, &own, &Facts::default())
                .unwrap()
                .0
                .package_id,
            "7zip.portable"
        );
        let a = app("windows", "win:x", "Contoso Payroll 4", "4.0");
        assert!(best(&a, &found, &HashMap::new(), &Facts::default()).is_none());
    }

    #[test]
    fn the_order_of_feeds_decides_between_packages_that_surely_are_the_app() {
        let mut winget = pkg("winget_github", "Contoso.Notes", "Notes", "2.0");
        let mut choco = pkg("nuget_v2", "notes", "Notes", "2.1");
        let mut portable = pkg("winget_github", "Contoso.Notes.Portable", "Notes", "2.1");
        portable.feed_id = winget.feed_id;
        for c in [&mut winget, &mut choco, &mut portable] {
            c.publisher = Some("Contoso".into());
        }
        let mut a = app("windows", "win:Notes", "Notes", "2.1");
        a.publisher = Some("Contoso".into());
        let found = [choco.clone(), winget.clone(), portable.clone()];
        let facts = |first: Uuid, second: Uuid| Facts {
            order: HashMap::from([(first, 1), (second, 2)]),
            ..Default::default()
        };
        let pick = |found: &[feed_packages::Candidate], own: &HashMap<_, _>, f: &Facts| {
            let (c, _, sure) = best(&a, found, own, f).unwrap();
            assert_eq!(sure, Certainty::Sure);
            c.package_id.clone()
        };
        let none = HashMap::new();
        let winget_first = facts(winget.feed_id, choco.feed_id);
        // Also where the other feed's version is closer to the installed one.
        assert_eq!(pick(&found, &none, &winget_first), "Contoso.Notes");
        let choco_first = facts(choco.feed_id, winget.feed_id);
        assert_eq!(pick(&found, &none, &choco_first), "notes");
        // A portable package never goes before one with an installer.
        let two = [choco.clone(), portable];
        assert_eq!(pick(&two, &none, &winget_first), "notes");
        // An app that is tracked stays with its feed.
        let own = HashMap::from([((choco.feed_id, "notes".to_string()), Uuid::now_v7())]);
        assert_eq!(pick(&found, &own, &winget_first), "notes");
        // A package that only may be the app never goes first.
        winget.publisher = Some("Somebody Else".into());
        winget.version = Some("2.1".into());
        assert_eq!(pick(&[winget, choco], &none, &winget_first), "notes");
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
        let (c, ..) = best(&a, &found, &HashMap::new(), &Facts::default()).unwrap();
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
        let (c, ..) = best(&a, &found, &HashMap::new(), &Facts::default()).unwrap();
        assert_eq!(
            (c.feed_kind.as_str(), c.version.as_deref()),
            ("apt", Some("3.0.20-3build6"))
        );
        assert!(best(
            &app("linux", "ipk:vlc", "vlc", "3"),
            &found,
            &HashMap::new(),
            &Facts::default()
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
        assert!(best(&a, &[agent.clone()], &HashMap::new(), &Facts::default()).is_none());
        // The same publisher's package of that name is the app.
        let mut ours = pkg("winget_github", "MyDM.Agent", "MyDM Agent", "26.12.19");
        ours.publisher = Some("MyDM contributors".into());
        let found = [agent, ours];
        let (c, score, _) = best(&a, &found, &HashMap::new(), &Facts::default()).unwrap();
        assert_eq!((c.package_id.as_str(), score), ("MyDM.Agent", 100));
    }

    #[test]
    fn a_product_code_finds_the_app_under_another_makers_name() {
        // As WordCraft in the feeds, for an app MyDM doesn't know: winget files it under the brand, its
        // installer writes the company, and
        // Chocolatey names whoever publishes it on GitHub.
        let mut winget = pkg("winget_github", "Paperworks.Inkloom", "Inkloom", "0.21.0");
        winget.publisher = Some("Paperworks".into());
        let mut choco = pkg("nuget_v2", "inkloom", "Inkloom", "0.21.0");
        choco.publisher = Some("storytold".into());
        let at = |c: &feed_packages::Candidate| (c.feed_id, c.package_id.clone());
        let mut a = app(
            "windows",
            "win:{CEC6DE46-720E-4BDF-88EB-531BC85B5279}",
            "Inkloom",
            "0.19.1",
        );
        a.publisher = Some("Learning Machines LLC".into());
        let found = [choco.clone(), winget.clone()];
        let none = HashMap::new();
        // By name alone neither is the app: both name another maker, in another version.
        assert!(best(&a, &found, &none, &Facts::default()).is_none());
        // By the installer's key, or by the maker the index knows.
        let by_key = Facts {
            products: HashSet::from([at(&winget)]),
            ..Default::default()
        };
        let by_maker = Facts {
            listed: HashMap::from([(
                at(&winget),
                feed_packages::Listed {
                    version: None,
                    makers: vec!["learningmachines".into()],
                },
            )]),
            ..Default::default()
        };
        for facts in [&by_key, &by_maker] {
            let (c, score, sure) = best(&a, &found, &none, facts).unwrap();
            assert_eq!(
                (c.package_id.as_str(), score, sure),
                ("Paperworks.Inkloom", 100, Certainty::Sure)
            );
            // Chocolatey's, where that one is tracked: probably, since the versions are the same.
            let own = HashMap::from([(at(&choco), Uuid::now_v7())]);
            let (c, _, sure) = best(&a, &found, &own, facts).unwrap();
            assert_eq!(
                (c.package_id.as_str(), sure),
                ("inkloom", Certainty::Likely)
            );
        }
        // A key that is only a name needs more than itself.
        let mut b = app("windows", "win:setup", "Quite Different", "1.0");
        b.publisher = Some("Someone Else".into());
        assert!(best(&b, &found, &none, &by_key).is_none());
    }

    #[test]
    fn a_known_package_is_the_app_whoever_its_maker_is() {
        let mut winget = pkg("winget_github", "ArtCraft.WordCraft", "WordCraft", "0.21.0");
        winget.publisher = Some("ArtCraft".into());
        let mut choco = pkg("nuget_v2", "wordcraft", "WordCraft", "0.21.0");
        choco.publisher = Some("storytold".into());
        let mut a = app("windows", "win:WordCraft", "WordCraft", "0.19.1");
        a.publisher = Some("Learning Machines LLC".into());
        let (none, facts) = (HashMap::new(), Facts::default());
        let found = [choco.clone(), winget];
        let (c, _, sure) = best(&a, &found, &none, &facts).unwrap();
        assert_eq!(
            (c.package_id.as_str(), sure),
            ("ArtCraft.WordCraft", Certainty::Sure)
        );
        // Only the known app's name, by another maker, in another version: not said to be it.
        assert!(best(&a, &[choco], &none, &facts).is_none());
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
        let (c, ..) = best(&a, &found, &HashMap::new(), &Facts::default()).unwrap();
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
        let (c, ..) = best(&a, &found, &HashMap::new(), &Facts::default()).unwrap();
        assert_eq!(c.package_id, "Foo.Bar.2");
    }
}
