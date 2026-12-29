// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The sharp icons that come with MyDM for well-known apps (`schema/app-logos`;
//! docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: substitute icons"): the list,
//! which package each is for, and drawing them. Which app gets one is decided by its package on a
//! public feed, never by its name: a program that only calls itself 7-Zip must not get 7-Zip's logo.

use anyhow::Context;
use mdm_feeds::FeedKind;
use mdm_pkgicon::{raster, Picture};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The largest file of the set.
const MAX_FILE: u64 = 1 << 20;

#[derive(Debug, Deserialize)]
struct ListFile {
    app_logos_format: u32,
    icons: Vec<Logo>,
}

/// An icon of the list, with the packages it is for. What it says about source and licence is for
/// people and the tests.
#[derive(Debug, Clone, Deserialize)]
pub struct Logo {
    pub key: String,
    pub name: String,
    /// In the folder `icons`, an SVG or WebP. Empty for `generic`, which has no picture here.
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub sha256: String,
    /// `logo`: the project's own; `redrawn`: drawn by MyDM after the app's icon; `generic`: the
    /// maker's rules allow neither, so the app shows the platform's icon for its kind.
    pub kind: String,
    #[serde(default)]
    pub licence: String,
    #[serde(default)]
    pub copyright: String,
    /// What the maker says about its logo, and where.
    #[serde(default)]
    pub rules: Rules,
    /// `generic` only: the kind whose icon the app shows (`mdm_core::store_icons::KINDS`).
    #[serde(default)]
    pub shows: String,
    #[serde(default)]
    pub source: Option<String>,
    /// The project's own file in the folder `originals`, where `file` was converted from it.
    #[serde(default)]
    pub original: Option<String>,
    /// Whether it also takes the place of the app's own icon of 32 to 127 pixels. `false`: that
    /// one stays, and this one is only for an app with none to show.
    #[serde(default = "yes")]
    pub over_small: bool,
    #[serde(default)]
    pub winget: Vec<String>,
    #[serde(default)]
    pub chocolatey: Vec<String>,
    #[serde(default)]
    pub apt: Vec<String>,
    #[serde(default)]
    pub dnf: Vec<String>,
    #[serde(default)]
    pub fdroid: Vec<String>,
    /// Package names of apps on Google Play.
    #[serde(default)]
    pub play: Vec<String>,
}

/// The sentence that decides whether an icon may be used, with its address and the day it was read.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Rules {
    pub says: String,
    pub url: String,
    pub read: String,
}

impl Logo {
    /// MyDM's own picture, not the project's.
    pub fn is_drawing(&self) -> bool {
        self.kind != "logo"
    }

    /// No picture of its own: the icon for the kind of app stands for it.
    pub fn is_kind(&self) -> bool {
        self.kind == "generic"
    }
}

fn yes() -> bool {
    true
}

/// The icons that come with this server. Empty where the folder isn't there.
#[derive(Debug, Default)]
pub struct Set {
    dir: PathBuf,
    logos: Vec<Logo>,
    /// (kind of feed, package in lower case) -> place in `logos`
    by_package: HashMap<(FeedKind, String), usize>,
    /// Package on Google Play -> place in `logos`
    by_play: HashMap<String, usize>,
}

impl Set {
    pub fn load(dir: &Path) -> anyhow::Result<Set> {
        let list = dir.join("app-logos.json");
        let text = std::fs::read_to_string(&list).with_context(|| list.display().to_string())?;
        let file: ListFile = serde_json::from_str(&text).context("app-logos.json")?;
        anyhow::ensure!(file.app_logos_format == 1, "app-logos.json: another format");
        let (mut by_package, mut by_play) = (HashMap::new(), HashMap::new());
        for (i, l) in file.icons.iter().enumerate() {
            by_play.extend(l.play.iter().map(|id| (id.clone(), i)));
            for (kind, ids) in [
                (FeedKind::WingetGithub, &l.winget),
                (FeedKind::NugetV2, &l.chocolatey),
                (FeedKind::Apt, &l.apt),
                (FeedKind::Rpm, &l.dnf),
                (FeedKind::Fdroid, &l.fdroid),
            ] {
                for id in ids {
                    by_package.insert((kind, id.to_ascii_lowercase()), i);
                }
            }
        }
        Ok(Set {
            dir: dir.to_path_buf(),
            logos: file.icons,
            by_package,
            by_play,
        })
    }

    pub fn logos(&self) -> &[Logo] {
        &self.logos
    }

    /// The icon for a package of a feed, if there is one and the feed is a public one MyDM knows.
    /// A feed an admin added by its address may hold anything under any name.
    pub fn of(&self, kind: FeedKind, feed_url: &str, package_id: &str) -> Option<&Logo> {
        if !public_feed(kind, feed_url) {
            return None;
        }
        let i = self
            .by_package
            .get(&(kind, package_id.to_ascii_lowercase()))?;
        self.logos.get(*i)
    }

    /// The icon for a package on Google Play.
    pub fn for_play(&self, package: &str) -> Option<&Logo> {
        self.logos.get(*self.by_play.get(package)?)
    }

    /// The icon in the sizes that are kept, the largest first. Reads and draws; blocking.
    pub fn draw(&self, logo: &Logo) -> anyhow::Result<Vec<Picture>> {
        anyhow::ensure!(
            !logo.file.contains(['/', '\\']) && !logo.file.starts_with('.'),
            "not a file of this folder"
        );
        let path = self.dir.join("icons").join(&logo.file);
        let size = std::fs::metadata(&path)
            .with_context(|| path.display().to_string())?
            .len();
        anyhow::ensure!(size <= MAX_FILE, "too large");
        let bytes = std::fs::read(&path)?;
        anyhow::ensure!(
            hex::encode(Sha256::digest(&bytes)) == logo.sha256,
            "not the file the list names"
        );
        let drawn = if logo.file.ends_with(".svg") {
            raster::svg(&bytes)
        } else {
            raster::picture(&bytes)
        };
        let sizes = raster::finish_all(&[drawn.context("not a picture MyDM can draw")?]);
        anyhow::ensure!(!sizes.is_empty(), "nothing on it");
        Ok(sizes)
    }
}

/// Whether this is the address of a feed MyDM offers as a preset.
pub fn public_feed(kind: FeedKind, url: &str) -> bool {
    static FEEDS: OnceLock<Vec<(FeedKind, String)>> = OnceLock::new();
    let plain = |u: &str| u.trim().trim_end_matches('/').to_ascii_lowercase();
    let url = plain(url);
    FEEDS
        .get_or_init(|| {
            let all = mdm_feeds::presets::all().into_iter();
            all.map(|p| (FeedKind::parse(&p.kind), plain(&p.url)))
                .collect()
        })
        .iter()
        .any(|(k, u)| *k == kind && *u == url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const WINGET: &str = "https://github.com/microsoft/winget-pkgs";

    fn dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../schema/app-logos")
    }

    /// Every icon is there, sharp, square and says where it is from; every file has an entry.
    #[test]
    fn every_icon_is_sharp_and_has_a_licence() {
        let set = Set::load(&dir()).unwrap();
        assert!(set.logos().len() >= 100, "{}", set.logos().len());
        let notice = std::fs::read_to_string(dir().join("THIRD-PARTY.md")).unwrap();
        let (mut keys, mut files, mut packages) = (BTreeSet::new(), BTreeSet::new(), 0);
        let mut play = 0;
        for l in set.logos() {
            assert!(keys.insert(&l.key), "{} twice", l.key);
            play += l.play.len();
            packages += l.winget.len() + l.chocolatey.len() + l.apt.len() + l.dnf.len();
            packages += l.fdroid.len();
            // Whose rules were read, and where; or that there are none, or that they can't be read.
            assert!(!l.rules.says.is_empty(), "{}: no rules", l.key);
            assert_eq!(l.rules.read.len(), 10, "{}: read when", l.key);
            if l.is_kind() {
                assert!(l.file.is_empty() && l.sha256.is_empty(), "{}", l.key);
                let kind = mdm_core::store_icons::kind_for_app(&l.name, None);
                assert_eq!(kind, l.shows, "{}", l.name);
                continue;
            }
            files.insert(l.file.clone());
            assert!(
                !l.licence.is_empty() && !l.copyright.is_empty(),
                "{}",
                l.key
            );
            match l.kind.as_str() {
                "logo" => {
                    let from = l.source.as_deref().unwrap_or_default();
                    assert!(from.starts_with("https://"), "{}: no source", l.key);
                    assert!(notice.contains(from), "{} isn't in THIRD-PARTY.md", l.key);
                    // The text of each licence it may be used under comes along.
                    for name in l.licence.split(" OR ") {
                        let text = dir().join("licences").join(format!("{name}.txt"));
                        assert!(text.exists(), "{}: no text of {name}", l.key);
                    }
                    // A converted file has the project's own beside it.
                    let own = l.original.as_ref().map(|o| dir().join("originals").join(o));
                    assert_eq!(own.is_some_and(|o| o.exists()), !l.file.ends_with(".svg"));
                }
                "redrawn" => assert_eq!(l.licence, "LGPL-3.0-only", "{}", l.key),
                other => panic!("{}: {other}", l.key),
            }
            let sizes = set.draw(l).unwrap_or_else(|e| panic!("{}: {e:#}", l.key));
            assert!(sizes[0].px >= 256, "{}: {} pixels", l.key, sizes[0].px);
            assert!(!raster::solid(&sizes[0].png), "{}: solid", l.key);
            // Small enough for the agents, and with a size for lists.
            assert!(sizes[0].png.len() <= raster::MAX_BYTES, "{}", l.key);
            assert_eq!(sizes.last().unwrap().px, 128, "{}", l.key);
            for p in &sizes {
                let side = |at: usize| u32::from_be_bytes(p.png[at..at + 4].try_into().unwrap());
                assert_eq!((side(16), side(20)), (p.px, p.px), "{}", l.key);
            }
        }
        assert_eq!(
            packages,
            set.by_package.len(),
            "a package is in two entries"
        );
        assert_eq!(play, set.by_play.len(), "a Play app is in two entries");
        let there: BTreeSet<String> = std::fs::read_dir(dir().join("icons"))
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(files, there);
    }

    /// Only the package itself, from a public feed. A name never counts.
    #[test]
    fn only_known_packages_of_public_feeds_match() {
        let set = Set::load(&dir()).unwrap();
        let key = |k, url: &str, id: &str| set.of(k, url, id).map(|l| l.key.clone());
        let seven = Some("7zip".to_string());
        assert_eq!(key(FeedKind::WingetGithub, WINGET, "7zip.7zip"), seven);
        assert_eq!(
            key(FeedKind::WingetGithub, &format!("{WINGET}/"), "7ZIP.7zip"),
            seven
        );
        assert_eq!(key(FeedKind::WingetGithub, WINGET, "7-Zip"), None);
        assert_eq!(key(FeedKind::WingetGithub, WINGET, "Evil.7zip"), None);
        for foreign in [
            "https://feeds.example.com/winget-pkgs",
            "https://github.com/microsoft/winget-pkgs-x",
            "https://github.com.example.com/microsoft/winget-pkgs",
        ] {
            assert_eq!(key(FeedKind::WingetGithub, foreign, "7zip.7zip"), None);
        }
        let play = |id: &str| set.for_play(id).map(|l| l.key.as_str());
        assert_eq!(play("org.telegram.messenger"), Some("telegram"));
        assert_eq!(play("org.telegram.messenger.x"), None);
        // The same words in another kind of feed are another package.
        assert_eq!(key(FeedKind::Apt, WINGET, "7zip.7zip"), None);
    }

    #[test]
    fn a_changed_file_is_not_shown() {
        let mut set = Set::load(&dir()).unwrap();
        set.logos[0].sha256 = "0".repeat(64);
        assert!(set.draw(&set.logos[0]).is_err());
        set.logos[0].file = "../app-logos.json".into();
        assert!(set.draw(&set.logos[0]).is_err());
    }
}
