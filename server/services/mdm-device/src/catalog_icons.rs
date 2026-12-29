// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons for the unapproved apps in a device's store
//! (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: substitute icons"): the ones
//! that come with MyDM for well-known packages, as one small PNG in the list itself. Nothing is read
//! from the database or the picture store, so the list says no more about an app than before.

use base64::Engine;
use mdm_core::local::AppIcon;
use mdm_core::store::MAX_CATALOG_ICON;
use mdm_feeds::FeedKind;
use std::collections::HashMap;
use std::sync::Arc;

/// What a catalogue item shows.
#[derive(Debug, Clone, PartialEq)]
pub enum CatalogIcon {
    Picture(AppIcon),
    /// The maker's rules allow no picture of the app: the one for this kind.
    Kind(String),
    /// Not a package MyDM has an icon for.
    None,
}

/// The icons of the list and, by key, the pictures drawn so far (`None`: it can't be drawn).
#[derive(Debug, Default)]
pub struct CatalogIcons {
    set: Arc<mdm_app_logos::Set>,
    drawn: tokio::sync::Mutex<HashMap<String, Option<AppIcon>>>,
}

impl CatalogIcons {
    pub fn new(set: mdm_app_logos::Set) -> Self {
        CatalogIcons {
            set: Arc::new(set),
            drawn: Default::default(),
        }
    }

    /// The icon of each package (feed kind, feed address, package), in the same order. A picture is
    /// drawn when it is needed first and kept; others who need it meanwhile wait for it.
    pub async fn for_packages<'a>(
        &self,
        packages: impl Iterator<Item = (FeedKind, &'a str, &'a str)>,
    ) -> Vec<CatalogIcon> {
        let logos: Vec<_> = packages.map(|(k, u, p)| self.set.of(k, u, p)).collect();
        let mut drawn = self.drawn.lock().await;
        let missing: Vec<mdm_app_logos::Logo> = logos
            .iter()
            .flatten()
            .filter(|l| !l.is_kind() && !drawn.contains_key(&l.key))
            .map(|l| (*l).clone())
            .collect();
        if !missing.is_empty() {
            let set = self.set.clone();
            let new = tokio::task::spawn_blocking(move || {
                let mut new = HashMap::new();
                for l in missing {
                    if !new.contains_key(&l.key) {
                        new.insert(l.key.clone(), draw(&set, &l));
                    }
                }
                new
            })
            .await;
            drawn.extend(new.unwrap_or_default());
        }
        logos
            .into_iter()
            .map(|l| match l {
                None => CatalogIcon::None,
                Some(l) if l.is_kind() => CatalogIcon::Kind(l.shows.clone()),
                Some(l) => match drawn.get(&l.key) {
                    Some(Some(p)) => CatalogIcon::Picture(p.clone()),
                    _ => CatalogIcon::None,
                },
            })
            .collect()
    }
}

/// The icon at 128 pixels, the smallest size that is drawn.
fn draw(set: &mdm_app_logos::Set, l: &mdm_app_logos::Logo) -> Option<AppIcon> {
    let sizes = set
        .draw(l)
        .map_err(|e| tracing::warn!(icon = l.key, error = %format!("{e:#}"), "bundled app icon"))
        .ok()?;
    let data = base64::engine::general_purpose::STANDARD.encode(&sizes.last()?.png);
    if data.len() > MAX_CATALOG_ICON {
        tracing::warn!(
            icon = l.key,
            size = data.len(),
            "bundled app icon too large for the list"
        );
        return None;
    }
    Some(AppIcon {
        media_type: "image/png".into(),
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each icon that comes with MyDM fits the list, and all of them on one page are small enough
    /// for a device: a page has 200 items at most, and no icon is on it twice per feed.
    #[tokio::test]
    async fn a_page_with_every_icon_stays_small() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../schema/app-logos");
        let icons = CatalogIcons::new(mdm_app_logos::Set::load(&dir).unwrap());
        let set = icons.set.clone();
        let mut total = 0;
        for l in set.logos().iter().filter(|l| !l.is_kind()) {
            let px = set.draw(l).unwrap().last().map(|p| p.px);
            assert_eq!(px, Some(128), "{}", l.key);
            let one = draw(&set, l).unwrap_or_else(|| panic!("{} is too large", l.key));
            total += one.data.len();
        }
        assert!(total > 100_000 && total < 2 * 1024 * 1024, "{total}");
    }
}
