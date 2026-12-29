// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Sharper app icons (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: sharper
//! icons"): an app whose own icon is small shows the largest real one the server has for the same
//! app: from its packages, or from the same app on another platform. Where that isn't sharp either,
//! a well-known app gets the icon that comes with MyDM (crate::substitute_icons), also in place of a
//! sharp one on a solid background. One that is too small to show, with nothing better, gets MyDM's
//! icon for its kind; so does a well-known app whose maker's rules leave no other sharp one.

use crate::substitute_icons::{public_feed, Logo};
use crate::{app_family, AppState};
use mdm_db::{app_updates, apps, icon_sizes as db};
use mdm_feeds::FeedKind;
use mdm_pkgicon::raster;
use std::collections::HashMap;
use tokio::io::AsyncReadExt;
use uuid::Uuid;

/// An icon whose shorter side has fewer pixels is replaced when there is a larger one. The console
/// and the stores draw icons 40 to 64 points large, on most phones with more pixels than that.
pub const SMALL: u32 = 128;
/// Only an icon smaller than this gives way to that of the same app on another platform.
const FROM_ELSEWHERE: u32 = 64;
/// Smaller than this, a drawing is better than the icon.
const TOO_SMALL: u32 = 32;
/// What is read of an icon to measure it.
const MOST: u64 = 4 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Icon {
    sha256: String,
    media_type: String,
    px: u32,
    solid: bool,
}

impl Icon {
    fn is_fine(&self) -> bool {
        self.px >= SMALL && !self.solid
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Shown<'a> {
    Own,
    Better(&'a Icon),
    /// The one that comes with MyDM.
    Substitute,
    /// MyDM's icon for the kind of app.
    Drawing,
}

/// The icon an app brings itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Own {
    None,
    /// One whose header doesn't say how large it is.
    Unknown,
    Px(u32),
    /// A sharp one on a solid background.
    Solid,
}

impl Own {
    fn of(a: &db::AppIcon) -> Own {
        match (&a.own, a.own_px) {
            (None, _) => Own::None,
            (_, Some(p)) if p as u32 >= SMALL && p > 0 && a.own_solid => Own::Solid,
            (_, Some(p)) if p > 0 => Own::Px(p as u32),
            _ => Own::Unknown,
        }
    }

    /// Whether there may be a better one.
    fn wanting(self) -> bool {
        self == Own::Solid || self.small().is_some()
    }

    /// How many pixels a better one must beat; `None` when it isn't small.
    fn small(self) -> Option<u32> {
        match self {
            Own::None => Some(0),
            Own::Px(p) if p < SMALL => Some(p),
            _ => None,
        }
    }
}

/// The icon MyDM brings for an app, and whether that goes before a small real one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bundled {
    None,
    BeforeSmall,
    AfterSmall,
    /// None: the maker's rules don't allow one. The icon for its kind goes before a small real one,
    /// never before a sharp one.
    Kind,
}

/// What an app shows. Of several others as large, the first.
fn choose(own: Own, others: &[Icon], bundled: Bundled) -> Shown<'_> {
    let fine = others
        .iter()
        .rev()
        .filter(|o| o.is_fine())
        .max_by_key(|o| o.px);
    if own == Own::Solid {
        return match (fine, bundled) {
            (Some(b), _) => Shown::Better(b),
            (_, Bundled::BeforeSmall) => Shown::Substitute,
            // A real icon on a solid background is better than the one for its kind.
            _ => Shown::Own,
        };
    }
    let Some(px) = own.small() else {
        return Shown::Own;
    };
    // Before the one that comes with MyDM goes only one that needs no better one itself.
    if let (Some(b), true) = (fine, bundled != Bundled::None) {
        return Shown::Better(b);
    }
    let mut best: Option<&Icon> = None;
    for o in others {
        if o.px > best.map_or(px, |b| b.px) {
            best = Some(o);
        }
    }
    match best {
        _ if bundled == Bundled::BeforeSmall => Shown::Substitute,
        _ if bundled == Bundled::Kind => match own {
            Own::None => Shown::Own,
            _ => Shown::Drawing,
        },
        Some(b) if b.px >= SMALL => Shown::Better(b),
        Some(b) if b.px >= TOO_SMALL => Shown::Better(b),
        _ if bundled == Bundled::AfterSmall && px < TOO_SMALL => Shown::Substitute,
        _ if own != Own::None && px < TOO_SMALL => Shown::Drawing,
        _ => Shown::Own,
    }
}

/// The least pixels an icon of the same app from elsewhere needs to be asked about; `None`: it is
/// not asked for. A sharp real one goes before MyDM's drawing (`drawn`), so then it also counts for
/// an app whose own icon isn't that small.
fn from_elsewhere(own: Own, drawn: bool) -> Option<u32> {
    if own == Own::Solid {
        return drawn.then_some(SMALL);
    }
    match own.small()? {
        px if px < FROM_ELSEWHERE => Some(0),
        _ if drawn => Some(SMALL),
        _ => None,
    }
}

/// Measure new icons, then choose again for apps with a small one. Returns how many changed.
pub async fn round(st: &AppState) -> anyhow::Result<usize> {
    let Some(store) = st.content.clone() else {
        return Ok(0);
    };
    for icon in db::unmeasured(&st.pool, st.tenant_id, 500).await? {
        let Some(f) = store.open(&icon).await else {
            continue;
        };
        let mut file = Vec::new();
        f.take(MOST).read_to_end(&mut file).await?;
        let px = mdm_feeds::matching::icon_px(&file)
            .unwrap_or(0)
            .min(1 << 20);
        let solid = tokio::task::spawn_blocking(move || raster::solid(&file)).await?;
        db::record(&st.pool, st.tenant_id, &icon, px as i32, solid).await?;
    }
    let all = db::apps(&st.pool, st.tenant_id).await?;
    let wanting = |a: &db::AppIcon| Own::of(a).wanting();
    let mut others: HashMap<Uuid, Vec<Icon>> = HashMap::new();
    let mut logos: HashMap<Uuid, &Logo> = HashMap::new();
    if all.iter().any(wanting) {
        let sources = app_updates::all_sources(&st.pool, st.tenant_id).await?;
        let on = st.settings.get(&st.pool, st.tenant_id).await?;
        logos = sources
            .iter()
            .filter_map(|s| Some((s.app_id, st.app_logos.for_source(s)?)))
            .collect();
        for a in all.iter().filter(|a| a.platform == "android") {
            if let Some(l) = st.app_logos.for_play(&a.identifier) {
                logos.insert(a.id, l);
            }
        }
        let on = on.bool("app_icons.substitutes");
        let drawn = |a: &db::AppIcon| on && logos.get(&a.id).is_some_and(|l| l.is_drawing());
        let least = |a: &db::AppIcon| from_elsewhere(Own::of(a), drawn(a));
        others = others_of(st, &all, &sources, &logos, &wanting, &least).await?;
        if !on {
            logos.clear();
        }
    }
    let mut changed = 0;
    for a in &all {
        let empty = Vec::new();
        let others = others.get(&a.id).unwrap_or(&empty);
        let logo = logos.get(&a.id).copied();
        let stored;
        let bundled = match logo {
            None => Bundled::None,
            Some(l) if l.is_kind() => Bundled::Kind,
            Some(l) if l.over_small => Bundled::BeforeSmall,
            Some(_) => Bundled::AfterSmall,
        };
        let mut shown = choose(Own::of(a), others, bundled);
        let mut substitute = None;
        let mut better = None;
        if let (Shown::Substitute, Some(l)) = (&shown, logo) {
            match st
                .app_logos
                .store(st, l, a.better_icon_sha256.as_deref())
                .await
            {
                Ok(sha) => {
                    stored = sha;
                    better = Some((stored.as_str(), "image/png"));
                    substitute = Some(l.key.as_str());
                }
                Err(e) => {
                    tracing::warn!(icon = l.key, error = %format!("{e:#}"), "substitute app icon");
                    shown = choose(Own::of(a), others, Bundled::None);
                }
            }
        }
        if let Shown::Better(i) = shown {
            better = Some((i.sha256.as_str(), i.media_type.as_str()));
        }
        let too_small = shown == Shown::Drawing;
        if better.map(|b| b.0) != a.better_icon_sha256.as_deref()
            || substitute != a.substitute_icon.as_deref()
            || too_small != a.icon_too_small
        {
            db::set_shown(&st.pool, st.tenant_id, a.id, better, substitute, too_small).await?;
            changed += 1;
        }
    }
    Ok(changed)
}

/// For each app that `wants` one: the icons of its packages, then those of the same app elsewhere.
async fn others_of(
    st: &AppState,
    all: &[db::AppIcon],
    sources: &[app_updates::Source],
    logos: &HashMap<Uuid, &Logo>,
    wants: &(dyn Fn(&db::AppIcon) -> bool + Sync),
    least: &(dyn Fn(&db::AppIcon) -> Option<u32> + Sync),
) -> anyhow::Result<HashMap<Uuid, Vec<Icon>>> {
    let catalog = apps::list_apps(&st.pool, st.tenant_id).await?;
    let facts = app_family::facts(&st.pool, st.tenant_id, &catalog, sources).await?;
    let families = app_family::of(&catalog, sources, &facts);
    let mut members: HashMap<&str, Vec<&db::AppIcon>> = HashMap::new();
    let by_package: HashMap<Uuid, String> = sources
        .iter()
        .filter_map(|s| {
            let kind = FeedKind::parse(&s.feed_kind);
            let key = app_family::known_key(kind, &s.package_id)?;
            public_feed(kind, &s.feed_url).then(|| (s.app_id, format!("known:{key}")))
        })
        .collect();
    // The packages of one entry of the bundled icons are the same app too.
    let mut same_logo: HashMap<&str, Vec<&db::AppIcon>> = HashMap::new();
    for a in all {
        if let Some(f) = families.get(&a.id) {
            members.entry(&f.key).or_default().push(a);
        }
        if let Some(l) = logos.get(&a.id) {
            same_logo.entry(&l.key).or_default().push(a);
        }
    }
    let ids: Vec<Uuid> = all.iter().map(|a| a.id).collect();
    let mut packages: HashMap<Uuid, Icon> = HashMap::new();
    let found = db::from_packages(&st.pool, st.tenant_id, &ids, SMALL as i32).await?;
    for (app, sha256, px, solid) in found {
        let media_type = "image/png".to_string();
        let px = px.max(0) as u32;
        packages.insert(
            app,
            Icon {
                sha256,
                media_type,
                px,
                solid,
            },
        );
    }
    let mut out = HashMap::new();
    for a in all.iter().filter(|a| wants(a)) {
        let mut icons: Vec<Icon> = packages.get(&a.id).cloned().into_iter().collect();
        let Some(least) = least(a) else {
            out.insert(a.id, icons);
            continue;
        };
        // Two apps that only have the same name may be different ones: a wrong icon is worse than
        // a small one.
        let mut same: Vec<&db::AppIcon> = Vec::new();
        if let Some(f) = families.get(&a.id) {
            let family = members.get(f.key.as_str()).into_iter().flatten();
            // An app without an icon, or one that would get MyDM's drawing, takes over what
            // another app looks like. So both must be the known app by their package on a public
            // feed: a name, or the same ID on somebody's own feed, isn't enough.
            let strict = a.own.is_none() || least > 0;
            let known = |id: &Uuid| {
                if strict {
                    by_package.get(id) == Some(&f.key)
                } else {
                    f.key.starts_with("known:")
                }
            };
            same.extend(family.filter(|m| {
                (known(&a.id) && known(&m.id))
                    || f.custom
                    || families.get(&m.id).is_some_and(|f| f.custom)
            }));
        }
        if let Some(l) = logos.get(&a.id) {
            same.extend(same_logo.get(l.key.as_str()).into_iter().flatten());
        }
        let mut found: Vec<Icon> = Vec::new();
        for m in same.into_iter().filter(|m| m.id != a.id) {
            if let (Some(sha256), Some(px)) = (&m.own, m.own_px) {
                found.push(Icon {
                    sha256: sha256.clone(),
                    media_type: m.own_type.clone(),
                    px: px.max(0) as u32,
                    solid: m.own_solid,
                });
            }
            found.extend(packages.get(&m.id).cloned());
        }
        icons.extend(found.into_iter().filter(|i| i.px >= least));
        out.insert(a.id, icons);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_icons_give_way_to_larger_ones() {
        let icon = |name: &str, px| Icon {
            sha256: name.into(),
            media_type: "image/png".into(),
            px,
            solid: false,
        };
        let all = [icon("a", 48), icon("b", 256), icon("c", 256)];
        let own = |px| Own::Px(px);
        let (none, first, last) = (Bundled::None, Bundled::BeforeSmall, Bundled::AfterSmall);
        assert_eq!(choose(own(128), &all, none), Shown::Own);
        assert_eq!(choose(own(64), &all, none), Shown::Better(&all[1]));
        assert_eq!(choose(Own::Unknown, &all, none), Shown::Own);
        // The first of the largest.
        assert_eq!(choose(own(48), &all, none), Shown::Better(&all[1]));
        assert_eq!(choose(own(32), &all[..1], none), Shown::Better(&all[0]));
        // Nothing larger: kept while it can be shown.
        assert_eq!(choose(own(48), &all[..1], none), Shown::Own);
        assert_eq!(choose(own(32), &[], none), Shown::Own);
        assert_eq!(choose(own(16), &[], none), Shown::Drawing);
        let tiny = [icon("d", 24)];
        assert_eq!(choose(own(16), &tiny, none), Shown::Drawing);
        // An app without an icon shows that of the same app elsewhere.
        assert_eq!(choose(Own::None, &all, none), Shown::Better(&all[1]));
        assert_eq!(choose(Own::None, &tiny, none), Shown::Own);
        // The one that comes with MyDM goes after every sharp real one, and before the others.
        assert_eq!(choose(own(128), &[], first), Shown::Own);
        assert_eq!(choose(Own::Unknown, &[], first), Shown::Own);
        assert_eq!(choose(own(48), &all, first), Shown::Better(&all[1]));
        assert_eq!(choose(own(32), &all[..1], first), Shown::Substitute);
        assert_eq!(choose(own(16), &[], first), Shown::Substitute);
        assert_eq!(choose(Own::None, &[], first), Shown::Substitute);
        // Unless the small real one is to stay.
        assert_eq!(choose(own(48), &[], last), Shown::Own);
        assert_eq!(choose(own(16), &all[..1], last), Shown::Better(&all[0]));
        assert_eq!(choose(own(16), &[], last), Shown::Substitute);
        assert_eq!(choose(Own::None, &[], last), Shown::Substitute);
    }

    /// A sharp icon on a solid background gives way to one of the app's own without, whatever app it
    /// is; to the one that comes with MyDM only where there is one for it, and never to the icon for
    /// its kind.
    #[test]
    fn icons_on_a_solid_background_give_way() {
        let icon = |px, solid| Icon {
            sha256: format!("{px}{solid}"),
            media_type: "image/png".into(),
            px,
            solid,
        };
        let others = [icon(512, true), icon(192, false), icon(64, false)];
        let (none, first, last) = (Bundled::None, Bundled::BeforeSmall, Bundled::AfterSmall);
        for b in [none, first, last, Bundled::Kind] {
            assert_eq!(choose(Own::Solid, &others, b), Shown::Better(&others[1]));
        }
        for left in [&others[..1], &others[2..], &[]] {
            assert_eq!(choose(Own::Solid, left, none), Shown::Own);
            assert_eq!(choose(Own::Solid, left, last), Shown::Own);
            assert_eq!(choose(Own::Solid, left, first), Shown::Substitute);
            assert_eq!(choose(Own::Solid, left, Bundled::Kind), Shown::Own);
        }
        // For a small one a sharp tile is better, unless there is one that comes with MyDM.
        assert_eq!(
            choose(Own::Px(48), &others[..1], none),
            Shown::Better(&others[0])
        );
        assert_eq!(choose(Own::Px(48), &others[..1], first), Shown::Substitute);
        assert_eq!(from_elsewhere(Own::Solid, true), Some(SMALL));
        assert_eq!(from_elsewhere(Own::Solid, false), None);
    }

    /// A well-known app whose maker allows neither its logo nor a drawing of it.
    #[test]
    fn the_icon_for_its_kind_goes_before_a_small_one() {
        let sharp = [Icon {
            sha256: "a".into(),
            media_type: "image/png".into(),
            px: 256,
            solid: false,
        }];
        let kind = Bundled::Kind;
        assert_eq!(choose(Own::Px(256), &[], kind), Shown::Own);
        assert_eq!(choose(Own::Px(48), &sharp, kind), Shown::Better(&sharp[0]));
        assert_eq!(choose(Own::None, &sharp, kind), Shown::Better(&sharp[0]));
        assert_eq!(choose(Own::Px(48), &[], kind), Shown::Drawing);
        // Nothing is shown for it already.
        assert_eq!(choose(Own::None, &[], kind), Shown::Own);
    }

    /// The same app elsewhere: for one without an icon or with a very small one any, for a larger
    /// one only a sharp one, and only in place of a drawing.
    #[test]
    fn the_same_app_elsewhere_goes_before_a_drawing() {
        assert_eq!(from_elsewhere(Own::None, false), Some(0));
        assert_eq!(from_elsewhere(Own::Px(48), true), Some(0));
        assert_eq!(from_elsewhere(Own::Px(100), true), Some(SMALL));
        assert_eq!(from_elsewhere(Own::Px(100), false), None);
        assert_eq!(from_elsewhere(Own::Px(128), true), None);
        assert_eq!(from_elsewhere(Own::Unknown, true), None);
    }
}
