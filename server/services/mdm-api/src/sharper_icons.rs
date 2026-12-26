// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Sharper app icons (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: sharper
//! icons"): an app whose own icon is small shows the largest real one the server has for the same
//! app: from its packages, or from the same app on another platform. One that is too small to show,
//! with nothing better, gets MyDM's drawing for its category.

use crate::{app_family, AppState};
use mdm_db::{app_updates, apps, icon_sizes as db};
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
/// What is read of an icon to measure it. A JPEG may carry that much before its frame header.
const HEADER: u64 = 256 << 10;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Icon {
    sha256: String,
    media_type: String,
    px: u32,
}

#[derive(Debug, PartialEq, Eq)]
enum Shown<'a> {
    Own,
    Better(&'a Icon),
    Drawing,
}

/// What an app shows. `px`: its own icon's size, if known; of several others as large, the first.
fn choose(px: Option<u32>, others: &[Icon]) -> Shown<'_> {
    let Some(px) = px.filter(|p| *p < SMALL) else {
        return Shown::Own;
    };
    let mut best: Option<&Icon> = None;
    for o in others {
        if o.px > best.map_or(px, |b| b.px) {
            best = Some(o);
        }
    }
    match best {
        Some(b) if b.px >= TOO_SMALL => Shown::Better(b),
        _ if px < TOO_SMALL => Shown::Drawing,
        _ => Shown::Own,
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
        let mut head = Vec::new();
        f.take(HEADER).read_to_end(&mut head).await?;
        let px = mdm_feeds::matching::icon_px(&head)
            .unwrap_or(0)
            .min(1 << 20);
        db::record(&st.pool, st.tenant_id, &icon, px as i32).await?;
    }
    let all = db::apps(&st.pool, st.tenant_id).await?;
    let px = |a: &db::AppIcon| a.own_px.filter(|p| *p > 0).map(|p| p as u32);
    let small = |a: &db::AppIcon| px(a).is_some_and(|p| p < SMALL);
    let mut others: HashMap<Uuid, Vec<Icon>> = HashMap::new();
    if all.iter().any(small) {
        others = others_of(st, &all, &|a| small(a)).await?;
    }
    let mut changed = 0;
    for a in &all {
        let empty = Vec::new();
        let (better, too_small) = match choose(px(a), others.get(&a.id).unwrap_or(&empty)) {
            Shown::Own => (None, false),
            Shown::Better(i) => (Some((i.sha256.as_str(), i.media_type.as_str())), false),
            Shown::Drawing => (None, true),
        };
        if better.map(|b| b.0) != a.better_icon_sha256.as_deref() || too_small != a.icon_too_small {
            db::set_shown(&st.pool, st.tenant_id, a.id, better, too_small).await?;
            changed += 1;
        }
    }
    Ok(changed)
}

/// For each app that `wants` one: the icons of its packages, then those of the same app elsewhere.
async fn others_of(
    st: &AppState,
    all: &[db::AppIcon],
    wants: &(dyn Fn(&db::AppIcon) -> bool + Sync),
) -> anyhow::Result<HashMap<Uuid, Vec<Icon>>> {
    let catalog = apps::list_apps(&st.pool, st.tenant_id).await?;
    let sources = app_updates::all_sources(&st.pool, st.tenant_id).await?;
    let facts = app_family::facts(&st.pool, st.tenant_id, &catalog, &sources).await?;
    let families = app_family::of(&catalog, &sources, &facts);
    let mut members: HashMap<&str, Vec<&db::AppIcon>> = HashMap::new();
    for a in all {
        if let Some(f) = families.get(&a.id) {
            members.entry(&f.key).or_default().push(a);
        }
    }
    let ids: Vec<Uuid> = all.iter().map(|a| a.id).collect();
    let mut packages: HashMap<Uuid, Icon> = HashMap::new();
    for (app, sha256, px) in db::from_packages(&st.pool, st.tenant_id, &ids).await? {
        let media_type = "image/png".to_string();
        let px = px.max(0) as u32;
        packages.insert(
            app,
            Icon {
                sha256,
                media_type,
                px,
            },
        );
    }
    let mut out = HashMap::new();
    for a in all.iter().filter(|a| wants(a)) {
        let mut icons: Vec<Icon> = packages.get(&a.id).cloned().into_iter().collect();
        // Two apps that only have the same name may be different ones: a wrong icon is worse than
        // a small one.
        let elsewhere = a.own_px.is_some_and(|p| p < FROM_ELSEWHERE as i32);
        let Some(f) = families.get(&a.id).filter(|_| elsewhere) else {
            out.insert(a.id, icons);
            continue;
        };
        for m in members.get(f.key.as_str()).into_iter().flatten() {
            let sure = f.key.starts_with("known:")
                || f.custom
                || families.get(&m.id).is_some_and(|f| f.custom);
            if m.id == a.id || !sure {
                continue;
            }
            if let (Some(sha256), Some(px)) = (&m.own, m.own_px) {
                icons.push(Icon {
                    sha256: sha256.clone(),
                    media_type: m.own_type.clone(),
                    px: px.max(0) as u32,
                });
            }
            icons.extend(packages.get(&m.id).cloned());
        }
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
        };
        let all = [icon("a", 48), icon("b", 256), icon("c", 256)];
        assert_eq!(choose(Some(128), &all), Shown::Own);
        assert_eq!(choose(Some(64), &all), Shown::Better(&all[1]));
        assert_eq!(choose(None, &all), Shown::Own);
        // The first of the largest.
        assert_eq!(choose(Some(48), &all), Shown::Better(&all[1]));
        assert_eq!(choose(Some(32), &all[..1]), Shown::Better(&all[0]));
        // Nothing larger: kept while it can be shown.
        assert_eq!(choose(Some(48), &all[..1]), Shown::Own);
        assert_eq!(choose(Some(32), &[]), Shown::Own);
        assert_eq!(choose(Some(16), &[]), Shown::Drawing);
        let tiny = [icon("d", 24)];
        assert_eq!(choose(Some(16), &tiny), Shown::Drawing);
    }
}
