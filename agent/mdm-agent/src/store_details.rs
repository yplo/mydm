// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! How the App Store's apps are described (docs/design/app-lifecycle-and-internal-app-store.md,
//! "Descriptions on devices"; contract §25): publisher, category, description and website, from
//! `POST /device/v1/store/details`. Settings of apps the policy installs by itself carry only a
//! name, and an offer has the description of the day it was published.
//!
//! Asked for when somebody opens the store, for the apps it lists: at once when an app is new, else
//! every [`EVERY_HOURS`]. Kept in `<state dir>/store_details.json`, so the store reads the same
//! offline. An older server answers `404`: the store then shows what the settings say. These texts
//! are only shown; nothing is decided by them.

use crate::state::State;
use chrono::{DateTime, Duration, Utc};
use mdm_core::local::StoreApp;
use mdm_core::policy::MergedPolicy;
use mdm_core::store::{AppDetails, DetailsAnswer, DetailsRequest, DetailsWanted, MAX_DETAILS};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;

const EVERY_HOURS: i64 = 4;
/// After an attempt the server didn't answer.
const AGAIN_MINUTES: i64 = 5;
/// Most apps asked for.
const MAX_APPS: usize = 1000;
/// Most text kept, in bytes.
const MAX_KEPT: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Held {
    #[serde(default)]
    pub tried_at: Option<DateTime<Utc>>,
    /// The last attempt got no answer.
    #[serde(default)]
    pub failed: bool,
    /// The apps last asked for, also those the server said nothing about.
    #[serde(default)]
    pub asked: BTreeSet<Uuid>,
    #[serde(default)]
    pub apps: BTreeMap<Uuid, AppDetails>,
}

fn file(dir: &Path) -> PathBuf {
    dir.join("store_details.json")
}

pub fn load(dir: &Path) -> Held {
    std::fs::read(file(dir))
        .ok()
        .filter(|b| b.len() <= 2 * MAX_KEPT)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, h: &Held) {
    let saved = serde_json::to_vec(h)
        .map_err(anyhow::Error::from)
        .and_then(|b| crate::state::write_private(&file(dir), &b));
    if let Err(e) = saved {
        tracing::warn!(error = %format!("{e:#}"), "app descriptions not kept");
    }
}

/// The catalogue apps the store lists here.
pub fn wanted(st: &State, merged: &MergedPolicy, dir: &Path) -> BTreeSet<Uuid> {
    crate::appstore::list(st, merged, &Default::default())
        .into_iter()
        .chain(crate::appstore::list_required(st, merged, dir))
        .filter_map(|a| a.app_id?.parse().ok())
        .take(MAX_APPS)
        .collect()
}

/// Whether to ask the server now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    No,
    /// What is held is only old.
    Old,
    /// The store lists an app that was never asked for.
    New,
}

pub fn due(held: &Held, wanted: &BTreeSet<Uuid>, now: DateTime<Utc>) -> Due {
    let new = !wanted.is_subset(&held.asked);
    let wait = match held.tried_at {
        // A clock that was set back doesn't stop it for long.
        Some(t) if t > now => return if new { Due::New } else { Due::Old },
        Some(t) if held.failed => t + Duration::minutes(AGAIN_MINUTES),
        Some(t) if !new => t + Duration::hours(EVERY_HOURS),
        _ => now,
    };
    if wanted.is_empty() || now < wait {
        Due::No
    } else if new {
        Due::New
    } else {
        Due::Old
    }
}

/// Ask for `wanted` and keep the answer.
pub async fn refresh(client: &crate::net::Client, dir: &Path, wanted: BTreeSet<Uuid>) {
    let mut held = load(dir);
    held.tried_at = Some(crate::clock::now());
    match fetch(client, &held, &wanted).await {
        Ok(apps) => {
            held.failed = false;
            held.asked = wanted;
            if let Some(apps) = apps {
                held.apps = apps;
            }
        }
        Err(e) => {
            tracing::info!(error = %format!("{e:#}"), "app descriptions not fetched");
            held.failed = true;
        }
    }
    save(dir, &held);
}

/// The details of `wanted`; `None` from a server that doesn't have them.
async fn fetch(
    client: &crate::net::Client,
    held: &Held,
    wanted: &BTreeSet<Uuid>,
) -> anyhow::Result<Option<BTreeMap<Uuid, AppDetails>>> {
    let mut out = BTreeMap::new();
    let mut kept = 0;
    let all: Vec<Uuid> = wanted.iter().copied().collect();
    for some in all.chunks(MAX_DETAILS) {
        let apps = some.iter().map(|id| DetailsWanted {
            app_id: *id,
            hash: held.apps.get(id).map(|d| d.hash.clone()),
        });
        let body = DetailsRequest {
            apps: apps.collect(),
        };
        let r = client.post("/device/v1/store/details", &body).await?;
        if r.status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let a: DetailsAnswer = r.ok()?.json()?;
        let same = a
            .unchanged
            .iter()
            .filter_map(|id| held.apps.get(id))
            .cloned();
        for d in a.apps.into_iter().map(AppDetails::clean).chain(same) {
            kept += d.description.as_ref().map_or(0, String::len) + 500;
            if some.contains(&d.app_id) && kept <= MAX_KEPT {
                out.insert(d.app_id, d);
            }
        }
    }
    Ok(Some(out))
}

/// Fill in what the settings leave out. The server's description is newer than the one an offer
/// was published with, so it goes first.
pub fn fill(apps: &mut [StoreApp], held: &Held) {
    for a in apps {
        let id = a.app_id.as_deref().and_then(|i| i.parse().ok());
        let Some(d) = id.and_then(|i: Uuid| held.apps.get(&i)) else {
            continue;
        };
        if d.description.is_some() {
            a.description = d.description.clone();
        }
        a.publisher = a.publisher.take().or_else(|| d.publisher.clone());
        a.category = a.category.take().or_else(|| d.category.clone());
        a.website = d.website.clone();
    }
}

#[cfg(test)]
#[path = "store_details_tests.rs"]
mod tests;
