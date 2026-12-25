// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The order of feeds (docs/design/app-lifecycle-and-internal-app-store.md, "Order of feeds"):
//! which feed goes first when several of one platform have the same app, winget first by default.
//!
//! It only helps to choose a package that isn't tracked yet, and only between packages that are
//! equally sure to be the app. An app that is tracked stays with its feed. Linux and FreeBSD
//! feeds have no order: each is for its own distribution release.

use crate::AppState;
use axum::{extract::State, Json};
use mdm_db::{app_updates as db, audit};
use mdm_feeds::FeedKind;
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;

/// Place of each feed among the feeds of its platform, from 1.
pub(crate) type Order = HashMap<Uuid, u32>;

/// The platforms whose feeds have an order.
fn ordered(platform: &str) -> bool {
    matches!(platform, "windows" | "android")
}

fn platform_of(f: &db::Feed) -> &'static str {
    FeedKind::parse(&f.kind).platform()
}

fn is_winget(kind: &str) -> bool {
    matches!(
        FeedKind::parse(kind),
        FeedKind::WingetGithub | FeedKind::WingetRest
    )
}

/// Feeds an admin put in order come first, then the others: winget, then by name.
fn sorted<'a>(feeds: &'a [db::Feed], platform: &str) -> Vec<&'a db::Feed> {
    let mut l: Vec<&db::Feed> = feeds
        .iter()
        .filter(|f| platform_of(f) == platform)
        .collect();
    l.sort_by_key(|f| {
        (
            f.position.is_none(),
            f.position,
            !is_winget(&f.kind),
            f.name.to_lowercase(),
            f.id,
        )
    });
    l
}

pub(crate) fn order_of(feeds: &[db::Feed]) -> Order {
    let platforms: BTreeSet<&str> = feeds.iter().map(platform_of).collect();
    platforms
        .into_iter()
        .filter(|p| ordered(p))
        .flat_map(|p| (1u32..).zip(sorted(feeds, p)).map(|(n, f)| (f.id, n)))
        .collect()
}

#[derive(Debug, Deserialize)]
pub struct NewOrder {
    /// `windows` or `android`.
    platform: String,
    /// The platform's feeds, first one first. Feeds left out come after them; an empty list goes
    /// back to MyDM's own order.
    feeds: Vec<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct Placed {
    id: Uuid,
    name: String,
    kind: String,
}

/// Answer of `PUT /api/v1/app-feeds/order`.
#[derive(Debug, Serialize)]
pub struct FeedOrder {
    platform: String,
    feeds: Vec<Placed>,
}

/// `PUT /api/v1/app-feeds/order`: which feed goes first when several have the same app. Apps that
/// are tracked already stay with their feed.
pub async fn set_order(
    State(st): State<AppState>,
    Json(b): Json<NewOrder>,
) -> ApiResult<Json<FeedOrder>> {
    if !ordered(&b.platform) {
        return Err(ApiError::BadRequest(
            "platform is windows or android: other feeds are each for their own system".into(),
        ));
    }
    let feeds = db::feeds(&st.pool, st.tenant_id).await?;
    let before: Vec<&str> = sorted(&feeds, &b.platform)
        .iter()
        .map(|f| f.name.as_str())
        .collect();
    let mut seen = BTreeSet::new();
    for id in &b.feeds {
        if !seen.insert(id) {
            return Err(ApiError::BadRequest("a feed is listed twice".into()));
        }
        if !feeds
            .iter()
            .any(|f| f.id == *id && platform_of(f) == b.platform)
        {
            return Err(ApiError::BadRequest(format!(
                "{id} is not a feed for {}",
                b.platform
            )));
        }
    }
    let all: Vec<Uuid> = sorted(&feeds, &b.platform).iter().map(|f| f.id).collect();
    let mut tx = st.pool.begin().await?;
    db::set_feed_order(&mut tx, st.tenant_id, &all, &b.feeds).await?;
    let after: Vec<db::Feed> = feeds
        .iter()
        .cloned()
        .map(|f| db::Feed {
            position: b
                .feeds
                .iter()
                .position(|id| *id == f.id)
                .map(|n| n as i32 + 1),
            ..f
        })
        .collect();
    let placed: Vec<Placed> = sorted(&after, &b.platform)
        .into_iter()
        .map(|f| Placed {
            id: f.id,
            name: f.name.clone(),
            kind: f.kind.clone(),
        })
        .collect();
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "app_feed.order",
        &format!("app_feeds:{}", b.platform),
        json!({"from": before, "to": placed.iter().map(|p| &p.name).collect::<Vec<_>>(),
               "default": b.feeds.is_empty()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(FeedOrder {
        platform: b.platform,
        feeds: placed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(name: &str, kind: &str, position: Option<i32>) -> db::Feed {
        db::Feed {
            id: Uuid::now_v7(),
            name: name.into(),
            kind: kind.into(),
            url: String::new(),
            options: json!({}),
            credential_enc: None,
            credential_prev_enc: None,
            has_credential: false,
            poll_minutes: 360,
            trust_dates: true,
            enabled: true,
            created_by: "test".into(),
            created_at: chrono::Utc::now(),
            visibility: None,
            position,
        }
    }

    fn names(feeds: &[db::Feed], platform: &str) -> Vec<String> {
        sorted(feeds, platform)
            .iter()
            .map(|f| f.name.clone())
            .collect()
    }

    #[test]
    fn winget_goes_first_until_an_admin_sets_an_order() {
        let mut feeds = vec![
            feed("Chocolatey", "nuget_v2", None),
            feed("winget", "winget_github", None),
            feed("Debian", "apt", None),
            feed("Company", "nuget_v3", None),
            feed("F-Droid", "fdroid", None),
        ];
        assert_eq!(
            names(&feeds, "windows"),
            ["winget", "Chocolatey", "Company"]
        );
        let o = order_of(&feeds);
        assert_eq!(o.get(&feeds[1].id), Some(&1));
        assert_eq!(o.get(&feeds[4].id), Some(&1));
        // A Linux feed has no place in an order.
        assert_eq!(o.get(&feeds[2].id), None);
        // A feed the admin's order doesn't name comes after it.
        feeds[3].position = Some(1);
        feeds[0].position = Some(2);
        assert_eq!(
            names(&feeds, "windows"),
            ["Company", "Chocolatey", "winget"]
        );
    }
}
