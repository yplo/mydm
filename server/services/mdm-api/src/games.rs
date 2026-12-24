// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Games devices report (docs/design/games-inventory.md): the fleet's list and the devices that
//! have one. Read-only; a game is blocked with an app control entry like any other program.

use crate::answers::Items;
use crate::{rbac, AppState};
use axum::{
    extract::{Query, State},
    Json,
};
use mdm_core::Platform;
use mdm_db::games::{self, GameDevice, GameFilter, GameRow, LauncherRow};
use mdm_http::{check_len, page_limit, page_offset, ApiResult};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct GamesQuery {
    #[serde(default)]
    platform: Option<Platform>,
    /// `steam`, `epic`, `gog`, `xbox` or `android`.
    #[serde(default)]
    launcher: Option<String>,
    #[serde(default)]
    device_group_id: Option<Uuid>,
    /// Part of the name.
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

/// Games with how many devices have them, and how many devices report games at all.
#[derive(Serialize)]
pub struct GamesAnswer {
    items: Vec<GameRow>,
    total: i64,
    devices: i64,
    /// Devices that report games. The others are unknown, not without games.
    reporting: i64,
    launchers: Vec<LauncherRow>,
}

/// `GET /api/v1/games`: games installed through launchers and stores, the most common first.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<GamesQuery>,
) -> ApiResult<Json<GamesAnswer>> {
    check_len("q", q.q.as_deref(), 100)?;
    check_len("launcher", q.launcher.as_deref(), 50)?;
    let scope = rbac::scope();
    let f = GameFilter {
        scope: scope.as_deref(),
        group: q.device_group_id,
        platform: q.platform.map(Platform::as_str),
        launcher: q.launcher.as_deref().filter(|s| !s.is_empty()),
        q: q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    };
    let items = games::list(
        &st.pool,
        st.tenant_id,
        &f,
        page_limit(q.limit),
        page_offset(q.offset),
    )
    .await?;
    let c = games::coverage(&st.pool, st.tenant_id, &f).await?;
    Ok(Json(GamesAnswer {
        total: items.first().map_or(0, |g| g.total),
        items,
        devices: c.devices,
        reporting: c.reporting,
        launchers: games::launchers(&st.pool, st.tenant_id, &f).await?,
    }))
}

#[derive(Deserialize)]
pub struct GameKey {
    platform: Platform,
    launcher: String,
    id: String,
}

/// `GET /api/v1/games/devices`: the devices that have one game.
pub async fn devices(
    State(st): State<AppState>,
    Query(q): Query<GameKey>,
) -> ApiResult<Json<Items<GameDevice>>> {
    check_len("launcher", Some(&q.launcher), 50)?;
    check_len("id", Some(&q.id), 200)?;
    let scope = rbac::scope();
    let items = games::devices_with(
        &st.pool,
        st.tenant_id,
        scope.as_deref(),
        q.platform.as_str(),
        &q.launcher,
        &q.id,
    )
    .await?;
    Ok(Json(Items { items }))
}
