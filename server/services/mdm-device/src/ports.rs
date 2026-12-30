// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `POST /device/v1/ports/observations` (docs/design/listening-ports.md): incoming connections a
//! device counted per port and day while it trains or closes ports. The body holds the day's
//! totals, so a batch sent twice changes nothing. Older agents never call it; newer agents
//! against an older server get 404 and stop recording (AGENTS.md rule 5).

use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use chrono::{Duration, Utc};
use mdm_core::ports::{network, ObservationAnswer, ObservationBatch, MAX_OBSERVATIONS};
use mdm_http::{ApiError, ApiResult};

fn cut(v: &mut Option<String>, n: usize) {
    if let Some(s) = v {
        *s = s.chars().filter(|c| !c.is_control()).take(n).collect();
    }
}

pub async fn observations(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(mut b): Json<ObservationBatch>,
) -> ApiResult<Json<ObservationAnswer>> {
    if b.items.len() > MAX_OBSERVATIONS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_OBSERVATIONS} lines per batch"
        )));
    }
    let now = Utc::now();
    // A device whose clock is wrong can't write into the far past or the future.
    let days = (now - Duration::days(35)).date_naive()..=(now + Duration::days(1)).date_naive();
    b.items.retain(|o| {
        matches!(o.protocol.as_str(), "tcp" | "udp")
            && (o.port > 0) != o.dynamic
            && days.contains(&o.day)
    });
    for o in &mut b.items {
        cut(&mut o.program, 200);
        cut(&mut o.path, 500);
        cut(&mut o.service, 200);
        o.networks.retain(|n| network(n).is_some());
    }
    let mut tx = st.pool.begin().await?;
    let accepted = mdm_db::ports::observe(&mut tx, dev.tenant_id, dev.id, &b.items, now).await?;
    tx.commit().await?;
    Ok(Json(ObservationAnswer { accepted }))
}
