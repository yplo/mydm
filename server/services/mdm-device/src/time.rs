// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed server time for devices with a wrong clock (`timestamp@1`, docs/contracts/v1.md §33;
//! docs/design/expired-certificates-and-reconnecting.md, "Wrong device clocks").
//!
//! `POST /device/v1/time` (device credential) and `POST /device/v1/recover/time` (an expired or
//! not-yet-valid certificate on the recovery path) answer `{"timestamp": <envelope@1>}`: the
//! server's time, the caller's device ID and its nonce, signed per request with the tenant's
//! command key (and its ML-DSA key where there is one, through `Signer::sign`). Never cached or
//! shared, so an old answer can't move another device's clock or be replayed. At most
//! `time.max_per_device_hour` answers per device and hour (in memory, per process); more get
//! `429` with `Retry-After`. Not audited: it changes nothing on the server.

use crate::recover::RecoveringDevice;
use crate::{AppState, AuthedDevice};
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use mdm_core::keys::PayloadType;
use mdm_core::signed_time::{valid_nonce, TimeRequest, TimeResponse, TimestampPayload, VERSION};
use mdm_db::devices::DeviceIdentity;
use mdm_http::{ApiError, ApiResult};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Answers per device in the current hour window.
static WINDOWS: Mutex<Option<HashMap<Uuid, (Instant, u32)>>> = Mutex::new(None);
const WINDOW: Duration = Duration::from_secs(3600);

/// Count one answer for `device`; `Err(seconds to wait)` once `limit` is reached.
fn take(device: Uuid, limit: i64) -> Result<(), u64> {
    let mut g = WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
    let map = g.get_or_insert_with(HashMap::new);
    let now = Instant::now();
    // Keep the map small: windows that have passed go.
    if map.len() > 10_000 {
        map.retain(|_, (start, _)| now.duration_since(*start) < WINDOW);
    }
    let e = map.entry(device).or_insert((now, 0));
    if now.duration_since(e.0) >= WINDOW {
        *e = (now, 0);
    }
    if i64::from(e.1) >= limit.max(1) {
        return Err(WINDOW
            .saturating_sub(now.duration_since(e.0))
            .as_secs()
            .max(1));
    }
    e.1 += 1;
    Ok(())
}

/// `POST /device/v1/time`.
pub async fn time(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(req): Json<TimeRequest>,
) -> ApiResult<Response> {
    answer(&st, &dev, &req).await
}

/// `POST /device/v1/recover/time`: the same for a device whose certificate looks expired.
pub async fn recover_time(
    State(st): State<AppState>,
    r: RecoveringDevice,
    Json(req): Json<TimeRequest>,
) -> ApiResult<Response> {
    answer(&st, &r.device, &req).await
}

async fn answer(st: &AppState, dev: &DeviceIdentity, req: &TimeRequest) -> ApiResult<Response> {
    if !valid_nonce(&req.nonce) {
        return Err(ApiError::BadRequest(
            "nonce must be base64url of 16 to 64 bytes".into(),
        ));
    }
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("signing is not configured".into()))?;
    let limit = st
        .settings
        .get(&st.pool, dev.tenant_id)
        .await?
        .int("time.max_per_device_hour");
    if let Err(wait) = take(dev.id, limit) {
        let mut r =
            ApiError::TooManyRequests(format!("at most {limit} timestamps per device and hour"))
                .into_response();
        r.headers_mut()
            .insert(header::RETRY_AFTER, wait.to_string().parse().unwrap());
        return Ok(r);
    }
    let mut conn = st.pool.acquire().await?;
    let manifest = mdm_db::keys::latest_manifest_version(&mut conn, dev.tenant_id)
        .await?
        .unwrap_or(0);
    drop(conn);
    let payload = TimestampPayload {
        v: VERSION,
        time: Utc::now(),
        device_id: dev.id,
        nonce: req.nonce.clone(),
        kid_manifest_version: manifest,
    };
    let signer = mdm_signer::Signer::new(st.pool.clone(), kek.clone());
    let env = signer
        .sign(dev.tenant_id, PayloadType::Timestamp, &payload)
        .await
        .map_err(|e| match e {
            mdm_signer::SignerError::Db(e) => ApiError::Db(e),
            other => ApiError::Unavailable(format!("can't sign a timestamp: {other}")),
        })?;
    Ok((StatusCode::OK, Json(TimeResponse { timestamp: env })).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_per_device() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        for _ in 0..3 {
            assert!(take(a, 3).is_ok());
        }
        let wait = take(a, 3).unwrap_err();
        assert!(wait > 3500 && wait <= 3600);
        assert!(take(b, 3).is_ok());
    }
}
