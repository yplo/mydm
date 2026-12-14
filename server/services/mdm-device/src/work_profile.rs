// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Work profile notices (docs/design/android-work-profile-follow-ups.md, parts 1 and 3).
//!
//! The work side of a work-profile phone registers a **profile notice key**
//! (`POST /device/v1/work-profile/notice-key`, as the device). On a personal phone the agent's copy
//! on the personal side made the key itself and put it in the setup's admin extras, so the key
//! never has to travel back across profiles (`{"key": …}` in the request); without one the server
//! makes a key and answers it once, for the work side to hand over. That copy sends `POST /device/v1/work-profile/notice` with the key: work apps
//! turned off or on, or the profile removed. The key does nothing else: it can't read, sync or act,
//! and only for its own device. The next sync of the work side corrects what a notice said.
//! Security path: a new kind of device secret (stored hashed, `kid`, two kept, revoked on retire).

use axum::{extract::State, http::HeaderMap, Json};
use chrono::{DateTime, Duration, Utc};
use mdm_core::android_privacy;
use mdm_core::secrets;
use mdm_db::{audit, work_profile};
use mdm_http::{bearer, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{AppState, AuthedDevice};

/// Prefix of profile notice keys.
pub const KEY_PREFIX: &str = "mdmwpn";

/// How far a notice's time may lie ahead of the server's (clocks on phones drift).
const FUTURE_SLACK: Duration = Duration::minutes(10);

/// Longest notice key accepted from a device.
const MAX_KEY_LEN: usize = 128;
/// Shortest: the prefix and at least 32 characters of randomness.
const MIN_KEY_LEN: usize = KEY_PREFIX.len() + 1 + 32;

#[derive(Debug, Default, Deserialize)]
pub struct NoticeKeyRequest {
    /// A key the personal side made (`mdmwpn_` and at least 32 random characters). Absent: the
    /// server makes one.
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct NoticeKeyResponse {
    /// The key the server made, shown once; absent when the device sent its own. Only the hash
    /// is stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub kid: i32,
}

/// A key a device sent: our prefix, then letters, digits, `-` and `_` only.
fn acceptable_key(k: &str) -> bool {
    (MIN_KEY_LEN..=MAX_KEY_LEN).contains(&k.len())
        && k.strip_prefix(KEY_PREFIX)
            .and_then(|r| r.strip_prefix('_'))
            .is_some_and(|r| {
                r.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
}

/// A notice from the personal side.
#[derive(Debug, Deserialize)]
pub struct Notice {
    pub event: NoticeEvent,
    /// When the personal side saw it; the server's time when absent or in the future.
    #[serde(default)]
    pub at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeEvent {
    WorkOff,
    WorkOn,
    Removed,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize)]
pub struct NoticeResponse {
    /// `recorded`, or `unchanged` when the server already knew.
    pub result: &'static str,
}

fn works_in_a_profile(mode: Option<&str>) -> bool {
    matches!(
        mode,
        Some(android_privacy::BYOD) | Some(android_privacy::COPE)
    )
}

/// `POST /device/v1/work-profile/notice-key`: a new notice key for this device's personal side.
/// Only for devices enrolled with a work profile; the two newest keys stay valid.
pub async fn notice_key(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    body: Option<Json<NoticeKeyRequest>>,
) -> ApiResult<Json<NoticeKeyResponse>> {
    let given = body.and_then(|Json(b)| b.key);
    if let Some(k) = &given {
        if !acceptable_key(k) {
            return Err(ApiError::BadRequest(
                "key must be mdmwpn_ and 32 to 120 letters, digits, - or _".into(),
            ));
        }
    }
    let mut tx = st.pool.begin().await?;
    let mode: Option<String> =
        sqlx::query_scalar("SELECT management_mode FROM devices WHERE id = $1")
            .bind(dev.id)
            .fetch_one(&mut *tx)
            .await?;
    if !works_in_a_profile(mode.as_deref()) {
        return Err(ApiError::Conflict(
            "only a device with a work profile has a personal side to tell".into(),
        ));
    }
    let made = given.is_none();
    let key = given.unwrap_or_else(|| secrets::generate_secret(KEY_PREFIX));
    let kid =
        match work_profile::add_key(&mut tx, dev.tenant_id, dev.id, &secrets::hash_secret(&key))
            .await
        {
            Ok(kid) => kid,
            // The same key registered twice (a retry): it is already there.
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                return Err(ApiError::Conflict(
                    "this notice key is registered already".into(),
                ))
            }
            Err(e) => return Err(e.into()),
        };
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "work_profile.notice_key",
        &format!("device:{}", dev.id),
        json!({ "kid": kid, "made_by": if made { "server" } else { "device" } }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(NoticeKeyResponse {
        key: made.then_some(key),
        kid,
    }))
}

/// `POST /device/v1/work-profile/notice`: work apps off or on, or the profile removed, sent with
/// a profile notice key. Outside the device gate: the key is the only credential it takes.
pub async fn notice(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(n): Json<Notice>,
) -> ApiResult<Json<NoticeResponse>> {
    let key = bearer(&headers).ok_or(ApiError::Unauthorized)?;
    if !key.starts_with(KEY_PREFIX) {
        return Err(ApiError::Unauthorized);
    }
    let owner = work_profile::find_key(&st.pool, &secrets::hash_secret_all(key))
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let now = Utc::now();
    let at =
        n.at.filter(|t| *t <= now + FUTURE_SLACK)
            .unwrap_or(now)
            .min(now);
    let actor = format!("device:{}/personal", owner.device_id);
    let target = format!("device:{}", owner.device_id);
    let tenant = owner.tenant_id;
    mdm_db::tenant_scope::scope(tenant, async move {
        if owner.status == "retired" {
            return Ok(Json(NoticeResponse { result: "unchanged" }));
        }
        let mut tx = st.pool.begin().await?;
        let result = match n.event {
            NoticeEvent::WorkOff => {
                if work_profile::set_work_off(&mut tx, owner.device_id, at).await? {
                    audit::append(&mut tx, tenant, &actor, "work_profile.work_off", &target, json!({ "at": at, "kid": owner.kid })).await?;
                    "recorded"
                } else {
                    "unchanged"
                }
            }
            NoticeEvent::WorkOn => match work_profile::clear_work_off(&mut tx, owner.device_id).await? {
                Some(since) => {
                    audit::append(&mut tx, tenant, &actor, "work_profile.work_on", &target, json!({ "at": at, "off_since": since, "kid": owner.kid })).await?;
                    "recorded"
                }
                None => "unchanged",
            },
            NoticeEvent::Removed => {
                // Never for COPE or fully managed: the person can't remove management alone, so a
                // `removed` notice there is wrong and only audited.
                if owner.management_mode.as_deref() != Some(android_privacy::BYOD) {
                    audit::append(&mut tx, tenant, &actor, "work_profile.removal_refused", &target, json!({ "kid": owner.kid, "management_mode": owner.management_mode })).await?;
                    "unchanged"
                } else {
                    work_profile::mark_removed(&mut tx, owner.device_id).await?;
                    crate::retire(
                        &mut tx,
                        tenant,
                        owner.device_id,
                        &actor,
                        json!({ "reason": "person_removed_work_profile", "at": at, "kid": owner.kid }),
                    )
                    .await?;
                    work_profile::revoke_keys(&mut tx, owner.device_id).await?;
                    "recorded"
                }
            }
            NoticeEvent::Unknown => {
                return Err(ApiError::BadRequest(
                    "event must be work_off, work_on or removed".into(),
                ))
            }
        };
        tx.commit().await?;
        Ok(Json(NoticeResponse { result }))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_events_are_kept_apart() {
        let n: Notice = serde_json::from_str(r#"{"event":"paused_forever"}"#).unwrap();
        assert_eq!(n.event, NoticeEvent::Unknown);
        let n: Notice =
            serde_json::from_str(r#"{"event":"work_off","at":"2026-12-14T08:00:00Z","x":1}"#)
                .unwrap();
        assert_eq!(n.event, NoticeEvent::WorkOff);
        assert!(n.at.is_some());
    }

    #[test]
    fn keys_from_devices_are_checked() {
        assert!(acceptable_key(&format!("mdmwpn_{}", "a".repeat(32))));
        assert!(acceptable_key(&secrets::generate_secret(KEY_PREFIX)));
        assert!(!acceptable_key(&format!("mdmwpn_{}", "a".repeat(31))));
        assert!(!acceptable_key(&format!("mdmdev_{}", "a".repeat(40))));
        assert!(!acceptable_key(&format!("mdmwpn_{} x", "a".repeat(40))));
        assert!(!acceptable_key(&format!("mdmwpn_{}", "a".repeat(200))));
    }

    #[test]
    fn only_work_profiles_get_keys() {
        assert!(works_in_a_profile(Some("byod_work_profile")));
        assert!(works_in_a_profile(Some("cope_work_profile")));
        assert!(!works_in_a_profile(Some("fully_managed")));
        assert!(!works_in_a_profile(None));
    }
}
