// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! User settings sync, the device side: `/device/v1/user-sync/*` (docs/contracts/v1.md §36.3,
//! §36.4; docs/design/user-settings-sync.md, "Policy, server, API and RBAC"; types in
//! `mdm_core::user_sync::wire`).
//!
//! The server stores what devices send without being able to open it: a vault header (wrapped
//! keys) and items sealed with keys only the person's devices derive. It checks what it can see:
//! that the OS account is linked to a device user, versions (compare-and-set), sizes and the
//! limits, and the header's format and key derivation floors.
//!
//! Rules:
//! - A device that has a live certificate must call with it (as user sign-in, §23); the bearer
//!   credential alone serves only devices without one until mTLS is mandatory.
//! - Every request names the OS account; unknown or unlinked accounts get `404`.
//! - Linking, the header and uploads need `desktop.user_sync@1` / `android.user_sync@1` on in
//!   the device's policy. Pulling, unlinking and a reset don't, so a person can always read and
//!   delete their own data.
//! - A batch that would pass a limit is refused whole.
//! - Items are not audited one by one (that would log the person's activity): daily counts are
//!   kept per person, and links, header changes, resets and refusals are audited.

use crate::user_signin::{self, Checked, PeerCert};
use crate::{AppState, AuthedDevice};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{SecondsFormat, Utc};
use mdm_core::secrets;
use mdm_core::user_sync::crypto::VaultHeader;
use mdm_core::user_sync::wire::{
    normalize_link_code, stored_size, valid_item_id, valid_os_account, ChangeResult, LinkRequest,
    LinkResponse, PullResponse, PushRequest, PushResponse, PutVault, PutVaultResponse, Usage,
    VaultResponse, WireItem, MAX_PULL,
};
use mdm_core::user_sync::FORMAT;
use mdm_db::{audit, devices, user_signin as signin_db, user_sync as db};
use mdm_http::{ApiError, ApiResult};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use uuid::Uuid;

/// Setting types that turn sync on.
pub const SETTING_DESKTOP: &str = "desktop.user_sync@1";
pub const SETTING_ANDROID: &str = "android.user_sync@1";
/// Largest request body of an upload: the largest batch setting (16 MiB) in base64 with room
/// for the JSON around it.
pub const MAX_BODY: usize = 24 * 1024 * 1024;
fn on() -> bool {
    true
}

/// Largest vault header the server keeps.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// The parts of the sync setting the server reads.
#[derive(Debug, Clone, Deserialize)]
struct Setting {
    /// On unless the policy says otherwise (the schema's default, as the agents read it).
    #[serde(default = "on")]
    enabled: bool,
    /// `primary_user` (default) or `any_user`.
    #[serde(default)]
    who: Option<String>,
}

async fn setting(
    st: &AppState,
    tenant_id: Uuid,
    dev: &devices::Device,
) -> ApiResult<Option<Setting>> {
    Ok(
        user_signin::merged_setting(st, tenant_id, dev, SETTING_DESKTOP, SETTING_ANDROID)
            .await?
            .and_then(|v| serde_json::from_value::<Setting>(v).ok())
            .filter(|s| s.enabled),
    )
}

/// Server-side limits, in bytes.
struct Limits {
    per_user_mb: i64,
    total_bytes: i64,
    item_bytes: i64,
    batch_bytes: i64,
    items: i64,
    kdf_m_kib: u32,
}

async fn limits(st: &AppState, tenant_id: Uuid) -> ApiResult<Limits> {
    let v = st.settings.get(&st.pool, tenant_id).await?;
    Ok(Limits {
        per_user_mb: v.int("user_sync.max_mb_per_user"),
        total_bytes: v.int("user_sync.max_total_gb") * 1024 * 1024 * 1024,
        item_bytes: v.int("user_sync.max_item_kb") * 1024,
        batch_bytes: v.int("user_sync.max_batch_kb") * 1024,
        items: v.int("user_sync.max_items_per_user"),
        kdf_m_kib: (v.int("user_sync.kdf_memory_mb") * 1024) as u32,
    })
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn check_account(os_account: &str) -> ApiResult<()> {
    if valid_os_account(os_account) {
        Ok(())
    } else {
        Err(ApiError::BadRequest("`os_account` is not valid".into()))
    }
}

async fn device_row(st: &AppState, dev: &devices::DeviceIdentity) -> ApiResult<devices::Device> {
    devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::Unauthorized)
}

/// The linked device user of an OS account on the calling device, or `404`.
async fn linked(
    st: &AppState,
    dev: &devices::DeviceIdentity,
    os_account: &str,
) -> ApiResult<db::Link> {
    check_account(os_account)?;
    let mut c = st.pool.acquire().await?;
    db::link_for(&mut c, dev.tenant_id, dev.id, os_account)
        .await?
        .ok_or(ApiError::NotFound)
}

fn link_ok(tenant: Uuid, user: Uuid, username: String) -> Json<LinkResponse> {
    let mut r = LinkResponse::only("ok");
    r.tenant_id = Some(tenant);
    r.user_id = Some(user);
    r.username = Some(username);
    Json(r)
}

/// `POST /device/v1/user-sync/link`.
pub async fn link(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Json(req): Json<LinkRequest>,
) -> ApiResult<Json<LinkResponse>> {
    user_signin::require_cert_if_issued(&st, &dev, &cert).await?;
    check_account(&req.os_account)?;
    let device = device_row(&st, &dev).await?;
    let Some(setting) = setting(&st, dev.tenant_id, &device).await? else {
        return Ok(Json(LinkResponse::only("not_allowed")));
    };
    let actor = format!("device:{}", dev.id);
    let lim = user_signin::limits(&st, dev.tenant_id).await?;
    let mut tx = st.pool.begin().await?;

    // Already linked (or made by user sign-in): answer with it.
    if let Some(l) = db::link_for(&mut tx, dev.tenant_id, dev.id, &req.os_account).await? {
        tx.commit().await?;
        return Ok(link_ok(dev.tenant_id, l.end_user_id, l.username));
    }

    let (user, username, how) = match (&req.code, &req.username, &req.password) {
        (Some(code), _, _) => {
            let hour_ago = Utc::now() - chrono::Duration::hours(1);
            if signin_db::device_failures_since(&mut tx, dev.id, hour_ago).await?
                >= lim.device_per_hour
            {
                tx.commit().await?;
                let mut r = LinkResponse::only("locked");
                r.retry_after_secs = Some(3600);
                return Ok(Json(r));
            }
            let found = match normalize_link_code(code) {
                Some(n) => {
                    db::use_link_code(
                        &mut tx,
                        dev.tenant_id,
                        &secrets::hash_secret_all(&n),
                        dev.id,
                    )
                    .await?
                }
                None => None,
            };
            let Some(user) = found else {
                signin_db::insert_event(
                    &mut tx,
                    dev.tenant_id,
                    dev.id,
                    None,
                    "(link code)",
                    "bad_credentials",
                )
                .await?;
                audit::append(
                    &mut tx,
                    dev.tenant_id,
                    &actor,
                    "user_sync.link_failed",
                    &actor,
                    json!({"os_account": req.os_account, "reason": "bad_code"}),
                )
                .await?;
                tx.commit().await?;
                return Ok(Json(LinkResponse::only("bad_credentials")));
            };
            let username: String =
                sqlx::query_scalar("SELECT username FROM end_users WHERE id = $1")
                    .bind(user)
                    .fetch_one(&mut *tx)
                    .await?;
            (user, username, "code")
        }
        (None, Some(username), Some(password)) => {
            if username.is_empty()
                || username.len() > 256
                || password.is_empty()
                || password.len() > mdm_core::user_signin::MAX_PASSWORD
            {
                return Err(ApiError::BadRequest(
                    "`username` and `password` are required".into(),
                ));
            }
            match user_signin::check_credentials(&mut tx, &dev, &lim, username, password).await? {
                Checked::Answer(a) => {
                    tx.commit().await?;
                    let mut r = LinkResponse::only(match a.0.result {
                        mdm_core::user_signin::SigninResult::Locked => "locked",
                        mdm_core::user_signin::SigninResult::NotAllowed => "disabled",
                        _ => "bad_credentials",
                    });
                    r.retry_after_secs = a.0.retry_after_secs;
                    return Ok(Json(r));
                }
                Checked::Good(c) => (c.id, c.username, "password"),
            }
        }
        _ => {
            return Err(ApiError::BadRequest(
                "give `code`, or `username` and `password`".into(),
            ))
        }
    };

    let disabled: bool =
        sqlx::query_scalar("SELECT disabled_at IS NOT NULL FROM end_users WHERE id = $1")
            .bind(user)
            .fetch_one(&mut *tx)
            .await?;
    if disabled {
        tx.commit().await?;
        return Ok(Json(LinkResponse::only("disabled")));
    }
    if setting.who.as_deref().unwrap_or("primary_user") != "any_user"
        && device.primary_user_id.is_some_and(|p| p != user)
    {
        audit::append(
            &mut tx,
            dev.tenant_id,
            &actor,
            "user_sync.link_failed",
            &actor,
            json!({"os_account": req.os_account, "end_user_id": user, "reason": "not_primary_user"}),
        )
        .await?;
        tx.commit().await?;
        return Ok(Json(LinkResponse::only("not_allowed")));
    }
    db::upsert_link(&mut tx, dev.tenant_id, dev.id, &req.os_account, user, how).await?;
    audit::append(
        &mut tx,
        dev.tenant_id,
        &actor,
        "user_sync.linked",
        &format!("end_user:{user}"),
        json!({"device_id": dev.id, "os_account": req.os_account, "by": how}),
    )
    .await?;
    tx.commit().await?;
    Ok(link_ok(dev.tenant_id, user, username))
}

#[derive(Deserialize)]
pub struct AccountQuery {
    os_account: String,
}

/// `DELETE /device/v1/user-sync/link?os_account=`.
pub async fn unlink(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Query(q): Query<AccountQuery>,
) -> ApiResult<StatusCode> {
    user_signin::require_cert_if_issued(&st, &dev, &cert).await?;
    check_account(&q.os_account)?;
    let mut tx = st.pool.begin().await?;
    let Some(user) = db::delete_link(&mut tx, dev.tenant_id, dev.id, &q.os_account).await? else {
        return Err(ApiError::NotFound);
    };
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "user_sync.unlinked",
        &format!("end_user:{user}"),
        json!({"device_id": dev.id, "os_account": q.os_account}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn usage(
    conn: &mut sqlx::PgConnection,
    st: &AppState,
    tenant_id: Uuid,
    user: Uuid,
    bytes: i64,
) -> ApiResult<Usage> {
    let lim = limits(st, tenant_id).await?;
    let mb = db::limit_mb(conn, tenant_id, user, lim.per_user_mb).await?;
    Ok(Usage {
        used: bytes,
        limit: mb * 1024 * 1024,
        server_time: now(),
    })
}

/// `GET /device/v1/user-sync/vault?os_account=`.
pub async fn get_vault(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Query(q): Query<AccountQuery>,
) -> ApiResult<Json<VaultResponse>> {
    user_signin::require_cert_if_issued(&st, &dev, &cert).await?;
    let l = linked(&st, &dev, &q.os_account).await?;
    let v = db::vault(&st.pool, dev.tenant_id, l.end_user_id).await?;
    let header = match v.as_ref().and_then(|v| v.header.clone()) {
        Some(h) => Some(
            serde_json::from_value::<VaultHeader>(h).map_err(|e| ApiError::Internal(e.into()))?,
        ),
        None => None,
    };
    let lim = limits(&st, dev.tenant_id).await?;
    let mut c = st.pool.acquire().await?;
    let usage = usage(
        &mut c,
        &st,
        dev.tenant_id,
        l.end_user_id,
        v.as_ref().map_or(0, |v| v.bytes),
    )
    .await?;
    Ok(Json(VaultResponse {
        tenant_id: dev.tenant_id,
        user_id: l.end_user_id,
        header,
        header_version: v.as_ref().map_or(0, |v| v.header_version),
        kdf_m_kib: Some(lim.kdf_m_kib),
        usage,
    }))
}

/// `PUT /device/v1/user-sync/vault`.
pub async fn put_vault(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Json(raw): Json<Value>,
) -> ApiResult<Json<PutVaultResponse>> {
    user_signin::require_cert_if_issued(&st, &dev, &cert).await?;
    let req: PutVault = serde_json::from_value(raw.clone())
        .map_err(|e| ApiError::BadRequest(format!("bad request: {e}")))?;
    let l = linked(&st, &dev, &req.os_account).await?;
    let device = device_row(&st, &dev).await?;
    if setting(&st, dev.tenant_id, &device).await?.is_none() {
        return Err(ApiError::Forbidden {
            code: "user_sync_off",
            message: "settings sync is not turned on for this device",
        });
    }
    // Keep the header exactly as sent (fields this server doesn't know included).
    let header = raw.get("header").cloned().unwrap_or(Value::Null);
    if db::header_bytes(&header) as usize > MAX_HEADER_BYTES {
        return Err(ApiError::BadRequest("the header is too large".into()));
    }
    if req.header.format != FORMAT {
        return Err(ApiError::BadRequest(format!(
            "unsupported vault format `{}`",
            req.header.format
        )));
    }
    req.header
        .kdf
        .check()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if req.header.vault_id.is_empty() || req.header.keys.is_empty() {
        return Err(ApiError::BadRequest("the header has no keys".into()));
    }

    let mut tx = st.pool.begin().await?;
    let v = db::vault_for_update(&mut tx, dev.tenant_id, l.end_user_id).await?;
    if req.base_header_version != v.header_version {
        tx.commit().await?;
        return Ok(Json(PutVaultResponse {
            result: "conflict".into(),
            header_version: v.header_version,
        }));
    }
    // A header that replaces the vault (another vault_id) must come after a reset.
    let old_id = v
        .header
        .as_ref()
        .and_then(|h| h.get("vault_id"))
        .and_then(Value::as_str);
    if old_id.is_some_and(|o| o != req.header.vault_id) {
        return Err(ApiError::Conflict(
            "a different vault exists: reset it first".into(),
        ));
    }
    let created = v.header.is_none();
    let version = db::put_header(&mut tx, &v, &header).await?;
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        if created {
            "user_sync.enabled"
        } else {
            "user_sync.password_changed"
        },
        &format!("end_user:{}", l.end_user_id),
        json!({"device_id": dev.id, "header_version": version,
               "keys": req.header.keys.iter().map(|k| &k.kid).collect::<Vec<_>>()}),
    )
    .await?;
    nudge(&mut tx, dev.tenant_id, l.end_user_id, dev.id, v.seq).await?;
    tx.commit().await?;
    Ok(Json(PutVaultResponse {
        result: "ok".into(),
        header_version: version,
    }))
}

/// `DELETE /device/v1/user-sync/vault?os_account=`: the person resets their sync data.
pub async fn reset_vault(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Query(q): Query<AccountQuery>,
) -> ApiResult<StatusCode> {
    user_signin::require_cert_if_issued(&st, &dev, &cert).await?;
    let l = linked(&st, &dev, &q.os_account).await?;
    let mut tx = st.pool.begin().await?;
    let v = db::vault_for_update(&mut tx, dev.tenant_id, l.end_user_id).await?;
    let items = db::reset(&mut tx, l.end_user_id).await?;
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "user_sync.reset",
        &format!("end_user:{}", l.end_user_id),
        json!({"device_id": dev.id, "by": "person", "items": items, "bytes": v.bytes}),
    )
    .await?;
    nudge(&mut tx, dev.tenant_id, l.end_user_id, dev.id, v.seq + 1).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct PullQuery {
    os_account: String,
    #[serde(default)]
    since: i64,
    #[serde(default)]
    limit: Option<i64>,
}

fn wire(i: db::Item) -> WireItem {
    WireItem {
        item_id: i.item_id,
        version: i.version,
        ciphertext: mdm_core::envelope::b64(&i.ciphertext),
        tombstone: i.tombstone,
        device_id: i.device_id,
        updated_at: i.updated_at.to_rfc3339_opts(SecondsFormat::Secs, true),
    }
}

/// `GET /device/v1/user-sync/items?os_account=&since=&limit=`.
pub async fn pull(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Query(q): Query<PullQuery>,
) -> ApiResult<Json<PullResponse>> {
    user_signin::require_cert_if_issued(&st, &dev, &cert).await?;
    let l = linked(&st, &dev, &q.os_account).await?;
    let limit = q.limit.unwrap_or(MAX_PULL).clamp(1, MAX_PULL);
    let v = db::vault(&st.pool, dev.tenant_id, l.end_user_id).await?;
    // A device that saw later changes than this server has: the server came back from a backup.
    // It starts over, or it would miss every change until the counter passes what it saw.
    let ahead = q.since > v.as_ref().map_or(0, |v| v.seq);
    let rows = db::pull(&st.pool, l.end_user_id, q.since.max(0), limit + 1).await?;
    let more = rows.len() as i64 > limit;
    let items: Vec<WireItem> = rows.into_iter().take(limit as usize).map(wire).collect();
    let mut c = st.pool.acquire().await?;
    // The cursor: the last change returned, or (nothing newer) the vault's counter.
    let cursor = if more {
        let last: i64 = sqlx::query_scalar(
            "SELECT seq FROM user_sync_items WHERE end_user_id = $1 AND item_id = $2",
        )
        .bind(l.end_user_id)
        .bind(&items.last().expect("more implies items").item_id)
        .fetch_one(&mut *c)
        .await?;
        last
    } else {
        v.as_ref().map_or(0, |v| v.seq).max(q.since)
    };
    if !items.is_empty() {
        db::count_day(
            &mut c,
            dev.tenant_id,
            l.end_user_id,
            0,
            items.len() as i32,
            0,
            0,
        )
        .await?;
    }
    db::touch_link(&mut *c, dev.id, &q.os_account).await?;
    let usage = usage(
        &mut c,
        &st,
        dev.tenant_id,
        l.end_user_id,
        v.as_ref().map_or(0, |v| v.bytes),
    )
    .await?;
    Ok(Json(PullResponse {
        items,
        cursor,
        more,
        complete_since: if ahead {
            q.since.saturating_add(1)
        } else {
            v.as_ref().map_or(0, |v| v.complete_since)
        },
        usage,
    }))
}

/// Decodes and checks a sealed item's layout (byte 1, key ID length, key ID, 24-byte nonce,
/// ciphertext with its 16-byte tag); the server can't check more.
fn decode_sealed(s: &str) -> Option<Vec<u8>> {
    let b = mdm_core::envelope::unb64(s)?;
    let klen = *b.get(1)? as usize;
    (b.first() == Some(&1) && klen > 0 && b.len() >= 2 + klen + 24 + 16).then_some(b)
}

fn refused(which: &str, usage: Usage) -> (StatusCode, Json<PushResponse>) {
    let status = if which == "total" {
        StatusCode::INSUFFICIENT_STORAGE
    } else {
        StatusCode::PAYLOAD_TOO_LARGE
    };
    (
        status,
        Json(PushResponse {
            result: "over_limit".into(),
            which: Some(which.into()),
            results: vec![],
            usage,
        }),
    )
}

/// `POST /device/v1/user-sync/items`.
pub async fn push(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Json(req): Json<PushRequest>,
) -> ApiResult<(StatusCode, Json<PushResponse>)> {
    user_signin::require_cert_if_issued(&st, &dev, &cert).await?;
    let l = linked(&st, &dev, &req.os_account).await?;
    let device = device_row(&st, &dev).await?;
    if setting(&st, dev.tenant_id, &device).await?.is_none() {
        return Err(ApiError::Forbidden {
            code: "user_sync_off",
            message: "settings sync is not turned on for this device",
        });
    }
    let lim = limits(&st, dev.tenant_id).await?;
    if req.changes.is_empty() {
        return Err(ApiError::BadRequest("no changes".into()));
    }
    // Shape checks first: a malformed change is the device's bug, not a limit.
    let mut decoded: Vec<Vec<u8>> = Vec::with_capacity(req.changes.len());
    let mut seen = std::collections::HashSet::new();
    let mut batch: i64 = 0;
    for c in &req.changes {
        if !valid_item_id(&c.item_id) || !seen.insert(c.item_id.as_str()) {
            return Err(ApiError::BadRequest(format!(
                "`item_id` {} is not valid or repeated",
                c.item_id
            )));
        }
        if c.base_version < 0 {
            return Err(ApiError::BadRequest("`base_version` is negative".into()));
        }
        let b = decode_sealed(&c.ciphertext).ok_or_else(|| {
            ApiError::BadRequest(format!(
                "`ciphertext` of {} is not a sealed item",
                c.item_id
            ))
        })?;
        batch += b.len() as i64;
        decoded.push(b);
    }

    let actor = format!("device:{}", dev.id);
    let mut tx = st.pool.begin().await?;
    let v = db::vault_for_update(&mut tx, dev.tenant_id, l.end_user_id).await?;
    let mut usage_now = usage(&mut tx, &st, dev.tenant_id, l.end_user_id, v.bytes).await?;
    if v.header.is_none() || req.header_version != v.header_version {
        tx.commit().await?;
        return Ok((
            StatusCode::CONFLICT,
            Json(PushResponse {
                result: "stale_vault".into(),
                which: None,
                results: vec![],
                usage: usage_now,
            }),
        ));
    }

    // What the batch would leave.
    let ids: Vec<String> = req.changes.iter().map(|c| c.item_id.clone()).collect();
    let current: HashMap<String, db::Item> = db::items_by_id(&mut tx, l.end_user_id, &ids)
        .await?
        .into_iter()
        .map(|i| (i.item_id.clone(), i))
        .collect();
    let mut bytes = v.bytes;
    let mut items = i64::from(v.items);
    for (c, b) in req.changes.iter().zip(&decoded) {
        let size = b.len() as i64 + 96;
        match current.get(&c.item_id) {
            Some(cur) if cur.version == c.base_version => bytes += size - cur.size,
            Some(_) => {}
            None if c.base_version == 0 => {
                bytes += size;
                items += 1;
            }
            None => {}
        }
    }
    let grows = bytes > v.bytes;
    let which = if decoded.iter().any(|b| b.len() as i64 > lim.item_bytes) {
        Some("item")
    } else if batch > lim.batch_bytes {
        Some("batch")
    } else if grows && bytes > usage_now.limit {
        Some("per_user")
    } else if items > lim.items && items > i64::from(v.items) {
        Some("items")
    } else if grows
        && lim.total_bytes > 0
        && db::total_bytes(&mut tx, dev.tenant_id).await? - v.bytes + bytes > lim.total_bytes
    {
        Some("total")
    } else {
        None
    };
    if let Some(which) = which {
        db::count_day(&mut tx, dev.tenant_id, l.end_user_id, 0, 0, 0, 1).await?;
        audit::append(
            &mut tx,
            dev.tenant_id,
            &actor,
            "user_sync.limit_refused",
            &format!("end_user:{}", l.end_user_id),
            json!({"device_id": dev.id, "which": which, "used": v.bytes, "would_be": bytes,
                   "limit": usage_now.limit, "changes": req.changes.len()}),
        )
        .await?;
        tx.commit().await?;
        return Ok(refused(which, usage_now));
    }

    // Compare-and-set each change.
    let mut results = Vec::with_capacity(req.changes.len());
    let mut seq = v.seq;
    let (mut stored, mut conflicts) = (0, 0);
    let (mut bytes, mut items) = (v.bytes, i64::from(v.items));
    for (c, b) in req.changes.iter().zip(decoded) {
        let cur = current.get(&c.item_id);
        let ok = match cur {
            Some(cur) => cur.version == c.base_version,
            None => c.base_version == 0,
        };
        if !ok {
            conflicts += 1;
            results.push(ChangeResult {
                item_id: c.item_id.clone(),
                result: "conflict".into(),
                version: cur.map_or(0, |i| i.version),
                current: cur.cloned().map(wire),
            });
            continue;
        }
        seq += 1;
        let size = stored_size(&c.ciphertext).max(b.len() as i64 + 96);
        let version = c.base_version + 1;
        db::store_item(
            &mut tx,
            dev.tenant_id,
            l.end_user_id,
            &c.item_id,
            version,
            &b,
            size,
            c.tombstone,
            dev.id,
            seq,
        )
        .await?;
        match cur {
            Some(cur) => bytes += size - cur.size,
            None => {
                bytes += size;
                items += 1;
            }
        }
        stored += 1;
        results.push(ChangeResult {
            item_id: c.item_id.clone(),
            result: "ok".into(),
            version,
            current: None,
        });
    }
    db::set_usage(&mut tx, l.end_user_id, bytes, items as i32, seq).await?;
    db::count_day(
        &mut tx,
        dev.tenant_id,
        l.end_user_id,
        stored,
        0,
        conflicts,
        0,
    )
    .await?;
    if stored > 0 {
        nudge(&mut tx, dev.tenant_id, l.end_user_id, dev.id, seq).await?;
    }
    tx.commit().await?;
    db::touch_link(&st.pool, dev.id, &req.os_account).await?;
    usage_now.used = bytes;
    Ok((
        StatusCode::OK,
        Json(PushResponse {
            result: "ok".into(),
            which: None,
            results,
            usage: usage_now,
        }),
    ))
}

/// Nudges the person's other devices over MQTT (in the writing transaction; contract §36.4).
async fn nudge(
    tx: &mut sqlx::PgConnection,
    tenant_id: Uuid,
    user: Uuid,
    from: Uuid,
    cursor: i64,
) -> ApiResult<()> {
    let devices: Vec<Uuid> = db::devices_of_user(tx, tenant_id, user)
        .await?
        .into_iter()
        .filter(|d| *d != from)
        .collect();
    if devices.is_empty() {
        return Ok(());
    }
    let payload = json!({"kind": "user_sync", "tenant_id": tenant_id, "device_ids": devices,
                         "cursor": cursor});
    sqlx::query("SELECT pg_notify('mdm_push', $1)")
        .bind(payload.to_string())
        .execute(tx)
        .await?;
    Ok(())
}
