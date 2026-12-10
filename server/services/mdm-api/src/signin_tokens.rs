// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Hardware OTP tokens for second factors at the OS sign-in (contract §35.8;
//! docs/design/identity-sso-and-sign-in-security.md, "Add a hardware HOTP or TOTP token"). An
//! admin imports the vendor's seed file, assigns a token to a device user by serial number, and
//! the person confirms it in the tray with one code (`POST /device/v1/factors` with `serial`).
//! Seeds are sealed under the KEK at once and never shown, returned, logged or audited.
//!
//! - `GET /api/v1/signin-tokens?q=&retired=` (`user.view`): tokens with their state
//!   (`available`, `assigned`, `in_use`, `retired`) and user.
//! - `POST /api/v1/signin-tokens/import` (`end_user.tokens.import`: Owner, Admin) with
//!   `{format: csv|pskc, data, preshared_key?, password?, dry_run?}`: what was imported and what
//!   was skipped, with reasons.
//! - `POST /api/v1/signin-tokens/{id}/assign` `{end_user_id}`, `.../unassign`, `.../retire`
//!   `{reason}` (`end_user.factors.manage`). A token in use is neither unassigned nor retired:
//!   reset its factor first, so a person never loses a factor without the audited reset.

use crate::answers::Items;
use crate::rbac::actor;
use crate::token_import::{self, Keys, Skipped};
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    Json,
};
use mdm_db::{audit, end_users, signin_factors as db};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// The largest seed file accepted (a few thousand tokens).
const MAX_FILE: usize = 4 * 1024 * 1024;
const MAX_TOKENS: usize = 20_000;

fn kek(st: &AppState) -> ApiResult<&mdm_signer::Kek> {
    Ok(&st
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("hardware tokens need MDM_KEK on the server".into()))?
        .kek)
}

#[derive(Serialize)]
pub struct TokenView {
    #[serde(flatten)]
    pub row: db::TokenRow,
    pub state: &'static str,
}

fn view(row: db::TokenRow) -> TokenView {
    TokenView {
        state: db::token_state(&row),
        row,
    }
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub retired: bool,
    #[serde(default)]
    pub limit: Option<i64>,
}

/// `GET /api/v1/signin-tokens`
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Items<TokenView>>> {
    check_len("q", q.q.as_deref(), 100)?;
    let rows = db::tokens(
        &st.pool,
        st.tenant_id,
        q.q.as_deref().filter(|s| !s.trim().is_empty()),
        q.retired,
        q.limit.unwrap_or(500).clamp(1, 5000),
    )
    .await?;
    Ok(Json(Items {
        items: rows.into_iter().map(view).collect(),
    }))
}

#[derive(Deserialize)]
pub struct ImportBody {
    /// `csv` or `pskc`.
    pub format: String,
    pub data: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Serialize)]
pub struct ImportResult {
    pub dry_run: bool,
    /// Serials imported (or that would be).
    pub imported: Vec<String>,
    pub skipped: Vec<Skipped>,
}

/// `POST /api/v1/signin-tokens/import`
pub async fn import(
    State(st): State<AppState>,
    Json(b): Json<ImportBody>,
) -> ApiResult<Json<ImportResult>> {
    if b.data.len() > MAX_FILE {
        return Err(ApiError::BadRequest("the file is larger than 4 MB".into()));
    }
    check_len("preshared_key", b.preshared_key.as_deref(), 128)?;
    check_len("password", b.password.as_deref(), 256)?;
    let keys = Keys {
        preshared_key: b.preshared_key.as_deref().filter(|s| !s.is_empty()),
        password: b.password.as_deref().filter(|s| !s.is_empty()),
    };
    let read = match b.format.as_str() {
        "csv" => token_import::read_csv(&b.data),
        "pskc" => token_import::read_pskc(&b.data, &keys),
        _ => {
            return Err(ApiError::BadRequest(
                "`format` must be `csv` or `pskc`".into(),
            ))
        }
    };
    let (seeds, mut skipped) = read.map_err(ApiError::BadRequest)?;
    if seeds.len() > MAX_TOKENS {
        return Err(ApiError::BadRequest(format!(
            "more than {MAX_TOKENS} tokens in one file; split it"
        )));
    }
    // Serials already known (here or twice in the file) are skipped, never overwritten.
    let serials: Vec<String> = seeds.iter().map(|s| s.serial.clone()).collect();
    let existing: std::collections::HashSet<String> =
        db::existing_serials(&st.pool, st.tenant_id, &serials)
            .await?
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();
    let mut seen = std::collections::HashSet::new();
    let mut fresh = vec![];
    for s in seeds {
        let key = s.serial.to_lowercase();
        if existing.contains(&key) {
            skipped.push(Skipped {
                serial: s.serial,
                reason: "already imported".into(),
            });
        } else if !seen.insert(key) {
            skipped.push(Skipped {
                serial: s.serial,
                reason: "twice in the file".into(),
            });
        } else {
            fresh.push(s);
        }
    }
    let mut imported = vec![];
    if b.dry_run {
        imported = fresh.into_iter().map(|s| s.serial).collect();
        return Ok(Json(ImportResult {
            dry_run: true,
            imported,
            skipped,
        }));
    }
    let kek = kek(&st)?;
    let by = actor();
    let mut tx = st.pool.begin().await?;
    for s in fresh {
        let id = Uuid::now_v7();
        let sealed = kek.seal(&db::token_aad(id), s.secret.as_bytes());
        let ok = db::insert_token(
            &mut tx,
            &db::NewToken {
                id,
                tenant_id: st.tenant_id,
                serial: &s.serial,
                kind: s.kind,
                model: &s.model,
                secret_sealed: &sealed,
                counter: s.counter,
                imported_by: &by,
            },
        )
        .await?;
        if ok {
            imported.push(s.serial);
        } else {
            skipped.push(Skipped {
                serial: s.serial,
                reason: "already imported".into(),
            });
        }
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &by,
        "signin_token.imported",
        "signin_tokens",
        json!({"format": b.format, "count": imported.len(), "skipped": skipped.len(),
               "serials": imported}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(ImportResult {
        dry_run: false,
        imported,
        skipped,
    }))
}

async fn locked(tx: &mut sqlx::PgConnection, st: &AppState, id: Uuid) -> ApiResult<db::TokenRow> {
    db::token_row(tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)
}

fn in_use(t: &db::TokenRow) -> ApiResult<()> {
    if db::token_state(t) == "in_use" {
        return Err(ApiError::Conflict(
            "the token is in use as a sign-in factor: reset that factor first".into(),
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct AssignBody {
    pub end_user_id: Uuid,
}

/// `POST /api/v1/signin-tokens/{id}/assign`
pub async fn assign(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<AssignBody>,
) -> ApiResult<Json<TokenView>> {
    let user = end_users::get(&st.pool, st.tenant_id, b.end_user_id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("unknown device user".into()))?;
    let by = actor();
    let mut tx = st.pool.begin().await?;
    let t = locked(&mut tx, &st, id).await?;
    if t.token.retired_at.is_some() {
        return Err(ApiError::Conflict("the token is retired".into()));
    }
    if t.token.end_user_id.is_some_and(|u| u != user.id) {
        return Err(ApiError::Conflict(
            "the token is assigned to someone else: unassign it first".into(),
        ));
    }
    db::assign_token(&mut tx, id, Some(user.id), &by).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &by,
        "signin_token.assigned",
        &format!("signin_token:{id}"),
        json!({"serial": t.token.serial, "end_user_id": user.id}),
    )
    .await?;
    let t = locked(&mut tx, &st, id).await?;
    tx.commit().await?;
    Ok(Json(view(t)))
}

/// `POST /api/v1/signin-tokens/{id}/unassign`
pub async fn unassign(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TokenView>> {
    let by = actor();
    let mut tx = st.pool.begin().await?;
    let t = locked(&mut tx, &st, id).await?;
    in_use(&t)?;
    if t.token.end_user_id.is_none() {
        tx.commit().await?;
        return Ok(Json(view(t)));
    }
    db::assign_token(&mut tx, id, None, &by).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &by,
        "signin_token.unassigned",
        &format!("signin_token:{id}"),
        json!({"serial": t.token.serial, "end_user_id": t.token.end_user_id}),
    )
    .await?;
    let t = locked(&mut tx, &st, id).await?;
    tx.commit().await?;
    Ok(Json(view(t)))
}

#[derive(Deserialize)]
pub struct RetireBody {
    pub reason: String,
}

/// `POST /api/v1/signin-tokens/{id}/retire`: lost, broken or returned; its seed is erased.
pub async fn retire(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<RetireBody>,
) -> ApiResult<Json<TokenView>> {
    let reason = b.reason.trim();
    if !(3..=500).contains(&reason.chars().count()) {
        return Err(ApiError::BadRequest(
            "`reason` is required (3-500 characters)".into(),
        ));
    }
    let by = actor();
    let mut tx = st.pool.begin().await?;
    let t = locked(&mut tx, &st, id).await?;
    if t.token.retired_at.is_some() {
        return Err(ApiError::Conflict("the token is retired already".into()));
    }
    in_use(&t)?;
    db::retire_token(&mut tx, id, &by, reason).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &by,
        "signin_token.retired",
        &format!("signin_token:{id}"),
        json!({"serial": t.token.serial, "reason": reason}),
    )
    .await?;
    let t = locked(&mut tx, &st, id).await?;
    tx.commit().await?;
    Ok(Json(view(t)))
}
