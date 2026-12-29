// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signing in the command line from the browser (`mydmctl login --sso`;
//! docs/design/role-based-access-control-for-admins.md, "Build spec: signing in the command line";
//! security path). The command line asks with the hash of a secret it keeps ([`start`]) and shows a
//! code; the person, signed in to the console in whatever way they always do, compares the code and
//! approves ([`decide`]); the command line proves it has the secret and gets a console session with the
//! approver's role and device groups, once ([`collect`]). Knowing the link or the code gives nothing.
//! The emergency account, tokens, a session with another account's rights
//! (`impersonate::refused`) and a command line's own session approve nothing.

use crate::answers::Items;
use crate::rbac::{actor, PRINCIPAL};
use crate::{break_glass, AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use mdm_core::secrets;
use mdm_core::signin::{display_code, normalize_code, REQUEST_MINUTES};
use mdm_db::{audit, cli_signin as db};
use mdm_http::{check_len, guard, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// How often the command line should ask (seconds).
const INTERVAL_SECS: i64 = 3;

/// The client's address as the shield worked it out.
type Client = Option<Extension<guard::Context>>;

fn address(client: &Client) -> Option<String> {
    client
        .as_ref()
        .and_then(|c| c.ip)
        .map(|ip| ip.to_canonical().to_string())
}

/// What a command line says about itself, made fit to show: no control characters and nothing that
/// changes the direction of the text around it.
fn claim(field: &str, v: Option<&str>) -> ApiResult<Option<String>> {
    check_len(field, v, 200)?;
    Ok(v.map(|v| {
        v.chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
            .collect::<String>()
            .trim()
            .to_string()
    })
    .filter(|v| !v.is_empty()))
}

#[derive(Deserialize)]
pub struct StartCliSignIn {
    /// SHA-256 (hex) of the secret the command line keeps for [`collect`].
    verifier_sha256: String,
    /// Name of the computer, as it says itself.
    #[serde(default)]
    hostname: Option<String>,
    /// Its operating system.
    #[serde(default)]
    system: Option<String>,
    /// Version of the command line.
    #[serde(default)]
    version: Option<String>,
}

#[derive(Serialize)]
pub struct CliSignInStarted {
    id: Uuid,
    /// Shown in the terminal, compared (or typed) on the console's page.
    code: String,
    /// The console's address (`MDM_CONSOLE_URL`), when the server knows it.
    console_url: Option<String>,
    expires_at: DateTime<Utc>,
    interval_secs: i64,
}

/// Ask for a sign-in of the command line, to be approved in the console.
pub async fn start(
    State(st): State<AppState>,
    client: Client,
    Json(b): Json<StartCliSignIn>,
) -> ApiResult<(StatusCode, Json<CliSignInStarted>)> {
    if !crate::settings::values(&st)
        .await?
        .bool("auth.command_line_sign_in")
    {
        return Err(ApiError::Forbidden {
            code: "command_line_sign_in_off",
            message: "signing in the command line from the console is turned off in the settings",
        });
    }
    let verifier = b.verifier_sha256.to_ascii_lowercase();
    if verifier.len() != 64 || !verifier.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest(
            "`verifier_sha256` must be a SHA-256 in hexadecimal".into(),
        ));
    }
    let hostname = claim("hostname", b.hostname.as_deref())?;
    let system = claim("system", b.system.as_deref())?;
    let version = claim("version", b.version.as_deref())?;
    let address = address(&client);
    let run = async {
        let mut tx = st.pool.begin().await?;
        let r = db::start(
            &mut tx,
            st.tenant_id,
            &db::NewRequest {
                verifier_hash: &verifier,
                hostname: hostname.as_deref(),
                system: system.as_deref(),
                version: version.as_deref(),
                address: address.as_deref(),
                minutes: REQUEST_MINUTES,
            },
        )
        .await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(r)
    };
    let r = mdm_db::tenant_scope::scope(st.tenant_id, run)
        .await?
        .ok_or_else(|| {
            ApiError::TooManyRequests(
                "too many command lines are waiting to be signed in; try again in a few minutes"
                    .into(),
            )
        })?;
    Ok((
        StatusCode::CREATED,
        Json(CliSignInStarted {
            id: r.id,
            code: display_code(&r.code),
            console_url: st.webauthn_rp.as_ref().map(|rp| rp.origin.clone()),
            expires_at: r.expires_at,
            interval_secs: INTERVAL_SECS,
        }),
    ))
}

#[derive(Deserialize)]
pub struct CollectCliSignIn {
    id: Uuid,
    /// The secret whose hash started the request.
    verifier: String,
}

#[derive(Serialize)]
pub struct CliSignInState {
    /// `pending`, `approved` (with the session), `denied`, `expired` or `used`.
    status: &'static str,
    /// The console session, in this answer only.
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    /// When that session ends.
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<DateTime<Utc>>,
}

/// Why nothing is handed out: an answer that tells nothing, or an ordinary error.
pub enum Refused {
    Unrecognised,
    Error(ApiError),
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        match self {
            Refused::Unrecognised => guard::unrecognised(),
            Refused::Error(e) => e.into_response(),
        }
    }
}

/// Whether the sign-in was approved; hands out its session, once. An unknown request and a wrong
/// verifier get the same bare 404 as any unrecognised caller.
pub async fn collect(
    State(st): State<AppState>,
    Json(b): Json<CollectCliSignIn>,
) -> Result<Json<CliSignInState>, Refused> {
    match mdm_db::tenant_scope::scope(st.tenant_id, collect_checked(&st, &b)).await {
        Ok(Some(s)) => Ok(Json(s)),
        Ok(None) => Err(Refused::Unrecognised),
        Err(e) => Err(Refused::Error(e)),
    }
}

async fn collect_checked(st: &AppState, b: &CollectCliSignIn) -> ApiResult<Option<CliSignInState>> {
    let state = |status| {
        Ok(Some(CliSignInState {
            status,
            token: None,
            expires_at: None,
        }))
    };
    if b.verifier.len() > 200 {
        return Ok(None);
    }
    let hash = secrets::sha256_hex(b.verifier.as_bytes());
    let hours = crate::settings::values(st).await?.int("auth.session_hours");
    let mut tx = st.pool.begin().await?;
    let Some(r) = db::held(&mut tx, st.tenant_id, b.id, &hash).await? else {
        return Ok(None);
    };
    let by = match r.status.as_str() {
        "denied" => return state("denied"),
        "collected" => return state("used"),
        _ if r.expired => return state("expired"),
        "pending" => return state("pending"),
        _ => match r.approved_by {
            Some(by) => by,
            None => return state("expired"),
        },
    };
    let token = secrets::generate_secret("mdmses");
    let expires = Utc::now() + Duration::hours(hours);
    let Some(s) = db::collect(
        &mut tx,
        st.tenant_id,
        b.id,
        by,
        &secrets::hash_secret(&token),
        expires,
    )
    .await?
    else {
        // Whoever approved is signed out by now.
        return state("expired");
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &format!("user:{}", s.display),
        "admin.sign_in",
        &format!("session:{}", s.id),
        json!({"method": "command_line", "subject": s.subject, "role": s.role, "request": b.id,
               "approved_by_session": by, "hostname": r.hostname, "address": r.address}),
    )
    .await?;
    tx.commit().await?;
    Ok(Some(CliSignInState {
        status: "approved",
        token: Some(token),
        expires_at: Some(s.expires_at),
    }))
}

/// The signed-in person's session and subject. Tokens and the emergency account are refused here, a
/// session with another account's rights before the handler runs (`impersonate::refused`).
async fn person(st: &AppState) -> ApiResult<(Uuid, String)> {
    break_glass::normal_account(st).await?;
    PRINCIPAL
        .try_with(|p| Some((p.session_id?, p.subject.clone()?)))
        .ok()
        .flatten()
        .ok_or(ApiError::Unauthorized)
}

/// A command line that asks to be signed in.
#[derive(Serialize)]
pub struct CliSignInRequest {
    code: String,
    /// What it says about itself: name, operating system and version of `mydmctl`.
    hostname: Option<String>,
    system: Option<String>,
    version: Option<String>,
    /// The address the server saw it at.
    address: Option<String>,
    /// Whether the caller comes from that address too; `null` when either is not known.
    same_address: Option<bool>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    /// How long the session it gets lasts at most (hours).
    session_hours: i64,
}

/// The command line that shows this code and waits for approval.
pub async fn request(
    State(st): State<AppState>,
    client: Client,
    Path(code): Path<String>,
) -> ApiResult<Json<CliSignInRequest>> {
    person(&st).await?;
    let code = normalize_code(&code).ok_or(ApiError::NotFound)?;
    let r = db::pending(&st.pool, st.tenant_id, &code)
        .await?
        .ok_or(ApiError::NotFound)?;
    let same_address = match (&r.address, address(&client)) {
        (Some(a), Some(b)) => Some(*a == b),
        _ => None,
    };
    Ok(Json(CliSignInRequest {
        code: display_code(&r.code),
        hostname: r.hostname,
        system: r.system,
        version: r.version,
        address: r.address,
        same_address,
        created_at: r.created_at,
        expires_at: r.expires_at,
        session_hours: crate::settings::values(&st)
            .await?
            .int("auth.session_hours"),
    }))
}

#[derive(Deserialize)]
pub struct DecideCliSignIn {
    /// `true` signs that command line in with the caller's own rights; `false` refuses it.
    approve: bool,
}

/// Approve or deny the command line that shows this code.
pub async fn decide(
    State(st): State<AppState>,
    client: Client,
    Path(code): Path<String>,
    Json(b): Json<DecideCliSignIn>,
) -> ApiResult<StatusCode> {
    let (session, _) = person(&st).await?;
    if b.approve && db::is_cli_session(&st.pool, st.tenant_id, session).await? {
        return Err(ApiError::Forbidden {
            code: "command_line_session",
            message: "a command line can't sign in another one: approve in the console",
        });
    }
    let code = normalize_code(&code).ok_or(ApiError::NotFound)?;
    let mut tx = st.pool.begin().await?;
    let r = db::decide(&mut tx, st.tenant_id, &code, session, b.approve)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        if b.approve {
            "cli_sign_in.approved"
        } else {
            "cli_sign_in.denied"
        },
        &format!("cli_sign_in:{}", r.id),
        json!({"hostname": r.hostname, "system": r.system, "address": r.address,
               "decided_from": address(&client), "session": session}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The caller's own command lines that are signed in now.
pub async fn sessions(State(st): State<AppState>) -> ApiResult<Json<Items<db::CliSession>>> {
    let (_, subject) = person(&st).await?;
    Ok(Json(Items {
        items: db::sessions(&st.pool, st.tenant_id, &subject).await?,
    }))
}

/// Sign out one of the caller's own command lines.
pub async fn end(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let (_, subject) = person(&st).await?;
    let mut tx = st.pool.begin().await?;
    if !db::end(&mut tx, st.tenant_id, &subject, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "cli_sign_in.ended",
        &format!("session:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_are_fit_to_show() {
        let c = |s: &str| claim("hostname", Some(s)).unwrap();
        assert_eq!(c(" ana-pc\u{1b}[31m\n ").as_deref(), Some("ana-pc[31m"));
        assert_eq!(c("a\u{202e}b\u{2066}c").as_deref(), Some("abc"));
        assert_eq!(c("\u{7}"), None);
        assert!(claim("hostname", Some(&"x".repeat(201))).is_err());
    }
}
