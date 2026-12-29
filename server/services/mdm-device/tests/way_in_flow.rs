// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Starting without `MDM_ADMIN_TOKENS` (docs/design/role-based-access-control-for-admins.md,
//! "Starting without a bootstrap token"): fine while the first-run wizard is open or an Owner or the
//! emergency account can sign in, refused with the reason when nobody could, and never an open door.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use mdm_api::{otp, way_in, wizard, AppState};
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const PASSWORD: &str = "correct horse battery";

async fn pool(opts: PgPoolOptions, connect: PgConnectOptions) -> PgPool {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap()
}

fn state(pool: &PgPool, kek: &mdm_signer::Kek, tokens: &[&str]) -> AppState {
    let tokens: Vec<String> = tokens.iter().map(|t| t.to_string()).collect();
    AppState::new(pool.clone(), DEFAULT_TENANT_ID, &tokens).with_kek(kek.clone())
}

fn kek() -> mdm_signer::Kek {
    mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap()
}

async fn call(
    st: &AppState,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let r = r.body(Body::from(body.to_string())).unwrap();
    let resp = mdm_api::router(st.clone()).oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn code(secret: &str) -> String {
    let step = chrono::Utc::now().timestamp() / otp::TOTP_STEP;
    otp::hotp(
        &otp::base32_decode(secret).unwrap(),
        step as u64,
        otp::DIGITS,
    )
}

/// An installation from before, with a device group: the wizard isn't offered.
async fn existing(pool: &PgPool) {
    sqlx::query("INSERT INTO device_groups (id, tenant_id, name) VALUES ($1, $2, 'Office')")
        .bind(uuid::Uuid::new_v4())
        .bind(DEFAULT_TENANT_ID)
        .execute(pool)
        .await
        .unwrap();
}

async fn owner(st: &AppState) {
    let (s, v) = call(
        st,
        Method::POST,
        "/api/v1/users",
        Some(ADMIN),
        json!({"username": "ana", "role": "owner", "password": PASSWORD}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_new_installation_starts_with_the_wizard(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool(opts, connect).await;
    let st = state(&pool, &kek(), &[]);
    let opened = wizard::open(&st, None, false).await.unwrap();
    assert!(matches!(opened, wizard::Opened::NewCode(_)));
    way_in::check(&st).await.unwrap();

    // Nobody is let in without a credential, nor with an empty one.
    for bearer in [None, Some(""), Some(ADMIN)] {
        let (s, _) = call(&st, Method::GET, "/api/v1/me", bearer, json!({})).await;
        assert_ne!(s, StatusCode::OK);
    }

    // Without the KEK the account the wizard makes couldn't sign in.
    let st = AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[]);
    wizard::open(&st, None, false).await.unwrap();
    let e = way_in::check(&st).await.unwrap_err().to_string();
    assert!(e.contains("MDM_KEK"), "{e}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_owner_account_is_enough(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool(opts, connect).await;
    let kek = kek();
    existing(&pool).await;
    let without = state(&pool, &kek, &[]);
    let opened = wizard::open(&without, None, false).await.unwrap();
    assert!(matches!(opened, wizard::Opened::Closed(_)));
    let e = way_in::check(&without).await.unwrap_err().to_string();
    assert!(e.contains("MDM_ADMIN_TOKENS"), "{e}");

    let with = state(&pool, &kek, &[ADMIN]);
    way_in::check(&with).await.unwrap();
    owner(&with).await;
    way_in::check(&without).await.unwrap();

    // Another role isn't enough, nor is a disabled account.
    for change in [
        "UPDATE admin_users SET role = 'admin'",
        "UPDATE admin_users SET role = 'owner', disabled_at = now()",
    ] {
        sqlx::query(change).execute(&pool).await.unwrap();
        assert!(way_in::check(&without).await.is_err(), "{change}");
    }

    // One that must use its security key needs the console's address for it.
    sqlx::query("UPDATE admin_users SET disabled_at = NULL, require_phishing_resistant = true")
        .execute(&pool)
        .await
        .unwrap();
    way_in::check(&without).await.unwrap();
    sqlx::query(
        "INSERT INTO user_factors (id, tenant_id, user_id, kind, label, counter, credential_id, public_key, confirmed)
         SELECT gen_random_uuid(), tenant_id, id, 'webauthn', 'Key', 0, 'AA', '\\x00', true FROM admin_users",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(way_in::check(&without).await.is_err());
    let keys = without.with_console_url("https://mdm.example").unwrap();
    way_in::check(&keys).await.unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_emergency_account_is_enough_and_stays(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool(opts, connect).await;
    let kek = kek();
    let with = state(&pool, &kek, &[ADMIN]);
    owner(&with).await;
    let login = json!({"username": "ana", "password": PASSWORD});
    let (_, l) = call(&with, Method::POST, "/api/v1/auth/login", None, login).await;
    let secret = l["enroll"]["secret"].as_str().unwrap().to_string();
    let verify = json!({"challenge": l["challenge"], "kind": "totp", "code": code(&secret)});
    let (s, v) = call(
        &with,
        Method::POST,
        "/api/v1/auth/login/verify",
        None,
        verify,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ana = v["token"].as_str().unwrap().to_string();
    let factor = || async {
        // Codes count once.
        sqlx::query("UPDATE user_factors SET counter = 0")
            .execute(&pool)
            .await
            .unwrap();
        json!({"kind": "totp", "code": code(&secret)})
    };
    let body = json!({"username": "emergency", "second_factor": factor().await});
    let (s, v) = call(&with, Method::POST, "/api/v1/break-glass", Some(&ana), body).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // The token is taken out, and later the last Owner account goes (here by hand).
    let without = state(&pool, &kek, &[]);
    sqlx::query("UPDATE admin_users SET disabled_at = now() WHERE username = 'ana'")
        .execute(&pool)
        .await
        .unwrap();
    way_in::check(&without).await.unwrap();
    // It needs no KEK.
    way_in::check(&AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[]))
        .await
        .unwrap();

    // It is the only way in now, so it can't be removed; with an Owner account it can.
    sqlx::query("UPDATE admin_users SET disabled_at = NULL, role = 'admin' WHERE username = 'ana'")
        .execute(&pool)
        .await
        .unwrap();
    let remove = |f: Value| {
        call(
            &without,
            Method::DELETE,
            "/api/v1/break-glass",
            Some(&ana),
            json!({ "second_factor": f }),
        )
    };
    let (s, e) = remove(factor().await).await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    sqlx::query("UPDATE admin_users SET role = 'owner' WHERE username = 'ana'")
        .execute(&pool)
        .await
        .unwrap();
    let (s, e) = remove(factor().await).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    way_in::check(&without).await.unwrap();
}
