// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Global server settings (PLAN.md, Configurable settings -> Global server settings page):
//! defaults, RBAC per setting, validation, version checks, audit, secrets sealed under the KEK
//! and re-wrapped after a KEK roll, environment locks, the public branding endpoint, and that
//! changed values take effect (password length, enrollment token lifetime, idle timeout).

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder().method(m).uri(uri);
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn setting<'a>(list: &'a Value, key: &str) -> &'a Value {
    list["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == key)
        .unwrap_or_else(|| panic!("{key} missing"))
}

async fn token(app: &Router, role: &str) -> String {
    let (s, t) = call(
        app,
        Method::POST,
        "/api/v1/api-tokens",
        Some(ADMIN),
        Some(json!({"name": format!("{role} token"), "role": role})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    t["token"].as_str().unwrap().to_string()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn server_settings(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek1 = mdm_signer::Kek::generate_spec("kek-1");
    let kek = mdm_signer::Kek::parse(&kek1).unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek)
        // The proxy password is also sealed for mdm-staging, to the feed-credential key.
        .with_feed_seal_key(&format!(
            "feed-1:{}",
            mdm_core::envelope::b64(&mdm_core::vault::public_key_of(&[3u8; 32]))
        ))
        .unwrap();
    let app = mdm_api::router(state);

    // Defaults keep the old constants; owners see the read-only server configuration.
    let (s, list) = call(&app, Method::GET, "/api/v1/settings", Some(ADMIN), None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let sh = setting(&list, "auth.session_hours");
    assert_eq!(
        (
            sh["value"].clone(),
            sh["source"].clone(),
            sh["version"].clone()
        ),
        (json!(12), json!("default"), json!(0))
    );
    assert_eq!(sh["edit_permission"], "setting.edit_security");
    assert_eq!(sh["can_edit"], true);
    assert!(list["server"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["env"] == "MDM_KEK" && e["value"] == "kek-1"));
    assert!(
        !list.to_string().contains(&kek1[6..]),
        "the KEK itself is never shown"
    );
    assert!(list["categories"].as_array().unwrap().len() >= 5);

    // Roles: admins change ordinary settings but not security ones; read-only changes nothing
    // and doesn't see the server configuration.
    let admin = token(&app, "admin").await;
    let ro = token(&app, "read_only").await;
    let (s, l) = call(&app, Method::GET, "/api/v1/settings", Some(&ro), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(l["server"], json!([]));
    assert_eq!(setting(&l, "branding.product_name")["can_edit"], false);
    let (s, _) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(&ro),
        Some(json!({"values": {"branding.product_name": "X"}})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, l) = call(&app, Method::GET, "/api/v1/settings", Some(&admin), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(setting(&l, "auth.session_hours")["can_edit"], false);
    assert_eq!(setting(&l, "branding.product_name")["can_edit"], true);
    let (s, _) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(&admin),
        Some(json!({"values": {"auth.session_hours": 8}})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // A refused batch changes nothing, also its allowed parts.
    let (s, _) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(&admin),
        Some(json!({"values": {"branding.product_name": "Acme", "auth.session_hours": 8}})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, l) = call(&app, Method::PATCH, "/api/v1/settings", Some(&admin), Some(json!({"values": {"branding.product_name": "  Acme MDM ", "helpdesk.email": "help@acme.example"}, "versions": {"branding.product_name": 0}}))).await;
    assert_eq!(s, StatusCode::OK, "{l}");
    let pn = setting(&l, "branding.product_name");
    assert_eq!(
        (
            pn["value"].clone(),
            pn["source"].clone(),
            pn["version"].clone()
        ),
        (json!("Acme MDM"), json!("database"), json!(1))
    );

    // Validation and version checks.
    for bad in [
        json!({"auth.session_hours": 0}),
        json!({"auth.session_hours": "8"}),
        json!({"branding.accent_color": "blue"}),
        json!({"network.proxy_url": "http://user:pw@proxy:3128"}),
        json!({"no.such_key": 1}),
    ] {
        let (s, e) = call(
            &app,
            Method::PATCH,
            "/api/v1/settings",
            Some(ADMIN),
            Some(json!({"values": bad})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} -> {e}");
    }
    let (s, _) = call(&app, Method::PATCH, "/api/v1/settings", Some(ADMIN), Some(json!({"values": {"branding.product_name": "Other"}, "versions": {"branding.product_name": 0}}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "a stale version is refused");

    // Public branding for the sign-in page: no sign-in needed, only public settings.
    let (s, b) = call(&app, Method::GET, "/api/v1/auth/branding", None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["branding.product_name"], "Acme MDM");
    assert_eq!(b["helpdesk.email"], "help@acme.example");
    assert!(b.get("auth.session_hours").is_none() && b.get("network.proxy_password").is_none());

    // Secrets: sealed under the KEK, never returned, never in history or audit.
    let secret = "pr0xy-pa55word";
    let (s, l) = call(&app, Method::PATCH, "/api/v1/settings", Some(ADMIN), Some(json!({"values": {"network.proxy_password": secret, "network.proxy_url": "http://proxy.acme.example:3128"}}))).await;
    assert_eq!(s, StatusCode::OK, "{l}");
    let pw = setting(&l, "network.proxy_password");
    assert_eq!(
        (pw["set"].clone(), pw["value"].clone()),
        (json!(true), Value::Null)
    );
    assert!(!l.to_string().contains(secret));
    let sealed: String = sqlx::query_scalar(
        "SELECT secret_sealed FROM server_settings WHERE key = 'network.proxy_password'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(sealed.starts_with("kek-1$") && !sealed.contains(secret));
    let (_, h) = call(
        &app,
        Method::GET,
        "/api/v1/settings/history?key=network.proxy_password",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(h["items"][0]["secret"], true);
    assert_eq!(h["items"][0]["value"], Value::Null);
    let (_, audit) = call(
        &app,
        Method::GET,
        "/api/v1/audit?limit=200",
        Some(ADMIN),
        None,
    )
    .await;
    assert!(
        !audit.to_string().contains(secret),
        "the secret is not in the audit log"
    );
    let st2 = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(mdm_signer::Kek::parse(&kek1).unwrap());
    assert_eq!(
        mdm_api::settings::secret(&st2, "network.proxy_password")
            .await
            .unwrap()
            .as_deref(),
        Some(secret)
    );

    // KEK roll: the secret is re-wrapped under the new KEK and still opens.
    let rolled = format!("{},{kek1}", mdm_signer::Kek::generate_spec("kek-2"));
    let kek2 = mdm_signer::Kek::parse(&rolled).unwrap();
    assert_eq!(
        mdm_api::settings::rewrap_secrets(&pool, &kek2)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        mdm_api::settings::rewrap_secrets(&pool, &kek2)
            .await
            .unwrap(),
        0
    );
    let sealed: String = sqlx::query_scalar(
        "SELECT secret_sealed FROM server_settings WHERE key = 'network.proxy_password'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(sealed.starts_with("kek-2$"));
    let st3 = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek2);
    assert_eq!(
        mdm_api::settings::secret(&st3, "network.proxy_password")
            .await
            .unwrap()
            .as_deref(),
        Some(secret)
    );

    // Owner changes security settings; every change is audited with old and new values.
    let (s, l) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"auth.password_min_length": 14, "enrollment.token_hours": 2}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{l}");
    let (_, audit) = call(
        &app,
        Method::GET,
        "/api/v1/audit?limit=200",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(audit["chain_ok"], true);
    let items = audit["items"].as_array().cloned().unwrap();
    let e = items
        .iter()
        .find(|e| e["target"] == "setting:auth.password_min_length")
        .expect("audited");
    assert_eq!(
        (
            e["action"].clone(),
            e["detail"]["old"].clone(),
            e["detail"]["new"].clone()
        ),
        (json!("setting.changed"), json!(10), json!(14))
    );
    assert!(items
        .iter()
        .any(|e| e["target"] == "setting:branding.product_name"
            && e["actor"].as_str().unwrap().starts_with("api_token:")));

    // ... and they take effect at once.
    let (s, e) = call(
        &app,
        Method::POST,
        "/api/v1/users",
        Some(ADMIN),
        Some(json!({"username": "bo", "role": "helpdesk", "password": "thirteen chrs"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(e.to_string().contains("14"), "{e}");
    let (s, t) = call(
        &app,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"platform": "linux"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let exp: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(t["enrollment_token"]["expires_at"].clone()).unwrap();
    let hours = (exp - chrono::Utc::now()).num_minutes();
    assert!(
        (110..=120).contains(&hours),
        "token lasts 2 hours, got {hours} minutes"
    );

    // Reset to default (null), audited as a reset.
    let (s, l) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"auth.password_min_length": null}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let pm = setting(&l, "auth.password_min_length");
    assert_eq!(
        (
            pm["value"].clone(),
            pm["source"].clone(),
            pm["version"].clone()
        ),
        (json!(10), json!("default"), json!(2))
    );
    let (_, h) = call(
        &app,
        Method::GET,
        "/api/v1/settings/history?key=auth.password_min_length",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(h["items"][0]["reset"], true);

    // Idle timeout: a session silent for longer than auth.idle_minutes is refused and revoked.
    let (s, _) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"auth.idle_minutes": 5}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let session = "mdmses_test_session_token_0123456789";
    let mut tx = pool.begin().await.unwrap();
    let sess = mdm_db::oidc::create_session(
        &mut tx,
        DEFAULT_TENANT_ID,
        &mdm_core::secrets::hash_secret(session),
        "local:x",
        "x",
        "owner",
        None,
        chrono::Utc::now() + chrono::Duration::hours(1),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let (s, _) = call(&app, Method::GET, "/api/v1/me", Some(session), None).await;
    assert_eq!(s, StatusCode::OK);
    sqlx::query(
        "UPDATE admin_sessions SET last_seen_at = now() - interval '6 minutes' WHERE id = $1",
    )
    .bind(sess.id)
    .execute(&pool)
    .await
    .unwrap();
    let (s, _) = call(&app, Method::GET, "/api/v1/me", Some(session), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    sqlx::query("UPDATE admin_sessions SET last_seen_at = now() WHERE id = $1")
        .bind(sess.id)
        .execute(&pool)
        .await
        .unwrap();
    let (s, _) = call(&app, Method::GET, "/api/v1/me", Some(session), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "an idle session stays revoked");

    // The console's own refreshes say how long the person has been away (`X-MyDM-Idle`): they don't
    // keep the session alive, and `/me` tells the console when it ends.
    let session = "mdmses_test_session_token_away_456789";
    let mut tx = pool.begin().await.unwrap();
    let sess = mdm_db::oidc::create_session(
        &mut tx,
        DEFAULT_TENANT_ID,
        &mdm_core::secrets::hash_secret(session),
        "local:y",
        "y",
        "owner",
        None,
        chrono::Utc::now() + chrono::Duration::hours(1),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let away = |secs: i64| {
        let r = Request::builder()
            .uri("/api/v1/me")
            .header(header::AUTHORIZATION, format!("Bearer {session}"))
            .header("X-MyDM-Idle", secs.to_string())
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        async move {
            let resp = app.oneshot(r).await.unwrap();
            let s = resp.status();
            let b = resp.into_body().collect().await.unwrap().to_bytes();
            (
                s,
                serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null),
            )
        }
    };
    sqlx::query(
        "UPDATE admin_sessions SET last_seen_at = now() - interval '4 minutes' WHERE id = $1",
    )
    .bind(sess.id)
    .execute(&pool)
    .await
    .unwrap();
    // Away for 4 minutes too: last_seen_at doesn't move.
    let (s, me) = away(240).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["session"]["idle_minutes"], 5);
    assert_eq!(me["session"]["warn_minutes"], 2);
    assert!(me["session"]["expires_at"].is_string());
    let seen: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT last_seen_at FROM admin_sessions WHERE id = $1")
            .bind(sess.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        chrono::Utc::now() - seen > chrono::Duration::minutes(3),
        "a background refresh is no activity"
    );
    // Used a few seconds ago: counts.
    let (s, _) = away(5).await;
    assert_eq!(s, StatusCode::OK);
    let seen: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT last_seen_at FROM admin_sessions WHERE id = $1")
            .bind(sess.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(chrono::Utc::now() - seen < chrono::Duration::minutes(1));
    // Away past the timeout: refreshes alone end the session.
    sqlx::query(
        "UPDATE admin_sessions SET last_seen_at = now() - interval '6 minutes' WHERE id = $1",
    )
    .bind(sess.id)
    .execute(&pool)
    .await
    .unwrap();
    let (s, _) = away(360).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // A token has no session to end.
    let (_, me) = call(&app, Method::GET, "/api/v1/me", Some(ADMIN), None).await;
    assert!(me["session"].is_null());

    // Environment variables lock a setting (this test binary runs one test, so the env is ours).
    std::env::set_var("MDM_VAULT_KEEP_MIN", "20");
    let (_, l) = call(&app, Method::GET, "/api/v1/settings", Some(ADMIN), None).await;
    let km = setting(&l, "vault.keep_min");
    assert_eq!(
        (
            km["value"].clone(),
            km["source"].clone(),
            km["can_edit"].clone()
        ),
        (json!(20), json!("environment"), json!(false))
    );
    let (s, _) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"vault.keep_min": 5}})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    std::env::remove_var("MDM_VAULT_KEEP_MIN");

    // Keys from a newer release are kept and ignored.
    sqlx::query("INSERT INTO server_settings (tenant_id, key, value, version, updated_by) VALUES ($1, 'future.key', '1', 1, 'newer')").bind(DEFAULT_TENANT_ID).execute(&pool).await.unwrap();
    let (s, _) = call(&app, Method::GET, "/api/v1/settings", Some(ADMIN), None).await;
    assert_eq!(s, StatusCode::OK);
}

/// Export and import (PLAN.md, Global server settings page): only changed, non-secret values go
/// out; import compares first, skips what it may not or cannot set, and applies the rest audited.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn settings_export_import(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek)
            // The proxy password is also sealed for mdm-staging, to the feed-credential key.
            .with_feed_seal_key(&format!(
                "feed-1:{}",
                mdm_core::envelope::b64(&mdm_core::vault::public_key_of(&[3u8; 32]))
            ))
            .unwrap(),
    );
    let (s, _) = call(&app, Method::PATCH, "/api/v1/settings", Some(ADMIN), Some(json!({"values": {"branding.product_name": "Acme MDM", "auth.session_hours": 8, "network.proxy_password": "pr0xy-secret"}}))).await;
    assert_eq!(s, StatusCode::OK);

    let (s, file) = call(
        &app,
        Method::GET,
        "/api/v1/settings/export",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{file}");
    assert_eq!(file["settings_format"], 1);
    assert_eq!(
        file["values"],
        json!({"auth.session_hours": 8, "branding.product_name": "Acme MDM"})
    );
    assert_eq!(
        file["secrets_not_included"],
        json!(["network.proxy_password"])
    );
    assert!(!file.to_string().contains("pr0xy-secret"));
    let ro = token(&app, "read_only").await;
    let (s, _) = call(
        &app,
        Method::GET,
        "/api/v1/settings/export",
        Some(&ro),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Back to defaults, then import the file plus a key from a newer release and a secret.
    let (s, _) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"branding.product_name": null, "auth.session_hours": null}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let mut values = file["values"].clone();
    values["future.key"] = json!(1);
    values["network.proxy_password"] = json!("x");
    values["helpdesk.email"] = json!("help@acme.example");

    // An admin may change branding but not sign-in settings: a dry run shows that and changes nothing.
    let admin = token(&app, "admin").await;
    let (s, r) = call(
        &app,
        Method::POST,
        "/api/v1/settings/import",
        Some(&admin),
        Some(json!({"settings_format": 1, "values": values, "dry_run": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["applied"], false);
    let changed: Vec<&str> = r["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["key"].as_str().unwrap())
        .collect();
    assert_eq!(changed, ["branding.product_name", "helpdesk.email"]);
    let skipped: Vec<&str> = r["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["key"].as_str().unwrap())
        .collect();
    assert_eq!(
        skipped,
        ["auth.session_hours", "future.key", "network.proxy_password"]
    );
    let (_, b) = call(&app, Method::GET, "/api/v1/auth/branding", None, None).await;
    assert_eq!(b["branding.product_name"], "MyDM");

    // The owner applies it.
    let (s, r) = call(
        &app,
        Method::POST,
        "/api/v1/settings/import",
        Some(ADMIN),
        Some(json!({"settings_format": 1, "values": values})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["applied"], true);
    assert_eq!(r["changes"].as_array().unwrap().len(), 3);
    let (_, l) = call(&app, Method::GET, "/api/v1/settings", Some(ADMIN), None).await;
    assert_eq!(setting(&l, "auth.session_hours")["value"], 8);
    assert_eq!(setting(&l, "branding.product_name")["value"], "Acme MDM");
    let (_, audit) = call(
        &app,
        Method::GET,
        "/api/v1/audit?limit=200",
        Some(ADMIN),
        None,
    )
    .await;
    let items = audit["items"].as_array().unwrap();
    assert!(items.iter().any(|e| e["action"] == "settings.exported"));
    assert!(items
        .iter()
        .any(|e| e["target"] == "setting:helpdesk.email" && e["action"] == "setting.changed"));

    // Importing again changes nothing; bad files are refused whole.
    let (_, r) = call(
        &app,
        Method::POST,
        "/api/v1/settings/import",
        Some(ADMIN),
        Some(json!({"settings_format": 1, "values": values})),
    )
    .await;
    assert_eq!(
        (r["applied"].clone(), r["changes"].clone()),
        (json!(false), json!([]))
    );
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/v1/settings/import",
        Some(ADMIN),
        Some(json!({"settings_format": 2, "values": {}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, Method::POST, "/api/v1/settings/import", Some(ADMIN), Some(json!({"settings_format": 1, "values": {"branding.product_name": "Ok", "auth.session_hours": 0}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, l) = call(&app, Method::GET, "/api/v1/settings", Some(ADMIN), None).await;
    assert_eq!(setting(&l, "branding.product_name")["value"], "Acme MDM");
}

/// Two-admin approval (PLAN.md, Global server settings page): with `settings.two_admin` on, a
/// change to an Owner-only setting waits for a different Owner; ordinary settings apply at once.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn two_admin_approval(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek)
            // The proxy password is also sealed for mdm-staging, to the feed-credential key.
            .with_feed_seal_key(&format!(
                "feed-1:{}",
                mdm_core::envelope::b64(&mdm_core::vault::public_key_of(&[3u8; 32]))
            ))
            .unwrap(),
    );
    // A second Owner: a signed-in console session (API tokens can't be Owners).
    let owner2 = "mdmses_second_owner_session_token_0123456789".to_string();
    let mut tx = pool.begin().await.unwrap();
    mdm_db::oidc::create_session(
        &mut tx,
        DEFAULT_TENANT_ID,
        &mdm_core::secrets::hash_secret(&owner2),
        "local:o2",
        "olga",
        "owner",
        None,
        chrono::Utc::now() + chrono::Duration::hours(1),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    // Turning it on applies at once (it isn't on yet).
    let (s, _) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"settings.two_admin": true}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // Ordinary settings still apply at once.
    let (s, _) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"branding.product_name": "Acme"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // A security setting (and a secret) becomes a request; nothing changes yet.
    let (s, r) = call(&app, Method::PATCH, "/api/v1/settings", Some(ADMIN), Some(json!({"values": {"auth.session_hours": 4, "network.proxy_password": "s3cret-pw"}, "reason": "shorter sessions"}))).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{r}");
    let rid = r["request"]["id"].as_str().unwrap().to_string();
    assert!(!r.to_string().contains("s3cret-pw"));
    assert!(
        r["request"].get("changes").is_none(),
        "sealed changes stay on the server"
    );
    let (_, l) = call(&app, Method::GET, "/api/v1/settings", Some(ADMIN), None).await;
    assert_eq!(setting(&l, "auth.session_hours")["value"], 12);
    let (_, q) = call(
        &app,
        Method::GET,
        "/api/v1/settings/requests?open=true",
        Some(&owner2),
        None,
    )
    .await;
    assert_eq!(q["items"].as_array().unwrap().len(), 1);
    assert_eq!(q["items"][0]["reason"], "shorter sessions");
    assert!(!q.to_string().contains("s3cret-pw"));

    // The requester can't approve; an admin can't either; a different Owner can.
    let (s, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/settings/requests/{rid}/approve"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let admin = token(&app, "admin").await;
    let (s, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/settings/requests/{rid}/approve"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, l) = call(
        &app,
        Method::POST,
        &format!("/api/v1/settings/requests/{rid}/approve"),
        Some(&owner2),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{l}");
    assert_eq!(setting(&l, "auth.session_hours")["value"], 4);
    assert_eq!(setting(&l, "network.proxy_password")["set"], true);
    let (s, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/settings/requests/{rid}/approve"),
        Some(&owner2),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "used once");
    let (_, audit) = call(
        &app,
        Method::GET,
        "/api/v1/audit?limit=200",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(audit["chain_ok"], true);
    let items = audit["items"].as_array().unwrap();
    assert!(items
        .iter()
        .any(|e| e["action"] == "setting.change_requested"));
    assert!(items
        .iter()
        .any(|e| e["action"] == "setting.change_approved"));
    let e = items
        .iter()
        .find(|e| e["target"] == "setting:auth.session_hours")
        .unwrap();
    assert_eq!(e["detail"]["request_id"].as_str(), Some(rid.as_str()));
    assert!(!audit.to_string().contains("s3cret-pw"));

    // A request made stale by a later change is closed, not applied.
    let (_, r) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"auth.lockout_minutes": 30}})),
    )
    .await;
    let stale_id = r["request"]["id"].as_str().unwrap().to_string();
    let (_, r) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(&owner2),
        Some(json!({"values": {"auth.lockout_minutes": 20}})),
    )
    .await;
    let other = r["request"]["id"].as_str().unwrap().to_string();
    let (s, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/settings/requests/{other}/approve"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/settings/requests/{stale_id}/approve"),
        Some(&owner2),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, q) = call(
        &app,
        Method::GET,
        "/api/v1/settings/requests",
        Some(ADMIN),
        None,
    )
    .await;
    let st = |id: &str| {
        q["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == id)
            .unwrap()["status"]
            .clone()
    };
    assert_eq!(st(&stale_id), "stale");
    assert_eq!(st(&other), "applied");

    // Withdraw by the requester, deny by another Owner; turning two-admin off needs approval too.
    let (_, r) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"settings.two_admin": false}})),
    )
    .await;
    let off = r["request"]["id"].as_str().unwrap().to_string();
    let (s, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/settings/requests/{off}/deny"),
        Some(&owner2),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, r) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"settings.two_admin": false}})),
    )
    .await;
    let off2 = r["request"]["id"].as_str().unwrap().to_string();
    let (s, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/settings/requests/{off2}/deny"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, q) = call(
        &app,
        Method::GET,
        "/api/v1/settings/requests",
        Some(ADMIN),
        None,
    )
    .await;
    let st = |id: &str| {
        q["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == id)
            .unwrap()["status"]
            .clone()
    };
    assert_eq!((st(&off), st(&off2)), (json!("denied"), json!("withdrawn")));
    let (_, l) = call(&app, Method::GET, "/api/v1/settings", Some(ADMIN), None).await;
    assert_eq!(setting(&l, "settings.two_admin")["value"], true);

    // Import goes through the same approval.
    let (s, r) = call(
        &app,
        Method::POST,
        "/api/v1/settings/import",
        Some(ADMIN),
        Some(json!({"settings_format": 1, "values": {"auth.session_hours": 6}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["applied"], false);
    assert_eq!(r["request"]["status"], "pending");
}

async fn login(app: &Router, user: &str) -> Value {
    let (s, l) = call(
        app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({"username": user, "password": "correct horse battery"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{l}");
    l
}

async fn skip(app: &Router, l: &Value) -> (StatusCode, Value) {
    call(
        app,
        Method::POST,
        "/api/v1/auth/login/verify",
        None,
        Some(json!({"challenge": l["challenge"], "kind": "skip", "code": ""})),
    )
    .await
}

/// `auth.require_second_factor` off lets a local account without a second step sign in without
/// setting one up (audited); never an account that has one or must use a security key.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn skip_second_factor(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    for (name, key) in [("bo", false), ("cy", true)] {
        let (s, u) = call(&app, Method::POST, "/api/v1/users", Some(ADMIN), Some(json!({"username": name, "role": "helpdesk", "password": "correct horse battery", "require_phishing_resistant": key}))).await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
    }

    // Default: the second step is required.
    let l = login(&app, "bo").await;
    assert!(l["enroll"]["secret"].is_string());
    assert_eq!(l["skip_allowed"], false);
    let (s, e) = skip(&app, &l).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
    assert_eq!(e["error"]["code"], "second_factor_required");

    let (s, r) = call(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"auth.require_second_factor": false}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");

    // Off: bo may skip; the session works and the skip is audited.
    let l = login(&app, "bo").await;
    assert_eq!(l["skip_allowed"], true);
    let (s, v) = skip(&app, &l).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["warning"].is_string());
    let token = v["token"].as_str().unwrap().to_string();
    let (s, me) = call(&app, Method::GET, "/api/v1/me", Some(&token), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["actor"], "user:bo");
    let (s, again) = skip(&app, &l).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "a challenge is used once: {again}"
    );
    let (_, audit) = call(
        &app,
        Method::GET,
        "/api/v1/audit?limit=50",
        Some(ADMIN),
        None,
    )
    .await;
    let items = audit["items"]
        .as_array()
        .unwrap_or_else(|| audit.as_array().unwrap());
    assert!(
        items
            .iter()
            .any(|a| a["action"] == "admin.second_factor_skipped"),
        "{audit}"
    );

    // An account that must use a security key never skips.
    let l = login(&app, "cy").await;
    assert_eq!(l["skip_allowed"], false);
    assert_eq!(skip(&app, &l).await.0, StatusCode::FORBIDDEN);

    // bo sets up an authenticator later from their own account; from then on it is required.
    let (s, f) = call(
        &app,
        Method::POST,
        "/api/v1/me/factors",
        Some(&token),
        Some(json!({"kind": "totp"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{f}");
    let secret = mdm_api::otp::base32_decode(f["secret"].as_str().unwrap()).unwrap();
    let step = chrono::Utc::now().timestamp() / mdm_api::otp::TOTP_STEP;
    let code = mdm_api::otp::hotp(&secret, step as u64, mdm_api::otp::DIGITS);
    let id = f["factor"]["id"].as_str().unwrap();
    let (s, c) = call(
        &app,
        Method::POST,
        &format!("/api/v1/me/factors/{id}/confirm"),
        Some(&token),
        Some(json!({"code": code})),
    )
    .await;
    assert!(s.is_success(), "{c}");
    let l = login(&app, "bo").await;
    assert!(l.get("enroll").is_none() || l["enroll"].is_null());
    assert_eq!(skip(&app, &l).await.0, StatusCode::FORBIDDEN);
}
