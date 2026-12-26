// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Sign-in factors end to end (contract §35; docs/design/identity-sso-and-sign-in-security.md,
//! "Second factors at the OS sign-in"): a device user registers an authenticator app on one PC and
//! gets recovery codes, a local account without a device user registers a token, a second PC of
//! the same person receives the same factor, HOTP counters only rise, spent recovery codes are
//! audited, another device can't touch a factor it doesn't hold, and a helpdesk reset (with a
//! fresh second factor and a reason) removes the factor and sends a signed command to each PC.
//! Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    otp,
    signin_factor::check_recovery,
    DEFAULT_TENANT_ID,
};
use mdm_signer::Kek;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

struct Lab {
    admin: Router,
    device: Router,
    root: SigningKey,
    root_kid: String,
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(b) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn admin(l: &Lab, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(&l.admin, method, uri, Some(ADMIN), body).await
}

async fn dev(
    l: &Lab,
    cred: &str,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    call(&l.device, method, uri, Some(cred), body).await
}

fn totp_code(secret_b32: &str, offset: i64) -> String {
    let s = otp::base32_decode(secret_b32).unwrap();
    // The server takes a code at most one step old. Close to the end of a step the code from the
    // step before runs out on its way there, so wait for the next step.
    while offset < 0 && chrono::Utc::now().timestamp() % 30 >= 25 {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    otp::hotp(&s, (chrono::Utc::now().timestamp() / 30 + offset) as u64, 6)
}

async fn setup(pool: &PgPool) -> Lab {
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let admin_app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device =
        mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(pool)).with_kek(kek));
    let mut l = Lab {
        admin: admin_app,
        device,
        root: SigningKey::from_bytes(&[9; 32]),
        root_kid: String::new(),
    };
    let pk = mdm_core::envelope::b64(l.root.verifying_key().as_bytes());
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    l.root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (s, v) = admin(
            &l,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (s, draft) = admin(&l, Method::GET, "/api/v1/key-manifests/draft", None).await;
    assert_eq!(s, StatusCode::OK, "{draft}");
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &l.root_kid, &l.root, &m).unwrap();
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in &kids {
        let (s, v) = admin(
            &l,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    l
}

/// Enroll a Windows device and make `user` its assigned user. Returns (credential, device id).
async fn enrolled(l: &Lab, serial: &str, user: Option<&str>) -> (String, String) {
    let (s, tok) = admin(
        l,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "windows"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let (s, e) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": tok["token"], "platform": "windows", "serial": serial, "hostname": serial})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let id = e["device_id"].as_str().unwrap().to_string();
    if let Some(u) = user {
        let (s, v) = admin(
            l,
            Method::PATCH,
            &format!("/api/v1/devices/{id}"),
            Some(json!({"primary_user_id": u})),
        )
        .await;
        assert!(s.is_success(), "{v}");
    }
    (e["device_credential"].as_str().unwrap().to_string(), id)
}

fn holder<'a>(list: &'a Value, account: &str) -> &'a Value {
    list["holders"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| {
            h["accounts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a == account)
        })
        .unwrap_or_else(|| panic!("no holder for {account} in {list}"))
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn signin_factors_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let (s, u) = admin(
        &l,
        Method::POST,
        "/api/v1/end-users",
        Some(json!({"username": "ana", "display_name": "Ana Tan"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let ana = u["id"].as_str().unwrap().to_string();
    let (pc1, pc1_id) = enrolled(&l, "PC1", Some(&ana)).await;
    let (pc2, _) = enrolled(&l, "PC2", Some(&ana)).await;
    let (other, _) = enrolled(&l, "PC3", None).await;

    // 1. Ana adds an authenticator app on PC1: a wrong code is refused, the right one activates
    //    it and brings ten recovery codes.
    let (s, start) = dev(
        &l,
        &pc1,
        Method::POST,
        "/device/v1/factors",
        Some(json!({"kind": "totp", "account": "ana"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{start}");
    let fid = start["id"].as_str().unwrap().to_string();
    let secret = start["secret"].as_str().unwrap().to_string();
    assert!(start["otpauth_uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/MyDM:ana?secret="));
    let confirm = format!("/device/v1/factors/{fid}/confirm");
    let (s, v) = dev(
        &l,
        &pc1,
        Method::POST,
        &confirm,
        Some(json!({"account": "ana", "code": "000000"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["code"], "wrong_code");
    let (s, v) = dev(
        &l,
        &other,
        Method::POST,
        &confirm,
        Some(json!({"account": "ana", "code": totp_code(&secret, 0)})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::NOT_FOUND,
        "another device can't confirm it: {v}"
    );
    let (s, v) = dev(
        &l,
        &pc1,
        Method::POST,
        &confirm,
        Some(json!({"account": "ana", "code": totp_code(&secret, 0)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let codes: Vec<String> = serde_json::from_value(v["recovery_codes"].clone()).unwrap();
    assert_eq!(codes.len(), 10);

    // 2. Account bob on PC1 has no device user (Ana is bound to `ana` there): its own holder.
    let (s, start) = dev(
        &l,
        &pc1,
        Method::POST,
        "/device/v1/factors",
        Some(json!({"kind": "hotp", "account": "bob", "label": "Token 1234"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{start}");
    let bob_fid = start["id"].as_str().unwrap().to_string();
    let bob_secret = otp::base32_decode(start["secret"].as_str().unwrap()).unwrap();
    let (s, v) = dev(
        &l,
        &pc1,
        Method::POST,
        &format!("/device/v1/factors/{bob_fid}/confirm"),
        Some(json!({"account": "bob", "code": otp::hotp(&bob_secret, 0, 6)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["recovery_codes"].as_array().unwrap().len(), 10);

    // 3. What PC1 holds: both holders with secrets and recovery hashes.
    let (s, list) = dev(&l, &pc1, Method::GET, "/device/v1/factors", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let h = holder(&list, "ana");
    assert_eq!(h["end_user_id"], ana.as_str());
    assert_eq!(h["display_name"], "Ana Tan");
    assert_eq!(h["factors"][0]["kind"], "totp");
    assert_eq!(h["factors"][0]["secret"], secret.as_str());
    assert_eq!(h["recovery"].as_array().unwrap().len(), 10);
    let hash = h["recovery"][0]["hash"].as_str().unwrap();
    assert!(codes.iter().any(|c| check_recovery(hash, c)));
    let b = holder(&list, "bob");
    assert!(b["end_user_id"].is_null());
    assert_eq!(b["factors"][0]["counter"], 1);
    let first_recovery = h["recovery"][0]["id"].as_str().unwrap().to_string();

    // 4. Ana's second PC gets her factor once her account there is bound (by a registration
    //    she starts and doesn't finish); a device that holds nothing gets nothing.
    let (s, _) = dev(
        &l,
        &pc2,
        Method::POST,
        "/device/v1/factors",
        Some(json!({"account": "ana"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, list2) = dev(&l, &pc2, Method::GET, "/device/v1/factors", None).await;
    let h2 = holder(&list2, "ana");
    assert_eq!(
        h2["factors"].as_array().unwrap().len(),
        1,
        "pending ones aren't sent: {list2}"
    );
    assert_eq!(h2["factors"][0]["id"], fid.as_str());
    let (_, none) = dev(&l, &other, Method::GET, "/device/v1/factors", None).await;
    assert_eq!(none["holders"], json!([]));

    // 5. Usage: counters only rise and only from a device that holds the factor; a spent
    //    recovery code is audited and no longer sent.
    let usage = |n: u64| json!({"hotp": [{"id": bob_fid, "counter": n}]});
    let (s, _) = dev(
        &l,
        &pc1,
        Method::POST,
        "/device/v1/factors/usage",
        Some(usage(5)),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    dev(
        &l,
        &pc1,
        Method::POST,
        "/device/v1/factors/usage",
        Some(usage(3)),
    )
    .await;
    dev(
        &l,
        &other,
        Method::POST,
        "/device/v1/factors/usage",
        Some(usage(50)),
    )
    .await;
    let now = chrono::Utc::now().to_rfc3339();
    let (s, _) = dev(
        &l,
        &pc1,
        Method::POST,
        "/device/v1/factors/usage",
        Some(
            json!({"recovery_used": [{"id": first_recovery, "at": now, "account": "ana"}],
                    "used": [{"id": fid, "at": now, "account": "ana"}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, list) = dev(&l, &pc1, Method::GET, "/device/v1/factors", None).await;
    assert_eq!(holder(&list, "bob")["factors"][0]["counter"], 5);
    assert_eq!(
        holder(&list, "ana")["recovery"].as_array().unwrap().len(),
        9
    );

    // 6. Another device can't remove a factor it doesn't hold.
    let (s, _) = dev(
        &l,
        &other,
        Method::DELETE,
        &format!("/device/v1/factors/{bob_fid}"),
        Some(json!({"account": "bob"})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // 7. The console lists Ana's factors without secrets.
    let factors_uri = format!("/api/v1/end-users/{ana}/signin-factors");
    let (s, v) = admin(&l, Method::GET, &factors_uri, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["factors"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["recovery_codes_left"], 9);
    assert_eq!(v["devices"].as_array().unwrap().len(), 2);
    assert!(!v.to_string().contains(&secret), "no secret in the console");
    assert!(!v.to_string().contains("a2id$"), "no hashes in the console");

    // 8. A reset needs a fresh second factor (the bootstrap token has none), then a helpdesk
    //    account with an authenticator app resets Ana: factor and codes gone, a signed command
    //    for each of her PCs.
    let reset_uri = format!("{factors_uri}/reset");
    let (s, v) = admin(
        &l,
        Method::POST,
        &reset_uri,
        Some(json!({"reason": "INC-7 lost phone", "second_factor": {"kind": "totp", "code": "000000"}})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["code"], "step_up_unavailable");
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/users",
        Some(json!({"username": "hd", "role": "helpdesk", "password": "correct horse battery"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, login) = call(
        &l.admin,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({"username": "hd", "password": "correct horse battery"})),
    )
    .await;
    let hd_secret = login["enroll"]["secret"].as_str().unwrap().to_string();
    let (s, v) = call(
        &l.admin,
        Method::POST,
        "/api/v1/auth/login/verify",
        None,
        Some(json!({"challenge": login["challenge"], "kind": "totp", "code": totp_code(&hd_secret, -1)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let hd = v["token"].as_str().unwrap().to_string();
    let (s, v) = call(
        &l.admin,
        Method::POST,
        &reset_uri,
        Some(&hd),
        Some(json!({"reason": "", "second_factor": {"kind": "totp", "code": totp_code(&hd_secret, 0)}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a reason is required: {v}");
    let (s, v) = call(
        &l.admin,
        Method::POST,
        &reset_uri,
        Some(&hd),
        Some(json!({"reason": "INC-7 lost phone", "second_factor": {"kind": "totp", "code": totp_code(&hd_secret, 0)}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The active app and PC2's registration nobody finished.
    assert_eq!(v["removed"], 2);
    assert_eq!(v["commands"].as_array().unwrap().len(), 2);
    let sent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM device_commands WHERE type = 'reset_signin_factors'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sent, 2);
    let (_, list) = dev(&l, &pc1, Method::GET, "/device/v1/factors", None).await;
    let h = holder(&list, "ana");
    assert_eq!(h["factors"], json!([]));
    assert_eq!(h["recovery"], json!([]));
    assert!(
        h["grace_from"].is_string(),
        "time to add a new one starts: {h}"
    );
    assert_eq!(
        holder(&list, "bob")["factors"].as_array().unwrap().len(),
        1,
        "Bob untouched"
    );

    // 8b. PC1's page lists every holder there, Bob's local account too, without secrets; a
    //     reset from it names the holder and works only for holders bound to that device.
    let dev_uri = format!("/api/v1/devices/{pc1_id}/signin-factors");
    let (s, v) = call(&l.admin, Method::GET, &dev_uri, Some(&hd), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let holders = v["holders"].as_array().unwrap();
    let bob_h = holders
        .iter()
        .find(|h| h["accounts"] == json!(["bob"]))
        .unwrap_or_else(|| panic!("{v}"));
    assert!(bob_h["end_user_id"].is_null());
    assert_eq!(bob_h["factors"].as_array().unwrap().len(), 1);
    assert!(!v.to_string().contains("secret_sealed"));
    assert!(bob_h["holder_id"].is_string());
    let (s, v) = call(
        &l.admin,
        Method::POST,
        &format!("{dev_uri}/reset"),
        Some(&hd),
        Some(json!({"holder_id": uuid::Uuid::new_v4(), "reason": "INC-8",
                    "second_factor": {"kind": "totp", "code": "000000"}})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "not bound there: {v}");

    // 9. Bob removes his token in the tray.
    let (s, _) = dev(
        &l,
        &pc1,
        Method::DELETE,
        &format!("/device/v1/factors/{bob_fid}"),
        Some(json!({"account": "bob"})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, list) = dev(&l, &pc1, Method::GET, "/device/v1/factors", None).await;
    assert_eq!(holder(&list, "bob")["factors"], json!([]));

    // 10. A registration not confirmed in time can't be confirmed later.
    let (_, start) = dev(
        &l,
        &pc1,
        Method::POST,
        "/device/v1/factors",
        Some(json!({"account": "ana"})),
    )
    .await;
    let late = start["id"].as_str().unwrap().to_string();
    sqlx::query(
        "UPDATE signin_factors SET expires_at = now() - interval '1 minute' WHERE id = $1::uuid",
    )
    .bind(&late)
    .execute(&pool)
    .await
    .unwrap();
    let (s, _) = dev(
        &l,
        &pc1,
        Method::POST,
        &format!("/device/v1/factors/{late}/confirm"),
        Some(json!({"account": "ana", "code": totp_code(start["secret"].as_str().unwrap(), 0)})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The audit log has every step and no secret or code.
    let (_, audit) = admin(&l, Method::GET, "/api/v1/audit?limit=500", None).await;
    let text = audit.to_string();
    for a in [
        "signin_factor.added",
        "signin_factor.removed",
        "signin_factor.recovery_used",
        "end_user.factors.reset",
        "device.command.reset_signin_factors",
    ] {
        assert!(text.contains(a), "audit lacks {a}");
    }
    assert!(!text.contains(&secret) && !text.contains(&codes[1]));
}

/// Hardware tokens (contract §35.8): import (dry run first), assign by serial, the person starts
/// and confirms the token on their PC, and a token in use can't be unassigned or retired.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn hardware_tokens_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let mut users = vec![];
    for name in ["ana", "bo"] {
        let (s, u) = admin(
            &l,
            Method::POST,
            "/api/v1/end-users",
            Some(json!({"username": name})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        users.push(u["id"].as_str().unwrap().to_string());
    }
    let (ana, bo) = (users[0].clone(), users[1].clone());
    let (pc1, _) = enrolled(&l, "PC1", Some(&ana)).await;
    let seed = b"12345678901234567890";
    let seed_hex = hex::encode(seed);
    let seed_b32 = otp::base32_encode(seed);
    let csv = format!(
        "serial,secret_hex,kind,counter,model\nA1,{seed_hex},hotp,5,Vendor T1\nA2,{seed_hex},totp,,\nA3,00ff,hotp,,\n"
    );

    // 1. Dry run: what would happen, nothing stored.
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/signin-tokens/import",
        Some(json!({"format": "csv", "data": csv, "dry_run": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["imported"], json!(["A1", "A2"]));
    assert_eq!(v["skipped"][0]["serial"], "A3");
    let (_, list) = admin(&l, Method::GET, "/api/v1/signin-tokens", None).await;
    assert_eq!(list["items"], json!([]));

    // 2. Import; again = skipped; the list never shows a seed.
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/signin-tokens/import",
        Some(json!({"format": "csv", "data": csv})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["imported"].as_array().unwrap().len(), 2);
    let (_, v) = admin(
        &l,
        Method::POST,
        "/api/v1/signin-tokens/import",
        Some(json!({"format": "csv", "data": csv})),
    )
    .await;
    assert_eq!(v["imported"], json!([]));
    assert!(v["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["serial"] == "A1" && x["reason"] == "already imported"));
    let (_, list) = admin(&l, Method::GET, "/api/v1/signin-tokens?q=a1", None).await;
    let a1 = list["items"][0].clone();
    assert_eq!(a1["serial"], "A1");
    assert_eq!(a1["state"], "available");
    assert_eq!(a1["model"], "Vendor T1");
    let a1_id = a1["id"].as_str().unwrap().to_string();
    let text = list.to_string();
    assert!(!text.contains(&seed_hex) && !text.contains(&seed_b32) && !text.contains("secret"));

    // 3. Not assigned to Ana yet: the device is refused.
    let start = json!({"account": "ana", "serial": "a1"});
    let (s, v) = dev(
        &l,
        &pc1,
        Method::POST,
        "/device/v1/factors",
        Some(start.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["code"], "unknown_token");

    // 4. Assign to Ana; the PC starts it (serial in any case), no seed in the answer.
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/signin-tokens/{a1_id}/assign"),
        Some(json!({"end_user_id": ana})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["state"], "assigned");
    assert_eq!(v["username"], "ana");
    let (s, started) = dev(
        &l,
        &pc1,
        Method::POST,
        "/device/v1/factors",
        Some(start.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    assert_eq!(started["serial"], "A1");
    assert_eq!(started["kind"], "hotp");
    assert_eq!(started["secret"], "");
    let fid = started["id"].as_str().unwrap().to_string();

    // 5. A code below the shipped counter is refused; the next one confirms it.
    let confirm = |code: String| json!({"account": "ana", "code": code});
    let uri = format!("/device/v1/factors/{fid}/confirm");
    let (s, _) = dev(
        &l,
        &pc1,
        Method::POST,
        &uri,
        Some(confirm(otp::hotp(seed, 4, 6))),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = dev(
        &l,
        &pc1,
        Method::POST,
        &uri,
        Some(confirm(otp::hotp(seed, 5, 6))),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["recovery_codes"].as_array().unwrap().len(), 10);
    let (_, list) = dev(&l, &pc1, Method::GET, "/device/v1/factors", None).await;
    let f = &holder(&list, "ana")["factors"][0];
    assert_eq!(f["label"], "Token A1");
    assert_eq!(
        f["secret"],
        seed_b32.as_str(),
        "the device checks codes itself"
    );

    // 6. In use: no unassign, retire or giving it to Bo; starting it again is refused too.
    let (_, v) = admin(&l, Method::GET, "/api/v1/signin-tokens?q=A1", None).await;
    assert_eq!(v["items"][0]["state"], "in_use");
    for (path, body) in [
        ("unassign", json!({})),
        ("retire", json!({"reason": "lost"})),
        ("assign", json!({"end_user_id": bo})),
    ] {
        let (s, v) = admin(
            &l,
            Method::POST,
            &format!("/api/v1/signin-tokens/{a1_id}/{path}"),
            Some(body),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{path}: {v}");
    }
    let (s, _) = dev(&l, &pc1, Method::POST, "/device/v1/factors", Some(start)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // 7. A2 retired: seed erased, gone from the default list.
    let (_, v) = admin(&l, Method::GET, "/api/v1/signin-tokens?q=A2", None).await;
    let a2_id = v["items"][0]["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/signin-tokens/{a2_id}/retire"),
        Some(json!({"reason": "broken"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["state"], "retired");
    let sealed: Option<String> =
        sqlx::query_scalar("SELECT secret_sealed FROM signin_tokens WHERE id = $1::uuid")
            .bind(&a2_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(sealed.is_none());
    let (_, v) = admin(&l, Method::GET, "/api/v1/signin-tokens", None).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1);

    // The audit log names the steps and never a seed.
    let (_, audit) = admin(&l, Method::GET, "/api/v1/audit?limit=500", None).await;
    let text = audit.to_string();
    for a in [
        "signin_token.imported",
        "signin_token.assigned",
        "signin_token.retired",
        "signin_factor.added",
    ] {
        assert!(text.contains(a), "audit lacks {a}");
    }
    assert!(!text.contains(&seed_hex) && !text.contains(&seed_b32));
}
