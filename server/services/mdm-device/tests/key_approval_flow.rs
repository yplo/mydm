// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Two admins for operations on keys and certificate authorities (setting `keys.two_admin`;
//! docs/design/key-inventory-and-rotation.md, "Build spec: two admins for key operations"): off,
//! nothing changes and the first key ceremony is one person's work; on, an operation waits for a
//! different Owner, is done once and exactly as asked for, and only a revocation goes through at
//! once; the only Owner there is can always turn it off.

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::net::SocketAddr;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const PW: &str = "correct horse battery";

async fn call(
    app: &Router,
    m: Method,
    path: &str,
    bearer: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder().method(m).uri(format!("/api/v1{path}"));
    if !bearer.is_empty() {
        r = r.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    let mut r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    r.extensions_mut()
        .insert(ConnectInfo("127.0.0.1:5000".parse::<SocketAddr>().unwrap()));
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn post(app: &Router, path: &str, who: &str, body: Value) -> (StatusCode, Value) {
    call(app, Method::POST, path, who, Some(body)).await
}

async fn get(app: &Router, path: &str) -> Value {
    let (s, v) = call(app, Method::GET, path, ADMIN, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

async fn set(app: &Router, who: &str, values: Value) -> (StatusCode, Value) {
    let body = json!({ "values": values });
    call(app, Method::PATCH, "/settings", who, Some(body)).await
}

async fn server(opts: PgPoolOptions, connect: PgConnectOptions) -> (PgPool, Router) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    let (s, v) = set(&app, ADMIN, json!({"auth.require_second_factor": false})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    (pool, app)
}

/// An Owner account, signed in: its ID and session.
async fn owner(app: &Router, name: &str) -> (String, String) {
    let body = json!({"username": name, "role": "owner", "password": PW});
    let (s, u) = post(app, "/users", ADMIN, body).await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let (s, l) = post(
        app,
        "/auth/login",
        "",
        json!({"username": name, "password": PW}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{l}");
    let (s, v) = post(
        app,
        "/auth/login/verify",
        "",
        json!({"challenge": l["challenge"], "kind": "skip", "code": ""}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    (
        u["id"].as_str().unwrap().into(),
        v["token"].as_str().unwrap().into(),
    )
}

/// The offline halves.
struct Offline {
    root: SigningKey,
    root_kid: String,
    ca: Vec<u8>,
    ca_key: Vec<u8>,
}

impl Offline {
    /// The next manifest, signed with the trust root.
    async fn manifest(&self, app: &Router) -> Value {
        let draft = get(app, "/key-manifests/draft").await;
        let m: KeyManifest = serde_json::from_value(draft).unwrap();
        let env = Envelope::sign(PayloadType::KeyManifest, &self.root_kid, &self.root, &m).unwrap();
        json!({ "envelope": env })
    }

    /// The certificate for an intermediate's request.
    fn sign(&self, csr_pem: &str) -> String {
        let body: String = csr_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let csr = mdm_core::envelope::unb64(&body.replace('+', "-").replace('/', "_")).unwrap();
        mdm_pki::der_to_pem(&mdm_pki::sign_intermediate(&self.ca, &self.ca_key, &csr, 5).unwrap())
    }
}

/// The first key ceremony, done by one caller as the console's Key setup page does it.
async fn ceremony(app: &Router) -> Offline {
    let done = |(s, v): (StatusCode, Value)| {
        assert!(s == StatusCode::OK || s == StatusCode::CREATED, "{s} {v}");
        assert!(v.get("request").is_none(), "{v}");
        v
    };
    let root = SigningKey::from_bytes(&[9; 32]);
    let public = json!({"public_key": b64(root.verifying_key().as_bytes())});
    let r = done(post(app, "/key-manifests/trust-roots", ADMIN, public).await);
    let (ca, ca_key) = mdm_pki::new_root("Test Root", 15).unwrap();
    let off = Offline {
        root,
        root_kid: r["kid"].as_str().unwrap().into(),
        ca,
        ca_key,
    };
    let mut kids = vec![];
    for role in ["policy", "command", "vault"] {
        let k = done(post(app, "/keys", ADMIN, json!({ "role": role })).await);
        kids.push(k["kid"].as_str().unwrap().to_string());
    }
    let m = off.manifest(app).await;
    done(post(app, "/key-manifests", ADMIN, m).await);
    for kid in kids {
        done(
            call(
                app,
                Method::POST,
                &format!("/keys/{kid}/activate"),
                ADMIN,
                None,
            )
            .await,
        );
    }
    let pem = json!({"certificate_pem": mdm_pki::der_to_pem(&off.ca)});
    done(post(app, "/pki/roots", ADMIN, pem).await);
    for role in ["device_identity", "server_tls"] {
        let i = done(post(app, "/pki/intermediates", ADMIN, json!({ "role": role })).await);
        let cert = json!({"certificate_pem": off.sign(i["csr_pem"].as_str().unwrap())});
        let path = format!(
            "/pki/intermediates/{}/certificate",
            i["id"].as_str().unwrap()
        );
        done(post(app, &path, ADMIN, cert).await);
    }
    assert_eq!(get(app, "/key-setup").await["complete"], true);
    off
}

/// Kid and status of a role's keys.
async fn keys(app: &Router, role: &str) -> Vec<(String, String)> {
    let all = get(app, "/keys").await;
    all.as_array()
        .unwrap()
        .iter()
        .filter(|k| k["role"] == role)
        .map(|k| {
            (
                k["kid"].as_str().unwrap().to_string(),
                k["status"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// A held operation: `202`, waiting. Returns the request.
fn held(r: (StatusCode, Value)) -> Value {
    assert_eq!(r.0, StatusCode::ACCEPTED, "{}", r.1);
    let q = r.1["request"].clone();
    assert_eq!(q["status"], "pending", "{q}");
    q
}

async fn approve(app: &Router, who: &str, q: &Value) -> (StatusCode, Value) {
    let path = format!("/key-requests/{}/approve", q["id"].as_str().unwrap());
    post(app, &path, who, json!({"digest": q["digest"]})).await
}

/// How a request stands now.
async fn standing(app: &Router, q: &Value) -> Value {
    let all = get(app, "/key-requests").await;
    let all = all["items"].as_array().unwrap();
    all.iter().find(|r| r["id"] == q["id"]).unwrap().clone()
}

fn refused(r: &(StatusCode, Value), code: &str) {
    assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.1);
    assert_eq!(r.1["error"]["code"], code, "{}", r.1);
}

async fn audit(app: &Router) -> Vec<Value> {
    let a = get(app, "/audit?limit=200").await;
    assert_eq!(a["chain_ok"], true);
    a["items"].as_array().unwrap().clone()
}

fn entry<'a>(audit: &'a [Value], action: &str) -> &'a Value {
    audit
        .iter()
        .find(|e| e["action"] == action)
        .unwrap_or_else(|| panic!("no {action} in the audit log"))
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_second_owner_approves(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, app) = server(opts, connect).await;
    let (_, ana) = owner(&app, "ana").await;
    // Not before key setup is complete, nor with one Owner.
    let on = json!({"keys.two_admin": true});
    let (s, e) = set(&app, &ana, on.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    let off = ceremony(&app).await;
    let (s, e) = set(&app, &ana, on.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT, "one Owner is not enough: {e}");
    let (ben_id, ben) = owner(&app, "ben").await;

    // Off: as ever.
    let (s, k) = post(&app, "/keys", &ana, json!({"role": "command"})).await;
    assert_eq!((s, &k["status"]), (StatusCode::CREATED, &json!("next")));
    let given_up = format!("/keys/{}/retire", k["kid"].as_str().unwrap());
    let (s, k) = post(&app, &given_up, &ana, json!({})).await;
    assert_eq!((s, &k["status"]), (StatusCode::OK, &json!("retired")));
    assert_eq!(get(&app, "/key-requests").await["items"], json!([]));

    let (s, v) = set(&app, &ana, on).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // On: the operation waits, nothing has changed, and the same one waits once.
    let q = held(post(&app, "/keys", &ana, json!({"role": "policy"})).await);
    assert_eq!(q["operation"], "generate_key");
    assert_eq!(q["requested_by"], "user:ana");
    assert_eq!(q["body"]["lifetime_days"], 730, "defaults are written out");
    assert_eq!(keys(&app, "policy").await.len(), 1);
    let again = held(post(&app, "/keys", &ana, json!({"role": "policy"})).await);
    assert_eq!(again["id"], q["id"]);
    let open = get(&app, "/key-requests?open=true").await;
    assert_eq!(open["items"].as_array().unwrap().len(), 1);
    let home = get(&app, "/dashboard").await;
    assert!(
        home["approvals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["kind"] == "keys" && a["waiting"] == 1),
        "{home}"
    );

    // Neither the asker, nor the asker with another account's rights, nor a token approves it.
    refused(&approve(&app, &ana, &q).await, "second_admin_required");
    let (s, v) = post(
        &app,
        &format!("/users/{ben_id}/impersonate"),
        &ana,
        json!({"reason": "test"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let as_ben = v["token"].as_str().unwrap().to_string();
    refused(&approve(&app, &as_ben, &q).await, "second_admin_required");
    refused(&approve(&app, ADMIN, &q).await, "session_required");
    // Nor does a token ask.
    refused(
        &post(&app, "/keys", ADMIN, json!({"role": "command"})).await,
        "session_required",
    );
    // The approval names what the approver looked at.
    let path = format!("/key-requests/{}/approve", q["id"].as_str().unwrap());
    let (s, _) = post(&app, &path, &ben, json!({"digest": "0".repeat(64)})).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(standing(&app, &q).await["status"], "pending");

    // Another Owner does; once.
    let (s, r) = approve(&app, &ben, &q).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(
        (&r["status"], &r["decided_by"]),
        (&json!("done"), &json!("user:ben"))
    );
    let policy = keys(&app, "policy").await;
    assert_eq!(policy.len(), 2);
    assert_eq!(policy[1].1, "next");
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::CONFLICT);
    assert_eq!(keys(&app, "policy").await.len(), 2);
    let log = audit(&app).await;
    assert_eq!(entry(&log, "key_request.create")["actor"], "user:ana");
    assert_eq!(entry(&log, "key_request.approve")["actor"], "user:ben");
    let made = entry(&log, "signing_key.generate");
    assert_eq!(made["actor"], "user:ben");
    assert_eq!(made["detail"]["requested_by"], "user:ana");
    assert_eq!(made["detail"]["request_id"], q["id"]);

    // What can't be done is refused at once, not after an approval.
    let next = policy[1].0.clone();
    let activate = format!("/keys/{next}/activate");
    let (s, e) = post(&app, &activate, &ana, json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT, "no manifest lists it yet: {e}");

    // A manifest that announces a key, and the switch, in words the approver can check.
    let m = off.manifest(&app).await;
    let q = held(post(&app, "/key-manifests", &ben, m).await);
    let added = q["summary"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["name"] == "added")
        .unwrap();
    assert_eq!(added["value"], json!([format!("{next} (next)")]));
    assert_eq!(approve(&app, &ana, &q).await.0, StatusCode::OK);
    let q = held(post(&app, &activate, &ana, json!({})).await);
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::OK);
    assert_eq!(keys(&app, "policy").await[1].1, "active");

    // Denied by the other, withdrawn by the asker.
    let retire = format!("/keys/{}/retire", policy[0].0);
    let deny = |q: &Value| format!("/key-requests/{}/deny", q["id"].as_str().unwrap());
    let q = held(post(&app, &retire, &ana, json!({})).await);
    let (s, _) = post(&app, &deny(&q), &ben, json!({})).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(standing(&app, &q).await["status"], "denied");
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::CONFLICT);
    let q = held(post(&app, &retire, &ana, json!({})).await);
    post(&app, &deny(&q), &ana, json!({})).await;
    assert_eq!(standing(&app, &q).await["status"], "withdrawn");
    assert_eq!(keys(&app, "policy").await[0].1, "retiring");

    // Nobody answered in time.
    let q = held(post(&app, &retire, &ana, json!({})).await);
    sqlx::query("UPDATE key_requests SET expires_at = now() - interval '1 minute' WHERE id = $1::text::uuid")
        .bind(q["id"].as_str().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(standing(&app, &q).await["status"], "expired");
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::CONFLICT);
    let new = held(post(&app, &retire, &ana, json!({})).await);
    assert_ne!(new["id"], q["id"], "it can be asked for again");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn authorities_emergencies_and_changes_in_between(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let (_, app) = server(opts, connect).await;
    let (_, ana) = owner(&app, "ana").await;
    let (_, ben) = owner(&app, "ben").await;
    let off = ceremony(&app).await;
    let (s, v) = set(&app, &ana, json!({"keys.two_admin": true})).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // A next root pasted with its private key: only the certificates are kept.
    let two = mdm_pki::next_root(&off.ca, &off.ca_key, 15).unwrap();
    let pem = mdm_pki::der_to_pem;
    let pasted = format!("{}{}", pem(&two.cert), mdm_pki::key_to_pem(&off.ca_key));
    let body = json!({"certificate_pem": pasted, "cross_certificate_pem": pem(&two.cross)});
    let q = held(post(&app, "/pki/roots", &ana, body).await);
    assert!(!q.to_string().contains("PRIVATE KEY"), "{q}");
    assert_eq!(q["body"]["certificate_pem"], json!(pem(&two.cert)));
    let (s, r) = approve(&app, &ben, &q).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let pki = get(&app, "/pki").await;
    let root = |status: &str| {
        pki["authorities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["role"] == "root" && c["status"] == status)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let next = root("next");

    // Asked to switch to it, but it was given up before anybody approved that.
    let switch = held(
        post(
            &app,
            &format!("/pki/roots/{next}/activate"),
            &ana,
            json!({}),
        )
        .await,
    );
    let give_up = held(post(&app, &format!("/pki/roots/{next}/retire"), &ben, json!({})).await);
    assert_eq!(approve(&app, &ana, &give_up).await.0, StatusCode::OK);
    let (s, e) = approve(&app, &ben, &switch).await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    let closed = standing(&app, &switch).await;
    assert_eq!(closed["status"], "stale", "{closed}");
    assert!(closed["result"].is_string());

    // An intermediate's key is made at the approval.
    let role = json!({"role": "network"});
    let q = held(post(&app, "/pki/intermediates", &ana, role).await);
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::OK);
    let pki = get(&app, "/pki").await;
    let pending = pki["authorities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["role"] == "network")
        .unwrap();
    assert_eq!(pending["status"], "pending");
    let cert = json!({"certificate_pem": off.sign(pending["csr_pem"].as_str().unwrap())});
    let path = format!(
        "/pki/intermediates/{}/certificate",
        pending["id"].as_str().unwrap()
    );
    let q = held(post(&app, &path, &ben, cert).await);
    assert_eq!(approve(&app, &ana, &q).await.0, StatusCode::OK);

    // An emergency: with a next command key announced, one Owner revokes the leaked one at once,
    // and publishes the manifest that tells devices.
    let q = held(post(&app, "/keys", &ana, json!({"role": "command"})).await);
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::OK);
    let m = off.manifest(&app).await;
    let q = held(post(&app, "/key-manifests", &ana, m).await);
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::OK);
    let command = keys(&app, "command").await;
    let body = json!({"reason": "leaked", "replacement_kid": command[1].0});
    let path = format!("/keys/{}/revoke", command[0].0);
    let (s, k) = post(&app, &path, &ana, body).await;
    assert_eq!((s, &k["status"]), (StatusCode::OK, &json!("revoked")));
    assert_eq!(keys(&app, "command").await[1].1, "active");
    let m = off.manifest(&app).await;
    let (s, v) = post(&app, "/key-manifests", &ana, m).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let all = get(&app, "/key-requests").await;
    let alone: Vec<&Value> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["status"] == "emergency")
        .map(|r| &r["operation"])
        .collect();
    assert_eq!(alone, [&json!("publish_manifest"), &json!("revoke_key")]);
    let log = audit(&app).await;
    assert_eq!(entry(&log, "key_request.emergency")["actor"], "user:ana");
    assert_eq!(
        entry(&log, "signing_key.revoke")["detail"]["without_second_admin"],
        true
    );
    // The next manifest revokes nothing new: it waits again.
    let m = off.manifest(&app).await;
    held(post(&app, "/key-manifests", &ana, m).await);

    // A leaked CA is revoked and blocked on Windows devices by one Owner at once; allowing it
    // again takes two (docs/design/untrusted-certificates.md).
    let old = pending["id"].as_str().unwrap();
    let role = json!({"role": "network"});
    let q = held(post(&app, "/pki/intermediates", &ana, role).await);
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::OK);
    let pki = get(&app, "/pki").await;
    let new = pki["authorities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["role"] == "network" && c["status"] == "pending")
        .unwrap();
    let cert = json!({"certificate_pem": off.sign(new["csr_pem"].as_str().unwrap())});
    let path = format!(
        "/pki/intermediates/{}/certificate",
        new["id"].as_str().unwrap()
    );
    let q = held(post(&app, &path, &ana, cert).await);
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::OK);
    let path = format!("/pki/intermediates/{old}/withdraw");
    let leaked = json!({"compromised": true, "block": true});
    let (s, v) = post(&app, &path, &ana, leaked).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["blocked_at"].is_string(), "{v}");
    let path = format!("/pki/intermediates/{old}/unblock");
    let q = held(post(&app, &path, &ana, json!({})).await);
    assert_eq!(q["operation"], "unblock_intermediate", "{q}");
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::OK);
    let path = format!("/pki/intermediates/{old}/block");
    let (s, v) = post(&app, &path, &ben, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let log = audit(&app).await;
    assert_eq!(
        entry(&log, "pki.ca.block")["detail"]["without_second_admin"],
        true
    );
    assert_eq!(
        entry(&log, "pki.ca.unblock")["detail"]["requested_by"],
        "user:ana"
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn turning_it_off(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (_, app) = server(opts, connect).await;
    let (_, ana) = owner(&app, "ana").await;
    let (ben_id, ben) = owner(&app, "ben").await;
    ceremony(&app).await;
    let on = json!({"keys.two_admin": true});
    let off = json!({"keys.two_admin": false});
    let (s, v) = set(&app, &ana, on.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // With another Owner there, turning it off waits for them, although settings.two_admin is off;
    // a token can't ask for it.
    refused(&set(&app, ADMIN, off.clone()).await, "session_required");
    let (s, r) = set(&app, &ana, off.clone()).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{r}");
    let path = format!(
        "/settings/requests/{}/approve",
        r["request"]["id"].as_str().unwrap()
    );
    refused(
        &post(&app, &path, &ana, json!({})).await,
        "second_admin_required",
    );
    refused(
        &post(&app, &path, ADMIN, json!({})).await,
        "session_required",
    );
    let (s, v) = post(&app, &path, &ben, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, k) = post(&app, "/keys", &ana, json!({"role": "policy"})).await;
    assert_eq!(s, StatusCode::CREATED, "off again: {k}");

    // The other Owner is gone: nobody could approve, which the refusal says, and the only Owner
    // turns it off at once, also with two admins for settings.
    let both = json!({"keys.two_admin": true, "settings.two_admin": true});
    let (s, v) = set(&app, &ana, both).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let path = format!("/users/{ben_id}/reset");
    let (s, v) = post(&app, &path, ADMIN, json!({"disabled": true})).await;
    assert!(s.is_success(), "{v}");
    let (s, e) = post(&app, "/keys", &ana, json!({"role": "command"})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    let (s, v) = set(&app, &ana, off).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, k) = post(&app, "/keys", &ana, json!({"role": "command"})).await;
    assert_eq!(s, StatusCode::CREATED, "{k}");
    // And can't turn it on again alone.
    assert_eq!(set(&app, &ana, on).await.0, StatusCode::CONFLICT);
}

/// Automatic agent releases with two admins for keys: the publisher's key is registered only as a
/// second Owner approved it, and turning the option on together with turning `keys.two_admin` off
/// needs both that Owner and an index with every signature the pinned keys require.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn automatic_agent_releases(opts: PgPoolOptions, connect: PgConnectOptions) {
    use mdm_core::updates;
    let (pool, app) = server(opts, connect).await;
    let (_, ana) = owner(&app, "ana").await;
    let (_, ben) = owner(&app, "ben").await;
    let off = ceremony(&app).await;
    let (s, v) = set(&app, &ana, json!({"keys.two_admin": true})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ok = |(s, v): (StatusCode, Value)| assert_eq!(s, StatusCode::OK, "{v}");

    // The key: asked for by one Owner, and exactly that key is what the other one lets in.
    let publisher = SigningKey::from_bytes(&[5; 32]);
    let public = b64(publisher.verifying_key().as_bytes());
    let pin = |name: &str, key: &str| json!({ "agent_source.keys": format!("{name}:{key}") });
    ok(set(&app, &ana, pin("index-1", &public)).await);
    let path = "/key-manifests/publisher-keys";
    refused(
        &post(&app, path, ADMIN, json!({})).await,
        "session_required",
    );
    let q = held(post(&app, path, &ana, json!({})).await);
    assert_eq!(q["operation"], "add_publisher_keys", "{q}");
    let shown = q["summary"].to_string();
    let sha = mdm_core::secrets::sha256_hex(publisher.verifying_key().as_bytes());
    assert!(shown.contains("index-1") && shown.contains(&sha), "{shown}");
    refused(&approve(&app, &ana, &q).await, "second_admin_required");
    assert!(keys(&app, "publisher").await.is_empty());
    let other = b64(SigningKey::from_bytes(&[6; 32]).verifying_key().as_bytes());
    ok(set(&app, &ana, pin("index-1", &other)).await);
    ok(approve(&app, &ben, &q).await);
    let all = get(&app, "/keys").await;
    let registered: Vec<&Value> = all
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["role"] == "publisher")
        .collect();
    assert_eq!(registered.len(), 1, "{all}");
    assert_eq!(registered[0]["public_key"], public.as_str(), "{all}");
    let log = audit(&app).await;
    let e = entry(&log, "publisher_key.register");
    assert_eq!(e["detail"]["requested_by"], "user:ana", "{e}");
    ok(set(&app, &ana, pin("index-1", &public)).await);
    // The manifest that lists it waits for the second Owner as well.
    let q = held(post(&app, "/key-manifests", &ana, off.manifest(&app).await).await);
    ok(approve(&app, &ben, &q).await);

    // An index as staging stores it, without the ML-DSA signature at first.
    let now = chrono::Utc::now();
    let bytes = serde_json::to_vec(&json!({
        "format": "agent_index@1", "serial": 1,
        "published_at": now, "expires_at": now + chrono::Duration::days(30),
        "agents": [{"version": "99.0.0", "packages": [
            {"flavour": "deb-x86_64", "sha256": "a".repeat(64), "size": 1, "url": "a.deb"},
        ]}],
    }))
    .unwrap();
    let index: updates::AgentIndex = serde_json::from_slice(&bytes).unwrap();
    let sig = updates::sign_index(&bytes, "index-1", &publisher);
    let pq = mdm_core::pq::MlDsaKey::from_seed(&[11; 32]);
    let pq_sig = serde_json::to_vec(&updates::sign_index_pq(&bytes, "index-pq-1", &pq)).unwrap();
    let store = |pq_sig: Option<Vec<u8>>| {
        let (pool, index, sig, bytes) = (&pool, &index, &sig, &bytes);
        async move {
            let mut conn = pool.acquire().await.unwrap();
            let read = mdm_db::agent_updates::VerifiedIndex {
                index,
                sig,
                pq_sig: pq_sig.as_deref(),
                bytes,
            };
            let url = "https://example.org/agent-index.json";
            mdm_db::agent_updates::record_check(
                &mut conn,
                DEFAULT_TENANT_ID,
                url,
                Some(read),
                None,
            )
            .await
            .unwrap();
        }
    };
    let both = json!({"keys.two_admin": false, "agent_updates.auto_release": true});
    let (s, e) = set(&app, &ana, both.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT, "no index yet: {e}");
    store(None).await;

    // Together with turning the approval off, the option waits for the other Owner too.
    let (s, r) = set(&app, &ana, both).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{r}");
    let path = format!(
        "/settings/requests/{}/approve",
        r["request"]["id"].as_str().unwrap()
    );
    refused(
        &post(&app, &path, &ana, json!({})).await,
        "second_admin_required",
    );
    let now_set = || async {
        let v = mdm_db::settings::load(&pool, DEFAULT_TENANT_ID)
            .await
            .unwrap();
        (
            v.bool("keys.two_admin"),
            v.bool("agent_updates.auto_release"),
        )
    };
    assert_eq!(now_set().await, (true, false));
    // An ML-DSA key pinned meanwhile counts at the approval.
    let pin = format!("index-pq-1:{}", b64(&pq.public_key()));
    ok(set(&app, &ana, json!({ "agent_source.pq_keys": pin })).await);
    let (s, e) = post(&app, &path, &ben, json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    assert!(e.to_string().contains("ML-DSA"), "{e}");
    assert_eq!(now_set().await, (true, false));
    store(Some(pq_sig)).await;
    ok(post(&app, &path, &ben, json!({})).await);
    assert_eq!(now_set().await, (false, true));
}
