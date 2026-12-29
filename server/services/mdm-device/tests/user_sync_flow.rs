// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Settings sync end to end through the server (docs/design/user-settings-sync.md; contract
//! docs/contracts/v1.md §36): a person links an OS account on two devices (password, then a
//! console link code), the first device makes the vault and uploads an item the second one pulls
//! and opens; compare-and-set conflicts, limits refused as a whole batch, a stale vault, a reset,
//! the admin overview and links, and nothing secret in the audit log.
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
    user_sync::{
        crypto::{new_vault, Kdf, Owner},
        ItemPlain,
    },
    DEFAULT_TENANT_ID,
};
use mdm_signer::Kek;
use rand::{rngs::StdRng, SeedableRng};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const SYNC_PASSWORD: &str = "a sync password only I know";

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
        root: SigningKey::from_bytes(&[7; 32]),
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
    let (_, draft) = admin(&l, Method::GET, "/api/v1/key-manifests/draft", None).await;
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
    for kid in kids {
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

/// A group whose policy holds `desktop.user_sync@1` = `value` (none when null).
async fn group(l: &Lab, name: &str, value: Value) -> String {
    let (_, g) = admin(
        l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": name})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    if !value.is_null() {
        let (_, p) = admin(
            l,
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name": format!("Sync {name}")})),
        )
        .await;
        let pid = p["id"].as_str().unwrap().to_string();
        let (s, v) = admin(
            l,
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(json!({"settings": [{"type": "desktop.user_sync@1", "value": value}]})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let (s, v) = admin(
            l,
            Method::PUT,
            &format!("/api/v1/device-groups/{gid}/policies"),
            Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
        )
        .await;
        assert!(s.is_success(), "{v}");
    }
    gid
}

/// Enrolls a Linux device into `gid`; returns (credential, device id).
async fn enroll(l: &Lab, gid: &str, serial: &str) -> (String, String) {
    let (_, tok) = admin(
        l,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let (s, e) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": tok["token"], "platform": "linux", "serial": serial, "hostname": serial})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_credential"].as_str().unwrap().to_string(),
        e["device_id"].as_str().unwrap().to_string(),
    )
}

async fn new_user(l: &Lab, username: &str, password: &str) -> String {
    let (s, u) = admin(
        l,
        Method::POST,
        "/api/v1/end-users",
        Some(json!({"username": username, "display_name": username})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let id = u["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        l,
        Method::POST,
        &format!("/api/v1/end-users/{id}/password"),
        Some(json!({"password": password, "must_change": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    id
}

fn item(key: &str, secret: &str) -> ItemPlain {
    ItemPlain {
        provider: "git.credentials@1".into(),
        key: key.into(),
        value: json!({"username": "alice", "secret": secret}),
        value_by_platform: Default::default(),
        platforms: vec![],
        modified_at: "2026-12-05T08:00:00Z".into(),
        device: "test".into(),
        deleted: false,
        history: vec![],
    }
}

#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn sync_between_two_devices(pool: PgPool) {
    let l = setup(&pool).await;
    let gid = group(&l, "Staff", json!({"enabled": true, "who": "primary_user"})).await;
    let off = group(&l, "No sync", Value::Null).await;
    let (a, _a_id) = enroll(&l, &gid, "PC-A").await;
    let (b, b_id) = enroll(&l, &gid, "PC-B").await;
    let (c, _) = enroll(&l, &off, "PC-C").await;
    let alice = new_user(&l, "alice", "alices-password-1").await;
    let owner = Owner {
        tenant: DEFAULT_TENANT_ID,
        user: alice.parse().unwrap(),
    };

    // An unlinked account has nothing.
    let (s, _) = dev(
        &l,
        &a,
        Method::GET,
        "/device/v1/user-sync/vault?os_account=alice",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Linking: wrong password, a device whose policy has no sync, then the right password.
    let link = |pw: &str| json!({"os_account": "alice", "username": "alice", "password": pw});
    let (s, v) = dev(
        &l,
        &a,
        Method::POST,
        "/device/v1/user-sync/link",
        Some(link("wrong-password-1")),
    )
    .await;
    assert_eq!(
        (s, v["result"].as_str()),
        (StatusCode::OK, Some("bad_credentials"))
    );
    let (_, v) = dev(
        &l,
        &c,
        Method::POST,
        "/device/v1/user-sync/link",
        Some(link("alices-password-1")),
    )
    .await;
    assert_eq!(v["result"], "not_allowed");
    let (_, v) = dev(
        &l,
        &a,
        Method::POST,
        "/device/v1/user-sync/link",
        Some(link("alices-password-1")),
    )
    .await;
    assert_eq!(v["result"], "ok", "{v}");
    assert_eq!(v["user_id"], alice);

    // Device B links with a one-time code from the console; the code works once.
    let (s, code) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/end-users/{alice}/user-sync/link-codes"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{code}");
    let typed = code["code"]
        .as_str()
        .unwrap()
        .to_lowercase()
        .replace('-', " ");
    let (_, v) = dev(
        &l,
        &b,
        Method::POST,
        "/device/v1/user-sync/link",
        Some(json!({"os_account": "ALICE", "code": typed})),
    )
    .await;
    assert_eq!(v["result"], "ok", "{v}");
    let (_, v) = dev(
        &l,
        &b,
        Method::POST,
        "/device/v1/user-sync/link",
        Some(json!({"os_account": "other", "code": code["code"]})),
    )
    .await;
    assert_eq!(v["result"], "bad_credentials");

    // No vault yet: device A makes one.
    let (s, v) = dev(
        &l,
        &a,
        Method::GET,
        "/device/v1/user-sync/vault?os_account=alice",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["header"].is_null());
    assert_eq!(v["header_version"], 0);
    assert_eq!(v["limit"], 10 * 1024 * 1024);
    assert_eq!(v["kdf_m_kib"], 128 * 1024);
    let mut rng = StdRng::seed_from_u64(5);
    let kdf = Kdf::new(&mut rng, 65_536, 3, 1);
    let (header, unlocked, _) = new_vault(&mut rng, owner, SYNC_PASSWORD, kdf, false).unwrap();
    let put = json!({"os_account": "alice", "header": header, "base_header_version": 0});
    let (s, v) = dev(
        &l,
        &a,
        Method::PUT,
        "/device/v1/user-sync/vault",
        Some(put.clone()),
    )
    .await;
    assert_eq!(
        (s, v["result"].as_str()),
        (StatusCode::OK, Some("ok")),
        "{v}"
    );
    assert_eq!(v["header_version"], 1);
    let (_, v) = dev(&l, &b, Method::PUT, "/device/v1/user-sync/vault", Some(put)).await;
    assert_eq!(v["result"], "conflict");
    // A header with weak key derivation is refused.
    let mut weak = serde_json::to_value(&header).unwrap();
    weak["kdf"]["m_kib"] = json!(1024);
    let (s, _) = dev(
        &l,
        &a,
        Method::PUT,
        "/device/v1/user-sync/vault",
        Some(json!({"os_account": "alice", "header": weak, "base_header_version": 1})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Device A uploads a login.
    let id = unlocked.item_id("git.credentials@1", "https://gitlab.example.org/alice");
    let sealed = unlocked.seal_item(
        &mut rng,
        owner,
        &id,
        1,
        &item("https://gitlab.example.org/alice", "glpat-secret-1"),
    );
    let change = |base: i64, ct: &str| json!({"os_account": "alice", "header_version": 1, "changes": [{"item_id": id, "base_version": base, "ciphertext": ct}]});
    let (s, v) = dev(
        &l,
        &a,
        Method::POST,
        "/device/v1/user-sync/items",
        Some(change(0, &sealed)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["results"][0]["result"], "ok");
    assert_eq!(v["results"][0]["version"], 1);
    assert!(v["used"].as_i64().unwrap() > 0);
    // The same base again is a conflict carrying the current item.
    let (_, v) = dev(
        &l,
        &a,
        Method::POST,
        "/device/v1/user-sync/items",
        Some(change(0, &sealed)),
    )
    .await;
    assert_eq!(v["results"][0]["result"], "conflict");
    assert_eq!(v["results"][0]["current"]["ciphertext"], sealed);

    // Device B pulls and opens it with the keys only Alice's devices have.
    let (s, v) = dev(
        &l,
        &b,
        Method::GET,
        "/device/v1/user-sync/items?os_account=alice&since=0",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["more"], false);
    let cursor = v["cursor"].as_i64().unwrap();
    let got = &v["items"][0];
    let opened = unlocked
        .open_item(
            owner,
            got["item_id"].as_str().unwrap(),
            got["version"].as_i64().unwrap(),
            got["ciphertext"].as_str().unwrap(),
        )
        .unwrap();
    assert_eq!(opened.value["secret"], "glpat-secret-1");
    // Nothing new since the cursor.
    let (_, v) = dev(
        &l,
        &b,
        Method::GET,
        &format!("/device/v1/user-sync/items?os_account=alice&since={cursor}"),
        None,
    )
    .await;
    assert!(v["items"].as_array().unwrap().is_empty());

    // B updates it (version 2) and deletes nothing; A pulls the change.
    let sealed2 = unlocked.seal_item(
        &mut rng,
        owner,
        &id,
        2,
        &item("https://gitlab.example.org/alice", "glpat-secret-2"),
    );
    let (_, v) = dev(
        &l,
        &b,
        Method::POST,
        "/device/v1/user-sync/items",
        Some(change(1, &sealed2)),
    )
    .await;
    assert_eq!(v["results"][0]["version"], 2, "{v}");
    let (_, v) = dev(
        &l,
        &a,
        Method::GET,
        &format!("/device/v1/user-sync/items?os_account=alice&since={cursor}"),
        None,
    )
    .await;
    assert_eq!(v["items"][0]["device_id"], b_id);

    // A device that saw more than this server has (restored from a backup) is told to start over.
    let ahead = cursor + 50;
    let (_, v) = dev(
        &l,
        &a,
        Method::GET,
        &format!("/device/v1/user-sync/items?os_account=alice&since={ahead}"),
        None,
    )
    .await;
    assert!(v["complete_since"].as_i64().unwrap() > ahead, "{v}");

    // Garbage is refused as a bad request, not stored.
    let (s, _) = dev(
        &l,
        &a,
        Method::POST,
        "/device/v1/user-sync/items",
        Some(change(2, "bm90LWEtc2VhbGVkLWl0ZW0")),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Limits: Alice's own limit at 0 MB refuses growth as a whole batch.
    let (s, v) = admin(
        &l,
        Method::PUT,
        &format!("/api/v1/end-users/{alice}/user-sync/limit"),
        Some(json!({"max_mb": 0})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["source"], "person");
    let id2 = unlocked.item_id("git.credentials@1", "https://github.com/alice");
    let sealed3 = unlocked.seal_item(
        &mut rng,
        owner,
        &id2,
        1,
        &item("https://github.com/alice", "ghp-1"),
    );
    let (s, v) = dev(&l, &a, Method::POST, "/device/v1/user-sync/items", Some(json!({"os_account": "alice", "header_version": 1, "changes": [{"item_id": id2, "base_version": 0, "ciphertext": sealed3}]}))).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{v}");
    assert_eq!(
        (v["result"].as_str(), v["which"].as_str()),
        (Some("over_limit"), Some("per_user"))
    );
    let (_, v) = admin(
        &l,
        Method::PUT,
        &format!("/api/v1/end-users/{alice}/user-sync/limit"),
        Some(json!({"max_mb": null})),
    )
    .await;
    assert_eq!(v["source"], "server");
    // A group limit applies to people with a device in the group.
    let (s, _) = admin(
        &l,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/user-sync/limit"),
        Some(json!({"max_mb": 50})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, v) = dev(
        &l,
        &a,
        Method::GET,
        "/device/v1/user-sync/vault?os_account=alice",
        None,
    )
    .await;
    assert_eq!(v["limit"], 50 * 1024 * 1024);

    // The admin overview: usage, devices, links; never content.
    let (s, v) = admin(&l, Method::GET, "/api/v1/user-sync", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let row = &v["items"][0];
    assert_eq!(
        (
            row["username"].as_str(),
            row["devices"].as_i64(),
            row["items"].as_i64()
        ),
        (Some("alice"), Some(2), Some(1))
    );
    let (_, v) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/devices/{b_id}/user-sync/links"),
        None,
    )
    .await;
    assert_eq!(v["items"][0]["linked_by"], "code");

    // Reset: data gone, the header version moves on, the old vault's uploads are refused.
    let (s, _) = admin(
        &l,
        Method::DELETE,
        &format!("/api/v1/end-users/{alice}/user-sync"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, v) = dev(
        &l,
        &a,
        Method::GET,
        "/device/v1/user-sync/vault?os_account=alice",
        None,
    )
    .await;
    assert!(v["header"].is_null());
    assert_eq!(v["header_version"], 2);
    assert_eq!(v["used"], 0);
    let (s, v) = dev(
        &l,
        &a,
        Method::POST,
        "/device/v1/user-sync/items",
        Some(change(0, &sealed)),
    )
    .await;
    assert_eq!(
        (s, v["result"].as_str()),
        (StatusCode::CONFLICT, Some("stale_vault"))
    );
    let (_, v) = dev(
        &l,
        &b,
        Method::GET,
        &format!("/device/v1/user-sync/items?os_account=alice&since={cursor}"),
        None,
    )
    .await;
    assert!(v["complete_since"].as_i64().unwrap() > cursor, "{v}");

    // Unlink on device B.
    let (s, _) = dev(
        &l,
        &b,
        Method::DELETE,
        "/device/v1/user-sync/link?os_account=alice",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = dev(
        &l,
        &b,
        Method::GET,
        "/device/v1/user-sync/vault?os_account=alice",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The audit log has the links, the reset and the refusal, and no password or ciphertext.
    let entries = mdm_db::audit::list(&pool, DEFAULT_TENANT_ID).await.unwrap();
    let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    for a in [
        "user_sync.linked",
        "user_sync.enabled",
        "user_sync.limit_refused",
        "user_sync.reset",
        "user_sync.unlinked",
        "user_sync.link_code_created",
    ] {
        assert!(actions.contains(&a), "{a} missing");
    }
    let all = serde_json::to_string(&entries).unwrap();
    for secret in [
        "alices-password-1",
        SYNC_PASSWORD,
        &sealed,
        code["code"].as_str().unwrap(),
    ] {
        assert!(!all.contains(secret), "audit log holds a secret");
    }
}

/// `who: primary_user` (the default, like `enabled`, which a policy may leave out): another
/// person can't link on someone else's device.
#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn only_the_primary_user_links(pool: PgPool) {
    let l = setup(&pool).await;
    let gid = group(&l, "Staff", json!({})).await;
    let (a, a_id) = enroll(&l, &gid, "PC-A").await;
    let alice = new_user(&l, "alice", "alices-password-1").await;
    new_user(&l, "bob", "bobs-password-12").await;
    let (s, v) = admin(
        &l,
        Method::PATCH,
        &format!("/api/v1/devices/{a_id}"),
        Some(json!({"primary_user_id": alice})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (_, v) = dev(
        &l,
        &a,
        Method::POST,
        "/device/v1/user-sync/link",
        Some(json!({"os_account": "bob", "username": "bob", "password": "bobs-password-12"})),
    )
    .await;
    assert_eq!(v["result"], "not_allowed");
    let (_, v) = dev(
        &l,
        &a,
        Method::POST,
        "/device/v1/user-sync/link",
        Some(json!({"os_account": "alice", "username": "alice", "password": "alices-password-1"})),
    )
    .await;
    assert_eq!(v["result"], "ok");
}
