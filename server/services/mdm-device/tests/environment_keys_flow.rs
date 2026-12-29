// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Keys from the server's environment (docs/design/key-inventory-and-rotation.md, "Keys from the
//! server's environment"): their first use is remembered without the key or its hash, an age the
//! server can't know isn't claimed, and a key past its lifetime is on certificate health and the
//! home page until it is replaced and taken out.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use mdm_api::{environment_keys, AppState};
use mdm_core::DEFAULT_TENANT_ID;
use mdm_signer::Kek;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const PROXY_1: &str = "proxy-key-one-0123456789abcdef0123456789";
const PROXY_2: &str = "proxy-key-two-0123456789abcdef0123456789";

async fn pool(opts: PgPoolOptions, connect: PgConnectOptions) -> PgPool {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap()
}

/// What `mdm-api` does at a start with these keys.
async fn start(pool: &PgPool, kek: &str, proxy: &str, backup: &str) -> AppState {
    let tokens = [ADMIN.to_string()];
    let kek = Kek::parse(kek).unwrap();
    let st = AppState::new(pool.clone(), DEFAULT_TENANT_ID, &tokens).with_kek(kek.clone());
    let keys = environment_keys::present(&kek, &tokens, |k: &str| match k {
        "MDM_DEVICE_PROXY_KEYS" => Some(proxy.to_string()),
        "MDM_BACKUP_RECIPIENTS" => Some(backup.to_string()),
        _ => None,
    });
    environment_keys::record(&st, &keys).await.unwrap();
    st
}

async fn get(st: &AppState, uri: &str) -> Value {
    let r = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .body(Body::empty())
        .unwrap();
    let resp = mdm_api::router(st.clone()).oneshot(r).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{uri}");
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&b).unwrap()
}

/// The keys of one kind on certificate health, in their order.
async fn keys(st: &AppState, kind: &str) -> Vec<Value> {
    get(st, "/api/v1/pki/health").await["environment_keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["kind"] == kind)
        .cloned()
        .collect()
}

async fn age(pool: &PgPool, days: i32) {
    sqlx::query(
        "UPDATE environment_keys SET first_seen_at = first_seen_at - make_interval(days => $1)",
    )
    .bind(days)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn reminds_until_the_key_is_replaced(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool(opts, connect).await;
    let (kek1, kek2) = (Kek::generate_spec("kek-1"), Kek::generate_spec("kek-2"));
    let st = start(&pool, &kek1, PROXY_1, "backup-1:age1one").await;

    // A new installation: the keys are as old as it is.
    let k = &keys(&st, "device_proxy").await[0];
    assert_eq!(k["variable"], "MDM_DEVICE_PROXY_KEYS");
    assert_eq!(k["kid"], Value::Null);
    assert_eq!(k["age_known"], true);
    assert_eq!((&k["warn"], &k["action"]), (&json!(false), &Value::Null));
    assert_eq!(keys(&st, "kek").await[0]["kid"], "kek-1");
    assert_eq!(keys(&st, "admin_token").await.len(), 1);

    // A year later every yearly key is due, the backup key (3 years) isn't.
    age(&pool, 370).await;
    let st = start(&pool, &kek1, PROXY_1, "backup-1:age1one").await;
    for kind in ["kek", "device_proxy", "admin_token"] {
        let k = &keys(&st, kind).await[0];
        assert_eq!(
            (&k["warn"], &k["action"]),
            (&json!(true), &json!("replace"))
        );
        assert_eq!(k["days"], 370);
    }
    assert_eq!(keys(&st, "backup").await[0]["warn"], false);
    let home = get(&st, "/api/v1/dashboard").await;
    let due = home["certificates"]["environment_keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["warn"] == true)
        .count();
    assert_eq!(due, 3);

    // The new ones in front of the old ones: the old proxy key goes, the old KEK stays.
    let kek = format!("{kek2},{kek1}");
    let st = start(
        &pool,
        &kek,
        &format!("{PROXY_2},{PROXY_1}"),
        "backup-1:age1one",
    )
    .await;
    let p = keys(&st, "device_proxy").await;
    assert_eq!((&p[0]["warn"], &p[0]["days"]), (&json!(false), &json!(0)));
    assert_eq!(p[0]["age_known"], true);
    assert_eq!(p[1]["action"], "remove");
    let k = keys(&st, "kek").await;
    assert_eq!(
        (&k[0]["kid"], &k[0]["warn"]),
        (&json!("kek-2"), &json!(false))
    );
    assert_eq!(
        (&k[1]["kid"], &k[1]["warn"]),
        (&json!("kek-1"), &json!(false))
    );

    // Taken out, then back: it keeps its age. The marks were sealed again under the new KEK.
    let st = start(&pool, &kek2, PROXY_2, "").await;
    assert_eq!(keys(&st, "device_proxy").await.len(), 1);
    assert!(keys(&st, "backup").await.is_empty());
    let st = start(&pool, &kek2, PROXY_1, "").await;
    assert_eq!(keys(&st, "device_proxy").await[0]["days"], 370);

    // The audit log names the kind and the key's name, nothing else.
    let log: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, detail FROM audit_log WHERE action LIKE 'environment_key.%' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(log.contains(&(
        "environment_key.added".into(),
        json!({"kind": "kek", "kid": "kek-2"})
    )));
    assert!(log.contains(&(
        "environment_key.removed".into(),
        json!({"kind": "device_proxy", "kid": null})
    )));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn never_claims_an_age_it_cannot_know(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool(opts, connect).await;
    // An installation from before the server watched its keys.
    sqlx::query("INSERT INTO device_groups (id, tenant_id, name) VALUES ($1, $2, 'Office')")
        .bind(uuid::Uuid::new_v4())
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    let kek1 = Kek::generate_spec("kek-1");
    let st = start(&pool, &kek1, PROXY_1, "").await;
    assert_eq!(keys(&st, "device_proxy").await[0]["age_known"], false);
    assert_eq!(keys(&st, "kek").await[0]["age_known"], false);

    // A key added later is new.
    let both = format!("{PROXY_2},{PROXY_1}");
    let st = start(&pool, &kek1, &both, "").await;
    let p = keys(&st, "device_proxy").await;
    assert_eq!(
        (&p[0]["age_known"], &p[1]["age_known"]),
        (&json!(true), &json!(false))
    );

    // The KEK replaced without the old one beside it: the marks don't open any more, so the same
    // keys can't be told from new ones.
    let st = start(&pool, &Kek::generate_spec("kek-9"), &both, "").await;
    let p = keys(&st, "device_proxy").await;
    assert_eq!(p.len(), 2);
    assert!(p.iter().all(|k| k["age_known"] == false));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn stores_neither_the_key_nor_its_hash(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool(opts, connect).await;
    let kek = Kek::generate_spec("kek-1");
    let st = start(&pool, &kek, PROXY_1, "backup-1:age1one").await;
    start(&pool, &kek, PROXY_2, "backup-1:age1one").await;
    let rows: String = sqlx::query_scalar(
        "SELECT (SELECT string_agg(k::text, ' ') FROM environment_keys k)
             || (SELECT coalesce(string_agg(a::text, ' '), '') FROM audit_log a)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let answer = get(&st, "/api/v1/pki/health").await.to_string();
    assert!(!answer.contains("mark"));
    let kek_secret = kek.split_once(':').unwrap().1;
    for secret in [ADMIN, PROXY_1, PROXY_2, kek_secret, "age1one"] {
        let hash: String = Sha256::digest(secret.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        for text in [&rows, &answer] {
            assert!(!text.contains(secret));
            assert!(!text.contains(&hash));
        }
    }
}
