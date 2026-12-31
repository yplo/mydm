// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Agent packages from the publisher's index (PLAN.md, "Agent and server updates from the
//! console"): once staging has a package in the content store it records the agent release,
//! as its restricted role; and the index's two signatures. Needs `DATABASE_URL`.

mod common;
use mdm_core::updates::{sign_index, sign_index_pq};
use mdm_core::DEFAULT_TENANT_ID;
use mdm_db::agent_updates as db;
use sqlx::PgPool;

async fn listed(owner: &PgPool, sha: &str, version: &str) {
    sqlx::query(
        "INSERT INTO agent_source_packages (tenant_id, sha256, version, flavour, size, url, state, wanted_by, wanted_at)
         VALUES ($1, $2, $3, 'deb-x86_64', 10, $4, 'wanted', 'download', now())",
    )
    .bind(DEFAULT_TENANT_ID)
    .bind(sha)
    .bind(version)
    .bind(format!("https://example.org/mydm-agent_{version}_amd64.deb"))
    .execute(owner)
    .await
    .unwrap();
}

/// The NAS's agent downloads never finished (14 Dec 2026): the package was downloaded every
/// minute, then recording its release failed with "permission denied for table agent_releases".
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn staging_records_downloaded_agent_releases(pool: PgPool) {
    let staging = common::staging_role_pool(&pool).await;
    let new = "a".repeat(64);
    let old = "b".repeat(64);
    listed(&pool, &new, "26.12.14").await;
    listed(&pool, &old, "26.12.2").await;

    let wanted = db::wanted(&staging, DEFAULT_TENANT_ID, false)
        .await
        .unwrap();
    assert_eq!(wanted.len(), 2);
    // The newer one first (it becomes current), then the older one (kept, not current).
    for sha in [&new, &old] {
        let p = wanted.iter().find(|p| &p.sha256 == sha).unwrap();
        let mut tx = staging.begin().await.unwrap();
        db::mark_cached(&mut tx, DEFAULT_TENANT_ID, p, "system:staging")
            .await
            .expect("staging may record the release it downloaded");
        tx.commit().await.unwrap();
    }

    let rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT version, is_current FROM agent_releases WHERE tenant_id = $1 AND flavour = 'deb-x86_64' ORDER BY version",
    )
    .bind(DEFAULT_TENANT_ID)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            ("26.12.14".to_string(), true),
            ("26.12.2".to_string(), false)
        ]
    );
    let cached: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_source_packages WHERE tenant_id = $1 AND state = 'cached'",
    )
    .bind(DEFAULT_TENANT_ID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cached, 2);
}

/// The index over HTTP: nothing changes while no ML-DSA key is pinned (the second signature isn't
/// even asked for); with one, an index whose `.pq.sig` is missing or wrong is refused and the one
/// held stays, and one with both signatures is taken.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn index_needs_the_ml_dsa_signature_once_its_key_is_pinned(pool: PgPool) {
    use axum::{extract::State, http::StatusCode, http::Uri, response::IntoResponse, Router};
    use mdm_db::settings;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Mirror {
        files: HashMap<String, Vec<u8>>,
        asked: Vec<String>,
    }
    type Shared = Arc<Mutex<Mirror>>;
    async fn serve(State(m): State<Shared>, uri: Uri) -> axum::response::Response {
        let mut m = m.lock().unwrap();
        m.asked.push(uri.path().to_string());
        match m.files.get(uri.path()) {
            Some(b) => b.clone().into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }

    let _ = rustls::crypto::ring::default_provider().install_default();
    let mirror = Shared::default();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/agent-index.json", l.local_addr().unwrap());
    let app = Router::new().fallback(serve).with_state(mirror.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

    let ed = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
    let pq = mdm_core::pq::MlDsaKey::from_seed(&[15; 32]);
    let b64 = mdm_core::envelope::b64;
    let set = |key: &'static str, value: String| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            settings::store(
                &mut tx,
                DEFAULT_TENANT_ID,
                key,
                settings::Change::Value(value.into()),
                "test",
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
    };
    set("agent_source.url", url).await;
    set(
        "agent_source.keys",
        format!("index-1:{}", b64(ed.verifying_key().as_bytes())),
    )
    .await;

    let now = chrono::Utc::now();
    let publish_as = |serial: u64, second: Option<(&str, &mdm_core::pq::MlDsaKey)>| {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "format": "agent_index@1", "serial": serial,
            "published_at": now, "expires_at": now + chrono::Duration::days(30),
            "agents": [], "server": [],
        }))
        .unwrap();
        let mut m = mirror.lock().unwrap();
        m.asked.clear();
        m.files.clear();
        m.files.insert(
            "/agent-index.json.sig".into(),
            serde_json::to_vec(&sign_index(&bytes, "index-1", &ed)).unwrap(),
        );
        if let Some((kid, k)) = second {
            m.files.insert(
                "/agent-index.json.pq.sig".into(),
                serde_json::to_vec(&sign_index_pq(&bytes, kid, k)).unwrap(),
            );
        }
        m.files.insert("/agent-index.json".into(), bytes);
    };
    let publish = |serial: u64, second: Option<&mdm_core::pq::MlDsaKey>| {
        publish_as(serial, second.map(|k| ("index-pq-1", k)))
    };
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(
            std::env::temp_dir().join(format!("mdm-agent-index-{}", uuid::Uuid::new_v4())),
        ),
        feed_keys: vec![],
        egress: Default::default(),
        max_bytes: 1 << 20,
    };
    // Each check a day later, so it is due.
    let check = |day: i64| {
        let (staging, pool) = (&staging, &pool);
        async move {
            let ok = staging
                .check_agent_index(now + chrono::Duration::days(day))
                .await
                .unwrap();
            let s = db::source_state(pool, DEFAULT_TENANT_ID)
                .await
                .unwrap()
                .unwrap();
            (ok, s.serial, s.error.unwrap_or_default())
        }
    };

    publish(1, None);
    assert_eq!(check(1).await, (true, Some(1), String::new()));
    assert!(!mirror
        .lock()
        .unwrap()
        .asked
        .iter()
        .any(|p| p.ends_with(".pq.sig")));

    set(
        "agent_source.pq_keys",
        format!("index-pq-1:{}", b64(&pq.public_key())),
    )
    .await;
    publish(2, None);
    let (ok, serial, error) = check(2).await;
    assert!(!ok && serial == Some(1), "{serial:?}");
    assert!(error.contains("agent-index.json.pq.sig"), "{error}");
    publish(3, Some(&mdm_core::pq::MlDsaKey::from_seed(&[16; 32])));
    let (ok, serial, error) = check(3).await;
    assert!(!ok && serial == Some(1), "{serial:?}");
    assert!(error.contains("bad ML-DSA signature"), "{error}");
    publish(4, Some(&pq));
    assert_eq!(check(4).await, (true, Some(4), String::new()));

    // The key is replaced: both pinned while the publisher changes over, then the new one alone.
    let next = mdm_core::pq::MlDsaKey::from_seed(&[17; 32]);
    let pin = |kid: &str, k: &mdm_core::pq::MlDsaKey| format!("{kid}:{}", b64(&k.public_key()));
    let both = format!("{},{}", pin("index-pq-1", &pq), pin("index-pq-2", &next));
    set("agent_source.pq_keys", both).await;
    publish(5, Some(&pq));
    assert_eq!(check(5).await, (true, Some(5), String::new()));
    publish_as(6, Some(("index-pq-2", &next)));
    assert_eq!(check(6).await, (true, Some(6), String::new()));
    set("agent_source.pq_keys", pin("index-pq-2", &next)).await;
    publish(7, Some(&pq));
    let (ok, serial, error) = check(7).await;
    assert!(!ok && serial == Some(6), "{serial:?}");
    assert!(error.contains("index-pq-1 is not pinned"), "{error}");
    publish_as(8, Some(("index-pq-2", &next)));
    assert_eq!(check(8).await, (true, Some(8), String::new()));
}
