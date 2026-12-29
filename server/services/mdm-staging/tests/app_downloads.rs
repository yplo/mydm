// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Apps from an address, end to end (docs/design/app-lifecycle-and-internal-app-store.md, "Apps from
//! an address"): an admin queues an address, staging (with only its own database rights) fetches it
//! from a mock server and reads it, the admin adds it and gets what an upload gives. Also what is
//! refused, cancelling, and that nothing secret is kept. Needs `DATABASE_URL`.

mod common;

use axum::{
    body::{Body, Bytes},
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    Router,
};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use mdm_db::app_downloads as db;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const DOWNLOADS: &str = "/api/v1/app-downloads";
const APK: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/mdm-feeds/tests/fixtures/fdroid/org.example.hello_3.apk"
));

async fn send(app: &Router, r: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn as_token(
    app: &Router,
    token: &str,
    m: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    send(app, req.body(body).unwrap()).await
}

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    as_token(app, ADMIN, m, uri, body).await
}

fn deb() -> Vec<u8> {
    mdm_pkginfo::build::deb("htop", "3.3.0", "amd64")
}

fn sha256(b: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(b))
}

/// A download server with a file for every case.
async fn site() -> String {
    let app = Router::new().fallback(|uri: axum::http::Uri| async move {
        let to = |l: &'static str| (StatusCode::FOUND, [(header::LOCATION, l)]).into_response();
        match uri.path() {
            // Names and content types that say nothing true about the file.
            "/latest" => to("/files/htop.txt"),
            "/files/htop.txt" => ([(header::CONTENT_TYPE, "text/plain")], deb()).into_response(),
            "/tool.exe" => mdm_codesign::testing::tiny_exe(b"tool").into_response(),
            "/hello.apk" => APK.into_response(),
            "/page.msi" => "<!DOCTYPE html><html>Thank you for downloading</html>".into_response(),
            "/inside" => to("https://10.0.0.1/tool.exe?sig=topsecret"),
            "/metadata" => to("http://169.254.169.254/latest"),
            "/plain" => to("http://example.com/tool.exe"),
            "/big.exe" => vec![0u8; 3 << 20].into_response(),
            // Starts, then says nothing more.
            "/slow.exe" => {
                let first = futures_util::stream::once(async {
                    Ok::<_, std::io::Error>(Bytes::from_static(b"MZ"))
                });
                Body::from_stream(first.chain(futures_util::stream::pending())).into_response()
            }
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

struct Lab {
    pool: PgPool,
    api: Router,
    staging: mdm_staging::Staging,
    site: String,
    dir: std::path::PathBuf,
}

impl Lab {
    async fn new(pool: PgPool) -> Lab {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("mdm-appdl-{}", Uuid::now_v7()));
        let store = mdm_content::ContentStore::new(&dir);
        let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
        let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek)
            .with_content(store.clone());
        Lab {
            api: mdm_api::router(st),
            staging: mdm_staging::Staging {
                pool: common::staging_role_pool(&pool).await,
                tenant_id: DEFAULT_TENANT_ID,
                store,
                feed_keys: vec![],
                max_bytes: 2 << 20,
                egress: Default::default(),
            },
            site: site().await,
            dir,
            pool,
        }
    }

    /// Queue `path`. The API takes `https://` only and the mock server has none, so the row is
    /// pointed at it afterwards.
    async fn queue(&self, path: &str, hash: Option<&str>) -> String {
        let (s, v) = admin(
            &self.api,
            Method::POST,
            DOWNLOADS,
            Some(json!({"url": format!("https://dl.example.com{path}"), "sha256": hash})),
        )
        .await;
        assert_eq!(s, StatusCode::ACCEPTED, "{v}");
        assert_eq!(v["status"], "queued");
        let id = v["id"].as_str().unwrap().to_string();
        sqlx::query("UPDATE app_downloads SET url = $2 WHERE id = $1::uuid")
            .bind(&id)
            .bind(format!("{}{path}", self.site))
            .execute(&self.pool)
            .await
            .unwrap();
        id
    }

    async fn show(&self, id: &str) -> Value {
        let (s, v) = admin(&self.api, Method::GET, &format!("{DOWNLOADS}/{id}"), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }

    /// Queue `path`, let staging work, show the result.
    async fn fetch(&self, path: &str, hash: Option<&str>) -> Value {
        let id = self.queue(path, hash).await;
        assert_eq!(self.staging.app_download_round(true).await.unwrap(), 1);
        self.show(&id).await
    }

    async fn act(&self, id: &Value, what: &str, body: Value) -> (StatusCode, Value) {
        let uri = format!("{DOWNLOADS}/{}/{what}", id.as_str().unwrap());
        admin(&self.api, Method::POST, &uri, Some(body)).await
    }

    async fn upload(&self, uri: &str, bytes: Vec<u8>) -> (StatusCode, Value) {
        let r = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .header("x-filename", "htop.txt")
            .body(Body::from(bytes))
            .unwrap();
        send(&self.api, r).await
    }

    async fn blobs(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM content_blobs")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_address_gives_what_an_upload_gives(pool: PgPool) {
    let lab = Lab::new(pool).await;

    // A redirect, a wrong name and a wrong content type: the content says what it is.
    let d = lab.fetch("/latest", Some(&sha256(&deb()))).await;
    assert_eq!(d["status"], "stored", "{d}");
    let r = &d["report"];
    assert_eq!(r["format"], "deb");
    assert_eq!(r["identifier"], "htop");
    assert_eq!(r["version"], "3.3.0");
    assert_eq!(r["sha256"], sha256(&deb()));
    assert_eq!(r["size"], deb().len());
    assert_eq!(r["signature"], "not_checked");
    assert_eq!(r["scans"], json!([]));

    // While it waits to be added, the cleanup keeps its file.
    let used = mdm_db::cleanup::referenced_blobs(&lab.pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert!(used.contains(&sha256(&deb())));

    let (s, a) = lab.act(&d["id"], "add", json!({"scope": "machine"})).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["download"]["status"], "added");
    assert!(a["android"].is_null());
    let (s, up) = lab.upload("/api/v1/apps/desktop", deb()).await;
    assert_eq!(s, StatusCode::CREATED, "{up}");
    for k in ["info", "signature", "setting"] {
        assert_eq!(a["desktop"][k], up[k], "{k}");
    }
    assert_eq!(
        lab.show(d["id"].as_str().unwrap()).await["setting"],
        up["setting"]
    );
    let used = mdm_db::cleanup::referenced_blobs(&lab.pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert!(!used.contains(&sha256(&deb())), "kept only by what uses it");
    // Once is enough.
    let (s, _) = lab.act(&d["id"], "add", json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // An unsigned EXE goes through code signing like an upload.
    let d = lab.fetch("/tool.exe", None).await;
    assert_eq!(d["report"]["format"], "exe", "{d}");
    assert_eq!(d["report"]["signature"], "unsigned");
    let (s, v) = lab.act(&d["id"], "add", json!({"scope": "everyone"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let opt = json!({"scope": "package", "remove_desktop_shortcuts": true});
    let (s, a) = lab.act(&d["id"], "add", opt).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["desktop"]["signature"]["status"], "not_signed");
    assert_eq!(a["desktop"]["setting"]["install_scope"], "package");
    assert_eq!(a["desktop"]["setting"]["remove_desktop_shortcuts"], true);

    // An APK becomes a catalog app.
    let d = lab.fetch("/hello.apk", None).await;
    assert_eq!(d["report"]["identifier"], "org.example.hello", "{d}");
    assert_eq!(d["report"]["signature"], "signed");
    assert_eq!(d["report"]["signer_cert"].as_str().map(str::len), Some(64));
    let (s, a) = lab.act(&d["id"], "add", json!({"name": "Hello"})).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["android"]["app"]["name"], "Hello");
    assert_eq!(a["android"]["app"]["id"], a["download"]["app_id"]);
    let (s, up) = lab.upload("/api/v1/apps/android", APK.to_vec()).await;
    assert_eq!(s, StatusCode::OK, "the version is there already: {up}");
    assert_eq!(up["version"], a["android"]["version"]);

    let _ = std::fs::remove_dir_all(&lab.dir);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn what_is_not_kept(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let wrong = "a".repeat(64);
    for (path, hash, says) in [
        ("/latest", Some(wrong.as_str()), "expected SHA-256"),
        ("/page.msi", None, "web page"),
        ("/missing.msi", None, "no file"),
        ("/inside", None, "public https address"),
        ("/metadata", None, "public https address"),
        ("/plain", None, "public https address"),
        ("/big.exe", None, "larger than allowed"),
    ] {
        let d = lab.fetch(path, hash).await;
        assert_eq!(d["status"], "failed", "{path}: {d}");
        let e = d["error"].as_str().unwrap();
        assert!(e.contains(says), "{path}: {e}");
        assert!(!d.to_string().contains("topsecret"), "{d}");
        let (s, _) = lab.act(&d["id"], "add", json!({})).await;
        assert_eq!(s, StatusCode::CONFLICT);
    }
    assert_eq!(lab.blobs().await, 0);
    // No part stays behind.
    let left = std::fs::read_dir(lab.dir.join("tmp")).unwrap().count();
    assert_eq!(left, 0);
    let _ = std::fs::remove_dir_all(&lab.dir);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_download_can_be_stopped(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let id = lab.queue("/slow.exe", None).await;
    let stop = async {
        loop {
            if lab.show(&id).await["progress_done"] == 2 {
                return lab.act(&json!(id), "cancel", json!({})).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    let both = async { tokio::join!(lab.staging.app_download_round(true), stop) };
    let (round, (s, v)) = tokio::time::timeout(std::time::Duration::from_secs(60), both)
        .await
        .expect("the download stops when it is cancelled");
    assert_eq!(round.unwrap(), 1);
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(lab.show(&id).await["status"], "cancelled");
    let (s, _) = lab.act(&json!(id), "cancel", json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // A stored file nobody wants, or that nobody added in time.
    let d = lab.fetch("/latest", None).await;
    let (s, _) = lab.act(&d["id"], "cancel", json!({})).await;
    assert_eq!(s, StatusCode::OK);
    let d = lab.fetch("/tool.exe", None).await;
    sqlx::query(
        "UPDATE app_downloads SET updated_at = now() - interval '8 days' WHERE status = 'stored'",
    )
    .execute(&lab.pool)
    .await
    .unwrap();
    db::tidy(&lab.staging.pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert_eq!(
        lab.show(d["id"].as_str().unwrap()).await["status"],
        "cancelled"
    );

    // A staging that stopped in the middle goes on; parts of cancelled downloads go.
    let id = lab.queue("/latest", None).await;
    assert!(db::claim(&lab.staging.pool, DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .is_some());
    let tmp = lab.dir.join("tmp");
    let (mine, old) = (
        tmp.join(format!("app-download-{id}.part")),
        tmp.join(format!("app-download-{}.part", Uuid::now_v7())),
    );
    std::fs::write(&mine, b"x").unwrap();
    std::fs::write(&old, b"x").unwrap();
    lab.staging.app_download_leftovers().await.unwrap();
    assert!(mine.exists() && !old.exists());
    let n = db::requeue_interrupted(&lab.staging.pool, DEFAULT_TENANT_ID).await;
    assert_eq!(n.unwrap(), 1);
    assert_eq!(lab.staging.app_download_round(true).await.unwrap(), 1);
    assert_eq!(lab.show(&id).await["status"], "stored");
    let _ = std::fs::remove_dir_all(&lab.dir);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn which_addresses_and_who(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let post = |body: Value| admin(&lab.api, Method::POST, DOWNLOADS, Some(body));
    for url in [
        "http://dl.example.com/a.msi",
        "https://ann:pw@dl.example.com/a.msi",
        "https://dl.example.com/a.msi?token=abc",
        "https://127.0.0.1/a.msi",
        "https://192.168.1.10/a.msi",
        "https://[::1]/a.msi",
        "https://nas.lan/a.msi",
        "a.msi",
    ] {
        let (s, v) = post(json!({"url": url})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{url}: {v}");
    }
    let ok = "https://dl.example.com/a.msi?product=tool";
    let (s, _) = post(json!({"url": ok, "sha256": "abc"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = post(json!({"url": ok, "sha256": ""})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["address"], "https://dl.example.com/a.msi");
    assert_eq!(v["filename"], "a.msi");
    let (s, _) = post(json!({"url": ok})).await;
    assert_eq!(s, StatusCode::CONFLICT, "queued already");

    // Refused addresses are nowhere, and the log has none of the parameters.
    let log: Vec<(String, Value)> =
        sqlx::query_as("SELECT action, detail FROM audit_log WHERE action LIKE 'app.download.%'")
            .fetch_all(&lab.pool)
            .await
            .unwrap();
    assert_eq!(log.len(), 1, "{log:?}");
    assert_eq!(log[0].0, "app.download.queue");
    assert_eq!(log[0].1["address"], "https://dl.example.com/a.msi");

    // The mock never sees a call without staging, and the list says whether staging runs.
    let (s, l) = admin(&lab.api, Method::GET, DOWNLOADS, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(l["items"].as_array().unwrap().len(), 1);
    assert_eq!(l["staging_running"], false);

    let (s, t) = admin(
        &lab.api,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "viewer", "role": "read_only"})),
    )
    .await;
    assert!(s.is_success(), "{t}");
    let token = t["token"].as_str().unwrap();
    let id = v["id"].as_str().unwrap();
    for uri in [
        DOWNLOADS.to_string(),
        format!("{DOWNLOADS}/{id}/cancel"),
        format!("{DOWNLOADS}/{id}/add"),
    ] {
        let (s, _) = as_token(
            &lab.api,
            token,
            Method::POST,
            &uri,
            Some(json!({"url": ok})),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{uri}");
    }

    // Only so many wait at once.
    for n in 1..db::MAX_OPEN {
        let (s, v) = post(json!({"url": format!("https://dl.example.com/{n}.msi")})).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    }
    let (s, _) = post(json!({"url": "https://dl.example.com/more.msi"})).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let _ = std::fs::remove_dir_all(&lab.dir);
}
