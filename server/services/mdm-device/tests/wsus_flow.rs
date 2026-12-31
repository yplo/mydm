// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Built-in WSUS endpoint, end to end against the real routes: a Windows Update client
//! registers, walks the prerequisite chain, gets the approved update's metadata and file
//! location, downloads the file in ranges and reports back (PLAN.md, "Distribution through the
//! WSUS channel"). The catalog is a small synthetic one preloaded into the endpoint's cache;
//! the SOAP bodies follow what a Windows 11 25H2 client sent in the spike of 29 Nov 2026.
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
    DEFAULT_TENANT_ID,
};
use mdm_signer::Kek;
use mdm_wsus::{Fragments, Package, Update};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::collections::HashMap;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const CLIENT_ID: &str = "6588c257-5064-42f2-a52b-028c39aad58a";
const BUNDLE: &str = "70ac95c1-9e68-467d-9f66-16b186dfb8b2";
const FILE_DIGEST: &str = "mt+5yrmr7vPp4/oumxEN8PMpANc=";
const CATALOG: &str = "dc92a1c6285eab68d76360d4de4447e1f8b88241e196db7b9f8404a4e68e3518";

struct Lab {
    admin: Router,
    device: Router,
    state: mdm_device::AppState,
    _dir: tempdir::Dir,
}

mod tempdir {
    pub struct Dir(pub std::path::PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    pub fn new() -> Dir {
        let p = std::env::temp_dir().join(format!("mdm-wsus-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
}

async fn json_call(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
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

async fn soap(app: &Router, path: &str, body: &str) -> (StatusCode, String) {
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, "mdm.lab:8081")
        .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
        .body(Body::from(format!(
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>{body}</s:Body></s:Envelope>"
        )))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let i = s.find(a).unwrap_or_else(|| panic!("{a} not in {s}")) + a.len();
    &s[i..i + s[i..].find(b).unwrap()]
}

const CWS: &str = "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService";

fn cookie_xml(data: &str) -> String {
    format!("<cookie><Expiration>2030-01-01T00:00:00Z</Expiration><EncryptedData>{data}</EncryptedData></cookie>")
}

fn sync(cookie: &str, installed: &[u64], cached: &[u64]) -> String {
    let ints = |v: &[u64]| {
        v.iter()
            .map(|i| format!("<int>{i}</int>"))
            .collect::<String>()
    };
    format!(
        "<SyncUpdates xmlns=\"{CWS}\">{}<parameters><ExpressQuery>false</ExpressQuery>\
         <InstalledNonLeafUpdateIDs>{}</InstalledNonLeafUpdateIDs><OtherCachedUpdateIDs>{}</OtherCachedUpdateIDs>\
         <SkipSoftwareSync>false</SkipSoftwareSync></parameters></SyncUpdates>",
        cookie_xml(cookie),
        ints(installed),
        ints(cached)
    )
}

fn offered(answer: &str) -> Vec<u64> {
    answer
        .split("<UpdateInfo><ID>")
        .skip(1)
        .map(|p| p[..p.find('<').unwrap()].parse().unwrap())
        .collect()
}

fn upd(
    uid: &str,
    rev: u64,
    prereq: &[&str],
    bundled_by: &[u64],
    leaf: bool,
    files: &[&str],
) -> Update {
    Update {
        update_id: uid.into(),
        revision_number: 100,
        revision_id: rev,
        is_leaf: leaf,
        prerequisites: prereq.iter().map(|s| s.to_string()).collect(),
        bundled_by: bundled_by.to_vec(),
        files: files.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    }
}

/// A catalog with the chain of the spike: classification → bundle → child with one file.
fn catalog() -> (Package, HashMap<u64, Fragments>) {
    let class = "0fa1201d-4330-4fa8-8ae9-b877473b6441";
    let child = "70fb7512-5911-4890-afbb-62fbc66a8466";
    let mut pkg = Package {
        updates: vec![
            upd(class, 5, &[], &[], false, &[]),
            upd(BUNDLE, 432, &[class], &[], false, &[]),
            upd(child, 687, &[class], &[432], true, &[FILE_DIGEST]),
            upd(
                "99999999-9999-9999-9999-999999999999",
                900,
                &[],
                &[],
                true,
                &[],
            ),
        ],
        ..Default::default()
    };
    pkg.file_locations.insert(
        FILE_DIGEST.into(),
        "http://dl.delivery.mp.microsoft.com/files/x/windows11.0-kb5127690-x64-ndp481.cab".into(),
    );
    let frag = |core: String, ext: Option<&str>, loc: Option<&str>| Fragments {
        core: Some(core.into_bytes()),
        extended: ext.map(|s| s.as_bytes().to_vec()),
        localized: loc.map(|s| s.as_bytes().to_vec()),
    };
    let mut frags = HashMap::new();
    for (rev, uid) in [
        (5, class),
        (432, BUNDLE),
        (687, child),
        (900, "99999999-9999-9999-9999-999999999999"),
    ] {
        frags.insert(
            rev,
            frag(
                format!("\u{feff}<UpdateIdentity UpdateID=\"{uid}\" RevisionNumber=\"100\" />"),
                Some("<ExtendedProperties DefaultPropertiesLanguage=\"en\" />"),
                (rev != 687).then_some("<LocalizedProperties><Language>en</Language><Title>KB5127690</Title></LocalizedProperties>"),
            ),
        );
    }
    (pkg, frags)
}

async fn setup(pool: &PgPool) -> Lab {
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let dir = tempdir::new();
    let store = mdm_content::ContentStore::new(dir.0.clone());
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let state = mdm_device::AppState::new(mdm_db::roles::as_device(pool))
        .with_kek(kek)
        .with_content(store);
    let device = mdm_device::router(state.clone());
    let root = SigningKey::from_bytes(&[9; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (s, v) = json_call(
        &admin,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let (_, k) = json_call(
        &admin,
        Method::POST,
        "/api/v1/keys",
        Some(json!({"role": "policy"})),
    )
    .await;
    let (_, draft) = json_call(&admin, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = json_call(
        &admin,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = json_call(
        &admin,
        Method::POST,
        &format!("/api/v1/keys/{}/activate", k["kid"].as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    Lab {
        admin,
        device,
        state,
        _dir: dir,
    }
}

/// An enrolled Windows device in a group whose policy approves the bundle (no deferral).
/// `report_client_id` = whether its agent is new enough to report the Windows Update client ID.
async fn enrolled_device(l: &Lab, pool: &PgPool, report_client_id: bool) -> String {
    let (s, group) = json_call(
        &l.admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "PCs"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{group}");
    let gid = group["id"].as_str().unwrap().to_string();
    let (s, t) = json_call(
        &l.admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "windows", "device_group_id": gid})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let mut os = json!({"name": "Windows 11 Pro", "version": "10.0.26200"});
    if report_client_id {
        os["windows_update_client_id"] = json!(CLIENT_ID.to_uppercase());
    }
    let (s, e) = json_call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        Some(json!({"token": t["token"], "platform": "windows", "hostname": "pc-1", "inventory": {"sections": {"os": os}}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");

    // The update file and the catalog in the content store.
    let stored = l
        .state
        .content
        .as_ref()
        .unwrap()
        .put_bytes(b"0123456789 update payload", 1 << 20)
        .await
        .unwrap();
    for sha in [CATALOG, stored.sha256.as_str()] {
        sqlx::query("INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by) VALUES ($1, $2, 1, 'application/vnd.ms-cab-compressed', 'test')")
            .bind(DEFAULT_TENANT_ID)
            .bind(sha)
            .execute(pool)
            .await
            .unwrap();
    }
    let (_, p) = json_call(
        &l.admin,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Updates"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = json_call(
        &l.admin,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "windows.updates@1", "id": "default", "value": {
            "mdm": {"sha256": CATALOG}, "defer_days": 0,
            "install": [{"update_id": BUNDLE.to_uppercase(), "kb": "5127690", "files": [
                {"name": "windows11.0-kb5127690-x64-ndp481.cab", "sha256": stored.sha256}]}]}}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = json_call(
        &l.admin,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let (pkg, frags) = catalog();
    l.state.wsus.preload(CATALOG, pkg, frags).await;
    e["device_id"].as_str().unwrap().to_string()
}

/// GetConfig, authorization cookie, session cookie, registration: the session cookie's data.
async fn session(l: &Lab, client_id: &str) -> String {
    let (s, cfg) = soap(
        &l.device,
        "/ClientWebService/client.asmx",
        &format!("<GetConfig xmlns=\"{CWS}\"><protocolVersion>2.90</protocolVersion></GetConfig>"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{cfg}");
    assert!(cfg.contains("<PlugInID>SimpleTargeting</PlugInID>"));
    let (s, auth) = soap(
        &l.device,
        "/SimpleAuthWebService/SimpleAuth.asmx",
        &format!("<GetAuthorizationCookie xmlns=\"http://www.microsoft.com/SoftwareDistribution/Server/SimpleAuthWebService\"><clientId>{client_id}</clientId><dnsName>pc-1</dnsName></GetAuthorizationCookie>"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{auth}");
    let auth_data = between(&auth, "<CookieData>", "</CookieData>").to_string();
    let (s, ck) = soap(
        &l.device,
        "/ClientWebService/client.asmx",
        &format!("<GetCookie xmlns=\"{CWS}\"><authCookies><AuthorizationCookie><PlugInId>SimpleTargeting</PlugInId><CookieData>{auth_data}</CookieData></AuthorizationCookie></authCookies><oldCookie><Expiration>2026-11-29T04:17:19Z</Expiration></oldCookie><lastChange>2026-11-01T00:00:00Z</lastChange><currentTime>2026-11-29T04:17:19Z</currentTime><protocolVersion>2.90</protocolVersion></GetCookie>"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ck}");
    let data = between(&ck, "<EncryptedData>", "</EncryptedData>").to_string();
    let (s, r) = soap(
        &l.device,
        "/ClientWebService/client.asmx",
        &format!("<RegisterComputer xmlns=\"{CWS}\">{}<computerInfo><DnsName>pc-1</DnsName><OSBuildNumber>26200</OSBuildNumber><ClientVersionMajorNumber>1511</ClientVersionMajorNumber><ClientVersionMinorNumber>2611</ClientVersionMinorNumber><ClientVersionBuildNumber>5012</ClientVersionBuildNumber><ClientVersionQfeNumber>0</ClientVersionQfeNumber></computerInfo></RegisterComputer>", cookie_xml(&data)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    data
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn windows_update_gets_the_approved_update_from_the_mdm(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let device_id = enrolled_device(&l, &pool, true).await;
    let cookie = session(&l, CLIENT_ID).await;
    let (dns, build): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT dns_name, os_build FROM wsus_clients WHERE client_id = $1")
            .bind(CLIENT_ID)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (dns.as_deref(), build.as_deref()),
        (Some("pc-1"), Some("26200"))
    );

    // Round 1: the classification; round 2: the bundle and its child; then nothing new.
    let (s, r1) = soap(
        &l.device,
        "/ClientWebService/client.asmx",
        &sync(&cookie, &[], &[]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r1}");
    assert_eq!(offered(&r1), vec![5]);
    assert!(r1.contains("<Action>Evaluate</Action>") && r1.contains("&lt;UpdateIdentity"));
    assert!(!r1.contains("\u{feff}"), "byte order marks are dropped");
    let next = between(&r1, "<NewCookie><Expiration>", "</NewCookie>");
    let cookie2 = between(next, "<EncryptedData>", "</EncryptedData>").to_string();
    let (_, r2) = soap(
        &l.device,
        "/ClientWebService/client.asmx",
        &sync(&cookie2, &[5], &[]),
    )
    .await;
    assert_eq!(offered(&r2), vec![432, 687]);
    assert!(r2.contains("<Action>Install</Action>") && r2.contains("<Action>Bundle</Action>"));
    let (_, r3) = soap(
        &l.device,
        "/ClientWebService/client.asmx",
        &sync(&cookie2, &[5], &[432, 687]),
    )
    .await;
    assert!(offered(&r3).is_empty());
    // The driver round gets nothing.
    let driver = sync(&cookie2, &[5], &[]).replace("<ExpressQuery>false</ExpressQuery>", "<ExpressQuery>false</ExpressQuery><SystemSpec><Device><HardwareIDs><string>x</string></HardwareIDs></Device></SystemSpec>");
    let (_, rd) = soap(&l.device, "/ClientWebService/client.asmx", &driver).await;
    assert!(offered(&rd).is_empty() && rd.contains("<NewUpdates />"));

    // Extended info for the bundle brings its child, the child borrows the bundle's title,
    // and the file location points back at the MDM.
    let (s, ext) = soap(
        &l.device,
        "/ClientWebService/client.asmx",
        &format!("<GetExtendedUpdateInfo xmlns=\"{CWS}\">{}<revisionIDs><int>432</int><int>900</int></revisionIDs><infoTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType><XmlUpdateFragmentType>LocalizedProperties</XmlUpdateFragmentType></infoTypes><locales><string>en-GB</string><string>en</string></locales></GetExtendedUpdateInfo>", cookie_xml(&cookie2)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ext}");
    assert_eq!(
        ext.matches("<Update><ID>687</ID>").count(),
        2,
        "extended + borrowed localized: {ext}"
    );
    assert_eq!(ext.matches("<Update><ID>432</ID>").count(), 2);
    assert!(
        !ext.contains("<ID>900</ID>"),
        "unapproved revisions are never described"
    );
    assert!(ext.contains(&format!("<FileDigest>{FILE_DIGEST}</FileDigest>")));
    let url = between(&ext, "<Url>", "</Url>").to_string();
    assert!(url.starts_with("http://mdm.lab:8081/Content/"), "{url}");
    assert!(url.ends_with("/windows11.0-kb5127690-x64-ndp481.cab"));

    // Through a reverse proxy on https, the files are on https too.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/ClientWebService/client.asmx")
        .header(header::HOST, "mdm.example")
        .header("x-forwarded-proto", "https")
        .body(Body::from(format!(
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><GetExtendedUpdateInfo xmlns=\"{CWS}\">{}<revisionIDs><int>432</int></revisionIDs><infoTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType></infoTypes></GetExtendedUpdateInfo></s:Body></s:Envelope>",
            cookie_xml(&cookie2)
        )))
        .unwrap();
    let resp = l.device.clone().oneshot(req).await.unwrap();
    let ext = resp.into_body().collect().await.unwrap().to_bytes();
    let ext = String::from_utf8_lossy(&ext);
    assert!(ext.contains("<Url>https://mdm.example/Content/"), "{ext}");

    // The file, whole and in a range (Delivery Optimization).
    let path = url.trim_start_matches("http://mdm.lab:8081");
    let get = |range: Option<&str>| {
        let mut b = Request::builder().uri(path);
        if let Some(r) = range {
            b = b.header(header::RANGE, r);
        }
        l.device.clone().oneshot(b.body(Body::empty()).unwrap())
    };
    let resp = get(None).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        &resp.into_body().collect().await.unwrap().to_bytes()[..],
        b"0123456789 update payload"
    );
    let resp = get(Some("bytes=2-5")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers()[header::CONTENT_RANGE], "bytes 2-5/25");
    assert_eq!(
        &resp.into_body().collect().await.unwrap().to_bytes()[..],
        b"2345"
    );
    // A link the MDM didn't make serves nothing, even for a blob it holds.
    let resp = l
        .device
        .clone()
        .oneshot(
            Request::builder()
                .uri("/Content/AAAA/x.cab")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Install results are kept per device.
    let (s, rep) = soap(
        &l.device,
        "/ReportingWebService/ReportingWebService.asmx",
        &format!("<ReportEventBatch xmlns=\"http://www.microsoft.com/SoftwareDistribution\">{}<clientTime>2026-11-29T04:26:57.177Z</clientTime><eventBatch><ReportingEvent><BasicData><TargetID><Sid>{CLIENT_ID}</Sid></TargetID><TimeAtTarget>2026-11-29T04:26:57.172Z</TimeAtTarget><EventID>183</EventID><UpdateID><UpdateID>{}</UpdateID><RevisionNumber>100</RevisionNumber></UpdateID><Win32HResult>0</Win32HResult></BasicData></ReportingEvent></eventBatch></ReportEventBatch>", cookie_xml(&cookie2), BUNDLE.to_uppercase()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{rep}");
    let (event, update): (i32, Option<String>) =
        sqlx::query_as("SELECT event_id, update_id FROM wsus_events WHERE device_id = $1::uuid")
            .bind(&device_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((event, update.as_deref()), (183, Some(BUNDLE)));

    // The same flow under the versioned prefix.
    let (s, cfg) = soap(
        &l.device,
        "/wsus/v1/ClientWebService/client.asmx",
        &format!("<GetConfig xmlns=\"{CWS}\"><protocolVersion>2.90</protocolVersion></GetConfig>"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{cfg}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn unknown_clients_and_older_agents_get_an_empty_server(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    // An agent too old to report the client ID: the PC keeps the agent path, nothing breaks.
    enrolled_device(&l, &pool, false).await;
    let cookie = session(&l, CLIENT_ID).await;
    let (s, r) = soap(
        &l.device,
        "/ClientWebService/client.asmx",
        &sync(&cookie, &[], &[]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert!(offered(&r).is_empty());
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM wsus_clients")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0, "an unknown client is not registered");

    // Cookies are checked: a forged or missing one is refused.
    let (s, f) = soap(
        &l.device,
        "/ClientWebService/client.asmx",
        &sync("Zm9yZ2Vk", &[], &[]),
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(f.contains("<ErrorCode>InvalidCookie</ErrorCode>"), "{f}");
    let (s, f) = soap(&l.device, "/SimpleAuthWebService/SimpleAuth.asmx", "<GetAuthorizationCookie xmlns=\"x\"><clientId>not-a-guid</clientId></GetAuthorizationCookie>").await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{f}");
    let (s, _) = soap(
        &l.device,
        "/ClientWebService/client.asmx",
        "<Nonsense xmlns=\"x\"/>",
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
}

/// The same PC with no update policy at all: approvals come from `update_approvals`, the
/// catalog from the tenant's last import and the file from the catalog's file table.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn shared_approvals_offer_required_and_optional_updates(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let (_, group) = json_call(
        &l.admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "PCs"})),
    )
    .await;
    let gid = group["id"].as_str().unwrap().to_string();
    let (_, t) = json_call(
        &l.admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "windows", "device_group_id": gid})),
    )
    .await;
    let (s, e) = json_call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        Some(json!({"token": t["token"], "platform": "windows", "hostname": "pc-2",
            "inventory": {"sections": {"os": {"name": "Windows 11 Pro", "windows_update_client_id": CLIENT_ID}}}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let stored = l
        .state
        .content
        .as_ref()
        .unwrap()
        .put_bytes(b"0123456789 update payload", 1 << 20)
        .await
        .unwrap();
    // A catalog import: the update, its file, and which blob holds the file.
    let files = vec![(
        FILE_DIGEST.to_string(),
        "windows11.0-kb5127690-x64-ndp481.cab".to_string(),
        "http://dl.delivery.mp.microsoft.com/files/x/windows11.0-kb5127690-x64-ndp481.cab"
            .to_string(),
    )];
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::os_updates::import(
        &mut conn,
        DEFAULT_TENANT_ID,
        CATALOG,
        Some("2026-11-01"),
        "test",
        &[mdm_db::os_updates::NewUpdate {
            update_id: BUNDLE,
            revision_number: 100,
            revision_id: 432,
            kb: Some("5127690"),
            title: "2026-10 Cumulative Update for .NET Framework",
            classification: Some("0fa1201d-4330-4fa8-8ae9-b877473b6441"),
            classification_name: Some("Security Updates"),
            severity: Some("Critical"),
            products: &["a4d2d8b4-0cc3-4b5a-9a1f-6f1f9ee2b1a7".to_string()],
            product_names: &["Windows 11".to_string()],
            is_bundle: true,
            superseded_by: &[],
            supersedes: &[],
            published_at: None,
            files: &files,
        }],
    )
    .await
    .unwrap();
    assert_eq!(
        mdm_db::os_updates::set_content(&mut conn, DEFAULT_TENANT_ID, FILE_DIGEST, &stored.sha256)
            .await
            .unwrap(),
        1
    );
    drop(conn);
    let (pkg, frags) = catalog();
    l.state.wsus.preload(CATALOG, pkg, frags).await;
    let cookie = session(&l, CLIENT_ID).await;
    let round = |cookie: String| {
        let device = l.device.clone();
        async move {
            soap(
                &device,
                "/ClientWebService/client.asmx",
                &sync(&cookie, &[5], &[]),
            )
            .await
            .1
        }
    };
    let approve = |body: Value| {
        json_call(
            &l.admin,
            Method::POST,
            "/api/v1/update-approvals",
            Some(body),
        )
    };

    // Nothing approved yet: an empty server.
    assert!(offered(&round(cookie.clone()).await).is_empty());
    // For every group but through the agent only: still nothing over WSUS.
    let (s, v) = approve(
        json!({"item_kind": "os_update", "item_id": BUNDLE, "action": "install", "route": "agent"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(offered(&round(cookie.clone()).await).is_empty());
    // The group's own row wins: optional, offered but not selected.
    let (s, v) = approve(
        json!({"item_kind": "os_update", "item_id": BUNDLE, "group_id": gid, "action": "optional"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let r = round(cookie.clone()).await;
    assert_eq!(offered(&r), vec![432, 687]);
    assert!(r.contains("<Action>Install</Action><IsAssigned>true</IsAssigned><LastChangeTime>2026-11-01</LastChangeTime><AutoSelect>0</AutoSelect>"), "{r}");
    // Required with a deadline.
    let (s, v) = approve(json!({"item_kind": "os_update", "item_id": BUNDLE, "group_id": gid, "action": "install", "deadline": "2026-12-31T00:00:00Z"})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let r = round(cookie.clone()).await;
    assert!(r.contains("<AutoSelect>1</AutoSelect><AutoDownload>1</AutoDownload><SupersedenceBehavior>0</SupersedenceBehavior><Deadline>2026-12-31T00:00:00Z</Deadline>"), "{r}");
    // The file comes from the catalog's file table.
    let (_, ext) = soap(
        &l.device,
        "/ClientWebService/client.asmx",
        &format!("<GetExtendedUpdateInfo xmlns=\"{CWS}\">{}<revisionIDs><int>432</int></revisionIDs><infoTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType></infoTypes></GetExtendedUpdateInfo>", cookie_xml(&cookie)),
    )
    .await;
    let url = between(&ext, "<Url>", "</Url>").to_string();
    let resp = l
        .device
        .clone()
        .oneshot(
            Request::builder()
                .uri(url.trim_start_matches("http://mdm.lab:8081"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // The console lists the update as approved.
    let (s, list) = json_call(
        &l.admin,
        Method::GET,
        "/api/v1/os-updates?approved=true&q=5127690",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(list["items"][0]["update_id"], BUNDLE);
    let (s, one) = json_call(
        &l.admin,
        Method::GET,
        &format!("/api/v1/os-updates/{BUNDLE}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{one}");
    assert_eq!(one["files"][0]["content_sha256"], json!(stored.sha256));
    assert_eq!(one["approvals"].as_array().unwrap().len(), 2);
    let (s, _) = json_call(&l.admin, Method::GET, "/api/v1/os-updates/catalogs", None).await;
    assert_eq!(s, StatusCode::OK);

    // The package browser lists the catalog's products, and their updates.
    let (s, products) = json_call(&l.admin, Method::GET, "/api/v1/os-updates/products", None).await;
    assert_eq!(s, StatusCode::OK, "{products}");
    let product = one["update"]["products"][0]
        .as_str()
        .expect("the bundle names a product")
        .to_string();
    let p = products
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["product"] == product.as_str())
        .unwrap_or_else(|| panic!("{products}"));
    assert!(p["updates"].as_i64().unwrap() >= 1);
    assert!(!p["name"].as_str().unwrap().is_empty());
    assert!(p["classifications"].as_array().is_some());
    // A product without a name in the catalog (an older import left it out) goes by its ID.
    sqlx::query("UPDATE os_updates SET product_names = '{}'")
        .execute(&pool)
        .await
        .unwrap();
    let (s, unnamed) = json_call(&l.admin, Method::GET, "/api/v1/os-updates/products", None).await;
    assert_eq!(s, StatusCode::OK, "{unnamed}");
    assert!(unnamed
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["product"] == product.as_str() && p["name"] == product.as_str()));
    let (_, list) = json_call(
        &l.admin,
        Method::GET,
        &format!("/api/v1/os-updates?products={product}&include_superseded=true"),
        None,
    )
    .await;
    assert!(list["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["update_id"] == BUNDLE));
    let n = list["items"].as_array().unwrap().len();
    assert_eq!(list["total"], n);
    let (_, last) = json_call(
        &l.admin,
        Method::GET,
        &format!(
            "/api/v1/os-updates?products={product}&include_superseded=true&limit=1&offset={}",
            n - 1
        ),
        None,
    )
    .await;
    assert_eq!(last["total"], n);
    assert_eq!(last["items"][0], list["items"][n - 1]);
    let (_, none) = json_call(
        &l.admin,
        Method::GET,
        "/api/v1/os-updates?products=00000000-0000-0000-0000-000000000000",
        None,
    )
    .await;
    assert_eq!(none["items"], json!([]));
    assert_eq!(none["total"], 0);
}

/// Rolling an update back: an `uninstall` approval is offered for removal only when the update's
/// metadata says Windows Update can remove it; otherwise it is only evaluated and the catalog
/// records that it can't be removed.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn rollback_approvals_offer_removal_where_possible(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let device_id = enrolled_device(&l, &pool, true).await;
    let _ = device_id;
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::os_updates::import(
        &mut conn,
        DEFAULT_TENANT_ID,
        CATALOG,
        None,
        "test",
        &[mdm_db::os_updates::NewUpdate {
            update_id: BUNDLE,
            revision_number: 100,
            revision_id: 432,
            kb: Some("5127690"),
            title: "KB5127690",
            classification: None,
            classification_name: None,
            severity: None,
            products: &[],
            product_names: &[],
            is_bundle: true,
            superseded_by: &[],
            supersedes: &[],
            published_at: None,
            files: &[],
        }],
    )
    .await
    .unwrap();
    drop(conn);
    let (s, v) = json_call(
        &l.admin,
        Method::POST,
        "/api/v1/update-approvals",
        Some(json!({"item_kind": "os_update", "item_id": BUNDLE, "action": "uninstall"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let cookie = session(&l, CLIENT_ID).await;
    let round = || async {
        soap(
            &l.device,
            "/ClientWebService/client.asmx",
            &sync(&cookie, &[5], &[]),
        )
        .await
        .1
    };
    let uninstallable = || async {
        sqlx::query_scalar::<_, Option<bool>>(
            "SELECT uninstallable FROM os_updates WHERE update_id = $1",
        )
        .bind(BUNDLE)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    // The test catalog's child has no uninstall behaviour: evaluated only, recorded as fixed.
    let r = round().await;
    assert!(
        r.contains("<ID>432</ID><Deployment><ID>100432</ID><Action>Evaluate</Action>"),
        "{r}"
    );
    assert!(!r.contains("<Action>Uninstall</Action>"));
    assert_eq!(uninstallable().await, Some(false));
    // A catalog whose child can be removed: offered for removal.
    let (pkg, mut frags) = catalog();
    frags.get_mut(&687).unwrap().extended = Some(
        b"<ExtendedProperties><InstallationBehavior /><UninstallationBehavior RebootBehavior=\"CanRequestReboot\" /></ExtendedProperties>".to_vec(),
    );
    l.state.wsus.preload(CATALOG, pkg, frags).await;
    let r = round().await;
    assert!(
        r.contains("<Action>Uninstall</Action><IsAssigned>true</IsAssigned>"),
        "{r}"
    );
    assert_eq!(uninstallable().await, Some(true));
}

/// The endpoint tells tenants apart by the client ID alone. A PC of another tenant gets nothing of
/// the approvals here; and when two tenants' PCs report the same ID, neither is served, so nobody
/// can put their own approvals on another tenant's PC by reporting its ID.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn another_tenants_pc_gets_and_changes_nothing(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    const OTHER: &str = "11111111-2222-4333-8444-555555555555";
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    enrolled_device(&l, &pool, true).await;
    let (second, pc) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'second')")
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, hostname, serial) VALUES ($1, $2, 'windows', 'other-pc', 'SN-2')")
        .bind(pc)
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();
    let reports = |id: &'static str| {
        sqlx::query(
            "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
             VALUES ($1, 'os', jsonb_build_object('windows_update_client_id', $2::text), 'x', now())
             ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data, updated_at = now()",
        )
        .bind(pc)
        .bind(id)
        .execute(&pool)
    };
    // What a client is offered in its first round, and whose PC it was registered as.
    let offers = |id: &'static str| {
        let (l, pool) = (&l, &pool);
        async move {
            let cookie = session(l, id).await;
            let body = sync(&cookie, &[], &[]);
            let (_, r) = soap(&l.device, "/ClientWebService/client.asmx", &body).await;
            let whose: Option<uuid::Uuid> =
                sqlx::query_scalar("SELECT tenant_id FROM wsus_clients WHERE client_id = $1")
                    .bind(id)
                    .fetch_optional(pool)
                    .await
                    .unwrap();
            (offered(&r), whose)
        }
    };
    reports(OTHER).await.unwrap();
    assert_eq!(offers(OTHER).await, (vec![], Some(second)));
    assert_eq!(offers(CLIENT_ID).await, (vec![5], Some(DEFAULT_TENANT_ID)));

    reports(CLIENT_ID).await.unwrap();
    assert_eq!(offers(CLIENT_ID).await, (vec![], Some(DEFAULT_TENANT_ID)));
    sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1")
        .bind(pc)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(offers(CLIENT_ID).await, (vec![5], Some(DEFAULT_TENANT_ID)));
}
