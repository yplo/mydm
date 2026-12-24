// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Content store, app catalog, agent releases and QR provisioning end to end.
//! The APK steps use the Android agent's debug build when it exists
//! (android/app/build/outputs/apk/offline/debug); without it they are skipped.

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

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let s = resp.status();
    (
        s,
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
}

fn json_req(method: Method, uri: &str, bearer: Option<&str>, body: Option<Value>) -> Request<Body> {
    let mut r = Request::builder().method(method).uri(uri);
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    }
}

fn raw(uri: &str, bytes: Vec<u8>, ct: &str) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, ct)
        .body(Body::from(bytes))
        .unwrap()
}

fn v(b: &[u8]) -> Value {
    serde_json::from_slice(b).unwrap_or(Value::Null)
}

fn tmp_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("mdm-apps-test-{}", uuid::Uuid::new_v4()))
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn content_apps_and_qr(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = tmp_dir();
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(store.clone())
            .with_install("http://mdm.lan", "https://mdm.lan", Some(&"ab".repeat(32)))
            .unwrap(),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(store.clone()),
    );

    // Plain content upload, with and without a hash check.
    let (s, b) = send(
        &admin,
        raw("/api/v1/content", b"hello".to_vec(), "text/plain"),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let sha = v(&b)["sha256"].as_str().unwrap().to_string();
    let mut bad = raw("/api/v1/content", b"hello".to_vec(), "text/plain");
    bad.headers_mut()
        .insert("x-content-sha256", "00".repeat(32).parse().unwrap());
    assert_eq!(send(&admin, bad).await.0, StatusCode::BAD_REQUEST);

    // Even a device of this tenant gets it only when its group's policies or its commands name it
    // (branding_flow `content_only_for_the_devices_group`); nothing else is served.

    let (_, tok) = send(
        &admin,
        json_req(
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(ADMIN),
            Some(json!({"platform": "linux"})),
        ),
    )
    .await;
    let (_, e) = send(
        &device,
        json_req(
            Method::POST,
            "/device/v1/enroll",
            None,
            Some(json!({"token": v(&tok)["token"], "platform": "linux"})),
        ),
    )
    .await;
    let cred = v(&e)["device_credential"].as_str().unwrap().to_string();
    let (s, body) = send(
        &device,
        json_req(
            Method::GET,
            &format!("/device/v1/content/{sha}"),
            Some(&cred),
            None,
        ),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::NOT_FOUND,
        "{}",
        String::from_utf8_lossy(&body)
    );

    let unknown = "11".repeat(32);
    assert_eq!(
        send(
            &device,
            json_req(
                Method::GET,
                &format!("/device/v1/content/{unknown}"),
                Some(&cred),
                None
            )
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            &device,
            json_req(
                Method::GET,
                &format!("/device/v1/content/{sha}"),
                None,
                None
            )
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    // Not an agent release: not public.
    assert_eq!(
        send(
            &device,
            json_req(
                Method::GET,
                &format!("/mdm/agent/android/{sha}.apk"),
                None,
                None
            )
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    // A policy may only reference content the store has.
    let (_, p) = send(
        &admin,
        json_req(
            Method::POST,
            "/api/v1/policies",
            Some(ADMIN),
            Some(json!({"name": "apps"})),
        ),
    )
    .await;
    let pid = v(&p)["id"].as_str().unwrap().to_string();
    let missing = json!({"settings": [{"type": "android.applications@1", "id": "x.y",
        "value": {"packageName": "x.y", "installType": "FORCE_INSTALLED", "mdm": {"sha256": unknown}}}]});
    let (s, _) = send(
        &admin,
        json_req(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(ADMIN),
            Some(missing),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // QR needs an agent release first.
    let (s, _) = send(
        &admin,
        json_req(
            Method::POST,
            "/api/v1/enrollment/android-qr",
            Some(ADMIN),
            Some(json!({})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Signing: offline root, online policy key, manifest v1 (as server/deploy/lab-setup.sh does).
    let root = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (_, r) = send(
        &admin,
        json_req(
            Method::POST,
            "/api/v1/key-manifests/trust-roots",
            Some(ADMIN),
            Some(json!({"public_key": pk})),
        ),
    )
    .await;
    let root_kid = v(&r)["kid"].as_str().unwrap().to_string();
    let (_, k) = send(
        &admin,
        json_req(
            Method::POST,
            "/api/v1/keys",
            Some(ADMIN),
            Some(json!({"role": "policy"})),
        ),
    )
    .await;
    let (_, d) = send(
        &admin,
        json_req(
            Method::GET,
            "/api/v1/key-manifests/draft",
            Some(ADMIN),
            None,
        ),
    )
    .await;
    let m: mdm_core::envelope::KeyManifest = serde_json::from_slice(&d).unwrap();
    let env = mdm_core::envelope::Envelope::sign(
        mdm_core::keys::PayloadType::KeyManifest,
        &root_kid,
        &root,
        &m,
    )
    .unwrap();
    send(
        &admin,
        json_req(
            Method::POST,
            "/api/v1/key-manifests",
            Some(ADMIN),
            Some(json!({"envelope": env})),
        ),
    )
    .await;
    let kid = v(&k)["kid"].as_str().unwrap().to_string();
    send(
        &admin,
        json_req(
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            Some(ADMIN),
            None,
        ),
    )
    .await;

    // Processor architectures are written in at publish from the package itself; what the
    // request claims for a package that says (a .deb) is replaced, an EXE keeps the given value.
    let (s, b) = send(
        &admin,
        raw(
            "/api/v1/apps/desktop",
            mdm_pkginfo::build::deb("htop", "3.3.0", "arm64"),
            "application/octet-stream",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let mut deb = v(&b)["setting"].clone();
    assert_eq!(deb["mdm"]["architectures"], json!(["aarch64"]));
    deb["mdm"]["architectures"] = json!(["x86_64"]);
    let (s, b) = send(
        &admin,
        raw(
            "/api/v1/content",
            b"MZ-exe".to_vec(),
            "application/octet-stream",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let exe = json!({"name": "Tool", "format": "exe", "display_name": "Tool", "install_args": ["/S"],
        "mdm": {"sha256": v(&b)["sha256"], "architectures": ["x86_64"]}});
    let body = json!({"settings": [
        {"type": "desktop.applications@1", "id": "htop", "value": deb},
        {"type": "desktop.store_app@1", "id": "tool", "value": exe},
    ]});
    let (s, b) = send(
        &admin,
        json_req(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(ADMIN),
            Some(body),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let ver = v(&b)["version"].as_i64().unwrap();
    let (_, b) = send(
        &admin,
        json_req(
            Method::GET,
            &format!("/api/v1/policies/{pid}/versions/{ver}"),
            Some(ADMIN),
            None,
        ),
    )
    .await;
    let settings = &v(&b)["policy"]["settings"];
    let by_id = |id: &str| {
        settings
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == id)
            .unwrap()["value"]["mdm"]
            .clone()
    };
    assert_eq!(by_id("htop")["architectures"], json!(["aarch64"]));
    assert_eq!(by_id("tool")["architectures"], json!(["x86_64"]));

    let apk_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk");
    let Ok(apk) = std::fs::read(&apk_path) else {
        eprintln!("skipping APK steps: {} not built", apk_path.display());
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };

    // The agent APK as an app in the catalog; the same upload again is a no-op.
    let (s, b) = send(
        &admin,
        raw(
            "/api/v1/apps/android",
            apk.clone(),
            "application/vnd.android.package-archive",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let up = v(&b);
    assert_eq!(up["app"]["identifier"], "net.yplo.mydm.agent");
    assert_eq!(up["version"]["version_code"], 1);
    assert_eq!(up["setting"]["mdm"]["sha256"], up["version"]["sha256"]);
    let (s, _) = send(
        &admin,
        raw(
            "/api/v1/apps/android",
            apk.clone(),
            "application/vnd.android.package-archive",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // Its ready-made setting publishes.
    let ok = json!({"settings": [{"type": "android.applications@1", "id": "net.yplo.mydm.agent", "value": up["setting"]}]});
    let (s, b) = send(
        &admin,
        json_req(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(ADMIN),
            Some(ok),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    // The agent's APK has no native code: no ABI list, so every device takes it.
    let ver = v(&b)["version"].as_i64().unwrap();
    let (_, b) = send(
        &admin,
        json_req(
            Method::GET,
            &format!("/api/v1/policies/{pid}/versions/{ver}"),
            Some(ADMIN),
            None,
        ),
    )
    .await;
    assert!(v(&b)["policy"]["settings"][0]["value"]["mdm"]
        .get("abis")
        .is_none());

    // Agent release → QR provisioning JSON pointing at the public, hash-named APK.
    let (s, b) = send(
        &admin,
        raw(
            "/api/v1/agent-releases/android",
            apk.clone(),
            "application/vnd.android.package-archive",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let rel = v(&b);
    let (s, b) = send(
        &admin,
        json_req(
            Method::POST,
            "/api/v1/enrollment/android-qr",
            Some(ADMIN),
            Some(json!({"wifi": {"ssid": "Lab", "password": "correct horse"}, "ttl_hours": 2})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let qr = v(&b);
    let prov = &qr["provisioning"];
    assert_eq!(
        prov["android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME"],
        "net.yplo.mydm.agent/.AdminReceiver"
    );
    assert_eq!(
        prov["android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM"],
        rel["signature_checksum"]
    );
    assert_eq!(
        prov["android.app.extra.PROVISIONING_WIFI_SECURITY_TYPE"],
        "WPA"
    );
    // Android's provisioning wants the SSID quoted (WifiConfiguration.SSID); the password plain.
    assert_eq!(prov["android.app.extra.PROVISIONING_WIFI_SSID"], "\"Lab\"");
    assert_eq!(
        prov["android.app.extra.PROVISIONING_WIFI_PASSWORD"],
        "correct horse"
    );
    let extras = &prov["android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"];
    // Short keys keep the QR code small: s = server, t = token, p = pin (base64url).
    assert_eq!(extras["s"], "https://mdm.lan");
    assert_eq!(extras["t"], qr["token"]);
    assert_eq!(extras["p"].as_str().unwrap().len(), 43);
    assert!(qr["token"].as_str().unwrap().len() <= 30, "short token");
    assert!(
        qr["qr_svg"].as_str().unwrap().starts_with("<?xml")
            || qr["qr_svg"].as_str().unwrap().contains("<svg")
    );
    let url = prov["android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION"]
        .as_str()
        .unwrap();
    let path = url.strip_prefix("http://mdm.lan").unwrap();
    let (s, body) = send(&device, json_req(Method::GET, path, None, None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body.len(), apk.len());
    // An interrupted download resumes: the phone's download manager asks for the rest with
    // `Range` (and the file it began with in `If-Match`), and a `200` would end it.
    let ranged = |range: &str, if_match: Option<String>| {
        let mut b = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header("range", range);
        if let Some(m) = if_match {
            b = b.header("if-match", m);
        }
        b.body(Body::empty()).unwrap()
    };
    let (s, rest) = send(&device, ranged("bytes=100-", None)).await;
    assert_eq!(s, StatusCode::PARTIAL_CONTENT);
    assert_eq!(rest, apk[100..]);
    let (s, whole) = send(&device, ranged("bytes=100-", Some("\"another\"".into()))).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "another file than the one begun: start again"
    );
    assert_eq!(whole.len(), apk.len());
    // The token in the QR enrolls an Android device.
    let (s, _) = send(&device, json_req(Method::POST, "/device/v1/enroll", None,
        Some(json!({"token": qr["token"], "platform": "android", "management_mode": "fully_managed"})))).await;
    assert_eq!(s, StatusCode::CREATED);
    // The Wi-Fi password is never written to the audit log.
    let audit = mdm_db::audit::list(&pool, DEFAULT_TENANT_ID).await.unwrap();
    assert!(!serde_json::to_string(&audit)
        .unwrap()
        .contains("correct horse"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Windows and Linux agent packages: upload, file-type check, the install scripts carry the
/// hash, the one-liner hash follows a new release, and the package is served by hash.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn desktop_agent_releases(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = tmp_dir();
    let store = mdm_content::ContentStore::new(&dir);
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_content(store.clone())
        .with_install("http://mdm.lan", "https://mdm.lan", Some(&"ab".repeat(32)))
        .unwrap();
    mdm_api::upgrade::record_start(&state).await.unwrap();
    let admin = mdm_api::router(state);
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_content(store),
    );
    let get = |uri: &str| Request::builder().uri(uri).body(Body::empty()).unwrap();
    let one_liner = || {
        json_req(
            Method::POST,
            "/api/v1/enrollment/one-liners",
            Some(ADMIN),
            Some(json!({"platform": "linux"})),
        )
    };
    let (_, before) = send(&admin, one_liner()).await;
    let old_hash = v(&before)["commands"]["linux_script_sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // A file that isn't a .deb is refused; bad package types too.
    let url = "/api/v1/agent-releases/desktop?package=deb&arch=x86_64&version=0.1.0";
    let (s, _) = send(
        &admin,
        raw(url, b"MZ not a deb".to_vec(), "application/octet-stream"),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = send(
        &admin,
        raw(
            "/api/v1/agent-releases/desktop?package=exe&arch=x86_64&version=1",
            b"MZ".to_vec(),
            "application/octet-stream",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Metadata comes from the file; what the admin types must match it.
    let deb = mdm_pkginfo::build::deb("mydm-agent", "0.1.0-1", "amd64");
    for (q, why) in [
        ("package=rpm", "rpm"),
        ("arch=aarch64", "aarch64"),
        ("version=0.2.0", "0.2.0"),
    ] {
        let (s, b) = send(
            &admin,
            raw(
                &format!("/api/v1/agent-releases/desktop?{q}"),
                deb.clone(),
                "application/octet-stream",
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{q}");
        assert!(String::from_utf8_lossy(&b).contains(why), "{q}");
    }
    let other = mdm_pkginfo::build::deb("htop", "3.3.0", "amd64");
    let (s, b) = send(
        &admin,
        raw(
            "/api/v1/agent-releases/desktop",
            other,
            "application/octet-stream",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&b).contains("not mydm-agent"));
    let (s, b) = send(&admin, raw(url, deb.clone(), "application/octet-stream")).await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let rel = v(&b);
    assert_eq!(rel["platform"], "linux");
    assert_eq!(rel["flavour"], "deb-x86_64");
    assert_eq!(rel["version"], "0.1.0");
    let sha = rel["sha256"].as_str().unwrap().to_string();
    // Nothing typed: all three read from the MSI.
    let msi = mdm_pkginfo::build::msi("MyDM Agent", "0.1.0", "x64");
    let (s, b) = send(
        &admin,
        raw(
            "/api/v1/agent-releases/desktop",
            msi,
            "application/octet-stream",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    assert_eq!(
        (v(&b)["flavour"].as_str(), v(&b)["version"].as_str()),
        (Some("msi-x86_64"), Some("0.1.0"))
    );
    let msi_sha = v(&b)["sha256"].as_str().unwrap().to_string();
    // A static binary carries no version: it must be typed, the architecture is read.
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(64, 0);
    elf[18] = 0xB7;
    let (s, _) = send(
        &admin,
        raw(
            "/api/v1/agent-releases/desktop",
            elf.clone(),
            "application/octet-stream",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, b) = send(
        &admin,
        raw(
            "/api/v1/agent-releases/desktop?version=0.1.0",
            elf,
            "application/octet-stream",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    assert_eq!(v(&b)["flavour"], "static-aarch64");

    // The served scripts carry the hashes; the new one-liner matches them, the old one no longer does.
    let (_, sh) = send(&device, get("/mdm/install.sh")).await;
    let sh = String::from_utf8(sh).unwrap();
    assert!(
        sh.contains(&format!("deb-x86_64={sha}")) && sh.contains("static-aarch64="),
        "{sh}"
    );
    let (_, ps) = send(&device, get("/mdm/install.ps1")).await;
    let ps = String::from_utf8(ps).unwrap();
    assert!(ps.contains(&format!("'msi-x86_64' = '{msi_sha}'")));
    let (_, after) = send(&admin, one_liner()).await;
    // That MSI is unsigned: the script refuses it, and the answer says so beforehand.
    assert!(ps.contains("\n$AllowUnsigned = $false\n"));
    assert_eq!(
        v(&after)["windows_agent"],
        json!({"unsigned": ["msi-x86_64"], "unsigned_allowed": false, "refused": true})
    );
    let check = || json_req(Method::GET, "/api/v1/upgrade", Some(ADMIN), None);
    let state = |b: &[u8]| {
        v(b)["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "windows_agent_signed")
            .unwrap()["state"]
            .clone()
    };
    let (_, b) = send(&admin, check()).await;
    assert_eq!(state(&b), "needs_attention");
    // The Owner allows it: the served script changes at once, with the hash the new command has.
    let (s, b) = send(
        &admin,
        json_req(
            Method::PATCH,
            "/api/v1/settings",
            Some(ADMIN),
            Some(json!({"values": {"enrollment.allow_unsigned_windows_agent": true}})),
        ),
    )
    .await;
    assert!(s.is_success(), "{}", String::from_utf8_lossy(&b));
    let (_, allowed) = send(&admin, one_liner()).await;
    let (_, ps2) = send(&device, get("/mdm/install.ps1")).await;
    assert!(String::from_utf8_lossy(&ps2).contains("\n$AllowUnsigned = $true\n"));
    assert_eq!(
        v(&allowed)["commands"]["windows_script_sha256"],
        mdm_core::secrets::sha256_hex(&ps2)
    );
    assert_eq!(v(&allowed)["windows_agent"]["refused"], false);
    assert_eq!(
        v(&allowed)["windows_agent"]["unsigned"],
        json!(["msi-x86_64"])
    );
    let (_, b) = send(&admin, check()).await;
    assert_eq!(state(&b), "ok");
    let new_hash = v(&after)["commands"]["linux_script_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(new_hash, mdm_core::secrets::sha256_hex(sh.as_bytes()));
    assert_ne!(
        new_hash, old_hash,
        "an old copied one-liner fails its hash check"
    );
    assert!(v(&after)["commands"]["linux_bash"]
        .as_str()
        .unwrap()
        .contains("--from http://mdm.lan --server https://mdm.lan"));

    // The package is public by hash (scripts run before the device has credentials); other blobs aren't.
    let (s, body) = send(&device, get(&format!("/mdm/agent/{sha}"))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, deb);
    let (_, c) = send(
        &admin,
        raw("/api/v1/content", b"private".to_vec(), "text/plain"),
    )
    .await;
    let private = v(&c)["sha256"].as_str().unwrap().to_string();
    assert_eq!(
        send(&device, get(&format!("/mdm/agent/{private}"))).await.0,
        StatusCode::NOT_FOUND
    );

    // Listed with the Android releases.
    let (_, l) = send(
        &admin,
        json_req(Method::GET, "/api/v1/agent-releases", Some(ADMIN), None),
    )
    .await;
    assert_eq!(v(&l).as_array().unwrap().len(), 3);
    let _ = std::fs::remove_dir_all(&dir);
}
