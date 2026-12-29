// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removing an installed app through a policy: the preview, the published setting per platform,
//! groups moved to it, and what is refused (docs/design/remove-installed-apps.md). Needs
//! `DATABASE_URL`.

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
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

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

struct Lab {
    admin: Router,
    device: Router,
}

impl Lab {
    async fn admin(&self, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.admin, method, uri, Some(ADMIN), body).await
    }
}

/// Signing keys in place (trust root, manifest, active policy and command keys).
async fn setup(pool: &PgPool) -> Lab {
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let l = Lab {
        admin: mdm_api::router(
            mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
                .with_kek(kek.clone()),
        ),
        device: mdm_device::router(
            mdm_device::AppState::new(mdm_db::roles::as_device(pool)).with_kek(kek),
        ),
    };
    let root = SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (s, v) = l
        .admin(
            Method::POST,
            "/api/v1/key-manifests/trust-roots",
            Some(json!({"public_key": pk})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (s, v) = l
            .admin(Method::POST, "/api/v1/keys", Some(json!({"role": role})))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = l
        .admin(Method::GET, "/api/v1/key-manifests/draft", None)
        .await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = l
        .admin(
            Method::POST,
            "/api/v1/key-manifests",
            Some(json!({"envelope": env})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        let (s, v) = l
            .admin(Method::POST, &format!("/api/v1/keys/{kid}/activate"), None)
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    l
}

async fn publish(l: &Lab, pid: &str, settings: Value) -> i64 {
    let (s, v) = l
        .admin(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(json!({"settings": settings})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["version"].as_i64().unwrap()
}

async fn new_policy(l: &Lab, name: &str) -> String {
    let (s, p) = l
        .admin(
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name": name})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    p["id"].as_str().unwrap().to_string()
}

async fn enroll(l: &Lab, platform: &str, group: &str, apps: Value) -> String {
    let (_, t) = l
        .admin(
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(json!({"platform": platform, "device_group_id": group})),
        )
        .await;
    let (s, e) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": t["token"], "platform": platform,
                    "inventory": {"sections": {"apps": apps}}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    e["device_credential"].as_str().unwrap().to_string()
}

async fn assign(l: &Lab, group: &str, items: Value) {
    let uri = format!("/api/v1/device-groups/{group}/policies");
    let (s, v) = l
        .admin(Method::PUT, &uri, Some(json!({"assignments": items})))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn remove(l: &Lab, body: Value) -> (StatusCode, Value) {
    l.admin(Method::POST, "/api/v1/installed-apps/remove", Some(body))
        .await
}

/// The merged value a platform gets for a setting type in a group.
async fn effective(l: &Lab, group: &str, platform: &str, ty: &str) -> Vec<Value> {
    let uri = format!("/api/v1/device-groups/{group}/effective-policy?platform={platform}");
    let (s, v) = l.admin(Method::GET, &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let all = v["settings"].as_array().unwrap().iter();
    all.filter(|x| x["type"] == ty)
        .map(|x| x["value"].clone())
        .collect()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn installed_apps_are_removed_through_a_policy(pool: PgPool) {
    let l = setup(&pool).await;
    let mut groups = vec![];
    for name in ["Office", "Lab"] {
        let (_, g) = l
            .admin(
                Method::POST,
                "/api/v1/device-groups",
                Some(json!({"name": name})),
            )
            .await;
        groups.push(g["id"].as_str().unwrap().to_string());
    }
    let (office, lab) = (&groups[0], &groups[1]);
    let win = json!([
        {"app_key": "win:WinMerge_is1", "name": "WinMerge 2.16.60 x64", "version": "2.16.60.0", "source": "os"},
        {"app_key": "win:Notepad++", "name": "Notepad++ (64-bit x64)", "version": "8.9.9.1", "source": "os"},
        {"app_key": "win:{AAAAAAAA-0000-0000-0000-000000000001}", "name": "MyDM Agent", "version": "26.12.24", "source": "os"}
    ]);
    enroll(&l, "windows", office, win).await;
    let older = json!([{"app_key": "win:WinMerge_old", "name": "WinMerge 2.16.40 x64", "version": "2.16.40", "source": "os"}]);
    enroll(&l, "windows", lab, older).await;
    let linux = json!([
        {"app_key": "deb:htop", "name": "htop", "version": "3", "source": "user"},
        {"app_key": "deb:jq-lab", "name": "jq-lab", "version": "1", "source": "os"},
        {"app_key": "deb:libc6", "name": "libc6", "version": "2", "source": "os"}
    ]);
    enroll(&l, "linux", office, linux).await;
    enroll(
        &l,
        "android",
        office,
        json!([{"app_key": "com.example.chat", "name": "Chat", "version": "1"}]),
    )
    .await;

    let cleanup = new_policy(&l, "Clean-up").await;
    let screen = json!([{"type": "desktop.screen_lock@1", "value": {"idle_lock_secs": 600}}]);
    publish(&l, &cleanup, screen).await;
    assign(
        &l,
        office,
        json!([{"policy_id": cleanup, "version": 1, "priority": 10}]),
    )
    .await;

    // The preview publishes nothing and says what is reached.
    let merge = json!({"platform": "windows", "app_key": "win:WinMerge_is1", "policy_id": cleanup});
    let with = |extra: Value| {
        let mut b = merge.clone();
        b.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        b
    };
    let (s, p) = remove(&l, with(json!({"dry_run": true}))).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(p["pattern"], "WinMerge 2.16.60 x64");
    assert_eq!(p["reaches"].as_array().unwrap().len(), 1);
    assert_eq!(p["version"], Value::Null);
    assert_eq!(p["groups"][0]["name"], "Office");
    assert_eq!(p["groups"][0]["moves"], true);
    let (_, p) = remove(&l, with(json!({"dry_run": true, "other_versions": true}))).await;
    assert_eq!(p["pattern"], "WinMerge * x64");
    let reaches = p["reaches"].as_array().unwrap();
    assert_eq!(reaches.len(), 2, "{p}");
    let old = reaches
        .iter()
        .find(|r| r["app_key"] == "win:WinMerge_old")
        .unwrap();
    assert_eq!(
        (&old["devices"], &old["policy_devices"]),
        (&json!(1), &json!(0))
    );

    // Published with the groups moved: the group's devices get it, and the other setting stays.
    let body = with(json!({"other_versions": true, "move_groups": true}));
    let (s, r) = remove(&l, body.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!((&r["version"], &r["moved"]), (&json!(2), &json!(1)));
    let got = effective(&l, office, "windows", "windows.remove_apps@1").await;
    assert_eq!(got, vec![json!({"programs": ["WinMerge * x64"]})]);
    assert_eq!(
        effective(&l, office, "windows", "desktop.screen_lock@1")
            .await
            .len(),
        1
    );
    assert!(effective(&l, office, "linux", "windows.remove_apps@1")
        .await
        .is_empty());
    // Asked again: it is there already.
    assert_eq!(remove(&l, body).await.0, StatusCode::CONFLICT);

    // Linux by package, Android by blocking; without move_groups the group keeps its version.
    let htop = json!({"platform": "linux", "app_key": "deb:htop", "policy_id": cleanup, "move_groups": true});
    let (s, r) = remove(&l, htop).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let got = effective(&l, office, "linux", "desktop.applications@1").await;
    assert_eq!(got[0]["action"], "remove");
    assert_eq!(
        (&got[0]["format"], &got[0]["package_name"]),
        (&json!("deb"), &json!("htop"))
    );
    let chat = json!({"platform": "android", "app_key": "com.example.chat", "policy_id": cleanup});
    let (s, r) = remove(&l, chat).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!(r["setting_type"], "android.applications@1");
    assert_eq!((&r["version"], &r["moved"]), (&json!(4), &json!(0)));
    assert!(effective(&l, office, "android", "android.applications@1")
        .await
        .is_empty());

    // Never the agent, a system package or an app no device has.
    for (platform, key, want) in [
        (
            "windows",
            "win:{AAAAAAAA-0000-0000-0000-000000000001}",
            StatusCode::CONFLICT,
        ),
        ("linux", "deb:libc6", StatusCode::CONFLICT),
        ("linux", "deb:nothing", StatusCode::NOT_FOUND),
    ] {
        let b =
            json!({"platform": platform, "app_key": key, "policy_id": cleanup, "dry_run": true});
        let (s, v) = remove(&l, b).await;
        assert_eq!(s, want, "{key}: {v}");
    }
    // A command-line tool looks like a part of the system until it is in the catalog.
    let jq = json!({"platform": "linux", "app_key": "deb:jq-lab"});
    let mut dry = jq.clone();
    dry["policy_id"] = json!(cleanup);
    dry["dry_run"] = json!(true);
    assert_eq!(remove(&l, dry.clone()).await.0, StatusCode::CONFLICT);
    let (s, v) = l
        .admin(Method::POST, "/api/v1/installed-apps/catalog", Some(jq))
        .await;
    assert!(s.is_success(), "{v}");
    let (s, v) = remove(&l, dry).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // A policy that installs the app: only with `replace`, which takes that out.
    let npp = json!([{"type": "desktop.app_upgrade@1", "id": "app-npp", "platforms": ["windows"], "value": {
        "name": "Notepad++", "format": "exe", "version": "8.9", "install_args": ["/S"],
        "detect": {"display_names": ["Notepad++"], "match": "prefix"}, "mdm": {"sha256": "ab".repeat(32)}}}]);
    let sha = "ab".repeat(32);
    sqlx::query("INSERT INTO content_blobs (sha256, tenant_id, size, media_type, created_by) VALUES ($1, $2, 1, 'application/octet-stream', 'test')")
        .bind(&sha)
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    let apps = new_policy(&l, "Apps").await;
    publish(&l, &apps, npp).await;
    assign(
        &l,
        office,
        json!([{"policy_id": cleanup, "version": 4, "priority": 10}, {"policy_id": apps, "version": 1, "priority": 5}]),
    )
    .await;
    let target = |policy: &str| json!({"platform": "windows", "app_key": "win:Notepad++", "policy_id": policy});
    // Another policy of the same group installs it: refused, and the preview names it.
    let (s, v) = remove(&l, target(&cleanup)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let mut dry = target(&cleanup);
    dry["dry_run"] = json!(true);
    let (_, p) = remove(&l, dry).await;
    assert_eq!(p["conflicts"][0]["policy_name"], "Apps");
    let (s, _) = remove(&l, target(&apps)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let mut b = target(&apps);
    b["replace"] = json!(true);
    b["move_groups"] = json!(true);
    let (s, r) = remove(&l, b).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!(r["replaces"], json!(["app-npp"]));
    assert!(effective(&l, office, "windows", "desktop.app_upgrade@1")
        .await
        .is_empty());
    assert_eq!(
        effective(&l, office, "windows", "windows.remove_apps@1")
            .await
            .len(),
        2
    );

    // An uninstaller that asks questions: the preview suggests its switches, and they can be added to
    // a removal that is there already.
    let vlc = json!([
        {"app_key": "win:VLC media player", "name": "VLC media player", "version": "3", "source": "os", "uninstall": "nsis"},
        {"app_key": "win:Old", "name": "Old agent's app", "version": "3", "source": "os"}
    ]);
    enroll(&l, "windows", office, vlc).await;
    let vlc = |extra: Value| {
        let mut b = json!({"platform": "windows", "app_key": "win:VLC media player", "policy_id": cleanup, "move_groups": true});
        b.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        b
    };
    let (_, p) = remove(&l, vlc(json!({"dry_run": true}))).await;
    assert_eq!(p["uninstallers"]["asks"], 1, "{p}");
    assert_eq!(p["suggested_switches"], json!(["/S"]));
    let old =
        json!({"platform": "windows", "app_key": "win:Old", "policy_id": cleanup, "dry_run": true});
    let (_, p) = remove(&l, old).await;
    assert_eq!(p["uninstallers"]["not_reported"], 1, "{p}");
    let (s, _) = remove(&l, vlc(json!({"switches": ["/S & calc"]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, r) = remove(&l, vlc(json!({}))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (s, r) = remove(&l, vlc(json!({"switches": ["/S"]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let got = effective(&l, office, "windows", "windows.remove_apps@1").await;
    let want = json!({"programs": ["VLC media player"], "silent_uninstall": [{"program": "VLC media player", "args": ["/S"]}]});
    assert!(got.contains(&want), "{got:?}");
    let (s, _) = remove(&l, vlc(json!({"switches": ["/S"]}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "nothing new");

    // Only the maker's tool removes McAfee: it is downloaded first, then the policy names its file.
    let mcafee = json!([{"app_key": "win:McAfee.WPS", "name": "McAfee LiveSafe", "version": "1", "source": "os", "uninstall": "asks"}]);
    enroll(&l, "windows", office, mcafee).await;
    let mcafee = |extra: Value| {
        let mut b = json!({"platform": "windows", "app_key": "win:McAfee.WPS", "policy_id": cleanup, "move_groups": true});
        b.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        b
    };
    let (_, p) = remove(&l, mcafee(json!({"dry_run": true}))).await;
    assert_eq!(p["removal_tool"], "McAfee", "{p}");
    let (s, r) = remove(&l, vlc(json!({"removal_tool": true}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    let (s, r) = remove(&l, mcafee(json!({"removal_tool": true}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(r.to_string().contains("downloading"), "{r}");
    let (_, t) = l.admin(Method::GET, "/api/v1/removal-tools", None).await;
    assert_eq!(t["items"][0]["copy"]["status"], "queued", "{t}");
    let sha = "ab".repeat(32);
    let mut c = pool.acquire().await.unwrap();
    mdm_db::apps::register_blob(&mut c, DEFAULT_TENANT_ID, &sha, 5, "x/y", None, "test")
        .await
        .unwrap();
    mdm_db::removal_tools::set_stored(&mut c, DEFAULT_TENANT_ID, "mcafee", &sha, 5, "test")
        .await
        .unwrap();
    drop(c);
    // As an entry of its own, then with the tool; a file named by hand is overwritten.
    let (s, r) = remove(&l, mcafee(json!({}))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (s, r) = remove(&l, mcafee(json!({"removal_tool": true}))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let got = effective(&l, office, "windows", "windows.remove_apps@1").await;
    let want = json!({"programs": ["McAfee LiveSafe"], "removal_tools":
        [{"tool": "mcafee", "files": [{"sha256": sha, "name": "MCPR.exe", "size": 5}]}]});
    assert!(got.contains(&want), "{got:?}");
    let (_, p) = remove(&l, mcafee(json!({"dry_run": true}))).await;
    assert_eq!(p["has_removal_tool"], true, "{p}");
    // The other way: the person opens the program's own uninstaller.
    assert_eq!(p["wants_a_person"], true);
    let (s, r) = remove(&l, mcafee(json!({"ask_person": true}))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (_, p) = remove(&l, mcafee(json!({"dry_run": true}))).await;
    assert_eq!(p["asks_person"], true, "{p}");
    let (s, _) = remove(&l, mcafee(json!({"ask_person": true}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "nothing new");
    let got = effective(&l, office, "windows", "windows.remove_apps@1").await;
    assert!(
        got.iter()
            .any(|v| v["ask_person"] == json!(["McAfee LiveSafe"])),
        "{got:?}"
    );
    let forged = json!([{"type": "windows.remove_apps@1", "id": "x", "value": {"programs": ["McAfee*"],
        "removal_tools": [{"tool": "mcafee", "files": [{"sha256": "cd".repeat(32), "name": "evil.exe"}]}]}}]);
    let own = new_policy(&l, "Forged").await;
    publish(&l, &own, forged).await;
    let (_, v) = l
        .admin(
            Method::GET,
            &format!("/api/v1/policies/{own}/versions"),
            None,
        )
        .await;
    assert!(!v.to_string().contains(&"cd".repeat(32)), "{v}");

    let (_, log) = l.admin(Method::GET, "/api/v1/audit?limit=100", None).await;
    let n = log.to_string().matches("installed_app.remove").count();
    assert_eq!(n, 9, "one entry per published removal, none for previews");
}

/// `GET /apps/{id}/outcomes`: what the devices whose policies have an app say about it.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_apps_outcomes_come_from_the_latest_reports(pool: PgPool) {
    let l = setup(&pool).await;
    let app = uuid::Uuid::now_v7();
    let sha = "ab".repeat(32);
    sqlx::query("INSERT INTO apps (id, tenant_id, platform, identifier, name, created_by) VALUES ($1, $2, 'windows', 'firefox', 'Firefox', 't')")
        .bind(app)
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO content_blobs (sha256, tenant_id, size, media_type, created_by) VALUES ($1, $2, 1, 'application/octet-stream', 't')")
        .bind(&sha)
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    let (_, g) = l
        .admin(
            Method::POST,
            "/api/v1/device-groups",
            Some(json!({"name": "Office"})),
        )
        .await;
    let office = g["id"].as_str().unwrap().to_string();
    let uri = format!("/api/v1/apps/{app}/outcomes");
    let (s, o) = l.admin(Method::GET, &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{o}");
    assert_eq!(
        (&o["installed"], &o["not_reported"]),
        (&json!(0), &json!(0))
    );

    let pid = new_policy(&l, "Apps").await;
    let value = json!({"name": "Firefox", "format": "exe", "version": "1", "install_args": ["/S"],
        "display_name": "Firefox", "mdm": {"sha256": sha, "app_id": app}});
    publish(
        &l,
        &pid,
        json!([{"type": "desktop.store_app@1", "id": "ff", "platforms": ["windows"], "value": value}]),
    )
    .await;
    assign(
        &l,
        &office,
        json!([{"policy_id": pid, "version": 1, "priority": 5}]),
    )
    .await;
    let mut pcs = vec![];
    for _ in 0..6 {
        pcs.push(enroll(&l, "windows", &office, json!([])).await);
    }
    // Another platform in the group doesn't count.
    enroll(&l, "linux", &office, json!([])).await;
    let report = |pc: usize, state: &'static str, detail: &'static str| {
        let (device, credential) = (l.device.clone(), pcs[pc].clone());
        async move {
            let body = json!({"settings": [
                {"type": "desktop.store_app@1", "id": "other", "state": "failed", "detail": "not this one"},
                {"type": "desktop.store_app@1", "id": "ff", "state": state, "detail": detail}], "events": []});
            let (s, v) = call(
                &device,
                Method::POST,
                "/device/v1/reports",
                Some(&credential),
                Some(body),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }
    };
    let why = "the installer finished but Firefox is not detected";
    report(0, "failed", "an old reason").await;
    report(0, "compliant", "").await;
    report(1, "failed", why).await;
    // Tried from the store: the next round only offers it again.
    report(2, "failed", why).await;
    report(2, "compliant", "offered in the app store").await;
    report(3, "compliant", "offered in the app store").await;
    report(4, "pending", "waiting for the business hours to end").await;
    let (s, o) = l.admin(Method::GET, &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{o}");
    let n = |k: &str| o[k].as_i64().unwrap();
    assert_eq!(
        (n("installed"), n("failed"), n("waiting")),
        (1, 2, 1),
        "{o}"
    );
    assert_eq!((n("not_asked"), n("not_reported")), (1, 1), "{o}");
    let f = o["failures"].as_array().unwrap();
    assert_eq!(f.len(), 1, "{o}");
    assert_eq!(
        (&f[0]["detail"], &f[0]["devices"]),
        (&json!(why), &json!(2))
    );
    assert_eq!(f[0]["on"].as_array().unwrap().len(), 2);
    let (s, _) = l
        .admin(
            Method::GET,
            &format!("/api/v1/apps/{}/outcomes", uuid::Uuid::now_v7()),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
