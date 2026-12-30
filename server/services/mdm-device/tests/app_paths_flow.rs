// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! "From policy to program" for a thousand devices (docs/design/app-provenance-tracing.md, "One
//! entry per path"): devices with the same way are one entry, the largest first, compared with the
//! most common one; the devices of an entry come in pages and can be searched.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::time::{Duration, Instant};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn get(app: &Router, uri: &str) -> Value {
    let (s, v) = call(app, Method::GET, uri, ADMIN, None).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {v}");
    v
}

/// Adds devices `from..=to` whose agent reports this trace. In it `#N#` is the device's number, so
/// a value can belong to one device; every report also has twenty other apps.
async fn devices(raw: &PgPool, group: Uuid, from: i32, to: i32, trace: &Value) {
    let other: Vec<Value> = (0..20)
        .map(|i| {
            json!({"app_key": format!("win:other-{i}"), "name": "Other", "channel": "winget",
                "programs": (0..10).map(|p| json!({"path": format!("C:\\Program Files\\O{i}\\{p}.exe"),
                    "sha256": "0".repeat(64)})).collect::<Vec<_>>()})
        })
        .collect();
    let mut apps = other;
    apps.push(trace.clone());
    sqlx::query(
        "WITH d AS (
            INSERT INTO devices (id, tenant_id, platform, hostname, serial, device_group_id)
            SELECT gen_random_uuid(), $1, 'windows', 'pc-' || lpad(n::text, 4, '0'), 'SN' || n, $2
              FROM generate_series($3::int, $4::int) n
            RETURNING id, substr(hostname, 4)::int AS n)
         INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
         SELECT id, 'app_provenance', replace($5, '#N#', n::text)::jsonb, '', now() FROM d",
    )
    .bind(DEFAULT_TENANT_ID)
    .bind(group)
    .bind(from)
    .bind(to)
    .bind(json!({ "apps": apps }).to_string())
    .execute(raw)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_thousand_devices_are_a_few_entries(opts: PgPoolOptions, connect: PgConnectOptions) {
    let raw = opts.connect_with(connect.clone()).await.unwrap();
    // One connection: a page never waits for a second one.
    let pool = mdm_db::tenant_scope::guard(PgPoolOptions::new())
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool,
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let make = |what: &'static str, body: Value| {
        let admin = admin.clone();
        async move {
            let uri = format!("/api/v1/{what}");
            let (s, v) = call(&admin, Method::POST, &uri, ADMIN, Some(body)).await;
            assert!(s.is_success(), "{uri}: {s} {v}");
            Uuid::parse_str(v["id"].as_str().unwrap()).unwrap()
        }
    };
    let office = make("device-groups", json!({"name": "Office"})).await;
    let lab = make("device-groups", json!({"name": "Lab"})).await;
    let policy = make("policies", json!({"name": "Productivity Apps"})).await;
    let app = Uuid::new_v4();
    sqlx::query("INSERT INTO apps (id, tenant_id, name, platform, identifier, created_by) VALUES ($1, $2, '7-Zip', 'windows', '7zip.7zip', 't')")
        .bind(app)
        .bind(DEFAULT_TENANT_ID)
        .execute(&raw)
        .await
        .unwrap();
    for version in [22, 23] {
        sqlx::query(
            "INSERT INTO policy_versions (tenant_id, policy_id, version, envelope, payload_sha256, kid, published_by)
             VALUES ($1, $2, $3, '{}', '', 'k', 't')",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(policy)
        .bind(version)
        .execute(&raw)
        .await
        .unwrap();
    }

    let of = |version: i64| json!({"policy_id": policy, "version": version, "setting": "desktop.applications@1"});
    let usual = json!({"app_key": "win:7zip", "name": "7-Zip 26.06", "version": "26.06",
        "app_id": app, "channel": "mdm", "by": "person-#N#", "installed_at": "2026-12-28T03:00:00Z",
        "installer": {"sha256": "a".repeat(64), "parents": ["run-#N#.exe"]}, "policy": of(23),
        "programs": [{"path": "C:\\Program Files\\7-Zip\\7z.exe", "sha256": "1".repeat(64)},
            {"path": "C:\\Users\\person-#N#\\AppData\\7zFM.exe", "sha256": "2".repeat(64)}]});
    let mut before = usual.clone();
    before["policy"] = of(22);
    // The same programs, reported in another order.
    before["programs"].as_array_mut().unwrap().reverse();
    let mut older = usual.clone();
    older["version"] = json!("26.05");
    older["installer"]["sha256"] = json!("b".repeat(64));
    older["programs"][0]["sha256"] = json!("3".repeat(64));
    let mut odd = usual.clone();
    odd["programs"][0]["sha256"] = json!("9".repeat(64));
    // Updated by itself, each device by other steps.
    let mut own = usual.clone();
    for k in ["app_id", "installer", "policy"] {
        own.as_object_mut().unwrap().remove(k);
    }
    own["channel"] = json!("user_installer");
    own["version"] = json!("27.00");
    own["first"] = json!({"app_id": app, "version": "26.06", "at": "2026-12-01T00:00:00Z",
        "sha256": "a".repeat(64), "policy": of(23)});
    own["updates"] = json!([{"from": "26.06", "to": "26.#N#", "at": "2026-12-02T00:00:00Z", "same_signer": true},
        {"from": "26.#N#", "to": "27.00", "at": "2026-12-03T00:00:00Z", "same_signer": true}]);
    devices(&raw, office, 1, 600, &usual).await;
    devices(&raw, office, 601, 850, &before).await;
    devices(&raw, lab, 851, 949, &older).await;
    devices(&raw, lab, 950, 950, &odd).await;
    devices(&raw, lab, 951, 960, &own).await;
    // Older agents: only their app list has it.
    let none = json!({"app_key": "win:none", "channel": "winget"});
    devices(&raw, lab, 961, 1000, &none).await;
    sqlx::query(
        "INSERT INTO device_apps (device_id, app_key, name, version, first_seen, last_seen, origin, catalog_app_id)
         SELECT id, 'win:7zip', '7-Zip 26.06', '26.06', now(), now(), 'mdm', $1
           FROM devices WHERE hostname > 'pc-0960' OR hostname < 'pc-0011'",
    )
    .bind(app)
    .execute(&raw)
    .await
    .unwrap();
    devices(&raw, office, 2000, 2004, &usual).await;
    sqlx::query("UPDATE devices SET status = 'retired' WHERE hostname >= 'pc-2000'")
        .execute(&raw)
        .await
        .unwrap();

    let base = format!("/api/v1/apps/{app}/provenance/paths");
    let started = Instant::now();
    let v = get(&admin, &base).await;
    println!("1000 devices grouped in {:?}", started.elapsed());
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(
        (&v["total"], &v["devices"]),
        (&json!(6), &json!(1000)),
        "{v}"
    );
    let items = v["items"].as_array().unwrap();
    let counts: Vec<i64> = items
        .iter()
        .map(|p| p["devices"].as_i64().unwrap())
        .collect();
    assert_eq!(counts, [600, 250, 99, 40, 10, 1]);
    let kinds = |p: &Value| -> Vec<String> {
        let l = p["differs"].as_array().unwrap();
        l.iter()
            .map(|d| d["kind"].as_str().unwrap().into())
            .collect()
    };
    // The most common way, with nothing in it that belongs to one device.
    let most = &items[0];
    assert_eq!(most["most_common"], true);
    assert_eq!(most["only_device"], Value::Null);
    assert_eq!(most["app"]["name"], "7-Zip");
    assert_eq!(most["policy"]["version"], 23);
    assert_eq!(
        most["trace"]["programs"][1]["path"],
        "C:\\Users\\*\\AppData\\7zFM.exe"
    );
    assert!(!most.to_string().contains("person-"), "{most}");
    assert!(!most.to_string().contains("run-"), "{most}");
    assert_eq!(kinds(most), [""; 0]);
    assert_eq!(kinds(&items[1]), ["policy_version"]);
    assert_eq!(kinds(&items[2]), ["version"]);
    let old = &items[3];
    assert_eq!(
        (&old["traced"], &old["most_common"]),
        (&json!(false), &json!(false))
    );
    assert_eq!(
        old["missing"],
        json!(["feed", "policy", "installer", "programs"])
    );
    assert_eq!(kinds(old), [""; 0]);
    let own = &items[4];
    assert_eq!(kinds(own), ["version", "updated"]);
    assert_eq!(
        own["trace"]["updates"].as_array().unwrap().len(),
        1,
        "{own}"
    );
    assert_eq!(own["trace"]["updates"][0]["from"], "26.06");
    assert_eq!(own["first_installed_at"], "2026-12-01T00:00:00Z");
    let odd = &items[5];
    assert_eq!(odd["only_device"]["hostname"], "pc-0950");
    assert_eq!(
        odd["differs"],
        json!([{"kind": "programs", "programs_total": 1, "programs": [
        {"path": "C:\\Program Files\\7-Zip\\7z.exe", "change": "changed"}]}])
    );

    // A later page is still compared with the most common way.
    let page = get(&admin, &format!("{base}?limit=2&offset=4")).await;
    assert_eq!(page["total"], 6);
    assert_eq!(page["items"], json!([own, odd]));

    // The devices of one way.
    let list = format!("{base}/{}/devices", most["key"].as_str().unwrap());
    let started = Instant::now();
    let v = get(&admin, &format!("{list}?limit=25&offset=575")).await;
    println!("a page of its devices in {:?}", started.elapsed());
    assert_eq!(v["total"], 600);
    let l = v["items"].as_array().unwrap();
    assert_eq!((l.len(), &l[24]["hostname"]), (25, &json!("pc-0600")));
    assert_eq!(l[24]["installed_at"], "2026-12-28T03:00:00Z");
    let v = get(&admin, &format!("{list}?q=PC-012")).await;
    assert_eq!(v["total"], 10);
    // `_` is a character, not a wildcard, and a device of another way isn't found here.
    for q in ["pc_0", "pc-0700"] {
        assert_eq!(
            get(&admin, &format!("{list}?q={q}")).await["total"],
            0,
            "{q}"
        );
    }
    let v = get(
        &admin,
        &format!("{base}/{}/devices", own["key"].as_str().unwrap()),
    )
    .await;
    assert_eq!(v["items"][0]["updated_at"], "2026-12-03T00:00:00Z");

    // A way nobody has any more is empty; something that is no key, and an unknown app, aren't there.
    let v = get(&admin, &format!("{base}/{}/devices", "0".repeat(32))).await;
    assert_eq!(v, json!({"items": [], "total": 0}));
    for uri in [
        format!("{base}/nothing/devices"),
        format!("/api/v1/apps/{policy}/provenance/paths"),
        format!(
            "/api/v1/apps/{policy}/provenance/paths/{}/devices",
            "0".repeat(32)
        ),
    ] {
        let (s, _) = call(&admin, Method::GET, &uri, ADMIN, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{uri}");
    }

    // Someone who may see one device group gets its devices only, in entries and in lists.
    let (s, t) = call(
        &admin,
        Method::POST,
        "/api/v1/api-tokens",
        ADMIN,
        Some(json!({"name": "lab", "role": "read_only", "device_group_ids": [lab]})),
    )
    .await;
    assert!(s.is_success(), "{t}");
    let token = t["token"].as_str().unwrap();
    let (s, v) = call(&admin, Method::GET, &base, token, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (&v["devices"], &v["total"]),
        (&json!(150), &json!(4)),
        "{v}"
    );
    let (s, v) = call(&admin, Method::GET, &list, token, None).await;
    assert_eq!((s, &v["total"]), (StatusCode::OK, &json!(0)), "{v}");
}
