// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Games in the inventory (docs/design/games-inventory.md): the fleet's list with its filters,
//! devices that don't report kept apart from devices without games, turning reporting off, the
//! change history without sizes, personal phones, group limits, and the setting that reaches
//! devices.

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
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder().method(m).uri(uri);
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

struct Lab {
    pool: PgPool,
    api: Router,
    dev: Router,
}

struct Device {
    id: String,
    cred: String,
    group: String,
}

impl Lab {
    async fn new(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
        let pool = mdm_db::tenant_scope::guard(opts)
            .connect_with(connect)
            .await
            .unwrap();
        let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
        Lab {
            api: mdm_api::router(st),
            dev: mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool))),
            pool,
        }
    }

    async fn get(&self, uri: &str) -> Value {
        let (s, v) = call(&self.api, Method::GET, uri, Some(ADMIN), None).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {v}");
        v
    }

    async fn post(&self, uri: &str, b: Value) -> Value {
        let (s, v) = call(&self.api, Method::POST, uri, Some(ADMIN), Some(b)).await;
        assert!(s.is_success(), "{uri}: {s} {v}");
        v
    }

    async fn enroll(&self, name: &str, platform: &str, mode: Option<&str>) -> Device {
        let g = self
            .post("/api/v1/device-groups", json!({"name": name}))
            .await;
        let t = self
            .post(
                "/api/v1/enrollment-tokens",
                json!({"platform": platform, "device_group_id": g["id"], "management_mode": mode}),
            )
            .await;
        let (s, v) = call(
            &self.dev,
            Method::POST,
            "/device/v1/enroll",
            None,
            Some(json!({"token": t["token"], "platform": platform, "hostname": name, "management_mode": mode})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let text = |v: &Value| v.as_str().unwrap().to_string();
        Device {
            id: text(&v["device_id"]),
            cred: text(&v["device_credential"]),
            group: text(&g["id"]),
        }
    }

    async fn report(&self, d: &Device, games: Value) {
        let (s, v) = call(
            &self.dev,
            Method::POST,
            "/device/v1/inventory",
            Some(&d.cred),
            Some(json!({"sections": {"games": games, "os": {"hostname": "x"}}})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

fn game(launcher: &str, id: &str, name: &str, path: &str) -> Value {
    json!({"launcher": launcher, "id": id, "name": name, "path": path, "size_bytes": 10})
}

fn names(v: &Value) -> Vec<&str> {
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["name"].as_str().unwrap())
        .collect()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn games_of_the_fleet(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = Lab::new(opts, connect).await;
    let a = l.enroll("pc-a", "windows", None).await;
    let b = l.enroll("pc-b", "windows", None).await;
    let _older = l.enroll("pc-c", "windows", None).await;
    let v = l.get("/api/v1/games").await;
    assert_eq!(
        (&v["devices"], &v["reporting"], &v["total"]),
        (&json!(3), &json!(0), &json!(0))
    );

    let hl = |p: &str| game("steam", "70", "Half-Life", p);
    let steam = json!({"id": "steam", "state": "read", "app_key": "Steam"});
    l.report(
        &a,
        json!({"launchers": [steam, {"id": "epic", "state": "unreadable"}],
               "games": [hl(r"C:\Steam\Half-Life"), game("steam", "220", "Half-Life 2", r"D:\HL2")]}),
    )
    .await;
    l.report(
        &b,
        json!({"launchers": [steam], "games": [hl(r"D:\Steam\Half-Life")]}),
    )
    .await;

    let v = l.get("/api/v1/games").await;
    assert_eq!(names(&v), ["Half-Life", "Half-Life 2"]);
    assert_eq!(v["items"][0]["devices"], 2);
    assert_eq!(
        v["items"][0]["paths"],
        json!([r"C:\Steam\Half-Life", r"D:\Steam\Half-Life"])
    );
    assert_eq!((&v["reporting"], &v["devices"]), (&json!(2), &json!(3)));
    let epic = v["launchers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "epic")
        .unwrap();
    assert_eq!(
        (&epic["unreadable"], &epic["devices"]),
        (&json!(1), &json!(1))
    );

    // Filters and pages.
    let v = l
        .get(&format!("/api/v1/games?device_group_id={}", b.group))
        .await;
    assert_eq!(names(&v), ["Half-Life"]);
    assert_eq!(
        names(&l.get("/api/v1/games?q=life%202").await),
        ["Half-Life 2"]
    );
    assert!(names(&l.get("/api/v1/games?launcher=gog").await).is_empty());
    assert!(names(&l.get("/api/v1/games?platform=linux").await).is_empty());
    let v = l.get("/api/v1/games?limit=1&offset=1").await;
    assert_eq!((names(&v), &v["total"]), (vec!["Half-Life 2"], &json!(2)));
    let v = l
        .get("/api/v1/games/devices?platform=windows&launcher=steam&id=70")
        .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    assert_eq!(v["items"][0]["size_bytes"], 10);

    // An update changes the size: the list follows, the history stays quiet.
    let changes = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM inventory_changes WHERE section = 'games' AND device_id = $1::uuid",
        )
        .bind(&b.id)
        .fetch_one(&l.pool)
        .await
        .unwrap()
    };
    let before = changes().await;
    let mut bigger = hl(r"D:\Steam\Half-Life");
    bigger["size_bytes"] = json!(99);
    l.report(&b, json!({"launchers": [steam], "games": [bigger]}))
        .await;
    assert_eq!(changes().await, before);

    // Turned off: no longer listed, and unknown again rather than without games.
    l.report(&b, json!({"off": true})).await;
    let v = l.get("/api/v1/games").await;
    assert_eq!(
        (&v["reporting"], &v["items"][0]["devices"]),
        (&json!(1), &json!(1))
    );

    // Somebody limited to one group sees that group.
    let t = l
        .post(
            "/api/v1/api-tokens",
            json!({"name": "b", "role": "read_only", "device_group_ids": [b.group]}),
        )
        .await;
    let (s, v) = call(
        &l.api,
        Method::GET,
        "/api/v1/games",
        t["token"].as_str(),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((&v["devices"], &v["total"]), (&json!(1), &json!(0)), "{v}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn personal_phones_never_show_games(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = Lab::new(opts, connect).await;
    let own = l.enroll("own", "android", Some("byod_work_profile")).await;
    let work = l.enroll("work", "android", Some("fully_managed")).await;
    let games = json!({"launchers": [{"id": "android", "state": "read"}],
        "games": [{"launcher": "android", "id": "org.example.chess", "name": "Chess", "app_key": "org.example.chess"}]});
    l.report(&own, games.clone()).await;
    l.report(&work, games).await;
    let v = l.get("/api/v1/games").await;
    assert_eq!((names(&v), &v["reporting"]), (vec!["Chess"], &json!(1)));
    assert_eq!(v["items"][0]["devices"], 1);
    let inv = l
        .get(&format!("/api/v1/devices/{}/inventory", own.id))
        .await;
    assert!(!inv.to_string().contains("chess"), "{inv}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn off_until_an_admin_turns_it_on(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = Lab::new(opts, connect).await;
    let values = mdm_db::settings::load(&l.pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    let (agent, changed) = mdm_db::settings::agent_config(&values, &[]);
    assert_eq!((&agent["report_games"], changed), (&json!(false), false));
    let schema: Value = serde_json::from_str(include_str!(
        "../../../../schema/settings/mdm.agent_config@1.schema.json"
    ))
    .unwrap();
    assert_eq!(schema["properties"]["report_games"]["type"], "boolean");
}
