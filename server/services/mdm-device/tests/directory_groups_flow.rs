// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The daily check of people's groups at Microsoft Entra ID (docs/design/user-groups.md, "The
//! daily check at the directory") against a mock directory and Microsoft Graph: leaving and joining
//! a group reaches the devices, and no error, refusal or half an answer takes anything away.
//! Needs `DATABASE_URL`.

use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderMap, Method, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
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
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
/// The directory's tenant and two of its groups.
const TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const FINANCE: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const SALES: &str = "aaaaaaaa-0000-4000-8000-000000000002";
const CHECK: &str = "/api/v1/directory-groups/check";

/// How the mock Graph answers about somebody.
#[derive(Clone)]
enum Says {
    Groups(Vec<&'static str>),
    Disabled(Vec<&'static str>),
    Gone,
    /// `429` once, then the groups.
    BusyOnce(Vec<&'static str>),
    /// This status every time, without Graph's error code.
    Status(u16),
    /// `200` with something else than a list.
    Nonsense,
    /// The first page, then a next page somewhere else.
    Astray(Vec<&'static str>),
}

#[derive(Clone)]
struct Directory {
    issuer: String,
    people: Arc<Mutex<HashMap<String, Says>>>,
    /// Object IDs asked about, in order.
    asked: Arc<Mutex<Vec<String>>>,
    /// The app may not read accounts (`User.Read.All` missing).
    accounts_denied: Arc<Mutex<bool>>,
    secret_expired: Arc<Mutex<bool>>,
}

fn refusal(status: u16, code: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap();
    (status, Json(json!({"error": {"code": code}}))).into_response()
}

fn let_in(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some("Bearer graph-at")
}

/// `transitiveMemberOf`, one group per page.
async fn member_of(
    State(d): State<Directory>,
    Path(oid): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if !let_in(&headers) {
        return refusal(401, "InvalidAuthenticationToken");
    }
    let page: usize = q.get("page").and_then(|p| p.parse().ok()).unwrap_or(0);
    if page == 0 {
        d.asked.lock().unwrap().push(oid.clone());
    }
    let says = d.people.lock().unwrap().get(&oid).cloned();
    let url = format!("{}/graph/v1.0/users/{oid}/transitiveMemberOf", d.issuer);
    let (groups, astray) = match says {
        None | Some(Says::Gone) => return refusal(404, "Request_ResourceNotFound"),
        Some(Says::Status(s)) => return refusal(s, "whatever"),
        Some(Says::Nonsense) => return Json(json!({"hello": 1})).into_response(),
        Some(Says::BusyOnce(g)) => {
            d.people.lock().unwrap().insert(oid, Says::Groups(g));
            let mut r = refusal(429, "TooManyRequests");
            r.headers_mut()
                .insert(header::RETRY_AFTER, "1".parse().unwrap());
            return r;
        }
        Some(Says::Astray(g)) => (g, true),
        Some(Says::Groups(g) | Says::Disabled(g)) => (g, false),
    };
    let mut value = vec![json!({"@odata.type": "#microsoft.graph.directoryRole", "id": "role-x"})];
    if let Some(g) = groups.get(page) {
        value.push(json!({"@odata.type": "#microsoft.graph.group", "id": g}));
    }
    let mut v = json!({"value": value});
    if astray {
        v["@odata.nextLink"] = json!("https://elsewhere.example/next");
    } else if page + 1 < groups.len() {
        v["@odata.nextLink"] = json!(format!("{url}?$select=id&page={}", page + 1));
    }
    Json(v).into_response()
}

async fn account(
    State(d): State<Directory>,
    Path(oid): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !let_in(&headers) {
        return refusal(401, "InvalidAuthenticationToken");
    }
    if *d.accounts_denied.lock().unwrap() {
        return refusal(403, "Authorization_RequestDenied");
    }
    let off = matches!(d.people.lock().unwrap().get(&oid), Some(Says::Disabled(_)));
    Json(json!({"id": oid, "accountEnabled": !off})).into_response()
}

async fn token(State(d): State<Directory>) -> Response {
    if *d.secret_expired.lock().unwrap() {
        return refusal(401, "invalid_client");
    }
    Json(json!({"access_token": "graph-at", "token_type": "Bearer"})).into_response()
}

async fn start_directory() -> Directory {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let d = Directory {
        issuer: issuer.clone(),
        people: Arc::default(),
        asked: Arc::default(),
        accounts_denied: Arc::default(),
        secret_expired: Arc::default(),
    };
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let i = issuer.clone();
                async move {
                    Json(
                        json!({"issuer": i, "authorization_endpoint": format!("{i}/authorize"),
                        "token_endpoint": format!("{i}/token"), "jwks_uri": format!("{i}/jwks")}),
                    )
                }
            }),
        )
        .route("/token", post(token))
        .route("/graph/v1.0/users/{oid}/transitiveMemberOf", get(member_of))
        .route("/graph/v1.0/users/{oid}", get(account))
        .with_state(d.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    d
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

struct Lab {
    admin: Router,
    device: Router,
    st: mdm_api::AppState,
    pool: PgPool,
    graph: Directory,
}

impl Lab {
    async fn admin(&self, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.admin, method, uri, Some(ADMIN), body).await
    }

    /// Single sign-on with the mock directory, and the daily check on.
    async fn turn_on(&self) {
        let issuer = &self.graph.issuer;
        let cfg = json!({"issuer": issuer, "client_id": "mydm-console", "client_secret": "s3cret",
            "redirect_uri": "https://mdm.lan/api/v1/auth/oidc/callback", "role_mappings": [],
            "subject_mode": "entra_oid", "graph_tenant_id": TENANT,
            "graph_base_url": format!("{issuer}/graph")});
        let (s, v) = self.admin(Method::PUT, "/api/v1/oidc", Some(cfg)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (s, v) = set(self, "identity.groups_check_daily", json!(true)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }

    /// A person who signed in through the directory two days ago; returns their ID.
    async fn person(&self, n: u32, groups: &[&str], says: Says) -> String {
        let name = format!("person{n}");
        let id = make(
            self,
            "end-users",
            json!({"username": name, "display_name": name}),
        )
        .await;
        let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
        sqlx::query(
            "UPDATE end_users SET idp_subject = $2, idp_groups = $3,
                    groups_synced_at = now() - interval '2 days' WHERE username = $1",
        )
        .bind(&name)
        .bind(format!("oid:{TENANT}:{}", oid(n)))
        .bind(groups)
        .execute(&self.pool)
        .await
        .unwrap();
        self.says(n, says);
        id
    }

    fn says(&self, n: u32, says: Says) {
        self.graph.people.lock().unwrap().insert(oid(n), says);
    }

    /// A round as if the last one was a day ago; returns what the console then shows.
    async fn round(&self) -> Value {
        sqlx::query(
            "UPDATE directory_group_checks SET next_at = now() - interval '1 second',
                    round_started_at = NULL",
        )
        .execute(&self.pool)
        .await
        .unwrap();
        self.go_on().await
    }

    /// Whatever is due now.
    async fn go_on(&self) -> Value {
        self.graph.asked.lock().unwrap().clear();
        assert!(mdm_api::directory_groups::run_if_due(&self.st)
            .await
            .unwrap());
        let (s, v) = self.admin(Method::GET, CHECK, None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }

    /// The groups MyDM holds for the person, sorted, and their state at the directory.
    async fn holds(&self, id: &str) -> (Vec<String>, Value) {
        let (s, v) = self
            .admin(Method::GET, &format!("/api/v1/end-users/{id}"), None)
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let mut g: Vec<String> = serde_json::from_value(v["idp_groups"].clone()).unwrap();
        g.sort();
        (g, v["directory_state"].clone())
    }

    async fn audits(&self, action: &str) -> Vec<(String, Value)> {
        sqlx::query_as("SELECT actor, detail FROM audit_log WHERE action = $1 ORDER BY id")
            .bind(action)
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }
}

fn oid(n: u32) -> String {
    format!("bbbbbbbb-0000-4000-8000-{n:012}")
}

/// Signing keys in place (trust root, manifest, active policy and command keys).
async fn setup(pool: &PgPool) -> Lab {
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone());
    let l = Lab {
        admin: mdm_api::router(st.clone()),
        device: mdm_device::router(
            mdm_device::AppState::new(mdm_db::roles::as_device(pool)).with_kek(kek),
        ),
        st,
        pool: pool.clone(),
        graph: start_directory().await,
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

async fn make(l: &Lab, path: &str, body: Value) -> String {
    let (s, v) = l
        .admin(Method::POST, &format!("/api/v1/{path}"), Some(body))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["id"].as_str().unwrap().into()
}

async fn put(l: &Lab, path: &str, body: Value) -> (StatusCode, Value) {
    l.admin(Method::PUT, &format!("/api/v1/{path}"), Some(body))
        .await
}

async fn set(l: &Lab, key: &str, value: Value) -> (StatusCode, Value) {
    let body = json!({"values": {key: value}, "versions": {key: 0}});
    l.admin(Method::PATCH, "/api/v1/settings", Some(body)).await
}

fn one(policy: &str, version: i64, priority: i64) -> Value {
    json!({"assignments": [{"policy_id": policy, "version": version, "priority": priority}]})
}

fn password(n: u32) -> Value {
    json!([{"type": "desktop.password@1", "value": {"min_length": n}}])
}

/// How many group manifests a full sync gives the device.
async fn synced(l: &Lab, cred: &str) -> usize {
    let (s, v) = call(&l.device, Method::GET, "/device/v1/sync", Some(cred), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["group_manifests"].as_array().map_or(0, Vec::len)
}

/// A PC of `user` in a device group without policies; returns its credential.
async fn pc_of(l: &Lab, user: &str) -> String {
    let gid = make(l, "device-groups", json!({"name": "Office"})).await;
    let (s, tok) = l
        .admin(
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(json!({"platform": "windows", "device_group_id": gid})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let body = json!({"token": tok["token"], "platform": "windows", "hostname": "pc-1",
        "agent_version": "26.12.24"});
    let (s, e) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(body),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let uri = format!("/api/v1/devices/{}", e["device_id"].as_str().unwrap());
    let own = json!({"primary_user_id": user});
    let (s, v) = l.admin(Method::PATCH, &uri, Some(own)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    e["device_credential"].as_str().unwrap().into()
}

/// A user group with a policy, fed by `value` of the directory.
async fn user_group(l: &Lab, name: &str, value: &str) {
    let g = make(l, "user-groups", json!({"name": name})).await;
    let p = make(l, "policies", json!({"name": format!("For {name}")})).await;
    publish(l, &p, password(14)).await;
    let (s, v) = put(l, &format!("user-groups/{g}/policies"), one(&p, 1, 200)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let map = format!("user-groups/{g}/mappings");
    let (s, v) = put(l, &map, json!({"values": [value]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn leaving_a_group_counts_before_the_next_sign_in(pool: PgPool) {
    let l = setup(&pool).await;
    let ana = l
        .person(1, &[FINANCE, "App.Role"], Says::Groups(vec![FINANCE]))
        .await;
    user_group(&l, "Finance", FINANCE).await;
    user_group(&l, "Sales", SALES).await;
    user_group(&l, "Role", "App.Role").await;
    let pc = pc_of(&l, &ana).await;
    assert_eq!(synced(&l, &pc).await, 2);

    // Off by default: nobody is asked, and Check now says why.
    let run = || mdm_api::directory_groups::run_if_due(&l.st);
    assert!(!run().await.unwrap());
    let (_, v) = l.admin(Method::GET, CHECK, None).await;
    assert_eq!(v["enabled"], false, "{v}");
    assert_eq!(v["unavailable"], "not_entra", "{v}");
    let (s, v) = l.admin(Method::POST, CHECK, None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    l.turn_on().await;

    // Nothing changed at the directory: nothing changes here, and the next round is a day off.
    let v = l.go_on().await;
    assert_eq!(v["unavailable"], Value::Null, "{v}");
    assert_eq!(v["check"]["problem"], Value::Null, "{v}");
    assert_eq!(v["check"]["people"], 1, "{v}");
    assert_eq!(v["check"]["changed"], 0, "{v}");
    assert_eq!(v["check"]["devices"], 0, "{v}");
    assert!(!run().await.unwrap(), "once a day");
    assert_eq!(l.holds(&ana).await.1, "active");

    // Ana moved to Sales (listed on the second page): the PC gets the other policy. The app role
    // isn't Graph's to know and stays.
    l.says(
        1,
        Says::Groups(vec![SALES, "aaaaaaaa-0000-4000-8000-000000000003"]),
    );
    let v = l.round().await;
    assert_eq!(v["check"]["changed"], 1, "{v}");
    assert_eq!(v["check"]["devices"], 1, "{v}");
    let (groups, _) = l.holds(&ana).await;
    assert_eq!(
        groups,
        ["App.Role", SALES, "aaaaaaaa-0000-4000-8000-000000000003"]
    );
    assert_eq!(synced(&l, &pc).await, 2);
    l.says(1, Says::BusyOnce(vec![]));
    let v = l.round().await;
    assert_eq!(v["check"]["changed"], 1, "after a 429: {v}");
    assert_eq!(l.holds(&ana).await.0, ["App.Role"]);
    assert_eq!(synced(&l, &pc).await, 1, "only the app role's group");

    // One entry for each round, naming who changed.
    let log = l.audits("identity.groups_check").await;
    assert_eq!(log.len(), 3, "{log:?}");
    assert_eq!(log[1].0, "system:directory");
    assert_eq!(log[1].1["changed_people"], json!([ana]), "{log:?}");

    // The daily check keeps the groups it confirmed fresh, not the app role.
    l.says(1, Says::Groups(vec![SALES]));
    l.round().await;
    assert_eq!(synced(&l, &pc).await, 2);
    let (s, v) = set(&l, "identity.groups_max_age_days", json!(1)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(synced(&l, &pc).await, 1, "Sales, checked today");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn no_clear_answer_takes_nothing_away(pool: PgPool) {
    let l = setup(&pool).await;
    l.turn_on().await;
    let ana = l.person(1, &[FINANCE], Says::Status(500)).await;
    // One clear answer between the failures, so the directory counts as reachable.
    l.person(2, &[], Says::Groups(vec![])).await;
    let held = vec![FINANCE.to_string()];
    for says in [
        Says::Status(500),
        Says::Status(404), // not Graph's own "not found"
        Says::Nonsense,
        Says::Astray(vec![SALES]),
    ] {
        l.says(1, says);
        let v = l.round().await;
        assert_eq!(v["check"]["failed"], 1, "{v}");
        assert_eq!(v["check"]["people"], 1, "{v}");
        assert_eq!(l.holds(&ana).await, (held.clone(), Value::Null));
    }

    // Permission missing: the round stops and says what to grant.
    l.says(1, Says::Status(403));
    l.says(2, Says::Status(403));
    let v = l.round().await;
    assert_eq!(v["check"]["problem"], "permission", "{v}");
    let text = v["message"].as_str().unwrap();
    assert!(text.contains("GroupMember.Read.All"), "{text}");
    assert_eq!(l.holds(&ana).await.0, held);
    // It goes on an hour later, and says the same thing only once in the audit log.
    let entries = l.audits("identity.groups_check").await.len();
    assert!(!mdm_api::directory_groups::run_if_due(&l.st).await.unwrap());
    let again = "UPDATE directory_group_checks SET next_at = now() - interval '1 second'";
    sqlx::query(again).execute(&pool).await.unwrap();
    l.go_on().await;
    assert_eq!(l.audits("identity.groups_check").await.len(), entries);

    // The secret expired.
    *l.graph.secret_expired.lock().unwrap() = true;
    let v = l.round().await;
    assert_eq!(v["check"]["problem"], "token", "{v}");
    assert!(l.graph.asked.lock().unwrap().is_empty());
    *l.graph.secret_expired.lock().unwrap() = false;

    // A round that stopped goes on with the people it didn't get to.
    l.says(1, Says::Status(403));
    l.says(2, Says::Groups(vec![SALES]));
    let first = l.round().await;
    assert_eq!(first["check"]["problem"], "permission", "{first}");
    let before = first["check"]["people"].as_i64().unwrap();
    l.says(1, Says::Disabled(vec![FINANCE]));
    sqlx::query(again).execute(&pool).await.unwrap();
    let v = l.go_on().await;
    assert_eq!(v["check"]["problem"], Value::Null, "{v}");
    assert_eq!(v["check"]["people"], 2, "{v}");
    let asked = l.graph.asked.lock().unwrap().len() as i64;
    assert_eq!(asked, 2 - before, "nobody twice");
    // Disabled at the directory is shown, the groups are what the directory says.
    assert_eq!(l.holds(&ana).await, (held.clone(), json!("disabled")));

    // Without User.Read.All the groups are still checked.
    *l.graph.accounts_denied.lock().unwrap() = true;
    let v = l.round().await;
    assert_eq!(v["check"]["accounts_readable"], false, "{v}");
    assert_eq!(v["check"]["problem"], Value::Null, "{v}");
    assert_eq!(l.holds(&ana).await, (held, Value::Null));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn people_the_directory_does_not_know(pool: PgPool) {
    let l = setup(&pool).await;
    l.turn_on().await;
    let mut ids = vec![];
    for n in 1..=8 {
        ids.push(l.person(n, &[FINANCE], Says::Gone).await);
    }
    // Nobody at all, or most of them: more likely the wrong tenant than people leaving.
    for (known, missing) in [(0, 8), (2, 6)] {
        for n in 1..=known {
            l.says(n, Says::Groups(vec![FINANCE]));
        }
        let v = l.round().await;
        assert_eq!(v["check"]["problem"], "many_missing", "{v}");
        assert_eq!(v["check"]["missing"], missing, "{v}");
        for id in &ids {
            assert_eq!(l.holds(id).await.0, [FINANCE]);
        }
    }
    assert_eq!(l.holds(&ids[7]).await.1, "missing");

    // One person left the organization: no groups any more.
    for n in 1..=7 {
        l.says(n, Says::Groups(vec![FINANCE]));
    }
    let v = l.round().await;
    assert_eq!(v["check"]["problem"], Value::Null, "{v}");
    assert_eq!(v["check"]["missing"], 1, "{v}");
    assert_eq!(l.holds(&ids[7]).await, (vec![], json!("missing")));
    assert_eq!(l.holds(&ids[6]).await.0, [FINANCE]);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn check_now_and_who_may(pool: PgPool) {
    let l = setup(&pool).await;
    l.turn_on().await;
    let ana = l.person(1, &[FINANCE], Says::Groups(vec![SALES])).await;

    // Two servers: only one gets the round.
    let (a, b) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
    let mut conn = pool.acquire().await.unwrap();
    use mdm_db::directory_check::claim;
    let got = claim(&mut conn, DEFAULT_TENANT_ID, a, "test", false).await;
    assert!(got.unwrap().is_some());
    let got = claim(&mut conn, DEFAULT_TENANT_ID, b, "test", true).await;
    assert!(got.unwrap().is_none());
    drop(conn);
    let (s, v) = l.admin(Method::POST, CHECK, None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(!mdm_api::directory_groups::run_if_due(&l.st).await.unwrap());
    // The server that had it is gone.
    sqlx::query("UPDATE directory_group_checks SET lease_until = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();

    // Read-only and scoped admins can't start one.
    let gid = make(&l, "device-groups", json!({"name": "Office"})).await;
    for (body, may_look) in [
        (json!({"name": "ro", "role": "read_only"}), true),
        (
            json!({"name": "scoped", "role": "admin", "device_group_ids": [gid]}),
            false,
        ),
    ] {
        let (s, v) = l
            .admin(Method::POST, "/api/v1/api-tokens", Some(body))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let token = v["token"].as_str();
        let (s, _) = call(&l.admin, Method::GET, CHECK, token, None).await;
        assert_eq!(s == StatusCode::OK, may_look, "{s}");
        let (s, _) = call(&l.admin, Method::POST, CHECK, token, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    let (s, v) = l.admin(Method::POST, CHECK, None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["check"]["running"], true, "{v}");
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (_, v) = l.admin(Method::GET, CHECK, None).await;
        if v["check"]["running"] == false {
            break;
        }
    }
    assert_eq!(l.holds(&ana).await.0, [SALES]);
    let started = l.audits("identity.groups_check_start").await;
    assert_eq!(started.len(), 1);
    let log = l.audits("identity.groups_check").await;
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].1["started_by"], json!(started[0].0), "{log:?}");
}
