// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Remote commands and scripts (docs/design/remote-commands-and-scripts.md): the library with
//! checked versions, a signed `run_script` per device, results with sealed output, acks of an
//! agent without the runner, permissions per role, two-admin approval of scripts and free
//! commands, group runs, and publishing `mdm.script@1` (server-filled, approved versions only).
//! Needs `DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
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
    let body = match body {
        Some(b) => {
            r = r.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(r.body(body).unwrap()).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[9; 32]);
    let (_, v) = call(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(ADMIN),
        Some(json!({"public_key": b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (_, k) = call(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(ADMIN),
            Some(json!({"role": role})),
        )
        .await;
        kids.push(k["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = call(
        app,
        Method::GET,
        "/api/v1/key-manifests/draft",
        Some(ADMIN),
        None,
    )
    .await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = call(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(ADMIN),
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        call(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            Some(ADMIN),
            None,
        )
        .await;
    }
}

async fn token(app: &Router, role: &str) -> String {
    let (s, v) = call(
        app,
        Method::POST,
        "/api/v1/api-tokens",
        Some(ADMIN),
        Some(json!({"name": role, "role": role})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["token"].as_str().unwrap().to_string()
}

/// Enrolls a device of `platform` in `group`; returns (device id, credential).
async fn enroll(api: &Router, dev: &Router, platform: &str, group: &str) -> (String, String) {
    let (s, t) = call(
        api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"device_group_id": group})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let (s, e) = call(
        dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(
            json!({"token": t["token"], "platform": platform, "hostname": format!("{platform}-1")}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_id"].as_str().unwrap().to_string(),
        e["device_credential"].as_str().unwrap().to_string(),
    )
}

fn report(run: &Value, state: &str, exit: i32, out: &str) -> Value {
    let p = &run["params"];
    json!({
        "run_id": p["run_id"], "script_id": p["script"]["id"], "script_version": p["script"]["version"],
        "sha256": p["script"]["sha256"], "trigger": "manual", "command_id": run["id"],
        "state": state, "queued_at": "2026-12-05T10:00:00Z", "started_at": "2026-12-05T10:00:01Z",
        "finished_at": "2026-12-05T10:00:04Z", "exit_code": exit, "stdout": out, "stderr": "",
        "stdout_bytes": out.len(), "stderr_bytes": 0,
    })
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn scripts_library_runs_and_results(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-scripts-test-{}", uuid::Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let spec = mdm_signer::Kek::generate_spec("kek-1");
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(mdm_signer::Kek::parse(&spec).unwrap())
            .with_content(store.clone()),
    );
    let dev = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(mdm_signer::Kek::parse(&spec).unwrap())
            .with_content(store.clone()),
    );
    signing(&api).await;
    let (_, g) = call(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(ADMIN),
        Some(json!({"name": "Servers"})),
    )
    .await;
    let group = g["id"].as_str().unwrap().to_string();
    let (linux, cred) = enroll(&api, &dev, "linux", &group).await;
    let (android, _) = enroll(&api, &dev, "android", &group).await;

    // Checks: interpreter per platform, Android refused, a secret warned about.
    for (bad, code) in [
        (
            json!({"name": "x", "platform": "linux", "interpreter": "powershell", "body": "ls"}),
            400,
        ),
        (
            json!({"name": "x", "platform": "android", "interpreter": "sh", "body": "ls"}),
            400,
        ),
        (
            json!({"name": "x", "platform": "linux", "interpreter": "sh", "body": "  "}),
            400,
        ),
        (
            json!({"name": "x", "platform": "linux", "interpreter": "sh", "body": "ls", "timeout_secs": 1}),
            400,
        ),
        (
            json!({"name": "x", "platform": "linux", "interpreter": "sh", "body": "PASSWORD=Hunter2Secret curl x"}),
            409,
        ),
    ] {
        let (s, v) = call(
            &api,
            Method::POST,
            "/api/v1/scripts",
            Some(ADMIN),
            Some(bad.clone()),
        )
        .await;
        assert_eq!(s.as_u16(), code, "{bad}: {v}");
    }
    let (s, c) = call(
        &api,
        Method::POST,
        "/api/v1/scripts",
        Some(ADMIN),
        Some(
            json!({"name": "Disk report", "platform": "linux", "interpreter": "sh",
                    "body": "df -h /\n", "timeout_secs": 60}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    let sid = c["script"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        c["version"]["status"], "approved",
        "no two-admin approval by default"
    );
    let sha = c["version"]["sha256"].as_str().unwrap().to_string();
    assert!(store.path(&sha).is_some_and(|p| p.exists()));
    let (_, v1) = call(
        &api,
        Method::GET,
        &format!("/api/v1/scripts/{sid}/versions/1"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(v1["body"], "df -h /\n");

    // The generic commands endpoint refuses run_script.
    let (s, _) = call(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{linux}/commands"),
        Some(ADMIN),
        Some(json!({"type": "run_script", "params": {}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Run on the Linux device: a signed run_script in the outbox.
    let (s, r) = call(
        &api,
        Method::POST,
        &format!("/api/v1/scripts/{sid}/run"),
        Some(ADMIN),
        Some(json!({"device_id": linux, "args": ["-x"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let run_id = r["runs"][0]["run_id"].as_str().unwrap().to_string();
    // A Linux script can't go to the Android device.
    let (s, _) = call(
        &api,
        Method::POST,
        &format!("/api/v1/scripts/{sid}/run"),
        Some(ADMIN),
        Some(json!({"device_id": android})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, sync) = call(&dev, Method::GET, "/device/v1/sync?km=0", Some(&cred), None).await;
    assert_eq!(s, StatusCode::OK);
    let env: Envelope = serde_json::from_value(sync["commands"][0].clone()).unwrap();
    let cmd: mdm_core::policy::Command =
        serde_json::from_slice(&env.payload_bytes().unwrap()).unwrap();
    assert_eq!(cmd.command_type, mdm_core::policy::CommandType::RunScript);
    let params: mdm_core::scripts::RunParams = serde_json::from_value(cmd.params.clone()).unwrap();
    assert!(params.check().is_ok());
    assert_eq!(params.run_id, run_id);
    assert_eq!(params.script.sha256, sha);
    assert_eq!(params.args, vec!["-x".to_string()]);
    // The body is served to the device by hash.
    let (s, _) = call(
        &dev,
        Method::GET,
        &format!("/device/v1/content/{sha}"),
        Some(&cred),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // Results: output sealed at rest, shown with the permission.
    let cmdv = json!({"id": cmd.command_id, "params": cmd.params});
    let (s, a) = call(
        &dev,
        Method::POST,
        "/device/v1/script-runs",
        Some(&cred),
        Some(
            json!({"runs": [report(&cmdv, "failed", 3, "Filesystem  Size\n/dev/sda1 20G\n"),
                              {"run_id": "nope"}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a, json!({"accepted": 1, "ignored": 1}));
    let stored: (bool, String) = sqlx::query_as("SELECT sealed, stdout FROM script_run_output")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        stored.0 && !stored.1.contains("Filesystem"),
        "sealed: {stored:?}"
    );
    // Repeated report or a later one can't move a final state back.
    let (_, a) = call(
        &dev,
        Method::POST,
        "/device/v1/script-runs",
        Some(&cred),
        Some(json!({"runs": [report(&cmdv, "running", 0, "")]})),
    )
    .await;
    assert_eq!(a["accepted"], 1);
    let (s, run) = call(
        &api,
        Method::GET,
        &format!("/api/v1/scripts/runs/{run_id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{run}");
    assert_eq!(run["run"]["state"], "failed");
    assert_eq!(run["run"]["exit_code"], 3);
    assert!(run["stdout"].as_str().unwrap().contains("/dev/sda1"));
    // The ack carries a summary; the state stays the report's.
    call(
        &dev,
        Method::POST,
        "/device/v1/acks",
        Some(&cred),
        Some(json!({"results": [{"command_id": cmd.command_id, "status": "failed", "detail": "exit 3 after 3 s"}]})),
    )
    .await;
    let (_, list) = call(
        &api,
        Method::GET,
        &format!("/api/v1/scripts/runs?device_id={linux}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["state"], "failed");

    // Helpdesk: runs approved library scripts, no free commands, no output.
    let hd = token(&api, "helpdesk").await;
    let (s, r2) = call(
        &api,
        Method::POST,
        &format!("/api/v1/scripts/{sid}/run"),
        Some(&hd),
        Some(json!({"device_id": linux})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{r2}");
    let (s, _) = call(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{linux}/run-command"),
        Some(&hd),
        Some(json!({"interpreter": "sh", "body": "id"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (_, hrun) = call(
        &api,
        Method::GET,
        &format!("/api/v1/scripts/runs/{run_id}"),
        Some(&hd),
        None,
    )
    .await;
    assert!(hrun.get("stdout").is_none(), "{hrun}");
    let (s, _) = call(
        &api,
        Method::POST,
        "/api/v1/scripts",
        Some(&hd),
        Some(json!({"name": "x", "platform": "linux", "interpreter": "sh", "body": "id"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // An agent without the runner (older or Android-like) acks unsupported: the run ends so.
    let (_, sync) = call(&dev, Method::GET, "/device/v1/sync?km=0", Some(&cred), None).await;
    let env: Envelope = serde_json::from_value(sync["commands"][0].clone()).unwrap();
    let c2: mdm_core::policy::Command =
        serde_json::from_slice(&env.payload_bytes().unwrap()).unwrap();
    call(
        &dev,
        Method::POST,
        "/device/v1/acks",
        Some(&cred),
        Some(json!({"results": [{"command_id": c2.command_id, "status": "unsupported", "detail": "unknown command type"}]})),
    )
    .await;
    let rid2 = r2["runs"][0]["run_id"].as_str().unwrap();
    let (_, run2) = call(
        &api,
        Method::GET,
        &format!("/api/v1/scripts/runs/{rid2}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(run2["run"]["state"], "unsupported");

    // Group run: the Linux device gets it, the Android device is skipped.
    let (s, gr) = call(
        &api,
        Method::POST,
        &format!("/api/v1/scripts/{sid}/run"),
        Some(ADMIN),
        Some(json!({"group_id": group})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{gr}");
    assert!(gr["job_id"].is_string(), "{gr}");
    assert_eq!(gr["runs"].as_array().unwrap().len(), 1);
    assert_eq!(gr["skipped"][0]["device_id"], android);
    assert!(gr["skipped"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("Android"));

    // Two-admin approval: a new version waits; its author can't approve it; another admin can.
    let (s, set) = call(
        &api,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {"scripts.two_admin": true}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{set}");
    let ad = token(&api, "admin").await;
    let (s, v2) = call(
        &api,
        Method::POST,
        &format!("/api/v1/scripts/{sid}/versions"),
        Some(&ad),
        Some(json!({"body": "df -h / /var\n"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v2}");
    assert_eq!(v2["status"], "pending_approval");
    let (_, p) = call(
        &api,
        Method::GET,
        "/api/v1/scripts/pending-approvals",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(p["items"].as_array().unwrap().len(), 1);
    let (s, _) = call(
        &api,
        Method::POST,
        &format!("/api/v1/scripts/{sid}/versions/2/approve"),
        Some(&ad),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "the author can't approve");
    let (s, _) = call(
        &api,
        Method::POST,
        &format!("/api/v1/scripts/{sid}/run"),
        Some(ADMIN),
        Some(json!({"device_id": linux, "version": 2})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "pending versions don't run");
    let (s, d) = call(
        &api,
        Method::POST,
        &format!("/api/v1/scripts/{sid}/versions/2/approve"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    let (_, sc) = call(
        &api,
        Method::GET,
        &format!("/api/v1/scripts/{sid}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(sc["script"]["approved_version"], 2);
    assert_eq!(sc["versions"][1]["status"], "retired");

    // A free command under two-admin approval waits, then is signed when approved.
    let (s, fc) = call(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{linux}/run-command"),
        Some(&ad),
        Some(json!({"interpreter": "sh", "body": "uptime"})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{fc}");
    assert_eq!(fc["runs"][0]["state"], "pending_approval");
    let fsid = fc["script_id"].as_str().unwrap();
    let before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM device_commands WHERE type = 'run_script'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (s, d) = call(
        &api,
        Method::POST,
        &format!("/api/v1/scripts/{fsid}/versions/1/approve"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(d["runs_sent"], 1);
    let after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM device_commands WHERE type = 'run_script'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(after, before + 1);

    // Policy: the script object is filled from the library; an unknown version is refused.
    let (_, pol) = call(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(ADMIN),
        Some(json!({"name": "Scripts"})),
    )
    .await;
    let pid = pol["id"].as_str().unwrap();
    let (s, e) = call(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(ADMIN),
        Some(json!({"settings": [{"type": "mdm.script@1", "id": "default",
            "value": {"script": {"id": sid, "version": 9, "sha256": "0".repeat(64), "size": 1, "interpreter": "sh"},
                      "triggers": ["startup"]}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    let (s, e) = call(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(ADMIN),
        Some(json!({"settings": [{"type": "mdm.script@1", "id": "default",
            "value": {"script": {"id": sid, "version": 2, "sha256": "0".repeat(64), "size": 1, "interpreter": "sh"},
                      "triggers": ["startup", "schedule"], "schedule": {"days": ["mon"], "at": ["08:00"]}}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let (_, pv) = call(
        &api,
        Method::GET,
        &format!("/api/v1/policies/{pid}"),
        Some(ADMIN),
        None,
    )
    .await;
    let text = pv.to_string();
    assert!(
        !text.contains(&"0".repeat(64)),
        "the request's hash is replaced: {pv}"
    );

    // A policy run the device reports appears in the history.
    let pr = json!({"run_id": uuid::Uuid::now_v7().to_string(), "script_id": sid, "script_version": 2,
                    "sha256": "1".repeat(64), "trigger": "startup", "state": "succeeded",
                    "queued_at": "2026-12-05T10:00:00Z", "exit_code": 0});
    let (_, a) = call(
        &dev,
        Method::POST,
        "/device/v1/script-runs",
        Some(&cred),
        Some(json!({"runs": [pr]})),
    )
    .await;
    assert_eq!(a["accepted"], 1);
    let (_, list) = call(
        &api,
        Method::GET,
        &format!("/api/v1/scripts/runs?script_id={sid}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert!(list["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["trigger"] == "startup"));
    assert!(list["counts"]["succeeded"].as_i64().unwrap() >= 1);
    // A manual run the server never made is ignored.
    let fake = json!({"run_id": uuid::Uuid::now_v7().to_string(), "script_id": sid, "script_version": 2,
                      "sha256": "1".repeat(64), "trigger": "manual", "state": "succeeded",
                      "queued_at": "2026-12-05T10:00:00Z", "exit_code": 0});
    let (_, a) = call(
        &dev,
        Method::POST,
        "/device/v1/script-runs",
        Some(&cred),
        Some(json!({"runs": [fake]})),
    )
    .await;
    assert_eq!(a["ignored"], 1);

    // Every step is in the audit log.
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_log WHERE action LIKE 'script.%'")
            .fetch_all(&pool)
            .await
            .unwrap();
    for want in [
        "script.created",
        "script.version_created",
        "script.version_approved",
        "script.run_requested",
        "script.run_finished",
        "script.output_viewed",
    ] {
        assert!(actions.iter().any(|a| a == want), "{want} in {actions:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
