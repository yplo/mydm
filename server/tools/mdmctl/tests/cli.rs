// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydmctl` end to end: the real binary against the real admin and device APIs (served on
//! loopback ports) and a test database. Needs PostgreSQL (`DATABASE_URL`), like the other flows.

use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", self.stdout, self.stderr))
    }
    fn ok(self) -> Run {
        assert_eq!(
            self.code, 0,
            "stdout: {}\nstderr: {}",
            self.stdout, self.stderr
        );
        self
    }
}

struct Lab {
    server: String,
    config: PathBuf,
}

impl Lab {
    /// Run mydmctl with `token` in MYDMCTL_TOKEN (None = use the saved profile) and `stdin`.
    async fn run(&self, token: Option<&str>, args: &[&str], stdin: Option<&str>) -> Run {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mydmctl"));
        cmd.args(args)
            .env("MYDMCTL_CONFIG", &self.config)
            .env_remove("MYDMCTL_PROFILE")
            .env_remove("MYDMCTL_CA_CERT")
            // The names before 2 Dec 2026 still count when the new ones aren't set.
            .env_remove("MDMCTL_PROFILE")
            .env_remove("MDMCTL_CA_CERT")
            .env_remove("MDMCTL_TOKEN")
            .env_remove("MDMCTL_SERVER")
            .env_remove("MDMCTL_CONFIG")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        match token {
            Some(t) => {
                cmd.env("MYDMCTL_TOKEN", t)
                    .env("MYDMCTL_SERVER", &self.server);
            }
            None => {
                cmd.env_remove("MYDMCTL_TOKEN").env_remove("MYDMCTL_SERVER");
            }
        }
        let input = stdin.map(str::to_string);
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let mut child = cmd.spawn().expect("start mydmctl");
            if let Some(i) = input {
                child.stdin.take().unwrap().write_all(i.as_bytes()).unwrap();
            }
            drop(child.stdin.take());
            let o = child.wait_with_output().unwrap();
            Run {
                code: o.status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            }
        })
        .await
        .unwrap()
    }

    async fn admin(&self, args: &[&str]) -> Run {
        self.run(Some(ADMIN), args, None).await.ok()
    }
}

/// The key ceremony of the device flows, driven through `mydmctl api`: register a trust root, make
/// a command key, sign the drafted manifest offline, publish it and activate the key.
async fn setup_command_key(lab: &Lab) {
    use mdm_core::{
        envelope::{b64, Envelope, KeyManifest},
        keys::PayloadType,
    };
    let root = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let pk = b64(root.verifying_key().as_bytes());
    let r = lab
        .admin(&[
            "-o",
            "json",
            "api",
            "POST",
            "key-manifests/trust-roots",
            "-d",
            &json!({"public_key": pk}).to_string(),
        ])
        .await
        .json();
    let root_kid = r["kid"].as_str().unwrap().to_string();
    let k = lab
        .admin(&[
            "-o",
            "json",
            "api",
            "POST",
            "keys",
            "-d",
            r#"{"role":"command"}"#,
        ])
        .await
        .json();
    let kid = k["kid"].as_str().unwrap().to_string();
    let draft = lab
        .admin(&["-o", "json", "api", "GET", "key-manifests/draft"])
        .await
        .json();
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    // A file body through `-d @file`.
    let f = std::env::temp_dir().join(format!("mdmctl-manifest-{}.json", uuid::Uuid::new_v4()));
    std::fs::write(&f, json!({"envelope": env}).to_string()).unwrap();
    let at = format!("@{}", f.display());
    lab.admin(&["api", "POST", "key-manifests", "-d", &at])
        .await;
    std::fs::remove_file(&f).ok();
    lab.admin(&["api", "POST", &format!("keys/{kid}/activate")])
        .await;
}

async fn serve(app: axum::Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}")
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn manages_a_server_end_to_end(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = serve(mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    ))
    .await;
    let device = serve(mdm_device::router(
        mdm_device::AppState::new(pool.clone()).with_kek(kek),
    ))
    .await;
    let config = std::env::temp_dir().join(format!("mdmctl-test-{}.json", uuid::Uuid::new_v4()));
    let lab = Lab {
        server: api.clone(),
        config: config.clone(),
    };

    // Who am I.
    let me = lab.admin(&["-o", "json", "whoami"]).await.json();
    assert_eq!(me["role"], "owner");

    // Groups by name.
    let g = lab
        .admin(&["-o", "json", "groups", "create", "Laptops"])
        .await
        .json();
    let gid = g["id"].as_str().unwrap().to_string();
    let t = lab.admin(&["groups", "list"]).await;
    assert!(t.stdout.starts_with("ID"), "{}", t.stdout);
    assert!(t.stdout.contains("Laptops"));

    // An enrollment token for that group, used by a device.
    let tok = lab
        .admin(&[
            "-o",
            "json",
            "enroll",
            "create-token",
            "--platform",
            "linux",
            "--group",
            "laptops",
            "--max-uses",
            "2",
        ])
        .await
        .json();
    assert_eq!(tok["enrollment_token"]["device_group_id"], json!(gid));
    let secret = tok["token"].as_str().unwrap();
    let human = lab
        .admin(&["enroll", "create-token", "--platform", "linux"])
        .await;
    assert!(human.stdout.contains("shown once") && human.stdout.contains("mdmenr"));
    let enrolled: Value = reqwest::Client::new()
        .post(format!("{device}/device/v1/enroll"))
        .json(&json!({"token": secret, "platform": "linux", "serial": "SER-CLI-1", "hostname": "pc-cli-1"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev = enrolled["device_id"]
        .as_str()
        .expect("enrolled")
        .to_string();

    // Devices: filters, table and columns.
    let list = lab
        .admin(&[
            "-o", "json", "devices", "list", "--group", "Laptops", "--all",
        ])
        .await
        .json();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let cols = lab
        .admin(&[
            "devices",
            "list",
            "-q",
            "pc-cli",
            "--columns",
            "id,hostname",
            "--no-headers",
        ])
        .await;
    assert_eq!(cols.stdout.trim(), format!("{dev}  pc-cli-1"));
    let got = lab.admin(&["devices", "get", &dev]).await;
    assert!(got.stdout.contains("SER-CLI-1"));

    // Device users: create, CSV import, assign by username, filter by user.
    lab.admin(&[
        "users",
        "create",
        "--username",
        "alice",
        "--display-name",
        "Alice A",
    ])
    .await;
    let csv = std::env::temp_dir().join(format!("mdmctl-users-{}.csv", uuid::Uuid::new_v4()));
    std::fs::write(
        &csv,
        "Username,Display name,E-mail\nbob,Bob B,bob@example.org\nalice,,\n",
    )
    .unwrap();
    let imp = lab
        .admin(&["-o", "json", "users", "import", csv.to_str().unwrap()])
        .await
        .json();
    std::fs::remove_file(&csv).ok();
    assert_eq!(imp["created"], 1, "{imp}");
    lab.admin(&[
        "devices",
        "set",
        &dev,
        "--user",
        "alice",
        "--asset-tag",
        "A-1",
    ])
    .await;
    let mine = lab
        .admin(&["-o", "json", "devices", "list", "--user", "alice"])
        .await
        .json();
    assert_eq!(mine["items"][0]["asset_tag"], "A-1");
    assert_eq!(mine["items"][0]["primary_user_name"], "Alice A");

    // Policies and templates.
    lab.admin(&[
        "policies",
        "create",
        "Base",
        "--description",
        "from mydmctl",
    ])
    .await;
    let pols = lab.admin(&["-o", "json", "policies", "list"]).await.json();
    assert!(pols.as_array().unwrap().iter().any(|p| p["name"] == "Base"));
    let tpl = lab
        .admin(&["-o", "json", "policies", "templates"])
        .await
        .json();
    assert!(!tpl["items"].as_array().unwrap().is_empty());
    let types = lab
        .admin(&["-o", "json", "policies", "setting-types"])
        .await
        .json();
    assert!(!types.is_null());

    // Signing keys for commands, set up through `mydmctl api` (the offline root signs the manifest).
    setup_command_key(&lab).await;

    // A command to the device.
    let cmd = lab
        .admin(&["-o", "json", "devices", "lock", &dev])
        .await
        .json();
    assert_eq!(cmd["type"], "lock", "{cmd}");
    // Wipe without --yes and no terminal is refused before anything is sent.
    let wipe = lab.run(Some(ADMIN), &["devices", "wipe", &dev], None).await;
    assert_eq!(wipe.code, 1);
    assert!(wipe.stderr.contains("--yes"), "{}", wipe.stderr);
    let cmds = lab
        .admin(&["-o", "json", "devices", "commands", &dev])
        .await
        .json();
    let types: Vec<&str> = cmds
        .as_array()
        .or(cmds["items"].as_array())
        .unwrap()
        .iter()
        .filter_map(|c| c["type"].as_str())
        .collect();
    assert_eq!(types, vec!["lock"]);

    // A read-only API token: reads work, writes are refused with exit code 3.
    let ro = lab
        .admin(&[
            "-o",
            "json",
            "tokens",
            "create",
            "viewer",
            "--role",
            "read_only",
        ])
        .await
        .json();
    let ro = ro["token"].as_str().unwrap().to_string();
    lab.run(Some(&ro), &["devices", "list"], None).await.ok();
    let denied = lab
        .run(Some(&ro), &["groups", "create", "Nope"], None)
        .await;
    assert_eq!(denied.code, 3, "{}", denied.stderr);

    // Not found is exit code 4.
    let missing = lab
        .run(
            Some(ADMIN),
            &["devices", "get", "00000000-0000-0000-0000-000000000000"],
            None,
        )
        .await;
    assert_eq!(missing.code, 4, "{}", missing.stderr);

    // The raw API call.
    let raw = lab
        .admin(&["-o", "json", "api", "GET", "device-groups"])
        .await
        .json();
    assert_eq!(raw[0]["name"], "Laptops");
    let raw_post = lab
        .admin(&[
            "-o",
            "json",
            "api",
            "post",
            "device-groups",
            "-d",
            r#"{"name":"Desktops"}"#,
        ])
        .await
        .json();
    assert_eq!(raw_post["name"], "Desktops");

    // Settings: change and reset.
    let set = lab
        .admin(&["-o", "json", "settings", "set", "auth.idle_minutes=45"])
        .await
        .json();
    assert_eq!(set[0]["value"], 45, "{set}");
    let got = lab
        .admin(&["-o", "json", "settings", "get", "auth.idle_minutes"])
        .await
        .json();
    assert_eq!(got["value"], 45);
    let reset = lab
        .admin(&["-o", "json", "settings", "reset", "auth.idle_minutes"])
        .await
        .json();
    assert_eq!(reset[0]["source"], "default", "{reset}");

    // Saving an API token in a profile, then using it without the environment.
    let saved = lab
        .run(
            None,
            &[
                "--server",
                &api,
                "--profile",
                "lab",
                "login",
                "--token-stdin",
            ],
            Some(&format!("{ro}\n")),
        )
        .await
        .ok();
    assert!(saved.stderr.contains("Signed in"), "{}", saved.stderr);
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("\"lab\""));
    let via_profile = lab
        .run(None, &["--profile", "lab", "-o", "json", "whoami"], None)
        .await
        .ok();
    assert_eq!(via_profile.json()["role"], "read_only");
    let profiles = lab.run(None, &["profiles", "list"], None).await.ok();
    assert!(profiles.stdout.contains("lab") && profiles.stdout.contains(&api));
    lab.run(None, &["--profile", "lab", "logout"], None)
        .await
        .ok();
    let after = lab.run(None, &["--profile", "lab", "whoami"], None).await;
    assert_eq!(after.code, 1);
    assert!(after.stderr.contains("not signed in"), "{}", after.stderr);

    // A local console account with a password: first sign-in must set up a second step.
    lab.run(
        Some(ADMIN),
        &[
            "admins",
            "create",
            "carol",
            "--role",
            "admin",
            "--password-stdin",
        ],
        Some("correct horse battery staple 1\n"),
    )
    .await
    .ok();
    let pw = lab
        .run(
            None,
            &["--server", &api, "login", "-u", "carol", "--password-stdin"],
            Some("correct horse battery staple 1\n"),
        )
        .await;
    assert_eq!(pw.code, 1);
    assert!(pw.stderr.contains("second step"), "{}", pw.stderr);
    // A wrong password is refused (exit code 3).
    let bad = lab
        .run(
            None,
            &["--server", &api, "login", "-u", "carol", "--password-stdin"],
            Some("wrong\n"),
        )
        .await;
    assert_eq!(bad.code, 3, "{}", bad.stderr);

    // Everything above is in the audit log, under the callers' names.
    let audit = lab
        .admin(&["-o", "json", "audit", "--limit", "200"])
        .await
        .json();
    assert_eq!(audit["chain_ok"], true);
    let actions: Vec<&str> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    for a in [
        "device_group.create",
        "policy.create",
        "end_user.import",
        "device.assign_user",
        "setting.changed",
        "setting.reset",
    ] {
        assert!(
            actions.iter().any(|x| x == &a),
            "{a} missing from {actions:?}"
        );
    }
    std::fs::remove_file(&config).ok();
}

/// Web apps (docs/contracts/v1.md §28): created, found by name, edited, given an SVG icon and
/// deleted through `mdmctl web-apps`.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn manages_web_apps(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("mdmctl-webapps-{}", uuid::Uuid::new_v4()));
    let api = serve(mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_content(mdm_content::ContentStore::new(&dir)),
    ))
    .await;
    let config = std::env::temp_dir().join(format!("mdmctl-test-{}.json", uuid::Uuid::new_v4()));
    let lab = Lab {
        server: api,
        config: config.clone(),
    };
    let w = lab
        .admin(&[
            "-o",
            "json",
            "web-apps",
            "create",
            "Intranet",
            "--url",
            "https://intra.example.com/home",
            "--theme-color",
            "#112233",
        ])
        .await
        .json();
    assert_eq!(w["scope"], "https://intra.example.com/");
    let t = lab.admin(&["web-apps", "list"]).await;
    assert!(t.stdout.contains("Intranet"), "{}", t.stdout);
    // By name; only the fields given change.
    let w = lab
        .admin(&[
            "-o",
            "json",
            "web-apps",
            "update",
            "Intranet",
            "--category",
            "Office",
        ])
        .await
        .json();
    assert_eq!(w["category"], "Office");
    assert_eq!(w["theme_color"], "#112233");
    let svg = dir.join("icon.svg");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        &svg,
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16" fill="#0a7"/></svg>"##,
    )
    .unwrap();
    let svg_arg = svg.display().to_string();
    let w = lab
        .admin(&["-o", "json", "web-apps", "icon", "Intranet", "-f", &svg_arg])
        .await
        .json();
    assert!(w["icon_source_sha256"].is_string(), "{w}");
    let m = lab.admin(&["web-apps", "manifest", "Intranet"]).await;
    assert!(m.stdout.contains("\"short_name\""), "{}", m.stdout);
    // A plain http address is refused (exit code non-zero).
    let r = lab
        .run(
            Some(ADMIN),
            &["web-apps", "create", "Wiki", "--url", "http://wiki/"],
            None,
        )
        .await;
    assert_ne!(r.code, 0);
    lab.admin(&["web-apps", "delete", "Intranet", "--yes"])
        .await;
    let t = lab.admin(&["web-apps", "list"]).await;
    assert!(!t.stdout.contains("Intranet"), "{}", t.stdout);
    let r = lab
        .run(Some(ADMIN), &["web-apps", "get", "Intranet"], None)
        .await;
    assert_ne!(r.code, 0);
    std::fs::remove_file(&config).ok();
    std::fs::remove_dir_all(&dir).ok();
}

/// Saved sign-ins of `mdmctl` (the name until 2 Dec 2026) carry over: the old file is read and
/// copied to `mydmctl.json`, and the old `MDMCTL_*` variables still work.
#[test]
fn old_config_file_and_variables_carry_over() {
    let home = std::env::temp_dir().join(format!("mydmctl-home-{}", uuid::Uuid::new_v4()));
    let dir = if cfg!(windows) {
        home.join("MyDM")
    } else {
        home.join("mydm")
    };
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("mdmctl.json"),
        r#"{"current":"lab","profiles":{"lab":{"server":"http://127.0.0.1:9","username":"ops"}}}"#,
    )
    .unwrap();
    let run = |envs: &[(&str, &str)]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mydmctl"));
        cmd.args(["-o", "json", "profiles", "list"])
            .env("APPDATA", &home)
            .env("XDG_CONFIG_HOME", &home);
        for v in [
            "MYDMCTL_CONFIG",
            "MDMCTL_CONFIG",
            "MYDMCTL_PROFILE",
            "MDMCTL_PROFILE",
        ] {
            cmd.env_remove(v);
        }
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let o = cmd.output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice::<Value>(&o.stdout).unwrap()
    };
    let v = run(&[]);
    assert_eq!(v[0]["name"], "lab");
    assert_eq!(v[0]["server"], "http://127.0.0.1:9");
    assert!(dir.join("mydmctl.json").exists(), "copied to the new name");
    assert!(dir.join("mdmctl.json").exists(), "the old file stays");
    // MDMCTL_CONFIG (old name) still picks the file.
    let other = home.join("other.json");
    std::fs::write(
        &other,
        r#"{"profiles":{"x":{"server":"http://127.0.0.1:8"}}}"#,
    )
    .unwrap();
    let v = run(&[("MDMCTL_CONFIG", other.to_str().unwrap())]);
    assert_eq!(v[0]["name"], "x");
    let _ = std::fs::remove_dir_all(&home);
}
