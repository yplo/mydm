// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydmctl` end to end: the real binary against the real admin and device APIs (served on
//! loopback ports) and a test database. Needs PostgreSQL (`DATABASE_URL`), like the other flows.

use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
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
async fn setup_command_key(lab: &Lab) -> String {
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
    format!("{root_kid}:{pk}")
}

async fn serve(app: axum::Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}")
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn manages_a_server_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = serve(mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    ))
    .await;
    let device = serve(mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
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
    // The home page's filters: the new device was just seen and has sent no policy report.
    for (args, n) in [
        (["--compliance", "not_reporting"], 1),
        (["--compliance", "compliant"], 0),
        (["--seen", "recent"], 1),
        (["--seen", "never"], 0),
        // The Compliance and Security tools pages' filters: it reports none of them.
        (["--profile-results", "none"], 1),
        (["--services", "reporting"], 0),
        (["--security", "without_antimalware"], 0),
    ] {
        let mut a = vec!["-o", "json", "devices", "list", "--all"];
        a.extend(args);
        let v = lab.admin(&a).await.json();
        assert_eq!(v["items"].as_array().unwrap().len(), n, "{args:?}: {v}");
    }
    let v = lab
        .admin(&[
            "-o",
            "json",
            "devices",
            "list",
            "--all",
            "--security",
            "stale",
            "--stale-days",
            "3",
        ])
        .await
        .json();
    assert_eq!(v["items"].as_array().unwrap().len(), 0, "{v}");
    let v = lab
        .admin(&[
            "-o",
            "json",
            "compliance",
            "results",
            "--platform",
            "windows",
            "--state",
            "unknown",
        ])
        .await
        .json();
    assert_eq!(v["total"], 0, "{v}");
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

    // A name of the admin's own, and back to the one the device reports.
    let reported = mine["items"][0]["reported_hostname"].clone();
    let named = lab
        .admin(&["-o", "json", "devices", "rename", &dev, "Front desk"])
        .await
        .json();
    assert_eq!(named["device"]["hostname"], "Front desk", "{named}");
    assert_eq!(named["device"]["reported_hostname"], reported);
    let back = lab
        .admin(&["-o", "json", "devices", "rename", &dev, "--reset"])
        .await
        .json();
    assert_eq!(back["device"]["hostname"], reported, "{back}");

    // Settings sync: a link code, a limit, an account linked on the device and unlinked, the
    // app definitions.
    let code = lab
        .admin(&["-o", "json", "user-sync", "link-code", "alice"])
        .await
        .json();
    assert!(
        code["code"].as_str().is_some_and(|c| c.len() >= 8),
        "{code}"
    );
    let lim = lab
        .admin(&["-o", "json", "user-sync", "limit", "alice", "--mb", "20"])
        .await
        .json();
    assert_eq!(lim["limit_bytes"], 20 * 1024 * 1024, "{lim}");
    assert_ne!(
        lab.run(
            Some(ADMIN),
            &["user-sync", "limit", "alice", "--mb", "5000"],
            None
        )
        .await
        .code,
        0
    );
    lab.admin(&["user-sync", "group-limit", "Laptops", "--mb", "15"])
        .await;
    lab.admin(&[
        "user-sync",
        "link",
        &dev,
        "--account",
        "alice",
        "--user",
        "alice",
    ])
    .await;
    let links = lab
        .admin(&["-o", "json", "user-sync", "links", &dev])
        .await
        .json();
    assert_eq!(links["items"][0]["os_account"], "alice", "{links}");
    let all = lab.admin(&["-o", "json", "user-sync", "list"]).await.json();
    assert_eq!(all["items"][0]["username"], "alice", "{all}");
    let one = lab
        .admin(&["-o", "json", "user-sync", "get", "alice"])
        .await
        .json();
    assert_eq!(one["links"].as_array().map(Vec::len), Some(1), "{one}");
    lab.admin(&["user-sync", "unlink", &dev, "--account", "alice"])
        .await;
    let links = lab
        .admin(&["-o", "json", "user-sync", "links", &dev])
        .await
        .json();
    assert_eq!(links["items"].as_array().map(Vec::len), Some(0), "{links}");
    let apps = lab.admin(&["-o", "json", "user-sync", "apps"]).await.json();
    assert!(
        apps["items"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["id"] == "winmerge")),
        "{apps}"
    );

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
    // On every device group: not yet, and not before it is published.
    let all = lab
        .admin(&["-o", "json", "policies", "all-groups", "Base"])
        .await
        .json();
    assert_eq!(all["enabled"], false, "{all}");
    for args in [
        &["policies", "all-groups-set", "Base", "--yes"][..],
        &["policies", "all-groups-end", "Base", "--yes"][..],
    ] {
        assert_ne!(lab.run(Some(ADMIN), args, None).await.code, 0, "{args:?}");
    }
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
    let root = setup_command_key(&lab).await;

    // A signed evidence report, checked offline (no server, no token) with the trust root.
    let zip = std::env::temp_dir().join(format!("mdmctl-evidence-{}.zip", uuid::Uuid::new_v4()));
    let zip_s = zip.display().to_string();
    let ev = lab
        .admin(&["-o", "json", "compliance", "evidence", "-f", &zip_s])
        .await
        .json();
    assert_eq!(ev["files"][0]["name"], "results.csv", "{ev}");
    let checked = lab
        .run(
            None,
            &[
                "-o",
                "json",
                "compliance",
                "verify-evidence",
                &zip_s,
                "--root",
                &root,
            ],
            None,
        )
        .await
        .ok()
        .json();
    assert_eq!(checked["verified"], true, "{checked}");
    let stranger = format!(
        "{}:{}",
        root.split(':').next().unwrap(),
        mdm_core::envelope::b64(
            ed25519_dalek::SigningKey::from_bytes(&[7; 32])
                .verifying_key()
                .as_bytes()
        )
    );
    let bad = lab
        .run(
            None,
            &["compliance", "verify-evidence", &zip_s, "--root", &stranger],
            None,
        )
        .await;
    assert_ne!(bad.code, 0);
    assert!(bad.stderr.contains("does not verify"), "{}", bad.stderr);
    std::fs::remove_file(&zip).ok();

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

    // A removal request a person sent from the device: listed, approved, taken back.
    let rid = mdm_db::removal_requests::insert(
        &mut pool.acquire().await.unwrap(),
        DEFAULT_TENANT_ID,
        &mdm_db::removal_requests::New {
            device_id: dev.parse().unwrap(),
            user_name: Some("ana"),
            reason: "My own laptop",
            automatic: false,
            notice_secs: 300,
        },
    )
    .await
    .unwrap()
    .expect("no other open request")
    .to_string();
    let open = lab.admin(&["removal-requests", "list"]).await;
    assert!(open.stdout.contains("My own laptop"), "{}", open.stdout);
    let r = lab
        .admin(&[
            "-o",
            "json",
            "removal-requests",
            "approve",
            &rid,
            "--note",
            "Bye",
        ])
        .await
        .json();
    assert_eq!(r["state"], "approved", "{r}");
    let r = lab
        .admin(&["-o", "json", "removal-requests", "cancel", &rid])
        .await
        .json();
    assert_eq!(r["state"], "cancelled", "{r}");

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

    // A custom role: copied, trimmed, given to a token, changed, kept while in use.
    let role = lab
        .admin(&[
            "-o",
            "json",
            "roles",
            "create",
            "Viewers plus",
            "--copy",
            "read_only",
            "--add",
            "audit.view",
            "--remove",
            "script.view",
        ])
        .await
        .json();
    assert_eq!(role["key"], "custom:viewers-plus");
    let perms = role["permissions"].to_string();
    assert!(
        perms.contains("audit.view") && !perms.contains("script.view"),
        "{perms}"
    );
    let plus = lab
        .admin(&[
            "-o",
            "json",
            "tokens",
            "create",
            "plus",
            "--role",
            "custom:viewers-plus",
        ])
        .await
        .json();
    let plus = plus["token"].as_str().unwrap().to_string();
    lab.run(Some(&plus), &["audit"], None).await.ok();
    // The emergency account: Owners see it, nobody else, and a token can't confirm a use.
    lab.admin(&["break-glass", "show"]).await;
    assert_eq!(
        lab.run(Some(&plus), &["break-glass", "show"], None)
            .await
            .code,
        3
    );
    let refused = [
        "break-glass",
        "confirm",
        "0197a000-0000-7000-8000-000000000001",
        "--reason",
        "test",
    ];
    assert_eq!(lab.run(Some(ADMIN), &refused, None).await.code, 3);
    lab.admin(&[
        "roles",
        "edit",
        "custom:viewers-plus",
        "--remove",
        "audit.view",
    ])
    .await;
    assert_eq!(lab.run(Some(&plus), &["audit"], None).await.code, 3);
    let in_use = lab
        .run(
            Some(ADMIN),
            &["roles", "delete", "custom:viewers-plus", "--yes"],
            None,
        )
        .await;
    assert_ne!(in_use.code, 0);
    assert!(in_use.stderr.contains("plus"), "{}", in_use.stderr);
    let listed = lab.admin(&["permissions"]).await;
    assert!(listed.stdout.contains("role.manage"), "{}", listed.stdout);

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
async fn manages_web_apps(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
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
    // An uploaded package waits to be read for its icon, and can be read next.
    let deb = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/mdm-pkgicon/tests/fixtures/icon.deb"
    );
    lab.admin(&["apps", "upload-desktop", deb]).await.ok();
    let wait = lab.admin(&["-o", "json", "apps", "waiting"]).await.json();
    assert_eq!(wait["total"], 1, "{wait}");
    let package = wait["items"][0]["package"].as_str().unwrap();
    let t = lab.admin(&["apps", "waiting"]).await;
    assert!(t.stdout.contains(&package[..12]) && t.stdout.contains("queued"));
    let asked = ["-o", "json", "apps", "read-now", &package[..12]];
    assert_eq!(lab.admin(&asked).await.json()["asked"], true);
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
    let w = lab
        .admin(&["-o", "json", "web-apps", "detect-icon", "Intranet"])
        .await
        .json();
    assert_eq!(w["icon_lookup"]["status"], "queued", "{w}");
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

/// App feeds (docs/design/app-lifecycle-and-internal-app-store.md, "Feed refresh"): the feed list
/// with its refresh state, Refresh by name, every feed's packages, and Add to policy refusing an
/// unknown app.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn manages_app_feeds(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let api = serve(mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    )))
    .await;
    let config = std::env::temp_dir().join(format!("mdmctl-test-{}.json", uuid::Uuid::new_v4()));
    let lab = Lab {
        server: api,
        config: config.clone(),
    };
    let f = lab
        .admin(&[
            "-o",
            "json",
            "api",
            "POST",
            "app-feeds",
            "-d",
            &json!({"name": "F-Droid", "kind": "fdroid", "url": "https://f-droid.org/repo",
                    "options": {"fingerprint": "43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab"}})
                .to_string(),
        ])
        .await
        .json();
    assert!(f["id"].is_string(), "{f}");
    let t = lab.admin(&["apps", "feeds"]).await;
    assert!(
        t.stdout.contains("F-Droid") && t.stdout.contains("REFRESH"),
        "{}",
        t.stdout
    );
    lab.admin(&["apps", "refresh-feed", "f-droid"]).await;
    let t = lab.admin(&["apps", "feeds"]).await;
    assert!(t.stdout.contains("queued"), "{}", t.stdout);
    let p = lab
        .admin(&["-o", "json", "apps", "packages", "-q", "x"])
        .await
        .json();
    assert_eq!(p["total"], 0, "{p}");
    let p = lab
        .admin(&["-o", "json", "apps", "packages", "--feed", "F-Droid"])
        .await
        .json();
    assert_eq!(p["total"], 0, "{p}");
    // The same app in the feeds, tracked, grouped by hand and untracked again.
    let feed = f["id"].as_str().unwrap();
    sqlx::query("INSERT INTO feed_packages (tenant_id, feed_id, package_id, name, version) VALUES ($1, $2::uuid, 'org.mozilla.fennec_fdroid', 'Fennec F-Droid', '1.0')")
        .bind(DEFAULT_TENANT_ID)
        .bind(feed)
        .execute(&pool)
        .await
        .unwrap();
    let find = ["apps", "matches", "F-Droid", "org.mozilla.fennec_fdroid"];
    let t = lab.admin(&find).await.ok();
    assert!(t.stdout.contains("asked"), "{}", t.stdout);
    let body = json!({"feed_id": feed, "package_id": "org.mozilla.fennec_fdroid"}).to_string();
    let s = lab
        .admin(&[
            "-o",
            "json",
            "api",
            "POST",
            "app-updates/sources",
            "-d",
            &body,
        ])
        .await
        .json();
    let (source, app) = (s["id"].as_str().unwrap(), s["app_id"].as_str().unwrap());
    let g = lab
        .admin(&["-o", "json", "apps", "group", app, "--separate"])
        .await
        .json();
    assert_eq!(g["custom"], true, "{g}");
    let g = lab
        .admin(&["-o", "json", "apps", "group", app])
        .await
        .json();
    assert_eq!(
        (g["custom"].as_bool(), g["key"].as_str()),
        (Some(false), Some("known:firefox")),
        "{g}"
    );
    // Several apps at once (docs/design/several-apps-at-once.md): the policy takes the app once a
    // version is approved, and gives it back; the rule changes; nothing is left to deploy.
    lab.admin(&["policies", "create", "Tablets"]).await.ok();
    let run = async |args: &[&str]| {
        lab.admin(&[&["-o", "json", "apps"], args].concat())
            .await
            .json()
    };
    let r = run(&["add-many", "Tablets", app, "--when-approved"]).await;
    assert_eq!(r["results"][0]["status"], "waiting", "{r}");
    let r = run(&[
        "remove-from-policies",
        app,
        "--policy",
        "Tablets",
        "--dry-run",
    ])
    .await;
    assert_eq!(r["policies"][0]["policy_name"], "Tablets", "{r}");
    let r = run(&["remove-from-policies", app]).await;
    assert!(r["policies"][0]["error"].is_null(), "{r}");
    let r = run(&["approval-rule", "after-quarantine", app]).await;
    assert_eq!(r["results"][0]["status"], "changed", "{r}");
    let r = run(&["urgent-many", app, "--dry-run"]).await;
    assert_ne!(r["results"][0]["status"], "deployed", "{r}");
    // A template of our own: copied, changed through a file, imported, deleted. An Android app
    // can't go into one.
    let templates = async |args: &[&str]| {
        lab.admin(&[&["-o", "json", "app-templates"], args].concat())
            .await
    };
    let t = templates(&["copy", "office-oss", "--name", "Our office"]).await;
    let t = t.json();
    assert_eq!(t["id"], "own-our-office", "{t}");
    let file = std::env::temp_dir().join(format!("mdmctl-tpl-{}.json", uuid::Uuid::new_v4()));
    let path = file.to_str().unwrap();
    templates(&["export", "own-our-office", "--out", path])
        .await
        .ok();
    let t = templates(&["update", "own-our-office", path]).await.json();
    assert_eq!(t["revision"], 2, "{t}");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replace("\"Our office\"", "\"Second office\"")).unwrap();
    let t = templates(&["import", path]).await.json();
    assert_eq!(t["id"], "own-second-office", "{t}");
    let g = templates(&["groups", "own-second-office"]).await.json();
    assert_eq!(g, json!([]));
    templates(&["delete", "own-our-office", "--yes"]).await.ok();
    let r = lab
        .run(
            Some(ADMIN),
            &["app-templates", "from-apps", source, "--name", "Phones"],
            None,
        )
        .await;
    assert_ne!(r.code, 0);
    assert!(r.stderr.contains("feed_kind"), "{}", r.stderr);
    std::fs::remove_file(&file).ok();
    lab.admin(&["apps", "untrack", source]).await.ok();
    let l = lab.admin(&["-o", "json", "apps", "sources"]).await.json();
    assert_eq!(l.as_array().map(Vec::len), Some(0), "{l}");
    lab.admin(&["policies", "create", "Phones"]).await;
    let r = lab
        .run(
            Some(ADMIN),
            &[
                "apps",
                "add-to-policy",
                &uuid::Uuid::new_v4().to_string(),
                "Phones",
            ],
            None,
        )
        .await;
    assert_ne!(r.code, 0);
    std::fs::remove_file(&config).ok();
}

/// An installer fetched by its address: queued, listed and cancelled. (Downloading and adding are
/// tested with a mock server in mdm-staging's `app_downloads.rs`.)
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn fetches_an_installer_by_its_address(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let id = uuid::Uuid::new_v4();
    let dir = std::env::temp_dir().join(format!("mdmctl-content-{id}"));
    let api = serve(mdm_api::router(
        mdm_api::AppState::new(pool, DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_content(mdm_content::ContentStore::new(&dir)),
    ))
    .await;
    let config = std::env::temp_dir().join(format!("mdmctl-test-{id}.json"));
    let lab = Lab {
        server: api,
        config: config.clone(),
    };
    let url = "https://dl.example.com/tool.msi";
    let d = lab
        .admin(&["-o", "json", "apps", "fetch-url", url])
        .await
        .json();
    let download = d["id"].as_str().expect("an id").to_string();
    let l = lab.admin(&["-o", "json", "apps", "downloads"]).await.json();
    assert!(l.to_string().contains(&download), "{l}");
    lab.admin(&["apps", "cancel-download", &download]).await;
    let r = lab
        .run(Some(ADMIN), &["apps", "add-download", &download], None)
        .await;
    assert_ne!(r.code, 0);
    std::fs::remove_file(&config).ok();
    std::fs::remove_dir_all(&dir).ok();
}

/// Scripts (docs/contracts/v1.md §32): a library script created from `-c`, a new version from
/// stdin, its body printed back, the pending list, an empty run history and archiving.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn manages_scripts(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("mdmctl-scripts-{}", uuid::Uuid::new_v4()));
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
    let c = lab
        .admin(&[
            "-o",
            "json",
            "scripts",
            "create",
            "--name",
            "Uptime",
            "--platform",
            "linux",
            "--interpreter",
            "sh",
            "-c",
            "uptime",
            "--arg",
            "-p",
        ])
        .await
        .json();
    let id = c["script"]["id"].as_str().unwrap().to_string();
    assert_eq!(c["version"]["status"], "approved", "{c}");
    assert_eq!(c["version"]["args"][0], "-p");
    let t = lab.admin(&["scripts", "list"]).await;
    assert!(t.stdout.contains("Uptime"), "{}", t.stdout);
    let v = lab
        .run(
            Some(ADMIN),
            &[
                "-o", "json", "scripts", "version", &id, "-f", "-", "--note", "load too",
            ],
            Some("uptime\ncat /proc/loadavg\n"),
        )
        .await
        .ok()
        .json();
    assert_eq!(v["version"], 2, "{v}");
    let b = lab.admin(&["scripts", "body", &id, "2"]).await;
    assert_eq!(b.stdout, "uptime\ncat /proc/loadavg\n");
    // A secret is refused unless confirmed.
    let r = lab
        .run(
            Some(ADMIN),
            &[
                "scripts",
                "version",
                &id,
                "-c",
                "curl -H 'Authorization: Bearer mdmapi_abcdefghijklmnopqrstuvwxyz0123456789'",
            ],
            None,
        )
        .await;
    assert_ne!(r.code, 0, "{}", r.stdout);
    let p = lab
        .admin(&["-o", "json", "scripts", "pending"])
        .await
        .json();
    assert_eq!(p["items"].as_array().unwrap().len(), 0);
    let runs = lab
        .admin(&["-o", "json", "scripts", "runs", "--script", &id])
        .await
        .json();
    assert_eq!(runs["items"].as_array().unwrap().len(), 0);
    // Android has no scripts.
    let r = lab
        .run(
            Some(ADMIN),
            &[
                "scripts",
                "create",
                "--name",
                "x",
                "--platform",
                "android",
                "-c",
                "id",
            ],
            None,
        )
        .await;
    assert_ne!(r.code, 0);
    lab.admin(&["scripts", "archive", &id]).await;
    let t = lab.admin(&["scripts", "list"]).await;
    assert!(!t.stdout.contains("Uptime"), "{}", t.stdout);
    std::fs::remove_file(&config).ok();
    std::fs::remove_dir_all(&dir).ok();
}

/// A results bundle from the staging machine, signed with `key`, carrying one file.
fn results_bundle(
    staging: &str,
    n: u64,
    key: &ed25519_dalek::SigningKey,
    payload: &[u8],
    dir: &std::path::Path,
) -> Vec<u8> {
    use sha2::Digest;
    let sha = hex::encode(sha2::Sha256::digest(payload));
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(&sha), payload).unwrap();
    let m = mdm_bundle::Manifest {
        format: mdm_bundle::FORMAT,
        kind: mdm_bundle::Kind::Results,
        tenant: DEFAULT_TENANT_ID.to_string(),
        staging_id: staging.into(),
        number: n,
        acknowledged: 0,
        created: "2026-12-05T00:00:00Z".into(),
        tables: [(
            "content_blobs".to_string(),
            vec![json!({"sha256": sha, "size": payload.len(), "media_type": "application/octet-stream", "created_by": "staging"})],
        )]
        .into_iter()
        .collect(),
        files: vec![mdm_bundle::FileRef { sha256: sha, size: payload.len() as u64 }],
        sender_version: Some("26.12.5".into()),
    };
    mdm_bundle::write(Vec::new(), &m, "k1", key, |s| dir.join(s)).unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn pairs_and_syncs_an_air_gapped_staging_machine(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("mdmctl-staging-{}", uuid::Uuid::new_v4()));
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = serve(mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek)
            .with_content(mdm_content::ContentStore::new(dir.join("content"))),
    ))
    .await;
    let lab = Lab {
        server: api,
        config: std::env::temp_dir().join(format!("mdmctl-test-{}.json", uuid::Uuid::new_v4())),
    };
    setup_command_key(&lab).await;
    std::fs::create_dir_all(&dir).unwrap();

    // Add: the setup file holds the token; a second write to the same file is refused.
    let setup = dir.join("setup.json");
    let setup_arg = setup.display().to_string();
    lab.admin(&["staging", "add", "vault", "--setup-file", &setup_arg])
        .await;
    let s: Value = serde_json::from_slice(&std::fs::read(&setup).unwrap()).unwrap();
    assert_eq!(s["setup_format"], 1);
    let staging = s["staging_id"].as_str().unwrap().to_string();
    let r = lab
        .run(
            Some(ADMIN),
            &["staging", "join-token", "vault", "--setup-file", &setup_arg],
            None,
        )
        .await;
    assert_ne!(r.code, 0, "an existing setup file is never overwritten");
    let setup2 = dir.join("setup2.json");
    lab.admin(&[
        "staging",
        "join-token",
        "vault",
        "--setup-file",
        &setup2.display().to_string(),
    ])
    .await;
    let s: Value = serde_json::from_slice(&std::fs::read(&setup2).unwrap()).unwrap();

    // The machine's join request, brought back and imported.
    let k1 = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
    let req = dir.join("join-request.json");
    std::fs::write(
        &req,
        json!({"token": s["join_token"], "version": "26.12.5",
        "bundle_key": {"kid": "k1", "public_key": hex::encode(k1.verifying_key().as_bytes())}})
        .to_string(),
    )
    .unwrap();
    let m = lab
        .admin(&[
            "-o",
            "json",
            "staging",
            "join",
            "vault",
            &req.display().to_string(),
        ])
        .await
        .json();
    assert_eq!(m["status"], "active");
    let t = lab.admin(&["staging", "list"]).await;
    assert!(
        t.stdout.contains("vault") && t.stdout.contains("26.12.5"),
        "{}",
        t.stdout
    );

    // Offline split and join of a bundle of about 2.2 MB.
    let big: Vec<u8> = (0..2_200_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let files = dir.join("staging-files");
    let inbox = dir.join("transfer").join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();
    let b1 = dir.join("results-000001.tar");
    std::fs::write(&b1, results_bundle(&staging, 1, &k1, &big, &files)).unwrap();
    let sp = lab
        .admin(&[
            "-o",
            "json",
            "staging",
            "split",
            &b1.display().to_string(),
            "--part-mb",
            "1",
            "--out",
            &inbox.display().to_string(),
        ])
        .await
        .json();
    assert_eq!(sp["parts"], 3);
    let r = lab
        .run(
            Some(ADMIN),
            &[
                "staging",
                "split",
                &b1.display().to_string(),
                "--part-mb",
                "4097",
            ],
            None,
        )
        .await;
    assert_ne!(r.code, 0, "parts above 4 GiB are refused");
    let joined = dir.join("rejoined.tar");
    lab.admin(&[
        "staging",
        "join-parts",
        &inbox
            .join("results-000001.tar.parts.json")
            .display()
            .to_string(),
        "--out",
        &joined.display().to_string(),
    ])
    .await;
    assert_eq!(std::fs::read(&joined).unwrap(), std::fs::read(&b1).unwrap());

    // The inbox: bundle 1 split, bundle 2 whole, and one signed by a stranger.
    std::fs::write(
        inbox.join("results-000002.tar"),
        results_bundle(&staging, 2, &k1, b"second", &files),
    )
    .unwrap();
    let stranger = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
    std::fs::write(
        inbox.join("results-000003.tar"),
        results_bundle(&staging, 3, &stranger, b"third", &files),
    )
    .unwrap();
    let transfer = dir.join("transfer").display().to_string();
    // In parts of 1 MB (the split bundle's parts are read in place, no joined copy).
    let r = lab
        .admin(&[
            "-o",
            "json",
            "staging",
            "sync",
            "vault",
            "--dir",
            &transfer,
            "--part-mb",
            "1",
        ])
        .await
        .json();
    assert_eq!(r["imported"].as_array().unwrap().len(), 2, "{r}");
    assert_eq!(r["refused"].as_array().unwrap().len(), 1, "{r}");
    assert!(r["work_written"].is_string(), "{r}");
    let names = |d: &str| {
        let mut v: Vec<String> = std::fs::read_dir(dir.join("transfer").join(d))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    };
    assert!(names("inbox").is_empty());
    assert_eq!(
        names("done").len(),
        5,
        "index, three parts and bundle 2: {:?}",
        names("done")
    );
    assert_eq!(
        names("failed"),
        ["results-000003.tar", "results-000003.tar.error.txt"]
    );
    assert_eq!(names("outbox").len(), 1);

    // Nothing new while the work bundle waits; once it's taken, the next one.
    let r = lab
        .admin(&["-o", "json", "staging", "sync", "vault", "--dir", &transfer])
        .await
        .json();
    assert_eq!(r["work_still_waiting"], true);
    for f in names("outbox") {
        std::fs::remove_file(dir.join("transfer").join("outbox").join(f)).unwrap();
    }
    lab.admin(&["staging", "sync", "vault", "--dir", &transfer])
        .await;
    assert_eq!(names("outbox"), ["mydm-work-vault-000002.tar"]);
    let b = lab
        .admin(&["-o", "json", "staging", "bundles", "vault"])
        .await
        .json();
    assert_eq!(
        b["items"].as_array().unwrap().len(),
        4,
        "two work, two results: {b}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The root CA replaced from the command line (docs/design/root-ca-rotation.md): offline steps with
/// `keytool`, the rest over the API. The files with private keys are refused.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn replaces_the_root_ca(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let server = serve(mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    ))
    .await;
    let dir = std::env::temp_dir().join(format!("mdmctl-pki-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |n: &str| dir.join(n).display().to_string();
    let lab = Lab {
        server,
        config: dir.join("config.json"),
    };
    let (key1, key2) = (file("root-1.json"), file("root-2.json"));
    let add = ["-o", "json", "pki", "add-root", "-"];

    let line = lab
        .run(None, &["keytool", "ca-root-new", "--out", &key1], None)
        .await
        .ok()
        .stdout;
    let secret = lab
        .run(Some(ADMIN), &["pki", "add-root", &key1], None)
        .await;
    assert_ne!(secret.code, 0);
    assert!(secret.stderr.contains("private key"), "{}", secret.stderr);
    let one = lab.run(Some(ADMIN), &add, Some(&line)).await.ok().json();
    assert_eq!(one["status"], "active");

    let line = lab
        .run(
            None,
            &["keytool", "ca-root-next", "--key", &key1, "--out", &key2],
            None,
        )
        .await
        .ok()
        .stdout;
    let two = lab.run(Some(ADMIN), &add, Some(&line)).await.ok().json();
    assert_eq!(two["status"], "next");
    let (id1, id2) = (one["id"].as_str().unwrap(), two["id"].as_str().unwrap());
    lab.admin(&["pki", "activate-root", id2]).await;

    // An intermediate signed offline by the new root.
    let (csr, cert) = (file("tls.csr"), file("tls.pem"));
    let made = lab
        .admin(&["pki", "new-intermediate", "server_tls", "--out", &csr])
        .await;
    let ca = made.stderr.trim().rsplit(' ').next().unwrap().to_string();
    lab.run(
        None,
        &[
            "keytool",
            "ca-sign-intermediate",
            "--key",
            &key2,
            "--csr",
            &csr,
            "--out",
            &cert,
        ],
        None,
    )
    .await
    .ok();
    lab.admin(&["pki", "upload-intermediate", &ca, &cert]).await;

    let asked = lab
        .run(Some(ADMIN), &["pki", "retire-root", id1], None)
        .await;
    assert_ne!(asked.code, 0, "needs --yes");
    lab.admin(&["pki", "retire-root", id1, "--yes"]).await;
    let v = lab.admin(&["-o", "json", "pki", "list"]).await;
    let v = v.json();
    let list = v["authorities"].as_array().or(v.as_array()).unwrap();
    let status = |id: &str| list.iter().find(|c| c["id"] == id).unwrap()["status"].clone();
    assert_eq!(
        (status(id1), status(id2)),
        (json!("retired"), json!("active"))
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Drafts the next key manifest, signs it offline with `root` and publishes it, file to file.
async fn publish_manifest(lab: &Lab, dir: &std::path::Path, root: &str, n: u32) {
    let file = |what: &str| dir.join(format!("{what}-{n}.json")).display().to_string();
    let (draft, signed) = (file("draft"), file("signed"));
    lab.admin(&["keys", "manifest", "draft", "--out", &draft])
        .await;
    lab.run(
        None,
        &[
            "keytool",
            "manifest-sign",
            "--key",
            root,
            "--in",
            &draft,
            "--out",
            &signed,
        ],
        None,
    )
    .await
    .ok();
    let v = lab
        .admin(&["-o", "json", "keys", "manifest", "upload", &signed])
        .await
        .json();
    assert_eq!(v["version"], n);
}

async fn new_key(lab: &Lab, args: &[&str]) -> String {
    let all = [&["-o", "json", "keys", "create"][..], args].concat();
    let k = lab.admin(&all).await.json();
    assert_eq!(k["status"], "next", "{k}");
    k["kid"].as_str().unwrap().to_string()
}

/// `mydmctl keys` (docs/design/key-inventory-and-rotation.md): a whole rotation from the command
/// line. The first keys, then a new vault key, an ML-DSA-65 key and a leaked command key replaced.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn rotates_the_signing_keys(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let server = serve(mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    ))
    .await;
    let dir = std::env::temp_dir().join(format!("mdmctl-keys-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let lab = Lab {
        server,
        config: dir.join("config.json"),
    };
    let root = dir.join("root-1.json").display().to_string();
    let public = lab
        .run(
            None,
            &["keytool", "root-new", "--version", "1", "--out", &root],
            None,
        )
        .await
        .ok()
        .stdout;
    lab.admin(&[
        "api",
        "POST",
        "key-manifests/trust-roots",
        "-d",
        public.trim(),
    ])
    .await;

    let policy = new_key(&lab, &["policy"]).await;
    let command = new_key(&lab, &["command", "--lifetime-days", "90"]).await;
    let vault = new_key(&lab, &["vault"]).await;
    // Nothing signs before a published manifest lists it.
    let early = lab
        .run(Some(ADMIN), &["keys", "activate", &policy], None)
        .await;
    assert_ne!(early.code, 0);
    assert!(early.stderr.contains("manifest"), "{}", early.stderr);
    publish_manifest(&lab, &dir, &root, 1).await;
    for kid in [&policy, &command, &vault] {
        lab.admin(&["keys", "activate", kid]).await;
    }

    // Neither a draft nor the root's private key is uploaded, and no file is overwritten.
    let draft = dir.join("draft-1.json").display().to_string();
    for (args, why) in [
        (["keys", "manifest", "upload", &draft], "is the draft"),
        (["keys", "manifest", "upload", &root], "private key"),
    ] {
        let r = lab.run(Some(ADMIN), &args, None).await;
        assert_ne!(r.code, 0);
        assert!(r.stderr.contains(why), "{}", r.stderr);
    }
    let r = lab
        .run(
            Some(ADMIN),
            &["keys", "manifest", "draft", "--out", &root],
            None,
        )
        .await;
    assert_ne!(r.code, 0);
    assert!(std::fs::read_to_string(&root).unwrap().contains("seed"));

    let vault2 = new_key(&lab, &["vault"]).await;
    let command2 = new_key(&lab, &["command"]).await;
    let pq = new_key(&lab, &["policy", "--algorithm", "ml-dsa-65"]).await;
    publish_manifest(&lab, &dir, &root, 2).await;
    lab.admin(&["keys", "activate", &vault2]).await;
    lab.admin(&["keys", "activate", &pq]).await;

    // The old vault key's overlap ends, after a confirmation.
    let r = lab
        .run(Some(ADMIN), &["keys", "retire", &vault], None)
        .await;
    assert_ne!(r.code, 0);
    assert!(r.stderr.contains("--yes"), "{}", r.stderr);
    lab.admin(&["keys", "retire", &vault, "--yes"]).await;

    // The active command key goes only with a replacement.
    let revoke = ["keys", "revoke", command.as_str(), "--reason", "leaked"];
    let r = lab.run(Some(ADMIN), &revoke, None).await;
    assert!(r.code != 0 && r.stderr.contains("--yes"), "{}", r.stderr);
    let alone = [&revoke[..], &["--yes"]].concat();
    assert_ne!(lab.run(Some(ADMIN), &alone, None).await.code, 0);
    lab.admin(&[&revoke[..], &["--replacement", &command2, "--yes"]].concat())
        .await;
    publish_manifest(&lab, &dir, &root, 3).await;

    let keys = lab.admin(&["-o", "json", "keys", "list"]).await.json();
    let status = |kid: &str| {
        let k = keys.as_array().unwrap().iter().find(|k| k["kid"] == kid);
        k.unwrap()["status"].as_str().unwrap().to_string()
    };
    for (kid, want) in [
        (&policy, "active"),
        (&pq, "active"),
        (&command, "revoked"),
        (&command2, "active"),
        (&vault, "retired"),
        (&vault2, "active"),
    ] {
        assert_eq!(status(kid), want, "{kid}");
    }
    let m = lab
        .admin(&["-o", "json", "keys", "manifest", "show"])
        .await
        .json();
    assert_eq!(m["version"], 3);
    assert_eq!(m["manifest"]["revoked"], json!([command]));
    let listed = m["manifest"]["keys"].as_array().unwrap();
    assert!(listed.iter().any(|k| k["kid"] == json!(vault2)));
    assert!(!listed.iter().any(|k| k["kid"] == json!(vault)));
    let t = lab.admin(&["keys", "manifest", "show"]).await;
    assert!(
        t.stdout.contains("trust_root") && t.stdout.contains(&pq),
        "{}",
        t.stdout
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// `mydmctl agent-updates` (docs/UPDATES.md): halt and resume, a group's rule changed one part at
/// a time, Update now and roll out to everyone.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn steers_the_agent_rollout(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let server = serve(mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    )))
    .await;
    let config = std::env::temp_dir().join(format!("mdmctl-test-{}.json", uuid::Uuid::new_v4()));
    let lab = Lab {
        server,
        config: config.clone(),
    };
    let mut conn = pool.acquire().await.unwrap();
    for version in ["1.1.0", "1.2.0"] {
        mdm_db::releases::insert(
            &mut conn,
            DEFAULT_TENANT_ID,
            &mdm_db::releases::NewRelease {
                version,
                kid: "release-1-test",
                envelope: &json!({}),
                payload_sha256: &"0".repeat(64),
                expires_at: "2099-01-01T00:00:00Z".parse().unwrap(),
                created_by: "test",
            },
        )
        .await
        .unwrap();
    }
    drop(conn);
    lab.admin(&["groups", "create", "Office"]).await;
    lab.admin(&["settings", "set", "agent_updates.delay_hours=48"])
        .await;

    let halted = || async {
        let v = lab
            .admin(&["-o", "json", "agent-updates", "status"])
            .await
            .json();
        let list = v["releases"].as_array().unwrap().clone();
        list.iter().filter(|r| !r["halted_at"].is_null()).count()
    };
    lab.admin(&["agent-updates", "halt", "1.1.0"]).await;
    assert_eq!(halted().await, 1);
    let r = lab
        .run(Some(ADMIN), &["agent-updates", "halt", "--all"], None)
        .await;
    assert!(r.code != 0 && r.stderr.contains("--yes"), "{}", r.stderr);
    lab.admin(&["agent-updates", "halt", "--all", "--yes"])
        .await;
    assert_eq!(halted().await, 2);
    // Nothing goes out while a release is halted.
    let now = ["agent-updates", "update-now", "1.2.0", "--group", "office"];
    assert_ne!(lab.run(Some(ADMIN), &now, None).await.code, 0);
    lab.admin(&["agent-updates", "resume", "1.2.0"]).await;
    assert_eq!(halted().await, 1);
    lab.admin(&now).await;
    let r = lab
        .run(Some(ADMIN), &["agent-updates", "halt", "9.9.9"], None)
        .await;
    assert_ne!(r.code, 0, "an unknown release");

    let set = |args: &'static [&'static str]| {
        let all = [&["agent-updates", "set-group", "Office"][..], args].concat();
        let lab = &lab;
        async move {
            lab.admin(&all).await;
            let g = lab
                .admin(&["-o", "json", "agent-updates", "groups"])
                .await
                .json();
            assert_eq!(g[0]["group_name"], "Office", "{g}");
            (
                g[0]["mode"].clone(),
                g[0]["extra_delay_hours"].clone(),
                g[0]["pin_version"].clone(),
            )
        }
    };
    assert_eq!(
        set(&["--mode", "manual", "--extra-delay-hours", "24"]).await,
        (json!("manual"), json!(24), Value::Null)
    );
    assert_eq!(
        set(&["--pin", "1.1.0"]).await,
        (json!("manual"), json!(24), json!("1.1.0")),
        "the pin leaves the rest"
    );
    assert_eq!(
        set(&["--no-pin", "--mode", "default"]).await,
        (Value::Null, json!(24), Value::Null)
    );

    let r = lab
        .run(
            Some(ADMIN),
            &["agent-updates", "rollout-now", "1.2.0"],
            None,
        )
        .await;
    assert!(r.code != 0 && r.stderr.contains("--yes"), "{}", r.stderr);
    let v = lab
        .admin(&[
            "-o",
            "json",
            "agent-updates",
            "rollout-now",
            "1.2.0",
            "--yes",
        ])
        .await
        .json();
    assert_eq!(v["phase"], "complete", "{v}");
    let t = lab.admin(&["agent-updates", "status"]).await;
    assert!(t.stdout.contains("complete"), "{}", t.stdout);
    std::fs::remove_file(&config).ok();
}

/// Pause, move and roll back a tracked app's version (docs/WEB-ADMIN.md, "Pause and roll back").
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn rolls_an_app_back(opts: PgPoolOptions, connect: PgConnectOptions) {
    use mdm_db::app_updates as db;
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let server = serve(mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    ))
    .await;
    let config = std::env::temp_dir().join(format!("mdmctl-test-{}.json", uuid::Uuid::new_v4()));
    let lab = Lab {
        server,
        config: config.clone(),
    };
    let post = |path: &'static str, body: Value| {
        let lab = &lab;
        async move {
            lab.admin(&["-o", "json", "api", "POST", path, "-d", &body.to_string()])
                .await
                .json()
        }
    };
    let f = post(
        "app-feeds",
        json!({"name": "lab", "kind": "nuget_v2", "url": "https://feed.example/api/v2/"}),
    )
    .await;
    let s = post(
        "app-updates/sources",
        json!({"feed_id": f["id"], "package_id": "testapp"}),
    )
    .await;
    let source = s["id"].as_str().unwrap();
    let id: uuid::Uuid = source.parse().unwrap();
    // Two approved versions, as staging and the engine leave them.
    let mut conn = pool.acquire().await.unwrap();
    for (version, hash) in [("1.0.0", "a"), ("1.1.0", "b")] {
        let sha = hash.repeat(64);
        // A version names a file of the content store.
        mdm_db::apps::register_blob(
            &mut conn,
            DEFAULT_TENANT_ID,
            &sha,
            10,
            "application/octet-stream",
            None,
            "test",
        )
        .await
        .unwrap();
        let setting = json!({"name": "Test App", "format": "exe", "version": version,
                             "mdm": {"app_id": s["app_id"], "sha256": sha, "size": 10}});
        db::insert_seen(
            &mut conn,
            DEFAULT_TENANT_ID,
            id,
            version,
            None,
            "2026-12-01T00:00:00Z".parse().unwrap(),
            false,
            true,
            None,
            false,
        )
        .await
        .unwrap();
        db::set_converted(
            &mut conn,
            DEFAULT_TENANT_ID,
            id,
            version,
            &json!({}),
            &json!([]),
            Some(&setting),
            Some(&sha),
            Some(10),
            None,
        )
        .await
        .unwrap();
        db::set_status(
            &mut conn,
            DEFAULT_TENANT_ID,
            id,
            version,
            "approved",
            None,
            None,
            Some("test"),
            Some("manual"),
        )
        .await
        .unwrap();
    }
    drop(conn);

    lab.admin(&["apps", "halt", source, "--reason", "helpdesk calls"])
        .await;
    let t = lab.admin(&["apps", "rollout-status", source]).await;
    assert!(t.stderr.contains("helpdesk calls"), "{}", t.stderr);
    lab.admin(&["apps", "resume", source]).await;

    // No policy carries the app here, so an explicit move has nothing to change.
    lab.admin(&["groups", "create", "Office"]).await;
    let v = lab
        .admin(&[
            "-o",
            "json",
            "apps",
            "rollout",
            source,
            "--group",
            "office",
            "--version",
            "1.0.0",
        ])
        .await
        .json();
    assert_eq!(v["moved"], json!([]), "{v}");

    let back = ["-o", "json", "apps", "rollback", source, "1.1.0"];
    let r = lab.run(Some(ADMIN), &back, None).await;
    assert!(r.code != 0 && r.stderr.contains("--yes"), "{}", r.stderr);
    let v = lab
        .admin(&[&back[..], &["--reason", "crashes", "--yes"]].concat())
        .await
        .json();
    assert_eq!(
        (&v["to"], &v["paused"]),
        (&json!("1.0.0"), &json!(true)),
        "{v}"
    );
    let v = lab
        .admin(&["-o", "json", "apps", "rollout-status", source])
        .await
        .json();
    let versions = v["versions"].as_array().unwrap();
    let new = versions.iter().find(|x| x["version"] == "1.1.0").unwrap();
    assert_eq!(new["status"], "rejected");
    assert!(v["source"]["halted_reason"].is_string(), "{v}");
    std::fs::remove_file(&config).ok();
}

/// `mydmctl sso` and `mydmctl saml` (docs/design/identity-sso-and-sign-in-security.md, steps 6
/// and 10): an SSO web app with its client secret shown once, an update that keeps what isn't
/// given, a second secret, signing keys; the SAML provider saved from a metadata file, changed
/// without losing its role mappings, and MyDM's SAML keys rolled.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn manages_sso_apps_and_saml(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let server = serve(mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    ))
    .await;
    let dir = std::env::temp_dir().join(format!("mdmctl-sso-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let lab = Lab {
        server,
        config: dir.join("config.json"),
    };
    lab.admin(&["api", "POST", "device-groups", "-d", r#"{"name":"Office"}"#])
        .await;

    // An app: its client secret is printed once, below the app.
    let t = lab
        .admin(&[
            "sso",
            "apps",
            "create",
            "Grafana",
            "--client-type",
            "confidential",
            "--auth-method",
            "client_secret_basic",
            "--redirect-uri",
            "https://grafana.example/login/generic_oauth",
            "--group",
            "Office",
        ])
        .await;
    assert!(
        t.stdout.contains("Client secret (shown once"),
        "{}",
        t.stdout
    );
    assert!(t.stdout.contains("mdmsso"), "{}", t.stdout);
    let apps = lab
        .admin(&["-o", "json", "sso", "apps", "list"])
        .await
        .json();
    let app = &apps["items"][0];
    assert_eq!(app["name"], "Grafana");
    assert_eq!(app["allowed_groups"].as_array().unwrap().len(), 1);
    let client_id = app["client_id"].as_str().unwrap().to_string();
    // Required options are asked for before anything is sent.
    let r = lab
        .run(Some(ADMIN), &["sso", "apps", "create", "Wiki"], None)
        .await;
    assert_ne!(r.code, 0);
    assert!(r.stderr.contains("--client-type"), "{}", r.stderr);

    // An update by client ID changes only what is given.
    let a = lab
        .admin(&[
            "-o",
            "json",
            "sso",
            "apps",
            "update",
            &client_id,
            "--description",
            "Dashboards",
            "--paused",
            "true",
        ])
        .await
        .json();
    assert_eq!(a["description"], "Dashboards");
    assert_eq!(a["paused"], true);
    assert_eq!(
        a["redirect_uris"],
        json!(["https://grafana.example/login/generic_oauth"])
    );
    assert_eq!(a["allowed_groups"], app["allowed_groups"]);
    assert!(a.get("client_secret").is_none());

    // A second secret, then revoking the first; a third is refused while two are valid.
    let a = lab
        .admin(&["-o", "json", "sso", "apps", "add-secret", "Grafana"])
        .await
        .json();
    assert!(a["client_secret"].as_str().unwrap().starts_with("mdmsso"));
    let r = lab
        .run(Some(ADMIN), &["sso", "apps", "add-secret", "Grafana"], None)
        .await;
    assert_ne!(r.code, 0);
    let got = lab
        .admin(&["-o", "json", "sso", "apps", "get", "Grafana"])
        .await
        .json();
    let oldest = got["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .min_by_key(|s| s["created_at"].as_str().unwrap().to_string())
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    lab.admin(&["sso", "apps", "revoke-secret", "Grafana", &oldest, "--yes"])
        .await;
    // Destructive commands want --yes when there's no terminal.
    let r = lab
        .run(Some(ADMIN), &["sso", "apps", "delete", "Grafana"], None)
        .await;
    assert_ne!(r.code, 0);
    assert!(r.stderr.contains("--yes"), "{}", r.stderr);
    lab.admin(&["sso", "apps", "revoke-tokens", "Grafana", "--yes"])
        .await;
    let s = lab.admin(&["-o", "json", "sso", "status"]).await.json();
    assert!(s.get("templates").is_none() && s["mode"].is_string(), "{s}");
    let t = lab.admin(&["sso", "templates"]).await;
    assert!(t.stdout.contains("confidential"), "{}", t.stdout);
    lab.admin(&["sso", "sessions"]).await;
    let k = lab
        .admin(&["-o", "json", "sso", "keys", "list"])
        .await
        .json();
    assert!(!k["items"].as_array().unwrap().is_empty(), "{k}");
    let n = lab
        .admin(&["-o", "json", "sso", "keys", "next", "ES256"])
        .await
        .json();
    assert!(n["kid"].is_string(), "{n}");
    lab.admin(&["sso", "apps", "delete", "Grafana", "--yes"])
        .await;
    let apps = lab
        .admin(&["-o", "json", "sso", "apps", "list"])
        .await
        .json();
    assert_eq!(apps["items"], json!([]));

    // SAML: the first save needs the metadata.
    let r = lab.run(Some(ADMIN), &["saml", "set"], None).await;
    assert_ne!(r.code, 0);
    assert!(r.stderr.contains("--metadata-url"), "{}", r.stderr);
    let idp =
        mdm_saml::test_idp::TestIdp::new("https://idp.lan/realms/mydm", "https://idp.lan/sso");
    let md = dir.join("idp-metadata.xml");
    std::fs::write(&md, idp.metadata()).unwrap();
    let md = md.display().to_string();
    let saved = lab
        .admin(&[
            "-o",
            "json",
            "saml",
            "set",
            "--metadata-file",
            &md,
            "--sp-entity-id",
            "https://mdm.example/api/v1/saml/metadata",
            "--acs-url",
            "https://mdm.example/api/v1/saml/acs",
            "--role-mapping",
            "it-admins=admin",
        ])
        .await
        .json();
    assert_eq!(saved["provider"]["issuer"], "https://idp.lan/realms/mydm");
    // Pasted metadata isn't returned, so a change has to give it again …
    let r = lab
        .run(
            Some(ADMIN),
            &["saml", "set", "--email-attribute", "mail"],
            None,
        )
        .await;
    assert_ne!(r.code, 0);
    assert!(r.stderr.contains("--metadata-file"), "{}", r.stderr);
    // … and keeps the rest.
    let saved = lab
        .admin(&[
            "-o",
            "json",
            "saml",
            "set",
            "--metadata-file",
            &md,
            "--email-attribute",
            "mail",
        ])
        .await
        .json();
    let p = &saved["provider"];
    assert_eq!(p["email_attribute"], "mail");
    assert_eq!(p["acs_url"], "https://mdm.example/api/v1/saml/acs");
    assert_eq!(
        p["role_mappings"],
        json!([{"group": "it-admins", "role": "admin"}])
    );
    let shown = lab.admin(&["-o", "json", "saml", "show"]).await.json();
    assert_eq!(shown["provider"]["email_attribute"], "mail");
    // MyDM's own keys: one active, a next one made and switched to.
    let keys = lab
        .admin(&["-o", "json", "saml", "keys", "list"])
        .await
        .json();
    assert_eq!(keys["items"].as_array().unwrap().len(), 1, "{keys}");
    let next = lab
        .admin(&["-o", "json", "saml", "keys", "next"])
        .await
        .json();
    let kid = next["kid"].as_str().unwrap().to_string();
    let after = lab
        .admin(&["-o", "json", "saml", "keys", "activate", &kid])
        .await
        .json();
    let status = |kid: &str| {
        after["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["kid"] == json!(kid))
            .map(|k| k["status"].clone())
    };
    assert_eq!(status(&kid), Some(json!("active")), "{after}");
    // A pasted provider can't be read again from an address.
    let r = lab.run(Some(ADMIN), &["saml", "refresh"], None).await;
    assert_ne!(r.code, 0);
    std::fs::remove_dir_all(&dir).ok();
}

/// Pass-through downloads: the state, the files whose source changed (feed by name), and Store by
/// file name, by hash prefix and for all of them.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn stores_pass_through_files_again(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let api = serve(mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    )))
    .await;
    let config = std::env::temp_dir().join(format!("mdmctl-test-{}.json", uuid::Uuid::new_v4()));
    let lab = Lab {
        server: api,
        config: config.clone(),
    };
    let f = lab
        .admin(&[
            "-o",
            "json",
            "api",
            "POST",
            "app-feeds",
            "-d",
            &json!({"name": "Mirror", "kind": "nuget_v2", "url": "https://mirror.example.com/api/v2/"})
                .to_string(),
        ])
        .await
        .json();
    let feed = f["id"].as_str().unwrap();
    let (a, b, c) = ("a1".repeat(32), "b2".repeat(32), "c3".repeat(32));
    for (sha, name, status) in [
        (&a, Some("app-setup.exe"), Some("changed")),
        (&b, None, Some("failed")),
        (&c, Some("fine.msi"), None),
    ] {
        sqlx::query(
            "INSERT INTO content_blobs (tenant_id, sha256, size, media_type, filename, created_by,
                    location, upstream_kind, upstream_url, upstream_feed_id, upstream_status,
                    upstream_error, upstream_checked_at)
             VALUES ($1, $2, 1024, 'application/octet-stream', $3, 'test', 'upstream', 'feed',
                     'https://mirror.example.com/files/x', $4::uuid, $5, $6, now())",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(sha)
        .bind(name)
        .bind(feed)
        .bind(status)
        .bind(status.map(|_| "sha256 mismatch"))
        .execute(&pool)
        .await
        .unwrap();
    }

    let s = lab
        .admin(&["-o", "json", "pass-through", "show"])
        .await
        .json();
    assert_eq!(
        (
            s["upstream"].as_i64(),
            s["changed"].as_i64(),
            s["active"].as_bool()
        ),
        (Some(3), Some(2), Some(false)),
        "{s}"
    );
    assert!(s.get("problems").is_none(), "{s}");
    let list = lab
        .admin(&["-o", "json", "pass-through", "changed"])
        .await
        .json();
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), 2, "{list}");
    assert!(rows.iter().all(|r| r["source"] == "Mirror"), "{list}");
    let t = lab.admin(&["pass-through", "changed"]).await.ok();
    assert!(
        t.stdout.contains("app-setup.exe") && !t.stdout.contains("fine.msi"),
        "{}",
        t.stdout
    );

    // By file name and by the start of the hash.
    let r = lab
        .admin(&["-o", "json", "pass-through", "store", "app-setup.exe"])
        .await
        .json();
    assert_eq!(r[0]["sha256"], json!(a), "{r}");
    // Unknown names fail before anything is sent.
    let bad = lab
        .run(Some(ADMIN), &["pass-through", "store", "other.msi"], None)
        .await;
    assert_ne!(bad.code, 0);
    assert!(bad.stderr.contains("no changed file"), "{}", bad.stderr);
    // --all takes only what isn't requested yet.
    let r = lab
        .admin(&["-o", "json", "pass-through", "store", "--all"])
        .await
        .json();
    assert_eq!(r.as_array().unwrap().len(), 1, "{r}");
    assert_eq!(r[0]["sha256"], json!(b), "{r}");
    let requested: Vec<String> = sqlx::query_scalar(
        "SELECT sha256 FROM content_blobs WHERE store_requested ORDER BY sha256",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(requested, vec![a.clone(), b.clone()]);
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'content.store_requested'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 2);
    let _ = std::fs::remove_file(&config);
}

/// One request to the admin API, as a browser would send it.
async fn http(method: &str, url: &str, bearer: Option<&str>, body: Value) -> (u16, Value) {
    let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
    let mut r = reqwest::Client::new().request(m, url).json(&body);
    if let Some(b) = bearer {
        r = r.bearer_auth(b);
    }
    let r = r.send().await.unwrap();
    let s = r.status().as_u16();
    let b = r.bytes().await.unwrap();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn signs_in_through_the_console(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let server = serve(mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    ))
    .await;
    let lab = Lab {
        server: server.clone(),
        config: std::env::temp_dir().join(format!("mdmctl-test-{}.json", uuid::Uuid::new_v4())),
    };
    let api = format!("{server}/api/v1");

    // Ana is signed in to the console in a browser.
    let off = json!({"values": {"auth.require_second_factor": false}});
    let (s, v) = http("PATCH", &format!("{api}/settings"), Some(ADMIN), off).await;
    assert_eq!(s, 200, "{v}");
    let ana = json!({"username": "ana", "role": "auditor", "password": "correct horse battery"});
    let (s, v) = http("POST", &format!("{api}/users"), Some(ADMIN), ana.clone()).await;
    assert_eq!(s, 201, "{v}");
    let (_, l) = http("POST", &format!("{api}/auth/login"), None, ana).await;
    let skip = json!({"challenge": l["challenge"], "kind": "skip", "code": ""});
    let (s, v) = http("POST", &format!("{api}/auth/login/verify"), None, skip).await;
    assert_eq!(s, 200, "{v}");
    let console = v["token"].as_str().unwrap().to_string();

    for approve in [false, true] {
        let args = [
            "--server",
            server.as_str(),
            "login",
            "--sso",
            "--no-browser",
        ];
        let decide = async {
            // The code is what the terminal shows; here it is read from the database.
            let code: String = loop {
                let c: Option<String> =
                    sqlx::query_scalar("SELECT code FROM cli_sign_ins WHERE status = 'pending'")
                        .fetch_optional(&pool)
                        .await
                        .unwrap();
                match c {
                    Some(c) => break c,
                    None => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                }
            };
            let url = format!("{api}/me/command-line/requests/{code}");
            let (s, v) = http("POST", &url, Some(&console), json!({"approve": approve})).await;
            assert_eq!(s, 204, "{v}");
            code
        };
        let (run, code) = tokio::join!(lab.run(None, &args, None), decide);
        let shown = format!("{}-{}", &code[..4], &code[4..]);
        assert!(run.stderr.contains(&shown), "{}", run.stderr);
        assert!(
            run.stderr
                .contains(&format!("{server}/#/command-line/{shown}")),
            "{}",
            run.stderr
        );
        if approve {
            assert_eq!(run.code, 0, "{}", run.stderr);
            assert!(run.stderr.contains("Signed in"), "{}", run.stderr);
        } else {
            assert_eq!(run.code, 3, "{}", run.stderr);
            assert!(run.stderr.contains("denied"), "{}", run.stderr);
        }
        // The session itself is never printed.
        assert!(!run.stderr.contains("mdmses_") && !run.stdout.contains("mdmses_"));
    }

    // Saved like every sign-in: later commands use it, and logout ends it at the server.
    let me = lab
        .run(None, &["-o", "json", "whoami"], None)
        .await
        .ok()
        .json();
    assert_eq!(me["actor"], "user:ana");
    assert_eq!(me["role"], "auditor");
    lab.run(None, &["logout"], None).await.ok();
    let (_, l) = http(
        "GET",
        &format!("{api}/me/command-line"),
        Some(&console),
        Value::Null,
    )
    .await;
    assert_eq!(l["items"], json!([]));

    // It stands alone.
    let both = ["--server", server.as_str(), "login", "--sso", "-u", "ana"];
    assert_eq!(lab.run(None, &both, None).await.code, 2);
    std::fs::remove_file(&lab.config).ok();
}
