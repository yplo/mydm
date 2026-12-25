// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Demo mode's key ceremony (docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md,
//! "Signing keys in demo mode"): the part of demo mode's initial setup that `mdm-api` must never do
//! itself, because it makes **offline** keys.
//!
//! With `MDM_DEMO` on, the supervisor starts `mdm-api` with one extra bootstrap token made fresh at
//! each start and never printed. Once the API answers and lists the setup step `demo_keys` as
//! `pending` (only a new database gets that step, `mdm-api` `setup.rs`), this module does what
//! `server/deploy/lab-setup.sh` does, through `mdm-keytool` for the offline halves and the admin API
//! for the rest: trust root, policy, command and vault keys, an offline release key (for agent
//! updates), key manifest v1 signed with the root, keys activated; root CA, then the device identity, server TLS and edge intermediates signed with
//! it. The offline halves stay in `MDM_DEMO_KEYS_DIR` (default `/var/lib/mdm/demo-offline-keys`),
//! never in the API service, with a README saying they are demo keys. It also writes an
//! enrollment command per demo group there. Every step is idempotent, so a restart part-way
//! through carries on. `mdm-api` marks the step done once it sees the keys and CAs in place.
//!
//! Security path (owner's review): the server still receives public halves and signed manifests
//! only; the offline halves are written with owner-only permissions; demo keys must never manage
//! real devices, which the log, the README in the folder and the console's About page say.
use anyhow::{bail, Context};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Where the offline halves go.
pub fn keys_dir() -> PathBuf {
    std::env::var("MDM_DEMO_KEYS_DIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/mdm/demo-offline-keys"))
}

/// Whether `MDM_DEMO` asks for demo mode (same values as `mdm-api` accepts).
pub fn requested() -> bool {
    matches!(
        std::env::var("MDM_DEMO")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// The root CA hash once the ceremony made it (`ca_sha256.txt`), for `MDM_CA_SHA256`.
pub fn ca_sha256(dir: &Path) -> Option<String> {
    let v = std::fs::read_to_string(dir.join("ca_sha256.txt")).ok()?;
    let v = v.trim().to_string();
    (v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())).then_some(v)
}

/// Environment the demo adds for the services once its keys exist: the root CA hash the
/// one-liners pin, and the device API's HTTPS listener with a certificate from the new server TLS
/// CA. Values the admin set themselves win.
pub fn service_env(dir: &Path) -> Vec<(String, String)> {
    let set = |k: &str| std::env::var(k).is_ok_and(|v| !v.trim().is_empty());
    let mut out = vec![];
    let Some(ca) = ca_sha256(dir) else {
        return out;
    };
    if !set("MDM_CA_SHA256") {
        out.push(("MDM_CA_SHA256".into(), ca));
    }
    if !set("MDM_DEVICE_TLS_LISTEN") && !set("MDM_TLS_CERT") {
        out.push(("MDM_DEVICE_TLS_LISTEN".into(), "0.0.0.0:8443".into()));
        if !set("MDM_TLS_NAMES") {
            // MDM_DEMO_TLS_NAMES: the names devices on other machines use (lab: 10.0.2.2 for
            // the emulator, the VMnet8 address for VMs). MDM_TLS_NAMES itself can't be set
            // before the ceremony: mdm-device refuses to start with it and no server TLS CA.
            let names = std::env::var("MDM_DEMO_TLS_NAMES")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "localhost,127.0.0.1".into());
            out.push(("MDM_TLS_NAMES".into(), names));
        }
    }
    if !set("MDM_PUBLIC_URL") {
        out.push(("MDM_PUBLIC_URL".into(), "https://localhost:8443".into()));
        if !set("MDM_BOOTSTRAP_URL") {
            out.push(("MDM_BOOTSTRAP_URL".into(), "http://localhost:8081".into()));
        }
    }
    out
}

/// A small client for the admin API with the supervisor's per-start demo token.
pub struct Api {
    pub base: String,
    pub token: String,
    pub internal_key: Option<String>,
    pub client: reqwest::Client,
}

impl Api {
    fn req(&self, m: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut r = self
            .client
            .request(m, format!("{}/api/v1{path}", self.base))
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(60));
        if let Some(k) = &self.internal_key {
            r = r.header("Mdm-Internal-Key", k);
        }
        r
    }
    async fn get(&self, path: &str) -> anyhow::Result<Value> {
        let r = self.req(reqwest::Method::GET, path).send().await?;
        answer(path, r).await
    }
    async fn post(&self, path: &str, body: Value) -> anyhow::Result<Value> {
        let r = self
            .req(reqwest::Method::POST, path)
            .json(&body)
            .send()
            .await?;
        answer(path, r).await
    }
}

async fn answer(path: &str, r: reqwest::Response) -> anyhow::Result<Value> {
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!(
            "{path}: {status}: {}",
            text.chars().take(300).collect::<String>()
        );
    }
    Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// `mdm-keytool` beside the supervisor, else on PATH.
fn keytool() -> PathBuf {
    let here = crate::bin_dir().join(if cfg!(windows) {
        "mdm-keytool.exe"
    } else {
        "mdm-keytool"
    });
    if here.exists() {
        here
    } else {
        PathBuf::from("mdm-keytool")
    }
}

async fn run_keytool(args: &[&str]) -> anyhow::Result<()> {
    let out = tokio::process::Command::new(keytool())
        .args(args)
        .output()
        .await
        .context("starting mdm-keytool")?;
    if !out.status.success() {
        bail!(
            "mdm-keytool {}: {}",
            args.first().copied().unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Writes a file only the supervisor's user can read.
fn write_private(path: &Path, text: &str) -> anyhow::Result<()> {
    std::fs::write(path, text)?;
    restrict(path);
    Ok(())
}

#[cfg(unix)]
fn restrict(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if path.is_dir() { 0o700 } else { 0o600 };
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}
#[cfg(not(unix))]
fn restrict(_: &Path) {}

const README: &str = "MyDM DEMO KEYS - NEVER USE FOR REAL DEVICES\n\n\
This folder holds the offline halves of a demo server's trust root, root CA and release key, made by demo mode\n\
(MDM_DEMO=1) on a new database. Anyone who reads them can sign policies and certificates that\n\
this server's devices trust. A real installation makes these keys in the first-run wizard's key\n\
ceremony and keeps them only in its encrypted recovery kit, never on the server.\n\n\
enrollment-*.txt hold enrollment commands for the demo groups (tokens valid for 7 days; delete a file to get a new one at the next start).\n";

/// A progress line on the status page (as services report theirs).
async fn report(status: &crate::status::Status, name: &str, done: u64, of: u64) {
    status
        .progress(
            "mdm-supervisor",
            crate::status::Step {
                name: name.into(),
                service: None,
                done,
                of,
                percent: None,
            },
        )
        .await;
}

/// The setup step's outcome as `mdm-api` lists it, `None` when it has no such step.
async fn step(api: &Api, name: &str) -> anyhow::Result<Option<String>> {
    let v = api.get("/setup").await?;
    Ok(v["steps"].as_array().and_then(|a| {
        a.iter()
            .find(|s| s["step"] == name)
            .and_then(|s| s["outcome"].as_str().map(str::to_string))
    }))
}

fn has(list: &Value, f: impl Fn(&Value) -> bool) -> bool {
    list.as_array().is_some_and(|a| a.iter().any(f))
}

/// Runs the ceremony when the step waits. `Ok(true)` when it made anything (the services then
/// restart to pick up the new CA).
pub async fn ceremony(
    api: &Api,
    dir: &Path,
    status: &crate::status::Status,
) -> anyhow::Result<bool> {
    // Not recorded yet: the API answers before its first-start setup has run, so try again.
    match step(api, "demo_keys").await?.as_deref() {
        Some("pending") => {}
        Some(_) => return Ok(false),
        None => anyhow::bail!("waiting for the first-start setup"),
    }
    tracing::warn!(
        dir = %dir.display(),
        "demo mode: making DEMO signing keys and a DEMO root CA; this server must never manage real devices"
    );
    std::fs::create_dir_all(dir)?;
    restrict(dir);
    write_private(&dir.join("README.txt"), README)?;
    const OF: u64 = 5;
    let file = |n: &str| dir.join(n).to_string_lossy().into_owned();

    // 1. Trust root and the online keys.
    report(status, "Demo keys: trust root and signing keys", 0, OF).await;
    let keys = api.get("/keys").await?;
    if !has(&keys, |k| k["role"] == "trust_root") {
        if !dir.join("root-1.json").exists() {
            run_keytool(&["root-new", "--version", "1", "--out", &file("root-1.json")]).await?;
            restrict(&dir.join("root-1.json"));
        }
        let root: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("root-1.json"))?)?;
        api.post(
            "/key-manifests/trust-roots",
            json!({"public_key": root["public_key"]}),
        )
        .await?;
    }
    for role in ["policy", "command", "vault"] {
        if !has(&keys, |k| k["role"] == role) {
            api.post("/keys", json!({"role": role})).await?;
        }
    }
    // The release key signs agent updates (`keytool release-sign`): offline, like the root.
    if !has(&keys, |k| k["role"] == "release") {
        if !dir.join("release-1.json").exists() {
            run_keytool(&[
                "release-key-new",
                "--version",
                "1",
                "--out",
                &file("release-1.json"),
            ])
            .await?;
            restrict(&dir.join("release-1.json"));
        }
        let key: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("release-1.json"))?)?;
        api.post(
            "/key-manifests/offline-keys",
            json!({"role": "release", "public_key": key["public_key"], "kid": key["kid"]}),
        )
        .await?;
    }

    // 2. Key manifest v1, signed with the root, then the keys activated.
    report(status, "Demo keys: key manifest", 1, OF).await;
    let keys = api.get("/keys").await?;
    if has(&keys, |k| k["status"] == "next") {
        let draft = api.get("/key-manifests/draft").await?;
        write_private(&dir.join("draft.json"), &draft.to_string())?;
        run_keytool(&[
            "manifest-sign",
            "--key",
            &file("root-1.json"),
            "--in",
            &file("draft.json"),
            "--out",
            &file("signed.json"),
        ])
        .await?;
        let signed: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("signed.json"))?)?;
        api.post("/key-manifests", json!({"envelope": signed}))
            .await?;
        for k in keys.as_array().into_iter().flatten() {
            if k["status"] == "next" && k["role"] != "trust_root" {
                if let Some(kid) = k["kid"].as_str() {
                    api.post(&format!("/keys/{kid}/activate"), json!({}))
                        .await?;
                }
            }
        }
    }

    // 3. Root CA.
    report(status, "Demo keys: root CA", 2, OF).await;
    let pki = api.get("/pki").await?;
    if !has(&pki["authorities"], |c| c["role"] == "root") {
        if !dir.join("root-ca.json").exists() {
            run_keytool(&[
                "ca-root-new",
                "--name",
                "MyDM DEMO Root CA",
                "--out",
                &file("root-ca.json"),
            ])
            .await?;
            restrict(&dir.join("root-ca.json"));
        }
        let ca: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("root-ca.json"))?)?;
        api.post(
            "/pki/roots",
            json!({"certificate_pem": ca["certificate_pem"]}),
        )
        .await?;
    }
    let ca: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("root-ca.json"))?)?;
    if let Some(sha) = ca["sha256"].as_str() {
        std::fs::write(dir.join("ca_sha256.txt"), format!("{sha}\n"))?;
    }

    // 4. Intermediates signed with the root CA.
    report(
        status,
        "Demo keys: device, TLS and edge certificates",
        3,
        OF,
    )
    .await;
    for role in ["device_identity", "server_tls", "edge"] {
        let pki = api.get("/pki").await?;
        if has(&pki["authorities"], |c| {
            c["role"] == role && c["status"] == "active"
        }) {
            continue;
        }
        let made = api
            .post("/pki/intermediates", json!({"role": role}))
            .await?;
        let (Some(id), Some(csr)) = (made["id"].as_str(), made["csr_pem"].as_str()) else {
            bail!("intermediate {role}: no id or CSR in the answer");
        };
        let csr_file = format!("{role}.csr");
        let cert_file = format!("{role}.pem");
        std::fs::write(dir.join(&csr_file), csr)?;
        run_keytool(&[
            "ca-sign-intermediate",
            "--key",
            &file("root-ca.json"),
            "--csr",
            &file(&csr_file),
            "--out",
            &file(&cert_file),
        ])
        .await?;
        let pem = std::fs::read_to_string(dir.join(&cert_file))?;
        api.post(
            &format!("/pki/intermediates/{id}/certificate"),
            json!({"certificate_pem": pem}),
        )
        .await?;
    }
    report(status, "Demo keys: done", OF, OF).await;
    Ok(true)
}

/// After the services restarted with the CA hash: an enrollment command per demo group, written
/// next to the keys (tokens are shown only once, so the folder is where the demo keeps them).
/// Skipped when they exist or one-line enrollment is off.
pub async fn enrollment_commands(api: &Api, dir: &Path) -> anyhow::Result<usize> {
    if step(api, "demo_keys").await?.is_none() {
        return Ok(0);
    }
    let groups = api.get("/device-groups").await?;
    let mut n = 0;
    for (group, platform) in [("Windows devices", "windows"), ("Linux devices", "linux")] {
        let path = dir.join(format!("enrollment-{platform}.txt"));
        if path.exists() {
            continue;
        }
        let Some(gid) = groups
            .as_array()
            .and_then(|a| a.iter().find(|g| g["name"] == group))
            .and_then(|g| g["id"].as_str())
        else {
            continue;
        };
        let made = api
            .post(
                "/enrollment/one-liners",
                json!({"platform": platform, "device_group_id": gid, "max_uses": 20,
                       "ttl_hours": 24 * 7, "description": format!("Demo: {group}")}),
            )
            .await;
        let made = match made {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "demo enrollment commands not made");
                return Ok(n);
            }
        };
        let mut text = format!("{group}: enrollment commands (demo, 20 uses, 7 days)\n\n");
        if let Some(o) = made["commands"].as_object() {
            for (k, v) in o {
                if let Some(s) = v.as_str() {
                    text.push_str(&format!("{k}:\n{s}\n\n"));
                }
            }
        }
        write_private(&path, &text)?;
        n += 1;
    }
    Ok(n)
}
