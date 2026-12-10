// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Lab only: plays a second computer for settings sync lab runs (android/scripts/
//! usersync-emulator-test.sh). Talks to the device API directly with an enrolled device's bearer
//! credential (through `curl`, plain HTTP on loopback), links an OS account with the person's MyDM
//! user name and password, creates the vault with a sync password and uploads a git login and an
//! environment variable through the real engine, so the items are sealed exactly as `mydm-sync`
//! seals them.
//!
//!   cargo run -p mdm-user-sync --example lab_seed -- <device url> <credential file> <os account>
//!       <username> <MyDM password file> <sync password file> <git password> <env value> [--list]
//!
//! With `LAB_SEED_BOOKMARKS=1` it also uploads a few shared bookmarks (`browser.bookmarks@1`, one
//! set for all browsers, including a `javascript:` one the phone must leave out), for the Android
//! read-only Chrome folder.
//!
//! With `--list` it uploads nothing and applies nothing: each kind on the server with its count
//! (`kind <provider> <n>`), to check what another device uploaded.

use anyhow::{bail, Context as _, Result};
use mdm_core::local::UserSyncStatus;
use mdm_core::user_sync::crypto::VaultHeader;
use mdm_core::user_sync::merge::Rule;
use mdm_core::user_sync::wire::*;
use mdm_user_sync::engine::Session;
use mdm_user_sync::providers::{env_tokens, git, Provider, VaultBacked};
use mdm_user_sync::transport::Transport;
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

struct Http {
    url: String,
    cred: String,
    account: String,
}

impl Http {
    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<(u16, Value)> {
        let mut c = Command::new("curl")
            .args(["-sS", "-X", method, "-w", "\n%{http_code}"])
            .args(["-H", &format!("Authorization: Bearer {}", self.cred)])
            .args([
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
            ])
            .arg(format!("{}{path}", self.url))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        if let Some(b) = &body {
            c.stdin
                .as_mut()
                .unwrap()
                .write_all(&serde_json::to_vec(b)?)?;
        }
        drop(c.stdin.take());
        let out = c.wait_with_output()?;
        let s = String::from_utf8_lossy(&out.stdout);
        let (b, code) = s.rsplit_once('\n').context("no status")?;
        Ok((
            code.trim().parse()?,
            serde_json::from_str(b).unwrap_or(Value::Null),
        ))
    }

    fn ok(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let (s, b) = self.call(method, path, body)?;
        if !(200..300).contains(&s) {
            bail!("{method} {path}: {s} {b}");
        }
        Ok(b)
    }

    fn q(&self) -> String {
        format!("os_account={}", self.account)
    }
}

impl Transport for Http {
    fn status(&mut self) -> Result<UserSyncStatus> {
        Ok(UserSyncStatus {
            enabled: true,
            setting: json!({}),
            os_account: self.account.clone(),
            device_id: None,
            platform: "linux".into(),
        })
    }
    fn link(&mut self, req: &LinkRequest) -> Result<LinkResponse> {
        let (_, b) = self.call(
            "POST",
            "/device/v1/user-sync/link",
            Some(serde_json::to_value(req)?),
        )?;
        Ok(serde_json::from_value(b)?)
    }
    fn get_vault(&mut self) -> Result<VaultResponse> {
        Ok(serde_json::from_value(self.ok(
            "GET",
            &format!("/device/v1/user-sync/vault?{}", self.q()),
            None,
        )?)?)
    }
    fn put_vault(&mut self, header: &VaultHeader, base: i64) -> Result<PutVaultResponse> {
        let b = json!({"os_account": self.account, "header": header, "base_header_version": base});
        Ok(serde_json::from_value(self.ok(
            "PUT",
            "/device/v1/user-sync/vault",
            Some(b),
        )?)?)
    }
    fn reset(&mut self) -> Result<()> {
        self.ok(
            "DELETE",
            &format!("/device/v1/user-sync/vault?{}", self.q()),
            None,
        )?;
        Ok(())
    }
    fn pull(&mut self, since: i64) -> Result<PullResponse> {
        let p = format!(
            "/device/v1/user-sync/items?{}&since={since}&limit=500",
            self.q()
        );
        Ok(serde_json::from_value(self.ok("GET", &p, None)?)?)
    }
    fn push(&mut self, header_version: i64, changes: Vec<Change>) -> Result<PushResponse> {
        let b = json!({"os_account": self.account, "header_version": header_version, "changes": changes});
        Ok(serde_json::from_value(self.ok(
            "POST",
            "/device/v1/user-sync/items",
            Some(b),
        )?)?)
    }
    fn wait(&mut self, _cursor: i64) -> Result<bool> {
        Ok(false)
    }
}

const BOOKMARKS: &str = "browser.bookmarks@1";

/// The lab's providers: git and variables, and shared bookmarks kept only in the store.
fn providers() -> Vec<Box<dyn Provider>> {
    let mut p = vec![git::provider(), env_tokens::provider()];
    if std::env::var_os("LAB_SEED_BOOKMARKS").is_some() {
        p.push(Box::new(VaultBacked {
            name: BOOKMARKS,
            rule: |_| Rule::NewerWins,
        }));
    }
    p
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let list = a.len() == 9 && a[8] == "--list";
    let [url, cred, account, user, pw, sync_pw, git_pw, env_value, ..] = &a[..] else {
        bail!("usage: lab_seed <url> <credential file> <account> <username> <password file> <sync password file> <git password> <env value>");
    };
    let read = |p: &str| -> Result<String> { Ok(std::fs::read_to_string(p)?.trim().to_string()) };
    let mut t = Http {
        url: url.clone(),
        cred: read(cred)?,
        account: account.clone(),
    };
    let l = t.link(&LinkRequest {
        os_account: account.clone(),
        username: Some(user.clone()),
        password: Some(read(pw)?),
        code: None,
    })?;
    if l.result != "ok" {
        bail!("link: {}", l.result);
    }
    let dir = std::env::temp_dir().join(format!("mydm-lab-seed-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let mut s = Session::open_in(t, Some(dir.clone()))?;
    if s.has_vault() {
        s.unlock(&read(sync_pw)?)?;
        if !list {
            // Take the server's items first, so a new value is a change and not a conflict.
            s.sync(&providers())?;
        }
    } else {
        s.create(&read(sync_pw)?, false)?;
    }
    if list {
        for (k, n) in s.remote_kinds()? {
            println!("kind {k} {n}");
        }
        let _ = std::fs::remove_dir_all(&dir);
        return Ok(());
    }
    let c = git::Cred::parse(&format!(
        "protocol=https\nhost=gitlab.example\nusername=ana\npassword={git_pw}\n"
    ));
    let mut m = s.local()?;
    m.entry(git::NAME.into())
        .or_default()
        .insert(c.key(), c.to_value());
    m.entry(env_tokens::NAME.into())
        .or_default()
        .insert("GITLAB_TOKEN".into(), json!({"value": env_value}));
    if std::env::var_os("LAB_SEED_BOOKMARKS").is_some() {
        let b = m.entry(BOOKMARKS.into()).or_default();
        let mark = |parent: &str, index: i64, title: &str, url: &str| json!({"type": "url", "parent": parent, "index": index, "title": title, "url": url, "added": "13380000000000000"});
        b.insert(
            "shared|default|lab1".into(),
            mark("root:toolbar", 0, "MyDM lab", "https://lab.example/"),
        );
        b.insert(
            "shared|default|work".into(),
            json!({"type": "folder", "parent": "root:toolbar", "index": 1, "title": "Work", "added": "13380000000000000"}),
        );
        b.insert(
            "shared|default|wiki".into(),
            mark("work", 0, "Team wiki", "https://wiki.example/"),
        );
        b.insert(
            "shared|default|other".into(),
            mark("root:other", 0, "Other site", "https://other.example/"),
        );
        b.insert(
            "shared|default|js".into(),
            mark("root:toolbar", 2, "Script", "javascript:alert(1)"),
        );
    }
    s.set_local(&m)?;
    let r = s.sync(&providers())?;
    println!("uploaded {}", r.uploaded);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
