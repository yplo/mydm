// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydmctl login --sso`: signs in through the web console, in whatever way the person signs in there
//! (identity provider, password, security key). It shows an address and a code, the person approves in
//! the console, and it collects a console session with a secret that never leaves this process
//! (docs/design/role-based-access-control-for-admins.md, "Build spec: signing in the command line").

use super::*;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const START: &str = "/api/v1/auth/command-line";
const COLLECT: &str = "/api/v1/auth/command-line/token";
/// Give up after this long whatever the server says (a request lives 10 minutes there).
const GIVE_UP: Duration = Duration::from_secs(15 * 60);

/// Ask for a sign-in, wait for the approval and return the session with the time it ends.
pub(super) async fn sign_in(anon: &Client, browser: bool) -> Result<(String, Option<String>)> {
    let verifier = mdm_core::secrets::generate_secret("mdmcli");
    let r = anon
        .post(
            START,
            &json!({
                "verifier_sha256": mdm_core::secrets::sha256_hex(verifier.as_bytes()),
                "hostname": hostname(),
                "system": format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
                "version": env!("CARGO_PKG_VERSION"),
            }),
        )
        .await
        .map_err(|e| match e.downcast_ref::<ApiError>() {
            Some(a) if a.status.as_u16() == 404 => {
                anyhow!("this server is too old for `mydmctl login --sso`: sign in with a password or an API token")
            }
            _ => e,
        })?;
    let (Some(id), Some(code)) = (r["id"].as_str(), r["code"].as_str()) else {
        bail!("the server sent no sign-in request");
    };
    let page = page(r["console_url"].as_str(), anon.server(), code)?;
    let interval = Duration::from_secs(r["interval_secs"].as_u64().unwrap_or(3).clamp(1, 30));
    eprintln!("Open this address, sign in to the console and approve the command line:");
    eprintln!();
    eprintln!("  {page}");
    eprintln!();
    eprintln!("The page must show this code: {code}");
    if browser && open_browser(page.as_str()) {
        eprintln!("(Your browser should open by itself.)");
    }
    eprintln!("Waiting for the approval (Ctrl+C to stop) …");

    let started = Instant::now();
    let ask = json!({"id": id, "verifier": verifier});
    while started.elapsed() < GIVE_UP {
        tokio::time::sleep(interval).await;
        let s = match anon.post(COLLECT, &ask).await {
            Ok(s) => s,
            // The connection failed, or the server is busy or restarting: ask again.
            Err(e)
                if e.downcast_ref::<ApiError>()
                    .is_none_or(|a| a.status.is_server_error() || a.status.as_u16() == 429) =>
            {
                continue
            }
            Err(e) => return Err(e),
        };
        match s["status"].as_str() {
            Some("pending") => {}
            Some("approved") => {
                let t = s["token"]
                    .as_str()
                    .ok_or_else(|| anyhow!("the server sent no session"))?;
                return Ok((t.to_string(), s["expires_at"].as_str().map(str::to_string)));
            }
            Some("denied") => {
                return Err(ApiError {
                    status: reqwest::StatusCode::FORBIDDEN,
                    code: "denied".into(),
                    message: "the sign-in was denied in the console".into(),
                }
                .into())
            }
            Some("used") => bail!("this sign-in was collected already: run the command again"),
            Some("expired") => break,
            _ => bail!("the server's answer is not understood: a newer mydmctl may be needed"),
        }
    }
    bail!("nobody approved the sign-in in time: run the command again")
}

/// The approval page: at the console's own address, or at the server's when it names none.
fn page(console: Option<&str>, server: &url::Url, code: &str) -> Result<url::Url> {
    let mut u = match console {
        Some(c) => url::Url::parse(c).context("the server's console address")?,
        None => server.clone(),
    };
    if !matches!(u.scheme(), "https" | "http") {
        bail!("the server's console address is not a web address: {u}");
    }
    // After the `#`, so opening the page doesn't send the code to any server.
    u.set_fragment(Some(&format!("/command-line/{code}")));
    Ok(u)
}

/// This computer's name, for the person to recognise it on the approval page.
fn hostname() -> Option<String> {
    let name = if cfg!(windows) {
        std::env::var("COMPUTERNAME").ok()
    } else {
        std::fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .or_else(|| {
                let o = Command::new("hostname").output().ok()?;
                o.status
                    .success()
                    .then(|| String::from_utf8_lossy(&o.stdout).into_owned())
            })
    }?;
    let name: String = name.trim().chars().take(200).collect();
    (!name.is_empty()).then_some(name)
}

/// Open `url` in this desktop's browser. Not over SSH: the browser would open where nobody looks.
fn open_browser(url: &str) -> bool {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    if set("SSH_CONNECTION") || set("SSH_TTY") {
        return false;
    }
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else if cfg!(target_os = "macos") {
        Command::new("open")
    } else if set("DISPLAY") || set("WAYLAND_DISPLAY") {
        Command::new("xdg-open")
    } else {
        return false;
    };
    cmd.arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_stays_behind_the_hash() {
        let server = url::Url::parse("https://10.0.0.5:8443/").unwrap();
        let p = |c| page(c, &server, "ABCD-EFGH").map(|u| u.to_string());
        assert_eq!(
            p(None).unwrap(),
            "https://10.0.0.5:8443/#/command-line/ABCD-EFGH"
        );
        assert_eq!(
            p(Some("https://mdm.example")).unwrap(),
            "https://mdm.example/#/command-line/ABCD-EFGH"
        );
        assert!(p(Some("file:///c:/x.exe")).is_err());
    }
}
