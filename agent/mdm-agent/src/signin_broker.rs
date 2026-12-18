// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydm-agent enroll --signin`: enrollment for the person who signs in through the sign-in
//! broker (contract §34; docs/design/identity-sso-and-sign-in-security.md, "Device enrollment").
//!
//! The agent asks the server for a sign-in request with the enrollment token, then shows the
//! page's address, its code and a QR code in the terminal. On a desktop it also opens the page in
//! the browser, with a loopback address the page sends the browser back to after the decision,
//! which makes the agent poll at once. It polls until the request is approved (the answer
//! carries the one-time ticket), denied or expired. The ticket then replaces the token in the
//! enrollment. Nothing from the identity provider reaches the device.

use crate::net::{Client, Tls};
use anyhow::{bail, Context, Result};
use mdm_core::api::{SigninRequestCreate, SigninRequestCreated, SigninRequestStatus};
use mdm_core::signin::display_code;
use mdm_core::Platform;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// What the device says about itself; the enrollment must say the same.
pub struct Device<'a> {
    pub platform: Platform,
    pub hostname: Option<&'a str>,
    pub os_version: Option<&'a str>,
    pub serial: Option<&'a str>,
}

/// A QR code of `text` for a terminal: dark modules on white with a quiet zone (ANSI colours,
/// two modules per character cell).
pub fn terminal_qr(text: &str) -> Result<String> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L)
        .context("making the QR code")?;
    let w = code.width() as i32;
    let colors = code.to_colors();
    let dark = |x: i32, y: i32| {
        x >= 0 && y >= 0 && x < w && y < w && colors[(y * w + x) as usize] == qrcode::Color::Dark
    };
    const QUIET: i32 = 4;
    let mut out = String::new();
    let mut y = -QUIET;
    while y < w + QUIET {
        out.push_str("\x1b[30;47m");
        for x in -QUIET..w + QUIET {
            out.push(match (dark(x, y), dark(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push_str("\x1b[0m\n");
        y += 2;
    }
    Ok(out)
}

/// Open `url` in the signed-in person's browser, where there is a desktop. Best effort.
fn open_browser(url: &str) -> bool {
    #[cfg(windows)]
    {
        std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
            .is_ok()
    }
    #[cfg(not(windows))]
    {
        let desktop =
            std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
        desktop
            && std::process::Command::new("xdg-open")
                .arg(url)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .is_ok()
    }
}

/// Listen on the loopback for the browser coming back after the decision; each visit wakes the
/// poll loop. Returns the address for `redirect_uri`.
async fn loopback(wake: Arc<tokio::sync::Notify>) -> Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await;
            let body = "<!doctype html><meta charset=utf-8><title>MyDM</title>\
                        <p>Done. You can close this window; the device continues by itself.</p>";
            let _ = s
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                         Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
            wake.notify_one();
        }
    });
    Ok(format!("http://127.0.0.1:{port}/mydm-signin"))
}

/// Ask for a sign-in request with the enrollment `token`, show it, and wait for the ticket.
pub async fn enrollment_ticket(
    server: &str,
    roots: Option<&[String]>,
    token: &str,
    dev: &Device<'_>,
    try_browser: bool,
) -> Result<String> {
    let tls = || {
        roots.map(|r| Tls {
            roots: r,
            revoked: crate::net::NO_REVOKED,
            identity: None,
        })
    };
    let client = Client::new(server, tls(), None)?;
    let wake = Arc::new(tokio::sync::Notify::new());
    let redirect_uri = if try_browser {
        Some(loopback(wake.clone()).await?)
    } else {
        None
    };
    let created: SigninRequestCreated = client
        .post(
            "/device/v1/enroll/signin-requests",
            &SigninRequestCreate {
                purpose: "enroll".into(),
                enrollment_token: Some(token.trim().to_string()),
                platform: Some(dev.platform),
                hostname: dev.hostname.map(String::from),
                os_version: dev.os_version.map(String::from),
                serial: dev.serial.map(String::from),
                redirect_uri,
            },
        )
        .await?
        .ok()
        .context("asking for a sign-in request")?
        .json()?;
    let poll_key = created
        .poll_key
        .clone()
        .context("the server sent no poll key")?;
    println!();
    println!("To enroll this device, sign in with your organisation account at:");
    println!();
    println!("    {}", created.url);
    println!();
    println!(
        "Code: {}  (check that the page shows the same code)",
        display_code(&created.code)
    );
    println!();
    if let Ok(qr) = terminal_qr(&created.url) {
        print!("{qr}");
    }
    if try_browser && open_browser(&created.url) {
        println!("The page opened in your browser.");
    }
    println!(
        "Waiting for the sign-in (the code expires at {} UTC)…",
        created.expires_at.format("%H:%M")
    );
    let poller = Client::new(server, tls(), Some(poll_key))?;
    let path = format!("/device/v1/enroll/signin-requests/{}", created.id);
    let interval = Duration::from_secs(u64::from(created.interval_secs.clamp(1, 30)));
    loop {
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = wake.notified() => {}
        }
        let s: SigninRequestStatus = match poller.get(&path, None).await {
            Ok(r) if r.status.is_success() => r.json()?,
            Ok(r) => {
                r.ok().context("checking the sign-in request")?;
                continue;
            }
            // A network hiccup: try again at the next tick.
            Err(_) => continue,
        };
        match s.status.as_str() {
            "approved" => match s.ticket {
                Some(t) => {
                    if let Some(u) = &s.user {
                        println!(
                            "Signed in as {}.",
                            u.upn.as_deref().unwrap_or(&u.display_name)
                        );
                    }
                    return Ok(t);
                }
                None => bail!(
                    "the sign-in was approved but its ticket was already collected; start again"
                ),
            },
            "denied" => bail!("the sign-in was denied"),
            "expired" => bail!("the sign-in code expired; start again"),
            "used" => bail!("the sign-in was already used; start again"),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn qr_has_a_white_quiet_zone() {
        let q = super::terminal_qr("https://mdm.example/s/ABCDEFGH").unwrap();
        let first = q.lines().next().unwrap();
        assert!(first.starts_with("\x1b[30;47m"));
        assert!(first.trim_start_matches("\x1b[30;47m").starts_with("    "));
        assert!(q.contains('█') || q.contains('▀'));
    }
}
