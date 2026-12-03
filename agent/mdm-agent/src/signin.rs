// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! User sign-in with a MyDM account (PLAN.md, "User sign-in on enrolled devices and kiosk
//! hardening"; `mdm_core::user_signin`).
//!
//! The sign-in surfaces (the Windows credential provider in LogonUI, the Linux PAM module in the
//! display manager) hand the typed username and password to the service over a privileged local
//! socket (`agent_signin@1`): a 0600 root-owned Unix socket whose peer must be uid 0, or a named
//! pipe only SYSTEM can open. No user process can reach it.
//!
//! The service checks the held, verified policy for `desktop.user_signin@1`, asks the server
//! (`POST /device/v1/user-signin`, over the device's mTLS channel) and, on success, creates the
//! local account the server names (or updates its password) with the password the person typed:
//! through `Sys::run_input`, never as an argument; never logged or stored. Accounts it created are
//! remembered in `signin-accounts.json` (names and ids only), and it never touches an account it
//! didn't create. With the server unreachable it answers `offline` with the account this username
//! had here, so the surface lets the OS check the local password: devices keep working offline.

use crate::state::{write_private, State, Store};
use crate::sys::Sys;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use mdm_core::user_signin::{
    valid_account_name, AccountType, LocalOp, LocalRequest, LocalResponse, LocalResult,
    PasswordChangeRequest, Setting, SigninRequest, SigninResponse, SigninResult, LOCAL_VERSIONS,
    MAX_PASSWORD, SETTING_DESKTOP,
};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const ACCOUNTS_FILE: &str = "signin-accounts.json";

/// An account the sign-in created on this device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Created {
    pub account: String,
    pub end_user_id: uuid::Uuid,
    pub username: String,
    #[serde(default)]
    pub account_type: AccountType,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_signin_at: Option<DateTime<Utc>>,
}

pub fn accounts_path(dir: &Path) -> PathBuf {
    dir.join(ACCOUNTS_FILE)
}

pub fn load_accounts(dir: &Path) -> Vec<Created> {
    std::fs::read(accounts_path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_accounts(dir: &Path, list: &[Created]) -> Result<()> {
    write_private(&accounts_path(dir), &serde_json::to_vec_pretty(list)?)
}

/// The held policy's user sign-in setting, when it is on.
pub fn setting(st: &State, platform: Platform) -> Option<Setting> {
    let merged = crate::agent::held_merged(st, platform);
    merged
        .settings
        .iter()
        .find(|m| m.setting.setting_type == SETTING_DESKTOP)
        .and_then(|m| serde_json::from_value::<Setting>(m.setting.value.clone()).ok())
        .filter(|s| s.enabled)
}

/// Name for the GECOS field or Windows' full name: printable, no `:` `,` `'` or quotes, 64 chars.
fn safe_display(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !matches!(c, ':' | ',' | '\'' | '"' | '`' | '$' | '\\'))
        .take(64)
        .collect()
}

fn account_exists(sys: &dyn Sys, name: &str) -> bool {
    match sys.platform() {
        Platform::Windows => sys.run("net.exe", &["user", name]).is_ok_and(|o| o.ok()),
        _ => sys.run("id", &["-u", name]).is_ok_and(|o| o.ok()),
    }
}

fn check(o: crate::sys::Output, what: &str) -> Result<()> {
    if o.ok() {
        Ok(())
    } else {
        bail!("{what} failed ({}): {}", o.code, o.text())
    }
}

/// Create `name` (standard or administrator) with `password`, or set the password of an account
/// the sign-in made before. `ours`: the account is in `signin-accounts.json`. Refuses an existing
/// account that isn't ours.
pub fn ensure_account(
    sys: &dyn Sys,
    name: &str,
    display: &str,
    kind: AccountType,
    password: &str,
    ours: bool,
) -> Result<()> {
    if !valid_account_name(name) {
        bail!("`{name}` is not an account name the sign-in may use");
    }
    if password.is_empty() || password.len() > MAX_PASSWORD || password.contains(['\n', '\r']) {
        bail!("the password can't be used for a local account");
    }
    let exists = account_exists(sys, name);
    if exists && !ours {
        bail!("an account named `{name}` already exists on this device and wasn't made by MyDM");
    }
    let display = safe_display(display);
    let admin = kind == AccountType::Administrator;
    match sys.platform() {
        Platform::Windows => {
            // `name` is validated (a-z 0-9 _ -) and `display` stripped of quotes, so both are safe
            // inside single quotes. The password arrives on standard input.
            let group = if admin {
                "S-1-5-32-544"
            } else {
                "S-1-5-32-545"
            };
            let script = if exists {
                format!(
                    "$p = ConvertTo-SecureString ([Console]::In.ReadLine()) -AsPlainText -Force; \
                     Set-LocalUser -Name '{name}' -Password $p; \
                     Add-LocalGroupMember -SID '{group}' -Member '{name}' -ErrorAction SilentlyContinue"
                )
            } else {
                format!(
                    "$p = ConvertTo-SecureString ([Console]::In.ReadLine()) -AsPlainText -Force; \
                     New-LocalUser -Name '{name}' -FullName '{display}' -Password $p -PasswordNeverExpires \
                     -Description 'MyDM account' | Out-Null; \
                     Add-LocalGroupMember -SID '{group}' -Member '{name}'"
                )
            };
            let o = sys.run_input(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &script],
                format!("{password}\r\n").as_bytes(),
            )?;
            check(o, "setting up the account")
        }
        _ => {
            if !exists {
                let comment = format!("{display},,,,MyDM");
                check(
                    sys.run("useradd", &["-m", "-s", "/bin/bash", "-c", &comment, name])?,
                    "useradd",
                )?;
            }
            if admin {
                let group = if sys.run("getent", &["group", "sudo"]).is_ok_and(|o| o.ok()) {
                    "sudo"
                } else {
                    "wheel"
                };
                check(sys.run("usermod", &["-aG", group, name])?, "usermod")?;
            }
            let o = sys.run_input("chpasswd", &[], format!("{name}:{password}\n").as_bytes())?;
            check(o, "chpasswd")
        }
    }
}

/// Answer one request from a sign-in surface.
pub async fn answer(store: &Store, sys: &dyn Sys, line: &str) -> LocalResponse {
    let req: LocalRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(_) => {
            return LocalResponse::new(LOCAL_VERSIONS[0], LocalResult::Unknown)
                .message("not a request")
        }
    };
    if !LOCAL_VERSIONS.contains(&req.v) {
        let mut r = LocalResponse::new(LOCAL_VERSIONS[0], LocalResult::Unknown).message("version");
        r.versions = LOCAL_VERSIONS.to_vec();
        return r;
    }
    let v = req.v;
    let st = match store.load() {
        Ok(Some(st)) => st,
        _ => return LocalResponse::new(v, LocalResult::NotEnabled),
    };
    // Offline kiosk exit (crate::kiosk_unlock): independent of the sign-in setting.
    if matches!(req.op, LocalOp::UnlockChallenge | LocalOp::Unlock) {
        let Some(minutes) = crate::kiosk_unlock::exit_minutes(&st, sys.platform()) else {
            return LocalResponse::new(v, LocalResult::NotEnabled);
        };
        let now = Utc::now();
        if req.op == LocalOp::UnlockChallenge {
            return crate::kiosk_unlock::challenge(&store.dir, &st, v, now);
        }
        let r = crate::kiosk_unlock::unlock(
            &store.dir,
            &st,
            minutes,
            req.challenge.as_deref().unwrap_or_default(),
            req.code.as_deref().unwrap_or_default(),
            v,
            now,
        );
        if r.result == LocalResult::Unlocked {
            // Take the kiosk off now rather than at the next round.
            // Take the kiosk off now, from the held policy (works offline).
            let plugins = crate::plugins::all();
            if let Err(e) = crate::agent::enforce_offline(store, sys, &plugins) {
                tracing::warn!(error = %format!("{e:#}"), "applying the kiosk pause failed; the next round does it");
            }
        }
        return r;
    }
    let Some(setting) = setting(&st, sys.platform()) else {
        return LocalResponse::new(v, LocalResult::NotEnabled);
    };
    if !offered(&store.dir) {
        // A person's account exists: from now on the OS's own sign-in.
        return LocalResponse::new(v, LocalResult::NotEnabled);
    }
    match req.op {
        LocalOp::Status => {
            let mut r = LocalResponse::new(v, LocalResult::Status);
            r.enabled = true;
            r
        }
        LocalOp::Signin => match signin(store, sys, &st, &setting, &req).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "user sign-in failed");
                LocalResponse::new(v, LocalResult::Failed).message(
                    "The account couldn't be set up on this device. Ask your administrator.",
                )
            }
        },
        LocalOp::ChangePassword => match change_password(store, sys, &st, &req).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "password change failed");
                LocalResponse::new(v, LocalResult::Failed)
                    .message("The password couldn't be changed. Try again later.")
            }
        },
        LocalOp::UnlockChallenge | LocalOp::Unlock => LocalResponse::new(v, LocalResult::Unknown),
        LocalOp::Unknown => {
            LocalResponse::new(v, LocalResult::Unknown).message("unknown operation")
        }
    }
}

/// The account a username had on this device, for offline sign-in.
fn known_account(dir: &Path, username: &str) -> Option<String> {
    load_accounts(dir)
        .into_iter()
        .find(|c| c.username.eq_ignore_ascii_case(username))
        .map(|c| c.account)
}

/// Settings of the last round that aren't done yet: pending or failed (apps still installing, a
/// hardening setting that didn't apply). The sign-in setting itself doesn't count.
pub fn open_settings(st: &State) -> Vec<String> {
    use mdm_core::policy::SettingState;
    st.last_settings
        .iter()
        .filter(|s| matches!(s.state, SettingState::Pending | SettingState::Failed))
        .filter(|s| s.setting_type != SETTING_DESKTOP)
        .map(|s| format!("{} {}", s.setting_type, s.id))
        .collect()
}

/// Rounds until every setting is applied, at most `SETUP_ROUNDS`. `Err` lists what is still open.
async fn set_up(store: &Store, sys: &dyn Sys) -> std::result::Result<(), Vec<String>> {
    let plugins = crate::plugins::all();
    let mut open = vec![];
    for _ in 0..SETUP_ROUNDS {
        if let Err(e) = crate::agent::round(store, sys, &plugins).await {
            tracing::warn!(error = %format!("{e:#}"), "first sign-in: setup round failed");
        }
        open = match store.load() {
            Ok(Some(st)) => open_settings(&st),
            _ => vec!["the device's state".into()],
        };
        if open.is_empty() {
            return Ok(());
        }
    }
    Err(open)
}

/// Rounds the first sign-in runs before it gives up (large app downloads finish in later ones).
const SETUP_ROUNDS: usize = 3;

/// Whether the sign-in is still offered: only while it hasn't provisioned an account on this
/// device (owner, 1 Dec 2026: "deploy this only if no user account provisioned").
pub fn offered(dir: &Path) -> bool {
    load_accounts(dir).is_empty()
}

/// The typed name is an existing local account that the sign-in didn't create.
fn local_account_not_ours(dir: &Path, sys: &dyn Sys, username: &str) -> bool {
    let plain = !username.is_empty()
        && username.len() <= 64
        && !username.starts_with('-')
        && !username.contains('@')
        && !username
            .chars()
            .any(|c| c.is_whitespace() || c.is_control());
    plain
        && account_exists(sys, username)
        && !load_accounts(dir)
            .iter()
            .any(|c| c.account.eq_ignore_ascii_case(username))
}

fn from_server(v: u32, r: &SigninResponse) -> LocalResponse {
    let result = match r.result {
        SigninResult::Ok => LocalResult::Ok,
        SigninResult::MustChange => LocalResult::MustChange,
        SigninResult::BadCredentials => LocalResult::BadCredentials,
        SigninResult::Locked => LocalResult::Locked,
        SigninResult::NotAllowed => LocalResult::NotAllowed,
        SigninResult::PasswordRejected => LocalResult::PasswordRejected,
        SigninResult::Unknown => LocalResult::Unknown,
    };
    let mut out = LocalResponse::new(v, result);
    out.message = r.message.clone();
    out.password_min_length = r.password_min_length;
    out.retry_after_secs = r.retry_after_secs;
    out
}

async fn signin(
    store: &Store,
    sys: &dyn Sys,
    st: &State,
    _setting: &Setting,
    req: &LocalRequest,
) -> Result<LocalResponse> {
    let v = req.v;
    if local_account_not_ours(&store.dir, sys, &req.username) {
        // Someone signing in to an account of the device itself (an admin's own account): its
        // password must never go to the server. The surface steps aside for the OS's own check.
        return Ok(LocalResponse::new(v, LocalResult::NotEnabled));
    }
    let key = store.key_of(st)?;
    let client = crate::net::client_for(st, key.as_deref())?;
    let body = SigninRequest {
        username: req.username.clone(),
        password: req.password.clone(),
        new_password: req.new_password.clone(),
    };
    let path = format!("/device/v1{}", mdm_core::user_signin::SIGNIN_PATH);
    let resp = match client.post(&path, &body).await {
        Ok(r) if r.status.is_success() => r,
        Ok(r) if r.status == reqwest::StatusCode::NOT_FOUND => {
            // An older server without user sign-in.
            return Ok(LocalResponse::new(v, LocalResult::NotEnabled));
        }
        Ok(r) => bail!("the server answered {}", r.status),
        Err(e) => {
            tracing::info!(error = %format!("{e:#}"), "user sign-in: server unreachable");
            let mut r = LocalResponse::new(v, LocalResult::Offline);
            r.account = known_account(&store.dir, &req.username);
            return Ok(r);
        }
    };
    let answer: SigninResponse = resp.json().context("reading the sign-in answer")?;
    let mut out = from_server(v, &answer);
    if answer.result != SigninResult::Ok {
        return Ok(out);
    }
    let (Some(user), Some(account)) = (answer.user, answer.account) else {
        bail!("the server's answer names no account");
    };
    // First sign-in: the device is fully set up (every app installed, all hardening applied)
    // before the account exists (owner, 1 Dec 2026).
    if let Err(open) = set_up(store, sys).await {
        let mut r = LocalResponse::new(v, LocalResult::Failed);
        r.message = Some(format!(
            "Your device is still being set up ({}). Try again in a few minutes.",
            open.join(", ")
        ));
        return Ok(r);
    }
    // The password the account gets: the new one when the person just replaced a one-time one.
    let password = req.new_password.as_deref().unwrap_or(&req.password);
    let mut list = load_accounts(&store.dir);
    let ours = list.iter().any(|c| c.account == account.name);
    ensure_account(
        sys,
        &account.name,
        &user.display_name,
        account.account_type,
        password,
        ours,
    )?;
    let now = Utc::now();
    match list.iter_mut().find(|c| c.account == account.name) {
        Some(c) => {
            c.last_signin_at = Some(now);
            c.account_type = account.account_type;
            c.username = user.username.clone();
        }
        None => list.push(Created {
            account: account.name.clone(),
            end_user_id: user.id,
            username: user.username.clone(),
            account_type: account.account_type,
            created_at: now,
            last_signin_at: Some(now),
        }),
    }
    save_accounts(&store.dir, &list)?;
    tracing::info!(account = %account.name, "user signed in with a MyDM account");
    out.account = Some(account.name);
    out.display_name = Some(user.display_name);
    Ok(out)
}

async fn change_password(
    store: &Store,
    sys: &dyn Sys,
    st: &State,
    req: &LocalRequest,
) -> Result<LocalResponse> {
    let v = req.v;
    let Some(new) = req.new_password.as_deref() else {
        return Ok(LocalResponse::new(v, LocalResult::Unknown).message("`new_password` is missing"));
    };
    let Some(account) = known_account(&store.dir, &req.username) else {
        return Ok(LocalResponse::new(v, LocalResult::NotAllowed)
            .message("You have no MyDM account on this device."));
    };
    let key = store.key_of(st)?;
    let client = crate::net::client_for(st, key.as_deref())?;
    let body = PasswordChangeRequest {
        username: req.username.clone(),
        old_password: req.password.clone(),
        new_password: new.to_string(),
    };
    let path = format!("/device/v1{}", mdm_core::user_signin::PASSWORD_PATH);
    let resp = match client.post(&path, &body).await {
        Ok(r) if r.status.is_success() => r,
        Ok(r) => bail!("the server answered {}", r.status),
        Err(_) => {
            // Offline: a password change must reach MyDM, or the two would drift apart.
            return Ok(LocalResponse::new(v, LocalResult::Offline)
                .message("Your password can only be changed while the device is connected."));
        }
    };
    let answer: SigninResponse = resp.json()?;
    let out = from_server(v, &answer);
    if answer.result == SigninResult::Ok {
        let list = load_accounts(&store.dir);
        let kind = list
            .iter()
            .find(|c| c.account == account)
            .map(|c| c.account_type)
            .unwrap_or_default();
        ensure_account(sys, &account, "", kind, new, true)?;
    }
    Ok(out)
}

/// The Linux kiosk's offline unlock console (tty6, `mdm-agent kiosk-unlock`): shows the device ID
/// and a challenge, reads the code IT reads back, and asks the service. Never starts anything else;
/// systemd starts it again when it ends.
#[cfg(unix)]
pub fn unlock_console() -> Result<()> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    let ask =
        |op: LocalOp, challenge: Option<String>, code: Option<String>| -> Option<LocalResponse> {
            let mut s = UnixStream::connect(address()).ok()?;
            s.set_read_timeout(Some(std::time::Duration::from_secs(120)))
                .ok()?;
            let mut line = serde_json::to_string(&LocalRequest {
                v: LOCAL_VERSIONS[0],
                op,
                username: String::new(),
                password: String::new(),
                new_password: None,
                challenge,
                code,
            })
            .ok()?;
            line.push('\n');
            s.write_all(line.as_bytes()).ok()?;
            let mut answer = String::new();
            BufReader::new(s).read_line(&mut answer).ok()?;
            serde_json::from_str(answer.trim()).ok()
        };
    let stdin = std::io::stdin();
    loop {
        print!("\x1b[2J\x1b[H");
        println!("MyDM kiosk: offline unlock\n");
        let r = ask(LocalOp::UnlockChallenge, None, None);
        let Some(r) = r
            .as_ref()
            .filter(|r| r.result == LocalResult::Challenge)
            .cloned()
        else {
            match r.map(|r| (r.result, r.retry_after_secs)) {
                Some((LocalResult::Locked, Some(s))) => {
                    println!(
                        "Too many wrong codes. Try again in {} minutes.",
                        s.div_ceil(60)
                    )
                }
                Some((LocalResult::NotEnabled, _)) => {
                    println!("Offline exit isn't turned on for this kiosk.")
                }
                _ => println!("The MyDM service isn't answering. Try again shortly."),
            }
            std::thread::sleep(std::time::Duration::from_secs(30));
            continue;
        };
        let challenge = r.challenge.unwrap_or_default();
        println!("Read these to IT. They create an \"Exit kiosk\" code in the MyDM console.\n");
        println!("  Device ID:  {}", r.device_id.unwrap_or_default());
        println!(
            "  Challenge:  {} {}\n",
            &challenge[..4.min(challenge.len())],
            &challenge[4.min(challenge.len())..]
        );
        print!("Code (8 digits, Enter for a new challenge): ");
        let _ = std::io::stdout().flush();
        let mut code = String::new();
        if stdin.lock().read_line(&mut code).unwrap_or(0) == 0 {
            // No terminal: systemd starts the console again.
            return Ok(());
        }
        let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
        if code.is_empty() {
            continue;
        }
        match ask(LocalOp::Unlock, Some(challenge), Some(code)) {
            Some(r) if r.result == LocalResult::Unlocked => {
                let until = r
                    .suspended_until
                    .map(|u| u.with_timezone(&chrono::Local).format("%H:%M").to_string())
                    .unwrap_or_default();
                println!(
                    "\nThe kiosk is paused until {until}. Sign out of the kiosk (or restart) and sign in as an administrator; Ctrl+Alt+F1 goes back to the screen."
                );
            }
            Some(r) if r.result == LocalResult::Locked => {
                println!("\nToo many wrong codes. Wait and try again.")
            }
            _ => println!("\nThat code isn't right for this challenge. A new challenge follows."),
        }
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
}

#[cfg(not(unix))]
pub fn unlock_console() -> Result<()> {
    anyhow::bail!("the unlock console is for Linux kiosks; Windows uses the Admin unlock tile on the sign-in screen")
}

/// Longest request line (username and two passwords fit easily).
const MAX_LINE: usize = 2048;
/// A connection with no request for this long is closed.
const IDLE: std::time::Duration = std::time::Duration::from_secs(120);

/// Where the socket is: `MDM_SIGNIN_SOCKET` (tests, lab runs), else the platform default.
pub fn address() -> String {
    std::env::var("MDM_SIGNIN_SOCKET")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if cfg!(windows) {
                mdm_core::user_signin::LOCAL_PIPE_NAME.to_string()
            } else {
                mdm_core::user_signin::LOCAL_SOCKET_PATH.to_string()
            }
        })
}

/// Serve one connection: a request per line, an answer per line. Requests are answered one at a
/// time per connection; the surfaces open one connection per sign-in.
async fn conversation<S>(dir: PathBuf, stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let store = Store::new(dir);
    let sys = crate::sys::OsSys::new();
    let (r, mut w) = tokio::io::split(stream);
    let mut r = BufReader::new(r).take_limit();
    loop {
        let mut line = String::new();
        let n = match tokio::time::timeout(IDLE, r.read_line(&mut line)).await {
            Ok(Ok(n)) => n,
            _ => return,
        };
        if n == 0 || line.len() > MAX_LINE {
            return;
        }
        let resp = answer(&store, &sys, line.trim()).await;
        // The request held a password: overwrite our copy of the line before it is freed.
        zero(&mut line);
        let mut out = match serde_json::to_vec(&resp) {
            Ok(o) => o,
            Err(_) => return,
        };
        out.push(b'\n');
        if w.write_all(&out).await.is_err() || w.flush().await.is_err() {
            return;
        }
    }
}

/// Reads stop at `MAX_LINE` bytes, so a client can't make the service buffer without limit.
trait TakeLimit: Sized {
    fn take_limit(self) -> tokio::io::BufReader<tokio::io::Take<Self>>;
}
impl<R: tokio::io::AsyncRead + Unpin> TakeLimit for tokio::io::BufReader<R> {
    fn take_limit(self) -> tokio::io::BufReader<tokio::io::Take<Self>> {
        use tokio::io::AsyncReadExt;
        tokio::io::BufReader::new(self.take((MAX_LINE as u64) * 4))
    }
}

fn zero(s: &mut String) {
    // SAFETY: writing zero bytes keeps the string valid UTF-8.
    unsafe { s.as_bytes_mut().iter_mut().for_each(|b| *b = 0) };
    s.clear();
}

/// Serve on a thread of its own (a first sign-in runs whole sync rounds, whose futures stay on one
/// thread), setting the listener up again when it fails.
pub fn spawn(dir: PathBuf) {
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                tracing::warn!(error = %e, "sign-in socket: no runtime");
                return;
            }
        };
        tokio::task::LocalSet::new().block_on(&rt, serve(dir));
    });
}

async fn serve(dir: PathBuf) {
    let addr = address();
    let mut wait = std::time::Duration::from_secs(5);
    loop {
        if let Err(e) = serve_at(dir.clone(), addr.clone()).await {
            tracing::warn!(error = %format!("{e:#}"), "sign-in socket failed; serving again shortly");
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(std::time::Duration::from_secs(60));
    }
}

/// Linux: a 0600 socket in the root-owned `/run/mdm`, and only uid 0 peers are answered (the PAM
/// module runs inside the display manager or `login`, as root).
#[cfg(unix)]
pub async fn serve_at(dir: PathBuf, path: String) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let p = Path::new(&path);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(p);
    let listener = tokio::net::UnixListener::bind(p).with_context(|| format!("binding {path}"))?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
    let only_root = std::env::var("MDM_SIGNIN_SOCKET").is_err();
    tracing::info!(socket = %path, "sign-in socket listening");
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let uid = stream.peer_cred().ok().map(|c| c.uid());
        if only_root && uid != Some(0) {
            tracing::warn!(?uid, "sign-in socket: refused a caller that isn't root");
            continue;
        }
        let dir = dir.clone();
        tokio::task::spawn_local(async move {
            conversation(dir, stream).await;
            drop(permit);
        });
    }
}

/// Windows: a pipe only SYSTEM may open (the credential provider runs in LogonUI as SYSTEM);
/// remote clients refused.
#[cfg(windows)]
pub async fn serve_at(dir: PathBuf, name: String) -> Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let sddl = if std::env::var("MDM_SIGNIN_SOCKET").is_ok() {
        // Tests and lab runs: also the account running them.
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"
    } else {
        "D:P(A;;GA;;;SY)"
    };
    let sa = crate::local::win::SecurityAttributes::with_sddl(sddl)?;
    let create = |first: bool| unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(&name, sa.as_ptr())
    };
    let mut server = create(true).with_context(|| format!("creating the pipe {name}"))?;
    tracing::info!(pipe = %name, "sign-in pipe listening");
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    loop {
        let permit = slots.clone().acquire_owned().await?;
        if server.connect().await.is_err() {
            server = create(false)?;
            continue;
        }
        let client = server;
        server = create(false)?;
        let dir = dir.clone();
        tokio::task::spawn_local(async move {
            conversation(dir, client).await;
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn linux_account_is_made_with_the_password_on_stdin() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("id -u jane", 1, "");
        ensure_account(
            &sys,
            "jane",
            "Jane: Doe",
            AccountType::Standard,
            "s3cret pass",
            false,
        )
        .unwrap();
        let ran = sys.ran();
        assert!(
            ran.iter()
                .any(|r| r == "useradd -m -s /bin/bash -c Jane Doe,,,,MyDM jane"),
            "{ran:?}"
        );
        assert!(
            !ran.iter().any(|r| r.contains("s3cret")),
            "password on a command line: {ran:?}"
        );
        assert!(!ran.iter().any(|r| r.starts_with("usermod")));
    }

    #[test]
    fn an_existing_account_not_made_by_mydm_is_refused() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("id -u jane", 0, "1000");
        let e = ensure_account(
            &sys,
            "jane",
            "",
            AccountType::Standard,
            "pw-1234567890",
            false,
        )
        .unwrap_err();
        assert!(format!("{e}").contains("wasn't made by MyDM"));
        assert!(!sys.ran().iter().any(|r| r.starts_with("chpasswd")));
        // Reserved names never.
        assert!(ensure_account(&sys, "root", "", AccountType::Standard, "pw", true).is_err());
    }

    #[test]
    fn windows_admin_goes_into_administrators() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("net.exe user ann", 2, "");
        ensure_account(
            &sys,
            "ann",
            "Ann 'A'",
            AccountType::Administrator,
            "pw-1234567890",
            false,
        )
        .unwrap();
        let ran = sys.ran();
        let ps = ran
            .iter()
            .find(|r| r.starts_with("powershell.exe"))
            .unwrap();
        assert!(
            ps.contains("New-LocalUser -Name 'ann' -FullName 'Ann A'"),
            "{ps}"
        );
        assert!(ps.contains("S-1-5-32-544"));
        assert!(!ps.contains("pw-1234567890"));
    }

    #[test]
    fn passwords_with_newlines_are_refused() {
        let sys = FakeSys::new(Platform::Linux);
        assert!(
            ensure_account(&sys, "jane", "", AccountType::Standard, "a\nroot:x", false).is_err()
        );
    }
}
