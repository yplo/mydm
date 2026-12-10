// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Silent single sign-on, the agent's part (contract §41;
//! docs/design/identity-sso-and-sign-in-security.md, "Silent SSO on managed devices
//! (device-bound)" and "The OS sign-in starts the SSO session").
//!
//! The person's tray asks over the local socket (`sso_status`); the agent names the account and
//! the OS session from the connection and the OS, never from the request, and tells the server
//! that this account is signed in. The server decides whose account it is. The agent then keeps
//! that SSO session as long as the OS session is there: a check every 15 seconds ends it when the
//! person signs out of the OS or another user takes the screen, and every sync round keeps it
//! alive. Endings that can't be delivered wait in `device-sso.json` and go first next time.
//!
//! Factors: right after a code or security key was accepted at the OS sign-in, the same proof goes
//! to the server, which checks it itself (`/device/v1/sso/factor`). When it can't (offline), the
//! agent says only that the device checked one, and how long ago. Codes are never stored.
//!
//! Private keys never come here: the tray makes them in the person's own key store and hands over
//! a certificate request.

use crate::kiosk_unlock::Mono;
use crate::net::Client;
use crate::state::{write_private, State, Store};
use crate::sys::{OsSession, Sys};
use anyhow::{Context, Result};
use mdm_core::device_sso::{
    self as wire, CertificateRequest, CertificateResponse, ChallengeRequest, ChallengeResponse,
    EndReason, FactorProof, FactorResult, KeyProtection, SessionEnd, SessionRequest,
    SessionResponse, SessionState, Setting, TrayStatus,
};
use mdm_core::policy::MergedPolicy;
use mdm_core::signin_factor::Surface;
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use uuid::Uuid;

const FILE: &str = "device-sso.json";
/// A live session is asked about again after this long (the tray asks more often).
const FRESH_ACTIVE_SECS: u64 = 300;
/// Anything else sooner: the admin may just have linked the account.
const FRESH_OTHER_SECS: u64 = 60;
/// The server answers these quickly or not at all; a person is waiting.
const WAIT: Duration = Duration::from_secs(10);
/// A challenge for a security key: the person is at the sign-in screen.
const CHALLENGE_WAIT: Duration = Duration::from_secs(3);
/// Endings kept for later at most.
const MAX_ENDS: usize = 50;
/// A factor counts for an OS session that started at most this long after it.
const FACTOR_BEFORE_SECS: u64 = 10 * 60;
/// How often OS sessions are looked at.
pub const EVERY: Duration = Duration::from_secs(15);

static FILE_LOCK: Mutex<()> = Mutex::new(());
/// One conversation with the server at a time, so an ending never overtakes a start.
static SERVER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Factors the device checked and the server hasn't: state folder and account -> [`Mono`] seconds.
/// In memory only: after a restart the device no longer vouches for them.
static FACTORS: Mutex<Option<HashMap<(PathBuf, String), u64>>> = Mutex::new(None);
/// Wakes the watcher (a factor was checked).
static WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// The account on the other end of the local connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Who {
    /// As the sign-in screens and the server name it (`signin_factors::factor_account`).
    pub account: String,
    /// SID or `uid:<n>`.
    pub user_id: String,
    /// Windows session.
    #[serde(default)]
    pub session: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    who: Who,
    os_session: String,
    #[serde(default)]
    state: SessionState,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    apps_url: Option<String>,
    #[serde(default)]
    certificates: Vec<String>,
    /// Another user has the screen; the session starts again when this one returns.
    #[serde(default)]
    away: bool,
    /// When the server last answered: the run of the service and its seconds.
    #[serde(default)]
    asked: Option<(String, u64)>,
}

impl Entry {
    fn fresh(&self, m: &Mono) -> bool {
        let max = if self.state == SessionState::Active {
            FRESH_ACTIVE_SECS
        } else {
            FRESH_OTHER_SECS
        };
        self.asked
            .as_ref()
            .is_some_and(|(run, at)| *run == m.run && m.secs.saturating_sub(*at) < max)
    }
    fn tray(&self, known: bool) -> TrayStatus {
        TrayStatus {
            state: self.state,
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            apps_url: self.apps_url.clone(),
            certificates: known.then(|| self.certificates.clone()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Book {
    /// The enrollment this belongs to.
    #[serde(default)]
    device_id: Uuid,
    #[serde(default)]
    sessions: Vec<Entry>,
    /// Endings the server doesn't know yet, oldest first.
    #[serde(default)]
    ends: Vec<SessionEnd>,
}

impl Book {
    fn of(&self, account: &str) -> Option<&Entry> {
        self.sessions
            .iter()
            .find(|e| e.who.account.eq_ignore_ascii_case(account))
    }
    fn drop_account(&mut self, account: &str) {
        self.sessions
            .retain(|e| !e.who.account.eq_ignore_ascii_case(account));
    }
    fn end(&mut self, account: &str, os_session: &str, reason: EndReason, revoke: bool) {
        self.ends.push(SessionEnd {
            account: account.to_string(),
            os_session: os_session.to_string(),
            reason,
            revoke_certificates: revoke,
        });
        if self.ends.len() > MAX_ENDS {
            self.ends.remove(0);
        }
    }
}

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn read(dir: &Path, device_id: Uuid) -> Book {
    std::fs::read(path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice::<Book>(&b).ok())
        .filter(|b| b.device_id == device_id)
        .unwrap_or(Book {
            device_id,
            ..Default::default()
        })
}

fn load(dir: &Path, st: &State) -> Book {
    let _g = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    read(dir, st.device_id)
}

fn update<T>(dir: &Path, st: &State, f: impl FnOnce(&mut Book) -> T) -> Result<T> {
    let _g = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut b = read(dir, st.device_id);
    let out = f(&mut b);
    write_private(&path(dir), &serde_json::to_vec_pretty(&b)?)?;
    Ok(out)
}

/// The held policy's setting, when it is on and names an address.
pub fn setting_of(merged: &MergedPolicy) -> Option<Setting> {
    merged
        .settings
        .iter()
        .find(|m| m.setting.setting_type == wire::SETTING)
        .and_then(|m| serde_json::from_value::<Setting>(m.setting.value.clone()).ok())
        .filter(|s| s.enabled && wire::origin(&s.url).is_some())
}

// ---- factors at the OS sign-in ----

fn factor_key(dir: &Path, account: &str) -> (PathBuf, String) {
    (dir.to_path_buf(), account.to_lowercase())
}

fn note_factor(dir: &Path, account: &str, m: &Mono) {
    let mut f = FACTORS.lock().unwrap_or_else(|e| e.into_inner());
    f.get_or_insert_with(HashMap::new)
        .insert(factor_key(dir, account), m.secs);
}

fn forget_factor(dir: &Path, account: &str) {
    let mut f = FACTORS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(f) = f.as_mut() {
        f.remove(&factor_key(dir, account));
    }
}

/// Seconds since the device checked a factor that belongs to this OS session.
fn device_factor(dir: &Path, account: &str, os: &OsSession, m: &Mono) -> Option<u64> {
    let f = FACTORS.lock().unwrap_or_else(|e| e.into_inner());
    let at = *f.as_ref()?.get(&factor_key(dir, account))?;
    let ago = m.secs.saturating_sub(at);
    (ago <= os.signed_in_secs_ago.saturating_add(FACTOR_BEFORE_SECS)).then_some(ago)
}

/// Whether a factor on this surface says something about the person at the screen. `sudo` and
/// `sshd` ask in sessions of their own.
pub fn counts(surface: Surface) -> bool {
    matches!(surface, Surface::Console | Surface::Unlock | Surface::Rdp)
}

/// What the person just used.
pub enum Used {
    /// A code; a recovery code is not sent (the device reports those itself).
    Code(String),
    Key(Option<wire::KeyProof>),
}

/// A factor was accepted on the device: pass the proof on for the server's own check, then have
/// the session say so. Nothing waits for it.
pub fn factor_used(store: &Store, st: &State, merged: &MergedPolicy, account: &str, used: Used) {
    if setting_of(merged).is_none() {
        return;
    }
    note_factor(&store.dir, account, &Mono::now());
    let proof = match used {
        Used::Code(c) => {
            let c: String = c.chars().filter(|c| !c.is_whitespace()).collect();
            (!c.is_empty() && c.len() <= 12 && c.chars().all(|c| c.is_ascii_digit())).then(|| {
                FactorProof {
                    account: account.to_string(),
                    code: Some(c),
                    key: None,
                }
            })
        }
        Used::Key(k) => k.map(|k| FactorProof {
            account: account.to_string(),
            code: None,
            key: Some(k),
        }),
    };
    let (dir, st, account) = (store.dir.clone(), st.clone(), account.to_string());
    tokio::spawn(async move {
        if let Some(p) = proof {
            match send_proof(&dir, &st, &p).await {
                Ok(true) => forget_factor(&dir, &account),
                Ok(false) => tracing::info!("the server did not take the sign-in factor for SSO"),
                Err(e) => {
                    tracing::info!(error = %format!("{e:#}"), "sign-in factor not sent for SSO")
                }
            }
        }
        // The next look at the OS sessions asks the server again.
        let _ = update(&dir, &st, |b| {
            for e in b.sessions.iter_mut() {
                if e.who.account.eq_ignore_ascii_case(&account) {
                    e.asked = None;
                }
            }
        });
        WAKE.notify_one();
    });
}

async fn send_proof(dir: &Path, st: &State, p: &FactorProof) -> Result<bool> {
    let client = client(dir, st)?;
    let r = post(&client, "/device/v1/sso/factor", p).await?.ok()?;
    Ok(r.json::<FactorResult>()?.accepted)
}

/// A challenge from the server for the security key the person is about to touch, so the server
/// can check the same signature. `None` when it isn't wanted or the server doesn't answer at once.
pub async fn challenge(
    dir: &Path,
    st: &State,
    merged: &MergedPolicy,
    account: &str,
) -> Option<(Uuid, [u8; 32])> {
    use base64::Engine as _;
    setting_of(merged)?;
    let client = client(dir, st).ok()?;
    let body = ChallengeRequest {
        account: account.to_string(),
    };
    let r = tokio::time::timeout(
        CHALLENGE_WAIT,
        client.post("/device/v1/sso/challenge", &body),
    )
    .await
    .ok()?
    .ok()?
    .ok()
    .ok()?;
    let c: ChallengeResponse = r.json().ok()?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(c.challenge.trim_end_matches('='))
        .ok()?;
    Some((c.id, bytes.try_into().ok()?))
}

// ---- the server ----

fn client(dir: &Path, st: &State) -> Result<Client> {
    let key = Store::new(dir.to_path_buf()).key_of(st)?;
    crate::net::client_for(st, key.as_deref())
}

async fn post<B: Serialize>(c: &Client, path: &str, body: &B) -> Result<crate::net::Resp> {
    tokio::time::timeout(WAIT, c.post(path, body))
        .await
        .context("the server doesn't answer")?
}

/// Deliver waiting endings, oldest first. False when the server can't be reached: then nothing
/// may start either.
async fn flush(c: &Client, dir: &Path, st: &State) -> bool {
    loop {
        let Some(e) = load(dir, st).ends.first().cloned() else {
            return true;
        };
        match post(c, "/device/v1/sso/session/end", &e).await {
            // A refusal won't change by repeating it (an older server: 404); a busy or failing
            // server is asked again later.
            Ok(r) if !r.status.is_server_error() && r.status.as_u16() != 429 => {
                let gone = update(dir, st, |b| {
                    if b.ends.first() == Some(&e) {
                        b.ends.remove(0);
                    }
                });
                if gone.is_err() {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Tell the server this account is signed in to the OS and keep its answer.
async fn ask(
    c: &Client,
    dir: &Path,
    st: &State,
    who: &Who,
    os: &OsSession,
    again: bool,
) -> Result<Entry> {
    if !flush(c, dir, st).await {
        anyhow::bail!("the server doesn't answer");
    }
    let m = Mono::now();
    let body = SessionRequest {
        account: who.account.clone(),
        os_session: os.key.clone(),
        signed_in_secs_ago: Some(os.signed_in_secs_ago),
        device_factor_secs_ago: device_factor(dir, &who.account, os, &m),
        again,
    };
    let resp = post(c, "/device/v1/sso/session", &body).await?;
    let r: SessionResponse = if resp.status == reqwest::StatusCode::NOT_FOUND {
        // An older server.
        SessionResponse {
            state: SessionState::Off,
            ..Default::default()
        }
    } else {
        resp.ok()?.json()?
    };
    if r.state == SessionState::Active {
        forget_factor(dir, &who.account);
    }
    let e = Entry {
        who: who.clone(),
        os_session: os.key.clone(),
        state: r.state,
        username: r.username,
        display_name: r.display_name,
        apps_url: r.apps_url,
        certificates: r.certificates,
        away: false,
        asked: Some((m.run, m.secs)),
    };
    update(dir, st, |b| {
        b.drop_account(&who.account);
        b.sessions.push(e.clone());
    })?;
    Ok(e)
}

// ---- the tray ----

/// What the tray may do for its own user. `Err`: a refusal to show.
pub struct Local<'a> {
    pub dir: &'a Path,
    pub sys: &'a dyn Sys,
    pub st: &'a State,
    pub merged: &'a MergedPolicy,
}

const NOT_HERE: &str = "you aren't signed in to this device's screen";

impl Local<'_> {
    /// The caller's OS session, when they have the screen.
    fn os(&self, who: &Who) -> Result<OsSession, &'static str> {
        match self.sys.os_session(&who.user_id, who.session) {
            Ok(Some(o)) if o.active => Ok(o),
            Ok(_) => Err(NOT_HERE),
            Err(e) => {
                tracing::warn!(error = %e, "reading the OS session for SSO");
                Err(NOT_HERE)
            }
        }
    }

    /// `sso_status` and (with `again`) `sso_signin`.
    pub async fn status(&self, who: &Who, again: bool) -> Result<TrayStatus, &'static str> {
        if setting_of(self.merged).is_none() {
            // Nothing is left to sign in with: the tray removes what it made.
            return Ok(TrayStatus {
                state: SessionState::Off,
                certificates: Some(vec![]),
                ..Default::default()
            });
        }
        let os = self.os(who)?;
        let _one = SERVER.lock().await;
        let held = load(self.dir, self.st)
            .of(&who.account)
            .filter(|e| e.os_session == os.key && e.who == *who)
            .cloned();
        if let Some(e) = held.as_ref().filter(|e| !again && e.fresh(&Mono::now())) {
            return Ok(e.tray(true));
        }
        let asked = match client(self.dir, self.st) {
            Ok(c) => ask(&c, self.dir, self.st, who, &os, again).await,
            Err(e) => Err(e),
        };
        match asked {
            Ok(e) => Ok(e.tray(true)),
            Err(e) => {
                tracing::info!(error = %format!("{e:#}"), "SSO session not asked for");
                Ok(held.map(|e| e.tray(false)).unwrap_or_default())
            }
        }
    }

    /// `sso_signout`. Counts at once on this device; the server hears of it as soon as it can.
    pub async fn sign_out(&self, who: &Who) -> Result<TrayStatus, &'static str> {
        let os = self.os(who)?;
        let _one = SERVER.lock().await;
        let m = Mono::now();
        let e = update(self.dir, self.st, |b| {
            let mut e = b.of(&who.account).cloned().unwrap_or(Entry {
                who: who.clone(),
                os_session: os.key.clone(),
                state: SessionState::SignedOut,
                username: None,
                display_name: None,
                apps_url: None,
                certificates: vec![],
                away: false,
                asked: None,
            });
            e.who = who.clone();
            e.os_session = os.key.clone();
            e.state = SessionState::SignedOut;
            e.certificates.clear();
            e.asked = Some((m.run.clone(), m.secs));
            b.drop_account(&who.account);
            b.end(&who.account, &os.key, EndReason::Tray, true);
            b.sessions.push(e.clone());
            e
        })
        .map_err(|_| "the device can't save the sign-out")?;
        if let Ok(c) = client(self.dir, self.st) {
            flush(&c, self.dir, self.st).await;
        }
        tracing::info!("signed out of work apps by the user");
        Ok(e.tray(true))
    }

    /// `sso_certificate`.
    pub async fn certificate(
        &self,
        who: &Who,
        csr: &str,
        key_protection: KeyProtection,
    ) -> Result<CertificateResponse, &'static str> {
        const UNREACHABLE: &str = "the server can't be reached or refused the certificate";
        if setting_of(self.merged).is_none() {
            return Err("signing in to work apps isn't turned on for this device");
        }
        let os = self.os(who)?;
        let _one = SERVER.lock().await;
        let live = load(self.dir, self.st).of(&who.account).is_some_and(|e| {
            e.state == SessionState::Active && e.os_session == os.key && e.who == *who && !e.away
        });
        if !live {
            return Err("you aren't signed in to work apps");
        }
        let body = CertificateRequest {
            account: who.account.clone(),
            os_session: os.key,
            csr: csr.to_string(),
            key_protection,
        };
        let got: Result<CertificateResponse> = async {
            let c = client(self.dir, self.st)?;
            post(&c, "/device/v1/sso/certificate", &body)
                .await?
                .ok()?
                .json()
        }
        .await;
        match got {
            Ok(r) => {
                let _ = update(self.dir, self.st, |b| {
                    for e in b.sessions.iter_mut() {
                        if e.who == *who {
                            e.certificates.push(r.sha256.clone());
                            // The server may have revoked an older one: ask which ones count.
                            e.asked = None;
                        }
                    }
                });
                Ok(r)
            }
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "device-user certificate not issued");
                Err(UNREACHABLE)
            }
        }
    }
}

// ---- OS sessions ----

/// Look at the OS sessions: end what is gone or away, bring back what returned, deliver waiting
/// endings. With `all` (a sync round) every live session is told to the server again, which keeps
/// it from going idle.
pub async fn tick(dir: &Path, sys: &dyn Sys, all: bool) {
    let Ok(Some(st)) = Store::new(dir.to_path_buf()).load() else {
        return;
    };
    let b = load(dir, &st);
    if b.sessions.is_empty() && b.ends.is_empty() {
        return;
    }
    let _one = SERVER.lock().await;
    let b = load(dir, &st);
    let setting = setting_of(&crate::agent::held_merged(&st, sys.platform()));
    let remove = setting.as_ref().is_none_or(|s| s.remove_at_signout);
    let mut again: Vec<(Who, OsSession)> = vec![];
    for e in &b.sessions {
        let os = match sys.os_session(&e.who.user_id, e.who.session) {
            Ok(o) => o,
            Err(err) => {
                tracing::debug!(error = %err, "reading an OS session for SSO");
                continue;
            }
        };
        let live = os.filter(|o| o.key == e.os_session);
        let changed = match live {
            None => {
                tracing::info!("an OS session ended: its SSO session ends");
                update(dir, &st, |b| {
                    b.drop_account(&e.who.account);
                    b.end(&e.who.account, &e.os_session, EndReason::OsSignout, remove);
                })
            }
            Some(_) if setting.is_none() => update(dir, &st, |b| {
                b.drop_account(&e.who.account);
                b.end(&e.who.account, &e.os_session, EndReason::OsSignout, true);
            }),
            Some(o) if !o.active => {
                if e.away {
                    continue;
                }
                update(dir, &st, |b| {
                    for x in b.sessions.iter_mut().filter(|x| x.who == e.who) {
                        x.away = true;
                        x.asked = None;
                    }
                    // Signed out by the person already: nothing to end, and it stays that way.
                    if e.state == SessionState::Active {
                        b.end(&e.who.account, &e.os_session, EndReason::Switched, false);
                    }
                })
            }
            Some(o) => {
                if all || e.away || e.asked.is_none() {
                    again.push((e.who.clone(), o));
                }
                Ok(())
            }
        };
        if let Err(err) = changed {
            tracing::warn!(error = %format!("{err:#}"), "saving SSO sessions");
        }
    }
    let waiting = !load(dir, &st).ends.is_empty();
    if again.is_empty() && !waiting {
        return;
    }
    let Ok(c) = client(dir, &st) else { return };
    if !flush(&c, dir, &st).await {
        return;
    }
    for (who, os) in again {
        if let Err(e) = ask(&c, dir, &st, &who, &os, false).await {
            tracing::info!(error = %format!("{e:#}"), "SSO session not refreshed");
            return;
        }
    }
}

/// Watch the OS sessions for as long as the service runs.
pub fn spawn(dir: PathBuf) {
    tokio::spawn(async move {
        let sys = crate::sys::OsSys::new();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(EVERY) => {}
                _ = WAKE.notified() => {}
            }
            tick(&dir, &sys, false).await;
        }
    });
}

/// Linux: the person's graphical session from logind. Away when it isn't in front (another user,
/// the greeter). The key is different for every sign-in: boot ID, session and when it began.
pub fn linux_os_session(sys: &dyn Sys, user_id: &str) -> std::io::Result<Option<OsSession>> {
    let Some(uid) = user_id
        .strip_prefix("uid:")
        .filter(|u| !u.is_empty() && u.len() <= 10 && u.chars().all(|c| c.is_ascii_digit()))
    else {
        return Ok(None);
    };
    let props = |text: &str| -> HashMap<String, String> {
        text.lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect()
    };
    let o = sys.run("loginctl", &["show-user", uid, "-p", "Display"])?;
    if !o.ok() {
        // logind knows no such user: signed out. Anything else is no answer.
        return if o.text().contains("not logged in") || o.text().contains("lingering") {
            Ok(None)
        } else {
            Err(std::io::Error::other(o.text()))
        };
    }
    let Some(session) = props(&o.stdout)
        .remove("Display")
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric()))
    else {
        return Ok(None);
    };
    let o = sys.run(
        "loginctl",
        &[
            "show-session",
            &session,
            "-p",
            "User",
            "-p",
            "State",
            "-p",
            "TimestampMonotonic",
        ],
    )?;
    if !o.ok() {
        return Ok(None);
    }
    let p = props(&o.stdout);
    let state = p.get("State").map(String::as_str).unwrap_or_default();
    if p.get("User").map(String::as_str) != Some(uid) || state == "closing" {
        return Ok(None);
    }
    let began: u64 = p
        .get("TimestampMonotonic")
        .and_then(|t| t.parse().ok())
        .unwrap_or(0);
    let boot = sys
        .read_string(Path::new("/proc/sys/kernel/random/boot_id"))?
        .unwrap_or_default();
    let up: f64 = sys
        .read_string(Path::new("/proc/uptime"))?
        .and_then(|s| s.split_whitespace().next().and_then(|n| n.parse().ok()))
        .unwrap_or(0.0);
    Ok(Some(OsSession {
        key: format!("logind:{}:{session}:{began}", boot.trim()),
        active: state == "active",
        // `uptime` also counts sleep, so a session is never made out to be newer than it is.
        signed_in_secs_ago: (up as u64).saturating_sub(began / 1_000_000),
    }))
}

/// The caller of the local socket as this module names people. `caller` is `uid:<n>` or
/// `session:<n>`.
pub fn who(
    platform: Platform,
    c: &crate::admin_access::Caller,
    caller: &str,
    computer: &str,
) -> Option<Who> {
    // The administrator prompt speaks for a user, but nobody signs in to work apps there.
    if c.prompt.is_some() {
        return None;
    }
    Some(Who {
        account: crate::signin_factors::factor_account(platform, &c.account.name, computer),
        user_id: c.account.id.clone(),
        session: match platform {
            Platform::Windows => Some(caller.strip_prefix("session:")?.parse().ok()?),
            _ => None,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    fn logind(state: &str) -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/proc/sys/kernel/random/boot_id", "b00t\n");
        sys.put("/proc/uptime", "1000.50 900.00\n");
        sys.answer("loginctl show-user 1000 -p Display", 0, "Display=2\n");
        sys.answer(
            "loginctl show-session 2 ",
            0,
            &format!("User=1000\nState={state}\nTimestampMonotonic=400000000\n"),
        );
        sys
    }

    #[test]
    fn logind_session_in_front_away_and_gone() {
        let o = linux_os_session(&logind("active"), "uid:1000")
            .unwrap()
            .unwrap();
        assert_eq!(o.key, "logind:b00t:2:400000000");
        assert!(o.active);
        assert_eq!(o.signed_in_secs_ago, 600);
        let o = linux_os_session(&logind("online"), "uid:1000")
            .unwrap()
            .unwrap();
        assert!(!o.active);
        assert!(linux_os_session(&logind("closing"), "uid:1000")
            .unwrap()
            .is_none());
        // Only an SSH session is left: no display.
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("loginctl show-user 1000 -p Display", 0, "Display=\n");
        assert!(linux_os_session(&sys, "uid:1000").unwrap().is_none());
        // Not a uid.
        assert!(linux_os_session(&sys, "uid:1;x").unwrap().is_none());
        // logind not answering is not a sign-out.
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("loginctl show-user", 1, "Failed to connect to bus");
        assert!(linux_os_session(&sys, "uid:1000").is_err());
    }

    #[test]
    fn a_device_factor_belongs_to_the_os_session_it_opened() {
        let dir = std::env::temp_dir().join(format!("mdm-sso-{}", Uuid::new_v4()));
        let os = |ago| OsSession {
            key: "k".into(),
            active: true,
            signed_in_secs_ago: ago,
        };
        let at = Mono {
            run: "r".into(),
            secs: 100,
        };
        let later = Mono {
            run: "r".into(),
            secs: 5000,
        };
        assert_eq!(device_factor(&dir, "ana", &os(0), &at), None);
        note_factor(&dir, "Ana", &at);
        assert_eq!(device_factor(&dir, "ana", &os(4890), &later), Some(4900));
        // That OS session began long after the factor: it says nothing about it.
        assert_eq!(device_factor(&dir, "ana", &os(60), &later), None);
        forget_factor(&dir, "ana");
        assert_eq!(device_factor(&dir, "ana", &os(4890), &later), None);
    }

    #[test]
    fn sudo_and_ssh_say_nothing_about_the_screen() {
        assert!(counts(Surface::Console) && counts(Surface::Unlock) && counts(Surface::Rdp));
        assert!(!counts(Surface::Elevation) && !counts(Surface::Ssh) && !counts(Surface::Unknown));
    }
}
