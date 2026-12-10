// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Silent sign-in to work apps, the person's part (docs/contracts/v1.md §41): the tray asks the
//! agent whether this account is signed in to work apps, and keeps a certificate for the browsers
//! in the person's own key store. The private key is made there (in the TPM where Windows can),
//! can't be exported, and never reaches the agent: only a certificate request does. Certificates
//! last 7 days; a new one is fetched when 3 days are left. Ones the server no longer accepts, and
//! ended ones, are removed with their keys. Only certificates this module made are ever touched.

use mdm_core::device_sso::{
    CertificateResponse, KeyProtection, SessionState, TrayStatus, RENEW_HOURS,
};
use mdm_ui_core::i18n::tr;
use mdm_ui_core::Client;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(unix)]
#[path = "sso_nss.rs"]
mod store;
#[cfg(windows)]
#[path = "sso_win.rs"]
mod store;

const EVERY: Duration = Duration::from_secs(60);
/// Without an answer yet (just signed in to the OS, the agent still starting).
const EVERY_FIRST: Duration = Duration::from_secs(5);
/// An agent or a policy without it.
const EVERY_OFF: Duration = Duration::from_secs(300);
/// After a certificate that couldn't be made or stored.
const RETRY: Duration = Duration::from_secs(600);

/// A certificate this module put into the person's key store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// SHA-256 of the certificate, lower-case hex.
    pub sha256: String,
    /// Unix seconds.
    pub not_after: i64,
}

/// A new key with its certificate request, until the certificate arrives.
pub struct Pending {
    /// PEM or base64 DER.
    pub csr: String,
    pub protection: KeyProtection,
    pub key: store::Key,
}

/// What to do with the certificates held, given what the server still accepts.
#[derive(Debug, Default, PartialEq, Eq)]
struct Plan {
    remove: Vec<String>,
    renew: bool,
}

fn plan(held: &[Held], s: &TrayStatus, now: i64) -> Plan {
    let Some(good) = &s.certificates else {
        return Plan::default();
    };
    let ok =
        |h: &&Held| h.not_after > now && good.iter().any(|g| g.eq_ignore_ascii_case(&h.sha256));
    Plan {
        remove: held
            .iter()
            .filter(|h| !ok(h))
            .map(|h| h.sha256.clone())
            .collect(),
        renew: s.state == SessionState::Active
            && !held
                .iter()
                .filter(ok)
                .any(|h| h.not_after - now > RENEW_HOURS * 3600),
    }
}

enum Cmd {
    SignIn,
    SignOut,
}

type Note = (String, String, bool);

#[derive(Default)]
struct Shared {
    status: Option<TrayStatus>,
    version: u64,
    notes: Vec<Note>,
    cmds: Option<Sender<Cmd>>,
}

static SHARED: Mutex<Shared> = Mutex::new(Shared {
    status: None,
    version: 0,
    notes: vec![],
    cmds: None,
});

fn shared() -> std::sync::MutexGuard<'static, Shared> {
    SHARED.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the menu shows.
pub fn status() -> Option<TrayStatus> {
    shared().status.clone()
}

/// Changes whenever [`status`] does.
pub fn version() -> u64 {
    shared().version
}

/// Messages for the person: title, text, warning.
pub fn take_notes() -> Vec<Note> {
    std::mem::take(&mut shared().notes)
}

pub fn sign_in() {
    if let Some(c) = &shared().cmds {
        let _ = c.send(Cmd::SignIn);
    }
}

pub fn sign_out() {
    if let Some(c) = &shared().cmds {
        let _ = c.send(Cmd::SignOut);
    }
}

fn publish(s: Option<TrayStatus>) {
    let mut g = shared();
    if g.status != s {
        g.status = s;
        g.version += 1;
    }
}

fn note(title: String, body: String, warning: bool) {
    shared().notes.push((title, body, warning));
}

/// Bring the person's key store in line with what the server accepts. `may_renew` is false for a
/// while after a failure.
fn keep(client: &mut Client, s: &TrayStatus, may_renew: bool) -> anyhow::Result<()> {
    if s.certificates.is_none() {
        return Ok(());
    }
    // Nothing is made in the key store of somebody who never signs in this way.
    let held = store::list()?;
    let p = plan(&held, s, chrono::Utc::now().timestamp());
    for sha in &p.remove {
        store::remove(sha)?;
    }
    if p.renew && may_renew {
        let pending = store::request()?;
        let got: anyhow::Result<CertificateResponse> =
            client.sso_certificate(&pending.csr, pending.protection);
        match got {
            Ok(c) => store::install(pending, &c)?,
            Err(e) => {
                store::discard(pending);
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Runs beside the menu for as long as the tray does.
pub fn start() {
    let (tx, rx) = mpsc::channel();
    shared().cmds = Some(tx);
    std::thread::spawn(move || {
        let mut client: Option<Client> = None;
        let mut cmd: Option<Cmd> = None;
        let mut failed: Option<Instant> = None;
        loop {
            if client.is_none() {
                client = Client::connect().ok();
            }
            let asked = client.as_mut().map(|c| match cmd {
                Some(Cmd::SignIn) => c.sso_signin(),
                Some(Cmd::SignOut) => c.sso_signout(),
                None => c.sso_status(),
            });
            let mut wait = EVERY;
            match asked {
                Some(Ok(Ok(s))) => {
                    match cmd {
                        Some(Cmd::SignOut) => note(
                            tr("Signed out of work apps"),
                            tr("Close your browser too if somebody else uses this device."),
                            false,
                        ),
                        Some(Cmd::SignIn) if s.state != SessionState::Active => note(
                            tr("Not signed in to work apps"),
                            tr("The server can't be reached or doesn't allow it right now. Try again later, or contact your IT support."),
                            true,
                        ),
                        _ => {}
                    }
                    if s.state == SessionState::Off {
                        wait = EVERY_OFF;
                    }
                    let may = cmd.is_some() || failed.is_none_or(|t| t.elapsed() >= RETRY);
                    if let Some(c) = client.as_mut() {
                        match keep(c, &s, may) {
                            Ok(()) if may => failed = None,
                            Ok(()) => {}
                            Err(e) => {
                                eprintln!("mydm-tray: work apps certificate: {e:#}");
                                failed = Some(Instant::now());
                            }
                        }
                    }
                    publish(Some(s));
                }
                // Refused (an older agent, or this session isn't the one at the screen).
                Some(Ok(Err(e))) => {
                    if e.code == "unsupported" {
                        wait = EVERY_OFF;
                    }
                    if cmd.is_some() {
                        note(tr("Work apps"), e.message, true);
                    }
                    publish(None);
                }
                Some(Err(_)) | None => {
                    client = None;
                    wait = EVERY_FIRST;
                }
            }
            cmd = match rx.recv_timeout(wait) {
                Ok(c) => Some(c),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
        }
    });
}

/// One round without the menu (`--sso-once`, lab runs): what the agent says and what is held.
pub fn once() -> anyhow::Result<serde_json::Value> {
    let mut c = Client::connect()?;
    let s = c
        .sso_status()?
        .map_err(|e| anyhow::anyhow!("{}: {}", e.code, e.message))?;
    keep(&mut c, &s, true)?;
    let held: Vec<_> = store::list()?
        .into_iter()
        .map(|h| serde_json::json!({"sha256": h.sha256, "not_after": h.not_after}))
        .collect();
    Ok(serde_json::json!({"status": s, "held": held}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    fn h(sha: &str, days: i64) -> Held {
        Held {
            sha256: sha.into(),
            not_after: days * DAY,
        }
    }

    fn s(state: SessionState, good: Option<&[&str]>) -> TrayStatus {
        TrayStatus {
            state,
            certificates: good.map(|g| g.iter().map(|x| x.to_string()).collect()),
            ..Default::default()
        }
    }

    #[test]
    fn renews_in_time_and_removes_only_what_no_longer_counts() {
        use SessionState::*;
        // Nothing held: a first one, but only while signed in.
        assert!(plan(&[], &s(Active, Some(&[])), 0).renew);
        for x in [SignedOut, Ended, Off, NotLinked, NotAllowed, Unknown] {
            assert_eq!(plan(&[], &s(x, Some(&[])), 0), Plan::default(), "{x:?}");
        }
        // Four days left: fine. Two: a new one, and the old one stays for running browsers.
        assert_eq!(
            plan(&[h("aa", 4)], &s(Active, Some(&["AA"])), 0),
            Plan::default()
        );
        assert_eq!(
            plan(&[h("aa", 2)], &s(Active, Some(&["aa"])), 0),
            Plan {
                remove: vec![],
                renew: true
            }
        );
        assert_eq!(
            plan(
                &[h("aa", 2), h("bb", 7)],
                &s(Active, Some(&["aa", "bb"])),
                0
            ),
            Plan::default()
        );
        // Revoked, or over.
        assert_eq!(
            plan(&[h("aa", 2), h("bb", 7)], &s(Active, Some(&["bb"])), 0).remove,
            ["aa"]
        );
        assert_eq!(
            plan(&[h("aa", 1)], &s(Active, Some(&["aa"])), 2 * DAY).remove,
            ["aa"]
        );
        // Signed out in the tray: everything goes, nothing new comes.
        assert_eq!(
            plan(&[h("aa", 7)], &s(SignedOut, Some(&[])), 0),
            Plan {
                remove: vec!["aa".into()],
                renew: false
            }
        );
        // The agent can't reach the server: nothing changes, whatever is held.
        assert_eq!(
            plan(&[h("aa", 1)], &s(Active, None), 2 * DAY),
            Plan::default()
        );
    }
}
