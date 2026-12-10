// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Sign-in with the work account through the sign-in broker (contract §23.8, added 6 Dec 2026;
//! docs/design/identity-sso-and-sign-in-security.md, "Windows sign-in", option B, build step 5).
//!
//! The sign-in surface (the Windows work-account tile) asks the agent over `agent_signin@1`:
//!
//! 1. `signin_request`: the agent asks the server for a `bind_user` request of the broker
//!    (`POST /device/v1/signin-requests`, as the device) and answers `waiting` with the code, the
//!    page and its expiry. The tile shows them as a QR code and `ABCD-EFGH`.
//! 2. `signin_poll`: the agent polls the request (`GET /device/v1/signin-requests/{id}`). Once the
//!    person approved on their phone, the first answer carries the one-time ticket; the agent
//!    hands it in at once (`POST /device/v1/user-signin/ticket`), so it never outlives its two
//!    minutes, and the server decides as for a password sign-in (`who`, the account name). The
//!    agent keeps that decision in memory (`APPROVAL_MINUTES`) and answers `approved`.
//! 3. `signin_complete`: the person picked the password the local account gets. The agent sets
//!    the device up (a full round, like the first password sign-in), creates the account with it
//!    on standard input and answers `ok`; the tile then signs in through Windows as usual.
//!
//! **Security-relevant** (owner's review). Only the device's own requests are polled (the server
//! checks), the ticket never leaves the service, nothing from the identity provider reaches the
//! device, and the local password goes only to the OS (never to the server, a log or a file). An
//! approval is good for one account creation and only from this service's memory: a restart
//! forgets it. Against an older server (`404` on the new routes) the agent stops offering the
//! work account until it restarts, so the tile hides.

use crate::signin::{ensure_account, record_account, set_up, Created};
use crate::state::{State, Store};
use crate::sys::Sys;
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use mdm_core::api::{
    SigninRequestCreate, SigninRequestCreated, SigninRequestStatus, SigninTicketUse,
};
use mdm_core::user_signin::{
    BrokerShown, LocalResponse, LocalResult, SigninResponse, SigninResult, MAX_PASSWORD,
    TICKET_PATH,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use uuid::Uuid;

/// How long an approval waits for the person to pick their password.
pub const APPROVAL_MINUTES: i64 = 10;
/// Requests kept at once; the oldest goes first (one sign-in screen asks for one at a time).
const MAX_PENDING: usize = 8;
/// Shortest local password when the server names none.
const DEFAULT_MIN_PASSWORD: u32 = 12;

/// The server answered `404` to a work-account route: an older server without the broker or
/// without `user-signin/ticket`. Cleared when the service restarts.
static SERVER_LACKS_IT: AtomicBool = AtomicBool::new(false);

/// Whether the work account may be offered with this setting.
pub fn offered(setting: &mdm_core::user_signin::Setting) -> bool {
    setting.work_account && !SERVER_LACKS_IT.load(Ordering::Relaxed)
}

/// What the server decided for an approved request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    pub end_user_id: Uuid,
    pub username: String,
    pub display_name: String,
    pub account: String,
    pub account_type: mdm_core::user_signin::AccountType,
    pub min_password: u32,
    pub until: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct Pending {
    expires_at: DateTime<Utc>,
    approval: Option<Approval>,
}

/// The requests this service made and their state, in memory only.
#[derive(Debug, Default)]
pub struct Table(HashMap<Uuid, Pending>);

impl Table {
    fn prune(&mut self, now: DateTime<Utc>) {
        self.0.retain(|_, p| match &p.approval {
            Some(a) => a.until > now,
            None => p.expires_at > now,
        });
        while self.0.len() >= MAX_PENDING {
            let oldest = self
                .0
                .iter()
                .min_by_key(|(_, p)| p.expires_at)
                .map(|(id, _)| *id);
            match oldest {
                Some(id) => self.0.remove(&id),
                None => break,
            };
        }
    }
    pub fn add(&mut self, id: Uuid, expires_at: DateTime<Utc>, now: DateTime<Utc>) {
        self.prune(now);
        self.0.insert(
            id,
            Pending {
                expires_at,
                approval: None,
            },
        );
    }
    /// Whether the request is ours and still open (not approved, not expired).
    pub fn open(&mut self, id: &Uuid, now: DateTime<Utc>) -> bool {
        self.prune_one(id, now);
        self.0.get(id).is_some_and(|p| p.approval.is_none())
    }
    pub fn approval(&mut self, id: &Uuid, now: DateTime<Utc>) -> Option<Approval> {
        self.prune_one(id, now);
        self.0.get(id).and_then(|p| p.approval.clone())
    }
    pub fn approve(&mut self, id: &Uuid, a: Approval) {
        if let Some(p) = self.0.get_mut(id) {
            p.approval = Some(a);
        }
    }
    pub fn forget(&mut self, id: &Uuid) {
        self.0.remove(id);
    }
    fn prune_one(&mut self, id: &Uuid, now: DateTime<Utc>) {
        let gone = self.0.get(id).is_some_and(|p| match &p.approval {
            Some(a) => a.until <= now,
            None => p.expires_at <= now,
        });
        if gone {
            self.0.remove(id);
        }
    }
}

static TABLE: Mutex<Option<Table>> = Mutex::new(None);

fn with_table<R>(f: impl FnOnce(&mut Table) -> R) -> R {
    let mut g = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Table::default))
}

/// What a broker request's state means for the surface.
pub fn status_result(status: &str) -> LocalResult {
    match status {
        "approved" => LocalResult::Approved,
        "denied" => LocalResult::Denied,
        "expired" | "used" => LocalResult::Expired,
        // `pending`, `authenticated` and values from newer servers: keep waiting.
        _ => LocalResult::Waiting,
    }
}

/// Whether `password` may be the local account's; `Err` is the message for the surface.
pub fn password_problem(password: &str, min: u32) -> Option<String> {
    if password.chars().count() < min as usize {
        return Some(format!("Choose a password of at least {min} characters."));
    }
    if password.len() > MAX_PASSWORD || password.chars().any(char::is_control) {
        return Some("That password can't be used. Choose another one.".into());
    }
    None
}

fn offline(v: u32) -> LocalResponse {
    LocalResponse::new(v, LocalResult::Offline).message(
        "The MyDM server can't be reached. Sign-in with a work account needs a network connection.",
    )
}

fn lacks_it(v: u32) -> LocalResponse {
    SERVER_LACKS_IT.store(true, Ordering::Relaxed);
    tracing::info!("the server has no work-account sign-in; the tile is hidden");
    LocalResponse::new(v, LocalResult::NotEnabled)
}

fn client(store: &Store, st: &State) -> Result<crate::net::Client> {
    let key = store.key_of(st)?;
    crate::net::client_for(st, key.as_deref())
}

/// `signin_request`: a new broker request to show.
pub async fn request(store: &Store, st: &State, v: u32) -> Result<LocalResponse> {
    let client = client(store, st)?;
    let body = SigninRequestCreate {
        purpose: "bind_user".into(),
        ..Default::default()
    };
    let r = match client.post("/device/v1/signin-requests", &body).await {
        Ok(r) if r.status == reqwest::StatusCode::NOT_FOUND => return Ok(lacks_it(v)),
        Ok(r) => r,
        Err(e) => {
            tracing::info!(error = %format!("{e:#}"), "work account: server unreachable");
            return Ok(offline(v));
        }
    };
    if r.status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        // No console address or no identity provider on the server.
        return Ok(LocalResponse::new(v, LocalResult::NotEnabled)
            .message("Sign-in with a work account isn't set up on the server."));
    }
    if r.status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Ok(LocalResponse::new(v, LocalResult::Locked)
            .message("Too many sign-in codes. Wait a few minutes and try again."));
    }
    let made: SigninRequestCreated = r.ok().context("asking for a sign-in request")?.json()?;
    with_table(|t| t.add(made.id, made.expires_at, crate::clock::now()));
    let mut out = LocalResponse::new(v, LocalResult::Waiting);
    out.broker = Some(BrokerShown {
        request_id: made.id,
        code: made.code,
        url: made.url,
        expires_at: made.expires_at,
        interval_secs: made.interval_secs.clamp(1, 30),
    });
    Ok(out)
}

/// `signin_poll`: how the request stands; on approval the ticket is used at once.
pub async fn poll(store: &Store, st: &State, v: u32, id: Uuid) -> Result<LocalResponse> {
    let now = crate::clock::now();
    if let Some(a) = with_table(|t| t.approval(&id, now)) {
        return Ok(approved(v, &a));
    }
    if !with_table(|t| t.open(&id, now)) {
        return Ok(LocalResponse::new(v, LocalResult::Expired));
    }
    let client = client(store, st)?;
    let s: SigninRequestStatus = match client
        .get(&format!("/device/v1/signin-requests/{id}"), None)
        .await
    {
        Ok(r) if r.status == reqwest::StatusCode::NOT_FOUND => {
            with_table(|t| t.forget(&id));
            return Ok(LocalResponse::new(v, LocalResult::Expired));
        }
        Ok(r) => r.ok().context("checking the sign-in request")?.json()?,
        // A network hiccup: the surface asks again at the next tick.
        Err(_) => return Ok(LocalResponse::new(v, LocalResult::Waiting)),
    };
    match status_result(&s.status) {
        LocalResult::Approved => {}
        LocalResult::Waiting => return Ok(LocalResponse::new(v, LocalResult::Waiting)),
        other => {
            with_table(|t| t.forget(&id));
            return Ok(LocalResponse::new(v, other));
        }
    }
    let Some(ticket) = s.ticket else {
        // Approved, but the ticket was collected before (by an earlier poll that failed later).
        with_table(|t| t.forget(&id));
        return Ok(LocalResponse::new(v, LocalResult::Expired));
    };
    let path = format!("/device/v1{TICKET_PATH}");
    let r = match client.post(&path, &SigninTicketUse { ticket }).await {
        Ok(r) if r.status == reqwest::StatusCode::NOT_FOUND => return Ok(lacks_it(v)),
        Ok(r) => r,
        Err(e) => {
            tracing::info!(error = %format!("{e:#}"), "work account: server unreachable");
            with_table(|t| t.forget(&id));
            return Ok(offline(v));
        }
    };
    let answer: SigninResponse = r.ok().context("using the sign-in ticket")?.json()?;
    match decision(&answer, crate::clock::now()) {
        Ok(a) => {
            with_table(|t| t.approve(&id, a.clone()));
            tracing::info!(account = %a.account, "work account approved");
            Ok(approved(v, &a))
        }
        Err(out) => {
            with_table(|t| t.forget(&id));
            let mut out = *out;
            out.v = v;
            Ok(out)
        }
    }
}

/// The server's answer to a ticket: the approval, or what to tell the surface.
pub fn decision(
    answer: &SigninResponse,
    now: DateTime<Utc>,
) -> Result<Approval, Box<LocalResponse>> {
    match (answer.result, &answer.user, &answer.account) {
        (SigninResult::Ok, Some(user), Some(account)) => Ok(Approval {
            end_user_id: user.id,
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            account: account.name.clone(),
            account_type: account.account_type,
            min_password: answer.password_min_length.unwrap_or(DEFAULT_MIN_PASSWORD),
            until: now + Duration::minutes(APPROVAL_MINUTES),
        }),
        (SigninResult::NotAllowed, _, _) => Err(Box::new(
            LocalResponse::new(1, LocalResult::NotAllowed).message(
                answer
                    .message
                    .clone()
                    .unwrap_or_else(|| "You can't sign in on this PC.".into()),
            ),
        )),
        _ => Err(Box::new(
            LocalResponse::new(1, LocalResult::Failed)
                .message("The PC couldn't set up your account. Ask your administrator."),
        )),
    }
}

fn approved(v: u32, a: &Approval) -> LocalResponse {
    let mut out = LocalResponse::new(v, LocalResult::Approved);
    out.account = Some(a.account.clone());
    out.display_name = Some(a.display_name.clone());
    out.password_min_length = Some(a.min_password);
    out
}

/// `signin_complete`: set the device up and create the approved person's account with
/// `password` (the one they picked on the tile).
pub async fn complete(
    store: &Store,
    sys: &dyn Sys,
    v: u32,
    id: Uuid,
    password: &str,
) -> Result<LocalResponse> {
    let Some(a) = with_table(|t| t.approval(&id, crate::clock::now())) else {
        return Ok(LocalResponse::new(v, LocalResult::Expired));
    };
    if let Some(problem) = password_problem(password, a.min_password) {
        let mut r = LocalResponse::new(v, LocalResult::PasswordRejected).message(problem);
        r.password_min_length = Some(a.min_password);
        return Ok(r);
    }
    // First sign-in: the device is fully set up before the account exists (as for a password
    // sign-in). The approval stays, so the person can try again once setup is done.
    if let Err(open) = set_up(store, sys).await {
        let mut r = LocalResponse::new(v, LocalResult::Failed);
        r.message = Some(format!(
            "Your device is still being set up ({}). Try again in a few minutes.",
            open.join(", ")
        ));
        return Ok(r);
    }
    let ours = crate::signin::load_accounts(&store.dir)
        .iter()
        .any(|c| c.account == a.account);
    ensure_account(
        sys,
        &a.account,
        &a.display_name,
        a.account_type,
        password,
        ours,
    )?;
    let now = crate::clock::now();
    record_account(
        &store.dir,
        Created {
            account: a.account.clone(),
            end_user_id: a.end_user_id,
            username: a.username.clone(),
            account_type: a.account_type,
            created_at: now,
            last_signin_at: Some(now),
            work_account: true,
        },
    )?;
    with_table(|t| t.forget(&id));
    tracing::info!(account = %a.account, "user signed in with a work account");
    let mut out = LocalResponse::new(v, LocalResult::Ok);
    out.account = Some(a.account);
    out.display_name = Some(a.display_name);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::user_signin::{AccountType, LocalAccount, SignedInUser};

    fn t0() -> DateTime<Utc> {
        "2026-12-06T10:00:00Z".parse().unwrap()
    }

    fn approval(now: DateTime<Utc>) -> Approval {
        Approval {
            end_user_id: Uuid::nil(),
            username: "ana@example.test".into(),
            display_name: "Ana".into(),
            account: "ana".into(),
            account_type: AccountType::Standard,
            min_password: 12,
            until: now + Duration::minutes(APPROVAL_MINUTES),
        }
    }

    #[test]
    fn requests_expire_and_approvals_last_their_window() {
        let mut t = Table::default();
        let id = Uuid::now_v7();
        t.add(id, t0() + Duration::minutes(10), t0());
        assert!(t.open(&id, t0()));
        assert!(t.approval(&id, t0()).is_none());
        assert!(!t.open(&Uuid::now_v7(), t0()), "not ours");
        assert!(!t.open(&id, t0() + Duration::minutes(11)), "expired");

        let id = Uuid::now_v7();
        t.add(id, t0() + Duration::minutes(1), t0());
        t.approve(&id, approval(t0()));
        assert!(!t.open(&id, t0()), "approved is no longer open");
        // The approval outlives the request's own expiry, up to its window.
        assert!(t.approval(&id, t0() + Duration::minutes(5)).is_some());
        assert!(t.approval(&id, t0() + Duration::minutes(10)).is_none());
    }

    #[test]
    fn the_table_stays_small() {
        let mut t = Table::default();
        let first = Uuid::now_v7();
        t.add(first, t0() + Duration::minutes(1), t0());
        for i in 0..20 {
            t.add(Uuid::now_v7(), t0() + Duration::minutes(2 + i), t0());
        }
        assert!(t.0.len() <= MAX_PENDING);
        assert!(!t.open(&first, t0()), "the oldest went first");
    }

    #[test]
    fn states_map_to_results() {
        assert_eq!(status_result("pending"), LocalResult::Waiting);
        assert_eq!(status_result("authenticated"), LocalResult::Waiting);
        assert_eq!(status_result("something-new"), LocalResult::Waiting);
        assert_eq!(status_result("approved"), LocalResult::Approved);
        assert_eq!(status_result("denied"), LocalResult::Denied);
        assert_eq!(status_result("expired"), LocalResult::Expired);
        assert_eq!(status_result("used"), LocalResult::Expired);
    }

    #[test]
    fn local_passwords() {
        assert!(password_problem("short", 12).unwrap().contains("12"));
        assert!(password_problem("a long enough one", 12).is_none());
        assert!(password_problem("tab\tinside it, long", 12).is_some());
        assert!(password_problem(&"x".repeat(MAX_PASSWORD + 1), 12).is_some());
    }

    #[test]
    fn server_decisions() {
        let mut ok = SigninResponse::only(SigninResult::Ok);
        ok.user = Some(SignedInUser {
            id: Uuid::nil(),
            username: "ana@example.test".into(),
            display_name: "Ana".into(),
        });
        ok.account = Some(LocalAccount {
            name: "u-ana".into(),
            account_type: AccountType::Administrator,
        });
        ok.password_min_length = Some(14);
        let a = decision(&ok, t0()).unwrap();
        assert_eq!(a.account, "u-ana");
        assert_eq!(a.account_type, AccountType::Administrator);
        assert_eq!(a.min_password, 14);
        assert_eq!(a.until, t0() + Duration::minutes(APPROVAL_MINUTES));

        let mut no = SigninResponse::only(SigninResult::NotAllowed);
        no.message = Some("This device is assigned to someone else.".into());
        let r = decision(&no, t0()).unwrap_err();
        assert_eq!(r.result, LocalResult::NotAllowed);
        assert!(r.message.unwrap().contains("someone else"));
        // `ok` without an account is a server fault, never an account.
        let r = decision(&SigninResponse::only(SigninResult::Ok), t0()).unwrap_err();
        assert_eq!(r.result, LocalResult::Failed);
    }

    #[test]
    fn the_setting_decides_and_an_older_server_hides_it() {
        let mut s: mdm_core::user_signin::Setting = serde_json::from_str("{}").unwrap();
        assert!(
            !s.work_account && s.mydm_password,
            "old values keep the old way"
        );
        assert!(!offered(&s));
        s.work_account = true;
        assert!(offered(&s));
    }
}
