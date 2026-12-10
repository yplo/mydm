// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The sign-in tile's wording and its conversation with the agent (plain Rust, tested on every
//! platform). PLAN.md, "User sign-in on enrolled devices and kiosk hardening"; the work account
//! through the sign-in broker: contract §23.8 (docs/design/identity-sso-and-sign-in-security.md,
//! "Windows sign-in", option B).

use mdm_core::signin::display_code;
use mdm_core::user_signin::{
    BrokerShown, LocalOp, LocalRequest, LocalResponse, LocalResult, LOCAL_VERSIONS,
};
use mdm_ui_core::factors::Qr;
use mdm_ui_core::i18n::{tr, trf};
use uuid::Uuid;

pub fn title() -> String {
    tr("Sign in with your work account")
}
pub fn username_label() -> String {
    tr("Username")
}
pub fn password_label() -> String {
    tr("Password")
}
pub fn new_password_label() -> String {
    tr("New password")
}
pub fn repeat_label() -> String {
    tr("Repeat the new password")
}
pub fn working() -> String {
    tr("Checking your account and setting up this PC. The first sign-in can take several minutes.")
}
pub fn mismatch() -> String {
    tr("The new passwords don't match.")
}
pub fn use_phone() -> String {
    tr("Sign in with your phone instead")
}
pub fn use_password() -> String {
    tr("Sign in with a MyDM password instead")
}
pub fn new_code() -> String {
    tr("Get a new code")
}
pub fn getting_code() -> String {
    tr("Getting a sign-in code…")
}
/// Under the QR code and the code.
pub fn scan_info(url: &str) -> String {
    trf(
        "Scan the QR code with your phone, or open {url} on another device. Sign in with your work account, check that the page shows the code below, and approve.",
        &[("url", &url)],
    )
}
/// After the approval: the account is ready to be made.
pub fn choose_password(name: &str, min: u32) -> String {
    trf(
        "Signed in as {name}. Choose a password for this PC (at least {n} characters). You'll use it to sign in here from now on.",
        &[("name", &name), ("n", &min.to_string())],
    )
}
pub fn agent_missing() -> String {
    tr("MyDM isn't running on this PC. Sign in with another account or try again later.")
}

pub fn unlock_title() -> String {
    tr("Admin unlock")
}
pub fn code_label() -> String {
    tr("Unlock code")
}
pub fn challenge_info(device: &str, challenge: &str) -> String {
    trf(
        "Device ID: {device}. Challenge: {challenge}. Read both to IT for a code.",
        &[("device", &device), ("challenge", &challenge)],
    )
}
pub fn unlock_choice_label() -> String {
    tr("The code is for")
}
/// One entry of the unlock tile's list.
pub fn unlock_choice(action: &str, breakglass: bool) -> String {
    match (action, breakglass) {
        ("unenroll", false) => tr("Unenroll this device"),
        ("unenroll", true) => tr("Unenroll this device (break-glass code)"),
        (_, true) => tr("Leave kiosk mode (break-glass code)"),
        _ => tr("Leave kiosk mode"),
    }
}
pub fn enter_breakglass() -> String {
    tr("Enter the 20-character break-glass code from IT.")
}
pub fn wrong_breakglass() -> String {
    tr("That break-glass code isn't right for this device.")
}
pub fn unenrolling() -> String {
    tr("The device is being unenrolled. MyDM removes itself; sign in as usual afterwards.")
}
pub fn enter_code() -> String {
    tr("Enter the 8-digit code from IT.")
}
pub fn wrong_code() -> String {
    tr("That code isn't right for this challenge. Read the new challenge to IT.")
}
pub fn locked_codes(secs: u64) -> String {
    trf(
        "Too many wrong codes. Try again in {n} minutes.",
        &[("n", &secs.div_ceil(60).max(1).to_string())],
    )
}
pub fn paused(until: Option<chrono::DateTime<chrono::Utc>>) -> String {
    let t = until
        .map(|u| u.with_timezone(&chrono::Local).format("%H:%M").to_string())
        .unwrap_or_default();
    trf(
        "The kiosk is paused until {time}. Sign in as an administrator.",
        &[("time", &t)],
    )
}

/// What the tile does next with one agent answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Sign in to this local account with the password the person typed (or the new one).
    SignIn { account: String },
    /// Ask for a new password; show this line.
    NewPassword(String),
    /// Stay on the tile with this message (a problem).
    Problem(String),
}

pub fn next(r: &LocalResponse) -> Next {
    let msg = |d: String| r.message.clone().unwrap_or(d);
    match r.result {
        LocalResult::Ok => match &r.account {
            Some(a) => Next::SignIn { account: a.clone() },
            None => Next::Problem(tr("The PC couldn't set up your account.")),
        },
        LocalResult::Offline => match &r.account {
            // Signed in here before: Windows checks the local password.
            Some(a) => Next::SignIn { account: a.clone() },
            None => Next::Problem(tr(
                "The MyDM server can't be reached. The first sign-in needs a network connection.",
            )),
        },
        LocalResult::MustChange => Next::NewPassword(trf(
            "Choose a new password (at least {n} characters).",
            &[("n", &r.password_min_length.unwrap_or(12).to_string())],
        )),
        LocalResult::PasswordRejected => Next::NewPassword(msg(tr("Choose another password."))),
        LocalResult::BadCredentials => Next::Problem(tr("Wrong username or password.")),
        LocalResult::Locked => {
            let mins = r.retry_after_secs.unwrap_or(900).div_ceil(60).max(1);
            Next::Problem(trf(
                "Too many wrong passwords. Try again in {n} minutes.",
                &[("n", &mins.to_string())],
            ))
        }
        LocalResult::NotAllowed => Next::Problem(msg(tr("You can't sign in on this PC."))),
        LocalResult::Failed => Next::Problem(msg(tr("The PC couldn't set up your account."))),
        LocalResult::NotEnabled
        | LocalResult::Status
        | LocalResult::Challenge
        | LocalResult::Unlocked
        | LocalResult::WrongCode
        | LocalResult::KeyProblem
        | LocalResult::Waiting
        | LocalResult::Approved
        | LocalResult::Denied
        | LocalResult::Expired
        | LocalResult::Unknown => Next::Problem(tr(
            "Sign-in with a work account isn't available on this PC.",
        )),
    }
}

/// What the agent offers on the sign-in screen (`status`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Offer {
    /// A MyDM username and password.
    pub password: bool,
    /// The work account through the sign-in broker (contract §23.8).
    pub work_account: bool,
}

impl Offer {
    pub fn any(self) -> bool {
        self.password || self.work_account
    }
}

pub fn offer_of(r: &LocalResponse) -> Offer {
    if r.result != LocalResult::Status {
        return Offer::default();
    }
    Offer {
        password: r.enabled,
        work_account: r.work_account,
    }
}

/// What the work-account tile does next with one agent answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerNext {
    /// Show this QR code and code, and keep asking.
    Show(BrokerShown),
    /// The person hasn't decided yet: ask again after the interval.
    Wait,
    /// Approved: ask for the password the account gets; show this line.
    ChoosePassword(String),
    /// The account is ready: sign in to it with the password the person picked.
    SignIn { account: String },
    /// The password can't be used; show this line and ask again.
    PasswordAgain(String),
    /// The request is over (denied, expired, refused): show this and offer a new code.
    Over(String),
    /// A problem that leaves the approval in place (the device is still being set up): show it
    /// and let the person press the button again.
    Retry(String),
}

impl BrokerNext {
    /// The line to show for an answer that ends the request or reports a problem.
    pub fn message(&self) -> String {
        match self {
            BrokerNext::ChoosePassword(m)
            | BrokerNext::PasswordAgain(m)
            | BrokerNext::Over(m)
            | BrokerNext::Retry(m) => m.clone(),
            BrokerNext::Show(_) | BrokerNext::Wait | BrokerNext::SignIn { .. } => {
                tr("Sign-in with a work account isn't available on this PC.")
            }
        }
    }
}

pub fn expired() -> String {
    tr("The sign-in code expired. Get a new code to try again.")
}

pub fn broker_next(r: &LocalResponse) -> BrokerNext {
    let msg = |d: String| r.message.clone().unwrap_or(d);
    match r.result {
        LocalResult::Waiting => match &r.broker {
            Some(b) => BrokerNext::Show(b.clone()),
            None => BrokerNext::Wait,
        },
        LocalResult::Approved => {
            let name = r
                .display_name
                .clone()
                .filter(|n| !n.trim().is_empty())
                .or_else(|| r.account.clone())
                .unwrap_or_default();
            BrokerNext::ChoosePassword(choose_password(&name, r.password_min_length.unwrap_or(12)))
        }
        LocalResult::Ok => match &r.account {
            Some(a) => BrokerNext::SignIn { account: a.clone() },
            None => BrokerNext::Over(tr("The PC couldn't set up your account.")),
        },
        LocalResult::PasswordRejected => {
            BrokerNext::PasswordAgain(msg(tr("Choose another password.")))
        }
        LocalResult::Failed => BrokerNext::Retry(msg(tr("The PC couldn't set up your account."))),
        LocalResult::Denied => BrokerNext::Over(tr("The sign-in was turned down.")),
        LocalResult::Expired => BrokerNext::Over(expired()),
        LocalResult::NotAllowed => BrokerNext::Over(msg(tr("You can't sign in on this PC."))),
        LocalResult::Offline => BrokerNext::Over(msg(tr(
            "The MyDM server can't be reached. The first sign-in needs a network connection.",
        ))),
        LocalResult::Locked => BrokerNext::Over(msg(tr(
            "Too many sign-in codes. Wait a few minutes and try again.",
        ))),
        LocalResult::MustChange
        | LocalResult::BadCredentials
        | LocalResult::NotEnabled
        | LocalResult::Status
        | LocalResult::Challenge
        | LocalResult::Unlocked
        | LocalResult::WrongCode
        | LocalResult::KeyProblem
        | LocalResult::Unknown => BrokerNext::Over(tr(
            "Sign-in with a work account isn't available on this PC.",
        )),
    }
}

/// The code as the page shows it, `ABCD-EFGH`.
pub fn shown_code(b: &BrokerShown) -> String {
    display_code(&b.code)
}

/// The QR code of the page's address.
pub fn qr_of(b: &BrokerShown) -> Option<Qr> {
    Qr::new(&b.url)
}

/// The QR code as pixels for the tile picture: whole pixels per module so it stays sharp, dark
/// on white with the quiet zone, about `side` pixels a side. Returns the side and the pixels
/// row by row from the top, `0x00RRGGBB`.
pub fn qr_pixels(qr: &Qr, side: usize) -> (usize, Vec<u32>) {
    let scale = (side / qr.width.max(1)).max(1);
    let n = qr.width * scale;
    let mut px = vec![0x00FF_FFFFu32; n * n];
    for y in 0..n {
        for x in 0..n {
            if qr.is_dark(x / scale, y / scale) {
                px[y * n + x] = 0;
            }
        }
    }
    (n, px)
}

/// One work-account request for the agent: `signin_request` (no ID), `signin_poll` or
/// `signin_complete` (with the password the account gets).
pub fn broker_request(op: LocalOp, id: Option<Uuid>, new_password: Option<&str>) -> String {
    let mut s = serde_json::to_string(&LocalRequest {
        v: LOCAL_VERSIONS[0],
        op,
        username: String::new(),
        password: String::new(),
        new_password: new_password.map(str::to_string),
        challenge: None,
        code: None,
        action: None,
        surface: None,
        pin: None,
        request_id: id,
    })
    .unwrap_or_default();
    s.push('\n');
    s
}

pub fn request(op: LocalOp, user: &str, password: &str, new_password: Option<&str>) -> String {
    let mut s = serde_json::to_string(&LocalRequest {
        v: LOCAL_VERSIONS[0],
        op,
        username: user.to_string(),
        password: password.to_string(),
        new_password: new_password.map(str::to_string),
        challenge: None,
        code: None,
        action: None,
        surface: None,
        pin: None,
        request_id: None,
    })
    .unwrap_or_default();
    s.push('\n');
    s
}

/// One request over the agent's sign-in pipe (SYSTEM only). `None` when the agent isn't there.
#[cfg(windows)]
pub fn ask(line: &str) -> Option<LocalResponse> {
    use std::io::{BufRead, BufReader, Read, Write};
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(mdm_core::user_signin::LOCAL_PIPE_NAME)
        .ok()?;
    f.write_all(line.as_bytes()).ok()?;
    let mut answer = String::new();
    BufReader::new(f.take(16 * 1024))
        .read_line(&mut answer)
        .ok()
        .filter(|n| *n > 0)?;
    serde_json::from_str(answer.trim()).ok()
}

/// What the agent offers on the sign-in screen now.
#[cfg(windows)]
pub fn offer() -> Offer {
    ask(&request(LocalOp::Status, "", "", None))
        .map(|r| offer_of(&r))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers() {
        let mut ok = LocalResponse::new(1, LocalResult::Ok);
        ok.account = Some("jane".into());
        assert_eq!(
            next(&ok),
            Next::SignIn {
                account: "jane".into()
            }
        );
        let mut mc = LocalResponse::new(1, LocalResult::MustChange);
        mc.password_min_length = Some(14);
        assert!(matches!(next(&mc), Next::NewPassword(m) if m.contains("14")));
        assert!(matches!(
            next(&LocalResponse::new(1, LocalResult::Offline)),
            Next::Problem(_)
        ));
        let mut off = LocalResponse::new(1, LocalResult::Offline);
        off.account = Some("jane".into());
        assert_eq!(
            next(&off),
            Next::SignIn {
                account: "jane".into()
            }
        );
        let f = LocalResponse::new(1, LocalResult::Failed)
            .message("Your device is still being set up (x).");
        assert_eq!(
            next(&f),
            Next::Problem("Your device is still being set up (x).".into())
        );
        let u: LocalResponse = serde_json::from_str(r#"{"v":1,"result":"later"}"#).unwrap();
        assert!(matches!(next(&u), Next::Problem(_)));
    }

    fn shown() -> BrokerShown {
        BrokerShown {
            request_id: Uuid::nil(),
            code: "ABCDEFGH".into(),
            url: "https://mdm.example/s/ABCDEFGH".into(),
            expires_at: "2026-12-06T10:10:00Z".parse().unwrap(),
            interval_secs: 3,
        }
    }

    #[test]
    fn offers() {
        let mut st = LocalResponse::new(1, LocalResult::Status);
        st.enabled = true;
        assert_eq!(
            offer_of(&st),
            Offer {
                password: true,
                work_account: false
            }
        );
        st.enabled = false;
        st.work_account = true;
        let o = offer_of(&st);
        assert!(o.any() && o.work_account && !o.password);
        // An older agent's answer: no work account; a refusal offers nothing.
        let old: LocalResponse =
            serde_json::from_str(r#"{"v":1,"result":"status","enabled":true}"#).unwrap();
        assert!(!offer_of(&old).work_account);
        assert!(!offer_of(&LocalResponse::new(1, LocalResult::NotEnabled)).any());
    }

    #[test]
    fn broker_answers() {
        let mut w = LocalResponse::new(1, LocalResult::Waiting);
        w.broker = Some(shown());
        assert_eq!(broker_next(&w), BrokerNext::Show(shown()));
        assert_eq!(
            broker_next(&LocalResponse::new(1, LocalResult::Waiting)),
            BrokerNext::Wait
        );
        let mut a = LocalResponse::new(1, LocalResult::Approved);
        a.account = Some("ana".into());
        a.display_name = Some("Ana Lee".into());
        a.password_min_length = Some(14);
        assert!(
            matches!(broker_next(&a), BrokerNext::ChoosePassword(m) if m.contains("Ana Lee") && m.contains("14"))
        );
        let mut ok = LocalResponse::new(1, LocalResult::Ok);
        ok.account = Some("ana".into());
        assert_eq!(
            broker_next(&ok),
            BrokerNext::SignIn {
                account: "ana".into()
            }
        );
        let f = LocalResponse::new(1, LocalResult::Failed)
            .message("Your device is still being set up (x).");
        assert_eq!(
            broker_next(&f),
            BrokerNext::Retry("Your device is still being set up (x).".into())
        );
        for r in [
            LocalResult::Denied,
            LocalResult::Expired,
            LocalResult::NotAllowed,
            LocalResult::Offline,
            LocalResult::NotEnabled,
        ] {
            assert!(matches!(
                broker_next(&LocalResponse::new(1, r)),
                BrokerNext::Over(_)
            ));
        }
        let u: LocalResponse = serde_json::from_str(r#"{"v":1,"result":"later"}"#).unwrap();
        assert!(matches!(broker_next(&u), BrokerNext::Over(_)));
    }

    #[test]
    fn code_and_qr() {
        assert_eq!(shown_code(&shown()), "ABCD-EFGH");
        let qr = qr_of(&shown()).unwrap();
        let (n, px) = qr_pixels(&qr, 192);
        assert_eq!(px.len(), n * n);
        assert!(n <= 192 && n >= qr.width, "{n}");
        assert_eq!(n % qr.width, 0, "whole pixels per module");
        let scale = n / qr.width;
        // White quiet zone all round, dark finder pattern just inside it.
        let quiet = mdm_ui_core::factors::QUIET * scale;
        assert!(px[..n * quiet].iter().all(|p| *p == 0x00FF_FFFF));
        assert!((0..n).all(|y| px[y * n] == 0x00FF_FFFF));
        assert_eq!(px[quiet * n + quiet], 0);
    }

    #[test]
    fn broker_lines() {
        let id = Uuid::now_v7();
        let l = broker_request(LocalOp::BrokerPoll, Some(id), None);
        assert_eq!(l.matches('\n').count(), 1);
        let back: serde_json::Value = serde_json::from_str(l.trim()).unwrap();
        assert_eq!(back["op"], "signin_poll");
        assert_eq!(back["request_id"], id.to_string());
        let c = broker_request(LocalOp::BrokerComplete, Some(id), Some("pw\nx"));
        assert_eq!(c.matches('\n').count(), 1);
        assert!(broker_request(LocalOp::BrokerRequest, None, None).contains("signin_request"));
    }

    #[test]
    fn one_line() {
        assert_eq!(
            request(LocalOp::Signin, "a", "b\nc", None)
                .matches('\n')
                .count(),
            1
        );
    }
}
