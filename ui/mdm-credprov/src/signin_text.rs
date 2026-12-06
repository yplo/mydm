// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The sign-in tile's wording and its conversation with the agent (plain Rust, tested on every
//! platform). PLAN.md, "User sign-in on enrolled devices and kiosk hardening".

use mdm_core::user_signin::{LocalOp, LocalRequest, LocalResponse, LocalResult, LOCAL_VERSIONS};
use mdm_ui_core::i18n::{tr, trf};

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
        | LocalResult::Unknown => Next::Problem(tr(
            "Sign-in with a work account isn't available on this PC.",
        )),
    }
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

/// Whether the agent offers sign-in with a work account now.
#[cfg(windows)]
pub fn offered() -> bool {
    ask(&request(LocalOp::Status, "", "", None)).is_some_and(|r| r.enabled)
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
