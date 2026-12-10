// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `pam_mydm.so`: sign in on a Linux device with a MyDM account (PLAN.md, "User sign-in on enrolled
//! devices and kiosk hardening").
//!
//! The agent's `desktop.user_signin@1` plugin puts it first in the `auth` stack of the display
//! managers' and `login`'s PAM files, never in `sshd`'s or the shared `common-auth`/`system-auth`:
//!
//! ```text
//! auth [success=done ignore=ignore default=die] pam_mydm.so
//! password [success=ok ignore=ignore default=die] pam_mydm.so
//! ```
//!
//! It takes the typed name and password, hands them to the agent service over its root-only
//! sign-in socket (`agent_signin@1`, `mdm_core::user_signin::LocalRequest`) and acts on the answer:
//!
//! | Agent answers | PAM result |
//! | --- | --- |
//! | `ok` | `PAM_USER` becomes the local account the agent made or updated; success |
//! | `must_change` | asks for a new password twice, sends it, then as above |
//! | `offline` with an account | `PAM_USER` becomes that account; ignore, so `pam_unix` checks the local password |
//! | `not_enabled`, `offline` without an account, agent not running | ignore: the rest of the stack decides |
//! | `bad_credentials`, `failed` | `PAM_AUTH_ERR` |
//! | `locked` | `PAM_MAXTRIES`, with how long to wait |
//! | `not_allowed` | `PAM_PERM_DENIED`, with the reason |
//!
//! **Second factors** (contract §35): `desktop.signin_factor@1` adds a second line after the
//! password check of the sign-in screens it covers, `auth required pam_mydm.so factor
//! surface=<console|unlock|ssh|elevation|rdp>`. That line asks the agent `factor_status` for
//! `PAM_USER`, prompts for a code and sends `factor_check`. An empty code, or no factor registered
//! once the grace time is over, leads to the offline bypass: the device ID and a challenge to read
//! to IT, then their `bypass_signin_factor` unlock code. An agent that doesn't answer fails closed
//! for every account but `root`. A MyDM-account sign-in ends the stack early, so the sign-in path
//! above asks for the factor itself before succeeding.
//!
//! When the account has a security key (contract §35.9), the factor line first asks the agent
//! `factor_key` (after the key's PIN where the policy wants it): the agent talks to the key, so
//! the module still opens no device. No key plugged in (always the case over SSH), a key not
//! touched in time or another key moves on to the code prompt.
//!
//! The module holds no secret, opens no network connection and writes no file; the password goes
//! only to the agent over the local socket. Everything but the FFI is plain Rust, tested on every
//! platform; the PAM entry points exist only on Linux.

use mdm_core::signin_factor::{Need, Surface, BYPASS_ACTION};
use mdm_core::user_signin::{LocalOp, LocalRequest, LocalResponse, LocalResult, LOCAL_VERSIONS};

/// How long a status or password change may take.
pub const SHORT: std::time::Duration = std::time::Duration::from_secs(30);
/// How long a security key check may take: the agent waits 30 s for the touch.
pub const KEY_WAIT: std::time::Duration = std::time::Duration::from_secs(45);
/// How long a first sign-in may take: the agent installs the device's apps and hardening first.
pub const SETUP_WAIT: std::time::Duration = std::time::Duration::from_secs(45 * 60);

/// What the module does with one agent answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Success; set `PAM_USER` to the account.
    Success { account: String },
    /// Step aside (`PAM_IGNORE`), first setting `PAM_USER` when an account is named.
    Ignore { account: Option<String> },
    /// Ask for a new password (minimum length) and send the sign-in again with it.
    AskNewPassword {
        min_length: u32,
        reason: Option<String>,
    },
    /// Refuse with this PAM code and message.
    Refuse { code: i32, message: String },
}

pub const PAM_SUCCESS: i32 = 0;
pub const PAM_PERM_DENIED: i32 = 6;
pub const PAM_AUTH_ERR: i32 = 7;
pub const PAM_MAXTRIES: i32 = 11;
pub const PAM_AUTHTOK_ERR: i32 = 20;
pub const PAM_IGNORE: i32 = 25;

pub fn decide(r: &LocalResponse) -> Action {
    let msg = |default: &str| r.message.clone().unwrap_or_else(|| default.to_string());
    match r.result {
        LocalResult::Ok => match &r.account {
            Some(a) => Action::Success { account: a.clone() },
            None => Action::Refuse {
                code: PAM_AUTH_ERR,
                message: "The device couldn't set up your account.".into(),
            },
        },
        LocalResult::MustChange => Action::AskNewPassword {
            min_length: r.password_min_length.unwrap_or(12),
            reason: None,
        },
        LocalResult::PasswordRejected => Action::AskNewPassword {
            min_length: r.password_min_length.unwrap_or(12),
            reason: r.message.clone(),
        },
        LocalResult::Offline => Action::Ignore {
            account: r.account.clone(),
        },
        LocalResult::NotEnabled
        | LocalResult::Status
        | LocalResult::Challenge
        | LocalResult::Unlocked
        | LocalResult::WrongCode
        | LocalResult::KeyProblem
        // The work account's answers (contract §23.8) never come to a password sign-in.
        | LocalResult::Waiting
        | LocalResult::Approved
        | LocalResult::Denied
        | LocalResult::Expired
        | LocalResult::Unknown => Action::Ignore { account: None },
        LocalResult::BadCredentials => Action::Refuse {
            code: PAM_AUTH_ERR,
            message: "Wrong username or password.".into(),
        },
        LocalResult::Locked => {
            let mins = r.retry_after_secs.unwrap_or(900).div_ceil(60).max(1);
            Action::Refuse {
                code: PAM_MAXTRIES,
                message: format!("Too many wrong passwords. Try again in {mins} minutes."),
            }
        }
        LocalResult::NotAllowed => Action::Refuse {
            code: PAM_PERM_DENIED,
            message: msg("You can't sign in on this device."),
        },
        LocalResult::Failed => Action::Refuse {
            code: PAM_AUTH_ERR,
            message: msg("The device couldn't set up your account."),
        },
    }
}

/// The request line for the agent.
pub fn request(op: LocalOp, user: &str, password: &str, new_password: Option<&str>) -> String {
    let r = LocalRequest {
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
    };
    let mut s = serde_json::to_string(&r).unwrap_or_default();
    s.push('\n');
    s
}

// ---- second factors (contract §35) ----

/// The module's arguments: `factor` makes it the second-factor line after the password check
/// (`auth required pam_mydm.so factor surface=console`, written by `desktop.signin_factor@1`);
/// `surface=` names where it runs. Unknown arguments are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub factor: bool,
    pub surface: Surface,
}

pub fn parse_args<S: AsRef<str>>(argv: &[S]) -> Args {
    let mut a = Args {
        factor: false,
        surface: Surface::Console,
    };
    for s in argv.iter().map(AsRef::as_ref) {
        if s == "factor" {
            a.factor = true;
        } else if let Some(v) = s.strip_prefix("surface=") {
            a.surface = serde_json::from_value(serde_json::Value::String(v.into()))
                .unwrap_or(Surface::Unknown);
        }
    }
    a
}

/// A request line about a second factor (`factor_status`, `factor_check`) or the offline bypass
/// (`unlock_challenge`, `unlock` with the action `bypass_signin_factor`).
pub fn factor_request(
    op: LocalOp,
    user: &str,
    surface: Surface,
    code: Option<&str>,
    challenge: Option<&str>,
) -> String {
    let bypass = matches!(op, LocalOp::UnlockChallenge | LocalOp::Unlock);
    let r = LocalRequest {
        v: LOCAL_VERSIONS[0],
        op,
        username: user.to_string(),
        password: String::new(),
        new_password: None,
        challenge: challenge.map(str::to_string),
        code: code.map(str::to_string),
        action: bypass.then(|| BYPASS_ACTION.to_string()),
        surface: Some(surface),
        pin: None,
        request_id: None,
    };
    let mut s = serde_json::to_string(&r).unwrap_or_default();
    s.push('\n');
    s
}

/// A `factor_key` request line; `pin` is the security key's PIN when the person typed one.
pub fn key_request(user: &str, surface: Surface, pin: Option<&str>) -> String {
    let r = LocalRequest {
        v: LOCAL_VERSIONS[0],
        op: LocalOp::FactorKey,
        username: user.to_string(),
        password: String::new(),
        new_password: None,
        challenge: None,
        code: None,
        action: None,
        surface: Some(surface),
        pin: pin.map(str::to_string),
        request_id: None,
    };
    let mut s = serde_json::to_string(&r).unwrap_or_default();
    s.push('\n');
    s
}

/// Whether to try a security key first, from the `factor_status` answer: `Some(pin)` when the
/// account has one (`pin`: ask for the key's PIN first).
pub fn key_offer(r: Option<&LocalResponse>) -> Option<bool> {
    let r = r?;
    r.factor_kinds
        .contains(&mdm_core::signin_factor::Kind::SecurityKey)
        .then_some(r.key_pin)
}

/// The answer to `factor_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyChecked {
    Pass,
    /// The signature was refused (a cloned or broken key): counted as a wrong factor.
    Wrong,
    Locked {
        minutes: u64,
    },
    /// The key couldn't be used: say this, then ask for a code.
    Problem(String),
    /// The agent didn't answer.
    Failed,
}

pub fn key_checked(r: Option<&LocalResponse>) -> KeyChecked {
    use mdm_core::signin_factor::KeyProblem as P;
    let Some(r) = r else {
        return KeyChecked::Failed;
    };
    match r.result {
        LocalResult::KeyProblem => KeyChecked::Problem(
            match r.key_problem {
                Some(P::NoKey) => "No security key is plugged in.",
                Some(P::NotRegistered) => "That security key isn't one you added.",
                Some(P::Timeout) => "The security key wasn't touched in time.",
                Some(P::PinRequired) => "The security key's PIN is needed.",
                Some(P::PinInvalid) => "Wrong PIN for the security key.",
                Some(P::PinBlocked) => "The security key's PIN is blocked.",
                Some(P::PinNotSet | P::NoPinSupport) => "This security key has no PIN.",
                _ => "The security key couldn't be used.",
            }
            .to_string(),
        ),
        // An older agent without `factor_key`: straight to the code.
        LocalResult::Unknown => KeyChecked::Problem(String::new()),
        _ => match checked(Some(r)) {
            Checked::Pass => KeyChecked::Pass,
            Checked::Wrong => KeyChecked::Wrong,
            Checked::Locked { minutes } => KeyChecked::Locked { minutes },
            Checked::Failed => KeyChecked::Failed,
        },
    }
}

/// What the factor line does after `factor_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactorStep {
    /// Nothing to ask (no setting, account not covered, exempt, a bypass running, an older agent).
    Pass,
    /// Nothing to ask yet, but tell the person to register one in the MyDM tray.
    Remind(String),
    /// Ask for a code.
    Ask,
    /// A factor is required and none is registered: only an offline bypass code lets them in.
    MustRegister,
    /// The agent didn't answer.
    AgentDown,
}

pub fn factor_step(r: Option<&LocalResponse>) -> FactorStep {
    let Some(r) = r else {
        return FactorStep::AgentDown;
    };
    if r.result != LocalResult::Status {
        return FactorStep::Pass;
    }
    match r.factor {
        Some(Need::Factor) => FactorStep::Ask,
        Some(Need::Register) => FactorStep::MustRegister,
        Some(Need::RegisterSoon) => FactorStep::Remind(
            "Your organisation will soon ask for a second factor at sign-in. Add one now: MyDM in the notification area, Sign-in security."
                .into(),
        ),
        _ => FactorStep::Pass,
    }
}

/// The agent being down fails closed (contract §35.4) except for `root`, so a broken agent never
/// locks the administrator out of the console; the rest of the stack has checked its password.
pub fn agent_down(user: &str) -> i32 {
    if user == "root" {
        PAM_IGNORE
    } else {
        PAM_AUTH_ERR
    }
}

/// The answer to a code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    Pass,
    Wrong,
    Locked { minutes: u64 },
    Failed,
}

pub fn checked(r: Option<&LocalResponse>) -> Checked {
    match r.map(|r| (&r.result, r.retry_after_secs)) {
        Some((LocalResult::Ok | LocalResult::NotEnabled | LocalResult::Unlocked, _)) => {
            Checked::Pass
        }
        Some((LocalResult::WrongCode, _)) => Checked::Wrong,
        Some((LocalResult::Locked, s)) => Checked::Locked {
            minutes: s.unwrap_or(60).div_ceil(60).max(1),
        },
        _ => Checked::Failed,
    }
}

/// Where the agent listens (`MDM_SIGNIN_SOCKET` for tests only when the process isn't setuid).
pub fn socket_path() -> String {
    mdm_core::user_signin::default_local_socket_path().to_string()
}

/// One request and its answer over the agent's socket. `None` when the agent isn't there or
/// doesn't answer in time: the module then steps aside.
#[cfg(unix)]
pub fn ask(path: &str, line: &str, wait: std::time::Duration) -> Option<LocalResponse> {
    use std::io::{BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;
    let mut s = UnixStream::connect(path).ok()?;
    // A first sign-in waits for the device to be fully set up (apps, hardening): minutes.
    s.set_read_timeout(Some(wait)).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    s.write_all(line.as_bytes()).ok()?;
    let mut answer = String::new();
    BufReader::new(s).take_while_line(&mut answer)?;
    serde_json::from_str(answer.trim()).ok()
}

#[cfg(unix)]
trait LineRead {
    fn take_while_line(self, out: &mut String) -> Option<()>;
}
#[cfg(unix)]
impl<R: std::io::Read> LineRead for std::io::BufReader<R> {
    fn take_while_line(self, out: &mut String) -> Option<()> {
        use std::io::{BufRead, Read};
        let mut limited = std::io::BufReader::new(self.take(16 * 1024));
        limited.read_line(out).ok().filter(|n| *n > 0).map(|_| ())
    }
}

#[cfg(target_os = "linux")]
mod ffi {
    //! The PAM entry points. Symbols of libpam resolve from the host process (the display manager
    //! or `login`), so the module doesn't link libpam itself.
    use super::*;
    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    #[repr(C)]
    pub struct PamHandle {
        _private: [u8; 0],
    }

    const PAM_USER: c_int = 2;
    const PAM_AUTHTOK: c_int = 6;
    const PAM_OLDAUTHTOK: c_int = 7;
    const PAM_PROMPT_ECHO_OFF: c_int = 1;
    const PAM_ERROR_MSG: c_int = 3;
    const PAM_TEXT_INFO: c_int = 4;
    const PAM_PRELIM_CHECK: c_int = 0x4000;
    const PAM_UPDATE_AUTHTOK: c_int = 0x2000;

    extern "C" {
        fn pam_get_user(
            pamh: *mut PamHandle,
            user: *mut *const c_char,
            prompt: *const c_char,
        ) -> c_int;
        fn pam_get_authtok(
            pamh: *mut PamHandle,
            item: c_int,
            authtok: *mut *const c_char,
            prompt: *const c_char,
        ) -> c_int;
        fn pam_set_item(pamh: *mut PamHandle, item_type: c_int, item: *const c_void) -> c_int;
        fn pam_get_item(pamh: *mut PamHandle, item_type: c_int, item: *mut *const c_void) -> c_int;
        fn pam_prompt(
            pamh: *mut PamHandle,
            style: c_int,
            response: *mut *mut c_char,
            fmt: *const c_char,
            ...
        ) -> c_int;
    }

    unsafe fn cstr(p: *const c_char) -> Option<String> {
        (!p.is_null()).then(|| CStr::from_ptr(p).to_string_lossy().into_owned())
    }

    unsafe fn say(pamh: *mut PamHandle, style: c_int, text: &str) {
        if let Ok(t) = CString::new(text) {
            let mut resp: *mut c_char = std::ptr::null_mut();
            pam_prompt(pamh, style, &mut resp, c"%s".as_ptr(), t.as_ptr());
            if !resp.is_null() {
                libc_free(resp as *mut c_void);
            }
        }
    }

    extern "C" {
        #[link_name = "free"]
        fn libc_free(p: *mut c_void);
    }

    /// Ask for a hidden answer; the copy PAM allocated is wiped and freed.
    unsafe fn ask_hidden(pamh: *mut PamHandle, prompt: &str) -> Option<String> {
        let p = CString::new(prompt).ok()?;
        let mut resp: *mut c_char = std::ptr::null_mut();
        let rc = pam_prompt(
            pamh,
            PAM_PROMPT_ECHO_OFF,
            &mut resp,
            c"%s".as_ptr(),
            p.as_ptr(),
        );
        if rc != PAM_SUCCESS || resp.is_null() {
            return None;
        }
        let out = CStr::from_ptr(resp).to_string_lossy().into_owned();
        let len = libc_strlen(resp);
        std::ptr::write_bytes(resp, 0, len);
        libc_free(resp as *mut c_void);
        Some(out)
    }

    extern "C" {
        #[link_name = "strlen"]
        fn libc_strlen(p: *const c_char) -> usize;
    }

    unsafe fn set_user(pamh: *mut PamHandle, account: &str) -> bool {
        match CString::new(account) {
            Ok(a) => pam_set_item(pamh, PAM_USER, a.as_ptr() as *const c_void) == PAM_SUCCESS,
            Err(_) => false,
        }
    }

    unsafe fn authenticate(pamh: *mut PamHandle, surface: Surface) -> c_int {
        let mut user: *const c_char = std::ptr::null();
        if pam_get_user(pamh, &mut user, std::ptr::null()) != PAM_SUCCESS {
            return PAM_IGNORE;
        }
        let Some(user) = cstr(user) else {
            return PAM_IGNORE;
        };
        let path = socket_path();
        // Only when sign-in with MyDM accounts is on, and before asking for a password at all.
        match ask(&path, &request(LocalOp::Status, &user, "", None), SHORT) {
            Some(r) if r.enabled => {}
            _ => return PAM_IGNORE,
        }
        let mut tok: *const c_char = std::ptr::null();
        if pam_get_authtok(pamh, PAM_AUTHTOK, &mut tok, std::ptr::null()) != PAM_SUCCESS {
            return PAM_AUTH_ERR;
        }
        let Some(password) = cstr(tok) else {
            return PAM_AUTH_ERR;
        };
        let mut new_password: Option<String> = None;
        for _ in 0..4 {
            let line = request(LocalOp::Signin, &user, &password, new_password.as_deref());
            say(
                pamh,
                PAM_TEXT_INFO,
                "Checking your account and setting up this device. The first sign-in can take several minutes.",
            );
            let Some(answer) = ask(&path, &line, SETUP_WAIT) else {
                return PAM_IGNORE;
            };
            match decide(&answer) {
                Action::Success { account } => {
                    if !set_user(pamh, &account) {
                        return PAM_AUTH_ERR;
                    }
                    // This line ends the auth stack on success, so the factor line after the
                    // password check never runs for a MyDM account: ask for the factor here.
                    let f = second_factor(pamh, &account, surface);
                    if f != PAM_SUCCESS && f != PAM_IGNORE {
                        return f;
                    }
                    if let Some(n) = &new_password {
                        // Later modules and the keyring see the password the account now has.
                        if let Ok(c) = CString::new(n.as_str()) {
                            pam_set_item(pamh, PAM_AUTHTOK, c.as_ptr() as *const c_void);
                        }
                    }
                    return PAM_SUCCESS;
                }
                Action::Ignore { account } => {
                    if let Some(a) = account {
                        set_user(pamh, &a);
                    }
                    return PAM_IGNORE;
                }
                Action::AskNewPassword { min_length, reason } => {
                    say(
                        pamh,
                        PAM_TEXT_INFO,
                        &reason.unwrap_or_else(|| {
                            format!("Choose a new password (at least {min_length} characters).")
                        }),
                    );
                    let Some(a) = ask_hidden(pamh, "New password: ") else {
                        return PAM_AUTH_ERR;
                    };
                    let Some(b) = ask_hidden(pamh, "Repeat the new password: ") else {
                        return PAM_AUTH_ERR;
                    };
                    if a != b {
                        say(pamh, PAM_ERROR_MSG, "The passwords don't match.");
                        continue;
                    }
                    new_password = Some(a);
                }
                Action::Refuse { code, message } => {
                    say(pamh, PAM_ERROR_MSG, &message);
                    return code;
                }
            }
        }
        PAM_AUTH_ERR
    }

    /// The second factor for `user` on `surface` (contract §35.4): `PAM_SUCCESS` when none is
    /// needed or a code was right, otherwise the refusal.
    unsafe fn second_factor(pamh: *mut PamHandle, user: &str, surface: Surface) -> c_int {
        let path = socket_path();
        let status = ask(
            &path,
            &factor_request(LocalOp::FactorStatus, user, surface, None, None),
            SHORT,
        );
        match factor_step(status.as_ref()) {
            FactorStep::Pass => PAM_SUCCESS,
            FactorStep::Remind(text) => {
                say(pamh, PAM_TEXT_INFO, &text);
                PAM_SUCCESS
            }
            FactorStep::AgentDown => {
                say(
                    pamh,
                    PAM_ERROR_MSG,
                    "The MyDM agent isn't answering, so your second factor can't be checked.",
                );
                agent_down(user)
            }
            FactorStep::MustRegister => {
                say(
                    pamh,
                    PAM_ERROR_MSG,
                    "A second factor is required and you haven't added one. Ask IT for an unlock code.",
                );
                bypass(pamh, &path, user, surface)
            }
            FactorStep::Ask => {
                if let Some(want_pin) = key_offer(status.as_ref()) {
                    let pin = if want_pin {
                        ask_hidden(
                            pamh,
                            "Security key PIN (leave empty to type a code instead): ",
                        )
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                    } else {
                        None
                    };
                    if !want_pin || pin.is_some() {
                        say(pamh, PAM_TEXT_INFO, "Touch your security key.");
                        let r = ask(&path, &key_request(user, surface, pin.as_deref()), KEY_WAIT);
                        match key_checked(r.as_ref()) {
                            KeyChecked::Pass => return PAM_SUCCESS,
                            KeyChecked::Wrong => {
                                say(pamh, PAM_ERROR_MSG, "The security key was refused.")
                            }
                            KeyChecked::Locked { minutes } => {
                                say(
                                    pamh,
                                    PAM_ERROR_MSG,
                                    &format!(
                                        "Too many wrong attempts. Try again in {minutes} minutes."
                                    ),
                                );
                                return PAM_MAXTRIES;
                            }
                            KeyChecked::Problem(text) if !text.is_empty() => {
                                say(pamh, PAM_TEXT_INFO, &text)
                            }
                            KeyChecked::Problem(_) => {}
                            KeyChecked::Failed => return agent_down(user),
                        }
                    }
                }
                for _ in 0..3 {
                    let Some(code) = ask_hidden(
                        pamh,
                        "Verification code (leave empty if you can't use your factor): ",
                    ) else {
                        return PAM_AUTH_ERR;
                    };
                    let code = code.trim().to_string();
                    if code.is_empty() {
                        return bypass(pamh, &path, user, surface);
                    }
                    let r = ask(
                        &path,
                        &factor_request(LocalOp::FactorCheck, user, surface, Some(&code), None),
                        SHORT,
                    );
                    match checked(r.as_ref()) {
                        Checked::Pass => return PAM_SUCCESS,
                        Checked::Wrong => say(pamh, PAM_ERROR_MSG, "Wrong code."),
                        Checked::Locked { minutes } => {
                            say(
                                pamh,
                                PAM_ERROR_MSG,
                                &format!("Too many wrong codes. Try again in {minutes} minutes."),
                            );
                            return PAM_MAXTRIES;
                        }
                        Checked::Failed => return agent_down(user),
                    }
                }
                PAM_AUTH_ERR
            }
        }
    }

    /// "Can't use your factor?": the device ID and a challenge to read to IT, then the offline
    /// unlock code they give (`unlock@1` action `bypass_signin_factor`).
    unsafe fn bypass(pamh: *mut PamHandle, path: &str, user: &str, surface: Surface) -> c_int {
        let Some(c) = ask(
            path,
            &factor_request(LocalOp::UnlockChallenge, user, surface, None, None),
            SHORT,
        ) else {
            return agent_down(user);
        };
        let (Some(challenge), LocalResult::Challenge) = (c.challenge.clone(), &c.result) else {
            say(
                pamh,
                PAM_ERROR_MSG,
                "Unlock codes aren't turned on for this device.",
            );
            return PAM_AUTH_ERR;
        };
        say(
            pamh,
            PAM_TEXT_INFO,
            &format!(
                "Read these to IT. Device: {}  Challenge: {challenge}",
                c.device_id.map(|d| d.to_string()).unwrap_or_default()
            ),
        );
        let Some(code) = ask_hidden(pamh, "Unlock code: ") else {
            return PAM_AUTH_ERR;
        };
        let r = ask(
            path,
            &factor_request(
                LocalOp::Unlock,
                user,
                surface,
                Some(code.trim()),
                Some(&challenge),
            ),
            SHORT,
        );
        match checked(r.as_ref()) {
            Checked::Pass => {
                say(
                    pamh,
                    PAM_TEXT_INFO,
                    "Signed in without your second factor. Add a new one in the MyDM tray now.",
                );
                PAM_SUCCESS
            }
            Checked::Locked { minutes } => {
                say(
                    pamh,
                    PAM_ERROR_MSG,
                    &format!("Too many wrong codes. Try again in {minutes} minutes."),
                );
                PAM_MAXTRIES
            }
            _ => {
                say(pamh, PAM_ERROR_MSG, "Wrong unlock code.");
                PAM_AUTH_ERR
            }
        }
    }

    /// The factor line (`pam_mydm.so factor`), after the password was checked by the stack.
    unsafe fn factor_line(pamh: *mut PamHandle, surface: Surface) -> c_int {
        let mut item: *const c_void = std::ptr::null();
        if pam_get_item(pamh, PAM_USER, &mut item) != PAM_SUCCESS {
            return PAM_AUTH_ERR;
        }
        let Some(user) = cstr(item as *const c_char) else {
            return PAM_AUTH_ERR;
        };
        second_factor(pamh, &user, surface)
    }

    unsafe fn args(argc: c_int, argv: *const *const c_char) -> Args {
        let mut v = Vec::new();
        if !argv.is_null() {
            for i in 0..argc.max(0) as usize {
                if let Some(s) = cstr(*argv.add(i)) {
                    v.push(s);
                }
            }
        }
        parse_args(&v)
    }

    /// # Safety
    /// Called by libpam with a valid handle.
    #[no_mangle]
    pub unsafe extern "C" fn pam_sm_authenticate(
        pamh: *mut PamHandle,
        _flags: c_int,
        argc: c_int,
        argv: *const *const c_char,
    ) -> c_int {
        let a = args(argc, argv);
        if a.factor {
            // Fail closed: a panic in the factor line refuses rather than steps aside.
            return std::panic::catch_unwind(|| factor_line(pamh, a.surface))
                .unwrap_or(PAM_AUTH_ERR);
        }
        std::panic::catch_unwind(|| authenticate(pamh, a.surface)).unwrap_or(PAM_IGNORE)
    }

    /// # Safety
    /// Called by libpam with a valid handle.
    #[no_mangle]
    pub unsafe extern "C" fn pam_sm_setcred(
        _pamh: *mut PamHandle,
        _flags: c_int,
        _argc: c_int,
        _argv: *const *const c_char,
    ) -> c_int {
        PAM_IGNORE
    }

    /// # Safety
    /// Called by libpam with a valid handle.
    #[no_mangle]
    pub unsafe extern "C" fn pam_sm_acct_mgmt(
        _pamh: *mut PamHandle,
        _flags: c_int,
        _argc: c_int,
        _argv: *const *const c_char,
    ) -> c_int {
        PAM_IGNORE
    }

    unsafe fn chauthtok(pamh: *mut PamHandle, flags: c_int) -> c_int {
        if flags & PAM_PRELIM_CHECK != 0 {
            return PAM_IGNORE;
        }
        if flags & PAM_UPDATE_AUTHTOK == 0 {
            return PAM_IGNORE;
        }
        let mut item: *const c_void = std::ptr::null();
        if pam_get_item(pamh, PAM_USER, &mut item) != PAM_SUCCESS {
            return PAM_IGNORE;
        }
        let Some(user) = cstr(item as *const c_char) else {
            return PAM_IGNORE;
        };
        let path = socket_path();
        match ask(&path, &request(LocalOp::Status, &user, "", None), SHORT) {
            Some(r) if r.enabled => {}
            _ => return PAM_IGNORE,
        }
        let (mut old, mut new): (*const c_char, *const c_char) =
            (std::ptr::null(), std::ptr::null());
        pam_get_item(
            pamh,
            PAM_OLDAUTHTOK,
            &mut old as *mut _ as *mut *const c_void,
        );
        if pam_get_authtok(pamh, PAM_AUTHTOK, &mut new, std::ptr::null()) != PAM_SUCCESS {
            return PAM_AUTHTOK_ERR;
        }
        let (Some(old), Some(new)) = (cstr(old), cstr(new)) else {
            return PAM_IGNORE;
        };
        let Some(r) = ask(
            &path,
            &request(LocalOp::ChangePassword, &user, &old, Some(&new)),
            SHORT,
        ) else {
            return PAM_IGNORE;
        };
        match r.result {
            LocalResult::Ok => PAM_SUCCESS,
            LocalResult::NotEnabled | LocalResult::NotAllowed => PAM_IGNORE,
            _ => {
                say(
                    pamh,
                    PAM_ERROR_MSG,
                    r.message
                        .as_deref()
                        .unwrap_or("The password couldn't be changed."),
                );
                PAM_AUTHTOK_ERR
            }
        }
    }

    /// # Safety
    /// Called by libpam with a valid handle.
    #[no_mangle]
    pub unsafe extern "C" fn pam_sm_chauthtok(
        pamh: *mut PamHandle,
        flags: c_int,
        _argc: c_int,
        _argv: *const *const c_char,
    ) -> c_int {
        std::panic::catch_unwind(|| chauthtok(pamh, flags)).unwrap_or(PAM_IGNORE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(result: LocalResult) -> LocalResponse {
        LocalResponse::new(1, result)
    }

    #[test]
    fn answers_map_to_pam_results() {
        let mut ok = resp(LocalResult::Ok);
        ok.account = Some("jane-doe".into());
        assert_eq!(
            decide(&ok),
            Action::Success {
                account: "jane-doe".into()
            }
        );
        assert!(matches!(
            decide(&resp(LocalResult::Ok)),
            Action::Refuse {
                code: PAM_AUTH_ERR,
                ..
            }
        ));
        assert_eq!(
            decide(&resp(LocalResult::NotEnabled)),
            Action::Ignore { account: None }
        );
        let mut off = resp(LocalResult::Offline);
        off.account = Some("jane-doe".into());
        assert_eq!(
            decide(&off),
            Action::Ignore {
                account: Some("jane-doe".into())
            }
        );
        assert!(matches!(
            decide(&resp(LocalResult::BadCredentials)),
            Action::Refuse {
                code: PAM_AUTH_ERR,
                ..
            }
        ));
        let mut locked = resp(LocalResult::Locked);
        locked.retry_after_secs = Some(61);
        match decide(&locked) {
            Action::Refuse { code, message } => {
                assert_eq!(code, PAM_MAXTRIES);
                assert!(message.contains("2 minutes"), "{message}");
            }
            a => panic!("{a:?}"),
        }
        let mut mc = resp(LocalResult::MustChange);
        mc.password_min_length = Some(14);
        assert_eq!(
            decide(&mc),
            Action::AskNewPassword {
                min_length: 14,
                reason: None
            }
        );
        assert!(matches!(
            decide(&resp(LocalResult::NotAllowed)),
            Action::Refuse {
                code: PAM_PERM_DENIED,
                ..
            }
        ));
        // A newer agent's answer this module doesn't know: step aside.
        let unknown: LocalResponse = serde_json::from_str(r#"{"v":1,"result":"later"}"#).unwrap();
        assert_eq!(decide(&unknown), Action::Ignore { account: None });
    }

    #[test]
    fn factor_line_arguments() {
        let a = parse_args(&["factor", "surface=unlock"]);
        assert!(a.factor);
        assert_eq!(a.surface, Surface::Unlock);
        let b = parse_args::<&str>(&[]);
        assert!(!b.factor);
        assert_eq!(b.surface, Surface::Console);
        assert_eq!(parse_args(&["surface=later"]).surface, Surface::Unknown);
    }

    #[test]
    fn factor_answers_map_to_steps() {
        let status = |n: Option<Need>| {
            let mut r = resp(LocalResult::Status);
            r.factor = n;
            r
        };
        assert_eq!(factor_step(None), FactorStep::AgentDown);
        assert_eq!(
            factor_step(Some(&status(Some(Need::Factor)))),
            FactorStep::Ask
        );
        assert_eq!(
            factor_step(Some(&status(Some(Need::Register)))),
            FactorStep::MustRegister
        );
        assert!(matches!(
            factor_step(Some(&status(Some(Need::RegisterSoon)))),
            FactorStep::Remind(_)
        ));
        assert_eq!(
            factor_step(Some(&status(Some(Need::None)))),
            FactorStep::Pass
        );
        // An older agent answers `unknown` to the new op, or `status` without the field.
        assert_eq!(
            factor_step(Some(&resp(LocalResult::Unknown))),
            FactorStep::Pass
        );
        assert_eq!(factor_step(Some(&status(None))), FactorStep::Pass);
        // The agent down fails closed except for root.
        assert_eq!(agent_down("ana"), PAM_AUTH_ERR);
        assert_eq!(agent_down("root"), PAM_IGNORE);
        let mut locked = resp(LocalResult::Locked);
        locked.retry_after_secs = Some(61);
        assert_eq!(checked(Some(&locked)), Checked::Locked { minutes: 2 });
        assert_eq!(checked(Some(&resp(LocalResult::Ok))), Checked::Pass);
        assert_eq!(checked(Some(&resp(LocalResult::Unlocked))), Checked::Pass);
        assert_eq!(checked(Some(&resp(LocalResult::WrongCode))), Checked::Wrong);
        assert_eq!(checked(None), Checked::Failed);
    }

    #[test]
    fn security_keys_first() {
        use mdm_core::signin_factor::{KeyProblem, Kind};
        let mut s = resp(LocalResult::Status);
        s.factor = Some(Need::Factor);
        s.factor_kinds = vec![Kind::Totp];
        assert_eq!(key_offer(Some(&s)), None);
        s.factor_kinds.push(Kind::SecurityKey);
        assert_eq!(key_offer(Some(&s)), Some(false));
        s.key_pin = true;
        assert_eq!(key_offer(Some(&s)), Some(true));
        let l = key_request("ana", Surface::Console, Some("4711"));
        assert_eq!(l.matches('\n').count(), 1);
        let v: serde_json::Value = serde_json::from_str(l.trim()).unwrap();
        assert_eq!(v["op"], "factor_key");
        assert_eq!(v["pin"], "4711");
        assert!(!key_request("ana", Surface::Ssh, None).contains("pin"));
        assert_eq!(key_checked(Some(&resp(LocalResult::Ok))), KeyChecked::Pass);
        assert_eq!(
            key_checked(Some(&resp(LocalResult::WrongCode))),
            KeyChecked::Wrong
        );
        let mut p = resp(LocalResult::KeyProblem);
        p.key_problem = Some(KeyProblem::NoKey);
        assert!(matches!(key_checked(Some(&p)), KeyChecked::Problem(t) if t.contains("plugged")));
        // An older agent: on to the code, quietly; the agent down fails closed.
        assert_eq!(
            key_checked(Some(&resp(LocalResult::Unknown))),
            KeyChecked::Problem(String::new())
        );
        assert_eq!(key_checked(None), KeyChecked::Failed);
    }

    #[test]
    fn factor_requests() {
        let l = factor_request(
            LocalOp::FactorCheck,
            "ana",
            Surface::Ssh,
            Some("123456"),
            None,
        );
        let v: serde_json::Value = serde_json::from_str(l.trim()).unwrap();
        assert_eq!(v["op"], "factor_check");
        assert_eq!(v["surface"], "ssh");
        assert_eq!(v["code"], "123456");
        assert!(v.get("action").is_none());
        let u = factor_request(
            LocalOp::Unlock,
            "ana",
            Surface::Console,
            Some("c"),
            Some("x"),
        );
        let v: serde_json::Value = serde_json::from_str(u.trim()).unwrap();
        assert_eq!(v["action"], BYPASS_ACTION);
        assert_eq!(v["challenge"], "x");
    }

    #[test]
    fn request_is_one_line() {
        let l = request(LocalOp::Signin, "jane", "pw with\nnewline", Some("n"));
        assert_eq!(l.matches('\n').count(), 1);
        assert!(l.ends_with('\n'));
    }
}
