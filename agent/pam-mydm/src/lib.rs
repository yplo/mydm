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
//! The module holds no secret, opens no network connection and writes no file; the password goes
//! only to the agent over the local socket. Everything but the FFI is plain Rust, tested on every
//! platform; the PAM entry points exist only on Linux.

use mdm_core::user_signin::{LocalOp, LocalRequest, LocalResponse, LocalResult, LOCAL_VERSIONS};

/// How long a status or password change may take.
pub const SHORT: std::time::Duration = std::time::Duration::from_secs(30);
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
    };
    let mut s = serde_json::to_string(&r).unwrap_or_default();
    s.push('\n');
    s
}

/// Where the agent listens (`MDM_SIGNIN_SOCKET` for tests only when the process isn't setuid).
pub fn socket_path() -> String {
    mdm_core::user_signin::LOCAL_SOCKET_PATH.to_string()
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

    unsafe fn authenticate(pamh: *mut PamHandle) -> c_int {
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

    /// # Safety
    /// Called by libpam with a valid handle.
    #[no_mangle]
    pub unsafe extern "C" fn pam_sm_authenticate(
        pamh: *mut PamHandle,
        _flags: c_int,
        _argc: c_int,
        _argv: *const *const c_char,
    ) -> c_int {
        std::panic::catch_unwind(|| authenticate(pamh)).unwrap_or(PAM_IGNORE)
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
    fn request_is_one_line() {
        let l = request(LocalOp::Signin, "jane", "pw with\nnewline", Some("n"));
        assert_eq!(l.matches('\n').count(), 1);
        assert!(l.ends_with('\n'));
    }
}
