// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The Windows second-factor check's wording and its decisions (plain Rust, tested on every
//! platform): what the wrapped password tile does after the agent's `factor_status`,
//! `factor_check` and offline unlock answers (`agent_signin@1`, contract §35.4), the same as
//! `pam_mydm`'s factor line on Linux.

use mdm_core::signin_factor::{KeyProblem, Kind, Need, Surface};
use mdm_core::user_signin::{LocalOp, LocalRequest, LocalResponse, LocalResult, LOCAL_VERSIONS};
use mdm_ui_core::i18n::{tr, trf};

/// The offline unlock action that lets an account in without its factor for a while.
pub const BYPASS_ACTION: &str = "bypass_signin_factor";

/// Windows' own providers of strong sign-ins: Windows Hello PIN, Windows Hello for Business,
/// face, fingerprint and smart cards. Hidden by the filter only while the policy's
/// `windows_hello` is `require_factor` (the agent sets [`HIDE_STRONG_VALUE`]).
pub const STRONG_PROVIDERS: [u128; 8] = [
    0xcb82ea12_9f71_446d_89e1_8d0924e1256e, // PINLogonProvider (Windows Hello PIN)
    0xd6886603_9d2f_4eb2_b667_1971041fa96b, // NGC (Windows Hello for Business)
    0x8af662bf_65a0_4d0a_a540_a338a999d36f, // FaceCredentialProvider
    0xbec09223_b018_416d_a0ac_523971b639f5, // WinBio (fingerprint)
    0x8fd7e19c_3bf7_489b_a72c_846ab3678c96, // Smartcard Credential Provider
    0x94596c7e_3744_41ce_893e_bbf09122f76a, // Smartcard PIN Provider
    0x1b283861_754f_4022_ad47_a5eaaa618894, // Smartcard WinRT Provider
    0x1ee7337f_85ac_45e2_a23c_37c753209769, // Smartcard Reader Selection Provider
];

/// Where the agent tells the filter to hide [`STRONG_PROVIDERS`] (`HKLM`, DWORD 1).
pub const HIDE_STRONG_KEY: &str = "SOFTWARE\\MyDM\\SignInFactor";
pub const HIDE_STRONG_VALUE: &str = "HideStrongSignIn";

/// Whether the filter hides the provider `clsid` (`hide_strong`: the agent's value is 1).
pub fn hidden(clsid: u128, hide_strong: bool) -> bool {
    clsid == PASSWORD_PROVIDER || (hide_strong && STRONG_PROVIDERS.contains(&clsid))
}

/// Windows' password provider, which the wrapper shows instead.
pub const PASSWORD_PROVIDER: u128 = 0x60b78e88_ead8_445c_9cfd_0b87f74ea6cd;

/// The built-in Administrator's relative ID: still let in when the agent doesn't answer, so a
/// broken agent never locks every administrator out (`root` on Linux).
pub const BUILTIN_ADMIN_RID: u32 = 500;

pub fn code_label() -> String {
    tr("Verification code")
}
pub fn unlock_label() -> String {
    crate::signin_text::code_label()
}
pub fn cant_use_link() -> String {
    tr("I can't use my authenticator app")
}
pub fn ask_code() -> String {
    tr("Type the code from your authenticator app.")
}
pub fn wrong_code() -> String {
    tr("Wrong code. Type the code your app shows now.")
}
pub fn must_register() -> String {
    tr("A second factor is required and you haven't added one. Ask IT for an unlock code.")
}
pub fn agent_down() -> String {
    tr("MyDM isn't answering, so your second factor can't be checked. Try again in a moment or ask IT.")
}
pub fn not_offered() -> String {
    tr("Unlock codes aren't turned on for this device.")
}
pub fn wrong_unlock() -> String {
    tr("Wrong unlock code. Read the new challenge to IT.")
}
pub fn remind() -> String {
    tr("Your organization will soon ask for a second factor at sign-in. Add one now: MyDM in the notification area, Sign-in security.")
}
pub fn bypassed() -> String {
    tr("Signed in without your second factor. Add a new one now: MyDM in the notification area, Sign-in security.")
}
pub fn challenge_info(device: &str, challenge: &str) -> String {
    trf(
        "Read these to IT for an unlock code. Device ID: {device}. Challenge: {challenge}.",
        &[("device", &device), ("challenge", &challenge)],
    )
}

pub fn key_pin_label() -> String {
    tr("Security key PIN")
}
pub fn ask_code_or_key() -> String {
    tr("Type the code from your authenticator app, or leave it empty, press Enter and touch your security key.")
}
pub fn ask_key_pin() -> String {
    tr("Type your security key's PIN, leave the code empty, press Enter and touch the key. Or type the code from your authenticator app.")
}
pub fn key_wrong() -> String {
    tr("The security key was refused. Use another factor or ask IT.")
}
pub fn key_problem(p: KeyProblem) -> String {
    match p {
        KeyProblem::NoKey => {
            tr("No security key is plugged in. Plug it in and press Enter again, or type a code.")
        }
        KeyProblem::NotRegistered => {
            tr("That security key isn't one you added. Use your own key or type a code.")
        }
        KeyProblem::Timeout => {
            tr("The security key wasn't touched in time. Press Enter and touch it.")
        }
        KeyProblem::PinRequired => tr("Type your security key's PIN first."),
        KeyProblem::PinInvalid => tr("Wrong PIN for the security key."),
        KeyProblem::PinBlocked => tr("Your security key's PIN is blocked. Type a code or ask IT."),
        KeyProblem::PinNotSet | KeyProblem::NoPinSupport => {
            tr("This security key has no PIN. Ask IT.")
        }
        _ => tr("The security key couldn't be used. Type a code or ask IT."),
    }
}

/// A `factor_key` line (contract §35.9): the agent asks the key; `pin` only when typed.
pub fn key_request(user: &str, surface: Surface, pin: Option<&str>) -> String {
    let mut s = serde_json::to_string(&LocalRequest {
        v: LOCAL_VERSIONS[0],
        op: LocalOp::FactorKey,
        username: user.to_string(),
        password: String::new(),
        new_password: None,
        challenge: None,
        code: None,
        action: None,
        surface: Some(surface),
        pin: pin.filter(|p| !p.is_empty()).map(str::to_string),
        request_id: None,
    })
    .unwrap_or_default();
    s.push('\n');
    s
}

/// From `factor_status`: `Some(pin)` when the account has a security key (`pin`: the policy
/// wants the key's PIN, so the PIN field shows).
pub fn key_offer(r: Option<&LocalResponse>) -> Option<bool> {
    let r = r?;
    r.factor_kinds
        .contains(&Kind::SecurityKey)
        .then_some(r.key_pin)
}

/// The agent's answer to `factor_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStep {
    Pass,
    /// The signature was refused (counted as a wrong factor).
    Wrong,
    Locked {
        secs: u64,
    },
    /// The key couldn't be used; nothing counted.
    Problem(KeyProblem),
    Failed,
}

pub fn key_checked(r: Option<&LocalResponse>) -> KeyStep {
    match r {
        None => KeyStep::Failed,
        Some(r) if r.result == LocalResult::KeyProblem => {
            KeyStep::Problem(r.key_problem.unwrap_or(KeyProblem::Failed))
        }
        // An older agent without `factor_key`.
        Some(r) if r.result == LocalResult::Unknown => KeyStep::Problem(KeyProblem::Failed),
        Some(r) => match checked(Some(r)) {
            Checked::Pass => KeyStep::Pass,
            Checked::Wrong => KeyStep::Wrong,
            Checked::Locked { secs } => KeyStep::Locked { secs },
            Checked::Failed => KeyStep::Failed,
        },
    }
}

/// One line for the agent's sign-in pipe.
pub fn request(
    op: LocalOp,
    user: &str,
    surface: Surface,
    code: Option<&str>,
    challenge: Option<&str>,
) -> String {
    let bypass = matches!(op, LocalOp::UnlockChallenge | LocalOp::Unlock);
    let mut s = serde_json::to_string(&LocalRequest {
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
    })
    .unwrap_or_default();
    s.push('\n');
    s
}

/// What the tile does after `factor_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Nothing to ask (no setting, not covered, exempt, a bypass running, an older agent).
    Pass,
    /// Nothing to ask yet; tell the person to add a factor.
    Remind,
    /// Ask for a code.
    Ask,
    /// Required and none registered: only an offline unlock code lets them in.
    MustRegister,
    /// The agent didn't answer.
    AgentDown,
}

pub fn step(r: Option<&LocalResponse>) -> Step {
    let Some(r) = r else {
        return Step::AgentDown;
    };
    if r.result != LocalResult::Status {
        return Step::Pass;
    }
    match r.factor {
        Some(Need::Factor) => Step::Ask,
        Some(Need::Register) => Step::MustRegister,
        Some(Need::RegisterSoon) => Step::Remind,
        _ => Step::Pass,
    }
}

/// The agent's answer to a code or an unlock code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    Pass,
    Wrong,
    Locked { secs: u64 },
    Failed,
}

pub fn checked(r: Option<&LocalResponse>) -> Checked {
    match r.map(|r| (&r.result, r.retry_after_secs)) {
        Some((LocalResult::Ok | LocalResult::NotEnabled | LocalResult::Unlocked, _)) => {
            Checked::Pass
        }
        Some((LocalResult::WrongCode, _)) => Checked::Wrong,
        Some((LocalResult::Locked, s)) => Checked::Locked {
            secs: s.unwrap_or(60),
        },
        _ => Checked::Failed,
    }
}

/// The account name the factors use: local accounts without the computer's name (`PC\ana`,
/// `.\ana` -> `ana`), domain and Entra accounts as `DOMAIN\name`, the same as the tray.
pub fn account_name(typed: &str, computer: &str) -> String {
    let typed = typed.trim();
    if let Some((d, u)) = typed.split_once('\\') {
        if d == "." || d.eq_ignore_ascii_case(computer) {
            return u.to_string();
        }
        return typed.to_string();
    }
    typed.to_string()
}

/// Whether the agent being down still lets this account in (the built-in Administrator only).
pub fn let_in_when_down(rid: Option<u32>) -> bool {
    rid == Some(BUILTIN_ADMIN_RID)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_and_checks() {
        assert_eq!(step(None), Step::AgentDown);
        let mut s = LocalResponse::new(1, LocalResult::Status);
        s.factor = Some(Need::Factor);
        assert_eq!(step(Some(&s)), Step::Ask);
        s.factor = Some(Need::Register);
        assert_eq!(step(Some(&s)), Step::MustRegister);
        s.factor = Some(Need::RegisterSoon);
        assert_eq!(step(Some(&s)), Step::Remind);
        s.factor = Some(Need::None);
        assert_eq!(step(Some(&s)), Step::Pass);
        // An older agent without the ops.
        assert_eq!(
            step(Some(&LocalResponse::new(1, LocalResult::Unknown))),
            Step::Pass
        );
        assert_eq!(
            checked(Some(&LocalResponse::new(1, LocalResult::Ok))),
            Checked::Pass
        );
        assert_eq!(
            checked(Some(&LocalResponse::new(1, LocalResult::WrongCode))),
            Checked::Wrong
        );
        let mut l = LocalResponse::new(1, LocalResult::Locked);
        l.retry_after_secs = Some(120);
        assert_eq!(checked(Some(&l)), Checked::Locked { secs: 120 });
        assert_eq!(checked(None), Checked::Failed);
    }

    #[test]
    fn hides_strong_tiles_only_when_asked() {
        assert!(hidden(PASSWORD_PROVIDER, false));
        let pin = STRONG_PROVIDERS[0];
        assert!(!hidden(pin, false) && hidden(pin, true));
        // Anything else (a third-party provider, MyDM's own) is never hidden.
        assert!(!hidden(0x5a1f3c2e_8b47_4d19_a6e0_3c9b2f71d846, true));
    }

    #[test]
    fn security_keys() {
        let mut s = LocalResponse::new(1, LocalResult::Status);
        s.factor = Some(Need::Factor);
        assert_eq!(key_offer(Some(&s)), None);
        s.factor_kinds = vec![Kind::SecurityKey];
        s.key_pin = true;
        assert_eq!(key_offer(Some(&s)), Some(true));
        let l = key_request("ana", Surface::Unlock, Some("4711"));
        let v: serde_json::Value = serde_json::from_str(l.trim()).unwrap();
        assert_eq!(v["op"], "factor_key");
        assert_eq!(v["pin"], "4711");
        assert!(!key_request("ana", Surface::Console, Some("")).contains("pin"));
        let mut p = LocalResponse::new(1, LocalResult::KeyProblem);
        p.key_problem = Some(KeyProblem::NoKey);
        assert_eq!(key_checked(Some(&p)), KeyStep::Problem(KeyProblem::NoKey));
        assert_eq!(
            key_checked(Some(&LocalResponse::new(1, LocalResult::Ok))),
            KeyStep::Pass
        );
        assert_eq!(
            key_checked(Some(&LocalResponse::new(1, LocalResult::WrongCode))),
            KeyStep::Wrong
        );
        assert_eq!(key_checked(None), KeyStep::Failed);
        for p in [
            KeyProblem::NoKey,
            KeyProblem::PinInvalid,
            KeyProblem::Failed,
        ] {
            assert!(!key_problem(p).is_empty());
        }
    }

    #[test]
    fn names_and_requests() {
        assert_eq!(account_name("PC1\\ana", "pc1"), "ana");
        assert_eq!(account_name(".\\ana", "pc1"), "ana");
        assert_eq!(account_name("CORP\\ana", "pc1"), "CORP\\ana");
        assert_eq!(account_name(" ana ", "pc1"), "ana");
        assert!(
            let_in_when_down(Some(500)) && !let_in_when_down(Some(1001)) && !let_in_when_down(None)
        );
        let r = request(
            LocalOp::Unlock,
            "ana",
            Surface::Unlock,
            Some("1234"),
            Some("c"),
        );
        assert_eq!(r.matches('\n').count(), 1);
        let v: serde_json::Value = serde_json::from_str(r.trim()).unwrap();
        assert_eq!(v["action"], BYPASS_ACTION);
        assert_eq!(v["surface"], "unlock");
        let c = request(
            LocalOp::FactorCheck,
            "ana",
            Surface::Console,
            Some("1"),
            None,
        );
        assert!(!c.contains("action"), "{c}");
    }
}
