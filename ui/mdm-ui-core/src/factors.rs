// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The tray's **Sign-in security…** window, shared by every front end (contract §35.7,
//! docs/design/identity-sso-and-sign-in-security.md "Second factors at the OS sign-in"): the
//! words it shows, the agent's refusals in plain language, and the QR code of a new
//! authenticator entry (dark modules on white with a quiet zone, error correction L).
//!
//! The flow itself is [`run`]: list, add (password, QR code, a code from the app, recovery codes
//! shown once), remove (password). Front ends implement [`FactorUi`] with their own dialogs; the
//! secret and the password stay in memory only and go to the agent service, never anywhere else.

use crate::i18n::{tr, trf, trn};
use crate::Client;
use mdm_core::local::LocalError;
use mdm_core::signin_factor::{FactorStarted, Kind, Mode, MyFactors, Need};
use uuid::Uuid;

/// A QR code as modules, with a quiet zone of four modules on every side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qr {
    /// Modules per side, quiet zone included.
    pub width: usize,
    /// Row by row, `true` = dark.
    pub dark: Vec<bool>,
}

/// The quiet zone the QR code standard asks for.
pub const QUIET: usize = 4;

impl Qr {
    /// The code for `text`, or `None` when it doesn't fit in a QR code.
    pub fn new(text: &str) -> Option<Qr> {
        let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L)
            .ok()?;
        let w = code.width();
        let colors = code.to_colors();
        let width = w + 2 * QUIET;
        let mut dark = vec![false; width * width];
        for y in 0..w {
            for x in 0..w {
                dark[(y + QUIET) * width + x + QUIET] = colors[y * w + x] == qrcode::Color::Dark;
            }
        }
        Some(Qr { width, dark })
    }

    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        x < self.width && y < self.width && self.dark[y * self.width + x]
    }

    /// Two module rows per text line with the half-block characters, for a dialog that shows
    /// text in black on white (zenity's Pango markup, kdialog's rich text). Each line is
    /// `width` characters.
    pub fn half_blocks(&self) -> Vec<String> {
        (0..self.width.div_ceil(2))
            .map(|r| {
                (0..self.width)
                    .map(
                        |x| match (self.is_dark(x, 2 * r), self.is_dark(x, 2 * r + 1)) {
                            (true, true) => '█',
                            (true, false) => '▀',
                            (false, true) => '▄',
                            (false, false) => ' ',
                        },
                    )
                    .collect()
            })
            .collect()
    }
}

/// The secret grouped in fours, easier to type by hand into an app.
pub fn grouped(secret: &str) -> String {
    secret
        .chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// What a factor kind is called on screen.
pub fn kind_label(k: Kind) -> String {
    match k {
        Kind::Totp => tr("Authenticator app"),
        Kind::Hotp => tr("Authenticator app (counter)"),
        Kind::SecurityKey => tr("Security key"),
        Kind::Recovery => tr("Recovery code"),
        Kind::Unknown => tr("Other"),
    }
}

/// The kind **Add an authenticator app** registers: time-based where the policy allows it.
/// Security keys and hardware tokens have buttons of their own.
pub fn add_kind(f: &MyFactors) -> Option<Kind> {
    [Kind::Totp, Kind::Hotp]
        .into_iter()
        .find(|k| f.allowed.contains(k))
}

/// The window's explanation: what the policy asks of this account, and what it holds.
pub fn summary(f: &MyFactors) -> String {
    let mut out = match (f.mode, f.need) {
        (Mode::Off, _) => tr("Second factors at the sign-in are not turned on for this device."),
        (_, Need::None) if f.factors.is_empty() => tr(
            "Your organization lets you add an authenticator app. You would then type a code from it when you sign in to this device.",
        ),
        (_, Need::Register) => tr(
            "Your organization asks for a second factor when you sign in to this device. Add an authenticator app now: until you do, you can't sign in.",
        ),
        (_, Need::RegisterSoon) => match f.register_by {
            Some(t) => trf(
                "Your organization asks for a second factor when you sign in to this device. Add an authenticator app before {date}.",
                &[("date", &t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M"))],
            ),
            None => tr(
                "Your organization asks for a second factor when you sign in to this device. Add an authenticator app soon.",
            ),
        },
        _ => tr("When you sign in to this device you type a code from your authenticator app."),
    };
    out.push_str("\n\n");
    out.push_str(&trf("Account: {account}", &[("account", &f.account)]));
    if !f.factors.is_empty() || f.recovery_codes_left > 0 {
        out.push('\n');
        out.push_str(&trn(
            i64::from(f.recovery_codes_left),
            "{n} recovery code left",
            "{n} recovery codes left",
            &[("n", &f.recovery_codes_left)],
        ));
    }
    out
}

/// A factor as one line of the list.
pub fn factor_line(label: &str, kind: Kind) -> String {
    let kind_name = kind_label(kind);
    // The tray names an app after its kind when the person gives no name: say it once.
    if label.trim().is_empty() || label.trim() == kind_name {
        kind_name
    } else {
        format!("{} ({})", label.trim(), kind_name)
    }
}

/// An agent refusal in plain words (the agent's own message for anything else).
pub fn problem(e: &LocalError) -> String {
    match e.code.as_str() {
        "wrong_code" => tr("That code doesn't match. Type the code your app shows now."),
        "unknown_token" => tr(
            "No free token with that serial number is assigned to you. Check the number, or ask IT to assign the token to you.",
        ),
        "not_offered" => tr("Second factors at the sign-in are not turned on for this device."),
        "unavailable" => tr(
            "The MyDM server can't be reached right now. Adding or removing a factor needs it; try again later.",
        ),
        "refused" if e.message == "wrong password" => tr("Wrong password."),
        "refused" if e.message.starts_with("too many wrong passwords") => {
            tr("Too many wrong passwords. Wait a few minutes, then try again.")
        }
        _ => e.message.clone(),
    }
}

/// What the person chose in the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    Add,
    /// Add a hardware token an admin assigned (contract §35.8).
    AddToken,
    /// Add a FIDO2 or U2F security key plugged into this device (contract §35.9).
    AddKey,
    Remove(Uuid),
    Close,
}

/// The dialogs of one front end. Every method blocks until the person answered; `None` means
/// cancelled.
pub trait FactorUi {
    /// The list: `summary`, the factors, Add (when `can_add`), Add a hardware token (when
    /// `can_add_token`), Add a security key (when `can_add_key`) and Remove per factor.
    fn choose(
        &mut self,
        f: &MyFactors,
        summary: &str,
        can_add: bool,
        can_add_token: bool,
        can_add_key: bool,
    ) -> Choice;
    /// One line of text (a token's serial number, a code it shows), with `prompt` above the
    /// field and `problem` (why the last answer was refused) under it.
    fn entry(&mut self, title: &str, prompt: &str, problem: Option<&str>) -> Option<String>;
    /// The account's password, with `prompt` above the field.
    fn password(&mut self, prompt: &str) -> Option<String>;
    /// The QR code and the secret of a new entry; the person types the code the app shows.
    /// `problem` is the reason the last code was refused.
    fn scan(&mut self, started: &FactorStarted, problem: Option<&str>) -> Option<String>;
    /// The new recovery codes, shown once.
    fn recovery_codes(&mut self, codes: &[String]);
    /// A message; `warning` for a failure.
    fn tell(&mut self, head: &str, body: &str, warning: bool);
}

/// The whole **Sign-in security…** flow over a fresh connection to the agent.
pub fn run(ui: &mut dyn FactorUi) {
    let mut client = match Client::connect() {
        Ok(c) => c,
        Err(e) => {
            ui.tell(&tr("Sign-in security"), &format!("{e:#}"), true);
            return;
        }
    };
    run_with(&mut client, ui)
}

/// [`run`] over a given connection (tests).
pub fn run_with(client: &mut Client, ui: &mut dyn FactorUi) {
    let head = tr("Sign-in security");
    loop {
        let list = match client.factor_list() {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => return ui.tell(&head, &problem(&e), true),
            Err(e) => return ui.tell(&head, &format!("{e:#}"), true),
        };
        let kind = add_kind(&list).filter(|_| list.mode != Mode::Off);
        let key = list.mode != Mode::Off && list.allowed.contains(&Kind::SecurityKey);
        match ui.choose(&list, &summary(&list), kind.is_some(), kind.is_some(), key) {
            Choice::Close => return,
            Choice::AddKey => {
                if !key {
                    continue;
                }
                if !add_key(client, ui) {
                    return;
                }
            }
            Choice::Add => {
                let Some(kind) = kind else { continue };
                let Some(mut pw) = ui.password(&tr(
                    "Type your password to add an authenticator app to your account.",
                )) else {
                    continue;
                };
                let started = client.factor_start(kind, &kind_label(kind), &pw, None);
                wipe(&mut pw);
                let started = match started {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        ui.tell(&head, &problem(&e), true);
                        continue;
                    }
                    Err(e) => return ui.tell(&head, &format!("{e:#}"), true),
                };
                let done = tr("Added. From now on, type a code from the app when you sign in.");
                if !confirm(client, ui, started.id, &done, |ui, why| {
                    ui.scan(&started, why)
                }) {
                    return;
                }
            }
            Choice::AddToken => {
                if kind.is_none() {
                    continue;
                }
                let title = tr("Add a hardware token");
                let Some(serial) = ui.entry(
                    &title,
                    &tr("Type the serial number printed on your token."),
                    None,
                ) else {
                    continue;
                };
                let serial = serial.trim().to_string();
                if serial.is_empty() {
                    continue;
                }
                let Some(mut pw) = ui.password(&tr(
                    "Type your password to add a hardware token to your account.",
                )) else {
                    continue;
                };
                let started = client.factor_start(Kind::Hotp, "", &pw, Some(&serial));
                wipe(&mut pw);
                let started = match started {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        ui.tell(&head, &problem(&e), true);
                        continue;
                    }
                    Err(e) => return ui.tell(&head, &format!("{e:#}"), true),
                };
                let ask = trf(
                    "Press the button on token {serial} and type the code it shows.",
                    &[("serial", &serial)],
                );
                let done = tr("Added. From now on, type a code from your token when you sign in.");
                if !confirm(client, ui, started.id, &done, |ui, why| {
                    ui.entry(&title, &ask, why)
                }) {
                    return;
                }
            }
            Choice::Remove(id) => {
                let Some(mut pw) = ui.password(&tr(
                    "Type your password to remove this factor from your account.",
                )) else {
                    continue;
                };
                let r = client.factor_remove(id, &pw);
                wipe(&mut pw);
                match r {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => ui.tell(&head, &problem(&e), true),
                    Err(e) => return ui.tell(&head, &format!("{e:#}"), true),
                }
            }
        }
    }
}

/// What the window says about a security key the agent couldn't use (`code` is the
/// [`KeyProblem`](mdm_core::signin_factor::KeyProblem) the agent answered).
pub fn key_problem(e: &LocalError) -> Option<String> {
    use mdm_core::signin_factor::KeyProblem as P;
    Some(match P::parse(&e.code)? {
        P::NoKey => tr("No security key found. Plug in your key and try again."),
        P::SeveralKeys => tr("More than one security key is plugged in. Leave only the one to add."),
        P::NotRegistered => tr("This security key isn't added to your account."),
        P::Timeout => tr("The key wasn't touched in time. Try again."),
        P::PinRequired => tr("Type your security key's PIN."),
        P::PinInvalid => tr("Wrong PIN for the security key."),
        P::PinBlocked => tr(
            "The security key's PIN is blocked after too many wrong tries. Reset the key with its maker's tool.",
        ),
        P::PinNotSet => tr(
            "Your organization wants a PIN on the security key, and it has none. Set one with the key maker's tool, then try again.",
        ),
        P::NoPinSupport => tr(
            "Your organization wants a security key with a PIN, and this key can't check one.",
        ),
        P::Excluded => tr("This security key is already added to your account."),
        P::Failed => tr("The security key didn't answer as expected. Try again or use another key."),
        P::Unknown => return None,
    })
}

/// Add a security key: password, then the key (touch, and its PIN when the agent asks for it).
/// `false`: the agent is gone, stop the window.
fn add_key(client: &mut Client, ui: &mut dyn FactorUi) -> bool {
    use mdm_core::signin_factor::KeyProblem as P;
    let head = tr("Sign-in security");
    let title = tr("Add a security key");
    let Some(mut pw) = ui.password(&tr(
        "Type your password to add a security key to your account.",
    )) else {
        return true;
    };
    ui.tell(
        &title,
        &tr("Plug in your security key, choose OK, then touch the key when it blinks."),
        false,
    );
    let mut pin: Option<String> = None;
    let mut why: Option<String> = None;
    let r = loop {
        let mut given = pin.take();
        let r = client.factor_start_key(&tr("Security key"), &pw, given.as_deref());
        if let Some(p) = given.as_mut() {
            wipe(p);
        }
        match r {
            Ok(Err(e)) if matches!(P::parse(&e.code), Some(P::PinRequired | P::PinInvalid)) => {
                if P::parse(&e.code) == Some(P::PinInvalid) {
                    why = key_problem(&e);
                }
                let mut ask =
                    tr("Type your security key's PIN, then touch the key when it blinks.");
                if let Some(w) = why.take() {
                    ask = format!(
                        "{w}

{ask}"
                    );
                }
                match ui.password(&ask) {
                    Some(p) if !p.is_empty() => pin = Some(p),
                    _ => break None,
                }
            }
            r => break Some(r),
        }
    };
    wipe(&mut pw);
    match r {
        None => true,
        Some(Ok(Ok(d))) => {
            if !d.recovery_codes.is_empty() {
                ui.recovery_codes(&d.recovery_codes);
            } else {
                ui.tell(
                    &head,
                    &tr("Added. From now on, touch your security key when you sign in."),
                    false,
                );
            }
            true
        }
        Some(Ok(Err(e))) => {
            let m = key_problem(&e).unwrap_or_else(|| problem(&e));
            ui.tell(&head, &m, true);
            true
        }
        Some(Err(e)) => {
            ui.tell(&head, &format!("{e:#}"), true);
            false
        }
    }
}

/// Ask for codes until one confirms the new factor (`false`: the agent is gone, stop the window).
fn confirm(
    client: &mut Client,
    ui: &mut dyn FactorUi,
    id: Uuid,
    done: &str,
    mut ask: impl FnMut(&mut dyn FactorUi, Option<&str>) -> Option<String>,
) -> bool {
    let head = tr("Sign-in security");
    let mut why: Option<String> = None;
    while let Some(code) = ask(ui, why.as_deref()) {
        let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
        match client.factor_confirm(id, &code) {
            Ok(Ok(d)) => {
                if !d.recovery_codes.is_empty() {
                    ui.recovery_codes(&d.recovery_codes);
                } else {
                    ui.tell(&head, done, false);
                }
                break;
            }
            Ok(Err(e)) if e.code == "wrong_code" => why = Some(problem(&e)),
            Ok(Err(e)) => {
                ui.tell(&head, &problem(&e), true);
                break;
            }
            Err(e) => {
                ui.tell(&head, &format!("{e:#}"), true);
                return false;
            }
        }
    }
    true
}

/// Overwrite a password before it is dropped.
fn wipe(s: &mut String) {
    // SAFETY: zero bytes are valid UTF-8.
    unsafe { s.as_bytes_mut().fill(0) };
    s.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// English, without another test switching the language meanwhile.
    fn english() -> std::sync::MutexGuard<'static, ()> {
        let g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        g
    }

    #[test]
    fn qr_has_a_quiet_zone_and_finder_patterns() {
        let q = Qr::new("otpauth://totp/MyDM:ana?secret=JBSWY3DPEHPK3PXP&issuer=MyDM").unwrap();
        assert_eq!(q.dark.len(), q.width * q.width);
        for i in 0..q.width {
            for j in 0..QUIET {
                assert!(!q.is_dark(i, j) && !q.is_dark(j, i));
                assert!(!q.is_dark(i, q.width - 1 - j) && !q.is_dark(q.width - 1 - j, i));
            }
        }
        // The top-left finder pattern: a dark 7x7 ring.
        assert!(q.is_dark(QUIET, QUIET) && q.is_dark(QUIET + 6, QUIET + 6));
        assert!(!q.is_dark(QUIET + 1, QUIET + 1));
        let lines = q.half_blocks();
        assert_eq!(lines.len(), q.width.div_ceil(2));
        assert!(lines.iter().all(|l| l.chars().count() == q.width));
        assert!(lines[0].chars().all(|c| c == ' '), "quiet zone on top");
    }

    #[test]
    fn secret_in_groups_of_four() {
        assert_eq!(grouped("JBSWY3DPEHPK3PXP"), "JBSW Y3DP EHPK 3PXP");
        assert_eq!(grouped("ABCDE"), "ABCD E");
    }

    #[test]
    fn a_factor_named_after_its_kind_is_named_once() {
        let _g = english();
        assert_eq!(
            factor_line("Authenticator app", Kind::Totp),
            "Authenticator app"
        );
        assert_eq!(factor_line("", Kind::SecurityKey), "Security key");
        assert_eq!(
            factor_line("Phone", Kind::Totp),
            "Phone (Authenticator app)"
        );
    }

    #[test]
    fn add_prefers_time_based() {
        let _g = english();
        let mut f = MyFactors {
            account: "ana".into(),
            mode: Mode::Optional,
            need: Need::None,
            allowed: vec![Kind::SecurityKey, Kind::Hotp, Kind::Totp],
            factors: vec![],
            recovery_codes_left: 0,
            register_by: None,
        };
        assert_eq!(add_kind(&f), Some(Kind::Totp));
        f.allowed = vec![Kind::SecurityKey];
        assert_eq!(add_kind(&f), None);
        assert!(summary(&f).contains("ana"));
    }

    #[test]
    fn refusals_in_plain_words() {
        let _g = english();
        let e = |c: &str, m: &str| LocalError {
            code: c.into(),
            message: m.into(),
            versions: vec![],
        };
        assert!(problem(&e("refused", "wrong password")).starts_with("Wrong"));
        assert!(problem(&e("wrong_code", "x")).contains("doesn't match"));
        assert_eq!(problem(&e("refused", "something else")), "something else");
    }
}
