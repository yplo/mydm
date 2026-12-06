// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! **Sign-in security…**: the person's own second factors at the OS sign-in (contract §35.7).
//! The flow is `mdm_ui_core::factors::run`; this file holds the dialogs. Windows: a task dialog
//! for the list and dialog boxes for the password, the QR code and the recovery codes, the last
//! two kept out of screenshots and screen sharing (`SetWindowDisplayAffinity`). Linux: zenity or
//! kdialog, the QR code drawn with half-block characters in black on white (a dialog tool can't
//! be kept out of screen capture). Runs on its own thread; the secret and the password are never
//! on a command line or on disk.

use mdm_core::signin_factor::{FactorStarted, MyFactors};
use mdm_ui_core::factors::{self, Choice, FactorUi};
use mdm_ui_core::i18n::{tr, trf};

/// Open the window on its own thread (the tray's message loop or D-Bus handler must not wait).
pub fn open() {
    std::thread::spawn(run_here);
}

/// The flow on this thread (`mydm-tray --signin-security`, lab screenshots).
pub fn run_here() {
    #[cfg(windows)]
    let mut ui = win::WinUi;
    #[cfg(unix)]
    let mut ui = match linux::LinuxUi::new() {
        Some(u) => u,
        None => {
            eprintln!(
                "{}",
                tr("Install zenity or kdialog to manage sign-in security from the tray.")
            );
            return;
        }
    };
    factors::run(&mut ui);
}

/// The list's lines: one per factor.
fn factor_lines(f: &MyFactors) -> Vec<(uuid::Uuid, String)> {
    f.factors
        .iter()
        .map(|x| (x.id, factors::factor_line(&x.label, x.kind)))
        .collect()
}

#[cfg(windows)]
mod win {
    use super::*;
    use mdm_ui_core::factors::Qr;
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::System::LibraryLoader::*;
    use windows_sys::Win32::UI::Controls::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    const IDC_PW: i32 = 1201;
    const IDC_QR: i32 = 1202;
    const IDC_SECRET: i32 = 1203;
    const IDC_CODE: i32 = 1204;
    const IDC_CODES: i32 = 1206;
    const ID_ADD: i32 = 1300;
    const ID_ADD_TOKEN: i32 = 1301;
    const ID_ADD_KEY: i32 = 1302;
    const ID_REMOVE: i32 = 1400;
    /// Windows 10 2004+: the window shows on screen but not in captures; older builds black
    /// it out in captures instead (`WDA_MONITOR`).
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x11;
    const WDA_MONITOR: u32 = 0x01;
    /// Static control styles (Win32 SS_LEFT, SS_OWNERDRAW; not in windows-sys's features here).
    const SS_LEFT: u32 = 0;
    const SS_OWNERDRAW: u32 = 0x0D;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub struct WinUi;

    /// What a dialog box shows and what it returns.
    struct State {
        qr: Option<Qr>,
        /// Read from this edit control on OK.
        read: i32,
        result: Option<String>,
        /// Keep the window out of screen capture.
        private: bool,
    }

    /// A dialog template in memory (DLGTEMPLATE + DLGITEMTEMPLATEs), as `win.rs` builds them.
    struct Dlg(Vec<u16>, u16);

    impl Dlg {
        fn new(title: &str, cx: i16, cy: i16) -> Dlg {
            let mut v = vec![];
            let style = DS_MODALFRAME as u32
                | DS_SETFONT as u32
                | DS_CENTER as u32
                | WS_POPUP
                | WS_CAPTION
                | WS_SYSMENU;
            v.extend([style as u16, (style >> 16) as u16, 0, 0]);
            v.extend([0u16, 0, 0, cx as u16, cy as u16]);
            v.extend([0, 0]);
            let mut d = Dlg(v, 0);
            d.str(title);
            d.0.push(9);
            d.str("Segoe UI");
            d
        }
        fn str(&mut self, s: &str) {
            self.0.extend(s.encode_utf16());
            self.0.push(0);
        }
        #[allow(clippy::too_many_arguments)]
        fn item(
            &mut self,
            style: u32,
            x: i16,
            y: i16,
            cx: i16,
            cy: i16,
            id: i32,
            class: u16,
            title: &str,
        ) {
            if self.0.len() % 2 == 1 {
                self.0.push(0);
            }
            let style = style | WS_CHILD | WS_VISIBLE;
            self.0.extend([style as u16, (style >> 16) as u16, 0, 0]);
            self.0
                .extend([x as u16, y as u16, cx as u16, cy as u16, id as u16]);
            self.0.extend([0xFFFF, class]);
            self.str(title);
            self.0.push(0);
            self.1 += 1;
        }
        fn text(&mut self, x: i16, y: i16, cx: i16, cy: i16, s: &str) {
            self.item(SS_LEFT, x, y, cx, cy, 0xFFFF, 0x0082, s);
        }
        #[allow(clippy::too_many_arguments)]
        fn edit(&mut self, style: u32, x: i16, y: i16, cx: i16, cy: i16, id: i32, s: &str) {
            self.item(style | WS_BORDER | WS_TABSTOP, x, y, cx, cy, id, 0x0081, s);
        }
        fn button(&mut self, default: bool, x: i16, y: i16, id: i32, s: &str) {
            let kind = if default {
                BS_DEFPUSHBUTTON
            } else {
                BS_PUSHBUTTON
            };
            let style = (kind as u32) | WS_TABSTOP;
            self.item(style, x, y, 60, 14, id, 0x0080, s);
        }
        fn finish(mut self) -> Vec<u32> {
            self.0[4] = self.1;
            if self.0.len() % 2 == 1 {
                self.0.push(0);
            }
            self.0
                .chunks(2)
                .map(|c| c[0] as u32 | ((c.get(1).copied().unwrap_or(0) as u32) << 16))
                .collect()
        }
    }

    unsafe fn read(h: HWND, id: i32) -> String {
        let mut buf = vec![0u16; 1100];
        let n = GetDlgItemTextW(h, id, buf.as_mut_ptr(), buf.len() as i32);
        let s = String::from_utf16_lossy(&buf[..(n as usize).min(buf.len())]);
        buf.fill(0);
        s
    }

    unsafe extern "system" fn proc_(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
        match msg {
            WM_INITDIALOG => {
                SetWindowLongPtrW(h, GWLP_USERDATA, lp as _);
                let st = &*(lp as *const Mutex<State>);
                if st.lock().unwrap().private
                    && SetWindowDisplayAffinity(h, WDA_EXCLUDEFROMCAPTURE) == 0
                {
                    SetWindowDisplayAffinity(h, WDA_MONITOR);
                }
                SetForegroundWindow(h);
                // Straight into the field the person types in (the code, the password).
                let read = st.lock().unwrap().read;
                let field = if read != 0 {
                    GetDlgItem(h, read)
                } else {
                    std::ptr::null_mut()
                };
                if !field.is_null() {
                    windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus(field);
                    return 0;
                }
                1
            }
            WM_DRAWITEM => {
                let st = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Mutex<State>;
                let di = &*(lp as *const DRAWITEMSTRUCT);
                if st.is_null() || di.CtlID != IDC_QR as u32 {
                    return 0;
                }
                let g = (*st).lock().unwrap();
                let Some(q) = g.qr.as_ref() else { return 0 };
                let r = di.rcItem;
                let side = (r.right - r.left).min(r.bottom - r.top);
                let m = (side / q.width as i32).max(1);
                let x0 = r.left + (r.right - r.left - m * q.width as i32) / 2;
                let y0 = r.top + (r.bottom - r.top - m * q.width as i32) / 2;
                // White behind the whole code, quiet zone included, in light and dark mode.
                let white = CreateSolidBrush(0x00FF_FFFF);
                let black = CreateSolidBrush(0);
                FillRect(di.hDC, &r, white);
                for y in 0..q.width {
                    for x in 0..q.width {
                        if q.is_dark(x, y) {
                            let c = RECT {
                                left: x0 + m * x as i32,
                                top: y0 + m * y as i32,
                                right: x0 + m * (x as i32 + 1),
                                bottom: y0 + m * (y as i32 + 1),
                            };
                            FillRect(di.hDC, &c, black);
                        }
                    }
                }
                DeleteObject(white as _);
                DeleteObject(black as _);
                1
            }
            WM_COMMAND => {
                let id = (wp & 0xFFFF) as i32;
                let st = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Mutex<State>;
                if st.is_null() {
                    return 0;
                }
                if id == IDOK {
                    let mut g = (*st).lock().unwrap();
                    if g.read != 0 {
                        g.result = Some(read(h, g.read));
                    } else {
                        g.result = Some(String::new());
                    }
                    EndDialog(h, 1);
                    return 1;
                }
                if id == IDCANCEL {
                    EndDialog(h, 0);
                    return 1;
                }
                0
            }
            _ => 0,
        }
    }

    unsafe fn show(tpl: Vec<u32>, st: State) -> Option<String> {
        let st = Mutex::new(st);
        DialogBoxIndirectParamW(
            GetModuleHandleW(std::ptr::null()),
            tpl.as_ptr() as *const DLGTEMPLATE,
            std::ptr::null_mut(),
            Some(proc_),
            &st as *const Mutex<State> as LPARAM,
        );
        st.into_inner().unwrap().result
    }

    type TaskDialogIndirectFn =
        unsafe extern "system" fn(*const TASKDIALOGCONFIG, *mut i32, *mut i32, *mut i32) -> i32;

    impl FactorUi for WinUi {
        fn choose(
            &mut self,
            f: &MyFactors,
            summary: &str,
            can_add: bool,
            can_add_token: bool,
            can_add_key: bool,
        ) -> Choice {
            let lines = factor_lines(f);
            let mut body = summary.to_string();
            if !lines.is_empty() {
                body.push_str("\n\n");
                body.push_str(&tr("Your factors:"));
                for (_, l) in &lines {
                    body.push_str("\n• ");
                    body.push_str(l);
                }
            }
            let mut labels: Vec<(i32, Vec<u16>)> = vec![];
            if can_add {
                labels.push((ID_ADD, wide(&tr("Add an authenticator app"))));
            }
            if can_add_token {
                labels.push((ID_ADD_TOKEN, wide(&tr("Add a hardware token"))));
            }
            if can_add_key {
                labels.push((ID_ADD_KEY, wide(&tr("Add a security key"))));
            }
            for (i, (_, l)) in lines.iter().enumerate() {
                labels.push((
                    ID_REMOVE + i as i32,
                    wide(&trf("Remove {factor}", &[("factor", l)])),
                ));
            }
            let buttons: Vec<TASKDIALOG_BUTTON> = labels
                .iter()
                .map(|(id, w)| TASKDIALOG_BUTTON {
                    nButtonID: *id,
                    pszButtonText: w.as_ptr(),
                })
                .collect();
            let (title, head, body_w) = (wide("MyDM"), wide(&tr("Sign-in security")), wide(&body));
            unsafe {
                let lib = LoadLibraryExW(
                    wide("comctl32.dll").as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_SYSTEM32,
                );
                let f = if lib.is_null() {
                    None
                } else {
                    GetProcAddress(lib, c"TaskDialogIndirect".as_ptr() as *const u8)
                };
                let Some(f) = f else {
                    // No task dialog (no common controls 6): Add only, by a yes/no box.
                    let q = format!("{body}\n\n{}?", tr("Add an authenticator app"));
                    let yes = can_add
                        && MessageBoxW(
                            std::ptr::null_mut(),
                            wide(&q).as_ptr(),
                            title.as_ptr(),
                            MB_YESNO | MB_ICONINFORMATION,
                        ) == IDYES;
                    return if yes { Choice::Add } else { Choice::Close };
                };
                let f: TaskDialogIndirectFn = std::mem::transmute(f);
                let mut cfg: TASKDIALOGCONFIG = std::mem::zeroed();
                cfg.cbSize = std::mem::size_of::<TASKDIALOGCONFIG>() as u32;
                cfg.dwFlags =
                    TDF_ALLOW_DIALOG_CANCELLATION | TDF_USE_COMMAND_LINKS | TDF_SIZE_TO_CONTENT;
                cfg.dwCommonButtons = TDCBF_CLOSE_BUTTON;
                cfg.pszWindowTitle = title.as_ptr();
                cfg.Anonymous1.pszMainIcon = TD_SHIELD_ICON;
                cfg.pszMainInstruction = head.as_ptr();
                cfg.pszContent = body_w.as_ptr();
                cfg.cButtons = buttons.len() as u32;
                cfg.pButtons = buttons.as_ptr();
                let mut pressed = 0;
                if f(
                    &cfg,
                    &mut pressed,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ) != 0
                {
                    return Choice::Close;
                }
                if pressed == ID_ADD {
                    return Choice::Add;
                }
                if pressed == ID_ADD_KEY {
                    return Choice::AddKey;
                }
                if pressed == ID_ADD_TOKEN {
                    return Choice::AddToken;
                }
                let i = pressed - ID_REMOVE;
                if i >= 0 && (i as usize) < lines.len() {
                    return Choice::Remove(lines[i as usize].0);
                }
                Choice::Close
            }
        }

        fn password(&mut self, prompt: &str) -> Option<String> {
            let mut d = Dlg::new(&tr("Sign-in security"), 240, 92);
            d.text(10, 8, 220, 26, prompt);
            d.text(10, 38, 220, 9, &tr("Password"));
            d.edit(
                (ES_AUTOHSCROLL | ES_PASSWORD) as u32,
                10,
                49,
                220,
                14,
                IDC_PW,
                "",
            );
            d.button(true, 104, 70, IDOK, &tr("OK"));
            d.button(false, 170, 70, IDCANCEL, &tr("Cancel"));
            unsafe {
                show(
                    d.finish(),
                    State {
                        qr: None,
                        read: IDC_PW,
                        result: None,
                        private: false,
                    },
                )
            }
            .filter(|p| !p.is_empty())
        }

        fn entry(&mut self, title: &str, prompt: &str, problem: Option<&str>) -> Option<String> {
            let mut d = Dlg::new(title, 240, 104);
            d.text(10, 8, 220, 26, prompt);
            d.edit(ES_AUTOHSCROLL as u32, 10, 38, 220, 14, IDC_CODE, "");
            if let Some(p) = problem {
                d.text(10, 56, 220, 18, p);
            }
            d.button(true, 104, 82, IDOK, &tr("OK"));
            d.button(false, 170, 82, IDCANCEL, &tr("Cancel"));
            unsafe {
                show(
                    d.finish(),
                    State {
                        qr: None,
                        read: IDC_CODE,
                        result: None,
                        private: false,
                    },
                )
            }
            .filter(|p| !p.trim().is_empty())
        }

        fn scan(&mut self, started: &FactorStarted, problem: Option<&str>) -> Option<String> {
            let mut d = Dlg::new(&tr("Add an authenticator app"), 250, 280);
            d.text(
                10,
                8,
                230,
                26,
                &tr("Scan this code with an authenticator app on your phone, or type the key below into it. Then type the code the app shows."),
            );
            d.item(SS_OWNERDRAW, 45, 38, 160, 160, IDC_QR, 0x0082, "");
            d.text(10, 204, 40, 9, &tr("Key"));
            d.edit(
                (ES_AUTOHSCROLL | ES_READONLY) as u32,
                50,
                202,
                190,
                14,
                IDC_SECRET,
                &factors::grouped(&started.secret),
            );
            d.text(10, 224, 40, 9, &tr("Code"));
            d.edit(
                (ES_AUTOHSCROLL | ES_NUMBER) as u32,
                50,
                222,
                80,
                14,
                IDC_CODE,
                "",
            );
            if let Some(p) = problem {
                d.text(136, 220, 104, 18, p);
            }
            d.button(true, 114, 258, IDOK, &tr("Add"));
            d.button(false, 180, 258, IDCANCEL, &tr("Cancel"));
            let tpl = d.finish();
            unsafe {
                show(
                    tpl,
                    State {
                        qr: Qr::new(&started.otpauth_uri),
                        read: IDC_CODE,
                        result: None,
                        private: true,
                    },
                )
            }
        }

        fn recovery_codes(&mut self, codes: &[String]) {
            let mut d = Dlg::new(&tr("Recovery codes"), 240, 200);
            d.text(
                10,
                8,
                220,
                44,
                &tr("Added. Keep these recovery codes somewhere safe, away from this device. Each one lets you sign in once without your app. They are shown only now."),
            );
            d.edit(
                (ES_MULTILINE | ES_READONLY) as u32 | WS_VSCROLL,
                10,
                56,
                220,
                116,
                IDC_CODES,
                &codes.join("\r\n"),
            );
            d.button(true, 170, 180, IDOK, &tr("Done"));
            unsafe {
                show(
                    d.finish(),
                    State {
                        qr: None,
                        read: 0,
                        result: None,
                        private: true,
                    },
                );
            }
        }

        fn tell(&mut self, head: &str, body: &str, warning: bool) {
            let icon = if warning {
                MB_ICONWARNING
            } else {
                MB_ICONINFORMATION
            };
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    wide(&format!("{head}\n\n{body}")).as_ptr(),
                    wide("MyDM").as_ptr(),
                    icon | MB_OK,
                );
            }
        }
    }
}

#[cfg(unix)]
mod linux {
    use super::*;
    use mdm_ui_core::factors::Qr;

    pub struct LinuxUi {
        tool: &'static str,
    }

    fn esc(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    impl LinuxUi {
        pub fn new() -> Option<LinuxUi> {
            crate::linux::dialog_tool().map(|tool| LinuxUi { tool })
        }

        fn cmd(&self) -> std::process::Command {
            let mut c = std::process::Command::new(self.tool);
            if !crate::linux::utf8_locale() {
                c.env("LC_ALL", "C.UTF-8");
            }
            c
        }

        /// Run and return what the tool printed when the person pressed OK.
        fn answer(&self, mut c: std::process::Command) -> Option<String> {
            let o = c.output().ok()?;
            o.status.success().then(|| {
                String::from_utf8_lossy(&o.stdout)
                    .trim_end_matches(['\r', '\n'])
                    .to_string()
            })
        }

        fn kde(&self) -> bool {
            self.tool == "kdialog"
        }
    }

    impl FactorUi for LinuxUi {
        fn choose(
            &mut self,
            f: &MyFactors,
            summary: &str,
            can_add: bool,
            can_add_token: bool,
            can_add_key: bool,
        ) -> Choice {
            let lines = factor_lines(f);
            let mut rows: Vec<(String, String)> = vec![];
            if can_add {
                rows.push(("add".into(), tr("Add an authenticator app")));
            }
            if can_add_token {
                rows.push(("token".into(), tr("Add a hardware token")));
            }
            if can_add_key {
                rows.push(("key".into(), tr("Add a security key")));
            }
            for (id, l) in &lines {
                rows.push((
                    format!("remove:{id}"),
                    trf("Remove {factor}", &[("factor", l)]),
                ));
            }
            let title = tr("MyDM: sign-in security");
            if rows.is_empty() {
                self.tell(&tr("Sign-in security"), summary, false);
                return Choice::Close;
            }
            let mut c = self.cmd();
            if self.kde() {
                c.args(["--title", &title, "--menu", summary]);
                for (tag, label) in &rows {
                    c.args([tag, label]);
                }
            } else {
                c.args([
                    "--list",
                    "--title",
                    &title,
                    "--width",
                    "520",
                    "--height",
                    "380",
                    "--text",
                    &esc(summary),
                    "--column",
                    "id",
                    "--column",
                    &tr("Action"),
                    "--hide-column=1",
                    "--print-column=1",
                    "--hide-header",
                ]);
                for (tag, label) in &rows {
                    c.args([tag, label]);
                }
            }
            match self.answer(c).as_deref() {
                Some("add") => Choice::Add,
                Some("token") => Choice::AddToken,
                Some("key") => Choice::AddKey,
                Some(s) => s
                    .strip_prefix("remove:")
                    .and_then(|id| id.parse().ok())
                    .map_or(Choice::Close, Choice::Remove),
                None => Choice::Close,
            }
        }

        fn password(&mut self, prompt: &str) -> Option<String> {
            let title = tr("MyDM: sign-in security");
            let mut c = self.cmd();
            if self.kde() {
                c.args(["--title", &title, "--password", prompt]);
            } else {
                c.args([
                    "--entry",
                    "--hide-text",
                    "--title",
                    &title,
                    "--text",
                    prompt,
                ]);
            }
            self.answer(c).filter(|p| !p.is_empty())
        }

        fn entry(&mut self, title: &str, prompt: &str, problem: Option<&str>) -> Option<String> {
            let title = format!("MyDM: {title}");
            let text = match problem {
                Some(p) => format!("{prompt}\n\n{p}"),
                None => prompt.to_string(),
            };
            let mut c = self.cmd();
            if self.kde() {
                c.args(["--title", &title, "--inputbox", &text]);
            } else {
                c.args(["--entry", "--title", &title, "--text", &esc(&text)]);
            }
            self.answer(c).filter(|s| !s.trim().is_empty())
        }

        fn scan(&mut self, started: &FactorStarted, problem: Option<&str>) -> Option<String> {
            let title = tr("MyDM: add an authenticator app");
            let intro = tr("Scan this code with an authenticator app on your phone, or type the key below into it. Then type the code the app shows.");
            let key = format!("{}: {}", tr("Key"), factors::grouped(&started.secret));
            let qr = Qr::new(&started.otpauth_uri)
                .map(|q| q.half_blocks().join("\n"))
                .unwrap_or_default();
            let mut c = self.cmd();
            if self.kde() {
                // Qt rich text: black on white in a fixed-width block.
                let mut text = format!(
                    "<p>{}</p><pre style=\"background-color:#ffffff;color:#000000;font-family:monospace;line-height:100%\">{}</pre><p>{}</p>",
                    esc(&intro),
                    esc(&qr),
                    esc(&key)
                );
                if let Some(p) = problem {
                    text.push_str(&format!("<p><b>{}</b></p>", esc(p)));
                }
                text.push_str(&format!("<p>{}</p>", esc(&tr("Code"))));
                c.args(["--title", &title, "--inputbox", &text]);
            } else {
                // Pango markup: black on white, monospace.
                let mut text = format!(
                    "{}\n\n<span font_family=\"monospace\" background=\"#ffffff\" foreground=\"#000000\">{}</span>\n\n{}",
                    esc(&intro),
                    esc(&qr),
                    esc(&key)
                );
                if let Some(p) = problem {
                    text.push_str(&format!("\n\n<b>{}</b>", esc(p)));
                }
                text.push_str(&format!("\n\n{}", esc(&tr("Code"))));
                c.args(["--entry", "--title", &title, "--text", &text]);
            }
            self.answer(c)
        }

        fn recovery_codes(&mut self, codes: &[String]) {
            let text = format!(
                "{}\n\n{}",
                tr("Added. Keep these recovery codes somewhere safe, away from this device. Each one lets you sign in once without your app. They are shown only now."),
                codes.join("\n")
            );
            let title = tr("Recovery codes");
            let mut c = self.cmd();
            if self.kde() {
                c.args(["--title", &title, "--msgbox", &text]);
            } else {
                c.args([
                    "--info",
                    "--title",
                    &title,
                    "--width",
                    "460",
                    "--text",
                    &esc(&text),
                ]);
            }
            let _ = c.status();
        }

        fn tell(&mut self, head: &str, body: &str, warning: bool) {
            let mut c = self.cmd();
            let text = format!("{head}\n\n{body}");
            if self.kde() {
                c.args([
                    "--title",
                    "MyDM",
                    if warning { "--sorry" } else { "--msgbox" },
                    &text,
                ]);
            } else {
                c.args([
                    if warning { "--warning" } else { "--info" },
                    "--title",
                    "MyDM",
                    "--width",
                    "460",
                    "--text",
                    &esc(&text),
                ]);
            }
            let _ = c.status();
        }
    }
}
