// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows: a notification-area icon through the Win32 notification-icon API (WinUI 3 has none,
//! PLAN.md "Windows: a native WinUI 3 app": tray icon), a popup menu, balloon notifications, and
//! a task dialog for the details. Menus follow the dark or light app mode.

use crate::poll::{self, Cmd, Event};
use crate::{icon, Options};
use anyhow::{bail, Result};
use mdm_core::app_control::{BlockedItem, BlockedList};
use mdm_core::local::{AdminAccess, Status, UpdatePrompt};
use mdm_ui_core::i18n::{tr, trf};
use mdm_ui_core::menu::{Action, Entry};
use mdm_ui_core::text::{self, Tone};
use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::*;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::*;
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const WM_TRAY: u32 = WM_APP + 1;
/// Whether this tray asked Explorer to show its icon already (crate::tray_promote).
static PROMOTE_TRIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const WM_STATUS: u32 = WM_APP + 2;
const WM_BALLOON: u32 = WM_APP + 3;
const WM_BLOCK_DIALOG: u32 = WM_APP + 4;
const ICON_ID: u32 = 1;
/// Looks whether Explorer still has the icon.
const ICON_TIMER: usize = 1;
const ICON_CHECK_MS: u32 = 30_000;
/// Between tries while there is no notification area, or it is too busy to answer.
const ICON_RETRY_MS: u32 = 3_000;
/// NIN_SELECT | NINF_KEY: the icon chosen with the keyboard.
const NIN_KEY_SELECT: u32 = NIN_SELECT | 1;

/// The task dialog's "Sync now" button.
const ID_SYNC: usize = 10;
/// Menu command IDs: ID_FIRST + index into the actions of the menu being shown.
const ID_FIRST: usize = 100;

struct App {
    status: Mutex<Option<Status>>,
    admin: Mutex<Option<AdminAccess>>,
    balloons: Mutex<Vec<(String, String, bool)>>,
    /// App control blocks waiting to be shown as a dialog box.
    block_dialogs: Mutex<Vec<(BlockedItem, BlockedList)>>,
    cmds: Mutex<Sender<Cmd>>,
    hwnd: Mutex<isize>,
    taskbar_created: u32,
    opts_menu: Mutex<bool>,
    opts_details: Mutex<bool>,
    got_status: Mutex<bool>,
}

static APP: OnceLock<App> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Copy into a fixed UTF-16 field, cut to fit.
fn fill(dst: &mut [u16], s: &str) {
    let v: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
    dst[..v.len()].copy_from_slice(&v);
    dst[v.len()] = 0;
}

/// Per-monitor DPI awareness (v2) where Windows has it (10 1703 and later), otherwise system DPI
/// awareness. Looked up at run time: a direct import of `SetProcessDpiAwarenessContext` would keep
/// the tray from starting at all on Windows 7 to 8.1.
pub unsafe fn dpi_aware() {
    type SetCtx = unsafe extern "system" fn(DPI_AWARENESS_CONTEXT) -> i32;
    let user32 = GetModuleHandleW(wide("user32.dll").as_ptr());
    if !user32.is_null() {
        if let Some(f) = GetProcAddress(user32, c"SetProcessDpiAwarenessContext".as_ptr().cast()) {
            let set: SetCtx = std::mem::transmute(f);
            if set(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) != 0 {
                return;
            }
        }
    }
    SetProcessDPIAware();
}

/// `s` as a NUL-terminated UTF-16 array, for fields of `NOTIFYICONDATAW`, which is packed on
/// 32-bit Windows (no references to its fields there).
fn filled<const N: usize>(s: &str) -> [u16; N] {
    let mut a = [0u16; N];
    fill(&mut a, s);
    a
}

pub fn run(opts: Options) -> Result<()> {
    unsafe {
        crate::win::dpi_aware();
        // One tray per sign-in session.
        let m = CreateMutexW(std::ptr::null(), 0, wide("Local\\MyDM.Tray").as_ptr());
        if !m.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
            // A tray already runs in this session: the Start menu entry still opens the details.
            if opts.details {
                details_once();
            }
            return Ok(());
        }
        allow_dark_menus();
    }
    crate::hidden::clear();
    // The branding lock screen is the user's own setting (desktop.branding@1).
    crate::lockscreen::watch();
    let (tx, rx) = std::sync::mpsc::channel();
    APP.get_or_init(|| App {
        status: Mutex::new(None),
        admin: Mutex::new(None),
        balloons: Mutex::new(vec![]),
        block_dialogs: Mutex::new(vec![]),
        cmds: Mutex::new(tx),
        hwnd: Mutex::new(0),
        taskbar_created: unsafe { RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) },
        opts_menu: Mutex::new(opts.show_menu),
        opts_details: Mutex::new(opts.details),
        got_status: Mutex::new(false),
    });
    let hwnd = unsafe { create_window()? };
    *app().hwnd.lock().unwrap() = hwnd as isize;
    unsafe {
        // Explorer's broadcast also reaches a tray that runs with higher rights than Explorer.
        ChangeWindowMessageFilterEx(
            hwnd,
            app().taskbar_created,
            MSGFLT_ALLOW,
            std::ptr::null_mut(),
        );
        show_icon(hwnd);
    }
    let h = hwnd as isize;
    std::thread::spawn(move || {
        // App store installs as toasts with a progress bar (crate::toast), with how often each
        // was updated (its sequence number).
        let installs = Mutex::new((
            crate::progress::Tracker::default(),
            std::collections::BTreeMap::<String, u32>::new(),
        ));
        // How often the notification of the check that runs was updated.
        let checks = std::sync::atomic::AtomicU32::new(0);
        poll::run(rx, move |e| match e {
            Event::Status(s) => {
                {
                    let mut g = installs.lock().unwrap();
                    let (tracker, seqs) = &mut *g;
                    for (id, shown) in tracker.changes(s.as_deref(), &crate::toast::size) {
                        let seq = match &shown {
                            Some(_) => {
                                let n = seqs.entry(id.clone()).or_insert(0);
                                *n += 1;
                                *n
                            }
                            None => seqs.remove(&id).unwrap_or(0),
                        };
                        crate::toast::update(&id, shown.as_ref(), seq);
                    }
                }
                *app().status.lock().unwrap() = s.map(|b| *b);
                unsafe { PostMessageW(h as HWND, WM_STATUS, 0, 0) };
            }
            Event::Admin(a) => {
                *app().admin.lock().unwrap() = a.map(|b| *b);
            }
            Event::Launch(argv) => {
                // The approval for a queued "Run as administrator (ask IT)" arrived.
                shell_runas(&argv);
            }
            Event::Notify {
                title,
                body,
                warning,
            } => {
                app().balloons.lock().unwrap().push((title, body, warning));
                unsafe { PostMessageW(h as HWND, WM_BALLOON, 0, 0) };
            }
            Event::Check(l) => {
                let seq = checks.fetch_add(1, Ordering::SeqCst) + 1;
                if !l.busy() {
                    checks.store(0, Ordering::SeqCst);
                }
                // A balloon for the start and one for the result: each replaces the one before.
                if !crate::toast::check(&l, seq) && (seq == 1 || !l.busy()) {
                    let body = if l.body().is_empty() {
                        &l.title
                    } else {
                        &l.line
                    };
                    app()
                        .balloons
                        .lock()
                        .unwrap()
                        .push((l.title.clone(), body.clone(), l.bad()));
                    unsafe { PostMessageW(h as HWND, WM_BALLOON, 0, 0) };
                }
            }
            Event::Message { id, title, body } => {
                // A toast that stays until read; the Windows 7 to 8.1 build, or a Windows that
                // refuses toasts, gets the notification area's balloon (contract §60).
                if !crate::toast::message(&id, &title, &body, &from_line()) {
                    app().balloons.lock().unwrap().push((title, body, false));
                    unsafe { PostMessageW(h as HWND, WM_BALLOON, 0, 0) };
                }
            }
            Event::Prompt(p) => {
                // A window still open about an earlier state closes itself.
                let turn = PROMPT_TURN.fetch_add(1, Ordering::SeqCst) + 1;
                let v = mdm_ui_core::prompt::view(&p, chrono::Utc::now());
                let id = p.id.clone();
                // The countdown is a window on top; Windows 7 to 8.1 has no toasts with buttons.
                if v.countdown
                    || !crate::toast::prompt(&v, move |later| {
                        answer_prompt(id.clone(), later, false)
                    })
                {
                    crate::toast::prompt_gone();
                    std::thread::spawn(move || unsafe { prompt_window(*p, turn) });
                }
            }
            Event::PromptGone => {
                PROMPT_TURN.fetch_add(1, Ordering::SeqCst);
                crate::toast::prompt_gone();
            }
            Event::PromptOthers(id) => {
                std::thread::spawn(move || unsafe { prompt_others(id) });
            }
            Event::BlockDialog(item, list) => {
                app().block_dialogs.lock().unwrap().push((*item, *list));
                unsafe { PostMessageW(h as HWND, WM_BLOCK_DIALOG, 0, 0) };
            }
        })
    });
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        remove_icon(hwnd);
    }
    let _ = app().cmds.lock().unwrap().send(Cmd::Quit);
    Ok(())
}

fn app() -> &'static App {
    APP.get().expect("app")
}

unsafe fn create_window() -> Result<HWND> {
    let hinst = GetModuleHandleW(std::ptr::null());
    let class = wide("MyDMTrayWindow");
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(wndproc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: std::ptr::null_mut(),
        hCursor: std::ptr::null_mut(),
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class.as_ptr(),
    };
    RegisterClassW(&wc);
    let hwnd = CreateWindowExW(
        0,
        class.as_ptr(),
        wide("MyDM").as_ptr(),
        WS_OVERLAPPED,
        0,
        0,
        0,
        0,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        hinst,
        std::ptr::null(),
    );
    if hwnd.is_null() {
        bail!("creating the tray window failed");
    }
    Ok(hwnd)
}

fn tone() -> Tone {
    text::headline(app().status.lock().unwrap().as_ref()).1
}

unsafe fn make_icon(tone: Tone) -> HICON {
    let size = GetSystemMetrics(SM_CXSMICON).max(16) as u32;
    let rgba = icon::render(size, tone);
    let mut bi: BITMAPV5HEADER = std::mem::zeroed();
    bi.bV5Size = std::mem::size_of::<BITMAPV5HEADER>() as u32;
    bi.bV5Width = size as i32;
    bi.bV5Height = -(size as i32);
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00ff_0000;
    bi.bV5GreenMask = 0x0000_ff00;
    bi.bV5BlueMask = 0x0000_00ff;
    bi.bV5AlphaMask = 0xff00_0000;
    let dc = GetDC(std::ptr::null_mut());
    let mut bits: *mut c_void = std::ptr::null_mut();
    let color = CreateDIBSection(
        dc,
        &bi as *const BITMAPV5HEADER as *const BITMAPINFO,
        DIB_RGB_COLORS,
        &mut bits,
        std::ptr::null_mut(),
        0,
    );
    ReleaseDC(std::ptr::null_mut(), dc);
    if color.is_null() || bits.is_null() {
        return LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
    }
    let dst = std::slice::from_raw_parts_mut(bits as *mut u8, rgba.len());
    for (d, s) in dst.chunks_mut(4).zip(rgba.chunks(4)) {
        d.copy_from_slice(&[s[2], s[1], s[0], s[3]]);
    }
    let mask = CreateBitmap(size as i32, size as i32, 1, 1, std::ptr::null());
    let info = ICONINFO {
        fIcon: 1,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask,
        hbmColor: color,
    };
    let h = CreateIconIndirect(&info);
    DeleteObject(color as _);
    DeleteObject(mask as _);
    h
}

unsafe fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut d: NOTIFYICONDATAW = std::mem::zeroed();
    d.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    d.hWnd = hwnd;
    d.uID = ICON_ID;
    d
}

/// Bring the icon up to date, and add it where Explorer doesn't have it: at the start, and after
/// Explorer crashed or restarted. A notification area that is still starting may refuse or answer
/// too late, so this repeats on a timer until the icon is there, and looks again now and then.
unsafe fn show_icon(hwnd: HWND) {
    let mut d = icon_data(hwnd);
    d.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    d.uCallbackMessage = WM_TRAY;
    d.hIcon = make_icon(tone());
    d.szTip = filled(&tooltip());
    let shown = Shell_NotifyIconW(NIM_MODIFY, &d) != 0 || Shell_NotifyIconW(NIM_ADD, &d) != 0;
    DestroyIcon(d.hIcon);
    if shown {
        // Every time: an icon whose adding timed out is there, but without its version.
        d.uFlags = 0;
        d.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &d);
    }
    let next = if shown { ICON_CHECK_MS } else { ICON_RETRY_MS };
    SetTimer(hwnd, ICON_TIMER, next, None);
}

unsafe fn remove_icon(hwnd: HWND) {
    let d = icon_data(hwnd);
    Shell_NotifyIconW(NIM_DELETE, &d);
}

unsafe fn balloon(hwnd: HWND, title: &str, body: &str, warning: bool) {
    let mut d = icon_data(hwnd);
    d.uFlags = NIF_INFO;
    d.szInfoTitle = filled(title);
    d.szInfo = filled(body);
    d.dwInfoFlags = if warning { NIIF_WARNING } else { NIIF_INFO } | NIIF_RESPECT_QUIET_TIME;
    Shell_NotifyIconW(NIM_MODIFY, &d);
}

/// The attribution line of a message from IT: the helpdesk the policy names, if any.
fn from_line() -> String {
    let st = app().status.lock().unwrap();
    let name = st
        .as_ref()
        .and_then(|s| s.helpdesk.as_ref())
        .and_then(|h| h.name.clone());
    mdm_ui_core::text::message_from(name.as_deref())
}

fn tooltip() -> String {
    let st = app().status.lock().unwrap();
    let (head, _) = text::headline(st.as_ref());
    match st.as_ref().filter(|s| s.enrolled) {
        Some(s) => format!(
            "{}\n{}",
            trf("MyDM: {status}", &[("status", &head)]),
            text::sync_line(s, chrono::Utc::now())
        ),
        None => trf("MyDM: {status}", &[("status", &head)]),
    }
}

unsafe fn append(menu: HMENU, id: usize, label: &str, enabled: bool) {
    let flags = MF_STRING | if enabled { MF_ENABLED } else { MF_GRAYED };
    AppendMenuW(menu, flags, id, wide(label).as_ptr());
}

/// Menu pictures made for this menu, deleted when it closes.
static MENU_BITMAPS: Mutex<Vec<isize>> = Mutex::new(Vec::new());

/// Put the entry's MyDM icon (`menu::picture`) beside the last item of `menu`, in the set this
/// Windows gets (Windows 7 glossy, 8 and 8.1 Metro, 10 and 11 Fluent; `store_icons`), as a
/// 32-bit premultiplied bitmap at the small-icon size, which menus blend since Vista.
unsafe fn set_picture(menu: HMENU, e: &Entry) {
    let Some(kind) = mdm_ui_core::menu::picture(e) else {
        return;
    };
    let choice = app()
        .status
        .lock()
        .unwrap()
        .as_ref()
        .map(|s| s.ui.store_icons.clone())
        .unwrap_or_else(|| "auto".into());
    let set = mdm_core::store_icons::resolve(
        &choice,
        mdm_core::Platform::Windows,
        crate::store::windows_build(),
    );
    let size = GetSystemMetrics(SM_CXSMICON).max(16);
    let Ok(px) = crate::store_native::decode_icon_at(&crate::store::kind_icon(kind, set).1, size)
    else {
        return;
    };
    let mut bi: BITMAPINFO = std::mem::zeroed();
    bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bi.bmiHeader.biWidth = size;
    bi.bmiHeader.biHeight = -size;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    let mut bits: *mut c_void = std::ptr::null_mut();
    let bmp = CreateDIBSection(
        std::ptr::null_mut(),
        &bi,
        DIB_RGB_COLORS,
        &mut bits,
        std::ptr::null_mut(),
        0,
    );
    if bmp.is_null() || bits.is_null() {
        return;
    }
    std::ptr::copy_nonoverlapping(px.as_ptr(), bits as *mut u8, px.len());
    let mut mi: MENUITEMINFOW = std::mem::zeroed();
    mi.cbSize = std::mem::size_of::<MENUITEMINFOW>() as u32;
    mi.fMask = MIIM_BITMAP;
    mi.hbmpItem = bmp;
    let last = GetMenuItemCount(menu) - 1;
    SetMenuItemInfoW(menu, last as u32, 1, &mi);
    MENU_BITMAPS.lock().unwrap().push(bmp as isize);
}

/// Draw `mdm_ui_core::menu` entries into a Win32 menu; chosen items map to `actions` by index.
unsafe fn draw(menu: HMENU, entries: &[Entry], actions: &mut Vec<Action>, in_submenu: bool) {
    for e in entries {
        match e {
            // Labels inside a submenu stay readable (Settings lists states, not actions).
            Entry::Label(l) => append(menu, 0, l, in_submenu),
            Entry::Separator => {
                AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            }
            Entry::Item {
                label,
                enabled,
                action,
                default,
                ..
            } => {
                actions.push(action.clone());
                let id = ID_FIRST + actions.len() - 1;
                append(menu, id, label, *enabled);
                set_picture(menu, e);
                if *default {
                    SetMenuDefaultItem(menu, id as u32, 0);
                }
            }
            Entry::Submenu { label, entries, .. } => {
                let sub = CreatePopupMenu();
                draw(sub, entries, actions, true);
                AppendMenuW(
                    menu,
                    MF_POPUP | MF_STRING,
                    sub as usize,
                    wide(label).as_ptr(),
                );
                set_picture(menu, e);
            }
        }
    }
}

unsafe fn show_menu(hwnd: HWND, at: Option<POINT>) {
    let status = app().status.lock().unwrap().clone();
    let menu = CreatePopupMenu();
    let mut actions = vec![];
    draw(
        menu,
        &mdm_ui_core::menu::build_with(
            status.as_ref(),
            app().admin.lock().unwrap().clone().as_ref(),
            crate::sso::status().as_ref(),
            chrono::Utc::now(),
        ),
        &mut actions,
        false,
    );
    let pt = at.unwrap_or_else(|| {
        let mut p = POINT { x: 0, y: 0 };
        GetCursorPos(&mut p);
        p
    });
    SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        menu,
        TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_RIGHTALIGN,
        pt.x,
        pt.y,
        0,
        hwnd,
        std::ptr::null(),
    );
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
    for b in MENU_BITMAPS.lock().unwrap().drain(..) {
        DeleteObject(b as _);
    }
    let chosen = (cmd as usize)
        .checked_sub(ID_FIRST)
        .and_then(|i| actions.get(i).cloned());
    if let Some(a) = chosen {
        command(hwnd, &a);
    }
}

unsafe fn command(hwnd: HWND, a: &Action) {
    match a {
        Action::SyncNow => {
            let _ = app().cmds.lock().unwrap().send(Cmd::SyncNow);
        }
        Action::Details => details(hwnd),
        Action::About => crate::info_win::show("about"),
        Action::Hide => {
            crate::hidden::set();
            DestroyWindow(hwnd);
        }
        Action::OpenStore => {
            let cmds = app().cmds.lock().unwrap().clone();
            // Told in the notification area, like the tray's other news (contract §60).
            if let Err(e) = crate::store::open(cmds) {
                balloon(hwnd, &tr("App Store"), &format!("{e:#}"), true);
            }
        }
        Action::Open(link) if mdm_ui_core::menu::safe_link(link) => {
            ShellExecuteW(
                hwnd,
                wide("open").as_ptr(),
                wide(link).as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            );
        }
        Action::Open(_) => {}
        Action::RequestAdmin => {
            let a = app().admin.lock().unwrap().clone();
            if let Some(a) = a {
                if let Some((minutes, reason)) = admin_dialog(hwnd, &a) {
                    let _ = app()
                        .cmds
                        .lock()
                        .unwrap()
                        .send(Cmd::AdminRequest { minutes, reason });
                }
            }
        }
        Action::RequestRemoval => {
            let instructions = app()
                .status
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|s| s.removal.as_ref()?.instructions.clone());
            let d = RequestDialog {
                title: tr("MyDM: removal from management"),
                intro: text::removal_prompt(instructions.as_deref()),
                reason_label: tr("Reason"),
                ok_label: tr("Send request"),
                cancel_label: tr("Cancel"),
                labels: vec![],
                durations: vec![],
                default_index: 0,
                require_reason: true,
                missing_reason: tr("Type a reason first."),
            };
            if let Some((_, Some(reason))) = request_dialog(hwnd, d) {
                let _ = app().cmds.lock().unwrap().send(Cmd::RequestRemoval(reason));
            }
        }
        Action::WithdrawRemoval => {
            let _ = app().cmds.lock().unwrap().send(Cmd::WithdrawRemoval);
        }
        Action::AnswerPrompt { id, later } => answer_prompt(id.clone(), later.clone(), false),
        Action::EndAdmin => {
            let _ = app().cmds.lock().unwrap().send(Cmd::AdminEnd);
        }
        Action::SetStartupPin => {
            let need = app()
                .status
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|s| s.startup_pin.clone());
            if let Some(n) = need {
                if let Some(pin) = pin_dialog(hwnd, n.min_length, n.max_length) {
                    let _ = app().cmds.lock().unwrap().send(Cmd::SetStartupPin {
                        pin: Some(pin),
                        passphrase: None,
                    });
                }
            }
        }
        Action::OpenRemovalTool(argv) => {
            // Windows asks for an administrator; the agent checked who can change the program.
            shell_runas(argv);
        }
        Action::SigninSecurity => crate::factors::open(),
        Action::TroubleshootConnection => {
            let _ = app().cmds.lock().unwrap().send(Cmd::NetworkCheck);
        }
        Action::OpenApps(link) => command(hwnd, &Action::Open(link.clone())),
        Action::SsoSignin => crate::sso::sign_in(),
        Action::SsoSignout => crate::sso::sign_out(),
        Action::ChangeStartupPin => {
            let need = app()
                .status
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|s| s.startup_pin_change.clone());
            if let Some(n) = need {
                if let Some(pin) = change_pin_dialog(hwnd, n.min_length, n.max_length) {
                    let _ = app().cmds.lock().unwrap().send(Cmd::ChangeStartupPin {
                        pin,
                        passphrase: None,
                    });
                }
            }
        }
        Action::ChangePassword => {
            let mydm = app()
                .status
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|s| s.password_change.is_some());
            if mydm {
                if let Some((new, current)) = password_dialog(hwnd) {
                    let _ = app()
                        .cmds
                        .lock()
                        .unwrap()
                        .send(Cmd::ChangePassword { current, new });
                }
            } else {
                // Not a MyDM account: Windows' own sign-in options change its password.
                ShellExecuteW(
                    hwnd,
                    wide("open").as_ptr(),
                    wide("ms-settings:signinoptions").as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    SW_SHOWNORMAL,
                );
            }
        }
        Action::SetLanguage(tag) => {
            let _ = mdm_ui_core::i18n::choose(*tag);
            show_icon(hwnd);
        }
        Action::BlockedApp(id) => {
            let list = app()
                .status
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|s| s.blocked.clone());
            if let Some(list) = list {
                if let Some(item) = list.items.iter().find(|i| &i.id == id).cloned() {
                    block_dialog(hwnd, &item, &list);
                }
            }
        }
    }
}

/// App control: what was blocked and why; Request approval when the policy allows it.
unsafe fn block_dialog(hwnd: HWND, item: &BlockedItem, list: &BlockedList) {
    let mut body = text::blocked_reason(item);
    if let Some(m) = list.message.as_deref().filter(|m| !m.trim().is_empty()) {
        body.push_str("\n\n");
        body.push_str(m.trim());
    }
    if let Some(r) = &item.request {
        body.push_str("\n\n");
        body.push_str(&text::request_state(r));
    }
    if !text::can_request(list, item) {
        task_dialog(hwnd, &tr("App blocked"), &body, Tone::Attention, false);
        return;
    }
    let durations = if list.durations_minutes.is_empty() {
        vec![1440]
    } else {
        list.durations_minutes.clone()
    };
    let labels: Vec<String> = durations
        .iter()
        .map(|m| text::long_duration_label(*m))
        .collect();
    let req = RequestDialog {
        title: tr("App blocked"),
        intro: format!("{body}\n\n{}", tr("You can ask your IT department to allow it. You get a notification when they answer.")),
        reason_label: tr("Why do you need it"),
        ok_label: tr("Request approval"),
        cancel_label: tr("Close"),
        labels,
        durations,
        default_index: 0,
        require_reason: false,
        missing_reason: String::new(),
    };
    if let Some((minutes, reason)) = request_dialog(hwnd, req) {
        let _ = app().cmds.lock().unwrap().send(Cmd::RequestApproval {
            block_id: item.id.clone(),
            minutes: Some(minutes),
            reason,
        });
    }
}

// ---- The question before updates and restarts (contract §56.6) ----

/// Counts up whenever another question is shown or the shown one is gone; a window from an
/// earlier turn closes itself.
static PROMPT_TURN: AtomicU32 = AtomicU32::new(0);

/// Buttons of the prompt window: go ahead, then one per choice of **Later**.
const ID_PROMPT_NOW: i32 = 200;
const ID_PROMPT_LATER: i32 = 201;

fn answer_prompt(id: String, later: Option<String>, others_ok: bool) {
    let _ = app().cmds.lock().unwrap().send(Cmd::AnswerPrompt {
        id,
        later,
        others_ok,
    });
}

struct PromptWindow {
    prompt: UpdatePrompt,
    turn: u32,
    /// The text on screen, kept while the window reads it.
    text: Vec<u16>,
}

impl PromptWindow {
    fn text(p: &UpdatePrompt) -> Vec<u16> {
        let now = chrono::Utc::now();
        let mut body = mdm_ui_core::prompt::view(p, now).body;
        if let Some(l) = mdm_ui_core::prompt::time_left(p, now) {
            body.push_str("\n\n");
            body.push_str(&l);
        }
        wide(&body)
    }
}

unsafe extern "system" fn prompt_callback(
    hwnd: HWND,
    msg: u32,
    _wp: WPARAM,
    _lp: LPARAM,
    data: isize,
) -> i32 {
    use windows_sys::Win32::UI::Controls::*;
    let st = &mut *(data as *mut PromptWindow);
    if msg == TDN_CREATED as u32 {
        // On top, but without taking the keyboard from what the person is typing in.
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    } else if msg == TDN_TIMER as u32 {
        if PROMPT_TURN.load(Ordering::SeqCst) != st.turn {
            SendMessageW(hwnd, TDM_CLICK_BUTTON as u32, IDCLOSE as usize, 0);
            return 0;
        }
        let text = PromptWindow::text(&st.prompt);
        if text != st.text {
            st.text = text;
            SendMessageW(
                hwnd,
                TDM_UPDATE_ELEMENT_TEXT as u32,
                TDE_CONTENT as usize,
                st.text.as_ptr() as isize,
            );
        }
    }
    0
}

/// The question as a window on top: the countdown with the time left, and on Windows 7 to 8.1
/// every question. Closing it is no answer, and **Close** is what Enter presses, so nobody
/// restarts by typing on. Runs on its own thread.
unsafe fn prompt_window(p: UpdatePrompt, turn: u32) {
    use windows_sys::Win32::UI::Controls::*;
    let v = mdm_ui_core::prompt::view(&p, chrono::Utc::now());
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
        // Still in the menu, with its answers.
        app()
            .balloons
            .lock()
            .unwrap()
            .push((v.title, v.body, v.countdown));
        PostMessageW(*app().hwnd.lock().unwrap() as HWND, WM_BALLOON, 0, 0);
        return;
    };
    let f: TaskDialogIndirectFn = std::mem::transmute(f);
    let title = wide("MyDM"); // product name
    let head = wide(&v.title);
    let mut labels: Vec<(i32, Vec<u16>)> = vec![];
    if let Some(l) = &v.now {
        labels.push((ID_PROMPT_NOW, wide(l)));
    }
    for (i, (_, l)) in v.later.iter().enumerate() {
        labels.push((ID_PROMPT_LATER + i as i32, wide(l)));
    }
    let buttons: Vec<TASKDIALOG_BUTTON> = labels
        .iter()
        .map(|(id, l)| TASKDIALOG_BUTTON {
            nButtonID: *id,
            pszButtonText: l.as_ptr(),
        })
        .collect();
    let mut st = PromptWindow {
        text: PromptWindow::text(&p),
        prompt: p,
        turn,
    };
    let mut cfg: TASKDIALOGCONFIG = std::mem::zeroed();
    cfg.cbSize = std::mem::size_of::<TASKDIALOGCONFIG>() as u32;
    cfg.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_SIZE_TO_CONTENT | TDF_CALLBACK_TIMER;
    if !buttons.is_empty() {
        cfg.dwFlags |= TDF_USE_COMMAND_LINKS;
    }
    cfg.dwCommonButtons = TDCBF_CLOSE_BUTTON;
    cfg.nDefaultButton = IDCLOSE;
    cfg.pszWindowTitle = title.as_ptr();
    cfg.Anonymous1.pszMainIcon = if v.countdown {
        TD_WARNING_ICON
    } else {
        TD_INFORMATION_ICON
    };
    cfg.pszMainInstruction = head.as_ptr();
    cfg.pszContent = st.text.as_ptr();
    cfg.cButtons = buttons.len() as u32;
    cfg.pButtons = buttons.as_ptr();
    cfg.pfCallback = Some(prompt_callback);
    cfg.lpCallbackData = &mut st as *mut PromptWindow as isize;
    let mut pressed = 0;
    f(
        &cfg,
        &mut pressed,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    let id = st.prompt.id;
    if pressed == ID_PROMPT_NOW {
        answer_prompt(id, None, false);
    } else if let Some((kind, _)) = pressed
        .checked_sub(ID_PROMPT_LATER)
        .and_then(|i| v.later.get(usize::try_from(i).ok()?))
    {
        answer_prompt(id, Some(kind.clone()), false);
    }
}

/// Restarting ends somebody else's session: ask once more, with **No** as the default.
unsafe fn prompt_others(id: String) {
    let (head, body) = mdm_ui_core::prompt::others_question();
    let yes = MessageBoxW(
        std::ptr::null_mut(),
        wide(&format!("{head}\n\n{body}")).as_ptr(),
        wide("MyDM").as_ptr(), // product name
        MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND,
    );
    if yes == IDYES {
        answer_prompt(id, None, true);
    }
}

// ---- Request dialogs: a duration and a reason (admin rights, blocked apps) ----

const IDC_DURATION: i32 = 101;
const SS_LEFT: u32 = 0;
const EM_LIMITTEXT: u32 = 0x00C5;
const IDC_REASON: i32 = 102;

/// What a request dialog shows and asks.
struct RequestDialog {
    title: String,
    intro: String,
    reason_label: String,
    ok_label: String,
    cancel_label: String,
    /// Durations as shown, and the minutes behind them; empty: only the reason is asked for.
    labels: Vec<String>,
    durations: Vec<u32>,
    default_index: usize,
    require_reason: bool,
    /// Said when the reason is required and empty.
    missing_reason: String,
}

struct DialogState {
    d: RequestDialog,
    result: Option<(u32, Option<String>)>,
}

/// An in-memory dialog template (DLGTEMPLATE + items), so the tray needs no resource file.
fn dialog_template(d: &RequestDialog) -> Vec<u32> {
    fn push_str(v: &mut Vec<u16>, s: &str) {
        v.extend(s.encode_utf16());
        v.push(0);
    }
    fn align(v: &mut Vec<u16>) {
        if v.len() % 2 == 1 {
            v.push(0);
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn item(
        v: &mut Vec<u16>,
        style: u32,
        x: i16,
        y: i16,
        cx: i16,
        cy: i16,
        id: u16,
        class: u16,
        title: &str,
    ) {
        align(v);
        let style = style | WS_CHILD | WS_VISIBLE;
        v.extend([style as u16, (style >> 16) as u16, 0, 0]);
        v.extend([x as u16, y as u16, cx as u16, cy as u16, id]);
        v.extend([0xFFFF, class]);
        push_str(v, title);
        v.push(0); // no creation data
    }
    // The intro grows with its text (about 60 characters per 8-unit line at this width).
    let lines = d
        .intro
        .split('\n')
        .map(|l| l.chars().count() / 60 + 1)
        .sum::<usize>()
        .clamp(2, 12) as i16;
    let intro_h = lines * 8 + 4;
    let timed = !d.durations.is_empty();
    // Without the duration everything below it moves up by its 30 units.
    let y0 = 8 + intro_h + if timed { 6 } else { -24 };
    let mut v: Vec<u16> = vec![];
    let style = DS_MODALFRAME as u32
        | DS_SETFONT as u32
        | DS_CENTER as u32
        | WS_POPUP
        | WS_CAPTION
        | WS_SYSMENU;
    v.extend([style as u16, (style >> 16) as u16, 0, 0]);
    let items = if timed { 7u16 } else { 5 };
    v.extend([items, 0, 0, 260, (y0 + 94) as u16]); // items, x, y, cx, cy
    v.extend([0, 0]); // no menu, default class
    push_str(&mut v, &d.title);
    v.push(9);
    push_str(&mut v, "Segoe UI");
    let (button, edit, stat, combo) = (0x0080u16, 0x0081u16, 0x0082u16, 0x0085u16);
    item(&mut v, SS_LEFT, 10, 8, 240, intro_h, 0xFFFF, stat, &d.intro);
    if timed {
        item(
            &mut v,
            SS_LEFT,
            10,
            y0,
            240,
            9,
            0xFFFF,
            stat,
            &tr("For how long"),
        );
        item(
            &mut v,
            (CBS_DROPDOWNLIST as u32) | WS_TABSTOP | WS_VSCROLL,
            10,
            y0 + 11,
            240,
            120,
            IDC_DURATION as u16,
            combo,
            "",
        );
    }
    item(
        &mut v,
        SS_LEFT,
        10,
        y0 + 30,
        240,
        9,
        0xFFFF,
        stat,
        &d.reason_label,
    );
    item(
        &mut v,
        (ES_AUTOHSCROLL as u32) | WS_BORDER | WS_TABSTOP,
        10,
        y0 + 41,
        240,
        14,
        IDC_REASON as u16,
        edit,
        "",
    );
    item(
        &mut v,
        (BS_DEFPUSHBUTTON as u32) | WS_TABSTOP,
        124,
        y0 + 70,
        70,
        14,
        IDOK as u16,
        button,
        &d.ok_label,
    );
    item(
        &mut v,
        (BS_PUSHBUTTON as u32) | WS_TABSTOP,
        200,
        y0 + 70,
        50,
        14,
        IDCANCEL as u16,
        button,
        &d.cancel_label,
    );
    // DLGTEMPLATE must be DWORD-aligned.
    align(&mut v);
    v.chunks(2)
        .map(|c| c[0] as u32 | ((c.get(1).copied().unwrap_or(0) as u32) << 16))
        .collect()
}

unsafe extern "system" fn dialog_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    match msg {
        WM_INITDIALOG => {
            // SetWindowLongW (i32) on 32-bit Windows, which this maps to there.
            SetWindowLongPtrW(h, GWLP_USERDATA, lp as _);
            let st = &*(lp as *const Mutex<DialogState>);
            let st = st.lock().unwrap();
            for label in &st.d.labels {
                let label = wide(label);
                SendDlgItemMessageW(h, IDC_DURATION, CB_ADDSTRING, 0, label.as_ptr() as LPARAM);
            }
            SendDlgItemMessageW(h, IDC_DURATION, CB_SETCURSEL, st.d.default_index, 0);
            SendDlgItemMessageW(h, IDC_REASON, EM_LIMITTEXT, 500, 0);
            1
        }
        WM_COMMAND => {
            let id = (wp & 0xFFFF) as i32;
            let st = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Mutex<DialogState>;
            if st.is_null() {
                return 0;
            }
            let st = &*st;
            if id == IDOK {
                let i = SendDlgItemMessageW(h, IDC_DURATION, CB_GETCURSEL, 0, 0);
                let mut buf = [0u16; 512];
                let n = GetDlgItemTextW(h, IDC_REASON, buf.as_mut_ptr(), buf.len() as i32);
                let reason = String::from_utf16_lossy(&buf[..(n as usize).min(buf.len())])
                    .trim()
                    .to_string();
                let mut g = st.lock().unwrap();
                if g.d.require_reason && reason.is_empty() {
                    MessageBoxW(
                        h,
                        wide(&g.d.missing_reason).as_ptr(),
                        wide("MyDM").as_ptr(),
                        MB_ICONINFORMATION | MB_OK,
                    );
                    SendMessageW(h, WM_NEXTDLGCTL, GetDlgItem(h, IDC_REASON) as WPARAM, 1);
                    return 1;
                }
                let minutes =
                    g.d.durations
                        .get(i.max(0) as usize)
                        .or(g.d.durations.get(g.d.default_index))
                        .copied()
                        .unwrap_or(60);
                g.result = Some((minutes, (!reason.is_empty()).then_some(reason)));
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

/// Show a request dialog; `None` when cancelled.
unsafe fn request_dialog(hwnd: HWND, d: RequestDialog) -> Option<(u32, Option<String>)> {
    let tpl = dialog_template(&d);
    let st = Mutex::new(DialogState { d, result: None });
    SetForegroundWindow(hwnd);
    DialogBoxIndirectParamW(
        GetModuleHandleW(std::ptr::null()),
        tpl.as_ptr() as *const DLGTEMPLATE,
        hwnd,
        Some(dialog_proc),
        &st as *const Mutex<DialogState> as LPARAM,
    );
    st.into_inner().unwrap().result
}

// ---- "Run as administrator (ask IT)": ask, wait up to a minute, else queue ----

/// Quote one argument for a Windows command line (CommandLineToArgvW rules).
pub fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

/// Open `argv` with Windows' own administrator prompt (the user confirms with their own
/// password; MyDM never elevates anything itself).
pub fn shell_runas(argv: &[String]) -> bool {
    let Some(program) = argv.first() else {
        return false;
    };
    let params = argv[1..]
        .iter()
        .map(|a| quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            wide("runas").as_ptr(),
            wide(program).as_ptr(),
            wide(&params).as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    r as isize > 32
}

fn program_name(argv: &[String]) -> String {
    argv.first()
        .map(|p| p.rsplit(['\\', '/']).next().unwrap_or(p).to_string())
        .unwrap_or_default()
}

/// `--run-as-admin` runs without the tray's icon: a toast where Windows shows one, otherwise a
/// message box (contract §60).
unsafe fn message(head: &str, body: &str, warning: bool) {
    if crate::toast::note(head, body, warning) {
        return;
    }
    MessageBoxW(
        std::ptr::null_mut(),
        wide(&format!("{head}\n\n{body}")).as_ptr(),
        wide("MyDM").as_ptr(), // product name
        MB_OK
            | (if warning {
                MB_ICONWARNING
            } else {
                MB_ICONINFORMATION
            })
            | MB_SETFOREGROUND,
    );
}

struct Waiting {
    client: mdm_ui_core::Client,
    access: AdminAccess,
    granted: bool,
    last_poll: u32,
}

unsafe extern "system" fn wait_callback(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    _lp: LPARAM,
    data: isize,
) -> i32 {
    use windows_sys::Win32::UI::Controls::*;
    let st = &mut *(data as *mut Waiting);
    if msg == TDN_CREATED as u32 {
        SendMessageW(hwnd, TDM_SET_PROGRESS_BAR_MARQUEE as u32, 1, 0);
    } else if msg == TDN_TIMER as u32 {
        let ms = wp as u32;
        if ms.saturating_sub(st.last_poll) >= 3000 {
            st.last_poll = ms;
            if let Ok(a) = st.client.admin_status() {
                st.granted = a
                    .current
                    .as_ref()
                    .is_some_and(|c| c.state == mdm_core::admin_access::GrantState::Granted)
                    || a.already_admin;
                let open = a
                    .current
                    .as_ref()
                    .is_some_and(|c| c.state == mdm_core::admin_access::GrantState::Requested);
                st.access = a;
                if st.granted || !open {
                    SendMessageW(hwnd, TDM_CLICK_BUTTON as u32, IDCANCEL as usize, 0);
                }
            }
        }
        if ms >= 60_000 {
            SendMessageW(hwnd, TDM_CLICK_BUTTON as u32, IDCANCEL as usize, 0);
        }
    }
    0
}

/// A dialog with a moving bar while the request waits for an answer (at most a minute, or until
/// the user cancels). Returns whether the rights arrived.
unsafe fn wait_for_answer(st: &mut Waiting, program: &str) -> bool {
    use windows_sys::Win32::UI::Controls::*;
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
    let Some(f) = f else { return false };
    let f: TaskDialogIndirectFn = std::mem::transmute(f);
    let title = wide("MyDM"); // product name
    let head = wide(&tr("Waiting for your IT department"));
    let body = wide(&trf(
        "Asked for admin rights to open {program}. Waiting up to a minute for an answer…",
        &[("program", &program)],
    ));
    let mut cfg: TASKDIALOGCONFIG = std::mem::zeroed();
    cfg.cbSize = std::mem::size_of::<TASKDIALOGCONFIG>() as u32;
    cfg.dwFlags =
        TDF_ALLOW_DIALOG_CANCELLATION | TDF_SHOW_MARQUEE_PROGRESS_BAR | TDF_CALLBACK_TIMER;
    cfg.dwCommonButtons = TDCBF_CANCEL_BUTTON;
    cfg.pszWindowTitle = title.as_ptr();
    cfg.Anonymous1.pszMainIcon = TD_SHIELD_ICON;
    cfg.pszMainInstruction = head.as_ptr();
    cfg.pszContent = body.as_ptr();
    cfg.pfCallback = Some(wait_callback);
    cfg.lpCallbackData = st as *mut Waiting as isize;
    let mut pressed = 0;
    f(
        &cfg,
        &mut pressed,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    st.granted
}

/// `mydm-tray --run-as-admin <program> [args]` (the right-click entry "Run as administrator (ask
/// IT)"): with admin rights already, Windows' prompt opens the program at once. Otherwise ask for
/// rights (duration and reason), wait up to a minute for an answer, and open it then; with no
/// answer, queue it with the request: the tray opens it once an admin approves.
pub fn run_as_admin(argv: Vec<String>) -> std::process::ExitCode {
    use mdm_core::admin_access::GrantState;
    let ok = std::process::ExitCode::SUCCESS;
    unsafe { dpi_aware() };
    let program = program_name(&argv);
    let fail = |e: String| {
        unsafe { message(&tr("Admin rights not available"), &e, true) };
        std::process::ExitCode::FAILURE
    };
    let mut client = match mdm_ui_core::Client::connect() {
        Ok(c) => c,
        Err(e) => return fail(format!("{e:#}")),
    };
    let mut a = match client.admin_status() {
        Ok(a) => a,
        Err(e) => return fail(format!("{e:#}")),
    };
    let state = a.current.as_ref().map(|c| c.state);
    if a.already_admin || state == Some(GrantState::Granted) {
        shell_runas(&argv);
        return ok;
    }
    if state != Some(GrantState::Requested) {
        if !a.available {
            return fail(a.unavailable_reason.clone().unwrap_or_default());
        }
        let Some((minutes, reason)) = (unsafe { admin_dialog(std::ptr::null_mut(), &a) }) else {
            return ok;
        };
        a = match client.admin_request(Some(minutes), reason) {
            Ok(a) => a,
            Err(e) => return fail(format!("{e:#}").replace("the agent refused: ", "")),
        };
        if a.current.as_ref().map(|c| c.state) == Some(GrantState::Granted) {
            shell_runas(&argv);
            return ok;
        }
    }
    let mut st = Waiting {
        client,
        access: a,
        granted: false,
        last_poll: 0,
    };
    if unsafe { wait_for_answer(&mut st, &program) } {
        shell_runas(&argv);
        return ok;
    }
    let still_open = st
        .access
        .current
        .as_ref()
        .is_some_and(|c| c.state == GrantState::Requested);
    if !still_open {
        // Denied or expired while waiting: say what the agent says.
        let detail = st
            .access
            .current
            .as_ref()
            .and_then(|c| c.detail.clone())
            .unwrap_or_default();
        return fail(detail);
    }
    let cwd = std::env::current_dir()
        .ok()
        .map(|d| d.to_string_lossy().to_string());
    match st.client.admin_queue(argv, cwd) {
        Ok(_) => {
            unsafe {
                message(
                    &tr("Queued for approval"),
                    &trf(
                        "{program} opens by itself once your IT department approves your request.",
                        &[("program", &program)],
                    ),
                    false,
                )
            };
            ok
        }
        Err(e) => fail(format!("{e:#}").replace("the agent refused: ", "")),
    }
}

/// `--preview-admin-dialog`: the dialog with sample limits (lab screenshots).
pub fn preview_admin_dialog() -> Option<(u32, Option<String>)> {
    let a = AdminAccess {
        available: true,
        default_minutes: 60,
        max_minutes: 240,
        require_reason: true,
        auto_approve: true,
        auto_approve_max_minutes: 30,
        ..Default::default()
    };
    unsafe {
        crate::win::dpi_aware();
        admin_dialog(std::ptr::null_mut(), &a)
    }
}

/// Ask for a duration and a reason. `None` when cancelled.
unsafe fn admin_dialog(hwnd: HWND, a: &AdminAccess) -> Option<(u32, Option<String>)> {
    let durations = text::admin_durations(a);
    let default_index = durations
        .iter()
        .position(|m| *m == a.default_minutes)
        .unwrap_or(0);
    request_dialog(
        hwnd,
        RequestDialog {
            title: tr("Request admin rights"),
            intro: tr("Your IT department decides; you get a notification when they answer. Admin rights end by themselves when the time is up."),
            reason_label: if a.require_reason {
                tr("Why do you need them (required)")
            } else {
                tr("Why do you need them")
            },
            ok_label: tr("Request"),
            cancel_label: tr("Cancel"),
            labels: durations.iter().map(|m| text::duration_choice(a, *m)).collect(),
            durations,
            default_index,
            require_reason: a.require_reason,
            missing_reason: tr("Please say why you need admin rights."),
        },
    )
}

// ---- The startup PIN dialog: the PIN twice, digits only ----

const IDC_PIN: i32 = 111;
const IDC_PIN2: i32 = 112;
const IDC_PIN3: i32 = 113;

/// What a secret dialog asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SecretKind {
    /// A new startup PIN, twice.
    SetPin,
    /// A replacement startup PIN, twice.
    ChangePin,
    /// The current MyDM password, then the new one twice.
    Password,
}

struct PinState {
    kind: SecretKind,
    min: u32,
    max: u32,
    /// The PIN (or the new password), and for `Password` the current password.
    result: Option<(String, String)>,
}

/// A dialog with an introduction and two or three hidden fields, built in memory (no resource
/// file): the startup PIN dialogs and the MyDM password dialog.
fn secret_template(kind: SecretKind, min: u32, max: u32) -> Vec<u32> {
    fn push_str(v: &mut Vec<u16>, s: &str) {
        v.extend(s.encode_utf16());
        v.push(0);
    }
    fn align(v: &mut Vec<u16>) {
        if v.len() % 2 == 1 {
            v.push(0);
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn item(
        v: &mut Vec<u16>,
        style: u32,
        x: i16,
        y: i16,
        cx: i16,
        cy: i16,
        id: u16,
        class: u16,
        title: &str,
    ) {
        align(v);
        let style = style | WS_CHILD | WS_VISIBLE;
        v.extend([style as u16, (style >> 16) as u16, 0, 0]);
        v.extend([x as u16, y as u16, cx as u16, cy as u16, id]);
        v.extend([0xFFFF, class]);
        push_str(v, title);
        v.push(0);
    }
    let (title, intro, fields, ok): (String, String, Vec<(String, i32)>, String) = match kind {
        SecretKind::SetPin => (
            tr("Set startup PIN"),
            trf(
                "Choose a PIN of {min} to {max} digits. You will type it every time the device starts, before Windows loads.",
                &[("min", &min), ("max", &max)],
            ),
            vec![(tr("PIN"), IDC_PIN), (tr("Type the PIN again"), IDC_PIN2)],
            tr("Set PIN"),
        ),
        SecretKind::ChangePin => (
            tr("Change startup PIN"),
            trf(
                "Choose a new PIN of {min} to {max} digits. From the next start, type the new PIN before Windows loads.",
                &[("min", &min), ("max", &max)],
            ),
            vec![
                (tr("New PIN"), IDC_PIN),
                (tr("Type the new PIN again"), IDC_PIN2),
            ],
            tr("Change PIN"),
        ),
        SecretKind::Password => (
            tr("Change password"),
            tr("Change your MyDM password. The new password works on this device and wherever you sign in with MyDM."),
            vec![
                (tr("Current password"), IDC_PIN3),
                (tr("New password"), IDC_PIN),
                (tr("Type the new password again"), IDC_PIN2),
            ],
            tr("Change password"),
        ),
    };
    let height = 52 + 30 * fields.len() as i16 + 26;
    let mut v: Vec<u16> = vec![];
    let style = DS_MODALFRAME as u32
        | DS_SETFONT as u32
        | DS_CENTER as u32
        | WS_POPUP
        | WS_CAPTION
        | WS_SYSMENU;
    v.extend([style as u16, (style >> 16) as u16, 0, 0]);
    v.extend([3 + 2 * fields.len() as u16, 0, 0, 260, height as u16]);
    v.extend([0, 0]);
    push_str(&mut v, &title);
    v.push(9);
    push_str(&mut v, "Segoe UI");
    let (button, edit, stat) = (0x0080u16, 0x0081u16, 0x0082u16);
    let mut pw = (ES_AUTOHSCROLL as u32) | (ES_PASSWORD as u32) | WS_BORDER | WS_TABSTOP;
    if kind != SecretKind::Password {
        pw |= ES_NUMBER as u32;
    }
    item(&mut v, SS_LEFT, 10, 8, 240, 32, 0xFFFF, stat, &intro);
    let mut y = 44;
    for (label, id) in &fields {
        item(&mut v, SS_LEFT, 10, y, 240, 9, 0xFFFF, stat, label);
        item(&mut v, pw, 10, y + 11, 240, 14, *id as u16, edit, "");
        y += 30;
    }
    let by = y + 2;
    item(
        &mut v,
        (BS_DEFPUSHBUTTON as u32) | WS_TABSTOP,
        134,
        by,
        60,
        14,
        IDOK as u16,
        button,
        &ok,
    );
    item(
        &mut v,
        (BS_PUSHBUTTON as u32) | WS_TABSTOP,
        200,
        by,
        50,
        14,
        IDCANCEL as u16,
        button,
        &tr("Cancel"),
    );
    align(&mut v);
    v.chunks(2)
        .map(|c| c[0] as u32 | ((c.get(1).copied().unwrap_or(0) as u32) << 16))
        .collect()
}

unsafe fn read_pin(h: HWND, id: i32) -> String {
    let mut buf = [0u16; 258];
    let n = GetDlgItemTextW(h, id, buf.as_mut_ptr(), buf.len() as i32);
    let s = String::from_utf16_lossy(&buf[..(n as usize).min(buf.len())]);
    buf.fill(0);
    s
}

unsafe extern "system" fn pin_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    match msg {
        WM_INITDIALOG => {
            SetWindowLongPtrW(h, GWLP_USERDATA, lp as _);
            let st = &*(lp as *const Mutex<PinState>);
            let max = st.lock().unwrap().max as usize;
            for id in [IDC_PIN, IDC_PIN2, IDC_PIN3] {
                SendDlgItemMessageW(h, id, EM_LIMITTEXT, max, 0);
            }
            1
        }
        WM_COMMAND => {
            let id = (wp & 0xFFFF) as i32;
            let st = GetWindowLongPtrW(h, GWLP_USERDATA) as *const Mutex<PinState>;
            if st.is_null() {
                return 0;
            }
            let st = &*st;
            if id == IDOK {
                let (a, b) = (read_pin(h, IDC_PIN), read_pin(h, IDC_PIN2));
                let mut g = st.lock().unwrap();
                let n = a.chars().count() as u32;
                let (problem, focus) = if g.kind == SecretKind::Password {
                    let current = read_pin(h, IDC_PIN3);
                    if current.is_empty() {
                        (Some(tr("Type your current password.")), IDC_PIN3)
                    } else if a.is_empty() {
                        (Some(tr("Type a new password.")), IDC_PIN)
                    } else if a != b {
                        (Some(tr("The two passwords don't match.")), IDC_PIN)
                    } else {
                        g.result = Some((a, current));
                        (None, 0)
                    }
                } else if !a.chars().all(|c| c.is_ascii_digit()) || n < g.min || n > g.max {
                    (
                        Some(trf(
                            "Use {min} to {max} digits, numbers only.",
                            &[("min", &g.min), ("max", &g.max)],
                        )),
                        IDC_PIN,
                    )
                } else if a != b {
                    (Some(tr("The two PINs don't match.")), IDC_PIN)
                } else {
                    g.result = Some((a, String::new()));
                    (None, 0)
                };
                if let Some(p) = problem {
                    MessageBoxW(
                        h,
                        wide(&p).as_ptr(),
                        wide("MyDM").as_ptr(),
                        MB_ICONINFORMATION | MB_OK,
                    );
                    SendMessageW(h, WM_NEXTDLGCTL, GetDlgItem(h, focus) as WPARAM, 1);
                    return 1;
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

/// `--preview-pin-dialog`: the PIN dialog with sample limits (lab screenshots).
pub fn preview_pin_dialog() -> Option<String> {
    unsafe {
        crate::win::dpi_aware();
        pin_dialog(std::ptr::null_mut(), 6, 20)
    }
}

/// `--preview-password-dialog`: the MyDM password dialog (lab screenshots).
pub fn preview_password_dialog() -> bool {
    unsafe {
        crate::win::dpi_aware();
        password_dialog(std::ptr::null_mut()).is_some()
    }
}

unsafe fn secret_dialog(
    hwnd: HWND,
    kind: SecretKind,
    min: u32,
    max: u32,
) -> Option<(String, String)> {
    let tpl = secret_template(kind, min, max);
    let st = Mutex::new(PinState {
        kind,
        min,
        max,
        result: None,
    });
    SetForegroundWindow(hwnd);
    DialogBoxIndirectParamW(
        GetModuleHandleW(std::ptr::null()),
        tpl.as_ptr() as *const DLGTEMPLATE,
        hwnd,
        Some(pin_proc),
        &st as *const Mutex<PinState> as LPARAM,
    );
    st.into_inner().unwrap().result
}

/// Ask for the startup PIN twice. `None` when cancelled.
unsafe fn pin_dialog(hwnd: HWND, min: u32, max: u32) -> Option<String> {
    secret_dialog(hwnd, SecretKind::SetPin, min, max).map(|(p, _)| p)
}

/// Ask for a new startup PIN twice. `None` when cancelled.
unsafe fn change_pin_dialog(hwnd: HWND, min: u32, max: u32) -> Option<String> {
    secret_dialog(hwnd, SecretKind::ChangePin, min, max).map(|(p, _)| p)
}

/// Ask for the current MyDM password and the new one twice: `(new, current)`. `None` when
/// cancelled.
unsafe fn password_dialog(hwnd: HWND) -> Option<(String, String)> {
    secret_dialog(hwnd, SecretKind::Password, 1, 256)
}

/// Where the icon is, to open the menu there without a click (`--show-menu`).
unsafe fn icon_point(hwnd: HWND) -> Option<POINT> {
    let id = NOTIFYICONIDENTIFIER {
        cbSize: std::mem::size_of::<NOTIFYICONIDENTIFIER>() as u32,
        hWnd: hwnd,
        uID: ICON_ID,
        guidItem: std::mem::zeroed(),
    };
    let mut r: RECT = std::mem::zeroed();
    if Shell_NotifyIconGetRect(&id, &mut r) == 0 {
        Some(POINT {
            x: (r.left + r.right) / 2,
            y: r.top,
        })
    } else {
        None
    }
}

/// The details view: the information window's Status tab (`info_win.rs`).
unsafe fn details(_hwnd: HWND) {
    crate::info_win::show("status");
}

/// `mydm-tray --details` while a tray already runs: the information window only.
unsafe fn details_once() {
    let _ = crate::info_win::once("status");
}

type TaskDialogIndirectFn = unsafe extern "system" fn(
    *const windows_sys::Win32::UI::Controls::TASKDIALOGCONFIG,
    *mut i32,
    *mut i32,
    *mut i32,
) -> i32;

unsafe fn task_dialog(
    hwnd: HWND,
    head: &str,
    body: &str,
    tone: Tone,
    can_sync: bool,
) -> Option<i32> {
    use windows_sys::Win32::UI::Controls::*;
    let title = wide("MyDM");
    let head_w = wide(head);
    let body_w = wide(body);
    let sync_w = wide(&tr("Sync now"));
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
        let flags = if tone == Tone::Attention {
            MB_ICONWARNING
        } else {
            MB_ICONINFORMATION
        };
        MessageBoxW(
            hwnd,
            wide(&format!("{head}\n\n{body}")).as_ptr(),
            title.as_ptr(),
            flags | MB_OK,
        );
        return None;
    };
    let f: TaskDialogIndirectFn = std::mem::transmute(f);
    let buttons = [TASKDIALOG_BUTTON {
        nButtonID: ID_SYNC as i32,
        pszButtonText: sync_w.as_ptr(),
    }];
    let mut cfg: TASKDIALOGCONFIG = std::mem::zeroed();
    cfg.cbSize = std::mem::size_of::<TASKDIALOGCONFIG>() as u32;
    cfg.hwndParent = hwnd;
    cfg.dwFlags =
        TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW | TDF_SIZE_TO_CONTENT;
    cfg.dwCommonButtons = TDCBF_CLOSE_BUTTON;
    cfg.pszWindowTitle = title.as_ptr();
    cfg.Anonymous1.pszMainIcon = match tone {
        Tone::Attention => TD_WARNING_ICON,
        Tone::Good => TD_SHIELD_ICON,
        _ => TD_INFORMATION_ICON,
    };
    cfg.pszMainInstruction = head_w.as_ptr();
    cfg.pszContent = body_w.as_ptr();
    if can_sync {
        cfg.cButtons = 1;
        cfg.pButtons = buttons.as_ptr();
    }
    let mut pressed = 0;
    if f(
        &cfg,
        &mut pressed,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    ) == 0
    {
        Some(pressed)
    } else {
        None
    }
}

/// Dark context menus when Windows is in dark app mode (uxtheme's SetPreferredAppMode, ordinal
/// 135, as other Win32 apps use it; nothing happens where it doesn't exist).
unsafe fn allow_dark_menus() {
    let lib = LoadLibraryExW(
        wide("uxtheme.dll").as_ptr(),
        std::ptr::null_mut(),
        LOAD_LIBRARY_SEARCH_SYSTEM32,
    );
    if lib.is_null() {
        return;
    }
    if let Some(f) = GetProcAddress(lib, 135usize as *const u8) {
        let f: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(f);
        f(1); // AllowDark: follow the system setting
    }
    if let Some(f) = GetProcAddress(lib, 136usize as *const u8) {
        let f: unsafe extern "system" fn() = std::mem::transmute(f);
        f(); // FlushMenuThemes
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let Some(a) = APP.get() else {
        return DefWindowProcW(hwnd, msg, wp, lp);
    };
    match msg {
        WM_TRAY => {
            // NOTIFYICON_VERSION_4: the event is in LOWORD(lParam), the anchor in wParam.
            let event = (lp as u32) & 0xffff;
            let at = POINT {
                x: (wp & 0xffff) as i16 as i32,
                y: ((wp >> 16) & 0xffff) as i16 as i32,
            };
            match event {
                WM_CONTEXTMENU | NIN_SELECT | NIN_KEY_SELECT => show_menu(hwnd, Some(at)),
                WM_LBUTTONDBLCLK => details(hwnd),
                _ => {}
            }
            0
        }
        WM_TIMER if wp == ICON_TIMER => {
            show_icon(hwnd);
            0
        }
        WM_STATUS => {
            show_icon(hwnd);
            let first = {
                let mut g = a.got_status.lock().unwrap();
                !std::mem::replace(&mut *g, true)
            };
            // Keep the icon out of the overflow, from the first status that says the device is
            // enrolled (the agent may be restarting, or not running yet, when the tray starts).
            let visible = a
                .status
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|s| s.enrolled && s.ui.tray_icon_visible);
            if visible && !PROMOTE_TRIED.swap(true, std::sync::atomic::Ordering::SeqCst) {
                crate::tray_promote::promote_once(hwnd, ICON_ID, crate::store::windows_build());
            }
            if first {
                if std::mem::take(&mut *a.opts_details.lock().unwrap()) {
                    details(hwnd);
                } else if std::mem::take(&mut *a.opts_menu.lock().unwrap()) {
                    show_menu(hwnd, icon_point(hwnd));
                }
            }
            0
        }
        WM_BALLOON => {
            let list = std::mem::take(&mut *a.balloons.lock().unwrap());
            for (t, b, w) in list {
                balloon(hwnd, &t, &b, w);
            }
            0
        }
        WM_BLOCK_DIALOG => {
            // One at a time: the newest block, the others are in the Blocked apps menu.
            let next = a.block_dialogs.lock().unwrap().drain(..).next_back();
            if let Some((item, list)) = next {
                block_dialog(hwnd, &item, &list);
            }
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        m if m == a.taskbar_created && m != 0 => {
            // Explorer restarted: put the icon back.
            show_icon(hwnd);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
