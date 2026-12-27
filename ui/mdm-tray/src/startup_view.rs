// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `--startup-install`: the full-screen view while the agent finishes app store installs right
//! after a restart (`desktop.startup_install@1` `before_sign_in`;
//! docs/design/restarts-for-app-store-installs.md). The agent starts it over the sign-in screen,
//! as SYSTEM, or over the desktop of an account that signs in by itself.
//!
//! It only shows: it reads the agent's status, draws text and a bar, and takes no input. It ends
//! when the status no longer has `startup_install`, at the time limit that came with it (kept on
//! its own clock, so setting the clock changes nothing), and when the agent doesn't answer for
//! [`SILENT`]. Then whatever was there before is in front again.

use mdm_core::local::{InstallPhase, StartupInstall, StoreApp};
use mdm_ui_core::i18n::{tr, trf};
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// The agent may be gone this long before the view gives the screen back.
const SILENT: Duration = Duration::from_secs(60);
/// The longest the policy allows, whatever the agent says.
const LONGEST: Duration = Duration::from_secs(120 * 60);
const FRAME_MS: u32 = 40;
const BACK: u32 = 0x0033_2212; // COLORREF 0x00BBGGRR: dark blue
const TRACK: u32 = 0x005A_4636;
const BAR: u32 = 0x00FF_B45A;
const TEXT: u32 = 0x00FF_FFFF;
const QUIET: u32 = 0x00D8_CCC0;

/// What is on the screen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Shown {
    title: String,
    /// The app at work and what happens with it.
    app: String,
    line: String,
    /// Its bar; `None`: moving, since installers don't say how far they are.
    percent: Option<u8>,
    /// "1 of 3 apps done" and its bar.
    total: String,
    total_percent: u8,
    limit: String,
}

static SHOWN: Mutex<Option<Shown>> = Mutex::new(None);
static WINDOW: AtomicIsize = AtomicIsize::new(0);
static FRAME: AtomicU32 = AtomicU32::new(0);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// The words for what the agent says, and how the bars stand.
fn words(v: &StartupInstall) -> Shown {
    let (app, line, percent) = if let Some(n) = v.restarting {
        let what = trf(
            "Restarting again ({n} of at most {max})",
            &[("n", &n), ("max", &v.restarts_max)],
        );
        (what, String::new(), None)
    } else if v.checking {
        (
            tr("Checking whether another restart is needed"),
            String::new(),
            None,
        )
    } else if let Some(name) = &v.current {
        let a = StoreApp {
            name: name.clone(),
            progress: v.progress.clone(),
            ..Default::default()
        };
        let (title, mut line, percent) =
            mdm_ui_core::text::install_progress(&a, &mdm_ui_core::text::format_size);
        let installing = v
            .progress
            .as_ref()
            .is_some_and(|p| p.phase == InstallPhase::Installing);
        if installing {
            line = format!("{line} ({}:{:02})", v.seconds / 60, v.seconds % 60);
        }
        (title, line, percent.filter(|_| !installing))
    } else {
        (tr("Getting ready"), v.names.join(", "), None)
    };
    let total = v.names.len().max(1) as u32;
    let done = v.done.min(total);
    let at = v
        .until
        .with_timezone(&chrono::Local)
        .format("%H:%M")
        .to_string();
    Shown {
        title: if v.required {
            tr("Installing apps and updates")
        } else {
            tr("Finishing the installation")
        },
        app,
        line,
        percent,
        total: trf("Apps done: {done} of {total}", &[("done", &done), ("total", &total)]),
        total_percent: (done * 100 / total) as u8,
        limit: trf(
            "You can sign in when this is done, at {time} at the latest. Please don't turn off the computer.",
            &[("time", &at)],
        ),
    }
}

/// Asks the agent every second; returns when the view has to end.
fn follow() {
    let start = Instant::now();
    let mut heard = Instant::now();
    let mut end = start + LONGEST;
    let mut known = None;
    loop {
        let s = mdm_ui_core::Client::connect_with_timeout(
            &mdm_ui_core::address().0,
            mdm_ui_core::address().1,
            Duration::from_secs(5),
        )
        .and_then(|mut c| c.status());
        if let Ok(s) = s {
            heard = Instant::now();
            let Some(v) = s.startup_install.clone() else {
                return;
            };
            if known != Some(v.until) {
                known = Some(v.until);
                let left = (v.until - chrono::Utc::now()).to_std().unwrap_or_default();
                end = end.min(Instant::now() + left);
            }
            let w = words(&v);
            *SHOWN.lock().unwrap_or_else(|e| e.into_inner()) = Some(w);
        }
        if Instant::now() >= end || heard.elapsed() >= SILENT {
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

pub fn run() -> std::process::ExitCode {
    mdm_ui_core::i18n::set_language(&mdm_ui_core::i18n::resolve());
    unsafe { show() }
}

unsafe fn show() -> std::process::ExitCode {
    crate::win::dpi_aware();
    let hinst = GetModuleHandleW(std::ptr::null());
    let class = wide("MyDMStartupInstall");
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
    let (x, y, w, h) = screen();
    let hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        class.as_ptr(),
        wide("MyDM").as_ptr(),
        WS_POPUP | WS_VISIBLE,
        x,
        y,
        w,
        h,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        hinst,
        std::ptr::null(),
    );
    if hwnd.is_null() {
        return std::process::ExitCode::FAILURE;
    }
    WINDOW.store(hwnd as isize, Ordering::SeqCst);
    std::thread::spawn(|| {
        // Also when it panics: a view nobody feeds must not stay.
        struct Close;
        impl Drop for Close {
            fn drop(&mut self) {
                let h = WINDOW.load(Ordering::SeqCst) as HWND;
                unsafe { PostMessageW(h, WM_CLOSE, 0, 0) };
            }
        }
        let _close = Close;
        follow();
    });
    SetTimer(hwnd, 1, FRAME_MS, None);
    to_front(hwnd);
    let mut msg: MSG = std::mem::zeroed();
    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
        DispatchMessageW(&msg);
    }
    std::process::ExitCode::SUCCESS
}

unsafe fn screen() -> (i32, i32, i32, i32) {
    (
        GetSystemMetrics(SM_XVIRTUALSCREEN),
        GetSystemMetrics(SM_YVIRTUALSCREEN),
        GetSystemMetrics(SM_CXVIRTUALSCREEN),
        GetSystemMetrics(SM_CYVIRTUALSCREEN),
    )
}

/// The sign-in screen comes up at about the same time and takes the front and the keyboard.
unsafe fn to_front(hwnd: HWND) {
    let (x, y, w, h) = screen();
    SetWindowPos(hwnd, HWND_TOPMOST, x, y, w, h, SWP_SHOWWINDOW);
    if GetForegroundWindow() != hwnd {
        SetForegroundWindow(hwnd);
        SetFocus(hwnd);
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TIMER => {
            let n = FRAME.fetch_add(1, Ordering::SeqCst);
            if n.is_multiple_of(12) {
                to_front(hwnd);
            }
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd);
            0
        }
        WM_SETCURSOR => {
            SetCursor(std::ptr::null_mut());
            1
        }
        // Alt+F4 and the system menu close nothing here; only `follow` does, with WM_CLOSE.
        WM_SYSCOMMAND | WM_SYSKEYDOWN | WM_KEYDOWN | WM_CHAR => 0,
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

/// The main screen in the window's coordinates; other screens stay plain.
unsafe fn main_screen() -> RECT {
    let (x, y, _, _) = screen();
    RECT {
        left: -x,
        top: -y,
        right: GetSystemMetrics(SM_CXSCREEN) - x,
        bottom: GetSystemMetrics(SM_CYSCREEN) - y,
    }
}

unsafe fn fill(dc: HDC, rc: &RECT, colour: u32) {
    let b = CreateSolidBrush(colour);
    FillRect(dc, rc, b);
    DeleteObject(b);
}

unsafe fn paint(hwnd: HWND) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    let mut rc: RECT = std::mem::zeroed();
    GetClientRect(hwnd, &mut rc);
    // Drawn aside and copied at once, so the moving bar doesn't flicker.
    let dc = CreateCompatibleDC(hdc);
    let bmp = CreateCompatibleBitmap(hdc, rc.right, rc.bottom);
    let old = SelectObject(dc, bmp);
    fill(dc, &rc, BACK);
    let shown = SHOWN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default();
    draw(dc, &main_screen(), &shown);
    BitBlt(hdc, 0, 0, rc.right, rc.bottom, dc, 0, 0, SRCCOPY);
    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
    EndPaint(hwnd, &ps);
}

/// One centred paragraph; returns its height.
unsafe fn paragraph(dc: HDC, text: &str, at: RECT, px: i32, weight: i32, colour: u32) -> i32 {
    if text.is_empty() {
        return 0;
    }
    let font = CreateFontW(
        -px,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        DEFAULT_CHARSET as u32,
        0,
        0,
        CLEARTYPE_QUALITY as u32,
        0,
        wide("Segoe UI").as_ptr(),
    );
    let old = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT as i32);
    SetTextColor(dc, colour);
    let mut rc = at;
    let w = wide(text);
    let flags = DT_CENTER | DT_WORDBREAK | DT_NOPREFIX;
    let h = DrawTextW(dc, w.as_ptr(), -1, &mut rc, flags);
    SelectObject(dc, old);
    DeleteObject(font);
    h
}

unsafe fn draw(dc: HDC, s: &RECT, v: &Shown) {
    let (w, h) = (s.right - s.left, s.bottom - s.top);
    // Everything in proportion to the screen, so it looks the same at any scaling.
    let u = (h / 40).clamp(14, 60);
    let side = w / 6;
    let mut y = s.top + h / 4;
    let icon_px = u * 4;
    let icon = crate::classic::app_icon(icon_px);
    if !icon.is_null() {
        let x = s.left + (w - icon_px) / 2;
        DrawIconEx(
            dc,
            x,
            y,
            icon,
            icon_px,
            icon_px,
            0,
            std::ptr::null_mut(),
            DI_NORMAL,
        );
        DestroyIcon(icon);
    }
    y += icon_px + u;
    let area = |top: i32| RECT {
        left: s.left + side,
        top,
        right: s.right - side,
        bottom: s.bottom,
    };
    y += paragraph(dc, &v.title, area(y), u * 3 / 2, 600, TEXT) + u / 2;
    y += paragraph(dc, &v.app, area(y), u, 400, TEXT) + u / 2;
    let bar = |top: i32| RECT {
        left: s.left + w / 3,
        top,
        right: s.right - w / 3,
        bottom: top + (u / 4).max(4),
    };
    progress_bar(dc, bar(y), v.percent);
    y = bar(y).bottom + u / 2;
    // An empty line keeps its place, so nothing below jumps.
    paragraph(dc, &v.line, area(y), u * 3 / 4, 400, QUIET);
    y += u * 5 / 2;
    y += paragraph(dc, &v.total, area(y), u * 3 / 4, 400, TEXT) + u / 2;
    progress_bar(dc, bar(y), Some(v.total_percent));
    y = bar(y).bottom + u * 2;
    paragraph(dc, &v.limit, area(y), u * 3 / 4, 400, QUIET);
}

/// A bar at `percent`, or with a piece moving through it.
unsafe fn progress_bar(dc: HDC, bar: RECT, percent: Option<u8>) {
    fill(dc, &bar, TRACK);
    let span = bar.right - bar.left;
    let (from, to) = match percent {
        Some(p) => (0, span * i32::from(p.min(100)) / 100),
        None => {
            let piece = span / 4;
            let frame = (FRAME.load(Ordering::SeqCst) % 75) as i32;
            let at = frame * (span + piece) / 75 - piece;
            (at.max(0), (at + piece).min(span))
        }
    };
    let done = RECT {
        left: bar.left + from,
        right: bar.left + to,
        ..bar
    };
    fill(dc, &done, BAR);
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::local::InstallProgress;

    #[test]
    fn says_which_app_how_many_and_until_when() {
        mdm_ui_core::i18n::set_language("en");
        let mut v = StartupInstall {
            names: vec!["7-Zip".into(), "Tool".into()],
            until: chrono::Utc::now(),
            done: 1,
            current: Some("Tool".into()),
            progress: Some(InstallProgress {
                phase: InstallPhase::Installing,
                ..Default::default()
            }),
            seconds: 65,
            checking: false,
            restarting: None,
            restarts_max: 3,
            required: false,
        };
        let w = words(&v);
        assert_eq!(w.app, "Installing Tool");
        assert_eq!(w.line, "Running the installer (1:05)");
        assert_eq!(w.percent, None, "an installer doesn't say how far it is");
        assert_eq!(
            (w.total.as_str(), w.total_percent),
            ("Apps done: 1 of 2", 50)
        );
        v.progress = Some(InstallProgress {
            phase: InstallPhase::Downloading,
            done_bytes: 1,
            total_bytes: Some(4),
        });
        assert_eq!(words(&v).percent, Some(25));
        v.current = None;
        v.checking = true;
        assert!(words(&v).app.starts_with("Checking"));
        v.restarting = Some(2);
        assert_eq!(words(&v).app, "Restarting again (2 of at most 3)");
    }
}
