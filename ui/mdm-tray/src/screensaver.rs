// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The MyDM screensaver (PLAN.md, "Branding images"): `desktop.branding@1` copies this program as
//! `MyDM.scr` into `C:\Windows\Web\MyDM` beside `screensaver.<png|jpg|bmp>` and points the
//! screensaver policy at it. Windows starts it with `/s` (show), `/p <hwnd>` (preview in the
//! Settings dialog) or `/c` (configure). It shows the image over every monitor, cropped to fill
//! each one, and ends on any key, click or real mouse movement. Images are decoded with WIC, so
//! PNG, JPEG and BMP all work.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::HiDpi::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// What Windows asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Mode {
    Show,
    Preview,
    Configure,
}

/// The mode when this program runs as a `.scr` (its file name ends with `.scr`), else `None`.
pub fn mode(exe: &Path, args: &[String]) -> Option<Mode> {
    let is_scr = exe
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("scr"));
    if !is_scr {
        return None;
    }
    let first = args
        .first()
        .map(|a| a.to_ascii_lowercase())
        .unwrap_or_default();
    Some(if first.starts_with("/s") || first.starts_with("-s") {
        Mode::Show
    } else if first.starts_with("/p") || first.starts_with("-p") {
        Mode::Preview
    } else {
        Mode::Configure
    })
}

/// `screensaver.png|jpg|bmp` beside the program.
pub fn image_path(exe: &Path) -> Option<PathBuf> {
    let dir = exe.parent()?;
    ["png", "jpg", "bmp"]
        .iter()
        .map(|e| dir.join(format!("screensaver.{e}")))
        .find(|p| p.exists())
}

struct Picture {
    width: i32,
    height: i32,
    /// Premultiplied BGRA, top-down.
    pixels: Vec<u8>,
}

static PICTURE: OnceLock<Option<Picture>> = OnceLock::new();
static START: OnceLock<std::sync::Mutex<Option<POINT>>> = OnceLock::new();

fn decode(path: &Path) -> windows::core::Result<Picture> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::GENERIC_READ;
    use windows::Win32::Graphics::Imaging::*;
    use windows::Win32::System::Com::*;
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let factory: IWICImagingFactory =
            CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER)?;
        let name = HSTRING::from(path.as_os_str());
        let decoder = factory.CreateDecoderFromFilename(
            PCWSTR(name.as_ptr()),
            None,
            GENERIC_READ,
            WICDecodeMetadataCacheOnDemand,
        )?;
        let frame = decoder.GetFrame(0)?;
        let conv = factory.CreateFormatConverter()?;
        conv.Initialize(
            &frame,
            &GUID_WICPixelFormat32bppPBGRA,
            WICBitmapDitherTypeNone,
            None,
            0.0,
            WICBitmapPaletteTypeCustom,
        )?;
        let (mut w, mut h) = (0u32, 0u32);
        conv.GetSize(&mut w, &mut h)?;
        let mut pixels = vec![0u8; w as usize * h as usize * 4];
        conv.CopyPixels(std::ptr::null(), w * 4, &mut pixels)?;
        Ok(Picture {
            width: w as i32,
            height: h as i32,
            pixels,
        })
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// The part of a `sw` × `sh` picture that fills a `dw` × `dh` area keeping its proportions
/// (cropped in the middle): `(x, y, w, h)` in the picture.
pub fn cover(sw: i32, sh: i32, dw: i32, dh: i32) -> (i32, i32, i32, i32) {
    if sw <= 0 || sh <= 0 || dw <= 0 || dh <= 0 {
        return (0, 0, sw.max(0), sh.max(0));
    }
    // Compare sw/sh with dw/dh without floating point.
    if (sw as i64) * (dh as i64) > (sh as i64) * (dw as i64) {
        let w = ((sh as i64) * (dw as i64) / (dh as i64)) as i32;
        ((sw - w) / 2, 0, w, sh)
    } else {
        let h = ((sw as i64) * (dh as i64) / (dw as i64)) as i32;
        (0, (sh - h) / 2, sw, h)
    }
}

unsafe extern "system" fn paint_monitor(
    _m: HMONITOR,
    hdc: HDC,
    rc: *mut RECT,
    _: LPARAM,
) -> windows_sys::core::BOOL {
    let rc = &*rc;
    let (dw, dh) = (rc.right - rc.left, rc.bottom - rc.top);
    if let Some(Some(p)) = PICTURE.get() {
        let (sx, sy, sw, sh) = cover(p.width, p.height, dw, dh);
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = p.width;
        bmi.bmiHeader.biHeight = -p.height;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        SetStretchBltMode(hdc, HALFTONE);
        SetBrushOrgEx(hdc, 0, 0, std::ptr::null_mut());
        // StretchDIBits counts source rows from the bottom even for a top-down bitmap.
        StretchDIBits(
            hdc,
            rc.left,
            rc.top,
            dw,
            dh,
            sx,
            p.height - sy - sh,
            sw,
            sh,
            p.pixels.as_ptr().cast(),
            &bmi,
            DIB_RGB_COLORS,
            SRCCOPY,
        );
    }
    1
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = std::mem::zeroed();
            GetClientRect(hwnd, &mut rc);
            FillRect(hdc, &rc, GetStockObject(BLACK_BRUSH) as HBRUSH);
            EnumDisplayMonitors(hdc, std::ptr::null(), Some(paint_monitor), 0);
            EndPaint(hwnd, &ps);
            0
        }
        WM_MOUSEMOVE => {
            let p = POINT {
                x: (lp & 0xffff) as i16 as i32,
                y: ((lp >> 16) & 0xffff) as i16 as i32,
            };
            let start = START.get_or_init(Default::default);
            let mut s = start.lock().unwrap();
            match *s {
                None => *s = Some(p),
                // Ignore the jitter Windows sends when the window appears.
                Some(o) if (o.x - p.x).abs() > 8 || (o.y - p.y).abs() > 8 => {
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                }
                _ => {}
            }
            0
        }
        WM_KEYDOWN | WM_SYSKEYDOWN | WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN
        | WM_MOUSEWHEEL => {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            0
        }
        WM_SETCURSOR => {
            SetCursor(std::ptr::null_mut());
            1
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

/// Run as a screensaver; returns the process exit code.
pub fn run(mode: Mode) -> std::process::ExitCode {
    let exe = std::env::current_exe().unwrap_or_default();
    match mode {
        // The small preview in the Settings dialog stays empty.
        Mode::Preview => std::process::ExitCode::SUCCESS,
        Mode::Configure => {
            let head = wide(&mdm_ui_core::i18n::tr("Screensaver"));
            let body = wide(&mdm_ui_core::i18n::tr(
                "This screensaver is set by your organization and has no options.",
            ));
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    body.as_ptr(),
                    head.as_ptr(),
                    MB_OK | MB_ICONINFORMATION,
                );
            }
            std::process::ExitCode::SUCCESS
        }
        Mode::Show => {
            let _ = PICTURE.set(image_path(&exe).and_then(|p| decode(&p).ok()));
            unsafe { show() }
        }
    }
}

unsafe fn show() -> std::process::ExitCode {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    let hinst = GetModuleHandleW(std::ptr::null());
    let class = wide("MyDMScreensaver");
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
    let (x, y, w, h) = (
        GetSystemMetrics(SM_XVIRTUALSCREEN),
        GetSystemMetrics(SM_YVIRTUALSCREEN),
        GetSystemMetrics(SM_CXVIRTUALSCREEN),
        GetSystemMetrics(SM_CYVIRTUALSCREEN),
    );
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
    SetForegroundWindow(hwnd);
    let mut msg: MSG = std::mem::zeroed();
    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_from_the_command_line() {
        let scr = Path::new(r"C:\Windows\Web\MyDM\MyDM.scr");
        let a = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(mode(scr, &a(&["/s"])), Some(Mode::Show));
        assert_eq!(mode(scr, &a(&["/S"])), Some(Mode::Show));
        assert_eq!(mode(scr, &a(&["/p", "1234"])), Some(Mode::Preview));
        assert_eq!(mode(scr, &a(&["/c:5678"])), Some(Mode::Configure));
        assert_eq!(mode(scr, &[]), Some(Mode::Configure));
        assert_eq!(
            mode(
                Path::new(r"C:\Program Files\MyDM\mdm-tray.exe"),
                &a(&["/s"])
            ),
            None
        );
    }

    #[test]
    fn cover_crops_the_middle() {
        // A 16:9 picture on a 4:3 screen loses its sides.
        assert_eq!(cover(1600, 900, 800, 600), (200, 0, 1200, 900));
        // A 4:3 picture on a 16:9 screen loses top and bottom.
        assert_eq!(cover(1200, 900, 1600, 900), (0, 112, 1200, 675));
        assert_eq!(cover(100, 100, 100, 100), (0, 0, 100, 100));
    }
}
