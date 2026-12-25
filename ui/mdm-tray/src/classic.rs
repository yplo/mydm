// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The look the two older windows share, the App Store (`store_native`) and the MyDM window
//! (`info_win`), so they match each other and their Windows (owner, 4 and 25 Dec 2026): **Aero** on
//! Windows 7 (a glass header with the title drawn glowing, as Explorer does; plain when desktop
//! composition is off, as in the Basic and Classic themes) and **Metro** on Windows 8, 8.1 and 10
//! (a flat accent-coloured header with a light title, a white body, flat accent buttons and thin
//! borders).

use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Dwm::{DwmExtendFrameIntoClientArea, DwmIsCompositionEnabled};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Which look a Windows build gets: Aero up to Windows 7 (7601), Metro from Windows 8 (9200).
pub fn look_for_build(build: u32) -> Look {
    if build != 0 && build < 9200 {
        Look::Aero
    } else {
        Look::Metro
    }
}

/// The store window's look (see the module docs).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Look {
    /// Windows 7 (and Vista): glass header.
    Aero,
    /// Windows 8, 8.1 and 10 before 1809: flat accent header.
    Metro,
}

/// `WM_DWMCOMPOSITIONCHANGED` (dwmapi.h).
pub const WM_DWMCOMPOSITIONCHANGED: u32 = 0x031E;
/// Windows 8's accent blue (`#2D89EF`) as a COLORREF (0x00BBGGRR).
const METRO_ACCENT: u32 = 0x00EF892D;
const METRO_PRESSED: u32 = 0x00B06A1E;
const METRO_DISABLED: u32 = 0x00CCCCCC;

pub fn look() -> Look {
    static LOOK: OnceLock<Look> = OnceLock::new();
    *LOOK.get_or_init(|| look_for_build(crate::store::windows_build()))
}

pub fn header_h() -> i32 {
    match look() {
        Look::Aero => 64,
        Look::Metro => 84,
    }
}

/// Glass behind the header when desktop composition is on (Aero only).
pub unsafe fn glass(h: HWND) -> bool {
    if look() != Look::Aero {
        return false;
    }
    let mut on: windows_sys::core::BOOL = 0;
    if DwmIsCompositionEnabled(&mut on) < 0 || on == 0 {
        return false;
    }
    let m = MARGINS {
        cxLeftWidth: 0,
        cxRightWidth: 0,
        cyTopHeight: header_h(),
        cyBottomHeight: 0,
    };
    DwmExtendFrameIntoClientArea(h, &m) >= 0
}

static GLASS: OnceLock<Mutex<bool>> = OnceLock::new();

pub fn set_glass(on: bool) {
    *GLASS
        .get_or_init(|| Mutex::new(false))
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = on;
}

pub fn has_glass() -> bool {
    *GLASS
        .get_or_init(|| Mutex::new(false))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

unsafe fn font(face: &str, height: i32, weight: i32) -> HFONT {
    let f = wide(face);
    CreateFontW(
        -height,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        DEFAULT_CHARSET as u32,
        OUT_DEFAULT_PRECIS as u32,
        CLIP_DEFAULT_PRECIS as u32,
        CLEARTYPE_QUALITY as u32,
        (DEFAULT_PITCH | FF_DONTCARE) as u32,
        f.as_ptr(),
    )
}

/// The MyDM icon at the size asked for (LoadIcon only has 32 pixels, blurred when scaled). Not
/// shared: Windows would hand out whichever size was loaded first.
pub unsafe fn app_icon(px: i32) -> HICON {
    LoadImageW(
        GetModuleHandleW(std::ptr::null()),
        1 as _,
        IMAGE_ICON,
        px,
        px,
        0,
    ) as HICON
}

/// The header's icon, left of its title.
fn mark_px() -> i32 {
    if look() == Look::Metro {
        56
    } else {
        40
    }
}

unsafe fn draw_mark(dc: HDC, left: i32) {
    let px = mark_px();
    let icon = app_icon(px);
    if !icon.is_null() {
        let top = (header_h() - px) / 2;
        DrawIconEx(
            dc,
            left,
            top,
            icon,
            px,
            px,
            0,
            std::ptr::null_mut(),
            DI_NORMAL,
        );
    }
}

/// The header: the MyDM icon and the title on glass (Aero) or on the accent band (Metro).
pub unsafe fn paint_header(h: HWND, dc: HDC, title: &str) {
    let mut rc: RECT = std::mem::zeroed();
    GetClientRect(h, &mut rc);
    let band = RECT {
        left: 0,
        top: 0,
        right: rc.right,
        bottom: header_h(),
    };
    let title = wide(title);
    match look() {
        Look::Metro => {
            let b = CreateSolidBrush(METRO_ACCENT);
            FillRect(dc, &band, b);
            DeleteObject(b as _);
            draw_mark(dc, 24);
            let f = font("Segoe UI Light", 40, FW_LIGHT as i32);
            let old = SelectObject(dc, f as _);
            SetBkMode(dc, TRANSPARENT as i32);
            SetTextColor(dc, 0x00FFFFFF);
            let mut r = RECT {
                left: 24 + mark_px() + 14,
                top: 0,
                right: rc.right - 24,
                bottom: header_h(),
            };
            DrawTextW(
                dc,
                title.as_ptr(),
                -1,
                &mut r,
                DT_SINGLELINE | DT_VCENTER | DT_LEFT,
            );
            SelectObject(dc, old);
            DeleteObject(f as _);
        }
        Look::Aero if has_glass() => {
            // Glass: paint the band black (transparent to DWM), then the title with the
            // glow Explorer and Control Panel use, through a buffered paint.
            let mut mem: HDC = std::ptr::null_mut();
            let params = BP_PAINTPARAMS {
                cbSize: std::mem::size_of::<BP_PAINTPARAMS>() as u32,
                dwFlags: 0,
                prcExclude: std::ptr::null(),
                pBlendFunction: std::ptr::null(),
            };
            let buf = BeginBufferedPaint(dc, &band, BPBF_TOPDOWNDIB, &params, &mut mem);
            if buf == 0 {
                return;
            }
            FillRect(mem, &band, GetStockObject(BLACK_BRUSH) as HBRUSH);
            draw_mark(mem, 20);
            let class = wide("CompositedWindow::Window");
            let theme = OpenThemeData(h, class.as_ptr());
            let f = font("Segoe UI", 26, FW_NORMAL as i32);
            let old = SelectObject(mem, f as _);
            let opts = DTTOPTS {
                dwSize: std::mem::size_of::<DTTOPTS>() as u32,
                dwFlags: DTT_COMPOSITED | DTT_GLOWSIZE | DTT_TEXTCOLOR,
                crText: 0,
                iGlowSize: 12,
                ..std::mem::zeroed()
            };
            let mut r = RECT {
                left: 20 + mark_px() + 12,
                top: 0,
                right: rc.right - 20,
                bottom: header_h(),
            };
            DrawThemeTextEx(
                theme,
                mem,
                0,
                0,
                title.as_ptr(),
                -1,
                DT_SINGLELINE | DT_VCENTER | DT_LEFT,
                &mut r,
                &opts,
            );
            SelectObject(mem, old);
            DeleteObject(f as _);
            if theme != 0 {
                CloseThemeData(theme);
            }
            EndBufferedPaint(buf, 1);
        }
        Look::Aero => {
            // No composition (basic theme, remote session): a plain header.
            FillRect(dc, &band, (COLOR_BTNFACE + 1) as usize as HBRUSH);
            draw_mark(dc, 20);
            let f = font("Segoe UI", 26, FW_NORMAL as i32);
            let old = SelectObject(dc, f as _);
            SetBkMode(dc, TRANSPARENT as i32);
            SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
            let mut r = RECT {
                left: 20 + mark_px() + 12,
                top: 0,
                right: rc.right - 20,
                bottom: header_h(),
            };
            DrawTextW(
                dc,
                title.as_ptr(),
                -1,
                &mut r,
                DT_SINGLELINE | DT_VCENTER | DT_LEFT,
            );
            SelectObject(dc, old);
            DeleteObject(f as _);
        }
    }
}

/// Metro's flat accent buttons (owner-drawn).
pub unsafe fn draw_button(d: &DRAWITEMSTRUCT) {
    let disabled = d.itemState & ODS_DISABLED != 0;
    let pressed = d.itemState & ODS_SELECTED != 0;
    let colour = if disabled {
        METRO_DISABLED
    } else if pressed {
        METRO_PRESSED
    } else {
        METRO_ACCENT
    };
    let b = CreateSolidBrush(colour);
    FillRect(d.hDC, &d.rcItem, b);
    DeleteObject(b as _);
    let n = GetWindowTextLengthW(d.hwndItem);
    let mut text = vec![0u16; n as usize + 1];
    GetWindowTextW(d.hwndItem, text.as_mut_ptr(), text.len() as i32);
    SetBkMode(d.hDC, TRANSPARENT as i32);
    SetTextColor(d.hDC, 0x00FFFFFF);
    let mut r = d.rcItem;
    DrawTextW(
        d.hDC,
        text.as_ptr(),
        n,
        &mut r,
        DT_SINGLELINE | DT_VCENTER | DT_CENTER,
    );
    if d.itemState & ODS_FOCUS != 0 {
        let mut f = d.rcItem;
        InflateRect(&mut f, -3, -3);
        DrawFocusRect(d.hDC, &f);
    }
}

pub unsafe fn control(
    parent: HWND,
    class: &str,
    text: &str,
    style: u32,
    ex: u32,
    id: i32,
    font: HFONT,
) -> HWND {
    let c = wide(class);
    let t = wide(text);
    let (mut style, mut ex) = (style, ex);
    if look() == Look::Metro {
        let kind = style & 0xF;
        if class == "BUTTON" && (kind == BS_PUSHBUTTON as u32 || kind == BS_DEFPUSHBUTTON as u32) {
            style = (style & !0xF) | BS_OWNERDRAW as u32;
        }
        if ex & WS_EX_CLIENTEDGE != 0 {
            ex &= !WS_EX_CLIENTEDGE;
            style |= WS_BORDER;
        }
    }
    let h = CreateWindowExW(
        ex,
        c.as_ptr(),
        t.as_ptr(),
        WS_CHILD | WS_VISIBLE | style,
        0,
        0,
        10,
        10,
        parent,
        id as isize as HMENU,
        GetModuleHandleW(std::ptr::null()),
        std::ptr::null(),
    );
    SendMessageW(h, WM_SETFONT, font as WPARAM, 1);
    h
}

/// The brush a window of this look has behind its controls.
pub fn body_brush() -> HBRUSH {
    match look() {
        Look::Metro => unsafe { GetStockObject(WHITE_BRUSH) as HBRUSH },
        Look::Aero => (COLOR_BTNFACE + 1) as usize as HBRUSH,
    }
}

/// `WM_NCHITTEST`: the header moves the window like a title bar.
///
/// # Safety
/// `h` is a window of the calling thread and `wp`, `lp` come from its message.
pub unsafe fn hit_test(h: HWND, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let r = DefWindowProcW(h, WM_NCHITTEST, wp, lp);
    if r == HTCLIENT as isize {
        let mut pt = POINT {
            x: (lp & 0xFFFF) as i16 as i32,
            y: ((lp >> 16) & 0xFFFF) as i16 as i32,
        };
        ScreenToClient(h, &mut pt);
        if pt.y < header_h() {
            return HTCAPTION as isize;
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_7_is_aero_and_later_is_metro() {
        assert_eq!(look_for_build(7601), Look::Aero);
        assert_eq!(look_for_build(9200), Look::Metro);
        assert_eq!(look_for_build(9600), Look::Metro);
        assert_eq!(look_for_build(0), Look::Metro);
    }
}
