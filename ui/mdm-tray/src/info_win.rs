// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The information window on Windows (owner, 5 Dec 2026): tabs **Status**, **Settings**,
//! **Settings sync** and **About** (`mdm_ui_core::info`), opened from the tray's
//! **Device status…** and **About MyDM…**. Plain Win32 controls (a tab control over a two-column
//! list with groups, buttons below) under the App Store's header (`classic`), so it runs on
//! Windows 7 to 11 alike. One window per tray;
//! opening it again brings it to the front on the asked tab. The content is read on a worker
//! thread and refreshed every 15 seconds, and soon after **Sync now**. Rows with a switch (the
//! parts of settings sync the person can turn on or off) show a check box; ticking one runs
//! `mydm-sync choose` (`info::choose`), for all devices or, with **Only on this PC**, this one.

use crate::classic::{
    body_brush, control, draw_button, glass, header_h, hit_test, look, paint_header, set_glass,
    Look, WM_DWMCOMPOSITIONCHANGED,
};
use crate::info;
use mdm_ui_core::i18n::tr;
use mdm_ui_core::info::{Info, Tab, ICONS};
use std::cell::RefCell;
use std::sync::Mutex;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::*;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, SetFocus, VK_CONTROL, VK_SHIFT, VK_TAB,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const ID_TABS: i32 = 201;
const ID_HEAD: i32 = 202;
const ID_LIST: i32 = 203;
const ID_CLOSE: i32 = 204;
const ID_HERE: i32 = 205;
/// How the check for changes stands, beside the buttons.
const ID_SAID: i32 = 206;
/// Buttons of the current tab: `ID_BUTTON + i`.
const ID_BUTTON: i32 = 210;
const MAX_BUTTONS: usize = 3;
const WM_INFO: u32 = WM_APP + 11;
const WM_SHOWTAB: u32 = WM_APP + 12;
const TIMER_REFRESH: usize = 1;
const TIMER_SOON: usize = 2;

/// The open window (0: none, -1: opening) and the tab asked for last.
static WINDOW: Mutex<isize> = Mutex::new(0);
static ASKED: Mutex<String> = Mutex::new(String::new());

struct State {
    info: Info,
    tab: usize,
    font: HFONT,
    head_font: HFONT,
    /// One picture per `mdm_ui_core::info::ICONS`, in that order.
    icons: HIMAGELIST,
    /// The tab page's own colour, behind the headline and the list.
    page: COLORREF,
    page_brush: HBRUSH,
    groups: bool,
    /// The switch of each list row, if it has one: (part, on).
    switches: Vec<Option<(String, bool)>>,
    /// The list is being filled: its check box changes are ours, not the person's.
    filling: bool,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn tone_colour(tone: Option<&str>) -> Option<COLORREF> {
    // COLORREF is 0x00BBGGRR.
    match tone? {
        "good" => Some(0x0020_7A20),
        "attention" => Some(0x0000_5AB0),
        "busy" => Some(0x00B4_5A00),
        "off" => Some(0x0064_6464),
        _ => None,
    }
}

fn tone_code(tone: Option<&str>) -> isize {
    match tone {
        Some("good") => 1,
        Some("attention") => 2,
        Some("busy") => 3,
        Some("off") => 4,
        _ => 0,
    }
}

fn code_tone(c: isize) -> Option<&'static str> {
    ["", "good", "attention", "busy", "off"]
        .get(c as usize)
        .copied()
        .filter(|t| !t.is_empty())
}

/// Windows 10 1809 and later: start the WinUI 3 window of the store app (`--info <tab>`; a second
/// start brings the open one forward). False where it can't run, so the caller opens this native
/// one. `MDM_INFO_WIN32` keeps the native window (lab comparisons).
fn winui(tab: &str) -> bool {
    if std::env::var_os("MDM_INFO_WIN32").is_some() {
        return false;
    }
    crate::store::winui_app().is_some_and(|app| {
        std::process::Command::new(app)
            .args(["--info", tab])
            .spawn()
            .is_ok()
    })
}

/// Open the window on `tab` (`status`, `settings`, `sync`, `about`), or bring the open one to the
/// front on that tab: the WinUI 3 window where it runs, else this native one. Returns at once; the
/// window runs on its own thread. With `MDM_STORE_WEB` set (as for the store) it opens the page
/// the Linux tray shows instead.
pub fn show(tab: &str) {
    if std::env::var_os("MDM_STORE_WEB").is_some() && crate::store::open_info(None, tab).is_ok() {
        return;
    }
    if winui(tab) {
        return;
    }
    *ASKED.lock().unwrap_or_else(|e| e.into_inner()) = tab.to_string();
    {
        let mut w = WINDOW.lock().unwrap_or_else(|e| e.into_inner());
        if *w > 0 {
            let h = *w as HWND;
            unsafe {
                PostMessageW(h, WM_SHOWTAB, 0, 0);
            }
            return;
        }
        if *w == -1 {
            return;
        }
        *w = -1;
    }
    let tab = tab.to_string();
    std::thread::spawn(move || {
        let _ = run(&tab);
    });
}

/// `mydm-tray --details` while a tray already runs (the Start menu's MyDM entry): the same window
/// as from the tray's menu, the native one until it is closed.
pub fn once(tab: &str) -> anyhow::Result<()> {
    if winui(tab) {
        return Ok(());
    }
    run(tab)
}

/// The native window alone, until closed (`mydm-tray --info <tab>`, and where WinUI 3 can't run).
pub fn run(tab: &str) -> anyhow::Result<()> {
    let r = unsafe { open(tab) };
    *WINDOW.lock().unwrap_or_else(|e| e.into_inner()) = 0;
    r
}

unsafe fn item(h: HWND, id: i32) -> HWND {
    GetDlgItem(h, id)
}

unsafe fn scale(px: i32) -> i32 {
    let dc = GetDC(std::ptr::null_mut());
    let dpi = GetDeviceCaps(dc, LOGPIXELSY as i32);
    ReleaseDC(std::ptr::null_mut(), dc);
    px * if dpi > 0 { dpi } else { 96 } / 96
}

unsafe fn fonts() -> (HFONT, HFONT) {
    let mut ncm: NONCLIENTMETRICSW = std::mem::zeroed();
    ncm.cbSize = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
    if SystemParametersInfoW(
        SPI_GETNONCLIENTMETRICS,
        ncm.cbSize,
        &mut ncm as *mut _ as _,
        0,
    ) == 0
    {
        let f = GetStockObject(DEFAULT_GUI_FONT) as HFONT;
        return (f, f);
    }
    let body = CreateFontIndirectW(&ncm.lfMessageFont);
    let mut lf = ncm.lfMessageFont;
    lf.lfHeight = lf.lfHeight * 5 / 4;
    lf.lfWeight = 600;
    (body, CreateFontIndirectW(&lf))
}

unsafe fn open(tab: &str) -> anyhow::Result<()> {
    let icc = INITCOMMONCONTROLSEX {
        dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_TAB_CLASSES | ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES,
    };
    InitCommonControlsEx(&icc);
    let data = info::collect();
    let (font, head_font) = fonts();
    let start = info::tab_index(&data, tab);
    STATE.with(|s| {
        *s.borrow_mut() = Some(State {
            info: data,
            tab: start,
            font,
            head_font,
            icons: icons(),
            page: GetSysColor(COLOR_WINDOW),
            page_brush: std::ptr::null_mut(),
            groups: false,
            switches: vec![],
            filling: false,
        })
    });
    let inst = GetModuleHandleW(std::ptr::null());
    let class = wide("MyDMInfoWindow");
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(wndproc),
        hInstance: inst,
        hIcon: crate::classic::app_icon(GetSystemMetrics(SM_CXICON)),
        hIconSm: crate::classic::app_icon(GetSystemMetrics(SM_CXSMICON)),
        hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
        hbrBackground: body_brush(),
        lpszClassName: class.as_ptr(),
        ..std::mem::zeroed()
    };
    RegisterClassExW(&wc);
    let title = wide("MyDM");
    // Never taller or wider than the room beside the taskbar (800 x 600 screens).
    let mut room: RECT = std::mem::zeroed();
    if SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut room as *mut _ as _, 0) == 0 {
        room.right = GetSystemMetrics(SM_CXSCREEN);
        room.bottom = GetSystemMetrics(SM_CYSCREEN);
    }
    let w = scale(620).min(room.right - room.left);
    let ht = (scale(560) + header_h()).min(room.bottom - room.top);
    let x = room.left + (room.right - room.left - w) / 2;
    let y = room.top + (room.bottom - room.top - ht) / 2;
    let h = CreateWindowExW(
        WS_EX_CONTROLPARENT,
        class.as_ptr(),
        title.as_ptr(),
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        x,
        y,
        w,
        ht,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        inst,
        std::ptr::null(),
    );
    if h.is_null() {
        anyhow::bail!("the MyDM window could not be created");
    }
    *WINDOW.lock().unwrap_or_else(|e| e.into_inner()) = h as isize;
    ShowWindow(h, SW_SHOWNORMAL);
    SetForegroundWindow(h);
    UpdateWindow(h);
    SetFocus(item(h, ID_TABS));
    SetTimer(h, TIMER_REFRESH, 15_000, None);
    let mut msg: MSG = std::mem::zeroed();
    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
        // Ctrl+Tab and Ctrl+Shift+Tab switch tabs, as in property sheets.
        if msg.message == WM_KEYDOWN
            && msg.wParam == VK_TAB as WPARAM
            && GetKeyState(VK_CONTROL as i32) < 0
        {
            let n = STATE.with(|s| s.borrow().as_ref().map_or(1, |s| s.info.tabs.len().max(1)));
            let cur = STATE.with(|s| s.borrow().as_ref().map_or(0, |s| s.tab));
            let next = if GetKeyState(VK_SHIFT as i32) < 0 {
                (cur + n - 1) % n
            } else {
                (cur + 1) % n
            };
            select(h, next);
            continue;
        }
        if IsDialogMessageW(h, &msg) != 0 {
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    STATE.with(|s| {
        if let Some(s) = s.borrow_mut().take() {
            DeleteObject(s.font as _);
            if s.head_font != s.font {
                DeleteObject(s.head_font as _);
            }
            ImageList_Destroy(s.icons);
            DeleteObject(s.page_brush as _);
        }
    });
    Ok(())
}

/// The icons in the system's link colour, which also fits the high contrast themes.
unsafe fn icons() -> HIMAGELIST {
    let size = scale(16);
    let il = ImageList_Create(size, size, ILC_COLOR32, ICONS.len() as i32, 4);
    let c = GetSysColor(COLOR_HOTLIGHT);
    let rgb = (c as u8, (c >> 8) as u8, (c >> 16) as u8);
    for name in ICONS {
        let px = mdm_ui_core::info_icons::render(name, size as u32, rgb);
        let (bmp, bits) = dib(size, size);
        if bmp.is_null() {
            continue;
        }
        std::ptr::copy_nonoverlapping(px.as_ptr(), bits, px.len());
        ImageList_Add(il, bmp, std::ptr::null_mut());
        DeleteObject(bmp as _);
    }
    il
}

/// A 32-bit bitmap, rows top to bottom, and its pixels (both null when Windows has no memory).
unsafe fn dib(w: i32, h: i32) -> (HBITMAP, *mut u8) {
    let mut bi: BITMAPINFO = std::mem::zeroed();
    bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
    let null = std::ptr::null_mut();
    let bmp = CreateDIBSection(null, &bi, DIB_RGB_COLORS, &mut bits, null, 0);
    if bits.is_null() {
        return (null, std::ptr::null_mut());
    }
    (bmp, bits as *mut u8)
}

/// An icon's place in the image list (-2, no picture, for a name this window doesn't know).
fn icon_index(name: Option<&str>) -> i32 {
    ICONS
        .iter()
        .position(|i| Some(*i) == name)
        .map_or(-2, |i| i as i32)
}

/// Ask the tab control what its page looks like and paint the headline and the list the same, so
/// neither stands out as a white box. Themes differ: white on Windows 7, light grey on 11.
unsafe fn page_colour(h: HWND) {
    let t = item(h, ID_TABS);
    let mut rc: RECT = std::mem::zeroed();
    GetClientRect(t, &mut rc);
    if rc.right < 8 || rc.bottom < 8 {
        return;
    }
    let (bmp, bits) = dib(rc.right, rc.bottom);
    if bmp.is_null() {
        return;
    }
    let dc = CreateCompatibleDC(std::ptr::null_mut());
    let old = SelectObject(dc, bmp as _);
    // The control paints only its own parts: start from the window's colour.
    let body = match look() {
        Look::Metro => GetStockObject(WHITE_BRUSH) as HBRUSH,
        Look::Aero => GetSysColorBrush(COLOR_BTNFACE),
    };
    FillRect(dc, &rc, body);
    SendMessageW(t, WM_PRINTCLIENT, dc as WPARAM, PRF_CLIENT as LPARAM);
    GdiFlush();
    // A point inside the page, clear of the tabs and the border.
    let at = ((rc.bottom - 6) * rc.right + rc.right / 2) as usize * 4;
    let (b, g, r) = (*bits.add(at), *bits.add(at + 1), *bits.add(at + 2));
    SelectObject(dc, old);
    DeleteDC(dc);
    DeleteObject(bmp as _);
    let colour = r as COLORREF | (g as COLORREF) << 8 | (b as COLORREF) << 16;
    let changed = STATE.with(|s| {
        let mut s = s.borrow_mut();
        let Some(s) = s.as_mut() else { return false };
        if s.page == colour && !s.page_brush.is_null() {
            return false;
        }
        DeleteObject(s.page_brush as _);
        s.page = colour;
        s.page_brush = CreateSolidBrush(colour);
        true
    });
    if changed {
        let list = item(h, ID_LIST);
        SendMessageW(list, LVM_SETBKCOLOR, 0, colour as LPARAM);
        SendMessageW(list, LVM_SETTEXTBKCOLOR, 0, colour as LPARAM);
        InvalidateRect(list, std::ptr::null(), 1);
        InvalidateRect(item(h, ID_HEAD), std::ptr::null(), 1);
    }
}

/// Put the tabs of the current content into the tab control.
unsafe fn tabs(h: HWND) {
    let t = item(h, ID_TABS);
    SendMessageW(t, TCM_DELETEALLITEMS, 0, 0);
    STATE.with(|s| {
        let s = s.borrow();
        let Some(s) = s.as_ref() else { return };
        for (i, tab) in s.info.tabs.iter().enumerate() {
            let w = wide(&tab.title);
            let mut it: TCITEMW = std::mem::zeroed();
            it.mask = TCIF_TEXT | TCIF_IMAGE;
            it.iImage = icon_index(tab.icon.as_deref()).max(-1);
            it.pszText = w.as_ptr() as *mut u16;
            SendMessageW(t, TCM_INSERTITEMW, i, &it as *const _ as LPARAM);
        }
        SendMessageW(t, TCM_SETCURSEL, s.tab, 0);
    });
}

unsafe fn select(h: HWND, i: usize) {
    STATE.with(|s| {
        if let Some(s) = s.borrow_mut().as_mut() {
            s.tab = i.min(s.info.tabs.len().saturating_sub(1));
        }
    });
    let cur = STATE.with(|s| s.borrow().as_ref().map_or(0, |s| s.tab));
    SendMessageW(item(h, ID_TABS), TCM_SETCURSEL, cur, 0);
    fill(h);
}

fn current() -> Option<Tab> {
    STATE.with(|s| {
        s.borrow()
            .as_ref()
            .and_then(|s| s.info.tabs.get(s.tab).cloned())
    })
}

/// Show the current tab: headline, rows (in groups where the list has them), buttons.
unsafe fn fill(h: HWND) {
    let Some(tab) = current() else { return };
    let head = wide(tab.headline.as_deref().unwrap_or(""));
    SetWindowTextW(item(h, ID_HEAD), head.as_ptr());
    let list = item(h, ID_LIST);
    // Values are broken into lines for the list's width, so it needs its place first.
    layout(h);
    SendMessageW(list, WM_SETREDRAW, 0, 0);
    SendMessageW(list, LVM_DELETEALLITEMS, 0, 0);
    SendMessageW(list, LVM_REMOVEALLGROUPS, 0, 0);
    // Check boxes only where there are switches: they take room in front of every row.
    let boxes = tab
        .sections
        .iter()
        .flat_map(|s| &s.rows)
        .any(|r| r.switch.is_some());
    SendMessageW(
        list,
        LVM_SETEXTENDEDLISTVIEWSTYLE,
        LVS_EX_CHECKBOXES as WPARAM,
        if boxes {
            LVS_EX_CHECKBOXES as LPARAM
        } else {
            0
        },
    );
    let titled = tab.sections.iter().any(|s| !s.title.is_empty());
    let groups = titled && SendMessageW(list, LVM_ENABLEGROUPVIEW, 1, 0) >= 0;
    if !titled {
        SendMessageW(list, LVM_ENABLEGROUPVIEW, 0, 0);
    }
    STATE.with(|s| {
        if let Some(s) = s.borrow_mut().as_mut() {
            s.groups = groups;
            s.filling = true;
            s.switches.clear();
        }
    });
    let mut switches: Vec<Option<(String, bool)>> = vec![];
    let mut row = 0i32;
    // The room a value has beside the widest name (icon, check box and margins included).
    let total = list_width(list) - GetSystemMetrics(SM_CXVSCROLL);
    let widest = tab
        .sections
        .iter()
        .flat_map(|s| &s.rows)
        .map(|r| text_px(list, &r.label))
        .max()
        .unwrap_or(0);
    let names = label_width(total, widest + scale(if boxes { 56 } else { 36 }), total);
    let room = (total - names - scale(16)).max(scale(80));
    for (g, sec) in tab.sections.iter().enumerate() {
        let title = wide(&sec.title);
        if groups {
            let mut grp: LVGROUP = std::mem::zeroed();
            grp.cbSize = std::mem::size_of::<LVGROUP>() as u32;
            grp.mask = LVGF_HEADER | LVGF_GROUPID;
            grp.pszHeader = title.as_ptr() as *mut u16;
            grp.iGroupId = g as i32;
            SendMessageW(
                list,
                LVM_INSERTGROUP,
                usize::MAX,
                &grp as *const _ as LPARAM,
            );
        } else if !sec.title.is_empty() {
            // No group view (comctl32 before version 6): the title as a row of its own.
            add(list, row, &sec.title.to_uppercase(), "", None, None, None);
            switches.push(None);
            row += 1;
        }
        for r in &sec.rows {
            let lines = wrap(&r.value, |t| text_px(list, t) <= room);
            add(
                list,
                row,
                &r.label,
                lines.first().map_or("", String::as_str),
                r.icon.as_deref(),
                r.tone.as_deref(),
                groups.then_some(g as i32),
            );
            // A check box only on rows with a switch (state image 2 ticked, 1 not, 0 none).
            let image = r.switch.as_ref().map_or(0, |w| if w.on { 2 } else { 1 });
            let mut st: LVITEMW = std::mem::zeroed();
            st.stateMask = LVIS_STATEIMAGEMASK;
            st.state = (image as u32) << 12;
            SendMessageW(
                list,
                LVM_SETITEMSTATE,
                row as WPARAM,
                &st as *const _ as LPARAM,
            );
            switches.push(r.switch.as_ref().map(|w| (w.part.clone(), w.on)));
            row += 1;
            // The rest of a long value goes on in the rows below: a list row holds one line.
            for more in lines.iter().skip(1) {
                let group = groups.then_some(g as i32);
                add(list, row, "", more, None, r.tone.as_deref(), group);
                switches.push(None);
                row += 1;
            }
        }
    }
    STATE.with(|s| {
        if let Some(s) = s.borrow_mut().as_mut() {
            s.switches = switches;
            s.filling = false;
        }
    });
    let here = item(h, ID_HERE);
    match &tab.choice_scope {
        Some(label) => {
            let w = wide(label);
            SetWindowTextW(here, w.as_ptr());
            ShowWindow(here, SW_SHOW);
        }
        None => {
            ShowWindow(here, SW_HIDE);
        }
    }
    SendMessageW(list, WM_SETREDRAW, 1, 0);
    InvalidateRect(list, std::ptr::null(), 1);
    for i in 0..MAX_BUTTONS {
        let b = item(h, ID_BUTTON + i as i32);
        match tab.buttons.get(i) {
            Some(btn) => {
                let w = wide(&btn.label);
                SetWindowTextW(b, w.as_ptr());
                ShowWindow(b, SW_SHOW);
            }
            None => {
                ShowWindow(b, SW_HIDE);
            }
        }
    }
    InvalidateRect(item(h, ID_HEAD), std::ptr::null(), 1);
    checked(h, false);
}

/// How the check for changes stands: on the button **Sync now** and beside the buttons. Drawn
/// again with the tab, read out only when it changed (`news`).
unsafe fn checked(h: HWND, news: bool) {
    let l = CHECK.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let buttons = current().map(|t| t.buttons).unwrap_or_default();
    let at = buttons.iter().position(|b| b.action == "sync_now");
    for (i, b) in buttons.iter().enumerate().take(MAX_BUTTONS) {
        let l = l.as_ref().filter(|_| Some(i) == at);
        crate::check_win::button(item(h, ID_BUTTON + i as i32), &b.label, l);
    }
    let text = l.filter(|_| at.is_some()).map_or(String::new(), |l| l.text);
    let said = item(h, ID_SAID);
    SetWindowTextW(said, wide(&text).as_ptr());
    ShowWindow(said, if text.is_empty() { SW_HIDE } else { SW_SHOW });
    layout(h);
    if news && !text.is_empty() {
        crate::check_win::announce(said);
    }
}

/// What the window says about the check now.
static CHECK: Mutex<Option<mdm_ui_core::refresh::Look>> = Mutex::new(None);

unsafe fn set_check(h: HWND, l: Option<mdm_ui_core::refresh::Look>) {
    let old = std::mem::replace(
        &mut *CHECK.lock().unwrap_or_else(|e| e.into_inner()),
        l.clone(),
    );
    if old != l {
        checked(h, true);
    }
}

unsafe fn add(
    list: HWND,
    row: i32,
    label: &str,
    value: &str,
    icon: Option<&str>,
    tone: Option<&str>,
    group: Option<i32>,
) {
    let l = wide(label);
    let mut it: LVITEMW = std::mem::zeroed();
    it.mask = LVIF_TEXT | LVIF_PARAM | LVIF_IMAGE;
    it.iImage = icon_index(icon);
    it.iItem = row;
    it.pszText = l.as_ptr() as *mut u16;
    it.lParam = tone_code(tone);
    if let Some(g) = group {
        it.mask |= LVIF_GROUPID;
        it.iGroupId = g as _;
    }
    let i = SendMessageW(list, LVM_INSERTITEMW, 0, &it as *const _ as LPARAM);
    let v = wide(value);
    let mut sub: LVITEMW = std::mem::zeroed();
    sub.iSubItem = 1;
    sub.pszText = v.as_ptr() as *mut u16;
    SendMessageW(
        list,
        LVM_SETITEMTEXTW,
        i as WPARAM,
        &sub as *const _ as LPARAM,
    );
}

/// The list's width with its scroll bar, if it shows one.
unsafe fn list_width(list: HWND) -> i32 {
    let mut r: RECT = std::mem::zeroed();
    GetWindowRect(list, &mut r);
    r.right - r.left
}

unsafe fn layout(h: HWND) {
    let mut rc: RECT = std::mem::zeroed();
    GetClientRect(h, &mut rc);
    let pad = scale(10);
    let btn_h = scale(26);
    let btn_w = scale(110);
    let bottom = rc.bottom - pad - btn_h;
    let head = header_h() + pad;
    MoveWindow(
        item(h, ID_TABS),
        pad,
        head,
        rc.right - 2 * pad,
        bottom - pad - head,
        1,
    );
    // The tab control's page, where the headline and the list go.
    let mut page = RECT {
        left: pad,
        top: head,
        right: rc.right - pad,
        bottom: bottom - pad,
    };
    SendMessageW(
        item(h, ID_TABS),
        TCM_ADJUSTRECT,
        0,
        &mut page as *mut _ as LPARAM,
    );
    let inner = scale(8);
    let has_head = current().is_some_and(|t| t.headline.is_some());
    let head_h = if has_head { scale(44) } else { 0 };
    MoveWindow(
        item(h, ID_HEAD),
        page.left + inner,
        page.top + inner,
        page.right - page.left - 2 * inner,
        head_h,
        1,
    );
    ShowWindow(item(h, ID_HEAD), if has_head { SW_SHOW } else { SW_HIDE });
    let top = page.top + inner + head_h + if has_head { inner } else { 0 };
    MoveWindow(
        item(h, ID_LIST),
        page.left + inner,
        top,
        page.right - page.left - 2 * inner,
        page.bottom - top - inner,
        1,
    );
    let mut x = pad;
    let n = current().map_or(0, |t| t.buttons.len().min(MAX_BUTTONS));
    for i in 0..n {
        let b = item(h, ID_BUTTON + i as i32);
        let w = text_width(b).max(btn_w);
        MoveWindow(b, x, bottom, w, btn_h, 1);
        x += w + pad;
    }
    if current().is_some_and(|t| t.choice_scope.is_some()) {
        let c = item(h, ID_HERE);
        let w = text_width(c);
        MoveWindow(c, x, bottom, w, btn_h, 1);
        x += w + pad;
    }
    // Up to two lines, between the buttons and Close.
    MoveWindow(
        item(h, ID_SAID),
        x,
        bottom,
        (rc.right - pad - btn_w - pad - x).max(0),
        btn_h,
        1,
    );
    MoveWindow(
        item(h, ID_CLOSE),
        rc.right - pad - btn_w,
        bottom,
        btn_w,
        btn_h,
        1,
    );
    page_colour(h);
    columns(item(h, ID_LIST));
}

/// Give the names as much room as they need: a policy can name a dozen apps, and a cut-off name
/// says nothing.
unsafe fn columns(list: HWND) {
    let mut lr: RECT = std::mem::zeroed();
    GetClientRect(list, &mut lr);
    SendMessageW(list, WM_SETREDRAW, 0, 0);
    // The list measures its own texts, check boxes and margins included.
    let natural = [0usize, 1].map(|c| {
        SendMessageW(list, LVM_SETCOLUMNWIDTH, c, LVSCW_AUTOSIZE as LPARAM);
        SendMessageW(list, LVM_GETCOLUMNWIDTH, c, 0) as i32
    });
    let label = label_width(lr.right, natural[0], natural[1]);
    SendMessageW(list, LVM_SETCOLUMNWIDTH, 0, label as LPARAM);
    SendMessageW(list, LVM_SETCOLUMNWIDTH, 1, (lr.right - label) as LPARAM);
    SendMessageW(list, WM_SETREDRAW, 1, 0);
    InvalidateRect(list, std::ptr::null(), 1);
}

/// The first column's width: at least two fifths of the list, wider for long names, and beyond
/// three fifths only where the values leave the room.
fn label_width(total: i32, label: i32, value: i32) -> i32 {
    let least = total * 2 / 5;
    let most = (total - value).max(total * 3 / 5).max(least);
    label.clamp(least, most)
}

/// A text's width in the list's font.
unsafe fn text_px(list: HWND, text: &str) -> i32 {
    let w = wide(text);
    SendMessageW(list, LVM_GETSTRINGWIDTHW, 0, w.as_ptr() as LPARAM) as i32
}

/// A text as lines that fit, broken between words (a word too long for a line keeps its own).
fn wrap(text: &str, fits: impl Fn(&str) -> bool) -> Vec<String> {
    let mut lines: Vec<String> = vec![];
    for word in text.split_whitespace() {
        match lines.last_mut() {
            Some(l) if fits(&format!("{l} {word}")) => {
                l.push(' ');
                l.push_str(word);
            }
            _ => lines.push(word.to_string()),
        }
    }
    lines
}

/// A button wide enough for its text.
unsafe fn text_width(b: HWND) -> i32 {
    let mut buf = [0u16; 256];
    let n = GetWindowTextW(b, buf.as_mut_ptr(), buf.len() as i32);
    let dc = GetDC(b);
    let old = SelectObject(dc, SendMessageW(b, WM_GETFONT, 0, 0) as HGDIOBJ);
    let mut sz: SIZE = std::mem::zeroed();
    GetTextExtentPoint32W(dc, buf.as_ptr(), n, &mut sz);
    SelectObject(dc, old);
    ReleaseDC(b, dc);
    sz.cx + scale(32)
}

/// Read the content again on a worker thread; it arrives as `WM_INFO`.
fn refresh(h: HWND) {
    let h = h as isize;
    std::thread::spawn(move || {
        let data = Box::new(info::collect());
        unsafe {
            if PostMessageW(h as HWND, WM_INFO, 0, Box::into_raw(data) as LPARAM) == 0 {
                // The window is gone: nothing will take the box.
            }
        }
    });
}

unsafe fn button(h: HWND, i: usize) {
    let Some(b) = current().and_then(|t| t.buttons.get(i).cloned()) else {
        return;
    };
    match b.action.as_str() {
        "sync_now" => {
            let l = crate::check_win::start(h);
            set_check(h, Some(l));
        }
        // As the tray menu's entry: the WinUI 3 store where it runs, else the native window.
        "open_store" => {
            if let Err(e) = crate::store::open_from_window() {
                eprintln!("mdm-tray: {e:#}");
            }
        }
        "apply_now" => {
            std::thread::spawn(|| {
                let _ = mdm_user_sync::providers::shell_layout::apply_now();
            });
            SetTimer(h, TIMER_SOON, 8_000, None);
        }
        "open" => {
            if let Some(link) = b.link.filter(|l| mdm_ui_core::menu::safe_link(l)) {
                let op = wide("open");
                let l = wide(&link);
                ShellExecuteW(
                    h,
                    op.as_ptr(),
                    l.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    SW_SHOWNORMAL,
                );
            }
        }
        _ => {}
    }
}

/// The person ticked or cleared a row's check box: choose that part on or off.
unsafe fn switched(h: HWND, row: i32, on: bool) {
    let part = STATE.with(|s| {
        let s = s.borrow();
        let s = s.as_ref()?;
        if s.filling {
            return None;
        }
        match s.switches.get(row as usize)? {
            Some((part, was)) if *was != on => Some(part.clone()),
            _ => None,
        }
    });
    let Some(part) = part else { return };
    STATE.with(|s| {
        if let Some(Some((_, was))) = s
            .borrow_mut()
            .as_mut()
            .and_then(|s| s.switches.get_mut(row as usize))
        {
            *was = on;
        }
    });
    let here = SendMessageW(item(h, ID_HERE), BM_GETCHECK, 0, 0) == BST_CHECKED as isize;
    let action = mdm_ui_core::info::choose_action(&part, on, here);
    std::thread::spawn(move || {
        info::choose(&action);
    });
    SetTimer(h, TIMER_SOON, 4_000, None);
}

unsafe extern "system" fn wndproc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_CREATE => {
            let (font, head_font) = STATE
                .with(|s| s.borrow().as_ref().map(|s| (s.font, s.head_font)))
                .unwrap_or_else(|| {
                    let f = GetStockObject(DEFAULT_GUI_FONT) as HFONT;
                    (f, f)
                });
            control(
                h,
                "SysTabControl32",
                "",
                WS_TABSTOP | WS_CLIPSIBLINGS,
                0,
                ID_TABS,
                font,
            );
            control(h, "STATIC", "", 0, 0, ID_HEAD, head_font);
            let list = control(
                h,
                "SysListView32",
                "",
                WS_TABSTOP
                    | LVS_REPORT
                    | LVS_NOCOLUMNHEADER
                    | LVS_SINGLESEL
                    | LVS_SHOWSELALWAYS
                    | LVS_SHAREIMAGELISTS,
                0,
                ID_LIST,
                font,
            );
            SendMessageW(
                list,
                LVM_SETEXTENDEDLISTVIEWSTYLE,
                0,
                (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_INFOTIP | LVS_EX_LABELTIP)
                    as LPARAM,
            );
            let il = STATE.with(|s| s.borrow().as_ref().map_or(0, |s| s.icons as LPARAM));
            SendMessageW(list, LVM_SETIMAGELIST, LVSIL_SMALL as WPARAM, il);
            SendMessageW(item(h, ID_TABS), TCM_SETIMAGELIST, 0, il);
            let explorer = wide("Explorer");
            SetWindowTheme(list, explorer.as_ptr(), std::ptr::null());
            for (i, w) in [(0usize, 200), (1, 280)] {
                let mut c: LVCOLUMNW = std::mem::zeroed();
                c.mask = LVCF_WIDTH;
                c.cx = w;
                SendMessageW(list, LVM_INSERTCOLUMNW, i, &c as *const _ as LPARAM);
            }
            for i in 0..MAX_BUTTONS {
                control(
                    h,
                    "BUTTON",
                    "",
                    WS_TABSTOP | BS_PUSHBUTTON as u32,
                    0,
                    ID_BUTTON + i as i32,
                    font,
                );
            }
            control(
                h,
                "BUTTON",
                "",
                WS_TABSTOP | BS_AUTOCHECKBOX as u32,
                0,
                ID_HERE,
                font,
            );
            control(h, "STATIC", "", 0, 0, ID_SAID, font);
            control(
                h,
                "BUTTON",
                &tr("Close"),
                WS_TABSTOP | BS_PUSHBUTTON as u32,
                0,
                ID_CLOSE,
                font,
            );
            // New controls go below older ones: with the tab control on top, its page would be
            // painted over the headline and the list.
            SetWindowPos(
                item(h, ID_TABS),
                HWND_BOTTOM,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
            set_glass(glass(h));
            tabs(h);
            fill(h);
            0
        }
        WM_DWMCOMPOSITIONCHANGED => {
            set_glass(glass(h));
            InvalidateRect(h, std::ptr::null(), 1);
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let dc = BeginPaint(h, &mut ps);
            paint_header(h, dc, "MyDM");
            EndPaint(h, &ps);
            0
        }
        WM_NCHITTEST => hit_test(h, wp, lp),
        WM_DRAWITEM => {
            let d = &*(lp as *const DRAWITEMSTRUCT);
            if d.CtlType == ODT_BUTTON {
                draw_button(d);
                return 1;
            }
            0
        }
        WM_SIZE => {
            if wp != SIZE_MINIMIZED as WPARAM {
                let was = list_width(item(h, ID_LIST));
                layout(h);
                // Another width breaks the values into other lines.
                if list_width(item(h, ID_LIST)) != was {
                    fill(h);
                }
            }
            0
        }
        WM_GETMINMAXINFO => {
            let mm = &mut *(lp as *mut MINMAXINFO);
            mm.ptMinTrackSize = POINT {
                x: scale(420),
                y: scale(380) + header_h(),
            };
            0
        }
        WM_CTLCOLORSTATIC if lp as HWND == item(h, ID_HEAD) => {
            let dc = wp as HDC;
            let tone = current().and_then(|t| t.tone);
            if let Some(c) = tone_colour(tone.as_deref()) {
                SetTextColor(dc, c);
            }
            SetBkMode(dc, TRANSPARENT as i32);
            let brush = STATE.with(|s| {
                s.borrow()
                    .as_ref()
                    .map_or(std::ptr::null_mut(), |s| s.page_brush)
            });
            if brush.is_null() {
                return GetSysColorBrush(COLOR_WINDOW) as LRESULT;
            }
            brush as LRESULT
        }
        // The check box below the tabs, on the white body.
        WM_CTLCOLORSTATIC if look() == Look::Metro => {
            SetBkColor(wp as HDC, 0x00FF_FFFF);
            GetStockObject(WHITE_BRUSH) as LRESULT
        }
        // Another theme or contrast setting: the page may have another colour.
        WM_THEMECHANGED | WM_SYSCOLORCHANGE => {
            let r = DefWindowProcW(h, msg, wp, lp);
            page_colour(h);
            r
        }
        WM_NOTIFY => {
            let hdr = &*(lp as *const NMHDR);
            if hdr.idFrom == ID_TABS as usize && hdr.code == TCN_SELCHANGE {
                let i = SendMessageW(hdr.hwndFrom, TCM_GETCURSEL, 0, 0);
                select(h, i.max(0) as usize);
                return 0;
            }
            if hdr.idFrom == ID_LIST as usize && hdr.code == LVN_ITEMCHANGED {
                let nm = &*(lp as *const NMLISTVIEW);
                if nm.uChanged & LVIF_STATE != 0
                    && (nm.uNewState ^ nm.uOldState) & LVIS_STATEIMAGEMASK != 0
                {
                    switched(h, nm.iItem, (nm.uNewState & LVIS_STATEIMAGEMASK) >> 12 == 2);
                }
                return 0;
            }
            if hdr.idFrom == ID_LIST as usize && hdr.code == NM_CUSTOMDRAW {
                let cd = &mut *(lp as *mut NMLVCUSTOMDRAW);
                let stage = cd.nmcd.dwDrawStage;
                if stage == CDDS_PREPAINT {
                    return CDRF_NOTIFYITEMDRAW as LRESULT;
                }
                if stage == CDDS_ITEMPREPAINT {
                    return CDRF_NOTIFYSUBITEMDRAW as LRESULT;
                }
                if stage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM) {
                    cd.clrText = if cd.iSubItem == 1 {
                        tone_colour(code_tone(cd.nmcd.lItemlParam))
                            .unwrap_or(GetSysColor(COLOR_WINDOWTEXT))
                    } else {
                        GetSysColor(COLOR_WINDOWTEXT)
                    };
                    return CDRF_NEWFONT as LRESULT;
                }
                return CDRF_DODEFAULT as LRESULT;
            }
            DefWindowProcW(h, msg, wp, lp)
        }
        WM_COMMAND => {
            let id = (wp & 0xFFFF) as i32;
            match id {
                x if x == ID_CLOSE || x == IDCANCEL => {
                    DestroyWindow(h);
                }
                x if (ID_BUTTON..ID_BUTTON + MAX_BUTTONS as i32).contains(&x) => {
                    button(h, (x - ID_BUTTON) as usize);
                }
                _ => {}
            }
            0
        }
        WM_TIMER => {
            if wp == crate::check_win::TIMER {
                if let Some(l) = crate::check_win::tick(h) {
                    let over = !l.busy();
                    set_check(h, Some(l));
                    if over {
                        refresh(h);
                    }
                }
                return 0;
            }
            if wp == crate::check_win::TIMER_HIDE {
                KillTimer(h, crate::check_win::TIMER_HIDE);
                set_check(h, None);
                return 0;
            }
            if wp == TIMER_SOON {
                KillTimer(h, TIMER_SOON);
            }
            refresh(h);
            0
        }
        WM_INFO => {
            let data = *Box::from_raw(lp as *mut Info);
            let before = current();
            let same_tabs = STATE.with(|s| {
                let mut s = s.borrow_mut();
                let Some(s) = s.as_mut() else { return true };
                let id = s
                    .info
                    .tabs
                    .get(s.tab)
                    .map(|t| t.id.clone())
                    .unwrap_or_default();
                let same = s
                    .info
                    .tabs
                    .iter()
                    .map(|t| &t.id)
                    .eq(data.tabs.iter().map(|t| &t.id));
                s.tab = info::tab_index(&data, &id);
                s.info = data;
                same
            });
            if !same_tabs {
                tabs(h);
            }
            // Filling the list again would scroll it back to the top.
            if !same_tabs || before != current() {
                fill(h);
            }
            0
        }
        WM_SHOWTAB => {
            let asked = ASKED.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let i = STATE.with(|s| {
                s.borrow()
                    .as_ref()
                    .map_or(0, |s| info::tab_index(&s.info, &asked))
            });
            select(h, i);
            if IsIconic(h) != 0 {
                ShowWindow(h, SW_RESTORE);
            }
            SetForegroundWindow(h);
            0
        }
        WM_DESTROY => {
            KillTimer(h, TIMER_REFRESH);
            *CHECK.lock().unwrap_or_else(|e| e.into_inner()) = None;
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(h, msg, wp, lp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_get_the_room_they_need() {
        // Short names keep the old split; long ones take what "OK" leaves.
        assert_eq!(label_width(500, 90, 40), 200);
        assert_eq!(label_width(500, 380, 40), 380);
        assert_eq!(label_width(500, 900, 40), 460);
        // Both long: three fifths for the name.
        assert_eq!(label_width(500, 900, 900), 300);
        assert_eq!(label_width(0, 90, 40), 0);
    }

    #[test]
    fn long_reasons_go_on_in_more_rows() {
        let w = |t: &str| wrap(t, |l| l.len() <= 12);
        assert_eq!(w("the disk is full today"), ["the disk is", "full today"]);
        assert_eq!(w("OK"), ["OK"]);
        assert_eq!(w("averyveryverylongword x"), ["averyveryverylongword", "x"]);
        assert!(w("").is_empty());
    }

    #[test]
    fn tones_round_trip() {
        for t in ["good", "attention", "busy", "off"] {
            assert_eq!(code_tone(tone_code(Some(t))), Some(t));
            assert!(tone_colour(Some(t)).is_some());
        }
        assert_eq!(code_tone(tone_code(None)), None);
    }
}
