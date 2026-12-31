// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The App Store as a native Win32 window, for Windows 7, 8 and 8.1 (and Windows 10 before 1809),
//! where the WinUI 3 store can't run and the browser may be Internet Explorer (contract §25,
//! owner 4 Dec 2026). The same `agent_local@1` calls as the other stores (`store_list`,
//! `store_history`, `store_icon`, `install_app`, `install_updates`, `store_catalog`, `store_request`), made on a worker thread; the
//! same words (`mdm_ui_core::store::strings`), so every language the store speaks works here.
//! `MDM_STORE_WEB` forces the web store instead.
//!
//! It looks like its Windows (owner, 4 Dec 2026), Aero on Windows 7 and Metro on Windows 8, 8.1 and
//! 10: `classic`, shared with the older MyDM window.
//!
//! The text and paging rules below are plain functions, tested on every platform; the window
//! itself is Windows only.

// Only the Windows window calls these; elsewhere they are compiled for their tests alone.
#![cfg_attr(not(windows), allow(dead_code))]

use mdm_core::local::{StoreApp, StoreState};
use mdm_core::store::{CatalogApp, RequestState, StoreFilter, StorePage};
use mdm_ui_core::i18n::tr;
use mdm_ui_core::view::AppView;

/// Apps per page.
pub const PAGE: u32 = 50;

/// What the status column says about an app.
pub fn app_status(a: &StoreApp) -> String {
    match a.state {
        _ if a.restart.is_some() => mdm_ui_core::text::restart_state(a),
        StoreState::Installed if a.kind.as_deref() == Some("windows_update") => tr("Installed"),
        StoreState::Installed if a.required => tr("Installed by your organization"),
        StoreState::Available if a.required => tr("Waiting to be installed"),
        StoreState::Installed => tr("Installed"),
        StoreState::UpdateAvailable => tr("Update available"),
        StoreState::Installing => mdm_ui_core::step::of(a, &crate::progress::size).full(),
        StoreState::Failed => mdm_ui_core::text::store_failed(a),
        _ => tr("Not installed"),
    }
}

/// The version column: the offered version, or installed and offered for an update.
pub fn app_version(a: &StoreApp) -> String {
    match (&a.installed_version, &a.version, a.state) {
        (Some(i), Some(v), StoreState::UpdateAvailable) if !i.is_empty() => {
            tr("Installed {installed}, offered {version}")
                .replace("{installed}", i)
                .replace("{version}", v)
        }
        (_, Some(v), _) => v.clone(),
        (Some(i), None, _) => i.clone(),
        _ => String::new(),
    }
}

/// The action button for an app, `None` while nothing can be done.
pub fn app_action(a: &StoreApp) -> Option<String> {
    match a.state {
        _ if a.restart.is_some() => Some(tr("Restart now")),
        _ if a.required => None,
        StoreState::Available => Some(tr("Install")),
        StoreState::UpdateAvailable => Some(tr("Update")),
        StoreState::Failed => Some(tr("Try again")),
        _ => None,
    }
}

/// The icon beside an action button's text (`mdm_core::store_icons` kind).
pub fn action_picture(label: &str) -> &'static str {
    if label == tr("Request") {
        "request"
    } else if label == tr("Install") {
        "install"
    } else {
        "update"
    }
}

/// What the status column says about an unapproved app.
pub fn catalog_status(c: &CatalogApp) -> String {
    match c.request.as_ref().map(|r| r.state) {
        Some(RequestState::Pending) => tr("Requested"),
        Some(RequestState::Approved) => tr("Approved, being prepared"),
        Some(RequestState::Denied) => tr("Denied"),
        _ => String::new(),
    }
}

/// Unapproved apps can be requested unless a request waits or was approved.
pub fn catalog_action(c: &CatalogApp) -> Option<String> {
    match c.request.as_ref().map(|r| r.state) {
        Some(RequestState::Pending) | Some(RequestState::Approved) => None,
        _ => Some(tr("Request")),
    }
}

/// What stands under an app's picture (Large icons) or beside it (List). These views draw no other
/// column, so how the app stands is part of its name there: a failed app must not look installed.
fn label_in(view: AppView, name: &str, status: &str) -> String {
    match view {
        AppView::Icons | AppView::List if !status.is_empty() => format!("{name} · {status}"),
        _ => name.to_string(),
    }
}

/// **Install all updates (n)** over the list (docs/design/store-update-all.md): only on All apps
/// and Updates (no category, not the unapproved apps or the history), and only while the agent
/// counts at least one update that waits for the person. An older agent sends no count: no button.
pub fn update_all_label(
    page: Option<&StorePage>,
    filter: StoreFilter,
    category: Option<&str>,
    elsewhere: bool,
) -> Option<String> {
    let here = !elsewhere
        && category.is_none()
        && matches!(filter, StoreFilter::All | StoreFilter::Updates);
    let n = page?.policy_updates.filter(|n| *n >= 1)?;
    here.then(|| tr("Install all updates ({n})").replace("{n}", &n.to_string()))
}

/// "1–50 of 120" under the list.
pub fn page_text(offset: u32, shown: usize, total: u32) -> String {
    if total == 0 {
        return String::new();
    }
    tr("{from}–{to} of {total}")
        .replace("{from}", &(offset + 1).to_string())
        .replace("{to}", &(offset + shown as u32).to_string())
        .replace("{total}", &total.to_string())
}

#[cfg(windows)]
pub use ui::{decode_icon_at, run};

#[cfg(windows)]
mod ui {
    use super::*;
    use crate::classic::{
        body_brush, control, draw_button, glass, header_h, hit_test, look, paint_header, set_glass,
        Look, WM_DWMCOMPOSITIONCHANGED,
    };
    use anyhow::Result;
    use mdm_core::local::{Op, Response};
    use mdm_core::store::{CatalogPage, HistoryPage, PackageRef};
    use mdm_ui_core::text;
    use mdm_ui_core::view::{AppView, Place};
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Controls::*;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        EnableWindow, GetFocus, GetKeyState, SetFocus, VK_SHIFT, VK_TAB,
    };
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    const ID_SEARCH: i32 = 101;
    const ID_FILTER: i32 = 102;
    const ID_CATEGORY: i32 = 103;
    const ID_UNAPPROVED: i32 = 104;
    const ID_LIST: i32 = 105;
    const ID_DETAIL: i32 = 106;
    const ID_ACTION: i32 = 107;
    const ID_REASON: i32 = 108;
    const ID_PREV: i32 = 109;
    const ID_NEXT: i32 = 110;
    const ID_PAGE: i32 = 111;
    const ID_STATUS: i32 = 112;
    const ID_REFRESH: i32 = 113;
    const ID_ABOUT: i32 = 114;
    const ID_GITHUB: i32 = 115;
    const ID_REASON_LABEL: i32 = 116;
    const TIMER_SEARCH: usize = 1;
    const TIMER_POLL: usize = 2;
    const WM_LOADED: u32 = WM_APP + 1;
    const WM_ICONS: u32 = WM_APP + 2;
    const WM_DONE: u32 = WM_APP + 3;
    const WM_SELECTED: u32 = WM_APP + 4;
    const ID_VIEW: i32 = 117;
    const ID_UPDATE_ALL: i32 = 118;
    /// Icon sizes: large for the views Large icons and Tiles, small for List and Details.
    const LARGE: i32 = 64;
    const SMALL: i32 = 32;
    /// The room a small icon takes: rows are as high as this, and icons that fill their picture
    /// would touch each other without it.
    const SMALL_CELL: i32 = SMALL + 6;

    /// How the list shows its apps: what the person chose, else the OS's own store style (owner,
    /// 5 Dec 2026): Windows 7 a list with version, status and publisher beside the name, Windows
    /// 8 and 8.1 mainly icons (the rest is in the details pane).
    fn view() -> AppView {
        *VIEW
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert_with(|| {
                mdm_ui_core::view::saved(Place::Store).unwrap_or(if look() == Look::Metro {
                    AppView::Icons
                } else {
                    AppView::Details
                })
            })
    }

    static VIEW: Mutex<Option<AppView>> = Mutex::new(None);

    /// The filter's choices. `History` is the last one and shows no apps.
    fn filters() -> [String; 5] {
        [
            tr("All"),
            tr("Installed"),
            tr("Available"),
            tr("Updates"),
            tr("History"),
        ]
    }

    /// The history is always a table: what happened needs its columns.
    fn view_now() -> AppView {
        if model().history {
            AppView::Details
        } else {
            view()
        }
    }

    /// An app's picture for both image lists (large, small).
    type Picture = (Vec<u8>, Vec<u8>);

    /// Static text cut with an ellipsis at its end (winuser.h).
    const SS_ENDELLIPSIS: u32 = 0x4000;

    /// What the window shows; written by the worker, read by the window thread.
    #[derive(Default)]
    struct Model {
        query: String,
        filter: StoreFilter,
        category: Option<String>,
        unapproved: bool,
        /// The history instead of the apps (the last choice of the filter).
        history: bool,
        offset: u32,
        changes: Option<HistoryPage>,
        page: Option<StorePage>,
        catalog: Option<CatalogPage>,
        message: String,
        /// The check for changes the person asked for, while there is something to say about it.
        check: Option<mdm_ui_core::refresh::Look>,
        /// App id -> index in the image list (0 = the MyDM icon).
        icons: HashMap<String, i32>,
        /// Decoded icons waiting to be added to the image list (window thread only).
        pending: Vec<(String, Picture)>,
        /// The categories offered in the combo box, in order.
        categories: Vec<(String, String, u32)>,
        loading: bool,
    }

    static MODEL: OnceLock<Mutex<Model>> = OnceLock::new();
    static HWND_MAIN: OnceLock<Mutex<isize>> = OnceLock::new();

    fn model() -> std::sync::MutexGuard<'static, Model> {
        MODEL
            .get_or_init(|| Mutex::new(Model::default()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn post(msg: u32) {
        let h = *HWND_MAIN
            .get_or_init(|| Mutex::new(0))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if h != 0 {
            unsafe { PostMessageW(h as HWND, msg, 0, 0) };
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn call(mut req: mdm_core::local::Request) -> Result<Response> {
        let mut c = mdm_ui_core::Client::connect()?;
        req.v = c.request(Op::Hello).v;
        c.send_req(req)
    }

    fn request(op: Op) -> mdm_core::local::Request {
        mdm_core::local::Request::new(1, op)
    }

    /// Load the current page on a worker thread; the window repaints on `WM_LOADED`.
    fn load() {
        load_page(false);
    }

    /// `quiet`: a look by itself, which draws the list again only when something changed.
    fn load_page(quiet: bool) {
        let (query, filter, category, unapproved, history, offset) = {
            let mut m = model();
            m.loading = true;
            (
                m.query.clone(),
                m.filter,
                m.category.clone(),
                m.unapproved,
                m.history,
                m.offset,
            )
        };
        std::thread::spawn(move || {
            let mut req = request(if history {
                Op::StoreHistory
            } else if unapproved {
                Op::StoreCatalog
            } else {
                Op::StoreList
            });
            req.query = (!query.is_empty()).then_some(query);
            req.offset = Some(offset);
            req.limit = Some(PAGE);
            if !unapproved && !history {
                req.filter = Some(filter);
                req.category = category;
            }
            let answer = call(req);
            let mut want_icons = vec![];
            // Pictures that came with the list of unapproved apps.
            let mut sent = vec![];
            {
                let mut m = model();
                m.loading = false;
                let old = quiet.then(|| (m.message.clone(), serde_json::to_string(&m.page).ok()));
                match answer {
                    Ok(a) => {
                        if let Some(e) = a.error {
                            m.message = if unapproved {
                                tr("Unapproved apps can't be listed right now: {reason}")
                                    .replace("{reason}", &e.message)
                            } else {
                                e.message
                            };
                        } else {
                            m.message.clear();
                        }
                        if history {
                            if let Some(p) = &a.history {
                                want_icons = p
                                    .items
                                    .iter()
                                    .map(|x| x.id.clone())
                                    .filter(|x| !m.icons.contains_key(x))
                                    .collect();
                                want_icons.sort();
                                want_icons.dedup();
                            }
                            m.changes = a.history;
                        } else if unapproved {
                            for c in a.catalog.iter().flat_map(|p| &p.items) {
                                let key = catalog_picture(c);
                                if m.icons.contains_key(&key) {
                                    continue;
                                }
                                match &c.icon {
                                    Some(i) => sent.push((key, i.data.clone())),
                                    None => want_icons.push(key),
                                }
                            }
                            want_icons.sort();
                            want_icons.dedup();
                            m.catalog = a.catalog;
                        } else {
                            if let Some(p) = &a.store {
                                want_icons = p
                                    .apps
                                    .iter()
                                    .filter(|x| x.has_icon && !m.icons.contains_key(&x.id))
                                    .map(|x| x.id.clone())
                                    .collect();
                            }
                            m.page = a.store;
                        }
                    }
                    Err(_) => m.message = tr("The store can't reach the MyDM agent."),
                }
                if old
                    .is_some_and(|o| o == (m.message.clone(), serde_json::to_string(&m.page).ok()))
                {
                    return;
                }
            }
            post(WM_LOADED);
            show_icons(sent);
            if !want_icons.is_empty() {
                fetch_icons(want_icons);
            }
        });
    }

    /// The picture of an unapproved app: the one in the list, else the one for its kind.
    fn catalog_picture(c: &mdm_core::store::CatalogApp) -> String {
        match (&c.icon, c.icon_kind.as_deref()) {
            (Some(_), _) => format!("catalog:{}/{}", c.feed_id, c.package_id),
            (None, kind) => format!("kind:{}", kind.unwrap_or("apps")),
        }
    }

    /// Icons for apps that have one.
    fn fetch_icons(ids: Vec<String>) {
        let mut got = vec![];
        for id in ids {
            let mut req = request(Op::StoreIcon);
            req.id = Some(id.clone());
            if let Some(icon) = call(req).ok().and_then(|a| a.icon) {
                got.push((id, icon.data));
            }
        }
        show_icons(got);
    }

    /// Icons (base64) decoded to BGRA on the worker and handed to the window.
    fn show_icons(icons: Vec<(String, String)>) {
        use base64::Engine;
        let mut got = vec![];
        for (id, data) in icons {
            let bytes = base64::engine::general_purpose::STANDARD.decode(data);
            if let Some(px) = bytes.ok().and_then(|b| decode_icon(&b).ok()) {
                got.push((id, px));
            }
        }
        if !got.is_empty() {
            model().pending.extend(got);
            post(WM_ICONS);
        }
    }

    /// PNG, JPEG, GIF, ICO or BMP bytes to both of the store's icon sizes, premultiplied BGRA.
    fn decode_icon(bytes: &[u8]) -> windows::core::Result<Picture> {
        Ok((decode_icon_at(bytes, LARGE)?, decode_icon_at(bytes, SMALL)?))
    }

    /// PNG, JPEG, GIF, ICO or BMP bytes to `size` x `size` premultiplied BGRA, through WIC
    /// (Windows 7 on). The tray menu uses it for its item pictures too.
    pub fn decode_icon_at(bytes: &[u8], size: i32) -> windows::core::Result<Vec<u8>> {
        use windows::Win32::Graphics::Imaging::*;
        use windows::Win32::System::Com::*;
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let factory: IWICImagingFactory =
                CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER)?;
            let stream = factory.CreateStream()?;
            stream.InitializeFromMemory(bytes)?;
            let decoder = factory.CreateDecoderFromStream(
                &stream,
                std::ptr::null(),
                WICDecodeMetadataCacheOnDemand,
            )?;
            let frame = decoder.GetFrame(0)?;
            let (mut w, mut h) = (0u32, 0u32);
            frame.GetSize(&mut w, &mut h)?;
            // Small pictures are made from the drawing itself (crate::crisp), read at 256 pixels
            // at most; others, and ones that are small already, are only scaled.
            let small = size <= 32 && w.min(h) > size as u32;
            let (w, h) = if small {
                let most = w.max(h).max(1);
                let to = most.min(256);
                let fit = |v: u32| ((v as u64 * to as u64 / most as u64) as u32).max(1);
                (fit(w), fit(h))
            } else {
                (size as u32, size as u32)
            };
            let scaler = factory.CreateBitmapScaler()?;
            scaler.Initialize(&frame, w, h, WICBitmapInterpolationModeFant)?;
            let conv = factory.CreateFormatConverter()?;
            conv.Initialize(
                &scaler,
                &GUID_WICPixelFormat32bppPBGRA,
                WICBitmapDitherTypeNone,
                None,
                0.0,
                WICBitmapPaletteTypeCustom,
            )?;
            let mut px = vec![0u8; (w * h * 4) as usize];
            conv.CopyPixels(std::ptr::null(), w * 4, &mut px)?;
            if small {
                px = crate::crisp::small(&px, w as usize, h as usize, size as usize);
            }
            Ok(px)
        }
    }

    /// **Restart now** for an app that waits for it, after the person said yes; asked once more
    /// when somebody else is signed in too. On its own thread, so the store keeps drawing.
    fn restart() {
        std::thread::spawn(|| {
            let ask = |others: bool| {
                let (head, body) = mdm_ui_core::text::restart_question(others);
                let yes = unsafe {
                    MessageBoxW(
                        std::ptr::null_mut(),
                        wide(&format!("{head}\n\n{body}")).as_ptr(),
                        wide(&tr("App Store")).as_ptr(),
                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND,
                    )
                };
                yes == IDYES
            };
            let send = |others_ok: bool| {
                let mut req = request(Op::RestartNow);
                req.others_ok = others_ok;
                call(req)
            };
            if !ask(false) {
                return;
            }
            let mut r = send(false);
            let others = |a: &mdm_core::local::Response| {
                a.error.as_ref().is_some_and(|e| e.code == "others")
            };
            if r.as_ref().is_ok_and(others) {
                if !ask(true) {
                    return;
                }
                r = send(true);
            }
            model().message = match r {
                Ok(a) if a.error.is_none() => tr("Restarting…"),
                Ok(a) => tr("Failed: {reason}")
                    .replace("{reason}", &a.error.map(|e| e.message).unwrap_or_default()),
                Err(_) => tr("The store can't reach the MyDM agent."),
            };
            post(WM_DONE);
        });
    }

    /// Install, update or try again (`install_app`), or ask for an unapproved app.
    fn act(index: usize, reason: String) {
        let (unapproved, app, cat) = {
            let m = model();
            (
                m.unapproved,
                m.page.as_ref().and_then(|p| p.apps.get(index).cloned()),
                m.catalog.as_ref().and_then(|c| c.items.get(index).cloned()),
            )
        };
        if !unapproved && app.as_ref().is_some_and(|a| a.restart.is_some()) {
            return restart();
        }
        std::thread::spawn(move || {
            let msg = if unapproved {
                let Some(c) = cat else { return };
                let mut req = request(Op::StoreRequest);
                req.package = Some(PackageRef {
                    feed_id: c.feed_id,
                    package_id: c.package_id.clone(),
                });
                req.reason = (!reason.trim().is_empty()).then(|| {
                    reason
                        .chars()
                        .filter(|ch| !ch.is_control())
                        .take(mdm_core::store::MAX_REASON)
                        .collect()
                });
                match call(req) {
                    Ok(a) if a.error.is_none() => tr("Request sent. IT will look at it."),
                    Ok(a) => tr("Couldn't send: {reason}")
                        .replace("{reason}", &a.error.map(|e| e.message).unwrap_or_default()),
                    Err(_) => tr("The store can't reach the MyDM agent."),
                }
            } else {
                let Some(app) = app else { return };
                let mut req = request(Op::InstallApp);
                req.id = Some(app.id.clone());
                match call(req) {
                    Ok(a) if a.error.is_none() => tr("Starting…"),
                    Ok(a) => tr("Failed: {reason}")
                        .replace("{reason}", &a.error.map(|e| e.message).unwrap_or_default()),
                    Err(_) => tr("The store can't reach the MyDM agent."),
                }
            };
            model().message = msg;
            post(WM_DONE);
        });
    }

    /// **Install all updates**: the agent asks for every update the policy leaves to the person
    /// (`install_updates`), each as `install_app` would; no question first, since each could be
    /// asked for with one press already.
    fn install_updates() {
        std::thread::spawn(|| {
            let msg = match call(request(Op::InstallUpdates)) {
                Ok(a) if a.error.is_none() => tr("Starting…"),
                Ok(a) => tr("Failed: {reason}")
                    .replace("{reason}", &a.error.map(|e| e.message).unwrap_or_default()),
                Err(_) => tr("The store can't reach the MyDM agent."),
            };
            model().message = msg;
            post(WM_DONE);
        });
    }

    unsafe fn item(h: HWND, id: i32) -> HWND {
        GetDlgItem(h, id)
    }

    unsafe fn set_text(h: HWND, s: &str) {
        let w = wide(s);
        SetWindowTextW(h, w.as_ptr());
    }

    unsafe fn get_text(h: HWND) -> String {
        let n = GetWindowTextLengthW(h);
        let mut buf = vec![0u16; n as usize + 1];
        GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..n as usize])
    }

    unsafe fn combo_add(h: HWND, s: &str) {
        let w = wide(s);
        SendMessageW(h, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
    }

    unsafe fn ui_font() -> HFONT {
        let mut ncm: NONCLIENTMETRICSW = std::mem::zeroed();
        ncm.cbSize = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
        if SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            ncm.cbSize,
            &mut ncm as *mut _ as _,
            0,
        ) != 0
        {
            CreateFontIndirectW(&ncm.lfMessageFont)
        } else {
            GetStockObject(DEFAULT_GUI_FONT) as HFONT
        }
    }

    unsafe fn add_column(list: HWND, i: i32, text: &str, width: i32) {
        let w = wide(text);
        let mut c: LVCOLUMNW = std::mem::zeroed();
        c.mask = LVCF_TEXT | LVCF_WIDTH;
        c.cx = width;
        c.pszText = w.as_ptr() as *mut u16;
        SendMessageW(
            list,
            LVM_INSERTCOLUMNW,
            i as WPARAM,
            &c as *const _ as LPARAM,
        );
    }

    unsafe fn set_cell(list: HWND, row: i32, col: i32, text: &str) {
        let w = wide(text);
        let mut it: LVITEMW = std::mem::zeroed();
        it.iSubItem = col;
        it.pszText = w.as_ptr() as *mut u16;
        SendMessageW(
            list,
            LVM_SETITEMTEXTW,
            row as WPARAM,
            &it as *const _ as LPARAM,
        );
    }

    unsafe fn add_row(list: HWND, row: i32, text: &str, image: i32) {
        let w = wide(text);
        let mut it: LVITEMW = std::mem::zeroed();
        it.mask = LVIF_TEXT | LVIF_IMAGE;
        it.iItem = row;
        it.iImage = image;
        it.pszText = w.as_ptr() as *mut u16;
        SendMessageW(list, LVM_INSERTITEMW, 0, &it as *const _ as LPARAM);
    }

    unsafe fn selected(list: HWND) -> Option<usize> {
        let i = SendMessageW(list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM);
        (i >= 0).then_some(i as usize)
    }

    /// The category icon set the default picture (image list slot 0) is drawn from.
    static ICON_SET: Mutex<String> = Mutex::new(String::new());

    /// Draw slot 0 from `set` when the agent names another set than the one in use.
    unsafe fn default_icon(set: &str) {
        {
            let mut cur = ICON_SET.lock().unwrap_or_else(|e| e.into_inner());
            if cur.as_str() == set {
                return;
            }
            *cur = set.to_string();
        }
        let Some(u) = ui() else { return };
        if let Ok(px) = decode_icon(&crate::store::kind_icon("apps", set).1) {
            put_image(u.large, 0, &px.0, LARGE, LARGE);
            put_image(u.small, 0, &px.1, SMALL, SMALL_CELL);
            InvalidateRect(u.list, std::ptr::null(), 0);
        }
    }

    /// The current set's `kind` icon on a push button beside its text (common controls 6 draw
    /// both). The button's previous picture is deleted.
    unsafe fn button_picture(b: HWND, kind: &str) {
        let set = ICON_SET.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let Ok(px) = decode_icon_at(&crate::store::kind_icon(kind, &set).1, 16) else {
            return;
        };
        let mut bi: BITMAPINFO = std::mem::zeroed();
        bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bi.bmiHeader.biWidth = 16;
        bi.bmiHeader.biHeight = -16;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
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
        let old = SendMessageW(b, BM_SETIMAGE, IMAGE_BITMAP as WPARAM, bmp as LPARAM);
        if old != 0 {
            DeleteObject(old as _);
        }
    }

    /// A BGRA picture of `size` pixels as a bitmap of `cell` pixels, in its middle (the caller
    /// deletes it).
    unsafe fn bitmap(px: &[u8], size: i32, cell: i32) -> HBITMAP {
        let mut bi: BITMAPINFO = std::mem::zeroed();
        bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bi.bmiHeader.biWidth = cell;
        bi.bmiHeader.biHeight = -cell;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let dc = GetDC(std::ptr::null_mut());
        let bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
        ReleaseDC(std::ptr::null_mut(), dc);
        if bmp.is_null() || bits.is_null() {
            return std::ptr::null_mut();
        }
        let (size, cell) = (size as usize, cell as usize);
        let edge = (cell - size) / 2;
        for (y, row) in px.chunks_exact(size * 4).take(size).enumerate() {
            let at = ((y + edge) * cell + edge) * 4;
            std::ptr::copy_nonoverlapping(row.as_ptr(), (bits as *mut u8).add(at), row.len());
        }
        bmp
    }

    /// A picture as an entry of both image lists, at the same place in each. A bitmap that can't
    /// be made leaves an empty entry, so the lists never drift apart.
    unsafe fn add_image(u: &Ui, px: &Picture) -> i32 {
        let i = ImageList_GetImageCount(u.large);
        for (il, px, size, cell) in [
            (u.large, &px.0, LARGE, LARGE),
            (u.small, &px.1, SMALL, SMALL_CELL),
        ] {
            ImageList_SetImageCount(il, i as u32 + 1);
            put_image(il, i, px, size, cell);
        }
        i
    }

    unsafe fn put_image(il: HIMAGELIST, i: i32, px: &[u8], size: i32, cell: i32) {
        let bmp = bitmap(px, size, cell);
        if !bmp.is_null() {
            ImageList_Replace(il, i, bmp, std::ptr::null_mut());
            DeleteObject(bmp as _);
        }
    }

    struct Ui {
        list: HWND,
        large: HIMAGELIST,
        small: HIMAGELIST,
    }

    static UI: Mutex<Option<(isize, isize, isize)>> = Mutex::new(None);

    fn ui() -> Option<Ui> {
        UI.lock()
            .unwrap_or_else(|e| e.into_inner())
            .map(|(l, large, small)| Ui {
                list: l as HWND,
                large: large as HIMAGELIST,
                small: small as HIMAGELIST,
            })
    }

    /// Put the list into the chosen view.
    unsafe fn show_view(h: HWND) {
        let Some(u) = ui() else { return };
        let v = view_now();
        // Large icons and Tiles take the large pictures, the other two the small ones.
        SendMessageW(
            u.list,
            LVM_SETVIEW,
            match v {
                AppView::Icons => LV_VIEW_ICON,
                AppView::Tiles => LV_VIEW_TILE,
                AppView::List => LV_VIEW_LIST,
                AppView::Details => LV_VIEW_DETAILS,
            } as WPARAM,
            0,
        );
        match v {
            // Room for the icon and two lines: its name and how it stands.
            AppView::Icons => {
                SendMessageW(u.list, LVM_SETICONSPACING, 0, ((112 << 16) | 144) as LPARAM);
            }
            // The name with its status and version under it.
            AppView::Tiles => {
                let mut t: LVTILEVIEWINFO = std::mem::zeroed();
                t.cbSize = std::mem::size_of::<LVTILEVIEWINFO>() as u32;
                t.dwMask = LVTVIM_TILESIZE | LVTVIM_COLUMNS;
                t.dwFlags = LVTVIF_FIXEDSIZE;
                t.sizeTile = SIZE { cx: 290, cy: 76 };
                t.cLines = 2;
                SendMessageW(u.list, LVM_SETTILEVIEWINFO, 0, &t as *const _ as LPARAM);
            }
            _ => {}
        }
        layout(h);
        InvalidateRect(u.list, std::ptr::null(), 1);
    }

    /// What a tile says under the name: the status, then the version.
    unsafe fn tile_lines(list: HWND, row: i32) {
        let mut columns = [2u32, 1u32];
        let t = LVTILEINFO {
            cbSize: std::mem::size_of::<LVTILEINFO>() as u32,
            iItem: row,
            cColumns: columns.len() as u32,
            puColumns: columns.as_mut_ptr(),
            piColFmt: std::ptr::null_mut(),
        };
        SendMessageW(list, LVM_SETTILEINFO, 0, &t as *const _ as LPARAM);
    }

    /// Fill the list, combo boxes and labels from the model.
    unsafe fn refresh(h: HWND) {
        let Some(u) = ui() else { return };
        let m = model();
        let v = view();
        // The row selected before the refresh stays selected (installs refresh every 2 s).
        let prev = selected(u.list);
        SendMessageW(u.list, WM_SETREDRAW, 0, 0);
        SendMessageW(u.list, LVM_DELETEALLITEMS, 0, 0);
        let (shown, total, offset) = if m.history {
            let items = m
                .changes
                .as_ref()
                .map(|p| p.items.as_slice())
                .unwrap_or(&[]);
            for (i, e) in items.iter().enumerate() {
                let i = i as i32;
                let img = m.icons.get(&e.id).copied().unwrap_or(0);
                add_row(u.list, i, &e.name, img);
                set_cell(u.list, i, 1, &text::history_version(e));
                set_cell(u.list, i, 2, &text::history_action(e));
                set_cell(u.list, i, 3, &text::history_time(e.at));
            }
            (
                items.len(),
                m.changes.as_ref().map(|p| p.total).unwrap_or(0),
                m.changes.as_ref().map(|p| p.offset).unwrap_or(0),
            )
        } else if m.unapproved {
            let items = m
                .catalog
                .as_ref()
                .map(|c| c.items.as_slice())
                .unwrap_or(&[]);
            for (i, c) in items.iter().enumerate() {
                let img = m.icons.get(&catalog_picture(c)).copied().unwrap_or(0);
                add_row(
                    u.list,
                    i as i32,
                    &label_in(v, &c.name, &catalog_status(c)),
                    img,
                );
                set_cell(
                    u.list,
                    i as i32,
                    1,
                    c.version.as_deref().unwrap_or_default(),
                );
                set_cell(u.list, i as i32, 2, &catalog_status(c));
                let src = c
                    .source
                    .as_deref()
                    .map(|s| tr("From {source}").replace("{source}", s))
                    .unwrap_or_default();
                set_cell(u.list, i as i32, 3, &src);
                tile_lines(u.list, i as i32);
            }
            (
                items.len(),
                m.catalog.as_ref().map(|c| c.total).unwrap_or(0),
                m.catalog.as_ref().map(|c| c.offset).unwrap_or(0),
            )
        } else {
            let apps = m.page.as_ref().map(|p| p.apps.as_slice()).unwrap_or(&[]);
            for (i, a) in apps.iter().enumerate() {
                let img = m.icons.get(&a.id).copied().unwrap_or(0);
                add_row(u.list, i as i32, &label_in(v, &a.name, &app_status(a)), img);
                set_cell(u.list, i as i32, 1, &app_version(a));
                set_cell(u.list, i as i32, 2, &app_status(a));
                set_cell(
                    u.list,
                    i as i32,
                    3,
                    a.publisher.as_deref().unwrap_or_default(),
                );
                tile_lines(u.list, i as i32);
            }
            (
                apps.len(),
                m.page.as_ref().map(|p| p.total).unwrap_or(0),
                m.page.as_ref().map(|p| p.offset).unwrap_or(0),
            )
        };
        SendMessageW(u.list, WM_SETREDRAW, 1, 0);
        let empty = if m.loading {
            String::new()
        } else if m.history && shown > 0 && m.message.is_empty() {
            tr("What was installed, updated and removed on this device in the last year.")
        } else if m.history && shown == 0 && m.query.is_empty() && m.message.is_empty() {
            tr("Nothing was installed, updated or removed yet.")
        } else if shown == 0 && m.query.is_empty() && !m.unapproved && m.page.is_some() {
            tr("Your organization hasn't offered any apps yet.")
        } else if shown == 0 && m.message.is_empty() {
            tr("No apps match.")
        } else {
            String::new()
        };
        set_text(item(h, ID_PAGE), &page_text(offset, shown, total));
        EnableWindow(item(h, ID_PREV), (offset > 0) as i32);
        EnableWindow(item(h, ID_NEXT), (offset + (shown as u32) < total) as i32);
        let status = match &m.check {
            _ if !m.message.is_empty() => m.message.clone(),
            Some(l) => l.text.clone(),
            None => empty,
        };
        set_text(item(h, ID_STATUS), &status);
        let update_all = update_all_label(
            m.page.as_ref(),
            m.filter,
            m.category.as_deref(),
            m.unapproved || m.history,
        );
        // Filter tab counts and categories.
        if let Some(p) = &m.page {
            let f = item(h, ID_FILTER);
            let sel = SendMessageW(f, CB_GETCURSEL, 0, 0);
            SendMessageW(f, CB_RESETCONTENT, 0, 0);
            let c = &p.counts;
            let counts = [c.all, c.installed, c.available, c.updates];
            for (i, label) in filters().into_iter().enumerate() {
                match counts.get(i) {
                    Some(n) => combo_add(f, &format!("{label} ({n})")),
                    None => combo_add(f, &label),
                }
            }
            SendMessageW(f, CB_SETCURSEL, sel.max(0) as WPARAM, 0);
            if let Some(set) = &p.icon_set {
                default_icon(set);
            }
            ShowWindow(
                item(h, ID_UNAPPROVED),
                if p.unapproved_allowed {
                    SW_SHOW
                } else {
                    SW_HIDE
                },
            );
        }
        drop(m);
        let b = item(h, ID_UPDATE_ALL);
        let was = IsWindowVisible(b) != 0;
        match &update_all {
            Some(label) => {
                if get_text(b) != *label {
                    set_text(b, label);
                    button_picture(b, "update");
                }
                EnableWindow(b, 1);
            }
            None => keep_focus(h, b),
        }
        ShowWindow(
            b,
            if update_all.is_some() {
                SW_SHOW
            } else {
                SW_HIDE
            },
        );
        if was != update_all.is_some() {
            layout(h);
        }
        let offered = model().page.as_ref().map(mdm_ui_core::store::categories);
        if let Some(offered) = offered {
            let mut m = model();
            let gone = m
                .page
                .as_ref()
                .is_some_and(|p| mdm_ui_core::store::category_gone(p, m.category.as_deref()));
            if gone {
                m.category = None;
                m.offset = 0;
            }
            let changed = gone || m.categories != offered;
            let at = m
                .category
                .as_ref()
                .and_then(|x| offered.iter().position(|(key, ..)| key == x))
                .map_or(0, |i| i + 1);
            m.categories = offered.clone();
            drop(m);
            if changed {
                let c = item(h, ID_CATEGORY);
                SendMessageW(c, CB_RESETCONTENT, 0, 0);
                combo_add(c, &tr("All categories"));
                for (_, name, n) in &offered {
                    combo_add(c, &format!("{name} ({n})"));
                }
                SendMessageW(c, CB_SETCURSEL, at, 0);
            }
            if gone {
                load();
            }
        }
        // That row, or the first, is selected, so its details show.
        let keep = prev.filter(|i| *i < shown).unwrap_or(0) as WPARAM;
        if shown > 0 {
            let mut it: LVITEMW = std::mem::zeroed();
            it.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
            it.state = LVIS_SELECTED | LVIS_FOCUSED;
            SendMessageW(u.list, LVM_SETITEMSTATE, keep, &it as *const _ as LPARAM);
        }
        show_detail(h);
        // Look again by itself: shortly while something installs, else now and then, because an
        // install can also start elsewhere (a required app, the tray).
        let (plain, installing) = {
            let m = model();
            let apps = m.page.as_ref().filter(|_| !m.history);
            (
                !m.history && !m.unapproved,
                apps.is_some_and(|p| p.apps.iter().any(|a| a.state == StoreState::Installing)),
            )
        };
        if plain || installing {
            SetTimer(h, TIMER_POLL, if installing { 1000 } else { 5000 }, None);
        } else {
            KillTimer(h, TIMER_POLL);
        }
    }

    /// How the check for changes stands: on its button and in the line below the list.
    unsafe fn checked(h: HWND, l: Option<mdm_ui_core::refresh::Look>) {
        if model().check == l {
            return;
        }
        crate::check_win::button(item(h, ID_REFRESH), &tr("Refresh"), l.as_ref());
        let text = {
            let mut m = model();
            m.check = l;
            m.message.clear();
            m.check.as_ref().map(|l| l.text.clone())
        };
        match text {
            Some(t) => {
                set_text(item(h, ID_STATUS), &t);
                crate::check_win::announce(item(h, ID_STATUS));
            }
            // What the line said before.
            None => refresh(h),
        }
    }

    /// The selected app's details and its action button.
    unsafe fn show_detail(h: HWND) {
        let Some(u) = ui() else { return };
        let sel = selected(u.list);
        let m = model();
        let (text, action) = match (sel, m.unapproved) {
            (i, _) if m.history => {
                let e = i.and_then(|i| m.changes.as_ref().and_then(|p| p.items.get(i)));
                let lines = e.map(|e| {
                    [
                        Some(e.name.clone()),
                        text::update_kind(e.kind.as_deref()),
                        Some(text::history_action(e)),
                        Some(text::history_version(e)).filter(|v| !v.is_empty()),
                        Some(text::history_time(e.at)),
                        e.required.then(|| tr("Managed by your organization")),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join("\r\n\r\n")
                });
                (lines.unwrap_or_default(), None)
            }
            (Some(i), false) => match m.page.as_ref().and_then(|p| p.apps.get(i)) {
                Some(a) => (
                    [
                        Some(a.name.clone()),
                        a.publisher.clone(),
                        text::update_kind(a.kind.as_deref()),
                        a.category.as_deref().map(text::category),
                        a.version
                            .as_ref()
                            .map(|v| tr("Version {version}").replace("{version}", v)),
                        a.description.clone(),
                        Some(app_status(a)),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join("\r\n\r\n"),
                    app_action(a),
                ),
                None => (String::new(), None),
            },
            (Some(i), true) => match m.catalog.as_ref().and_then(|c| c.items.get(i)) {
                Some(c) => (
                    [
                        Some(c.name.clone()),
                        c.publisher.clone(),
                        c.source
                            .as_ref()
                            .map(|s| tr("From {source}").replace("{source}", s)),
                        c.description.clone(),
                        c.request
                            .as_ref()
                            .and_then(|r| r.note.as_ref())
                            .map(|n| tr("Note from IT: {note}").replace("{note}", n)),
                        Some(catalog_status(c)).filter(|s| !s.is_empty()),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join("\r\n\r\n"),
                    catalog_action(c),
                ),
                None => (String::new(), None),
            },
            (None, true) => (
                tr("These apps aren't approved for this device. You can ask IT for one."),
                None,
            ),
            (None, false) => (String::new(), None),
        };
        let unapproved = m.unapproved;
        drop(m);
        // The whole description, one line break as Windows writes it.
        let text = text.replace("\r\n", "\n").replace('\n', "\r\n");
        // Unchanged text keeps its place and what is marked in it.
        let d = item(h, ID_DETAIL);
        if get_text(d) != text {
            set_text(d, &text);
        }
        let b = item(h, ID_ACTION);
        set_text(b, action.as_deref().unwrap_or(""));
        if let Some(label) = action.as_deref() {
            button_picture(b, action_picture(label));
        }
        if action.is_none() {
            keep_focus(h, b);
        }
        ShowWindow(b, if action.is_some() { SW_SHOW } else { SW_HIDE });
        let r = if unapproved && action.is_some() {
            SW_SHOW
        } else {
            SW_HIDE
        };
        ShowWindow(item(h, ID_REASON), r);
        ShowWindow(item(h, ID_REASON_LABEL), r);
    }

    /// Move the keyboard focus to the list before `control` is hidden or disabled (a hidden
    /// control that has the focus leaves the window without one: Tab then does nothing).
    unsafe fn keep_focus(h: HWND, control: HWND) {
        if GetFocus() == control {
            SetFocus(item(h, ID_LIST));
        }
    }

    /// Place the controls for the window's size.
    unsafe fn layout(h: HWND) {
        let mut rc: RECT = std::mem::zeroed();
        GetClientRect(h, &mut rc);
        let (w, ht) = (rc.right, rc.bottom);
        let pad = 10;
        let row = 26;
        let head = header_h();
        let detail_w = (w / 3).clamp(220, 360);
        let mv = |id: i32, x: i32, y: i32, cw: i32, ch: i32| {
            MoveWindow(item(h, id), x, y, cw.max(0), ch.max(0), 1);
        };
        // Top: search, filter, category, unapproved, refresh, in shares of the width (fits 800 px).
        let avail = (w - 6 * pad).max(400);
        let share = |p: i32| avail * p / 100;
        let y0 = head + pad;
        let mut x = pad;
        for (id, p, hgt) in [
            (ID_SEARCH, 30, row),
            (ID_FILTER, 17, 300),
            (ID_CATEGORY, 19, 300),
            (ID_UNAPPROVED, 22, row),
            (ID_REFRESH, 12, row),
        ] {
            mv(id, x, y0, share(p), hgt);
            x += share(p) + pad;
        }
        // Middle: Install all updates when it is there, then list and details.
        let mut top = y0 + row + pad;
        if IsWindowVisible(item(h, ID_UPDATE_ALL)) != 0 {
            mv(ID_UPDATE_ALL, pad, top, (w - 2 * pad).min(320), row);
            top += row + pad;
        }
        let bottom = ht - pad - row - pad - row - pad;
        let list_w = w - 3 * pad - detail_w;
        mv(ID_LIST, pad, top, list_w, bottom - top);
        // Columns fill the list: name, version, state, publisher (no scroll bar sideways).
        if let Some(u) = ui() {
            let inner = (list_w - 26).max(200);
            if view_now() == AppView::List {
                // Here it is the width of each column of names.
                SendMessageW(u.list, LVM_SETCOLUMNWIDTH, 0, inner.min(320) as LPARAM);
            } else {
                for (i, part) in [(0, 40), (1, 22), (2, 20), (3, 18)] {
                    SendMessageW(
                        u.list,
                        LVM_SETCOLUMNWIDTH,
                        i,
                        (inner * part / 100) as LPARAM,
                    );
                }
            }
        }
        let dx = pad + list_w + pad;
        let reason_h = 60;
        mv(
            ID_DETAIL,
            dx,
            top,
            detail_w,
            bottom - top - row - pad - reason_h - row - pad,
        );
        mv(
            ID_REASON_LABEL,
            dx,
            bottom - row - pad - reason_h - row,
            detail_w,
            row,
        );
        mv(
            ID_REASON,
            dx,
            bottom - row - pad - reason_h,
            detail_w,
            reason_h,
        );
        mv(ID_ACTION, dx, bottom - row, detail_w.min(180), row);
        // Bottom: paging and status, then the About line.
        let y = bottom + pad;
        mv(ID_PREV, pad, y, 90, row);
        mv(ID_PAGE, pad + 100, y + 5, 160, row);
        mv(ID_NEXT, pad + 270, y, 90, row);
        mv(ID_STATUS, pad + 370, y + 5, w - pad - 380 - 220, row);
        // The view beside the page numbers, where File Explorer has its own switch.
        mv(ID_VIEW, w - pad - 210, y, 210, 300);
        let y = y + row + pad;
        mv(ID_ABOUT, pad, y + 5, w - 3 * pad - 260, row);
        mv(ID_GITHUB, w - pad - 260, y, 260, row);
    }

    unsafe extern "system" fn wndproc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        match msg {
            WM_CREATE => {
                let font = ui_font();
                let edit = control(
                    h,
                    "EDIT",
                    "",
                    WS_TABSTOP | ES_AUTOHSCROLL as u32,
                    WS_EX_CLIENTEDGE,
                    ID_SEARCH,
                    font,
                );
                let cue = wide(&tr("Search apps"));
                SendMessageW(edit, EM_SETCUEBANNER, 1, cue.as_ptr() as LPARAM);
                let style = WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32;
                let f = control(h, "COMBOBOX", "", style, 0, ID_FILTER, font);
                for s in filters() {
                    combo_add(f, &s);
                }
                SendMessageW(f, CB_SETCURSEL, 0, 0);
                let c = control(h, "COMBOBOX", "", style, 0, ID_CATEGORY, font);
                combo_add(c, &tr("All categories"));
                SendMessageW(c, CB_SETCURSEL, 0, 0);
                let u = control(
                    h,
                    "BUTTON",
                    &tr("Show unapproved apps"),
                    WS_TABSTOP | BS_AUTOCHECKBOX as u32,
                    0,
                    ID_UNAPPROVED,
                    font,
                );
                ShowWindow(u, SW_HIDE);
                control(
                    h,
                    "BUTTON",
                    &tr("Refresh"),
                    WS_TABSTOP | BS_PUSHBUTTON as u32,
                    0,
                    ID_REFRESH,
                    font,
                );
                let all = control(
                    h,
                    "BUTTON",
                    "",
                    WS_TABSTOP | BS_PUSHBUTTON as u32,
                    0,
                    ID_UPDATE_ALL,
                    font,
                );
                ShowWindow(all, SW_HIDE);
                let lv = control(
                    h,
                    "SysListView32",
                    "",
                    WS_TABSTOP
                        | (LVS_REPORT
                            | LVS_NOCOLUMNHEADER
                            | LVS_ALIGNTOP
                            | LVS_AUTOARRANGE
                            | LVS_SINGLESEL
                            | LVS_SHOWSELALWAYS),
                    WS_EX_CLIENTEDGE,
                    ID_LIST,
                    font,
                );
                SendMessageW(
                    lv,
                    LVM_SETEXTENDEDLISTVIEWSTYLE,
                    0,
                    (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as LPARAM,
                );
                let explorer = wide("Explorer");
                SetWindowTheme(lv, explorer.as_ptr(), std::ptr::null());
                let u = Ui {
                    list: lv,
                    large: ImageList_Create(LARGE, LARGE, ILC_COLOR32, 16, 16),
                    small: ImageList_Create(SMALL_CELL, SMALL_CELL, ILC_COLOR32, 16, 16),
                };
                // Slot 0, for apps without an icon of their own (unapproved catalogue apps): the
                // store's general category icon (mdm_core::store_icons), else the MyDM icon.
                // The set that suits this Windows until the agent names the policy's choice
                // (StorePage::icon_set, see `default_icon`).
                let set = mdm_core::store_icons::resolve(
                    "auto",
                    mdm_core::Platform::Windows,
                    crate::store::windows_build(),
                );
                *ICON_SET.lock().unwrap_or_else(|e| e.into_inner()) = set.to_string();
                match decode_icon(&crate::store::kind_icon("apps", set).1) {
                    Ok(px) => {
                        add_image(&u, &px);
                    }
                    Err(_) => {
                        for (il, size) in [(u.large, LARGE), (u.small, SMALL_CELL)] {
                            let app_icon = crate::classic::app_icon(size);
                            if !app_icon.is_null() {
                                ImageList_ReplaceIcon(il, -1, app_icon);
                            }
                        }
                    }
                }
                SendMessageW(
                    lv,
                    LVM_SETIMAGELIST,
                    LVSIL_NORMAL as WPARAM,
                    u.large as LPARAM,
                );
                SendMessageW(
                    lv,
                    LVM_SETIMAGELIST,
                    LVSIL_SMALL as WPARAM,
                    u.small as LPARAM,
                );
                add_column(lv, 0, &tr("App Store"), 300);
                add_column(
                    lv,
                    1,
                    &tr("Version {version}")
                        .replace(" {version}", "")
                        .replace("{version}", ""),
                    170,
                );
                add_column(lv, 2, "", 170);
                add_column(lv, 3, "", 180);
                *UI.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((lv as isize, u.large as isize, u.small as isize));
                // The tray may open the store again: a new window starts from the beginning.
                *model() = Model::default();
                // Read only: long descriptions scroll, and text can be marked and copied.
                let d = control(
                    h,
                    "EDIT",
                    "",
                    WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY) as u32,
                    0,
                    ID_DETAIL,
                    font,
                );
                SendMessageW(d, EM_SETLIMITTEXT, 0, 0);
                control(
                    h,
                    "STATIC",
                    &tr("Why do you need it? (optional)"),
                    0,
                    0,
                    ID_REASON_LABEL,
                    font,
                );
                control(
                    h,
                    "EDIT",
                    "",
                    WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_AUTOVSCROLL) as u32,
                    WS_EX_CLIENTEDGE,
                    ID_REASON,
                    font,
                );
                let b = control(
                    h,
                    "BUTTON",
                    "",
                    WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                    0,
                    ID_ACTION,
                    font,
                );
                ShowWindow(b, SW_HIDE);
                ShowWindow(item(h, ID_REASON), SW_HIDE);
                ShowWindow(item(h, ID_REASON_LABEL), SW_HIDE);
                control(
                    h,
                    "BUTTON",
                    &tr("Previous"),
                    WS_TABSTOP | BS_PUSHBUTTON as u32,
                    0,
                    ID_PREV,
                    font,
                );
                control(h, "STATIC", "", 0, 0, ID_PAGE, font);
                control(
                    h,
                    "BUTTON",
                    &tr("Next"),
                    WS_TABSTOP | BS_PUSHBUTTON as u32,
                    0,
                    ID_NEXT,
                    font,
                );
                control(h, "STATIC", "", SS_ENDELLIPSIS, 0, ID_STATUS, font);
                let v = control(h, "COMBOBOX", "", style, 0, ID_VIEW, font);
                for one in AppView::ALL {
                    combo_add(v, &format!("{}: {}", tr("View"), one.label()));
                }
                let at = AppView::ALL.iter().position(|x| *x == view()).unwrap_or(0);
                SendMessageW(v, CB_SETCURSEL, at, 0);
                let about = format!(
                    "{} {} · {} · {}",
                    tr("About MyDM"),
                    mdm_ui_core::about::VERSION,
                    mdm_ui_core::about::COPYRIGHT,
                    tr("License: {license}").replace("{license}", mdm_ui_core::about::LICENCE)
                );
                control(h, "STATIC", &about, SS_ENDELLIPSIS, 0, ID_ABOUT, font);
                control(
                    h,
                    "BUTTON",
                    &tr("Source code and license on GitHub"),
                    WS_TABSTOP | BS_PUSHBUTTON as u32,
                    0,
                    ID_GITHUB,
                    font,
                );
                set_glass(glass(h));
                show_view(h);
                load();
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
                paint_header(h, dc, &tr("App Store"));
                EndPaint(h, &ps);
                0
            }
            WM_NCHITTEST => hit_test(h, wp, lp),
            WM_CTLCOLORSTATIC if look() == Look::Metro => {
                let dc = wp as HDC;
                SetBkColor(dc, 0x00FFFFFF);
                GetStockObject(WHITE_BRUSH) as LRESULT
            }
            WM_DRAWITEM => {
                let d = &*(lp as *const DRAWITEMSTRUCT);
                if d.CtlType == ODT_BUTTON {
                    draw_button(d);
                    return 1;
                }
                0
            }
            WM_SIZE => {
                layout(h);
                InvalidateRect(h, std::ptr::null(), 1);
                0
            }
            WM_GETMINMAXINFO => {
                let mm = &mut *(lp as *mut MINMAXINFO);
                mm.ptMinTrackSize = POINT { x: 760, y: 520 };
                0
            }
            WM_COMMAND => {
                let id = (wp & 0xFFFF) as i32;
                let code = ((wp >> 16) & 0xFFFF) as u32;
                match (id, code) {
                    (ID_SEARCH, EN_CHANGE) => {
                        SetTimer(h, TIMER_SEARCH, 350, None);
                    }
                    (ID_FILTER, CBN_SELCHANGE) => {
                        let i = SendMessageW(item(h, ID_FILTER), CB_GETCURSEL, 0, 0);
                        {
                            let mut m = model();
                            m.history = i == 4;
                            m.filter = match i {
                                1 => StoreFilter::Installed,
                                2 => StoreFilter::Available,
                                3 => StoreFilter::Updates,
                                _ => StoreFilter::All,
                            };
                            m.offset = 0;
                        }
                        let apps = i != 4;
                        EnableWindow(item(h, ID_CATEGORY), apps as i32);
                        EnableWindow(item(h, ID_UNAPPROVED), apps as i32);
                        ShowWindow(item(h, ID_VIEW), if apps { SW_SHOW } else { SW_HIDE });
                        show_view(h);
                        load();
                    }
                    (ID_CATEGORY, CBN_SELCHANGE) => {
                        let i = SendMessageW(item(h, ID_CATEGORY), CB_GETCURSEL, 0, 0);
                        {
                            let mut m = model();
                            m.category = if i > 0 {
                                m.categories.get(i as usize - 1).map(|c| c.0.clone())
                            } else {
                                None
                            };
                            m.offset = 0;
                        }
                        load();
                    }
                    (ID_UNAPPROVED, BN_CLICKED) => {
                        let on = SendMessageW(item(h, ID_UNAPPROVED), BM_GETCHECK, 0, 0) == 1;
                        {
                            let mut m = model();
                            m.unapproved = on;
                            m.offset = 0;
                        }
                        EnableWindow(item(h, ID_FILTER), (!on) as i32);
                        EnableWindow(item(h, ID_CATEGORY), (!on) as i32);
                        load();
                    }
                    (ID_VIEW, CBN_SELCHANGE) => {
                        let i = SendMessageW(item(h, ID_VIEW), CB_GETCURSEL, 0, 0);
                        if let Some(v) = AppView::ALL.get(i.max(0) as usize).copied() {
                            *VIEW.lock().unwrap_or_else(|e| e.into_inner()) = Some(v);
                            // Not kept (a read-only profile): it still holds for this window.
                            let _ = mdm_ui_core::view::save(Place::Store, v);
                            show_view(h);
                            refresh(h);
                        }
                    }
                    // The list comes again once the agent has read the policy.
                    (ID_REFRESH, BN_CLICKED) => {
                        let l = crate::check_win::start(h);
                        checked(h, Some(l));
                    }
                    (ID_PREV, BN_CLICKED) => {
                        {
                            let mut m = model();
                            m.offset = m.offset.saturating_sub(PAGE);
                        }
                        load();
                    }
                    (ID_NEXT, BN_CLICKED) => {
                        {
                            let mut m = model();
                            m.offset += PAGE;
                        }
                        load();
                    }
                    (ID_ACTION, BN_CLICKED) => {
                        if let Some(u) = ui() {
                            if let Some(i) = selected(u.list) {
                                let reason = get_text(item(h, ID_REASON));
                                set_text(item(h, ID_REASON), "");
                                keep_focus(h, item(h, ID_ACTION));
                                EnableWindow(item(h, ID_ACTION), 0);
                                act(i, reason);
                            }
                        }
                    }
                    (ID_UPDATE_ALL, BN_CLICKED) => {
                        keep_focus(h, item(h, ID_UPDATE_ALL));
                        EnableWindow(item(h, ID_UPDATE_ALL), 0);
                        install_updates();
                    }
                    (ID_GITHUB, BN_CLICKED) => {
                        let url = wide(mdm_ui_core::about::PROJECT_URL);
                        let open = wide("open");
                        ShellExecuteW(
                            h,
                            open.as_ptr(),
                            url.as_ptr(),
                            std::ptr::null(),
                            std::ptr::null(),
                            SW_SHOWNORMAL,
                        );
                    }
                    _ => {}
                }
                0
            }
            WM_NOTIFY => {
                let hdr = &*(lp as *const NMHDR);
                if hdr.idFrom == ID_LIST as usize {
                    if hdr.code == LVN_ITEMCHANGED {
                        // After the list has finished with the click (changing other windows
                        // while it handles one lost the selection in the lab).
                        PostMessageW(h, WM_SELECTED, 0, 0);
                    } else if hdr.code == NM_CLICK {
                        // A click on a row selects that row.
                        let a = &*(lp as *const NMITEMACTIVATE);
                        if a.iItem >= 0 {
                            if let Some(u) = ui() {
                                let mut it: LVITEMW = std::mem::zeroed();
                                it.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
                                it.state = LVIS_SELECTED | LVIS_FOCUSED;
                                SendMessageW(
                                    u.list,
                                    LVM_SETITEMSTATE,
                                    a.iItem as WPARAM,
                                    &it as *const _ as LPARAM,
                                );
                            }
                        }
                        PostMessageW(h, WM_SELECTED, 0, 0);
                    } else if hdr.code == NM_DBLCLK {
                        SendMessageW(h, WM_COMMAND, ID_ACTION as WPARAM, 0);
                    }
                }
                0
            }
            WM_TIMER => {
                if wp == TIMER_SEARCH {
                    KillTimer(h, TIMER_SEARCH);
                    let q = get_text(item(h, ID_SEARCH));
                    {
                        let mut m = model();
                        m.query = q.chars().take(mdm_core::store::MAX_QUERY).collect();
                        m.offset = 0;
                    }
                    load();
                } else if wp == TIMER_POLL {
                    load_page(true);
                } else if wp == crate::check_win::TIMER {
                    if let Some(l) = crate::check_win::tick(h) {
                        let over = !l.busy();
                        checked(h, Some(l));
                        if over {
                            load();
                        }
                    }
                } else if wp == crate::check_win::TIMER_HIDE {
                    KillTimer(h, crate::check_win::TIMER_HIDE);
                    checked(h, None);
                }
                0
            }
            WM_LOADED => {
                refresh(h);
                0
            }
            WM_ICONS => {
                if let Some(u) = ui() {
                    let pending: Vec<(String, Picture)> = std::mem::take(&mut model().pending);
                    for (id, px) in pending {
                        let i = add_image(&u, &px);
                        model().icons.insert(id, i);
                    }
                    refresh(h);
                }
                0
            }
            WM_SELECTED => {
                show_detail(h);
                0
            }
            WM_DONE => {
                EnableWindow(item(h, ID_ACTION), 1);
                load();
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(h, msg, wp, lp),
        }
    }

    /// Show the store window and run its message loop until it closes (its own thread when the
    /// tray opens it, the main thread for `mydm-tray --store`).
    pub fn run() -> Result<()> {
        unsafe {
            let icc = INITCOMMONCONTROLSEX {
                dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES,
            };
            InitCommonControlsEx(&icc);
            BufferedPaintInit();
            let inst = GetModuleHandleW(std::ptr::null());
            let class = wide("MyDMStoreWindow");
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
            let title = wide(&format!("{} · MyDM", tr("App Store")));
            let h = CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                1024,
                680,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                inst,
                std::ptr::null(),
            );
            if h.is_null() {
                anyhow::bail!("the App Store window could not be created");
            }
            *HWND_MAIN
                .get_or_init(|| Mutex::new(0))
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = h as isize;
            ShowWindow(h, SW_SHOWMAXIMIZED);
            UpdateWindow(h);
            // Start in the list, so the arrow keys pick an app straight away.
            SetFocus(item(h, ID_LIST));
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                // Tab leaves the reason box (a multi-line edit keeps Tab for itself otherwise, so
                // the keyboard could never reach Request).
                if msg.message == WM_KEYDOWN
                    && msg.wParam == VK_TAB as WPARAM
                    && GetFocus() == item(h, ID_REASON)
                {
                    let back = GetKeyState(VK_SHIFT as i32) < 0;
                    SetFocus(GetNextDlgTabItem(
                        h,
                        GetFocus(),
                        back as windows_sys::core::BOOL,
                    ));
                    continue;
                }
                if IsDialogMessageW(h, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            *HWND_MAIN
                .get_or_init(|| Mutex::new(0))
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = 0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(state: StoreState) -> StoreApp {
        StoreApp {
            id: "a".into(),
            name: "Notepad++".into(),
            version: Some("8.7".into()),
            installed_version: Some("8.6".into()),
            state,
            ..Default::default()
        }
    }

    #[test]
    fn labels_follow_the_state() {
        mdm_ui_core::i18n::set_language("en");
        assert_eq!(app_status(&app(StoreState::Installed)), "Installed");
        assert_eq!(
            app_action(&app(StoreState::Available)).as_deref(),
            Some("Install")
        );
        assert_eq!(
            app_action(&app(StoreState::UpdateAvailable)).as_deref(),
            Some("Update")
        );
        assert_eq!(app_action(&app(StoreState::Installing)), None);
        let mut waits = app(StoreState::Installing);
        waits.restart = Some(mdm_core::local::StoreRestart::Finish);
        assert_eq!(app_status(&waits), "Restart to finish");
        assert_eq!(app_action(&waits).as_deref(), Some("Restart now"));
        assert_eq!(
            app_version(&app(StoreState::UpdateAvailable)),
            "Installed 8.6, offered 8.7"
        );
        assert_eq!(app_version(&app(StoreState::Installed)), "8.7");
        // What the organization installs by itself has no button in any state.
        let required = |state| StoreApp {
            required: true,
            ..app(state)
        };
        assert_eq!(
            app_status(&required(StoreState::Installed)),
            "Installed by your organization"
        );
        assert_eq!(
            app_status(&required(StoreState::Available)),
            "Waiting to be installed"
        );
        for s in [
            StoreState::Available,
            StoreState::UpdateAvailable,
            StoreState::Failed,
        ] {
            assert_eq!(app_action(&required(s)), None);
            assert!(!mdm_ui_core::text::store_can_install(&required(s)));
        }
        let mut failed = app(StoreState::Failed);
        failed.detail = Some("disk full".into());
        assert_eq!(app_status(&failed), "Failed: disk full");
        // In every view it says so: in the name where there are no columns.
        for v in [AppView::Icons, AppView::List] {
            assert_eq!(
                label_in(v, "Notepad++", &app_status(&failed)),
                "Notepad++ · Failed: disk full"
            );
            assert_eq!(label_in(v, "Notepad++", ""), "Notepad++");
        }
        for v in [AppView::Tiles, AppView::Details] {
            assert_eq!(label_in(v, "Notepad++", "Installed"), "Notepad++");
        }
        assert_eq!(page_text(50, 20, 70), "51–70 of 70");
        assert_eq!(page_text(0, 0, 0), "");
    }

    #[test]
    fn install_all_updates_shows_only_with_a_count() {
        mdm_ui_core::i18n::set_language("en");
        let page = |n: Option<u32>| StorePage {
            policy_updates: n,
            ..Default::default()
        };
        let all = StoreFilter::All;
        // An older agent sends no count, and none waits at 0.
        assert_eq!(update_all_label(Some(&page(None)), all, None, false), None);
        assert_eq!(
            update_all_label(Some(&page(Some(0))), all, None, false),
            None
        );
        assert_eq!(update_all_label(None, all, None, false), None);
        assert_eq!(
            update_all_label(Some(&page(Some(2))), all, None, false).as_deref(),
            Some("Install all updates (2)")
        );
        assert_eq!(
            update_all_label(Some(&page(Some(1))), StoreFilter::Updates, None, false).as_deref(),
            Some("Install all updates (1)")
        );
        // Only on All apps and Updates.
        let two = page(Some(2));
        for f in [StoreFilter::Installed, StoreFilter::Available] {
            assert_eq!(update_all_label(Some(&two), f, None, false), None);
        }
        assert_eq!(
            update_all_label(Some(&two), all, Some("Tools"), false),
            None
        );
        assert_eq!(update_all_label(Some(&two), all, None, true), None);
    }
}
