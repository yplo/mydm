// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Opening the full-screen app store from the tray (PLAN.md, "Optional settings view and app
//! store (Windows and Linux)"; `mdm_core::store`).
//!
//! On Windows 10 1809 and later the store is the WinUI 3 app installed beside the tray
//! (`store\MyDM.Store.exe`), which talks to the agent over the local pipe itself. On older Windows
//! (7, 8, 8.1), or when that app is missing, it is the tray's own native window
//! (`store_native.rs`), since the browser there may be Internet Explorer. On Linux desktops (and
//! on Windows with `MDM_STORE_WEB` set) the tray serves the **web store**:
//! a small page on a loopback port, opened as an app window of Edge or Chromium (`--app`), or in
//! the default browser, or on Linux without one in a window of its own (`open_page.rs`). The page never talks to the agent: it calls this server, which turns
//! each call into one `agent_local@1` request of a fixed shape (`store_list`, `store_icon`,
//! `store_history`, `install_app`, `install_updates`, `store_catalog`, `store_request`), so the page can do nothing the tray can't.
//!
//! Who may use the server: only the browser the tray opened. The tray mints a launch token per
//! opening (single use, valid for two minutes), the page's first load trades it for a session
//! cookie (`HttpOnly`, `SameSite=Strict`), and every call needs that cookie, the `Host` this
//! server listens on (no DNS rebinding) and, for calls that change something, the header
//! `X-MyDM-Store` (a cross-site page can't send it without a preflight this server never allows).
//! Another account on the same PC sees the port but has neither token nor cookie; the agent
//! names the caller from the local socket anyway, as for the tray.

use crate::poll::Cmd;
use anyhow::{bail, Context, Result};
use mdm_core::local::{Op, Response, StoreState};
use mdm_core::store::{PackageRef, StoreFilter};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const PAGE: &str = include_str!("store/store.html");
const SCRIPT: &str = include_str!("store/store.js");
const STYLE: &str = include_str!("store/store.css");
/// The flat MyDM icon, for light and for dark pages.
const LOGO_LIGHT: &[u8] = include_bytes!("../../assets/mydm-light-56.png");
const LOGO_DARK: &[u8] = include_bytes!("../../assets/mydm-dark-56.png");
/// The information window as a page (Linux; `info.rs`).
const INFO_PAGE: &str = include_str!("store/info.html");
const INFO_SCRIPT: &str = include_str!("store/info.js");
const INFO_STYLE: &str = include_str!("store/info.css");
/// Largest request head and body the server reads.
const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 8 * 1024;
const LAUNCH_VALID: Duration = Duration::from_secs(120);

struct Server {
    port: u16,
    session: String,
    /// Launch tokens and the page each one opens.
    launches: Mutex<HashMap<String, (Instant, String)>>,
    last_used: Mutex<Instant>,
    cmds: Mutex<Option<Sender<Cmd>>>,
}

static SERVER: OnceLock<Arc<Server>> = OnceLock::new();

fn token() -> String {
    mdm_core::secrets::generate_secret("s")
}

/// The web store's server, started on first use.
fn server(cmds: Option<Sender<Cmd>>) -> Result<Arc<Server>> {
    if let Some(s) = SERVER.get() {
        if cmds.is_some() {
            *s.cmds.lock().unwrap_or_else(|e| e.into_inner()) = cmds;
        }
        return Ok(s.clone());
    }
    let l = TcpListener::bind("127.0.0.1:0").context("starting the app store")?;
    let s = Arc::new(Server {
        port: l.local_addr()?.port(),
        session: token(),
        launches: Mutex::new(HashMap::new()),
        last_used: Mutex::new(Instant::now()),
        cmds: Mutex::new(cmds),
    });
    let _ = SERVER.set(s.clone());
    let srv = SERVER.get().cloned().unwrap_or(s);
    let run = srv.clone();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let srv = run.clone();
            std::thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = srv.serve(c);
            });
        }
    });
    Ok(srv)
}

/// Open the store: the WinUI 3 app where it can run, else the web store.
pub fn open(cmds: Sender<Cmd>) -> Result<()> {
    open_with(Some(cmds))
}

/// The same from the information window (its **Open App Store** button), which has no channel to
/// the tray's loop.
#[cfg(windows)]
pub fn open_from_window() -> Result<()> {
    open_with(None)
}

fn open_with(cmds: Option<Sender<Cmd>>) -> Result<()> {
    #[cfg(windows)]
    if let Some(app) = winui_app() {
        std::process::Command::new(&app)
            .spawn()
            .context("starting the App Store")?;
        return Ok(());
    }
    #[cfg(windows)]
    if native_store() {
        let _ = cmds;
        std::thread::spawn(|| {
            if let Err(e) = crate::store_native::run() {
                eprintln!("mdm-tray: {e:#}");
            }
        });
        return Ok(());
    }
    #[cfg(unix)]
    if crate::native::open(&["--store"]).is_ok() {
        return Ok(());
    }
    open_web(cmds)
}

/// Windows without the WinUI 3 store gets the native window, unless `MDM_STORE_WEB` asks for the
/// web store.
#[cfg(windows)]
fn native_store() -> bool {
    std::env::var_os("MDM_STORE_WEB").is_none()
}

fn open_web(cmds: Option<Sender<Cmd>>) -> Result<()> {
    open_page(cmds, "/")
}

/// The information window on `tab` (`info::TABS`), on Linux: the desktop's own app, else a page on
/// this server. This and `open` may take a few seconds there.
pub fn open_info(cmds: Option<Sender<Cmd>>, tab: &str) -> Result<()> {
    let tab = if crate::info::TABS.contains(&tab) {
        tab
    } else {
        "status"
    };
    #[cfg(unix)]
    if crate::native::open(&["--info", tab]).is_ok() {
        return Ok(());
    }
    open_page(cmds, &format!("/info?tab={tab}"))
}

fn open_page(cmds: Option<Sender<Cmd>>, target: &str) -> Result<()> {
    let s = server(cmds)?;
    let launch = token();
    {
        let mut l = s.launches.lock().unwrap_or_else(|e| e.into_inner());
        l.retain(|_, (at, _)| at.elapsed() < LAUNCH_VALID);
        l.insert(launch.clone(), (Instant::now(), target.to_string()));
    }
    let url = format!("http://127.0.0.1:{}/open/{launch}", s.port);
    launch_browser(&url, target.starts_with("/info"))
}

/// `mdm-tray --store` (the Start menu's "MyDM App Store"): the WinUI 3 store where it runs,
/// on Linux the desktop's own app where it is installed (`native.rs`), otherwise the web store, served until it has been idle for 15 minutes.
pub fn run_standalone() -> std::process::ExitCode {
    #[cfg(windows)]
    if let Some(app) = winui_app() {
        return match std::process::Command::new(&app).spawn() {
            Ok(_) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("mdm-tray: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(windows)]
    if native_store() {
        return match crate::store_native::run() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("mdm-tray: {e:#}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(unix)]
    if crate::native::open(&["--store"]).is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    if let Err(e) = open_web(None) {
        eprintln!("mdm-tray: {e:#}");
        #[cfg(unix)]
        crate::linux::store_needs_browser();
        return std::process::ExitCode::FAILURE;
    }
    let s = SERVER.get().cloned();
    loop {
        std::thread::sleep(Duration::from_secs(30));
        let idle = s.as_ref().map(|s| {
            s.last_used
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .elapsed()
        });
        if idle.is_none_or(|i| i > Duration::from_secs(15 * 60)) {
            return std::process::ExitCode::SUCCESS;
        }
    }
}

/// The WinUI 3 store beside the tray, when this Windows can run it (10 1809, build 17763, or later).
#[cfg(windows)]
pub(crate) fn winui_app() -> Option<std::path::PathBuf> {
    if std::env::var_os("MDM_STORE_WEB").is_some() {
        return None;
    }
    let app = std::env::current_exe()
        .ok()?
        .parent()?
        .join("store")
        .join("MyDM.Store.exe");
    (app.is_file() && windows_build() >= 17763).then_some(app)
}

#[cfg(windows)]
pub(crate) fn windows_build() -> u32 {
    use windows::core::w;
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    let mut buf = [0u16; 32];
    let mut len = (buf.len() * 2) as u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
            w!("CurrentBuildNumber"),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut len),
        )
    };
    if r.is_err() {
        return 0;
    }
    String::from_utf16_lossy(&buf[..(len as usize / 2).saturating_sub(1)])
        .trim()
        .parse()
        .unwrap_or(0)
}

/// An app window of Edge or Chromium where there is one, else the default browser. The URL is one
/// argument, never part of a shell line. On Linux without a browser, a window of its own
/// (`open_page.rs`). `info`: the MyDM window, not the store.
#[cfg_attr(windows, allow(unused_variables))]
fn launch_browser(url: &str, info: bool) -> Result<()> {
    // Lab runs on a machine without a browser: print the address (single use) instead.
    if std::env::var_os("MDM_STORE_NO_BROWSER").is_some() {
        println!("{url}");
        return Ok(());
    }
    #[cfg(windows)]
    {
        let app = format!("--app={url}");
        let mut edges = vec![];
        for var in ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"] {
            if let Some(base) = std::env::var_os(var) {
                edges.push(
                    std::path::PathBuf::from(base).join(r"Microsoft\Edge\Application\msedge.exe"),
                );
            }
        }
        if let Some(edge) = edges.into_iter().find(|p| p.is_file()) {
            std::process::Command::new(edge)
                .args([app.as_str(), "--start-maximized"])
                .spawn()
                .context("starting Microsoft Edge")?;
            return Ok(());
        }
        std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
            .context("opening the browser")?;
        Ok(())
    }
    #[cfg(unix)]
    {
        let (app, title) = if info {
            ("mydm-tray", "MyDM".to_string())
        } else {
            ("mydm-store", mdm_ui_core::i18n::tr("App Store"))
        };
        crate::open_page::open(url, app, &title)
    }
}

struct Req {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_request(c: &mut TcpStream) -> Result<Req> {
    let mut r = BufReader::new(c.try_clone()?);
    let mut head = 0usize;
    let mut line = String::new();
    r.read_line(&mut line)?;
    head += line.len();
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let mut headers = HashMap::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 {
            break;
        }
        head += h.len();
        if head > MAX_HEAD {
            bail!("head too large");
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if len > MAX_BODY {
        bail!("body too large");
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    Ok(Req {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn respond(c: &mut TcpStream, status: &str, ctype: &str, extra: &[(&str, String)], body: &[u8]) {
    let mut h = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'none'\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra {
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    h.push_str("\r\n");
    let _ = c.write_all(h.as_bytes());
    let _ = c.write_all(body);
    let _ = c.flush();
}

fn query_param(q: &str, key: &str) -> Option<String> {
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| percent_decode(v))
    })
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match (hex(b[i + 1]), hex(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h * 16 + l);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Server {
    fn has_cookie(&self, r: &Req) -> bool {
        let want = format!("mydm_store={}", self.session);
        r.headers.get("cookie").is_some_and(|c| {
            c.split(';')
                .any(|p| mdm_core::secrets::constant_time_eq(p.trim().as_bytes(), want.as_bytes()))
        })
    }

    fn serve(&self, mut c: TcpStream) -> Result<()> {
        let r = read_request(&mut c)?;
        // Only this server's own address: a page on another name can't reach it through DNS.
        if r.headers.get("host").map(String::as_str) != Some(&format!("127.0.0.1:{}", self.port)) {
            respond(&mut c, "421 Misdirected Request", "text/plain", &[], b"");
            return Ok(());
        }
        *self.last_used.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        if r.method == "GET" {
            if let Some(launch) = r.path.strip_prefix("/open/") {
                let target = {
                    let mut l = self.launches.lock().unwrap_or_else(|e| e.into_inner());
                    l.remove(launch)
                        .filter(|(at, _)| at.elapsed() < LAUNCH_VALID)
                        .map(|(_, t)| t)
                };
                let Some(target) = target else {
                    respond(
                        &mut c,
                        "403 Forbidden",
                        "text/plain; charset=utf-8",
                        &[],
                        mdm_ui_core::i18n::tr("Open the App Store from the MyDM icon.").as_bytes(),
                    );
                    return Ok(());
                };
                respond(
                    &mut c,
                    "303 See Other",
                    "text/plain",
                    &[
                        ("Location", target),
                        (
                            "Set-Cookie",
                            format!(
                                "mydm_store={}; HttpOnly; SameSite=Strict; Path=/",
                                self.session
                            ),
                        ),
                    ],
                    b"",
                );
                return Ok(());
            }
        }
        if !self.has_cookie(&r) {
            respond(
                &mut c,
                "403 Forbidden",
                "text/plain; charset=utf-8",
                &[],
                mdm_ui_core::i18n::tr("Open the App Store from the MyDM icon.").as_bytes(),
            );
            return Ok(());
        }
        match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/") => {
                let lang = mdm_ui_core::i18n::language();
                let page = PAGE.replace("{lang}", &lang);
                respond(
                    &mut c,
                    "200 OK",
                    "text/html; charset=utf-8",
                    &[],
                    page.as_bytes(),
                )
            }
            ("GET", "/info") => {
                let lang = mdm_ui_core::i18n::language();
                let page = INFO_PAGE.replace("{lang}", &lang);
                respond(
                    &mut c,
                    "200 OK",
                    "text/html; charset=utf-8",
                    &[],
                    page.as_bytes(),
                )
            }
            ("GET", "/info.js") => respond(
                &mut c,
                "200 OK",
                "text/javascript; charset=utf-8",
                &[],
                INFO_SCRIPT.as_bytes(),
            ),
            ("GET", "/info.css") => respond(
                &mut c,
                "200 OK",
                "text/css; charset=utf-8",
                &[],
                INFO_STYLE.as_bytes(),
            ),
            // The window's content: names and counts only (`mdm_ui_core::info`).
            ("GET", "/api/info") => {
                let body = serde_json::to_vec(&crate::info::collect()).unwrap_or_default();
                respond(&mut c, "200 OK", "application/json", &[], &body)
            }
            ("GET", "/store.js") => respond(
                &mut c,
                "200 OK",
                "text/javascript; charset=utf-8",
                &[],
                SCRIPT.as_bytes(),
            ),
            ("GET", "/store.css") => respond(
                &mut c,
                "200 OK",
                "text/css; charset=utf-8",
                &[],
                STYLE.as_bytes(),
            ),
            ("GET", "/logo-light.png") => respond(&mut c, "200 OK", "image/png", &[], LOGO_LIGHT),
            ("GET", "/logo-dark.png") => respond(&mut c, "200 OK", "image/png", &[], LOGO_DARK),
            ("GET", "/api/strings") => respond(
                &mut c,
                "200 OK",
                "application/json",
                &[],
                Value::Object(mdm_ui_core::store::strings())
                    .to_string()
                    .as_bytes(),
            ),
            // MyDM's own bundled icons (mdm_core::store_icons), by set and kind, or category and name: no
            // agent call, only names the table knows (anything else gives the general apps icon).
            ("GET", "/api/glyph") => {
                let set = query_param(&r.query, "set").unwrap_or_default();
                let kind = match query_param(&r.query, "category") {
                    Some(c) => {
                        let name = query_param(&r.query, "name").unwrap_or_default();
                        mdm_core::store_icons::picture_for_app(&name, Some(&c)).id()
                    }
                    None => query_param(&r.query, "kind").unwrap_or_default(),
                };
                let (ty, bytes) = kind_icon(&kind, &set);
                respond(
                    &mut c,
                    "200 OK",
                    &ty,
                    &[("Cache-Control", "private, max-age=600".into())],
                    &bytes,
                )
            }
            ("GET", "/api/check") => {
                let l = json!(mdm_ui_core::refresh::current()).to_string();
                respond(&mut c, "200 OK", "application/json", &[], l.as_bytes())
            }
            ("GET", "/api/icon") => {
                let id = query_param(&r.query, "id").unwrap_or_default();
                let mut req = request(Op::StoreIcon);
                req.id = Some(id);
                match call(req).ok().and_then(|a| a.icon) {
                    Some(i) => {
                        let bytes = base64_decode(&i.data);
                        respond(
                            &mut c,
                            "200 OK",
                            &i.media_type,
                            &[("Cache-Control", "private, max-age=3600".into())],
                            &bytes,
                        )
                    }
                    None => respond(&mut c, "404 Not Found", "text/plain", &[], b""),
                }
            }
            ("POST", p) if p.starts_with("/api/") => {
                if r.headers.get("x-mydm-store").map(String::as_str) != Some("1") {
                    respond(&mut c, "403 Forbidden", "text/plain", &[], b"");
                    return Ok(());
                }
                // Refresh and Sync now: the page follows it with GET /api/check.
                if p == "/api/check" {
                    let l = json!(crate::info::check()).to_string();
                    respond(&mut c, "200 OK", "application/json", &[], l.as_bytes());
                    return Ok(());
                }
                let body: Value = serde_json::from_slice(&r.body).unwrap_or(json!({}));
                // A switch of the information page: one part on or off (`info::choose`).
                if p == "/api/choose" {
                    let ok = match (body["part"].as_str(), body["on"].as_bool()) {
                        (Some(part), Some(on)) => {
                            crate::info::choose(&mdm_ui_core::info::choose_action(
                                part,
                                on,
                                body["here"].as_bool().unwrap_or(false),
                            ))
                        }
                        _ => false,
                    };
                    respond(
                        &mut c,
                        if ok { "200 OK" } else { "400 Bad Request" },
                        "application/json",
                        &[],
                        b"{}",
                    );
                    return Ok(());
                }
                let answer = self.api(&p["/api/".len()..], &body);
                respond(
                    &mut c,
                    "200 OK",
                    "application/json",
                    &[],
                    answer.to_string().as_bytes(),
                )
            }
            _ => respond(&mut c, "404 Not Found", "text/plain", &[], b""),
        }
        Ok(())
    }

    /// One call from the page, as one agent request of a fixed shape. The answer is the agent's
    /// (`{"error": {...}}` when it refused).
    fn api(&self, op: &str, b: &Value) -> Value {
        let Some(req) = shape(op, b) else {
            return json!({"error": {"code": "bad_request", "message": "unknown call"}});
        };
        // Both start installs: the tray shows that something installs.
        let installing = matches!(req.op, Op::InstallApp | Op::InstallUpdates);
        match call(req) {
            Ok(a) => {
                if installing && a.error.is_none() && a.asked != Some(0) {
                    if let Some(t) = self.cmds.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                        let _ = t.send(Cmd::Installing);
                    }
                }
                let mut v = serde_json::to_value(&a).unwrap_or(json!({}));
                // What an install does now, in the words every window uses.
                for (i, app) in a.store.iter().flat_map(|s| s.apps.iter().enumerate()) {
                    if app.state == StoreState::Installing {
                        let s = mdm_ui_core::step::of(app, &crate::progress::size);
                        v["store"]["apps"][i]["step"] =
                            json!({"line": s.full(), "button": s.button, "percent": s.percent});
                    }
                }
                v
            }
            Err(_) => json!({"error": {"code": "unreachable",
                "message": mdm_ui_core::i18n::tr("The store can't reach the MyDM agent.")}}),
        }
    }
}

/// The agent request for one call of the page, `None` for a call this server doesn't know. Only
/// these shapes: whatever else the page sends is dropped, so it can ask for nothing the tray can't.
fn shape(op: &str, b: &Value) -> Option<mdm_core::local::Request> {
    let text = |k: &str, max: usize| {
        b[k].as_str().map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(max)
                .collect::<String>()
        })
    };
    let num = |k: &str| b[k].as_u64().map(|n| n.min(u32::MAX as u64) as u32);
    let req = match op {
        "list" => {
            let mut r = request(Op::StoreList);
            r.query = text("query", mdm_core::store::MAX_QUERY);
            r.category = if b["category"] == mdm_core::store::NO_CATEGORY {
                Some(mdm_core::store::NO_CATEGORY.into())
            } else {
                text("category", 60).filter(|c| !c.is_empty())
            };
            r.filter = serde_json::from_value::<StoreFilter>(b["filter"].clone()).ok();
            r.offset = num("offset");
            r.limit = num("limit");
            r
        }
        "history" => {
            let mut r = request(Op::StoreHistory);
            r.query = text("query", mdm_core::store::MAX_QUERY);
            r.offset = num("offset");
            r.limit = num("limit");
            r
        }
        "catalog" => {
            let mut r = request(Op::StoreCatalog);
            r.query = text("query", mdm_core::store::MAX_QUERY);
            r.offset = num("offset");
            r.limit = num("limit");
            r
        }
        "install" => {
            let mut r = request(Op::InstallApp);
            r.id = text("id", 200);
            r
        }
        // Install all updates: nothing from the page goes with it; the agent decides which
        // updates count (docs/design/store-update-all.md).
        "install_updates" => request(Op::InstallUpdates),
        "restart" => {
            let mut r = request(Op::RestartNow);
            r.others_ok = b["others_ok"].as_bool().unwrap_or(false);
            r
        }
        "request" => {
            let mut r = request(Op::StoreRequest);
            r.package = b["feed_id"]
                .as_str()
                .and_then(|f| f.parse().ok())
                .zip(text("package_id", 200))
                .map(|(feed_id, package_id)| PackageRef {
                    feed_id,
                    package_id,
                });
            r.reason = text("reason", mdm_core::store::MAX_REASON);
            r
        }
        _ => return None,
    };
    Some(req)
}

/// An icon by kind: the group's own picture when the policy has one (`store_icon` with id
/// `kind:<name>`, which also picks the set), else the bundled picture of `set`. Older agents
/// answer nothing, and an unreachable agent gives the bundled one.
pub(crate) fn kind_icon(kind: &str, set: &str) -> (String, Vec<u8>) {
    let picture = mdm_core::store_icons::Picture::parse(kind).unwrap_or("apps".into());
    let mut req = request(Op::StoreIcon);
    req.id = Some(format!("kind:{}", picture.id()));
    if let Some(i) = call(req).ok().and_then(|a| a.icon) {
        let bytes = base64_decode(&i.data);
        if !bytes.is_empty() {
            return (i.media_type, bytes);
        }
    }
    (
        "image/png".into(),
        mdm_core::store_icons::png_in(set, picture.kind).to_vec(),
    )
}

/// A request to fill in; the major is set by [`call`].
fn request(op: Op) -> mdm_core::local::Request {
    let mut r = mdm_core::local::Request::new(1, op);
    // The Linux desktop, so the automatic icon set matches it (GNOME, KDE, Xfce, ...).
    if cfg!(target_os = "linux") {
        r.desktop = std::env::var("XDG_CURRENT_DESKTOP")
            .ok()
            .filter(|d| !d.is_empty() && d.len() <= 64);
    }
    r
}

fn call(mut req: mdm_core::local::Request) -> Result<Response> {
    let mut c = mdm_ui_core::Client::connect()?;
    req.v = c.request(Op::Hello).v;
    c.send_req(req)
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_query_values() {
        assert_eq!(percent_decode("a%20b+c"), "a b c");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(query_param("x=1&id=7zip", "id").as_deref(), Some("7zip"));
    }

    #[test]
    fn calls_have_a_fixed_shape() {
        // Install all updates takes nothing from the page: an id, a filter or a package it sends
        // along is dropped.
        let r = shape(
            "install_updates",
            &json!({"id": "7zip", "filter": "all", "feed_id": "1", "package_id": "x", "others_ok": true}),
        )
        .expect("a known call");
        assert_eq!(r.op, Op::InstallUpdates);
        assert_eq!(r.id, None);
        assert_eq!(r.filter, None);
        assert_eq!(r.package, None);
        assert!(!r.others_ok);
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            serde_json::to_value(request(Op::InstallUpdates)).unwrap()
        );
        let r = shape("install", &json!({"id": "7zip"})).expect("a known call");
        assert_eq!((r.op, r.id.as_deref()), (Op::InstallApp, Some("7zip")));
        // Anything else is not a call.
        for op in [
            "install_updates ",
            "InstallUpdates",
            "sync_now",
            "restart_now",
            "",
        ] {
            assert!(shape(op, &json!({})).is_none(), "{op}");
        }
    }
}
