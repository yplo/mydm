// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The local socket for the user's apps (`agent_local@1`, `mdm_core::local`; PLAN.md, "Optional
//! settings view and app store", "How it works").
//!
//! The service listens on `/run/mdm/agent.sock` (Linux, mode 0666 in a root-owned 0755 directory)
//! or the named pipe `\\.\pipe\MyDM.Agent` (Windows: local clients only; SYSTEM and Administrators
//! full control, signed-in users read and write but may not create pipe instances, so no user can
//! squat the name while the service runs). Any local user may ask: the answers hold only this
//! device's status, never a secret. `sync_now` wakes the sync loop like an MQTT nudge (at most once
//! every 10 seconds). `install_app` asks for an app the held, verified policy offers in the app
//! store (`crate::appstore`); the agent installs it in its next round from the content store, as it
//! does required apps. Nothing here changes a setting or installs anything the policy doesn't offer.
//!
//! Temporary admin rights (`admin_status`, `admin_request`, `admin_end`; docs/contracts/v1.md §18)
//! act for the **calling** user only, named by the connection: the Unix peer uid
//! (`SO_PEERCRED`), or on Windows the named pipe client's token (`ImpersonateNamedPipeClient`,
//! read only, reverted at once). A request never names an account, so no user can ask for, or end,
//! someone else's rights. What is granted is decided by the signed policy and admins' signed
//! commands (`crate::admin_access`).
//!
//! `MDM_AGENT_SOCKET` overrides the socket path or pipe name (tests, lab runs).

use crate::admin_access::Caller;
use crate::state::{State, Store};
use crate::sys::Sys;
use anyhow::Result;
use mdm_core::local::{
    compliance_of, Hello, InstallAccepted, Op, Request, Response, SettingStatus, Status,
    SyncAccepted, UiOptions, MAX_LINE, VERSIONS,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Notify, Semaphore};

/// Minimum time between two `sync_now` requests that start a round.
const SYNC_NOW_EVERY: Duration = Duration::from_secs(10);
/// Connections served at once; more wait.
const MAX_CLIENTS: usize = 32;
/// Connections one caller (a uid, or a Windows session) may hold at once, so one user can't take
/// every slot and lock other users' trays out. A tray needs one; a few more cover `mdm-tray
/// --print`, `mdm-agent admin` and a dialog open at the same time.
const MAX_PER_CALLER: usize = 8;
/// A connection with no request for this long is closed.
const IDLE: Duration = Duration::from_secs(60);
/// Wait before serving again after the listener failed (e.g. the pipe name was taken).
const RETRY: Duration = Duration::from_secs(5);

/// What the socket shares with the run loop.
pub struct Local {
    pub dir: PathBuf,
    nudge: Arc<Notify>,
    syncing: AtomicBool,
    last_sync_now: Mutex<Option<Instant>>,
    sys: Arc<dyn Sys>,
    /// One startup PIN change at a time.
    pin_lock: Mutex<()>,
}

/// Open connections per caller (`MAX_PER_CALLER`).
#[derive(Default)]
struct Callers(Arc<Mutex<std::collections::HashMap<String, usize>>>);

/// One counted connection; dropping it frees the caller's place.
struct CallerSlot {
    callers: Arc<Mutex<std::collections::HashMap<String, usize>>>,
    caller: String,
}

impl Callers {
    /// A place for one more connection from `caller`, or None when it already holds the most.
    fn take(&self, caller: &str, max: usize) -> Option<CallerSlot> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(caller.to_string()).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(CallerSlot {
            callers: self.0.clone(),
            caller: caller.to_string(),
        })
    }
}

impl Drop for CallerSlot {
    fn drop(&mut self) {
        let mut m = self.callers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.caller) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.caller);
            }
        }
    }
}

/// Names the caller of one connection, once, when an admin operation first needs it.
pub type Identify<'a> = &'a mut dyn FnMut() -> Option<Caller>;

impl Local {
    pub fn new(dir: PathBuf, nudge: Arc<Notify>, sys: Arc<dyn Sys>) -> Arc<Local> {
        Arc::new(Local {
            dir,
            nudge,
            syncing: AtomicBool::new(false),
            last_sync_now: Mutex::new(None),
            sys,
            pin_lock: Mutex::new(()),
        })
    }

    pub fn set_syncing(&self, on: bool) {
        self.syncing.store(on, Ordering::SeqCst);
    }

    /// Answer one request line (tests: an unnamed local caller; admin operations can't name it).
    pub fn answer(&self, line: &str) -> Response {
        self.answer_as(line, "local", &mut || None)
    }

    /// Answer one request line from `caller` (`uid:<n>` on Linux, `session:<n>` on Windows),
    /// which is recorded with app store requests. `who` names the caller's account for the admin
    /// operations (called only when one needs it).
    pub fn answer_as(&self, line: &str, caller: &str, who: Identify) -> Response {
        let req: Request = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(_) => {
                // A newer client may send a request shape this build doesn't know; tell it which
                // majors are served when it at least names one.
                let v = serde_json::from_str::<serde_json::Value>(line)
                    .ok()
                    .and_then(|v| v.get("v").and_then(|v| v.as_u64()))
                    .unwrap_or(1) as u32;
                if !VERSIONS.contains(&v) {
                    return Response::error(VERSIONS[0], "version", "protocol major not served");
                }
                return Response::error(v, "bad_request", "not a request");
            }
        };
        if !VERSIONS.contains(&req.v) {
            return Response::error(VERSIONS[0], "version", "protocol major not served");
        }
        let v = req.v;
        match req.op {
            Op::Hello => Response {
                v,
                hello: Some(Hello {
                    versions: VERSIONS.to_vec(),
                    agent_version: crate::net::AGENT_VERSION.to_string(),
                }),
                ..Default::default()
            },
            Op::Status => Response {
                v,
                status: Some({
                    let mut s = self.status_for(caller);
                    if req.brief {
                        s.apps.clear();
                    }
                    s
                }),
                ..Default::default()
            },
            Op::StoreList => match self.store_list(&req) {
                Ok(p) => Response {
                    v,
                    store: Some(p),
                    ..Default::default()
                },
                Err(m) => Response::error(v, "unavailable", m),
            },
            Op::StoreIcon => match self.store_icon(req.id.as_deref().unwrap_or_default()) {
                Some((media_type, bytes)) => Response {
                    v,
                    icon: Some(mdm_core::local::AppIcon {
                        media_type,
                        data: base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            bytes,
                        ),
                    }),
                    ..Default::default()
                },
                None => Response::error(v, "not_found", "no icon for this app"),
            },
            // Answered by `answer_remote` (they need the server); reached only from tests.
            Op::StoreCatalog | Op::StoreRequest => {
                Response::error(v, "unsupported", "needs the server connection")
            }
            Op::RequestApproval => {
                let (sees_all, name) = caller_view(caller, who);
                match crate::app_control::request_approval(
                    &self.dir,
                    req.block_id.as_deref().unwrap_or_default(),
                    Some(caller),
                    name.as_deref(),
                    sees_all,
                    req.reason.as_deref(),
                    req.minutes,
                    chrono::Utc::now(),
                ) {
                    Ok(s) => {
                        // Tell the server now: the request reaches the console's queue.
                        self.nudge.notify_one();
                        Response {
                            v,
                            approval: Some(s),
                            ..Default::default()
                        }
                    }
                    Err(m) => Response::error(v, "refused", m),
                }
            }
            Op::SyncNow => Response {
                v,
                sync: Some(self.sync_now()),
                ..Default::default()
            },
            Op::AdminStatus
            | Op::AdminRequest
            | Op::AdminEnd
            | Op::AdminQueue
            | Op::AdminLaunched
            | Op::AdminPrompt => {
                let caller = who();
                let st = Store::new(self.dir.clone()).load().ok().flatten();
                let enrolled = st.is_some();
                let setting = st.as_ref().and_then(|st| {
                    crate::admin_access::setting(&crate::agent::held_merged(
                        st,
                        self.sys.platform(),
                    ))
                });
                let sys = self.sys.as_ref();
                let now = chrono::Utc::now();
                let r = match req.op {
                    Op::AdminStatus => Ok(crate::admin_access::status(
                        &self.dir,
                        sys,
                        caller.as_ref(),
                        setting.as_ref(),
                        enrolled,
                    )),
                    Op::AdminRequest => crate::admin_access::request(
                        &self.dir,
                        sys,
                        caller.as_ref(),
                        setting.as_ref(),
                        enrolled,
                        req.minutes,
                        req.reason.as_deref(),
                        now,
                    ),
                    Op::AdminLaunched => crate::admin_access::launched(
                        &self.dir,
                        sys,
                        caller.as_ref(),
                        setting.as_ref(),
                        enrolled,
                    ),
                    Op::AdminPrompt => crate::admin_access::prompt_request(
                        &self.dir,
                        sys,
                        caller.as_ref(),
                        setting.as_ref(),
                        enrolled,
                        req.minutes,
                        req.reason.as_deref(),
                        now,
                    ),
                    Op::AdminQueue => crate::admin_access::queue_command(
                        &self.dir,
                        sys,
                        caller.as_ref(),
                        setting.as_ref(),
                        enrolled,
                        req.command.as_deref().unwrap_or_default(),
                        req.cwd.as_deref(),
                    ),
                    _ => crate::admin_access::end(
                        &self.dir,
                        sys,
                        caller.as_ref(),
                        setting.as_ref(),
                        enrolled,
                        now,
                    ),
                };
                match r {
                    Ok(a) => {
                        if req.op != Op::AdminStatus {
                            // Tell the server now: the request reaches the console, the
                            // grant or removal the audit log.
                            self.nudge.notify_one();
                        }
                        if req.op == Op::AdminPrompt {
                            // Granted at once (auto-approve, or during a grant): start it now
                            // rather than at the next check.
                            let (dir, sys) = (self.dir.clone(), self.sys.clone());
                            std::thread::spawn(move || {
                                crate::admin_access::launch_due(&dir, sys.as_ref(), false)
                            });
                        }
                        Response {
                            v,
                            admin: Some(a),
                            ..Default::default()
                        }
                    }
                    Err(m) => Response::error(v, "refused", m),
                }
            }
            Op::InstallApp => match self.install_app(req.id.as_deref().unwrap_or_default(), caller)
            {
                Ok(a) => Response {
                    v,
                    install: Some(a),
                    ..Default::default()
                },
                Err(e) => Response::error(v, "not_offered", e),
            },
            Op::SetStartupPin => match self.set_startup_pin(
                req.pin.as_ref().map(|p| p.0.as_str()),
                req.passphrase.as_ref().map(|p| p.0.as_str()),
            ) {
                Ok(()) => Response {
                    v,
                    startup_pin_set: Some(true),
                    ..Default::default()
                },
                Err(m) => Response::error(v, "refused", m),
            },
            Op::Unknown => Response::error(v, "unsupported", "unknown operation"),
        }
    }

    /// `set_startup_pin` (docs/contracts/v1.md §22): only while the device's last round found
    /// that the held policy needs a PIN and none is set. The PIN goes straight to the OS.
    fn set_startup_pin(&self, pin: Option<&str>, passphrase: Option<&str>) -> Result<(), String> {
        let _one = self.pin_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(Some(st)) = Store::new(self.dir.clone()).load() else {
            return Err("this device is not enrolled".into());
        };
        if st.disk_pin_needed.is_none() && st.disk_luks_setup.is_none() {
            return Err("no startup PIN is needed on this device".into());
        }
        let merged = crate::agent::held_merged(&st, self.sys.platform());
        crate::disk_encryption::set_pin(self.sys.as_ref(), &merged, pin, passphrase)?;
        tracing::info!("startup PIN set by the user");
        // The next round records it (and reports the setting compliant).
        self.nudge.notify_one();
        Ok(())
    }

    fn install_app(&self, id: &str, caller: &str) -> Result<InstallAccepted, &'static str> {
        let Ok(Some(st)) = Store::new(self.dir.clone()).load() else {
            return Err("this device is not enrolled");
        };
        let merged = crate::agent::held_merged(&st, platform());
        if !ui_options(&merged).show_app_store {
            return Err("the app store is turned off on this device");
        }
        let new = crate::appstore::request(&self.dir, &merged, id, caller)?;
        if new {
            tracing::info!(app = id, by = caller, "app store install requested");
            // Same limit as sync_now: a burst of requests starts one round, the rest wait for it
            // (each id is recorded once, so requests stay as few as the store's apps).
            let mut last = self.last_sync_now.lock().unwrap_or_else(|e| e.into_inner());
            if !last.is_some_and(|t| t.elapsed() < SYNC_NOW_EVERY) {
                *last = Some(Instant::now());
                self.nudge.notify_one();
            }
        }
        Ok(InstallAccepted {
            queued: true,
            detail: (!new).then(|| "already asked for; installing".to_string()),
        })
    }

    /// The held policy, when enrolled.
    fn held(&self) -> Result<(State, mdm_core::policy::MergedPolicy), &'static str> {
        let Ok(Some(st)) = Store::new(self.dir.clone()).load() else {
            return Err("this device is not enrolled");
        };
        let merged = crate::agent::held_merged(&st, platform());
        Ok((st, merged))
    }

    /// `store_list`: one page of what the policy offers (crate::appstore, mdm_core::store).
    fn store_list(&self, req: &Request) -> Result<mdm_core::store::StorePage, &'static str> {
        let (st, merged) = self.held()?;
        let ui = ui_options(&merged);
        if !ui.show_app_store {
            return Err("the app store is turned off on this device");
        }
        let apps = crate::appstore::list(&st, &merged, &crate::appstore::load(&self.dir));
        let mut p = mdm_core::store::page(
            apps,
            req.query.as_deref().unwrap_or_default(),
            req.category.as_deref(),
            req.filter.unwrap_or_default(),
            req.offset.unwrap_or(0),
            mdm_core::store::page_size(req.limit),
        );
        p.unapproved_allowed = ui.store_show_unapproved;
        Ok(p)
    }

    fn store_icon(&self, id: &str) -> Option<(String, Vec<u8>)> {
        let (_, merged) = self.held().ok()?;
        crate::appstore::icon(&self.dir, &merged, id)
    }

    /// `store_catalog` and `store_request`: they ask the server, so they run on the async side
    /// of the connection. Only while the held policy lets this device list unapproved apps.
    pub async fn answer_remote(&self, req: &Request, account: Option<String>) -> Response {
        let v = req.v;
        let (st, merged) = match self.held() {
            Ok(x) => x,
            Err(m) => return Response::error(v, "unavailable", m),
        };
        let ui = ui_options(&merged);
        if !ui.show_app_store || !ui.store_show_unapproved {
            return Response::error(
                v,
                "not_offered",
                "unapproved apps aren't listed on this device",
            );
        }
        let client = match Store::new(self.dir.clone())
            .key_of(&st)
            .and_then(|k| crate::net::client_for(&st, k.as_deref()))
        {
            Ok(c) => c,
            Err(_) => return Response::error(v, "unavailable", "the server can't be reached"),
        };
        match req.op {
            Op::StoreCatalog => {
                let offered: std::collections::HashSet<String> =
                    crate::appstore::list(&st, &merged, &Default::default())
                        .into_iter()
                        .filter_map(|a| a.app_id)
                        .collect();
                match crate::appstore::catalog(
                    &client,
                    &mdm_core::store::clean_query(req.query.as_deref().unwrap_or_default()),
                    req.offset.unwrap_or(0),
                    mdm_core::store::page_size(req.limit),
                    &offered,
                )
                .await
                {
                    Ok(c) => Response {
                        v,
                        catalog: Some(c),
                        ..Default::default()
                    },
                    Err(e) => Response::error(v, "unavailable", e),
                }
            }
            Op::StoreRequest => {
                let Some(p) = req.package.clone() else {
                    return Response::error(v, "bad_request", "no package named");
                };
                let body = mdm_core::store::StoreRequest {
                    feed_id: p.feed_id,
                    package_id: p.package_id,
                    reason: req
                        .reason
                        .as_deref()
                        .map(|r| {
                            r.chars()
                                .filter(|c| !c.is_control())
                                .take(mdm_core::store::MAX_REASON)
                                .collect::<String>()
                        })
                        .filter(|r| !r.trim().is_empty()),
                    user: account,
                };
                match crate::appstore::send_request(&client, &body).await {
                    Ok(s) => {
                        tracing::info!(package = %body.package_id, "unapproved app requested");
                        Response {
                            v,
                            store_request: Some(s),
                            ..Default::default()
                        }
                    }
                    Err(e) => Response::error(v, "refused", e),
                }
            }
            _ => Response::error(v, "unsupported", "unknown operation"),
        }
    }

    fn sync_now(&self) -> SyncAccepted {
        if self.syncing.load(Ordering::SeqCst) {
            return SyncAccepted {
                started: false,
                detail: Some("a sync is already running".into()),
            };
        }
        let enrolled = matches!(Store::new(self.dir.clone()).load(), Ok(Some(_)));
        if !enrolled {
            return SyncAccepted {
                started: false,
                detail: Some("this device is not enrolled".into()),
            };
        }
        let mut last = self.last_sync_now.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < SYNC_NOW_EVERY) {
            return SyncAccepted {
                started: false,
                detail: Some("a sync was asked for moments ago".into()),
            };
        }
        *last = Some(Instant::now());
        self.nudge.notify_one();
        SyncAccepted {
            started: true,
            detail: None,
        }
    }

    pub fn status(&self) -> Status {
        self.status_for("local")
    }

    /// The status, with app control's recent blocks of this caller (`uid:<n>` on Linux,
    /// `session:<n>` on Windows; root sees every one).
    pub fn status_for(&self, caller: &str) -> Status {
        let mut s = self.status_plain();
        if s.enrolled {
            let list = crate::app_control::blocked_list(&self.dir, Some(caller), caller == "uid:0");
            if !list.styles.is_empty() || !list.items.is_empty() {
                s.blocked = Some(list);
            }
        }
        s
    }

    fn status_plain(&self) -> Status {
        let syncing = self.syncing.load(Ordering::SeqCst);
        match Store::new(self.dir.clone()).load() {
            Ok(Some(st)) => status_with(&st, syncing, &crate::appstore::load(&self.dir)),
            Ok(None) => Status {
                agent_version: crate::net::AGENT_VERSION.to_string(),
                syncing,
                ..Default::default()
            },
            Err(_) => Status {
                agent_version: crate::net::AGENT_VERSION.to_string(),
                syncing,
                last_error: Some("the agent's state can't be read".into()),
                ..Default::default()
            },
        }
    }
}

/// Whether the caller sees every user's blocks (root), and its account name for a request.
fn caller_view(caller: &str, who: Identify) -> (bool, Option<String>) {
    let name = who().map(|c| c.account.name);
    (caller == "uid:0", name)
}

/// The user-visible status: built field by field from the state, so nothing secret is copied.
fn platform() -> mdm_core::Platform {
    if cfg!(windows) {
        mdm_core::Platform::Windows
    } else {
        mdm_core::Platform::Linux
    }
}

pub fn status_of(st: &State, syncing: bool) -> Status {
    status_with(st, syncing, &crate::appstore::Requests::new())
}

/// The status, with the app store as the pending requests show it.
pub fn status_with(st: &State, syncing: bool, requests: &crate::appstore::Requests) -> Status {
    let merged = crate::agent::held_merged(st, platform());
    let ui = ui_options(&merged);
    let apps = if ui.show_app_store {
        crate::appstore::list(st, &merged, requests)
    } else {
        vec![]
    };
    let all: Vec<SettingStatus> = st
        .last_settings
        .iter()
        .map(|s| SettingStatus {
            setting_type: s.setting_type.clone(),
            id: s.id.clone(),
            state: s.state,
            // Plugin detail text only with show_settings "full", cut short, and never for the
            // credential vault plugins, whose errors may name accounts.
            detail: if ui.show_settings == "full" && !private_detail(&s.setting_type) {
                s.detail
                    .as_ref()
                    .map(|d| d.chars().filter(|c| !c.is_control()).take(160).collect())
            } else {
                None
            },
        })
        .collect();
    let compliance = compliance_of(true, &all, st.last_checked_at.is_some());
    Status {
        agent_version: crate::net::AGENT_VERSION.to_string(),
        enrolled: true,
        server: Some(st.server.clone()),
        device_id: Some(st.device_id.to_string()),
        groups: st.group_manifests.len() as u32,
        policy_revision: st
            .merged_sha256
            .as_deref()
            .map(|h| h.chars().take(12).collect()),
        last_sync: st.last_sync,
        last_error: st.last_error.clone(),
        syncing,
        compliance,
        checked_at: st.last_checked_at,
        settings: if ui.show_settings == "off" {
            vec![]
        } else {
            all
        },
        ui,
        apps,
        helpdesk: merged
            .settings
            .iter()
            .find(|s| s.setting.type_name() == "mdm.helpdesk")
            .and_then(|s| mdm_core::local::Helpdesk::from_value(&s.setting.value)),
        startup_pin: st
            .disk_pin_needed
            .map(|min_length| mdm_core::local::StartupPinNeeded {
                min_length,
                max_length: mdm_core::disk_encryption::PIN_MAX,
                pin: st.disk_luks_setup.unwrap_or(true),
                passphrase: st.disk_luks_setup.is_some(),
            }),
        // Filled per caller by `Local::status_for`.
        blocked: None,
    }
}

/// Setting types whose detail text never goes to the user's apps.
fn private_detail(setting_type: &str) -> bool {
    let base = setting_type.split('@').next().unwrap_or_default();
    matches!(base, "desktop.credential_rotation" | "windows.bitlocker")
}

/// `mdm.agent_ui@1` from the merged policy, with the schema's defaults.
fn ui_options(m: &mdm_core::policy::MergedPolicy) -> UiOptions {
    let mut o = UiOptions::default();
    let Some(v) = m
        .settings
        .iter()
        .find(|s| s.setting.type_name() == "mdm.agent_ui")
        .map(|s| &s.setting.value)
    else {
        return o;
    };
    if let Some(b) = v.get("show_sync_button").and_then(|v| v.as_bool()) {
        o.show_sync_button = b;
    }
    if let Some(s) = v.get("show_settings").and_then(|v| v.as_str()) {
        o.show_settings = s.to_string();
    }
    if let Some(b) = v.get("show_app_store").and_then(|v| v.as_bool()) {
        o.show_app_store = b;
    }
    if let Some(b) = v.get("store_show_unapproved").and_then(|v| v.as_bool()) {
        o.store_show_unapproved = b;
    }
    o.support_contact = v
        .get("support_contact")
        .and_then(|v| v.as_str())
        .map(|s| s.chars().take(200).collect());
    o
}

/// Serve one connection: a request per line, a response per line. `caller` is recorded with app
/// store requests; `identify` names the caller's account, at most once, after the first line was
/// read (Windows can only impersonate a pipe client after reading from it).
async fn conversation<S: AsyncRead + AsyncWrite + Unpin>(
    local: &Local,
    stream: S,
    caller: &str,
    mut identify: impl FnMut() -> Option<Caller>,
) {
    let mut account: Option<Option<Caller>> = None;
    let (r, mut w) = tokio::io::split(stream);
    let mut r = BufReader::new(r);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let read = tokio::time::timeout(IDLE, read_line(&mut r, &mut buf)).await;
        let line = match read {
            Ok(Ok(true)) => String::from_utf8_lossy(&buf).to_string(),
            _ => return, // closed, too long, error or idle
        };
        // The store's server calls run here, on the async side.
        if let Ok(req) = serde_json::from_str::<Request>(line.trim()) {
            if VERSIONS.contains(&req.v) && matches!(req.op, Op::StoreCatalog | Op::StoreRequest) {
                let name = if req.op == Op::StoreRequest {
                    account
                        .get_or_insert_with(&mut identify)
                        .clone()
                        .map(|c| c.account.name)
                } else {
                    None
                };
                let resp = local.answer_remote(&req, name).await;
                let mut out = match serde_json::to_vec(&resp) {
                    Ok(o) => o,
                    Err(_) => return,
                };
                out.push(b'\n');
                if w.write_all(&out).await.is_err() || w.flush().await.is_err() {
                    return;
                }
                continue;
            }
        }
        // Admin operations may run PowerShell or getent: keep the reactor free meanwhile. The
        // closure runs on this same thread, which Windows impersonation needs.
        let mut run = || {
            local.answer_as(line.trim(), caller, &mut || {
                account.get_or_insert_with(&mut identify).clone()
            })
        };
        let multi = tokio::runtime::Handle::current().runtime_flavor()
            == tokio::runtime::RuntimeFlavor::MultiThread;
        let resp = if multi {
            tokio::task::block_in_place(run)
        } else {
            run()
        };
        let mut out = match serde_json::to_vec(&resp) {
            Ok(o) => o,
            Err(_) => return,
        };
        out.push(b'\n');
        if w.write_all(&out).await.is_err() || w.flush().await.is_err() {
            return;
        }
    }
}

/// One line into `buf`, at most `MAX_LINE` bytes. False at end of stream; an error when too long.
async fn read_line<R: AsyncBufReadExt + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
) -> std::io::Result<bool> {
    loop {
        let chunk = r.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(false);
        }
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        buf.extend_from_slice(&chunk[..take]);
        r.consume(take);
        if buf.len() > MAX_LINE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "line too long",
            ));
        }
        if done {
            return Ok(true);
        }
    }
}

/// Where the socket is: `MDM_AGENT_SOCKET`, else the platform default.
pub fn address() -> String {
    std::env::var("MDM_AGENT_SOCKET")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if cfg!(windows) {
                mdm_core::local::PIPE_NAME.to_string()
            } else {
                mdm_core::local::SOCKET_PATH.to_string()
            }
        })
}

/// Serve until the process ends: the listener is set up again whenever it fails, so a client
/// can't stop the socket for everyone (e.g. by taking the pipe name while the service starts).
pub async fn serve(local: Arc<Local>) -> Result<()> {
    let addr = address();
    let mut wait = RETRY;
    loop {
        if let Err(e) = serve_at(local.clone(), addr.clone()).await {
            tracing::warn!(error = %format!("{e:#}"), "local socket failed; serving again shortly");
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(60));
    }
}

#[cfg(unix)]
pub async fn serve_at(local: Arc<Local>, path: String) -> Result<()> {
    use anyhow::Context;
    use std::os::unix::fs::PermissionsExt;
    let path = std::path::Path::new(&path);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        if path == std::path::Path::new(mdm_core::local::SOCKET_PATH) {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    tracing::info!(socket = %path.display(), "local socket listening");
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let callers = Callers::default();
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                // Per-connection errors (a client gone, out of descriptors): keep listening.
                tracing::debug!(error = %e, "local socket accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let uid = stream.peer_cred().ok().map(|c| c.uid());
        let caller = match uid {
            Some(u) => format!("uid:{u}"),
            None => "uid:unknown".to_string(),
        };
        let Some(place) = callers.take(&caller, MAX_PER_CALLER) else {
            tracing::debug!(caller = %caller, "local socket: too many connections from this caller");
            continue; // the stream and the slot are dropped: the connection closes
        };
        let local = local.clone();
        tokio::spawn(async move {
            let _place = place;
            let sys = local.sys.clone();
            conversation(&local, stream, &caller, move || {
                let uid = uid?;
                crate::admin_access::linux_caller(sys.as_ref(), uid)
                    .map_err(
                        |e| tracing::warn!(error = %format!("{e:#}"), uid, "naming a local client"),
                    )
                    .ok()
            })
            .await;
            drop(permit);
        });
    }
}

#[cfg(windows)]
pub async fn serve_at(local: Arc<Local>, name: String) -> Result<()> {
    let name = name.as_str();
    use anyhow::Context;
    use tokio::net::windows::named_pipe::ServerOptions;
    let sa = win::SecurityAttributes::for_pipe()?;
    let create = |first: bool| unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, sa.as_ptr())
    };
    let mut server = create(true).with_context(|| format!("creating the pipe {name}"))?;
    tracing::info!(pipe = name, "local pipe listening");
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let callers = Callers::default();
    loop {
        let permit = slots.clone().acquire_owned().await?;
        if let Err(e) = server.connect().await {
            // ERROR_NO_DATA and the like: the client left before we picked it up. Start a new
            // instance (a later create failure ends this listener and serve() sets it up again).
            tracing::debug!(error = %e, "local pipe connect failed");
            server = create(false)?;
            continue;
        }
        let client = server;
        server = create(false)?;
        let caller = win::client_session(&client);
        let Some(place) = callers.take(&caller, MAX_PER_CALLER) else {
            tracing::debug!(caller = %caller, "local pipe: too many connections from this session");
            continue; // the pipe instance and the slot are dropped: the connection closes
        };
        let local = local.clone();
        tokio::spawn(async move {
            let _place = place;
            use std::os::windows::io::AsRawHandle;
            let handle = client.as_raw_handle() as usize;
            conversation(&local, client, &caller, move || {
                // The pipe stays open for the whole conversation, so the handle is valid here.
                win::caller(handle as _)
                    .map_err(|e| tracing::warn!(error = %format!("{e:#}"), "naming a pipe client"))
                    .ok()
            })
            .await;
            drop(permit);
        });
    }
}

#[cfg(windows)]
pub(crate) mod win {
    use crate::admin_access::Caller;
    use anyhow::{bail, Result};
    use mdm_core::admin_access::Account;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, LookupAccountSidW, RevertToSelf, TokenGroups, TokenUser, PSID,
        SID_NAME_USE, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    /// The pipe client's account and groups, from its token: impersonate, open the thread token
    /// for reading, revert at once. A client running as SYSTEM that is Windows' own
    /// administrator prompt (`%SystemRoot%\System32\consent.exe`) speaks for the user signed in
    /// to its session: the caller is then that user, marked as coming from the prompt.
    pub fn caller(pipe: HANDLE) -> Result<Caller> {
        let c = pipe_client(pipe)?;
        if c.account.id != SYSTEM_SID {
            return Ok(c);
        }
        match consent_client(pipe) {
            Some(prompt) => {
                let mut u = session_user(prompt.session)?;
                u.prompt = Some(prompt);
                Ok(u)
            }
            None => Ok(c),
        }
    }

    const SYSTEM_SID: &str = "S-1-5-18";

    /// The pipe client is `consent.exe` from the system directory: its process id and session.
    fn consent_client(pipe: HANDLE) -> Option<crate::admin_access::PromptCaller> {
        use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
        use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        let mut pid = 0u32;
        if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 || pid == 0 {
            return None;
        }
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut n = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) };
        unsafe { CloseHandle(h) };
        if ok == 0 {
            return None;
        }
        let image = String::from_utf16_lossy(&buf[..n as usize]);
        let mut sysdir = [0u16; 512];
        let m = unsafe { GetSystemDirectoryW(sysdir.as_mut_ptr(), sysdir.len() as u32) } as usize;
        if m == 0 || m >= sysdir.len() {
            return None;
        }
        let want = format!("{}\\consent.exe", String::from_utf16_lossy(&sysdir[..m]));
        if !image.eq_ignore_ascii_case(&want) {
            return None;
        }
        let mut session = 0u32;
        if unsafe { ProcessIdToSessionId(pid, &mut session) } == 0 {
            return None;
        }
        Some(crate::admin_access::PromptCaller {
            consent_pid: pid,
            session,
        })
    }

    /// The user signed in to `session`, from their token.
    fn session_user(session: u32) -> Result<Caller> {
        use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
            bail!(
                "nobody is signed in to session {session}: {}",
                std::io::Error::last_os_error()
            );
        }
        let r = read_token(token);
        unsafe { CloseHandle(token) };
        r
    }

    fn pipe_client(pipe: HANDLE) -> Result<Caller> {
        let mut token: HANDLE = std::ptr::null_mut();
        unsafe {
            if ImpersonateNamedPipeClient(pipe) == 0 {
                bail!(
                    "ImpersonateNamedPipeClient failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
            let err = std::io::Error::last_os_error();
            // Back to the service's own identity before anything else.
            if RevertToSelf() == 0 {
                // Never carry on as the client.
                std::process::abort();
            }
            if opened == 0 {
                bail!("OpenThreadToken failed: {err}");
            }
        }
        let r = read_token(token);
        unsafe { CloseHandle(token) };
        r
    }

    /// The token information in a buffer that stays alive (and aligned) while it is read: the
    /// structures inside point into it (`TOKEN_USER.User.Sid` and the group SIDs).
    fn info(token: HANDLE, class: i32) -> Result<Vec<u64>> {
        let mut len = 0u32;
        unsafe { GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut len) };
        if len == 0 || len > 1 << 20 {
            bail!("GetTokenInformation: {}", std::io::Error::last_os_error());
        }
        // u64 elements keep the buffer aligned for the structures read from it.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        if unsafe {
            GetTokenInformation(token, class, buf.as_mut_ptr() as *mut c_void, len, &mut len)
        } == 0
        {
            bail!("GetTokenInformation: {}", std::io::Error::last_os_error());
        }
        Ok(buf)
    }

    fn sid_string(sid: PSID) -> Option<String> {
        let mut out: *mut u16 = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut out) } == 0 || out.is_null() {
            return None;
        }
        let s = unsafe {
            let mut n = 0;
            while *out.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(out, n))
        };
        unsafe { LocalFree(out as *mut c_void) };
        Some(s)
    }

    fn sid_name(sid: PSID) -> Option<String> {
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let (mut nl, mut dl) = (name.len() as u32, domain.len() as u32);
        let mut use_: SID_NAME_USE = 0;
        let ok = unsafe {
            LookupAccountSidW(
                std::ptr::null(),
                sid,
                name.as_mut_ptr(),
                &mut nl,
                domain.as_mut_ptr(),
                &mut dl,
                &mut use_,
            )
        };
        if ok == 0 {
            return None;
        }
        let n = String::from_utf16_lossy(&name[..nl as usize]);
        let d = String::from_utf16_lossy(&domain[..dl as usize]);
        Some(if d.is_empty() { n } else { format!("{d}\\{n}") })
    }

    fn read_token(token: HANDLE) -> Result<Caller> {
        let user = info(token, TokenUser)?;
        let tu = unsafe { &*(user.as_ptr() as *const TOKEN_USER) };
        let id = sid_string(tu.User.Sid).ok_or_else(|| anyhow::anyhow!("no user SID"))?;
        // The name lookup goes through LSA and can fail for a moment; the SID is what counts.
        let name = sid_name(tu.User.Sid)
            .or_else(|| {
                std::thread::sleep(std::time::Duration::from_millis(50));
                sid_name(tu.User.Sid)
            })
            .unwrap_or_else(|| id.clone());
        let mut groups = vec![];
        if let Ok(g) = info(token, TokenGroups) {
            let tg = unsafe { &*(g.as_ptr() as *const TOKEN_GROUPS) };
            let list =
                unsafe { std::slice::from_raw_parts(tg.Groups.as_ptr(), tg.GroupCount as usize) };
            for a in list.iter().take(1024) {
                if let Some(s) = sid_string(a.Sid) {
                    // Names only for groups the setting could name; the logon SID has none.
                    if let Some(n) = sid_name(a.Sid) {
                        groups.push(n);
                    }
                    groups.push(s);
                }
            }
        }
        Ok(Caller {
            account: Account { id, name },
            groups,
            prompt: None,
        })
    }
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    /// SYSTEM, Administrators and the pipe's owner: full control. Interactive users (console and
    /// Remote Desktop sign-ins; not network or service logons): FILE_GENERIC_READ |
    /// FILE_GENERIC_WRITE without FILE_CREATE_PIPE_INSTANCE (0x12019b), so they can talk to the
    /// service but can't serve the name themselves.
    const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)";

    /// The client's Windows session, recorded with its requests.
    pub fn client_session(p: &tokio::net::windows::named_pipe::NamedPipeServer) -> String {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Pipes::GetNamedPipeClientSessionId;
        let mut id = 0u32;
        if unsafe { GetNamedPipeClientSessionId(p.as_raw_handle() as _, &mut id) } != 0 {
            format!("session:{id}")
        } else {
            "session:unknown".to_string()
        }
    }

    pub struct SecurityAttributes {
        sa: Box<SECURITY_ATTRIBUTES>,
        sd: *mut c_void,
    }
    // The descriptor is only read after creation.
    unsafe impl Send for SecurityAttributes {}
    unsafe impl Sync for SecurityAttributes {}

    impl SecurityAttributes {
        pub fn for_pipe() -> Result<Self> {
            Self::with_sddl(SDDL)
        }
        /// A descriptor from SDDL, e.g. `D:P(A;;GA;;;SY)` for SYSTEM only (`crate::signin`).
        pub fn with_sddl(sddl: &str) -> Result<Self> {
            let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
            let mut sd: *mut c_void = std::ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                bail!("building the pipe's security descriptor failed");
            }
            Ok(SecurityAttributes {
                sa: Box::new(SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: sd,
                    bInheritHandle: 0,
                }),
                sd,
            })
        }
        pub fn as_ptr(&self) -> *mut c_void {
            &*self.sa as *const SECURITY_ATTRIBUTES as *mut c_void
        }
    }

    impl Drop for SecurityAttributes {
        fn drop(&mut self) {
            unsafe { LocalFree(self.sd) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_bad_input() {
        let l = Local::new(
            std::env::temp_dir().join("mdm-local-none"),
            Arc::new(Notify::new()),
            Arc::new(crate::sys::FakeSys::new(mdm_core::Platform::Windows)),
        );
        let r = l.answer(r#"{"v":9,"op":"status"}"#);
        let e = r.error.unwrap();
        assert_eq!(e.code, "version");
        assert_eq!(e.versions, VERSIONS);
        assert_eq!(l.answer("nonsense").error.unwrap().code, "bad_request");
        assert_eq!(
            l.answer(r#"{"v":1,"op":"later"}"#).error.unwrap().code,
            "unsupported"
        );
        let s = l.answer(r#"{"v":1,"op":"status"}"#).status.unwrap();
        assert!(!s.enrolled);
        let sync = l.answer(r#"{"v":1,"op":"sync_now"}"#).sync.unwrap();
        assert!(!sync.started);
        let e = l
            .answer(r#"{"v":1,"op":"install_app","id":"7zip"}"#)
            .error
            .unwrap();
        assert_eq!(e.code, "not_offered");
    }

    #[test]
    fn one_caller_cannot_take_every_slot() {
        let c = Callers::default();
        let held: Vec<_> = (0..3).map(|_| c.take("uid:1000", 3).unwrap()).collect();
        assert!(
            c.take("uid:1000", 3).is_none(),
            "a fourth connection is refused"
        );
        let other = c.take("uid:1001", 3);
        assert!(other.is_some(), "another user still gets in");
        drop(held);
        assert!(c.take("uid:1000", 3).is_some(), "places come back on close");
        drop(other);
        // Only callers with open connections are remembered.
        assert_eq!(c.0.lock().unwrap().len(), 0);
    }
}
