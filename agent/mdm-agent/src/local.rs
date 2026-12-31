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
//! does required apps. `install_updates` does the same for every update the policy leaves to the
//! person, through the same checks (docs/design/store-update-all.md). Nothing here changes a
//! setting or installs anything the policy doesn't offer.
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
    SyncAccepted, SyncRefused, UiOptions, MAX_LINE, VERSIONS,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Notify, Semaphore};

/// Minimum time between two `sync_now` requests that start a round.
const SYNC_NOW_EVERY: Duration = Duration::from_secs(10);
/// Minimum time between two `network_check` runs a person starts.
const NETCHECK_EVERY: Duration = Duration::from_secs(60);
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
    /// The number of the round that somebody last asked for (`round_status`).
    asked_round: AtomicU64,
    sys: Arc<dyn Sys>,
    /// One startup PIN change at a time.
    pin_lock: Mutex<()>,
    /// One password change at a time.
    password_lock: tokio::sync::Mutex<()>,
    /// `network_check` asked for and not started yet (`Some(recover)`), taken by the run loop.
    netcheck_wanted: Mutex<Option<bool>>,
    netcheck_running: AtomicBool,
    last_netcheck: Mutex<Option<Instant>>,
    /// The apps' descriptions are being asked for (crate::store_details).
    describing: Arc<AtomicBool>,
}

/// How long opening the store waits for the descriptions of new apps, and how long asking takes.
const DESCRIBE_WAIT: Duration = Duration::from_secs(3);
const DESCRIBE_LONGEST: Duration = Duration::from_secs(60);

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
            asked_round: AtomicU64::new(0),
            sys,
            pin_lock: Mutex::new(()),
            password_lock: tokio::sync::Mutex::new(()),
            netcheck_wanted: Mutex::new(None),
            netcheck_running: AtomicBool::new(false),
            last_netcheck: Mutex::new(None),
            describing: Default::default(),
        })
    }

    /// The run loop takes a waiting `network_check` (its `recover`) and marks it running.
    pub fn take_network_check(&self) -> Option<bool> {
        let r = self
            .netcheck_wanted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if r.is_some() {
            self.netcheck_running.store(true, Ordering::SeqCst);
        }
        r
    }

    pub fn network_check_done(&self) {
        self.netcheck_running.store(false, Ordering::SeqCst);
    }

    fn network_check(&self, recover: bool) -> SyncAccepted {
        if !matches!(Store::new(self.dir.clone()).load(), Ok(Some(_))) {
            return SyncAccepted {
                started: false,
                detail: Some("this device is not enrolled".into()),
                ..Default::default()
            };
        }
        if self.netcheck_running.load(Ordering::SeqCst) {
            return SyncAccepted {
                started: false,
                detail: Some("the troubleshooter is already running".into()),
                ..Default::default()
            };
        }
        let mut last = self.last_netcheck.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < NETCHECK_EVERY) {
            return SyncAccepted {
                started: false,
                detail: Some("the troubleshooter ran moments ago".into()),
                ..Default::default()
            };
        }
        *last = Some(Instant::now());
        *self
            .netcheck_wanted
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(recover);
        self.nudge.notify_one();
        SyncAccepted {
            started: true,
            ..Default::default()
        }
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
                    // Only for a client that shows it (contract §56.6); the service counts on it.
                    if req.prompts {
                        crate::install_prompts::tray_seen(caller);
                        s.prompt = crate::install_prompts::prompt_for(
                            &self.dir,
                            self.sys.as_ref(),
                            caller,
                            chrono::Utc::now(),
                        );
                    }
                    // Messages from IT for this caller (contract §60), only to a client that
                    // shows them. A message for an account goes only to that account, named
                    // from the connection.
                    if req.notifies {
                        crate::user_messages::tray_seen(caller);
                        let account = if crate::user_messages::any_for_an_account(&self.dir) {
                            who().map(|c| c.account.name)
                        } else {
                            None
                        };
                        s.messages = crate::user_messages::pending_for(
                            &self.dir,
                            caller,
                            account.as_deref(),
                        );
                    }
                    // Only where MyDM sign-in made an account is the caller named at all.
                    if s.enrolled && !crate::signin::load_accounts(&self.dir).is_empty() {
                        s.password_change = who()
                            .and_then(|c| crate::signin::created_for(&self.dir, &c.account.name))
                            // A work account has no MyDM password to change.
                            .filter(|c| !c.work_account)
                            .map(|c| mdm_core::local::PasswordChange {
                                username: c.username,
                            });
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
            Op::StoreHistory => match self.store_history(&req) {
                Ok(p) => Response {
                    v,
                    history: Some(p),
                    ..Default::default()
                },
                Err(m) => Response::error(v, "unavailable", m),
            },
            Op::StoreIcon => match self.store_icon(
                req.id.as_deref().unwrap_or_default(),
                req.desktop.as_deref(),
            ) {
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
            Op::StoreCatalog | Op::StoreRequest | Op::RemovalRequest | Op::RemovalWithdraw => {
                Response::error(v, "unsupported", "needs the server connection")
            }
            // Relayed by `handle` (crate::usersync); reached only from tests.
            Op::UsersyncStatus
            | Op::UsersyncLink
            | Op::UsersyncUnlink
            | Op::UsersyncGetVault
            | Op::UsersyncPutVault
            | Op::UsersyncReset
            | Op::UsersyncPull
            | Op::UsersyncPush
            | Op::UsersyncWait
            | Op::UsersyncSetAccountPicture => {
                Response::error(v, "unsupported", "needs the server connection")
            }
            Op::StartElevated => {
                // Who asks comes from the connection: its session and its account. The request
                // names only the program (docs/design/app-elevation.md).
                let session = caller
                    .strip_prefix("session:")
                    .and_then(|s| s.parse::<u32>().ok());
                let (Some(session), Some(who)) = (session, who()) else {
                    return Response::error(
                        v,
                        "refused",
                        "only a person signed in to Windows can ask",
                    );
                };
                let Some(program) = req.program.as_deref().filter(|p| p.len() <= 1024) else {
                    return Response::error(v, "bad", "`program` names the program's full path");
                };
                let Some(st) = Store::new(self.dir.clone()).load().ok().flatten() else {
                    return Response::error(v, "refused", "this device isn't enrolled");
                };
                let merged = crate::agent::held_merged(&st, self.sys.platform());
                match crate::app_elevation::start(
                    self.sys.as_ref(),
                    &self.dir,
                    &merged,
                    session,
                    &who,
                    program,
                ) {
                    Ok(pid) => Response {
                        v,
                        started: Some(pid),
                        ..Default::default()
                    },
                    Err(m) => Response::error(v, "refused", m),
                }
            }
            Op::NetworkCheck => Response {
                v,
                network_check: Some(self.network_check(req.recover)),
                ..Default::default()
            },
            Op::RequestApproval => {
                let (sees_all, name) = caller_view(caller, who);
                let block_id = req.block_id.as_deref().unwrap_or_default();
                let ask = if crate::usb_control::owns_block(&self.dir, block_id) {
                    crate::usb_control::request_approval
                } else {
                    crate::app_control::request_approval
                };
                match ask(
                    &self.dir,
                    block_id,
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
            Op::InstallUpdates => match self.install_updates(caller) {
                Ok(n) => Response {
                    v,
                    asked: Some(n),
                    ..Default::default()
                },
                Err(e) => Response::error(v, "not_offered", e),
            },
            Op::RestartNow => {
                match crate::store_restart::restart_now(
                    &self.dir,
                    self.sys.as_ref(),
                    caller,
                    req.others_ok,
                ) {
                    Ok(()) => Response {
                        v,
                        ..Default::default()
                    },
                    Err((code, text)) => Response::error(v, code, text),
                }
            }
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
            Op::FactorList => {
                let Some(c) = who() else {
                    return Response::error(v, "refused", "the caller's account can't be named");
                };
                let (_, merged) = match self.held() {
                    Ok(x) => x,
                    Err(m) => return Response::error(v, "unavailable", m),
                };
                let sys = self.sys.as_ref();
                let account = crate::signin_factors::factor_account(
                    sys.platform(),
                    &c.account.name,
                    &computer_name(),
                );
                Response {
                    v,
                    factors: Some(crate::signin_factors::my_factors(
                        sys,
                        &self.dir,
                        &merged,
                        &account,
                        crate::clock::now(),
                    )),
                    ..Default::default()
                }
            }
            // Answered by `answer_factor` (they need the server); reached only from tests.
            Op::FactorStart | Op::FactorConfirm | Op::FactorRemove => {
                Response::error(v, "unsupported", "needs the server connection")
            }
            // Answered by `answer_sso` (they need the server); reached only from tests.
            Op::SsoStatus | Op::SsoCertificate | Op::SsoSignin | Op::SsoSignout => {
                Response::error(v, "unsupported", "needs the server connection")
            }
            Op::PromptAnswer => {
                let r = crate::install_prompts::answer(
                    &self.dir,
                    self.sys.as_ref(),
                    caller,
                    &crate::install_prompts::Answer {
                        id: req.id.as_deref().unwrap_or_default(),
                        answer: req.answer.as_deref().unwrap_or_default(),
                        later: req.later.as_deref(),
                        others_ok: req.others_ok,
                        by: who().map(|c| c.account.name),
                    },
                    chrono::Utc::now(),
                );
                match r {
                    Ok(()) => {
                        // Carried out by a round, right away.
                        self.nudge.notify_one();
                        Response {
                            v,
                            ..Default::default()
                        }
                    }
                    Err((code, text)) => Response::error(v, code, text),
                }
            }
            Op::MessageShown => {
                if let Some(id) = req.id.as_deref() {
                    crate::user_messages::shown(&self.dir, caller, id);
                }
                Response {
                    v,
                    ..Default::default()
                }
            }
            Op::Activity => {
                if let Some(a) = &req.activity {
                    crate::schedule::report(caller, a);
                }
                Response {
                    v,
                    ..Default::default()
                }
            }
            Op::DrivesReport => {
                if let Some(d) = &req.drives {
                    crate::plugins::mapped_drives::report(caller, d);
                }
                Response {
                    v,
                    ..Default::default()
                }
            }
            Op::ChangeStartupPin => match self.change_startup_pin(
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
            // Asks the server: answered on the async side (`conversation`).
            Op::ChangePassword => Response::error(v, "unavailable", "the server can't be reached"),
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

    /// `change_startup_pin` (docs/contracts/v1.md §22): only while the last round found a PIN set
    /// that the policy lets the user change. The PIN (and on Linux the passphrase) go straight to
    /// the OS.
    fn change_startup_pin(
        &self,
        pin: Option<&str>,
        passphrase: Option<&str>,
    ) -> Result<(), String> {
        let _one = self.pin_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(Some(st)) = Store::new(self.dir.clone()).load() else {
            return Err("this device is not enrolled".into());
        };
        if st.disk_pin_change.is_none() {
            return Err("the startup PIN can't be changed on this device".into());
        }
        let merged = crate::agent::held_merged(&st, self.sys.platform());
        crate::disk_encryption::change_pin(self.sys.as_ref(), &merged, pin, passphrase)?;
        tracing::info!("startup PIN changed by the user");
        self.nudge.notify_one();
        Ok(())
    }

    /// `change_password` (docs/contracts/v1.md §19, 5 Dec 2026): the caller's account, named by
    /// the connection, must be one MyDM sign-in made; the server checks the current password.
    pub async fn change_password(&self, req: &Request, account: Option<String>) -> Response {
        let v = req.v;
        let Some(created) = account
            .as_deref()
            .and_then(|a| crate::signin::created_for(&self.dir, a))
            .filter(|c| !c.work_account)
        else {
            return Response::error(
                v,
                "not_allowed",
                "this account's password is changed in the system's own settings",
            );
        };
        let (Some(old), Some(new)) = (req.password.as_ref(), req.new_password.as_ref()) else {
            return Response::error(
                v,
                "bad_request",
                "the current and the new password are needed",
            );
        };
        if new.0.is_empty() || new.0.len() > 256 || new.0.chars().any(char::is_control) {
            return Response::error(v, "password_rejected", "that password can't be used");
        }
        let store = Store::new(self.dir.clone());
        let Ok(Some(st)) = store.load() else {
            return Response::error(v, "unavailable", "this device is not enrolled");
        };
        let _one = self.password_lock.lock().await;
        use crate::signin::PasswordOutcome;
        use mdm_core::user_signin::SigninResult as R;
        match crate::signin::change_password_of(
            &store,
            self.sys.as_ref(),
            &st,
            &created,
            &old.0,
            &new.0,
        )
        .await
        {
            Ok(PasswordOutcome::Answer(a)) => {
                let (code, text) = match a.result {
                    R::Ok => {
                        tracing::info!("MyDM password changed by the user");
                        return Response {
                            v,
                            password_changed: Some(true),
                            ..Default::default()
                        };
                    }
                    R::BadCredentials | R::MustChange => {
                        ("bad_credentials", "the current password is wrong")
                    }
                    R::Locked => ("locked", "too many tries; wait and try again"),
                    R::PasswordRejected => ("password_rejected", "that password can't be used"),
                    R::NotAllowed => (
                        "not_allowed",
                        "your account may not change its password here",
                    ),
                    R::Unknown => ("refused", "the password couldn't be changed"),
                };
                let mut r = Response::error(v, code, a.message.as_deref().unwrap_or(text));
                r.password_min_length = a.password_min_length;
                r.retry_after_secs = a.retry_after_secs;
                r
            }
            Ok(PasswordOutcome::Offline) => Response::error(
                v,
                "unavailable",
                "your password can only be changed while the device is connected",
            ),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "password change failed");
                Response::error(
                    v,
                    "refused",
                    "the password couldn't be changed; try again later",
                )
            }
        }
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
            self.nudge_soon();
        }
        Ok(InstallAccepted {
            queued: true,
            detail: (!new).then(|| "already asked for; installing".to_string()),
        })
    }

    /// `install_updates`: ask for every update the policy leaves to the person, each as
    /// `install_app` would (docs/design/store-update-all.md). The agent decides which count, over
    /// the whole list ([`mdm_core::store::waits_for_person`]); one that stopped waiting in between
    /// is skipped, not an error. Answers how many were asked for.
    fn install_updates(&self, caller: &str) -> Result<u32, &'static str> {
        let (st, merged) = self.held()?;
        if !ui_options(&merged).show_app_store {
            return Err("the app store is turned off on this device");
        }
        let mut asked = 0;
        for a in self
            .store_apps(&st, &merged)
            .iter()
            .filter(|a| mdm_core::store::waits_for_person(a))
        {
            // The same check as `install_app`: only what the held policy lets people ask for.
            if crate::appstore::request(&self.dir, &merged, &a.id, caller) == Ok(true) {
                tracing::info!(app = %a.id, by = caller, "app store update requested");
                asked += 1;
            }
        }
        if asked > 0 {
            self.nudge_soon();
        }
        Ok(asked)
    }

    /// The held policy, when enrolled.
    fn held(&self) -> Result<(State, mdm_core::policy::MergedPolicy), &'static str> {
        let Ok(Some(st)) = Store::new(self.dir.clone()).load() else {
            return Err("this device is not enrolled");
        };
        let merged = crate::agent::held_merged(&st, platform());
        Ok((st, merged))
    }

    /// `factor_start`, `factor_confirm`, `factor_remove` (contract §35.7): changes to the
    /// caller's own second factors, through the server. The account comes from the connection,
    /// never from the request; adding and removing need the account's password first.
    pub async fn answer_factor(&self, req: &Request, caller: Option<Caller>) -> Response {
        use crate::signin_factors as sfs;
        use mdm_core::signin_factor::{Kind, Mode};
        let v = req.v;
        let Some(c) = caller else {
            return Response::error(v, "refused", "the caller's account can't be named");
        };
        let (st, merged) = match self.held() {
            Ok(x) => x,
            Err(m) => return Response::error(v, "unavailable", m),
        };
        let Some(setting) = sfs::setting_of(&merged).filter(|s| s.mode != Mode::Off) else {
            return Response::error(
                v,
                "not_offered",
                "sign-in factors aren't turned on for this device",
            );
        };
        let sys = self.sys.as_ref();
        let account = sfs::factor_account(sys.platform(), &c.account.name, &computer_name());
        let password = req.password.as_ref().map(|p| p.0.as_str()).unwrap_or("");
        let factor_id = req
            .factor_id
            .as_deref()
            .and_then(|s| s.parse::<uuid::Uuid>().ok());
        if matches!(req.op, Op::FactorStart | Op::FactorRemove) {
            if let Err(m) = sfs::password_ok(&self.dir, sys, &account, password) {
                return Response::error(v, "refused", m);
            }
        }
        let client = match Store::new(self.dir.clone())
            .key_of(&st)
            .and_then(|k| crate::net::client_for(&st, k.as_deref()))
        {
            Ok(c) => c,
            Err(_) => return Response::error(v, "unavailable", "the server can't be reached"),
        };
        let unreachable = |e: anyhow::Error| {
            tracing::warn!(error = %format!("{e:#}"), "sign-in factor change failed");
            Response::error(
                v,
                "unavailable",
                "the server can't be reached or refused the change",
            )
        };
        match req.op {
            Op::FactorStart => {
                let serial: Option<String> = req
                    .serial
                    .as_deref()
                    .map(|s| {
                        s.trim()
                            .chars()
                            .filter(|c| !c.is_control())
                            .take(64)
                            .collect()
                    })
                    .filter(|s: &String| !s.is_empty());
                let kind = req.factor_kind.unwrap_or(Kind::Totp);
                if kind == Kind::SecurityKey && serial.is_none() {
                    if !setting.factors.contains(&Kind::SecurityKey) {
                        return Response::error(
                            v,
                            "refused",
                            "this kind of factor isn't allowed here",
                        );
                    }
                    let label: String = req
                        .label
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(64)
                        .collect();
                    let pin = req.pin.as_ref().map(|p| p.0.clone());
                    return match sfs::register_key(
                        &client,
                        &self.dir,
                        &st,
                        &account,
                        &label,
                        pin,
                        setting.require_pin,
                        crate::fido_hid::devices(),
                    )
                    .await
                    {
                        Ok(sfs::KeyRegistered::Done(d)) => Response {
                            v,
                            factor_confirmed: Some(d),
                            ..Default::default()
                        },
                        Ok(sfs::KeyRegistered::Problem(e)) => Response::error(
                            v,
                            mdm_core::signin_factor::KeyProblem::from(&e).as_str(),
                            e.to_string(),
                        ),
                        Err(e) => unreachable(e),
                    };
                }
                let allowed = |k: Kind| k.is_otp() && setting.factors.contains(&k);
                if serial.is_none() && !allowed(kind) {
                    return Response::error(v, "refused", "this kind of factor isn't allowed here");
                }
                if serial.is_some() && !allowed(Kind::Hotp) && !allowed(Kind::Totp) {
                    return Response::error(v, "refused", "this kind of factor isn't allowed here");
                }
                let label: String = req
                    .label
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(64)
                    .collect();
                match sfs::register_start(&client, &account, kind, &label, serial.as_deref()).await
                {
                    Ok(Some(started)) if !allowed(started.kind) => {
                        Response::error(v, "refused", "this kind of factor isn't allowed here")
                    }
                    Ok(Some(started)) => Response {
                        v,
                        factor_started: Some(started),
                        ..Default::default()
                    },
                    Ok(None) => Response::error(
                        v,
                        "unknown_token",
                        "no free token with that serial number is assigned to you",
                    ),
                    Err(e) => unreachable(e),
                }
            }
            Op::FactorConfirm => {
                let (Some(id), Some(code)) = (factor_id, req.code.as_deref()) else {
                    return Response::error(v, "bad_request", "`factor_id` and `code` are needed");
                };
                match sfs::register_confirm(&client, &self.dir, &st, id, &account, code).await {
                    Ok(sfs::Confirmed::Done(d)) => Response {
                        v,
                        factor_confirmed: Some(d),
                        ..Default::default()
                    },
                    Ok(sfs::Confirmed::WrongCode) => Response::error(
                        v,
                        "wrong_code",
                        "that code doesn't match; try the next one",
                    ),
                    Err(e) => unreachable(e),
                }
            }
            Op::FactorRemove => {
                let Some(id) = factor_id else {
                    return Response::error(v, "bad_request", "`factor_id` is needed");
                };
                match sfs::unregister(&client, &self.dir, &st, id, &account).await {
                    Ok(()) => Response {
                        v,
                        factors: Some(sfs::my_factors(
                            sys,
                            &self.dir,
                            &merged,
                            &account,
                            crate::clock::now(),
                        )),
                        ..Default::default()
                    },
                    Err(e) => unreachable(e),
                }
            }
            _ => Response::error(v, "unsupported", "unknown operation"),
        }
    }

    /// `sso_*` (contract §41): the caller's own sign-in to work apps. The account and the OS
    /// session come from the connection and the OS, never from the request. `caller` is
    /// `uid:<n>` or `session:<n>`.
    pub async fn answer_sso(&self, req: &Request, caller: &str, who: Option<Caller>) -> Response {
        let v = req.v;
        let sys = self.sys.as_ref();
        let Some(who) =
            who.and_then(|c| crate::device_sso::who(sys.platform(), &c, caller, &computer_name()))
        else {
            return Response::error(v, "refused", "the caller's account can't be named");
        };
        let (st, merged) = match Store::new(self.dir.clone()).load() {
            Ok(Some(st)) => {
                let m = crate::agent::held_merged(&st, sys.platform());
                (st, m)
            }
            _ => return Response::error(v, "unavailable", "this device is not enrolled"),
        };
        let sso = crate::device_sso::Local {
            dir: &self.dir,
            sys,
            st: &st,
            merged: &merged,
        };
        if req.op == Op::SsoCertificate {
            let csr = req.csr.as_deref().unwrap_or_default();
            return match sso
                .certificate(&who, csr, req.key_protection.unwrap_or_default())
                .await
            {
                Ok(c) => Response {
                    v,
                    sso_certificate: Some(c),
                    ..Default::default()
                },
                Err(m) => Response::error(v, "refused", m),
            };
        }
        let r = match req.op {
            Op::SsoSignout => sso.sign_out(&who).await,
            op => sso.status(&who, op == Op::SsoSignin).await,
        };
        match r {
            Ok(s) => Response {
                v,
                sso: Some(s),
                ..Default::default()
            },
            Err(m) => Response::error(v, "refused", m),
        }
    }

    /// Every app, driver, firmware and update the store lists, before paging.
    fn store_apps(
        &self,
        st: &State,
        merged: &mdm_core::policy::MergedPolicy,
    ) -> Vec<mdm_core::local::StoreApp> {
        let mut apps = crate::appstore::list(st, merged, &crate::appstore::load(&self.dir));
        apps.extend(crate::appstore::list_required(st, merged, &self.dir));
        crate::store_details::fill(&mut apps, &crate::store_details::load(&self.dir));
        apps.extend(crate::store_updates::list(st, merged));
        apps
    }

    /// `store_list`: one page of what the policy offers (crate::appstore, mdm_core::store).
    fn store_list(&self, req: &Request) -> Result<mdm_core::store::StorePage, &'static str> {
        let (st, merged) = self.held()?;
        let ui = ui_options(&merged);
        if !ui.show_app_store {
            return Err("the app store is turned off on this device");
        }
        let mut p = mdm_core::store::page(
            self.store_apps(&st, &merged),
            req.query.as_deref().unwrap_or_default(),
            req.category.as_deref(),
            req.filter.unwrap_or_default(),
            req.offset.unwrap_or(0),
            mdm_core::store::page_size(req.limit),
        );
        p.unapproved_allowed = ui.store_show_unapproved;
        p.icon_set = Some(
            self.icon_set(&ui.store_icons, req.desktop.as_deref())
                .to_string(),
        );
        Ok(p)
    }

    /// Before `store_list`: ask the server how the apps are described, when it is time. Waits a
    /// moment for the answer only when an app was never asked for; the store never hangs on it.
    async fn describe_apps(&self) {
        use crate::store_details::{due, load, refresh, wanted, Due};
        let Ok((st, merged)) = self.held() else {
            return;
        };
        if !ui_options(&merged).show_app_store {
            return;
        }
        let apps = wanted(&st, &merged, &self.dir);
        let due = due(&load(&self.dir), &apps, crate::clock::now());
        if due == Due::No || self.describing.swap(true, Ordering::SeqCst) {
            return;
        }
        let client = Store::new(self.dir.clone())
            .key_of(&st)
            .and_then(|k| crate::net::client_for(&st, k.as_deref()));
        let (dir, describing) = (self.dir.clone(), self.describing.clone());
        let asking = tokio::spawn(async move {
            if let Ok(c) = client {
                let _ = tokio::time::timeout(DESCRIBE_LONGEST, refresh(&c, &dir, apps)).await;
            }
            describing.store(false, Ordering::SeqCst);
        });
        if due == Due::New {
            let _ = tokio::time::timeout(DESCRIBE_WAIT, asking).await;
        }
    }

    /// `store_history`: one page of what was installed, updated and removed here
    /// (crate::store_history). Where the policy hides the settings from people, also what it
    /// installs by itself stays out.
    fn store_history(&self, req: &Request) -> Result<mdm_core::store::HistoryPage, &'static str> {
        let (_, merged) = self.held()?;
        let ui = ui_options(&merged);
        if !ui.show_app_store {
            return Err("the app store is turned off on this device");
        }
        Ok(mdm_core::store::history_page(
            crate::store_history::entries(&self.dir, ui.show_settings != "off"),
            req.query.as_deref().unwrap_or_default(),
            crate::clock::now(),
            req.offset.unwrap_or(0),
            mdm_core::store::page_size(req.limit),
        ))
    }

    /// An app's icon, or with id `kind:<name>` one of the icons by kind (the policy's own picture
    /// for it, else the set's; added 5 Dec 2026, older agents answer nothing and clients use
    /// their bundled copy). `kind:<name>/<category>` is an app's exact picture and its category, whose
    /// own picture in the policy also counts (27 Dec 2026).
    fn store_icon(&self, id: &str, desktop: Option<&str>) -> Option<(String, Vec<u8>)> {
        let (st, merged) = self.held().ok()?;
        let set = self.icon_set(&ui_options(&merged).store_icons, desktop);
        if let Some(kind) = id.strip_prefix("kind:") {
            let p = mdm_core::store_icons::Picture::parse(kind)?;
            return Some(crate::appstore::kind_icon(&self.dir, &merged, p, set));
        }
        crate::appstore::icon(&self.dir, &merged, id, set)
            .or_else(|| crate::appstore::required_icon(&self.dir, &st, &merged, id, set))
            .or_else(|| {
                // A Windows update, or no longer offered, or never: the history still shows it.
                let kind = crate::store_updates::icon_of(&st, &merged, id)
                    .map(mdm_core::store_icons::Picture::from)
                    .or_else(|| crate::store_history::icon_of(&self.dir, id))?;
                Some(crate::appstore::kind_icon(&self.dir, &merged, kind, set))
            })
    }

    /// The icon set for this device: on Linux `auto` follows the user's desktop as the tray
    /// reports it (`store_icons::for_desktop`).
    fn icon_set(&self, choice: &str, desktop: Option<&str>) -> &'static str {
        if self.sys.platform() == mdm_core::Platform::Linux {
            return mdm_core::store_icons::for_desktop(choice, desktop);
        }
        mdm_core::store_icons::resolve(
            choice,
            self.sys.platform(),
            crate::winver::build(self.sys.as_ref()),
        )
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
                        .chain(crate::appstore::list_required(&st, &merged, &self.dir))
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
            Op::NetworkCheck => Response {
                v,
                network_check: Some(self.network_check(req.recover)),
                ..Default::default()
            },
            _ => Response::error(v, "unsupported", "unknown operation"),
        }
    }

    /// `removal_request` and `removal_withdraw` (crate::removal): the server decides, the account
    /// is the connection's.
    pub async fn removal(&self, req: &Request, account: Option<String>, root: bool) -> Response {
        let v = req.v;
        let (st, merged) = match self.held() {
            Ok(x) => x,
            Err(m) => return Response::error(v, "unavailable", m),
        };
        let client = match Store::new(self.dir.clone())
            .key_of(&st)
            .and_then(|k| crate::net::client_for(&st, k.as_deref()))
        {
            Ok(c) => c,
            Err(_) => return Response::error(v, "unavailable", "the server can't be reached"),
        };
        let r = if req.op == Op::RemovalRequest {
            let reason = req.reason.as_deref().unwrap_or_default();
            crate::removal::request(&client, &self.dir, &merged, reason, account).await
        } else {
            crate::removal::withdraw(&client, &self.dir, account.as_deref(), root).await
        };
        match r {
            Ok(a) => Response {
                v,
                removal: Some(a),
                ..Default::default()
            },
            Err(e) => Response::error(v, "refused", e),
        }
    }

    /// A round for a request that must not wait for the next poll. Same limit as `sync_now`: within
    /// [`SYNC_NOW_EVERY`] of the last one it starts when that time is over, one for all requests
    /// meanwhile.
    fn nudge_soon(&self) {
        let now = Instant::now();
        let mut last = self.last_sync_now.lock().unwrap_or_else(|e| e.into_inner());
        let at = match *last {
            // One is planned already.
            Some(t) if t > now => return,
            Some(t) => now.max(t + SYNC_NOW_EVERY),
            None => now,
        };
        *last = Some(at);
        if at == now {
            self.nudge.notify_one();
            return;
        }
        let nudge = self.nudge.clone();
        std::thread::spawn(move || {
            std::thread::sleep(at - now);
            nudge.notify_one();
        });
    }

    /// A round for the person, at most one every [`SYNC_NOW_EVERY`]. The answer names the round to
    /// follow (`Status::round`), also when one runs or ran just now, so the person gets its result
    /// instead of an error.
    fn sync_now(&self) -> SyncAccepted {
        let no = |refused, detail: &str, round| SyncAccepted {
            started: false,
            detail: Some(detail.into()),
            round,
            refused: Some(refused),
        };
        let held = match Store::new(self.dir.clone()).load() {
            Ok(Some(st)) => crate::agent::held_merged(&st, self.sys.platform()),
            _ => {
                return no(
                    SyncRefused::NotEnrolled,
                    "this device is not enrolled",
                    None,
                )
            }
        };
        if !ui_options(&held).show_sync_button {
            return no(
                SyncRefused::Off,
                "your organization doesn't let people start a sync here",
                None,
            );
        }
        if self.syncing.load(Ordering::SeqCst) {
            let now = crate::round_status::current();
            // It has read the policy already and still installs: what changed since comes right
            // after it.
            if now.as_ref().is_some_and(|r| r.checked_at.is_some()) {
                self.nudge_soon();
            }
            return no(
                SyncRefused::Running,
                "a sync is already running",
                now.map(|r| r.number),
            );
        }
        let mut last = self.last_sync_now.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < SYNC_NOW_EVERY) {
            // The one asked for, or the last one if that was not asked for by a person.
            let asked = self.asked_round.load(Ordering::SeqCst);
            let ran = crate::round_status::current().map_or(0, |r| r.number);
            return no(
                SyncRefused::TooSoon,
                "a sync was asked for moments ago",
                Some(asked.max(ran)).filter(|n| *n > 0),
            );
        }
        *last = Some(Instant::now());
        let round = crate::round_status::next();
        self.asked_round.store(round, Ordering::SeqCst);
        self.nudge.notify_one();
        SyncAccepted {
            started: true,
            detail: None,
            round: Some(round),
            refused: None,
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
            let mut list =
                crate::app_control::blocked_list(&self.dir, Some(caller), caller == "uid:0");
            // USB devices blocked for this caller join the same list (contract §59.6).
            let (usb, setting) =
                crate::usb_control::blocked_items(&self.dir, Some(caller), caller == "uid:0");
            if let Some(u) = setting {
                if list.styles.is_empty() {
                    list.styles = u.notify.user_style.clone();
                }
                if list.message.is_none() {
                    list.message = u.notify.message.clone();
                }
                if u.exceptions_allowed && u.mode == mdm_core::usb_control::Mode::Enforce {
                    list.can_request = true;
                    for m in &u.request_durations_minutes {
                        if !list.durations_minutes.contains(m) {
                            list.durations_minutes.push(*m);
                        }
                    }
                    list.durations_minutes.sort_unstable();
                }
            }
            if !usb.is_empty() {
                list.items.extend(usb);
                list.items.sort_by_key(|a| std::cmp::Reverse(a.at));
            }
            if !list.styles.is_empty() || !list.items.is_empty() {
                s.blocked = Some(list);
            }
            if let Ok((_, merged)) = self.held() {
                s.removal = crate::removal::status(&self.dir, &merged);
            }
        }
        s
    }

    fn status_plain(&self) -> Status {
        let syncing = self.syncing.load(Ordering::SeqCst);
        match Store::new(self.dir.clone()).load() {
            Ok(Some(st)) => {
                let mut s = Status {
                    no_contact_since: crate::contact_loss::since(&self.dir),
                    ..status_with(&st, syncing, &crate::appstore::load(&self.dir))
                };
                s.network_check = Some(mdm_core::local::NetworkCheckStatus {
                    running: self.netcheck_running.load(Ordering::SeqCst)
                        || self
                            .netcheck_wanted
                            .lock()
                            .map(|w| w.is_some())
                            .unwrap_or(false),
                    last: crate::netcheck::last_report(&self.dir),
                });
                s.startup_install = crate::store_restart::running(chrono::Utc::now());
                s.round = crate::round_status::current();
                s
            }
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

/// This computer's name, to tell local Windows accounts (`PC\ana`) from domain ones.
pub(crate) fn computer_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// The user-visible status: built field by field from the state, so nothing secret is copied.
fn platform() -> mdm_core::Platform {
    crate::sys::this_platform()
}

pub fn status_of(st: &State, syncing: bool) -> Status {
    status_with(st, syncing, &crate::appstore::Requests::new())
}

/// The held policy's value for a reported setting.
fn value_of<'a>(
    merged: &'a mdm_core::policy::MergedPolicy,
    s: &mdm_core::api::SettingReport,
) -> Option<&'a serde_json::Value> {
    merged
        .settings
        .iter()
        .map(|m| &m.setting)
        .find(|m| m.setting_type == s.setting_type && m.id == s.id)
        .map(|m| &m.value)
}

/// What an app setting wants and what the last round found, for the list of apps in the MyDM
/// window. Names, versions and the catalogue ID only.
fn setting_app(
    st: &State,
    s: &mdm_core::api::SettingReport,
    v: &serde_json::Value,
) -> Option<mdm_core::local::SettingApp> {
    use mdm_core::local::AppWant;
    let base = s.setting_type.split('@').next().unwrap_or_default();
    let want = match base {
        "desktop.applications"
        | "windows.msix_app"
        | "linux.apk_package"
        | "freebsd.pkg_package" => match v["action"].as_str() {
            Some("remove") => AppWant::Removed,
            _ => AppWant::Required,
        },
        "desktop.store_app" => AppWant::Available,
        "desktop.app_upgrade" => AppWant::Upgraded,
        _ => return None,
    };
    let text = |v: &serde_json::Value| {
        v.as_str()
            .map(|t| t.chars().filter(|c| !c.is_control()).take(80).collect())
    };
    let record = st.applied.get(&format!("{base}#{}", s.id));
    let installed: Option<String> = record.and_then(|r| text(&r["installed_version"]));
    let version: Option<String> = text(&v["version"]).filter(|t: &String| !t.is_empty());
    let upgrade = want != AppWant::Removed
        && match (record, &version) {
            (Some(r), Some(w)) => crate::plugins::applications::upgrade_waiting(r, w),
            _ => false,
        };
    Some(mdm_core::local::SettingApp {
        want,
        version,
        installed_version: installed,
        upgrade,
        app_id: text(&v["mdm"]["app_id"]),
    })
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
                    .map(|d| mdm_core::device_address::shown_in(d))
                    .map(|d| d.chars().filter(|c| !c.is_control()).take(160).collect())
            } else {
                None
            },
            name: value_of(&merged, s)
                .and_then(|v| mdm_core::local::setting_subject(&s.setting_type, v)),
            app: value_of(&merged, s).and_then(|v| setting_app(st, s, v)),
        })
        .collect();
    let compliance = compliance_of(true, &all, st.last_checked_at.is_some());
    Status {
        agent_version: crate::net::AGENT_VERSION.to_string(),
        enrolled: true,
        server: Some(mdm_core::device_address::shown(&st.server)),
        device_id: Some(st.device_id.to_string()),
        groups: st.group_manifests.len() as u32,
        policy_revision: st
            .merged_sha256
            .as_deref()
            .map(|h| h.chars().take(12).collect()),
        last_sync: st.last_sync,
        last_error: st
            .last_error
            .as_deref()
            .map(mdm_core::device_address::shown_in),
        reenrollment_needed: st.reenroll_since,
        no_contact_since: None, // filled by `Local::status_plain`
        games_reported: st.report_games,
        syncing,
        round: None, // filled by `Local::status_plain`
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
        startup_pin_change: st
            .disk_pin_change
            .filter(|_| st.disk_pin_needed.is_none())
            .map(|min_length| mdm_core::local::StartupPinNeeded {
                min_length,
                max_length: mdm_core::disk_encryption::PIN_MAX,
                pin: true,
                passphrase: platform() == mdm_core::Platform::Linux,
            }),
        // Filled per caller by `Local::status_for` and `answer_as`.
        blocked: None,
        signin_factors: crate::signin_factors::setting_of(&merged)
            .is_some_and(|s| s.mode != mdm_core::signin_factor::Mode::Off),
        activity_wanted: crate::schedule::schedule(&merged)
            .is_some_and(|s| s.user_active_minutes > 0 || s.fullscreen || s.call)
            || crate::install_prompts::setting(&merged).is_some(),
        password_change: None,
        // Filled per caller by `answer_as` for clients that show it.
        prompt: None,
        // Filled per caller by `answer_as` for clients that show them.
        messages: vec![],
        // Filled by `Local::status_plain`, which knows whether a run is going.
        network_check: None,
        // Filled by `Local::status_plain`.
        startup_install: None,
        // Filled by `Local::status_for`.
        removal: None,
        mapped_drives: crate::plugins::mapped_drives::wanted(&merged, platform()),
        removal_tools: st
            .applied
            .iter()
            .filter(|(k, _)| k.starts_with("windows.remove_apps"))
            .flat_map(|(_, r)| crate::plugins::remove_apps::waiting(r))
            .collect(),
    }
}

/// Setting types whose detail text never goes to the user's apps.
fn private_detail(setting_type: &str) -> bool {
    let base = setting_type.split('@').next().unwrap_or_default();
    matches!(base, "desktop.credential_rotation" | "windows.bitlocker")
}

/// `mdm.agent_ui@1` from the merged policy, with the schema's defaults.
pub(crate) fn ui_options(m: &mdm_core::policy::MergedPolicy) -> UiOptions {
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
    if let Some(b) = v.get("tray_icon_visible").and_then(|v| v.as_bool()) {
        o.tray_icon_visible = b;
    }
    if let Some(s) = v.get("store_icons").and_then(|v| v.as_str()) {
        o.store_icons = s.chars().take(32).collect();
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
        // The store's and the sign-in factors' server calls run here, on the async side.
        if let Ok(req) = serde_json::from_str::<Request>(line.trim()) {
            if VERSIONS.contains(&req.v)
                && matches!(
                    req.op,
                    Op::FactorStart | Op::FactorConfirm | Op::FactorRemove
                )
            {
                let who = account.get_or_insert_with(&mut identify).clone();
                let resp = local.answer_factor(&req, who).await;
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
            if VERSIONS.contains(&req.v)
                && matches!(
                    req.op,
                    Op::SsoStatus | Op::SsoCertificate | Op::SsoSignin | Op::SsoSignout
                )
            {
                let who = account.get_or_insert_with(&mut identify).clone();
                let resp = local.answer_sso(&req, caller, who).await;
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
            // Settings sync: relayed to the server for the caller's own account
            // (crate::usersync); a body may follow the line.
            if VERSIONS.contains(&req.v) && crate::usersync::is_usersync(req.op) {
                let mut body = None;
                if crate::usersync::takes_body(req.op) {
                    let Some(n) = req
                        .body_len
                        .filter(|n| *n > 0 && *n <= mdm_core::local::MAX_USERSYNC_BODY)
                    else {
                        return;
                    };
                    let mut b = vec![0u8; n as usize];
                    match tokio::time::timeout(IDLE, r.read_exact(&mut b)).await {
                        Ok(Ok(_)) => {}
                        _ => return,
                    }
                    body = serde_json::from_slice::<serde_json::Value>(&b).ok();
                    if body.is_none() {
                        return;
                    }
                }
                let who = account.get_or_insert_with(&mut identify).clone();
                let client = |st: &State| {
                    Store::new(local.dir.clone())
                        .key_of(st)
                        .and_then(|k| crate::net::client_for(st, k.as_deref()))
                };
                let resp = crate::usersync::relay(
                    &req,
                    who.as_ref().map(|c| &c.account),
                    body,
                    local.held(),
                    client,
                )
                .await;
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
            if VERSIONS.contains(&req.v)
                && matches!(
                    req.op,
                    Op::StoreCatalog
                        | Op::StoreRequest
                        | Op::ChangePassword
                        | Op::RemovalRequest
                        | Op::RemovalWithdraw
                )
            {
                let name = if req.op != Op::StoreCatalog {
                    account
                        .get_or_insert_with(&mut identify)
                        .clone()
                        .map(|c| c.account.name)
                } else {
                    None
                };
                let resp = if req.op == Op::ChangePassword {
                    local.change_password(&req, name).await
                } else if matches!(req.op, Op::RemovalRequest | Op::RemovalWithdraw) {
                    local.removal(&req, name, caller == "uid:0").await
                } else {
                    local.answer_remote(&req, name).await
                };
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
            if VERSIONS.contains(&req.v) && req.op == Op::StoreList {
                local.describe_apps().await;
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
                mdm_core::local::default_socket_path().to_string()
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
        if path == std::path::Path::new(mdm_core::local::default_socket_path()) {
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
    fn an_install_right_after_a_sync_still_starts_a_round() {
        let nudge = Arc::new(Notify::new());
        let l = Local::new(
            std::env::temp_dir(),
            nudge.clone(),
            Arc::new(crate::sys::FakeSys::new(mdm_core::Platform::Linux)),
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let round = |ms| {
            rt.block_on(async {
                tokio::time::timeout(Duration::from_millis(ms), nudge.notified())
                    .await
                    .is_ok()
            })
        };
        l.nudge_soon();
        assert!(round(50), "at once");
        // As if that was almost ten seconds ago.
        *l.last_sync_now.lock().unwrap() =
            Some(Instant::now() - (SYNC_NOW_EVERY - Duration::from_millis(200)));
        l.nudge_soon();
        l.nudge_soon();
        assert!(!round(50), "not so soon again");
        assert!(round(5000), "but as soon as the time is over");
        assert!(!round(300), "once for both");
    }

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
        assert_eq!(sync.refused, Some(SyncRefused::NotEnrolled));
        let e = l
            .answer(r#"{"v":1,"op":"install_app","id":"7zip"}"#)
            .error
            .unwrap();
        assert_eq!(e.code, "not_offered");
        // PIN and password changes: refused while nothing allows them; the secrets never echo.
        let r = l.answer(r#"{"v":1,"op":"change_startup_pin","pin":"582014"}"#);
        assert_eq!(r.error.unwrap().code, "refused");
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let req: Request = serde_json::from_str(
            r#"{"v":1,"op":"change_password","password":"old-pass-1","new_password":"new-pass-2"}"#,
        )
        .unwrap();
        assert!(!format!("{req:?}").contains("pass-"), "secrets in Debug");
        let r = rt.block_on(l.change_password(&req, Some("jdoe".into())));
        let body = serde_json::to_string(&r).unwrap();
        assert_eq!(r.error.unwrap().code, "not_allowed");
        assert!(!body.contains("pass-"));
        let r = rt.block_on(l.change_password(&req, None));
        assert_eq!(r.error.unwrap().code, "not_allowed");
    }

    #[test]
    fn a_sync_asked_for_names_its_round() {
        let dir = std::env::temp_dir().join(format!("mdm-round-{}", uuid::Uuid::new_v4()));
        let store = Store::new(dir.clone());
        let mut st = State::default_for_tests();
        store.save(&st).unwrap();
        let l = Local::new(
            dir.clone(),
            Arc::new(Notify::new()),
            Arc::new(crate::sys::FakeSys::new(mdm_core::Platform::Linux)),
        );
        let a = l.sync_now();
        assert!(a.started && a.refused.is_none(), "{a:?}");
        let n = a.round.unwrap();
        // Pressed again: the same round to follow, not a second one.
        let b = l.sync_now();
        assert_eq!((b.started, b.refused), (false, Some(SyncRefused::TooSoon)));
        assert!(b.round.unwrap() >= n);
        l.syncing.store(true, Ordering::SeqCst);
        assert_eq!(l.sync_now().refused, Some(SyncRefused::Running));
        // The organization hides Sync now: Refresh starts none either.
        l.syncing.store(false, Ordering::SeqCst);
        let id = uuid::Uuid::nil();
        st.group_manifests.insert(
            id,
            serde_json::from_value(serde_json::json!({
                "format": "group_manifest@1", "tenant_id": id, "group_id": id, "revision": 1,
                "issued_at": "2026-12-29T00:00:00Z",
                "policies": [{"policy_id": id, "version": 1, "priority": 1, "sha256": ""}]
            }))
            .unwrap(),
        );
        st.policies.insert(
            format!("{id}@1"),
            serde_json::from_value(serde_json::json!({
                "format": "policy@1", "tenant_id": id, "policy_id": id, "version": 1, "name": "p",
                "published_at": "2026-12-29T00:00:00Z",
                "settings": [{"type": "mdm.agent_ui@1", "id": "default",
                              "value": {"show_sync_button": false}}]
            }))
            .unwrap(),
        );
        store.save(&st).unwrap();
        let off = l.sync_now();
        assert_eq!((off.refused, off.round), (Some(SyncRefused::Off), None));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn install_updates_asks_for_what_the_policy_leaves_to_people() {
        use serde_json::json;
        let dir = std::env::temp_dir().join(format!("mdm-updates-{}", uuid::Uuid::new_v4()));
        let store = Store::new(dir.clone());
        let mut st = State::default_for_tests();
        let id = uuid::Uuid::nil();
        st.group_manifests.insert(
            id,
            serde_json::from_value(json!({
                "format": "group_manifest@1", "tenant_id": id, "group_id": id, "revision": 1,
                "issued_at": "2026-12-29T00:00:00Z",
                "policies": [{"policy_id": id, "version": 1, "priority": 1, "sha256": ""}]
            }))
            .unwrap(),
        );
        st.policies.insert(
            format!("{id}@1"),
            serde_json::from_value(json!({
                "format": "policy@1", "tenant_id": id, "policy_id": id, "version": 1, "name": "p",
                "published_at": "2026-12-29T00:00:00Z",
                "settings": [
                    {"type": "desktop.applications@1", "id": "zip",
                     "value": {"name": "7-Zip", "format": "msi", "action": "install",
                               "version": "2.0", "when_older": "offer"}},
                    {"type": "desktop.applications@1", "id": "git",
                     "value": {"name": "Git", "format": "msi", "action": "install",
                               "version": "2.0"}},
                    {"type": "desktop.store_app@1", "id": "notes",
                     "value": {"name": "Notes", "format": "msi", "version": "2.0"}}
                ]
            }))
            .unwrap(),
        );
        for key in [
            "desktop.applications#zip",
            "desktop.applications#git",
            "desktop.store_app#notes",
        ] {
            st.applied
                .insert(key.into(), json!({ "installed_version": "1.0" }));
        }
        store.save(&st).unwrap();
        let l = Local::new(
            dir.clone(),
            Arc::new(Notify::new()),
            Arc::new(crate::sys::FakeSys::new(mdm_core::Platform::Windows)),
        );
        let ask = || {
            let r = l.answer(r#"{"v":1,"op":"install_updates"}"#);
            assert!(r.error.is_none(), "{:?}", r.error);
            r.asked
        };
        let page = l.answer(r#"{"v":1,"op":"store_list"}"#).store.unwrap();
        assert_eq!(page.policy_updates, Some(1));
        assert_eq!(ask(), Some(1));
        // Only the policy's app, never the optional one.
        let asked = crate::appstore::load(&dir);
        assert_eq!(asked.keys().collect::<Vec<_>>(), ["zip"]);
        // It installs now: nothing is left to ask for, which is no error.
        assert_eq!(ask(), Some(0));
        let page = l.answer(r#"{"v":1,"op":"store_list"}"#).store.unwrap();
        assert_eq!(page.policy_updates, Some(0));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn app_settings_say_what_is_wanted_and_here() {
        use mdm_core::local::AppWant;
        use serde_json::json;
        let mut st = State::default_for_tests();
        let mut app = |ty: &str, installed: Option<&str>, v: serde_json::Value| {
            let base = ty.split('@').next().unwrap();
            st.applied.insert(
                format!("{base}#a"),
                json!({ "installed_version": installed }),
            );
            let s: mdm_core::api::SettingReport =
                serde_json::from_value(json!({"type": ty, "id": "a", "state": "pending"})).unwrap();
            setting_app(&st, &s, &v)
        };
        let v = json!({"name": "7-Zip", "version": "24.09", "install_args": ["/secret"],
                       "mdm": {"app_id": "id-1"}});
        let a = app("desktop.applications@1", Some("24.08"), v.clone()).unwrap();
        assert_eq!((a.want, a.upgrade), (AppWant::Required, true));
        assert_eq!(a.app_id.as_deref(), Some("id-1"));
        assert!(!serde_json::to_string(&a).unwrap().contains("secret"));
        let a = app("desktop.applications@1", None, v.clone()).unwrap();
        assert_eq!((a.installed_version, a.upgrade), (None, false));
        // It updated itself past the policy's version: nothing waits.
        let a = app("desktop.applications@1", Some("25.01"), v.clone()).unwrap();
        assert_eq!((a.want, a.upgrade), (AppWant::Required, false));
        // An upgrade setting never goes back to an older version.
        let a = app("desktop.app_upgrade@1", Some("25.01"), v.clone()).unwrap();
        assert_eq!((a.want, a.upgrade), (AppWant::Upgraded, false));
        let a = app("desktop.store_app@1", Some(""), v).unwrap();
        assert_eq!((a.want, a.upgrade), (AppWant::Available, false));
        let a = app("desktop.applications@1", None, json!({"action": "remove"})).unwrap();
        assert_eq!(a.want, AppWant::Removed);
        assert!(app("desktop.firewall@1", None, json!({"version": "1"})).is_none());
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
