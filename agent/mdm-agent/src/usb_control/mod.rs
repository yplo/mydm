// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! USB control on Windows and Linux (docs/design/usb-device-control.md, "Build spec: USB control
//! on Windows and Linux"; setting `desktop.usb_control@1`, contract §59, rules in
//! `mdm_core::usb_control`).
//!
//! Pieces:
//! - the **book** (`usb-control.json` in the state directory): device exceptions (approved
//!   requests), a suspension, the input devices present when the setting first applied
//!   (`strict_input`), events and requests waiting to be sent, users' requests and their
//!   decisions, the recent blocks the tray shows, and what the platform changed (to undo it);
//! - a [`Bus`] per platform (`linux.rs`: sysfs and kernel USB authorization; `windows.rs`: device
//!   installation restrictions and the disk read-only attribute) that lists devices and enforces
//!   one decision;
//! - [`configure`] after every round (and offline): takes the first held setting, puts the
//!   platform's standing enforcement in place, checks every device present and starts the
//!   watcher, which calls [`Runtime::rescan`] when devices come and go;
//! - [`sync`]: sends events and requests, learns the decisions;
//! - commands `usb_control_allow` and `usb_control_suspend`;
//! - the local socket's blocked items and requests for the tray.
//!
//! Safety: keyboards, mice and hubs are allowed unless a rule names them (`decide`), monitor and
//! audit never change anything, and everything the platform changed is put back when the setting
//! goes or the device unenrolls.

use crate::net::Client;
use crate::plugins::{Applied, Plugin};
use crate::sys::Sys;
use anyhow::{Context as _, Result};
use chrono::{DateTime, Duration, Utc};
use mdm_core::app_control::{BlockedItem, RequestDecision, RequestState, RequestStatus};
use mdm_core::policy::{CommandStatus, MergedPolicy, SettingState};
use mdm_core::usb_control::{
    self as core, decide, AllowParams, Category, Context, DeviceRequest, DeviceState, Event,
    EventAnswer, EventBatch, EventKind, Exception, Mode, Reason, Setting, SuspendParams, UsbDevice,
    SETTING,
};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use uuid::Uuid;

#[cfg(target_os = "linux")]
pub mod linux;
pub mod sysfs;
pub mod winbus;
#[cfg(windows)]
pub mod windows;

pub const BOOK: &str = "usb-control.json";
const MAX_PENDING_EVENTS: usize = core::MAX_EVENTS;
const MAX_PENDING_REQUESTS: usize = core::MAX_REQUESTS;
const KEEP_DAYS: i64 = 30;
const RECENT_BLOCKS: usize = 50;
/// Repeats of one device and kind within this time are counted on one event.
const REPEAT_SECONDS: i64 = 60;

// =============================================================================================
// The book
// =============================================================================================

/// One recent block, for the tray's Blocked list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recent {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub device: UsbDevice,
    /// Local socket caller key of the person at the device (`uid:<n>`, `session:<n>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    pub count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Book {
    #[serde(default)]
    pub exceptions: Vec<Exception>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspend_until: Option<DateTime<Utc>>,
    /// Identities of the input devices present when the setting first applied; `None` until
    /// then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<BTreeSet<String>>,
    /// Devices present when enforcement started without `apply_to_connected`: left alone until
    /// they are unplugged.
    #[serde(default)]
    pub grandfathered: BTreeSet<String>,
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub requests: Vec<DeviceRequest>,
    #[serde(default)]
    pub request_states: BTreeMap<Uuid, RequestStatus>,
    #[serde(default)]
    pub recent: VecDeque<Recent>,
    /// What the platform changed, to undo (`Bus::prepare` / `Bus::release`).
    #[serde(default)]
    pub undo: Value,
    /// The setting in force, also read by `mydm-agent usb-release` when the service stops.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<Setting>,
    /// The server doesn't have the endpoint (older server): stop trying until the next start.
    #[serde(default, skip)]
    pub server_lacks_endpoint: bool,
}

pub fn load(dir: &Path) -> Book {
    std::fs::read(dir.join(BOOK))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, b: &Book) -> Result<()> {
    let tmp = dir.join(format!("{BOOK}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec(b)?).context("writing the USB control book")?;
    std::fs::rename(&tmp, dir.join(BOOK)).context("saving the USB control book")?;
    Ok(())
}

impl Book {
    /// Drops what has run out; true when that changes decisions (an exception or a suspension ended).
    fn prune(&mut self, now: DateTime<Utc>) -> bool {
        let old = now - Duration::days(KEEP_DAYS);
        self.events.retain(|e| e.at > old);
        if self.events.len() > MAX_PENDING_EVENTS {
            let drop = self.events.len() - MAX_PENDING_EVENTS;
            self.events.drain(..drop);
        }
        self.requests.retain(|r| r.at > old);
        let exceptions = self.exceptions.len();
        self.exceptions.retain(|e| e.until > now);
        let mut changed = self.exceptions.len() != exceptions;
        if self.suspend_until.is_some_and(|u| u <= now) {
            self.suspend_until = None;
            changed = true;
        }
        let live: BTreeSet<Uuid> = self.recent.iter().filter_map(|r| r.request_id).collect();
        let waiting: BTreeSet<Uuid> = self.requests.iter().map(|r| r.id).collect();
        self.request_states
            .retain(|id, _| live.contains(id) || waiting.contains(id));
        changed
    }
    fn suspended(&self, now: DateTime<Utc>) -> bool {
        self.suspend_until.is_some_and(|u| u > now)
    }
}

/// A device's identity across ports and plug-ins (for the baseline and repeats).
pub fn identity(d: &UsbDevice) -> String {
    format!(
        "{}:{}:{}",
        d.vendor_id.to_ascii_lowercase(),
        d.product_id.to_ascii_lowercase(),
        d.serial.as_deref().unwrap_or("")
    )
}

// =============================================================================================
// The platform
// =============================================================================================

/// What `prepare` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prep {
    /// Standing enforcement is in place (detail for the report).
    Ready(String),
    /// This OS can't do what the setting asks.
    Unsupported(String),
    Failed(String),
}

/// One platform's way of listing and enforcing.
pub trait Bus: Send + Sync {
    /// Devices present now, by a key stable while plugged in (Linux sysfs name, Windows
    /// instance ID), with what is known of them.
    fn present(&self, sys: &dyn Sys) -> Vec<(String, UsbDevice)>;
    /// Put the standing enforcement for `s` in place (only called in `enforce`); records in
    /// `undo` what it changed the first time.
    fn prepare(
        &self,
        sys: &dyn Sys,
        s: &Setting,
        exceptions: &[Exception],
        undo: &mut Value,
    ) -> Prep;
    /// Carry one decision out (only in `enforce`). Returns the mechanism that acted.
    fn enforce(
        &self,
        sys: &dyn Sys,
        key: &str,
        device: &UsbDevice,
        decision: &core::Decision,
        undo: &mut Value,
    ) -> Result<&'static str, String>;
    /// Undo everything `undo` records; leaves it empty.
    fn release(&self, sys: &dyn Sys, undo: &mut Value) -> Result<(), String>;
    /// The person at the device: local socket caller key and account name.
    fn active_user(&self, _sys: &dyn Sys) -> Option<(String, String)> {
        None
    }
}

/// The bus of the platform this agent runs on.
pub fn platform_bus(sys: &dyn Sys) -> Option<Box<dyn Bus>> {
    match sys.platform() {
        #[cfg(target_os = "linux")]
        Platform::Linux => Some(Box::new(sysfs::LinuxBus::new())),
        #[cfg(windows)]
        Platform::Windows => Some(Box::new(winbus::WindowsBus::new())),
        _ => None,
    }
}

// =============================================================================================
// Runtime
// =============================================================================================

struct Known {
    device: UsbDevice,
    /// Configuration generation the device was decided under.
    generation: u64,
}

pub struct State {
    pub book: Book,
    setting: Option<Setting>,
    prep: Option<Prep>,
    generation: u64,
    devices: BTreeMap<String, Known>,
    last: HashMap<(String, EventKind), (DateTime<Utc>, Uuid)>,
}

pub struct Runtime {
    pub dir: PathBuf,
    bus: Box<dyn Bus>,
    pub state: Mutex<State>,
    watching: Mutex<bool>,
}

type Runtimes = Mutex<HashMap<PathBuf, Arc<Runtime>>>;
static RUNTIMES: OnceLock<Runtimes> = OnceLock::new();

fn runtimes() -> &'static Runtimes {
    RUNTIMES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The runtime of a state directory, if one was made.
pub fn runtime(dir: &Path) -> Option<Arc<Runtime>> {
    runtimes()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(dir)
        .cloned()
}

/// The runtime of a state directory, made with `bus` the first time.
pub fn runtime_with(dir: &Path, bus: impl FnOnce() -> Box<dyn Bus>) -> Arc<Runtime> {
    let mut all = runtimes().lock().unwrap_or_else(|e| e.into_inner());
    all.entry(dir.to_path_buf())
        .or_insert_with(|| {
            Arc::new(Runtime {
                dir: dir.to_path_buf(),
                bus: bus(),
                state: Mutex::new(State {
                    book: load(dir),
                    setting: None,
                    prep: None,
                    generation: 0,
                    devices: BTreeMap::new(),
                    last: HashMap::new(),
                }),
                watching: Mutex::new(false),
            })
        })
        .clone()
}

impl Runtime {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn flush(&self) {
        let st = self.lock();
        if let Err(e) = save(&self.dir, &st.book) {
            tracing::warn!(error = %format!("{e:#}"), "USB control");
        }
    }

    /// Take a (new) setting: standing enforcement, then every device again.
    pub fn configure(
        &self,
        sys: &dyn Sys,
        setting: Option<Setting>,
        now: DateTime<Utc>,
    ) -> Vec<String> {
        let mut problems = vec![];
        {
            let mut st = self.lock();
            if st.book.prune(now) {
                st.generation += 1;
            }
            let st = &mut *st;
            match &setting {
                None => {
                    if st.book.active.is_some() || !st.book.undo.is_null() {
                        if let Err(e) = self.bus.release(sys, &mut st.book.undo) {
                            problems.push(format!("USB control: {e}"));
                        }
                    }
                    st.book.active = None;
                    st.book.baseline = None;
                    st.book.grandfathered.clear();
                    st.prep = None;
                }
                Some(s) => {
                    let starting = st.book.active.is_none();
                    if st.book.baseline.is_none() {
                        st.book.baseline = Some(
                            self.bus
                                .present(sys)
                                .iter()
                                .filter(|(_, d)| is_input(d))
                                .map(|(_, d)| identity(d))
                                .collect(),
                        );
                    }
                    let enforcing = s.mode.blocks() && !st.book.suspended(now);
                    if enforcing {
                        if starting && !s.apply_to_connected {
                            st.book.grandfathered =
                                self.bus.present(sys).into_iter().map(|(k, _)| k).collect();
                        }
                        let prep = match core::check(s, now) {
                            Err(e) => Prep::Failed(e),
                            Ok(()) => {
                                self.bus
                                    .prepare(sys, s, &st.book.exceptions, &mut st.book.undo)
                            }
                        };
                        if let Prep::Failed(e) | Prep::Unsupported(e) = &prep {
                            problems.push(format!("USB control: {e}"));
                        }
                        st.prep = Some(prep);
                    } else {
                        // Monitor, audit or suspended: nothing stays blocked.
                        if !st.book.undo.is_null() {
                            if let Err(e) = self.bus.release(sys, &mut st.book.undo) {
                                problems.push(format!("USB control: {e}"));
                            }
                        }
                        st.prep = Some(Prep::Ready(s.mode.as_str().into()));
                    }
                    st.book.active = Some(s.clone());
                }
            }
            if st.setting != setting {
                st.generation += 1;
            }
            st.setting = setting;
        }
        self.rescan(sys, now);
        self.flush();
        problems
    }

    /// Something changed that affects decisions (an exception came or went): decide again.
    pub fn bump(&self, sys: &dyn Sys, now: DateTime<Utc>) {
        {
            let mut st = self.lock();
            st.generation += 1;
            let st = &mut *st;
            if let (Some(s), Some(Prep::Ready(_))) = (st.setting.clone(), &st.prep) {
                if s.mode.blocks() && !st.book.suspended(now) {
                    let _ = self
                        .bus
                        .prepare(sys, &s, &st.book.exceptions, &mut st.book.undo);
                }
            }
        }
        self.rescan(sys, now);
        self.flush();
    }

    /// Look at the devices present: record arrivals and removals, decide new ones (and every one
    /// after a configuration change).
    pub fn rescan(&self, sys: &dyn Sys, now: DateTime<Utc>) {
        let present = self.bus.present(sys);
        let user = self.bus.active_user(sys);
        let mut st = self.lock();
        let st = &mut *st;
        let Some(s) = st.setting.clone() else {
            st.devices.clear();
            return;
        };
        let keys: BTreeSet<&String> = present.iter().map(|(k, _)| k).collect();
        let gone: Vec<String> = st
            .devices
            .keys()
            .filter(|k| !keys.contains(k))
            .cloned()
            .collect();
        for k in gone {
            if let Some(old) = st.devices.remove(&k) {
                st.book.grandfathered.remove(&k);
                INVENTORY_DUE.store(true, std::sync::atomic::Ordering::SeqCst);
                record(
                    st,
                    &s,
                    EventKind::Disconnected,
                    &old.device,
                    None,
                    None,
                    None,
                    &user,
                    now,
                );
            }
        }
        let suspended = st.book.suspended(now);
        let enforcing = s.mode.blocks() && !suspended && matches!(st.prep, Some(Prep::Ready(_)));
        for (key, mut dev) in present {
            let new = !st.devices.contains_key(&key);
            if !new && st.devices[&key].generation == st.generation {
                continue;
            }
            if new {
                record(
                    st,
                    &s,
                    EventKind::Connected,
                    &dev,
                    None,
                    None,
                    None,
                    &user,
                    now,
                );
                INVENTORY_DUE.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if s.mode.decides() {
                let ctx = Context {
                    now,
                    exceptions: &st.book.exceptions,
                    in_baseline: st
                        .book
                        .baseline
                        .as_ref()
                        .is_some_and(|b| b.contains(&identity(&dev))),
                };
                let d = decide(&s, &dev, &ctx);
                dev.rule = d.rule.clone();
                let grandfathered = st.book.grandfathered.contains(&key);
                let acts = enforcing && !grandfathered;
                let mut mechanism = None;
                let mut retry = false;
                tracing::debug!(device = %dev.display_name(), state = ?d.state, rule = ?d.rule, acts, "USB control: decided");
                if acts {
                    match self.bus.enforce(sys, &key, &dev, &d, &mut st.book.undo) {
                        Ok(m) => {
                            mechanism = Some(m.to_string());
                            dev.state = Some(d.state);
                        }
                        Err(e) => {
                            // Tried again at the next look (a disk Windows hasn't made yet).
                            tracing::warn!(device = %dev.display_name(), error = %e, "USB control");
                            dev.state = Some(DeviceState::Unknown);
                            retry = true;
                        }
                    }
                } else {
                    // Nothing was changed for it: it works (audit, suspended, grandfathered).
                    dev.state = Some(DeviceState::Allowed);
                }
                let held_back = matches!(d.state, DeviceState::Blocked | DeviceState::Partial);
                let was = st.devices.get(&key).and_then(|k| k.device.state);
                if held_back && (new || was != dev.state) && !retry {
                    let kind = if mechanism.is_some() {
                        EventKind::Blocked
                    } else {
                        EventKind::WouldBlock
                    };
                    record(
                        st,
                        &s,
                        kind,
                        &dev,
                        d.rule.clone(),
                        Some(d.reason),
                        mechanism.clone(),
                        &user,
                        now,
                    );
                    if kind == EventKind::Blocked {
                        remember_block(st, &dev, &user, now);
                        if s.notify.admin_on_block {
                            if let Some(n) = ROUND.get() {
                                n.notify_one();
                            }
                        }
                    }
                } else if d.reason == Reason::Exception && new {
                    record(
                        st,
                        &s,
                        EventKind::AllowedByException,
                        &dev,
                        None,
                        Some(d.reason),
                        mechanism,
                        &user,
                        now,
                    );
                }
                st.devices.insert(
                    key,
                    Known {
                        device: dev,
                        generation: if retry { u64::MAX } else { st.generation },
                    },
                );
                continue;
            }
            st.devices.insert(
                key,
                Known {
                    device: dev,
                    generation: st.generation,
                },
            );
        }
    }

    /// The inventory section `usb` (contract §59.4), only while a setting asks for it.
    pub fn inventory(&self) -> Option<Value> {
        let st = self.lock();
        let s = st.setting.as_ref()?;
        let devices: Vec<UsbDevice> = st
            .devices
            .values()
            .map(|k| {
                let mut d = k.device.clone();
                if !s.report_serials {
                    d.serial = None;
                }
                d
            })
            .collect();
        Some(json!({ "devices": devices }))
    }
}

fn is_input(d: &UsbDevice) -> bool {
    !d.interfaces.is_empty()
        && d.interfaces
            .iter()
            .all(|i| matches!(Category::of(i.class), Category::Input | Category::Hub))
}

#[allow(clippy::too_many_arguments)]
fn record(
    st: &mut State,
    s: &Setting,
    kind: EventKind,
    device: &UsbDevice,
    rule: Option<String>,
    reason: Option<Reason>,
    mechanism: Option<String>,
    user: &Option<(String, String)>,
    now: DateTime<Utc>,
) {
    let mut device = device.clone();
    if !s.report_serials {
        device.serial = None;
    }
    let key = (identity(&device), kind);
    if let Some((at, id)) = st.last.get(&key).copied() {
        if now - at < Duration::seconds(REPEAT_SECONDS) {
            if let Some(e) = st.book.events.iter_mut().find(|e| e.id == id) {
                e.count = e.count.saturating_add(1);
                return;
            }
        }
    }
    let id = Uuid::new_v4();
    st.last.insert(key, (now, id));
    st.book.events.push(Event {
        id,
        at: now,
        kind,
        device,
        user: user
            .as_ref()
            .filter(|_| s.notify.include_user)
            .map(|(_, n)| n.clone()),
        rule,
        reason,
        mechanism,
        count: 1,
    });
    if st.book.events.len() > MAX_PENDING_EVENTS {
        st.book.events.remove(0);
    }
}

fn remember_block(
    st: &mut State,
    d: &UsbDevice,
    user: &Option<(String, String)>,
    now: DateTime<Utc>,
) {
    if let Some(r) = st
        .book
        .recent
        .iter_mut()
        .find(|r| identity(&r.device) == identity(d))
    {
        r.count = r.count.saturating_add(1);
        r.at = now;
        return;
    }
    st.book.recent.push_front(Recent {
        id: Uuid::new_v4(),
        at: now,
        device: d.clone(),
        user: user.as_ref().map(|(k, _)| k.clone()),
        user_name: user.as_ref().map(|(_, n)| n.clone()),
        count: 1,
        request_id: None,
    });
    while st.book.recent.len() > RECENT_BLOCKS {
        st.book.recent.pop_back();
    }
}

/// The service's round nudge: a block reaches the console at once (`notify.admin_on_block`).
static ROUND: OnceLock<Arc<tokio::sync::Notify>> = OnceLock::new();
/// Devices came or went since the last inventory.
static INVENTORY_DUE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Called once by the service with its round nudge.
pub fn on_block(round: Arc<tokio::sync::Notify>) {
    let _ = ROUND.set(round);
}

/// Whether devices came or went since this was last asked (the round then sends the inventory).
pub fn take_inventory_due() -> bool {
    INVENTORY_DUE.swap(false, std::sync::atomic::Ordering::SeqCst)
}

// =============================================================================================
// After every round
// =============================================================================================

/// The setting in force: the first `desktop.usb_control@1` in merge order.
pub fn setting(merged: &MergedPolicy) -> Option<Setting> {
    merged
        .settings
        .iter()
        .filter(|m| m.setting.setting_type == SETTING)
        .find_map(|m| serde_json::from_value(m.setting.value.clone()).ok())
}

/// Apply the held setting (or undo it when none is held) and keep the watcher running.
pub fn configure(dir: &Path, sys: &dyn Sys, merged: &MergedPolicy) -> Vec<String> {
    let s = setting(merged);
    if s.is_none() && runtime(dir).is_none() && load(dir).active.is_none() {
        return vec![];
    }
    let Some(rt) = bus_runtime(dir, sys) else {
        return vec![];
    };
    let problems = rt.configure(sys, s.clone(), Utc::now());
    if s.is_some() {
        watch(&rt);
    }
    crate::ebpf::sync_read_only_usb();
    problems
}

fn bus_runtime(dir: &Path, sys: &dyn Sys) -> Option<Arc<Runtime>> {
    if let Some(rt) = runtime(dir) {
        return Some(rt);
    }
    let bus = platform_bus(sys)?;
    Some(runtime_with(dir, move || bus))
}

/// Start the platform's watcher once per process.
fn watch(rt: &Arc<Runtime>) {
    let mut w = rt.watching.lock().unwrap_or_else(|e| e.into_inner());
    if *w {
        return;
    }
    *w = true;
    #[cfg(target_os = "linux")]
    linux::watch(rt.clone());
    #[cfg(windows)]
    windows::watch(rt.clone());
}

/// Unenroll: undo everything, whatever the policy says.
pub fn teardown_all(dir: &Path, sys: &dyn Sys) -> Vec<String> {
    let Some(rt) = bus_runtime(dir, sys) else {
        return vec![];
    };
    rt.configure(sys, None, Utc::now())
}

/// The inventory section `usb`, while a setting asks for it.
pub fn inventory(dir: &Path) -> Option<Value> {
    runtime(dir)?.inventory()
}

/// `mydm-agent usb-release` (the systemd unit's `ExecStopPost`): unless the setting asks to keep
/// devices out, new devices may come in while the agent isn't running (owner, 21 Dec 2026).
pub fn release_on_stop(dir: &Path, sys: &dyn Sys) -> Result<()> {
    let book = load(dir);
    let fail_closed = book
        .active
        .as_ref()
        .is_some_and(|s| s.fail_closed && s.mode.blocks());
    #[cfg(target_os = "linux")]
    if !fail_closed {
        sysfs::open_defaults(&sysfs::RealFs, sysfs::DEVICES);
    }
    let _ = (sys, fail_closed);
    Ok(())
}

// =============================================================================================
// Talking to the server
// =============================================================================================

pub async fn sync(client: &Client, dir: &Path) -> Result<()> {
    let Some(rt) = runtime(dir) else {
        return Ok(());
    };
    let (events, requests) = {
        let st = rt.lock();
        if st.book.server_lacks_endpoint
            || (st.book.events.is_empty()
                && st.book.requests.is_empty()
                && !st
                    .book
                    .request_states
                    .values()
                    .any(|s| s.state == RequestState::Pending))
        {
            return Ok(());
        }
        (st.book.events.clone(), st.book.requests.clone())
    };
    let batch = EventBatch {
        v: 1,
        events: events.iter().take(core::MAX_EVENTS).cloned().collect(),
        requests: requests.iter().take(core::MAX_REQUESTS).cloned().collect(),
    };
    let resp = client.post("/device/v1/usb/events", &batch).await?;
    if resp.status == reqwest::StatusCode::NOT_FOUND {
        let mut st = rt.lock();
        st.book.server_lacks_endpoint = true;
        for s in st.book.request_states.values_mut() {
            if s.state == RequestState::Pending {
                s.state = RequestState::Unknown;
                s.message = Some("the MDM server doesn't take USB requests yet".into());
            }
        }
        return Ok(());
    }
    let answer: EventAnswer = resp.ok()?.json()?;
    {
        let mut st = rt.lock();
        let sent: BTreeMap<Uuid, u32> = batch.events.iter().map(|e| (e.id, e.count)).collect();
        // An event whose count grew on its way stays with what was added since, under a new id.
        st.book.events.retain_mut(|e| match sent.get(&e.id) {
            Some(c) if e.count > *c => {
                e.count -= c;
                e.id = Uuid::new_v4();
                true
            }
            Some(_) => false,
            None => true,
        });
        let rq: BTreeSet<Uuid> = batch.requests.iter().map(|r| r.id).collect();
        st.book.requests.retain(|r| !rq.contains(&r.id));
        apply_decisions(&mut st.book, &answer.decisions);
        st.last.clear();
    }
    rt.flush();
    Ok(())
}

pub fn apply_decisions(b: &mut Book, decisions: &[RequestDecision]) {
    for d in decisions {
        if let Some(s) = b.request_states.get_mut(&d.id) {
            s.state = d.state;
            s.until = d.until;
            s.message = d.message.clone();
        }
    }
}

// =============================================================================================
// Commands
// =============================================================================================

pub fn allow_command(
    dir: &Path,
    sys: &dyn Sys,
    params: &Value,
    now: DateTime<Utc>,
) -> (CommandStatus, String) {
    let p: AllowParams = match serde_json::from_value(params.clone()) {
        Ok(p) => p,
        Err(e) => return (CommandStatus::Failed, format!("bad params: {e}")),
    };
    let probe = Setting {
        rules: vec![core::Rule {
            id: "exception".into(),
            action: core::RuleAction::Allow,
            matches: p.matches.clone(),
            until: None,
            note: None,
        }],
        ..Setting::default()
    };
    if let Err(e) = core::check(&probe, now) {
        return (CommandStatus::Failed, e);
    }
    let until = p
        .until
        .min(now + Duration::minutes(core::ALLOW_MAX_MINUTES as i64));
    if until <= now {
        return (
            CommandStatus::Done,
            "the exception had already ended".into(),
        );
    }
    let Some(rt) = bus_runtime(dir, sys) else {
        return (
            CommandStatus::Unsupported,
            "USB control isn't available here".into(),
        );
    };
    {
        let mut st = rt.lock();
        st.book.exceptions.retain(|e| e.matches != p.matches);
        st.book.exceptions.push(Exception {
            matches: p.matches.clone(),
            until,
            request_id: p.request_id,
        });
        if let Some(id) = p.request_id {
            if let Some(s) = st.book.request_states.get_mut(&id) {
                s.state = RequestState::Approved;
                s.until = Some(until);
            }
        }
    }
    rt.bump(sys, now);
    (
        CommandStatus::Done,
        format!(
            "USB device {}:{} allowed until {}",
            p.matches.vendor_id,
            p.matches.product_id.as_deref().unwrap_or("*"),
            until.to_rfc3339()
        ),
    )
}

pub fn suspend_command(
    dir: &Path,
    sys: &dyn Sys,
    params: &Value,
    now: DateTime<Utc>,
) -> (CommandStatus, String) {
    let p: SuspendParams = match serde_json::from_value(params.clone()) {
        Ok(p) => p,
        Err(e) => return (CommandStatus::Failed, format!("bad params: {e}")),
    };
    let minutes = p.minutes.min(core::SUSPEND_MAX_MINUTES);
    let Some(rt) = bus_runtime(dir, sys) else {
        return (
            CommandStatus::Unsupported,
            "USB control isn't available here".into(),
        );
    };
    let setting = {
        let mut st = rt.lock();
        st.book.suspend_until = (minutes > 0).then(|| now + Duration::minutes(minutes as i64));
        // Decide every device again: one let in while suspended is taken out when it ends.
        st.generation += 1;
        st.setting.clone()
    };
    let problems = rt.configure(sys, setting, now);
    let msg = if minutes == 0 {
        "USB control enforcement back on".to_string()
    } else {
        format!("USB control suspended for {minutes} minutes (audit only)")
    };
    match problems.first() {
        Some(p) => (CommandStatus::Failed, p.clone()),
        None => (CommandStatus::Done, msg),
    }
}

// =============================================================================================
// Local socket: the tray's Blocked list and Request approval
// =============================================================================================

/// The caller's own USB blocks, for `Status.blocked` (root / SYSTEM sees all).
pub fn blocked_items(
    dir: &Path,
    caller: Option<&str>,
    sees_all: bool,
) -> (Vec<BlockedItem>, Option<Setting>) {
    let Some(rt) = runtime(dir) else {
        return (vec![], None);
    };
    let st = rt.lock();
    let items = st
        .book
        .recent
        .iter()
        .filter(|r| sees_all || r.user.is_none() || r.user.as_deref() == caller)
        .map(|r| BlockedItem {
            id: r.id.to_string(),
            at: r.at,
            name: r.device.display_name(),
            path: None,
            reason: "blocked".into(),
            count: r.count,
            request: r
                .request_id
                .and_then(|id| st.book.request_states.get(&id).cloned()),
            kind: Some("usb".into()),
            device: Some(r.device.clone()),
        })
        .collect();
    (items, st.setting.clone())
}

/// Whether `block_id` is one of USB control's blocks.
pub fn owns_block(dir: &Path, block_id: &str) -> bool {
    let Ok(id) = block_id.parse::<Uuid>() else {
        return false;
    };
    runtime(dir).is_some_and(|rt| rt.lock().book.recent.iter().any(|r| r.id == id))
}

/// A user asks for a blocked device to be allowed. The device comes from the agent's own
/// record of that block, never from the client.
#[allow(clippy::too_many_arguments)]
pub fn request_approval(
    dir: &Path,
    block_id: &str,
    caller: Option<&str>,
    caller_name: Option<&str>,
    sees_all: bool,
    reason: Option<&str>,
    minutes: Option<u32>,
    now: DateTime<Utc>,
) -> Result<RequestStatus, String> {
    let rt = runtime(dir).ok_or("unknown block")?;
    let id: Uuid = block_id.parse().map_err(|_| "unknown block".to_string())?;
    let status = {
        let mut st = rt.lock();
        let Some(s) = st.setting.clone() else {
            return Err("unknown block".into());
        };
        if !s.exceptions_allowed {
            return Err("your organisation doesn't take requests for USB devices".into());
        }
        let reason: Option<String> = reason
            .map(|r| r.trim().chars().take(core::MAX_NOTE).collect::<String>())
            .filter(|r| !r.is_empty() && !r.chars().any(|c| c.is_control() && c != '\n'));
        let durations = &s.request_durations_minutes;
        let minutes = minutes.unwrap_or_else(|| durations.first().copied().unwrap_or(1440));
        if !durations.is_empty() && !durations.contains(&minutes) {
            return Err(format!(
                "choose one of the offered durations ({durations:?} minutes)"
            ));
        }
        let Some(r) = st.book.recent.iter().find(|r| r.id == id).cloned() else {
            return Err("unknown block".into());
        };
        if !sees_all && r.user.is_some() && r.user.as_deref() != caller {
            return Err("unknown block".into());
        }
        if let Some(s) = r
            .request_id
            .and_then(|rid| st.book.request_states.get(&rid))
        {
            if s.state == RequestState::Pending {
                return Ok(s.clone());
            }
        }
        if st.book.requests.len() >= MAX_PENDING_REQUESTS {
            return Err("too many requests are waiting; try again later".into());
        }
        let rid = Uuid::new_v4();
        let mut device = r.device.clone();
        if !s.report_serials {
            device.serial = None;
        }
        st.book.requests.push(DeviceRequest {
            id: rid,
            at: now,
            device,
            reason,
            minutes,
            user: caller_name
                .map(String::from)
                .or_else(|| caller.map(String::from)),
        });
        let status = RequestStatus {
            state: RequestState::Pending,
            until: None,
            message: None,
        };
        st.book.request_states.insert(rid, status.clone());
        if let Some(x) = st.book.recent.iter_mut().find(|x| x.id == id) {
            x.request_id = Some(rid);
        }
        status
    };
    rt.flush();
    Ok(status)
}

// =============================================================================================
// The setting plugin
// =============================================================================================

/// `desktop.usb_control@1`: the setting's state; the work is done by [`configure`] after the
/// round, with the setting that wins the merge.
pub struct UsbControl;

impl Plugin for UsbControl {
    fn name(&self) -> &'static str {
        "desktop.usb_control"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let s: Setting = match serde_json::from_value(value.clone()) {
            Ok(s) => s,
            Err(e) => return Applied::failed(format!("unreadable setting: {e}"), prev.cloned()),
        };
        if s.mode == Mode::Unknown {
            return Applied {
                state: SettingState::Unsupported,
                detail: Some("this agent doesn't know the mode; devices are only recorded".into()),
                record: prev.cloned(),
            };
        }
        if let Err(e) = core::check(&s, Utc::now()) {
            return Applied::failed(e, prev.cloned());
        }
        let record = Some(json!({"mode": s.mode.as_str()}));
        match support(sys, &s) {
            Ok(detail) => Applied {
                state: if prev == record.as_ref() {
                    SettingState::Compliant
                } else {
                    SettingState::Applied
                },
                detail: Some(detail),
                record,
            },
            Err(why) => Applied {
                state: SettingState::Unsupported,
                detail: Some(why),
                record,
            },
        }
    }
    /// Undone by [`configure`] once no held setting asks for USB control (doing it here would
    /// lift enforcement for a moment when one setting replaces another).
    fn remove(&self, _sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        Ok(())
    }
}

/// Whether this device can do what the setting asks, and how.
pub fn support(sys: &dyn Sys, s: &Setting) -> Result<String, String> {
    if !s.mode.blocks() {
        return Ok(format!("{}: devices recorded", s.mode.as_str()));
    }
    match sys.platform() {
        Platform::Windows => {
            // An unreadable build counts as a current Windows.
            let b = crate::winver::build(sys);
            let layered = b == 0 || b >= 19041;
            core::windows_static(s, layered)
                .map(|_| "enforced by Windows device installation restrictions".into())
        }
        Platform::Linux => {
            if sys.exists(Path::new("/sys/bus/usb/devices")) {
                Ok("enforced by the kernel's USB authorization".into())
            } else {
                Err("this system has no USB bus in /sys".into())
            }
        }
        _ => Err("USB control isn't available on this system".into()),
    }
}

#[cfg(test)]
mod tests;
