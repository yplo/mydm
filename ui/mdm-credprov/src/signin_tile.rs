// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The "Sign in with your work account" tile on the Windows sign-in screen (PLAN.md, "User
//! sign-in on enrolled devices and kiosk hardening"; `desktop.user_signin@1`). A second COM class
//! in the same DLL as the Ask IT tile, loaded by LogonUI (SYSTEM, secure desktop) for the sign-in
//! scenario only: never unlock, the administrator prompt or password changes.
//!
//! Two ways in, as the agent offers them (`status`):
//! - **MyDM password**: the person types their MyDM username and password.
//! - **Work account** (contract §23.8, added 6 Dec 2026; docs/design/identity-sso-and-sign-in-
//!   security.md, "Windows sign-in", option B): the tile shows a QR code and a code from the
//!   sign-in broker; the person signs in at the identity provider on their phone (with its MFA)
//!   and approves. The agent collects and uses the ticket by itself, then the person picks the
//!   password their account on this PC gets. No browser or web view runs on the secure desktop,
//!   and no password goes to the identity provider or the server from here.
//!
//! **Security-relevant** (owner's review). The tile shows only while the agent offers the sign-in
//! (policy on and no account provisioned yet). Typed passwords go only to the agent's SYSTEM-only
//! pipe; the agent checks the person with the server, sets the device up and creates the local
//! account. Only then does the tile hand Windows the local account and the password, as an
//! ordinary interactive logon, so Windows' own checks (LSA, the account's password) decide. The
//! tile keeps a password in memory only until it has been handed over, then overwrites it.
//! Waiting for the agent happens on background threads; the tile is told to look again through
//! `ICredentialProviderEvents::CredentialsChanged`.

#![allow(non_snake_case)]

use crate::signin_text::{self as text, BrokerNext, Next, Offer};
use mdm_core::user_signin::{BrokerShown, LocalOp};
use std::ffi::c_void;
use std::sync::{Arc, Mutex, MutexGuard};
use windows::Win32::Foundation::{
    CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, NTSTATUS,
};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::System::Com::{CoTaskMemAlloc, IClassFactory, IClassFactory_Impl};
use windows::Win32::UI::Shell::*;
use windows_core::{implement, IUnknown, Interface, Ref, Result, BOOL, GUID, PCWSTR, PWSTR};

const F_TITLE: u32 = 0;
const F_USER: u32 = 1;
const F_PASS: u32 = 2;
const F_NEW: u32 = 3;
const F_NEW2: u32 = 4;
const F_SUBMIT: u32 = 5;
const F_STATUS: u32 = 6;
/// The tile's picture: the MyDM mark (added 5 Dec 2026, after the existing IDs); the QR code
/// while a work-account code is shown.
const F_IMAGE: u32 = 7;
/// Work account (6 Dec 2026): the code `ABCD-EFGH` under the QR code.
const F_CODE: u32 = 8;
/// Switch between the two ways in, or get a new code.
const F_LINK: u32 = 9;
const FIELDS: u32 = 10;

/// Pixels a side of the QR code picture (LogonUI shows the tile picture at about this size).
const QR_SIDE: usize = 192;

pub fn clsid() -> GUID {
    // Same as crate::SIGNIN_CLSID (checked by a test).
    GUID::from_u128(0x7b0c6f4e_3d1a_4f7e_9a52_6c1e8d2b9f30)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn co_str(s: &str) -> Result<PWSTR> {
    let w: Vec<u16> = s.encode_utf16().chain(Some(0)).collect();
    let p = unsafe { CoTaskMemAlloc(w.len() * 2) } as *mut u16;
    if p.is_null() {
        return Err(E_OUTOFMEMORY.into());
    }
    unsafe { std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len()) };
    Ok(PWSTR(p))
}

fn wipe(s: &mut String) {
    // SAFETY: zero bytes keep the string valid UTF-8.
    unsafe { s.as_bytes_mut().iter_mut().for_each(|b| *b = 0) };
    s.clear();
}

#[derive(Clone, PartialEq, Eq)]
enum Phase {
    Ready,
    /// The agent is checking and setting the PC up (or getting a code).
    Working,
    /// Signed in: hand Windows this account (with `Shared::fields.password`).
    Go(String),
    Problem(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Password,
    Broker,
}

#[derive(Default)]
struct Fields {
    user: String,
    password: String,
    new: String,
    new2: String,
}

/// The work account's request on screen.
#[derive(Default)]
struct Broker {
    shown: Option<BrokerShown>,
    /// The QR code picture: side and pixels.
    qr: Option<(usize, Vec<u32>)>,
    /// The person approved: the tile asks for the account's password.
    approved: bool,
    /// Bumped whenever the request on screen is dropped, so its polling thread stops.
    generation: u64,
}

struct Shared {
    offer: Offer,
    mode: Mode,
    fields: Fields,
    /// The agent asked for a new password (one-time password, or the work account's password);
    /// the line to show.
    want_new: Option<String>,
    phase: Phase,
    /// The field that gets the keyboard: Enter in an empty field moves on to the next one,
    /// so the tile works from the keyboard alone (and over remote consoles that drop Tab).
    focus: u32,
    broker: Broker,
}

impl Shared {
    fn new() -> Shared {
        Shared {
            offer: Offer::default(),
            mode: Mode::Password,
            fields: Fields::default(),
            want_new: None,
            phase: Phase::Ready,
            focus: F_USER,
            broker: Broker::default(),
        }
    }
    /// Take what the agent offers; the work account comes first where it is offered.
    fn set_offer(&mut self, offer: Offer) {
        self.offer = offer;
        self.mode = if offer.work_account {
            Mode::Broker
        } else {
            Mode::Password
        };
    }
    fn wipe_secrets(&mut self) {
        wipe(&mut self.fields.password);
        wipe(&mut self.fields.new);
        wipe(&mut self.fields.new2);
    }
    /// Drop the work account's request (its polling thread stops at its next tick).
    fn drop_request(&mut self) {
        self.broker.generation += 1;
        self.broker.shown = None;
        self.broker.qr = None;
        self.broker.approved = false;
        self.want_new = None;
    }
    /// Whether the work account's request is over (a problem shown, nothing on screen).
    fn broker_over(&self) -> bool {
        self.mode == Mode::Broker
            && self.broker.shown.is_none()
            && !self.broker.approved
            && matches!(self.phase, Phase::Problem(_))
    }
    /// The link's text, or `None` when it is hidden.
    fn link(&self) -> Option<String> {
        match self.mode {
            Mode::Password => self.offer.work_account.then(text::use_phone),
            Mode::Broker if self.broker_over() => Some(text::new_code()),
            Mode::Broker => self.offer.password.then(text::use_password),
        }
    }
}

/// Let Windows ask the tile again (field states, focus) from a short-lived thread.
fn refresh(events: Option<Events>) {
    if let Some(ev) = events {
        std::thread::spawn(move || {
            // Moved whole: the wrapper is what is Send.
            let ev = ev;
            std::thread::sleep(std::time::Duration::from_millis(150));
            unsafe {
                let _ = ev.0.CredentialsChanged(ev.1);
            }
        });
    }
}

/// Tell Windows at once (from a background thread that is done waiting).
fn changed(events: &Option<Events>) {
    if let Some(Events(e, ctx)) = events {
        unsafe {
            let _ = e.CredentialsChanged(*ctx);
        }
    }
}

struct Events(ICredentialProviderEvents, usize);
unsafe impl Send for Events {}

fn events_of(m: &Mutex<Option<Events>>) -> Option<Events> {
    lock(m).as_ref().map(|Events(e, c)| Events(e.clone(), *c))
}

#[implement(ICredentialProvider)]
struct Provider {
    shared: Arc<Mutex<Shared>>,
    events: Arc<Mutex<Option<Events>>>,
    tile: Mutex<Option<ICredentialProviderCredential>>,
}

impl ICredentialProvider_Impl for Provider_Impl {
    fn SetUsageScenario(&self, cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO, _: u32) -> Result<()> {
        // The sign-in screen only.
        if cpus != CPUS_LOGON {
            return Err(E_NOTIMPL.into());
        }
        lock(&self.shared).set_offer(text::offer());
        Ok(())
    }
    fn SetSerialization(
        &self,
        _: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
    ) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn Advise(&self, pcpe: Ref<'_, ICredentialProviderEvents>, ctx: usize) -> Result<()> {
        *lock(&self.events) = pcpe.ok().ok().map(|e| Events(e.clone(), ctx));
        // At boot the sign-in screen may come up before the agent: keep asking for a while and
        // show the tile once the agent offers the sign-in.
        if !lock(&self.shared).offer.any() {
            let shared = self.shared.clone();
            let events = events_of(&self.events);
            std::thread::spawn(move || {
                let events = events;
                for _ in 0..60 {
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    let offer = text::offer();
                    if offer.any() {
                        lock(&shared).set_offer(offer);
                        changed(&events);
                        return;
                    }
                }
            });
        }
        Ok(())
    }
    fn UnAdvise(&self) -> Result<()> {
        *lock(&self.events) = None;
        Ok(())
    }
    fn GetFieldDescriptorCount(&self) -> Result<u32> {
        Ok(FIELDS)
    }
    fn GetFieldDescriptorAt(&self, i: u32) -> Result<*mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR> {
        let (ty, label) = match i {
            F_TITLE => (CPFT_LARGE_TEXT, text::title()),
            F_USER => (CPFT_EDIT_TEXT, text::username_label()),
            F_PASS => (CPFT_PASSWORD_TEXT, text::password_label()),
            F_NEW => (CPFT_PASSWORD_TEXT, text::new_password_label()),
            F_NEW2 => (CPFT_PASSWORD_TEXT, text::repeat_label()),
            F_SUBMIT => (CPFT_SUBMIT_BUTTON, String::new()),
            F_STATUS => (CPFT_SMALL_TEXT, String::new()),
            F_IMAGE => (CPFT_TILE_IMAGE, "MyDM".to_string()),
            F_CODE => (CPFT_LARGE_TEXT, String::new()),
            F_LINK => (CPFT_COMMAND_LINK, String::new()),
            _ => return Err(E_INVALIDARG.into()),
        };
        let d =
            unsafe { CoTaskMemAlloc(std::mem::size_of::<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR>()) }
                as *mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR;
        if d.is_null() {
            return Err(E_OUTOFMEMORY.into());
        }
        unsafe {
            d.write(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR {
                dwFieldID: i,
                cpft: ty,
                pszLabel: co_str(&label)?,
                guidFieldType: GUID::zeroed(),
            })
        };
        Ok(d)
    }
    fn GetCredentialCount(
        &self,
        count: *mut u32,
        default: *mut u32,
        auto: *mut BOOL,
    ) -> Result<()> {
        if count.is_null() || default.is_null() || auto.is_null() {
            return Err(E_POINTER.into());
        }
        let s = lock(&self.shared);
        unsafe {
            if s.offer.any() {
                *count = 1;
                // The work-account tile first while the PC has nobody's account yet.
                *default = 0;
                // Once the agent said yes, Windows asks for the credential by itself.
                *auto = BOOL::from(matches!(s.phase, Phase::Go(_)));
            } else {
                *count = 0;
                *default = CREDENTIAL_PROVIDER_NO_DEFAULT;
                *auto = BOOL(0);
            }
        }
        Ok(())
    }
    fn GetCredentialAt(&self, i: u32) -> Result<ICredentialProviderCredential> {
        if i != 0 || !lock(&self.shared).offer.any() {
            return Err(E_INVALIDARG.into());
        }
        let mut t = lock(&self.tile);
        if t.is_none() {
            *t = Some(
                Tile {
                    shared: self.shared.clone(),
                    events: self.events.clone(),
                }
                .into(),
            );
        }
        t.clone().ok_or_else(|| E_INVALIDARG.into())
    }
}

#[implement(ICredentialProviderCredential)]
struct Tile {
    shared: Arc<Mutex<Shared>>,
    events: Arc<Mutex<Option<Events>>>,
}

/// MyDM password: ask the agent on a background thread, then let Windows look at the tile again.
fn start(shared: Arc<Mutex<Shared>>, events: Option<Events>) {
    std::thread::spawn(move || {
        let line = {
            let s = lock(&shared);
            let new = s.want_new.is_some().then(|| s.fields.new.as_str());
            text::request(
                LocalOp::Signin,
                s.fields.user.trim(),
                &s.fields.password,
                new,
            )
        };
        let answer = text::ask(&line);
        let mut line = line;
        wipe(&mut line);
        {
            let mut s = lock(&shared);
            s.phase = match answer.as_ref().map(text::next) {
                None => Phase::Problem(text::agent_missing()),
                Some(Next::SignIn { account }) => {
                    if s.want_new.is_some() {
                        // The account has the new password now.
                        let new = std::mem::take(&mut s.fields.new);
                        let mut old = std::mem::replace(&mut s.fields.password, new);
                        wipe(&mut old);
                        wipe(&mut s.fields.new2);
                    }
                    Phase::Go(account)
                }
                Some(Next::NewPassword(m)) => {
                    s.want_new = Some(m);
                    s.focus = F_NEW;
                    Phase::Ready
                }
                Some(Next::Problem(m)) => {
                    wipe(&mut s.fields.password);
                    s.focus = F_PASS;
                    Phase::Problem(m)
                }
            };
        }
        changed(&events);
    });
}

/// Work account: get a code from the agent, show it, and ask how it stands until the person has
/// decided, the code expired or the tile dropped it.
fn start_broker(shared: Arc<Mutex<Shared>>, events: Option<Events>) {
    let generation = {
        let mut s = lock(&shared);
        s.drop_request();
        s.phase = Phase::Working;
        s.broker.generation
    };
    std::thread::spawn(move || {
        let events = events;
        let current = |s: &Shared| s.broker.generation == generation && s.mode == Mode::Broker;
        let answer = text::ask(&text::broker_request(LocalOp::BrokerRequest, None, None));
        let shown = {
            let mut s = lock(&shared);
            if !current(&s) {
                return;
            }
            match answer.as_ref().map(text::broker_next) {
                Some(BrokerNext::Show(b)) => {
                    s.broker.qr = text::qr_of(&b).map(|q| text::qr_pixels(&q, QR_SIDE));
                    s.broker.shown = Some(b.clone());
                    s.phase = Phase::Ready;
                    Some(b)
                }
                Some(other) => {
                    s.phase = Phase::Problem(other.message());
                    None
                }
                None => {
                    s.phase = Phase::Problem(text::agent_missing());
                    None
                }
            }
        };
        changed(&events);
        let Some(b) = shown else { return };
        let tick = std::time::Duration::from_secs(u64::from(b.interval_secs.clamp(1, 30)));
        loop {
            std::thread::sleep(tick);
            if !current(&lock(&shared)) {
                return;
            }
            let answer = if chrono::Utc::now() > b.expires_at + chrono::Duration::seconds(10) {
                Some(BrokerNext::Over(text::expired()))
            } else {
                text::ask(&text::broker_request(
                    LocalOp::BrokerPoll,
                    Some(b.request_id),
                    None,
                ))
                .as_ref()
                .map(text::broker_next)
            };
            {
                let mut s = lock(&shared);
                if !current(&s) {
                    return;
                }
                match answer {
                    Some(BrokerNext::Wait | BrokerNext::Show(_)) => continue,
                    Some(BrokerNext::ChoosePassword(m)) => {
                        s.broker.approved = true;
                        s.broker.qr = None;
                        s.want_new = Some(m);
                        s.focus = F_NEW;
                        s.phase = Phase::Ready;
                    }
                    Some(other) => {
                        s.drop_request();
                        s.phase = Phase::Problem(other.message());
                    }
                    None => {
                        s.drop_request();
                        s.phase = Phase::Problem(text::agent_missing());
                    }
                }
            }
            changed(&events);
            return;
        }
    });
}

/// Work account: the person picked the account's password; the agent sets the PC up and makes
/// the account.
fn complete_broker(shared: Arc<Mutex<Shared>>, events: Option<Events>) {
    std::thread::spawn(move || {
        let line = {
            let s = lock(&shared);
            let id = s.broker.shown.as_ref().map(|b| b.request_id);
            text::broker_request(LocalOp::BrokerComplete, id, Some(&s.fields.new))
        };
        let answer = text::ask(&line);
        let mut line = line;
        wipe(&mut line);
        {
            let mut s = lock(&shared);
            s.phase = match answer.as_ref().map(text::broker_next) {
                None => Phase::Problem(text::agent_missing()),
                Some(BrokerNext::SignIn { account }) => {
                    let new = std::mem::take(&mut s.fields.new);
                    let mut old = std::mem::replace(&mut s.fields.password, new);
                    wipe(&mut old);
                    wipe(&mut s.fields.new2);
                    Phase::Go(account)
                }
                Some(BrokerNext::PasswordAgain(m)) => {
                    wipe(&mut s.fields.new);
                    wipe(&mut s.fields.new2);
                    s.want_new = Some(m);
                    s.focus = F_NEW;
                    Phase::Ready
                }
                // The approval stays (the device is still being set up): press again later.
                Some(BrokerNext::Retry(m)) => Phase::Problem(m),
                Some(other) => {
                    s.wipe_secrets();
                    s.drop_request();
                    Phase::Problem(other.message())
                }
            };
        }
        changed(&events);
    });
}

impl Tile_Impl {
    fn events(&self) -> Option<Events> {
        events_of(&self.events)
    }
    /// Get a work-account code when the tile is in that mode and shows none.
    fn broker_if_needed(&self) {
        let needed = {
            let s = lock(&self.shared);
            s.mode == Mode::Broker
                && s.broker.shown.is_none()
                && !s.broker.approved
                && s.phase == Phase::Ready
        };
        if needed {
            start_broker(self.shared.clone(), self.events());
        }
    }
}

impl ICredentialProviderCredential_Impl for Tile_Impl {
    fn Advise(&self, _: Ref<'_, ICredentialProviderCredentialEvents>) -> Result<()> {
        Ok(())
    }
    fn UnAdvise(&self) -> Result<()> {
        Ok(())
    }
    fn SetSelected(&self) -> Result<BOOL> {
        self.broker_if_needed();
        Ok(BOOL::from(matches!(lock(&self.shared).phase, Phase::Go(_))))
    }
    fn SetDeselected(&self) -> Result<()> {
        let mut s = lock(&self.shared);
        if !matches!(s.phase, Phase::Working | Phase::Go(_)) {
            s.wipe_secrets();
            // A code nobody looks at stops being polled; a new one comes when the tile is
            // selected again. An approval waiting for its password stays.
            if s.mode == Mode::Broker && !s.broker.approved {
                s.drop_request();
                s.phase = Phase::Ready;
            }
        }
        Ok(())
    }
    fn GetFieldState(
        &self,
        id: u32,
        state: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
        interactive: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        if state.is_null() || interactive.is_null() {
            return Err(E_POINTER.into());
        }
        let (mode, want_new, focus, showing, approved, link) = {
            let s = lock(&self.shared);
            (
                s.mode,
                s.want_new.is_some(),
                s.focus,
                s.broker.shown.is_some() && !s.broker.approved,
                s.broker.approved,
                s.link().is_some(),
            )
        };
        let f = |field: u32| {
            if field == focus {
                CPFIS_FOCUSED
            } else {
                CPFIS_NONE
            }
        };
        let shown = |on: bool, field: u32| {
            if on {
                (CPFS_DISPLAY_IN_SELECTED_TILE, f(field))
            } else {
                (CPFS_HIDDEN, CPFIS_NONE)
            }
        };
        let password_mode = mode == Mode::Password;
        let (s, i) = match id {
            F_TITLE | F_IMAGE => (CPFS_DISPLAY_IN_BOTH, CPFIS_NONE),
            F_USER => shown(password_mode, F_USER),
            F_PASS => shown(password_mode, F_PASS),
            F_NEW => shown(want_new, F_NEW),
            F_NEW2 => shown(want_new, F_NEW2),
            F_SUBMIT => shown(password_mode || approved, F_SUBMIT),
            F_STATUS => (CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE),
            F_CODE => shown(!password_mode && showing, F_CODE),
            F_LINK => shown(link, F_LINK),
            _ => return Err(E_INVALIDARG.into()),
        };
        unsafe {
            *state = s;
            *interactive = i;
        }
        Ok(())
    }
    fn GetStringValue(&self, id: u32) -> Result<PWSTR> {
        let s = lock(&self.shared);
        let broker = s.mode == Mode::Broker;
        let v = match id {
            F_TITLE => text::title(),
            F_USER => s.fields.user.clone(),
            // Password fields are never read back.
            F_PASS | F_NEW | F_NEW2 => String::new(),
            F_STATUS => match &s.phase {
                Phase::Working if broker && !s.broker.approved => text::getting_code(),
                Phase::Working => text::working(),
                Phase::Problem(m) => m.clone(),
                _ => match (&s.want_new, &s.broker.shown) {
                    (Some(m), _) => m.clone(),
                    (None, Some(b)) if broker => text::scan_info(&b.url),
                    _ => String::new(),
                },
            },
            F_CODE => s
                .broker
                .shown
                .as_ref()
                .map(text::shown_code)
                .unwrap_or_default(),
            F_LINK => s.link().unwrap_or_default(),
            F_SUBMIT | F_IMAGE => String::new(),
            _ => return Err(E_INVALIDARG.into()),
        };
        co_str(&v)
    }
    fn GetBitmapValue(&self, id: u32) -> Result<HBITMAP> {
        if id != F_IMAGE {
            return Err(E_INVALIDARG.into());
        }
        let qr = {
            let s = lock(&self.shared);
            match (&s.broker.qr, s.mode) {
                (Some((side, px)), Mode::Broker) => crate::picture::qr_bitmap(*side, px),
                _ => None,
            }
        };
        qr.or_else(crate::picture::tile_bitmap)
            .ok_or_else(|| E_NOTIMPL.into())
    }
    fn GetCheckboxValue(&self, _: u32, _: *mut BOOL, _: *mut PWSTR) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn GetSubmitButtonValue(&self, id: u32) -> Result<u32> {
        if id != F_SUBMIT {
            return Err(E_INVALIDARG.into());
        }
        Ok(if lock(&self.shared).want_new.is_some() {
            F_NEW2
        } else {
            F_PASS
        })
    }
    fn GetComboBoxValueCount(&self, _: u32, _: *mut u32, _: *mut u32) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn GetComboBoxValueAt(&self, _: u32, _: u32) -> Result<PWSTR> {
        Err(E_NOTIMPL.into())
    }
    fn SetStringValue(&self, id: u32, psz: &PCWSTR) -> Result<()> {
        let v = if psz.is_null() {
            String::new()
        } else {
            unsafe { psz.to_string() }.unwrap_or_default()
        };
        let v: String = v.chars().take(256).collect();
        let mut s = lock(&self.shared);
        let slot = match id {
            F_USER => &mut s.fields.user,
            F_PASS => &mut s.fields.password,
            F_NEW => &mut s.fields.new,
            F_NEW2 => &mut s.fields.new2,
            _ => return Err(E_INVALIDARG.into()),
        };
        wipe(slot);
        *slot = v;
        Ok(())
    }
    fn SetCheckboxValue(&self, _: u32, _: BOOL) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn SetComboBoxSelectedValue(&self, _: u32, _: u32) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn CommandLinkClicked(&self, id: u32) -> Result<()> {
        if id != F_LINK {
            return Err(E_INVALIDARG.into());
        }
        {
            let mut s = lock(&self.shared);
            if matches!(s.phase, Phase::Working | Phase::Go(_)) {
                return Ok(());
            }
            let over = s.broker_over();
            s.wipe_secrets();
            s.drop_request();
            s.phase = Phase::Ready;
            match s.mode {
                // "Get a new code" stays in the mode; the other link switches.
                Mode::Broker if over => {}
                Mode::Broker => {
                    s.mode = Mode::Password;
                    s.focus = F_USER;
                }
                Mode::Password => s.mode = Mode::Broker,
            }
        }
        self.broker_if_needed();
        refresh(self.events());
        Ok(())
    }
    fn GetSerialization(
        &self,
        response: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        serialization: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        status: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        if response.is_null() || serialization.is_null() || status.is_null() || icon.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe {
            *status = PWSTR::null();
            *icon = CPSI_NONE;
        }
        let (phase, mode, approved) = {
            let s = lock(&self.shared);
            (s.phase.clone(), s.mode, s.broker.approved)
        };
        match phase {
            Phase::Go(account) => {
                let mut s = lock(&self.shared);
                let packed = pack::logon(&account, &s.fields.password);
                wipe(&mut s.fields.password);
                s.phase = Phase::Ready;
                s.drop_request();
                let (buf, package) = packed?;
                unsafe {
                    (*serialization).ulAuthenticationPackage = package;
                    (*serialization).clsidCredentialProvider = clsid();
                    (*serialization).cbSerialization = buf.1;
                    (*serialization).rgbSerialization = buf.0;
                    *response = CPGSR_RETURN_CREDENTIAL_FINISHED;
                }
            }
            Phase::Working => unsafe {
                *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
            },
            Phase::Ready | Phase::Problem(_) if mode == Mode::Broker && !approved => {
                // Nothing to submit until the person approved on their phone; Enter after the
                // request ended asks for a new code.
                let over = {
                    let mut s = lock(&self.shared);
                    let over = s.broker_over();
                    if over {
                        s.phase = Phase::Ready;
                    }
                    over
                };
                if over {
                    self.broker_if_needed();
                }
                unsafe { *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED };
            }
            Phase::Ready | Phase::Problem(_) => {
                let mut s = lock(&self.shared);
                // Enter in a field that isn't the last one: move on to the next empty one.
                let next = if mode == Mode::Password && s.fields.user.trim().is_empty() {
                    Some(F_USER)
                } else if mode == Mode::Password && s.fields.password.is_empty() {
                    Some(F_PASS)
                } else if s.want_new.is_some() && s.fields.new.is_empty() {
                    Some(F_NEW)
                } else if s.want_new.is_some() && s.fields.new2.is_empty() {
                    Some(F_NEW2)
                } else {
                    None
                };
                if let Some(field) = next {
                    s.focus = field;
                    drop(s);
                    refresh(self.events());
                    unsafe { *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED };
                    return Ok(());
                }
                if s.want_new.is_some() && s.fields.new != s.fields.new2 {
                    s.phase = Phase::Problem(text::mismatch());
                    unsafe { *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED };
                    return Ok(());
                }
                s.phase = Phase::Working;
                drop(s);
                if mode == Mode::Broker {
                    complete_broker(self.shared.clone(), self.events());
                } else {
                    start(self.shared.clone(), self.events());
                }
                unsafe { *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED };
            }
        }
        Ok(())
    }
    fn ReportResult(
        &self,
        _: NTSTATUS,
        _: NTSTATUS,
        status: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        unsafe {
            if !status.is_null() {
                *status = PWSTR::null();
            }
            if !icon.is_null() {
                *icon = CPSI_NONE;
            }
        }
        Ok(())
    }
}

/// KERB_INTERACTIVE_UNLOCK_LOGON for a local account (domain = this computer), packed as LogonUI
/// expects: the UNICODE_STRING buffers follow the structure and hold offsets from its start.
mod pack {
    use super::*;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::Authentication::Identity::LSA_UNICODE_STRING as UNICODE_STRING;
    use windows::Win32::Security::Authentication::Identity::{
        KerbInteractiveLogon, LsaConnectUntrusted, LsaDeregisterLogonProcess,
        LsaLookupAuthenticationPackage, KERB_INTERACTIVE_LOGON, KERB_INTERACTIVE_UNLOCK_LOGON,
        LSA_STRING,
    };
    use windows::Win32::System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW};

    fn computer_name() -> Result<Vec<u16>> {
        let mut len = 0u32;
        let _ = unsafe { GetComputerNameExW(ComputerNameNetBIOS, None, &mut len) };
        let mut buf = vec![0u16; len as usize + 1];
        unsafe {
            GetComputerNameExW(ComputerNameNetBIOS, Some(PWSTR(buf.as_mut_ptr())), &mut len)?
        };
        buf.truncate(len as usize);
        Ok(buf)
    }

    fn negotiate() -> Result<u32> {
        let mut lsa = HANDLE::default();
        unsafe { LsaConnectUntrusted(&mut lsa).ok()? };
        let name = b"Negotiate";
        let s = LSA_STRING {
            Length: name.len() as u16,
            MaximumLength: name.len() as u16,
            Buffer: windows_core::PSTR(name.as_ptr() as *mut u8),
        };
        let mut package = 0u32;
        let r = unsafe { LsaLookupAuthenticationPackage(lsa, &s, &mut package) };
        unsafe {
            let _ = LsaDeregisterLogonProcess(lsa);
        }
        r.ok()?;
        Ok(package)
    }

    /// The packed buffer (CoTaskMem, owned by LogonUI afterwards), its size, and the package.
    pub fn logon(account: &str, password: &str) -> Result<((*mut u8, u32), u32)> {
        let domain = computer_name()?;
        let user: Vec<u16> = account.encode_utf16().collect();
        let mut pw: Vec<u16> = password.encode_utf16().collect();
        let head = std::mem::size_of::<KERB_INTERACTIVE_UNLOCK_LOGON>();
        let total = head + (domain.len() + user.len() + pw.len()) * 2;
        let buf = unsafe { CoTaskMemAlloc(total) } as *mut u8;
        if buf.is_null() {
            return Err(E_OUTOFMEMORY.into());
        }
        unsafe {
            std::ptr::write_bytes(buf, 0, total);
            let mut off = head;
            let mut put = |v: &[u16]| -> UNICODE_STRING {
                std::ptr::copy_nonoverlapping(v.as_ptr() as *const u8, buf.add(off), v.len() * 2);
                let u = UNICODE_STRING {
                    Length: (v.len() * 2) as u16,
                    MaximumLength: (v.len() * 2) as u16,
                    // An offset, not a pointer: LogonUI unpacks it.
                    Buffer: PWSTR(off as *mut u16),
                };
                off += v.len() * 2;
                u
            };
            let d = put(&domain);
            let u = put(&user);
            let p = put(&pw);
            let k = buf as *mut KERB_INTERACTIVE_UNLOCK_LOGON;
            (*k).Logon = KERB_INTERACTIVE_LOGON {
                MessageType: KerbInteractiveLogon,
                LogonDomainName: d,
                UserName: u,
                Password: p,
            };
        }
        pw.iter_mut().for_each(|c| *c = 0);
        let package = match negotiate() {
            Ok(p) => p,
            Err(e) => {
                unsafe {
                    std::ptr::write_bytes(buf, 0, total);
                    windows::Win32::System::Com::CoTaskMemFree(Some(buf as *const c_void));
                }
                return Err(e);
            }
        };
        Ok(((buf, total as u32), package))
    }
}

#[implement(IClassFactory)]
pub struct Factory;

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(
        &self,
        outer: Ref<'_, IUnknown>,
        riid: *const GUID,
        out: *mut *mut c_void,
    ) -> Result<()> {
        if out.is_null() || riid.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe { *out = std::ptr::null_mut() };
        if outer.ok().is_ok() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }
        let p: ICredentialProvider = Provider {
            shared: Arc::new(Mutex::new(Shared::new())),
            events: Arc::new(Mutex::new(None)),
            tile: Mutex::new(None),
        }
        .into();
        unsafe { p.query(riid, out).ok() }
    }
    fn LockServer(&self, _: BOOL) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn clsid_matches() {
        assert_eq!(
            format!("{:?}", super::clsid()).to_uppercase(),
            crate::SIGNIN_CLSID.to_uppercase()
        );
    }
}
