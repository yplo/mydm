// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The second factor at the Windows sign-in and unlock screens (`desktop.signin_factor@1`,
//! contract §35.4, docs/design/identity-sso-and-sign-in-security.md "Second factors at the OS
//! sign-in"). A credential provider that **wraps** Windows' own password provider, and a filter
//! that hides the unwrapped one in the scenarios this one covers (sign-in and unlock), the
//! approach privacyIDEA's provider uses. Every tile, field and step of the password provider is
//! passed through; this provider adds a code field, an unlock-code field, a line of text and a
//! "can't use my app" link, and holds back the inner credential until the agent says yes.
//!
//! **Security-relevant** (owner's review). Flow at Submit: the account comes from the tile (the
//! user's SID, or the typed name looked up); `factor_status` over the agent's SYSTEM-only pipe
//! says whether a factor is needed. If so the tile asks for the code (`factor_check`) or, for
//! someone without a usable factor, an offline unlock code for `bypass_signin_factor`; only then
//! does it ask the inner credential for its serialization, which Windows checks as always (LSA,
//! the account's password). The tile never sees or keeps the password: the inner credential
//! holds it. When the agent doesn't answer it fails closed for every account but the built-in
//! Administrator. Windows Hello (PIN, face, fingerprint) and smart cards are not wrapped: they
//! are strong sign-ins of their own. The agent registers the provider and the filter only while
//! the setting is on (`plugins::signin_factor`).

#![allow(non_snake_case)]

use crate::factor_text::{self as text, Checked, KeyStep, Step};
use mdm_core::signin_factor::Surface;
use mdm_core::user_signin::{LocalOp, LocalResult};
use std::ffi::c_void;
use std::sync::{Arc, Mutex, MutexGuard};
use windows::Win32::Foundation::{
    CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, E_UNEXPECTED,
    NTSTATUS,
};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::System::Com::{
    CoCreateInstance, CoTaskMemAlloc, CoTaskMemFree, IClassFactory, IClassFactory_Impl,
    CLSCTX_INPROC_SERVER,
};
use windows::Win32::UI::Shell::*;
use windows_core::{implement, IUnknown, Interface, Ref, Result, BOOL, GUID, PCWSTR, PWSTR};

/// Windows' password provider (CLSID_PasswordCredentialProvider).
pub const PASSWORD_PROVIDER: GUID = GUID::from_u128(0x60b78e88_ead8_445c_9cfd_0b87f74ea6cd);

pub fn clsid() -> GUID {
    // Same as crate::FACTOR_CLSID (checked by a test).
    GUID::from_u128(0x5a1f3c2e_8b47_4d19_a6e0_3c9b2f71d846)
}

pub fn filter_clsid() -> GUID {
    // Same as crate::FACTOR_FILTER_CLSID (checked by a test).
    GUID::from_u128(0x9d4e7b10_2c63_4a8f_b1d5_e07a6c3f2984)
}

/// Our fields, after the inner provider's `n` fields.
const F_CODE: u32 = 0;
const F_UNLOCK: u32 = 1;
const F_INFO: u32 = 2;
const F_LINK: u32 = 3;
/// The security key's PIN (contract §35.9), shown with the code when the account has a key and
/// the policy wants its PIN.
const F_PIN: u32 = 4;
const OURS: u32 = 5;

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

/// Provider events, to make LogonUI read the tiles again after a step changes.
#[derive(Clone)]
struct Events(ICredentialProviderEvents, usize);
unsafe impl Send for Events {}

fn refresh(events: &Arc<Mutex<Option<Events>>>) {
    if let Some(ev) = lock(events).clone() {
        std::thread::spawn(move || {
            let ev = ev;
            std::thread::sleep(std::time::Duration::from_millis(100));
            unsafe {
                let _ = ev.0.CredentialsChanged(ev.1);
            }
        });
    }
}

/// Where the sign-in happens, from the usage scenario and whether this is a remote session.
fn surface_of(cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO) -> Surface {
    let remote = unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::GetSystemMetrics(
            windows_sys::Win32::UI::WindowsAndMessaging::SM_REMOTESESSION,
        ) != 0
    };
    if remote {
        Surface::Rdp
    } else if cpus == CPUS_UNLOCK_WORKSTATION {
        Surface::Unlock
    } else {
        Surface::Console
    }
}

#[implement(ICredentialProvider, ICredentialProviderSetUserArray)]
struct Provider {
    inner: Mutex<Option<ICredentialProvider>>,
    /// The inner provider's field count; ours follow.
    n: Mutex<u32>,
    /// The inner provider's username field ("Other user" tile).
    user_field: Mutex<Option<u32>>,
    surface: Mutex<Surface>,
    events: Arc<Mutex<Option<Events>>>,
    /// Inner credential (raw pointer as identity) -> our wrapper, so state survives re-reads.
    tiles: Mutex<Vec<(usize, ICredentialProviderCredential)>>,
}

impl Provider_Impl {
    fn inner(&self) -> Result<ICredentialProvider> {
        lock(&self.inner).clone().ok_or_else(|| E_UNEXPECTED.into())
    }
}

impl ICredentialProvider_Impl for Provider_Impl {
    fn SetUsageScenario(&self, cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO, flags: u32) -> Result<()> {
        if cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION {
            return Err(E_NOTIMPL.into());
        }
        let inner: ICredentialProvider =
            unsafe { CoCreateInstance(&PASSWORD_PROVIDER, None, CLSCTX_INPROC_SERVER)? };
        unsafe { inner.SetUsageScenario(cpus, flags)? };
        let n = unsafe { inner.GetFieldDescriptorCount()? };
        let mut user_field = None;
        for i in 0..n {
            let Ok(d) = (unsafe { inner.GetFieldDescriptorAt(i) }) else {
                continue;
            };
            if d.is_null() {
                continue;
            }
            unsafe {
                if (*d).guidFieldType == CPFG_LOGON_USERNAME {
                    user_field = Some(i);
                }
                CoTaskMemFree(Some((*d).pszLabel.0 as *const c_void));
                CoTaskMemFree(Some(d as *const c_void));
            }
        }
        *lock(&self.n) = n;
        *lock(&self.user_field) = user_field;
        *lock(&self.surface) = surface_of(cpus);
        *lock(&self.inner) = Some(inner);
        Ok(())
    }
    fn SetSerialization(
        &self,
        cs: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
    ) -> Result<()> {
        if cs.is_null() {
            return Err(E_POINTER.into());
        }
        // Remote Desktop and "sign in again" hand the inner provider's credential to us (the
        // filter redirects it): give it back under the inner provider's class.
        let mut c = unsafe { *cs };
        if c.clsidCredentialProvider == clsid() {
            c.clsidCredentialProvider = PASSWORD_PROVIDER;
        }
        unsafe { self.inner()?.SetSerialization(&c) }
    }
    fn Advise(&self, pcpe: Ref<'_, ICredentialProviderEvents>, ctx: usize) -> Result<()> {
        let ev = pcpe.ok().ok().cloned();
        *lock(&self.events) = ev.clone().map(|e| Events(e, ctx));
        match ev {
            Some(e) => unsafe { self.inner()?.Advise(&e, ctx) },
            None => Ok(()),
        }
    }
    fn UnAdvise(&self) -> Result<()> {
        *lock(&self.events) = None;
        unsafe { self.inner()?.UnAdvise() }
    }
    fn GetFieldDescriptorCount(&self) -> Result<u32> {
        Ok(*lock(&self.n) + OURS)
    }
    fn GetFieldDescriptorAt(&self, i: u32) -> Result<*mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR> {
        let n = *lock(&self.n);
        if i < n {
            return unsafe { self.inner()?.GetFieldDescriptorAt(i) };
        }
        let (ty, label) = match i - n {
            F_CODE => (CPFT_PASSWORD_TEXT, text::code_label()),
            F_UNLOCK => (CPFT_PASSWORD_TEXT, text::unlock_label()),
            F_INFO => (CPFT_SMALL_TEXT, String::new()),
            F_LINK => (CPFT_COMMAND_LINK, text::cant_use_link()),
            F_PIN => (CPFT_PASSWORD_TEXT, text::key_pin_label()),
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
        unsafe { self.inner()?.GetCredentialCount(count, default, auto) }
    }
    fn GetCredentialAt(&self, i: u32) -> Result<ICredentialProviderCredential> {
        let inner = unsafe { self.inner()?.GetCredentialAt(i)? };
        let key = inner.as_raw() as usize;
        let mut tiles = lock(&self.tiles);
        if let Some((_, t)) = tiles.iter().find(|(k, _)| *k == key) {
            return Ok(t.clone());
        }
        let t: ICredentialProviderCredential2 = Tile {
            inner,
            n: *lock(&self.n),
            user_field: *lock(&self.user_field),
            surface: *lock(&self.surface),
            events: self.events.clone(),
            st: Mutex::new(TileState::default()),
        }
        .into();
        let t: ICredentialProviderCredential = t.cast()?;
        tiles.push((key, t.clone()));
        Ok(t)
    }
}

impl ICredentialProviderSetUserArray_Impl for Provider_Impl {
    fn SetUserArray(&self, users: Ref<'_, ICredentialProviderUserArray>) -> Result<()> {
        let inner = self.inner()?;
        match (inner.cast::<ICredentialProviderSetUserArray>(), users.ok()) {
            (Ok(s), Ok(u)) => unsafe { s.SetUserArray(u) },
            _ => Ok(()),
        }
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    /// Windows' own fields only.
    #[default]
    Password,
    /// The password was submitted; the code field shows.
    Code,
    /// An offline unlock code for `bypass_signin_factor`.
    Unlock,
}

#[derive(Default)]
struct TileState {
    stage: Stage,
    account: String,
    rid: Option<u32>,
    code: String,
    unlock: String,
    challenge: Option<String>,
    info: String,
    /// The account has a security key (from `factor_status`), and the policy wants its PIN.
    key: bool,
    key_pin: bool,
    pin: String,
}

#[implement(ICredentialProviderCredential2)]
struct Tile {
    inner: ICredentialProviderCredential,
    n: u32,
    user_field: Option<u32>,
    surface: Surface,
    events: Arc<Mutex<Option<Events>>>,
    st: Mutex<TileState>,
}

/// The status line and icon of a Submit that isn't finished.
fn not_finished(
    response: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
    status: *mut PWSTR,
    icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    msg: &str,
    error: bool,
) -> Result<()> {
    unsafe {
        *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        *status = co_str(msg)?;
        *icon = if error { CPSI_ERROR } else { CPSI_WARNING };
    }
    Ok(())
}

impl Tile_Impl {
    /// The account behind the tile: the user's SID on a user tile, else the typed name.
    fn account(&self) -> (String, Option<u32>) {
        let computer = sid::computer_name();
        if let Ok(c2) = self.inner.cast::<ICredentialProviderCredential2>() {
            if let Ok(p) = unsafe { c2.GetUserSid() } {
                let s = unsafe { p.to_string() }.unwrap_or_default();
                unsafe { CoTaskMemFree(Some(p.0 as *const c_void)) };
                if let Some((name, rid)) = sid::name_of_sid(&s) {
                    return (text::account_name(&name, &computer), Some(rid));
                }
            }
        }
        // "Other user": the typed username.
        let typed = self.typed_username().unwrap_or_default();
        let rid = sid::rid_of_name(&typed);
        (text::account_name(&typed, &computer), rid)
    }

    fn typed_username(&self) -> Option<String> {
        let v = unsafe { self.inner.GetStringValue(self.user_field?) }.ok()?;
        let s = unsafe { v.to_string() }.unwrap_or_default();
        unsafe { CoTaskMemFree(Some(v.0 as *const c_void)) };
        Some(s)
    }

    fn ask_challenge(&self, st: &mut TileState) -> Option<String> {
        let r = crate::signin_text::ask(&text::request(
            LocalOp::UnlockChallenge,
            &st.account,
            self.surface,
            None,
            None,
        ));
        match r {
            Some(r) if r.result == LocalResult::Challenge && r.challenge.is_some() => {
                let c = r.challenge.clone().unwrap_or_default();
                st.info = text::challenge_info(
                    &r.device_id.map(|d| d.to_string()).unwrap_or_default(),
                    &c,
                );
                st.challenge = Some(c);
                None
            }
            Some(_) => Some(text::not_offered()),
            None => Some(text::agent_down()),
        }
    }

    unsafe fn hand_over(
        &self,
        response: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        cs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        status: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
        note: Option<String>,
    ) -> Result<()> {
        unsafe { self.inner.GetSerialization(response, cs, status, icon)? };
        unsafe {
            if *response == CPGSR_RETURN_CREDENTIAL_FINISHED {
                // Ours, so a failed logon comes back here (SetSerialization maps it back).
                (*cs).clsidCredentialProvider = clsid();
                if let Some(n) = note {
                    if (*status).is_null() {
                        *status = co_str(&n)?;
                        *icon = CPSI_WARNING;
                    }
                }
            }
        }
        Ok(())
    }
}

impl ICredentialProviderCredential_Impl for Tile_Impl {
    fn Advise(&self, e: Ref<'_, ICredentialProviderCredentialEvents>) -> Result<()> {
        match e.ok() {
            Ok(e) => unsafe { self.inner.Advise(e) },
            Err(_) => Ok(()),
        }
    }
    fn UnAdvise(&self) -> Result<()> {
        unsafe { self.inner.UnAdvise() }
    }
    fn SetSelected(&self) -> Result<BOOL> {
        unsafe { self.inner.SetSelected() }
    }
    fn SetDeselected(&self) -> Result<()> {
        {
            let mut st = lock(&self.st);
            st.stage = Stage::Password;
            wipe(&mut st.code);
            wipe(&mut st.unlock);
            wipe(&mut st.pin);
            st.challenge = None;
            st.info.clear();
        }
        unsafe { self.inner.SetDeselected() }
    }
    fn GetFieldState(
        &self,
        id: u32,
        state: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
        interactive: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        if id < self.n {
            return unsafe { self.inner.GetFieldState(id, state, interactive) };
        }
        if state.is_null() || interactive.is_null() {
            return Err(E_POINTER.into());
        }
        let (stage, key_pin) = {
            let st = lock(&self.st);
            (st.stage, st.key && st.key_pin)
        };
        let shown = CPFS_DISPLAY_IN_SELECTED_TILE;
        let (s, i) = match (id - self.n, stage) {
            (F_PIN, Stage::Code) if key_pin => (shown, CPFIS_NONE),
            (F_PIN, _) => (CPFS_HIDDEN, CPFIS_NONE),
            (F_CODE, Stage::Code) => (shown, CPFIS_FOCUSED),
            (F_UNLOCK, Stage::Unlock) => (shown, CPFIS_FOCUSED),
            (F_INFO, Stage::Code | Stage::Unlock) => (shown, CPFIS_NONE),
            (F_LINK, Stage::Code) => (shown, CPFIS_NONE),
            (F_CODE | F_UNLOCK | F_INFO | F_LINK, _) => (CPFS_HIDDEN, CPFIS_NONE),
            _ => return Err(E_INVALIDARG.into()),
        };
        unsafe {
            *state = s;
            *interactive = i;
        }
        Ok(())
    }
    fn GetStringValue(&self, id: u32) -> Result<PWSTR> {
        if id < self.n {
            return unsafe { self.inner.GetStringValue(id) };
        }
        let v = match id - self.n {
            // Code fields are never read back.
            F_CODE | F_UNLOCK | F_PIN => String::new(),
            F_INFO => lock(&self.st).info.clone(),
            F_LINK => text::cant_use_link(),
            _ => return Err(E_INVALIDARG.into()),
        };
        co_str(&v)
    }
    fn GetBitmapValue(&self, id: u32) -> Result<HBITMAP> {
        if id < self.n {
            return unsafe { self.inner.GetBitmapValue(id) };
        }
        Err(E_INVALIDARG.into())
    }
    fn GetCheckboxValue(&self, id: u32, checked: *mut BOOL, label: *mut PWSTR) -> Result<()> {
        if id < self.n {
            return unsafe { self.inner.GetCheckboxValue(id, checked, label) };
        }
        Err(E_NOTIMPL.into())
    }
    fn GetSubmitButtonValue(&self, id: u32) -> Result<u32> {
        if id >= self.n {
            return Err(E_INVALIDARG.into());
        }
        // The arrow sits beside the field the person types in now.
        match lock(&self.st).stage {
            Stage::Code => Ok(self.n + F_CODE),
            Stage::Unlock => Ok(self.n + F_UNLOCK),
            Stage::Password => unsafe { self.inner.GetSubmitButtonValue(id) },
        }
    }
    fn GetComboBoxValueCount(&self, id: u32, items: *mut u32, selected: *mut u32) -> Result<()> {
        if id < self.n {
            return unsafe { self.inner.GetComboBoxValueCount(id, items, selected) };
        }
        Err(E_NOTIMPL.into())
    }
    fn GetComboBoxValueAt(&self, id: u32, item: u32) -> Result<PWSTR> {
        if id < self.n {
            return unsafe { self.inner.GetComboBoxValueAt(id, item) };
        }
        Err(E_NOTIMPL.into())
    }
    fn SetStringValue(&self, id: u32, psz: &PCWSTR) -> Result<()> {
        if id < self.n {
            return unsafe { self.inner.SetStringValue(id, *psz) };
        }
        let v = if psz.is_null() {
            String::new()
        } else {
            unsafe { psz.to_string() }.unwrap_or_default()
        };
        let pin = id - self.n == F_PIN;
        // A key PIN keeps its spaces (any character but control ones); codes lose them.
        let v: String = v
            .chars()
            .filter(|c| {
                if pin {
                    !c.is_control()
                } else {
                    !c.is_whitespace()
                }
            })
            .take(64)
            .collect();
        let mut st = lock(&self.st);
        let slot = match id - self.n {
            F_CODE => &mut st.code,
            F_UNLOCK => &mut st.unlock,
            F_PIN => &mut st.pin,
            _ => return Err(E_INVALIDARG.into()),
        };
        wipe(slot);
        *slot = v;
        Ok(())
    }
    fn SetCheckboxValue(&self, id: u32, checked: BOOL) -> Result<()> {
        if id < self.n {
            return unsafe { self.inner.SetCheckboxValue(id, checked.as_bool()) };
        }
        Err(E_NOTIMPL.into())
    }
    fn SetComboBoxSelectedValue(&self, id: u32, item: u32) -> Result<()> {
        if id < self.n {
            return unsafe { self.inner.SetComboBoxSelectedValue(id, item) };
        }
        Err(E_NOTIMPL.into())
    }
    fn CommandLinkClicked(&self, id: u32) -> Result<()> {
        if id < self.n {
            return unsafe { self.inner.CommandLinkClicked(id) };
        }
        if id - self.n != F_LINK {
            return Err(E_INVALIDARG.into());
        }
        {
            let mut st = lock(&self.st);
            if let Some(problem) = self.ask_challenge(&mut st) {
                st.info = problem;
            } else {
                st.stage = Stage::Unlock;
            }
        }
        refresh(&self.events);
        Ok(())
    }
    fn GetSerialization(
        &self,
        response: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        cs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        status: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        if response.is_null() || cs.is_null() || status.is_null() || icon.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe {
            *status = PWSTR::null();
            *icon = CPSI_NONE;
        }
        let stage = lock(&self.st).stage;
        match stage {
            Stage::Password => {
                let (account, rid) = self.account();
                let r = crate::signin_text::ask(&text::request(
                    LocalOp::FactorStatus,
                    &account,
                    self.surface,
                    None,
                    None,
                ));
                let step = text::step(r.as_ref());
                let key = text::key_offer(r.as_ref());
                {
                    let mut st = lock(&self.st);
                    st.account = account;
                    st.rid = rid;
                    st.key = key.is_some();
                    st.key_pin = key == Some(true);
                }
                match step {
                    Step::Pass => unsafe { self.hand_over(response, cs, status, icon, None) },
                    Step::Remind => unsafe {
                        self.hand_over(response, cs, status, icon, Some(text::remind()))
                    },
                    Step::AgentDown if text::let_in_when_down(rid) => unsafe {
                        self.hand_over(response, cs, status, icon, None)
                    },
                    Step::AgentDown => {
                        not_finished(response, status, icon, &text::agent_down(), true)
                    }
                    Step::Ask => {
                        let ask = match key {
                            Some(true) => text::ask_key_pin(),
                            Some(false) => text::ask_code_or_key(),
                            None => text::ask_code(),
                        };
                        {
                            let mut st = lock(&self.st);
                            st.stage = Stage::Code;
                            st.info = ask.clone();
                        }
                        refresh(&self.events);
                        not_finished(response, status, icon, &ask, false)
                    }
                    Step::MustRegister => {
                        let problem = {
                            let mut st = lock(&self.st);
                            let p = self.ask_challenge(&mut st);
                            if p.is_none() {
                                st.stage = Stage::Unlock;
                            }
                            p
                        };
                        refresh(&self.events);
                        let msg = problem.unwrap_or_else(text::must_register);
                        not_finished(response, status, icon, &msg, true)
                    }
                }
            }
            Stage::Code => {
                let (account, code, mut pin, key, key_pin) = {
                    let mut st = lock(&self.st);
                    (
                        st.account.clone(),
                        std::mem::take(&mut st.code),
                        std::mem::take(&mut st.pin),
                        st.key,
                        st.key_pin,
                    )
                };
                if code.is_empty() && key {
                    if key_pin && pin.is_empty() {
                        return not_finished(response, status, icon, &text::ask_key_pin(), false);
                    }
                    // Blocks until the key is touched (the agent waits up to 30 s); the info
                    // line already says to touch it.
                    let mut line = text::key_request(&account, self.surface, Some(&pin));
                    let r = crate::signin_text::ask(&line);
                    wipe(&mut line);
                    wipe(&mut pin);
                    return match text::key_checked(r.as_ref()) {
                        KeyStep::Pass => {
                            lock(&self.st).stage = Stage::Password;
                            refresh(&self.events);
                            unsafe { self.hand_over(response, cs, status, icon, None) }
                        }
                        KeyStep::Wrong => {
                            not_finished(response, status, icon, &text::key_wrong(), true)
                        }
                        KeyStep::Locked { secs } => not_finished(
                            response,
                            status,
                            icon,
                            &crate::signin_text::locked_codes(secs),
                            true,
                        ),
                        KeyStep::Problem(p) => {
                            not_finished(response, status, icon, &text::key_problem(p), true)
                        }
                        KeyStep::Failed if text::let_in_when_down(lock(&self.st).rid) => unsafe {
                            self.hand_over(response, cs, status, icon, None)
                        },
                        KeyStep::Failed => {
                            not_finished(response, status, icon, &text::agent_down(), true)
                        }
                    };
                }
                wipe(&mut pin);
                if code.is_empty() {
                    return not_finished(response, status, icon, &text::ask_code(), false);
                }
                let mut line = text::request(
                    LocalOp::FactorCheck,
                    &account,
                    self.surface,
                    Some(&code),
                    None,
                );
                let r = crate::signin_text::ask(&line);
                wipe(&mut line);
                let mut code = code;
                wipe(&mut code);
                match text::checked(r.as_ref()) {
                    Checked::Pass => {
                        lock(&self.st).stage = Stage::Password;
                        refresh(&self.events);
                        unsafe { self.hand_over(response, cs, status, icon, None) }
                    }
                    Checked::Wrong => {
                        not_finished(response, status, icon, &text::wrong_code(), true)
                    }
                    Checked::Locked { secs } => not_finished(
                        response,
                        status,
                        icon,
                        &crate::signin_text::locked_codes(secs),
                        true,
                    ),
                    Checked::Failed if text::let_in_when_down(lock(&self.st).rid) => unsafe {
                        self.hand_over(response, cs, status, icon, None)
                    },
                    Checked::Failed => {
                        not_finished(response, status, icon, &text::agent_down(), true)
                    }
                }
            }
            Stage::Unlock => {
                let (account, code, challenge) = {
                    let mut st = lock(&self.st);
                    (
                        st.account.clone(),
                        std::mem::take(&mut st.unlock),
                        st.challenge.clone(),
                    )
                };
                let Some(challenge) = challenge.filter(|_| !code.is_empty()) else {
                    return not_finished(
                        response,
                        status,
                        icon,
                        &crate::signin_text::enter_code(),
                        false,
                    );
                };
                let r = crate::signin_text::ask(&text::request(
                    LocalOp::Unlock,
                    &account,
                    self.surface,
                    Some(&code),
                    Some(&challenge),
                ));
                match text::checked(r.as_ref()) {
                    Checked::Pass => {
                        lock(&self.st).stage = Stage::Password;
                        refresh(&self.events);
                        unsafe {
                            self.hand_over(response, cs, status, icon, Some(text::bypassed()))
                        }
                    }
                    Checked::Locked { secs } => not_finished(
                        response,
                        status,
                        icon,
                        &crate::signin_text::locked_codes(secs),
                        true,
                    ),
                    _ => {
                        // A new challenge for the next try.
                        {
                            let mut st = lock(&self.st);
                            let _ = self.ask_challenge(&mut st);
                        }
                        refresh(&self.events);
                        not_finished(response, status, icon, &text::wrong_unlock(), true)
                    }
                }
            }
        }
    }
    fn ReportResult(
        &self,
        ntstatus: NTSTATUS,
        substatus: NTSTATUS,
        status: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        if ntstatus.0 != 0 {
            // A wrong password after a right code: start over (the code was used).
            lock(&self.st).stage = Stage::Password;
        }
        unsafe { self.inner.ReportResult(ntstatus, substatus, status, icon) }
    }
}

impl ICredentialProviderCredential2_Impl for Tile_Impl {
    fn GetUserSid(&self) -> Result<PWSTR> {
        unsafe {
            self.inner
                .cast::<ICredentialProviderCredential2>()?
                .GetUserSid()
        }
    }
}

/// Whether the agent asked to hide Windows Hello and smart cards (policy `windows_hello:
/// require_factor`). Read at each filter call, so a dropped option shows them again at once.
fn hide_strong() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD,
    };
    let key: Vec<u16> = text::HIDE_STRONG_KEY.encode_utf16().chain([0]).collect();
    let name: Vec<u16> = text::HIDE_STRONG_VALUE.encode_utf16().chain([0]).collect();
    let mut v: u32 = 0;
    let mut n = 4u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut v as *mut u32 as *mut _,
            &mut n,
        )
    };
    r == 0 && v == 1
}

/// Hides Windows' own password provider in the scenarios the wrapper covers, so its tiles appear
/// only through the wrapper. Remote Desktop credentials for it are redirected to the wrapper.
#[implement(ICredentialProviderFilter)]
struct Filter;

impl ICredentialProviderFilter_Impl for Filter_Impl {
    fn Filter(
        &self,
        cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO,
        _flags: u32,
        clsids: *const GUID,
        allow: *mut BOOL,
        count: u32,
    ) -> Result<()> {
        if cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION {
            return Ok(());
        }
        if clsids.is_null() || allow.is_null() {
            return Err(E_POINTER.into());
        }
        let ids = unsafe { std::slice::from_raw_parts(clsids, count as usize) };
        let allow = unsafe { std::slice::from_raw_parts_mut(allow, count as usize) };
        // Only while the wrapper is there to show the password tiles instead: never leave a
        // screen without Windows' password sign-in.
        if !ids.contains(&clsid()) {
            return Ok(());
        }
        let strong = hide_strong();
        for (id, a) in ids.iter().zip(allow.iter_mut()) {
            if text::hidden(id.to_u128(), strong) {
                *a = BOOL(0);
            }
        }
        Ok(())
    }
    fn UpdateRemoteCredential(
        &self,
        input: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        out: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
    ) -> Result<()> {
        if input.is_null() || out.is_null() {
            return Err(E_POINTER.into());
        }
        let i = unsafe { *input };
        if i.clsidCredentialProvider != PASSWORD_PROVIDER || i.rgbSerialization.is_null() {
            return Err(E_NOTIMPL.into());
        }
        // A copy LogonUI frees: the serialization itself is unchanged.
        let buf = unsafe { CoTaskMemAlloc(i.cbSerialization as usize) } as *mut u8;
        if buf.is_null() {
            return Err(E_OUTOFMEMORY.into());
        }
        unsafe {
            std::ptr::copy_nonoverlapping(i.rgbSerialization, buf, i.cbSerialization as usize);
            *out = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION {
                ulAuthenticationPackage: i.ulAuthenticationPackage,
                clsidCredentialProvider: clsid(),
                cbSerialization: i.cbSerialization,
                rgbSerialization: buf,
            };
        }
        Ok(())
    }
}

/// Account names and relative IDs from SIDs (LSA lookups, local or cached).
mod sid {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, LookupAccountNameW, LookupAccountSidW,
        SID_NAME_USE,
    };
    use windows_sys::Win32::System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn computer_name() -> String {
        let mut buf = [0u16; 64];
        let mut len = buf.len() as u32;
        if unsafe { GetComputerNameExW(ComputerNameNetBIOS, buf.as_mut_ptr(), &mut len) } == 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..len as usize])
    }

    unsafe fn rid(psid: *mut core::ffi::c_void) -> Option<u32> {
        let n = unsafe { *GetSidSubAuthorityCount(psid) };
        (n > 0).then(|| unsafe { *GetSidSubAuthority(psid, u32::from(n) - 1) })
    }

    /// `DOMAIN\name` and the relative ID of a SID string.
    pub fn name_of_sid(s: &str) -> Option<(String, u32)> {
        let mut psid = std::ptr::null_mut();
        if unsafe { ConvertStringSidToSidW(wide(s).as_ptr(), &mut psid) } == 0 {
            return None;
        }
        let mut name = [0u16; 257];
        let mut domain = [0u16; 257];
        let (mut nl, mut dl) = (name.len() as u32, domain.len() as u32);
        let mut use_: SID_NAME_USE = 0;
        let ok = unsafe {
            LookupAccountSidW(
                std::ptr::null(),
                psid,
                name.as_mut_ptr(),
                &mut nl,
                domain.as_mut_ptr(),
                &mut dl,
                &mut use_,
            )
        } != 0;
        let r = unsafe { rid(psid) };
        unsafe { LocalFree(psid as _) };
        if !ok {
            return None;
        }
        let name = String::from_utf16_lossy(&name[..nl as usize]);
        let domain = String::from_utf16_lossy(&domain[..dl as usize]);
        Some((format!("{domain}\\{name}"), r?))
    }

    /// The relative ID of a typed account name, when Windows knows it.
    pub fn rid_of_name(typed: &str) -> Option<u32> {
        let typed = typed.trim().trim_start_matches(".\\");
        if typed.is_empty() {
            return None;
        }
        let mut sid = [0u8; 68];
        let mut sl = sid.len() as u32;
        let mut domain = [0u16; 257];
        let mut dl = domain.len() as u32;
        let mut use_: SID_NAME_USE = 0;
        let ok = unsafe {
            LookupAccountNameW(
                std::ptr::null(),
                wide(typed).as_ptr(),
                sid.as_mut_ptr() as _,
                &mut sl,
                domain.as_mut_ptr(),
                &mut dl,
                &mut use_,
            )
        } != 0;
        if !ok {
            return None;
        }
        unsafe { rid(sid.as_mut_ptr() as _) }
    }
}

#[implement(IClassFactory)]
pub struct Factory {
    filter: bool,
}

impl Factory {
    pub fn provider() -> Factory {
        Factory { filter: false }
    }
    pub fn filter() -> Factory {
        Factory { filter: true }
    }
}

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
        if self.filter {
            let f: ICredentialProviderFilter = Filter.into();
            return unsafe { f.query(riid, out).ok() };
        }
        let p: ICredentialProvider = Provider {
            inner: Mutex::new(None),
            n: Mutex::new(0),
            user_field: Mutex::new(None),
            surface: Mutex::new(Surface::Console),
            events: Arc::new(Mutex::new(None)),
            tiles: Mutex::new(vec![]),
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
    fn clsids_match() {
        assert_eq!(
            format!("{:?}", super::clsid()).to_uppercase(),
            crate::FACTOR_CLSID.to_uppercase()
        );
        assert_eq!(
            format!("{:?}", super::filter_clsid()).to_uppercase(),
            crate::FACTOR_FILTER_CLSID.to_uppercase()
        );
    }
}
