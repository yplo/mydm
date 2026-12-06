// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The "Sign in with your work account" tile on the Windows sign-in screen (PLAN.md, "User
//! sign-in on enrolled devices and kiosk hardening"; `desktop.user_signin@1`). A second COM class
//! in the same DLL as the Ask IT tile, loaded by LogonUI (SYSTEM, secure desktop) for the sign-in
//! scenario only: never unlock, the administrator prompt or password changes.
//!
//! **Security-relevant** (owner's review). The tile shows only while the agent offers the sign-in
//! (policy on and no account provisioned yet). The typed username and password go only to the
//! agent's SYSTEM-only pipe; the agent checks them with the server, sets the device up and creates
//! the local account. Only then does the tile hand Windows the local account and the password the
//! person typed, as an ordinary interactive logon, so Windows' own checks (LSA, the account's
//! password) decide. The tile keeps the password in memory only until it has been handed over,
//! then overwrites it. Waiting for the agent happens on a background thread; the tile is told to
//! look again through `ICredentialProviderEvents::CredentialsChanged`.

#![allow(non_snake_case)]

use crate::signin_text::{self as text, Next};
use mdm_core::user_signin::LocalOp;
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
/// The tile's picture: the MyDM mark (added 5 Dec 2026, after the existing IDs).
const F_IMAGE: u32 = 7;
const FIELDS: u32 = 8;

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
    /// The agent is checking and setting the PC up.
    Working,
    /// Signed in: hand Windows this account (with `Shared::password`).
    Go(String),
    Problem(String),
}

#[derive(Default)]
struct Fields {
    user: String,
    password: String,
    new: String,
    new2: String,
}

struct Shared {
    offered: bool,
    fields: Fields,
    /// The agent asked for a new password (one-time password); the line to show.
    want_new: Option<String>,
    phase: Phase,
    /// The field that gets the keyboard: Enter in an empty field moves on to the next one,
    /// so the tile works from the keyboard alone (and over remote consoles that drop Tab).
    focus: u32,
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

struct Events(ICredentialProviderEvents, usize);
unsafe impl Send for Events {}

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
        lock(&self.shared).offered = text::offered();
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
        if !lock(&self.shared).offered {
            let shared = self.shared.clone();
            let events = lock(&self.events)
                .as_ref()
                .map(|Events(e, c)| Events(e.clone(), *c));
            std::thread::spawn(move || {
                let events = events;
                for _ in 0..60 {
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    if text::offered() {
                        lock(&shared).offered = true;
                        if let Some(ev) = events {
                            unsafe {
                                let _ = ev.0.CredentialsChanged(ev.1);
                            }
                        }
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
            if s.offered {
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
        if i != 0 || !lock(&self.shared).offered {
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

/// Ask the agent on a background thread, then let Windows look at the tile again.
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
        if let Some(Events(e, ctx)) = &events {
            unsafe {
                let _ = e.CredentialsChanged(*ctx);
            }
        }
    });
}

impl ICredentialProviderCredential_Impl for Tile_Impl {
    fn Advise(&self, _: Ref<'_, ICredentialProviderCredentialEvents>) -> Result<()> {
        Ok(())
    }
    fn UnAdvise(&self) -> Result<()> {
        Ok(())
    }
    fn SetSelected(&self) -> Result<BOOL> {
        Ok(BOOL::from(matches!(lock(&self.shared).phase, Phase::Go(_))))
    }
    fn SetDeselected(&self) -> Result<()> {
        let mut s = lock(&self.shared);
        if !matches!(s.phase, Phase::Working | Phase::Go(_)) {
            wipe(&mut s.fields.password);
            wipe(&mut s.fields.new);
            wipe(&mut s.fields.new2);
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
        let (want_new, focus) = {
            let s = lock(&self.shared);
            (s.want_new.is_some(), s.focus)
        };
        let f = |field: u32| {
            if field == focus {
                CPFIS_FOCUSED
            } else {
                CPFIS_NONE
            }
        };
        let (s, i) = match id {
            F_TITLE => (CPFS_DISPLAY_IN_BOTH, CPFIS_NONE),
            F_USER => (CPFS_DISPLAY_IN_SELECTED_TILE, f(F_USER)),
            F_PASS => (CPFS_DISPLAY_IN_SELECTED_TILE, f(F_PASS)),
            F_NEW if want_new => (CPFS_DISPLAY_IN_SELECTED_TILE, f(F_NEW)),
            F_NEW2 if want_new => (CPFS_DISPLAY_IN_SELECTED_TILE, f(F_NEW2)),
            F_NEW | F_NEW2 => (CPFS_HIDDEN, CPFIS_NONE),
            F_SUBMIT | F_STATUS => (CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE),
            F_IMAGE => (CPFS_DISPLAY_IN_BOTH, CPFIS_NONE),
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
        let v = match id {
            F_TITLE => text::title(),
            F_USER => s.fields.user.clone(),
            // Password fields are never read back.
            F_PASS | F_NEW | F_NEW2 => String::new(),
            F_STATUS => match &s.phase {
                Phase::Working => text::working(),
                Phase::Problem(m) => m.clone(),
                _ => s.want_new.clone().unwrap_or_default(),
            },
            F_SUBMIT | F_IMAGE => String::new(),
            _ => return Err(E_INVALIDARG.into()),
        };
        co_str(&v)
    }
    fn GetBitmapValue(&self, id: u32) -> Result<HBITMAP> {
        match id {
            F_IMAGE => crate::picture::tile_bitmap().ok_or_else(|| E_NOTIMPL.into()),
            _ => Err(E_INVALIDARG.into()),
        }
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
    fn CommandLinkClicked(&self, _: u32) -> Result<()> {
        Err(E_NOTIMPL.into())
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
        let phase = lock(&self.shared).phase.clone();
        match phase {
            Phase::Go(account) => {
                let mut s = lock(&self.shared);
                let packed = pack::logon(&account, &s.fields.password);
                wipe(&mut s.fields.password);
                s.phase = Phase::Ready;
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
            Phase::Ready | Phase::Problem(_) => {
                let mut s = lock(&self.shared);
                // Enter in a field that isn't the last one: move on to the next empty one.
                let next = if s.fields.user.trim().is_empty() {
                    Some(F_USER)
                } else if s.fields.password.is_empty() {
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
                    refresh(
                        lock(&self.events)
                            .as_ref()
                            .map(|Events(e, c)| Events(e.clone(), *c)),
                    );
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
                let events = lock(&self.events)
                    .as_ref()
                    .map(|Events(e, c)| Events(e.clone(), *c));
                start(self.shared.clone(), events);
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
            shared: Arc::new(Mutex::new(Shared {
                offered: false,
                fields: Fields::default(),
                want_new: None,
                phase: Phase::Ready,
                focus: F_USER,
            })),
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
