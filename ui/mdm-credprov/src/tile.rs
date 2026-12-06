// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The COM side: class factory, `ICredentialProvider` and one `ICredentialProviderCredential`
//! (the tile). Windows calls these on the prompt's UI thread; the only other thread is the
//! one that waits up to a minute for IT's answer and then asks Windows to look again
//! (`ICredentialProviderEvents::CredentialsChanged`, which is made for that).
//!
//! Nothing here may panic across the COM boundary: locks recover from poisoning, and every
//! failure becomes an HRESULT or a message on the tile.

#![allow(non_snake_case)]

use crate::text::{self, Icon};
use mdm_core::local::AdminAccess;
use std::ffi::c_void;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use uuid::Uuid;
use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY,
    E_POINTER, NTSTATUS, S_FALSE, S_OK,
};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::System::Com::{CoTaskMemAlloc, IClassFactory, IClassFactory_Impl};
use windows::Win32::UI::Shell::*;
use windows_core::{
    implement, IUnknown, Interface, Ref, Result, BOOL, GUID, HRESULT, PCWSTR, PWSTR,
};

const F_TITLE: u32 = 0;
const F_PROGRAM: u32 = 1;
const F_REASON: u32 = 2;
const F_DURATION: u32 = 3;
const F_SUBMIT: u32 = 4;
const F_STATUS: u32 = 5;
const FIELDS: u32 = 6;

/// How long the tile waits for IT before the request stays queued.
const WAIT: Duration = Duration::from_secs(60);
/// How long it waits for the agent to start a granted program.
const START_WAIT: Duration = Duration::from_secs(20);

fn clsid() -> GUID {
    // Same as crate::CLSID (checked by a test).
    GUID::from_u128(0xe2ca05e5_9bf4_453e_bd0c_f9c536f14437)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A string Windows frees with `CoTaskMemFree`.
fn co_str(s: &str) -> Result<PWSTR> {
    let w: Vec<u16> = s.encode_utf16().chain(Some(0)).collect();
    let p = unsafe { CoTaskMemAlloc(w.len() * 2) } as *mut u16;
    if p.is_null() {
        return Err(E_OUTOFMEMORY.into());
    }
    unsafe { std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len()) };
    Ok(PWSTR(p))
}

/// Where the tile is in its conversation with the agent.
#[derive(Clone)]
enum Phase {
    Ready,
    Waiting,
    Done(String, Icon),
}

struct Shared {
    access: Option<AdminAccess>,
    reason: String,
    durations: Vec<u32>,
    selected: u32,
    phase: Phase,
    /// The one re-enumeration that makes the tile the selected one was asked for.
    nudged: bool,
}

impl Shared {
    fn granted(&self) -> bool {
        self.access
            .as_ref()
            .and_then(|a| a.current.as_ref())
            .is_some_and(|c| c.state == mdm_core::admin_access::GrantState::Granted)
    }
    fn argv(&self) -> Vec<String> {
        self.access
            .as_ref()
            .and_then(|a| a.prompt_program.clone())
            .unwrap_or_default()
    }
}

/// The provider's events sink, moved to the waiting thread. `CredentialsChanged` is meant to
/// be called from another thread when a provider's credentials change.
struct Events(ICredentialProviderEvents, usize);
unsafe impl Send for Events {}

#[implement(ICredentialProvider)]
struct Provider {
    shared: Arc<Mutex<Shared>>,
    events: Arc<Mutex<Option<Events>>>,
    tile: Mutex<Option<ICredentialProviderCredential>>,
}

fn agent_status() -> Option<AdminAccess> {
    let mut c = mdm_ui_core::Client::connect().ok()?;
    c.admin_status().ok()
}

impl ICredentialProvider_Impl for Provider_Impl {
    fn SetUsageScenario(
        &self,
        cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO,
        _flags: u32,
    ) -> Result<()> {
        // The administrator prompt only; never sign-in, unlock or password change.
        if cpus != CPUS_CREDUI {
            return Err(E_NOTIMPL.into());
        }
        let a = agent_status().filter(text::show);
        let mut s = lock(&self.shared);
        if let Some(a) = &a {
            s.durations = mdm_ui_core::text::admin_durations(a);
            s.selected = s
                .durations
                .iter()
                .position(|m| *m == a.default_minutes)
                .unwrap_or(0) as u32;
        }
        s.access = a;
        Ok(())
    }
    fn SetSerialization(
        &self,
        _: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
    ) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn Advise(&self, pcpe: Ref<'_, ICredentialProviderEvents>, ctx: usize) -> Result<()> {
        let events = pcpe.ok().ok().map(|e| Events(e.clone(), ctx));
        // The prompt selects an administrator's tile first and only honours our default when
        // it enumerates again: ask for that once, right after it starts (the owner's choice:
        // Ask IT first in every prompt it shows in).
        let mut s = lock(&self.shared);
        if !s.nudged && s.access.is_some() {
            s.nudged = true;
            if let Some(Events(e, c)) = &events {
                let again = Events(e.clone(), *c);
                std::thread::spawn(move || {
                    // Moved whole (the wrapper is what is Send).
                    let ev = again;
                    std::thread::sleep(Duration::from_millis(400));
                    unsafe {
                        let _ = ev.0.CredentialsChanged(ev.1);
                    }
                });
            }
        }
        drop(s);
        *lock(&self.events) = events;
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
            F_PROGRAM => (CPFT_SMALL_TEXT, String::new()),
            F_REASON => (CPFT_EDIT_TEXT, text::reason_label()),
            F_DURATION => (CPFT_COMBOBOX, text::duration_label()),
            F_SUBMIT => (CPFT_SUBMIT_BUTTON, String::new()),
            F_STATUS => (CPFT_SMALL_TEXT, String::new()),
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
            if s.access.is_some() {
                *count = 1;
                // The owner's choice: the Ask IT tile first in every prompt it shows in.
                *default = 0;
                // Once there is an answer, Windows asks the tile again by itself.
                *auto = BOOL::from(matches!(s.phase, Phase::Done(..)));
            } else {
                *count = 0;
                *default = CREDENTIAL_PROVIDER_NO_DEFAULT;
                *auto = BOOL(0);
            }
        }
        Ok(())
    }
    fn GetCredentialAt(&self, i: u32) -> Result<ICredentialProviderCredential> {
        if i != 0 || lock(&self.shared).access.is_none() {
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

impl Tile {
    /// Ask the agent; returns what to tell Windows now.
    fn ask(&self) -> (Phase, Option<(Uuid, Option<usize>)>) {
        let (minutes, reason, require, granted, before) = {
            let s = lock(&self.shared);
            let a = s.access.clone().unwrap_or_default();
            let launches = a.current.as_ref().map(|c| c.launches.len()).unwrap_or(0);
            (
                s.durations.get(s.selected as usize).copied(),
                Some(s.reason.trim().to_string()).filter(|r| !r.is_empty()),
                a.require_reason,
                s.granted(),
                launches,
            )
        };
        if require && reason.is_none() && !granted {
            return (Phase::Ready, None).with_message(text::reason_missing());
        }
        let r = mdm_ui_core::Client::connect().and_then(|mut c| c.admin_prompt(minutes, reason));
        match r {
            Err(e) => (Phase::Ready, None).with_message(text::send_failed(&format!("{e:#}"))),
            Ok(a) => {
                let Some(c) = a.current.as_ref() else {
                    return (Phase::Ready, None).with_message(text::send_failed("-"));
                };
                let rid = c.request_id;
                let launch = (granted && c.launches.len() > before).then(|| c.launches.len() - 1);
                lock(&self.shared).access = Some(a.clone());
                (Phase::Waiting, Some((rid, launch)))
            }
        }
    }
}

trait WithMessage {
    fn with_message(self, m: String) -> Self;
}
impl WithMessage for (Phase, Option<(Uuid, Option<usize>)>) {
    fn with_message(self, m: String) -> Self {
        (Phase::Done(m, Icon::Problem), None)
    }
}

/// Wait for the outcome in the background, then let Windows ask the tile again.
fn wait_for_outcome(
    shared: Arc<Mutex<Shared>>,
    events: Option<Events>,
    rid: Uuid,
    launch: Option<usize>,
    program: String,
) {
    std::thread::spawn(move || {
        let started = Instant::now();
        let limit = if launch.is_some() { START_WAIT } else { WAIT };
        let result = loop {
            let timed_out = started.elapsed() >= limit;
            if let Some(a) = agent_status_any() {
                if let Some(o) = text::outcome(&a, rid, launch, &program, timed_out) {
                    break o;
                }
            } else if timed_out {
                break (text::send_failed("-"), Icon::Problem);
            }
            std::thread::sleep(Duration::from_secs(2));
        };
        lock(&shared).phase = Phase::Done(result.0, result.1);
        if let Some(Events(e, ctx)) = &events {
            unsafe {
                let _ = e.CredentialsChanged(*ctx);
            }
        }
        // The administrator prompt doesn't finish by itself on a provider's word: let the user
        // read the answer on the tile, then close the prompt (Windows' own elevation is
        // cancelled; the agent starts the program, or will once approved).
        std::thread::sleep(CLOSE_AFTER);
        close_prompt();
    });
}

/// How long the answer stays on the tile before the prompt closes.
const CLOSE_AFTER: Duration = Duration::from_secs(5);

/// Close this process's prompt window (`consent.exe` hosts only the prompt). The prompt lives
/// on the secure desktop, which a new thread isn't on: switch this thread to the input desktop
/// first, then ask the window to close; if it is still there, press Escape (the prompt's "No").
fn close_prompt() {
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, OpenInputDesktop, SetThreadDesktop, DESKTOP_ACCESS_FLAGS,
        DESKTOP_CONTROL_FLAGS,
    };
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP,
        VK_ESCAPE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE,
    };
    unsafe extern "system" fn each(hwnd: HWND, found: LPARAM) -> BOOL {
        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid == std::process::id() && IsWindowVisible(hwnd).as_bool() {
                *(found.0 as *mut u32) += 1;
                if *(found.0 as *mut u32) < 1000 {
                    let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
                }
            }
        }
        BOOL(1)
    }
    let visible = || {
        let mut n = 1000u32; // count only, no messages
        unsafe {
            let _ = EnumWindows(Some(each), LPARAM(&mut n as *mut u32 as isize));
        }
        n - 1000
    };
    unsafe {
        // GENERIC_ALL on the desktop the user sees now (the prompt's secure desktop).
        let Ok(desk) = OpenInputDesktop(
            DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ACCESS_FLAGS(0x1000_0000),
        ) else {
            return;
        };
        let _ = SetThreadDesktop(desk);
        let mut n = 0u32;
        let _ = EnumWindows(Some(each), LPARAM(&mut n as *mut u32 as isize));
        std::thread::sleep(Duration::from_secs(1));
        if visible() > 0 {
            let key = |flags| INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VK_ESCAPE,
                        wScan: 0,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            let _ = SendInput(
                &[key(KEYBD_EVENT_FLAGS(0)), key(KEYEVENTF_KEYUP)],
                std::mem::size_of::<INPUT>() as i32,
            );
        }
        let _ = CloseDesktop(desk);
    }
}

/// The agent's answer, without the tile's own visibility filter.
fn agent_status_any() -> Option<AdminAccess> {
    agent_status()
}

impl ICredentialProviderCredential_Impl for Tile_Impl {
    fn Advise(&self, _: Ref<'_, ICredentialProviderCredentialEvents>) -> Result<()> {
        Ok(())
    }
    fn UnAdvise(&self) -> Result<()> {
        Ok(())
    }
    fn SetSelected(&self) -> Result<BOOL> {
        Ok(BOOL(0))
    }
    fn SetDeselected(&self) -> Result<()> {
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
        let granted = lock(&self.shared).granted();
        let (s, i) = match id {
            F_TITLE => (CPFS_DISPLAY_IN_BOTH, CPFIS_NONE),
            F_PROGRAM | F_SUBMIT | F_STATUS => (CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE),
            // During a grant there is nothing to ask: the program starts at once.
            F_REASON if granted => (CPFS_HIDDEN, CPFIS_NONE),
            F_REASON => (CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED),
            F_DURATION if granted => (CPFS_HIDDEN, CPFIS_NONE),
            F_DURATION => (CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE),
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
            F_PROGRAM => text::program_line(&s.argv()),
            F_REASON => s.reason.clone(),
            F_STATUS => match &s.phase {
                Phase::Done(m, _) => m.clone(),
                Phase::Waiting => text::sent(),
                Phase::Ready => s.access.as_ref().map(text::hint).unwrap_or_default(),
            },
            F_DURATION => text::duration_label(),
            _ => return Err(E_INVALIDARG.into()),
        };
        co_str(&v)
    }
    fn GetBitmapValue(&self, _: u32) -> Result<HBITMAP> {
        Err(E_NOTIMPL.into())
    }
    fn GetCheckboxValue(&self, _: u32, _: *mut BOOL, _: *mut PWSTR) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn GetSubmitButtonValue(&self, id: u32) -> Result<u32> {
        if id != F_SUBMIT {
            return Err(E_INVALIDARG.into());
        }
        // The button sits next to the duration (or the reason, during a grant: hidden fields
        // still anchor it).
        Ok(F_DURATION)
    }
    fn GetComboBoxValueCount(&self, id: u32, items: *mut u32, selected: *mut u32) -> Result<()> {
        if id != F_DURATION {
            return Err(E_INVALIDARG.into());
        }
        if items.is_null() || selected.is_null() {
            return Err(E_POINTER.into());
        }
        let s = lock(&self.shared);
        unsafe {
            *items = s.durations.len() as u32;
            *selected = s.selected;
        }
        Ok(())
    }
    fn GetComboBoxValueAt(&self, id: u32, item: u32) -> Result<PWSTR> {
        let s = lock(&self.shared);
        let (Some(a), Some(m)) = (s.access.as_ref(), s.durations.get(item as usize)) else {
            return Err(E_INVALIDARG.into());
        };
        if id != F_DURATION {
            return Err(E_INVALIDARG.into());
        }
        co_str(&mdm_ui_core::text::duration_choice(a, *m))
    }
    fn SetStringValue(&self, id: u32, psz: &PCWSTR) -> Result<()> {
        if id != F_REASON {
            return Err(E_INVALIDARG.into());
        }
        let v = if psz.is_null() {
            String::new()
        } else {
            unsafe { psz.to_string() }.unwrap_or_default()
        };
        // Reasons are short; the agent cuts longer ones too.
        lock(&self.shared).reason = v.chars().take(500).collect();
        Ok(())
    }
    fn SetCheckboxValue(&self, _: u32, _: BOOL) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn SetComboBoxSelectedValue(&self, id: u32, item: u32) -> Result<()> {
        let mut s = lock(&self.shared);
        if id != F_DURATION || item as usize >= s.durations.len() {
            return Err(E_INVALIDARG.into());
        }
        s.selected = item;
        Ok(())
    }
    fn CommandLinkClicked(&self, _: u32) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn GetSerialization(
        &self,
        response: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        _serialization: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        status: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        if response.is_null() || status.is_null() || icon.is_null() {
            return Err(E_POINTER.into());
        }
        let phase = lock(&self.shared).phase.clone();
        // `true`: the message is already on the tile (its status line); Windows would repeat it
        // below in red, so it gets none. Only refusals go to Windows' own status text.
        let (r, msg, ic, on_tile) = match phase {
            // An answer came: the prompt may close (no credential: the agent starts the
            // program, Windows' own elevation is cancelled). The tile keeps the answer, so
            // pressing Yes again never asks twice.
            Phase::Done(m, i) => (CPGSR_NO_CREDENTIAL_FINISHED, m, i, true),
            Phase::Waiting => (
                CPGSR_NO_CREDENTIAL_NOT_FINISHED,
                text::sent(),
                Icon::Info,
                true,
            ),
            Phase::Ready => {
                let (p, wait) = Tile::ask(self);
                match (p, wait) {
                    (Phase::Waiting, Some((rid, launch))) => {
                        let program = text::program_name(&lock(&self.shared).argv());
                        lock(&self.shared).phase = Phase::Waiting;
                        let events = lock(&self.events)
                            .as_ref()
                            .map(|Events(e, c)| Events(e.clone(), *c));
                        wait_for_outcome(self.shared.clone(), events, rid, launch, program);
                        (
                            CPGSR_NO_CREDENTIAL_NOT_FINISHED,
                            text::sent(),
                            Icon::Info,
                            true,
                        )
                    }
                    // Nothing sent (no reason, or the agent refused): stay on the tile.
                    (Phase::Done(m, i), _) => (CPGSR_NO_CREDENTIAL_NOT_FINISHED, m, i, false),
                    _ => (
                        CPGSR_NO_CREDENTIAL_NOT_FINISHED,
                        text::sent(),
                        Icon::Info,
                        true,
                    ),
                }
            }
        };
        unsafe {
            *response = r;
            *status = if on_tile {
                PWSTR::null()
            } else {
                co_str(&msg)?
            };
            *icon = match ic {
                _ if on_tile => CPSI_NONE,
                Icon::Done => CPSI_SUCCESS,
                Icon::Info => CPSI_NONE,
                Icon::Problem => CPSI_ERROR,
            };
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

#[implement(IClassFactory)]
struct Factory;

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
                access: None,
                reason: String::new(),
                durations: vec![],
                selected: 0,
                phase: Phase::Ready,
                nudged: false,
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

/// COM entry point: the class factory for [`crate::CLSID`] only.
///
/// # Safety
/// Called by COM with valid pointers.
#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || rclsid.is_null() || riid.is_null() {
        return E_POINTER;
    }
    unsafe {
        *ppv = std::ptr::null_mut();
        if *rclsid == crate::unlock_tile::clsid() {
            let f: IClassFactory = crate::unlock_tile::Factory.into();
            return f.query(riid, ppv);
        }
        if *rclsid == crate::factor_tile::clsid() {
            let f: IClassFactory = crate::factor_tile::Factory::provider().into();
            return f.query(riid, ppv);
        }
        if *rclsid == crate::factor_tile::filter_clsid() {
            let f: IClassFactory = crate::factor_tile::Factory::filter().into();
            return f.query(riid, ppv);
        }
        if *rclsid == crate::signin_tile::clsid() {
            let f: IClassFactory = crate::signin_tile::Factory.into();
            return f.query(riid, ppv);
        }
        if *rclsid != clsid() {
            return CLASS_E_CLASSNOTAVAILABLE;
        }
        let f: IClassFactory = Factory.into();
        f.query(riid, ppv)
    }
}

/// COM entry point: stay loaded while `consent.exe` runs (it ends with the prompt).
#[no_mangle]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    let _ = S_OK;
    S_FALSE
}

#[cfg(test)]
mod tests {
    #[test]
    fn clsid_matches_the_registration() {
        assert_eq!(
            format!("{:?}", super::clsid()).to_uppercase(),
            crate::CLSID.to_uppercase()
        );
    }
}
