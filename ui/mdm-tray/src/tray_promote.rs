// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Keep the MyDM icon visible in the notification area (`mdm.agent_ui@1` `tray_icon_visible`,
//! on by default; owner's request of 5 Dec 2026).
//!
//! Windows puts a new notification icon in the overflow behind the arrow until the person
//! promotes it, and offers no documented call for an app to do that itself:
//!
//! - Windows 7 to 10: Explorer's `TrayNotify` object, the one its "Customize notification icons"
//!   dialog uses (Chromium used it the same way for its status icon). A callback object lists the
//!   icons Explorer knows; ours is found by window and icon ID and set to "show icon and
//!   notifications". Takes effect at once.
//! - Windows 11: Explorer keeps one key per icon under `HKCU\Control Panel\NotifyIconSettings`,
//!   created shortly after the icon first appears; `IsPromoted` = 1 shows it.
//!
//! Done once per user (`HKCU\Software\MyDM\Tray`, `IconPromoted`), so a person who hides the icon
//! later keeps that choice. Anything that fails is logged and left alone: the icon then stays in
//! the overflow, as before.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::{E_NOINTERFACE, HWND, S_OK};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_LOCAL_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_DWORD,
    REG_OPTION_NON_VOLATILE,
};
use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
use windows_sys::Win32::UI::WindowsAndMessaging::HICON;

const CLSID_TRAY_NOTIFY: GUID = GUID::from_u128(0x25DEAD04_1EAC_4911_9E3A_AD0A4AB560FD);
/// `ITrayNotify` of Windows 7.
const IID_TRAY_NOTIFY_7: GUID = GUID::from_u128(0xFB852B2C_6BAD_4605_9551_F15F87830935);
/// `ITrayNotifyWin8` of Windows 8 to 10.
const IID_TRAY_NOTIFY_8: GUID = GUID::from_u128(0xD133CE13_3537_48BA_93A7_AFCD5D2053B4);
const IID_NOTIFICATION_CB: GUID = GUID::from_u128(0xD782CCBA_AFB0_43F1_94DB_FDA3779EACCB);
const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_C000_000000000046);
/// `PREFERENCE_SHOW_ALWAYS`: show icon and notifications.
const SHOW_ALWAYS: u32 = 2;

const MARK_KEY: &str = r"Software\MyDM\Tray";
const MARK_VALUE: &str = "IconPromoted";

/// Explorer's description of one notification icon (`NOTIFYITEM`).
#[repr(C)]
struct NotifyItem {
    exe: *mut u16,
    tip: *mut u16,
    icon: HICON,
    hwnd: HWND,
    preference: u32,
    id: u32,
    guid: GUID,
}

type Qi = unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT;
type Ref = unsafe extern "system" fn(*mut c_void) -> u32;

#[repr(C)]
struct Tray7Vtbl {
    query_interface: Qi,
    add_ref: Ref,
    release: Ref,
    register_callback: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
    set_preference: unsafe extern "system" fn(*mut c_void, *const NotifyItem) -> HRESULT,
}

#[repr(C)]
struct Tray8Vtbl {
    query_interface: Qi,
    add_ref: Ref,
    release: Ref,
    register_callback: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> HRESULT,
    unregister_callback: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    set_preference: unsafe extern "system" fn(*mut c_void, *const NotifyItem) -> HRESULT,
}

#[repr(C)]
struct CallbackVtbl {
    query_interface: Qi,
    add_ref: Ref,
    release: Ref,
    notify: unsafe extern "system" fn(*mut c_void, u32, *mut NotifyItem) -> HRESULT,
}

/// Our `INotificationCB`: remembers how Explorer names our icon.
#[repr(C)]
struct Callback {
    vtbl: *const CallbackVtbl,
    refs: AtomicU32,
    hwnd: HWND,
    id: u32,
    found: Mutex<Option<(Vec<u16>, GUID)>>,
}

static CALLBACK_VTBL: CallbackVtbl = CallbackVtbl {
    query_interface: cb_query_interface,
    add_ref: cb_add_ref,
    release: cb_release,
    notify: cb_notify,
};

fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

unsafe extern "system" fn cb_query_interface(
    this: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    if out.is_null() {
        return E_NOINTERFACE;
    }
    if !iid.is_null() && (same_guid(&*iid, &IID_IUNKNOWN) || same_guid(&*iid, &IID_NOTIFICATION_CB))
    {
        cb_add_ref(this);
        *out = this;
        S_OK
    } else {
        *out = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

unsafe extern "system" fn cb_add_ref(this: *mut c_void) -> u32 {
    (*(this as *const Callback))
        .refs
        .fetch_add(1, Ordering::SeqCst)
        + 1
}

/// The object is leaked on purpose (once per user, a few bytes): Explorer may release its last
/// reference after we are done with it.
unsafe extern "system" fn cb_release(this: *mut c_void) -> u32 {
    (*(this as *const Callback))
        .refs
        .fetch_sub(1, Ordering::SeqCst)
        .saturating_sub(1)
}

unsafe extern "system" fn cb_notify(
    this: *mut c_void,
    _event: u32,
    item: *mut NotifyItem,
) -> HRESULT {
    let me = &*(this as *const Callback);
    if item.is_null() {
        return S_OK;
    }
    let it = &*item;
    if it.hwnd == me.hwnd && it.id == me.id && !it.exe.is_null() {
        let mut n = 0;
        while *it.exe.add(n) != 0 && n < 32_768 {
            n += 1;
        }
        let mut exe = std::slice::from_raw_parts(it.exe, n).to_vec();
        exe.push(0);
        if let Ok(mut f) = me.found.lock() {
            *f = Some((exe, it.guid));
        }
    }
    S_OK
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_dword(key: HKEY, name: &str) -> Option<u32> {
    let mut v = 0u32;
    let mut len = 4u32;
    let mut ty = 0u32;
    let ok = unsafe {
        RegQueryValueExW(
            key,
            wide(name).as_ptr(),
            std::ptr::null(),
            &mut ty,
            &mut v as *mut u32 as *mut u8,
            &mut len,
        )
    } == 0;
    (ok && ty == REG_DWORD).then_some(v)
}

fn set_dword(key: HKEY, name: &str, v: u32) -> bool {
    unsafe {
        RegSetValueExW(
            key,
            wide(name).as_ptr(),
            0,
            REG_DWORD,
            &v as *const u32 as *const u8,
            4,
        ) == 0
    }
}

fn read_string(key: HKEY, name: &str) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut len = (buf.len() * 2) as u32;
    let mut ty = 0u32;
    let ok = unsafe {
        RegQueryValueExW(
            key,
            wide(name).as_ptr(),
            std::ptr::null(),
            &mut ty,
            buf.as_mut_ptr() as *mut u8,
            &mut len,
        )
    } == 0;
    if !ok {
        return None;
    }
    let n = (len as usize / 2).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..n]);
    Some(s.trim_end_matches('\0').to_string())
}

fn open(root: HKEY, path: &str, access: u32) -> Option<HKEY> {
    let mut k: HKEY = std::ptr::null_mut();
    (unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, access, &mut k) } == 0).then_some(k)
}

fn already_done() -> bool {
    match open(HKEY_CURRENT_USER, MARK_KEY, KEY_READ) {
        Some(k) => {
            let v = read_dword(k, MARK_VALUE);
            unsafe { RegCloseKey(k) };
            v == Some(1)
        }
        None => false,
    }
}

fn mark_done() {
    let mut k: HKEY = std::ptr::null_mut();
    let ok = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide(MARK_KEY).as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut k,
            std::ptr::null_mut(),
        )
    } == 0;
    if ok {
        set_dword(k, MARK_VALUE, 1);
        unsafe { RegCloseKey(k) };
    }
}

/// Windows 7 to 10: ask Explorer for our icon and set it to always show.
unsafe fn promote_with_tray_notify(hwnd: HWND, id: u32) -> Result<(), String> {
    let cb = Box::leak(Box::new(Callback {
        vtbl: &CALLBACK_VTBL,
        refs: AtomicU32::new(1),
        hwnd,
        id,
        found: Mutex::new(None),
    }));
    let cb_ptr = cb as *mut Callback as *mut c_void;
    let mut p: *mut c_void = std::ptr::null_mut();
    if CoCreateInstance(
        &CLSID_TRAY_NOTIFY,
        std::ptr::null_mut(),
        CLSCTX_LOCAL_SERVER,
        &IID_TRAY_NOTIFY_8,
        &mut p,
    ) == S_OK
        && !p.is_null()
    {
        let v = &**(p as *const *const Tray8Vtbl);
        let mut cookie = 0u32;
        let hr = (v.register_callback)(p, cb_ptr, &mut cookie);
        if hr == S_OK {
            (v.unregister_callback)(p, &mut cookie);
        }
        let found = cb.found.lock().map(|f| f.clone()).unwrap_or(None);
        let r = match found {
            Some((mut exe, guid)) => {
                let item = NotifyItem {
                    exe: exe.as_mut_ptr(),
                    tip: std::ptr::null_mut(),
                    icon: std::ptr::null_mut(),
                    hwnd,
                    preference: SHOW_ALWAYS,
                    id,
                    guid,
                };
                match (v.set_preference)(p, &item) {
                    S_OK => Ok(()),
                    hr => Err(format!("SetPreference: {hr:#x}")),
                }
            }
            None => Err(format!("icon not listed by Explorer (register {hr:#x})")),
        };
        (v.release)(p);
        return r;
    }
    let hr = CoCreateInstance(
        &CLSID_TRAY_NOTIFY,
        std::ptr::null_mut(),
        CLSCTX_LOCAL_SERVER,
        &IID_TRAY_NOTIFY_7,
        &mut p,
    );
    if hr != S_OK || p.is_null() {
        return Err(format!("TrayNotify: {hr:#x}"));
    }
    let v = &**(p as *const *const Tray7Vtbl);
    let hr = (v.register_callback)(p, cb_ptr);
    if hr == S_OK {
        (v.register_callback)(p, std::ptr::null_mut());
    }
    let found = cb.found.lock().map(|f| f.clone()).unwrap_or(None);
    let r = match found {
        Some((mut exe, guid)) => {
            let item = NotifyItem {
                exe: exe.as_mut_ptr(),
                tip: std::ptr::null_mut(),
                icon: std::ptr::null_mut(),
                hwnd,
                preference: SHOW_ALWAYS,
                id,
                guid,
            };
            match (v.set_preference)(p, &item) {
                S_OK => Ok(()),
                hr => Err(format!("SetPreference: {hr:#x}")),
            }
        }
        None => Err(format!("icon not listed by Explorer (register {hr:#x})")),
    };
    (v.release)(p);
    r
}

/// The whole path of an `ExecutablePath`: Explorer writes the start of it as a known folder's ID
/// (`{6D809377-6AF0-444B-8957-A3773F02200E}\MyDM\mydm-tray.exe` for Program Files).
fn full_path(path: &str, folder: impl Fn(u128) -> Option<String>) -> String {
    let parts = path
        .strip_prefix('{')
        .and_then(|p| p.split_once('}'))
        .and_then(|(id, rest)| Some((u128::from_str_radix(&id.replace('-', ""), 16).ok()?, rest)));
    match parts.and_then(|(id, rest)| Some(folder(id)? + rest)) {
        Some(p) => p,
        None => path.to_string(),
    }
}

fn known_folder(id: u128) -> Option<String> {
    let mut p: *mut u16 = std::ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(&GUID::from_u128(id), 0, std::ptr::null_mut(), &mut p) };
    let s = (hr == S_OK && !p.is_null()).then(|| unsafe {
        let n = (0..).take_while(|i| *p.add(*i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    });
    // Freed also after a failure, as its documentation asks.
    unsafe { CoTaskMemFree(p as *const c_void) };
    s
}

/// Windows 11: set `IsPromoted` on Explorer's key for our executable.
fn promote_with_settings() -> Result<(), String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let me = me.to_string_lossy().to_lowercase();
    let root = open(
        HKEY_CURRENT_USER,
        r"Control Panel\NotifyIconSettings",
        KEY_READ,
    )
    .ok_or("no NotifyIconSettings key yet")?;
    let mut i = 0;
    let mut done = false;
    loop {
        let mut name = vec![0u16; 256];
        let mut n = name.len() as u32;
        let r = unsafe {
            RegEnumKeyExW(
                root,
                i,
                name.as_mut_ptr(),
                &mut n,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if r != 0 {
            break;
        }
        i += 1;
        let sub = format!(
            r"Control Panel\NotifyIconSettings\{}",
            String::from_utf16_lossy(&name[..n as usize])
        );
        if let Some(k) = open(HKEY_CURRENT_USER, &sub, KEY_READ | KEY_SET_VALUE) {
            let path = read_string(k, "ExecutablePath").unwrap_or_default();
            let path = full_path(&path, known_folder).to_lowercase();
            if path == me {
                done = read_dword(k, "IsPromoted") == Some(1) || set_dword(k, "IsPromoted", 1);
            }
            unsafe { RegCloseKey(k) };
        }
    }
    unsafe { RegCloseKey(root) };
    if done {
        Ok(())
    } else {
        Err("icon not listed in NotifyIconSettings yet".into())
    }
}

/// Promote the icon once for this user, on a thread of its own (COM, and on Windows 11 a wait
/// for Explorer's key). `build` is the Windows build number.
pub fn promote_once(hwnd: HWND, id: u32, build: u32) {
    if already_done() {
        return;
    }
    let h = hwnd as isize;
    std::thread::spawn(move || {
        let hwnd = h as HWND;
        // Explorer lists the icon a moment after it was added.
        let mut last = String::new();
        for _ in 0..12 {
            std::thread::sleep(std::time::Duration::from_secs(5));
            let r = if build >= 22000 {
                promote_with_settings()
            } else {
                unsafe {
                    CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
                    let r = promote_with_tray_notify(hwnd, id);
                    CoUninitialize();
                    r
                }
            };
            match r {
                Ok(()) => {
                    mark_done();
                    return;
                }
                Err(e) => last = e,
            }
        }
        eprintln!("mydm-tray: could not keep the icon visible: {last}");
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM_FILES_X64: u128 = 0x6D809377_6AF0_444B_8957_A3773F02200E;

    #[test]
    fn explorer_names_known_folders_by_id() {
        let folder = |id| (id == PROGRAM_FILES_X64).then(|| r"C:\Program Files".to_string());
        let full = |p| full_path(p, folder);
        assert_eq!(
            full(r"{6D809377-6AF0-444B-8957-A3773F02200E}\MyDM\mydm-tray.exe"),
            r"C:\Program Files\MyDM\mydm-tray.exe"
        );
        for same in [
            r"C:\Program Files\MyDM\mydm-tray.exe",
            r"{00000000-0000-0000-0000-000000000000}\x.exe",
            r"{not an id}\x.exe",
            "",
        ] {
            assert_eq!(full(same), same);
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn windows_knows_program_files() {
        let p = known_folder(PROGRAM_FILES_X64).unwrap();
        assert!(p.ends_with("Program Files"), "{p}");
        assert!(known_folder(0).is_none());
    }
}
