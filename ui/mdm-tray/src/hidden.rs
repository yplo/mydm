// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! **Hide until next sign-in**: a mark for the agent, which otherwise starts a tray that stopped
//! again (`agent/mdm-agent/src/tray_watch.rs`). It lives where the system forgets it with the
//! person's session, and a tray that starts removes it.

/// The person hid the tray.
pub fn set() {
    imp::set();
}

/// A tray runs again.
pub fn clear() {
    imp::clear();
}

#[cfg(unix)]
mod imp {
    fn file() -> Option<std::path::PathBuf> {
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(|d| std::path::PathBuf::from(d).join("mydm-tray.hidden"))
    }

    pub fn set() {
        if let Some(Err(e)) = file().map(|f| std::fs::write(f, "")) {
            eprintln!("mydm-tray: hiding for this session: {e}");
        }
    }

    pub fn clear() {
        if let Some(f) = file() {
            let _ = std::fs::remove_file(f);
        }
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE,
    };
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    const PARENT: &str = r"Software\MyDM\Tray";
    /// Volatile: gone when Windows unloads the person's registry.
    const KEY: &str = r"Software\MyDM\Tray\Session";
    const VALUE: &str = "Hidden";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn create(path: &str, options: u32) -> Option<HKEY> {
        let mut k: HKEY = std::ptr::null_mut();
        let r = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(path).as_ptr(),
                0,
                std::ptr::null(),
                options,
                KEY_WRITE,
                std::ptr::null(),
                &mut k,
                std::ptr::null_mut(),
            )
        };
        (r == 0).then_some(k)
    }

    /// The session's number: the same person may be signed in twice (remote desktop).
    pub fn set() {
        let mut session = 0u32;
        unsafe {
            if ProcessIdToSessionId(GetCurrentProcessId(), &mut session) == 0 {
                return;
            }
            // The parent first: made on the way to a volatile key it would be volatile too, and
            // it keeps values for good (crate::tray_promote).
            if let Some(k) = create(PARENT, REG_OPTION_NON_VOLATILE) {
                RegCloseKey(k);
            }
            if let Some(k) = create(KEY, REG_OPTION_VOLATILE) {
                RegSetValueExW(
                    k,
                    wide(VALUE).as_ptr(),
                    0,
                    REG_DWORD,
                    &session as *const u32 as *const u8,
                    4,
                );
                RegCloseKey(k);
            }
        }
    }

    pub fn clear() {
        unsafe {
            RegDeleteKeyValueW(HKEY_CURRENT_USER, wide(KEY).as_ptr(), wide(VALUE).as_ptr());
        }
    }
}
