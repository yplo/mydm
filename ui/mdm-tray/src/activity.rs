// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the signed-in user is doing, for business hours and activity holds
//! (docs/design/business-hours-and-activity-aware-updates.md, "Activity per platform"). Only the
//! user's own session can see these on Windows, so the tray reports them to the service. Linux
//! needs nothing from the tray: the service reads logind itself.

use mdm_core::update_schedule::Activity;

/// Windows: input idle time, the shell's notification state (full screen, presentation mode,
/// busy) and whether an app has the microphone or camera open.
#[cfg(windows)]
pub fn now() -> Option<Activity> {
    Some(Activity {
        idle_secs: win::idle_secs(),
        fullscreen: win::fullscreen(),
        call: Some(win::capture_in_use("microphone") || win::capture_in_use("webcam")),
        on_battery: None,
    })
}

#[cfg(not(windows))]
pub fn now() -> Option<Activity> {
    None
}

#[cfg(windows)]
mod win {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ,
    };
    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    use windows_sys::Win32::UI::Shell::SHQueryUserNotificationState;

    const CONSENT: &str =
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    pub fn idle_secs() -> Option<u64> {
        let mut li = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        // SAFETY: an out-parameter with its size set.
        if unsafe { GetLastInputInfo(&mut li) } == 0 {
            return None;
        }
        // Both tick counts wrap after 49.7 days; the difference doesn't.
        let now = unsafe { GetTickCount() };
        Some(now.wrapping_sub(li.dwTime) as u64 / 1000)
    }

    /// QUNS_BUSY (2), QUNS_RUNNING_D3D_FULL_SCREEN (3) and QUNS_PRESENTATION_MODE (4).
    pub fn fullscreen() -> Option<bool> {
        let mut state = 0i32;
        // SAFETY: an out-parameter.
        if unsafe { SHQueryUserNotificationState(&mut state) } != 0 {
            return None;
        }
        Some(matches!(state, 2..=4))
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: opened by `open`.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn open(parent: HKEY, path: &str) -> Option<Key> {
        let mut k: HKEY = std::ptr::null_mut();
        let p = wide(path);
        // SAFETY: valid strings and out-parameter.
        (unsafe { RegOpenKeyExW(parent, p.as_ptr(), 0, KEY_READ, &mut k) } == ERROR_SUCCESS)
            .then_some(Key(k))
    }

    fn subkeys(k: &Key) -> Vec<String> {
        let mut out = vec![];
        for i in 0..4096u32 {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            // SAFETY: buffer and its length in characters.
            let r = unsafe {
                RegEnumKeyExW(
                    k.0,
                    i,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if r != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        out
    }

    fn qword(k: &Key, name: &str) -> Option<u64> {
        let n = wide(name);
        let mut v = 0u64;
        let mut len = 8u32;
        // SAFETY: an 8-byte buffer and its length.
        let r = unsafe {
            RegQueryValueExW(
                k.0,
                n.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                &mut v as *mut u64 as *mut u8,
                &mut len,
            )
        };
        (r == ERROR_SUCCESS && len == 8).then_some(v)
    }

    /// An app uses it now: started and not stopped (Windows' privacy indicator reads the same).
    fn in_use(k: &Key) -> bool {
        qword(k, "LastUsedTimeStart").is_some_and(|s| s > 0)
            && qword(k, "LastUsedTimeStop") == Some(0)
    }

    /// `microphone` or `webcam`, packaged apps and desktop programs (`NonPackaged`).
    pub fn capture_in_use(what: &str) -> bool {
        let Some(root) = open(HKEY_CURRENT_USER, &format!(r"{CONSENT}\{what}")) else {
            return false;
        };
        subkeys(&root).iter().any(|name| {
            let Some(k) = open(root.0, name) else {
                return false;
            };
            if name == "NonPackaged" {
                subkeys(&k)
                    .iter()
                    .any(|n| open(k.0, n).is_some_and(|p| in_use(&p)))
            } else {
                in_use(&k)
            }
        })
    }
}
