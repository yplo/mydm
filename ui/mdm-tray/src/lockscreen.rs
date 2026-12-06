// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The user's lock screen picture for `desktop.branding@1` (PLAN.md, "Branding images").
//!
//! Windows 11 Pro refuses the Personalization CSP's lock screen outside a real MDM enrollment
//! (status 7, a black lock screen; found on the lab VM on 2 Dec 2026) and honours the
//! "Force a specific default lock screen image" policy only on Enterprise and Education. What every
//! edition allows is the user's own lock screen, which only the user can set: so the tray, running
//! as the user, sets it from `C:\Windows\Web\MyDM\lockscreen.<ext>` (placed there by the agent),
//! remembers the picture it replaced, and puts that back once the agent removes the file.
//! State: `%LOCALAPPDATA%\MyDM\lockscreen.json`.
//!
//! With `person_override: allowed` (`crate::wallpaper::marker`) the picture is only a default: it
//! is set once for each new picture and the person's own lock screen is then left alone.

use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

const WEB: &str = r"C:\Windows\Web\MyDM";

fn state_file() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("MyDM").join("lockscreen.json"))
}

fn fingerprint(data: &[u8]) -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    data.hash(&mut h);
    format!("{:016x}", h.finish())
}

/// The picture the agent placed, if any.
fn wanted() -> Option<PathBuf> {
    ["jpg", "png", "bmp"]
        .iter()
        .map(|e| Path::new(WEB).join(format!("lockscreen.{e}")))
        .find(|p| p.exists())
}

/// `file:///C:/Windows/Web/Screen/img100.jpg` -> `C:\Windows\Web\Screen\img100.jpg`.
#[cfg_attr(target_vendor = "win7", allow(dead_code))]
pub fn uri_to_path(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file:///")?;
    let decoded = rest.replace("%20", " ").replace('/', "\\");
    (decoded.len() > 3 && decoded.as_bytes()[1] == b':').then_some(decoded)
}

#[cfg(not(target_vendor = "win7"))]
fn set(path: &str) -> windows::core::Result<()> {
    use windows::core::HSTRING;
    use windows::Storage::StorageFile;
    use windows::System::UserProfile::LockScreen;
    let f = StorageFile::GetFileFromPathAsync(&HSTRING::from(path))?.get()?;
    LockScreen::SetImageFileAsync(&f)?.get()
}

#[cfg(not(target_vendor = "win7"))]
fn current() -> Option<String> {
    use windows::System::UserProfile::LockScreen;
    LockScreen::OriginalImageFile()
        .and_then(|u| u.AbsoluteUri())
        .ok()
        .map(|s| s.to_string())
}

/// Windows 7 to 8.1 build (`*-win7-windows-msvc`): no WinRT, so no per-user lock screen. The
/// WinRT calls would import `combase.dll`, which Windows 7 doesn't have, and the tray wouldn't
/// start at all.
#[cfg(target_vendor = "win7")]
pub fn sync() -> &'static str {
    let _ = (state_file, fingerprint, wanted, WEB);
    "unsupported"
}

/// Bring the user's lock screen in line with what the agent placed; returns what it did.
#[cfg(not(target_vendor = "win7"))]
pub fn sync() -> &'static str {
    unsafe {
        let _ = windows::Win32::System::Com::CoInitializeEx(
            None,
            windows::Win32::System::Com::COINIT_MULTITHREADED,
        );
    }
    let Some(state_path) = state_file() else {
        return "no profile folder";
    };
    let state: serde_json::Value = std::fs::read(&state_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    match wanted() {
        Some(file) => {
            let Ok(data) = std::fs::read(&file) else {
                return "unreadable";
            };
            let fp = fingerprint(&data);
            let path = file.to_string_lossy().to_string();
            let as_default =
                crate::wallpaper::person_may_override(crate::wallpaper::marker().as_ref());
            if state["applied"].as_str() == Some(fp.as_str())
                && (as_default
                    || current()
                        .and_then(|u| uri_to_path(&u))
                        .is_some_and(|p| p.eq_ignore_ascii_case(&path)))
            {
                return "unchanged";
            }
            // Keep the user's own picture the first time, to put it back later.
            let before = match state["before"].as_str() {
                Some(b) => Some(b.to_string()),
                None => current().and_then(|u| uri_to_path(&u)).filter(|p| {
                    !p.to_ascii_lowercase()
                        .starts_with(&WEB.to_ascii_lowercase())
                }),
            };
            if set(&path).is_err() {
                return "failed";
            }
            if let Some(dir) = state_path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(
                &state_path,
                serde_json::json!({"applied": fp, "before": before}).to_string(),
            );
            "applied"
        }
        None if state.get("applied").is_some() => {
            if let Some(b) = state["before"].as_str().filter(|b| Path::new(b).exists()) {
                if set(b).is_err() {
                    return "failed";
                }
            }
            let _ = std::fs::remove_file(&state_path);
            "restored"
        }
        None => "none",
    }
}

/// Check now and then, for the life of the tray.
pub fn watch() {
    std::thread::spawn(|| loop {
        // Windows 7 to 8.1 have no per-user lock screen, but the default wallpaper works there.
        if !cfg!(target_vendor = "win7") {
            sync();
        }
        crate::wallpaper::sync();
        std::thread::sleep(std::time::Duration::from_secs(120));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_uris_become_paths() {
        assert_eq!(
            uri_to_path("file:///C:/WINDOWS/Web/Screen/img100.jpg").as_deref(),
            Some(r"C:\WINDOWS\Web\Screen\img100.jpg")
        );
        assert_eq!(
            uri_to_path("file:///C:/Users/a%20b/x.png").as_deref(),
            Some(r"C:\Users\a b\x.png")
        );
        assert_eq!(uri_to_path("ms-appdata:///local/x.jpg"), None);
    }
}
