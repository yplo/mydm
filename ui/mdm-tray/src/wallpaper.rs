// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The organisation's wallpaper as a default the person may change (`desktop.branding@1`
//! `person_override: allowed`; docs/design/user-settings-sync.md, "Pictures").
//!
//! With the default `never` the agent enforces the wallpaper through the Desktop Wallpaper policy
//! and this module does nothing. With `allowed` the agent writes no policy and names the picture
//! in `C:\Windows\Web\MyDM\person-override.json`; the tray, running as the user, sets it once for
//! each new picture (by its SHA-256) and then leaves the person's own choice alone.
//! State: `%LOCALAPPDATA%\MyDM\wallpaper.json`. Plain Win32, so Windows 7 to 8.1 get it too.

use std::path::{Path, PathBuf};

const WEB: &str = r"C:\Windows\Web\MyDM";
const PERSON_FILE: &str = "person-override.json";

fn state_file() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("MyDM").join("wallpaper.json"))
}

/// The agent's `person-override.json`, if branding placed pictures.
pub fn marker() -> Option<serde_json::Value> {
    let b = std::fs::read(Path::new(WEB).join(PERSON_FILE)).ok()?;
    serde_json::from_slice(&b).ok()
}

/// True when the branding pictures are only a default.
pub fn person_may_override(marker: Option<&serde_json::Value>) -> bool {
    marker.is_some_and(|m| m["person_override"] == "allowed")
}

/// `WallpaperStyle` and `TileWallpaper` for a branding style name.
pub fn style_values(style: &str) -> (&'static str, &'static str) {
    match style {
        "center" => ("0", "0"),
        "tile" => ("0", "1"),
        "stretch" => ("2", "0"),
        "fit" => ("6", "0"),
        "span" => ("22", "0"),
        _ => ("10", "0"),
    }
}

/// What to do now: `Some((path, style, sha))` when a picture is due.
pub fn due(
    marker: Option<&serde_json::Value>,
    state: &serde_json::Value,
) -> Option<(String, String, String)> {
    let m = marker?;
    if !person_may_override(Some(m)) {
        return None;
    }
    let w = m.get("wallpaper")?;
    let path = w["path"].as_str()?;
    let sha = w["sha256"].as_str().unwrap_or_default();
    // Only the agent's own folder, never a path from elsewhere.
    if !path
        .to_ascii_lowercase()
        .starts_with(&WEB.to_ascii_lowercase())
        || path.contains("..")
    {
        return None;
    }
    (state["applied"].as_str() != Some(sha)).then(|| {
        (
            path.to_string(),
            w["style"].as_str().unwrap_or("fill").to_string(),
            sha.to_string(),
        )
    })
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn set(path: &str, style: &str) -> bool {
    use windows_sys::Win32::System::Registry::{RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, SPI_SETDESKWALLPAPER,
    };
    let (ws, tile) = style_values(style);
    let key = wide(r"Control Panel\Desktop");
    for (name, value) in [("WallpaperStyle", ws), ("TileWallpaper", tile)] {
        let n = wide(name);
        let v = wide(value);
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                n.as_ptr(),
                REG_SZ,
                v.as_ptr().cast(),
                (v.len() * 2) as u32,
            );
        }
    }
    let mut p = wide(path);
    unsafe {
        SystemParametersInfoW(
            SPI_SETDESKWALLPAPER,
            0,
            p.as_mut_ptr().cast(),
            SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
        ) != 0
    }
}

/// Set the default wallpaper once for each new picture; returns what it did.
pub fn sync() -> &'static str {
    let Some(state_path) = state_file() else {
        return "no profile folder";
    };
    let state: serde_json::Value = std::fs::read(&state_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let m = marker();
    let Some((path, style, sha)) = due(m.as_ref(), &state) else {
        return "none";
    };
    if !Path::new(&path).exists() {
        return "waiting";
    }
    if !set(&path, &style) {
        return "failed";
    }
    if let Some(dir) = state_path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&state_path, serde_json::json!({"applied": sha}).to_string());
    "applied"
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn set_once_per_picture_and_only_as_a_default() {
        let m = json!({"person_override": "allowed",
            "wallpaper": {"path": r"C:\Windows\Web\MyDM\wallpaper.png", "style": "fit", "sha256": "ab"}});
        let d = due(Some(&m), &json!({})).unwrap();
        assert_eq!(d.1, "fit");
        assert!(due(Some(&m), &json!({"applied": "ab"})).is_none());
        assert!(due(Some(&m), &json!({"applied": "older"})).is_some());
        let enforced = json!({"person_override": "never", "wallpaper": m["wallpaper"].clone()});
        assert!(due(Some(&enforced), &json!({})).is_none());
        let elsewhere = json!({"person_override": "allowed",
            "wallpaper": {"path": r"C:\Users\x\evil.png", "sha256": "ab"}});
        assert!(due(Some(&elsewhere), &json!({})).is_none());
        assert_eq!(style_values("fit"), ("6", "0"));
        assert_eq!(style_values("tile"), ("0", "1"));
    }
}
