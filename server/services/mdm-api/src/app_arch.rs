// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Processor architectures of app packages, written into the settings at publish
//! (`mdm_core::arch`; PLAN.md, "App catalog": packages for another CPU).
//!
//! For every `desktop.applications@1`, `desktop.store_app@1` and `desktop.app_upgrade@1` setting
//! whose package the server can read (MSI, .deb, .rpm), `mdm.architectures` is overwritten with
//! what the file says, never trusted from the request. An EXE doesn't say what it installs (most
//! installers are 32-bit programs whatever they put on disk), so there the value the admin or the
//! feed gave stays, cut to known names. Each `android.applications@1` setting with an APK gets
//! `mdm.abis` from the APK's native code folders. Devices then skip packages that aren't for
//! their CPU; agents that predate the field ignore it and try the install as before.
//!
//! Reading a package costs little (an MSI's summary stream, a .deb's control member, an rpm
//! header, a zip directory), and results are kept per SHA-256 for the life of the process.

use crate::AppState;
use mdm_core::arch;
use mdm_core::policy::Setting;
use mdm_http::ApiResult;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

pub const DESKTOP_TYPES: [&str; 8] = [
    "desktop.applications@1",
    "desktop.store_app@1",
    "desktop.app_upgrade@1",
    "desktop.runtime@1",
    "windows.vm_guest_app@1",
    // Zip files don't say it: what the feed or the admin said stays.
    "windows.archive_app@1",
    // Alpine packages: the server doesn't read .apk files here, so the list staging wrote from
    // the signed index stays (cut to known names).
    "linux.apk_package@1",
    // FreeBSD packages: the same, from the signed catalogue.
    "freebsd.pkg_package@1",
];
pub const ANDROID_TYPE: &str = "android.applications@1";
/// Largest .deb or .rpm read into memory to find its architecture.
const MAX_IN_MEMORY: u64 = 512 * 1024 * 1024;

/// What a package file says about its architecture: `Some(list)` (empty: runs everywhere), or
/// `None` when the file doesn't say (EXE, unreadable, too large).
type Read = Option<Vec<String>>;

fn cache() -> &'static Mutex<HashMap<String, Read>> {
    static C: OnceLock<Mutex<HashMap<String, Read>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

fn read_desktop(path: &std::path::Path) -> Read {
    let info = mdm_pkginfo::inspect_path(path, MAX_IN_MEMORY).ok()?;
    match info.format {
        "msi" | "deb" | "rpm" => Some(arch::list_for(info.architecture.as_deref())),
        _ => None,
    }
}

fn read_apk(path: &std::path::Path) -> Read {
    let f = std::fs::File::open(path).ok()?;
    mdm_apk::native_abis(std::io::BufReader::new(f)).ok()
}

async fn read(st: &AppState, sha256: &str, android: bool) -> Read {
    let key = format!("{}:{sha256}", if android { "apk" } else { "pkg" });
    if let Some(r) = cache().lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return r.clone();
    }
    let path = st.content.as_ref()?.path(sha256)?;
    let r = tokio::task::spawn_blocking(move || {
        if android {
            read_apk(&path)
        } else {
            read_desktop(&path)
        }
    })
    .await
    .ok()?;
    let mut c = cache().lock().unwrap_or_else(|e| e.into_inner());
    if c.len() > 10_000 {
        c.clear();
    }
    c.insert(key, r.clone());
    r
}

/// Set (or clear) a list under `mdm`, dropping the key when the list is empty.
fn put(value: &mut Value, key: &str, list: Vec<String>) {
    let Some(mdm) = value.get_mut("mdm").and_then(Value::as_object_mut) else {
        return;
    };
    if list.is_empty() {
        mdm.remove(key);
    } else {
        mdm.insert(key.into(), json!(list));
    }
}

/// The given desktop list cut to known names, as the schema allows them.
fn cleaned(value: &Value) -> Vec<String> {
    arch::of(value).into_iter().map(String::from).collect()
}

/// Write the architectures into the settings before they are validated and signed.
pub async fn stamp(st: &AppState, settings: &mut [Setting]) -> ApiResult<()> {
    for s in settings.iter_mut() {
        let android = s.setting_type == ANDROID_TYPE;
        if !android && !DESKTOP_TYPES.contains(&s.setting_type.as_str()) {
            continue;
        }
        let Some(sha) = s
            .value
            .pointer("/mdm/sha256")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            continue;
        };
        let found = read(st, &sha, android).await;
        if android {
            if let Some(abis) = found {
                put(&mut s.value, "abis", abis);
            }
        } else {
            let list = found.unwrap_or_else(|| cleaned(&s.value));
            put(&mut s.value, "architectures", list);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_and_clean() {
        let mut v = json!({"mdm": {"sha256": "a", "architectures": ["x64", "sparc"]}});
        let c = cleaned(&v);
        assert_eq!(c, ["x86_64"]);
        put(&mut v, "architectures", c);
        assert_eq!(v["mdm"]["architectures"], json!(["x86_64"]));
        put(&mut v, "architectures", vec![]);
        assert!(v["mdm"].get("architectures").is_none());
    }

    #[test]
    fn packages_say_what_they_are_for() {
        let dir = std::env::temp_dir().join(format!("mdm-arch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cases: [(&str, Vec<u8>, Read); 5] = [
            (
                "a.deb",
                mdm_pkginfo::build::deb("htop", "3.3.0", "arm64"),
                Some(vec!["aarch64".into()]),
            ),
            (
                "b.deb",
                mdm_pkginfo::build::deb("docs", "1.0", "all"),
                Some(vec![]),
            ),
            (
                "c.msi",
                mdm_pkginfo::build::msi("App", "1.0", "x64"),
                Some(vec!["x86_64".into()]),
            ),
            (
                "d.msi",
                mdm_pkginfo::build::msi("App", "1.0", "Intel"),
                Some(vec!["i686".into()]),
            ),
            ("e.exe", b"MZ".to_vec(), None),
        ];
        for (name, bytes, want) in cases {
            let p = dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            assert_eq!(read_desktop(&p), want, "{name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
