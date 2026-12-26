// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons of installed apps (docs/contracts/v1.md §62): each app of the inventory's app list that has
//! an icon gets its SHA-256, and the pictures the server asks for are sent. Worked out once per app
//! version; the pictures wait in `app-icons/` of the agent's folder.
//!
//! The service runs as SYSTEM or root, so it reads only files that ordinary users can't change:
//! Windows: the program or `.ico` file Windows lists the app with, below `Program Files` or
//! `Windows\\Installer`; Linux and FreeBSD: the PNG that the package's menu entry names, below
//! `/usr`. No SVGs. Apps elsewhere have no icon here and the console draws one.

use crate::net::Client;
use crate::sys::Sys;
use anyhow::Result;
use mdm_core::api::{IconsWanted, InventoryReportResponse};
use mdm_core::{app_icon, Platform};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const FILE: &str = "app-icons.json";
const FOLDER: &str = "app-icons";
/// Most times the server is asked for more in one round (20 icons each).
const ROUNDS: usize = 15;

/// What was found for one version of an app.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Known {
    #[serde(default)]
    version: Option<String>,
    /// Where it was looked for; another place counts as another version.
    #[serde(default)]
    from: Vec<String>,
    /// SHA-256 of the picture; `None`: no usable one.
    #[serde(default)]
    icon: Option<String>,
    /// The app's name, for [`installed`] (since 26 Dec 2026).
    #[serde(default)]
    name: Option<String>,
}

fn read(dir: &Path) -> BTreeMap<String, Known> {
    std::fs::read(dir.join(FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn picture(dir: &Path, icon: &str) -> PathBuf {
    dir.join(FOLDER).join(format!("{icon}.png"))
}

/// The picture of an installed app for the App Store on this device: the app with this key (an
/// MSI's product code, a package name), else the one with the first of these names, or a name
/// that starts with it ("7-Zip" for "7-Zip 24.09 (x64)").
pub fn installed(dir: &Path, key: Option<&str>, names: &[&str]) -> Option<Vec<u8>> {
    let known = read(dir);
    let with_icon = || known.iter().filter(|(_, k)| k.icon.is_some());
    let by_key = key.and_then(|key| {
        with_icon().find(|(k, _)| {
            k.split_once(':')
                .is_some_and(|(_, k)| k.eq_ignore_ascii_case(key))
        })
    });
    let by_name = || {
        let named = |fits: &dyn Fn(&str, &str) -> bool| {
            names.iter().find_map(|n| {
                with_icon().find(|(_, k)| k.name.as_deref().is_some_and(|x| fits(x, n)))
            })
        };
        named(&|x, n| x.eq_ignore_ascii_case(n)).or_else(|| {
            named(&|x, n| {
                let (x, n) = (x.to_lowercase(), n.to_lowercase());
                !n.is_empty()
                    && x.strip_prefix(&n)
                        .is_some_and(|r| r.starts_with([' ', '(']))
            })
        })
    };
    let (_, k) = by_key.or_else(by_name)?;
    std::fs::read(picture(dir, k.icon.as_deref()?)).ok()
}

/// Add `icon` to the apps of the inventory's app list that have one.
pub fn annotate(sections: &mut BTreeMap<String, Value>, dir: &Path, sys: &dyn Sys) {
    let Some(list) = sections
        .get_mut(mdm_core::inventory::APPS_SECTION)
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let places = places(sys);
    if let Err(e) = mark(list, &places, dir, &|p| load(sys, p)) {
        tracing::warn!(error = %format!("{e:#}"), "icons of installed apps");
    }
}

/// `places`: app key -> files that may hold its icon, best first. `load` gives the PNG of one.
fn mark(
    list: &mut [Value],
    places: &BTreeMap<String, Vec<String>>,
    dir: &Path,
    load: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Result<()> {
    let old = read(dir);
    let mut now = BTreeMap::new();
    for app in list {
        let Some(key) = app["app_key"].as_str().map(String::from) else {
            continue;
        };
        let Some(from) = places.get(&key) else {
            continue;
        };
        let version = app["version"].as_str().map(String::from);
        let known = old.get(&key).filter(|k| {
            k.version == version
                && k.from == *from
                && k.icon.as_ref().is_none_or(|i| picture(dir, i).exists())
        });
        let name = app["name"].as_str().map(String::from);
        let known = match known {
            Some(k) => Known { name, ..k.clone() },
            None => {
                let png = from
                    .iter()
                    .find_map(|p| load(p).filter(|b| app_icon::looks_right(b)));
                let icon = match png {
                    Some(b) => {
                        let sha = mdm_core::secrets::sha256_hex(&b);
                        let file = picture(dir, &sha);
                        if !file.exists() {
                            std::fs::create_dir_all(dir.join(FOLDER))?;
                            std::fs::write(file, b)?;
                        }
                        Some(sha)
                    }
                    None => None,
                };
                Known {
                    version,
                    from: from.clone(),
                    icon,
                    name,
                }
            }
        };
        if let Some(i) = &known.icon {
            app["icon"] = json!(i);
        }
        now.insert(key, known);
    }
    if now != old {
        let tmp = dir.join(format!("{FILE}.new"));
        std::fs::write(&tmp, serde_json::to_vec(&now)?)?;
        std::fs::rename(&tmp, dir.join(FILE))?;
        // Pictures of apps that are gone or have another one now.
        let used: BTreeSet<&str> = now.values().filter_map(|k| k.icon.as_deref()).collect();
        for f in std::fs::read_dir(dir.join(FOLDER)).into_iter().flatten() {
            let f = f?.path();
            let name = f.file_stem().and_then(|n| n.to_str()).unwrap_or_default();
            if !used.contains(name) {
                std::fs::remove_file(&f)?;
            }
        }
    }
    Ok(())
}

/// Send the pictures the server asked for in its answer to the inventory, and what it asks for
/// after those. Never fails the round: the next inventory asks again.
pub async fn send(client: &Client, dir: &Path, answer: &InventoryReportResponse) {
    if let Err(e) = send_all(client, dir, answer.icons_wanted.clone()).await {
        tracing::info!(error = %format!("{e:#}"), "icons of installed apps wait for the next inventory");
    }
}

async fn send_all(client: &Client, dir: &Path, mut wanted: Vec<String>) -> Result<()> {
    let mut tried = BTreeSet::new();
    for _ in 0..ROUNDS {
        wanted.retain(|i| app_icon::is_hash(i) && tried.insert(i.clone()));
        if wanted.is_empty() {
            return Ok(());
        }
        for icon in &wanted {
            let Ok(png) = std::fs::read(picture(dir, icon)) else {
                continue;
            };
            let r = client
                .put_bytes(&format!("/device/v1/app-icons/{icon}"), "image/png", png)
                .await?;
            // Refused for good (400) or not wanted any more (404): the others still count.
            if !matches!(r.status.as_u16(), 400 | 404) {
                r.ok()?;
            }
        }
        let more: IconsWanted = client
            .get("/device/v1/app-icons", None)
            .await?
            .ok()?
            .json()?;
        wanted = more.icons_wanted;
    }
    Ok(())
}

/// Where the icons of the installed apps are.
fn places(sys: &dyn Sys) -> BTreeMap<String, Vec<String>> {
    match sys.platform() {
        Platform::Windows => windows_places(),
        Platform::Linux => menu_places(sys, "/usr/share"),
        Platform::Freebsd => menu_places(sys, "/usr/local/share"),
        _ => BTreeMap::new(),
    }
}

/// The PNG of one place.
fn load(sys: &dyn Sys, place: &str) -> Option<Vec<u8>> {
    if sys.platform() == Platform::Windows {
        return windows_load(place);
    }
    sys.read(Path::new(place)).ok().flatten()
}

// ---------------------------------------------------------------------------------------------
// Linux and FreeBSD
// ---------------------------------------------------------------------------------------------

/// Sizes of the `hicolor` theme, the best for a list first.
const SIZES: &[u32] = &[128, 96, 64, 72, 48, 32];

/// The PNGs that a menu entry's `Icon` may stand for, below `share`.
fn menu_icon(text: &str, share: &str) -> Vec<String> {
    let mut main = false;
    let mut icon = None;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            main = line == "[Desktop Entry]";
        } else if let Some((k, v)) = line.split_once('=').filter(|_| main) {
            if k.trim() == "Icon" {
                icon = Some(v.trim());
            }
        }
    }
    let Some(icon) = icon.filter(|i| !i.is_empty() && !i.contains("..")) else {
        return vec![];
    };
    if icon.starts_with('/') {
        let ok = icon.starts_with("/usr/") && icon.ends_with(".png");
        return ok.then(|| icon.to_string()).into_iter().collect();
    }
    if icon.contains('/') {
        return vec![];
    }
    let name = icon.strip_suffix(".png").unwrap_or(icon);
    SIZES
        .iter()
        .map(|n| format!("{share}/icons/hicolor/{n}x{n}/apps/{name}.png"))
        .chain([format!("{share}/pixmaps/{name}.png")])
        .collect()
}

/// App key -> PNGs, from the menu entries (`.desktop` files) of the installed packages. A package
/// with several gives the entry named like itself, else the first by name that has an icon.
fn menu_places(sys: &dyn Sys, share: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, mut files) in crate::inventory::menu_entries(sys, share) {
        let package = key.split_once(':').map_or("", |(_, n)| n).to_string();
        let own = |f: &String| !f.ends_with(&format!("/{package}.desktop"));
        files.sort_by(|a, b| own(a).cmp(&own(b)).then_with(|| a.cmp(b)));
        let icons = files.iter().find_map(|f| {
            let text = sys.read_string(Path::new(f)).ok().flatten()?;
            let found: Vec<String> = menu_icon(&text, share)
                .into_iter()
                .filter(|p| sys.path_exists(Path::new(p)))
                .collect();
            (!found.is_empty()).then_some(found)
        });
        if let Some(i) = icons {
            out.insert(key, i);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------------------------

/// The file a `DisplayIcon` value names (`"C:\\…\\app.exe",0`), when it is a program or icon below
/// one of `roots`.
#[cfg(any(windows, test))]
fn display_icon(value: &str, roots: &[String]) -> Option<String> {
    let v = value.trim();
    let file = match v.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or_default(),
        None => match v.rsplit_once(',') {
            Some((f, n)) if n.trim().parse::<i32>().is_ok() => f,
            _ => v,
        },
    }
    .trim();
    let low = file.to_ascii_lowercase();
    let kind = [".exe", ".dll", ".ico"].iter().any(|e| low.ends_with(e));
    let safe = !file.split(['\\', '/']).any(|p| p == "..") && !file.contains(['%', '*', '?']);
    let below = roots
        .iter()
        .any(|r| !r.is_empty() && low.starts_with(&format!("{}\\", r.to_ascii_lowercase())));
    (kind && safe && below).then(|| file.to_string())
}

/// The folders only administrators write to that apps are installed in.
#[cfg(windows)]
fn windows_roots() -> Vec<String> {
    let env = |n: &str| std::env::var(n).unwrap_or_default();
    let mut v = vec![
        env("ProgramFiles"),
        env("ProgramFiles(x86)"),
        env("ProgramW6432"),
    ];
    // Icons Windows Installer keeps for the products it installed.
    let windows = env("SystemRoot");
    if !windows.is_empty() {
        v.push(format!(r"{windows}\Installer"));
    }
    v
}

#[cfg(windows)]
fn windows_places() -> BTreeMap<String, Vec<String>> {
    let roots = windows_roots();
    crate::app_origin::display_icons()
        .into_iter()
        .filter_map(|(key, value)| {
            Some((format!("win:{key}"), vec![display_icon(&value, &roots)?]))
        })
        .collect()
}

#[cfg(not(windows))]
fn windows_places() -> BTreeMap<String, Vec<String>> {
    BTreeMap::new()
}

/// The icon of a program or `.ico` file, drawn as a PNG.
#[cfg(windows)]
fn windows_load(file: &str) -> Option<Vec<u8>> {
    // Where the path really leads: a link must not take the service out of the folders above.
    let real = std::fs::canonicalize(file).ok()?;
    let real = real.to_str()?.trim_start_matches(r"\\?\").to_string();
    display_icon(&real, &windows_roots())?;
    [app_icon::MAX_PX, 64].into_iter().find_map(|px| {
        let f = std::fs::File::open(&real).ok()?;
        mdm_pkgicon::of_file(f, px)
            .ok()
            .flatten()
            .filter(|b| b.len() <= app_icon::MAX_BYTES)
    })
}

#[cfg(not(windows))]
fn windows_load(_file: &str) -> Option<Vec<u8>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    /// The start of a PNG of `n` by `n` pixels: enough for the agent, which doesn't decode it.
    fn png(n: u32) -> Vec<u8> {
        let mut b = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        b.extend(n.to_be_bytes());
        b.extend(n.to_be_bytes());
        b
    }

    fn temp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("mdm-app-icons-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_store_finds_an_installed_apps_icon() {
        let dir = temp();
        let app = |k: &str, n: &str| json!({"app_key": k, "name": n, "version": "1"});
        let mut l = vec![
            app("win:{ABC}", "Some MSI"),
            app("win:7-Zip", "7-Zip 24.09 (x64)"),
            app("win:np", "Notepad++ (64-bit x64)"),
            app("win:git", "Git"),
            app("win:gitx", "Git Extensions"),
        ];
        let places: BTreeMap<String, Vec<String>> = l
            .iter()
            .enumerate()
            .map(|(i, a)| {
                (
                    a["app_key"].as_str().unwrap().into(),
                    vec![(16 + i).to_string()],
                )
            })
            .collect();
        mark(&mut l, &places, &dir, &|p| {
            Some(png(p.parse::<u32>().unwrap()))
        })
        .unwrap();
        let is = |key, names: &[&str], n: u32| installed(&dir, key, names) == Some(png(n));
        assert!(is(Some("{abc}"), &["other"], 16));
        assert!(is(None, &["7-Zip"], 17));
        assert!(is(Some("{gone}"), &["Notepad++"], 18));
        // The whole name goes before one that only starts with it.
        assert!(is(None, &["git"], 19));
        assert!(installed(&dir, None, &["Note"]).is_none());
        assert!(installed(&dir, None, &[""]).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_icon_is_worked_out_once_per_version() {
        let dir = temp();
        let places = BTreeMap::from([
            (
                "deb:vlc".to_string(),
                vec!["bad".to_string(), "good".into()],
            ),
            ("deb:none".to_string(), vec!["bad".to_string()]),
        ]);
        let looked = std::cell::RefCell::new(0);
        let load = |p: &str| {
            *looked.borrow_mut() += 1;
            Some(if p == "good" { png(48) } else { png(512) })
        };
        let list = |v: &str| {
            vec![
                json!({"app_key": "deb:vlc", "name": "vlc", "version": v}),
                json!({"app_key": "deb:none", "name": "none", "version": "1"}),
                json!({"app_key": "deb:libc6", "name": "libc6", "version": "2"}),
            ]
        };
        let mut a = list("1");
        mark(&mut a, &places, &dir, &load).unwrap();
        let sha = mdm_core::secrets::sha256_hex(&png(48));
        assert_eq!(a[0]["icon"], json!(sha));
        assert!(a[1].get("icon").is_none() && a[2].get("icon").is_none());
        assert!(picture(&dir, &sha).exists());
        assert_eq!(*looked.borrow(), 3);
        // Nothing changed: nothing is read, the hash is there again.
        let mut b = list("1");
        mark(&mut b, &places, &dir, &load).unwrap();
        assert_eq!((a, *looked.borrow()), (b, 3));
        // Another version is looked at again, and a picture nobody uses goes.
        let mut c = list("2");
        mark(&mut c, &places, &dir, &|_| Some(png(64))).unwrap();
        assert_ne!(c[0]["icon"], json!(sha));
        assert!(!picture(&dir, &sha).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn menu_entries_name_pngs_below_usr() {
        let of = |icon: &str| {
            menu_icon(
                &format!("[Desktop Entry]\nName=X\nIcon={icon}\n[Desktop Action a]\nIcon=other\n"),
                "/usr/share",
            )
        };
        assert_eq!(
            of("vlc")[0],
            "/usr/share/icons/hicolor/128x128/apps/vlc.png"
        );
        assert_eq!(of("vlc.png").last().unwrap(), "/usr/share/pixmaps/vlc.png");
        assert_eq!(of("/usr/lib/x/x.png"), ["/usr/lib/x/x.png"]);
        for no in [
            "/home/a/x.png",
            "/usr/../etc/x.png",
            "/usr/x.svg",
            "a/b",
            "",
        ] {
            assert!(of(no).is_empty(), "{no}");
        }
    }

    #[test]
    fn linux_packages_get_the_icon_of_their_menu_entry() {
        let sys = FakeSys::new(Platform::Linux);
        let apps = "/usr/share/applications";
        let entry = |i: &str| format!("[Desktop Entry]\nType=Application\nIcon={i}\n");
        sys.put(&format!("{apps}/aaa.desktop"), &entry("tool"));
        sys.put(&format!("{apps}/vlc.desktop"), &entry("vlc"));
        sys.put("/usr/share/icons/hicolor/48x48/apps/vlc.png", "x");
        sys.put("/usr/share/icons/hicolor/48x48/apps/tool.png", "x");
        sys.answer(
            "dpkg-query",
            0,
            "vlc: /usr/share/applications/aaa.desktop\nvlc:amd64: /usr/share/applications/vlc.desktop\n",
        );
        let p = menu_places(&sys, "/usr/share");
        assert_eq!(
            p,
            BTreeMap::from([(
                "deb:vlc".to_string(),
                vec!["/usr/share/icons/hicolor/48x48/apps/vlc.png".to_string()]
            )])
        );
    }

    #[test]
    fn windows_icons_only_from_folders_people_cannot_change() {
        let roots = vec![r"C:\Program Files".to_string(), String::new()];
        let of = |v: &str| display_icon(v, &roots);
        assert_eq!(
            of(r#""C:\Program Files\VLC\vlc.exe",0"#).as_deref(),
            Some(r"C:\Program Files\VLC\vlc.exe")
        );
        assert_eq!(
            of(r"c:\program files\a, b\x.ico,-3").as_deref(),
            Some(r"c:\program files\a, b\x.ico")
        );
        for no in [
            r"C:\Users\ann\AppData\Local\x.exe",
            r"C:\Program Files\..\Users\ann\x.exe",
            r"C:\Program Files (x86)\x.exe",
            r"%ProgramFiles%\x.exe",
            r"C:\Program Files\x.txt",
            r"\\server\share\x.exe",
            "",
        ] {
            assert_eq!(of(no), None, "{no}");
        }
    }
}
