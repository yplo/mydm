// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Inventory section `games` (docs/design/games-inventory.md): what Steam, Epic Games, GOG and the
//! Xbox app have installed. Read-only: launchers are never started, signed in to or asked.
//!
//! The launchers' files lie where people can write, and this service runs as SYSTEM or root. So
//! they are read through [`Sys::read_bounded`] (a regular file of limited size, below its folder),
//! folders on other machines are left alone, and every value is text to show; the only thing done
//! with a path from a file is a look whether that folder exists.

use crate::sys::{RegValue, Sys};
use mdm_core::games::{Game, Games, Launcher, READ, UNREADABLE};
use mdm_core::Platform;
use serde_json::Value;
use std::path::{Path, PathBuf};

const MAX_FILE: u64 = 1024 * 1024;
/// Most library folders and list files looked at per launcher.
const MAX_FOLDERS: usize = 50;
const MAX_FILES: usize = 5_000;

/// The games on this device, or `None` where no reader exists (FreeBSD).
pub fn collect(sys: &dyn Sys, apps: &[Value]) -> Option<Games> {
    let mut out = Games::default();
    match sys.platform() {
        Platform::Windows => {
            add(&mut out, "steam", steam_windows(sys), apps, "Steam");
            add(&mut out, "epic", epic(sys), apps, "Epic Games Launcher");
            add(&mut out, "gog", gog(sys), apps, "GOG GALAXY");
            add(&mut out, "xbox", xbox(sys), apps, "Xbox");
        }
        Platform::Linux => {
            add(&mut out, "steam", steam_linux(sys), apps, "steam");
        }
        _ => return None,
    }
    Some(out.fit())
}

/// What a launcher's reader found: `None` = not installed, `Err` = installed but not readable.
type Found = Option<Result<Vec<Game>, ()>>;

fn add(out: &mut Games, id: &str, found: Found, apps: &[Value], app_name: &str) {
    let Some(r) = found else { return };
    let app = |name: &str| {
        apps.iter()
            .find(|a| {
                a["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            })
            .and_then(|a| a["app_key"].as_str())
            .map(str::to_string)
    };
    out.launchers.push(Launcher {
        id: id.into(),
        state: if r.is_ok() { READ } else { UNREADABLE }.into(),
        app_key: app(app_name),
    });
    for mut g in r.unwrap_or_default() {
        g.app_key = app(&g.name);
        out.games.push(g);
    }
}

/// Joins with the separator of the system the paths are from, so tests read the same anywhere.
fn join(dir: &str, parts: &[&str]) -> PathBuf {
    let sep = if dir.starts_with('/') { '/' } else { '\\' };
    let mut s = dir.trim_end_matches(['/', '\\']).to_string();
    for p in parts {
        s.push(sep);
        s.push_str(p);
    }
    PathBuf::from(s)
}

/// An absolute folder on this machine: never a share, a device path or a way back up.
fn local_folder(p: &str) -> bool {
    let b = p.as_bytes();
    let drive = b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && matches!(b[2], b'\\' | b'/')
        && !p[2..].contains(':');
    let unix = p.starts_with('/') && !p.starts_with("//");
    (drive || unix) && !p.split(['/', '\\']).any(|c| c == "..") && !p.contains('\0')
}

/// One name in a folder, not a path.
fn one_name(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains(['/', '\\', ':', '\0'])
}

fn text(sys: &dyn Sys, root: &Path, file: &Path) -> Option<String> {
    let b = sys.read_bounded(root, file, MAX_FILE).ok().flatten()?;
    let b = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&b);
    Some(String::from_utf8_lossy(b).into_owned())
}

fn game(launcher: &str, id: &str, name: &str, path: Option<String>, size: Option<u64>) -> Game {
    Game {
        launcher: launcher.into(),
        id: id.chars().take(mdm_core::games::MAX_NAME).collect(),
        name: if name.trim().is_empty() { id } else { name }.into(),
        size_bytes: size.filter(|s| *s > 0),
        path,
        app_key: None,
    }
}

// ---- Steam ------------------------------------------------------------------------------------

fn steam_windows(sys: &dyn Sys) -> Found {
    let dir = [
        r"HKLM\SOFTWARE\WOW6432Node\Valve\Steam",
        r"HKLM\SOFTWARE\Valve\Steam",
    ]
    .iter()
    .find_map(|k| reg_text(sys, k, "InstallPath"))?;
    local_folder(&dir).then(|| steam(sys, &dir, &[]))
}

fn steam_linux(sys: &dyn Sys) -> Found {
    let homes: Vec<String> = crate::ransomware::decoy::homes(sys)
        .into_iter()
        .filter(|h| !h.shared)
        .map(|h| h.dir.to_string_lossy().into_owned())
        .collect();
    let mut found: Found = None;
    for h in &homes {
        for sub in [
            &[".local", "share", "Steam"][..],
            &[
                ".var",
                "app",
                "com.valvesoftware.Steam",
                ".local",
                "share",
                "Steam",
            ],
            &["snap", "steam", "common", ".local", "share", "Steam"],
        ] {
            let dir = join(h, sub);
            if !sys.path_exists(&dir) {
                continue;
            }
            let r = steam(sys, &dir.to_string_lossy(), &homes);
            // Several people: what one of them has readable counts.
            found = Some(match (found, r) {
                (Some(Ok(mut a)), Ok(b)) => {
                    a.extend(b);
                    Ok(a)
                }
                (Some(Ok(a)), Err(())) => Ok(a),
                (_, r) => r,
            });
        }
    }
    found
}

/// The games of one Steam installation. `homes` are shortened to `~` in the paths.
fn steam(sys: &dyn Sys, dir: &str, homes: &[String]) -> Result<Vec<Game>, ()> {
    let root = PathBuf::from(dir);
    let lists = [
        join(dir, &["steamapps", "libraryfolders.vdf"]),
        join(dir, &["config", "libraryfolders.vdf"]),
    ];
    let mut folders = lists
        .iter()
        .find_map(|f| text(sys, &root, f))
        .and_then(|t| vdf(&t))
        .map(|v| libraries(&v))
        .ok_or(())?;
    folders.insert(0, dir.to_string());
    folders.retain(|f| local_folder(f));
    folders.dedup();
    folders.truncate(MAX_FOLDERS);
    let mut out = vec![];
    for lib in folders {
        let apps = join(&lib, &["steamapps"]);
        for file in sys.list_dir(&apps).unwrap_or_default() {
            if out.len() >= MAX_FILES {
                break;
            }
            if !file.starts_with("appmanifest_") || !file.ends_with(".acf") {
                continue;
            }
            let path = join(&lib, &["steamapps", &file]);
            let Some(v) = text(sys, &apps, &path).and_then(|t| vdf(&t)) else {
                continue;
            };
            let Some(state) = v.get("appstate") else {
                continue;
            };
            let s = |k: &str| state.text(k).unwrap_or_default();
            let (id, name, installed) = (s("appid"), s("name"), s("installdir"));
            // Steam's own parts are listed like games.
            let part = id == "228980"
                || name.starts_with("Proton ")
                || name.starts_with("Steam Linux Runtime");
            if id.is_empty() || part || !one_name(installed) {
                continue;
            }
            // A manifest can outlive its game.
            let folder = join(&lib, &["steamapps", "common", installed]);
            if !sys.path_exists(&folder) {
                continue;
            }
            let shown = shorten(&folder.to_string_lossy(), homes);
            let size = s("sizeondisk").parse().ok();
            out.push(game("steam", id, name, Some(shown), size));
        }
    }
    Ok(out)
}

fn shorten(path: &str, homes: &[String]) -> String {
    homes
        .iter()
        .find_map(|h| {
            path.strip_prefix(h.trim_end_matches('/'))
                .filter(|r| r.starts_with('/'))
        })
        .map_or_else(|| path.to_string(), |rest| format!("~{rest}"))
}

/// The library folders: `"0" { "path" "D:\\Games" }` today, `"1" "D:\\Games"` in older Steams.
fn libraries(v: &Vdf) -> Vec<String> {
    let Some(Vdf::Map(m)) = v.get("libraryfolders") else {
        return vec![];
    };
    m.iter()
        .filter(|(k, _)| k.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|(_, v)| match v {
            Vdf::Text(t) => Some(t.clone()),
            Vdf::Map(_) => v.text("path").map(str::to_string),
        })
        .collect()
}

/// Valve's text format: quoted keys, each with a quoted value or a block in braces. Keys are
/// lower-cased.
#[derive(Debug, PartialEq)]
enum Vdf {
    Text(String),
    Map(Vec<(String, Vdf)>),
}

impl Vdf {
    fn get(&self, key: &str) -> Option<&Vdf> {
        match self {
            Vdf::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            Vdf::Text(_) => None,
        }
    }
    fn text(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(Vdf::Text(t)) => Some(t),
            _ => None,
        }
    }
}

/// `None` for anything that isn't complete: a file cut off while Steam writes it is not a list.
fn vdf(s: &str) -> Option<Vdf> {
    let mut open: Vec<(String, Vec<(String, Vdf)>)> = vec![(String::new(), vec![])];
    let mut key: Option<String> = None;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' => {
                let mut t = String::new();
                loop {
                    match it.next()? {
                        '"' => break,
                        '\\' => t.push(match it.next()? {
                            'n' => '\n',
                            't' => '\t',
                            other => other,
                        }),
                        other => t.push(other),
                    }
                }
                match key.take() {
                    None => key = Some(t.to_ascii_lowercase()),
                    Some(k) => open.last_mut()?.1.push((k, Vdf::Text(t))),
                }
            }
            '{' => {
                if open.len() > 10 {
                    return None;
                }
                open.push((key.take()?, vec![]));
            }
            '}' => {
                if key.is_some() || open.len() < 2 {
                    return None;
                }
                let (k, m) = open.pop()?;
                open.last_mut()?.1.push((k, Vdf::Map(m)));
            }
            '/' if it.peek() == Some(&'/') => while it.next_if(|c| *c != '\n').is_some() {},
            c if c.is_whitespace() => {}
            _ => return None,
        }
    }
    (open.len() == 1 && key.is_none()).then(|| Vdf::Map(open.remove(0).1))
}

// ---- Epic Games -------------------------------------------------------------------------------

fn program_data() -> String {
    std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())
}

fn epic(sys: &dyn Sys) -> Found {
    let base = join(&program_data(), &["Epic", "EpicGamesLauncher"]);
    if !sys.path_exists(&base) {
        return None;
    }
    let dir = join(&base.to_string_lossy(), &["Data", "Manifests"]);
    // Made with the first install, so without it there are no games.
    if !sys.path_exists(&dir) {
        return Some(Ok(vec![]));
    }
    let Ok(files) = sys.list_dir(&dir) else {
        return Some(Err(()));
    };
    let mut seen = 0;
    let mut out = vec![];
    for f in files
        .iter()
        .filter(|f| f.ends_with(".item"))
        .take(MAX_FILES)
    {
        seen += 1;
        let Some(v) = text(sys, &dir, &join(&dir.to_string_lossy(), &[f]))
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        else {
            continue;
        };
        if let Some(g) = epic_item(sys, &v) {
            out.push(g);
        } else if v["AppName"].is_string() {
            seen -= 1; // understood, and no game
        }
    }
    // Lists in a form this agent doesn't know are not "no games".
    Some(if seen > 0 && out.is_empty() {
        Err(())
    } else {
        Ok(out)
    })
}

fn epic_item(sys: &dyn Sys, v: &Value) -> Option<Game> {
    let id = v["AppName"].as_str()?;
    let main = v["MainGameAppName"].as_str().unwrap_or(id);
    let folder = v["InstallLocation"].as_str()?;
    // Engines, plugins and extra content are listed beside the games.
    let is_game = v["AppCategories"]
        .as_array()
        .is_none_or(|c| c.iter().any(|x| x == "games"));
    if !is_game
        || (!main.is_empty() && main != id)
        || v["bIsIncompleteInstall"] == true
        || !local_folder(folder)
        || !sys.path_exists(Path::new(folder))
    {
        return None;
    }
    let name = v["DisplayName"].as_str().unwrap_or_default();
    let size = v["InstallSize"].as_u64();
    Some(game("epic", id, name, Some(folder.into()), size))
}

// ---- GOG --------------------------------------------------------------------------------------

fn reg_text(sys: &dyn Sys, key: &str, name: &str) -> Option<String> {
    match sys.reg_get(key, name) {
        Ok(Some(RegValue::String(s) | RegValue::ExpandString(s))) if !s.trim().is_empty() => {
            Some(s.trim().to_string())
        }
        _ => None,
    }
}

fn gog(sys: &dyn Sys) -> Found {
    const GAMES: &str = r"HKLM\SOFTWARE\WOW6432Node\GOG.com\Games";
    const CLIENT: &str = r"HKLM\SOFTWARE\WOW6432Node\GOG.com\GalaxyClient";
    let games = sys.reg_key_exists(GAMES).unwrap_or(false);
    if !games && !sys.reg_key_exists(CLIENT).unwrap_or(false) {
        return None;
    }
    let ids = if games {
        match sys.reg_subkeys(GAMES) {
            Ok(k) => k,
            Err(_) => return Some(Err(())),
        }
    } else {
        vec![]
    };
    let out = ids
        .iter()
        .take(MAX_FILES)
        .filter_map(|id| {
            let key = format!(r"{GAMES}\{id}");
            // Extra content names the game it belongs to.
            if reg_text(sys, &key, "dependsOn").is_some() {
                return None;
            }
            let folder = reg_text(sys, &key, "path")?;
            (local_folder(&folder) && sys.path_exists(Path::new(&folder))).then(|| {
                let name = reg_text(sys, &key, "gameName").unwrap_or_default();
                game("gog", id, &name, Some(folder), None)
            })
        })
        .collect();
    Some(Ok(out))
}

// ---- Xbox and the Microsoft Store ---------------------------------------------------------------

/// Packages with a `MicrosoftGame.config`. A Store game can lack the file, so none found says
/// nothing about the Store; the launcher is named only when a game is there.
fn xbox(sys: &dyn Sys) -> Found {
    let mut out: Vec<Game> = vec![];
    for drive in 'C'..='Z' {
        let games = format!(r"{drive}:\XboxGames");
        for dir in sys.list_subdirs(Path::new(&games)).unwrap_or_default() {
            let folder = join(&games, &[&dir, "Content"]);
            out.extend(xbox_game(sys, &folder, &dir));
        }
    }
    let store = r"C:\Program Files\WindowsApps";
    for dir in sys
        .list_subdirs(Path::new(store))
        .unwrap_or_default()
        .iter()
        .take(MAX_FILES)
    {
        let folder = join(store, &[dir]);
        // The same game's package folder: the one in XboxGames is the one with its files.
        if let Some(g) = xbox_game(sys, &folder, dir) {
            if !out.iter().any(|x| x.id == g.id) {
                out.push(g);
            }
        }
    }
    (!out.is_empty()).then_some(Ok(out))
}

fn xbox_game(sys: &dyn Sys, folder: &Path, dir: &str) -> Option<Game> {
    let file = join(&folder.to_string_lossy(), &["MicrosoftGame.config"]);
    if !sys.path_exists(&file) {
        return None;
    }
    let t = text(sys, folder, &file)?;
    let id = attribute(&t, "Identity", "Name")?;
    let name = attribute(&t, "ShellVisuals", "DefaultDisplayName")
        .filter(|n| !n.starts_with("ms-resource:"))
        .unwrap_or_else(|| dir.to_string());
    let folder = folder.to_string_lossy().into_owned();
    Some(game("xbox", &id, &name, Some(folder), None))
}

/// An attribute of the first element with this name.
fn attribute(xml: &str, element: &str, name: &str) -> Option<String> {
    let mut rest = xml;
    let tag = loop {
        rest = &rest[rest.find('<')? + 1..];
        if let Some(t) = rest
            .strip_prefix(element)
            .filter(|t| t.starts_with(char::is_whitespace))
        {
            break &t[..t.find('>')?];
        }
    };
    let mut rest = tag;
    loop {
        let eq = rest.find('=')?;
        let key = rest[..eq].trim();
        let value = rest[eq + 1..].trim_start();
        let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let end = value[1..].find(quote)? + 1;
        if key == name {
            let v = value[1..end]
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'")
                .replace("&amp;", "&");
            return (!v.trim().is_empty()).then(|| v.trim().to_string());
        }
        rest = &value[end + 1..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use serde_json::json;

    fn acf(id: &str, name: &str, dir: &str) -> String {
        format!("\"AppState\"\n{{\n\t\"appid\"\t\t\"{id}\"\n\t\"name\"\t\t\"{name}\"\n\t\"installdir\"\t\t\"{dir}\"\n\t\"SizeOnDisk\"\t\t\"589449723\"\n\t\"UserConfig\" {{ \"language\" \"english\" }}\n}}\n")
    }

    fn names(g: &Games) -> Vec<&str> {
        g.games.iter().map(|g| g.name.as_str()).collect()
    }

    #[test]
    fn steam_libraries_on_windows() {
        let s = FakeSys::new(Platform::Windows);
        let steam = r"C:\Program Files (x86)\Steam";
        s.reg_set(
            r"HKLM\SOFTWARE\WOW6432Node\Valve\Steam",
            "InstallPath",
            &RegValue::String(steam.into()),
        )
        .unwrap();
        s.put(
            &format!(r"{steam}\steamapps\libraryfolders.vdf"),
            "// made by Steam\n\"libraryfolders\"\n{\n \"0\" { \"path\" \"C:\\\\Program Files (x86)\\\\Steam\" }\n \"1\" { \"path\" \"D:\\\\Games\" \"apps\" { \"220\" \"1\" } }\n \"2\" \"\\\\\\\\server\\\\share\"\n \"3\" { \"path\" \"D:\\\\Games\\\\..\\\\x\" } }\n",
        );
        for (lib, id, name, dir) in [
            (steam, "70", "Half-Life", "Half-Life"),
            (
                r"D:\Games",
                "220",
                "Half-Life 2 \\\"GOTY\\\"",
                "Half-Life 2",
            ),
            (
                steam,
                "228980",
                "Steamworks Common Redistributables",
                "Steamworks Shared",
            ),
            (r"\\server\share", "5", "Elsewhere", "Elsewhere"),
        ] {
            s.put(
                &format!(r"{lib}\steamapps\appmanifest_{id}.acf"),
                &acf(id, name, dir),
            );
            s.put(&format!(r"{lib}\steamapps\common\{dir}\game.exe"), "x");
        }
        // Uninstalled, cut off, and a folder that leads elsewhere.
        for (id, t) in [
            ("1", acf("1", "Gone", "Gone")),
            ("2", acf("2", "Cut", "Cut")[..40].to_string()),
            ("3", acf("3", "Up", "..")),
        ] {
            s.put(&format!(r"{steam}\steamapps\appmanifest_{id}.acf"), &t);
        }
        let apps = [
            json!({"app_key": "Steam", "name": "Steam"}),
            json!({"app_key": "Steam App 70", "name": "Half-Life"}),
        ];
        let g = collect(&s, &apps).unwrap();
        assert_eq!(names(&g), ["Half-Life 2 \"GOTY\"", "Half-Life"]);
        assert_eq!(
            g.games[0].path.as_deref(),
            Some(r"D:\Games\steamapps\common\Half-Life 2")
        );
        assert_eq!(g.games[1].app_key.as_deref(), Some("Steam App 70"));
        assert_eq!(g.games[1].size_bytes, Some(589_449_723));
        assert_eq!(g.launchers.len(), 1);
        assert_eq!(g.launchers[0].app_key.as_deref(), Some("Steam"));

        // A list Steam is just writing: unreadable, never "no games".
        s.put(
            &format!(r"{steam}\steamapps\libraryfolders.vdf"),
            "\"libraryfolders\" { \"0\"",
        );
        let g = collect(&s, &apps).unwrap();
        assert_eq!(g.launchers[0].state, UNREADABLE);
        assert!(g.games.is_empty());
    }

    #[test]
    fn steam_of_every_person_on_linux() {
        let s = FakeSys::new(Platform::Linux);
        s.put(
            "/etc/passwd",
            "root:x:0:0::/root:/bin/sh\nmei:x:1000:1000::/home/mei:/bin/bash\nraj:x:1001:1001::/home/raj:/bin/bash\n",
        );
        for (dir, id, name) in [
            ("/home/mei/.local/share/Steam", "70", "Half-Life"),
            (
                "/home/raj/.var/app/com.valvesoftware.Steam/.local/share/Steam",
                "620",
                "Portal 2",
            ),
        ] {
            s.put(
                &format!("{dir}/steamapps/libraryfolders.vdf"),
                &format!("\"LibraryFolders\" {{ \"0\" {{ \"path\" \"{dir}\" }} }}"),
            );
            s.put(
                &format!("{dir}/steamapps/appmanifest_{id}.acf"),
                &acf(id, name, name),
            );
            s.put(&format!("{dir}/steamapps/common/{name}/run.sh"), "x");
        }
        let g = collect(&s, &[]).unwrap();
        assert_eq!(names(&g), ["Portal 2", "Half-Life"]);
        // Whose it is isn't said.
        let sent = serde_json::to_string(&g).unwrap();
        assert!(!sent.contains("mei") && !sent.contains("raj"), "{sent}");
        assert_eq!(
            g.games[1].path.as_deref(),
            Some("~/.local/share/Steam/steamapps/common/Half-Life")
        );
        // Without Steam nothing is listed, and FreeBSD has no reader.
        assert_eq!(
            collect(&FakeSys::new(Platform::Linux), &[]),
            Some(Games::default())
        );
        assert_eq!(collect(&FakeSys::new(Platform::Freebsd), &[]), None);
    }

    #[test]
    fn epic_gog_and_xbox() {
        let s = FakeSys::new(Platform::Windows);
        let dir = format!(r"{}\Epic\EpicGamesLauncher\Data\Manifests", program_data());
        for (f, v) in [
            (
                "a",
                json!({"AppName": "Sugar", "DisplayName": "Rocket League", "InstallLocation": r"D:\Epic\rocketleague", "InstallSize": 5, "MainGameAppName": "Sugar", "AppCategories": ["public", "games"]}),
            ),
            (
                "b",
                json!({"AppName": "UE_5", "DisplayName": "Unreal Engine", "InstallLocation": r"D:\Epic\rocketleague", "AppCategories": ["engines"]}),
            ),
            (
                "c",
                json!({"AppName": "Dlc", "DisplayName": "Extra", "InstallLocation": r"D:\Epic\rocketleague", "MainGameAppName": "Sugar"}),
            ),
        ] {
            s.put(&format!(r"{dir}\{f}.item"), &v.to_string());
        }
        s.put(r"D:\Epic\rocketleague\game.exe", "x");
        for (id, name, value) in [
            ("1207658924", "gameName", "Unreal Tournament"),
            ("1207658924", "path", r"C:\GOG Games\UT"),
            ("2", "gameName", "Expansion"),
            ("2", "path", r"C:\GOG Games\UT"),
            ("2", "dependsOn", "1207658924"),
        ] {
            s.reg_set(
                &format!(r"HKLM\SOFTWARE\WOW6432Node\GOG.com\Games\{id}"),
                name,
                &RegValue::String(value.into()),
            )
            .unwrap();
        }
        s.put(r"C:\GOG Games\UT\ut.exe", "x");
        let config = "\u{feff}<?xml version=\"1.0\"?>\n<Game configVersion=\"1\">\n <Identity Name=\"Microsoft.Halo\" Publisher='CN=X' Version=\"1.0.0.0\"/>\n <ShellVisuals StoreLogo=\"a.png\" DefaultDisplayName=\"Halo &amp; Friends\"/>\n</Game>";
        s.put(r"D:\XboxGames\Halo\Content\MicrosoftGame.config", config);
        s.put(
            r"C:\Program Files\WindowsApps\Microsoft.Halo_1.0.0.0_x64__8wekyb3d8bbwe\MicrosoftGame.config",
            config,
        );
        let g = collect(&s, &[]).unwrap();
        assert_eq!(
            names(&g),
            ["Rocket League", "Unreal Tournament", "Halo & Friends"]
        );
        assert_eq!(
            g.games[2].path.as_deref(),
            Some(r"D:\XboxGames\Halo\Content")
        );
        assert!(g.launchers.iter().all(|l| l.state == READ));

        // Epic lists nobody can read any more.
        let s = FakeSys::new(Platform::Windows);
        s.put(&format!(r"{dir}\a.item"), "{\"NewFormat\": 2}");
        assert_eq!(collect(&s, &[]).unwrap().launchers[0].state, UNREADABLE);
    }

    #[test]
    fn valve_text_that_is_no_list() {
        let deep = "\"a\" { ".repeat(50);
        for bad in [
            "{",
            "}",
            "\"a\"",
            "\"a\" \"b",
            "\"a\" { \"b\" }",
            "a",
            deep.as_str(),
        ] {
            assert_eq!(vdf(bad), None, "{bad}");
        }
        assert!(!local_folder(r"\\?\C:\x") && !local_folder("//server/x"));
        assert!(!local_folder("C:x") && !local_folder(r"C:\x:stream"));
        assert!(local_folder(r"C:\x") && local_folder("/mnt/games"));
    }
}
