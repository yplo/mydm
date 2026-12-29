// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.web_app@1` (docs/contracts/v1.md §28.4; PLAN.md "Web apps as installable apps"): a
//! web site from the catalogue installed as an app. Windows: a per-machine Start menu shortcut
//! that runs the browser in app mode, with the server-made `.ico` and an AppUserModelID of its
//! own, plus an Installed apps entry. Linux: a `.desktop` file and hicolor icons. The icons come
//! from the content cache (the agent never fetches anything from the site); every admin text is
//! escaped for where it goes (Desktop Entry rules, Windows argument quoting).
//!
//! `available` web apps are offered in the App Store and installed only when someone asks
//! (store integration still to come: until then they are reported compliant, not installed).

use crate::plugins::{Applied, Plugin};
use crate::sys::{RegValue, Shortcut, Sys};
use mdm_core::policy::SettingState;
use mdm_core::web_apps::PNG_SIZES;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub struct WebApps;

const WIN_ICON_DIR: &str = r"C:\ProgramData\MyDM\WebApps";
const WIN_START_MENU: &str = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs";
const WIN_UNINSTALL: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const LINUX_APPS: &str = "/usr/share/applications";
const LINUX_ICONS: &str = "/usr/share/icons/hicolor";

/// Browsers by engine name, in the order `auto` tries them, with where each is installed.
fn engines(platform: Platform) -> &'static [(&'static str, &'static [&'static str])] {
    match platform {
        Platform::Windows => &[
            (
                "edge",
                &[
                    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                ],
            ),
            (
                "chrome",
                &[
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                ],
            ),
            (
                "chromium",
                &[r"C:\Program Files\Chromium\Application\chrome.exe"],
            ),
            (
                "firefox",
                &[
                    r"C:\Program Files\Mozilla Firefox\firefox.exe",
                    r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
                ],
            ),
        ],
        _ => &[
            (
                "chromium",
                &[
                    "/usr/bin/chromium",
                    "/usr/bin/chromium-browser",
                    "/snap/bin/chromium",
                ],
            ),
            (
                "chrome",
                &[
                    "/usr/bin/google-chrome-stable",
                    "/usr/bin/google-chrome",
                    "/opt/google/chrome/google-chrome",
                ],
            ),
            (
                "edge",
                &[
                    "/usr/bin/microsoft-edge-stable",
                    "/usr/bin/microsoft-edge",
                    "/opt/microsoft/msedge/msedge",
                ],
            ),
            (
                "firefox",
                &[
                    "/usr/bin/firefox",
                    "/snap/bin/firefox",
                    "/usr/lib/firefox/firefox",
                ],
            ),
        ],
    }
}

/// The engine to use and its executable: the named one, or the first installed for `auto`.
fn find_engine(sys: &dyn Sys, wanted: &str) -> Option<(&'static str, &'static str)> {
    engines(sys.platform())
        .iter()
        .filter(|(name, _)| wanted == "auto" || *name == wanted)
        .find_map(|(name, paths)| {
            paths
                .iter()
                .find(|p| sys.exists(Path::new(p)))
                .map(|p| (*name, *p))
        })
}

/// The app id: a UUID as the server writes it (letters, digits and dashes only, so it is safe in
/// file names, registry keys and window classes).
fn app_id(value: &Value) -> Result<String, String> {
    let id = value
        .pointer("/mdm/app_id")
        .and_then(Value::as_str)
        .ok_or("mdm.app_id is missing")?;
    if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err("mdm.app_id is not a web app id".into());
    }
    Ok(id.to_ascii_lowercase())
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value[key].as_str().map(str::trim).filter(|s| !s.is_empty())
}

/// Start URL: only `https://` or `http://` (the server already checked it; checked again here so
/// a value can never start something else).
fn start_url(value: &Value) -> Result<&str, String> {
    let u = text(value, "start_url").ok_or("start_url is missing")?;
    let lower = u.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://"))
        || u.chars().any(char::is_control)
    {
        return Err("start_url must be an http(s) address".into());
    }
    Ok(u)
}

fn label(value: &Value) -> Result<&str, String> {
    text(value, "short_name")
        .or_else(|| text(value, "name"))
        .ok_or_else(|| "name is missing".into())
}

/// A cached icon of the set: (px, format) → its file in the content cache.
fn icon_path(value: &Value, px: u32, format: &str, purpose: &str) -> Option<PathBuf> {
    value
        .pointer("/mdm/icons")?
        .as_array()?
        .iter()
        .find(|i| {
            i["px"].as_u64() == Some(px as u64) && i["format"] == format && i["purpose"] == purpose
        })
        .and_then(|i| i["local_path"].as_str())
        .map(PathBuf::from)
}

/// Windows argument quoting (the rules of `CommandLineToArgvW`).
pub fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

/// A Desktop Entry string value: backslash, newline, tab and carriage return escaped.
pub fn desktop_value(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// One `Exec` argument: quoted with `"`, `"` `` ` `` `$` `\` backslash-escaped, `%` doubled (no
/// field codes); [`desktop_value`] then escapes the backslashes again, as the spec requires.
pub fn exec_arg(a: &str) -> String {
    let mut out = String::from("\"");
    for c in a.chars() {
        match c {
            '"' | '`' | '$' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '%' => out.push_str("%%"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A file name from admin text: no path or reserved characters, no trailing dots or spaces.
pub fn file_name(s: &str) -> String {
    let n: String = s
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        .take(80)
        .collect();
    let n = n.trim().trim_end_matches(['.', ' ']).to_string();
    if n.is_empty() {
        "Web app".into()
    } else {
        n
    }
}

fn browser_args(engine: &str, url: &str, class: &str) -> Vec<String> {
    if engine == "firefox" {
        vec!["--new-window".into(), url.into()]
    } else {
        vec![format!("--app={url}"), format!("--class={class}")]
    }
}

/// Files the setting wants (path → bytes), written only where they differ.
struct Want {
    files: Vec<(PathBuf, Vec<u8>)>,
}

fn read_icon(sys: &dyn Sys, p: &Path) -> Result<Vec<u8>, String> {
    sys.read(p)
        .map_err(|e| format!("{}: {e}", p.display()))?
        .ok_or_else(|| format!("{} is missing from the content cache", p.display()))
}

fn desktop_entry(value: &Value, id: &str, exe: &str, engine: &str) -> Result<String, String> {
    let url = start_url(value)?;
    let class = format!("mydm-webapp-{id}");
    let mut exec = exec_arg(exe);
    for a in browser_args(engine, url, &class) {
        exec.push(' ');
        exec.push_str(&exec_arg(&a));
    }
    let mut s = String::from("[Desktop Entry]\nType=Application\nVersion=1.0\n");
    s.push_str(&format!("Name={}\n", desktop_value(label(value)?)));
    if let Some(n) = text(value, "name") {
        s.push_str(&format!("GenericName={}\n", desktop_value(n)));
    }
    if let Some(d) = text(value, "description") {
        s.push_str(&format!("Comment={}\n", desktop_value(d)));
    }
    s.push_str(&format!("Exec={}\n", desktop_value(&exec)));
    s.push_str(&format!("Icon={class}\n"));
    s.push_str(&format!("StartupWMClass={class}\n"));
    let cat: String = text(value, "category")
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    s.push_str(&format!(
        "Categories={}Network;\n",
        if cat.is_empty() {
            String::new()
        } else {
            format!("{cat};")
        }
    ));
    s.push_str("Terminal=false\nX-MyDM-WebApp=");
    s.push_str(id);
    s.push('\n');
    Ok(s)
}

fn apply_linux(
    sys: &dyn Sys,
    value: &Value,
    id: &str,
    exe: &str,
    engine: &str,
) -> Result<Want, String> {
    let mut files = Vec::new();
    for &px in PNG_SIZES {
        let p =
            icon_path(value, px, "png", "any").ok_or("icons are not in the content cache yet")?;
        files.push((
            PathBuf::from(format!("{LINUX_ICONS}/{px}x{px}/apps/mydm-webapp-{id}.png")),
            read_icon(sys, &p)?,
        ));
    }
    files.push((
        PathBuf::from(format!("{LINUX_APPS}/mydm-webapp-{id}.desktop")),
        desktop_entry(value, id, exe, engine)?.into_bytes(),
    ));
    Ok(Want { files })
}

/// Where the `.ico` goes on Windows. The name changes with the icon: Explorer keeps showing what it
/// cached for a path, so a new icon under the old name would not appear.
fn win_icon(value: &Value, id: &str) -> String {
    let tag: String = value
        .pointer("/mdm/icons")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|i| i["format"] == "ico")
        .and_then(|i| i["sha256"].as_str())
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(12)
        .collect();
    format!(r"{WIN_ICON_DIR}\{id}-{tag}.ico")
}

fn shortcut(value: &Value, id: &str, exe: &str, engine: &str) -> Result<Shortcut, String> {
    let url = start_url(value)?;
    Ok(Shortcut {
        path: PathBuf::from(format!(
            r"{WIN_START_MENU}\{}.lnk",
            file_name(label(value)?)
        )),
        target: exe.into(),
        arguments: browser_args(engine, url, &format!("mydm-webapp-{id}"))
            .iter()
            .map(|a| quote_arg(a))
            .collect::<Vec<_>>()
            .join(" "),
        icon: PathBuf::from(win_icon(value, id)),
        app_user_model_id: format!("MyDM.WebApp.{id}"),
        description: text(value, "description").unwrap_or_default().to_string(),
        ..Default::default()
    })
}

fn uninstall_values(
    value: &Value,
    id: &str,
    required: bool,
) -> Result<Vec<(&'static str, RegValue)>, String> {
    let version = value
        .pointer("/mdm/version")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let mut v = vec![
        (
            "DisplayName",
            RegValue::String(text(value, "name").unwrap_or(label(value)?).to_string()),
        ),
        ("DisplayIcon", RegValue::String(win_icon(value, id))),
        (
            "Publisher",
            RegValue::String(text(value, "publisher").unwrap_or("MyDM").to_string()),
        ),
        ("DisplayVersion", RegValue::String(version.to_string())),
        (
            "URLInfoAbout",
            RegValue::String(start_url(value)?.to_string()),
        ),
        ("NoModify", RegValue::Dword(1)),
        ("NoRepair", RegValue::Dword(1)),
    ];
    if required {
        v.push(("NoRemove", RegValue::Dword(1)));
    }
    Ok(v)
}

fn write_wanted(sys: &dyn Sys, want: &Want) -> Result<bool, String> {
    let mut changed = false;
    for (p, data) in &want.files {
        if sys.read(p).map_err(|e| e.to_string())?.as_deref() != Some(data.as_slice()) {
            sys.write(p, data, 0o644)
                .map_err(|e| format!("{}: {e}", p.display()))?;
            changed = true;
        }
    }
    Ok(changed)
}

fn refresh_linux_caches(sys: &dyn Sys) {
    for (prog, args) in [
        ("/usr/bin/update-desktop-database", vec![LINUX_APPS]),
        (
            "/usr/bin/gtk-update-icon-cache",
            vec!["-q", "-t", "-f", LINUX_ICONS],
        ),
    ] {
        if sys.exists(Path::new(prog)) {
            let _ = sys.run(prog, &args);
        }
    }
}

fn record_files(rec: &Value) -> Vec<String> {
    rec["files"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|f| f.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Remove what a record says the plugin made that `keep` doesn't list.
fn remove_stale(sys: &dyn Sys, rec: &Value, keep: &[String]) -> Result<(), String> {
    for f in record_files(rec) {
        if !keep.contains(&f) {
            sys.remove(Path::new(&f)).map_err(|e| format!("{f}: {e}"))?;
        }
    }
    if let Some(key) = rec["reg_key"].as_str() {
        if !keep.iter().any(|k| k == key) {
            sys.reg_delete_key(key).map_err(|e| format!("{key}: {e}"))?;
        }
    }
    Ok(())
}

impl Plugin for WebApps {
    fn name(&self) -> &'static str {
        "desktop.web_app"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }

    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let id = match app_id(value) {
            Ok(i) => i,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let required = value["install_type"].as_str().unwrap_or("required") != "available";
        if !required && prev.is_none() {
            return Applied {
                state: SettingState::Compliant,
                detail: Some("offered".into()),
                record: None,
            };
        }
        let wanted = value["engine"].as_str().unwrap_or("auto");
        let Some((engine, exe)) = find_engine(sys, wanted) else {
            return Applied::failed("engine_missing", prev.cloned());
        };
        let windows = sys.platform() == Platform::Windows;
        let result = (|| -> Result<(bool, Value), String> {
            let mut changed;
            let mut rec = json!({"app_id": id, "engine": engine});
            let mut keep: Vec<String>;
            if windows {
                let ico = icon_path(value, 256, "ico", "any")
                    .ok_or("icons are not in the content cache yet")?;
                let want = Want {
                    files: vec![(PathBuf::from(win_icon(value, &id)), read_icon(sys, &ico)?)],
                };
                changed = write_wanted(sys, &want)?;
                let sc = shortcut(value, &id, exe, engine)?;
                let sc_json = serde_json::to_value(&sc).map_err(|e| e.to_string())?;
                let same = prev.is_some_and(|p| p["shortcut"] == sc_json) && sys.exists(&sc.path);
                if !same {
                    sys.write_shortcut(&sc)
                        .map_err(|e| format!("{}: {e}", sc.path.display()))?;
                    changed = true;
                }
                let key = format!(r"{WIN_UNINSTALL}\MyDM.WebApp.{id}");
                let vals = uninstall_values(value, &id, required)?;
                for (name, v) in &vals {
                    if sys.reg_get(&key, name).map_err(|e| e.to_string())?.as_ref() != Some(v) {
                        sys.reg_set(&key, name, v)
                            .map_err(|e| format!("{key}\\{name}: {e}"))?;
                        changed = true;
                    }
                }
                if !required
                    && sys
                        .reg_get(&key, "NoRemove")
                        .map_err(|e| e.to_string())?
                        .is_some()
                {
                    sys.reg_delete(&key, "NoRemove")
                        .map_err(|e| e.to_string())?;
                    changed = true;
                }
                keep = want
                    .files
                    .iter()
                    .map(|(p, _)| p.display().to_string())
                    .collect();
                keep.push(sc.path.display().to_string());
                keep.push(key.clone());
                rec["shortcut"] = sc_json;
                rec["reg_key"] = json!(key);
            } else {
                let want = apply_linux(sys, value, &id, exe, engine)?;
                changed = write_wanted(sys, &want)?;
                keep = want
                    .files
                    .iter()
                    .map(|(p, _)| p.display().to_string())
                    .collect();
                if changed {
                    refresh_linux_caches(sys);
                }
            }
            rec["files"] = json!(keep
                .iter()
                .filter(|k| !k.starts_with("HKLM"))
                .collect::<Vec<_>>());
            if let Some(p) = prev {
                remove_stale(sys, p, &keep)?;
            }
            Ok((changed, rec))
        })();
        match result {
            Ok((changed, rec)) => {
                let mut a = Applied::ok(changed, Some(rec));
                if engine == "firefox" {
                    a.detail = Some("no_app_mode".into());
                }
                a
            }
            Err(e) if e.contains("content cache") => Applied {
                state: SettingState::Pending,
                detail: Some(e),
                record: prev.cloned(),
            },
            Err(e) => Applied::failed(e, prev.cloned()),
        }
    }

    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        remove_stale(sys, record, &[])?;
        if sys.platform() == Platform::Linux {
            refresh_linux_caches(sys);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const ID: &str = "0193a5b2-1c3d-7e4f-8a9b-0c1d2e3f4a5b";

    fn value(sys: &FakeSys, install: &str) -> Value {
        let mut icons = vec![];
        for &px in PNG_SIZES {
            let p = format!("/cache/{px}.png");
            sys.put(&p, &format!("png{px}"));
            icons.push(json!({"sha256": "a", "size": 1, "px": px, "format": "png", "purpose": "any", "local_path": p}));
        }
        let ico = r"C:\cache\icon.ico";
        sys.put(ico, "ico");
        icons.push(json!({"sha256": "b", "size": 1, "px": 256, "format": "ico", "purpose": "any", "local_path": ico}));
        json!({"install_type": install, "engine": "auto", "name": "Intranet \"Portal\"", "short_name": "Intra",
               "description": "Line one\nline $two", "publisher": "IT", "category": "Office",
               "start_url": "https://intra.example.com/a b?x=1&y=%20", "display": "standalone",
               "mdm": {"app_id": ID, "version": 3, "icons": icons}})
    }

    #[test]
    fn quoting_follows_each_platforms_rules() {
        assert_eq!(quote_arg("--app=https://x/"), "--app=https://x/");
        assert_eq!(quote_arg("a b"), "\"a b\"");
        assert_eq!(quote_arg(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote_arg(r"C:\dir\ x\"), r#""C:\dir\ x\\""#);
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(
            exec_arg("a $b `c` \"d\" 50% \\e"),
            r#""a \$b \`c\` \"d\" 50%% \\e""#
        );
        assert_eq!(desktop_value("x\\y\nz"), "x\\\\y\\nz");
        assert_eq!(file_name(r#"A/B:C*D?. "#), "ABCD");
        assert_eq!(file_name("..."), "Web app");
    }

    #[test]
    fn linux_writes_desktop_file_and_icons_then_removes_them() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/bin/chromium", "");
        sys.put("/usr/bin/update-desktop-database", "");
        let v = value(&sys, "required");
        let a = WebApps.apply(&sys, ID, &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let d = sys
            .file(&format!("{LINUX_APPS}/mydm-webapp-{ID}.desktop"))
            .unwrap();
        assert!(d.contains("Name=Intra\n"), "{d}");
        assert!(d.contains("Comment=Line one\\nline $two\n"), "{d}");
        // Exec: quoted, $ escaped, % doubled, then backslashes doubled by the string rule.
        assert!(
            d.contains(
                r#"Exec="/usr/bin/chromium" "--app=https://intra.example.com/a b?x=1&y=%%20" "#
            ),
            "{d}"
        );
        assert!(d.contains(&format!("StartupWMClass=mydm-webapp-{ID}\n")));
        assert!(d.contains("Categories=Office;Network;\n"));
        assert_eq!(
            sys.file(&format!("{LINUX_ICONS}/48x48/apps/mydm-webapp-{ID}.png"))
                .unwrap(),
            "png48"
        );
        assert!(sys
            .ran()
            .iter()
            .any(|c| c.contains("update-desktop-database")));
        // Again: nothing to do. Removed by hand: put back.
        let rec = a.record.unwrap();
        assert_eq!(
            WebApps.apply(&sys, ID, &v, Some(&rec)).state,
            SettingState::Compliant
        );
        sys.remove(Path::new(&format!("{LINUX_APPS}/mydm-webapp-{ID}.desktop")))
            .unwrap();
        assert_eq!(
            WebApps.apply(&sys, ID, &v, Some(&rec)).state,
            SettingState::Applied
        );
        WebApps.remove(&sys, &rec).unwrap();
        assert!(sys
            .file(&format!("{LINUX_APPS}/mydm-webapp-{ID}.desktop"))
            .is_none());
        assert!(sys
            .file(&format!("{LINUX_ICONS}/48x48/apps/mydm-webapp-{ID}.png"))
            .is_none());
    }

    #[test]
    fn firefox_has_no_app_mode_and_a_missing_engine_fails() {
        let sys = FakeSys::new(Platform::Linux);
        let v = value(&sys, "required");
        let a = WebApps.apply(&sys, ID, &v, None);
        assert_eq!(
            (a.state, a.detail.as_deref()),
            (SettingState::Failed, Some("engine_missing"))
        );
        sys.put("/usr/bin/firefox", "");
        let a = WebApps.apply(&sys, ID, &v, None);
        assert_eq!(a.detail.as_deref(), Some("no_app_mode"));
        let d = sys
            .file(&format!("{LINUX_APPS}/mydm-webapp-{ID}.desktop"))
            .unwrap();
        assert!(d.contains(r#""--new-window" "https://"#), "{d}");
        let mut chrome = v.clone();
        chrome["engine"] = json!("chrome");
        assert_eq!(
            WebApps.apply(&sys, ID, &chrome, None).detail.as_deref(),
            Some("engine_missing")
        );
    }

    #[test]
    fn icons_not_cached_yet_wait_and_available_apps_are_only_offered() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/bin/chromium", "");
        let mut v = value(&sys, "required");
        v["mdm"]["icons"] = json!([]);
        assert_eq!(
            WebApps.apply(&sys, ID, &v, None).state,
            SettingState::Pending
        );
        let v = value(&sys, "available");
        let a = WebApps.apply(&sys, ID, &v, None);
        assert_eq!(
            (a.state, a.detail.as_deref()),
            (SettingState::Compliant, Some("offered"))
        );
        assert!(sys
            .file(&format!("{LINUX_APPS}/mydm-webapp-{ID}.desktop"))
            .is_none());
        let mut bad = v.clone();
        bad["mdm"]["app_id"] = json!("../../etc/passwd-0000000000000000000000");
        assert_eq!(
            WebApps.apply(&sys, ID, &bad, None).state,
            SettingState::Failed
        );
    }

    #[test]
    fn windows_shortcut_icon_and_installed_apps_entry() {
        let sys = FakeSys::new(Platform::Windows);
        sys.put(
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            "",
        );
        let v = value(&sys, "required");
        let a = WebApps.apply(&sys, ID, &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let lnk = sys.file(&format!(r"{WIN_START_MENU}\Intra.lnk")).unwrap();
        let sc: Value = serde_json::from_str(&lnk).unwrap();
        assert_eq!(
            sc["target"],
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
        );
        assert_eq!(
            sc["arguments"],
            format!("\"--app=https://intra.example.com/a b?x=1&y=%20\" --class=mydm-webapp-{ID}")
        );
        assert_eq!(sc["app_user_model_id"], format!("MyDM.WebApp.{ID}"));
        assert_eq!(
            sys.file(&format!(r"{WIN_ICON_DIR}\{ID}-b.ico")).unwrap(),
            "ico"
        );
        // A new icon gets a new file name, the shortcut and the entry point at it, the old file goes.
        let mut newer = v.clone();
        let icons = newer["mdm"]["icons"].as_array_mut().unwrap();
        icons.last_mut().unwrap()["sha256"] = json!("c0ffee");
        let moved = WebApps.apply(&sys, ID, &newer, a.record.as_ref());
        assert_eq!(moved.state, SettingState::Applied, "{:?}", moved.detail);
        let path = format!(r"{WIN_ICON_DIR}\{ID}-c0ffee.ico");
        assert!(sys.file(&path).is_some());
        assert!(sys.file(&format!(r"{WIN_ICON_DIR}\{ID}-b.ico")).is_none());
        let lnk = sys.file(&format!(r"{WIN_START_MENU}\Intra.lnk")).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&lnk).unwrap()["icon"],
            json!(path)
        );
        assert_eq!(
            sys.reg_get(&format!(r"{WIN_UNINSTALL}\MyDM.WebApp.{ID}"), "DisplayIcon")
                .unwrap(),
            Some(RegValue::String(path))
        );
        let a = WebApps.apply(&sys, ID, &v, moved.record.as_ref());
        let key = format!(r"{WIN_UNINSTALL}\MyDM.WebApp.{ID}");
        assert_eq!(
            sys.reg_get(&key, "DisplayName").unwrap(),
            Some(RegValue::String("Intranet \"Portal\"".into()))
        );
        assert_eq!(
            sys.reg_get(&key, "NoRemove").unwrap(),
            Some(RegValue::Dword(1))
        );
        let rec = a.record.unwrap();
        assert_eq!(
            WebApps.apply(&sys, ID, &v, Some(&rec)).state,
            SettingState::Compliant
        );
        // A new short name moves the shortcut; the old one goes.
        let mut v2 = v.clone();
        v2["short_name"] = json!("Portal");
        let a2 = WebApps.apply(&sys, ID, &v2, Some(&rec));
        assert_eq!(a2.state, SettingState::Applied);
        assert!(sys.file(&format!(r"{WIN_START_MENU}\Intra.lnk")).is_none());
        assert!(sys.file(&format!(r"{WIN_START_MENU}\Portal.lnk")).is_some());
        WebApps.remove(&sys, &a2.record.unwrap()).unwrap();
        assert!(sys.file(&format!(r"{WIN_START_MENU}\Portal.lnk")).is_none());
        assert!(sys.file(&format!(r"{WIN_ICON_DIR}\{ID}.ico")).is_none());
        assert_eq!(sys.reg_get(&key, "DisplayName").unwrap(), None);
    }
}
