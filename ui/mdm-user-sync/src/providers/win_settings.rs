// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.settings@1`: the person's own Windows settings on an allow-list, one item per
//! registry value under `HKCU` (docs/design/user-settings-sync.md, "Windows settings"): light or
//! dark mode, transparency and accent colour, mouse, keyboard repeat, date, time and number
//! formats, File Explorer view options, taskbar options, text and cursor size and accessibility
//! options, plus the item `languages`: the person's display and input languages with their
//! keyboard layouts, as Settings > Time & language lists them.
//!
//! A value is written only when it is on the list and has the list's registry type, then Windows
//! is told about it the way Settings does (`SystemParametersInfoW` with `SPIF_SENDCHANGE` for the
//! mouse and keyboard, a `WM_SETTINGCHANGE` broadcast for the rest) so it takes effect at once
//! where Windows allows. Item key `<key under HKCU>|<value name>`, value the registry value as
//! `{"dword": n}` or `{"sz": "…"}`; items carry the platform `windows`. Nothing machine-wide,
//! nothing under `Software\Policies`, no default apps, display, power or sign-in settings.
//!
//! `languages` is read from `Control Panel\International\User Profile` (`Languages` and each
//! language's input methods) and written with `Set-WinUserLanguageList`, the way Settings does;
//! every language tag and input method is checked against a strict pattern first. Some
//! accessibility and mouse values take effect at the next sign-in.

use super::{Context, Entry, Provider};
use anyhow::{bail, Context as _, Result};
use mdm_core::user_sync::ItemPlain;
use serde_json::Value;

pub const NAME: &str = "windows.settings@1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    Dword,
    Sz,
    Binary,
}

/// How Windows is told about a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apply {
    /// A `WM_SETTINGCHANGE` broadcast naming this area (empty: none).
    Broadcast(&'static str),
    /// `SystemParametersInfoW` with this action and the value as a number in `uiParam`.
    SpiUi(u32),
    /// `SystemParametersInfoW` with this action and the value as a number in `pvParam`.
    SpiPv(u32),
}

pub struct Setting {
    pub key: &'static str,
    pub name: &'static str,
    pub ty: Ty,
    pub apply: Apply,
}

// SystemParametersInfo actions (winuser.h).
const SPI_SETKEYBOARDSPEED: u32 = 0x000B;
const SPI_SETKEYBOARDDELAY: u32 = 0x0017;
const SPI_SETDOUBLECLICKTIME: u32 = 0x0020;
const SPI_SETMOUSEBUTTONSWAP: u32 = 0x0021;
const SPI_SETWHEELSCROLLLINES: u32 = 0x0069;
const SPI_SETMOUSESPEED: u32 = 0x0071;

const PERSONALIZE: &str = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
const ADVANCED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
const INTL: &str = r"Control Panel\International";
const ACCESS: &str = r"Control Panel\Accessibility";
const EXPLORER: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer";

const fn s(key: &'static str, name: &'static str, ty: Ty, apply: Apply) -> Setting {
    Setting {
        key,
        name,
        ty,
        apply,
    }
}

use Apply::*;
use Ty::*;

pub const LIST: &[Setting] = &[
    // Theme and colours.
    s(
        PERSONALIZE,
        "AppsUseLightTheme",
        Dword,
        Broadcast("ImmersiveColorSet"),
    ),
    s(
        PERSONALIZE,
        "SystemUsesLightTheme",
        Dword,
        Broadcast("ImmersiveColorSet"),
    ),
    s(
        PERSONALIZE,
        "EnableTransparency",
        Dword,
        Broadcast("ImmersiveColorSet"),
    ),
    s(
        PERSONALIZE,
        "ColorPrevalence",
        Dword,
        Broadcast("ImmersiveColorSet"),
    ),
    s(
        r"Software\Microsoft\Windows\DWM",
        "AccentColor",
        Dword,
        Broadcast("ImmersiveColorSet"),
    ),
    s(
        r"Software\Microsoft\Windows\DWM",
        "ColorPrevalence",
        Dword,
        Broadcast("ImmersiveColorSet"),
    ),
    s(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent",
        "AccentColorMenu",
        Dword,
        Broadcast("ImmersiveColorSet"),
    ),
    s(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent",
        "AccentPalette",
        Binary,
        Broadcast("ImmersiveColorSet"),
    ),
    // Mouse.
    s(
        r"Control Panel\Mouse",
        "MouseSensitivity",
        Sz,
        SpiPv(SPI_SETMOUSESPEED),
    ),
    s(
        r"Control Panel\Mouse",
        "SwapMouseButtons",
        Sz,
        SpiUi(SPI_SETMOUSEBUTTONSWAP),
    ),
    s(
        r"Control Panel\Mouse",
        "DoubleClickSpeed",
        Sz,
        SpiUi(SPI_SETDOUBLECLICKTIME),
    ),
    s(
        r"Control Panel\Desktop",
        "WheelScrollLines",
        Sz,
        SpiUi(SPI_SETWHEELSCROLLLINES),
    ),
    // Keyboard.
    s(
        r"Control Panel\Keyboard",
        "KeyboardDelay",
        Sz,
        SpiUi(SPI_SETKEYBOARDDELAY),
    ),
    s(
        r"Control Panel\Keyboard",
        "KeyboardSpeed",
        Sz,
        SpiUi(SPI_SETKEYBOARDSPEED),
    ),
    // Region formats.
    s(INTL, "sShortDate", Sz, Broadcast("intl")),
    s(INTL, "sLongDate", Sz, Broadcast("intl")),
    s(INTL, "sShortTime", Sz, Broadcast("intl")),
    s(INTL, "sTimeFormat", Sz, Broadcast("intl")),
    s(INTL, "iFirstDayOfWeek", Sz, Broadcast("intl")),
    s(INTL, "sDecimal", Sz, Broadcast("intl")),
    s(INTL, "sThousand", Sz, Broadcast("intl")),
    s(INTL, "iMeasure", Sz, Broadcast("intl")),
    // File Explorer.
    s(ADVANCED, "HideFileExt", Dword, Broadcast("ShellState")),
    s(ADVANCED, "Hidden", Dword, Broadcast("ShellState")),
    s(ADVANCED, "LaunchTo", Dword, Broadcast("ShellState")),
    s(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\CabinetState",
        "FullPath",
        Dword,
        Broadcast("ShellState"),
    ),
    // Taskbar options.
    s(ADVANCED, "TaskbarAl", Dword, Broadcast("TraySettings")),
    s(
        ADVANCED,
        "ShowTaskViewButton",
        Dword,
        Broadcast("TraySettings"),
    ),
    s(
        ADVANCED,
        "TaskbarGlomLevel",
        Dword,
        Broadcast("TraySettings"),
    ),
    s(
        r"Software\Microsoft\Windows\CurrentVersion\Search",
        "SearchboxTaskbarMode",
        Dword,
        Broadcast("TraySettings"),
    ),
    // Accessibility.
    s(
        r"Software\Microsoft\Accessibility",
        "TextScaleFactor",
        Dword,
        Broadcast(""),
    ),
    s(
        r"Software\Microsoft\Accessibility",
        "CursorSize",
        Dword,
        Broadcast(""),
    ),
    s(ACCESS, "DynamicScrollbars", Dword, Broadcast("")),
    s(
        r"Control Panel\Accessibility\StickyKeys",
        "Flags",
        Sz,
        Broadcast(""),
    ),
    s(
        r"Control Panel\Accessibility\ToggleKeys",
        "Flags",
        Sz,
        Broadcast(""),
    ),
    s(
        r"Control Panel\Accessibility\Keyboard Response",
        "Flags",
        Sz,
        Broadcast(""),
    ),
    s(
        r"Control Panel\Accessibility\MouseKeys",
        "Flags",
        Sz,
        Broadcast(""),
    ),
    s(
        r"Control Panel\Desktop",
        "CursorBlinkRate",
        Sz,
        Broadcast(""),
    ),
    s(r"Control Panel\Desktop", "CaretWidth", Dword, Broadcast("")),
    s(
        r"Software\Microsoft\ColorFiltering",
        "Active",
        Dword,
        Broadcast(""),
    ),
    s(
        r"Software\Microsoft\ColorFiltering",
        "FilterType",
        Dword,
        Broadcast(""),
    ),
    // More mouse options (pointer precision: next sign-in).
    s(r"Control Panel\Mouse", "MouseSpeed", Sz, Broadcast("")),
    s(r"Control Panel\Mouse", "MouseThreshold1", Sz, Broadcast("")),
    s(r"Control Panel\Mouse", "MouseThreshold2", Sz, Broadcast("")),
    s(
        r"Control Panel\Mouse",
        "SnapToDefaultButton",
        Sz,
        Broadcast(""),
    ),
    s(r"Control Panel\Mouse", "MouseHoverTime", Sz, Broadcast("")),
    // More region formats.
    s(INTL, "sYearMonth", Sz, Broadcast("intl")),
    s(INTL, "sCurrency", Sz, Broadcast("intl")),
    s(INTL, "sList", Sz, Broadcast("intl")),
    s(INTL, "iPaperSize", Sz, Broadcast("intl")),
    // More File Explorer view options.
    s(
        ADVANCED,
        "NavPaneExpandToCurrentFolder",
        Dword,
        Broadcast("ShellState"),
    ),
    s(
        ADVANCED,
        "NavPaneShowAllFolders",
        Dword,
        Broadcast("ShellState"),
    ),
    s(ADVANCED, "ShowStatusBar", Dword, Broadcast("ShellState")),
    s(ADVANCED, "ShowInfoTip", Dword, Broadcast("ShellState")),
    s(ADVANCED, "AutoCheckSelect", Dword, Broadcast("ShellState")),
    s(ADVANCED, "ShowCompColor", Dword, Broadcast("ShellState")),
    s(ADVANCED, "SeparateProcess", Dword, Broadcast("ShellState")),
    s(
        ADVANCED,
        "HideDrivesWithNoMedia",
        Dword,
        Broadcast("ShellState"),
    ),
    s(
        ADVANCED,
        "ShowSyncProviderNotifications",
        Dword,
        Broadcast("ShellState"),
    ),
    s(EXPLORER, "ShowRecent", Dword, Broadcast("ShellState")),
    s(EXPLORER, "ShowFrequent", Dword, Broadcast("ShellState")),
];

/// The item key of the language list.
pub const LANGUAGES: &str = "languages";
const USER_PROFILE: &str = r"HKCU\Control Panel\International\User Profile";

/// A BCP 47 tag as Windows uses them (`en-US`, `zh-Hans-CN`, `sr-Latn-RS`).
pub fn valid_tag(t: &str) -> bool {
    let mut parts = t.split('-');
    let first = parts.next().unwrap_or("");
    (2..=3).contains(&first.len())
        && first.bytes().all(|b| b.is_ascii_alphabetic())
        && t.len() <= 35
        && parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// An input method: `0409:00000409` (a keyboard layout) or `0804:{GUID}{GUID}` (an IME).
pub fn valid_tip(t: &str) -> bool {
    let Some((lang, rest)) = t.split_once(':') else {
        return false;
    };
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    let guid = |g: &str| {
        g.len() == 36
            && g.bytes().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
    };
    lang.len() == 4
        && hex(lang)
        && ((rest.len() == 8 && hex(rest))
            || (rest.len() == 76
                && rest.starts_with('{')
                && rest.ends_with('}')
                && rest[1..37].len() == 36
                && guid(&rest[1..37])
                && &rest[37..39] == "}{"
                && guid(&rest[39..75])))
}

/// `{"languages": [{"tag": "en-US", "inputs": ["0409:00000409"]}, …]}`, checked.
pub fn valid_languages(v: &Value) -> bool {
    v["languages"].as_array().is_some_and(|a| {
        !a.is_empty()
            && a.len() <= 20
            && a.iter().all(|l| {
                l["tag"].as_str().is_some_and(valid_tag)
                    && l["inputs"].as_array().is_some_and(|i| {
                        i.len() <= 10 && i.iter().all(|x| x.as_str().is_some_and(valid_tip))
                    })
            })
    })
}

/// The PowerShell that sets the list (every value checked by [`valid_languages`] first, so
/// quoting them in single quotes is safe).
pub fn set_script(v: &Value) -> Option<String> {
    if !valid_languages(v) {
        return None;
    }
    let mut out = String::from("$ErrorActionPreference='Stop';$l=New-WinUserLanguageList '");
    let langs = v["languages"].as_array()?;
    for (i, l) in langs.iter().enumerate() {
        let tag = l["tag"].as_str()?;
        if i > 0 {
            out += &format!("$l.Add('{tag}');");
        } else {
            out += &format!("{tag}';");
        }
        out += &format!("$x=$l[{i}];$x.InputMethodTips.Clear();");
        for t in l["inputs"].as_array()? {
            out += &format!("$x.InputMethodTips.Add('{}');", t.as_str()?);
        }
    }
    out += "Set-WinUserLanguageList $l -Force";
    Some(out)
}

/// The list as the registry holds it.
fn read_languages() -> Result<Option<Value>> {
    let top = super::apps::registry::read(USER_PROFILE, &[])?;
    let Some(tags) = top
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("Languages"))
        .and_then(|(_, v)| v["multi_sz"].as_array().cloned())
    else {
        return Ok(None);
    };
    let tags: Vec<String> = tags
        .iter()
        .filter_map(|t| t.as_str().map(str::to_string))
        .collect();
    let all = super::apps::registry::read(USER_PROFILE, &tags)?;
    let langs: Vec<Value> = tags
        .iter()
        .map(|t| {
            let prefix = format!("{t}/");
            let mut inputs: Vec<(u32, String)> = all
                .iter()
                .filter_map(|(n, v)| {
                    let tip = n.strip_prefix(&prefix)?;
                    valid_tip(tip).then(|| (v["dword"].as_u64().unwrap_or(0) as u32, tip.to_string()))
                })
                .collect();
            // The value's number is the order Windows shows them in.
            inputs.sort();
            serde_json::json!({"tag": t, "inputs": inputs.into_iter().map(|(_, t)| t).collect::<Vec<_>>()})
        })
        .collect();
    let v = serde_json::json!({ "languages": langs });
    Ok(valid_languages(&v).then_some(v))
}

/// The listed setting an item key names.
pub fn find(item_key: &str) -> Option<&'static Setting> {
    let (k, n) = item_key.split_once('|')?;
    LIST.iter()
        .find(|s| s.key.eq_ignore_ascii_case(k) && s.name.eq_ignore_ascii_case(n))
}

/// Whether a value has the type and size the list expects.
pub fn valid(s: &Setting, v: &Value) -> bool {
    match s.ty {
        Dword => v["dword"].as_u64().is_some_and(|n| n <= u32::MAX as u64),
        Sz => v["sz"]
            .as_str()
            .is_some_and(|x| x.len() <= 80 && !x.contains('\0')),
        Binary => v["binary"].as_str().is_some_and(|x| {
            x.len() <= 256 && x.len() % 2 == 0 && x.bytes().all(|b| b.is_ascii_hexdigit())
        }),
    }
}

/// The value as the number `SystemParametersInfoW` takes.
fn number(v: &Value) -> Option<u32> {
    v["dword"]
        .as_u64()
        .map(|n| n as u32)
        .or_else(|| v["sz"].as_str().and_then(|s| s.trim().parse().ok()))
}

pub struct WinSettings;

impl Provider for WinSettings {
    fn name(&self) -> &'static str {
        NAME
    }

    fn read(&self, _cx: &mut Context) -> Result<Vec<Entry>> {
        let mut out = vec![];
        if !cfg!(windows) {
            return Ok(out);
        }
        let mut keys: Vec<&str> = LIST.iter().map(|s| s.key).collect();
        keys.sort();
        keys.dedup();
        for k in keys {
            let vals = super::apps::registry::read(&format!(r"HKCU\{k}"), &[])?;
            for s in LIST.iter().filter(|s| s.key == k) {
                if let Some((_, v)) = vals.iter().find(|(n, _)| n.eq_ignore_ascii_case(s.name)) {
                    if valid(s, v) {
                        let mut e = Entry::new(format!("{}|{}", s.key, s.name), v.clone());
                        e.platforms = vec!["windows".into()];
                        out.push(e);
                    }
                }
            }
        }
        if let Some(v) = read_languages()? {
            let mut e = Entry::new(LANGUAGES, v);
            e.platforms = vec!["windows".into()];
            out.push(e);
        }
        Ok(out)
    }

    fn write(&self, _cx: &mut Context, item: &ItemPlain) -> Result<()> {
        if item.key == LANGUAGES {
            let script = set_script(&item.value).context("not a language list")?;
            if !cfg!(windows) {
                return Ok(());
            }
            let ok = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .output()
                .is_ok_and(|o| o.status.success());
            if !ok {
                bail!("Windows didn't take the language list");
            }
            return Ok(());
        }
        let s = find(&item.key).context("not a Windows setting that syncs")?;
        if !valid(s, &item.value) {
            bail!("{} has the wrong type", s.name);
        }
        if !cfg!(windows) {
            return Ok(());
        }
        super::apps::registry::write(&format!(r"HKCU\{}", s.key), s.name, &item.value)?;
        os::tell(s.apply, number(&item.value));
        Ok(())
    }

    /// A value removed on another device stays as it is here (Windows has no "unset" for most).
    fn delete(&self, _cx: &mut Context, _key: &str) -> Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
mod os {
    use super::Apply;
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, SystemParametersInfoW, HWND_BROADCAST, SMTO_ABORTIFHUNG,
        SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, WM_SETTINGCHANGE,
    };

    pub fn tell(a: Apply, n: Option<u32>) {
        unsafe {
            match a {
                Apply::SpiUi(action) => {
                    if let Some(n) = n {
                        SystemParametersInfoW(
                            action,
                            n,
                            std::ptr::null_mut(),
                            SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
                        );
                    }
                }
                Apply::SpiPv(action) => {
                    if let Some(n) = n {
                        SystemParametersInfoW(
                            action,
                            0,
                            n as usize as *mut _,
                            SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
                        );
                    }
                }
                Apply::Broadcast(area) => {
                    let w: Vec<u16> = area.encode_utf16().chain(Some(0)).collect();
                    let lp: LPARAM = if area.is_empty() {
                        0
                    } else {
                        w.as_ptr() as LPARAM
                    };
                    let mut r = 0usize;
                    SendMessageTimeoutW(
                        HWND_BROADCAST as HWND,
                        WM_SETTINGCHANGE,
                        0,
                        lp,
                        SMTO_ABORTIFHUNG,
                        2000,
                        &mut r,
                    );
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod os {
    pub fn tell(_a: super::Apply, _n: Option<u32>) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_listed_values_of_the_right_type() {
        let s = find(r"Control Panel\Mouse|MouseSensitivity").unwrap();
        assert!(valid(s, &json!({"sz": "10"})));
        assert!(!valid(s, &json!({"dword": 10})));
        assert_eq!(number(&json!({"sz": " 12 "})), Some(12));
        assert!(find(r"Software\Policies\Microsoft\Windows|NoThing").is_none());
        assert!(find(r"Control Panel\Mouse|Beep").is_none());
        let d = find(&format!("{PERSONALIZE}|AppsUseLightTheme")).unwrap();
        assert!(valid(d, &json!({"dword": 0})));
        let a = find(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent|AccentPalette")
            .unwrap();
        assert!(valid(a, &json!({"binary": "a1b2"})));
        assert!(!valid(a, &json!({"binary": "zz"})));
        // Every listed key stays under the person's own settings.
        assert!(LIST
            .iter()
            .all(|s| !s.key.to_ascii_lowercase().contains("policies")));
    }

    /// This PC's values read back as items of the right type.
    #[test]
    #[cfg(windows)]
    fn reads_this_pcs_settings() {
        let mut local = Default::default();
        let mut cx = Context {
            platform: "windows",
            setting: &Value::Null,
            local: &mut local,
        };
        let items = WinSettings.read(&mut cx).unwrap();
        assert!(items
            .iter()
            .filter(|e| e.key != LANGUAGES)
            .all(|e| find(&e.key).is_some_and(|s| valid(s, &e.value))));
        assert!(items.iter().any(|e| e.key.ends_with("|MouseSensitivity")));
        // This PC has at least one language with a keyboard.
        let l = items
            .iter()
            .find(|e| e.key == LANGUAGES)
            .expect("languages");
        assert!(set_script(&l.value).is_some(), "{}", l.value);
    }

    #[test]
    fn language_lists_are_checked_before_powershell() {
        let ok = json!({"languages": [
            {"tag": "en-SG", "inputs": ["4809:00000409"]},
            {"tag": "zh-Hans-CN", "inputs": ["0804:{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}{FA550B04-5AD7-411F-A5AC-CA038EC515D7}"]}
        ]});
        let sc = set_script(&ok).unwrap();
        assert!(sc.starts_with("$ErrorActionPreference='Stop';$l=New-WinUserLanguageList 'en-SG';"));
        assert!(sc.contains("$l.Add('zh-Hans-CN');$x=$l[1]"));
        for bad in [
            json!({"languages": [{"tag": "en-US'; Remove-Item C:\\ -Recurse;'", "inputs": []}]}),
            json!({"languages": [{"tag": "en-US", "inputs": ["0409:0000040'"]}]}),
            json!({"languages": []}),
            json!({"languages": [{"tag": "e", "inputs": []}]}),
        ] {
            assert!(set_script(&bad).is_none(), "{bad}");
        }
    }
}
