// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Translations for the desktop user apps (PLAN.md, "Languages and translations").
//!
//! The same scheme as the web console: text is written in English in the source, the English text is
//! the key, and catalogs in `ui/mdm-ui-core/locales/<tag>.json` map it to the translation
//! (`{"English": "Deutsch"}`; plurals as an array of the language's forms, `["one", "other"]` for
//! German). Untranslated text shows in English. `{name}` placeholders are filled by [`trf`] and
//! [`trn`].
//!
//! Which language: the user's choice in the tray's Language menu (saved per user in
//! `%APPDATA%\MyDM\tray.json` or `$XDG_CONFIG_HOME/mydm/tray.json`), else `MDM_LANG` (tests, lab), else
//! the system language (Windows display language; `LC_ALL`, `LC_MESSAGES`, `LANG`, `LANGUAGE` on Linux),
//! else English.

use serde_json::{Map, Value};
use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};

/// Languages the apps ship, in menu order: tag and the language's own name.
pub const LANGUAGES: &[(&str, &str)] = &[
    ("en", "English (US)"),
    ("en-GB", "English (UK)"),
    ("en-SG", "English (Singapore)"),
    ("zh-CN", "简体中文"),
    ("zh-TW", "繁體中文"),
    ("ja", "日本語"),
    ("ko", "한국어"),
    ("ms", "Bahasa Melayu"),
    ("id", "Bahasa Indonesia"),
    ("de", "Deutsch"),
];

/// English variants hold only what differs from US English and fall back along this chain.
fn parents(tag: &str) -> &'static [&'static str] {
    match tag {
        "en-SG" => &["en-GB"],
        _ => &[],
    }
}

/// Whether a catalog is an overlay (only the strings that differ; the rest falls back).
pub fn is_overlay(tag: &str) -> bool {
    tag.starts_with("en-")
}

macro_rules! catalogs {
    ($($tag:literal => $file:literal),* $(,)?) => {
        fn catalog(tag: &str) -> Option<&'static Map<String, Value>> {
            $(
                if tag == $tag {
                    static C: OnceLock<Map<String, Value>> = OnceLock::new();
                    return Some(C.get_or_init(|| {
                        serde_json::from_str(include_str!(concat!("../locales/", $file)))
                            .expect(concat!("locales/", $file, " is valid JSON"))
                    }));
                }
            )*
            None
        }
        /// Every catalog file, for tests.
        #[cfg(test)]
        pub(crate) const CATALOG_TAGS: &[&str] = &[$($tag),*];
    };
}

catalogs! {
    "en-GB" => "en-GB.json",
    "en-SG" => "en-SG.json",
    "zh-CN" => "zh-CN.json",
    "zh-TW" => "zh-TW.json",
    "ja" => "ja.json",
    "ko" => "ko.json",
    "ms" => "ms.json",
    "id" => "id.json",
    "de" => "de.json",
}

/// The language the apps ship for one tag (`zh_HK.UTF-8`, `en-AU`, `zh-Hant-TW`), or `None`. Same rules
/// as the console's `matchLanguage` and Android's `Lang.matched`: Chinese by script (Hant) or region
/// (TW, HK, MO) to Traditional, else Simplified; English in the UK, Ireland, Australia and New Zealand
/// to en-GB, Singapore and Malaysia to en-SG, else US; `in` is the old code for Indonesian.
pub fn matched(raw: &str) -> Option<&'static str> {
    let norm = raw
        .split(['.', '@'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .replace('_', "-");
    let mut parts = norm.split('-').filter(|p| !p.is_empty());
    let lang = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    let has = |xs: &[&str]| rest.iter().any(|p| xs.contains(p));
    let tag = match lang {
        "zh" if has(&["hant", "tw", "hk", "mo"]) => "zh-TW",
        "zh" => "zh-CN",
        "en" if has(&["gb", "uk", "ie", "au", "nz"]) => "en-GB",
        "en" if has(&["sg", "my"]) => "en-SG",
        "in" => "id",
        other => other,
    };
    LANGUAGES.iter().map(|(t, _)| *t).find(|t| *t == tag)
}

static CURRENT: RwLock<Option<String>> = RwLock::new(None);

/// Best language the apps have for a list of tags (`de-AT`, `de_DE.UTF-8`), or `None`.
pub fn pick<'a>(wanted: impl IntoIterator<Item = &'a str>) -> Option<&'static str> {
    wanted.into_iter().find_map(matched)
}

/// The languages the person's Windows is shown in, most preferred first.
#[cfg(windows)]
fn display_languages() -> Vec<String> {
    use windows_sys::Win32::Globalization::{GetUserPreferredUILanguages, MUI_LANGUAGE_NAME};
    let (mut count, mut len) = (0u32, 0u32);
    let none = std::ptr::null_mut();
    // SAFETY: the first call only asks for the length; the second writes at most `len`
    // characters, names ended by a NUL each and one more at the end.
    unsafe {
        if GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, none, &mut len) == 0 {
            return vec![];
        }
        let mut buf = vec![0u16; len as usize];
        let to = buf.as_mut_ptr();
        if GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, to, &mut len) == 0 {
            return vec![];
        }
        String::from_utf16_lossy(&buf)
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    }
}

/// The person's regional format (dates and numbers), which can differ from the language shown.
#[cfg(windows)]
fn region_format() -> Option<String> {
    use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
    let mut buf = [0u16; 85];
    // SAFETY: buf is LOCALE_NAME_MAX_LENGTH wide; the call writes a NUL-terminated name.
    let n = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
    (n > 1).then(|| String::from_utf16_lossy(&buf[..(n - 1) as usize]))
}

/// The display language decides the language; the regional format only its English (Windows in
/// US English with Singapore's formats gets Singapore's spelling), or everything when Windows
/// names no display language.
#[cfg_attr(not(windows), allow(dead_code))]
fn prefer_region(mut shown: Vec<String>, region: Option<String>) -> Vec<String> {
    let english = |t: &str| t.to_ascii_lowercase().split('-').next() == Some("en");
    if let Some(r) = region {
        if shown.first().is_none_or(|f| english(f) && english(&r)) {
            shown.insert(0, r);
        }
    }
    shown
}

/// The system's languages, most preferred first.
pub fn system_languages() -> Vec<String> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        out.extend(prefer_region(display_languages(), region_format()));
    }
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() && v != "C" && v != "POSIX" {
                out.push(v);
                break;
            }
        }
    }
    if let Ok(v) = std::env::var("LANGUAGE") {
        out.extend(v.split(':').filter(|s| !s.is_empty()).map(String::from));
    }
    out
}

/// Where the user's choice is kept.
pub fn settings_file() -> Option<PathBuf> {
    #[cfg(windows)]
    let dir = std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("MyDM"));
    #[cfg(not(windows))]
    let dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map(|d| d.join("mydm"));
    dir.map(|d| d.join("tray.json"))
}

/// One of the person's own choices in [`settings_file`].
pub(crate) fn saved(key: &str) -> Option<Value> {
    let text = std::fs::read_to_string(settings_file()?).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    v.get(key).cloned()
}

/// Keep one of the person's own choices; the others in the file stay.
pub(crate) fn save(key: &str, value: Value) -> std::io::Result<()> {
    if let Some(path) = settings_file() {
        let mut v: Value = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .filter(Value::is_object)
            .unwrap_or_else(|| Value::Object(Map::new()));
        v[key] = value;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&path, serde_json::to_vec_pretty(&v).unwrap_or_default())?;
    }
    Ok(())
}

/// The user's saved choice: a tag, or `None` for "follow the system".
pub fn saved_choice() -> Option<String> {
    saved("language")?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// Save the user's choice (`None` = follow the system) and switch to it now.
pub fn choose(tag: Option<&str>) -> std::io::Result<()> {
    save(
        "language",
        tag.map(|t| Value::String(t.into())).unwrap_or(Value::Null),
    )?;
    set_language(&resolve());
    Ok(())
}

/// The language to show: the saved choice, `MDM_LANG`, the system language, English.
pub fn resolve() -> String {
    let mut wanted: Vec<String> = Vec::new();
    wanted.extend(saved_choice());
    wanted.extend(std::env::var("MDM_LANG").ok().filter(|s| !s.is_empty()));
    wanted.extend(system_languages());
    pick(wanted.iter().map(String::as_str))
        .unwrap_or("en")
        .to_string()
}

/// Switch the language (tests and [`choose`]).
pub fn set_language(tag: &str) {
    let t = pick([tag]).unwrap_or("en").to_string();
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Some(t);
}

/// The language shown now.
pub fn language() -> String {
    if let Some(t) = CURRENT.read().unwrap_or_else(|e| e.into_inner()).clone() {
        return t;
    }
    let t = resolve();
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Some(t.clone());
    t
}

fn lookup(english: &str) -> Option<&'static Value> {
    let lang = language();
    std::iter::once(lang.as_str())
        .chain(parents(&lang).iter().copied())
        .filter_map(catalog)
        .filter_map(|c| c.get(english))
        .find(|v| match v {
            Value::String(s) => !s.is_empty(),
            Value::Array(a) => {
                !a.is_empty() && a.iter().all(|x| x.as_str().is_some_and(|s| !s.is_empty()))
            }
            _ => false,
        })
}

/// Translate an English string.
pub fn tr(english: &str) -> String {
    match lookup(english) {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => english.to_string(),
    }
}

/// Translate and fill `{name}` placeholders.
pub fn trf(english: &str, vars: &[(&str, &dyn std::fmt::Display)]) -> String {
    fill(&tr(english), vars)
}

/// Translate a count: English one/other forms, the catalog holds the language's forms.
pub fn trn(n: i64, one: &str, other: &str, vars: &[(&str, &dyn std::fmt::Display)]) -> String {
    let lang = language();
    let s = match lookup(one) {
        Some(Value::Array(forms)) if !forms.is_empty() => {
            let i = plural_index(&lang, n).min(forms.len() - 1);
            forms[i].as_str().unwrap_or(other).to_string()
        }
        _ => (if n == 1 { one } else { other }).to_string(),
    };
    let mut all: Vec<(&str, &dyn std::fmt::Display)> = vec![("n", &n)];
    all.extend_from_slice(vars);
    fill(&s, &all)
}

/// How many plural forms a language's catalog holds (CLDR): Chinese, Japanese, Korean, Malay and
/// Indonesian have one ("other"); English and German two ("one", "other").
pub fn plural_forms(lang: &str) -> usize {
    match lang.split('-').next().unwrap_or("") {
        "zh" | "ja" | "ko" | "ms" | "id" => 1,
        _ => 2,
    }
}

/// Index into a catalog's plural forms (CLDR order). Add a rule here when a language with other
/// forms (French: 0 and 1 singular; Polish: few, many) ships.
fn plural_index(lang: &str, n: i64) -> usize {
    if plural_forms(lang) == 1 {
        0
    } else {
        usize::from(n != 1)
    }
}

fn fill(s: &str, vars: &[(&str, &dyn std::fmt::Display)]) -> String {
    let mut out = s.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{k}}}"), &v.to_string());
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Setting types (`<type>@<major>`) whose schema reaches Windows, Linux or FreeBSD.
    pub(crate) fn desktop_setting_types() -> Vec<String> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schema/settings");
        let mut out = vec![];
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            let Some(t) = name.strip_suffix(".schema.json") else {
                continue;
            };
            let v: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let reaches = match v["x-platforms"].as_array() {
                None => true,
                Some(p) => p
                    .iter()
                    .any(|x| matches!(x.as_str(), Some("windows" | "linux" | "freebsd"))),
            };
            if reaches {
                out.push(t.to_string());
            }
        }
        assert!(out.len() > 40, "{out:?}");
        out
    }

    #[test]
    fn every_desktop_setting_type_has_a_name() {
        let raw: Vec<String> = desktop_setting_types()
            .into_iter()
            .filter(|t| mdm_core::local::setting_title(t) == *t)
            .collect();
        assert!(
            raw.is_empty(),
            "add these to mdm_core::local::setting_title: {raw:?}"
        );
    }

    /// Every literal passed to tr/trf/trn in these sources (the user apps' text).
    pub(crate) fn keys_in(src: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for call in ["tr(", "trf(", "trn("] {
            let mut rest = src;
            while let Some(i) = rest.find(call) {
                let before = rest[..i].chars().last();
                rest = &rest[i + call.len()..];
                if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let r = rest.trim_start();
                let r = if call == "trn(" {
                    // skip the count argument up to the first string literal
                    let Some(q) = r.find('"') else { continue };
                    &r[q + 1..]
                } else if let Some(r) = r.strip_prefix('"') {
                    r
                } else {
                    continue; // tr(&dynamic): not a literal
                };
                if let Some(s) = literal(r) {
                    out.insert(s);
                }
            }
        }
        out
    }

    fn literal(r: &str) -> Option<String> {
        let mut s = String::new();
        let mut chars = r.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => return Some(s),
                '\\' => match chars.next()? {
                    'n' => s.push('\n'),
                    '\\' => s.push('\\'),
                    '"' => s.push('"'),
                    '\n' => {
                        // string continuation: skip leading whitespace on the next line
                        for c2 in chars.by_ref() {
                            if !c2.is_whitespace() {
                                s.push(c2);
                                break;
                            }
                        }
                    }
                    o => s.push(o),
                },
                _ => s.push(c),
            }
        }
        None
    }

    pub(crate) fn placeholders(s: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut rest = s;
        while let Some(i) = rest.find('{') {
            rest = &rest[i + 1..];
            if let Some(j) = rest.find('}') {
                out.insert(rest[..j].to_string());
                rest = &rest[j + 1..];
            }
        }
        out
    }

    #[test]
    fn the_display_language_wins_over_the_regional_format() {
        let p = |shown: &[&str], region: Option<&str>| {
            let l = prefer_region(
                shown.iter().map(|s| s.to_string()).collect(),
                region.map(String::from),
            );
            pick(l.iter().map(String::as_str)).unwrap_or("en")
        };
        assert_eq!(p(&["de-DE"], Some("en-SG")), "de");
        assert_eq!(
            p(&["en-US"], Some("de-DE")),
            pick(["en-US"]).unwrap_or("en")
        );
        assert_eq!(p(&["en-US"], Some("en-SG")), "en-SG");
        assert_eq!(
            p(&["fr-FR", "ja-JP"], None),
            "ja",
            "the next language they read"
        );
        assert_eq!(p(&["fr-FR"], None), "en");
        assert_eq!(p(&[], Some("ko-KR")), "ko");
    }

    /// Every string the desktop apps show has a German translation, and the catalog holds nothing
    /// the apps no longer use.
    #[test]
    fn catalog_covers_every_string() {
        let sources = [
            include_str!("text.rs"),
            include_str!("../../mdm-tray/src/win.rs"),
            include_str!("../../mdm-tray/src/linux.rs"),
            include_str!("../../mdm-tray/src/poll.rs"),
            include_str!("../../mdm-tray/src/toast.rs"),
            include_str!("../../mdm-tray/src/sso.rs"),
            include_str!("../../mdm-tray/src/main.rs"),
            include_str!("../../mdm-tray/src/screensaver.rs"),
            include_str!("menu.rs"),
            include_str!("prompt.rs"),
            include_str!("factors.rs"),
            include_str!("../../mdm-tray/src/factors.rs"),
            include_str!("about.rs"),
            include_str!("info.rs"),
            include_str!("store.rs"),
            include_str!("step.rs"),
            include_str!("refresh.rs"),
            include_str!("../../mdm-tray/src/store_native.rs"),
            include_str!("../../mdm-tray/src/info.rs"),
            include_str!("../../mdm-tray/src/info_win.rs"),
            include_str!("../../mdm-tray/src/check_win.rs"),
            include_str!("../../mdm-tray/src/store.rs"),
            include_str!("../../mdm-tray/src/startup_view.rs"),
            include_str!("../../mdm-credprov/src/text.rs"),
            include_str!("../../mdm-credprov/src/signin_text.rs"),
            include_str!("../../mdm-credprov/src/factor_text.rs"),
        ];
        let mut keys = BTreeSet::new();
        for s in sources {
            keys.extend(keys_in(s));
        }
        // Setting names come from mdm_core::local::setting_title, for every setting type that
        // reaches Windows, Linux or FreeBSD (its schema's x-platforms names one, or none).
        for t in desktop_setting_types() {
            keys.insert(mdm_core::local::setting_title(&t));
        }
        keys.extend(mdm_core::store_failure::SENTENCES.map(String::from));
        assert!(keys.len() > 60, "found {} strings", keys.len());
        for tag in CATALOG_TAGS {
            let cat = catalog(tag).unwrap();
            if !is_overlay(tag) {
                let missing: Vec<_> = keys
                    .iter()
                    .filter(|k| !cat.contains_key(k.as_str()))
                    .collect();
                assert!(
                    missing.is_empty(),
                    "missing in locales/{tag}.json: {missing:#?}"
                );
            }
            let unused: Vec<_> = cat.keys().filter(|k| !keys.contains(k.as_str())).collect();
            assert!(
                unused.is_empty(),
                "unused in locales/{tag}.json: {unused:#?}"
            );
        }
    }

    #[test]
    fn translates_with_plurals() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set_language("de");
        assert_eq!(tr("Sync now"), "Jetzt synchronisieren");
        assert_eq!(tr("A string no catalog has"), "A string no catalog has");
        assert_eq!(trn(1, "{n} minute", "{n} minutes", &[]), "1 Minute");
        assert_eq!(trn(5, "{n} minute", "{n} minutes", &[]), "5 Minuten");
        assert_eq!(
            trf("Last sync {when}", &[("when", &"gerade eben")]),
            "Letzte Synchronisierung gerade eben"
        );
        set_language("en");
        assert_eq!(trn(5, "{n} minute", "{n} minutes", &[]), "5 minutes");
    }

    #[test]
    fn picks_languages() {
        assert_eq!(pick(["zh_HK.UTF-8"]), Some("zh-TW"));
        assert_eq!(pick(["zh-Hant-SG"]), Some("zh-TW"));
        assert_eq!(pick(["zh-SG"]), Some("zh-CN"));
        assert_eq!(pick(["zh"]), Some("zh-CN"));
        assert_eq!(pick(["en_AU"]), Some("en-GB"));
        assert_eq!(pick(["en-SG"]), Some("en-SG"));
        assert_eq!(pick(["en-US"]), Some("en"));
        assert_eq!(pick(["in_ID"]), Some("id"));
        assert_eq!(pick(["ms-MY"]), Some("ms"));
        assert_eq!(pick(["ko-KR"]), Some("ko"));
        assert_eq!(pick(["de_DE.UTF-8"]), Some("de"));
        assert_eq!(pick(["de-AT"]), Some("de"));
        assert_eq!(pick(["fr-FR", "en-GB"]), Some("en-GB"));
        assert_eq!(pick(["fr"]), None);
    }

    #[test]
    fn catalog_keeps_placeholders() {
        for tag in CATALOG_TAGS {
            for (k, v) in catalog(tag).unwrap() {
                let want: BTreeSet<_> = placeholders(k).into_iter().filter(|p| p != "n").collect();
                let forms: Vec<&str> = match v {
                    Value::String(s) => vec![s.as_str()],
                    Value::Array(a) => {
                        assert_eq!(a.len(), plural_forms(tag), "{tag} {k}: plural forms");
                        a.iter().filter_map(Value::as_str).collect()
                    }
                    _ => panic!("{tag} {k}: not a string or list"),
                };
                for f in forms {
                    assert!(!f.is_empty(), "{tag} {k}: empty translation");
                    let got: BTreeSet<_> =
                        placeholders(f).into_iter().filter(|p| p != "n").collect();
                    if matches!(v, Value::String(_)) {
                        assert_eq!(got, want, "{tag}: {k} -> {f}");
                    } else {
                        assert!(got.is_subset(&want), "{tag}: {k} -> {f}");
                    }
                }
            }
        }
    }
}
