// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Templates of device naming rules (docs/design/device-naming-rules.md): parsing, filling in what
//! is known about a device, and fitting the result into a name for MyDM or a host name.

use crate::short_model;
use mdm_core::device_name::{check_host, MAX_NAME};
use mdm_core::platform::Platform;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};

pub const MAX_TEMPLATE: usize = 200;
/// Longest Windows computer name.
const WINDOWS_HOST: usize = 15;
/// Longest host name MyDM makes by itself outside Windows.
const MAX_HOST: usize = 63;

/// A ready-made template of the console and the command line.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Preset {
    pub id: &'static str,
    pub name: &'static str,
    pub template: &'static str,
}

const fn preset(id: &'static str, name: &'static str, template: &'static str) -> Preset {
    Preset { id, name, template }
}

/// The first is the default. Initials come before full names, which anybody who sees a device's name
/// or its network traffic could read (owner, 24 Dec 2026).
pub const PRESETS: &[Preset] = &[
    preset("initials-model", "Initials and model", "{initials}-{model}"),
    preset(
        "initials-serial",
        "Initials and serial number",
        "{initials}-{serial:6}",
    ),
    preset(
        "org-dept-serial",
        "Organization, department and serial number",
        "{org}-{dept}-{serial:6}",
    ),
    preset(
        "team-initials-model",
        "Team, initials and model",
        "{team}-{initials}-{model}",
    ),
    preset(
        "model-serial",
        "Model and serial number",
        "{model}-{serial:6}",
    ),
    preset(
        "platform-serial",
        "Platform and serial number",
        "{platform}-{serial:8}",
    ),
    preset(
        "department-number",
        "Department and number",
        "{department}-{n:3}",
    ),
    preset("group-number", "Group and number", "{group}-{n:3}"),
    preset("asset", "Asset tag", "{asset}"),
    preset(
        "initials-model-upper",
        "Initials and model, upper case",
        "{upper}{initials}-{model}",
    ),
    preset(
        "initials-model-lower",
        "Initials and model, lower case",
        "{lower}{initials}-{model}",
    ),
    preset(
        "initials-maker-model-lower",
        "Initials, maker and short model, lower case",
        "{lower}{initials}-{maker}-{shortmodel}",
    ),
    preset(
        "model-serial-upper",
        "Model and serial number, upper case",
        "{upper}{model}-{serial:6}",
    ),
    preset(
        "model-serial-lower",
        "Model and serial number, lower case",
        "{lower}{model}-{serial:6}",
    ),
    preset("user-model", "User and model", "{user}-{model}"),
    preset("username-model", "Username and model", "{username}-{model}"),
    preset("user-platform", "User and platform", "{user}-{platform}"),
];

/// What a template would call a made-up device.
#[derive(Debug, Clone, Serialize)]
pub struct Example {
    pub platform: &'static str,
    pub name: String,
    /// The host name it would make, where a device of this platform can take one.
    pub hostname: Option<String>,
    /// The host name was cut to fit.
    pub hostname_shortened: bool,
}

/// The names of a made-up laptop and phone, the same for everybody: no real person or device.
pub fn examples(t: &Template) -> Vec<Example> {
    [
        (
            Platform::Windows,
            "Latitude 7440",
            "Dell Inc.",
            "7F3K2A91",
            "DESKTOP-9QK2",
        ),
        (
            Platform::Android,
            "Pixel 9",
            "Google",
            "4B1XJEKB20",
            "Pixel 9",
        ),
    ]
    .into_iter()
    .filter_map(|(platform, model, maker, serial, hostname)| {
        let f = Facts {
            user: Some("Mei Lin".into()),
            username: Some("mei.lin".into()),
            department: Some("Finance".into()),
            model: Some(model.into()),
            manufacturer: Some(maker.into()),
            serial: Some(serial.into()),
            asset: Some("A-1042".into()),
            platform: platform.as_str().into(),
            group: Some("Sales".into()),
            hostname: Some(hostname.into()),
            organization: Some("Example Pte Ltd".into()),
            ..Facts::default()
        };
        let filled = t.fill(&f).ok()?;
        let filled = if t.numbered() {
            filled.with_number(7)
        } else {
            filled
        };
        let hostname = mdm_core::device_name::can_change_host(platform)
            .then(|| filled.host(platform, 1))
            .flatten();
        Some(Example {
            platform: platform.as_str(),
            name: filled.name(1)?,
            // Fifteen characters are Windows' limit; Linux takes the whole name.
            hostname_shortened: hostname.is_some() && hostname != filled.host(Platform::Linux, 1),
            hostname,
        })
    })
    .collect()
}

/// Placeholders, in the order the console offers them.
pub const FIELDS: &[&str] = &[
    "initials",
    "user",
    "username",
    "org",
    "organization",
    "dept",
    "department",
    "team",
    "group",
    "model",
    "manufacturer",
    "maker",
    "shortmodel",
    "serial",
    "asset",
    "platform",
    "hostname",
    "n",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Literal(String),
    Field(Field),
}

/// A placeholder: `{user:8:once:lower|text}`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Field {
    name: &'static str,
    len: Option<usize>,
    case: Case,
    /// Leave out what the name says already: `lyp-{hostname:once}` stays `lyp-pc1` for `LYP-pc1`.
    once: bool,
    /// Used when nothing is known for the placeholder.
    fallback: Option<String>,
}

/// Upper or lower case: `{upper}` and `{lower}` count for everything after them, `{model:upper}` for
/// one placeholder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    Keep,
    Upper,
    Lower,
}

impl Case {
    fn read(s: &str) -> Option<Case> {
        match s {
            "upper" => Some(Case::Upper),
            "lower" => Some(Case::Lower),
            _ => None,
        }
    }

    fn apply(self, s: &str) -> String {
        match self {
            Case::Keep => s.into(),
            Case::Upper => s.to_ascii_uppercase(),
            Case::Lower => s.to_ascii_lowercase(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template(Vec<Piece>);

/// What is known about a device; empty values count as unknown.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub user: Option<String>,
    pub username: Option<String>,
    pub department: Option<String>,
    pub model: Option<String>,
    pub manufacturer: Option<String>,
    pub serial: Option<String>,
    pub asset: Option<String>,
    pub platform: String,
    pub group: Option<String>,
    pub hostname: Option<String>,
    pub organization: Option<String>,
    /// Short forms an admin chose, by name in lower case ([`short_names`]).
    pub short: Arc<HashMap<String, String>>,
}

/// A filled-in part. Shortening takes from `Text` first and never from an `Id`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Literal(String),
    Text(String),
    Id(String),
}

/// A template filled in for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filled(Vec<Part>);

impl Template {
    pub fn parse(s: &str) -> Result<Template, String> {
        let s = s.trim();
        if s.is_empty() {
            return Err("a naming template can't be empty".into());
        }
        if s.chars().count() > MAX_TEMPLATE {
            return Err(format!(
                "a naming template has at most {MAX_TEMPLATE} characters"
            ));
        }
        let mut out = vec![];
        let mut all = Case::Keep;
        let mut rest = s;
        while let Some(open) = rest.find(['{', '}']) {
            if rest[open..].starts_with('}') {
                return Err("a `}` without its `{`".into());
            }
            if open > 0 {
                out.push(Piece::Literal(all.apply(&rest[..open])));
            }
            let end = rest[open..]
                .find('}')
                .ok_or("a `{` without its `}`".to_string())?;
            let inner = &rest[open + 1..open + end];
            if let Some(c) = Case::read(inner) {
                all = c;
                rest = &rest[open + end + 1..];
                continue;
            }
            let (mut spec, fallback) = match inner.split_once('|') {
                Some((spec, text)) => (spec, Some(text.trim())),
                None => (inner, None),
            };
            let mut case = None;
            let mut once = false;
            while let Some((before, last)) = spec.rsplit_once(':') {
                match Case::read(last) {
                    Some(c) if case.is_none() => case = Some(c),
                    None if last == "once" && !once => once = true,
                    _ => break,
                }
                spec = before;
            }
            let case = case.unwrap_or(all);
            let (name, len) = match spec.split_once(':') {
                Some((n, l)) => (n, Some(l)),
                None => (spec, None),
            };
            let name = *FIELDS
                .iter()
                .find(|f| **f == name)
                .ok_or_else(|| format!("`{{{inner}}}` is not a placeholder"))?;
            let max = if name == "n" { 6 } else { 32 };
            let len = len
                .map(|l| {
                    l.parse::<usize>()
                        .ok()
                        .filter(|n| (1..=max).contains(n))
                        .ok_or_else(|| format!("the length in `{{{inner}}}` must be 1 to {max}"))
                })
                .transpose()?;
            if name == "n" && (once || fallback.is_some()) {
                return Err("`{n}` takes only a length and a case".into());
            }
            if name == "n" && out.iter().any(is_number) {
                return Err("`{n}` can be used once".into());
            }
            if let Some(text) = fallback {
                plain(text)?;
                if text.contains('{') || !text.chars().any(|c| c.is_ascii_alphanumeric()) {
                    return Err(format!(
                        "the text after `|` in `{{{inner}}}` needs a letter or digit and can't have a placeholder"
                    ));
                }
            }
            out.push(Piece::Field(Field {
                name,
                len,
                case,
                once,
                fallback: fallback.map(|t| case.apply(t)),
            }));
            rest = &rest[open + end + 1..];
        }
        if !rest.is_empty() {
            out.push(Piece::Literal(all.apply(rest)));
        }
        if !out.iter().any(|p| matches!(p, Piece::Field(..))) {
            return Err(
                "a naming template needs a placeholder, or every device gets the same name".into(),
            );
        }
        // Literals become part of a name, so they follow the rules of one.
        for p in &out {
            if let Piece::Literal(l) = p {
                plain(l)?;
            }
        }
        Ok(Template(out))
    }

    pub fn numbered(&self) -> bool {
        self.0.iter().any(is_number)
    }

    /// Refuse a template that can't make a name that fits: its own text, serial numbers and counters
    /// are never cut, and every other placeholder needs a character. `windows_host`: the names are
    /// also Windows computer names.
    pub fn check_length(&self, windows_host: bool) -> Result<(), String> {
        let least: String = self
            .0
            .iter()
            .map(|p| match p {
                Piece::Literal(l) => l.clone(),
                Piece::Field(f) => match (f.name, f.len) {
                    ("serial" | "asset", Some(n)) => "9".repeat(n),
                    ("n", len) => "9".repeat(len.unwrap_or(1)),
                    _ => "x".into(),
                },
            })
            .collect();
        let n = dashed(&least).chars().count();
        if n > MAX_NAME {
            return Err(format!(
                "names from this template need at least {n} characters; a name has at most {MAX_NAME}"
            ));
        }
        let n = slug(&least).len();
        if windows_host && n > WINDOWS_HOST {
            return Err(format!(
                "host names from this template need at least {n} characters; a Windows computer name has at most {WINDOWS_HOST}"
            ));
        }
        Ok(())
    }

    /// Fill in the template; `Err` names the placeholders nothing is known for. `n` stays as
    /// `{n}` until [`Filled::with_number`].
    pub fn fill(&self, facts: &Facts) -> Result<Filled, Vec<&'static str>> {
        let mut parts: Vec<Part> = vec![];
        let mut missing = vec![];
        for p in &self.0 {
            let f = match p {
                Piece::Literal(l) => {
                    parts.push(Part::Literal(l.clone()));
                    continue;
                }
                Piece::Field(f) => f,
            };
            let (field, len) = (f.name, f.len);
            if field == "n" {
                parts.push(Part::Id(match len {
                    Some(l) => format!("{{n:{l}}}"),
                    None => "{n}".into(),
                }));
                continue;
            }
            let value = facts
                .get(field)
                .map(|v| tidy(&ascii(&v)))
                .filter(|v| !v.is_empty());
            let Some(mut value) = value else {
                if let Some(text) = &f.fallback {
                    parts.push(Part::Text(text.clone()));
                } else if !missing.contains(&field) {
                    missing.push(field);
                }
                continue;
            };
            if f.once {
                match unrepeated(&parts, &value) {
                    // The value is all the name said so far: it stands alone.
                    Some("") => parts.clear(),
                    Some(rest) => {
                        let word = rest.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
                        if word.len() < rest.len() {
                            parts.push(Part::Literal("-".into()));
                        }
                        value = word.to_string();
                    }
                    None => {}
                }
            }
            let chars: Vec<char> = f.case.apply(&value).chars().collect();
            let take = len.unwrap_or(chars.len()).min(chars.len());
            parts.push(if matches!(field, "serial" | "asset") {
                // The end of a serial number tells devices of one batch apart.
                Part::Id(chars[chars.len() - take..].iter().collect())
            } else {
                Part::Text(chars[..take].iter().collect())
            });
        }
        if missing.is_empty() {
            Ok(Filled(parts))
        } else {
            Err(missing)
        }
    }
}

fn is_number(p: &Piece) -> bool {
    matches!(p, Piece::Field(f) if f.name == "n")
}

/// Refuse template text that a name can't have.
fn plain(text: &str) -> Result<(), String> {
    if let Some(c) = text.chars().find(|c| !c.is_ascii() && !c.is_control()) {
        return Err(format!(
            "names have only plain letters and digits (ASCII), so the template can't contain `{}`",
            c.escape_debug()
        ));
    }
    if !text.trim().is_empty() {
        mdm_core::device_name::clean(text)?;
    } else if text.chars().any(char::is_control) {
        return Err("a naming template can't contain control characters".into());
    }
    Ok(())
}

/// What is left of `value` after the text it repeats from `parts`, whatever the letter case and the
/// signs between words; `None` when it doesn't begin with that text.
fn unrepeated<'a>(parts: &[Part], value: &'a str) -> Option<&'a str> {
    // A counter isn't chosen yet, so nothing can repeat it.
    if parts
        .iter()
        .any(|p| matches!(p, Part::Id(s) if s.starts_with("{n")))
    {
        return None;
    }
    let before = dashed_words(&Filled(parts.to_vec()).key());
    let before = before.trim_start_matches('-');
    if before.is_empty() {
        return None;
    }
    if dashed_words(value).trim_matches('-') == before.trim_end_matches('-') {
        return Some("");
    }
    let start = value.find(|c: char| c.is_ascii_alphanumeric())?;
    // The shortest beginning of the value that reads like the text before it, with every sign
    // after it when that text ends in one.
    let end = (start..=value.len())
        .filter(|i| value.is_char_boundary(*i))
        .find(|i| dashed_words(&value[start..*i]) == before)?;
    let rest = &value[end..];
    Some(if before.ends_with('-') {
        rest.trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
    } else {
        rest
    })
}

/// Lower case, with one hyphen for each run of other signs.
fn dashed_words(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out
}

impl Facts {
    /// The admin's short form of a maker or model. Entries of the setting end at a comma, so
    /// `VMware, Inc.` is listed there as `VMware Inc.`.
    fn chosen(&self, name: &str) -> Option<String> {
        let name = name.trim().to_lowercase();
        self.short
            .get(&name)
            .or_else(|| self.short.get(&name.replace(',', "")))
            .cloned()
    }

    /// The admin's short form of a name, or one made from it.
    fn short_form(&self, name: Option<&str>) -> Option<String> {
        let name = name?.trim();
        let chosen = self.short.get(&name.to_lowercase()).cloned();
        Some(chosen.unwrap_or_else(|| shorten(name)))
    }

    fn get(&self, field: &str) -> Option<String> {
        match field {
            // A name with no Latin letters gives way to the username.
            "user" => usable(self.user.clone()).or_else(|| self.get("username")),
            "initials" => usable(self.user.as_deref().map(initials))
                .or_else(|| self.username.as_deref().map(initials)),
            "organization" => self.organization.clone(),
            "org" => self.short_form(self.organization.as_deref()),
            "dept" => self.short_form(self.department.as_deref()),
            "team" => self.short_form(self.group.as_deref()),
            // `CORP\mei` and `mei@example.org` are both `mei`.
            "username" => self.username.as_deref().map(|u| {
                let u = u.rsplit('\\').next().unwrap_or(u);
                u.split('@').next().unwrap_or(u).to_string()
            }),
            "department" => self.department.clone(),
            "model" => self.model.clone(),
            "manufacturer" => self.manufacturer.clone(),
            "maker" => {
                let m = self.manufacturer.as_deref()?;
                self.chosen(m).or_else(|| short_model::maker(m))
            }
            "shortmodel" => {
                let m = self.model.as_deref()?;
                self.chosen(m)
                    .or_else(|| short_model::model(m, self.manufacturer.as_deref()))
            }
            "serial" => self.serial.clone(),
            "asset" => self.asset.clone(),
            "platform" => Some(
                match self.platform.as_str() {
                    "windows" => "Windows",
                    "linux" => "Linux",
                    "freebsd" => "FreeBSD",
                    "android" => "Android",
                    other => other,
                }
                .into(),
            ),
            "group" => self.group.clone(),
            "hostname" => self
                .hostname
                .as_deref()
                .map(|h| h.split('.').next().unwrap_or(h).to_string()),
            _ => None,
        }
    }
}

/// The first letter of each part of a person's name, in capitals: `Mei Lin Tan-Koh` is `MLTK`. An
/// address used as a name counts up to its `@`.
fn initials(name: &str) -> String {
    name.split('@')
        .next()
        .unwrap_or(name)
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .split(|c: char| c.is_whitespace() || matches!(c, '-' | '.' | '_' | ',' | '/'))
        .filter_map(|w| ascii(w).chars().find(char::is_ascii_alphanumeric))
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn usable(v: Option<String>) -> Option<String> {
    v.filter(|v| ascii(v).chars().any(|c| c.is_ascii_alphanumeric()))
}

/// Longest short form made from a name.
const MAX_SHORT: usize = 6;
/// Words that say nothing in a short form: small words, and what kind of company it is.
const SMALL: &[&str] = &[
    "and", "the", "of", "for", "und", "der", "die", "das", "de", "la", "pte", "ltd", "limited",
    "inc", "llc", "llp", "plc", "gmbh", "ag", "corp", "co", "company", "sdn", "bhd", "pt", "tbk",
    "sa", "bv", "kk",
];

/// A short form of an organization, department or group: `Human Resources` is `HR`, `Finance` is
/// `FIN`. Words that are abbreviations already stay whole (`SG Sales` is `SGS`).
fn shorten(name: &str) -> String {
    let name = ascii(name).replace('\'', "");
    let all: Vec<&str> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let mut words: Vec<&str> = all
        .iter()
        .copied()
        .filter(|w| !SMALL.contains(&w.to_ascii_lowercase().as_str()))
        .collect();
    if words.is_empty() {
        words = all;
    }
    let abbreviation = |w: &str| w.len() <= 4 && !w.chars().any(|c| c.is_ascii_lowercase());
    let mut out: String = match words.as_slice() {
        [w] if !abbreviation(w) => w.chars().take(3).collect(),
        // `HUMAN RESOURCES` is written in capitals, not made of abbreviations.
        w => {
            let capitals = w.iter().any(|w| w.len() > 4)
                && !w.iter().any(|w| w.chars().any(|c| c.is_ascii_lowercase()));
            w.iter()
                .map(|w| {
                    if abbreviation(w) && !capitals {
                        *w
                    } else {
                        &w[..1]
                    }
                })
                .collect()
        }
    };
    out.truncate(MAX_SHORT);
    out.to_ascii_uppercase()
}

/// The setting `branding.short_names`: `Human Resources = HR, Example Pte Ltd = EX`. Entries that
/// can't be read are left out.
pub fn short_names(setting: &str) -> HashMap<String, String> {
    setting
        .split([',', ';', '\n'])
        .filter_map(|e| e.split_once('='))
        .map(|(name, short)| (name.trim().to_lowercase(), tidy(&ascii(short))))
        .filter(|(name, short)| !name.is_empty() && !short.is_empty())
        .collect()
}

/// Plain ASCII (owner, 24 Dec 2026): accents go, a few letters are written out, and what has no
/// Latin spelling becomes a space.
fn ascii(s: &str) -> String {
    let mut out = String::new();
    for c in s.nfkd().filter(|c| !is_combining_mark(*c)) {
        match latin(c) {
            Some(l) => out.push_str(l),
            None if c.is_ascii() => out.push(c),
            // Invisible characters aren't a gap between words.
            None if mdm_core::device_name::clean(&format!("a{c}a")).is_err() && !c.is_control() => {
            }
            None => out.push(' '),
        }
    }
    out
}

/// Letters and signs that Unicode doesn't take apart into ASCII.
fn latin(c: char) -> Option<&'static str> {
    Some(match c {
        '\u{2018}' | '\u{2019}' => "'",
        '\u{2010}'..='\u{2015}' => "-",
        'ß' => "ss",
        'æ' | 'Æ' => "ae",
        'œ' | 'Œ' => "oe",
        'þ' | 'Þ' => "th",
        'ø' => "o",
        'Ø' => "O",
        'ł' => "l",
        'Ł' => "L",
        'đ' | 'ð' => "d",
        'Đ' | 'Ð' => "D",
        'ħ' => "h",
        'Ħ' => "H",
        'ı' => "i",
        _ => return None,
    })
}

/// One line without control or invisible characters, single spaces, none at the ends.
fn tidy(s: &str) -> String {
    let kept: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(|c| mdm_core::device_name::clean(&format!("a{c}a")).is_ok())
        .collect();
    kept.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Filled {
    /// The text before a number is chosen or a repeated name gets its suffix: the same key means
    /// the same name, and numbers count per key.
    pub fn key(&self) -> String {
        self.0
            .iter()
            .map(|p| match p {
                Part::Literal(s) | Part::Text(s) | Part::Id(s) => s.as_str(),
            })
            .collect()
    }

    pub fn with_number(&self, n: i32) -> Filled {
        Filled(
            self.0
                .iter()
                .map(|p| match p {
                    Part::Id(s) if s.starts_with("{n") => {
                        let pad = s
                            .trim_matches(['{', '}', 'n', ':'])
                            .parse::<usize>()
                            .unwrap_or(1);
                        Part::Id(format!("{n:0pad$}"))
                    }
                    p => p.clone(),
                })
                .collect(),
        )
    }

    /// The name shown in MyDM, without spaces; `nth` above 1 makes a repeated name different (`-2`).
    pub fn name(&self, nth: usize) -> Option<String> {
        let suffix = suffix(nth);
        let s = fit(&self.0, MAX_NAME - suffix.len(), dashed)?;
        Some(s + &suffix)
    }

    /// The host name for a computer of that platform; `None` when nothing usable is left.
    pub fn host(&self, platform: Platform, nth: usize) -> Option<String> {
        let max = if platform == Platform::Windows {
            WINDOWS_HOST
        } else {
            MAX_HOST
        };
        let suffix = suffix(nth);
        let s = fit(&self.0, max - suffix.len(), slug)? + &suffix;
        check_host(platform, &s).ok()?;
        Some(s)
    }
}

/// Only letters, digits, `-`, `.` and `_` (owner, 24 Dec 2026): apostrophes go, a run of spaces and
/// other signs becomes one hyphen, and none of the three stays at the ends. Hyphens of the text's own
/// stay as they are.
fn dashed(s: &str) -> String {
    let mut out = String::new();
    let mut run = String::new();
    for c in tidy(s).chars() {
        match c {
            '\'' => {}
            c if c.is_ascii_alphanumeric() || matches!(c, '.' | '_') => {
                if run.chars().all(|c| c == '-') {
                    out.push_str(&run);
                } else {
                    out.push('-');
                }
                run.clear();
                out.push(c);
            }
            c => run.push(c),
        }
    }
    out.trim_matches(['-', '.', '_']).to_string()
}

fn suffix(nth: usize) -> String {
    if nth > 1 {
        format!("-{nth}")
    } else {
        String::new()
    }
}

/// Letters, digits and single hyphens: accents go, everything else becomes a hyphen.
fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in ascii(s).chars() {
        match c {
            c if c.is_ascii_alphanumeric() => out.push(c),
            '\'' => {}
            _ if !out.ends_with('-') => out.push('-'),
            _ => {}
        }
    }
    out.trim_matches('-').to_string()
}

/// Join the parts so that `finish` of the result has at most `max` characters: letters go from
/// the longest text first, then from fixed text; what identifies a device stays whole.
fn fit(parts: &[Part], max: usize, finish: impl Fn(&str) -> String) -> Option<String> {
    let mut texts: Vec<(bool, u8, String)> = parts
        .iter()
        .map(|p| match p {
            // Separators (blank, hyphen) are kept until nothing else can go.
            Part::Literal(s) => (false, 1, s.clone()),
            Part::Text(s) => (true, 2, finish(s)),
            Part::Id(s) => (true, 0, finish(s)),
        })
        .collect();
    // A device named after a script the host name can't hold has nothing left of its own.
    if !texts.iter().any(|(own, _, s)| *own && !s.is_empty()) {
        return None;
    }
    loop {
        let joined = finish(&texts.iter().map(|t| t.2.as_str()).collect::<String>());
        if joined.is_empty() {
            return None;
        }
        if joined.chars().count() <= max {
            return Some(joined);
        }
        let longest = [2u8, 1].into_iter().find_map(|kind| {
            (0..texts.len())
                .filter(|i| texts[*i].1 == kind && !texts[*i].2.is_empty())
                .max_by_key(|i| (texts[*i].2.chars().count(), usize::MAX - *i))
        })?;
        texts[longest].2.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts {
            user: Some("Mei Lin".into()),
            username: Some("mei.lin@example.org".into()),
            department: Some("Finance".into()),
            model: Some("Pixel 9".into()),
            manufacturer: Some("Google".into()),
            serial: Some("ABC7F3K2A91".into()),
            asset: Some("A-1042".into()),
            platform: "android".into(),
            group: Some("Sales".into()),
            hostname: Some("pc-1.example.org".into()),
            organization: Some("Example Pte Ltd".into()),
            short: Default::default(),
        }
    }

    fn name(t: &str, f: &Facts) -> String {
        Template::parse(t)
            .unwrap()
            .fill(f)
            .unwrap()
            .name(1)
            .unwrap()
    }

    fn host(t: &str, f: &Facts, p: Platform, nth: usize) -> Option<String> {
        Template::parse(t).unwrap().fill(f).unwrap().host(p, nth)
    }

    #[test]
    fn every_preset_has_examples() {
        for p in PRESETS {
            let e = examples(&Template::parse(p.template).unwrap());
            assert_eq!(e.len(), 2, "{}", p.id);
            assert!(
                e[0].hostname.as_ref().is_some_and(|h| h.len() <= 15),
                "{e:?}"
            );
            assert!(e[1].hostname.is_none(), "{e:?}");
        }
        let e = examples(&Template::parse("{user}-{model}").unwrap());
        assert_eq!(e[1].name, "Mei-Lin-Pixel-9");
    }

    #[test]
    fn templates_fill_in() {
        let f = facts();
        assert_eq!(name("{user}-{model}", &f), "Mei-Lin-Pixel-9");
        assert_eq!(name("{username}-{model}", &f), "mei.lin-Pixel-9");
        assert_eq!(name("SG-{platform}-{serial:6}", &f), "SG-Android-3K2A91");
        assert_eq!(name("{user:3}/{hostname}", &f), "Mei-pc-1");
        for p in PRESETS {
            let t = Template::parse(p.template).unwrap();
            assert!(t.fill(&f).unwrap().with_number(7).name(1).is_some());
        }
    }

    #[test]
    fn numbers_are_padded_and_counted_per_text() {
        let t = Template::parse("{department}-{n:3}").unwrap();
        assert!(t.numbered());
        let filled = t.fill(&facts()).unwrap();
        assert_eq!(filled.key(), "Finance-{n:3}");
        assert_eq!(filled.with_number(7).name(1).unwrap(), "Finance-007");
        assert_eq!(filled.with_number(1234).name(1).unwrap(), "Finance-1234");
        let t = Template::parse("PC{n}").unwrap().fill(&facts()).unwrap();
        assert_eq!(t.with_number(42).name(1).unwrap(), "PC42");
    }

    #[test]
    fn missing_values_are_named() {
        let f = Facts {
            platform: "linux".into(),
            user: Some("  ".into()),
            ..Default::default()
        };
        let t = Template::parse("{user} {model} {user} {platform}").unwrap();
        assert_eq!(t.fill(&f), Err(vec!["user", "model"]));
    }

    #[test]
    fn bad_templates_are_refused() {
        for bad in [
            "",
            "  ",
            "PC",
            "{user",
            "user}",
            "{nope}",
            "{serial:0}",
            "{serial:x}",
            "{n:7}",
            "{n}-{n}",
            "{{user}}",
            "a\u{202e}{user}",
            "\n{user}\n{model}",
            "é-{user}",
            "東京-{serial}",
        ] {
            assert!(Template::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Template::parse(&format!("{{user}}{}", "x".repeat(200))).is_err());
    }

    #[test]
    fn host_names_fit_and_keep_what_identifies() {
        let f = facts();
        let w = Platform::Windows;
        assert_eq!(
            host("{user}-{model}", &f, w, 1).as_deref(),
            Some("Mei-Lin-Pixel-9")
        );
        let h = host("{user}-{model}-{serial:6}", &f, w, 1).unwrap();
        assert!(h.len() <= 15 && h.ends_with("-3K2A91"), "{h}");
        let h = host("{user}-{model}", &f, w, 12).unwrap();
        assert!(h.len() <= 15 && h.ends_with("-12"), "{h}");
        assert_eq!(
            host("{user}-{model}", &f, Platform::Linux, 2).as_deref(),
            Some("Mei-Lin-Pixel-9-2")
        );
        // An identifier that doesn't fit is never cut in half.
        assert_eq!(
            host(
                "{serial}",
                &Facts {
                    serial: Some("X".repeat(16)),
                    ..facts()
                },
                w,
                1
            ),
            None
        );
        assert_eq!(host("{user}", &f, Platform::Android, 1), None);
    }

    #[test]
    fn other_scripts() {
        let f = Facts {
            user: Some("Jürgen Weiß-Łukasz O’Hara".into()),
            ..facts()
        };
        assert_eq!(
            host("{user}", &f, Platform::Linux, 1).as_deref(),
            Some("Jurgen-Weiss-Lukasz-OHara")
        );
        let f = Facts {
            user: Some("美玲".into()),
            ..facts()
        };
        assert_eq!(
            name("{user}-{model}", &f),
            "mei.lin-Pixel-9",
            "the username instead"
        );
        assert_eq!(name("{initials}-{model}", &f), "ML-Pixel-9");
        let f = Facts {
            username: None,
            ..f
        };
        let t = Template::parse("PC-{user}{initials}").unwrap();
        assert_eq!(t.fill(&f), Err(vec!["user", "initials"]));
        let f = Facts {
            user: Some("a\u{202e}b\nc".into()),
            ..facts()
        };
        assert_eq!(name("{user}", &f), "ab-c");
    }

    #[test]
    fn initials_of_a_name() {
        for (name, want) in [
            ("Mei Lin", "ML"),
            ("Mei Lin Tan-Koh", "MLTK"),
            ("élodie o'hara", "EO"),
            ("Øyvind Łukasz", "OL"),
            ("美玲", ""),
            ("mei.lin@example.org", "ML"),
            ("(Omar)", "O"),
            ("  ", ""),
        ] {
            assert_eq!(initials(name), want, "{name}");
        }
        assert_eq!(name("{initials}-{model}", &facts()), "ML-Pixel-9");
        let e = |t: &str| examples(&Template::parse(t).unwrap());
        assert_eq!(
            e("{initials}-{serial:6}")[0].hostname.as_deref(),
            Some("ML-3K2A91")
        );
        assert!(!e("{initials}-{serial:6}")[0].hostname_shortened);
        assert!(e("{user}-{model}")[0].hostname_shortened);
    }

    #[test]
    fn templates_that_cannot_fit_are_refused() {
        let check = |t: &str, host| Template::parse(t).unwrap().check_length(host);
        for p in PRESETS {
            assert!(check(p.template, true).is_ok(), "{}", p.id);
        }
        assert!(check("SINGAPORE-{serial:5}", true).is_ok(), "15 fit");
        let e = check("SINGAPORE-{serial:6}", true).unwrap_err();
        assert!(e.contains("16") && e.contains("15"), "{e}");
        assert!(check("SINGAPORE-{serial:6}", false).is_ok());
        assert!(check(&format!("{}{{user}}", "x".repeat(63)), false).is_ok());
        assert!(check(&format!("{}{{user}}", "x".repeat(64)), false).is_err());
    }

    #[test]
    fn short_forms() {
        for (name, want) in [
            ("Example Pte Ltd", "EXA"),
            ("Human Resources", "HR"),
            ("HUMAN RESOURCES", "HR"),
            ("Research and Development", "RD"),
            ("Finance", "FIN"),
            ("IT", "IT"),
            ("SG Sales", "SGS"),
            ("SG HR", "SGHR"),
            ("3M Company", "3M"),
            ("Ärzte ohne Grenzen", "AOG"),
            ("The Company", "TC"),
            ("a b c d e f g h", "ABCDEF"),
            ("東京", ""),
        ] {
            assert_eq!(shorten(name), want, "{name}");
        }
        let f = Facts {
            organization: Some("Example Pte Ltd".into()),
            short: Arc::new(short_names(
                "example pte ltd = EX, Sales=Süd Vertrieb; broken, = X, Y =",
            )),
            ..facts()
        };
        assert_eq!(name("{org}-{dept}-{team}", &f), "EX-FIN-Sud-Vertrieb");
        assert_eq!(f.short.len(), 2);
        let none = Facts::default();
        let t = Template::parse("{org}{dept}{team}").unwrap();
        assert_eq!(t.fill(&none), Err(vec!["org", "dept", "team"]));
    }

    #[test]
    fn upper_and_lower_case() {
        let f = facts();
        assert_eq!(name("{upper}sg-{user}-{model}", &f), "SG-MEI-LIN-PIXEL-9");
        assert_eq!(name("{lower}SG-{initials}-{serial:6}", &f), "sg-ml-3k2a91");
        assert_eq!(name("{user:3:upper}-{model:lower}", &f), "MEI-pixel-9");
        assert_eq!(name("{lower}{model}-{serial:4:upper}", &f), "pixel-9-2A91");
        assert_eq!(
            host("{lower}{user}-{model}", &f, Platform::Windows, 1).as_deref(),
            Some("mei-lin-pixel-9")
        );
        let t = Template::parse("{upper}pc-{n:3}")
            .unwrap()
            .fill(&f)
            .unwrap();
        assert_eq!(t.with_number(7).name(1).unwrap(), "PC-007");
        for bad in [
            "{upper}",
            "{upper}PC",
            "{user:upper:3}",
            "{user:title}",
            "{upper:3}{user}",
        ] {
            assert!(Template::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_repeated_beginning_is_left_out() {
        let at = |host: &str| Facts {
            user: Some("Lim Yi Ping".into()),
            hostname: Some(host.into()),
            ..facts()
        };
        let t = "{lower}{initials}-{hostname:once}";
        for (host, want) in [
            ("LYP-QuietLakeMF1", "lyp-quietlakemf1"),
            ("lyp-ubuntu-desk-pc", "lyp-ubuntu-desk-pc"),
            ("LyP_pc.example.org", "lyp-pc"),
            ("QuietLakeMobile", "lyp-quietlakemobile"),
            ("LYPTON", "lyp-lypton"),
            ("lyp-lyp-1", "lyp-lyp-1"),
            ("LYP", "lyp"),
        ] {
            assert_eq!(name(t, &at(host)), want, "{host}");
        }
        // The name stays the same once the computer has it.
        assert_eq!(name(t, &at("lyp-quietlakemobile")), "lyp-quietlakemobile");
        assert_eq!(
            host(t, &at("LYP-PC1"), Platform::Windows, 1).as_deref(),
            Some("lyp-pc1")
        );
        // Text without a sign after it, a length, one case only, and a counter.
        assert_eq!(name("PC{hostname:once}", &at("pc-7")), "PC-7");
        assert_eq!(name("PC{hostname:once}", &at("mac")), "PCmac");
        assert_eq!(
            name("lyp-{hostname:4:once}", &at("LYP-QuietLake")),
            "lyp-Quie"
        );
        assert_eq!(name("lyp-{hostname:once:upper}", &at("lyp-a")), "lyp-A");
        assert_eq!(name("lyp-{hostname:upper:once}", &at("lyp-a")), "lyp-A");
        let n = Template::parse("{n}-{hostname:once}").unwrap();
        let n = n.fill(&at("n-1")).unwrap().with_number(7);
        assert_eq!(n.name(1).unwrap(), "7-n-1");
        // Without `once` nothing changes.
        assert_eq!(
            name("{lower}{initials}-{hostname}", &at("LYP-a")),
            "lyp-lyp-a"
        );
        for bad in [
            "{hostname:once:once}",
            "{hostname:once:4}",
            "{n:once}",
            "{once}",
        ] {
            assert!(Template::parse(bad).is_err(), "{bad}");
        }
    }

    /// What the owner's PCs report (owner, 24 Dec 2026: "-asus-z13 and -minisforum-um780").
    #[test]
    fn makers_and_models_are_short() {
        let pc = |maker: &str, model: &str, short: &str| Facts {
            user: Some("Lim Yi Ping".into()),
            manufacturer: Some(maker.into()),
            model: Some(model.into()),
            short: Arc::new(short_names(short)),
            ..Facts::default()
        };
        let t = "{lower}{initials|lyp}-{maker}-{shortmodel}";
        let z13 = pc("ASUSTeK COMPUTER INC.", "ROG Flow Z13 GZ302EA_GZ302EA", "");
        assert_eq!(name(t, &z13), "lyp-asus-z13");
        let nobody = Facts { user: None, ..z13 };
        assert_eq!(name(t, &nobody), "lyp-asus-z13");
        let mini = "Micro Computer (HK) Tech Limited";
        assert_eq!(
            name(t, &pc(mini, "Venus series", "")),
            "lyp-minisforum-venus"
        );
        // The firmware doesn't say which Venus it is, so an admin does.
        let um780 = pc(mini, "Venus series", "Venus series = UM780");
        assert_eq!(name(t, &um780), "lyp-minisforum-um780");
        let vm = pc(
            "VMware, Inc.",
            "VMware20,1",
            "VMware Inc. = VM, VMware201 = v20",
        );
        assert_eq!(name(t, &vm), "lyp-vm-v20");
        assert_eq!(name("{manufacturer}", &vm), "VMware-Inc");
        let t = Template::parse("{maker}{shortmodel}").unwrap();
        assert_eq!(
            t.fill(&pc("Default string", "To Be Filled By O.E.M.", "")),
            Err(vec!["maker", "shortmodel"])
        );
    }

    #[test]
    fn a_fallback_stands_in_for_what_is_unknown() {
        let f = Facts {
            hostname: Some("QuietLakeMobile".into()),
            ..Facts::default()
        };
        let t = "{lower}{initials|LYP}-{hostname:once}";
        assert_eq!(name(t, &f), "lyp-quietlakemobile");
        let vm = Facts {
            hostname: Some("LYP-Build-VM".into()),
            ..Facts::default()
        };
        assert_eq!(name(t, &vm), "lyp-build-vm");
        assert_eq!(name(t, &facts()), "ml-pc-1", "a known value wins");
        assert_eq!(
            name("{user:3:upper|shared pc}-{hostname:5}", &f),
            "SHARED-PC-Quiet"
        );
        assert_eq!(name("{asset| none}", &f), "none");
        let t = Template::parse("{initials|x}-{model}").unwrap();
        assert_eq!(t.fill(&f), Err(vec!["model"]));
        for bad in [
            "{user|}",
            "{user| }",
            "{user|-}",
            "{user|é}",
            "{user|a\nb}",
            "{user|{model}}",
            "{n|1}",
            "{lower|x}{user}",
            "{|x}",
            "a|b",
        ] {
            assert!(Template::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn special_characters_are_replaced() {
        let f = Facts {
            user: Some("Mia O'Hara (Sales & IT)".into()),
            model: Some("<b>X1</b>; rm -rf \"$HOME\"`".into()),
            asset: Some("../_A.1_".into()),
            ..facts()
        };
        assert_eq!(name("{user}", &f), "Mia-OHara-Sales-IT");
        assert_eq!(name("{model}", &f), "b-X1-b-rm-rf-HOME");
        assert_eq!(name("{asset}", &f), "A.1");
        assert_eq!(name("#{serial:4}#{username}", &f), "2A91-mei.lin");
    }

    #[test]
    fn names_are_ascii() {
        let f = Facts {
            user: Some("Zoë Šimić–Ünal ’24".into()),
            model: Some("Galaxy S® ＡＢ 東京".into()),
            ..facts()
        };
        let n = name("{user}-{model}", &f);
        assert_eq!(n, "Zoe-Simic-Unal-24-Galaxy-S-AB");
        for p in PRESETS {
            for e in examples(&Template::parse(p.template).unwrap()) {
                let plain = |c: char| c.is_ascii_alphanumeric() || "-._".contains(c);
                assert!(e.name.chars().all(plain), "{e:?}");
            }
        }
    }

    #[test]
    fn names_have_no_spaces() {
        let f = facts();
        assert_eq!(name("{user} {model}", &f), "Mei-Lin-Pixel-9");
        assert_eq!(
            name("Front desk - {department} / {serial:4}", &f),
            "Front-desk-Finance-2A91"
        );
        let f = Facts {
            asset: Some("A--7".into()),
            ..facts()
        };
        assert_eq!(
            name("{asset} {user}", &f),
            "A--7-Mei-Lin",
            "its own hyphens stay"
        );
    }

    #[test]
    fn long_names_are_shortened() {
        let f = Facts {
            user: Some("n".repeat(100)),
            ..facts()
        };
        let n = name("{user} {serial}", &f);
        assert!(n.chars().count() == 64 && n.ends_with("-ABC7F3K2A91"));
    }
}
