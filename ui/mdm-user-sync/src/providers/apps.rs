// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `app.settings@1`: app settings described by app definitions (`user_sync_app@1`;
//! docs/design/user-settings-sync.md, "Adding apps: definitions uploaded by admins").
//!
//! The definitions come signed inside the policy (`app_definitions`) and are checked again here
//! (`mdm_core::user_sync::app_def::check`) before use. Each store of a definition turns into items:
//!
//! - `json` / `jsonc`: one item per allowed top-level key (`/name`), or the whole document when it
//!   isn't an object (VS Code's `keybindings.json`). Writing keeps the keys that don't sync;
//!   comments in a `jsonc` file are not kept when the file is rewritten.
//! - `ini`: one item per allowed `Section/Key`; other lines stay as they are. A `/` or `~` inside
//!   a section or key name is written `~1` / `~0` (an `.npmrc` key `//host/:_authToken` is
//!   `~1~1host~1:_authToken`, which `*:_authToken` matches).
//! - `yaml`: like `json`, one item per allowed top-level key (`/clusters`); the file is written
//!   again as plain YAML (comments are not kept; meant for tool-written files such as kubeconfig).
//! - `xml_elements`: one item per allowed single-line element with a `name` attribute
//!   (`GUIConfig/TabSetting` for `<GUIConfig name="TabSetting" … />`), edited in place.
//! - `dconf` (Linux): one item per allowed key under a dconf folder (`/org/gnome/desktop/interface/`),
//!   read with `dconf dump` and written with `dconf write`; values are GVariant text.
//! - `registry` (Windows, `HKCU` only): one item per allowed value (`Name`, `Sub/Name`).
//! - `folder`: one item per file matching the pattern; `plain` and `xml`: the whole file.
//!
//! Item key: `<app id>|<location without its folder placeholder>#<entry>`, so the same file under
//! `${APPDATA}` on Windows and `${CONFIG}` on Linux is one item; stores only one platform has are
//! marked with that platform. Values: `{"v": …}`, or `{"secret": …}` for a declared secret (asked
//! about when both devices change it). Secrets that need a decoder this client doesn't have yet are
//! left out. Values named in `paths` have the person's home folder replaced by `${HOME}`.
//! Everything an item would write is checked against the definition again, so an item can only
//! reach a place the definition allows. A value whose name looks like a secret but isn't declared
//! one is never read (whatever the allow-list says). A location segment with `*` picks the newest
//! matching folder; a registry allow pattern `*/Name` reads every subkey. Definitions marked
//! `opt_in` are used only when the policy's `apps` names them.

use super::{Context, Entry, Provider};
use anyhow::{bail, Context as _, Result};
use mdm_core::user_sync::app_def::{self, AppDef, Store, MAX_FILE_BYTES};
use mdm_core::user_sync::merge::Rule;
use mdm_core::user_sync::ItemPlain;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const NAME: &str = "app.settings@1";

/// Where the placeholders of a definition point.
#[derive(Debug, Clone)]
pub struct Env {
    pub roots: BTreeMap<String, PathBuf>,
    pub home: PathBuf,
}

impl Env {
    /// The signed-in person's folders.
    pub fn from_os() -> Env {
        let var = |n: &str| std::env::var_os(n).map(PathBuf::from);
        let home = if cfg!(windows) {
            var("USERPROFILE")
        } else {
            var("HOME")
        }
        .unwrap_or_default();
        let mut roots = BTreeMap::new();
        roots.insert("HOME".into(), home.clone());
        roots.insert("DOCUMENTS".into(), home.join("Documents"));
        if cfg!(windows) {
            roots.insert(
                "APPDATA".into(),
                var("APPDATA").unwrap_or_else(|| home.join("AppData/Roaming")),
            );
            roots.insert(
                "LOCALAPPDATA".into(),
                var("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData/Local")),
            );
        } else {
            roots.insert(
                "CONFIG".into(),
                var("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config")),
            );
            roots.insert(
                "DATA".into(),
                var("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share")),
            );
        }
        Env { roots, home }
    }

    /// Every placeholder under one folder (tests).
    pub fn under(root: &Path) -> Env {
        let mut roots = BTreeMap::new();
        for n in ["APPDATA", "LOCALAPPDATA", "DOCUMENTS", "CONFIG", "DATA"] {
            roots.insert(n.to_string(), root.join(n.to_lowercase()));
        }
        roots.insert("HOME".into(), root.join("home"));
        Env {
            roots,
            home: root.join("home"),
        }
    }

    /// `${NAME}/rest` -> a path, if the placeholder is known here.
    pub fn resolve(&self, loc: &str) -> Option<PathBuf> {
        let (name, rest) = split_placeholder(loc)?;
        let mut p = self.roots.get(name)?.clone();
        for part in rest.split(['/', '\\']).filter(|s| !s.is_empty()) {
            if part == ".." {
                return None;
            }
            if part.contains('*') {
                p = newest_dir(&p, part)?;
            } else {
                p.push(part);
            }
        }
        Some(p)
    }

    fn portable_path(&self, s: &str) -> String {
        let home = self.home.to_string_lossy().replace('\\', "/");
        let t = s.replace('\\', "/");
        if !home.is_empty() && t.to_lowercase().starts_with(&home.to_lowercase()) {
            format!("${{HOME}}{}", &t[home.len()..])
        } else {
            s.to_string()
        }
    }

    fn local_path(&self, s: &str) -> String {
        match s.strip_prefix("${HOME}") {
            Some(rest) => {
                let p = format!("{}{rest}", self.home.to_string_lossy());
                if cfg!(windows) {
                    p.replace('/', "\\")
                } else {
                    p
                }
            }
            None => s.to_string(),
        }
    }
}

/// The most recently changed folder in `dir` whose name matches `pattern` (an IDE's version
/// folder such as `IntelliJIdea2025.3`).
fn newest_dir(dir: &Path, pattern: &str) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|e| e.path().is_dir() && glob(pattern, &e.file_name().to_string_lossy()))
        .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())
        .map(|e| e.path())
}

fn split_placeholder(loc: &str) -> Option<(&str, &str)> {
    let rest = loc.strip_prefix("${")?;
    let (name, rest) = rest.split_once('}')?;
    Some((name, rest.trim_start_matches(['/', '\\'])))
}

/// The part of a location that is the same on every platform.
fn portable(store: &Store) -> String {
    if store.kind == "registry" {
        store.location.replace('/', "\\")
    } else {
        split_placeholder(&store.location)
            .map(|(_, r)| r.replace('\\', "/"))
            .unwrap_or_else(|| store.location.clone())
    }
}

/// `*` matches any run of characters; case is ignored.
pub fn glob(pattern: &str, s: &str) -> bool {
    fn go(p: &[u8], s: &[u8]) -> bool {
        match p.split_first() {
            None => s.is_empty(),
            Some((b'*', rest)) => (0..=s.len()).any(|i| go(rest, &s[i..])),
            Some((c, rest)) => s
                .split_first()
                .is_some_and(|(d, srest)| c.eq_ignore_ascii_case(d) && go(rest, srest)),
        }
    }
    go(pattern.as_bytes(), s.as_bytes())
}

fn allowed(store: &Store, sub: &str) -> bool {
    let pointer_like = matches!(store.kind.as_str(), "json" | "jsonc" | "yaml");
    let ok = store
        .allow
        .iter()
        .any(|a| a == "*" || (pointer_like && a == "/") || glob(a, sub));
    ok && !store.deny.iter().any(|d| glob(d, sub))
}

enum SecretKind {
    No,
    Plain,
    /// Needs a decoder this client doesn't have: left out.
    Unsupported,
}

fn secret_kind(store: &Store, sub: &str) -> SecretKind {
    match store.secrets.iter().find(|s| glob(&s.key, sub)) {
        None => SecretKind::No,
        Some(s) if s.decoder == "none" => SecretKind::Plain,
        Some(_) => SecretKind::Unsupported,
    }
}

/// A value that looks like a secret (by its name and its content) without being declared one:
/// never read, so a broad allow-list can't carry a password by accident.
fn undeclared_secret(store: &Store, sub: &str, v: &Value) -> bool {
    if !matches!(secret_kind(store, sub), SecretKind::No) {
        return false;
    }
    let leaf = sub.rsplit('/').next().unwrap_or(sub);
    if !app_def::looks_secret(&ini::unescape(leaf)) {
        return false;
    }
    let text = match v {
        Value::String(t) => t.as_str(),
        Value::Object(o) => o
            .get("sz")
            .or_else(|| o.get("expand_sz"))
            .and_then(Value::as_str)
            .unwrap_or(""),
        _ => "",
    };
    let t = text.trim().trim_matches(['"', '\'']);
    t.len() >= 6
        && !matches!(t.to_ascii_lowercase().as_str(), "true" | "false")
        && t.parse::<f64>().is_err()
}

/// The app settings provider over every definition the policy carries.
pub struct Apps {
    pub defs: Vec<AppDef>,
    pub env: Env,
    platform: &'static str,
}

impl Apps {
    /// Definitions from the policy (`app_definitions`), limited by `apps` when it lists any, each
    /// checked against the guard rails; others are skipped.
    pub fn from_setting(setting: &Value, env: Env) -> Apps {
        let chosen: Vec<&str> = setting["apps"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let defs = setting["app_definitions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| serde_json::from_value::<AppDef>(d.clone()).ok())
            .filter(|d| app_def::check(d).is_ok())
            .filter(|d| {
                // Opt-in definitions (keys and tokens of command-line tools) only when named.
                chosen.contains(&d.id.as_str()) || (chosen.is_empty() && !d.opt_in)
            })
            .collect();
        Apps::new(defs, env)
    }

    pub fn new(defs: Vec<AppDef>, env: Env) -> Apps {
        Apps {
            defs,
            env,
            platform: crate::platform(),
        }
    }

    fn stores(&self) -> impl Iterator<Item = (&AppDef, &Store)> {
        self.defs.iter().flat_map(|d| {
            d.stores
                .iter()
                .filter(|s| s.platform == self.platform)
                .map(move |s| (d, s))
        })
    }

    /// Where an item key points here: (definition, store, entry).
    fn locate(&self, key: &str) -> Option<(&AppDef, &Store, String)> {
        let (app, rest) = key.split_once('|')?;
        let (loc, sub) = rest.split_once('#')?;
        // Several stores may share a folder (one per file pattern): the one the entry fits.
        let fits = |s: &Store| match s.kind.as_str() {
            "folder" => file_ok(s, sub),
            "plain" | "xml" => true,
            _ => allowed(s, sub),
        };
        let mut same = self
            .stores()
            .filter(|(d, s)| d.id == app && portable(s) == loc)
            .peekable();
        let first = *same.peek()?;
        same.find(|(_, s)| fits(s))
            .or(Some(first))
            .map(|(d, s)| (d, s, sub.to_string()))
    }

    /// Each definition for this platform by name, and whether the app was found here (one of
    /// its `installed_if` entries or one of its stores exists).
    pub fn found(&self) -> Vec<(String, bool)> {
        self.found_by_id()
            .into_iter()
            .map(|(_, name, f)| (name, f))
            .collect()
    }

    /// The definitions for this platform: (id, name, found here), found ones first.
    pub fn found_by_id(&self) -> Vec<(String, String, bool)> {
        let there = |loc: &str| {
            if loc.to_lowercase().starts_with("hk") {
                registry::exists(loc)
            } else {
                self.env.resolve(loc).is_some_and(|p| p.exists())
            }
        };
        let mut out: Vec<(String, String, bool)> = self
            .defs
            .iter()
            .filter(|d| d.platforms.iter().any(|p| p == self.platform))
            .map(|d| {
                let found = d.detect.installed_if.iter().any(|l| there(l))
                    || d.stores
                        .iter()
                        .filter(|s| s.platform == self.platform)
                        .any(|s| there(&s.location));
                (d.id.clone(), d.name.clone(), found)
            })
            .collect();
        out.sort_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase()))
        });
        out
    }

    fn platforms_of(&self, d: &AppDef, s: &Store) -> Vec<String> {
        let p = portable(s);
        let elsewhere = d
            .stores
            .iter()
            .any(|o| o.platform != s.platform && o.kind == s.kind && portable(o) == p);
        if elsewhere {
            vec![]
        } else {
            vec![s.platform.clone()]
        }
    }

    fn wrap(&self, s: &Store, sub: &str, v: Value) -> Option<Value> {
        let v = if s.paths.iter().any(|p| glob(p, sub)) {
            match v {
                Value::String(t) => Value::String(self.env.portable_path(&t)),
                other => other,
            }
        } else {
            v
        };
        match secret_kind(s, sub) {
            SecretKind::No => Some(json!({ "v": v })),
            SecretKind::Plain => Some(json!({ "secret": v })),
            SecretKind::Unsupported => None,
        }
    }

    fn unwrap(&self, s: &Store, sub: &str, item: &Value) -> Option<Value> {
        let v = item.get("v").or_else(|| item.get("secret"))?.clone();
        Some(if s.paths.iter().any(|p| glob(p, sub)) {
            match v {
                Value::String(t) => Value::String(self.env.local_path(&t)),
                other => other,
            }
        } else {
            v
        })
    }

    fn read_store(&self, d: &AppDef, s: &Store) -> Result<Vec<Entry>> {
        let mut out = vec![];
        let base = format!("{}|{}#", d.id, portable(s));
        let platforms = self.platforms_of(d, s);
        let mut push = |sub: String, v: Value| {
            if undeclared_secret(s, &sub, &v) {
                return;
            }
            if let Some(value) = self.wrap(s, &sub, v) {
                out.push(Entry {
                    key: format!("{base}{sub}"),
                    value,
                    value_by_platform: None,
                    platforms: platforms.clone(),
                });
            }
        };
        match s.kind.as_str() {
            "registry" => {
                let mut subs = subkeys(s);
                if wildcard_subkeys(s) {
                    for k in registry::subkeys(&s.location) {
                        if s.allow.iter().any(|a| {
                            a.split_once('/')
                                .is_some_and(|(p, _)| p.contains('*') && glob(p, &k))
                        }) && !subs.contains(&k)
                        {
                            subs.push(k);
                        }
                    }
                }
                for (sub, v) in registry::read(&s.location, &subs)? {
                    if allowed(s, &sub) {
                        push(sub, v);
                    }
                }
            }
            "dconf" => {
                for (sub, v) in dconf::dump(&s.location)? {
                    if allowed(s, &sub) && !app_def::dconf_denied(&format!("{}{sub}", s.location)) {
                        push(sub, Value::String(v));
                    }
                }
            }
            "folder" => {
                let Some(dir) = self.env.resolve(&s.location) else {
                    return Ok(vec![]);
                };
                let Ok(rd) = std::fs::read_dir(&dir) else {
                    return Ok(vec![]);
                };
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if !file_ok(s, &name) || !e.path().is_file() {
                        continue;
                    }
                    if let Some(t) = read_text(&e.path(), limit(s))? {
                        push(name, Value::String(t.text));
                    }
                }
            }
            _ => {
                let Some(path) = self.env.resolve(&s.location) else {
                    return Ok(vec![]);
                };
                let Some(t) = read_text(&path, limit(s))? else {
                    return Ok(vec![]);
                };
                match s.kind.as_str() {
                    "json" | "jsonc" | "yaml" => match parse_doc(&s.kind, &t.text)? {
                        Value::Object(m) => {
                            for (k, v) in m {
                                let sub = format!("/{}", escape_pointer(&k));
                                if allowed(s, &sub) {
                                    push(sub, v);
                                }
                            }
                        }
                        other => {
                            if allowed(s, "/") {
                                push(String::new(), other);
                            }
                        }
                    },
                    "ini" => {
                        for (sub, v) in ini::entries(&t.text) {
                            if allowed(s, &sub) {
                                push(sub, Value::String(v));
                            }
                        }
                    }
                    "xml_elements" => {
                        for (sub, line) in xml_elements::entries(&t.text) {
                            if allowed(s, &sub) {
                                push(sub, Value::String(line));
                            }
                        }
                    }
                    _ => push(String::new(), Value::String(t.text)),
                }
            }
        }
        Ok(out)
    }

    fn write_entry(&self, s: &Store, sub: &str, v: Option<&Value>) -> Result<()> {
        match s.kind.as_str() {
            "registry" => {
                if !allowed(s, sub) {
                    bail!("not allowed by the definition");
                }
                match v {
                    Some(v) => registry::write(&s.location, sub, v),
                    None => registry::delete(&s.location, sub),
                }
            }
            "dconf" => {
                if !allowed(s, sub) || app_def::dconf_denied(&format!("{}{sub}", s.location)) {
                    bail!("not allowed by the definition");
                }
                match v {
                    Some(Value::String(t)) => dconf::write(&s.location, sub, t),
                    Some(_) => bail!("not a dconf value"),
                    None => dconf::reset(&s.location, sub),
                }
            }
            "folder" => {
                if !file_ok(s, sub) {
                    bail!("not allowed by the definition");
                }
                let dir = self.env.resolve(&s.location).context("unknown folder")?;
                let path = dir.join(sub);
                match v {
                    Some(Value::String(t)) => {
                        if t.len() as u64 > limit(s) {
                            bail!("larger than the definition allows");
                        }
                        let old = read_text(&path, limit(s))?;
                        write_text(&path, t, old.as_ref().map(|o| o.utf16).unwrap_or(false))
                    }
                    Some(_) => bail!("not a text file"),
                    None => {
                        let _ = std::fs::remove_file(path);
                        Ok(())
                    }
                }
            }
            kind => {
                let path = self.env.resolve(&s.location).context("unknown folder")?;
                let old = read_text(&path, limit(s))?;
                let utf16 = old.as_ref().is_some_and(|o| o.utf16);
                let old_text = old.map(|o| o.text);
                let new_text = match kind {
                    "json" | "jsonc" | "yaml" => {
                        if sub.is_empty() {
                            if !allowed(s, "/") {
                                bail!("not allowed by the definition");
                            }
                            match v {
                                Some(v) => Some(format_doc(kind, v)?),
                                None => None,
                            }
                        } else {
                            if !allowed(s, sub) {
                                bail!("not allowed by the definition");
                            }
                            let mut doc = match old_text.as_deref().map(|t| parse_doc(kind, t)) {
                                Some(Ok(Value::Object(m))) => m,
                                Some(Ok(Value::Null)) => Map::new(),
                                Some(Ok(_)) => bail!("the file isn't a JSON or YAML object"),
                                Some(Err(e)) => return Err(e),
                                None => Map::new(),
                            };
                            let k = unescape_pointer(sub.trim_start_matches('/'));
                            match v {
                                Some(v) => {
                                    doc.insert(k, v.clone());
                                }
                                None => {
                                    doc.remove(&k);
                                }
                            }
                            Some(format_doc(kind, &Value::Object(doc))?)
                        }
                    }
                    "xml_elements" => {
                        if !allowed(s, sub) {
                            bail!("not allowed by the definition");
                        }
                        let t = old_text.clone().unwrap_or_default();
                        match v {
                            Some(Value::String(line)) => Some(xml_elements::set(&t, sub, line)?),
                            Some(_) => bail!("not an XML element"),
                            // An element removed elsewhere stays: the app writes its defaults.
                            None => Some(t),
                        }
                    }
                    "ini" => {
                        if !allowed(s, sub) {
                            bail!("not allowed by the definition");
                        }
                        let t = old_text.clone().unwrap_or_default();
                        Some(match v {
                            Some(Value::String(val)) => ini::set(&t, sub, val),
                            Some(other) => ini::set(&t, sub, &other.to_string()),
                            None => ini::remove(&t, sub),
                        })
                    }
                    _ => match v {
                        Some(Value::String(t)) => Some(t.clone()),
                        Some(_) => bail!("not a text file"),
                        None => None,
                    },
                };
                match new_text {
                    Some(t) if Some(&t) != old_text.as_ref() => {
                        if t.len() as u64 > limit(s) {
                            bail!("larger than the definition allows");
                        }
                        write_text(&path, &t, utf16)
                    }
                    Some(_) => Ok(()),
                    // A whole file deleted on another device: left here (never delete an app's
                    // own settings file).
                    None => Ok(()),
                }
            }
        }
    }
}

impl Provider for Apps {
    fn name(&self) -> &'static str {
        NAME
    }

    fn rule(&self, path: &str) -> Rule {
        if path == "/secret" {
            Rule::Ask
        } else {
            Rule::NewerWins
        }
    }

    fn read(&self, _cx: &mut Context) -> Result<Vec<Entry>> {
        let mut out = vec![];
        for (d, s) in self.stores() {
            out.extend(self.read_store(d, s)?);
        }
        Ok(out)
    }

    fn write(&self, _cx: &mut Context, item: &ItemPlain) -> Result<()> {
        let Some((_, s, sub)) = self.locate(&item.key) else {
            return Ok(()); // an app or store this device doesn't have
        };
        let v = self
            .unwrap(s, &sub, &item.value)
            .context("item without a value")?;
        self.write_entry(s, &sub, Some(&v))
    }

    fn delete(&self, _cx: &mut Context, key: &str) -> Result<()> {
        let Some((_, s, sub)) = self.locate(key) else {
            return Ok(());
        };
        self.write_entry(s, &sub, None)
    }

    fn holds(&self, _cx: &Context, key: &str) -> bool {
        self.locate(key).is_some()
    }

    fn ready(&self, key: &str) -> bool {
        let Some((d, s, _)) = self.locate(key) else {
            return true;
        };
        if s.kind == "dconf" && !dconf::available() {
            return false; // waits; never written nowhere and then seen as deleted
        }
        !s.apply_when_closed || !running(&d.detect.processes)
    }
}

/// Whether an allow pattern names subkeys by a wildcard (`*/HostName`).
fn wildcard_subkeys(s: &Store) -> bool {
    s.allow
        .iter()
        .any(|a| a.split_once('/').is_some_and(|(k, _)| k.contains('*')))
}

/// Registry subkeys a store reads: the part before `/` of allow patterns such as `Sub/*`.
fn subkeys(s: &Store) -> Vec<String> {
    let mut v: Vec<String> = s
        .allow
        .iter()
        .filter_map(|a| a.split_once('/').map(|(k, _)| k.to_string()))
        .filter(|k| !k.contains('*') && !k.is_empty())
        .collect();
    v.dedup();
    v
}

fn limit(s: &Store) -> u64 {
    s.max_file_bytes
        .unwrap_or(MAX_FILE_BYTES)
        .min(MAX_FILE_BYTES)
}

/// A file name a folder store may hold.
fn file_ok(s: &Store, name: &str) -> bool {
    !name.is_empty()
        && !name.contains(['/', '\\', '\0'])
        && name != "."
        && name != ".."
        && s.pattern.as_deref().is_some_and(|p| glob(p, name))
        && s.allow.iter().any(|a| glob(a, name))
        && !s.deny.iter().any(|d| glob(d, name))
}

struct Text {
    text: String,
    utf16: bool,
}

/// Reads a text file (UTF-8, or UTF-16 with a byte order mark); `None` when missing, too large or
/// not text.
fn read_text(path: &Path, max: u64) -> Result<Option<Text>> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(None);
    };
    if !meta.is_file() || meta.len() > max {
        return Ok(None);
    }
    let b = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if let Some(rest) = b.strip_prefix(&[0xFF, 0xFE]) {
        let u: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return Ok(String::from_utf16(&u)
            .ok()
            .map(|text| Text { text, utf16: true }));
    }
    let b = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&b);
    Ok(String::from_utf8(b.to_vec())
        .ok()
        .map(|text| Text { text, utf16: false }))
}

fn write_text(path: &Path, text: &str, utf16: bool) -> Result<()> {
    let bytes = if utf16 {
        let mut b = vec![0xFF, 0xFE];
        for u in text.encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        b
    } else {
        text.as_bytes().to_vec()
    };
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("mydm-sync.tmp");
    std::fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
}

/// JSON with comments and trailing commas (VS Code's settings files).
pub fn parse_json(text: &str) -> Result<Value> {
    let mut out = String::with_capacity(text.len());
    let b: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut in_str = false;
    while i < b.len() {
        let c = b[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 1;
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
            out.push(c);
        } else if c == '/' && b.get(i + 1) == Some(&'/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
            continue;
        } else if c == '/' && b.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            continue;
        } else if c == ',' {
            // Drop a comma followed only by white space and a closing bracket.
            let mut j = i + 1;
            while j < b.len() && b[j].is_whitespace() {
                j += 1;
            }
            if !matches!(b.get(j), Some('}') | Some(']')) {
                out.push(c);
            }
        } else {
            out.push(c);
        }
        i += 1;
    }
    if out.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    Ok(serde_json::from_str(&out)?)
}

/// A JSON, JSON-with-comments or YAML document as JSON.
fn parse_doc(kind: &str, text: &str) -> Result<Value> {
    if kind == "yaml" {
        yaml::parse(text)
    } else {
        parse_json(text)
    }
}

fn format_doc(kind: &str, v: &Value) -> Result<String> {
    if kind == "yaml" {
        yaml::format(v)
    } else {
        pretty(v)
    }
}

/// YAML documents (kubeconfig) as JSON values and back.
pub mod yaml {
    use anyhow::{bail, Result};
    use serde_json::{Map, Number, Value};
    use yaml_rust2::yaml::Hash;
    use yaml_rust2::{Yaml, YamlEmitter, YamlLoader};

    fn key(y: &Yaml) -> String {
        match y {
            Yaml::String(s) | Yaml::Real(s) => s.clone(),
            Yaml::Integer(i) => i.to_string(),
            Yaml::Boolean(b) => b.to_string(),
            _ => String::new(),
        }
    }

    fn to_json(y: &Yaml) -> Value {
        match y {
            Yaml::Real(s) => s
                .parse::<f64>()
                .ok()
                .and_then(Number::from_f64)
                .map(Value::Number)
                .unwrap_or_else(|| Value::String(s.clone())),
            Yaml::Integer(i) => Value::from(*i),
            Yaml::String(s) => Value::String(s.clone()),
            Yaml::Boolean(b) => Value::Bool(*b),
            Yaml::Array(a) => Value::Array(a.iter().map(to_json).collect()),
            Yaml::Hash(h) => Value::Object(
                h.iter()
                    .map(|(k, v)| (key(k), to_json(v)))
                    .collect::<Map<_, _>>(),
            ),
            _ => Value::Null,
        }
    }

    fn to_yaml(v: &Value) -> Yaml {
        match v {
            Value::Null => Yaml::Null,
            Value::Bool(b) => Yaml::Boolean(*b),
            Value::Number(n) => match n.as_i64() {
                Some(i) => Yaml::Integer(i),
                None => Yaml::Real(n.to_string()),
            },
            Value::String(s) => Yaml::String(s.clone()),
            Value::Array(a) => Yaml::Array(a.iter().map(to_yaml).collect()),
            Value::Object(o) => {
                let mut h = Hash::new();
                for (k, v) in o {
                    h.insert(Yaml::String(k.clone()), to_yaml(v));
                }
                Yaml::Hash(h)
            }
        }
    }

    /// The first document; an empty file is an empty object.
    pub fn parse(text: &str) -> Result<Value> {
        let docs = match YamlLoader::load_from_str(text) {
            Ok(d) => d,
            Err(e) => bail!("not YAML: {e}"),
        };
        Ok(docs
            .first()
            .map(to_json)
            .filter(|v| !v.is_null())
            .unwrap_or_else(|| Value::Object(Map::new())))
    }

    pub fn format(v: &Value) -> Result<String> {
        let mut out = String::new();
        if let Err(e) = YamlEmitter::new(&mut out).dump(&to_yaml(v)) {
            bail!("writing YAML: {e}");
        }
        let body = out.strip_prefix("---\n").unwrap_or(&out);
        Ok(format!("{body}\n"))
    }
}

/// Single-line XML elements with a `name` attribute (`<GUIConfig name="TabSetting" … />`), as
/// Notepad++ writes its `config.xml`.
pub mod xml_elements {
    use anyhow::{bail, Result};

    /// `(tag, name)` of a line holding one whole element with a `name` attribute.
    pub fn element(line: &str) -> Option<(String, String)> {
        let t = line.trim();
        let rest = t.strip_prefix('<')?;
        let tag: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.'))
            .collect();
        if tag.is_empty() || !rest[tag.len()..].starts_with([' ', '\t']) {
            return None;
        }
        let whole = t.ends_with("/>") || t.ends_with(&format!("</{tag}>"));
        if !whole || t.matches('<').count() > 2 || t.contains("<!") || t.contains("<?") {
            return None;
        }
        let open_end = t.find('>')?;
        let attrs = &t[1 + tag.len()..open_end];
        let at = attrs.find(" name=\"").or_else(|| attrs.find("\tname=\""))? + 7;
        let name: String = attrs[at..].chars().take_while(|&c| c != '"').collect();
        if name.is_empty() || name.contains(['/', '<', '>', '&']) {
            return None;
        }
        Some((tag, name))
    }

    /// `Tag/name` -> the element's line (trimmed).
    pub fn entries(text: &str) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = vec![];
        for l in text.lines() {
            if let Some((tag, name)) = element(l) {
                let sub = format!("{tag}/{name}");
                if !out.iter().any(|(s, _)| *s == sub) {
                    out.push((sub, l.trim().to_string()));
                }
            }
        }
        out
    }

    /// Replaces the element `sub` with `line`, or adds it after the last element with its tag.
    pub fn set(text: &str, sub: &str, line: &str) -> Result<String> {
        let line = line.trim();
        match element(line) {
            Some((tag, name)) if format!("{tag}/{name}") == sub && !line.contains('\n') => {}
            _ => bail!("not the element {sub}"),
        }
        let tag = sub.split_once('/').map(|(t, _)| t).unwrap_or(sub);
        let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let mut last_same_tag = None;
        for (i, l) in lines.iter_mut().enumerate() {
            match element(l) {
                Some((t, n)) if format!("{t}/{n}") == sub => {
                    let indent = &l[..l.len() - l.trim_start().len()];
                    *l = format!("{indent}{line}");
                    return Ok(lines.join(nl) + nl);
                }
                Some((t, _)) if t == tag => last_same_tag = Some(i),
                _ => {}
            }
        }
        let Some(i) = last_same_tag else {
            bail!("no place for {sub} in the file");
        };
        let indent = lines[i][..lines[i].len() - lines[i].trim_start().len()].to_string();
        lines.insert(i + 1, format!("{indent}{line}"));
        Ok(lines.join(nl) + nl)
    }
}

/// dconf (GNOME and other desktops built on it), through the `dconf` tool as the person.
pub mod dconf {
    use anyhow::{bail, Context, Result};
    use std::process::Command;

    /// Key paths under a folder: letters, digits, `-`, `_` and `/` between names.
    pub fn valid_sub(sub: &str) -> bool {
        !sub.is_empty()
            && sub.len() <= 200
            && sub.split('/').all(|p| {
                !p.is_empty()
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
    }

    pub fn available() -> bool {
        cfg!(unix)
            && ["/usr/bin/dconf", "/bin/dconf", "/usr/local/bin/dconf"]
                .iter()
                .any(|p| std::path::Path::new(p).exists())
    }

    /// `dconf dump` output -> `(key path, GVariant text)`.
    pub fn parse(text: &str) -> Vec<(String, String)> {
        let mut out = vec![];
        let mut section = String::new();
        for l in text.lines() {
            let t = l.trim();
            if let Some(sec) = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
                section = if sec == "/" {
                    String::new()
                } else {
                    sec.trim_matches('/').to_string()
                };
            } else if let Some((k, v)) = t.split_once('=') {
                let sub = if section.is_empty() {
                    k.trim().to_string()
                } else {
                    format!("{section}/{}", k.trim())
                };
                if valid_sub(&sub) {
                    out.push((sub, v.trim().to_string()));
                }
            }
        }
        out
    }

    pub fn dump(folder: &str) -> Result<Vec<(String, String)>> {
        if !available() {
            return Ok(vec![]);
        }
        let out = Command::new("dconf")
            .args(["dump", folder])
            .output()
            .context("running dconf")?;
        if !out.status.success() {
            bail!("dconf dump {folder} failed");
        }
        Ok(parse(&String::from_utf8_lossy(&out.stdout)))
    }

    pub fn write(folder: &str, sub: &str, value: &str) -> Result<()> {
        if !valid_sub(sub) || value.contains(['\n', '\0']) || value.len() > 8192 {
            bail!("not a dconf value");
        }
        let out = Command::new("dconf")
            .args(["write", &format!("{folder}{sub}"), value])
            .output()
            .context("running dconf")?;
        if !out.status.success() {
            bail!("dconf write {folder}{sub} failed");
        }
        Ok(())
    }

    pub fn reset(folder: &str, sub: &str) -> Result<()> {
        if !valid_sub(sub) {
            bail!("not a dconf key");
        }
        let _ = Command::new("dconf")
            .args(["reset", &format!("{folder}{sub}")])
            .output();
        Ok(())
    }
}

fn pretty(v: &Value) -> Result<String> {
    let mut buf = vec![];
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
    serde::Serialize::serialize(v, &mut ser)?;
    buf.push(b'\n');
    Ok(String::from_utf8(buf)?)
}

fn escape_pointer(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

fn unescape_pointer(k: &str) -> String {
    k.replace("~1", "/").replace("~0", "~")
}

/// INI files: `[Section]` headers and `key=value` lines; entries are `Section/Key` (or `Key`
/// before the first section). Lines are edited in place so comments and order stay.
pub mod ini {
    fn section_of(line: &str) -> Option<&str> {
        let t = line.trim();
        t.strip_prefix('[')?.strip_suffix(']').map(str::trim)
    }

    fn key_of(line: &str) -> Option<(&str, &str)> {
        let t = line.trim_start();
        if t.starts_with([';', '#']) {
            return None;
        }
        let (k, v) = t.split_once('=')?;
        Some((k.trim(), v.trim()))
    }

    /// `/` and `~` inside a name, as in JSON pointers.
    pub fn escape(s: &str) -> String {
        s.replace('~', "~0").replace('/', "~1")
    }

    pub fn unescape(s: &str) -> String {
        s.replace("~1", "/").replace("~0", "~")
    }

    pub fn entries(text: &str) -> Vec<(String, String)> {
        let mut out = vec![];
        let mut section = String::new();
        for line in text.lines() {
            if let Some(s) = section_of(line) {
                section = s.to_string();
            } else if let Some((k, v)) = key_of(line) {
                let sub = if section.is_empty() {
                    escape(k)
                } else {
                    format!("{}/{}", escape(&section), escape(k))
                };
                out.push((sub, v.to_string()));
            }
        }
        out
    }

    fn split(sub: &str) -> (String, String) {
        match sub.split_once('/') {
            Some((s, k)) => (unescape(s), unescape(k)),
            None => (String::new(), unescape(sub)),
        }
    }

    fn eol(text: &str) -> &'static str {
        if text.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        }
    }

    pub fn set(text: &str, sub: &str, value: &str) -> String {
        let (sec, key) = split(sub);
        let (sec, key) = (sec.as_str(), key.as_str());
        let nl = eol(text);
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let mut section = String::new();
        let mut last_in_section: Option<usize> = if sec.is_empty() { Some(0) } else { None };
        let mut first = true;
        for (i, line) in lines.iter_mut().enumerate() {
            if let Some(s) = section_of(line) {
                section = s.to_string();
                if section.eq_ignore_ascii_case(sec) {
                    last_in_section = Some(i + 1);
                }
                first = false;
                continue;
            }
            if section.eq_ignore_ascii_case(sec) && (!sec.is_empty() || first) {
                if let Some((k, _)) = key_of(line) {
                    if k.eq_ignore_ascii_case(key) {
                        let indent = &line[..line.len() - line.trim_start().len()];
                        *line = format!("{indent}{key}={value}");
                        return lines.join(nl) + nl;
                    }
                }
                if !line.trim().is_empty() {
                    last_in_section = Some(i + 1);
                }
            }
        }
        match last_in_section {
            Some(at) => lines.insert(at, format!("{key}={value}")),
            None => {
                if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                    lines.push(String::new());
                }
                lines.push(format!("[{sec}]"));
                lines.push(format!("{key}={value}"));
            }
        }
        lines.join(nl) + nl
    }

    pub fn remove(text: &str, sub: &str) -> String {
        let (sec, key) = split(sub);
        let (sec, key) = (sec.as_str(), key.as_str());
        let nl = eol(text);
        let mut section = String::new();
        let mut out = vec![];
        for line in text.lines() {
            if let Some(s) = section_of(line) {
                section = s.to_string();
            } else if section.eq_ignore_ascii_case(sec)
                && key_of(line).is_some_and(|(k, _)| k.eq_ignore_ascii_case(key))
            {
                continue;
            }
            out.push(line);
        }
        out.join(nl) + nl
    }
}

/// True when a process with one of these names (without `.exe`) runs in this session.
pub(crate) fn running(names: &[String]) -> bool {
    if names.is_empty() {
        return false;
    }
    os::processes()
        .iter()
        .any(|p| names.iter().any(|n| n.eq_ignore_ascii_case(p)))
}

#[cfg(windows)]
mod os {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSEnumerateProcessesW, WTSFreeMemory, WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW,
    };

    /// Process names (without `.exe`) of every process this account can see.
    pub fn processes() -> Vec<String> {
        let mut out = vec![];
        let mut info: *mut WTS_PROCESS_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: WTS allocates `info` with `count` entries, freed below.
        unsafe {
            if WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count) == 0 {
                return out;
            }
            for i in 0..count as usize {
                let p = &*info.add(i);
                if p.pProcessName.is_null() {
                    continue;
                }
                let mut len = 0;
                while *p.pProcessName.add(len) != 0 {
                    len += 1;
                }
                let name =
                    String::from_utf16_lossy(std::slice::from_raw_parts(p.pProcessName, len));
                let name = name
                    .strip_suffix(".exe")
                    .or_else(|| name.strip_suffix(".EXE"))
                    .unwrap_or(&name)
                    .to_string();
                out.push(name);
            }
            WTSFreeMemory(info.cast());
        }
        out
    }
}

#[cfg(not(windows))]
mod os {
    /// Process names of this account's processes (`/proc/<pid>/comm`).
    pub fn processes() -> Vec<String> {
        let mut out = vec![];
        let Ok(rd) = std::fs::read_dir("/proc") else {
            return out;
        };
        for e in rd.flatten() {
            if !e
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
            {
                continue;
            }
            if let Ok(c) = std::fs::read_to_string(e.path().join("comm")) {
                out.push(c.trim().to_string());
            }
        }
        out
    }
}

/// Values under a key of the person's own registry hive (`HKCU`).
pub mod registry {
    #[cfg(not(windows))]
    use anyhow::Result;
    #[cfg(not(windows))]
    use serde_json::Value;

    #[cfg(windows)]
    pub use win::*;

    #[cfg(not(windows))]
    pub fn subkeys(_key: &str) -> Vec<String> {
        vec![]
    }
    #[cfg(not(windows))]
    pub fn exists(_key: &str) -> bool {
        false
    }
    #[cfg(not(windows))]
    pub fn read(_key: &str, _subkeys: &[String]) -> Result<Vec<(String, Value)>> {
        Ok(vec![])
    }
    #[cfg(not(windows))]
    pub fn write(_key: &str, _sub: &str, _v: &Value) -> Result<()> {
        anyhow::bail!("no registry here")
    }
    #[cfg(not(windows))]
    pub fn delete(_key: &str, _sub: &str) -> Result<()> {
        Ok(())
    }

    #[cfg(windows)]
    mod win {
        use anyhow::{bail, Context, Result};
        use serde_json::{json, Value};
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
            RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE,
            REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_QWORD,
            REG_SZ,
        };

        fn wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(Some(0)).collect()
        }

        /// `HKCU\Software\X` -> `Software\X`.
        fn path(key: &str) -> Result<String> {
            let k = key.replace('/', "\\");
            let lower = k.to_lowercase();
            for root in ["hkcu\\", "hkey_current_user\\"] {
                if lower.starts_with(root) {
                    return Ok(k[root.len()..].to_string());
                }
            }
            bail!("only HKCU keys")
        }

        struct Key(HKEY);
        impl Drop for Key {
            fn drop(&mut self) {
                // SAFETY: an open key from RegOpenKeyExW / RegCreateKeyExW.
                unsafe { RegCloseKey(self.0) };
            }
        }

        fn open(sub: &str, write: bool) -> Option<Key> {
            let mut h: HKEY = std::ptr::null_mut();
            let w = wide(sub);
            // SAFETY: valid strings and out pointer.
            let r = unsafe {
                if write {
                    RegCreateKeyExW(
                        HKEY_CURRENT_USER,
                        w.as_ptr(),
                        0,
                        std::ptr::null(),
                        REG_OPTION_NON_VOLATILE,
                        KEY_WRITE,
                        std::ptr::null(),
                        &mut h,
                        std::ptr::null_mut(),
                    )
                } else {
                    RegOpenKeyExW(HKEY_CURRENT_USER, w.as_ptr(), 0, KEY_READ, &mut h)
                }
            };
            (r == ERROR_SUCCESS).then_some(Key(h))
        }

        fn values(k: &Key) -> Vec<(String, Value)> {
            let mut out = vec![];
            for i in 0.. {
                let mut name = vec![0u16; 16384];
                let mut name_len = name.len() as u32;
                let mut data = vec![0u8; 1 << 16];
                let mut data_len = data.len() as u32;
                let mut ty = 0u32;
                // SAFETY: buffers sized as passed.
                let r = unsafe {
                    RegEnumValueW(
                        k.0,
                        i,
                        name.as_mut_ptr(),
                        &mut name_len,
                        std::ptr::null(),
                        &mut ty,
                        data.as_mut_ptr(),
                        &mut data_len,
                    )
                };
                if r != ERROR_SUCCESS {
                    break;
                }
                let n = String::from_utf16_lossy(&name[..name_len as usize]);
                let d = &data[..data_len as usize];
                let utf16 = |d: &[u8]| -> Vec<u16> {
                    d.as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes(*c))
                        .collect()
                };
                let text = |d: &[u8]| {
                    let u = utf16(d);
                    let end = u.iter().position(|&c| c == 0).unwrap_or(u.len());
                    String::from_utf16_lossy(&u[..end])
                };
                let v = match ty {
                    REG_SZ => json!({ "sz": text(d) }),
                    REG_EXPAND_SZ => json!({ "expand_sz": text(d) }),
                    REG_MULTI_SZ => {
                        let u = utf16(d);
                        let parts: Vec<String> = u
                            .split(|&c| c == 0)
                            .filter(|p| !p.is_empty())
                            .map(String::from_utf16_lossy)
                            .collect();
                        json!({ "multi_sz": parts })
                    }
                    REG_DWORD if d.len() >= 4 => {
                        json!({ "dword": u32::from_le_bytes([d[0], d[1], d[2], d[3]]) })
                    }
                    REG_QWORD if d.len() >= 8 => {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&d[..8]);
                        json!({ "qword": u64::from_le_bytes(b) })
                    }
                    REG_BINARY => {
                        json!({ "binary": d.iter().map(|b| format!("{b:02x}")).collect::<String>() })
                    }
                    _ => continue,
                };
                out.push((n, v));
            }
            out
        }

        /// True when the key exists.
        pub fn exists(key: &str) -> bool {
            path(key).ok().and_then(|p| open(&p, false)).is_some()
        }

        /// Names of a key's direct subkeys.
        pub fn subkeys(key: &str) -> Vec<String> {
            let mut out = vec![];
            let Some(k) = path(key).ok().and_then(|p| open(&p, false)) else {
                return out;
            };
            for i in 0..4096 {
                let mut name = vec![0u16; 256];
                let mut len = name.len() as u32;
                // SAFETY: buffer sized as passed.
                let r = unsafe {
                    RegEnumKeyExW(
                        k.0,
                        i,
                        name.as_mut_ptr(),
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
                out.push(String::from_utf16_lossy(&name[..len as usize]));
            }
            out
        }

        pub fn read(key: &str, subkeys: &[String]) -> Result<Vec<(String, Value)>> {
            let p = path(key)?;
            let mut out = vec![];
            if let Some(k) = open(&p, false) {
                out.extend(values(&k));
            }
            for s in subkeys {
                if let Some(k) = open(&format!("{p}\\{s}"), false) {
                    out.extend(values(&k).into_iter().map(|(n, v)| (format!("{s}/{n}"), v)));
                }
            }
            Ok(out)
        }

        fn split(key: &str, sub: &str) -> Result<(String, String)> {
            let p = path(key)?;
            Ok(match sub.rsplit_once('/') {
                Some((s, n)) => (format!("{p}\\{s}"), n.to_string()),
                None => (p, sub.to_string()),
            })
        }

        pub fn write(key: &str, sub: &str, v: &Value) -> Result<()> {
            let (k, name) = split(key, sub)?;
            let (ty, data): (u32, Vec<u8>) = if let Some(s) = v["sz"].as_str() {
                (
                    REG_SZ,
                    wide(s).iter().flat_map(|u| u.to_le_bytes()).collect(),
                )
            } else if let Some(s) = v["expand_sz"].as_str() {
                (
                    REG_EXPAND_SZ,
                    wide(s).iter().flat_map(|u| u.to_le_bytes()).collect(),
                )
            } else if let Some(a) = v["multi_sz"].as_array() {
                let mut u: Vec<u16> = vec![];
                for s in a.iter().filter_map(Value::as_str) {
                    u.extend(s.encode_utf16());
                    u.push(0);
                }
                u.push(0);
                (
                    REG_MULTI_SZ,
                    u.iter().flat_map(|c| c.to_le_bytes()).collect(),
                )
            } else if let Some(n) = v["dword"].as_u64() {
                (REG_DWORD, (n as u32).to_le_bytes().to_vec())
            } else if let Some(n) = v["qword"].as_u64() {
                (REG_QWORD, n.to_le_bytes().to_vec())
            } else if let Some(h) = v["binary"].as_str() {
                let b: Option<Vec<u8>> = (0..h.len())
                    .step_by(2)
                    .map(|i| h.get(i..i + 2).and_then(|x| u8::from_str_radix(x, 16).ok()))
                    .collect();
                (REG_BINARY, b.context("bad binary value")?)
            } else {
                bail!("unknown registry value");
            };
            let h = open(&k, true).context("opening the registry key")?;
            let n = wide(&name);
            // SAFETY: valid key, name and data buffer.
            let r =
                unsafe { RegSetValueExW(h.0, n.as_ptr(), 0, ty, data.as_ptr(), data.len() as u32) };
            if r != ERROR_SUCCESS {
                bail!("writing the registry value failed ({r})");
            }
            Ok(())
        }

        /// Removes an empty key (tests).
        pub fn remove_key(key: &str) {
            if let Ok(p) = path(key) {
                let w = wide(&p);
                // SAFETY: valid string.
                unsafe {
                    windows_sys::Win32::System::Registry::RegDeleteKeyW(
                        HKEY_CURRENT_USER,
                        w.as_ptr(),
                    )
                };
            }
        }

        pub fn delete(key: &str, sub: &str) -> Result<()> {
            let (k, name) = split(key, sub)?;
            if let Some(h) = open(&k, true) {
                let n = wide(&name);
                // SAFETY: valid key and name.
                unsafe { RegDeleteValueW(h.0, n.as_ptr()) };
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_and_jsonc() {
        assert!(glob("/*.path", "/git.path"));
        assert!(glob("Section/*", "section/Key"));
        assert!(!glob("*.flt", "x.exe"));
        let v = parse_json("// c\n{\n  \"a\": 1, /* b */\n  \"u\": \"http://x\",\n}\n").unwrap();
        assert_eq!(v, json!({"a": 1, "u": "http://x"}));
    }

    #[cfg(windows)]
    #[test]
    fn registry_values_round_trip() {
        let key = format!(r"HKCU\Software\MyDM-sync-test-{}", uuid::Uuid::new_v4());
        let vals = [
            ("Size", json!({"dword": 12})),
            ("Font", json!({"sz": "Consolas"})),
            ("Sub/List", json!({"multi_sz": ["a", "b"]})),
            ("Big", json!({"qword": 1u64 << 40})),
            ("Raw", json!({"binary": "00ff10"})),
        ];
        for (n, v) in &vals {
            registry::write(&key, n, v).unwrap();
        }
        let mut got = registry::read(&key, &["Sub".to_string()]).unwrap();
        got.sort_by(|a, b| a.0.cmp(&b.0));
        let mut want: Vec<(String, Value)> = vals
            .iter()
            .map(|(n, v)| (n.to_string(), v.clone()))
            .collect();
        want.sort_by(|a, b| a.0.cmp(&b.0));
        for (n, _) in &vals {
            registry::delete(&key, n).unwrap();
        }
        registry::remove_key(&format!(r"{key}\Sub"));
        registry::remove_key(&key);
        assert_eq!(got, want);
    }

    #[test]
    fn ini_edits_keep_the_rest() {
        let t = "; comment\r\n[Main]\r\nA=1\r\n\r\n[Other]\r\nB=2\r\n";
        let e = ini::entries(t);
        assert_eq!(
            e,
            vec![
                ("Main/A".into(), "1".into()),
                ("Other/B".into(), "2".into())
            ]
        );
        let t2 = ini::set(t, "Main/A", "9");
        assert!(t2.contains("A=9\r\n") && t2.contains("; comment"));
        let t3 = ini::set(&t2, "Main/C", "3");
        assert_eq!(ini::entries(&t3)[1], ("Main/C".into(), "3".into()));
        let t4 = ini::set(&t3, "New/D", "4");
        assert!(t4.ends_with("[New]\r\nD=4\r\n"));
        assert!(!ini::remove(&t4, "Other/B").contains("B=2"));
        // Names with slashes (.npmrc, git's [url "https://…"]).
        let n = "registry=https://r.example/\n//r.example/:_authToken=abc\n";
        let e = ini::entries(n);
        assert_eq!(e[1].0, "~1~1r.example~1:_authToken");
        assert!(glob("*:_authToken", &e[1].0));
        let n2 = ini::set(n, &e[1].0, "xyz");
        assert!(n2.contains("//r.example/:_authToken=xyz") && !n2.contains("abc"));
        let g = ini::set("", "url \"https:~1~1x~1\"/insteadOf", "gh:");
        assert!(g.contains("[url \"https://x/\"]") && g.contains("insteadOf=gh:"));
    }

    #[test]
    fn xml_elements_edit_one_line() {
        let t = "<NotepadPlus>\n    <GUIConfigs>\n        <GUIConfig name=\"TabSetting\" size=\"4\" />\n        <GUIConfig name=\"ToolBar\" visible=\"yes\">standard</GUIConfig>\n    </GUIConfigs>\n</NotepadPlus>\n";
        let e = xml_elements::entries(t);
        assert_eq!(e[0].0, "GUIConfig/TabSetting");
        assert_eq!(
            e[1].1,
            "<GUIConfig name=\"ToolBar\" visible=\"yes\">standard</GUIConfig>"
        );
        let t2 = xml_elements::set(
            t,
            "GUIConfig/TabSetting",
            "<GUIConfig name=\"TabSetting\" size=\"2\" />",
        )
        .unwrap();
        assert!(t2.contains("        <GUIConfig name=\"TabSetting\" size=\"2\" />"));
        let t3 =
            xml_elements::set(&t2, "GUIConfig/New", "<GUIConfig name=\"New\" a=\"1\" />").unwrap();
        assert!(t3.contains("standard</GUIConfig>\n        <GUIConfig name=\"New\""));
        // Only the named element, one line, nothing more.
        assert!(
            xml_elements::set(t, "GUIConfig/TabSetting", "<GUIConfig name=\"Other\" />").is_err()
        );
        assert!(xml_elements::set(
            t,
            "GUIConfig/TabSetting",
            "<GUIConfig name=\"TabSetting\"><x/></GUIConfig>"
        )
        .is_err());
    }

    #[test]
    fn yaml_documents_round_trip() {
        let k = "apiVersion: v1\nclusters:\n- cluster:\n    server: https://k.example:6443\n  name: lab\ncurrent-context: lab\nkind: Config\nport: 8443\n";
        let v = yaml::parse(k).unwrap();
        assert_eq!(
            v["clusters"][0]["cluster"]["server"],
            "https://k.example:6443"
        );
        assert_eq!(v["port"], 8443);
        let back = yaml::parse(&yaml::format(&v).unwrap()).unwrap();
        assert_eq!(back, v);
        assert_eq!(yaml::parse("").unwrap(), json!({}));
    }

    #[test]
    fn dconf_dump_and_keys() {
        let d = "[/]\ncolor-scheme='prefer-dark'\nclock-format='24h'\n\n[custom/one]\nx=1\n";
        let e = dconf::parse(d);
        assert_eq!(e[0], ("color-scheme".into(), "'prefer-dark'".into()));
        assert_eq!(e[2].0, "custom/one/x");
        assert!(
            !dconf::valid_sub("../x") && !dconf::valid_sub("a//b") && dconf::valid_sub("a-b/c_d")
        );
    }

    #[test]
    fn undeclared_secrets_are_never_read() {
        let st: Store = serde_json::from_value(json!({
            "kind": "ini", "platform": "linux", "location": "${HOME}/.x", "allow": ["*"],
            "merge": "per_key", "secrets": [{"key": "*:_authToken", "decoder": "none"}]
        }))
        .unwrap();
        assert!(undeclared_secret(&st, "s/password", &json!("hunter22")));
        assert!(!undeclared_secret(&st, "GUI/HidePasswords", &json!("true")));
        assert!(!undeclared_secret(
            &st,
            "~1~1h~1:_authToken",
            &json!("abcdefgh")
        ));
        assert!(matches!(
            secret_kind(&st, "~1~1h~1:_authToken"),
            SecretKind::Plain
        ));
    }
}
