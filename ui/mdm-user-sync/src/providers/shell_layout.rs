// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.shell_layout@1`: the taskbar pins and the Windows 11 Start pins
//! (docs/design/user-settings-sync.md, "Windows settings", `windows.shell_layout@1`).
//!
//! **Taskbar** (item `taskbar`): the `Favorites` and `FavoritesResolve` values of
//! `HKCU\…\Explorer\Taskband` hold one entry per pin, in order (a shell item list naming the
//! shortcut by its file name, or a Store app by its AppUserModelID, and the shell link Explorer
//! resolves it with), with the shortcuts in `%APPDATA%\Microsoft\Internet Explorer\Quick
//! Launch\User Pinned\TaskBar`. The item has one field per pin (its two entries and its shortcut),
//! keyed by the shortcut name or the app's ID, so pins added or removed on two PCs are combined by
//! the field merge, and the order as one value (the newer change's order wins; pins it doesn't
//! name go last). Written into the folder and the registry; Explorer reads them at the next
//! sign-in or when the person clicks **Apply now** (`mydm-sync apply-now`, which restarts
//! Explorer; MyDM never does that by itself, since it closes open File Explorer windows). Only
//! `.lnk` files with a plain name are taken or written; the folder's previous content is kept once
//! in the sync folder (`taskbar-backup`).
//!
//! **Start pins** (item `start|<release family>`, Windows 11 only): `start2.bin` as a whole, a
//! file whose format Microsoft doesn't publish, so it moves only between PCs of the same release
//! family (24H2 and 25H2 share one) and the newer layout wins. Written with the previous file kept
//! as `start2.bin.mydm-bak`, then Start's host (`StartMenuExperienceHost`, the person's own
//! process) is stopped so Windows starts it again with the new pins.
//!
//! Items carry the platform `windows`; nothing is deleted when an item goes away.

use super::{Context, Entry, Provider};
use anyhow::{bail, Context as _, Result};
use base64::Engine;
use mdm_core::user_sync::ItemPlain;
use serde_json::{json, Value};
use std::path::PathBuf;

pub const NAME: &str = "windows.shell_layout@1";

/// The taskbar item's key.
pub const TASKBAR: &str = "taskbar";
const TASKBAND: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Taskband";
const TASKBAND_VALUES: [&str; 2] = ["Favorites", "FavoritesResolve"];
/// At most this many pins, and this many bytes of shortcuts and values together.
const MAX_PINS: usize = 64;
const MAX_TASKBAR_BYTES: usize = 160 * 1024;
/// `start2.bin` larger than this isn't synced (items are limited to 256 KiB after base64).
const MAX_START_BYTES: usize = 160 * 1024;

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// A shortcut name MyDM takes or writes: a plain `.lnk` file name.
pub fn plain_lnk(name: &str) -> bool {
    name.len() <= 200
        && name.to_ascii_lowercase().ends_with(".lnk")
        && !name.starts_with('.')
        && !name
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c < ' ')
}

/// Hex of a registry `{"binary": hex}` value.
fn hex_of(v: &Value) -> Option<Vec<u8>> {
    let h = v["binary"].as_str()?;
    if h.len() % 2 != 0 {
        return None;
    }
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok())
        .collect()
}

fn to_hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// The entries of `Taskband\Favorites`: each a `0x00` byte, its length (u32, little-endian) and
/// the pin's shell item list; the list ends with `0xFF`. `None` when it isn't in that shape.
pub fn split_favorites(d: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = vec![];
    let mut p = 0;
    loop {
        match d.get(p)? {
            0xFF if p + 1 == d.len() => return Some(out),
            0x00 => {
                let cb = u32::from_le_bytes(d.get(p + 1..p + 5)?.try_into().ok()?) as usize;
                out.push(d.get(p + 5..p + 5 + cb)?.to_vec());
                p += 5 + cb;
            }
            _ => return None,
        }
    }
}

pub fn join_favorites(entries: &[&[u8]]) -> Vec<u8> {
    let mut d = vec![];
    for e in entries {
        d.push(0);
        d.extend_from_slice(&(e.len() as u32).to_le_bytes());
        d.extend_from_slice(e);
    }
    d.push(0xFF);
    d
}

/// The entries of `Taskband\FavoritesResolve`: each its length (u32) and a shell link, one per
/// `Favorites` entry and in the same order.
pub fn split_resolve(d: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = vec![];
    let mut p = 0;
    while p < d.len() {
        let cb = u32::from_le_bytes(d.get(p..p + 4)?.try_into().ok()?) as usize;
        let e = d.get(p + 4..p + 4 + cb)?;
        if !is_link(e) {
            return None;
        }
        out.push(e.to_vec());
        p += 4 + cb;
    }
    Some(out)
}

pub fn join_resolve(entries: &[&[u8]]) -> Vec<u8> {
    let mut d = vec![];
    for e in entries {
        d.extend_from_slice(&(e.len() as u32).to_le_bytes());
        d.extend_from_slice(e);
    }
    d
}

/// A shell link starts with its header size 0x4C.
fn is_link(d: &[u8]) -> bool {
    d.len() >= 0x4C && d[..4] == [0x4C, 0, 0, 0]
}

fn utf16_contains(hay: &[u8], s: &str) -> bool {
    let needle: Vec<u8> = s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle.as_slice())
}

/// The UTF-16 strings of at least four printable ASCII characters in a shell item list.
fn utf16_strings(d: &[u8]) -> Vec<String> {
    let mut out = vec![];
    for start in 0..2 {
        let mut cur = String::new();
        for c in d[start..].as_chunks::<2>().0 {
            if c[1] == 0 && (0x20..0x7F).contains(&c[0]) {
                cur.push(c[0] as char);
            } else {
                if cur.len() >= 4 {
                    out.push(std::mem::take(&mut cur));
                }
                cur.clear();
            }
        }
        if cur.len() >= 4 {
            out.push(cur);
        }
    }
    out
}

/// What a pin is called across PCs: its shortcut's file name, a Store app's AppUserModelID, or
/// (neither found) a digest of its entry, which moves with the entry unchanged.
pub fn pin_id(fav: &[u8], links: &[(String, Vec<u8>)]) -> String {
    if let Some((n, _)) = links.iter().find(|(n, _)| utf16_contains(fav, n)) {
        return format!("lnk:{}", n.to_lowercase());
    }
    let aumid = utf16_strings(fav)
        .into_iter()
        .filter(|s| {
            s.contains('!')
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-!".contains(c))
        })
        .max_by_key(|s| s.len());
    if let Some(a) = aumid {
        return format!("app:{a}");
    }
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(fav);
    format!("raw:{}", to_hex(&h[..8]))
}

/// The taskbar item from the folder's shortcuts and the `Taskband` values; `None` when there is
/// nothing to sync, the values aren't in the expected shape, or it is too large.
///
/// Each pin is a field of `pins` (its `Favorites` and `FavoritesResolve` entries and, where the
/// pin is a shortcut in the folder, the shortcut), so pins added or removed on two PCs are
/// combined by the field merge; `order` is one value, so the newer change's order wins.
pub fn taskbar_value(links: Vec<(String, Vec<u8>)>, values: &[(String, Value)]) -> Option<Value> {
    let get = |name: &str| {
        values
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| hex_of(v))
    };
    let fav = split_favorites(&get("Favorites")?)?;
    let res = split_resolve(&get("FavoritesResolve")?)?;
    if fav.is_empty() || fav.len() != res.len() || fav.len() > MAX_PINS {
        return None;
    }
    let links: Vec<(String, Vec<u8>)> = links
        .into_iter()
        .filter(|(n, d)| plain_lnk(n) && is_link(d))
        .collect();
    let mut pins = serde_json::Map::new();
    let mut order = vec![];
    let mut size = 0;
    for (f, r) in fav.iter().zip(&res) {
        let mut id = pin_id(f, &links);
        let mut n = 2;
        while pins.contains_key(&id) {
            id = format!("{}#{n}", id.split('#').next().unwrap_or_default());
            n += 1;
        }
        let mut pin = json!({ "fav": b64().encode(f), "resolve": b64().encode(r) });
        size += f.len() + r.len();
        if let Some(l) = id.strip_prefix("lnk:") {
            if let Some((name, data)) = links.iter().find(|(n, _)| n.to_lowercase() == l) {
                pin["link"] = json!({ "name": name, "data": b64().encode(data) });
                size += data.len();
            }
        }
        order.push(Value::String(id.clone()));
        pins.insert(id, pin);
    }
    if size > MAX_TASKBAR_BYTES {
        return None;
    }
    Some(json!({ "pins": pins, "order": order }))
}

/// One pin of a received taskbar item.
#[derive(Debug, Clone, PartialEq)]
pub struct Pin {
    pub fav: Vec<u8>,
    pub resolve: Vec<u8>,
    pub link: Option<(String, Vec<u8>)>,
}

/// A received taskbar item, checked: the pins in their order.
#[derive(Debug)]
pub struct Taskbar {
    pub pins: Vec<Pin>,
}

impl Taskbar {
    /// The `Taskband` values that name these pins.
    pub fn values(&self) -> Vec<(String, Value)> {
        let fav: Vec<&[u8]> = self.pins.iter().map(|p| p.fav.as_slice()).collect();
        let res: Vec<&[u8]> = self.pins.iter().map(|p| p.resolve.as_slice()).collect();
        vec![
            (
                "Favorites".into(),
                json!({ "binary": to_hex(&join_favorites(&fav)) }),
            ),
            (
                "FavoritesResolve".into(),
                json!({ "binary": to_hex(&join_resolve(&res)) }),
            ),
        ]
    }
}

pub fn parse_taskbar(v: &Value) -> Result<Taskbar> {
    let map = v["pins"].as_object().context("no pins")?;
    if map.is_empty() || map.len() > MAX_PINS {
        bail!("wrong number of pins");
    }
    // The order as merged, then pins it doesn't name (added on another PC meanwhile).
    let mut ids: Vec<&str> = v["order"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    ids.retain(|i| map.contains_key(*i));
    let mut seen = std::collections::BTreeSet::new();
    ids.retain(|i| seen.insert(*i));
    let mut rest: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|k| !seen.contains(k))
        .collect();
    rest.sort();
    ids.extend(rest);
    let mut pins = vec![];
    for id in ids {
        let p = &map[id];
        let dec = |k: &str| -> Result<Vec<u8>> {
            b64()
                .decode(
                    p[k].as_str()
                        .with_context(|| format!("pin {id} without {k}"))?,
                )
                .with_context(|| format!("pin {id}: {k}"))
        };
        let fav = dec("fav")?;
        let resolve = dec("resolve")?;
        if fav.is_empty() || fav.len() > MAX_TASKBAR_BYTES || !is_link(&resolve) {
            bail!("pin {id} isn't a taskbar pin");
        }
        let link = match p.get("link") {
            None | Some(Value::Null) => None,
            Some(l) => {
                let name = l["name"].as_str().context("shortcut without a name")?;
                if !plain_lnk(name) {
                    bail!("{name:?} isn't a plain shortcut name");
                }
                let data = b64()
                    .decode(l["data"].as_str().context("shortcut without data")?)
                    .context("shortcut data")?;
                if !is_link(&data) {
                    bail!("{name} isn't a shortcut");
                }
                Some((name.to_string(), data))
            }
        };
        pins.push(Pin { fav, resolve, link });
    }
    Ok(Taskbar { pins })
}

/// The release family whose `start2.bin` this Windows 11 build shares (`None`: not Windows 11).
pub fn family(build: u32) -> Option<String> {
    Some(match build {
        0..=21999 => return None,
        22000 => "21h2".into(),
        22621 | 22631 => "22h2".into(),
        26100 | 26200 => "24h2".into(),
        b => format!("b{b}"),
    })
}

fn start_key(build: u32) -> Option<String> {
    family(build).map(|f| format!("start|{f}"))
}

/// The file the taskbar writer leaves in the sync folder; pins written after this session's
/// Explorer started are shown by the tray with **Apply now**.
fn marker(root: &std::path::Path) -> PathBuf {
    root.join("taskbar-apply")
}

/// Whether pins were written after Explorer started in this session.
pub fn apply_pending() -> bool {
    let Some(root) = crate::store::root() else {
        return false;
    };
    let Ok(written) = std::fs::metadata(marker(&root)).and_then(|m| m.modified()) else {
        return false;
    };
    os::shell_started().is_some_and(|t| written > t)
}

/// **Apply now**: restarts the person's Explorer so it reads the pins now. Open File Explorer
/// windows close, so it runs only when the person asks.
pub fn apply_now() -> Result<()> {
    os::restart_explorer()?;
    if let Some(root) = crate::store::root() {
        let _ = std::fs::remove_file(marker(&root));
    }
    Ok(())
}

pub struct ShellLayout {
    /// The person's `%APPDATA%` and `%LOCALAPPDATA%` (tests point them elsewhere).
    appdata: Option<PathBuf>,
    localappdata: Option<PathBuf>,
    /// Where the taskbar's previous content is kept.
    backup: PathBuf,
    build: u32,
    /// False in tests: the registry and Start's host are left alone.
    live: bool,
}

impl ShellLayout {
    pub fn from_os(backup: PathBuf) -> ShellLayout {
        ShellLayout {
            appdata: std::env::var_os("APPDATA").map(PathBuf::from),
            localappdata: std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
            backup,
            build: os::build(),
            live: true,
        }
    }

    fn pin_dir(&self) -> Option<PathBuf> {
        Some(
            self.appdata
                .as_ref()?
                .join(r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"),
        )
    }

    fn start_file(&self) -> Option<PathBuf> {
        Some(self.localappdata.as_ref()?.join(
            r"Packages\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\LocalState\start2.bin",
        ))
    }

    fn links(&self) -> Vec<(String, Vec<u8>)> {
        let Some(dir) = self.pin_dir() else {
            return vec![];
        };
        let Ok(rd) = std::fs::read_dir(dir) else {
            return vec![];
        };
        rd.flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .filter_map(|e| {
                let n = e.file_name().into_string().ok()?;
                plain_lnk(&n).then_some(())?;
                Some((n, std::fs::read(e.path()).ok()?))
            })
            .collect()
    }

    fn write_taskbar(&self, t: &Taskbar) -> Result<()> {
        let dir = self.pin_dir().context("no %APPDATA%")?;
        std::fs::create_dir_all(&dir)?;
        let old = self.links();
        // The previous pins, kept once.
        if !self.backup.exists() && !old.is_empty() {
            std::fs::create_dir_all(&self.backup)?;
            for (n, d) in &old {
                std::fs::write(self.backup.join(n), d)?;
            }
            let reg = if self.live {
                super::apps::registry::read(TASKBAND, &[]).unwrap_or_default()
            } else {
                vec![]
            };
            let reg: serde_json::Map<String, Value> = reg
                .into_iter()
                .filter(|(n, _)| TASKBAND_VALUES.contains(&n.as_str()))
                .collect();
            std::fs::write(
                self.backup.join("taskband.json"),
                serde_json::to_vec_pretty(&reg)?,
            )?;
        }
        let mut changed = false;
        for p in &t.pins {
            if let Some((n, d)) = &p.link {
                let path = dir.join(n);
                if std::fs::read(&path).ok().as_deref() != Some(d.as_slice()) {
                    std::fs::write(&path, d)?;
                    changed = true;
                }
            }
        }
        for (n, _) in &old {
            if !t.pins.iter().any(|p| {
                p.link
                    .as_ref()
                    .is_some_and(|(m, _)| m.eq_ignore_ascii_case(n))
            }) {
                let _ = std::fs::remove_file(dir.join(n));
                changed = true;
            }
        }
        if self.live {
            let now = super::apps::registry::read(TASKBAND, &[]).unwrap_or_default();
            for (n, v) in t.values() {
                if !now.iter().any(|(m, w)| *m == n && *w == v) {
                    super::apps::registry::write(TASKBAND, &n, &v)?;
                    changed = true;
                }
            }
        }
        if changed {
            if let Some(root) = self.backup.parent() {
                let _ = std::fs::write(marker(root), b"");
            }
        }
        Ok(())
    }

    fn write_start(&self, data: &[u8]) -> Result<()> {
        let file = self.start_file().context("no %LOCALAPPDATA%")?;
        let dir = file.parent().context("no folder")?;
        if !dir.is_dir() {
            // Start has never run for this account here.
            return Ok(());
        }
        if std::fs::read(&file).ok().as_deref() == Some(data) {
            return Ok(());
        }
        if file.exists() {
            std::fs::copy(&file, file.with_file_name("start2.bin.mydm-bak"))?;
        }
        let tmp = file.with_file_name("start2.bin.mydm-tmp");
        std::fs::write(&tmp, data)?;
        if self.live {
            os::stop_start_host();
        }
        std::fs::rename(&tmp, &file)?;
        Ok(())
    }
}

impl Provider for ShellLayout {
    fn name(&self) -> &'static str {
        NAME
    }

    fn read(&self, _cx: &mut Context) -> Result<Vec<Entry>> {
        if !cfg!(windows) && self.appdata.is_none() {
            return Ok(vec![]);
        }
        let mut out = vec![];
        let values = super::apps::registry::read(TASKBAND, &[]).unwrap_or_default();
        if let Some(v) = taskbar_value(self.links(), &values) {
            let mut e = Entry::new(TASKBAR.to_string(), v);
            e.platforms = vec!["windows".into()];
            out.push(e);
        }
        if let (Some(key), Some(file)) = (start_key(self.build), self.start_file()) {
            if let Ok(d) = std::fs::read(&file) {
                if !d.is_empty() && d.len() <= MAX_START_BYTES {
                    let mut e = Entry::new(
                        key,
                        json!({ "data": b64().encode(&d), "build": self.build }),
                    );
                    e.platforms = vec!["windows".into()];
                    out.push(e);
                }
            }
        }
        Ok(out)
    }

    fn write(&self, _cx: &mut Context, item: &ItemPlain) -> Result<()> {
        if item.key == TASKBAR {
            return self.write_taskbar(&parse_taskbar(&item.value)?);
        }
        // Another release family's Start pins are kept on the server and left alone here.
        if Some(item.key.as_str()) != start_key(self.build).as_deref() {
            return Ok(());
        }
        let data = b64()
            .decode(item.value["data"].as_str().context("no Start layout")?)
            .context("Start layout")?;
        if data.is_empty() || data.len() > MAX_START_BYTES {
            bail!("Start layout of the wrong size");
        }
        self.write_start(&data)
    }

    fn delete(&self, _cx: &mut Context, _key: &str) -> Result<()> {
        // A pin set that went away on the server is never cleared on the PC.
        Ok(())
    }
}

#[cfg(windows)]
mod os {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

    /// Windows' build number (`CurrentBuildNumber`, which isn't subject to version lies).
    pub fn build() -> u32 {
        let key: Vec<u16> = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let name: Vec<u16> = "CurrentBuildNumber".encode_utf16().chain(Some(0)).collect();
        let mut buf = [0u16; 32];
        let mut len = std::mem::size_of_val(&buf) as u32;
        // SAFETY: valid strings, buffer and length.
        let r = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if r != 0 {
            return 0;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end]).parse().unwrap_or(0)
    }

    /// The id of this session's shell process (Explorer), from its desktop window.
    fn shell_pid() -> Option<u32> {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetShellWindow, GetWindowThreadProcessId,
        };
        // SAFETY: plain calls; a null window gives no process.
        unsafe {
            let w = GetShellWindow();
            if w.is_null() {
                return None;
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(w, &mut pid);
            (pid != 0).then_some(pid)
        }
    }

    /// When this session's Explorer started.
    pub fn shell_started() -> Option<std::time::SystemTime> {
        use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
        use windows_sys::Win32::System::Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        let pid = shell_pid()?;
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut c, mut e, mut k, mut u) = (zero, zero, zero, zero);
        // SAFETY: the handle is checked and closed; the times are written into locals.
        let ok = unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let ok = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u);
            CloseHandle(h);
            ok
        };
        if ok == 0 {
            return None;
        }
        // 100 ns ticks since 1601 to the Unix epoch.
        let ticks = (u64::from(c.dwHighDateTime) << 32) | u64::from(c.dwLowDateTime);
        let unix = ticks.checked_sub(116_444_736_000_000_000)?;
        Some(std::time::UNIX_EPOCH + std::time::Duration::from_nanos(unix * 100))
    }

    /// Ends this session's Explorer and makes sure a new one runs (Windows restarts the shell
    /// by itself; if none is back after a few seconds, it is started).
    pub fn restart_explorer() -> anyhow::Result<()> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };
        let pid = shell_pid().ok_or_else(|| anyhow::anyhow!("Explorer isn't running"))?;
        // SAFETY: the handle is checked and closed.
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                anyhow::bail!("Explorer can't be restarted from here");
            }
            TerminateProcess(h, 1);
            CloseHandle(h);
        }
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            if shell_pid().is_some_and(|p| p != pid) {
                return Ok(());
            }
        }
        start_explorer()
    }

    /// Starts Explorer without handing it any of this process's handles: the shell lives for the
    /// whole session, and an inherited handle (the caller's redirected input or output) would
    /// stay open, and its file locked, until the person signs out.
    fn start_explorer() -> anyhow::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW,
        };
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let exe: Vec<u16> = std::ffi::OsStr::new(&format!(r"{windir}\explorer.exe"))
            .encode_wide()
            .chain(Some(0))
            .collect();
        // SAFETY: plain structs filled with zeros, sized as the API asks; the path is a
        // NUL-terminated wide string that outlives the call; both returned handles are closed.
        unsafe {
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let ok = CreateProcessW(
                exe.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                0, // no inherited handles
                0,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            );
            if ok == 0 {
                anyhow::bail!(
                    "Explorer could not be started: {}",
                    std::io::Error::last_os_error()
                );
            }
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        Ok(())
    }

    /// Stops Start's host for this account; Windows starts it again.
    pub fn stop_start_host() {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let user = std::env::var("USERNAME").unwrap_or_default();
        let _ = std::process::Command::new("taskkill")
            .args([
                "/f",
                "/im",
                "StartMenuExperienceHost.exe",
                "/fi",
                &format!("USERNAME eq {user}"),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

#[cfg(not(windows))]
mod os {
    pub fn build() -> u32 {
        0
    }
    pub fn stop_start_host() {}
    pub fn shell_started() -> Option<std::time::SystemTime> {
        None
    }
    pub fn restart_explorer() -> anyhow::Result<()> {
        anyhow::bail!("only on Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lnk(tag: u8) -> Vec<u8> {
        let mut d = vec![0x4C, 0, 0, 0];
        d.resize(0x4C, tag);
        d
    }

    fn u16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
    }

    /// A `Favorites` entry naming `name` somewhere inside, like a shell item list does.
    fn fav(name: &str) -> Vec<u8> {
        let mut d = vec![0x3A, 0, 0x1F, 0x80, 1, 2, 3];
        d.extend(u16(name));
        d.extend([0, 0, 9, 9]);
        d
    }

    fn values(pins: &[(Vec<u8>, Vec<u8>)]) -> Vec<(String, Value)> {
        let f: Vec<&[u8]> = pins.iter().map(|p| p.0.as_slice()).collect();
        let r: Vec<&[u8]> = pins.iter().map(|p| p.1.as_slice()).collect();
        vec![
            (
                "Favorites".into(),
                json!({ "binary": to_hex(&join_favorites(&f)) }),
            ),
            (
                "FavoritesResolve".into(),
                json!({ "binary": to_hex(&join_resolve(&r)) }),
            ),
            ("FavoritesVersion".into(), json!({ "dword": 3 })),
        ]
    }

    #[test]
    fn taskband_values_split_and_join() {
        let e = vec![b"one".to_vec(), vec![], b"three".to_vec()];
        let refs: Vec<&[u8]> = e.iter().map(Vec::as_slice).collect();
        assert_eq!(split_favorites(&join_favorites(&refs)).unwrap(), e);
        assert_eq!(split_favorites(&[0xFF]).unwrap(), Vec::<Vec<u8>>::new());
        for bad in [
            &[][..],
            &[0x00, 5, 0, 0, 0, 1][..],
            &[0x01, 0xFF][..],
            &[0xFF, 0xFF][..],
        ] {
            assert!(split_favorites(bad).is_none(), "{bad:?}");
        }
        let l = vec![lnk(1), lnk(2)];
        let refs: Vec<&[u8]> = l.iter().map(Vec::as_slice).collect();
        assert_eq!(split_resolve(&join_resolve(&refs)).unwrap(), l);
        assert!(split_resolve(&join_resolve(&[b"not a link"])).is_none());
    }

    #[test]
    fn taskbar_item_has_a_field_per_pin() {
        let store = "Microsoft.WindowsStore_8wekyb3d8bbwe!App";
        let pins = vec![
            (fav("File Explorer.lnk"), lnk(1)),
            (fav(store), lnk(2)),
            (fav("Gone.lnk"), lnk(3)),
        ];
        let links = vec![
            ("File Explorer.lnk".to_string(), lnk(7)),
            ("desktop.ini".to_string(), b"[.ShellClassInfo]".to_vec()),
        ];
        let v = taskbar_value(links, &values(&pins)).unwrap();
        let ids: Vec<&str> = v["order"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        assert_eq!(ids[0], "lnk:file explorer.lnk");
        assert_eq!(ids[1], format!("app:{store}"));
        assert!(ids[2].starts_with("raw:"), "{ids:?}");
        assert_eq!(
            v["pins"]["lnk:file explorer.lnk"]["link"]["name"],
            "File Explorer.lnk"
        );
        assert!(v["pins"][ids[1]].get("link").is_none());
        // Back to the same registry values and shortcut.
        let t = parse_taskbar(&v).unwrap();
        assert_eq!(t.values(), values(&pins)[..2].to_vec());
        assert_eq!(
            t.pins[0].link,
            Some(("File Explorer.lnk".to_string(), lnk(7)))
        );
        // Values Explorer didn't write in this shape, or that don't pair up, are not synced.
        assert!(taskbar_value(vec![], &values(&[])).is_none());
        let mut odd = values(&pins);
        odd[1] = (
            "FavoritesResolve".into(),
            json!({ "binary": to_hex(&join_resolve(&[&lnk(1)])) }),
        );
        assert!(taskbar_value(vec![], &odd).is_none());
        assert!(
            taskbar_value(vec![], &[("Favorites".into(), json!({ "binary": "00a4" }))]).is_none()
        );
    }

    #[test]
    fn merged_pins_follow_the_order_then_the_rest() {
        let pin = |n: &str| json!({ "fav": b64().encode(fav(n)), "resolve": b64().encode(lnk(1)) });
        // What the field merge leaves when A added y and B added z and moved z first: every pin,
        // B's order, and y (which B's order doesn't name) last.
        let v = json!({
            "pins": { "lnk:x.lnk": pin("x.lnk"), "lnk:y.lnk": pin("y.lnk"), "lnk:z.lnk": pin("z.lnk") },
            "order": ["lnk:z.lnk", "lnk:removed.lnk", "lnk:x.lnk", "lnk:z.lnk"]
        });
        let t = parse_taskbar(&v).unwrap();
        let got: Vec<Vec<u8>> = t.pins.iter().map(|p| p.fav.clone()).collect();
        assert_eq!(got, vec![fav("z.lnk"), fav("x.lnk"), fav("y.lnk")]);
    }

    #[test]
    fn received_taskbar_items_are_checked() {
        let pin = json!({ "fav": b64().encode(b"x"), "resolve": b64().encode(lnk(1)) });
        assert!(parse_taskbar(&json!({ "pins": { "a": pin }, "order": ["a"] })).is_ok());
        let with_link = |name: &str, data: &[u8]| {
            let mut p = pin.clone();
            p["link"] = json!({ "name": name, "data": b64().encode(data) });
            json!({ "pins": { "a": p } })
        };
        assert!(parse_taskbar(&with_link("a.lnk", &lnk(1))).is_ok());
        for bad in [
            with_link("..\\evil.lnk", &lnk(1)),
            with_link("a.exe", &lnk(1)),
            with_link("a.lnk", b"MZ not a link"),
            json!({ "pins": { "a": { "fav": b64().encode(b"x"), "resolve": b64().encode(b"MZ") } } }),
            json!({ "pins": { "a": { "fav": "", "resolve": b64().encode(lnk(1)) } } }),
            json!({ "pins": { "a": { "resolve": b64().encode(lnk(1)) } } }),
            json!({ "pins": {} }),
            json!({ "links": [] }),
        ] {
            assert!(parse_taskbar(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn start_pins_only_within_a_release_family() {
        assert_eq!(family(19045), None);
        assert_eq!(family(26100), family(26200));
        assert_ne!(family(22631), family(26100));
        assert_eq!(start_key(26300).as_deref(), Some("start|b26300"));
    }

    #[test]
    fn writes_the_pin_folder_and_start_file() {
        let root = std::env::temp_dir().join(format!("mydm-shell-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let s = ShellLayout {
            appdata: Some(root.join("roaming")),
            localappdata: Some(root.join("local")),
            backup: root.join("backup"),
            build: 26100,
            live: false,
        };
        let dir = s.pin_dir().unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Old.lnk"), lnk(9)).unwrap();
        std::fs::write(dir.join("desktop.ini"), b"x").unwrap();
        let pin = |name: &str, d: Vec<u8>| Pin {
            fav: fav(name),
            resolve: lnk(1),
            link: Some((name.to_string(), d)),
        };
        let store = Pin {
            fav: fav("Some.App_x!App"),
            resolve: lnk(2),
            link: None,
        };
        s.write_taskbar(&Taskbar {
            pins: vec![pin("New.lnk", lnk(1)), store.clone()],
        })
        .unwrap();
        assert_eq!(s.links(), vec![("New.lnk".to_string(), lnk(1))]);
        // Changed pins leave the marker for the tray's Apply now.
        assert!(root.join("taskbar-apply").exists());
        assert!(dir.join("desktop.ini").exists());
        assert_eq!(std::fs::read(s.backup.join("Old.lnk")).unwrap(), lnk(9));
        // The backup is kept from the first write only.
        s.write_taskbar(&Taskbar {
            pins: vec![pin("Other.lnk", lnk(2)), store],
        })
        .unwrap();
        assert!(!s.backup.join("New.lnk").exists());

        // Start pins: written only where Start has a folder, previous file kept.
        let file = s.start_file().unwrap();
        s.write_start(b"new").unwrap();
        assert!(!file.exists());
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"old").unwrap();
        s.write_start(b"new").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        assert_eq!(
            std::fs::read(file.with_file_name("start2.bin.mydm-bak")).unwrap(),
            b"old"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore = "reads this PC's taskbar and Start pins"]
    fn reads_this_pcs_pins() {
        let s = ShellLayout::from_os(std::env::temp_dir().join("unused"));
        let mut local = Default::default();
        let mut cx = Context {
            platform: "windows",
            setting: &Value::Null,
            local: &mut local,
        };
        let e = s.read(&mut cx).unwrap();
        for x in &e {
            println!("{} {}", x.key, x.value.to_string().len());
        }
        let t = e.iter().find(|x| x.key == TASKBAR).expect("taskbar item");
        println!("{}", t.value["order"]);
        // Read and written back, the values are what Windows holds now.
        let now = super::super::apps::registry::read(TASKBAND, &[]).unwrap();
        for (n, v) in parse_taskbar(&t.value).unwrap().values() {
            assert_eq!(
                now.iter().find(|(m, _)| *m == n).map(|x| &x.1),
                Some(&v),
                "{n}"
            );
        }
    }
}
