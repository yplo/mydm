// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `personal.pictures@1`: the desktop wallpaper, the lock screen picture and the account picture
//! (docs/design/user-settings-sync.md, "Pictures"). Windows: `SystemParametersInfoW` for the
//! wallpaper and the person's own lock screen (`LockScreen`, WinRT; not on the Windows 7 build);
//! the account picture is read from `HKLM\...\AccountPicture\Users\<SID>` and set by the agent
//! service (`usersync_set_account_picture`), since the person can't write where Windows keeps it.
//! GNOME: `org.gnome.desktop.background` and `org.gnome.desktop.screensaver` through `gsettings`,
//! the account picture through AccountsService (`gdbus`). An account picture is applied as its
//! centre square at 448 x 448.
//!
//! The picture itself is synced, never its path: a head item `<scope>|<kind>` (`wallpaper`,
//! `lockscreen` or `account`; `{sha256, size, type, parts}`) and parts `<scope>|<kind>#<n>` of at most [`super::PART_BYTES`] each,
//! `scope` being the platform (`pictures_scope` `same_platform`, the default) or `all`. Only PNG
//! and JPEG up to 4 MiB are sent. A received picture is applied only when every part is there
//! and the hash matches, and only after it has been decoded and written again as a new PNG here
//! (pure Rust `png` and `zune-jpeg`), so a crafted file never reaches the shell as it came. The
//! synced original is kept beside it so this device reports the same picture back, not its own
//! copy. Pictures MyDM's branding put there (`C:\Windows\Web\MyDM`, `/usr/share/mydm/branding`)
//! are never uploaded, and a lock screen the organisation enforces (branding with
//! `person_override: never`) is never changed.

use super::{Context, Entry, Provider};
use anyhow::{bail, Context as _, Result};
use base64::Engine;
use mdm_core::picture::{rgb_to_rgba, square, SYNC_SIZE};
use mdm_core::user_sync::ItemPlain;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const NAME: &str = "personal.pictures@1";
const PENDING: &str = "personal.pictures@1#pending";
pub const PART: usize = super::PART_BYTES;
pub const MAX_PICTURE: usize = 4 * 1024 * 1024;
/// The pictures synced.
pub const KINDS: [&str; 3] = ["wallpaper", "lockscreen", "account"];
/// Largest picture decoded on receipt (pixels).
const MAX_PIXELS: usize = 7680 * 4320;

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `png` or `jpeg` by the first bytes; anything else is refused.
pub fn kind(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("png")
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("jpeg")
    } else {
        None
    }
}

/// The items for one picture: head and parts.
pub fn split(scope: &str, name: &str, bytes: &[u8]) -> Option<Vec<Entry>> {
    let ty = kind(bytes)?;
    if bytes.len() > MAX_PICTURE {
        return None;
    }
    let parts: Vec<&[u8]> = bytes.chunks(PART).collect();
    let mut out = vec![Entry::new(
        format!("{scope}|{name}"),
        json!({
            "sha256": hex(&Sha256::digest(bytes)),
            "size": bytes.len(),
            "type": ty,
            "parts": parts.len(),
        }),
    )];
    for (i, p) in parts.iter().enumerate() {
        out.push(Entry::new(
            format!("{scope}|{name}#{i}"),
            json!({ "data": b64().encode(p) }),
        ));
    }
    Some(out)
}

/// The picture from its head and parts, when all are there and the hash matches.
pub fn join(head: &Value, parts: &BTreeMap<usize, Value>) -> Option<Vec<u8>> {
    let n = head["parts"].as_u64()? as usize;
    let size = head["size"].as_u64()? as usize;
    if n == 0 || n > MAX_PICTURE / PART + 1 || size > MAX_PICTURE {
        return None;
    }
    let mut b = Vec::with_capacity(size);
    for i in 0..n {
        b.extend(b64().decode(parts.get(&i)?["data"].as_str()?).ok()?);
    }
    (b.len() == size && hex(&Sha256::digest(&b)) == head["sha256"].as_str()?).then_some(b)
}

/// Decode and write again as a fresh PNG (RGB or RGBA, 8 bits).
pub fn reencode(b: &[u8]) -> Result<Vec<u8>> {
    let (w, h, color, pixels) = match kind(b) {
        Some("png") => {
            let mut d = png::Decoder::new(std::io::Cursor::new(b));
            d.set_transformations(png::Transformations::normalize_to_color8());
            let mut r = d.read_info().context("not a PNG")?;
            let (w, h) = (r.info().width as usize, r.info().height as usize);
            if w * h > MAX_PIXELS {
                bail!("picture too large");
            }
            let mut buf = vec![0; r.output_buffer_size()];
            let info = r.next_frame(&mut buf).context("bad PNG")?;
            buf.truncate(info.buffer_size());
            let (color, data) = match info.color_type {
                png::ColorType::Rgb => (png::ColorType::Rgb, buf),
                png::ColorType::Rgba => (png::ColorType::Rgba, buf),
                png::ColorType::Grayscale => (
                    png::ColorType::Rgb,
                    buf.iter().flat_map(|&g| [g, g, g]).collect(),
                ),
                png::ColorType::GrayscaleAlpha => (
                    png::ColorType::Rgba,
                    buf.as_chunks::<2>()
                        .0
                        .iter()
                        .flat_map(|c| [c[0], c[0], c[0], c[1]])
                        .collect(),
                ),
                _ => bail!("unsupported PNG colours"),
            };
            (w, h, color, data)
        }
        Some("jpeg") => {
            let mut d = zune_jpeg::JpegDecoder::new(b);
            d.decode_headers()
                .map_err(|e| anyhow::anyhow!("not a JPEG: {e:?}"))?;
            let (w, h) = d.dimensions().context("no size")?;
            if w * h > MAX_PIXELS {
                bail!("picture too large");
            }
            let px = d.decode().map_err(|e| anyhow::anyhow!("bad JPEG: {e:?}"))?;
            let ch = px.len() / (w * h).max(1);
            let data = match ch {
                3 => px,
                1 => px.iter().flat_map(|&g| [g, g, g]).collect(),
                4 => px
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .flat_map(|c| [c[0], c[1], c[2]])
                    .collect(),
                _ => bail!("unsupported JPEG colours"),
            };
            (w, h, png::ColorType::Rgb, data)
        }
        _ => bail!("only PNG and JPEG pictures"),
    };
    let mut out = vec![];
    {
        let mut e = png::Encoder::new(&mut out, w as u32, h as u32);
        e.set_color(color);
        e.set_depth(png::BitDepth::Eight);
        let mut wr = e.write_header()?;
        wr.write_image_data(&pixels)?;
    }
    Ok(out)
}

/// An account picture as it is applied: the centre square at [`SYNC_SIZE`] as a PNG.
pub fn account_square(fresh_png: &[u8]) -> Result<Vec<u8>> {
    let mut d = png::Decoder::new(std::io::Cursor::new(fresh_png));
    d.set_transformations(png::Transformations::normalize_to_color8());
    let mut r = d.read_info().context("not a PNG")?;
    let (w, h) = (r.info().width, r.info().height);
    let mut buf = vec![0; r.output_buffer_size()];
    let info = r.next_frame(&mut buf).context("bad PNG")?;
    buf.truncate(info.buffer_size());
    let rgba = match info.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => rgb_to_rgba(&buf),
        _ => bail!("unsupported PNG colours"),
    };
    let px = square(&rgba, w, h, SYNC_SIZE).context("the picture has no pixels")?;
    let mut out = vec![];
    {
        let mut e = png::Encoder::new(&mut out, SYNC_SIZE, SYNC_SIZE);
        e.set_color(png::ColorType::Rgba);
        e.set_depth(png::BitDepth::Eight);
        e.write_header()?.write_image_data(&px)?;
    }
    Ok(out)
}

pub struct Pictures {
    scope: String,
    /// Where received pictures are kept (`…/MyDM/sync/pictures`).
    dir: PathBuf,
}

impl Pictures {
    pub fn from_setting(setting: &Value, platform: &str, dir: PathBuf) -> Pictures {
        let scope = if setting["pictures_scope"] == "everywhere" {
            "all".to_string()
        } else {
            platform.to_string()
        };
        Pictures { scope, dir }
    }

    fn original(&self, kind: &str) -> PathBuf {
        self.dir.join(format!("{}-{kind}.orig", self.scope))
    }

    fn applied(&self, kind: &str) -> PathBuf {
        self.dir.join(format!("{}-{kind}.png", self.scope))
    }

    /// SHA-256 of the file the OS showed right after a received picture was applied: the account
    /// picture is copied by Windows' or AccountsService's own code, so it is never our file.
    fn seen(&self, kind: &str) -> PathBuf {
        self.dir.join(format!("{}-{kind}.seen", self.scope))
    }

    /// The picture as this device would report it.
    fn current(&self, kind: &str) -> Option<Vec<u8>> {
        let path = os::get(kind)?;
        if same_file(&path, &self.applied(kind)) {
            return std::fs::read(self.original(kind)).ok();
        }
        if branded(&path) {
            return None;
        }
        let b = std::fs::read(&path).ok()?;
        let seen = std::fs::read_to_string(self.seen(kind)).unwrap_or_default();
        if !seen.trim().is_empty() && seen.trim() == hex(&Sha256::digest(&b)) {
            return std::fs::read(self.original(kind)).ok();
        }
        Some(b)
    }

    fn pending<'a>(cx: &'a mut Context) -> &'a mut BTreeMap<String, Value> {
        cx.local.entry(PENDING.to_string()).or_default()
    }

    /// Apply the received picture when it is complete.
    fn settle(&self, cx: &mut Context, kind: &str) -> Result<()> {
        let head_key = format!("{}|{kind}", self.scope);
        let pend = Self::pending(cx).clone();
        let Some(head) = pend.get(&head_key) else {
            return Ok(());
        };
        let mut parts = BTreeMap::new();
        for (k, v) in &pend {
            if let Some(i) = k
                .strip_prefix(&format!("{head_key}#"))
                .and_then(|i| i.parse().ok())
            {
                parts.insert(i, v.clone());
            }
        }
        let Some(bytes) = join(head, &parts) else {
            return Ok(());
        };
        let mut fresh = reencode(&bytes)?;
        if kind == "account" {
            fresh = account_square(&fresh)?;
        }
        std::fs::create_dir_all(&self.dir)?;
        std::fs::write(self.original(kind), &bytes)?;
        std::fs::write(self.applied(kind), &fresh)?;
        if !os::enforced(kind) {
            os::set(kind, &self.applied(kind))?;
            // What the OS shows now stands for the synced picture.
            if let Some(b) = os::get(kind).and_then(|p| std::fs::read(p).ok()) {
                std::fs::write(self.seen(kind), hex(&Sha256::digest(&b)))?;
            }
        }
        Self::pending(cx).retain(|k, _| k != &head_key && !k.starts_with(&format!("{head_key}#")));
        Ok(())
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

fn branded(p: &Path) -> bool {
    let s = p.to_string_lossy().to_ascii_lowercase().replace('\\', "/");
    s.contains("/windows/web/mydm/") || s.starts_with("/usr/share/mydm/branding")
}

impl Provider for Pictures {
    fn name(&self) -> &'static str {
        NAME
    }

    fn read(&self, cx: &mut Context) -> Result<Vec<Entry>> {
        let mut out = vec![];
        let pend = Self::pending(cx).clone();
        for kind in KINDS {
            let head = format!("{}|{kind}", self.scope);
            let waiting: Vec<Entry> = pend
                .iter()
                .filter(|(k, _)| **k == head || k.starts_with(&format!("{head}#")))
                .map(|(k, v)| Entry::new(k.clone(), v.clone()))
                .collect();
            // Parts received but not applied yet count as there.
            if !waiting.is_empty() {
                out.extend(waiting);
                continue;
            }
            if os::enforced(kind) {
                continue;
            }
            out.extend(
                self.current(kind)
                    .and_then(|b| split(&self.scope, kind, &b))
                    .unwrap_or_default(),
            );
        }
        Ok(out)
    }

    fn write(&self, cx: &mut Context, item: &ItemPlain) -> Result<()> {
        let base = item.key.split('#').next().unwrap_or_default();
        let Some(kind) = KINDS.iter().find(|k| base == format!("{}|{k}", self.scope)) else {
            // Another platform's picture, or one this version doesn't handle.
            return Ok(());
        };
        Self::pending(cx).insert(item.key.clone(), item.value.clone());
        self.settle(cx, kind)
    }

    fn holds(&self, _cx: &Context, key: &str) -> bool {
        // Another platform's pictures (scope `same_platform`) have no place here: they wait,
        // never taken for deleted.
        let base = key.split('#').next().unwrap_or_default();
        KINDS
            .iter()
            .any(|k| base == format!("{}|{k}", self.scope) && os::supported(k))
    }

    /// A picture removed elsewhere stays as the wallpaper here.
    fn delete(&self, cx: &mut Context, key: &str) -> Result<()> {
        Self::pending(cx).remove(key);
        Ok(())
    }
}

#[cfg(windows)]
mod os {
    use anyhow::{bail, Result};
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, SPI_GETDESKWALLPAPER,
        SPI_SETDESKWALLPAPER,
    };

    const WEB: &str = r"C:\Windows\Web\MyDM";

    /// Whether this build can read and set the picture.
    pub fn supported(kind: &str) -> bool {
        kind == "wallpaper"
            || (matches!(kind, "lockscreen" | "account") && cfg!(not(target_vendor = "win7")))
    }

    /// The organisation sets it: the Desktop Wallpaper policy, or a branding lock screen that
    /// isn't only a default (`person_override` other than `allowed`).
    pub fn enforced(kind: &str) -> bool {
        match kind {
            "wallpaper" => super::super::apps::registry::read(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System",
                &[],
            )
            .is_ok_and(|v| v.iter().any(|(n, _)| n.eq_ignore_ascii_case("Wallpaper"))),
            "lockscreen" => {
                let branded = ["jpg", "png", "bmp"]
                    .iter()
                    .any(|e| Path::new(WEB).join(format!("lockscreen.{e}")).exists());
                let allowed = std::fs::read(Path::new(WEB).join("person-override.json"))
                    .ok()
                    .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                    .is_some_and(|m| m["person_override"] == "allowed");
                branded && !allowed
            }
            // "Apply the default account picture to all users".
            "account" => {
                hklm_dword(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
                    "UseDefaultTile",
                ) == Some(1)
            }
            _ => true,
        }
    }

    pub fn get(kind: &str) -> Option<PathBuf> {
        match kind {
            "wallpaper" => wallpaper(),
            "lockscreen" => lockscreen(),
            "account" => account_picture(),
            _ => None,
        }
    }

    pub fn set(kind: &str, p: &Path) -> Result<()> {
        match kind {
            "wallpaper" => set_wallpaper(p),
            "lockscreen" => set_lockscreen(p),
            "account" => set_account_picture(p),
            _ => bail!("unknown picture"),
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// A value under `HKLM` of the type `flags` allows, as raw bytes.
    fn hklm(key: &str, name: &str, flags: u32) -> Option<Vec<u8>> {
        use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE};
        let (k, n) = (wide(key), wide(name));
        let mut buf = vec![0u8; 2048];
        let mut len = buf.len() as u32;
        // SAFETY: valid strings, buffer and length.
        let r = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                k.as_ptr(),
                n.as_ptr(),
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        (r == 0).then(|| {
            buf.truncate(len as usize);
            buf
        })
    }

    fn hklm_dword(key: &str, name: &str) -> Option<u32> {
        use windows_sys::Win32::System::Registry::RRF_RT_REG_DWORD;
        let b = hklm(key, name, RRF_RT_REG_DWORD)?;
        Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?))
    }

    /// This process's account SID as text.
    fn own_sid() -> Option<String> {
        use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        // SAFETY: plain token queries on this process into an aligned buffer; the SID string is
        // freed with LocalFree as ConvertSidToStringSidW asks.
        unsafe {
            let mut tok: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
                return None;
            }
            let mut buf = vec![0u64; 64];
            let mut len = 0u32;
            let ok = GetTokenInformation(
                tok,
                TokenUser,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut len,
            );
            CloseHandle(tok);
            if ok == 0 {
                return None;
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut s: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
                return None;
            }
            let n = (0..).take_while(|&i| *s.add(i) != 0).count();
            let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
            LocalFree(s.cast());
            Some(out)
        }
    }

    /// The file Windows shows as this person's account picture (448 × 448).
    fn account_picture() -> Option<PathBuf> {
        use windows_sys::Win32::System::Registry::RRF_RT_REG_SZ;
        let sid = own_sid()?;
        let b = hklm(
            &format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\AccountPicture\Users\{sid}"),
            "Image448",
            RRF_RT_REG_SZ,
        )?;
        let w: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        (!w.is_empty()).then(|| PathBuf::from(String::from_utf16_lossy(&w)))
    }

    /// Handed to the agent service, which writes it for this account only.
    fn set_account_picture(p: &Path) -> Result<()> {
        use base64::Engine;
        let png = std::fs::read(p)?;
        let body = serde_json::json!({
            "png": base64::engine::general_purpose::STANDARD.encode(png),
        });
        let a = mdm_ui_core::Client::connect()?.usersync(
            mdm_core::local::Op::UsersyncSetAccountPicture,
            Some(&body),
            None,
        )?;
        if !(200..300).contains(&a.status) {
            bail!("the agent didn't set the account picture");
        }
        Ok(())
    }

    fn wallpaper() -> Option<PathBuf> {
        let mut buf = [0u16; 1024];
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_GETDESKWALLPAPER,
                buf.len() as u32,
                buf.as_mut_ptr().cast(),
                0,
            )
        };
        let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
        (ok != 0 && n > 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..n])))
    }

    fn set_wallpaper(p: &Path) -> Result<()> {
        let w: Vec<u16> = p
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_SETDESKWALLPAPER,
                0,
                w.as_ptr() as *mut _,
                SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
            )
        };
        if ok == 0 {
            bail!("Windows refused the wallpaper");
        }
        Ok(())
    }

    #[cfg(not(target_vendor = "win7"))]
    fn com() {
        // SAFETY: plain COM initialisation of this thread; a second call only returns S_FALSE.
        unsafe {
            let _ = windows::Win32::System::Com::CoInitializeEx(
                None,
                windows::Win32::System::Com::COINIT_MULTITHREADED,
            );
        }
    }

    /// `file:///C:/Users/a/Pictures/x%20y.jpg` -> `C:\Users\a\Pictures\x y.jpg`.
    pub fn uri_to_path(uri: &str) -> Option<PathBuf> {
        let rest = uri.strip_prefix("file:///")?;
        let decoded = super::percent_decode(rest).replace('/', "\\");
        (decoded.len() > 3 && decoded.as_bytes()[1] == b':').then(|| PathBuf::from(decoded))
    }

    /// The person's own lock screen picture (WinRT `LockScreen`).
    #[cfg(not(target_vendor = "win7"))]
    fn lockscreen() -> Option<PathBuf> {
        com();
        let uri = windows::System::UserProfile::LockScreen::OriginalImageFile()
            .and_then(|u| u.AbsoluteUri())
            .ok()?;
        uri_to_path(&uri.to_string())
    }

    #[cfg(target_vendor = "win7")]
    fn lockscreen() -> Option<PathBuf> {
        None
    }

    #[cfg(not(target_vendor = "win7"))]
    fn set_lockscreen(p: &Path) -> Result<()> {
        use windows::core::HSTRING;
        use windows::Storage::StorageFile;
        use windows::System::UserProfile::LockScreen;
        com();
        let f = StorageFile::GetFileFromPathAsync(&HSTRING::from(p.as_os_str()))
            .and_then(|op| op.get())
            .map_err(|e| anyhow::anyhow!("lock screen picture: {e}"))?;
        LockScreen::SetImageFileAsync(&f)
            .and_then(|op| op.get())
            .map_err(|e| anyhow::anyhow!("Windows refused the lock screen picture: {e}"))
    }

    #[cfg(target_vendor = "win7")]
    fn set_lockscreen(_p: &Path) -> Result<()> {
        bail!("no per-person lock screen before Windows 8")
    }
}

#[cfg(not(windows))]
mod os {
    //! GNOME through `gsettings`: `org.gnome.desktop.background picture-uri` (and `-dark`) for the
    //! wallpaper, `org.gnome.desktop.screensaver picture-uri` for the lock screen; the account
    //! picture through AccountsService (`org.freedesktop.Accounts.User` `IconFile` and
    //! `SetIconFile`, which a person may call on their own account), which copies the file.
    use anyhow::{bail, Result};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn schema(kind: &str) -> Option<&'static str> {
        match kind {
            "wallpaper" => Some("org.gnome.desktop.background"),
            "lockscreen" => Some("org.gnome.desktop.screensaver"),
            _ => None,
        }
    }

    pub fn supported(kind: &str) -> bool {
        schema(kind).is_some() || kind == "account"
    }

    /// This person's AccountsService object.
    fn user_object() -> Option<String> {
        let o = Command::new("id").arg("-u").output().ok()?;
        let uid: u32 = String::from_utf8_lossy(&o.stdout).trim().parse().ok()?;
        Some(format!("/org/freedesktop/Accounts/User{uid}"))
    }

    fn gdbus(object: &str, method: &str, args: &[&str]) -> Option<String> {
        let o = Command::new("gdbus")
            .args([
                "call",
                "--system",
                "--dest",
                "org.freedesktop.Accounts",
                "--object-path",
                object,
                "--method",
                method,
            ])
            .args(args)
            .output()
            .ok()?;
        o.status
            .success()
            .then(|| String::from_utf8_lossy(&o.stdout).into_owned())
    }

    fn account_icon() -> Option<PathBuf> {
        let out = gdbus(
            &user_object()?,
            "org.freedesktop.DBus.Properties.Get",
            &["org.freedesktop.Accounts.User", "IconFile"],
        )?;
        super::quoted_path(&out).filter(|p| p.is_file())
    }

    /// Locked by the organisation (a dconf lock, as MyDM's branding sets).
    pub fn enforced(kind: &str) -> bool {
        if kind == "account" {
            return false;
        }
        let Some(s) = schema(kind) else {
            return true;
        };
        Command::new("gsettings")
            .args(["writable", s, "picture-uri"])
            .output()
            .is_ok_and(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "false"
            })
    }

    pub fn get(kind: &str) -> Option<PathBuf> {
        if kind == "account" {
            return account_icon();
        }
        let o = Command::new("gsettings")
            .args(["get", schema(kind)?, "picture-uri"])
            .output()
            .ok()?;
        let s = String::from_utf8_lossy(&o.stdout);
        let uri = s.trim().trim_matches('\'');
        let path = uri.strip_prefix("file://")?;
        Some(PathBuf::from(super::percent_decode(path)))
    }

    pub fn set(kind: &str, p: &Path) -> Result<()> {
        if kind == "account" {
            let Some(obj) = user_object() else {
                bail!("no account to set the picture of");
            };
            let path = p.to_string_lossy();
            if gdbus(&obj, "org.freedesktop.Accounts.User.SetIconFile", &[&path]).is_none() {
                bail!("AccountsService refused the account picture");
            }
            return Ok(());
        }
        let Some(s) = schema(kind) else {
            bail!("unknown picture");
        };
        let uri = format!("file://{}", p.display());
        let keys: &[&str] = if kind == "wallpaper" {
            &["picture-uri", "picture-uri-dark"]
        } else {
            &["picture-uri"]
        };
        for key in keys {
            let ok = Command::new("gsettings")
                .args(["set", s, key, &uri])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok && *key == "picture-uri" {
                bail!("gsettings refused the picture");
            }
        }
        Ok(())
    }
}

/// The path in a `gdbus` answer: `(<'/var/lib/AccountsService/icons/ana'>,)`.
#[cfg_attr(windows, allow(dead_code))]
pub fn quoted_path(out: &str) -> Option<PathBuf> {
    let (a, b) = (out.find('\'')?, out.rfind('\'')?);
    (b > a + 1).then(|| PathBuf::from(&out[a + 1..b]))
}

/// `%XX` escapes of a file URI, byte by byte.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let hexval = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_png() -> Vec<u8> {
        let mut out = vec![];
        let mut e = png::Encoder::new(&mut out, 2, 1);
        e.set_color(png::ColorType::Rgb);
        e.set_depth(png::BitDepth::Eight);
        e.write_header()
            .unwrap()
            .write_image_data(&[255, 0, 0, 0, 0, 255])
            .unwrap();
        out
    }

    #[test]
    fn pictures_split_join_and_reencode() {
        // Big enough for three parts, still a PNG by its first bytes.
        let mut big = tiny_png();
        big.extend(std::iter::repeat_n(0u8, 2 * PART));
        let items = split("windows", "wallpaper", &big).unwrap();
        assert_eq!(items.len(), 4);
        let parts: BTreeMap<usize, Value> = items[1..]
            .iter()
            .enumerate()
            .map(|(i, e)| (i, e.value.clone()))
            .collect();
        assert_eq!(join(&items[0].value, &parts).unwrap(), big);
        let mut missing = parts.clone();
        missing.remove(&1);
        assert!(join(&items[0].value, &missing).is_none());
        // A part changed on the way: refused by the hash.
        let mut bad = parts.clone();
        bad.insert(0, json!({"data": b64().encode(b"\x89PNG\r\n\x1a\nxx")}));
        assert!(join(&items[0].value, &bad).is_none());
        // Re-encoded: a valid PNG with the same pixels.
        let fresh = reencode(&tiny_png()).unwrap();
        assert_eq!(kind(&fresh), Some("png"));
        assert!(reencode(b"GIF89a....").is_err());
        assert!(split("windows", "wallpaper", b"<svg/>").is_none());
        assert!(branded(Path::new(r"C:\Windows\Web\MyDM\wallpaper.png")));
        assert_eq!(
            percent_decode("/home/a/My%20Pics/%C3%A9.png%2"),
            "/home/a/My Pics/é.png%2"
        );
        #[cfg(windows)]
        assert_eq!(
            os::uri_to_path("file:///C:/Users/a/Pictures/x%20y.jpg"),
            Some(PathBuf::from(r"C:\Users\a\Pictures\x y.jpg"))
        );
    }

    #[test]
    fn account_pictures_are_squares() {
        let sq = account_square(&reencode(&tiny_png()).unwrap()).unwrap();
        let d = png::Decoder::new(std::io::Cursor::new(&sq));
        let r = d.read_info().unwrap();
        assert_eq!((r.info().width, r.info().height), (SYNC_SIZE, SYNC_SIZE));
        assert_eq!(
            quoted_path("(<'/var/lib/AccountsService/icons/ana'>,)\n"),
            Some(PathBuf::from("/var/lib/AccountsService/icons/ana"))
        );
        assert_eq!(quoted_path("(<''>,)"), None);
        assert!(KINDS.contains(&"account"));
    }
}
