// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.branding@1`: the organisation's images on Windows and Linux (PLAN.md, "Branding
//! images"): desktop wallpaper, lock screen, a Windows screensaver, a Linux boot splash and the
//! Windows "About" logo and support details. Images come from the content store by SHA-256
//! (`crate::content` caches every `image`/`logo` object), are checked by their first bytes and
//! copied to a folder every user can read: `C:\Windows\Web\MyDM` or `/usr/share/mydm/branding`.
//!
//! Windows: the wallpaper and screensaver are user policy in the local `Registry.pol` for all
//! users (the Desktop Wallpaper and screensaver policies, every edition), the lock screen the
//! Enterprise/Education policy for the device plus the user's own lock screen, which the tray sets
//! from `lockscreen.<ext>` (the Personalization CSP's registry values give a black lock screen
//! outside a real MDM enrollment), the logo and support details the OEM information key. The screensaver is the tray program copied as
//! `MyDM.scr`, which shows `screensaver.<ext>` from its own folder. The boot logo comes from the
//! firmware (BGRT) and is never touched: reported, not failed.
//!
//! Linux: GNOME, Cinnamon and MATE through a system dconf database (with locks when users mustn't
//! change it), the LightDM GTK greeter, KDE's lock screen (`/etc/xdg/kscreenlockerrc`, only when
//! nobody else wrote it), KDE's wallpaper through an autostart entry that asks Plasma for it at
//! sign-in (Plasma keeps it per person), and a Plymouth script theme `mydm` (logo, background colour, disk
//! password prompt) chosen in `plymouthd.conf`, with the initramfs rebuilt.
//!
//! Everything changed is recorded, so dropping the setting (or a part of it) puts back what was
//! there before.
//!
//! `person_override` (docs/design/user-settings-sync.md, "Pictures"): `never` (default, and what
//! older agents do) keeps the wallpaper and lock screen enforced; `allowed` makes them a default.
//! Windows then gets no wallpaper or lock screen policy: the tray sets both once per user for each
//! new picture and leaves the person's own choice alone. Linux writes the dconf defaults without
//! locks. Either way `person-override.json` beside the pictures says which applies, for the tray
//! and the settings sync client (which never syncs over an enforced picture). Logos, the boot
//! logo and the screensaver stay enforced.

use super::{conf, group_policy, registry::Registry, Applied, Plugin};
use crate::sys::Sys;
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::Path;

pub struct Branding;

pub const WIN_DIR: &str = r"C:\Windows\Web\MyDM";
pub const LINUX_DIR: &str = "/usr/share/mydm/branding";

const EDITION_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const OEM: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OEMInformation";
const USER_SYSTEM: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\System";
const USER_ACTIVE_DESKTOP: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Policies\ActiveDesktop";
const USER_DESKTOP: &str = r"Software\Policies\Microsoft\Windows\Control Panel\Desktop";
const MACHINE_PERSONALIZATION: &str = r"Software\Policies\Microsoft\Windows\Personalization";
/// Windows 7's sign-in screen background: the "Always use custom logon background" policy and the
/// file it reads (a JPEG under 256 KB).
const MACHINE_SYSTEM: &str = r"Software\Policies\Microsoft\Windows\System";
const WIN7_LOGON_JPG: &str = r"C:\Windows\System32\oobe\info\backgrounds\backgroundDefault.jpg";
/// Screens for which Windows 7 looks for a sign-in background of their own (`background<w>x<h>.jpg`)
/// before it stretches `backgroundDefault.jpg`. Left out: 1360x768, as good as the usual 16:9.
const WIN7_LOGON_SHAPES: [(u32, u32); 11] = [
    (1024, 768),
    (1280, 960),
    (1600, 1200),
    (1280, 1024),
    (1280, 768),
    (1440, 900),
    (1920, 1200),
    (768, 1280),
    (960, 1280),
    (1024, 1280),
    (900, 1440),
];
/// Windows 8, the first build with a lock screen.
const WINDOWS_8: u32 = 9200;
/// Windows 10, the first build whose Pro edition the tray's per-user lock screen works on.
const WINDOWS_10: u32 = 10240;

const DCONF_PROFILE: &str = "/etc/dconf/profile/user";
const DCONF_DB: &str = "/etc/dconf/db/local.d/60-mydm-branding";
const DCONF_LOCKS: &str = "/etc/dconf/db/local.d/locks/60-mydm-branding";
const LIGHTDM_DIR: &str = "/etc/lightdm";
const LIGHTDM_CONF: &str = "/etc/lightdm/lightdm-gtk-greeter.conf.d/60-mydm-branding.conf";
const KDE_LOCK: &str = "/etc/xdg/kscreenlockerrc";
/// Plasma's own tool for the wallpaper; it needs the person's running desktop.
const KDE_TOOL: &str = "/usr/bin/plasma-apply-wallpaperimage";
const KDE_AUTOSTART: &str = "/etc/xdg/autostart/mydm-wallpaper.desktop";
const KDE_SCRIPT: &str = "/usr/share/mydm/branding/kde-wallpaper.sh";
const PLYMOUTH_THEMES: &str = "/usr/share/plymouth/themes";
const PLYMOUTH_THEME: &str = "/usr/share/plymouth/themes/mydm";
const PLYMOUTHD_CONF: &str = "/etc/plymouth/plymouthd.conf";
const MARK: &str = "# Managed by the MyDM agent (desktop.branding@1)";
/// Which pictures the person may replace, for the tray and `mydm-sync` (in the picture folder).
pub const PERSON_FILE: &str = "person-override.json";

/// True when the policy makes the wallpaper and lock screen only a default.
pub fn person_may_override(v: &Value) -> bool {
    v["person_override"].as_str() == Some("allowed")
}

/// The content of `person-override.json`: the mode and the pictures placed this round.
pub fn person_file(
    allowed: bool,
    wallpaper: Option<(&str, &str, &str)>,
    lock_screen: Option<(&str, &str)>,
) -> String {
    let mut o = json!({
        "format": "branding_person@1",
        "person_override": if allowed { "allowed" } else { "never" },
    });
    if let Some((path, style, sha)) = wallpaper {
        o["wallpaper"] = json!({"path": path, "style": style, "sha256": sha});
    }
    if let Some((path, sha)) = lock_screen {
        o["lock_screen"] = json!({"path": path, "sha256": sha});
    }
    o.to_string()
}

/// Image format from its first bytes, as the file extension to give it.
pub fn sniff(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("png")
    } else if b.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("jpg")
    } else if b.starts_with(b"BM") && b.len() > 54 {
        Some("bmp")
    } else {
        None
    }
}

/// What one round found, part by part.
#[derive(Default)]
struct Round {
    changed: bool,
    errors: Vec<String>,
    pending: Vec<String>,
    notes: Vec<String>,
    /// Image files placed this round (full paths).
    files: Vec<String>,
}

impl Round {
    /// Copy the cached image of `part` into `dir` as `<stem>.<ext>`; `None` (with the reason
    /// noted) when it isn't usable yet.
    fn place(
        &mut self,
        sys: &dyn Sys,
        image: &Value,
        part: &str,
        dir: &str,
        stem: &str,
        formats: &[&str],
    ) -> Option<String> {
        let Some(local) = image["local_path"].as_str() else {
            self.pending
                .push(format!("{part}: waiting for the image to download"));
            return None;
        };
        let data = match sys.read(Path::new(local)) {
            Ok(Some(d)) => d,
            Ok(None) => {
                self.pending
                    .push(format!("{part}: waiting for the image to download"));
                return None;
            }
            Err(e) => {
                self.errors.push(format!("{part}: {e}"));
                return None;
            }
        };
        let Some(ext) = sniff(&data).filter(|e| formats.contains(e)) else {
            self.errors.push(format!(
                "{part}: the image must be {}",
                formats
                    .iter()
                    .map(|f| f.to_uppercase().replace("JPG", "JPEG"))
                    .collect::<Vec<_>>()
                    .join(" or ")
            ));
            return None;
        };
        let sep = if dir.contains('\\') { '\\' } else { '/' };
        let path = format!("{dir}{sep}{stem}.{ext}");
        self.file(sys, &path, &data, part)
    }

    /// Write a whole file the agent owns when it differs.
    fn file(&mut self, sys: &dyn Sys, path: &str, data: &[u8], part: &str) -> Option<String> {
        match sys.read(Path::new(path)) {
            Ok(Some(cur)) if cur == data => {}
            _ => {
                if let Err(e) = sys.write(Path::new(path), data, 0o644) {
                    self.errors.push(format!("{part}: writing {path}: {e}"));
                    return None;
                }
                self.changed = true;
            }
        }
        self.files.push(path.to_string());
        Some(path.to_string())
    }

    /// Remove files an earlier round placed and this one didn't.
    fn drop_old(&mut self, sys: &dyn Sys, prev: Option<&Value>) {
        for f in prev
            .and_then(|p| p["files"].as_array())
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !self.files.iter().any(|x| x == f) {
                match sys.remove(Path::new(f)) {
                    Ok(()) => self.changed = true,
                    Err(e) => {
                        self.errors.push(format!("removing {f}: {e}"));
                        self.files.push(f.to_string());
                    }
                }
            }
        }
    }

    fn finish(self, mut record: Value) -> Applied {
        record["files"] = json!(self.files);
        let mut detail: Vec<String> = vec![];
        detail.extend(self.errors.iter().cloned());
        detail.extend(self.pending.iter().cloned());
        detail.extend(self.notes.iter().cloned());
        let state = if !self.errors.is_empty() {
            SettingState::Failed
        } else if !self.pending.is_empty() {
            SettingState::Pending
        } else if self.changed {
            SettingState::Applied
        } else {
            SettingState::Compliant
        };
        Applied {
            state,
            detail: (!detail.is_empty()).then(|| detail.join("; ")),
            record: Some(record),
        }
    }
}

fn part<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v.get(name).filter(|p| p.is_object())
}

impl Plugin for Branding {
    fn name(&self) -> &'static str {
        "desktop.branding"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        if sys.platform() == Platform::Windows {
            windows(sys, id, value, prev)
        } else {
            linux(sys, value, prev)
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let mut errors = vec![];
        if sys.platform() == Platform::Windows {
            if let Err(e) = Registry.remove(sys, &record["reg"]) {
                errors.push(e);
            }
            for (machine, key) in [(false, "gpo_user"), (true, "gpo_machine")] {
                let items = record[key].as_array().cloned().unwrap_or_default();
                if !items.is_empty() {
                    if let Err(e) = group_policy::remove_items(sys, machine, &items) {
                        errors.push(e);
                    }
                }
            }
        } else if let Err(e) = linux_remove(sys, record) {
            errors.push(e);
        }
        for f in record["files"].as_array().into_iter().flatten() {
            if let Some(f) = f.as_str() {
                if let Err(e) = sys.remove(Path::new(f)) {
                    errors.push(format!("removing {f}: {e}"));
                }
            }
        }
        // The folders go too once empty (rmdir leaves anything else alone).
        if sys.platform() == Platform::Windows {
            let _ = sys.run("cmd.exe", &["/c", "rmdir", WIN_DIR]);
        } else {
            let _ = sys.run("rmdir", &[LINUX_DIR, "/usr/share/mydm"]);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

// ---- Windows ----

/// The tray program, copied as the screensaver (`mydm-tray.exe` beside the agent).
fn tray_exe() -> String {
    crate::names::beside_agent(crate::names::TRAY_EXE)
}

/// Desktop Wallpaper policy's `WallpaperStyle` (Desktop.admx: 0 centre … 5 span).
fn wallpaper_style(style: &str) -> &'static str {
    match style {
        "center" => "0",
        "tile" => "1",
        "stretch" => "2",
        "fit" => "3",
        "span" => "5",
        _ => "4",
    }
}

fn gpo(key: &str, name: &str, ty: &str, data: Value) -> Value {
    json!({"key": key, "name": name, "type": ty, "data": data})
}

fn windows(sys: &dyn Sys, id: &str, v: &Value, prev: Option<&Value>) -> Applied {
    let mut r = Round::default();
    let lock = v["prevent_changes"].as_bool().unwrap_or(true);
    let allowed = person_may_override(v);
    let mut person_wallpaper: Option<(String, String, String)> = None;
    let mut person_lock: Option<(String, String)> = None;
    let mut reg: Vec<Value> = vec![];
    let mut user: Vec<Value> = vec![];
    let mut machine: Vec<Value> = vec![];
    let mut logon_sha: Option<String> = None;
    let mut wallpaper_sha: Option<String> = None;
    const PICTURES: &[&str] = &["png", "jpg", "bmp"];

    if let Some(w) = part(v, "wallpaper") {
        if let Some(path) = r.place(
            sys,
            &w["image"],
            "wallpaper",
            WIN_DIR,
            "wallpaper",
            PICTURES,
        ) {
            let style = wallpaper_style(w["style"].as_str().unwrap_or("fill"));
            // Windows 7's wallpaper policy takes only BMP and JPEG (a PNG gives a black desktop,
            // lab VM 5 Dec 2026): a JPEG copy for it.
            let mut path = path;
            if (1..WINDOWS_8).contains(&crate::winver::build(sys)) && path.ends_with(".png") {
                let jpg = format!(r"{WIN_DIR}\wallpaper-win7.jpg");
                let sha = w["image"]["sha256"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let same = prev.and_then(|p| p["wallpaper_sha"].as_str()) == Some(sha.as_str());
                if win7_jpeg(sys, &mut r, "wallpaper", &path, &jpg, 50_000_000, same) {
                    r.files.push(jpg.clone());
                    wallpaper_sha = Some(sha);
                    path = jpg;
                }
            }
            let sha = w["image"]["sha256"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            if allowed {
                // A default only: the tray sets it once per user for each new picture.
                person_wallpaper = Some((
                    path.clone(),
                    w["style"].as_str().unwrap_or("fill").to_string(),
                    sha,
                ));
            } else {
                user.push(gpo(USER_SYSTEM, "Wallpaper", "string", json!(path)));
                user.push(gpo(USER_SYSTEM, "WallpaperStyle", "string", json!(style)));
            }
            if lock && !allowed {
                user.push(gpo(
                    USER_ACTIVE_DESKTOP,
                    "NoChangingWallPaper",
                    "dword",
                    json!(1),
                ));
            }
        }
    }
    if let Some(l) = part(v, "lock_screen") {
        if let Some(path) = r.place(
            sys,
            &l["image"],
            "lock screen",
            WIN_DIR,
            "lockscreen",
            PICTURES,
        ) {
            // The device-wide picture: honoured by Enterprise and Education. The Personalization
            // CSP's registry values are not written: outside a real MDM enrollment Windows 11
            // refuses them and shows a black lock screen (lab VM, 2 Dec 2026). Every edition also
            // gets the picture per user from the tray (ui/mdm-tray/src/lockscreen.rs).
            let build = crate::winver::build(sys);
            if (1..WINDOWS_8).contains(&build) {
                // Windows 7 has no lock screen: the picture becomes the sign-in screen's background.
                let sha = l["image"]["sha256"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                if windows7_logon(sys, &mut r, &path, &sha, prev) {
                    machine.push(gpo(MACHINE_SYSTEM, "UseOEMBackground", "dword", json!(1)));
                    logon_sha = Some(sha);
                }
            } else {
                let edition = sys
                    .reg_get(EDITION_KEY, "EditionID")
                    .ok()
                    .flatten()
                    .map(|v| match v {
                        crate::sys::RegValue::String(s) => s,
                        _ => String::new(),
                    })
                    .unwrap_or_default();
                // Only Enterprise and Education honour it: Windows 8.1 Pro ignored it too, even
                // after a restart (lab VM, 5 Dec 2026), so there the tray sets it per user.
                let device_wide =
                    edition.starts_with("Enterprise") || edition.starts_with("Education");
                let sha = l["image"]["sha256"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                if allowed {
                    person_lock = Some((path.clone(), sha));
                }
                if !device_wide && (WINDOWS_8..WINDOWS_10).contains(&build) {
                    // The tray's per-user picture (WinRT LockScreen) isn't open to desktop
                    // programs on 8.1 either (lab VM, 5 Dec 2026).
                    r.notes.push(
                        "lock screen: Windows 8 and 8.1 take a lock screen picture only on Enterprise; this edition keeps its own".into(),
                    );
                } else if allowed {
                    r.notes.push(
                        "lock screen: a default the person may change; the MyDM tray sets it once for each user".into(),
                    );
                } else if !device_wide {
                    r.notes.push(
                    "lock screen: this edition has no device-wide lock screen picture, so the MyDM tray sets it for each user at sign-in and puts it back when changed".into(),
                );
                }
                if !allowed {
                    machine.push(gpo(
                        MACHINE_PERSONALIZATION,
                        "LockScreenImage",
                        "string",
                        json!(path),
                    ));
                }
                // "Prevent changing lock screen" also stops the tray from setting the user's
                // picture, so it is used only where the device-wide policy shows the image.
                if lock && device_wide && !allowed {
                    machine.push(gpo(
                        MACHINE_PERSONALIZATION,
                        "NoChangingLockScreen",
                        "dword",
                        json!(1),
                    ));
                }
            }
        }
    }
    if let Some(s) = part(v, "screensaver") {
        let image = r.place(
            sys,
            &s["image"],
            "screensaver",
            WIN_DIR,
            "screensaver",
            PICTURES,
        );
        let tray = tray_exe();
        let scr = match sys.read(Path::new(&tray)) {
            Ok(Some(exe)) => r.file(sys, &format!(r"{WIN_DIR}\MyDM.scr"), &exe, "screensaver"),
            _ => {
                r.errors.push(format!(
                    "screensaver: needs the MyDM tray program ({tray}), which shows the image"
                ));
                None
            }
        };
        if let (Some(_), Some(scr)) = (image, scr) {
            let secs = s["idle_minutes"].as_u64().unwrap_or(10).clamp(1, 1440) * 60;
            let secure = s["require_password"].as_bool().unwrap_or(true);
            user.push(gpo(USER_DESKTOP, "ScreenSaveActive", "string", json!("1")));
            user.push(gpo(USER_DESKTOP, "SCRNSAVE.EXE", "string", json!(scr)));
            user.push(gpo(
                USER_DESKTOP,
                "ScreenSaveTimeOut",
                "string",
                json!(secs.to_string()),
            ));
            user.push(gpo(
                USER_DESKTOP,
                "ScreenSaverIsSecure",
                "string",
                json!(if secure { "1" } else { "0" }),
            ));
        }
    }
    if let Some(a) = part(v, "about") {
        if a.get("logo").is_some_and(Value::is_object) {
            if let Some(path) =
                r.place(sys, &a["logo"], "about logo", WIN_DIR, "oem-logo", &["bmp"])
            {
                reg.push(json!({"key": OEM, "name": "Logo", "type": "string", "data": path}));
            }
        }
        for (field, name) in [
            ("organization", "Manufacturer"),
            ("support_url", "SupportURL"),
            ("support_phone", "SupportPhone"),
            ("support_hours", "SupportHours"),
        ] {
            if let Some(text) = a[field].as_str().filter(|s| !s.is_empty()) {
                reg.push(json!({"key": OEM, "name": name, "type": "string", "data": text}));
            }
        }
    }
    if part(v, "boot_logo").is_some() {
        r.notes.push(
            "boot logo: Windows shows the PC firmware's logo, which an MDM can't change".into(),
        );
    }

    // Registry values (OEM information), with what they replaced.
    let a = Registry.apply(sys, id, &json!({"values": reg}), prev.map(|p| &p["reg"]));
    r.changed |= a.state == SettingState::Applied;
    if a.state == SettingState::Failed {
        r.errors.extend(a.detail);
    }
    let mut record = json!({"reg": a.record.unwrap_or(json!({"items": []}))});
    if let Some(sha) = logon_sha {
        record["logon_sha"] = json!(sha);
    }
    if let Some(sha) = wallpaper_sha {
        record["wallpaper_sha"] = json!(sha);
    }
    // Group policy for all users and for the machine.
    for (machine_scope, want, key) in [(false, &user, "gpo_user"), (true, &machine, "gpo_machine")]
    {
        let entries: Vec<_> = want
            .iter()
            .filter_map(|w| group_policy::wanted(w).ok())
            .collect();
        let held = prev
            .and_then(|p| p[key].as_array().cloned())
            .unwrap_or_default();
        if entries.is_empty() && held.is_empty() {
            record[key] = json!([]);
            continue;
        }
        let (items, res) = group_policy::apply_entries(sys, machine_scope, &entries, &held);
        match res {
            Ok(c) => r.changed |= c,
            Err(e) => r.errors.push(e),
        }
        record[key] = json!(items);
    }
    if r.changed && !user.is_empty() {
        r.notes.push(
            "the wallpaper and screensaver apply at the next sign-in or policy refresh".into(),
        );
    }
    if part(v, "wallpaper").is_some() || part(v, "lock_screen").is_some() {
        let text = person_file(
            allowed,
            person_wallpaper
                .as_ref()
                .map(|(p, s, h)| (p.as_str(), s.as_str(), h.as_str())),
            person_lock.as_ref().map(|(p, h)| (p.as_str(), h.as_str())),
        );
        r.file(
            sys,
            &format!(r"{WIN_DIR}\{PERSON_FILE}"),
            text.as_bytes(),
            "branding",
        );
    }
    r.drop_old(sys, prev);
    r.finish(record)
}

/// Windows 7: the lock screen picture as the sign-in screen's background. Windows reads only a
/// JPEG under 256 KB from `oobe\info\backgrounds`, so the picture is scaled to at most 1920 x 1200
/// and saved as JPEG at falling quality until it fits (PowerShell with .NET's System.Drawing,
/// there once the first boot installed .NET Framework 4.8); converted again only when the image
/// changes (`logon_sha`). A background someone else put there (a PC vendor's) is left alone.
/// `true` when the file is in place.
fn windows7_logon(
    sys: &dyn Sys,
    r: &mut Round,
    src: &str,
    sha: &str,
    prev: Option<&Value>,
) -> bool {
    let ours = prev
        .and_then(|p| p["files"].as_array())
        .is_some_and(|f| f.iter().any(|x| x.as_str() == Some(WIN7_LOGON_JPG)));
    if !ours && sys.exists(Path::new(WIN7_LOGON_JPG)) {
        r.notes.push(
            "sign-in screen: Windows 7 already has a custom background (from the PC vendor), left as it is".into(),
        );
        return false;
    }
    let staged = format!(r"{WIN_DIR}\logon-screen.jpg");
    let same = ours && prev.and_then(|p| p["logon_sha"].as_str()) == Some(sha);
    if !win7_jpeg(sys, r, "sign-in screen", src, &staged, 250_000, same) {
        return false;
    }
    let data = match sys.read(Path::new(&staged)) {
        Ok(Some(d)) if d.len() < 256 * 1024 => d,
        _ => {
            r.errors.push("sign-in screen: the picture couldn't be made small enough (Windows 7 takes a JPEG under 256 KB)".into());
            return false;
        }
    };
    r.files.push(staged);
    r.notes.push(
        "Windows 7 has no lock screen: the picture is the sign-in screen's background".into(),
    );
    let placed = r
        .file(sys, WIN7_LOGON_JPG, &data, "sign-in screen")
        .is_some();
    if placed {
        windows7_shapes(sys, r, src, same, prev);
    }
    placed
}

/// Windows 7 stretches the default background over the whole screen, so a wide picture looks
/// squeezed on a 4:3, 5:4, 16:10 or upright one. For the sizes it knows by name it gets a copy cut
/// to that shape around the middle. Without a copy the default shows, so nothing here is an error.
fn windows7_shapes(sys: &dyn Sys, r: &mut Round, src: &str, same: bool, prev: Option<&Value>) {
    let staged = |w: u32, h: u32| format!(r"{WIN_DIR}\logon-{w}x{h}.jpg");
    let there = WIN7_LOGON_SHAPES
        .iter()
        .all(|(w, h)| sys.exists(Path::new(&staged(*w, *h))));
    if !(same && there) {
        let sizes: Vec<String> = WIN7_LOGON_SHAPES
            .iter()
            .map(|(w, h)| format!("'{w}x{h}'"))
            .collect();
        // The paths are the agent's own, without quotes.
        let script = WIN7_SHAPES_SCRIPT
            .replace("@SRC@", src)
            .replace("@DIR@", WIN_DIR)
            .replace("@SIZES@", &sizes.join(","));
        let made = sys.run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        );
        if !made.is_ok_and(|o| o.ok()) {
            r.notes.push(
                "sign-in screen: no copies cut to other screen shapes, so the picture is stretched there".into(),
            );
            return;
        }
    }
    for (w, h) in WIN7_LOGON_SHAPES {
        let from = staged(w, h);
        let to = WIN7_LOGON_JPG.replace("Default", &format!("{w}x{h}"));
        // A PC vendor's own file for this size stays.
        let ours = prev
            .and_then(|p| p["files"].as_array())
            .is_some_and(|f| f.iter().any(|x| x.as_str() == Some(to.as_str())));
        let Ok(Some(data)) = sys.read(Path::new(&from)) else {
            continue;
        };
        r.files.push(from);
        if data.len() < 256 * 1024 && (ours || !sys.exists(Path::new(&to))) {
            r.file(sys, &to, &data, "sign-in screen");
        }
    }
}

/// Windows 7: `src` as a JPEG at `dst` (scaled to at most 1920 x 1200, under `max` bytes),
/// made again unless `same` (the image is unchanged) and `dst` is there. `false` with the
/// reason noted when it couldn't be made.
fn win7_jpeg(
    sys: &dyn Sys,
    r: &mut Round,
    part: &str,
    src: &str,
    dst: &str,
    max: u64,
    same: bool,
) -> bool {
    if same && matches!(sys.read(Path::new(dst)), Ok(Some(_))) {
        return true;
    }
    // The paths are the agent's own (C:\Windows\Web\MyDM\...), without quotes.
    let script = WIN7_LOGON_SCRIPT
        .replace("@SRC@", src)
        .replace("@DST@", dst)
        .replace("@MAX@", &max.to_string());
    match sys.run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    ) {
        Ok(o) if o.ok() => true,
        Ok(o) => {
            r.errors.push(format!(
                "{part}: converting the picture to JPEG failed: {}",
                o.stderr.trim()
            ));
            false
        }
        Err(e) => {
            r.errors.push(format!("{part}: {e}"));
            false
        }
    }
}

/// Scale and save as JPEG under `@MAX@` bytes; `@SRC@` and `@DST@` are filled in.
const WIN7_LOGON_SCRIPT: &str = "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.Drawing;     $src = [Drawing.Image]::FromFile('@SRC@');     $k = [Math]::Min(1.0, [Math]::Min(1920 / $src.Width, 1200 / $src.Height));     $w = [int]($src.Width * $k); $h = [int]($src.Height * $k);     $b = New-Object Drawing.Bitmap $w, $h; $g = [Drawing.Graphics]::FromImage($b);     $g.InterpolationMode = 'HighQualityBicubic'; $g.DrawImage($src, 0, 0, $w, $h); $g.Dispose(); $src.Dispose();     $c = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object { $_.MimeType -eq 'image/jpeg' };     foreach ($q in 90, 80, 70, 60, 50, 40, 30) {       $p = New-Object Drawing.Imaging.EncoderParameters 1;       $p.Param[0] = New-Object Drawing.Imaging.EncoderParameter ([Drawing.Imaging.Encoder]::Quality), ([long]$q);       $b.Save('@DST@', $c, $p); if ((Get-Item '@DST@').Length -lt @MAX@) { break } };     $b.Dispose()";

/// One copy per size of `@SIZES@`, filled by the middle of the picture, under 250,000 bytes.
const WIN7_SHAPES_SCRIPT: &str = "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.Drawing; \
    $src = [Drawing.Image]::FromFile('@SRC@'); \
    $c = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object { $_.MimeType -eq 'image/jpeg' }; \
    foreach ($s in @SIZES@) { \
      $w, $h = $s.Split('x') | ForEach-Object { [int]$_ }; \
      $k = [Math]::Max($w / $src.Width, $h / $src.Height); \
      $sw = $src.Width * $k; $sh = $src.Height * $k; \
      $b = New-Object Drawing.Bitmap $w, $h; $g = [Drawing.Graphics]::FromImage($b); \
      $g.InterpolationMode = 'HighQualityBicubic'; \
      $g.DrawImage($src, [single](($w - $sw) / 2), [single](($h - $sh) / 2), [single]$sw, [single]$sh); $g.Dispose(); \
      $f = '@DIR@\\logon-' + $s + '.jpg'; \
      foreach ($q in 90, 80, 70, 60, 50, 40, 30) { \
        $p = New-Object Drawing.Imaging.EncoderParameters 1; \
        $p.Param[0] = New-Object Drawing.Imaging.EncoderParameter ([Drawing.Imaging.Encoder]::Quality), ([long]$q); \
        $b.Save($f, $c, $p); if ((Get-Item $f).Length -lt 250000) { break } }; \
      $b.Dispose() }; \
    $src.Dispose()";

// ---- Linux ----

/// GNOME/Cinnamon `picture-options` (MATE uses the same words).
fn picture_options(style: &str) -> &'static str {
    match style {
        "fit" => "scaled",
        "stretch" => "stretched",
        "center" => "centered",
        "tile" => "wallpaper",
        "span" => "spanned",
        _ => "zoom",
    }
}

/// The dconf keyfile and its locks for the wallpaper and lock screen images.
pub fn dconf_files(
    wallpaper: Option<(&str, &str)>,
    lock_screen: Option<&str>,
    lock: bool,
) -> (String, String) {
    let mut db = format!("{MARK}\n");
    let mut locks = String::new();
    let mut key = |db: &mut String, path: &str, items: &[(&str, String)]| {
        *db += &format!("\n[{path}]\n");
        for (k, v) in items {
            *db += &format!("{k}={v}\n");
            locks += &format!("/{path}/{k}\n");
        }
    };
    if let Some((file, style)) = wallpaper {
        let uri = format!("'file://{file}'");
        let opt = format!("'{}'", picture_options(style));
        key(
            &mut db,
            "org/gnome/desktop/background",
            &[
                ("picture-uri", uri.clone()),
                ("picture-uri-dark", uri.clone()),
                ("picture-options", opt.clone()),
            ],
        );
        key(
            &mut db,
            "org/cinnamon/desktop/background",
            &[("picture-uri", uri), ("picture-options", opt.clone())],
        );
        key(
            &mut db,
            "org/mate/desktop/background",
            &[
                ("picture-filename", format!("'{file}'")),
                ("picture-options", opt),
            ],
        );
    }
    if let Some(file) = lock_screen {
        key(
            &mut db,
            "org/gnome/desktop/screensaver",
            &[
                ("picture-uri", format!("'file://{file}'")),
                ("picture-options", "'zoom'".into()),
            ],
        );
    }
    (db, if lock { locks } else { String::new() })
}

/// `plymouthd.conf` with `Theme=` in `[Daemon]` set to `theme`.
pub fn with_theme(text: &str, theme: &str) -> String {
    let mut out = vec![];
    let mut in_daemon = false;
    let mut done = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            if in_daemon && !done {
                out.push(format!("Theme={theme}"));
                done = true;
            }
            in_daemon = t.eq_ignore_ascii_case("[Daemon]");
        } else if in_daemon && t.split('=').next().map(str::trim) == Some("Theme") {
            if !done {
                out.push(format!("Theme={theme}"));
                done = true;
            }
            continue;
        }
        out.push(line.to_string());
    }
    if !done {
        if !in_daemon {
            out.push("[Daemon]".into());
        }
        out.push(format!("Theme={theme}"));
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

/// The Plymouth script theme: the logo in the middle of a plain background, the disk password
/// prompt and boot messages below it, in black or white, whichever reads on the background.
pub fn plymouth_script(background: &str) -> String {
    let hex = |i: usize| {
        u8::from_str_radix(background.get(i..i + 2).unwrap_or("00"), 16).unwrap_or(0) as f64 / 255.0
    };
    let (r, g, b) = (hex(1), hex(3), hex(5));
    let lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    let t = if lum > 0.5 { "0, 0, 0" } else { "1, 1, 1" };
    format!(
        r#"{MARK}
Window.SetBackgroundTopColor({r:.3}, {g:.3}, {b:.3});
Window.SetBackgroundBottomColor({r:.3}, {g:.3}, {b:.3});

logo.image = Image("logo.png");
max_w = Window.GetWidth() * 0.6;
if (logo.image.GetWidth() > max_w)
  logo.image = logo.image.Scale(max_w, logo.image.GetHeight() * max_w / logo.image.GetWidth());
logo.sprite = Sprite(logo.image);
logo.sprite.SetX(Window.GetX() + Window.GetWidth() / 2 - logo.image.GetWidth() / 2);
logo.sprite.SetY(Window.GetY() + Window.GetHeight() / 2 - logo.image.GetHeight() / 2);

prompt_sprite = Sprite();
bullet_sprite = Sprite();
message_sprite = Sprite();

fun show(sprite, image, y) {{
  sprite.SetImage(image);
  sprite.SetX(Window.GetX() + Window.GetWidth() / 2 - image.GetWidth() / 2);
  sprite.SetY(Window.GetY() + y);
  sprite.SetOpacity(1);
}}

fun password_callback(prompt, bullets) {{
  stars = "";
  for (index = 0; index < bullets; index++)
    stars += "*";
  show(global.prompt_sprite, Image.Text(prompt, {t}), Window.GetHeight() * 0.72);
  show(global.bullet_sprite, Image.Text(stars + " ", {t}), Window.GetHeight() * 0.72 + 32);
}}
Plymouth.SetDisplayPasswordFunction(password_callback);

fun normal_callback() {{
  global.prompt_sprite.SetOpacity(0);
  global.bullet_sprite.SetOpacity(0);
}}
Plymouth.SetDisplayNormalFunction(normal_callback);

fun message_callback(text) {{
  show(global.message_sprite, Image.Text(text, {t}), Window.GetHeight() * 0.9);
}}
Plymouth.SetMessageFunction(message_callback);
"#
    )
}

const PLYMOUTH_FILE: &str = "[Plymouth Theme]\nName=MyDM\nDescription=Organisation logo (managed by the MyDM agent)\nModuleName=script\n\n[script]\nImageDir=/usr/share/plymouth/themes/mydm\nScriptFile=/usr/share/plymouth/themes/mydm/mydm.script\n";

fn rebuild_initramfs(sys: &dyn Sys) -> Result<(), String> {
    let tool: (&str, &[&str]) = if sys.path_exists(Path::new("/usr/sbin/update-initramfs")) {
        ("update-initramfs", &["-u"])
    } else if sys.path_exists(Path::new("/usr/bin/dracut"))
        || sys.path_exists(Path::new("/usr/sbin/dracut"))
    {
        ("dracut", &["-f"])
    } else {
        return Err("no update-initramfs or dracut to rebuild the initramfs".into());
    };
    match sys.run(tool.0, tool.1) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("{}: {}", tool.0, o.text())),
        Err(e) => Err(format!("{}: {e}", tool.0)),
    }
}

/// The dconf user profile must read the system database; returns created/edited/kept.
fn dconf_profile(sys: &dyn Sys, prev_state: &str) -> Result<(String, bool), String> {
    let profile = sys
        .read_string(Path::new(DCONF_PROFILE))
        .map_err(|e| e.to_string())?;
    Ok(match profile {
        None => {
            sys.write(
                Path::new(DCONF_PROFILE),
                b"user-db:user\nsystem-db:local\n",
                0o644,
            )
            .map_err(|e| e.to_string())?;
            ("created".into(), true)
        }
        Some(p) if !p.lines().any(|l| l.trim() == "system-db:local") => {
            conf::apply_keys(
                sys,
                DCONF_PROFILE,
                &[("system-db:local".into(), String::new())],
                "",
            )
            .map_err(|e| e.to_string())?;
            ("edited".into(), true)
        }
        Some(_) => (prev_state.to_string(), false),
    })
}

fn dconf_update(sys: &dyn Sys) -> Result<(), String> {
    match sys.run("dconf", &["update"]) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("dconf update: {}", o.text())),
        Err(e) => Err(format!("dconf update: {e}")),
    }
}

fn has_dconf(sys: &dyn Sys) -> bool {
    !matches!(sys.run("dconf", &["help"]), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Runs the script as the person who signs in, on Plasma only.
const KDE_ENTRY: &str = "[Desktop Entry]
Type=Application
Name=MyDM Wallpaper
Exec=sh /usr/share/mydm/branding/kde-wallpaper.sh
OnlyShowIn=KDE;
NoDisplay=true
";

/// Sets the wallpaper at sign-in: every time, or `once` per picture where the person may choose
/// another. Plasma's tool fails until its desktop answers, so the script tries for two minutes;
/// Plasma 5 doesn't know the style option and gets the picture in its own style (filled).
fn kde_script(image: &str, style: &str, sha: &str, once: bool) -> String {
    let mode = match style {
        "stretch" => "stretch",
        "fit" => "preserveAspectFit",
        "center" => "pad",
        _ => "preserveAspectCrop",
    };
    // Only hex digits reach the script, whatever the policy says.
    let sha: String = sha.chars().filter(char::is_ascii_hexdigit).collect();
    let once = if once { "yes" } else { "no" };
    format!(
        r#"#!/bin/sh
{MARK}
picture='{image}'
sha='{sha}'
once={once}
state="${{XDG_STATE_HOME:-$HOME/.local/state}}/mydm"
if [ "$once" = yes ] && [ "$(cat "$state/kde-wallpaper" 2>/dev/null)" = "$sha" ]; then exit 0; fi
tries=0
until plasma-apply-wallpaperimage --fill-mode {mode} "$picture" >/dev/null 2>&1 ||
    plasma-apply-wallpaperimage "$picture" >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 24 ] || exit 1
    sleep 5
done
mkdir -p "$state" && printf '%s' "$sha" >"$state/kde-wallpaper"
"#
    )
}

fn linux(sys: &dyn Sys, v: &Value, prev: Option<&Value>) -> Applied {
    let mut r = Round::default();
    let allowed = person_may_override(v);
    // A default the person may change has no dconf locks.
    let lock = v["prevent_changes"].as_bool().unwrap_or(true) && !allowed;
    const PICTURES: &[&str] = &["png", "jpg"];
    let mut record = json!({
        "profile": prev.and_then(|p| p["profile"].as_str()).unwrap_or("kept"),
        "kde": prev.and_then(|p| p["kde"].as_bool()).unwrap_or(false),
        "plymouth": prev.map(|p| p["plymouth"].clone()).unwrap_or(Value::Null),
        "plymouth_refused": Value::Null,
    });
    let mut anything = false;

    let wallpaper = part(v, "wallpaper").and_then(|w| {
        r.place(
            sys,
            &w["image"],
            "wallpaper",
            LINUX_DIR,
            "wallpaper",
            PICTURES,
        )
        .map(|p| (p, w["style"].as_str().unwrap_or("fill").to_string()))
    });
    let lock_screen = part(v, "lock_screen").and_then(|l| {
        r.place(
            sys,
            &l["image"],
            "lock screen",
            LINUX_DIR,
            "lockscreen",
            PICTURES,
        )
    });

    // dconf: GNOME, Cinnamon, MATE.
    let dconf = has_dconf(sys);
    let mut dconf_changed = false;
    if dconf && (wallpaper.is_some() || lock_screen.is_some()) {
        anything = true;
        let (db, locks) = dconf_files(
            wallpaper.as_ref().map(|(p, s)| (p.as_str(), s.as_str())),
            lock_screen.as_deref(),
            lock,
        );
        match dconf_profile(sys, record["profile"].as_str().unwrap_or("kept")) {
            Ok((state, c)) => {
                record["profile"] = json!(state);
                dconf_changed |= c;
            }
            Err(e) => r.errors.push(format!("dconf profile: {e}")),
        }
        match conf::apply_file(sys, DCONF_DB, &db, 0o644) {
            Ok(c) => dconf_changed |= c,
            Err(e) => r.errors.push(format!("{DCONF_DB}: {e}")),
        }
        let locks_now = if locks.is_empty() {
            sys.read(Path::new(DCONF_LOCKS))
                .ok()
                .flatten()
                .map(|_| sys.remove(Path::new(DCONF_LOCKS)).map(|()| true))
                .unwrap_or(Ok(false))
        } else {
            conf::apply_file(sys, DCONF_LOCKS, &locks, 0o644)
        };
        match locks_now {
            Ok(c) => dconf_changed |= c,
            Err(e) => r.errors.push(format!("{DCONF_LOCKS}: {e}")),
        }
    } else if prev.is_some() && sys.read(Path::new(DCONF_DB)).ok().flatten().is_some() {
        // Both images dropped: take the database out again.
        for f in [DCONF_DB, DCONF_LOCKS] {
            if let Err(e) = sys.remove(Path::new(f)) {
                r.errors.push(format!("removing {f}: {e}"));
            }
        }
        dconf_changed = true;
    }
    if dconf_changed {
        r.changed = true;
        if let Err(e) = dconf_update(sys) {
            r.errors.push(e);
        }
    }

    if let Some((img, style)) = wallpaper
        .as_ref()
        .filter(|_| sys.path_exists(Path::new(KDE_TOOL)))
    {
        anything = true;
        let sha = v["wallpaper"]["image"]["sha256"]
            .as_str()
            .unwrap_or_default();
        let script = kde_script(img, style, sha, !lock);
        r.file(sys, KDE_SCRIPT, script.as_bytes(), "KDE wallpaper");
        r.file(sys, KDE_AUTOSTART, KDE_ENTRY.as_bytes(), "KDE wallpaper");
    }

    // LightDM GTK greeter and KDE's lock screen.
    if let Some(img) = &lock_screen {
        if sys.path_exists(Path::new(LIGHTDM_DIR)) {
            anything = true;
            let text = format!("{MARK}\n[greeter]\nbackground={img}\n");
            match conf::apply_file(sys, LIGHTDM_CONF, &text, 0o644) {
                Ok(c) => r.changed |= c,
                Err(e) => r.errors.push(format!("{LIGHTDM_CONF}: {e}")),
            }
        }
        if sys.path_exists(Path::new("/usr/bin/plasmashell")) {
            let cur = sys.read_string(Path::new(KDE_LOCK)).ok().flatten();
            if cur.as_deref().is_none_or(|c| c.starts_with(MARK)) {
                anything = true;
                let text = format!(
                    "{MARK}\n[Greeter][Wallpaper][org.kde.image][General]\nImage=file://{img}\nPreviewImage=file://{img}\n"
                );
                match conf::apply_file(sys, KDE_LOCK, &text, 0o644) {
                    Ok(c) => {
                        r.changed |= c;
                        record["kde"] = json!(true);
                    }
                    Err(e) => r.errors.push(format!("{KDE_LOCK}: {e}")),
                }
            } else {
                r.notes.push(format!(
                    "KDE lock screen: {KDE_LOCK} was written by someone else; left alone"
                ));
            }
        }
    }
    if lock_screen.is_none() {
        let _ = sys.remove(Path::new(LIGHTDM_CONF));
        if record["kde"] == true {
            let _ = sys.remove(Path::new(KDE_LOCK));
            record["kde"] = json!(false);
        }
    }
    if (wallpaper.is_some() || lock_screen.is_some()) && !anything {
        r.notes
            .push("no GNOME, Cinnamon, MATE, LightDM or KDE desktop found".into());
    }
    if wallpaper.is_some() || lock_screen.is_some() {
        let sha = |n: &str| {
            part(v, n)
                .and_then(|p| p["image"]["sha256"].as_str())
                .unwrap_or_default()
                .to_string()
        };
        let (ws, ls) = (sha("wallpaper"), sha("lock_screen"));
        let text = person_file(
            allowed,
            wallpaper
                .as_ref()
                .map(|(p, s)| (p.as_str(), s.as_str(), ws.as_str())),
            lock_screen.as_deref().map(|p| (p, ls.as_str())),
        );
        r.file(
            sys,
            &format!("{LINUX_DIR}/{PERSON_FILE}"),
            text.as_bytes(),
            "branding",
        );
    }

    // Plymouth boot splash. Never leave a system whose initramfs no longer builds: check that
    // Plymouth can draw a script theme here first, and undo the switch if the rebuild fails.
    let image_sha = part(v, "boot_logo")
        .and_then(|b| b["image"]["sha256"].as_str())
        .unwrap_or_default()
        .to_string();
    let refused = prev
        .and_then(|p| p["plymouth_refused"].as_str())
        .filter(|s| *s == image_sha)
        .is_some();
    let missing = part(v, "boot_logo")
        .filter(|_| sys.path_exists(Path::new(PLYMOUTH_THEMES)))
        .and_then(|_| plymouth_missing(sys));
    match part(v, "boot_logo") {
        Some(_) if refused => {
            record["plymouth_refused"] = json!(image_sha);
            r.notes.push(
                "boot logo: not used, the initramfs did not build with it here (see the earlier report); publish another logo to try again".into(),
            );
        }
        Some(_) if missing.is_some() && record["plymouth"].is_null() => {
            r.notes.push(format!(
                "boot logo: not changed, this system's Plymouth can't show a graphical theme ({})",
                missing.unwrap_or_default()
            ));
        }
        Some(b) if sys.path_exists(Path::new(PLYMOUTH_THEMES)) => {
            anything = true;
            let bg = b["background"]
                .as_str()
                .filter(|c| c.len() == 7 && c.starts_with('#'))
                .unwrap_or("#000000");
            let before = r.changed;
            r.changed = false;
            if r.place(
                sys,
                &b["image"],
                "boot logo",
                PLYMOUTH_THEME,
                "logo",
                &["png"],
            )
            .is_some()
            {
                r.file(
                    sys,
                    &format!("{PLYMOUTH_THEME}/mydm.plymouth"),
                    PLYMOUTH_FILE.as_bytes(),
                    "boot logo",
                );
                r.file(
                    sys,
                    &format!("{PLYMOUTH_THEME}/mydm.script"),
                    plymouth_script(bg).as_bytes(),
                    "boot logo",
                );
                // Choose the theme, keeping the file as it was for undo.
                let cur = sys.read_string(Path::new(PLYMOUTHD_CONF)).ok().flatten();
                let alternatives = uses_alternatives(sys);
                if record["plymouth"].is_null() {
                    let alt_before = if alternatives { alternative(sys) } else { None };
                    record["plymouth"] = json!({"before": cur, "alt_before": alt_before});
                }
                // Debian and Ubuntu take the theme into the initramfs from the
                // `default.plymouth` alternative, not from plymouthd.conf.
                if alternatives && alternative(sys).as_deref() != Some(PLYMOUTH_FILE_PATH) {
                    let install = sys.run(
                        "update-alternatives",
                        &[
                            "--install",
                            ALT_LINK,
                            "default.plymouth",
                            PLYMOUTH_FILE_PATH,
                            "200",
                        ],
                    );
                    let set = sys.run(
                        "update-alternatives",
                        &["--set", "default.plymouth", PLYMOUTH_FILE_PATH],
                    );
                    match (install, set) {
                        (Ok(a), Ok(b)) if a.ok() && b.ok() => r.changed = true,
                        (Ok(a), Ok(b)) => r.errors.push(format!(
                            "boot logo: update-alternatives: {} {}",
                            a.text(),
                            b.text()
                        )),
                        (Err(e), _) | (_, Err(e)) => r
                            .errors
                            .push(format!("boot logo: update-alternatives: {e}")),
                    }
                }
                let want = with_theme(cur.as_deref().unwrap_or(""), "mydm");
                if cur.as_deref() != Some(want.as_str()) {
                    match sys.write(Path::new(PLYMOUTHD_CONF), want.as_bytes(), 0o644) {
                        Ok(()) => r.changed = true,
                        Err(e) => r.errors.push(format!("{PLYMOUTHD_CONF}: {e}")),
                    }
                }
                if r.changed {
                    if let Err(e) = rebuild_initramfs(sys) {
                        // Put the old theme back and build again, so kernel updates keep working.
                        let undo = plymouth_restore(sys, &record["plymouth"]);
                        record["plymouth"] = Value::Null;
                        record["plymouth_refused"] = json!(image_sha);
                        r.errors.push(format!(
                            "boot logo: the initramfs did not build with the theme, so the previous one is back{}: {e}",
                            undo.err().map(|u| format!(" (undo: {u})")).unwrap_or_default()
                        ));
                    }
                }
                if uses_initramfs_tools(sys) && !initramfs_has_framebuffer(sys) {
                    r.notes.push(
                        "boot logo: this initramfs leaves graphics out (no FRAMEBUFFER=y, as on servers), so Plymouth shows text; desktop installs and encrypted disks have it".into(),
                    );
                }
                let cmdline = sys.read_string(Path::new("/proc/cmdline")).ok().flatten();
                if cmdline
                    .as_deref()
                    .is_some_and(|c| !c.split_whitespace().any(|w| w == "splash"))
                {
                    r.notes.push(
                        "boot logo: installed, but the kernel command line has no `splash`, so it shows only at the disk password prompt"
                            .into(),
                    );
                }
                // Plymouth draws text only when the kernel's console includes a serial port
                // (cloud images: console=ttyS0); found on the Ubuntu 24.04 lab VM, 2 Dec 2026.
                if cmdline.as_deref().is_some_and(|c| {
                    c.split_whitespace()
                        .any(|w| w.starts_with("console=ttyS") || w.starts_with("console=ttyAMA"))
                }) {
                    r.notes.push(
                        "boot logo: the kernel command line sends the console to a serial port, so Plymouth shows text instead of the logo".into(),
                    );
                }
            }
            r.changed |= before;
        }
        Some(_) => r.notes.push("boot logo: Plymouth is not installed".into()),
        None => {
            if !record["plymouth"].is_null() {
                match plymouth_restore(sys, &record["plymouth"]) {
                    Ok(()) => {
                        record["plymouth"] = Value::Null;
                        r.changed = true;
                    }
                    Err(e) => r.errors.push(e),
                }
            }
        }
    }
    if part(v, "screensaver").is_some() {
        r.notes
            .push("screensaver: Windows only (Linux shows the lock screen image)".into());
    }
    if part(v, "about").is_some() {
        r.notes.push("about: Windows only".into());
    }
    r.drop_old(sys, prev);
    if !anything && r.errors.is_empty() && r.pending.is_empty() {
        let detail = r.notes.join("; ");
        return Applied {
            state: SettingState::Unsupported,
            detail: Some(if detail.is_empty() {
                "nothing in this setting applies to this device".into()
            } else {
                detail
            }),
            record: Some({
                record["files"] = json!(r.files);
                record
            }),
        };
    }
    r.finish(record)
}

/// Put `plymouthd.conf` back and rebuild the initramfs without the theme.
const ALT_LINK: &str = "/usr/share/plymouth/themes/default.plymouth";
const PLYMOUTH_FILE_PATH: &str = "/usr/share/plymouth/themes/mydm/mydm.plymouth";

/// Debian/Ubuntu: the initramfs hook reads the theme from the `default.plymouth` alternative.
fn uses_alternatives(sys: &dyn Sys) -> bool {
    sys.path_exists(Path::new("/usr/share/initramfs-tools/hooks/plymouth"))
}

/// initramfs-tools builds the initramfs. Ubuntu 25.10 and later use dracut by default, whose package
/// has its own `update-initramfs` (it names dracut), while Plymouth still ships its initramfs-tools
/// hook and `mkinitramfs` (initramfs-tools-core) may be installed beside it.
fn uses_initramfs_tools(sys: &dyn Sys) -> bool {
    uses_alternatives(sys)
        && !sys
            .read_string(Path::new("/usr/sbin/update-initramfs"))
            .ok()
            .flatten()
            .is_some_and(|t| t.contains("dracut"))
}

/// Plymouth's plugin folders on Debian/Ubuntu, Fedora/RHEL (64-bit) and others.
const PLYMOUTH_LIBS: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu/plymouth",
    "/usr/lib/aarch64-linux-gnu/plymouth",
    "/usr/lib/i386-linux-gnu/plymouth",
    "/usr/lib64/plymouth",
    "/usr/lib/plymouth",
];

/// What a script theme with text (the disk password prompt) needs and this system lacks: the
/// script plugin, a label plugin, and on Debian/Ubuntu fontconfig, whose `fc-cache` the initramfs
/// hook runs for graphical themes (without it the build fails: Ubuntu 24.04 server, 2 Dec 2026).
fn plymouth_missing(sys: &dyn Sys) -> Option<String> {
    let has = |f: &str| {
        PLYMOUTH_LIBS
            .iter()
            .any(|d| sys.path_exists(Path::new(&format!("{d}/{f}"))))
    };
    let mut missing = vec![];
    if !has("script.so") {
        missing.push("the script plugin");
    }
    if !has("label-pango.so") && !has("label-freetype.so") && !has("label.so") {
        missing.push("a label plugin (plymouth-label)");
    }
    if uses_initramfs_tools(sys)
        && !sys.path_exists(Path::new("/usr/bin/fc-cache"))
        && !sys.path_exists(Path::new("/bin/fc-cache"))
    {
        missing.push("fontconfig");
    }
    (!missing.is_empty())
        .then(|| format!("missing {}; install plymouth-themes", missing.join(", ")))
}

/// initramfs-tools runs Plymouth's hook (graphics, themes) only with `FRAMEBUFFER=y` somewhere in
/// its configuration; desktop installs and cryptsetup set it.
fn initramfs_has_framebuffer(sys: &dyn Sys) -> bool {
    let mut files = vec!["/etc/initramfs-tools/initramfs.conf".to_string()];
    for dir in [
        "/etc/initramfs-tools/conf.d",
        "/usr/share/initramfs-tools/conf.d",
        "/usr/share/initramfs-tools/conf-hooks.d",
    ] {
        for f in sys.list_dir(Path::new(dir)).unwrap_or_default() {
            files.push(format!("{dir}/{f}"));
        }
    }
    files.iter().any(|f| {
        sys.read_string(Path::new(f))
            .ok()
            .flatten()
            .is_some_and(|t| {
                t.lines()
                    .any(|l| l.trim().eq_ignore_ascii_case("FRAMEBUFFER=y"))
            })
    })
}

/// The `default.plymouth` alternative's current value.
fn alternative(sys: &dyn Sys) -> Option<String> {
    let o = sys
        .run("update-alternatives", &["--query", "default.plymouth"])
        .ok()?;
    o.stdout
        .lines()
        .find_map(|l| l.strip_prefix("Value: "))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn plymouth_restore(sys: &dyn Sys, rec: &Value) -> Result<(), String> {
    if uses_alternatives(sys) {
        let _ = sys.run(
            "update-alternatives",
            &["--remove", "default.plymouth", PLYMOUTH_FILE_PATH],
        );
        if let Some(b) = rec["alt_before"]
            .as_str()
            .filter(|b| sys.path_exists(Path::new(b)))
        {
            let _ = sys.run("update-alternatives", &["--set", "default.plymouth", b]);
        }
    }
    match rec["before"].as_str() {
        Some(text) => sys.write(Path::new(PLYMOUTHD_CONF), text.as_bytes(), 0o644),
        None => sys.remove(Path::new(PLYMOUTHD_CONF)),
    }
    .map_err(|e| format!("{PLYMOUTHD_CONF}: {e}"))?;
    for f in ["mydm.plymouth", "mydm.script", "logo.png"] {
        let _ = sys.remove(Path::new(&format!("{PLYMOUTH_THEME}/{f}")));
    }
    let _ = sys.run("rmdir", &[PLYMOUTH_THEME]);
    rebuild_initramfs(sys).map_err(|e| format!("boot logo: {e}"))
}

fn linux_remove(sys: &dyn Sys, record: &Value) -> Result<(), String> {
    let mut errors = vec![];
    let had_db = sys.read(Path::new(DCONF_DB)).ok().flatten().is_some();
    for f in [DCONF_DB, DCONF_LOCKS, LIGHTDM_CONF] {
        if let Err(e) = sys.remove(Path::new(f)) {
            errors.push(format!("removing {f}: {e}"));
        }
    }
    if record["kde"] == true {
        let _ = sys.remove(Path::new(KDE_LOCK));
    }
    // The profile goes only when the agent made it and no other MyDM database still needs it.
    let others = sys
        .list_dir(Path::new("/etc/dconf/db/local.d"))
        .unwrap_or_default()
        .iter()
        .any(|f| f.contains("mydm"));
    if !others {
        match record["profile"].as_str() {
            Some("created") => {
                let _ = sys.remove(Path::new(DCONF_PROFILE));
            }
            Some("edited") => {
                let _ = conf::remove_keys(sys, DCONF_PROFILE);
            }
            _ => {}
        }
    }
    if had_db && has_dconf(sys) {
        if let Err(e) = dconf_update(sys) {
            errors.push(e);
        }
    }
    if !record["plymouth"].is_null() {
        if let Err(e) = plymouth_restore(sys, &record["plymouth"]) {
            errors.push(e);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{FakeSys, RegValue};

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest-of-a-png";

    fn bmp() -> Vec<u8> {
        let mut b = b"BM".to_vec();
        b.resize(120, 0);
        b
    }

    fn image(sys: &FakeSys, name: &str, data: &[u8]) -> Value {
        let path = format!("/state/content/{name}");
        sys.files
            .lock()
            .unwrap()
            .insert(std::path::PathBuf::from(&path), data.to_vec());
        json!({"sha256": "a".repeat(64), "local_path": path})
    }

    #[test]
    fn sniffs_images() {
        assert_eq!(sniff(PNG), Some("png"));
        assert_eq!(sniff(&[0xff, 0xd8, 0xff, 0xe0]), Some("jpg"));
        assert_eq!(sniff(&bmp()), Some("bmp"));
        assert_eq!(sniff(b"<svg"), None);
    }

    #[test]
    fn windows_7_gets_the_picture_as_its_sign_in_background() {
        assert!(
            !WIN7_LOGON_JPG.chars().any(char::is_control),
            "{WIN7_LOGON_JPG:?}"
        );
        assert!(WIN7_LOGON_JPG.ends_with(r"\backgrounds\backgroundDefault.jpg"));
        let sys = FakeSys::new(Platform::Windows);
        sys.reg_set(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "CurrentBuildNumber",
            &RegValue::String("7601".into()),
        )
        .unwrap();
        // The conversion's output (PowerShell isn't run by the fake).
        sys.put(&format!(r"{WIN_DIR}\logon-screen.jpg"), "jpeg-bytes");
        let shaped = |size: &str| WIN7_LOGON_JPG.replace("Default", size);
        for size in ["1280x1024", "1024x768"] {
            sys.put(&format!(r"{WIN_DIR}\logon-{size}.jpg"), size);
        }
        sys.put(&shaped("1024x768"), "vendor");
        sys.answer("powershell.exe", 0, "");
        let v = json!({"lock_screen": {"image": image(&sys, "l.png", PNG)}});
        let a = Branding.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert_eq!(sys.file(WIN7_LOGON_JPG).as_deref(), Some("jpeg-bytes"));
        assert!(a.detail.as_deref().unwrap().contains("no lock screen"));
        let square = sys.file(&shaped("1280x1024"));
        assert_eq!(square.as_deref(), Some("1280x1024"));
        let vendor = sys.file(&shaped("1024x768"));
        assert_eq!(vendor.as_deref(), Some("vendor"), "a vendor's file stays");
        let rec = a.record.unwrap();
        assert_eq!(rec["logon_sha"], json!("a".repeat(64)));
        let pol = sys
            .read(Path::new(&group_policy::pol_path(true)))
            .unwrap()
            .unwrap();
        let entries = super::super::regpol::decode(&pol).unwrap();
        assert!(entries.iter().any(|e| e.value == "UseOEMBackground"));
        assert!(!entries.iter().any(|e| e.value == "LockScreenImage"));
        // Dropped: the background goes again.
        Branding.remove(&sys, &rec).unwrap();
        assert!(sys.file(WIN7_LOGON_JPG).is_none());
        assert!(sys.file(&shaped("1280x1024")).is_none());
        assert!(sys.file(&shaped("1024x768")).is_some());

        // A PC vendor's own background stays.
        sys.put(WIN7_LOGON_JPG, "vendor");
        let a = Branding.apply(&sys, "default", &v, None);
        assert_eq!(sys.file(WIN7_LOGON_JPG).as_deref(), Some("vendor"));
        assert!(a.detail.as_deref().unwrap().contains("PC vendor"));
    }

    #[test]
    fn windows_sets_and_puts_back() {
        let sys = FakeSys::new(Platform::Windows);
        sys.put(&tray_exe(), "tray-exe");
        sys.reg_set(OEM, "Manufacturer", &RegValue::String("Contoso PCs".into()))
            .unwrap();
        let v = json!({
            "wallpaper": {"image": image(&sys, "w.png", PNG), "style": "fit"},
            "lock_screen": {"image": image(&sys, "l.png", PNG)},
            "screensaver": {"image": image(&sys, "s.png", PNG), "idle_minutes": 5},
            "about": {"logo": image(&sys, "o.bmp", &bmp()), "organization": "Example Ltd",
                      "support_url": "https://help.example"},
            "boot_logo": {"image": image(&sys, "b.png", PNG)},
        });
        let a = Branding.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(a.detail.as_deref().unwrap().contains("firmware"));
        assert_eq!(
            sys.read(Path::new(&format!(r"{WIN_DIR}\wallpaper.png")))
                .unwrap()
                .unwrap(),
            PNG
        );
        assert_eq!(
            sys.file(&format!(r"{WIN_DIR}\MyDM.scr")).unwrap(),
            "tray-exe"
        );
        assert!(sys.file(&format!(r"{WIN_DIR}\lockscreen.png")).is_some());
        assert!(a.detail.as_deref().unwrap().contains("MyDM tray sets it"));
        assert_eq!(
            sys.reg_get(OEM, "Manufacturer").unwrap(),
            Some(RegValue::String("Example Ltd".into()))
        );
        // The users' Registry.pol carries the wallpaper and screensaver policies.
        let pol = sys
            .read(Path::new(&group_policy::pol_path(false)))
            .unwrap()
            .unwrap();
        let entries = super::super::regpol::decode(&pol).unwrap();
        let find = |n: &str| entries.iter().find(|e| e.value == n).cloned().unwrap();
        assert_eq!(
            find("WallpaperStyle").data,
            super::super::regpol::string_data("3")
        );
        assert_eq!(
            find("ScreenSaveTimeOut").data,
            super::super::regpol::string_data("300")
        );
        assert!(entries.iter().any(|e| e.value == "NoChangingWallPaper"));
        // What gpupdate puts into the registry from the machine Registry.pol.
        let hklm = format!(r"HKLM\{MACHINE_PERSONALIZATION}");
        sys.reg_set(
            &hklm,
            "LockScreenImage",
            &RegValue::String(format!(r"{WIN_DIR}\lockscreen.png")),
        )
        .unwrap();
        sys.reg_set(&hklm, "NoChangingLockScreen", &RegValue::Dword(1))
            .unwrap();
        let rec = a.record.unwrap();
        let again = Branding.apply(&sys, "default", &v, Some(&rec));
        assert_eq!(again.state, SettingState::Compliant, "{:?}", again.detail);

        Branding.remove(&sys, &rec).unwrap();
        assert!(sys.file(&format!(r"{WIN_DIR}\wallpaper.png")).is_none());
        assert!(sys.file(&format!(r"{WIN_DIR}\MyDM.scr")).is_none());
        assert!(sys.file(&format!(r"{WIN_DIR}\lockscreen.png")).is_none());
        assert_eq!(
            sys.reg_get(OEM, "Manufacturer").unwrap(),
            Some(RegValue::String("Contoso PCs".into()))
        );
        let pol = sys
            .read(Path::new(&group_policy::pol_path(false)))
            .unwrap()
            .unwrap();
        assert!(super::super::regpol::decode(&pol).unwrap().is_empty());
    }

    #[test]
    fn windows_waits_for_images_and_refuses_wrong_formats() {
        let sys = FakeSys::new(Platform::Windows);
        let v = json!({
            "wallpaper": {"image": {"sha256": "a".repeat(64)}},
            "about": {"logo": image(&sys, "o.png", PNG)},
        });
        let a = Branding.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Failed);
        let d = a.detail.unwrap();
        assert!(d.contains("about logo: the image must be BMP"), "{d}");
        assert!(d.contains("wallpaper: waiting"), "{d}");
        let v = json!({"wallpaper": {"image": {"sha256": "a".repeat(64)}}});
        assert_eq!(
            Branding.apply(&sys, "default", &v, None).state,
            SettingState::Pending
        );
    }

    #[test]
    fn linux_dconf_lightdm_and_plymouth() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/lightdm/lightdm.conf", "");
        sys.put("/usr/share/plymouth/themes/spinner/spinner.plymouth", "");
        sys.put("/usr/sbin/update-initramfs", "");
        sys.put("/usr/share/initramfs-tools/hooks/plymouth", "");
        for f in ["script.so", "label-pango.so"] {
            sys.put(&format!("/usr/lib/x86_64-linux-gnu/plymouth/{f}"), "");
        }
        sys.put("/usr/bin/fc-cache", "");
        sys.answer(
            "update-alternatives --query default.plymouth",
            0,
            "Name: default.plymouth
Value: /usr/share/plymouth/themes/spinner/spinner.plymouth
",
        );
        sys.put(
            "/etc/plymouth/plymouthd.conf",
            "[Daemon]\nTheme=spinner\nShowDelay=0\n",
        );
        sys.put(
            "/proc/cmdline",
            "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro quiet console=ttyS0",
        );
        let v = json!({
            "wallpaper": {"image": image(&sys, "w.jpg", &[0xff, 0xd8, 0xff, 1]), "style": "fill"},
            "lock_screen": {"image": image(&sys, "l.png", PNG)},
            "boot_logo": {"image": image(&sys, "b.png", PNG), "background": "#f0f0f0"},
            "prevent_changes": true,
        });
        let a = Branding.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let d = a.detail.unwrap();
        assert!(
            d.contains("no `splash`") && d.contains("serial port"),
            "{d}"
        );
        let db = sys.file(DCONF_DB).unwrap();
        assert!(db.contains("picture-uri='file:///usr/share/mydm/branding/wallpaper.jpg'"));
        assert!(db.contains("[org/gnome/desktop/screensaver]"));
        assert!(sys
            .file(DCONF_LOCKS)
            .unwrap()
            .contains("/org/gnome/desktop/background/picture-uri\n"));
        assert!(sys
            .file(LIGHTDM_CONF)
            .unwrap()
            .contains("background=/usr/share/mydm/branding/lockscreen.png"));
        assert_eq!(
            sys.file(PLYMOUTHD_CONF).unwrap(),
            "[Daemon]\nTheme=mydm\nShowDelay=0\n"
        );
        assert!(sys
            .file("/usr/share/plymouth/themes/mydm/mydm.script")
            .unwrap()
            .contains("Image.Text(prompt, 0, 0, 0)"));
        assert!(sys.ran().contains(&"update-initramfs -u".to_string()));
        assert!(sys.ran().contains(&"dconf update".to_string()));
        assert!(sys.ran().contains(
            &"update-alternatives --set default.plymouth /usr/share/plymouth/themes/mydm/mydm.plymouth"
                .to_string()
        ));
        // From now on the alternative is ours.
        sys.answer(
            "update-alternatives --query default.plymouth",
            0,
            "Value: /usr/share/plymouth/themes/mydm/mydm.plymouth
",
        );
        let rec = a.record.unwrap();
        let again = Branding.apply(&sys, "default", &v, Some(&rec));
        assert_eq!(again.state, SettingState::Compliant, "{:?}", again.detail);

        // The boot logo dropped: plymouthd.conf put back, the initramfs rebuilt again.
        let mut v2 = v.clone();
        v2.as_object_mut().unwrap().remove("boot_logo");
        let runs = sys.ran().len();
        let b = Branding.apply(&sys, "default", &v2, Some(&again.record.unwrap()));
        assert_eq!(b.state, SettingState::Applied, "{:?}", b.detail);
        assert_eq!(
            sys.file(PLYMOUTHD_CONF).unwrap(),
            "[Daemon]\nTheme=spinner\nShowDelay=0\n"
        );
        assert!(sys
            .file("/usr/share/plymouth/themes/mydm/logo.png")
            .is_none());
        assert!(sys.ran()[runs..].contains(&"update-initramfs -u".to_string()));
        assert!(sys.ran()[runs..].contains(
            &"update-alternatives --set default.plymouth /usr/share/plymouth/themes/spinner/spinner.plymouth"
                .to_string()
        ));

        Branding.remove(&sys, &b.record.unwrap()).unwrap();
        assert!(sys.file(DCONF_DB).is_none() && sys.file(LIGHTDM_CONF).is_none());
        assert!(sys.file(DCONF_PROFILE).is_none());
        assert!(sys.file("/usr/share/mydm/branding/wallpaper.jpg").is_none());
    }

    #[test]
    fn kde_wallpaper_is_set_at_sign_in() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put(KDE_TOOL, "");
        let mut v = json!({"wallpaper": {"image": image(&sys, "w.png", PNG), "style": "fit"}});
        let a = Branding.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(sys.file(KDE_AUTOSTART).unwrap().contains(KDE_SCRIPT));
        let s = sys.file(KDE_SCRIPT).unwrap();
        assert!(s.contains("picture='/usr/share/mydm/branding/wallpaper.png'"));
        assert!(s.contains("--fill-mode preserveAspectFit") && s.contains("once=no"));
        let rec = a.record.unwrap();
        let again = Branding.apply(&sys, "default", &v, Some(&rec));
        assert_eq!(again.state, SettingState::Compliant, "{:?}", again.detail);

        // Only a default: once per picture, then the person's choice stays.
        v["person_override"] = json!("allowed");
        let b = Branding.apply(&sys, "default", &v, Some(&rec));
        assert!(sys.file(KDE_SCRIPT).unwrap().contains("once=yes"));

        // Dropped: nothing of it stays behind.
        let c = Branding.apply(&sys, "default", &json!({}), b.record.as_ref());
        assert!(sys.file(KDE_AUTOSTART).is_none() && sys.file(KDE_SCRIPT).is_none());
        Branding.remove(&sys, &c.record.unwrap()).unwrap();

        let s = kde_script("/x.png", "tile", "ab'; rm -rf ~ #", false);
        assert!(s.contains("sha='abf'"), "{s}");
    }

    #[test]
    fn dracut_behind_update_initramfs_needs_no_fc_cache() {
        // Ubuntu 26.04: dracut's update-initramfs, with initramfs-tools-core beside it.
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/share/initramfs-tools/hooks/plymouth", "");
        sys.put("/usr/sbin/mkinitramfs", "");
        sys.put("/usr/bin/dracut", "");
        sys.put("/usr/share/plymouth/themes/spinner/spinner.plymouth", "");
        for f in ["script.so", "label-pango.so"] {
            sys.put(&format!("/usr/lib/x86_64-linux-gnu/plymouth/{f}"), "");
        }
        sys.put(
            "/usr/sbin/update-initramfs",
            "#!/bin/sh
mkinitramfs -o x
",
        );
        assert!(plymouth_missing(&sys).unwrap().contains("fontconfig"));
        sys.put(
            "/usr/sbin/update-initramfs",
            "#!/bin/sh
dracut --force x
",
        );
        assert_eq!(plymouth_missing(&sys), None);
    }

    #[test]
    fn a_theme_the_initramfs_cannot_take_is_put_back() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/share/plymouth/themes/spinner/spinner.plymouth", "");
        sys.put("/usr/sbin/update-initramfs", "");
        sys.put("/usr/lib64/plymouth/script.so", "");
        sys.put("/usr/lib64/plymouth/label-freetype.so", "");
        sys.put("/etc/plymouth/plymouthd.conf", "[Daemon]\nTheme=spinner\n");
        sys.answer("update-initramfs", 127, "hook failed");
        let v = json!({"boot_logo": {"image": image(&sys, "b.png", PNG)}});
        let a = Branding.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Failed, "{:?}", a.detail);
        assert!(a.detail.unwrap().contains("previous one is back"));
        assert_eq!(
            sys.file(PLYMOUTHD_CONF).unwrap(),
            "[Daemon]\nTheme=spinner\n"
        );
        // Not tried again (each try rebuilds the initramfs twice) until the logo changes.
        let runs = sys.ran().len();
        let b = Branding.apply(&sys, "default", &v, a.record.as_ref());
        assert!(!sys.ran()[runs..]
            .iter()
            .any(|c| c.starts_with("update-initramfs")));
        assert!(b.detail.unwrap().contains("did not build"));
    }

    #[test]
    fn no_theme_where_plymouth_cannot_draw_one() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/share/plymouth/themes/text.plymouth", "");
        sys.put("/usr/share/initramfs-tools/hooks/plymouth", "");
        sys.put("/usr/lib/x86_64-linux-gnu/plymouth/script.so", "");
        let v = json!({"boot_logo": {"image": image(&sys, "b.png", PNG)}});
        let a = Branding.apply(&sys, "default", &v, None);
        let d = a.detail.unwrap();
        assert!(
            d.contains("label plugin") && d.contains("fontconfig"),
            "{d}"
        );
        assert!(
            !sys.ran().iter().any(|c| c.starts_with("update-")),
            "{:?}",
            sys.ran()
        );
        assert!(sys.file(PLYMOUTHD_CONF).is_none());
    }

    #[test]
    fn plymouthd_conf_theme() {
        assert_eq!(with_theme("", "mydm"), "[Daemon]\nTheme=mydm\n");
        assert_eq!(
            with_theme("# x\n[Daemon]\nShowDelay=5\n[Other]\nA=1\n", "mydm"),
            "# x\n[Daemon]\nShowDelay=5\nTheme=mydm\n[Other]\nA=1\n"
        );
    }

    #[test]
    fn linux_without_a_desktop_is_unsupported() {
        let sys = FakeSys::new(Platform::Linux);
        let v = json!({"screensaver": {"image": {"sha256": "a".repeat(64)}}});
        let a = Branding.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Unsupported, "{:?}", a.detail);
    }

    #[test]
    fn person_override_makes_the_pictures_a_default_on_windows() {
        let sys = FakeSys::new(Platform::Windows);
        let v = json!({
            "wallpaper": {"image": image(&sys, "w.png", PNG), "style": "fit"},
            "lock_screen": {"image": image(&sys, "l.png", PNG)},
            "person_override": "allowed",
        });
        let a = Branding.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        // No wallpaper or lock screen policy: the tray sets them once per user.
        for machine in [false, true] {
            if let Ok(Some(pol)) = sys.read(Path::new(&group_policy::pol_path(machine))) {
                let entries = super::super::regpol::decode(&pol).unwrap();
                for n in [
                    "Wallpaper",
                    "NoChangingWallPaper",
                    "LockScreenImage",
                    "NoChangingLockScreen",
                ] {
                    assert!(!entries.iter().any(|e| e.value == n), "{n}");
                }
            }
        }
        let marker: Value =
            serde_json::from_str(&sys.file(&format!(r"{WIN_DIR}\{PERSON_FILE}")).unwrap()).unwrap();
        assert_eq!(marker["person_override"], "allowed");
        assert_eq!(
            marker["wallpaper"]["path"],
            format!(r"{WIN_DIR}\wallpaper.png")
        );
        assert_eq!(marker["wallpaper"]["style"], "fit");
        assert_eq!(marker["lock_screen"]["sha256"], "a".repeat(64));
        // Back to enforced: the policies come back and the marker says so.
        let mut v2 = v.clone();
        v2["person_override"] = json!("never");
        let a2 = Branding.apply(&sys, "default", &v2, a.record.as_ref());
        assert_ne!(a2.state, SettingState::Failed, "{:?}", a2.detail);
        let pol = sys
            .read(Path::new(&group_policy::pol_path(false)))
            .unwrap()
            .unwrap();
        let entries = super::super::regpol::decode(&pol).unwrap();
        assert!(entries.iter().any(|e| e.value == "Wallpaper"));
        let marker: Value =
            serde_json::from_str(&sys.file(&format!(r"{WIN_DIR}\{PERSON_FILE}")).unwrap()).unwrap();
        assert_eq!(marker["person_override"], "never");
        assert!(marker.get("wallpaper").is_none());
        // Dropped: the marker goes with the pictures.
        Branding.remove(&sys, a2.record.as_ref().unwrap()).unwrap();
        assert!(sys.file(&format!(r"{WIN_DIR}\{PERSON_FILE}")).is_none());
    }

    #[test]
    fn person_override_leaves_dconf_unlocked_on_linux() {
        let sys = FakeSys::new(Platform::Linux);
        let v = json!({
            "wallpaper": {"image": image(&sys, "w.png", PNG)},
            "prevent_changes": true,
            "person_override": "allowed",
        });
        let a = Branding.apply(&sys, "default", &v, None);
        assert_ne!(a.state, SettingState::Failed, "{:?}", a.detail);
        assert!(sys.file(DCONF_DB).unwrap().contains("wallpaper.png"));
        assert!(sys.file(DCONF_LOCKS).is_none());
        let marker: Value =
            serde_json::from_str(&sys.file(&format!("{LINUX_DIR}/{PERSON_FILE}")).unwrap())
                .unwrap();
        assert_eq!(marker["person_override"], "allowed");
        assert_eq!(
            marker["wallpaper"]["path"],
            format!("{LINUX_DIR}/wallpaper.png")
        );
    }
}
