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
//! nobody else wrote it) and a Plymouth script theme `mydm` (logo, background colour, disk
//! password prompt) chosen in `plymouthd.conf`, with the initramfs rebuilt.
//!
//! Everything changed is recorded, so dropping the setting (or a part of it) puts back what was
//! there before.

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

const DCONF_PROFILE: &str = "/etc/dconf/profile/user";
const DCONF_DB: &str = "/etc/dconf/db/local.d/60-mydm-branding";
const DCONF_LOCKS: &str = "/etc/dconf/db/local.d/locks/60-mydm-branding";
const LIGHTDM_DIR: &str = "/etc/lightdm";
const LIGHTDM_CONF: &str = "/etc/lightdm/lightdm-gtk-greeter.conf.d/60-mydm-branding.conf";
const KDE_LOCK: &str = "/etc/xdg/kscreenlockerrc";
const PLYMOUTH_THEMES: &str = "/usr/share/plymouth/themes";
const PLYMOUTH_THEME: &str = "/usr/share/plymouth/themes/mydm";
const PLYMOUTHD_CONF: &str = "/etc/plymouth/plymouthd.conf";
const MARK: &str = "# Managed by the MyDM agent (desktop.branding@1)";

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
    crate::names::beside_agent(crate::names::TRAY_EXE, crate::names::OLD_TRAY_EXE)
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
    let mut reg: Vec<Value> = vec![];
    let mut user: Vec<Value> = vec![];
    let mut machine: Vec<Value> = vec![];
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
            user.push(gpo(USER_SYSTEM, "Wallpaper", "string", json!(path)));
            user.push(gpo(USER_SYSTEM, "WallpaperStyle", "string", json!(style)));
            if lock {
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
            let edition = sys
                .reg_get(EDITION_KEY, "EditionID")
                .ok()
                .flatten()
                .map(|v| match v {
                    crate::sys::RegValue::String(s) => s,
                    _ => String::new(),
                })
                .unwrap_or_default();
            let device_wide = edition.starts_with("Enterprise") || edition.starts_with("Education");
            if !device_wide {
                r.notes.push(
                    "lock screen: this edition has no device-wide lock screen picture, so the MyDM tray sets it for each user at sign-in and puts it back when changed".into(),
                );
            }
            machine.push(gpo(
                MACHINE_PERSONALIZATION,
                "LockScreenImage",
                "string",
                json!(path),
            ));
            // "Prevent changing lock screen" also stops the tray from setting the user's
            // picture, so it is used only where the device-wide policy shows the image.
            if lock && device_wide {
                machine.push(gpo(
                    MACHINE_PERSONALIZATION,
                    "NoChangingLockScreen",
                    "dword",
                    json!(1),
                ));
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
    r.drop_old(sys, prev);
    r.finish(record)
}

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

fn linux(sys: &dyn Sys, v: &Value, prev: Option<&Value>) -> Applied {
    let mut r = Round::default();
    let lock = v["prevent_changes"].as_bool().unwrap_or(true);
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
                if alternatives && !initramfs_has_framebuffer(sys) {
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
    if uses_alternatives(sys)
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
}
