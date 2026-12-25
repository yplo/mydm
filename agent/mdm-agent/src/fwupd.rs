// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Talking to fwupd on Linux (docs/design/linux-firmware-updates-fwupd.md): the inventory section
//! `firmware`, installing one file, fwupd's own sources, and the book of what this agent wrote.
//!
//! `fwupdmgr` is run directly, never through a shell. fwupd's signature, version and power checks
//! are never lowered: no option that forces, allows older versions or skips them is ever passed.

use crate::sys::{Output, Sys};
use mdm_core::fwupd::{parse_devices, Device, Section, UpdateState};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub use mdm_core::fwupd::SECTION;

const TOOL: &str = "fwupdmgr";
const TOOL_PATHS: &[&str] = &["/usr/bin/fwupdmgr", "/usr/local/bin/fwupdmgr"];
/// `fwupdmgr`: there was nothing to do.
const NOTHING_TO_DO: i32 = 2;

/// The devices read last in this process, so only firmware that fits this PC is downloaded.
static LAST: Mutex<Option<Vec<Device>>> = Mutex::new(None);

pub fn last_read() -> Option<Vec<Device>> {
    LAST.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Tests that read or set the devices read last hold this, so they don't race.
#[cfg(test)]
pub static TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub fn set_last_read(d: Option<Vec<Device>>) {
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = d;
}

pub fn installed(sys: &dyn Sys) -> bool {
    sys.platform() == Platform::Linux && TOOL_PATHS.iter().any(|p| sys.path_exists(Path::new(p)))
}

fn run(sys: &dyn Sys, args: &[&str]) -> Result<Output, String> {
    sys.run_env(TOOL, args, &[("LC_ALL", "C.UTF-8")])
        .map_err(|e| format!("fwupdmgr couldn't be started: {e}"))
}

/// The last line fwupd wrote, which is its reason.
fn reason(o: &Output) -> String {
    o.stderr
        .lines()
        .chain(o.stdout.lines())
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .map(|l| l.chars().filter(|c| !c.is_control()).take(300).collect())
        .unwrap_or_else(|| format!("fwupdmgr ended with {}", o.code))
}

/// Every device fwupd lists. An error is "not reported", never "no firmware".
pub fn read(sys: &dyn Sys) -> Result<Vec<Device>, String> {
    let o = run(sys, &["get-devices", "--json"])?;
    let devices = match o.code {
        0 => parse_devices(&o.stdout)?,
        NOTHING_TO_DO => vec![],
        _ => return Err(reason(&o)),
    };
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(devices.clone());
    Ok(devices)
}

/// The inventory section; `None` off Linux.
pub fn section(sys: &dyn Sys) -> Option<Section> {
    if sys.platform() != Platform::Linux {
        return None;
    }
    if !installed(sys) {
        return Some(Section {
            reason: Some("fwupd is not installed".into()),
            ..Default::default()
        });
    }
    Some(match read(sys) {
        Ok(devices) => Section {
            answered: true,
            reason: None,
            devices,
        },
        Err(e) => Section {
            reason: Some(e),
            ..Default::default()
        },
    })
}

/// Read the devices once per process when the policy has firmware.
pub fn ensure_read(sys: &dyn Sys, merged: &mdm_core::policy::MergedPolicy) {
    let wants = merged
        .settings
        .iter()
        .any(|m| m.setting.type_name() == mdm_core::fwupd::TYPE_NAME);
    if wants && last_read().is_none() && installed(sys) {
        let _ = read(sys);
    }
}

/// Install one file on the devices it is for. `back`: to an older version, which fwupd refuses
/// unless it is told so.
pub fn install(sys: &dyn Sys, file: &str, back: bool) -> Result<(), String> {
    let mut args = vec!["local-install", file, "--no-reboot-check", "--assume-yes"];
    if back {
        args.push("--allow-older");
    }
    let o = run(sys, &args)?;
    match o.code {
        0 => Ok(()),
        _ => Err(reason(&o)),
    }
}

/// Whether fwupd was told to accept firmware nobody it trusts has signed.
pub fn accepts_unsigned(sys: &dyn Sys) -> bool {
    // `daemon.conf` until fwupd 1.9.
    ["/etc/fwupd/fwupd.conf", "/etc/fwupd/daemon.conf"]
        .iter()
        .filter_map(|p| sys.read_string(Path::new(p)).ok().flatten())
        .any(|t| {
            t.lines().any(|l| {
                let l: String = l.split_whitespace().collect();
                l.eq_ignore_ascii_case("OnlyTrusted=false")
            })
        })
}

/// fwupd's own download sources that are on, by ID.
pub fn enabled_remotes(sys: &dyn Sys) -> Result<Vec<String>, String> {
    let o = run(sys, &["get-remotes", "--json"])?;
    if o.code != 0 {
        return Err(reason(&o));
    }
    let v: Value =
        serde_json::from_str(&o.stdout).map_err(|e| format!("unexpected answer: {e}"))?;
    let list = v["Remotes"]
        .as_array()
        .ok_or("unexpected answer: no list of remotes")?;
    let on = |r: &Value| match &r["Enabled"] {
        Value::Bool(b) => *b,
        Value::String(s) => s == "true",
        Value::Number(n) => n.as_u64() == Some(1),
        _ => false,
    };
    // Folders on the device itself (`local`, `directory`) bring nothing in.
    let download = |r: &Value| r["Kind"].as_str().is_none_or(|k| k == "download");
    Ok(list
        .iter()
        .filter(|r| on(r) && download(r))
        .filter_map(|r| r["Id"].as_str())
        .filter(|id| {
            !id.starts_with('-')
                && id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        })
        .map(str::to_string)
        .collect())
}

pub fn set_remote(sys: &dyn Sys, id: &str, on: bool) -> Result<(), String> {
    let verb = if on {
        "enable-remote"
    } else {
        "disable-remote"
    };
    // `--json` keeps it from asking whether to download the list now.
    let o = run(sys, &[verb, id, "--json"])?;
    match o.code {
        0 => Ok(()),
        _ => Err(reason(&o)),
    }
}

// ---- the book ----

/// How far an installation got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Written down before fwupd starts: still there afterwards means it was interrupted.
    Writing,
    /// fwupd took it; the new version shows after the restart.
    Restart,
    Done,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Attempt {
    pub stage: Stage,
    pub name: String,
    pub from: String,
    pub to: String,
    /// Start time of the system it was written in.
    #[serde(default)]
    pub boot: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Attempts by [`mdm_core::fwupd::Item::attempt_key`].
pub type Book = BTreeMap<String, Attempt>;

fn book_path() -> PathBuf {
    crate::state::machine_dir().join("firmware.json")
}

pub fn load(sys: &dyn Sys) -> Book {
    sys.read(&book_path())
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn save(sys: &dyn Sys, b: &Book) -> Result<(), String> {
    let data = serde_json::to_vec(b).map_err(|e| e.to_string())?;
    sys.write(&book_path(), &data, 0o600)
        .map_err(|e| format!("couldn't write down the installation: {e}"))
}

/// Whether firmware this agent installed waits for a restart of the running system.
pub fn restart_waits(sys: &dyn Sys) -> bool {
    restart_waits_in(&load(sys), sys.boot_time())
}

pub fn restart_waits_in(book: &Book, boot: Option<u64>) -> bool {
    book.values()
        .any(|a| a.stage == Stage::Restart && a.boot == boot)
}

// ---- power ----

/// The lowest charge of the machine's own batteries; `None` without one.
pub fn battery_percent(sys: &dyn Sys) -> Option<u8> {
    let base = Path::new("/sys/class/power_supply");
    let read = |n: &str, f: &str| {
        sys.read_string(&base.join(n).join(f))
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
    };
    sys.list_subdirs(base)
        .ok()?
        .iter()
        .filter(|n| read(n, "type").as_deref() == Some("Battery"))
        .filter(|n| read(n, "scope").as_deref() != Some("Device"))
        .filter_map(|n| read(n, "capacity")?.parse().ok())
        .min()
}

/// What a device's last result says, in words.
pub fn last_error(d: &Device) -> Option<String> {
    let l = d.last.as_ref()?;
    (l.state == UpdateState::Failed).then(|| {
        l.error
            .clone()
            .unwrap_or_else(|| "fwupd reports a failure".into())
    })
}
