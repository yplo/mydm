// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.app_elevation@1` on the device (docs/design/app-elevation.md, contract §87; owner
//! approved 30 Dec 2026, risk accepted). **Security-relevant** (owner's review): a standard user
//! gets one program with an administrator token.
//!
//! - The plugin finds each named program among the files MyDM recorded when it installed the app
//!   (`app_origin`), checks it as a start would ([`facts`], `mdm_core::app_elevation::decide`), and
//!   only then sets a redirect for exactly that path: Image File Execution Options with
//!   `UseFilter`, a `MyDM-<hash>` filter key with `FilterFullPath` and `Debugger` = MyDM's launcher
//!   (`mydm-tray.exe --start-elevated`). The redirect grants nothing; a copy elsewhere isn't
//!   affected. Dropping the setting, or the app, takes it away.
//! - [`start`] (the local request `start_elevated`): the caller comes from the pipe connection
//!   (`session:<n>` and its account), never from the request; the request names only the path.
//!   Every check runs again, the folder is looked through again, and the program is started by
//!   `crate::elevate` with the person's own account, an administrator token, fewer privileges,
//!   no child programs, no arguments and a short environment. Each start and refusal becomes a
//!   device event (`app_elevation.started`, `app_elevation.refused`).

use crate::plugins::{Applied, Plugin};
use crate::sys::{RegValue, Sys};
use mdm_core::api::DeviceEvent;
use mdm_core::app_elevation::{self as ae, Elevation, Facts, Program, Refusal};
use mdm_core::policy::{MergedPolicy, SettingState};
use mdm_core::Platform;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

/// `mdm_core::app_elevation::TYPE_NAME`, spelled out for the generated plugin tables.
pub const SETTING: &str = "windows.app_elevation";
pub const IFEO: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const EVENTS: &str = "app-elevation-events.json";
const KEEP_EVENTS: usize = 200;
/// Programs larger than this aren't hashed (none of the tools comes near it).
const MAX_PROGRAM: u64 = 512 * 1024 * 1024;

pub struct AppElevation;

fn lower(p: &str) -> String {
    p.replace('/', "\\").to_lowercase()
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or_default()
}

/// The redirect's filter key name for one path: stable, so a round finds its own.
fn filter_key(path: &str) -> String {
    let h = Sha256::digest(lower(path).as_bytes());
    format!("{}-{}", ae::IFEO_FILTER, hex::encode(&h[..6]))
}

/// What the launcher is started with; Windows appends the program and its arguments.
fn debugger() -> String {
    format!(
        "\"{}\" {}",
        crate::names::beside_agent(crate::names::TRAY_EXE),
        ae::LAUNCHER_ARG
    )
}

/// The paths of the app's recorded programs with this file name, inside its install folders.
fn recorded_paths(dir: &Path, e: &Elevation, p: &Program) -> Vec<String> {
    let Some(trace) = crate::app_origin::trace_of(dir, e.mdm.app_id) else {
        return vec![];
    };
    let folders: Vec<String> = crate::app_origin::installed_of(dir, e.mdm.app_id)
        .map(|i| {
            i.folders
                .iter()
                .map(|f| format!("{}\\", lower(f)))
                .collect()
        })
        .unwrap_or_default();
    let mut out: Vec<String> = trace
        .files
        .iter()
        .filter(|f| file_name(&f.path).eq_ignore_ascii_case(&p.file))
        .filter(|f| folders.iter().any(|d| lower(&f.path).starts_with(d)))
        .map(|f| f.path.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn sha256_file(path: &str) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(path).ok()?;
    if f.metadata().ok()?.len() > MAX_PROGRAM {
        return None;
    }
    let mut h = Sha256::new();
    let mut r = std::io::BufReader::new(f);
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = r.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex::encode(h.finalize()))
}

/// Owned facts, so [`Facts`] can borrow them.
struct Found {
    installed: bool,
    recorded: Option<String>,
    now: Option<String>,
    complete: bool,
    changed: usize,
    signature: Option<(String, String)>,
    admins_only: bool,
}

/// Everything about one path of the app, looked at now (`fresh`: the folder is read again).
fn facts(sys: &dyn Sys, dir: &Path, e: &Elevation, path: &str, fresh: bool) -> Found {
    let installed = crate::app_origin::installed_of(dir, e.mdm.app_id);
    let trace = crate::app_origin::trace_of(dir, e.mdm.app_id).unwrap_or_default();
    let recorded = trace
        .files
        .iter()
        .find(|f| lower(&f.path) == lower(path))
        .map(|f| f.sha256.to_lowercase());
    let now = sha256_file(path);
    let folders = installed
        .as_ref()
        .map(|i| i.folders.clone())
        .unwrap_or_default();
    // Programs and libraries in the app's folders that the install didn't leave there.
    let (complete, changed) = if !trace.hashed || folders.is_empty() {
        (false, 0)
    } else if fresh {
        match crate::app_files::scan(&folders, &trace.now) {
            Some(found) => {
                let known: std::collections::BTreeSet<(String, String)> = trace
                    .files
                    .iter()
                    .map(|f| (lower(&f.path), f.sha256.to_lowercase()))
                    .collect();
                let n = found
                    .iter()
                    .filter(|f| {
                        !known.contains(&(lower(&f.file.path), f.file.sha256.to_lowercase()))
                    })
                    .count();
                (true, n)
            }
            None => (false, 0),
        }
    } else {
        (true, trace.later().len())
    };
    let signature = now.as_ref().and_then(|sha| {
        let s = trace
            .signed
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(sha))
            .map(|(_, s)| s)?;
        Some((s.publisher.clone()?, s.product.clone()?))
    });
    Found {
        installed: installed.is_some() && recorded.is_some(),
        recorded,
        now,
        complete,
        changed,
        signature,
        admins_only: sys.path_admins_only(path).is_ok(),
    }
}

fn decide_for(
    found: &Found,
    path: &str,
    program: &Program,
    standard_user: bool,
) -> Result<(), Refusal> {
    ae::decide(&Facts {
        path,
        program: Some(program),
        installed_by_mydm: found.installed,
        recorded_sha256: found.recorded.as_deref(),
        sha256_now: found.now.as_deref(),
        folder_complete: found.complete,
        changed_since: found.changed,
        signature: found
            .signature
            .as_ref()
            .map(|(a, b)| (a.as_str(), b.as_str())),
        admins_only: found.admins_only,
        standard_user_on_desktop: standard_user,
    })
}

/// The redirects a record says this setting made: (file, filter key, path).
fn redirects(record: Option<&Value>) -> Vec<(String, String, String)> {
    record
        .and_then(|r| r["redirects"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|r| {
            Some((
                r["file"].as_str()?.to_string(),
                r["key"].as_str()?.to_string(),
                r["path"].as_str()?.to_string(),
            ))
        })
        .collect()
}

fn set_redirect(sys: &dyn Sys, file: &str, key: &str, path: &str) -> Result<bool, String> {
    let parent = format!(r"{IFEO}\{file}");
    // Someone else redirects every copy of this program: leave it, and say so.
    if let Ok(Some(_)) = sys.reg_get(&parent, "Debugger") {
        return Err(format!(
            "another program redirects every {file} (Image File Execution Options)"
        ));
    }
    let sub = format!(r"{parent}\{key}");
    let want = debugger();
    let same = matches!(sys.reg_get(&sub, "FilterFullPath"), Ok(Some(RegValue::String(p))) if lower(&p) == lower(path))
        && matches!(sys.reg_get(&sub, "Debugger"), Ok(Some(RegValue::String(d))) if d == want)
        && matches!(
            sys.reg_get(&parent, "UseFilter"),
            Ok(Some(RegValue::Dword(1)))
        );
    if same {
        return Ok(false);
    }
    let w =
        |k: &str, n: &str, v: RegValue| sys.reg_set(k, n, &v).map_err(|e| format!("{k}\\{n}: {e}"));
    w(&sub, "FilterFullPath", RegValue::String(path.into()))?;
    w(&sub, "Debugger", RegValue::String(want))?;
    w(&parent, "UseFilter", RegValue::Dword(1))?;
    Ok(true)
}

fn clear_redirect(sys: &dyn Sys, file: &str, key: &str) -> Result<(), String> {
    let parent = format!(r"{IFEO}\{file}");
    let sub = format!(r"{parent}\{key}");
    if sys.reg_key_exists(&sub).unwrap_or(false) {
        sys.reg_delete_key(&sub)
            .map_err(|e| format!("{sub}: {e}"))?;
    }
    // UseFilter goes when no filter is left (ours or anyone's).
    if sys.reg_key_exists(&parent).unwrap_or(false)
        && sys.reg_subkeys(&parent).unwrap_or_default().is_empty()
    {
        let _ = sys.reg_delete(&parent, "UseFilter");
        if sys.reg_values(&parent).unwrap_or_default().is_empty() {
            let _ = sys.reg_delete_key(&parent);
        }
    }
    Ok(())
}

impl Plugin for AppElevation {
    fn name(&self) -> &'static str {
        SETTING
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        // The block on child programs needs Windows 10 (docs/design/app-elevation.md).
        crate::winver::needs_windows_10(sys)
    }

    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let e = match ae::parse(value) {
            Ok(e) if ae::problem(value).is_none() => e,
            Ok(_) => return Applied::failed(ae::problem(value).unwrap_or_default(), None),
            Err(m) => return Applied::failed(m, None),
        };
        let dir = crate::state::machine_dir();
        let mut want = vec![];
        let mut problems = vec![];
        let mut waiting = vec![];
        for p in &e.programs {
            let paths = recorded_paths(&dir, &e, p);
            if paths.is_empty() {
                waiting.push(p.file.clone());
            }
            for path in paths {
                let f = facts(sys, &dir, &e, &path, false);
                match decide_for(&f, &path, p, true) {
                    Ok(()) => want.push((p.file.clone(), filter_key(&path), path)),
                    Err(r) => problems.push(format!("{}: {}", p.file, r.words())),
                }
            }
        }
        let mut changed = false;
        for (file, key, _) in redirects(prev) {
            if !want.iter().any(|(_, k, _)| *k == key) {
                if let Err(m) = clear_redirect(sys, &file, &key) {
                    problems.push(m);
                }
                changed = true;
            }
        }
        let mut made = vec![];
        for (file, key, path) in &want {
            match set_redirect(sys, file, key, path) {
                Ok(c) => {
                    changed |= c;
                    made.push(json!({"file": file, "key": key, "path": path}));
                }
                Err(m) => problems.push(m),
            }
        }
        let record = Some(json!({"redirects": made}));
        let app = e.app.as_deref().unwrap_or("the app");
        if !problems.is_empty() {
            return Applied {
                state: SettingState::Failed,
                detail: Some(problems.join("; ")),
                record,
            };
        }
        if !waiting.is_empty() {
            return Applied {
                state: SettingState::Pending,
                detail: Some(format!(
                    "waiting until MyDM installed {app} and recorded {}",
                    waiting.join(", ")
                )),
                record,
            };
        }
        Applied {
            detail: Some(format!(
                "{} start(s) as administrator without asking",
                e.programs
                    .iter()
                    .map(|p| p.file.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            ..Applied::ok(changed, record)
        }
    }

    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        for (file, key, _) in redirects(Some(record)) {
            clear_redirect(sys, &file, &key)?;
        }
        Ok(())
    }
}

/// The policy's elevation settings that parse and pass the checks.
fn held(merged: &MergedPolicy) -> Vec<Elevation> {
    merged
        .settings
        .iter()
        .filter(|m| m.setting.setting_type == ae::SETTING_TYPE)
        .filter(|m| ae::problem(&m.setting.value).is_none())
        .filter_map(|m| ae::parse(&m.setting.value).ok())
        .collect()
}

/// `start_elevated`: whether `path` may start for this caller, and starting it. `session` and the
/// account come from the pipe connection.
pub fn start(
    sys: &dyn Sys,
    dir: &Path,
    merged: &MergedPolicy,
    session: u32,
    caller: &crate::admin_access::Caller,
    path: &str,
) -> Result<u32, String> {
    let list = held(merged);
    let file = file_name(path);
    let standard_user = !caller.groups.iter().any(|g| g == "S-1-5-32-544");
    let outcome = match ae::program_for(&list, file) {
        None => Err(Refusal::NotInPolicy),
        Some((e, p)) => {
            // Only a path MyDM recorded for that app; anything else isn't looked at further.
            if !recorded_paths(dir, e, p)
                .iter()
                .any(|r| lower(r) == lower(path))
            {
                Err(Refusal::NotRecorded)
            } else {
                let f = facts(sys, dir, e, path, true);
                decide_for(&f, path, p, standard_user).map(|()| (e, f))
            }
        }
    };
    let now = chrono::Utc::now();
    match outcome {
        Ok((e, f)) => match sys.start_elevated_app(&caller.account.id, session, path) {
            Ok(pid) => {
                note(
                    dir,
                    DeviceEvent {
                        event_type: "app_elevation.started".into(),
                        at: now,
                        data: json!({"app": e.app, "app_id": e.mdm.app_id, "path": path,
                        "sha256": f.now, "user": caller.account.name, "sid": caller.account.id}),
                    },
                );
                Ok(pid)
            }
            Err(err) => {
                let m = format!("couldn't start it: {err}");
                note(dir, refused(now, path, caller, "start_failed", &m));
                Err(m)
            }
        },
        Err(r) => {
            note(dir, refused(now, path, caller, r.code(), &r.words()));
            Err(r.words())
        }
    }
}

fn refused(
    at: chrono::DateTime<chrono::Utc>,
    path: &str,
    caller: &crate::admin_access::Caller,
    code: &str,
    words: &str,
) -> DeviceEvent {
    DeviceEvent {
        event_type: "app_elevation.refused".into(),
        at,
        data: json!({"path": path, "reason": code, "detail": words,
            "user": caller.account.name, "sid": caller.account.id}),
    }
}

fn load(dir: &Path) -> Vec<DeviceEvent> {
    std::fs::read(dir.join(EVENTS))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn note(dir: &Path, e: DeviceEvent) {
    let mut list = load(dir);
    list.push(e);
    let over = list.len().saturating_sub(KEEP_EVENTS);
    list.drain(..over);
    if let Ok(b) = serde_json::to_vec(&list) {
        if let Err(err) = crate::state::write_private(&dir.join(EVENTS), &b) {
            tracing::warn!(error = %err, "keeping the app elevation events");
        }
    }
}

/// Starts and refusals the server hasn't heard of yet.
pub fn pending_events(dir: &Path) -> Vec<DeviceEvent> {
    load(dir)
}

/// The report with these events was accepted.
pub fn events_sent(dir: &Path, sent: &[DeviceEvent]) {
    if sent.is_empty() {
        return;
    }
    let mut list = load(dir);
    list.retain(|e| !sent.contains(e));
    if let Ok(b) = serde_json::to_vec(&list) {
        let _ = crate::state::write_private(&dir.join(EVENTS), &b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_setting_name_is_the_core_one() {
        assert_eq!(SETTING, ae::TYPE_NAME);
    }

    #[test]
    fn filter_keys_are_stable_and_per_path() {
        let a = filter_key(r"C:\Program Files\CPUID\CPU-Z\cpuz.exe");
        assert_eq!(a, filter_key(r"c:/program files/cpuid/cpu-z/CPUZ.EXE"));
        assert_ne!(a, filter_key(r"C:\Program Files\CPUID\CPU-Z\cpuz_x64.exe"));
        assert!(a.starts_with("MyDM-") && a.len() == 5 + 12);
    }

    #[test]
    fn records_name_their_redirects() {
        let r = json!({"redirects": [{"file": "cpuz.exe", "key": "MyDM-1", "path": "C:\\x\\cpuz.exe"}, {"bad": 1}]});
        assert_eq!(
            redirects(Some(&r)),
            vec![("cpuz.exe".into(), "MyDM-1".into(), "C:\\x\\cpuz.exe".into())]
        );
        assert!(redirects(None).is_empty());
    }

    struct Dir(std::path::PathBuf);
    impl Dir {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn events_wait_until_a_report_took_them() {
        let d = std::env::temp_dir().join(format!("mydm-elev-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let d = Dir(d);
        let e = DeviceEvent {
            event_type: "app_elevation.refused".into(),
            at: chrono::Utc::now(),
            data: json!({"x": 1}),
        };
        note(d.path(), e.clone());
        assert_eq!(pending_events(d.path()), vec![e.clone()]);
        events_sent(d.path(), &[e]);
        assert!(pending_events(d.path()).is_empty());
    }
}
