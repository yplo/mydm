// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Apps from zip files and single programs on the server (`windows.archive_app@1`,
//! docs/design/archive-apps-and-script-packages.md): a setting is compared with its stored file
//! before it is published, and a file uploaded by hand gets a setting to start from.

use crate::AppState;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use mdm_core::archive_app::{self, Kind, Spec, SETTING_TYPE};
use mdm_core::policy::Setting;
use mdm_db::apps;
use mdm_feeds::archive::{self, ArchivePlan};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Whether a converted value is an archive app's: a tracked app can change from an installer to
/// a zip and back, and the setting type follows the package, not the feed.
pub(crate) fn is_archive(value: &Value) -> bool {
    value["folder"].is_string() && value["kind"].is_string()
}

/// Whether a version's value can take the place of a setting's.
pub(crate) fn fits(setting_type: &str, value: &Value) -> bool {
    (setting_type == SETTING_TYPE) == is_archive(value)
}

/// The setting against its stored file; `None` when the file isn't here to read (passed through
/// from upstream: staging read it before the version could be approved).
async fn against_file(st: &AppState, spec: &Spec, value: &Value) -> Option<String> {
    if spec.removes() || spec.kind == Kind::Program {
        return None;
    }
    let sha = value.pointer("/mdm/sha256").and_then(Value::as_str)?;
    let path = st.content.as_ref()?.path(sha).filter(|p| p.exists())?;
    let files = match tokio::task::spawn_blocking(move || archive::files(&path)).await {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => return Some(e),
        Err(_) => return Some("the archive can't be read".into()),
    };
    let below: BTreeSet<String> = files
        .iter()
        .filter_map(|f| archive_app::below(f, &spec.root))
        .map(str::to_string)
        .collect();
    spec.check_against(&below).err()
}

/// Why one setting can't be published.
pub(crate) async fn problem(st: &AppState, value: &Value) -> Option<String> {
    match Spec::parse(value) {
        Ok(s) if !s.removes() && value.pointer("/mdm/sha256").is_none() => {
            Some("`mdm.sha256` is required to install".into())
        }
        Ok(s) => against_file(st, &s, value).await,
        Err(e) => Some(e),
    }
}

/// Folders and commands two apps of one policy would share.
pub(crate) fn conflicts(settings: &[Setting]) -> Vec<String> {
    let mut out = vec![];
    let mut folders: BTreeMap<String, String> = BTreeMap::new();
    let mut commands: BTreeMap<String, String> = BTreeMap::new();
    for s in settings.iter().filter(|s| s.setting_type == SETTING_TYPE) {
        let Ok(spec) = Spec::parse(&s.value) else {
            continue;
        };
        if let Some(other) = folders.insert(spec.folder.clone(), spec.name.clone()) {
            out.push(format!(
                "{other} and {} both use the folder {}",
                spec.name, spec.folder
            ));
        }
        for c in spec.commands.iter().filter(|_| !spec.removes()) {
            if let Some(other) = commands.insert(c.name.to_lowercase(), spec.name.clone()) {
                out.push(format!(
                    "{other} and {} both have the command {}: rename it in one of them",
                    spec.name, c.name
                ));
            }
        }
    }
    out
}

/// A program found in an uploaded archive.
#[derive(Debug, Serialize)]
pub struct FoundProgram {
    /// Below `root`.
    path: String,
    /// The name it would be started by.
    name: String,
}

/// An uploaded zip file or program, and a setting to start from.
#[derive(Debug, Serialize)]
pub struct UploadedArchive {
    #[serde(flatten)]
    blob: apps::Blob,
    /// How many files it holds.
    files: usize,
    /// Every program in it.
    programs: Vec<FoundProgram>,
    /// Folders every file or program could lie in, for the choice of `root`.
    folders: Vec<String>,
    /// `windows.archive_app@1` with every program as a command, as far as names allow.
    setting: Value,
}

/// `name-1.2.3-win64.zip` as a name and a version.
fn name_and_version(file: &str) -> (String, String) {
    let base = file.rsplit(['/', '\\']).next().unwrap_or(file);
    let base = match base.rsplit_once('.') {
        Some((b, e)) if ["zip", "exe"].contains(&e.to_ascii_lowercase().as_str()) => b,
        _ => base,
    };
    let version = |p: &str| {
        let v = p.trim_start_matches(['v', 'V']);
        (v.starts_with(|c: char| c.is_ascii_digit()) && v.contains('.')).then(|| v.to_string())
    };
    let parts: Vec<&str> = base.split(['-', '_', ' ']).collect();
    match parts.iter().position(|p| version(p).is_some()) {
        Some(i) if i > 0 => (parts[..i].join(" "), version(parts[i]).unwrap_or_default()),
        _ => (base.to_string(), String::new()),
    }
}

fn read(path: PathBuf, filename: &str) -> Result<UploadedParts, String> {
    let (name, version) = name_and_version(filename);
    let mut head = [0u8; 2];
    use std::io::Read;
    std::fs::File::open(&path)
        .and_then(|mut f| f.read_exact(&mut head))
        .map_err(|_| "the file is empty".to_string())?;
    let mut setting = json!({
        "name": if name.is_empty() { "App" } else { &name },
        "version": if version.is_empty() { "1.0" } else { &version },
        "action": "install",
        "folder": archive_app::folder_name(&name),
    });
    if &head == b"MZ" {
        let stem = archive_app::folder_name(&name);
        let file = format!("{stem}.exe");
        setting["kind"] = json!("program");
        setting["commands"] = json!([{"path": file, "name": stem}]);
        return Ok(UploadedParts {
            files: 1,
            programs: vec![FoundProgram {
                path: file,
                name: stem,
            }],
            folders: vec![],
            setting,
        });
    }
    let files = archive::files(&path)?;
    let plan = ArchivePlan {
        every_program: true,
        ..Default::default()
    };
    let root = archive_app::common_root(&files);
    let found: Vec<FoundProgram> = files
        .iter()
        .filter(|f| f.to_ascii_lowercase().ends_with(".exe"))
        .filter_map(|f| archive_app::below(f, &root))
        .map(|p| FoundProgram {
            path: p.to_string(),
            name: archive::stem(p).to_string(),
        })
        .collect();
    let mut names = BTreeSet::new();
    let commands: Vec<_> = archive::settle(&plan, &files)
        .map(|s| s.commands)
        .unwrap_or_default()
        .into_iter()
        // Two programs of one name (32 and 64 bit): the first; the person decides.
        .filter(|c| names.insert(c.name.to_lowercase()))
        .collect();
    let mut folders: BTreeSet<String> = BTreeSet::new();
    for f in &files {
        let mut at = archive_app::parent(f);
        while !at.is_empty() && folders.len() < 200 {
            folders.insert(at.to_string());
            at = archive_app::parent(at);
        }
    }
    setting["kind"] = json!("zip");
    setting["root"] = json!(root);
    setting["commands"] = json!(commands);
    Ok(UploadedParts {
        files: files.len(),
        programs: found,
        folders: folders.into_iter().collect(),
        setting,
    })
}

struct UploadedParts {
    files: usize,
    programs: Vec<FoundProgram>,
    folders: Vec<String>,
    setting: Value,
}

/// `POST /api/v1/apps/archive`: upload a zip file or a single program that needs no installer
/// (raw bytes, optional `X-Filename`). The answer lists its programs and suggests a
/// `windows.archive_app@1` value. An archive a device would refuse is refused here.
pub async fn upload(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<UploadedArchive>)> {
    let blob = crate::apps::ingest(&st, &headers, body, "application/octet-stream").await?;
    let path = st
        .content
        .as_ref()
        .and_then(|c| c.path(&blob.sha256))
        .ok_or(ApiError::NotFound)?;
    let filename: String = headers
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .chars()
        .take(100)
        .collect();
    let mut p = tokio::task::spawn_blocking(move || read(path, &filename))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .map_err(ApiError::BadRequest)?;
    p.setting["mdm"] = json!({"sha256": blob.sha256, "size": blob.size});
    Ok((
        StatusCode::CREATED,
        Json(UploadedArchive {
            blob,
            files: p.files,
            programs: p.programs,
            folders: p.folders,
            setting: p.setting,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_give_a_name_and_a_version() {
        let n = |f: &str| name_and_version(f);
        assert_eq!(
            n("ripgrep-15.1.0-x86_64-pc-windows-msvc.zip"),
            ("ripgrep".into(), "15.1.0".into())
        );
        assert_eq!(n("My_Tool_v2.0.zip"), ("My Tool".into(), "2.0".into()));
        assert_eq!(n("jq.exe"), ("jq".into(), String::new()));
        assert_eq!(n(""), (String::new(), String::new()));
    }

    #[test]
    fn a_value_goes_only_into_its_own_setting_type() {
        let zip = json!({"kind": "zip", "folder": "a"});
        let msi = json!({"format": "msi"});
        assert!(fits(SETTING_TYPE, &zip) && fits("desktop.applications@1", &msi));
        assert!(!fits(SETTING_TYPE, &msi) && !fits("desktop.applications@1", &zip));
    }

    #[test]
    fn shared_folders_and_commands_are_named() {
        let s = |id: &str, folder: &str, action: &str| Setting {
            setting_type: SETTING_TYPE.into(),
            id: id.into(),
            platforms: vec![],
            scope: Default::default(),
            value: json!({"name": id, "version": "1", "folder": folder, "kind": "zip",
                "action": action, "commands": [{"path": "x.exe", "name": "X"}]}),
        };
        assert!(conflicts(&[s("a", "a", "install")]).is_empty());
        let c = conflicts(&[s("a", "a", "install"), s("b", "a", "install")]);
        assert_eq!(c.len(), 2, "{c:?}");
        assert!(conflicts(&[s("a", "a", "install"), s("b", "b", "remove")]).is_empty());
    }
}
