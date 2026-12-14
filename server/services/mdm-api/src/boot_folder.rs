// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/boot/folder`: installation ISOs in a folder the server's admin mounted
//! (`MDM_BOOT_IMAGE_DIR`, e.g. a NAS share), added as boot images without uploading them through
//! the browser (docs/design/network-boot-installs-and-recovery-pxe.md, "Images from a folder").
//!
//! The ISO is copied into the content store under its SHA-256 and never served from the folder:
//! others may write to that share, and a machine must install what the admin added. The folder is
//! only read. A copy takes minutes, so it runs in the background as a `boot_image_downloads` row
//! whose `source_url` is `folder:<path>`.

use crate::{boot, rbac, AppState};
use axum::{extract::State, http::StatusCode, Json};
use chrono::{DateTime, Utc};
use mdm_db::{apps, audit, boot_downloads};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use tokio::sync::Semaphore;

/// ISOs listed at most; folders below the top one looked into.
const MAX_FILES: usize = 1000;
const MAX_DEPTH: usize = 6;
/// Space that must stay free on the content store's disk after a copy.
const KEEP_FREE: u64 = 1 << 30;
/// One copy at a time: the folder is usually a network share or the same disks as the store.
static COPYING: Semaphore = Semaphore::const_new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    /// Relative to the folder, with `/`.
    path: String,
    size: u64,
    modified: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub struct FolderFile {
    path: String,
    size: u64,
    modified: Option<DateTime<Utc>>,
    /// What the file name says: `ubuntu`, `rocky`, `fedora`, `debian`, `windows`, or null.
    os_family: Option<&'static str>,
    /// The latest copy of this file, if any (`downloading` while it is copied).
    last: Option<boot_downloads::Download>,
}

#[derive(Serialize)]
pub struct FolderView {
    /// `MDM_BOOT_IMAGE_DIR` is set.
    configured: bool,
    /// Why the folder can't be read, when it can't.
    error: Option<String>,
    files: Vec<FolderFile>,
    /// There are more ISOs than are listed.
    truncated: bool,
}

/// The OS family an ISO's file name suggests.
fn guess_family(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let has = |s: &str| name.contains(s);
    if has("ubuntu") {
        Some("ubuntu")
    } else if has("rocky") || has("almalinux") || has("rhel") {
        Some("rocky")
    } else if has("fedora") {
        Some("fedora")
    } else if has("debian") {
        Some("debian")
    } else if has("windows") || has("win11") || has("win10") || has("win7") || has("win8") {
        Some("windows")
    } else {
        None
    }
}

/// The ISOs under `root`, sorted by path. Symbolic links are not followed, so nothing outside the
/// folder is ever listed.
fn scan(root: &Path) -> std::io::Result<(Vec<Found>, bool)> {
    let mut files = vec![];
    let mut truncated = false;
    let mut todo = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, prefix, depth)) = todo.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if depth == 0 => return Err(e),
            Err(_) => continue, // a subfolder this server may not read
        };
        for e in entries.flatten() {
            let Ok(kind) = e.file_type() else { continue };
            let Ok(name) = e.file_name().into_string() else {
                continue;
            };
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if kind.is_dir() && depth < MAX_DEPTH {
                todo.push((e.path(), path, depth + 1));
            } else if kind.is_file() && is_iso(&name) {
                if files.len() == MAX_FILES {
                    truncated = true;
                    continue;
                }
                let Ok(m) = e.metadata() else { continue };
                files.push(Found {
                    path,
                    size: m.len(),
                    modified: m.modified().ok().map(DateTime::<Utc>::from),
                });
            }
        }
    }
    files.sort_by_key(|f| f.path.to_lowercase());
    Ok((files, truncated))
}

fn is_iso(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".iso")
}

/// The file a request names, or `None` when it isn't an ISO inside the folder (also through
/// `..` or a symbolic link).
fn resolve(root: &Path, path: &str) -> Option<PathBuf> {
    let root = root.canonicalize().ok()?;
    let file = root.join(path).canonicalize().ok()?;
    (file.starts_with(&root) && file.is_file() && is_iso(file.file_name()?.to_str()?))
        .then_some(file)
}

fn source(path: &str) -> String {
    format!("{}{path}", boot_downloads::FOLDER)
}

/// `GET /api/v1/boot/folder`: the ISOs in the server's boot image folder, and what became of the
/// ones added before.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<FolderView>> {
    let Some(root) = st.boot_image_dir.clone() else {
        return Ok(Json(FolderView {
            configured: false,
            error: None,
            files: vec![],
            truncated: false,
        }));
    };
    let scanned = tokio::task::spawn_blocking(move || scan(&root))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let (found, truncated) = match scanned {
        Ok(f) => f,
        Err(e) => {
            return Ok(Json(FolderView {
                configured: true,
                error: Some(e.to_string()),
                files: vec![],
                truncated: false,
            }))
        }
    };
    let copies = boot_downloads::list(&st.pool, st.tenant_id).await?;
    let files = found
        .into_iter()
        .map(|f| {
            let src = source(&f.path);
            FolderFile {
                os_family: guess_family(&f.path),
                last: copies
                    .iter()
                    .find(|d| d.source_url.as_deref() == Some(src.as_str()))
                    .cloned(),
                path: f.path,
                size: f.size,
                modified: f.modified,
            }
        })
        .collect();
    Ok(Json(FolderView {
        configured: true,
        error: None,
        files,
        truncated,
    }))
}

#[derive(Deserialize)]
pub struct AddBody {
    /// The ISO, as `GET /api/v1/boot/folder` names it.
    path: String,
    /// Default: what the file name says.
    #[serde(default)]
    os_family: Option<String>,
    /// Default: the file name without `.iso`.
    #[serde(default)]
    name: Option<String>,
}

/// `POST /api/v1/boot/folder`: copies an ISO of the folder into the content store, checks it and
/// adds it as a boot image, in the background. Its state is in `GET /api/v1/boot/folder`.
pub async fn add(
    State(st): State<AppState>,
    Json(b): Json<AddBody>,
) -> ApiResult<(StatusCode, Json<boot_downloads::Download>)> {
    check_len("path", Some(&b.path), 1000)?;
    let root = st.boot_image_dir.clone().ok_or_else(|| {
        ApiError::Unavailable("no boot image folder is set (MDM_BOOT_IMAGE_DIR)".into())
    })?;
    crate::apps::store(&st)?;
    let family = match b.os_family.as_deref() {
        Some(f) if boot::OS_FAMILIES.contains(&f) => f.to_string(),
        Some(_) => {
            return Err(ApiError::BadRequest(format!(
                "`os_family` must be one of {}",
                boot::OS_FAMILIES.join(", ")
            )))
        }
        None => guess_family(&b.path)
            .ok_or_else(|| {
                ApiError::BadRequest(
                    "the file name doesn't say which OS it is: give `os_family`".into(),
                )
            })?
            .to_string(),
    };
    let path = b.path.clone();
    let file = tokio::task::spawn_blocking(move || resolve(&root, &path))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .ok_or_else(|| ApiError::BadRequest("that ISO is not in the boot image folder".into()))?;
    let name = match b.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) => n.to_string(),
        None => file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("ISO")
            .chars()
            .take(100)
            .collect(),
    };
    check_len("name", Some(&name), 100)?;
    let actor = rbac::actor();
    let src = source(&b.path);
    let mut tx = st.pool.begin().await?;
    let d = boot_downloads::start_folder_copy(&mut tx, st.tenant_id, &name, &family, &src, &actor)
        .await?
        .ok_or_else(|| ApiError::Conflict("that image is already being added".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "boot.image.copy",
        &format!("boot_download:{}", d.id),
        json!({"name": name, "os_family": family, "path": b.path}),
    )
    .await?;
    tx.commit().await?;
    let principal = rbac::PRINCIPAL.with(Clone::clone);
    let row = d.clone();
    tokio::spawn(rbac::PRINCIPAL.scope(principal, async move {
        let id = row.id;
        if let Err(e) = copy(&st, row, &file).await {
            let msg = match e {
                ApiError::BadRequest(m) | ApiError::Unavailable(m) => m,
                e => format!("{e:?}"),
            };
            tracing::warn!(file = %file.display(), error = %msg, "boot image not added");
            if let Err(e) = boot_downloads::set_failed(&st.pool, st.tenant_id, id, &msg).await {
                tracing::warn!(error = %e, "boot image copy state");
            }
        }
    }));
    Ok((StatusCode::ACCEPTED, Json(d)))
}

async fn copy(st: &AppState, d: boot_downloads::Download, file: &Path) -> ApiResult<()> {
    let _turn = COPYING
        .acquire()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let store = crate::apps::store(st)?;
    let unreadable = |e: std::io::Error| ApiError::BadRequest(format!("can't read the ISO: {e}"));
    let src = tokio::fs::File::open(file).await.map_err(unreadable)?;
    let size = src.metadata().await.map_err(unreadable)?.len();
    if let Some((_, free)) = store.volume() {
        if free < size.saturating_add(KEEP_FREE) {
            return Err(ApiError::BadRequest(format!(
                "not enough space in the content store: the ISO needs {} MB, {} MB are free",
                size >> 20,
                free >> 20
            )));
        }
    }
    let stream = tokio_util::io::ReaderStream::with_capacity(src, 1 << 20);
    // Not `content.max_upload_mb`: that limits what is sent in, not the server's own folder. A
    // file that grows while it is copied stops at the size checked above.
    let stored = store
        .put_stream(stream, size, None)
        .await
        .map_err(crate::apps::content_err)?;
    let file_name: String = file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("image.iso")
        .chars()
        .take(200)
        .collect();
    let mut conn = st.pool.acquire().await?;
    apps::register_blob(
        &mut conn,
        st.tenant_id,
        &stored.sha256,
        stored.size as i64,
        "application/x-iso9660-image",
        Some(&file_name),
        &rbac::actor(),
    )
    .await?;
    drop(conn);
    let img = boot::add_stored(st, &d, &stored.sha256).await?;
    let mut tx = st.pool.begin().await?;
    boot_downloads::set_stored(
        &mut tx,
        st.tenant_id,
        d.id,
        &stored.sha256,
        stored.size as i64,
    )
    .await?;
    boot_downloads::set_added(&mut tx, st.tenant_id, d.id, img.id).await?;
    tx.commit().await?;
    tracing::info!(image = %img.name, sha256 = %stored.sha256, "boot image added from the folder");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_from_file_names() {
        for (name, want) in [
            ("Linux/ubuntu-24.04.4-live-server-amd64.iso", Some("ubuntu")),
            ("Microsoft/en_windows_11_24H2_x64.iso", Some("windows")),
            ("Rocky-9.6-x86_64-dvd.iso", Some("rocky")),
            ("rhel-server-7.0-x86_64-dvd.iso", Some("rocky")),
            ("Fedora-Everything-netinst-x86_64-45.iso", Some("fedora")),
            // The folder's name doesn't count: Windows/office.iso is not Windows.
            ("windows/office.iso", None),
        ] {
            assert_eq!(guess_family(name), want, "{name}");
        }
    }

    #[test]
    fn lists_isos_and_stays_in_the_folder() {
        let dir = std::env::temp_dir().join(format!("mdm-folder-{}", uuid::Uuid::now_v7()));
        let root = dir.join("images");
        std::fs::create_dir_all(root.join("Linux/old")).unwrap();
        std::fs::write(root.join("Linux/ubuntu.ISO"), b"123").unwrap();
        std::fs::write(root.join("Linux/old/a.iso"), b"1").unwrap();
        std::fs::write(root.join("notes.txt"), b"1").unwrap();
        std::fs::write(dir.join("secret.iso"), b"1").unwrap();
        let (files, truncated) = scan(&root).unwrap();
        let names: Vec<_> = files.iter().map(|f| (f.path.as_str(), f.size)).collect();
        assert_eq!(names, [("Linux/old/a.iso", 1), ("Linux/ubuntu.ISO", 3)]);
        assert!(!truncated);
        assert!(resolve(&root, "Linux/ubuntu.ISO").is_some());
        for bad in ["../secret.iso", "notes.txt", "Linux", "", "missing.iso"] {
            assert!(resolve(&root, bad).is_none(), "{bad}");
        }
        let outside = dir.join("secret.iso");
        assert!(resolve(&root, outside.to_str().unwrap()).is_none());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, root.join("link.iso")).unwrap();
            assert!(resolve(&root, "link.iso").is_none());
            assert_eq!(scan(&root).unwrap().0.len(), 2);
        }
        assert!(scan(&dir.join("nothing")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
