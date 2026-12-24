// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App icons from packages (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: app
//! icons from packages"): an upload is looked at before it is answered, the packages of apps that
//! have no icon once a minute, and a package a policy offers when the policy is published.
//!
//! Packages come from outside and some are made to do harm, so each is read by a process of its own
//! that has limits and no secrets: this program, started again with [`READ_ONE`].

use crate::AppState;
use mdm_db::{apps, audit, package_icons as db};
use mdm_pkgicon::limits;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Largest package that is read.
const MAX_PACKAGE: i64 = 512 << 20;
/// Largest icon file: far more than a PNG of 256 by 256 pixels needs.
const MAX_ICON: u64 = 1 << 20;
/// How long an upload or a publish waits. Reading goes on after that; only this answer is without.
const WAIT: Duration = Duration::from_secs(20);
/// One package at a time, so uploads can't take every processor or much memory, and a package found
/// [`db::Known::Started`] here is one that ended the server.
static READING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
/// The argument that makes `mdm-api` read one package instead of starting the service.
pub const READ_ONE: &str = "read-package-icon";
/// The argument that makes it read one picture a device sent ([`read_picture`]).
pub const READ_PICTURE: &str = "read-reported-icon";
/// The program that does.
static READER: OnceLock<PathBuf> = OnceLock::new();

/// Read packages by starting `program` from now on. Without it (tests, which are programs of their
/// own) they are read inside this process.
pub fn read_with(program: PathBuf) {
    let _ = READER.set(program);
}

#[derive(Debug)]
pub enum Reading {
    /// The icon, or none.
    Done(Option<Vec<u8>>),
    /// This package can't be read, now or later.
    Failed(String),
    /// Storage or the system failed: worth another try.
    Later(String),
}

/// Read a package in a process of its own.
pub async fn read_apart(program: &Path, package: &Path) -> Reading {
    let mut c = tokio::process::Command::new(program);
    c.arg(READ_ONE).arg(package);
    apart(c, &[]).await
}

/// A picture a device sent for an installed app, drawn again (crate::app_icons), in a process of
/// its own where there is one to start.
pub(crate) async fn read_picture(picture: &[u8]) -> Reading {
    use mdm_core::app_icon::MAX_PX;
    match READER.get() {
        Some(program) => {
            let mut c = tokio::process::Command::new(program);
            c.arg(READ_PICTURE);
            apart(c, picture).await
        }
        None => Reading::Done(mdm_pkgicon::raster::reported(picture, MAX_PX)),
    }
}

/// Start the reader, hand it `input` and take the icon it writes.
async fn apart(mut c: tokio::process::Command, input: &[u8]) -> Reading {
    let started = c
        // Neither the database's address nor a key.
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn();
    let mut child = match started {
        Ok(c) => c,
        Err(e) => return Reading::Later(format!("its reader didn't start: {e}")),
    };
    let mut stdin = child.stdin.take().expect("piped");
    let mut png = Vec::new();
    let out = child.stdout.take().expect("piped");
    // It ends itself before that; this is for when it can't.
    let end = tokio::time::timeout(limits::ALL + Duration::from_secs(30), async {
        // A reader that ended early doesn't take it all: its exit code says why.
        let _ = stdin.write_all(input).await;
        drop(stdin);
        out.take(MAX_ICON + 1).read_to_end(&mut png).await?;
        child.wait().await
    });
    let status = match end.await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Reading::Later(e.to_string()),
        Err(_) => return Reading::Failed("its reader had to be stopped".into()),
    };
    match status.code() {
        Some(0) if png.len() as u64 > MAX_ICON => Reading::Failed("an icon too large".into()),
        Some(0) => Reading::Done((!png.is_empty()).then_some(png)),
        Some(limits::IO) => Reading::Later("the file couldn't be read".into()),
        Some(limits::DAMAGED) => Reading::Failed("damaged package".into()),
        Some(limits::TOO_LONG) => Reading::Failed("it took too long".into()),
        // Out of memory, or a fault in a decoder.
        _ => Reading::Failed(format!("its reader ended: {status}")),
    }
}

/// The same in a thread of this process.
async fn read_here(package: PathBuf) -> Reading {
    let (tell, told) = tokio::sync::oneshot::channel();
    let started = std::thread::Builder::new()
        .name("package-icon".into())
        .stack_size(limits::STACK)
        .spawn(move || tell.send(mdm_pkgicon::icon(&package)));
    if let Err(e) = started {
        return Reading::Later(e.to_string());
    }
    match told.await {
        Ok(Ok(png)) => Reading::Done(png),
        Ok(Err(mdm_pkgicon::Error::Io(e))) if e.kind() != std::io::ErrorKind::UnexpectedEof => {
            Reading::Later(e.to_string())
        }
        Ok(Err(e)) => Reading::Failed(e.to_string()),
        Err(_) => Reading::Failed("its reader stopped".into()),
    }
}

/// The icon of a stored package, read now if nobody looked yet. Never fails: without an icon
/// everything works as before.
pub async fn icon_of(st: &AppState, package: &str) -> Option<String> {
    let (task, name) = (st.clone(), package.to_string());
    // Its own task, so a slow package is still finished and recorded when nobody waits any more.
    let look = tokio::spawn(async move { look(&task, &name).await });
    match tokio::time::timeout(WAIT, look).await {
        Ok(Ok(Ok(icon))) => icon,
        Ok(Ok(Err(e))) => {
            tracing::warn!(package, error = %e, "icon of a package");
            None
        }
        Ok(Err(e)) => {
            tracing::warn!(package, error = %e, "icon of a package");
            None
        }
        Err(_) => None,
    }
}

async fn look(st: &AppState, package: &str) -> anyhow::Result<Option<String>> {
    if let db::Known::Read(icon) = db::get(&st.pool, st.tenant_id, package).await? {
        return Ok(icon);
    }
    let _turn = READING.acquire().await?;
    // Read by another request while this one waited, or never again.
    match db::get(&st.pool, st.tenant_id, package).await? {
        db::Known::Read(icon) => return Ok(icon),
        db::Known::Started => return Ok(None),
        db::Known::No => {}
    }
    let Some(store) = st.content.clone() else {
        return Ok(None);
    };
    let blob = apps::blob(&st.pool, st.tenant_id, package).await?;
    if blob.is_none_or(|b| b.size > MAX_PACKAGE) {
        return Ok(None);
    }
    // Not kept here (pass-through): nothing is recorded, it may be stored later.
    let Some(path) = store.path(package) else {
        return Ok(None);
    };
    if !db::start(&st.pool, st.tenant_id, package).await? {
        return Ok(None);
    }
    let read = match READER.get() {
        Some(program) => read_apart(program, &path).await,
        None => read_here(path).await,
    };
    let png = match read {
        Reading::Done(png) => png,
        Reading::Failed(why) => {
            tracing::info!(package, why, "no icon read from the package");
            None
        }
        Reading::Later(why) => {
            db::forget(&st.pool, st.tenant_id, package).await?;
            anyhow::bail!(why);
        }
    };
    let stored = match &png {
        Some(png) => Some(store.put_bytes(png, MAX_ICON).await?),
        None => None,
    };
    let mut tx = st.pool.begin().await?;
    if let Some(s) = &stored {
        apps::register_blob(
            &mut tx,
            st.tenant_id,
            &s.sha256,
            s.size as i64,
            "image/png",
            None,
            "system",
        )
        .await?;
    }
    let icon = stored.map(|s| s.sha256);
    if db::record(&mut tx, st.tenant_id, package, icon.as_deref()).await? && icon.is_some() {
        audit::append(
            &mut tx,
            st.tenant_id,
            "system",
            "app.icon_from_package",
            &format!("content:{package}"),
            json!({"icon_sha256": icon}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(icon)
}

/// Look at the packages of apps that have no icon yet. Returns how many were looked at.
pub async fn look_at_unseen(st: &AppState) -> anyhow::Result<usize> {
    let mut n = 0;
    for package in db::unseen(
        &st.pool,
        st.tenant_id,
        MAX_PACKAGE,
        crate::sharper_icons::SMALL as i32,
        50,
    )
    .await?
    {
        match look(st, &package).await {
            Ok(_) => n += 1,
            // One file that can't be read doesn't keep the others waiting.
            Err(e) => tracing::warn!(package, error = %e, "icon of a package"),
        }
    }
    Ok(n)
}

pub fn spawn(st: AppState) {
    if st.content.is_none() {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            if let Err(e) = look_at_unseen(&st).await {
                tracing::warn!(error = %e, "app icons from packages");
            }
            if let Err(e) = crate::sharper_icons::round(&st).await {
                tracing::warn!(error = %e, "sharper app icons");
            }
        }
    });
}
