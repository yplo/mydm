// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App icons from packages (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: app
//! icons from packages" and "Build spec: icon queue, sizes and refresh"): packages wait in a queue in
//! the database and are read in the background, so nobody waits for them. Large ones wait until the
//! server has little else to do and enough free memory, but not longer than a setting says.
//!
//! Packages come from outside and some are made to do harm, so each is read by a process of its own
//! that has limits and no secrets: this program, started again with [`READ_ONE`].

use crate::server_load::{self, Load};
use crate::AppState;
use anyhow::Context;
use chrono::{DateTime, Utc};
use mdm_db::{apps, audit, package_icons as db, package_jobs as jobs};
use mdm_pkgicon::{limits, Picture};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Largest icon file: far more than a PNG of 512 by 512 pixels needs.
const MAX_ICON: u64 = 1 << 20;
/// Largest answer of the process that reads a package: an icon in all its sizes.
const MAX_ANSWER: u64 = 8 << 20;
/// Memory left alone for everything else on the server.
const RESERVE: u64 = 256 << 20;
/// Least memory a package is read with, and least when it waited long enough. Most need less.
const LEAST: u64 = 256 << 20;
const LEAST_OVERDUE: u64 = 128 << 20;
/// From this use of the processors on the server is busy.
const BUSY: u32 = 50;
/// How many times the usual time a large package gets.
const PATIENCE: u32 = 8;
/// Attempts before a package whose reading never ends (the server stopped each time) is given up.
const ATTEMPTS: i32 = 3;
/// How long nobody else takes a package that is being read: longer than its reader may live.
const LEASE: i32 = 20;
const LEASE_LARGE: i32 = 70;
/// How often waiting packages are looked at when nothing wakes the queue.
const TICK: Duration = Duration::from_secs(15);
/// There is something new in the queue (small packages, large ones): don't wait for the next look.
static WAKE: [tokio::sync::Notify; 2] = [
    tokio::sync::Notify::const_new(),
    tokio::sync::Notify::const_new(),
];
/// One small package at a time, so uploads can't take every processor or much memory, and one large.
static READING: [tokio::sync::Semaphore; 2] = [
    tokio::sync::Semaphore::const_new(1),
    tokio::sync::Semaphore::const_new(1),
];
/// Memory promised to the packages being read.
static PROMISED: AtomicU64 = AtomicU64::new(0);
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
pub enum Reading<T> {
    /// The icon, or none.
    Done(T),
    /// This package can't be read, now or later.
    Failed(String),
    /// Its time or memory ran out: with more of it there may be an icon.
    Short(String),
    /// Storage or the system failed: worth another try.
    Later(String),
}

/// What a package may use while it is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Effort {
    /// Bytes of memory.
    pub memory: u64,
    /// Times the usual time.
    pub patience: u32,
}

impl Effort {
    pub const USUAL: Effort = Effort {
        memory: limits::MEMORY as u64,
        patience: 1,
    };
}

/// Read a package in a process of its own: its icon in every size, the largest first.
pub async fn read_apart(program: &Path, package: &Path, e: Effort) -> Reading<Vec<Picture>> {
    let mut c = tokio::process::Command::new(program);
    c.arg(READ_ONE)
        .arg(package)
        .arg(e.memory.to_string())
        .arg(e.patience.to_string());
    match apart(c, &[], MAX_ANSWER, limits::all(e.patience)).await {
        Reading::Done(b) => match mdm_pkgicon::unpack(&b) {
            Some(p) => Reading::Done(p),
            None => Reading::Failed("its reader's answer isn't whole".into()),
        },
        Reading::Failed(w) => Reading::Failed(w),
        Reading::Short(w) => Reading::Short(w),
        Reading::Later(w) => Reading::Later(w),
    }
}

/// The arguments [`read_apart`] gives after [`READ_ONE`]: carry them out and end the process.
pub fn read_one(mut args: impl Iterator<Item = std::ffi::OsString>) -> anyhow::Result<()> {
    let package = args.next().context("which package?")?;
    let mut number = |usual: u64| match args.next() {
        None => Ok(usual),
        Some(n) => n.to_str().and_then(|n| n.parse().ok()).context("a number"),
    };
    let memory = number(Effort::USUAL.memory)?.min(Effort::USUAL.memory);
    let patience = number(1)?.clamp(1, PATIENCE as u64);
    limits::read_one(package, memory as usize, patience as u32)
}

/// A picture a device sent for an installed app, drawn again (crate::app_icons), in a process of
/// its own where there is one to start.
pub(crate) async fn read_picture(picture: &[u8]) -> Reading<Option<Vec<u8>>> {
    use mdm_core::app_icon::MAX_PX;
    match READER.get() {
        Some(program) => {
            let mut c = tokio::process::Command::new(program);
            c.arg(READ_PICTURE);
            match apart(c, picture, MAX_ICON, limits::ALL).await {
                Reading::Done(png) => Reading::Done((!png.is_empty()).then_some(png)),
                Reading::Failed(w) | Reading::Short(w) => Reading::Failed(w),
                Reading::Later(w) => Reading::Later(w),
            }
        }
        None => Reading::Done(mdm_pkgicon::raster::reported(picture, MAX_PX)),
    }
}

/// Start the reader, hand it `input` and take what it writes, at most `max` bytes. It ends itself
/// after `time`.
async fn apart(
    mut c: tokio::process::Command,
    input: &[u8],
    max: u64,
    time: Duration,
) -> Reading<Vec<u8>> {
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
    let mut answer = Vec::new();
    let out = child.stdout.take().expect("piped");
    // It ends itself before that; this is for when it can't.
    let end = tokio::time::timeout(time + Duration::from_secs(30), async {
        // A reader that ended early doesn't take it all: its exit code says why.
        let _ = stdin.write_all(input).await;
        drop(stdin);
        out.take(max + 1).read_to_end(&mut answer).await?;
        child.wait().await
    });
    let status = match end.await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Reading::Later(e.to_string()),
        Err(_) => return Reading::Short("its reader had to be stopped".into()),
    };
    match status.code() {
        Some(0) if answer.len() as u64 > max => Reading::Failed("an icon too large".into()),
        Some(0) => Reading::Done(answer),
        Some(limits::IO) => Reading::Later("the file couldn't be read".into()),
        Some(limits::DAMAGED) => Reading::Failed("damaged package".into()),
        Some(limits::TOO_LONG) => Reading::Short("it took too long".into()),
        // Out of memory, or a fault in a decoder.
        _ => Reading::Short(format!("its reader ended: {status}")),
    }
}

/// The same in a thread of this process.
async fn read_here(package: PathBuf) -> Reading<Vec<Picture>> {
    let (tell, told) = tokio::sync::oneshot::channel();
    let started = std::thread::Builder::new()
        .name("package-icon".into())
        .stack_size(limits::STACK)
        .spawn(move || {
            let found = std::fs::File::open(package)
                .map_err(mdm_pkgicon::Error::from)
                .and_then(mdm_pkgicon::pictures_from);
            tell.send(found)
        });
    if let Err(e) = started {
        return Reading::Later(e.to_string());
    }
    match told.await {
        Ok(Ok(sizes)) => Reading::Done(sizes),
        Ok(Err(mdm_pkgicon::Error::Io(e))) if e.kind() != std::io::ErrorKind::UnexpectedEof => {
            Reading::Later(e.to_string())
        }
        Ok(Err(e)) => Reading::Failed(e.to_string()),
        Err(_) => Reading::Failed("its reader stopped".into()),
    }
}

/// The icon of a stored package, if it was read. Else the package is queued and the icon follows
/// later: into the console by itself, into policies through [`crate::app_icon_publish`]. Never
/// fails: without an icon everything works as before.
pub async fn icon_of(st: &AppState, package: &str) -> Option<String> {
    let known = match db::get(&st.pool, st.tenant_id, package).await {
        Ok(db::Known::Read(icon)) => return icon,
        Ok(db::Known::Started) => return None,
        Ok(db::Known::No) => jobs::enqueue(&st.pool, st.tenant_id, package).await,
        Err(e) => Err(e),
    };
    match known {
        Ok(_) => wake(),
        Err(e) => tracing::warn!(package, error = %e, "icon of a package"),
    }
    None
}

/// Look at the queue now rather than at the next tick.
pub(crate) fn wake() {
    WAKE.iter().for_each(|w| w.notify_one());
}

/// What decides when a large package is read (settings `app_icons.*`).
#[derive(Debug, Clone, Copy)]
pub struct Rules {
    pub large_bytes: i64,
    pub longest_wait: chrono::Duration,
}

pub async fn rules(st: &AppState) -> sqlx::Result<Rules> {
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    Ok(Rules {
        large_bytes: v.int("app_icons.large_mb") << 20,
        longest_wait: chrono::Duration::hours(v.int("app_icons.large_wait_hours")),
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Turn {
    Now(Effort),
    /// Not yet, and why ([`jobs::Job::state`]).
    Wait(&'static str),
}

/// Whether a package is read now, and with what. `load.free_memory` is what is free besides the
/// memory promised to others.
fn turn(
    size: i64,
    queued_at: DateTime<Utc>,
    asked: bool,
    r: Rules,
    load: Load,
    now: DateTime<Utc>,
) -> Turn {
    let full = Effort::USUAL.memory;
    let memory = load.free_memory.saturating_sub(RESERVE).min(full);
    let large = size > r.large_bytes;
    let overdue = asked || now - queued_at >= r.longest_wait;
    if large && !overdue {
        return match load.cpu_percent {
            // Not measured yet.
            None => Turn::Wait("queued"),
            Some(c) if c >= BUSY => Turn::Wait("busy"),
            _ if memory < full => Turn::Wait("memory"),
            _ => Turn::Now(Effort {
                memory,
                patience: PATIENCE,
            }),
        };
    }
    // Its reader can't take more than it is given, so even little memory is safe to try with.
    if memory < if overdue { LEAST_OVERDUE } else { LEAST } {
        return Turn::Wait("memory");
    }
    Turn::Now(Effort {
        memory,
        patience: if large { PATIENCE } else { 1 },
    })
}

/// Memory promised to a reader, given back when it ended.
struct Promise(u64);

impl Promise {
    fn new(bytes: u64) -> Self {
        PROMISED.fetch_add(bytes, Ordering::Relaxed);
        Promise(bytes)
    }
}

impl Drop for Promise {
    fn drop(&mut self) {
        PROMISED.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// Queue the packages of apps without a (sharp) icon that nobody looked at yet, those an older
/// version of the reader looked at, and those that were cut short. Returns how many.
pub async fn find_work(st: &AppState) -> anyhow::Result<usize> {
    let small = crate::sharper_icons::SMALL as i32;
    let mut n = 0;
    for package in db::unseen(&st.pool, st.tenant_id, small, 500).await? {
        n += jobs::enqueue(&st.pool, st.tenant_id, &package).await? as usize;
    }
    let days = st.settings.get(&st.pool, st.tenant_id).await?;
    let days = days.int("app_icons.refresh_days");
    let again = jobs::enqueue_again(&st.pool, st.tenant_id, mdm_pkgicon::READER, days).await?;
    Ok(n + again as usize)
}

/// Read the packages whose turn it is, large or small ones, one after the other. The others get the
/// reason why they wait. Returns how many were read.
pub async fn work(
    st: &AppState,
    large: bool,
    load: impl Fn() -> Load + Clone + Send + 'static,
) -> anyhow::Result<usize> {
    let _turn = READING[large as usize].acquire().await?;
    let mut n = 0;
    loop {
        let rules = rules(st).await?;
        let mut taken = false;
        for w in jobs::due(&st.pool, st.tenant_id, rules.large_bytes, large).await? {
            let mut load = tokio::task::spawn_blocking(load.clone()).await?;
            let promised = PROMISED.load(Ordering::Relaxed);
            load.free_memory = load.free_memory.saturating_sub(promised);
            let effort = match turn(w.size, w.queued_at, w.asked, rules, load, Utc::now()) {
                Turn::Now(e) => e,
                Turn::Wait(why) => {
                    jobs::waits(&st.pool, st.tenant_id, &w.package, why).await?;
                    continue;
                }
            };
            let _promise = Promise::new(effort.memory);
            let lease = if large { LEASE_LARGE } else { LEASE };
            let took = jobs::take(&st.pool, st.tenant_id, &w.package, lease).await?;
            let Some(attempt) = took else { continue };
            // One file that can't be read doesn't keep the others waiting.
            if let Err(e) = look(st, &w.package, effort, attempt).await {
                tracing::warn!(package = w.package, error = %format!("{e:#}"), "icon of a package");
                jobs::retry(&st.pool, st.tenant_id, &w.package, 10).await?;
            }
            n += 1;
            taken = true;
        }
        // More may have come meanwhile.
        if !taken {
            return Ok(n);
        }
    }
}

/// Read a package taken from the queue and store its icon.
async fn look(st: &AppState, package: &str, effort: Effort, attempt: i32) -> anyhow::Result<()> {
    let store = st.content.clone().context("no content store")?;
    db::start(&st.pool, st.tenant_id, package).await?;
    let path = store.path(package).context("not a stored package")?;
    let read = if attempt > ATTEMPTS {
        Reading::Failed("the server stopped each time it was read".into())
    } else {
        match READER.get() {
            Some(program) => read_apart(program, &path, effort).await,
            None => read_here(path).await,
        }
    };
    let (sizes, again, failed) = match read {
        Reading::Done(sizes) => {
            // With all the memory there might have been one.
            let again = sizes.is_empty() && effort.memory < Effort::USUAL.memory;
            (sizes, again, false)
        }
        Reading::Failed(why) => {
            tracing::info!(package, why, "no icon read from the package");
            (vec![], false, true)
        }
        Reading::Short(why) => {
            tracing::info!(
                package,
                why,
                "no icon read from the package; the refresh tries again"
            );
            (vec![], true, true)
        }
        Reading::Later(why) => anyhow::bail!(why),
    };
    let stored = match sizes.first() {
        Some(p) => Some(store.put_bytes(&p.png, MAX_ICON).await?),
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
        for p in &sizes {
            let px = p.px as i32;
            jobs::keep_picture(&mut tx, st.tenant_id, &s.sha256, px, "image/png", &p.png).await?;
        }
    }
    let icon = stored.map(|s| s.sha256);
    let reader = mdm_pkgicon::READER;
    let id = st.tenant_id;
    let there = db::record(&mut tx, id, package, icon.as_deref(), reader, again, failed).await?;
    if there && icon.is_some() {
        audit::append(
            &mut tx,
            st.tenant_id,
            "system",
            "app.icon_from_package",
            &format!("content:{package}"),
            json!({"icon_sha256": icon, "sizes": sizes.iter().map(|p| p.px).collect::<Vec<_>>()}),
        )
        .await?;
    }
    jobs::done(&mut tx, st.tenant_id, package).await?;
    tx.commit().await?;
    Ok(())
}

/// Keep the feeds' icons in the database too, as packages' are.
pub async fn keep_feed_icons(st: &AppState) -> anyhow::Result<usize> {
    let Some(store) = st.content.clone() else {
        return Ok(0);
    };
    let mut n = 0;
    for (icon, media_type, px) in jobs::feed_icons_to_keep(&st.pool, st.tenant_id).await? {
        let Some(f) = store.open(&icon).await else {
            continue;
        };
        let mut b = Vec::new();
        f.take(MAX_ICON + 1).read_to_end(&mut b).await?;
        if b.is_empty() || b.len() as u64 > MAX_ICON {
            continue;
        }
        let mut conn = st.pool.acquire().await?;
        jobs::keep_picture(&mut conn, st.tenant_id, &icon, px, &media_type, &b).await?;
        n += 1;
    }
    Ok(n)
}

/// Write icon files that are missing from the content store again, from the database. Returns how
/// many were.
pub async fn restore_files(st: &AppState) -> anyhow::Result<usize> {
    let Some(store) = st.content.clone() else {
        return Ok(0);
    };
    let mut n = 0;
    for icon in jobs::icons(&st.pool, st.tenant_id).await? {
        if store.exists(&icon).await {
            continue;
        }
        let largest = jobs::picture(&st.pool, st.tenant_id, &icon, i32::MAX).await?;
        if let Some((_, _, picture)) = largest {
            let written = store.put_bytes(&picture, MAX_ICON).await?;
            if written.sha256 != icon {
                tracing::warn!(icon, "the database holds another picture for this icon");
                continue;
            }
            n += 1;
        }
    }
    Ok(n)
}

pub fn spawn(st: AppState) {
    if st.content.is_none() {
        return;
    }
    for large in [false, true] {
        let st = st.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = work(&st, large, server_load::measure).await {
                    tracing::warn!(error = %format!("{e:#}"), "app icons from packages");
                }
                let _ = tokio::time::timeout(TICK, WAKE[large as usize].notified()).await;
            }
        });
    }
    tokio::spawn(async move {
        let mut restored: Option<tokio::time::Instant> = None;
        loop {
            // Once a day; the files are rarely gone.
            if restored.is_none_or(|t| t.elapsed() > Duration::from_secs(86_400)) {
                restored = Some(tokio::time::Instant::now());
                match restore_files(&st).await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(icons = n, "missing icon files written again"),
                    Err(e) => tracing::warn!(error = %format!("{e:#}"), "missing icon files"),
                }
            }
            match find_work(&st).await {
                Ok(0) => {}
                Ok(_) => wake(),
                Err(e) => tracing::warn!(error = %format!("{e:#}"), "app icons from packages"),
            }
            if let Err(e) = crate::sharper_icons::round(&st).await {
                tracing::warn!(error = %format!("{e:#}"), "sharper app icons");
            }
            if let Err(e) = crate::app_descriptions::round(&st).await {
                tracing::warn!(error = %format!("{e:#}"), "descriptions from elsewhere");
            }
            if let Err(e) = keep_feed_icons(&st).await {
                tracing::warn!(error = %format!("{e:#}"), "app icons from feeds");
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as Wait;

    const MB: u64 = 1 << 20;

    #[test]
    fn large_packages_wait_for_a_quiet_server_but_not_forever() {
        let now = Utc::now();
        let rules = Rules {
            large_bytes: 256 << 20,
            longest_wait: Wait::hours(24),
        };
        let load = |cpu, free| Load {
            cpu_percent: cpu,
            free_memory: free * MB,
        };
        let large = |waited, l| turn(4 << 30, now - waited, false, rules, l, now);
        let new = Wait::zero();
        let quiet = load(Some(5), 4096);
        let patient = |memory| {
            Turn::Now(Effort {
                memory: memory * MB,
                patience: PATIENCE,
            })
        };
        assert_eq!(large(new, quiet), patient(768));
        assert_eq!(large(new, load(None, 4096)), Turn::Wait("queued"));
        assert_eq!(large(new, load(Some(90), 4096)), Turn::Wait("busy"));
        assert_eq!(large(new, load(Some(5), 800)), Turn::Wait("memory"));
        // Long enough: with what there is, unless that is next to nothing.
        let day = Wait::hours(24);
        assert_eq!(large(day, load(Some(90), 4096)), patient(768));
        assert_eq!(large(day, load(None, 800)), patient(544));
        assert_eq!(large(day, load(Some(5), 300)), Turn::Wait("memory"));
        // An admin asked.
        let asked = turn(4 << 30, now, true, rules, load(Some(90), 4096), now);
        assert_eq!(asked, patient(768));
        // Small ones only need memory.
        let small = |l| turn(5 << 20, now, false, rules, l, now);
        assert_eq!(small(load(Some(100), 4096)), Turn::Now(Effort::USUAL));
        assert_eq!(small(load(None, 400)), Turn::Wait("memory"));
    }
}
