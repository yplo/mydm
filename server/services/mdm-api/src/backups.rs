// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Nightly encrypted backups (docs/design/backup-upgrade-and-rollback.md, "First build"): at
//! `backup.hour_utc`, and on request (`POST /api/v1/backups/run`), `pg_dump` the database, check
//! the dump restores into a scratch database (weekly, or every run with
//! `backup.verify_every_run`), then write it, a configuration note and the content store
//! (incremental by SHA-256) encrypted to `MDM_BACKUP_RECIPIENTS` into `MDM_BACKUP_DIR`
//! (`mdm_backup`), apply the retention and record the run (`backups`, audited `backup.done`,
//! `backup.failed`, `backup.verified`). With either variable unset nothing is backed up.
//!
//! WAL archiving (point-in-time recovery): when `MDM_BACKUP_WAL_DIR` names the folder PostgreSQL's
//! `archive_command` copies WAL into (a volume both containers mount, `deploy/compose.yml`), each
//! run moves the archived files into the backup, and every `backup.base_every_days` it also takes
//! a base backup with `pg_basebackup` (the database role needs REPLICATION and a `replication`
//! line in `pg_hba.conf`). Files are deleted from the archive only once the backup is written.

use crate::AppState;
use axum::{extract::State, http::StatusCode, Json};
use chrono::{DateTime, Utc};
use mdm_db::{audit, backups as db};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Scratch database of the restore check (dropped afterwards).
const SCRATCH_DB: &str = "mdm_restore_check";

/// Backup configuration from the environment.
pub struct Config {
    pub dir: PathBuf,
    pub recipients: mdm_backup::Recipients,
    pub database_url: String,
    /// Where the plain dump is made before it is encrypted (never the backup target).
    pub work_dir: PathBuf,
    /// PostgreSQL's WAL archive (`MDM_BACKUP_WAL_DIR`), when WAL archiving is set up.
    pub wal_dir: Option<PathBuf>,
}

/// The configuration, or why there is none.
pub fn config() -> Result<Config, String> {
    let dir = std::env::var("MDM_BACKUP_DIR").unwrap_or_default();
    let rec = std::env::var("MDM_BACKUP_RECIPIENTS").unwrap_or_default();
    if dir.trim().is_empty() || rec.trim().is_empty() {
        return Err("MDM_BACKUP_DIR and MDM_BACKUP_RECIPIENTS are not both set".into());
    }
    let recipients =
        mdm_backup::Recipients::parse(&rec).map_err(|e| format!("MDM_BACKUP_RECIPIENTS: {e:#}"))?;
    let database_url =
        std::env::var("MDM_DATABASE_URL").map_err(|_| "MDM_DATABASE_URL is not set")?;
    let work_dir = std::env::var("MDM_BACKUP_WORK_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let wal_dir = std::env::var("MDM_BACKUP_WAL_DIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|v| PathBuf::from(v.trim()));
    Ok(Config {
        dir: PathBuf::from(dir.trim()),
        recipients,
        database_url,
        work_dir,
        wal_dir,
    })
}

/// Answer of `GET /api/v1/backups`.
#[derive(Serialize)]
pub struct BackupsAnswer {
    /// Whether backups are set up.
    pub configured: bool,
    /// Why they aren't, when they aren't.
    pub problem: Option<String>,
    /// The folder backups go to.
    pub target: Option<String>,
    /// Key IDs of the age recipients backups are encrypted to.
    pub kids: Option<Vec<String>>,
    /// PostgreSQL's WAL archive folder, when one is set.
    pub wal_archive: Option<String>,
    /// The recent runs, newest first.
    pub items: Vec<db::Backup>,
}

/// Answer of `POST /api/v1/backups/run`.
#[derive(Serialize)]
pub struct Started {
    /// Always `true`: the backup runs in the background.
    pub started: bool,
}

/// `GET /api/v1/backups`: whether backups are set up, and the recent runs.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<BackupsAnswer>> {
    let items = db::list(&st.pool, st.tenant_id, 100).await?;
    let cfg = config();
    Ok(Json(BackupsAnswer {
        configured: cfg.is_ok(),
        problem: cfg.as_ref().err().cloned(),
        target: cfg.as_ref().ok().map(|c| c.dir.display().to_string()),
        kids: cfg.as_ref().ok().map(|c| c.recipients.kids()),
        wal_archive: cfg
            .as_ref()
            .ok()
            .and_then(|c| c.wal_dir.as_ref())
            .map(|d| d.display().to_string()),
        items,
    }))
}

/// `POST /api/v1/backups/run` (Owner): start a backup now; it runs in the background.
pub async fn run_now(State(st): State<AppState>) -> ApiResult<(StatusCode, Json<Started>)> {
    if let Err(e) = config() {
        return Err(ApiError::BadRequest(format!("backups are not set up: {e}")));
    }
    let actor = crate::rbac::actor();
    tokio::spawn(async move {
        if let Err(e) = run(&st, &actor, Utc::now()).await {
            tracing::warn!(error = ?e, "backup failed");
        }
    });
    Ok((StatusCode::ACCEPTED, Json(Started { started: true })))
}

/// Background loop: once a day at `backup.hour_utc`, as `system`; every five minutes it also tells
/// the supervisor how backups stand (`report_state`).
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            interval.tick().await;
            if let Err(e) = tick(&st, Utc::now()).await {
                tracing::warn!(error = ?e, "nightly backup failed");
            }
            report_state(&st).await;
        }
    });
}

async fn tick(st: &AppState, now: DateTime<Utc>) -> ApiResult<()> {
    if config().is_err() {
        return Ok(());
    }
    let s = st.settings.get(&st.pool, st.tenant_id).await?;
    use chrono::Timelike;
    if i64::from(now.hour()) != s.int("backup.hour_utc")
        || db::ran_on(&st.pool, st.tenant_id, now.date_naive()).await?
    {
        return Ok(());
    }
    run(st, "system", now).await.map(|_| ())
}

/// One backup run. Failures are recorded on the run's row and in the audit log; the `Err` case is
/// only for not being able to record at all.
pub async fn run(st: &AppState, actor: &str, now: DateTime<Utc>) -> ApiResult<Value> {
    let cfg = config().map_err(ApiError::BadRequest)?;
    let id = mdm_backup::id_for(now);
    let target = cfg.dir.display().to_string();
    if db::running(&st.pool, st.tenant_id).await? {
        db::start(
            &st.pool,
            st.tenant_id,
            &id,
            &target,
            actor,
            "skipped",
            json!({"reason": "the previous backup is still running"}),
        )
        .await?;
        return Ok(json!({"status": "skipped"}));
    }
    let row = db::start(
        &st.pool,
        st.tenant_id,
        &id,
        &target,
        actor,
        "running",
        json!({}),
    )
    .await?;
    let s = st.settings.get(&st.pool, st.tenant_id).await?;
    let verify =
        s.bool("backup.verify_every_run") || !recently_verified(&st.pool, st.tenant_id).await?;
    let result = work(st, &cfg, &id, now, verify).await;
    let mut tx = st.pool.begin().await?;
    let out = match result {
        Ok(w) => {
            let status = if w.verify_error.is_some() {
                "unverified"
            } else {
                "done"
            };
            let detail = json!({
                "dir": w.written.dir.display().to_string(),
                "tables": w.written.manifest.tables.len(),
                "content_blobs": w.written.manifest.content.len(),
                "base": w.written.manifest.base,
                "wal_files": w.written.manifest.wal.len(),
                "verify_error": w.verify_error,
                "pruned": w.pruned,
            });
            db::finish(
                &mut tx,
                row,
                status,
                Some(w.written.size as i64),
                Some(w.written.manifest.files.len() as i32),
                Some(w.written.new_blobs as i32),
                Some(&w.written.manifest_sha256),
                &w.written.manifest.kids,
                w.verified,
                detail.clone(),
            )
            .await?;
            audit::append(&mut tx, st.tenant_id, actor, "backup.done", &format!("backup:{id}"),
                json!({"manifest_sha256": w.written.manifest_sha256, "status": status, "size": w.written.size,
                       "kids": w.written.manifest.kids})).await?;
            if w.verified {
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    actor,
                    "backup.verified",
                    &format!("backup:{id}"),
                    json!({"tables": w.written.manifest.tables.len()}),
                )
                .await?;
            }
            json!({"status": status, "id": id, "detail": detail})
        }
        Err(e) => {
            let msg = format!("{e:#}");
            tracing::warn!(backup = %id, error = %msg, "backup failed");
            db::finish(
                &mut tx,
                row,
                "failed",
                None,
                None,
                None,
                None,
                &[],
                false,
                json!({"error": msg}),
            )
            .await?;
            audit::append(
                &mut tx,
                st.tenant_id,
                actor,
                "backup.failed",
                &format!("backup:{id}"),
                json!({"error": msg}),
            )
            .await?;
            json!({"status": "failed", "id": id, "error": msg})
        }
    };
    tx.commit().await?;
    report_state(st).await;
    Ok(out)
}

/// The backup state the supervisor's public status page shows (`mdm-supervisor` `parse_backup`):
/// `off`, `none`, or the status of the last finished run, with the times of that run and of the
/// last good one. Only these: no target, key or error text, since the page needs no sign-in.
pub fn state_line(configured: bool, runs: &[db::Backup]) -> Value {
    if !configured {
        return json!({"state": "off"});
    }
    let secs = |b: &db::Backup| b.finished_at.unwrap_or(b.started_at).timestamp().max(0);
    let last = runs
        .iter()
        .find(|r| !matches!(r.status.as_str(), "running" | "skipped"));
    let good = runs.iter().find(|r| r.status == "done");
    let mut v = json!({"state": last.map_or("none", |r| r.status.as_str())});
    if let Some(r) = last {
        v["last_at"] = json!(secs(r));
    }
    if let Some(r) = good {
        v["last_good_at"] = json!(secs(r));
    }
    v
}

/// Print `MDM-BACKUP {json}` (see `state_line`) for the supervisor when it differs from the last
/// line printed by this process. Errors reading the runs are only logged.
pub async fn report_state(st: &AppState) {
    static LAST: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let runs = match db::list(&st.pool, st.tenant_id, 100).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = ?e, "reading backup runs for the status page failed");
            return;
        }
    };
    let line = state_line(config().is_ok(), &runs).to_string();
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.as_deref() != Some(line.as_str()) {
        println!("MDM-BACKUP {line}");
        *last = Some(line);
    }
}

async fn recently_verified(pool: &sqlx::PgPool, tenant: uuid::Uuid) -> ApiResult<bool> {
    let n: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM backups WHERE tenant_id = $1 AND verified_at > now() - interval '7 days')",
    )
    .bind(tenant)
    .fetch_one(pool)
    .await?;
    Ok(n)
}

struct Done {
    written: mdm_backup::Written,
    verified: bool,
    verify_error: Option<String>,
    pruned: Vec<String>,
}

/// Removes the plain dump however the run ends.
struct TempFile(PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Removes the plain base backup folder however the run ends.
struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether this run takes a base backup: none in the target yet, or the newest older than `days`.
fn base_due(target: &Path, now: DateTime<Utc>, days: i64) -> bool {
    match mdm_backup::list(target)
        .unwrap_or_default()
        .into_iter()
        .find(|m| m.base)
    {
        Some(m) => now - m.created_at >= chrono::Duration::days(days) - chrono::Duration::hours(1),
        None => true,
    }
}

/// Archived WAL files in `dir`, oldest first (segment names sort in WAL order; `.history` and
/// `.backup` files go with them).
fn archived_wal(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)?
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(mdm_backup::is_wal_name))
        .map(|e| e.path())
        .collect();
    v.sort();
    Ok(v)
}

async fn work(
    st: &AppState,
    cfg: &Config,
    id: &str,
    now: DateTime<Utc>,
    verify: bool,
) -> anyhow::Result<Done> {
    use anyhow::Context;
    let (url, password) = split_password(&cfg.database_url)?;
    std::fs::create_dir_all(&cfg.work_dir).ok();
    let dump = TempFile(cfg.work_dir.join(format!("mydm-backup-{id}.dump")));
    // The password goes in the environment, never on the command line.
    // `--enable-row-security`: every tenant table forces row-level security, so a login that is
    // not a superuser would otherwise make pg_dump stop; with no tenant set the policy shows
    // every row (20261205000900_row_level_security).
    let mut cmd = tokio::process::Command::new("pg_dump");
    cmd.args([
        "--format=custom",
        "--no-password",
        "--enable-row-security",
        "--file",
    ])
    .arg(&dump.0)
    .arg("--dbname")
    .arg(&url);
    if let Some(p) = &password {
        cmd.env("PGPASSWORD", p);
    }
    let o = cmd
        .output()
        .await
        .context("pg_dump (is the PostgreSQL client installed?)")?;
    anyhow::ensure!(
        o.status.success(),
        "pg_dump: {}",
        String::from_utf8_lossy(&o.stderr).trim()
    );
    let (mut tables, mut verified, mut verify_error) = (BTreeMap::new(), false, None);
    if verify {
        match restore_check(st, &url, password.as_deref(), &dump.0).await {
            Ok(t) => {
                tables = t;
                verified = true;
            }
            Err(e) => verify_error = Some(format!("{e:#}")),
        }
    }
    // Point-in-time recovery: a base backup when due, then every WAL file archived so far
    // (listed after the base backup, so the WAL it needs is included).
    let s0 = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let mut base_tar = None;
    let mut _base_dir = None;
    let mut wal = vec![];
    if let Some(wal_dir) = &cfg.wal_dir {
        if base_due(&cfg.dir, now, s0.int("backup.base_every_days").max(1)) {
            let d = TempDir(cfg.work_dir.join(format!("mydm-base-{id}")));
            let _ = std::fs::remove_dir_all(&d.0);
            let mut cmd = tokio::process::Command::new("pg_basebackup");
            cmd.args([
                "--format=tar",
                "--wal-method=fetch",
                "--checkpoint=fast",
                "--no-password",
                "--pgdata",
            ])
            .arg(&d.0)
            .arg("--dbname")
            .arg(&url);
            if let Some(p) = &password {
                cmd.env("PGPASSWORD", p);
            }
            let o = cmd.output().await.context("pg_basebackup")?;
            anyhow::ensure!(
                o.status.success(),
                "pg_basebackup (the database role needs REPLICATION and pg_hba.conf a replication line): {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            let tar = d.0.join("base.tar");
            anyhow::ensure!(
                tar.exists(),
                "pg_basebackup wrote no base.tar (tablespaces are not supported)"
            );
            base_tar = Some(tar);
            _base_dir = Some(d);
        }
        wal = archived_wal(wal_dir)
            .with_context(|| format!("reading the WAL archive {}", wal_dir.display()))?;
    }
    let blobs = match st.content.as_ref() {
        Some(c) => list_blobs(c.root()),
        None => vec![],
    };
    let config_note = config_note();
    let (dir, rec) = (cfg.dir.clone(), cfg.recipients.clone());
    let content_root = st.content.as_ref().map(|c| c.root().to_path_buf());
    let (id2, dump_path) = (id.to_string(), dump.0.clone());
    let s = s0;
    let keep = (
        s.int("backup.keep_daily").max(1) as usize,
        s.int("backup.keep_weekly").max(0) as usize,
        s.int("backup.keep_monthly").max(0) as usize,
    );
    let (written, pruned) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let w = mdm_backup::write(
            &dir,
            &rec,
            &mdm_backup::Input {
                id: &id2,
                created_at: now,
                app_version: mdm_http::SERVER_VERSION,
                dump: &dump_path,
                config: &config_note,
                content_root: content_root.as_deref(),
                blobs: &blobs,
                tables,
                verified,
                base: base_tar.as_deref(),
                wal: &wal,
            },
        )?;
        // The WAL is in the backup now: take it out of the archive.
        for f in &wal {
            if let Err(e) = std::fs::remove_file(f) {
                tracing::warn!(file = %f.display(), error = %e, "could not remove an archived WAL file");
            }
        }
        let pruned = mdm_backup::prune(&dir, keep.0, keep.1, keep.2)?;
        Ok((w, pruned))
    })
    .await??;
    drop(dump);
    Ok(Done {
        written,
        verified,
        verify_error,
        pruned,
    })
}

/// The URL without its password, and the password.
fn split_password(database_url: &str) -> anyhow::Result<(String, Option<String>)> {
    let mut u =
        url::Url::parse(database_url).map_err(|e| anyhow::anyhow!("MDM_DATABASE_URL: {e}"))?;
    let p = u.password().map(|p| {
        url::form_urlencoded::parse(format!("p={p}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    });
    let _ = u.set_password(None);
    Ok((u.to_string(), p))
}

/// The same server, another database.
fn with_database(url: &str, db: &str) -> String {
    match url::Url::parse(url) {
        Ok(mut u) => {
            u.set_path(&format!("/{db}"));
            u.to_string()
        }
        Err(_) => url.to_string(),
    }
}

/// Restore the dump into a scratch database and compare its tables with the live ones; returns
/// the scratch copy's row counts.
async fn restore_check(
    st: &AppState,
    url: &str,
    password: Option<&str>,
    dump: &Path,
) -> anyhow::Result<BTreeMap<String, i64>> {
    use anyhow::Context;
    sqlx::query(&format!(
        "DROP DATABASE IF EXISTS {SCRATCH_DB} WITH (FORCE)"
    ))
    .execute(&st.pool)
    .await?;
    sqlx::query(&format!("CREATE DATABASE {SCRATCH_DB}"))
        .execute(&st.pool)
        .await
        .context("creating the scratch database (the database role needs CREATEDB)")?;
    let scratch = with_database(url, SCRATCH_DB);
    let r: anyhow::Result<BTreeMap<String, i64>> = async {
        let mut cmd = tokio::process::Command::new("pg_restore");
        cmd.args([
            "--no-owner",
            "--no-privileges",
            "--exit-on-error",
            "--no-password",
            "--dbname",
        ])
        .arg(&scratch)
        .arg(dump);
        if let Some(p) = password {
            cmd.env("PGPASSWORD", p);
        }
        let o = cmd.output().await.context("pg_restore")?;
        anyhow::ensure!(
            o.status.success(),
            "pg_restore: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        );
        let mut opts: sqlx::postgres::PgConnectOptions = scratch.parse()?;
        if let Some(p) = password {
            opts = opts.password(p);
        }
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        let restored = db::table_counts(&pool).await?;
        pool.close().await;
        let live = db::table_counts(&st.pool).await?;
        let missing: Vec<&String> = live.keys().filter(|t| !restored.contains_key(*t)).collect();
        anyhow::ensure!(
            missing.is_empty(),
            "tables missing from the restored copy: {missing:?}"
        );
        Ok(restored)
    }
    .await;
    let _ = sqlx::query(&format!(
        "DROP DATABASE IF EXISTS {SCRATCH_DB} WITH (FORCE)"
    ))
    .execute(&st.pool)
    .await;
    r
}

/// Every blob in the content store (`<root>/sha256/aa/bb/<sha>`).
fn list_blobs(root: &Path) -> Vec<String> {
    let mut out = vec![];
    let walk = |d: &Path| {
        std::fs::read_dir(d)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
    };
    for a in walk(&root.join("sha256")) {
        for b in walk(&a) {
            for f in walk(&b) {
                if let Some(n) = f.file_name().and_then(|n| n.to_str()) {
                    if mdm_content::is_sha256(n) && f.is_file() {
                        out.push(n.to_string());
                    }
                }
            }
        }
    }
    out.sort();
    out
}

/// Which `MDM_*` variables are set, never their values: what a restore must set again.
fn config_note() -> Value {
    let mut names: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| k.starts_with("MDM_"))
        .collect();
    names.sort();
    json!({"set_variables": names})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_line_for_the_status_page() {
        let at = |h: i64| chrono::DateTime::from_timestamp(1_800_000_000 + h * 3600, 0).unwrap();
        let run = |status: &str, h: i64| db::Backup {
            id: uuid::Uuid::nil(),
            backup_id: "b".into(),
            kind: "full".into(),
            target: "/secret/path".into(),
            actor: "system".into(),
            started_at: at(h),
            finished_at: (status != "running").then(|| at(h)),
            status: status.into(),
            size_bytes: None,
            files: None,
            new_blobs: None,
            manifest_sha256: None,
            kids: vec![],
            verified_at: None,
            detail: json!({"error": "disk full at /secret/path"}),
        };
        assert_eq!(
            state_line(false, &[run("done", 0)]),
            json!({"state": "off"})
        );
        assert_eq!(state_line(true, &[]), json!({"state": "none"}));
        assert_eq!(
            state_line(true, &[run("running", 3)]),
            json!({"state": "none"})
        );
        let newest_first = [
            run("running", 3),
            run("skipped", 2),
            run("failed", 1),
            run("done", 0),
        ];
        let v = state_line(true, &newest_first);
        assert_eq!(v["state"], "failed");
        assert_eq!(v["last_at"], 1_800_000_000 + 3600);
        assert_eq!(v["last_good_at"], 1_800_000_000);
        assert!(!v.to_string().contains("secret"));
    }

    #[test]
    fn password_leaves_the_url() {
        let (u, p) =
            super::split_password("postgres://mdm:s%40cret@db:5432/mdm?sslmode=disable").unwrap();
        assert_eq!(u, "postgres://mdm@db:5432/mdm?sslmode=disable");
        assert_eq!(p.as_deref(), Some("s@cret"));
        assert_eq!(
            super::with_database(&u, "mdm_restore_check"),
            "postgres://mdm@db:5432/mdm_restore_check?sslmode=disable"
        );
        let (_, none) = super::split_password("postgres://mdm@db/mdm").unwrap();
        assert!(none.is_none());
    }
}
