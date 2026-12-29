// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mdm-supervisor restore --from <backup folder> --identity <key file> [--content-dir DIR]`
//! (docs/design/backup-upgrade-and-rollback.md, "First build"): checks the backup against its
//! manifest, decrypts it with the offline backup key, loads the database dump into the empty
//! database `MDM_DATABASE_URL` names (`pg_restore`) and puts the content blobs back into the
//! content store. It refuses a database that already has tables, so a restore never mixes with a
//! running installation. Run it with the services stopped (`docker compose run --rm mdm
//! mdm-supervisor restore …`), then start the container normally.
//!
//! Point in time: `mdm-supervisor restore --at <time> --from <backup target> --identity <key file>
//! --pgdata-out DIR [--wal-archive DIR] [--content-dir DIR]` doesn't touch a database: it writes a
//! PostgreSQL data folder that recovers to that time (`mdm_backup::restore_pitr`: the newest base
//! backup before it and the WAL of every backup after it) and restores the content those backups
//! need. The admin then starts PostgreSQL on that folder (owned by its user), and MyDM against it.
//!
//! `mdm-supervisor mark-restored` tells a MyDM database that it is an older copy, where MyDM can't
//! notice that itself (a copied disk or virtual machine): `mdm-api` then signs every group's
//! policies again with numbers devices accept (`mdm_api::restored`). A restore marks it by itself.

use anyhow::{bail, Context, Result};
use std::path::PathBuf;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

pub fn run(args: &[String]) -> Result<()> {
    if let Some(at) = arg(args, "--at") {
        return run_at(args, &at);
    }
    let from = PathBuf::from(arg(args, "--from").context("missing --from <backup folder>")?);
    let identity = arg(args, "--identity").context("missing --identity <backup key file>")?;
    let content = arg(args, "--content-dir")
        .or_else(|| std::env::var("MDM_CONTENT_DIR").ok())
        .map(PathBuf::from);
    let (url, password) = database()?;
    let ids = mdm_backup::read_identities(
        &std::fs::read_to_string(&identity).with_context(|| format!("reading {identity}"))?,
    )?;
    let psql = |sql: &str| psql(&url, password.as_deref(), sql);
    let tables = psql("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")?;
    if tables != "0" {
        bail!("the database already has {tables} tables: restore only into an empty database");
    }
    let dump = std::env::temp_dir().join(format!("mydm-restore-{}.dump", std::process::id()));
    let m = mdm_backup::restore_files(&from, &ids, &dump, content.as_deref());
    let m = match m {
        Ok(m) => m,
        Err(e) => {
            let _ = std::fs::remove_file(&dump);
            return Err(e);
        }
    };
    eprintln!(
        "backup {} from {} (MyDM {}): files match the manifest, {} content files restored",
        m.id,
        m.created_at,
        m.app_version,
        if content.is_some() {
            m.content.len()
        } else {
            0
        }
    );
    let mut c = std::process::Command::new("pg_restore");
    c.args([
        "--no-owner",
        "--no-privileges",
        "--exit-on-error",
        "--no-password",
        "--dbname",
    ])
    .arg(&url)
    .arg(&dump);
    if let Some(p) = &password {
        c.env("PGPASSWORD", p);
    }
    let o = c.output();
    let _ = std::fs::remove_file(&dump);
    let o = o.context("pg_restore")?;
    if !o.status.success() {
        bail!("pg_restore: {}", String::from_utf8_lossy(&o.stderr).trim());
    }
    let tables = psql("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")?;
    match psql(MARK) {
        Ok(_) => {}
        // Backups of a release without this table: MyDM's start makes it, too late for the mark.
        Err(e) => eprintln!(
            "could not mark the database as restored ({e:#}); after MyDM's first start run \
             `mdm-supervisor mark-restored`"
        ),
    }
    eprintln!(
        "database restored ({tables} tables); make sure the old server never starts again, then \
         start the container normally"
    );
    Ok(())
}

/// Marks every tenant's database as restored now (`mdm_db::restored::RESTORED` and `PENDING`).
const MARK: &str = "INSERT INTO setup_steps (tenant_id, step, outcome) \
     SELECT id, 'database_restored', 'pending' FROM tenants \
     ON CONFLICT (tenant_id, step) DO UPDATE SET outcome = EXCLUDED.outcome, done_at = now()";

/// `mdm-supervisor mark-restored`.
pub fn mark_restored() -> Result<()> {
    let (url, password) = database()?;
    psql(&url, password.as_deref(), MARK)?;
    eprintln!(
        "marked as restored: MyDM signs every group's policies again within a minute (at its \
         start when it isn't running)"
    );
    Ok(())
}

/// `MDM_DATABASE_URL` without its password, and the password.
fn database() -> Result<(String, Option<String>)> {
    let url = std::env::var("MDM_DATABASE_URL").context("MDM_DATABASE_URL is not set")?;
    split_password(&url)
}

/// One statement through `psql`, its answer trimmed.
fn psql(url: &str, password: Option<&str>, sql: &str) -> Result<String> {
    let mut c = std::process::Command::new("psql");
    c.args(["--no-password", "-tAc", sql, "--dbname", url]);
    if let Some(p) = password {
        c.env("PGPASSWORD", p);
    }
    let o = c
        .output()
        .context("psql (is the PostgreSQL client installed?)")?;
    if !o.status.success() {
        bail!("psql: {}", String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// `--at`: a data folder that recovers to that time.
fn run_at(args: &[String], at: &str) -> Result<()> {
    let at = parse_time(at)?;
    let target = PathBuf::from(
        arg(args, "--from").context("missing --from <backup target folder (MDM_BACKUP_DIR)>")?,
    );
    let out = PathBuf::from(
        arg(args, "--pgdata-out").context("missing --pgdata-out <new PostgreSQL data folder>")?,
    );
    let identity = arg(args, "--identity").context("missing --identity <backup key file>")?;
    let ids = mdm_backup::read_identities(
        &std::fs::read_to_string(&identity).with_context(|| format!("reading {identity}"))?,
    )?;
    let extra = arg(args, "--wal-archive").map(PathBuf::from);
    let content = arg(args, "--content-dir")
        .or_else(|| std::env::var("MDM_CONTENT_DIR").ok())
        .map(PathBuf::from);
    let p = mdm_backup::restore_pitr(&target, &ids, at, &out, extra.as_deref())?;
    let mut blobs = 0;
    if let Some(root) = &content {
        for id in &p.backups {
            let dir = target.join(id);
            let m = mdm_backup::check(&dir)?;
            mdm_backup::restore_content(&dir, &m, &ids, root)?;
            blobs += m.content.len();
        }
    }
    eprintln!(
        "data folder {} recovers to {at}: base backup {}, {} WAL files from {} backups{}",
        out.display(),
        p.base_id,
        p.wal_files,
        p.backups.len(),
        if content.is_some() {
            format!(", content of those backups restored ({blobs} listed)")
        } else {
            String::new()
        }
    );
    eprintln!(
        "next: give the folder to PostgreSQL's user (chown -R 999:999 for the postgres image), start \
         PostgreSQL 17 on it with an empty WAL archive, wait for it to finish recovery (it promotes \
         itself), make sure the old server never starts again, then start MyDM against it"
    );
    Ok(())
}

/// RFC 3339, or `YYYY-MM-DD HH:MM[:SS]` taken as UTC.
fn parse_time(s: &str) -> Result<chrono::DateTime<chrono::Utc>> {
    if let Ok(t) = chrono::DateTime::parse_from_rfc3339(s) {
        return Ok(t.to_utc());
    }
    for f in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(t) = chrono::NaiveDateTime::parse_from_str(s, f) {
            return Ok(t.and_utc());
        }
    }
    bail!("--at {s}: use 2026-12-05T14:30:00Z or \"2026-12-05 14:30\" (UTC)")
}

/// The URL without its password, and the password (decoded).
fn split_password(database_url: &str) -> Result<(String, Option<String>)> {
    let mut u = reqwest::Url::parse(database_url).context("MDM_DATABASE_URL")?;
    let p = u.password().map(|p| {
        let bytes: Vec<u8> = percent_decode(p);
        String::from_utf8_lossy(&bytes).into_owned()
    });
    let _ = u.set_password(None);
    Ok((u.to_string(), p))
}

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn times() {
        let t = super::parse_time("2026-12-05 14:30").unwrap();
        assert_eq!(t.to_rfc3339(), "2026-12-05T14:30:00+00:00");
        let t = super::parse_time("2026-12-05T22:30:00+08:00").unwrap();
        assert_eq!(t.to_rfc3339(), "2026-12-05T14:30:00+00:00");
        assert!(super::parse_time("yesterday").is_err());
    }

    #[test]
    fn password_is_decoded_and_removed() {
        let (u, p) = super::split_password("postgres://mdm:p%40ss@db:5432/mdm").unwrap();
        assert_eq!(u, "postgres://mdm@db:5432/mdm");
        assert_eq!(p.as_deref(), Some("p@ss"));
    }
}
