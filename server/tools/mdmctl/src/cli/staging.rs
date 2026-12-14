// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydmctl staging`: remote staging machines (docs/design/network-edge-and-staging-sites.md,
//! "Remote staging: design (phase 2)"): adding one with its setup file, an air-gapped machine's
//! join request, keys, work export, results import in fixed-size parts (resumed when run again),
//! the bundle log, `sync` of a transfer folder for regular runs, and `split` / `join-parts` for
//! media with a file size limit (offline, no server needed).

use super::*;
use std::io::{Seek, SeekFrom};

#[derive(Subcommand)]
pub enum StagingCmd {
    /// Staging machines with their state, version and last bundles.
    List,
    /// Add a staging machine. Writes its setup file (holds the one-time join token: keep it
    /// secret) for `mdm-staging setup <file>` on the machine.
    Add {
        name: String,
        /// Where to write the setup file (default: `mydm-staging-<name>.json`).
        #[arg(long)]
        setup_file: Option<PathBuf>,
    },
    /// A new join token and setup file for a machine that hasn't joined yet.
    JoinToken {
        machine: String,
        #[arg(long)]
        setup_file: Option<PathBuf>,
    },
    /// Pair an air-gapped machine from the join request file it wrote.
    Join { machine: String, request: PathBuf },
    /// Bundle keys of a machine.
    Keys { machine: String },
    /// Revoke a machine at once (sign-in, certificates, bundle keys).
    Revoke {
        machine: String,
        #[arg(long)]
        yes: bool,
    },
    /// Revoke one bundle key at once.
    RevokeKey {
        machine: String,
        kid: String,
        #[arg(long)]
        yes: bool,
    },
    /// Export a signed work bundle (to a file, or into a folder).
    ExportWork {
        machine: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Import a results bundle (a `.tar`, or the `.parts.json` of a split one), uploaded in
    /// fixed-size parts; run it again after a break and it sends only the missing parts.
    Import {
        machine: String,
        file: PathBuf,
        /// Part size to send in, 1 to 4096 MB (default: the server's setting).
        #[arg(long)]
        part_mb: Option<u64>,
    },
    /// Unfinished uploads of a machine.
    Uploads { machine: String },
    /// Discard an unfinished upload.
    DiscardUpload { machine: String, upload: String },
    /// Bundles exchanged with a machine.
    Bundles { machine: String },
    /// One pass over a transfer folder (run it from cron or Task Scheduler, or with --every):
    /// imports every results bundle in `<dir>/inbox` in number order (moved to `done/`, or to
    /// `failed/` with the reason), then writes a new work bundle to `<dir>/outbox` once the
    /// previous one has been taken away.
    Sync {
        machine: String,
        #[arg(long)]
        dir: PathBuf,
        /// Keep running, one pass every this many minutes.
        #[arg(long)]
        every: Option<u64>,
        /// Part size to send results in, 1 to 4096 MB (default: the server's setting).
        #[arg(long)]
        part_mb: Option<u64>,
    },
    /// Split a bundle into parts of a fixed size with a `.parts.json` index (offline).
    Split {
        file: PathBuf,
        #[arg(long, default_value_t = 1024)]
        part_mb: u64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Join a split bundle from its `.parts.json`, naming any missing or damaged part (offline).
    JoinParts {
        index: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

/// A machine's ID by name or ID (revoked ones only by ID), with its name.
async fn machine(c: &Client, m: &str) -> Result<(String, String)> {
    let v = c.get("staging-machines", &[]).await?;
    v["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|x| x["id"] == m || (x["name"] == m && x["status"] != "revoked"))
        .and_then(|x| {
            Some((
                x["id"].as_str()?.to_string(),
                x["name"].as_str()?.to_string(),
            ))
        })
        .ok_or_else(|| anyhow!("no staging machine {m}"))
}

/// Write a file that holds a secret: created anew, readable by its owner only where the OS allows.
fn write_secret_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(path)
        .with_context(|| format!("creating {} (it must not exist yet)", path.display()))?;
    std::io::Write::write_all(&mut f, data)?;
    Ok(())
}

fn safe_name(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

fn save_setup(ctx: &Ctx, v: &Value, name: &str, file: Option<PathBuf>) -> Result<()> {
    let path =
        file.unwrap_or_else(|| PathBuf::from(format!("mydm-staging-{}.json", safe_name(name))));
    write_secret_file(&path, serde_json::to_string_pretty(&v["setup"])?.as_bytes())?;
    if ctx.out.format == Format::Json {
        ctx.out.json(&json!({"machine": v["machine"], "setup_file": path, "join_expires_at": v["join_expires_at"]}));
    } else {
        ctx.out.object(&v["machine"]);
        println!();
        println!(
            "Setup file written to {} (holds the one-time join token until {}: keep it secret).",
            path.display(),
            v["join_expires_at"].as_str().unwrap_or("?")
        );
        println!(
            "On the staging machine: mdm-staging setup {}",
            path.file_name().unwrap_or_default().to_string_lossy()
        );
        println!("Air-gapped: bring back the join request it writes, then: mydmctl staging join {name} <request.json>");
    }
    Ok(())
}

pub async fn run(ctx: &Ctx, cmd: StagingCmd) -> Result<()> {
    // Offline helpers first: no server needed.
    match cmd {
        StagingCmd::Split { file, part_mb, out } => {
            if part_mb == 0 || part_mb << 20 > mdm_bundle::parts::MAX_PART {
                bail!("--part-mb must be between 1 and 4096 (for FAT32 media at most 4095)");
            }
            let out =
                out.unwrap_or_else(|| file.parent().map(Path::to_path_buf).unwrap_or_default());
            let idx = mdm_bundle::parts::split(&file, part_mb * 1024 * 1024, &out)?;
            ctx.out.object(
                &json!({"name": idx.name, "size": idx.size, "sha256": idx.sha256,
                "part_size": idx.part_size, "parts": idx.parts.len(), "folder": out}),
            );
            return Ok(());
        }
        StagingCmd::JoinParts { index, out } => {
            let idx = mdm_bundle::parts::read_index(&index)?;
            let dir = index.parent().map(Path::to_path_buf).unwrap_or_default();
            let out = out.unwrap_or_else(|| dir.join(&idx.name));
            mdm_bundle::parts::join(
                &idx,
                |n| dir.join(mdm_bundle::parts::part_name(&idx.name, n)),
                &out,
            )?;
            ctx.out
                .object(&json!({"file": out, "size": idx.size, "sha256": idx.sha256}));
            return Ok(());
        }
        _ => {}
    }
    let c = ctx.client()?;
    match cmd {
        StagingCmd::List => {
            let v = c.get("staging-machines", &[]).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "id",
                    "name",
                    "status",
                    "version",
                    "last_work_number",
                    "last_results_number",
                    "last_seen_at",
                ],
            );
        }
        StagingCmd::Add { name, setup_file } => {
            let v = c.post("staging-machines", &json!({"name": name})).await?;
            save_setup(ctx, &v, &name, setup_file)?;
        }
        StagingCmd::JoinToken {
            machine: m,
            setup_file,
        } => {
            let (id, name) = machine(&c, &m).await?;
            let v = c
                .post(
                    &format!("staging-machines/{}/join-token", seg(&id)),
                    &json!({}),
                )
                .await?;
            save_setup(ctx, &v, &name, setup_file)?;
        }
        StagingCmd::Join {
            machine: m,
            request,
        } => {
            let (id, _) = machine(&c, &m).await?;
            let body: Value = serde_json::from_slice(
                &std::fs::read(&request)
                    .with_context(|| format!("reading {}", request.display()))?,
            )
            .context("the join request isn't JSON")?;
            let v = c
                .post(&format!("staging-machines/{}/join", seg(&id)), &body)
                .await?;
            ctx.out.object(&v["machine"]);
        }
        StagingCmd::Keys { machine: m } => {
            let (id, _) = machine(&c, &m).await?;
            let v = c.get("staging-machines", &[]).await?;
            let keys = v["items"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|x| x["id"] == id.as_str())
                .map(|x| x["keys"].clone())
                .unwrap_or(json!([]));
            ctx.out.list(
                &json!({"items": keys}),
                Some("items"),
                &["kid", "status", "created_at", "activated_at", "retired_at"],
            );
        }
        StagingCmd::Revoke { machine: m, yes } => {
            let (id, name) = machine(&c, &m).await?;
            confirm(yes, &format!("Revoke staging machine {name}"), "revoke")?;
            c.delete(&format!("staging-machines/{}", seg(&id))).await?;
            println!("Revoked {name}.");
        }
        StagingCmd::RevokeKey {
            machine: m,
            kid,
            yes,
        } => {
            let (id, name) = machine(&c, &m).await?;
            confirm(yes, &format!("Revoke bundle key {kid} of {name}"), "revoke")?;
            c.delete(&format!("staging-machines/{}/keys/{}", seg(&id), seg(&kid)))
                .await?;
            println!("Revoked key {kid}.");
        }
        StagingCmd::ExportWork { machine: m, out } => {
            let (id, name) = machine(&c, &m).await?;
            let path = export_work(&c, &id, &name, out.as_deref()).await?;
            println!("Work bundle written to {}", path.display());
        }
        StagingCmd::Import {
            machine: m,
            file,
            part_mb,
        } => {
            let (id, _) = machine(&c, &m).await?;
            let v = import(&c, &id, &file, part_mb, true).await?;
            ctx.out.object(&v);
        }
        StagingCmd::Uploads { machine: m } => {
            let (id, _) = machine(&c, &m).await?;
            let v = c
                .get(
                    &format!("staging-machines/{}/results/uploads", seg(&id)),
                    &[],
                )
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "id",
                    "filename",
                    "size",
                    "part_size",
                    "parts",
                    "received",
                    "expires_at",
                ],
            );
        }
        StagingCmd::DiscardUpload { machine: m, upload } => {
            let (id, _) = machine(&c, &m).await?;
            c.delete(&format!(
                "staging-machines/{}/results/uploads/{}",
                seg(&id),
                seg(&upload)
            ))
            .await?;
            println!("Discarded.");
        }
        StagingCmd::Bundles { machine: m } => {
            let (id, _) = machine(&c, &m).await?;
            let v = c
                .get(&format!("staging-machines/{}/bundles", seg(&id)), &[])
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "kind",
                    "number",
                    "acknowledged",
                    "created",
                    "at",
                    "by_actor",
                    "kid",
                ],
            );
        }
        StagingCmd::Sync {
            machine: m,
            dir,
            every,
            part_mb,
        } => {
            let (id, name) = machine(&c, &m).await?;
            loop {
                match sync_once(&c, &id, &name, &dir, part_mb).await {
                    Ok(r) => ctx.out.object(&r),
                    Err(e) if every.is_some() => {
                        eprintln!("sync failed (trying again next time): {e:#}")
                    }
                    Err(e) => return Err(e),
                }
                let Some(min) = every else { break };
                tokio::time::sleep(std::time::Duration::from_secs(min.max(1) * 60)).await;
            }
        }
        StagingCmd::Split { .. } | StagingCmd::JoinParts { .. } => unreachable!(),
    }
    Ok(())
}

/// Export a work bundle; `out` a folder or a file (default: the current folder). Written under a
/// temporary name first, so a copier never takes half a file.
async fn export_work(c: &Client, id: &str, name: &str, out: Option<&Path>) -> Result<PathBuf> {
    let tar = c
        .post_bytes(&format!("staging-machines/{}/work", seg(id)), &json!({}))
        .await?;
    let number = mdm_bundle::peek(tar.as_slice())
        .map(|m| m.number)
        .unwrap_or(0);
    let file = format!("mydm-work-{}-{number:06}.tar", safe_name(name));
    let path = match out {
        Some(p) if p.is_dir() => p.join(file),
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(file),
    };
    let tmp = path.with_extension("tar.tmp");
    std::fs::write(&tmp, &tar).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Import a results bundle in parts, resuming an unfinished upload of the same file. `file` is a
/// bundle, or the `.parts.json` of a split one (its parts are checked against the index, then
/// read in place: no joined copy). `part_mb`: the part size to ask for (default: the server's).
async fn import(
    c: &Client,
    id: &str,
    file: &Path,
    part_mb: Option<u64>,
    progress: bool,
) -> Result<Value> {
    let (paths, name, whole) = if file.to_string_lossy().ends_with(".parts.json") {
        let idx = mdm_bundle::parts::read_index(file)?;
        let dir = file.parent().map(Path::to_path_buf).unwrap_or_default();
        let paths: Vec<PathBuf> = (0..idx.parts.len() as u64)
            .map(|n| dir.join(mdm_bundle::parts::part_name(&idx.name, n)))
            .collect();
        // A missing or damaged part is named before anything is sent.
        let check = paths.clone();
        let want = idx.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            for (n, (p, h)) in check.iter().zip(&want.parts).enumerate() {
                let n = n as u64;
                let len = std::fs::metadata(p)
                    .map_err(|_| mdm_bundle::parts::PartsError::Missing(n))?
                    .len();
                if Some(len) != mdm_bundle::parts::len(want.size, want.part_size, n)
                    || &mdm_bundle::parts::file_sha256(p)? != h
                {
                    return Err(mdm_bundle::parts::PartsError::Damaged(n).into());
                }
            }
            Ok(())
        })
        .await??;
        (paths, idx.name.clone(), Some(idx.sha256.clone()))
    } else {
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("results.tar")
            .to_string();
        (vec![file.to_path_buf()], name, None)
    };
    upload_parts(c, id, paths, &name, whole, part_mb, progress).await
}

/// Read `len` bytes at `offset` of the files in `paths` as one stream, on a blocking thread:
/// a part goes out without being held in memory (parts can be 4 GiB).
fn part_stream(paths: Vec<PathBuf>, offset: u64, len: u64) -> reqwest::Body {
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(4);
    tokio::task::spawn_blocking(move || {
        let run = || -> std::io::Result<()> {
            let mut c = mdm_bundle::parts::Chain::new(paths)?;
            c.seek(SeekFrom::Start(offset))?;
            let mut left = len;
            while left > 0 {
                let mut buf = vec![0u8; left.min(1 << 20) as usize];
                c.read_exact(&mut buf)?;
                left -= buf.len() as u64;
                if tx.blocking_send(Ok(buf)).is_err() {
                    return Ok(()); // the request was dropped
                }
            }
            Ok(())
        };
        if let Err(e) = run() {
            let _ = tx.blocking_send(Err(e));
        }
    });
    let s =
        futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|x| (x, rx)) });
    reqwest::Body::wrap_stream(s)
}

/// The SHA-256 of `len` bytes at `offset` of the files in `paths`.
async fn range_sha256(paths: Vec<PathBuf>, offset: u64, len: u64) -> Result<String> {
    tokio::task::spawn_blocking(move || -> Result<String> {
        use sha2::Digest;
        let mut c = mdm_bundle::parts::Chain::new(paths)?;
        c.seek(SeekFrom::Start(offset))?;
        let mut h = sha2::Sha256::new();
        let mut left = len;
        let mut buf = vec![0u8; 1 << 20];
        while left > 0 {
            let k = left.min(buf.len() as u64) as usize;
            c.read_exact(&mut buf[..k])?;
            h.update(&buf[..k]);
            left -= k as u64;
        }
        Ok(hex::encode(h.finalize()))
    })
    .await?
}

async fn upload_parts(
    c: &Client,
    id: &str,
    paths: Vec<PathBuf>,
    name: &str,
    whole: Option<String>,
    part_mb: Option<u64>,
    progress: bool,
) -> Result<Value> {
    let size = mdm_bundle::parts::Chain::new(paths.clone())?.len();
    if let Some(mb) = part_mb {
        if mb == 0 || mb << 20 > mdm_bundle::parts::MAX_PART {
            bail!("--part-mb must be between 1 and 4096");
        }
    }
    let base = format!("staging-machines/{}/results/uploads", seg(id));
    let open = c.get(&base, &[]).await?;
    let found = open["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|u| u["size"].as_u64() == Some(size) && u["filename"].as_str() == Some(name))
        .cloned();
    let up = match found {
        Some(u) => u,
        None => {
            let sha = match whole {
                Some(h) => h,
                None => range_sha256(paths.clone(), 0, size).await?,
            };
            let mut body = json!({"size": size, "sha256": sha, "filename": name});
            if let Some(mb) = part_mb {
                body["part_size"] = json!(mb << 20);
            }
            c.post(&base, &body).await?
        }
    };
    let upload = up["id"]
        .as_str()
        .ok_or_else(|| anyhow!("the server sent no upload id"))?
        .to_string();
    let part_size = up["part_size"].as_u64().unwrap_or(0);
    let parts = up["parts"].as_u64().unwrap_or(0);
    let have: Vec<u64> = up["received"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .collect();
    for n in 0..parts {
        if have.contains(&n) {
            continue;
        }
        let len = mdm_bundle::parts::len(size, part_size, n).unwrap_or(0);
        let offset = n * part_size;
        let sha = range_sha256(paths.clone(), offset, len).await?;
        let uri = format!("{base}/{}/parts/{n}", seg(&upload));
        let mut tries = 0;
        loop {
            let body = part_stream(paths.clone(), offset, len);
            match c
                .put_bytes(
                    &uri,
                    body,
                    &[
                        ("mdm-part-sha256", sha.clone()),
                        ("content-length", len.to_string()),
                    ],
                )
                .await
            {
                Ok(_) => break,
                Err(e) if tries < 2 && e.downcast_ref::<ApiError>().is_none() => {
                    tries += 1;
                    eprintln!("part {} of {parts}: {e:#}; trying again", n + 1);
                    tokio::time::sleep(std::time::Duration::from_secs(5 * tries)).await;
                }
                Err(e) => {
                    return Err(e.context(format!(
                        "part {} of {parts} failed; run the same command again to send the rest",
                        n + 1
                    )))
                }
            }
        }
        if progress {
            eprintln!("part {} of {parts} sent", n + 1);
        }
    }
    c.post(&format!("{base}/{}/complete", seg(&upload)), &json!({}))
        .await
}

/// One pass of `sync`: inbox in number order, then a fresh work bundle once the last is taken.
async fn sync_once(
    c: &Client,
    id: &str,
    name: &str,
    dir: &Path,
    part_mb: Option<u64>,
) -> Result<Value> {
    let (inbox, outbox, done, failed) = (
        dir.join("inbox"),
        dir.join("outbox"),
        dir.join("done"),
        dir.join("failed"),
    );
    for d in [&inbox, &outbox, &done, &failed] {
        std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
    }
    // Results waiting: whole bundles and split ones (by their index), ordered by bundle number.
    let mut items: Vec<(u64, PathBuf)> = vec![];
    for e in std::fs::read_dir(&inbox)? {
        let p = e?.path();
        let s = p.to_string_lossy().to_string();
        let number = if s.ends_with(".parts.json") {
            // The manifest is the bundle's first entry, so the first part tells the number.
            Some(
                mdm_bundle::parts::read_index(&p)
                    .ok()
                    .and_then(|idx| {
                        let first = inbox.join(mdm_bundle::parts::part_name(&idx.name, 0));
                        let f = std::fs::File::open(first).ok()?;
                        mdm_bundle::peek(std::io::BufReader::new(f)).ok()
                    })
                    .map(|m| m.number)
                    .unwrap_or(u64::MAX - 1),
            )
        } else if s.ends_with(".tar") {
            std::fs::File::open(&p)
                .ok()
                .and_then(|f| mdm_bundle::peek(std::io::BufReader::new(f)).ok())
                .map(|m| m.number)
        } else {
            None
        };
        if let Some(n) = number {
            items.push((n, p));
        }
    }
    items.sort();
    let (mut imported, mut refused) = (vec![], vec![]);
    for (_, p) in items {
        let file = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let outcome = import(c, id, &p, part_mb, false).await;
        // A bundle the server already has counts as done.
        let already = matches!(&outcome, Err(e) if e.downcast_ref::<ApiError>().is_some_and(|a| a.status == reqwest::StatusCode::CONFLICT && a.message.contains("already imported")));
        let target = if outcome.is_ok() || already {
            &done
        } else {
            &failed
        };
        move_bundle(&p, target)?;
        match outcome {
            Ok(v) => imported.push(json!({"file": file, "number": v["number"]})),
            Err(_) if already => imported.push(json!({"file": file, "already_imported": true})),
            Err(e) => {
                let _ =
                    std::fs::write(failed.join(format!("{file}.error.txt")), format!("{e:#}\n"));
                refused.push(json!({"file": file, "error": format!("{e:#}")}));
            }
        }
    }
    // A new work bundle only once the previous one was taken away (staging moves it out).
    let waiting = std::fs::read_dir(&outbox)?
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().starts_with("mydm-work-"));
    let work = if waiting {
        Value::Null
    } else {
        json!(export_work(c, id, name, Some(&outbox)).await?)
    };
    Ok(
        json!({"imported": imported, "refused": refused, "work_written": work, "work_still_waiting": waiting}),
    )
}

/// Move a bundle (and, for a split one, its parts) into `target`.
fn move_bundle(p: &Path, target: &Path) -> Result<()> {
    let s = p.to_string_lossy().to_string();
    let mut files = vec![p.to_path_buf()];
    if let Some(stem) = s.strip_suffix(".parts.json") {
        if let Ok(idx) = mdm_bundle::parts::read_index(p) {
            let dir = p.parent().map(Path::to_path_buf).unwrap_or_default();
            files.extend(
                (0..idx.parts.len() as u64)
                    .map(|n| dir.join(mdm_bundle::parts::part_name(&idx.name, n))),
            );
        }
        let _ = stem;
    }
    for f in files {
        if let Some(n) = f.file_name() {
            let _ = std::fs::rename(&f, target.join(n));
        }
    }
    Ok(())
}
