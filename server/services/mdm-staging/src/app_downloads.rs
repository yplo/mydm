// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Installers an admin fetches by their address (docs/design/app-lifecycle-and-internal-app-store.md,
//! "Apps from an address"): staging downloads a queued one from a public https address, checks its
//! hash, reads it (what it is, by its content), looks for malware and puts it in the content store.
//! `mdm-api` adds it to the catalog, through the code of an upload, once the admin says so.
//!
//! The address comes from a person, so it gets the rules of links a feed hands out: every hop must
//! be https and lead to a public address (`mdm_feeds::net`). Error texts never carry an address,
//! since a redirect may lead to a signed one.

use crate::{scan, Staging, ACTOR};
use mdm_db::app_downloads::{self as db, Report, Scan};
use mdm_db::audit;
use mdm_feeds::resume::{self, Outcome, Room, Validators};
use mdm_feeds::{net, site_icons, FeedError};
use serde_json::json;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Waits before going on with a download that broke off without getting any further.
const RETRY_WAITS: [u64; 3] = [5, 15, 60];
/// The longest one download may take, so a server that trickles doesn't hold up the others.
const LONGEST: Duration = Duration::from_secs(6 * 3600);

/// Why a download ended without a file.
enum Stop {
    Cancelled,
    /// For the admin, in plain words; with what was found out about the file, if anything.
    Failed(String, Option<Box<Report>>),
}

impl From<String> for Stop {
    fn from(why: String) -> Stop {
        Stop::Failed(why, None)
    }
}

impl From<&str> for Stop {
    fn from(why: &str) -> Stop {
        Stop::Failed(why.into(), None)
    }
}

/// Something went wrong here, not with the file: logged, and told in general words.
fn ours(e: impl std::fmt::Display) -> Stop {
    tracing::warn!(error = %e, "app download");
    Stop::from("MyDM couldn't work on the file. The server's log says why.")
}

/// Whether trying again soon can help.
fn worth_another_try(e: &FeedError) -> bool {
    match e {
        FeedError::Http(_) | FeedError::Parse(_) => true,
        FeedError::Io(io) => io.kind() == std::io::ErrorKind::UnexpectedEof,
        FeedError::Status { status, .. } => *status >= 500 || *status == 416,
        _ => false,
    }
}

/// The error in plain words, without any address.
fn reason(e: &FeedError, max_mb: u64) -> String {
    match e {
        FeedError::NotFound(_) => "There is no file at this address (404).".into(),
        FeedError::Status {
            status: 401 | 403, ..
        } => "The server refused the download: the file isn't public.".into(),
        FeedError::Status { status, .. } => {
            format!("The server answered with an error ({status}).")
        }
        FeedError::Http(e) if e.is_timeout() => "The server didn't answer in time.".into(),
        FeedError::Http(_) => {
            "The server couldn't be reached, or the connection broke off.".into()
        }
        FeedError::RateLimited { .. } => {
            "The server limits downloads at the moment. Try again later.".into()
        }
        FeedError::TooLarge(_) => format!(
            "The file is larger than allowed ({max_mb} MB: the setting Largest upload, or the disk space left)."
        ),
        FeedError::Refused(m) if m.starts_with("not enough disk space") => {
            "The server doesn't have enough disk space for the file.".into()
        }
        FeedError::Refused(m) if m.ends_with("too many redirects") => {
            "The address only leads from one address to another.".into()
        }
        FeedError::Refused(_) => {
            "The address, or one it leads to, isn't a public https address, or its name can't be found.".into()
        }
        FeedError::Checksum { .. } => "The file doesn't have the expected SHA-256.".into(),
        FeedError::Parse(_) => "The server's answer made no sense.".into(),
        FeedError::Io(_) => "The download broke off.".into(),
    }
}

/// Text from a file, fit to store and show.
fn clean(s: &str) -> Option<String> {
    let s: String = s
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect::<String>()
        .trim()
        .into();
    (!s.is_empty()).then_some(s)
}

fn text(s: Option<&str>) -> Option<String> {
    s.and_then(clean)
}

/// What the file is and says about itself, judged by its content. The error is for the admin.
fn read(path: &Path) -> Result<Report, String> {
    let mut head = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(1024).read_to_end(&mut head))
        .map_err(|e| format!("The file can't be read: {e}"))?;
    if head.starts_with(b"PK") {
        let f = std::fs::File::open(path).map_err(|e| format!("The file can't be read: {e}"))?;
        let i = mdm_apk::parse(std::io::BufReader::new(f)).map_err(|_| {
            "The file is a zip archive, not an Android app (APK). MyDM takes installers: .msi, .exe, .deb, .rpm and .apk."
        })?;
        return Ok(Report {
            format: "apk".into(),
            name: text(i.label.as_deref()).or_else(|| clean(&i.package_name)),
            identifier: clean(&i.package_name),
            version: text(i.version_name.as_deref()).or(Some(i.version_code.to_string())),
            signature: if i.signing_cert_sha256.is_empty() {
                "unsigned"
            } else {
                "signed"
            }
            .into(),
            signer_cert: i.signing_cert_sha256.first().cloned(),
            ..Report::default()
        });
    }
    let i = mdm_pkginfo::inspect_path(path).map_err(|e| match e {
        mdm_pkginfo::Error::Unknown => {
            let start = String::from_utf8_lossy(&head).trim_start().to_ascii_lowercase();
            if start.starts_with("<!doctype") || start.starts_with("<html") || start.starts_with("<?xml") {
                "The address leads to a web page, not to a file. Use the address of the download itself.".into()
            } else {
                "The file is not an installer MyDM can use: .msi, .exe, .deb, .rpm or .apk.".to_string()
            }
        }
        mdm_pkginfo::Error::Damaged(..) => {
            "The file is damaged, or was not downloaded completely.".into()
        }
        mdm_pkginfo::Error::Refused(why) => why,
    })?;
    let mut r = Report {
        format: i.format.into(),
        name: text(i.name.as_deref()),
        identifier: text(i.package_name.as_deref()).or_else(|| text(i.product_code.as_deref())),
        version: text(i.version.as_deref()),
        publisher: text(i.manufacturer.as_deref()),
        architecture: text(i.architecture.as_deref()),
        signature: "not_checked".into(),
        ..Report::default()
    };
    if matches!(i.format, "msi" | "exe") {
        r.signature = match mdm_codesign::is_signed(path) {
            Ok(false) => "unsigned".into(),
            Ok(true) => match mdm_codesign::check(path) {
                Ok(f) => {
                    r.signer = clean(&f.signer);
                    "signed".into()
                }
                Err(_) => "invalid".into(),
            },
            Err(_) => "invalid".into(),
        };
    }
    Ok(r)
}

/// What the admin should look at before adding the file.
fn signature_note(r: &Report) -> Option<String> {
    (r.signature == "invalid").then(|| {
        "The file's signature couldn't be confirmed: it doesn't match the file, or uses a method MyDM can't check. Make sure the file is the one you expect.".into()
    })
}

impl Staging {
    /// Works off the queued downloads. Returns how many were taken. `lab` also allows plain http on
    /// 127.0.0.1 (tests only).
    pub async fn app_download_round(&self, lab: bool) -> anyhow::Result<usize> {
        let mut n = 0;
        while let Some(d) = db::claim(&self.pool, self.tenant_id).await? {
            n += 1;
            let part = self.app_download_part(d.id)?;
            let ended = self.app_download(&d, &part, lab).await;
            resume::discard(&part).await;
            if let Err(Stop::Failed(why, report)) = ended {
                tracing::info!(download = %d.id, %why, "app download failed");
                let mut tx = self.pool.begin().await?;
                if db::failed(&mut tx, self.tenant_id, d.id, &why, report.as_deref()).await? {
                    audit::append(
                        &mut tx,
                        self.tenant_id,
                        ACTOR,
                        "app.download.failed",
                        &format!("app_download:{}", d.id),
                        json!({"address": net::without_query(&d.url), "error": why,
                               "sha256": report.as_ref().map(|r| &r.sha256),
                               "requested_by": d.requested_by}),
                    )
                    .await?;
                }
                tx.commit().await?;
            }
        }
        Ok(n)
    }

    /// Where a download's bytes go until they are checked: a fixed name, so a restarted staging
    /// goes on with the part it finds.
    fn app_download_part(&self, id: Uuid) -> anyhow::Result<PathBuf> {
        Ok(self
            .store
            .tmp_path()?
            .with_file_name(format!("app-download-{id}.part")))
    }

    /// Removes the parts of downloads that were cancelled while staging was stopped (at its start).
    pub async fn app_download_leftovers(&self) -> anyhow::Result<()> {
        let keep = db::unfinished(&self.pool, self.tenant_id).await?;
        let any = self.app_download_part(Uuid::nil())?;
        let Some(dir) = any.parent() else {
            return Ok(());
        };
        let mut files = tokio::fs::read_dir(dir).await?;
        while let Some(f) = files.next_entry().await? {
            let name = f.file_name();
            let id = name
                .to_str()
                .and_then(|n| n.strip_prefix("app-download-"))
                .and_then(|n| n.split('.').next())
                .and_then(|n| Uuid::parse_str(n).ok());
            if id.is_some_and(|id| !keep.contains(&id)) {
                let _ = tokio::fs::remove_file(f.path()).await;
            }
        }
        Ok(())
    }

    async fn app_download(&self, d: &db::Download, part: &Path, lab: bool) -> Result<(), Stop> {
        let values = mdm_db::settings::load(&self.pool, self.tenant_id)
            .await
            .map_err(ours)?;
        // The limit of an upload.
        let max = ((values.int("content.max_upload_mb").max(1) as u64) << 20).min(self.max_bytes);
        let reserve = (values.int("storage.min_free_gb").max(0) as u64) << 30;
        self.app_download_file(d, part, max, reserve, lab).await?;

        let file = part.to_path_buf();
        let (size, sha256) = tokio::task::spawn_blocking(move || digest(&file))
            .await
            .map_err(ours)?
            .map_err(ours)?;
        if d.expected_hash.as_deref().is_some_and(|h| h != sha256) {
            return Err(Stop::Failed(
                format!("The file doesn't have the expected SHA-256; it has {sha256}. Nothing was kept."),
                None,
            ));
        }
        let file = part.to_path_buf();
        let mut report = tokio::task::spawn_blocking(move || read(&file))
            .await
            .map_err(ours)??;
        report.sha256 = sha256;
        report.size = size as i64;

        let mut notes: Vec<String> = signature_note(&report).into_iter().collect();
        self.app_download_scan(d, part, &mut report, &mut notes)
            .await?;

        if !self.app_download_wanted(d.id).await? {
            return Err(Stop::Cancelled);
        }
        let stored = self
            .store
            .adopt(part, max)
            .await
            .map_err(|e| ours(format!("content store: {e}")))?;
        if stored.sha256 != report.sha256 {
            return Err(ours("the file changed on the disk before it was stored"));
        }
        self.app_download_register(d, &report, &notes)
            .await
            .map_err(ours)
    }

    /// Whether nobody cancelled the download meanwhile.
    async fn app_download_wanted(&self, id: Uuid) -> Result<bool, Stop> {
        Ok(db::get(&self.pool, self.tenant_id, id)
            .await
            .map_err(ours)?
            .is_some_and(|d| d.status == "downloading"))
    }

    /// Scan before the file is stored; under `block` a detection ends the download.
    async fn app_download_scan(
        &self,
        d: &db::Download,
        part: &Path,
        report: &mut Report,
        notes: &mut Vec<String>,
    ) -> Result<(), Stop> {
        let cfg = self.scan_config().await.map_err(ours)?;
        if cfg.mode == "off" || (cfg.clamd.is_none() && cfg.vt.is_none()) {
            return Ok(());
        }
        // The address may go to VirusTotal as a public feed's would (setting
        // `scan.virustotal_submit_url`).
        let private = scan::address_is_private(&d.url);
        let results = self
            .scan_package(&cfg, part, &report.sha256, private, Some(&d.url))
            .await;
        report.scans = results
            .iter()
            .map(|r| Scan {
                scanner: r.scanner.clone(),
                verdict: r.verdict.as_str().into(),
                names: r.names.clone(),
                detections: r.detections,
                engines: r.engines,
                detail: r.detail.clone(),
                report_url: r.report_url.clone(),
            })
            .collect();
        let detected = report.scans.iter().any(|s| s.verdict == "detected");
        let clean = report.scans.iter().any(|s| s.verdict == "clean");
        if detected && cfg.mode == "block" {
            return Err(Stop::Failed(
                "The malware scan found something in the file. Nothing was kept.".into(),
                Some(Box::new(report.clone())),
            ));
        }
        if detected {
            notes.push(
                "The malware scan found something in the file. Check it before you add it.".into(),
            );
        } else if !clean {
            notes.push("The malware scan has no clear answer about this file.".into());
        }
        Ok(())
    }

    async fn app_download_register(
        &self,
        d: &db::Download,
        report: &Report,
        notes: &[String],
    ) -> anyhow::Result<()> {
        let media_type = if report.format == "apk" {
            "application/vnd.android.package-archive"
        } else {
            "application/octet-stream"
        };
        let mut tx = self.pool.begin().await?;
        // Registered even when it was cancelled this moment: the cleanup finds registered files.
        mdm_db::apps::register_blob(
            &mut tx,
            self.tenant_id,
            &report.sha256,
            report.size,
            media_type,
            d.filename.as_deref(),
            ACTOR,
        )
        .await?;
        let kept = db::stored(&mut tx, self.tenant_id, d.id, report, notes).await?;
        audit::append(
            &mut tx,
            self.tenant_id,
            ACTOR,
            "content.upload",
            &format!("content:{}", report.sha256),
            json!({"size": report.size, "media_type": media_type, "filename": d.filename,
                   "address": net::without_query(&d.url), "app_download": d.id,
                   "signer": report.signer, "requested_by": d.requested_by}),
        )
        .await?;
        tx.commit().await?;
        tracing::info!(download = %d.id, size = report.size, kept, "app download stored");
        Ok(())
    }

    /// Download to `part`, in as many attempts as it takes while each gets further.
    async fn app_download_file(
        &self,
        d: &db::Download,
        part: &Path,
        max: u64,
        reserve: u64,
        lab: bool,
    ) -> Result<(), Stop> {
        // No configured host: every hop gets the rules for links from outside.
        let c = site_icons::client(self.current_egress().await.map_err(ours)?, lab);
        let started = Instant::now();
        let (done, total) = (AtomicI64::new(0), AtomicI64::new(-1));
        let mut stuck = 0;
        loop {
            let before = done.load(Relaxed);
            let free = self
                .store
                .volume()
                .map(|(_, free)| free.saturating_sub(reserve));
            // A server that doesn't tell the size must not fill the disk either.
            let limit = free.map_or(max, |f| max.min(f));
            let held = Validators::default();
            let room = Room { max: limit, free };
            let attempt = resume::download(&c, &d.url, part, &held, room, |n, t| {
                done.store(n as i64, Relaxed);
                total.store(t.map_or(-1, |t| t as i64), Relaxed);
            });
            tokio::pin!(attempt);
            let mut every = tokio::time::interval(Duration::from_secs(1));
            let result = loop {
                tokio::select! {
                    r = &mut attempt => break r,
                    _ = every.tick() => {
                        let t = total.load(Relaxed);
                        let t = (t >= 0).then_some(t);
                        // A database that doesn't answer for a moment doesn't stop the download.
                        if let Ok(false) = db::progress(
                            &self.pool, self.tenant_id, d.id, done.load(Relaxed), t).await {
                            return Err(Stop::Cancelled);
                        }
                        if started.elapsed() > LONGEST {
                            return Err("The download took longer than 6 hours.".into());
                        }
                    }
                }
            };
            let e = match result {
                Ok(Outcome::Complete(_)) => return Ok(()),
                Ok(Outcome::Unchanged) => {
                    return Err("The server's answer made no sense.".into());
                }
                Err(e) => e,
            };
            let why = reason(&e, limit >> 20);
            if !worth_another_try(&e) {
                return Err(why.into());
            }
            stuck = if done.load(Relaxed) > before {
                0
            } else {
                stuck + 1
            };
            let Some(wait) = RETRY_WAITS.get(stuck) else {
                return Err(why.into());
            };
            if !lab {
                tokio::time::sleep(Duration::from_secs(*wait)).await;
            }
            if !self.app_download_wanted(d.id).await? {
                return Err(Stop::Cancelled);
            }
        }
    }
}

/// Size and SHA-256 of a file, read in pieces.
fn digest(path: &Path) -> std::io::Result<(u64, String)> {
    use sha2::Digest;
    let mut f = std::fs::File::open(path)?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok((size, hex::encode(h.finalize())));
        }
        h.update(&buf[..n]);
        size += n as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(bytes: &[u8]) -> Result<Report, String> {
        let p = std::env::temp_dir().join(format!("mdm-appdl-{}", Uuid::now_v7()));
        std::fs::write(&p, bytes).unwrap();
        let r = read(&p);
        let _ = std::fs::remove_file(&p);
        r
    }

    #[test]
    fn the_kind_comes_from_the_content() {
        let r = file(&mdm_pkginfo::build::deb("htop", "3.3.0", "amd64")).unwrap();
        assert_eq!(
            (r.format.as_str(), r.identifier.as_deref()),
            ("deb", Some("htop"))
        );
        assert_eq!(r.signature, "not_checked");
        let r = file(&mdm_codesign::testing::tiny_exe(b"x")).unwrap();
        assert_eq!(
            (r.format.as_str(), r.signature.as_str()),
            ("exe", "unsigned")
        );
        let e = file(b"\n<!DOCTYPE html><html>Downloads</html>").unwrap_err();
        assert!(e.contains("web page"), "{e}");
        let e = file(b"PK\x03\x04 nothing").unwrap_err();
        assert!(e.contains("zip"), "{e}");
        let e = file(b"#!/bin/sh\necho").unwrap_err();
        assert!(e.contains("not an installer"), "{e}");
    }

    #[test]
    fn reasons_never_carry_an_address() {
        let url = || "https://cdn.example/x?sig=secret".to_string();
        for e in [
            FeedError::NotFound(url()),
            FeedError::Status {
                status: 403,
                url: url(),
            },
            FeedError::Status {
                status: 500,
                url: url(),
            },
            FeedError::Refused(url()),
            FeedError::Parse(url()),
            FeedError::TooLarge(5),
            FeedError::RateLimited {
                url: url(),
                retry_after: 900,
            },
        ] {
            let r = reason(&e, 100);
            assert!(!r.contains("example") && !r.contains("secret"), "{r}");
        }
    }

    #[test]
    fn text_from_files_is_cleaned() {
        assert_eq!(clean(" a\u{0}b\n "), Some("ab".into()));
        assert_eq!(clean("\u{0}"), None);
    }
}
