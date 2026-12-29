// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Malware scan of converted packages (PLAN.md "Malware scan of staged packages before
//! approval"): which scanners run (settings `scan.*`), what a feed may send VirusTotal (public or
//! private), and what the results do to the version (review notes, or rejection under `block`).
//! Errors, timeouts and missing answers never count as clean.

use crate::Staging;
use mdm_db::app_updates as db;
use mdm_feeds::scan::{Clamd, ClamdAddr, ScanResult, Verdict, VirusTotal};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// VirusTotal's address: `MDM_VIRUSTOTAL_URL` (lab and tests) or the real one.
fn virustotal_base() -> String {
    std::env::var("MDM_VIRUSTOTAL_URL")
        .ok()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| "https://www.virustotal.com/".into())
}

pub struct ScanConfig {
    pub mode: String,
    pub clamd: Option<Clamd>,
    pub vt: Option<VirusTotal>,
    pub vt_per_minute: usize,
    pub submit_url: bool,
    pub require_result: bool,
    pub private_clamav_only: bool,
}

/// Recent VirusTotal requests, to stay under `scan.virustotal_per_minute` (one budget per
/// staging process, like the key).
#[derive(Default)]
pub struct RateLimit(Mutex<VecDeque<Instant>>);

static VT_LIMIT: RateLimit = RateLimit(Mutex::new(VecDeque::new()));

impl RateLimit {
    /// Take one request slot, or `false` when the minute's budget is spent.
    pub fn take(&self, per_minute: usize) -> bool {
        let mut q = self.0.lock().expect("lock");
        let now = Instant::now();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            q.pop_front();
        }
        if q.len() >= per_minute.max(1) {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// Whether what a feed hands out may go to VirusTotal beyond its hash: an admin's choice, else
/// private when the feed has a credential, is a lab feed, or its host is an intranet name or a
/// non-public address.
pub fn feed_is_private(feed: &db::Feed) -> bool {
    mdm_feeds::scan::is_private(feed.visibility.as_deref(), &feed.url, feed.has_credential)
}

/// Whether VirusTotal may only be asked about the hash of a file from this address.
pub fn address_is_private(url: &str) -> bool {
    mdm_feeds::scan::is_private(None, url, false)
}

/// What the results mean for the version: review notes, and a rejection reason under `block`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub notes: Vec<String>,
    pub reject: Option<String>,
}

pub fn outcome(cfg: &ScanConfig, results: &[ScanResult], private: bool) -> Outcome {
    let mut out = Outcome::default();
    let detected: Vec<&ScanResult> = results
        .iter()
        .filter(|r| r.verdict == Verdict::Detected)
        .collect();
    if !detected.is_empty() {
        let what = detected
            .iter()
            .map(|r| {
                format!(
                    "{}: {}",
                    r.scanner,
                    if r.names.is_empty() {
                        "detected".to_string()
                    } else {
                        r.names.join(", ")
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        if cfg.mode == "block" {
            out.reject = Some(format!("malware: {what}"));
        } else {
            out.notes.push(format!(
                "malware scan detected something ({what}): check before approving"
            ));
        }
    }
    if cfg.require_result {
        let clamav_clean = results
            .iter()
            .any(|r| r.scanner == "clamav" && r.verdict == Verdict::Clean);
        for r in results {
            let open = match r.verdict {
                Verdict::Pending | Verdict::Error => true,
                Verdict::Unknown => !(private && cfg.private_clamav_only && clamav_clean),
                _ => false,
            };
            if open {
                out.notes.push(format!(
                    "malware scan not finished ({} {}{}): approve by hand with a reason, or wait for a rescan",
                    r.scanner,
                    r.verdict.as_str(),
                    r.detail.as_deref().map(|d| format!(": {d}")).unwrap_or_default()
                ));
            }
        }
    }
    out
}

impl Staging {
    /// The scan settings, with staging's own copies of the VirusTotal keys.
    pub async fn scan_config(&self) -> anyhow::Result<ScanConfig> {
        let v = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
        let clamd = match v.str("scan.clamd").trim() {
            "" => None,
            a => Some(Clamd {
                addr: ClamdAddr::parse(a).map_err(|e| anyhow::anyhow!("scan.clamd: {e}"))?,
                max_bytes: v.int("scan.clamd_max_mb").max(1) as u64 * 1024 * 1024,
                timeout: Duration::from_secs(120),
            }),
        };
        let mut keys = Vec::new();
        for k in ["scan.virustotal_api_key", "scan.virustotal_api_key_next"] {
            if let Some(key) = db::staging_secret(&self.pool, self.tenant_id, k, &self.feed_keys)
                .await
                .map_err(|e| anyhow::anyhow!("{k}: {e}"))?
                .filter(|s| !s.trim().is_empty())
            {
                keys.push(key.trim().to_string());
            }
        }
        let vt = if keys.is_empty() {
            None
        } else {
            let base = url::Url::parse(&virustotal_base())?;
            let lab = mdm_feeds::net::is_lab_url(base.as_str()).then(|| {
                format!(
                    "{}:{}",
                    base.host_str().unwrap_or_default(),
                    base.port_or_known_default().unwrap_or(80)
                )
            });
            let egress = self.current_egress().await?;
            Some(VirusTotal {
                base,
                keys,
                threshold: v.int("scan.virustotal_threshold"),
                trusted: v
                    .str("scan.virustotal_trusted_engines")
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                client: mdm_feeds::net::credentialed_client(lab, &egress),
            })
        };
        Ok(ScanConfig {
            mode: v.str("scan.mode"),
            clamd,
            vt,
            vt_per_minute: v.int("scan.virustotal_per_minute").max(1) as usize,
            submit_url: v.bool("scan.virustotal_submit_url"),
            require_result: v.bool("scan.require_result"),
            private_clamav_only: v.bool("scan.private_clamav_only"),
        })
    }

    /// Scan one stored package with every configured scanner. `download` is the package's own
    /// address, sent to VirusTotal only for public feeds and only when VirusTotal doesn't know it.
    pub async fn scan_package(
        &self,
        cfg: &ScanConfig,
        path: &Path,
        sha256: &str,
        private: bool,
        download: Option<&str>,
    ) -> Vec<ScanResult> {
        let mut out = Vec::new();
        if let Some(c) = &cfg.clamd {
            out.push(c.scan_file(path).await);
        }
        if let Some(vt) = &cfg.vt {
            let r = if VT_LIMIT.take(cfg.vt_per_minute) {
                let r = vt.lookup(sha256).await;
                if r.verdict == Verdict::Unknown && !private && cfg.submit_url {
                    if let Some(u) = download
                        .filter(|u| mdm_feeds::net::parse(u).is_some_and(|p| p.scheme() == "https"))
                    {
                        if VT_LIMIT.take(cfg.vt_per_minute) && vt.submit_url(u).await {
                            let mut r = r.clone();
                            r.verdict = Verdict::Pending;
                            r.detail =
                                Some("address sent to VirusTotal; looked up again later".into());
                            out.push(r);
                            return out;
                        }
                    }
                }
                r
            } else {
                let mut r = ScanResult {
                    scanner: "virustotal".into(),
                    verdict: Verdict::Pending,
                    names: vec![],
                    detections: None,
                    engines: None,
                    engine_version: None,
                    signature_version: None,
                    report_url: None,
                    detail: None,
                };
                r.detail = Some("rate_limited".into());
                r
            };
            out.push(r);
        }
        out
    }
}

impl Staging {
    /// Scan again what admins asked for (`package_scan_requests`), with the current scanners and
    /// signatures, at most `limit` per round. Open versions get the same treatment as a first scan
    /// (notes, or rejection under `block`); an approved version found detected halts its app's
    /// rollout until an admin rolls back or resumes. Returns how many were scanned. Requests stay
    /// queued while no scanner is configured.
    pub async fn rescan_round(&self, limit: i64) -> anyhow::Result<usize> {
        let todo = mdm_db::scans::pending_rescans(&self.pool, self.tenant_id, limit).await?;
        if todo.is_empty() {
            return Ok(0);
        }
        let cfg = self.scan_config().await?;
        if cfg.clamd.is_none() && cfg.vt.is_none() {
            // The requests wait for a scanner, and so does automatic approval: say so on the open
            // versions, so an admin sees why they don't move (the note goes with a clean scan).
            let mut tx = self.pool.begin().await?;
            for r in &todo {
                mdm_db::scans::add_review_notes(
                    &mut tx,
                    self.tenant_id,
                    r.source_id,
                    &r.version,
                    &[mdm_db::scans::NO_SCANNER_NOTE.to_string()],
                )
                .await?;
            }
            tx.commit().await?;
            return Ok(0);
        }
        let mut done = 0;
        for r in todo {
            let private = match db::feed(&self.pool, self.tenant_id, r.feed_id).await? {
                Some(f) => feed_is_private(&f),
                None => true,
            };
            // The stored file, or for a pass-through package (kept only at its source) a
            // temporary copy fetched and checked like the first time, deleted after the scan
            // (docs/design/offline-content.md, "What still needs the file").
            let stored = self.store.path(&r.sha256).filter(|p| p.exists());
            let mut temp = None;
            let unusable = if stored.is_some() {
                None
            } else {
                match mdm_db::pass_through::upstream(&self.pool, self.tenant_id, &r.sha256).await? {
                    Some(u) => match self.fetch_upstream(&u).await? {
                        Ok(spooled) => {
                            temp = Some(spooled);
                            None
                        }
                        Err(crate::pass_through::Unfetched::Failed(why)) => Some(format!(
                            "malware rescan not possible: the package could not be fetched from its source ({why}); approve by hand with a reason, or rescan once it can be"
                        )),
                        Err(crate::pass_through::Unfetched::Changed(why)) => Some(format!(
                            "malware rescan not possible: the package at its source changed ({why}); it is not the file that was checked"
                        )),
                    },
                    None => Some(format!(
                        "malware rescan not possible: the package file {} is not in the content store; convert it again or decide by hand",
                        r.sha256
                    )),
                }
            };
            if let Some(note) = unusable {
                // Nothing to scan: an open version can't get a fresh result, so it goes to an
                // admin instead of being asked for again on every engine pass.
                let mut tx = self.pool.begin().await?;
                if mdm_db::scans::hold_for_review(
                    &mut tx,
                    self.tenant_id,
                    r.source_id,
                    &r.version,
                    std::slice::from_ref(&note),
                )
                .await?
                {
                    mdm_db::audit::append(
                        &mut tx,
                        self.tenant_id,
                        crate::ACTOR,
                        "app_update.needs_review",
                        &format!("app_source:{}", r.source_id),
                        serde_json::json!({"version": r.version, "review": [note]}),
                    )
                    .await?;
                }
                mdm_db::scans::rescan_done(&mut tx, self.tenant_id, r.source_id, &r.version)
                    .await?;
                tx.commit().await?;
                continue;
            }
            let path = match (&stored, &temp) {
                (Some(p), _) => p.clone(),
                (None, Some(t)) => t.path().to_path_buf(),
                (None, None) => unreachable!("an unusable file is handled above"),
            };
            let results = self
                .scan_package(&cfg, &path, &r.sha256, private, None)
                .await;
            drop(temp);
            let mode = r.scan_mode.clone().unwrap_or_else(|| cfg.mode.clone());
            let applied = ScanConfig {
                mode: mode.clone(),
                ..cfg_flags(&cfg)
            };
            let out = outcome(&applied, &results, private);
            let mut tx = self.pool.begin().await?;
            for x in &results {
                mdm_db::scans::insert(
                    &mut tx,
                    self.tenant_id,
                    r.source_id,
                    &r.version,
                    &r.sha256,
                    &mdm_db::scans::NewScan {
                        scanner: &x.scanner,
                        verdict: x.verdict.as_str(),
                        names: &x.names,
                        detections: x.detections,
                        engines: x.engines,
                        engine_version: x.engine_version.as_deref(),
                        signature_version: x.signature_version.as_deref(),
                        report_url: x.report_url.as_deref(),
                        detail: x.detail.as_deref(),
                    },
                )
                .await?;
            }
            mdm_db::audit::append(
                &mut tx,
                self.tenant_id,
                crate::ACTOR,
                "app_update.scanned",
                &format!("app_source:{}", r.source_id),
                serde_json::json!({"version": r.version, "sha256": r.sha256, "rescan": true, "requested_by": r.requested_by,
                       "results": results.iter().map(|x| serde_json::json!({"scanner": x.scanner, "verdict": x.verdict, "names": x.names})).collect::<Vec<_>>()}),
            )
            .await?;
            if mode != "off" {
                let detected = results.iter().any(|x| x.verdict == Verdict::Detected);
                if r.status == "approved" && detected {
                    let names: Vec<String> = results.iter().flat_map(|x| x.names.clone()).collect();
                    db::halt(
                        &mut tx,
                        self.tenant_id,
                        r.source_id,
                        &format!(
                            "malware scan detected approved version {}: {}; roll back or resume",
                            r.version,
                            names.join(", ")
                        ),
                    )
                    .await?;
                    mdm_db::audit::append(
                        &mut tx,
                        self.tenant_id,
                        crate::ACTOR,
                        "app_update.detected_after_approval",
                        &format!("app_source:{}", r.source_id),
                        serde_json::json!({"version": r.version, "names": names}),
                    )
                    .await?;
                } else if let Some(reason) = &out.reject {
                    if mdm_db::scans::reject_detected(
                        &mut tx,
                        self.tenant_id,
                        r.source_id,
                        &r.version,
                        reason,
                    )
                    .await?
                    {
                        mdm_db::audit::append(
                            &mut tx,
                            self.tenant_id,
                            crate::ACTOR,
                            "app_update.rejected",
                            &format!("app_source:{}", r.source_id),
                            serde_json::json!({"version": r.version, "reason": reason}),
                        )
                        .await?;
                    }
                } else if out.notes.is_empty() {
                    // Every scanner answered clean: notes of earlier scans that hadn't answered
                    // (pending, failed, no scanner) are no longer true.
                    mdm_db::scans::drop_unfinished_notes(
                        &mut tx,
                        self.tenant_id,
                        r.source_id,
                        &r.version,
                    )
                    .await?;
                } else {
                    mdm_db::scans::add_review_notes(
                        &mut tx,
                        self.tenant_id,
                        r.source_id,
                        &r.version,
                        &out.notes,
                    )
                    .await?;
                }
            }
            mdm_db::scans::rescan_done(&mut tx, self.tenant_id, r.source_id, &r.version).await?;
            tx.commit().await?;
            done += 1;
        }
        Ok(done)
    }
}

impl Staging {
    /// Asks VirusTotal about files that wait on devices for their approval, by hash only. Without a
    /// key nothing is asked. A lookup that failed is tried again next round.
    pub async fn file_lookup_round(&self, limit: i64) -> anyhow::Result<usize> {
        use mdm_db::trace_learning as files;
        let due = files::lookups_due(&self.pool, self.tenant_id, limit).await?;
        if due.is_empty() {
            return Ok(0);
        }
        let cfg = self.scan_config().await?;
        let Some(vt) = &cfg.vt else { return Ok(0) };
        let mut done = 0;
        for sha in due {
            if !VT_LIMIT.take(cfg.vt_per_minute) {
                break;
            }
            let r = vt.lookup(&sha).await;
            // Pending with an answer: VirusTotal is still at it. Ask again tomorrow.
            let answered = r.verdict != Verdict::Pending || r.engines.is_some();
            if r.verdict == Verdict::Error || !answered {
                tracing::warn!(detail = ?r.detail, "VirusTotal lookup of a file failed");
                break;
            }
            // An old analysis says nothing about today's signatures, as with a device's scan.
            let analysed = r.signature_version.as_deref();
            let analysed = analysed.and_then(|d| d.parse::<i64>().ok()).unwrap_or(0);
            let oldest = chrono::Utc::now()
                - chrono::Duration::days(mdm_core::provenance::FileScan::MAX_SIGNATURE_DAYS);
            let verdict = match r.verdict {
                Verdict::Clean if analysed < oldest.timestamp() => Verdict::Unknown,
                v => v,
            };
            files::looked_up(&self.pool, self.tenant_id, &sha, verdict.as_str(), &r.names).await?;
            done += 1;
        }
        Ok(done)
    }
}

/// The switches of a scan config without its clients (for working out an outcome).
fn cfg_flags(c: &ScanConfig) -> ScanConfig {
    ScanConfig {
        mode: c.mode.clone(),
        clamd: None,
        vt: None,
        vt_per_minute: c.vt_per_minute,
        submit_url: c.submit_url,
        require_result: c.require_result,
        private_clamav_only: c.private_clamav_only,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use serde_json::json;

    fn feed(url: &str, cred: bool, vis: Option<&str>) -> db::Feed {
        db::Feed {
            position: None,
            id: uuid::Uuid::nil(),
            name: "f".into(),
            kind: "nuget_v2".into(),
            url: url.into(),
            options: json!({}),
            credential_enc: None,
            credential_prev_enc: None,
            has_credential: cred,
            poll_minutes: 60,
            trust_dates: false,
            enabled: true,
            created_by: "t".into(),
            created_at: Utc::now(),
            visibility: vis.map(String::from),
        }
    }

    #[test]
    fn feeds_are_private_unless_clearly_public() {
        assert!(!feed_is_private(&feed(
            "https://community.chocolatey.org/api/v2/",
            false,
            None
        )));
        assert!(feed_is_private(&feed(
            "https://community.chocolatey.org/api/v2/",
            true,
            None
        )));
        assert!(feed_is_private(&feed(
            "https://nexus.corp.lan/repo/",
            false,
            None
        )));
        assert!(feed_is_private(&feed("https://pkgs/repo/", false, None)));
        assert!(feed_is_private(&feed(
            "https://10.1.2.3/repo/",
            false,
            None
        )));
        assert!(feed_is_private(&feed(
            "http://127.0.0.1:9000/",
            false,
            None
        )));
        assert!(!feed_is_private(&feed(
            "https://nexus.corp.lan/repo/",
            false,
            Some("public")
        )));
        assert!(feed_is_private(&feed(
            "https://nuget.org/",
            false,
            Some("private")
        )));
    }

    fn r(scanner: &str, v: Verdict) -> ScanResult {
        ScanResult {
            scanner: scanner.into(),
            verdict: v,
            names: if v == Verdict::Detected {
                vec!["Eicar".into()]
            } else {
                vec![]
            },
            detections: None,
            engines: None,
            engine_version: None,
            signature_version: None,
            report_url: None,
            detail: None,
        }
    }

    fn cfg(mode: &str) -> ScanConfig {
        ScanConfig {
            mode: mode.into(),
            clamd: None,
            vt: None,
            vt_per_minute: 4,
            submit_url: true,
            require_result: true,
            private_clamav_only: false,
        }
    }

    #[test]
    fn outcomes_block_warn_and_wait() {
        let clean = [r("clamav", Verdict::Clean), r("virustotal", Verdict::Clean)];
        assert_eq!(outcome(&cfg("block"), &clean, false), Outcome::default());
        let hit = [
            r("clamav", Verdict::Detected),
            r("virustotal", Verdict::Clean),
        ];
        let o = outcome(&cfg("block"), &hit, false);
        assert_eq!(o.reject.as_deref(), Some("malware: clamav: Eicar"));
        let o = outcome(&cfg("warn"), &hit, false);
        assert!(o.reject.is_none() && o.notes[0].contains("Eicar"));
        // Unfinished scans hold the version for review; never clean.
        for v in [Verdict::Pending, Verdict::Error, Verdict::Unknown] {
            let o = outcome(
                &cfg("block"),
                &[r("clamav", Verdict::Clean), r("virustotal", v)],
                false,
            );
            assert_eq!(o.notes.len(), 1, "{v:?}");
        }
        let mut c = cfg("warn");
        c.require_result = false;
        assert!(outcome(&c, &[r("virustotal", Verdict::Error)], false)
            .notes
            .is_empty());
        // Private package VirusTotal doesn't know: ClamAV's clean result is enough when allowed.
        let mut c = cfg("block");
        c.private_clamav_only = true;
        let mixed = [
            r("clamav", Verdict::Clean),
            r("virustotal", Verdict::Unknown),
        ];
        assert!(outcome(&c, &mixed, true).notes.is_empty());
        assert_eq!(outcome(&c, &mixed, false).notes.len(), 1);
    }

    #[test]
    fn rate_limit_counts_a_minute() {
        let l = RateLimit::default();
        assert!(l.take(2) && l.take(2));
        assert!(!l.take(2));
    }
}
