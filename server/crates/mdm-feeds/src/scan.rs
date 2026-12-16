// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Malware scan of staged packages (PLAN.md "Malware scan of staged packages before approval"):
//! a clamd client (`INSTREAM`, the file streamed from disk, never read into memory) and a
//! VirusTotal client (hash lookup; for public feeds also submitting the package's public
//! download address). Only staging uses these. A scan that can't finish is `error` or `pending`,
//! never `clean`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Clean,
    Detected,
    /// VirusTotal has no record of the file.
    Unknown,
    Error,
    /// Not answered yet (rate limit, service down): asked again later.
    Pending,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Clean => "clean",
            Verdict::Detected => "detected",
            Verdict::Unknown => "unknown",
            Verdict::Error => "error",
            Verdict::Pending => "pending",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResult {
    /// `clamav` or `virustotal`.
    pub scanner: String,
    pub verdict: Verdict,
    /// Detection names, at most 10.
    pub names: Vec<String>,
    pub detections: Option<i64>,
    pub engines: Option<i64>,
    pub engine_version: Option<String>,
    pub signature_version: Option<String>,
    pub report_url: Option<String>,
    pub detail: Option<String>,
}

impl ScanResult {
    fn new(scanner: &str, verdict: Verdict) -> Self {
        ScanResult {
            scanner: scanner.into(),
            verdict,
            names: vec![],
            detections: None,
            engines: None,
            engine_version: None,
            signature_version: None,
            report_url: None,
            detail: None,
        }
    }
    fn with_detail(mut self, d: impl Into<String>) -> Self {
        self.detail = Some(d.into().chars().take(500).collect());
        self
    }
}

/// Whether what a feed hands out may go to VirusTotal beyond its hash: the admin's choice
/// (`app_feeds.visibility`), else [`looks_private`]. Staging decides what it sends with it, and the
/// app-update engine which rule a rescan's results follow.
pub fn is_private(visibility: Option<&str>, url: &str, has_credential: bool) -> bool {
    match visibility {
        Some("public") => false,
        Some("private") => true,
        _ => looks_private(url, has_credential),
    }
}

/// Whether a feed looks private by itself (what an admin can't mark public without an Owner):
/// it has a credential, is a lab feed, or its host is an intranet name or a non-public address.
pub fn looks_private(url: &str, has_credential: bool) -> bool {
    if has_credential || crate::net::is_lab_url(url) {
        return true;
    }
    let Some(u) = crate::net::parse(url) else {
        return true;
    };
    match u.host() {
        Some(url::Host::Ipv4(ip)) => !crate::net::is_public(ip.into()),
        Some(url::Host::Ipv6(ip)) => !crate::net::is_public(ip.into()),
        Some(url::Host::Domain(d)) => {
            let d = d.to_ascii_lowercase();
            !d.contains('.')
                || [
                    ".lan",
                    ".local",
                    ".corp",
                    ".internal",
                    ".home.arpa",
                    ".intranet",
                    ".localdomain",
                ]
                .iter()
                .any(|s| d.ends_with(s))
        }
        None => true,
    }
}

// ---- ClamAV ------------------------------------------------------------------------------

/// Where clamd listens: `unix:/run/clamav/clamd.sock` or `tcp://host:3310`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamdAddr {
    Unix(std::path::PathBuf),
    Tcp(String),
}

impl ClamdAddr {
    pub fn parse(s: &str) -> Result<ClamdAddr, String> {
        let s = s.trim();
        if let Some(p) = s.strip_prefix("unix:") {
            if !p.starts_with('/') {
                return Err("unix: needs an absolute socket path".into());
            }
            return Ok(ClamdAddr::Unix(p.into()));
        }
        if let Some(hp) = s.strip_prefix("tcp://") {
            let hp = hp.trim_end_matches('/');
            let ok = hp
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
            if !ok {
                return Err("tcp:// needs host:port".into());
            }
            return Ok(ClamdAddr::Tcp(hp.into()));
        }
        Err("clamd address must start with unix: or tcp://".into())
    }
}

pub struct Clamd {
    pub addr: ClamdAddr,
    /// Largest file sent (clamd's `StreamMaxLength`); larger is `error: too_large`.
    pub max_bytes: u64,
    pub timeout: Duration,
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// One clamd reply line: (verdict, names, detail). "Heuristics.Limits.Exceeded" and size-limit
/// errors are `error`, never clean.
pub fn parse_clamd_reply(reply: &str) -> (Verdict, Vec<String>, Option<String>) {
    let r = reply.trim_end_matches(['\0', '\n', '\r']).trim();
    let body = r.split_once(": ").map(|(_, b)| b).unwrap_or(r);
    if body == "OK" {
        return (Verdict::Clean, vec![], None);
    }
    if let Some(name) = body.strip_suffix(" FOUND") {
        if name.starts_with("Heuristics.Limits.Exceeded") {
            return (
                Verdict::Error,
                vec![],
                Some(format!("limits exceeded: {name}")),
            );
        }
        return (Verdict::Detected, vec![name.to_string()], None);
    }
    if body.contains("size limit exceeded") {
        return (Verdict::Error, vec![], Some("too_large".into()));
    }
    (Verdict::Error, vec![], Some(body.to_string()))
}

/// `ClamAV 1.4.1/27500/Tue Dec  2 09:15:44 2026` → (`ClamAV 1.4.1`, `27500`).
pub fn parse_clamd_version(v: &str) -> (Option<String>, Option<String>) {
    let mut parts = v.trim_end_matches(['\0', '\n']).trim().split('/');
    let engine = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let sigs = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    (engine, sigs)
}

impl Clamd {
    async fn connect(&self) -> std::io::Result<Box<dyn Stream>> {
        match &self.addr {
            ClamdAddr::Tcp(hp) => Ok(Box::new(tokio::net::TcpStream::connect(hp).await?)),
            #[cfg(unix)]
            ClamdAddr::Unix(p) => Ok(Box::new(tokio::net::UnixStream::connect(p).await?)),
            #[cfg(not(unix))]
            ClamdAddr::Unix(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unix sockets only on Unix",
            )),
        }
    }

    async fn ask(&self, cmd: &[u8]) -> std::io::Result<String> {
        let mut s = self.connect().await?;
        s.write_all(cmd).await?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Engine and signature versions (`zVERSION`).
    pub async fn version(&self) -> (Option<String>, Option<String>) {
        match tokio::time::timeout(self.timeout, self.ask(b"zVERSION\0")).await {
            Ok(Ok(v)) => parse_clamd_version(&v),
            _ => (None, None),
        }
    }

    async fn instream(&self, path: &Path) -> std::io::Result<String> {
        let mut f = tokio::fs::File::open(path).await?;
        let mut s = self.connect().await?;
        s.write_all(b"zINSTREAM\0").await?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            s.write_all(&(n as u32).to_be_bytes()).await?;
            s.write_all(&buf[..n]).await?;
        }
        s.write_all(&0u32.to_be_bytes()).await?;
        s.flush().await?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Scan a file on disk. Unreachable clamd, a timeout or a file over `max_bytes` is `error`.
    pub async fn scan_file(&self, path: &Path) -> ScanResult {
        let base = ScanResult::new("clamav", Verdict::Error);
        let size = match tokio::fs::metadata(path).await {
            Ok(m) => m.len(),
            Err(e) => return base.with_detail(format!("file: {e}")),
        };
        if size > self.max_bytes {
            return base.with_detail("too_large");
        }
        let (engine, sigs) = self.version().await;
        let reply = match tokio::time::timeout(self.timeout, self.instream(path)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return base.with_detail(format!("clamd: {e}")),
            Err(_) => return base.with_detail("clamd: timed out"),
        };
        let (verdict, names, detail) = parse_clamd_reply(&reply);
        ScanResult {
            verdict,
            names,
            detail,
            engine_version: engine,
            signature_version: sigs,
            ..ScanResult::new("clamav", verdict)
        }
    }
}

// ---- VirusTotal --------------------------------------------------------------------------

pub struct VirusTotal {
    /// `https://www.virustotal.com` (or a loopback mock in tests).
    pub base: url::Url,
    /// API keys, current first; the second is tried once when the first is refused (rule 2).
    pub keys: Vec<String>,
    /// Engines that must detect for `detected`.
    pub threshold: i64,
    /// Engines of which one detection is enough.
    pub trusted: Vec<String>,
    pub client: reqwest::Client,
}

/// Verdict from a VirusTotal file object (`GET /api/v3/files/{sha256}`).
pub fn vt_verdict(body: &Value, threshold: i64, trusted: &[String]) -> ScanResult {
    let a = &body["data"]["attributes"];
    let stats = &a["last_analysis_stats"];
    let n = |k: &str| stats[k].as_i64().unwrap_or(0);
    let malicious = n("malicious");
    let engines = ["malicious", "suspicious", "undetected", "harmless"]
        .iter()
        .map(|k| n(k))
        .sum::<i64>();
    let mut names = Vec::new();
    let mut trusted_hit = false;
    if let Some(results) = a["last_analysis_results"].as_object() {
        for (engine, r) in results {
            if r["category"] == "malicious" {
                if trusted.iter().any(|t| t.eq_ignore_ascii_case(engine)) {
                    trusted_hit = true;
                }
                if let Some(name) = r["result"].as_str() {
                    let name = format!("{engine}: {name}");
                    if names.len() < 10 && !names.contains(&name) {
                        names.push(name);
                    }
                }
            }
        }
    }
    let verdict = if engines == 0 {
        Verdict::Pending
    } else if malicious >= threshold.max(1) || trusted_hit {
        Verdict::Detected
    } else {
        Verdict::Clean
    };
    let mut r = ScanResult::new("virustotal", verdict);
    r.names = if verdict == Verdict::Detected {
        names
    } else {
        vec![]
    };
    r.detections = Some(malicious);
    r.engines = Some(engines);
    r.signature_version = a["last_analysis_date"].as_i64().map(|d| d.to_string());
    if verdict == Verdict::Pending {
        r.detail = Some("analysis not finished".into());
    }
    r
}

impl VirusTotal {
    fn url(&self, path: &str) -> Option<url::Url> {
        self.base.join(path).ok()
    }

    fn report(&self, sha: &str) -> String {
        format!("https://www.virustotal.com/gui/file/{sha}")
    }

    /// Look a SHA-256 up. Unknown → `unknown`; 429 → `pending`; refused key → the next key, then
    /// `error: key`.
    pub async fn lookup(&self, sha256: &str) -> ScanResult {
        let base = ScanResult::new("virustotal", Verdict::Error);
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return base.with_detail("not a SHA-256");
        }
        let Some(url) = self.url(&format!("api/v3/files/{}", sha256.to_ascii_lowercase())) else {
            return base.with_detail("bad VirusTotal address");
        };
        for key in self.keys.iter().take(2) {
            let resp = match self
                .client
                .get(url.clone())
                .header("x-apikey", key)
                .timeout(Duration::from_secs(30))
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    return ScanResult::new("virustotal", Verdict::Pending)
                        .with_detail(format!("VirusTotal unreachable: {e}"))
                }
            };
            match resp.status().as_u16() {
                200 => {
                    let body: Value = match resp.json().await {
                        Ok(b) => b,
                        Err(e) => return base.with_detail(format!("answer: {e}")),
                    };
                    let mut r = vt_verdict(&body, self.threshold, &self.trusted);
                    r.report_url = Some(self.report(sha256));
                    return r;
                }
                404 => {
                    let mut r = ScanResult::new("virustotal", Verdict::Unknown);
                    r.report_url = Some(self.report(sha256));
                    return r;
                }
                429 => {
                    return ScanResult::new("virustotal", Verdict::Pending)
                        .with_detail("rate_limited")
                }
                401 | 403 => continue,
                s => {
                    return ScanResult::new("virustotal", Verdict::Pending)
                        .with_detail(format!("HTTP {s}"))
                }
            }
        }
        base.with_detail("key")
    }

    /// Ask VirusTotal to fetch and scan a public download address (public feeds only; the caller
    /// checks). `true` when accepted.
    pub async fn submit_url(&self, download: &str) -> bool {
        let Some(url) = self.url("api/v3/urls") else {
            return false;
        };
        let Some(key) = self.keys.first() else {
            return false;
        };
        self.client
            .post(url)
            .header("x-apikey", key)
            .form(&[("url", download)])
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn clamd_addresses_and_replies() {
        assert_eq!(
            ClamdAddr::parse("tcp://clamav:3310"),
            Ok(ClamdAddr::Tcp("clamav:3310".into()))
        );
        assert!(matches!(
            ClamdAddr::parse("unix:/run/clamav/clamd.sock"),
            Ok(ClamdAddr::Unix(_))
        ));
        for bad in ["clamav:3310", "tcp://clamav", "unix:relative", "http://x:1"] {
            assert!(ClamdAddr::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_clamd_reply("stream: OK\0").0, Verdict::Clean);
        let (v, n, _) = parse_clamd_reply("stream: Win.Test.EICAR_HDB-1 FOUND\0");
        assert_eq!(
            (v, n),
            (Verdict::Detected, vec!["Win.Test.EICAR_HDB-1".to_string()])
        );
        assert_eq!(
            parse_clamd_reply("stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0").0,
            Verdict::Error
        );
        assert_eq!(
            parse_clamd_reply("INSTREAM size limit exceeded. ERROR\0")
                .2
                .as_deref(),
            Some("too_large")
        );
        assert_eq!(parse_clamd_reply("garbage").0, Verdict::Error);
        assert_eq!(
            parse_clamd_version("ClamAV 1.4.1/27500/Tue Dec  2 09:15:44 2026\n"),
            (Some("ClamAV 1.4.1".into()), Some("27500".into()))
        );
    }

    #[test]
    fn virustotal_verdicts() {
        let body = |mal: i64, results: Value| {
            json!({"data": {"attributes": {"last_analysis_stats": {"malicious": mal, "suspicious": 0, "undetected": 60, "harmless": 0},
                   "last_analysis_results": results, "last_analysis_date": 1796000000}}})
        };
        let r = vt_verdict(&body(0, json!({})), 3, &[]);
        assert_eq!((r.verdict, r.engines), (Verdict::Clean, Some(60)));
        let hits = json!({"A": {"category": "malicious", "result": "Trojan.X"}, "B": {"category": "malicious", "result": "Trojan.X"},
                          "C": {"category": "undetected", "result": null}});
        let r = vt_verdict(&body(2, hits.clone()), 3, &[]);
        assert_eq!(r.verdict, Verdict::Clean, "below the threshold");
        assert!(r.names.is_empty());
        let r = vt_verdict(&body(2, hits.clone()), 3, &["b".to_string()]);
        assert_eq!(r.verdict, Verdict::Detected, "a trusted engine is enough");
        assert_eq!(
            r.names,
            vec!["A: Trojan.X".to_string(), "B: Trojan.X".to_string()]
        );
        let r = vt_verdict(&body(3, hits), 3, &[]);
        assert_eq!(r.verdict, Verdict::Detected);
        let r = vt_verdict(
            &json!({"data": {"attributes": {"last_analysis_stats": {}}}}),
            3,
            &[],
        );
        assert_eq!(r.verdict, Verdict::Pending);
    }
}
