// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The branch-site edge (docs/design/network-edge-and-staging-sites.md, phase 1; `MDM_ROLE=edge`):
//! a content cache with no database and no keys. It joins the server once with its one-time
//! token, then over HTTPS asks what its site's devices need (`/edge/v1/wanted`), prefetches it
//! within its size limit, and serves it on the site's LAN at the device paths
//! (`/device/v1/content/{sha256}`, `/mdm/agent/{sha256}`, `/mdm/agent/android/{sha256}.apk`).
//!
//! - **Integrity:** every blob is checked against its SHA-256 as it arrives; devices check it
//!   again against their signed policy, so the edge can't change what installs.
//! - **Access:** devices don't authenticate to the edge (it can't check their credentials
//!   without the database). A blob's 256-bit hash is the key to it, and on a miss the edge
//!   fetches only hashes on its site's wanted list, so the LAN can't use it to pull anything
//!   else from the server.
//! - **WAN down:** what is cached keeps being served; misses answer 503 and devices fall back to
//!   the server (also unreachable) and retry, as without an edge.

use anyhow::{bail, Context, Result};
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use futures_util::StreamExt;
use mdm_content::{is_sha256, ContentStore};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

pub mod tls;

/// What an edge is configured with (from the environment, see `main.rs`).
#[derive(Clone, Debug)]
pub struct Config {
    /// The server's device address (`mdm-device`), e.g. `https://mdm.example:8443`.
    pub server: String,
    /// SHA-256 of the server's root CA, pinned like the agents do; required for https.
    pub ca_sha256: Option<String>,
    /// State and cache directory.
    pub dir: PathBuf,
    /// Largest cache, bytes.
    pub cache_max: u64,
    /// Largest single blob, bytes.
    pub blob_max: u64,
}

/// What the edge knows about its site right now.
#[derive(Default)]
struct Plan {
    wanted: HashMap<String, u64>,
    last_sync: Option<chrono::DateTime<chrono::Utc>>,
    wan_ok: bool,
    over_capacity: bool,
}

pub struct Edge {
    cfg: Config,
    store: ContentStore,
    /// Rebuilt when the edge certificate changes.
    http: Mutex<reqwest::Client>,
    /// The edge certificate is in use (https with mTLS): the bearer credential isn't sent then.
    with_cert: Mutex<bool>,
    credential: Mutex<Option<String>>,
    plan: Mutex<Plan>,
    inflight: Mutex<HashMap<String, Arc<Notify>>>,
}

fn credential_file(dir: &std::path::Path) -> PathBuf {
    dir.join("edge-credential")
}

/// The edge's key (PKCS#8 PEM), its certificate chain (PEM) and the certificate's validity.
const KEY_FILE: &str = "edge-key.pem";
const CERT_FILE: &str = "edge-cert.pem";
const VALIDITY_FILE: &str = "edge-cert.json";

/// A new P-256 key and a CSR for it (the server sets the subject).
fn new_key_and_csr() -> Result<(String, String)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let csr = rcgen::CertificateParams::default()
        .serialize_request(&key)?
        .pem()?;
    Ok((key.serialize_pem(), csr))
}

async fn write_private(path: &std::path::Path, data: &str) -> Result<()> {
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, data).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).await?;
    }
    tokio::fs::rename(&tmp, path).await?;
    Ok(())
}

impl Edge {
    /// An edge with its HTTPS client (root fetched by the pin) and its stored credential.
    pub async fn new(cfg: Config) -> Result<Arc<Self>> {
        tokio::fs::create_dir_all(&cfg.dir).await?;
        let (http, with_cert) = Self::make_client(&cfg).await?;
        let credential = tokio::fs::read_to_string(credential_file(&cfg.dir))
            .await
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Ok(Arc::new(Edge {
            store: ContentStore::new(cfg.dir.join("cache")),
            cfg,
            http: Mutex::new(http),
            with_cert: Mutex::new(with_cert),
            credential: Mutex::new(credential),
            plan: Mutex::new(Plan::default()),
            inflight: Mutex::new(HashMap::new()),
        }))
    }

    /// The client, with the edge certificate when there is one and the server is https.
    async fn make_client(cfg: &Config) -> Result<(reqwest::Client, bool)> {
        let chain = tokio::fs::read_to_string(cfg.dir.join(CERT_FILE))
            .await
            .ok();
        let key = tokio::fs::read_to_string(cfg.dir.join(KEY_FILE)).await.ok();
        let identity = match (&chain, &key) {
            (Some(c), Some(k)) if cfg.server.starts_with("https://") => {
                Some((c.as_str(), k.as_str()))
            }
            _ => None,
        };
        let with_cert = identity.is_some();
        Ok((
            tls::client(&cfg.server, cfg.ca_sha256.as_deref(), &cfg.dir, identity).await?,
            with_cert,
        ))
    }

    fn http(&self) -> reqwest::Client {
        self.http.lock().unwrap().clone()
    }

    /// A request with the edge's sign-in: the certificate (mTLS) when it has one, else the bearer.
    fn signed(&self, r: reqwest::RequestBuilder) -> Result<reqwest::RequestBuilder> {
        if *self.with_cert.lock().unwrap() {
            Ok(r)
        } else {
            Ok(r.bearer_auth(self.bearer()?))
        }
    }

    /// Keep a certificate answer (`{certificate_chain, not_before, not_after}`) with its key.
    async fn save_certificate(&self, cert: &Value, key_pem: &str) -> Result<()> {
        let chain: Vec<&str> = cert["certificate_chain"]
            .as_array()
            .context("no certificate chain")?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        write_private(&self.cfg.dir.join(KEY_FILE), key_pem).await?;
        write_private(&self.cfg.dir.join(CERT_FILE), &chain.concat()).await?;
        write_private(
            &self.cfg.dir.join(VALIDITY_FILE),
            &json!({"not_before": cert["not_before"], "not_after": cert["not_after"]}).to_string(),
        )
        .await?;
        let (http, with_cert) = Self::make_client(&self.cfg).await?;
        *self.http.lock().unwrap() = http;
        *self.with_cert.lock().unwrap() = with_cert;
        Ok(())
    }

    /// Renew the certificate at 70 % of its lifetime, with a new key.
    async fn renew_if_due(&self) -> Result<()> {
        let Ok(v) = tokio::fs::read_to_string(self.cfg.dir.join(VALIDITY_FILE)).await else {
            return Ok(());
        };
        let v: Value = serde_json::from_str(&v)?;
        let parse = |k: &str| {
            v[k].as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&chrono::Utc))
        };
        let (Some(a), Some(b)) = (parse("not_before"), parse("not_after")) else {
            return Ok(());
        };
        if chrono::Utc::now() < a + (b - a) * 7 / 10 {
            return Ok(());
        }
        let (key, csr) = new_key_and_csr()?;
        let r = self
            .signed(self.http().post(self.url("/edge/v1/certificate/renew")))?
            .json(&json!({ "csr": csr }))
            .send()
            .await?;
        if !r.status().is_success() {
            bail!("certificate renewal answered {}", r.status());
        }
        let cert: Value = r.json().await?;
        self.save_certificate(&cert, &key).await?;
        tracing::info!("edge certificate renewed");
        Ok(())
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.cfg.server.trim_end_matches('/'))
    }

    pub fn joined(&self) -> bool {
        self.credential.lock().unwrap().is_some()
    }

    async fn save_credential(&self, c: &str) -> Result<()> {
        let f = credential_file(&self.cfg.dir);
        let tmp = f.with_extension("tmp");
        tokio::fs::write(&tmp, c).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).await?;
        }
        tokio::fs::rename(&tmp, &f).await?;
        *self.credential.lock().unwrap() = Some(c.to_string());
        Ok(())
    }

    /// Join with the one-time token (once; afterwards the stored credential is used).
    pub async fn join(&self, token: &str) -> Result<()> {
        let (key, csr) = new_key_and_csr()?;
        let r = self
            .http()
            .post(self.url("/edge/v1/join"))
            .json(&json!({"token": token, "version": mdm_http::SERVER_VERSION, "csr": csr}))
            .send()
            .await
            .context("cannot reach the server to join")?;
        if !r.status().is_success() {
            bail!(
                "the server refused the join token ({}): ask for a new one",
                r.status()
            );
        }
        let v: Value = r.json().await?;
        let c = v["credential"]
            .as_str()
            .context("no credential in the answer")?;
        self.save_credential(c).await?;
        if v["certificate"].is_object() {
            self.save_certificate(&v["certificate"], &key).await?;
            tracing::info!("edge certificate issued");
        }
        Ok(())
    }

    fn bearer(&self) -> Result<String> {
        self.credential
            .lock()
            .unwrap()
            .clone()
            .context("the edge hasn't joined yet")
    }

    /// One round: fetch the wanted list, prefetch what is missing, evict, report.
    pub async fn sync(&self) -> Result<()> {
        if let Err(e) = self.renew_if_due().await {
            tracing::warn!(error = %format!("{e:#}"), "edge certificate renewal failed; trying again next round");
        }
        let r = self
            .signed(self.http().get(self.url("/edge/v1/wanted")))?
            .send()
            .await;
        let v: Value = match r {
            Ok(r) if r.status().is_success() => r.json().await?,
            Ok(r) => {
                self.plan.lock().unwrap().wan_ok = true;
                bail!("the server answered {} to /edge/v1/wanted", r.status())
            }
            Err(e) => {
                self.plan.lock().unwrap().wan_ok = false;
                return Err(e).context("cannot reach the server");
            }
        };
        match tls::learn_roots(&self.cfg.server, &self.cfg.dir, &v["server_roots"]).await {
            Ok(false) => {}
            Ok(true) => {
                let (http, with_cert) = Self::make_client(&self.cfg).await?;
                *self.http.lock().unwrap() = http;
                *self.with_cert.lock().unwrap() = with_cert;
            }
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "the server's root CAs were not updated")
            }
        }
        let wanted: HashMap<String, u64> = v["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|i| {
                let s = i["sha256"].as_str()?.to_ascii_lowercase();
                is_sha256(&s).then_some((s, i["size"].as_u64().unwrap_or(0)))
            })
            .collect();
        let need: u64 = wanted.values().sum();
        {
            let mut p = self.plan.lock().unwrap();
            p.wanted = wanted.clone();
            p.wan_ok = true;
            p.last_sync = Some(chrono::Utc::now());
            p.over_capacity = need > self.cfg.cache_max;
        }
        self.evict().await?;
        // Prefetch smallest first, so most items are ready soonest; stop at the cap.
        let mut missing: Vec<(String, u64)> = vec![];
        for (s, n) in &wanted {
            if !self.store.exists(s).await {
                missing.push((s.clone(), *n));
            }
        }
        missing.sort_by_key(|(_, n)| *n);
        for (sha, size) in missing {
            if self.cached_bytes().await + size > self.cfg.cache_max {
                tracing::warn!(sha, size, "cache full: not prefetched");
                break;
            }
            if let Err(e) = self.fill(&sha).await {
                tracing::warn!(sha, error = %format!("{e:#}"), "prefetch failed");
            }
        }
        self.report().await
    }

    /// Total bytes in the cache.
    pub async fn cached_bytes(&self) -> u64 {
        self.entries().await.iter().map(|e| e.1).sum()
    }

    /// (sha256, size, last used) of every cached blob (the store keeps them as
    /// `sha256/ab/cd/<sha256>`).
    async fn entries(&self) -> Vec<(String, u64, std::time::SystemTime)> {
        let mut out = vec![];
        let mut dirs = vec![self.store.root().join("sha256")];
        for _ in 0..2 {
            let mut next = vec![];
            for d in dirs {
                let Ok(mut rd) = tokio::fs::read_dir(&d).await else {
                    continue;
                };
                while let Ok(Some(e)) = rd.next_entry().await {
                    if e.file_type().await.map(|t| t.is_dir()).unwrap_or(false) {
                        next.push(e.path());
                    }
                }
            }
            dirs = next;
        }
        for d in dirs {
            let Ok(mut rd) = tokio::fs::read_dir(&d).await else {
                continue;
            };
            while let Ok(Some(f)) = rd.next_entry().await {
                let name = f.file_name().to_string_lossy().to_string();
                if !is_sha256(&name) {
                    continue;
                }
                if let Ok(m) = f.metadata().await {
                    out.push((name, m.len(), m.modified().unwrap_or(std::time::UNIX_EPOCH)));
                }
            }
        }
        out
    }

    /// Remove blobs the site no longer wants, least recently used first, until within the cap.
    /// Wanted blobs are never evicted.
    async fn evict(&self) -> Result<()> {
        let wanted: HashSet<String> = self.plan.lock().unwrap().wanted.keys().cloned().collect();
        let mut entries = self.entries().await;
        let mut total: u64 = entries.iter().map(|e| e.1).sum();
        entries.sort_by_key(|e| e.2);
        for (sha, size, _) in entries {
            if total <= self.cfg.cache_max {
                break;
            }
            if wanted.contains(&sha) {
                continue;
            }
            if self.store.remove(&sha).await.unwrap_or(false) {
                total = total.saturating_sub(size);
                tracing::info!(sha, size, "evicted");
            }
        }
        Ok(())
    }

    /// Download one blob into the cache (single flight: concurrent misses wait for one download).
    pub async fn fill(&self, sha: &str) -> Result<()> {
        loop {
            if self.store.exists(sha).await {
                return Ok(());
            }
            let wait = {
                let mut f = self.inflight.lock().unwrap();
                match f.get(sha) {
                    Some(n) => Some(n.clone()),
                    None => {
                        f.insert(sha.to_string(), Arc::new(Notify::new()));
                        None
                    }
                }
            };
            match wait {
                Some(n) => {
                    // Another request is downloading it; wait, then look again.
                    let notified = n.notified();
                    if self.inflight.lock().unwrap().contains_key(sha) {
                        notified.await;
                    }
                }
                None => {
                    let r = self.download(sha).await;
                    if let Some(n) = self.inflight.lock().unwrap().remove(sha) {
                        n.notify_waiters();
                    }
                    return r;
                }
            }
        }
    }

    async fn download(&self, sha: &str) -> Result<()> {
        let r = self
            .signed(
                self.http()
                    .get(self.url(&format!("/edge/v1/content/{sha}"))),
            )?
            .send()
            .await
            .context("cannot reach the server")?;
        if !r.status().is_success() {
            bail!("the server answered {} for {sha}", r.status());
        }
        let stream = r.bytes_stream().map(|c| c.map_err(|e| e.to_string()));
        self.store
            .put_stream(Box::pin(stream), self.cfg.blob_max, Some(sha))
            .await
            .context("storing (hash checked)")?;
        Ok(())
    }

    /// Tell the server how the edge is doing (shown in the console).
    pub async fn report(&self) -> Result<()> {
        let status = self.status().await;
        let r = self
            .signed(self.http().post(self.url("/edge/v1/status")))?
            .json(&status)
            .send()
            .await?;
        if !r.status().is_success() {
            bail!("the server answered {} to /edge/v1/status", r.status());
        }
        Ok(())
    }

    /// The edge's state: cache, wanted items and what is missing, WAN, last sync.
    pub async fn status(&self) -> Value {
        let entries = self.entries().await;
        let cached: HashSet<&str> = entries.iter().map(|e| e.0.as_str()).collect();
        let (wanted, missing, last_sync, wan_ok, over) = {
            let p = self.plan.lock().unwrap();
            let missing = p
                .wanted
                .keys()
                .filter(|s| !cached.contains(s.as_str()))
                .count();
            (
                p.wanted.len(),
                missing,
                p.last_sync,
                p.wan_ok,
                p.over_capacity,
            )
        };
        json!({
            "version": mdm_http::SERVER_VERSION,
            "cache_bytes": entries.iter().map(|e| e.1).sum::<u64>(),
            "cache_max_bytes": self.cfg.cache_max,
            "items": entries.len(),
            "wanted_items": wanted,
            "missing_items": missing,
            "over_capacity": over,
            "wan_ok": wan_ok,
            "last_sync": last_sync,
        })
    }

    fn is_wanted(&self, sha: &str) -> bool {
        self.plan.lock().unwrap().wanted.contains_key(sha)
    }
}

/// The site LAN's paths: the device content path and the agent package paths, plus health.
pub fn router(edge: Arc<Edge>) -> Router {
    Router::new()
        .route("/device/v1/content/{sha256}", get(content))
        .route("/mdm/agent/{sha256}", get(content))
        .route("/mdm/agent/android/{file}", get(apk))
        .route("/healthz", get(|| async { "ok" }))
        .route("/edge/status", get(local_status))
        .with_state(edge)
}

async fn local_status(State(e): State<Arc<Edge>>) -> Json<Value> {
    // Anyone on the site's LAN can read this: the version goes only to the server.
    let mut s = e.status().await;
    if let Some(o) = s.as_object_mut() {
        o.remove("version");
    }
    Json(s)
}

async fn apk(State(e): State<Arc<Edge>>, Path(file): Path<String>, headers: HeaderMap) -> Response {
    match file.strip_suffix(".apk") {
        Some(sha) => serve(&e, sha, &headers, "application/vnd.android.package-archive").await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn content(
    State(e): State<Arc<Edge>>,
    Path(sha): Path<String>,
    headers: HeaderMap,
) -> Response {
    serve(&e, &sha, &headers, "application/octet-stream").await
}

/// A cached blob (a byte range when asked); on a miss, fetched first when the site wants it.
async fn serve(e: &Edge, sha: &str, headers: &HeaderMap, media_type: &str) -> Response {
    let sha = sha.to_ascii_lowercase();
    if !is_sha256(&sha) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !e.store.exists(&sha).await {
        if !e.is_wanted(&sha) {
            return StatusCode::NOT_FOUND.into_response();
        }
        if let Err(err) = e.fill(&sha).await {
            tracing::warn!(sha, error = %format!("{err:#}"), "on-demand fill failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "300")],
            )
                .into_response();
        }
    }
    let Some(path) = e.store.path(&sha) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // Last used, for eviction.
    let _ = std::fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|f| f.set_modified(std::time::SystemTime::now()));
    let Ok(mut f) = tokio::fs::File::open(&path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let size = f.metadata().await.map(|m| m.len()).unwrap_or(0);
    let (status, start, end) = match range(headers, size) {
        Some(Ok((a, b))) => (StatusCode::PARTIAL_CONTENT, a, b),
        Some(Err(())) => {
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(header::CONTENT_RANGE, format!("bytes */{size}"))],
            )
                .into_response()
        }
        None => (StatusCode::OK, 0, size.saturating_sub(1)),
    };
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    if start > 0 && f.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let len = if size == 0 { 0 } else { end - start + 1 };
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(f.take(len)));
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, media_type.parse().unwrap());
    h.insert(header::CONTENT_LENGTH, len.into());
    h.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    h.insert(header::ETAG, format!("\"{sha}\"").parse().unwrap());
    if status == StatusCode::PARTIAL_CONTENT {
        h.insert(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{size}").parse().unwrap(),
        );
    }
    resp
}

/// One `bytes=a-b`, `bytes=a-` or `bytes=-n` range; None when there is none.
fn range(headers: &HeaderMap, size: u64) -> Option<Result<(u64, u64), ()>> {
    let v = headers.get(header::RANGE)?.to_str().ok()?;
    let spec = v.strip_prefix("bytes=")?;
    if spec.contains(',') || size == 0 {
        return Some(Err(()));
    }
    let (a, b) = spec.split_once('-')?;
    let r = match (a.trim(), b.trim()) {
        ("", n) => {
            let n: u64 = n.parse().ok()?;
            (size.saturating_sub(n.min(size)), size - 1)
        }
        (a, "") => (a.parse().ok()?, size - 1),
        (a, b) => (a.parse().ok()?, b.parse::<u64>().ok()?.min(size - 1)),
    };
    Some(if r.0 <= r.1 && r.0 < size {
        Ok(r)
    } else {
        Err(())
    })
}

/// Run the edge: join if needed, then sync every `every` (retrying sooner while the WAN is down)
/// and serve the LAN on `listener` until shut down.
pub async fn run(
    edge: Arc<Edge>,
    token: Option<String>,
    listener: tokio::net::TcpListener,
    every: Duration,
) -> Result<()> {
    if !edge.joined() {
        let t = token.context("not joined yet: set MDM_EDGE_TOKEN (or MDM_EDGE_TOKEN_FILE) to the join token from the console")?;
        edge.join(&t).await?;
        tracing::info!("joined the server");
    }
    let syncer = edge.clone();
    tokio::spawn(async move {
        loop {
            let wait = match syncer.sync().await {
                Ok(()) => every,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "edge sync failed; serving what is cached");
                    every.min(Duration::from_secs(60))
                }
            };
            tokio::time::sleep(wait).await;
        }
    });
    mdm_http::serve::serve(listener, router(edge), mdm_http::shutdown_signal()).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let h = |v: &str| {
            let mut m = HeaderMap::new();
            m.insert(header::RANGE, v.parse().unwrap());
            m
        };
        assert_eq!(range(&HeaderMap::new(), 10), None);
        assert_eq!(range(&h("bytes=0-3"), 10), Some(Ok((0, 3))));
        assert_eq!(range(&h("bytes=4-"), 10), Some(Ok((4, 9))));
        assert_eq!(range(&h("bytes=-3"), 10), Some(Ok((7, 9))));
        assert_eq!(range(&h("bytes=5-100"), 10), Some(Ok((5, 9))));
        assert_eq!(range(&h("bytes=10-"), 10), Some(Err(())));
        assert_eq!(range(&h("bytes=0-1,3-4"), 10), Some(Err(())));
    }
}
