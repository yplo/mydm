// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! HTTPS to the device API (PLAN.md, "Agent core": pinning, mTLS). The server is trusted only
//! through the tenant root CA: before enrollment by the SHA-256 pin from the one-liner, afterwards
//! by the root certificates stored at enrollment. Once the device has a certificate it logs in
//! with it and stops sending the bearer credential.

use anyhow::{bail, Context, Result};
use mdm_core::secrets::sha256_hex;
use reqwest::{header, Method, StatusCode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{de::DeserializeOwned, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The agent's version: the crate version, or `MDM_AGENT_VERSION` at build time (lab builds that
/// test self-update with a version of their own).
pub const AGENT_VERSION: &str = match option_env!("MDM_AGENT_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

pub fn install_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn pem_certs(pems: &[String]) -> Result<Vec<CertificateDer<'static>>> {
    let mut out = vec![];
    for p in pems {
        for c in CertificateDer::pem_slice_iter(p.as_bytes()) {
            out.push(c.context("bad certificate PEM")?);
        }
    }
    Ok(out)
}

/// SHA-256 (hex) of a root certificate in PEM.
pub fn root_sha256(pem: &str) -> Option<String> {
    let certs = pem_certs(&[pem.to_string()]).ok()?;
    certs.first().map(|c| sha256_hex(c))
}

/// Whether a certificate can be trusted as a root at all.
pub fn check_root(pem: &str) -> Result<()> {
    let certs = pem_certs(&[pem.to_string()])?;
    let [cert] = certs.as_slice() else {
        bail!("one certificate expected");
    };
    rustls::RootCertStore::empty()
        .add(cert.clone())
        .context("unusable root CA")
}

/// TLS settings for one client.
pub struct Tls<'a> {
    pub roots: &'a [String],
    /// Revoked CA certificates (contract §50.6): a chain that presents one is refused. None
    /// before enrollment.
    pub revoked: &'a Revoked,
    /// Device certificate chain and its PKCS#8 key, for mTLS.
    pub identity: Option<(&'a [String], &'a str)>,
}

/// rustls settings trusting only `roots`, with the device certificate when there is one. Returns
/// whether a client certificate is configured. Shared by HTTPS and MQTT.
pub fn tls_config(tls: &Tls) -> Result<(rustls::ClientConfig, bool)> {
    // Certificate dates are checked against the agent's time (crate::clock::now): the system
    // clock, or the known floor while that is impossible (contract §33).
    let builder = rustls::ClientConfig::builder_with_details(provider(), Arc::new(AgentTime))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier(tls.roots, tls.revoked, false)?);
    Ok(match tls.identity {
        Some((chain, key)) if !chain.is_empty() => {
            let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).context("bad device key")?;
            (builder.with_client_auth_cert(pem_certs(chain)?, key)?, true)
        }
        _ => (builder.with_no_client_auth(), false),
    })
}

/// Revoked CA certificates from the signed list of roots (contract §50.6), as SHA-256 (lowercase
/// hex) of the certificate and of its key (SubjectPublicKeyInfo).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revoked {
    pub certs: Vec<String>,
    pub keys: Vec<String>,
}

/// No revoked CA: before enrollment, when no list is held yet.
pub const NO_REVOKED: &Revoked = &Revoked {
    certs: Vec::new(),
    keys: Vec::new(),
};

/// SHA-256 (lowercase hex) of a certificate's SubjectPublicKeyInfo as encoded in it (the same as
/// `mdm_pki::spki_sha256`); `None` when it doesn't parse.
pub fn spki_sha256(der: &[u8]) -> Option<String> {
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(sha256_hex(c.tbs_certificate.subject_pki.raw))
}

/// The server certificate check: the chain must lead to one of `roots` (webpki, as rustls does by
/// default) and present no revoked CA certificate. `ignore_dates` only for signed time.
fn verifier(
    roots: &[String],
    revoked: &Revoked,
    ignore_dates: bool,
) -> Result<Arc<dyn ServerCertVerifier>> {
    let mut store = rustls::RootCertStore::empty();
    for c in pem_certs(roots)? {
        store.add(c).context("unusable root CA")?;
    }
    let webpki =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider())
            .build()
            .context("server certificate verifier")?;
    let inner: Arc<dyn ServerCertVerifier> = if ignore_dates {
        Arc::new(IgnoreDates(webpki))
    } else {
        webpki
    };
    Ok(Arc::new(RefuseRevoked {
        inner,
        revoked: Revoked {
            certs: revoked
                .certs
                .iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
            keys: revoked
                .keys
                .iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
        },
    }))
}

/// Refuses a chain in which the server presents a revoked CA certificate (contract §50.6): every
/// certificate it sends counts, whether or not the path to the root needs it, so a leaked
/// intermediate can't be slipped in beside a good one. A certificate counts as revoked by its own
/// hash or by its key's: whoever holds a leaked key can re-sign the certificate into a valid copy
/// with another hash (an ECDSA signature (r, s) is as valid as (r, n - s)), never with another key.
#[derive(Debug)]
struct RefuseRevoked {
    inner: Arc<dyn ServerCertVerifier>,
    revoked: Revoked,
}

impl RefuseRevoked {
    fn revoked_in<'c>(
        &self,
        end_entity: &CertificateDer<'c>,
        intermediates: &[CertificateDer<'c>],
    ) -> Option<String> {
        if self.revoked.certs.is_empty() && self.revoked.keys.is_empty() {
            return None;
        }
        std::iter::once(end_entity)
            .chain(intermediates)
            .find_map(|c| {
                let h = sha256_hex(c);
                if self.revoked.certs.contains(&h) {
                    return Some(h);
                }
                if self.revoked.keys.is_empty() {
                    return None;
                }
                spki_sha256(c)
                    .filter(|k| self.revoked.keys.contains(k))
                    .map(|_| h)
            })
    }
}

impl ServerCertVerifier for RefuseRevoked {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Some(h) = self.revoked_in(end_entity, intermediates) {
            tracing::warn!(certificate = %h, "the server presented a revoked CA certificate; connection refused");
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Revoked,
            ));
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The revoked CA certificates of the list a device holds (contract §50.6).
pub fn revoked_of(st: &crate::state::State) -> Revoked {
    st.server_trust
        .as_ref()
        .map(|h| Revoked {
            certs: h.list.revoked_sha256(),
            keys: h.list.revoked_spki_sha256(),
        })
        .unwrap_or_default()
}

/// rustls' clock: the agent's time.
#[derive(Debug)]
struct AgentTime;

impl rustls::time_provider::TimeProvider for AgentTime {
    fn current_time(&self) -> Option<UnixTime> {
        let t = crate::clock::now().timestamp();
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            t.max(0) as u64
        )))
    }
}

/// Checks the server's chain against the pinned roots like any other connection, except that a
/// certificate outside its dates is accepted: for signed time only, whose answer is trusted by
/// its signature, nonce and device ID, never by TLS (contract §33).
#[derive(Debug)]
struct IgnoreDates(Arc<rustls::client::WebPkiServerVerifier>);

impl ServerCertVerifier for IgnoreDates {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        match self
            .0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
        {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired
                | rustls::CertificateError::NotValidYet
                | rustls::CertificateError::ExpiredContext { .. }
                | rustls::CertificateError::NotValidYetContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// The client for signed time (`crate::clock::signed`): pinned roots and the device
/// certificate as usual, certificate dates ignored.
pub fn time_client_for(st: &crate::state::State, device_key: Option<&str>) -> Result<Client> {
    if !st.server.starts_with("https://") {
        return client_for(st, device_key);
    }
    let revoked = revoked_of(st);
    let (mut cfg, with_cert) = tls_config(&Tls {
        roots: &st.root_cas,
        revoked: &revoked,
        identity: device_key.map(|k| (st.cert_chain.as_slice(), k)),
    })?;
    cfg.dangerous()
        .set_certificate_verifier(verifier(&st.root_cas, &revoked, true)?);
    Client::with_config(&st.server, cfg, (!with_cert).then(|| st.credential.clone()))
}

/// `mdm.agent_config@1` `dns_memory_minutes` until a policy says otherwise.
pub const DEFAULT_DNS_MEMORY_MINUTES: u64 = 60;

static DNS_MEMORY_MINUTES: AtomicU64 = AtomicU64::new(DEFAULT_DNS_MEMORY_MINUTES);

/// Device addresses found without a DNS record, and when. Kept in memory only: after a restart
/// the agent looks once more.
static NO_RECORD: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);

/// How long a missing record is remembered, from the merged policy (0 = not at all).
pub fn set_dns_memory_minutes(minutes: u64) {
    DNS_MEMORY_MINUTES.store(minutes, Ordering::Relaxed);
}

/// Whether a lookup of `host` that found no record at `seen` still counts at `now`.
fn still_missing(seen: Option<Instant>, now: Instant, minutes: u64) -> bool {
    seen.is_some_and(|s| now.saturating_duration_since(s) < Duration::from_secs(minutes * 60))
}

fn no_record(host: &str) -> bool {
    let minutes = DNS_MEMORY_MINUTES.load(Ordering::Relaxed);
    let map = NO_RECORD.lock().unwrap_or_else(|e| e.into_inner());
    still_missing(
        map.as_ref().and_then(|m| m.get(host).copied()),
        Instant::now(),
        minutes,
    )
}

fn note_record(host: &str, found: bool) {
    let mut map = NO_RECORD.lock().unwrap_or_else(|e| e.into_inner());
    let map = map.get_or_insert_with(HashMap::new);
    if found {
        map.remove(host);
    } else if DNS_MEMORY_MINUTES.load(Ordering::Relaxed) > 0 {
        map.insert(host.to_string(), Instant::now());
    }
}

/// Addresses of `host`, or of the console's name when the device address has no DNS record
/// (`mdm_core::device_address`). Only where to connect: TLS still checks `host`. A missing
/// record is remembered for `dns_memory_minutes`, so that lookup isn't repeated meanwhile.
pub async fn resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if let Some(parent) = mdm_core::device_address::dns_fallback(host) {
        if !no_record(host) {
            // With a final dot, so the network's search domain isn't added: a wildcard record
            // there would answer for a name that has no record.
            let full = format!("{}.", host.trim_end_matches('.'));
            let found = tokio::net::lookup_host((full.as_str(), port)).await;
            note_record(host, found.is_ok());
            if let Ok(a) = found {
                return Ok(a.collect());
            }
        }
        if let Ok(a) = tokio::net::lookup_host((parent, port)).await {
            return Ok(a.collect());
        }
    }
    // Any other name, or one only this machine knows (a hosts file).
    Ok(tokio::net::lookup_host((host, port)).await?.collect())
}

/// [`resolve`] for code that isn't async. Everything that looks the server's name up goes through
/// one of the two: the system's resolver alone doesn't know a device address without a record.
pub fn resolve_blocking(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;
    if let Some(parent) = mdm_core::device_address::dns_fallback(host) {
        if !no_record(host) {
            let full = format!("{}.", host.trim_end_matches('.'));
            let found = (full.as_str(), port).to_socket_addrs();
            note_record(host, found.is_ok());
            if let Ok(a) = found {
                return Ok(a.collect());
            }
        }
        if let Ok(a) = (parent, port).to_socket_addrs() {
            return Ok(a.collect());
        }
    }
    Ok((host, port).to_socket_addrs()?.collect())
}

struct DeviceDns;

impl reqwest::dns::Resolve for DeviceDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs = resolve(name.as_str(), 0).await?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: String,
    bearer: Option<String>,
}

impl Client {
    /// The same client for another address (a branch edge, `mdm.content_sources@1`), without the
    /// device's credential: edges don't check it, and it shouldn't leave for another host.
    pub fn at(&self, base: &str) -> Client {
        Client {
            http: self.http.clone(),
            base: base.trim_end_matches('/').to_string(),
            bearer: None,
        }
    }
}

pub struct Resp {
    pub status: StatusCode,
    pub etag: Option<String>,
    pub body: Vec<u8>,
    /// `Retry-After` in seconds, when the server sent one (contract §37).
    pub retry_after: Option<u64>,
    /// `Mdm-Next-Check-In`: the server is crowded and suggests the next round no sooner.
    pub next_check_in: Option<u64>,
}

/// The server answered `503` or `429` with `Retry-After` (contract §37): it is busy, nothing is
/// wrong with the device. The run loop waits at least `secs` before the next round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy {
    pub status: u16,
    pub secs: u64,
}

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the server is busy ({}); trying again in {} seconds",
            self.status, self.secs
        )
    }
}

impl std::error::Error for Busy {}

/// The server refused a request: its status, and the code and message of its answer. The code says
/// why in a form the agent can act on (`reenrollment_needed`); the message is for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub status: StatusCode,
    pub code: Option<String>,
    pub message: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "server answered {}: {}", self.status, self.message)
    }
}

impl std::error::Error for Refused {}

/// Whether an error is the server refusing with this code.
pub fn refused_with(e: &anyhow::Error, code: &str) -> bool {
    e.chain()
        .filter_map(|c| c.downcast_ref::<Refused>())
        .any(|r| r.code.as_deref() == Some(code))
}

fn retry_after(h: &header::HeaderMap) -> Option<u64> {
    h.get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(mdm_core::backoff::parse_retry_after)
}

/// The `Busy` answer somewhere in an error's chain.
pub fn busy_in(e: &anyhow::Error) -> Option<Busy> {
    e.chain().find_map(|c| c.downcast_ref::<Busy>().copied())
}

impl Resp {
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body)
            .with_context(|| format!("bad response ({})", self.status))
    }
    /// Error unless 2xx, with the server's `{"error":{"message"}}` when there is one.
    pub fn ok(self) -> Result<Self> {
        if self.status.is_success() {
            return Ok(self);
        }
        if let (StatusCode::SERVICE_UNAVAILABLE | StatusCode::TOO_MANY_REQUESTS, Some(secs)) =
            (self.status, self.retry_after)
        {
            return Err(Busy {
                status: self.status.as_u16(),
                secs,
            }
            .into());
        }
        let answer = serde_json::from_slice::<serde_json::Value>(&self.body).unwrap_or_default();
        let message = answer["error"]["message"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| {
                String::from_utf8_lossy(&self.body)
                    .chars()
                    .take(300)
                    .collect()
            });
        Err(Refused {
            status: self.status,
            code: answer["error"]["code"].as_str().map(String::from),
            message,
        }
        .into())
    }
}

/// No answer from `base`, for people: the address they can look up, without the request's own URL
/// (`mdm_core::device_address`).
fn unreachable(e: reqwest::Error, base: &str) -> anyhow::Error {
    let base = mdm_core::device_address::shown(base);
    anyhow::Error::new(e.without_url()).context(format!("cannot reach {base}"))
}

impl Client {
    pub fn new(base: &str, tls: Option<Tls>, bearer: Option<String>) -> Result<Self> {
        let base = base.trim_end_matches('/').to_string();
        let mut b = reqwest::Client::builder()
            .dns_resolver(Arc::new(DeviceDns))
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(15))
            .user_agent(format!("mydm-agent/{AGENT_VERSION}"));
        let mut bearer = bearer;
        if base.starts_with("https://") {
            let tls = tls.context("HTTPS needs the pinned root CA")?;
            let (cfg, with_cert) = tls_config(&tls)?;
            if with_cert {
                // With a certificate the bearer credential is never sent (it could be replayed).
                bearer = None;
            }
            b = b.use_preconfigured_tls(cfg);
        } else if !base.starts_with("http://") {
            bail!("the server address must start with https://");
        }
        Ok(Client {
            http: b.build()?,
            base,
            bearer,
        })
    }

    /// A client over an already built TLS configuration.
    pub fn with_config(
        base: &str,
        cfg: rustls::ClientConfig,
        bearer: Option<String>,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .dns_resolver(Arc::new(DeviceDns))
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(15))
            .user_agent(format!("mydm-agent/{AGENT_VERSION}"))
            .use_preconfigured_tls(cfg)
            .build()?;
        Ok(Client {
            http,
            base: base.trim_end_matches('/').to_string(),
            bearer,
        })
    }

    pub async fn send<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        etag: Option<&str>,
    ) -> Result<Resp> {
        let mut r = self.request(method, path);
        if let Some(e) = etag {
            r = r.header(header::IF_NONE_MATCH, e);
        }
        if let Some(b) = body {
            r = r.json(b);
        }
        self.answer(r).await
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        let r = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header(
                "Mdm-Agent-Version",
                format!("{AGENT_VERSION}; device-api=1"),
            );
        match &self.bearer {
            Some(t) => r.bearer_auth(t),
            None => r,
        }
    }

    async fn answer(&self, r: reqwest::RequestBuilder) -> Result<Resp> {
        let resp = r.send().await.map_err(|e| unreachable(e, &self.base))?;
        let status = resp.status();
        let h = resp.headers();
        let etag = h
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let secs = |name: &str| {
            h.get(name)
                .and_then(|v| v.to_str().ok())
                .and_then(mdm_core::backoff::parse_retry_after)
        };
        let retry_after = secs(header::RETRY_AFTER.as_str());
        let next_check_in = secs("mdm-next-check-in");
        let body = resp.bytes().await?.to_vec();
        Ok(Resp {
            status,
            etag,
            body,
            retry_after,
            next_check_in,
        })
    }

    /// Download a large body in pieces, telling `progress` (bytes so far, size when the server
    /// sent one) as it goes; refuses more than `max` bytes. Used for packages, whose progress the
    /// user's apps show (`crate::progress`).
    pub async fn download(
        &self,
        path: &str,
        max: usize,
        mut progress: impl FnMut(u64, Option<u64>),
    ) -> Result<Vec<u8>> {
        let mut r = self
            .http
            .get(format!("{}{path}", self.base))
            // A package may take far longer than an API call.
            .timeout(Duration::from_secs(3600))
            .header(
                "Mdm-Agent-Version",
                format!("{AGENT_VERSION}; device-api=1"),
            );
        if let Some(t) = &self.bearer {
            r = r.bearer_auth(t);
        }
        let mut resp = r.send().await.map_err(|e| unreachable(e, &self.base))?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        if !status.is_success() {
            let body = resp.bytes().await.unwrap_or_default().to_vec();
            // Not 2xx, so this is the server's error.
            return Resp {
                status,
                etag: None,
                body,
                retry_after,
                next_check_in: None,
            }
            .ok()
            .map(|r| r.body);
        }
        let total = resp.content_length();
        if total.is_some_and(|t| t > max as u64) {
            bail!("larger than {max} bytes");
        }
        let mut body = Vec::with_capacity(total.unwrap_or(0).min(max as u64) as usize);
        progress(0, total);
        while let Some(chunk) = resp.chunk().await? {
            if body.len() + chunk.len() > max {
                bail!("larger than {max} bytes");
            }
            body.extend_from_slice(&chunk);
            progress(body.len() as u64, total);
        }
        Ok(body)
    }

    /// Like [`Client::download`], but written to `out` as it arrives (packages can be larger than
    /// memory should hold, e.g. graphics drivers over 1 GB), hashing as it goes. Returns the
    /// SHA-256 (hex) and the size. `may_wait`: the server may answer [`Busy`] instead when too
    /// many devices download at once (contract §37.1).
    pub async fn download_to(
        &self,
        path: &str,
        max: u64,
        may_wait: bool,
        out: &mut std::fs::File,
        mut progress: impl FnMut(u64, Option<u64>),
    ) -> Result<(String, u64)> {
        use sha2::Digest;
        use std::io::Write;
        let mut r = self
            .http
            .get(format!("{}{path}", self.base))
            .timeout(Duration::from_secs(4 * 3600))
            .header(
                "Mdm-Agent-Version",
                format!("{AGENT_VERSION}; device-api=1"),
            );
        if may_wait {
            r = r.header("Mdm-Download", "scheduled");
        }
        if let Some(t) = &self.bearer {
            r = r.bearer_auth(t);
        }
        let mut resp = r.send().await.map_err(|e| unreachable(e, &self.base))?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        if !status.is_success() {
            let body = resp.bytes().await.unwrap_or_default().to_vec();
            return Resp {
                status,
                etag: None,
                body,
                retry_after,
                next_check_in: None,
            }
            .ok()
            .map(|_| (String::new(), 0));
        }
        let total = resp.content_length();
        if total.is_some_and(|t| t > max) {
            bail!("larger than {max} bytes");
        }
        let mut h = sha2::Sha256::new();
        let mut done = 0u64;
        progress(0, total);
        while let Some(chunk) = resp.chunk().await? {
            if done + chunk.len() as u64 > max {
                bail!("larger than {max} bytes");
            }
            h.update(&chunk);
            out.write_all(&chunk).context("saving the package")?;
            done += chunk.len() as u64;
            progress(done, total);
        }
        out.sync_all().context("saving the package")?;
        Ok((hex::encode(h.finalize()), done))
    }

    pub async fn get(&self, path: &str, etag: Option<&str>) -> Result<Resp> {
        self.send::<()>(Method::GET, path, None, etag).await
    }

    pub async fn post<B: Serialize>(&self, path: &str, body: &B) -> Result<Resp> {
        self.send(Method::POST, path, Some(body), None).await
    }

    pub async fn delete(&self, path: &str) -> Result<Resp> {
        self.send::<()>(Method::DELETE, path, None, None).await
    }

    /// Send a file's bytes.
    pub async fn put_bytes(&self, path: &str, kind: &str, body: Vec<u8>) -> Result<Resp> {
        let r = self
            .request(Method::PUT, path)
            .header(header::CONTENT_TYPE, kind)
            .body(body);
        self.answer(r).await
    }
}

/// Before enrollment: connect once, take the chain the server presents, and return the root
/// certificate whose SHA-256 matches the pin. Nothing from this connection is trusted; the real
/// client then verifies the server normally against that root (including the host name).
pub async fn fetch_pinned_root(base: &str, pin: &str) -> Result<String> {
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Capture(seen.clone())))
        .with_no_client_auth();
    let http = reqwest::Client::builder()
        .dns_resolver(Arc::new(DeviceDns))
        .use_preconfigured_tls(cfg)
        .timeout(Duration::from_secs(20))
        .build()?;
    // Any path will do: only the handshake matters.
    let _ = http
        .get(format!("{}/healthz", base.trim_end_matches('/')))
        .send()
        .await;
    let pin = pin.trim().to_ascii_lowercase().replace(':', "");
    let chain = seen.lock().unwrap().clone();
    if chain.is_empty() {
        bail!(
            "cannot reach {} over TLS",
            mdm_core::device_address::shown(base)
        );
    }
    for der in &chain {
        if sha256_hex(der) == pin {
            return Ok(CertificateDer::from(der.clone()).into_owned().to_pem());
        }
    }
    bail!("the server's certificate chain does not include the pinned root CA ({pin}); refusing to enroll")
}

trait ToPem {
    fn to_pem(&self) -> String;
}

impl ToPem for CertificateDer<'_> {
    fn to_pem(&self) -> String {
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD.encode(self.as_ref());
        let lines: Vec<&str> = b
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    }
}

/// Records the presented chain and accepts it, for [`fetch_pinned_root`] only.
#[derive(Debug)]
struct Capture(Arc<Mutex<Vec<Vec<u8>>>>);

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut v = self.0.lock().unwrap();
        v.push(end_entity.to_vec());
        v.extend(intermediates.iter().map(|c| c.to_vec()));
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The client for an enrolled device.
pub fn client_for(st: &crate::state::State, device_key: Option<&str>) -> Result<Client> {
    let revoked = revoked_of(st);
    let tls = (!st.allow_http || st.server.starts_with("https://")).then(|| Tls {
        roots: &st.root_cas,
        revoked: &revoked,
        identity: device_key.map(|k| (st.cert_chain.as_slice(), k)),
    });
    Client::new(&st.server, tls, Some(st.credential.clone()))
}

#[cfg(test)]
mod tests {
    use super::{resolve_blocking, still_missing};
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    /// The network troubleshooter, the MyDM connection policy and the ransomware cut-off look the
    /// server up without async: a device address with no record leads to the console's name.
    #[test]
    fn a_device_address_without_a_record_is_where_the_console_is() {
        let a = resolve_blocking("mydm-device.127.0.0.1", 8443).unwrap();
        assert_eq!(a, vec!["127.0.0.1:8443".parse::<SocketAddr>().unwrap()]);
        assert!(resolve_blocking("other.127.0.0.1", 8443).is_err());
    }

    #[test]
    fn a_missing_record_is_remembered_for_the_set_time() {
        let seen = Instant::now();
        let later = |m: u64| seen + Duration::from_secs(m * 60);
        assert!(!still_missing(None, seen, 60));
        assert!(still_missing(Some(seen), later(59), 60));
        assert!(!still_missing(Some(seen), later(60), 60));
        assert!(!still_missing(Some(seen), seen, 0));
    }
}
