// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! One simulated device: how it connects, enrolls and plays a round. It follows the agent
//! (`agent/mdm-agent/src/net.rs` and `agent.rs`): HTTP/1.1, one new connection per round with the
//! device certificate, the round's requests one after the other on it.

use crate::stats::{Recorder, CONNECT};
use anyhow::{bail, ensure, Context, Result};
use chrono::Utc;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use mdm_core::api::{
    AckRequest, CommandResult, ComplianceReport, EnrollRequest, EnrollResponse, InventoryReport,
    SettingReport, SyncResponse,
};
use mdm_core::envelope::{parse_payload, Envelope, KeyManifest, TrustStore};
use mdm_core::policy::{Command, CommandStatus, GroupManifest, Scope, SettingState};
use mdm_core::server_trust::ServerTrust;
use mdm_core::{backoff, Platform};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpSocket;
use uuid::Uuid;

/// The agent's limits: a connection within 15 seconds, an answer within 60.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// The desktop agent's waits after a failed round without a policy that says otherwise: 60 seconds,
/// doubling, at most 15 minutes.
const BACKOFF_START: u64 = 60;
const BACKOFF_CAP: u64 = 900;
/// Settings in every device's report, about what a baseline policy has.
const REPORTED_SETTINGS: usize = 40;
/// Apps in every device's inventory.
const APPS: usize = 150;

// ---- where to -------------------------------------------------------------------------

/// Whether an address can be a lab server's: this machine or a private network.
pub fn is_lab_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_private() || a.is_link_local(),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => is_lab_address(IpAddr::V4(v4)),
            None => {
                let first = a.segments()[0];
                a.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
            }
        },
    }
}

/// A server's address, looked up once, so that name lookups are not part of what is measured.
pub struct Target {
    pub url: String,
    authority: String,
    addr: SocketAddr,
    /// Name to check the certificate for and the check itself; `None` for plain HTTP.
    tls: Option<(ServerName<'static>, Arc<Cached>)>,
}

impl Target {
    /// Refuses an address outside the lab unless `allow_public`.
    pub async fn new(url: &str, ca_pem: Option<&str>, allow_public: bool) -> Result<Target> {
        let u = url::Url::parse(url).with_context(|| format!("not an address: {url}"))?;
        ensure!(
            matches!(u.scheme(), "http" | "https"),
            "{url}: http:// or https:// is needed"
        );
        ensure!(
            matches!(u.path(), "" | "/") && u.username().is_empty() && u.query().is_none(),
            "{url}: give only scheme, name and port"
        );
        let host = u.host_str().context("no host name")?;
        let port = u.port_or_known_default().context("no port")?;
        let bare = host.trim_matches(|c| c == '[' || c == ']').to_string();
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare.as_str(), port))
            .await
            .with_context(|| format!("looking up {bare}"))?
            .collect();
        let addr = *addrs.first().context("the name has no address")?;
        if let (Some(public), false) =
            (addrs.iter().find(|a| !is_lab_address(a.ip())), allow_public)
        {
            bail!(
                "{url} is {}, which is neither this machine nor a private network. This tool \
                 floods a server and fills it with made-up devices: only give it a lab server. \
                 --allow-public-address skips this check",
                public.ip()
            );
        }
        let tls = if u.scheme() == "https" {
            let ca = ca_pem.context("https needs --ca with the lab's root certificate (PEM)")?;
            Some((ServerName::try_from(bare)?, Arc::new(Cached::new(ca)?)))
        } else {
            None
        };
        Ok(Target {
            url: url.trim_end_matches('/').to_string(),
            authority: format!("{host}:{port}"),
            addr,
            tls,
        })
    }

    pub fn is_https(&self) -> bool {
        self.tls.is_some()
    }

    pub fn ip(&self) -> IpAddr {
        self.addr.ip()
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static ONE: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    ONE.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

fn pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .map(|c| c.context("bad certificate PEM"))
        .collect()
}

/// Checks the server's certificate chain once and then accepts the same bytes again: thousands of
/// devices repeating the check would measure this machine. The server's signature in every handshake
/// is still checked, so each connection proves the server holds the key.
#[derive(Debug)]
struct Cached {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    good: OnceLock<Vec<CertificateDer<'static>>>,
}

impl Cached {
    fn new(ca_pem: &str) -> Result<Cached> {
        let mut roots = rustls::RootCertStore::empty();
        for c in pem_certs(ca_pem)? {
            roots.add(c).context("unusable root certificate")?;
        }
        ensure!(!roots.is_empty(), "no certificate in the --ca file");
        Ok(Cached {
            inner: rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                provider(),
            )
            .build()?,
            good: OnceLock::new(),
        })
    }
}

impl ServerCertVerifier for Cached {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let chain = || std::iter::once(end_entity).chain(intermediates);
        if let Some(good) = self.good.get() {
            if good.len() == intermediates.len() + 1
                && good
                    .iter()
                    .zip(chain())
                    .all(|(a, b)| a.as_ref() == b.as_ref())
            {
                return Ok(ServerCertVerified::assertion());
            }
        }
        let ok =
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        let _ = self
            .good
            .set(chain().map(|c| c.clone().into_owned()).collect());
        Ok(ok)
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

fn tls_config(
    check: Arc<Cached>,
    identity: Option<(&[String], &str)>,
) -> Result<Arc<ClientConfig>> {
    let b = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(check);
    let mut c = match identity {
        Some((chain, key)) => {
            let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).context("bad device key")?;
            b.with_client_auth_cert(pem_certs(&chain.join("\n"))?, key)?
        }
        None => b.with_no_client_auth(),
    };
    // An agent makes a new client every round, so it never resumes a session.
    c.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(c))
}

// ---- one connection -------------------------------------------------------------------

/// Why a round ended early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    /// This machine has no socket or port left: nothing the server did.
    Client(String),
    /// No connection, or no answer on it.
    Lost(String),
    /// `503` or `429` with `Retry-After` seconds.
    Busy(u64),
    /// Another status than the agent expects.
    Status(u16),
    /// An answer that can't be read.
    Unreadable(String),
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fail::Client(e) => write!(f, "this machine: {e}"),
            Fail::Lost(e) => write!(f, "no answer: {e}"),
            Fail::Busy(s) => write!(f, "busy, try again in {s} s"),
            Fail::Status(s) => write!(f, "HTTP {s}"),
            Fail::Unreadable(e) => write!(f, "unreadable answer: {e}"),
        }
    }
}

/// Whether an operating system error means that this machine ran out of sockets, ports or memory.
pub fn is_client_limit(e: &std::io::Error) -> bool {
    let codes: &[i32] = if cfg!(windows) {
        // WSAEMFILE, WSAEADDRINUSE, WSAEADDRNOTAVAIL, WSAENOBUFS
        &[10024, 10048, 10049, 10055]
    } else {
        // ENOMEM, ENFILE, EMFILE, EADDRINUSE, EADDRNOTAVAIL, ENOBUFS
        &[12, 23, 24, 98, 99, 105]
    };
    e.raw_os_error().is_some_and(|c| codes.contains(&c))
}

fn io_fail(e: std::io::Error) -> Fail {
    if is_client_limit(&e) {
        Fail::Client(e.to_string())
    } else if e.kind() == std::io::ErrorKind::InvalidData {
        // rustls: which check failed.
        Fail::Lost(e.to_string().chars().take(100).collect())
    } else {
        Fail::Lost(e.kind().to_string())
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// A connection of one round.
pub struct Conn {
    tx: SendRequest<Full<Bytes>>,
    authority: String,
    /// The agent's version, as it names itself.
    version: String,
    /// `Authorization`, only where there is no certificate.
    bearer: Option<String>,
}

pub struct Answer {
    pub status: u16,
    pub etag: Option<String>,
    pub next_check_in: Option<u64>,
    pub body: Bytes,
}

impl Answer {
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> std::result::Result<T, Fail> {
        serde_json::from_slice(&self.body).map_err(|e| Fail::Unreadable(e.to_string()))
    }
}

impl Conn {
    async fn open(
        target: &Target,
        source: Option<IpAddr>,
        tls: Option<Arc<ClientConfig>>,
        bearer: Option<String>,
        version: &str,
    ) -> std::result::Result<Conn, Fail> {
        let connect = async {
            let sock = if target.addr.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            if let Some(ip) = source {
                sock.bind(SocketAddr::new(ip, 0))?;
            }
            let tcp = sock.connect(target.addr).await?;
            tcp.set_nodelay(true)?;
            let io: Box<dyn Stream> = match (&target.tls, tls) {
                (Some((name, _)), Some(cfg)) => Box::new(
                    tokio_rustls::TlsConnector::from(cfg)
                        .connect(name.clone(), tcp)
                        .await?,
                ),
                _ => Box::new(tcp),
            };
            std::io::Result::Ok(io)
        };
        let io = tokio::time::timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| Fail::Lost("no connection within 15 s".into()))?
            .map_err(io_fail)?;
        let (tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| Fail::Lost(e.to_string()))?;
        // Ends, and closes the connection, when `tx` is dropped after the round.
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Conn {
            tx,
            authority: target.authority.clone(),
            version: version.to_string(),
            bearer,
        })
    }

    async fn send(
        &mut self,
        rec: &Recorder,
        route: &'static str,
        method: &str,
        path: &str,
        etag: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> std::result::Result<Answer, Fail> {
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", &self.authority)
            .header("user-agent", format!("mydm-agent/{}", self.version))
            .header(
                "mdm-agent-version",
                format!("{}; device-api=1", self.version),
            );
        if let Some(b) = &self.bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        if let Some(e) = etag {
            req = req.header("if-none-match", e);
        }
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let req = req
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| Fail::Unreadable(e.to_string()))?;
        let started = Instant::now();
        let exchange = async {
            self.tx.ready().await?;
            let resp = self.tx.send_request(req).await?;
            let (head, body) = resp.into_parts();
            Ok::<_, hyper::Error>((head, body.collect().await?.to_bytes()))
        };
        let lost = |why: String| {
            rec.broken(route, &why);
            Fail::Lost(why)
        };
        let (head, body) = tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| lost("no answer within 60 s".into()))?
            .map_err(|e| lost(e.to_string()))?;
        let status = head.status.as_u16();
        rec.answer(route, status, started.elapsed());
        let header = |name: &str| head.headers.get(name).and_then(|v| v.to_str().ok());
        if matches!(status, 503 | 429) {
            return Err(
                match header("retry-after").and_then(backoff::parse_retry_after) {
                    Some(s) => Fail::Busy(s),
                    None => Fail::Status(status),
                },
            );
        }
        Ok(Answer {
            status,
            etag: header("etag").map(str::to_string),
            next_check_in: header("mdm-next-check-in").and_then(|v| v.trim().parse().ok()),
            body,
        })
    }
}

/// Failed rounds in a row as the agent counts them: how many, and whether the last was a busy answer.
#[derive(Clone, Copy, Default)]
pub struct Failures {
    pub count: u32,
    pub busy: bool,
}

impl Failures {
    pub fn add(&mut self, fail: &Fail) -> u32 {
        let busy = matches!(fail, Fail::Busy(_));
        self.count = backoff::count(self.count, self.busy, busy);
        self.busy = busy;
        self.count
    }
}

/// Seconds until the next try after `failures` failed rounds in a row, as the agent counts them
/// (`mdm_core::backoff`): its own backoff, or what a busy server names if that is longer. `units`
/// are random numbers in `[0, 1)`.
pub fn wait_after(fail: &Fail, failures: u32, units: (f64, f64)) -> u64 {
    let own = backoff::delay(BACKOFF_START, BACKOFF_CAP, failures, units.0);
    match fail {
        Fail::Busy(secs) => backoff::after_busy(*secs, own, units.1),
        _ => own,
    }
}

// ---- the admin side -------------------------------------------------------------------

/// Calls to the admin API that change the policy. Not measured.
pub struct Admin {
    pub target: Target,
    pub token: String,
}

impl Admin {
    pub async fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let tls = match &self.target.tls {
            Some((_, check)) => Some(tls_config(check.clone(), None)?),
            None => None,
        };
        let body = body.map(|b| serde_json::to_vec(&b)).transpose()?;
        let answer = async {
            let mut c =
                Conn::open(&self.target, None, tls, Some(self.token.clone()), "load").await?;
            c.send(&Recorder::default(), "admin", method, path, None, body)
                .await
        }
        .await
        .map_err(|e| anyhow::anyhow!("{method} {path}: {e}"))?;
        ensure!(
            (200..300).contains(&answer.status),
            "{method} {path}: HTTP {}: {}",
            answer.status,
            String::from_utf8_lossy(&answer.body)
                .chars()
                .take(300)
                .collect::<String>()
        );
        Ok(serde_json::from_slice(&answer.body).unwrap_or(Value::Null))
    }
}

// ---- a device -------------------------------------------------------------------------

/// What every device of a run shares.
pub struct Ctx {
    pub target: Target,
    /// Local addresses to connect from, in turn: each has its own range of ports.
    pub sources: Vec<IpAddr>,
    pub rec: Recorder,
    /// Agent version the devices report.
    pub version: String,
    /// First part of the devices' names and serial numbers.
    pub run: String,
}

/// A simulated device, as the state file keeps it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Device {
    pub n: usize,
    pub id: Uuid,
    pub platform: Platform,
    /// The bearer credential, used only over plain HTTP (an agent with a certificate stops
    /// sending it).
    credential: String,
    /// Device key and certificate chain (PEM).
    key: Option<String>,
    chain: Vec<String>,
    /// Versions of the key manifest and the list of trusted roots it holds.
    key_manifest: i64,
    server_trust: i64,
    etag: Option<String>,
    /// Its group and the revision of the group's policies it holds.
    pub group: Option<Uuid>,
    pub revision: i64,
    /// Devices of the sample check every signature as an agent does.
    trust: Option<TrustStore>,
    #[serde(skip)]
    tls: Option<Arc<ClientConfig>>,
}

/// What a round adds to sync, factors and report, which are in every round.
#[derive(Debug, Clone, Copy, Default)]
pub struct Extra {
    /// Send an inventory in which an app changed (an agent looks every 6 hours).
    pub inventory: bool,
    /// Ask for an agent update (hourly).
    pub release: bool,
}

/// How a round went.
#[derive(Default)]
pub struct Round {
    /// When the sync answer was in.
    pub synced: Option<Instant>,
    /// Seconds a crowded server suggests until the next round.
    pub next_check_in: Option<u64>,
    pub fail: Option<Fail>,
}

/// Mostly Windows, as in an office: 11 of 20 Windows, 4 Linux, 4 Android, 1 FreeBSD.
pub fn platform_of(n: usize) -> Platform {
    match n % 20 {
        0..=10 => Platform::Windows,
        11..=14 => Platform::Linux,
        15..=18 => Platform::Android,
        _ => Platform::Freebsd,
    }
}

fn os_version(p: Platform) -> &'static str {
    match p {
        Platform::Windows => "10.0.26200",
        Platform::Linux => "24.04",
        Platform::Android => "15",
        Platform::Freebsd => "14.3",
        Platform::Unknown => "0",
    }
}

/// `change` is in the version of one app, so that every inventory differs from the last one.
fn apps(change: u32) -> Value {
    Value::Array(
        (0..APPS)
            .map(|i| {
                let version = if i == 0 {
                    format!("1.0.{change}")
                } else {
                    "1.0.0".into()
                };
                json!({"app_key": format!("load-app-{i}"), "name": format!("Load Test App {i}"), "version": version})
            })
            .collect(),
    )
}

fn inventory(sections: Vec<(&str, Value)>) -> InventoryReport {
    InventoryReport {
        observed_at: Some(Utc::now()),
        sections: sections
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect::<BTreeMap<_, _>>(),
    }
}

fn payload<T: serde::de::DeserializeOwned>(e: &Envelope) -> std::result::Result<T, Fail> {
    let bytes = e
        .payload_bytes()
        .map_err(|e| Fail::Unreadable(e.to_string()))?;
    parse_payload(&bytes).map_err(|e| Fail::Unreadable(e.to_string()))
}

fn to_body(v: &impl Serialize) -> std::result::Result<Option<Vec<u8>>, Fail> {
    serde_json::to_vec(v)
        .map(Some)
        .map_err(|e| Fail::Unreadable(e.to_string()))
}

impl Ctx {
    fn source(&self, n: usize) -> Option<IpAddr> {
        (!self.sources.is_empty()).then(|| self.sources[n % self.sources.len()])
    }

    async fn connect(
        &self,
        n: usize,
        tls: Option<Arc<ClientConfig>>,
        bearer: Option<String>,
    ) -> std::result::Result<Conn, Fail> {
        let started = Instant::now();
        let r = Conn::open(&self.target, self.source(n), tls, bearer, &self.version).await;
        match &r {
            Ok(_) => self.rec.connected(started.elapsed()),
            Err(Fail::Client(e)) => self.rec.client_error(e),
            Err(e) => self.rec.broken(CONNECT, &e.to_string()),
        }
        r
    }

    /// Enroll device `n`; with `sample` it checks signatures from then on.
    pub async fn enroll(&self, n: usize, token: &str, sample: bool) -> Result<Device, Fail> {
        let bad = Fail::Unreadable;
        let platform = platform_of(n);
        let (tls, key, csr) = match &self.target.tls {
            Some((_, check)) => {
                let key = rcgen::KeyPair::generate().map_err(|e| bad(e.to_string()))?;
                let csr = rcgen::CertificateParams::new(Vec::<String>::new())
                    .and_then(|p| p.serialize_request(&key))
                    .and_then(|r| r.pem())
                    .map_err(|e| bad(e.to_string()))?;
                let tls = tls_config(check.clone(), None).map_err(|e| bad(e.to_string()))?;
                (Some(tls), Some(key.serialize_pem()), Some(csr))
            }
            None => (None, None, None),
        };
        let hostname = format!("load-{}-{n}", self.run);
        let req = EnrollRequest {
            token: token.to_string(),
            platform,
            hostname: Some(hostname.clone()),
            // Unique per run: the same serial number again would retire the earlier device.
            serial: Some(format!("LOAD-{}-{n}", self.run)),
            os_version: Some(os_version(platform).into()),
            agent_version: Some(self.version.clone()),
            inventory: Some(inventory(vec![
                (
                    "os",
                    json!({"hostname": hostname, "version": os_version(platform)}),
                ),
                (
                    "hardware",
                    json!({"manufacturer": "MyDM", "model": "Load test", "memory_mb": 16384}),
                ),
                ("apps", apps(0)),
            ])),
            detected: None,
            management_mode: (platform == Platform::Android).then(|| "fully_managed".into()),
            csr,
            signin_ticket: None,
        };
        let mut c = self.connect(n, tls, None).await?;
        let a = c
            .send(
                &self.rec,
                "enroll",
                "POST",
                "/device/v1/enroll",
                None,
                to_body(&req)?,
            )
            .await?;
        if !(200..300).contains(&a.status) {
            return Err(Fail::Status(a.status));
        }
        let e: EnrollResponse = a.json()?;
        if key.is_some() && e.certificate_chain.is_empty() {
            return Err(bad("the server issued no device certificate".into()));
        }
        let mut trust = sample.then(|| TrustStore::new(e.tenant_id, e.trust_roots.clone()));
        let key_manifest = match &e.key_manifest {
            Some(m) => {
                if let Some(t) = &mut trust {
                    let r = t.accept_manifest(m);
                    self.rec.checked(r.map(|_| ()).map_err(|e| e.to_string()));
                }
                payload::<KeyManifest>(m)?.version
            }
            None => 0,
        };
        Ok(Device {
            n,
            id: e.device_id,
            platform,
            credential: e.device_credential,
            key,
            chain: e.certificate_chain,
            key_manifest,
            server_trust: 0,
            etag: None,
            group: None,
            revision: 0,
            trust,
            tls: None,
        })
    }

    /// One sync round, as the agent does it.
    pub async fn round(&self, d: &mut Device, extra: Extra) -> Round {
        let mut out = Round::default();
        if let Err(e) = self.play(d, extra, &mut out).await {
            out.fail = Some(e);
        }
        out
    }

    async fn play(
        &self,
        d: &mut Device,
        extra: Extra,
        out: &mut Round,
    ) -> std::result::Result<(), Fail> {
        let bearer = match &self.target.tls {
            Some((_, check)) => {
                if d.tls.is_none() {
                    let key = d.key.as_deref().ok_or_else(|| {
                        Fail::Unreadable("enrolled over http: no device certificate".into())
                    })?;
                    d.tls = Some(
                        tls_config(check.clone(), Some((d.chain.as_slice(), key)))
                            .map_err(|e| Fail::Unreadable(format!("{e:#}")))?,
                    );
                }
                None
            }
            None => Some(d.credential.clone()),
        };
        let mut c = self.connect(d.n, d.tls.clone(), bearer).await?;

        let path = format!(
            "/device/v1/sync?km={}&st={}",
            d.key_manifest, d.server_trust
        );
        let a = c
            .send(&self.rec, "sync", "GET", &path, d.etag.as_deref(), None)
            .await?;
        let mut acks = vec![];
        match a.status {
            304 => {}
            200 => {
                let s: SyncResponse = a.json()?;
                acks = self.take(d, &s)?;
                d.etag = a.etag;
            }
            other => return Err(Fail::Status(other)),
        }
        out.synced = Some(Instant::now());
        out.next_check_in = a.next_check_in;

        if !acks.is_empty() {
            let body = to_body(&AckRequest { results: acks })?;
            c.send(&self.rec, "acks", "POST", "/device/v1/acks", None, body)
                .await?;
        }
        if d.platform != Platform::Android {
            // A failure here doesn't end the agent's round; a dead connection shows below.
            let _ = c
                .send(
                    &self.rec,
                    "factors",
                    "GET",
                    "/device/v1/factors",
                    None,
                    None,
                )
                .await;
        }
        let a = c
            .send(
                &self.rec,
                "reports",
                "POST",
                "/device/v1/reports",
                None,
                to_body(&report(d))?,
            )
            .await?;
        if a.status >= 300 {
            return Err(Fail::Status(a.status));
        }
        if extra.inventory {
            let body = to_body(&inventory(vec![("apps", apps(rand::random()))]))?;
            let _ = c
                .send(
                    &self.rec,
                    "inventory",
                    "POST",
                    "/device/v1/inventory",
                    None,
                    body,
                )
                .await;
        }
        if extra.release {
            let _ = c
                .send(
                    &self.rec,
                    "agent-release",
                    "GET",
                    "/device/v1/agent-release",
                    None,
                    None,
                )
                .await;
        }
        Ok(())
    }

    /// Take a sync answer: remember what the device now holds and acknowledge its commands without
    /// carrying them out.
    fn take(
        &self,
        d: &mut Device,
        s: &SyncResponse,
    ) -> std::result::Result<Vec<CommandResult>, Fail> {
        if let Some(t) = &mut d.trust {
            self.rec.checked(check(t, s));
        }
        for m in &s.key_manifests {
            d.key_manifest = d.key_manifest.max(payload::<KeyManifest>(m)?.version);
        }
        if let Some(l) = &s.server_trust {
            d.server_trust = payload::<ServerTrust>(l)?.version;
        }
        if let Some(m) = s.group_manifests.first() {
            let m: GroupManifest = payload(m)?;
            d.group = Some(m.group_id);
            d.revision = m.revision;
        }
        s.commands
            .iter()
            .map(|c| {
                Ok(CommandResult {
                    command_id: payload::<Command>(c)?.command_id,
                    status: CommandStatus::Unsupported,
                    detail: Some("simulated device".into()),
                    at: Some(Utc::now()),
                })
            })
            .collect()
    }
}

/// Check every signature of a sync answer.
fn check(t: &mut TrustStore, s: &SyncResponse) -> std::result::Result<(), String> {
    for m in &s.key_manifests {
        t.accept_manifest(m).map_err(|e| e.to_string())?;
    }
    let now = Utc::now();
    let rest = s
        .group_manifests
        .iter()
        .chain(&s.policies)
        .chain(&s.commands)
        .chain(&s.group_membership)
        .chain(&s.server_trust);
    for e in rest {
        t.verify(e, now).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn report(d: &Device) -> ComplianceReport {
    ComplianceReport {
        observed_at: Some(Utc::now()),
        merged_policy_sha256: Some(mdm_core::secrets::sha256_hex(
            d.etag.as_deref().unwrap_or_default().as_bytes(),
        )),
        settings: (0..REPORTED_SETTINGS)
            .map(|i| SettingReport {
                setting_type: "linux.sysctl@1".into(),
                id: format!("load-{i}"),
                scope: Scope::Device,
                state: SettingState::Compliant,
                detail: None,
            })
            .collect(),
        events: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_machine_and_private_networks_are_lab_addresses() {
        for ok in [
            "127.0.0.1",
            "127.9.9.9",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.243.10",
            "169.254.1.1",
            "::1",
            "fd00::5",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_lab_address(ok.parse().unwrap()), "{ok}");
        }
        for no in [
            "8.8.8.8",
            "172.32.0.1",
            "192.169.0.1",
            "0.0.0.0",
            "::",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_lab_address(no.parse().unwrap()), "{no}");
        }
    }

    #[tokio::test]
    async fn a_public_address_needs_the_flag() {
        assert!(Target::new("http://8.8.8.8", None, false).await.is_err());
        assert!(Target::new("http://8.8.8.8", None, true).await.is_ok());
        let t = Target::new("http://127.0.0.1:18951/", None, false)
            .await
            .unwrap();
        assert_eq!(t.url, "http://127.0.0.1:18951");
        assert_eq!(t.authority, "127.0.0.1:18951");
        for bad in [
            "127.0.0.1:18951",
            "ftp://127.0.0.1",
            "http://127.0.0.1/x",
            "http://127.0.0.1/?t=1",
            "https://127.0.0.1",
        ] {
            assert!(Target::new(bad, None, false).await.is_err(), "{bad}");
        }
    }

    #[test]
    fn waits_are_the_agents() {
        let lost = Fail::Lost("x".into());
        assert_eq!(wait_after(&lost, 1, (0.5, 0.0)), 60);
        assert_eq!(wait_after(&lost, 3, (0.5, 0.0)), 240);
        assert_eq!(wait_after(&lost, 20, (0.5, 0.0)), 810);
        // A busy server's number wins over a shorter backoff, spread by up to 20 %.
        assert_eq!(wait_after(&Fail::Busy(120), 1, (0.5, 0.0)), 120);
        assert_eq!(wait_after(&Fail::Busy(120), 1, (0.5, 0.5)), 132);
        assert_eq!(wait_after(&Fail::Busy(120), 5, (0.5, 0.0)), 810);
    }

    #[test]
    fn running_out_of_ports_is_this_machines_fault() {
        let ports = if cfg!(windows) { 10055 } else { 99 };
        let e = std::io::Error::from_raw_os_error(ports);
        assert!(matches!(io_fail(e), Fail::Client(_)));
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert_eq!(io_fail(refused), Fail::Lost("connection refused".into()));
    }

    #[test]
    fn every_platform_is_in_the_mix() {
        let count = |p| (0..20).filter(|n| platform_of(*n) == p).count();
        assert_eq!(count(Platform::Windows), 11);
        assert_eq!(count(Platform::Linux), 4);
        assert_eq!(count(Platform::Android), 4);
        assert_eq!(count(Platform::Freebsd), 1);
    }

    #[test]
    fn every_inventory_differs_and_is_accepted() {
        assert_ne!(apps(1), apps(2));
        mdm_core::inventory::normalize_section("apps", &apps(1)).unwrap();
    }
}
