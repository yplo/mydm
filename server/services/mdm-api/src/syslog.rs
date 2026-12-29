// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Forwarding of the audit log to a syslog server or SIEM on the organization's network
//! (docs/design/syslog-and-siem-forwarding.md; settings `syslog.*`, all Owner-only).
//!
//! A background task sends every entry after the last one sent, in order. Syslog has no
//! acknowledgements, so after a broken connection the entries of the last two minutes go out
//! again: delivery is at least once, and the entry's number tells duplicates apart. While the
//! log server is away nothing is lost, since the entries stay in the audit log.
//!
//! The log server must have a private address: `mdm-api` never connects to the internet. The
//! addresses that were checked are the ones connected to, so a name can't change in between.
//!
//! - `GET /api/v1/syslog` (`setting.view`): on or off, how many entries wait, the last error.
//! - `POST /api/v1/syslog/test` (`setting.edit_security`): one marked message with the saved
//!   settings, and what came of it.
//! - `POST /api/v1/syslog/resend` (`setting.edit_security`): start again from a date.

use crate::AppState;
use axum::{extract::State, Json};
use chrono::{DateTime, SecondsFormat, Utc};
use mdm_db::audit::AuditEntry;
use mdm_db::settings::Values;
use mdm_http::{ApiError, ApiResult};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use uuid::Uuid;

/// How often the task looks for new entries.
const TICK: Duration = Duration::from_secs(5);
const BATCH: i64 = 500;
/// Connecting, the TLS handshake and one batch may each take this long.
const TIMEOUT: Duration = Duration::from_secs(15);
/// A connection can take entries and lose them for about this long before it fails.
const DOUBT: Duration = Duration::from_secs(120);
/// The console warns once forwarding has failed for this long.
const WARN_AFTER_MINUTES: i64 = 60;
/// Largest message. A datagram must arrive whole, so UDP gets less.
const MAX_STREAM: usize = 64 * 1024;
const MAX_DATAGRAM: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Tls,
    Tcp,
    Udp,
}

/// The settings `syslog.*`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Config {
    address: String,
    transport: Transport,
    ca: String,
    cef: bool,
    facility: u8,
    addresses: bool,
    /// This server's name in the messages.
    host: String,
}

impl Config {
    fn from(v: &Values) -> Config {
        Config {
            address: v.str("syslog.address"),
            transport: match v.str("syslog.transport").as_str() {
                "tcp" => Transport::Tcp,
                "udp" => Transport::Udp,
                _ => Transport::Tls,
            },
            ca: v.str("syslog.ca"),
            cef: v.str("syslog.format") == "rfc5424_cef",
            facility: v.int("syslog.facility").clamp(0, 23) as u8,
            addresses: v.bool("syslog.include_address"),
            host: header_word(&server_name(), 255),
        }
    }

    /// One entry as an RFC 5424 message. An entry too long for the transport goes without its
    /// detail, and says so.
    fn message(&self, e: &AuditEntry) -> String {
        let max = match self.transport {
            Transport::Udp => MAX_DATAGRAM,
            _ => MAX_STREAM,
        };
        let whole = self.render(e, &e.detail);
        if whole.len() <= max {
            return whole;
        }
        self.render(e, &json!({"detail_left_out": "too long"}))
    }

    fn render(&self, e: &AuditEntry, detail: &Value) -> String {
        let mut hidden = false;
        let (detail, target) = if self.addresses {
            (detail.clone(), json!(e.target))
        } else {
            (
                without_addresses(detail, &mut hidden),
                without_addresses(&json!(e.target), &mut hidden),
            )
        };
        let warning = is_warning(&e.action, &e.detail);
        let body = if self.cef {
            cef(e, target.as_str().unwrap_or_default(), &detail, warning)
        } else {
            let mut o = json!({
                "v": 1, "id": e.id, "at": time(e.at), "actor": e.actor, "action": e.action,
                "target": target, "detail": detail, "hash": e.hash, "hash_version": e.hash_version,
            });
            if hidden {
                // The hash covers the entry as MyDM holds it, addresses included.
                o["addresses_left_out"] = json!(true);
            }
            o.to_string()
        };
        self.frame(warning, e.at, &e.action, &body)
    }

    fn frame(&self, warning: bool, at: DateTime<Utc>, action: &str, body: &str) -> String {
        // RFC 5424 severities: 4 warning, 5 notice.
        let pri = u32::from(self.facility) * 8 + if warning { 4 } else { 5 };
        format!(
            "<{pri}>1 {} {} mydm - {} - {body}",
            time(at),
            self.host,
            header_word(action, 32)
        )
    }
}

fn time(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// A header field: printable ASCII without spaces, `-` when nothing is left.
fn header_word(s: &str, max: usize) -> String {
    let w: String = s.chars().filter(char::is_ascii_graphic).take(max).collect();
    if w.is_empty() {
        "-".into()
    } else {
        w
    }
}

/// Entries a security team wants to see first.
fn is_warning(action: &str, detail: &Value) -> bool {
    const ACTIONS: &[&str] = &[
        "break_glass.",
        "credential.view",
        "device.command.erase",
        "device.command.unenroll",
        "device.command.wipe",
        "device.offline_unlock_code",
        "device.password_reset",
        "edge.revoke",
        "key_request.",
        "pki.",
        "protection.ban",
        "server.restored",
        "signing_key.resign_refused",
        "role_request.",
        "signing_key.revoke",
        "staging_machine.revoke",
        "syslog.",
    ];
    let key = detail["key"].as_str().unwrap_or_default();
    action.ends_with("_failed")
        || action.ends_with(".failed")
        || action.ends_with("denied")
        || ACTIONS.iter().any(|a| action.starts_with(a))
        || (action.starts_with("setting.") && key.starts_with("syslog."))
}

/// The value with IP addresses (alone, with a port or as a range) replaced.
fn without_addresses(v: &Value, hidden: &mut bool) -> Value {
    match v {
        Value::String(s) => {
            let plain = s.split('/').next().unwrap_or_default();
            if plain.parse::<IpAddr>().is_ok() || s.parse::<SocketAddr>().is_ok() {
                *hidden = true;
                json!("(address left out)")
            } else {
                v.clone()
            }
        }
        Value::Array(a) => a.iter().map(|x| without_addresses(x, hidden)).collect(),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), without_addresses(x, hidden)))
                .collect(),
        ),
        _ => v.clone(),
    }
}

/// ArcSight's Common Event Format, for products that parse it better than JSON.
fn cef(e: &AuditEntry, target: &str, detail: &Value, warning: bool) -> String {
    let escape = |s: &str, separator: &str| {
        s.replace('\\', "\\\\")
            .replace(separator, &format!("\\{separator}"))
            .replace(['\n', '\r'], " ")
    };
    let action = escape(&e.action, "|");
    format!(
        "CEF:0|MyDM|MyDM|{}|{action}|{action}|{}|rt={} externalId={} suser={} cs1Label=target \
         cs1={} cs2Label=hash cs2={} msg={}",
        escape(mdm_http::SERVER_VERSION, "|"),
        if warning { 7 } else { 3 },
        e.at.timestamp_millis(),
        e.id,
        escape(&e.actor, "="),
        escape(target, "="),
        escape(&e.hash, "="),
        escape(&detail.to_string(), "="),
    )
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

enum Conn {
    Udp(UdpSocket),
    Stream(Box<dyn Stream>),
}

/// `host:port`, with IPv6 addresses in brackets.
fn split_address(address: &str) -> Result<(String, u16), String> {
    let bad = || "enter the log server as host:port, for example logs.corp.lan:6514".to_string();
    let (host, port) = address.trim().rsplit_once(':').ok_or_else(bad)?;
    let port: u16 = port.parse().map_err(|_| bad())?;
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    let name = bare.unwrap_or(host);
    if name.is_empty() || port == 0 || (bare.is_none() && name.contains(':')) {
        return Err(bad());
    }
    Ok((name.to_string(), port))
}

fn tls_config(ca: &str) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    if ca.trim().is_empty() {
        for c in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(c);
        }
        if roots.is_empty() {
            return Err(
                "this server trusts no certificate authorities: add the log server's".into(),
            );
        }
    } else {
        for c in CertificateDer::pem_slice_iter(ca.as_bytes()) {
            let c = c.map_err(|e| format!("the certificate authority isn't valid PEM: {e}"))?;
            roots
                .add(c)
                .map_err(|e| format!("the certificate authority can't be used: {e}"))?;
        }
        if roots.is_empty() {
            return Err("the certificate authority setting holds no certificate".into());
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

async fn in_time<T>(
    what: &str,
    f: impl std::future::Future<Output = std::io::Result<T>>,
) -> Result<T, String> {
    match tokio::time::timeout(TIMEOUT, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{what}: {e}")),
        Err(_) => Err(format!("{what}: no answer within 15 seconds")),
    }
}

impl Conn {
    async fn open(c: &Config) -> Result<Conn, String> {
        let (host, port) = split_address(&c.address)?;
        let found: Vec<SocketAddr> = in_time(
            &format!("looking up {host}"),
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await?
        .collect();
        // Every address, not only the first: a name that also points outside is refused.
        if found.iter().any(|a| mdm_feeds::net::is_public(a.ip())) {
            return Err(format!(
                "{host} is a public address: MyDM sends its audit log only to private addresses"
            ));
        }
        let Some(first) = found.first() else {
            return Err(format!("{host} has no address"));
        };
        if c.transport == Transport::Udp {
            let any = if first.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let s = in_time("opening a socket", UdpSocket::bind(any)).await?;
            in_time("connecting", s.connect(first)).await?;
            return Ok(Conn::Udp(s));
        }
        let tcp = in_time(
            &format!("connecting to {}", c.address),
            TcpStream::connect(found.as_slice()),
        )
        .await?;
        if c.transport == Transport::Tcp {
            return Ok(Conn::Stream(Box::new(tcp)));
        }
        let cfg = tls_config(&c.ca)?;
        let name = ServerName::try_from(host.clone())
            .map_err(|_| format!("{host} can't be a name in a certificate"))?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let s = in_time("the TLS handshake", tls.connect(name, tcp)).await?;
        Ok(Conn::Stream(Box::new(s)))
    }

    async fn send(&mut self, messages: &[String]) -> Result<(), String> {
        match self {
            Conn::Udp(s) => {
                for m in messages {
                    in_time("sending", s.send(m.as_bytes())).await?;
                }
            }
            Conn::Stream(s) => {
                still_open(s, 1).await?;
                // RFC 6587 and RFC 5425: the length before each message, so its content can't
                // split it or join it to the next.
                let mut out = Vec::new();
                for m in messages {
                    out.extend_from_slice(format!("{} ", m.len()).as_bytes());
                    out.extend_from_slice(m.as_bytes());
                }
                in_time("sending", async {
                    s.write_all(&out).await?;
                    s.flush().await
                })
                .await?;
                still_open(s, 1).await?;
            }
        }
        Ok(())
    }
}

/// An error when the other side closes the connection within `wait_ms`. A syslog server never
/// answers, so anything it does send is ignored.
async fn still_open(s: &mut Box<dyn Stream>, wait_ms: u64) -> Result<(), String> {
    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_millis(wait_ms), s.read(&mut buf)).await {
        Ok(Ok(0)) => Err("the log server closed the connection".into()),
        // Over TLS, a server that just stopped.
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err("the log server closed the connection".into())
        }
        Ok(Err(e)) => Err(format!("the connection broke: {e}")),
        _ => Ok(()),
    }
}

/// The sending side of one process.
pub struct Forwarder {
    holder: Uuid,
    /// The settings entries were last sent with, while this process sends.
    held: Option<Config>,
    conn: Option<Conn>,
    /// Where the batches of the last [`DOUBT`] started.
    recent: VecDeque<(Instant, i64)>,
    failures: u32,
    next_try: Option<Instant>,
    /// The settings changed: connect even while nothing waits, so a wrong address shows at once.
    probe: bool,
}

impl Default for Forwarder {
    fn default() -> Self {
        Forwarder {
            holder: Uuid::new_v4(),
            held: None,
            conn: None,
            recent: VecDeque::new(),
            failures: 0,
            next_try: None,
            probe: false,
        }
    }
}

impl Forwarder {
    /// One look at the settings and the audit log.
    pub async fn tick(&mut self, st: &AppState) -> anyhow::Result<()> {
        let v = st.settings.get(&st.pool, st.tenant_id).await?;
        if !v.bool("syslog.enabled") {
            // The entry about turning it off still goes out.
            self.let_go(st).await;
            let on = mdm_db::syslog::get(&st.pool, st.tenant_id).await?;
            if on.is_some_and(|f| f.started_at.is_some()) {
                mdm_db::syslog::stop(&st.pool, st.tenant_id).await?;
            }
            return Ok(());
        }
        let Some(f) = mdm_db::syslog::lease(&st.pool, st.tenant_id, self.holder).await? else {
            // Another process sends.
            self.held = None;
            self.reset();
            return Ok(());
        };
        if f.started_at.is_none() {
            mdm_db::syslog::start(&st.pool, st.tenant_id).await?;
        }
        let cfg = Config::from(&v);
        if self.held.as_ref().is_some_and(|h| *h != cfg) {
            // The previous log server gets the entry about the change.
            self.let_go(st).await;
            self.probe = true;
        }
        self.held = Some(cfg.clone());
        if self.next_try.is_some_and(|t| Instant::now() < t) {
            return Ok(());
        }
        match self.pending(st, &cfg).await {
            Ok(()) => {
                self.failures = 0;
                self.next_try = None;
            }
            Err(e) => {
                self.failures += 1;
                let wait = mdm_core::backoff::delay(5, 300, self.failures, rand::random());
                self.next_try = Some(Instant::now() + Duration::from_secs(wait));
                self.conn = None;
                let rewind = self.recent.front().map(|(_, id)| *id);
                self.recent.clear();
                tracing::warn!(error = %e, retry_in_secs = wait, "syslog: forwarding failed");
                mdm_db::syslog::failed(&st.pool, st.tenant_id, &e, rewind).await?;
            }
        }
        Ok(())
    }

    /// Send what waits with the settings used so far, once, and forget them.
    async fn let_go(&mut self, st: &AppState) {
        if let Some(old) = self.held.take() {
            if let Err(e) = self.pending(st, &old).await {
                tracing::warn!(error = %e, "syslog: the last entries didn't reach the log server");
            }
        }
        self.reset();
    }

    fn reset(&mut self) {
        self.conn = None;
        self.recent.clear();
        self.failures = 0;
        self.next_try = None;
        self.probe = false;
    }

    /// Send everything that waits.
    async fn pending(&mut self, st: &AppState, cfg: &Config) -> Result<(), String> {
        let db = |e: sqlx::Error| format!("reading the audit log: {e}");
        let probe = std::mem::take(&mut self.probe);
        loop {
            self.recent.retain(|(at, _)| at.elapsed() < DOUBT);
            let Some(f) = mdm_db::syslog::get(&st.pool, st.tenant_id)
                .await
                .map_err(db)?
            else {
                return Ok(());
            };
            let (last, failing) = (f.last_id, f.last_error.is_some());
            let entries = mdm_db::syslog::next(&st.pool, st.tenant_id, last, BATCH)
                .await
                .map_err(db)?;
            let Some(newest) = entries.last().map(|e| e.id) else {
                // Notice a server that went away also while nothing happens: what it may have
                // lost is then sent again soon. After an error, connect to see if it is back.
                match &mut self.conn {
                    Some(Conn::Stream(s)) => still_open(s, 1).await?,
                    Some(Conn::Udp(_)) => {}
                    None if failing || probe => self.conn = Some(Conn::open(cfg).await?),
                    None => {}
                }
                if failing {
                    mdm_db::syslog::recovered(&st.pool, st.tenant_id)
                        .await
                        .map_err(db)?;
                }
                return Ok(());
            };
            let mut conn = match self.conn.take() {
                Some(c) => c,
                None => Conn::open(cfg).await?,
            };
            let messages: Vec<String> = entries.iter().map(|e| cfg.message(e)).collect();
            self.recent.push_back((Instant::now(), last));
            conn.send(&messages).await?;
            self.conn = Some(conn);
            mdm_db::syslog::sent(&st.pool, st.tenant_id, last, newest, entries.len() as i64)
                .await
                .map_err(db)?;
        }
    }
}

/// This server's name in the messages: the host of its public address.
fn server_name() -> String {
    ["MDM_CONSOLE_URL", "MDM_PUBLIC_URL"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find_map(|u| Some(url::Url::parse(&u).ok()?.host_str()?.to_string()))
        .unwrap_or_default()
}

/// Background loop in `mdm-api`.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut f = Forwarder::default();
        let mut every = tokio::time::interval(TICK);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            if let Err(e) = f.tick(&st).await {
                tracing::warn!(error = %format!("{e:#}"), "syslog forwarding");
            }
        }
    });
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub started_at: Option<DateTime<Utc>>,
    /// Entries sent since forwarding was first used, repeated ones included.
    pub sent_total: i64,
    pub last_sent_at: Option<DateTime<Utc>>,
    /// Entries not sent yet.
    pub waiting: i64,
    pub last_error: Option<String>,
    pub error_since: Option<DateTime<Utc>>,
}

/// `GET /api/v1/syslog`: whether the audit log reaches the log server.
pub async fn get(State(st): State<AppState>) -> ApiResult<Json<Status>> {
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let enabled = v.bool("syslog.enabled");
    let f = mdm_db::syslog::get(&st.pool, st.tenant_id).await?;
    let started = f.as_ref().filter(|f| enabled && f.started_at.is_some());
    let waiting = match started {
        Some(f) => {
            let mut c = st.pool.acquire().await?;
            mdm_db::syslog::waiting(&mut c, st.tenant_id, f.last_id).await?
        }
        None => 0,
    };
    Ok(Json(Status {
        enabled,
        started_at: started.and_then(|f| f.started_at),
        sent_total: f.as_ref().map_or(0, |f| f.sent_total),
        last_sent_at: f.as_ref().and_then(|f| f.last_sent_at),
        waiting,
        last_error: started.and_then(|f| f.last_error.clone()),
        error_since: started.and_then(|f| f.error_since),
    }))
}

/// For the console's home page: since when forwarding has failed, once that is worth a warning.
pub async fn stalled_since(st: &AppState, v: &Values) -> ApiResult<Option<DateTime<Utc>>> {
    if !v.bool("syslog.enabled") {
        return Ok(None);
    }
    let since = mdm_db::syslog::get(&st.pool, st.tenant_id)
        .await?
        .and_then(|f| f.error_since);
    Ok(since.filter(|s| Utc::now() - *s >= chrono::Duration::minutes(WARN_AFTER_MINUTES)))
}

#[derive(Debug, Serialize)]
pub struct Tested {
    pub ok: bool,
    /// Why it failed.
    pub error: Option<String>,
    /// False over UDP, where nothing tells whether the message arrived.
    pub confirmed: bool,
}

/// `POST /api/v1/syslog/test`: send one marked message with the saved settings.
pub async fn test(State(st): State<AppState>) -> ApiResult<Json<Tested>> {
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let cfg = Config::from(&v);
    let result = send_test(&cfg).await;
    let mut tx = st.pool.begin().await?;
    mdm_db::audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "syslog.test",
        &cfg.address,
        json!({"ok": result.is_ok(), "error": result.as_ref().err()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Tested {
        ok: result.is_ok(),
        confirmed: result.is_ok() && cfg.transport != Transport::Udp,
        error: result.err(),
    }))
}

async fn send_test(cfg: &Config) -> Result<(), String> {
    let mut c = Conn::open(cfg).await?;
    let now = Utc::now();
    let body = if cfg.cef {
        format!(
            "CEF:0|MyDM|MyDM|{}|syslog.test|syslog.test|3|rt={} msg=Test message from MyDM",
            mdm_http::SERVER_VERSION,
            now.timestamp_millis()
        )
    } else {
        json!({"v": 1, "test": true, "at": time(now), "action": "syslog.test"}).to_string()
    };
    c.send(&[cfg.frame(false, now, "syslog.test", &body)])
        .await?;
    if let Conn::Stream(s) = &mut c {
        // A server that refuses this client closes right after the handshake.
        still_open(s, 500).await?;
        let _ = s.shutdown().await;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct Resend {
    /// Send every entry from this moment on (again).
    pub since: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct Resending {
    pub entries: i64,
}

/// `POST /api/v1/syslog/resend`: send older entries, for a log server that is new or lost them.
pub async fn resend(
    State(st): State<AppState>,
    Json(r): Json<Resend>,
) -> ApiResult<Json<Resending>> {
    let mut tx = st.pool.begin().await?;
    let Some(entries) = mdm_db::syslog::resend(&mut tx, st.tenant_id, r.since).await? else {
        return Err(ApiError::Conflict(
            "log forwarding is off, or was turned on a moment ago: try again in a few seconds"
                .into(),
        ));
    };
    mdm_db::audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "syslog.resend",
        "audit_log",
        json!({"since": r.since, "entries": entries}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Resending { entries }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config {
            address: "127.0.0.1:1".into(),
            transport: Transport::Tcp,
            ca: String::new(),
            cef: false,
            facility: 13,
            addresses: true,
            host: "mdm.lan".into(),
        }
    }

    fn entry(action: &str, detail: Value) -> AuditEntry {
        AuditEntry {
            id: 7,
            hash_version: 1,
            tenant_id: Uuid::nil(),
            at: "2026-12-22T10:17:20.123456Z".parse().unwrap(),
            actor: "local:a|b".into(),
            action: action.into(),
            target: "device:1".into(),
            detail,
            prev_hash: None,
            hash: "ab".into(),
        }
    }

    #[test]
    fn a_message_is_rfc_5424_with_the_entry_as_json() {
        let m = cfg().message(&entry("policy.publish", json!({"n": "é\n"})));
        let (head, body) = m.split_once(" - {").unwrap();
        assert_eq!(
            head,
            "<109>1 2026-12-22T10:17:20.123456Z mdm.lan mydm - policy.publish"
        );
        let v: Value = serde_json::from_str(&format!("{{{body}")).unwrap();
        assert_eq!(v["v"], 1);
        assert_eq!(v["id"], 7);
        assert_eq!(v["hash"], "ab");
        assert_eq!(v["detail"]["n"], "é\n");
        assert!(!m.contains('\n'), "one line, whatever the entry holds");
        for (action, detail) in [
            ("admin.sign_in_failed", json!({})),
            ("device.command.wipe", json!({})),
            ("setting.changed", json!({"key": "syslog.address"})),
        ] {
            let m = cfg().message(&entry(action, detail));
            assert!(m.starts_with("<108>1 "), "{m}");
        }
    }

    #[test]
    fn cef_escapes_its_separators() {
        let c = Config { cef: true, ..cfg() };
        let e = entry("policy.publish", json!({"a": "x=y\\z"}));
        let m = c.message(&e);
        let start = format!(
            "|policy.publish|policy.publish|3|rt={} externalId=7 suser=local:a|b cs1Label=target cs1=device:1 ",
            e.at.timestamp_millis()
        );
        assert!(m.contains(&start), "{m}");
        assert!(m.ends_with(r#"msg={"a":"x\=y\\\\z"}"#), "{m}");
    }

    #[test]
    fn addresses_are_left_out_on_request() {
        let c = Config {
            addresses: false,
            ..cfg()
        };
        let d = json!({"ip": "192.0.2.4", "ranges": ["10.0.0.0/8", "[2001:db8::1]:443"],
            "version": "1.2.3", "path": "a/b"});
        let m = c.message(&entry("protection.ban", d));
        for gone in ["192.0.2.4", "10.0.0.0", "2001:db8"] {
            assert!(!m.contains(gone), "{m}");
        }
        assert!(m.contains("1.2.3") && m.contains("a/b") && m.contains("addresses_left_out"));
        let m = cfg().message(&entry("protection.ban", json!({"ip": "192.0.2.4"})));
        assert!(m.contains("192.0.2.4") && !m.contains("left_out"));
    }

    #[test]
    fn a_long_entry_goes_without_its_detail() {
        let c = Config {
            transport: Transport::Udp,
            ..cfg()
        };
        let m = c.message(&entry("x.y", json!({"long": "a".repeat(MAX_DATAGRAM)})));
        assert!(m.len() < 1000 && m.contains("detail_left_out") && m.contains("\"id\":7"));
    }

    #[test]
    fn addresses_of_log_servers() {
        assert_eq!(
            split_address("logs.lan:6514"),
            Ok(("logs.lan".into(), 6514))
        );
        assert_eq!(split_address("[fd00::5]:514"), Ok(("fd00::5".into(), 514)));
        for bad in ["", "logs.lan", "logs.lan:0", "fd00::5:514", ":514", "a:b"] {
            assert!(split_address(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_public_address_is_refused() {
        let c = Config {
            address: "9.9.9.9:514".into(),
            ..cfg()
        };
        let e = Conn::open(&c).await.err().unwrap();
        assert!(e.contains("public address"), "{e}");
    }
}
