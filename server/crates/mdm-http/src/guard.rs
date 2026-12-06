// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Quiet answers for unrecognised traffic, per-address rate limits and fail2ban-style bans
//! (PLAN.md, "Quiet answers to unrecognised traffic").
//!
//! - [`not_found`]: the one answer a caller without a credential gets on a non-public route,
//!   whether the route exists or not and whatever the method: `404`, no body, no MyDM headers.
//!   [`unrecognised`] is the same answer, marked so the [`shield`] counts it as a probe.
//! - [`hide_405`]: `405 Method Not Allowed` (which lists the allowed methods in `Allow`) becomes
//!   the same bare `404`, so routes can't be mapped by trying methods.
//! - [`throttle`]: token buckets per client address and [`Class`]. Sign-in and enrollment count
//!   only failed attempts, so a mass rollout behind one NAT is never slowed down.
//! - [`shield`]: the outermost layer of a service. It drops (bare `404`) every request from a
//!   banned address, and bans an address when it goes over a sign-in or enrollment limit or keeps
//!   probing: the first ban for `protection.ban_minutes`, each further one twice as long, up to
//!   `protection.ban_max_hours`. Bans live in PostgreSQL (`address_bans`), so `mdm-api` and
//!   `mdm-device` share them; each process re-reads them every 10 s. Every ban is logged as one
//!   `MDM-BAN` line (for a host fail2ban, `deploy/fail2ban/`) and audited.
//! - Loopback, the `protection.allowlist` ranges and requests with a valid diagnostics key are
//!   never banned. A diagnostics key (`MDM_DIAGNOSTIC_KEYS`, header `Mdm-Diagnostics`, accepted
//!   only from loopback or the allowlist) also turns the quiet answers back into the normal ones
//!   (`401` with a reason, `405` with `Allow`) so an admin can test the API. It grants no access.
//! - No answer at all (`protection.answer` = `drop`, the default): instead of the bare 404 the
//!   connection is closed without a byte ([`Silence`], carried out by [`crate::serve`]). Behind the
//!   supervisor, `mdm-api` asks the supervisor to drop its client's connection with the header
//!   [`QUIET_HEADER`] on the internal hop.
//! - [`client_ip`]: the caller's address, read from `X-Forwarded-For` only when the connection
//!   comes from a trusted proxy (loopback, i.e. the supervisor, or `MDM_TRUSTED_PROXIES`). When the
//!   service sits behind the supervisor it also requires the supervisor's per-start internal key
//!   (`MDM_INTERNAL_KEY`, header `Mdm-Internal-Key`): requests without it get a bare `404`, so
//!   nothing else on the host can reach the internal listener or forge `X-Forwarded-For`.

use axum::{
    body::Body,
    extract::{ConnectInfo, Request},
    http::{header, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
pub use mdm_db::bans::AddressRanges;
use mdm_db::bans::{address_key, canonical};
use serde_json::json;
use sqlx::PgPool;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

/// Header the supervisor adds on its hop to `mdm-api` (`MDM_INTERNAL_KEY`).
pub const INTERNAL_KEY_HEADER: &str = "mdm-internal-key";
/// Header carrying an admin's diagnostics key (`MDM_DIAGNOSTIC_KEYS`).
pub const DIAGNOSTICS_HEADER: &str = "mdm-diagnostics";
/// Header the supervisor adds on the internal hop when its client sent proxy headers without being
/// a trusted proxy ([`injected_proxy_headers`]); the API then treats the request as a probe.
/// The supervisor removes any copy a client sent.
pub const SPOOFED_HEADER: &str = "mdm-spoofed";

/// Headers only a proxy in front of the server may set. A client that sends one directly, without
/// being a trusted proxy, is trying to pass for someone else (PLAN.md, "Quiet answers to
/// unrecognised traffic").
pub const PROXY_HEADERS: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
    "x-client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    INTERNAL_KEY_HEADER,
    SPOOFED_HEADER,
];

/// Whether a caller at `peer` sent a header only a trusted proxy may send.
pub fn injected_proxy_headers(
    headers: &axum::http::HeaderMap,
    peer: IpAddr,
    trusted: &TrustedProxies,
) -> bool {
    !trusted.trusts(peer) && PROXY_HEADERS.iter().any(|h| headers.contains_key(*h))
}

/// Header `mdm-api` sets on the internal hop when the supervisor should drop its client's
/// connection (`drop`). The supervisor always removes it.
pub const QUIET_HEADER: &str = "mdm-quiet";

/// Response extension: close the connection instead of sending this response
/// (`protection.answer` = `drop`). [`crate::serve`] and the TLS listener carry it out.
#[derive(Debug, Clone, Copy)]
pub struct Silence;

/// Mark `r` to be dropped instead of sent. Behind the supervisor the API must answer the
/// supervisor (a dropped internal connection would look like the API being down): it sends the
/// 404 with [`QUIET_HEADER`] and the supervisor drops its client's connection instead.
fn silence(mut r: Response, behind_supervisor: bool) -> Response {
    if behind_supervisor {
        r.headers_mut()
            .insert(QUIET_HEADER, HeaderValue::from_static("drop"));
    } else {
        r.extensions_mut().insert(Silence);
    }
    r
}

/// `404` with no body and no headers beyond what HTTP itself needs.
pub fn not_found() -> Response {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::NOT_FOUND;
    r
}

/// What the [`shield`] learns from a response (response extension; never sent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// A request without a valid credential to a route that needs one, or to no route at all.
    Probe,
    /// Went over the limit of this class.
    Limited(Class),
}

/// The bare `404`, counted as a probe.
pub fn unrecognised() -> Response {
    let mut r = not_found();
    r.extensions_mut().insert(Mark::Probe);
    r
}

/// Mark any response (a `401` for a wrong credential) as a probe.
pub fn as_probe(mut r: Response) -> Response {
    r.extensions_mut().insert(Mark::Probe);
    r
}

/// Fallback handler for paths no route matches.
pub async fn unrecognised_fallback() -> Response {
    unrecognised()
}

/// Middleware (`from_fn`): turn a `405` into the bare [`not_found`], except for a request with
/// a valid diagnostics key.
pub async fn hide_405(req: Request, next: Next) -> Response {
    let diag = req.extensions().get::<Diagnostics>().is_some();
    let mut resp = next.run(req).await;
    if diag {
        return resp;
    }
    if resp.status() == StatusCode::METHOD_NOT_ALLOWED {
        return as_probe(not_found());
    }
    // axum adds `Allow` to a fallback answer when only the method didn't match.
    resp.headers_mut().remove(header::ALLOW);
    resp
}

/// Request extension: the request carried a valid diagnostics key from an allowed address.
#[derive(Debug, Clone, Copy)]
pub struct Diagnostics;

/// Whether this request may see the normal (not quiet) answers.
pub fn diagnostics(req: &Request) -> bool {
    req.extensions().get::<Diagnostics>().is_some()
}

/// Addresses whose `X-Forwarded-For` is believed: loopback always (the supervisor's proxy), plus
/// `MDM_TRUSTED_PROXIES`.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies(pub AddressRanges);

impl TrustedProxies {
    pub fn parse(list: &str) -> Result<Self, String> {
        AddressRanges::parse(list).map(TrustedProxies)
    }

    /// From `MDM_TRUSTED_PROXIES` (unset or empty: loopback only). A bad list is logged and
    /// ignored as a whole, so a typo never makes the server trust more than loopback.
    pub fn from_env() -> Self {
        match std::env::var("MDM_TRUSTED_PROXIES") {
            Ok(v) => Self::parse(&v).unwrap_or_else(|e| {
                tracing::error!(error = %e, "MDM_TRUSTED_PROXIES ignored; trusting loopback only");
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    pub fn trusts(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        ip.is_loopback() || self.0.contains(ip)
    }
}

/// The client's address: the connection's peer, or, when the peer is a trusted proxy, the
/// right-most `X-Forwarded-For` entry that isn't itself a trusted proxy. `None` when the server
/// was started without connection info (tests calling the router directly).
pub fn client_ip(req: &Request, trusted: &TrustedProxies) -> Option<IpAddr> {
    let peer = canonical(req.extensions().get::<ConnectInfo<SocketAddr>>()?.0.ip());
    if !trusted.trusts(peer) {
        return Some(peer);
    }
    let forwarded = req
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect::<Vec<_>>();
    let mut last = peer;
    for entry in forwarded.iter().rev() {
        match entry.parse::<IpAddr>().map(canonical) {
            Ok(ip) if trusted.trusts(ip) => last = ip,
            Ok(ip) => return Some(ip),
            // Garbage in the header: stop at the last address we could trust.
            Err(_) => break,
        }
    }
    Some(last)
}

/// What a rate limit counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    /// Console sign-in: failed attempts only.
    Login,
    /// Enrollment and certificate recovery: failed attempts only.
    Enroll,
    /// Public reads (discovery, install scripts, branding, single sign-on start): every request.
    /// Going over only delays; it never bans.
    Public,
    /// Unrecognised requests (counted by the shield).
    Probe,
}

impl Class {
    fn counts(self, status: StatusCode) -> bool {
        match self {
            Class::Public | Class::Probe => true,
            // A 429 we sent ourselves is not another attempt.
            Class::Login | Class::Enroll => {
                status.is_client_error() && status != StatusCode::TOO_MANY_REQUESTS
            }
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Class::Login => "login",
            Class::Enroll => "enroll",
            Class::Public => "public",
            Class::Probe => "probe",
        }
    }
}

/// The `protection.*` settings, read per request from the settings cache.
#[derive(Debug, Clone)]
pub struct Protection {
    pub login_per_minute: u32,
    pub enroll_per_minute: u32,
    pub public_per_minute: u32,
    pub probes_per_minute: u32,
    pub ban: bool,
    pub ban_first: ChronoDuration,
    pub ban_max: ChronoDuration,
    pub forget: ChronoDuration,
    pub allowlist: AddressRanges,
    /// Close the connection instead of the bare 404 (`protection.answer` = `drop`).
    pub drop: bool,
}

impl Default for Protection {
    /// The registry defaults (used when the settings can't be read).
    fn default() -> Self {
        Protection {
            login_per_minute: 20,
            enroll_per_minute: 30,
            public_per_minute: 300,
            probes_per_minute: 30,
            ban: true,
            ban_first: ChronoDuration::minutes(15),
            ban_max: ChronoDuration::hours(24),
            forget: ChronoDuration::hours(24),
            allowlist: AddressRanges::default(),
            drop: true,
        }
    }
}

impl Protection {
    pub fn from_settings(v: &mdm_db::settings::Values) -> Self {
        let n = |k: &str| u32::try_from(v.int(k)).unwrap_or(0);
        Protection {
            login_per_minute: n("protection.login_failures_per_minute"),
            enroll_per_minute: n("protection.enroll_failures_per_minute"),
            public_per_minute: n("protection.public_requests_per_minute"),
            probes_per_minute: n("protection.probes_per_minute"),
            ban: v.bool("protection.ban"),
            ban_first: ChronoDuration::minutes(v.int("protection.ban_minutes")),
            ban_max: ChronoDuration::hours(v.int("protection.ban_max_hours")),
            forget: ChronoDuration::hours(v.int("protection.forget_hours")),
            allowlist: AddressRanges::parse(&v.str("protection.allowlist")).unwrap_or_default(),
            drop: v.str("protection.answer") != "not_found",
        }
    }

    fn per_minute(&self, class: Class) -> u32 {
        match class {
            Class::Login => self.login_per_minute,
            Class::Enroll => self.enroll_per_minute,
            Class::Public => self.public_per_minute,
            Class::Probe => self.probes_per_minute,
        }
    }

    /// Never banned: loopback and the allowlist.
    pub fn exempt(&self, ip: IpAddr) -> bool {
        canonical(ip).is_loopback() || self.allowlist.contains(ip)
    }
}

/// Above this many tracked addresses, idle buckets are dropped.
const MAX_TRACKED: usize = 50_000;

/// Token buckets per (class, client address). IPv6 addresses count per /64.
#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<(Class, IpAddr), Bucket>>,
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl RateLimiter {
    /// Whether one more attempt is allowed now; `Err(seconds)` until the next one is.
    /// `per_minute` = 0 turns the limit off.
    pub fn check(&self, class: Class, ip: IpAddr, per_minute: u32) -> Result<(), u64> {
        self.check_at(class, ip, per_minute, Instant::now())
    }

    /// Count one attempt.
    pub fn take(&self, class: Class, ip: IpAddr, per_minute: u32) {
        self.take_at(class, ip, per_minute, Instant::now())
    }

    /// Forget an address in every class (after an unban).
    pub fn forget(&self, ip: IpAddr) {
        let key = address_key(ip);
        let mut map = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        map.retain(|(_, a), _| *a != key);
    }

    fn refill(b: &mut Bucket, per_minute: u32, now: Instant) {
        let cap = f64::from(per_minute);
        let secs = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + secs * cap / 60.0).min(cap);
        b.last = now;
    }

    fn check_at(&self, class: Class, ip: IpAddr, per_minute: u32, now: Instant) -> Result<(), u64> {
        if per_minute == 0 {
            return Ok(());
        }
        let mut map = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        let Some(b) = map.get_mut(&(class, address_key(ip))) else {
            return Ok(());
        };
        Self::refill(b, per_minute, now);
        if b.tokens >= 1.0 {
            Ok(())
        } else {
            let wait = (1.0 - b.tokens) * 60.0 / f64::from(per_minute);
            Err(wait.ceil().max(1.0) as u64)
        }
    }

    fn take_at(&self, class: Class, ip: IpAddr, per_minute: u32, now: Instant) {
        if per_minute == 0 {
            return;
        }
        let mut map = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() >= MAX_TRACKED {
            // A bucket idle for a minute is full again whatever its limit: nothing to remember.
            map.retain(|_, b| now.saturating_duration_since(b.last) < Duration::from_secs(60));
        }
        let b = map.entry((class, address_key(ip))).or_insert(Bucket {
            tokens: f64::from(per_minute),
            last: now,
        });
        Self::refill(b, per_minute, now);
        b.tokens = (b.tokens - 1.0).max(0.0);
    }
}

/// The `429` sent when a limit is reached: `Retry-After` in seconds, which agents already honour.
pub fn too_many(retry_after: u64) -> Response {
    let mut r = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({"error": {"code": "rate_limited", "message": "too many requests from this address; try again later"}})),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

/// How often a process re-reads the ban list.
const BAN_REFRESH: Duration = Duration::from_secs(10);

/// Per-process state of the shield, shared by clones of a service's state.
pub struct Shield {
    pool: PgPool,
    pub limiter: RateLimiter,
    pub trusted: TrustedProxies,
    /// Hashes of the supervisor's internal key; when set, every request must carry it.
    internal_key: Option<String>,
    /// SHA-256 hashes of the diagnostics keys.
    diagnostic_keys: Vec<String>,
    /// Tenant whose audit log records bans (bans are server-wide).
    audit_tenant: Uuid,
    bans: Mutex<BanCache>,
    /// Last audited use of each diagnostics key (by index).
    diag_audited: Mutex<HashMap<usize, Instant>>,
}

#[derive(Default)]
struct BanCache {
    loaded: Option<Instant>,
    until: HashMap<IpAddr, DateTime<Utc>>,
}

impl Shield {
    pub fn new(pool: PgPool, audit_tenant: Uuid) -> Self {
        Shield {
            pool,
            limiter: RateLimiter::default(),
            trusted: TrustedProxies::default(),
            internal_key: None,
            diagnostic_keys: Vec::new(),
            audit_tenant,
            bans: Mutex::new(BanCache::default()),
            diag_audited: Mutex::new(HashMap::new()),
        }
    }

    /// `MDM_TRUSTED_PROXIES` and `MDM_DIAGNOSTIC_KEYS` from the environment. The internal key
    /// is set separately ([`Shield::with_internal_key`]): only `mdm-api` sits behind the supervisor.
    pub fn from_env(pool: PgPool, audit_tenant: Uuid) -> Self {
        let mut s = Self::new(pool, audit_tenant).with_trusted(TrustedProxies::from_env());
        if let Ok(list) = std::env::var("MDM_DIAGNOSTIC_KEYS") {
            let keys: Vec<&str> = list
                .split(',')
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .collect();
            let (ok, short): (Vec<&str>, Vec<&str>) = keys.into_iter().partition(|k| k.len() >= 32);
            if !short.is_empty() {
                tracing::error!(
                    ignored = short.len(),
                    "MDM_DIAGNOSTIC_KEYS: keys shorter than 32 characters are ignored"
                );
            }
            s = s.with_diagnostic_keys(&ok);
        }
        s
    }

    pub fn with_trusted(mut self, t: TrustedProxies) -> Self {
        self.trusted = t;
        self
    }

    pub fn with_internal_key(mut self, key: &str) -> Self {
        self.internal_key = Some(mdm_core::secrets::sha256_hex(key.as_bytes()));
        self
    }

    pub fn with_diagnostic_keys(mut self, keys: &[&str]) -> Self {
        self.diagnostic_keys = keys
            .iter()
            .map(|k| mdm_core::secrets::sha256_hex(k.as_bytes()))
            .collect();
        self
    }

    /// Whether `ip` is banned now, from this process's copy of the ban list.
    pub async fn banned(&self, ip: IpAddr) -> bool {
        let key = address_key(ip);
        let stale = {
            let mut c = self.bans.lock().unwrap_or_else(|p| p.into_inner());
            let stale = c.loaded.is_none_or(|t| t.elapsed() >= BAN_REFRESH);
            if stale {
                // Claim the refresh so concurrent requests don't all read the table.
                c.loaded = Some(Instant::now());
            }
            stale
        };
        if stale {
            match mdm_db::bans::active(&self.pool).await {
                Ok(rows) => {
                    let until = rows
                        .into_iter()
                        .filter_map(|(a, u)| a.parse::<IpAddr>().ok().map(|a| (a, u)))
                        .collect();
                    self.bans.lock().unwrap_or_else(|p| p.into_inner()).until = until;
                }
                Err(e) => tracing::warn!(error = %e, "reading the ban list failed"),
            }
        }
        let c = self.bans.lock().unwrap_or_else(|p| p.into_inner());
        c.until.get(&key).is_some_and(|u| *u > Utc::now())
    }

    /// Lift a ban in this process at once (other processes follow within 10 s).
    pub fn lifted(&self, ip: IpAddr) {
        let key = address_key(ip);
        self.bans
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .until
            .remove(&key);
        self.limiter.forget(ip);
    }

    fn internal_key_ok(&self, req: &Request) -> bool {
        let Some(want) = &self.internal_key else {
            return true;
        };
        let got = req
            .headers()
            .get(INTERNAL_KEY_HEADER)
            .map(|v| mdm_core::secrets::sha256_hex(v.as_bytes()))
            .unwrap_or_default();
        mdm_core::secrets::constant_time_eq(got.as_bytes(), want.as_bytes())
    }

    /// Index of the diagnostics key the request carries, if any.
    fn diagnostics_key(&self, req: &Request) -> Option<usize> {
        let v = req.headers().get(DIAGNOSTICS_HEADER)?;
        let got = mdm_core::secrets::sha256_hex(v.as_bytes());
        let mut found = None;
        // Compare with every key (no early exit).
        for (i, k) in self.diagnostic_keys.iter().enumerate() {
            if mdm_core::secrets::constant_time_eq(got.as_bytes(), k.as_bytes()) {
                found = Some(i);
            }
        }
        found
    }

    async fn strike(&self, ip: IpAddr, class: Class, p: &Protection) {
        if !p.ban || p.exempt(ip) {
            return;
        }
        let address = address_key(ip).to_string();
        let res = async {
            let mut tx = self.pool.begin().await?;
            let r = mdm_db::bans::strike(
                &mut tx,
                &address,
                class.reason(),
                p.ban_first,
                p.ban_max,
                p.forget,
            )
            .await?;
            if let Some((strikes, until)) = r {
                mdm_db::audit::append(
                    &mut tx,
                    self.audit_tenant,
                    "system",
                    "address.banned",
                    &format!("address:{address}"),
                    json!({"reason": class.reason(), "strikes": strikes, "until": until}),
                )
                .await?;
            }
            tx.commit().await?;
            Ok::<_, sqlx::Error>(r)
        }
        .await;
        match res {
            Ok(Some((strikes, until))) => {
                self.bans
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .until
                    .insert(address_key(ip), until);
                // One line per ban, for a host fail2ban (deploy/fail2ban/filter.d/mydm.conf).
                tracing::warn!(
                    "MDM-BAN client={address} reason={} strikes={strikes} until={}",
                    class.reason(),
                    until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                );
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "recording a ban failed"),
        }
    }

    async fn audit_diagnostics(&self, idx: usize, ip: Option<IpAddr>) {
        {
            let mut m = self.diag_audited.lock().unwrap_or_else(|p| p.into_inner());
            if m.get(&idx)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(3600))
            {
                return;
            }
            m.insert(idx, Instant::now());
        }
        tracing::info!(key = idx + 1, client = ?ip, "diagnostics key used");
        let res = async {
            let mut tx = self.pool.begin().await?;
            mdm_db::audit::append(
                &mut tx,
                self.audit_tenant,
                &format!("diagnostics_key:{}", idx + 1),
                "diagnostics.used",
                "server",
                json!({"client": ip.map(|i| i.to_string())}),
            )
            .await?;
            tx.commit().await
        }
        .await;
        if let Err(e) = res {
            tracing::warn!(error = %e, "auditing a diagnostics key failed");
        }
    }
}

/// Request extension: the client's address as the shield worked it out, and the limits.
#[derive(Clone)]
pub struct Context {
    pub ip: Option<IpAddr>,
    pub protection: Arc<Protection>,
    pub shield: Arc<Shield>,
}

/// The outermost layer: internal key, bans, diagnostics, then strikes from the response.
/// `protection` comes from the service's settings cache.
pub async fn shield(
    shield: Arc<Shield>,
    protection: Protection,
    mut req: Request,
    next: Next,
) -> Response {
    let behind_supervisor = shield.internal_key.is_some();
    let drop_conn = protection.drop;
    let quiet = move |r: Response| {
        if drop_conn {
            silence(r, behind_supervisor)
        } else {
            r
        }
    };
    if !shield.internal_key_ok(&req) {
        // Not the supervisor: its connection is the one to drop (no header).
        return if drop_conn {
            silence(not_found(), false)
        } else {
            not_found()
        };
    }
    let ip = client_ip(&req, &shield.trusted);
    // Proxy headers from a caller that isn't a trusted proxy (or, behind the supervisor, flagged
    // by it): the quiet answer, counted as a probe against the real address.
    let spoofed = req.headers().contains_key(SPOOFED_HEADER)
        || req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .is_some_and(|c| injected_proxy_headers(req.headers(), c.0.ip(), &shield.trusted));
    let diag = shield.diagnostics_key(&req).filter(|_| {
        // Only from loopback or the allowlist; from anywhere else the key is ignored.
        ip.is_some_and(|ip| protection.exempt(ip))
    });
    if let Some(i) = diag {
        shield.audit_diagnostics(i, ip).await;
        req.extensions_mut().insert(Diagnostics);
    }
    if let Some(ip) = ip {
        if diag.is_none() && !protection.exempt(ip) && shield.banned(ip).await {
            tracing::debug!(%ip, path = %req.uri().path(), "banned address");
            return quiet(not_found());
        }
    }
    let protection = Arc::new(protection);
    req.extensions_mut().insert(Context {
        ip,
        protection: protection.clone(),
        shield: shield.clone(),
    });
    let path = req.uri().path().to_string();
    let mut resp = if spoofed {
        tracing::debug!(?ip, %path, "proxy headers from an untrusted caller");
        unrecognised()
    } else {
        next.run(req).await
    };
    let probe = resp.extensions().get::<Mark>() == Some(&Mark::Probe);
    if probe && (diag.is_none() || spoofed) && resp.status() == StatusCode::NOT_FOUND {
        resp = quiet(resp);
    }
    // A forged request counts even with a diagnostics key (which never excuses forging).
    let (Some(ip), None) = (ip, diag.filter(|_| !spoofed)) else {
        return resp;
    };
    match resp.extensions().get::<Mark>().copied() {
        Some(Mark::Probe) => {
            tracing::debug!(%ip, %path, status = %resp.status(), "unrecognised request");
            let pm = protection.per_minute(Class::Probe);
            shield.limiter.take(Class::Probe, ip, pm);
            if shield.limiter.check(Class::Probe, ip, pm).is_err() {
                shield.strike(ip, Class::Probe, &protection).await;
            }
        }
        Some(Mark::Limited(c @ (Class::Login | Class::Enroll))) => {
            shield.strike(ip, c, &protection).await;
        }
        _ => {}
    }
    resp
}

/// Run `req` under the limit of `class` for its client address (from the shield's [`Context`]).
/// Without a known address or with a limit of 0 the request runs unlimited.
pub async fn throttle(class: Class, req: Request, next: Next) -> Response {
    let Some(ctx) = req.extensions().get::<Context>().cloned() else {
        return next.run(req).await;
    };
    let (Some(ip), false) = (ctx.ip, diagnostics(&req)) else {
        return next.run(req).await;
    };
    let pm = ctx.protection.per_minute(class);
    if let Err(wait) = ctx.shield.limiter.check(class, ip, pm) {
        tracing::debug!(%ip, ?class, "rate limited");
        let mut r = too_many(wait);
        r.extensions_mut().insert(Mark::Limited(class));
        return r;
    }
    let resp = next.run(req).await;
    if class.counts(resp.status()) {
        ctx.shield.limiter.take(class, ip, pm);
    }
    resp
}

/// `throttle(Class::Login)` as a middleware function.
pub async fn limit_login(req: Request, next: Next) -> Response {
    throttle(Class::Login, req, next).await
}

/// `throttle(Class::Enroll)` as a middleware function.
pub async fn limit_enroll(req: Request, next: Next) -> Response {
    throttle(Class::Enroll, req, next).await
}

/// `throttle(Class::Public)` as a middleware function.
pub async fn limit_public(req: Request, next: Next) -> Response {
    throttle(Class::Public, req, next).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn buckets_refill_and_say_how_long_to_wait() {
        let l = RateLimiter::default();
        let t0 = Instant::now();
        let a = ip("203.0.113.7");
        for _ in 0..3 {
            assert!(l.check_at(Class::Login, a, 3, t0).is_ok());
            l.take_at(Class::Login, a, 3, t0);
        }
        assert_eq!(l.check_at(Class::Login, a, 3, t0), Err(20));
        // Another class and another address have their own buckets.
        assert!(l.check_at(Class::Enroll, a, 3, t0).is_ok());
        assert!(l.check_at(Class::Login, ip("203.0.113.8"), 3, t0).is_ok());
        // One attempt back after a third of a minute.
        assert!(l
            .check_at(Class::Login, a, 3, t0 + Duration::from_secs(20))
            .is_ok());
        // 0 = off.
        assert!(l.check_at(Class::Login, a, 0, t0).is_ok());
        // Forgotten after an unban.
        l.forget(a);
        assert!(l.check_at(Class::Login, a, 3, t0).is_ok());
    }

    #[test]
    fn ipv6_counts_per_64() {
        let l = RateLimiter::default();
        let t0 = Instant::now();
        l.take_at(Class::Login, ip("2001:db8:1:2::1"), 1, t0);
        assert!(l
            .check_at(Class::Login, ip("2001:db8:1:2::ffff"), 1, t0)
            .is_err());
        assert!(l
            .check_at(Class::Login, ip("2001:db8:1:3::1"), 1, t0)
            .is_ok());
    }

    #[test]
    fn failures_only_for_login_and_enroll() {
        assert!(Class::Login.counts(StatusCode::UNAUTHORIZED));
        assert!(Class::Enroll.counts(StatusCode::FORBIDDEN));
        assert!(!Class::Login.counts(StatusCode::OK));
        assert!(!Class::Enroll.counts(StatusCode::CREATED));
        assert!(!Class::Login.counts(StatusCode::TOO_MANY_REQUESTS));
        assert!(Class::Public.counts(StatusCode::OK));
    }

    fn req(peer: &str, xff: Option<&str>) -> Request {
        let mut r = Request::new(Body::empty());
        r.extensions_mut()
            .insert(ConnectInfo::<SocketAddr>(peer.parse().unwrap()));
        if let Some(x) = xff {
            r.headers_mut()
                .insert("x-forwarded-for", HeaderValue::from_str(x).unwrap());
        }
        r
    }

    #[test]
    fn forwarded_for_only_from_trusted_proxies() {
        let none = TrustedProxies::default();
        // Direct client: its own address, whatever header it sends.
        assert_eq!(
            client_ip(&req("198.51.100.9:5000", Some("1.2.3.4")), &none),
            Some(ip("198.51.100.9"))
        );
        // Through the supervisor (loopback): the address it appended.
        assert_eq!(
            client_ip(&req("127.0.0.1:5000", Some("9.9.9.9, 198.51.100.9")), &none),
            Some(ip("198.51.100.9"))
        );
        // Outer proxy listed as trusted: skipped, the client before it is used.
        let t = TrustedProxies::parse("10.0.0.0/8").unwrap();
        assert_eq!(
            client_ip(&req("127.0.0.1:5000", Some("198.51.100.9, 10.1.2.3")), &t),
            Some(ip("198.51.100.9"))
        );
        // Without that trust the outer proxy is the client.
        assert_eq!(
            client_ip(
                &req("127.0.0.1:5000", Some("198.51.100.9, 10.1.2.3")),
                &none
            ),
            Some(ip("10.1.2.3"))
        );
        // A local caller with no header is itself.
        assert_eq!(
            client_ip(&req("127.0.0.1:5000", None), &none),
            Some(ip("127.0.0.1"))
        );
        // No connection info: unknown.
        assert_eq!(client_ip(&Request::new(Body::empty()), &none), None);
    }

    #[test]
    fn proxy_headers_only_from_trusted_proxies() {
        let mut h = axum::http::HeaderMap::new();
        let none = TrustedProxies::default();
        assert!(!injected_proxy_headers(&h, ip("192.0.2.1"), &none));
        h.insert("x-forwarded-for", HeaderValue::from_static("10.0.0.1"));
        assert!(injected_proxy_headers(&h, ip("192.0.2.1"), &none));
        assert!(!injected_proxy_headers(&h, ip("127.0.0.1"), &none));
        let t = TrustedProxies::parse("192.0.2.0/24").unwrap();
        assert!(!injected_proxy_headers(&h, ip("192.0.2.1"), &t));
        let mut h = axum::http::HeaderMap::new();
        h.insert("forwarded", HeaderValue::from_static("for=1.2.3.4"));
        assert!(injected_proxy_headers(&h, ip("198.51.100.1"), &none));
        let mut h = axum::http::HeaderMap::new();
        h.insert(INTERNAL_KEY_HEADER, HeaderValue::from_static("guess"));
        assert!(injected_proxy_headers(&h, ip("198.51.100.1"), &none));
    }

    #[test]
    fn protection_exempts_loopback_and_allowlist() {
        let p = Protection {
            allowlist: AddressRanges::parse("10.0.0.0/8").unwrap(),
            ..Protection::default()
        };
        assert!(p.exempt(ip("127.0.0.1")));
        assert!(p.exempt(ip("::1")));
        assert!(p.exempt(ip("10.2.3.4")));
        assert!(!p.exempt(ip("192.0.2.1")));
    }
}
