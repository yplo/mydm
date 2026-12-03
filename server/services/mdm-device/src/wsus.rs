// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Built-in WSUS endpoint: Windows Update on enrolled PCs uses the MDM as its update server
//! (PLAN.md, "Distribution through the WSUS channel"; build plan phase 14; protocol details in
//! `mdm_wsus::wusp`).
//!
//! - **Who:** a Windows Update client is served only when its client ID (`SusClientId`) matches
//!   the `windows_update_client_id` an enrolled, active Windows device reported in its `os`
//!   inventory section. Older agents don't report it: their PCs get an empty answer and keep
//!   the agent path (AGENTS.md rule 5). Anyone could claim a client ID, but all they would see
//!   is Microsoft's public metadata and files for updates that device's group approved.
//! - **What:** the approvals are the device's merged policy (the `install` list of
//!   `windows.updates@1`, after each item's deferral) plus the shared approvals for its group
//!   (`update_approvals`, item_kind `os_update`, route not `agent`; `install` is required with
//!   an optional deadline, `optional` is offered but not selected). The catalog is the policy's
//!   (`mdm.sha256`), else the tenant's last import (`os_update_catalogs`). Nothing else is
//!   offered, so Windows can't install unapproved updates through this route.
//! - **Files:** each approved update's files are content-store blobs (fetched and digest-checked
//!   on staging). Their URLs carry the blob's SHA-256 sealed under the KEK, so only files the
//!   endpoint chose to offer can be fetched without a device credential. Byte ranges are
//!   supported (Delivery Optimization asks for them).
//! - **Cookies:** the client's authorization and session cookies are sealed under the KEK with
//!   their `kid` (rolls with `MDM_KEK`), and carry the client ID and an expiry.
//!
//! Interim: served by `mdm-device` on its listeners until `mdm-updates` runs as its own service
//! behind `mdm-gateway`.

use crate::AppState;
use axum::{
    body::{Body, Bytes},
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use mdm_core::policy::{merge, GroupManifest, PolicyVersion};
use mdm_db::{os_updates, policies, update_approvals, wsus};
use mdm_wsus::wusp::{self, Request};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

const COOKIE_AAD: &str = "wsus-cookie@1";
const AUTH_AAD: &str = "wsus-auth@1";
const CONTENT_AAD: &str = "wsus-content@1";
/// How long a session cookie lasts; the client asks for a new one when it expires.
const COOKIE_DAYS: i64 = 5;
/// The setting whose approvals the endpoint offers.
const UPDATES_SETTING: &str = "windows.updates@1";

/// Loaded catalogs, by SHA-256. Reading `package.xml` takes about 30 s, so each catalog is
/// read once per process.
#[derive(Default)]
pub struct WsusState {
    catalogs: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::OnceCell<Arc<Loaded>>>>>,
}

impl WsusState {
    /// Put an already-read catalog in the cache, fragments included (tests: no 700 MB cabinet).
    pub async fn preload(
        &self,
        sha256: &str,
        package: mdm_wsus::Package,
        fragments: HashMap<u64, mdm_wsus::Fragments>,
    ) {
        let cell = tokio::sync::OnceCell::new_with(Some(Arc::new(Loaded {
            path: PathBuf::new(),
            package,
            fragments: Mutex::new(fragments),
        })));
        self.catalogs
            .lock()
            .await
            .insert(sha256.to_string(), Arc::new(cell));
    }
}

struct Loaded {
    path: PathBuf,
    package: mdm_wsus::Package,
    fragments: Mutex<HashMap<u64, mdm_wsus::Fragments>>,
}

impl Loaded {
    /// Fragments of these revisions, read from the catalog the first time.
    fn fragments(&self, revs: &BTreeSet<u64>) -> anyhow::Result<HashMap<u64, mdm_wsus::Fragments>> {
        let missing: Vec<u64> = {
            let have = self.fragments.lock().unwrap();
            revs.iter()
                .copied()
                .filter(|r| !have.contains_key(r))
                .collect()
        };
        if !missing.is_empty() {
            let file = std::io::BufReader::new(std::fs::File::open(&self.path)?);
            let got = mdm_wsus::Catalog::open(file)?.fragments(&missing, "en")?;
            let mut have = self.fragments.lock().unwrap();
            for r in missing {
                have.insert(r, got.get(&r).cloned().unwrap_or_default());
            }
        }
        let have = self.fragments.lock().unwrap();
        Ok(revs
            .iter()
            .filter_map(|r| have.get(r).map(|f| (*r, f.clone())))
            .collect())
    }
}

/// The routes, at the paths Windows Update calls relative to `WUServer`. Mounted at the root and
/// under `/wsus/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(wusp::CLIENT_PATH, post(client_service))
        .route(wusp::AUTH_PATH, post(auth_service))
        .route(wusp::REPORTING_PATH, post(reporting_service))
        .route("/Content/{token}/{name}", get(content).head(content))
}

fn soap(status: StatusCode, body: String) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
        body,
    )
        .into_response()
}

fn ok(body: String) -> Response {
    soap(StatusCode::OK, body)
}

/// A fault the client understands: `CookieExpired` makes it ask for a new cookie,
/// `InvalidCookie`/`InternalServerError` end the scan with an error it logs.
fn fault(error_code: &str, message: &str) -> Response {
    let body = wusp::envelope(&format!(
        "<soap:Fault><faultcode>soap:Client</faultcode><faultstring>{}</faultstring>\
         <detail><ErrorCode>{}</ErrorCode><Message>{}</Message></detail></soap:Fault>",
        wusp::escape(message),
        wusp::escape(error_code),
        wusp::escape(message)
    ));
    soap(StatusCode::INTERNAL_SERVER_ERROR, body)
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "wsus endpoint");
    fault("InternalServerError", "internal error")
}

#[derive(Serialize, Deserialize)]
struct CookieData {
    /// Windows Update client ID.
    c: String,
    /// Expiry, Unix seconds.
    e: i64,
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn seal(st: &AppState, aad: &str, data: &CookieData) -> Option<String> {
    let kek = st.kek.as_ref()?;
    let json = serde_json::to_vec(data).ok()?;
    Some(b64().encode(kek.seal(aad, &json)))
}

/// Opened cookie, or the fault to send (error code, message).
fn open(
    st: &AppState,
    aad: &str,
    data_b64: Option<&str>,
) -> Result<CookieData, (&'static str, &'static str)> {
    let kek = st
        .kek
        .as_ref()
        .ok_or(("InternalServerError", "the WSUS endpoint is not configured"))?;
    let sealed = data_b64
        .and_then(|d| b64().decode(d).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or(("InvalidCookie", "cookie missing or malformed"))?;
    let plain = kek
        .open(aad, &sealed)
        .map_err(|_| ("InvalidCookie", "cookie not issued by this server"))?;
    let c: CookieData =
        serde_json::from_slice(&plain).map_err(|_| ("InvalidCookie", "cookie malformed"))?;
    if c.e < Utc::now().timestamp() {
        return Err(("CookieExpired", "cookie expired"));
    }
    Ok(c)
}

fn session_cookie(st: &AppState, client_id: &str) -> Option<String> {
    let exp = Utc::now() + Duration::days(COOKIE_DAYS);
    let data = seal(
        st,
        COOKIE_AAD,
        &CookieData {
            c: client_id.to_string(),
            e: exp.timestamp(),
        },
    )?;
    Some(wusp::cookie(&wusp::time(exp), &data))
}

/// `SimpleAuthWebService`: the client says who it is; the answer is a sealed authorization
/// cookie it hands back in `GetCookie`.
async fn auth_service(State(st): State<AppState>, body: Bytes) -> Response {
    let Some(req) = Request::parse(&body) else {
        return fault("InvalidParameters", "not a SOAP request");
    };
    if req.method != "GetAuthorizationCookie" {
        return fault("InvalidParameters", "unknown method");
    }
    let Some(client_id) = req.text("clientId").filter(|c| valid_client_id(c)) else {
        return fault("InvalidParameters", "clientId missing");
    };
    let data = CookieData {
        c: client_id.to_lowercase(),
        e: (Utc::now() + Duration::hours(1)).timestamp(),
    };
    match seal(&st, AUTH_AAD, &data) {
        Some(d) => ok(wusp::authorization_cookie(&d)),
        None => fault("InternalServerError", "the WSUS endpoint is not configured"),
    }
}

fn valid_client_id(c: &str) -> bool {
    c.len() == 36 && c.chars().all(|ch| ch.is_ascii_hexdigit() || ch == '-')
}

/// When the approvals last changed is unknown to the client protocol's needs; a fixed value
/// makes the client resync only through its cookie and cached IDs.
const LAST_CHANGE: &str = "2026-11-01T00:00:00Z";

async fn client_service(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(req) = Request::parse(&body) else {
        return fault("InvalidParameters", "not a SOAP request");
    };
    match req.method.as_str() {
        "GetConfig" | "GetConfig2" => ok(wusp::get_config(LAST_CHANGE)),
        "GetCookie" => {
            // The authorization cookie names the client; the session cookie carries it on.
            let auth = match open(
                &st,
                AUTH_AAD,
                req.texts_within("authCookies").last().copied(),
            ) {
                Ok(a) => a,
                Err((code, msg)) => return fault(code, msg),
            };
            match session_cookie(&st, &auth.c) {
                Some(c) => ok(wusp::get_cookie(&c)),
                None => fault("InternalServerError", "the WSUS endpoint is not configured"),
            }
        }
        "RegisterComputer" => {
            let c = match open(&st, COOKIE_AAD, req.text("EncryptedData")) {
                Ok(c) => c,
                Err((code, msg)) => return fault(code, msg),
            };
            let dev = match wsus::device_for_client(&st.pool, &c.c).await {
                Ok(d) => d,
                Err(e) => return internal(e),
            };
            if let Some(dev) = dev {
                let build = req.text("OSBuildNumber");
                let ver = [
                    "ClientVersionMajorNumber",
                    "ClientVersionMinorNumber",
                    "ClientVersionBuildNumber",
                    "ClientVersionQfeNumber",
                ]
                .iter()
                .filter_map(|t| req.text(t))
                .collect::<Vec<_>>()
                .join(".");
                let r = wsus::Registration {
                    client_id: &c.c,
                    dns_name: req.text("DnsName"),
                    os_build: build,
                    client_version: (!ver.is_empty()).then_some(ver.as_str()),
                };
                if let Err(e) = wsus::register(&st.pool, &dev, &r, Utc::now()).await {
                    return internal(e);
                }
            }
            ok(wusp::register_computer())
        }
        "SyncUpdates" => sync_updates(&st, &req).await,
        "GetExtendedUpdateInfo" | "GetExtendedUpdateInfo2" => {
            extended_info(&st, &headers, &req).await
        }
        _ => fault("InvalidParameters", "method not supported"),
    }
}

/// One approved update: its files by catalog file name (lower case) -> content SHA-256, and how
/// Windows Update should treat it.
#[derive(Debug, Clone, Default, PartialEq)]
struct Approved {
    files: BTreeMap<String, String>,
    optional: bool,
    deadline: Option<DateTime<Utc>>,
    /// Roll back: remove it where Windows Update can.
    uninstall: bool,
}

/// The device's approvals: the catalog and the approved updates by (lower-case) ID, deferral
/// passed; plus content-store blobs registered for update files by catalog digest.
struct Approvals {
    catalog: String,
    updates: BTreeMap<String, Approved>,
    by_digest: BTreeMap<String, String>,
}

/// When an approved item may install (same rule as the agent, contract §17): `approved_at`
/// plus the item's or the setting's `defer_days` (default 3); items without `approved_at` now.
fn released(value: &Value, item: &Value, now: DateTime<Utc>) -> bool {
    let Some(at) = item["approved_at"]
        .as_str()
        .and_then(|s| s.parse::<DateTime<Utc>>().ok())
    else {
        return true;
    };
    let days = item["defer_days"]
        .as_i64()
        .or_else(|| value["defer_days"].as_i64())
        .unwrap_or(3)
        .clamp(0, 365);
    at + Duration::days(days) <= now
}

fn approvals_from(value: &Value, now: DateTime<Utc>) -> Option<Approvals> {
    let catalog = value["mdm"]["sha256"].as_str()?.to_string();
    let updates = value["install"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| released(value, i, now))
        .filter_map(|i| {
            let id = i["update_id"].as_str()?.to_lowercase();
            let files = i["files"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|f| {
                    Some((
                        f["name"].as_str()?.to_lowercase(),
                        f["sha256"].as_str()?.to_string(),
                    ))
                })
                .collect();
            Some((
                id,
                Approved {
                    files,
                    ..Default::default()
                },
            ))
        })
        .collect();
    Some(Approvals {
        catalog,
        updates,
        by_digest: BTreeMap::new(),
    })
}

/// Add the shared approvals (`update_approvals`, item_kind `os_update`) that apply to the
/// device's group: route `agent` stays with the agent, actions other than `install` and
/// `optional` aren't offered (yet). A required approval wins over an optional one of the same
/// update, and a policy approval (always required) stays required.
fn merge_shared(updates: &mut BTreeMap<String, Approved>, shared: &[update_approvals::Approval]) {
    for a in shared {
        if a.item_kind != "os_update" || a.route == "agent" {
            continue;
        }
        let optional = match a.action.as_str() {
            "install" => false,
            "optional" => true,
            // Rolling back wins over a policy approval of the same update.
            "uninstall" => {
                let e = updates.entry(a.item_id.to_lowercase()).or_default();
                e.uninstall = true;
                e.optional = false;
                e.deadline = None;
                continue;
            }
            _ => continue,
        };
        let e = updates.entry(a.item_id.to_lowercase()).or_insert(Approved {
            optional,
            ..Default::default()
        });
        if !optional {
            e.optional = false;
        }
        if a.deadline.is_some() && (e.deadline.is_none() || a.deadline < e.deadline) {
            e.deadline = a.deadline;
        }
    }
}

/// Trial, A/B and gradual deployment of Windows updates (`os_update_rollout.*`; PLAN.md, "Agent
/// and server updates from the console"): a shared `install` or `optional` approval reaches this
/// device only once its update's rollout phase includes it (the trial group's devices first, then
/// the A/B share and the stages by device bucket). Without any option set nothing is held back;
/// an update mdm-api's deployment engine hasn't seen yet waits for it. Rollbacks aren't held.
async fn gate_shared(
    st: &AppState,
    dev: &wsus::ClientDevice,
    shared: Vec<update_approvals::Approval>,
) -> anyhow::Result<Vec<update_approvals::Approval>> {
    use mdm_core::updates::{bucket, offered_in_phase, Phase, PhaseState, Slot};
    use mdm_db::deployments as d;
    let v = st.settings.get(&st.pool, dev.tenant_id).await?;
    let (strategy, trial) = d::strategy(&st.pool, dev.tenant_id, d::OS_UPDATE, &v).await?;
    if !d::active(&strategy) {
        return Ok(shared);
    }
    let rows: HashMap<String, d::Row> = d::list(&st.pool, dev.tenant_id, Some(d::OS_UPDATE))
        .await?
        .into_iter()
        .map(|r| (r.item_id.clone(), r))
        .collect();
    let slot = Slot {
        in_trial: trial.is_some() && dev.device_group_id == trial,
        bucket: bucket(dev.device_id),
        extra_delay_hours: 0,
    };
    let now = Utc::now();
    Ok(shared
        .into_iter()
        .filter(|a| {
            if a.item_kind != "os_update" || !matches!(a.action.as_str(), "install" | "optional") {
                return true;
            }
            rows.get(&a.item_id.to_lowercase()).is_some_and(|r| {
                let p = PhaseState {
                    phase: Phase::parse(&r.phase),
                    since: r.phase_started_at,
                    strategy: strategy.clone(),
                };
                offered_in_phase(&p, &slot, now)
            })
        })
        .collect())
}

/// Approvals from the device's policy (`windows.updates@1`) and from the shared approvals; the
/// catalog is the policy's, else the tenant's most recently imported one.
async fn approvals(st: &AppState, dev: &wsus::ClientDevice) -> anyhow::Result<Option<Approvals>> {
    let from_policy = policy_approvals(st, dev).await?;
    let groups: Vec<uuid::Uuid> = dev.device_group_id.into_iter().collect();
    let shared =
        update_approvals::active_for_groups(&mut *st.pool.acquire().await?, dev.tenant_id, &groups)
            .await?;
    let shared = gate_shared(st, dev, shared).await?;
    let (catalog, mut updates) = match from_policy {
        Some(a) => (Some(a.catalog), a.updates),
        None => (None, BTreeMap::new()),
    };
    merge_shared(&mut updates, &shared);
    if updates.is_empty() {
        return Ok(None);
    }
    let catalog = match catalog {
        Some(c) => c,
        None => match os_updates::latest_catalog(&st.pool, dev.tenant_id).await? {
            Some(c) => c,
            None => return Ok(None),
        },
    };
    let ids: Vec<String> = updates.keys().cloned().collect();
    let by_digest = os_updates::files(&st.pool, dev.tenant_id, &ids)
        .await?
        .into_iter()
        .filter_map(|f| Some((f.digest, f.content_sha256?)))
        .collect();
    Ok(Some(Approvals {
        catalog,
        updates,
        by_digest,
    }))
}

async fn policy_approvals(
    st: &AppState,
    dev: &wsus::ClientDevice,
) -> anyhow::Result<Option<Approvals>> {
    let Some(group) = dev.device_group_id else {
        return Ok(None);
    };
    let Some(gm) = policies::latest_group_manifest(&st.pool, dev.tenant_id, group).await? else {
        return Ok(None);
    };
    let decode = |v: Value| -> anyhow::Result<Vec<u8>> {
        let env: mdm_core::envelope::Envelope = serde_json::from_value(v)?;
        Ok(env.payload_bytes()?)
    };
    let manifest: GroupManifest = serde_json::from_slice(&decode(gm.envelope)?)?;
    let mut versions: Vec<PolicyVersion> = vec![];
    for env in policies::assigned_envelopes(&st.pool, dev.tenant_id, group).await? {
        versions.push(serde_json::from_slice(&decode(env)?)?);
    }
    let merged = merge(&manifest.policies, &versions, mdm_core::Platform::Windows);
    Ok(merged
        .settings
        .iter()
        .find(|s| s.setting.setting_type == UPDATES_SETTING)
        .and_then(|s| approvals_from(&s.setting.value, Utc::now())))
}

/// The catalog, read once per process.
async fn catalog(st: &AppState, sha256: &str) -> anyhow::Result<Arc<Loaded>> {
    let cell = st
        .wsus
        .catalogs
        .lock()
        .await
        .entry(sha256.to_string())
        .or_default()
        .clone();
    let store = st
        .content
        .clone()
        .ok_or_else(|| anyhow::anyhow!("no content store"))?;
    let sha = sha256.to_string();
    let loaded = cell
        .get_or_try_init(|| async move {
            let path = store
                .path(&sha)
                .filter(|p| p.exists())
                .ok_or_else(|| anyhow::anyhow!("catalog {sha} is not in the content store"))?;
            tokio::task::spawn_blocking(move || -> anyhow::Result<Arc<Loaded>> {
                let t = std::time::Instant::now();
                let file = std::io::BufReader::new(std::fs::File::open(&path)?);
                let package = mdm_wsus::Catalog::open(file)?.package()?;
                tracing::info!(
                    updates = package.updates.len(),
                    secs = t.elapsed().as_secs(),
                    "wsus catalog loaded"
                );
                Ok(Arc::new(Loaded {
                    path,
                    package,
                    fragments: Mutex::new(HashMap::new()),
                }))
            })
            .await?
        })
        .await?;
    Ok(loaded.clone())
}

/// The client, its device, the device's offer set and catalog; `None` when nothing is offered.
async fn context(
    st: &AppState,
    client_id: &str,
) -> anyhow::Result<
    Option<(
        wsus::ClientDevice,
        Approvals,
        Arc<Loaded>,
        mdm_wsus::wusp::OfferSet,
    )>,
> {
    let Some(dev) = wsus::device_for_client(&st.pool, client_id).await? else {
        return Ok(None);
    };
    // A known device with nothing approved gets the answers of an empty server.
    let Some(appr) = approvals(st, &dev).await? else {
        return Ok(None);
    };
    let cat = catalog(st, &appr.catalog).await?;
    let ids: Vec<String> = appr.updates.keys().cloned().collect();
    let mut set = mdm_wsus::wusp::OfferSet::build(&cat.package, &ids);
    // Rollbacks: offered for removal only where Windows Update can remove the update; otherwise
    // only evaluated, and the console shows it can't be removed (`os_updates.uninstallable`).
    let rollbacks: Vec<(String, BTreeSet<u64>)> = appr
        .updates
        .iter()
        .filter(|(_, a)| a.uninstall)
        .filter_map(|(id, _)| {
            let rev = set.revision_of(id)?;
            Some((id.clone(), set.with_children(&BTreeSet::from([rev]))))
        })
        .collect();
    if !rollbacks.is_empty() {
        let revs: BTreeSet<u64> = rollbacks
            .iter()
            .flat_map(|(_, r)| r.iter().copied())
            .collect();
        let frags = tokio::task::spawn_blocking({
            let cat = cat.clone();
            move || cat.fragments(&revs)
        })
        .await??;
        for (id, revs) in &rollbacks {
            let can = mdm_wsus::wusp::removable(
                revs.iter()
                    .filter_map(|r| frags.get(r)?.extended.as_deref()),
            );
            if let Err(e) = os_updates::set_uninstallable(&st.pool, dev.tenant_id, id, can).await {
                tracing::warn!(error = %e, update = %id, "wsus: uninstallable not recorded");
            }
            set.set_action(
                id,
                if can {
                    mdm_wsus::wusp::Action::Uninstall
                } else {
                    mdm_wsus::wusp::Action::Evaluate
                },
            );
        }
    }
    for (id, a) in &appr.updates {
        set.set_deployment(
            id,
            mdm_wsus::wusp::Deployment {
                optional: a.optional,
                deadline: a.deadline.map(wusp::time),
            },
        );
    }
    Ok(Some((dev, appr, cat, set)))
}

async fn sync_updates(st: &AppState, req: &Request) -> Response {
    let c = match open(st, COOKIE_AAD, req.text("EncryptedData")) {
        Ok(c) => c,
        Err((code, msg)) => return fault(code, msg),
    };
    let Some(new_cookie) = session_cookie(st, &c.c) else {
        return fault("InternalServerError", "the WSUS endpoint is not configured");
    };
    if let Ok(Some(dev)) = wsus::device_for_client(&st.pool, &c.c).await {
        if let Err(e) = wsus::touch_sync(&st.pool, &dev, &c.c).await {
            return internal(e);
        }
    }
    // The driver round: no drivers are offered (yet).
    if req.has("SystemSpec") {
        return ok(wusp::sync_updates(&[], &new_cookie));
    }
    let ctx = match context(st, &c.c).await {
        Ok(ctx) => ctx,
        Err(e) => return internal(e),
    };
    let Some((_, _, cat, set)) = ctx else {
        return ok(wusp::sync_updates(&[], &new_cookie));
    };
    let installed = req.ints_within("InstalledNonLeafUpdateIDs");
    let cached = req.ints_within("OtherCachedUpdateIDs");
    let round = set.next_round(&installed, &cached);
    let revs: BTreeSet<u64> = round.iter().map(|o| o.update.revision_id).collect();
    let frags = match tokio::task::spawn_blocking({
        let cat = cat.clone();
        move || cat.fragments(&revs)
    })
    .await
    {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => return internal(e),
        Err(e) => return internal(e),
    };
    let infos: Vec<String> = round
        .iter()
        .filter_map(|o| {
            let core = frags.get(&o.update.revision_id)?.core.as_ref()?;
            Some(wusp::update_info(o, core, LAST_CHANGE))
        })
        .collect();
    ok(wusp::sync_updates(&infos, &new_cookie))
}

/// Base URL for file locations: `MDM_WSUS_URL`, else the address the client used.
fn base_url(st: &AppState, headers: &HeaderMap) -> String {
    if let Some(u) = &st.wsus_url {
        return u.trim_end_matches('/').to_string();
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("localhost");
    format!("http://{host}")
}

async fn extended_info(st: &AppState, headers: &HeaderMap, req: &Request) -> Response {
    let c = match open(st, COOKIE_AAD, req.text("EncryptedData")) {
        Ok(c) => c,
        Err((code, msg)) => return fault(code, msg),
    };
    let ctx = match context(st, &c.c).await {
        Ok(ctx) => ctx,
        Err(e) => return internal(e),
    };
    let Some((_, appr, cat, set)) = ctx else {
        return ok(wusp::extended_update_info(&[], &[]));
    };
    let requested = req.ints_within("revisionIDs");
    let revs = set.with_children(&requested);
    // Bundled children borrow their bundle's localized properties (the catalog has none).
    let mut need = revs.clone();
    for r in &revs {
        need.extend(set.by_rev[r].update.bundled_by.iter().copied());
    }
    let types: BTreeSet<&str> = req.texts_within("infoTypes").into_iter().collect();
    let frags = match tokio::task::spawn_blocking({
        let cat = cat.clone();
        move || cat.fragments(&need)
    })
    .await
    {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => return internal(e),
        Err(e) => return internal(e),
    };
    // Catalog file name (lower case) -> content SHA-256, from the approvals.
    let by_name: BTreeMap<&str, &str> = appr
        .updates
        .values()
        .flat_map(|a| a.files.iter().map(|(n, s)| (n.as_str(), s.as_str())))
        .collect();
    let base = base_url(st, headers);
    let mut out_frags: Vec<(u64, Vec<u8>)> = vec![];
    let mut files: Vec<(String, String)> = vec![];
    for r in &revs {
        let f = frags.get(r).cloned().unwrap_or_default();
        if types.contains("Extended") {
            if let Some(x) = f.extended {
                out_frags.push((*r, x));
            }
        }
        if types.contains("LocalizedProperties") {
            let loc = f.localized.or_else(|| {
                set.by_rev[r]
                    .update
                    .bundled_by
                    .iter()
                    .find_map(|b| frags.get(b).and_then(|p| p.localized.clone()))
            });
            if let Some(l) = loc {
                out_frags.push((*r, l));
            }
        }
        for digest in &set.by_rev[r].update.files {
            let Some(url) = cat.package.file_locations.get(digest) else {
                continue;
            };
            let name = url.rsplit('/').next().unwrap_or_default().to_lowercase();
            // A blob registered for the digest (catalog import), else one named in the policy.
            let Some(sha) = appr
                .by_digest
                .get(digest)
                .map(String::as_str)
                .or_else(|| by_name.get(name.as_str()).copied())
            else {
                continue; // not fetched on staging yet: the client reports it can't download
            };
            if let Some(token) = content_token(st, sha) {
                files.push((digest.clone(), format!("{base}/Content/{token}/{name}")));
            }
        }
    }
    ok(wusp::extended_update_info(&out_frags, &files))
}

fn content_token(st: &AppState, sha256: &str) -> Option<String> {
    let kek = st.kek.as_ref()?;
    Some(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(kek.seal(CONTENT_AAD, sha256.as_bytes())),
    )
}

/// `GET /Content/{token}/{name}`: an offered update file from the content store, with ranges.
async fn content(
    State(st): State<AppState>,
    method: axum::http::Method,
    Path((token, _name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let sha = st.kek.as_ref().and_then(|kek| {
        let sealed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&token)
            .ok()?;
        let plain = kek
            .open(CONTENT_AAD, &String::from_utf8(sealed).ok()?)
            .ok()?;
        String::from_utf8(plain).ok()
    });
    let Some(sha) = sha.filter(|s| mdm_content::is_sha256(s)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(store) = st.content.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(mut file) = store.open(&sha).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let size = match file.metadata().await {
        Ok(m) => m.len(),
        Err(e) => return internal(e),
    };
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_range(v, size));
    let (status, start, end) = match range {
        Some(Ok((s, e))) => (StatusCode::PARTIAL_CONTENT, s, e),
        Some(Err(())) => {
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(header::CONTENT_RANGE, format!("bytes */{size}"))],
            )
                .into_response()
        }
        None => (StatusCode::OK, 0, size.saturating_sub(1)),
    };
    let len = if size == 0 { 0 } else { end - start + 1 };
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, len)
        .header(
            header::ETAG,
            HeaderValue::from_str(&format!("\"{sha}\""))
                .unwrap_or(HeaderValue::from_static("\"\"")),
        );
    if status == StatusCode::PARTIAL_CONTENT {
        builder = builder.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{size}"));
    }
    if method == axum::http::Method::HEAD {
        return builder.body(Body::empty()).unwrap_or_default();
    }
    if file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let stream = tokio_util::io::ReaderStream::with_capacity(file.take(len), 64 * 1024);
    builder.body(Body::from_stream(stream)).unwrap_or_default()
}

/// One `bytes=` range: `Some(Ok((start, end)))`, `Some(Err(()))` when unsatisfiable, `None`
/// when absent or not a single range (then the whole file is sent).
fn parse_range(v: &str, size: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = v.strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    let (start, end) = match (a.trim(), b.trim()) {
        ("", "") => return None,
        ("", n) => {
            let n: u64 = n.parse().ok()?;
            if n == 0 {
                return Some(Err(()));
            }
            (size.saturating_sub(n), size.checked_sub(1)?)
        }
        (s, "") => (s.parse().ok()?, size.checked_sub(1)?),
        (s, e) => (
            s.parse().ok()?,
            e.parse::<u64>().ok()?.min(size.saturating_sub(1)),
        ),
    };
    if size == 0 || start > end || start >= size {
        return Some(Err(()));
    }
    Some(Ok((start, end)))
}

/// `ReportingWebService`: download and install results, kept as insert-only events.
async fn reporting_service(State(st): State<AppState>, body: Bytes) -> Response {
    let Some(req) = Request::parse(&body) else {
        return fault("InvalidParameters", "not a SOAP request");
    };
    if req.method != "ReportEventBatch" {
        return fault("InvalidParameters", "method not supported");
    }
    let c = match open(&st, COOKIE_AAD, req.text("EncryptedData")) {
        Ok(c) => c,
        Err((code, msg)) => return fault(code, msg),
    };
    let dev = match wsus::device_for_client(&st.pool, &c.c).await {
        Ok(d) => d,
        Err(e) => return internal(e),
    };
    if let Some(dev) = dev {
        let events = wusp::reported_events(&body);
        let rows: Vec<wsus::Event> = events
            .iter()
            .take(500)
            .map(|e| wsus::Event {
                event_id: e.event_id as i32,
                update_id: e.update_id.as_deref(),
                hresult: e.hresult,
                at_target: e.time.as_deref(),
            })
            .collect();
        if let Err(e) = wsus::add_events(&st.pool, &dev, &c.c, &rows).await {
            return internal(e);
        }
    }
    ok(wusp::report_event_batch())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), Some(Ok((0, 9))));
        assert_eq!(parse_range("bytes=90-", 100), Some(Ok((90, 99))));
        assert_eq!(parse_range("bytes=-10", 100), Some(Ok((90, 99))));
        assert_eq!(parse_range("bytes=95-200", 100), Some(Ok((95, 99))));
        assert_eq!(parse_range("bytes=100-", 100), Some(Err(())));
        assert_eq!(parse_range("bytes=0-1,5-6", 100), None);
        assert_eq!(parse_range("items=0-1", 100), None);
        assert_eq!(
            parse_range("bytes=8388608-9437183", 96721052),
            Some(Ok((8388608, 9437183)))
        );
    }

    #[test]
    fn approvals_follow_the_deferral() {
        let now: DateTime<Utc> = "2026-11-30T00:00:00Z".parse().unwrap();
        let v = json!({
            "mdm": {"sha256": "ab"},
            "defer_days": 3,
            "install": [
                {"update_id": "AAA", "files": [{"name": "X.CAB", "sha256": "11"}]},
                {"update_id": "bbb", "approved_at": "2026-11-29T00:00:00Z", "files": []},
                {"update_id": "ccc", "approved_at": "2026-11-29T00:00:00Z", "defer_days": 0, "files": []},
                {"update_id": "ddd", "approved_at": "2026-11-20T00:00:00Z", "files": []}
            ]
        });
        let a = approvals_from(&v, now).unwrap();
        assert_eq!(a.catalog, "ab");
        let ids: Vec<&str> = a.updates.keys().map(String::as_str).collect();
        assert_eq!(ids, vec!["aaa", "ccc", "ddd"]);
        assert_eq!(
            a.updates["aaa"].files.get("x.cab").map(String::as_str),
            Some("11")
        );
        assert!(
            approvals_from(&json!({"install": []}), now).is_none(),
            "no catalog, nothing offered"
        );
    }
}
