// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! HTTPS sync, command acknowledgements, compliance reports and key
//! manifests (docs/contracts/v1.md §7; PLAN.md "HTTPS fallback polling").
//!
//! Everything served here was signed when it was published; this service
//! only hands out stored envelopes. Commands are repeated on every sync until
//! the device acknowledges a final result, so nothing is lost and the agent's
//! de-duplication by command ID keeps anything from running twice.

use crate::{ingest, AppState, AuthedDevice, DEFAULT_POLL_SECS};
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use mdm_core::{
    api::{
        AckRequest, AckResponse, ComplianceReport, KeyManifestsResponse, ReportResponse, SyncQuery,
        SyncResponse,
    },
    envelope::{parse_payload, Envelope, KeyManifest, RootKey},
    keys::PayloadType,
    policy::{CommandStatus, GroupMembership, SettingState, GROUP_MEMBERSHIP_FORMAT},
};
use mdm_db::{audit, commands, devices, keys, policies};
use mdm_http::{ApiError, ApiResult};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

fn envelope(v: serde_json::Value) -> ApiResult<Envelope> {
    serde_json::from_value(v).map_err(|e| ApiError::Internal(e.into()))
}

/// Trust roots and the latest key manifest for a tenant, handed out at
/// enrollment. The roots are those the latest manifest names (which the
/// agent then verifies the manifest against).
pub async fn trust_bundle(
    pool: &PgPool,
    tenant_id: Uuid,
) -> ApiResult<(Vec<RootKey>, Option<Envelope>)> {
    let Some(m) = keys::latest_manifest(pool, tenant_id).await? else {
        return Ok((vec![], None));
    };
    // A stored manifest that doesn't parse is a server fault; enrollment still
    // succeeds, and the agent (holding no manifest) accepts no signed payload
    // until a valid manifest arrives through sync.
    let parsed = envelope(m.body).ok().and_then(|env| {
        let manifest: KeyManifest = parse_payload(&env.payload_bytes().ok()?).ok()?;
        Some((env, manifest))
    });
    let Some((env, manifest)) = parsed else {
        tracing::error!(%tenant_id, version = m.version, "latest key manifest is not a valid envelope");
        return Ok((vec![], None));
    };
    // The signer of this manifest must be among the roots we hand out.
    let mut roots = manifest.trust_roots.clone();
    if !roots.iter().any(|r| r.kid == env.kid) {
        if let Some(k) = keys::get(pool, tenant_id, &env.kid).await? {
            roots.push(RootKey {
                kid: k.kid,
                alg: k.algorithm,
                public_key: k.public_key,
                status: mdm_core::keys::KeyStatus::Retiring,
            });
        }
    }
    Ok((roots, Some(env)))
}

pub async fn sync(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Query(q): Query<SyncQuery>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let held = q.km.unwrap_or(0).max(0);
    let key_manifests = keys::manifests_after(&st.pool, dev.tenant_id, held)
        .await?
        .into_iter()
        .take(50)
        .map(|m| envelope(m.body))
        .collect::<ApiResult<Vec<_>>>()?;

    let mut group_manifests = Vec::new();
    let mut group_ids = Vec::new();
    let mut policy_envs = Vec::new();
    let device = devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    // Its own group (or the one kept for devices without a group) and its person's user groups.
    let groups = mdm_db::user_groups::policy_groups(&st.pool, dev.tenant_id, &device).await?;
    let mut sent = std::collections::HashSet::new();
    for group_id in groups {
        if let Some(gm) = policies::latest_group_manifest(&st.pool, dev.tenant_id, group_id).await?
        {
            group_manifests.push(envelope(gm.envelope)?);
            group_ids.push(group_id);
            for p in policies::assigned_envelopes(&st.pool, dev.tenant_id, group_id).await? {
                // A policy version in two user groups is sent once.
                let env = envelope(p)?;
                if sent.insert(env.payload.clone()) {
                    policy_envs.push(env);
                }
            }
        }
    }

    let mut conn = st.pool.acquire().await?;
    let pending = commands::pending(&mut conn, dev.id, 100).await?;
    let command_envs = pending
        .into_iter()
        .map(|c| envelope(c.envelope))
        .collect::<ApiResult<Vec<_>>>()?;
    devices::touch(&mut conn, dev.id).await?;
    // The work side is running, whatever a work-off notice said (work_profile.rs).
    if let Some(since) = mdm_db::work_profile::clear_work_off(&mut conn, dev.id).await? {
        mdm_db::audit::append(
            &mut conn,
            dev.tenant_id,
            &format!("device:{}", dev.id),
            "work_profile.work_on",
            &format!("device:{}", dev.id),
            serde_json::json!({ "off_since": since, "by": "sync" }),
        )
        .await?;
    }
    // Signatures added after these envelopes were stored (dual signing, contract §29).
    let mut command_envs = command_envs;
    for envs in [&mut group_manifests, &mut policy_envs, &mut command_envs] {
        mdm_db::envelope_signatures::attach(&mut *conn, dev.tenant_id, envs).await?;
    }

    // The list of trusted roots (contract §50), for agents that know it.
    let mut server_trust = vec![];
    if let Some(done) = q.st {
        mdm_db::pki::report_server_trust(&mut conn, dev.id, done.max(0)).await?;
        if let Some((version, env)) =
            mdm_db::pki::latest_server_trust(&mut *conn, dev.tenant_id).await?
        {
            if version > done {
                server_trust.push(envelope(env)?);
                mdm_db::envelope_signatures::attach(&mut *conn, dev.tenant_id, &mut server_trust)
                    .await?;
            }
        }
    }

    // Back to the pool before anything below asks it for a connection.
    drop(conn);

    // ETag over everything but the clock, so an unchanged state answers 304.
    let poll = crate::poll_secs(&st, dev.tenant_id).await?;
    let mut etag_src = json!([
        key_manifests,
        group_manifests,
        policy_envs,
        command_envs,
        group_ids
    ]);
    if poll != DEFAULT_POLL_SECS {
        // A changed check-in interval must reach devices that hold everything else.
        etag_src.as_array_mut().expect("array").push(json!(poll));
    }
    if let Some(t) = &server_trust.first() {
        etag_src
            .as_array_mut()
            .expect("array")
            .push(json!({ "server_trust": t }));
    }
    let etag = format!(
        "\"{}\"",
        &mdm_core::secrets::sha256_hex(
            &mdm_core::canonical::canonicalize(&etag_src)
                .map_err(|e| ApiError::Internal(e.into()))?
        )[..32]
    );
    let etag_value = HeaderValue::from_str(&etag).map_err(|e| ApiError::Internal(e.into()))?;
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == etag))
    {
        return Ok((StatusCode::NOT_MODIFIED, [(header::ETAG, etag_value)]).into_response());
    }
    let group_membership = sign_membership(&st, &dev, group_ids).await?;
    let body = SyncResponse {
        server_time: Utc::now(),
        key_manifests,
        group_manifests,
        // The whole set: agents drop the manifests of groups the device left (contract §7).
        group_membership,
        policies: policy_envs,
        commands: command_envs,
        cursor: etag.trim_matches('"').to_string(),
        poll_interval_secs: poll,
        server_trust: server_trust.pop(),
    };
    Ok(([(header::ETAG, etag_value)], Json(body)).into_response())
}

/// The longest `detail` of a command's result, in bytes.
const MAX_DETAIL: usize = 2000;

pub async fn acks(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(req): Json<AckRequest>,
) -> ApiResult<Json<AckResponse>> {
    let req = crate::without_nul(req)?;
    if req.results.len() > 500 {
        return Err(ApiError::BadRequest(
            "at most 500 results per request".into(),
        ));
    }
    if req
        .results
        .iter()
        .any(|r| r.detail.as_ref().is_some_and(|d| d.len() > MAX_DETAIL))
    {
        return Err(ApiError::BadRequest(
            "`detail` is at most 2000 characters".into(),
        ));
    }
    let mut tx = st.pool.begin().await?;
    let accepted = apply_acks(&mut tx, &dev, &req.results, Utc::now(), None).await?;
    devices::touch(&mut tx, dev.id).await?;
    tx.commit().await?;
    Ok(Json(AckResponse { accepted }))
}

/// Record a device's command results and do what follows from them. The one place for both ways a
/// result comes in: `POST /device/v1/acks`, and MQTT, whose results `mdm-broker` puts in the ingest
/// queue (`via`: `mqtt`). A result closes its command, so whoever records it has to do the rest
/// too: a second one changes nothing. Returns how many counted.
pub async fn apply_acks(
    conn: &mut sqlx::PgConnection,
    dev: &devices::DeviceIdentity,
    results: &[mdm_core::api::CommandResult],
    received_at: chrono::DateTime<Utc>,
    via: Option<&str>,
) -> ApiResult<usize> {
    let mut accepted = 0;
    for r in results {
        if r.status == CommandStatus::Pending || r.status == CommandStatus::Unknown {
            // Not final: keep it in the outbox, nothing to record yet.
            continue;
        }
        let at = r.at.unwrap_or(received_at);
        let detail = r.detail.as_deref();
        if commands::record_result(conn, dev.id, r.command_id, r.status.as_str(), detail, at)
            .await?
        {
            accepted += 1;
            let mut entry = json!({"status": r.status, "detail": r.detail});
            if let Some(via) = via {
                entry["via"] = json!(via);
            }
            audit::append(
                conn,
                dev.tenant_id,
                &format!("device:{}", dev.id),
                "device.command_result",
                &format!("command:{}", r.command_id),
                entry,
            )
            .await?;
            retire_if_final(conn, dev, r.command_id, r.status).await?;
            crate::admin_access::on_ack(conn, dev, r.command_id, r.status, detail).await?;
            crate::password_resets::on_ack(conn, dev, r.command_id, r.status, detail).await?;
            crate::scripts::on_ack(conn, r.command_id, r.status, detail).await?;
        } else if r.status == CommandStatus::Done
            && mdm_db::removal_requests::ran_cancelled(conn, dev.id, r.command_id).await?
        {
            // The device had the unenroll before an admin took the approval back, and has left.
            retire_if_final(conn, dev, r.command_id, r.status).await?;
            accepted += 1;
        }
    }
    Ok(accepted)
}

/// Whether an event goes into the audit log: offline unlock, tamper, removed driver packages and
/// device records.
fn audited(e: &mdm_core::api::DeviceEvent) -> bool {
    e.event_type.starts_with("offline_unlock")
        || e.event_type.starts_with("security.")
        || e.event_type.starts_with("drivers.")
        // Apps started as administrator without asking, and refused starts (docs/design/app-elevation.md).
        || e.event_type.starts_with("app_elevation.")
}

pub async fn reports(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(r): Json<ComplianceReport>,
) -> ApiResult<Json<ReportResponse>> {
    let mut r = crate::without_nul(r)?;
    // Audit-mode compliance profiles never fail a device, also from older agents (crate::audit_only).
    if r.settings
        .iter()
        .any(|s| s.state == SettingState::Failed && crate::audit_only::is_profile(&s.setting_type))
    {
        let audit = crate::audit_only::of_device(&st, &dev).await?;
        crate::audit_only::soften(&mut r, &audit);
    }
    if r.settings.len() > 1000 || r.events.len() > 1000 {
        return Err(ApiError::BadRequest(
            "at most 1000 settings and 1000 events per report".into(),
        ));
    }
    if r.merged_policy_sha256
        .as_ref()
        .is_some_and(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(ApiError::BadRequest(
            "`merged_policy_sha256` must be 64 hex characters".into(),
        ));
    }
    let bytes = serde_json::to_vec(&(&r.settings, &r.events))
        .map_err(|e| ApiError::Internal(e.into()))?
        .len();
    if bytes > 1024 * 1024 {
        return Err(ApiError::BadRequest("report is larger than 1 MiB".into()));
    }
    // Audited events, and the offline unenroll among them that retires the device, are done
    // before the device gets its answer.
    let urgent = r.events.iter().any(audited);
    let kind = mdm_db::ingest::Kind::Report;
    let report_id = match ingest::admit(&st, &dev, kind, None, &r, urgent).await? {
        ingest::Admit::Now(mut tx) => {
            let id = apply_report(&mut tx, dev.tenant_id, dev.id, &r, Utc::now(), true).await?;
            devices::touch(&mut tx, dev.id).await?;
            tx.commit().await?;
            id
        }
        ingest::Admit::Queued(id) => id,
    };
    // TODO(phase 1, plan verification): compare with the cached expected
    // merged hash per group set once the server computes it.
    Ok(Json(ReportResponse {
        report_id,
        policy_in_sync: None,
    }))
}

/// Store a checked report that arrived at `received_at`. `current`: no newer one was applied yet,
/// so the device's state follows it.
pub async fn apply_report(
    conn: &mut sqlx::PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    r: &ComplianceReport,
    received_at: chrono::DateTime<Utc>,
    current: bool,
) -> ApiResult<i64> {
    let compliance = if r.settings.iter().any(|s| s.state == SettingState::Failed) {
        "non_compliant"
    } else if r.settings.iter().any(|s| s.state == SettingState::Pending) {
        "pending"
    } else {
        "compliant"
    };
    let settings = serde_json::to_value(&r.settings).map_err(|e| ApiError::Internal(e.into()))?;
    let events = serde_json::to_value(&r.events).map_err(|e| ApiError::Internal(e.into()))?;
    let id = commands::insert_report(
        conn,
        tenant_id,
        device_id,
        r.observed_at.unwrap_or(received_at),
        received_at,
        current,
        r.merged_policy_sha256.as_deref(),
        &settings,
        &events,
        compliance,
    )
    .await?;
    if current {
        crate::audit_only::settle(conn, device_id, r, received_at).await?;
    }
    let actor = format!("device:{device_id}");
    // Security-relevant device events (offline unlock, tamper) go into the audit log too.
    for e in r.events.iter().filter(|e| audited(e)) {
        audit::append(
            conn,
            tenant_id,
            &actor,
            &format!(
                "device.event.{}",
                e.event_type.chars().take(64).collect::<String>()
            ),
            &actor,
            json!({"at": e.at, "data": e.data}),
        )
        .await?;
    }
    // An offline unenroll (contract §27.2), done with a code or a break-glass code: the device
    // has removed its management and sends this as its last word, so it is retired like an
    // acknowledged unenroll command.
    if let Some(e) = r
        .events
        .iter()
        .find(|e| e.event_type == "offline_unlock.unenroll")
    {
        crate::retire(
            conn,
            tenant_id,
            device_id,
            &actor,
            json!({"reason": "offline_unenroll", "at": e.at, "data": e.data}),
        )
        .await?;
    }
    if current && compliance == "compliant" {
        // A network install is finished at the first clean report (PLAN.md, Network boot installs).
        mdm_db::boot::device_compliant(conn, device_id).await?;
    }
    Ok(id)
}

#[derive(serde::Deserialize)]
pub struct AfterQuery {
    #[serde(default)]
    after: Option<i64>,
}

pub async fn key_manifests(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Query(q): Query<AfterQuery>,
) -> ApiResult<Json<KeyManifestsResponse>> {
    let key_manifests = keys::manifests_after(&st.pool, dev.tenant_id, q.after.unwrap_or(0).max(0))
        .await?
        .into_iter()
        .map(|m| envelope(m.body))
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(KeyManifestsResponse { key_manifests }))
}

/// `POST /device/v1/offline-secret/rotate`: a fresh offline-unlock secret after a code was used
/// or on the yearly schedule (PLAN.md key inventory). The previous one is kept in case the console
/// computed a code with it.
pub async fn rotate_offline_secret(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
) -> ApiResult<Json<serde_json::Value>> {
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("offline unlock is not configured".into()))?;
    let mut secret = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
    let sealed = kek.seal(&format!("offline_secret:{}", dev.id), &secret);
    let mut tx = st.pool.begin().await?;
    devices::set_offline_secret(&mut tx, dev.id, &sealed).await?;
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "device.offline_secret_rotate",
        &format!("device:{}", dev.id),
        json!({"kek_kid": kek.current_kid()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"offline_secret": mdm_core::envelope::b64(&secret)}),
    ))
}

/// A completed unenroll or wipe retires the device (PLAN.md, Unenrollment): it drops out of the
/// device list and can't sign in again; a new enrollment makes a new record.
pub async fn retire_if_final(
    conn: &mut sqlx::PgConnection,
    dev: &mdm_db::devices::DeviceIdentity,
    command_id: uuid::Uuid,
    status: mdm_core::policy::CommandStatus,
) -> ApiResult<()> {
    if status != CommandStatus::Done {
        return Ok(());
    }
    let t = commands::command_type(conn, dev.id, command_id).await?;
    if matches!(t.as_deref(), Some("unenroll" | "wipe")) {
        crate::retire(
            conn,
            dev.tenant_id,
            dev.id,
            &format!("device:{}", dev.id),
            json!({"reason": t, "command": command_id}),
        )
        .await?;
    }
    Ok(())
}

/// The device's OS as release requirements name it: `("windows", build)` or the os-release
/// `(ID, VERSION_ID)`, from its inventory (contract §14).
fn device_os(rows: &[mdm_db::inventory::SectionRow]) -> Option<(String, String)> {
    let os = &rows.iter().find(|r| r.section == "os")?.data;
    let id = os["distribution"].as_str()?.to_ascii_lowercase();
    let version = if id == "windows" {
        os["kernel"].as_str()?
    } else {
        os["os_version"].as_str()?
    };
    Some((id, version.to_string()))
}

/// The rollout rule for a device: the `agent_updates.*` settings, its group's override and the
/// versions sent to it with Update now (PLAN.md, "Agent and server updates from the console").
pub async fn rollout_rule(
    st: &AppState,
    tenant_id: Uuid,
    device_id: Uuid,
    group_id: Option<Uuid>,
) -> ApiResult<mdm_core::updates::Rollout> {
    let v = st.settings.get(&st.pool, tenant_id).await?;
    let d = mdm_db::agent_updates::Defaults {
        mode: mdm_core::updates::RolloutMode::parse(&v.str("agent_updates.mode")),
        delay_hours: v.int("agent_updates.delay_hours"),
        spread_days: v.int("agent_updates.spread_days"),
    };
    Ok(
        mdm_db::agent_updates::rule_for_device(&st.pool, tenant_id, device_id, group_id, &d)
            .await?,
    )
}

/// `GET /device/v1/agent-release` (contract §14): `envelopes` lists the tenant's unexpired signed
/// desktop agent releases newest first; `envelope` is the newest one with a package for the
/// device's platform that supports its OS (from its inventory), so an agent that only reads
/// `envelope` never gets a release that dropped its OS. `204` when there is none. Agents verify
/// with a release key from their key manifest and check the OS requirements again themselves.
///
/// An agent that asks with `?publisher=1` also gets versions released from the publisher's index
/// (§14.1) in `publisher`: the index as published, its signature, and the versions meant for this
/// device. `envelope` is then left out when no signed release fits.
pub async fn agent_release(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Query(q): Query<ReleaseQuery>,
) -> ApiResult<axum::response::Response> {
    use axum::response::IntoResponse;
    let offer = offered_releases(&st, &dev).await?;
    let fitting = |publisher: bool| {
        offer
            .offered
            .iter()
            .zip(&offer.fits)
            .filter(move |(r, fits)| **fits && r.from_publisher() == publisher)
            .map(|(r, _)| r)
    };
    let mut answer = serde_json::Map::new();
    if let Some(best) = fitting(false).next() {
        answer.insert("envelope".into(), best.envelope.clone());
        answer.insert(
            "envelopes".into(),
            offer
                .offered
                .iter()
                .filter(|r| !r.from_publisher())
                .map(|r| r.envelope.clone())
                .collect(),
        );
    }
    if q.publisher == Some(1) {
        let mut versions: Vec<String> = fitting(true).map(|r| r.version.clone()).collect();
        versions.sort_by_key(|v| std::cmp::Reverse(mdm_core::release::parse_version(v)));
        if let Some(newest) = versions.first() {
            // One index is enough: it lists the newest versions, older ones among them.
            if let Some(i) =
                mdm_db::releases::publisher_index(&st.pool, dev.tenant_id, newest).await?
            {
                answer.insert(
                    "publisher".into(),
                    serde_json::json!({"index": i.text, "signature": i.sig, "versions": versions}),
                );
            }
        }
    }
    if answer.is_empty() {
        // No release, or releases exist but none supports this OS: the device stays on its
        // version.
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    Ok(Json(serde_json::Value::Object(answer)).into_response())
}

#[derive(serde::Deserialize)]
pub struct ReleaseQuery {
    /// `1`: the agent also takes versions from the publisher's index (contract §14.1).
    #[serde(default)]
    publisher: Option<u8>,
}

/// The agent releases rolled out to a device (newest first), which of them fit its OS, and the
/// versions halted: what `GET /device/v1/agent-release` serves and the install plan check of
/// kind `agent` (docs/contracts/v1.md §38) accepts.
pub struct ReleaseOffer {
    pub offered: Vec<mdm_db::releases::SignedRelease>,
    pub fits: Vec<bool>,
    pub halted: std::collections::HashSet<String>,
}

/// See [`ReleaseOffer`].
pub async fn offered_releases(
    st: &AppState,
    dev: &devices::DeviceIdentity,
) -> ApiResult<ReleaseOffer> {
    let mut all = mdm_db::releases::unexpired(&st.pool, dev.tenant_id, 20).await?;
    // Automatic releases switched off: what came from the publisher's index is offered to no one.
    if !st
        .settings
        .get(&st.pool, dev.tenant_id)
        .await?
        .bool(mdm_db::settings::AUTO_RELEASE)
    {
        all.retain(|r| !r.from_publisher());
    }
    if all.is_empty() {
        return Ok(ReleaseOffer {
            offered: vec![],
            fits: vec![],
            halted: Default::default(),
        });
    }
    let device = devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let os = device_os(&mdm_db::inventory::current(&st.pool, dev.id).await?);
    let fits = |r: &mdm_db::releases::SignedRelease| -> bool {
        let Some((id, version)) = &os else {
            return true;
        };
        let Ok(env) = serde_json::from_value::<mdm_core::envelope::Envelope>(r.envelope.clone())
        else {
            return false;
        };
        let Ok(rel) = env
            .payload_bytes()
            .and_then(|b| mdm_core::envelope::parse_payload::<mdm_core::release::AgentRelease>(&b))
        else {
            return false;
        };
        rel.packages.iter().any(|p| {
            mdm_core::updates::flavour_platform(&p.flavour) == device.platform
                && p.supports(id, version)
        })
    };
    // Rollout (PLAN.md, "Agent and server updates from the console"): only releases rolled out
    // to this device are listed. Withholding one only delays it; agents never go down.
    // A device without a group counts as a member of the group kept for those.
    let group =
        mdm_db::root_policy::policy_group(&st.pool, dev.tenant_id, device.device_group_id).await?;
    let rule = rollout_rule(st, dev.tenant_id, dev.id, group).await?;
    let halted: std::collections::HashSet<String> =
        mdm_db::agent_updates::halted(&st.pool, dev.tenant_id)
            .await?
            .into_iter()
            .map(|(v, _)| v)
            .collect();
    let now = chrono::Utc::now();
    // Releases the rollout engine tracks follow their phase (trial group, A/B test, gradual
    // stages); a release it hasn't seen yet follows the plain delay and spread.
    let v = st.settings.get(&st.pool, dev.tenant_id).await?;
    let (strategy, trial_group) =
        mdm_db::agent_updates::strategy(&st.pool, dev.tenant_id, &v).await?;
    let phases: std::collections::HashMap<String, mdm_core::updates::PhaseState> =
        mdm_db::agent_updates::rollouts(&st.pool, dev.tenant_id)
            .await?
            .into_iter()
            .map(|r| {
                (
                    r.version,
                    mdm_core::updates::PhaseState {
                        phase: mdm_core::updates::Phase::parse(&r.phase),
                        since: r.phase_started_at,
                        strategy: strategy.clone(),
                    },
                )
            })
            .collect();
    let slot = mdm_core::updates::Slot {
        in_trial: trial_group.is_some() && group == trial_group,
        bucket: mdm_core::updates::bucket(dev.id),
        extra_delay_hours: rule.delay_hours - v.int("agent_updates.delay_hours"),
    };
    let mut all: Vec<_> = all
        .into_iter()
        .filter(|r| {
            let halted = halted.contains(&r.version);
            match phases.get(&r.version) {
                Some(p) => {
                    mdm_core::updates::offered_with_phase(&r.version, halted, &rule, p, &slot, now)
                }
                // Its waiting time is the rollout engine's to count.
                None if r.from_publisher() => false,
                None => {
                    mdm_core::updates::offered(&r.version, r.created_at, halted, &rule, dev.id, now)
                }
            }
        })
        .collect();
    // An ML-DSA publisher key pinned after a version was queued counts for it too.
    if all.iter().any(|r| r.from_publisher()) {
        let keys = mdm_db::agent_updates::index_keys(&v);
        let mut checked = Vec::with_capacity(all.len());
        for r in all {
            if mdm_db::releases::second_signature_ok(&st.pool, dev.tenant_id, &r, &keys).await? {
                checked.push(r);
            }
        }
        all = checked;
    }
    let fits: Vec<bool> = all.iter().map(fits).collect();
    Ok(ReleaseOffer {
        offered: all,
        fits,
        halted,
    })
}

/// Every group the device is in now, signed for it with the command key (`group_membership@1`,
/// contract §7). Only on a full answer, never on a `304`, so a signature per changed state. `None`
/// without the KEK or a command key: agents then keep every manifest they hold, as before 26.12.17.
async fn sign_membership(
    st: &AppState,
    dev: &mdm_db::devices::DeviceIdentity,
    group_ids: Vec<uuid::Uuid>,
) -> ApiResult<Option<Envelope>> {
    let Some(kek) = &st.kek else {
        return Ok(None);
    };
    let mut conn = st.pool.acquire().await?;
    let counter = mdm_db::group_membership::next_counter(&mut conn, dev.tenant_id).await?;
    drop(conn);
    let payload = GroupMembership {
        format: GROUP_MEMBERSHIP_FORMAT.into(),
        tenant_id: dev.tenant_id,
        device_id: dev.id,
        issued_at: Utc::now(),
        counter,
        group_ids,
    };
    let signer = mdm_signer::Signer::new(st.pool.clone(), kek.clone());
    match signer
        .sign(dev.tenant_id, PayloadType::GroupMembership, &payload)
        .await
    {
        Ok(env) => Ok(Some(env)),
        Err(mdm_signer::SignerError::Db(e)) => Err(ApiError::Db(e)),
        Err(e) => {
            tracing::warn!(error = %e, "sync: group list not signed; the device keeps the groups it holds");
            Ok(None)
        }
    }
}
