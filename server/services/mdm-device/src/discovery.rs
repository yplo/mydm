// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `GET /device/discovery` (unversioned; docs/contracts/v1.md §8,
//! docs/design/versioned-apis-and-backward-compatibility.md "Discovery").
//!
//! Anyone may read the plain document, so an agent can always learn the versions. A caller that
//! names its device (certificate or credential) also gets the tenant's key manifest version and
//! the document again in `signed`: an `envelope@1` of type `discovery` signed with the tenant's
//! command key (and its ML-DSA key where there is one, through `Signer::sign`). Agents that hold a
//! key manifest use only that copy. The signed copy is kept per tenant, negotiated version and
//! manifest version for [`CACHE_SECS`], so a fleet asking at once costs one signature, not one
//! each. When the tenant has no command key yet (or no KEK is configured) the document goes out
//! unsigned, as before.

use crate::{AppState, AuthedDevice};
use axum::{
    extract::{FromRequestParts, Request, State},
    Json,
};
use chrono::Utc;
use mdm_core::envelope::Envelope;
use mdm_core::keys::{KeyRole, PayloadType};
use mdm_core::versions::{
    negotiate, parse_agent_version, versions_response, DiscoveryDocument, AGENT_VERSION_HEADER,
    DEVICE_API_VERSIONS, DISCOVERY_FORMAT, ENVELOPE_FORMATS, MQTT_TOPIC_VERSIONS,
};
use mdm_http::ApiResult;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;

include!(concat!(env!("OUT_DIR"), "/setting_types.rs"));

/// How long a signed copy is handed out again.
pub const CACHE_SECS: u64 = 600;

/// Tenant, negotiated version, key manifest version and the active command key's `kid`: an
/// emergency revocation can switch the command key without a new manifest, and the copy must
/// never be one its key no longer covers.
type Key = (Uuid, Option<u32>, i64, String);
static CACHE: Mutex<Option<HashMap<Key, (Instant, Envelope)>>> = Mutex::new(None);

/// Setting type → majors, from the embedded schema names.
pub fn setting_types() -> BTreeMap<String, Vec<u32>> {
    let mut out: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for t in SETTING_TYPES {
        if let Some((name, major)) = t.rsplit_once('@') {
            if let Ok(m) = major.parse() {
                out.entry(name.to_string()).or_default().push(m);
            }
        }
    }
    for v in out.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    out
}

/// The plain document for a caller that negotiated `selected` and holds `manifest`.
fn document(selected: Option<u32>, manifest: Option<i64>) -> DiscoveryDocument {
    let device_api = versions_response("/device", DEVICE_API_VERSIONS, &[]);
    DiscoveryDocument {
        format: DISCOVERY_FORMAT.into(),
        server_time: Utc::now(),
        device_api,
        mqtt_topic_versions: MQTT_TOPIC_VERSIONS.to_vec(),
        envelope_formats: ENVELOPE_FORMATS.iter().map(|s| s.to_string()).collect(),
        setting_types: setting_types(),
        key_manifest_version: manifest,
        selected_device_api: selected,
        kid: None,
        signature: None,
        signed: None,
    }
}

fn cached(key: &Key) -> Option<Envelope> {
    let g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let (at, env) = g.as_ref()?.get(key)?;
    (at.elapsed() < Duration::from_secs(CACHE_SECS)).then(|| env.clone())
}

fn remember(key: Key, env: &Envelope) {
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let map = g.get_or_insert_with(HashMap::new);
    if map.len() > 1_000 {
        map.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(CACHE_SECS));
    }
    map.insert(key, (Instant::now(), env.clone()));
}

/// `GET /device/discovery`.
pub async fn discovery(
    State(st): State<AppState>,
    req: Request,
) -> ApiResult<Json<DiscoveryDocument>> {
    let (mut parts, _) = req.into_parts();
    let selected = parts
        .headers
        .get(AGENT_VERSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(parse_agent_version)
        .and_then(|a| {
            negotiate(
                &a.device_api,
                &versions_response("/device", DEVICE_API_VERSIONS, &[]),
            )
        });
    // A wrong or missing credential just means the plain document (this route is public).
    let Ok(AuthedDevice(dev)) = AuthedDevice::from_request_parts(&mut parts, &st).await else {
        return Ok(Json(document(selected, None)));
    };
    let tenant = dev.tenant_id;
    let (manifest, signed) = mdm_db::tenant_scope::scope(tenant, async {
        let mut conn = st.pool.acquire().await?;
        let manifest = mdm_db::keys::latest_manifest_version(&mut conn, tenant).await?;
        drop(conn);
        let command_kid = mdm_db::keys::active(&st.pool, tenant, KeyRole::Command)
            .await?
            .map(|k| k.kid)
            .unwrap_or_default();
        let key = (tenant, selected, manifest.unwrap_or(0), command_kid);
        if let Some(env) = cached(&key) {
            return Ok::<_, mdm_http::ApiError>((manifest, Some(env)));
        }
        let Some(kek) = st.kek.as_ref() else {
            return Ok((manifest, None));
        };
        let doc = document(selected, manifest);
        let signer = mdm_signer::Signer::new(st.pool.clone(), kek.clone());
        match signer
            .sign(tenant, PayloadType::Discovery, &doc.unsigned())
            .await
        {
            Ok(env) => {
                remember(key, &env);
                Ok((manifest, Some(env)))
            }
            Err(mdm_signer::SignerError::Db(e)) => Err(e.into()),
            Err(e) => {
                // No command key yet: older behaviour, unsigned.
                tracing::debug!(error = %e, "discovery not signed");
                Ok((manifest, None))
            }
        }
    })
    .await?;
    let mut doc = document(selected, manifest);
    doc.signed = signed;
    Ok(Json(doc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_embedded_setting_types() {
        let t = setting_types();
        assert_eq!(t.get("android.password"), Some(&vec![1]));
        assert!(t.contains_key("mdm.agent_config"));
        assert!(t.values().all(|v| !v.is_empty()));
    }
}
