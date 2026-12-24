// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The built-in policy "MyDM connection" (docs/design/server-access-policy.md): one
//! `mdm.server_access@1` setting per platform, filled from the server's own configuration
//! (`MDM_PUBLIC_URL`, `MDM_BOOTSTRAP_URL`, the push port `agent.mqtt_port`, `MDM_SSO_DEVICE_URL`)
//! and the Settings page (`server_access.*`), kept by [`sync`] beside the roots policy and assigned
//! to every live group, the group for devices without one included, at
//! [`mdm_db::root_policy::CONNECTION_PRIORITY`].
//!
//! [`sync`] runs at start and every few minutes with the roots (`server_trust::spawn`); the names
//! are resolved again each time, so a changed address publishes a new version (the `dynamic`
//! mode). The setting type is refused in every other policy (`check_settings`), so an admin can't
//! narrow the device's way back to MyDM. Security path: owner's review needed.

use crate::AppState;
use mdm_core::policy::Setting;
use mdm_core::server_access::{self as sa, Endpoint, Mode, Route, ServerAccess};
use mdm_db::{audit, policies};
use serde_json::{json, Value};
use uuid::Uuid;

pub const POLICY_NAME: &str = "MyDM connection";
const DESCRIPTION: &str = "Kept by MyDM on every device group at the highest priority: lets the agent reach MyDM through any firewall other policies set (outbound, only to MyDM's own addresses). Change its addresses on the Settings page, Devices: reaching MyDM.";
const ACTOR: &str = "system:server-access";
const PLATFORMS: [&str; 4] = ["windows", "linux", "freebsd", "android"];

/// Host and port of an `http(s)://host[:port]` address.
fn host_port(url: &str) -> Option<(String, u16, String)> {
    let u = url::Url::parse(url).ok()?;
    let scheme = u.scheme().to_string();
    Some((
        u.host_str()?.trim_matches(['[', ']']).to_ascii_lowercase(),
        u.port_or_known_default()?,
        scheme,
    ))
}

/// Admin-entered routes: `10.20.0.0/16 via 10.0.0.1 [dev eth0]`, comma-separated. Bad entries are
/// left out (the Settings page shows the check's words).
pub fn parse_routes(text: &str) -> Vec<Route> {
    text.split(',')
        .filter_map(|r| {
            let w: Vec<&str> = r.split_whitespace().collect();
            match w.as_slice() {
                [net, "via", gw] => Some(Route {
                    network: net.to_string(),
                    gateway: gw.to_string(),
                    interface: None,
                }),
                [net, "via", gw, "dev", ifc] => Some(Route {
                    network: net.to_string(),
                    gateway: gw.to_string(),
                    interface: Some(ifc.to_string()),
                }),
                _ => None,
            }
        })
        .filter(|r| sa::valid_network(&r.network) && sa::valid_address(&r.gateway).is_some())
        .collect()
}

/// The endpoints devices must reach, without addresses yet.
pub fn endpoints(st: &AppState, mqtt_port: u16) -> Vec<Endpoint> {
    let mut out: Vec<Endpoint> = vec![];
    let mut add = |host: String, port: u16, protocol: &str| {
        if !sa::valid_host(&host) || out.iter().any(|e| e.host == host && e.port == port) {
            return;
        }
        out.push(Endpoint {
            host,
            port,
            protocol: protocol.into(),
            mode: Mode::Dynamic,
            addresses: vec![],
            pinned: vec![],
        });
    };
    if let Some(i) = &st.install {
        if let Some((h, p, s)) = host_port(&i.server_url) {
            add(h.clone(), p, if s == "http" { "http" } else { "https" });
            // Push goes to the device API's host on the push port.
            add(h, mqtt_port, "mqtts");
        }
        if let Some((h, p, s)) = host_port(&i.bootstrap_url) {
            add(h, p, if s == "http" { "http" } else { "https" });
        }
    }
    if let Some((h, p, _)) = st.sso_device_origin.as_deref().and_then(host_port) {
        add(h, p, "https");
    }
    out
}

/// What the server's resolver says for `host` (none for an address, or when it fails: the agent
/// resolves on the device too). A device address without a DNS record is where the console's name
/// is, as for the agents (`mdm_core::device_address`).
async fn resolve(host: &str, port: u16) -> Vec<String> {
    let found = look_up(host, port).await;
    match mdm_core::device_address::dns_fallback(host) {
        Some(console) if found.is_empty() => look_up(console, port).await,
        _ => found,
    }
}

async fn look_up(host: &str, port: u16) -> Vec<String> {
    if sa::valid_address(host).is_some() {
        return vec![];
    }
    match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await
    {
        Ok(Ok(addrs)) => {
            let mut v: Vec<String> = addrs
                .map(|a| a.ip().to_string())
                .filter(|a| sa::valid_address(a).is_some())
                .collect();
            v.sort();
            v.dedup();
            v
        }
        _ => vec![],
    }
}

/// The setting's value now: endpoints with their mode, resolved and pinned addresses, hosts
/// entries and routes from the Settings page.
pub async fn value(st: &AppState) -> anyhow::Result<ServerAccess> {
    let s = st.settings.get(&st.pool, st.tenant_id).await?;
    let mode = match s.str("server_access.mode").as_str() {
        "pinned" => Mode::Pinned,
        "both" => Mode::Both,
        _ => Mode::Dynamic,
    };
    let pinned: Vec<String> = s
        .str("server_access.pinned")
        .split(',')
        .map(str::trim)
        .filter(|a| sa::valid_address(a).is_some())
        .map(str::to_owned)
        .collect();
    let mqtt = u16::try_from(s.int("agent.mqtt_port")).unwrap_or(8883);
    let mut endpoints = endpoints(st, mqtt);
    for e in endpoints.iter_mut() {
        e.mode = mode;
        e.pinned = if mode == Mode::Dynamic {
            vec![]
        } else {
            pinned.clone()
        };
        e.addresses = if mode == Mode::Pinned {
            vec![]
        } else {
            resolve(&e.host, e.port).await
        };
    }
    Ok(ServerAccess {
        endpoints,
        hosts_entries: s.bool("server_access.hosts_entries"),
        routes: parse_routes(&s.str("server_access.routes")),
        keep_learnt_hours: 24,
    })
}

/// One setting per platform (Android has no routes or hosts file: the agent reports those parts
/// `unsupported` itself).
pub fn settings(v: &ServerAccess) -> anyhow::Result<Vec<Setting>> {
    let value = serde_json::to_value(v)?;
    let list: Vec<Value> = PLATFORMS
        .iter()
        .map(|p| json!({"type": sa::SETTING_TYPE, "id": format!("mydm-connection-{p}"), "platforms": [p], "value": value}))
        .collect();
    Ok(serde_json::from_value(Value::Array(list))?)
}

async fn latest(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<i64>> {
    sqlx::query_scalar(
        "SELECT MAX(version) FROM policy_versions WHERE tenant_id = $1 AND policy_id = $2",
    )
    .bind(tenant)
    .bind(id)
    .fetch_one(conn)
    .await
}

/// Makes the policy (once the roots policy exists, whose row it shares), publishes a version when
/// the value changed, and puts its latest version on every live group. `true` once the policy is
/// published; until then the caller tries again every minute, not every 15 (a device enrolled in
/// between would get its firewall without the rule that keeps MyDM reachable).
pub async fn sync(st: &AppState) -> anyhow::Result<bool> {
    static RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = RUNNING.lock().await;
    if st.signer.is_none() {
        return Ok(false);
    }
    let want = settings(&value(st).await?)?;
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
        .execute(&mut *tx)
        .await?;
    if mdm_db::root_policy::get(&mut tx, st.tenant_id)
        .await?
        .is_none()
    {
        return Ok(false); // made after the roots policy, which comes with the first root
    }
    let id = match mdm_db::root_policy::connection_policy(&mut tx, st.tenant_id).await? {
        Some(id) => id,
        None => {
            let mut n = 1;
            let p = loop {
                let name = if n == 1 {
                    POLICY_NAME.to_string()
                } else {
                    format!("{POLICY_NAME} ({n})")
                };
                let mut sp = sqlx::Acquire::begin(&mut *tx).await?;
                match policies::create(&mut sp, st.tenant_id, &name, Some(DESCRIPTION), ACTOR).await
                {
                    Ok(p) => {
                        sp.commit().await?;
                        break p;
                    }
                    Err(sqlx::Error::Database(e)) if e.is_unique_violation() && n < 20 => {
                        sp.rollback().await?;
                        n += 1;
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            mdm_db::root_policy::set_connection_policy(&mut tx, st.tenant_id, p.id).await?;
            audit::append(
                &mut tx,
                st.tenant_id,
                ACTOR,
                "policy.create",
                &format!("policy:{}", p.id),
                json!({"name": p.name, "for": "MyDM connection on every device"}),
            )
            .await?;
            // Signing reads the policy row through the pool: commit it first, then go on in a
            // new transaction under the same lock.
            tx.commit().await?;
            tx = st.pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
                .execute(&mut *tx)
                .await?;
            p.id
        }
    };
    let current = match latest(&mut tx, st.tenant_id, id).await? {
        Some(v) => policies::version(&mut tx, st.tenant_id, id, v)
            .await?
            .map(|r| crate::app_updates::payload_of(&r.envelope).map(|p| p.settings))
            .transpose()
            .map_err(|e| anyhow::anyhow!("{e:?}"))?,
        None => None,
    };
    if current.as_ref() != Some(&want) {
        // Not `sign_policy_version`: its publish checks refuse this type in every policy, which is
        // what keeps it out of admins' policies (`refuse_in_policy`). The value is the server's
        // own; it is still checked against its schema.
        for s in &want {
            crate::policy::validate_setting(s).map_err(|e| anyhow::anyhow!(e))?;
        }
        let v = crate::policy::sign_settings(st, &mut tx, id, want, ACTOR)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        tracing::info!(
            version = v.version,
            "MyDM connection policy follows the server's addresses"
        );
    }
    tx.commit().await?;

    // Every live group carries its latest version (sign_group_assignments adds it through
    // `default_policies::with_roots`; here groups that don't have it yet are re-signed).
    let (version, groups) = {
        let mut conn = st.pool.acquire().await?;
        (
            latest(&mut conn, st.tenant_id, id).await?,
            mdm_db::root_policy::live_groups(&mut conn, st.tenant_id).await?,
        )
    };
    for g in groups {
        let mut tx = st.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
            .execute(&mut *tx)
            .await?;
        policies::lock_group(&mut tx, st.tenant_id, g).await?;
        let assigned = policies::assignments(&mut tx, st.tenant_id, g).await?;
        if assigned.iter().any(|a| {
            a.policy_id == id
                && Some(a.version) == version
                && a.priority == mdm_db::root_policy::CONNECTION_PRIORITY
        }) {
            continue;
        }
        let items: Vec<(Uuid, i64, i32)> = assigned
            .iter()
            .map(|a| (a.policy_id, a.version, a.priority))
            .collect();
        crate::policy::sign_group_assignments(st, &mut tx, g, &items, ACTOR)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        tx.commit().await?;
    }
    Ok(version.is_some())
}

/// `items` with the connection policy's latest version at its priority in place of whatever was
/// asked for it (called from `default_policies::with_roots`). Unchanged before it is published.
pub async fn with_connection(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    items: Vec<(Uuid, i64, i32)>,
) -> sqlx::Result<Vec<(Uuid, i64, i32)>> {
    let Some(id) = mdm_db::root_policy::connection_policy(&mut *conn, tenant).await? else {
        return Ok(items);
    };
    let Some(v) = latest(&mut *conn, tenant, id).await? else {
        return Ok(items);
    };
    let mut out: Vec<_> = items.into_iter().filter(|i| i.0 != id).collect();
    out.push((id, v, mdm_db::root_policy::CONNECTION_PRIORITY));
    Ok(out)
}

/// A publish of any other policy may not carry the setting (the server fills it only here).
pub fn refuse_in_policy(settings: &[Setting]) -> Option<String> {
    settings
        .iter()
        .any(|s| s.setting_type == sa::SETTING_TYPE)
        .then(|| format!("{} is kept by MyDM in the policy {POLICY_NAME}; change its addresses on the Settings page", sa::SETTING_TYPE))
}

/// `GET /api/v1/devices/{id}/network-reports` (`device.view`): the network troubleshooter's
/// newest reports for a device (docs/design/network-troubleshooter.md).
pub async fn device_network_reports(
    axum::extract::State(st): axum::extract::State<AppState>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> mdm_http::ApiResult<axum::Json<crate::answers::Items<mdm_db::network_reports::Row>>> {
    let items = mdm_db::network_reports::for_device(&st.pool, st.tenant_id, id, 50).await?;
    Ok(axum::Json(crate::answers::Items { items }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_parse_and_bad_ones_are_left_out() {
        let r = parse_routes("10.20.0.0/16 via 10.0.0.1, fd00::/8 via fe80::1 dev eth0, nonsense, 10.0.0.0/40 via 1.1.1.1");
        assert_eq!(r.len(), 2);
        assert_eq!(r[1].interface.as_deref(), Some("eth0"));
    }

    #[test]
    fn one_setting_per_platform() {
        let v = ServerAccess {
            endpoints: vec![Endpoint {
                host: "mdm.example.org".into(),
                port: 443,
                protocol: "https".into(),
                mode: Mode::Dynamic,
                addresses: vec![],
                pinned: vec![],
            }],
            ..Default::default()
        };
        let s = settings(&v).unwrap();
        assert_eq!(s.len(), 4);
        assert!(s
            .iter()
            .all(|x| x.platforms.len() == 1 && x.setting_type == sa::SETTING_TYPE));
        assert!(refuse_in_policy(&s).is_some());
        assert_eq!(
            host_port("https://MDM.example.org:8443/x"),
            Some(("mdm.example.org".into(), 8443, "https".into()))
        );
        assert_eq!(host_port("http://[fd00::5]").map(|x| x.1), Some(80));
    }
}
