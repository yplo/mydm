// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Built-in default policy per platform (owner, 14 Dec 2026; docs/design/default-agent-policies.md).
//!
//! Every installation gets, for Windows, Linux, Android and FreeBSD, one policy that does only
//! what the MyDM agent itself needs (the agent app or tray loaded; on Windows the watchdog that
//! starts the agent's service again and sets it back to automatic), and one default group with
//! that policy assigned at priority 0. Devices enrolled with a token that names no group join
//! their platform's default group (`mdm_db::default_policies::group_for`, in `mdm-device`), so
//! they get a policy instead of none. Devices that already have a group are never moved.
//!
//! The policy and group are ordinary ones: admins see, edit and extend them on the Policies page,
//! assign more policies to the group, or point tokens elsewhere. Deleting either is refused, so
//! they aren't lost by accident. Signing uses the normal policy path
//! (`policy::sign_policy_version`, `policy::sign_group_assignments`): nothing new is signed and no
//! new key is involved.
//!
//! They also carry MyDM's own root CAs (both key families' roots in use, next or retiring) for the
//! machine trust store on Windows, Linux and FreeBSD (`desktop.ca_certificates@1`) and Android
//! (`android.ca_certificate@1`), so browsers, Wi-Fi and VPN clients trust the server
//! (owner, 16 Dec 2026). [`sync_roots`] keeps them current after every root change; it leaves a
//! default policy alone once an admin published a version of it without them.
//!
//! Run by the setup step `default_policies` (`setup::run_pending`), on new installations and on
//! upgrade alike, once a policy signing key is active (a migration can't sign). The defaults
//! don't count for `setup::is_fresh`, so the first-run wizard still opens after them. A platform whose row exists is left alone, so an admin's later changes stay.
use crate::AppState;
use mdm_core::policy::Setting;
use mdm_db::{audit, default_policies as db, groups, policies};
use serde_json::{json, Value};
use uuid::Uuid;

pub const ACTOR: &str = "system:setup";

/// (platform, default group, default policy) names; a taken name gets " (2)" and so on.
pub const DEFAULTS: &[(&str, &str, &str)] = &[
    ("windows", "Windows (default)", "MyDM agent (Windows)"),
    ("linux", "Linux (default)", "MyDM agent (Linux)"),
    ("android", "Android (default)", "MyDM agent (Android)"),
    ("freebsd", "FreeBSD (default)", "MyDM agent (FreeBSD)"),
];

const DESCRIPTION: &str = "Built-in default policy: only what the MyDM agent needs to stay loaded and running. Devices enrolled without a group get it through their platform's default group. Edit or extend it as you like; it can't be deleted.";

/// The settings of a platform's default policy: the agent app (Android) or tray (desktop) with
/// its defaults, and on Windows the agent watchdog (no service lock, which would surprise local
/// administrators; admins can turn it on).
pub fn settings(platform: &str) -> Vec<Value> {
    let p = json!([platform]);
    let mut v = vec![
        json!({
            "type": "mdm.agent_ui@1",
            "id": "default-agent-ui",
            "platforms": p,
            "value": {}
        }),
        // The network troubleshooter with its defaults (docs/design/network-troubleshooter.md);
        // agents use the same defaults without it, so existing installs need nothing.
        json!({
            "type": "mdm.network_recovery@1",
            "id": "default-network-recovery",
            "platforms": p,
            "value": {}
        }),
    ];
    if platform == "windows" {
        v.push(json!({
            "type": "mdm.agent_protection@1",
            "id": "default-agent-watchdog",
            "platforms": p,
            "value": {"watchdog": true}
        }));
    }
    // Carried out by the server (docs/design/device-naming-rules.md). The id is the policy
    // templates' own, so a policy made from one overrides this.
    v.push(json!({
        "type": "mdm.device_naming@1",
        "id": "default",
        "platforms": p,
        "value": {
            "enabled": true,
            "template": "{initials}-{model}",
            "change_hostname": false,
            "restart": false
        }
    }));
    v
}

/// The settings of a platform's first version: what the agent needs, and the company administrator
/// and MyDM sign-in as chosen in the first-run wizard (crate::company_admin).
async fn first_settings(st: &AppState, platform: &str) -> anyhow::Result<Vec<Value>> {
    let mut v = settings(platform);
    let mut conn = st.pool.acquire().await?;
    // Nobody was asked on an installation from before this existed: the upgrade wizard does.
    if let Some(c) = crate::company_admin::recorded(&mut conn, st.tenant_id).await? {
        let name = match c.name.as_str() {
            "" => crate::company_admin::suggested_name(st).await?,
            n => n.to_string(),
        };
        v.extend(c.settings(platform, &name));
    }
    Ok(v)
}

/// Whether an active policy signing key exists (the policies can be published).
pub async fn policy_key_ready(st: &AppState) -> anyhow::Result<bool> {
    let keys = mdm_db::keys::list(&st.pool, st.tenant_id).await?;
    Ok(keys
        .iter()
        .any(|k| k.role == "policy" && k.status == "active"))
}

/// Creates what is missing. Returns whether every platform has its default policy published.
pub async fn ensure(st: &AppState) -> anyhow::Result<bool> {
    let mut done = true;
    for (platform, group, policy) in DEFAULTS {
        if !ensure_one(st, platform, group, policy).await? {
            done = false;
        }
    }
    Ok(done)
}

async fn ensure_one(
    st: &AppState,
    platform: &str,
    group_name: &str,
    policy_name: &str,
) -> anyhow::Result<bool> {
    let mut conn = st.pool.acquire().await?;
    let row = match db::get(&mut conn, st.tenant_id, platform).await? {
        Some(r) => r,
        None => {
            drop(conn);
            create(st, platform, group_name, policy_name).await?
        }
    };
    let published = policies::get(&st.pool, st.tenant_id, row.policy_id)
        .await?
        .is_some_and(|p| p.latest_version.is_some());
    if published {
        return Ok(true); // published once: what happens to it now is the admins' choice
    }
    publish(st, &row).await?;
    Ok(true)
}

/// The group, the policy and the row, in their own transaction (signing reads the policy outside
/// it). A retry after a failed publish finds the row and only publishes.
async fn create(
    st: &AppState,
    platform: &str,
    group_name: &str,
    policy_name: &str,
) -> anyhow::Result<db::DefaultPolicy> {
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
        .execute(&mut *tx)
        .await?;
    if let Some(r) = db::get(&mut tx, st.tenant_id, platform).await? {
        return Ok(r); // made meanwhile by another process
    }
    let mut n = 1;
    let group = loop {
        let name = numbered(group_name, n);
        if let Some(g) = groups::create(&mut tx, st.tenant_id, &name).await? {
            break g;
        }
        n += 1;
        anyhow::ensure!(n <= 20, "no free name for the default group {group_name}");
    };
    let mut n = 1;
    let policy = loop {
        let name = numbered(policy_name, n);
        let mut sp = sqlx::Acquire::begin(&mut *tx).await?;
        match policies::create(&mut sp, st.tenant_id, &name, Some(DESCRIPTION), ACTOR).await {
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
    db::insert(&mut tx, st.tenant_id, platform, policy.id, group.id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        ACTOR,
        "group.create",
        &format!("group:{}", group.id),
        json!({"name": group.name, "default_for": platform}),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        ACTOR,
        "policy.create",
        &format!("policy:{}", policy.id),
        json!({"name": policy.name, "default_for": platform, "device_group_id": group.id}),
    )
    .await?;
    tx.commit().await?;
    tracing::info!(platform, group = %group.name, policy = %policy.name, "default agent policy created");
    Ok(db::DefaultPolicy {
        platform: platform.into(),
        policy_id: policy.id,
        device_group_id: group.id,
    })
}

fn numbered(name: &str, n: u32) -> String {
    if n == 1 {
        name.to_string()
    } else {
        format!("{name} ({n})")
    }
}

/// Setting id of the desktop trust store entry with MyDM's roots, and prefix of the Android ones.
pub const ROOTS_ID: &str = "default-mydm-roots";
/// Id of the entry for Linux and FreeBSD while Windows gets fewer roots.
pub const UNIX_ROOTS_ID: &str = "default-mydm-roots-unix";
const ANDROID_ROOT_PREFIX: &str = "default-mydm-root-";

fn is_root_setting(id: &str) -> bool {
    id == ROOTS_ID || id == UNIX_ROOTS_ID || id.starts_with(ANDROID_ROOT_PREFIX)
}

/// A root for the trust stores: a name and the certificate.
pub struct TrustRoot {
    pub name: String,
    pub der: Vec<u8>,
    /// Not while the code signatures of its key family are no longer trusted
    /// (docs/design/rsa-code-signing.md): Windows would accept them through this root.
    pub on_windows: bool,
}

/// MyDM's roots devices should trust: of both key families, those in use, next or retiring.
pub async fn trust_roots(st: &AppState) -> anyhow::Result<Vec<TrustRoot>> {
    let mut out = vec![];
    let stopped = mdm_db::codesign::stopped(&st.pool, st.tenant_id).await?;
    for family in ["ecdsa", "rsa"] {
        let on_windows = stopped.as_ref().is_none_or(|s| s.key_family != family);
        for r in mdm_db::pki::all_roots_in(&st.pool, st.tenant_id, family).await? {
            if !matches!(r.status.as_str(), "active" | "next" | "retiring") {
                continue;
            }
            let (Some(pem), Some(sha)) = (r.cert_pem.as_deref(), r.cert_sha256.as_deref()) else {
                continue;
            };
            out.push(TrustRoot {
                name: format!(
                    "MyDM root {} {}",
                    family.to_uppercase(),
                    &sha[..sha.len().min(12)]
                ),
                der: mdm_pki::pem_to_der(pem)?,
                on_windows,
            });
        }
    }
    Ok(out)
}

/// Standard base64 of DER, one line (as ONC and the trust store settings take it).
fn b64(der: &[u8]) -> String {
    mdm_pki::der_to_pem(der)
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect()
}

/// Name and description of the roots policy and of the group for devices without a group.
pub const ROOT_POLICY_NAME: &str = "MyDM roots";
pub const UNGROUPED_GROUP_NAME: &str = "Devices without a group";
const ROOT_DESCRIPTION: &str = "Built-in: MyDM's root certificates for the trust stores of Windows, Linux, FreeBSD and Android devices. The server keeps it current and assigns it to every device group below any other policy; it can't be edited or deleted.";

/// The trust store settings for MyDM's roots: one `desktop.ca_certificates@1` for Windows, Linux
/// and FreeBSD (`/usr/local/share/certs` and `certctl rehash`), one `android.ca_certificate@1` per
/// root for Android; none without roots. While Windows gets fewer roots, Linux and FreeBSD have an
/// entry of their own.
pub fn root_settings(roots: &[TrustRoot]) -> Vec<Value> {
    if roots.is_empty() {
        return vec![];
    }
    let desktop = |id: &str, platforms: &[&str], windows_only: bool| {
        let certs: Vec<Value> = roots
            .iter()
            .filter(|r| r.on_windows || !windows_only)
            .map(|r| json!({"name": r.name, "x509": b64(&r.der), "store": "root"}))
            .collect();
        (!certs.is_empty()).then(|| {
            json!({
                "type": "desktop.ca_certificates@1",
                "id": id,
                "platforms": platforms,
                "value": {"certificates": certs}
            })
        })
    };
    let mut out: Vec<Value> = if roots.iter().all(|r| r.on_windows) {
        desktop(ROOTS_ID, &["windows", "linux", "freebsd"], false)
            .into_iter()
            .collect()
    } else {
        [
            desktop(ROOTS_ID, &["windows"], true),
            desktop(UNIX_ROOTS_ID, &["linux", "freebsd"], false),
        ]
        .into_iter()
        .flatten()
        .collect()
    };
    out.extend(roots.iter().map(|r| {
        let sha = mdm_pki::sha256_hex(&r.der);
        json!({
            "type": "android.ca_certificate@1",
            "id": format!("{ANDROID_ROOT_PREFIX}{}", &sha[..16]),
            "platforms": ["android"],
            "value": {"GUID": format!("mydm-root-{}", &sha[..16]), "Type": "Authority", "X509": b64(&r.der)}
        })
    }));
    out
}

/// The roots policy and the group for devices without a group, made once (their own
/// transaction: signing reads the policy outside it).
async fn ensure_root_policy(st: &AppState) -> anyhow::Result<mdm_db::root_policy::RootPolicy> {
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
        .execute(&mut *tx)
        .await?;
    if let Some(r) = mdm_db::root_policy::get(&mut tx, st.tenant_id).await? {
        return Ok(r);
    }
    let mut n = 1;
    let group = loop {
        if let Some(g) =
            groups::create(&mut tx, st.tenant_id, &numbered(UNGROUPED_GROUP_NAME, n)).await?
        {
            break g;
        }
        n += 1;
        anyhow::ensure!(n <= 20, "no free name for the group {UNGROUPED_GROUP_NAME}");
    };
    let mut n = 1;
    let policy = loop {
        let name = numbered(ROOT_POLICY_NAME, n);
        let mut sp = sqlx::Acquire::begin(&mut *tx).await?;
        match policies::create(&mut sp, st.tenant_id, &name, Some(ROOT_DESCRIPTION), ACTOR).await {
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
    mdm_db::root_policy::insert(&mut tx, st.tenant_id, policy.id, group.id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        ACTOR,
        "group.create",
        &format!("group:{}", group.id),
        json!({"name": group.name, "for": "devices without a group"}),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        ACTOR,
        "policy.create",
        &format!("policy:{}", policy.id),
        json!({"name": policy.name, "for": "MyDM's roots on every device"}),
    )
    .await?;
    tx.commit().await?;
    tracing::info!(policy = %policy.name, group = %group.name, "MyDM roots policy created");
    Ok(mdm_db::root_policy::RootPolicy {
        policy_id: policy.id,
        ungrouped_group_id: group.id,
    })
}

/// `items` (policy, version, priority) for a group's next manifest with the roots policy's latest
/// version at [`mdm_db::root_policy::PRIORITY`] in place of whatever was asked for it: every group
/// carries MyDM's roots (`policy::sign_group_assignments`). Unchanged before the roots policy is
/// published.
pub async fn with_roots(
    conn: &mut sqlx::PgConnection,
    tenant_id: Uuid,
    items: &[(Uuid, i64, i32)],
) -> sqlx::Result<Vec<(Uuid, i64, i32)>> {
    // MyDM connection too (docs/design/server-access-policy.md), at the highest priority.
    let items =
        crate::server_access::with_connection(&mut *conn, tenant_id, items.to_vec()).await?;
    let Some(r) = mdm_db::root_policy::get(&mut *conn, tenant_id).await? else {
        return Ok(items);
    };
    let Some(latest) = latest_version(&mut *conn, tenant_id, r.policy_id).await? else {
        return Ok(items);
    };
    let mut out: Vec<_> = items
        .iter()
        .filter(|i| i.0 != r.policy_id)
        .cloned()
        .collect();
    out.push((r.policy_id, latest, mdm_db::root_policy::PRIORITY));
    Ok(out)
}

/// Keep MyDM's roots on every device (owner, 16 Dec 2026): the roots policy gets a new version
/// when the roots in use change, every live group is re-signed onto it (also the group whose
/// manifest devices without a group get), and then the default policies drop the root settings
/// they carried before 26.12.17 (same setting ids and values, so agents change nothing). Run at
/// every start (and every few minutes, `server_trust::spawn`) and after every root change.
pub async fn sync_roots(st: &AppState) -> anyhow::Result<()> {
    // One run at a time: root changes in a row each start one, and runs side by side would only
    // queue on the same lock while holding connections the request that started them needs.
    static RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = RUNNING.lock().await;
    if st.signer.is_none() || !policy_key_ready(st).await? {
        return Ok(());
    }
    let roots = trust_roots(st).await?;
    let found = {
        let mut conn = st.pool.acquire().await?;
        mdm_db::root_policy::get(&mut conn, st.tenant_id).await?
    };
    let row = match found {
        Some(r) => r,
        None if roots.is_empty() => return Ok(()), // made with the first root
        None => ensure_root_policy(st).await?,
    };
    let want: Vec<Setting> = serde_json::from_value(Value::Array(root_settings(&roots)))?;

    // 1. The roots policy follows the roots.
    {
        let mut tx = st.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
            .execute(&mut *tx)
            .await?;
        let latest = latest_version(&mut tx, st.tenant_id, row.policy_id).await?;
        let current = match latest {
            Some(v) => match policies::version(&mut tx, st.tenant_id, row.policy_id, v).await? {
                Some(v) => Some(
                    crate::app_updates::payload_of(&v.envelope)
                        .map_err(|e| anyhow::anyhow!("{e:?}"))?
                        .settings,
                ),
                None => None,
            },
            None => None,
        };
        if current
            .as_ref()
            .is_none_or(|c| root_certs(c) != root_certs(&want))
        {
            let v = crate::policy::sign_policy_version(st, &mut tx, row.policy_id, want, ACTOR)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            tracing::info!(
                version = v.version,
                roots = roots.len(),
                "MyDM roots policy trusts the current roots"
            );
        }
        tx.commit().await?;
    }

    crate::user_groups::drop_kept_policies(st).await?;

    // 2. Every live group carries its latest version.
    let (latest, groups) = {
        let mut conn = st.pool.acquire().await?;
        (
            latest_version(&mut conn, st.tenant_id, row.policy_id).await?,
            mdm_db::root_policy::live_groups(&mut conn, st.tenant_id).await?,
        )
    };
    for g in groups {
        let mut tx = st.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
            .execute(&mut *tx)
            .await?;
        // The group's row first: an admin assigning a policy at the same moment must not be
        // overwritten by a list read before their change.
        policies::lock_group(&mut tx, st.tenant_id, g).await?;
        let assigned = policies::assignments(&mut tx, st.tenant_id, g).await?;
        let has = assigned.iter().any(|a| {
            a.policy_id == row.policy_id
                && Some(a.version) == latest
                && a.priority == mdm_db::root_policy::PRIORITY
        });
        if has {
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

    // 3. The default policies drop the root settings the roots policy now carries.
    for row in db::list(&st.pool, st.tenant_id).await? {
        let mut tx = st.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
            .execute(&mut *tx)
            .await?;
        let Some(latest) = latest_version(&mut tx, st.tenant_id, row.policy_id).await? else {
            continue;
        };
        let Some(v) = policies::version(&mut tx, st.tenant_id, row.policy_id, latest).await? else {
            continue;
        };
        let current = crate::app_updates::payload_of(&v.envelope)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?
            .settings;
        if !current.iter().any(|x| is_root_setting(&x.id)) {
            continue;
        }
        let next: Vec<Setting> = current
            .iter()
            .filter(|x| !is_root_setting(&x.id))
            .cloned()
            .collect();
        let new = crate::policy::sign_settings(st, &mut tx, row.policy_id, next, ACTOR)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        for g in policies::groups_on_version(&mut tx, st.tenant_id, row.policy_id, latest).await? {
            policies::lock_group(&mut tx, st.tenant_id, g).await?;
            let items: Vec<(Uuid, i64, i32)> = policies::assignments(&mut tx, st.tenant_id, g)
                .await?
                .iter()
                .map(|a| {
                    let v = if a.policy_id == row.policy_id && a.version == latest {
                        new.version
                    } else {
                        a.version
                    };
                    (a.policy_id, v, a.priority)
                })
                .collect();
            crate::policy::sign_group_assignments(st, &mut tx, g, &items, ACTOR)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        }
        tx.commit().await?;
        tracing::info!(platform = %row.platform, version = new.version, "default policy: MyDM's roots moved to the roots policy");
    }
    Ok(())
}

/// A policy's newest version, read on the caller's connection (inside a transaction, a second
/// connection from the pool could wait for one that only this transaction's end frees).
pub(crate) async fn latest_version(
    conn: &mut sqlx::PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Option<i64>> {
    sqlx::query_scalar(
        "SELECT MAX(version) FROM policy_versions WHERE tenant_id = $1 AND policy_id = $2",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_one(conn)
    .await
}

/// The certificates (base64) of MyDM's root settings among `settings`, and the platforms each
/// setting names (so a platform added to them, like FreeBSD on 16 Dec 2026, publishes a version).
fn root_certs(settings: &[Setting]) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for x in settings.iter().filter(|x| is_root_setting(&x.id)) {
        for p in &x.platforms {
            out.insert(format!("{}:{}", x.id, p.as_str()));
        }
        if let Some(c) = x.value["certificates"].as_array() {
            out.extend(
                c.iter()
                    .filter_map(|c| c["x509"].as_str().map(|c| format!("{}:{c}", x.id))),
            );
        }
        if let Some(c) = x.value["X509"].as_str() {
            out.insert(c.to_string());
        }
    }
    out
}

/// [`sync_roots`] in the background after a root change; a failure is logged and retried at the
/// next start or root change.
pub fn sync_roots_soon(st: &AppState) {
    let st = st.clone();
    tokio::spawn(async move {
        if let Err(e) = sync_roots(&st).await {
            tracing::warn!(error = %format!("{e:#}"), "default policies: MyDM's roots not updated");
        }
    });
}

/// Signs the first version and the group's assignments (keeping any it has) in one transaction,
/// so a missing signing key publishes nothing.
async fn publish(st: &AppState, row: &db::DefaultPolicy) -> anyhow::Result<()> {
    let settings: Vec<Setting> =
        serde_json::from_value(Value::Array(first_settings(st, &row.platform).await?))?;
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
        .execute(&mut *tx)
        .await?;
    let v = crate::policy::sign_policy_version(st, &mut tx, row.policy_id, settings, ACTOR)
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let mut items: Vec<(Uuid, i64, i32)> =
        policies::assignments(&mut tx, st.tenant_id, row.device_group_id)
            .await?
            .iter()
            .filter(|a| a.policy_id != row.policy_id)
            .map(|a| (a.policy_id, a.version, a.priority))
            .collect();
    items.push((row.policy_id, v.version, 0));
    crate::policy::sign_group_assignments(st, &mut tx, row.device_group_id, &items, ACTOR)
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    tx.commit().await?;
    tracing::info!(platform = %row.platform, version = v.version, "default agent policy published");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_default_setting_parses_and_names_its_platform() {
        for (platform, _, _) in DEFAULTS {
            let s: Vec<Setting> =
                serde_json::from_value(Value::Array(settings(platform))).expect("settings parse");
            assert!(!s.is_empty());
            for x in &s {
                assert_eq!(x.platforms.len(), 1);
                assert_eq!(x.platforms[0].as_str(), *platform);
            }
        }
        assert!(settings("windows")
            .iter()
            .any(|s| s["type"] == "mdm.agent_protection@1" && s["value"]["watchdog"] == true));
    }
}
