// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Where Windows PCs get Windows updates (docs/design/windows-updates-from-the-wsus-catalog.md,
//! "Choosing the update server"): the server settings `windows_update.*` choose between leaving
//! Windows Update as it is, MyDM's built-in WSUS endpoint and the organization's own WSUS server.
//!
//! The choice reaches devices as a `windows.update_source@1` setting in each group's managed
//! policy (`Settings: <group>`, priority 0; [`crate::agent_settings`]), which every agent that
//! knows the type already carries out, whichever server the address names. A policy an admin
//! writes with its own `windows.update_source@1` wins for its groups.

use crate::{agent_settings, AppState};
use mdm_db::settings::{self as reg, Change, Def, Values};
use mdm_http::{ApiError, ApiResult};
use serde_json::{json, Value};

/// The setting type that carries the choice to devices.
pub const SETTING_TYPE: &str = "windows.update_source@1";
/// Audit actor of policies published by the background round.
const ACTOR: &str = "system:windows-update";

/// What to deliver: the value of `windows.update_source@1`, or `None` when MyDM leaves Windows
/// Update alone. `Err` says what is missing. `mydm_address` is [`mydm_address`]'s. A name only
/// MyDM's agents can use, given by hand, counts as none.
pub fn desired(
    get: &dyn Fn(&str) -> Value,
    mydm_address: Option<&str>,
) -> Result<Option<Value>, &'static str> {
    let text = |k: &str| get(k).as_str().unwrap_or_default().trim().to_string();
    let server = match text("windows_update.source").as_str() {
        "mydm" => {
            let own = text("windows_update.mydm_url");
            if own.is_empty() || agents_only(&own) {
                mydm_address
                    .filter(|a| !agents_only(a))
                    .unwrap_or_default()
                    .to_string()
            } else {
                own
            }
        }
        "wsus" => text("windows_update.wsus_url"),
        _ => return Ok(None),
    };
    if server.is_empty() {
        return Err(if text("windows_update.source") == "wsus" {
            "give the address of your WSUS server, e.g. https://wsus.example:8531"
        } else {
            "MyDM needs an address Windows itself can reach: give MyDM's address for Windows Update (a name that starts with mydm-device. works only for MyDM's agents), or set MDM_PUBLIC_URL on the server"
        });
    }
    if server.len() > 300 {
        return Err("the update server's address is longer than 300 characters");
    }
    Ok(Some(json!({
        "server_url": server.trim_end_matches('/'),
        "block_internet": get("windows_update.block_microsoft"),
        "install": get("windows_update.install"),
        "install_hour": get("windows_update.install_hour"),
    })))
}

/// Whether only MyDM's agents can use this address: they connect to `<console name>` when
/// `mydm-device.<console name>` has no DNS record (`mdm_core::device_address`); Windows can't.
fn agents_only(address: &str) -> bool {
    url::Url::parse(address)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| mdm_core::device_address::dns_fallback(h).is_some())
        })
        .unwrap_or(false)
}

/// The console's address when Windows Update must use that instead of `device_url`, the address
/// devices enroll with: that one is a name only agents can use, or its reverse proxy
/// (`behind_proxy`) serves nothing but the agents' paths, with a certificate from MyDM's own CA.
/// Only where the supervisor owns the console port, which passes Windows Update on.
pub fn own_address(
    device_url: &str,
    console_url: Option<&str>,
    behind_proxy: bool,
) -> Option<String> {
    let device = url::Url::parse(device_url).ok()?;
    let name = device
        .host_str()
        .and_then(mdm_core::device_address::dns_fallback);
    if name.is_none() && !behind_proxy {
        return None;
    }
    let console = console_url
        .and_then(|c| url::Url::parse(c).ok())
        .filter(|c| c.scheme() == "https" && c.host_str().is_some())
        .map(|c| c.origin().ascii_serialization());
    console.or_else(|| name.map(|n| format!("https://{n}")))
}

/// This server's address for Windows Update: the console's where Windows needs that, else the
/// address devices enroll with, which also answers Windows Update.
pub fn mydm_address(st: &AppState) -> Option<&str> {
    st.windows_update_url
        .as_deref()
        .or_else(|| st.install.as_ref().map(|i| i.server_url.as_str()))
}

/// [`desired`] for the stored settings.
pub fn from_settings(st: &AppState, values: &Values) -> Result<Option<Value>, &'static str> {
    desired(&|k| values.get(k), mydm_address(st))
}

/// Refuses a change that would choose a server without an address.
pub fn check_change(
    st: &AppState,
    current: &Values,
    plan: &[(&'static Def, Change)],
) -> ApiResult<()> {
    if !plan.iter().any(|(d, _)| is_key(d.key)) {
        return Ok(());
    }
    let get = |k: &str| match plan.iter().find(|(d, _)| d.key == k) {
        Some((_, Change::Value(v))) => v.clone(),
        Some((d, Change::Reset)) => d.default_value(),
        _ => current.get(k),
    };
    desired(&get, mydm_address(st))
        .map(|_| ())
        .map_err(|e| ApiError::BadRequest(e.into()))
}

pub fn is_key(key: &str) -> bool {
    key.starts_with("windows_update.")
}

/// After a change on the Settings page: publish now; what can't be published yet (no signing
/// keys) is published by [`spawn`]'s round.
pub async fn changed(st: &AppState, actor: &str) {
    if let Err(e) = agent_settings::sync_all(st, actor).await {
        tracing::warn!("Windows Update server not published to the groups yet: {e}");
    }
}

/// Publishes the choice to groups that don't have it yet: the first-run wizard runs before the
/// signing keys exist, and its groups (like a demo server's) aren't made through the API.
pub async fn round(st: &AppState) -> ApiResult<usize> {
    // CAs an older release revoked: what is blocked now goes out with the rest.
    crate::codesign_block::block_earlier(st).await?;
    let values = reg::load(&st.pool, st.tenant_id).await?;
    // Also publishes the code-signing trust and the blocked CAs when they changed (a root was
    // switched to). With nothing to deliver, only groups that still carry one are looked at: it
    // ended.
    let nothing = !matches!(from_settings(st, &values), Ok(Some(_)))
        && crate::codesign::device_trust(st, &values).await?.is_none()
        && crate::codesign_block::device_block(st).await?.is_none();
    let mut done = 0;
    for g in mdm_db::groups::list(&st.pool, st.tenant_id).await? {
        if nothing && !agent_settings::carries_trust(st, g.id).await? {
            continue;
        }
        if agent_settings::behind(st, g.id, &values).await? {
            agent_settings::sync_group(st, g.id, ACTOR).await?;
            done += 1;
        }
    }
    Ok(done)
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        loop {
            match round(&st).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(groups = n, "Windows Update server published to groups"),
                // Expected until the policy key is active.
                Err(e) => tracing::debug!("Windows Update server waits: {e}"),
            }
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });
}

/// Refuses what MyDM doesn't do while PCs use the organization's own WSUS server (owner, 13 Dec
/// 2026): taking in the update catalog, and approving Windows updates and drivers. Revoking and
/// rolling back still work.
pub async fn refuse_with_own_wsus(st: &AppState, what: &str) -> ApiResult<()> {
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    if reg::own_wsus(&values) {
        return Err(ApiError::Conflict(format!(
            "PCs get Windows updates and drivers from your own WSUS server, so MyDM doesn't handle {what}: approve them on that server, or change Settings, Windows Update server"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(set: &[(&str, &str)], address: Option<&str>) -> Result<Option<Value>, &'static str> {
        let get = |k: &str| {
            set.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| json!(v))
                .unwrap_or_else(|| reg::find(k).expect(k).default_value())
        };
        desired(&get, address)
    }

    #[test]
    fn windows_gets_the_consoles_address_behind_a_proxy() {
        let one_name = "https://mydm-device.mdm.example.org";
        let console = Some("https://mdm.example.org/");
        let own = |d, c, p| own_address(d, c, p);
        let want = Some("https://mdm.example.org".to_string());
        assert_eq!(own(one_name, console, true), want);
        assert_eq!(own(one_name, None, false), want, "from the name itself");
        assert_eq!(own(one_name, Some("http://localhost:8080"), true), want);
        // The devices' own name in DNS: its proxy host still serves agents only.
        assert_eq!(own("https://mdm-device.example.org", console, true), want);
        assert_eq!(own("https://mdm-device.example.org", None, true), None);
        // No proxy: the device API answers Windows itself, as before.
        assert_eq!(own("https://mdm.example:8443", console, false), None);
        assert_eq!(
            own(one_name, Some("https://mdm.example.org:444"), true).as_deref(),
            Some("https://mdm.example.org:444")
        );
    }

    #[test]
    fn the_three_choices() {
        let mdm = Some("https://mdm.example:8443");
        assert_eq!(value(&[], mdm), Ok(None), "left alone unless chosen");
        let v = value(&[("windows_update.source", "mydm")], mdm)
            .unwrap()
            .unwrap();
        assert_eq!(
            v,
            json!({"server_url": "https://mdm.example:8443", "block_internet": false,
                   "install": "automatic", "install_hour": 3})
        );
        let own = [
            ("windows_update.source", "mydm"),
            ("windows_update.mydm_url", "https://updates.example/"),
        ];
        assert_eq!(
            value(&own, None).unwrap().unwrap()["server_url"],
            "https://updates.example"
        );
        let wsus = [
            ("windows_update.source", "wsus"),
            ("windows_update.wsus_url", "http://wsus.corp.lan:8530"),
        ];
        assert_eq!(
            value(&wsus, mdm).unwrap().unwrap()["server_url"],
            "http://wsus.corp.lan:8530",
            "never MyDM's address"
        );
        assert!(value(&[("windows_update.source", "mydm")], None).is_err());
        // A name only agents can use is never handed to Windows, whoever gave it.
        let agents = "https://mydm-device.mdm.example.org";
        assert!(value(&[("windows_update.source", "mydm")], Some(agents)).is_err());
        let by_hand = [
            ("windows_update.source", "mydm"),
            ("windows_update.mydm_url", agents),
        ];
        assert!(value(&by_hand, Some(agents)).is_err());
        assert_eq!(
            value(&by_hand, Some("https://mdm.example.org"))
                .unwrap()
                .unwrap()["server_url"],
            "https://mdm.example.org"
        );
        assert!(value(&[("windows_update.source", "wsus")], mdm).is_err());
    }
}
