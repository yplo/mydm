// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Settings sync relay (docs/design/user-settings-sync.md, "Where the code runs"; contract
//! docs/contracts/v1.md §36.5): the person's own `mydm-sync` encrypts, decrypts and merges; the
//! agent only passes its calls on to `/device/v1/user-sync/*` with the device's credential, always
//! for the caller's own OS account, which it takes from the connection (never from the request).
//!
//! The agent never sees a key or a plain item: what it forwards is ciphertext, a vault header of
//! wrapped keys, or the person's MyDM password once while linking (passed through, never kept or
//! logged). It also turns the server's MQTT nudges (`kind: user_sync`) into an answer to the
//! `usersync_wait` call `mydm-sync` keeps open, instead of a full sync round.

use crate::net::Client;
use mdm_core::admin_access::{Account, LINUX_UID_MIN};
use mdm_core::local::{Op, Request, Response, UserSyncAnswer, UserSyncStatus};
use mdm_core::policy::MergedPolicy;
use reqwest::Method;
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::watch;

/// Setting types that turn sync on (`desktop` on Windows and Linux).
pub const SETTING_DESKTOP: &str = "desktop.user_sync@1";
/// Longest `usersync_wait`.
const WAIT: Duration = Duration::from_secs(25 * 60);

/// The newest cursor a server nudge named (0 until one arrives).
fn nudges() -> &'static watch::Sender<i64> {
    static N: OnceLock<watch::Sender<i64>> = OnceLock::new();
    N.get_or_init(|| watch::channel(0).0)
}

/// Called by the push connection for a `user_sync` message on the device's own topic.
pub fn nudged(cursor: i64) {
    nudges().send_if_modified(|c| {
        let newer = cursor > *c;
        if newer {
            *c = cursor;
        }
        newer
    });
}

/// True for a push message that is a settings sync nudge (handled here, not by a sync round).
pub fn take_push(payload: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(payload) else {
        return false;
    };
    if v["kind"] != "user_sync" {
        return false;
    }
    nudged(v["cursor"].as_i64().unwrap_or(0));
    true
}

/// The name a person's account syncs under: the bare name for a local account (`PC\ana` → `ana`,
/// matching what user sign-in made), the full name for a domain or Entra ID account. None for
/// system and service accounts, which never sync.
pub fn sync_account(a: &Account, computer: &str) -> Option<String> {
    if let Some(uid) = a.id.strip_prefix("uid:") {
        return uid
            .parse::<u32>()
            .ok()
            .filter(|u| *u >= LINUX_UID_MIN && *u != 65534)
            .map(|_| a.name.clone());
    }
    // Windows: only people (local and domain accounts S-1-5-21-…, Entra ID S-1-12-1-…).
    if !(a.id.starts_with("S-1-5-21-") || a.id.starts_with("S-1-12-1-")) {
        return None;
    }
    match a.name.split_once('\\') {
        Some((domain, name)) if domain.eq_ignore_ascii_case(computer) => Some(name.to_string()),
        _ => Some(a.name.clone()),
    }
}

fn computer_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default()
}

/// The merged sync setting, when the policy turns it on.
pub fn setting(merged: &MergedPolicy) -> Option<Value> {
    merged
        .settings
        .iter()
        .find(|s| s.setting.setting_type == SETTING_DESKTOP)
        .map(|s| s.setting.value.clone())
        .filter(|v| v["enabled"].as_bool().unwrap_or(true))
}

fn answer(v: u32, status: u16, body: Value) -> Response {
    Response {
        v,
        usersync: Some(UserSyncAnswer { status, body }),
        ..Default::default()
    }
}

/// Percent-encode a query value.
fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Ops that carry a body after the request line.
pub fn takes_body(op: Op) -> bool {
    matches!(
        op,
        Op::UsersyncLink | Op::UsersyncPutVault | Op::UsersyncPush | Op::UsersyncSetAccountPicture
    )
}

pub fn is_usersync(op: Op) -> bool {
    matches!(
        op,
        Op::UsersyncStatus
            | Op::UsersyncLink
            | Op::UsersyncUnlink
            | Op::UsersyncGetVault
            | Op::UsersyncPutVault
            | Op::UsersyncReset
            | Op::UsersyncPull
            | Op::UsersyncPush
            | Op::UsersyncWait
            | Op::UsersyncSetAccountPicture
    )
}

/// What to send the server for a relayed call: method, path and body.
pub fn server_call(
    req: &Request,
    account: &str,
    body: Option<Value>,
) -> Result<(Method, String, Option<Value>), &'static str> {
    let q = enc(account);
    let with_account = |b: Option<Value>| -> Result<Value, &'static str> {
        let mut b = b.ok_or("this call needs a body")?;
        let o = b.as_object_mut().ok_or("the body must be a JSON object")?;
        o.insert("os_account".into(), json!(account));
        Ok(b)
    };
    Ok(match req.op {
        Op::UsersyncLink => (
            Method::POST,
            "/device/v1/user-sync/link".into(),
            Some(with_account(body)?),
        ),
        Op::UsersyncUnlink => (
            Method::DELETE,
            format!("/device/v1/user-sync/link?os_account={q}"),
            None,
        ),
        Op::UsersyncGetVault => (
            Method::GET,
            format!("/device/v1/user-sync/vault?os_account={q}"),
            None,
        ),
        Op::UsersyncPutVault => (
            Method::PUT,
            "/device/v1/user-sync/vault".into(),
            Some(with_account(body)?),
        ),
        Op::UsersyncReset => (
            Method::DELETE,
            format!("/device/v1/user-sync/vault?os_account={q}"),
            None,
        ),
        Op::UsersyncPull => (
            Method::GET,
            format!(
                "/device/v1/user-sync/items?os_account={q}&since={}&limit={}",
                req.since.unwrap_or(0).max(0),
                req.limit.unwrap_or(500).clamp(1, 500)
            ),
            None,
        ),
        Op::UsersyncPush => (
            Method::POST,
            "/device/v1/user-sync/items".into(),
            Some(with_account(body)?),
        ),
        _ => return Err("not a relayed call"),
    })
}

/// Answers a settings sync call for the caller's account (`None` when the connection's account
/// isn't a person's).
pub async fn relay(
    req: &Request,
    account: Option<&Account>,
    body: Option<Value>,
    held: Result<(crate::state::State, MergedPolicy), &'static str>,
    client: impl FnOnce(&crate::state::State) -> anyhow::Result<Client>,
) -> Response {
    let v = req.v;
    let Some(name) = account.and_then(|a| sync_account(a, &computer_name())) else {
        return Response::error(
            v,
            "refused",
            "settings sync is only for people's own accounts",
        );
    };
    let (st, merged) = match held {
        Ok(x) => x,
        Err(m) => return Response::error(v, "unavailable", m),
    };
    let setting = setting(&merged);
    match req.op {
        Op::UsersyncStatus => {
            let s = UserSyncStatus {
                enabled: setting.is_some(),
                setting: setting.unwrap_or(Value::Null),
                os_account: name,
                device_id: Some(st.device_id.to_string()),
                platform: if cfg!(windows) { "windows" } else { "linux" }.into(),
            };
            return answer(v, 200, serde_json::to_value(s).unwrap_or(Value::Null));
        }
        Op::UsersyncWait => {
            let mut rx = nudges().subscribe();
            let since = req.since.unwrap_or(0);
            let changed = tokio::time::timeout(WAIT, rx.wait_for(|c| *c > since))
                .await
                .is_ok_and(|r| r.is_ok());
            let cursor = *nudges().borrow();
            return answer(v, 200, json!({"cursor": cursor, "changed": changed}));
        }
        Op::UsersyncSetAccountPicture => {
            let id = account.map(|a| a.id.as_str()).unwrap_or_default();
            return set_account_picture(v, setting.as_ref(), id, body.as_ref());
        }
        _ => {}
    }
    // Pulling, unlinking and a reset work while the policy is off; the rest needs it on.
    if setting.is_none()
        && matches!(
            req.op,
            Op::UsersyncLink | Op::UsersyncPutVault | Op::UsersyncPush
        )
    {
        return Response::error(
            v,
            "not_offered",
            "settings sync isn't turned on for this device",
        );
    }
    let (method, path, body) = match server_call(req, &name, body) {
        Ok(x) => x,
        Err(m) => return Response::error(v, "bad_request", m),
    };
    let client = match client(&st) {
        Ok(c) => c,
        Err(_) => return Response::error(v, "unavailable", "the server can't be reached"),
    };
    match client.send(method, &path, body.as_ref(), None).await {
        Ok(r) => {
            let body = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
            tracing::debug!(op = ?req.op, status = r.status.as_u16(), "settings sync relayed");
            answer(v, r.status.as_u16(), body)
        }
        Err(_) => Response::error(v, "unavailable", "the server can't be reached"),
    }
}

/// Whether the policy lets pictures sync: sync on, and `providers` empty or naming
/// `personal.pictures@1`.
pub fn pictures_allowed(setting: Option<&Value>) -> bool {
    setting.is_some_and(|s| {
        s["providers"]
            .as_array()
            .is_none_or(|a| a.is_empty() || a.iter().any(|p| p == "personal.pictures@1"))
    })
}

/// `usersync_set_account_picture`: the caller's own account picture (Windows; crate::account_picture).
fn set_account_picture(
    v: u32,
    setting: Option<&Value>,
    sid: &str,
    body: Option<&Value>,
) -> Response {
    if !pictures_allowed(setting) {
        return Response::error(v, "not_offered", "pictures aren't synced on this device");
    }
    if !cfg!(windows) {
        return Response::error(
            v,
            "unsupported",
            "account pictures are set by the desktop here",
        );
    }
    use base64::Engine;
    let png = body
        .and_then(|b| b["png"].as_str())
        .filter(|s| s.len() <= crate::account_picture::MAX_BYTES / 3 * 4 + 4)
        .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok());
    let Some(png) = png else {
        return Response::error(v, "bad_request", "the body needs a PNG picture");
    };
    match crate::account_picture::apply(&crate::sys::OsSys::new(), sid, &png) {
        Ok(()) => answer(v, 200, json!({"set": true})),
        Err(m) => Response::error(v, "refused", m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acct(id: &str, name: &str) -> Account {
        Account {
            id: id.into(),
            name: name.into(),
        }
    }

    #[test]
    fn only_people_sync_and_local_names_are_bare() {
        assert_eq!(
            sync_account(&acct("S-1-5-21-1-2-3-1001", "PC1\\ana"), "pc1").as_deref(),
            Some("ana")
        );
        assert_eq!(
            sync_account(&acct("S-1-5-21-1-2-3-1105", "CORP\\ana"), "pc1").as_deref(),
            Some("CORP\\ana")
        );
        assert_eq!(
            sync_account(&acct("S-1-12-1-1-2-3-4", "AzureAD\\AnaLee"), "pc1").as_deref(),
            Some("AzureAD\\AnaLee")
        );
        assert!(sync_account(&acct("S-1-5-18", "NT AUTHORITY\\SYSTEM"), "pc1").is_none());
        assert!(sync_account(&acct("uid:0", "root"), "pc1").is_none());
        assert!(sync_account(&acct("uid:65534", "nobody"), "pc1").is_none());
        assert_eq!(
            sync_account(&acct("uid:1000", "ana"), "pc1").as_deref(),
            Some("ana")
        );
    }

    #[test]
    fn the_account_comes_from_the_connection() {
        let mut req = Request::new(1, Op::UsersyncPush);
        req.body_len = Some(10);
        let (m, path, body) = server_call(
            &req,
            "ana",
            Some(json!({"os_account": "bob", "header_version": 1, "changes": []})),
        )
        .unwrap();
        assert_eq!(
            (m, path.as_str()),
            (Method::POST, "/device/v1/user-sync/items")
        );
        assert_eq!(body.unwrap()["os_account"], "ana");
        let mut req = Request::new(1, Op::UsersyncPull);
        req.since = Some(7);
        let (_, path, _) = server_call(&req, "CORP\\ana b", None).unwrap();
        assert_eq!(
            path,
            "/device/v1/user-sync/items?os_account=CORP%5Cana%20b&since=7&limit=500"
        );
        assert!(server_call(&Request::new(1, Op::UsersyncPutVault), "ana", None).is_err());
    }

    #[test]
    fn push_messages_of_another_kind_still_sync() {
        assert!(!take_push(br#"{"v":1,"kind":"policy","revision":3}"#));
        assert!(take_push(br#"{"v":1,"kind":"user_sync","cursor":9}"#));
        assert_eq!(*nudges().borrow(), 9);
        nudged(4);
        assert_eq!(*nudges().borrow(), 9);
    }

    #[test]
    fn pictures_need_the_policy() {
        assert!(!pictures_allowed(None));
        assert!(pictures_allowed(Some(&json!({}))));
        assert!(pictures_allowed(Some(&json!({"providers": []}))));
        assert!(pictures_allowed(Some(
            &json!({"providers": ["personal.pictures@1"]})
        )));
        assert!(!pictures_allowed(Some(
            &json!({"providers": ["git.credentials@1"]})
        )));
        let r = set_account_picture(1, None, "S-1-5-21-1-2-3-1001", None);
        assert_eq!(r.error.map(|e| e.code), Some("not_offered".into()));
    }
}
