// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Offline exit from a Windows or Linux kiosk (owner, 1 Dec 2026: "allow an offline way to exit
//! from the kiosk"), with the same `unlock@1` codes as Android kiosks (docs/contracts/v1.md §10):
//! the device shows its ID and a fresh 8-digit challenge, IT reads back the code the console makes
//! for `exit_kiosk` from the device's offline secret, and the kiosk is paused for the setting's
//! `offline_exit_minutes` (default 30). Works with no network on either side.
//!
//! Where the challenge is shown: on Windows an "Admin unlock" tile on the sign-in screen; on Linux
//! the MyDM unlock console on tty6 (`mdm-agent kiosk-unlock`, the only text console a kiosk has).
//! Both ask the service over its root/SYSTEM-only sign-in socket.
//!
//! Rules: a challenge lasts 15 minutes and is used once, right or wrong; wrong codes lock the
//! prompt after 5 tries for 1 minute, doubling up to an hour (`unlock::lockout_secs`), counted in
//! a file so a restart doesn't reset them; nothing is logged but the outcome. While paused the
//! kiosk plugins take the kiosk off; it comes back by itself when the time is up.

use crate::state::{write_private, State};
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use mdm_core::user_signin::{LocalResponse, LocalResult};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const FILE: &str = "kiosk-unlock.json";
const CHALLENGE_MINUTES: i64 = 15;
const FREE_TRIES: u32 = 5;
/// Pause length when the setting doesn't say.
pub const DEFAULT_EXIT_MINUTES: i64 = 30;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct UnlockState {
    #[serde(default)]
    pub challenge: Option<String>,
    #[serde(default)]
    pub challenge_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub locked_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub suspended_until: Option<DateTime<Utc>>,
}

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

pub fn load(dir: &Path) -> UnlockState {
    std::fs::read(path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, s: &UnlockState) -> Result<()> {
    write_private(&path(dir), &serde_json::to_vec_pretty(s)?)
}

/// When the kiosk comes back, while it is paused.
pub fn suspended_until(dir: &Path) -> Option<DateTime<Utc>> {
    load(dir).suspended_until.filter(|u| *u > Utc::now())
}

/// Pause the kiosk for `minutes` from `now` (the `pause_kiosk` command), or end a pause with 0.
/// The kiosk plugins act on it in this round's apply.
pub fn pause(dir: &Path, minutes: i64, now: DateTime<Utc>) -> Result<Option<DateTime<Utc>>> {
    let mut s = load(dir);
    s.suspended_until = (minutes > 0).then(|| now + Duration::minutes(minutes));
    save(dir, &s)?;
    Ok(s.suspended_until)
}

/// How long an offline exit pauses the kiosk: the held policy's kiosk setting, else the default;
/// `None` when the policy has no kiosk or turns offline exit off (0).
pub fn exit_minutes(st: &State, platform: mdm_core::Platform) -> Option<i64> {
    let merged = crate::agent::held_merged(st, platform);
    let k = merged.settings.iter().find(|m| {
        matches!(
            m.setting.setting_type.as_str(),
            "windows.kiosk@1" | "linux.kiosk@1"
        )
    })?;
    let m = k.setting.value["offline_exit_minutes"]
        .as_i64()
        .unwrap_or(DEFAULT_EXIT_MINUTES);
    (m > 0).then_some(m.min(1440))
}

fn device_id(st: &State) -> String {
    st.device_id.to_string()
}

pub fn challenge(dir: &Path, st: &State, v: u32, now: DateTime<Utc>) -> LocalResponse {
    let mut s = load(dir);
    if let Some(until) = s.locked_until.filter(|u| *u > now) {
        let mut r = LocalResponse::new(v, LocalResult::Locked);
        r.retry_after_secs = Some((until - now).num_seconds().max(1) as u64);
        return r;
    }
    let c = format!("{:08}", rand::thread_rng().gen_range(0..100_000_000u32));
    s.challenge = Some(c.clone());
    s.challenge_at = Some(now);
    if save(dir, &s).is_err() {
        return LocalResponse::new(v, LocalResult::Failed)
            .message("the device can't save the challenge");
    }
    let mut r = LocalResponse::new(v, LocalResult::Challenge);
    r.device_id = Some(device_id(st));
    r.challenge = Some(c);
    r
}

/// Check a code. The challenge is spent either way.
pub fn unlock(
    dir: &Path,
    st: &State,
    minutes: i64,
    challenge: &str,
    code: &str,
    v: u32,
    now: DateTime<Utc>,
) -> LocalResponse {
    let mut s = load(dir);
    if let Some(until) = s.locked_until.filter(|u| *u > now) {
        let mut r = LocalResponse::new(v, LocalResult::Locked);
        r.retry_after_secs = Some((until - now).num_seconds().max(1) as u64);
        return r;
    }
    let fresh = s.challenge.as_deref() == Some(challenge)
        && s.challenge_at
            .is_some_and(|at| now - at <= Duration::minutes(CHALLENGE_MINUTES));
    s.challenge = None;
    s.challenge_at = None;
    let secret = st
        .offline_secret
        .as_deref()
        .and_then(mdm_core::envelope::unb64);
    let ok = fresh
        && secret.as_deref().is_some_and(|sec| {
            mdm_core::unlock::verify_code(sec, &device_id(st), "exit_kiosk", challenge, code)
        });
    let r = if ok {
        s.failures = 0;
        s.locked_until = None;
        let until = now + Duration::minutes(minutes);
        s.suspended_until = Some(until);
        tracing::info!(%until, "kiosk paused by an offline unlock code");
        let mut r = LocalResponse::new(v, LocalResult::Unlocked);
        r.suspended_until = Some(until);
        r
    } else {
        s.failures += 1;
        let wait = mdm_core::unlock::lockout_secs(s.failures, FREE_TRIES);
        if wait > 0 {
            s.locked_until = Some(now + Duration::seconds(wait as i64));
        }
        tracing::warn!(
            failures = s.failures,
            "wrong offline unlock code for the kiosk"
        );
        LocalResponse::new(v, LocalResult::WrongCode)
    };
    if save(dir, &s).is_err() {
        return LocalResponse::new(v, LocalResult::Failed)
            .message("the device can't save the unlock");
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(secret: &[u8]) -> State {
        let tenant = uuid::Uuid::now_v7();
        let mut st: State = serde_json::from_value(serde_json::json!({
            "server": "https://mdm.example",
            "device_id": uuid::Uuid::now_v7(),
            "tenant_id": tenant,
            "credential": "x",
            "trust": mdm_core::envelope::TrustStore::new(tenant, vec![]),
        }))
        .unwrap();
        st.offline_secret = Some(mdm_core::envelope::b64(secret));
        st
    }

    #[test]
    fn right_code_pauses_wrong_codes_lock() {
        let dir = std::env::temp_dir().join(format!("mydm-kiosk-unlock-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let st = state(&[5u8; 32]);
        let now = Utc::now();
        let c = challenge(&dir, &st, 1, now);
        assert_eq!(c.result, LocalResult::Challenge);
        let ch = c.challenge.unwrap();
        let code =
            mdm_core::unlock::unlock_code(&[5u8; 32], &st.device_id.to_string(), "exit_kiosk", &ch);
        // A code for another action doesn't open the kiosk.
        let other =
            mdm_core::unlock::unlock_code(&[5u8; 32], &st.device_id.to_string(), "unenroll", &ch);
        assert_eq!(
            unlock(&dir, &st, 30, &ch, &other, 1, now).result,
            LocalResult::WrongCode
        );
        // The challenge was spent: the right code for it no longer works.
        assert_eq!(
            unlock(&dir, &st, 30, &ch, &code, 1, now).result,
            LocalResult::WrongCode
        );
        let ch = challenge(&dir, &st, 1, now).challenge.unwrap();
        let code =
            mdm_core::unlock::unlock_code(&[5u8; 32], &st.device_id.to_string(), "exit_kiosk", &ch);
        let r = unlock(&dir, &st, 30, &ch, &code, 1, now);
        assert_eq!(r.result, LocalResult::Unlocked);
        assert!(load(&dir).suspended_until.unwrap() > now + Duration::minutes(29));
        // Five wrong tries, then a wait.
        for _ in 0..5 {
            let ch = challenge(&dir, &st, 1, now).challenge.unwrap();
            unlock(&dir, &st, 30, &ch, "00000000", 1, now);
        }
        assert_eq!(challenge(&dir, &st, 1, now).result, LocalResult::Locked);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_challenge_is_refused() {
        let dir = std::env::temp_dir().join(format!("mydm-kiosk-unlock-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let st = state(&[6u8; 32]);
        let then = Utc::now() - Duration::minutes(20);
        let ch = challenge(&dir, &st, 1, then).challenge.unwrap();
        let code =
            mdm_core::unlock::unlock_code(&[6u8; 32], &st.device_id.to_string(), "exit_kiosk", &ch);
        assert_eq!(
            unlock(&dir, &st, 30, &ch, &code, 1, Utc::now()).result,
            LocalResult::WrongCode
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
