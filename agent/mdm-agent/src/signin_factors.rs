// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Second factors at the OS sign-in, the device's part (contract §35;
//! docs/design/identity-sso-and-sign-in-security.md, "Second factors at the OS sign-in", "Lost
//! factors and recovery").
//!
//! The agent keeps the factors of the holders bound to this device in `signin-factors.json`
//! (root/SYSTEM only), with TOTP/HOTP secrets sealed at rest under a key derived from the device's
//! offline secret (ChaCha20-Poly1305, aad = the factor's ID), and checks codes itself, so a sign-in
//! works with no network. Each round it reports usage (HOTP counters, spent recovery codes) and
//! fetches the list again, which replaces what it held. A `reset_signin_factors` command drops
//! factors at once.
//!
//! What a sign-in surface (credential provider tile, `pam_mydm`) asks over the sign-in socket:
//! `factor_status` (is a factor needed for this account here, and which kinds) and
//! `factor_check` (a code: TOTP, HOTP or a recovery code). Wrong factors count per account:
//! 5 in a row lock it for 1 minute, doubling up to an hour (`signin_factor::lock_secs`), counted
//! on the service's monotonic clock like the offline codes. An offline `unlock@1` code with the
//! action `bypass_signin_factor` lets one account in without its factor for 15 minutes.
//!
//! Security keys (contract §35.9): the agent itself talks to the keys plugged in
//! (`crate::fido_hid`, `mdm_core::fido`), so neither the credential provider nor `pam_mydm` touches
//! USB. It holds only each credential's ID and public key and checks the signature and counter
//! (`factor_key`); registering one (`register_key`) makes the credential on the key, then tells the
//! server its public part.

use crate::kiosk_unlock::{Countdown, Mono};
use crate::net::Client;
use crate::state::{write_private, State};
use crate::sys::Sys;
use anyhow::{bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use chrono::{DateTime, Duration, Utc};
use mdm_core::policy::MergedPolicy;
use mdm_core::signin_factor::{
    self as sf, DeviceFactors, FactorConfirm, FactorConfirmed, FactorRemove, FactorStart,
    FactorStarted, FactorUsage, FactorUsed, HotpCounter, Kind, Need, RecoveryHash, Setting,
    Surface,
};
use mdm_core::Platform;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

const FILE: &str = "signin-factors.json";
/// How long an offline bypass code lets the account in without its factor.
pub const BYPASS_SECS: u64 = 15 * 60;

static FILE_LOCK: Mutex<()> = Mutex::new(());

/// A factor as the device holds it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalFactor {
    pub id: Uuid,
    pub kind: Kind,
    #[serde(default)]
    pub label: String,
    /// The TOTP/HOTP secret, sealed (base64url of nonce and ciphertext).
    #[serde(default)]
    pub sealed: Option<String>,
    /// HOTP: the next counter to accept.
    #[serde(default)]
    pub counter: u64,
    /// TOTP: the last step accepted here (a code works once).
    #[serde(default)]
    pub last_step: i64,
    #[serde(default)]
    pub credential_id: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalHolder {
    pub id: Uuid,
    #[serde(default)]
    pub end_user_id: Option<Uuid>,
    #[serde(default)]
    pub display_name: String,
    pub accounts: Vec<String>,
    #[serde(default)]
    pub factors: Vec<LocalFactor>,
    #[serde(default)]
    pub recovery: Vec<RecoveryHash>,
    #[serde(default)]
    pub grace_from: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Failures {
    pub count: u32,
    #[serde(default)]
    pub lock: Option<Countdown>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Book {
    #[serde(default)]
    pub holders: Vec<LocalHolder>,
    /// When `required` first reached this device (the start of everyone's time to add a factor).
    #[serde(default)]
    pub required_since: Option<DateTime<Utc>>,
    /// Wrong factors in a row, by account (lower case).
    #[serde(default)]
    pub failures: BTreeMap<String, Failures>,
    /// Accounts let in without their factor by an offline code, and for how long.
    #[serde(default)]
    pub bypass: BTreeMap<String, Countdown>,
    /// What to report at the next round.
    #[serde(default)]
    pub usage: FactorUsage,
}

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn read(dir: &Path) -> Book {
    std::fs::read(path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn load(dir: &Path) -> Book {
    let _g = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    read(dir)
}

fn update<T>(dir: &Path, f: impl FnOnce(&mut Book) -> T) -> Result<T> {
    let _g = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut b = read(dir);
    let out = f(&mut b);
    write_private(&path(dir), &serde_json::to_vec_pretty(&b)?)?;
    Ok(out)
}

// ---- sealing at rest ----

fn cipher(st: &State) -> Result<ChaCha20Poly1305> {
    let secret = st
        .offline_secret
        .as_deref()
        .and_then(mdm_core::envelope::unb64)
        .context("this device has no offline secret to seal sign-in factors with")?;
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(st.device_id.as_bytes()), &secret);
    let mut key = [0u8; 32];
    hk.expand(b"mydm signin factors v1", &mut key)
        .map_err(|_| anyhow::anyhow!("key derivation"))?;
    Ok(ChaCha20Poly1305::new(Key::from_slice(&key)))
}

fn seal(c: &ChaCha20Poly1305, id: Uuid, secret: &str) -> Result<String> {
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill(&mut nonce);
    let ct = c
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: secret.as_bytes(),
                aad: id.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("sealing"))?;
    let mut out = nonce.to_vec();
    out.extend(ct);
    Ok(mdm_core::envelope::b64(&out))
}

fn open(c: &ChaCha20Poly1305, id: Uuid, sealed: &str) -> Option<String> {
    let raw = mdm_core::envelope::unb64(sealed)?;
    if raw.len() < 12 {
        return None;
    }
    let pt = c
        .decrypt(
            Nonce::from_slice(&raw[..12]),
            Payload {
                msg: &raw[12..],
                aad: id.as_bytes(),
            },
        )
        .ok()?;
    String::from_utf8(pt).ok()
}

// ---- the setting ----

/// The held `desktop.signin_factor@1`, if any.
pub fn setting_of(merged: &MergedPolicy) -> Option<Setting> {
    merged
        .settings
        .iter()
        .find(|m| m.setting.setting_type == sf::SETTING_TYPE)
        .and_then(|m| serde_json::from_value(m.setting.value.clone()).ok())
}

pub fn setting(st: &State, platform: Platform) -> Option<Setting> {
    setting_of(&crate::agent::held_merged(st, platform))
}

/// Note when `required` arrived (grace starts) or left. Called after each round.
pub fn note_setting(dir: &Path, s: Option<&Setting>, now: DateTime<Utc>) -> Result<()> {
    let required = s.is_some_and(|s| s.mode == sf::Mode::Required);
    let b = load(dir);
    if required == b.required_since.is_some() {
        return Ok(());
    }
    update(dir, |b| {
        b.required_since = required.then_some(now);
    })
}

// ---- sync with the server ----

/// Report usage, then fetch the list and replace what is held (keeping the local HOTP counters
/// and TOTP steps when they are ahead). An older server without the routes answers 404: nothing
/// changes.
pub async fn sync(client: &Client, dir: &Path, st: &State) -> Result<()> {
    let usage = load(dir).usage;
    let (nh, nu, nr) = (
        usage.hotp.len(),
        usage.used.len(),
        usage.recovery_used.len(),
    );
    if nh + nu + nr > 0 {
        let r = client.post("/device/v1/factors/usage", &usage).await?;
        if r.status == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        r.ok().context("reporting sign-in factor use")?;
        update(dir, |b| {
            b.usage.hotp.drain(..nh.min(b.usage.hotp.len()));
            b.usage.used.drain(..nu.min(b.usage.used.len()));
            b.usage
                .recovery_used
                .drain(..nr.min(b.usage.recovery_used.len()));
        })?;
    }
    let r = client.get("/device/v1/factors", None).await?;
    if r.status == reqwest::StatusCode::NOT_FOUND {
        return Ok(());
    }
    let list: DeviceFactors = r.ok().context("fetching sign-in factors")?.json()?;
    replace(dir, st, list)
}

/// Replace the held factors with the server's list.
pub fn replace(dir: &Path, st: &State, list: DeviceFactors) -> Result<()> {
    let needs_seal = list
        .holders
        .iter()
        .any(|h| h.factors.iter().any(|f| f.secret.is_some()));
    let c = if needs_seal { Some(cipher(st)?) } else { None };
    update(dir, |b| -> Result<()> {
        let old: BTreeMap<Uuid, LocalFactor> = b
            .holders
            .iter()
            .flat_map(|h| h.factors.iter().cloned())
            .map(|f| (f.id, f))
            .collect();
        let spent: Vec<Uuid> = b.usage.recovery_used.iter().map(|u| u.id).collect();
        let mut holders = vec![];
        for h in list.holders {
            let mut factors = vec![];
            for f in h.factors {
                let prev = old.get(&f.id);
                let sealed = match (&f.secret, &c) {
                    (Some(s), Some(c)) => Some(seal(c, f.id, s)?),
                    _ => None,
                };
                factors.push(LocalFactor {
                    id: f.id,
                    kind: f.kind,
                    label: f.label,
                    sealed,
                    counter: f.counter.max(prev.map_or(0, |p| p.counter)),
                    last_step: prev.map_or(0, |p| p.last_step),
                    credential_id: f.credential_id,
                    public_key: f.public_key,
                });
            }
            holders.push(LocalHolder {
                id: h.id,
                end_user_id: h.end_user_id,
                display_name: h.display_name,
                accounts: h.accounts,
                factors,
                // A code spent here and not reported yet stays spent.
                recovery: h
                    .recovery
                    .into_iter()
                    .filter(|r| !spent.contains(&r.id))
                    .collect(),
                grace_from: h.grace_from,
            });
        }
        b.holders = holders;
        Ok(())
    })?
}

/// The offline secret changed (a code was used offline, contract §27.5): seal the held secrets
/// again under the new key, so sign-ins keep working before the next list arrives.
pub fn reseal(dir: &Path, old: &State, new: &State) -> Result<()> {
    if !load(dir)
        .holders
        .iter()
        .any(|h| h.factors.iter().any(|f| f.sealed.is_some()))
    {
        return Ok(());
    }
    let (from, to) = (cipher(old)?, cipher(new)?);
    update(dir, |b| -> Result<()> {
        for f in b.holders.iter_mut().flat_map(|h| h.factors.iter_mut()) {
            if let Some(s) = &f.sealed {
                // One that can't be opened stays as it is; the next list replaces it.
                if let Some(secret) = open(&from, f.id, s) {
                    f.sealed = Some(seal(&to, f.id, &secret)?);
                }
            }
        }
        Ok(())
    })?
}

/// The command `reset_signin_factors` (contract §35.5): drop the listed factors, or all of the
/// holder's with its recovery codes when `all`.
pub fn reset(dir: &Path, params: &Value) -> Result<String> {
    let holder: Option<Uuid> = params["holder_id"].as_str().and_then(|s| s.parse().ok());
    let ids: Vec<Uuid> = params["factor_ids"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str()?.parse().ok()).collect())
        .unwrap_or_default();
    let all = params["all"].as_bool().unwrap_or(false);
    if holder.is_none() && ids.is_empty() {
        bail!("`holder_id` or `factor_ids` is required");
    }
    update(dir, |b| {
        let mut dropped = 0;
        for h in &mut b.holders {
            let whole = all && Some(h.id) == holder;
            let before = h.factors.len();
            h.factors.retain(|f| !whole && !ids.contains(&f.id));
            dropped += before - h.factors.len();
            if whole || (Some(h.id) == holder && h.factors.is_empty()) {
                h.recovery.clear();
                h.grace_from = Some(crate::clock::now());
            }
        }
        format!("{dropped} sign-in factors removed")
    })
}

// ---- who is asked, and checking a code ----

fn key(account: &str) -> String {
    account.to_lowercase()
}

/// The holder covering `account` here.
pub fn holder_of<'a>(b: &'a Book, account: &str) -> Option<&'a LocalHolder> {
    b.holders
        .iter()
        .find(|h| h.accounts.iter().any(|a| a.eq_ignore_ascii_case(account)))
}

/// Local groups of `account` (only asked when the setting lists groups).
pub fn groups_of(sys: &dyn Sys, account: &str) -> Vec<String> {
    match sys.platform() {
        Platform::Windows => {
            let b64 = base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                account.as_bytes(),
            );
            let ps = format!(
                "$n = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}')); \
                 Get-LocalGroup | Where-Object {{ @(Get-LocalGroupMember -Group $_ -ErrorAction SilentlyContinue | \
                 Where-Object {{ ($_.Name -split '\\\\')[-1] -eq $n }}).Count -gt 0 }} | ForEach-Object {{ $_.Name }}"
            );
            sys.run(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &ps],
            )
            .map(|o| {
                o.stdout
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect()
            })
            .unwrap_or_default()
        }
        _ => sys
            .run("id", &["-Gn", "--", account])
            .ok()
            .filter(|o| o.ok())
            .map(|o| o.stdout.split_whitespace().map(String::from).collect())
            .unwrap_or_default(),
    }
}

/// Whether `account` comes from a directory (signs in through an identity provider) rather
/// than the local account database.
pub fn is_directory_account(sys: &dyn Sys, account: &str) -> bool {
    match sys.platform() {
        Platform::Windows => account.contains('@') || account.contains('\\'),
        _ => {
            let passwd = sys
                .read_string(Path::new("/etc/passwd"))
                .ok()
                .flatten()
                .unwrap_or_default();
            !passwd.lines().any(|l| l.split(':').next() == Some(account))
        }
    }
}

/// Whether `account` is the credential vault's admin account (the break-glass path).
pub fn is_vault_admin(sys: &dyn Sys, merged: &MergedPolicy, account: &str) -> bool {
    merged
        .settings
        .iter()
        .filter(|m| m.setting.setting_type == "desktop.credential_rotation@1")
        .filter_map(|m| {
            m.setting.value["account"]
                .as_str()
                .map(String::from)
                .or(Some("builtin".into()))
        })
        .any(|a| {
            crate::credentials::os_account(sys, &a)
                .is_ok_and(|name| name.eq_ignore_ascii_case(account))
        })
}

/// What `account` must give on `surface` now.
pub fn need_for(
    sys: &dyn Sys,
    dir: &Path,
    merged: &MergedPolicy,
    account: &str,
    surface: Surface,
    now: DateTime<Utc>,
) -> (Need, Vec<Kind>) {
    let Some(s) = setting_of(merged) else {
        return (Need::None, vec![]);
    };
    let b = load(dir);
    let h = holder_of(&b, account);
    let has = h.is_some_and(|h| h.factors.iter().any(|f| f.kind != Kind::Recovery));
    let kinds: Vec<Kind> = h
        .map(|h| {
            let mut k: Vec<Kind> = h.factors.iter().map(|f| f.kind).collect();
            k.sort_by_key(|k| k.as_str());
            k.dedup();
            k
        })
        .unwrap_or_default();
    let groups = if s.accounts == sf::Accounts::Listed && !s.account_groups.is_empty() {
        groups_of(sys, account)
    } else {
        vec![]
    };
    let start = [b.required_since, h.and_then(|h| h.grace_from)]
        .into_iter()
        .flatten()
        .max();
    let grace_ends = start.map(|t| t + Duration::days(i64::from(s.grace_days)));
    let n = sf::need(
        &s,
        surface,
        account,
        &groups,
        is_directory_account(sys, account),
        is_vault_admin(sys, merged, account),
        has,
        grace_ends,
        now,
    );
    // An offline bypass code lets the account in once for a while.
    if n == Need::Factor || n == Need::Register {
        let m = Mono::now();
        if b.bypass.get(&key(account)).is_some_and(|c| c.left(&m) > 0) {
            return (Need::None, kinds);
        }
    }
    (n, kinds)
}

/// The outcome of a code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    Ok,
    Wrong,
    /// Locked for this many more seconds.
    Locked(u64),
    /// Nothing to check against (no factor held here for this account).
    NoFactor,
}

/// Check `code` for `account`: a TOTP or HOTP code of one of its factors, or one of its recovery
/// codes. Counts wrong codes, locks after five, and records use for the next report.
pub fn check(dir: &Path, st: &State, account: &str, code: &str, now: DateTime<Utc>) -> Checked {
    check_at(dir, st, account, code, now, &Mono::now())
}

fn check_at(
    dir: &Path,
    st: &State,
    account: &str,
    code: &str,
    now: DateTime<Utc>,
    m: &Mono,
) -> Checked {
    let c = cipher(st).ok();
    let k = key(account);
    let out = update(dir, |b| {
        if let Some(l) = b.failures.get(&k).and_then(|f| f.lock.as_ref()) {
            let left = l.left(m);
            if left > 0 {
                return Checked::Locked(left);
            }
        }
        let Some(hi) = b
            .holders
            .iter()
            .position(|h| h.accounts.iter().any(|a| a.eq_ignore_ascii_case(account)))
        else {
            return Checked::NoFactor;
        };
        let code = code.trim();
        let mut ok = false;
        {
            let h = &mut b.holders[hi];
            let digits = code.len() == 6 && code.bytes().all(|x| x.is_ascii_digit());
            if digits {
                for f in h.factors.iter_mut() {
                    let secret = match (&f.sealed, &c) {
                        (Some(s), Some(c)) => open(c, f.id, s),
                        _ => None,
                    };
                    let Some(secret) = secret else { continue };
                    match f.kind {
                        Kind::Totp => {
                            if let Some(step) =
                                sf::check_totp(&secret, code, now.timestamp(), f.last_step)
                            {
                                f.last_step = step;
                                ok = true;
                            }
                        }
                        Kind::Hotp => {
                            if let Some(next) = sf::check_hotp(&secret, code, f.counter) {
                                f.counter = next;
                                b.usage.hotp.retain(|u| u.id != f.id);
                                b.usage.hotp.push(HotpCounter {
                                    id: f.id,
                                    counter: next,
                                });
                                ok = true;
                            }
                        }
                        _ => {}
                    }
                    if ok {
                        b.usage.used.retain(|u| u.id != f.id);
                        b.usage.used.push(FactorUsed {
                            id: f.id,
                            at: now,
                            account: account.to_string(),
                        });
                        break;
                    }
                }
            } else if sf::normalize_recovery(code).len() == 8 {
                if let Some(ri) = h
                    .recovery
                    .iter()
                    .position(|r| sf::check_recovery(&r.hash, code))
                {
                    let r = h.recovery.remove(ri);
                    b.usage.recovery_used.push(FactorUsed {
                        id: r.id,
                        at: now,
                        account: account.to_string(),
                    });
                    ok = true;
                }
            }
        }
        if ok {
            b.failures.remove(&k);
            Checked::Ok
        } else {
            let f = b.failures.entry(k).or_default();
            f.count += 1;
            let secs = sf::lock_secs(f.count);
            f.lock = (secs > 0).then(|| Countdown::new(secs, m));
            if secs > 0 {
                Checked::Locked(secs)
            } else {
                Checked::Wrong
            }
        }
    });
    out.unwrap_or(Checked::Wrong)
}

/// How long a person has to touch their security key.
pub const TOUCH: std::time::Duration = std::time::Duration::from_secs(30);

/// The outcome of a security key.
#[derive(Debug)]
pub enum KeyChecked {
    /// With the key's answer when the server gave the challenge (contract §41).
    Ok(Option<mdm_core::device_sso::KeyProof>),
    /// The signature didn't verify or the counter went back (a cloned or broken key): counts as
    /// a wrong factor.
    Wrong,
    Locked(u64),
    /// The account has no security key here.
    NoFactor,
    /// The key couldn't be used (none plugged in, not touched, PIN): not counted.
    Problem(mdm_core::fido::Error),
}

fn b64d(s: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .ok()
}

fn b64e(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// The account's security keys held here: (factor, credential).
fn key_credentials(b: &Book, account: &str) -> Vec<(Uuid, mdm_core::fido::client::Credential)> {
    let Some(h) = holder_of(b, account) else {
        return vec![];
    };
    h.factors
        .iter()
        .filter(|f| f.kind == Kind::SecurityKey)
        .filter_map(|f| {
            Some((
                f.id,
                mdm_core::fido::client::Credential {
                    id: b64d(f.credential_id.as_deref()?)?,
                    public_key: b64d(f.public_key.as_deref()?)?,
                    sign_count: u32::try_from(f.counter).unwrap_or(u32::MAX),
                },
            ))
        })
        .collect()
}

/// Check `account` with a security key among `devices`: a fresh challenge, the signature by one
/// of its credentials checked here, the counter moving forward. Blocks until the key is touched
/// or `touch` passes, so run it off the async threads. The file isn't held meanwhile.
/// `challenge`: the server's, so it can check the same signature for single sign-on; without one
/// the device makes its own.
#[allow(clippy::too_many_arguments)]
pub fn check_key(
    dir: &Path,
    st: &State,
    account: &str,
    pin: Option<&str>,
    require_pin: bool,
    devices: Vec<Box<dyn mdm_core::fido::hid::HidDevice>>,
    touch: std::time::Duration,
    challenge: Option<(Uuid, [u8; 32])>,
    now: DateTime<Utc>,
) -> KeyChecked {
    use mdm_core::fido::{client, Error as E};
    let m = Mono::now();
    let k = key(account);
    let b = load(dir);
    if let Some(l) = b.failures.get(&k).and_then(|f| f.lock.as_ref()) {
        let left = l.left(&m);
        if left > 0 {
            return KeyChecked::Locked(left);
        }
    }
    let creds = key_credentials(&b, account);
    if creds.is_empty() {
        return KeyChecked::NoFactor;
    }
    let list: Vec<client::Credential> = creds.iter().map(|(_, c)| c.clone()).collect();
    let ask = client::Ask {
        pin: pin.filter(|p| !p.is_empty()),
        require_pin,
        touch,
    };
    let rp = mdm_core::fido::rp_id(&st.tenant_id);
    let got = client::assert(devices, &rp, &list, &ask, challenge.map(|c| c.1));
    let out = update(dir, |b| match &got {
        Ok(a) => {
            let id = creds[a.index].0;
            for f in b.holders.iter_mut().flat_map(|h| h.factors.iter_mut()) {
                if f.id == id {
                    f.counter = f.counter.max(u64::from(a.sign_count));
                }
            }
            b.usage.hotp.retain(|u| u.id != id);
            b.usage.hotp.push(HotpCounter {
                id,
                counter: u64::from(a.sign_count),
            });
            b.usage.used.retain(|u| u.id != id);
            b.usage.used.push(FactorUsed {
                id,
                at: now,
                account: account.to_string(),
            });
            b.failures.remove(&k);
            KeyChecked::Ok(challenge.map(|(id, _)| mdm_core::device_sso::KeyProof {
                challenge_id: id,
                credential_id: b64e(&creds[a.index].1.id),
                authenticator_data: b64e(&a.auth_data),
                signature: b64e(&a.signature),
            }))
        }
        Err(E::BadSignature | E::CounterBackwards) => {
            tracing::warn!(error = %got.as_ref().err().map(|e| e.to_string()).unwrap_or_default(),
                "a security key's signature was refused");
            let f = b.failures.entry(k.clone()).or_default();
            f.count += 1;
            let secs = sf::lock_secs(f.count);
            f.lock = (secs > 0).then(|| Countdown::new(secs, &m));
            if secs > 0 {
                KeyChecked::Locked(secs)
            } else {
                KeyChecked::Wrong
            }
        }
        Err(e) => KeyChecked::Problem(e.clone()),
    });
    out.unwrap_or(KeyChecked::Wrong)
}

/// What registering a security key came to.
#[derive(Debug)]
pub enum KeyRegistered {
    /// Active now (with the holder's first factor, its recovery codes).
    Done(FactorConfirmed),
    /// The key couldn't make a credential.
    Problem(mdm_core::fido::Error),
}

/// Register the one security key plugged in for `account` (the tray, after checking the
/// person's password): the key makes a credential for the tenant's relying party, then the
/// server is told its ID and public key and the factor is active at once.
#[allow(clippy::too_many_arguments)]
pub async fn register_key(
    client: &Client,
    dir: &Path,
    st: &State,
    account: &str,
    label: &str,
    pin: Option<String>,
    require_pin: bool,
    devices: Vec<Box<dyn mdm_core::fido::hid::HidDevice>>,
) -> Result<KeyRegistered> {
    use mdm_core::fido::client;
    use sha2::Digest;
    let exclude: Vec<Vec<u8>> = key_credentials(&load(dir), account)
        .into_iter()
        .map(|(_, c)| c.id)
        .collect();
    let rp = mdm_core::fido::rp_id(&st.tenant_id);
    let user_id =
        sha2::Sha256::digest(format!("{}\n{}", st.tenant_id, account.to_lowercase()).as_bytes())
            [..16]
            .to_vec();
    let name = account.to_string();
    let made = tokio::task::spawn_blocking(move || {
        client::register(
            devices,
            &rp,
            &user_id,
            &name,
            &exclude,
            &client::Ask {
                pin: pin.as_deref().filter(|p| !p.is_empty()),
                require_pin,
                touch: TOUCH,
            },
        )
    })
    .await
    .context("the security key thread")?;
    let r = match made {
        Ok(r) => r,
        Err(e) => return Ok(KeyRegistered::Problem(e)),
    };
    let body = FactorStart {
        kind: Some(Kind::SecurityKey),
        account: account.into(),
        label: label.into(),
        serial: None,
        credential_id: Some(b64e(&r.id)),
        public_key: Some(b64e(&r.public_key)),
    };
    let resp = client.post("/device/v1/factors", &body).await?;
    if resp.status == reqwest::StatusCode::NOT_FOUND
        || resp.status == reqwest::StatusCode::BAD_REQUEST
    {
        bail!("the server does not take security keys yet");
    }
    let started: FactorStarted = resp.ok().context("adding a security key")?.json()?;
    if started.kind != Kind::SecurityKey {
        bail!("the server does not take security keys yet");
    }
    match register_confirm(client, dir, st, started.id, account, "").await? {
        Confirmed::Done(d) => Ok(KeyRegistered::Done(d)),
        Confirmed::WrongCode => bail!("the server refused the security key"),
    }
}

/// Save what is left of factor lockouts and bypasses (the service calls it every minute, beside
/// [`crate::kiosk_unlock::tick`]). A countdown made in an earlier run of the service only counts
/// down again once it is saved in this one, so without this a lock or a bypass would never end
/// after a restart.
pub fn tick(dir: &Path) {
    tick_at(dir, &Mono::now())
}

fn tick_at(dir: &Path, m: &Mono) {
    if !path(dir).exists() {
        return;
    }
    let _ = update(dir, |b| {
        for f in b.failures.values_mut() {
            if let Some(l) = f.lock.as_mut() {
                l.tick(m);
                if l.remaining_secs == 0 {
                    // The count stays: the next wrong code locks again, for longer.
                    f.lock = None;
                }
            }
        }
        b.bypass.retain(|_, c| {
            c.tick(m);
            c.remaining_secs > 0
        });
    });
}

/// An offline `bypass_signin_factor` code was accepted for `account`.
pub fn grant_bypass(dir: &Path, account: &str) -> Result<()> {
    let m = Mono::now();
    update(dir, |b| {
        b.bypass
            .insert(key(account), Countdown::new(BYPASS_SECS, &m));
        b.failures.remove(&key(account));
    })
}

/// Whether the held policy turns factors on (for the offline code actions).
pub fn enabled(merged: &MergedPolicy) -> bool {
    setting_of(merged).is_some_and(|s| matches!(s.mode, sf::Mode::Optional | sf::Mode::Required))
}

// ---- the tray (agent_local@1, contract §35.7) ----

/// The account name the factors use for the socket's caller: Windows local accounts without the
/// computer's name (`PC\ana` -> `ana`, as the sign-in screen names them), domain and Entra
/// accounts as they are; Linux and FreeBSD names as they are.
pub fn factor_account(platform: Platform, caller: &str, computer: &str) -> String {
    if platform == Platform::Windows {
        if let Some((d, u)) = caller.split_once('\\') {
            if d == "." || d.eq_ignore_ascii_case(computer) {
                return u.to_string();
            }
        }
    }
    caller.to_string()
}

/// The caller's own factors, for the tray (never a secret or a code).
pub fn my_factors(
    sys: &dyn Sys,
    dir: &Path,
    merged: &MergedPolicy,
    account: &str,
    now: DateTime<Utc>,
) -> sf::MyFactors {
    let s = setting_of(merged);
    let (need, _) = need_for(sys, dir, merged, account, Surface::Console, now);
    let b = load(dir);
    let h = holder_of(&b, account);
    let register_by = s.as_ref().and_then(|s| {
        if s.mode != sf::Mode::Required {
            return None;
        }
        [b.required_since, h.and_then(|h| h.grace_from)]
            .into_iter()
            .flatten()
            .max()
            .map(|t| t + Duration::days(i64::from(s.grace_days)))
    });
    sf::MyFactors {
        account: account.to_string(),
        mode: s.as_ref().map_or(sf::Mode::Off, |s| s.mode),
        need,
        allowed: s.as_ref().map(|s| s.factors.clone()).unwrap_or_default(),
        factors: h
            .map(|h| {
                h.factors
                    .iter()
                    .map(|f| sf::MyFactor {
                        id: f.id,
                        kind: f.kind,
                        label: f.label.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        recovery_codes_left: h.map_or(0, |h| h.recovery.len() as u32),
        register_by: if h.is_some_and(|h| !h.factors.is_empty()) {
            None
        } else {
            register_by
        },
    }
}

/// Where PAM's own password checker lives (Linux): it reads the password on standard input.
const CHKPWD: &[&str] = &["/usr/sbin/unix_chkpwd", "/sbin/unix_chkpwd"];

/// Whether `password` is `account`'s own password: `LogonUserW` on Windows, PAM's
/// `unix_chkpwd` on Linux (the password goes on standard input, never as an argument). Wrong
/// passwords count like wrong codes: 5 in a row lock the tray's factor changes for a minute,
/// doubling up to an hour.
pub fn password_ok(dir: &Path, sys: &dyn Sys, account: &str, password: &str) -> Result<(), String> {
    password_ok_at(dir, sys, account, password, &Mono::now())
}

fn password_ok_at(
    dir: &Path,
    sys: &dyn Sys,
    account: &str,
    password: &str,
    m: &Mono,
) -> Result<(), String> {
    let k = format!("password:{}", key(account));
    if let Some(left) = load(dir)
        .failures
        .get(&k)
        .and_then(|f| f.lock.as_ref())
        .map(|l| l.left(m))
        .filter(|l| *l > 0)
    {
        return Err(format!(
            "too many wrong passwords; try again in {} minutes",
            left.div_ceil(60).max(1)
        ));
    }
    if password.is_empty() || password.len() > 1024 {
        return Err("type your password".into());
    }
    let ok = match sys.platform() {
        Platform::Windows => sys
            .logon_check(account, password)
            .map_err(|e| format!("the password can't be checked: {e}"))?,
        Platform::Linux => {
            let Some(chk) = CHKPWD.iter().find(|p| sys.exists(Path::new(p))) else {
                return Err("the password can't be checked on this device (no unix_chkpwd)".into());
            };
            let mut input = password.as_bytes().to_vec();
            input.push(0);
            let o = sys
                .run_input(chk, &[account, "nonull"], &input)
                .map_err(|e| format!("the password can't be checked: {e}"))?;
            input.iter_mut().for_each(|b| *b = 0);
            o.ok()
        }
        _ => return Err("the password can't be checked on this device".into()),
    };
    update(dir, |b| {
        if ok {
            b.failures.remove(&k);
        } else {
            let f = b.failures.entry(k.clone()).or_default();
            f.count += 1;
            let secs = sf::lock_secs(f.count);
            f.lock = (secs > 0).then(|| Countdown::new(secs, m));
        }
    })
    .map_err(|e| format!("{e:#}"))?;
    if ok {
        Ok(())
    } else {
        Err("wrong password".into())
    }
}

/// Start registering a factor for `account` (the tray, after checking the person's password):
/// the server makes the secret and holds it pending for 5 minutes. The answer carries the secret
/// for the QR code; it is never written to disk or logged here. With `serial`, a hardware token an
/// admin assigned to the device's user (contract §35.8): `None` when the server knows no free
/// token of that serial for the account.
pub async fn register_start(
    client: &Client,
    account: &str,
    kind: Kind,
    label: &str,
    serial: Option<&str>,
) -> Result<Option<FactorStarted>> {
    let body = FactorStart {
        kind: Some(kind),
        account: account.into(),
        label: label.into(),
        serial: serial.map(str::to_string),
        credential_id: None,
        public_key: None,
    };
    let r = client.post("/device/v1/factors", &body).await?;
    if r.status == reqwest::StatusCode::NOT_FOUND {
        bail!("the server does not offer sign-in factors yet");
    }
    if serial.is_some() && r.status == reqwest::StatusCode::FORBIDDEN {
        return Ok(None);
    }
    let started: FactorStarted = r.ok().context("starting a sign-in factor")?.json()?;
    if serial.is_some() && !started.is_token() {
        // An older server ignored the serial and made an authenticator app: never show that as
        // the token; the pending entry expires by itself.
        bail!("the server does not offer hardware tokens yet");
    }
    Ok(Some(started))
}

/// What confirming a registration came to.
#[derive(Debug)]
pub enum Confirmed {
    /// Active now; with the holder's first factor, its recovery codes (shown once, never kept).
    Done(FactorConfirmed),
    /// The code did not match the secret.
    WrongCode,
}

/// Confirm a registration with a code from the person's app, then fetch the list again so the new
/// factor is checked at the next sign-in, even offline.
pub async fn register_confirm(
    client: &Client,
    dir: &Path,
    st: &State,
    id: Uuid,
    account: &str,
    code: &str,
) -> Result<Confirmed> {
    let body = FactorConfirm {
        account: account.into(),
        code: code.trim().into(),
    };
    let r = client
        .post(&format!("/device/v1/factors/{id}/confirm"), &body)
        .await?;
    if r.status == reqwest::StatusCode::FORBIDDEN {
        return Ok(Confirmed::WrongCode);
    }
    let done: FactorConfirmed = r.ok().context("confirming a sign-in factor")?.json()?;
    sync(client, dir, st).await?;
    Ok(Confirmed::Done(done))
}

/// Remove one of the account's own factors (the tray, after checking the person's password), then
/// fetch the list again.
pub async fn unregister(
    client: &Client,
    dir: &Path,
    st: &State,
    id: Uuid,
    account: &str,
) -> Result<()> {
    let body = FactorRemove {
        account: account.into(),
    };
    client
        .send(
            reqwest::Method::DELETE,
            &format!("/device/v1/factors/{id}"),
            Some(&body),
            None,
        )
        .await?
        .ok()
        .context("removing a sign-in factor")?;
    sync(client, dir, st).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::signin_factor::{DeviceFactor, Holder};

    struct Tmp(PathBuf);
    impl Tmp {
        fn new() -> Tmp {
            let d = std::env::temp_dir().join(format!("mydm-factors-{}", Uuid::now_v7()));
            std::fs::create_dir_all(&d).unwrap();
            Tmp(d)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn state() -> State {
        let tenant = Uuid::now_v7();
        let mut st: State = serde_json::from_value(serde_json::json!({
            "server": "https://mdm.example",
            "device_id": Uuid::now_v7(),
            "tenant_id": tenant,
            "credential": "x",
            "trust": mdm_core::envelope::TrustStore::new(tenant, vec![]),
        }))
        .unwrap();
        st.offline_secret = Some(mdm_core::envelope::b64(&[7u8; 32]));
        st
    }

    fn list(totp: &str, hotp: &str, recovery: Vec<String>) -> DeviceFactors {
        let f = |kind, secret: &str| DeviceFactor {
            id: Uuid::now_v7(),
            kind,
            label: String::new(),
            secret: Some(secret.into()),
            counter: 0,
            credential_id: None,
            public_key: None,
            created_at: crate::clock::now(),
        };
        DeviceFactors {
            holders: vec![Holder {
                id: Uuid::now_v7(),
                end_user_id: None,
                display_name: "Ana".into(),
                accounts: vec!["ana".into()],
                factors: vec![f(Kind::Totp, totp), f(Kind::Hotp, hotp)],
                recovery: recovery
                    .into_iter()
                    .map(|h| RecoveryHash {
                        id: Uuid::now_v7(),
                        hash: h,
                    })
                    .collect(),
                grace_from: None,
            }],
        }
    }

    #[test]
    fn codes_are_checked_offline_once_and_lock_after_five() {
        let dir = Tmp::new();
        let st = state();
        let totp = mdm_core::otp::base32_encode(b"12345678901234567890");
        let hotp = mdm_core::otp::base32_encode(b"abcdefghijabcdefghij");
        let (codes, hashes) = sf::new_recovery_codes();
        replace(dir.path(), &st, list(&totp, &hotp, hashes)).unwrap();
        let raw = std::fs::read_to_string(dir.path().join(FILE)).unwrap();
        assert!(
            !raw.contains(&totp) && !raw.contains(&hotp),
            "secrets sealed at rest"
        );

        let now = crate::clock::now();
        let t = mdm_core::otp::hotp(b"12345678901234567890", (now.timestamp() / 30) as u64, 6);
        let m = Mono::now();
        assert_eq!(check_at(dir.path(), &st, "ANA", &t, now, &m), Checked::Ok);
        assert_eq!(
            check_at(dir.path(), &st, "ana", &t, now, &m),
            Checked::Wrong,
            "a TOTP code works once"
        );
        let h0 = mdm_core::otp::hotp(b"abcdefghijabcdefghij", 0, 6);
        assert_eq!(check_at(dir.path(), &st, "ana", &h0, now, &m), Checked::Ok);
        assert_eq!(
            check_at(dir.path(), &st, "ana", &codes[3], now, &m),
            Checked::Ok
        );
        assert_eq!(
            check_at(dir.path(), &st, "ana", &codes[3], now, &m),
            Checked::Wrong
        );
        let b = load(dir.path());
        assert_eq!(b.usage.recovery_used.len(), 1);
        assert_eq!(b.usage.hotp[0].counter, 1);
        assert_eq!(b.usage.used.len(), 2);
        assert_eq!(
            check_at(dir.path(), &st, "bob", "123456", now, &m),
            Checked::NoFactor
        );

        // One wrong so far (the spent recovery code); three more, then the fifth locks.
        for i in 0..3 {
            let c = format!("00000{i}");
            assert_eq!(
                check_at(dir.path(), &st, "ana", &c, now, &m),
                Checked::Wrong
            );
        }
        assert_eq!(
            check_at(dir.path(), &st, "ana", "000009", now, &m),
            Checked::Locked(60)
        );
        let t2 = mdm_core::otp::hotp(
            b"12345678901234567890",
            (now.timestamp() / 30 + 1) as u64,
            6,
        );
        assert!(matches!(
            check_at(dir.path(), &st, "ana", &t2, now, &m),
            Checked::Locked(_)
        ));
        // In another run of the service the lock carries on, never shorter.
        let later = Mono {
            run: "other".into(),
            secs: 0,
        };
        assert!(matches!(
            check_at(dir.path(), &st, "ana", &t2, now, &later),
            Checked::Locked(60)
        ));
        // Saved in that run, it counts down there and ends.
        tick_at(dir.path(), &later);
        let after = Mono {
            run: "other".into(),
            secs: 61,
        };
        tick_at(dir.path(), &after);
        assert!(load(dir.path()).failures["ana"].lock.is_none());
        assert!(matches!(
            check_at(dir.path(), &st, "ana", &t2, now, &after),
            Checked::Ok | Checked::Wrong
        ));

        // The next list keeps the local counter and the spent recovery code.
        let mut again = list(&totp, &hotp, vec![]);
        again.holders[0].factors[1].id = load(dir.path()).holders[0].factors[1].id;
        replace(dir.path(), &st, again).unwrap();
        assert_eq!(load(dir.path()).holders[0].factors[1].counter, 1);
    }

    #[test]
    fn reset_drops_factors_and_codes() {
        let dir = Tmp::new();
        let st = state();
        let totp = mdm_core::otp::base32_encode(b"12345678901234567890");
        let (_, hashes) = sf::new_recovery_codes();
        replace(dir.path(), &st, list(&totp, &totp, hashes)).unwrap();
        let b = load(dir.path());
        let h = &b.holders[0];
        let one = h.factors[0].id;
        reset(
            dir.path(),
            &serde_json::json!({"holder_id": h.id, "factor_ids": [one]}),
        )
        .unwrap();
        let b = load(dir.path());
        assert_eq!(b.holders[0].factors.len(), 1);
        assert_eq!(
            b.holders[0].recovery.len(),
            10,
            "codes stay while a factor is left"
        );
        reset(
            dir.path(),
            &serde_json::json!({"holder_id": h.id, "all": true}),
        )
        .unwrap();
        let b = load(dir.path());
        assert!(b.holders[0].factors.is_empty() && b.holders[0].recovery.is_empty());
        assert!(b.holders[0].grace_from.is_some());
        assert!(reset(dir.path(), &serde_json::json!({})).is_err());
    }
}
