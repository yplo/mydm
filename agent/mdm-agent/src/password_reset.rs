// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Remote password reset on Windows and Linux (docs/design/remote-unlock-and-password-reset.md;
//! docs/contracts/v1.md §40).
//!
//! The device has an X25519 **seal key** of its own (`reset-key.json`, readable by the service
//! only); its public half travels in the inventory section `local_accounts`. A `reset_password`
//! command carries the temporary password sealed to it. The agent opens it in memory, checks the
//! account itself (local, enabled, not the vault's or a kiosk's, an administrator only when the
//! signed command says so), sets it through the OS, unlocks the account and makes a change due at
//! the next sign-in. The password is never written to a file, a log or a command line.
//!
//! `password-resets.json` remembers which accounts hold a temporary password (never which) and
//! for how long: when the person chose their own, the "password never expires" mark is put back;
//! when the time runs out first, the password is replaced by one nobody knows. Either is reported.

use crate::kiosk_unlock::{Countdown, Mono};
use crate::net::Client;
use crate::state::{write_private, State};
use crate::sys::{PasswordChange, Sys};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use mdm_core::password_reset::{self as pr, LocalAccount, Outcome, Params, ReportItem, SealKey};
use mdm_core::policy::{Command, CommandStatus, MergedPolicy};
use mdm_core::{vault, Platform};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use uuid::Uuid;

static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// ---- the seal key ----

#[derive(Serialize, Deserialize, Clone)]
struct Key {
    kid: String,
    /// base64url; the file is private to the service.
    secret: String,
    created_at: DateTime<Utc>,
    #[serde(default)]
    retired_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, Deserialize, Default)]
struct Keys {
    /// Newest first; only the first is offered to the server.
    keys: Vec<Key>,
}

fn keys_path(dir: &Path) -> PathBuf {
    dir.join("reset-key.json")
}

fn load_keys(dir: &Path) -> Keys {
    std::fs::read(keys_path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn secret_of(k: &Key) -> Option<[u8; 32]> {
    mdm_core::envelope::unb64(&k.secret)?.try_into().ok()
}

/// The key to offer now: made on first use, replaced when `rotate` or too old. Replaced keys
/// stay until no command sealed to them can still be valid.
fn seal_key(dir: &Path, now: DateTime<Utc>, rotate: bool) -> Result<SealKey> {
    let mut k = load_keys(dir);
    let n = k.keys.len();
    k.keys.retain(|k| {
        secret_of(k).is_some()
            && k.retired_at
                .is_none_or(|t| now < t + Duration::days(pr::KEEP_KEY_DAYS))
    });
    let stale = k.keys.first().is_none_or(|k| {
        k.retired_at.is_some() || now - k.created_at > Duration::days(pr::KEY_MAX_DAYS)
    });
    if stale || rotate {
        for old in k.keys.iter_mut() {
            old.retired_at.get_or_insert(now);
        }
        let mut secret = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
        k.keys.insert(
            0,
            Key {
                kid: SealKey::of(&secret).kid,
                secret: mdm_core::envelope::b64(&secret),
                created_at: now,
                retired_at: None,
            },
        );
    }
    if stale || rotate || k.keys.len() != n {
        write_private(&keys_path(dir), &serde_json::to_vec(&k)?)?;
    }
    let secret = k.keys.first().and_then(secret_of).context("no seal key")?;
    Ok(SealKey::of(&secret))
}

// ---- the device's accounts ----

/// Names in a colon file's line, and the fields of `/etc/shadow` that matter here.
struct Shadow {
    hash: String,
    last_change: Option<i64>,
    expires: Option<i64>,
    min_days: i64,
}

fn shadow(sys: &dyn Sys, name: &str) -> Option<Shadow> {
    let text = sys.read_string(Path::new("/etc/shadow")).ok()??;
    let l = text
        .lines()
        .find(|l| l.split(':').next() == Some(name))?
        .to_string();
    let f: Vec<&str> = l.split(':').collect();
    let n = |i: usize| f.get(i).and_then(|v| v.parse().ok());
    Some(Shadow {
        hash: f.get(1).unwrap_or(&"").to_string(),
        last_change: n(2),
        min_days: n(3).unwrap_or(0),
        expires: n(7),
    })
}

/// Accounts of people on this device, as they are now. `None`: not a platform with resets, or the
/// accounts aren't the device's own (a domain controller).
pub fn accounts(
    sys: &dyn Sys,
    dir: &Path,
    merged: &MergedPolicy,
    applied: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Option<Vec<LocalAccount>> {
    let windows = sys.platform() == Platform::Windows;
    let same = |a: &str, b: &str| {
        if windows {
            a.to_lowercase() == b.to_lowercase()
        } else {
            a == b
        }
    };
    let mut out = match sys.platform() {
        Platform::Windows => windows_accounts(sys)?,
        Platform::Linux => linux_accounts(sys)?,
        _ => return None,
    };
    // The built-in Administrator under whatever name it has.
    let builtin = windows
        .then(|| sys.local_users().ok())
        .flatten()
        .and_then(|u| u.into_iter().find(|u| u.rid == 500))
        .map(|u| u.name);
    let vault: Vec<String> = crate::credentials::configs(merged)
        .iter()
        .map(|c| match c.account.as_str() {
            // Root isn't among the accounts of people.
            "builtin" => builtin.clone().unwrap_or_default(),
            a => a.to_string(),
        })
        .collect();
    let kiosks: Vec<&str> = applied
        .iter()
        .filter(|(k, _)| k.starts_with("windows.kiosk") || k.starts_with("linux.kiosk"))
        .filter_map(|(_, v)| v["account"].as_str())
        .collect();
    let made = crate::signin::load_accounts(dir);
    for a in &mut out {
        a.vault = vault.iter().any(|v| same(v, &a.name));
        a.kiosk = kiosks.iter().any(|k| same(k, &a.name))
            || (windows && a.name.to_lowercase().starts_with("kioskuser"));
        if a.source == "local" && made.iter().any(|m| same(&m.account, &a.name)) {
            a.source = "mydm".into();
        }
    }
    out.truncate(pr::MAX_ACCOUNTS);
    Some(out)
}

fn windows_accounts(sys: &dyn Sys) -> Option<Vec<LocalAccount>> {
    // A domain controller's accounts are the domain's.
    let product = sys.reg_get(
        r"HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions",
        "ProductType",
    );
    if matches!(product, Ok(Some(crate::sys::RegValue::String(s))) if s.eq_ignore_ascii_case("LanmanNT"))
    {
        return None;
    }
    let mut v: Vec<LocalAccount> = sys
        .local_users()
        .ok()?
        .into_iter()
        // Guest, the default account and Windows' own sandbox account.
        .filter(|u| !(501..=504).contains(&u.rid))
        .map(|u| LocalAccount {
            source: if u.microsoft { "microsoft" } else { "local" }.into(),
            name: u.name,
            full_name: u.full_name,
            admin: u.admin,
            enabled: !u.disabled,
            password: true,
            can_change: !u.cannot_change,
            must_change: u.must_change,
            vault: false,
            kiosk: false,
            builtin: u.rid == 500,
        })
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    Some(v)
}

fn linux_accounts(sys: &dyn Sys) -> Option<Vec<LocalAccount>> {
    let passwd = sys.read_string(Path::new("/etc/passwd")).ok()??;
    let today = Utc::now().timestamp() / 86400;
    let mut v = vec![];
    for l in passwd.lines() {
        let f: Vec<&str> = l.split(':').collect();
        let Some(uid) = f.get(2).and_then(|u| u.parse::<u32>().ok()) else {
            continue;
        };
        if f.len() < 7 || !(1000..60000).contains(&uid) || v.len() >= pr::MAX_ACCOUNTS {
            continue;
        }
        let s = shadow(sys, f[0]);
        let shell = f[6].trim();
        let account = mdm_core::admin_access::Account {
            id: format!("uid:{uid}"),
            name: f[0].into(),
        };
        v.push(LocalAccount {
            name: f[0].into(),
            full_name: f[4]
                .split(',')
                .next()
                .map(str::trim)
                .filter(|n| !n.is_empty() && *n != f[0])
                .map(String::from),
            source: "local".into(),
            // Not knowing is treated as an administrator: a second admin then looks at it.
            admin: crate::admin_access::already_admin(sys, &account).unwrap_or(true),
            enabled: !shell.ends_with("/nologin")
                && !shell.ends_with("/false")
                && !s
                    .as_ref()
                    .and_then(|s| s.expires)
                    .is_some_and(|d| d >= 0 && d <= today),
            password: s
                .as_ref()
                .is_some_and(|s| !s.hash.is_empty() && !s.hash.starts_with(['!', '*'])),
            // A minimum age doesn't stop a change that is due (last change day 0).
            can_change: s.as_ref().is_some_and(|s| s.min_days < 99999),
            must_change: s.is_some_and(|s| s.last_change == Some(0)),
            vault: false,
            kiosk: false,
            builtin: false,
        });
    }
    v.sort_by(|a: &LocalAccount, b| a.name.cmp(&b.name));
    Some(v)
}

/// How often a round looks between inventories whether the local accounts changed: when they
/// did, the section `local_accounts` goes to the server alone.
pub const ACCOUNTS_CHECK_SECS: i64 = 10 * 60;

/// Whether a round should look at the local accounts now (never looked: yes; a clock set back:
/// yes).
pub fn accounts_check_due(last: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    last.is_none_or(|t| t > now || (now - t).num_seconds() >= ACCOUNTS_CHECK_SECS)
}

/// Add the section `local_accounts` to a round's inventory.
pub fn add_inventory(
    all: &mut std::collections::BTreeMap<String, serde_json::Value>,
    sys: &dyn Sys,
    dir: &Path,
    st: &State,
) {
    let merged = crate::agent::held_merged(st, sys.platform());
    let Some(accounts) = accounts(sys, dir, &merged, &st.applied) else {
        return;
    };
    let _l = lock();
    let key = seal_key(dir, crate::clock::now(), false)
        .inspect_err(|e| tracing::warn!(error = %format!("{e:#}"), "no key for password resets"))
        .ok();
    let s = pr::Section {
        seal_key: key,
        accounts,
    };
    if let Ok(v) = serde_json::to_value(s) {
        all.insert(pr::SECTION.into(), v);
    }
}

// ---- temporary passwords under way ----

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Temporary {
    reset_id: Uuid,
    account: String,
    /// Windows: the account had "password never expires", put back after the change.
    #[serde(default)]
    never_expires: bool,
    left: Countdown,
    until: DateTime<Utc>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Book {
    #[serde(default)]
    temporary: Vec<Temporary>,
    /// For the next report.
    #[serde(default)]
    outcomes: Vec<ReportItem>,
}

pub fn book_path(dir: &Path) -> PathBuf {
    dir.join("password-resets.json")
}

fn load(dir: &Path) -> Book {
    std::fs::read(book_path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, b: &Book) -> Result<()> {
    write_private(&book_path(dir), &serde_json::to_vec_pretty(b)?)
}

/// After an unenroll: nothing of this stays.
pub fn clear(dir: &Path) {
    let _l = lock();
    for p in [book_path(dir), keys_path(dir)] {
        let _ = std::fs::remove_file(p);
    }
}

/// Set `password` on `account` and make a change due at the next sign-in.
fn set(sys: &dyn Sys, account: &str, password: &str) -> Result<()> {
    if sys.platform() == Platform::Windows {
        return sys
            .change_local_password(
                account,
                &PasswordChange {
                    password: Some(password),
                    // Windows ignores "must change" on a password that never expires.
                    never_expires: Some(false),
                    must_change: Some(true),
                    unlock: true,
                    enabled: None,
                },
            )
            .context("Windows refused the new password");
    }
    let o = sys.run_input(
        "chpasswd",
        &[],
        format!("{account}:{password}\n").as_bytes(),
    )?;
    if !o.ok() {
        bail!("chpasswd failed ({})", o.code);
    }
    // BusyBox systems have no chage, but some have passwd -e.
    let due = [("chage", ["-d", "0"].as_slice()), ("passwd", &["-e"])]
        .into_iter()
        .any(|(tool, args)| {
            let args: Vec<&str> = args.iter().copied().chain(Some(account)).collect();
            sys.run(tool, &args).is_ok_and(|o| o.ok())
        });
    if !due {
        // Never leave a password an admin knows without its end: nobody knows this one.
        let random = vault::generate_password(64, true);
        let _ = sys.run_input("chpasswd", &[], format!("{account}:{random}\n").as_bytes());
        bail!("this system can't make a password change due (no chage); the password was replaced by a random one");
    }
    // Failed sign-ins lock the account out where pam_faillock is used; elsewhere there is nothing
    // to unlock.
    let _ = sys.run("faillock", &["--user", account, "--reset"]);
    Ok(())
}

/// Carry out `reset_password`.
pub fn command(sys: &dyn Sys, dir: &Path, st: &State, c: &Command) -> (CommandStatus, String) {
    if !matches!(sys.platform(), Platform::Windows | Platform::Linux) {
        return (
            CommandStatus::Unsupported,
            "passwords can't be reset on this platform yet".into(),
        );
    }
    match reset(sys, dir, st, c) {
        Ok(m) => (CommandStatus::Done, m),
        Err(e) => (CommandStatus::Failed, format!("{e:#}")),
    }
}

fn reset(sys: &dyn Sys, dir: &Path, st: &State, c: &Command) -> Result<String> {
    let p: Params =
        serde_json::from_value(c.params.clone()).map_err(|_| anyhow::anyhow!("bad parameters"))?;
    if !pr::valid_name(&p.account) {
        bail!("`account` is not a local account name");
    }
    // The account as it is now, not as the server last saw it.
    let merged = crate::agent::held_merged(st, sys.platform());
    let a = accounts(sys, dir, &merged, &st.applied)
        .context("this device's accounts can't be read")?
        .into_iter()
        .find(|a| a.name == p.account)
        .with_context(|| format!("there is no local account `{}`", p.account))?;
    if let Err(r) = pr::check(&a, p.allow_admin) {
        bail!("`{}` was not reset: {}", a.name, r.text());
    }
    let never_expires = sys.platform() == Platform::Windows
        && sys
            .local_users()?
            .iter()
            .any(|u| u.name == a.name && u.never_expires);
    let _l = lock();
    let secret = load_keys(dir)
        .keys
        .iter()
        .find(|k| k.kid == p.sealed.kid)
        .and_then(secret_of)
        .context("the password is sealed to a key this device no longer has; reset it again")?;
    let aad = pr::aad(c.tenant_id, c.device_id, p.reset_id, &p.account);
    let password = vault::open(&secret, &p.sealed, &aad)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| s.len() >= vault::MIN_LENGTH && !s.chars().any(char::is_control))
        .context("the sealed password can't be opened")?;
    let now = crate::clock::now();
    let hours = p.valid_hours.clamp(1, pr::MAX_VALID_HOURS);
    let mut b = load(dir);
    let before = serde_json::to_vec_pretty(&b)?;
    // A second reset before the first was used: the mark to put back is the first one's.
    let kept = b
        .temporary
        .iter()
        .any(|t| t.account == a.name && t.never_expires);
    b.temporary.retain(|t| t.account != a.name);
    b.temporary.push(Temporary {
        reset_id: p.reset_id,
        account: a.name.clone(),
        never_expires: never_expires || kept,
        left: Countdown::new(u64::from(hours) * 3600, &Mono::now()),
        until: now + Duration::hours(i64::from(hours)),
    });
    // Written down first: a temporary password never exists without its end.
    save(dir, &b).context("the end of the temporary password could not be saved")?;
    if let Err(e) = set(sys, &a.name, &password) {
        let _ = write_private(&book_path(dir), &before);
        return Err(e);
    }
    drop(password);
    // Used once: the next reset is sealed to a new key.
    if let Err(e) = seal_key(dir, now, true) {
        tracing::warn!(error = %format!("{e:#}"), "keeping the password reset key");
    }
    tell(sys, dir, &a.name, now);
    Ok(format!(
        "temporary password set for `{}`; it must be changed at the next sign-in within {hours} hours",
        a.name
    ))
}

/// Tell the person, where they are signed in: the tray of that account shows it as a notification,
/// or the agent delivers it to that account itself (contract §60). Best effort.
fn tell(sys: &dyn Sys, dir: &Path, account: &str, now: DateTime<Utc>) {
    let text = format!(
        "IT reset the password of the account {account} on this computer. If you didn't ask for this, contact IT."
    );
    let id = format!("pwreset:{account}:{}", now.timestamp());
    let _ = crate::user_messages::deliver(
        sys,
        dir,
        &id,
        "Your password was reset",
        &text,
        Some(account),
        now,
    );
}

/// Whether a password change is still due for `account`; `None` when the account is gone.
fn still_due(sys: &dyn Sys, account: &str) -> Result<Option<bool>> {
    if sys.platform() == Platform::Windows {
        return Ok(sys
            .local_users()?
            .iter()
            .find(|u| u.name == account)
            .map(|u| u.must_change));
    }
    sys.read_string(Path::new("/etc/shadow"))?
        .context("no /etc/shadow")?;
    Ok(shadow(sys, account).map(|s| s.last_change == Some(0)))
}

/// Every minute: has the person chosen a password, or did the time run out? True when there is
/// something to report.
pub fn tick(dir: &Path, sys: &dyn Sys) -> bool {
    tick_at(dir, sys, &Mono::now(), crate::clock::now())
}

fn tick_at(dir: &Path, sys: &dyn Sys, m: &Mono, now: DateTime<Utc>) -> bool {
    if !book_path(dir).exists() {
        return false;
    }
    let _l = lock();
    let mut b = load(dir);
    if b.temporary.is_empty() {
        return false;
    }
    let before = b.outcomes.len();
    let mut keep = vec![];
    for mut t in std::mem::take(&mut b.temporary) {
        let outcome = match still_due(sys, &t.account) {
            // Unreadable right now: look again in a minute.
            Err(_) => None,
            Ok(Some(true)) if t.left.left(m) > 0 && now < t.until => None,
            Ok(Some(true)) => match expire(sys, &t) {
                Ok(()) => Some(Outcome::Expired),
                Err(e) => {
                    tracing::warn!(account = %t.account, error = %format!("{e:#}"), "ending a temporary password failed; trying again");
                    None
                }
            },
            Ok(Some(false)) => {
                if t.never_expires {
                    let _ = sys.change_local_password(
                        &t.account,
                        &PasswordChange {
                            never_expires: Some(true),
                            ..Default::default()
                        },
                    );
                }
                Some(Outcome::Changed)
            }
            // The account was deleted: its temporary password is gone with it.
            Ok(None) => Some(Outcome::Expired),
        };
        match outcome {
            Some(outcome) => b.outcomes.push(ReportItem {
                reset_id: t.reset_id,
                outcome,
                at: now,
            }),
            None => {
                t.left.tick(m);
                keep.push(t);
            }
        }
    }
    b.temporary = keep;
    if let Err(e) = save(dir, &b) {
        tracing::warn!(error = %format!("{e:#}"), "saving the password resets");
    }
    b.outcomes.len() > before
}

/// Replace the temporary password by one nobody knows; the change stays due.
fn expire(sys: &dyn Sys, t: &Temporary) -> Result<()> {
    let random = vault::generate_password(64, true);
    if sys.platform() == Platform::Windows {
        sys.change_local_password(
            &t.account,
            &PasswordChange {
                password: Some(&random),
                never_expires: Some(t.never_expires),
                must_change: Some(!t.never_expires),
                unlock: false,
                enabled: None,
            },
        )?;
        return Ok(());
    }
    set(sys, &t.account, &random)
}

/// Report what became of temporary passwords.
pub async fn sync(client: &Client, dir: &Path) -> Result<()> {
    let items = {
        let _l = lock();
        load(dir).outcomes
    };
    if items.is_empty() {
        return Ok(());
    }
    let n = items.len();
    let resp = client
        .post("/device/v1/password-resets/report", &pr::Report { items })
        .await?;
    // A server rolled back to a release without resets: there is nobody to tell.
    if resp.status != reqwest::StatusCode::NOT_FOUND {
        resp.ok().context("reporting password resets")?;
    }
    let _l = lock();
    let mut b = load(dir);
    b.outcomes.drain(..n.min(b.outcomes.len()));
    save(dir, &b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{FakeSys, LocalUser};

    fn dir() -> PathBuf {
        std::env::temp_dir().join(format!("mdm-pwreset-unit-{}", Uuid::new_v4()))
    }

    #[test]
    fn accounts_are_looked_at_every_ten_minutes_between_inventories() {
        let now = DateTime::parse_from_rfc3339("2026-12-11T08:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(accounts_check_due(None, now));
        assert!(!accounts_check_due(Some(now - Duration::minutes(9)), now));
        assert!(accounts_check_due(Some(now - Duration::minutes(10)), now));
        // A clock set back doesn't stop the checks.
        assert!(accounts_check_due(Some(now + Duration::hours(1)), now));
    }

    #[test]
    fn only_a_changed_accounts_section_is_sent() {
        let section = serde_json::json!({"accounts": [{"name": "ann", "source": "local"}]});
        let mut one = std::collections::BTreeMap::new();
        one.insert(pr::SECTION.to_string(), section.clone());
        // The server already holds this section: nothing to send.
        let norm = mdm_core::inventory::normalize_section(pr::SECTION, &section).unwrap_or(section);
        let mut hashes = std::collections::BTreeMap::new();
        hashes.insert(
            pr::SECTION.to_string(),
            mdm_core::inventory::hash_value(&norm),
        );
        assert!(crate::inventory::changed(one.clone(), &hashes)
            .sections
            .is_empty());
        // A new account: the section goes, alone.
        one.insert(
            pr::SECTION.to_string(),
            serde_json::json!({"accounts": [{"name": "ann", "source": "local"}, {"name": "bob", "source": "local"}]}),
        );
        let inv = crate::inventory::changed(one, &hashes);
        assert_eq!(inv.sections.keys().collect::<Vec<_>>(), vec![pr::SECTION]);
    }

    #[test]
    fn keys_rotate_and_old_ones_open_until_no_command_can_be_valid() {
        let d = dir();
        let t = Utc::now();
        let a = seal_key(&d, t, false).unwrap();
        assert_eq!(seal_key(&d, t + Duration::days(1), false).unwrap(), a);
        let b = seal_key(&d, t + Duration::days(1), true).unwrap();
        assert_ne!(a.kid, b.kid);
        let has = |kid: &str| load_keys(&d).keys.iter().any(|k| k.kid == kid);
        seal_key(&d, t + Duration::days(8), false).unwrap();
        assert!(has(&a.kid), "a command may wait seven days");
        seal_key(&d, t + Duration::days(10), false).unwrap();
        assert!(!has(&a.kid));
        // Old by itself too.
        let c = seal_key(&d, t + Duration::days(1 + pr::KEY_MAX_DAYS + 1), false).unwrap();
        assert_ne!(b.kid, c.kid);
        std::fs::remove_dir_all(&d).ok();
    }

    fn held(d: &Path, account: &str, never_expires: bool, until: DateTime<Utc>) {
        let b = Book {
            temporary: vec![Temporary {
                reset_id: Uuid::from_u128(5),
                account: account.into(),
                never_expires,
                left: Countdown::new(3600, &Mono::now()),
                until,
            }],
            outcomes: vec![],
        };
        save(d, &b).unwrap();
    }

    #[test]
    fn an_unused_password_is_replaced_by_the_clock_or_by_uptime() {
        let d = dir();
        let sys = FakeSys::new(Platform::Windows);
        *sys.users.lock().unwrap() = vec![LocalUser {
            name: "ana".into(),
            must_change: true,
            ..Default::default()
        }];
        sys.change_local_password(
            "ana",
            &PasswordChange {
                password: Some("temporary"),
                ..Default::default()
            },
        )
        .unwrap();
        let now = Utc::now();
        let m = Mono::now();
        held(&d, "ana", true, now + Duration::hours(1));
        assert!(!tick_at(&d, &sys, &m, now));
        assert_eq!(
            sys.file("/fake/logon/ana").as_deref(),
            Some("temporary"),
            "nothing yet"
        );
        // The clock was set back by a year: the uptime still ends it.
        let later = Mono {
            run: m.run.clone(),
            secs: m.secs + 3601,
        };
        assert!(tick_at(&d, &sys, &later, now - Duration::days(365)));
        let random = sys.file("/fake/logon/ana").unwrap();
        assert_eq!(random.len(), 64);
        assert!(sys.users.lock().unwrap()[0].never_expires);
        assert_eq!(load(&d).outcomes[0].outcome, Outcome::Expired);
        assert!(load(&d).temporary.is_empty());
        // Powered off for days: the clock ends it.
        sys.users.lock().unwrap()[0].must_change = true;
        held(&d, "ana", false, now + Duration::hours(1));
        assert!(tick_at(&d, &sys, &m, now + Duration::hours(2)));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn without_a_way_to_force_the_change_the_password_does_not_stay() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("chage", 127, "");
        sys.answer("passwd", 1, "");
        let e = set(&sys, "ana", "Temporary12345678").unwrap_err();
        assert!(e.to_string().contains("random"), "{e}");
        let inputs = sys.inputs.lock().unwrap();
        assert_eq!(inputs.len(), 2);
        assert!(!String::from_utf8_lossy(&inputs[1].1).contains("Temporary12345678"));
    }

    #[test]
    fn vault_kiosk_and_domain_controller_accounts() {
        let sys = FakeSys::new(Platform::Windows);
        let u = |name: &str| LocalUser {
            name: name.into(),
            rid: 1001,
            ..Default::default()
        };
        *sys.users.lock().unwrap() = vec![u("ITAdmin"), u("lobby"), u("kioskUser0"), u("ana")];
        let merged = MergedPolicy {
            settings: vec![mdm_core::policy::MergedSetting {
                setting: serde_json::from_value(serde_json::json!({
                    "type": "desktop.credential_rotation@1",
                    "value": {"account": "itadmin"},
                }))
                .unwrap(),
                policy_id: Uuid::nil(),
                policy_version: 1,
                priority: 0,
            }],
            overridden: vec![],
        };
        let applied = [(
            "windows.kiosk@1#default".to_string(),
            serde_json::json!({"account": "lobby"}),
        )]
        .into_iter()
        .collect();
        let d = dir();
        let a = accounts(&sys, &d, &merged, &applied).unwrap();
        let kiosk: Vec<&str> = a
            .iter()
            .filter(|a| a.kiosk)
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(kiosk, ["kioskUser0", "lobby"]);
        let vault: Vec<&str> = a
            .iter()
            .filter(|a| a.vault)
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(vault, ["ITAdmin"], "names compare without case");
        // The vault's "builtin" is the account with RID 500, whatever its name.
        sys.users.lock().unwrap()[3].rid = 500;
        let mut builtin = merged.clone();
        builtin.settings[0].setting.value = serde_json::json!({"account": "builtin"});
        let b = accounts(&sys, &d, &builtin, &applied).unwrap();
        assert!(b.iter().all(|a| a.vault == (a.name == "ana")), "{b:?}");
        sys.reg_set(
            r"HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions",
            "ProductType",
            &crate::sys::RegValue::String("LanmanNT".into()),
        )
        .unwrap();
        assert!(accounts(&sys, &d, &merged, &applied).is_none());
    }
}
