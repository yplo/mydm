// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! User sign-in with a MyDM account (PLAN.md, "User sign-in on enrolled devices and kiosk
//! hardening"; `mdm_core::user_signin`).
//!
//! The sign-in surfaces (the Windows credential provider in LogonUI, the Linux PAM module in the
//! display manager) hand the typed username and password to the service over a privileged local
//! socket (`agent_signin@1`): a 0600 root-owned Unix socket whose peer must be uid 0, or a named
//! pipe only SYSTEM can open. No user process can reach it.
//!
//! The service checks the held, verified policy for `desktop.user_signin@1`, asks the server
//! (`POST /device/v1/user-signin`, over the device's mTLS channel) and, on success, creates the
//! local account the server names (or updates its password) with the password the person typed:
//! through `Sys::run_input`, never as an argument; never logged or stored. Accounts it created are
//! remembered in `signin-accounts.json` (names and ids only), and it never touches an account it
//! didn't create. With the server unreachable it answers `offline` with the account this username
//! had here, so the surface lets the OS check the local password: devices keep working offline.

use crate::state::{write_private, State, Store};
use crate::sys::Sys;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use mdm_core::user_signin::{
    valid_account_name, AccountType, LocalOp, LocalRequest, LocalResponse, LocalResult,
    PasswordChangeRequest, Setting, SigninRequest, SigninResponse, SigninResult, LOCAL_VERSIONS,
    MAX_PASSWORD, SETTING_DESKTOP,
};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const ACCOUNTS_FILE: &str = "signin-accounts.json";

/// An account the sign-in created on this device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Created {
    pub account: String,
    pub end_user_id: uuid::Uuid,
    pub username: String,
    #[serde(default)]
    pub account_type: AccountType,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_signin_at: Option<DateTime<Utc>>,
    /// Made by a work-account sign-in (contract §23.8): the person has no MyDM password, so the
    /// account's password is theirs alone and changes only in Windows' own settings.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub work_account: bool,
}

pub fn accounts_path(dir: &Path) -> PathBuf {
    dir.join(ACCOUNTS_FILE)
}

pub fn load_accounts(dir: &Path) -> Vec<Created> {
    std::fs::read(accounts_path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_accounts(dir: &Path, list: &[Created]) -> Result<()> {
    write_private(&accounts_path(dir), &serde_json::to_vec_pretty(list)?)
}

/// Remember an account a sign-in made, or refresh the record of one made before (its creation
/// time stays).
pub(crate) fn record_account(dir: &Path, made: Created) -> Result<()> {
    let mut list = load_accounts(dir);
    match list.iter_mut().find(|c| c.account == made.account) {
        Some(c) => {
            c.last_signin_at = made.last_signin_at;
            c.account_type = made.account_type;
            c.username = made.username;
            c.end_user_id = made.end_user_id;
            c.work_account = made.work_account;
        }
        None => list.push(made),
    }
    save_accounts(dir, &list)
}

/// The held policy's user sign-in setting, when it is on.
pub fn setting(st: &State, platform: Platform) -> Option<Setting> {
    let merged = crate::agent::held_merged(st, platform);
    merged
        .settings
        .iter()
        .find(|m| m.setting.setting_type == SETTING_DESKTOP)
        .and_then(|m| serde_json::from_value::<Setting>(m.setting.value.clone()).ok())
        .filter(|s| s.enabled)
}

/// The account as single sign-on names it: `.\ana` and `PC\ana` are `ana`.
fn sso_account(sys: &dyn Sys, account: &str) -> String {
    crate::signin_factors::factor_account(sys.platform(), account, &crate::local::computer_name())
}

/// `factor_status` and `factor_check` from a sign-in surface, after the OS accepted the password.
fn factor_answer(
    store: &Store,
    sys: &dyn Sys,
    st: &crate::state::State,
    req: &LocalRequest,
    v: u32,
) -> LocalResponse {
    use crate::signin_factors as sfs;
    use mdm_core::signin_factor::{Need, Surface};
    let account = req.username.trim();
    if account.is_empty() || account.len() > 256 {
        return LocalResponse::new(v, LocalResult::Unknown).message("`username` is required");
    }
    let merged = crate::agent::held_merged(st, sys.platform());
    let surface = req.surface.unwrap_or(Surface::Console);
    let now = crate::clock::now();
    let (need, kinds) = sfs::need_for(sys, &store.dir, &merged, account, surface, now);
    if req.op == LocalOp::FactorStatus {
        let mut r = LocalResponse::new(v, LocalResult::Status);
        r.enabled = need != Need::None;
        r.factor = Some(need);
        r.key_pin = kinds.contains(&mdm_core::signin_factor::Kind::SecurityKey)
            && sfs::setting_of(&merged).is_some_and(|s| s.require_pin);
        r.factor_kinds = kinds;
        return r;
    }
    if need == Need::None {
        return LocalResponse::new(v, LocalResult::NotEnabled);
    }
    match sfs::check(
        &store.dir,
        st,
        account,
        req.code.as_deref().unwrap_or_default(),
        now,
    ) {
        sfs::Checked::Ok => {
            if crate::device_sso::counts(surface) {
                let code = req.code.clone().unwrap_or_default();
                crate::device_sso::factor_used(
                    store,
                    st,
                    &merged,
                    &sso_account(sys, account),
                    crate::device_sso::Used::Code(code),
                );
            }
            let mut r = LocalResponse::new(v, LocalResult::Ok);
            r.account = Some(account.to_string());
            r
        }
        sfs::Checked::Locked(secs) => {
            let mut r = LocalResponse::new(v, LocalResult::Locked);
            r.retry_after_secs = Some(secs);
            r
        }
        sfs::Checked::Wrong | sfs::Checked::NoFactor => {
            LocalResponse::new(v, LocalResult::WrongCode)
        }
    }
}

/// `factor_key` from a sign-in surface (contract §35.9): the keys plugged in are asked for a
/// signature by one of the account's credentials. Waits for the touch off the async threads.
async fn factor_key_answer(
    store: &Store,
    sys: &dyn Sys,
    st: crate::state::State,
    req: LocalRequest,
    v: u32,
) -> LocalResponse {
    use crate::signin_factors as sfs;
    use mdm_core::signin_factor::{KeyProblem, Need, Surface};
    let account = req.username.trim().to_string();
    if account.is_empty() || account.len() > 256 {
        return LocalResponse::new(v, LocalResult::Unknown).message("`username` is required");
    }
    let merged = crate::agent::held_merged(&st, sys.platform());
    let surface = req.surface.unwrap_or(Surface::Console);
    let (need, _) = sfs::need_for(
        sys,
        &store.dir,
        &merged,
        &account,
        surface,
        crate::clock::now(),
    );
    if need == Need::None {
        return LocalResponse::new(v, LocalResult::NotEnabled);
    }
    let require_pin = sfs::setting_of(&merged).is_some_and(|s| s.require_pin);
    let dir = store.dir.clone();
    let pin = req.pin.clone();
    let name = account.clone();
    let sso = crate::device_sso::counts(surface);
    let challenge = match sso {
        true => crate::device_sso::challenge(&dir, &st, &merged, &sso_account(sys, &account)).await,
        false => None,
    };
    let held = st.clone();
    let got = tokio::task::spawn_blocking(move || {
        sfs::check_key(
            &dir,
            &held,
            &name,
            pin.as_deref(),
            require_pin,
            crate::fido_hid::devices(),
            sfs::TOUCH,
            challenge,
            crate::clock::now(),
        )
    })
    .await;
    match got {
        Ok(sfs::KeyChecked::Ok(proof)) => {
            if sso {
                crate::device_sso::factor_used(
                    store,
                    &st,
                    &merged,
                    &sso_account(sys, &account),
                    crate::device_sso::Used::Key(proof),
                );
            }
            let mut r = LocalResponse::new(v, LocalResult::Ok);
            r.account = Some(account);
            r
        }
        Ok(sfs::KeyChecked::Locked(secs)) => {
            let mut r = LocalResponse::new(v, LocalResult::Locked);
            r.retry_after_secs = Some(secs);
            r
        }
        Ok(sfs::KeyChecked::Wrong) => LocalResponse::new(v, LocalResult::WrongCode),
        Ok(sfs::KeyChecked::NoFactor) => {
            let mut r = LocalResponse::new(v, LocalResult::KeyProblem);
            r.key_problem = Some(KeyProblem::NotRegistered);
            r
        }
        Ok(sfs::KeyChecked::Problem(e)) => {
            let mut r = LocalResponse::new(v, LocalResult::KeyProblem).message(e.to_string());
            r.key_problem = Some(KeyProblem::from(&e));
            r
        }
        Err(_) => {
            let mut r = LocalResponse::new(v, LocalResult::KeyProblem);
            r.key_problem = Some(KeyProblem::Failed);
            r
        }
    }
}

/// Name for the GECOS field or Windows' full name: printable, no `:` `,` `'` or quotes, 64 chars.
fn safe_display(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !matches!(c, ':' | ',' | '\'' | '"' | '`' | '$' | '\\'))
        .take(64)
        .collect()
}

fn account_exists(sys: &dyn Sys, name: &str) -> bool {
    match sys.platform() {
        Platform::Windows => sys.run("net.exe", &["user", name]).is_ok_and(|o| o.ok()),
        _ => sys.run("id", &["-u", name]).is_ok_and(|o| o.ok()),
    }
}

/// Make or update a sign-in account through ADSI (Windows 7 to 8.1, where PowerShell 5.1 from WMF
/// 5.1 has no LocalAccounts module). The password comes on standard input; `group` is a SID, so a
/// localised group name works too. `name` is validated and `display` stripped of quotes.
fn legacy_account_script(name: &str, display: &str, group: &str, exists: bool) -> String {
    let user = if exists {
        format!("$u = $c.Children.Find('{name}', 'user')")
    } else {
        format!(
            "$u = $c.Create('User', '{name}'); $u.Put('FullName', '{display}'); \
             $u.Put('Description', 'MyDM account'); $u.Put('UserFlags', 0x10201)"
        )
    };
    format!(
        "$p = [Console]::In.ReadLine(); $c = [ADSI]('WinNT://' + $env:COMPUTERNAME + ',computer'); \
         {user}; $u.SetPassword($p); $u.SetInfo(); \
         $g = ([Security.Principal.SecurityIdentifier]'{group}').Translate([Security.Principal.NTAccount]).Value.Split('\\')[-1]; \
         $grp = [ADSI]('WinNT://' + $env:COMPUTERNAME + '/' + $g + ',group'); \
         if (-not $grp.IsMember($u.Path)) {{ $grp.Add($u.Path) }}"
    )
}

fn check(o: crate::sys::Output, what: &str) -> Result<()> {
    if o.ok() {
        Ok(())
    } else {
        bail!("{what} failed ({}): {}", o.code, o.text())
    }
}

/// Create `name` (standard or administrator) with `password`, or set the password of an account
/// the sign-in made before. `ours`: the account is in `signin-accounts.json`. Refuses an existing
/// account that isn't ours.
pub fn ensure_account(
    sys: &dyn Sys,
    name: &str,
    display: &str,
    kind: AccountType,
    password: &str,
    ours: bool,
) -> Result<()> {
    if !valid_account_name(name) {
        bail!("`{name}` is not an account name the sign-in may use");
    }
    if password.is_empty() || password.len() > MAX_PASSWORD || password.contains(['\n', '\r']) {
        bail!("the password can't be used for a local account");
    }
    let exists = account_exists(sys, name);
    if exists && !ours {
        bail!("an account named `{name}` already exists on this device and wasn't made by MyDM");
    }
    let display = safe_display(display);
    let admin = kind == AccountType::Administrator;
    match sys.platform() {
        Platform::Windows => {
            // `name` is validated (a-z 0-9 _ -) and `display` stripped of quotes, so both are safe
            // inside single quotes. The password arrives on standard input.
            let group = if admin {
                "S-1-5-32-544"
            } else {
                "S-1-5-32-545"
            };
            let script = if crate::winver::legacy(sys) {
                // Windows 7 to 8.1: no LocalAccounts module; ADSI does the same.
                legacy_account_script(name, &display, group, exists)
            } else if exists {
                format!(
                    "$p = ConvertTo-SecureString ([Console]::In.ReadLine()) -AsPlainText -Force; \
                     Set-LocalUser -Name '{name}' -Password $p; \
                     Add-LocalGroupMember -SID '{group}' -Member '{name}' -ErrorAction SilentlyContinue"
                )
            } else {
                format!(
                    "$p = ConvertTo-SecureString ([Console]::In.ReadLine()) -AsPlainText -Force; \
                     New-LocalUser -Name '{name}' -FullName '{display}' -Password $p -PasswordNeverExpires \
                     -Description 'MyDM account' | Out-Null; \
                     Add-LocalGroupMember -SID '{group}' -Member '{name}'"
                )
            };
            let o = sys.run_input(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &script],
                format!("{password}\r\n").as_bytes(),
            )?;
            check(o, "setting up the account")?;
            set_picture(sys, name, kind);
            Ok(())
        }
        _ => {
            if !exists {
                let comment = format!("{display},,,,MyDM");
                check(
                    sys.run("useradd", &["-m", "-s", "/bin/bash", "-c", &comment, name])?,
                    "useradd",
                )?;
            }
            if admin {
                let group = if sys.run("getent", &["group", "sudo"]).is_ok_and(|o| o.ok()) {
                    "sudo"
                } else {
                    "wheel"
                };
                check(sys.run("usermod", &["-aG", group, name])?, "usermod")?;
            }
            let o = sys.run_input("chpasswd", &[], format!("{name}:{password}\n").as_bytes())?;
            check(o, "chpasswd")?;
            set_picture(sys, name, kind);
            Ok(())
        }
    }
}

/// Account pictures (`ui/assets/make-icon.py`; owner, 5 Dec 2026): a person's portrait for
/// standard accounts and the same with a shield for administrators, both different from the
/// sign-in tile's device mark.
const PICTURES: &[(u32, &[u8])] = &[
    (48, include_bytes!("../../../ui/assets/mydm-account-48.png")),
    (
        192,
        include_bytes!("../../../ui/assets/mydm-account-192.png"),
    ),
    (
        448,
        include_bytes!("../../../ui/assets/mydm-account-448.png"),
    ),
];
const ADMIN_PICTURES: &[(u32, &[u8])] = &[
    (
        48,
        include_bytes!("../../../ui/assets/mydm-account-admin-48.png"),
    ),
    (
        192,
        include_bytes!("../../../ui/assets/mydm-account-admin-192.png"),
    ),
    (
        448,
        include_bytes!("../../../ui/assets/mydm-account-admin-448.png"),
    ),
];

/// The same people without gloss, for Windows 10 and 11 (owner, 27 Dec 2026).
const FLAT_PICTURES: &[(u32, &[u8])] = &[
    (
        48,
        include_bytes!("../../../ui/assets/mydm-account-flat-48.png"),
    ),
    (
        192,
        include_bytes!("../../../ui/assets/mydm-account-flat-192.png"),
    ),
    (
        448,
        include_bytes!("../../../ui/assets/mydm-account-flat-448.png"),
    ),
];
const FLAT_ADMIN_PICTURES: &[(u32, &[u8])] = &[
    (
        48,
        include_bytes!("../../../ui/assets/mydm-account-admin-flat-48.png"),
    ),
    (
        192,
        include_bytes!("../../../ui/assets/mydm-account-admin-flat-192.png"),
    ),
    (
        448,
        include_bytes!("../../../ui/assets/mydm-account-admin-flat-448.png"),
    ),
];

/// The pictures for an account of this type: flat on Windows 10 and 11, glossy on older Windows
/// and on Linux.
fn pictures(sys: &dyn Sys, kind: AccountType) -> &'static [(u32, &'static [u8])] {
    let flat = sys.platform() == Platform::Windows && !crate::winver::legacy(sys);
    match (kind == AccountType::Administrator, flat) {
        (true, true) => FLAT_ADMIN_PICTURES,
        (true, false) => ADMIN_PICTURES,
        (false, true) => FLAT_PICTURES,
        (false, false) => PICTURES,
    }
}

/// Windows 10 and 11: accounts the sign-in made before the flat pictures came get them when the
/// agent starts, since most people never use MyDM's tile again after their first sign-in. Only an
/// account that still shows MyDM's glossy picture, byte for byte, is changed: a picture the person
/// or settings sync chose stays.
fn renew_pictures(sys: &dyn Sys, accounts: &[Created]) {
    if sys.platform() != Platform::Windows || crate::winver::legacy(sys) {
        return;
    }
    let old = [PICTURES, ADMIN_PICTURES]
        .iter()
        .flat_map(|set| set.iter().filter(|(n, _)| *n == 192))
        .map(|(_, png)| format!("'{}'", hex::encode_upper(Sha256::digest(png))))
        .collect::<Vec<_>>()
        .join(",");
    for a in accounts.iter().filter(|a| valid_account_name(&a.account)) {
        // Both the name (a-z 0-9 _ -) and the hashes are safe inside single quotes.
        let script = format!(
            "$old = @({old}); \
             $sid = (New-Object Security.Principal.NTAccount('{}')).Translate([Security.Principal.SecurityIdentifier]).Value; \
             $at = Join-Path $env:PUBLIC ('AccountPictures\\' + $sid + '\\Image192.png'); \
             $k = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AccountPicture\\Users\\' + $sid; \
             $now = (Get-ItemProperty -Path $k -ErrorAction SilentlyContinue).Image192; \
             if ($now -eq $at -and (Test-Path -LiteralPath $at) -and $old -contains (Get-FileHash -LiteralPath $at -Algorithm SHA256).Hash) {{ 'glossy' }}",
            a.account
        );
        match sys.run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        ) {
            Ok(o) if o.stdout.trim() == "glossy" => {
                set_picture(sys, &a.account, a.account_type);
                tracing::info!(account = a.account, "account picture renewed");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "looking at the account picture"),
        }
    }
}

/// The sizes Windows 8 to 11 read (`Image<n>`), each mapped to the nearest picture we ship.
const WINDOWS_SIZES: &[(u32, u32)] = &[
    (32, 48),
    (40, 48),
    (48, 48),
    (96, 192),
    (192, 192),
    (208, 192),
    (240, 192),
    (424, 448),
    (448, 448),
    (1080, 448),
];

/// Gives an account made by the sign-in its picture (at every sign-in, so a change between
/// standard and administrator shows). Best effort: a failure is logged and the account keeps the
/// system's default picture. Windows 8 to 11: the per-account pictures
/// under `C:\Users\Public\AccountPictures\<SID>` named in
/// `HKLM\...\AccountPicture\Users\<SID>` (Windows 7 keeps pictures in the SAM database, which
/// has no supported way in: it shows the default). Linux: AccountsService's icon, which GDM and
/// the other greeters show.
fn set_picture(sys: &dyn Sys, name: &str, kind: AccountType) {
    let set = pictures(sys, kind);
    let r = match sys.platform() {
        Platform::Windows => {
            let dir = crate::state::machine_dir().join("account-picture");
            let mut files = vec![];
            let tag = if kind == AccountType::Administrator {
                "-admin"
            } else {
                ""
            };
            for (n, png) in set {
                let p = dir.join(format!("mydm{tag}-{n}.png"));
                if let Err(e) = sys.write(&p, png, 0o644) {
                    tracing::warn!(error = %e, "writing the account picture");
                    return;
                }
                files.push((*n, p));
            }
            let src = |want: u32| {
                files
                    .iter()
                    .find(|(n, _)| *n == want)
                    .map(|(_, p)| p.display().to_string())
                    .unwrap_or_default()
            };
            // `name` is validated (a-z 0-9 _ -), the paths are the agent's own.
            let mut script = format!(
                "$sid = (New-Object Security.Principal.NTAccount('{name}')).Translate([Security.Principal.SecurityIdentifier]).Value; \
                 $d = Join-Path $env:PUBLIC ('AccountPictures\\' + $sid); \
                 New-Item -ItemType Directory -Force -Path $d | Out-Null; \
                 $k = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AccountPicture\\Users\\' + $sid; \
                 New-Item -Force -Path $k | Out-Null; "
            );
            for (size, from) in WINDOWS_SIZES {
                script.push_str(&format!(
                    "Copy-Item -Force '{}' (Join-Path $d 'Image{size}.png'); \
                     Set-ItemProperty -Path $k -Name 'Image{size}' -Value (Join-Path $d 'Image{size}.png'); ",
                    src(*from)
                ));
            }
            sys.run(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &script],
            )
            .map_err(|e| e.to_string())
            .and_then(|o| check(o, "account picture").map_err(|e| format!("{e:#}")))
        }
        _ => {
            const BASE: &str = "/var/lib/AccountsService";
            if !sys.path_exists(Path::new(BASE))
                && sys
                    .list_dir(Path::new(&format!("{BASE}/users")))
                    .unwrap_or_default()
                    .is_empty()
            {
                // No AccountsService (a server without a desktop): nothing shows pictures.
                return;
            }
            // Linux paths as text: `Path::join` would use `\` when the tests run on Windows.
            let icon = std::path::PathBuf::from(format!("{BASE}/icons/{name}"));
            let user = std::path::PathBuf::from(format!("{BASE}/users/{name}"));
            let png = set
                .iter()
                .find(|(n, _)| *n == 192)
                .map(|(_, b)| *b)
                .unwrap_or_default();
            let text = sys.read_string(&user).ok().flatten().unwrap_or_default();
            sys.write(&icon, png, 0o644)
                .and_then(|_| {
                    sys.write(&user, accounts_service_user(&text, &icon).as_bytes(), 0o600)
                })
                .map_err(|e| e.to_string())
        }
    };
    if let Err(e) = r {
        tracing::warn!(account = name, error = %e, "setting the account picture failed");
    }
}

/// AccountsService's file for a user with `Icon=` pointing at `icon`, keeping its other lines.
fn accounts_service_user(text: &str, icon: &Path) -> String {
    let line = format!("Icon={}", icon.display());
    let mut out: Vec<String> = text
        .lines()
        .filter(|l| !l.starts_with("Icon="))
        .map(String::from)
        .collect();
    match out.iter().position(|l| l.trim() == "[User]") {
        Some(i) => out.insert(i + 1, line),
        None => {
            out.insert(0, line);
            out.insert(0, "[User]".into());
        }
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

/// Answer one request from a sign-in surface.
pub async fn answer(store: &Store, sys: &dyn Sys, line: &str) -> LocalResponse {
    let req: LocalRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(_) => {
            return LocalResponse::new(LOCAL_VERSIONS[0], LocalResult::Unknown)
                .message("not a request")
        }
    };
    if !LOCAL_VERSIONS.contains(&req.v) {
        let mut r = LocalResponse::new(LOCAL_VERSIONS[0], LocalResult::Unknown).message("version");
        r.versions = LOCAL_VERSIONS.to_vec();
        return r;
    }
    let v = req.v;
    let st = match store.load() {
        Ok(Some(st)) => st,
        _ => return LocalResponse::new(v, LocalResult::NotEnabled),
    };
    // Offline codes (crate::kiosk_unlock, contract §27): independent of the sign-in setting.
    if matches!(
        req.op,
        LocalOp::UnlockChallenge | LocalOp::Unlock | LocalOp::Breakglass
    ) {
        use crate::kiosk_unlock as ku;
        let merged = crate::agent::held_merged(&st, sys.platform());
        let offered = ku::actions_of(&merged);
        let action = req.action.clone().unwrap_or_else(|| "exit_kiosk".into());
        if !offered.contains(&action) {
            return LocalResponse::new(v, LocalResult::NotEnabled);
        }
        // A factor bypass is for the account named at the prompt (contract §35.4).
        let bypass = action == mdm_core::signin_factor::BYPASS_ACTION;
        if bypass && req.op != LocalOp::UnlockChallenge && req.username.trim().is_empty() {
            return LocalResponse::new(v, LocalResult::NotAllowed)
                .message("name the account to let in without its second factor");
        }
        let minutes = ku::exit_minutes_of(&merged).unwrap_or(ku::DEFAULT_EXIT_MINUTES);
        let (m, now) = (ku::Mono::now(), crate::clock::now());
        let (r, granted) = match req.op {
            LocalOp::UnlockChallenge => {
                let bg = ku::breakglass_actions_of(&merged);
                return ku::challenge(&store.dir, &st, &action, &offered, &bg, v, &m);
            }
            LocalOp::Unlock => ku::unlock(
                &store.dir,
                &st,
                minutes,
                &action,
                req.challenge.as_deref().unwrap_or_default(),
                req.code.as_deref().unwrap_or_default(),
                v,
                &m,
                now,
            ),
            _ => ku::breakglass(
                &store.dir,
                &st,
                minutes,
                &action,
                req.code.as_deref().unwrap_or_default(),
                v,
                &m,
                now,
            ),
        };
        match granted {
            Some(ku::Granted::Paused(_)) => {
                // Take the kiosk off now, from the held policy (works offline).
                let plugins = crate::plugins::all();
                if let Err(e) = crate::agent::enforce_offline(store, sys, &plugins) {
                    tracing::warn!(error = %format!("{e:#}"), "applying the kiosk pause failed; the next round does it");
                }
            }
            Some(ku::Granted::BypassFactor) => {
                if let Err(e) = crate::signin_factors::grant_bypass(&store.dir, req.username.trim())
                {
                    tracing::warn!(error = %format!("{e:#}"), "saving the factor bypass failed");
                    return LocalResponse::new(v, LocalResult::Failed)
                        .message("the device can't save the bypass");
                }
            }
            Some(ku::Granted::Unenroll) => {
                // Answer first; the unenroll waits for a running round, then removes the agent.
                let keep = ku::keep_settings_of(&merged);
                let dir = store.dir.clone();
                tokio::spawn(async move {
                    let store = Store::new(dir);
                    let os = crate::sys::OsSys::new();
                    if let Err(e) = crate::agent::unenroll_offline(&store, &os, keep).await {
                        tracing::warn!(error = %format!("{e:#}"), "offline unenroll failed");
                    }
                });
            }
            None => {}
        }
        return r;
    }
    // Second factors (crate::signin_factors, contract §35): independent of the sign-in setting.
    if matches!(req.op, LocalOp::FactorStatus | LocalOp::FactorCheck) {
        return factor_answer(store, sys, &st, &req, v);
    }
    if req.op == LocalOp::FactorKey {
        return factor_key_answer(store, sys, st, req, v).await;
    }
    let Some(setting) = setting(&st, sys.platform()) else {
        return LocalResponse::new(v, LocalResult::NotEnabled);
    };
    // Once a person's account exists the OS's own sign-in takes over, but that person can still
    // change their MyDM password (a must-change password, or one they want to replace). An
    // approved work account may still finish its own account (`signin_complete`).
    if !offered(&store.dir, &setting)
        && !matches!(req.op, LocalOp::ChangePassword | LocalOp::BrokerComplete)
    {
        return LocalResponse::new(v, LocalResult::NotEnabled);
    }
    let work = crate::work_account::offered(&setting);
    let broker_op = matches!(
        req.op,
        LocalOp::BrokerRequest | LocalOp::BrokerPoll | LocalOp::BrokerComplete
    );
    if (req.op == LocalOp::Signin && !setting.mydm_password) || (broker_op && !work) {
        return LocalResponse::new(v, LocalResult::NotEnabled);
    }
    if broker_op {
        return work_account_answer(store, sys, &st, &req).await;
    }
    match req.op {
        LocalOp::Status => {
            if !setting.mydm_password && !work {
                return LocalResponse::new(v, LocalResult::NotEnabled);
            }
            let mut r = LocalResponse::new(v, LocalResult::Status);
            // `enabled`: the MyDM password (older surfaces show their tile only for it).
            r.enabled = setting.mydm_password;
            r.work_account = work;
            r
        }
        LocalOp::Signin => match signin(store, sys, &st, &setting, &req).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "user sign-in failed");
                LocalResponse::new(v, LocalResult::Failed).message(
                    "The account couldn't be set up on this device. Ask your administrator.",
                )
            }
        },
        LocalOp::ChangePassword => match change_password(store, sys, &st, &req).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "password change failed");
                LocalResponse::new(v, LocalResult::Failed)
                    .message("The password couldn't be changed. Try again later.")
            }
        },
        LocalOp::UnlockChallenge
        | LocalOp::Unlock
        | LocalOp::Breakglass
        | LocalOp::FactorStatus
        | LocalOp::FactorCheck
        | LocalOp::FactorKey
        | LocalOp::BrokerRequest
        | LocalOp::BrokerPoll
        | LocalOp::BrokerComplete => LocalResponse::new(v, LocalResult::Unknown),
        LocalOp::Unknown => {
            LocalResponse::new(v, LocalResult::Unknown).message("unknown operation")
        }
    }
}

/// The work-account ops (`crate::work_account`, contract §23.8).
async fn work_account_answer(
    store: &Store,
    sys: &dyn Sys,
    st: &State,
    req: &LocalRequest,
) -> LocalResponse {
    use crate::work_account as wa;
    let v = req.v;
    let id = req.request_id;
    let r = match (req.op, id) {
        (LocalOp::BrokerRequest, _) => wa::request(store, st, v).await,
        (LocalOp::BrokerPoll, Some(id)) => wa::poll(store, st, v, id).await,
        (LocalOp::BrokerComplete, Some(id)) => {
            let Some(pw) = req.new_password.as_deref() else {
                return LocalResponse::new(v, LocalResult::Unknown)
                    .message("`new_password` is missing");
            };
            wa::complete(store, sys, v, id, pw).await
        }
        _ => return LocalResponse::new(v, LocalResult::Unknown).message("`request_id` is missing"),
    };
    r.unwrap_or_else(|e| {
        tracing::warn!(error = %format!("{e:#}"), "work-account sign-in failed");
        LocalResponse::new(v, LocalResult::Failed)
            .message("The account couldn't be set up on this device. Ask your administrator.")
    })
}

/// The account a username had on this device, for offline sign-in.
fn known_account(dir: &Path, username: &str) -> Option<String> {
    load_accounts(dir)
        .into_iter()
        .find(|c| c.username.eq_ignore_ascii_case(username))
        .map(|c| c.account)
}

/// Settings of the last round that aren't done yet: pending or failed (apps still installing, a
/// hardening setting that didn't apply). The sign-in setting itself doesn't count.
pub fn open_settings(st: &State) -> Vec<String> {
    use mdm_core::policy::SettingState;
    st.last_settings
        .iter()
        .filter(|s| matches!(s.state, SettingState::Pending | SettingState::Failed))
        .filter(|s| s.setting_type != SETTING_DESKTOP)
        .map(|s| format!("{} {}", s.setting_type, s.id))
        .collect()
}

/// Rounds until every setting is applied, at most `SETUP_ROUNDS`. `Err` lists what is still open.
pub(crate) async fn set_up(store: &Store, sys: &dyn Sys) -> std::result::Result<(), Vec<String>> {
    let plugins = crate::plugins::all();
    let mut open = vec![];
    for _ in 0..SETUP_ROUNDS {
        if let Err(e) = crate::agent::round(store, sys, &plugins).await {
            tracing::warn!(error = %format!("{e:#}"), "first sign-in: setup round failed");
        }
        open = match store.load() {
            Ok(Some(st)) => open_settings(&st),
            _ => vec!["the device's state".into()],
        };
        if open.is_empty() {
            return Ok(());
        }
    }
    Err(open)
}

/// Rounds the first sign-in runs before it gives up (large app downloads finish in later ones).
const SETUP_ROUNDS: usize = 3;

/// Whether the sign-in is still offered: by default only while it hasn't provisioned an account
/// on this device (owner, 1 Dec 2026: "deploy this only if no user account provisioned"), or
/// always with `offer: always`, so more people can get an account on the same PC (owner, 5 Dec).
pub fn offered(dir: &Path, setting: &Setting) -> bool {
    setting.offer.offered(!load_accounts(dir).is_empty())
}

/// The typed name is an existing local account that the sign-in didn't create.
fn local_account_not_ours(dir: &Path, sys: &dyn Sys, username: &str) -> bool {
    let plain = !username.is_empty()
        && username.len() <= 64
        && !username.starts_with('-')
        && !username.contains('@')
        && !username
            .chars()
            .any(|c| c.is_whitespace() || c.is_control());
    plain
        && account_exists(sys, username)
        && !load_accounts(dir)
            .iter()
            .any(|c| c.account.eq_ignore_ascii_case(username))
}

fn from_server(v: u32, r: &SigninResponse) -> LocalResponse {
    let result = match r.result {
        SigninResult::Ok => LocalResult::Ok,
        SigninResult::MustChange => LocalResult::MustChange,
        SigninResult::BadCredentials => LocalResult::BadCredentials,
        SigninResult::Locked => LocalResult::Locked,
        SigninResult::NotAllowed => LocalResult::NotAllowed,
        SigninResult::PasswordRejected => LocalResult::PasswordRejected,
        SigninResult::Unknown => LocalResult::Unknown,
    };
    let mut out = LocalResponse::new(v, result);
    out.message = r.message.clone();
    out.password_min_length = r.password_min_length;
    out.retry_after_secs = r.retry_after_secs;
    out
}

async fn signin(
    store: &Store,
    sys: &dyn Sys,
    st: &State,
    _setting: &Setting,
    req: &LocalRequest,
) -> Result<LocalResponse> {
    let v = req.v;
    if local_account_not_ours(&store.dir, sys, &req.username) {
        // Someone signing in to an account of the device itself (an admin's own account): its
        // password must never go to the server. The surface steps aside for the OS's own check.
        return Ok(LocalResponse::new(v, LocalResult::NotEnabled));
    }
    let key = store.key_of(st)?;
    let client = crate::net::client_for(st, key.as_deref())?;
    let body = SigninRequest {
        username: req.username.clone(),
        password: req.password.clone(),
        new_password: req.new_password.clone(),
    };
    let path = format!("/device/v1{}", mdm_core::user_signin::SIGNIN_PATH);
    let resp = match client.post(&path, &body).await {
        Ok(r) if r.status.is_success() => r,
        Ok(r) if r.status == reqwest::StatusCode::NOT_FOUND => {
            // An older server without user sign-in.
            return Ok(LocalResponse::new(v, LocalResult::NotEnabled));
        }
        Ok(r) => bail!("the server answered {}", r.status),
        Err(e) => {
            tracing::info!(error = %format!("{e:#}"), "user sign-in: server unreachable");
            let mut r = LocalResponse::new(v, LocalResult::Offline);
            r.account = known_account(&store.dir, &req.username);
            return Ok(r);
        }
    };
    let answer: SigninResponse = resp.json().context("reading the sign-in answer")?;
    let mut out = from_server(v, &answer);
    if answer.result != SigninResult::Ok {
        return Ok(out);
    }
    let (Some(user), Some(account)) = (answer.user, answer.account) else {
        bail!("the server's answer names no account");
    };
    // First sign-in: the device is fully set up (every app installed, all hardening applied)
    // before the account exists (owner, 1 Dec 2026).
    if let Err(open) = set_up(store, sys).await {
        let mut r = LocalResponse::new(v, LocalResult::Failed);
        r.message = Some(format!(
            "Your device is still being set up ({}). Try again in a few minutes.",
            open.join(", ")
        ));
        return Ok(r);
    }
    // The password the account gets: the new one when the person just replaced a one-time one.
    let password = req.new_password.as_deref().unwrap_or(&req.password);
    let ours = load_accounts(&store.dir)
        .iter()
        .any(|c| c.account == account.name);
    ensure_account(
        sys,
        &account.name,
        &user.display_name,
        account.account_type,
        password,
        ours,
    )?;
    let now = crate::clock::now();
    record_account(
        &store.dir,
        Created {
            account: account.name.clone(),
            end_user_id: user.id,
            username: user.username.clone(),
            account_type: account.account_type,
            created_at: now,
            last_signin_at: Some(now),
            work_account: false,
        },
    )?;
    tracing::info!(account = %account.name, "user signed in with a MyDM account");
    out.account = Some(account.name);
    out.display_name = Some(user.display_name);
    Ok(out)
}

async fn change_password(
    store: &Store,
    sys: &dyn Sys,
    st: &State,
    req: &LocalRequest,
) -> Result<LocalResponse> {
    let v = req.v;
    let Some(new) = req.new_password.as_deref() else {
        return Ok(LocalResponse::new(v, LocalResult::Unknown).message("`new_password` is missing"));
    };
    let Some(created) = load_accounts(&store.dir)
        .into_iter()
        .find(|c| c.username.eq_ignore_ascii_case(&req.username))
    else {
        return Ok(LocalResponse::new(v, LocalResult::NotAllowed)
            .message("You have no MyDM account on this device."));
    };
    if created.work_account {
        return Ok(LocalResponse::new(v, LocalResult::NotAllowed)
            .message("This account's password is changed in Windows' own settings."));
    }
    Ok(
        match change_password_of(store, sys, st, &created, &req.password, new).await? {
            PasswordOutcome::Answer(a) => from_server(v, &a),
            PasswordOutcome::Offline => LocalResponse::new(v, LocalResult::Offline)
                .message("Your password can only be changed while the device is connected."),
        },
    )
}

/// What a password change came to.
pub enum PasswordOutcome {
    /// The server's answer; on `ok` the local account has the new password too.
    Answer(SigninResponse),
    /// The server can't be reached: nothing was changed.
    Offline,
}

/// Change the MyDM password of an account the sign-in made: the server checks `old` and the
/// rules, then the local account gets `new`. Only online, so the two never drift apart. Used by
/// the sign-in socket and by the user's apps (`agent_local@1` `change_password`, the account
/// named by the connection).
pub async fn change_password_of(
    store: &Store,
    sys: &dyn Sys,
    st: &State,
    created: &Created,
    old: &str,
    new: &str,
) -> Result<PasswordOutcome> {
    let key = store.key_of(st)?;
    let client = crate::net::client_for(st, key.as_deref())?;
    let body = PasswordChangeRequest {
        username: created.username.clone(),
        old_password: old.to_string(),
        new_password: new.to_string(),
    };
    let path = format!("/device/v1{}", mdm_core::user_signin::PASSWORD_PATH);
    let resp = match client.post(&path, &body).await {
        Ok(r) if r.status.is_success() => r,
        Ok(r) => bail!("the server answered {}", r.status),
        Err(_) => return Ok(PasswordOutcome::Offline),
    };
    let answer: SigninResponse = resp.json()?;
    if answer.result == SigninResult::Ok {
        ensure_account(sys, &created.account, "", created.account_type, new, true)?;
    }
    Ok(PasswordOutcome::Answer(answer))
}

/// The account the sign-in made for the OS account `name` (`DOMAIN\user` on Windows, where the
/// domain must be this computer; the Linux user name), if it made one.
pub fn created_for(dir: &Path, name: &str) -> Option<Created> {
    created_on(
        dir,
        name,
        &std::env::var("COMPUTERNAME").unwrap_or_default(),
    )
}

fn created_on(dir: &Path, name: &str, here: &str) -> Option<Created> {
    let (domain, user) = match name.rsplit_once('\\') {
        Some((d, u)) => (Some(d), u),
        None => (None, name),
    };
    if let Some(d) = domain {
        if here.is_empty() || !d.eq_ignore_ascii_case(here) {
            return None;
        }
    }
    load_accounts(dir).into_iter().find(|c| {
        if cfg!(windows) {
            c.account.eq_ignore_ascii_case(user)
        } else {
            c.account == user
        }
    })
}

/// The Linux offline unlock console: on a kiosk's tty6 (`mdm-agent kiosk-unlock`, `once` false,
/// started again by systemd when it ends) or in any root shell (`mdm-agent offline-unlock`, `once`
/// true). Shows the device ID and a challenge, lets IT pick what the code is for (leave the kiosk,
/// unenroll, or either with a break-glass code; contract §27), reads the code and asks the
/// service. Never starts anything else.
#[cfg(unix)]
pub fn unlock_console(once: bool) -> Result<()> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    let ask = |op: LocalOp,
               challenge: Option<String>,
               code: Option<String>,
               action: Option<String>|
     -> Option<LocalResponse> {
        let mut s = UnixStream::connect(address()).ok()?;
        s.set_read_timeout(Some(std::time::Duration::from_secs(120)))
            .ok()?;
        let mut line = serde_json::to_string(&LocalRequest {
            v: LOCAL_VERSIONS[0],
            op,
            username: String::new(),
            password: String::new(),
            new_password: None,
            challenge,
            code,
            action,
            surface: None,
            pin: None,
            request_id: None,
        })
        .ok()?;
        line.push('\n');
        s.write_all(line.as_bytes()).ok()?;
        let mut answer = String::new();
        BufReader::new(s).read_line(&mut answer).ok()?;
        serde_json::from_str(answer.trim()).ok()
    };
    let stdin = std::io::stdin();
    let read = || -> Option<String> {
        let mut l = String::new();
        (stdin.lock().read_line(&mut l).unwrap_or(0) > 0).then_some(l)
    };
    loop {
        if !once {
            print!("\x1b[2J\x1b[H");
        }
        println!("MyDM: offline unlock\n");
        let mut r = ask(LocalOp::UnlockChallenge, None, None, None);
        if r.as_ref()
            .is_some_and(|r| r.result == LocalResult::NotEnabled)
        {
            r = ask(
                LocalOp::UnlockChallenge,
                None,
                None,
                Some("unenroll".into()),
            );
        }
        let Some(r) = r
            .as_ref()
            .filter(|r| r.result == LocalResult::Challenge)
            .cloned()
        else {
            match r.map(|r| (r.result, r.retry_after_secs)) {
                Some((LocalResult::Locked, Some(s))) => {
                    println!(
                        "Too many wrong codes. Try again in {} minutes.",
                        s.div_ceil(60)
                    )
                }
                Some((LocalResult::NotEnabled, _)) => {
                    println!("Offline codes aren't turned on for this device.")
                }
                _ => println!("The MyDM service isn't answering. Try again shortly."),
            }
            if once {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_secs(30));
            continue;
        };
        // (action, break-glass): challenge codes first; an older agent offers leaving only.
        let offered = if r.offline_actions.is_empty() {
            vec!["exit_kiosk".to_string()]
        } else {
            r.offline_actions.clone()
        };
        let choices: Vec<(String, bool)> = offered
            .iter()
            .map(|a| (a.clone(), false))
            .chain(r.breakglass_actions.iter().map(|a| (a.clone(), true)))
            .collect();
        let label = |a: &str, bg: bool| {
            let what = if a == "unenroll" {
                "Unenroll this device"
            } else {
                "Leave kiosk mode"
            };
            if bg {
                format!("{what} with a break-glass code")
            } else {
                format!("{what} with a code for the challenge")
            }
        };
        let challenge = r.challenge.unwrap_or_default();
        println!("Read these to IT. They create the code in the MyDM console.\n");
        println!("  Device ID:  {}", r.device_id.unwrap_or_default());
        println!(
            "  Challenge:  {} {}\n",
            &challenge[..4.min(challenge.len())],
            &challenge[4.min(challenge.len())..]
        );
        let mut pick = 0usize;
        if choices.len() > 1 {
            for (i, (a, bg)) in choices.iter().enumerate() {
                println!("  {}  {}", i + 1, label(a, *bg));
            }
            print!("\nChoose 1-{} (Enter for 1): ", choices.len());
            let _ = std::io::stdout().flush();
            let Some(l) = read() else { return Ok(()) };
            pick = l
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=choices.len()).contains(n))
                .map_or(0, |n| n - 1);
        }
        let (action, bg) = choices[pick].clone();
        if bg {
            print!("Break-glass code (20 characters, Enter for a new challenge): ");
        } else {
            print!("Code (8 digits, Enter for a new challenge): ");
        }
        let _ = std::io::stdout().flush();
        let Some(code) = read() else {
            // No terminal: systemd starts the console again.
            return Ok(());
        };
        let code: String = if bg {
            code.trim().to_string()
        } else {
            code.chars().filter(|c| c.is_ascii_digit()).collect()
        };
        if code.is_empty() {
            continue;
        }
        let answer = if bg {
            ask(LocalOp::Breakglass, None, Some(code), Some(action.clone()))
        } else {
            ask(
                LocalOp::Unlock,
                Some(challenge),
                Some(code),
                Some(action.clone()),
            )
        };
        match answer {
            Some(r) if r.result == LocalResult::Unlocked && action == "unenroll" => {
                println!(
                    "\nThe device is being unenrolled. MyDM removes itself; this console stops."
                );
                return Ok(());
            }
            Some(r) if r.result == LocalResult::Unlocked => {
                let until = r
                    .suspended_until
                    .map(|u| u.with_timezone(&chrono::Local).format("%H:%M").to_string())
                    .unwrap_or_default();
                println!(
                    "\nThe kiosk is paused until {until}. Sign out of the kiosk (or restart) and sign in as an administrator; Ctrl+Alt+F1 goes back to the screen."
                );
            }
            Some(r) if r.result == LocalResult::Locked => {
                println!("\nToo many wrong codes. Wait and try again.")
            }
            _ if bg => println!("\nThat break-glass code isn't right for this device."),
            _ => println!("\nThat code isn't right for this challenge. A new challenge follows."),
        }
        if once {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
}

#[cfg(not(unix))]
pub fn unlock_console(_once: bool) -> Result<()> {
    anyhow::bail!(
        "the unlock console is for Linux; Windows uses the Admin unlock tile on the sign-in screen"
    )
}

/// Longest request line (username and two passwords fit easily).
const MAX_LINE: usize = 2048;
/// A connection with no request for this long is closed.
const IDLE: std::time::Duration = std::time::Duration::from_secs(120);

/// Where the socket is: `MDM_SIGNIN_SOCKET` (tests, lab runs), else the platform default.
pub fn address() -> String {
    std::env::var("MDM_SIGNIN_SOCKET")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if cfg!(windows) {
                mdm_core::user_signin::LOCAL_PIPE_NAME.to_string()
            } else {
                mdm_core::user_signin::default_local_socket_path().to_string()
            }
        })
}

/// Serve one connection: a request per line, an answer per line. Requests are answered one at a
/// time per connection; the surfaces open one connection per sign-in.
async fn conversation<S>(dir: PathBuf, stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let store = Store::new(dir);
    let sys = crate::sys::OsSys::new();
    let (r, mut w) = tokio::io::split(stream);
    let mut r = BufReader::new(r).take_limit();
    loop {
        let mut line = String::new();
        let n = match tokio::time::timeout(IDLE, r.read_line(&mut line)).await {
            Ok(Ok(n)) => n,
            _ => return,
        };
        if n == 0 || line.len() > MAX_LINE {
            return;
        }
        let resp = answer(&store, &sys, line.trim()).await;
        // The request held a password: overwrite our copy of the line before it is freed.
        zero(&mut line);
        let mut out = match serde_json::to_vec(&resp) {
            Ok(o) => o,
            Err(_) => return,
        };
        out.push(b'\n');
        if w.write_all(&out).await.is_err() || w.flush().await.is_err() {
            return;
        }
    }
}

/// Reads stop at `MAX_LINE` bytes, so a client can't make the service buffer without limit.
trait TakeLimit: Sized {
    fn take_limit(self) -> tokio::io::BufReader<tokio::io::Take<Self>>;
}
impl<R: tokio::io::AsyncRead + Unpin> TakeLimit for tokio::io::BufReader<R> {
    fn take_limit(self) -> tokio::io::BufReader<tokio::io::Take<Self>> {
        use tokio::io::AsyncReadExt;
        tokio::io::BufReader::new(self.take((MAX_LINE as u64) * 4))
    }
}

fn zero(s: &mut String) {
    // SAFETY: writing zero bytes keeps the string valid UTF-8.
    unsafe { s.as_bytes_mut().iter_mut().for_each(|b| *b = 0) };
    s.clear();
}

/// Serve on a thread of its own (a first sign-in runs whole sync rounds, whose futures stay on one
/// thread), setting the listener up again when it fails.
pub fn spawn(dir: PathBuf) {
    let of = dir.clone();
    std::thread::spawn(move || {
        renew_pictures(&crate::sys::OsSys::new(), &load_accounts(&of));
    });
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                tracing::warn!(error = %e, "sign-in socket: no runtime");
                return;
            }
        };
        tokio::task::LocalSet::new().block_on(&rt, serve(dir));
    });
}

async fn serve(dir: PathBuf) {
    let addr = address();
    let mut wait = std::time::Duration::from_secs(5);
    loop {
        if let Err(e) = serve_at(dir.clone(), addr.clone()).await {
            tracing::warn!(error = %format!("{e:#}"), "sign-in socket failed; serving again shortly");
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(std::time::Duration::from_secs(60));
    }
}

/// Linux: a 0600 socket in the root-owned `/run/mdm`, and only uid 0 peers are answered (the PAM
/// module runs inside the display manager or `login`, as root).
#[cfg(unix)]
pub async fn serve_at(dir: PathBuf, path: String) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let p = Path::new(&path);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(p);
    let listener = tokio::net::UnixListener::bind(p).with_context(|| format!("binding {path}"))?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
    let only_root = std::env::var("MDM_SIGNIN_SOCKET").is_err();
    tracing::info!(socket = %path, "sign-in socket listening");
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let uid = stream.peer_cred().ok().map(|c| c.uid());
        if only_root && uid != Some(0) {
            tracing::warn!(?uid, "sign-in socket: refused a caller that isn't root");
            continue;
        }
        let dir = dir.clone();
        tokio::task::spawn_local(async move {
            conversation(dir, stream).await;
            drop(permit);
        });
    }
}

/// Windows: a pipe only SYSTEM may open (the credential provider runs in LogonUI as SYSTEM);
/// remote clients refused.
#[cfg(windows)]
pub async fn serve_at(dir: PathBuf, name: String) -> Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let sddl = if std::env::var("MDM_SIGNIN_SOCKET").is_ok() {
        // Tests and lab runs: also the account running them.
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"
    } else {
        "D:P(A;;GA;;;SY)"
    };
    let sa = crate::local::win::SecurityAttributes::with_sddl(sddl)?;
    let create = |first: bool| unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(&name, sa.as_ptr())
    };
    let mut server = create(true).with_context(|| format!("creating the pipe {name}"))?;
    tracing::info!(pipe = %name, "sign-in pipe listening");
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    loop {
        let permit = slots.clone().acquire_owned().await?;
        if server.connect().await.is_err() {
            server = create(false)?;
            continue;
        }
        let client = server;
        server = create(false)?;
        let dir = dir.clone();
        tokio::task::spawn_local(async move {
            conversation(dir, client).await;
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn windows_accounts_with_the_glossy_picture_get_the_flat_one() {
        let made = |account: &str| Created {
            account: account.into(),
            end_user_id: uuid::Uuid::nil(),
            username: account.into(),
            account_type: AccountType::Standard,
            created_at: Utc::now(),
            last_signin_at: None,
            work_account: false,
        };
        let picture = crate::state::machine_dir().join("account-picture/mydm-192.png");
        let ask = "powershell.exe -NoProfile -NonInteractive -Command $old";
        // The person's own picture, or the flat one already: nothing is written.
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(ask, 0, "");
        renew_pictures(&sys, &[made("jane")]);
        assert_eq!(sys.commands.lock().unwrap().len(), 1);
        assert!(sys.read(&picture).unwrap().is_none());
        // MyDM's glossy one: replaced.
        sys.answer(ask, 0, "glossy\r\n");
        renew_pictures(&sys, &[made("jane")]);
        assert_eq!(
            sys.read(&picture).unwrap().unwrap(),
            include_bytes!("../../../ui/assets/mydm-account-flat-192.png")
        );
        // Linux keeps the glossy pictures.
        let sys = FakeSys::new(Platform::Linux);
        renew_pictures(&sys, &[made("jane")]);
        assert!(sys.commands.lock().unwrap().is_empty());
        assert_eq!(pictures(&sys, AccountType::Standard)[1].1, PICTURES[1].1);
    }

    #[test]
    fn linux_accounts_get_the_mydm_picture_where_accountsservice_runs() {
        let sys = FakeSys::new(Platform::Linux);
        sys.write(
            Path::new("/var/lib/AccountsService/users/other"),
            b"[User]\n",
            0o600,
        )
        .unwrap();
        sys.answer("id -u jane", 1, "");
        ensure_account(
            &sys,
            "jane",
            "Jane",
            AccountType::Standard,
            "s3cret pass",
            false,
        )
        .unwrap();
        let icon = sys
            .read(Path::new("/var/lib/AccountsService/icons/jane"))
            .unwrap()
            .unwrap();
        assert!(icon.starts_with(b"\x89PNG"));
        // Administrators get their own picture (the portrait with a shield).
        sys.answer("id -u root2", 1, "");
        sys.answer("getent group sudo", 0, "sudo:x:27:");
        ensure_account(
            &sys,
            "root2",
            "Admin",
            AccountType::Administrator,
            "s3cret pass",
            false,
        )
        .unwrap();
        let admin = sys
            .read(Path::new("/var/lib/AccountsService/icons/root2"))
            .unwrap()
            .unwrap();
        assert!(admin.starts_with(b"\x89PNG"));
        assert_ne!(admin, icon, "administrators have a different picture");
        let user = sys
            .read_string(Path::new("/var/lib/AccountsService/users/jane"))
            .unwrap()
            .unwrap();
        assert_eq!(user, "[User]\nIcon=/var/lib/AccountsService/icons/jane\n");
        assert_eq!(
            accounts_service_user("[User]\nLanguage=de\nIcon=/old\n", Path::new("/i/j")),
            "[User]\nIcon=/i/j\nLanguage=de\n"
        );
    }

    #[test]
    fn offered_until_the_first_account_unless_always() {
        let dir = std::env::temp_dir().join(format!("mydm-signin-offer-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let until: Setting = serde_json::from_str("{}").unwrap();
        let always: Setting = serde_json::from_str(r#"{"offer": "always"}"#).unwrap();
        assert!(offered(&dir, &until) && offered(&dir, &always));
        save_accounts(
            &dir,
            &[Created {
                account: "jane".into(),
                end_user_id: uuid::Uuid::nil(),
                username: "jane.doe".into(),
                account_type: AccountType::Standard,
                created_at: crate::clock::now(),
                last_signin_at: None,
                work_account: false,
            }],
        )
        .unwrap();
        // One person has an account: by default the OS's own sign-in from now on; with
        // `always` the tile stays for the next person.
        assert!(!offered(&dir, &until));
        assert!(offered(&dir, &always));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_account_is_made_with_the_password_on_stdin() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("id -u jane", 1, "");
        ensure_account(
            &sys,
            "jane",
            "Jane: Doe",
            AccountType::Standard,
            "s3cret pass",
            false,
        )
        .unwrap();
        let ran = sys.ran();
        assert!(
            ran.iter()
                .any(|r| r == "useradd -m -s /bin/bash -c Jane Doe,,,,MyDM jane"),
            "{ran:?}"
        );
        assert!(
            !ran.iter().any(|r| r.contains("s3cret")),
            "password on a command line: {ran:?}"
        );
        assert!(!ran.iter().any(|r| r.starts_with("usermod")));
    }

    #[test]
    fn an_existing_account_not_made_by_mydm_is_refused() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("id -u jane", 0, "1000");
        let e = ensure_account(
            &sys,
            "jane",
            "",
            AccountType::Standard,
            "pw-1234567890",
            false,
        )
        .unwrap_err();
        assert!(format!("{e}").contains("wasn't made by MyDM"));
        assert!(!sys.ran().iter().any(|r| r.starts_with("chpasswd")));
        // Reserved names never.
        assert!(ensure_account(&sys, "root", "", AccountType::Standard, "pw", true).is_err());
    }

    #[test]
    fn the_callers_os_account_finds_only_accounts_mydm_made() {
        let dir = std::env::temp_dir().join(format!("mdm-signin-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let made = Created {
            account: "jdoe".into(),
            end_user_id: uuid::Uuid::nil(),
            username: "jane.doe@example.org".into(),
            account_type: AccountType::Standard,
            created_at: crate::clock::now(),
            last_signin_at: None,
            work_account: false,
        };
        save_accounts(&dir, std::slice::from_ref(&made)).unwrap();
        assert_eq!(created_for(&dir, "jdoe"), Some(made.clone()));
        assert_eq!(created_for(&dir, "someone"), None);
        // Windows names carry a domain: only this computer's own accounts count.
        assert_eq!(created_on(&dir, r"LAB-PC\jdoe", "LAB-PC"), Some(made));
        assert_eq!(created_on(&dir, r"CORP\jdoe", "LAB-PC"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_admin_goes_into_administrators() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("net.exe user ann", 2, "");
        ensure_account(
            &sys,
            "ann",
            "Ann 'A'",
            AccountType::Administrator,
            "pw-1234567890",
            false,
        )
        .unwrap();
        let ran = sys.ran();
        let ps = ran
            .iter()
            .find(|r| r.starts_with("powershell.exe"))
            .unwrap();
        assert!(
            ps.contains("New-LocalUser -Name 'ann' -FullName 'Ann A'"),
            "{ps}"
        );
        assert!(ps.contains("S-1-5-32-544"));
        assert!(!ps.contains("pw-1234567890"));
    }

    #[test]
    fn passwords_with_newlines_are_refused() {
        let sys = FakeSys::new(Platform::Linux);
        assert!(
            ensure_account(&sys, "jane", "", AccountType::Standard, "a\nroot:x", false).is_err()
        );
    }
}
