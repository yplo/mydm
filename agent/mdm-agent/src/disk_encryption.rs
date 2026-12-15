// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Disk encryption and pre-boot authentication (docs/contracts/v1.md §22; setting
//! `mdm.disk_encryption@1`, rules in `mdm_core::disk_encryption`).
//!
//! **Windows** (BitLocker through WMI `Win32_EncryptableVolume`, PowerShell as SYSTEM):
//! - The plugin writes the BitLocker policy values a TPM + PIN unlock needs
//!   (`HKLM\SOFTWARE\Policies\Microsoft\FVE`: advanced startup on, TPM and TPM + PIN allowed,
//!   the minimum PIN length; optionally no PIN changes by standard users and PINs on PCs without
//!   a pre-boot keyboard), keeps the previous values and puts them back when the setting goes,
//!   and reports whether the drives meet the setting.
//! - With `windows_pin_prompt`, once every fixed drive is encrypted, it also writes the BitLocker
//!   CSP values (`HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\BitLocker`) and
//!   requires TPM + PIN, so Windows builds that have it ask standard users for the PIN themselves
//!   (Windows 11 Insider build 28120.3722, Dec 2026). The tray keeps asking as well.
//! - After the vault round ([`enforce`]), a covered drive that is not encrypted yet is encrypted
//!   only once its recovery key is escrowed and on the drive (the vault round adds it first:
//!   `crate::bitlocker::targets` includes the drives [`to_encrypt`] names). The system drive gets
//!   a TPM protector first and is never encrypted with a password-only unlock; data drives unlock
//!   automatically with the system drive.
//! - The startup PIN comes from the user through the local socket ([`set_pin`]); it is passed to
//!   PowerShell on standard input and is never stored, logged or sent to the server.
//!
//! **Linux**: reports how LUKS2 drives unlock (`cryptsetup luksDump --dump-json-metadata`: the
//! systemd-tpm2 token with or without `tpm2-pin`, FIDO2, recovery and passphrase slots). The agent
//! never encrypts a running system.
//!
//! Android has its own implementation in the Android agent.

use crate::credentials::Kind;
use crate::plugins::{Applied, Plugin};
use crate::state::State;
use crate::sys::{RegValue, Sys};
use anyhow::{bail, Context, Result};
use mdm_core::disk_encryption::{self as de, Config, Drive, Drives, Unlock, Verdict};
use mdm_core::policy::{MergedPolicy, SettingState};
use mdm_core::vault;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::Path;

pub const SETTING: &str = de::SETTING;

const NS: &str = "root/cimv2/Security/MicrosoftVolumeEncryption";
const FVE: &str = r"HKLM\SOFTWARE\Policies\Microsoft\FVE";
/// Where the BitLocker CSP keeps the values that have no Group Policy twin
/// (`RequireDeviceEncryption`, `AllowWarningForOtherDiskEncryption`, `AllowStandardUserEncryption`).
const CSP: &str = r"HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\BitLocker";

/// The setting in a merged policy (first one wins).
pub fn config(merged: &MergedPolicy) -> Option<Config> {
    merged
        .settings
        .iter()
        .map(|m| &m.setting)
        .filter(|s| s.type_name() == SETTING && s.major() == Some(1))
        .find_map(|s| Config::parse(&s.value).ok())
}

/// The recovery-key escrow this setting asks for, in the shape of `windows.bitlocker@1`.
pub fn escrow_config(merged: &MergedPolicy) -> Option<crate::bitlocker::Config> {
    let c = config(merged).filter(|c| c.escrow_recovery_key)?;
    crate::bitlocker::Config::parse(&json!({
        "escrow_recovery_keys": true,
        "volumes": if c.drives == Drives::Fixed { "fixed" } else { "os" },
        "add_recovery_key_if_missing": true,
        "replace_existing_key": false,
        "remove_unescrowed_keys": true,
        "rotate_every_days": 0,
        "after_view_grace_hours": c.after_view_grace_hours,
    }))
    .ok()
}

// ---- Windows ----

/// A BitLocker key protector: its ID and WMI type number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protector {
    pub id: String,
    pub kind: i64,
}

/// A volume as WMI shows it (no secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinVolume {
    pub volume: crate::bitlocker::Volume,
    /// 0 decrypted, 1 encrypted, 2 encrypting, 3 decrypting, 4 encryption paused, 5 decryption paused.
    pub conversion: i64,
    pub protectors: Vec<Protector>,
}

/// TPM-bound protector types: TPM, TPM + PIN, TPM + startup key, TPM + PIN + startup key.
const TPM_KINDS: [i64; 4] = [1, 4, 5, 6];

impl WinVolume {
    pub fn system(&self) -> bool {
        self.volume.volume_type == 0
    }
    pub fn encrypted(&self) -> bool {
        matches!(self.conversion, 1 | 2 | 4)
    }
    fn has(&self, kinds: &[i64]) -> bool {
        self.protectors.iter().any(|p| kinds.contains(&p.kind))
    }
    pub fn unlock(&self) -> Vec<Unlock> {
        let mut u: Vec<Unlock> = self
            .protectors
            .iter()
            .map(|p| match p.kind {
                1 => Unlock::Tpm,
                2 if self.system() => Unlock::StartupKey,
                2 => Unlock::AutoUnlock,
                3 => Unlock::RecoveryKey,
                4 => Unlock::TpmPin,
                5 => Unlock::TpmKey,
                6 => Unlock::TpmPinKey,
                8 => Unlock::Passphrase,
                _ => Unlock::Unknown,
            })
            .collect();
        u.sort();
        u.dedup();
        u
    }
    fn drive(&self) -> Drive {
        Drive {
            label: self.volume.label(),
            system: self.system(),
            encrypted: self.encrypted(),
            unlock: if self.encrypted() {
                self.unlock()
            } else {
                vec![]
            },
        }
    }
}

/// Every encryptable fixed volume with its protectors, and whether the TPM is ready.
pub fn discover_win(sys: &dyn Sys) -> Result<(Vec<WinVolume>, Option<bool>)> {
    let script = format!(
        "$op = 'dlist'; $o = [ordered]@{{}}; \
         try {{ $t = Get-Tpm -ErrorAction Stop; $o.tpm_ready = [bool]$t.TpmReady }} catch {{ $o.tpm_ready = $null }}; \
         $o.volumes = @(Get-CimInstance -Namespace '{NS}' -ClassName Win32_EncryptableVolume -ErrorAction Stop | ForEach-Object {{ \
         $v = $_; $cs = Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus; \
         $ids = @((Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectors -Arguments @{{KeyProtectorType = [uint32]0}}).VolumeKeyProtectorID | Where-Object {{ $_ }}); \
         $p = @($ids | ForEach-Object {{ [ordered]@{{ id = [string]$_; type = [int](Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectorType -Arguments @{{VolumeKeyProtectorID = [string]$_}}).KeyProtectorType }} }}); \
         [ordered]@{{ id = [string]$v.DeviceID; mount = [string]$v.DriveLetter; type = [int]$v.VolumeType; conversion = [int]$cs.ConversionStatus; protectors = $p }} }}); \
         ConvertTo-Json -Compress -Depth 5 -InputObject $o"
    );
    let o = crate::bitlocker::powershell(sys, &script)?;
    if !o.ok() {
        bail!("listing BitLocker volumes failed: {}", o.text());
    }
    parse_win(o.stdout.trim())
}

fn parse_win(s: &str) -> Result<(Vec<WinVolume>, Option<bool>)> {
    let v: Value = serde_json::from_str(if s.is_empty() { "{}" } else { s })
        .context("BitLocker volume list is not JSON")?;
    let list = match &v["volumes"] {
        Value::Array(a) => a.clone(),
        Value::Null => vec![],
        o => vec![o.clone()],
    };
    let mut out = vec![];
    for x in list {
        let Some(guid) = x["id"]
            .as_str()
            .and_then(vault::bitlocker_account)
            .and_then(|a| a.strip_prefix(vault::BITLOCKER_PREFIX).map(String::from))
        else {
            continue;
        };
        let vtype = x["type"].as_i64().unwrap_or(-1);
        // Removable drives leave the device: never covered.
        if !matches!(vtype, 0 | 1) {
            continue;
        }
        let mount = x["mount"]
            .as_str()
            .filter(|m| m.len() == 2 && m.ends_with(':') && m.as_bytes()[0].is_ascii_alphabetic())
            .map(|m| m.to_ascii_uppercase());
        let protectors: Vec<Protector> = match &x["protectors"] {
            Value::Array(a) => a.clone(),
            Value::Null => vec![],
            o => vec![o.clone()],
        }
        .iter()
        .filter_map(|p| {
            Some(Protector {
                id: vault::normalize_key_id(p["id"].as_str()?)?,
                kind: p["type"].as_i64()?,
            })
        })
        .collect();
        let recovery_ids = protectors
            .iter()
            .filter(|p| p.kind == 3)
            .map(|p| p.id.clone())
            .collect();
        out.push(WinVolume {
            volume: crate::bitlocker::Volume {
                guid,
                mount,
                volume_type: vtype,
                recovery_ids,
            },
            conversion: x["conversion"].as_i64().unwrap_or(-1),
            protectors,
        });
    }
    Ok((out, v["tpm_ready"].as_bool()))
}

fn covered(cfg: &Config, v: &WinVolume) -> bool {
    v.system() || cfg.drives == Drives::Fixed
}

/// Volume GUIDs of covered drives the agent will encrypt (so the vault round escrows their
/// recovery key first). Empty off Windows, without the setting, or when it doesn't require
/// encryption. The system drive only with a ready TPM.
pub fn to_encrypt(sys: &dyn Sys, merged: &MergedPolicy) -> Vec<String> {
    let Some(cfg) = config(merged).filter(|c| c.require_encryption && c.escrow_recovery_key) else {
        return vec![];
    };
    if sys.platform() != Platform::Windows {
        return vec![];
    }
    let Ok((vols, tpm)) = discover_win(sys) else {
        return vec![];
    };
    vols.iter()
        .filter(|v| covered(&cfg, v) && v.conversion == 0)
        .filter(|v| !v.system() || tpm == Some(true))
        .map(|v| v.volume.guid.clone())
        .collect()
}

/// The BitLocker policy values a TPM + PIN (or startup key) unlock needs. TPM only needs none,
/// so nothing is written then and Windows' own defaults stay.
///
/// With `prompt` (Windows' own PIN prompt is on, see [`windows_prompt`]) the startup
/// authentication is *required* rather than allowed, as the BitLocker CSP's
/// `SystemDrivesRequireStartupAuthentication` with "Require startup PIN with TPM" writes it:
/// that is what makes Windows ask a user whose drive has no PIN yet.
fn policy_values(cfg: &Config, prompt: bool) -> Vec<(&'static str, RegValue)> {
    if cfg.startup_unlock == de::StartupUnlock::Tpm {
        return vec![];
    }
    let (other, pin) = if prompt { (0, 1) } else { (2, 2) };
    let mut v = vec![
        ("UseAdvancedStartup", RegValue::Dword(1)),
        ("EnableBDEWithNoTPM", RegValue::Dword(0)),
        ("UseTPM", RegValue::Dword(other)),
        ("UseTPMPIN", RegValue::Dword(pin)),
        ("UseTPMKey", RegValue::Dword(other)),
        ("UseTPMKeyPIN", RegValue::Dword(other)),
        ("MinimumPIN", RegValue::Dword(cfg.min_pin_length)),
    ];
    if cfg.startup_unlock.needs_pin() {
        // CSP SystemDrivesDisallowStandardUsersCanChangePIN.
        if !cfg.users_can_change_pin {
            v.push(("DisallowStandardUserPINReset", RegValue::Dword(1)));
        }
        // CSP SystemDrivesEnablePrebootInputProtectorsOnSlates.
        if cfg.pin_on_touch_devices {
            v.push(("OSEnablePrebootInputProtectorsOnSlates", RegValue::Dword(1)));
        }
    }
    v
}

/// The BitLocker CSP values Windows' own standard-user PIN prompt needs (Windows 11 Insider
/// build 28120.3722 and later): device encryption required, silently, also for standard users.
fn csp_values(prompt: bool) -> Vec<(&'static str, RegValue)> {
    if !prompt {
        return vec![];
    }
    vec![
        ("RequireDeviceEncryption", RegValue::Dword(1)),
        ("AllowWarningForOtherDiskEncryption", RegValue::Dword(0)),
        ("AllowStandardUserEncryption", RegValue::Dword(1)),
    ]
}

/// Whether Windows' own PIN prompt may be turned on now (`Ok`), or why it waits. It needs
/// `windows_pin_prompt` with TPM + PIN and a ready TPM, and **every** fixed drive already
/// encrypted: `RequireDeviceEncryption` would otherwise let Windows encrypt a drive itself,
/// before MyDM has stored its recovery key (contract §22).
fn windows_prompt(cfg: &Config, vols: &[WinVolume], tpm: Option<bool>) -> Result<(), String> {
    if !cfg.windows_pin_prompt || !cfg.startup_unlock.needs_pin() {
        return Err(String::new());
    }
    if tpm != Some(true) {
        return Err("Windows' own PIN prompt waits for a ready TPM".into());
    }
    if vols.is_empty() || !vols.iter().any(WinVolume::system) {
        return Err("Windows' own PIN prompt waits: the Windows drive was not found".into());
    }
    if let Some(v) = vols.iter().find(|v| !v.encrypted()) {
        return Err(format!(
            "Windows' own PIN prompt waits until {} is encrypted",
            v.volume.label()
        ));
    }
    Ok(())
}

fn run_ps(sys: &dyn Sys, op: &str, v: &crate::bitlocker::Volume, body: &str) -> Result<String> {
    let script = format!("$op = '{op}'; {}; {body}", crate::bitlocker::find_volume(v));
    let o = crate::bitlocker::powershell(sys, &script)?;
    if !o.ok() {
        bail!("{op} on {} failed: {}", v.label(), explain(&o.text()));
    }
    Ok(o.stdout.trim().to_string())
}

/// BitLocker errors an admin can act on, in plain words before the raw text.
fn explain(text: &str) -> String {
    // FVE_E_BOOTABLE_CDDVD, seen on the lab VM with the install ISO still attached.
    if text.contains("0x80310030") {
        return format!(
            "a bootable CD, DVD or USB drive is inserted: remove it so BitLocker can add the TPM unlock ({})",
            text.lines().next().unwrap_or_default().trim()
        );
    }
    text.to_string()
}

fn check(method: &str) -> String {
    format!("if ($r.ReturnValue -ne 0) {{ throw ('{method}: 0x{{0:X8}}' -f $r.ReturnValue) }}")
}

fn add_tpm(sys: &dyn Sys, v: &crate::bitlocker::Volume) -> Result<()> {
    run_ps(
        sys,
        "tpm",
        v,
        &format!(
            "$r = Invoke-CimMethod -InputObject $v -MethodName ProtectKeyWithTPM -Arguments @{{FriendlyName = 'MyDM'}}; {}",
            check("ProtectKeyWithTPM")
        ),
    )
    .map(|_| ())
}

fn auto_unlock(sys: &dyn Sys, v: &crate::bitlocker::Volume) -> Result<()> {
    run_ps(
        sys,
        "autounlock",
        v,
        &format!(
            "$r = Invoke-CimMethod -InputObject $v -MethodName ProtectKeyWithExternalKey -Arguments @{{FriendlyName = 'MyDM'}}; {}; \
             $id = $r.VolumeKeyProtectorID; $r = Invoke-CimMethod -InputObject $v -MethodName EnableAutoUnlock -Arguments @{{VolumeKeyProtectorID = $id}}; {}",
            check("ProtectKeyWithExternalKey"),
            check("EnableAutoUnlock")
        ),
    )
    .map(|_| ())
}

fn encrypt(sys: &dyn Sys, v: &crate::bitlocker::Volume, cfg: &Config) -> Result<()> {
    // EncryptionMethod 6 XTS-AES 128, 7 XTS-AES 256; flag 1 = used space only.
    let method = if cfg.method == de::Method::XtsAes128 {
        6
    } else {
        7
    };
    let flags = u32::from(cfg.used_space_only);
    run_ps(
        sys,
        "encrypt",
        v,
        &format!(
            "$r = Invoke-CimMethod -InputObject $v -MethodName Encrypt -Arguments @{{EncryptionMethod = [uint32]{method}; EncryptionFlags = [uint32]{flags}}}; {}",
            check("Encrypt")
        ),
    )
    .map(|_| ())
}

fn delete_protector(sys: &dyn Sys, v: &crate::bitlocker::Volume, id: &str) -> Result<()> {
    let id = vault::normalize_key_id(id).context("bad protector ID")?;
    run_ps(
        sys,
        "delprot",
        v,
        &format!(
            "$r = Invoke-CimMethod -InputObject $v -MethodName DeleteKeyProtector -Arguments @{{VolumeKeyProtectorID = '{id}'}}; {}",
            check("DeleteKeyProtector")
        ),
    )
    .map(|_| ())
}

/// Add the TPM + PIN protector to the system drive with `pin` on standard input, replacing a
/// TPM-only protector (BitLocker allows one TPM-based protector per drive). If adding fails after
/// the TPM protector was removed, the TPM protector is put back.
fn add_tpm_pin(sys: &dyn Sys, v: &WinVolume, pin: &str) -> Result<()> {
    let old: Vec<String> = v
        .protectors
        .iter()
        .filter(|p| p.kind == 1)
        .map(|p| p.id.clone())
        .collect();
    for id in &old {
        delete_protector(sys, &v.volume, id)?;
    }
    let script = format!(
        "$op = 'tpmpin'; $pin = [Console]::In.ReadLine().Trim(); {}; \
         $r = Invoke-CimMethod -InputObject $v -MethodName ProtectKeyWithTPMAndPIN -Arguments @{{FriendlyName = 'MyDM'; PIN = $pin}}; \
         Remove-Variable pin; {}",
        crate::bitlocker::find_volume(&v.volume),
        check("ProtectKeyWithTPMAndPIN")
    );
    let o = sys.run_input(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        format!("{pin}\r\n").as_bytes(),
    )?;
    if !o.ok() {
        let why = o.text();
        if !old.is_empty() {
            if let Err(e) = add_tpm(sys, &v.volume) {
                tracing::error!(error = %format!("{e:#}"), "putting the TPM protector back failed");
            }
        }
        bail!("adding the startup PIN failed: {why}");
    }
    Ok(())
}

/// What [`enforce`] did and found.
#[derive(Debug, Default)]
pub struct Outcome {
    pub problems: Vec<String>,
    /// Drives it started encrypting.
    pub started: Vec<String>,
    /// The user must set a startup PIN of at least this many digits.
    pub pin_needed: Option<u32>,
    /// Linux: the user must give the drive's passphrase once (`Some(true)`: and a new PIN).
    pub luks_setup: Option<bool>,
    /// A startup PIN is set and the user may change it to one of at least this many digits.
    pub pin_change: Option<u32>,
}

/// After the vault round: encrypt what is due (recovery key escrowed and on the drive first),
/// add the TPM unlock, and work out whether the user must set a startup PIN. Never fails the round.
pub fn enforce(sys: &dyn Sys, merged: &MergedPolicy, st: &State) -> Outcome {
    let mut out = Outcome::default();
    let Some(cfg) = config(merged) else {
        return out;
    };
    match sys.platform() {
        Platform::Windows => enforce_win(sys, &cfg, st, &mut out),
        Platform::Linux => enforce_linux(sys, &cfg, st, &mut out),
        _ => {}
    }
    out
}

fn enforce_win(sys: &dyn Sys, cfg: &Config, st: &State, out: &mut Outcome) {
    let (vols, tpm) = match discover_win(sys) {
        Ok(v) => v,
        Err(e) => {
            out.problems.push(format!("disk encryption: {e:#}"));
            return;
        }
    };
    let system_encrypted = vols.iter().any(|v| v.system() && v.encrypted());
    for v in vols.iter().filter(|v| covered(cfg, v)) {
        let label = v.volume.label();
        // The recovery key the vault holds is on the drive (or escrow is off).
        let escrowed = !cfg.escrow_recovery_key
            || st
                .vault
                .get(&v.volume.account())
                .and_then(|h| h.os_marker.as_ref())
                .is_some_and(|m| v.volume.recovery_ids.contains(m));
        if v.conversion == 0 && cfg.require_encryption {
            if v.system() && tpm != Some(true) {
                if cfg.require_tpm {
                    out.problems.push(format!(
                        "disk encryption: {label}: no ready TPM, not encrypted"
                    ));
                }
                continue;
            }
            if !v.system() && !system_encrypted {
                continue; // data drives unlock with the system drive: it goes first
            }
            if !escrowed {
                out.problems.push(format!(
                    "disk encryption: {label}: waiting for its recovery key to be stored"
                ));
                continue;
            }
            let step = if v.system() {
                if v.has(&TPM_KINDS) {
                    Ok(())
                } else {
                    add_tpm(sys, &v.volume)
                }
            } else if v.has(&[2]) {
                Ok(())
            } else {
                auto_unlock(sys, &v.volume)
            };
            match step.and_then(|_| encrypt(sys, &v.volume, cfg)) {
                Ok(()) => {
                    tracing::info!(volume = %label, "BitLocker encryption started");
                    out.started.push(label);
                }
                Err(e) => out.problems.push(format!("disk encryption: {e:#}")),
            }
            continue;
        }
        // Encrypted system drive without a TPM unlock (e.g. password only): add the TPM.
        // With Windows' own PIN prompt on, TPM alone is not allowed: the PIN step adds TPM + PIN.
        let tpm_only_allowed = !(cfg.windows_pin_prompt && cfg.startup_unlock.needs_pin());
        if v.system()
            && v.encrypted()
            && !v.has(&TPM_KINDS)
            && tpm == Some(true)
            && tpm_only_allowed
        {
            if let Err(e) = add_tpm(sys, &v.volume) {
                out.problems.push(format!("disk encryption: {e:#}"));
            }
        }
    }
    if cfg.startup_unlock.needs_pin() && tpm == Some(true) {
        let system = vols.iter().find(|v| v.system());
        if system.is_some_and(|v| !v.has(&[4, 6])) {
            out.pin_needed = Some(cfg.min_pin_length);
        } else if system.is_some() && cfg.users_can_change_pin {
            out.pin_change = Some(cfg.min_pin_length);
        }
    }
}

/// The local socket's `set_startup_pin`: add the TPM + PIN unlock to the system drive. Only
/// while the held policy asks for TPM + PIN and the drive has no PIN yet (changing a PIN is done
/// in Windows itself). The PIN goes to PowerShell on standard input and nowhere else.
pub fn set_pin(
    sys: &dyn Sys,
    merged: &MergedPolicy,
    pin: Option<&str>,
    passphrase: Option<&str>,
) -> Result<(), String> {
    let cfg = config(merged).ok_or("the policy doesn't ask for a startup PIN")?;
    if sys.platform() == Platform::Linux {
        return stash_linux(sys, &cfg, pin, passphrase);
    }
    if !cfg.startup_unlock.needs_pin() {
        return Err("the policy doesn't ask for a startup PIN".into());
    }
    let pin = pin.ok_or("no PIN given")?;
    cfg.pin_ok(pin)?;
    match sys.platform() {
        Platform::Windows => {
            let (vols, tpm) = discover_win(sys).map_err(|e| format!("{e:#}"))?;
            if tpm != Some(true) {
                return Err("this PC has no ready TPM".into());
            }
            let v = vols
                .iter()
                .find(|v| v.system())
                .ok_or("the Windows drive was not found")?;
            if v.has(&[4, 6]) {
                return Err("a startup PIN is already set; change it in Windows".into());
            }
            add_tpm_pin(sys, v, pin).map_err(|e| format!("{e:#}"))
        }
        _ => Err("setting a startup PIN is not supported on this device yet".into()),
    }
}

/// The local socket's `change_startup_pin` (docs/contracts/v1.md §22, 5 Dec 2026): replace the
/// system drive's startup PIN with `pin`, while the held policy asks for TPM + PIN, lets users
/// change it (`users_can_change_pin`) and a PIN is set. Windows: BitLocker's own `ChangePIN`, the
/// PIN on standard input. Linux: the TPM unlock enrolled again with the new PIN, authorised by
/// the drive's `passphrase` (environment only), the old TPM slot wiped after the new one is in.
pub fn change_pin(
    sys: &dyn Sys,
    merged: &MergedPolicy,
    pin: Option<&str>,
    passphrase: Option<&str>,
) -> Result<(), String> {
    let cfg = config(merged).ok_or("the policy doesn't use a startup PIN")?;
    if !cfg.startup_unlock.needs_pin() {
        return Err("the policy doesn't use a startup PIN".into());
    }
    if !cfg.users_can_change_pin {
        return Err("your organisation doesn't let you change the startup PIN".into());
    }
    let pin = pin.ok_or("no PIN given")?;
    cfg.pin_ok(pin)?;
    match sys.platform() {
        Platform::Windows => {
            let (vols, _) = discover_win(sys).map_err(|e| format!("{e:#}"))?;
            let v = vols
                .iter()
                .find(|v| v.system())
                .ok_or("the Windows drive was not found")?;
            let p = v
                .protectors
                .iter()
                .find(|p| p.kind == 4 || p.kind == 6)
                .ok_or("no startup PIN is set yet")?;
            change_tpm_pin(sys, v, &p.id, pin).map_err(|e| format!("{e:#}"))
        }
        Platform::Linux => {
            let passphrase = passphrase.ok_or("the drive's current passphrase is needed")?;
            if passphrase.is_empty() || passphrase.len() > 512 {
                return Err("the drive's current passphrase is needed".into());
            }
            let vols = discover_linux(sys);
            let (v, m) = linux_root(&vols).ok_or("the system drive is not LUKS-encrypted")?;
            if !v.unlock.contains(&Unlock::TpmPin) {
                return Err("no startup PIN is set yet".into());
            }
            let o = sys
                .run_input(
                    "cryptsetup",
                    &["open", "--test-passphrase", "--key-file=-", &m.device],
                    passphrase.as_bytes(),
                )
                .map_err(|e| e.to_string())?;
            if !o.ok() {
                return Err("that passphrase doesn't open the drive".into());
            }
            let o = sys
                .run_env(
                    "systemd-cryptenroll",
                    &[
                        m.device.as_str(),
                        "--tpm2-device=auto",
                        "--tpm2-pcrs=7",
                        "--wipe-slot=tpm2",
                        "--tpm2-with-pin=yes",
                    ],
                    &[("PASSWORD", passphrase), ("NEWPIN", pin)],
                )
                .map_err(|e| e.to_string())?;
            if !o.ok() {
                return Err(format!("changing the PIN failed: {}", o.text()));
            }
            Ok(())
        }
        _ => Err("changing the startup PIN is not supported on this device".into()),
    }
}

/// BitLocker's `ChangePIN` on the TPM + PIN protector `id`, the new PIN on standard input.
fn change_tpm_pin(sys: &dyn Sys, v: &WinVolume, id: &str, pin: &str) -> Result<()> {
    let id = vault::normalize_key_id(id).context("bad protector ID")?;
    let script = format!(
        "$op = 'changepin'; $pin = [Console]::In.ReadLine().Trim(); {}; \
         $r = Invoke-CimMethod -InputObject $v -MethodName ChangePIN -Arguments @{{VolumeKeyProtectorID = '{id}'; NewPIN = $pin}}; \
         Remove-Variable pin; {}",
        crate::bitlocker::find_volume(&v.volume),
        check("ChangePIN")
    );
    let o = sys.run_input(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        format!("{pin}\r\n").as_bytes(),
    )?;
    if !o.ok() {
        bail!("changing the startup PIN failed: {}", explain(&o.text()));
    }
    Ok(())
}

/// Linux `set_startup_pin`: check the passphrase opens the root volume now (so the user hears
/// at once if it's wrong), then keep both for the next round, which escrows the recovery key and
/// enrols the TPM with them.
fn stash_linux(
    sys: &dyn Sys,
    cfg: &Config,
    pin: Option<&str>,
    passphrase: Option<&str>,
) -> Result<(), String> {
    let passphrase = passphrase.ok_or("the drive's current passphrase is needed")?;
    if passphrase.is_empty() || passphrase.len() > 512 {
        return Err("the drive's current passphrase is needed".into());
    }
    if let Some(why) = linux_unsupported(sys) {
        return Err(why.to_string());
    }
    let vols = discover_linux(sys);
    let (v, m) = linux_root(&vols).ok_or("the system drive is not LUKS-encrypted")?;
    // A PIN only when the TPM unlock isn't enrolled yet; afterwards the passphrase is only
    // needed to replace the recovery key, and a PIN sent along is ignored.
    let enrolled = v.unlock.contains(&Unlock::TpmPin)
        || (!cfg.startup_unlock.needs_pin() && v.unlock.contains(&Unlock::Tpm));
    let pin = if cfg.startup_unlock.needs_pin() && !enrolled {
        let p = pin.ok_or("no PIN given")?;
        cfg.pin_ok(p)?;
        Some(p.to_string())
    } else {
        None
    };
    let o = sys
        .run_input(
            "cryptsetup",
            &["open", "--test-passphrase", "--key-file=-", &m.device],
            passphrase.as_bytes(),
        )
        .map_err(|e| e.to_string())?;
    if !o.ok() {
        return Err("that passphrase doesn't open the drive".into());
    }
    *PENDING.lock().unwrap_or_else(|e| e.into_inner()) = Some(LuksSecrets {
        passphrase: passphrase.to_string(),
        pin,
    });
    Ok(())
}

// ---- Linux ----

/// A LUKS device behind a mounted file system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxVolume {
    pub mount: String,
    /// The LUKS block device (`/dev/sda3`), when there is one.
    pub luks_device: Option<String>,
    /// The LUKS header UUID.
    pub luks_uuid: Option<String>,
    pub encrypted: bool,
    pub unlock: Vec<Unlock>,
    /// LUKS key slot numbers in use.
    pub keyslots: Vec<String>,
}

/// How a LUKS2 header says the drive unlocks: tokens (systemd-tpm2 with or without a PIN,
/// systemd-fido2, systemd-recovery) and keyslots no token uses (passphrases).
pub fn luks_unlocks(metadata: &Value) -> Vec<Unlock> {
    let mut out = vec![];
    let mut token_slots: Vec<String> = vec![];
    if let Some(tokens) = metadata["tokens"].as_object() {
        for t in tokens.values() {
            for s in t["keyslots"].as_array().into_iter().flatten() {
                if let Some(s) = s.as_str() {
                    token_slots.push(s.to_string());
                }
            }
            out.push(match t["type"].as_str().unwrap_or_default() {
                "systemd-tpm2" if t["tpm2-pin"].as_bool() == Some(true) => Unlock::TpmPin,
                "systemd-tpm2" => Unlock::Tpm,
                "systemd-fido2" => Unlock::Fido2,
                "systemd-recovery" => Unlock::RecoveryKey,
                _ => Unlock::Unknown,
            });
        }
    }
    if let Some(slots) = metadata["keyslots"].as_object() {
        if slots.keys().any(|k| !token_slots.contains(k)) {
            out.push(Unlock::Passphrase);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Mounted local file systems and how their LUKS layer (if any) unlocks.
pub fn discover_linux(sys: &dyn Sys) -> Vec<LinuxVolume> {
    let Ok(o) = sys.run(
        "lsblk",
        &["-J", "-s", "-p", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT,UUID"],
    ) else {
        return vec![];
    };
    let Ok(tree) = serde_json::from_str::<Value>(&o.stdout) else {
        return vec![];
    };
    fn below(v: &Value, crypt: &mut bool, luks: &mut Option<(String, Option<String>)>) {
        for c in v["children"].as_array().into_iter().flatten() {
            if c["type"] == "crypt" {
                *crypt = true;
            }
            if c["fstype"] == "crypto_LUKS" && luks.is_none() {
                if let Some(n) = c["name"].as_str() {
                    *luks = Some((n.to_string(), c["uuid"].as_str().map(String::from)));
                }
            }
            below(c, crypt, luks);
        }
    }
    let mut out = vec![];
    for d in tree["blockdevices"].as_array().into_iter().flatten() {
        let Some(mount) = d["mountpoint"].as_str() else {
            continue;
        };
        if mount.starts_with("[SWAP]") || mount.starts_with("/snap/") {
            continue;
        }
        let (mut crypt, mut luks) = (d["type"] == "crypt", None);
        below(d, &mut crypt, &mut luks);
        // Only plain device paths reach cryptsetup.
        let (luks, uuid) = match luks {
            Some((p, u)) if safe_device(&p) => (Some(p), u.filter(|u| is_uuid(u))),
            _ => (None, None),
        };
        let meta = luks.as_deref().and_then(|dev| luks_metadata(sys, dev));
        out.push(LinuxVolume {
            mount: mount.to_string(),
            luks_device: luks,
            luks_uuid: uuid.map(|u| u.to_ascii_lowercase()),
            encrypted: crypt,
            unlock: meta.as_ref().map(luks_unlocks).unwrap_or_default(),
            keyslots: meta.as_ref().map(keyslots).unwrap_or_default(),
        });
    }
    out.sort_by(|a, b| a.mount.cmp(&b.mount));
    out
}

fn safe_device(p: &str) -> bool {
    p.starts_with("/dev/")
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/_-.".contains(c))
}

fn is_uuid(u: &str) -> bool {
    vault::luks_account(u).is_some()
}

fn luks_metadata(sys: &dyn Sys, dev: &str) -> Option<Value> {
    sys.run("cryptsetup", &["luksDump", "--dump-json-metadata", dev])
        .ok()
        .filter(|o| o.ok())
        .and_then(|o| serde_json::from_str::<Value>(&o.stdout).ok())
}

fn keyslots(meta: &Value) -> Vec<String> {
    let mut k: Vec<String> = meta["keyslots"]
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    k.sort();
    k
}

/// Linux TPM: a TPM 2.0 the kernel sees.
pub fn linux_tpm(sys: &dyn Sys) -> Option<bool> {
    let v = sys
        .read_string(std::path::Path::new(
            "/sys/class/tpm/tpm0/tpm_version_major",
        ))
        .ok()?;
    Some(v.is_some_and(|v| v.trim() == "2"))
}

fn linux_drives(vols: &[LinuxVolume], cfg: &Config) -> Vec<Drive> {
    vols.iter()
        // Fixed data drives: other encrypted mounts under the usual data places.
        .filter(|v| v.mount == "/" || (cfg.drives == Drives::Fixed && v.encrypted))
        .map(|v| Drive {
            label: v.mount.clone(),
            system: v.mount == "/",
            encrypted: v.encrypted,
            unlock: v.unlock.clone(),
        })
        .collect()
}

/// A LUKS root volume the vault manages (`luks:<uuid>`).
#[derive(Debug, Clone)]
pub struct LuksManaged {
    pub device: String,
    pub uuid: String,
    pub keyslots: Vec<String>,
}

/// Secrets the user gave through the tray for this round only: the drive's current passphrase
/// and the new PIN. Held in this process's memory until the round has used them; never written
/// to disk, logged or sent anywhere.
struct LuksSecrets {
    passphrase: String,
    pin: Option<String>,
}

static PENDING: std::sync::Mutex<Option<LuksSecrets>> = std::sync::Mutex::new(None);

/// Set by the vault round when a LUKS recovery key is due for replacement (after a view, on
/// request, after a rollback) but the user hasn't given the drive's passphrase yet; read and
/// cleared by `enforce` in the same round, so the tray asks for the passphrase alone.
static PASSPHRASE_WANTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The passphrase the user gave, for the vault round (`credentials::rotate_luks`).
pub fn pending_passphrase() -> Option<String> {
    PENDING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|s| s.passphrase.clone())
}

/// The vault round needs the drive's passphrase to replace a recovery key: this round's
/// `enforce` asks the tray for it.
pub fn want_passphrase() {
    PASSPHRASE_WANTED.store(true, std::sync::atomic::Ordering::SeqCst);
}

fn take_pending() -> Option<LuksSecrets> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Why this Linux device can't get a TPM unlock from the agent, or `None` when it can.
pub fn linux_unsupported(sys: &dyn Sys) -> Option<&'static str> {
    if linux_tpm(sys) != Some(true) {
        return Some("no TPM 2.0 found");
    }
    let has = |p: &str| sys.path_exists(std::path::Path::new(p));
    if !has("/usr/bin/systemd-cryptenroll") {
        return Some(
            "systemd-cryptenroll is not installed (systemd 248 or newer; package systemd-cryptsetup on Debian and Ubuntu)",
        );
    }
    // The start-up image must be able to unlock with a TPM: dracut builds one that can.
    if !has("/usr/bin/dracut") && !has("/usr/sbin/dracut") {
        return Some(
            "the start-up image (initramfs) can't unlock with a TPM here; dracut is needed",
        );
    }
    // dracut refuses to build with its tpm2-tss module when the `tpm2` program is missing, as on
    // a stock Ubuntu 26.04: say so before anything is enrolled.
    if !has("/usr/bin/tpm2") {
        return Some("tpm2-tools is not installed (dracut needs it for the TPM unlock)");
    }
    None
}

/// Whether installing tools can give this Linux device a TPM unlock (automatic setup, contract
/// §48): a TPM 2.0, a start-up image made with dracut and an encrypted root.
pub fn linux_tools_useful(sys: &dyn Sys) -> bool {
    let has = |p: &str| sys.path_exists(std::path::Path::new(p));
    linux_tpm(sys) == Some(true)
        && (has("/usr/bin/dracut") || has("/usr/sbin/dracut"))
        && linux_root(&discover_linux(sys)).is_some()
}

/// Whether the root drive is encrypted, so the start may ask for its passphrase.
pub fn linux_root_encrypted(sys: &dyn Sys) -> bool {
    linux_root(&discover_linux(sys)).is_some()
}

/// The root file system's LUKS volume.
fn linux_root(vols: &[LinuxVolume]) -> Option<(&LinuxVolume, LuksManaged)> {
    let v = vols.iter().find(|v| v.mount == "/")?;
    let m = LuksManaged {
        device: v.luks_device.clone()?,
        uuid: v.luks_uuid.clone()?,
        keyslots: v.keyslots.clone(),
    };
    Some((v, m))
}

/// The vault target for the root LUKS volume's recovery key (Linux, escrow on, the agent able to
/// enrol). The volume's `Target` rotates only while the user's passphrase is at hand.
pub fn luks_targets(merged: &MergedPolicy, sys: &dyn Sys) -> Vec<crate::credentials::Target> {
    let Some(cfg) = config(merged).filter(|c| c.escrow_recovery_key) else {
        return vec![];
    };
    if sys.platform() != Platform::Linux || linux_unsupported(sys).is_some() {
        return vec![];
    }
    let vols = discover_linux(sys);
    let Some((v, m)) = linux_root(&vols) else {
        return vec![];
    };
    vec![crate::credentials::Target {
        account: format!("{}{}", vault::LUKS_PREFIX, m.uuid),
        grace_hours: cfg.after_view_grace_hours,
        rotate_every_days: 0,
        label: Some(v.mount.clone()),
        kind: Kind::Luks(m),
    }]
}

/// Add `new` as a passphrase key slot, authorised by `current`; returns the new slot number.
/// Secrets go to systemd-cryptenroll in its environment only.
pub fn luks_add_password(sys: &dyn Sys, dev: &str, current: &str, new: &str) -> Result<String> {
    let before = luks_metadata(sys, dev)
        .map(|m| keyslots(&m))
        .unwrap_or_default();
    let o = sys.run_env(
        "systemd-cryptenroll",
        &[dev, "--password"],
        &[("PASSWORD", current), ("NEWPASSWORD", new)],
    )?;
    if !o.ok() {
        bail!("adding the recovery key failed: {}", o.text());
    }
    // "New password enrolled as key slot 2."
    let from_output = o.text().split("key slot").nth(1).and_then(|r| {
        let n: String = r
            .trim()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        (!n.is_empty()).then_some(n)
    });
    let from_diff = || {
        let after = luks_metadata(sys, dev)
            .map(|m| keyslots(&m))
            .unwrap_or_default();
        after.into_iter().find(|k| !before.contains(k))
    };
    from_output
        .or_else(from_diff)
        .context("couldn't tell which key slot holds the new recovery key")
}

/// Remove one key slot (an old recovery key), authorised by `current`.
pub fn luks_wipe_slot(sys: &dyn Sys, dev: &str, slot: &str, current: &str) -> Result<()> {
    if slot.is_empty() || !slot.chars().all(|c| c.is_ascii_digit()) {
        bail!("bad key slot `{slot}`");
    }
    let o = sys.run_env(
        "systemd-cryptenroll",
        &[dev, &format!("--wipe-slot={slot}")],
        &[("PASSWORD", current)],
    )?;
    if !o.ok() {
        bail!("removing key slot {slot} failed: {}", o.text());
    }
    Ok(())
}

/// Enrol the TPM (with the PIN when given), replacing earlier TPM enrolments, then make the
/// start-up image use it: `tpm2-device=auto` on the volume's /etc/crypttab line and dracut's
/// tpm2-tss module, then `dracut -f`. The passphrase slot is never removed, so the drive still
/// opens with it if the TPM unlock fails.
fn luks_enrol_tpm(sys: &dyn Sys, m: &LuksManaged, current: &str, pin: Option<&str>) -> Result<()> {
    let mut args = vec![
        m.device.as_str(),
        "--tpm2-device=auto",
        "--tpm2-pcrs=7",
        "--wipe-slot=tpm2",
    ];
    let mut env = vec![("PASSWORD", current)];
    if let Some(p) = pin {
        args.push("--tpm2-with-pin=yes");
        env.push(("NEWPIN", p));
    }
    let o = sys.run_env("systemd-cryptenroll", &args, &env)?;
    if !o.ok() {
        bail!("enrolling the TPM failed: {}", o.text());
    }
    let tab_path = std::path::Path::new("/etc/crypttab");
    let tab = sys.read_string(tab_path)?.unwrap_or_default();
    let (tab, changed) = crypttab_with_tpm(&tab, &m.uuid, &m.device);
    match changed {
        Some(true) => sys.write(tab_path, tab.as_bytes(), 0o600)?,
        Some(false) => {}
        None => bail!("the volume has no line in /etc/crypttab; add tpm2-device=auto by hand"),
    }
    // Marked as not rebuilt yet until dracut has finished, so a rebuild that fails or is cut
    // short (the service stopped, the device shut down) is done again in a later round, without
    // the passphrase: the TPM token is in the header by now.
    sys.write(
        Path::new(DRACUT_CONF),
        format!("{DRACUT_CONF_BODY}{IMAGE_PENDING}").as_bytes(),
        0o644,
    )?;
    rebuild_image(sys)
}

/// dracut's settings for the TPM unlock, written by [`luks_enrol_tpm`].
const DRACUT_CONF: &str = "/etc/dracut.conf.d/mydm-tpm2.conf";
const DRACUT_CONF_BODY: &str =
    "# Written by MyDM: TPM2 unlock of encrypted drives\nadd_dracutmodules+=\" tpm2-tss \"\n";
/// In [`DRACUT_CONF`] while the start-up image hasn't been rebuilt with it (lab run 14 Dec 2026:
/// an agent stopped during `dracut -f` left the token enrolled, the image without the TPM, and
/// the setting compliant).
const IMAGE_PENDING: &str = "# MyDM: the start-up image still has to be rebuilt\n";

/// The TPM unlock is enrolled but the start-up image doesn't have it yet.
fn image_pending(sys: &dyn Sys) -> bool {
    sys.read_string(Path::new(DRACUT_CONF))
        .ok()
        .flatten()
        .is_some_and(|c| c.contains(IMAGE_PENDING))
}

/// `dracut -f`, then [`DRACUT_CONF`] without the pending mark.
fn rebuild_image(sys: &dyn Sys) -> Result<()> {
    let o = sys.run("dracut", &["-f"])?;
    if !o.ok() {
        bail!("rebuilding the start-up image failed: {}", o.text());
    }
    sys.write(Path::new(DRACUT_CONF), DRACUT_CONF_BODY.as_bytes(), 0o644)?;
    Ok(())
}

/// Whether an encrypted drive opens with the TPM at start-up (`tpm2-device=` in /etc/crypttab):
/// then the start-up image needs tpm2-tools and systemd-cryptsetup to build, so automatic setup
/// keeps them once installed (`device_setup::take_back`), even after the setting is gone.
pub fn tpm_unlock_in_use(sys: &dyn Sys) -> bool {
    sys.read_string(Path::new("/etc/crypttab"))
        .ok()
        .flatten()
        .is_some_and(|tab| {
            tab.lines()
                .map(str::trim)
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split_whitespace().nth(3))
                .any(|opts| opts.split(',').any(|o| o.starts_with("tpm2-device=")))
        })
}

/// /etc/crypttab with `tpm2-device=auto` on the line for this volume (by `UUID=` or device).
/// `Some(true)` changed, `Some(false)` already there, `None` no line for the volume.
fn crypttab_with_tpm(tab: &str, uuid: &str, device: &str) -> (String, Option<bool>) {
    let mut found = None;
    let lines: Vec<String> = tab
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if l.trim_start().starts_with('#') || f.len() < 2 {
                return l.to_string();
            }
            let dev = f[1].trim_matches('"');
            let ours = dev.eq_ignore_ascii_case(&format!("UUID={uuid}"))
                || dev == device
                || dev.eq_ignore_ascii_case(&format!("/dev/disk/by-uuid/{uuid}"));
            if !ours {
                return l.to_string();
            }
            let key = f.get(2).copied().unwrap_or("none");
            let opts = f.get(3).copied().unwrap_or("");
            if opts.split(',').any(|o| o.starts_with("tpm2-device=")) {
                found = Some(false);
                return l.to_string();
            }
            found = Some(true);
            let opts = if opts.is_empty() {
                "tpm2-device=auto".to_string()
            } else {
                format!("{opts},tpm2-device=auto")
            };
            format!("{} {} {} {}", f[0], f[1], key, opts)
        })
        .collect();
    let mut out = lines.join("\n");
    if tab.ends_with('\n') {
        out.push('\n');
    }
    (out, found)
}

fn enforce_linux(sys: &dyn Sys, cfg: &Config, st: &State, out: &mut Outcome) {
    // Secrets are for this round only, whether or not they are used.
    let pending = take_pending();
    if linux_unsupported(sys).is_some() {
        return;
    }
    let vols = discover_linux(sys);
    let Some((v, m)) = linux_root(&vols) else {
        return;
    };
    let pin_wanted = cfg.startup_unlock.needs_pin();
    let ok = if pin_wanted {
        v.unlock.contains(&Unlock::TpmPin)
    } else {
        v.unlock.contains(&Unlock::Tpm) || v.unlock.contains(&Unlock::TpmPin)
    };
    let account = format!("{}{}", vault::LUKS_PREFIX, m.uuid);
    let escrowed =
        !cfg.escrow_recovery_key || st.vault.get(&account).and_then(|h| h.counter).is_some();
    let wanted = PASSPHRASE_WANTED.swap(false, std::sync::atomic::Ordering::SeqCst);
    if ok && image_pending(sys) {
        match rebuild_image(sys) {
            Ok(()) => tracing::info!("start-up image rebuilt for the TPM unlock"),
            Err(e) => out.problems.push(format!("disk encryption: {e:#}")),
        }
    }
    if ok && pin_wanted && cfg.users_can_change_pin && v.unlock.contains(&Unlock::TpmPin) {
        out.pin_change = Some(cfg.min_pin_length);
    }
    if ok && escrowed {
        // The TPM unlock is in place; only a recovery key replacement may still need the
        // passphrase (no new PIN then).
        if wanted && pending.is_none() {
            out.luks_setup = Some(false);
            out.pin_needed = Some(cfg.min_pin_length);
        }
        return;
    }
    match pending {
        Some(p) if !ok => match luks_enrol_tpm(sys, &m, &p.passphrase, p.pin.as_deref()) {
            Ok(()) => {
                tracing::info!(device = %m.device, pin = p.pin.is_some(), "TPM unlock enrolled");
                out.started.push(v.mount.clone());
            }
            Err(e) => {
                out.problems.push(format!("disk encryption: {e:#}"));
                out.luks_setup = Some(pin_wanted);
            }
        },
        Some(_) => {}
        None => out.luks_setup = Some(pin_wanted),
    }
    if out.luks_setup.is_some() {
        out.pin_needed = Some(cfg.min_pin_length);
    }
}

fn verdict_win(cfg: &Config, vols: &[WinVolume], tpm: Option<bool>) -> Verdict {
    let drives: Vec<Drive> = vols.iter().map(WinVolume::drive).collect();
    de::evaluate(cfg, &drives, tpm)
}

/// The verdict for this device, with the drives it was made from.
fn verdict(sys: &dyn Sys, cfg: &Config) -> Result<Verdict> {
    match sys.platform() {
        Platform::Windows => {
            let (vols, tpm) = discover_win(sys)?;
            Ok(verdict_win(cfg, &vols, tpm))
        }
        Platform::Linux => {
            let vols = discover_linux(sys);
            if vols.is_empty() {
                bail!("no mounted file systems found (lsblk)");
            }
            let drives = linux_drives(&vols, cfg);
            let v = de::evaluate(cfg, &drives, linux_tpm(sys));
            let encrypted_root = linux_root(&vols).is_some();
            // The agent never encrypts a running Linux system. It adds the TPM unlock to an
            // encrypted root once the user gives the drive's passphrase in the tray.
            Ok(match v {
                Verdict::Working(d) | Verdict::NeedsUser(d) if encrypted_root => {
                    match linux_unsupported(sys) {
                        None => Verdict::NeedsUser(format!(
                            "{d}: the user confirms the drive's passphrase in the MyDM tray"
                        )),
                        Some(why) => Verdict::NotMet(format!("{d}: {why}")),
                    }
                }
                Verdict::Working(d) | Verdict::NeedsUser(d) => Verdict::NotMet(d),
                Verdict::Met if image_pending(sys) => Verdict::Working(
                    "the TPM unlock is enrolled; the start-up image is rebuilt with it next".into(),
                ),
                v => v,
            })
        }
        _ => bail!("not supported on this platform"),
    }
}

/// The plugin: on Windows writes the BitLocker policy values (with undo) and reports the verdict;
/// on Linux reports only. Encryption itself runs after the vault round ([`enforce`]).
pub struct DiskEncryption;

impl Plugin for DiskEncryption {
    fn name(&self) -> &'static str {
        SETTING
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        crate::winver::needs_windows_10(sys)
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let cfg = match Config::parse(value) {
            Ok(c) => c,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        if cfg.startup_unlock == de::StartupUnlock::TpmKey {
            return Applied {
                state: SettingState::Unsupported,
                detail: Some("a USB startup key is not supported by this agent".into()),
                record: prev.cloned(),
            };
        }
        let mut record = prev.cloned().unwrap_or_else(|| json!({"policy": {}}));
        let mut note = None;
        let found = if sys.platform() == Platform::Windows {
            let found = discover_win(sys);
            let prompt = match &found {
                Ok((vols, tpm)) => windows_prompt(&cfg, vols, *tpm),
                Err(_) => Err(String::new()),
            };
            if let Err(why) = &prompt {
                note = Some(why.clone()).filter(|w| !w.is_empty());
            }
            let prompt = prompt.is_ok();
            let written = write_values(
                sys,
                FVE,
                &policy_values(&cfg, prompt),
                &mut record,
                "policy",
            )
            .and_then(|_| write_values(sys, CSP, &csp_values(prompt), &mut record, "csp"));
            if let Err(e) = written {
                return Applied::failed(format!("{e:#}"), Some(record));
            }
            Some(found)
        } else {
            None
        };
        let verdict = match found {
            Some(found) => found.map(|(vols, tpm)| verdict_win(&cfg, &vols, tpm)),
            None => verdict(sys, &cfg),
        };
        let (state, detail) = match verdict {
            Ok(Verdict::Met) => (SettingState::Compliant, None),
            Ok(Verdict::Working(d)) => (SettingState::Pending, Some(d)),
            Ok(Verdict::NeedsUser(d)) => (
                SettingState::Pending,
                Some(match note {
                    Some(n) => format!("waiting for the user: {d} ({n})"),
                    None => format!("waiting for the user: {d}"),
                }),
            ),
            Ok(Verdict::NotMet(d)) => (SettingState::Failed, Some(d)),
            Err(e) => (SettingState::Failed, Some(format!("{e:#}"))),
        };
        Applied {
            state,
            detail,
            record: Some(record),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        // Encryption stays on (decrypting is never automatic); only the policy values go back.
        if sys.platform() != Platform::Windows {
            return Ok(());
        }
        for (key, field) in [(CSP, "csp"), (FVE, "policy")] {
            for (name, before) in record[field].as_object().into_iter().flatten() {
                let r = match serde_json::from_value::<Option<RegValue>>(before.clone()) {
                    Ok(Some(v)) => sys.reg_set(key, name, &v),
                    Ok(None) => sys.reg_delete(key, name),
                    Err(_) => continue,
                };
                r.map_err(|e| format!("restoring {name}: {e}"))?;
            }
        }
        Ok(())
    }
}

/// Write `wanted` under `key`, keeping each value's state from before the first write in
/// `record[field]`; values written earlier and not wanted now go back.
fn write_values(
    sys: &dyn Sys,
    key: &str,
    wanted: &[(&'static str, RegValue)],
    record: &mut Value,
    field: &str,
) -> Result<()> {
    if record[field].is_null() && wanted.is_empty() {
        return Ok(()); // nothing written before (or a record from an older agent): leave it out
    }
    let policy = record[field].as_object_mut().map(std::mem::take);
    let mut policy = policy.unwrap_or_default();
    for (name, value) in wanted {
        if !policy.contains_key(*name) {
            policy.insert(
                name.to_string(),
                serde_json::to_value(sys.reg_get(key, name)?)?,
            );
        }
        if sys.reg_get(key, name)?.as_ref() != Some(value) {
            sys.reg_set(key, name, value)?;
        }
    }
    // Values written for an earlier value of the setting and not wanted now go back.
    let stale: Vec<String> = policy
        .keys()
        .filter(|k| !wanted.iter().any(|(n, _)| n == k))
        .cloned()
        .collect();
    for name in stale {
        match serde_json::from_value::<Option<RegValue>>(policy.remove(&name).unwrap_or_default()) {
            Ok(Some(v)) => sys.reg_set(key, &name, &v)?,
            Ok(None) => sys.reg_delete(key, &name)?,
            Err(_) => {}
        }
    }
    record[field] = Value::Object(policy);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const PS: &str = "powershell.exe -NoProfile -NonInteractive -Command ";
    const C: &str = "6a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b";

    fn list(tpm: bool, conversion: i64, protectors: Value) -> String {
        json!({"tpm_ready": tpm, "volumes": [
            {"id": format!(r"\\?\Volume{{{C}}}\"), "mount": "C:", "type": 0, "conversion": conversion, "protectors": protectors},
            {"id": r"\\?\Volume{7a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b}\", "mount": "E:", "type": 2, "conversion": 0, "protectors": []}
        ]})
        .to_string()
    }

    #[test]
    fn windows_volumes_parse_and_unlocks_map() {
        let (v, tpm) = parse_win(&list(
            true,
            1,
            json!([{"id": "{11111111-0000-4000-8000-000000000001}", "type": 1},
                   {"id": "{11111111-0000-4000-8000-000000000003}", "type": 3}]),
        ))
        .unwrap();
        assert_eq!(tpm, Some(true));
        assert_eq!(v.len(), 1, "removable drives are left out");
        assert_eq!(v[0].unlock(), vec![Unlock::Tpm, Unlock::RecoveryKey]);
        assert_eq!(
            v[0].volume.recovery_ids,
            vec!["{11111111-0000-4000-8000-000000000003}"]
        );
        assert!(v[0].system() && v[0].encrypted());
    }

    #[test]
    fn policy_values_only_for_pin_and_restored() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            &format!("{PS}$op = 'dlist'"),
            0,
            &list(
                true,
                1,
                json!([{"id": "{11111111-0000-4000-8000-000000000001}", "type": 1}]),
            ),
        );
        sys.reg_set(FVE, "MinimumPIN", &RegValue::Dword(4)).unwrap();
        let a = DiskEncryption.apply(
            &sys,
            "d",
            &json!({"startup_unlock": "tpm_pin", "min_pin_length": 8}),
            None,
        );
        assert_eq!(a.state, SettingState::Pending, "{:?}", a.detail);
        assert!(a.detail.unwrap().contains("startup PIN"));
        assert_eq!(
            sys.reg_get(FVE, "UseTPMPIN").unwrap(),
            Some(RegValue::Dword(2))
        );
        assert_eq!(
            sys.reg_get(FVE, "MinimumPIN").unwrap(),
            Some(RegValue::Dword(8))
        );
        // Back to TPM only: the values written go back to what they were.
        let rec = a.record.unwrap();
        let b = DiskEncryption.apply(&sys, "d", &json!({}), Some(&rec));
        assert_eq!(b.state, SettingState::Compliant, "{:?}", b.detail);
        assert_eq!(sys.reg_get(FVE, "UseTPMPIN").unwrap(), None);
        assert_eq!(
            sys.reg_get(FVE, "MinimumPIN").unwrap(),
            Some(RegValue::Dword(4))
        );
        // Removing the setting after a PIN policy puts everything back.
        let c = DiskEncryption.apply(&sys, "d", &json!({"startup_unlock": "tpm_pin"}), None);
        DiskEncryption.remove(&sys, &c.record.unwrap()).unwrap();
        assert_eq!(sys.reg_get(FVE, "UseAdvancedStartup").unwrap(), None);
        assert_eq!(
            sys.reg_get(FVE, "MinimumPIN").unwrap(),
            Some(RegValue::Dword(4))
        );
    }

    #[test]
    fn windows_pin_prompt_waits_for_every_fixed_drive_and_is_undone() {
        let sys = FakeSys::new(Platform::Windows);
        let tpm_only = json!([{"id": "{11111111-0000-4000-8000-000000000001}", "type": 1}]);
        // C: encrypted, data drive D: not yet: Windows would encrypt D: itself, so nothing
        // from the CSP is written and the PIN is only allowed, not required.
        let mut with_data: Value = serde_json::from_str(&list(true, 1, tpm_only.clone())).unwrap();
        with_data["volumes"].as_array_mut().unwrap().push(json!({
            "id": r"\\?\Volume{8a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b}\", "mount": "D:",
            "type": 1, "conversion": 0, "protectors": []}));
        sys.answer(&format!("{PS}$op = 'dlist'"), 0, &with_data.to_string());
        sys.reg_set(CSP, "RequireDeviceEncryption", &RegValue::Dword(0))
            .unwrap();
        let value = json!({"startup_unlock": "tpm_pin", "windows_pin_prompt": true,
                           "users_can_change_pin": false, "pin_on_touch_devices": true});
        let a = DiskEncryption.apply(&sys, "d", &value, None);
        assert_eq!(a.state, SettingState::Pending);
        assert!(a.detail.unwrap().contains("until D: is encrypted"));
        assert_eq!(
            sys.reg_get(CSP, "RequireDeviceEncryption").unwrap(),
            Some(RegValue::Dword(0))
        );
        assert_eq!(
            sys.reg_get(CSP, "AllowStandardUserEncryption").unwrap(),
            None
        );
        assert_eq!(
            sys.reg_get(FVE, "UseTPMPIN").unwrap(),
            Some(RegValue::Dword(2))
        );
        assert_eq!(
            sys.reg_get(FVE, "DisallowStandardUserPINReset").unwrap(),
            Some(RegValue::Dword(1))
        );
        assert_eq!(
            sys.reg_get(FVE, "OSEnablePrebootInputProtectorsOnSlates")
                .unwrap(),
            Some(RegValue::Dword(1))
        );
        // Every fixed drive encrypted: the CSP values go in and TPM + PIN is required.
        sys.answer(&format!("{PS}$op = 'dlist'"), 0, &list(true, 1, tpm_only));
        let b = DiskEncryption.apply(&sys, "d", &value, a.record.as_ref());
        assert_eq!(b.state, SettingState::Pending, "{:?}", b.detail);
        for (name, want) in [
            ("RequireDeviceEncryption", 1),
            ("AllowWarningForOtherDiskEncryption", 0),
            ("AllowStandardUserEncryption", 1),
        ] {
            assert_eq!(
                sys.reg_get(CSP, name).unwrap(),
                Some(RegValue::Dword(want)),
                "{name}"
            );
        }
        assert_eq!(
            sys.reg_get(FVE, "UseTPMPIN").unwrap(),
            Some(RegValue::Dword(1))
        );
        assert_eq!(
            sys.reg_get(FVE, "UseTPM").unwrap(),
            Some(RegValue::Dword(0))
        );
        // Turned off again: back to allowed, the CSP values as they were.
        let c = DiskEncryption.apply(
            &sys,
            "d",
            &json!({"startup_unlock": "tpm_pin"}),
            b.record.as_ref(),
        );
        assert_eq!(
            sys.reg_get(FVE, "UseTPMPIN").unwrap(),
            Some(RegValue::Dword(2))
        );
        assert_eq!(
            sys.reg_get(FVE, "DisallowStandardUserPINReset").unwrap(),
            None
        );
        assert_eq!(
            sys.reg_get(CSP, "RequireDeviceEncryption").unwrap(),
            Some(RegValue::Dword(0))
        );
        assert_eq!(
            sys.reg_get(CSP, "AllowStandardUserEncryption").unwrap(),
            None
        );
        // On again, then the setting dropped: everything goes back.
        let d = DiskEncryption.apply(&sys, "d", &value, c.record.as_ref());
        DiskEncryption.remove(&sys, &d.record.unwrap()).unwrap();
        assert_eq!(
            sys.reg_get(CSP, "RequireDeviceEncryption").unwrap(),
            Some(RegValue::Dword(0))
        );
        assert_eq!(
            sys.reg_get(CSP, "AllowWarningForOtherDiskEncryption")
                .unwrap(),
            None
        );
        assert_eq!(sys.reg_get(FVE, "UseTPMPIN").unwrap(), None);
        assert_eq!(
            sys.reg_get(FVE, "OSEnablePrebootInputProtectorsOnSlates")
                .unwrap(),
            None
        );
    }

    #[test]
    fn records_of_older_agents_still_undo() {
        // A record written before the CSP values existed has only "policy".
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(&format!("{PS}$op = 'dlist'"), 0, &list(true, 0, json!([])));
        sys.reg_set(FVE, "UseTPMPIN", &RegValue::Dword(2)).unwrap();
        let old = json!({"policy": {"UseTPMPIN": null}});
        let a = DiskEncryption.apply(&sys, "d", &json!({}), Some(&old));
        let rec = a.record.unwrap();
        assert!(rec.get("csp").is_none(), "{rec}");
        assert_eq!(sys.reg_get(FVE, "UseTPMPIN").unwrap(), None);
    }

    #[test]
    fn usb_key_is_unsupported_and_no_tpm_fails() {
        let sys = FakeSys::new(Platform::Windows);
        let a = DiskEncryption.apply(&sys, "d", &json!({"startup_unlock": "tpm_key"}), None);
        assert_eq!(a.state, SettingState::Unsupported);
        sys.answer(&format!("{PS}$op = 'dlist'"), 0, &list(false, 0, json!([])));
        let a = DiskEncryption.apply(&sys, "d", &json!({}), None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("TPM"));
    }

    #[test]
    fn pin_goes_through_stdin_and_replaces_the_tpm_protector() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            &format!("{PS}$op = 'dlist'"),
            0,
            &list(
                true,
                1,
                json!([{"id": "{11111111-0000-4000-8000-000000000001}", "type": 1},
                       {"id": "{11111111-0000-4000-8000-000000000003}", "type": 3}]),
            ),
        );
        let merged = merged(json!({"startup_unlock": "tpm_pin", "min_pin_length": 6}));
        assert!(
            set_pin(&sys, &merged, Some("12345"), None).is_err(),
            "too short"
        );
        assert!(
            set_pin(&sys, &merged, Some("111111"), None).is_err(),
            "repeated digit"
        );
        set_pin(&sys, &merged, Some("246813"), None).unwrap();
        let ran = sys.ran().join("\n");
        assert!(!ran.contains("246813"), "PIN on a command line");
        assert!(
            ran.contains("$op = 'delprot'")
                && ran.contains("{11111111-0000-4000-8000-000000000001}")
        );
        let inputs = sys.inputs.lock().unwrap().clone();
        assert_eq!(inputs[0].1, b"246813\r\n");
        assert!(inputs[0].0.contains("ProtectKeyWithTPMAndPIN"));
        // A failed add puts the TPM protector back.
        sys.answer(&format!("{PS}$op = 'tpmpin'"), 1, "");
        assert!(set_pin(&sys, &merged, Some("246813"), None).is_err());
        assert!(sys.ran().iter().any(|r| r.contains("$op = 'tpm';")));
        // Not asked for: refused.
        assert!(set_pin(&sys, &self::merged(json!({})), Some("246813"), None).is_err());
    }

    #[test]
    fn windows_pin_change_uses_changepin_with_the_pin_on_stdin() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            &format!("{PS}$op = 'dlist'"),
            0,
            &list(
                true,
                1,
                json!([{"id": "{11111111-0000-4000-8000-000000000004}", "type": 4},
                       {"id": "{11111111-0000-4000-8000-000000000003}", "type": 3}]),
            ),
        );
        let m = merged(json!({"startup_unlock": "tpm_pin", "min_pin_length": 6}));
        // The round offers the change: a PIN is set and users may change it.
        let st = crate::state::State::default_for_tests();
        let o = enforce(&sys, &m, &st);
        assert_eq!((o.pin_needed, o.pin_change), (None, Some(6)));
        assert!(
            change_pin(&sys, &m, Some("12345"), None).is_err(),
            "too short"
        );
        change_pin(&sys, &m, Some("582014"), None).unwrap();
        let ran = sys.ran().join("\n");
        assert!(!ran.contains("582014"), "PIN on a command line");
        assert!(
            !ran.contains("delprot"),
            "the protector is changed, never removed"
        );
        let inputs = sys.inputs.lock().unwrap().clone();
        let (script, input) = inputs.last().unwrap();
        assert!(
            script.contains("ChangePIN")
                && script.contains("{11111111-0000-4000-8000-000000000004}")
        );
        assert_eq!(input, b"582014\r\n");
        // The policy says users may not change it: not offered, refused.
        let locked = merged(json!({"startup_unlock": "tpm_pin", "users_can_change_pin": false}));
        assert_eq!(enforce(&sys, &locked, &st).pin_change, None);
        assert!(change_pin(&sys, &locked, Some("582014"), None).is_err());
        // No PIN set yet: the user sets one first (set_startup_pin), no change offered.
        sys.answer(
            &format!("{PS}$op = 'dlist'"),
            0,
            &list(
                true,
                1,
                json!([{"id": "{11111111-0000-4000-8000-000000000001}", "type": 1}]),
            ),
        );
        let o = enforce(&sys, &m, &st);
        assert_eq!((o.pin_needed, o.pin_change), (Some(6), None));
        assert!(change_pin(&sys, &m, Some("582014"), None).is_err());
    }

    #[test]
    fn linux_pin_change_enrols_again_with_the_passphrase_in_the_environment() {
        let _one = serial();
        let sys = linux_lab(r#"{"0":{"type":"systemd-tpm2","keyslots":["2"],"tpm2-pin":true}}"#);
        let m = merged(json!({"startup_unlock": "tpm_pin", "escrow_recovery_key": false}));
        let st = crate::state::State::default_for_tests();
        let o = enforce(&sys, &m, &st);
        assert_eq!((o.luks_setup, o.pin_change), (None, Some(6)));
        assert!(
            change_pin(&sys, &m, Some("482913"), None).is_err(),
            "passphrase required"
        );
        sys.answer("cryptsetup open --test-passphrase", 2, "No key available");
        assert!(change_pin(&sys, &m, Some("482913"), Some("wrong")).is_err());
        sys.answer("cryptsetup open --test-passphrase", 0, "");
        change_pin(&sys, &m, Some("482913"), Some("lab pass")).unwrap();
        let envs = sys.envs.lock().unwrap().clone();
        let (line, env) = envs.last().unwrap();
        assert!(line.starts_with("systemd-cryptenroll /dev/sda3 --tpm2-device=auto"));
        assert!(line.contains("--tpm2-with-pin=yes") && line.contains("--wipe-slot=tpm2"));
        assert!(env.contains(&("PASSWORD".into(), "lab pass".into())));
        assert!(env.contains(&("NEWPIN".into(), "482913".into())));
        let ran = sys.ran().join("\n");
        assert!(!ran.contains("482913") && !ran.contains("lab pass"));
        // Nothing held for a later round.
        assert!(pending_passphrase().is_none());
    }

    fn merged(value: Value) -> MergedPolicy {
        let setting: mdm_core::policy::Setting = serde_json::from_value(
            json!({"type": "mdm.disk_encryption@1", "id": "d", "value": value}),
        )
        .unwrap();
        MergedPolicy {
            settings: vec![mdm_core::policy::MergedSetting {
                setting,
                policy_id: uuid::Uuid::nil(),
                policy_version: 1,
                priority: 0,
            }],
            overridden: vec![],
        }
    }

    #[test]
    fn bootable_media_is_explained() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            &format!("{PS}$op = 'dlist'"),
            0,
            &list(
                true,
                0,
                json!([{"id": "{11111111-0000-4000-8000-000000000003}", "type": 3}]),
            ),
        );
        sys.answer(
            &format!("{PS}$op = 'tpm'"),
            1,
            " ProtectKeyWithTPM: 0x80310030",
        );
        let v = parse_win(&list(true, 0, json!([]))).unwrap().0.remove(0);
        let e = add_tpm(&sys, &v.volume).unwrap_err();
        assert!(format!("{e:#}").contains("bootable CD"), "{e:#}");
    }

    #[test]
    fn luks_tokens_map_to_unlocks() {
        let m = json!({
            "keyslots": {"0": {}, "1": {}, "2": {}},
            "tokens": {
                "0": {"type": "systemd-tpm2", "keyslots": ["1"], "tpm2-pin": true},
                "1": {"type": "systemd-recovery", "keyslots": ["2"]}
            }
        });
        assert_eq!(
            luks_unlocks(&m),
            vec![Unlock::TpmPin, Unlock::Passphrase, Unlock::RecoveryKey]
        );
        let tpm_only = json!({"keyslots": {"1": {}}, "tokens": {"0": {"type": "systemd-tpm2", "keyslots": ["1"]}}});
        assert_eq!(luks_unlocks(&tpm_only), vec![Unlock::Tpm]);
    }

    #[test]
    fn linux_reports_without_enrolling() {
        let _one = serial();
        let sys = FakeSys::new(Platform::Linux);
        sys.answer(
            "lsblk",
            0,
            r#"{"blockdevices":[{"name":"/dev/mapper/root","type":"crypt","fstype":"ext4","mountpoint":"/","children":[
                {"name":"/dev/sda3","type":"part","fstype":"crypto_LUKS","mountpoint":null}]}]}"#,
        );
        sys.answer(
            "cryptsetup luksDump --dump-json-metadata /dev/sda3",
            0,
            r#"{"keyslots":{"0":{}},"tokens":{}}"#,
        );
        sys.put("/sys/class/tpm/tpm0/tpm_version_major", "2\n");
        let v = discover_linux(&sys);
        assert_eq!(v[0].unlock, vec![Unlock::Passphrase]);
        // A passphrase-only root fails "TPM required" (the agent doesn't enroll on Linux yet).
        let a = DiskEncryption.apply(&sys, "d", &json!({}), None);
        assert_eq!(a.state, SettingState::Failed, "{:?}", a.detail);
        sys.answer(
            "cryptsetup luksDump --dump-json-metadata /dev/sda3",
            0,
            r#"{"keyslots":{"0":{},"1":{}},"tokens":{"0":{"type":"systemd-tpm2","keyslots":["1"]}}}"#,
        );
        let a = DiskEncryption.apply(&sys, "d", &json!({}), None);
        assert_eq!(a.state, SettingState::Compliant, "{:?}", a.detail);
        assert!(!sys
            .ran()
            .iter()
            .any(|r| r.starts_with("systemd-cryptenroll")));
    }

    const LUKS_UUID: &str = "8b0f0c0a-1111-4222-8333-444455556666";

    /// The Linux tests share a round's secrets (`PENDING`, `PASSPHRASE_WANTED`, statics of this
    /// module), so they run one at a time: in parallel one test could take another's passphrase.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        ONE.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn linux_lab(tokens: &str) -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer(
            "lsblk",
            0,
            &format!(
                r#"{{"blockdevices":[{{"name":"/dev/mapper/root","type":"crypt","fstype":"ext4","mountpoint":"/","uuid":null,"children":[
                {{"name":"/dev/sda3","type":"part","fstype":"crypto_LUKS","mountpoint":null,"uuid":"{LUKS_UUID}"}}]}}]}}"#
            ),
        );
        sys.answer(
            "cryptsetup luksDump --dump-json-metadata /dev/sda3",
            0,
            &format!(r#"{{"keyslots":{{"0":{{}},"1":{{}}}},"tokens":{tokens}}}"#),
        );
        sys.put("/sys/class/tpm/tpm0/tpm_version_major", "2\n");
        sys.put("/usr/bin/systemd-cryptenroll", "");
        sys.put("/usr/sbin/dracut", "");
        sys.put("/usr/bin/tpm2", "");
        sys.put(
            "/etc/crypttab",
            &format!("# comment\nroot UUID={LUKS_UUID} none luks,discard\n"),
        );
        sys
    }

    #[test]
    fn crypttab_gets_the_tpm_option_once() {
        let tab =
            format!("# x\nroot UUID={LUKS_UUID} none luks\nswap /dev/sdb2 /dev/urandom swap\n");
        let (t, c) = crypttab_with_tpm(&tab, LUKS_UUID, "/dev/sda3");
        assert_eq!(c, Some(true));
        assert!(t.contains(&format!("root UUID={LUKS_UUID} none luks,tpm2-device=auto")));
        assert!(t.contains("swap /dev/sdb2 /dev/urandom swap") && t.ends_with('\n'));
        assert_eq!(crypttab_with_tpm(&t, LUKS_UUID, "/dev/sda3").1, Some(false));
        assert_eq!(
            crypttab_with_tpm("other UUID=1 none\n", LUKS_UUID, "/dev/sda3").1,
            None
        );
        let (t, _) = crypttab_with_tpm("root /dev/sda3\n", LUKS_UUID, "/dev/sda3");
        assert_eq!(t, "root /dev/sda3 none tpm2-device=auto\n");
    }

    #[test]
    fn linux_enrols_the_tpm_with_the_users_passphrase_and_pin() {
        let _one = serial();
        let sys = linux_lab("{}");
        let m = merged(json!({"startup_unlock": "tpm_pin", "escrow_recovery_key": false}));
        let st = crate::state::State::default_for_tests();
        // Before the user acts: pending, and the tray is asked to collect passphrase and PIN.
        let a = DiskEncryption.apply(&sys, "d", &m.settings[0].setting.value, None);
        assert_eq!(a.state, SettingState::Pending, "{:?}", a.detail);
        let o = enforce(&sys, &m, &st);
        assert_eq!(o.luks_setup, Some(true));
        assert_eq!(o.pin_needed, Some(6));
        // A wrong passphrase is refused at once.
        sys.answer("cryptsetup open --test-passphrase", 2, "No key available");
        assert!(set_pin(&sys, &m, Some("482913"), Some("wrong")).is_err());
        sys.answer("cryptsetup open --test-passphrase", 0, "");
        assert!(
            set_pin(&sys, &m, None, Some("lab pass")).is_err(),
            "PIN required"
        );
        set_pin(&sys, &m, Some("482913"), Some("lab pass")).unwrap();
        let tested = sys.inputs.lock().unwrap().last().cloned().unwrap();
        assert_eq!(tested.1, b"lab pass");
        // The round enrols the TPM with a PIN; secrets only in the environment.
        let o = enforce(&sys, &m, &st);
        assert!(o.problems.is_empty(), "{:?}", o.problems);
        assert_eq!(o.luks_setup, None);
        let envs = sys.envs.lock().unwrap().clone();
        let (line, env) = envs.last().unwrap();
        assert!(line.starts_with("systemd-cryptenroll /dev/sda3 --tpm2-device=auto"));
        assert!(line.contains("--tpm2-with-pin=yes") && line.contains("--wipe-slot=tpm2"));
        assert!(env.contains(&("PASSWORD".into(), "lab pass".into())));
        assert!(env.contains(&("NEWPIN".into(), "482913".into())));
        let ran = sys.ran().join("\n");
        assert!(
            !ran.contains("482913") && !ran.contains("lab pass"),
            "secret on a command line"
        );
        assert!(sys
            .file("/etc/crypttab")
            .unwrap()
            .contains("luks,discard,tpm2-device=auto"));
        assert!(sys
            .file("/etc/dracut.conf.d/mydm-tpm2.conf")
            .unwrap()
            .contains("tpm2-tss"));
        assert!(sys.ran().iter().any(|r| r == "dracut -f"));
        // The secrets were for that round only.
        assert!(pending_passphrase().is_none());
        // Once the header has the TPM + PIN token, the setting is met.
        sys.answer(
            "cryptsetup luksDump --dump-json-metadata /dev/sda3",
            0,
            r#"{"keyslots":{"0":{},"1":{},"2":{}},"tokens":{"0":{"type":"systemd-tpm2","keyslots":["2"],"tpm2-pin":true}}}"#,
        );
        let a = DiskEncryption.apply(&sys, "d", &m.settings[0].setting.value, None);
        assert_eq!(a.state, SettingState::Compliant, "{:?}", a.detail);
        assert_eq!(enforce(&sys, &m, &st).luks_setup, None);
    }

    #[test]
    fn linux_rebuilds_a_start_up_image_that_was_cut_short() {
        let _one = serial();
        // Lab run 14 Dec 2026: the agent stopped while dracut ran, after the token was enrolled.
        let sys = linux_lab(r#"{"0":{"type":"systemd-tpm2","keyslots":["2"]}}"#);
        sys.put(DRACUT_CONF, &format!("{DRACUT_CONF_BODY}{IMAGE_PENDING}"));
        let m = merged(json!({"escrow_recovery_key": false}));
        let st = crate::state::State::default_for_tests();
        let a = DiskEncryption.apply(&sys, "d", &m.settings[0].setting.value, None);
        assert_eq!(
            a.state,
            SettingState::Pending,
            "not compliant yet: {:?}",
            a.detail
        );
        // dracut fails: reported, still pending, tried again next round without the passphrase.
        sys.answer(
            "dracut -f",
            1,
            "dracut[E]: Module 'tpm2-tss' cannot be installed.",
        );
        let o = enforce(&sys, &m, &st);
        assert!(
            o.problems.iter().any(|p| p.contains("tpm2-tss")),
            "{:?}",
            o.problems
        );
        assert_eq!(o.luks_setup, None, "no new passphrase is asked for");
        assert!(image_pending(&sys));
        sys.answer("dracut -f", 0, "");
        let o = enforce(&sys, &m, &st);
        assert!(o.problems.is_empty(), "{:?}", o.problems);
        assert_eq!(sys.file(DRACUT_CONF).unwrap(), DRACUT_CONF_BODY);
        let a = DiskEncryption.apply(&sys, "d", &m.settings[0].setting.value, None);
        assert_eq!(a.state, SettingState::Compliant, "{:?}", a.detail);
        assert_eq!(sys.ran().iter().filter(|r| *r == "dracut -f").count(), 2);
        assert!(
            !tpm_unlock_in_use(&sys),
            "the lab crypttab has no tpm2-device yet"
        );
    }

    #[test]
    fn linux_without_tpm2_tools_is_reported_not_enrolled() {
        let _one = serial();
        let sys = linux_lab("{}");
        sys.remove(std::path::Path::new("/usr/bin/tpm2")).unwrap();
        let m = merged(json!({}));
        let a = DiskEncryption.apply(&sys, "d", &m.settings[0].setting.value, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("tpm2-tools"));
        assert!(set_pin(&sys, &m, None, Some("lab pass")).is_err());
    }

    #[test]
    fn linux_without_dracut_is_reported_not_enrolled() {
        let _one = serial();
        let sys = linux_lab("{}");
        sys.remove(std::path::Path::new("/usr/sbin/dracut"))
            .unwrap();
        let m = merged(json!({}));
        let a = DiskEncryption.apply(&sys, "d", &m.settings[0].setting.value, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("dracut"));
        assert!(set_pin(&sys, &m, None, Some("lab pass")).is_err());
    }
}
