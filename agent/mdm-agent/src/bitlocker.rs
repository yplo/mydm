// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! BitLocker recovery keys in the credential vault (docs/contracts/v1.md §15; PLAN.md, "Remote
//! unlock and password reset", disk recovery key). Setting `windows.bitlocker@1`.
//!
//! Every BitLocker-encrypted volume the setting covers is a vault account `bitlocker:<volume
//! guid>`, and its versions are recovery passwords (the 48-digit numerical password protector).
//! The rotation rules are the credential vault's ([`crate::credentials::run`]): report the version
//! held every round, rotate on the server's word (viewed, requested, rollback, unknown version) or
//! when locally due (first time, schedule, interrupted, the escrowed key gone from the volume).
//!
//! Rotation is **escrow first, then change**: the agent makes the new recovery password here,
//! seals it to the vault key, sends it, and only once the server has stored it adds it to the
//! volume as a new protector, reports the protector ID Windows gave it, and then removes the
//! recovery passwords the vault doesn't hold. The volume never loses its last recovery key, and a
//! key is never added without a stored copy. The first time, a volume's one existing recovery
//! password is escrowed as it is (unless `replace_existing_key`).
//!
//! Everything goes through WMI (`Win32_EncryptableVolume`) in PowerShell, which needs SYSTEM, and
//! the recovery password reaches PowerShell on standard input, never as an argument. The volume and
//! key IDs put into the scripts are rebuilt from parsed GUIDs, so nothing from the OS output is
//! pasted into a script as it came.

use crate::credentials::{Kind, Target};
use crate::plugins::{Applied, Plugin};
use crate::sys::Sys;
use anyhow::{bail, Context, Result};
use mdm_core::policy::MergedPolicy;
use mdm_core::vault;
use mdm_core::Platform;
use serde::Deserialize;
use serde_json::{json, Value};

pub const SETTING: &str = "windows.bitlocker";

const NS: &str = "root/cimv2/Security/MicrosoftVolumeEncryption";

/// Which volumes the setting covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Volumes {
    /// The Windows (operating system) volume only.
    Os,
    /// The Windows volume and fixed data drives (not removable drives, which leave the device).
    #[default]
    Fixed,
    #[serde(other)]
    Unknown,
}

/// The setting's value (`schema/settings/windows.bitlocker@1.schema.json`).
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default = "yes")]
    pub escrow_recovery_keys: bool,
    #[serde(default)]
    pub volumes: Volumes,
    #[serde(default = "yes")]
    pub add_recovery_key_if_missing: bool,
    #[serde(default)]
    pub replace_existing_key: bool,
    #[serde(default = "yes")]
    pub remove_unescrowed_keys: bool,
    #[serde(default)]
    pub rotate_every_days: u32,
    #[serde(default = "grace")]
    pub after_view_grace_hours: u32,
}

fn yes() -> bool {
    true
}
fn grace() -> u32 {
    1
}

impl Config {
    pub fn parse(v: &Value) -> Result<Config, String> {
        let c: Config = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
        if c.volumes == Volumes::Unknown {
            return Err("unknown `volumes` value".into());
        }
        Ok(c)
    }
}

/// An encrypted volume as WMI shows it (no secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    /// Volume GUID, lower case.
    pub guid: String,
    /// `C:`, or `None` for a volume without a drive letter.
    pub mount: Option<String>,
    /// 0 operating system, 1 fixed data, 2 removable.
    pub volume_type: i64,
    /// Recovery password protector IDs (`{GUID}`, upper case).
    pub recovery_ids: Vec<String>,
}

impl Volume {
    pub fn account(&self) -> String {
        format!("{}{}", vault::BITLOCKER_PREFIX, self.guid)
    }
    /// What the console shows: the drive letter, or the volume GUID.
    pub fn label(&self) -> String {
        self.mount
            .clone()
            .unwrap_or_else(|| format!("Volume {{{}}}", self.guid))
    }
    /// The WMI `DeviceID`, rebuilt from the parsed GUID.
    pub fn device_id(&self) -> String {
        format!(r"\\?\Volume{{{}}}\", self.guid)
    }
}

/// A volume the vault manages this round, with the setting that covers it.
#[derive(Debug, Clone)]
pub struct Managed {
    pub volume: Volume,
    pub config: Config,
}

pub(crate) fn powershell(sys: &dyn Sys, script: &str) -> Result<crate::sys::Output> {
    Ok(sys.run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    )?)
}

pub(crate) fn find_volume(v: &Volume) -> String {
    format!(
        "$v = Get-CimInstance -Namespace '{NS}' -ClassName Win32_EncryptableVolume -ErrorAction Stop | \
         Where-Object {{ $_.DeviceID -eq '{}' }}; if (-not $v) {{ throw 'volume not found' }}",
        v.device_id()
    )
}

/// The encrypted volumes (being encrypted, encrypted or paused), with their recovery protector IDs.
pub fn discover(sys: &dyn Sys) -> Result<Vec<Volume>> {
    discover_including(sys, &[])
}

/// [`discover`], plus the not yet encrypted volumes named in `include` (volume GUIDs that
/// `mdm.disk_encryption@1` is about to encrypt: their recovery key is escrowed and added first).
pub fn discover_including(sys: &dyn Sys, include: &[String]) -> Result<Vec<Volume>> {
    let script = format!(
        "$op = 'list'; $out = @(Get-CimInstance -Namespace '{NS}' -ClassName Win32_EncryptableVolume -ErrorAction Stop | ForEach-Object {{ \
         $v = $_; $cs = (Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus).ConversionStatus; \
         $ids = @((Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectors -Arguments @{{KeyProtectorType = [uint32]3}}).VolumeKeyProtectorID | Where-Object {{ $_ }}); \
         [ordered]@{{ id = [string]$v.DeviceID; mount = [string]$v.DriveLetter; type = [int]$v.VolumeType; conversion = [int]$cs; recovery = $ids }} }}); \
         ConvertTo-Json -Compress -Depth 4 -InputObject $out"
    );
    let o = powershell(sys, &script)?;
    if !o.ok() {
        bail!("listing BitLocker volumes failed: {}", o.text());
    }
    parse_volumes(o.stdout.trim(), include)
}

fn parse_volumes(s: &str, include: &[String]) -> Result<Vec<Volume>> {
    let v: Value = serde_json::from_str(if s.is_empty() { "[]" } else { s })
        .context("BitLocker volume list is not JSON")?;
    // One volume may come as a bare object from older PowerShell.
    let list = match v {
        Value::Array(a) => a,
        Value::Null => vec![],
        o => vec![o],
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
        // 1 fully encrypted, 2 encrypting, 4 encryption paused; the rest have no key to keep,
        // except a decrypted volume about to be encrypted.
        let conversion = x["conversion"].as_i64();
        if !matches!(conversion, Some(1 | 2 | 4))
            && !(conversion == Some(0) && include.contains(&guid))
        {
            continue;
        }
        let mount = x["mount"]
            .as_str()
            .filter(|m| m.len() == 2 && m.ends_with(':') && m.as_bytes()[0].is_ascii_alphabetic())
            .map(|m| m.to_ascii_uppercase());
        let recovery_ids = match &x["recovery"] {
            Value::Array(a) => a.iter().filter_map(|i| i.as_str()).collect(),
            Value::String(s) => vec![s.as_str()],
            _ => vec![],
        }
        .into_iter()
        .filter_map(vault::normalize_key_id)
        .collect();
        out.push(Volume {
            guid,
            mount,
            volume_type: x["type"].as_i64().unwrap_or(-1),
            recovery_ids,
        });
    }
    Ok(out)
}

/// An existing recovery password (to escrow it as it is). Its output is the secret: never logged.
pub fn read_recovery_password(sys: &dyn Sys, v: &Volume, key_id: &str) -> Result<String> {
    let id = vault::normalize_key_id(key_id).context("bad key ID")?;
    let script = format!(
        "$op = 'read'; {}; $r = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectorNumericalPassword -Arguments @{{VolumeKeyProtectorID = '{id}'}}; \
         if ($r.ReturnValue -ne 0) {{ throw ('GetKeyProtectorNumericalPassword: 0x{{0:X8}}' -f $r.ReturnValue) }}; $r.NumericalPassword",
        find_volume(v)
    );
    let o = powershell(sys, &script)?;
    if !o.ok() {
        // stderr only: stdout would be the password.
        bail!("reading the recovery password failed: {}", o.stderr.trim());
    }
    let p = o.stdout.trim().to_string();
    if !vault::valid_recovery_password(&p) {
        bail!("the volume's recovery password has an unexpected shape");
    }
    Ok(p)
}

/// Add `password` as a new recovery password protector; returns its protector ID.
pub fn add_recovery_password(sys: &dyn Sys, v: &Volume, password: &str) -> Result<String> {
    let script = format!(
        "$op = 'add'; $pw = [Console]::In.ReadLine().Trim(); {}; \
         $r = Invoke-CimMethod -InputObject $v -MethodName ProtectKeyWithNumericalPassword -Arguments @{{FriendlyName = 'MyDM'; NumericalPassword = $pw}}; \
         Remove-Variable pw; if ($r.ReturnValue -ne 0) {{ throw ('ProtectKeyWithNumericalPassword: 0x{{0:X8}}' -f $r.ReturnValue) }}; $r.VolumeKeyProtectorID",
        find_volume(v)
    );
    let o = sys.run_input(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        format!("{password}\r\n").as_bytes(),
    )?;
    if !o.ok() {
        bail!("adding the recovery password failed: {}", o.text());
    }
    vault::normalize_key_id(o.stdout.trim())
        .context("Windows did not return the new protector's ID")
}

/// Remove one recovery password protector.
pub fn remove_protector(sys: &dyn Sys, v: &Volume, key_id: &str) -> Result<()> {
    let id = vault::normalize_key_id(key_id).context("bad key ID")?;
    let script = format!(
        "$op = 'remove'; {}; $r = Invoke-CimMethod -InputObject $v -MethodName DeleteKeyProtector -Arguments @{{VolumeKeyProtectorID = '{id}'}}; \
         if ($r.ReturnValue -ne 0) {{ throw ('DeleteKeyProtector: 0x{{0:X8}}' -f $r.ReturnValue) }}",
        find_volume(v)
    );
    let o = powershell(sys, &script)?;
    if !o.ok() {
        bail!("removing recovery key {id} failed: {}", o.text());
    }
    Ok(())
}

/// The settings in a merged policy (first one wins).
pub fn config(merged: &MergedPolicy) -> Option<Config> {
    merged
        .settings
        .iter()
        .map(|m| &m.setting)
        .filter(|s| s.type_name() == SETTING && s.major() == Some(1))
        .find_map(|s| Config::parse(&s.value).ok())
}

/// The vault targets for this round: every covered encrypted volume that has a recovery password,
/// or may get one. Problems (WMI not answering) are returned; the round goes on without them.
pub fn targets(merged: &MergedPolicy, sys: &dyn Sys) -> (Vec<Target>, Vec<String>) {
    // windows.bitlocker@1 when the policy has it, else the escrow part of mdm.disk_encryption@1.
    let Some(c) = config(merged)
        .filter(|c| c.escrow_recovery_keys)
        .or_else(|| crate::disk_encryption::escrow_config(merged))
    else {
        return (vec![], vec![]);
    };
    if sys.platform() != Platform::Windows {
        return (vec![], vec![]);
    }
    let include = crate::disk_encryption::to_encrypt(sys, merged);
    let vols = match discover_including(sys, &include) {
        Ok(v) => v,
        Err(e) => return (vec![], vec![format!("BitLocker: {e:#}")]),
    };
    let targets = vols
        .into_iter()
        .filter(|v| match c.volumes {
            Volumes::Os => v.volume_type == 0,
            _ => matches!(v.volume_type, 0 | 1),
        })
        .filter(|v| !v.recovery_ids.is_empty() || c.add_recovery_key_if_missing)
        .map(|v| Target {
            account: v.account(),
            grace_hours: c.after_view_grace_hours,
            rotate_every_days: c.rotate_every_days,
            label: Some(v.label()),
            kind: Kind::BitLocker(Managed {
                volume: v,
                config: c.clone(),
            }),
        })
        .collect();
    (targets, vec![])
}

/// The plugin side: checks the setting and that BitLocker answers. Escrow and rotation need the
/// server and run in the vault round. Dropping the setting leaves the keys as they are (the vault
/// keeps every escrowed version).
pub struct BitLocker;

impl Plugin for BitLocker {
    fn name(&self) -> &'static str {
        SETTING
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, _prev: Option<&Value>) -> Applied {
        let c = match Config::parse(value) {
            Ok(c) => c,
            Err(e) => return Applied::failed(e, None),
        };
        if !c.escrow_recovery_keys {
            return Applied::ok(false, None);
        }
        match discover(sys) {
            Ok(v) => Applied::ok(
                false,
                Some(json!({"encrypted_volumes": v.iter().map(Volume::label).collect::<Vec<_>>()})),
            ),
            Err(e) => Applied::failed(format!("{e:#}"), None),
        }
    }
    fn remove(&self, _sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const LIST: &str = r#"[{"id":"\\\\?\\Volume{6a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b}\\","mount":"C:","type":0,"conversion":1,"recovery":["{1A2B3C4D-0000-4E5F-9A8B-1C2D3E4F5A6B}"]},
        {"id":"\\\\?\\Volume{7a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b}\\","mount":"","type":1,"conversion":2,"recovery":[]},
        {"id":"\\\\?\\Volume{8a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b}\\","mount":"E:","type":2,"conversion":1,"recovery":["{2A2B3C4D-0000-4E5F-9A8B-1C2D3E4F5A6B}"]},
        {"id":"\\\\?\\Volume{9a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b}\\","mount":"D:","type":1,"conversion":0,"recovery":[]}]"#;

    #[test]
    fn volumes_parse() {
        let v = parse_volumes(LIST, &[]).unwrap();
        assert_eq!(v.len(), 3, "the decrypted volume is left out");
        assert_eq!(
            v[0].account(),
            "bitlocker:6a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b"
        );
        assert_eq!(v[0].label(), "C:");
        assert_eq!(
            v[0].recovery_ids,
            vec!["{1A2B3C4D-0000-4E5F-9A8B-1C2D3E4F5A6B}"]
        );
        assert_eq!(
            v[1].label(),
            "Volume {7a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b}"
        );
        assert_eq!(
            v[0].device_id(),
            r"\\?\Volume{6a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b}\"
        );
        // A single volume as a bare object, a single ID as a string.
        let one = parse_volumes(r#"{"id":"{6A1D2B3C-0000-4E5F-9A8B-1C2D3E4F5A6B}","mount":"c:","type":0,"conversion":1,"recovery":"{1a2b3c4d-0000-4e5f-9a8b-1c2d3e4f5a6b}"}"#, &[]).unwrap();
        assert_eq!(one[0].mount.as_deref(), Some("C:"));
        assert_eq!(one[0].recovery_ids.len(), 1);
        assert!(parse_volumes("", &[]).unwrap().is_empty());
        // Anything that isn't a GUID is dropped, never pasted into a script.
        let bad = parse_volumes(r#"[{"id":"x'; rm","type":0,"conversion":1}]"#, &[]).unwrap();
        assert!(bad.is_empty());
    }

    fn merged(value: Value) -> MergedPolicy {
        let setting: mdm_core::policy::Setting = serde_json::from_value(
            json!({"type": "windows.bitlocker@1", "id": "b", "value": value}),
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
    fn targets_follow_the_setting() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $op = 'list'",
            0,
            LIST,
        );
        let (t, p) = targets(&merged(json!({})), &sys);
        assert!(p.is_empty());
        // OS and fixed data volumes; the removable drive is left out.
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].label.as_deref(), Some("C:"));
        assert_eq!(t[0].grace_hours, 1);
        let (t, _) = targets(&merged(json!({"volumes": "os"})), &sys);
        assert_eq!(t.len(), 1);
        let (t, _) = targets(&merged(json!({"add_recovery_key_if_missing": false})), &sys);
        assert_eq!(
            t.len(),
            1,
            "the data volume without a recovery key is left alone"
        );
        let (t, _) = targets(&merged(json!({"escrow_recovery_keys": false})), &sys);
        assert!(t.is_empty());
        let linux = FakeSys::new(Platform::Linux);
        assert!(targets(&merged(json!({})), &linux).0.is_empty());
    }

    #[test]
    fn passwords_go_through_stdin() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $op = 'add'",
            0,
            "{3a2b3c4d-0000-4e5f-9a8b-1c2d3e4f5a6b}\r\n",
        );
        let v = parse_volumes(LIST, &[]).unwrap().remove(0);
        let pw = vault::generate_recovery_password();
        let id = add_recovery_password(&sys, &v, &pw).unwrap();
        assert_eq!(id, "{3A2B3C4D-0000-4E5F-9A8B-1C2D3E4F5A6B}");
        assert!(
            !sys.ran().join("\n").contains(&pw),
            "password on a command line"
        );
        let inputs = sys.inputs.lock().unwrap().clone();
        assert_eq!(inputs[0].1, format!("{pw}\r\n").as_bytes());
        assert!(inputs[0]
            .0
            .contains(r"\\?\Volume{6a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b}\"));
        // A failed read never puts stdout (the secret) into the error.
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $op = 'read'",
            1,
            "111111-222222",
        );
        let e = read_recovery_password(&sys, &v, &v.recovery_ids[0]).unwrap_err();
        assert!(!format!("{e:#}").contains("111111"));
    }
}
