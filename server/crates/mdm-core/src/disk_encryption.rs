// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Disk encryption and pre-boot authentication (docs/contracts/v1.md §22; PLAN.md, "Disk
//! encryption status and key escrow"). Setting `mdm.disk_encryption@1`, one setting for Windows
//! (BitLocker), Linux (LUKS2 with a TPM2 token) and Android (file-based encryption tied to the
//! screen lock).
//!
//! This module holds what every agent shares: the setting's value, the words for how a drive
//! unlocks at start-up ([`Unlock`]), and [`evaluate`], which decides from what a device found
//! whether its drives meet the setting. The platform work (turning BitLocker on, enrolling a TPM2
//! token, adding the startup PIN) lives in the agents.
//!
//! Compatibility (AGENTS.md rule 5): a new setting type, so older agents report it `unsupported`
//! (counted as compliant). The inventory field `unlock` on each volume is optional: a device that
//! doesn't send it is "not reported", never non-compliant.

use serde::{Deserialize, Serialize};

pub const SETTING: &str = "mdm.disk_encryption";

/// Which drives the setting covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Drives {
    /// The system drive only (Windows drive, Linux root file system).
    #[default]
    System,
    /// The system drive and fixed data drives (never removable drives).
    Fixed,
    #[serde(other)]
    Unknown,
}

/// How the system drive must unlock at start-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StartupUnlock {
    /// The TPM alone (no pre-boot authentication).
    #[default]
    Tpm,
    /// TPM and a PIN the user types before the OS starts.
    TpmPin,
    /// TPM and a startup key on a USB drive (Windows only; reported unsupported elsewhere).
    TpmKey,
    #[serde(other)]
    Unknown,
}

impl StartupUnlock {
    pub fn needs_pin(self) -> bool {
        self == StartupUnlock::TpmPin
    }
}

/// Encryption method for drives the agent encrypts (Windows; LUKS keeps what it has).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    XtsAes128,
    #[default]
    XtsAes256,
    #[serde(other)]
    Unknown,
}

/// The setting's value (`schema/settings/mdm.disk_encryption@1.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "yes")]
    pub require_encryption: bool,
    #[serde(default)]
    pub drives: Drives,
    #[serde(default)]
    pub startup_unlock: StartupUnlock,
    #[serde(default = "yes")]
    pub require_tpm: bool,
    #[serde(default = "min_pin")]
    pub min_pin_length: u32,
    #[serde(default)]
    pub method: Method,
    #[serde(default = "yes")]
    pub used_space_only: bool,
    #[serde(default = "yes")]
    pub escrow_recovery_key: bool,
    #[serde(default = "grace")]
    pub after_view_grace_hours: u32,
    /// Windows, with `tpm_pin`: also let Windows itself ask standard users for the PIN (its own
    /// notification, in builds that have it) by setting the BitLocker CSP values it needs once
    /// every fixed drive is encrypted. Additive (5 Dec 2026); absent = off, the old behaviour.
    #[serde(default)]
    pub windows_pin_prompt: bool,
    /// Windows, with `tpm_pin`: standard users may change the startup PIN. Off writes
    /// `DisallowStandardUserPINReset`. Additive (5 Dec 2026); absent = on, the old behaviour.
    #[serde(default = "yes")]
    pub users_can_change_pin: bool,
    /// Windows, with `tpm_pin`: allow a startup PIN on PCs without a pre-boot keyboard (tablets,
    /// Modern Standby). Additive (5 Dec 2026); absent = off, the old behaviour.
    #[serde(default)]
    pub pin_on_touch_devices: bool,
}

fn yes() -> bool {
    true
}
fn min_pin() -> u32 {
    6
}
fn grace() -> u32 {
    1
}

/// Shortest and longest startup PIN (BitLocker's own limits; LUKS takes the same).
pub const PIN_MIN: u32 = 4;
pub const PIN_MAX: u32 = 20;

impl Default for Config {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("defaults")
    }
}

impl Config {
    /// Parse a setting value; values this build doesn't know are an error, so the plugin reports
    /// the setting failed rather than doing something else.
    pub fn parse(v: &serde_json::Value) -> Result<Config, String> {
        let c: Config = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
        if c.drives == Drives::Unknown {
            return Err("unknown `drives` value".into());
        }
        if c.startup_unlock == StartupUnlock::Unknown {
            return Err("unknown `startup_unlock` value".into());
        }
        if c.method == Method::Unknown {
            return Err("unknown `method` value".into());
        }
        if !(PIN_MIN..=PIN_MAX).contains(&c.min_pin_length) {
            return Err(format!("`min_pin_length` must be {PIN_MIN}-{PIN_MAX}"));
        }
        Ok(c)
    }

    /// Whether `pin` is acceptable as a startup PIN: digits only, `min_pin_length` to 20.
    pub fn pin_ok(&self, pin: &str) -> Result<(), String> {
        let n = pin.chars().count() as u32;
        if !pin.chars().all(|c| c.is_ascii_digit()) {
            return Err("the PIN must be digits only".into());
        }
        if n < self.min_pin_length.max(PIN_MIN) || n > PIN_MAX {
            return Err(format!(
                "the PIN must be {} to {PIN_MAX} digits",
                self.min_pin_length.max(PIN_MIN)
            ));
        }
        if pin.bytes().all(|b| b == pin.as_bytes()[0]) {
            return Err("the PIN can't be one digit repeated".into());
        }
        Ok(())
    }
}

/// One way a drive unlocks, as the inventory reports it (`security.encryption.volumes[].unlock`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unlock {
    /// TPM alone (Windows TPM protector, LUKS systemd-tpm2 token without PIN).
    Tpm,
    /// TPM and PIN (Windows TPM+PIN, LUKS systemd-tpm2 token with `tpm2-pin`).
    TpmPin,
    /// TPM and a USB startup key.
    TpmKey,
    /// TPM, PIN and a USB startup key.
    TpmPinKey,
    /// A startup key on a USB drive alone (Windows external key on the OS drive).
    StartupKey,
    /// A passphrase typed at start-up (Windows password protector, a LUKS passphrase slot).
    Passphrase,
    /// A recovery password or key (BitLocker numerical password, a LUKS recovery key).
    RecoveryKey,
    /// Unlocked automatically by another drive (BitLocker auto-unlock of data drives).
    AutoUnlock,
    /// A FIDO2 security key (LUKS systemd-fido2 token).
    Fido2,
    /// Android: credential-encrypted storage unlocked by the screen lock.
    ScreenLock,
    #[serde(other)]
    Unknown,
}

impl Unlock {
    /// Whether this unlock asks the person for something before the OS starts.
    pub fn is_preboot_auth(self) -> bool {
        matches!(
            self,
            Unlock::TpmPin
                | Unlock::TpmKey
                | Unlock::TpmPinKey
                | Unlock::StartupKey
                | Unlock::Passphrase
                | Unlock::Fido2
        )
    }
}

/// A drive as an agent found it, for [`evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Drive {
    pub label: String,
    pub system: bool,
    pub encrypted: bool,
    /// The ways it unlocks (recovery keys included); empty when not encrypted.
    pub unlock: Vec<Unlock>,
}

/// What [`evaluate`] found for a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every covered drive meets the setting.
    Met,
    /// The device can get there by itself (encryption running, a step left for the next round).
    Working(String),
    /// The user must act (set the startup PIN).
    NeedsUser(String),
    /// It can't be met here (no TPM, platform can't do it); `detail` says why.
    NotMet(String),
}

/// Whether `drives` meet `cfg`. `tpm_ready` is `None` where the agent can't tell. A setting that
/// doesn't require encryption only asks that encrypted system drives unlock as configured.
pub fn evaluate(cfg: &Config, drives: &[Drive], tpm_ready: Option<bool>) -> Verdict {
    let covered: Vec<&Drive> = drives
        .iter()
        .filter(|d| d.system || cfg.drives == Drives::Fixed)
        .collect();
    let Some(system) = covered.iter().find(|d| d.system) else {
        return Verdict::NotMet("the system drive was not found".into());
    };
    if cfg.require_encryption {
        if let Some(d) = covered.iter().find(|d| !d.encrypted) {
            if system.system && !system.encrypted && cfg.require_tpm && tpm_ready == Some(false) {
                return Verdict::NotMet(
                    "no ready TPM: the system drive can't be encrypted with TPM unlock".into(),
                );
            }
            return Verdict::Working(format!("{} is not encrypted yet", d.label));
        }
    }
    if !system.encrypted {
        return Verdict::Met;
    }
    let has = |u: Unlock| system.unlock.contains(&u);
    let ok = match cfg.startup_unlock {
        StartupUnlock::Tpm => {
            has(Unlock::Tpm) || has(Unlock::TpmPin) || has(Unlock::TpmKey) || has(Unlock::TpmPinKey)
        }
        StartupUnlock::TpmPin => has(Unlock::TpmPin) || has(Unlock::TpmPinKey),
        StartupUnlock::TpmKey => has(Unlock::TpmKey) || has(Unlock::TpmPinKey),
        StartupUnlock::Unknown => false,
    };
    // TPM required: a system drive that only unlocks with a passphrase or startup key fails.
    let tpm_bound = system.unlock.iter().any(|u| {
        matches!(
            u,
            Unlock::Tpm | Unlock::TpmPin | Unlock::TpmKey | Unlock::TpmPinKey
        )
    });
    if cfg.require_tpm && !tpm_bound {
        return if tpm_ready == Some(false) {
            Verdict::NotMet("the system drive doesn't unlock with a TPM, and none is ready".into())
        } else {
            Verdict::Working("the TPM unlock is not added yet".into())
        };
    }
    if ok {
        return Verdict::Met;
    }
    match cfg.startup_unlock {
        StartupUnlock::TpmPin if tpm_bound || tpm_ready != Some(false) => {
            Verdict::NeedsUser("set a startup PIN".into())
        }
        StartupUnlock::TpmKey => Verdict::NotMet("a USB startup key is not supported here".into()),
        _ => Verdict::NotMet("the system drive doesn't unlock as the policy asks".into()),
    }
}

#[cfg(test)]
#[allow(clippy::cloned_ref_to_slice_refs)]
mod tests {
    use super::*;
    use serde_json::json;

    fn d(label: &str, system: bool, encrypted: bool, unlock: &[Unlock]) -> Drive {
        Drive {
            label: label.into(),
            system,
            encrypted,
            unlock: unlock.to_vec(),
        }
    }

    #[test]
    fn config_defaults_and_checks() {
        let c = Config::parse(&json!({})).unwrap();
        assert!(c.require_encryption && c.require_tpm && c.escrow_recovery_key);
        assert_eq!(c.startup_unlock, StartupUnlock::Tpm);
        assert_eq!(c.drives, Drives::System);
        assert_eq!(c.min_pin_length, 6);
        assert_eq!(c.after_view_grace_hours, 1);
        // Fields added on 5 Dec 2026 default to the old behaviour.
        assert!(!c.windows_pin_prompt && c.users_can_change_pin && !c.pin_on_touch_devices);
        assert!(Config::parse(&json!({"startup_unlock": "retina"})).is_err());
        assert!(Config::parse(&json!({"min_pin_length": 2})).is_err());
        let c = Config::parse(&json!({"startup_unlock": "tpm_pin", "min_pin_length": 8})).unwrap();
        assert!(c.pin_ok("12345678").is_ok());
        assert!(c.pin_ok("1234567").is_err());
        assert!(c.pin_ok("1234a678").is_err());
        assert!(c.pin_ok("11111111").is_err());
        assert!(c.pin_ok(&"9".repeat(21)).is_err());
    }

    #[test]
    fn unlock_words_round_trip_and_tolerate_new_ones() {
        let u: Vec<Unlock> =
            serde_json::from_value(json!(["tpm", "tpm_pin", "recovery_key", "iris"])).unwrap();
        assert_eq!(
            u,
            vec![
                Unlock::Tpm,
                Unlock::TpmPin,
                Unlock::RecoveryKey,
                Unlock::Unknown
            ]
        );
        assert!(Unlock::TpmPin.is_preboot_auth() && !Unlock::Tpm.is_preboot_auth());
    }

    #[test]
    fn verdicts() {
        let tpm = Config::default();
        let pin = Config::parse(&json!({"startup_unlock": "tpm_pin"})).unwrap();
        let fixed = Config::parse(&json!({"drives": "fixed"})).unwrap();
        let c_tpm = d("C:", true, true, &[Unlock::Tpm, Unlock::RecoveryKey]);
        let c_pin = d("C:", true, true, &[Unlock::TpmPin, Unlock::RecoveryKey]);
        let c_plain = d("C:", true, false, &[]);
        let data_plain = d("D:", false, false, &[]);

        assert_eq!(evaluate(&tpm, &[c_tpm.clone()], Some(true)), Verdict::Met);
        assert_eq!(evaluate(&tpm, &[c_pin.clone()], Some(true)), Verdict::Met);
        assert!(matches!(
            evaluate(&tpm, &[c_plain.clone()], Some(true)),
            Verdict::Working(_)
        ));
        assert!(matches!(
            evaluate(&tpm, &[c_plain.clone()], Some(false)),
            Verdict::NotMet(_)
        ));
        // A data drive counts only with drives = fixed.
        assert_eq!(
            evaluate(&tpm, &[c_tpm.clone(), data_plain.clone()], Some(true)),
            Verdict::Met
        );
        assert!(matches!(
            evaluate(&fixed, &[c_tpm.clone(), data_plain], Some(true)),
            Verdict::Working(_)
        ));
        // TPM + PIN: the user must set the PIN.
        assert_eq!(
            evaluate(&pin, &[c_tpm.clone()], Some(true)),
            Verdict::NeedsUser("set a startup PIN".into())
        );
        assert_eq!(evaluate(&pin, &[c_pin], Some(true)), Verdict::Met);
        // TPM required: a passphrase-only system drive fails, or is left to the agent.
        let pass = d("/", true, true, &[Unlock::Passphrase, Unlock::RecoveryKey]);
        assert!(matches!(
            evaluate(&tpm, &[pass.clone()], Some(false)),
            Verdict::NotMet(_)
        ));
        assert!(matches!(
            evaluate(&tpm, &[pass.clone()], Some(true)),
            Verdict::Working(_)
        ));
        let no_tpm = Config::parse(&json!({"require_tpm": false})).unwrap();
        assert!(matches!(
            evaluate(&no_tpm, &[pass], None),
            Verdict::NotMet(_)
        ));
        // Not requiring encryption: an unencrypted device is fine.
        let optional = Config::parse(&json!({"require_encryption": false})).unwrap();
        assert_eq!(evaluate(&optional, &[c_plain], Some(true)), Verdict::Met);
        assert!(matches!(evaluate(&tpm, &[], None), Verdict::NotMet(_)));
    }
}
