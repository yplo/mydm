// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Erasing Windows and Linux devices: `wipe` on a computer (docs/contracts/v1.md §53,
//! docs/design/erase-windows-and-linux-devices.md). Security path: it erases disks.
//!
//! Windows resets itself ("Reset this PC, remove everything"); Linux restarts once into the
//! installer of a boot profile. Shared by the server, which offers and sends the command only to
//! devices that say they can do it, and the agent, which checks again before it starts.

use crate::Platform;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Field of the `mdm` inventory section: whether this computer can be erased ([`Report`]).
pub const FIELD: &str = "erase";

/// How a computer is erased.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    /// Windows' "Reset this PC, remove everything".
    WindowsReset,
    /// One restart into the installer of a boot profile, which takes the whole disk.
    LinuxReinstall,
    /// A later way this version doesn't know: never used.
    #[serde(other)]
    Unknown,
}

/// What the agent reports. Absent (older agents, Android): not reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// `None`: this computer can't be erased, for `reason`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how: Option<How>,
    /// In plain words, for the admin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Whether an admin may be offered to erase a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Support {
    /// Phones: the ordinary `wipe` of §6, unchanged.
    Phone,
    Computer(How),
    No(String),
    /// The agent doesn't say (too old, or no inventory yet): not offered, and never a failure.
    NotReported,
}

/// What a device can do, from its platform and its `mdm` inventory section.
pub fn support(platform: &str, mdm_section: &Value) -> Support {
    if platform == Platform::Android.as_str() {
        return Support::Phone;
    }
    let Ok(r) = serde_json::from_value::<Report>(mdm_section[FIELD].clone()) else {
        return Support::NotReported;
    };
    match (r.how, platform) {
        (Some(How::WindowsReset), "windows") => Support::Computer(How::WindowsReset),
        (Some(How::LinuxReinstall), "linux") => Support::Computer(How::LinuxReinstall),
        _ => Support::No(
            r.reason
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "this computer can't be erased from MyDM".into()),
        ),
    }
}

/// A file of the installer, checked by the agent before it is used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
    pub sha256: String,
    pub size: u64,
}

/// Where the one-time key goes in [`Reinstall::cmdline`].
pub const KEY: &str = "{key}";

/// `params.reinstall` of a `wipe` for a Linux computer, signed with the command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reinstall {
    pub profile_id: uuid::Uuid,
    pub kernel: File,
    pub initrd: File,
    /// The installer's kernel options, with [`KEY`] where the install's one-time key goes.
    pub cmdline: String,
}

/// Largest installer file an agent downloads for this.
pub const MAX_FILE: u64 = 1 << 30;

impl Reinstall {
    /// Everything that reaches the boot loader's configuration is checked on both sides.
    pub fn validate(&self) -> Result<(), String> {
        for (name, f) in [("kernel", &self.kernel), ("initrd", &self.initrd)] {
            if f.sha256.len() != 64 || !f.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("the {name} has no valid SHA-256"));
            }
            if f.size == 0 || f.size > MAX_FILE {
                return Err(format!("the {name} has an impossible size"));
            }
        }
        if self.cmdline.len() > 2000 || !self.cmdline.bytes().all(cmdline_byte) {
            return Err("the kernel options hold characters that aren't allowed".into());
        }
        if !self.cmdline.contains(KEY) {
            return Err("the kernel options have no place for the install's key".into());
        }
        Ok(())
    }

    /// The options with the key in place. `None`: the key isn't one of ours.
    pub fn cmdline_with(&self, key: &str) -> Option<String> {
        valid_key(key).then(|| self.cmdline.replace(KEY, key))
    }
}

/// Characters of kernel options. No quotes, `$`, backslashes or line breaks: GRUB would read them.
fn cmdline_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b" =:/.,;_-[]{}@%+~".contains(&b)
}

/// The key the agent makes: 32 to 128 letters, digits, `_` or `-`.
pub fn valid_key(key: &str) -> bool {
    (32..=128).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `POST /device/v1/erase/start`: the checks passed and the erase is about to begin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartRequest {
    pub command_id: uuid::Uuid,
    /// Linux: the key of the install session to make, which only the device knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_hash: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn older_agents_are_not_reported_and_never_offered() {
        assert_eq!(
            support("windows", &json!({"capabilities": []})),
            Support::NotReported
        );
        assert_eq!(support("linux", &Value::Null), Support::NotReported);
        assert_eq!(support("android", &Value::Null), Support::Phone);
    }

    #[test]
    fn only_the_way_of_its_own_system_counts() {
        let w = json!({"erase": {"how": "windows_reset"}});
        let l = json!({"erase": {"how": "linux_reinstall"}});
        assert_eq!(support("windows", &w), Support::Computer(How::WindowsReset));
        assert_eq!(support("linux", &l), Support::Computer(How::LinuxReinstall));
        for (p, v) in [
            ("linux", &w),
            ("windows", &l),
            ("freebsd", &l),
            ("windows", &json!({"erase": {"how": "melt"}})),
        ] {
            assert!(matches!(support(p, v), Support::No(_)), "{p} {v}");
        }
        assert_eq!(
            support(
                "windows",
                &json!({"erase": {"reason": "no recovery environment"}})
            ),
            Support::No("no recovery environment".into())
        );
    }

    #[test]
    fn nothing_reaches_the_boot_loader_unchecked() {
        let file = File {
            sha256: "a".repeat(64),
            size: 1000,
        };
        let ok = Reinstall {
            profile_id: uuid::Uuid::nil(),
            kernel: file.clone(),
            initrd: file,
            cmdline: "ip=dhcp autoinstall ds=nocloud-net;s=http://mdm.lan/boot/v1/s/{key}/ ---"
                .into(),
        };
        assert_eq!(ok.validate(), Ok(()));
        for bad in [
            "{key} $(reboot)",
            "{key} '",
            "{key}\nmenuentry x",
            "{key} \\",
            "no key",
        ] {
            let r = Reinstall {
                cmdline: bad.into(),
                ..ok.clone()
            };
            assert!(r.validate().is_err(), "{bad:?}");
        }
        let mut big = ok.clone();
        big.initrd.size = MAX_FILE + 1;
        assert!(big.validate().is_err());
        let key = "mdmbt_".to_string() + &"k".repeat(32);
        assert!(ok.cmdline_with(&key).unwrap().contains(&key));
        assert!(ok.cmdline_with("short").is_none());
        assert!(ok.cmdline_with(&format!("{key}/../x")).is_none());
    }
}
