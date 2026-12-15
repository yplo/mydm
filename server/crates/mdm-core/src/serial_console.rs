// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.serial_console@1`: boot menu, kernel messages and a sign-in prompt on a serial port,
//! for consoles such as Proxmox VE's `qm terminal` (docs/contracts/v1.md §49.5,
//! docs/design/virtual-machine-guests.md). The words that reach GRUB and the kernel are built here
//! from a port number and a speed of a fixed list, never from text of the setting. Network
//! installs (`mdm-netboot`) use the same words.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Setting type without the major.
pub const SETTING: &str = "desktop.serial_console";
pub const SPEEDS: [u32; 5] = [9600, 19200, 38400, 57600, 115200];

/// Which console gets what only one can have: systemd's start messages, the emergency shell and
/// an encrypted drive's passphrase question.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Primary {
    Serial,
    Screen,
    /// The serial port, but the screen where the system drive asks for a passphrase at the start.
    #[default]
    #[serde(other)]
    Auto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerialConsole {
    /// 1 = the first port (`ttyS0`, COM1), which Proxmox VE calls `serial0`.
    #[serde(default = "one")]
    pub port: u8,
    #[serde(default = "fast")]
    pub speed: u32,
    #[serde(default)]
    pub primary: Primary,
    /// Leave physical computers alone.
    #[serde(default = "yes")]
    pub virtual_machines_only: bool,
}

fn one() -> u8 {
    1
}
fn fast() -> u32 {
    115_200
}
fn yes() -> bool {
    true
}

impl Default for SerialConsole {
    fn default() -> Self {
        SerialConsole {
            port: one(),
            speed: fast(),
            primary: Primary::Auto,
            virtual_machines_only: true,
        }
    }
}

impl SerialConsole {
    pub fn parse(v: &Value) -> Result<Self, String> {
        let s: Self = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
        if !(1..=4).contains(&s.port) {
            return Err("`port` must be 1 to 4".into());
        }
        if !SPEEDS.contains(&s.speed) {
            return Err("`speed` isn't one a serial console uses".into());
        }
        Ok(s)
    }

    /// The kernel's name for the port: `ttyAMA0` on a virtual Arm machine's PL011.
    pub fn tty(&self, arm_uart: bool) -> String {
        format!("tty{}{}", if arm_uart { "AMA" } else { "S" }, self.port - 1)
    }

    /// The kernel arguments. The last `console=` is the one that is `/dev/console`.
    pub fn kernel_args(&self, arm_uart: bool, serial_is_primary: bool) -> [String; 2] {
        let serial = format!("console={},{}n8", self.tty(arm_uart), self.speed);
        let screen = "console=tty0".to_string();
        if serial_is_primary {
            [screen, serial]
        } else {
            [serial, screen]
        }
    }

    /// GRUB's `serial` command.
    pub fn grub_command(&self) -> String {
        format!(
            "serial --unit={} --speed={} --word=8 --parity=no --stop=1",
            self.port - 1,
            self.speed
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_suit_a_proxmox_machine() {
        let s = SerialConsole::parse(&json!({})).unwrap();
        assert_eq!(s, SerialConsole::default());
        assert_eq!(
            s.kernel_args(false, true),
            ["console=tty0", "console=ttyS0,115200n8"]
        );
        assert_eq!(
            s.grub_command(),
            "serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1"
        );
    }

    #[test]
    fn port_speed_and_the_primary_console() {
        let s =
            SerialConsole::parse(&json!({"port": 2, "speed": 9600, "primary": "later"})).unwrap();
        assert_eq!(s.primary, Primary::Auto);
        assert_eq!(
            s.kernel_args(false, false),
            ["console=ttyS1,9600n8", "console=tty0"]
        );
        assert_eq!(s.tty(true), "ttyAMA1");
        for bad in [
            json!({"port": 0}),
            json!({"port": 5}),
            json!({"speed": 1}),
            json!({"speed": "115200 init=/bin/sh"}),
        ] {
            assert!(SerialConsole::parse(&bad).is_err(), "{bad}");
        }
    }
}
