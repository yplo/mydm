// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Renaming a device (docs/design/device-names.md, docs/contracts/v1.md §65): the name shown in
//! MyDM, and the rules for a computer's own host name. Server and agent both run [`check_host`],
//! so a name one accepts is never refused by the other.

use crate::platform::Platform;
use serde::{Deserialize, Serialize};

/// Capability in the `mdm` inventory section: the agent carries out `set_hostname`. Older agents
/// don't list it and would answer `unsupported`, so the server refuses the host name change.
pub const CAPABILITY: &str = "set_hostname";

/// Longest name shown in MyDM, in characters.
pub const MAX_NAME: usize = 64;

/// `params` of the command `set_hostname`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetHostname {
    pub hostname: String,
    /// Windows uses the name after a restart: restart when the update schedule allows it (at once
    /// where there is none). Ignored where no restart is needed.
    #[serde(default)]
    pub restart: bool,
}

/// Platforms whose own host name MyDM can change.
pub fn can_change_host(platform: Platform) -> bool {
    matches!(
        platform,
        Platform::Windows | Platform::Linux | Platform::Freebsd
    )
}

/// The name an admin typed, trimmed; `None` for an empty one (the reported name shows again).
pub fn clean(name: &str) -> Result<Option<String>, &'static str> {
    let n = name.trim();
    if n.is_empty() {
        return Ok(None);
    }
    if n.chars().count() > MAX_NAME {
        return Err("a device name has at most 64 characters");
    }
    // Direction marks and other invisible characters could make one device look like another.
    if n.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    }) {
        return Err("a device name can't contain control or invisible characters");
    }
    Ok(Some(n.to_string()))
}

/// Whether `name` can be the host name of a computer of that platform: one label of letters,
/// digits and hyphens. Windows takes 15 characters, the longest its NetBIOS name can hold.
pub fn check_host(platform: Platform, name: &str) -> Result<(), &'static str> {
    if !can_change_host(platform) {
        return Err("the host name can only be changed on Windows, Linux and FreeBSD");
    }
    let (max, long) = if platform == Platform::Windows {
        (15, "a Windows computer name has at most 15 characters")
    } else {
        (63, "a host name has at most 63 characters")
    };
    if name.is_empty() {
        return Err("a host name can't be empty");
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("a host name has only letters (a to z), digits and hyphens, no spaces");
    }
    if name.len() > max {
        return Err(long);
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err("a host name can't start or end with a hyphen");
    }
    if name.bytes().all(|b| b.is_ascii_digit()) {
        return Err("a host name can't be only digits");
    }
    if name.eq_ignore_ascii_case("localhost") {
        return Err("`localhost` is not a usable host name");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shown_names() {
        assert_eq!(clean("  Anna's laptop "), Ok(Some("Anna's laptop".into())));
        assert_eq!(
            clean("Empfang Büro 会议室"),
            Ok(Some("Empfang Büro 会议室".into()))
        );
        assert_eq!(clean("  "), Ok(None));
        assert!(clean(&"é".repeat(64)).is_ok());
        assert!(clean(&"é".repeat(65)).is_err());
        for bad in ["a\nb", "a\u{202e}b", "a\u{200b}b", "a\u{0}b"] {
            assert!(clean(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn host_names_by_platform() {
        for p in [Platform::Windows, Platform::Linux, Platform::Freebsd] {
            assert!(check_host(p, "PC-0042").is_ok());
            for bad in [
                "",
                "a b",
                "-a",
                "a-",
                "42",
                "a.b",
                "a_b",
                "büro",
                "localhost",
                "a;reboot",
                "$(x)",
            ] {
                assert!(check_host(p, bad).is_err(), "{p:?} {bad:?}");
            }
        }
        let (n15, n16, n64) = ("a".repeat(15), "a".repeat(16), "a".repeat(64));
        assert!(check_host(Platform::Windows, &n15).is_ok());
        assert!(check_host(Platform::Windows, &n16).is_err());
        assert!(check_host(Platform::Linux, &n16).is_ok());
        assert!(check_host(Platform::Linux, &n64).is_err());
        assert!(check_host(Platform::Android, "phone").is_err());
    }

    #[test]
    fn params_take_unknown_and_missing_fields() {
        let p: SetHostname =
            serde_json::from_value(serde_json::json!({"hostname": "pc-1", "later": 1})).unwrap();
        assert_eq!(
            p,
            SetHostname {
                hostname: "pc-1".into(),
                restart: false
            }
        );
    }
}
