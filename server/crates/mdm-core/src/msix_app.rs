// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.msix_app@1` (docs/design/msix-apps.md, contract §75): apps that come as an MSIX or APPX
//! package or bundle. What the setting may say, in one place for staging, the server and the agent:
//! its values become arguments of Windows' own commands, so each is checked before it is used.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const SETTING_TYPE: &str = "windows.msix_app@1";
pub const TYPE_NAME: &str = "windows.msix_app";
/// `format` of a framework package in `mdm.components` (only of this setting type).
pub const FORMAT: &str = "msix";
/// First build that provisions a package with its dependencies as the agent needs it: 1809.
pub const MIN_BUILD: u32 = 17763;
pub const MAX_NEEDS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// `.msix` / `.appx`
    Package,
    /// `.msixbundle` / `.appxbundle`
    Bundle,
    /// A framework other packages need; never an app of its own.
    Framework,
}

/// A framework package an app needs, as its manifest names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Need {
    pub package_family_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
}

/// The setting's value, without the `mdm` part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Four numbers, as the package says.
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub kind: Kind,
    pub package_family_name: String,
    /// The oldest Windows the package runs on, e.g. `10.0.19041.0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_windows: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<Need>,
    #[serde(default)]
    pub uninstall_on_removal: bool,
}

/// Whether a converted value is an MSIX app's: the setting type follows the package.
pub fn is_msix(value: &Value) -> bool {
    value["package_family_name"].is_string()
}

/// A version of four numbers below 65536.
pub fn version(v: &str) -> Option<[u16; 4]> {
    let mut out = [0u16; 4];
    let mut parts = v.split('.');
    for o in &mut out {
        let p = parts.next()?;
        if !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *o = p.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// The last part of a family name: a hash of the publisher exactly as the manifest writes it.
pub fn publisher_id(publisher: &str) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let utf16: Vec<u8> = publisher
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let hash = Sha256::digest(&utf16);
    // 64 bits and one zero bit: 13 letters of five bits.
    let bits = hash[..8].iter().fold(0u128, |n, b| (n << 8) | *b as u128) << 1;
    (0..13)
        .rev()
        .map(|i| ALPHABET[(bits >> (i * 5)) as usize & 31] as char)
        .collect()
}

pub fn family_name(name: &str, publisher: &str) -> String {
    format!("{name}_{}", publisher_id(publisher))
}

/// A package's identity name: letters, digits, dots and hyphens, 3 to 50 characters.
pub fn valid_name(n: &str) -> bool {
    (3..=50).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !n.ends_with('.')
}

pub fn valid_family(f: &str) -> bool {
    f.split_once('_').is_some_and(|(n, id)| {
        valid_name(n)
            && id.len() == 13
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

impl Spec {
    pub fn parse(value: &Value) -> Result<Spec, String> {
        let s: Spec = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
        s.check()?;
        Ok(s)
    }

    pub fn removes(&self) -> bool {
        self.action.as_deref() == Some("remove")
    }

    pub fn check(&self) -> Result<(), String> {
        if !matches!(self.action.as_deref(), None | Some("install" | "remove")) {
            return Err("`action` must be install or remove".into());
        }
        if self.name.trim().is_empty() || self.name.chars().any(char::is_control) {
            return Err("`name` is required".into());
        }
        if self.kind == Kind::Framework {
            return Err(
                "this is a framework other apps need, not an app: it is installed with the app that needs it"
                    .into(),
            );
        }
        if version(&self.version).is_none() {
            return Err("`version` must be four numbers, like 1.2.3.0".into());
        }
        if !valid_family(&self.package_family_name) {
            return Err("`package_family_name` isn't one".into());
        }
        if self
            .min_windows
            .as_deref()
            .is_some_and(|v| version(v).is_none())
        {
            return Err("`min_windows` must be four numbers, like 10.0.19041.0".into());
        }
        if self.needs.len() > MAX_NEEDS {
            return Err(format!("more than {MAX_NEEDS} needed packages"));
        }
        for n in &self.needs {
            let v = n.min_version.as_deref();
            if !valid_family(&n.package_family_name) || v.is_some_and(|v| version(v).is_none()) {
                return Err("`needs` names something that isn't a package".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn value() -> Value {
        json!({"name": "Terminal", "version": "1.2.3.0", "kind": "bundle",
            "package_family_name": "Contoso.Terminal_8wekyb3d8bbwe",
            "min_windows": "10.0.19041.0",
            "needs": [{"package_family_name": "Microsoft.VCLibs.140.00_8wekyb3d8bbwe",
                       "min_version": "14.0.30035.0"}]})
    }

    #[test]
    fn the_family_name_is_the_one_windows_makes() {
        assert_eq!(
            family_name(
                "Microsoft.WindowsTerminal",
                "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
            ),
            "Microsoft.WindowsTerminal_8wekyb3d8bbwe"
        );
    }

    #[test]
    fn versions_are_four_small_numbers() {
        assert_eq!(version("1.2.3.4"), Some([1, 2, 3, 4]));
        for v in [
            "1.2.3",
            "1.2.3.4.5",
            "1.2.3.65536",
            "1.2.3.+4",
            "1..2.3",
            "",
        ] {
            assert_eq!(version(v), None, "{v}");
        }
        assert!(version("1.10.0.0") > version("1.9.0.0"));
    }

    #[test]
    fn values_that_could_reach_a_command_are_refused() {
        assert!(Spec::parse(&value()).is_ok());
        for (k, v) in [
            ("package_family_name", json!("A'; calc_8wekyb3d8bbwe")),
            ("package_family_name", json!("Contoso.App")),
            ("version", json!("1.2.3.0'")),
            ("min_windows", json!("10")),
            ("action", json!("upgrade")),
            ("kind", json!("framework")),
            ("needs", json!([{"package_family_name": "*"}])),
        ] {
            let mut bad = value();
            bad[k] = v;
            assert!(Spec::parse(&bad).is_err(), "{k}");
        }
        assert!(is_msix(&value()) && !is_msix(&json!({"format": "msi"})));
    }
}
