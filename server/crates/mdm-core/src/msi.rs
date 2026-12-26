// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Settings for MSI packages that come from a feed (docs/design/app-lifecycle-and-internal-app-store.md).

use serde_json::{json, Value};

/// Make an app setting install its MSI for all users. The agent runs as SYSTEM, so an MSI built
/// per user would go into SYSTEM's own profile: nobody could open it, and it would still count as
/// installed. It is said with the property `ALLUSERS=1`, which every agent understands.
/// Leaves alone other formats, a chosen `install_scope` and an `ALLUSERS` that is there already.
pub fn for_all_users(setting: &mut Value) {
    if setting["format"] != "msi" || !setting["install_scope"].is_null() {
        return;
    }
    let mut props = setting["msi_properties"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let said = |p: &Value| p.as_str().is_some_and(|p| p.starts_with("ALLUSERS="));
    // The schemas allow 32 properties.
    if props.iter().any(said) || props.len() >= 32 {
        return;
    }
    props.push(json!("ALLUSERS=1"));
    setting["msi_properties"] = json!(props);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_msi_is_installed_for_all_users_unless_someone_chose() {
        let of = |mut v: Value| {
            for_all_users(&mut v);
            v["msi_properties"].clone()
        };
        assert_eq!(of(json!({"format": "msi"})), json!(["ALLUSERS=1"]));
        assert_eq!(
            of(json!({"format": "msi", "msi_properties": ["A=1"]})),
            json!(["A=1", "ALLUSERS=1"])
        );
        let own = json!(["ALLUSERS=2", "MSIINSTALLPERUSER=1"]);
        assert_eq!(of(json!({"format": "msi", "msi_properties": own})), own);
        for v in [
            json!({"format": "exe"}),
            json!({"format": "msi", "install_scope": "package"}),
            json!({"format": "msi", "install_scope": "machine"}),
        ] {
            let mut same = v.clone();
            for_all_users(&mut same);
            assert_eq!(same, v);
        }
    }
}
