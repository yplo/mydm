// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! MSIX and APPX apps on the server (`windows.msix_app@1`, docs/design/msix-apps.md): a setting is
//! compared with its stored package before it is published, and an uploaded package gets a setting
//! to start from.

use crate::AppState;
use mdm_core::msix_app::{Spec, SETTING_TYPE};
use mdm_core::policy::Setting;
use mdm_pkginfo::msix::Msix;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(crate) use mdm_core::msix_app::is_msix;

/// Whether a version's value can take the place of a setting's: a package only of a package of the
/// same family, since another family would be installed beside the old one.
pub(crate) fn fits(setting_type: &str, current: &Value, new: &Value) -> bool {
    if setting_type != SETTING_TYPE {
        return !is_msix(new);
    }
    is_msix(new) && current["package_family_name"] == new["package_family_name"]
}

/// What the file decides must be what the file says.
fn against_file(spec: &Spec, m: &Msix) -> Option<String> {
    let same = spec.package_family_name == m.package_family_name
        && spec.version == m.version
        && spec.kind == m.kind;
    (!same).then(|| {
        format!(
            "the stored package is {} {}, not {} {}",
            m.package_family_name, m.version, spec.package_family_name, spec.version
        )
    })
}

/// Why one setting can't be published. A file that isn't here (passed through from upstream) was
/// read by staging before the version could be approved.
pub(crate) async fn problem(st: &AppState, value: &Value) -> Option<String> {
    let spec = match Spec::parse(value) {
        Ok(s) if s.removes() => return None,
        Ok(s) => s,
        Err(e) => return Some(e),
    };
    let Some(sha) = value.pointer("/mdm/sha256").and_then(Value::as_str) else {
        return Some("`mdm.sha256` is required to install".into());
    };
    let path = st.content.as_ref()?.path(sha).filter(|p| p.exists())?;
    match tokio::task::spawn_blocking(move || mdm_pkginfo::inspect_path(&path)).await {
        Ok(Ok(info)) => match info.msix {
            Some(m) => against_file(&spec, &m),
            None => Some("the stored file isn't an MSIX package".into()),
        },
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => Some("the package can't be read".into()),
    }
}

/// Two settings of one policy for the same app.
pub(crate) fn conflicts(settings: &[Setting]) -> Vec<String> {
    let mut out = vec![];
    let mut families: BTreeMap<String, String> = BTreeMap::new();
    for s in settings.iter().filter(|s| s.setting_type == SETTING_TYPE) {
        let Some(f) = s.value["package_family_name"].as_str() else {
            continue;
        };
        if let Some(other) = families.insert(f.to_lowercase(), s.id.clone()) {
            out.push(format!("`{other}` and `{}` are both for {f}", s.id));
        }
    }
    out
}

/// The `windows.msix_app@1` value an upload suggests.
pub(crate) fn suggested(m: &Msix, sha256: &str, size: i64) -> Value {
    let name: String = m
        .display_name
        .as_deref()
        .unwrap_or(&m.name)
        .chars()
        .take(100)
        .collect();
    let mut v = json!(m.spec(&name));
    v["mdm"] = json!({"sha256": sha256, "size": size});
    if !m.architectures.is_empty() {
        v["mdm"]["architectures"] = json!(m.architectures);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_pkginfo::build::{msix, App};

    fn read() -> Msix {
        let signer = mdm_codesign::testing::self_signed(&[("2.5.4.3", "Contoso")], true);
        let app = App {
            name: "Contoso.Notes",
            publisher: "CN=Contoso",
            version: "1.2.0.0",
            arch: "x64",
            display_name: "Contoso Notes",
            needs: &[("Contoso.Runtime", "2.0.0.0")],
            framework: false,
        };
        mdm_pkginfo::inspect(&msix(&app, &signer))
            .unwrap()
            .msix
            .unwrap()
    }

    fn setting(id: &str, value: Value) -> Setting {
        Setting {
            setting_type: SETTING_TYPE.into(),
            id: id.into(),
            platforms: vec![],
            scope: Default::default(),
            value,
        }
    }

    #[test]
    fn an_upload_suggests_a_setting_that_validates() {
        let m = read();
        let v = suggested(&m, &"a".repeat(64), 10);
        assert_eq!(v["name"], "Contoso Notes");
        assert_eq!(v["publisher"], "Contoso");
        assert_eq!(v["mdm"]["architectures"], json!(["x86_64"]));
        crate::policy::validate_setting(&setting("a", v.clone())).unwrap();
        let mut spec = Spec::parse(&v).unwrap();
        assert_eq!(against_file(&spec, &m), None);
        spec.version = "1.3.0.0".into();
        assert!(against_file(&spec, &m).unwrap().contains("1.2.0.0"));
    }

    #[test]
    fn a_family_stays_in_its_setting() {
        let a = json!({"package_family_name": "A.B_8wekyb3d8bbwe"});
        let b = json!({"package_family_name": "A.C_8wekyb3d8bbwe"});
        let msi = json!({"format": "msi"});
        assert!(fits(SETTING_TYPE, &a, &a));
        assert!(!fits(SETTING_TYPE, &a, &b));
        assert!(!fits(SETTING_TYPE, &a, &msi));
        assert!(!fits("desktop.applications@1", &msi, &a));
        assert!(fits("desktop.applications@1", &msi, &msi));
        assert_eq!(
            conflicts(&[setting("x", a.clone()), setting("y", b)]).len(),
            0
        );
        assert_eq!(
            conflicts(&[setting("x", a.clone()), setting("y", a)]).len(),
            1
        );
    }
}
