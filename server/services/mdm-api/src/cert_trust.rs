// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a policy may make devices trust (docs/design/built-in-certificate-authority.md, "What may
//! be trusted"): every certificate of a CA certificate setting must be a CA's, and one that goes to
//! the root store must be signed with its own key, unless the admin ticked "Trust it anyway".
//! Certificates the policy's newest version already carries in that store only warn, so policies
//! made before the check keep being published by hand, by a rollout or by a stack.

use std::collections::HashSet;

use base64::Engine;
use mdm_core::policy::Setting;
use mdm_http::ApiResult;
use mdm_pki::cert_name;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::AppState;

const DESKTOP: &str = "desktop.ca_certificates@1";
const ANDROID: &str = "android.ca_certificate@1";

/// What is wrong with the certificates of a policy: refusals, and what is only pointed out.
#[derive(Default, Debug, PartialEq)]
pub struct Findings {
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

/// One certificate a setting makes devices trust.
struct Entry {
    /// Which setting, and which certificate of its list.
    at: String,
    /// SHA-256 of the certificate; of the text where that isn't base64.
    sha256: String,
    der: Vec<u8>,
    root: bool,
    anyway: bool,
}

/// The same certificate in the same kind of store. Phones have one store, for roots.
type Key = (String, bool);

impl Entry {
    fn new(at: String, text: &Value, root: bool, anyway: Option<&Value>) -> Self {
        let text: String = text
            .as_str()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(&text)
            .unwrap_or_else(|_| text.into_bytes());
        Entry {
            at,
            sha256: mdm_pki::sha256_hex(&der),
            der,
            root,
            anyway: anyway == Some(&Value::Bool(true)),
        }
    }
    fn key(&self) -> Key {
        (self.sha256.clone(), self.root)
    }
}

fn entries(settings: &[Setting]) -> Vec<Entry> {
    let mut out = vec![];
    for s in settings {
        match s.setting_type.as_str() {
            DESKTOP => {
                let list = s.value["certificates"].as_array().into_iter().flatten();
                out.extend(list.enumerate().map(|(i, c)| {
                    Entry::new(
                        format!("{DESKTOP} `{}`: certificate {}", s.id, i + 1),
                        &c["x509"],
                        c["store"].as_str() != Some("intermediate"),
                        c.get("trust_anyway"),
                    )
                }));
            }
            ANDROID => out.push(Entry::new(
                format!("{ANDROID} `{}`: the certificate", s.id),
                &s.value["X509"],
                true,
                s.value.pointer("/mdm/trust_anyway"),
            )),
            _ => {}
        }
    }
    out
}

/// What is wrong with a certificate, if anything. The tick excuses a root that isn't one, never a
/// certificate that isn't a CA's: agents refuse those. `true` where the tick would do.
fn wrong(e: &Entry) -> Option<(String, bool)> {
    let f = match cert_name::facts(&e.der) {
        Ok(f) => f,
        Err(_) => return Some(("can't be read".into(), false)),
    };
    if !f.is_ca {
        return Some((format!("({}) is not a CA certificate", f.name), false));
    }
    (e.root && !e.anyway && !f.self_signed)
        .then(|| (format!("({}) is not a self-signed root", f.name), true))
}

/// Judges every certificate; `held` are those the policy's newest version carries.
fn judge(settings: &[Setting], held: &HashSet<Key>) -> Findings {
    let mut out = Findings::default();
    // A root shared with phones is there twice: named once, by the setting the admin edits.
    let mut told: HashSet<Key> = HashSet::new();
    for e in entries(settings) {
        let Some((what, excusable)) = wrong(&e) else {
            continue;
        };
        if !told.insert(e.key()) {
            continue;
        }
        if held.contains(&e.key()) {
            out.warnings.push(format!(
                "{} {what}; it stays because this policy already has it",
                e.at
            ));
        } else if excusable {
            out.problems.push(format!(
                "{} {what}. Choose the intermediate store, or tick \"Trust it anyway\" (`trust_anyway`) to trust it as a root on purpose",
                e.at
            ));
        } else {
            out.problems.push(format!("{} {what}", e.at));
        }
    }
    out
}

/// Checks the certificates of a policy's settings against what its newest version already has.
pub async fn check(st: &AppState, policy_id: Uuid, settings: &[Setting]) -> ApiResult<Findings> {
    let first = judge(settings, &HashSet::new());
    if first.problems.is_empty() {
        return Ok(first);
    }
    let held = match mdm_db::policies::latest_envelope(&st.pool, st.tenant_id, policy_id).await? {
        Some(envelope) => entries(&crate::app_updates::payload_of(&envelope)?.settings)
            .iter()
            .map(Entry::key)
            .collect(),
        None => return Ok(first),
    };
    Ok(judge(settings, &held))
}

/// Certificates trusted as roots only because of the tick, for the audit log.
pub fn trusted_anyway(settings: &[Setting]) -> Vec<Value> {
    let mut seen = HashSet::new();
    entries(settings)
        .into_iter()
        .filter(|e| e.root && e.anyway)
        .filter_map(|e| Some((cert_name::facts(&e.der).ok()?, e)))
        .filter(|(f, e)| !f.self_signed && seen.insert(e.key()))
        .map(|(f, _)| json!({"name": f.name, "issuer": f.issuer, "sha256": f.sha256}))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(der: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(der)
    }
    fn desktop(certs: Value) -> Setting {
        serde_json::from_value(
            json!({"type": DESKTOP, "id": "default", "value": {"certificates": certs}}),
        )
        .unwrap()
    }
    fn android(value: Value) -> Setting {
        serde_json::from_value(json!({"type": ANDROID, "id": "default", "value": value})).unwrap()
    }
    /// A root, and a CA certificate with the same subject and issuer signed by another key.
    fn root_and_cross() -> (String, String) {
        let (old, key) = mdm_pki::new_root("Corp Root", 5).unwrap();
        let next = mdm_pki::next_root(&old, &key, 5).unwrap();
        (b64(&old), b64(&next.cross))
    }
    fn none() -> HashSet<Key> {
        HashSet::new()
    }

    #[test]
    fn a_root_must_be_signed_with_its_own_key() {
        let (root, cross) = root_and_cross();
        let ok = [
            json!([{"x509": root}]),
            json!([{"x509": root, "store": "root"}, {"x509": cross, "store": "intermediate"}]),
            json!([{"x509": cross, "store": "root", "trust_anyway": true}]),
        ];
        for certs in ok {
            assert_eq!(judge(&[desktop(certs)], &none()), Findings::default());
        }
        for certs in [
            json!([{"x509": root}, {"x509": cross}]),
            json!([{"x509": root}, {"x509": cross, "store": "root", "trust_anyway": false}]),
            json!([{"x509": root}, {"x509": cross, "trust_anyway": "true"}]),
        ] {
            let f = judge(&[desktop(certs)], &none());
            assert_eq!((f.problems.len(), f.warnings.len()), (1, 0), "{f:?}");
            assert!(f.problems[0].contains("certificate 2 (Corp Root) is not a self-signed root"));
        }
    }

    #[test]
    fn a_certificate_that_is_no_cas_is_never_excused() {
        let (ca, key) = mdm_pki::new_root("Corp Root", 5).unwrap();
        let (leaf, _) = mdm_pki::issue_signing_cert(
            &ca,
            &key,
            &mdm_pki::new_signing_key(mdm_pki::KeyFamily::Ecdsa).unwrap(),
            mdm_pki::SigningPurpose::CodeSigning,
            "Corp",
            30,
            &mdm_pki::IssuerLinks::default(),
        )
        .unwrap();
        let leaf = b64(&leaf.der);
        for certs in [
            json!([{"x509": leaf, "trust_anyway": true}]),
            json!([{"x509": leaf, "store": "intermediate"}]),
        ] {
            let f = judge(&[desktop(certs)], &none());
            assert!(f.problems[0].contains("is not a CA certificate"), "{f:?}");
        }
        for bad in ["bm90IGEgY2VydGlmaWNhdGU=", "***"] {
            let f = judge(&[desktop(json!([{"x509": bad, "name": "x"}]))], &none());
            assert!(f.problems[0].contains("can't be read"), "{f:?}");
        }
    }

    #[test]
    fn what_the_policy_has_only_warns_in_the_same_store() {
        let (_, cross) = root_and_cross();
        let as_root = desktop(json!([{"x509": cross}]));
        let as_int = desktop(json!([{"x509": cross, "store": "intermediate"}]));
        let phone = android(json!({"GUID": "x", "Type": "Authority", "X509": cross}));
        let held = |s: &Setting| {
            entries(std::slice::from_ref(s))
                .iter()
                .map(Entry::key)
                .collect()
        };
        for s in [&as_root, &phone] {
            let f = judge(std::slice::from_ref(s), &held(&as_root));
            assert_eq!((f.problems.len(), f.warnings.len()), (0, 1), "{f:?}");
        }
        // Moving it to the root store is new.
        let f = judge(std::slice::from_ref(&as_root), &held(&as_int));
        assert_eq!((f.problems.len(), f.warnings.len()), (1, 0), "{f:?}");
    }

    #[test]
    fn phones_follow_the_desktop_setting() {
        let (_, cross) = root_and_cross();
        let shared = |anyway: Value| {
            let mut s = desktop(json!([{"x509": cross, "trust_anyway": anyway}]));
            s.platforms = serde_json::from_value(json!(["linux", "android"])).unwrap();
            let mut s = vec![s];
            assert!(crate::cert_names::stamp(&mut s).is_empty());
            assert_eq!(s.len(), 2);
            s
        };
        assert_eq!(judge(&shared(json!(true)), &none()), Findings::default());
        let refused = judge(&shared(json!(false)), &none());
        assert_eq!(refused.problems.len(), 1, "told once: {refused:?}");
        assert!(refused.problems[0].starts_with(DESKTOP));
        assert_eq!(trusted_anyway(&shared(json!(true))).len(), 1);
        assert!(trusted_anyway(&shared(json!(false))).is_empty());
    }
}
