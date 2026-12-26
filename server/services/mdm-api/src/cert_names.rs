// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Names of the CA certificates in policies (docs/design/built-in-certificate-authority.md,
//! "Certificate names"): read from the certificate at publish, never typed. A
//! `desktop.ca_certificates@1` that names Android gets its `android.ca_certificate@1` settings here
//! too ("One setting for every platform"). Also
//! `POST /api/v1/certificates/inspect`, which tells the policy editor what a certificate says
//! about itself.

use axum::Json;
use base64::Engine;
use chrono::{DateTime, Utc};
use mdm_core::platform::Platform;
use mdm_core::policy::Setting;
use mdm_http::{check_len, ApiError, ApiResult};
use mdm_pki::cert_name;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

/// As the schemas allow for one certificate.
const MAX_BASE64: usize = 16_384;
const DESKTOP: &str = "desktop.ca_certificates@1";
const ANDROID: &str = "android.ca_certificate@1";
/// Ids of the Android settings made here: `shared-ca-<id of the desktop setting>-<16 hex>`
/// (console `settingPlatforms.ts` reads them back).
const SHARED: &str = "shared-ca-";

/// Fills in the names. The desktop `name` always follows the certificate. The Android `GUID` is
/// what phones know the certificate by, and an agent given a new one for the same certificate
/// removes it for a round: it is filled in when empty and renewed only where it was made here for
/// another certificate. A certificate that can't be read keeps what it has, as before.
/// Returns what is wrong with settings shared with Android.
pub fn stamp(settings: &mut Vec<Setting>) -> Vec<String> {
    let problems = share(settings);
    for s in settings {
        match s.setting_type.as_str() {
            DESKTOP => desktop(&mut s.value),
            ANDROID => android(&mut s.value),
            _ => {}
        }
    }
    problems
}

/// The desktop setting an Android one was made from.
fn shared_from(s: &Setting) -> Option<&str> {
    if s.setting_type != ANDROID {
        return None;
    }
    let (id, hash) = s.id.strip_prefix(SHARED)?.rsplit_once('-')?;
    (hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

/// Makes the Android settings of every desktop setting that names Android, one per trusted root:
/// phones have no store for intermediates, there each would be trusted by itself. Phones know only
/// their own type, so Android leaves the desktop setting's platforms, and a published version that
/// is sent again as it was read is recognised by the settings made before.
fn share(settings: &mut Vec<Setting>) -> Vec<String> {
    let mut problems = vec![];
    let mut out: Vec<Setting> = Vec::with_capacity(settings.len());
    let desktops: Vec<String> = settings
        .iter()
        .filter(|s| s.setting_type == DESKTOP)
        .map(|s| s.id.clone())
        .collect();
    let (made, rest): (Vec<Setting>, Vec<Setting>) = std::mem::take(settings)
        .into_iter()
        .partition(|s| shared_from(s).is_some_and(|id| desktops.iter().any(|d| d == id)));
    for mut s in rest {
        let named = s.platforms.contains(&Platform::Android);
        if s.setting_type != DESKTOP
            || !(named || made.iter().any(|m| shared_from(m) == Some(s.id.as_str())))
        {
            out.push(s);
            continue;
        }
        let mut wrong = |what: &str| problems.push(format!("{DESKTOP} `{}`: {what}", s.id));
        let mut phones: Vec<Setting> = vec![];
        for c in s.value["certificates"].as_array().into_iter().flatten() {
            if c["store"].as_str().is_some_and(|x| x != "root") {
                continue;
            }
            let Some(der) = der(c.get("x509")).filter(|d| cert_name::facts(d).is_ok()) else {
                wrong("a certificate for Android is missing or can't be read");
                continue;
            };
            let id = format!("{SHARED}{}-{}", s.id, &mdm_pki::sha256_hex(&der)[..16]);
            if phones.iter().any(|p| p.id == id) {
                continue;
            }
            let x509 = base64::engine::general_purpose::STANDARD.encode(&der);
            let mut value = json!({"GUID": "", "Type": "Authority", "X509": x509});
            if c["trust_anyway"] == true {
                value["mdm"] = json!({"trust_anyway": true});
            }
            phones.push(Setting {
                setting_type: ANDROID.into(),
                id,
                platforms: vec![Platform::Android],
                scope: s.scope,
                value,
            });
        }
        if phones.is_empty() {
            wrong("Android needs at least one trusted root CA: phones have no store for intermediates");
        }
        if named {
            s.platforms.retain(|p| *p != Platform::Android);
            // For phones alone: only their settings are signed, since an empty list would mean
            // every platform. With nothing for them the setting stays, for the draft's sake.
            if s.platforms.is_empty() {
                if !phones.is_empty() {
                    out.extend(phones);
                    continue;
                }
                s.platforms.push(Platform::Android);
            }
        }
        out.push(s);
        out.extend(phones);
    }
    *settings = out;
    problems
}

fn der(v: Option<&Value>) -> Option<Vec<u8>> {
    decode(v?.as_str()?)
}

fn decode(text: &str) -> Option<Vec<u8>> {
    let b64: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

fn desktop(value: &mut Value) {
    let Some(list) = value.get_mut("certificates").and_then(Value::as_array_mut) else {
        return;
    };
    let read: Vec<Option<(String, Vec<u8>)>> = list
        .iter()
        .map(|c| {
            let der = der(c.get("x509"))?;
            Some((cert_name::setting_name(&der).ok()?, der))
        })
        .collect();
    let mut uses: HashMap<&str, usize> = HashMap::new();
    for (name, _) in read.iter().flatten() {
        *uses.entry(name).or_default() += 1;
    }
    for (c, r) in list.iter_mut().zip(&read) {
        let (Some(c), Some((name, der))) = (c.as_object_mut(), r) else {
            continue;
        };
        let name = if uses[name.as_str()] > 1 {
            cert_name::numbered_setting_name(der).unwrap_or_else(|_| name.clone())
        } else {
            name.clone()
        };
        c.insert("name".into(), name.into());
    }
}

fn android(value: &mut Value) {
    let Some(der) = der(value.get("X509")) else {
        return;
    };
    let held = value.get("GUID").and_then(Value::as_str).unwrap_or("");
    if !held.is_empty() && (!made_here(held) || held.ends_with(&cert_name::hash_tail(&der))) {
        return;
    }
    if let (Ok(id), Some(o)) = (
        cert_name::numbered_setting_name(&der),
        value.as_object_mut(),
    ) {
        o.insert("GUID".into(), id.into());
    }
}

/// Whether an id ends as those made here do: ` (3fa9c1d2)`.
fn made_here(id: &str) -> bool {
    id.strip_suffix(')')
        .and_then(|s| s.rsplit_once(" ("))
        .is_some_and(|(_, h)| {
            h.len() == 8 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Why a certificate setting can't get its names, before the schema says less about it.
pub fn problem(s: &Setting) -> Option<String> {
    let unread = |c: &Value, cert: &str, name: &str| {
        let empty = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("").is_empty();
        empty(name) && der(c.get(cert)).is_none_or(|d| cert_name::facts(&d).is_err())
    };
    let at = |what: String| Some(format!("{} `{}`: {what}", s.setting_type, s.id));
    match s.setting_type.as_str() {
        "desktop.ca_certificates@1" => {
            let list = s.value.get("certificates")?.as_array()?;
            let i = list.iter().position(|c| unread(c, "x509", "name"))?;
            at(format!("certificate {} is missing or can't be read", i + 1))
        }
        "android.ca_certificate@1" if unread(&s.value, "X509", "GUID") => {
            at("the certificate is missing or can't be read".into())
        }
        _ => None,
    }
}

#[derive(Deserialize)]
pub struct InspectCertificate {
    /// Base64 DER: the body of a PEM file without its BEGIN and END lines.
    x509: String,
}

/// What a certificate says about itself.
#[derive(Serialize)]
pub struct InspectedCertificate {
    /// Its common name, else its first alternative name, its organization or its hash.
    name: String,
    subject: String,
    issuer: String,
    sha256: String,
    not_before: Option<DateTime<Utc>>,
    not_after: Option<DateTime<Utc>>,
    is_ca: bool,
    /// Signed with its own key: a root (`cert_trust.rs`).
    self_signed: bool,
}

/// `POST /api/v1/certificates/inspect`: the name, dates and hash of a certificate, for the policy
/// editor. Changes nothing.
pub async fn inspect(Json(b): Json<InspectCertificate>) -> ApiResult<Json<InspectedCertificate>> {
    check_len("x509", Some(&b.x509), MAX_BASE64)?;
    let f = decode(&b.x509)
        .and_then(|d| cert_name::facts(&d).ok())
        .ok_or_else(|| ApiError::BadRequest("not a certificate that can be read".into()))?;
    Ok(Json(InspectedCertificate {
        name: f.name,
        subject: f.subject,
        issuer: f.issuer,
        sha256: f.sha256,
        not_before: DateTime::from_timestamp(f.not_before, 0),
        not_after: DateTime::from_timestamp(f.not_after, 0),
        is_ca: f.is_ca,
        self_signed: f.self_signed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn root(cn: &str) -> (Vec<u8>, String) {
        let (der, _) = mdm_pki::new_root(cn, 5).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        (der, b64)
    }
    fn setting(t: &str, value: Value) -> Setting {
        serde_json::from_value(json!({"type": t, "id": "default", "value": value})).unwrap()
    }

    #[test]
    fn desktop_names_follow_the_certificates() {
        let ((a, a64), (_, b64)) = (root("Corp Root"), root("Corp Root"));
        let (_, c64) = root("Other & Co");
        let mut s = vec![setting(
            "desktop.ca_certificates@1",
            json!({"certificates": [
                {"x509": a64},
                {"name": "", "x509": b64},
                {"name": "typed", "x509": c64, "store": "root"},
                {"name": "kept", "x509": "bm90IGEgY2VydGlmaWNhdGU="},
            ]}),
        )];
        stamp(&mut s);
        let once = s[0].value.clone();
        let names: Vec<&str> = once["certificates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap())
            .collect();
        assert_eq!(names[0], format!("Corp Root{}", cert_name::hash_tail(&a)));
        assert!(names[1].starts_with("Corp Root (") && names[1] != names[0]);
        assert_eq!(names[2..], ["Other Co", "kept"]);
        assert_eq!(problem(&s[0]), None);
        stamp(&mut s);
        assert_eq!(s[0].value, once);
    }

    #[test]
    fn android_ids_in_use_stay() {
        let ((a, a64), (b, b64)) = (root("Corp Root"), root("Next Root"));
        let id = |guid: Value, x509: &str| {
            let mut s = vec![setting(
                "android.ca_certificate@1",
                json!({"GUID": guid, "Type": "Authority", "X509": x509}),
            )];
            stamp(&mut s);
            s[0].value["GUID"].as_str().unwrap().to_string()
        };
        let first = id(json!(""), &a64);
        assert_eq!(first, format!("Corp Root{}", cert_name::hash_tail(&a)));
        assert_eq!(id(Value::Null, &a64), first);
        assert_eq!(id(json!(first), &a64), first);
        assert_eq!(id(json!("labca"), &b64), "labca");
        // Made here for the certificate before.
        assert_eq!(
            id(json!(first), &b64),
            format!("Next Root{}", cert_name::hash_tail(&b))
        );
    }

    #[test]
    fn an_unreadable_certificate_without_a_name_is_a_problem() {
        let bad = setting(
            "desktop.ca_certificates@1",
            json!({"certificates": [{"name": "", "x509": "AAAA"}]}),
        );
        assert!(problem(&bad).unwrap().contains("certificate 1"));
        let bad = setting(
            "android.ca_certificate@1",
            json!({"GUID": "", "Type": "Authority", "X509": ""}),
        );
        assert!(problem(&bad).is_some());
    }

    #[test]
    fn android_shares_the_desktop_setting_when_it_is_named() {
        let ((a, a64), (_, b64)) = (root("Corp Root"), root("Corp Issuing"));
        let shared = |platforms: Value, certs: Value| -> Setting {
            let mut s = setting(DESKTOP, json!({"certificates": certs}));
            s.platforms = serde_json::from_value(platforms).unwrap();
            s
        };
        let certs = json!([{"x509": a64}, {"x509": b64, "store": "intermediate"}]);
        // Not named: nothing for phones.
        for p in [json!([]), json!(["windows", "linux", "freebsd"])] {
            let mut s = vec![shared(p, certs.clone())];
            assert!(stamp(&mut s).is_empty());
            assert_eq!(s.len(), 1);
        }
        let mut s = vec![shared(json!(["windows", "android"]), certs.clone())];
        assert!(stamp(&mut s).is_empty());
        assert_eq!(s.len(), 2, "the intermediate stays off phones");
        assert_eq!(s[0].platforms, [Platform::Windows]);
        assert_eq!(s[1].setting_type, ANDROID);
        assert_eq!(s[1].platforms, [Platform::Android]);
        assert_eq!(
            s[1].id,
            format!("shared-ca-default-{}", &mdm_pki::sha256_hex(&a)[..16])
        );
        assert_eq!(s[1].value["X509"], a64);
        assert!(s[1].value["GUID"]
            .as_str()
            .unwrap()
            .starts_with("Corp Root ("));

        // A published version sent again, as it is and with another certificate.
        let once = s.clone();
        assert!(stamp(&mut s).is_empty());
        assert_eq!(s, once);
        s[0].value["certificates"][0]["x509"] = json!(b64);
        assert!(stamp(&mut s).is_empty());
        assert_eq!(s.len(), 2);
        assert_eq!(s[1].value["X509"], b64);

        // An admin's own Android setting is left alone.
        let mut own = setting(
            ANDROID,
            json!({"GUID": "x", "Type": "Authority", "X509": a64}),
        );
        own.id = "shared-ca-other-0123456789abcdef".into();
        let mut s = vec![shared(json!(["linux"]), certs), own.clone()];
        assert!(stamp(&mut s).is_empty());
        assert_eq!((s.len(), &s[1]), (2, &own));

        // For phones alone: no desktop part, and sent again as it was read.
        let mut s = vec![shared(json!(["android"]), json!([{"x509": a64}]))];
        assert!(stamp(&mut s).is_empty());
        assert_eq!((s.len(), s[0].setting_type.as_str()), (1, ANDROID));
        assert_eq!(s[0].platforms, [Platform::Android]);
        let once = s.clone();
        assert!(stamp(&mut s).is_empty());
        assert_eq!(s, once);

        // Nothing for phones: said, never sent to every platform.
        let mut s = vec![shared(
            json!(["windows", "android"]),
            json!([{"x509": a64, "store": "intermediate"}]),
        )];
        assert_eq!(stamp(&mut s).len(), 1);
        let mut s = vec![shared(
            json!(["android"]),
            json!([{"x509": a64, "store": "intermediate"}]),
        )];
        assert_eq!(stamp(&mut s).len(), 1);
        assert_eq!(s[0].platforms, [Platform::Android]);
    }
}
