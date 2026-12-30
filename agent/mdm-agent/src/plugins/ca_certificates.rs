// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.ca_certificates@1`: CA certificates in the machine trust store (PLAN.md, Plugins:
//! certificates with Windows system and user scopes; this is the machine scope).
//!
//! Windows: `certutil -addstore Root|CA` from a copy under the state directory; presence is checked
//! by SHA-1 thumbprint every sync, so a certificate deleted by hand is added again. Only
//! certificates that were not trusted before the agent added them are removed on undo.
//!
//! Linux: one PEM file per certificate in the distribution's anchor directory, then
//! `update-ca-certificates` (Debian, Ubuntu, SUSE) or `update-ca-trust extract` (RHEL family) when
//! a file changed. The files are the drift check.
//!
//! FreeBSD: the same with `/usr/local/share/certs` and `certctl rehash`. That folder is the one
//! local trust folder both certctl(8) versions read: the 14.x shell script also reads
//! `/usr/local/etc/ssl/certs`, but 15.0's rewrite in C no longer does. On 15 certctl also rebuilds
//! the bundle `/etc/ssl/cert.pem`.

use super::conf;
use super::{Applied, Plugin};
use crate::sys::Sys;
use base64::Engine;
use mdm_core::Platform;
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::path::Path;

pub struct CaCertificates;

/// `windows.code_signing_trust@1` (docs/design/code-signing.md): what Windows needs to trust files
/// MyDM signs: the MyDM root (Trusted Root), the code-signing CA (Intermediate) and the
/// code-signing certificate itself (Trusted Publishers, so Windows and PowerShell's AllSigned
/// treat its signatures as from a trusted publisher). The server sends it in each group's Settings
/// policy; its own setting type, so an admin's `desktop.ca_certificates@1` never replaces it.
pub struct CodeSigningTrust;

/// `windows.untrusted_certificates@1` (docs/design/untrusted-certificates.md): revoked CAs of
/// MyDM in Windows' Untrusted Certificates, so Windows refuses what they signed or issued. Sent by
/// the server in each group's Settings policy.
pub struct UntrustedCertificates;

struct Cert {
    name: String,
    der: Vec<u8>,
    /// `Root`, `CA`, `TrustedPublisher` or `Disallowed` (Windows store names).
    store: &'static str,
}

/// What a setting type may put where.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// CAs into the trust stores.
    Cas,
    /// Also certificates for the Trusted Publishers store (they are not CAs).
    Publishers,
    /// CAs into Untrusted Certificates.
    Untrusted,
}

fn parse(value: &Value) -> Result<Vec<Cert>, String> {
    parse_with(value, Kind::Cas)
}

fn parse_with(value: &Value, kind: Kind) -> Result<Vec<Cert>, String> {
    let mut out = vec![];
    for c in value["certificates"].as_array().into_iter().flatten() {
        let name = c["name"].as_str().unwrap_or_default().to_string();
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || " ._()-".contains(c))
        {
            return Err(format!("invalid certificate name {name:?}"));
        }
        let b64: String = c["x509"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| format!("{name}: not base64 ({e})"))?;
        let (_, x) = x509_parser::parse_x509_certificate(&der)
            .map_err(|e| format!("{name}: not an X.509 certificate ({e})"))?;
        let store = match c["store"].as_str() {
            _ if kind == Kind::Untrusted => "Disallowed",
            None | Some("root") => "Root",
            Some("intermediate") => "CA",
            Some("trusted_publisher") if kind == Kind::Publishers => "TrustedPublisher",
            Some(s) => return Err(format!("{name}: unknown store {s:?}")),
        };
        if store != "TrustedPublisher" && !x.is_ca() {
            return Err(format!("{name}: not a CA certificate (basic constraints)"));
        }
        if store == "TrustedPublisher" && x.is_ca() {
            return Err(format!(
                "{name}: a trusted publisher is a signing certificate, not a CA"
            ));
        }
        // Windows would refuse everything of the organization.
        if store == "Disallowed" && x.subject() == x.issuer() {
            return Err(format!("{name}: a root CA is never blocked"));
        }
        out.push(Cert { name, der, store });
    }
    if out.is_empty() {
        return Err("no certificates".into());
    }
    Ok(out)
}

fn pem(der: &[u8]) -> String {
    let b = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b.as_bytes().chunks(64) {
        s += std::str::from_utf8(chunk).unwrap_or_default();
        s.push('\n');
    }
    s += "-----END CERTIFICATE-----\n";
    s
}

// ---- Linux ------------------------------------------------------------------------------------

enum Family {
    /// Anchor directory, update command.
    Known(&'static str, &'static [&'static str]),
    Unknown,
}

fn family(sys: &dyn Sys) -> Family {
    if sys.platform() == Platform::Freebsd {
        // certctl(8) reads local trusted certificates from here and rebuilds /etc/ssl/certs.
        return Family::Known("/usr/local/share/certs", &["certctl", "rehash"]);
    }
    if sys.exists(Path::new("/etc/debian_version")) {
        Family::Known(
            "/usr/local/share/ca-certificates",
            &["update-ca-certificates"],
        )
    } else if sys.exists(Path::new("/etc/redhat-release")) {
        Family::Known(
            "/etc/pki/ca-trust/source/anchors",
            &["update-ca-trust", "extract"],
        )
    } else if sys.exists(Path::new("/etc/SUSE-brand")) || sys.exists(Path::new("/etc/SuSE-release"))
    {
        Family::Known("/etc/pki/trust/anchors", &["update-ca-certificates"])
    } else {
        Family::Unknown
    }
}

fn update(sys: &dyn Sys, cmd: &[&str]) -> Result<(), String> {
    match sys.run(cmd[0], &cmd[1..]) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("{}: {}", cmd[0], o.text())),
        Err(e) => Err(format!("{}: {e}", cmd[0])),
    }
}

fn apply_linux(sys: &dyn Sys, id: &str, certs: &[Cert], prev: Option<&Value>) -> Applied {
    let Family::Known(dir, cmd) = family(sys) else {
        return Applied {
            state: mdm_core::policy::SettingState::Unsupported,
            detail: Some("no known CA trust store on this distribution".into()),
            record: prev.cloned(),
        };
    };
    // Debian's tool only reads `.crt` files.
    let ext = if dir.starts_with("/usr/local") {
        "crt"
    } else {
        "pem"
    };
    let fid = conf::file_id(id);
    let files: Vec<String> = certs
        .iter()
        .map(|c| {
            format!(
                "{dir}/mydm-{fid}-{}.{ext}",
                &hex::encode(Sha256::digest(&c.der))[..16]
            )
        })
        .collect();
    let record = Some(json!({"files": files, "update": cmd}));
    let mut changed = false;
    for (c, f) in certs.iter().zip(&files) {
        match conf::apply_file(sys, f, &pem(&c.der), 0o644) {
            Ok(w) => changed |= w,
            Err(e) => return Applied::failed(format!("{}: {e}", c.name), record),
        }
    }
    // Files from an earlier value of this setting that are no longer wanted.
    for old in prev
        .and_then(|p| p["files"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|f| f.as_str())
        .filter(|f| !files.iter().any(|n| n == f))
    {
        if let Err(e) = sys.remove(Path::new(old)) {
            return Applied::failed(format!("removing {old}: {e}"), record);
        }
        changed = true;
    }
    if !changed {
        return Applied::ok(false, record);
    }
    match update(sys, cmd) {
        Ok(()) => Applied::ok(true, record),
        Err(e) => Applied::failed(e, record),
    }
}

fn remove_linux(sys: &dyn Sys, record: &Value) -> Result<(), String> {
    for f in record["files"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f.as_str())
    {
        sys.remove(Path::new(f)).map_err(|e| e.to_string())?;
    }
    let cmd: Vec<&str> = record["update"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c.as_str())
        .collect();
    if cmd.is_empty() {
        return Ok(());
    }
    update(sys, &cmd)
}

// ---- Windows ----------------------------------------------------------------------------------

fn thumb(der: &[u8]) -> String {
    hex::encode_upper(Sha1::digest(der))
}

fn present(sys: &dyn Sys, store: &str, thumb: &str) -> bool {
    sys.run("certutil", &["-store", store, thumb])
        .is_ok_and(|o| o.ok())
}

fn apply_windows(sys: &dyn Sys, certs: &[Cert], prev: Option<&Value>) -> Applied {
    let held: Vec<Value> = prev
        .and_then(|p| p["certs"].as_array().cloned())
        .unwrap_or_default();
    let mut kept: Vec<Value> = vec![];
    let mut changed = false;
    let mut errors = vec![];
    let dir = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    for c in certs {
        let t = thumb(&c.der);
        let before = held
            .iter()
            .find(|h| h["thumb"] == t && h["store"] == c.store)
            .cloned();
        // Whether the agent added it (so undo removes it): not when it was there the first time.
        let mut entry = before.unwrap_or_else(
            || json!({"store": c.store, "thumb": t, "added": !present(sys, c.store, &t)}),
        );
        if !present(sys, c.store, &t) {
            let file = format!(r"{dir}\MDM\certs\{t}.cer");
            if let Err(e) = sys.write(Path::new(&file), &c.der, 0o644) {
                errors.push(format!("{}: {e}", c.name));
            } else {
                match sys.run("certutil", &["-f", "-addstore", c.store, &file]) {
                    Ok(o) if o.ok() => {
                        changed = true;
                        // Also one that another setting had added and taken out again.
                        entry["added"] = json!(true);
                    }
                    Ok(o) => errors.push(format!("{}: certutil: {}", c.name, o.text())),
                    Err(e) => errors.push(format!("{}: certutil: {e}", c.name)),
                }
                let _ = sys.remove(Path::new(&file));
            }
        }
        kept.push(entry);
    }
    // Certificates a later value dropped: removed if the agent added them.
    let dropped: Vec<Value> = held
        .iter()
        .filter(|h| {
            !kept
                .iter()
                .any(|k| k["thumb"] == h["thumb"] && k["store"] == h["store"])
        })
        .cloned()
        .collect();
    for h in &dropped {
        if let Err(e) = remove_one(sys, h) {
            errors.push(e);
            kept.push(h.clone());
        } else {
            changed = true;
        }
    }
    let record = Some(json!({"certs": kept}));
    if errors.is_empty() {
        Applied::ok(changed, record)
    } else {
        Applied::failed(errors.join("; "), record)
    }
}

fn remove_one(sys: &dyn Sys, h: &Value) -> Result<(), String> {
    if h["added"].as_bool() != Some(true) {
        return Ok(());
    }
    let (store, t) = (
        h["store"].as_str().unwrap_or("Root"),
        h["thumb"].as_str().unwrap_or_default(),
    );
    if !present(sys, store, t) {
        return Ok(());
    }
    match sys.run("certutil", &["-delstore", store, t]) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("removing {t}: {}", o.text())),
        Err(e) => Err(format!("removing {t}: {e}")),
    }
}

impl Plugin for CaCertificates {
    fn name(&self) -> &'static str {
        "desktop.ca_certificates"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let certs = match parse(value) {
            Ok(c) => c,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        match sys.platform() {
            Platform::Windows => apply_windows(sys, &certs, prev),
            _ => apply_linux(sys, id, &certs, prev),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if record["certs"].is_array() {
            return remove_windows(sys, record);
        }
        remove_linux(sys, record)
    }
}

impl Plugin for CodeSigningTrust {
    fn name(&self) -> &'static str {
        "windows.code_signing_trust"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        match parse_with(value, Kind::Publishers) {
            Ok(certs) => apply_windows(sys, &certs, prev),
            Err(e) => Applied::failed(e, prev.cloned()),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        remove_windows(sys, record)
    }
}

fn remove_windows(sys: &dyn Sys, record: &Value) -> Result<(), String> {
    let errors: Vec<String> = record["certs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|h| remove_one(sys, h).err())
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

impl Plugin for UntrustedCertificates {
    fn name(&self) -> &'static str {
        "windows.untrusted_certificates"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        match parse_with(value, Kind::Untrusted) {
            Ok(certs) => apply_windows(sys, &certs, prev),
            Err(e) => Applied::failed(e, prev.cloned()),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        remove_windows(sys, record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;

    fn ca_der(cn: &str, ca: bool) -> Vec<u8> {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        if ca {
            p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        }
        let k = rcgen::KeyPair::generate().unwrap();
        p.self_signed(&k).unwrap().der().to_vec()
    }

    /// An intermediate CA, signed by a root of its own.
    fn issued_ca(cn: &str, ca: bool) -> Vec<u8> {
        let named = |cn: &str, ca: bool| {
            let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name.push(rcgen::DnType::CommonName, cn);
            if ca {
                p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            }
            (p, rcgen::KeyPair::generate().unwrap())
        };
        let (root, root_key) = named("Root", true);
        let root = rcgen::Issuer::new(root, root_key);
        let (p, k) = named(cn, ca);
        p.signed_by(&k, &root).unwrap().der().to_vec()
    }

    #[test]
    fn a_blocked_ca_is_added_repaired_and_taken_out() {
        let sys = FakeSys::new(Platform::Windows);
        let (a, b) = (issued_ca("Old CA", true), issued_ca("Older CA", true));
        let (ta, tb) = (thumb(&a), thumb(&b));
        // Somebody else had put B there.
        sys.answer(&format!("certutil -store Disallowed {ta}"), 1, "");
        let r = UntrustedCertificates.apply(&sys, "default", &value(&[&a, &b]), None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        let added = |t: &str| {
            let is = |c: &&String| c.contains("-addstore Disallowed") && c.contains(t);
            sys.ran().iter().filter(is).count()
        };
        assert_eq!((added(&ta), added(&tb)), (1, 0));
        // Still missing in the next round: added again.
        let r = UntrustedCertificates.apply(&sys, "default", &value(&[&a, &b]), r.record.as_ref());
        assert_eq!(added(&ta), 2);
        // Allowed again: only the one the agent added goes.
        sys.answer(&format!("certutil -store Disallowed {ta}"), 0, "");
        UntrustedCertificates
            .remove(&sys, &r.record.unwrap())
            .unwrap();
        let gone = |t: &str| {
            sys.ran()
                .contains(&format!("certutil -delstore Disallowed {t}"))
        };
        assert!(gone(&ta) && !gone(&tb), "{:?}", sys.ran());
        assert_eq!(UntrustedCertificates.platforms(), &[Platform::Windows]);
    }

    #[test]
    fn a_root_or_a_signing_certificate_is_never_blocked() {
        let sys = FakeSys::new(Platform::Windows);
        for bad in [ca_der("Root", true), issued_ca("Signer", false)] {
            let r = UntrustedCertificates.apply(&sys, "default", &value(&[&bad]), None);
            assert_eq!(r.state, SettingState::Failed);
        }
        assert!(sys.ran().is_empty());
    }

    fn value(ders: &[&[u8]]) -> Value {
        json!({"certificates": ders.iter().enumerate().map(|(i, d)| json!({
            "name": format!("CA {i}"),
            "x509": base64::engine::general_purpose::STANDARD.encode(d),
        })).collect::<Vec<_>>()})
    }

    #[test]
    fn refuses_non_ca_and_garbage() {
        assert!(parse(&value(&[&ca_der("leaf", false)])).is_err());
        assert!(parse(&json!({"certificates": [{"name": "x", "x509": "AAAA"}]})).is_err());
        assert!(parse(&json!({"certificates": []})).is_err());
    }

    #[test]
    fn linux_debian_files_update_and_undo() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/debian_version", "12\n");
        let (a, b) = (ca_der("A", true), ca_der("B", true));
        let r = CaCertificates.apply(&sys, "corp", &value(&[&a, &b]), None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        let rec = r.record.unwrap();
        let files: Vec<String> = rec["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap().to_string())
            .collect();
        assert_eq!(files.len(), 2);
        assert!(
            files[0].starts_with("/usr/local/share/ca-certificates/mydm-corp-")
                && files[0].ends_with(".crt")
        );
        assert!(sys
            .file(&files[0])
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert_eq!(
            sys.ran()
                .iter()
                .filter(|c| *c == "update-ca-certificates")
                .count(),
            1
        );
        // Unchanged: compliant, no update run.
        let again = CaCertificates.apply(&sys, "corp", &value(&[&a, &b]), Some(&rec));
        assert_eq!(again.state, SettingState::Compliant);
        // Deleted by hand: written again.
        sys.remove(Path::new(&files[1])).unwrap();
        assert_eq!(
            CaCertificates
                .apply(&sys, "corp", &value(&[&a, &b]), Some(&rec))
                .state,
            SettingState::Applied
        );
        // B dropped from the value: its file goes.
        let r2 = CaCertificates.apply(&sys, "corp", &value(&[&a]), Some(&rec));
        assert_eq!(r2.state, SettingState::Applied);
        assert!(sys.file(&files[1]).is_none());
        CaCertificates.remove(&sys, &r2.record.unwrap()).unwrap();
        assert!(sys.file(&files[0]).is_none());
    }

    #[test]
    fn linux_rhel_uses_update_ca_trust() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/redhat-release", "Rocky Linux release 9.5\n");
        let r = CaCertificates.apply(&sys, "corp", &value(&[&ca_der("A", true)]), None);
        assert_eq!(r.state, SettingState::Applied);
        assert!(r.record.unwrap()["files"][0]
            .as_str()
            .unwrap()
            .starts_with("/etc/pki/ca-trust/source/anchors/mydm-corp-"));
        assert!(sys.ran().contains(&"update-ca-trust extract".to_string()));
    }

    #[test]
    fn freebsd_uses_certctl() {
        let sys = FakeSys::new(Platform::Freebsd);
        let root = ca_der("Corp Root", true);
        let a = CaCertificates.apply(&sys, "corp", &value(&[&root]), None);
        assert_eq!(
            a.state,
            mdm_core::policy::SettingState::Applied,
            "{:?}",
            a.detail
        );
        let rec = a.record.unwrap();
        let f = rec["files"][0].as_str().unwrap();
        assert!(
            f.starts_with("/usr/local/share/certs/mydm-corp-") && f.ends_with(".crt"),
            "{f}"
        );
        assert!(sys.ran().contains(&"certctl rehash".to_string()));
        // Deleted by hand: written again and rehashed.
        sys.remove(Path::new(f)).unwrap();
        let again = CaCertificates.apply(&sys, "corp", &value(&[&root]), Some(&rec));
        assert_eq!(again.state, SettingState::Applied);
        assert!(sys.file(f).is_some());
        // Undo: the file goes and certctl rebuilds /etc/ssl/certs without it.
        let before = sys.ran().len();
        CaCertificates.remove(&sys, &rec).unwrap();
        assert!(sys.file(f).is_none());
        assert!(sys.ran()[before..].contains(&"certctl rehash".to_string()));
    }

    #[test]
    fn linux_unknown_distribution_is_unsupported() {
        let sys = FakeSys::new(Platform::Linux);
        let r = CaCertificates.apply(&sys, "corp", &value(&[&ca_der("A", true)]), None);
        assert_eq!(r.state, SettingState::Unsupported);
    }

    #[test]
    fn code_signing_trust_puts_each_certificate_in_its_store() {
        let sys = FakeSys::new(Platform::Windows);
        let (root, ca, leaf) = (
            ca_der("Root", true),
            ca_der("CS CA", true),
            ca_der("Signer", false),
        );
        let enc = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
        let v = json!({"certificates": [
            {"name": "MyDM root", "x509": enc(&root), "store": "root"},
            {"name": "MyDM Code Signing CA", "x509": enc(&ca), "store": "intermediate"},
            {"name": "Publisher", "x509": enc(&leaf), "store": "trusted_publisher"},
        ]});
        sys.answer("certutil -store", 1, "");
        let r = CodeSigningTrust.apply(&sys, "codesign", &v, None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        let ran = sys.ran();
        for (store, d) in [("Root", &root), ("CA", &ca), ("TrustedPublisher", &leaf)] {
            assert!(
                ran.iter().any(
                    |c| c.starts_with(&format!("certutil -f -addstore {store} "))
                        && c.contains(&thumb(d))
                ),
                "{store}: {ran:?}"
            );
        }
        CodeSigningTrust.remove(&sys, &r.record.unwrap()).unwrap();
        assert!(!CodeSigningTrust.platforms().contains(&Platform::Linux));
        // A CA as a publisher, or a publisher in the general setting type, is refused.
        let bad = json!({"certificates": [{"name": "x", "x509": enc(&ca), "store": "trusted_publisher"}]});
        assert_eq!(
            CodeSigningTrust.apply(&sys, "c", &bad, None).state,
            SettingState::Failed
        );
        let bad = json!({"certificates": [{"name": "x", "x509": enc(&leaf), "store": "trusted_publisher"}]});
        assert_eq!(
            CaCertificates.apply(&sys, "c", &bad, None).state,
            SettingState::Failed
        );
    }

    #[test]
    fn windows_adds_missing_and_removes_only_what_it_added() {
        let sys = FakeSys::new(Platform::Windows);
        let (a, b) = (ca_der("A", true), ca_der("B", true));
        let (ta, tb) = (thumb(&a), thumb(&b));
        // B is already trusted; A is not.
        sys.answer("certutil -store Root", 1, "");
        sys.answer(&format!("certutil -store Root {tb}"), 0, "");
        let r = CaCertificates.apply(&sys, "corp", &value(&[&a, &b]), None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        assert!(sys
            .ran()
            .iter()
            .any(|c| c.starts_with("certutil -f -addstore Root") && c.contains(&ta)));
        assert!(!sys
            .ran()
            .iter()
            .any(|c| c.contains("-addstore") && c.contains(&tb)));
        let rec = r.record.unwrap();
        assert_eq!(rec["certs"][0]["added"], true);
        assert_eq!(rec["certs"][1]["added"], false);
        // Now A is there too: compliant.
        sys.answer(&format!("certutil -store Root {ta}"), 0, "");
        assert_eq!(
            CaCertificates
                .apply(&sys, "corp", &value(&[&a, &b]), Some(&rec))
                .state,
            SettingState::Compliant
        );
        CaCertificates.remove(&sys, &rec).unwrap();
        assert!(sys.ran().contains(&format!("certutil -delstore Root {ta}")));
        assert!(!sys
            .ran()
            .iter()
            .any(|c| c.contains("-delstore") && c.contains(&tb)));
    }

    #[test]
    fn a_certificate_put_back_is_the_agents_own() {
        // Two settings hold the root; the one that added it lets go and takes it out, and the other
        // one puts it back: it must also be able to take it out in the end.
        let sys = FakeSys::new(Platform::Windows);
        let a = ca_der("A", true);
        let t = thumb(&a);
        sys.answer("certutil -store Root", 1, "");
        let held = json!({"certs": [{"store": "Root", "thumb": t, "added": false}]});
        let r = CaCertificates.apply(&sys, "roots", &value(&[&a]), Some(&held));
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        assert_eq!(r.record.unwrap()["certs"][0]["added"], true);
    }
}
