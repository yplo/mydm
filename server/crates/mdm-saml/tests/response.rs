// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Response checks against the test identity provider: what passes, and every rule that must refuse
//! (signature wrapping, tampering, addressing, time, step-up, DTDs, encryption).

use base64::Engine;
use chrono::{Duration, Utc};
use mdm_saml::test_idp::{Issue, TestIdp};
use mdm_saml::{check, check_post, parse_idp, Certificate, Error, Expect};
use std::sync::OnceLock;

const SP: &str = "https://mdm.example/api/v1/saml/metadata";
const ACS: &str = "https://mdm.example/api/v1/saml/acs";
const RID: &str = "_req1";

fn idp() -> &'static TestIdp {
    static I: OnceLock<TestIdp> = OnceLock::new();
    I.get_or_init(|| TestIdp::new("https://idp.example/realms/mydm", "https://idp.example/sso"))
}

fn other_idp() -> &'static TestIdp {
    static I: OnceLock<TestIdp> = OnceLock::new();
    I.get_or_init(|| TestIdp::new("https://idp.example/realms/mydm", "https://idp.example/sso"))
}

fn certs() -> Vec<Certificate> {
    vec![Certificate::from_der(&idp().cert_der).unwrap()]
}

fn issue() -> Issue {
    Issue {
        request_id: RID.into(),
        acs_url: ACS.into(),
        audience: SP.into(),
        ..Default::default()
    }
}

fn run_with(
    doc: &str,
    certs: &[Certificate],
    f: impl FnOnce(&mut Expect),
) -> Result<mdm_saml::Assertion, Error> {
    let mut ex = Expect {
        sp_entity_id: SP,
        acs_url: ACS,
        idp_entity_id: &idp().entity_id,
        certs,
        request_id: RID,
        now: Utc::now(),
        authn_not_before: None,
    };
    f(&mut ex);
    check(doc.as_bytes(), &ex)
}

fn run(doc: &str) -> Result<mdm_saml::Assertion, Error> {
    run_with(doc, &certs(), |_| {})
}

fn refused(doc: &str, why: &str) {
    match run(doc) {
        Ok(_) => panic!("accepted: {why}"),
        Err(e) => eprintln!("{why}: {e}"),
    }
}

#[test]
fn signed_assertion_passes_and_reads_attributes() {
    let a = run(&idp().response(&issue())).unwrap();
    assert_eq!(a.name_id, "ana@example.org");
    assert_eq!(a.first("displayName").as_deref(), Some("Ana Lim"));
    assert_eq!(a.values("groups"), vec!["mdm-admins", "staff"]);
    assert_eq!(a.issuer, idp().entity_id);
    assert!(a.expires > Utc::now());
}

#[test]
fn signed_response_or_both_pass() {
    let mut i = issue();
    i.sign_assertion = false;
    i.sign_response = true;
    run(&idp().response(&i)).unwrap();
    i.sign_assertion = true;
    run(&idp().response(&i)).unwrap();
    // And through the POST form encoding.
    let ex = Expect {
        sp_entity_id: SP,
        acs_url: ACS,
        idp_entity_id: &idp().entity_id,
        certs: &certs(),
        request_id: RID,
        now: Utc::now(),
        authn_not_before: None,
    };
    check_post(&idp().post(&issue()), &ex).unwrap();
}

#[test]
fn either_of_two_certificates_verifies_during_a_change() {
    let both = vec![
        Certificate::from_der(&other_idp().cert_der).unwrap(),
        Certificate::from_der(&idp().cert_der).unwrap(),
    ];
    let a = run_with(&idp().response(&issue()), &both, |_| {}).unwrap();
    assert_eq!(a.cert_sha256, both[1].sha256);
    // Only the other certificate: refused.
    let only_other = vec![both[0].clone()];
    assert!(matches!(
        run_with(&idp().response(&issue()), &only_other, |_| {}),
        Err(Error::Signature(_))
    ));
}

#[test]
fn unsigned_is_refused() {
    let mut i = issue();
    i.sign_assertion = false;
    refused(&idp().response(&i), "unsigned");
}

#[test]
fn tampering_after_signing_is_refused() {
    let doc = idp().response(&issue());
    refused(
        &doc.replace(
            "ana@example.org</saml:NameID>",
            "eve@example.org</saml:NameID>",
        ),
        "NameID changed",
    );
    refused(&doc.replace("mdm-admins", "mdm-owners"), "group changed");
}

#[test]
fn comment_in_name_id_reads_the_whole_signed_value() {
    // A comment inserted after signing leaves the digest unchanged (comments aren't canonical),
    // so the value read must be the whole text, exactly what was signed.
    let doc = idp().response(&issue());
    let doc = doc.replace(
        "ana@example.org</saml:NameID>",
        "ana@example.org<!-- x --></saml:NameID>",
    );
    assert_eq!(run(&doc).unwrap().name_id, "ana@example.org");
    let mut i = issue();
    i.name_id = "admin@example.org.evil".into();
    let doc = idp()
        .response(&i)
        .replace("admin@example.org.evil<", "admin@example.org<!---->.evil<");
    assert_eq!(run(&doc).unwrap().name_id, "admin@example.org.evil");
}

#[test]
fn signature_wrapping_is_refused() {
    let signed = idp().assertion(&issue());
    // A second, unsigned assertion beside the signed one.
    let mut evil = issue();
    evil.sign_assertion = false;
    evil.name_id = "eve@example.org".into();
    let evil_a = idp().assertion(&evil);
    refused(
        &idp().wrap(&issue(), &format!("{evil_a}{signed}")),
        "two assertions",
    );
    // The signed assertion hidden inside an extension element, an evil one in its place.
    let hidden = format!("<samlp:Extensions>{signed}</samlp:Extensions>{evil_a}");
    refused(&idp().wrap(&issue(), &hidden), "signed assertion moved");
    // Same ID on the evil assertion as on the signed one.
    let id_start = signed.find("ID=\"").unwrap() + 4;
    let id = &signed[id_start..id_start + signed[id_start..].find('"').unwrap()];
    let mut dup = evil.clone();
    dup.assertion_id = Some(id.to_string());
    let dup_a = idp().assertion(&dup);
    refused(
        &idp().wrap(
            &issue(),
            &format!("{dup_a}<samlp:Extensions>{signed}</samlp:Extensions>"),
        ),
        "duplicate ID",
    );
    // A signature whose reference points elsewhere: an assertion with an unsigned ID, carrying the
    // signature of another element.
    let other_id = signed.replacen(&format!("ID=\"{id}\""), "ID=\"_other\"", 1);
    refused(&idp().wrap(&issue(), &other_id), "reference to another ID");
}

#[test]
fn addressing_rules() {
    let mut i = issue();
    i.destination = Some("https://elsewhere.example/acs".into());
    refused(&idp().response(&i), "Destination");

    let mut i = issue();
    i.audience = "https://other-sp.example".into();
    refused(&idp().response(&i), "Audience");

    let mut i = issue();
    i.issuer = Some("https://evil.example".into());
    refused(&idp().response(&i), "Issuer");

    // A response to another request.
    let doc = idp().response(&issue());
    assert!(run_with(&doc, &certs(), |e| e.request_id = "_req2").is_err());
    // Another ACS (Recipient and Destination).
    assert!(run_with(&doc, &certs(), |e| e.acs_url = "https://mdm.example/other").is_err());
}

#[test]
fn time_rules_allow_two_minutes_of_skew() {
    let doc = idp().response(&issue());
    // Expired: lifetime 300 s, plus the skew.
    assert!(run_with(&doc, &certs(), |e| e.now =
        Utc::now() + Duration::seconds(300 + 121))
    .is_err());
    assert!(run_with(&doc, &certs(), |e| e.now =
        Utc::now() + Duration::seconds(300 + 100))
    .is_ok());
    // Not valid yet (our clock behind): fine within 2 minutes, refused beyond.
    assert!(run_with(&doc, &certs(), |e| e.now =
        Utc::now() - Duration::seconds(100))
    .is_ok());
    assert!(run_with(&doc, &certs(), |e| e.now =
        Utc::now() - Duration::seconds(200))
    .is_err());
}

#[test]
fn step_up_needs_a_fresh_sign_in() {
    let mut i = issue();
    i.authn_instant = Some(Utc::now() - Duration::minutes(30));
    let doc = idp().response(&i);
    assert!(run(&doc).is_ok());
    assert!(run_with(&doc, &certs(), |e| e.authn_not_before =
        Some(Utc::now() - Duration::seconds(10)))
    .is_err());
}

#[test]
fn failure_status_is_reported() {
    let mut i = issue();
    i.status = Some("urn:oasis:names:tc:SAML:2.0:status:Responder".into());
    i.sign_response = true;
    i.sign_assertion = false;
    match run(&idp().response(&i)) {
        Err(Error::Status(s)) => assert_eq!(s, "Responder"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn dtd_and_encrypted_assertions_are_refused() {
    let doc = idp().response(&issue());
    refused(
        &format!("<!DOCTYPE samlp:Response [<!ENTITY x \"y\">]>{doc}"),
        "DTD",
    );
    let enc = idp().wrap(
        &issue(),
        "<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"/></saml:EncryptedAssertion>",
    );
    match run(&enc) {
        Err(Error::Rejected(m)) => assert!(m.contains("encrypted")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn metadata_round_trip() {
    let m = parse_idp(idp().metadata().as_bytes(), None).unwrap();
    assert_eq!(m.entity_id, idp().entity_id);
    assert_eq!(m.sso_url, "https://idp.example/sso");
    assert_eq!(m.certs.len(), 1);
    assert_eq!(m.certs[0].der, idp().cert_der);
    assert!(parse_idp(b"<x/>", None).is_err());
    // Our own metadata parses as XML and names the ACS.
    let sp = mdm_saml::sp_metadata(
        SP,
        ACS,
        &[base64::engine::general_purpose::STANDARD.encode(&idp().cert_der)],
    );
    let root = mdm_saml::xml::parse(sp.as_bytes()).unwrap();
    assert_eq!(root.attr("entityID"), Some(SP));
    assert!(sp.contains(ACS));
}
