// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Encrypted assertions against the test identity provider
//! (docs/design/identity-sso-and-sign-in-security.md, "Encrypted assertions"): every accepted cipher
//! and key transport, a key change, and what must be refused: no signature, a wrong key, changed
//! ciphertext, AES-CBC without a signed response, PKCS #1 v1.5, several assertions or keys,
//! references, and text that breaks the reader's limits.

use chrono::Utc;
use mdm_saml::test_idp::{Encryption, Issue, TestIdp};
use mdm_saml::{check, xmlenc, Assertion, Certificate, Error, Expect, SpKey};
use std::sync::OnceLock;

const SP: &str = "https://mdm.example/api/v1/saml/metadata";
const ACS: &str = "https://mdm.example/api/v1/saml/acs";
const RID: &str = "_req1";

fn idp() -> &'static TestIdp {
    static I: OnceLock<TestIdp> = OnceLock::new();
    I.get_or_init(|| TestIdp::new("https://idp.example/realms/mydm", "https://idp.example/sso"))
}

/// Two of our keys (old and new) with their certificates.
fn sp() -> &'static [(Vec<u8>, Vec<u8>); 2] {
    static K: OnceLock<[(Vec<u8>, Vec<u8>); 2]> = OnceLock::new();
    K.get_or_init(|| {
        [(), ()].map(|()| {
            let (key, der) = SpKey::generate().unwrap();
            let cert = key.certificate(&der, SP, 30).unwrap();
            (der, cert)
        })
    })
}

fn keys(which: &[usize]) -> Vec<SpKey> {
    which
        .iter()
        .map(|i| SpKey::from_pkcs8_der(&sp()[*i].0).unwrap())
        .collect()
}

fn issue() -> Issue {
    Issue {
        request_id: RID.into(),
        acs_url: ACS.into(),
        audience: SP.into(),
        encrypt: Some(Encryption::to(&sp()[0].1)),
        ..Default::default()
    }
}

fn with(f: impl FnOnce(&mut Encryption)) -> Issue {
    let mut i = issue();
    f(i.encrypt.as_mut().unwrap());
    i
}

fn run_with(doc: &str, keys: &[SpKey], require_encrypted: bool) -> Result<Assertion, Error> {
    check(
        doc.as_bytes(),
        &Expect {
            sp_entity_id: SP,
            acs_url: ACS,
            idp_entity_id: &idp().entity_id,
            certs: &[Certificate::from_der(&idp().cert_der).unwrap()],
            request_id: RID,
            now: Utc::now(),
            authn_not_before: None,
            decrypt_keys: keys,
            require_encrypted,
        },
    )
}

fn run(doc: &str) -> Result<Assertion, Error> {
    run_with(doc, &keys(&[0]), false)
}

/// Refused by a rule whose message contains `part`.
fn rejected(doc: &str, part: &str) {
    match run(doc) {
        Err(Error::Rejected(m)) if m.contains(part) => {}
        other => panic!("wanted `{part}`, got {other:?}"),
    }
}

fn unopened(r: Result<Assertion, Error>, why: &str) {
    match r {
        Err(e @ Error::Decryption) => assert_eq!(
            e.to_string(),
            "the encrypted assertion can't be opened with MyDM's keys"
        ),
        other => panic!("{why}: {other:?}"),
    }
}

/// `doc` with byte `at` (from the end when negative) of the nth CipherValue changed.
fn flip(doc: &str, nth: usize, at: isize) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let (open, close) = ("<e:CipherValue>", "</e:CipherValue>");
    let start = doc.match_indices(open).nth(nth).unwrap().0 + open.len();
    let end = start + doc[start..].find(close).unwrap();
    let mut raw = b64.decode(&doc[start..end]).unwrap();
    let at = if at < 0 {
        raw.len() - at.unsigned_abs()
    } else {
        at.unsigned_abs()
    };
    raw[at] ^= 1;
    format!("{}{}{}", &doc[..start], b64.encode(raw), &doc[end..])
}

#[test]
fn every_accepted_way_opens() {
    for cipher in [xmlenc::AES128_GCM, xmlenc::AES256_GCM] {
        for (transport, digest, mgf) in [
            (xmlenc::RSA_OAEP_MGF1P, None, None),
            (
                xmlenc::RSA_OAEP_MGF1P,
                Some("http://www.w3.org/2001/04/xmlenc#sha256"),
                None,
            ),
            (xmlenc::RSA_OAEP, None, None),
            (
                xmlenc::RSA_OAEP,
                Some("http://www.w3.org/2001/04/xmlenc#sha256"),
                Some(xmlenc::MGF1_SHA256),
            ),
        ] {
            let doc = idp().response(&with(|e| {
                e.cipher = cipher;
                e.transport = transport;
                e.digest = digest;
                e.mgf = mgf;
            }));
            assert!(!doc.contains("ana@example.org"));
            let a = run(&doc).unwrap_or_else(|e| panic!("{cipher} {transport}: {e}"));
            assert!(a.encrypted);
            assert_eq!(a.name_id, "ana@example.org");
            assert_eq!(a.values("groups"), vec!["mdm-admins", "staff"]);
        }
    }
}

#[test]
fn signed_response_around_it_counts_as_the_signature() {
    let mut i = issue();
    i.sign_response = true;
    run(&idp().response(&i)).unwrap();
    i.sign_assertion = false;
    let doc = idp().response(&i);
    run(&doc).unwrap();
    // The response's signature covers the ciphertext, and is checked before anything is opened.
    assert!(matches!(run(&flip(&doc, 1, 40)), Err(Error::Signature(_))));
}

#[test]
fn encryption_is_no_proof_of_origin() {
    // Anyone has our certificate: an unsigned assertion stays refused.
    let mut i = issue();
    i.sign_assertion = false;
    rejected(&idp().response(&i), "neither the response nor");
    // Signed by somebody else.
    let other = TestIdp::new(&idp().entity_id, &idp().sso_url);
    assert!(matches!(
        run(&other.response(&issue())),
        Err(Error::Signature(_))
    ));
}

#[test]
fn the_opened_assertion_meets_every_rule() {
    let mut i = issue();
    i.audience = "https://other-sp.example".into();
    rejected(&idp().response(&i), "another service provider");
    let mut i = issue();
    i.request_id = "_other".into();
    rejected(&idp().response(&i), "doesn't answer");
    let mut i = issue();
    i.now = Utc::now() - chrono::Duration::hours(1);
    assert!(matches!(run(&idp().response(&i)), Err(Error::Rejected(_))));
}

#[test]
fn failures_to_open_all_look_the_same() {
    let doc = idp().response(&issue());
    unopened(run_with(&doc, &keys(&[1]), false), "another key");
    unopened(run_with(&doc, &[], false), "no key");
    unopened(run(&flip(&doc, 0, 10)), "wrapped key changed");
    unopened(run(&flip(&doc, 1, 3)), "nonce changed");
    unopened(run(&flip(&doc, 1, 40)), "ciphertext changed");
    unopened(run(&flip(&doc, 1, -1)), "tag changed");
    // A label of the wrong cipher: the content key has the wrong length.
    unopened(
        run(&doc.replace(xmlenc::AES256_GCM, xmlenc::AES128_GCM)),
        "wrong key length",
    );
    // Opened, but not an assertion the reader takes.
    let enc = issue().encrypt.unwrap();
    for plain in [
        "not XML at all",
        "",
        "<saml:Subject/>",
        "<!DOCTYPE x [<!ENTITY e \"boom\">]><saml:Assertion/>",
        "<?xml version=\"1.0\"?><saml:Assertion/>",
        "<saml:Assertion/><saml:Assertion/>",
    ] {
        unopened(run(&idp().wrap(&issue(), &enc.wrap(plain))), plain);
    }
    let deep = "<a>".repeat(60) + &"</a>".repeat(60);
    unopened(
        run(&idp().wrap(
            &issue(),
            &enc.wrap(&format!("<saml:Assertion>{deep}</saml:Assertion>")),
        )),
        "nested too deeply",
    );
}

#[test]
fn cbc_needs_a_signed_response() {
    for cipher in [xmlenc::AES128_CBC, xmlenc::AES256_CBC] {
        let mut i = with(|e| e.cipher = cipher);
        rejected(&idp().response(&i), "AES-CBC");
        // The same answer with a changed block says nothing else.
        rejected(&flip(&idp().response(&i), 1, -1), "AES-CBC");
        i.sign_response = true;
        let doc = idp().response(&i);
        assert_eq!(run(&doc).unwrap().name_id, "ana@example.org");
        // Changed ciphertext fails at the signature, before any padding is looked at.
        for at in [-1, -17, 0] {
            assert!(matches!(run(&flip(&doc, 1, at)), Err(Error::Signature(_))));
        }
    }
}

#[test]
fn weak_or_unknown_algorithms_are_refused() {
    rejected(
        &idp().response(&with(|e| e.transport = xmlenc::RSA_1_5)),
        "PKCS #1 v1.5",
    );
    let doc = idp().response(&issue());
    rejected(
        &doc.replace(
            xmlenc::AES256_GCM,
            "http://www.w3.org/2001/04/xmlenc#tripledes-cbc",
        ),
        "cipher",
    );
    rejected(
        &doc.replace(
            xmlenc::DIGEST_SHA1,
            "http://www.w3.org/2001/04/xmldsig-more#md5",
        ),
        "digest",
    );
    rejected(
        &idp().response(&with(|e| {
            e.transport = xmlenc::RSA_OAEP;
            e.mgf = Some("http://www.w3.org/2009/xmlenc11#mgf1sha512");
        })),
        "mask",
    );
}

#[test]
fn wrapping_is_refused() {
    let i = issue();
    let enc = i.encrypt.clone().unwrap();
    let signed = idp().assertion(&i);
    let sealed = enc.wrap(&signed);
    let mut evil = issue();
    evil.sign_assertion = false;
    evil.name_id = "eve@example.org".into();
    let evil = idp().assertion(&evil);

    let one = "exactly one assertion";
    rejected(&idp().wrap(&i, &format!("{evil}{sealed}")), one);
    rejected(&idp().wrap(&i, &format!("{sealed}{evil}")), one);
    rejected(&idp().wrap(&i, &format!("{sealed}{sealed}")), one);
    rejected(
        &idp().wrap(
            &i,
            &format!("<samlp:Extensions>{sealed}</samlp:Extensions>"),
        ),
        "directly inside",
    );
    // An encrypted assertion inside the opened one, and a second plain one inside it.
    let nested = signed.replace("</saml:Assertion>", &format!("{sealed}</saml:Assertion>"));
    rejected(&idp().wrap(&i, &enc.wrap(&nested)), "inside the assertion");
    let nested = signed.replace("</saml:Assertion>", &format!("{evil}</saml:Assertion>"));
    rejected(&idp().wrap(&i, &enc.wrap(&nested)), one);
    // The ID of the response again inside the opened assertion.
    let mut dup = issue();
    dup.assertion_id = Some("_dup".into());
    let doc = idp().response(&dup);
    let at = doc.find("ID=\"").unwrap() + 4;
    let end = at + doc[at..].find('"').unwrap();
    rejected(
        &format!("{}_dup{}", &doc[..at], &doc[end..]),
        "an ID appears twice",
    );
}

#[test]
fn only_the_inline_shape_is_accepted() {
    let doc = idp().response(&issue());
    let ek_start = doc.find("<e:EncryptedKey>").unwrap();
    let ek_end = doc.find("</e:EncryptedKey>").unwrap() + "</e:EncryptedKey>".len();
    let ek = &doc[ek_start..ek_end];
    // The key beside the data, found by a reference.
    let moved = doc
        .replace(ek, "<ds:RetrievalMethod URI=\"#k\"/>")
        .replace(
            "</e:EncryptedData>",
            &format!(
                "</e:EncryptedData>{}",
                ek.replace("<e:EncryptedKey>", &format!("<e:EncryptedKey xmlns:e=\"{}\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"k\">", xmlenc::NS_XENC))
            ),
        );
    rejected(&moved, "unexpected element EncryptedKey");
    // Several keys.
    rejected(&doc.replace(ek, &format!("{ek}{ek}")), "one EncryptedKey");
    // The key left out, or somewhere else in the response.
    rejected(&doc.replace(ek, ""), "one EncryptedKey");
    rejected(
        &doc.replace(ek, "<ds:KeyName>k</ds:KeyName>").replace(
            "</samlp:Status>",
            &format!(
                "</samlp:Status><samlp:Extensions xmlns:e=\"{}\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{ek}</samlp:Extensions>",
                xmlenc::NS_XENC
            ),
        ),
        "unexpected element KeyName",
    );
    // Ciphertext by reference.
    let v = doc.rfind("<e:CipherValue>").unwrap();
    let v_end = doc.rfind("</e:CipherValue>").unwrap() + "</e:CipherValue>".len();
    rejected(
        &format!(
            "{}<e:CipherReference URI=\"https://evil.example/x\"/>{}",
            &doc[..v],
            &doc[v_end..]
        ),
        "CipherReference",
    );
    rejected(
        &doc.replace("xmlenc#Element", "xmlenc#Content"),
        "whole element",
    );
}

#[test]
fn a_fragment_uses_the_namespaces_around_it() {
    // An identity provider may leave out declarations the enclosing elements make.
    let i = issue();
    let signed = idp().assertion(&i);
    let bare = signed.replacen(
        " xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"",
        "",
        1,
    );
    assert_ne!(bare, signed);
    let doc = idp().wrap(&i, &i.encrypt.clone().unwrap().wrap(&bare));
    assert_eq!(run(&doc).unwrap().name_id, "ana@example.org");
}

#[test]
fn keys_overlap_during_a_change() {
    let old = idp().response(&issue());
    let new = idp().response(&with(|e| e.cert_der = sp()[1].1.clone()));
    let both = keys(&[1, 0]);
    run_with(&old, &both, true).unwrap();
    run_with(&new, &both, true).unwrap();
    // The old key retired.
    unopened(run_with(&old, &keys(&[1]), true), "retired key");
}

#[test]
fn encryption_can_be_required() {
    let mut i = issue();
    i.encrypt = None;
    let doc = idp().response(&i);
    assert!(!run_with(&doc, &keys(&[0]), false).unwrap().encrypted);
    match run_with(&doc, &keys(&[0]), true) {
        Err(Error::Rejected(m)) => assert!(m.contains("isn't encrypted")),
        other => panic!("{other:?}"),
    }
    assert!(
        run_with(&idp().response(&issue()), &keys(&[0]), true)
            .unwrap()
            .encrypted
    );
}

#[test]
fn metadata_offers_the_encryption_certificate_when_asked() {
    let md = mdm_saml::sp_metadata(SP, ACS, &["QUJD".into()], Some("REVG"));
    let root = mdm_saml::xml::parse(md.as_bytes()).unwrap();
    let kds: Vec<_> = root
        .descendants()
        .into_iter()
        .filter(|e| e.local == "KeyDescriptor")
        .collect();
    assert_eq!(kds.len(), 2);
    assert_eq!(kds[1].attr("use"), Some("encryption"));
    assert!(md.contains("REVG") && md.contains(xmlenc::AES256_GCM));
    assert!(!md.contains("cbc") && !md.contains("rsa-1_5"));
}
