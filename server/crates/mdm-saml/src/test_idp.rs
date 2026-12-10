// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A tiny identity provider for tests (feature `test-idp`): metadata and signed responses made with
//! the same canonicalization the checks use, with knobs to break each rule.

use crate::c14n::{canonicalize, EXC_C14N};
use crate::dsig::{DIGEST_SHA256, ENVELOPED, NS_DS, RSA_SHA256};
use crate::metadata::{BINDING_REDIRECT, NS_MD};
use crate::request::SpKey;
use crate::response::{NS_SAML, NS_SAMLP};
use base64::Engine;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sha2::{Digest, Sha256};

pub struct TestIdp {
    pub entity_id: String,
    pub sso_url: String,
    key: SpKey,
    pub cert_der: Vec<u8>,
}

/// What goes into one response; `Default` plus the four addressing fields is a valid one.
#[derive(Clone)]
pub struct Issue {
    pub request_id: String,
    pub acs_url: String,
    pub audience: String,
    pub name_id: String,
    pub attributes: Vec<(String, Vec<String>)>,
    pub now: DateTime<Utc>,
    pub authn_instant: Option<DateTime<Utc>>,
    pub sign_response: bool,
    pub sign_assertion: bool,
    pub destination: Option<String>,
    pub issuer: Option<String>,
    pub status: Option<String>,
    pub lifetime_secs: i64,
    pub assertion_id: Option<String>,
}

impl Default for Issue {
    fn default() -> Self {
        Issue {
            request_id: String::new(),
            acs_url: String::new(),
            audience: String::new(),
            name_id: "ana@example.org".into(),
            attributes: vec![
                ("email".into(), vec!["ana@example.org".into()]),
                ("displayName".into(), vec!["Ana Lim".into()]),
                ("groups".into(), vec!["mdm-admins".into(), "staff".into()]),
            ],
            now: Utc::now(),
            authn_instant: None,
            sign_response: false,
            sign_assertion: true,
            destination: None,
            issuer: None,
            status: None,
            lifetime_secs: 300,
            assertion_id: None,
        }
    }
}

fn t(x: DateTime<Utc>) -> String {
    x.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
}

impl TestIdp {
    pub fn new(entity_id: &str, sso_url: &str) -> Self {
        let (key, der) = SpKey::generate().expect("key");
        let cert_der = key.certificate(&der, entity_id, 30).expect("cert");
        TestIdp {
            entity_id: entity_id.into(),
            sso_url: sso_url.into(),
            key,
            cert_der,
        }
    }

    pub fn cert_b64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.cert_der)
    }

    pub fn metadata(&self) -> String {
        format!(
            "<md:EntityDescriptor xmlns:md=\"{NS_MD}\" xmlns:ds=\"{NS_DS}\" entityID=\"{}\"><md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding=\"{BINDING_REDIRECT}\" Location=\"{}\"/></md:IDPSSODescriptor></md:EntityDescriptor>",
            esc(&self.entity_id),
            self.cert_b64(),
            esc(&self.sso_url)
        )
    }

    /// Sign `xml` (one element with an `ID`), inserting the signature after its first child
    /// element (the `Issuer`).
    pub fn sign_element(&self, xml: &str) -> String {
        let el = crate::xml::parse(xml.as_bytes()).expect("own XML");
        let id = el.attr("ID").expect("ID").to_string();
        let digest = base64::engine::general_purpose::STANDARD
            .encode(Sha256::digest(canonicalize(&el, &[], None).as_bytes()));
        let si = format!(
            "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{EXC_C14N}\"/><ds:SignatureMethod Algorithm=\"{RSA_SHA256}\"/><ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"{ENVELOPED}\"/><ds:Transform Algorithm=\"{EXC_C14N}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{DIGEST_SHA256}\"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        );
        let probe = format!("<ds:Signature xmlns:ds=\"{NS_DS}\">{si}</ds:Signature>");
        let parsed = crate::xml::parse(probe.as_bytes()).expect("own XML");
        let si_el = parsed.elements().next().expect("SignedInfo");
        let sig = self
            .key
            .sign(canonicalize(si_el, &[], None).as_bytes())
            .expect("sign");
        let sig = format!(
            "<ds:Signature xmlns:ds=\"{NS_DS}\">{si}<ds:SignatureValue>{}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
            base64::engine::general_purpose::STANDARD.encode(sig),
            self.cert_b64()
        );
        let at = xml.find("</saml:Issuer>").expect("Issuer") + "</saml:Issuer>".len();
        format!("{}{}{}", &xml[..at], sig, &xml[at..])
    }

    pub fn assertion(&self, i: &Issue) -> String {
        let id = i
            .assertion_id
            .clone()
            .unwrap_or_else(crate::request::new_id);
        let until = i.now + Duration::seconds(i.lifetime_secs);
        let mut attrs = String::new();
        for (n, vs) in &i.attributes {
            attrs.push_str(&format!("<saml:Attribute Name=\"{}\">", esc(n)));
            for v in vs {
                attrs.push_str(&format!(
                    "<saml:AttributeValue>{}</saml:AttributeValue>",
                    esc(v)
                ));
            }
            attrs.push_str("</saml:Attribute>");
        }
        let a = format!(
            "<saml:Assertion xmlns:saml=\"{NS_SAML}\" ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{now}\"><saml:Issuer>{issuer}</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">{nameid}</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData InResponseTo=\"{rid}\" NotOnOrAfter=\"{until}\" Recipient=\"{acs}\"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore=\"{nb}\" NotOnOrAfter=\"{until}\"><saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant=\"{ai}\" SessionIndex=\"s1\"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>{attrs}</saml:AttributeStatement></saml:Assertion>",
            now = t(i.now),
            issuer = esc(i.issuer.as_deref().unwrap_or(&self.entity_id)),
            nameid = esc(&i.name_id),
            rid = esc(&i.request_id),
            until = t(until),
            acs = esc(&i.acs_url),
            nb = t(i.now - Duration::seconds(5)),
            aud = esc(&i.audience),
            ai = t(i.authn_instant.unwrap_or(i.now)),
        );
        if i.sign_assertion {
            self.sign_element(&a)
        } else {
            a
        }
    }

    /// A whole response document.
    pub fn response(&self, i: &Issue) -> String {
        let assertion = self.assertion(i);
        self.wrap(i, &assertion)
    }

    /// A response around the given assertion text.
    pub fn wrap(&self, i: &Issue, assertion: &str) -> String {
        let r = format!(
            "<samlp:Response xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" ID=\"{}\" Version=\"2.0\" IssueInstant=\"{}\" Destination=\"{}\" InResponseTo=\"{}\"><saml:Issuer>{}</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"{}\"/></samlp:Status>{assertion}</samlp:Response>",
            crate::request::new_id(),
            t(i.now),
            esc(i.destination.as_deref().unwrap_or(&i.acs_url)),
            esc(&i.request_id),
            esc(&self.entity_id),
            esc(i.status.as_deref().unwrap_or("urn:oasis:names:tc:SAML:2.0:status:Success")),
        );
        if i.sign_response {
            self.sign_element(&r)
        } else {
            r
        }
    }

    /// The response as the browser posts it (base64).
    pub fn post(&self, i: &Issue) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.response(i))
    }
}
