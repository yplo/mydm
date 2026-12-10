// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Checking a SAML `Response` received by HTTP-POST at the assertion consumer service
//! (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0").
//!
//! Only what a service provider that starts every sign-in itself needs: one unencrypted assertion,
//! directly inside the response, signed (the response, the assertion or both; every signature present
//! must verify), with `InResponseTo` naming our request on the response and on the bearer
//! confirmation, `Destination` and `Recipient` our ACS URL, our entity ID in every audience
//! restriction, and the time conditions within the allowed skew. Values are read only from the
//! verified elements; IDs must be unique in the document, so nothing can be swapped in beside them.

use crate::dsig::{self, Certificate, NS_DS};
use crate::xml::{self, Element};
use crate::Error;
use chrono::{DateTime, Duration, Utc};

pub const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
pub const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
pub const CM_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

/// Clock skew allowed between us and the identity provider.
pub const SKEW_SECS: i64 = 120;

/// What the response must match.
pub struct Expect<'a> {
    /// Our entity ID (the audience).
    pub sp_entity_id: &'a str,
    /// Our assertion consumer service URL (`Destination`, `Recipient`).
    pub acs_url: &'a str,
    /// The identity provider's entity ID (`Issuer`).
    pub idp_entity_id: &'a str,
    /// Its signing certificates (two during a change).
    pub certs: &'a [Certificate],
    /// The ID of the `AuthnRequest` this answers.
    pub request_id: &'a str,
    pub now: DateTime<Utc>,
    /// For forced re-authentication (step-up): the sign-in must have happened at or after this.
    pub authn_not_before: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Attribute {
    pub name: String,
    pub friendly_name: Option<String>,
    pub values: Vec<String>,
}

/// A verified assertion.
#[derive(Debug, Clone)]
pub struct Assertion {
    pub id: String,
    pub issuer: String,
    pub name_id: String,
    pub name_id_format: Option<String>,
    pub session_index: Option<String>,
    pub authn_instant: DateTime<Utc>,
    /// Until when the assertion could be presented (for the replay record).
    pub expires: DateTime<Utc>,
    pub attributes: Vec<Attribute>,
    /// Fingerprint of the certificate that verified the signature.
    pub cert_sha256: String,
}

impl Assertion {
    /// Values of the attribute with this `Name` or `FriendlyName`.
    pub fn values(&self, name: &str) -> Vec<String> {
        self.attributes
            .iter()
            .filter(|a| a.name == name || a.friendly_name.as_deref() == Some(name))
            .flat_map(|a| a.values.iter().cloned())
            .collect()
    }

    pub fn first(&self, name: &str) -> Option<String> {
        self.values(name).into_iter().find(|v| !v.trim().is_empty())
    }
}

fn time(s: &str) -> Result<DateTime<Utc>, Error> {
    DateTime::parse_from_rfc3339(s.trim())
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| Error::Invalid(format!("bad time `{s}`")))
}

fn rej(m: impl Into<String>) -> Error {
    Error::Rejected(m.into())
}

/// Decode the base64 `SAMLResponse` form field and check it.
pub fn check_post(saml_response: &str, ex: &Expect) -> Result<Assertion, Error> {
    let bytes = dsig::b64_decode(saml_response)?;
    check(&bytes, ex)
}

/// Check a response document.
pub fn check(bytes: &[u8], ex: &Expect) -> Result<Assertion, Error> {
    let root = xml::parse(bytes)?;
    if !root.is(NS_SAMLP, "Response") {
        return Err(Error::Invalid("not a SAML Response".into()));
    }
    let all = root.descendants();
    // IDs must be unique; signatures only where we look for them; exactly one assertion.
    let mut ids = std::collections::HashSet::new();
    for e in &all {
        if let Some(id) = e.attr("ID") {
            if !ids.insert(id) {
                return Err(rej("an ID appears twice"));
            }
        }
    }
    if all.iter().any(|e| e.is(NS_SAML, "EncryptedAssertion")) {
        return Err(rej(
            "encrypted assertions aren't supported: turn assertion encryption off for MyDM at the identity provider",
        ));
    }
    let assertions: Vec<&&Element> = all.iter().filter(|e| e.is(NS_SAML, "Assertion")).collect();
    if assertions.len() != 1 {
        return Err(rej("the response must hold exactly one assertion"));
    }
    let assertion = root
        .child(NS_SAML, "Assertion")?
        .ok_or_else(|| rej("the assertion must be directly inside the response"))?;
    let resp_sig = root.child(NS_DS, "Signature")?;
    let asr_sig = assertion.child(NS_DS, "Signature")?;
    let sig_count = all.iter().filter(|e| e.is(NS_DS, "Signature")).count();
    if sig_count != resp_sig.is_some() as usize + asr_sig.is_some() as usize {
        return Err(rej("a signature in an unexpected place"));
    }
    if resp_sig.is_none() && asr_sig.is_none() {
        return Err(rej("neither the response nor the assertion is signed"));
    }
    let mut cert = String::new();
    if let Some(s) = resp_sig {
        cert = dsig::verify_enveloped(&root, s, ex.certs)?;
    }
    if let Some(s) = asr_sig {
        cert = dsig::verify_enveloped(assertion, s, ex.certs)?;
    }

    // Response.
    if root.attr("Version") != Some("2.0") {
        return Err(rej("not SAML 2.0"));
    }
    match root.attr("Destination") {
        Some(d) if d == ex.acs_url => {}
        Some(d) => return Err(rej(format!("sent to `{d}`, not to this server's ACS URL"))),
        None => return Err(rej("the response names no Destination")),
    }
    if root.attr("InResponseTo") != Some(ex.request_id) {
        return Err(rej("the response doesn't answer this sign-in request"));
    }
    if let Some(i) = root.child(NS_SAML, "Issuer")? {
        if i.text().trim() != ex.idp_entity_id {
            return Err(rej("the response comes from another identity provider"));
        }
    }
    let status = root
        .child(NS_SAMLP, "Status")?
        .ok_or_else(|| rej("no Status"))?;
    let code = status
        .child(NS_SAMLP, "StatusCode")?
        .and_then(|c| c.attr("Value"))
        .unwrap_or("");
    if code != STATUS_SUCCESS {
        let sub = status
            .child(NS_SAMLP, "StatusCode")?
            .and_then(|c| c.child(NS_SAMLP, "StatusCode").ok().flatten())
            .and_then(|c| c.attr("Value"))
            .unwrap_or("");
        let short = |s: &str| s.rsplit(':').next().unwrap_or("").to_string();
        return Err(Error::Status(if sub.is_empty() {
            short(code)
        } else {
            format!("{}/{}", short(code), short(sub))
        }));
    }

    // Assertion.
    let skew = Duration::seconds(SKEW_SECS);
    let now = ex.now;
    if assertion.attr("Version") != Some("2.0") {
        return Err(rej("assertion isn't SAML 2.0"));
    }
    let id = assertion
        .attr("ID")
        .ok_or_else(|| rej("assertion has no ID"))?
        .to_string();
    let issuer = assertion
        .child(NS_SAML, "Issuer")?
        .ok_or_else(|| rej("assertion has no Issuer"))?
        .text()
        .trim()
        .to_string();
    if issuer != ex.idp_entity_id {
        return Err(rej("the assertion comes from another identity provider"));
    }
    if let Some(t) = assertion.attr("IssueInstant") {
        if time(t)? > now + skew {
            return Err(rej("the assertion was issued in the future"));
        }
    }
    let subject = assertion
        .child(NS_SAML, "Subject")?
        .ok_or_else(|| rej("assertion has no Subject"))?;
    if subject.child(NS_SAML, "EncryptedID")?.is_some() {
        return Err(rej("encrypted name IDs aren't supported"));
    }
    let name_id_el = subject
        .child(NS_SAML, "NameID")?
        .ok_or_else(|| rej("assertion has no NameID"))?;
    let name_id = name_id_el.text().trim().to_string();
    if name_id.is_empty() {
        return Err(rej("empty NameID"));
    }
    // A bearer confirmation for us, now, for this request.
    let mut expires: Option<DateTime<Utc>> = None;
    let mut confirmed = false;
    for sc in subject.children_named(NS_SAML, "SubjectConfirmation") {
        if sc.attr("Method") != Some(CM_BEARER) {
            continue;
        }
        let Some(d) = sc.child(NS_SAML, "SubjectConfirmationData")? else {
            continue;
        };
        let Some(noa) = d.attr("NotOnOrAfter") else {
            continue;
        };
        let noa = time(noa)?;
        let nb_ok = match d.attr("NotBefore") {
            Some(nb) => time(nb)? <= now + skew,
            None => true,
        };
        if d.attr("Recipient") == Some(ex.acs_url)
            && d.attr("InResponseTo") == Some(ex.request_id)
            && now - skew < noa
            && nb_ok
        {
            confirmed = true;
            expires = Some(expires.map_or(noa, |e: DateTime<Utc>| e.max(noa)));
        }
    }
    if !confirmed {
        return Err(rej(
            "no bearer confirmation for this server and request, or it has expired",
        ));
    }
    let mut expires = expires.unwrap_or(now);
    let conditions = assertion
        .child(NS_SAML, "Conditions")?
        .ok_or_else(|| rej("assertion has no Conditions"))?;
    if let Some(nb) = conditions.attr("NotBefore") {
        if time(nb)? > now + skew {
            return Err(rej("the assertion isn't valid yet (check the clocks)"));
        }
    }
    if let Some(noa) = conditions.attr("NotOnOrAfter") {
        let noa = time(noa)?;
        if now - skew >= noa {
            return Err(rej("the assertion has expired"));
        }
        expires = expires.min(noa);
    }
    let mut restrictions = 0;
    for ar in conditions.children_named(NS_SAML, "AudienceRestriction") {
        restrictions += 1;
        if !ar
            .children_named(NS_SAML, "Audience")
            .any(|a| a.text().trim() == ex.sp_entity_id)
        {
            return Err(rej("the assertion is meant for another service provider"));
        }
    }
    if restrictions == 0 {
        return Err(rej("the assertion names no audience"));
    }
    let authn = assertion
        .child(NS_SAML, "AuthnStatement")?
        .ok_or_else(|| rej("assertion has no AuthnStatement"))?;
    let authn_instant = time(
        authn
            .attr("AuthnInstant")
            .ok_or_else(|| rej("no AuthnInstant"))?,
    )?;
    if let Some(nb) = ex.authn_not_before {
        if authn_instant < nb - skew {
            return Err(rej(
                "the identity provider didn't ask for the password again",
            ));
        }
    }
    let mut attributes = Vec::new();
    for st in assertion.children_named(NS_SAML, "AttributeStatement") {
        if st.elements().any(|e| e.is(NS_SAML, "EncryptedAttribute")) {
            return Err(rej("encrypted attributes aren't supported"));
        }
        for a in st.children_named(NS_SAML, "Attribute") {
            let Some(name) = a.attr("Name") else { continue };
            attributes.push(Attribute {
                name: name.to_string(),
                friendly_name: a.attr("FriendlyName").map(str::to_string),
                values: a
                    .children_named(NS_SAML, "AttributeValue")
                    .map(|v| v.text().trim().to_string())
                    .collect(),
            });
        }
    }
    Ok(Assertion {
        id,
        issuer,
        name_id,
        name_id_format: name_id_el.attr("Format").map(str::to_string),
        session_index: authn.attr("SessionIndex").map(str::to_string),
        authn_instant,
        expires,
        attributes,
        cert_sha256: cert,
    })
}
