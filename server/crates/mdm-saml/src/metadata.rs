// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! SAML metadata: reading an identity provider's (entity ID, single sign-on address for the
//! HTTP-Redirect binding, signing certificates) and writing ours (
//! docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"). Identity provider metadata is fetched over HTTPS from the address
//! the admin entered, or pasted; its own signature isn't checked.

use crate::dsig::{Certificate, NS_DS};
use crate::xml::{self, Element};
use crate::xmlenc::{AES128_GCM, AES256_GCM, RSA_OAEP, RSA_OAEP_MGF1P};
use crate::Error;

pub const NS_MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
pub const BINDING_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
pub const BINDING_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

#[derive(Debug, Clone)]
pub struct IdpMetadata {
    pub entity_id: String,
    /// Single sign-on address for the HTTP-Redirect binding.
    pub sso_url: String,
    pub certs: Vec<Certificate>,
}

/// Read identity provider metadata. With an `EntitiesDescriptor`, `entity_id` picks the entity
/// (required when there's more than one with an IdP role).
pub fn parse_idp(bytes: &[u8], entity_id: Option<&str>) -> Result<IdpMetadata, Error> {
    let root = xml::parse(bytes)?;
    let mut candidates: Vec<&Element> = Vec::new();
    if root.is(NS_MD, "EntityDescriptor") {
        candidates.push(&root);
    } else if root.is(NS_MD, "EntitiesDescriptor") {
        candidates = root
            .descendants()
            .into_iter()
            .filter(|e| e.is(NS_MD, "EntityDescriptor"))
            .collect();
    } else {
        return Err(Error::Config("not SAML metadata".into()));
    }
    candidates.retain(|e| e.child(NS_MD, "IDPSSODescriptor").ok().flatten().is_some());
    if let Some(want) = entity_id.filter(|s| !s.is_empty()) {
        candidates.retain(|e| e.attr("entityID") == Some(want));
    }
    let ed = match candidates.as_slice() {
        [one] => *one,
        [] => {
            return Err(Error::Config(
                "the metadata describes no identity provider".into(),
            ))
        }
        _ => {
            return Err(Error::Config(
                "the metadata describes several identity providers: enter the entity ID".into(),
            ))
        }
    };
    let entity = ed
        .attr("entityID")
        .ok_or_else(|| Error::Config("no entityID".into()))?
        .to_string();
    let idp = ed.child(NS_MD, "IDPSSODescriptor")?.expect("checked above");
    let sso_url = idp
        .children_named(NS_MD, "SingleSignOnService")
        .find(|s| s.attr("Binding") == Some(BINDING_REDIRECT))
        .and_then(|s| s.attr("Location"))
        .ok_or_else(|| {
            Error::Config("the identity provider offers no HTTP-Redirect sign-in address".into())
        })?
        .to_string();
    let mut certs = Vec::new();
    for kd in idp.children_named(NS_MD, "KeyDescriptor") {
        if kd.attr("use").is_some_and(|u| u != "signing") {
            continue;
        }
        for e in kd.descendants() {
            if e.is(NS_DS, "X509Certificate") {
                let c = Certificate::from_base64(&e.text())?;
                if !certs.iter().any(|x: &Certificate| x.sha256 == c.sha256) {
                    certs.push(c);
                }
            }
        }
    }
    if certs.is_empty() {
        return Err(Error::Config(
            "the metadata lists no signing certificate".into(),
        ));
    }
    Ok(IdpMetadata {
        entity_id: entity,
        sso_url,
        certs,
    })
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Our metadata: SP entity ID, the ACS (HTTP-POST) and the signing certificates (base64 DER),
/// current first, then the next one during a key change. `encryption_cert` (base64 DER) is offered
/// for encrypting assertions, with the methods that need no signed response; many identity providers
/// start encrypting as soon as they see it.
pub fn sp_metadata(
    entity_id: &str,
    acs_url: &str,
    certs_b64: &[String],
    encryption_cert: Option<&str>,
) -> String {
    let mut keys = String::new();
    for c in certs_b64 {
        keys.push_str(&format!(
            "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>",
            esc(c)
        ));
    }
    if let Some(c) = encryption_cert {
        let methods: String = [AES256_GCM, AES128_GCM, RSA_OAEP, RSA_OAEP_MGF1P]
            .iter()
            .map(|m| format!("<md:EncryptionMethod Algorithm=\"{m}\"/>"))
            .collect();
        keys.push_str(&format!(
            "<md:KeyDescriptor use=\"encryption\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>{methods}</md:KeyDescriptor>",
            esc(c)
        ));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<md:EntityDescriptor xmlns:md=\"{NS_MD}\" xmlns:ds=\"{NS_DS}\" entityID=\"{}\"><md:SPSSODescriptor AuthnRequestsSigned=\"true\" WantAssertionsSigned=\"true\" protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">{keys}<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat><md:AssertionConsumerService Binding=\"{BINDING_POST}\" Location=\"{}\" index=\"0\" isDefault=\"true\"/></md:SPSSODescriptor></md:EntityDescriptor>\n",
        esc(entity_id),
        esc(acs_url)
    )
}
