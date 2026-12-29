// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The `AuthnRequest` and the signed HTTP-Redirect address that carries it, plus the service
//! provider's key (RSA, PKCS #8; it signs, and opens encrypted assertions) and its self-signed certificate for the metadata
//! (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0").

use crate::dsig::RSA_SHA256;
use crate::Error;
use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use sha2::{Digest, Sha256};
use std::io::Write;

pub struct AuthnRequest<'a> {
    pub id: &'a str,
    pub issue_instant: DateTime<Utc>,
    /// The identity provider's single sign-on address.
    pub destination: &'a str,
    pub acs_url: &'a str,
    pub sp_entity_id: &'a str,
    /// Ask the identity provider to sign the person in again (step-up, sign-in broker).
    pub force_authn: bool,
}

/// A fresh request ID (an XML name: starts with `_`).
pub fn new_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut b);
    format!("_{}", crate::dsig::hex(&b))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
}

impl AuthnRequest<'_> {
    pub fn xml(&self) -> String {
        format!(
            "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{}\" Version=\"2.0\" IssueInstant=\"{}\" Destination=\"{}\" AssertionConsumerServiceURL=\"{}\" ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"{}><saml:Issuer>{}</saml:Issuer><samlp:NameIDPolicy AllowCreate=\"true\"/></samlp:AuthnRequest>",
            esc(self.id),
            self.issue_instant.to_rfc3339_opts(SecondsFormat::Secs, true),
            esc(self.destination),
            esc(self.acs_url),
            if self.force_authn { " ForceAuthn=\"true\"" } else { "" },
            esc(self.sp_entity_id),
        )
    }

    /// The address to send the browser to: the request deflated and signed for the HTTP-Redirect
    /// binding, with `relay_state` (our login state) beside it.
    pub fn redirect_url(&self, relay_state: &str, key: &SpKey) -> Result<String, Error> {
        let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(self.xml().as_bytes())
            .map_err(|e| Error::Config(e.to_string()))?;
        let deflated = z.finish().map_err(|e| Error::Config(e.to_string()))?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(deflated);
        let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        // The signature covers the query exactly as sent, in this order.
        let signed = format!(
            "SAMLRequest={}&RelayState={}&SigAlg={}",
            enc(&b64),
            enc(relay_state),
            enc(RSA_SHA256)
        );
        let sig = key.sign(signed.as_bytes())?;
        let sep = if self.destination.contains('?') {
            '&'
        } else {
            '?'
        };
        Ok(format!(
            "{}{sep}{signed}&Signature={}",
            self.destination,
            enc(&base64::engine::general_purpose::STANDARD.encode(sig))
        ))
    }
}

/// The service provider's key: it signs our requests and opens assertions encrypted to it.
pub struct SpKey {
    key: rsa::RsaPrivateKey,
}

impl SpKey {
    /// Make a new RSA-2048 key; returns it with its PKCS #8 DER (to be wrapped under the KEK).
    pub fn generate() -> Result<(Self, Vec<u8>), Error> {
        let key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048)
            .map_err(|e| Error::Config(format!("key generation: {e}")))?;
        let der = key
            .to_pkcs8_der()
            .map_err(|e| Error::Config(format!("key encoding: {e}")))?
            .as_bytes()
            .to_vec();
        Ok((SpKey { key }, der))
    }

    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        Ok(SpKey {
            key: rsa::RsaPrivateKey::from_pkcs8_der(der)
                .map_err(|e| Error::Config(format!("SP key: {e}")))?,
        })
    }

    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.key
            .sign(rsa::Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(data))
            .map_err(|e| Error::Config(format!("signing: {e}")))
    }

    /// Open a content key encrypted to this key; `None` for any failure. Blinded, because the `rsa`
    /// crate's private key operation isn't constant-time.
    pub(crate) fn unwrap_key(&self, padding: rsa::Oaep, wrapped: &[u8]) -> Option<Vec<u8>> {
        self.key
            .decrypt_blinded(&mut rand::rngs::OsRng, padding, wrapped)
            .ok()
    }

    /// A self-signed certificate for this key, named after the SP entity ID, valid `days` days
    /// (identity providers only pin it; nobody checks the chain).
    pub fn certificate(
        &self,
        pkcs8_der: &[u8],
        entity_id: &str,
        days: i64,
    ) -> Result<Vec<u8>, Error> {
        // ring reads an RSA PKCS #8 key and signs with RSA-SHA256.
        let kp = rcgen::KeyPair::try_from(pkcs8_der)
            .map_err(|e| Error::Config(format!("certificate key: {e}")))?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|e| Error::Config(e.to_string()))?;
        let cn: String = entity_id.chars().take(64).collect();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.distinguished_name.push(
            rcgen::DnType::OrganizationName,
            "MyDM SAML service provider",
        );
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(days);
        let cert = params
            .self_signed(&kp)
            .map_err(|e| Error::Config(format!("certificate: {e}")))?;
        let _ = &self.key;
        Ok(cert.der().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_url_is_signed_and_inflates_back() {
        let (key, der) = SpKey::generate().unwrap();
        let req = AuthnRequest {
            id: "_abc",
            issue_instant: Utc::now(),
            destination: "https://idp.example/sso?x=1",
            acs_url: "https://mdm.example/api/v1/saml/acs",
            sp_entity_id: "https://mdm.example/api/v1/saml/metadata",
            force_authn: true,
        };
        let u = url::Url::parse(&req.redirect_url("state-1", &key).unwrap()).unwrap();
        let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
        assert_eq!(q["RelayState"], "state-1");
        assert_eq!(q["SigAlg"], RSA_SHA256);
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&q["SAMLRequest"])
            .unwrap();
        let mut xml = String::new();
        std::io::Read::read_to_string(&mut flate2::read::DeflateDecoder::new(&raw[..]), &mut xml)
            .unwrap();
        assert!(xml.contains("ForceAuthn=\"true\"") && xml.contains("ID=\"_abc\""));
        // The certificate carries the key, and the signature verifies with it.
        let cert =
            crate::dsig::Certificate::from_der(&key.certificate(&der, "sp", 30).unwrap()).unwrap();
        let query = u.query().unwrap();
        let signed =
            &query[query.find("SAMLRequest=").unwrap()..query.find("&Signature=").unwrap()];
        let sig = base64::engine::general_purpose::STANDARD
            .decode(&q["Signature"])
            .unwrap();
        let crate::dsig::PublicKey::Rsa(pk) = cert.key else {
            panic!()
        };
        pk.verify(
            rsa::Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(signed.as_bytes()),
            &sig,
        )
        .unwrap();
    }
}
