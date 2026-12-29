// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! PKCS#7 / CMS `SignedData` with one signer: Authenticode signatures and time-stamp tokens.

use crate::key::Signer;
use crate::{der, oids, Error};
use sha2::{Digest, Sha256};

/// One attribute: `SEQUENCE { type, SET OF value }`.
pub fn attribute(oid: &str, values: Vec<Vec<u8>>) -> Vec<u8> {
    der::seq(&[&der::oid(oid), &der::set_of(values)])
}

/// A signature made but not yet wrapped up, so unsigned attributes (a time stamp over the
/// signature value) can still be added.
pub struct Signed {
    version: u64,
    digest_algorithms: Vec<u8>,
    encap: Vec<u8>,
    certificates: Vec<u8>,
    signer_id: Vec<u8>,
    signed_attrs: Vec<u8>,
    signature_alg: Vec<u8>,
    /// The `signature` (encryptedDigest) value.
    pub signature: Vec<u8>,
}

/// Sign `encap` (the whole `[encap]ContentInfo` as it goes into the SignedData) with these signed
/// attributes; `content_type` and `message_digest` are added here.
///
/// - `version`: 1 for Authenticode (PKCS#7), 3 for a time-stamp token (CMS with eContent).
/// - `digested`: the bytes whose SHA-256 is the `messageDigest` attribute.
pub fn sign(
    signer: &Signer,
    version: u64,
    content_type: &str,
    encap: Vec<u8>,
    digested: &[u8],
    mut attrs: Vec<Vec<u8>>,
) -> Result<Signed, Error> {
    attrs.push(attribute(oids::CONTENT_TYPE, vec![der::oid(content_type)]));
    attrs.push(attribute(
        oids::MESSAGE_DIGEST,
        vec![der::octets(&Sha256::digest(digested))],
    ));
    // The signature is over the attributes as a DER SET OF (tag 0x31); in the SignerInfo they
    // carry the [0] IMPLICIT tag instead.
    let set = der::set_of(attrs);
    let signature = signer.key.sign(&set)?;
    let mut signed_attrs = set;
    signed_attrs[0] = 0xa0;
    Ok(Signed {
        version,
        digest_algorithms: der::set_of(vec![der::alg_null(oids::SHA256)]),
        encap,
        certificates: signer.certificates(),
        signer_id: signer.issuer_and_serial()?,
        signed_attrs,
        signature_alg: signer.key.algorithm(),
        signature,
    })
}

impl Signed {
    /// Send no certificates (a time-stamp request that didn't ask for them).
    pub fn drop_certificates(&mut self) {
        self.certificates.clear();
    }

    /// The `ContentInfo { signedData }`, with these unsigned attributes (each a full attribute).
    pub fn finish(self, unsigned: Vec<Vec<u8>>) -> Vec<u8> {
        let mut si: Vec<Vec<u8>> = vec![
            der::int(1),
            self.signer_id,
            der::alg_null(oids::SHA256),
            self.signed_attrs,
            self.signature_alg,
            der::octets(&self.signature),
        ];
        if !unsigned.is_empty() {
            let mut set = der::set_of(unsigned);
            set[0] = 0xa1;
            si.push(set);
        }
        let si_refs: Vec<&[u8]> = si.iter().map(Vec::as_slice).collect();
        let signer_info = der::seq(&si_refs);
        let sd = der::seq(&[
            &der::int(self.version),
            &self.digest_algorithms,
            &self.encap,
            &self.certificates,
            &der::tlv(0x31, &signer_info),
        ]);
        der::seq(&[&der::oid(oids::SIGNED_DATA), &der::ctx(0, &sd)])
    }
}

/// The parts of a `ContentInfo { signedData }` a checker needs.
pub struct Parsed<'a> {
    pub content_type: String,
    /// The encapsulated content: for Authenticode the SpcIndirectDataContent element, for a
    /// time-stamp token the TSTInfo DER (inside the OCTET STRING).
    pub content: &'a [u8],
    pub certificates: Vec<&'a [u8]>,
    /// The signer's signed attributes (each a full attribute element).
    pub signed_attrs: Vec<&'a [u8]>,
    /// The signed attributes re-tagged as SET OF, as signed.
    pub signed_attrs_set: Vec<u8>,
    /// The signer's unsigned attributes (each a full attribute element).
    pub unsigned_attrs: Vec<&'a [u8]>,
    pub digest_alg: String,
    pub signature_alg: String,
    pub signature: &'a [u8],
    pub issuer_and_serial: &'a [u8],
}

/// The OID of an `AlgorithmIdentifier`, from its content.
pub fn alg_oid(content: &[u8]) -> Result<String, Error> {
    der::children(content)?
        .first()
        .filter(|e| e.tag == 0x06)
        .map(|e| der::oid_str(e.content))
        .ok_or_else(|| Error::Malformed("no algorithm".into()))
}

/// Read a one-signer `ContentInfo { signedData }`.
pub fn parse(ci: &[u8]) -> Result<Parsed<'_>, Error> {
    let bad = |m: &str| Error::Malformed(m.to_string());
    let top = der::children(der::one(ci)?.content)?;
    if top.len() != 2 || der::oid_str(top[0].content) != oids::SIGNED_DATA {
        return Err(bad("not a PKCS#7 SignedData"));
    }
    let sd = der::children(der::one(top[1].content)?.content)?;
    if sd.len() < 4 {
        return Err(bad("SignedData too short"));
    }
    let encap = der::children(sd[2].content)?;
    let content_type = der::oid_str(encap.first().ok_or_else(|| bad("no content"))?.content);
    let mut content: &[u8] = &[];
    if let Some(c) = encap.get(1) {
        let inner = der::one(c.content)?;
        content = if inner.tag == 0x04 {
            inner.content
        } else {
            inner.raw
        };
    }
    let mut i = 3;
    let mut certificates = vec![];
    if sd[i].tag == 0xa0 {
        certificates = der::children(sd[i].content)?
            .into_iter()
            .map(|e| e.raw)
            .collect();
        i += 1;
    }
    if sd.get(i).is_some_and(|e| e.tag == 0xa1) {
        i += 1; // CRLs
    }
    let infos = der::children(sd.get(i).ok_or_else(|| bad("no SignerInfos"))?.content)?;
    if infos.len() > 1 {
        return Err(bad("more than one signer"));
    }
    let si = der::children(infos.first().ok_or_else(|| bad("no signer"))?.content)?;
    if si.len() < 5 || si[3].tag != 0xa0 {
        return Err(bad("SignerInfo without signed attributes"));
    }
    let mut set = si[3].raw.to_vec();
    set[0] = 0x31;
    Ok(Parsed {
        content_type,
        content,
        certificates,
        signed_attrs: der::children(si[3].content)?
            .into_iter()
            .map(|e| e.raw)
            .collect(),
        signed_attrs_set: set,
        unsigned_attrs: match si.get(6).filter(|e| e.tag == 0xa1) {
            Some(u) => der::children(u.content)?
                .into_iter()
                .map(|e| e.raw)
                .collect(),
            None => vec![],
        },
        digest_alg: alg_oid(si[2].content)?,
        signature_alg: alg_oid(si[4].content)?,
        signature: si.get(5).ok_or_else(|| bad("no signature"))?.content,
        issuer_and_serial: si[1].raw,
    })
}

impl Parsed<'_> {
    /// The single value of a signed attribute.
    pub fn attr(&self, oid: &str) -> Option<&[u8]> {
        self.signed_attrs.iter().find_map(|a| {
            let parts = der::children(der::one(a).ok()?.content).ok()?;
            (der::oid_str(parts.first()?.content) == oid)
                .then(|| {
                    der::children(parts.get(1)?.content)
                        .ok()?
                        .first()
                        .map(|v| v.raw)
                })
                .flatten()
        })
    }
}
