// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Reading the signature of an MSIX or APPX package (`AppxSignature.p7x`): an Authenticode
//! PKCS#7 whose digest is a list of hashes, one of them that of the package's block map
//! (docs/design/msix-apps.md, "What the server checks"). Checked for integrity and purpose only:
//! whether Windows trusts the certificate is decided on the device.

use crate::{cms, der, oids, tsa, verify, Error};
use sha2::{Digest, Sha256};

const MAGIC: &[u8] = b"PKCX";

/// A package's signature that holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppxSignature {
    /// SHA-256 of `AppxBlockMap.xml`, as signed.
    pub block_map: [u8; 32],
    /// The signer's certificate (DER).
    pub cert: Vec<u8>,
    /// Its common name.
    pub signer: String,
}

/// Read and check `AppxSignature.p7x`.
pub fn read(p7x: &[u8]) -> Result<AppxSignature, Error> {
    let bad = |m: &str| Error::Verify(m.to_string());
    let sig = p7x
        .strip_prefix(MAGIC)
        .ok_or_else(|| bad("not a package signature"))?;
    let p = cms::parse(sig)?;
    if p.content_type != oids::SPC_INDIRECT_DATA {
        return Err(bad("not an Authenticode signature"));
    }
    let content = der::one(p.content)?.content;
    let idc = der::children(content)?;
    let di = der::children(idc.get(1).ok_or_else(|| bad("no digest"))?.content)?;
    let alg = der::children(di.first().ok_or_else(|| bad("no digest"))?.content)?;
    if alg.first().map(|a| der::oid_str(a.content)).as_deref() != Some(oids::SHA256) {
        return Err(bad("only SHA-256 signatures are read"));
    }
    let digests = di.get(1).ok_or_else(|| bad("no digest"))?.content;
    let block_map = block_map_digest(digests).ok_or_else(|| bad("no block map digest"))?;
    let md = p
        .attr(oids::MESSAGE_DIGEST)
        .ok_or_else(|| bad("no message digest"))?;
    if der::one(md)?.content != &Sha256::digest(content)[..] {
        return Err(bad("the signed attributes don't match the content"));
    }
    let cert = tsa::signer_cert(&p).ok_or_else(|| bad("the signer's certificate is missing"))?;
    verify::signature(cert, &p.signature_alg, &p.signed_attrs_set, p.signature)
        .map_err(|e| bad(&e.to_string()))?;
    let (_, c) =
        x509_parser::parse_x509_certificate(cert).map_err(|e| Error::Verify(e.to_string()))?;
    let may_sign = c
        .extended_key_usage()
        .ok()
        .flatten()
        .is_some_and(|e| e.value.code_signing || e.value.any);
    if !may_sign {
        return Err(bad("the signer's certificate isn't for signing programs"));
    }
    let signer = c
        .subject()
        .iter_common_name()
        .next()
        .and_then(|n| n.as_str().ok().map(str::to_string))
        .unwrap_or_default();
    Ok(AppxSignature {
        block_map,
        cert: cert.to_vec(),
        signer,
    })
}

/// `APPX`, then four letters and a SHA-256 for each part; `AXBM` is the block map.
fn block_map_digest(digests: &[u8]) -> Option<[u8; 32]> {
    let mut rest = digests.strip_prefix(b"APPX")?;
    let mut found = None;
    while !rest.is_empty() {
        let tag = rest.get(..4)?;
        let hash: [u8; 32] = rest.get(4..36)?.try_into().ok()?;
        if tag == b"AXBM" {
            found = Some(hash);
        }
        rest = &rest[36..];
    }
    found
}

/// Whether a certificate's subject is the publisher a manifest names, e.g.
/// `CN=Contoso, O="Contoso, Ltd", C=US`: the same parts, in the certificate's order or, as Windows
/// writes it, the other way round.
pub fn subject_is(cert_der: &[u8], publisher: &str) -> bool {
    let Ok((_, c)) = x509_parser::parse_x509_certificate(cert_der) else {
        return false;
    };
    let mut subject: Vec<(String, String)> = vec![];
    for a in c.subject().iter_attributes() {
        let Ok(v) = a.as_str() else {
            return false;
        };
        subject.push((a.attr_type().to_id_string(), v.to_string()));
    }
    let Some(named) = name_parts(publisher) else {
        return false;
    };
    if named.is_empty() || named.len() != subject.len() {
        return false;
    }
    named == subject || named.iter().rev().eq(subject.iter())
}

fn key_oid(key: &str) -> Option<String> {
    let k = key.trim().to_ascii_uppercase();
    Some(
        match k.as_str() {
            "CN" => "2.5.4.3",
            "SN" => "2.5.4.4",
            "SERIALNUMBER" => "2.5.4.5",
            "C" => "2.5.4.6",
            "L" => "2.5.4.7",
            "S" | "ST" => "2.5.4.8",
            "STREET" => "2.5.4.9",
            "O" => "2.5.4.10",
            "OU" => "2.5.4.11",
            "T" | "TITLE" => "2.5.4.12",
            "DESCRIPTION" => "2.5.4.13",
            "POSTALCODE" => "2.5.4.17",
            "G" | "GN" => "2.5.4.42",
            "I" => "2.5.4.43",
            "DC" => "0.9.2342.19200300.100.1.25",
            "E" => "1.2.840.113549.1.9.1",
            _ => return k.strip_prefix("OID.").map(str::to_string),
        }
        .to_string(),
    )
}

/// `KEY=value` parts of a distinguished name as OID and value; a value with separators is quoted,
/// a quote in it doubled.
fn name_parts(dn: &str) -> Option<Vec<(String, String)>> {
    let mut out = vec![];
    let mut rest = dn.trim_start();
    while !rest.is_empty() {
        let (key, after) = rest.split_once('=')?;
        let key = key_oid(key)?;
        let after = after.trim_start();
        let (value, next) = if let Some(quoted) = after.strip_prefix('"') {
            let mut value = String::new();
            let mut chars = quoted.char_indices().peekable();
            let end = loop {
                match chars.next()? {
                    (_, '"') if chars.peek().is_some_and(|(_, c)| *c == '"') => {
                        chars.next();
                        value.push('"');
                    }
                    (i, '"') => break i + 1,
                    (_, c) => value.push(c),
                }
            };
            (value, quoted[end..].trim_start())
        } else {
            let end = after.find([',', ';', '+']).unwrap_or(after.len());
            (after[..end].trim_end().to_string(), &after[end..])
        };
        out.push((key, value));
        if next.is_empty() {
            break;
        }
        rest = next.strip_prefix([',', ';', '+'])?.trim_start();
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{appx_signature, self_signed};

    #[test]
    fn a_signature_says_which_block_map_it_covers() {
        let s = self_signed(&[("2.5.4.6", "SG"), ("2.5.4.3", "Contoso")], true);
        let hash = [7u8; 32];
        let p7x = appx_signature(&s, &hash);
        let r = read(&p7x).unwrap();
        assert_eq!((r.block_map, r.signer.as_str()), (hash, "Contoso"));
        // Another hash under the same signature.
        let at = p7x.windows(32).position(|w| w == hash).unwrap();
        let mut changed = p7x.clone();
        changed[at] ^= 1;
        assert!(read(&changed).is_err());
        assert!(read(&p7x[4..]).is_err());
        assert!(read(b"PKCX").is_err());
        // A certificate for something else.
        let web = self_signed(&[("2.5.4.3", "Contoso")], false);
        assert!(read(&appx_signature(&web, &hash)).is_err());
    }

    #[test]
    fn the_publisher_is_the_subject_in_either_order() {
        let s = self_signed(
            &[
                ("2.5.4.6", "US"),
                ("2.5.4.10", "Contoso, \"Ltd\""),
                ("2.5.4.3", "Contoso"),
            ],
            true,
        );
        let is = |p: &str| subject_is(&s.cert, p);
        assert!(is(r#"CN=Contoso, O="Contoso, ""Ltd""", C=US"#));
        assert!(is(r#"C=US,O="Contoso, ""Ltd""",CN=Contoso"#));
        assert!(is(r#"CN=Contoso, OID.2.5.4.10="Contoso, ""Ltd""", C=US"#));
        assert!(!is("CN=Contoso, C=US"));
        assert!(!is(r#"CN=contoso, O="Contoso, ""Ltd""", C=US"#));
        assert!(!is(r#"CN=Contoso, O="Contoso"#));
        assert!(!is(""));
    }
}
