// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed JAR files (JAR signing as `jarsigner` and `apksigner` write it, the "v1 scheme"), for
//! F-Droid's `entry.jar` ([`crate::fdroid`]).
//!
//! What is checked, in this order (the same chain the F-Droid client checks):
//! 1. the archive has exactly one signer: one `META-INF/<NAME>.SF` and its signature block
//!    `META-INF/<NAME>.RSA`;
//! 2. the signature block is a PKCS#7 `SignedData` whose signer certificate has the SHA-256
//!    fingerprint the admin configured (the repository key, as F-Droid publishes it);
//! 3. the RSA PKCS#1 v1.5 signature verifies over the `.SF` file (or over its signed
//!    attributes, whose message digest must then be the `.SF` file's);
//! 4. the `.SF` file's `SHA-256-Digest-Manifest` is the digest of `META-INF/MANIFEST.MF`;
//! 5. the manifest's digest for the wanted entry is the digest of the entry's bytes.
//!
//! SHA-1 digests are refused (PLAN.md: MD5 and SHA-1 are not strong enough), and so are keys
//! other than RSA of at least 2048 bits. Nothing here trusts TLS (AGENTS.md).

use base64::Engine;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::HashMap;
use std::io::Read;

/// Largest entry read out of a signed JAR (F-Droid's `entry.json` is about 2 KB).
pub const MAX_ENTRY: u64 = 1 << 20;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JarError {
    #[error("not a readable JAR: {0}")]
    Zip(String),
    #[error("JAR signature: {0}")]
    Signature(String),
    #[error("signed by a certificate with fingerprint {actual}, not the configured {expected}")]
    Fingerprint { expected: String, actual: String },
}

type Result<T> = std::result::Result<T, JarError>;

fn sig(m: impl Into<String>) -> JarError {
    JarError::Signature(m.into())
}

// ---------- DER ----------

/// One DER element: tag, content, the whole encoding, and what follows it.
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    whole: &'a [u8],
}

fn tlv(b: &[u8]) -> Result<(Tlv<'_>, &[u8])> {
    let bad = || sig("malformed PKCS#7 signature block");
    let tag = *b.first().ok_or_else(bad)?;
    let l0 = *b.get(1).ok_or_else(bad)?;
    let (len, hdr) = if l0 < 0x80 {
        (l0 as usize, 2)
    } else {
        let n = (l0 & 0x7f) as usize;
        // 0x80 is BER's indefinite length: never valid DER.
        if n == 0 || n > 4 {
            return Err(bad());
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i).ok_or_else(bad)? as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len).ok_or_else(bad)?;
    if end > b.len() {
        return Err(bad());
    }
    Ok((
        Tlv {
            tag,
            content: &b[hdr..end],
            whole: &b[..end],
        },
        &b[end..],
    ))
}

/// The elements inside a constructed element.
fn children(b: &[u8]) -> Result<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = b;
    while !rest.is_empty() {
        let (t, r) = tlv(rest)?;
        out.push(t);
        rest = r;
    }
    Ok(out)
}

fn expect<'a>(t: Option<&'a Tlv<'a>>, tag: u8, what: &str) -> Result<&'a Tlv<'a>> {
    t.filter(|t| t.tag == tag)
        .ok_or_else(|| sig(format!("malformed PKCS#7 signature block ({what})")))
}

// OID contents (without the 06 tag and length).
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA2_PREFIX: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
const OID_RSA_PREFIX: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alg {
    Sha256,
    Sha384,
    Sha512,
}

impl Alg {
    fn from_oid(oid: &[u8]) -> Result<Alg> {
        if oid == OID_SHA1 {
            return Err(sig("signed with SHA-1, which is not accepted"));
        }
        match oid.strip_prefix(OID_SHA2_PREFIX) {
            Some([1]) => Ok(Alg::Sha256),
            Some([2]) => Ok(Alg::Sha384),
            Some([3]) => Ok(Alg::Sha512),
            _ => Err(sig("unsupported digest algorithm")),
        }
    }
    fn digest(self, b: &[u8]) -> Vec<u8> {
        match self {
            Alg::Sha256 => Sha256::digest(b).to_vec(),
            Alg::Sha384 => Sha384::digest(b).to_vec(),
            Alg::Sha512 => Sha512::digest(b).to_vec(),
        }
    }
    fn scheme(self) -> rsa::Pkcs1v15Sign {
        match self {
            Alg::Sha256 => rsa::Pkcs1v15Sign::new::<Sha256>(),
            Alg::Sha384 => rsa::Pkcs1v15Sign::new::<Sha384>(),
            Alg::Sha512 => rsa::Pkcs1v15Sign::new::<Sha512>(),
        }
    }
    /// The manifest attribute name prefix (`SHA-256` in `SHA-256-Digest`).
    fn attr(self) -> &'static str {
        match self {
            Alg::Sha256 => "SHA-256",
            Alg::Sha384 => "SHA-384",
            Alg::Sha512 => "SHA-512",
        }
    }
}

const ALGS: [Alg; 3] = [Alg::Sha512, Alg::Sha384, Alg::Sha256];

/// The parts of a PKCS#7 signature block that matter here.
struct SignerInfo {
    certs: Vec<Vec<u8>>,
    serial: Vec<u8>,
    digest: Alg,
    signed_attrs: Option<Vec<u8>>,
    signature: Vec<u8>,
}

fn oid_of(alg_seq: &Tlv) -> Result<Vec<u8>> {
    let c = children(alg_seq.content)?;
    Ok(expect(c.first(), 0x06, "algorithm")?.content.to_vec())
}

fn parse_pkcs7(block: &[u8]) -> Result<SignerInfo> {
    let (ci, _) = tlv(block)?;
    let ci = children(expect(Some(&ci), 0x30, "ContentInfo")?.content)?;
    if expect(ci.first(), 0x06, "content type")?.content != OID_SIGNED_DATA {
        return Err(sig("signature block is not PKCS#7 SignedData"));
    }
    let explicit = expect(ci.get(1), 0xa0, "content")?;
    let (sd, _) = tlv(explicit.content)?;
    let sd = children(expect(Some(&sd), 0x30, "SignedData")?.content)?;
    let mut certs = Vec::new();
    let mut signer_infos = None;
    // version, digestAlgorithms, encapContentInfo, [0] certificates, [1] crls, signerInfos
    for t in sd.iter().skip(3) {
        match t.tag {
            0xa0 => {
                for c in children(t.content)? {
                    certs.push(c.whole.to_vec());
                }
            }
            0x31 => signer_infos = Some(t),
            _ => {}
        }
    }
    let infos = children(
        signer_infos
            .ok_or_else(|| sig("signature block has no signer"))?
            .content,
    )?;
    if infos.len() != 1 {
        return Err(sig(format!(
            "signature block has {} signers, expected one",
            infos.len()
        )));
    }
    let si = children(expect(infos.first(), 0x30, "SignerInfo")?.content)?;
    let ias = expect(si.get(1), 0x30, "issuer and serial number")?;
    let ias = children(ias.content)?;
    let serial = expect(ias.get(1), 0x02, "serial number")?.content.to_vec();
    let digest = Alg::from_oid(&oid_of(expect(si.get(2), 0x30, "digest algorithm")?)?)?;
    let mut i = 3;
    let mut signed_attrs = None;
    if let Some(t) = si.get(i).filter(|t| t.tag == 0xa0) {
        // The signature covers the attributes encoded as a SET, not as [0].
        let mut b = t.whole.to_vec();
        b[0] = 0x31;
        signed_attrs = Some(b);
        i += 1;
    }
    let sig_alg = oid_of(expect(si.get(i), 0x30, "signature algorithm")?)?;
    if !sig_alg.starts_with(OID_RSA_PREFIX) {
        return Err(sig("only RSA signatures are accepted"));
    }
    let signature = expect(si.get(i + 1), 0x04, "signature")?.content.to_vec();
    Ok(SignerInfo {
        certs,
        serial,
        digest,
        signed_attrs,
        signature,
    })
}

/// The message digest attribute among the signed attributes.
fn message_digest(attrs_set: &[u8]) -> Result<Vec<u8>> {
    let (set, _) = tlv(attrs_set)?;
    for a in children(set.content)? {
        let parts = children(a.content)?;
        if parts.first().map(|o| o.content) == Some(OID_MESSAGE_DIGEST) {
            let vals = children(expect(parts.get(1), 0x31, "attribute values")?.content)?;
            return Ok(expect(vals.first(), 0x04, "message digest")?
                .content
                .to_vec());
        }
    }
    Err(sig("signed attributes carry no message digest"))
}

// ---------- manifest ----------

/// Sections of a manifest or signature file: attribute names lower-cased, continuation lines
/// joined. The first section is the main section.
pub fn sections(text: &str) -> Vec<HashMap<String, String>> {
    let mut out = Vec::new();
    let mut cur: HashMap<String, String> = HashMap::new();
    let mut last: Option<String> = None;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            last = None;
            continue;
        }
        if let Some(more) = line.strip_prefix(' ') {
            if let Some(k) = &last {
                if let Some(v) = cur.get_mut(k) {
                    v.push_str(more);
                }
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(": ") {
            let k = k.to_ascii_lowercase();
            cur.insert(k.clone(), v.to_string());
            last = Some(k);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Normalise a certificate fingerprint as written by people: hex, any case, with or without
/// colons and spaces.
pub fn normalize_fingerprint(s: &str) -> Option<String> {
    let h: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | ' '))
        .collect::<String>()
        .to_ascii_lowercase();
    (h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit())).then_some(h)
}

fn read_entry(z: &mut zip::ZipArchive<std::io::Cursor<&[u8]>>, name: &str) -> Result<Vec<u8>> {
    let f = z
        .by_name(name)
        .map_err(|_| JarError::Zip(format!("{name} is missing")))?;
    let mut out = Vec::new();
    f.take(MAX_ENTRY + 1)
        .read_to_end(&mut out)
        .map_err(|e| JarError::Zip(format!("{name}: {e}")))?;
    if out.len() as u64 > MAX_ENTRY {
        return Err(JarError::Zip(format!("{name} is larger than 1 MB")));
    }
    Ok(out)
}

/// Verify a signed JAR against the signer certificate's SHA-256 fingerprint and return the bytes
/// of `entry` (e.g. `entry.json`), which the signature covers.
pub fn verify(jar: &[u8], fingerprint: &str, entry: &str) -> Result<Vec<u8>> {
    let expected = normalize_fingerprint(fingerprint)
        .ok_or_else(|| sig("the configured fingerprint is not a SHA-256 in hex"))?;
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(jar))
        .map_err(|e| JarError::Zip(e.to_string()))?;
    let names: Vec<String> = z.file_names().map(str::to_string).collect();
    let sfs: Vec<&String> = names
        .iter()
        .filter(|n| {
            n.starts_with("META-INF/")
                && n.to_ascii_uppercase().ends_with(".SF")
                && !n[9..].contains('/')
        })
        .collect();
    if sfs.len() != 1 {
        return Err(sig(format!(
            "expected one signer in META-INF, found {}",
            sfs.len()
        )));
    }
    let sf_name = sfs[0].clone();
    let stem = &sf_name[..sf_name.len() - 3];
    let block_name = names
        .iter()
        .find(|n| {
            n.len() == stem.len() + 4
                && n.starts_with(stem)
                && n[stem.len()..].eq_ignore_ascii_case(".RSA")
        })
        .cloned()
        .ok_or_else(|| {
            sig(format!(
                "{stem}.RSA is missing (only RSA signers are accepted)"
            ))
        })?;
    let sf = read_entry(&mut z, &sf_name)?;
    let block = read_entry(&mut z, &block_name)?;
    let manifest = read_entry(&mut z, "META-INF/MANIFEST.MF")?;
    let content = read_entry(&mut z, entry)?;

    // 2. the signer certificate and its fingerprint
    let p7 = parse_pkcs7(&block)?;
    let cert_der = p7
        .certs
        .iter()
        .find(|der| {
            x509_parser::parse_x509_certificate(der)
                .is_ok_and(|(_, c)| c.tbs_certificate.raw_serial() == p7.serial.as_slice())
        })
        .ok_or_else(|| sig("the signer's certificate is not in the signature block"))?;
    let actual = hex::encode(Sha256::digest(cert_der));
    if actual != expected {
        return Err(JarError::Fingerprint { expected, actual });
    }
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| sig(format!("signer certificate: {e}")))?;

    // 3. the signature
    use rsa::pkcs8::DecodePublicKey;
    use rsa::traits::PublicKeyParts;
    let key = rsa::RsaPublicKey::from_public_key_der(cert.public_key().raw)
        .map_err(|_| sig("the signer's key is not an RSA key"))?;
    if key.size() * 8 < 2048 {
        return Err(sig("the signer's RSA key is shorter than 2048 bits"));
    }
    let signed: Vec<u8> = match &p7.signed_attrs {
        Some(attrs) => {
            if message_digest(attrs)? != p7.digest.digest(&sf) {
                return Err(sig("signed attributes don't match the signature file"));
            }
            attrs.clone()
        }
        None => sf.clone(),
    };
    key.verify(
        p7.digest.scheme(),
        &p7.digest.digest(&signed),
        &p7.signature,
    )
    .map_err(|_| sig("the signature does not verify"))?;

    // 4. the signature file covers the manifest
    let sf_text = String::from_utf8_lossy(&sf);
    let sf_main = sections(&sf_text).into_iter().next().unwrap_or_default();
    let covered = ALGS.iter().any(|a| {
        sf_main
            .get(&format!(
                "{}-digest-manifest",
                a.attr().to_ascii_lowercase()
            ))
            .is_some_and(|d| *d == b64(&a.digest(&manifest)))
    });
    if !covered {
        return Err(sig(
            "the signature file has no SHA-256 (or stronger) digest of the manifest that matches",
        ));
    }

    // 5. the manifest covers the entry
    let m_text = String::from_utf8_lossy(&manifest);
    let section = sections(&m_text)
        .into_iter()
        .skip(1)
        .find(|s| s.get("name").map(String::as_str) == Some(entry))
        .ok_or_else(|| sig(format!("the manifest does not list {entry}")))?;
    let ok = ALGS.iter().any(|a| {
        section
            .get(&format!("{}-digest", a.attr().to_ascii_lowercase()))
            .is_some_and(|d| *d == b64(&a.digest(&content)))
    });
    if !ok {
        return Err(sig(format!(
            "{entry} does not match its digest in the manifest"
        )));
    }
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_sections_join_continuation_lines() {
        let s = sections(
            "Manifest-Version: 1.0\r\n\r\nName: a-very-long-na\r\n me.json\r\nSHA-256-Digest: abc\r\n\r\n",
        );
        assert_eq!(s.len(), 2);
        assert_eq!(s[1]["name"], "a-very-long-name.json");
        assert_eq!(s[1]["sha-256-digest"], "abc");
    }

    #[test]
    fn fingerprints_are_normalised() {
        let f = "43:23:8D:51:2C:1E:5E:B2:D6:56:9F:4A:3A:FB:F5:52:34:18:B8:2E:0A:3E:D1:55:27:70:AB:B9:A9:C9:CC:AB";
        assert_eq!(
            normalize_fingerprint(f).unwrap(),
            "43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab"
        );
        assert_eq!(normalize_fingerprint("abc"), None);
    }

    #[test]
    fn indefinite_lengths_are_refused() {
        assert!(tlv(&[0x30, 0x80, 0, 0]).is_err());
        assert!(tlv(&[0x30, 0x05, 1]).is_err());
    }
}
