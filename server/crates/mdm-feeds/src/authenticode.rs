// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Authenticode signatures of cabinet files, for driver packages from the Microsoft Update Catalog
//! (PLAN.md, "Driver updates from Windows Update"; spec approved by the owner on 2 Dec 2026).
//!
//! Staging keeps a driver `.cab` only when it is signed by Microsoft. What is checked, in order
//! (the first failure refuses the file):
//!
//! 1. **Layout**: the header flags a reserved area, and its signature offset and size end exactly
//!    at the end of the file.
//! 2. **Digest**: the cabinet's Authenticode digest (the header fields Windows covers, the folder
//!    entries, then every byte up to the signature; as osslsigncode computes it) equals the one in
//!    the signature's `SpcIndirectDataContent`. SHA-1 is refused (owner, 2 Dec 2026).
//! 3. **Signer**: the PKCS#7 signer's RSA signature verifies over its signed attributes, whose
//!    message digest is that of the signed content.
//! 4. **Chain**: the signer's certificate chains through the signature's certificates to one of
//!    the pinned roots ([`Roots::microsoft`]: Microsoft Root Certificate Authority 2010 and 2011),
//!    each link's signature checked.
//! 5. **Purpose**: the signer's certificate is for code signing or Windows hardware driver signing.
//! 6. **Time**: every certificate of the chain was valid when the file was signed: at the time of a
//!    valid RFC 3161 timestamp (whose own signer chains to the pinned roots) if there is one,
//!    otherwise now. A since-expired certificate with a valid timestamp passes, as on Windows.
//!
//! Pure Rust (DER walking, `x509-parser`, `rsa`); no Windows tool is involved (AGENTS.md).

use chrono::{DateTime, TimeZone, Utc};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// Why a file was refused, in the admin's words.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SigError {
    #[error("not signed")]
    Unsigned,
    #[error("changed after it was signed")]
    Changed,
    #[error("signed with SHA-1 only")]
    Sha1Only,
    #[error("not signed by Microsoft (signer: {0})")]
    NotTrusted(String),
    #[error("the signer's certificate isn't for code or driver signing ({0})")]
    Purpose(String),
    #[error("a certificate of the signature wasn't valid when it was signed ({0})")]
    Expired(String),
    #[error("signature not readable: {0}")]
    Unreadable(String),
}

type Result<T> = std::result::Result<T, SigError>;

fn bad(m: impl Into<String>) -> SigError {
    SigError::Unreadable(m.into())
}

/// A checked signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The signer certificate's common name (e.g. "Microsoft Windows Hardware Compatibility
    /// Publisher").
    pub signer: String,
    /// When it was signed, from a valid timestamp.
    pub signed_at: Option<DateTime<Utc>>,
}

/// The trusted roots (DER certificates).
#[derive(Debug, Clone)]
pub struct Roots(Vec<Vec<u8>>);

const MS_ROOT_2010: &[u8] =
    include_bytes!("../../../../schema/drivers/roots/microsoft-root-2010.cer");
const MS_ROOT_2011: &[u8] =
    include_bytes!("../../../../schema/drivers/roots/microsoft-root-2011.cer");
/// SHA-256 of the two files above, so a changed file fails the tests and the build's check.
pub const MS_ROOT_FINGERPRINTS: [&str; 2] = [
    "df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e",
    "847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61",
];

impl Roots {
    /// Microsoft Root Certificate Authority 2010 and 2011, the roots Windows Hardware
    /// Compatibility Publisher signatures chain to.
    pub fn microsoft() -> Roots {
        Roots(vec![MS_ROOT_2010.to_vec(), MS_ROOT_2011.to_vec()])
    }
    /// Other roots (tests).
    pub fn from_der(certs: Vec<Vec<u8>>) -> Roots {
        Roots(certs)
    }
}

// ---------- DER ----------

struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    whole: &'a [u8],
}

fn tlv(b: &[u8]) -> Result<(Tlv<'_>, &[u8])> {
    let e = || bad("malformed signature");
    let tag = *b.first().ok_or_else(e)?;
    let l0 = *b.get(1).ok_or_else(e)?;
    let (len, hdr) = if l0 < 0x80 {
        (l0 as usize, 2)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 {
            return Err(e());
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i).ok_or_else(e)? as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len).ok_or_else(e)?;
    if end > b.len() {
        return Err(e());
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

fn expect<'b, 'a>(t: Option<&'b Tlv<'a>>, tag: u8, what: &str) -> Result<&'b Tlv<'a>> {
    t.filter(|t| t.tag == tag)
        .ok_or_else(|| bad(format!("malformed signature ({what})")))
}

const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
/// 1.3.6.1.4.1.311.2.1.4 SpcIndirectDataContent
const OID_SPC_INDIRECT: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
/// 1.3.6.1.4.1.311.3.3.1 RFC 3161 timestamp as an unsigned attribute
const OID_MS_RFC3161: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01];
/// 1.2.840.113549.1.9.16.1.4 TSTInfo
const OID_TSTINFO: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA2_PREFIX: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
/// 1.2.840.113549.1.1.x
const OID_RSA_PREFIX: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];

/// Driver signing EKUs: code signing, and Windows hardware driver verification (WHQL).
const EKU_WHQL: &str = "1.3.6.1.4.1.311.10.3.5";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Alg {
    fn from_oid(oid: &[u8]) -> Result<Alg> {
        if oid == OID_SHA1 {
            return Ok(Alg::Sha1);
        }
        match oid.strip_prefix(OID_SHA2_PREFIX) {
            Some([1]) => Ok(Alg::Sha256),
            Some([2]) => Ok(Alg::Sha384),
            Some([3]) => Ok(Alg::Sha512),
            _ => Err(bad("unsupported digest algorithm")),
        }
    }
    /// From an RSA signature algorithm OID (`sha256WithRSAEncryption` …).
    fn from_rsa_oid(oid: &[u8]) -> Result<Alg> {
        match oid.strip_prefix(OID_RSA_PREFIX) {
            Some([5]) => Ok(Alg::Sha1),
            Some([11]) => Ok(Alg::Sha256),
            Some([12]) => Ok(Alg::Sha384),
            Some([13]) => Ok(Alg::Sha512),
            _ => Err(bad("only RSA signatures are accepted")),
        }
    }
    fn hasher(self) -> Box<dyn sha2::digest::DynDigest> {
        match self {
            Alg::Sha1 => Box::new(Sha1::new()),
            Alg::Sha256 => Box::new(Sha256::new()),
            Alg::Sha384 => Box::new(Sha384::new()),
            Alg::Sha512 => Box::new(Sha512::new()),
        }
    }
    fn digest(self, b: &[u8]) -> Vec<u8> {
        let mut h = self.hasher();
        h.update(b);
        h.finalize().to_vec()
    }
    fn scheme(self) -> rsa::Pkcs1v15Sign {
        match self {
            Alg::Sha1 => rsa::Pkcs1v15Sign::new::<Sha1>(),
            Alg::Sha256 => rsa::Pkcs1v15Sign::new::<Sha256>(),
            Alg::Sha384 => rsa::Pkcs1v15Sign::new::<Sha384>(),
            Alg::Sha512 => rsa::Pkcs1v15Sign::new::<Sha512>(),
        }
    }
}

fn oid_of(alg_seq: &Tlv) -> Result<Vec<u8>> {
    let c = children(alg_seq.content)?;
    Ok(expect(c.first(), 0x06, "algorithm")?.content.to_vec())
}

/// One SignedData: its certificates, signed content and single signer.
struct Signed {
    certs: Vec<Vec<u8>>,
    content_type: Vec<u8>,
    /// The encapsulated content's value bytes (inside its outer tag).
    content: Vec<u8>,
    signer_serial: Vec<u8>,
    signer_issuer: Vec<u8>,
    digest: Alg,
    signed_attrs: Vec<u8>,
    sig_alg: Vec<u8>,
    signature: Vec<u8>,
    unsigned_attrs: Option<Vec<u8>>,
}

fn parse_signed(block: &[u8]) -> Result<Signed> {
    parse_signed_data(block, false)
}

/// `detached`: the signed bytes are elsewhere, and the signer may sign them directly, without
/// attributes (then `signed_attrs` is empty).
fn parse_signed_data(block: &[u8], detached: bool) -> Result<Signed> {
    let (ci, _) = tlv(block)?;
    let ci = children(expect(Some(&ci), 0x30, "ContentInfo")?.content)?;
    if expect(ci.first(), 0x06, "content type")?.content != OID_SIGNED_DATA {
        return Err(bad("not PKCS#7 SignedData"));
    }
    let (sd, _) = tlv(expect(ci.get(1), 0xa0, "content")?.content)?;
    let sd = children(expect(Some(&sd), 0x30, "SignedData")?.content)?;
    // version, digestAlgorithms, encapContentInfo, [0] certificates, [1] crls, signerInfos
    let eci = children(expect(sd.get(2), 0x30, "encapsulated content")?.content)?;
    let content_type = expect(eci.first(), 0x06, "content type")?.content.to_vec();
    let content = match eci.get(1) {
        Some(t) if t.tag == 0xa0 => {
            let (inner, _) = tlv(t.content)?;
            // SpcIndirectDataContent is a SEQUENCE; a TSTInfo travels in an OCTET STRING.
            inner.content.to_vec()
        }
        None if detached => vec![],
        _ if detached => return Err(bad("the signature carries content of its own")),
        _ => return Err(bad("the signature carries no signed content")),
    };
    let mut certs = Vec::new();
    let mut infos = None;
    for t in sd.iter().skip(3) {
        match t.tag {
            0xa0 => {
                for c in children(t.content)? {
                    certs.push(c.whole.to_vec());
                }
            }
            0x31 => infos = Some(t),
            _ => {}
        }
    }
    let infos = children(infos.ok_or_else(|| bad("no signer"))?.content)?;
    if infos.len() != 1 {
        return Err(bad(format!("{} signers, expected one", infos.len())));
    }
    let si = children(expect(infos.first(), 0x30, "SignerInfo")?.content)?;
    let ias = children(expect(si.get(1), 0x30, "issuer and serial number")?.content)?;
    let signer_issuer = expect(ias.first(), 0x30, "issuer")?.whole.to_vec();
    let signer_serial = expect(ias.get(1), 0x02, "serial number")?.content.to_vec();
    let digest = Alg::from_oid(&oid_of(expect(si.get(2), 0x30, "digest algorithm")?)?)?;
    let direct = detached && si.get(3).is_some_and(|t| t.tag == 0x30);
    let signed_attrs = if direct {
        vec![]
    } else {
        // The signature covers the attributes encoded as a SET, not as [0].
        let mut a = expect(si.get(3), 0xa0, "signed attributes")?.whole.to_vec();
        a[0] = 0x31;
        a
    };
    let next = if direct { 3 } else { 4 };
    let sig_alg = oid_of(expect(si.get(next), 0x30, "signature algorithm")?)?;
    let signature = expect(si.get(next + 1), 0x04, "signature")?
        .content
        .to_vec();
    let unsigned_attrs = si
        .get(next + 2)
        .filter(|t| t.tag == 0xa1)
        .map(|t| t.content.to_vec());
    Ok(Signed {
        certs,
        content_type,
        content,
        signer_serial,
        signer_issuer,
        digest,
        signed_attrs,
        sig_alg,
        signature,
        unsigned_attrs,
    })
}

/// An attribute's first value among a SET's (or [1]'s) attributes.
fn attribute<'a>(attrs: &'a [u8], oid: &[u8]) -> Result<Option<Tlv<'a>>> {
    for a in children(attrs)? {
        let parts = children(a.content)?;
        if parts.first().map(|o| o.content) == Some(oid) {
            let vals: &'a [u8] = expect(parts.get(1), 0x31, "attribute values")?.content;
            let (v, _) = tlv(vals)?;
            return Ok(Some(v));
        }
    }
    Ok(None)
}

// ---------- certificates ----------

struct Cert<'a> {
    der: &'a [u8],
    x: x509_parser::certificate::X509Certificate<'a>,
}

fn parse_cert(der: &[u8]) -> Result<Cert<'_>> {
    let (_, x) =
        x509_parser::parse_x509_certificate(der).map_err(|e| bad(format!("certificate: {e}")))?;
    Ok(Cert { der, x })
}

fn name(c: &Cert) -> String {
    c.x.subject()
        .iter_common_name()
        .next()
        .and_then(|n| n.as_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| c.x.subject().to_string())
}

fn rsa_key(c: &Cert) -> Result<rsa::RsaPublicKey> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::traits::PublicKeyParts;
    let k = rsa::RsaPublicKey::from_public_key_der(c.x.public_key().raw)
        .map_err(|_| bad(format!("{}: not an RSA key", name(c))))?;
    if k.size() * 8 < 2048 {
        return Err(bad(format!("{}: RSA key shorter than 2048 bits", name(c))));
    }
    Ok(k)
}

/// Whether `issuer` signed `cert` (names match and the signature verifies).
fn signed_by(cert: &Cert, issuer: &Cert) -> bool {
    if cert.x.issuer().as_raw() != issuer.x.subject().as_raw() {
        return false;
    }
    let Ok(key) = rsa_key(issuer) else {
        return false;
    };
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }
    let Ok((outer, _)) = tlv(cert.der) else {
        return false;
    };
    let Ok(parts) = children(outer.content) else {
        return false;
    };
    let (Some(tbs), Some(alg), Some(sig)) = (parts.first(), parts.get(1), parts.get(2)) else {
        return false;
    };
    let Ok(alg) = oid_of(alg).and_then(|o| Alg::from_rsa_oid(&o)) else {
        return false;
    };
    let sig = sig.content.get(1..).unwrap_or_default(); // skip the unused-bits byte
    key.verify(alg.scheme(), &alg.digest(tbs.whole), sig)
        .is_ok()
}

fn valid_at(c: &Cert, t: i64) -> bool {
    let v = c.x.validity();
    v.not_before.timestamp() <= t && t <= v.not_after.timestamp()
}

/// The chain from the certificate signing `s` to a pinned root: [signer, …, last before root],
/// and the root. Fails with `NotTrusted` naming the signer.
fn chain<'a>(
    s: &Signed,
    certs: &'a [Cert<'a>],
    roots: &'a [Cert<'a>],
) -> Result<(Vec<&'a Cert<'a>>, &'a Cert<'a>)> {
    let leaf = certs
        .iter()
        .find(|c| {
            c.x.tbs_certificate.raw_serial() == s.signer_serial.as_slice()
                && c.x.issuer().as_raw() == s.signer_issuer.as_slice()
        })
        .ok_or_else(|| bad("the signer's certificate is not in the signature"))?;
    let mut path = vec![leaf];
    for _ in 0..8 {
        let cur = *path.last().unwrap_or(&leaf);
        if let Some(r) = roots.iter().find(|r| signed_by(cur, r)) {
            return Ok((path, r));
        }
        match certs
            .iter()
            .find(|c| !path.iter().any(|p| std::ptr::eq(*p, *c)) && signed_by(cur, c))
        {
            // Only CAs may sign further down.
            Some(next)
                if next
                    .x
                    .basic_constraints()
                    .ok()
                    .flatten()
                    .is_some_and(|b| b.value.ca) =>
            {
                path.push(next)
            }
            _ => break,
        }
    }
    Err(SigError::NotTrusted(name(leaf)))
}

/// Verify the signer's signature over its signed attributes and their message digest.
fn check_signer(s: &Signed, leaf: &Cert) -> Result<()> {
    check_signer_of(s, leaf, &s.content)
}

/// [`check_signer`] over `content`; without signed attributes the signature covers it directly.
fn check_signer_of(s: &Signed, leaf: &Cert, content: &[u8]) -> Result<()> {
    let covered = if s.signed_attrs.is_empty() {
        content
    } else {
        let (set, _) = tlv(&s.signed_attrs)?;
        let md = attribute(set.content, OID_MESSAGE_DIGEST)?
            .ok_or_else(|| bad("the signer's attributes carry no message digest"))?;
        if md.tag != 0x04 || md.content != s.digest.digest(content).as_slice() {
            return Err(SigError::Changed);
        }
        &s.signed_attrs
    };
    let sig_alg = Alg::from_rsa_oid(&s.sig_alg).or_else(|_| {
        // rsaEncryption (…1.1) with the digest from the digest algorithm field.
        if s.sig_alg.as_slice() == [OID_RSA_PREFIX, &[1]].concat().as_slice() {
            Ok(s.digest)
        } else {
            Err(bad("only RSA signatures are accepted"))
        }
    })?;
    rsa_key(leaf)?
        .verify(sig_alg.scheme(), &sig_alg.digest(covered), &s.signature)
        .map_err(|_| SigError::Changed)
}

/// The time of a valid RFC 3161 timestamp on the signer, if there is one.
fn timestamp(s: &Signed, roots: &[Cert]) -> Result<Option<i64>> {
    let Some(ua) = &s.unsigned_attrs else {
        return Ok(None);
    };
    let Some(tok) = attribute(ua, OID_MS_RFC3161)? else {
        return Ok(None);
    };
    let ts = parse_signed(tok.whole)?;
    if ts.content_type != OID_TSTINFO {
        return Err(bad("the timestamp carries no TSTInfo"));
    }
    let certs: Vec<Cert> = ts
        .certs
        .iter()
        // Certificates that don't parse (other kinds) can't be in the chain.
        .filter_map(|d| parse_cert(d).ok())
        .collect();
    let (path, _) = chain(&ts, &certs, roots)
        .map_err(|_| bad("the timestamp isn't from a trusted time-stamping service"))?;
    check_signer(&ts, path[0]).map_err(|_| bad("the timestamp's signature doesn't verify"))?;
    if !path[0]
        .x
        .extended_key_usage()
        .ok()
        .flatten()
        .is_some_and(|e| e.value.time_stamping)
    {
        return Err(bad("the timestamp's signer isn't a time-stamping service"));
    }
    // TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber, genTime, … }
    let (tst, _) = tlv(&ts.content)?;
    let f = children(expect(Some(&tst), 0x30, "TSTInfo")?.content)?;
    let mi = children(expect(f.get(2), 0x30, "message imprint")?.content)?;
    let alg = Alg::from_oid(&oid_of(expect(mi.first(), 0x30, "imprint algorithm")?)?)?;
    let imprint = expect(mi.get(1), 0x04, "imprint")?.content;
    if imprint != alg.digest(&s.signature).as_slice() {
        return Err(bad("the timestamp is for another signature"));
    }
    let gen = expect(f.get(4), 0x18, "genTime")?.content;
    let gen = std::str::from_utf8(gen).map_err(|_| bad("genTime"))?;
    let secs = chrono::NaiveDateTime::parse_from_str(&gen[..14.min(gen.len())], "%Y%m%d%H%M%S")
        .map_err(|_| bad("genTime"))?;
    for c in &path {
        if !valid_at(c, Utc.from_utc_datetime(&secs).timestamp()) {
            return Err(bad(
                "the timestamp's certificate wasn't valid at its own time",
            ));
        }
    }
    Ok(Some(Utc.from_utc_datetime(&secs).timestamp()))
}

/// Check a detached PKCS#7 signature (DER) of `content` against `roots` at `now`: digest, signer,
/// chain, and every certificate valid now. SHA-1 is refused.
pub fn verify_detached(
    signature: &[u8],
    content: &[u8],
    roots: &Roots,
    now: DateTime<Utc>,
) -> Result<Verified> {
    let s = parse_signed_data(signature, true)?;
    if s.digest == Alg::Sha1 || Alg::from_rsa_oid(&s.sig_alg) == Ok(Alg::Sha1) {
        return Err(SigError::Sha1Only);
    }
    let certs: Vec<Cert> = s.certs.iter().filter_map(|d| parse_cert(d).ok()).collect();
    let roots: Vec<Cert> = roots
        .0
        .iter()
        .map(|d| parse_cert(d))
        .collect::<Result<_>>()?;
    let (path, root) = chain(&s, &certs, &roots)?;
    check_signer_of(&s, path[0], content)?;
    for c in path.iter().copied().chain(std::iter::once(root)) {
        if !valid_at(c, now.timestamp()) {
            return Err(SigError::Expired(name(c)));
        }
    }
    Ok(Verified {
        signer: name(path[0]),
        signed_at: None,
    })
}

// ---------- cabinets ----------

/// The cabinet's signature location: (offset, size), or `Unsigned`.
fn cab_signature(cab: &[u8], total: usize) -> Result<(usize, usize)> {
    if cab.len() < 60 || &cab[..4] != b"MSCF" {
        return Err(SigError::Unsigned);
    }
    let u16_at = |i: usize| u16::from_le_bytes([cab[i], cab[i + 1]]) as usize;
    let u32_at =
        |i: usize| u32::from_le_bytes([cab[i], cab[i + 1], cab[i + 2], cab[i + 3]]) as usize;
    let flags = u16_at(30);
    if flags & 0x0004 == 0 || u16_at(36) < 20 {
        return Err(SigError::Unsigned);
    }
    let (pos, len) = (u32_at(44), u32_at(48));
    if pos == 0 || len == 0 {
        return Err(SigError::Unsigned);
    }
    if pos.checked_add(len) != Some(total) {
        return Err(SigError::Changed);
    }
    Ok((pos, len))
}

/// The cabinet's Authenticode digest (osslsigncode `cab_digest_calc`), header part: `cab` holds
/// at least the header and folder entries. Returns the hasher and where the data starts; the
/// caller feeds the bytes from there up to the signature.
fn cab_digest_head(
    cab: &[u8],
    sigpos: usize,
    alg: Alg,
) -> Result<(Box<dyn sha2::digest::DynDigest>, usize)> {
    let mut h = alg.hasher();
    let u16_at = |i: usize| u16::from_le_bytes([cab[i], cab[i + 1]]) as usize;
    let u32_at =
        |i: usize| u32::from_le_bytes([cab[i], cab[i + 1], cab[i + 2], cab[i + 3]]) as usize;
    h.update(&cab[0..4]); // signature; reserved1 skipped
    h.update(&cab[8..16]); // cbCabinet, reserved2
    let coff_files = u32_at(16);
    h.update(&cab[16..20]);
    h.update(&cab[20..26]); // reserved3, version
    let mut folders = u16_at(26);
    h.update(&cab[26..28]);
    h.update(&cab[28..30]); // cFiles
    let flags = u16_at(30);
    h.update(&cab[30..32]);
    h.update(&cab[32..34]); // setID; iCabinet, cbCFHeader, cbCFFolder, cbCFData, 16 reserve bytes skipped
    h.update(&cab[56..60]); // the last 4 bytes of the 20-byte reserve
    let mut i = 60;
    // Previous and next cabinet names (szCabinet, szDisk), when flagged.
    for flag in [0x0001, 0x0002] {
        if flags & flag != 0 {
            for _ in 0..2 {
                let end = cab[i..sigpos.min(cab.len())]
                    .iter()
                    .position(|b| *b == 0)
                    .ok_or_else(|| bad("corrupt cabinet header"))?;
                h.update(&cab[i..i + end + 1]);
                i += end + 1;
            }
        }
    }
    while folders > 0 && i + 8 <= sigpos.min(cab.len()) {
        h.update(&cab[i..i + 8]);
        i += 8;
        folders -= 1;
    }
    if i != coff_files || i > sigpos {
        return Err(bad("corrupt cabinet header"));
    }
    Ok((h, i))
}

/// Check a cabinet's Authenticode signature against `roots` at `now` (see the module docs).
pub fn verify_cab(cab: &[u8], roots: &Roots, now: DateTime<Utc>) -> Result<Verified> {
    let (pos, _) = cab_signature(cab, cab.len())?;
    verify_parts(cab, &cab[pos..], roots, now, |h, start| {
        h.update(&cab[start..pos]);
        Ok(())
    })
}

/// [`verify_cab`] for a file on disk, read in pieces (driver packages can be over 1 GB).
pub fn verify_cab_file(
    path: &std::path::Path,
    roots: &Roots,
    now: DateTime<Utc>,
) -> Result<Verified> {
    use std::io::{Read, Seek, SeekFrom};
    let io = |e: std::io::Error| bad(format!("reading the file: {e}"));
    let mut f = std::fs::File::open(path).map_err(io)?;
    let total = f.metadata().map_err(io)?.len() as usize;
    // The header with its folder entries comes first; 64 KB is far more than any has.
    let mut head = vec![0u8; total.min(64 << 10)];
    f.read_exact(&mut head).map_err(io)?;
    let (pos, len) = cab_signature(&head, total)?;
    if len > 1 << 20 {
        return Err(bad("signature larger than 1 MB"));
    }
    let mut sig = vec![0u8; len];
    f.seek(SeekFrom::Start(pos as u64)).map_err(io)?;
    f.read_exact(&mut sig).map_err(io)?;
    verify_parts(&head, &sig, roots, now, |h, start| {
        f.seek(SeekFrom::Start(start as u64)).map_err(io)?;
        let mut left = pos.saturating_sub(start);
        let mut buf = vec![0u8; 256 << 10];
        while left > 0 {
            let n = f.read(&mut buf[..left.min(256 << 10)]).map_err(io)?;
            if n == 0 {
                return Err(bad("the file ended early"));
            }
            h.update(&buf[..n]);
            left -= n;
        }
        Ok(())
    })
}

/// The checks after the layout: `head` holds the header (at least up to the data), `sig` the
/// signature with its padding, and `data` feeds the bytes from the given offset up to the
/// signature into the hasher.
fn verify_parts(
    head: &[u8],
    sig: &[u8],
    roots: &Roots,
    now: DateTime<Utc>,
    data: impl FnOnce(&mut dyn sha2::digest::DynDigest, usize) -> Result<()>,
) -> Result<Verified> {
    let sigpos = u32::from_le_bytes([head[44], head[45], head[46], head[47]]) as usize;
    // The signature may be padded to 8 bytes with zeros; anything else after it is a change.
    let (der, pad) = tlv(sig)?;
    if pad.len() >= 8 || pad.iter().any(|b| *b != 0) {
        return Err(SigError::Changed);
    }
    let s = parse_signed(der.whole)?;
    if s.content_type != OID_SPC_INDIRECT {
        return Err(bad("not an Authenticode signature"));
    }
    // SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue, messageDigest DigestInfo }
    let spc = children(&s.content)?;
    let di = children(expect(spc.get(1), 0x30, "digest info")?.content)?;
    let alg = Alg::from_oid(&oid_of(expect(di.first(), 0x30, "digest algorithm")?)?)?;
    if alg == Alg::Sha1 || s.digest == Alg::Sha1 {
        return Err(SigError::Sha1Only);
    }
    let want = expect(di.get(1), 0x04, "digest")?.content;
    let (mut h, start) = cab_digest_head(head, sigpos, alg)?;
    data(h.as_mut(), start)?;
    if h.finalize().as_ref() != want {
        return Err(SigError::Changed);
    }
    let certs: Vec<Cert> = s
        .certs
        .iter()
        // Certificates that don't parse (other kinds) can't be in the chain.
        .filter_map(|d| parse_cert(d).ok())
        .collect();
    let roots: Vec<Cert> = roots
        .0
        .iter()
        .map(|d| parse_cert(d))
        .collect::<Result<_>>()?;
    let (path, root) = chain(&s, &certs, &roots)?;
    let leaf = path[0];
    check_signer(&s, leaf)?;
    let eku = leaf.x.extended_key_usage().ok().flatten();
    let ok = eku.as_ref().is_some_and(|e| {
        e.value.code_signing || e.value.other.iter().any(|o| o.to_id_string() == EKU_WHQL)
    });
    if !ok {
        return Err(SigError::Purpose(name(leaf)));
    }
    // A timestamp that doesn't check out counts as none: the certificates must then be valid now.
    let ts = timestamp(&s, &roots).unwrap_or(None);
    let at = ts.unwrap_or(now.timestamp());
    for c in path.iter().copied().chain(std::iter::once(root)) {
        if !valid_at(c, at) {
            return Err(SigError::Expired(name(c)));
        }
    }
    Ok(Verified {
        signer: name(leaf),
        signed_at: ts.and_then(|t| Utc.timestamp_opt(t, 0).single()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_roots_are_the_expected_files() {
        for (der, want) in [MS_ROOT_2010, MS_ROOT_2011]
            .iter()
            .zip(MS_ROOT_FINGERPRINTS)
        {
            assert_eq!(hex::encode(Sha256::digest(der)), want);
            let c = parse_cert(der).unwrap();
            assert!(name(&c).starts_with("Microsoft Root Certificate Authority 201"));
        }
    }

    #[test]
    fn not_a_cabinet_is_unsigned() {
        let now = Utc::now();
        assert_eq!(
            verify_cab(b"hello", &Roots::microsoft(), now),
            Err(SigError::Unsigned)
        );
    }
}
