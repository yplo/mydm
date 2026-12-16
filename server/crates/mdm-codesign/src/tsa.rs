// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! RFC 3161 time stamps: the request a signer sends, reading the answer, and the local
//! time-stamping authority (TSA) that answers with the MyDM time-stamping certificate, so signing
//! works without reaching a public TSA (owner, 16 Dec 2026: "also allow local timestamping").
//!
//! Wire format: `application/timestamp-query` in, `application/timestamp-reply` out, over HTTP
//! POST, as signtool (`/tr`), osslsigncode (`-ts`) and OpenSSL (`openssl ts`) use it.

use crate::key::Signer;
use crate::{cms, der, oids, Error};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

/// A time-stamp request for `digest` (SHA-256), with a fresh nonce. Returns (request DER, nonce).
pub fn request(digest: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let mut nonce = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    nonce[0] &= 0x7f;
    nonce[0] |= 0x01; // never a leading zero, so the INTEGER content is exactly these bytes
    let req = der::seq(&[
        &der::int(1),
        &der::seq(&[&der::alg_null(oids::SHA256), &der::octets(digest)]),
        &der::int_bytes(&nonce),
        &der::boolean(true),
    ]);
    (req, nonce.to_vec())
}

/// What a token says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    pub gen_time: DateTime<Utc>,
    pub policy: String,
    /// The TSA certificate's common name.
    pub tsa: String,
}

/// Take the token out of a TSA's answer, after checking it stamps `digest` with our `nonce` and
/// its signature verifies against the certificate it carries. Whether that certificate is
/// trusted is the device's business (Windows checks the chain when it checks the file).
pub fn read_response(
    resp: &[u8],
    digest: &[u8; 32],
    nonce: &[u8],
) -> Result<(Vec<u8>, TokenInfo), Error> {
    let bad = |m: String| Error::Timestamp(m);
    let parts = der::children(der::one(resp)?.content)?;
    let status = der::children(
        parts
            .first()
            .ok_or_else(|| bad("empty answer".into()))?
            .content,
    )?;
    let code = status.first().map(|s| s.content).unwrap_or(&[]);
    if !(code == [0] || code == [1]) {
        return Err(bad(format!("the TSA refused (status {code:?})")));
    }
    let token = parts
        .get(1)
        .ok_or_else(|| bad("the TSA sent no token".into()))?
        .raw;
    let info = check_token(token, digest, Some(nonce))?;
    Ok((token.to_vec(), info))
}

/// Check a token: it stamps `digest` (SHA-256), carries `nonce` when given, and its signature
/// verifies with the certificate inside it.
pub fn check_token(token: &[u8], digest: &[u8], nonce: Option<&[u8]>) -> Result<TokenInfo, Error> {
    let bad = |m: &str| Error::Timestamp(m.to_string());
    let p = cms::parse(token)?;
    if p.content_type != oids::TST_INFO {
        return Err(bad("not a time-stamp token"));
    }
    let tst = der::children(der::one(p.content)?.content)?;
    if tst.len() < 5 {
        return Err(bad("TSTInfo too short"));
    }
    let policy = der::oid_str(tst[1].content);
    let imprint = der::children(tst[2].content)?;
    if imprint.len() != 2 || imprint[1].content != digest {
        return Err(bad("the token stamps another digest"));
    }
    let gen_time = parse_generalized(tst[4].content)?;
    if let Some(n) = nonce {
        let found = tst[5..].iter().find(|e| e.tag == 0x02).map(|e| {
            e.content
                .iter()
                .skip_while(|b| **b == 0)
                .copied()
                .collect::<Vec<u8>>()
        });
        let want: Vec<u8> = n.iter().skip_while(|b| **b == 0).copied().collect();
        if found.as_deref() != Some(&want[..]) {
            return Err(bad("the token's nonce is not ours"));
        }
    }
    let md = p
        .attr(oids::MESSAGE_DIGEST)
        .ok_or_else(|| bad("no message digest"))?;
    if der::one(md)?.content != &Sha256::digest(p.content)[..] {
        return Err(bad("the token's digest doesn't match its TSTInfo"));
    }
    let cert = signer_cert(&p).ok_or_else(|| bad("the token carries no TSA certificate"))?;
    crate::verify::signature(cert, &p.signature_alg, &p.signed_attrs_set, p.signature)
        .map_err(|e| bad(&format!("the token's signature doesn't verify: {e}")))?;
    let tsa = x509_parser::parse_x509_certificate(cert)
        .ok()
        .and_then(|(_, c)| {
            c.subject()
                .iter_common_name()
                .next()
                .and_then(|n| n.as_str().ok().map(str::to_string))
        })
        .unwrap_or_default();
    Ok(TokenInfo {
        gen_time,
        policy,
        tsa,
    })
}

/// The certificate whose issuer and serial the SignerInfo names.
pub(crate) fn signer_cert<'a>(p: &cms::Parsed<'a>) -> Option<&'a [u8]> {
    p.certificates.iter().copied().find(|c| {
        x509_parser::parse_x509_certificate(c).is_ok_and(|(_, x)| {
            der::seq(&[
                x.tbs_certificate.issuer.as_raw(),
                &der::tlv(0x02, x.tbs_certificate.raw_serial()),
            ]) == p.issuer_and_serial
        })
    })
}

fn parse_generalized(s: &[u8]) -> Result<DateTime<Utc>, Error> {
    let s = std::str::from_utf8(s).map_err(|_| Error::Timestamp("bad time".into()))?;
    let core = s.trim_end_matches('Z');
    let (main, _frac) = core.split_once('.').unwrap_or((core, ""));
    chrono::NaiveDateTime::parse_from_str(main, "%Y%m%d%H%M%S")
        .map(|t| t.and_utc())
        .map_err(|_| Error::Timestamp(format!("bad time {s}")))
}

/// Why the local TSA refused a request (RFC 3161 PKIFailureInfo bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// badAlg (0): a digest algorithm the TSA doesn't take.
    BadAlg,
    /// badRequest (2) or badDataFormat (5).
    BadRequest,
    /// unacceptedPolicy (15).
    UnacceptedPolicy,
}

/// A request as the local TSA reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The `MessageImprint` element, copied into the token as it came.
    pub imprint: Vec<u8>,
    pub policy: Option<String>,
    pub nonce: Option<Vec<u8>>,
    pub cert_req: bool,
}

/// Read a `TimeStampReq`.
pub fn parse_request(req: &[u8]) -> Result<Request, Refusal> {
    let f = |_| Refusal::BadRequest;
    let parts = der::children(der::one(req).map_err(f)?.content).map_err(f)?;
    if parts.len() < 2 || parts[0].content != [1] || parts[1].tag != 0x30 {
        return Err(Refusal::BadRequest);
    }
    let imprint = der::children(parts[1].content).map_err(f)?;
    if imprint.len() != 2 || imprint[1].tag != 0x04 {
        return Err(Refusal::BadRequest);
    }
    let alg = der::children(imprint[0].content).map_err(f)?;
    let want = match der::oid_str(alg.first().ok_or(Refusal::BadRequest)?.content).as_str() {
        oids::SHA1 => 20, // signtool /td sha1 and older tools still ask with SHA-1
        oids::SHA256 => 32,
        oids::SHA384 => 48,
        oids::SHA512 => 64,
        _ => return Err(Refusal::BadAlg),
    };
    if imprint[1].content.len() != want {
        return Err(Refusal::BadRequest);
    }
    let mut out = Request {
        imprint: parts[1].raw.to_vec(),
        policy: None,
        nonce: None,
        cert_req: false,
    };
    for p in &parts[2..] {
        match p.tag {
            0x06 => out.policy = Some(der::oid_str(p.content)),
            0x02 if p.content.len() <= 32 => out.nonce = Some(p.content.to_vec()),
            0x01 => out.cert_req = p.content.first().is_some_and(|b| *b != 0),
            0xa0 => return Err(Refusal::BadRequest), // extensions: none understood
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(out)
}

/// The local TSA: its signer (certificate with the critical timeStamping EKU, and its chain) and
/// the policy it stamps under.
pub struct Authority {
    pub signer: Signer,
    pub policy: String,
}

impl Authority {
    /// Answer a request at `now`. A refused request still gets a (status 2) answer.
    pub fn respond(&self, req: &[u8], now: DateTime<Utc>) -> Vec<u8> {
        let r = match parse_request(req) {
            Ok(r) => r,
            Err(e) => return refusal(e),
        };
        if r.policy.as_deref().is_some_and(|p| p != self.policy) {
            return refusal(Refusal::UnacceptedPolicy);
        }
        match self.stamp(&r, now) {
            Ok(token) => der::seq(&[&der::seq(&[&der::int(0)]), &token]),
            Err(_) => refusal(Refusal::BadRequest),
        }
    }

    /// The time-stamp token for a request.
    pub fn stamp(&self, r: &Request, now: DateTime<Utc>) -> Result<Vec<u8>, Error> {
        if r.policy.as_deref().is_some_and(|p| p != self.policy) {
            return Err(Error::Timestamp("unaccepted policy".into()));
        }
        let mut serial = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut serial);
        let mut tst = vec![
            der::int(1),
            der::oid(&self.policy),
            r.imprint.clone(),
            der::int_bytes(&serial),
            der::generalized_time(now),
            // accuracy: one second
            der::seq(&[&der::int(1)]),
        ];
        if let Some(n) = &r.nonce {
            tst.push(der::tlv(0x02, n));
        }
        let refs: Vec<&[u8]> = tst.iter().map(Vec::as_slice).collect();
        let tst = der::seq(&refs);
        let encap = der::seq(&[&der::oid(oids::TST_INFO), &der::ctx(0, &der::octets(&tst))]);
        // ESSCertIDv2 with the default hash (SHA-256): certHash only.
        let cert_id = der::seq(&[&der::octets(&Sha256::digest(&self.signer.cert))]);
        let attrs = vec![
            cms::attribute(oids::SIGNING_TIME, vec![der::utc_time(now)]),
            cms::attribute(
                oids::SIGNING_CERTIFICATE_V2,
                vec![der::seq(&[&der::seq(&[&cert_id])])],
            ),
        ];
        let mut signed = cms::sign(&self.signer, 3, oids::TST_INFO, encap, &tst, attrs)?;
        if !r.cert_req {
            signed.drop_certificates();
        }
        Ok(signed.finish(vec![]))
    }
}

fn refusal(r: Refusal) -> Vec<u8> {
    let bit = match r {
        Refusal::BadAlg => 0,
        Refusal::BadRequest => 2,
        Refusal::UnacceptedPolicy => 15,
    };
    // BIT STRING with only bit `bit` set, trailing zero bits trimmed.
    let byte = bit / 8;
    let mut bits = vec![0u8; byte + 1];
    bits[byte] = 0x80 >> (bit % 8);
    let unused = 7 - (bit % 8) as u8;
    let mut content = vec![unused];
    content.extend(bits);
    der::seq(&[&der::seq(&[&der::int(2), &der::tlv(0x03, &content)])])
}
