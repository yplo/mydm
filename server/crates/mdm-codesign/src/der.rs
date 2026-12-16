// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The little DER this crate writes and reads: definite lengths only, no BER.

use crate::Error;

/// One element: tag, definite length, content.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let len = n.to_be_bytes();
        let skip = len.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (len.len() - skip) as u8);
        out.extend_from_slice(&len[skip..]);
    }
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// A SET OF: DER sorts the encoded elements.
pub fn set_of(mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort();
    tlv(0x31, &items.concat())
}

/// `[n]` context tag, constructed (EXPLICIT, or IMPLICIT of a constructed type).
pub fn ctx(n: u8, content: &[u8]) -> Vec<u8> {
    tlv(0xa0 | n, content)
}

pub fn octets(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn boolean(v: bool) -> Vec<u8> {
    vec![0x01, 0x01, if v { 0xff } else { 0x00 }]
}

pub fn int(v: u64) -> Vec<u8> {
    int_bytes(&v.to_be_bytes())
}

/// A non-negative INTEGER from big-endian bytes (leading zeros dropped, one added when the top
/// bit is set).
pub fn int_bytes(be: &[u8]) -> Vec<u8> {
    let skip = be
        .iter()
        .take_while(|b| **b == 0)
        .count()
        .min(be.len().saturating_sub(1));
    let mut v = be[skip..].to_vec();
    if v.is_empty() {
        v.push(0);
    }
    if v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    tlv(0x02, &v)
}

/// An OBJECT IDENTIFIER from its dotted form. Arcs up to 128 bits (UUID arcs under 2.25).
pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u128> = dotted
        .split('.')
        .map(|a| a.parse().expect("OID arcs are numbers"))
        .collect();
    assert!(arcs.len() >= 2, "an OID has two arcs at least");
    let mut body = vec![];
    let mut push = |mut v: u128| {
        let mut tmp = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        tmp.reverse();
        body.extend(tmp);
    };
    push(arcs[0] * 40 + arcs[1]);
    for a in &arcs[2..] {
        push(*a);
    }
    tlv(0x06, &body)
}

/// UTF-16BE BMPString (SpcString unicode, used IMPLICIT so the caller picks the tag).
pub fn bmp(tag: u8, s: &str) -> Vec<u8> {
    let b: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
    tlv(tag, &b)
}

pub fn utc_time(t: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    tlv(0x17, t.format("%y%m%d%H%M%SZ").to_string().as_bytes())
}

pub fn generalized_time(t: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    tlv(0x18, t.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
}

/// `AlgorithmIdentifier` with NULL parameters (digests, rsaEncryption).
pub fn alg_null(oid_dotted: &str) -> Vec<u8> {
    seq(&[&oid(oid_dotted), &null()])
}

/// One parsed element.
#[derive(Debug, Clone, Copy)]
pub struct El<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    /// The whole element, tag and length included.
    pub raw: &'a [u8],
}

/// Read one element from the start of `buf`; returns it and what follows.
pub fn read(buf: &[u8]) -> Result<(El<'_>, &[u8]), Error> {
    let bad = || Error::Malformed("truncated or invalid DER".into());
    let tag = *buf.first().ok_or_else(bad)?;
    if tag & 0x1f == 0x1f {
        return Err(Error::Malformed(
            "multi-byte DER tags are not supported".into(),
        ));
    }
    let l0 = *buf.get(1).ok_or_else(bad)?;
    let (len, hdr) = if l0 < 0x80 {
        (l0 as usize, 2)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 8 {
            return Err(bad());
        }
        let mut len = 0usize;
        for i in 0..n {
            len = len
                .checked_mul(256)
                .ok_or_else(bad)?
                .checked_add(*buf.get(2 + i).ok_or_else(bad)? as usize)
                .ok_or_else(bad)?;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len).ok_or_else(bad)?;
    if end > buf.len() {
        return Err(bad());
    }
    Ok((
        El {
            tag,
            content: &buf[hdr..end],
            raw: &buf[..end],
        },
        &buf[end..],
    ))
}

/// The elements inside a constructed element's content.
pub fn children(mut content: &[u8]) -> Result<Vec<El<'_>>, Error> {
    let mut out = vec![];
    while !content.is_empty() {
        let (el, rest) = read(content)?;
        out.push(el);
        content = rest;
    }
    Ok(out)
}

/// Read exactly one element (nothing may follow).
pub fn one(buf: &[u8]) -> Result<El<'_>, Error> {
    let (el, rest) = read(buf)?;
    if !rest.is_empty() {
        return Err(Error::Malformed("trailing bytes after DER".into()));
    }
    Ok(el)
}

/// Dotted form of an OID element's content.
pub fn oid_str(content: &[u8]) -> String {
    let mut arcs: Vec<u128> = vec![];
    let mut v: u128 = 0;
    for b in content {
        v = (v << 7) | (b & 0x7f) as u128;
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let (a, b) = if v < 40 {
                    (0, v)
                } else if v < 80 {
                    (1, v - 40)
                } else {
                    (2, v - 80)
                };
                arcs.push(a);
                arcs.push(b);
            } else {
                arcs.push(v);
            }
            v = 0;
        }
    }
    arcs.iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oids_round_trip() {
        for o in [
            "1.2.840.113549.1.7.2",
            "1.3.6.1.4.1.311.2.1.4",
            "2.16.840.1.101.3.4.2.1",
            "2.25.329800735698586629295641978511506172918",
        ] {
            let e = oid(o);
            assert_eq!(oid_str(one(&e).unwrap().content), o);
        }
        assert_eq!(
            oid("1.2.840.113549"),
            [6, 6, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d]
        );
    }

    #[test]
    fn integers_and_lengths() {
        assert_eq!(int(0), [2, 1, 0]);
        assert_eq!(int(128), [2, 2, 0, 128]);
        assert_eq!(int(1), [2, 1, 1]);
        let big = vec![7u8; 300];
        let e = octets(&big);
        assert_eq!(&e[..4], &[4, 0x82, 1, 44]);
        assert_eq!(one(&e).unwrap().content, &big[..]);
        assert!(read(&[0x30, 0x05, 1]).is_err());
    }
}
