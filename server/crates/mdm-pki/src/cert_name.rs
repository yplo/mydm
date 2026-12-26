// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a certificate is called, read from the certificate itself
//! (docs/design/built-in-certificate-authority.md, "Certificate names"): its common name, else its
//! first subject alternative name, its organization, or the start of its SHA-256.

use crate::{sha256_hex, PkiError};
use x509_parser::prelude::*;

/// Longest name in a trust store setting (`desktop.ca_certificates@1`).
const MAX_SETTING_NAME: usize = 64;
/// Longest name shown to people.
const MAX_NAME: usize = 200;

/// What the console shows about a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFacts {
    pub name: String,
    pub subject: String,
    pub issuer: String,
    pub sha256: String,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub is_ca: bool,
    /// Its issuer is itself and it is signed with its own key: a root. `false` also where the
    /// signature is of a kind that can't be checked here.
    pub self_signed: bool,
}

/// Reads one DER certificate; anything after it is an error.
pub fn facts(der: &[u8]) -> Result<CertFacts, PkiError> {
    let c = parse(der)?;
    let sha256 = sha256_hex(der);
    Ok(CertFacts {
        name: candidates(&c)
            .into_iter()
            .next()
            .unwrap_or_else(|| fallback(&sha256)),
        subject: c.subject().to_string(),
        issuer: c.issuer().to_string(),
        not_before: c.validity().not_before.timestamp(),
        not_after: c.validity().not_after.timestamp(),
        is_ca: c.is_ca(),
        self_signed: c.subject().as_raw() == c.issuer().as_raw()
            && c.verify_signature(None).is_ok(),
        sha256,
    })
}

/// The certificate's name in the characters every agent accepts in a trust store setting
/// (`[A-Za-z0-9 ._()-]`, at most 64). A candidate with no letter or digit left (a common name in
/// another script) gives way to the next one.
pub fn setting_name(der: &[u8]) -> Result<String, PkiError> {
    let c = parse(der)?;
    Ok(candidates(&c)
        .iter()
        .map(|n| plain(n))
        .find(|n| n.chars().any(|c| c.is_ascii_alphanumeric()))
        .unwrap_or_else(|| fallback(&sha256_hex(der))))
}

/// `setting_name` with the start of the SHA-256, for certificates that share a name.
pub fn numbered_setting_name(der: &[u8]) -> Result<String, PkiError> {
    let tail = hash_tail(der);
    let name = setting_name(der)?;
    // Plain names are ASCII, so cutting by bytes is safe.
    let head = name[..name.len().min(MAX_SETTING_NAME - tail.len())].trim_end();
    Ok(format!("{head}{tail}"))
}

/// ` (3fa9c1d2)`: what [`numbered_setting_name`] ends with.
pub fn hash_tail(der: &[u8]) -> String {
    format!(" ({})", &sha256_hex(der)[..8])
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>, PkiError> {
    match parse_x509_certificate(der) {
        Ok(([], c)) => Ok(c),
        Ok(_) => Err(PkiError::Parse("data after the certificate".into())),
        Err(e) => Err(PkiError::Parse(e.to_string())),
    }
}

fn fallback(sha256: &str) -> String {
    format!("Certificate {}", &sha256[..8])
}

fn candidates(c: &X509Certificate<'_>) -> Vec<String> {
    let mut out: Vec<String> = c.subject().iter_common_name().filter_map(text).collect();
    if let Ok(Some(san)) = c.subject_alternative_name() {
        out.extend(san.value.general_names.iter().filter_map(|n| match n {
            GeneralName::DNSName(s) | GeneralName::RFC822Name(s) | GeneralName::URI(s) => {
                Some(s.to_string())
            }
            _ => None,
        }));
    }
    out.extend(c.subject().iter_organization().filter_map(text));
    out.iter()
        .map(|n| shown(n))
        .filter(|n| !n.is_empty())
        .collect()
}

/// An attribute's text, also in the encodings old CAs used.
fn text(a: &AttributeTypeAndValue<'_>) -> Option<String> {
    if let Ok(s) = a.as_str() {
        return Some(s.to_owned());
    }
    let v = a.attr_value();
    match v.tag().0 {
        // BMPString: UTF-16, big-endian.
        30 => {
            let units: Vec<u16> = v
                .data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_be_bytes(*b))
                .collect();
            String::from_utf16(&units).ok()
        }
        // TeletexString: Latin-1 in practice.
        20 => Some(v.data.iter().map(|b| *b as char).collect()),
        _ => None,
    }
}

/// One line without control or direction characters, which could make a name read as another.
fn shown(s: &str) -> String {
    let s: String = s
        .chars()
        .filter(|c| {
            !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    s.chars().take(MAX_NAME).collect()
}

fn plain(s: &str) -> String {
    let s: String = s
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\u{2018}' | '\u{2019}'))
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._()-".contains(c) {
                c
            } else {
                ' '
            }
        })
        .collect();
    let mut s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    s.truncate(MAX_SETTING_NAME);
    s.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DnType, DnValue, KeyPair};

    fn cert(names: Vec<(DnType, DnValue)>, sans: &[&str]) -> Vec<u8> {
        let mut p =
            CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        for (t, v) in names {
            p.distinguished_name.push(t, v);
        }
        let key = KeyPair::generate().unwrap();
        p.self_signed(&key).unwrap().der().to_vec()
    }
    fn utf8(s: &str) -> DnValue {
        DnValue::Utf8String(s.into())
    }

    #[test]
    fn the_common_name_goes_first_then_san_organization_and_hash() {
        let cn = cert(
            vec![
                (DnType::OrganizationName, utf8("Example Org")),
                (DnType::CommonName, utf8("Let's Encrypt R3")),
            ],
            &["ca.example.com"],
        );
        assert_eq!(facts(&cn).unwrap().name, "Let's Encrypt R3");
        assert_eq!(setting_name(&cn).unwrap(), "Lets Encrypt R3");
        let org = vec![(DnType::OrganizationName, utf8("Example Org"))];
        assert_eq!(
            facts(&cert(org.clone(), &["ca.example.com"])).unwrap().name,
            "ca.example.com"
        );
        assert_eq!(facts(&cert(org, &[])).unwrap().name, "Example Org");
        let none = cert(vec![], &[]);
        let f = facts(&none).unwrap();
        assert_eq!(f.name, format!("Certificate {}", &f.sha256[..8]));
        assert_eq!(setting_name(&none).unwrap(), f.name);
        // An empty common name is none.
        let blank = cert(vec![(DnType::CommonName, utf8("  "))], &["b.example.com"]);
        assert_eq!(facts(&blank).unwrap().name, "b.example.com");
    }

    #[test]
    fn names_in_other_scripts_and_encodings() {
        let jp = cert(
            vec![
                (DnType::CommonName, utf8("社内認証局")),
                (DnType::OrganizationName, utf8("Example KK")),
            ],
            &[],
        );
        assert_eq!(facts(&jp).unwrap().name, "社内認証局");
        assert_eq!(setting_name(&jp).unwrap(), "Example KK");
        let bmp = DnValue::BmpString("Büro CA".try_into().unwrap());
        let bmp = cert(vec![(DnType::CommonName, bmp)], &[]);
        assert_eq!(facts(&bmp).unwrap().name, "Büro CA");
        assert_eq!(setting_name(&bmp).unwrap(), "B ro CA");
        let trick = cert(vec![(DnType::CommonName, utf8("A\u{202e}B\nC"))], &[]);
        assert_eq!(facts(&trick).unwrap().name, "AB C");
    }

    #[test]
    fn long_and_shared_names_stay_within_the_schema() {
        let der = cert(vec![(DnType::CommonName, utf8(&"x".repeat(90)))], &[]);
        assert_eq!(setting_name(&der).unwrap().len(), 64);
        let n = numbered_setting_name(&der).unwrap();
        assert_eq!(n.len(), 64);
        assert!(n.ends_with(&hash_tail(&der)));
        assert!(facts(b"nonsense").is_err());
        let mut more = der.clone();
        more.push(0);
        assert!(facts(&more).is_err());
    }
}
