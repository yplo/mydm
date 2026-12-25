// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! CA files in the formats other tools use (docs/design/root-ca-rotation.md, "Build spec: CA files as
//! PEM, DER and PKCS#12"): reading certificates and root CAs with their key from PEM, CER/DER and
//! P12/PFX files, and writing a root CA's key as PEM or P12.
//!
//! [`certificates`] never returns a private key, whatever the file holds, so what it gives may be
//! sent to the server. [`root_ca`] is for the tab that puts the key in a recovery kit.

use crate::ca::{pem, pem_to_der, KeyType, RootCaFile};
use anyhow::{bail, Context, Result};
use p12_keystore::{
    Certificate, KeyStore, KeyStoreEntry, Pkcs12Archive, PrivateKey, PrivateKeyChain,
};
use p256::pkcs8::DecodePrivateKey;
use serde::Serialize;
use x509_parser::prelude::X509Certificate;

/// What the error says when a P12 file was read without a password, for the page to ask for one.
pub const PASSWORD_NEEDED: &str = "password needed";
/// The largest file read: a bundle of certificates is a few kB.
const MAX_FILE: usize = 1 << 20;
/// PBKDF2 rounds for the P12 files written here.
const P12_ROUNDS: u32 = 200_000;

/// A certificate read from a file.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CertInfo {
    pub certificate_pem: String,
    pub sha256: String,
    pub subject: String,
    pub is_ca: bool,
    /// Subject and issuer are the same name and the key signed its own certificate's name: a root.
    pub is_root: bool,
}

struct Contents {
    /// DER, in the file's order.
    certs: Vec<Vec<u8>>,
    /// PKCS#8, DER.
    keys: Vec<Vec<u8>>,
}

/// The certificates in a PEM, CER, DER or P12 file, in its order. A private key in it is left out.
pub fn certificates(file: &[u8], password: Option<&str>) -> Result<Vec<CertInfo>> {
    let c = read(file, password)?;
    if c.certs.is_empty() {
        bail!("there is no certificate in this file");
    }
    c.certs.iter().map(|d| info(d)).collect()
}

/// A root CA with its private key from a P12 file, or from a PEM file that holds both.
pub fn root_ca(file: &[u8], password: Option<&str>) -> Result<(RootCaFile, KeyType)> {
    let c = read(file, password)?;
    if c.keys.is_empty() {
        bail!("there is no private key in this file: use a P12 file, or a PEM file with the certificate and the key");
    }
    let roots: Vec<&Vec<u8>> = c
        .certs
        .iter()
        .filter(|d| info(d).is_ok_and(|i| i.is_root))
        .collect();
    if roots.is_empty() {
        bail!("there is no root CA certificate in this file");
    }
    let mut last = None;
    for cert in roots {
        for key in &c.keys {
            let root = RootCaFile {
                certificate_pem: pem("CERTIFICATE", cert),
                sha256: crate::ca::sha256_hex(cert),
                key: crate::b64(key),
                cross_certificate_pem: None,
            };
            match crate::ca::check_root(&root) {
                Ok(t) => return Ok((root, t)),
                Err(e) => last = Some(e),
            }
        }
    }
    Err(last.context("no root CA")?)
}

/// A root CA's private key as PEM (PKCS#8). Secret.
pub fn key_pem(root: &RootCaFile) -> Result<String> {
    crate::ca::check_key(root)?;
    let key = crate::unb64(&root.key).context("bad key in the root CA file")?;
    Ok(pem("PRIVATE KEY", &key))
}

/// A root CA's certificate and key as a P12 file (AES-256, SHA-256) for `password`, which follows
/// the kit's rule for passphrases.
pub fn p12(root: &RootCaFile, password: &str) -> Result<Vec<u8>> {
    if !crate::kit::passphrase_ok(password) {
        bail!(
            "the password needs at least {} characters",
            crate::kit::MIN_PASSPHRASE
        );
    }
    crate::ca::check_key(root)?;
    let der = pem_to_der(&root.certificate_pem)?;
    let key = crate::unb64(&root.key).context("bad key in the root CA file")?;
    let id = hex::decode(&root.sha256).context("bad hash in the root CA file")?;
    let name = info(&der)?.subject;
    let chain = PrivateKeyChain::new(
        id,
        PrivateKey::from_der(&key)?,
        [Certificate::from_der(&der)?],
    );
    let mut store = KeyStore::new();
    store.add_entry(&name, KeyStoreEntry::PrivateKeyChain(chain));
    Ok(store
        .writer(password)
        .encryption_iterations(P12_ROUNDS)
        .mac_iterations(P12_ROUNDS)
        .write()?)
}

fn parse(der: &[u8]) -> Option<X509Certificate<'_>> {
    match x509_parser::parse_x509_certificate(der) {
        Ok(([], c)) => Some(c),
        _ => None,
    }
}

fn info(der: &[u8]) -> Result<CertInfo> {
    let c = parse(der).context("a certificate in this file can't be read")?;
    Ok(CertInfo {
        certificate_pem: pem("CERTIFICATE", der),
        sha256: crate::ca::sha256_hex(der),
        subject: c.subject().to_string(),
        is_ca: c.is_ca(),
        is_root: c.is_ca() && c.subject().as_raw() == c.issuer().as_raw() && own_issuer(&c),
    })
}

/// Whether a certificate names its own key as its issuer's: tells a root from a cross-signed
/// certificate, which has the same subject and issuer too. (The server checks the signature.)
fn own_issuer(c: &X509Certificate<'_>) -> bool {
    use x509_parser::extensions::ParsedExtension as E;
    let (mut own, mut issuer) = (None, None);
    for e in c.extensions() {
        match e.parsed_extension() {
            E::SubjectKeyIdentifier(k) => own = Some(k.0),
            E::AuthorityKeyIdentifier(a) => issuer = a.key_identifier.as_ref().map(|k| k.0),
            _ => {}
        }
    }
    issuer.is_none() || issuer == own
}

fn read(file: &[u8], password: Option<&str>) -> Result<Contents> {
    if file.len() > MAX_FILE {
        bail!("this file is too large for a certificate");
    }
    if let Some(text) = std::str::from_utf8(file)
        .ok()
        .filter(|t| t.contains("-----BEGIN "))
    {
        return read_pem(text);
    }
    if parse(file).is_some() {
        return Ok(Contents {
            certs: vec![file.to_vec()],
            keys: vec![],
        });
    }
    // PFX ::= SEQUENCE { version INTEGER (3), … }
    if !is_pfx(file) {
        bail!("not a certificate file: PEM, CER, DER and P12 files can be read");
    }
    let Some(password) = password else {
        bail!(PASSWORD_NEEDED);
    };
    let a = Pkcs12Archive::from_pkcs12(file, password)
        .map_err(|_| anyhow::anyhow!("wrong password, or a damaged P12 file"))?;
    Ok(Contents {
        certs: a.certs.iter().map(|c| c.cert.as_der().to_vec()).collect(),
        keys: a.keys.iter().map(|k| k.key.as_der().to_vec()).collect(),
    })
}

fn is_pfx(file: &[u8]) -> bool {
    let body = match file {
        [0x30, n, rest @ ..] if *n < 0x80 => rest,
        [0x30, 0x80, rest @ ..] => rest,
        [0x30, n, rest @ ..] => rest.get((*n & 0x7f) as usize..).unwrap_or_default(),
        _ => return false,
    };
    body.starts_with(&[2, 1, 3])
}

fn read_pem(text: &str) -> Result<Contents> {
    let mut out = Contents {
        certs: vec![],
        keys: vec![],
    };
    let mut rest = text;
    while let Some(i) = rest.find("-----BEGIN ") {
        rest = &rest[i + "-----BEGIN ".len()..];
        let label = rest.split("-----").next().unwrap_or_default().to_owned();
        let end = rest
            .find(&format!("-----END {label}-----"))
            .with_context(|| format!("the {label} in this file is cut off"))?;
        let body = &rest[label.len() + 5..end];
        rest = &rest[end..];
        if body.contains("ENCRYPTED") || label == "ENCRYPTED PRIVATE KEY" {
            bail!("the private key in this PEM file is encrypted: use a P12 file instead");
        }
        let der = || {
            crate::ca::base64_decode(body)
                .with_context(|| format!("the {label} in this file can't be read"))
        };
        match label.as_str() {
            "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => out.certs.push(der()?),
            "PRIVATE KEY" => out.keys.push(der()?),
            "EC PRIVATE KEY" => out.keys.push(ec_to_pkcs8(&der()?)?),
            "RSA PRIVATE KEY" => out.keys.push(rsa_to_pkcs8(&der()?)?),
            _ => {}
        }
    }
    Ok(out)
}

/// SEC 1 (`openssl ecparam -genkey`) to PKCS#8.
fn ec_to_pkcs8(der: &[u8]) -> Result<Vec<u8>> {
    use p256::pkcs8::EncodePrivateKey;
    if let Ok(k) = p256::SecretKey::from_sec1_der(der) {
        return Ok(k.to_pkcs8_der()?.as_bytes().to_vec());
    }
    let k = p384::SecretKey::from_sec1_der(der)
        .map_err(|_| anyhow::anyhow!("the private key must be ECDSA P-256 or P-384, or RSA"))?;
    Ok(k.to_pkcs8_der()?.as_bytes().to_vec())
}

/// PKCS#1 (`openssl genrsa -traditional`) to PKCS#8.
fn rsa_to_pkcs8(der: &[u8]) -> Result<Vec<u8>> {
    use p256::pkcs8::EncodePrivateKey;
    use rsa::pkcs1::DecodeRsaPrivateKey;
    let k = rsa::RsaPrivateKey::from_pkcs1_der(der).context("the RSA key can't be read")?;
    Ok(k.to_pkcs8_der()?.as_bytes().to_vec())
}

/// Whether PKCS#8 bytes are an RSA key of at least 4096 bits, the size MyDM's RSA chain needs.
pub(crate) fn rsa_bits(pkcs8: &[u8]) -> Option<usize> {
    use rsa::traits::PublicKeyParts;
    rsa::RsaPrivateKey::from_pkcs8_der(pkcs8)
        .ok()
        .map(|k| k.size() * 8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::{new_root_for, next_root_ca, sign_intermediate};

    const PASS: &str = "a long enough password";

    fn root(t: KeyType) -> RootCaFile {
        new_root_for("Export Root CA", Some("Example Corp"), Some("SG"), t, 20).unwrap()
    }

    #[test]
    fn a_root_survives_p12_and_pem() {
        for t in [KeyType::EcdsaP256, KeyType::EcdsaP384, KeyType::Rsa4096] {
            let r = root(t);
            let file = p12(&r, PASS).unwrap();
            assert_eq!(root_ca(&file, Some(PASS)).unwrap(), (r.clone(), t));
            assert_eq!(certificates(&file, Some(PASS)).unwrap()[0].sha256, r.sha256);
            // Certificate and key in one PEM file, in either order.
            let key = key_pem(&r).unwrap();
            assert!(key.starts_with("-----BEGIN PRIVATE KEY-----\n"));
            for text in [
                format!("{}{key}", r.certificate_pem),
                format!("{key}\r\n{}", r.certificate_pem.replace('\n', "\r\n")),
            ] {
                assert_eq!(root_ca(text.as_bytes(), None).unwrap().0, r);
            }
            // What comes back signs: the server takes an intermediate from it.
            let back = root_ca(&file, Some(PASS)).unwrap().0;
            let (_, csr) = mdm_pki::new_intermediate_csr(mdm_pki::CaRole::Edge, "t").unwrap();
            let int = sign_intermediate(&back, &pem("CERTIFICATE REQUEST", &csr), 5).unwrap();
            assert!(mdm_pki::signed_by(
                &pem_to_der(&int).unwrap(),
                &pem_to_der(&r.certificate_pem).unwrap()
            ));
        }
    }

    #[test]
    fn certificates_never_carry_the_key() {
        let r = root(KeyType::EcdsaP384);
        let secret = key_pem(&r).unwrap();
        let body: String = secret.lines().skip(1).take(1).collect();
        let files = [
            (p12(&r, PASS).unwrap(), Some(PASS)),
            (format!("{secret}{}", r.certificate_pem).into_bytes(), None),
            (pem_to_der(&r.certificate_pem).unwrap(), None),
        ];
        for (file, pass) in files {
            let out = serde_json::to_string(&certificates(&file, pass).unwrap()).unwrap();
            assert!(out.contains(&r.sha256));
            assert!(!out.contains("PRIVATE KEY") && !out.contains(&r.key) && !out.contains(&body));
        }
    }

    #[test]
    fn tells_roots_from_cross_signed_and_intermediates() {
        let old = root(KeyType::EcdsaP384);
        let next = next_root_ca(&old, 20).unwrap();
        let (_, csr) = mdm_pki::new_intermediate_csr(mdm_pki::CaRole::ServerTls, "t").unwrap();
        let int = sign_intermediate(&next, &pem("CERTIFICATE REQUEST", &csr), 5).unwrap();
        let chain = format!(
            "{int}{}{}",
            next.cross_certificate_pem.as_deref().unwrap(),
            next.certificate_pem
        );
        let c = certificates(chain.as_bytes(), None).unwrap();
        assert_eq!(
            c.iter().map(|c| (c.is_ca, c.is_root)).collect::<Vec<_>>(),
            [(true, false), (true, false), (true, true)]
        );
        // A key beside the whole chain finds its own root.
        let all = format!("{chain}{}{}", old.certificate_pem, key_pem(&next).unwrap());
        assert_eq!(root_ca(all.as_bytes(), None).unwrap().0.sha256, next.sha256);
    }

    #[test]
    fn refuses_what_cannot_be_used() {
        let r = root(KeyType::EcdsaP384);
        let file = p12(&r, PASS).unwrap();
        let e = |x: Result<_>| x.map(|_: Vec<CertInfo>| ()).unwrap_err().to_string();
        assert_eq!(e(certificates(&file, None)), PASSWORD_NEEDED);
        assert!(e(certificates(&file, Some("wrong"))).contains("wrong password"));
        assert!(e(certificates(b"hello", None)).contains("not a certificate file"));
        assert!(e(certificates(&[], None)).contains("not a certificate file"));
        assert!(e(certificates(&vec![b' '; MAX_FILE + 1], None)).contains("too large"));
        assert!(e(certificates(key_pem(&r).unwrap().as_bytes(), None)).contains("no certificate"));
        assert!(p12(&r, "short").is_err());
        // Certificate only, another root's key, an encrypted key.
        let er = |t: String| root_ca(t.as_bytes(), None).unwrap_err().to_string();
        assert!(er(r.certificate_pem.clone()).contains("no private key"));
        let other = key_pem(&root(KeyType::EcdsaP384)).unwrap();
        assert!(er(format!("{}{other}", r.certificate_pem)).contains("not the one"));
        assert!(er(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAA==\n-----END ENCRYPTED PRIVATE KEY-----"
                .into()
        )
        .contains("encrypted"));
        assert!(er("-----BEGIN PRIVATE KEY-----\nAA".into()).contains("cut off"));
        // An intermediate with its key is not a root.
        let (key, csr) = mdm_pki::new_intermediate_csr(mdm_pki::CaRole::Edge, "t").unwrap();
        let int = sign_intermediate(&r, &pem("CERTIFICATE REQUEST", &csr), 5).unwrap();
        assert!(er(format!("{int}{}", pem("PRIVATE KEY", &key))).contains("no root CA"));
    }

    /// Files made by OpenSSL (tests/fixtures/make.sh): modern and legacy P12, SEC 1 and PKCS#1 keys.
    #[test]
    fn reads_openssl_files() {
        let f = |n: &str| {
            std::fs::read(format!("{}/tests/fixtures/{n}", env!("CARGO_MANIFEST_DIR"))).unwrap()
        };
        let want = certificates(&f("root.der"), None).unwrap()[0]
            .sha256
            .clone();
        for (n, pass) in [
            ("root.p12", Some("fixture")),
            ("root-legacy.p12", Some("fixture")),
            ("root-sec1.pem", None),
        ] {
            let (r, t) = root_ca(&f(n), pass).unwrap_or_else(|e| panic!("{n}: {e}"));
            assert_eq!((&r.sha256, t), (&want, KeyType::EcdsaP384), "{n}");
            // A root made elsewhere signs here, and can be followed.
            let (_, csr) = mdm_pki::new_intermediate_csr(mdm_pki::CaRole::Edge, "t").unwrap();
            let int = sign_intermediate(&r, &pem("CERTIFICATE REQUEST", &csr), 5).unwrap();
            let cert = pem_to_der(&r.certificate_pem).unwrap();
            assert!(mdm_pki::signed_by(&pem_to_der(&int).unwrap(), &cert));
            let next = next_root_ca(&r, 20).unwrap();
            let cross = pem_to_der(next.cross_certificate_pem.as_deref().unwrap()).unwrap();
            let next = pem_to_der(&next.certificate_pem).unwrap();
            mdm_pki::check_next_root(&next, Some(&cross), &cert).unwrap();
        }
        let (_, t) = root_ca(&f("rsa-pkcs1.pem"), None).unwrap();
        assert_eq!(t, KeyType::Rsa4096);
        // RSA 2048 is too small for the server's RSA chain.
        let e = root_ca(&f("rsa2048.pem"), None).unwrap_err().to_string();
        assert!(e.contains("4096"), "{e}");
    }

    /// A server's P12 with its chain, AES and RC2/3DES: every certificate, in any order, and no key.
    #[test]
    fn reads_the_chain_of_a_p12() {
        for n in ["chain.p12", "chain-legacy.p12"] {
            let file = std::fs::read(format!("{}/tests/fixtures/{n}", env!("CARGO_MANIFEST_DIR")))
                .unwrap();
            let certs = certificates(&file, Some("fixture")).unwrap();
            let mut got: Vec<_> = certs
                .iter()
                .map(|c| (c.subject.as_str(), c.is_ca, c.is_root))
                .collect();
            got.sort_unstable();
            assert_eq!(
                got,
                [
                    ("O=Example Corp, CN=Fixture Issuing CA", true, false),
                    ("O=Example Corp, CN=Fixture Root CA", true, true),
                    ("O=Example Corp, CN=server.example.org", false, false),
                ],
                "{n}"
            );
            assert!(!serde_json::to_string(&certs).unwrap().contains("PRIVATE"));
            assert_eq!(
                certificates(&file, None).unwrap_err().to_string(),
                PASSWORD_NEEDED
            );
        }
    }

    /// Our P12 opens in OpenSSL, where it is installed.
    #[test]
    fn openssl_reads_our_p12() {
        let r = root(KeyType::EcdsaP384);
        let path = std::env::temp_dir().join(format!("mydm-{}.p12", &r.sha256[..12]));
        std::fs::write(&path, p12(&r, PASS).unwrap()).unwrap();
        let out = std::process::Command::new("openssl")
            .args([
                "pkcs12",
                "-nodes",
                "-passin",
                &format!("pass:{PASS}"),
                "-in",
            ])
            .arg(&path)
            .output();
        std::fs::remove_file(&path).unwrap();
        let Ok(out) = out else {
            eprintln!("no openssl here: skipped");
            return;
        };
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(root_ca(text.as_bytes(), None).unwrap().0, r);
    }
}
