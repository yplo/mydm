// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A throwaway chain for the tests: root, code-signing CA, a code-signing and a time-stamping
//! certificate; and the smallest files to sign.

#![allow(dead_code)]

use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256,
};

pub struct Chain {
    pub root: Vec<u8>,
    pub ca: Vec<u8>,
    pub signing: (Vec<u8>, Vec<u8>),
    pub tsa: (Vec<u8>, Vec<u8>),
}

fn params(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.distinguished_name
        .push(DnType::OrganizationName, "MyDM Test");
    p.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    p.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(365);
    p
}

pub fn chain(rsa_leaf: bool) -> Chain {
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut rp = params("Test Root");
    rp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    rp.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root = rp.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::new(rp, root_key);

    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut cp = params("Test Code Signing CA");
    cp.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    cp.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = cp.signed_by(&ca_key, &root_issuer).unwrap();
    let ca_issuer = Issuer::new(cp, ca_key);

    let leaf_key = || {
        if rsa_leaf {
            KeyPair::from_pkcs8_der_and_sign_algo(&rsa_pkcs8().as_slice().into(), &PKCS_RSA_SHA256)
                .unwrap()
        } else {
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
        }
    };
    let sk = leaf_key();
    let mut sp = params("Test Code Signing");
    sp.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    sp.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    let signing = sp.signed_by(&sk, &ca_issuer).unwrap();

    let tk = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut tp = params("Test Time Stamping");
    tp.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    // extendedKeyUsage, critical, timeStamping only (RFC 3161 §2.3)
    let mut eku = CustomExtension::from_oid_content(
        &[2, 5, 29, 37],
        vec![
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08,
        ],
    );
    eku.set_criticality(true);
    tp.custom_extensions = vec![eku];
    let tsa = tp.signed_by(&tk, &ca_issuer).unwrap();

    Chain {
        root: root.der().to_vec(),
        ca: ca.der().to_vec(),
        signing: (signing.der().to_vec(), sk.serialize_der()),
        tsa: (tsa.der().to_vec(), tk.serialize_der()),
    }
}

/// A 2048-bit RSA key (PKCS#8), made once per test run.
fn rsa_pkcs8() -> Vec<u8> {
    use rsa::pkcs8::EncodePrivateKey;
    let k = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    k.to_pkcs8_der().unwrap().as_bytes().to_vec()
}

pub fn pem(der: &[u8]) -> String {
    use std::fmt::Write;
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b = String::new();
    for c in der.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        b.push(T[(n >> 18) as usize & 63] as char);
        b.push(T[(n >> 12) as usize & 63] as char);
        b.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        b.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for l in b.as_bytes().chunks(64) {
        writeln!(out, "{}", std::str::from_utf8(l).unwrap()).unwrap();
    }
    out + "-----END CERTIFICATE-----\n"
}

pub use mdm_codesign::testing::tiny_exe;
