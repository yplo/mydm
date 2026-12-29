// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Reading who signed a file: only a signature that covers the file names anyone.

mod common;

use mdm_codesign::publisher::{Publisher, SignedBy};
use mdm_codesign::{Options, Signer};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use std::path::{Path, PathBuf};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mdm-publisher-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

fn params(org: &str, country: &str, code_signing: bool) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CountryName, country);
    p.distinguished_name.push(DnType::OrganizationName, org);
    p.distinguished_name
        .push(DnType::CommonName, format!("{org} signing"));
    if code_signing {
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    }
    p
}

fn key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

/// A signer whose certificate a throwaway authority `ca` made.
fn signer(org: &str, country: &str, ca: &str, code_signing: bool) -> Signer {
    let ca_key = key();
    let mut cp = params(ca, "US", false);
    cp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = cp.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(cp, ca_key);
    let k = key();
    let cert = params(org, country, code_signing)
        .signed_by(&k, &issuer)
        .unwrap();
    Signer::new(
        cert.der().to_vec(),
        vec![ca_cert.der().to_vec()],
        &k.serialize_der(),
    )
    .unwrap()
}

fn sign(s: &Signer, input: &Path, name: &str) -> PathBuf {
    let out = tmp(name);
    mdm_codesign::prepare(input, s, &Options::default())
        .unwrap()
        .write(input, &out, None)
        .unwrap();
    out
}

fn exe(name: &str, payload: &[u8]) -> PathBuf {
    let p = tmp(name);
    std::fs::write(&p, common::tiny_exe(payload)).unwrap();
    p
}

fn msi(name: &str) -> PathBuf {
    use std::io::Write;
    let p = tmp(name);
    let mut c = cfb::create(&p).unwrap();
    c.create_storage("/inner").unwrap();
    for (n, b) in [("/a", 100usize), ("/inner/b", 9000)] {
        let mut s = c.create_stream(n).unwrap();
        s.write_all(&vec![0x5a; b]).unwrap();
        s.flush().unwrap();
    }
    c.flush().unwrap();
    p
}

fn signed(p: &Path) -> SignedBy {
    match Publisher::of_file(p) {
        Publisher::Signed(by) => by,
        other => panic!("{other:?}"),
    }
}

fn refused(p: &Path, why: &str) {
    match Publisher::of_file(p) {
        Publisher::Unverified { reason } => assert!(reason.contains(why), "{reason}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn names_the_signer_of_an_exe_and_an_msi() {
    let s = signer("Example, Inc.", "US", "Some CA", true);
    for (input, out) in [
        (exe("in.exe", b"payload"), "signed.exe"),
        (msi("in.msi"), "signed.msi"),
    ] {
        assert_eq!(Publisher::of_file(&input), Publisher::Unsigned);
        let by = signed(&sign(&s, &input, out));
        assert_eq!(by.name, "Example, Inc.");
        assert_eq!(by.country.as_deref(), Some("US"));
        assert_eq!(by.issuer, "Some CA");
        assert_eq!(by.key_sha256.len(), 64);
        assert!(!by.self_signed);
    }
}

#[test]
fn rsa_signatures_are_checked() {
    let c = common::chain(true);
    let s = Signer::new(c.signing.0.clone(), vec![c.ca.clone()], &c.signing.1).unwrap();
    let by = signed(&sign(&s, &exe("rsa.exe", b"x"), "rsa-signed.exe"));
    assert_eq!(
        (by.name.as_str(), by.issuer.as_str()),
        ("MyDM Test", "MyDM Test")
    );
}

#[test]
fn a_new_certificate_of_the_same_company_is_the_same_publisher() {
    let file = exe("renew.exe", b"app");
    let of = |org: &str, ca: &str, out: &str| {
        Publisher::of_file(&sign(&signer(org, "US", ca, true), &file, out))
    };
    let old = of("Example, Inc.", "Some CA", "renew-1.exe");
    let renewed = of("Example, Inc.", "Some CA", "renew-2.exe");
    assert_ne!(old, renewed);
    assert_eq!(renewed.changed_since(&old, "1.0"), None);
    let other = of("Somebody Else", "Some CA", "renew-3.exe");
    assert!(other
        .changed_since(&old, "1.0")
        .unwrap()
        .contains("signed by Somebody Else (US) instead of Example, Inc. (US)"));
}

#[test]
fn a_signature_that_does_not_cover_the_file_names_nobody() {
    let s = signer("Example, Inc.", "US", "Some CA", true);
    let good = std::fs::read(sign(&s, &exe("cover.exe", b"payload"), "cover-signed.exe")).unwrap();
    let write = |name: &str, b: &[u8]| {
        let p = tmp(name);
        std::fs::write(&p, b).unwrap();
        p
    };
    let mut changed = good.clone();
    changed[0x200] = 0x90;
    refused(
        &write("changed.exe", &changed),
        "changed after it was signed",
    );
    let mut longer = good.clone();
    longer.extend_from_slice(b"another program");
    refused(&write("longer.exe", &longer), "data after the signature");
    // The signature value itself: the last bytes before the padding.
    let mut forged = good.clone();
    let last = forged.iter().rposition(|b| *b != 0).unwrap();
    forged[last] ^= 1;
    assert!(matches!(
        Publisher::of_file(&write("forged.exe", &forged)),
        Publisher::Unverified { .. }
    ));

    // An MSI whose content changed after signing.
    let m = sign(&s, &msi("cover.msi"), "cover-signed.msi");
    {
        use std::io::Write;
        let mut c = cfb::open_rw(&m).unwrap();
        let mut s = c.open_stream("/a").unwrap();
        s.write_all(b"changed").unwrap();
        s.flush().unwrap();
        drop(s);
        c.flush().unwrap();
    }
    refused(&m, "the file was changed after it was signed");

    // The digest of the directory that Windows' own tools sign too.
    let m = sign(&s, &msi("directory.msi"), "directory-signed.msi");
    {
        use std::io::Write;
        let mut c = cfb::open_rw(&m).unwrap();
        let mut s = c.create_stream("/\u{5}MsiDigitalSignatureEx").unwrap();
        s.write_all(&[7; 32]).unwrap();
        s.flush().unwrap();
        drop(s);
        c.flush().unwrap();
    }
    refused(&m, "directory was changed");
}

#[test]
fn a_certificate_for_something_else_names_nobody() {
    let s = signer("Example, Inc.", "US", "Some CA", false);
    let f = sign(&s, &exe("tls.exe", b"x"), "tls-signed.exe");
    refused(&f, "isn't for signing programs");
}

#[test]
fn a_self_made_certificate_is_marked() {
    let k = key();
    let cert = params("Example, Inc.", "US", true).self_signed(&k).unwrap();
    let s = Signer::new(cert.der().to_vec(), vec![], &k.serialize_der()).unwrap();
    let by = signed(&sign(&s, &exe("self.exe", b"x"), "self-signed.exe"));
    assert!(by.self_signed);
    assert_eq!(by.name, by.issuer);
}

/// Whatever the bytes are, the answer is an answer.
#[test]
fn broken_files_never_panic() {
    let s = signer("Example, Inc.", "US", "Some CA", true);
    let exe = std::fs::read(sign(&s, &exe("broken.exe", b"x"), "broken-signed.exe")).unwrap();
    let msi = std::fs::read(sign(&s, &msi("broken.msi"), "broken-signed.msi")).unwrap();
    let p = tmp("broken.bin");
    for cut in (0..exe.len()).step_by(97) {
        std::fs::write(&p, &exe[..cut]).unwrap();
        assert!(
            !matches!(Publisher::of_file(&p), Publisher::Signed(_)),
            "{cut}"
        );
    }
    for cut in (0..msi.len()).step_by(97) {
        std::fs::write(&p, &msi[..cut]).unwrap();
        let _ = Publisher::of_file(&p);
    }
    // Every byte of the certificate table, one at a time: the signature is at the end.
    let table = exe.len() - 1500.min(exe.len() - 0x400);
    for i in table..exe.len() {
        let mut b = exe.clone();
        b[i] ^= 0xff;
        std::fs::write(&p, &b).unwrap();
        let _ = Publisher::of_file(&p);
    }
    std::fs::write(&p, b"").unwrap();
    assert!(matches!(
        Publisher::of_file(&p),
        Publisher::Unverified { .. }
    ));
    assert!(matches!(
        Publisher::of_file(&tmp("not-there.exe")),
        Publisher::Unverified { .. }
    ));
}

/// Real signed files, such as a few MSIs of `C:\Windows\Installer`: paths in
/// `MDM_CODESIGN_SIGNED_FILES`, separated by `;`.
#[test]
#[ignore]
fn real_files_name_their_signer() {
    for p in std::env::var("MDM_CODESIGN_SIGNED_FILES")
        .unwrap()
        .split(';')
    {
        println!("{p}: {:?}", signed(Path::new(p)));
    }
}
