// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signing EXEs and MSIs, time-stamped by the local TSA, and reading the signatures back. With
//! `osslsigncode` installed, `cargo test -p mdm-codesign -- --ignored` also has it verify every
//! file against the test root (chain, purposes, time stamp), as Windows would.

mod common;

use chrono::Utc;
use mdm_codesign::{tsa, Error, Format, Options, Signer};
use std::path::{Path, PathBuf};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mdm-codesign-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

fn signer(c: &common::Chain) -> Signer {
    Signer::new(c.signing.0.clone(), vec![c.ca.clone()], &c.signing.1).unwrap()
}

/// `cargo test -p mdm-codesign -- --ignored makers_tool` with MDM_SIGNED_FILE and MDM_SIGNED_BY.
#[test]
#[ignore = "needs a signed file"]
fn makers_tool_is_signed() {
    let file = std::env::var("MDM_SIGNED_FILE").unwrap();
    mdm_codesign::signed_by(Path::new(&file), &std::env::var("MDM_SIGNED_BY").unwrap()).unwrap();
}

fn authority(c: &common::Chain) -> tsa::Authority {
    tsa::Authority {
        signer: Signer::new(c.tsa.0.clone(), vec![c.ca.clone()], &c.tsa.1).unwrap(),
        policy: mdm_codesign::oids::MYDM_TSA_POLICY.into(),
    }
}

/// Sign `input` into `output`, time-stamped through the local TSA's wire format.
fn sign_file(c: &common::Chain, input: &Path, output: &Path) -> mdm_codesign::Outcome {
    let p = mdm_codesign::prepare(
        input,
        &signer(c),
        &Options {
            program_name: Some("Test App".into()),
            more_info_url: None,
        },
    )
    .unwrap();
    let d = p.timestamp_digest();
    let (req, nonce) = tsa::request(&d);
    let resp = authority(c).respond(&req, Utc::now());
    let (token, info) = tsa::read_response(&resp, &d, &nonce).unwrap();
    assert_eq!(info.tsa, "Test Time Stamping");
    p.write(input, output, Some(token)).unwrap()
}

fn tiny_msi(path: &Path) {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .unwrap();
    let mut pkg = msi::Package::create(msi::PackageType::Installer, f).unwrap();
    pkg.summary_info_mut().set_title("Test App".to_string());
    pkg.summary_info_mut().set_arch("x64");
    pkg.create_table(
        "Property",
        vec![
            msi::Column::build("Property").primary_key().id_string(72),
            msi::Column::build("Value").nullable().formatted_string(0),
        ],
    )
    .unwrap();
    pkg.insert_rows(
        msi::Insert::into("Property")
            .row(vec![
                msi::Value::from("ProductName"),
                msi::Value::from("Test App"),
            ])
            .row(vec![
                msi::Value::from("ProductVersion"),
                msi::Value::from("1.0.0"),
            ]),
    )
    .unwrap();
    {
        use std::io::Write;
        let mut s = pkg.write_stream("Payload.cab").unwrap();
        s.write_all(&vec![0x5a; 9000]).unwrap();
    }
    pkg.flush().unwrap();
}

#[test]
fn exe_signed_time_stamped_and_read_back() {
    for rsa in [false, true] {
        let c = common::chain(rsa);
        let input = tmp(&format!("in-{rsa}.exe"));
        std::fs::write(&input, common::tiny_exe(b"payload after the sections")).unwrap();
        assert!(!mdm_codesign::is_signed(&input).unwrap());
        let before = mdm_codesign::file_digest(&input).unwrap();
        let output = tmp(&format!("out-{rsa}.exe"));
        let out = sign_file(&c, &input, &output);
        assert_eq!(out.format, Format::Pe);
        assert!(mdm_codesign::is_signed(&output).unwrap());
        // Signing doesn't change what the digest covers.
        assert_eq!(mdm_codesign::file_digest(&output).unwrap(), before);
        let found = mdm_codesign::check(&output).unwrap();
        assert_eq!(found.signer, "Test Code Signing");
        assert_eq!(found.timestamp.unwrap().tsa, "Test Time Stamping");
        // The payload is still where it was.
        let signed = std::fs::read(&output).unwrap();
        assert_eq!(&signed[0x400..0x400 + 26], b"payload after the sections");
        assert_eq!(signed.len() % 8, 0);
        // Signed files are refused, and a changed byte breaks the check.
        assert!(matches!(
            mdm_codesign::prepare(&output, &signer(&c), &Options::default()),
            Err(Error::AlreadySigned)
        ));
        let mut tampered = signed.clone();
        tampered[0x200] = 0x90;
        let t = tmp(&format!("tampered-{rsa}.exe"));
        std::fs::write(&t, tampered).unwrap();
        assert!(matches!(mdm_codesign::check(&t), Err(Error::Verify(_))));
    }
}

#[test]
fn msi_signed_and_read_back() {
    let c = common::chain(false);
    let input = tmp("in.msi");
    tiny_msi(&input);
    assert!(!mdm_codesign::is_signed(&input).unwrap());
    let output = tmp("out.msi");
    let out = sign_file(&c, &input, &output);
    assert_eq!(out.format, Format::Msi);
    assert!(mdm_codesign::is_signed(&output).unwrap());
    let found = mdm_codesign::check(&output).unwrap();
    assert_eq!(found.signer, "Test Code Signing");
    assert!(found.timestamp.is_some());
    // Still a package Windows Installer (and the msi crate) can read.
    let mut pkg = msi::open(&output).unwrap();
    assert_eq!(pkg.summary_info().title(), Some("Test App"));
    assert_eq!(
        pkg.select_rows(msi::Select::table("Property"))
            .unwrap()
            .count(),
        2
    );
}

#[test]
fn unsigned_without_time_stamp() {
    let c = common::chain(false);
    let input = tmp("plain.exe");
    std::fs::write(&input, common::tiny_exe(&[])).unwrap();
    let output = tmp("plain-signed.exe");
    let p = mdm_codesign::prepare(&input, &signer(&c), &Options::default()).unwrap();
    let out = p.write(&input, &output, None).unwrap();
    assert!(out.timestamp.is_none());
    assert!(mdm_codesign::check(&output).unwrap().timestamp.is_none());
}

#[test]
fn tsa_refuses_bad_requests_and_other_policies() {
    let c = common::chain(false);
    let a = authority(&c);
    let status = |resp: &[u8]| {
        let top = mdm_codesign::der::one(resp).unwrap();
        let parts = mdm_codesign::der::children(top.content).unwrap();
        let st = mdm_codesign::der::children(parts[0].content).unwrap();
        st[0].content.to_vec()
    };
    assert_eq!(status(&a.respond(b"\x30\x00", Utc::now())), vec![2]);
    // A request for another policy.
    use mdm_codesign::der;
    let req = der::seq(&[
        &der::int(1),
        &der::seq(&[
            &der::alg_null(mdm_codesign::oids::SHA256),
            &der::octets(&[1; 32]),
        ]),
        &der::oid("1.2.3.4"),
    ]);
    assert_eq!(status(&a.respond(&req, Utc::now())), vec![2]);
    // A wrong digest length.
    let req = der::seq(&[
        &der::int(1),
        &der::seq(&[
            &der::alg_null(mdm_codesign::oids::SHA256),
            &der::octets(&[1; 20]),
        ]),
    ]);
    assert_eq!(status(&a.respond(&req, Utc::now())), vec![2]);
    // A good one, without asking for certificates: granted, token has none.
    let req = der::seq(&[
        &der::int(1),
        &der::seq(&[
            &der::alg_null(mdm_codesign::oids::SHA256),
            &der::octets(&[7; 32]),
        ]),
    ]);
    let resp = a.respond(&req, Utc::now());
    assert_eq!(status(&resp), vec![0]);
    let top = der::one(&resp).unwrap();
    let token = der::children(top.content).unwrap()[1].raw.to_vec();
    assert!(mdm_codesign::cms::parse(&token)
        .unwrap()
        .certificates
        .is_empty());
}

/// osslsigncode checks the files as Windows does: chain to the root, code-signing purpose, the
/// time stamp's chain and its critical timeStamping purpose.
#[test]
#[ignore = "needs osslsigncode"]
fn osslsigncode_verifies() {
    for rsa in [false, true] {
        let c = common::chain(rsa);
        let ca = tmp(&format!("chain-{rsa}.pem"));
        std::fs::write(&ca, common::pem(&c.root) + &common::pem(&c.ca)).unwrap();
        let exe = tmp(&format!("v-{rsa}.exe"));
        std::fs::write(&exe, common::tiny_exe(b"x")).unwrap();
        let mut inputs = vec![exe];
        // Packages osslsigncode reads (the msi crate's own aren't: osslsigncode stumbles over its
        // mini stream) and real programs: MDM_CODESIGN_TEST_FILES=a.msi:b.exe.
        for (i, f) in std::env::var("MDM_CODESIGN_TEST_FILES")
            .unwrap_or_default()
            .split(':')
            .filter(|f| !f.is_empty())
            .enumerate()
        {
            let ext = Path::new(f)
                .extension()
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let copy = tmp(&format!("extra-{rsa}-{i}.{ext}"));
            std::fs::copy(f, &copy).unwrap();
            inputs.push(copy);
        }
        for input in inputs {
            let output = input.with_extension(format!(
                "signed.{}",
                input.extension().unwrap().to_str().unwrap()
            ));
            sign_file(&c, &input, &output);
            let out = std::process::Command::new("osslsigncode")
                .arg("verify")
                .arg("-CAfile")
                .arg(&ca)
                .arg("-TSA-CAfile")
                .arg(&ca)
                .arg("-in")
                .arg(&output)
                .output()
                .expect("osslsigncode");
            let text = String::from_utf8_lossy(&out.stdout).to_string()
                + &String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{}:\n{text}", output.display());
            assert!(text.contains("Signature verification: ok"), "{text}");
            assert!(
                text.contains("Timestamp Server Signature verification: ok"),
                "{text}"
            );
        }
    }
}
