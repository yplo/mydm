// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Driver signature check (mdm_feeds::authenticode; PLAN.md, "Driver updates from Windows
//! Update"): cabinets signed with throwaway roots by `tests/fixtures/authenticode/make_fixture.sh`,
//! and a live check of a real Microsoft-signed driver from the catalog
//! (`cargo test -p mdm-feeds --test authenticode -- --ignored`).

use chrono::{TimeZone, Utc};
use mdm_feeds::authenticode::{verify_cab, verify_cab_file, Roots, SigError};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/authenticode");

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{name}")).unwrap()
}

fn test_roots() -> Roots {
    Roots::from_der(vec![read("root.cer")])
}

#[test]
fn a_cabinet_signed_by_a_trusted_root_passes() {
    let v = verify_cab(&read("good.cab"), &test_roots(), Utc::now()).unwrap();
    assert_eq!(v.signer, "MyDM Test Hardware Publisher");
    assert_eq!(v.signed_at, None);
    // The same from the file, read in pieces.
    let f = verify_cab_file(
        std::path::Path::new(&format!("{DIR}/good.cab")),
        &test_roots(),
        Utc::now(),
    )
    .unwrap();
    assert_eq!(f, v);
    assert_eq!(
        verify_cab_file(
            std::path::Path::new(&format!("{DIR}/unsigned.cab")),
            &test_roots(),
            Utc::now()
        ),
        Err(SigError::Unsigned)
    );
}

#[test]
fn anything_else_is_refused_with_its_reason() {
    let now = Utc::now();
    let roots = test_roots();
    assert_eq!(
        verify_cab(&read("unsigned.cab"), &roots, now),
        Err(SigError::Unsigned)
    );
    assert_eq!(
        verify_cab(&read("sha1.cab"), &roots, now),
        Err(SigError::Sha1Only)
    );
    assert_eq!(
        verify_cab(&read("foreign.cab"), &roots, now),
        Err(SigError::NotTrusted("Other Publisher".into()))
    );
    assert_eq!(
        verify_cab(&read("nopurpose.cab"), &roots, now),
        Err(SigError::Purpose("MyDM Test Web Server".into()))
    );
    // Not Microsoft's: the real pinned roots refuse the test chain.
    assert!(matches!(
        verify_cab(&read("good.cab"), &Roots::microsoft(), now),
        Err(SigError::NotTrusted(_))
    ));
    // Without a timestamp the certificates must be valid now.
    let later = Utc.with_ymd_and_hms(2050, 1, 1, 0, 0, 0).unwrap();
    assert!(matches!(
        verify_cab(&read("good.cab"), &roots, later),
        Err(SigError::Expired(_))
    ));
}

#[test]
fn any_changed_byte_is_caught() {
    let good = read("good.cab");
    let roots = test_roots();
    let now = Utc::now();
    // Every byte the digest covers (all before the signature except the fields Windows leaves
    // out: reserved1 4..8, iCabinet..reserve 34..56), and the signer's RSA signature at the end.
    let sigpos = u32::from_le_bytes(good[44..48].try_into().unwrap()) as usize;
    let covered = (0..sigpos).filter(|i| !(4..8).contains(i) && !(34..56).contains(i));
    for i in covered.chain(good.len() - 256..good.len()) {
        let mut bad = good.clone();
        bad[i] ^= 0x01;
        let r = verify_cab(&bad, &roots, now);
        assert!(
            r.is_err(),
            "byte {i} (signature at {sigpos}) changed and still accepted"
        );
    }
    // Cut off or with bytes appended: refused.
    assert!(verify_cab(&good[..good.len() - 10], &roots, now).is_err());
    let mut longer = good.clone();
    longer.extend_from_slice(b"extra");
    assert!(verify_cab(&longer, &roots, now).is_err());
}

/// A real driver: Intel's network driver package from the Microsoft Update Catalog passes with
/// Microsoft's pinned roots and a valid timestamp.
#[tokio::test]
#[ignore]
async fn live_microsoft_driver() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let url = "https://catalog.s.download.windowsupdate.com/c/msdownload/update/driver/drvs/2026/02/3de915d8-3c4d-4341-a002-840a5d8be101_97f01c46b968a3faa7e4a342a4b1dfb88ed86bbe.cab";
    let c = mdm_feeds::FeedClient::new(
        mdm_feeds::FeedKind::Unknown,
        mdm_feeds::FeedConfig {
            url: url.into(),
            ..Default::default()
        },
    );
    let body = mdm_feeds::fetch::download(&c, url, 10 << 20)
        .await
        .unwrap()
        .bytes;
    let v = verify_cab(&body, &Roots::microsoft(), Utc::now()).unwrap();
    assert_eq!(
        v.signer,
        "Microsoft Windows Hardware Compatibility Publisher"
    );
    assert!(v.signed_at.is_some(), "{v:?}");
    let mut changed = body.clone();
    changed[200] ^= 1;
    assert_eq!(
        verify_cab(&changed, &Roots::microsoft(), Utc::now()),
        Err(SigError::Changed)
    );
}

/// The driver the Windows 11 lab run installs (Broadcom's VMware SVGA display driver, 28 MB),
/// found through the catalog's download dialog, checked from a file on disk.
#[tokio::test]
#[ignore]
async fn live_broadcom_display_driver_from_disk() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let c = mdm_feeds::FeedClient::new(
        mdm_feeds::FeedKind::Unknown,
        mdm_feeds::FeedConfig {
            url: mdm_feeds::msucatalog::DEFAULT_BASE.into(),
            ..Default::default()
        },
    );
    let files = mdm_feeds::msucatalog::download_files(&c, "9f2dfed9-166b-4390-84ff-28b2a41aa099")
        .await
        .unwrap();
    let path = std::env::temp_dir().join(format!("mdm-authenticode-{}.cab", std::process::id()));
    let spooled = mdm_feeds::fetch::download_to(&c, &files[0].url, 100 << 20, path.clone())
        .await
        .unwrap();
    let v = verify_cab_file(spooled.path(), &Roots::microsoft(), Utc::now());
    drop(spooled);
    let v = v.unwrap();
    assert_eq!(
        v.signer,
        "Microsoft Windows Hardware Compatibility Publisher"
    );
    assert!(v.signed_at.is_some());
}
