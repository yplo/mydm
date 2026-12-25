// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The firmware list's signatures (mdm_feeds::lvfs), against files signed with throwaway roots
//! (fixtures/lvfs/make_fixture.sh).

use chrono::{DateTime, Duration, Utc};
use mdm_feeds::authenticode::Roots;
use mdm_feeds::lvfs::{self, read_cabinet, read_list};
use std::io::{Cursor, Write};

const LIST: &[u8] = include_bytes!("fixtures/lvfs/list.xml.zst");
const ROOT: &[u8] = include_bytes!("fixtures/lvfs/root.cer");
const NAME: &str = "firmware.xml.zst";

fn root() -> Roots {
    Roots::from_der(vec![ROOT.to_vec()])
}

fn read(list: &[u8], jcat: &[u8], roots: &Roots, now: DateTime<Utc>) -> Result<usize, String> {
    read_list(list, jcat, NAME, roots, now, |_| true)
        .map(|l| l.releases.len())
        .map_err(|e| e.to_string())
}

#[test]
fn a_signed_list_is_read_with_and_without_signed_attributes() {
    for jcat in [
        &include_bytes!("fixtures/lvfs/list.jcat")[..],
        include_bytes!("fixtures/lvfs/direct.jcat"),
    ] {
        assert_eq!(read(LIST, jcat, &root(), Utc::now()), Ok(2));
    }
}

#[test]
fn anything_else_is_refused() {
    let good = &include_bytes!("fixtures/lvfs/list.jcat")[..];
    let now = Utc::now();
    let mut changed = LIST.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    for jcat in [good, include_bytes!("fixtures/lvfs/direct.jcat")] {
        let e = read(&changed, jcat, &root(), now).unwrap_err();
        assert!(e.contains("changed after it was signed"), "{e}");
    }
    let e = read(
        LIST,
        include_bytes!("fixtures/lvfs/foreign.jcat"),
        &root(),
        now,
    )
    .unwrap_err();
    assert!(e.contains("Firmware signer of other"), "{e}");
    let e = read(
        LIST,
        include_bytes!("fixtures/lvfs/checksum.jcat"),
        &root(),
        now,
    )
    .unwrap_err();
    assert!(e.contains("isn't signed"), "{e}");
    let e = read(LIST, good, &root(), now + Duration::days(9_000)).unwrap_err();
    assert!(e.contains("valid"), "{e}");
    // The roots built in never trust the test's.
    assert!(read(LIST, good, &lvfs::roots(), now).is_err());
}

fn cabinet(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = cab::CabinetBuilder::new();
    let folder = b.add_folder(cab::CompressionType::None);
    for (n, _) in files {
        folder.add_file(*n);
    }
    let mut w = b.build(Cursor::new(vec![])).unwrap();
    let mut i = 0;
    while let Some(mut f) = w.next_file().unwrap() {
        f.write_all(files[i].1).unwrap();
        i += 1;
    }
    w.finish().unwrap().into_inner()
}

#[test]
fn an_uploaded_cabinet_needs_both_signatures() {
    let meta = &include_bytes!("fixtures/lvfs/dock.metainfo.xml")[..];
    let bin = &include_bytes!("fixtures/lvfs/dock.bin")[..];
    let jcat = &include_bytes!("fixtures/lvfs/dock.jcat")[..];
    let sha = "ab".repeat(32);
    let go = |files: &[(&str, &[u8])]| {
        read_cabinet(Cursor::new(cabinet(files)), &sha, 77, &root(), Utc::now())
            .map_err(|e| e.to_string())
    };
    let r = go(&[
        ("dock.metainfo.xml", meta),
        ("dock.bin", bin),
        ("dock.jcat", jcat),
    ])
    .unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].version.as_str(), r[0].size), ("1.2.4", 77));
    assert_eq!(r[0].sha256, sha);
    assert!(go(&[
        ("dock.metainfo.xml", meta),
        ("dock.bin", b"other"),
        ("dock.jcat", jcat)
    ])
    .is_err());
    assert!(go(&[
        ("dock.metainfo.xml", meta),
        ("dock.bin", bin),
        ("extra.bin", b"unsigned"),
        ("dock.jcat", jcat)
    ])
    .is_err());
    assert!(go(&[("dock.metainfo.xml", meta), ("dock.jcat", jcat)]).is_err());
    assert!(read_cabinet(Cursor::new(b"MZ".to_vec()), &sha, 2, &root(), Utc::now()).is_err());
}

#[test]
fn the_built_in_root_is_the_one_recorded() {
    use sha2::{Digest, Sha256};
    let der = include_bytes!("../../../../schema/firmware/roots/lvfs-ca.cer");
    assert_eq!(
        hex::encode(Sha256::digest(der)),
        "c4dee98e36f76a4b2e586fb07c802b96651a25cc50990e20cf70c000c43d39e4"
    );
}

/// The real list, downloaded by hand: `MDM_LVFS_DIR` holds `firmware.xml.zst` and its `.jcat`.
#[test]
#[ignore = "needs the LVFS' files"]
fn the_real_list_is_read() {
    let dir = std::env::var("MDM_LVFS_DIR").expect("MDM_LVFS_DIR");
    let file = |n: &str| std::fs::read(format!("{dir}/{n}")).unwrap();
    let (list, jcat) = (file(NAME), file(&format!("{NAME}.jcat")));
    let l = read_list(&list, &jcat, NAME, &lvfs::roots(), Utc::now(), |_| true).unwrap();
    println!(
        "{} device kinds, {} releases",
        l.components,
        l.releases.len()
    );
    assert!(l.components > 4_000 && l.releases.len() > 10_000);
    assert!(l
        .releases
        .iter()
        .all(|r| r.sha256.len() == 64 && lvfs::file_url(r, lvfs::DEFAULT_URL).is_some()));
    // One Secure Boot key list per maker, told apart by the platform key it needs.
    let kek = |r: &&lvfs::Release| r.component_id.starts_with("com.microsoft.kek.");
    assert!(l.releases.iter().filter(kek).count() > 100);
    assert!(l
        .releases
        .iter()
        .filter(kek)
        .all(|r| !r.needs_guids.is_empty()));
    let mut changed = list;
    *changed.last_mut().unwrap() ^= 1;
    assert!(read_list(&changed, &jcat, NAME, &lvfs::roots(), Utc::now(), |_| true).is_err());
}
