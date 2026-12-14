// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Microsoft's real `wsusscn2.cab` passes the signature check with the pinned roots. Ignored: it
//! needs the 700 MB file. `MDM_TEST_WSUSSCN2=<path> cargo test -p mdm-feeds --test wsus_catalog
//! -- --ignored --nocapture`

use mdm_feeds::authenticode::{verify_cab_file, Roots};

#[test]
#[ignore]
fn the_real_catalog_is_signed_by_microsoft() {
    let path = std::env::var("MDM_TEST_WSUSSCN2").expect("MDM_TEST_WSUSSCN2");
    let v = verify_cab_file(path.as_ref(), &Roots::microsoft(), chrono::Utc::now()).unwrap();
    println!("{v:?}");
    assert!(v.signer.starts_with("Microsoft"), "{v:?}");
    assert!(v.signed_at.is_some());
}
