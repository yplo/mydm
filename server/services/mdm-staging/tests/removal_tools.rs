// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! An antivirus maker's removal tool (docs/design/remove-installed-apps.md, part 3): staging, as
//! its restricted role, downloads one that was asked for, keeps it only when the maker signed it,
//! and a copy that is there survives a failed refresh.

mod common;

use axum::{extract::State, routing::get, Router};
use mdm_core::DEFAULT_TENANT_ID as T;
use mdm_db::removal_tools as db;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};

/// A tiny program signed in this organization's name with a certificate of its own.
fn signed(org: &str, extra: &[u8]) -> Vec<u8> {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::OrganizationName, org);
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    let cert = p.self_signed(&key).unwrap();
    let signer =
        mdm_codesign::Signer::new(cert.der().to_vec(), vec![], &key.serialize_der()).unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-tool-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let (a, b) = (dir.join("a.exe"), dir.join("b.exe"));
    std::fs::write(&a, mdm_codesign::testing::tiny_exe(extra)).unwrap();
    let options = mdm_codesign::Options {
        program_name: None,
        more_info_url: None,
    };
    mdm_codesign::prepare(&a, &signer, &options)
        .unwrap()
        .write(&a, &b, None)
        .unwrap();
    let out = std::fs::read(&b).unwrap();
    std::fs::remove_dir_all(&dir).ok();
    out
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn only_the_makers_own_file_is_kept(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let file = Arc::new(Mutex::new(signed("Somebody Else", b"x")));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/MCPR.exe", l.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/MCPR.exe",
            get(|State(f): State<Arc<Mutex<Vec<u8>>>>| async move { f.lock().unwrap().clone() }),
        )
        .with_state(file.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let content = std::env::temp_dir().join(format!("mdm-tools-{}", uuid::Uuid::now_v7()));
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(&pool).await,
        tenant_id: T,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        egress: Default::default(),
        max_bytes: 10 << 20,
    };
    let round = || staging.removal_tool_round_from(Some(&url));
    let ask = || async {
        let mut c = pool.acquire().await.unwrap();
        db::request(&mut c, T, "mcafee", "admin").await.unwrap()
    };
    let now = || async { db::list(&pool, T).await.unwrap().remove(0) };

    assert_eq!(round().await.unwrap(), 0, "nobody asked for a tool");

    // Signed by somebody else.
    assert!(ask().await);
    assert!(!ask().await, "asked for already");
    assert_eq!(round().await.unwrap(), 0);
    let s = now().await;
    assert_eq!(s.status, "failed");
    assert!(s.error.unwrap().contains("not by McAfee, LLC"));
    assert!(s.sha256.is_none());

    // The maker's own.
    *file.lock().unwrap() = signed("McAfee, LLC", b"y");
    assert!(ask().await);
    assert_eq!(round().await.unwrap(), 1);
    let s = now().await;
    assert_eq!((s.status.as_str(), s.error), ("stored", None));
    let sha = s.sha256.unwrap();
    assert!(mdm_db::apps::blob(&pool, T, &sha).await.unwrap().is_some());

    // Changed after it was signed: refused, and the copy that is there stays.
    file.lock().unwrap()[0x210] ^= 1;
    assert!(ask().await);
    assert_eq!(round().await.unwrap(), 0);
    let s = now().await;
    assert_eq!(s.status, "failed");
    assert_eq!(s.sha256.as_deref(), Some(sha.as_str()));
    std::fs::remove_dir_all(&content).ok();
}
