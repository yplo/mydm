// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! HTTPS with optional client certificates for the device API (ARCHITECTURE.md §7: "mTLS from here on").
//!
//! Interim (phase 1): `mdm-device` terminates TLS itself until `mdm-gateway` exists. The server
//! certificate comes from files (`MDM_TLS_CERT`/`MDM_TLS_KEY`) or is issued from the active
//! server TLS CA for `MDM_TLS_NAMES`, and again when that CA or the roots change or it ends soon. The request layer accepts a client certificate only if its
//! SHA-256 is a live certificate this CA issued to a device (`issued_certs`); requests without one
//! fall back to the interim bearer credential. The TLS part itself is `mdm_http::tls`.

pub use mdm_http::tls::{from_files, serve, serve_changing, server_config};

/// Server certificate for `names` from the active server TLS CA. Returns (chain DER, key).
pub async fn issue_from_ca(
    st: &crate::AppState,
    names: &[String],
) -> anyhow::Result<(Vec<Vec<u8>>, Vec<u8>)> {
    mdm_http::tls::issue_from_ca(&st.pool, st.kek.as_ref(), names).await
}

/// Tells certificate health about the certificate a listener of `service` shows.
pub fn reporter(
    st: &crate::AppState,
    service: &'static str,
    address: &str,
) -> mdm_http::served::Reporter {
    let tenant = mdm_core::DEFAULT_TENANT_ID;
    mdm_http::served::Reporter::new(st.pool.clone(), tenant, service, address)
}

/// [`mdm_http::tls::keep_issued`] with this service's database and key-encryption key.
pub fn keep_issued(
    st: &crate::AppState,
    names: Vec<String>,
    first: (Vec<Vec<u8>>, Vec<u8>),
    served: mdm_http::served::Reporter,
) -> anyhow::Result<tokio::sync::watch::Receiver<std::sync::Arc<rustls::ServerConfig>>> {
    mdm_http::tls::keep_issued(
        st.pool.clone(),
        st.kek.clone(),
        names,
        first,
        mdm_http::tls::RECHECK,
        served,
    )
}
