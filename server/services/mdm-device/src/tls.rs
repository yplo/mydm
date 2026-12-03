// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! HTTPS with optional client certificates for the device API (ARCHITECTURE.md §6: "mTLS from here on").
//!
//! Interim (phase 1): `mdm-device` terminates TLS itself until `mdm-gateway` exists. The server
//! certificate comes from files (`MDM_TLS_CERT`/`MDM_TLS_KEY`) or is issued at start from the active
//! server TLS CA for `MDM_TLS_NAMES`. Clients may present a certificate; the handshake proves they
//! hold its key, and the request layer accepts it only if its SHA-256 is a live certificate this CA
//! issued to a device (`issued_certs`), so revocation is immediate and no chain walk is needed.
//! Requests without a client certificate fall back to the interim bearer credential.

use crate::certs::PeerCertSha256;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use std::sync::Arc;

/// Accepts any client certificate whose handshake signature verifies; the application decides
/// whether that certificate belongs to a device.
#[derive(Debug)]
struct ProofOfPossession(Arc<rustls::crypto::CryptoProvider>);

impl ClientCertVerifier for ProofOfPossession {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        false
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _end: &CertificateDer<'_>,
        _i: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn server_config(
    cert_chain: Vec<Vec<u8>>,
    key_pkcs8: Vec<u8>,
) -> anyhow::Result<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(Arc::new(ProofOfPossession(provider)))
        .with_single_cert(
            cert_chain.into_iter().map(CertificateDer::from).collect(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8)),
        )?;
    Ok(cfg)
}

/// Serve `app` over TLS, adding the client certificate's fingerprint to each request.
pub async fn serve(
    listener: tokio::net::TcpListener,
    cfg: rustls::ServerConfig,
    app: Router,
) -> anyhow::Result<()> {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    loop {
        let (tcp, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let tls = match acceptor.accept(tcp).await {
                Ok(t) => t,
                Err(e) => {
                    tracing::debug!(%peer, error = %e, "TLS handshake failed");
                    return;
                }
            };
            let fp = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| PeerCertSha256(mdm_pki::sha256_hex(c.as_ref())));
            // Adds the certificate and the peer, and closes the connection for silenced answers.
            let svc = mdm_http::serve::service(app, peer, fp);
            if let Err(e) = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), svc)
                .await
            {
                tracing::debug!(%peer, error = %e, "connection ended");
            }
        });
    }
}

/// Server certificate for `names` from the tenant's active server TLS CA. Returns (chain DER, key).
pub async fn issue_from_ca(
    st: &crate::AppState,
    names: &[String],
) -> anyhow::Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let tenant = mdm_core::DEFAULT_TENANT_ID;
    let ca = mdm_db::pki::active(&st.pool, tenant, "server_tls")
        .await?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no active server_tls CA: create one with POST /api/v1/pki/intermediates"
            )
        })?;
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("MDM_KEK is not set"))?;
    let key = kek.unwrap(
        ca.key_kek_kid.as_deref().unwrap_or_default(),
        &format!("ca_key:{tenant}:server_tls"),
        ca.key_wrapped.as_deref().unwrap_or_default(),
    )?;
    let ca_der = mdm_pki::pem_to_der(ca.cert_pem.as_deref().unwrap_or_default())?;
    let (cert, cert_key) = mdm_pki::issue_server_cert(&ca_der, &key, names, 90)?;
    // The root goes in the chain too: at first contact a device knows only the root's hash (QR
    // `ca_sha256`, one-liner `--ca-sha256`) and must find that certificate in what the server sends.
    let mut chain = vec![cert, ca_der];
    for r in mdm_db::pki::roots(&st.pool, tenant).await? {
        if let Some(p) = r.cert_pem {
            chain.push(mdm_pki::pem_to_der(&p)?);
        }
    }
    Ok((chain, cert_key))
}
