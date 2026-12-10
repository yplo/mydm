// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! TLS for services that answer browsers and devices themselves until `mdm-gateway` does
//! (ARCHITECTURE.md §7): a server certificate from the built-in CA or from files, and optional
//! client certificates. The handshake proves that the client holds its certificate's key; whether
//! that certificate means anything is decided per request from its SHA-256 ([`PeerCertSha256`]),
//! so revocation is immediate and no chain walk is needed.

use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// SHA-256 (hex) of the TLS client certificate, put in request extensions by the TLS listener.
#[derive(Debug, Clone)]
pub struct PeerCertSha256(pub String);

/// Certificates the application found revoked: the next handshake with one is refused. A browser
/// remembers which certificate it used for an address, and only a refused handshake makes it
/// choose again. In memory only; a forgotten one is found again at its next use.
#[derive(Debug, Clone, Default)]
pub struct Refused(Arc<Mutex<VecDeque<String>>>);

impl Refused {
    const MAX: usize = 4096;
    pub fn add(&self, sha256: &str) {
        let mut q = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if q.iter().any(|s| s == sha256) {
            return;
        }
        if q.len() >= Self::MAX {
            q.pop_front();
        }
        q.push_back(sha256.to_string());
    }
    pub fn has(&self, sha256: &str) -> bool {
        let q = self.0.lock().unwrap_or_else(|e| e.into_inner());
        q.iter().any(|s| s == sha256)
    }
}

/// Accepts any client certificate whose handshake signature verifies; the application decides
/// what the certificate is good for. With `issuers` (browsers), they are told which authorities
/// are meant, and the handshake is refused without a certificate, with one past its end and with
/// one in `refused`, so that a browser that remembers its choice chooses again.
#[derive(Debug)]
struct ProofOfPossession {
    provider: Arc<rustls::crypto::CryptoProvider>,
    issuers: Vec<DistinguishedName>,
    refused: Refused,
}

impl ClientCertVerifier for ProofOfPossession {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        !self.issuers.is_empty()
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.issuers
    }
    fn verify_client_cert(
        &self,
        end: &CertificateDer<'_>,
        _i: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !self.issuers.is_empty() {
            let until = mdm_pki::not_after(end.as_ref())
                .map_err(|_| rustls::Error::from(rustls::CertificateError::BadEncoding))?;
            if until.timestamp() < now.as_secs() as i64 {
                return Err(rustls::CertificateError::Expired.into());
            }
            if self.refused.has(&mdm_pki::sha256_hex(end.as_ref())) {
                return Err(rustls::CertificateError::Revoked.into());
            }
        }
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn config(
    cert_chain: Vec<Vec<u8>>,
    key_pkcs8: Vec<u8>,
    issuers: Option<Vec<Vec<u8>>>,
    refused: Refused,
) -> anyhow::Result<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let b = match issuers {
        Some(i) => b.with_client_cert_verifier(Arc::new(ProofOfPossession {
            provider,
            issuers: i.into_iter().map(DistinguishedName::from).collect(),
            refused,
        })),
        None => b.with_no_client_auth(),
    };
    Ok(b.with_single_cert(
        cert_chain.into_iter().map(CertificateDer::from).collect(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8)),
    )?)
}

/// Client certificates optional, from anybody (the device API).
pub fn server_config(
    cert_chain: Vec<Vec<u8>>,
    key_pkcs8: Vec<u8>,
) -> anyhow::Result<rustls::ServerConfig> {
    config(cert_chain, key_pkcs8, Some(vec![]), Refused::default())
}

/// For browsers (contract §41): certificates asked for only from `issuers` (DER subjects), not at
/// all when there are none, since an empty list would make a browser offer every certificate the
/// person has. No session resumption: a resumed connection would keep an older certificate.
pub fn browser_config(
    cert_chain: Vec<Vec<u8>>,
    key_pkcs8: Vec<u8>,
    issuers: Vec<Vec<u8>>,
    refused: Refused,
) -> anyhow::Result<rustls::ServerConfig> {
    let issuers = (!issuers.is_empty()).then_some(issuers);
    let mut cfg = config(cert_chain, key_pkcs8, issuers, refused)?;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    Ok(cfg)
}

/// Serve `app` over TLS, adding the client certificate's fingerprint to each request.
pub async fn serve(
    listener: tokio::net::TcpListener,
    cfg: rustls::ServerConfig,
    app: Router,
) -> anyhow::Result<()> {
    let (_keep, rx) = tokio::sync::watch::channel(Arc::new(cfg));
    serve_changing(listener, rx, app).await
}

/// [`serve`] with a configuration that may change (a renewed certificate): new connections get
/// the latest one.
pub async fn serve_changing(
    listener: tokio::net::TcpListener,
    cfg: tokio::sync::watch::Receiver<Arc<rustls::ServerConfig>>,
    app: Router,
) -> anyhow::Result<()> {
    loop {
        let (tcp, peer) = listener.accept().await?;
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg.borrow().clone());
        let app = app.clone();
        tokio::spawn(async move {
            let tls = match tokio::time::timeout(
                std::time::Duration::from_secs(30),
                acceptor.accept(tcp).into_fallible(),
            )
            .await
            {
                Ok(Ok(t)) => t,
                Ok(Err((e, tcp))) => {
                    tracing::debug!(%peer, error = %e, "TLS handshake failed");
                    linger(tcp).await;
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, "TLS handshake took too long");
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
            let svc = crate::serve::service(app, peer, fp);
            if let Err(e) = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), svc)
                .await
            {
                tracing::debug!(%peer, error = %e, "connection ended");
            }
        });
    }
}

/// Let the client read why the handshake was refused. With TLS 1.3 it thinks the handshake is done
/// and sends its request: closing before that makes Chromium give up on the connection without
/// reading the alert, and closing with the request unread resets it. So the client closes first.
async fn linger(mut tcp: tokio::net::TcpStream) {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 4096];
    let drain = async {
        // At most 64 KB; nothing a browser sends here is larger.
        for _ in 0..16 {
            if !matches!(tcp.read(&mut buf).await, Ok(n) if n > 0) {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), drain).await;
}

/// Server certificate for `names` from the tenant's active server TLS CA. Returns (chain DER, key).
pub async fn issue_from_ca(
    pool: &sqlx::PgPool,
    kek: Option<&mdm_signer::Kek>,
    names: &[String],
) -> anyhow::Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let tenant = mdm_core::DEFAULT_TENANT_ID;
    let ca = mdm_db::pki::active(pool, tenant, "server_tls")
        .await?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no active server_tls CA: create one with POST /api/v1/pki/intermediates"
            )
        })?;
    let kek = kek.ok_or_else(|| anyhow::anyhow!("MDM_KEK is not set"))?;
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
    for r in mdm_db::pki::roots(pool, tenant).await? {
        if let Some(p) = r.cert_pem {
            chain.push(mdm_pki::pem_to_der(&p)?);
        }
    }
    Ok((chain, cert_key))
}

/// Certificate chain and PKCS#8 key from PEM files.
pub fn from_files(cert: &str, key: &str) -> anyhow::Result<(Vec<Vec<u8>>, Vec<u8>)> {
    use anyhow::Context;
    let chain = std::fs::read_to_string(cert)
        .with_context(|| format!("reading {cert}"))?
        .split("-----END CERTIFICATE-----")
        .filter(|b| b.contains("BEGIN CERTIFICATE"))
        .map(|b| mdm_pki::pem_to_der(&format!("{b}-----END CERTIFICATE-----")))
        .collect::<Result<Vec<_>, _>>()?;
    let text = std::fs::read_to_string(key).with_context(|| format!("reading {key}"))?;
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    let key = mdm_core::envelope::unb64(
        &body
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_"),
    )
    .with_context(|| format!("{key} must be a PKCS#8 PEM key"))?;
    Ok((chain, key))
}

/// DER subjects of every device identity CA that may have issued a certificate still in use: the
/// active one and those before it.
pub async fn device_identity_subjects(
    pool: &sqlx::PgPool,
    tenant: Uuid,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut out: Vec<Vec<u8>> = vec![];
    for ca in mdm_db::pki::list(pool, tenant).await? {
        if ca.role != "device_identity" {
            continue;
        }
        if let Some(pem) = ca.cert_pem.as_deref() {
            let dn = mdm_pki::subject_der(&mdm_pki::pem_to_der(pem)?)?;
            if !out.contains(&dn) {
                out.push(dn);
            }
        }
    }
    Ok(out)
}
