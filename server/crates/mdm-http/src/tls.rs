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

/// Picks the first certificate whose key can sign with a scheme the client offers: the ECDSA chain
/// for every client that takes ECDSA, the RSA one for those that take only RSA.
#[derive(Debug)]
struct ByScheme(Vec<Arc<rustls::sign::CertifiedKey>>);

impl rustls::server::ResolvesServerCert for ByScheme {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let offered = hello.signature_schemes();
        self.0
            .iter()
            .find(|k| k.key.choose_scheme(offered).is_some())
            .or_else(|| self.0.first())
            .cloned()
    }
}

fn config(
    cert_chain: Vec<Vec<u8>>,
    key_pkcs8: Vec<u8>,
    issuers: Option<Vec<Vec<u8>>>,
    refused: Refused,
) -> anyhow::Result<rustls::ServerConfig> {
    config_with(vec![(cert_chain, key_pkcs8)], issuers, refused)
}

/// [`config`] with several certificates (an ECDSA and an RSA chain), the first one preferred.
fn config_with(
    certs: Vec<(Vec<Vec<u8>>, Vec<u8>)>,
    issuers: Option<Vec<Vec<u8>>>,
    refused: Refused,
) -> anyhow::Result<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let b = match issuers {
        Some(i) => b.with_client_cert_verifier(Arc::new(ProofOfPossession {
            provider: provider.clone(),
            issuers: i.into_iter().map(DistinguishedName::from).collect(),
            refused,
        })),
        None => b.with_no_client_auth(),
    };
    let mut keys = vec![];
    for (chain, key) in certs {
        let signer = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))?;
        let chain = chain.into_iter().map(CertificateDer::from).collect();
        keys.push(Arc::new(rustls::sign::CertifiedKey::new(chain, signer)));
    }
    anyhow::ensure!(!keys.is_empty(), "no server certificate");
    Ok(b.with_cert_resolver(Arc::new(ByScheme(keys))))
}

/// Client certificates optional, from anybody (the device API).
pub fn server_config(
    cert_chain: Vec<Vec<u8>>,
    key_pkcs8: Vec<u8>,
) -> anyhow::Result<rustls::ServerConfig> {
    config(cert_chain, key_pkcs8, Some(vec![]), Refused::default())
}

/// [`server_config`] with an RSA chain beside the ECDSA one, for clients that take only RSA.
pub fn server_config_pair(
    ecdsa: (Vec<Vec<u8>>, Vec<u8>),
    rsa: Option<(Vec<Vec<u8>>, Vec<u8>)>,
) -> anyhow::Result<rustls::ServerConfig> {
    config_with(
        std::iter::once(ecdsa).chain(rsa).collect(),
        Some(vec![]),
        Refused::default(),
    )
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

/// The active server TLS CA and what follows a server certificate in the TLS chain: that CA, the
/// root that signed it, and for each older root the cross-signed certificate and that root
/// (docs/design/root-ca-rotation.md, "The chain the server sends"). The roots go in the chain
/// because at first contact a device knows only the root's hash (QR `ca_sha256`, one-liner
/// `--ca-sha256`) and must find that certificate in what the server sends. Retired roots stay for
/// devices that were away through a whole rotation; a revoked or not yet active one is left out.
async fn server_ca(
    pool: &sqlx::PgPool,
    tenant: Uuid,
) -> anyhow::Result<(mdm_db::pki::Ca, Vec<Vec<u8>>)> {
    server_ca_in(pool, tenant, mdm_db::pki::ECDSA)
        .await?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no active server_tls CA: create one with POST /api/v1/pki/intermediates"
            )
        })
}

/// [`server_ca`] of a key family; `None` when that family has no active server TLS CA.
async fn server_ca_in(
    pool: &sqlx::PgPool,
    tenant: Uuid,
    family: &str,
) -> anyhow::Result<Option<(mdm_db::pki::Ca, Vec<Vec<u8>>)>> {
    let Some(ca) = mdm_db::pki::active_in(pool, tenant, "server_tls", family).await? else {
        return Ok(None);
    };
    let ca_der = mdm_pki::pem_to_der(ca.cert_pem.as_deref().unwrap_or_default())?;
    let mut roots = vec![];
    for r in mdm_db::pki::all_roots_in(pool, tenant, family).await? {
        if !matches!(r.status.as_str(), "active" | "retiring" | "retired") {
            continue;
        }
        if let Some(p) = &r.cert_pem {
            roots.push(mdm_pki::ChainRoot {
                cert: mdm_pki::pem_to_der(p)?,
                cross: r
                    .cross_cert_pem
                    .as_deref()
                    .map(mdm_pki::pem_to_der)
                    .transpose()?,
            });
        }
    }
    let mut chain = vec![ca_der];
    let above = mdm_pki::chain_to_roots(&chain[0], &roots);
    chain.extend(above);
    Ok(Some((ca, chain)))
}

/// Base of the addresses written into issued certificates for the issuing CA's certificate and
/// CRL (`<base>/pki/ca/<id>`, `<base>/pki/crl/<id>`): `MDM_PKI_URL`, else `MDM_PUBLIC_URL`. Unset:
/// certificates carry no such links.
pub fn pki_base_url() -> Option<String> {
    ["MDM_PKI_URL", "MDM_PUBLIC_URL"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .map(|v| v.trim().to_string())
        .find(|v| !v.is_empty())
}

/// Server certificate for `names` from the tenant's active server TLS CA. Returns (chain DER, key).
pub async fn issue_from_ca(
    pool: &sqlx::PgPool,
    kek: Option<&mdm_signer::Kek>,
    names: &[String],
) -> anyhow::Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let tenant = mdm_core::DEFAULT_TENANT_ID;
    let found = server_ca(pool, tenant).await?;
    issue_under(found, kek, names).await
}

/// The same from the RSA chain's server TLS CA; `None` while there is none.
pub async fn issue_rsa_from_ca(
    pool: &sqlx::PgPool,
    kek: Option<&mdm_signer::Kek>,
    names: &[String],
) -> anyhow::Result<Option<(Vec<Vec<u8>>, Vec<u8>)>> {
    let tenant = mdm_core::DEFAULT_TENANT_ID;
    match server_ca_in(pool, tenant, "rsa").await? {
        Some(found) => Ok(Some(issue_under(found, kek, names).await?)),
        None => Ok(None),
    }
}

async fn issue_under(
    (ca, mut chain): (mdm_db::pki::Ca, Vec<Vec<u8>>),
    kek: Option<&mdm_signer::Kek>,
    names: &[String],
) -> anyhow::Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let tenant = mdm_core::DEFAULT_TENANT_ID;
    let kek = kek.ok_or_else(|| anyhow::anyhow!("MDM_KEK is not set"))?;
    let key = kek.unwrap(
        ca.key_kek_kid.as_deref().unwrap_or_default(),
        &format!("ca_key:{tenant}:server_tls"),
        ca.key_wrapped.as_deref().unwrap_or_default(),
    )?;
    let links = mdm_pki::IssuerLinks::for_ca(pki_base_url().as_deref(), &ca.id.to_string());
    let names = names.to_vec();
    let ca_der = chain[0].clone();
    // An RSA 4096 key takes seconds to make.
    let (cert, cert_key) = tokio::task::spawn_blocking(move || {
        mdm_pki::issue_server_cert(&ca_der, &key, &names, SERVER_CERT_DAYS, &links)
    })
    .await??;
    chain.insert(0, cert);
    Ok((chain, cert_key))
}

/// Lifetime of the server certificates the server TLS CA issues: the 47 days the CA/Browser Forum
/// sets for public TLS certificates from 15 March 2029 (ballot SC-081), as they renew themselves.
pub const SERVER_CERT_DAYS: i64 = 47;

/// How many days before its end a server certificate is renewed: the last third of
/// [`SERVER_CERT_DAYS`] ([`renewal_due`]), for certificate health.
pub const SERVER_RENEW_BEFORE_DAYS: i64 = SERVER_CERT_DAYS - SERVER_CERT_DAYS * 2 / 3;

/// When a certificate is replaced: once two thirds of its lifetime have passed (a 47-day
/// certificate about 16 days before it ends). `None` when it can't be read.
pub fn renews_at(cert_der: &[u8]) -> Option<chrono::DateTime<chrono::Utc>> {
    let (start, end) = mdm_pki::validity(cert_der).ok()?;
    Some(start + (end - start) * 2 / 3)
}

/// Whether a certificate is due for replacement ([`renews_at`]), or can't be read.
pub fn renewal_due(cert_der: &[u8], now: chrono::DateTime<chrono::Utc>) -> bool {
    renews_at(cert_der).is_none_or(|at| now >= at)
}

/// How often a running service looks whether its certificate must be replaced.
pub const RECHECK: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether a chain from [`issue_from_ca`] must be issued again: it ends soon, or the server TLS
/// CA or the roots changed since.
pub async fn issue_due(pool: &sqlx::PgPool, chain: &[Vec<u8>]) -> anyhow::Result<bool> {
    let Some((leaf, above)) = chain.split_first() else {
        return Ok(true);
    };
    if renewal_due(leaf, chrono::Utc::now()) {
        return Ok(true);
    }
    let (_, now) = server_ca(pool, mdm_core::DEFAULT_TENANT_ID).await?;
    Ok(now != above)
}

/// [`issue_due`] for the RSA chain, which may come and go: due when the RSA server TLS CA or its
/// roots changed, it appeared or went, or the certificate ends soon.
pub async fn rsa_issue_due(pool: &sqlx::PgPool, chain: Option<&[Vec<u8>]>) -> anyhow::Result<bool> {
    let now = server_ca_in(pool, mdm_core::DEFAULT_TENANT_ID, "rsa").await?;
    Ok(match (chain.and_then(|c| c.split_first()), now) {
        (None, None) => false,
        (Some((leaf, above)), Some((_, now))) => {
            renewal_due(leaf, chrono::Utc::now()) || now != above
        }
        _ => true,
    })
}

/// The TLS settings of a service whose certificate comes from the server TLS CA, from its first
/// certificate on: replaced within a minute after the CA or the roots change, and before it ends,
/// without a restart. When that fails the service keeps the certificate it has and tries again.
/// `served` tells certificate health which certificate that is, and why replacing it fails.
pub fn keep_issued(
    pool: sqlx::PgPool,
    kek: Option<mdm_signer::Kek>,
    names: Vec<String>,
    first: (Vec<Vec<u8>>, Vec<u8>),
    recheck: std::time::Duration,
    mut served: crate::served::Reporter,
) -> anyhow::Result<tokio::sync::watch::Receiver<Arc<rustls::ServerConfig>>> {
    let (mut chain, mut key) = first;
    let (tx, rx) =
        tokio::sync::watch::channel(Arc::new(server_config(chain.clone(), key.clone())?));
    tokio::spawn(async move {
        let mut last = String::new();
        // The RSA chain, issued on the first round once there is an RSA server TLS CA.
        let mut rsa: Option<(Vec<Vec<u8>>, Vec<u8>)> = None;
        let mut first_round = true;
        while !tx.is_closed() {
            if !std::mem::take(&mut first_round) {
                tokio::time::sleep(recheck).await;
            }
            let next = async {
                let ec_due = issue_due(&pool, &chain).await?;
                let rsa_due = rsa_issue_due(&pool, rsa.as_ref().map(|r| r.0.as_slice())).await?;
                if !ec_due && !rsa_due {
                    return Ok(None);
                }
                let ec = if ec_due {
                    issue_from_ca(&pool, kek.as_ref(), &names).await?
                } else {
                    (chain.clone(), key.clone())
                };
                let r = if rsa_due {
                    issue_rsa_from_ca(&pool, kek.as_ref(), &names).await?
                } else {
                    rsa.clone()
                };
                let cfg = server_config_pair(ec.clone(), r.clone())?;
                anyhow::Ok(Some((ec, r, cfg)))
            };
            match next.await {
                Ok(None) => last.clear(),
                Ok(Some((ec, r, cfg))) => {
                    last.clear();
                    let had_rsa = rsa.is_some();
                    (chain, key) = ec;
                    rsa = r;
                    let _ = tx.send(Arc::new(cfg));
                    tracing::info!(
                        ?names,
                        rsa = rsa.is_some(),
                        had_rsa,
                        "server certificates replaced"
                    );
                }
                Err(e) => {
                    // Said once, not every minute.
                    let e = format!("{e:#}");
                    if e != last {
                        tracing::warn!(error = %e, "the server certificate can't be replaced; trying again every minute");
                        last = e;
                    }
                }
            }
            let error = (!last.is_empty()).then(|| last.clone());
            let mut facts = vec![crate::served::issued(
                crate::served::MAIN,
                &chain,
                error.clone(),
            )];
            if let Some((c, _)) = &rsa {
                facts.push(crate::served::issued(crate::served::RSA, c, error));
            }
            served.report(facts).await;
        }
    });
    Ok(rx)
}

/// The root CA hash new devices pin when `MDM_CA_SHA256` is unset
/// (docs/design/key-setup-and-upgrade-wizards.md, "Server changes"): the root that signed the
/// active server TLS CA, so it is always in the chain a new device sees; before that CA exists,
/// the active root. `None` until a root is registered.
pub async fn root_pin(pool: &sqlx::PgPool, tenant: Uuid) -> sqlx::Result<Option<String>> {
    let roots: Vec<_> = mdm_db::pki::all_roots(pool, tenant)
        .await?
        .into_iter()
        .filter(|r| matches!(r.status.as_str(), "active" | "retiring"))
        .collect();
    let tls = mdm_db::pki::active(pool, tenant, "server_tls").await?;
    let tls = tls.and_then(|c| mdm_pki::pem_to_der(c.cert_pem.as_deref()?).ok());
    let signer = tls.and_then(|t| roots.iter().find(|r| signed_by_root(&t, r)));
    Ok(signer
        .or_else(|| roots.iter().find(|r| r.status == "active"))
        .and_then(|r| r.cert_sha256.clone()))
}

/// Whether `root`'s key signed the certificate.
pub fn signed_by_root(cert_der: &[u8], root: &mdm_db::pki::Ca) -> bool {
    root.cert_pem
        .as_deref()
        .and_then(|p| mdm_pki::pem_to_der(p).ok())
        .is_some_and(|r| mdm_pki::signed_by(cert_der, &r))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_certificates_renew_at_two_thirds() {
        let (root, key) = mdm_pki::new_root("Test Root", 1).unwrap();
        let (cert, _) = mdm_pki::issue_server_cert(
            &root,
            &key,
            &["mdm.lan".into()],
            SERVER_CERT_DAYS,
            &mdm_pki::IssuerLinks::default(),
        )
        .unwrap();
        let (start, end) = mdm_pki::validity(&cert).unwrap();
        assert_eq!((end - start).num_days(), SERVER_CERT_DAYS);
        let lifetime = end - start;
        assert!(!renewal_due(&cert, start + lifetime / 2));
        assert!(renewal_due(&cert, start + lifetime * 2 / 3));
        assert!(renewal_due(b"not a certificate", start));
    }

    /// Clients that take ECDSA get the ECDSA chain; clients that take only RSA get the RSA one.
    #[test]
    fn rsa_only_clients_get_the_rsa_chain() {
        use rustls::pki_types::ServerName;
        let links = mdm_pki::IssuerLinks::default();
        let make = |k| {
            let (root, key) = mdm_pki::new_root_for("R", mdm_pki::Org::default(), k, 1).unwrap();
            let (leaf, lk) =
                mdm_pki::issue_server_cert(&root, &key, &["mdm.lan".into()], 47, &links).unwrap();
            (root, (vec![leaf], lk))
        };
        let (ec_root, ec) = make(mdm_pki::KeyType::EcdsaP384);
        let (rsa_root, rsa) = make(mdm_pki::KeyType::Rsa4096);
        let server = Arc::new(server_config_pair(ec.clone(), Some(rsa.clone())).unwrap());
        let leaf_for = |only_rsa: bool| {
            let mut provider = rustls::crypto::ring::default_provider();
            if only_rsa {
                let all = provider.signature_verification_algorithms;
                let mappings: Vec<_> = all
                    .mapping
                    .iter()
                    .filter(|(s, _)| {
                        matches!(
                            s,
                            SignatureScheme::RSA_PKCS1_SHA256
                                | SignatureScheme::RSA_PSS_SHA256
                                | SignatureScheme::RSA_PSS_SHA384
                                | SignatureScheme::RSA_PSS_SHA512
                        )
                    })
                    .cloned()
                    .collect();
                provider.signature_verification_algorithms =
                    rustls::crypto::WebPkiSupportedAlgorithms {
                        all: all.all,
                        mapping: Box::leak(mappings.into_boxed_slice()),
                    };
            }
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(ec_root.clone())).unwrap();
            roots.add(CertificateDer::from(rsa_root.clone())).unwrap();
            let client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let mut c = rustls::ClientConnection::new(
                Arc::new(client),
                ServerName::try_from("mdm.lan").unwrap(),
            )
            .unwrap();
            let mut sv = rustls::ServerConnection::new(server.clone()).unwrap();
            for _ in 0..10 {
                let mut buf = vec![];
                c.write_tls(&mut buf).unwrap();
                sv.read_tls(&mut buf.as_slice()).unwrap();
                sv.process_new_packets().unwrap();
                let mut buf = vec![];
                sv.write_tls(&mut buf).unwrap();
                c.read_tls(&mut buf.as_slice()).unwrap();
                c.process_new_packets().unwrap();
                if !c.is_handshaking() && !sv.is_handshaking() {
                    break;
                }
            }
            c.peer_certificates().unwrap()[0].as_ref().to_vec()
        };
        assert_eq!(leaf_for(false), ec.0[0]);
        assert_eq!(leaf_for(true), rsa.0[0]);
    }
}
