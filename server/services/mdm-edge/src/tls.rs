// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The HTTPS client of an edge (and of a remote staging machine, `mdm-staging` `remote.rs`), trusting the server only through the tenant root CA, as the agents do
//! (`mdm-agent` `net.rs`, mirrored here because the server image doesn't build the agent): the
//! first start connects once, keeps the root whose SHA-256 matches `MDM_CA_SHA256`, saves it as
//! `server-root.pem`, and from then on verifies the server normally against it (host name
//! included). Plain `http://` is accepted for lab servers on a trusted network, with a warning.

use anyhow::{bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The client for `server`: pinned TLS (with the client certificate when there is one: `identity`
/// is the chain and the PKCS#8 key, PEM), or plain HTTP for a lab server.
pub async fn client(
    server: &str,
    pin: Option<&str>,
    dir: &Path,
    identity: Option<(&str, &str)>,
) -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(3600));
    if server.starts_with("http://") {
        tracing::warn!(
            server,
            "plain http to the server: use https with MDM_CA_SHA256 outside a lab"
        );
        return Ok(builder.build()?);
    }
    if !server.starts_with("https://") {
        bail!("the server address must start with https:// (or http:// in a lab)");
    }
    let saved = dir.join("server-root.pem");
    let root = match tokio::fs::read_to_string(&saved).await {
        Ok(pem) => pem,
        Err(_) => {
            let pin = pin.context("MDM_CA_SHA256 is needed to trust the server the first time")?;
            let pem = fetch_pinned_root(server, pin).await?;
            tokio::fs::write(&saved, &pem).await?;
            pem
        }
    };
    let roots: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(root.as_bytes())
        .map(|c| c.map(|c| c.to_vec()))
        .collect::<Result<_, _>>()
        .context("bad root certificate")?;
    Ok(builder
        .use_preconfigured_tls(client_config(&roots, identity)?)
        .build()?)
}

/// TLS trusting only `trusted` (DER).
fn client_config(
    trusted: &[Vec<u8>],
    identity: Option<(&str, &str)>,
) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in trusted {
        roots.add(CertificateDer::from(c.clone()))?;
    }
    let b = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots);
    Ok(match identity {
        Some((chain, key)) => {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(chain.as_bytes())
                    .collect::<Result<_, _>>()
                    .context("bad client certificate")?;
            let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key.as_bytes())
                .context("bad client key")?;
            b.with_client_auth_cert(certs, key)?
        }
        None => b.with_no_client_auth(),
    })
}

/// Follow the server's root CA when it is replaced (docs/design/root-ca-rotation.md): `list` is
/// what the server's answer names, `[{certificate_pem, cross_certificate_pem}]`. A new root is taken
/// only when its cross-signed certificate is signed by a root held already; one the list no longer
/// names is dropped only after the server answered without it. Returns whether the roots changed
/// (then build the client again).
pub async fn learn_roots(server: &str, dir: &Path, list: &serde_json::Value) -> Result<bool> {
    let Some(list) = list.as_array().filter(|l| !l.is_empty()) else {
        return Ok(false); // an older server
    };
    let file = dir.join("server-root.pem");
    let Ok(saved) = tokio::fs::read_to_string(&file).await else {
        return Ok(false); // plain http: nothing is pinned
    };
    let mut held: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(saved.as_bytes())
        .map(|c| c.map(|c| c.to_vec()))
        .collect::<Result<_, _>>()
        .context("bad root certificate")?;
    let before = held.clone();
    let der = |v: &serde_json::Value| v.as_str().and_then(|p| mdm_pki::pem_to_der(p).ok());
    let mut named: Vec<(Vec<u8>, Option<Vec<u8>>)> = list
        .iter()
        .filter_map(|r| {
            Some((
                der(&r["certificate_pem"])?,
                der(&r["cross_certificate_pem"]),
            ))
        })
        .collect();
    named.retain(|(cert, _)| {
        rustls::RootCertStore::empty()
            .add(CertificateDer::from(cert.clone()))
            .is_ok()
    });
    // Again while something was taken: each root of several rotations leads to the next.
    while let Some((cert, _)) = named.iter().find(|(cert, cross)| {
        !held.contains(cert)
            && cross.is_some()
            && held
                .iter()
                .any(|h| mdm_pki::check_next_root(cert, cross.as_deref(), h).is_ok())
    }) {
        tracing::info!(root = %mdm_pki::sha256_hex(cert), "new root CA of the server trusted");
        held.push(cert.clone());
    }
    let keep: Vec<Vec<u8>> = held
        .iter()
        .filter(|h| named.iter().any(|(c, _)| c == *h))
        .cloned()
        .collect();
    if !keep.is_empty() && keep.len() < held.len() {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .use_preconfigured_tls(client_config(&keep, None)?)
            .build()?;
        let url = format!("{}/healthz", server.trim_end_matches('/'));
        match http.get(url).send().await {
            Ok(_) => {
                tracing::info!("old root CAs of the server dropped");
                held = keep;
            }
            Err(e) => {
                tracing::warn!(error = %e, "the server can't be reached with its new root CAs alone; keeping the old ones")
            }
        }
    }
    if held == before {
        return Ok(false);
    }
    let pem: String = held.iter().map(|d| mdm_pki::der_to_pem(d)).collect();
    let tmp = file.with_extension("tmp");
    tokio::fs::write(&tmp, pem).await?;
    tokio::fs::rename(&tmp, &file).await?;
    Ok(true)
}

/// Connect once, take the chain the server presents and return the root whose SHA-256 matches
/// the pin. Nothing from this connection is trusted beyond picking that root.
async fn fetch_pinned_root(base: &str, pin: &str) -> Result<String> {
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Capture(seen.clone())))
        .with_no_client_auth();
    let http = reqwest::Client::builder()
        .use_preconfigured_tls(cfg)
        .timeout(Duration::from_secs(20))
        .build()?;
    let _ = http
        .get(format!("{}/healthz", base.trim_end_matches('/')))
        .send()
        .await;
    let pin = pin.trim().to_ascii_lowercase().replace(':', "");
    let chain = seen.lock().unwrap().clone();
    if chain.is_empty() {
        bail!("cannot reach {base} over TLS");
    }
    for der in &chain {
        if hex::encode(Sha256::digest(der)) == pin {
            return Ok(to_pem(der));
        }
    }
    bail!("the server's certificate chain does not include the pinned root CA ({pin})")
}

fn to_pem(der: &[u8]) -> String {
    use std::fmt::Write;
    let b = base64_encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b.as_bytes().chunks(64) {
        let _ = writeln!(out, "{}", std::str::from_utf8(chunk).unwrap_or_default());
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Records the presented chain and accepts it, for [`fetch_pinned_root`] only.
#[derive(Debug)]
struct Capture(Arc<Mutex<Vec<Vec<u8>>>>);

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut v = self.0.lock().unwrap();
        v.push(end_entity.to_vec());
        v.extend(intermediates.iter().map(|c| c.to_vec()));
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64() {
        assert_eq!(super::base64_encode(b""), "");
        assert_eq!(super::base64_encode(b"f"), "Zg==");
        assert_eq!(super::base64_encode(b"fo"), "Zm8=");
        assert_eq!(super::base64_encode(b"foo"), "Zm9v");
        assert_eq!(super::base64_encode(b"foobar"), "Zm9vYmFy");
    }
}
