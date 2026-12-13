// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device client certificates passed on by a reverse proxy that ends TLS on port 443
//! (docs/design/device-api-behind-a-reverse-proxy.md). The proxy's handshake proves that the
//! device holds its certificate's key, as the service's own TLS listener does ([`crate::tls`]); the
//! proxy then sends the certificate in [`CERT_HEADER`]. It is believed only when the connection
//! comes from a trusted proxy **and** carries one of the shared keys (`MDM_DEVICE_PROXY_KEYS`),
//! since whoever may send that header can speak for any device whose certificate they have seen.
//! The headers are always removed, so nothing behind this can read or log them.

use crate::guard::TrustedProxies;
use crate::tls::PeerCertSha256;
use axum::extract::{ConnectInfo, Request};
use axum::http::HeaderMap;
use mdm_core::secrets::constant_time_eq;
use std::net::SocketAddr;

/// The device's certificate: URL-encoded PEM (nginx `$ssl_client_escaped_cert`).
pub const CERT_HEADER: &str = "mdm-client-cert";
/// The key the proxy shares with MyDM.
pub const KEY_HEADER: &str = "mdm-proxy-key";
/// Shortest shared key accepted.
pub const MIN_KEY_LEN: usize = 32;
/// Longest certificate header read (device certificates take about 1 KB).
const MAX_CERT_HEADER: usize = 16 * 1024;

/// Who may pass certificates on. The default passes none.
#[derive(Clone, Default)]
pub struct ProxyCerts {
    keys: Vec<String>,
    trusted: TrustedProxies,
}

impl ProxyCerts {
    /// `keys`: comma-separated, several at once so the key rolls. A short key refuses the list.
    pub fn parse(keys: &str, trusted: TrustedProxies) -> Result<Self, String> {
        let keys: Vec<String> = keys
            .split(',')
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(str::to_string)
            .collect();
        if keys.iter().any(|k| k.len() < MIN_KEY_LEN) {
            return Err(format!(
                "every key in MDM_DEVICE_PROXY_KEYS must be at least {MIN_KEY_LEN} characters"
            ));
        }
        Ok(ProxyCerts { keys, trusted })
    }

    fn key_ok(&self, headers: &HeaderMap) -> bool {
        let Some(sent) = single(headers, KEY_HEADER) else {
            return false;
        };
        // Every key is compared, so the time doesn't tell which one matched.
        self.keys.iter().fold(false, |ok, k| {
            constant_time_eq(k.as_bytes(), sent.as_bytes()) | ok
        })
    }

    /// Put the passed-on certificate where the TLS listener puts one, and remove the headers. A
    /// certificate from the service's own handshake always wins.
    pub fn apply(&self, req: &mut Request) {
        let sent = req.headers().contains_key(CERT_HEADER);
        if sent && req.extensions().get::<PeerCertSha256>().is_none() {
            let from_proxy = req
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .is_some_and(|c| self.trusted.trusts(c.0.ip()));
            if from_proxy && self.key_ok(req.headers()) {
                match single(req.headers(), CERT_HEADER).and_then(fingerprint) {
                    Some(sha) => {
                        req.extensions_mut().insert(PeerCertSha256(sha));
                    }
                    None => tracing::warn!("unreadable client certificate from the proxy"),
                }
            } else {
                tracing::debug!("client certificate header ignored: not from the trusted proxy");
            }
        }
        req.headers_mut().remove(CERT_HEADER);
        req.headers_mut().remove(KEY_HEADER);
    }
}

/// The header's value when it was sent exactly once.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut all = headers.get_all(name).iter();
    let v = all.next()?.to_str().ok()?;
    all.next().is_none().then_some(v)
}

/// SHA-256 of the one certificate in a URL-encoded PEM.
fn fingerprint(escaped: &str) -> Option<String> {
    if escaped.len() > MAX_CERT_HEADER {
        return None;
    }
    let pem = percent_decode(escaped)?;
    if pem.matches("-----BEGIN ").count() != 1 || !pem.contains("-----BEGIN CERTIFICATE-----") {
        return None;
    }
    let der = mdm_pki::pem_to_der(&pem).ok()?;
    // It must be a certificate, not just any PEM.
    mdm_pki::not_after(&der).ok()?;
    Some(mdm_pki::sha256_hex(&der))
}

/// `%XX` only: `+` is a base64 character here, never a space.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    const KEY: &str = "0123456789abcdef0123456789abcdef";
    const OLD: &str = "fedcba9876543210fedcba9876543210";

    fn proxy() -> ProxyCerts {
        let trusted = TrustedProxies::parse("172.27.0.0/16").unwrap();
        ProxyCerts::parse(&format!("{KEY}, {OLD}"), trusted).unwrap()
    }

    fn cert() -> (String, String) {
        let (der, _) = mdm_pki::new_root("Device", 1).unwrap();
        let mut esc = String::new();
        for c in mdm_pki::der_to_pem(&der).bytes() {
            if c.is_ascii_alphanumeric() || c == b'-' {
                esc.push(c as char);
            } else {
                esc.push_str(&format!("%{c:02X}"));
            }
        }
        (esc, mdm_pki::sha256_hex(&der))
    }

    /// The fingerprint the request ends up with; checks that the headers are gone.
    fn run(p: &ProxyCerts, peer: &str, headers: &[(&str, &str)]) -> Option<String> {
        let mut r = Request::builder().uri("/device/v1/sync");
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        let mut req = r.body(Body::empty()).unwrap();
        let peer: SocketAddr = format!("{peer}:1000").parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        p.apply(&mut req);
        assert!(!req.headers().contains_key(CERT_HEADER));
        assert!(!req.headers().contains_key(KEY_HEADER));
        req.extensions()
            .get::<PeerCertSha256>()
            .map(|c| c.0.clone())
    }

    #[test]
    fn believed_only_from_the_proxy_with_a_key() {
        let (c, sha) = cert();
        let p = proxy();
        for key in [KEY, OLD] {
            let h = [(CERT_HEADER, c.as_str()), (KEY_HEADER, key)];
            assert_eq!(run(&p, "172.27.0.5", &h), Some(sha.clone()));
            // The right key from anywhere else is not enough.
            assert_eq!(run(&p, "192.0.2.1", &h), None);
        }
        let wrong = "x".repeat(32);
        assert_eq!(run(&p, "172.27.0.5", &[(CERT_HEADER, &c)]), None);
        let h = [(CERT_HEADER, c.as_str()), (KEY_HEADER, wrong.as_str())];
        assert_eq!(run(&p, "172.27.0.5", &h), None);
        // Sent twice (a client's own header beside the proxy's): refused.
        let h = [
            (CERT_HEADER, c.as_str()),
            (CERT_HEADER, &c),
            (KEY_HEADER, KEY),
        ];
        assert_eq!(run(&p, "172.27.0.5", &h), None);
        // No keys configured: nothing is believed, not even an empty key.
        let off = ProxyCerts::parse("", TrustedProxies::parse("172.27.0.0/16").unwrap()).unwrap();
        let h = [(CERT_HEADER, c.as_str()), (KEY_HEADER, "")];
        assert_eq!(run(&off, "172.27.0.5", &h), None);
    }

    #[test]
    fn unreadable_certificates_are_none() {
        let p = proxy();
        let long = "A".repeat(MAX_CERT_HEADER + 1);
        for bad in [
            "",
            "%",
            "%zz",
            "hello",
            "-----BEGIN%20CERTIFICATE-----%0AAAAA",
            &long,
        ] {
            assert_eq!(
                run(&p, "172.27.0.5", &[(CERT_HEADER, bad), (KEY_HEADER, KEY)]),
                None
            );
        }
    }

    #[test]
    fn own_handshake_wins_and_short_keys_are_refused() {
        let (c, _) = cert();
        let mut req = Request::builder()
            .header(CERT_HEADER, &c)
            .header(KEY_HEADER, KEY)
            .body(Body::empty())
            .unwrap();
        let peer: SocketAddr = "172.27.0.5:1".parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        req.extensions_mut().insert(PeerCertSha256("own".into()));
        proxy().apply(&mut req);
        assert_eq!(req.extensions().get::<PeerCertSha256>().unwrap().0, "own");
        assert!(ProxyCerts::parse("short", TrustedProxies::default()).is_err());
    }
}
