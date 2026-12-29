// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Network rules for staging's feed traffic (PLAN.md, "Upstream updates", Security).
//!
//! - Only `https://` URLs, except a **lab feed**: a feed configured on the loopback address over
//!   plain HTTP (tests, lab scripts), whose own host may then be used over HTTP.
//! - No user names or passwords inside URLs.
//! - The feed's credential goes only to the hosts the admin configured (the feed's host, plus the
//!   GitHub API host for `winget_github`), on a client that follows redirects only to the same
//!   host over HTTPS. Links the feed hands out (package downloads, registration pages,
//!   installers) to other hosts are fetched without it.
//! - Those other hosts must resolve to public addresses: loopback, private, link-local,
//!   unique-local, CGNAT and unspecified addresses are refused (no SSRF into the staging
//!   network), both for names and for IP literals, on every redirect too.
//! - Responses are size-capped.

use reqwest::Url;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Largest metadata response (feed pages, manifests, JSON) read into memory.
pub const MAX_METADATA: u64 = 32 << 20;

/// Parse a URL and check it carries no credentials.
pub fn parse(url: &str) -> Option<Url> {
    let u = Url::parse(url.trim()).ok()?;
    if !u.username().is_empty() || u.password().is_some() || u.host_str().is_none() {
        return None;
    }
    Some(u)
}

/// `localhost`, `127.0.0.0/8` or `::1`, by the parsed host (so `localhost.evil.com` is not).
pub fn is_loopback_host(u: &Url) -> bool {
    match u.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// A plain-HTTP feed on the loopback address (lab and tests).
pub fn is_lab_url(url: &str) -> bool {
    parse(url).is_some_and(|u| u.scheme() == "http" && is_loopback_host(&u))
}

/// An address staging may fetch feed-supplied links from.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || v6.is_multicast())
        }
    }
}

/// `host:port` of a URL (lower-case host, default port filled in): what a credential is bound to.
pub fn authority(u: &Url) -> Option<String> {
    Some(format!(
        "{}:{}",
        u.host_str()?.to_ascii_lowercase(),
        u.port_or_known_default()?
    ))
}

/// Whether a URL may be fetched at all: HTTPS, or HTTP on the lab feed's own loopback host.
pub fn allowed(url: &Url, lab_host: Option<&str>) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => lab_host.is_some_and(|h| url.host_str() == Some(h)) && is_loopback_host(url),
        _ => false,
    }
}

fn literal_ip(u: &Url) -> Option<IpAddr> {
    match u.host()? {
        url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
        url::Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
        url::Host::Domain(_) => None,
    }
}

/// Whether a feed-supplied URL (not the configured feed host) may be fetched.
pub fn allowed_open(url: &Url, lab_host: Option<&str>) -> bool {
    if !allowed(url, lab_host) {
        return false;
    }
    match literal_ip(url) {
        Some(ip) => is_public(ip) || (lab_host.is_some() && ip.is_loopback()),
        None => true,
    }
}

/// DNS resolution for feed-supplied links: public addresses only (loopback too for a lab feed).
struct PublicOnly {
    lab: bool,
}

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let lab = self.lab;
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| is_public(a.ip()) || (lab && a.ip().is_loopback()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{host} has no public address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// How staging reaches the internet (PLAN.md, "Internet access through a proxy").
#[derive(Debug, Clone, Default)]
pub struct Egress {
    /// Forward proxy for everything not in `no_proxy`; `None` = direct. Environment proxy
    /// variables (`HTTP_PROXY`, …) are never used implicitly.
    pub proxy: Option<ProxySettings>,
    /// Extra trusted roots (PEM), for a proxy that inspects TLS (`MDM_PROXY_CA`). Certificate
    /// checks are never turned off.
    pub extra_roots_pem: Vec<Vec<u8>>,
}

#[derive(Clone, Default)]
pub struct ProxySettings {
    /// `http://host:port` or `https://host:port`, no credentials in it.
    pub url: String,
    /// Basic authentication for the proxy.
    pub auth: Option<(String, String)>,
    /// Hosts, domains (`.corp.example`) and CIDRs reached directly, comma-separated.
    pub no_proxy: Option<String>,
}

impl std::fmt::Debug for ProxySettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxySettings")
            .field("url", &self.url)
            .field("auth", &self.auth.as_ref().map(|(u, _)| (u, "…")))
            .field("no_proxy", &self.no_proxy)
            .finish()
    }
}

impl ProxySettings {
    /// Check the proxy URL: http(s), a host, no user name or password inside it.
    pub fn validate(url: &str) -> std::result::Result<(), String> {
        let u = parse(url).ok_or("proxy must be a URL without a user name or password")?;
        if !matches!(u.scheme(), "http" | "https") {
            return Err("proxy is http:// or https://".into());
        }
        if u.path() != "/" && !u.path().is_empty() {
            return Err("proxy URL has no path".into());
        }
        Ok(())
    }
}

fn builder(egress: &Egress) -> reqwest::ClientBuilder {
    let mut b = reqwest::Client::builder()
        // No limit on a whole request: an ISO or a large installer from a slow mirror takes
        // longer than any fixed time. A stalled connection still fails (nothing read for 2
        // minutes), and so does one that never connects.
        .connect_timeout(std::time::Duration::from_secs(30))
        .read_timeout(std::time::Duration::from_secs(120))
        .user_agent(concat!("mydm-staging/", env!("CARGO_PKG_VERSION")));
    match &egress.proxy {
        Some(p) => {
            if let Ok(mut proxy) = reqwest::Proxy::all(p.url.as_str()) {
                if let Some((user, pass)) = &p.auth {
                    proxy = proxy.basic_auth(user, pass);
                }
                proxy = proxy.no_proxy(
                    p.no_proxy
                        .as_deref()
                        .and_then(reqwest::NoProxy::from_string),
                );
                b = b.proxy(proxy);
            }
        }
        None => b = b.no_proxy(),
    }
    for pem in &egress.extra_roots_pem {
        if let Ok(c) = reqwest::Certificate::from_pem(pem) {
            b = b.add_root_certificate(c);
        }
    }
    b
}

/// Before fetching a feed-supplied link: the host must resolve to public addresses only (with a
/// proxy the proxy connects, so staging checks the name itself first). Loopback is allowed for a
/// lab feed.
pub async fn check_public_target(u: &Url, lab: bool) -> std::result::Result<(), String> {
    if let Some(ip) = literal_ip(u) {
        return if is_public(ip) || (lab && ip.is_loopback()) {
            Ok(())
        } else {
            Err(format!("{u}: not a public address"))
        };
    }
    let host = u.host_str().ok_or("no host")?;
    let port = u.port_or_known_default().unwrap_or(443);
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("{host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("{host} doesn't resolve"));
    }
    if addrs
        .iter()
        .all(|a| is_public(a.ip()) || (lab && a.ip().is_loopback()))
    {
        Ok(())
    } else {
        Err(format!("{host} resolves to an address inside the network"))
    }
}

/// Client for the configured hosts (credential may be attached): redirects only to the same host
/// and port over an allowed scheme, at most 5; any other redirect is returned, not followed.
pub fn credentialed_client(lab_host: Option<String>, egress: &Egress) -> reqwest::Client {
    let policy = reqwest::redirect::Policy::custom(move |a| {
        let first = a.previous().first().and_then(authority);
        if a.previous().len() > 5 {
            a.error("too many redirects")
        } else if first.is_none()
            || first != authority(a.url())
            || !allowed(a.url(), lab_host.as_deref())
        {
            a.stop()
        } else {
            a.follow()
        }
    });
    builder(egress)
        .redirect(policy)
        .build()
        .expect("http client")
}

/// Client for links the feed hands out (no credential): public addresses only (the resolver
/// for direct connections, [`check_public_target`] before each request and each redirect hop,
/// which the caller follows itself, so the rule also holds through a proxy).
pub fn open_client(lab_host: Option<String>, egress: &Egress) -> reqwest::Client {
    let lab = lab_host.is_some();
    builder(egress)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(PublicOnly { lab }))
        .build()
        .expect("http client")
}

/// Longest address of a download an admin enters.
const DOWNLOAD_ADDRESS_MAX: usize = 2000;

/// Names of address parameters that carry a secret (signed links, access tokens).
fn secret_parameter(name: &str) -> bool {
    let n = name.to_ascii_lowercase().replace(['-', '_'], "");
    matches!(
        n.as_str(),
        "sig" | "key" | "pwd" | "pass" | "auth" | "jwt" | "sas"
    ) || [
        "token",
        "signature",
        "secret",
        "password",
        "passwd",
        "passphrase",
        "credential",
        "apikey",
        "accesskey",
        "authorization",
    ]
    .iter()
    .any(|s| n.contains(s))
}

/// An installer's address as an admin enters it (docs/design/app-lifecycle-and-internal-app-store.md,
/// "Apps from an address"): public `https://` only, and nothing secret in it, since addresses end
/// up in the audit log. The error says what is wrong in plain words and never repeats the address.
/// A name is resolved only later, by staging, which checks every redirect too.
pub fn download_address(text: &str) -> std::result::Result<Url, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("enter the address of the installer".into());
    }
    if text.len() > DOWNLOAD_ADDRESS_MAX {
        return Err(format!(
            "the address is longer than {DOWNLOAD_ADDRESS_MAX} characters"
        ));
    }
    let mut u = Url::parse(text)
        .ok()
        .filter(|u| u.has_host())
        .ok_or("this is not a web address; it starts with https://")?;
    if u.scheme() != "https" {
        return Err("only https:// addresses can be used".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(
            "the address has a user name or password in it; MyDM doesn't take those, because addresses are kept in the audit log. Download the file yourself and upload it"
                .into(),
        );
    }
    if let Some((name, _)) = u.query_pairs().find(|(n, _)| secret_parameter(n)) {
        let name: String = name.chars().filter(|c| !c.is_control()).take(40).collect();
        return Err(format!(
            "the address has a secret in it (\"{name}\"); MyDM doesn't take those, because addresses are kept in the audit log. Download the file yourself and upload it"
        ));
    }
    u.set_fragment(None);
    if u.as_str().len() > DOWNLOAD_ADDRESS_MAX {
        return Err(format!(
            "the address is longer than {DOWNLOAD_ADDRESS_MAX} characters"
        ));
    }
    if crate::scan::looks_private(u.as_str(), false) {
        return Err(
            "this address is inside a private network; only public addresses can be used".into(),
        );
    }
    Ok(u)
}

/// An address for people and logs: without its parameters.
pub fn without_query(url: &str) -> String {
    match Url::parse(url) {
        Ok(mut u) => {
            u.set_query(None);
            u.set_fragment(None);
            u.into()
        }
        Err(_) => String::new(),
    }
}

/// The file name at the end of an address, decoded; `None` when it ends in none.
pub fn file_name(url: &Url) -> Option<String> {
    let last = url.path_segments()?.next_back()?;
    // Decoded as a form value, in which `+` and `&` mean something else.
    let form = last.replace('+', "%2B").replace('&', "%26");
    let name: String = url::form_urlencoded::parse(format!("f={form}").as_bytes())
        .next()?
        .1
        .chars()
        .filter(|c| !c.is_control() && !"/\\".contains(*c))
        .take(200)
        .collect();
    (!name.trim().is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_addresses() {
        let ok = |s: &str| download_address(s).unwrap().to_string();
        assert_eq!(
            ok(" https://dl.example.com/a/Tool%20x64.msi?product=tool&os=win#top "),
            "https://dl.example.com/a/Tool%20x64.msi?product=tool&os=win"
        );
        for (bad, word) in [
            ("", "enter"),
            ("tool.msi", "not a web address"),
            ("http://dl.example.com/a.msi", "https"),
            ("ftp://dl.example.com/a.msi", "https"),
            ("https://ann:pw@dl.example.com/a.msi", "password"),
            ("https://ann@dl.example.com/a.msi", "user name"),
            ("https://dl.example.com/a.msi?X-Amz-Signature=ab", "secret"),
            ("https://dl.example.com/a.msi?v=1&access_token=ab", "secret"),
            ("https://dl.example.com/a.msi?sig=ab", "secret"),
            ("https://10.0.0.5/a.msi", "private"),
            ("https://127.0.0.1/a.msi", "private"),
            ("https://169.254.169.254/latest", "private"),
            ("https://[::1]/a.msi", "private"),
            ("https://[fe80::1]/a.msi", "private"),
            ("https://localhost/a.msi", "private"),
            ("https://files.corp/a.msi", "private"),
        ] {
            let e = download_address(bad).unwrap_err();
            assert!(e.contains(word), "{bad}: {e}");
            assert!(!e.contains("ab\"") && !e.contains("ann"), "{e}");
        }
        assert!(download_address(&format!("https://a.example/{}", "x".repeat(2000))).is_err());
    }

    #[test]
    fn addresses_for_people() {
        assert_eq!(
            without_query("https://a.example/x.msi?sig=1#f"),
            "https://a.example/x.msi"
        );
        let name = |s: &str| file_name(&Url::parse(s).unwrap());
        assert_eq!(
            name("https://a.example/n/notepad++%20x64.exe?a=b").as_deref(),
            Some("notepad++ x64.exe")
        );
        assert_eq!(name("https://a.example/"), None);
        assert_eq!(
            name("https://a.example/a%2F..%2Fb.deb").as_deref(),
            Some("a..b.deb")
        );
    }

    #[test]
    fn url_rules() {
        assert!(is_lab_url("http://127.0.0.1:8080/api/v2/"));
        assert!(is_lab_url("http://localhost:9/x"));
        assert!(!is_lab_url("http://localhost.evil.com/x"));
        assert!(!is_lab_url("http://127.0.0.1.nip.io/x"));
        assert!(!is_lab_url("https://127.0.0.1/x"));
        assert!(parse("https://user:pw@feed.example/").is_none());
        let u = parse("http://localhost.evil.com/a").unwrap();
        assert!(!allowed(&u, Some("localhost")));
        let u = parse("http://127.0.0.1:5/a").unwrap();
        assert!(allowed(&u, Some("127.0.0.1")));
        assert!(!allowed(&u, None));
        assert!(!allowed_open(&parse("https://10.1.2.3/x").unwrap(), None));
        assert!(!allowed_open(
            &parse("https://169.254.169.254/latest").unwrap(),
            None
        ));
        assert!(!allowed_open(&parse("https://[::1]/x").unwrap(), None));
        assert!(!allowed_open(&parse("https://[fd00::1]/x").unwrap(), None));
        assert!(allowed_open(
            &parse("https://93.184.215.14/x").unwrap(),
            None
        ));
        assert!(!allowed_open(&parse("ftp://x.example/a").unwrap(), None));
        assert!(!is_public("100.64.0.1".parse().unwrap()));
        assert!(!is_public("::ffff:192.168.1.1".parse().unwrap()));
        assert!(is_public("8.8.8.8".parse().unwrap()));
        assert!(ProxySettings::validate("http://proxy.corp:3128").is_ok());
        assert!(ProxySettings::validate("http://u:p@proxy.corp:3128").is_err());
        assert!(ProxySettings::validate("socks5://proxy.corp:1080").is_err());
        let p = ProxySettings {
            url: "http://p:1".into(),
            auth: Some(("u".into(), "secret".into())),
            no_proxy: None,
        };
        assert!(!format!("{p:?}").contains("secret"));
    }

    #[tokio::test]
    async fn public_target_check() {
        assert!(
            check_public_target(&parse("https://10.0.0.1/x").unwrap(), false)
                .await
                .is_err()
        );
        assert!(
            check_public_target(&parse("https://localhost/x").unwrap(), false)
                .await
                .is_err()
        );
        assert!(
            check_public_target(&parse("http://127.0.0.1:9/x").unwrap(), true)
                .await
                .is_ok()
        );
    }
}
