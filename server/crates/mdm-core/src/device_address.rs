// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A device address without a DNS record of its own
//! (docs/design/device-api-behind-a-reverse-proxy.md, "One DNS name").
//!
//! Behind a reverse proxy devices need a host name of their own, because they accept only a
//! certificate from MyDM's CA while browsers need a public one on the console's name. When that name
//! is `mydm-device.<console name>`, agents that can't resolve it connect to `<console name>` instead.
//! TLS still names, and the certificate must still be for, the full device name, so the proxy picks
//! the right host and nothing about what a device trusts changes. Java twin: `core/DeviceAddress`.

/// First label of a device address that may go without a DNS record.
pub const LABEL: &str = "mydm-device";

/// The name to connect to when `host` can't be resolved: what follows `mydm-device.`, if that is
/// still a full name.
pub fn dns_fallback(host: &str) -> Option<&str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let (label, parent) = host.split_once('.')?;
    (label.eq_ignore_ascii_case(LABEL) && parent.contains('.') && !parent.starts_with('.'))
        .then_some(parent)
}

/// `address` (a URL or a host) as people see it: with the console's name in place of
/// `mydm-device.<console name>`, which need not be in DNS (owner, 24 Dec 2026: never show a name
/// that doesn't resolve). Only for showing: agents connect to, and trust, the address as it is.
pub fn shown(address: &str) -> String {
    let start = address.find("://").map_or(0, |i| i + 3);
    let end = address[start..]
        .find(['/', ':', '?', '#'])
        .map_or(address.len(), |i| start + i);
    match dns_fallback(&address[start..end]) {
        Some(parent) => format!("{}{parent}{}", &address[..start], &address[end..]),
        None => address.to_string(),
    }
}

/// `text` (an error message, for example) with the console's name wherever it names a
/// `mydm-device.<console name>`. Only for showing, like [`shown`].
pub fn shown_in(text: &str) -> String {
    let in_host = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(in_host) {
        let end = rest[start..]
            .find(|c| !in_host(c))
            .map_or(rest.len(), |i| start + i);
        // A final dot ends the sentence, not the name.
        let word = rest[start..end].trim_end_matches('.');
        out.push_str(&rest[..start]);
        out.push_str(dns_fallback(word).unwrap_or(word));
        rest = &rest[start + word.len()..];
        if word.is_empty() {
            // Only dots: pass them on, or the loop would stay here.
            out.push_str(&rest[..end - start]);
            rest = &rest[end - start..];
        }
    }
    out + rest
}

/// The console's address for a device address `mydm-device.<console name>`; `None` for any other.
pub fn console_address(address: &str) -> Option<String> {
    let s = shown(address);
    (s != address).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::{dns_fallback, shown, shown_in};

    #[test]
    fn messages_name_what_resolves() {
        for (text, want) in [
            (
                "cannot reach https://mydm-device.mdm.example.org:8443/x: dns error",
                "cannot reach https://mdm.example.org:8443/x: dns error",
            ),
            (
                "not valid for name \"MyDM-Device.mdm.example.org\"... yet, mydm-device.a.b.",
                "not valid for name \"mdm.example.org\"... yet, a.b.",
            ),
            (
                "Größe … mydm-device-sso.json é",
                "Größe … mydm-device-sso.json é",
            ),
            ("mydm-device", "mydm-device"),
            ("...", "..."),
            ("", ""),
        ] {
            assert_eq!(shown_in(text), want);
        }
    }

    #[test]
    fn people_see_the_name_that_resolves() {
        for (address, want) in [
            (
                "https://mydm-device.mdm.example.org",
                "https://mdm.example.org",
            ),
            (
                "https://mydm-device.mdm.example.org:8443/x",
                "https://mdm.example.org:8443/x",
            ),
            ("mydm-device.mdm.example.org", "mdm.example.org"),
            (
                "https://mdm.example.org:8443",
                "https://mdm.example.org:8443",
            ),
            (
                "https://mdm-device.example.org",
                "https://mdm-device.example.org",
            ),
            ("http://[fd00::5]:8081", "http://[fd00::5]:8081"),
            ("", ""),
        ] {
            assert_eq!(shown(address), want);
        }
    }

    #[test]
    fn only_the_fixed_label_falls_back() {
        assert_eq!(
            dns_fallback("mydm-device.mdm.example.org"),
            Some("mdm.example.org")
        );
        assert_eq!(
            dns_fallback("MyDM-Device.mdm.example.org."),
            Some("mdm.example.org")
        );
        for host in [
            "mdm.example.org",
            "mdm-device.example.org",
            "x.mydm-device.example.org",
            "mydm-device.org",
            "mydm-device",
            "mydm-device..org",
            "192.0.2.1",
            "",
        ] {
            assert_eq!(dns_fallback(host), None, "{host}");
        }
    }
}
