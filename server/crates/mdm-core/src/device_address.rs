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

#[cfg(test)]
mod tests {
    use super::dns_fallback;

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
