// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Cutting a device off from the network (docs/design/ransomware-protection.md, "What happens to
//! the program", step 5; security path). Only the MyDM server and the servers for names and
//! addresses stay reachable, so an admin can end it and reports still arrive.
//!
//! Linux: the nftables table `inet mydm_isolation`. Windows: block rules of Windows Defender
//! Firewall in the group `MyDM isolation`; they win over every allow rule, and since a block rule
//! can't have exceptions, they name every address but those that stay.

use crate::plugins::firewall::PS_OTHER;
use crate::sys::Sys;
use mdm_core::Platform;
use std::collections::BTreeSet;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;

const TABLE: &str = "mydm_isolation";
const GROUP: &str = "MyDM isolation";

/// The addresses of the server and of the device's name and address servers.
pub fn reachable(sys: &dyn Sys, server: &str) -> Vec<IpAddr> {
    let mut keep = BTreeSet::new();
    if let Ok(u) = reqwest::Url::parse(server) {
        let port = u.port_or_known_default().unwrap_or(443);
        match u.host_str().map(|h| h.trim_matches(['[', ']'])) {
            Some(h) if h.parse::<IpAddr>().is_ok() => keep.extend(h.parse::<IpAddr>()),
            Some(h) if sys.is_real() => keep.extend(
                (h, port)
                    .to_socket_addrs()
                    .into_iter()
                    .flatten()
                    .map(|a| a.ip()),
            ),
            _ => {}
        }
    }
    if sys.platform() == Platform::Windows {
        let script =
            "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | \
            ForEach-Object { $_.DNSServerSearchOrder; $_.DHCPServer }; \
            (Get-DnsClientServerAddress -AddressFamily IPv6).ServerAddresses";
        if let Ok(o) = powershell(sys, script) {
            keep.extend(addresses(&o));
        }
        // A new address is asked for by broadcast.
        keep.insert(IpAddr::from([255, 255, 255, 255]));
    } else {
        for f in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
            let t = sys.read_string(Path::new(f)).ok().flatten();
            let t = t.unwrap_or_default();
            keep.extend(
                t.lines()
                    .filter_map(|l| l.trim().strip_prefix("nameserver"))
                    .flat_map(addresses),
            );
        }
    }
    keep.retain(|a| !a.is_loopback() && !a.is_unspecified());
    keep.into_iter().collect()
}

/// Addresses in a text, without IPv6 zones.
fn addresses(text: &str) -> Vec<IpAddr> {
    text.split_whitespace()
        .filter_map(|w| w.split('%').next()?.parse().ok())
        .collect()
}

fn powershell(sys: &dyn Sys, script: &str) -> Result<String, String> {
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", script],
        )
        .map_err(|e| e.to_string())?;
    if o.ok() {
        Ok(o.text())
    } else {
        Err(o.text().trim().chars().take(300).collect())
    }
}

/// Cuts the device off, or renews that with the addresses as they are now.
pub fn on(sys: &dyn Sys, keep: &[IpAddr]) -> Result<(), String> {
    match sys.platform() {
        Platform::Windows => {
            let t = powershell(sys, &windows_script(keep))?;
            if t.trim().ends_with("cut off") {
                Ok(())
            } else {
                Err(t.trim().chars().take(300).collect())
            }
        }
        Platform::Linux => {
            let rules = ruleset(keep);
            match sys.run_input("nft", &["-f", "-"], rules.as_bytes()) {
                Ok(o) if o.ok() => Ok(()),
                Ok(o) => Err(format!("nft: {}", o.text().trim())),
                Err(e) => Err(format!("nft isn't available ({e}): install nftables")),
            }
        }
        _ => Err("this system can't be cut off".into()),
    }
}

/// Puts it back on the network; fine when it was never cut off.
pub fn off(sys: &dyn Sys) -> Result<(), String> {
    match sys.platform() {
        Platform::Windows => powershell(
            sys,
            &format!(
                "$ErrorActionPreference='Stop'; $r = @(Get-NetFirewallRule -Group '{GROUP}' -ErrorAction SilentlyContinue); \
                 if ($r) {{ $r | Remove-NetFirewallRule }}"
            ),
        )
        .map(|_| ()),
        Platform::Linux => {
            // Declared first, so deleting it can't fail for its absence.
            let rules = format!("table inet {TABLE}\ndelete table inet {TABLE}\n");
            match sys.run_input("nft", &["-f", "-"], rules.as_bytes()) {
                Ok(o) if o.ok() => Ok(()),
                Ok(o) => Err(format!("nft: {}", o.text().trim())),
                Err(e) => Err(format!("nft: {e}")),
            }
        }
        _ => Ok(()),
    }
}

/// New rules first, then the old ones go, so there is no gap. Windows accepts the rules while a
/// profile's firewall is off or another product filters in its place, where they do nothing: that
/// is an error, and nothing stays.
fn windows_script(keep: &[IpAddr]) -> String {
    let ranges: Vec<String> = mdm_core::ransomware::all_but(keep)
        .iter()
        .map(|(a, b)| {
            if a == b {
                format!("'{a}'")
            } else {
                format!("'{a}-{b}'")
            }
        })
        .collect();
    format!(
        "$ErrorActionPreference='Stop'; {PS_OTHER}\
         if ($other.Count) {{ \"$($other -join ', ') runs this PC's firewall, so Windows can't cut it off\"; exit 0 }}; \
         if (@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object {{ $_.Enabled -ne 'True' }}).Count) {{ 'Windows Defender Firewall is off'; exit 0 }}; \
         $old = @(Get-NetFirewallRule -Group '{GROUP}' -ErrorAction SilentlyContinue); \
         $to = @({}); \
         foreach ($d in 'Inbound','Outbound') {{ New-NetFirewallRule -DisplayName \"MyDM: cut off ($d)\" -Group '{GROUP}' \
         -Direction $d -Action Block -Profile Any -RemoteAddress $to | Out-Null }}; \
         if ($old) {{ $old | Remove-NetFirewallRule }}; \
         if (@(Get-NetFirewallRule -PolicyStore ActiveStore -Group '{GROUP}' | Where-Object {{ $_.Enabled -eq 'True' }}).Count -lt 2) {{ 'Windows did not take the rules' }} else {{ 'cut off' }}",
        ranges.join(",")
    )
}

/// The table, replaced in one step.
fn ruleset(keep: &[IpAddr]) -> String {
    let side = |dir: &str| {
        let mut s = String::new();
        for a in keep {
            let family = if a.is_ipv4() { "ip" } else { "ip6" };
            s.push_str(&format!("    {family} {dir} {a} accept\n"));
        }
        s
    };
    // Addresses (DHCP from its privileged ports) and finding neighbours stay.
    let neighbours = "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept";
    format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n\
         \x20 chain in {{\n    type filter hook input priority -300; policy drop;\n    iif \"lo\" accept\n{}\
         \x20   udp sport 67 udp dport 68 accept\n    udp sport 547 udp dport 546 accept\n    {neighbours}\n  }}\n\
         \x20 chain out {{\n    type filter hook output priority -300; policy drop;\n    oif \"lo\" accept\n{}\
         \x20   udp sport 68 udp dport 67 accept\n    udp sport 546 udp dport 547 accept\n    {neighbours}\n  }}\n\
         \x20 chain through {{\n    type filter hook forward priority -300; policy drop;\n  }}\n}}\n",
        side("saddr"),
        side("daddr"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn linux_keeps_the_server_and_its_helpers() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/resolv.conf", "nameserver 127.0.0.53\n");
        sys.put(
            "/run/systemd/resolve/resolv.conf",
            "# made by systemd\nnameserver 192.0.2.1\nnameserver fe80::1%ens3\n",
        );
        let keep = reachable(&sys, "https://198.51.100.7:8443");
        let want: Vec<IpAddr> = ["192.0.2.1", "198.51.100.7", "fe80::1"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        assert_eq!(keep, want);
        on(&sys, &keep).unwrap();
        let r = ruleset(&keep);
        assert!(
            r.contains("ip daddr 198.51.100.7 accept") && r.contains("ip6 saddr fe80::1 accept")
        );
        assert_eq!(r.matches("policy drop").count(), 3);
        off(&sys).unwrap();
        assert!(
            sys.ran()
                .iter()
                .filter(|c| c.starts_with("nft -f -"))
                .count()
                == 2
        );
    }

    #[test]
    fn windows_needs_its_firewall() {
        let sys = FakeSys::new(Platform::Windows);
        let keep = ["198.51.100.7".parse().unwrap()];
        let s = windows_script(&keep);
        assert!(s.contains("'198.51.100.8-255.255.255.255'") && !s.contains('\n'));
        sys.answer("powershell.exe", 0, "Windows Defender Firewall is off\r\n");
        assert!(on(&sys, &keep).unwrap_err().contains("is off"));
        // Another product filters instead: asked before any rule is written.
        assert!(s.find("HNetCfg.FwProducts").unwrap() < s.find("New-NetFirewallRule").unwrap());
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("powershell.exe", 0, "cut off\r\n");
        on(&sys, &keep).unwrap();
    }
}
