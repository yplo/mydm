// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.firewall@1`: the host firewall on, a default for incoming connections, and allow and
//! block rules (PLAN.md, Plugins: firewall).
//!
//! Linux: one nftables table per setting (`inet mydm_<id>`) loaded atomically from
//! `/etc/mydm/firewall/<id>.nft`; the agent reloads it at start. Windows: Windows Defender
//! Firewall on every profile with the default inbound action, and the rules in the group
//! `MyDM <id>`; the profile state found before the first change is kept for undo.
//!
//! Drift: after applying, the plugin reads the firewall back (`nft list table`, or the profiles
//! and the group's rules through PowerShell) and keeps a hash of that listing with a hash of the
//! wanted value. A later sync that reads a different listing applies again, so a rule changed or
//! deleted by hand, or a firewall turned off, is put back.

use super::conf;
use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::Platform;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::Path;

pub struct Firewall;

#[derive(Debug, Clone, PartialEq)]
struct Rule {
    name: String,
    inbound: bool,
    allow: bool,
    /// `tcp`, `udp`, `icmp` or `any`.
    protocol: String,
    /// `(low, high)` port ranges; empty = every port.
    ports: Vec<(u16, u16)>,
    remote: Vec<(IpAddr, Option<u8>)>,
}

#[derive(Debug, Clone, PartialEq)]
struct Wanted {
    block_inbound: bool,
    rules: Vec<Rule>,
}

fn parse(value: &Value) -> Result<Wanted, String> {
    let block_inbound = match value["default_inbound"].as_str() {
        Some("block") => true,
        Some("allow") => false,
        other => {
            return Err(format!(
                "default_inbound must be block or allow, not {other:?}"
            ))
        }
    };
    let mut rules = vec![];
    for r in value["rules"].as_array().into_iter().flatten() {
        let name = r["name"].as_str().unwrap_or_default();
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || " ._()-".contains(c))
        {
            return Err(format!("invalid rule name {name:?}"));
        }
        let inbound = match r["direction"].as_str() {
            Some("in") => true,
            Some("out") => false,
            d => return Err(format!("{name}: direction must be in or out, not {d:?}")),
        };
        let allow = match r["action"].as_str() {
            Some("allow") => true,
            Some("block") => false,
            a => return Err(format!("{name}: action must be allow or block, not {a:?}")),
        };
        let protocol = match r["protocol"].as_str() {
            Some(p @ ("tcp" | "udp" | "icmp" | "any")) => p.to_string(),
            p => return Err(format!("{name}: unknown protocol {p:?}")),
        };
        let mut ports = vec![];
        for p in r["ports"].as_array().into_iter().flatten() {
            let s = p.as_str().unwrap_or_default();
            let (a, b) = s.split_once('-').unwrap_or((s, s));
            match (a.parse::<u16>(), b.parse::<u16>()) {
                (Ok(a), Ok(b)) if a >= 1 && a <= b => ports.push((a, b)),
                _ => return Err(format!("{name}: invalid port {s:?}")),
            }
        }
        if !ports.is_empty() && !matches!(protocol.as_str(), "tcp" | "udp") {
            return Err(format!("{name}: ports need protocol tcp or udp"));
        }
        let mut remote = vec![];
        for a in r["remote"].as_array().into_iter().flatten() {
            let s = a.as_str().unwrap_or_default();
            let (ip, len) = match s.split_once('/') {
                Some((ip, len)) => (ip, Some(len)),
                None => (s, None),
            };
            let ip: IpAddr = ip
                .parse()
                .map_err(|_| format!("{name}: invalid address {s:?}"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = match len {
                None => None,
                Some(l) => match l.parse::<u8>() {
                    Ok(l) if l <= max => Some(l),
                    _ => return Err(format!("{name}: invalid prefix length in {s:?}")),
                },
            };
            remote.push((ip, len));
        }
        rules.push(Rule {
            name: name.to_string(),
            inbound,
            allow,
            protocol,
            ports,
            remote,
        });
    }
    Ok(Wanted {
        block_inbound,
        rules,
    })
}

fn addr(a: &(IpAddr, Option<u8>)) -> String {
    match a.1 {
        Some(l) => format!("{}/{l}", a.0),
        None => a.0.to_string(),
    }
}

fn port_list(r: &Rule) -> Vec<String> {
    r.ports
        .iter()
        .map(|(a, b)| {
            if a == b {
                a.to_string()
            } else {
                format!("{a}-{b}")
            }
        })
        .collect()
}

fn sha(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

// ---- Linux: nftables ------------------------------------------------------------------------

fn table_name(id: &str) -> String {
    format!("mydm_{}", conf::file_id(id).replace('-', "_"))
}

/// nftables lines for one rule: one per address family when remote addresses of both are given.
fn nft_rule(r: &Rule) -> Vec<String> {
    let verdict = if r.allow { "accept" } else { "drop" };
    let dir = if r.inbound { "saddr" } else { "daddr" };
    let proto = match r.protocol.as_str() {
        "tcp" | "udp" if !r.ports.is_empty() => {
            format!("{} dport {{ {} }} ", r.protocol, port_list(r).join(", "))
        }
        "tcp" | "udp" => format!("meta l4proto {} ", r.protocol),
        "icmp" => "meta l4proto { icmp, ipv6-icmp } ".to_string(),
        _ => String::new(),
    };
    let comment = format!("comment \"{}\"", r.name);
    if r.remote.is_empty() {
        return vec![format!("{proto}{verdict} {comment}")];
    }
    let mut out = vec![];
    for (fam, v4) in [("ip", true), ("ip6", false)] {
        let set: Vec<String> = r
            .remote
            .iter()
            .filter(|a| a.0.is_ipv4() == v4)
            .map(addr)
            .collect();
        if !set.is_empty() {
            out.push(format!(
                "{fam} {dir} {{ {} }} {proto}{verdict} {comment}",
                set.join(", ")
            ));
        }
    }
    out
}

fn nft_ruleset(table: &str, w: &Wanted, allow: &[(IpAddr, u16)]) -> String {
    let mut s = String::from("# Managed by the MyDM agent (desktop.firewall@1)\n");
    // Declare, delete and recreate in one transaction: nft -f applies the file atomically.
    s += &format!("table inet {table}\ndelete table inet {table}\ntable inet {table} {{\n");
    for inbound in [true, false] {
        let (chain, hook) = if inbound {
            ("input", "input")
        } else {
            ("output", "output")
        };
        let policy = if inbound && w.block_inbound {
            "drop"
        } else {
            "accept"
        };
        s += &format!(
            "  chain {chain} {{\n    type filter hook {hook} priority filter; policy {policy};\n"
        );
        if inbound {
            s += "    iif \"lo\" accept\n";
        }
        s += "    ct state established,related accept\n";
        if inbound {
            s += "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-router-solicit } accept\n";
        }
        // MyDM's own addresses before anything that could drop them: a drop in this table
        // would win over an accept anywhere else (docs/design/server-access-policy.md).
        if !inbound {
            for line in super::server_access::nft_lines(allow) {
                s += &format!("    {line}\n");
            }
        }
        // Block rules first: they win over allow rules, as on Windows.
        for allow in [false, true] {
            for r in w
                .rules
                .iter()
                .filter(|r| r.inbound == inbound && r.allow == allow)
            {
                for line in nft_rule(r) {
                    s += &format!("    {line}\n");
                }
            }
        }
        s += "  }\n";
    }
    s += "}\n";
    s
}

fn apply_linux(
    sys: &dyn Sys,
    id: &str,
    w: &Wanted,
    value_hash: &str,
    prev: Option<&Value>,
) -> Applied {
    let table = table_name(id);
    let file = format!("/etc/mydm/firewall/{}.nft", conf::file_id(id));
    let base = json!({"table": table, "file": file});
    let listing = |sys: &dyn Sys| -> Option<String> {
        match sys.run("nft", &["list", "table", "inet", &table]) {
            Ok(o) if o.ok() => Some(o.stdout),
            _ => None,
        }
    };
    let content = nft_ruleset(&table, w, &super::server_access::held_allow(sys));
    let wrote = match conf::apply_file(sys, &file, &content, 0o600) {
        Ok(c) => c,
        Err(e) => return Applied::failed(e.to_string(), Some(base)),
    };
    let held = prev.filter(|p| p["value"].as_str() == Some(value_hash));
    if !wrote {
        if let (Some(p), Some(l)) = (held, listing(sys)) {
            if p["listing"].as_str() == Some(&sha(&l)) {
                return Applied::ok(false, Some(p.clone()));
            }
        }
    }
    match sys.run("nft", &["-f", &file]) {
        Ok(o) if o.ok() => {}
        Ok(o) => return Applied::failed(format!("nft: {}", o.text()), Some(base)),
        Err(e) => {
            return Applied::failed(
                format!("nft not available ({e}): install nftables"),
                Some(base),
            )
        }
    }
    let Some(l) = listing(sys) else {
        return Applied::failed("the table is missing after loading it", Some(base));
    };
    let mut rec = base;
    rec["value"] = json!(value_hash);
    rec["listing"] = json!(sha(&l));
    Applied::ok(true, Some(rec))
}

fn remove_linux(sys: &dyn Sys, record: &Value) -> Result<(), String> {
    if let Some(t) = record["table"].as_str() {
        // Not there (already gone, or never loaded) is fine.
        let _ = sys.run("nft", &["delete", "table", "inet", t]);
    }
    if let Some(f) = record["file"].as_str() {
        sys.remove(Path::new(f)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

// ---- Windows: Windows Defender Firewall through PowerShell ------------------------------------

fn group(id: &str) -> String {
    format!("MyDM {}", conf::file_id(id))
}

/// PowerShell that leaves in `$other` the products that took over Windows' firewall (rule category 2,
/// `NET_FW_RULE_CATEGORY_FIREWALL`): while there is one, Windows' rules are kept but filter nothing,
/// and its profiles may still say they are on. Where Windows can't say, the list is empty.
pub(crate) const PS_OTHER: &str = "$other = @(try { $f = New-Object -ComObject HNetCfg.FwProducts; \
     for ($i = 0; $i -lt $f.Count; $i++) { $x = $f.Item($i); if (@($x.RuleCategories) -contains 2) { \"$($x.DisplayName)\" } } } catch { }); ";

/// PowerShell that prints the profiles and the group's rules as JSON: what drift is checked
/// against, and where the profile state before the first change comes from. `other` is there only
/// when another product runs the firewall, so the listing of every other PC stays as it was.
fn ps_read(group: &str) -> String {
    format!(
        "$ErrorActionPreference='Stop'; {PS_OTHER}\
         $p = @(Get-NetFirewallProfile | ForEach-Object {{ [ordered]@{{name=\"$($_.Name)\"; enabled=\"$($_.Enabled)\"; inbound=\"$($_.DefaultInboundAction)\"}} }}); \
         $r = @(Get-NetFirewallRule -Group '{group}' -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object {{ \
           $pf = $_ | Get-NetFirewallPortFilter; $af = $_ | Get-NetFirewallAddressFilter; \
           [ordered]@{{name=$_.Name; display=$_.DisplayName; enabled=\"$($_.Enabled)\"; direction=\"$($_.Direction)\"; action=\"$($_.Action)\"; \
             protocol=\"$($pf.Protocol)\"; local=(@($pf.LocalPort) -join ','); remoteport=(@($pf.RemotePort) -join ','); remote=(@($af.RemoteAddress) -join ',')}} }}); \
         $o = [ordered]@{{profiles=$p; rules=$r}}; if ($other.Count) {{ $o.other = $other }}; \
         ConvertTo-Json -Compress -Depth 4 $o"
    )
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn ps_apply(group: &str, id: &str, w: &Wanted) -> String {
    let mut s = format!(
        "$ErrorActionPreference='Stop'; \
         Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction {}; \
         Get-NetFirewallRule -Group '{group}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; ",
        if w.block_inbound { "Block" } else { "Allow" }
    );
    let mut n = 0;
    for r in &w.rules {
        let protos: Vec<&str> = match r.protocol.as_str() {
            "tcp" => vec!["TCP"],
            "udp" => vec!["UDP"],
            "icmp" => vec!["ICMPv4", "ICMPv6"],
            _ => vec!["Any"],
        };
        for p in protos {
            n += 1;
            s += &format!(
                "New-NetFirewallRule -Group '{group}' -Name 'MyDM-{}-{n:03}' -DisplayName {} -Direction {} -Action {} -Protocol {p}",
                conf::file_id(id),
                ps_quote(&r.name),
                if r.inbound { "Inbound" } else { "Outbound" },
                if r.allow { "Allow" } else { "Block" },
            );
            if !r.ports.is_empty() {
                s += &format!(
                    " -{} {}",
                    if r.inbound { "LocalPort" } else { "RemotePort" },
                    port_list(r).join(",")
                );
            }
            if !r.remote.is_empty() {
                let a: Vec<String> = r.remote.iter().map(addr).collect();
                s += &format!(" -RemoteAddress {}", a.join(","));
            }
            s += " | Out-Null; ";
        }
    }
    s
}

fn powershell(sys: &dyn Sys, script: &str) -> Result<String, String> {
    match sys.run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    ) {
        Ok(o) if o.ok() => Ok(o.stdout),
        Ok(o) => Err(o.text()),
        Err(e) => Err(e.to_string()),
    }
}

/// The product that filters instead of Windows' firewall, from what `ps_read` printed.
fn other_firewall(listing: &str) -> Option<String> {
    let v: Value = serde_json::from_str(listing.trim()).ok()?;
    let names: Vec<&str> = v["other"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    (!names.is_empty()).then(|| names.join(", ").chars().take(100).collect())
}

/// What the setting reports once its rules are in place. Rules that filter nothing are never
/// reported as working; they stay, so they count as soon as the other product is gone.
fn windows_outcome(changed: bool, listing: &str, rec: Option<Value>) -> Applied {
    match other_firewall(listing) {
        Some(name) => Applied::failed(
            format!(
                "{name} runs this PC's firewall, so these rules are in place but filter nothing: \
                 set them in that product, or turn its firewall off"
            ),
            rec,
        ),
        None => Applied::ok(changed, rec),
    }
}

fn apply_windows(
    sys: &dyn Sys,
    id: &str,
    w: &Wanted,
    value_hash: &str,
    prev: Option<&Value>,
) -> Applied {
    let g = group(id);
    let read = match powershell(sys, &ps_read(&g)) {
        Ok(r) => r,
        Err(e) => return Applied::failed(format!("reading the firewall: {e}"), prev.cloned()),
    };
    // The profiles as they were before the agent first changed them (for undo).
    let before = match prev.map(|p| p["before"].clone()).filter(|b| !b.is_null()) {
        Some(b) => b,
        None => serde_json::from_str::<Value>(read.trim())
            .map(|v| v["profiles"].clone())
            .unwrap_or(Value::Null),
    };
    let base = json!({"group": g, "before": before});
    if prev.is_some_and(|p| {
        p["value"].as_str() == Some(value_hash) && p["listing"].as_str() == Some(&sha(read.trim()))
    }) {
        return windows_outcome(false, &read, prev.cloned());
    }
    if let Err(e) = powershell(sys, &ps_apply(&g, id, w)) {
        return Applied::failed(format!("applying the firewall: {e}"), Some(base));
    }
    let after = match powershell(sys, &ps_read(&g)) {
        Ok(r) => r,
        Err(e) => return Applied::failed(format!("reading the firewall: {e}"), Some(base)),
    };
    let mut rec = base;
    rec["value"] = json!(value_hash);
    rec["listing"] = json!(sha(after.trim()));
    windows_outcome(true, &after, Some(rec))
}

fn remove_windows(sys: &dyn Sys, record: &Value) -> Result<(), String> {
    let mut s = String::from("$ErrorActionPreference='Stop'; ");
    if let Some(g) = record["group"].as_str() {
        s += &format!(
            "Get-NetFirewallRule -Group {} -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; ",
            ps_quote(g)
        );
    }
    for p in record["before"].as_array().into_iter().flatten() {
        let name = p["name"].as_str().unwrap_or_default();
        if !matches!(name, "Domain" | "Private" | "Public") {
            continue;
        }
        let enabled = if p["enabled"].as_str() == Some("False") {
            "False"
        } else {
            "True"
        };
        let inbound = match p["inbound"].as_str() {
            Some("Allow") => "Allow",
            Some("Block") => "Block",
            _ => "NotConfigured",
        };
        s += &format!(
            "Set-NetFirewallProfile -Profile {name} -Enabled {enabled} -DefaultInboundAction {inbound}; "
        );
    }
    powershell(sys, &s).map(|_| ())
}

impl Plugin for Firewall {
    fn name(&self) -> &'static str {
        "desktop.firewall"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        crate::winver::needs_windows_10(sys)
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let w = match parse(value) {
            Ok(w) => w,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let value_hash = sha(&value.to_string());
        match sys.platform() {
            Platform::Windows => apply_windows(sys, id, &w, &value_hash, prev),
            _ => apply_linux(sys, id, &w, &value_hash, prev),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if record.get("group").is_some() {
            remove_windows(sys, record)
        } else {
            remove_linux(sys, record)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;

    fn value() -> Value {
        json!({
            "default_inbound": "block",
            "rules": [
                {"name": "SSH from admins", "direction": "in", "action": "allow", "protocol": "tcp",
                 "ports": ["22"], "remote": ["10.0.0.0/8", "fd00::/8"]},
                {"name": "No telnet", "direction": "in", "action": "block", "protocol": "tcp", "ports": ["23"]},
                {"name": "Ping", "direction": "in", "action": "allow", "protocol": "icmp"},
                {"name": "No SMB out", "direction": "out", "action": "block", "protocol": "tcp", "ports": ["139", "445"]},
                {"name": "Web", "direction": "in", "action": "allow", "protocol": "tcp", "ports": ["8000-8100"]}
            ]
        })
    }

    #[test]
    fn rejects_bad_values() {
        for bad in [
            json!({"default_inbound": "drop"}),
            json!({"default_inbound": "block", "rules": [{"name": "x", "direction": "in", "action": "allow", "protocol": "icmp", "ports": ["1"]}]}),
            json!({"default_inbound": "block", "rules": [{"name": "x", "direction": "in", "action": "allow", "protocol": "tcp", "ports": ["9-1"]}]}),
            json!({"default_inbound": "block", "rules": [{"name": "x", "direction": "in", "action": "allow", "protocol": "tcp", "remote": ["10.0.0.0/33"]}]}),
            json!({"default_inbound": "block", "rules": [{"name": "x'; rm", "direction": "in", "action": "allow", "protocol": "tcp"}]}),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn linux_ruleset_blocks_first_and_splits_families() {
        let w = parse(&value()).unwrap();
        let s = nft_ruleset("mydm_default", &w, &[]);
        assert!(s.contains("table inet mydm_default\ndelete table inet mydm_default\n"));
        assert!(s.contains("policy drop;"));
        assert!(s.contains(
            "ip saddr { 10.0.0.0/8 } tcp dport { 22 } accept comment \"SSH from admins\""
        ));
        assert!(s.contains("ip6 saddr { fd00::/8 } tcp dport { 22 } accept"));
        assert!(s.contains("tcp dport { 8000-8100 } accept"));
        assert!(s.contains("meta l4proto { icmp, ipv6-icmp } accept"));
        assert!(s.contains("tcp dport { 139, 445 } drop comment \"No SMB out\""));
        // The block rule comes before every allow rule of its chain.
        assert!(s.find("No telnet").unwrap() < s.find("SSH from admins").unwrap());
        // Outgoing default stays open.
        let out = &s[s.find("chain output").unwrap()..];
        assert!(out.contains("policy accept;"));
    }

    #[test]
    fn linux_applies_checks_drift_and_undoes() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer(
            "nft list table inet mydm_default",
            0,
            "table inet mydm_default { v1 }",
        );
        let a = Firewall.apply(&sys, "default", &value(), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(sys
            .ran()
            .contains(&"nft -f /etc/mydm/firewall/default.nft".to_string()));
        let rec = a.record.unwrap();
        // Same listing: compliant, nothing loaded.
        let n = sys.ran().len();
        let b = Firewall.apply(&sys, "default", &value(), Some(&rec));
        assert_eq!(b.state, SettingState::Compliant);
        assert!(!sys.ran()[n..].iter().any(|c| c.starts_with("nft -f")));
        // Someone changed the table: loaded again.
        sys.answer(
            "nft list table inet mydm_default",
            0,
            "table inet mydm_default { edited }",
        );
        let c = Firewall.apply(&sys, "default", &value(), Some(&rec));
        assert_eq!(c.state, SettingState::Applied);
        // Table gone and nft missing: failed with a reason.
        sys.answer("nft", 127, "");
        let d = Firewall.apply(&sys, "default", &value(), Some(&rec));
        assert_eq!(d.state, SettingState::Failed);
        Firewall.remove(&sys, &rec).unwrap();
        assert!(sys
            .ran()
            .contains(&"nft delete table inet mydm_default".to_string()));
        assert!(sys.file("/etc/mydm/firewall/default.nft").is_none());
    }

    #[test]
    fn windows_applies_keeps_previous_profiles_and_restores_them() {
        let sys = FakeSys::new(Platform::Windows);
        let before = r#"{"profiles":[{"name":"Domain","enabled":"True","inbound":"NotConfigured"},{"name":"Private","enabled":"False","inbound":"Allow"},{"name":"Public","enabled":"True","inbound":"Block"}],"rules":[]}"#;
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $ErrorActionPreference='Stop'; $other",
            0,
            before,
        );
        let a = Firewall.apply(&sys, "default", &value(), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let apply = sys
            .ran()
            .into_iter()
            .find(|c| c.contains("Set-NetFirewallProfile"))
            .unwrap();
        assert!(apply.contains("-DefaultInboundAction Block"));
        assert!(apply.contains("-Name 'MyDM-default-001' -DisplayName 'SSH from admins' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 -RemoteAddress 10.0.0.0/8,fd00::/8"));
        assert!(
            apply.contains("-Direction Outbound -Action Block -Protocol TCP -RemotePort 139,445")
        );
        assert!(apply.contains("-Protocol ICMPv4") && apply.contains("-Protocol ICMPv6"));
        let rec = a.record.unwrap();
        assert_eq!(rec["before"][1]["enabled"], "False");
        // Unchanged firewall: compliant.
        assert_eq!(
            Firewall.apply(&sys, "default", &value(), Some(&rec)).state,
            SettingState::Compliant
        );
        // A changed value is applied even though the firewall reads the same.
        let mut v = value();
        v["default_inbound"] = json!("allow");
        assert_eq!(
            Firewall.apply(&sys, "default", &v, Some(&rec)).state,
            SettingState::Applied
        );
        Firewall.remove(&sys, &rec).unwrap();
        let undo = sys.ran().last().unwrap().clone();
        assert!(undo.contains("Remove-NetFirewallRule"));
        assert!(undo.contains(
            "Set-NetFirewallProfile -Profile Private -Enabled False -DefaultInboundAction Allow"
        ));
        assert!(undo.contains("Set-NetFirewallProfile -Profile Domain -Enabled True -DefaultInboundAction NotConfigured"));
    }

    #[test]
    fn another_products_firewall_is_never_reported_as_ours() {
        let sys = FakeSys::new(Platform::Windows);
        let read = "powershell.exe -NoProfile -NonInteractive -Command $ErrorActionPreference='Stop'; $other";
        let profiles = r#""profiles":[{"name":"Domain","enabled":"True","inbound":"NotConfigured"}],"rules":[]"#;
        sys.answer(
            read,
            0,
            &format!(r#"{{{profiles},"other":["Contoso Shield"]}}"#),
        );
        let a = Firewall.apply(&sys, "default", &value(), None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a
            .detail
            .unwrap()
            .contains("Contoso Shield runs this PC's firewall"));
        // The rules are there all the same, and the next round doesn't write them again.
        let writes = |sys: &FakeSys| {
            sys.ran()
                .iter()
                .filter(|c| c.contains("Set-NetFirewallProfile"))
                .count()
        };
        assert_eq!(writes(&sys), 1);
        let rec = a.record.unwrap();
        let again = Firewall.apply(&sys, "default", &value(), Some(&rec));
        assert_eq!((again.state, writes(&sys)), (SettingState::Failed, 1));
        // The product is gone: Windows filters again.
        sys.answer(read, 0, &format!("{{{profiles}}}"));
        let a = Firewall.apply(&sys, "default", &value(), again.record.as_ref());
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
    }
}
