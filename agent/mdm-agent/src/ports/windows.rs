// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Listening ports on Windows 10 and later, through Windows Defender Firewall.
//!
//! - Training turns on the firewall's own log of allowed and dropped connections and counts the
//!   incoming ones. The log settings found before are put back when it ends.
//! - `enforce` works in the local group policy store: every profile on, incoming connections
//!   blocked by default, and rules made on the PC itself (by installers, mostly) not used. What
//!   stays open is MyDM's exceptions, a domain's group policy, and what networking itself needs
//!   (DHCP, IPv6 neighbour discovery). Block rules made on the PC, and outgoing rules where
//!   outgoing connections are blocked by default, are copied so they keep working.
//! - Outgoing connections aren't touched, so the PC always reaches MyDM.

use super::{
    exceptions, finish, keep_section, load, mode, resolve, save, section, supported, Book,
    Listener, Resolved, Seen,
};
use crate::sys::Sys;
use chrono::{DateTime, Duration, Utc};
use mdm_core::policy::MergedPolicy;
use mdm_core::ports::{Mode, Rule};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// What was there before MyDM changed it, and where reading the log stopped.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Kept {
    /// Log settings per profile before training turned the log on.
    #[serde(default)]
    pub log_before: Option<Value>,
    /// The profiles of the local group policy store before ports were closed.
    #[serde(default)]
    pub policy_before: Option<Value>,
    /// Hash of the mode and exceptions in place, and of what the store held after that.
    #[serde(default)]
    wanted: Option<String>,
    #[serde(default)]
    listing: Option<String>,
    /// The exceptions as worked out for the rules in place.
    #[serde(default)]
    open: Vec<Resolved>,
    #[serde(default)]
    looked_at: Option<DateTime<Utc>>,
    /// Log file to the position read so far.
    #[serde(default)]
    read_to: BTreeMap<PathBuf, u64>,
}

const LOG_KB: u64 = 16_384;

fn sha(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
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

/// Listeners with their program and services, the firewall's state, and what MyDM put there.
pub fn ps_read() -> String {
    format!(
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; {}\
         $svc=@{{}}; Get-CimInstance Win32_Service -Filter \"State='Running'\" -Property ProcessId,Name | ForEach-Object {{ $k=\"$($_.ProcessId)\"; $svc[$k]=@($svc[$k])+$_.Name | Where-Object {{ $_ }} }}; \
         $proc=@{{}}; Get-CimInstance Win32_Process -Property ProcessId,Name,ExecutablePath | ForEach-Object {{ $proc[\"$($_.ProcessId)\"]=$_ }}; \
         $one={{ param($protocol,$x) $k=\"$($x.OwningProcess)\"; $q=$proc[$k]; [ordered]@{{protocol=$protocol; address=\"$($x.LocalAddress)\"; port=[int]$x.LocalPort; pid=[int]$x.OwningProcess; program=\"$($q.Name)\"; path=\"$($q.ExecutablePath)\"; services=@($svc[$k] | Where-Object {{ $_ }})}} }}; \
         $l=@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {{ & $one 'tcp' $_ }}) + @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {{ & $one 'udp' $_ }}); \
         $start=49152; try {{ $n=[int](Get-NetTCPSetting -SettingName Internet).DynamicPortRangeStartPort; if ($n -gt 0) {{ $start=$n }} }} catch {{ }}; \
         $policy=@(Get-NetFirewallProfile -PolicyStore localhost | ForEach-Object {{ [ordered]@{{name=\"$($_.Name)\"; enabled=\"$($_.Enabled)\"; inbound=\"$($_.DefaultInboundAction)\"; local=\"$($_.AllowLocalFirewallRules)\"; rules=\"$($_.AllowInboundRules)\"}} }}); \
         $logs=@(Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object {{ [ordered]@{{name=\"$($_.Name)\"; allowed=\"$($_.LogAllowed)\"; blocked=\"$($_.LogBlocked)\"; kb=[int64]$_.LogMaxSizeKilobytes}} }}); \
         $active=@(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {{ [ordered]@{{name=\"$($_.Name)\"; enabled=\"$($_.Enabled)\"; allowed=\"$($_.LogAllowed)\"; inbound=\"$($_.DefaultInboundAction)\"; local=\"$($_.AllowLocalFirewallRules)\"; file=[Environment]::ExpandEnvironmentVariables(\"$($_.LogFileName)\")}} }}); \
         $mine=@(Get-NetFirewallRule -PolicyStore localhost -Name 'MyDM-ports-*' -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object {{ \"$($_.Name) $($_.Enabled) $($_.Direction) $($_.Action) $($_.DisplayName)\" }}); \
         $blocks=@(Get-NetFirewallRule -PolicyStore PersistentStore -Enabled True -Action Block -ErrorAction SilentlyContinue | ForEach-Object {{ $_.Name }} | Sort-Object); \
         $plain=[ordered]@{{}}; Get-CimInstance Win32_Service -Property Name,PathName | ForEach-Object {{ if ($_.PathName -and -not (Get-ItemProperty -LiteralPath \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\$($_.Name)\" -ErrorAction SilentlyContinue).ServiceSidType) {{ $plain[$_.Name]=\"$($_.PathName)\" }} }}; \
         ConvertTo-Json -Compress -Depth 5 ([ordered]@{{listeners=$l; plain=$plain; start=$start; policy=$policy; logs=$logs; active=$active; mine=$mine; blocks=$blocks; other=$other}})",
        crate::plugins::firewall::PS_OTHER
    )
}

/// Several services in one process: Windows can't tell which one listens, except where it is known.
fn service_of(v: &Value) -> Option<String> {
    let names: Vec<&str> = v["services"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    match names.as_slice() {
        [one] => Some(one.to_string()),
        many => many
            .iter()
            .find(|n| n.eq_ignore_ascii_case("RpcSs"))
            .map(|n| n.to_string()),
    }
}

pub fn listeners(v: &Value) -> Vec<Listener> {
    let start = v["start"].as_u64().unwrap_or(49152);
    v["listeners"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| {
            let text = |k: &str| x[k].as_str().filter(|s| !s.is_empty()).map(str::to_string);
            let port = u16::try_from(x["port"].as_u64()?).ok().filter(|p| *p > 0)?;
            let pid = x["pid"].as_u64()? as u32;
            // fe80::1%7: the number of the network card isn't part of the address.
            let address = x["address"].as_str()?.split('%').next()?.parse().ok()?;
            Some(Listener {
                protocol: x["protocol"].as_str()?.to_string(),
                address,
                port,
                pid,
                program: if pid == 4 {
                    Some("system".into())
                } else {
                    text("program")
                },
                path: text("path"),
                service: service_of(x),
                dynamic: u64::from(port) >= start,
            })
        })
        .collect()
}

// ---- Rules ------------------------------------------------------------------------------------

/// The program in a service's command line.
fn service_program(line: &str) -> Option<String> {
    let line = line.trim();
    let path = match line.strip_prefix('"') {
        Some(rest) => rest.split('"').next()?.to_string(),
        None => match line.to_ascii_lowercase().find(".exe") {
            Some(i) => line[..i + 4].to_string(),
            None => format!("{}.exe", line.split_whitespace().next()?),
        },
    };
    (path.len() > 4).then_some(path)
}

/// A service whose process carries no identity (service SID) of its own.
struct Plain {
    /// Its program, when its command line names one.
    program: Option<String>,
    /// Other services run in the same program.
    shared: bool,
}

fn plain_service(v: &Value, name: &str) -> Option<Plain> {
    let all = v["plain"].as_object()?;
    let program = |line: &Value| line.as_str().and_then(service_program);
    let (_, line) = all.iter().find(|(k, _)| k.eq_ignore_ascii_case(name))?;
    let mine = program(line);
    let shared = mine.as_deref().is_some_and(|p| {
        let file = p.rsplit('\\').next().unwrap_or(p).to_ascii_lowercase();
        // Hosts of Windows' own services, most of which have an identity and aren't in the list.
        matches!(file.as_str(), "svchost.exe" | "lsass.exe" | "services.exe")
            || all
                .values()
                .filter_map(program)
                .filter(|o| o.eq_ignore_ascii_case(p))
                .count()
                > 1
    });
    Some(Plain {
        program: mine,
        shared,
    })
}

/// Windows' firewall recognises a service only by the identity (service SID) its process carries,
/// and most services that don't come with Windows have none: a rule naming one never matches.
/// Such a service gets a rule for its program instead ([`by_program`]). Where other services run
/// in the same program, that rule must name ports, or it would open theirs too: an exception
/// without ports is refused here, and said so.
pub fn usable(rules: &[Rule], v: &Value) -> (Vec<Rule>, Vec<String>) {
    let mut refused = vec![];
    let kept = rules
        .iter()
        .filter(|r| {
            let Some((name, s)) = r
                .service
                .as_deref()
                .and_then(|n| Some((n, plain_service(v, n)?)))
            else {
                return true;
            };
            let why = match &s.program {
                None => format!("Windows can't recognise the service {name}. Name its program and ports instead"),
                Some(p) if s.shared && r.ports.is_empty() => format!(
                    "Windows can't tell the service {name} from the others in {}. Name its ports in the exception",
                    p.rsplit('\\').next().unwrap_or(p)
                ),
                Some(_) => return true,
            };
            refused.push(format!("Port exception \"{}\" isn't used: {why}", r.name));
            false
        })
        .cloned()
        .collect();
    (kept, refused)
}

/// The rules for services without an identity name their program ([`usable`]).
pub fn by_program(open: Vec<Resolved>, v: &Value) -> Vec<Resolved> {
    open.into_iter()
        .map(|mut r| {
            let program = r
                .service
                .as_deref()
                .and_then(|n| plain_service(v, n)?.program);
            if let Some(p) = program {
                r.program.get_or_insert(p);
                r.service = None;
            }
            r
        })
        .collect()
}

/// Longest script handed to PowerShell at once: Windows takes 32,767 characters per command line.
const MAX_SCRIPT: usize = 20_000;

/// The rules are written into the local group policy; Windows puts them into effect only when it
/// reads its policies again, by itself after 90 minutes or more.
const REFRESH: &str = "gpupdate.exe /target:computer /wait:120 | Out-Null";

/// Whether Windows itself says that every profile drops what no policy allows. A domain's policy
/// may win over MyDM's rules, and a refresh may fail: written isn't closed.
pub fn in_effect(v: &Value) -> bool {
    v["active"].as_array().is_some_and(|a| {
        !a.is_empty()
            && a.iter()
                .all(|p| p["enabled"] == "True" && p["inbound"] == "Block" && p["local"] == "False")
    })
}

/// The scripts that close ports, to run in this order: the new rules (named after `round`), then
/// the closing itself, and only then the rules of an earlier round go. So no exception is missing
/// for a moment, and a script that fails half-way closes nothing new.
pub fn ps_enforce(open: &[Resolved], round: &str) -> Vec<String> {
    const START: &str = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; ";
    let svchost = "'%SystemRoot%\\System32\\svchost.exe'";
    let mut out = vec![format!(
        "{START}$all=@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object {{ \"$($_.DefaultOutboundAction)\" -eq 'Block' }}).Count -gt 0; $n=0; \
         Get-NetFirewallRule -PolicyStore PersistentStore -Enabled True | Where-Object {{ \"$($_.Action)\" -eq 'Block' -or ($all -and \"$($_.Direction)\" -eq 'Outbound') }} | \
           ForEach-Object {{ $n++; Copy-NetFirewallRule -InputObject $_ -NewPolicyStore localhost -NewName ('MyDM-ports-{round}-copy-{{0:0000}}' -f $n) }}; ",
    )];
    let mut rule = |name: &str, display: &str, rest: &str| {
        let line = format!(
            "New-NetFirewallRule -PolicyStore localhost -Group 'MyDM listening ports' -Name 'MyDM-ports-{round}-{name}' -DisplayName {} -Direction Inbound -Action Allow {rest} | Out-Null; ",
            quote(display)
        );
        match out.last_mut() {
            Some(s) if s.len() + line.len() < MAX_SCRIPT => *s += &line,
            _ => out.push(format!("{START}{line}")),
        }
    };
    rule(
        "net-dhcp",
        "Networking: DHCP",
        &format!("-Protocol UDP -LocalPort 68 -RemotePort 67 -Program {svchost} -Service Dhcp"),
    );
    rule(
        "net-dhcp6",
        "Networking: DHCPv6",
        &format!("-Protocol UDP -LocalPort 546 -RemotePort 547 -Program {svchost} -Service Dhcp"),
    );
    rule(
        "net-icmp4",
        "Networking: ICMP errors",
        "-Protocol ICMPv4 -IcmpType 3:4",
    );
    rule(
        "net-icmp6",
        "Networking: IPv6 neighbours",
        "-Protocol ICMPv6 -IcmpType 1,2,3,4,130,131,132,133,134,135,136,143",
    );
    rule("net-igmp", "Networking: IGMP", "-Protocol 2");
    for (i, r) in open.iter().enumerate() {
        let from = if r.remote.is_empty() {
            String::new()
        } else {
            format!(" -RemoteAddress {}", r.remote.join(","))
        };
        if r.protocol == "ping" {
            rule(
                &format!("{i:03}-4"),
                &r.name,
                &format!("-Protocol ICMPv4 -IcmpType 8{from}"),
            );
            rule(
                &format!("{i:03}-6"),
                &r.name,
                &format!("-Protocol ICMPv6 -IcmpType 128{from}"),
            );
            continue;
        }
        let mut rest = format!("-Protocol {}", r.protocol.to_uppercase());
        if !r.ports.is_empty() {
            let ports: Vec<String> = r
                .ports
                .iter()
                .map(|(a, b)| {
                    if a == b {
                        a.to_string()
                    } else {
                        format!("{a}-{b}")
                    }
                })
                .collect();
            rest += &format!(" -LocalPort {}", ports.join(","));
        }
        if let Some(p) = &r.program {
            let p = if p.eq_ignore_ascii_case("system") {
                "System"
            } else {
                p
            };
            rest += &format!(" -Program {}", quote(p));
        }
        if let Some(x) = &r.service {
            rest += &format!(" -Service {}", quote(x));
        }
        rule(&format!("{i:03}"), &r.name, &(rest + &from));
    }
    out.push(format!(
        "{START}Set-NetFirewallProfile -PolicyStore localhost -Profile Domain,Private,Public -Enabled True -AllowInboundRules True -DefaultInboundAction Block -AllowLocalFirewallRules False; \
         Get-NetFirewallRule -PolicyStore localhost -Name 'MyDM-ports-*' -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -notlike 'MyDM-ports-{round}-*' }} | Remove-NetFirewallRule; {REFRESH}"
    ));
    out
}

/// The profiles of the store as they were before; MyDM's rules go after they are.
pub fn ps_open(before: Option<&Value>) -> String {
    let mut s =
        String::from("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; ");
    for name in ["Domain", "Private", "Public"] {
        let p = before
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|p| p["name"] == name);
        let get = |k: &str, known: &[&str]| {
            p.and_then(|p| p[k].as_str())
                .filter(|v| known.contains(v))
                .unwrap_or("NotConfigured")
                .to_string()
        };
        s += &format!(
            "Set-NetFirewallProfile -PolicyStore localhost -Profile {name} -Enabled {} -AllowInboundRules {} -DefaultInboundAction {} -AllowLocalFirewallRules {}; ",
            get("enabled", &["True", "False"]),
            get("rules", &["True", "False"]),
            get("inbound", &["Allow", "Block"]),
            get("local", &["True", "False"]),
        );
    }
    s + "Get-NetFirewallRule -PolicyStore localhost -Name 'MyDM-ports-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; " + REFRESH
}

/// Turns the firewall's log on, or puts back the settings `before` holds.
pub fn ps_log(before: &Value, on: bool) -> String {
    let mut s = String::from("$ErrorActionPreference='Stop'; ");
    for p in before.as_array().into_iter().flatten() {
        let Some(name) = p["name"]
            .as_str()
            .filter(|n| matches!(*n, "Domain" | "Private" | "Public"))
        else {
            continue;
        };
        let kb = p["kb"].as_u64().unwrap_or(4096).clamp(1, 32767);
        let was = |k: &str| match p[k].as_str() {
            Some("True") => "True",
            Some("False") => "False",
            _ => "NotConfigured",
        };
        s += &if on {
            format!("Set-NetFirewallProfile -Profile {name} -LogAllowed True -LogBlocked True -LogMaxSizeKilobytes {}; ", kb.max(LOG_KB))
        } else {
            format!("Set-NetFirewallProfile -Profile {name} -LogAllowed {} -LogBlocked {} -LogMaxSizeKilobytes {kb}; ", was("allowed"), was("blocked"))
        };
    }
    s
}

/// Puts the firewall back as it was before MyDM.
pub fn undo(sys: &dyn Sys, kept: &Kept) -> Result<(), String> {
    if kept.policy_before.is_some() {
        powershell(sys, &ps_open(kept.policy_before.as_ref()))
            .map_err(|e| format!("opening the ports again: {e}"))?;
    }
    if let Some(b) = &kept.log_before {
        powershell(sys, &ps_log(b, false))
            .map_err(|e| format!("the firewall's log settings: {e}"))?;
    }
    Ok(())
}

// ---- The log ------------------------------------------------------------------------------------

/// Counts the incoming connections of log lines, by port and sender.
pub fn parse_log(text: &str, listeners: &[Listener], closing: bool) -> Vec<Seen> {
    let mut at: BTreeMap<String, usize> = [
        ("action", 2),
        ("protocol", 3),
        ("src-ip", 4),
        ("dst-ip", 5),
        ("dst-port", 7),
        ("path", 16),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let mut out: BTreeMap<(String, u16, std::net::IpAddr, bool), u64> = BTreeMap::new();
    for line in text.lines() {
        if let Some(f) = line.strip_prefix("#Fields:") {
            at = f
                .split_whitespace()
                .enumerate()
                .map(|(i, n)| (n.to_string(), i))
                .collect();
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let get = |k: &str| at.get(k).and_then(|i| f.get(*i)).copied();
        if get("path") != Some("RECEIVE") {
            continue;
        }
        let blocked = match get("action") {
            Some("ALLOW") => false,
            // Outside `enforce` it is the PC's own firewall that drops, and nothing changes there.
            Some("DROP") if closing => true,
            _ => continue,
        };
        let (Some(protocol), Some(from), Some(port)) = (
            get("protocol").map(str::to_ascii_lowercase),
            get("src-ip").and_then(|s| s.parse::<std::net::IpAddr>().ok()),
            get("dst-port").and_then(|s| s.parse::<u16>().ok()),
        ) else {
            continue;
        };
        let own = from.is_loopback() || get("src-ip") == get("dst-ip");
        let listens = || {
            listeners
                .iter()
                .any(|l| l.port == port && l.protocol == protocol && !l.local())
        };
        if own || !listens() {
            continue;
        }
        *out.entry((protocol, port, from, blocked)).or_default() += 1;
    }
    out.into_iter()
        .map(|((protocol, port, from, blocked), count)| Seen {
            protocol,
            port,
            from,
            count,
            blocked,
        })
        .collect()
}

/// What was added to the log since last time. Windows renames a full log to `<name>.old`. A log
/// seen for the first time is read from its end: what it holds is older than the training.
pub fn new_lines(file: &Path, read_to: &mut BTreeMap<PathBuf, u64>) -> String {
    let len = std::fs::metadata(file).map(|m| m.len()).unwrap_or(0);
    let from = match read_to.insert(file.to_path_buf(), len) {
        Some(p) => p,
        None => return String::new(),
    };
    let part = |p: &Path, from: u64| -> String {
        let mut b = vec![];
        let _ = std::fs::File::open(p).and_then(|mut f| {
            f.seek(SeekFrom::Start(from))?;
            f.take(64 << 20).read_to_end(&mut b)
        });
        String::from_utf8_lossy(&b).into_owned()
    };
    if len >= from {
        return part(file, from);
    }
    let mut old = file.as_os_str().to_owned();
    old.push(".old");
    part(Path::new(&old), from) + &part(file, 0)
}

// ---- Rounds ----------------------------------------------------------------------------------

pub fn round(dir: &Path, sys: &dyn Sys, merged: &MergedPolicy, now: DateTime<Utc>) -> Vec<String> {
    let mut book = load(dir);
    let (rules, mut problems) = exceptions(merged, now);
    let mode = mode(merged);
    let wanted = sha(&format!(
        "{mode:?} {} {}",
        book.server_takes,
        serde_json::to_string(&rules).unwrap_or_default()
    ));
    let k = &book.windows;
    let fresh = k
        .looked_at
        .is_some_and(|t| now - t < Duration::hours(1) && t <= now);
    if !supported(sys) || (fresh && k.wanted.as_deref() == Some(&wanted)) {
        return problems;
    }
    let mut problem = look(sys, &mut book, mode, &rules, &wanted, now).err();
    if let Some(p) = &mut problem {
        *p = p.chars().take(300).collect();
    }
    book.windows.looked_at = Some(now);
    // A round that failed is tried again in the next one.
    book.windows.wanted = problem.is_none().then_some(wanted);
    if let (Some(p), Some(s)) = (&problem, book.section.clone()) {
        keep_section(&mut book, s, mode, Some(p.clone()));
    }
    problems.extend(problem);
    if let Err(e) = save(dir, &book) {
        problems.push(format!("listening ports: {e}"));
    }
    problems
}

fn read(sys: &dyn Sys) -> Result<Value, String> {
    let text = powershell(sys, &ps_read()).map_err(|e| format!("reading the ports: {e}"))?;
    serde_json::from_str(text.trim()).map_err(|e| format!("reading the ports: {e}"))
}

fn look(
    sys: &dyn Sys,
    book: &mut Book,
    mode: Mode,
    rules: &[Rule],
    wanted: &str,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let v = read(sys)?;
    let list = listeners(&v);
    book.note_range(&list);
    let closed_before = book.windows.policy_before.is_some();
    let recording = mode == Mode::Enforce || (mode == Mode::Train && book.server_takes);

    // Count first: the lines were written under the rules in place until now.
    let mut seen = vec![];
    if book.windows.log_before.is_some() {
        let files: std::collections::BTreeSet<&str> = v["active"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p["file"].as_str())
            .filter(|f| !f.is_empty())
            .collect();
        for f in files {
            let text = new_lines(Path::new(f), &mut book.windows.read_to);
            seen.extend(parse_log(&text, &list, closed_before));
        }
    }
    book.add(&seen, &list, now);

    let mut problem = None;
    if recording && book.windows.log_before.is_none() {
        book.windows.log_before = Some(v["logs"].clone());
        powershell(sys, &ps_log(&v["logs"], true))
            .map_err(|e| format!("turning on the firewall's log: {e}"))?;
    } else if !recording {
        if let Some(b) = book.windows.log_before.take() {
            powershell(sys, &ps_log(&b, false))
                .map_err(|e| format!("the firewall's log settings: {e}"))?;
            book.windows.read_to.clear();
        }
    }
    let state = |v: &Value| sha(&format!("{} {} {}", v["policy"], v["mine"], v["blocks"]));
    let mut effective = in_effect(&v);
    let (rules, refused) = usable(rules, &v);
    if mode == Mode::Enforce {
        let mut open = by_program(resolve(&rules, &list, true), &v);
        let as_wanted = book.windows.wanted.as_deref() == Some(wanted);
        // A program named without a folder gets its rule once it listens, and keeps it while it
        // doesn't, so it can start again.
        let more = open.iter().any(|r| !book.windows.open.contains(r));
        if as_wanted {
            for r in &book.windows.open {
                if !open.contains(r) {
                    open.push(r.clone());
                }
            }
        }
        let same =
            as_wanted && !more && book.windows.listing.as_deref() == Some(&state(&v)) && effective;
        if !same {
            if !closed_before {
                book.windows.policy_before = Some(v["policy"].clone());
            }
            let round = now.timestamp().to_string();
            for script in ps_enforce(&open, &round) {
                powershell(sys, &script).map_err(|e| format!("closing ports: {e}"))?;
            }
            let after = read(sys)?;
            effective = in_effect(&after);
            book.windows.listing = Some(state(&after));
            book.windows.open = open;
        }
    } else if closed_before {
        powershell(sys, &ps_open(book.windows.policy_before.as_ref()))
            .map_err(|e| format!("opening the ports again: {e}"))?;
        book.windows.policy_before = None;
        book.windows.listing = None;
        book.windows.open.clear();
    }

    let others: Vec<&str> = v["other"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let off = v["active"]
        .as_array()
        .is_some_and(|a| !a.is_empty() && a.iter().all(|p| p["enabled"] == "False"));
    if recording && !others.is_empty() {
        problem = Some(format!(
            "{} runs this PC's firewall, so Windows can't record or close ports",
            others.join(", ")
        ));
    } else if mode == Mode::Enforce && !effective {
        problem = Some("Windows hasn't put MyDM's firewall rules into effect, so ports are still open. Another group policy may decide about the firewall".into());
    } else if mode == Mode::Train && recording && off {
        problem = Some("Windows' firewall is off, so the use of ports can't be recorded".into());
    }
    // `finish` asks for rules in place: the log is Windows' part of that.
    book.rules = recording.then(|| "log".to_string());
    finish(book, mode, problem.clone(), now);
    let closing = mode == Mode::Enforce && problem.is_none();
    let mut s = section(book, &list, closing.then_some(&rules));
    if closing {
        s.warnings = refused;
    }
    keep_section(book, s, mode, problem);
    Ok(())
}
