// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Security tools inventory for Windows and Linux (PLAN.md, Device inventory and change history:
//! security tools): anti-malware, EDR, SIEM/log agents, vulnerability scanners and NAC clients
//! from the shared catalog (`schema/inventory/security-tools.json`), whether they run, and how
//! fresh their signatures are.
//!
//! - Windows: Windows Security Center (`root/SecurityCenter2`: every registered anti-malware and
//!   firewall product with its on/off and up-to-date flags; client editions only),
//!   `Get-MpComputerStatus` for Defender's signature version and date, and the catalog's
//!   service names (`Win32_Service`, with the file version of the service binary).
//! - Linux: the catalog's systemd units and packages, `mdatp health` for Defender for Endpoint,
//!   and the header of ClamAV's `daily` database for its signature date.
//!
//! Reported as the inventory section `security_tools`. It is left out of the enrollment request
//! and dropped when a server refuses it, so a new agent still works with an older server.

use crate::sys::Sys;
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use mdm_core::compliance::{AntimalwareInfo, ProbeError};
use mdm_core::security_tools::{
    catalog, name_matches, wsc_key, CatalogProduct, Category, Protection, SecurityTool, Signatures,
};
use mdm_core::Platform;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub use mdm_core::security_tools::SECTION;

/// Every product found on this machine.
pub fn collect(sys: &dyn Sys, apps: &[Value]) -> Vec<SecurityTool> {
    match sys.platform() {
        Platform::Windows => windows(sys),
        _ => linux(sys, apps),
    }
}

/// What the compliance check `antimalware` looks at. An answer that can't be read is an error, and a
/// machine where nothing can tell is `unsupported`: neither is ever taken for "no protection".
pub fn antimalware(sys: &dyn Sys) -> Result<AntimalwareInfo, ProbeError> {
    if sys.platform() != Platform::Windows {
        let apps = crate::inventory::apps(sys);
        return Ok(AntimalwareInfo {
            tools: linux(sys, &apps),
            security_center: false,
        });
    }
    let v = windows_answer(sys)
        .ok_or_else(|| ProbeError::Failed("Windows didn't list its security products".into()))?;
    let tools = windows_from(&v);
    let security_center = v["wsc"].as_array().is_some();
    if !security_center
        && v["defender"].is_null()
        && !tools.iter().any(|t| t.has(Category::Antimalware))
    {
        return Err(ProbeError::Unsupported(
            "this Windows has neither Security Center nor Microsoft Defender to ask".into(),
        ));
    }
    Ok(AntimalwareInfo {
        tools,
        security_center,
    })
}

// ---- Windows ----

fn windows(sys: &dyn Sys) -> Vec<SecurityTool> {
    windows_from(&windows_answer(sys).unwrap_or_else(|| json!({})))
}

fn windows_answer(sys: &dyn Sys) -> Option<Value> {
    sys.run(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &windows_script(),
        ],
    )
    .ok()
    .filter(|o| o.ok())
    .and_then(|o| serde_json::from_str::<Value>(o.stdout.trim()).ok())
    .filter(Value::is_object)
}

/// One PowerShell round: Security Center, Defender status and the catalog's services.
fn windows_script() -> String {
    let want: BTreeSet<String> = catalog()
        .products
        .iter()
        .flat_map(|p| p.windows_services.iter())
        .map(|s| format!("'{}'", s.replace('\'', "''")))
        .collect();
    let want = want.into_iter().collect::<Vec<_>>().join(",");
    format!(
        "$o = [ordered]@{{}}; \
        try {{ $o.wsc = @(foreach ($c in 'AntivirusProduct','AntiSpywareProduct','FirewallProduct') {{ Get-CimInstance -Namespace root/SecurityCenter2 -ClassName $c -ErrorAction Stop | ForEach-Object {{ [ordered]@{{ kind = $c; name = \"$($_.displayName)\"; state = [int64]$_.productState }} }} }}) }} catch {{ $o.wsc = $null }}; \
        try {{ $m = Get-MpComputerStatus -ErrorAction Stop; $at = $null; if ($m.AntivirusSignatureLastUpdated) {{ $at = $m.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') }}; \
          $o.defender = [ordered]@{{ service = [bool]$m.AMServiceEnabled; av = [bool]$m.AntivirusEnabled; rtp = [bool]$m.RealTimeProtectionEnabled; mode = \"$($m.AMRunningMode)\"; product = \"$($m.AMProductVersion)\"; sig = \"$($m.AntivirusSignatureVersion)\"; sig_at = $at; tamper = $m.IsTamperProtected }} }} catch {{ $o.defender = $null }}; \
        $want = @({want}); \
        $o.services = @(Get-CimInstance Win32_Service | Where-Object {{ $n = $_.Name; [bool]($want | Where-Object {{ $n -like $_ }}) }} | ForEach-Object {{ $p = $null; $v = $null; if ($_.PathName -match '^\\s*\"?([^\"]+?\\.exe)') {{ $p = $Matches[1] }}; $gone = $false; if ($p) {{ if (Test-Path -LiteralPath $p) {{ $v = (Get-Item -LiteralPath $p).VersionInfo.ProductVersion }} else {{ $gone = $true }} }}; [ordered]@{{ name = $_.Name; state = \"$($_.State)\"; version = $v; missing = $gone }} }}); \
        ConvertTo-Json -Compress -Depth 4 $o"
    )
}

fn entry<'a>(
    found: &'a mut BTreeMap<String, SecurityTool>,
    p: &CatalogProduct,
) -> &'a mut SecurityTool {
    found.entry(p.key.clone()).or_insert_with(|| p.tool())
}

fn add_source(t: &mut SecurityTool, s: &str) {
    if !t.sources.iter().any(|x| x == s) {
        t.sources.push(s.into());
    }
}

fn add_category(t: &mut SecurityTool, c: &str) {
    if !t.categories.iter().any(|x| x == c) {
        t.categories.push(c.into());
    }
}

fn or_bool(a: Option<bool>, b: bool) -> Option<bool> {
    Some(a.unwrap_or(false) || b)
}

/// Build the list from the PowerShell answer (separate for tests).
pub fn windows_from(v: &Value) -> Vec<SecurityTool> {
    let mut found: BTreeMap<String, SecurityTool> = BTreeMap::new();
    let cat = catalog();

    // Services named in the catalog.
    for s in v["services"].as_array().into_iter().flatten() {
        let Some(name) = s["name"].as_str() else {
            continue;
        };
        // A service whose binary is gone is a leftover of an uninstall, not an installed product.
        if s["missing"] == true {
            continue;
        }
        for p in &cat.products {
            if !p.windows_services.iter().any(|w| name_matches(w, name))
                || (p.only_when_running && s["state"] != "Running")
            {
                continue;
            }
            let t = entry(&mut found, p);
            t.running = or_bool(t.running, s["state"] == "Running");
            if t.version.is_none() {
                t.version = s["version"]
                    .as_str()
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(String::from);
            }
            add_source(t, "service");
        }
    }

    // Defender's own status: real-time protection, running mode and signatures.
    if let Some(d) = v["defender"].as_object() {
        if let Some(p) = cat.products.iter().find(|p| p.key == "microsoft-defender") {
            let t = entry(&mut found, p);
            let mode = d.get("mode").and_then(Value::as_str).unwrap_or_default();
            let active = !mode.to_ascii_lowercase().contains("passive")
                && !mode.to_ascii_lowercase().contains("not running");
            t.enabled = Some(
                d.get("av") == Some(&json!(true)) && d.get("rtp") == Some(&json!(true)) && active,
            );
            if t.running.is_none() {
                t.running = Some(d.get("service") == Some(&json!(true)));
            }
            if let Some(pv) = d
                .get("product")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                t.version = Some(pv.into());
            }
            let sig = t.signatures.get_or_insert_with(Signatures::default);
            sig.version = d
                .get("sig")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from);
            sig.updated_at = d
                .get("sig_at")
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&Utc));
            if !mode.is_empty() {
                t.extra.insert("mode".into(), json!(mode));
            }
            if let Some(tp) = d.get("tamper").filter(|x| x.is_boolean()) {
                t.extra.insert("tamper_protected".into(), tp.clone());
            }
            add_source(t, "defender");
        }
    }

    // Windows Security Center: every registered product, known or not. A product may be registered
    // more than once (anti-virus and anti-spyware, or a leftover of an older version): the entry
    // that protects most decides, also about the definitions.
    let mut best: BTreeMap<String, Protection> = BTreeMap::new();
    for w in v["wsc"].as_array().into_iter().flatten() {
        let Some(name) = w["name"].as_str().filter(|n| !n.trim().is_empty()) else {
            continue;
        };
        let state = w["state"].as_i64().unwrap_or(0);
        let firewall = w["kind"] == "FirewallProduct";
        // productState: protection in bits 12 to 15; bit 0x10 = definitions out of date.
        let protection = Protection::from_product_state(state);
        let out_of_date = state & 0x10 != 0;
        let t = match cat.by_wsc_name(name) {
            Some(p) => entry(&mut found, p),
            None => found.entry(wsc_key(name)).or_insert_with(|| SecurityTool {
                product_key: wsc_key(name),
                name: name.to_string(),
                vendor: None,
                categories: vec![],
                version: None,
                running: None,
                enabled: None,
                signatures: None,
                sources: vec![],
                extra: BTreeMap::new(),
            }),
        };
        add_category(t, if firewall { "firewall" } else { "antimalware" });
        add_source(t, "security_center");
        if firewall {
            // Its firewall says nothing about its anti-malware.
            t.extra
                .insert("firewall_on".into(), json!(protection == Protection::On));
            continue;
        }
        let seen = best.get(&t.product_key).copied();
        if seen.is_some_and(|b| b > protection) {
            continue;
        }
        let same = seen == Some(protection);
        best.insert(t.product_key.clone(), protection);
        // For Defender, real-time protection from Get-MpComputerStatus stays authoritative.
        if t.product_key != "microsoft-defender" || t.enabled.is_none() {
            t.enabled = Some(protection == Protection::On);
            t.extra
                .insert("protection".into(), json!(protection.as_str()));
        }
        let sig = t.signatures.get_or_insert_with(Signatures::default);
        sig.up_to_date = Some(!out_of_date && (!same || sig.up_to_date != Some(false)));
    }

    found.into_values().collect()
}

// ---- Linux ----

fn linux(sys: &dyn Sys, apps: &[Value]) -> Vec<SecurityTool> {
    let units = sys
        .run(
            "systemctl",
            &[
                "list-units",
                "--type=service",
                "--all",
                "--no-legend",
                "--plain",
                "--no-pager",
            ],
        )
        .ok()
        .filter(|o| o.ok())
        .map(|o| o.stdout)
        .unwrap_or_default();
    let files = sys
        .run(
            "systemctl",
            &[
                "list-unit-files",
                "--type=service",
                "--no-legend",
                "--no-pager",
            ],
        )
        .ok()
        .filter(|o| o.ok())
        .map(|o| o.stdout)
        .unwrap_or_default();
    let mut tools = linux_from(&units, &files, apps);
    for t in &mut tools {
        match t.product_key.as_str() {
            "microsoft-defender" => mdatp(sys, t),
            "clamav" => {
                clamav_running(&units, t);
                clamav(sys, t)
            }
            _ => {}
        }
    }
    tools
}

/// Match systemd units (`list-units` gives state, `list-unit-files` what is installed) and
/// installed packages (the `apps` section) against the catalog.
pub fn linux_from(units: &str, unit_files: &str, apps: &[Value]) -> Vec<SecurityTool> {
    // unit -> running
    let mut state: BTreeMap<String, bool> = BTreeMap::new();
    for l in unit_files.lines() {
        let mut f = l.split_whitespace();
        if let (Some(u), Some(st)) = (f.next(), f.next()) {
            if st != "masked" {
                state.entry(u.to_string()).or_insert(false);
            }
        }
    }
    for l in units.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 4 && f[1] != "not-found" {
            state.insert(f[0].to_string(), f[3] == "running");
        }
    }
    // package name -> version
    let pkgs: BTreeMap<String, Option<String>> = apps
        .iter()
        .filter_map(|a| {
            let key = a["app_key"].as_str()?;
            let name = key
                .strip_prefix("deb:")
                .or_else(|| key.strip_prefix("rpm:"))?;
            Some((name.to_string(), a["version"].as_str().map(String::from)))
        })
        .collect();

    let mut out = vec![];
    for p in &catalog().products {
        let units: Vec<bool> = state
            .iter()
            .filter(|(u, _)| p.linux_units.iter().any(|w| name_matches(w, u)))
            .map(|(_, r)| *r)
            .collect();
        if p.only_when_running && !units.iter().any(|r| *r) {
            continue;
        }
        let pkg = pkgs
            .iter()
            .find(|(n, _)| p.linux_packages.iter().any(|w| name_matches(w, n)));
        if units.is_empty() && pkg.is_none() {
            continue;
        }
        let mut t = p.tool();
        if !units.is_empty() {
            t.running = Some(units.iter().any(|r| *r));
            add_source(&mut t, "service");
        }
        if let Some((_, v)) = pkg {
            t.version = v.clone();
            add_source(&mut t, "package");
        }
        out.push(t);
    }
    out
}

/// `{"x": 1}` or `{"x": {"value": 1}}`: `mdatp health --output json` has used both.
fn mdatp_field<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    let f = v.get(name)?;
    Some(f.get("value").unwrap_or(f)).filter(|x| !x.is_null())
}

fn epoch_or_text(v: &Value) -> Option<DateTime<Utc>> {
    let n = v
        .as_i64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()));
    if let Some(n) = n {
        // Milliseconds since 1970 (seconds would be before 1971 in ms terms).
        return if n > 100_000_000_000 {
            Utc.timestamp_millis_opt(n).single()
        } else {
            Utc.timestamp_opt(n, 0).single()
        };
    }
    DateTime::parse_from_rfc3339(v.as_str()?)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

/// Defender for Endpoint on Linux: health, real-time protection and definitions.
fn mdatp(sys: &dyn Sys, t: &mut SecurityTool) {
    let Some(v) = sys
        .run("mdatp", &["health", "--output", "json"])
        .ok()
        .filter(|o| o.ok())
        .and_then(|o| serde_json::from_str::<Value>(o.stdout.trim()).ok())
    else {
        return;
    };
    apply_mdatp(&v, t);
}

pub fn apply_mdatp(v: &Value, t: &mut SecurityTool) {
    if let Some(r) = mdatp_field(v, "real_time_protection_enabled").and_then(Value::as_bool) {
        t.enabled = Some(r);
    }
    if let Some(h) = mdatp_field(v, "healthy").and_then(Value::as_bool) {
        t.extra.insert("healthy".into(), json!(h));
    }
    if let Some(a) = mdatp_field(v, "app_version").and_then(Value::as_str) {
        t.version = Some(a.into());
    }
    let sig = t.signatures.get_or_insert_with(Signatures::default);
    if let Some(d) = mdatp_field(v, "definitions_version").and_then(Value::as_str) {
        sig.version = Some(d.into());
    }
    if let Some(u) = mdatp_field(v, "definitions_updated").and_then(epoch_or_text) {
        sig.updated_at = Some(u);
    }
    if let Some(s) = mdatp_field(v, "definitions_status") {
        let s = s.to_string().to_ascii_lowercase();
        if s.contains("up_to_date") || s.contains("up to date") {
            sig.up_to_date = Some(true);
        } else if s.contains("stale") || s.contains("out_of_date") || s.contains("outdated") {
            sig.up_to_date = Some(false);
        }
    }
    if sig.is_empty() {
        t.signatures = None;
    }
    add_source(t, "mdatp");
}

/// ClamAV protects only while its scanning service runs: the updater (`freshclam`) alone doesn't.
/// `on_access` says whether files are also checked as they are opened.
fn clamav_running(units: &str, t: &mut SecurityTool) {
    let runs = |names: &[&str]| {
        units.lines().any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() >= 4 && f[3] == "running" && names.iter().any(|n| name_matches(n, f[0]))
        })
    };
    let scanner = runs(&["clamav-daemon.service", "clamd@*", "clamd.service"]);
    t.running = Some(scanner);
    t.enabled = Some(scanner);
    t.extra.insert(
        "on_access".into(),
        json!(runs(&["clamav-clamonacc.service", "clamonacc.service"])),
    );
}

/// ClamAV: version and build time of the `daily` database from its 512-byte header
/// (`ClamAV-VDB:14 Nov 2026 07-28 -0500:27456:…`), newer of `daily.cld` and `daily.cvd`.
fn clamav(sys: &dyn Sys, t: &mut SecurityTool) {
    let mut best: Option<(DateTime<Utc>, String)> = None;
    for dir in ["/var/lib/clamav", "/var/clamav"] {
        for f in ["daily.cld", "daily.cvd"] {
            let path = Path::new(dir).join(f);
            let Ok(Some(bytes)) = sys.read(&path) else {
                continue;
            };
            if let Some((at, ver)) = clamav_header(&bytes) {
                if best.as_ref().is_none_or(|(b, _)| at > *b) {
                    best = Some((at, ver));
                }
            }
        }
    }
    if let Some((at, ver)) = best {
        t.signatures = Some(Signatures {
            version: Some(ver),
            updated_at: Some(at),
            ..Default::default()
        });
        add_source(t, "database");
    }
}

pub fn clamav_header(bytes: &[u8]) -> Option<(DateTime<Utc>, String)> {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]);
    let mut f = head.trim_end_matches(['\0', ' ']).split(':');
    if f.next()? != "ClamAV-VDB" {
        return None;
    }
    let when = f.next()?.trim();
    let version = f.next()?.trim().to_string();
    // "14 Nov 2026 07-28 -0500"
    let (stamp, zone) = when.rsplit_once(' ')?;
    let naive = NaiveDateTime::parse_from_str(stamp, "%d %b %Y %H-%M").ok()?;
    let sign = if zone.starts_with('-') { -1 } else { 1 };
    let digits = zone.trim_start_matches(['+', '-']);
    if digits.len() != 4 {
        return None;
    }
    let mins = digits[..2].parse::<i32>().ok()? * 60 + digits[2..].parse::<i32>().ok()?;
    let offset = chrono::FixedOffset::east_opt(sign * mins * 60)?;
    let at = offset.from_local_datetime(&naive).single()?;
    Some((at.with_timezone(&Utc), version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    fn by_key<'a>(t: &'a [SecurityTool], k: &str) -> &'a SecurityTool {
        t.iter()
            .find(|t| t.product_key == k)
            .unwrap_or_else(|| panic!("{k} missing in {t:?}"))
    }

    #[test]
    fn windows_defender_falcon_and_unknown_av() {
        let v: Value = serde_json::from_str(
            r#"{
            "wsc": [
              {"kind": "AntivirusProduct", "name": "Windows Defender", "state": 393472},
              {"kind": "AntivirusProduct", "name": "Contoso Shield 9", "state": 266256},
              {"kind": "AntiSpywareProduct", "name": "CrowdStrike Falcon Sensor", "state": 266240},
              {"kind": "FirewallProduct", "name": "Contoso Shield 9", "state": 266240}
            ],
            "defender": {"service": true, "av": true, "rtp": false, "mode": "Passive Mode",
                         "product": "4.18.25090.3009", "sig": "1.441.12.0",
                         "sig_at": "2026-11-28T06:12:00.0000000Z", "tamper": true},
            "services": [
              {"name": "WinDefend", "state": "Running", "version": "4.18.25090.3009"},
              {"name": "CSFalconService", "state": "Running", "version": "7.31.20502.0"},
              {"name": "Sense", "state": "Stopped", "version": null},
              {"name": "SplunkForwarder", "state": "Running", "version": "9.4.1"},
              {"name": "SentinelAgent", "state": "Stopped", "version": null, "missing": true}
            ]}"#,
        )
        .unwrap();
        let t = windows_from(&v);
        let d = by_key(&t, "microsoft-defender");
        assert_eq!(d.running, Some(true));
        // Passive behind CrowdStrike: installed and running, but not the active protection.
        assert_eq!(d.enabled, Some(false));
        let sig = d.signatures.as_ref().unwrap();
        assert_eq!(sig.version.as_deref(), Some("1.441.12.0"));
        assert_eq!(
            sig.updated_at.unwrap().to_rfc3339(),
            "2026-11-28T06:12:00+00:00"
        );
        assert_eq!(sig.up_to_date, Some(true));
        assert_eq!(d.extra["mode"], "Passive Mode");
        assert_eq!(d.extra["tamper_protected"], true);

        let cs = by_key(&t, "crowdstrike-falcon");
        assert_eq!(cs.running, Some(true));
        assert_eq!(cs.enabled, Some(true));
        assert_eq!(cs.version.as_deref(), Some("7.31.20502.0"));
        assert_eq!(cs.sources, vec!["service", "security_center"]);

        // Sense ships with Windows and runs only on onboarded devices.
        assert!(t
            .iter()
            .all(|t| t.product_key != "microsoft-defender-endpoint"));
        assert_eq!(by_key(&t, "splunk-forwarder").categories, vec!["siem"]);
        // Service left behind by an uninstall: binary gone, not reported.
        assert!(t.iter().all(|t| t.product_key != "sentinelone"));

        let other = by_key(&t, "wsc:contoso-shield-9");
        assert_eq!(other.enabled, Some(true));
        assert_eq!(
            other.signatures.as_ref().unwrap().up_to_date,
            Some(false),
            "0x10 bit means out of date"
        );
        assert_eq!(other.categories, vec!["antimalware", "firewall"]);
    }

    #[test]
    fn expired_paused_and_registered_twice() {
        let tool = |entries: Value| {
            windows_from(&json!({"wsc": entries, "services": []}))
                .into_iter()
                .next()
                .unwrap()
        };
        let av =
            |state: i64| json!({"kind": "AntivirusProduct", "name": "Norton 360", "state": state});
        for (state, want) in [(0x62100, "snoozed"), (0x63100, "expired"), (0x60100, "off")] {
            let t = tool(json!([av(state)]));
            assert_eq!(t.product_key, "norton");
            assert_eq!(t.enabled, Some(false), "{want}");
            assert_eq!(t.extra["protection"], want);
        }
        // A leftover registration, off and out of date, doesn't hide the one that protects.
        for entries in [
            json!([av(0x60110), av(0x61100)]),
            json!([av(0x61100), av(0x60110)]),
        ] {
            let t = tool(entries);
            assert_eq!(t.enabled, Some(true));
            assert_eq!(t.extra["protection"], "on");
            assert_eq!(t.signatures.unwrap().up_to_date, Some(true));
        }
        // Its firewall on and its anti-virus off: not protected.
        let t = tool(json!([
            {"kind": "FirewallProduct", "name": "Norton 360", "state": 0x41000}, av(0x60100)]));
        assert_eq!(t.enabled, Some(false));
        assert_eq!(t.extra["firewall_on"], true);
    }

    #[test]
    fn the_check_never_takes_silence_for_no_protection() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("powershell.exe", 1, "");
        assert!(matches!(antimalware(&sys), Err(ProbeError::Failed(_))));
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe",
            0,
            r#"{"wsc":null,"defender":null,"services":[]}"#,
        );
        assert!(matches!(antimalware(&sys), Err(ProbeError::Unsupported(_))));
    }

    #[test]
    fn clamav_updater_alone_is_no_protection() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer(
            "systemctl list-units",
            0,
            "clamav-freshclam.service loaded active running ClamAV virus database updater\n\
             clamav-daemon.service loaded inactive dead Clam AntiVirus userspace daemon\n",
        );
        let t = collect(&sys, &[]);
        let c = by_key(&t, "clamav");
        assert_eq!((c.running, c.enabled), (Some(false), Some(false)));
        assert_eq!(c.extra["on_access"], false);
    }

    #[test]
    fn windows_server_without_security_center() {
        let v = json!({"wsc": null, "defender": {"service": true, "av": true, "rtp": true, "mode": "Normal",
            "product": "4.18.1", "sig": "1.2.3", "sig_at": null}, "services": [{"name": "WinDefend", "state": "Running"}]});
        let t = windows_from(&v);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].enabled, Some(true));
        assert!(t[0].signatures.as_ref().unwrap().updated_at.is_none());
        assert!(windows_from(&json!({})).is_empty());
    }

    #[test]
    fn linux_units_and_packages() {
        let units = "falcon-sensor.service loaded active running CrowdStrike Falcon Sensor\n\
                     clamav-freshclam.service loaded inactive dead ClamAV updater\n\
                     wazuh-agent.service not-found inactive dead wazuh-agent.service\n";
        let files = "falcon-sensor.service enabled enabled\nclamav-freshclam.service disabled enabled\nssh.service enabled enabled\nsentinelone.service masked enabled\n";
        let apps = vec![
            json!({"app_key": "deb:falcon-sensor", "name": "falcon-sensor", "version": "7.20.0-17306"}),
            json!({"app_key": "deb:clamav", "name": "clamav", "version": "1.4.3"}),
            json!({"app_key": "deb:osquery", "name": "osquery", "version": "5.19.0"}),
        ];
        let t = linux_from(units, files, &apps);
        let cs = by_key(&t, "crowdstrike-falcon");
        assert_eq!(cs.running, Some(true));
        assert_eq!(cs.version.as_deref(), Some("7.20.0-17306"));
        assert_eq!(by_key(&t, "clamav").running, Some(false));
        // Package without a known unit: running is unknown, not "stopped".
        assert_eq!(by_key(&t, "osquery").running, None);
        assert!(t.iter().all(|t| t.product_key != "wazuh-agent"));
        assert!(
            t.iter().all(|t| t.product_key != "sentinelone"),
            "masked unit"
        );
    }

    #[test]
    fn mdatp_health_both_shapes() {
        let mut t = catalog()
            .products
            .iter()
            .find(|p| p.key == "microsoft-defender")
            .unwrap()
            .tool();
        apply_mdatp(
            &json!({"healthy": true, "real_time_protection_enabled": {"value": true},
                    "app_version": "101.25092.0003", "definitions_version": "1.441.12.0",
                    "definitions_updated": 1764310320000i64, "definitions_status": {"value": "up_to_date"}}),
            &mut t,
        );
        assert_eq!(t.enabled, Some(true));
        let s = t.signatures.as_ref().unwrap();
        assert_eq!(s.up_to_date, Some(true));
        assert_eq!(s.updated_at.unwrap().timestamp(), 1764310320);
        assert_eq!(t.version.as_deref(), Some("101.25092.0003"));
    }

    #[test]
    fn clamav_daily_header() {
        let mut h =
            b"ClamAV-VDB:14 Nov 2026 07-28 -0500:27456:2081335:90:abc:X:Y:1731587280".to_vec();
        h.resize(512, b' ');
        let (at, v) = clamav_header(&h).unwrap();
        assert_eq!(v, "27456");
        assert_eq!(at.to_rfc3339(), "2026-11-14T12:28:00+00:00");
        assert!(clamav_header(b"not a database").is_none());

        let sys = FakeSys::new(Platform::Linux);
        sys.answer(
            "systemctl list-units",
            0,
            "clamav-daemon.service loaded active running Clam AntiVirus userspace daemon\n",
        );
        sys.put(
            "/var/lib/clamav/daily.cld",
            std::str::from_utf8(&h).unwrap(),
        );
        let t = collect(&sys, &[]);
        let c = by_key(&t, "clamav");
        assert_eq!(c.running, Some(true));
        assert_eq!(
            c.signatures.as_ref().unwrap().version.as_deref(),
            Some("27456")
        );
    }

    /// What this machine reports: `cargo test -p mdm-agent --lib live_machine -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_machine() {
        let sys = crate::sys::OsSys::new();
        let apps = crate::inventory::apps(&sys);
        let t = collect(&sys, &apps);
        println!("{}", serde_json::to_string_pretty(&t).unwrap());
    }

    #[test]
    fn script_lists_catalog_services() {
        let s = windows_script();
        assert!(s.contains("'CSFalconService'"));
        assert!(s.contains("'AVP.KES*'"));
        assert!(s.contains("SecurityCenter2"));
    }
}
