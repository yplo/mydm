// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.network@1`: Wi-Fi and wired 802.1X networks in the ONC shape (PLAN.md, Plugins:
//! Wi-Fi and wired 802.1X).
//!
//! Linux: a NetworkManager keyfile `/etc/NetworkManager/system-connections/mydm-<id>.nmconnection`
//! (root-only, as NetworkManager requires) loaded with `nmcli connection load`, and the RADIUS CA
//! next to it in `/etc/mydm/network/<id>-ca.pem`. Without NetworkManager the setting is
//! `unsupported`. Windows: a Wi-Fi profile for all users through `netsh wlan add profile`
//! (open, WPA2 and WPA3 personal); enterprise Wi-Fi and wired 802.1X on Windows report
//! `unsupported` until their EAP profiles are built, and so does a device without the WLAN service.
//! Drift: the files (Linux) or the profile's presence (Windows) are checked every sync.

use super::conf;
use super::{Applied, Plugin};
use crate::sys::Sys;
use base64::Engine;
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

pub struct Network;

const NM_DIR: &str = "/etc/NetworkManager/system-connections";

#[derive(Debug)]
struct Net {
    name: String,
    wifi: bool,
    ssid: String,
    hidden: bool,
    auto: bool,
    /// `None`, `WPA-PSK`, `WPA3-PSK`, `WPA-EAP`; `EAP` for wired.
    security: String,
    passphrase: Option<String>,
    eap: Option<Eap>,
}

#[derive(Debug)]
struct Eap {
    outer: String,
    inner: String,
    identity: String,
    password: String,
    anonymous: Option<String>,
    ca_der: Vec<Vec<u8>>,
    domain: Option<String>,
}

fn clean(v: &Value) -> Option<String> {
    v.as_str()
        .filter(|s| !s.is_empty() && !s.contains(['\r', '\n', '\0']))
        .map(String::from)
}

fn parse(id: &str, v: &Value) -> Result<Net, String> {
    let wifi = match v["Type"].as_str() {
        Some("WiFi") => true,
        Some("Ethernet") => false,
        t => return Err(format!("Type must be WiFi or Ethernet, not {t:?}")),
    };
    let name = clean(&v["Name"]).unwrap_or_else(|| format!("MyDM {id}"));
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " ._()-".contains(c))
    {
        return Err(format!("invalid Name {name:?}"));
    }
    let (ssid, hidden, auto, security, passphrase) = if wifi {
        let w = &v["WiFi"];
        let ssid = clean(&w["SSID"]).ok_or("WiFi.SSID is required")?;
        if ssid.len() > 32 {
            return Err("the SSID is longer than 32 bytes".into());
        }
        let sec = clean(&w["Security"]).ok_or("WiFi.Security is required")?;
        if !matches!(sec.as_str(), "None" | "WPA-PSK" | "WPA3-PSK" | "WPA-EAP") {
            return Err(format!("unsupported Wi-Fi security {sec:?}"));
        }
        let pass = clean(&w["Passphrase"]);
        if sec.ends_with("-PSK") && !pass.as_ref().is_some_and(|p| (8..=63).contains(&p.len())) {
            return Err("a personal network needs an 8 to 63 character Passphrase".into());
        }
        (
            ssid,
            w["HiddenSSID"].as_bool().unwrap_or(false),
            w["AutoConnect"].as_bool().unwrap_or(true),
            sec,
            pass,
        )
    } else {
        (String::new(), false, true, "EAP".to_string(), None)
    };
    let eap = if security == "WPA-EAP" || security == "EAP" {
        let e = &v["EAP"];
        let outer = clean(&e["Outer"]).ok_or("EAP.Outer is required")?;
        if !matches!(outer.as_str(), "PEAP" | "EAP-TTLS") {
            return Err(format!("unsupported EAP method {outer:?}"));
        }
        let inner = clean(&e["Inner"]).unwrap_or_else(|| "MSCHAPv2".into());
        if !matches!(inner.as_str(), "MSCHAPv2" | "PAP") || (inner == "PAP" && outer == "PEAP") {
            return Err(format!("unsupported inner method {inner:?} for {outer}"));
        }
        let mut ca_der = vec![];
        for c in e["ServerCAPEMs"].as_array().into_iter().flatten() {
            let b: String = c
                .as_str()
                .unwrap_or_default()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(b)
                .map_err(|e| format!("ServerCAPEMs: not base64 ({e})"))?;
            x509_parser::parse_x509_certificate(&der)
                .map_err(|e| format!("ServerCAPEMs: not a certificate ({e})"))?;
            ca_der.push(der);
        }
        if ca_der.is_empty() {
            return Err("802.1X needs the RADIUS server's CA (ServerCAPEMs)".into());
        }
        let domain = clean(&e["DomainSuffixMatch"]);
        if domain.as_ref().is_some_and(|d| {
            !d.chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-".contains(c))
        }) {
            return Err("invalid DomainSuffixMatch".into());
        }
        Some(Eap {
            outer,
            inner,
            identity: clean(&e["Identity"]).ok_or("EAP.Identity is required")?,
            password: clean(&e["Password"]).ok_or("EAP.Password is required")?,
            anonymous: clean(&e["AnonymousIdentity"]),
            ca_der,
            domain,
        })
    } else {
        None
    };
    Ok(Net {
        name,
        wifi,
        ssid,
        hidden,
        auto,
        security,
        passphrase,
        eap,
    })
}

/// A GKeyFile string value: backslash escapes, and a leading space kept.
fn kf(s: &str) -> String {
    let mut out = s.replace('\\', "\\\\");
    if out.starts_with(' ') {
        out = format!("\\s{}", &out[1..]);
    }
    out
}

/// A stable UUID for the connection from the setting id.
fn uuid_for(id: &str) -> String {
    let h = Sha256::digest(format!("mydm-network:{id}").as_bytes());
    let mut b: [u8; 16] = h[..16].try_into().unwrap();
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(b).to_string()
}

fn pem(der: &[u8]) -> String {
    let b = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for c in b.as_bytes().chunks(64) {
        s += std::str::from_utf8(c).unwrap_or_default();
        s.push('\n');
    }
    s + "-----END CERTIFICATE-----\n"
}

fn keyfile(id: &str, n: &Net, ca_path: &str) -> String {
    let mut s = format!(
        "# Managed by the MyDM agent (desktop.network@1)\n[connection]\nid={}\nuuid={}\ntype={}\nautoconnect={}\n\n",
        kf(&n.name),
        uuid_for(id),
        if n.wifi { "wifi" } else { "ethernet" },
        n.auto
    );
    if n.wifi {
        s += &format!(
            "[wifi]\nmode=infrastructure\nssid={}\nhidden={}\n\n",
            kf(&n.ssid),
            n.hidden
        );
        match n.security.as_str() {
            "WPA-PSK" => {
                s += &format!(
                    "[wifi-security]\nkey-mgmt=wpa-psk\npsk={}\n\n",
                    kf(n.passphrase.as_deref().unwrap_or_default())
                )
            }
            "WPA3-PSK" => {
                s += &format!(
                    "[wifi-security]\nkey-mgmt=sae\npsk={}\n\n",
                    kf(n.passphrase.as_deref().unwrap_or_default())
                )
            }
            "WPA-EAP" => s += "[wifi-security]\nkey-mgmt=wpa-eap\n\n",
            _ => {}
        }
    } else {
        s += "[ethernet]\n\n";
    }
    if let Some(e) = &n.eap {
        s += &format!(
            "[802-1x]\neap={}\nidentity={}\npassword={}\nphase2-auth={}\nca-cert={}\n",
            if e.outer == "PEAP" { "peap;" } else { "ttls;" },
            kf(&e.identity),
            kf(&e.password),
            if e.inner == "PAP" { "pap" } else { "mschapv2" },
            ca_path
        );
        if let Some(a) = &e.anonymous {
            s += &format!("anonymous-identity={}\n", kf(a));
        }
        if let Some(d) = &e.domain {
            s += &format!("domain-suffix-match={d}\n");
        }
        s.push('\n');
    }
    s += "[ipv4]\nmethod=auto\n\n[ipv6]\nmethod=auto\n";
    s
}

fn has_nm(sys: &dyn Sys) -> bool {
    sys.run("nmcli", &["--version"]).is_ok_and(|o| o.ok())
}

fn apply_linux(sys: &dyn Sys, id: &str, n: &Net) -> Applied {
    if !has_nm(sys) {
        return Applied {
            state: SettingState::Unsupported,
            detail: Some("NetworkManager is not installed".into()),
            record: None,
        };
    }
    let fid = conf::file_id(id);
    let file = format!("{NM_DIR}/mydm-{fid}.nmconnection");
    let ca = format!("/etc/mydm/network/{fid}-ca.pem");
    let rec = json!({"file": file, "ca": ca, "uuid": uuid_for(id)});
    let mut changed = false;
    if let Some(e) = &n.eap {
        let pems: String = e.ca_der.iter().map(|d| pem(d)).collect();
        match conf::apply_file(sys, &ca, &pems, 0o644) {
            Ok(c) => changed |= c,
            Err(e) => return Applied::failed(e.to_string(), Some(rec)),
        }
    }
    match conf::apply_file(sys, &file, &keyfile(id, n, &ca), 0o600) {
        Ok(c) => changed |= c,
        Err(e) => return Applied::failed(e.to_string(), Some(rec)),
    }
    if changed {
        match sys.run("nmcli", &["connection", "load", &file]) {
            Ok(o) if o.ok() => {}
            Ok(o) => return Applied::failed(format!("nmcli: {}", o.text()), Some(rec)),
            Err(e) => return Applied::failed(format!("nmcli: {e}"), Some(rec)),
        }
    }
    Applied::ok(changed, Some(rec))
}

fn remove_linux(sys: &dyn Sys, rec: &Value) -> Result<(), String> {
    if let Some(u) = rec["uuid"].as_str() {
        let _ = sys.run("nmcli", &["connection", "delete", "uuid", u]);
    }
    for k in ["file", "ca"] {
        if let Some(f) = rec[k].as_str() {
            sys.remove(Path::new(f)).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn wlan_profile(n: &Net) -> String {
    let (auth, enc) = match n.security.as_str() {
        "WPA-PSK" => ("WPA2PSK", "AES"),
        "WPA3-PSK" => ("WPA3SAE", "AES"),
        _ => ("open", "none"),
    };
    let key = match &n.passphrase {
        Some(p) if auth != "open" => format!(
            "<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{}</keyMaterial></sharedKey>",
            xml(p)
        ),
        _ => String::new(),
    };
    format!(
        "<?xml version=\"1.0\"?>\n<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>{name}</name>\
<SSIDConfig><SSID><name>{ssid}</name></SSID><nonBroadcast>{hidden}</nonBroadcast></SSIDConfig>\
<connectionType>ESS</connectionType><connectionMode>{mode}</connectionMode>\
<MSM><security><authEncryption><authentication>{auth}</authentication><encryption>{enc}</encryption><useOneX>false</useOneX></authEncryption>{key}</security></MSM></WLANProfile>\n",
        name = xml(&n.name),
        ssid = xml(&n.ssid),
        hidden = n.hidden,
        mode = if n.auto { "auto" } else { "manual" },
    )
}

fn apply_windows(sys: &dyn Sys, id: &str, n: &Net, prev: Option<&Value>) -> Applied {
    let unsupported = |d: &str| Applied {
        state: SettingState::Unsupported,
        detail: Some(d.into()),
        record: prev.cloned(),
    };
    if !n.wifi || n.eap.is_some() {
        return unsupported("802.1X profiles on Windows are not available yet");
    }
    let show = sys.run(
        "netsh.exe",
        &["wlan", "show", "profiles", &format!("name={}", n.name)],
    );
    let text = show.as_ref().map(|o| o.text()).unwrap_or_default();
    if text.to_ascii_lowercase().contains("wlansvc") || text.contains("Wireless AutoConfig") {
        return unsupported("no Wi-Fi on this device (the WLAN AutoConfig service is not running)");
    }
    let content = wlan_profile(n);
    let hash = hex::encode(Sha256::digest(content.as_bytes()));
    let present = show.is_ok_and(|o| o.ok());
    let rec = json!({"profile": n.name, "hash": hash});
    if present && prev.is_some_and(|p| p["hash"] == json!(hash) && p["profile"] == json!(n.name)) {
        return Applied::ok(false, Some(rec));
    }
    let dir = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let file = format!(r"{dir}\MDM\wlan-{}.xml", conf::file_id(id));
    if let Err(e) = sys.write(Path::new(&file), content.as_bytes(), 0o600) {
        return Applied::failed(e.to_string(), Some(rec));
    }
    let r = sys.run(
        "netsh.exe",
        &[
            "wlan",
            "add",
            "profile",
            &format!("filename={file}"),
            "user=all",
        ],
    );
    // The file holds the passphrase: never left behind.
    let _ = sys.remove(Path::new(&file));
    match r {
        Ok(o) if o.ok() => Applied::ok(true, Some(rec)),
        Ok(o) => Applied::failed(format!("netsh: {}", o.text()), Some(rec)),
        Err(e) => Applied::failed(format!("netsh: {e}"), Some(rec)),
    }
}

impl Plugin for Network {
    fn name(&self) -> &'static str {
        "desktop.network"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let n = match parse(id, value) {
            Ok(n) => n,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        if sys.platform() == Platform::Windows {
            apply_windows(sys, id, &n, prev)
        } else {
            apply_linux(sys, id, &n)
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if let Some(p) = record["profile"].as_str() {
            let _ = sys.run(
                "netsh.exe",
                &["wlan", "delete", "profile", &format!("name={p}")],
            );
            return Ok(());
        }
        remove_linux(sys, record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    fn ca_b64() -> String {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let k = rcgen::KeyPair::generate().unwrap();
        base64::engine::general_purpose::STANDARD.encode(p.self_signed(&k).unwrap().der())
    }

    #[test]
    fn linux_wpa2_personal_keyfile() {
        let sys = FakeSys::new(Platform::Linux);
        let v = json!({"Name": "Office", "Type": "WiFi", "WiFi": {"SSID": " Lab\\Net", "Security": "WPA-PSK", "Passphrase": "correct horse"}});
        let r = Network.apply(&sys, "office", &v, None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        let f = sys
            .file("/etc/NetworkManager/system-connections/mydm-office.nmconnection")
            .unwrap();
        assert!(f.contains("type=wifi\n"));
        assert!(f.contains("ssid=\\sLab\\\\Net\n"), "{f}");
        assert!(f.contains("key-mgmt=wpa-psk\npsk=correct horse\n"));
        assert!(sys.ran().contains(&"nmcli connection load /etc/NetworkManager/system-connections/mydm-office.nmconnection".to_string()));
        // Same again: nothing reloads.
        let n = sys.ran().len();
        assert_eq!(
            Network.apply(&sys, "office", &v, r.record.as_ref()).state,
            SettingState::Compliant
        );
        assert_eq!(
            sys.ran()[n..].iter().filter(|c| c.contains("load")).count(),
            0
        );
        Network.remove(&sys, &r.record.unwrap()).unwrap();
        assert!(sys
            .file("/etc/NetworkManager/system-connections/mydm-office.nmconnection")
            .is_none());
        assert!(sys
            .ran()
            .iter()
            .any(|c| c.starts_with("nmcli connection delete uuid ")));
    }

    #[test]
    fn linux_wired_8021x_peap() {
        let sys = FakeSys::new(Platform::Linux);
        let v = json!({"Type": "Ethernet", "EAP": {"Outer": "PEAP", "Identity": "alice", "Password": "pw",
            "ServerCAPEMs": [ca_b64()], "DomainSuffixMatch": "radius.lab"}});
        let r = Network.apply(&sys, "wired", &v, None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        let f = sys
            .file("/etc/NetworkManager/system-connections/mydm-wired.nmconnection")
            .unwrap();
        assert!(f.contains("type=ethernet\n"));
        assert!(f.contains("[802-1x]\neap=peap;\nidentity=alice\npassword=pw\nphase2-auth=mschapv2\nca-cert=/etc/mydm/network/wired-ca.pem\n"));
        assert!(f.contains("domain-suffix-match=radius.lab\n"));
        assert!(sys
            .file("/etc/mydm/network/wired-ca.pem")
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn refuses_unsafe_or_incomplete() {
        let sys = FakeSys::new(Platform::Linux);
        for v in [
            json!({"Type": "WiFi", "WiFi": {"SSID": "x", "Security": "WPA-PSK", "Passphrase": "short"}}),
            json!({"Type": "WiFi", "WiFi": {"SSID": "x", "Security": "WEP-PSK", "Passphrase": "12345678"}}),
            json!({"Type": "Ethernet", "EAP": {"Outer": "PEAP", "Identity": "a", "Password": "b"}}),
            json!({"Type": "WiFi", "WiFi": {"SSID": "x\ninjected=1", "Security": "None"}}),
        ] {
            assert_eq!(
                Network.apply(&sys, "x", &v, None).state,
                SettingState::Failed,
                "{v}"
            );
        }
    }

    #[test]
    fn linux_without_networkmanager_is_unsupported() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("nmcli", 127, "");
        let v = json!({"Type": "WiFi", "WiFi": {"SSID": "x", "Security": "None"}});
        assert_eq!(
            Network.apply(&sys, "x", &v, None).state,
            SettingState::Unsupported
        );
    }

    #[test]
    fn windows_wpa3_profile_and_no_wifi() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "netsh.exe wlan show profiles",
            1,
            "Profile \"Office\" is not found on the system.",
        );
        let v = json!({"Name": "Office", "Type": "WiFi", "WiFi": {"SSID": "A&B", "Security": "WPA3-PSK", "Passphrase": "p<ss>word"}});
        let r = Network.apply(&sys, "office", &v, None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        assert!(sys
            .ran()
            .iter()
            .any(|c| c.starts_with("netsh.exe wlan add profile filename=")
                && c.ends_with("user=all")));
        assert!(
            sys.files
                .lock()
                .unwrap()
                .keys()
                .all(|k| !k.to_string_lossy().contains("wlan-")),
            "profile file removed"
        );
        let none = FakeSys::new(Platform::Windows);
        none.answer(
            "netsh.exe wlan show profiles",
            1,
            "The Wireless AutoConfig Service (wlansvc) is not running.",
        );
        assert_eq!(
            Network.apply(&none, "office", &v, None).state,
            SettingState::Unsupported
        );
        let x = wlan_profile(&parse("o", &v).unwrap());
        assert!(
            x.contains("<name>A&amp;B</name>")
                && x.contains("<authentication>WPA3SAE</authentication>")
                && x.contains("p&lt;ss&gt;word")
        );
    }
}
