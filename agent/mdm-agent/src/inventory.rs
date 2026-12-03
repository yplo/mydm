// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Inventory for Windows and Linux (PLAN.md, "Device inventory"): the same sections as Android
//! (`hardware`, `os`, `apps`, `security`, `network`, `mdm`), plus `security_tools`,
//! `containers` and (Windows) `pnp_devices`, sent only when their hash changed.

use crate::sys::Sys;
use mdm_core::api::InventoryReport;
use mdm_core::inventory::hash_value;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use sysinfo::{Disks, Networks, System};

pub fn hostname() -> Option<String> {
    System::host_name()
}

pub fn os_version() -> Option<String> {
    System::long_os_version()
}

pub fn collect(sys: &dyn Sys) -> BTreeMap<String, Value> {
    let mut s = System::new();
    s.refresh_memory();
    s.refresh_cpu_all();
    let disks = Disks::new_with_refreshed_list();
    let nets = Networks::new_with_refreshed_list();
    let mut out = BTreeMap::new();

    let storage: u64 = disks
        .list()
        .iter()
        .filter(|d| !d.is_removable())
        .map(|d| d.total_space())
        .sum();
    out.insert(
        "hardware".into(),
        json!({
            "manufacturer": dmi(sys, "sys_vendor"),
            "model": dmi(sys, "product_name"),
            "serial": serial(sys),
            "asset_tag": asset_tag(sys),
            "cpu": s.cpus().first().map(|c| c.brand().trim().to_string()),
            "cpu_count": s.cpus().len(),
            "arch": System::cpu_arch(),
            "memory_bytes": s.total_memory(),
            "storage_bytes": storage,
            "disks": disks.list().iter().map(|d| json!({
                "mount": d.mount_point().to_string_lossy(),
                "fs": d.file_system().to_string_lossy(),
                "total_bytes": d.total_space(),
                "free_bytes": d.available_space(),
                "removable": d.is_removable(),
            })).collect::<Vec<_>>(),
        }),
    );
    out.insert(
        "os".into(),
        json!({
            "platform": sys.platform().as_str(),
            "hostname": System::host_name(),
            "name": System::name(),
            "version": System::long_os_version(),
            "os_version": System::os_version(),
            "kernel": System::kernel_version(),
            "distribution": System::distribution_id(),
            "boot_time": System::boot_time(),
            // Windows Update's client ID, so the MDM's WSUS endpoint knows which device a
            // Windows Update client is (absent elsewhere; older servers just store it).
            "windows_update_client_id": windows_update_client_id(sys),
        }),
    );
    let mut ifs: Vec<Value> = nets
        .iter()
        .map(|(name, d)| {
            json!({
                "name": name,
                "mac": d.mac_address().to_string(),
                "addresses": d.ip_networks().iter().map(|n| format!("{}/{}", n.addr, n.prefix)).collect::<Vec<_>>(),
            })
        })
        .collect();
    ifs.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    out.insert("network".into(), json!({"interfaces": ifs}));
    let apps = apps(sys);
    out.insert(
        crate::security_tools::SECTION.into(),
        serde_json::to_value(crate::security_tools::collect(sys, &apps)).unwrap_or_default(),
    );
    out.insert("apps".into(), Value::Array(apps));
    out.insert(
        crate::containers::SECTION.into(),
        serde_json::to_value(crate::containers::collect(sys)).unwrap_or_default(),
    );
    if let Some(d) = crate::drivers::collect(sys) {
        out.insert(
            crate::drivers::SECTION.into(),
            serde_json::to_value(d).unwrap_or_default(),
        );
    }
    out.insert("security".into(), security(sys));
    if let Some(image) = crate::image::collect(sys) {
        out.insert(crate::image::SECTION.into(), image);
    }
    out.insert(
        "mdm".into(),
        json!({
            "agent_version": crate::net::AGENT_VERSION,
            "agent": "rust",
            "management_mode": "agent",
            // What this agent can do that older ones can't (contract §21): the server only
            // offers such an option to devices that list it.
            "capabilities": CAPABILITIES,
        }),
    );
    out
}

/// `SusClientId`, the ID Windows Update sends to its update server. `None` off Windows or when
/// Sections newer than the first inventory contract: left out of enrollment (servers before
/// them refuse unknown sections there) and dropped when a server refuses a report with `400`.
pub const NEWER_SECTIONS: &[&str] = &[
    crate::security_tools::SECTION,
    crate::containers::SECTION,
    crate::drivers::SECTION,
    crate::image::SECTION,
];

/// Windows Update hasn't made one yet.
pub fn windows_update_client_id(sys: &dyn Sys) -> Option<String> {
    if sys.platform() != mdm_core::Platform::Windows {
        return None;
    }
    match sys.reg_get(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate",
        "SusClientId",
    ) {
        Ok(Some(crate::sys::RegValue::String(s))) if !s.trim().is_empty() => {
            Some(s.trim().to_lowercase())
        }
        _ => None,
    }
}

fn dmi(sys: &dyn Sys, field: &str) -> Option<String> {
    if cfg!(windows) {
        return windows_bios(field);
    }
    sys.read_string(&Path::new("/sys/class/dmi/id").join(field))
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn serial(sys: &dyn Sys) -> Option<String> {
    if cfg!(windows) {
        let o = sys
            .run(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-CimInstance Win32_BIOS).SerialNumber",
                ],
            )
            .ok()?;
        return Some(o.stdout.trim().to_string()).filter(|s| !s.is_empty());
    }
    dmi(sys, "product_serial")
}

/// The asset tag set in the firmware (BIOS/UEFI chassis or board tag), if any.
fn asset_tag(sys: &dyn Sys) -> Option<String> {
    let v = if cfg!(windows) {
        let o = sys
            .run(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-CimInstance Win32_SystemEnclosure).SMBIOSAssetTag",
                ],
            )
            .ok()?;
        o.stdout.trim().to_string()
    } else {
        dmi(sys, "chassis_asset_tag")
            .or_else(|| dmi(sys, "board_asset_tag"))
            .unwrap_or_default()
    };
    let l = v.to_ascii_lowercase();
    (!v.is_empty()
        && ![
            "no asset tag",
            "default string",
            "to be filled by o.e.m.",
            "none",
            "asset-1234567890",
        ]
        .contains(&l.as_str()))
    .then_some(v)
}

#[cfg(windows)]
fn windows_bios(field: &str) -> Option<String> {
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let name = match field {
        "sys_vendor" => "SystemManufacturer",
        "product_name" => "SystemProductName",
        _ => return None,
    };
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"HARDWARE\DESCRIPTION\System\BIOS")
        .ok()?
        .get_value::<String, _>(name)
        .ok()
}

#[cfg(not(windows))]
fn windows_bios(_: &str) -> Option<String> {
    None
}

/// Installed software: dpkg, rpm or opkg on Linux, the Uninstall keys on Windows.
pub fn apps(sys: &dyn Sys) -> Vec<Value> {
    let mut apps = vec![];
    if cfg!(windows) {
        apps = windows_apps();
    } else if let Ok(o) = sys.run(
        "dpkg-query",
        &[
            "-W",
            "-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${Maintainer}\n",
        ],
    ) {
        if o.ok() {
            apps = parse_tsv(&installed_dpkg(&o.stdout), "deb");
        }
    }
    if apps.is_empty() && !cfg!(windows) {
        if let Ok(o) = sys.run(
            "rpm",
            &["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"],
        ) {
            if o.ok() {
                apps = parse_tsv(&o.stdout, "rpm");
            }
        }
    }
    // Yocto and OpenWrt images with ipk packaging: "name - version" per line.
    if apps.is_empty() && !cfg!(windows) {
        if let Ok(o) = sys.run("opkg", &["list-installed"]) {
            if o.ok() {
                apps = parse_tsv(&opkg_tsv(&o.stdout), "ipk");
            }
        }
    }
    apps.truncate(mdm_core::inventory::MAX_APPS);
    apps
}

/// Keep only packages dpkg has installed (status abbreviation `ii`, `hi`, …: second letter
/// `i`) and drop the status column. `dpkg-query -W` also lists removed packages whose
/// configuration files remain (`rc`), which must not count as installed.
fn installed_dpkg(text: &str) -> String {
    text.lines()
        .filter_map(|l| {
            let (status, rest) = l.split_once('\t')?;
            (status.as_bytes().get(1) == Some(&b'i')).then_some(rest)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `opkg list-installed` ("name - version") as `name<TAB>version` lines.
fn opkg_tsv(text: &str) -> String {
    text.lines()
        .filter_map(|l| {
            let (name, version) = l.split_once(" - ")?;
            Some(format!("{}\t{}", name.trim(), version.trim()))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_tsv(text: &str, kind: &str) -> Vec<Value> {
    let mut v: Vec<Value> = text
        .lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let name = f.next()?.trim();
            if name.is_empty() {
                return None;
            }
            Some(json!({"app_key": format!("{kind}:{name}"), "name": name, "version": f.next(), "publisher": f.next().filter(|p| !p.is_empty() && *p != "(none)"), "source": "os"}))
        })
        .collect();
    v.sort_by(|a, b| a["app_key"].as_str().cmp(&b["app_key"].as_str()));
    v.dedup_by(|a, b| a["app_key"] == b["app_key"]);
    v
}

#[cfg(windows)]
fn windows_apps() -> Vec<Value> {
    use winreg::{enums::*, RegKey};
    let mut out = BTreeMap::new();
    for (hive, path) in [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ] {
        let Ok(root) = RegKey::predef(hive).open_subkey(path) else {
            continue;
        };
        for key in root.enum_keys().flatten() {
            let Ok(k) = root.open_subkey(&key) else {
                continue;
            };
            let Ok(name) = k.get_value::<String, _>("DisplayName") else {
                continue;
            };
            if k.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 {
                continue;
            }
            out.insert(
                format!("win:{key}"),
                json!({"app_key": format!("win:{key}"), "name": name,
                    "version": k.get_value::<String, _>("DisplayVersion").ok(),
                    "publisher": k.get_value::<String, _>("Publisher").ok(), "source": "os"}),
            );
        }
    }
    out.into_values().collect()
}

#[cfg(not(windows))]
fn windows_apps() -> Vec<Value> {
    vec![]
}

fn security(sys: &dyn Sys) -> Value {
    if sys.platform() == mdm_core::Platform::Windows {
        windows_security(sys)
    } else {
        json!({
            "tpm_present": sys.exists(Path::new("/sys/class/tpm/tpm0/tpm_version_major")) || sys.exists(Path::new("/dev/tpm0")),
            "selinux": sys.read_string(Path::new("/sys/fs/selinux/enforce")).ok().flatten().map(|s| if s.trim() == "1" { "enforcing" } else { "permissive" }),
            "secure_boot": linux_secure_boot(sys),
            "encryption": linux_encryption(sys),
        })
    }
}

/// Secure Boot from the EFI variable (last byte 1 = on); `None` on BIOS machines.
fn linux_secure_boot(sys: &dyn Sys) -> Option<bool> {
    let v = sys
        .read(Path::new(
            "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        ))
        .ok()
        .flatten()?;
    v.last().map(|b| *b == 1)
}

/// Disk encryption (PLAN.md, Disk encryption status and key escrow): for each mounted local
/// filesystem, whether a dm-crypt (LUKS) layer sits under it, from `lsblk`'s inverse tree.
fn linux_encryption(sys: &dyn Sys) -> Value {
    let Ok(o) = sys.run("lsblk", &["-J", "-s", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"]) else {
        return Value::Null;
    };
    if !o.ok() {
        return Value::Null;
    }
    let Ok(tree) = serde_json::from_str::<Value>(&o.stdout) else {
        return Value::Null;
    };
    // With -s each top-level entry is a mounted device and its children are what it sits on.
    fn below(v: &Value, types: &mut Vec<String>, fstypes: &mut Vec<String>) {
        for c in v["children"].as_array().into_iter().flatten() {
            types.push(c["type"].as_str().unwrap_or_default().to_string());
            fstypes.push(c["fstype"].as_str().unwrap_or_default().to_string());
            below(c, types, fstypes);
        }
    }
    let mut volumes = vec![];
    for d in tree["blockdevices"].as_array().into_iter().flatten() {
        let Some(mount) = d["mountpoint"].as_str() else {
            continue;
        };
        if mount.starts_with("[SWAP]") || mount.starts_with("/snap/") {
            continue;
        }
        let (mut types, mut fstypes) = (vec![], vec![]);
        types.push(d["type"].as_str().unwrap_or_default().to_string());
        below(d, &mut types, &mut fstypes);
        let encrypted = types.iter().any(|t| t == "crypt");
        volumes.push(json!({
            "mount": mount,
            "encrypted": encrypted,
            "method": if fstypes.iter().any(|f| f == "crypto_LUKS") { Some("luks") } else if encrypted { Some("dm-crypt") } else { None },
        }));
    }
    volumes.sort_by(|a, b| a["mount"].as_str().cmp(&b["mount"].as_str()));
    // How each LUKS layer unlocks (docs/contracts/v1.md §22), when cryptsetup can tell.
    let unlocks = crate::disk_encryption::discover_linux(sys);
    for v in volumes.iter_mut() {
        if let Some(u) = unlocks
            .iter()
            .find(|u| v["mount"] == u.mount.as_str() && !u.unlock.is_empty())
        {
            v["unlock"] = json!(u.unlock);
        }
    }
    let root = volumes
        .iter()
        .find(|v| v["mount"] == "/")
        .map(|v| v["encrypted"].clone())
        .unwrap_or(Value::Null);
    json!({"system_encrypted": root, "volumes": volumes})
}

/// TPM, Secure Boot and BitLocker through PowerShell (the agent runs as SYSTEM, which these need).
fn windows_security(sys: &dyn Sys) -> Value {
    let ps = "$o = [ordered]@{}; \
        try { $t = Get-Tpm -ErrorAction Stop; $o.tpm_present = [bool]$t.TpmPresent; $o.tpm_ready = [bool]$t.TpmReady } catch { $o.tpm_present = $null }; \
        try { $o.secure_boot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $o.secure_boot = $null }; \
        try { $o.volumes = @(Get-BitLockerVolume -ErrorAction Stop | Sort-Object MountPoint | ForEach-Object { [ordered]@{ mount = \"$($_.MountPoint)\"; type = \"$($_.VolumeType)\"; status = \"$($_.VolumeStatus)\"; protection = \"$($_.ProtectionStatus)\"; method = \"$($_.EncryptionMethod)\"; percent = [int]$_.EncryptionPercentage; unlock = @($_.KeyProtector | ForEach-Object { \"$($_.KeyProtectorType)\" }) } }) } catch { $o.volumes = $null }; \
        ConvertTo-Json -Compress -Depth 4 $o";
    let parsed = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", ps],
        )
        .ok()
        .filter(|o| o.ok())
        .and_then(|o| serde_json::from_str::<Value>(o.stdout.trim()).ok())
        .unwrap_or_else(|| json!({}));
    windows_security_from(&parsed)
}

fn windows_security_from(v: &Value) -> Value {
    let volumes: Vec<Value> = v["volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| {
            let status = b["status"].as_str().unwrap_or_default();
            json!({
                "mount": b["mount"],
                "encrypted": status == "FullyEncrypted" || status == "EncryptionInProgress",
                "protection_on": b["protection"] == "On",
                "status": status,
                "method": b["method"].as_str().filter(|m| *m != "None"),
                "percent": b["percent"],
                "os_volume": b["type"] == "OperatingSystem",
                // How it unlocks (docs/contracts/v1.md §22); absent from older agents.
                "unlock": windows_unlocks(&b["unlock"], b["type"] == "OperatingSystem"),
            })
        })
        .collect();
    let system = volumes
        .iter()
        .find(|b| b["os_volume"] == true)
        .map(|b| json!(b["encrypted"] == true && b["protection_on"] == true))
        // BitLocker answers but doesn't list the system drive: not encrypted by BitLocker.
        .unwrap_or(json!(false));
    json!({
        "tpm_present": v["tpm_present"],
        "tpm_ready": v["tpm_ready"],
        "secure_boot": v["secure_boot"],
        "encryption": if v["volumes"].is_null() { Value::Null } else { json!({"system_encrypted": system, "volumes": volumes}) },
    })
}

/// Capabilities in the `mdm` inventory section (contract §21).
pub const CAPABILITIES: &[&str] = &[
    mdm_core::api::CAP_UNENROLL_KEEP_SETTINGS,
    mdm_core::api::CAP_UPDATE_AGENT_COMMAND,
    mdm_core::app_control::CAP_APP_CONTROL,
    mdm_core::app_control::CAP_TRAIN,
    mdm_core::app_control::CAP_ALLOW,
    mdm_core::app_control::CAP_SUSPEND,
];
/// BitLocker key protector types (Get-BitLockerVolume) in the words of
/// `mdm_core::disk_encryption::Unlock`.
fn windows_unlocks(v: &Value, os: bool) -> Value {
    use mdm_core::disk_encryption::Unlock;
    let mut out: Vec<Unlock> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t.as_str())
        .map(|t| match t {
            "Tpm" => Unlock::Tpm,
            "TpmPin" => Unlock::TpmPin,
            "TpmStartupKey" => Unlock::TpmKey,
            "TpmPinStartupKey" => Unlock::TpmPinKey,
            "ExternalKey" if os => Unlock::StartupKey,
            "ExternalKey" => Unlock::AutoUnlock,
            "RecoveryPassword" | "NumericalPassword" => Unlock::RecoveryKey,
            "Password" => Unlock::Passphrase,
            _ => Unlock::Unknown,
        })
        .collect();
    out.sort();
    out.dedup();
    json!(out)
}

/// Only the sections whose hash differs from what the server holds.
pub fn changed(
    all: BTreeMap<String, Value>,
    server_hashes: &BTreeMap<String, String>,
) -> InventoryReport {
    let sections = all
        .into_iter()
        .filter(|(k, v)| {
            let norm = mdm_core::inventory::normalize_section(k, v).unwrap_or_else(|_| v.clone());
            server_hashes.get(k) != Some(&hash_value(&norm))
        })
        .collect();
    InventoryReport {
        observed_at: Some(chrono::Utc::now()),
        sections,
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn opkg_packages() {
        // `apps()` reads the real Windows programs on Windows, so check the opkg parsing itself
        // there; on Linux the whole fallback chain.
        let out = "busybox - 1.36.1-r0\nmdm-agent - 0.3.1-r0\n";
        let apps = if cfg!(windows) {
            parse_tsv(&opkg_tsv(out), "ipk")
        } else {
            let sys = crate::sys::FakeSys::new(mdm_core::Platform::Linux);
            sys.answer("dpkg-query", 127, "");
            sys.answer("rpm", 127, "");
            sys.answer("opkg", 0, out);
            apps(&sys)
        };
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[1]["app_key"], "ipk:mdm-agent");
        assert_eq!(apps[1]["version"], "0.3.1-r0");
    }

    #[test]
    fn dpkg_removed_packages_are_not_installed() {
        let out = "ii \tfalcon-sensor\t7.20\tCrowdStrike\nrc \tsentinelagent\t24.1\tS1\nhi \tclamav\t1.4\tDebian\n";
        let apps = parse_tsv(&installed_dpkg(out), "deb");
        let keys: Vec<_> = apps
            .iter()
            .map(|a| a["app_key"].as_str().unwrap())
            .collect();
        assert_eq!(keys, vec!["deb:clamav", "deb:falcon-sensor"]);
        assert_eq!(apps[1]["version"], "7.20");
    }

    #[test]
    fn linux_luks_root_and_plain_boot() {
        let sys = FakeSys::new(mdm_core::Platform::Linux);
        sys.answer(
            "lsblk",
            0,
            r#"{"blockdevices":[
              {"name":"ubuntu--vg-root","type":"lvm","fstype":"ext4","mountpoint":"/","children":[
                {"name":"dm_crypt-0","type":"crypt","fstype":"LVM2_member","mountpoint":null,"children":[
                  {"name":"sda3","type":"part","fstype":"crypto_LUKS","mountpoint":null}]}]},
              {"name":"sda2","type":"part","fstype":"ext4","mountpoint":"/boot"},
              {"name":"sda4","type":"part","fstype":"swap","mountpoint":"[SWAP]"}]}"#,
        );
        let e = linux_encryption(&sys);
        assert_eq!(e["system_encrypted"], true);
        assert_eq!(e["volumes"].as_array().unwrap().len(), 2);
        assert_eq!(e["volumes"][0]["mount"], "/");
        assert_eq!(e["volumes"][0]["method"], "luks");
        assert_eq!(e["volumes"][1]["encrypted"], false);
    }

    #[test]
    fn windows_bitlocker() {
        let v: Value = serde_json::from_str(r#"{"tpm_present":true,"tpm_ready":true,"secure_boot":false,
            "volumes":[{"mount":"C:","type":"OperatingSystem","status":"FullyEncrypted","protection":"On","method":"XtsAes128","percent":100,"unlock":["TpmPin","RecoveryPassword"]},
                       {"mount":"D:","type":"Data","status":"FullyDecrypted","protection":"Off","method":"None","percent":0}]}"#).unwrap();
        let s = windows_security_from(&v);
        assert_eq!(s["encryption"]["system_encrypted"], true);
        assert_eq!(s["encryption"]["volumes"][1]["encrypted"], false);
        assert!(s["encryption"]["volumes"][1]["method"].is_null());
        assert_eq!(s["tpm_present"], true);
        assert_eq!(
            s["encryption"]["volumes"][0]["unlock"],
            serde_json::json!(["tpm_pin", "recovery_key"])
        );
        // Not readable (e.g. a Home edition without BitLocker cmdlets): unknown, not "off".
        assert!(windows_security_from(&serde_json::json!({}))["encryption"].is_null());
        let only_data: Value = serde_json::from_str(r#"{"volumes":[{"mount":"G:","type":"Data","status":"FullyDecrypted","protection":"Off"}]}"#).unwrap();
        assert_eq!(
            windows_security_from(&only_data)["encryption"]["system_encrypted"],
            false
        );
    }
}
