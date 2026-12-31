// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Inventory for Windows and Linux (PLAN.md, "Device inventory"): the same sections as Android
//! (`hardware`, `os`, `apps`, `security`, `network`, `mdm`), plus `security_tools`,
//! `containers` and `pnp_devices` (Windows, Linux, FreeBSD), sent only when their hash changed.

use crate::sys::Sys;
use mdm_core::api::InventoryReport;
use mdm_core::firmware;
use mdm_core::inventory::hash_value;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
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

    let names = names(sys);
    let serial = serial(sys);
    let storage: u64 = disks
        .list()
        .iter()
        .filter(|d| !d.is_removable())
        .map(|d| d.total_space())
        .sum();
    out.insert(
        "hardware".into(),
        json!({
            "manufacturer": names.maker(),
            "model": firmware::real(&names.product),
            // What people call it; `model` can be a maker's code (Lenovo: `20XWCTO1WW`).
            "product_name": names.name(),
            "serial": serial.as_ref().map(|(s, _)| s),
            // `baseboard` or `system_uuid` when the firmware has no system serial number.
            "serial_source": serial.as_ref().and_then(|(_, from)| *from),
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
    // Linux: the releases packages for this device are made for (`noble`, `el9`), so the server
    // works out what a vendor's package needs there; absent elsewhere.
    if sys.platform() == mdm_core::Platform::Linux {
        let r = crate::plugins::applications::package_set::releases(sys);
        if let (false, Some(os)) = (r.is_empty(), out.get_mut("os")) {
            os["releases"] = json!(r);
        }
    }
    // FreeBSD: the installed kernel and userland (`freebsd-version -ku`); absent elsewhere.
    if let (Some(v), Some(os)) = (freebsd_version(sys), out.get_mut("os")) {
        os["freebsd_version"] = v;
    }
    let mut ifs: Vec<Value> = nets
        .iter()
        .map(|(name, d)| {
            // The library gives them in any order: sorted, the same addresses aren't sent again.
            let addresses: std::collections::BTreeSet<String> = d
                .ip_networks()
                .iter()
                .map(|n| format!("{}/{}", n.addr, n.prefix))
                .collect();
            json!({"name": name, "mac": d.mac_address().to_string(), "addresses": addresses})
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
        serde_json::to_value(crate::containers::report(sys, &crate::state::default_dir()))
            .unwrap_or_default(),
    );
    if let Some(d) = crate::drivers::collect(sys) {
        out.insert(
            crate::drivers::SECTION.into(),
            serde_json::to_value(d).unwrap_or_default(),
        );
    }
    if let Some(f) = crate::fwupd::section(sys) {
        out.insert(
            crate::fwupd::SECTION.into(),
            serde_json::to_value(f).unwrap_or_default(),
        );
    }
    out.insert("security".into(), security(sys));
    // Windows services and MyDM's own protections (contract §26.3).
    if let Some(s) = crate::plugins::services::inventory(sys) {
        out.insert(
            mdm_core::services::SECTION.into(),
            serde_json::to_value(s).unwrap_or_default(),
        );
    }
    // systemd services, sockets, timers and paths (contract §52.2).
    if let Some(s) = crate::plugins::systemd_units::inventory(sys) {
        out.insert(
            mdm_core::systemd_units::SECTION.into(),
            serde_json::to_value(s).unwrap_or_default(),
        );
    }
    if let Some(p) = crate::protection::report() {
        out.insert(
            mdm_core::services::PROTECTION_SECTION.into(),
            serde_json::to_value(p).unwrap_or_default(),
        );
    }
    if let Some(j) = jails(sys) {
        out.insert(JAILS_SECTION.into(), j);
    }
    // People's accounts and the directory provider that made them (contract §39.4).
    if let Some(d) = crate::plugins::directory_signin::inventory(sys) {
        out.insert(
            mdm_core::directory_signin::SECTION.into(),
            serde_json::to_value(d).unwrap_or_default(),
        );
    }
    // Virtual machine, container or physical, with the hypervisor's guest tools (contract §49.1).
    out.insert(
        mdm_core::virtualization::SECTION.into(),
        serde_json::to_value(crate::virtualization::report(sys)).unwrap_or_default(),
    );
    // Whether MyDM can start this computer from the network for a reinstall.
    if let Some(r) = crate::network_boot::report(sys, &crate::state::default_dir()) {
        out.insert(
            mdm_core::network_boot::SECTION.into(),
            serde_json::to_value(r).unwrap_or_default(),
        );
    }
    if sys.platform() == mdm_core::Platform::Linux && cfg!(target_os = "linux") {
        out.insert(
            mdm_core::inventory::KERNEL_SECURITY_SECTION.into(),
            serde_json::to_value(crate::ebpf::inventory(crate::ebpf::controls()))
                .unwrap_or_default(),
        );
    }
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
            // Setting types this device can carry out (an older Windows can't run some; PLAN.md
            // "Windows 7, 8 and 8.1 agent"). Older agents leave it out: "not reported".
            "setting_types": crate::plugins::supported_types(&crate::plugins::all(), sys),
            "os_build": (sys.platform() == mdm_core::Platform::Windows)
                .then(|| crate::winver::build(sys))
                .filter(|b| *b > 0),
            // Whether this computer can be erased, or why not (contract §53.1).
            mdm_core::erase::FIELD: crate::erase::report(sys),
            // The agent's last storage check (crate::storage); older agents leave it out.
            "storage": crate::storage::last_report(&crate::state::default_dir()),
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
    JAILS_SECTION,
    mdm_core::services::SECTION,
    mdm_core::services::PROTECTION_SECTION,
    mdm_core::systemd_units::SECTION,
    mdm_core::directory_signin::SECTION,
    mdm_core::password_reset::SECTION,
    mdm_core::provenance::SECTION,
    mdm_core::device_setup::SECTION,
    mdm_core::virtualization::SECTION,
    mdm_core::usb_control::SECTION,
    mdm_core::inventory::KERNEL_SECURITY_SECTION,
    mdm_core::games::SECTION,
    mdm_core::fwupd::SECTION,
    mdm_core::ports::SECTION,
    mdm_core::driver_store::SECTION,
    mdm_core::network_boot::SECTION,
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

fn freebsd_version(sys: &dyn Sys) -> Option<Value> {
    if sys.platform() != mdm_core::Platform::Freebsd {
        return None;
    }
    let o = sys
        .run("freebsd-version", &["-ku"])
        .ok()
        .filter(|o| o.ok())?;
    let mut l = o.stdout.lines().map(str::trim);
    Some(json!({"kernel": l.next(), "userland": l.next()}))
}

/// The registry's copy of the firmware strings.
const BIOS_KEY: &str = r"HKLM\HARDWARE\DESCRIPTION\System\BIOS";

/// One SMBIOS string, by its name under Linux's `/sys/class/dmi/id`. On Windows the registry has
/// the names but no serial numbers ([`windows_ids`]).
fn dmi(sys: &dyn Sys, field: &str) -> Option<String> {
    let text = match sys.platform() {
        mdm_core::Platform::Windows => {
            let name = match field {
                "sys_vendor" => "SystemManufacturer",
                "product_name" => "SystemProductName",
                "product_version" => "SystemVersion",
                "product_family" => "SystemFamily",
                "board_vendor" => "BaseBoardManufacturer",
                "board_name" => "BaseBoardProduct",
                _ => return None,
            };
            match sys.reg_get(BIOS_KEY, name) {
                Ok(Some(
                    crate::sys::RegValue::String(s) | crate::sys::RegValue::ExpandString(s),
                )) => s,
                _ => return None,
            }
        }
        mdm_core::Platform::Freebsd => {
            // The loader hands the SMBIOS strings to the kernel environment.
            let var = match field {
                "sys_vendor" => "smbios.system.maker",
                "product_name" => "smbios.system.product",
                "product_version" => "smbios.system.version",
                "product_family" => "smbios.system.family",
                "product_serial" => "smbios.system.serial",
                "product_uuid" => "smbios.system.uuid",
                "board_vendor" => "smbios.planar.maker",
                "board_name" => "smbios.planar.product",
                "board_serial" => "smbios.planar.serial",
                "chassis_asset_tag" => "smbios.chassis.tag",
                "board_asset_tag" => "smbios.planar.tag",
                _ => return None,
            };
            let o = sys.run("kenv", &["-q", var]).ok()?;
            if !o.ok() {
                return None;
            }
            o.stdout
        }
        _ => sys
            .read_string(&Path::new("/sys/class/dmi/id").join(field))
            .ok()
            .flatten()?,
    };
    Some(text.trim().to_string()).filter(|s| !s.is_empty())
}

fn names(sys: &dyn Sys) -> firmware::Names {
    firmware::Names {
        vendor: dmi(sys, "sys_vendor"),
        product: dmi(sys, "product_name"),
        version: dmi(sys, "product_version"),
        family: dmi(sys, "product_family"),
        board_vendor: dmi(sys, "board_vendor"),
        board_product: dmi(sys, "board_name"),
    }
}

/// System serial, mainboard serial and system UUID, one line each. `$x` in quotes keeps an empty
/// value's line.
const WINDOWS_IDS: &str = "$b=(Get-CimInstance Win32_BIOS).SerialNumber; \
$m=(Get-CimInstance Win32_BaseBoard | Select-Object -First 1).SerialNumber; \
$u=(Get-CimInstance Win32_ComputerSystemProduct).UUID; \"system=$b\"; \"board=$m\"; \"uuid=$u\"";

fn windows_ids(sys: &dyn Sys) -> [Option<String>; 3] {
    let out = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", WINDOWS_IDS],
        )
        .map(|o| o.stdout)
        .unwrap_or_default();
    ["system=", "board=", "uuid="].map(|key| {
        out.lines()
            .find_map(|l| l.trim().strip_prefix(key))
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

/// The machine's serial number and where it comes from: many makers leave a placeholder
/// (`Default string`) as the system serial, so the mainboard's number or the system UUID stands in.
fn serial(sys: &dyn Sys) -> Option<(String, Option<&'static str>)> {
    let [system, mut board, mut uuid] = match sys.platform() {
        mdm_core::Platform::Windows => windows_ids(sys),
        _ => ["product_serial", "board_serial", "product_uuid"].map(|f| dmi(sys, f)),
    };
    // Containers see their host's firmware: a stand-in would make them all the same device.
    if crate::virtualization::detect(sys).0 == mdm_core::virtualization::Kind::Container {
        (board, uuid) = (None, None);
    }
    firmware::device_serial(system.as_deref(), board.as_deref(), uuid.as_deref())
}

/// The asset tag set in the firmware (BIOS/UEFI chassis or board tag), if any.
fn asset_tag(sys: &dyn Sys) -> Option<String> {
    let v = if sys.platform() == mdm_core::Platform::Windows {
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
        Some(o.stdout.trim().to_string())
    } else {
        ["chassis_asset_tag", "board_asset_tag"]
            .iter()
            .filter_map(|f| dmi(sys, f))
            .find(|t| !firmware::is_placeholder(t))
    };
    v.filter(|t| !firmware::is_placeholder(t))
}

/// Installed software: dpkg, rpm or opkg on Linux, the Uninstall keys on Windows.
pub fn apps(sys: &dyn Sys) -> Vec<Value> {
    let mut apps = vec![];
    if cfg!(windows) {
        apps = windows_apps(sys);
    } else if sys.platform() == mdm_core::Platform::Freebsd {
        if let Ok(o) = sys.run("pkg", &["query", "%n\t%v\t%m"]) {
            if o.ok() {
                apps = parse_tsv(&o.stdout, "pkg");
            }
        }
        apps.truncate(mdm_core::inventory::MAX_APPS);
        return apps;
    } else if let Ok(o) = sys.run(
        "dpkg-query",
        &[
            "-W",
            "-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${Maintainer}\n",
        ],
    ) {
        if o.ok() {
            apps = parse_tsv(&installed_dpkg(&o.stdout), "deb");
            mark_desktop_apps(&mut apps, desktop_packages(sys, "deb"));
        }
    }
    if apps.is_empty() && !cfg!(windows) {
        if let Ok(o) = sys.run(
            "rpm",
            &["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"],
        ) {
            if o.ok() {
                apps = parse_tsv(&o.stdout, "rpm");
                mark_desktop_apps(&mut apps, desktop_packages(sys, "rpm"));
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

/// The packages that put a program in the desktop's menu: those owning a `.desktop` file in
/// `/usr/share/applications` that isn't hidden. Read-only; empty on a server without any.
fn desktop_packages(sys: &dyn Sys, kind: &str) -> BTreeSet<String> {
    owned_entries(sys, kind, "/usr/share")
        .into_iter()
        .map(|(package, _)| package)
        .collect()
}

/// App key -> its menu entries, for crate::app_icons. `share`: `/usr/share` or FreeBSD's.
pub(crate) fn menu_entries(sys: &dyn Sys, share: &str) -> BTreeMap<String, Vec<String>> {
    let kinds: &[&str] = if sys.platform() == mdm_core::Platform::Freebsd {
        &["pkg"]
    } else {
        &["deb", "rpm"]
    };
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for kind in kinds {
        for (package, file) in owned_entries(sys, kind, share) {
            out.entry(format!("{kind}:{package}"))
                .or_default()
                .push(file);
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

/// (package, menu entry) of every menu entry below `share` that a package owns.
fn owned_entries(sys: &dyn Sys, kind: &str, share: &str) -> Vec<(String, String)> {
    let dir = format!("{share}/applications");
    let dir = Path::new(&dir);
    let shown: Vec<String> = sys
        .list_dir(dir)
        .unwrap_or_default()
        .into_iter()
        .filter(|f| f.ends_with(".desktop"))
        .filter(|f| {
            let text = sys.read_string(&dir.join(f)).ok().flatten();
            text.is_some_and(|t| menu_entry(&t))
        })
        .map(|f| format!("{share}/applications/{f}"))
        .collect();
    let mut out = vec![];
    if kind == "pkg" {
        // One file at a time is all `pkg which` takes everywhere.
        for f in shown.iter().take(300) {
            let Ok(o) = sys.run("pkg", &["which", "-q", f]) else {
                break;
            };
            // "vlc-3.0.21_4,4"
            if let Some((name, _)) = o.stdout.trim().rsplit_once('-').filter(|_| o.ok()) {
                out.push((name.to_string(), f.clone()));
            }
        }
        return out;
    }
    for files in shown.chunks(200) {
        let mut args = match kind {
            "deb" => vec!["-S"],
            _ => vec!["-qf", "--qf", "%{NAME}\n"],
        };
        args.extend(files.iter().map(String::as_str));
        let program = if kind == "deb" { "dpkg-query" } else { "rpm" };
        // Both exit non-zero when some file belongs to no package, and still answer the rest.
        let Ok(o) = sys.run(program, &args) else {
            continue;
        };
        if kind == "deb" {
            for line in o.stdout.lines() {
                // "vlc-bin, vlc:amd64: /usr/share/applications/vlc.desktop"
                let Some((owners, file)) = line.split_once(": /") else {
                    continue;
                };
                // A diversion names no owner.
                if owners.starts_with("diversion ") {
                    continue;
                }
                for p in owners.split(", ") {
                    let p = p.split(':').next().unwrap_or(p);
                    out.push((p.to_string(), format!("/{file}")));
                }
            }
        } else {
            // One answer per file in their order, unless two packages own the same file.
            let lines: Vec<&str> = o.stdout.lines().collect();
            let aligned = lines.len() == files.len();
            for (i, line) in lines.iter().enumerate().filter(|(_, l)| !l.contains(' ')) {
                let file = if aligned {
                    files[i].clone()
                } else {
                    String::new()
                };
                out.push((line.trim().to_string(), file));
            }
        }
    }
    out
}

/// Whether a `.desktop` file is a program the menu shows.
fn menu_entry(text: &str) -> bool {
    let mut main = false;
    let mut program = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            main = line == "[Desktop Entry]";
        } else if let Some((k, v)) = line.split_once('=').filter(|_| main) {
            match (k.trim(), v.trim()) {
                ("NoDisplay" | "Hidden", "true") => return false,
                ("Type", "Application") => program = true,
                _ => {}
            }
        }
    }
    program
}

/// Report desktop programs as `user`, so the console can list them apart from the system's
/// packages (`os`).
fn mark_desktop_apps(apps: &mut [Value], desktop: BTreeSet<String>) {
    for a in apps {
        if a["name"].as_str().is_some_and(|n| desktop.contains(n)) {
            a["source"] = json!("user");
        }
    }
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

/// What kind of uninstaller a program of the whole PC has (`mdm_core::uninstall`), so the console
/// can ask for switches where they are needed and knows them for NSIS. `read` gives the start of
/// the uninstaller.
#[cfg_attr(not(windows), allow(dead_code))]
fn uninstaller_kind(
    msi: bool,
    quiet: &str,
    command: &str,
    read: impl Fn(&str) -> Option<Vec<u8>>,
) -> &'static str {
    use mdm_core::uninstall::{full_path, split, ASKS, NONE, NSIS, SILENT};
    let lower = command.to_ascii_lowercase();
    if msi
        || !quiet.trim().is_empty()
        || lower.contains("officeclicktorun.exe")
        || lower.contains("onedrivesetup.exe")
    {
        return SILENT;
    }
    let Some(c) = split(command) else {
        return NONE;
    };
    let mark = b"Nullsoft.NSIS.exehead";
    let nsis = full_path(&c.program)
        && read(&c.program).is_some_and(|b| b.windows(mark.len()).any(|w| w == mark));
    if nsis {
        NSIS
    } else {
        ASKS
    }
}

#[cfg(windows)]
fn windows_apps(sys: &dyn Sys) -> Vec<Value> {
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
            let text = |n: &str| k.get_value::<String, _>(n).unwrap_or_default();
            let msi = k.get_value::<u32, _>("WindowsInstaller").unwrap_or(0) == 1;
            let kind = uninstaller_kind(
                msi,
                &text("QuietUninstallString"),
                &text("UninstallString"),
                |p| {
                    use std::io::Read;
                    let mut b = vec![];
                    let f = std::fs::File::open(p).ok()?;
                    f.take(4 << 20).read_to_end(&mut b).ok()?;
                    Some(b)
                },
            );
            let mut app = json!({"app_key": format!("win:{key}"), "name": name,
                "version": k.get_value::<String, _>("DisplayVersion").ok(),
                "publisher": k.get_value::<String, _>("Publisher").ok(), "source": "os",
                "uninstall": kind});
            // Only what isn't there for everyone says so (contract §70).
            if let Some(s) = crate::plugins::applications::scope::reported(sys, &key) {
                app["scope"] = json!(s);
            }
            out.insert(format!("win:{key}"), app);
        }
    }
    out.into_values().collect()
}

#[cfg(not(windows))]
fn windows_apps(_sys: &dyn Sys) -> Vec<Value> {
    vec![]
}

fn security(sys: &dyn Sys) -> Value {
    if sys.platform() == mdm_core::Platform::Windows {
        windows_security(sys)
    } else if sys.platform() == mdm_core::Platform::Freebsd {
        json!({
            "tpm_present": sys.exists(Path::new("/dev/tpm0")),
            "securelevel": sys.run("sysctl", &["-n", "kern.securelevel"]).ok()
                .filter(|o| o.ok()).and_then(|o| o.stdout.trim().parse::<i64>().ok()),
            "encryption": freebsd_encryption(sys),
        })
    } else {
        json!({
            "tpm_present": sys.exists(Path::new("/sys/class/tpm/tpm0/tpm_version_major")) || sys.exists(Path::new("/dev/tpm0")),
            "selinux": sys.read_string(Path::new("/sys/fs/selinux/enforce")).ok().flatten().map(|s| if s.trim() == "1" { "enforcing" } else { "permissive" }),
            "secure_boot": linux_secure_boot(sys),
            "encryption": linux_encryption(sys),
        })
    }
}

/// FreeBSD disk encryption: each mounted local filesystem whose provider is a GELI device
/// (`….eli`), from `mount -p`. Reported only (docs/design/freebsd-agent.md); never changed.
pub fn freebsd_encryption(sys: &dyn Sys) -> Value {
    let Ok(o) = sys.run("mount", &["-p"]) else {
        return Value::Null;
    };
    if !o.ok() {
        return Value::Null;
    }
    let mut volumes: Vec<Value> = o
        .stdout
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (dev, mount, fs) = (f.first()?, f.get(1)?, f.get(2)?);
            // Local filesystems only: UFS, ZFS, and swap-less devices; not devfs, tmpfs, nullfs.
            if !matches!(*fs, "ufs" | "zfs" | "msdosfs" | "ext2fs") {
                return None;
            }
            // ZFS datasets name their pool; the pool's GELI providers come from `zpool status`.
            let encrypted = if *fs == "zfs" {
                let pool = dev.split('/').next().unwrap_or(dev);
                zpool_on_geli(sys, pool)
            } else {
                dev.ends_with(".eli")
            };
            Some(json!({"mount": mount, "encrypted": encrypted,
                "method": encrypted.then_some("geli")}))
        })
        .collect();
    volumes.sort_by(|a, b| a["mount"].as_str().cmp(&b["mount"].as_str()));
    json!({"volumes": volumes})
}

/// Whether every device of a ZFS pool is a GELI provider.
fn zpool_on_geli(sys: &dyn Sys, pool: &str) -> bool {
    if pool.starts_with('-') {
        return false;
    }
    let Ok(o) = sys.run("zpool", &["list", "-H", "-v", "-P", "-o", "name", pool]) else {
        return false;
    };
    let devs: Vec<&str> = o
        .stdout
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|d| d.starts_with("/dev/"))
        .collect();
    o.ok() && !devs.is_empty() && devs.iter().all(|d| d.ends_with(".eli"))
}

/// FreeBSD jails (inventory section `jails`, docs/design/freebsd-agent.md): running jails from
/// `jls --libxo json`. Older servers ignore the section.
pub const JAILS_SECTION: &str = mdm_core::inventory::JAILS_SECTION;

pub fn jails(sys: &dyn Sys) -> Option<Value> {
    if sys.platform() != mdm_core::Platform::Freebsd {
        return None;
    }
    let o = sys.run("jls", &["--libxo", "json"]).ok()?;
    if !o.ok() {
        return None;
    }
    let v: Value = serde_json::from_str(&o.stdout).ok()?;
    let list: Vec<Value> = v["jail-information"]["jail"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|j| {
            json!({"jid": j["jid"], "name": j["name"], "hostname": j["hostname"],
                "path": j["path"], "addresses": j["ipv4"].as_str().into_iter()
                    .chain(j["ipv6"].as_str()).filter(|a| !a.is_empty()).collect::<Vec<_>>()})
        })
        .collect();
    Some(json!({"jails": list}))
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
    mdm_core::scripts::CAPABILITY,
    mdm_core::api::CAP_UNENROLL_KEEP_SETTINGS,
    mdm_core::api::CAP_UPDATE_AGENT_COMMAND,
    mdm_core::api::CAP_PUBLISHER_RELEASES,
    mdm_core::api::CAP_BUILTIN_PUBLISHER,
    mdm_core::api::CAP_ACCOUNT_EXISTING,
    mdm_core::app_control::CAP_APP_CONTROL,
    mdm_core::app_control::CAP_TRAIN,
    mdm_core::app_control::CAP_ALLOW,
    mdm_core::app_control::CAP_SUSPEND,
    mdm_core::ransomware::CAPABILITY,
    mdm_core::usb_control::CAP_USB_CONTROL,
    mdm_core::device_name::CAPABILITY,
    mdm_core::ports::CAPABILITY,
    mdm_core::network_boot::CAPABILITY,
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

/// The section `games` while a policy asks for it. Turned off again, a device that had sent one
/// says so once, which takes its list off the server; one that never did sends nothing.
pub fn add_games(
    all: &mut BTreeMap<String, Value>,
    sys: &dyn Sys,
    wanted: bool,
    server_hashes: &BTreeMap<String, String>,
) {
    let name = mdm_core::games::SECTION;
    let games = if wanted {
        let apps = all.get("apps").and_then(Value::as_array);
        crate::games::collect(sys, apps.map_or(&[], Vec::as_slice))
    } else {
        server_hashes
            .contains_key(name)
            .then(mdm_core::games::Games::turned_off)
    };
    if let Some(g) = games {
        all.insert(name.into(), serde_json::to_value(g).unwrap_or_default());
    }
}

/// Only the sections whose hash differs from what the server holds.
/// The `os` section's optional `clock` object (contract §33.4), from the last signed-time check.
pub fn add_clock(
    all: &mut BTreeMap<String, Value>,
    clock: Option<&mdm_core::signed_time::ClockReport>,
) {
    if let (Some(c), Some(os)) = (clock, all.get_mut("os").and_then(|v| v.as_object_mut())) {
        if let Ok(v) = serde_json::to_value(c) {
            os.insert("clock".into(), v);
        }
    }
}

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
mod uninstaller_tests {
    use super::uninstaller_kind;

    #[test]
    fn kinds_of_uninstallers() {
        let nsis = |_: &str| Some(b"MZ..name=\"Nullsoft.NSIS.exehead\"..".to_vec());
        let other = |_: &str| Some(b"MZ".to_vec());
        let vlc = r"C:\P\VLC\uninstall.exe";
        assert_eq!(uninstaller_kind(true, "", "", other), "silent");
        assert_eq!(uninstaller_kind(false, "x /S", vlc, nsis), "silent");
        assert_eq!(uninstaller_kind(false, "", vlc, nsis), "nsis");
        assert_eq!(uninstaller_kind(false, "", vlc, other), "asks");
        assert_eq!(uninstaller_kind(false, "", "uninstall.exe", nsis), "asks");
        assert_eq!(uninstaller_kind(false, "", "", nsis), "none");
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn linux_programs_in_the_menu_are_told_from_system_packages() {
        let entry = |extra: &str| format!("[Desktop Entry]\nType=Application\nName=x\n{extra}");
        for kind in ["deb", "rpm"] {
            let sys = crate::sys::FakeSys::new(mdm_core::Platform::Linux);
            for (file, text) in [
                ("vlc.desktop", entry("")),
                // `NoDisplay` of an action doesn't hide the program.
                (
                    "code.desktop",
                    entry("[Desktop Action new]\nNoDisplay=true\n"),
                ),
                ("helper.desktop", entry("NoDisplay=true\n")),
                ("mimeinfo.cache", "x".into()),
            ] {
                let path = Path::new("/usr/share/applications").join(file);
                sys.write(&path, text.as_bytes(), 0o644).unwrap();
            }
            // Both tools complain about a file without an owner and answer the rest.
            sys.answer(
                "dpkg-query -S",
                1,
                "diversion by dash from: /usr/share/x\n\
                 vlc:amd64: /usr/share/applications/vlc.desktop\n\
                 code, code-extra: /usr/share/applications/code.desktop\n",
            );
            sys.answer(
                "rpm -qf",
                1,
                "vlc\nfile /x is not owned by any package\ncode\n",
            );
            let found = desktop_packages(&sys, kind);
            assert!(found.contains("vlc") && found.contains("code"), "{found:?}");
            assert_eq!(found.len(), if kind == "deb" { 3 } else { 2 }, "{found:?}");
            let asked = sys.commands.lock().unwrap().join("\n");
            assert!(!asked.contains("helper.desktop"), "{asked}");

            let mut apps = parse_tsv("bash\t5.2\tU\ncode\t1.9\tM\nvlc\t3.0\tU\n", kind);
            mark_desktop_apps(&mut apps, found);
            let sources: Vec<&str> = apps.iter().filter_map(|a| a["source"].as_str()).collect();
            assert_eq!(sources, ["os", "user", "user"]);
        }
    }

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

#[cfg(test)]
mod firmware_tests {
    use super::*;
    use crate::sys::{FakeSys, RegValue};
    use mdm_core::Platform;

    const UUID: &str = "B7686C80-7088-11EE-8CDC-9A61A00C4700";

    fn windows(system: &str, board: &str, uuid: &str) -> FakeSys {
        let s = FakeSys::new(Platform::Windows);
        s.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $b=",
            0,
            &format!("system={system}\r\nboard={board}\r\nuuid={uuid}\r\n"),
        );
        s
    }

    /// The owner's own PC, 20 Dec 2026: the maker filled in the mainboard's serial only.
    #[test]
    fn windows_placeholder_serial_falls_back() {
        let s = windows("Default string", "K7BSC784042A1040988", UUID);
        for (name, value) in [
            ("SystemManufacturer", "Micro Computer (HK) Tech Limited"),
            ("SystemProductName", "Venus series"),
            ("SystemVersion", "Default string"),
            ("SystemFamily", "Default string"),
            ("BaseBoardProduct", "F7BSC"),
        ] {
            s.reg_set(BIOS_KEY, name, &RegValue::String(value.into()))
                .unwrap();
        }
        assert_eq!(
            serial(&s),
            Some(("K7BSC784042A1040988".into(), Some(firmware::BASEBOARD)))
        );
        assert_eq!(names(&s).name(), Some("Venus series"));
        let hw = &collect(&s)["hardware"];
        assert_eq!(hw["serial"], "K7BSC784042A1040988");
        assert_eq!(hw["serial_source"], "baseboard");
        assert_eq!(hw["product_name"], "Venus series");
        assert_eq!(hw["model"], "Venus series");
        assert_eq!(hw["manufacturer"], "Micro Computer (HK) Tech Limited");
    }

    #[test]
    fn windows_system_serial_comes_first_and_the_uuid_last() {
        let s = windows("PF3ABC12", "L1HF1234567", UUID);
        assert_eq!(serial(&s), Some(("PF3ABC12".into(), None)));
        assert!(collect(&s)["hardware"]["serial_source"].is_null());
        assert_eq!(
            serial(&windows("", "", UUID)),
            Some((UUID.to_lowercase(), Some(firmware::SYSTEM_UUID)))
        );
        assert_eq!(serial(&windows("None", "Default string", "")), None);
    }

    #[test]
    fn linux_and_freebsd_fall_back_too() {
        let s = FakeSys::new(Platform::Linux);
        s.put(
            "/sys/class/dmi/id/product_serial",
            "To Be Filled By O.E.M.\n",
        );
        s.put("/sys/class/dmi/id/board_serial", "K7BSC784042A1040988\n");
        s.put("/sys/class/dmi/id/sys_vendor", "LENOVO\n");
        s.put("/sys/class/dmi/id/product_name", "20XWCTO1WW\n");
        s.put(
            "/sys/class/dmi/id/product_version",
            "ThinkPad X1 Carbon Gen 9\n",
        );
        assert_eq!(
            serial(&s),
            Some(("K7BSC784042A1040988".into(), Some(firmware::BASEBOARD)))
        );
        let hw = &collect(&s)["hardware"];
        assert_eq!(hw["product_name"], "ThinkPad X1 Carbon Gen 9");
        assert_eq!(hw["model"], "20XWCTO1WW");

        let s = FakeSys::new(Platform::Freebsd);
        s.answer("kenv -q smbios.system.serial", 0, "Default string\n");
        s.answer("kenv -q smbios.system.uuid", 0, UUID);
        assert_eq!(
            serial(&s),
            Some((UUID.to_lowercase(), Some(firmware::SYSTEM_UUID)))
        );
    }

    /// Containers on one host see the same firmware and must not count as the same device.
    #[test]
    fn containers_get_no_stand_in() {
        let s = FakeSys::new(Platform::Linux);
        s.put("/sys/class/dmi/id/product_serial", "Default string\n");
        s.put("/sys/class/dmi/id/board_serial", "K7BSC784042A1040988\n");
        s.put("/sys/class/dmi/id/product_uuid", UUID);
        s.put("/.dockerenv", "");
        assert_eq!(serial(&s), None);
    }
}
