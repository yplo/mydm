// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Hardware for driver updates on Linux and FreeBSD (docs/design/driver-updates-on-every-platform.md):
//! PCI and USB devices with the ID the kernel matches drivers by, the kernel module bound to each,
//! the package that installed that module and where it came from. Reported in the same section
//! `pnp_devices` as on Windows.
//!
//! Read-only: one shell round lists `/sys` (Linux) or `pciconf` and `devinfo` (FreeBSD) and asks
//! the package database who owns each module file; no device is opened. The parsers are pure, so
//! tests feed them recorded output.
//!
//! IDs: Linux reports the kernel's modalias as it is (`pci:v00008086d000015BBsv…bc02sc00i00`,
//! `usb:v046DpC52Bd…ic03isc01ip02in00`); FreeBSD reports the same shape built from `pciconf`'s
//! numbers and devinfo's USB numbers, so a driver linked by hand reads the same on both.

use crate::sys::Sys;
use mdm_core::drivers::{DriverInUse, DriverOrigin, PnpDevice, PnpDevices, MAX_DEVICES};
use mdm_core::Platform;
use std::collections::{BTreeMap, BTreeSet};

/// The record of driver packages MyDM installed (with what their install pulled in), kept by
/// `linux.driver_packages@1` in the agent's state folder: a module from one of them is `mydm`.
pub const RECORD: &str = "driver-packages.json";

/// The section on Linux or FreeBSD; `None` when the round gave nothing usable.
pub fn read(sys: &dyn Sys) -> Option<PnpDevices> {
    let script = match sys.platform() {
        Platform::Linux => LINUX,
        Platform::Freebsd => FREEBSD,
        _ => return None,
    };
    let out = sys.run("/bin/sh", &["-c", script]).ok()?;
    if out.stdout.trim().is_empty() {
        return None;
    }
    let ours = installed_by_mydm(sys);
    Some(match sys.platform() {
        Platform::Linux => parse_linux(&out.stdout, &ours),
        _ => parse_freebsd(&out.stdout, &ours),
    })
}

/// Packages the driver setting installed, from its record.
pub fn installed_by_mydm(sys: &dyn Sys) -> BTreeSet<String> {
    let path = crate::state::machine_dir().join(RECORD);
    let Ok(Some(text)) = sys.read_string(&path) else {
        return BTreeSet::new();
    };
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| {
            v["packages"].as_array().map(|a| {
                a.iter()
                    .filter_map(|p| p.as_str().map(str::to_string))
                    .collect()
            })
        })
        .unwrap_or_default()
}

/// Lines `D <sysfs path> <modalias> <driver> <module>` per device with a modalias, then
/// `M <module> <file> <module version> <package> <package version>` per module bound. A module
/// built into the kernel has the file `(builtin)`. dpkg lists files under either `/lib` or
/// `/usr/lib` depending on the release, so both are tried.
const LINUX: &str = r#"export LC_ALL=C
mods=""
for d in /sys/bus/pci/devices/* /sys/bus/usb/devices/*; do
  [ -r "$d/modalias" ] || continue
  a=$(cat "$d/modalias" 2>/dev/null) || continue
  drv=""; [ -L "$d/driver" ] && drv=$(basename "$(readlink "$d/driver")")
  mod=""; [ -L "$d/driver/module" ] && mod=$(basename "$(readlink "$d/driver/module")")
  [ -z "$mod" ] && [ -n "$drv" ] && mod="$drv"
  printf 'D\t%s\t%s\t%s\t%s\n' "$d" "$a" "$drv" "$mod"
  case " $mods " in *" $mod "*) ;; *) [ -n "$mod" ] && mods="$mods $mod" ;; esac
done
for m in $mods; do
  f=$(modinfo -n "$m" 2>/dev/null | head -n1)
  [ -z "$f" ] && f="(builtin)"
  v=$(modinfo -F version "$m" 2>/dev/null | head -n1)
  p=""; pv=""
  case "$f" in /*)
    if command -v dpkg-query >/dev/null 2>&1; then
      for g in "$f" "$(readlink -f "$f")" "/usr$f" "${f#/usr}"; do
        p=$(dpkg-query -S "$g" 2>/dev/null | head -n1 | cut -d: -f1); [ -n "$p" ] && break
      done
      [ -n "$p" ] && pv=$(dpkg-query -W -f '${Version}' "$p" 2>/dev/null)
    elif command -v rpm >/dev/null 2>&1; then
      p=$(rpm -qf --qf '%{NAME}\n' "$f" 2>/dev/null | head -n1)
      case "$p" in *" "*|"") p="" ;; *) pv=$(rpm -q --qf '%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n' "$p" 2>/dev/null | head -n1) ;; esac
    fi ;;
  esac
  printf 'M\t%s\t%s\t%s\t%s\t%s\n' "$m" "$f" "$v" "$p" "$pv"
done
"#;

/// `pciconf -l` lines, then devinfo's USB lines (`U <name> <pnpinfo>`), then per driver
/// `K <driver> <file> <package> <package version>`: the module file in `/boot/kernel` (the base
/// system) or `/boot/modules` (packages), none when the driver is built into the kernel.
const FREEBSD: &str = r#"export LC_ALL=C
pciconf -l 2>/dev/null | sed 's/^/P\t/'
devinfo -v 2>/dev/null | sed -n 's/^ *\([a-z][a-z0-9_]*[0-9][0-9]*\) pnpinfo \(vendor=0x[0-9a-f]* product=0x[0-9a-f]*.*\) at .*/U\t\1\t\2/p'
drivers=$( { pciconf -l 2>/dev/null | cut -d@ -f1; devinfo -v 2>/dev/null | sed -n 's/^ *\([a-z][a-z0-9_]*[0-9][0-9]*\) pnpinfo vendor=.* product=.*/\1/p'; } | sed 's/[0-9]*$//' | sort -u)
for d in $drivers; do
  [ "$d" = none ] && continue
  f=""
  for c in /boot/kernel/$d.ko /boot/kernel/if_$d.ko /boot/modules/$d.ko /boot/modules/if_$d.ko; do [ -f "$c" ] && f=$c && break; done
  p=""; pv=""
  case "$f" in /boot/modules/*) p=$(pkg which -q "$f" 2>/dev/null | head -n1); [ -n "$p" ] && pv=$(pkg query '%v' "$p" 2>/dev/null) && p=$(pkg query '%n' "$p" 2>/dev/null) ;; esac
  printf 'K\t%s\t%s\t%s\t%s\n' "$d" "$f" "$p" "$pv"
done
"#;

fn field(fields: &[&str], i: usize) -> Option<String> {
    fields
        .get(i)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The kernel's own packages, by name: modules in them are part of the operating system.
pub fn is_kernel_package(name: &str) -> bool {
    let n = name.trim();
    [
        "linux-image-",
        "linux-modules-",
        "linux-modules-extra-",
        "linux-raspi",
        "kernel-default",
        "kernel-longterm",
    ]
    .iter()
    .any(|p| n.starts_with(p) && !n.starts_with("linux-modules-nvidia"))
        || matches!(
            n,
            "kernel"
                | "kernel-core"
                | "kernel-modules"
                | "kernel-modules-core"
                | "kernel-modules-extra"
                | "kernel-rt-core"
                | "kernel-rt-modules"
                | "kernel-uek-core"
                | "kernel-uek-modules"
                | "kernel-default"
        )
}

/// Where a module came from: built in or the kernel's package is the OS; a package the driver
/// setting installed is MyDM; another package, or a module file no package owns (DKMS, akmod, a
/// maker's installer), is `other`; nothing known is `unknown`.
pub fn origin(file: Option<&str>, package: Option<&str>, ours: &BTreeSet<String>) -> DriverOrigin {
    match (file, package) {
        (_, Some(p)) if ours.contains(p) => DriverOrigin::Mydm,
        (Some("(builtin)"), _) => DriverOrigin::Os,
        (_, Some(p)) if is_kernel_package(p) => DriverOrigin::Os,
        (Some(f), None) if f.starts_with("/boot/kernel/") => DriverOrigin::Os,
        (_, Some(_)) => DriverOrigin::Other,
        (Some(f), None) if f.starts_with('/') => DriverOrigin::Other,
        _ => DriverOrigin::Unknown,
    }
}

/// A class name from the modalias, in the words Windows uses where they mean the same.
fn class_of(alias: &str) -> Option<String> {
    let after = |key: &str, len: usize| {
        let i = alias.find(key)? + key.len();
        alias.get(i..i + len).map(|s| s.to_ascii_lowercase())
    };
    let name = if alias.starts_with("pci:") {
        match after("bc", 2)?.as_str() {
            "01" => "Storage",
            "02" => "Net",
            "03" => "Display",
            "04" => "Media",
            "06" => "System",
            "0c" => "Bus",
            "0d" => "Wireless",
            _ => return None,
        }
    } else if alias.starts_with("usb:") {
        match after("ic", 2)?.as_str() {
            "01" => "Media",
            "02" | "0a" => "Net",
            "03" => "HID",
            "07" => "Printer",
            "08" => "Storage",
            "0e" => "Camera",
            "e0" => "Wireless",
            _ => return None,
        }
    } else {
        return None;
    };
    Some(name.to_string())
}

struct Module {
    file: Option<String>,
    version: Option<String>,
    package: Option<String>,
    package_version: Option<String>,
}

fn driver(
    name: Option<String>,
    m: Option<&Module>,
    ours: &BTreeSet<String>,
) -> Option<DriverInUse> {
    let name = name?;
    let file = m.and_then(|m| m.file.as_deref());
    let package = m.and_then(|m| m.package.clone());
    Some(DriverInUse {
        origin: Some(origin(file, package.as_deref(), ours)),
        // A packaged module's version is its package's: that is what an update changes.
        version: m.and_then(|m| {
            m.package
                .as_ref()
                .and(m.package_version.clone())
                .or(m.version.clone())
        }),
        module: Some(name),
        package,
        ..Default::default()
    })
}

fn finish(mut devices: Vec<PnpDevice>) -> PnpDevices {
    devices.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
    devices.dedup_by(|a, b| a.instance_id == b.instance_id);
    devices.truncate(MAX_DEVICES);
    PnpDevices { devices }
}

/// Build the section from the Linux round's output.
pub fn parse_linux(out: &str, ours: &BTreeSet<String>) -> PnpDevices {
    let mut modules = BTreeMap::new();
    let mut found = vec![];
    for line in out.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.first() {
            Some(&"M") => {
                if let Some(name) = field(&f, 1) {
                    modules.insert(
                        name,
                        Module {
                            file: field(&f, 2),
                            version: field(&f, 3),
                            package: field(&f, 4),
                            package_version: field(&f, 5),
                        },
                    );
                }
            }
            Some(&"D") => found.push((field(&f, 1), field(&f, 2), field(&f, 4))),
            _ => {}
        }
    }
    let devices = found
        .into_iter()
        .filter_map(|(path, alias, module)| {
            let path = path?;
            let alias = alias.filter(|a| a.len() <= 256 && a.contains(':'))?;
            let bus = alias.split(':').next().unwrap_or_default().to_string();
            if bus != "pci" && bus != "usb" {
                return None;
            }
            // `/sys/bus/pci/devices/0000:00:02.0` reported as `pci/0000:00:02.0`.
            let id = format!("{bus}/{}", path.rsplit('/').next().unwrap_or(&path));
            let m = module.as_ref().and_then(|n| modules.get(n));
            Some(PnpDevice {
                instance_id: id,
                bus: Some(bus),
                class: class_of(&alias),
                driver: driver(module, m, ours),
                hardware_ids: vec![alias],
                ..Default::default()
            })
        })
        .collect();
    finish(devices)
}

/// `key=0x…` from a `pciconf -l` or devinfo line.
fn hex(line: &str, key: &str) -> Option<u32> {
    let i = line.find(&format!("{key}=0x"))? + key.len() + 3;
    let digits: String = line[i..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    u32::from_str_radix(&digits, 16).ok()
}

/// Build the section from the FreeBSD round's output.
pub fn parse_freebsd(out: &str, ours: &BTreeSet<String>) -> PnpDevices {
    let mut modules = BTreeMap::new();
    let mut found = vec![];
    for line in out.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.first() {
            Some(&"K") => {
                if let Some(name) = field(&f, 1) {
                    modules.insert(
                        name,
                        Module {
                            file: field(&f, 2),
                            version: None,
                            package: field(&f, 3),
                            package_version: field(&f, 4),
                        },
                    );
                }
            }
            // `em0@pci0:0:3:0:	class=0x020000 rev=0x02 hdr=0x00 vendor=0x8086 device=0x100f …`
            Some(&"P") => {
                let rest = f[1..].join(" ");
                let Some((name, sel)) = rest.split_once('@') else {
                    continue;
                };
                let sel = sel.split_whitespace().next().unwrap_or_default();
                let sel = sel.trim_end_matches(':');
                let (Some(v), Some(d), Some(c)) = (
                    hex(&rest, "vendor"),
                    hex(&rest, "device"),
                    hex(&rest, "class"),
                ) else {
                    continue;
                };
                let (sv, sd) = (
                    hex(&rest, "subvendor").unwrap_or(0),
                    hex(&rest, "subdevice").unwrap_or(0),
                );
                let alias = format!(
                    "pci:v{v:08X}d{d:08X}sv{sv:08X}sd{sd:08X}bc{:02X}sc{:02X}i{:02X}",
                    c >> 16,
                    (c >> 8) & 0xff,
                    c & 0xff
                );
                let drv = name.trim_end_matches(|c: char| c.is_ascii_digit());
                found.push((
                    format!("pci/{sel}"),
                    alias,
                    (drv != "none").then(|| drv.to_string()),
                ));
            }
            // `umass0	vendor=0x0781 product=0x5581 devclass=0x00 … intclass=0x08 intsubclass=0x06 …`
            Some(&"U") => {
                let (Some(name), Some(info)) = (field(&f, 1), field(&f, 2)) else {
                    continue;
                };
                let (Some(v), Some(p)) = (hex(&info, "vendor"), hex(&info, "product")) else {
                    continue;
                };
                let g = |k| hex(&info, k).unwrap_or(0);
                let alias = format!(
                    "usb:v{v:04X}p{p:04X}d{:04X}dc{:02X}dsc{:02X}dp{:02X}ic{:02X}isc{:02X}ip{:02X}in{:02X}",
                    g("release"),
                    g("devclass"),
                    g("devsubclass"),
                    g("devproto"),
                    g("intclass"),
                    g("intsubclass"),
                    g("intprotocol"),
                    g("interface")
                );
                let drv = name
                    .trim_end_matches(|c: char| c.is_ascii_digit())
                    .to_string();
                found.push((format!("usb/{name}"), alias, Some(drv)));
            }
            _ => {}
        }
    }
    let devices = found
        .into_iter()
        .map(|(id, alias, drv)| {
            let m = drv.as_ref().and_then(|n| modules.get(n));
            // A driver with no module file is built into the kernel: part of the base system.
            let builtin = Module {
                file: Some("(builtin)".into()),
                version: None,
                package: None,
                package_version: None,
            };
            let m = match m {
                Some(m) if m.file.is_some() || m.package.is_some() => Some(m),
                _ => drv.as_ref().map(|_| &builtin),
            };
            PnpDevice {
                instance_id: id,
                bus: alias.split(':').next().map(str::to_string),
                class: class_of(&alias),
                driver: driver(drv, m, ours),
                hardware_ids: vec![alias],
                ..Default::default()
            }
        })
        .collect();
    finish(devices)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UBUNTU: &str = "D\t/sys/bus/pci/devices/0000:00:0f.0\tpci:v000015ADd00000405sv000015ADsd00000405bc03sc00i00\tvmwgfx\tvmwgfx
D\t/sys/bus/pci/devices/0000:02:01.0\tpci:v00008086d0000100Fsv000015ADsd00000750bc02sc00i00\te1000\te1000
D\t/sys/bus/pci/devices/0000:01:00.0\tpci:v000010DEd00001E84sv00001043sd00008700bc03sc00i00\tnvidia\tnvidia
D\t/sys/bus/pci/devices/0000:00:07.7\tpci:v000015ADd00000740sv000015ADsd00000740bc08sc80i00\t\t
D\t/sys/bus/usb/devices/2-1:1.0\tusb:v0E0Fp0003d0102dc00dsc00dp00ic03isc01ip02in00\tusbhid\tusbhid
D\t/sys/bus/platform/devices/x\tplatform:serial8250\tserial8250\t
M\tvmwgfx\t/lib/modules/6.8.0-50-generic/kernel/drivers/gpu/drm/vmwgfx/vmwgfx.ko.zst\t2.20.0.0\tlinux-modules-6.8.0-50-generic\t6.8.0-50.51
M\te1000\t(builtin)\t7.3.21-k8-NAPI\t\t
M\tnvidia\t/lib/modules/6.8.0-50-generic/updates/dkms/nvidia.ko.zst\t560.35.03\t\t
M\tusbhid\t/lib/modules/6.8.0-50-generic/kernel/drivers/hid/usbhid/usbhid.ko.zst\t\tlinux-modules-6.8.0-50-generic\t6.8.0-50.51
";

    #[test]
    fn linux_devices_with_their_modules() {
        let d = parse_linux(UBUNTU, &BTreeSet::new()).devices;
        let ids: Vec<&str> = d.iter().map(|x| x.instance_id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "pci/0000:00:07.7",
                "pci/0000:00:0f.0",
                "pci/0000:01:00.0",
                "pci/0000:02:01.0",
                "usb/2-1:1.0"
            ],
            "platform devices left out"
        );
        let by = |id: &str| d.iter().find(|x| x.instance_id == id).unwrap();
        assert!(by("pci/0000:00:07.7").driver.is_none(), "no driver bound");
        let svga = by("pci/0000:00:0f.0");
        assert_eq!(svga.class.as_deref(), Some("Display"));
        assert_eq!(svga.bus.as_deref(), Some("pci"));
        let drv = svga.driver.as_ref().unwrap();
        assert_eq!(drv.origin, Some(DriverOrigin::Os));
        assert_eq!(
            drv.version.as_deref(),
            Some("6.8.0-50.51"),
            "the package's version"
        );
        assert_eq!(drv.module.as_deref(), Some("vmwgfx"));
        assert_eq!(
            by("pci/0000:02:01.0").driver.as_ref().unwrap().origin,
            Some(DriverOrigin::Os)
        );
        let dkms = by("pci/0000:01:00.0").driver.as_ref().unwrap();
        assert_eq!(dkms.origin, Some(DriverOrigin::Other));
        assert_eq!(
            dkms.version.as_deref(),
            Some("560.35.03"),
            "the module's own"
        );
        assert_eq!(by("usb/2-1:1.0").class.as_deref(), Some("HID"));
    }

    #[test]
    fn linux_package_origins() {
        use DriverOrigin::*;
        let ours: BTreeSet<String> = ["kmod-nvidia".to_string()].into();
        let o = |f, p| origin(f, p, &ours);
        assert_eq!(o(Some("(builtin)"), None), Os);
        assert_eq!(
            o(Some("/lib/modules/x.ko"), Some("kernel-modules-core")),
            Os
        );
        assert_eq!(o(Some("/lib/modules/x.ko"), Some("kernel-default")), Os);
        assert_eq!(
            o(Some("/lib/modules/x/extra/nvidia.ko"), Some("kmod-nvidia")),
            Mydm
        );
        assert_eq!(
            o(Some("/lib/modules/x/extra/r8125.ko"), Some("kmod-r8125")),
            Other
        );
        assert_eq!(
            o(
                Some("/lib/modules/x.ko"),
                Some("linux-modules-nvidia-550-generic")
            ),
            Other,
            "Ubuntu's nvidia modules: installed by someone, not part of the kernel"
        );
        assert_eq!(o(Some("/lib/modules/x/updates/dkms/x.ko"), None), Other);
        assert_eq!(o(None, None), Unknown);
    }

    const FREEBSD_OUT: &str = "P\tem0@pci0:0:3:0:\tclass=0x020000 rev=0x02 hdr=0x00 vendor=0x8086 device=0x100f subvendor=0x15ad subdevice=0x0750
P\tvgapci0@pci0:0:15:0:\tclass=0x030000 rev=0x00 hdr=0x00 vendor=0x15ad device=0x0405 subvendor=0x15ad subdevice=0x0405
P\tnone3@pci0:0:7:7:\tclass=0x088000 rev=0x10 hdr=0x00 vendor=0x15ad device=0x0740 subvendor=0x15ad subdevice=0x0740
P\tnvidia0@pci0:1:0:0:\tclass=0x030000 rev=0xa1 hdr=0x00 vendor=0x10de device=0x1e84 subvendor=0x1043 subdevice=0x8700
U\tukbd0\tvendor=0x0e0f product=0x0003 devclass=0x00 devsubclass=0x00 devproto=0x00 sernum=\"\" release=0x0102 mode=host intclass=0x03 intsubclass=0x01 intprotocol=0x01
K\tem\t\t\t
K\tvgapci\t\t\t
K\tnvidia\t/boot/modules/nvidia.ko\tnvidia-driver\t570.144
K\tukbd\t/boot/kernel/ukbd.ko\t\t
";

    #[test]
    fn freebsd_devices_with_their_drivers() {
        let ours: BTreeSet<String> = ["nvidia-driver".to_string()].into();
        let d = parse_freebsd(FREEBSD_OUT, &ours).devices;
        let by = |id: &str| d.iter().find(|x| x.instance_id == id).unwrap();
        let em = by("pci/pci0:0:3:0");
        assert_eq!(
            em.hardware_ids,
            ["pci:v00008086d0000100Fsv000015ADsd00000750bc02sc00i00"]
        );
        assert!(mdm_core::drivers::id_matches(
            &em.hardware_ids[0],
            "pci:v00008086d0000100Fsv*sd*bc*sc*i*"
        ));
        assert_eq!(em.class.as_deref(), Some("Net"));
        let drv = em.driver.as_ref().unwrap();
        assert_eq!(
            (drv.module.as_deref(), drv.origin),
            (Some("em"), Some(DriverOrigin::Os))
        );
        assert!(
            by("pci/pci0:0:7:7").driver.is_none(),
            "none3: no driver attached"
        );
        let nv = by("pci/pci0:1:0:0").driver.as_ref().unwrap();
        assert_eq!(nv.origin, Some(DriverOrigin::Mydm));
        assert_eq!(
            (nv.package.as_deref(), nv.version.as_deref()),
            (Some("nvidia-driver"), Some("570.144"))
        );
        let kbd = by("usb/ukbd0");
        assert_eq!(
            kbd.hardware_ids,
            ["usb:v0E0Fp0003d0102dc00dsc00dp00ic03isc01ip01in00"]
        );
        assert_eq!(kbd.driver.as_ref().unwrap().origin, Some(DriverOrigin::Os));
        // The same driver not installed by MyDM is someone else's.
        let theirs = parse_freebsd(FREEBSD_OUT, &BTreeSet::new());
        let nv = theirs
            .devices
            .iter()
            .find(|x| x.instance_id == "pci/pci0:1:0:0")
            .unwrap();
        assert_eq!(
            nv.driver.as_ref().unwrap().origin,
            Some(DriverOrigin::Other)
        );
    }

    #[test]
    fn nothing_usable() {
        assert!(parse_linux("garbage\n\tD\n", &BTreeSet::new())
            .devices
            .is_empty());
        assert!(parse_freebsd("P\tnoat\n", &BTreeSet::new())
            .devices
            .is_empty());
    }
}
