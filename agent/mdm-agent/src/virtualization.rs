// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Finds out whether this device is a physical machine, a virtual machine or a container, which
//! hypervisor runs it and which of its guest tools are there (`mdm_core::virtualization`,
//! docs/contracts/v1.md §49.1). Read-only: files under `/sys` and `/proc`, `systemd-detect-virt`,
//! the registry's copy of the firmware strings and the processor's hypervisor leaves.

use crate::device_setup;
use crate::sys::{RegValue, Sys};
use mdm_core::virtualization::{
    environments, from_cpuid, from_freebsd, from_systemd, guest_tool, Dmi, GuestTool, Host, Kind,
    Report, Tool, GUEST_TOOLS,
};
use mdm_core::Platform;
use serde_json::Value;
use std::path::Path;

const AGENT_CHANNEL: &str = "/dev/virtio-ports/org.qemu.guest_agent.0";
const BIOS_KEY: &str = r"HKLM\HARDWARE\DESCRIPTION\System\BIOS";
/// Windows services of the hypervisors' guest tools: (hypervisor, service, name shown).
const WINDOWS_TOOLS: [(Host, &str, &str); 4] = [
    (Host::Kvm, "QEMU-GA", "QEMU guest agent"),
    (Host::Vmware, "VMTools", "VMware Tools"),
    (
        Host::Virtualbox,
        "VBoxService",
        "VirtualBox Guest Additions",
    ),
    (Host::Hyperv, "vmickvpexchange", "Hyper-V guest services"),
];

fn text(sys: &dyn Sys, path: &str) -> Option<String> {
    sys.read_string(Path::new(path))
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
}

fn dmi(sys: &dyn Sys) -> Dmi {
    if sys.platform() == Platform::Windows {
        let reg = |name: &str| match sys.reg_get(BIOS_KEY, name) {
            Ok(Some(RegValue::String(s) | RegValue::ExpandString(s))) => s,
            _ => String::new(),
        };
        return Dmi {
            vendor: reg("SystemManufacturer"),
            product: reg("SystemProductName"),
            bios_vendor: reg("BIOSVendor"),
            bios_version: reg("BIOSVersion"),
        };
    }
    let id = |f: &str| text(sys, &format!("/sys/class/dmi/id/{f}")).unwrap_or_default();
    Dmi {
        vendor: id("sys_vendor"),
        product: id("product_name"),
        bios_vendor: id("bios_vendor"),
        bios_version: id("bios_version"),
    }
}

/// What `systemd-detect-virt` says with `arg`; `None` without systemd or when it finds nothing.
fn systemd(sys: &dyn Sys, arg: &str) -> Option<(Kind, Host)> {
    let o = sys.run("systemd-detect-virt", &[arg]).ok()?;
    from_systemd(&o.stdout)
}

/// A container, by the marks its engine leaves (systems without systemd).
fn container(sys: &dyn Sys) -> Option<(Kind, Host)> {
    if let Some((Kind::Container, h)) = systemd(sys, "--container") {
        return Some((Kind::Container, h));
    }
    if let Some((Kind::Container, h)) =
        text(sys, "/run/systemd/container").and_then(|w| from_systemd(&w))
    {
        return Some((Kind::Container, h));
    }
    // LXC and Podman name themselves in the environment of process 1.
    let env = text(sys, "/proc/1/environ").unwrap_or_default();
    let named = env
        .split('\0')
        .find_map(|v| v.strip_prefix("container="))
        .and_then(from_systemd)
        .filter(|(k, _)| *k == Kind::Container);
    if named.is_some() {
        return named;
    }
    if sys.path_exists(Path::new("/.dockerenv")) {
        return Some((Kind::Container, Host::Docker));
    }
    None
}

/// What this device is, without its tools and ports.
pub fn detect(sys: &dyn Sys) -> (Kind, Option<Host>) {
    match sys.platform() {
        Platform::Linux => {
            if let Some((k, h)) = container(sys) {
                return (k, Some(h));
            }
            // The firmware tells clouds apart that all run KVM; systemd knows the processor's
            // hypervisor leaves and Arm's device tree.
            match (dmi(sys).host(), systemd(sys, "--vm")) {
                (Some(h), _) | (None, Some((Kind::Vm, h))) => (Kind::Vm, Some(h)),
                _ => (Kind::Physical, None),
            }
        }
        Platform::Windows => {
            let host = dmi(sys)
                .host()
                .or_else(|| from_cpuid(&sys.hypervisor_signatures()));
            match host {
                Some(h) => (Kind::Vm, Some(h)),
                None => (Kind::Physical, None),
            }
        }
        Platform::Freebsd => {
            let get = |n: &str| {
                sys.run("sysctl", &["-n", n])
                    .ok()
                    .filter(|o| o.ok())
                    .map(|o| o.stdout.trim().to_string())
                    .unwrap_or_default()
            };
            if get("security.jail.jailed") == "1" {
                return (Kind::Container, Some(Host::Other));
            }
            match from_freebsd(&get("kern.vm_guest")) {
                Some(h) => (Kind::Vm, Some(h)),
                None => (Kind::Physical, None),
            }
        }
        _ => (Kind::Unknown, None),
    }
}

/// The hypervisor when this is a virtual machine.
pub fn vm_host(sys: &dyn Sys) -> Option<Host> {
    match detect(sys) {
        (Kind::Vm, h) => Some(h.unwrap_or_default()),
        _ => None,
    }
}

/// Somebody can sign in to a graphical desktop here.
fn has_desktop(sys: &dyn Sys) -> bool {
    ["/usr/share/xsessions", "/usr/share/wayland-sessions"]
        .iter()
        .any(|d| {
            sys.list_dir(Path::new(d))
                .unwrap_or_default()
                .iter()
                .any(|f| f.ends_with(".desktop"))
        })
}

fn ubuntu(sys: &dyn Sys) -> bool {
    text(sys, "/etc/os-release")
        .or_else(|| text(sys, "/usr/lib/os-release"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix("ID=").or_else(|| l.strip_prefix("ID_LIKE=")))
        .any(|v| {
            v.trim_matches('"')
                .split_whitespace()
                .any(|w| w == "ubuntu")
        })
}

fn belongs(sys: &dyn Sys, t: &GuestTool, host: Host) -> bool {
    t.host == host
        && (!t.desktop || has_desktop(sys))
        // Ubuntu has Hyper-V's services in its kernel tools, Debian and the others in a package
        // of their own.
        && match t.recipe {
            "linux-cloud-tools" => ubuntu(sys),
            "hyperv-daemons" => !ubuntu(sys),
            _ => true,
        }
}

/// Whether a guest tool's recipe is for this machine ([`crate::device_setup`]).
pub fn tool_belongs(sys: &dyn Sys, recipe: &str) -> bool {
    guest_tool(recipe)
        .zip(vm_host(sys))
        .is_some_and(|(t, h)| belongs(sys, t, h))
}

/// The guest tools for this machine's hypervisor, on Linux.
pub fn tools_here(sys: &dyn Sys) -> Vec<&'static GuestTool> {
    let Some(h) = vm_host(sys) else {
        return vec![];
    };
    GUEST_TOOLS.iter().filter(|t| belongs(sys, t, h)).collect()
}

/// The tool's service under the name it has on this distribution.
pub fn unit_of(sys: &dyn Sys, t: &GuestTool) -> Option<&'static str> {
    t.units
        .iter()
        .copied()
        .find(|u| !matches!(unit_state(sys, u).as_str(), "" | "not-found"))
}

/// `systemctl is-enabled`: `enabled`, `disabled`, `static`, `masked`…; empty when there is none.
pub fn unit_state(sys: &dyn Sys, unit: &str) -> String {
    sys.run("systemctl", &["is-enabled", unit])
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default()
}

pub fn unit_active(sys: &dyn Sys, unit: &str) -> bool {
    sys.run("systemctl", &["is-active", unit])
        .is_ok_and(|o| o.stdout.trim() == "active")
}

/// Whether the host offers the QEMU guest agent's channel.
pub fn agent_channel(sys: &dyn Sys) -> bool {
    sys.path_exists(Path::new(AGENT_CHANNEL))
}

/// The serial ports that really exist; `None` when that can't be read.
pub fn serial_ports(sys: &dyn Sys) -> Option<Vec<String>> {
    match sys.platform() {
        Platform::Windows => Some(
            (0..8)
                .filter_map(|n| {
                    match sys.reg_get(
                        r"HKLM\HARDWARE\DEVICEMAP\SERIALCOMM",
                        &format!(r"\Device\Serial{n}"),
                    ) {
                        Ok(Some(RegValue::String(s))) => Some(s.trim().to_string()),
                        _ => None,
                    }
                })
                .collect(),
        ),
        Platform::Linux => {
            // The kernel makes ttyS0 to ttyS3 whether or not there is a port behind them.
            let mut out: Vec<String> = text(sys, "/proc/tty/driver/serial")
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.split_once(": uart:"))
                .filter(|(_, rest)| !rest.starts_with("unknown"))
                .filter_map(|(n, _)| n.trim().parse::<u8>().ok())
                .map(|n| format!("ttyS{n}"))
                .collect();
            out.extend(
                (0..4)
                    .map(|n| format!("ttyAMA{n}"))
                    .filter(|t| sys.path_exists(Path::new(&format!("/sys/class/tty/{t}")))),
            );
            Some(out)
        }
        _ => None,
    }
}

/// Whether the running kernel writes to a serial console (Linux).
pub fn serial_console_active(sys: &dyn Sys) -> Option<bool> {
    (sys.platform() == Platform::Linux).then(|| {
        text(sys, "/proc/cmdline")
            .unwrap_or_default()
            .split_whitespace()
            .any(|a| a.starts_with("console=ttyS") || a.starts_with("console=ttyAMA"))
    })
}

fn guest_tools(sys: &dyn Sys, host: Host) -> Vec<Tool> {
    if sys.platform() == Platform::Windows {
        return WINDOWS_TOOLS
            .iter()
            .filter(|(h, _, _)| *h == host)
            .filter_map(|(_, svc, name)| {
                let s = sys.svc_query(svc).ok().flatten()?;
                Some(Tool {
                    name: (*name).into(),
                    running: Some(s.state == "running"),
                })
            })
            .collect();
    }
    tools_here(sys)
        .into_iter()
        .filter(|t| device_setup::installed_here(sys, t.recipe))
        .map(|t| Tool {
            name: t.title.into(),
            running: (!t.units.is_empty())
                .then(|| unit_of(sys, t).is_some_and(|u| unit_active(sys, u))),
        })
        .collect()
}

/// Inventory section `virtualization`.
pub fn report(sys: &dyn Sys) -> Report {
    let (kind, platform) = detect(sys);
    let vm = kind == Kind::Vm;
    let host = platform.unwrap_or_default();
    let kvm = vm && host == Host::Kvm;
    let outside = kind != Kind::Container;
    Report {
        kind,
        platform,
        product: (kvm && dmi(sys).proxmox()).then(|| "Proxmox VE".into()),
        guest_tools: (vm && sys.platform() != Platform::Freebsd).then(|| guest_tools(sys, host)),
        agent_channel: (kvm && sys.platform() == Platform::Linux).then(|| agent_channel(sys)),
        serial_ports: outside.then(|| serial_ports(sys)).flatten(),
        serial_console: outside.then(|| serial_console_active(sys)).flatten(),
    }
}

/// Why `windows.vm_guest_app@1` doesn't install its app on a machine run by `host`; `None` where
/// it does.
pub fn not_for_this_machine(host: Option<Host>, value: &Value) -> Option<String> {
    let list = environments(value);
    match host {
        None => Some("not a virtual machine: nothing to install".into()),
        Some(h) if list.contains(&h) => None,
        Some(h) => Some(format!(
            "this virtual machine runs on {}, the app is for {}",
            h.title(),
            list.iter()
                .map(|h| h.title())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// [`not_for_this_machine`] on this device, for the content cache: nothing is downloaded that
/// will never be installed. Read once: moving a machine to another hypervisor restarts it.
pub fn fits_here(setting_type: &str, value: &Value) -> bool {
    static HOST: std::sync::OnceLock<Option<Host>> = std::sync::OnceLock::new();
    if setting_type != mdm_core::virtualization::APP_SETTING {
        return true;
    }
    let host = HOST.get_or_init(|| vm_host(&crate::sys::OsSys::new()));
    not_for_this_machine(*host, value).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use serde_json::json;

    fn linux(vendor: &str, product: &str) -> FakeSys {
        let s = FakeSys::new(Platform::Linux);
        s.put("/sys/class/dmi/id/sys_vendor", &format!("{vendor}\n"));
        s.put("/sys/class/dmi/id/product_name", &format!("{product}\n"));
        s
    }

    #[test]
    fn a_proxmox_machine_with_its_agent_and_serial_port() {
        let s = linux("QEMU", "Standard PC (i440FX + PIIX, 1996)");
        s.put(
            "/sys/class/dmi/id/bios_vendor",
            "Proxmox distribution of EDK II\n",
        );
        s.put("/usr/sbin/qemu-ga", "");
        s.put(AGENT_CHANNEL, "");
        s.put(
            "/proc/tty/driver/serial",
            "serinfo:1.0 driver revision:\n\
             0: uart:16550A port:000003F8 irq:4 tx:0 rx:0\n\
             1: uart:unknown port:000002F8 irq:3\n",
        );
        s.put("/proc/cmdline", "root=/dev/sda1 ro console=ttyS0,115200n8");
        s.answer(
            "systemctl is-enabled qemu-guest-agent.service",
            0,
            "static\n",
        );
        s.answer(
            "systemctl is-active qemu-guest-agent.service",
            0,
            "active\n",
        );
        let r = report(&s);
        assert_eq!((r.kind, r.platform), (Kind::Vm, Some(Host::Kvm)));
        assert_eq!(r.product.as_deref(), Some("Proxmox VE"));
        assert_eq!(r.agent_channel, Some(true));
        assert_eq!(r.serial_ports, Some(vec!["ttyS0".into()]));
        assert_eq!(r.serial_console, Some(true));
        let t = r.guest_tools.unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].running, Some(true));
    }

    #[test]
    fn containers_win_over_the_host_they_run_on() {
        // An LXC container sees the firmware of the machine below it.
        let s = linux("Dell Inc.", "PowerEdge R650");
        s.answer("systemd-detect-virt --container", 0, "lxc\n");
        s.answer("systemd-detect-virt --vm", 0, "kvm\n");
        let r = report(&s);
        assert_eq!((r.kind, r.platform), (Kind::Container, Some(Host::Lxc)));
        assert_eq!((r.guest_tools, r.serial_ports), (None, None));

        // Without systemd.
        let s = FakeSys::new(Platform::Linux);
        s.put("/proc/1/environ", "PATH=/bin\0container=lxc\0TERM=linux\0");
        assert_eq!(detect(&s), (Kind::Container, Some(Host::Lxc)));
    }

    #[test]
    fn physical_and_unnamed_machines() {
        let s = linux("LENOVO", "20XW");
        s.answer("systemd-detect-virt", 1, "none\n");
        assert_eq!(detect(&s), (Kind::Physical, None));
        assert!(tools_here(&s).is_empty());
        // Another maker's strings on a virtual machine: the processor still tells.
        let s = linux("Dell Inc.", "OptiPlex");
        s.answer("systemd-detect-virt --container", 1, "none\n");
        s.answer("systemd-detect-virt --vm", 0, "vmware\n");
        assert_eq!(detect(&s), (Kind::Vm, Some(Host::Vmware)));
    }

    #[test]
    fn each_distribution_gets_its_own_tools() {
        let names = |s: &FakeSys| {
            let all: Vec<_> = tools_here(s).iter().map(|t| t.recipe).collect();
            all.join(" ")
        };
        let s = linux("VMware, Inc.", "VMware20,1");
        assert_eq!(names(&s), "open-vm-tools");
        s.put("/usr/share/wayland-sessions/gnome.desktop", "");
        assert_eq!(names(&s), "open-vm-tools open-vm-tools-desktop");
        let s = linux("Microsoft Corporation", "Virtual Machine");
        s.put("/etc/os-release", "ID=debian\n");
        assert_eq!(names(&s), "hyperv-daemons");
        s.put("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n");
        assert_eq!(names(&s), "linux-cloud-tools");
        assert!(tool_belongs(&s, "linux-cloud-tools") && !tool_belongs(&s, "qemu-guest-agent"));
    }

    #[test]
    fn windows_reads_the_firmware_from_the_registry() {
        let s = FakeSys::new(Platform::Windows);
        assert_eq!(detect(&s), (Kind::Physical, None));
        let set = |key: &str, name: &str, v: &str| {
            s.reg_set(key, name, &RegValue::String(v.into())).unwrap();
        };
        set(BIOS_KEY, "SystemManufacturer", "VMware, Inc.");
        set(BIOS_KEY, "SystemProductName", "VMware20,1");
        set(
            r"HKLM\HARDWARE\DEVICEMAP\SERIALCOMM",
            r"\Device\Serial0",
            "COM1",
        );
        s.service("VMTools", "automatic", "running");
        let r = report(&s);
        assert_eq!(r.vm(), Some(Host::Vmware));
        assert_eq!(r.serial_ports, Some(vec!["COM1".into()]));
        assert_eq!(r.guest_tools.unwrap()[0].name, "VMware Tools");

        let app = json!({"environments": ["kvm"]});
        assert!(not_for_this_machine(Some(Host::Vmware), &app)
            .unwrap()
            .contains("runs on VMware, the app is for KVM"));
        assert!(not_for_this_machine(None, &app).is_some());
        assert!(not_for_this_machine(Some(Host::Kvm), &app).is_none());
    }
}
