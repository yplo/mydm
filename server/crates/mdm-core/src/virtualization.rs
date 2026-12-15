// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a device runs on: a physical PC, a virtual machine or a container, and the guest tools its
//! hypervisor wants (docs/contracts/v1.md §49, docs/design/virtual-machine-guests.md). Pure rules;
//! the agent collects the facts. Names come from the firmware or the hypervisor, so they are only
//! ever compared with known words, never acted on otherwise.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Inventory section.
pub const SECTION: &str = "virtualization";
/// Linux: install the hypervisor's guest tools from the distribution (without the major).
pub const TOOLS_SETTING: &str = "linux.vm_guest_tools";
/// Windows: an app installed only on the listed hypervisors (without the major).
pub const APP_SETTING: &str = "windows.vm_guest_app";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Physical,
    Vm,
    Container,
    /// The agent couldn't tell, or a later version's value.
    #[default]
    #[serde(other)]
    Unknown,
}

/// The hypervisor or container engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Host {
    /// KVM and QEMU: Proxmox VE, libvirt, GNOME Boxes.
    Kvm,
    /// ESXi, vSphere, Workstation, Fusion: they look the same from inside.
    Vmware,
    /// Hyper-V and Azure.
    Hyperv,
    Virtualbox,
    Xen,
    Amazon,
    Google,
    Lxc,
    Docker,
    Podman,
    Wsl,
    #[default]
    #[serde(other)]
    Other,
}

impl Host {
    pub fn title(self) -> &'static str {
        match self {
            Host::Kvm => "KVM",
            Host::Vmware => "VMware",
            Host::Hyperv => "Hyper-V",
            Host::Virtualbox => "VirtualBox",
            Host::Xen => "Xen",
            Host::Amazon => "Amazon EC2",
            Host::Google => "Google Cloud",
            Host::Lxc => "LXC",
            Host::Docker => "Docker",
            Host::Podman => "Podman",
            Host::Wsl => "WSL",
            Host::Other => "another hypervisor",
        }
    }
}

/// One of the hypervisor's guest programs on the device.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Tool {
    #[serde(default)]
    pub name: String,
    /// Whether its service runs; absent = not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
}

/// Inventory section `virtualization`. An absent section or field means "not reported".
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Report {
    #[serde(default)]
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Host>,
    /// The product that runs the hypervisor, only where its firmware says so (`Proxmox VE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Guest tools found on the device; absent = not looked for (physical, container).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_tools: Option<Vec<Tool>>,
    /// KVM: whether the host offers the QEMU guest agent's channel (Proxmox: the VM's option
    /// "QEMU Guest Agent").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_channel: Option<bool>,
    /// Serial ports that really exist (`ttyS0`, `COM1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_ports: Option<Vec<String>>,
    /// The running system writes its start messages to a serial port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_console: Option<bool>,
}

impl Report {
    pub fn from_value(v: &Value) -> Self {
        serde_json::from_value(v.clone()).unwrap_or_default()
    }
    /// The hypervisor, when this is a virtual machine.
    pub fn vm(&self) -> Option<Host> {
        (self.kind == Kind::Vm).then(|| self.platform.unwrap_or_default())
    }
}

/// The firmware's own words (SMBIOS), as `/sys/class/dmi/id` or the Windows registry gives them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dmi {
    pub vendor: String,
    pub product: String,
    pub bios_vendor: String,
    pub bios_version: String,
}

impl Dmi {
    /// The hypervisor these strings name; `None` for a physical machine (or a virtual one whose
    /// administrator gave it another maker's strings).
    pub fn host(&self) -> Option<Host> {
        let has = |s: &str, w: &str| s.to_ascii_lowercase().contains(w);
        let any =
            |w: &str| has(&self.vendor, w) || has(&self.product, w) || has(&self.bios_vendor, w);
        if has(&self.vendor, "vmware") || has(&self.product, "vmware") {
            return Some(Host::Vmware);
        }
        if any("innotek") || has(&self.product, "virtualbox") {
            return Some(Host::Virtualbox);
        }
        if has(&self.vendor, "microsoft") && has(&self.product, "virtual machine") {
            return Some(Host::Hyperv);
        }
        // EC2's metal instances have the same maker, with the product `….metal`.
        if any("amazon ec2") {
            return (!has(&self.product, "metal")).then_some(Host::Amazon);
        }
        if has(&self.product, "google compute engine") {
            return Some(Host::Google);
        }
        if has(&self.vendor, "xen") || has(&self.product, "hvm domu") {
            return Some(Host::Xen);
        }
        if any("qemu") || has(&self.product, "kvm") || self.proxmox() {
            return Some(Host::Kvm);
        }
        if any("parallels") || any("bhyve") {
            return Some(Host::Other);
        }
        None
    }

    /// Proxmox VE's UEFI firmware names itself; its SeaBIOS doesn't.
    pub fn proxmox(&self) -> bool {
        [&self.bios_vendor, &self.bios_version, &self.vendor]
            .iter()
            .any(|s| s.to_ascii_lowercase().contains("proxmox"))
    }
}

/// What `systemd-detect-virt --container` or `--vm` printed. `None`: neither, or no answer.
pub fn from_systemd(word: &str) -> Option<(Kind, Host)> {
    Some(match word.trim() {
        "kvm" | "qemu" => (Kind::Vm, Host::Kvm),
        "amazon" => (Kind::Vm, Host::Amazon),
        "google" => (Kind::Vm, Host::Google),
        "vmware" => (Kind::Vm, Host::Vmware),
        "microsoft" => (Kind::Vm, Host::Hyperv),
        "oracle" => (Kind::Vm, Host::Virtualbox),
        "xen" => (Kind::Vm, Host::Xen),
        "lxc" | "lxc-libvirt" => (Kind::Container, Host::Lxc),
        "docker" => (Kind::Container, Host::Docker),
        "podman" => (Kind::Container, Host::Podman),
        "wsl" => (Kind::Container, Host::Wsl),
        "systemd-nspawn" | "openvz" | "rkt" | "proot" | "pouch" | "container-other" => {
            (Kind::Container, Host::Other)
        }
        "" | "none" => return None,
        _ => (Kind::Vm, Host::Other),
    })
}

/// FreeBSD's `sysctl -n kern.vm_guest`.
pub fn from_freebsd(word: &str) -> Option<Host> {
    Some(match word.trim() {
        "" | "none" => return None,
        "kvm" => Host::Kvm,
        "vmware" => Host::Vmware,
        "hv" => Host::Hyperv,
        "vbox" => Host::Virtualbox,
        "xen" => Host::Xen,
        _ => Host::Other,
    })
}

/// The hypervisor signatures of the CPUID leaves from 0x40000000. `Microsoft Hv` alone says
/// nothing: Windows on a physical PC shows it too once Hyper-V or memory integrity is on, and a
/// KVM guest shows it before KVM's own.
pub fn from_cpuid(signatures: &[String]) -> Option<Host> {
    signatures.iter().find_map(|s| {
        Some(match s.trim_end_matches('\0').trim() {
            "KVMKVMKVM" | "TCGTCGTCGTCG" => Host::Kvm,
            "VMwareVMware" => Host::Vmware,
            "VBoxVBoxVBox" => Host::Virtualbox,
            "XenVMMXenVMM" => Host::Xen,
            _ => return None,
        })
    })
}

/// What `linux.vm_guest_tools@1` needs on one hypervisor: an entry of
/// [`crate::device_setup::RECIPES`] and the services it must have running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestTool {
    pub recipe: &'static str,
    pub title: &'static str,
    pub host: Host,
    /// The service by its name in each family; the one that exists counts. Empty: no service.
    pub units: &'static [&'static str],
    /// Only where somebody can sign in to a graphical desktop.
    pub desktop: bool,
}

pub const GUEST_TOOLS: &[GuestTool] = &[
    GuestTool {
        recipe: "qemu-guest-agent",
        title: "QEMU guest agent",
        host: Host::Kvm,
        units: &["qemu-guest-agent.service"],
        desktop: false,
    },
    GuestTool {
        recipe: "open-vm-tools",
        title: "Open VM Tools",
        host: Host::Vmware,
        units: &["open-vm-tools.service", "vmtoolsd.service"],
        desktop: false,
    },
    GuestTool {
        recipe: "open-vm-tools-desktop",
        title: "Open VM Tools for the desktop",
        host: Host::Vmware,
        units: &[],
        desktop: true,
    },
    GuestTool {
        recipe: "hyperv-daemons",
        title: "Hyper-V guest services",
        host: Host::Hyperv,
        units: &[
            "hv-kvp-daemon.service",
            "hypervkvpd.service",
            "hv_kvp_daemon.service",
        ],
        desktop: false,
    },
    GuestTool {
        recipe: "linux-cloud-tools",
        title: "Hyper-V guest services (Ubuntu)",
        host: Host::Hyperv,
        units: &["hv-kvp-daemon.service"],
        desktop: false,
    },
    GuestTool {
        recipe: "virtualbox-guest-utils",
        title: "VirtualBox Guest Additions",
        host: Host::Virtualbox,
        units: &[
            "virtualbox-guest-utils.service",
            "vboxadd-service.service",
            "vboxservice.service",
        ],
        desktop: false,
    },
];

pub fn guest_tool(recipe: &str) -> Option<&'static GuestTool> {
    GUEST_TOOLS.iter().find(|t| t.recipe == recipe)
}

/// The hypervisors `windows.vm_guest_app@1` installs on (`environments`). Unknown names become
/// `Other`, which never counts as a match.
pub fn environments(value: &Value) -> Vec<Host> {
    value["environments"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|v| serde_json::from_value(v.clone()).unwrap_or_default())
        .filter(|h| *h != Host::Other)
        .collect()
}

/// Where a package of a known name belongs, for the console's "virtual machines only".
pub fn suggested_environment(package: &str) -> Option<Host> {
    let p = package.to_ascii_lowercase();
    if ["virtio", "qemu-guest", "qemu guest"]
        .iter()
        .any(|w| p.contains(w))
    {
        Some(Host::Kvm)
    } else if p.contains("vmware-tools") || p.contains("vmware tools") {
        Some(Host::Vmware)
    } else if p.contains("virtualbox-guest") || p.contains("virtualbox guest") {
        Some(Host::Virtualbox)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_setup::recipe;
    use serde_json::json;

    fn dmi(vendor: &str, product: &str, bios: &str) -> Dmi {
        Dmi {
            vendor: vendor.into(),
            product: product.into(),
            bios_vendor: bios.into(),
            bios_version: String::new(),
        }
    }

    #[test]
    fn firmware_names_the_hypervisor() {
        for (d, want) in [
            (
                dmi("QEMU", "Standard PC (Q35 + ICH9, 2009)", "SeaBIOS"),
                Some(Host::Kvm),
            ),
            (dmi("Red Hat", "KVM", "SeaBIOS"), Some(Host::Kvm)),
            (
                dmi("VMware, Inc.", "VMware20,1", "VMware, Inc."),
                Some(Host::Vmware),
            ),
            (
                dmi(
                    "Microsoft Corporation",
                    "Virtual Machine",
                    "Microsoft Corporation",
                ),
                Some(Host::Hyperv),
            ),
            (
                dmi("Microsoft Corporation", "Surface Pro 9", "Microsoft"),
                None,
            ),
            (
                dmi("innotek GmbH", "VirtualBox", "innotek GmbH"),
                Some(Host::Virtualbox),
            ),
            (dmi("Xen", "HVM domU", "Xen"), Some(Host::Xen)),
            (
                dmi("Amazon EC2", "t3.micro", "Amazon EC2"),
                Some(Host::Amazon),
            ),
            (dmi("Amazon EC2", "m5.metal", "Amazon EC2"), None),
            (
                dmi("Google", "Google Compute Engine", "Google"),
                Some(Host::Google),
            ),
            (dmi("Dell Inc.", "OptiPlex 7010", "Dell Inc."), None),
            (Dmi::default(), None),
        ] {
            assert_eq!(d.host(), want, "{d:?}");
        }
        // Proxmox: UEFI says so, also where the maker was changed.
        let p = dmi("Dell Inc.", "x", "Proxmox distribution of EDK II");
        assert!(p.proxmox() && p.host() == Some(Host::Kvm));
        assert!(!dmi("QEMU", "Standard PC", "SeaBIOS").proxmox());
    }

    #[test]
    fn words_of_systemd_freebsd_and_the_processor() {
        assert_eq!(from_systemd("kvm\n"), Some((Kind::Vm, Host::Kvm)));
        assert_eq!(from_systemd("lxc"), Some((Kind::Container, Host::Lxc)));
        assert_eq!(from_systemd("none"), None);
        assert_eq!(from_systemd("newcomer"), Some((Kind::Vm, Host::Other)));
        assert_eq!(from_freebsd("hv"), Some(Host::Hyperv));
        assert_eq!(from_freebsd("none"), None);
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // A Windows guest on Proxmox shows Hyper-V's signature first, then KVM's.
        assert_eq!(
            from_cpuid(&s(&["Microsoft Hv", "KVMKVMKVM\0\0\0"])),
            Some(Host::Kvm)
        );
        assert_eq!(from_cpuid(&s(&["Microsoft Hv"])), None);
    }

    #[test]
    fn every_guest_tool_has_its_recipe_and_back() {
        for t in GUEST_TOOLS {
            let r = recipe(t.recipe).unwrap_or_else(|| panic!("{}", t.recipe));
            assert_eq!(r.serves, &[TOOLS_SETTING]);
        }
        for r in crate::device_setup::RECIPES {
            assert_eq!(
                r.serves.contains(&TOOLS_SETTING),
                guest_tool(r.id).is_some(),
                "{}",
                r.id
            );
        }
    }

    #[test]
    fn reports_and_environments_read_later_values() {
        let r = Report::from_value(&json!({"kind": "microvm", "platform": "new", "more": 1}));
        assert_eq!((r.kind, r.platform), (Kind::Unknown, Some(Host::Other)));
        assert_eq!(r.vm(), None);
        let e = environments(&json!({"environments": ["kvm", "new", 3]}));
        assert_eq!(e, vec![Host::Kvm]);
        assert!(environments(&json!({})).is_empty());
        assert_eq!(suggested_environment("RedHat.VirtIO"), Some(Host::Kvm));
        assert_eq!(suggested_environment("vmware-tools"), Some(Host::Vmware));
        assert_eq!(suggested_environment("vmware-workstation"), None);
    }
}
