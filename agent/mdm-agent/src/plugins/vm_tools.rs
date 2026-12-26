// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `linux.vm_guest_tools@1`: the hypervisor's guest tools on a virtual machine
//! (docs/contracts/v1.md §49.3, docs/design/virtual-machine-guests.md). The packages are recipes of
//! the automatic setup ([`crate::device_setup`]), installed and removed there; this plugin makes
//! sure their services run and says what is still open. On a physical machine or in a container
//! there is nothing to do.

use super::{Applied, Plugin};
use crate::device_setup;
use crate::sys::Sys;
use crate::virtualization::{agent_channel, detect, tools_here, unit_active, unit_of, unit_state};
use mdm_core::device_setup::State;
use mdm_core::policy::SettingState;
use mdm_core::virtualization::{Host, Kind, TOOLS_SETTING};
use mdm_core::Platform;
use serde_json::{json, Value};

pub struct VmGuestTools;

const NO_CHANNEL: &str = "the host doesn't offer the QEMU guest agent's channel: in Proxmox VE \
    turn on the machine's option QEMU Guest Agent, then shut it down and start it again";

/// The services the agent enabled, kept for undo.
fn enabled(record: Option<&Value>) -> Vec<String> {
    record
        .and_then(|r| r["enabled"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

fn result(state: SettingState, detail: String, ours: &[String]) -> Applied {
    Applied {
        state,
        detail: Some(detail).filter(|d| !d.is_empty()),
        record: Some(json!({ "enabled": ours })),
    }
}

impl Plugin for VmGuestTools {
    fn name(&self) -> &'static str {
        TOOLS_SETTING
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let mut ours = enabled(prev);
        let (kind, host) = detect(sys);
        let host = host.unwrap_or_default();
        let nothing = match kind {
            Kind::Vm => None,
            Kind::Container => Some(format!(
                "a container ({}): it needs no guest tools",
                host.title()
            )),
            _ => Some("not a virtual machine: nothing to install".to_string()),
        };
        if let Some(d) = nothing {
            return result(SettingState::Compliant, d, &ours);
        }
        let tools = tools_here(sys);
        if tools.is_empty() {
            let d = format!("MyDM knows no guest tools for {}", host.title());
            return result(SettingState::Compliant, d, &ours);
        }
        // An unknown mode counts as `report`, as in the automatic setup.
        let acts = match &value["mode"] {
            Value::Null => true,
            m => matches!(m.as_str(), Some("auto" | "approve")),
        };
        let mut notes = vec![];
        let mut state = SettingState::Compliant;
        for o in device_setup::open_of(TOOLS_SETTING) {
            if o.state == State::Failed {
                state = SettingState::Failed;
            } else if acts && state != SettingState::Failed {
                // No package for this distribution, or a system that is an image.
                state = SettingState::Unsupported;
            }
            notes.push(o.detail);
        }
        let mut udev_done = false;
        for t in &tools {
            if t.units.is_empty() || !device_setup::installed_here(sys, t.recipe) {
                continue;
            }
            // Without the channel the service can't run, whatever the agent does here.
            if t.host == Host::Kvm && !agent_channel(sys) {
                notes.push(NO_CHANNEL.into());
                continue;
            }
            let Some(unit) = unit_of(sys, t) else {
                continue;
            };
            if unit_active(sys, unit) {
                continue;
            }
            if !acts {
                notes.push(format!("{} is installed but not running", t.title));
                continue;
            }
            // The Hyper-V daemons are bound to their vmbus devices, which systemd only sees once
            // udev has gone over them with the rules the package just brought; until then the
            // start fails with "a dependency job failed" (lab run on Hyper-V, 25 Dec 2026).
            if t.host == Host::Hyperv && !udev_done {
                udev_done = true;
                let _ = sys.run(
                    "udevadm",
                    &["trigger", "--action=add", "--subsystem-match=misc"],
                );
                let _ = sys.run("udevadm", &["settle", "--timeout=30"]);
            }
            let disabled = unit_state(sys, unit) == "disabled";
            let o = if disabled {
                if !ours.iter().any(|u| u == unit) {
                    ours.push(unit.into());
                }
                sys.run("systemctl", &["enable", "--now", unit])
            } else {
                sys.run("systemctl", &["start", unit])
            };
            if unit_active(sys, unit) {
                if state == SettingState::Compliant {
                    state = SettingState::Applied;
                }
            } else {
                state = SettingState::Failed;
                let why = o.map_or_else(|e| e.to_string(), |o| o.text());
                notes.push(format!("{} doesn't start: {}", t.title, why.trim()));
            }
        }
        result(state, notes.join("; "), &ours)
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        for u in enabled(Some(record)) {
            if unit_state(sys, &u) != "enabled" {
                continue;
            }
            let o = sys
                .run("systemctl", &["disable", "--now", &u])
                .map_err(|e| e.to_string())?;
            if !o.ok() {
                return Err(format!("{u}: {}", o.text()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const UNIT: &str = "qemu-guest-agent.service";

    fn proxmox() -> FakeSys {
        let s = FakeSys::new(Platform::Linux);
        s.put("/sys/class/dmi/id/sys_vendor", "QEMU");
        s.put(
            "/sys/class/dmi/id/product_name",
            "Standard PC (Q35 + ICH9, 2009)",
        );
        s.put("/usr/bin/qemu-ga", "");
        s
    }

    #[test]
    fn starts_a_disabled_service_and_puts_it_back() {
        let s = proxmox();
        s.put("/dev/virtio-ports/org.qemu.guest_agent.0", "");
        s.answer(&format!("systemctl is-enabled {UNIT}"), 1, "disabled\n");
        s.answer(&format!("systemctl is-active {UNIT}"), 3, "inactive\n");
        s.on(&format!("systemctl enable --now {UNIT}"), |s| {
            s.answer(&format!("systemctl is-enabled {UNIT}"), 0, "enabled\n");
            s.answer(&format!("systemctl is-active {UNIT}"), 0, "active\n");
        });
        let a = VmGuestTools.apply(&s, "x", &json!({}), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let rec = a.record.unwrap();
        assert_eq!(rec, json!({"enabled": [UNIT]}));
        let a = VmGuestTools.apply(&s, "x", &json!({}), Some(&rec));
        assert_eq!(a.state, SettingState::Compliant);
        VmGuestTools.remove(&s, &rec).unwrap();
        assert!(s.ran().contains(&format!("systemctl disable --now {UNIT}")));
    }

    #[test]
    fn says_what_the_host_has_to_do() {
        let s = proxmox();
        let a = VmGuestTools.apply(&s, "x", &json!({}), None);
        assert_eq!(a.state, SettingState::Compliant);
        assert!(a.detail.unwrap().contains("QEMU Guest Agent"));
        assert!(!s.ran().iter().any(|c| c.contains("start")));
    }

    #[test]
    fn nothing_on_physical_machines_containers_and_in_report_mode() {
        let s = FakeSys::new(Platform::Linux);
        s.put("/sys/class/dmi/id/sys_vendor", "Dell Inc.");
        let a = VmGuestTools.apply(&s, "x", &json!({}), None);
        assert!(a.detail.unwrap().contains("not a virtual machine"));
        s.answer("systemd-detect-virt --container", 0, "lxc\n");
        let a = VmGuestTools.apply(&s, "x", &json!({}), None);
        assert_eq!(a.state, SettingState::Compliant);
        assert!(a.detail.unwrap().contains("LXC"));

        let s = proxmox();
        s.put("/dev/virtio-ports/org.qemu.guest_agent.0", "");
        s.answer(&format!("systemctl is-enabled {UNIT}"), 1, "disabled\n");
        let a = VmGuestTools.apply(&s, "x", &json!({"mode": "report"}), None);
        assert_eq!(a.state, SettingState::Compliant);
        assert!(a.detail.unwrap().contains("not running"));
        assert!(!s.ran().iter().any(|c| c.contains("enable --now")));
    }

    #[test]
    fn hyper_v_daemons_start_once_udev_has_seen_their_devices() {
        let s = FakeSys::new(Platform::Linux);
        s.put("/sys/class/dmi/id/sys_vendor", "Microsoft Corporation");
        s.put("/sys/class/dmi/id/product_name", "Virtual Machine");
        s.put(
            "/etc/os-release",
            "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n",
        );
        s.put("/usr/sbin/hypervkvpd", "");
        let unit = "hypervkvpd.service";
        s.answer(&format!("systemctl is-enabled {unit}"), 0, "static\n");
        s.answer(&format!("systemctl is-active {unit}"), 3, "inactive\n");
        s.on(&format!("systemctl start {unit}"), move |s| {
            s.answer(&format!("systemctl is-active {unit}"), 0, "active\n");
        });
        let a = VmGuestTools.apply(&s, "x", &json!({}), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let ran = s.ran();
        let at = |c: &str| ran.iter().position(|x| x.starts_with(c));
        let (trigger, start) = (at("udevadm trigger"), at("systemctl start"));
        assert!(
            trigger.is_some() && trigger < at("udevadm settle") && at("udevadm settle") < start,
            "{ran:?}"
        );

        // On KVM the channel's device is systemd's own: udev isn't asked again.
        let k = proxmox();
        k.put("/dev/virtio-ports/org.qemu.guest_agent.0", "");
        k.answer(&format!("systemctl is-enabled {UNIT}"), 0, "enabled\n");
        k.answer(&format!("systemctl is-active {UNIT}"), 3, "inactive\n");
        VmGuestTools.apply(&k, "x", &json!({}), None);
        assert!(!k.ran().iter().any(|c| c.starts_with("udevadm")));
    }
}
