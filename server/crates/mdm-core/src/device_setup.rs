// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Automatic setup of what a setting needs on the device (`mdm.device_setup@1`;
//! docs/contracts/v1.md §48, docs/design/dependency-checks-and-automatic-setup.md "Build spec,
//! step 2"). Security path: the agent installs packages by itself.
//!
//! A recipe is an entry of [`RECIPES`], in the agent's own code. A policy or a command can only
//! switch a recipe on by its ID: neither can name a package, a command or a file. The server uses
//! the same table for its wording and the readiness report.

use crate::directory_signin::Family;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Setting type without the major.
pub const SETTING_NAME: &str = "mdm.device_setup";
/// Inventory section; its presence is also how the server knows the agent can do this.
pub const SECTION: &str = "device_setup";

/// What the agent does about a missing dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Set it up by itself.
    Auto,
    /// Set it up once an admin approved it (command `device_setup`).
    Approve,
    /// Only report it. Also what a later, unknown mode means to this agent: never install.
    #[default]
    #[serde(other)]
    Report,
}

/// Whether a recipe that needs a restart may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Restart {
    /// The restart goes through `mdm.update_schedule@1` like any other.
    WhenAllowed,
    #[default]
    #[serde(other)]
    Never,
}

/// The value of `mdm.device_setup@1`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Setting {
    #[serde(default)]
    pub mode: Mode,
    /// Recipes that may run; empty = all. IDs this version doesn't know are ignored.
    #[serde(default)]
    pub recipes: Vec<String>,
    #[serde(default)]
    pub restart: Restart,
}

impl Setting {
    /// Whether the policy lets this recipe run (in mode `approve`: once approved).
    pub fn allows(&self, r: &Recipe) -> bool {
        self.mode != Mode::Report
            && (self.recipes.is_empty() || self.recipes.iter().any(|x| x == r.id))
            && (!r.restart || self.restart == Restart::WhenAllowed)
    }
}

/// What a device's policy says about setting things up. Every recipe follows exactly one setting:
/// a virtual machine's guest tools `linux.vm_guest_tools@1`, everything else
/// `mdm.device_setup@1`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rules {
    pub setup: Option<Setting>,
    pub guest_tools: Option<Setting>,
}

impl Rules {
    /// From settings given as (type without the major, value); the first of each type counts.
    pub fn of_settings<'a>(settings: impl IntoIterator<Item = (&'a str, &'a Value)>) -> Self {
        let mut r = Rules::default();
        for (name, v) in settings {
            if name == SETTING_NAME && r.setup.is_none() {
                r.setup = Some(serde_json::from_value(v.clone()).unwrap_or_default());
            } else if name == crate::virtualization::TOOLS_SETTING && r.guest_tools.is_none() {
                r.guest_tools = Some(guest_tools(v));
            }
        }
        r
    }
    /// The setting that decides about `r`.
    pub fn of(&self, r: &Recipe) -> Option<&Setting> {
        if r.serves.contains(&crate::virtualization::TOOLS_SETTING) {
            self.guest_tools.as_ref()
        } else {
            self.setup.as_ref()
        }
    }
    pub fn allows(&self, r: &Recipe) -> bool {
        self.of(r).is_some_and(|s| s.allows(r))
    }
}

/// The value of `linux.vm_guest_tools@1`: only a mode. Whoever adds the setting wants the tools
/// installed, so a missing mode is `auto`; an unknown one still installs nothing.
fn guest_tools(v: &Value) -> Setting {
    Setting {
        mode: match v.get("mode") {
            None | Some(Value::Null) => Mode::Auto,
            Some(m) => serde_json::from_value(m.clone()).unwrap_or_default(),
        },
        ..Setting::default()
    }
}

/// One dependency the agent can set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recipe {
    pub id: &'static str,
    /// Plain words for the console.
    pub title: &'static str,
    /// Setting types (without the major) that need it, on Linux.
    pub serves: &'static [&'static str],
    /// Present when one of these files exists.
    pub files: &'static [&'static str],
    pub debian: &'static [&'static str],
    pub rhel: &'static [&'static str],
    pub suse: &'static [&'static str],
    pub restart: bool,
    /// A service of the package that somebody else may have switched on: then the package is in
    /// use and the agent never removes it.
    pub unit: Option<&'static str>,
    /// Only for settings whose value has every one of these keys at these string values (empty:
    /// any value of a setting it serves).
    pub when: &'static [(&'static str, &'static str)],
    /// Debian family: packages named after the running kernel, given here without its release
    /// (`uname -r`), installed with the others where the distribution has one for that kernel,
    /// and again after a kernel update. Ubuntu's Hyper-V daemons run only with the tools of the
    /// kernel that runs (lab run on Hyper-V, 25 Dec 2026: `linux-cloud-tools-virtual` would follow
    /// the newest kernel, but brings that whole kernel with it).
    pub kernel: &'static [&'static str],
}

impl Recipe {
    /// The packages on this family; empty = the family has none, nothing can be installed.
    pub fn packages(&self, f: Family) -> &'static [&'static str] {
        match f {
            Family::Debian => self.debian,
            Family::Rhel => self.rhel,
            Family::Suse => self.suse,
            Family::Other => &[],
        }
    }
    /// Whether a value of a setting it serves needs it (its `when`).
    pub fn wanted_by(&self, value: &Value) -> bool {
        self.when
            .iter()
            .all(|(k, want)| value.get(*k).and_then(Value::as_str) == Some(*want))
    }
    /// Whether an installed package name is one of the recipe's, on any family.
    pub fn is_package(&self, name: &str) -> bool {
        [self.debian, self.rhel, self.suse]
            .iter()
            .any(|l| l.contains(&name))
    }
}

/// Every recipe of this version. NetworkManager, dracut and Plymouth are left out on purpose:
/// installing them can change a server's network or how it starts (owner, 12 Dec 2026).
pub const RECIPES: &[Recipe] = &[
    Recipe {
        id: "nftables",
        title: "nftables",
        serves: &["desktop.firewall"],
        files: &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"],
        debian: &["nftables"],
        rhel: &["nftables"],
        suse: &["nftables"],
        restart: false,
        unit: Some("nftables.service"),
        when: &[],
        kernel: &[],
    },
    Recipe {
        id: "systemd-cryptsetup",
        title: "systemd-cryptenroll",
        serves: &["mdm.disk_encryption"],
        files: &["/usr/bin/systemd-cryptenroll"],
        // Debian and Ubuntu releases that split it out; everywhere else it comes with systemd.
        debian: &["systemd-cryptsetup"],
        rhel: &[],
        suse: &[],
        restart: false,
        unit: None,
        when: &[],
        kernel: &[],
    },
    Recipe {
        id: "tpm2-tools",
        title: "tpm2-tools",
        serves: &["mdm.disk_encryption"],
        files: &["/usr/bin/tpm2"],
        debian: &["tpm2-tools"],
        rhel: &["tpm2-tools"],
        suse: &["tpm2.0-tools"],
        restart: false,
        unit: None,
        when: &[],
        kernel: &[],
    },
    // A virtual machine's guest tools (contract §49.3): they follow `linux.vm_guest_tools@1`
    // instead of this setting, and only where `virtualization::GUEST_TOOLS` says they belong.
    Recipe {
        id: "qemu-guest-agent",
        title: "QEMU guest agent",
        serves: &[crate::virtualization::TOOLS_SETTING],
        files: &["/usr/sbin/qemu-ga", "/usr/bin/qemu-ga"],
        debian: &["qemu-guest-agent"],
        rhel: &["qemu-guest-agent"],
        suse: &["qemu-guest-agent"],
        restart: false,
        unit: None,
        when: &[],
        kernel: &[],
    },
    Recipe {
        id: "open-vm-tools",
        title: "Open VM Tools",
        serves: &[crate::virtualization::TOOLS_SETTING],
        files: &["/usr/bin/vmtoolsd"],
        debian: &["open-vm-tools"],
        rhel: &["open-vm-tools"],
        suse: &["open-vm-tools"],
        restart: false,
        unit: None,
        when: &[],
        kernel: &[],
    },
    Recipe {
        id: "open-vm-tools-desktop",
        title: "Open VM Tools for the desktop",
        serves: &[crate::virtualization::TOOLS_SETTING],
        files: &["/usr/bin/vmware-user-suid-wrapper"],
        debian: &["open-vm-tools-desktop"],
        rhel: &["open-vm-tools-desktop"],
        suse: &["open-vm-tools-desktop"],
        restart: false,
        unit: None,
        when: &[],
        kernel: &[],
    },
    Recipe {
        id: "hyperv-daemons",
        title: "Hyper-V guest services",
        serves: &[crate::virtualization::TOOLS_SETTING],
        files: &[
            "/usr/sbin/hv_kvp_daemon",
            "/usr/sbin/hypervkvpd",
            "/usr/lib/hyper-v/bin/hv_kvp_daemon",
        ],
        debian: &["hyperv-daemons"],
        rhel: &["hypervkvpd", "hypervvssd", "hypervfcopyd"],
        suse: &["hyper-v"],
        restart: false,
        unit: None,
        when: &[],
        kernel: &[],
    },
    Recipe {
        id: "linux-cloud-tools",
        title: "Hyper-V guest services (Ubuntu)",
        serves: &[crate::virtualization::TOOLS_SETTING],
        files: &["/usr/sbin/hv_kvp_daemon"],
        debian: &["linux-cloud-tools-common"],
        rhel: &[],
        suse: &[],
        restart: false,
        unit: None,
        when: &[],
        kernel: &["linux-cloud-tools-"],
    },
    Recipe {
        id: "virtualbox-guest-utils",
        title: "VirtualBox Guest Additions",
        serves: &[crate::virtualization::TOOLS_SETTING],
        files: &["/usr/sbin/VBoxService"],
        debian: &["virtualbox-guest-utils"],
        rhel: &[],
        suse: &["virtualbox-guest-tools"],
        restart: false,
        unit: None,
        when: &[],
        kernel: &[],
    },
    // Holding an rpm driver package (a block) with dnf 4 needs its versionlock plugin; dnf 5 has
    // the command built in and zypper locks by itself, so either counts as present.
    Recipe {
        id: "dnf-versionlock",
        title: "dnf versionlock plugin",
        serves: &["desktop.driver_package"],
        files: &[
            "/etc/dnf/plugins/versionlock.conf",
            "/usr/bin/dnf5",
            "/usr/bin/zypper",
        ],
        debian: &[],
        rhel: &["python3-dnf-plugin-versionlock"],
        suse: &[],
        restart: false,
        unit: None,
        when: &[("format", "rpm"), ("action", "hold")],
        kernel: &[],
    },
];

pub fn recipe(id: &str) -> Option<&'static Recipe> {
    RECIPES.iter().find(|r| r.id == id)
}

/// Where a recipe stands on a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The dependency is there.
    Ready,
    /// It isn't, and the policy or the system doesn't let the agent set it up.
    Missing,
    WaitingApproval,
    /// Business hours or the user's activity hold it.
    WaitingTime,
    SettingUp,
    WaitingRestart,
    Failed,
    /// It would change nothing on this device (no TPM, no encrypted drive).
    NotNeeded,
    /// A state of a later version.
    #[default]
    #[serde(other)]
    Unknown,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Ready => "ready",
            State::Missing => "missing",
            State::WaitingApproval => "waiting_approval",
            State::WaitingTime => "waiting_time",
            State::SettingUp => "setting_up",
            State::WaitingRestart => "waiting_restart",
            State::Failed => "failed",
            State::NotNeeded => "not_needed",
            State::Unknown => "unknown",
        }
    }
}

/// One recipe in the inventory section.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecipeReport {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub state: State,
    /// Why it isn't ready, in the package manager's words where it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Since when it is in this state (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    /// The recipe's packages on this device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    /// The agent installed it, so it removes it once nothing needs it.
    #[serde(default)]
    pub installed_by_agent: bool,
}

/// Inventory section `device_setup`: every recipe the agent knows, also those no setting needs yet,
/// so the readiness report can tell before a policy is published.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SetupReport {
    #[serde(default)]
    pub recipes: Vec<RecipeReport>,
}

impl SetupReport {
    pub fn from_value(v: &Value) -> Self {
        serde_json::from_value(v.clone()).unwrap_or_default()
    }
    pub fn get(&self, id: &str) -> Option<&RecipeReport> {
        self.recipes.iter().find(|r| r.id == id)
    }
    /// Recipes this report says the agent installed and the earlier one didn't, for the audit log.
    pub fn newly_installed<'a>(&'a self, before: &SetupReport) -> Vec<&'a RecipeReport> {
        self.recipes
            .iter()
            .filter(|r| r.installed_by_agent)
            .filter(|r| !before.get(&r.id).is_some_and(|b| b.installed_by_agent))
            .collect()
    }
}

/// Parameters of the command `device_setup`: approve these recipes once.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Approval {
    #[serde(default)]
    pub recipes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn versionlock_is_wanted_only_by_rpm_holds() {
        let r = recipe("dnf-versionlock").unwrap();
        assert!(r.wanted_by(&json!({"format": "rpm", "action": "hold"})));
        assert!(!r.wanted_by(&json!({"format": "rpm", "action": "install"})));
        assert!(!r.wanted_by(&json!({"format": "deb", "action": "hold"})));
        assert!(
            !r.wanted_by(&json!({"format": "rpm"})),
            "install is the default"
        );
        assert!(recipe("nftables").unwrap().wanted_by(&json!({})));
    }

    #[test]
    fn defaults_and_unknown_values_never_install() {
        let s: Setting = serde_json::from_value(json!({})).unwrap();
        assert_eq!(s, Setting::default());
        assert!(RECIPES.iter().all(|r| !s.allows(r)));
        let s: Setting =
            serde_json::from_value(json!({"mode": "later", "restart": "soon", "x": 1})).unwrap();
        assert_eq!((s.mode, s.restart), (Mode::Report, Restart::Never));
    }

    #[test]
    fn a_policy_only_switches_recipes_on() {
        let nft = recipe("nftables").unwrap();
        let tpm = recipe("tpm2-tools").unwrap();
        let all = Setting {
            mode: Mode::Auto,
            ..Setting::default()
        };
        assert!(all.allows(nft) && all.allows(tpm));
        let one = Setting {
            mode: Mode::Approve,
            recipes: vec!["nftables".into(), "rm -rf /".into()],
            ..Setting::default()
        };
        assert!(one.allows(nft) && !one.allows(tpm));
        let restarts = Recipe {
            restart: true,
            ..*nft
        };
        assert!(!all.allows(&restarts));
        assert!(Setting {
            restart: Restart::WhenAllowed,
            ..all
        }
        .allows(&restarts));
    }

    #[test]
    fn guest_tools_follow_their_own_setting() {
        let nft = recipe("nftables").unwrap();
        let ga = recipe("qemu-guest-agent").unwrap();
        let (auto, none) = (json!({"mode": "auto"}), json!({}));
        let r = Rules::of_settings([("mdm.device_setup", &auto)]);
        assert!(r.allows(nft) && !r.allows(ga));
        let r = Rules::of_settings([("linux.vm_guest_tools", &none)]);
        assert!(!r.allows(nft) && r.allows(ga));
        let later = json!({"mode": "later"});
        assert!(!Rules::of_settings([("linux.vm_guest_tools", &later)]).allows(ga));
        assert!(!Rules::default().allows(ga));
    }

    #[test]
    fn recipes_are_plain_package_names() {
        for r in RECIPES {
            assert!(!r.serves.is_empty() && !r.files.is_empty(), "{}", r.id);
            for p in r.debian.iter().chain(r.rhel).chain(r.suse) {
                assert!(
                    p.starts_with(|c: char| c.is_ascii_lowercase())
                        && p.chars().all(|c| c.is_ascii_lowercase()
                            || c.is_ascii_digit()
                            || "-.+".contains(c)),
                    "{p}"
                );
            }
        }
        let mut ids: Vec<_> = RECIPES.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), RECIPES.len());
    }

    #[test]
    fn reports_read_later_states_and_name_what_is_new() {
        let r = SetupReport::from_value(&json!({"recipes": [
            {"id": "nftables", "state": "ready", "installed_by_agent": true},
            {"id": "other", "state": "hibernating", "more": []}]}));
        assert_eq!(r.get("other").unwrap().state, State::Unknown);
        assert_eq!(r.newly_installed(&SetupReport::default()).len(), 1);
        assert!(r.newly_installed(&r).is_empty());
    }
}
