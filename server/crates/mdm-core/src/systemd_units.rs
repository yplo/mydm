// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Linux systemd units (docs/design/linux-systemd-units.md; docs/contracts/v1.md §52): the setting
//! `linux.systemd_unit@1` (one setting per unit, id = the unit's full name), the inventory section
//! `systemd_units` and the catalogue `schema/inventory/systemd-units.json`.
//!
//! Server and agent run the same checks: `mdm-api` refuses a setting that would turn off a critical
//! unit at publish ([`check_setting`]); the agent refuses it again for every name systemd knows the
//! unit by ([`agent_refusal`]), so an alias can't get around it.

use crate::services::{Catalog, CatalogEntry};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::OnceLock;

pub const SETTING_NAME: &str = "linux.systemd_unit";
pub const SETTING_TYPE: &str = "linux.systemd_unit@1";
/// Inventory section.
pub const SECTION: &str = "systemd_units";
/// At most this many units per device in the inventory.
pub const MAX_ITEMS: usize = 2000;
/// The setting's id is the unit's name, and ids have at most this many characters.
pub const MAX_NAME: usize = 128;
/// Unit types a setting may name. `.path` units start services too (`cups.path`).
pub const KINDS: &[&str] = &["service", "socket", "timer", "path"];

const STARTUPS: &[&str] = &["enabled", "disabled", "masked"];
const STATES: &[&str] = &["running", "stopped"];

/// The value of a `linux.systemd_unit@1` setting. Absent `startup` or `state` means "leave as it
/// is".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitSetting {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_apply: Option<bool>,
}

impl UnitSetting {
    pub fn parse(v: &Value) -> Result<Self, String> {
        serde_json::from_value(v.clone()).map_err(|e| e.to_string())
    }
    /// Turns the unit off (stops it or keeps it from starting at boot or at all).
    pub fn turns_off(&self) -> bool {
        matches!(self.startup.as_deref(), Some("disabled" | "masked"))
            || self.state.as_deref() == Some("stopped")
    }
    /// The sockets, timers and paths that start the unit are turned off with it.
    pub fn with_triggers(&self) -> bool {
        self.turns_off() && self.triggers.unwrap_or(true)
    }
    pub fn absent_ok(&self) -> bool {
        self.absent.as_deref() != Some("report")
    }
    pub fn safe_apply(&self) -> bool {
        self.safe_apply.unwrap_or(true)
    }
}

/// Why `name` can't be a setting's unit, if it can't: systemd's own characters (no path, no
/// pattern), one of [`KINDS`], and not a bare template (`getty@.service`).
pub fn name_problem(name: &str) -> Option<String> {
    if name.is_empty() || name.len() > MAX_NAME {
        return Some(format!("a unit name has 1-{MAX_NAME} characters"));
    }
    if name.starts_with(['-', '.'])
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ":-_.\\@".contains(c))
    {
        return Some(format!("`{name}` is not a systemd unit name"));
    }
    let Some((stem, kind)) = name.rsplit_once('.') else {
        return Some(format!(
            "`{name}` needs its ending, for example {name}.service"
        ));
    };
    if stem.is_empty() || !KINDS.contains(&kind) {
        return Some(format!(
            "`{name}`: only .service, .socket, .timer and .path units can be managed"
        ));
    }
    if stem.ends_with('@') {
        return Some(format!(
            "`{name}` is a template: name one instance, for example {stem}name.{kind}"
        ));
    }
    None
}

/// MyDM's own units: the agent, its provisioning and kiosk helpers.
pub fn is_ours(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("mydm-") || n.starts_with("mdm-agent")
}

/// What the catalogue says about a unit; an instance without an entry of its own takes its
/// template's (`systemd-cryptsetup@luks.service` -> `systemd-cryptsetup@.service`).
pub fn entry(name: &str) -> Option<&'static CatalogEntry> {
    let c = catalog();
    c.get(name).or_else(|| {
        let (stem, kind) = name.rsplit_once('.')?;
        let (template, _) = stem.split_once('@')?;
        c.get(&format!("{template}@.{kind}"))
    })
}

/// Server-side checks of one setting beyond its JSON Schema (contract §52.1). `Ok` carries
/// warnings an admin must confirm; `Err` a refusal.
pub fn check_setting(id: &str, value: &Value) -> Result<Vec<String>, String> {
    let s = UnitSetting::parse(value)?;
    if let Some(e) = name_problem(&s.name) {
        return Err(e);
    }
    if id != s.name {
        return Err(format!(
            "the setting id must be the unit's name (`{}`)",
            s.name
        ));
    }
    let one_of = |field: &str, v: &Option<String>, allowed: &[&str]| match v {
        Some(x) if !allowed.contains(&x.as_str()) => {
            Err(format!("{field} `{x}` is not one of {allowed:?}"))
        }
        _ => Ok(()),
    };
    one_of("startup", &s.startup, STARTUPS)?;
    one_of("state", &s.state, STATES)?;
    one_of("absent", &s.absent, &["ok", "report"])?;
    if s.startup.as_deref() == Some("masked") && s.state.as_deref() == Some("running") {
        return Err("a blocked unit can't be kept running".into());
    }
    if let Some(e) = refusal(&s, &s.name) {
        return Err(e);
    }
    let mut warnings = vec![];
    if let Some(e) = entry(&s.name).filter(|e| s.turns_off() && e.has("warn")) {
        warnings.push(format!(
            "turning off {} ({}): {}",
            s.name, e.display_name, e.what_breaks
        ));
    }
    Ok(warnings)
}

/// Why a unit known as `name` is left alone.
fn refusal(s: &UnitSetting, name: &str) -> Option<String> {
    if is_ours(name) {
        return Some(format!("{name} is MyDM's own unit and can't be managed"));
    }
    entry(name)
        .filter(|e| s.turns_off() && e.has("critical"))
        .map(|e| format!("{name} can't be turned off: {}", e.what_breaks))
}

/// Why the agent refuses the setting on this device, if it does. `names` is every name systemd
/// knows the unit by, and the units that would be turned off with it.
pub fn agent_refusal<'a>(
    s: &UnitSetting,
    names: impl IntoIterator<Item = &'a str>,
) -> Option<String> {
    names.into_iter().find_map(|n| refusal(s, n))
}

// ---------------------------------------------------------------------------------------------
// Inventory

/// One unit in the inventory section `systemd_units`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitItem {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// `simple`, `notify`, `oneshot`, `dbus`, … for services; `socket`, `timer`, `path`.
    #[serde(default, rename = "type")]
    pub kind: String,
    /// systemd's word: `enabled`, `disabled`, `masked`, `static`, `indirect`, `generated`, ….
    #[serde(default)]
    pub startup: String,
    /// `running`, `stopped`, `failed`, `oneshot` (runs and ends), `on_demand` (something else
    /// starts it when needed, so whether it runs right now says nothing).
    #[serde(default)]
    pub state: String,
    /// The account a service runs as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Sockets, timers and paths that start it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triggered_by: Vec<String>,
    /// `failed`, `writable_unit`, `writable_program`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitsSection {
    #[serde(default)]
    pub items: Vec<UnitItem>,
}

/// Read and bound a `systemd_units` section (unknown fields dropped, at most [`MAX_ITEMS`],
/// sorted by name so the hash only changes when a unit does).
pub fn parse(value: &Value) -> Result<UnitsSection, String> {
    let mut s: UnitsSection =
        serde_json::from_value(value.clone()).map_err(|e| format!("{SECTION}: {e}"))?;
    s.items
        .retain(|i| !i.name.is_empty() && i.name.len() <= 256);
    s.items.sort_by(|a, b| a.name.cmp(&b.name));
    s.items.dedup_by(|a, b| a.name == b.name);
    s.items.truncate(MAX_ITEMS);
    Ok(s)
}

// ---------------------------------------------------------------------------------------------
// Catalogue

pub const CATALOG_JSON: &str = include_str!("../../../../schema/inventory/systemd-units.json");

/// The embedded catalogue, in the shape of the Windows one.
pub fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| Catalog::parse(CATALOG_JSON).expect("schema/inventory/systemd-units.json"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn catalogue_loads_with_every_name_once() {
        let c = catalog();
        assert!(c.services.len() > 40);
        let mut names = std::collections::BTreeSet::new();
        for e in &c.services {
            assert!(!e.what_breaks.is_empty(), "{}", e.name);
            for n in std::iter::once(&e.name).chain(&e.also) {
                assert!(names.insert(n.to_ascii_lowercase()), "{n} appears twice");
                let instance = n.replace("@.", "@x.");
                assert_eq!(name_problem(&instance), None);
            }
            for f in &e.flags {
                assert!(["critical", "warn"].contains(&f.as_str()), "{f}");
            }
        }
        assert_eq!(entry("sshd.service"), entry("ssh.service"));
        assert!(entry("systemd-cryptsetup@luks\\x2d1.service")
            .unwrap()
            .has("critical"));
        assert!(entry("nothing-we-know.service").is_none());
    }

    #[test]
    fn names() {
        for ok in [
            "cups.service",
            "getty@tty1.service",
            "apt-daily.timer",
            "cups.path",
            "dbus-org.freedesktop.login1.service",
            "systemd-cryptsetup@luks\\x2d1.service",
        ] {
            assert_eq!(name_problem(ok), None, "{ok}");
        }
        for bad in [
            "",
            "cups",
            ".service",
            "getty@.service",
            "/etc/systemd/system/x.service",
            "*.service",
            "a b.service",
            "x.mount",
            "multi-user.target",
            "--now.service",
            "x.service\n",
        ] {
            assert!(name_problem(bad).is_some(), "{bad}");
        }
        assert!(name_problem(&format!("{}.service", "a".repeat(200))).is_some());
    }

    #[test]
    fn publish_checks() {
        let check = |v: Value| check_setting(v["name"].as_str().unwrap(), &v);
        assert_eq!(
            check(json!({"name": "avahi-daemon.service", "startup": "masked", "state": "stopped"})),
            Ok(vec![])
        );
        assert!(check_setting("cups", &json!({"name": "cups.service"})).is_err());
        assert!(check(json!({"name": "cups.service", "startup": "automatic"})).is_err());
        assert!(
            check(json!({"name": "cups.service", "startup": "masked", "state": "running"}))
                .is_err()
        );
        for critical in [
            "dbus.service",
            "dbus-broker.service",
            "systemd-logind.service",
            "dbus-org.freedesktop.login1.service",
            "getty@tty1.service",
            "systemd-udevd.service",
        ] {
            for off in [
                json!({"startup": "disabled"}),
                json!({"startup": "masked"}),
                json!({"state": "stopped"}),
            ] {
                let mut v = off;
                v["name"] = json!(critical);
                assert!(check(v.clone()).is_err(), "{v}");
            }
            assert!(check(json!({"name": critical, "state": "running"})).is_ok());
        }
        // Ours, whatever the setting asks for.
        assert!(check(json!({"name": "mydm-agent.service", "state": "running"})).is_err());
        let w = check(json!({"name": "sshd.service", "state": "stopped"})).unwrap();
        assert_eq!(w.len(), 1);
        assert_eq!(
            check(json!({"name": "sshd.service", "startup": "enabled"})),
            Ok(vec![])
        );
    }

    #[test]
    fn the_agent_checks_every_name() {
        let s = UnitSetting::parse(&json!({"name": "x.service", "state": "stopped"})).unwrap();
        assert!(agent_refusal(&s, ["x.service", "y.service"]).is_none());
        assert!(agent_refusal(&s, ["x.service", "dbus.socket"]).is_some());
        assert!(agent_refusal(&s, ["x.service", "mydm-agent.service"]).is_some());
    }

    #[test]
    fn section_is_bounded_and_tolerant() {
        let s = parse(
            &json!({"items": [{"name": "b.service", "new": 1}, {"name": "a.service"},
            {"name": "a.service"}, {"name": ""}], "more": true}),
        )
        .unwrap();
        let names: Vec<&str> = s.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["a.service", "b.service"]);
        assert!(parse(&json!({"items": 3})).is_err());
    }
}
