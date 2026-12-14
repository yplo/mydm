// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Declared requirements of setting types and the readiness of a device for them
//! (docs/design/dependency-checks-and-automatic-setup.md, "Build spec, step 1").
//!
//! A setting schema lists what it needs in `x-requires`; each requirement is checked on the
//! server (a named check the caller answers) or against the inventory the device last sent.
//! A device that doesn't report a fact is `not_reported`, never `blocked` (AGENTS.md rule 5).
//! Pure: no database, no HTTP, so step 2 can run the same checks on the agent.

use crate::device_setup;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Server checks a requirement may name; the API answers each (`mdm-api` `readiness.rs`).
pub const SERVER_CHECKS: &[&str] = &[
    "signing_keys",
    "vault_key",
    "kek",
    "content_store",
    "staging",
    "broker",
    "netboot",
    "identity_provider",
    "backups",
    "device_sso",
];

/// Where a requirement is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Where {
    Server,
    Device,
}

/// Whether a gap can be closed without an admin (step 2 carries `auto` out on the device).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Setup {
    #[default]
    None,
    Auto,
    Manual,
}

/// What a requirement looks at.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Check {
    /// A minimum OS version, keyed by platform (`windows`: build number, `android`: API level,
    /// `freebsd`) or Linux distribution id (`ubuntu`, `rhel`, `debian`…). Platforms and
    /// distributions not listed pass.
    OsMin { min: BTreeMap<String, String> },
    /// Windows editions, matched as words of the product name (`/os/version`, e.g.
    /// "Windows 11 Pro"): `refuse` blocks those, a non-empty `allow` blocks every other.
    Edition {
        #[serde(default)]
        allow: Vec<String>,
        #[serde(default)]
        refuse: Vec<String>,
    },
    /// A JSON pointer into the inventory, its first segment being the section: `equals` a
    /// value, one of `in`, `contains` (an array holding the value), or merely `present`.
    Fact {
        pointer: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        equals: Option<Value>,
        #[serde(default, rename = "in", skip_serializing_if = "Option::is_none")]
        one_of: Option<Vec<Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        contains: Option<Value>,
        #[serde(default)]
        present: bool,
    },
    /// Something the agent can set up by itself (`mdm_core::device_setup::RECIPES`), from the
    /// inventory section `device_setup`.
    Recipe { name: String },
    /// A named server check (`SERVER_CHECKS`).
    Server { name: String },
}

/// One declared requirement (`x-requires` item).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Requirement {
    pub id: String,
    pub title: String,
    #[serde(rename = "where")]
    pub place: Where,
    pub check: Check,
    /// Only on these platforms (empty = every platform the setting reaches).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub platforms: Vec<String>,
    /// Only for setting values matching every key here (an array: any of its values).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub fix: String,
    #[serde(default)]
    pub setup: Setup,
    #[serde(default)]
    pub restart: bool,
}

/// Readiness of one device (or the server) for one requirement or setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ready,
    /// Will be set up automatically.
    Setup,
    /// The device doesn't report what the requirement looks at.
    NotReported,
    Blocked,
    #[serde(other)]
    Unknown,
}

impl State {
    /// Rank for "the worst one wins": blocked, then not reported, then setup, then ready.
    fn rank(self) -> u8 {
        match self {
            State::Ready => 0,
            State::Setup => 1,
            State::NotReported | State::Unknown => 2,
            State::Blocked => 3,
        }
    }
    pub fn worst(self, other: State) -> State {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// The outcome of one requirement.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Outcome {
    pub id: String,
    pub title: String,
    pub state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fix: String,
    pub restart: bool,
    /// The recipe that closes the gap and its state on the device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipe_state: Option<device_setup::State>,
}

/// The facts of one device: its platform and inventory sections (section name -> data).
#[derive(Debug, Clone, Default)]
pub struct Device {
    pub platform: String,
    pub sections: BTreeMap<String, Value>,
    /// The automatic setup its policy allows (`mdm.device_setup@1`).
    pub setup: Option<device_setup::Setting>,
}

/// The requirements a schema declares; an error names what is malformed.
pub fn requirements(schema: &Value) -> Result<Vec<Requirement>, String> {
    let Some(list) = schema.get("x-requires") else {
        return Ok(vec![]);
    };
    let reqs: Vec<Requirement> =
        serde_json::from_value(list.clone()).map_err(|e| format!("x-requires: {e}"))?;
    for r in &reqs {
        if r.id.is_empty() || r.title.is_empty() {
            return Err("x-requires: every requirement needs an id and a title".into());
        }
        match (&r.check, r.place) {
            (Check::Server { name }, Where::Server) => {
                if !SERVER_CHECKS.contains(&name.as_str()) {
                    return Err(format!(
                        "x-requires {}: unknown server check `{name}`",
                        r.id
                    ));
                }
            }
            (Check::Server { .. }, Where::Device) | (_, Where::Server) => {
                return Err(format!(
                    "x-requires {}: server checks go with `where: server`, the rest with `device`",
                    r.id
                ))
            }
            (Check::Recipe { name }, _) if device_setup::recipe(name).is_none() => {
                return Err(format!("x-requires {}: unknown recipe `{name}`", r.id))
            }
            (Check::Fact { pointer, .. }, _) if !pointer.starts_with('/') => {
                return Err(format!("x-requires {}: pointer must start with /", r.id))
            }
            _ => {}
        }
    }
    let mut ids: Vec<&str> = reqs.iter().map(|r| r.id.as_str()).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return Err("x-requires: ids must be unique".into());
    }
    Ok(reqs)
}

/// The value with the schema's top-level defaults filled in, so `when` sees what the agent
/// will apply.
pub fn with_defaults(schema: &Value, value: &Value) -> Value {
    let mut v = value.clone();
    if let (Some(obj), Some(props)) = (v.as_object_mut(), schema["properties"].as_object()) {
        for (k, p) in props {
            if let Some(d) = p.get("default") {
                obj.entry(k.clone()).or_insert_with(|| d.clone());
            }
        }
    }
    v
}

/// Whether a requirement applies to this setting value (its `when`).
pub fn applies(req: &Requirement, value: &Value) -> bool {
    let Some(when) = &req.when else {
        return true;
    };
    when.iter().all(|(k, want)| {
        let have = value.get(k).unwrap_or(&Value::Null);
        match want {
            Value::Array(any) => any.contains(have),
            w => w == have,
        }
    })
}

/// Dotted version comparison by numbers (`22.04` < `24.04`, `10.0.19045` < `10.0.22631`).
/// `None` when either side has no number at all.
fn version_at_least(have: &str, min: &str) -> Option<bool> {
    let nums = |s: &str| -> Vec<u64> {
        s.split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.parse().ok())
            .collect()
    };
    let (h, m) = (nums(have), nums(min));
    if h.is_empty() || m.is_empty() {
        return None;
    }
    for i in 0..m.len().max(h.len()) {
        let (a, b) = (
            h.get(i).copied().unwrap_or(0),
            m.get(i).copied().unwrap_or(0),
        );
        if a != b {
            return Some(a > b);
        }
    }
    Some(true)
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

impl Device {
    /// The value at an inventory pointer whose first segment is the section.
    pub fn fact(&self, pointer: &str) -> Option<&Value> {
        let rest = pointer.strip_prefix('/')?;
        let (section, inner) = match rest.split_once('/') {
            Some((s, i)) => (s, format!("/{i}")),
            None => (rest, String::new()),
        };
        self.sections
            .get(section)?
            .pointer(&inner)
            .filter(|v| !v.is_null())
    }

    /// The OS version for `OsMin` and the key it is listed under.
    fn os_version(&self) -> Option<(String, String)> {
        match self.platform.as_str() {
            "windows" => {
                let build = self.fact("/mdm/os_build").and_then(scalar).or_else(|| {
                    // `10.0.22631` style versions carry the build as the third number.
                    self.fact("/os/os_version")
                        .and_then(Value::as_str)
                        .and_then(|v| v.split('.').nth(2).map(str::to_string))
                })?;
                Some(("windows".into(), build))
            }
            "android" => Some(("android".into(), self.fact("/os/sdk").and_then(scalar)?)),
            "linux" => Some((
                self.fact("/os/distribution")?
                    .as_str()?
                    .to_ascii_lowercase(),
                self.fact("/os/os_version").and_then(scalar)?,
            )),
            p => Some((p.to_string(), self.fact("/os/os_version").and_then(scalar)?)),
        }
    }
}

/// A recipe's state on a device, read as readiness. A gap the device's policy lets the agent close
/// is `setup`. Devices that don't send the section, or whose agent is older than the recipe, are
/// not reported (AGENTS.md rule 5).
fn check_recipe(name: &str, dev: &Device) -> (State, Option<String>, Option<device_setup::State>) {
    use device_setup::State as S;
    let Some(r) = device_setup::recipe(name) else {
        return (State::Unknown, None, None);
    };
    let Some(report) = dev.sections.get(device_setup::SECTION) else {
        return (State::NotReported, None, None);
    };
    let report = device_setup::SetupReport::from_value(report);
    let Some(x) = report.get(name) else {
        return (State::NotReported, None, None);
    };
    let allowed = dev.setup.as_ref().is_some_and(|s| s.allows(r));
    let state = match x.state {
        S::Ready | S::NotNeeded => State::Ready,
        S::Unknown => State::NotReported,
        // Under way on the device, whatever the policy says by now.
        S::SettingUp | S::WaitingRestart => State::Setup,
        S::Failed => State::Blocked,
        S::Missing | S::WaitingApproval | S::WaitingTime if allowed && !x.packages.is_empty() => {
            State::Setup
        }
        S::Missing | S::WaitingApproval | S::WaitingTime => State::Blocked,
    };
    let reason = (state != State::Ready).then(|| {
        x.detail
            .clone()
            .unwrap_or_else(|| format!("{} is not installed", r.title))
    });
    (state, reason, Some(x.state))
}

/// Check one device requirement against what the device last reported.
pub fn check_device(req: &Requirement, dev: &Device) -> Outcome {
    let mut recipe = None;
    let mut recipe_state = None;
    let (state, reason) = match &req.check {
        Check::Recipe { name } => {
            let (state, reason, rs) = check_recipe(name, dev);
            recipe = Some(name.clone());
            recipe_state = rs;
            (state, reason)
        }
        Check::OsMin { min } => {
            let key = match dev.platform.as_str() {
                "linux" => dev
                    .fact("/os/distribution")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase),
                p => Some(p.to_string()),
            };
            match key.as_ref().and_then(|k| min.get(k)) {
                None if key.is_none() => (State::NotReported, None),
                None => (State::Ready, None),
                Some(want) => match dev.os_version() {
                    None => (State::NotReported, None),
                    Some((_, have)) => match version_at_least(&have, want) {
                        Some(true) => (State::Ready, None),
                        Some(false) => (
                            State::Blocked,
                            Some(format!(
                                "needs version {want} or later; the device runs {have}"
                            )),
                        ),
                        None => (State::NotReported, None),
                    },
                },
            }
        }
        Check::Edition { allow, refuse } => {
            if dev.platform != "windows" {
                (State::Ready, None)
            } else {
                match dev.fact("/os/version").and_then(Value::as_str) {
                    None => (State::NotReported, None),
                    Some(name) => {
                        let words: Vec<String> = name
                            .split_whitespace()
                            .map(str::to_ascii_lowercase)
                            .collect();
                        let has = |e: &String| {
                            let e: Vec<String> =
                                e.split_whitespace().map(str::to_ascii_lowercase).collect();
                            !e.is_empty() && words.windows(e.len()).any(|w| w == e.as_slice())
                        };
                        if let Some(r) = refuse.iter().find(|e| has(e)) {
                            (
                                State::Blocked,
                                Some(format!("not available on {r} ({name})")),
                            )
                        } else if !allow.is_empty() && !allow.iter().any(has) {
                            (
                                State::Blocked,
                                Some(format!("needs {} ({name})", allow.join(" or "))),
                            )
                        } else {
                            (State::Ready, None)
                        }
                    }
                }
            }
        }
        Check::Fact {
            pointer,
            equals,
            one_of,
            contains,
            present,
        } => match dev.fact(pointer) {
            None => (State::NotReported, None),
            Some(v) => {
                let ok = equals.as_ref().is_none_or(|e| e == v)
                    && one_of.as_ref().is_none_or(|l| l.contains(v))
                    && contains
                        .as_ref()
                        .is_none_or(|c| v.as_array().is_some_and(|a| a.contains(c)))
                    && (!*present || !v.is_null());
                if ok {
                    (State::Ready, None)
                } else {
                    let shown = match v {
                        Value::Array(_) | Value::Object(_) => "something else".to_string(),
                        v => v.to_string(),
                    };
                    (State::Blocked, Some(format!("the device reports {shown}")))
                }
            }
        },
        // Server checks are answered by the caller.
        Check::Server { .. } => (State::Ready, None),
    };
    let state = match (state, req.setup) {
        (State::Blocked, Setup::Auto) => State::Setup,
        (s, _) => s,
    };
    Outcome {
        id: req.id.clone(),
        title: req.title.clone(),
        state,
        reason,
        fix: req.fix.clone(),
        restart: req.restart && state == State::Setup,
        recipe,
        recipe_state,
    }
}

/// Whether the agent can apply a setting type at all: blocked only when it sends its list of
/// types (`mdm.setting_types`) without this one; older agents and Android don't send one.
pub fn check_setting_type(setting_type: &str, dev: &Device) -> Option<Outcome> {
    let list = dev.fact("/mdm/setting_types")?.as_array()?;
    if list.iter().any(|t| t.as_str() == Some(setting_type)) {
        return None;
    }
    Some(Outcome {
        id: "agent".into(),
        title: "Agent support".into(),
        state: State::Blocked,
        reason: Some("the agent on this device can't apply this setting".into()),
        fix: "Update the agent, or use a setting this OS supports".into(),
        restart: false,
        recipe: None,
        recipe_state: None,
    })
}

/// A device's readiness for one setting: the worst of its requirements (only those that apply
/// to the value), the server requirements left to the caller.
pub fn device_setting(
    setting_type: &str,
    reqs: &[Requirement],
    value: &Value,
    dev: &Device,
) -> (State, Vec<Outcome>) {
    let mut out: Vec<Outcome> = check_setting_type(setting_type, dev).into_iter().collect();
    out.extend(
        reqs.iter()
            .filter(|r| r.place == Where::Device && applies(r, value))
            .filter(|r| r.platforms.is_empty() || r.platforms.contains(&dev.platform))
            .map(|r| check_device(r, dev)),
    );
    let state = out.iter().fold(State::Ready, |acc, o| acc.worst(o.state));
    (state, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dev(platform: &str, sections: Value) -> Device {
        Device {
            platform: platform.into(),
            sections: serde_json::from_value(sections).unwrap(),
            setup: None,
        }
    }

    fn reqs(v: Value) -> Vec<Requirement> {
        requirements(&json!({"x-requires": v})).unwrap()
    }

    #[test]
    fn parses_and_refuses_malformed_lists() {
        assert!(requirements(&json!({})).unwrap().is_empty());
        let r = reqs(json!([
            {"id": "tpm", "title": "TPM", "where": "device",
             "check": {"kind": "fact", "pointer": "/security/tpm_present", "equals": true},
             "fix": "Turn on the TPM"},
            {"id": "vault", "title": "Vault key", "where": "server",
             "check": {"kind": "server", "name": "vault_key"}}
        ]));
        assert_eq!(r.len(), 2);
        let bad = |v: Value| requirements(&json!({"x-requires": v})).is_err();
        assert!(bad(json!([{"id": "x", "title": "X", "where": "server",
            "check": {"kind": "server", "name": "nope"}}])));
        assert!(bad(json!([{"id": "x", "title": "X", "where": "device",
            "check": {"kind": "server", "name": "kek"}}])));
        assert!(bad(json!([{"id": "x", "title": "X", "where": "server",
            "check": {"kind": "fact", "pointer": "/a"}}])));
        assert!(bad(json!([{"id": "x", "title": "X", "where": "device",
            "check": {"kind": "fact", "pointer": "a"}}])));
        let dup = json!({"id": "x", "title": "X", "where": "device",
            "check": {"kind": "fact", "pointer": "/a/b", "present": true}});
        assert!(bad(json!([dup.clone(), dup])));
    }

    #[test]
    fn recipes_follow_the_devices_report_and_its_policy() {
        let req = |name: &str| {
            json!([{"id": "nft", "title": "nftables", "where": "device",
                    "check": {"kind": "recipe", "name": name}}])
        };
        assert!(requirements(&json!({"x-requires": req("curl")})).is_err());
        let r = &reqs(req("nftables"))[0];
        let with = |state: &str, mode: Option<&str>| {
            let mut d = dev(
                "linux",
                json!({"device_setup": {"recipes": [
                    {"id": "nftables", "state": state, "packages": ["nftables"]}]}}),
            );
            d.setup = mode.map(|m| serde_json::from_value(json!({"mode": m})).unwrap());
            check_device(r, &d).state
        };
        assert_eq!(with("ready", None), State::Ready);
        assert_eq!(with("not_needed", None), State::Ready);
        assert_eq!(with("missing", None), State::Blocked);
        assert_eq!(with("missing", Some("report")), State::Blocked);
        assert_eq!(with("missing", Some("auto")), State::Setup);
        assert_eq!(with("waiting_approval", Some("approve")), State::Setup);
        assert_eq!(with("setting_up", None), State::Setup);
        assert_eq!(with("failed", Some("auto")), State::Blocked);
        assert_eq!(with("a_later_state", Some("auto")), State::NotReported);
        // Older agents: no section, or a recipe they don't know.
        for d in [json!({"os": {}}), json!({"device_setup": {"recipes": []}})] {
            assert_eq!(check_device(r, &dev("linux", d)).state, State::NotReported);
        }
        let o = check_device(
            r,
            &dev(
                "linux",
                json!({"device_setup": {"recipes": [{"id": "nftables", "state": "missing"}]}}),
            ),
        );
        assert_eq!(o.recipe.as_deref(), Some("nftables"));
        assert_eq!(o.recipe_state, Some(device_setup::State::Missing));
        assert_eq!(o.reason.as_deref(), Some("nftables is not installed"));
    }

    #[test]
    fn tpm_fact_and_rule_5() {
        let r = &reqs(json!([{"id": "tpm", "title": "TPM", "where": "device",
            "check": {"kind": "fact", "pointer": "/security/tpm_present", "equals": true},
            "fix": "Turn on the TPM"}]))[0];
        let with = dev("windows", json!({"security": {"tpm_present": true}}));
        let without = dev("windows", json!({"security": {"tpm_present": false}}));
        let silent = dev("windows", json!({"os": {}}));
        assert_eq!(check_device(r, &with).state, State::Ready);
        let b = check_device(r, &without);
        assert_eq!(b.state, State::Blocked);
        assert_eq!(b.fix, "Turn on the TPM");
        assert_eq!(check_device(r, &silent).state, State::NotReported);
    }

    #[test]
    fn os_minimum_by_platform_and_distribution() {
        let r = &reqs(json!([{"id": "os", "title": "OS", "where": "device",
            "check": {"kind": "os_min", "min": {"windows": "17763", "android": "28", "ubuntu": "22.04"}}}]))
            [0];
        let s = |d: &Device| check_device(r, d).state;
        assert_eq!(
            s(&dev("windows", json!({"mdm": {"os_build": 22631}}))),
            State::Ready
        );
        assert_eq!(
            s(&dev("windows", json!({"mdm": {"os_build": 7601}}))),
            State::Blocked
        );
        assert_eq!(
            s(&dev("windows", json!({"os": {"os_version": "10.0.19045"}}))),
            State::Ready,
            "the build from the OS version when the agent sends no os_build"
        );
        assert_eq!(s(&dev("windows", json!({}))), State::NotReported);
        assert_eq!(
            s(&dev("android", json!({"os": {"sdk": 26}}))),
            State::Blocked
        );
        assert_eq!(s(&dev("android", json!({"os": {"sdk": 35}}))), State::Ready);
        assert_eq!(
            s(&dev(
                "linux",
                json!({"os": {"distribution": "ubuntu", "os_version": "20.04"}})
            )),
            State::Blocked
        );
        assert_eq!(
            s(&dev(
                "linux",
                json!({"os": {"distribution": "rocky", "os_version": "9.4"}})
            )),
            State::Ready,
            "distributions not listed pass"
        );
        assert_eq!(s(&dev("linux", json!({}))), State::NotReported);
    }

    #[test]
    fn edition_by_words_of_the_product_name() {
        let r = &reqs(json!([{"id": "ed", "title": "Pro", "where": "device",
            "check": {"kind": "edition", "refuse": ["Home"]}}]))[0];
        let os = |n: &str| dev("windows", json!({"os": {"version": n}}));
        assert_eq!(check_device(r, &os("Windows 11 Pro")).state, State::Ready);
        assert_eq!(
            check_device(r, &os("Windows 11 Home")).state,
            State::Blocked
        );
        assert_eq!(
            check_device(r, &os("Windows 10 Home Single Language")).state,
            State::Blocked
        );
        assert_eq!(
            check_device(r, &dev("linux", json!({}))).state,
            State::Ready
        );
        let allow = &reqs(json!([{"id": "ed", "title": "Ent", "where": "device",
            "check": {"kind": "edition", "allow": ["Enterprise", "Education", "IoT Enterprise"]}}]))
            [0];
        assert_eq!(
            check_device(allow, &os("Windows 11 Pro")).state,
            State::Blocked
        );
        assert_eq!(
            check_device(allow, &os("Windows 11 IoT Enterprise LTSC")).state,
            State::Ready
        );
    }

    #[test]
    fn when_setup_and_the_worst_state() {
        let r = reqs(json!([
            {"id": "tpm", "title": "TPM", "where": "device", "when": {"protector": ["tpm", "tpm_pin"]},
             "check": {"kind": "fact", "pointer": "/security/tpm_present", "equals": true}},
            {"id": "svc", "title": "Service", "where": "device", "setup": "auto", "restart": true,
             "check": {"kind": "fact", "pointer": "/mdm/capabilities", "contains": "x"}},
            {"id": "vault", "title": "Vault", "where": "server", "check": {"kind": "server", "name": "vault_key"}}
        ]));
        let d = dev(
            "windows",
            json!({"security": {"tpm_present": false}, "mdm": {"capabilities": []}}),
        );
        let (s, out) = device_setting("t@1", &r, &json!({"protector": "password"}), &d);
        assert_eq!(
            s,
            State::Setup,
            "the TPM isn't needed for a password; the other sets itself up"
        );
        assert_eq!(out.len(), 1);
        assert!(out[0].restart);
        let (s, out) = device_setting("t@1", &r, &json!({"protector": "tpm_pin"}), &d);
        assert_eq!(s, State::Blocked);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn platforms_and_defaults() {
        let r = reqs(
            json!([{"id": "tpm", "title": "TPM", "where": "device", "platforms": ["windows"],
            "when": {"require_tpm": true},
            "check": {"kind": "fact", "pointer": "/security/tpm_present", "equals": true}}]),
        );
        let schema = json!({"properties": {"require_tpm": {"type": "boolean", "default": true}}});
        let v = with_defaults(&schema, &json!({}));
        assert_eq!(v, json!({"require_tpm": true}));
        let phone = dev("android", json!({}));
        assert_eq!(device_setting("t@1", &r, &v, &phone).0, State::Ready);
        let pc = dev("windows", json!({"security": {"tpm_present": false}}));
        assert_eq!(device_setting("t@1", &r, &v, &pc).0, State::Blocked);
        assert_eq!(
            device_setting("t@1", &r, &json!({"require_tpm": false}), &pc).0,
            State::Ready
        );
    }

    #[test]
    fn agent_support_from_its_list_only() {
        let listed = dev("windows", json!({"mdm": {"setting_types": ["a@1"]}}));
        let unlisted = dev("windows", json!({"mdm": {}}));
        assert!(check_setting_type("a@1", &listed).is_none());
        assert_eq!(
            check_setting_type("b@1", &listed).unwrap().state,
            State::Blocked
        );
        assert!(
            check_setting_type("b@1", &unlisted).is_none(),
            "older agents: not judged"
        );
    }

    #[test]
    fn versions_compare_by_number() {
        assert_eq!(version_at_least("24.04", "22.04"), Some(true));
        assert_eq!(version_at_least("9", "9.4"), Some(false));
        assert_eq!(version_at_least("10.0.22631", "10.0.17763"), Some(true));
        assert_eq!(version_at_least("rolling", "1"), None);
    }
}
