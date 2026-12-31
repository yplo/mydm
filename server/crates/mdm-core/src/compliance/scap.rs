// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! XCCDF/OVAL import (stub): converts the rules of an XCCDF benchmark whose
//! OVAL checks map one-to-one onto MDM check types, and flags everything else
//! for manual review (PLAN.md, Compliance configuration: "Imported XCCDF/OVAL
//! content is converted into these types on the server; rules that can't be
//! converted are flagged for manual review").
//!
//! Server side only (cargo feature `scap`); agents never parse XML. Content
//! comes from the customer's own CIS SecureSuite membership, ComplianceAsCode,
//! Microsoft baselines or STIGs through the staging bundle; nothing is shipped.
//!
//! What converts today: a rule whose OVAL definition has exactly one criterion
//! (no negation, no `extend_definition`) pointing at one of
//! `registry_test`, `service_test` (Windows), `sysctl_test`, `rpminfo_test`,
//! `dpkginfo_test` or `file_test`, whose object and state use literal values
//! (no `var_ref`, `set` or `filter`) and simple operations (equals, not equal,
//! greater/less than (or equal)). Regular expressions, compound criteria,
//! OVAL variables, version comparisons and SCE scripts go to manual review.
//!
//! Safety: the input is untrusted. `roxmltree` does not resolve external
//! entities, and DTDs are refused, so entity expansion attacks fail to parse;
//! the size is capped before parsing.

use super::{
    compile_pattern, Benchmark, Check, Expect, FileExpect, Profile, Reference, RegistryHive, Rule,
    Scalar, ServiceExpect, ServiceState, Severity, StartMode,
};
use crate::platform::Platform;
use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Largest XCCDF or OVAL document accepted by default (64 MiB).
pub const DEFAULT_MAX_BYTES: usize = 64 << 20;

#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// XCCDF `Profile` id to select rules with (e.g. CIS Level 1). `None`
    /// takes every rule selected by default.
    pub profile: Option<String>,
    pub max_bytes: usize,
}

impl Default for ImportOptions {
    fn default() -> Self {
        ImportOptions {
            profile: None,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

/// A selected rule that could not be converted, with the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualReview {
    pub rule_id: String,
    pub title: String,
    #[serde(default)]
    pub reference: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Imported {
    pub benchmark: Benchmark,
    /// Converted rules, without remediation: admins map each to a plugin
    /// setting while building the profile.
    pub rules: Vec<Rule>,
    pub manual_review: Vec<ManualReview>,
}

impl Imported {
    /// A first, untailored profile from the converted rules.
    pub fn into_profile(self, id: &str, version: u64, name: &str) -> Profile {
        Profile {
            id: id.into(),
            version,
            name: name.into(),
            benchmark: Some(self.benchmark),
            rules: self.rules,
            tailoring: Vec::new(),
            applies_to: None,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ImportError {
    #[error("document is larger than {0} bytes")]
    TooLarge(usize),
    #[error("invalid XML: {0}")]
    Xml(String),
    #[error("no XCCDF Benchmark element found")]
    NoBenchmark,
    #[error("XCCDF profile `{0}` not found")]
    UnknownProfile(String),
}

fn parse(xml: &str, max: usize) -> Result<Document<'_>, ImportError> {
    if xml.len() > max {
        return Err(ImportError::TooLarge(max));
    }
    // Default options refuse DTDs, so no entity expansion.
    Document::parse(xml).map_err(|e| ImportError::Xml(e.to_string()))
}

fn is(n: &Node, name: &str) -> bool {
    n.is_element() && n.tag_name().name() == name
}

fn child<'a, 'i>(n: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    n.children().find(|c| is(c, name))
}

fn text(n: Node) -> String {
    let s: String = n
        .descendants()
        .filter(|d| d.is_text())
        .filter_map(|d| d.text())
        .collect();
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truthy(s: &str) -> bool {
    matches!(s, "true" | "1")
}

/// Imports an XCCDF benchmark. `oval` is the OVAL definitions document; pass
/// `None` for a SCAP source data stream that holds both.
pub fn import(
    xccdf: &str,
    oval: Option<&str>,
    opts: &ImportOptions,
) -> Result<Imported, ImportError> {
    let xdoc = parse(xccdf, opts.max_bytes)?;
    let odoc = match oval {
        Some(o) => Some(parse(o, opts.max_bytes)?),
        None => None,
    };
    let bench = xdoc
        .descendants()
        .find(|n| is(n, "Benchmark"))
        .ok_or(ImportError::NoBenchmark)?;

    // Every OVAL element by id (definitions, tests, objects, states).
    let mut index: HashMap<&str, Node> = HashMap::new();
    for doc in std::iter::once(&xdoc).chain(odoc.as_ref()) {
        for n in doc.descendants().filter(|n| n.is_element()) {
            if let Some(id) = n.attribute("id") {
                index.entry(id).or_insert(n);
            }
        }
    }

    // Profile selection.
    let mut overrides: HashMap<&str, bool> = HashMap::new();
    let mut profile_title = None;
    if let Some(pid) = &opts.profile {
        let p = bench
            .descendants()
            .find(|n| is(n, "Profile") && n.attribute("id") == Some(pid.as_str()))
            .ok_or_else(|| ImportError::UnknownProfile(pid.clone()))?;
        profile_title = Some(child(p, "title").map(text).unwrap_or_else(|| pid.clone()));
        for s in p.children().filter(|c| is(c, "select")) {
            if let Some(idref) = s.attribute("idref") {
                overrides.insert(idref, s.attribute("selected").is_some_and(truthy));
            }
        }
    }
    let level = profile_title.as_deref().and_then(|t| {
        if t.contains("Level 1") {
            Some(1)
        } else if t.contains("Level 2") {
            Some(2)
        } else {
            None
        }
    });

    let benchmark = Benchmark {
        title: child(bench, "title").map(text).unwrap_or_default(),
        version: child(bench, "version").map(text),
        profile: profile_title,
    };

    let mut out = Imported {
        benchmark,
        rules: Vec::new(),
        manual_review: Vec::new(),
    };
    for r in bench.descendants().filter(|n| is(n, "Rule")) {
        let Some(id) = r.attribute("id") else {
            continue;
        };
        let default_selected = r.attribute("selected").is_none_or(truthy);
        // A profile selects or deselects; groups' own selection is not followed (stub).
        let selected = overrides.get(id).copied().unwrap_or(default_selected);
        if !selected {
            continue;
        }
        let title = child(r, "title")
            .map(text)
            .unwrap_or_else(|| id.to_string());
        let reference = cis_reference(id);
        let severity = match r.attribute("severity").unwrap_or("unknown") {
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            "info" => Severity::Info,
            _ => Severity::Unknown,
        };
        let mut refs = references(r);
        if let Some(n) = &reference {
            let cis = Reference {
                framework: "cis".into(),
                id: n.clone(),
            };
            if !refs.contains(&cis) {
                refs.insert(0, cis);
            }
        }
        match convert_rule(r, &index) {
            Ok((check, platform)) => out.rules.push(Rule {
                id: id.into(),
                title,
                reference,
                platforms: vec![platform],
                level,
                severity,
                check,
                remediation: None,
                references: refs,
            }),
            Err(reason) => out.manual_review.push(ManualReview {
                rule_id: id.into(),
                title,
                reference,
                reason,
            }),
        }
    }
    Ok(out)
}

/// The framework a reference's `href` (or an ident's `system`) points at.
fn framework_of(href: &str) -> String {
    let h = href.to_ascii_lowercase();
    if h.contains("800-53") || h.contains("800_53") || h.contains("sp800-53") {
        "nist_800_53".into()
    } else if h.contains("800-171") {
        "nist_800_171".into()
    } else if h.contains("pcisecuritystandards") || h.contains("pci-dss") || h.contains("pcidss") {
        "pci_dss".into()
    } else if h.contains("cisecurity") || h.ends_with("/cis") {
        "cis".into()
    } else if h.contains("cce") {
        "cce".into()
    } else if h.contains("27001") {
        "iso_27001".into()
    } else if h.contains("disa")
        || h.contains("stig")
        || h.contains("iase")
        || h.contains("cyber.mil")
    {
        "stig".into()
    } else if h.contains("hipaa") {
        "hipaa".into()
    } else {
        href.chars().take(100).collect()
    }
}

/// `<reference href=…>AC-6,AC-6(1)</reference>` and `<ident system=…>CCE-1234-5</ident>`
/// children of a rule, one entry per comma-separated ID.
fn references(rule: Node) -> Vec<Reference> {
    let mut out: Vec<Reference> = vec![];
    for c in rule
        .children()
        .filter(|c| is(c, "reference") || is(c, "ident"))
    {
        let source = c
            .attribute("href")
            .or_else(|| c.attribute("system"))
            .unwrap_or("");
        if source.is_empty() {
            continue;
        }
        let framework = framework_of(source);
        for id in text(c)
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty() && t.len() <= 100)
        {
            let r = Reference {
                framework: framework.clone(),
                id: id.to_string(),
            };
            if !out.contains(&r) {
                out.push(r);
            }
        }
        if out.len() >= 200 {
            break;
        }
    }
    out
}

/// CIS rule ids look like `xccdf_org.cisecurity.benchmarks_rule_1.1.1.1_Ensure_…`.
fn cis_reference(id: &str) -> Option<String> {
    let rest = &id[id.find("_rule_")? + 6..];
    let num: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let num = num.trim_end_matches('.');
    (!num.is_empty() && num.starts_with(|c: char| c.is_ascii_digit())).then(|| num.to_string())
}

type Index<'a, 'i> = HashMap<&'a str, Node<'a, 'i>>;

fn convert_rule(rule: Node, index: &Index) -> Result<(Check, Platform), String> {
    let check = rule
        .children()
        .filter(|c| is(c, "check"))
        .find(|c| c.attribute("system").is_some_and(|s| s.contains("oval")));
    let Some(check) = check else {
        return Err(if child(rule, "complex-check").is_some() {
            "complex-check is not converted yet".into()
        } else {
            "no OVAL check (manual or script check)".into()
        });
    };
    let def_id = child(check, "check-content-ref")
        .and_then(|c| c.attribute("name"))
        .ok_or("OVAL check without a definition name")?;
    let def = index
        .get(def_id)
        .filter(|n| is(n, "definition"))
        .ok_or_else(|| format!("OVAL definition `{def_id}` not found"))?;
    let criteria = child(*def, "criteria").ok_or("OVAL definition without criteria")?;
    if criteria.descendants().any(|n| is(&n, "extend_definition")) {
        return Err("OVAL definition extends another definition".into());
    }
    let criterions: Vec<Node> = criteria
        .descendants()
        .filter(|n| is(n, "criterion"))
        .collect();
    if criterions.len() != 1 {
        return Err(format!(
            "compound OVAL criteria ({} tests)",
            criterions.len()
        ));
    }
    if criteria
        .descendants()
        .any(|n| n.is_element() && n.attribute("negate").is_some_and(truthy))
    {
        return Err("negated OVAL criteria".into());
    }
    let test_id = criterions[0]
        .attribute("test_ref")
        .ok_or("criterion without test_ref")?;
    let test = *index
        .get(test_id)
        .ok_or_else(|| format!("OVAL test `{test_id}` not found"))?;
    convert_test(test, index)
}

fn lookup<'a, 'i>(
    test: Node<'a, 'i>,
    index: &Index<'a, 'i>,
    el: &str,
    attr: &str,
) -> Result<Option<Node<'a, 'i>>, String> {
    let refs: Vec<&str> = test
        .children()
        .filter(|c| is(c, el))
        .filter_map(|c| c.attribute(attr))
        .collect();
    match refs.as_slice() {
        [] => Ok(None),
        [r] => index
            .get(r)
            .copied()
            .map(Some)
            .ok_or_else(|| format!("OVAL {el} `{r}` not found")),
        _ => Err(format!("OVAL test with several {el}s")),
    }
}

fn uses_variables(n: Node) -> bool {
    n.descendants().any(|d| {
        d.is_element() && (d.attribute("var_ref").is_some() || is(&d, "set") || is(&d, "filter"))
    })
}

fn convert_test(test: Node, index: &Index) -> Result<(Check, Platform), String> {
    let kind = test.tag_name().name();
    let existence = test
        .attribute("check_existence")
        .unwrap_or("at_least_one_exists");
    let must_be_absent = existence == "none_exist";
    if !matches!(
        existence,
        "at_least_one_exists" | "none_exist" | "only_one_exists"
    ) {
        return Err(format!(
            "check_existence `{existence}` is not converted yet"
        ));
    }
    if test.attribute("check") == Some("none satisfy") {
        return Err("`none satisfy` tests are not converted yet".into());
    }
    let object =
        lookup(test, index, "object", "object_ref")?.ok_or("OVAL test without an object")?;
    let state = lookup(test, index, "state", "state_ref")?;
    if uses_variables(object) || state.is_some_and(uses_variables) {
        return Err("uses OVAL variables, sets or filters".into());
    }
    if kind == "textfilecontent54_test" {
        return convert_textfile(object, state, must_be_absent);
    }
    if object
        .children()
        .any(|c| c.is_element() && c.attribute("operation").is_some_and(|o| o != "equals"))
    {
        return Err("object matched by pattern".into());
    }
    if must_be_absent && state.is_some() {
        return Err("none_exist test with a state".into());
    }
    let field = |name: &str| child(object, name).map(text);
    let presence = || {
        if must_be_absent {
            Expect::Absent
        } else {
            Expect::Exists
        }
    };

    match kind {
        "registry_test" => {
            let hive = match field("hive").as_deref() {
                Some("HKEY_LOCAL_MACHINE") => RegistryHive::LocalMachine,
                Some("HKEY_USERS") => RegistryHive::Users,
                Some("HKEY_CURRENT_USER") => RegistryHive::CurrentUser,
                Some("HKEY_CLASSES_ROOT") => RegistryHive::ClassesRoot,
                other => return Err(format!("registry hive {other:?} is not converted")),
            };
            let key = field("key").ok_or("registry object without key")?;
            let value_name = child(object, "name")
                .filter(|n| {
                    !n.attributes()
                        .any(|a| a.name() == "nil" && truthy(a.value()))
                })
                .map(text);
            let expect = match state {
                Some(s) => state_expect(s, "value")?,
                None => presence(),
            };
            Ok((
                Check::Registry {
                    hive,
                    key,
                    value_name,
                    expect,
                },
                Platform::Windows,
            ))
        }
        "sysctl_test" => {
            let key = field("name").ok_or("sysctl object without name")?;
            let expect = match state {
                Some(s) => state_expect(s, "value")?,
                None => presence(),
            };
            Ok((Check::Sysctl { key, expect }, Platform::Linux))
        }
        "rpminfo_test" | "dpkginfo_test" => {
            if state.is_some() {
                return Err("package version comparison is not converted yet".into());
            }
            let name = field("name").ok_or("package object without name")?;
            Ok((
                Check::Package {
                    name,
                    installed: !must_be_absent,
                },
                Platform::Linux,
            ))
        }
        "file_test" => {
            if state.is_some() {
                return Err("file attribute state is not converted yet".into());
            }
            let path = match (field("filepath"), field("path"), field("filename")) {
                (Some(p), _, _) => p,
                (None, Some(dir), Some(name)) => format!("{}/{}", dir.trim_end_matches('/'), name),
                _ => return Err("file object without a path".into()),
            };
            let expect = FileExpect {
                exists: Some(!must_be_absent),
                ..Default::default()
            };
            Ok((Check::File { path, expect }, Platform::Linux))
        }
        "service_test" => {
            if must_be_absent {
                return Err("service must not exist: not converted yet".into());
            }
            let name = field("service_name").ok_or("service object without service_name")?;
            let mut expect = ServiceExpect::default();
            if let Some(s) = state {
                for c in s.children().filter(|c| c.is_element()) {
                    if c.attribute("operation").is_some_and(|o| o != "equals") {
                        return Err("service state with an operation other than equals".into());
                    }
                    match (c.tag_name().name(), text(c).as_str()) {
                        ("start_type", "SERVICE_AUTO_START") => {
                            expect.start = Some(StartMode::Automatic)
                        }
                        ("start_type", "SERVICE_DEMAND_START") => {
                            expect.start = Some(StartMode::Manual)
                        }
                        ("start_type", "SERVICE_DISABLED") => {
                            expect.start = Some(StartMode::Disabled)
                        }
                        ("current_state", "SERVICE_RUNNING") => {
                            expect.state = Some(ServiceState::Running)
                        }
                        ("current_state", "SERVICE_STOPPED") => {
                            expect.state = Some(ServiceState::Stopped)
                        }
                        (f, v) => return Err(format!("service state {f} = {v} is not converted")),
                    }
                }
            }
            Ok((Check::Service { name, expect }, Platform::Windows))
        }
        other => Err(format!("OVAL test type `{other}` is not converted yet")),
    }
}

/// `textfilecontent54_test`: one literal file, a line pattern and instance 1 or
/// more, without a state, becomes a file check with `pattern` (or `no_pattern`
/// for `none_exist`). Patterns Rust's regex engine can't run (look-around,
/// back-references) go to manual review.
fn convert_textfile(
    object: Node,
    state: Option<Node>,
    must_be_absent: bool,
) -> Result<(Check, Platform), String> {
    if state.is_some() {
        return Err("text file test with a state (subexpression) is not converted yet".into());
    }
    let literal = |name: &str| -> Result<Option<String>, String> {
        match child(object, name) {
            None => Ok(None),
            Some(n) => match n.attribute("operation").unwrap_or("equals") {
                "equals" => Ok(Some(text(n))),
                _ => Err(format!("file {name} matched by pattern")),
            },
        }
    };
    let path = match (literal("filepath")?, literal("path")?, literal("filename")?) {
        (Some(p), _, _) => p,
        (None, Some(dir), Some(name)) => format!("{}/{}", dir.trim_end_matches('/'), name),
        _ => return Err("text file object without a path".into()),
    };
    let pattern_node = child(object, "pattern").ok_or("text file object without a pattern")?;
    if pattern_node.attribute("operation") != Some("pattern match") {
        return Err("text file pattern without `pattern match`".into());
    }
    // The raw text: patterns are whitespace-sensitive.
    let pattern: String = pattern_node
        .descendants()
        .filter(|d| d.is_text())
        .filter_map(|d| d.text())
        .collect();
    if let Some(inst) = child(object, "instance") {
        let op = inst.attribute("operation").unwrap_or("equals");
        let ok = matches!(
            (op, text(inst).as_str()),
            ("greater than or equal", "1") | ("equals", "1")
        );
        if !ok {
            return Err("text file test on a particular match instance".into());
        }
    }
    compile_pattern(&pattern).map_err(|e| format!("pattern not supported: {e}"))?;
    let platform = if path.starts_with('/') {
        Platform::Linux
    } else {
        Platform::Windows
    };
    let expect = if must_be_absent {
        FileExpect {
            no_pattern: Some(pattern),
            ..Default::default()
        }
    } else {
        FileExpect {
            exists: Some(true),
            pattern: Some(pattern),
            ..Default::default()
        }
    };
    Ok((Check::File { path, expect }, platform))
}

/// Turns one state field (`<value datatype="int" operation="…">`) into an
/// expectation.
fn state_expect(state: Node, field: &str) -> Result<Expect, String> {
    let fields: Vec<Node> = state.children().filter(|c| c.is_element()).collect();
    let [el] = fields.as_slice() else {
        return Err(format!("state with {} fields", fields.len()));
    };
    if el.tag_name().name() != field {
        return Err(format!(
            "state field `{}` is not converted",
            el.tag_name().name()
        ));
    }
    let raw = text(*el);
    let int = matches!(el.attribute("datatype"), Some("int"));
    let as_int = || {
        raw.parse::<i64>()
            .map_err(|_| format!("`{raw}` is not an integer"))
    };
    let scalar = if int {
        Scalar::Int(as_int()?)
    } else {
        Scalar::Text(raw.clone())
    };
    Ok(match el.attribute("operation").unwrap_or("equals") {
        "equals" => Expect::Equals { value: scalar },
        "not equal" => Expect::NotEquals { value: scalar },
        "greater than or equal" => Expect::AtLeast { value: as_int()? },
        "less than or equal" => Expect::AtMost { value: as_int()? },
        "greater than" => Expect::AtLeast {
            value: as_int()?.checked_add(1).ok_or("out of range")?,
        },
        "less than" => Expect::AtMost {
            value: as_int()?.checked_sub(1).ok_or("out of range")?,
        },
        "pattern match" => return Err("regular expression match is not converted yet".into()),
        other => return Err(format!("operation `{other}` is not converted yet")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const XCCDF: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.cisecurity.benchmarks_benchmark_Test">
  <title>CIS Test Benchmark</title>
  <version>1.0.0</version>
  <Profile id="xccdf_org.cisecurity.benchmarks_profile_Level_1">
    <title>Level 1 - Server</title>
    <select idref="xccdf_org.cisecurity.benchmarks_rule_9.9_Level_2_only" selected="false"/>
    <select idref="xccdf_org.example_rule_off_by_default" selected="true"/>
  </Profile>
  <Group id="g1">
    <Rule id="xccdf_org.cisecurity.benchmarks_rule_3.3.1_Ensure_ip_forwarding_is_disabled" severity="medium">
      <title>Ensure IP forwarding
        is disabled</title>
      <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5">
        <check-content-ref href="oval.xml" name="oval:test:def:1"/>
      </check>
    </Rule>
    <Rule id="xccdf_org.cisecurity.benchmarks_rule_1.1.4_Min_password_length" severity="high">
      <title>Minimum password length is 14</title>
      <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5">
        <check-content-ref href="oval.xml" name="oval:test:def:2"/>
      </check>
    </Rule>
    <Rule id="xccdf_org.cisecurity.benchmarks_rule_2.1_telnet" severity="low">
      <title>Ensure telnet is not installed</title>
      <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5">
        <check-content-ref name="oval:test:def:3"/>
      </check>
    </Rule>
    <Rule id="xccdf_org.cisecurity.benchmarks_rule_5.1_spooler">
      <title>Print spooler disabled</title>
      <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5">
        <check-content-ref name="oval:test:def:4"/>
      </check>
    </Rule>
    <Rule id="xccdf_org.cisecurity.benchmarks_rule_6.1_compound">
      <title>Compound</title>
      <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5">
        <check-content-ref name="oval:test:def:5"/>
      </check>
    </Rule>
    <Rule id="xccdf_org.cisecurity.benchmarks_rule_6.2_regex">
      <title>Regex</title>
      <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5">
        <check-content-ref name="oval:test:def:6"/>
      </check>
    </Rule>
    <Rule id="xccdf_org.cisecurity.benchmarks_rule_6.3_manual">
      <title>Manual review of users</title>
    </Rule>
    <Rule id="xccdf_org.cisecurity.benchmarks_rule_9.9_Level_2_only">
      <title>Deselected by the profile</title>
    </Rule>
    <Rule id="xccdf_org.example_rule_off_by_default" selected="false">
      <title>Selected by the profile</title>
      <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5">
        <check-content-ref name="oval:test:def:7"/>
      </check>
    </Rule>
  </Group>
</Benchmark>"#;

    const OVAL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
    xmlns:unix="http://oval.mitre.org/XMLSchema/oval-definitions-5#unix"
    xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
    xmlns:win="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows"
    xmlns:ind="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <definitions>
    <definition id="oval:test:def:1" class="compliance" version="1">
      <criteria><criterion test_ref="oval:test:tst:1"/></criteria>
    </definition>
    <definition id="oval:test:def:2" class="compliance" version="1">
      <criteria operator="AND"><criteria><criterion test_ref="oval:test:tst:2"/></criteria></criteria>
    </definition>
    <definition id="oval:test:def:3" class="compliance" version="1">
      <criteria><criterion test_ref="oval:test:tst:3"/></criteria>
    </definition>
    <definition id="oval:test:def:4" class="compliance" version="1">
      <criteria><criterion test_ref="oval:test:tst:4"/></criteria>
    </definition>
    <definition id="oval:test:def:5" class="compliance" version="1">
      <criteria operator="OR"><criterion test_ref="oval:test:tst:1"/><criterion test_ref="oval:test:tst:3"/></criteria>
    </definition>
    <definition id="oval:test:def:6" class="compliance" version="1">
      <criteria><criterion test_ref="oval:test:tst:6"/></criteria>
    </definition>
    <definition id="oval:test:def:7" class="compliance" version="1">
      <criteria><criterion test_ref="oval:test:tst:7"/></criteria>
    </definition>
  </definitions>
  <tests>
    <unix:sysctl_test id="oval:test:tst:1" check="all" version="1">
      <unix:object object_ref="oval:test:obj:1"/>
      <unix:state state_ref="oval:test:ste:1"/>
    </unix:sysctl_test>
    <win:registry_test id="oval:test:tst:2" check="all" version="1">
      <win:object object_ref="oval:test:obj:2"/>
      <win:state state_ref="oval:test:ste:2"/>
    </win:registry_test>
    <linux:rpminfo_test id="oval:test:tst:3" check="all" check_existence="none_exist" version="1">
      <linux:object object_ref="oval:test:obj:3"/>
    </linux:rpminfo_test>
    <win:service_test id="oval:test:tst:4" check="all" version="1">
      <win:object object_ref="oval:test:obj:4"/>
      <win:state state_ref="oval:test:ste:4"/>
    </win:service_test>
    <ind:textfilecontent54_test id="oval:test:tst:6" check="all" version="1">
      <ind:object object_ref="oval:test:obj:6"/>
    </ind:textfilecontent54_test>
    <unix:file_test id="oval:test:tst:7" check="all" version="1">
      <unix:object object_ref="oval:test:obj:7"/>
    </unix:file_test>
  </tests>
  <objects>
    <unix:sysctl_object id="oval:test:obj:1" version="1"><unix:name>net.ipv4.ip_forward</unix:name></unix:sysctl_object>
    <win:registry_object id="oval:test:obj:2" version="1">
      <win:hive>HKEY_LOCAL_MACHINE</win:hive>
      <win:key>SYSTEM\CurrentControlSet\Control\Lsa</win:key>
      <win:name>MinimumPasswordLength</win:name>
    </win:registry_object>
    <linux:rpminfo_object id="oval:test:obj:3" version="1"><linux:name>telnet</linux:name></linux:rpminfo_object>
    <win:service_object id="oval:test:obj:4" version="1"><win:service_name>Spooler</win:service_name></win:service_object>
    <ind:textfilecontent54_object id="oval:test:obj:6" version="1">
      <ind:filepath>/etc/ssh/sshd_config</ind:filepath>
      <ind:pattern operation="pattern match">^PermitRootLogin\s+no</ind:pattern>
      <ind:instance datatype="int">1</ind:instance>
    </ind:textfilecontent54_object>
    <unix:file_object id="oval:test:obj:7" version="1">
      <unix:path>/etc/</unix:path><unix:filename>shadow</unix:filename>
    </unix:file_object>
  </objects>
  <states>
    <unix:sysctl_state id="oval:test:ste:1" version="1"><unix:value datatype="int">0</unix:value></unix:sysctl_state>
    <win:registry_state id="oval:test:ste:2" version="1">
      <win:value datatype="int" operation="greater than or equal">14</win:value>
    </win:registry_state>
    <win:service_state id="oval:test:ste:4" version="1">
      <win:start_type>SERVICE_DISABLED</win:start_type>
      <win:current_state>SERVICE_STOPPED</win:current_state>
    </win:service_state>
  </states>
</oval_definitions>"#;

    fn rule<'a>(i: &'a Imported, suffix: &str) -> &'a Rule {
        i.rules.iter().find(|r| r.id.ends_with(suffix)).unwrap()
    }

    #[test]
    fn converts_simple_rules_and_flags_the_rest() {
        let opts = ImportOptions {
            profile: Some("xccdf_org.cisecurity.benchmarks_profile_Level_1".into()),
            ..Default::default()
        };
        let i = import(XCCDF, Some(OVAL), &opts).unwrap();
        assert_eq!(i.benchmark.title, "CIS Test Benchmark");
        assert_eq!(i.benchmark.version.as_deref(), Some("1.0.0"));
        assert_eq!(i.benchmark.profile.as_deref(), Some("Level 1 - Server"));

        let ip = rule(&i, "3.3.1_Ensure_ip_forwarding_is_disabled");
        assert_eq!(ip.title, "Ensure IP forwarding is disabled");
        assert_eq!(ip.reference.as_deref(), Some("3.3.1"));
        assert_eq!(ip.level, Some(1));
        assert_eq!(ip.platforms, vec![Platform::Linux]);
        assert_eq!(
            ip.check,
            Check::Sysctl {
                key: "net.ipv4.ip_forward".into(),
                expect: Expect::Equals {
                    value: Scalar::Int(0)
                }
            }
        );

        let pw = rule(&i, "1.1.4_Min_password_length");
        assert_eq!(pw.severity, Severity::High);
        assert_eq!(
            pw.check,
            Check::Registry {
                hive: RegistryHive::LocalMachine,
                key: "SYSTEM\\CurrentControlSet\\Control\\Lsa".into(),
                value_name: Some("MinimumPasswordLength".into()),
                expect: Expect::AtLeast { value: 14 },
            }
        );

        assert_eq!(
            rule(&i, "2.1_telnet").check,
            Check::Package {
                name: "telnet".into(),
                installed: false
            }
        );
        assert_eq!(
            rule(&i, "5.1_spooler").check,
            Check::Service {
                name: "Spooler".into(),
                expect: ServiceExpect {
                    state: Some(ServiceState::Stopped),
                    start: Some(StartMode::Disabled),
                    absent_ok: false
                }
            }
        );
        assert_eq!(
            rule(&i, "off_by_default").check,
            Check::File {
                path: "/etc/shadow".into(),
                expect: FileExpect {
                    exists: Some(true),
                    ..Default::default()
                }
            }
        );
        // A one-line OVAL text file test becomes a regex file check.
        assert_eq!(
            rule(&i, "6.2_regex").check,
            Check::File {
                path: "/etc/ssh/sshd_config".into(),
                expect: FileExpect {
                    exists: Some(true),
                    pattern: Some(r"^PermitRootLogin\s+no".into()),
                    ..Default::default()
                }
            }
        );
        assert_eq!(i.rules.len(), 6);

        let reasons: HashMap<&str, &str> = i
            .manual_review
            .iter()
            .map(|m| (m.rule_id.rsplit('_').next().unwrap(), m.reason.as_str()))
            .collect();
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert_eq!(reasons["compound"], "compound OVAL criteria (2 tests)");
        assert_eq!(reasons["manual"], "no OVAL check (manual or script check)");
        assert!(i
            .manual_review
            .iter()
            .all(|m| !m.rule_id.contains("Level_2_only")));

        let p = i.into_profile("cis-test-l1", 1, "CIS Test L1");
        p.validate().unwrap();
    }

    #[test]
    fn without_a_profile_default_selection_applies() {
        let i = import(XCCDF, Some(OVAL), &ImportOptions::default()).unwrap();
        assert!(i.rules.iter().all(|r| !r.id.contains("off_by_default")));
        assert!(i
            .manual_review
            .iter()
            .any(|m| m.rule_id.contains("Level_2_only")));
        assert_eq!(i.rules[0].level, None);
    }

    #[test]
    fn data_stream_in_one_document() {
        let ds = format!(
            "<data-stream-collection xmlns=\"http://scap.nist.gov/schema/scap/source/1.2\"><component id=\"x\">{}</component><component id=\"o\">{}</component></data-stream-collection>",
            XCCDF.trim_start_matches(r#"<?xml version="1.0" encoding="UTF-8"?>"#),
            OVAL.trim_start_matches(r#"<?xml version="1.0" encoding="UTF-8"?>"#)
        );
        let i = import(&ds, None, &ImportOptions::default()).unwrap();
        assert_eq!(i.rules.len(), 5);
    }

    #[test]
    fn refuses_bad_input() {
        let opts = ImportOptions::default();
        let bomb = r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]><Benchmark><title>&lol2;</title></Benchmark>"#;
        assert!(matches!(
            import(bomb, None, &opts),
            Err(ImportError::Xml(_))
        ));
        assert_eq!(
            import("<oval_definitions/>", None, &opts),
            Err(ImportError::NoBenchmark)
        );
        assert!(matches!(
            import("<Benchmark", None, &opts),
            Err(ImportError::Xml(_))
        ));
        let small = ImportOptions {
            max_bytes: 10,
            ..Default::default()
        };
        assert_eq!(import(XCCDF, None, &small), Err(ImportError::TooLarge(10)));
        let p = ImportOptions {
            profile: Some("nope".into()),
            ..Default::default()
        };
        assert_eq!(
            import(XCCDF, Some(OVAL), &p),
            Err(ImportError::UnknownProfile("nope".into()))
        );
    }

    #[test]
    fn missing_oval_content_is_flagged_not_fatal() {
        let i = import(XCCDF, None, &ImportOptions::default()).unwrap();
        assert!(i.rules.is_empty());
        assert!(i
            .manual_review
            .iter()
            .any(|m| m.reason == "OVAL definition `oval:test:def:1` not found"));
    }

    #[test]
    fn state_operations() {
        let doc =
            Document::parse(r#"<s><value datatype="int" operation="less than">900</value></s>"#)
                .unwrap();
        assert_eq!(
            state_expect(doc.root_element(), "value"),
            Ok(Expect::AtMost { value: 899 })
        );
        let doc = Document::parse(r#"<s><value operation="not equal">yes</value></s>"#).unwrap();
        assert_eq!(
            state_expect(doc.root_element(), "value"),
            Ok(Expect::NotEquals {
                value: Scalar::Text("yes".into())
            })
        );
        let doc = Document::parse(r#"<s><value operation="pattern match">^a</value></s>"#).unwrap();
        assert!(state_expect(doc.root_element(), "value").is_err());
        let doc = Document::parse(r#"<s><value datatype="int">x</value></s>"#).unwrap();
        assert!(state_expect(doc.root_element(), "value").is_err());
    }

    #[test]
    fn cis_references() {
        assert_eq!(
            cis_reference("xccdf_org.cisecurity.benchmarks_rule_1.1.1.1_Ensure_x").as_deref(),
            Some("1.1.1.1")
        );
        assert_eq!(
            cis_reference("xccdf_org.ssgproject.content_rule_sysctl_net_ipv4_ip_forward"),
            None
        );
        assert_eq!(cis_reference("plain"), None);
    }

    #[test]
    fn framework_references() {
        let doc = Document::parse(
            r#"<Rule id="r"><title>t</title>
                 <reference href="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf">AC-6, CM-7(1)</reference>
                 <reference href="https://www.pcisecuritystandards.org/documents/PCI_DSS_v4.pdf">Req-8.3.6</reference>
                 <ident system="https://ncp.nist.gov/cce">CCE-80667-1</ident>
                 <reference href="https://example.org/internal">X1</reference>
               </Rule>"#,
        )
        .unwrap();
        let r = references(doc.root_element());
        let pairs: Vec<(String, String)> = r.into_iter().map(|x| (x.framework, x.id)).collect();
        assert_eq!(
            pairs,
            vec![
                ("nist_800_53".into(), "AC-6".into()),
                ("nist_800_53".into(), "CM-7(1)".into()),
                ("pci_dss".into(), "Req-8.3.6".into()),
                ("cce".into(), "CCE-80667-1".into()),
                ("https://example.org/internal".into(), "X1".into()),
            ]
        );
    }

    #[test]
    fn patterns_rust_cannot_run_go_to_review() {
        let doc = Document::parse(
            r#"<o><filepath>/etc/x</filepath><pattern operation="pattern match">^(?!#)foo</pattern></o>"#,
        )
        .unwrap();
        let e = convert_textfile(doc.root_element(), None, false).unwrap_err();
        assert!(e.starts_with("pattern not supported"), "{e}");
    }
}
