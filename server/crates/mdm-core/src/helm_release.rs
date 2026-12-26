// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `linux.helm_release@1` (docs/design/helm-and-container-updates.md, "Helm apps"): upgrades a
//! Helm app somebody installed on a device's cluster to the approved chart and keeps the settings
//! they gave it. It never installs an app and never removes one. Server and agent share the checks.
//!
//! The setting has no field for the chart's values on purpose: they stay in the cluster, where
//! Helm keeps them, since they often hold passwords and tokens.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;

pub const TYPE_NAME: &str = "linux.helm_release";

/// The largest chart a device takes.
pub const MAX_CHART: u64 = 20 << 20;

fn ten() -> u32 {
    10
}
fn day() -> u32 {
    24
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Release {
    /// Which of the device's clusters, as the inventory names it (`k3s`, `rke2`, `kubernetes`).
    /// Left out: the device's only one.
    #[serde(default)]
    pub cluster: Option<String>,
    pub namespace: String,
    /// The Helm app's name.
    pub name: String,
    pub chart: String,
    /// The approved chart version.
    pub version: String,
    /// How long everything may take to become ready before the old version comes back.
    #[serde(default = "ten")]
    pub timeout_minutes: u32,
    /// Pods with this label hold the upgrade while they run (`job.runner.gitlab.com/pod`).
    #[serde(default)]
    pub wait_for_pods: Option<String>,
    /// For this many hours at most.
    #[serde(default = "day")]
    pub wait_hours: u32,
    /// Go back to an older chart: only when an admin rolled the app back.
    #[serde(default)]
    pub allow_downgrade: bool,
    /// Counted up by **Try again** after a failed upgrade.
    #[serde(default)]
    pub attempt: u32,
}

/// A name of Helm or Kubernetes: never an option, a path or several words.
fn name(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b))
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.ends_with(|c: char| c.is_ascii_alphanumeric())
}

fn chart_name(s: &str) -> bool {
    (1..=200).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// `key` or `key=value`, as `kubectl --selector` takes one label.
fn selector(s: &str) -> bool {
    let part = |p: &str| {
        (1..=253).contains(&p.len())
            && p.starts_with(|c: char| c.is_ascii_alphanumeric())
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
    };
    match s.split_once('=') {
        Some((k, v)) => part(k) && part(v),
        None => part(s),
    }
}

impl Release {
    /// The setting, checked.
    pub fn of(value: &Value) -> Result<Release, String> {
        let r: Release = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
        // 53 characters is Helm's own limit for a release.
        for (what, ok) in [
            ("name", name(&r.name, 53)),
            (
                "namespace",
                name(&r.namespace, 63) && !r.namespace.contains('.'),
            ),
            ("chart", chart_name(&r.chart)),
            ("version", parse(&r.version).is_some()),
            ("cluster", r.cluster.as_deref().is_none_or(|c| name(c, 63))),
            (
                "wait_for_pods",
                r.wait_for_pods.as_deref().is_none_or(selector),
            ),
            ("timeout_minutes", (1..=120).contains(&r.timeout_minutes)),
            ("wait_hours", r.wait_hours <= 24 * 14),
        ] {
            if !ok {
                return Err(format!("`{what}` is not valid"));
            }
        }
        for k in ["values", "set", "valuesContent"] {
            if value.get(k).is_some() {
                return Err(
                    "the app's values stay in the cluster: they can't be in a policy".into(),
                );
            }
        }
        Ok(r)
    }
}

/// What is wrong with a published setting of this type; `None` for every other type.
pub fn problem(type_name: &str, value: &Value) -> Option<String> {
    (type_name == TYPE_NAME)
        .then(|| Release::of(value).err())
        .flatten()
}

/// A chart version: Helm asks for semantic versions. (numbers, pre-release)
fn parse(v: &str) -> Option<([u64; 3], &str)> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b".+-".contains(&b);
    if v.len() > 128 || !v.bytes().all(ok) {
        return None;
    }
    let v = v.strip_prefix('v').unwrap_or(v);
    let core = v.split('+').next()?;
    let (core, pre) = core.split_once('-').unwrap_or((core, ""));
    let mut n = [0; 3];
    let mut parts = core.split('.');
    for slot in &mut n {
        *slot = match parts.next() {
            Some(p) => p.parse().ok()?,
            None => 0,
        };
    }
    parts.next().is_none().then_some((n, pre))
}

/// Which of two chart versions is newer, by semantic versioning; `None` where one isn't a version.
pub fn compare(a: &str, b: &str) -> Option<Ordering> {
    let ((an, ap), (bn, bp)) = (parse(a)?, parse(b)?);
    let pre = || match (ap.is_empty(), bp.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        _ => {
            let (mut x, mut y) = (ap.split('.'), bp.split('.'));
            loop {
                let o = match (x.next(), y.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, _) => return Ordering::Less,
                    (_, None) => return Ordering::Greater,
                    (Some(p), Some(q)) => match (p.parse::<u64>(), q.parse::<u64>()) {
                        (Ok(p), Ok(q)) => p.cmp(&q),
                        (Ok(_), _) => Ordering::Less,
                        (_, Ok(_)) => Ordering::Greater,
                        _ => p.cmp(q),
                    },
                };
                if o.is_ne() {
                    return o;
                }
            }
        }
    };
    Some(an.cmp(&bn).then_with(pre))
}

/// Whether going from one version to the other leaves the major version. Such a step is never
/// approved automatically: charts rename and drop values there.
pub fn new_major(from: &str, to: &str) -> bool {
    match (parse(from), parse(to)) {
        (Some((f, _)), Some((t, _))) => f[0] != t[0],
        _ => true,
    }
}

/// `gitlab-runner-0.95.2` (how Helm and chart labels name a chart) → the chart and its version.
/// Labels carry `_` for a version's `+`.
pub fn split_chart(label: &str) -> (String, Option<String>) {
    let at = label.match_indices('-').map(|(i, _)| i).find(|i| {
        let rest = &label[i + 1..];
        rest.strip_prefix('v')
            .unwrap_or(rest)
            .split_once('.')
            .is_some_and(|(major, _)| {
                !major.is_empty() && major.bytes().all(|b| b.is_ascii_digit())
            })
    });
    match at {
        Some(i) => (label[..i].into(), Some(label[i + 1..].replace('_', "+"))),
        None => (label.into(), None),
    }
}

/// Every text in an app's values that is long enough to be a secret, longest first, also as
/// base64 as it stands in a Kubernetes secret: what [`redact`] takes out of a message.
pub fn secrets_in(values: &Value) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => {
                out.push(s.clone());
                out.extend(s.lines().map(|l| l.trim().to_string()));
            }
            Value::Number(n) => out.push(n.to_string()),
            Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            Value::Object(o) => o.values().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    use base64::Engine;
    let mut out = vec![];
    walk(values, &mut out);
    out.retain(|s| s.len() >= 4);
    let b64 = base64::engine::general_purpose::STANDARD;
    let encoded: Vec<String> = out.iter().map(|s| b64.encode(s)).collect();
    out.extend(encoded);
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    out
}

/// Helm's message without anything from the app's values, on one line and cut short.
pub fn redact(message: &str, secrets: &[String]) -> String {
    let mut m = message.to_string();
    for s in secrets {
        m = m.replace(s.as_str(), "***");
    }
    let m = m.split_whitespace().collect::<Vec<_>>().join(" ");
    m.chars().take(400).collect()
}

/// The Helm release devices update with, pinned in `schema/helm/program.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct Program {
    pub version: String,
    pub files: Vec<ProgramFile>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProgramFile {
    /// `x86_64` or `aarch64`.
    pub arch: String,
    pub url: String,
    pub archive_sha256: String,
    /// The program's path in the archive.
    pub entry: String,
    pub sha256: String,
    pub size: u64,
}

pub fn program() -> &'static Program {
    static P: std::sync::OnceLock<Program> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        serde_json::from_str(include_str!("../../../../schema/helm/program.json"))
            .expect("schema/helm/program.json")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn runner() -> Value {
        json!({"cluster": "k3s", "namespace": "gitlab-runner", "name": "gitlab-runner",
            "chart": "gitlab-runner", "version": "0.96.0", "later": true})
    }

    #[test]
    fn settings_are_checked() {
        let r = Release::of(&runner()).unwrap();
        assert_eq!((r.timeout_minutes, r.wait_hours, r.attempt), (10, 24, 0));
        let with = |k: &str, v: Value| {
            let mut r = runner();
            r[k] = v;
            Release::of(&r)
        };
        for (k, v) in [
            ("name", json!("--post-renderer")),
            ("namespace", json!("a b")),
            ("chart", json!("../chart")),
            ("version", json!("latest")),
            ("version", json!("1.0.0 --set x=y")),
            ("wait_for_pods", json!("a=b,c=d")),
            ("wait_for_pods", json!("--all")),
            ("timeout_minutes", json!(0)),
        ] {
            assert!(with(k, v.clone()).is_err(), "{k} {v}");
        }
        assert!(with("wait_for_pods", json!("job.runner.gitlab.com/pod")).is_ok());
        assert!(with("values", json!("a: b")).unwrap_err().contains("stay"));
        assert_eq!(problem("linux.k3s_app", &json!({})), None);
    }

    #[test]
    fn versions_compare_as_helm_does() {
        for (a, b) in [
            ("0.95.2", "0.96.0"),
            ("0.9.0", "0.10.0"),
            ("1.0.0-rc.2", "1.0.0-rc.10"),
            ("1.0.0-rc.1", "1.0.0"),
            ("1.0.0-1", "1.0.0-beta"),
            ("v1.2", "1.2.1"),
        ] {
            assert_eq!(compare(a, b), Some(Ordering::Less), "{a} {b}");
        }
        assert_eq!(compare("v1.2.3+a", "1.2.3+b"), Some(Ordering::Equal));
        assert_eq!(compare("latest", "1.0.0"), None);
        assert!(!new_major("0.95.2", "0.96.0"));
        assert!(new_major("1.9.0", "2.0.0"));
    }

    #[test]
    fn the_pinned_program_is_complete() {
        let p = program();
        assert!(compare(&p.version, "v3.14.0") == Some(Ordering::Greater));
        assert_eq!(p.files.len(), 2);
        for f in &p.files {
            assert!(crate::arch::normalise(&f.arch) == Some(f.arch.as_str()));
            assert!(f.url.starts_with("https://get.helm.sh/") && f.url.contains(&p.version));
            assert!(f.sha256.len() == 64 && f.archive_sha256.len() == 64 && f.size > 1 << 20);
        }
    }

    #[test]
    fn chart_labels_are_taken_apart() {
        let both = |l: &str| split_chart(l);
        assert_eq!(
            both("gitlab-runner-0.95.2"),
            ("gitlab-runner".into(), Some("0.95.2".into()))
        );
        assert_eq!(both("x-v1.2.3_b1"), ("x".into(), Some("v1.2.3+b1".into())));
        assert_eq!(both("plain"), ("plain".into(), None));
    }

    #[test]
    fn messages_lose_what_the_values_hold() {
        let s = secrets_in(&json!({"runnerToken": "tok-12345", "n": 4, "port": 18080,
            "list": [{"password": "p\"w d"}], "config": "[[runners]]\n  url = \"x.example\"\n"}));
        let m = redact(
            "bad value \"tok-12345\" (dG9rLTEyMzQ1)\n at 18080, url = \"x.example\", 4 pods",
            &s,
        );
        assert_eq!(m, "bad value \"***\" (***) at ***, ***, 4 pods");
        assert!(redact(&"x".repeat(900), &[]).len() == 400);
    }
}
