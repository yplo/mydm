// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! k3s on Linux devices (docs/design/container-hosts-and-build-runners.md): the settings
//! `linux.k3s@1` (the cluster) and `linux.k3s_app@1` (a Helm chart on it), their checks and the
//! files the agent writes for them. Server and agent share the checks, so a policy that can't
//! work is refused when it is published.
//!
//! No secret goes through MyDM: an app names the Kubernetes secrets it waits for, and an admin
//! puts them on the cluster. Values that look like a GitLab token are refused, because a policy
//! is readable by every admin who may view policies and is kept in every old version.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const TYPE_NAME: &str = "linux.k3s";
pub const APP_TYPE_NAME: &str = "linux.k3s_app";

/// The label on every namespace the agent makes.
pub const LABEL: &str = "mydm.managed";
/// The first line of the unit file the agent writes: how it knows its own k3s.
pub const MARK: &str = "# Managed by the MyDM agent (linux.k3s@1)";
/// The largest Helm chart sent with a policy: it ends up inside one Kubernetes object.
pub const MAX_CHART: u64 = 700 * 1024;

/// `linux.k3s@1`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Cluster {
    /// `v1.37.3+k3s1`.
    #[serde(default)]
    pub version: Option<String>,
    /// Parts k3s leaves out (`traefik`, `servicelb`, …).
    #[serde(default)]
    pub disable: Vec<String>,
    /// More names and addresses for the API's certificate.
    #[serde(default)]
    pub tls_san: Vec<String>,
    #[serde(default)]
    pub max_pods: Option<u32>,
    /// Delete the cluster's data when the setting goes.
    #[serde(default)]
    pub remove_data: bool,
}

/// A Kubernetes secret an app waits for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Needed {
    pub name: String,
    #[serde(default)]
    pub entries: Vec<String>,
}

/// Limits for everything in an app's namespace together.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Limits {
    #[serde(default)]
    pub pods: Option<u32>,
    /// CPU cores requested, e.g. `8` or `500m`.
    #[serde(default)]
    pub cpu: Option<String>,
    /// Memory requested, e.g. `16Gi`.
    #[serde(default)]
    pub memory: Option<String>,
}

/// `linux.k3s_app@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct App {
    pub name: String,
    pub namespace: String,
    pub chart: String,
    /// The chart repository; not used when the chart comes from the content store (`mdm`).
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    /// The chart's values, as YAML.
    #[serde(default)]
    pub values: Option<String>,
    #[serde(default)]
    pub limits: Option<Limits>,
    #[serde(default)]
    pub needs: Vec<Needed>,
}

/// A Kubernetes object name (a DNS label).
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 53
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// A secret's name or entry: letters, digits, `-`, `_`, `.`, never an option.
fn entry(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with(['-', '.'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Whether a text holds what looks like a GitLab token (runner, personal, job, deploy).
pub fn holds_token(s: &str) -> bool {
    ["glrt-", "glrtr-", "glpat-", "glcbt-", "gldt-", "GR1348941"]
        .iter()
        .any(|p| {
            s.match_indices(p).any(|(i, _)| {
                s[i + p.len()..]
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
                    .count()
                    >= 10
            })
        })
}

/// The numbers of a k3s version: `v1.37.3+k3s1` is (1, 37, 3, 1).
pub fn parse_version(v: &str) -> Option<(u32, u32, u32, u32)> {
    let (core, build) = v.strip_prefix('v')?.split_once("+k3s")?;
    let mut n = core.split('.').map(|p| p.parse::<u32>().ok());
    let out = (n.next()??, n.next()??, n.next()??, build.parse().ok()?);
    n.next().is_none().then_some(out)
}

/// Why `from` can't be updated to `to`: Kubernetes supports neither going back nor skipping a
/// minor version.
pub fn refused_step(from: &str, to: &str) -> Option<String> {
    let (Some(f), Some(t)) = (parse_version(from), parse_version(to)) else {
        return Some(format!("can't compare the versions {from} and {to}"));
    };
    if t < f {
        return Some(format!(
            "k3s {from} is installed and can't go back to {to}: Kubernetes doesn't support downgrades"
        ));
    }
    if t.0 != f.0 || t.1 > f.1 + 1 {
        return Some(format!(
            "k3s {from} can't be updated to {to} in one step: install each minor version in turn ({}.{} next)",
            f.0,
            f.1 + 1
        ));
    }
    None
}

impl Cluster {
    /// The setting, checked.
    pub fn of(value: &Value) -> Result<Cluster, String> {
        let c: Cluster = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
        let packaged = value.pointer("/mdm/sha256").is_some();
        match &c.version {
            Some(v) if parse_version(v).is_none() => {
                return Err(format!(
                    "`version` is not a k3s version such as v1.37.3+k3s1: {v}"
                ))
            }
            None if packaged => {
                return Err("`version` is needed with the k3s program, e.g. v1.37.3+k3s1".into())
            }
            _ => {}
        }
        if let Some(d) = c.disable.iter().find(|d| !label(d)) {
            return Err(format!("`disable`: {d:?} is not a part of k3s"));
        }
        let host = |s: &&String| {
            s.is_empty()
                || s.len() > 253
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".:-".contains(&b))
        };
        if let Some(s) = c.tls_san.iter().find(host) {
            return Err(format!("`tls_san`: {s:?} is not a name or address"));
        }
        Ok(c)
    }

    /// k3s' configuration file. JSON is YAML, so no value needs quoting rules of its own.
    pub fn config(&self) -> String {
        let mut o = json!({"write-kubeconfig-mode": "0600"});
        if !self.disable.is_empty() {
            o["disable"] = json!(self.disable);
        }
        if !self.tls_san.is_empty() {
            o["tls-san"] = json!(self.tls_san);
        }
        if let Some(n) = self.max_pods {
            o["kubelet-arg"] = json!([format!("max-pods={n}")]);
        }
        format!(
            "{MARK}\n{}\n",
            serde_json::to_string_pretty(&o).unwrap_or_default()
        )
    }
}

/// The systemd unit of a single-node server, as k3s' own install script writes it.
pub fn unit() -> String {
    format!(
        "{MARK}\n\
[Unit]
Description=Lightweight Kubernetes (k3s), managed by MyDM
Documentation=https://k3s.io
Wants=network-online.target
After=network-online.target

[Install]
WantedBy=multi-user.target

[Service]
Type=notify
KillMode=process
Delegate=yes
User=root
LimitNOFILE=1048576
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
TimeoutStartSec=0
Restart=always
RestartSec=5s
ExecStartPre=-/sbin/modprobe br_netfilter
ExecStartPre=-/sbin/modprobe overlay
ExecStart=/usr/local/bin/k3s server
"
    )
}

impl App {
    /// The setting, checked.
    pub fn of(value: &Value) -> Result<App, String> {
        let a: App = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
        for (what, s) in [
            ("name", &a.name),
            ("namespace", &a.namespace),
            ("chart", &a.chart),
        ] {
            if !label(s) {
                return Err(format!(
                    "`{what}` is lower-case letters, digits and hyphens: {s:?}"
                ));
            }
        }
        if a.namespace.starts_with("kube-") || a.namespace == "default" {
            return Err(format!(
                "`namespace`: {} belongs to Kubernetes; give the app one of its own",
                a.namespace
            ));
        }
        let packaged = value.pointer("/mdm/sha256").is_some();
        match &a.repo {
            None if !packaged => {
                return Err("`repo` is needed unless the chart is uploaded".into());
            }
            Some(r) if !r.starts_with("https://") || r.contains([' ', '@', '\n', '"']) => {
                return Err("`repo` is an https address without a user name".into());
            }
            _ => {}
        }
        for n in &a.needs {
            if !entry(&n.name) || n.entries.iter().any(|e| !entry(e)) {
                return Err(format!("`needs`: {:?} is not a Kubernetes secret", n.name));
            }
        }
        if a.values.as_deref().is_some_and(holds_token) {
            return Err(
                "`values` holds a GitLab token. Keep it out of the policy: name the Kubernetes secret under `needs` and put the token there (docs/CONTAINER-HOSTS.md)".into(),
            );
        }
        Ok(a)
    }

    /// The namespace and its limits. Written before the chart, so the secrets the chart needs
    /// have somewhere to go. `own`: the namespace is MyDM's to make and label.
    pub fn base(&self, own: bool) -> String {
        let mut items = vec![];
        if own {
            items.push(json!({
                "apiVersion": "v1", "kind": "Namespace",
                "metadata": {"name": self.namespace, "labels": {LABEL: "true"}}
            }));
        }
        let mut hard = serde_json::Map::new();
        if let Some(l) = &self.limits {
            if let Some(n) = l.pods {
                hard.insert("pods".into(), json!(n.to_string()));
            }
            if let Some(c) = &l.cpu {
                hard.insert("requests.cpu".into(), json!(c));
            }
            if let Some(m) = &l.memory {
                hard.insert("requests.memory".into(), json!(m));
            }
        }
        if !hard.is_empty() {
            items.push(json!({
                "apiVersion": "v1", "kind": "ResourceQuota",
                "metadata": {"name": self.quota_name(), "namespace": self.namespace},
                "spec": {"hard": hard}
            }));
        }
        list(items)
    }

    pub fn quota_name(&self) -> String {
        format!("mydm-{}", self.name)
    }

    /// The chart as k3s' Helm controller takes it; `packed` is the chart itself, in base64.
    pub fn chart(&self, packed: Option<&str>) -> String {
        let mut spec = json!({"targetNamespace": self.namespace});
        match packed {
            Some(c) => spec["chartContent"] = json!(c),
            None => {
                spec["chart"] = json!(self.chart);
                spec["repo"] = json!(self.repo);
                if let Some(v) = &self.version {
                    spec["version"] = json!(v);
                }
            }
        }
        if let Some(v) = self.values.as_deref().filter(|v| !v.trim().is_empty()) {
            spec["valuesContent"] = json!(v);
        }
        list(vec![json!({
            "apiVersion": "helm.cattle.io/v1", "kind": "HelmChart",
            "metadata": {"name": self.name, "namespace": "kube-system"},
            "spec": spec
        })])
    }
}

fn list(items: Vec<Value>) -> String {
    let l = json!({"apiVersion": "v1", "kind": "List", "items": items});
    format!("{}\n", serde_json::to_string_pretty(&l).unwrap_or_default())
}

/// What is wrong with a published setting of these types; `None` for every other type.
pub fn problem(type_name: &str, value: &Value) -> Option<String> {
    match type_name {
        TYPE_NAME => Cluster::of(value).err(),
        APP_TYPE_NAME => App::of(value).err(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_step_one_minor_at_a_time() {
        assert_eq!(parse_version("v1.37.3+k3s1"), Some((1, 37, 3, 1)));
        for bad in ["1.37.3+k3s1", "v1.37+k3s1", "v1.37.3", "v1.37.3.1+k3s1"] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
        assert_eq!(refused_step("v1.36.9+k3s2", "v1.37.3+k3s1"), None);
        assert_eq!(refused_step("v1.37.3+k3s1", "v1.37.3+k3s2"), None);
        assert!(refused_step("v1.35.1+k3s1", "v1.37.3+k3s1")
            .unwrap()
            .contains("1.36 next"));
        assert!(refused_step("v1.37.3+k3s1", "v1.37.2+k3s1")
            .unwrap()
            .contains("go back"));
    }

    #[test]
    fn the_configuration_is_yaml_made_of_json() {
        let c = Cluster::of(
            &json!({"disable": ["traefik"], "tls_san": ["ci.example.com"],
            "max_pods": 60, "later": 1}),
        )
        .unwrap();
        let text = c.config();
        let (mark, body) = text.split_once('\n').unwrap();
        assert_eq!(mark, MARK);
        let v: Value = serde_json::from_str(body).unwrap();
        assert_eq!(v["disable"], json!(["traefik"]));
        assert_eq!(v["kubelet-arg"], json!(["max-pods=60"]));
        assert_eq!(v["write-kubeconfig-mode"], "0600");
        assert!(unit().starts_with(MARK));
        let packed = json!({"mdm": {"sha256": "ab"}});
        assert!(Cluster::of(&packed).unwrap_err().contains("version"));
        assert!(Cluster::of(&json!({"tls_san": ["a b"]})).is_err());
    }

    fn runner() -> Value {
        json!({"name": "gitlab-runner", "namespace": "gitlab-runner", "chart": "gitlab-runner",
            "repo": "https://charts.gitlab.io", "version": "0.95.2", "values": "concurrent: 4\n",
            "limits": {"pods": 12},
            "needs": [{"name": "gitlab-runner-token", "entries": ["runner-token"]}]})
    }

    #[test]
    fn an_app_is_a_namespace_a_quota_and_a_chart() {
        let a = App::of(&runner()).unwrap();
        let base: Value = serde_json::from_str(&a.base(true)).unwrap();
        assert_eq!(base["items"][0]["metadata"]["labels"][LABEL], "true");
        assert_eq!(base["items"][1]["spec"]["hard"], json!({"pods": "12"}));
        let chart: Value = serde_json::from_str(&a.chart(None)).unwrap();
        let spec = &chart["items"][0]["spec"];
        assert_eq!(spec["repo"], "https://charts.gitlab.io");
        assert_eq!(spec["valuesContent"], "concurrent: 4\n");
        let packed: Value = serde_json::from_str(&a.chart(Some("AAAA"))).unwrap();
        assert_eq!(packed["items"][0]["spec"]["chartContent"], "AAAA");
        assert!(packed["items"][0]["spec"].get("repo").is_none());
    }

    #[test]
    fn unsafe_apps_are_refused() {
        let with = |k: &str, v: Value| {
            let mut r = runner();
            r[k] = v;
            App::of(&r)
        };
        assert!(with("namespace", json!("kube-system")).is_err());
        assert!(with("name", json!("../x")).is_err());
        assert!(with("repo", json!("http://charts.example.com")).is_err());
        assert!(with("needs", json!([{"name": "--all"}])).is_err());
        // A made-up token, in the shape GitLab gives them.
        let token = format!("runnerToken: {}{}", "glrt-", "x".repeat(20));
        let e = with("values", json!(token)).unwrap_err();
        assert!(e.contains("token") && !e.contains("xxxx"), "{e}");
        assert!(with("values", json!("# a glrt- token goes in the secret")).is_ok());
        assert_eq!(problem("linux.sysctl", &json!({})), None);
    }
}
