// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `linux.helm_release@1`: upgrades a Helm app somebody installed on this device's cluster to the
//! approved chart and keeps its settings (docs/design/helm-and-container-updates.md, "Helm apps").
//!
//! - Helm itself does the work, with `--reset-then-reuse-values`: the new chart's defaults with
//!   the person's own values on top. It waits until everything is ready and goes back by itself
//!   when it isn't. Afterwards the values of both revisions are compared, and a difference also
//!   goes back.
//! - Helm runs as a systemd unit of its own, so an upgrade of many minutes neither holds up the
//!   agent's round nor dies with it. The next rounds read the result from Helm's own history.
//! - The app's values may hold passwords: they are read into memory only, to compare them and to
//!   take them out of Helm's messages. Never log or store them.
//! - Nothing is ever installed or removed here: a device without the app has nothing to do, and
//!   an app whose setting goes keeps running.

use super::{applications, Applied, Plugin};
use crate::containers::kubernetes::{control_planes, ControlPlane};
use crate::sys::{Output, Sys};
use mdm_core::helm_release::{compare, redact, secrets_in, split_chart, Release, MAX_CHART};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::path::Path;

pub struct HelmRelease;

/// Where Helm from the content store goes: a folder whose programs systemd may start under
/// SELinux.
const OWN_HELM: &str = "/usr/local/bin/mydm-helm";
/// Helm somebody installed, used where the setting brings none.
const INSTALLED: &[&str] = &["/usr/local/bin/helm", "/usr/bin/helm", "/snap/bin/helm"];
/// Helm's messages and caches while it runs; gone with a restart.
const RUN_DIR: &str = "/run/mydm-helm";

fn report(state: SettingState, detail: impl Into<String>, record: Option<Value>) -> Applied {
    Applied {
        state,
        detail: Some(detail.into()),
        record,
    }
}

/// One revision of a release, from `helm history`.
#[derive(Debug, Clone)]
struct Revision {
    number: u64,
    status: String,
    chart: String,
    version: Option<String>,
    description: String,
}

struct Helm<'a> {
    sys: &'a dyn Sys,
    program: String,
    major: u64,
    cluster: ControlPlane,
    r: &'a Release,
}

/// Helm's major and minor version, from `v3.19.0+g3d8990f`.
fn version_of(text: &str) -> Option<(u64, u64)> {
    let mut n = text.trim().strip_prefix('v')?.split('.');
    Some((n.next()?.parse().ok()?, n.next()?.parse().ok()?))
}

/// Helm finds no plugins, settings or caches of root's home folder.
const ENV: &[(&str, &str)] = &[
    ("HELM_PLUGINS", "/run/mydm-helm/plugins"),
    ("HELM_CONFIG_HOME", "/run/mydm-helm/config"),
    ("HELM_CACHE_HOME", "/run/mydm-helm/cache"),
    ("HELM_DATA_HOME", "/run/mydm-helm/data"),
];

/// Whether a file of `helm.files` is for this processor.
fn is_for(file: &Value, cpu: Option<String>) -> bool {
    let cpu = cpu.and_then(|c| mdm_core::arch::normalise(&c).map(|a| a.to_string()));
    cpu.is_some() && file["arch"].as_str() == cpu.as_deref()
}

/// The Helm this device downloads, for the content cache.
pub fn wanted_program(value: &Value) -> Option<&Value> {
    static CPU: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let cpu = CPU.get_or_init(|| crate::cpu::native(&crate::sys::OsSys::new()));
    let files = value.pointer("/helm/files")?.as_array()?;
    files.iter().find(|f| is_for(f, cpu.clone()))
}

/// Whether this device runs the control plane of a cluster, for the content cache.
pub fn has_cluster() -> bool {
    !control_planes(&crate::sys::OsSys::new()).is_empty()
}

/// The setting's own Helm for this processor (`helm.files`), or one that is installed.
fn find_program(sys: &dyn Sys, value: &Value) -> Result<String, Applied> {
    let files = value.pointer("/helm/files").and_then(Value::as_array);
    let Some(files) = files.filter(|f| !f.is_empty()) else {
        return INSTALLED
            .iter()
            .find(|p| sys.path_exists(Path::new(p)))
            .map(|p| p.to_string())
            .ok_or_else(|| {
                Applied::failed(
                    "Helm isn't on this device, and the setting brings none",
                    None,
                )
            });
    };
    let Some(f) = files.iter().find(|f| is_for(f, crate::cpu::native(sys))) else {
        return Err(report(
            SettingState::Unsupported,
            "the setting has no Helm for this processor",
            None,
        ));
    };
    let Some(path) = f["local_path"].as_str() else {
        return Err(report(
            SettingState::Pending,
            "waiting for Helm to download",
            None,
        ));
    };
    let fail = |e: String| Applied::failed(format!("{OWN_HELM}: {e}"), None);
    let new = sys
        .read(Path::new(path))
        .map_err(|e| fail(e.to_string()))?
        .ok_or_else(|| fail("the downloaded file is gone".into()))?;
    if sys
        .read(Path::new(OWN_HELM))
        .map_err(|e| fail(e.to_string()))?
        .as_ref()
        != Some(&new)
    {
        sys.write(Path::new(OWN_HELM), &new, 0o755)
            .map_err(|e| fail(e.to_string()))?;
    }
    Ok(OWN_HELM.into())
}

/// What a cluster's objects say about who owns the release; `None` when nobody does.
fn owner(
    cluster: &ControlPlane,
    sys: &dyn Sys,
    r: &Release,
) -> Result<Option<&'static str>, String> {
    // Kind, what owns it, and one line per object: namespace, name.
    const KINDS: &[(&str, &str, &str)] = &[
        (
            "helmcharts.helm.cattle.io",
            "k3s' own Helm controller (a HelmChart object)",
            "go-template={{range .items}}{{with .spec.targetNamespace}}{{.}}{{else}}{{.metadata.namespace}}{{end}} {{.metadata.name}}\n{{end}}",
        ),
        (
            "helmreleases.helm.toolkit.fluxcd.io",
            "Flux (a HelmRelease object)",
            "go-template={{range .items}}{{with .spec.targetNamespace}}{{.}}{{else}}{{.metadata.namespace}}{{end}} {{with .spec.releaseName}}{{.}}{{else}}{{with .spec.targetNamespace}}{{.}}-{{end}}{{.metadata.name}}{{end}}\n{{end}}",
        ),
    ];
    for (kind, who, template) in KINDS {
        let o = cluster
            .kubectl(
                sys,
                &["get", kind, "--all-namespaces", "--output", template],
            )
            .map_err(|e| e.to_string())?;
        if !o.ok() {
            // The cluster doesn't know this kind, so nobody uses it.
            if o.text().contains("the server doesn't have a resource type") {
                continue;
            }
            return Err(o.text());
        }
        let ours = format!("{} {}", r.namespace, r.name);
        if o.stdout.lines().any(|l| l.trim() == ours) {
            return Ok(Some(who));
        }
    }
    Ok(None)
}

impl Helm<'_> {
    fn args<'b>(&'b self, command: &[&'b str]) -> Vec<&'b str> {
        let mut a = command.to_vec();
        a.extend([
            "--namespace",
            &self.r.namespace,
            "--kubeconfig",
            &self.cluster.kubeconfig,
        ]);
        a
    }

    fn run(&self, command: &[&str]) -> std::io::Result<Output> {
        self.sys.run_env(&self.program, &self.args(command), ENV)
    }

    /// Every revision Helm still has, newest last; empty when there is no such release.
    fn history(&self) -> Result<Vec<Revision>, String> {
        let o = self
            .run(&["history", &self.r.name, "--output", "json"])
            .map_err(|e| e.to_string())?;
        if !o.ok() {
            return match o.text() {
                t if t.contains("release: not found") => Ok(vec![]),
                t => Err(t),
            };
        }
        let list: Vec<Value> =
            serde_json::from_str(&o.stdout).map_err(|_| "Helm's answer can't be read")?;
        let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let mut out: Vec<Revision> = list
            .iter()
            .filter_map(|v| {
                let (chart, version) = split_chart(&s(&v["chart"]));
                Some(Revision {
                    number: v["revision"].as_u64()?,
                    status: s(&v["status"]),
                    chart,
                    version,
                    description: s(&v["description"]),
                })
            })
            .collect();
        out.sort_by_key(|r| r.number);
        Ok(out)
    }

    /// The values the person set, as one revision has them. For memory only.
    fn values(&self, revision: u64) -> Option<Value> {
        let n = revision.to_string();
        let o = self
            .run(&[
                "get",
                "values",
                &self.r.name,
                "--revision",
                &n,
                "--output",
                "json",
            ])
            .ok()
            .filter(|o| o.ok())?;
        serde_json::from_str(&o.stdout).ok()
    }

    fn unit(&self) -> String {
        format!(
            "mydm-helm-{}-{}-{}",
            self.cluster.key, self.r.namespace, self.r.name
        )
    }

    fn messages(&self) -> String {
        format!("{RUN_DIR}/{}.txt", self.unit())
    }

    fn busy(&self) -> bool {
        self.sys
            .run(
                "systemctl",
                &["is-active", &format!("{}.service", self.unit())],
            )
            .is_ok_and(|o| o.ok() || o.stdout.trim() == "activating")
    }

    /// Starts Helm as a unit of its own.
    fn start(&self, command: &[&str]) -> Result<(), String> {
        let messages = self.messages();
        // Only root reads Helm's messages: they can quote a value.
        self.sys
            .write(Path::new(&messages), b"", 0o600)
            .map_err(|e| format!("{messages}: {e}"))?;
        let mut a: Vec<String> = [
            "--unit",
            &self.unit(),
            "--collect",
            "--quiet",
            "--property",
            "UMask=0077",
            "--property",
            "StandardOutput=null",
            "--property",
            &format!("StandardError=append:{messages}"),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        a.extend(ENV.iter().map(|(k, v)| format!("--setenv={k}={v}")));
        a.extend(["--".into(), self.program.clone()]);
        a.extend(self.args(command).iter().map(|s| s.to_string()));
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        match self.sys.run("systemd-run", &a) {
            Ok(o) if o.ok() => Ok(()),
            Ok(o) => Err(o.text()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn upgrade(&self, chart: &str) -> Result<(), String> {
        let timeout = format!("{}m", self.r.timeout_minutes);
        self.start(&[
            "upgrade",
            &self.r.name,
            chart,
            "--reset-then-reuse-values",
            "--wait",
            "--timeout",
            &timeout,
            // Go back by itself when it fails; Helm 4 renamed it.
            if self.major >= 4 {
                "--rollback-on-failure"
            } else {
                "--atomic"
            },
        ])
    }

    fn roll_back(&self, to: u64) -> Result<(), String> {
        let timeout = format!("{}m", self.r.timeout_minutes);
        let to = to.to_string();
        self.start(&[
            "rollback",
            &self.r.name,
            &to,
            "--wait",
            "--timeout",
            &timeout,
        ])
    }

    /// Why the last attempt failed, without anything from the app's values. `from`: the revision
    /// that ran before.
    fn why(&self, history: &[Revision], from: u64) -> String {
        let Some(values) = self.values(from) else {
            // Without the values nothing could be taken out, so nothing is quoted.
            return "Helm's message is on the device only (helm history)".into();
        };
        let secrets = secrets_in(&values);
        let said = history
            .iter()
            .find(|h| h.number > from && h.status == "failed")
            .map(|h| h.description.clone())
            .or_else(|| {
                let t = self.sys.read_string(Path::new(&self.messages())).ok()??;
                // Warnings come before the error.
                let at = t.rfind("Error:").unwrap_or(0);
                Some(t[at..].to_string()).filter(|t| !t.trim().is_empty())
            });
        match said {
            Some(s) => redact(&s, &secrets),
            None => "Helm gave no reason".into(),
        }
    }

    /// How many pods that hold the upgrade run now.
    fn holding(&self, selector: &str) -> Result<usize, String> {
        let o = self
            .cluster
            .kubectl(
                self.sys,
                &[
                    "get",
                    "pods",
                    "--all-namespaces",
                    "--selector",
                    selector,
                    "--field-selector",
                    "status.phase=Running",
                    "--output",
                    "name",
                ],
            )
            .map_err(|e| e.to_string())?;
        if !o.ok() {
            return Err(o.text());
        }
        Ok(o.stdout.lines().filter(|l| !l.trim().is_empty()).count())
    }
}

impl HelmRelease {
    fn round(&self, sys: &dyn Sys, id: &str, value: &Value, r: &Release, prev: &Value) -> Applied {
        let keep = || Some(prev.clone()).filter(|p| p.is_object());
        let pending = |d: String| report(SettingState::Pending, d, keep());
        let here = control_planes(sys);
        let mut chosen = here
            .into_iter()
            .filter(|c| r.cluster.as_deref().is_none_or(|k| k == c.key));
        let Some(cluster) = chosen.next() else {
            return report(
                SettingState::Compliant,
                "no such Kubernetes on this device",
                None,
            );
        };
        if chosen.next().is_some() {
            return Applied::failed(
                "this device has several clusters: name one in the setting",
                keep(),
            );
        }
        let program = match find_program(sys, value) {
            Ok(p) => p,
            Err(a) => {
                return Applied {
                    record: keep(),
                    ..a
                }
            }
        };
        // 3.14 was the first with --reset-then-reuse-values.
        let major = match sys.run_env(&program, &["version", "--template", "{{.Version}}"], ENV) {
            Ok(o) => match version_of(&o.stdout) {
                Some(v) if v >= (3, 14) => v.0,
                Some((a, b)) => {
                    return Applied::failed(
                        format!("Helm {a}.{b} on this device is too old: 3.14 or newer keeps an app's settings"),
                        keep(),
                    )
                }
                None => return Applied::failed(format!("{program} doesn't run"), keep()),
            },
            Err(e) => return Applied::failed(format!("{program}: {e}"), keep()),
        };
        let h = Helm {
            sys,
            program,
            major,
            cluster,
            r,
        };
        if h.busy() {
            return pending(format!("{} is being updated to {}", r.name, r.version));
        }
        let history = match h.history() {
            Ok(x) => x,
            // The message of a cluster that doesn't answer holds addresses, not values.
            Err(e) => return pending(format!("the cluster doesn't answer: {}", redact(&e, &[]))),
        };
        let Some(last) = history.last() else {
            return report(
                SettingState::Compliant,
                format!("{} isn't installed on this device", r.name),
                None,
            );
        };
        let tried = Some(&prev["tried"]).filter(|t| {
            t["version"] == r.version.as_str()
                && t["sha256"] == value["mdm"]["sha256"]
                && t["attempt"] == r.attempt
        });
        let before = tried.and_then(|t| t["from"].as_u64());

        // Helm was stopped in the middle (power cut): the app goes back to what ran before.
        if last.status.starts_with("pending-") || last.status == "uninstalling" {
            let Some(from) = before.filter(|_| last.status != "uninstalling") else {
                return pending(format!("somebody else's Helm is working on {}", r.name));
            };
            return match h.roll_back(from) {
                Ok(()) => pending(format!(
                    "the update of {} was interrupted: going back to the version before",
                    r.name
                )),
                Err(e) => Applied::failed(
                    format!(
                        "the interrupted update can't be undone: {}",
                        redact(&e, &[])
                    ),
                    keep(),
                ),
            };
        }
        // What runs: a failed revision on top doesn't count, Helm goes on from the one below.
        let Some(now) = history.iter().rev().find(|x| x.status == "deployed") else {
            return Applied::failed(
                format!("{} has no working version to update from", r.name),
                keep(),
            );
        };
        if now.chart != r.chart {
            return Applied::failed(
                format!("{} is the chart {}, not {}", r.name, now.chart, r.chart),
                keep(),
            );
        }
        let have = now.version.clone().unwrap_or_default();
        let step = compare(&have, &r.version);
        if step == Some(Ordering::Equal) {
            let Some(from) = before.filter(|b| *b < now.number) else {
                return Applied::ok(false, Some(json!({})));
            };
            // The settings must be what they were. A revision Helm dropped can't be compared.
            return match (h.values(from), h.values(now.number)) {
                (Some(a), Some(b)) if a != b => match h.roll_back(from) {
                    Ok(()) => Applied::failed(
                        format!(
                            "the settings of {} changed with the update, so the version before comes back",
                            r.name
                        ),
                        keep(),
                    ),
                    Err(e) => Applied::failed(
                        format!("the settings changed and going back failed: {}", redact(&e, &[])),
                        keep(),
                    ),
                },
                _ => {
                    let _ = sys.remove(Path::new(&h.messages()));
                    Applied::ok(true, Some(json!({})))
                }
            };
        }
        if let Some(from) = before {
            // Tried, and the old version runs: not again until an admin says so.
            return Applied::failed(
                format!(
                    "the update from {have} to {} failed and {} runs as before: {}",
                    r.version,
                    r.name,
                    h.why(&history, from)
                ),
                keep(),
            );
        }
        match step {
            None => {
                return Applied::failed(
                    format!(
                        "{} runs the chart version {have}, which can't be compared",
                        r.name
                    ),
                    keep(),
                )
            }
            Some(Ordering::Greater) if !r.allow_downgrade => {
                return report(
                    SettingState::Compliant,
                    format!("{} already runs the newer chart {have}", r.name),
                    Some(json!({})),
                )
            }
            _ => {}
        }
        match owner(&h.cluster, sys, r) {
            Ok(None) => {}
            Ok(Some(who)) => {
                return Applied::failed(
                    format!("{} belongs to {who}: update it there", r.name),
                    keep(),
                )
            }
            Err(e) => return pending(format!("the cluster doesn't answer: {}", redact(&e, &[]))),
        }
        let Some(chart) = value.pointer("/mdm/local_path").and_then(Value::as_str) else {
            return pending("waiting for the chart to download".into());
        };
        match sys.read(Path::new(chart)) {
            // A gzip file: anything else Helm might take for a folder or an address.
            Ok(Some(d)) if d.starts_with(&[0x1f, 0x8b]) && d.len() as u64 <= MAX_CHART => {}
            Ok(Some(_)) => return Applied::failed("the approved file is not a Helm chart", keep()),
            _ => return Applied::failed("the downloaded chart can't be read", keep()),
        }
        let mut record = prev.as_object().cloned().unwrap_or_default();
        if let Some(held) =
            applications::held(id, &have, Some(&r.version), Value::Object(record.clone()))
        {
            return held;
        }
        if let Some(selector) = &r.wait_for_pods {
            let running = match h.holding(selector) {
                Ok(n) => n,
                Err(e) => {
                    return pending(format!("the cluster doesn't answer: {}", redact(&e, &[])))
                }
            };
            let now = crate::clock::now().timestamp();
            let since = record
                .get("waiting")
                .filter(|w| w["version"] == r.version.as_str())
                .and_then(|w| w["since"].as_i64())
                .unwrap_or(now);
            if running > 0 && now - since < i64::from(r.wait_hours) * 3600 {
                record.insert(
                    "waiting".into(),
                    json!({"version": r.version, "since": since}),
                );
                return report(
                    SettingState::Pending,
                    format!(
                        "update from {have} to {}: waiting for {running} running jobs",
                        r.version
                    ),
                    Some(Value::Object(record)),
                );
            }
        }
        record.remove("waiting");
        record.insert(
            "tried".into(),
            json!({"version": r.version, "sha256": value["mdm"]["sha256"], "attempt": r.attempt,
                "from": now.number}),
        );
        let record = Some(Value::Object(record));
        match h.upgrade(chart) {
            Ok(()) => report(
                SettingState::Pending,
                format!("{} is being updated from {have} to {}", r.name, r.version),
                record,
            ),
            // Not started, so not tried.
            Err(e) => Applied::failed(format!("Helm doesn't start: {}", redact(&e, &[])), keep()),
        }
    }
}

impl Plugin for HelmRelease {
    fn name(&self) -> &'static str {
        mdm_core::helm_release::TYPE_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        (sys.platform() == Platform::Linux && !sys.path_exists(Path::new("/run/systemd/system")))
            .then(|| "needs a Linux system that runs systemd".into())
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        match Release::of(value) {
            Ok(r) => self.round(sys, id, value, &r, prev.unwrap_or(&Value::Null)),
            Err(e) => Applied::failed(e, prev.cloned()),
        }
    }
    /// The app is the person's: it keeps running as it is. Only the Helm program goes.
    fn remove(&self, sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        sys.remove(Path::new(OWN_HELM))
            .map_err(|e| format!("{OWN_HELM}: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const CHART: &str = "/cache/chart.tgz";
    const UPGRADE: &str = "systemd-run --unit mydm-helm-k3s-ci-gitlab-runner";

    fn setting(version: &str) -> Value {
        json!({"cluster": "k3s", "namespace": "ci", "name": "gitlab-runner",
            "chart": "gitlab-runner", "version": version,
            "mdm": {"sha256": "ab".repeat(32), "size": 3, "local_path": CHART}})
    }

    /// `(revision, status, chart version, description)`, newest last.
    fn history(sys: &FakeSys, revisions: &[(u64, &str, &str, &str)]) {
        let l: Vec<Value> = revisions
            .iter()
            .map(|(n, status, v, d)| {
                json!({"revision": n, "status": status, "description": d,
                "chart": format!("gitlab-runner-{v}"), "app_version": "19"})
            })
            .collect();
        sys.answer("/usr/local/bin/helm history", 0, &json!(l).to_string());
    }

    fn values(sys: &FakeSys, revision: u64, v: Value) {
        sys.answer(
            &format!("/usr/local/bin/helm get values gitlab-runner --revision {revision} "),
            0,
            &v.to_string(),
        );
    }

    fn device() -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/local/bin/k3s", "x");
        sys.put("/etc/rancher/k3s/k3s.yaml", "x");
        sys.put("/usr/local/bin/helm", "x");
        sys.files
            .lock()
            .unwrap()
            .insert(CHART.into(), vec![0x1f, 0x8b, 8]);
        sys.answer("systemctl is-active", 3, "inactive\n");
        sys.answer("/usr/local/bin/helm version", 0, "v3.19.0");
        history(&sys, &[(4, "deployed", "0.95.2", "Upgrade complete")]);
        sys
    }

    fn apply(
        sys: &FakeSys,
        v: &Value,
        prev: Option<&Value>,
    ) -> (SettingState, String, Option<Value>) {
        let a = HelmRelease.apply(sys, "r", v, prev);
        (a.state, a.detail.unwrap_or_default(), a.record)
    }

    fn upgrades(sys: &FakeSys) -> Vec<String> {
        sys.ran()
            .into_iter()
            .filter(|c| c.starts_with(UPGRADE))
            .collect()
    }

    #[test]
    fn the_approved_chart_goes_in_with_the_old_settings() {
        let sys = device();
        let (s, d, rec) = apply(&sys, &setting("0.96.0"), None);
        assert_eq!(s, SettingState::Pending, "{d}");
        let u = upgrades(&sys);
        assert_eq!(u.len(), 1);
        for part in [
            "upgrade gitlab-runner /cache/chart.tgz --reset-then-reuse-values --wait --timeout 10m --atomic",
            "--namespace ci --kubeconfig /etc/rancher/k3s/k3s.yaml",
            "StandardOutput=null",
        ] {
            assert!(u[0].contains(part), "{}", u[0]);
        }
        // Running: left alone.
        sys.answer("systemctl is-active", 0, "active\n");
        let (s, d, rec) = apply(&sys, &setting("0.96.0"), rec.as_ref());
        assert_eq!(s, SettingState::Pending);
        assert!(d.contains("is being updated"));
        // Done, with the same values.
        sys.answer("systemctl is-active", 3, "inactive\n");
        history(
            &sys,
            &[
                (4, "superseded", "0.95.2", ""),
                (5, "deployed", "0.96.0", ""),
            ],
        );
        for n in [4, 5] {
            values(&sys, n, json!({"runnerToken": "tok-12345"}));
        }
        let (s, d, rec) = apply(&sys, &setting("0.96.0"), rec.as_ref());
        assert_eq!(s, SettingState::Applied, "{d}");
        assert_eq!(rec, Some(json!({})));
        assert_eq!(upgrades(&sys).len(), 1);
    }

    #[test]
    fn a_failed_update_is_told_without_secrets_and_not_repeated() {
        let sys = device();
        let (.., rec) = apply(&sys, &setting("0.96.0"), None);
        values(&sys, 4, json!({"runnerToken": "tok-12345"}));
        history(
            &sys,
            &[
                (4, "superseded", "0.95.2", ""),
                (
                    5,
                    "failed",
                    "0.96.0",
                    "Upgrade failed: bad value \"tok-12345\"",
                ),
                (6, "deployed", "0.95.2", "Rollback to 4"),
            ],
        );
        let (s, d, rec) = apply(&sys, &setting("0.96.0"), rec.as_ref());
        assert_eq!(s, SettingState::Failed);
        assert!(
            d.contains("runs as before") && d.contains("bad value \"***\""),
            "{d}"
        );
        assert!(!rec.as_ref().unwrap().to_string().contains("tok-"));
        apply(&sys, &setting("0.96.0"), rec.as_ref());
        assert_eq!(upgrades(&sys).len(), 1, "not again by itself");
        let mut again = setting("0.96.0");
        again["attempt"] = json!(1);
        apply(&sys, &again, rec.as_ref());
        assert_eq!(upgrades(&sys).len(), 2);
    }

    #[test]
    fn changed_settings_and_interruptions_go_back() {
        let sys = device();
        let (.., rec) = apply(&sys, &setting("0.96.0"), None);
        history(
            &sys,
            &[
                (4, "superseded", "0.95.2", ""),
                (5, "deployed", "0.96.0", ""),
            ],
        );
        values(&sys, 4, json!({"concurrent": 4}));
        values(&sys, 5, json!({}));
        let (s, d, _) = apply(&sys, &setting("0.96.0"), rec.as_ref());
        assert_eq!(s, SettingState::Failed, "{d}");
        assert!(upgrades(&sys)[1].contains("rollback gitlab-runner 4 --wait"));
        // A power cut in the middle.
        history(
            &sys,
            &[
                (4, "deployed", "0.95.2", ""),
                (5, "pending-upgrade", "0.96.0", ""),
            ],
        );
        let (s, d, _) = apply(&sys, &setting("0.96.0"), rec.as_ref());
        assert_eq!(s, SettingState::Pending);
        assert!(d.contains("interrupted"));
        assert!(upgrades(&sys)[2].contains("rollback gitlab-runner 4"));
        // Not ours: hands off.
        let (_, d, _) = apply(&sys, &setting("0.96.0"), None);
        assert!(d.contains("somebody else's"));
        assert_eq!(upgrades(&sys).len(), 3);
    }

    #[test]
    fn what_is_not_ours_to_update_stays() {
        let none = |sys: &FakeSys| assert!(upgrades(sys).is_empty(), "{:?}", upgrades(sys));
        // Another chart under that name.
        let sys = device();
        let mut v = setting("0.96.0");
        v["chart"] = json!("nginx");
        let (s, d, _) = apply(&sys, &v, None);
        assert!(s == SettingState::Failed && d.contains("is the chart gitlab-runner"));
        none(&sys);
        // k3s' own controller has it.
        let sys = device();
        sys.answer(
            "/usr/local/bin/k3s kubectl --request-timeout=20s get helmcharts.helm.cattle.io",
            0,
            "kube-system traefik\nci gitlab-runner\n",
        );
        let (s, d, _) = apply(&sys, &setting("0.96.0"), None);
        assert!(s == SettingState::Failed && d.contains("HelmChart"), "{d}");
        none(&sys);
        // A newer one, put there by hand.
        let sys = device();
        let (s, d, _) = apply(&sys, &setting("0.94.0"), None);
        assert!(s == SettingState::Compliant && d.contains("newer"));
        none(&sys);
        // Not installed, and no cluster at all.
        let sys = device();
        sys.answer("/usr/local/bin/helm history", 0, "[]");
        assert_eq!(
            apply(&sys, &setting("0.96.0"), None).0,
            SettingState::Compliant
        );
        let sys = FakeSys::new(Platform::Linux);
        assert_eq!(
            apply(&sys, &setting("0.96.0"), None).0,
            SettingState::Compliant
        );
        none(&sys);
        // Helm too old to keep the settings.
        let sys = device();
        sys.answer("/usr/local/bin/helm version", 0, "v3.13.3");
        assert!(apply(&sys, &setting("0.96.0"), None).1.contains("too old"));
        none(&sys);
    }

    #[test]
    fn running_jobs_hold_the_update_for_a_while() {
        let sys = device();
        sys.answer(
            "/usr/local/bin/k3s kubectl --request-timeout=20s get pods",
            0,
            "pod/runner-a\npod/runner-b\n",
        );
        let mut v = setting("0.96.0");
        v["wait_for_pods"] = json!("job.runner.gitlab.com/pod");
        let (s, d, rec) = apply(&sys, &v, None);
        assert_eq!(s, SettingState::Pending);
        assert!(d.contains("2 running jobs"), "{d}");
        assert!(upgrades(&sys).is_empty());
        v["wait_hours"] = json!(0);
        apply(&sys, &v, rec.as_ref());
        assert_eq!(upgrades(&sys).len(), 1);
    }
}
