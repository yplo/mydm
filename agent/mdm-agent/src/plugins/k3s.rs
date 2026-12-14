// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `linux.k3s@1` and `linux.k3s_app@1`: a single-node Kubernetes (k3s) on a Linux device and Helm
//! charts on it (docs/design/container-hosts-and-build-runners.md). The k3s program comes from
//! the MDM's content store; k3s itself installs the charts from manifests the agent puts in its
//! manifests folder. A k3s somebody else installed is never taken over, though apps may go on it.
//!
//! An app's secrets are never in the policy: the agent makes the namespace, then waits until the
//! Kubernetes secrets the app names are there. It reads only their entries' names, never a value.

use super::{applications, conf, Applied, Plugin};
use crate::sys::Sys;
use mdm_core::k3s::{self, App, Cluster, LABEL, MARK};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Map, Value};
use std::path::Path;

pub struct K3s;
pub struct K3sApp;

const BIN: &str = "/usr/local/bin/k3s";
const UNIT: &str = "/etc/systemd/system/k3s.service";
const AGENT_UNIT: &str = "/etc/systemd/system/k3s-agent.service";
const CONFIG: &str = "/etc/rancher/k3s/config.yaml.d/50-mydm.yaml";
const IMAGES: &str = "/var/lib/rancher/k3s/agent/images";
const MANIFESTS: &str = "/var/lib/rancher/k3s/server/manifests";
/// Installed by the `k3s-selinux` package.
const SELINUX_POLICY: &str = "/usr/share/selinux/packages/k3s.pp";

/// One line per workload: name, ready, wanted.
const READY: &str = "go-template={{range .items}}{{.metadata.name}} {{with .status.readyReplicas}}{{.}}{{else}}{{with .status.numberReady}}{{.}}{{else}}0{{end}}{{end}} {{with .spec.replicas}}{{.}}{{else}}{{with .status.desiredNumberScheduled}}{{.}}{{else}}0{{end}}{{end}}\n{{end}}";

fn state(state: SettingState, detail: impl Into<String>, record: Option<Value>) -> Applied {
    Applied {
        state,
        detail: Some(detail.into()),
        record,
    }
}

fn pending(detail: impl Into<String>, record: Option<Value>) -> Applied {
    state(SettingState::Pending, detail, record)
}

/// `kubectl` as k3s brings it, with a limit so a busy cluster can't hold up the round.
fn kubectl(sys: &dyn Sys, args: &[&str]) -> Result<String, String> {
    let mut all = vec!["kubectl", "--request-timeout=20s"];
    all.extend(args);
    match sys.run(BIN, &all) {
        Ok(o) if o.ok() => Ok(o.stdout),
        Ok(o) => Err(o.text()),
        Err(e) => Err(e.to_string()),
    }
}

fn running(sys: &dyn Sys) -> bool {
    sys.run("systemctl", &["is-active", "k3s.service"])
        .is_ok_and(|o| o.ok())
}

/// The installed version: `k3s --version` prints `k3s version v1.37.3+k3s1 (…)`.
fn installed(sys: &dyn Sys) -> Option<String> {
    if !sys.path_exists(Path::new(BIN)) {
        return None;
    }
    let o = sys.run(BIN, &["--version"]).ok()?;
    o.stdout
        .split_whitespace()
        .find(|w| k3s::parse_version(w).is_some())
        .map(String::from)
}

/// A k3s this agent didn't install: a unit without its mark, or a program it has no record of.
fn foreign(sys: &dyn Sys, prev: Option<&Value>) -> bool {
    let theirs = |p: &str| {
        sys.read_string(Path::new(p))
            .ok()
            .flatten()
            .is_some_and(|t| !t.starts_with(MARK))
    };
    let ours = prev.is_some_and(|p| p["program"] == true);
    theirs(UNIT) || theirs(AGENT_UNIT) || (!ours && sys.path_exists(Path::new(BIN)))
}

/// Whether the file is a Linux program for this processor, so a wrong upload is named instead of
/// failing to start.
fn check_program(sys: &dyn Sys, data: &[u8]) -> Result<(), String> {
    if data.len() < 20 || !data.starts_with(b"\x7fELF") {
        return Err("the uploaded file is not a Linux program: upload `k3s` (x64) or `k3s-arm64` from the k3s release".into());
    }
    let built_for = match u16::from_le_bytes([data[18], data[19]]) {
        62 => "x86_64",
        183 => "aarch64",
        _ => "another processor",
    };
    let cpu = crate::cpu::native(sys).unwrap_or_default();
    match mdm_core::arch::normalise(&cpu) {
        Some(own) if own != built_for => Err(format!(
            "the uploaded k3s is for {built_for}; this device's processor is {own}"
        )),
        _ => Ok(()),
    }
}

fn put_program(sys: &dyn Sys, from: &str, want: &str) -> Result<(), String> {
    let new = sys
        .read(Path::new(from))
        .map_err(|e| e.to_string())?
        .ok_or("the downloaded k3s is gone")?;
    check_program(sys, &new)?;
    let old = sys.read(Path::new(BIN)).map_err(|e| e.to_string())?;
    sys.write(Path::new(BIN), &new, 0o755)
        .map_err(|e| format!("{BIN}: {e}"))?;
    let got = installed(sys);
    if got.as_deref() == Some(want) {
        return Ok(());
    }
    // Not what the setting says: the program that was there goes back.
    let back = match &old {
        Some(o) => sys.write(Path::new(BIN), o, 0o755),
        None => sys.remove(Path::new(BIN)),
    };
    Err(format!(
        "the uploaded k3s is {}, not {want}{}",
        got.as_deref().unwrap_or("a program that doesn't run"),
        back.err()
            .map(|e| format!(" (and putting the old one back failed: {e})"))
            .unwrap_or_default()
    ))
}

impl Plugin for K3s {
    fn name(&self) -> &'static str {
        "linux.k3s"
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
        let c = match Cluster::of(value) {
            Ok(c) => c,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        if foreign(sys, prev) {
            return state(
                SettingState::Unsupported,
                format!(
                    "k3s{} was installed outside MyDM and is left as it is; apps on Kubernetes work on it",
                    installed(sys).map(|v| format!(" {v}")).unwrap_or_default()
                ),
                None,
            );
        }
        let mut rec = prev.and_then(Value::as_object).cloned().unwrap_or_default();
        rec.insert("remove_data".into(), json!(c.remove_data));
        let keep = |rec: &Map<String, Value>| Some(Value::Object(rec.clone()));
        let have = installed(sys);
        let Some(want) = c.version.clone().filter(|_| value["mdm"].is_object()) else {
            return pending(
                "upload the k3s program and name its version in this setting",
                keep(&rec),
            );
        };
        let mut restart = false;
        if have.as_deref() != Some(&want) {
            if let Some(from) = &have {
                if let Some(why) = k3s::refused_step(from, &want) {
                    return Applied::failed(why, keep(&rec));
                }
            }
            let enforcing = sys
                .run("getenforce", &[])
                .is_ok_and(|o| o.stdout.trim() == "Enforcing");
            if enforcing && !sys.path_exists(Path::new(SELINUX_POLICY)) {
                return Applied::failed(
                    "SELinux is enforcing: install the package k3s-selinux first",
                    keep(&rec),
                );
            }
            let Some(file) = value.pointer("/mdm/local_path").and_then(Value::as_str) else {
                return pending("waiting for k3s to download", keep(&rec));
            };
            if let Some(from) = &have {
                let record = Value::Object(rec.clone());
                if let Some(held) = applications::held(id, from, Some(&want), record) {
                    return held;
                }
            }
            if let Err(e) = put_program(sys, file, &want) {
                return Applied::failed(e, keep(&rec));
            }
            rec.insert("program".into(), json!(true));
            rec.insert("version".into(), json!(want));
            restart = true;
        }
        match images(sys, value, &mut rec) {
            Ok(Some(changed)) => restart |= changed,
            Ok(None) => return pending("waiting for the k3s images to download", keep(&rec)),
            Err(e) => return Applied::failed(e, keep(&rec)),
        }
        for (path, text, mode) in [(CONFIG, c.config(), 0o600), (UNIT, k3s::unit(), 0o644)] {
            match conf::apply_file(sys, path, &text, mode) {
                Ok(changed) => restart |= changed,
                Err(e) => return Applied::failed(format!("{path}: {e}"), keep(&rec)),
            }
        }
        if !restart && running(sys) {
            return Applied::ok(false, keep(&rec));
        }
        // Starting takes minutes the first time (it unpacks its images), so it isn't waited for.
        for args in [
            &["daemon-reload"][..],
            &["enable", "k3s.service"],
            &["--no-block", "restart", "k3s.service"],
        ] {
            let why = match sys.run("systemctl", args) {
                Ok(o) if o.ok() => continue,
                Ok(o) => o.text(),
                Err(e) => e.to_string(),
            };
            return Applied::failed(format!("systemctl {}: {why}", args.join(" ")), keep(&rec));
        }
        pending(format!("k3s {want} is starting"), keep(&rec))
    }
    /// Stops the cluster with everything that runs on it and removes the program. The cluster's
    /// data stays unless the setting said otherwise, so dropping a policy by mistake loses nothing.
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if record["program"] != true || foreign(sys, Some(record)) {
            return Ok(());
        }
        // k3s leaves its containers running when it stops (an update must not stop them), so they
        // are ended by their own control groups.
        let _ = sys.run("systemctl", &["disable", "k3s.service"]);
        let _ = sys.run(
            "systemctl",
            &["kill", "--kill-who=all", "--signal=SIGKILL", "k3s.service"],
        );
        let stop = sys
            .run("systemctl", &["stop", "k3s.service"])
            .map_err(|e| e.to_string())?;
        if !stop.ok() {
            return Err(format!("k3s doesn't stop: {}", stop.text()));
        }
        let _ = sys.run("systemctl", &["stop", "kubepods.slice"]);
        for link in ["cni0", "flannel.1"] {
            let _ = sys.run("ip", &["link", "delete", link]);
        }
        let images = record["images"].as_str().map(|s| format!("{IMAGES}/{s}"));
        for f in [UNIT, CONFIG, BIN].into_iter().chain(images.as_deref()) {
            sys.remove(Path::new(f)).map_err(|e| format!("{f}: {e}"))?;
        }
        let _ = sys.run("systemctl", &["daemon-reload"]);
        if record["remove_data"] == true {
            // `--one-file-system`: a volume still mounted below (another disk) is never emptied.
            let o = sys
                .run(
                    "rm",
                    &[
                        "-rf",
                        "--one-file-system",
                        "/var/lib/rancher/k3s",
                        "/etc/rancher/k3s",
                    ],
                )
                .map_err(|e| e.to_string())?;
            if !o.ok() {
                return Err(format!("the cluster's data: {}", o.text()));
            }
        }
        Ok(())
    }
}

/// The optional archive of k3s' own images, for devices without internet. Returns whether it is
/// new, `None` while it downloads; an archive of an earlier version goes.
fn images(
    sys: &dyn Sys,
    value: &Value,
    rec: &mut Map<String, Value>,
) -> Result<Option<bool>, String> {
    let a = &value["images_archive"];
    let want = a["sha256"].as_str().filter(|s| s.len() >= 12).map(|s| {
        let zst = a["name"].as_str().is_some_and(|n| n.ends_with(".zst"));
        format!(
            "mydm-{}.{}",
            &s[..12],
            if zst { "tar.zst" } else { "tar.gz" }
        )
    });
    let at = |f: &str| format!("{IMAGES}/{f}");
    let old = rec.get("images").and_then(Value::as_str).map(String::from);
    let there = |w: &String| sys.path_exists(Path::new(&at(w)));
    if want == old && want.as_ref().is_none_or(there) {
        return Ok(Some(false));
    }
    if let Some(w) = &want {
        let Some(file) = a["local_path"].as_str() else {
            return Ok(None);
        };
        let data = sys
            .read(Path::new(file))
            .map_err(|e| e.to_string())?
            .ok_or("the downloaded k3s images are gone")?;
        sys.write(Path::new(&at(w)), &data, 0o600)
            .map_err(|e| format!("{IMAGES}: {e}"))?;
        rec.insert("images".into(), json!(w));
    } else {
        rec.remove("images");
    }
    if let Some(o) = old.filter(|o| want.as_ref() != Some(o)) {
        let _ = sys.remove(Path::new(&at(&o)));
    }
    Ok(Some(true))
}

fn manifest(name: &str, part: &str) -> String {
    format!("{MANIFESTS}/mydm-{name}-{part}.json")
}

/// The secrets an app still needs, as `name` or `name (entry, …)`.
fn missing(sys: &dyn Sys, a: &App) -> Vec<String> {
    a.needs
        .iter()
        .filter_map(|n| {
            // Only the entries' names: the values are never read.
            let names = kubectl(
                sys,
                &[
                    "get",
                    "secret",
                    &n.name,
                    "--namespace",
                    &a.namespace,
                    "--output",
                    "go-template={{range $k, $v := .data}}{{$k}} {{end}}",
                ],
            );
            let Ok(names) = names else {
                return Some(n.name.clone());
            };
            let gone: Vec<&str> = n
                .entries
                .iter()
                .map(String::as_str)
                .filter(|e| !names.split_whitespace().any(|x| x == *e))
                .collect();
            (!gone.is_empty()).then(|| format!("{} ({})", n.name, gone.join(", ")))
        })
        .collect()
}

/// Whether the namespace is this agent's to make (it isn't there, or carries its label). One that
/// was there before is used, and left when the app goes.
fn own_namespace(sys: &dyn Sys, ns: &str) -> Result<bool, String> {
    let label = format!(
        "go-template=label:{{{{with .metadata.labels}}}}{{{{index . \"{LABEL}\"}}}}{{{{end}}}}"
    );
    let out = kubectl(
        sys,
        &[
            "get",
            "namespace",
            ns,
            "--ignore-not-found",
            "--output",
            &label,
        ],
    )?;
    Ok(out.trim().is_empty() || out.trim() == "label:true")
}

/// An uploaded chart in base64; `Ok(None)` when the setting has none.
fn packed(sys: &dyn Sys, value: &Value) -> Result<Option<String>, Applied> {
    if value.pointer("/mdm/sha256").is_none() {
        return Ok(None);
    }
    let Some(file) = value.pointer("/mdm/local_path").and_then(Value::as_str) else {
        return Err(pending("waiting for the chart to download", None));
    };
    match sys.read(Path::new(file)) {
        Ok(Some(d)) if d.len() as u64 <= k3s::MAX_CHART => {
            use base64::Engine;
            Ok(Some(base64::engine::general_purpose::STANDARD.encode(d)))
        }
        Ok(Some(_)) => Err(Applied::failed("the chart is larger than 700 KB", None)),
        _ => Err(Applied::failed("the downloaded chart can't be read", None)),
    }
}

impl Plugin for K3sApp {
    fn name(&self) -> &'static str {
        "linux.k3s_app"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let a = match App::of(value) {
            Ok(a) => a,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        // Another name or namespace is another app: the old one goes first.
        let moved =
            prev.filter(|p| p["name"] != a.name.as_str() || p["namespace"] != a.namespace.as_str());
        if let Some(p) = moved {
            if let Err(e) = self.remove(sys, p) {
                return Applied::failed(format!("the app it replaces: {e}"), prev.cloned());
            }
        }
        let prev = prev.filter(|_| moved.is_none());
        if !running(sys) {
            return pending("waiting for k3s on this device", prev.cloned());
        }
        let own = match prev {
            Some(p) => p["own_namespace"] == true,
            None => match own_namespace(sys, &a.namespace) {
                Ok(own) => own,
                Err(e) => return pending(format!("k3s doesn't answer yet: {e}"), None),
            },
        };
        let record = Some(json!({"name": a.name, "namespace": a.namespace, "own_namespace": own}));
        let put = |part: &str, text: &str| {
            conf::apply_file(sys, &manifest(&a.name, part), text, 0o600)
                .map_err(|e| Applied::failed(format!("{MANIFESTS}: {e}"), record.clone()))
        };
        let base = match put("base", &a.base(own)) {
            Ok(changed) => changed,
            Err(failed) => return failed,
        };
        let missing = missing(sys, &a);
        if !missing.is_empty() {
            return pending(
                format!(
                    "waiting for the Kubernetes secret {} in the namespace {}: put it on this device once",
                    missing.join(", "),
                    a.namespace
                ),
                record,
            );
        }
        let chart = match packed(sys, value) {
            Ok(p) => a.chart(p.as_deref()),
            Err(why) => return Applied { record, ..why },
        };
        match put("chart", &chart) {
            Ok(changed) if changed || base => {
                return pending(format!("k3s is installing {}", a.name), record)
            }
            Ok(_) => {}
            Err(failed) => return failed,
        }
        let ready = match kubectl(
            sys,
            &[
                "get",
                "deployments,statefulsets,daemonsets",
                "--namespace",
                &a.namespace,
                "--output",
                READY,
            ],
        ) {
            Ok(r) => r,
            Err(e) => return pending(format!("k3s doesn't answer: {e}"), record),
        };
        let parts: Vec<Vec<&str>> = ready
            .lines()
            .map(|l| l.split_whitespace().collect())
            .filter(|p: &Vec<&str>| p.len() == 3)
            .collect();
        if parts.is_empty() {
            return pending(
                format!(
                    "{n} isn't installed yet (its log: k3s kubectl -n kube-system logs job/helm-install-{n})",
                    n = a.name
                ),
                record,
            );
        }
        let behind: Vec<String> = parts
            .iter()
            .filter(|p| p[1] != p[2])
            .map(|p| format!("{} {}/{}", p[0], p[1], p[2]))
            .collect();
        if !behind.is_empty() {
            return pending(format!("not running yet: {}", behind.join(", ")), record);
        }
        Applied::ok(false, record)
    }
    /// Uninstalls the chart. A namespace the agent made goes with the secrets in it.
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let (Some(name), Some(ns)) = (record["name"].as_str(), record["namespace"].as_str()) else {
            return Ok(());
        };
        // Files first, or k3s would put the chart back.
        for part in ["chart", "base"] {
            let f = manifest(name, part);
            sys.remove(Path::new(&f)).map_err(|e| format!("{f}: {e}"))?;
        }
        if !sys.path_exists(Path::new(BIN)) {
            return Ok(());
        }
        if !running(sys) {
            return Err(format!("k3s isn't running, so {name} can't be uninstalled"));
        }
        let chart = [
            "delete",
            "helmcharts.helm.cattle.io",
            name,
            "--namespace",
            "kube-system",
            "--ignore-not-found",
            "--timeout=60s",
        ];
        kubectl(sys, &chart)?;
        let quota = format!("mydm-{name}");
        let quota = [
            "delete",
            "resourcequota",
            quota.as_str(),
            "--namespace",
            ns,
            "--ignore-not-found",
        ];
        kubectl(sys, &quota)?;
        if record["own_namespace"] == true {
            let args = [
                "delete",
                "namespace",
                ns,
                "--ignore-not-found",
                "--wait=false",
            ];
            kubectl(sys, &args)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const FILE: &str = "/cache/k3s";

    /// A program as far as its header goes.
    fn elf(machine: u8) -> Vec<u8> {
        let mut e = b"\x7fELF\x02\x01\x01".to_vec();
        e.resize(18, 0);
        e.extend([machine, 0]);
        e
    }

    fn host() -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("uname -m", 0, "x86_64\n");
        sys.files.lock().unwrap().insert(FILE.into(), elf(62));
        sys.answer("systemctl is-active", 3, "inactive\n");
        sys.answer(
            "/usr/local/bin/k3s --version",
            0,
            "k3s version v1.37.3+k3s1 (abcdef12)\ngo version go1.26\n",
        );
        sys
    }

    fn cluster(version: &str) -> Value {
        json!({"version": version, "disable": ["traefik"],
            "mdm": {"sha256": "ab".repeat(32), "size": 20, "name": "k3s", "local_path": FILE}})
    }

    #[test]
    fn k3s_is_installed_started_and_kept() {
        let sys = host();
        let a = K3s.apply(&sys, "k3s", &cluster("v1.37.3+k3s1"), None);
        assert_eq!(a.state, SettingState::Pending, "{:?}", a.detail);
        assert!(sys.file(UNIT).unwrap().starts_with(MARK));
        assert!(sys.file(CONFIG).unwrap().contains("traefik"));
        assert!(sys
            .ran()
            .iter()
            .any(|c| c == "systemctl --no-block restart k3s.service"));
        sys.answer("systemctl is-active", 0, "active\n");
        let n = sys.ran().len();
        let b = K3s.apply(&sys, "k3s", &cluster("v1.37.3+k3s1"), a.record.as_ref());
        assert_eq!(b.state, SettingState::Compliant, "{:?}", b.detail);
        assert!(!sys.ran()[n..].iter().any(|c| c.contains("restart")));
        // Stopped by hand: started again.
        sys.answer("systemctl is-active", 3, "inactive\n");
        K3s.apply(&sys, "k3s", &cluster("v1.37.3+k3s1"), b.record.as_ref());
        assert!(sys.ran()[n..].iter().any(|c| c.contains("restart")));
    }

    #[test]
    fn a_k3s_of_somebody_else_is_left_alone() {
        let sys = host();
        sys.put(UNIT, "[Unit]\nDescription=Lightweight Kubernetes\n");
        sys.put(BIN, "theirs");
        let a = K3s.apply(&sys, "k3s", &cluster("v1.37.3+k3s1"), None);
        assert_eq!(a.state, SettingState::Unsupported);
        assert_eq!(sys.file(BIN).as_deref(), Some("theirs"));
        K3s.remove(&sys, &json!({"program": true})).unwrap();
        assert!(sys.file(UNIT).is_some());
        assert!(!sys.ran().iter().any(|c| c.starts_with("systemctl stop")));
    }

    #[test]
    fn wrong_programs_and_steps_are_refused() {
        let sys = host();
        let a = K3s.apply(&sys, "k3s", &cluster("v1.37.4+k3s1"), None);
        assert!(a.detail.unwrap().contains("is v1.37.3+k3s1, not"));
        assert!(sys.file(BIN).is_none(), "not left behind");
        sys.files.lock().unwrap().insert(FILE.into(), elf(183));
        let a = K3s.apply(&sys, "k3s", &cluster("v1.37.3+k3s1"), None);
        assert!(a.detail.unwrap().contains("for aarch64"));
        sys.put(FILE, "<html>not found</html>");
        let a = K3s.apply(&sys, "k3s", &cluster("v1.37.3+k3s1"), None);
        assert!(a.detail.unwrap().contains("not a Linux program"));
        sys.put(BIN, "x");
        let rec = json!({"program": true});
        let a = K3s.apply(&sys, "k3s", &cluster("v1.39.0+k3s1"), Some(&rec));
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("1.38 next"));
        let a = K3s.apply(&sys, "k3s", &json!({}), Some(&rec));
        assert_eq!(a.state, SettingState::Pending, "no program named yet");
    }

    #[test]
    fn selinux_needs_its_policy_package() {
        let sys = host();
        sys.answer("getenforce", 0, "Enforcing\n");
        let a = K3s.apply(&sys, "k3s", &cluster("v1.37.3+k3s1"), None);
        assert!(a.detail.unwrap().contains("k3s-selinux"));
        assert!(sys.file(BIN).is_none());
    }

    #[test]
    fn removal_keeps_the_data_unless_told() {
        let sys = host();
        let installed = || {
            sys.put(UNIT, MARK);
            sys.put(CONFIG, MARK);
            sys.put(BIN, "x");
        };
        installed();
        K3s.remove(&sys, &json!({"program": true})).unwrap();
        assert!(sys.file(BIN).is_none() && sys.file(UNIT).is_none());
        assert!(!sys.ran().iter().any(|c| c.starts_with("rm ")));
        installed();
        K3s.remove(&sys, &json!({"program": true, "remove_data": true}))
            .unwrap();
        assert!(sys
            .ran()
            .iter()
            .any(|c| c.starts_with("rm ") && c.contains("/var/lib/rancher/k3s")));
    }

    fn runner() -> Value {
        json!({"name": "gitlab-runner", "namespace": "ci", "chart": "gitlab-runner",
            "repo": "https://charts.gitlab.io", "limits": {"pods": 12},
            "needs": [{"name": "runner", "entries": ["runner-token"]}]})
    }

    const GET: &str = "/usr/local/bin/k3s kubectl --request-timeout=20s get";

    #[test]
    fn an_app_waits_for_its_secret_then_goes_in() {
        let sys = host();
        let a = K3sApp.apply(&sys, "r", &runner(), None);
        assert_eq!(a.detail.as_deref(), Some("waiting for k3s on this device"));
        sys.put(BIN, "x");
        sys.answer("systemctl is-active", 0, "active\n");
        sys.answer(&format!("{GET} secret"), 1, "");
        let a = K3sApp.apply(&sys, "r", &runner(), None);
        assert_eq!(a.state, SettingState::Pending);
        assert!(a
            .detail
            .unwrap()
            .contains("secret runner in the namespace ci"));
        assert!(sys.file(&manifest("gitlab-runner", "base")).is_some());
        assert!(sys.file(&manifest("gitlab-runner", "chart")).is_none());
        sys.answer(&format!("{GET} secret"), 0, "other ");
        let a = K3sApp.apply(&sys, "r", &runner(), a.record.as_ref());
        assert!(a.detail.unwrap().contains("runner (runner-token)"));
        sys.answer(
            &format!("{GET} secret"),
            0,
            "runner-registration-token runner-token ",
        );
        let a = K3sApp.apply(&sys, "r", &runner(), a.record.as_ref());
        assert!(a.detail.unwrap().contains("installing"));
        sys.answer(&format!("{GET} deployments"), 0, "gitlab-runner 0 1\n");
        let a = K3sApp.apply(&sys, "r", &runner(), a.record.as_ref());
        assert!(a.detail.unwrap().contains("gitlab-runner 0/1"));
        sys.answer(&format!("{GET} deployments"), 0, "gitlab-runner 1 1\n");
        let a = K3sApp.apply(&sys, "r", &runner(), a.record.as_ref());
        assert_eq!(a.state, SettingState::Compliant);
        K3sApp.remove(&sys, &a.record.unwrap()).unwrap();
        assert!(sys.file(&manifest("gitlab-runner", "chart")).is_none());
        assert!(sys.ran().iter().any(|c| c.contains("delete namespace ci")));
    }

    #[test]
    fn a_namespace_from_before_stays() {
        let sys = host();
        sys.put(BIN, "x");
        sys.answer("systemctl is-active", 0, "active\n");
        sys.answer(&format!("{GET} namespace"), 0, "label:");
        let a = K3sApp.apply(&sys, "r", &runner(), None);
        let rec = a.record.unwrap();
        assert_eq!(rec["own_namespace"], false);
        assert!(!sys
            .file(&manifest("gitlab-runner", "base"))
            .unwrap()
            .contains("\"Namespace\""));
        K3sApp.remove(&sys, &rec).unwrap();
        assert!(!sys.ran().iter().any(|c| c.contains("delete namespace")));
    }

    #[test]
    fn an_uploaded_chart_travels_inside_the_manifest() {
        let sys = host();
        sys.put(BIN, "x");
        sys.put("/cache/chart.tgz", "chart");
        sys.answer("systemctl is-active", 0, "active\n");
        let mut v = runner();
        v["needs"] = json!([]);
        v["mdm"] = json!({"sha256": "cd".repeat(32), "local_path": "/cache/chart.tgz"});
        K3sApp.apply(&sys, "r", &v, None);
        let m = sys.file(&manifest("gitlab-runner", "chart")).unwrap();
        assert!(m.contains("\"chartContent\": \"Y2hhcnQ=\""), "{m}");
        assert!(!m.contains("charts.gitlab.io"));
    }
}
