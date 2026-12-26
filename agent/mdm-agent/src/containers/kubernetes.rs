// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Kubernetes clusters in the container inventory: the cluster this device is a node of (k3s,
//! RKE2, kubeadm and other plain Kubernetes, MicroK8s, k0s, MicroShift), and clusters that run in
//! containers or a virtual machine on it (kind, k3d, minikube, Docker Desktop, Rancher Desktop).
//!
//! - A node's own cluster is asked only on a control plane node whose Kubernetes runs, with
//!   `kubectl get` and the administrator's kubeconfig that the distribution keeps for root.
//!   Never a kubeconfig from someone's home folder: such a file can name a program to run.
//! - Helm keeps a release's values, which may hold secrets, in a Kubernetes secret. Only those
//!   secrets' labels are asked for, never their content. Of nodes, workloads and pods only the
//!   fields of `mdm_core::containers` are kept; environment variables and arguments never are.
//! - Clusters in containers are told by the labels their tools put on the containers, and
//!   minikube and Rancher Desktop by their own settings files. Nothing inside them is asked.

use super::{find_binary, limited, s, User};
use crate::sys::Sys;
use mdm_core::containers::{
    port_string, Cluster, ClusterNode, Container, Containers, HelmApp, Pod, Workload,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

/// The Kubernetes this device is a node of.
struct Native {
    key: &'static str,
    distribution: &'static str,
    running: bool,
    server: bool,
    /// Version as its program says, where that works without the cluster.
    version: Option<String>,
    /// How to run `kubectl` against it as its administrator.
    kubectl: Option<Vec<String>>,
}

fn first(sys: &dyn Sys, paths: &[&str]) -> Option<String> {
    paths
        .iter()
        .find(|p| sys.path_exists(Path::new(p)))
        .map(|p| p.to_string())
}

/// The first word of a program's version output that is a version (`v1.34.6+k3s1`).
fn version_of(sys: &dyn Sys, program: &str, arg: &str) -> Option<String> {
    let o = limited(sys, program, &[arg]).ok().filter(|o| o.ok())?;
    o.stdout
        .split_whitespace()
        .find(|w| {
            let w = w.strip_prefix('v').unwrap_or(w);
            w.starts_with(|c: char| c.is_ascii_digit()) && w.contains('.')
        })
        .map(String::from)
}

fn native(sys: &dyn Sys, procs: &[(String, u32)]) -> Vec<Native> {
    let runs = |name: &str| procs.iter().any(|(n, uid)| n == name && *uid == 0);
    let has = |p: &str| sys.path_exists(Path::new(p));
    let with_config = |program: Option<String>, config: &str| {
        program
            .filter(|_| has(config))
            .map(|p| vec![p, format!("--kubeconfig={config}")])
    };
    let mut out = Vec::new();
    if let Some(bin) = k3s_program(sys) {
        let (server, worker) = (runs("k3s-server"), runs("k3s-agent"));
        out.push(Native {
            key: "k3s",
            distribution: "k3s",
            running: server || worker,
            server: server
                || (!worker
                    && (has("/var/lib/rancher/k3s/server") || has("/etc/rancher/k3s/k3s.yaml"))),
            version: version_of(sys, &bin, "--version"),
            kubectl: Some(vec![bin, "kubectl".into()]),
        });
    }
    if let Some(bin) = first(
        sys,
        &["/usr/local/bin/rke2", "/usr/bin/rke2", "/opt/rke2/bin/rke2"],
    ) {
        let config = "/etc/rancher/rke2/rke2.yaml";
        out.push(Native {
            key: "rke2",
            distribution: "rke2",
            running: procs
                .iter()
                .any(|(n, uid)| n.starts_with("rke2") && *uid == 0),
            server: has(config),
            version: version_of(sys, &bin, "--version"),
            kubectl: with_config(first(sys, &["/var/lib/rancher/rke2/bin/kubectl"]), config),
        });
    }
    if let Some(bin) = first(sys, &["/snap/microk8s/current/kubectl"]) {
        out.push(Native {
            key: "microk8s",
            distribution: "microk8s",
            running: runs("kubelite"),
            server: !has("/var/snap/microk8s/current/var/lock/clustered.lock"),
            version: None,
            kubectl: with_config(
                Some(bin),
                "/var/snap/microk8s/current/credentials/client.config",
            ),
        });
    }
    if let Some(bin) = find_binary(sys, "k0s") {
        out.push(Native {
            key: "k0s",
            distribution: "k0s",
            running: runs("k0s"),
            server: has("/var/lib/k0s/pki/admin.conf"),
            version: version_of(sys, &bin, "version"),
            kubectl: Some(vec![bin, "kubectl".into()]),
        });
    }
    if let Some(bin) = find_binary(sys, "microshift") {
        out.push(Native {
            key: "microshift",
            distribution: "microshift",
            running: runs("microshift"),
            server: true,
            version: version_of(sys, &bin, "version"),
            kubectl: with_config(
                find_binary(sys, "kubectl").or_else(|| find_binary(sys, "oc")),
                "/var/lib/microshift/resources/kubeadmin/kubeconfig",
            ),
        });
    } else if let Some(n) = plain(sys, runs("kubelet")) {
        out.push(n);
    }
    out
}

/// Kubernetes with its own kubelet: kubeadm, Canonical Kubernetes, minikube without a driver, a
/// cloud's node image.
fn plain(sys: &dyn Sys, running: bool) -> Option<Native> {
    let has = |p: &str| sys.path_exists(Path::new(p));
    let kubelet = find_binary(sys, "kubelet")
        .or_else(|| first(sys, &["/snap/k8s/current/bin/kubelet"]))
        .or_else(|| minikube_program(sys, "kubelet"))?;
    // The configuration tells a host's own kubelet from one inside a container, whose process
    // shows here too.
    let admin = "/etc/kubernetes/admin.conf";
    let kubeadm = has("/etc/kubernetes/kubelet.conf");
    if !has(admin) && !kubeadm && !has("/var/lib/kubelet/kubeconfig") {
        return None;
    }
    let kubectl = find_binary(sys, "kubectl")
        .or_else(|| first(sys, &["/snap/k8s/current/bin/kubectl"]))
        .or_else(|| minikube_program(sys, "kubectl"));
    Some(Native {
        key: "kubernetes",
        distribution: if has("/snap/k8s/current") {
            "canonical_k8s"
        } else if has("/var/lib/minikube") {
            "minikube"
        } else if has("/etc/eks") {
            "eks"
        } else if kubeadm {
            "kubeadm"
        } else {
            "kubernetes"
        },
        running,
        server: has(admin),
        version: version_of(sys, &kubelet, "--version"),
        kubectl: kubectl
            .filter(|_| has(admin))
            .map(|p| vec![p, format!("--kubeconfig={admin}")]),
    })
}

pub(super) fn k3s_program(sys: &dyn Sys) -> Option<String> {
    first(
        sys,
        &[
            "/usr/local/bin/k3s",
            "/usr/bin/k3s",
            "/opt/bin/k3s",
            "/opt/k3s/bin/k3s",
        ],
    )
}

/// A program minikube keeps on a host it runs on directly (driver `none`).
fn minikube_program(sys: &dyn Sys, name: &str) -> Option<String> {
    let dir = "/var/lib/minikube/binaries";
    sys.list_subdirs(Path::new(dir))
        .unwrap_or_default()
        .into_iter()
        .map(|v| format!("{dir}/{v}/{name}"))
        .rfind(|p| sys.path_exists(Path::new(p)))
}

/// A cluster whose control plane is this device, and how root reaches it.
pub(crate) struct ControlPlane {
    /// As in the inventory.
    pub key: &'static str,
    kubectl: Vec<String>,
    pub kubeconfig: String,
}

impl ControlPlane {
    /// `kubectl` as the cluster's administrator, with a limit so a busy cluster can't hold up
    /// the round.
    pub fn kubectl(&self, sys: &dyn Sys, args: &[&str]) -> std::io::Result<crate::sys::Output> {
        let mut a: Vec<&str> = self.kubectl[1..].iter().map(String::as_str).collect();
        a.push("--request-timeout=20s");
        a.extend_from_slice(args);
        limited(sys, &self.kubectl[0], &a)
    }
}

/// The clusters whose control plane is this device, with the administrator's kubeconfig the
/// distribution keeps for root. Never one from somebody's home folder (see the module's comment).
pub(crate) fn control_planes(sys: &dyn Sys) -> Vec<ControlPlane> {
    native(sys, &[])
        .into_iter()
        .filter(|n| n.server)
        .filter_map(|n| {
            let kubeconfig = match n.key {
                "k3s" => "/etc/rancher/k3s/k3s.yaml",
                "rke2" => "/etc/rancher/rke2/rke2.yaml",
                "microk8s" => "/var/snap/microk8s/current/credentials/client.config",
                "k0s" => "/var/lib/k0s/pki/admin.conf",
                "microshift" => "/var/lib/microshift/resources/kubeadmin/kubeconfig",
                _ => "/etc/kubernetes/admin.conf",
            };
            let kubectl = n.kubectl?;
            sys.path_exists(Path::new(kubeconfig))
                .then(|| ControlPlane {
                    key: n.key,
                    kubectl,
                    kubeconfig: kubeconfig.into(),
                })
        })
        .collect()
}

/// The clusters this device is a node of.
pub(super) fn collect(sys: &dyn Sys, procs: &[(String, u32)], out: &mut Containers) {
    for n in native(sys, procs) {
        let mut cluster = Cluster {
            key: n.key.into(),
            distribution: n.distribution.into(),
            version: n.version,
            role: Some(if n.server { "server" } else { "worker" }.into()),
            running: Some(n.running),
            ..Default::default()
        };
        if n.server {
            let mut lists = Containers::default();
            let version = n
                .kubectl
                .filter(|_| n.running)
                .and_then(|kubectl| ask(sys, &kubectl, n.key, &mut lists));
            cluster.answered = Some(version.is_some());
            if version.is_some() {
                cluster.version = version;
                out.nodes.append(&mut lists.nodes);
                out.workloads.append(&mut lists.workloads);
                out.pods.append(&mut lists.pods);
                out.apps.append(&mut lists.apps);
            }
        }
        out.clusters.push(cluster);
    }
}

fn get(sys: &dyn Sys, kubectl: &[String], args: &[&str]) -> Option<String> {
    let mut a: Vec<&str> = kubectl[1..].iter().map(String::as_str).collect();
    a.extend(["--request-timeout=20s", "get"]);
    a.extend_from_slice(args);
    let o = limited(sys, &kubectl[0], &a).ok()?;
    if !o.ok() {
        tracing::debug!(program = %kubectl[0], error = %o.text(), "Kubernetes doesn't answer");
        return None;
    }
    Some(o.stdout)
}

fn get_items(sys: &dyn Sys, kubectl: &[String], args: &[&str]) -> Option<Vec<Value>> {
    let text = get(sys, kubectl, args)?;
    let mut v: Value = serde_json::from_str(&text).ok()?;
    match v["items"].take() {
        Value::Array(items) => Some(items),
        _ => None,
    }
}

/// Everything asked of a cluster, and its version. `None` when any of it didn't answer, so half
/// an answer is never taken for a cluster that lost the rest.
fn ask(sys: &dyn Sys, kubectl: &[String], key: &str, out: &mut Containers) -> Option<String> {
    const WORKLOADS: &str = "deployments,statefulsets,daemonsets,cronjobs";
    const UNFINISHED: &str = "--field-selector=status.phase!=Succeeded,status.phase!=Failed";
    let version: Value = serde_json::from_str(&get(sys, kubectl, &["--raw", "/version"])?).ok()?;
    let nodes = get_items(sys, kubectl, &["nodes", "-o", "json"])?;
    let workloads = get_items(sys, kubectl, &[WORKLOADS, "-A", "-o", "json"])?;
    let pods = get_items(sys, kubectl, &["pods", "-A", UNFINISHED, "-o", "json"])?;
    // The table form brings the labels without the content (JSON would bring both). Helm keeps
    // its releases in secrets, or in config maps when told so.
    let releases = get(
        sys,
        kubectl,
        &[
            "secrets,configmaps",
            "-A",
            "-l",
            "owner=helm",
            "--show-labels",
            "--no-headers",
        ],
    )?;
    out.nodes.extend(nodes.iter().filter_map(|n| node(key, n)));
    out.workloads
        .extend(workloads.iter().filter_map(|w| workload(key, w)));
    out.pods.extend(pods.iter().filter_map(|p| pod(key, p)));
    out.apps.extend(helm(key, &releases, &charts(&workloads)));
    s(&version, "gitVersion")
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v[key].as_array().into_iter().flatten()
}

fn is_ready(status: &Value) -> bool {
    list(status, "conditions").any(|c| c["type"] == "Ready" && c["status"] == "True")
}

fn node(cluster: &str, n: &Value) -> Option<ClusterNode> {
    let status = &n["status"];
    let info = &status["nodeInfo"];
    let state = if !is_ready(status) {
        "not_ready"
    } else if n["spec"]["unschedulable"] == true {
        "cordoned"
    } else {
        "ready"
    };
    Some(ClusterNode {
        cluster: cluster.into(),
        name: s(&n["metadata"], "name")?,
        roles: n["metadata"]["labels"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, _)| k.strip_prefix("node-role.kubernetes.io/"))
            .filter(|r| !r.is_empty() && *r != "master")
            .map(String::from)
            .collect(),
        state: Some(state.into()),
        version: s(info, "kubeletVersion"),
        os: s(info, "osImage"),
        kernel: s(info, "kernelVersion"),
        arch: s(info, "architecture"),
        runtime: s(info, "containerRuntimeVersion"),
        addresses: list(status, "addresses")
            .filter(|a| a["type"] != "Hostname")
            .filter_map(|a| s(a, "address"))
            .collect(),
        ..Default::default()
    })
}

fn images(pod_spec: &Value) -> Vec<String> {
    list(pod_spec, "containers")
        .filter_map(|c| s(c, "image"))
        .collect()
}

fn workload(cluster: &str, w: &Value) -> Option<Workload> {
    let (meta, spec, status) = (&w["metadata"], &w["spec"], &w["status"]);
    let kind = s(w, "kind")?;
    let count = |k: &str| status[k].as_u64().unwrap_or(0);
    let (pod_spec, desired, ready) = match kind.as_str() {
        "CronJob" => (&spec["jobTemplate"]["spec"]["template"]["spec"], None, None),
        "DaemonSet" => (
            &spec["template"]["spec"],
            Some(count("desiredNumberScheduled")),
            Some(count("numberReady")),
        ),
        _ => (
            &spec["template"]["spec"],
            Some(spec["replicas"].as_u64().unwrap_or(1)),
            Some(count("readyReplicas")),
        ),
    };
    let state = match (desired, ready) {
        (None, _) if spec["suspend"] == true => "suspended",
        (None, _) => "scheduled",
        (Some(0), _) => "stopped",
        (want, have) if have >= want => "running",
        _ => "not_ready",
    };
    Some(Workload {
        cluster: cluster.into(),
        namespace: s(meta, "namespace")?,
        kind,
        name: s(meta, "name")?,
        state: Some(state.into()),
        desired,
        ready,
        images: images(pod_spec),
        ports: list(pod_spec, "containers")
            .flat_map(|c| list(c, "ports"))
            .filter_map(|p| {
                Some(port_string(
                    p["hostIP"].as_str(),
                    p["hostPort"].as_u64(),
                    p["containerPort"].as_u64()?,
                    &p["protocol"].as_str().unwrap_or("tcp").to_lowercase(),
                ))
            })
            .collect(),
        created: s(meta, "creationTimestamp"),
        ..Default::default()
    })
}

fn pod(cluster: &str, p: &Value) -> Option<Pod> {
    let (meta, status) = (&p["metadata"], &p["status"]);
    let state = match status["phase"].as_str() {
        Some("Running") if is_ready(status) => "running",
        Some("Running") => "not_ready",
        Some("Pending") => "pending",
        _ => "unknown",
    };
    Some(Pod {
        cluster: cluster.into(),
        namespace: s(meta, "namespace")?,
        name: s(meta, "name")?,
        node: s(&p["spec"], "nodeName"),
        state: Some(state.into()),
        reason: list(status, "initContainerStatuses")
            .chain(list(status, "containerStatuses"))
            .find_map(|c| s(&c["state"]["waiting"], "reason"))
            .filter(|_| state != "running"),
        workload: list(meta, "ownerReferences")
            .next()
            .and_then(|o| owner(o, &meta["labels"])),
        images: images(&p["spec"]),
        ..Default::default()
    })
}

/// A pod's maker. A deployment makes its pods through a replica set named
/// `<deployment>-<pod-template-hash>`.
fn owner(o: &Value, labels: &Value) -> Option<String> {
    let (kind, name) = (s(o, "kind")?, s(o, "name")?);
    if kind == "ReplicaSet" {
        let deployment = s(labels, "pod-template-hash")
            .and_then(|h| name.strip_suffix(&h)?.strip_suffix('-').map(String::from));
        if let Some(d) = deployment {
            return Some(format!("Deployment/{d}"));
        }
    }
    Some(format!("{kind}/{name}"))
}

/// Chart label by (namespace, release): Helm writes the release on what it installs, and charts
/// name themselves.
fn charts(workloads: &[Value]) -> BTreeMap<(String, String), String> {
    let mut out = BTreeMap::new();
    for w in workloads {
        let meta = &w["metadata"];
        let (notes, labels) = (&meta["annotations"], &meta["labels"]);
        let release = s(notes, "meta.helm.sh/release-name");
        let namespace = s(notes, "meta.helm.sh/release-namespace").or_else(|| s(meta, "namespace"));
        let chart = s(labels, "helm.sh/chart").or_else(|| s(labels, "chart"));
        if let (Some(release), Some(namespace), Some(chart)) = (release, namespace, chart) {
            out.entry((namespace, release)).or_insert(chart);
        }
    }
    out
}

/// The newest revision of each release, from `kubectl get … --show-labels`.
fn helm(cluster: &str, table: &str, charts: &BTreeMap<(String, String), String>) -> Vec<HelmApp> {
    let mut newest: BTreeMap<(String, String), (u64, String)> = BTreeMap::new();
    for line in table.lines() {
        let mut words = line.split_whitespace();
        let (Some(namespace), Some(labels)) = (words.next(), words.last()) else {
            continue;
        };
        let label = |k: &str| {
            labels
                .split(',')
                .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
        };
        let (Some(name), Some(status)) = (label("name"), label("status")) else {
            continue;
        };
        let revision = label("version").and_then(|v| v.parse().ok()).unwrap_or(0);
        let held = newest.entry((namespace.into(), name.into())).or_default();
        if revision >= held.0 {
            *held = (revision, status.into());
        }
    }
    newest
        .into_iter()
        .map(|((namespace, name), (_, status))| {
            let (chart, version) = charts
                .get(&(namespace.clone(), name.clone()))
                .map(|c| mdm_core::helm_release::split_chart(c))
                .map(|(chart, version)| (Some(chart), version))
                .unwrap_or_default();
            HelmApp {
                cluster: cluster.into(),
                namespace,
                name,
                chart,
                version,
                status: Some(status),
                ..Default::default()
            }
        })
        .collect()
}

// ---- Clusters inside something else ----

/// What an engine's container labels say about Kubernetes: the pod a container belongs to, or
/// the cluster it is a node of. `false`: leave the container out (a pod's empty sandbox).
pub(super) fn from_labels(c: &mut Container, labels: &Value, out: &mut Containers) -> bool {
    if let Some(pod) = s(labels, "io.kubernetes.pod.name") {
        c.pod = Some(pod);
        c.namespace = s(labels, "io.kubernetes.pod.namespace").or(Some("default".into()));
        return s(labels, "io.kubernetes.container.name").as_deref() != Some("POD")
            && labels["io.kubernetes.docker.type"] != "podsandbox";
    }
    let (distribution, name, role) = if let Some(n) = s(labels, "io.x-k8s.kind.cluster") {
        ("kind", n, s(labels, "io.x-k8s.kind.role"))
    } else if let Some(n) = s(labels, "k3d.cluster") {
        ("k3d", n, s(labels, "k3d.role"))
    } else if let Some(n) = s(labels, "name.minikube.sigs.k8s.io") {
        // The first node has the cluster's name, the others `-m02`, `-m03`, … after it.
        let n = match n.rsplit_once("-m") {
            Some((base, no)) if no.len() == 2 && no.bytes().all(|b| b.is_ascii_digit()) => {
                base.to_string()
            }
            _ => n,
        };
        let role = if n == c.name {
            "control-plane"
        } else {
            "worker"
        };
        ("minikube", n, Some(role.into()))
    } else {
        return true;
    };
    let role = match role.as_deref() {
        Some("control-plane" | "server") => "control-plane",
        Some("worker" | "agent") => "worker",
        // A load balancer or registry beside the nodes.
        _ => return true,
    };
    let key = format!("{distribution}:{}/{name}", c.engine);
    // kindest/node:v1.34.0, rancher/k3s:v1.34.6-k3s1 (`-` for the version's `+`).
    let version = c
        .image
        .as_deref()
        .filter(|_| distribution != "minikube")
        .and_then(|i| i.split('@').next()?.rsplit_once(':'))
        .map(|(_, tag)| tag)
        .filter(|t| t.starts_with('v'))
        .map(|t| t.replace("-k3s", "+k3s"));
    let up = c.state.as_deref() == Some("running");
    match out.clusters.iter_mut().find(|k| k.key == key) {
        Some(k) => k.running = Some(k.running == Some(true) || up),
        None => out.clusters.push(Cluster {
            key: key.clone(),
            distribution: distribution.into(),
            name: Some(name),
            version: version.clone(),
            running: Some(up),
            engine: Some(c.engine.clone()),
            ..Default::default()
        }),
    }
    out.nodes.push(ClusterNode {
        cluster: key,
        name: c.name.clone(),
        roles: vec![role.into()],
        state: c.state.clone(),
        version,
        ..Default::default()
    });
    true
}

/// Docker Desktop's and Rancher Desktop's own Kubernetes, told by its pods' containers in their
/// engine.
pub(super) fn in_desktop_engines(out: &mut Containers) {
    for e in &out.engines {
        let distribution = match e.mode.as_deref() {
            Some(m @ ("docker_desktop" | "rancher_desktop")) => m,
            _ => continue,
        };
        let running = |c: &&Container| c.state.as_deref() == Some("running");
        let mut pods = out
            .containers
            .iter()
            .filter(|c| c.engine == e.key && c.namespace.is_some());
        if !pods.any(|c| running(&c)) {
            continue;
        }
        let same = |k: &&mut Cluster| k.distribution == distribution;
        match out.clusters.iter_mut().find(same) {
            Some(k) => {
                k.running = Some(true);
                k.engine = Some(e.key.clone());
            }
            None => out.clusters.push(Cluster {
                key: format!("{distribution}:{}", e.key),
                distribution: distribution.into(),
                running: Some(true),
                engine: Some(e.key.clone()),
                ..Default::default()
            }),
        }
    }
}

/// A path under a home folder, with the home's own separator (see `machine_configs`).
pub(super) fn under(home: &str, parts: &[&str]) -> String {
    let sep = if home.contains('\\') { '\\' } else { '/' };
    let mut p = home.to_string();
    for part in parts {
        p.push(sep);
        p.push_str(part);
    }
    p
}

fn json_file(sys: &dyn Sys, path: &str) -> Option<Value> {
    let text = sys.read_string(Path::new(path)).ok().flatten()?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()
}

/// minikube's and Rancher Desktop's settings in people's home folders: their names and versions
/// only.
pub(super) fn in_homes(sys: &dyn Sys, homes: &[(String, String)], out: &mut Containers) {
    for (user, home) in homes {
        let profiles = under(home, &[".minikube", "profiles"]);
        for profile in sys.list_subdirs(Path::new(&profiles)).unwrap_or_default() {
            let file = under(&profiles, &[&profile, "config.json"]);
            if let Some(v) = json_file(sys, &file) {
                minikube(user, profile, &v, out);
            }
        }
        if let Some(v) = rancher_desktop(sys, home) {
            if v["kubernetes"]["enabled"] == true {
                let version = s(&v["kubernetes"], "version")
                    .map(|v| format!("v{}", v.trim_start_matches('v')));
                out.clusters.push(Cluster {
                    key: format!("rancher_desktop:{user}"),
                    distribution: "rancher_desktop".into(),
                    version,
                    user: Some(user.clone()),
                    ..Default::default()
                });
            }
        }
    }
}

/// One person's Rancher Desktop settings.
fn rancher_desktop(sys: &dyn Sys, home: &str) -> Option<Value> {
    [
        &["AppData", "Roaming", "rancher-desktop", "settings.json"][..],
        &["AppData", "Local", "rancher-desktop", "settings.json"],
        &[".config", "rancher-desktop", "settings.json"],
    ]
    .iter()
    .find_map(|p| json_file(sys, &under(home, p)))
}

fn minikube(user: &str, profile: String, v: &Value, out: &mut Containers) {
    let version = s(&v["KubernetesConfig"], "KubernetesVersion");
    // Already there by its containers: they don't say the version.
    if let Some(k) = out
        .clusters
        .iter_mut()
        .find(|k| k.distribution == "minikube" && k.name.as_ref() == Some(&profile))
    {
        for n in out.nodes.iter_mut().filter(|n| n.cluster == k.key) {
            n.version = version.clone();
        }
        k.version = version;
        k.user = Some(user.into());
        return;
    }
    let key = format!("minikube:{user}/{profile}");
    for n in list(v, "Nodes") {
        let role = if n["ControlPlane"] == true {
            "control-plane"
        } else {
            "worker"
        };
        out.nodes.push(ClusterNode {
            cluster: key.clone(),
            name: match s(n, "Name") {
                Some(n) if n != profile => format!("{profile}-{n}"),
                _ => profile.clone(),
            },
            roles: vec![role.into()],
            version: s(n, "KubernetesVersion").or_else(|| version.clone()),
            runtime: s(&v["KubernetesConfig"], "ContainerRuntime"),
            ..Default::default()
        });
    }
    out.clusters.push(Cluster {
        key,
        distribution: "minikube".into(),
        name: Some(profile),
        version,
        user: Some(user.into()),
        ..Default::default()
    });
}

/// Home folders of people's accounts and root, as [`in_homes`] takes them.
pub(super) fn linux_homes(users: &[User]) -> Vec<(String, String)> {
    users
        .iter()
        .filter(|u| u.uid == 0 || (u.uid >= 1000 && u.uid < 60000))
        .map(|u| (u.name.clone(), u.home.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::{collect as all, tests::proc};
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::Platform;
    use serde_json::json;

    const VERSION: &str = r#"{"major":"1","minor":"34","gitVersion":"v1.34.6+k3s1"}"#;
    const NODES: &str = r#"{"items":[
        {"metadata":{"name":"build-1","labels":{"node-role.kubernetes.io/control-plane":"true","node-role.kubernetes.io/master":"true"}},"spec":{},
         "status":{"conditions":[{"type":"MemoryPressure","status":"False"},{"type":"Ready","status":"True","lastHeartbeatTime":"2026-12-15T11:00:00Z"}],
          "addresses":[{"type":"InternalIP","address":"10.0.0.5"},{"type":"Hostname","address":"build-1"}],
          "nodeInfo":{"kubeletVersion":"v1.34.6+k3s1","osImage":"Ubuntu 24.04.4 LTS","kernelVersion":"6.8.0","architecture":"amd64","containerRuntimeVersion":"containerd://2.2.2-k3s1"}}},
        {"metadata":{"name":"build-2"},"spec":{"unschedulable":true},"status":{"conditions":[{"type":"Ready","status":"Unknown"}]}}]}"#;
    const WORKLOADS: &str = r#"{"items":[
        {"kind":"Deployment","metadata":{"namespace":"ci","name":"gitlab-runner","creationTimestamp":"2026-04-18T08:00:00Z","labels":{"chart":"gitlab-runner-0.95.2"},"annotations":{"meta.helm.sh/release-name":"runner","meta.helm.sh/release-namespace":"ci"}},
         "spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"r","image":"gitlab-runner:v19","env":[{"name":"TOKEN","value":"s3cret"}],"ports":[{"containerPort":9252,"protocol":"TCP"}]}]}}},"status":{"readyReplicas":1}},
        {"kind":"DaemonSet","metadata":{"namespace":"kube-system","name":"svclb"},"spec":{"template":{"spec":{"containers":[{"name":"lb","image":"klipper","ports":[{"containerPort":80,"hostPort":80,"protocol":"TCP"}]}]}}},"status":{"desiredNumberScheduled":2,"numberReady":1}},
        {"kind":"CronJob","metadata":{"namespace":"x","name":"backup"},"spec":{"suspend":false,"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"b","image":"restic"}]}}}}},"status":{}},
        {"kind":"StatefulSet","metadata":{"namespace":"x","name":"off"},"spec":{"replicas":0,"template":{"spec":{"containers":[{"name":"a"}]}}},"status":{}}]}"#;
    const PODS: &str = r#"{"items":[
        {"metadata":{"namespace":"ci","name":"gitlab-runner-6d5f-abcde","labels":{"pod-template-hash":"6d5f"},"ownerReferences":[{"kind":"ReplicaSet","name":"gitlab-runner-6d5f"}]},
         "spec":{"nodeName":"build-1","containers":[{"image":"gitlab-runner:v19"}]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}},
        {"metadata":{"namespace":"ci","name":"runner-job"},"spec":{"containers":[{"image":"nope"}]},
         "status":{"phase":"Pending","containerStatuses":[{"state":{"waiting":{"reason":"ImagePullBackOff"}}}]}}]}"#;
    const HELM: &str = "ci   secret/sh.helm.release.v1.runner.v10   helm.sh/release.v1   1   26h   modifiedAt=1,name=runner,owner=helm,status=deployed,version=10\n\
        ci   secret/sh.helm.release.v1.runner.v9   helm.sh/release.v1   1   2d   modifiedAt=1,name=runner,owner=helm,status=superseded,version=9\n\
        web   configmap/site.v1   1   2d   name=site,owner=helm,status=failed,version=1\n";

    fn answers(sys: &FakeSys, kubectl: &str) {
        let q = format!("{kubectl} --request-timeout=20s get");
        sys.answer(&format!("{q} --raw /version"), 0, VERSION);
        sys.answer(&format!("{q} nodes -o json"), 0, NODES);
        sys.answer(&format!("{q} deployments,"), 0, WORKLOADS);
        sys.answer(&format!("{q} pods -A"), 0, PODS);
        sys.answer(&format!("{q} secrets,configmaps"), 0, HELM);
    }

    #[test]
    fn k3s_cluster() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/local/bin/k3s", "");
        sys.put("/var/lib/rancher/k3s/server/token", "");
        sys.answer(
            "/usr/local/bin/k3s --version",
            0,
            "k3s version v1.34.6+k3s1 (234e6132)\ngo version go1.24.13\n",
        );
        // Installed, not running: named, never asked.
        let c = all(&sys);
        assert_eq!(c.clusters[0].running, Some(false));
        assert_eq!(c.clusters[0].answered, Some(false));
        assert_eq!(c.clusters[0].version.as_deref(), Some("v1.34.6+k3s1"));
        assert_eq!(sys.ran(), vec!["/usr/local/bin/k3s --version"]);

        proc(&sys, 700, "k3s-server", 0);
        answers(&sys, "/usr/local/bin/k3s kubectl");
        let c = all(&sys);
        let k = &c.clusters[0];
        assert_eq!((k.running, k.answered), (Some(true), Some(true)));
        assert_eq!(k.role.as_deref(), Some("server"));
        assert_eq!(c.nodes[0].roles, vec!["control-plane"]);
        assert_eq!(c.nodes[0].state.as_deref(), Some("ready"));
        assert_eq!(c.nodes[0].addresses, vec!["10.0.0.5"]);
        assert_eq!(c.nodes[1].state.as_deref(), Some("not_ready"));
        let states: Vec<_> = c
            .workloads
            .iter()
            .map(|w| (w.name.as_str(), w.state.as_deref().unwrap()))
            .collect();
        assert_eq!(
            states,
            vec![
                ("gitlab-runner", "running"),
                ("svclb", "not_ready"),
                ("backup", "scheduled"),
                ("off", "stopped")
            ]
        );
        assert_eq!(c.workloads[0].ports, vec!["9252/tcp"]);
        assert_eq!(c.workloads[1].ports, vec!["0.0.0.0:80->80/tcp"]);
        assert_eq!(c.workloads[2].images, vec!["restic"]);
        assert_eq!(
            c.pods[0].workload.as_deref(),
            Some("Deployment/gitlab-runner")
        );
        assert_eq!(c.pods[1].reason.as_deref(), Some("ImagePullBackOff"));
        assert_eq!(c.apps.len(), 2);
        assert_eq!(c.apps[0].chart.as_deref(), Some("gitlab-runner"));
        assert_eq!(c.apps[0].version.as_deref(), Some("0.95.2"));
        assert_eq!(c.apps[0].status.as_deref(), Some("deployed"));
        assert_eq!(c.apps[1].status.as_deref(), Some("failed"));
        let sent = serde_json::to_value(&c).unwrap();
        assert!(!sent.to_string().contains("s3cret"));
        // The section goes through the server's own check unchanged.
        assert_eq!(mdm_core::containers::parse(&sent).unwrap(), c);
        // Secrets are only ever asked for as a table of labels.
        for cmd in sys.ran().iter().filter(|c| c.contains("secrets")) {
            assert!(cmd.ends_with("--show-labels --no-headers"), "{cmd}");
        }
    }

    #[test]
    fn half_an_answer_is_none() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/local/bin/k3s", "");
        proc(&sys, 700, "k3s-server", 0);
        let kubectl = "/usr/local/bin/k3s kubectl";
        answers(&sys, kubectl);
        sys.answer(&format!("{kubectl} --request-timeout=20s get pods"), 1, "");
        let c = all(&sys);
        assert_eq!(c.clusters[0].answered, Some(false));
        assert!(c.nodes.is_empty() && c.apps.is_empty());
    }

    #[test]
    fn other_distributions() {
        struct Case(
            &'static [&'static str],
            &'static str,
            &'static str,
            &'static str,
            &'static str,
        );
        // Files, process, kubectl as run, key, distribution.
        let cases = [
            Case(
                &[
                    "/usr/local/bin/rke2",
                    "/var/lib/rancher/rke2/bin/kubectl",
                    "/etc/rancher/rke2/rke2.yaml",
                ],
                "rke2",
                "/var/lib/rancher/rke2/bin/kubectl --kubeconfig=/etc/rancher/rke2/rke2.yaml",
                "rke2",
                "rke2",
            ),
            Case(
                &[
                    "/snap/microk8s/current/kubectl",
                    "/var/snap/microk8s/current/credentials/client.config",
                ],
                "kubelite",
                "/snap/microk8s/current/kubectl --kubeconfig=/var/snap/microk8s/current/credentials/client.config",
                "microk8s",
                "microk8s",
            ),
            Case(
                &["/usr/local/bin/k0s", "/var/lib/k0s/pki/admin.conf"],
                "k0s",
                "/usr/local/bin/k0s kubectl",
                "k0s",
                "k0s",
            ),
            Case(
                &[
                    "/usr/bin/microshift",
                    "/usr/bin/oc",
                    "/var/lib/microshift/resources/kubeadmin/kubeconfig",
                ],
                "microshift",
                "/usr/bin/oc --kubeconfig=/var/lib/microshift/resources/kubeadmin/kubeconfig",
                "microshift",
                "microshift",
            ),
            Case(
                &[
                    "/usr/bin/kubelet",
                    "/usr/bin/kubectl",
                    "/etc/kubernetes/admin.conf",
                    "/etc/kubernetes/kubelet.conf",
                ],
                "kubelet",
                "/usr/bin/kubectl --kubeconfig=/etc/kubernetes/admin.conf",
                "kubernetes",
                "kubeadm",
            ),
            Case(
                &[
                    "/snap/k8s/current/bin/kubelet",
                    "/snap/k8s/current/bin/kubectl",
                    "/etc/kubernetes/admin.conf",
                ],
                "kubelet",
                "/snap/k8s/current/bin/kubectl --kubeconfig=/etc/kubernetes/admin.conf",
                "kubernetes",
                "canonical_k8s",
            ),
        ];
        for Case(files, process, kubectl, key, distribution) in cases {
            let sys = FakeSys::new(Platform::Linux);
            for f in files {
                sys.put(f, "");
            }
            proc(&sys, 700, process, 0);
            answers(&sys, kubectl);
            let c = all(&sys);
            assert_eq!(c.clusters.len(), 1, "{distribution}");
            let k = &c.clusters[0];
            assert_eq!(
                (k.key.as_str(), k.distribution.as_str()),
                (key, distribution)
            );
            assert_eq!(k.answered, Some(true), "{distribution}");
            assert_eq!(c.nodes.len(), 2, "{distribution}");
        }
    }

    #[test]
    fn a_worker_is_named_and_not_asked() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/bin/kubelet", "");
        sys.put("/usr/bin/kubectl", "");
        sys.answer("/usr/bin/kubelet --version", 0, "Kubernetes v1.35.1\n");
        // The program alone (never joined) is no cluster, even beside kind's own kubelet.
        proc(&sys, 700, "kubelet", 0);
        assert!(all(&sys).clusters.is_empty());
        sys.put("/etc/kubernetes/kubelet.conf", "");
        let c = all(&sys);
        assert_eq!(c.clusters[0].role.as_deref(), Some("worker"));
        assert_eq!(c.clusters[0].version.as_deref(), Some("v1.35.1"));
        assert_eq!(c.clusters[0].answered, None);
        assert!(!sys.ran().iter().any(|r| r.contains("kubectl")));
    }

    #[test]
    fn clusters_in_containers() {
        let mut out = Containers::default();
        let mut add = |name: &str, image: &str, state: &str, labels: Value| {
            let mut c = Container {
                engine: "docker".into(),
                name: name.into(),
                image: Some(image.into()),
                state: Some(state.into()),
                ..Default::default()
            };
            let keep = from_labels(&mut c, &labels, &mut out);
            (c, keep)
        };
        let kind = |role: &str| json!({"io.x-k8s.kind.cluster": "dev", "io.x-k8s.kind.role": role});
        add(
            "dev-control-plane",
            "kindest/node:v1.34.0@sha256:abc",
            "running",
            kind("control-plane"),
        );
        add(
            "dev-worker",
            "kindest/node:v1.34.0",
            "exited",
            kind("worker"),
        );
        let k3d = |role: &str| json!({"k3d.cluster": "a", "k3d.role": role});
        add(
            "k3d-a-server-0",
            "docker.io/rancher/k3s:v1.34.6-k3s1",
            "exited",
            k3d("server"),
        );
        add(
            "k3d-a-serverlb",
            "ghcr.io/k3d-io/k3d-proxy:5",
            "running",
            k3d("loadbalancer"),
        );
        add(
            "minikube-m02",
            "gcr.io/k8s-minikube/kicbase:v0.0.48",
            "running",
            json!({"name.minikube.sigs.k8s.io": "minikube-m02"}),
        );
        let pod = |container: &str| {
            json!({"io.kubernetes.pod.name": "web-1", "io.kubernetes.pod.namespace": "shop",
                "io.kubernetes.container.name": container})
        };
        let (web, keep) = add("k8s_web_web-1_shop_uid_0", "nginx", "running", pod("web"));
        assert!(keep);
        assert_eq!(web.namespace.as_deref(), Some("shop"));
        assert!(!add("k8s_POD_web-1_shop_uid_0", "pause", "running", pod("POD")).1);
        let got: Vec<_> = out
            .clusters
            .iter()
            .map(|k| (k.key.as_str(), k.version.as_deref(), k.running))
            .collect();
        assert_eq!(
            got,
            vec![
                ("kind:docker/dev", Some("v1.34.0"), Some(true)),
                ("k3d:docker/a", Some("v1.34.6+k3s1"), Some(false)),
                ("minikube:docker/minikube", None, Some(true)),
            ]
        );
        assert_eq!(out.nodes.len(), 4);
        assert_eq!(out.nodes[3].roles, vec!["worker"]);
    }

    #[test]
    fn minikube_and_rancher_desktop_from_their_settings() {
        let sys = FakeSys::new(Platform::Windows);
        sys.put(
            r"C:\Users\ann\.minikube\profiles\lab\config.json",
            r#"{"Name":"lab","Driver":"hyperv","KubernetesConfig":{"KubernetesVersion":"v1.34.0","ContainerRuntime":"containerd"},"Nodes":[{"Name":"","ControlPlane":true},{"Name":"m02","ControlPlane":false,"KubernetesVersion":"v1.34.0"}]}"#,
        );
        sys.put(
            r"C:\Users\ann\AppData\Roaming\rancher-desktop\settings.json",
            r#"{"containerEngine":{"name":"containerd"},"kubernetes":{"enabled":true,"version":"1.34.3"}}"#,
        );
        let c = all(&sys);
        let keys: Vec<_> = c.clusters.iter().map(|k| k.key.as_str()).collect();
        assert_eq!(keys, vec!["minikube:ann/lab", "rancher_desktop:ann"]);
        assert_eq!(c.clusters[1].version.as_deref(), Some("v1.34.3"));
        assert_eq!(c.clusters[1].running, None, "not known");
        let nodes: Vec<_> = c.nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(nodes, vec!["lab", "lab-m02"]);
    }

    #[test]
    fn chart_labels() {
        let p = |l| {
            let (c, v) = mdm_core::helm_release::split_chart(l);
            (c, v.unwrap_or_default())
        };
        let want = |c: &str, v: &str| (c.to_string(), v.to_string());
        assert_eq!(p("cert-manager-v1.18.2"), want("cert-manager", "v1.18.2"));
        assert_eq!(
            p("traefik-34.2.1_up34.2.0"),
            want("traefik", "34.2.1+up34.2.0")
        );
        assert_eq!(p("k8s-2-app-1.0.0-rc.1"), want("k8s-2-app", "1.0.0-rc.1"));
        assert_eq!(p("plain"), want("plain", ""));
    }
}
