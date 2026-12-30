// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Container engines and Kubernetes inventory (docs/design/device-inventory-and-change-history.md
//! "Container engines"): the engines on a Windows or Linux device (Docker, Podman, containerd,
//! CRI-O, LXC, LXD, Incus, systemd-nspawn, Apptainer), how each runs, the containers and images
//! each holds, and the Kubernetes clusters the device belongs to or runs.
//!
//! Agents report them as the inventory section `containers`, an object of lists: `engines` keyed
//! by `key`, `containers` keyed by engine and name, `images` keyed by engine and image ID,
//! `clusters` keyed by `key`, and by cluster `nodes`, `workloads`, `pods` and `apps` (Helm
//! releases). The agent reads all of it read-only and never starts, stops or pulls anything.
//!
//! Pods, and containers that belong to one, are listed but left out of the change log
//! ([`items`]): their names change with every restart and build jobs come and go. Their
//! workloads are in it.
//!
//! Only stable facts are reported: a container's `state` (`running`, `exited`, …) but not its
//! "Up 3 hours" status text, so the section's hash changes only when something really changed.
//!
//! Compatibility (owner rule, AGENTS.md rule 5): agents older than this section never send it,
//! and the console shows "not reported" for them. Every field except the keys is optional, and
//! agents before Kubernetes was reported leave `clusters` and what belongs to it out.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// The inventory section name.
pub const SECTION: &str = "containers";
/// Bounds per device.
pub const MAX_ENGINES: usize = 50;
pub const MAX_CONTAINERS: usize = 2_000;
pub const MAX_IMAGES: usize = 2_000;
pub const MAX_PORTS: usize = 64;
pub const MAX_CLUSTERS: usize = 50;
pub const MAX_NODES: usize = 1_000;
pub const MAX_WORKLOADS: usize = 2_000;
pub const MAX_PODS: usize = 2_000;
pub const MAX_HELM_APPS: usize = 500;
/// What [`fit`] keeps the section under: the server refuses a section over 1 MB.
pub const FIT_BYTES: usize = 900 * 1024;

/// One container engine. `key` is stable per engine instance, e.g. `docker`, `podman`,
/// `podman:user:alice`, `podman:machine:podman-machine-default`, `docker:desktop`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Engine {
    pub key: String,
    /// `docker`, `podman`, `containerd`, `crio`, `lxc`, `lxd`, `incus`, `nspawn`, `apptainer`,
    /// `singularity` (strings, so a newer agent's kind survives an older server).
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    /// How it runs: `service` (system engine), `user` (per-user rootless engine),
    /// `docker_desktop`, `podman_machine`, `rancher_desktop`, `kubernetes` (brought by the
    /// cluster in `cluster`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// The engine runs without root (rootless Podman or Docker). For a Podman machine: the
    /// machine's engine runs rootless (`rootful` false in its config).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootless: Option<bool>,
    /// Virtual machine the engine runs in: `wsl`, `hyperv`, `qemu`, `applehv`, `libkrun`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<String>,
    /// Podman machine name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// Local account the engine belongs to (rootless engines, per-user machines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The engine answered (`false`: installed or configured, but not running now).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
    /// Operating system of the engine's host (inside the VM for machines and Docker Desktop).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_driver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    /// [`Cluster::key`] of the cluster that brought this engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    /// Low-level runtimes it can start containers with: `runc`, `crun`, `runsc`, `kata`, …
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oci_runtimes: Vec<String>,
    /// `false`: it runs but didn't answer, so its lists are the last ones it gave.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered: Option<bool>,
    /// Anything else a newer agent reports.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// One container, running or not.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Container {
    /// [`Engine::key`] of the engine that holds it.
    pub engine: String,
    pub name: String,
    /// Short ID (12 hex characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    /// `created`, `running`, `paused`, `restarting`, `exited`, `dead`, …
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Published ports as `host_ip:host_port->container_port/proto`, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    /// RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// Compose project, LXD or Incus project, or containerd namespace it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    /// Kubernetes namespace of the pod it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// `virtual_machine` for an LXD or Incus instance that is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// One image held by an engine.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Image {
    pub engine: String,
    /// Short ID (12 hex characters, without `sha256:`).
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// What registry tags named when the image was pulled: `repository@sha256:…` as the engine
    /// keeps it (`nginx@sha256:…` on Docker, in full on Podman and CRI), at most
    /// [`MAX_DIGESTS`]. What the server compares with a tracked image's versions
    /// (docs/design/helm-and-container-updates.md, "Finding updates"). Empty: not reported (an
    /// older agent) or none (built or loaded on the device), which the console never takes for
    /// "up to date".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digests: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Registry digests kept per image: one per registry an image was pulled from is plenty.
pub const MAX_DIGESTS: usize = 16;

/// The registry digests of an engine's list (`RepoDigests`, `repoDigests`): only
/// `name@sha256:<64 hex>` entries, sorted, at most [`MAX_DIGESTS`].
pub fn repo_digests(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|d| {
            d.len() <= 256
                && d.split_once('@').is_some_and(|(name, digest)| {
                    !name.is_empty() && crate::image_ref::is_digest(digest)
                })
        })
        .map(str::to_string)
        .collect();
    tidy(&mut out);
    out.truncate(MAX_DIGESTS);
    out
}

/// A Kubernetes cluster this device is a node of, or that runs in containers or a virtual machine
/// on it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Cluster {
    /// `k3s`, `rke2`, `microk8s`, `k0s`, `microshift`, `kubernetes`, or for a cluster inside
    /// something else `<distribution>:<engine or user>/<name>`.
    pub key: String,
    /// `k3s`, `rke2`, `microk8s`, `k0s`, `microshift`, `kubeadm`, `canonical_k8s`, `eks`, `kind`,
    /// `k3d`, `minikube`, `rancher_desktop`, `docker_desktop`, `kubernetes` (any other).
    pub distribution: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// What this device is in it: `server` (control plane) or `worker`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
    /// Whether its API answered. `false`: the lists are the last ones it gave. Absent where it
    /// isn't asked (a worker node, or a cluster inside something else).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered: Option<bool>,
    /// [`Engine::key`] of the engine whose containers are its nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// Local account it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// A node of a cluster.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClusterNode {
    pub cluster: String,
    pub name: String,
    /// `control-plane`, `etcd`, `worker`, …
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// `ready`, `not_ready`, `cordoned`; for a node that is a container, the container's state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Container runtime and version, e.g. `containerd://2.2.2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// A deployment, stateful set, daemon set or cron job.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Workload {
    pub cluster: String,
    pub namespace: String,
    /// `Deployment`, `StatefulSet`, `DaemonSet`, `CronJob`.
    pub kind: String,
    pub name: String,
    /// `running`, `not_ready`, `stopped` (scaled to none), `scheduled` or `suspended` (cron jobs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// A pod that hasn't finished.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Pod {
    pub cluster: String,
    pub namespace: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// `running`, `not_ready`, `pending`, `unknown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Why a container waits, e.g. `ImagePullBackOff`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What made it: `Deployment/web`, `Job/backup-1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// An app installed on a cluster with Helm (one release).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HelmApp {
    pub cluster: String,
    pub namespace: String,
    /// Release name.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chart: Option<String>,
    /// Chart version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Helm's own word: `deployed`, `failed`, `pending-upgrade`, …
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// The whole section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Containers {
    #[serde(default)]
    pub engines: Vec<Engine>,
    #[serde(default)]
    pub containers: Vec<Container>,
    #[serde(default)]
    pub images: Vec<Image>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clusters: Vec<Cluster>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<ClusterNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workloads: Vec<Workload>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pods: Vec<Pod>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apps: Vec<HelmApp>,
    /// More than fits: some lists are cut short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Container {
    pub fn item_key(&self) -> String {
        format!("container:{}/{}", self.engine, self.name)
    }
}

impl Image {
    pub fn item_key(&self) -> String {
        format!("image:{}/{}", self.engine, self.id)
    }
}

impl Cluster {
    pub fn item_key(&self) -> String {
        format!("cluster:{}", self.key)
    }
}

impl ClusterNode {
    pub fn item_key(&self) -> String {
        format!("node:{}/{}", self.cluster, self.name)
    }
}

impl Workload {
    pub fn item_key(&self) -> String {
        format!(
            "workload:{}/{}/{}/{}",
            self.cluster, self.namespace, self.kind, self.name
        )
    }
}

impl HelmApp {
    pub fn item_key(&self) -> String {
        format!("helm:{}/{}/{}", self.cluster, self.namespace, self.name)
    }
}

impl Engine {
    pub fn item_key(&self) -> String {
        format!("engine:{}", self.key)
    }
}

fn check_key(what: &str, s: &str) -> Result<(), String> {
    if s.trim().is_empty() || s.len() > 256 {
        return Err(format!(
            "section `{SECTION}`: every {what} needs a key of 1 to 256 bytes"
        ));
    }
    Ok(())
}

fn check_count(what: &str, have: usize, max: usize) -> Result<(), String> {
    if have > max {
        return Err(format!("section `{SECTION}` has more than {max} {what}"));
    }
    Ok(())
}

/// Sorted by key, the last entry per key kept.
fn by_key<T, K: Ord>(
    list: Vec<T>,
    mut key: impl FnMut(&mut T) -> Result<K, String>,
) -> Result<Vec<T>, String> {
    let mut out = BTreeMap::new();
    for mut item in list {
        let k = key(&mut item)?;
        out.insert(k, item);
    }
    Ok(out.into_values().collect())
}

fn tidy(list: &mut Vec<String>) {
    list.sort();
    list.dedup();
}

fn check_ports(ports: &mut Vec<String>) -> Result<(), String> {
    tidy(ports);
    if ports.len() > MAX_PORTS {
        return Err(format!(
            "section `{SECTION}`: a container has more than {MAX_PORTS} ports"
        ));
    }
    Ok(())
}

/// Parse a `containers` section: last entry wins per key, every list sorted by key and ports
/// sorted, so the same state always hashes the same.
pub fn parse(value: &Value) -> Result<Containers, String> {
    if !value.is_object() {
        return Err(format!("section `{SECTION}` must be a JSON object"));
    }
    let c: Containers = serde_json::from_value(value.clone())
        .map_err(|e| format!("section `{SECTION}` is malformed: {e}"))?;
    check_count("engines", c.engines.len(), MAX_ENGINES)?;
    check_count("containers", c.containers.len(), MAX_CONTAINERS)?;
    check_count("images", c.images.len(), MAX_IMAGES)?;
    check_count("clusters", c.clusters.len(), MAX_CLUSTERS)?;
    check_count("nodes", c.nodes.len(), MAX_NODES)?;
    check_count("workloads", c.workloads.len(), MAX_WORKLOADS)?;
    check_count("pods", c.pods.len(), MAX_PODS)?;
    check_count("Helm apps", c.apps.len(), MAX_HELM_APPS)?;
    normalise(c)
}

fn normalise(mut c: Containers) -> Result<Containers, String> {
    c.engines = by_key(c.engines, |e| {
        check_key("engine", &e.key)?;
        tidy(&mut e.oci_runtimes);
        Ok(e.key.clone())
    })?;
    c.containers = by_key(c.containers, |k| {
        check_key("container", &k.engine)?;
        check_key("container", &k.name)?;
        check_ports(&mut k.ports)?;
        Ok((k.engine.clone(), k.name.clone()))
    })?;
    c.images = by_key(c.images, |i| {
        check_key("image", &i.engine)?;
        check_key("image", &i.id)?;
        tidy(&mut i.tags);
        tidy(&mut i.digests);
        i.digests.truncate(MAX_DIGESTS);
        Ok((i.engine.clone(), i.id.clone()))
    })?;
    c.clusters = by_key(c.clusters, |k| {
        check_key("cluster", &k.key)?;
        Ok(k.key.clone())
    })?;
    c.nodes = by_key(c.nodes, |n| {
        check_key("node", &n.cluster)?;
        check_key("node", &n.name)?;
        tidy(&mut n.roles);
        tidy(&mut n.addresses);
        Ok((n.cluster.clone(), n.name.clone()))
    })?;
    c.workloads = by_key(c.workloads, |w| {
        check_key("workload", &w.cluster)?;
        check_key("workload", &w.namespace)?;
        check_key("workload", &w.kind)?;
        check_key("workload", &w.name)?;
        check_ports(&mut w.ports)?;
        tidy(&mut w.images);
        Ok((
            w.cluster.clone(),
            w.namespace.clone(),
            w.name.clone(),
            w.kind.clone(),
        ))
    })?;
    c.pods = by_key(c.pods, |p| {
        check_key("pod", &p.cluster)?;
        check_key("pod", &p.namespace)?;
        check_key("pod", &p.name)?;
        tidy(&mut p.images);
        Ok((p.cluster.clone(), p.namespace.clone(), p.name.clone()))
    })?;
    c.apps = by_key(c.apps, |a| {
        check_key("Helm app", &a.cluster)?;
        check_key("Helm app", &a.namespace)?;
        check_key("Helm app", &a.name)?;
        Ok((a.cluster.clone(), a.namespace.clone(), a.name.clone()))
    })?;
    Ok(c)
}

/// What an agent sends: sorted, entries without a usable key left out, and every list cut to its
/// bound and the whole to [`FIT_BYTES`], since a section over a bound would be refused whole.
pub fn fit(mut c: Containers) -> Containers {
    let ok = |s: &String| !s.trim().is_empty() && s.len() <= 256;
    c.engines.retain(|e| ok(&e.key));
    c.containers.retain(|k| ok(&k.engine) && ok(&k.name));
    c.images.retain(|i| ok(&i.engine) && ok(&i.id));
    c.clusters.retain(|k| ok(&k.key));
    c.nodes.retain(|n| ok(&n.cluster) && ok(&n.name));
    c.workloads
        .retain(|w| ok(&w.cluster) && ok(&w.namespace) && ok(&w.kind) && ok(&w.name));
    c.pods
        .retain(|p| ok(&p.cluster) && ok(&p.namespace) && ok(&p.name));
    c.apps
        .retain(|a| ok(&a.cluster) && ok(&a.namespace) && ok(&a.name));
    let ports = c.containers.iter_mut().map(|k| &mut k.ports);
    for p in ports.chain(c.workloads.iter_mut().map(|w| &mut w.ports)) {
        tidy(p);
        p.truncate(MAX_PORTS);
    }
    let Ok(mut c) = normalise(c) else {
        return Containers::default();
    };
    let mut cut = false;
    fn keep<T>(list: &mut Vec<T>, max: usize, cut: &mut bool) {
        *cut |= list.len() > max;
        list.truncate(max);
    }
    keep(&mut c.engines, MAX_ENGINES, &mut cut);
    keep(&mut c.containers, MAX_CONTAINERS, &mut cut);
    keep(&mut c.images, MAX_IMAGES, &mut cut);
    keep(&mut c.clusters, MAX_CLUSTERS, &mut cut);
    keep(&mut c.nodes, MAX_NODES, &mut cut);
    keep(&mut c.workloads, MAX_WORKLOADS, &mut cut);
    keep(&mut c.pods, MAX_PODS, &mut cut);
    keep(&mut c.apps, MAX_HELM_APPS, &mut cut);
    // Pods go first: their workloads say nearly the same.
    for _ in 0..40 {
        if serde_json::to_vec(&c).map_or(0, |v| v.len()) <= FIT_BYTES {
            break;
        }
        cut = true;
        let half = |n: usize| n / 2;
        if !c.pods.is_empty() {
            c.pods.truncate(half(c.pods.len()));
        } else if c.images.len() > 100 {
            c.images.truncate(half(c.images.len()));
        } else if c.containers.len() > 100 {
            c.containers.truncate(half(c.containers.len()));
        } else if c.workloads.len() > 100 {
            c.workloads.truncate(half(c.workloads.len()));
        } else {
            c.nodes.truncate(half(c.nodes.len()));
            c.images.truncate(half(c.images.len()));
            c.containers.truncate(half(c.containers.len()));
            c.workloads.truncate(half(c.workloads.len()));
        }
    }
    if cut {
        c.truncated = Some(true);
    }
    c
}

/// Fill in what an engine or a cluster didn't answer this time from the `last` report, so a
/// cluster that is restarting doesn't look like one whose apps were all removed. What is no
/// longer on the device at all isn't kept.
pub fn keep_last(now: &mut Containers, last: &Containers) {
    for e in now.engines.iter().filter(|e| e.answered == Some(false)) {
        let mine = |engine: &str| engine == e.key;
        now.containers.retain(|k| !mine(&k.engine));
        now.images.retain(|i| !mine(&i.engine));
        let kept = last.containers.iter().filter(|k| mine(&k.engine));
        now.containers.extend(kept.cloned());
        let kept = last.images.iter().filter(|i| mine(&i.engine));
        now.images.extend(kept.cloned());
    }
    for k in now.clusters.iter().filter(|k| k.answered == Some(false)) {
        let mine = |cluster: &str| cluster == k.key;
        now.nodes.retain(|n| !mine(&n.cluster));
        now.workloads.retain(|w| !mine(&w.cluster));
        now.pods.retain(|p| !mine(&p.cluster));
        now.apps.retain(|a| !mine(&a.cluster));
        let kept = last.nodes.iter().filter(|n| mine(&n.cluster));
        now.nodes.extend(kept.cloned());
        let kept = last.workloads.iter().filter(|w| mine(&w.cluster));
        now.workloads.extend(kept.cloned());
        let kept = last.pods.iter().filter(|p| mine(&p.cluster));
        now.pods.extend(kept.cloned());
        let kept = last.apps.iter().filter(|a| mine(&a.cluster));
        now.apps.extend(kept.cloned());
    }
}

/// Everything the change log follows, by its key (`engine:…`, `container:…`, `image:…`,
/// `cluster:…`, `node:…`, `workload:…`, `helm:…`), for diffing. Pods and their containers are
/// left out (see the module's own comment).
pub fn items(c: &Containers) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    let mut put = |key: String, v: serde_json::Result<Value>| {
        out.insert(key, v.expect("inventory serialises"));
    };
    for e in &c.engines {
        put(e.item_key(), serde_json::to_value(e));
    }
    for k in c.containers.iter().filter(|k| k.namespace.is_none()) {
        put(k.item_key(), serde_json::to_value(k));
    }
    for i in &c.images {
        put(i.item_key(), serde_json::to_value(i));
    }
    for k in &c.clusters {
        put(k.item_key(), serde_json::to_value(k));
    }
    for n in &c.nodes {
        put(n.item_key(), serde_json::to_value(n));
    }
    for w in &c.workloads {
        put(w.item_key(), serde_json::to_value(w));
    }
    for a in &c.apps {
        put(a.item_key(), serde_json::to_value(a));
    }
    out
}

/// Format a published port the way `docker ps` shows it: `0.0.0.0:8080->80/tcp`, or `80/tcp`
/// when it isn't published.
pub fn port_string(
    host_ip: Option<&str>,
    host_port: Option<u64>,
    container_port: u64,
    proto: &str,
) -> String {
    let proto = if proto.is_empty() { "tcp" } else { proto };
    match host_port {
        Some(hp) if hp > 0 => {
            let ip = host_ip.filter(|s| !s.is_empty()).unwrap_or("0.0.0.0");
            format!("{ip}:{hp}->{container_port}/{proto}")
        }
        _ => format!("{container_port}/{proto}"),
    }
}

/// `sha256:0123…` or a full ID → the 12-character short ID `docker ps` shows.
pub fn short_id(id: &str) -> String {
    let id = id.strip_prefix("sha256:").unwrap_or(id);
    id.chars().take(12).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_sorts_and_deduplicates() {
        let v = json!({
            "engines": [{"key": "podman", "kind": "podman"}, {"key": "docker", "kind": "docker", "new_field": 1}],
            "containers": [
                {"engine": "podman", "name": "web", "ports": ["b", "a", "a"], "state": "running"},
                {"engine": "docker", "name": "db"},
                {"engine": "podman", "name": "web", "ports": ["c"], "state": "exited"}
            ],
            "images": [{"engine": "docker", "id": "abc", "tags": ["x:2", "x:1"]}],
            "machines_note": "kept"
        });
        let c = parse(&v).unwrap();
        assert_eq!(c.engines[0].key, "docker");
        assert_eq!(c.engines[0].extra["new_field"], json!(1));
        assert_eq!(c.containers.len(), 2);
        assert_eq!(c.containers[1].state.as_deref(), Some("exited"));
        assert_eq!(c.containers[1].ports, vec!["c"]);
        assert_eq!(c.images[0].tags, vec!["x:1", "x:2"]);
        assert_eq!(c.extra["machines_note"], json!("kept"));
    }

    #[test]
    fn rejects_bad_sections() {
        assert!(parse(&json!([])).is_err());
        assert!(parse(&json!({"engines": [{"key": "", "kind": "docker"}]})).is_err());
        assert!(parse(&json!({"containers": [{"engine": "docker"}]})).is_err());
        assert!(parse(&json!({})).is_ok());
    }

    #[test]
    fn item_keys() {
        let c = parse(&json!({
            "engines": [{"key": "docker", "kind": "docker"}],
            "containers": [{"engine": "docker", "name": "db"}],
            "images": [{"engine": "docker", "id": "abc"}]
        }))
        .unwrap();
        let keys: Vec<_> = items(&c).into_keys().collect();
        assert_eq!(
            keys,
            vec!["container:docker/db", "engine:docker", "image:docker/abc"]
        );
    }

    #[test]
    fn clusters_are_sorted_and_diffed_without_pods() {
        let app = |ns: &str, v: &str| json!({"cluster": "k3s", "namespace": ns, "name": "runner", "version": v});
        let c = parse(&json!({
            "clusters": [{"key": "k3s", "distribution": "k3s", "future": 1}],
            "nodes": [{"cluster": "k3s", "name": "n1", "roles": ["worker", "etcd"]}],
            "workloads": [{"cluster": "k3s", "namespace": "a", "kind": "Deployment", "name": "web"}],
            "pods": [{"cluster": "k3s", "namespace": "a", "name": "web-1"}],
            "containers": [{"engine": "containerd:k3s", "name": "a/web-1/web", "namespace": "a", "pod": "web-1"}],
            "apps": [app("b", "1"), app("a", "1"), app("b", "2")]
        }))
        .unwrap();
        assert_eq!(c.apps.len(), 2);
        assert_eq!(c.apps[1].version.as_deref(), Some("2"));
        assert_eq!(c.nodes[0].roles, vec!["etcd", "worker"]);
        assert_eq!(c.clusters[0].extra["future"], json!(1));
        let keys: Vec<_> = items(&c).into_keys().collect();
        assert_eq!(
            keys,
            vec![
                "cluster:k3s",
                "helm:k3s/a/runner",
                "helm:k3s/b/runner",
                "node:k3s/n1",
                "workload:k3s/a/Deployment/web"
            ]
        );
        assert!(
            parse(&json!({"apps": [{"cluster": "k3s", "namespace": "", "name": "x"}]})).is_err()
        );
        // An older agent's section stays as it was.
        let old = serde_json::to_value(parse(&json!({"engines": []})).unwrap()).unwrap();
        assert_eq!(old, json!({"engines": [], "containers": [], "images": []}));
    }

    #[test]
    fn a_cluster_that_does_not_answer_keeps_its_last_lists() {
        let last = parse(&json!({
            "apps": [{"cluster": "k3s", "namespace": "a", "name": "x"}, {"cluster": "gone", "namespace": "a", "name": "y"}],
            "containers": [{"engine": "crio", "name": "c"}],
        }))
        .unwrap();
        let mut now = parse(&json!({
            "clusters": [{"key": "k3s", "distribution": "k3s", "answered": false}],
            "engines": [{"key": "crio", "kind": "crio", "answered": false}]
        }))
        .unwrap();
        keep_last(&mut now, &last);
        assert_eq!(now.apps.len(), 1, "only what is still on the device");
        assert_eq!(now.containers.len(), 1);
        // Answered and empty: really removed.
        now.clusters[0].answered = Some(true);
        now.apps.clear();
        keep_last(&mut now, &last);
        assert!(now.apps.is_empty());
    }

    #[test]
    fn a_report_is_cut_to_what_the_server_takes() {
        let mut c = Containers::default();
        for n in 0..6_000 {
            c.pods.push(Pod {
                cluster: "k3s".into(),
                namespace: "n".repeat(200),
                name: format!("p{n}"),
                images: vec!["i".repeat(300)],
                ..Default::default()
            });
        }
        c.images.push(Image::default());
        let c = fit(c);
        assert_eq!(c.truncated, Some(true));
        assert!(!c.pods.is_empty() && c.images.is_empty());
        let v = serde_json::to_value(&c).unwrap();
        assert!(v.to_string().len() <= FIT_BYTES);
        assert_eq!(parse(&v).unwrap(), c);
    }

    #[test]
    fn ports_and_ids() {
        assert_eq!(
            port_string(Some("127.0.0.1"), Some(5432), 5432, "tcp"),
            "127.0.0.1:5432->5432/tcp"
        );
        assert_eq!(
            port_string(None, Some(80), 8080, ""),
            "0.0.0.0:80->8080/tcp"
        );
        assert_eq!(port_string(None, None, 53, "udp"), "53/udp");
        assert_eq!(short_id("sha256:0123456789abcdef"), "0123456789ab");
    }

    #[test]
    fn repo_digests_take_only_names_with_a_sha256_digest() {
        let d = format!("sha256:{}", "a".repeat(64));
        let v = serde_json::json!([
            format!("nginx@{d}"),
            format!("docker.io/library/nginx@{d}"),
            format!("nginx@{d}"),
            "nginx:latest",
            format!("@{d}"),
            "nginx@sha256:short",
            format!("nginx@sha512:{}", "a".repeat(128)),
            7
        ]);
        assert_eq!(
            repo_digests(&v),
            vec![format!("docker.io/library/nginx@{d}"), format!("nginx@{d}")]
        );
        assert!(repo_digests(&serde_json::json!(null)).is_empty());
        let many: Vec<String> = (0..40).map(|n| format!("r{n:02}@{d}")).collect();
        assert_eq!(repo_digests(&serde_json::json!(many)).len(), MAX_DIGESTS);
    }

    #[test]
    fn an_image_without_digests_reads_as_before() {
        // An older agent's image, and one a newer agent sends to an older reader.
        let old: Image =
            serde_json::from_value(serde_json::json!({"engine": "docker", "id": "0123456789ab"}))
                .unwrap();
        assert!(old.digests.is_empty());
        assert!(!serde_json::to_string(&old).unwrap().contains("digests"));
    }
}
