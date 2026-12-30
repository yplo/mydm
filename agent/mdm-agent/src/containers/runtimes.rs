// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Container runtimes other than Docker and Podman in the container inventory:
//!
//! - containerd (its own service, the one a Kubernetes distribution brings, rootless with
//!   nerdctl, and on Windows) and CRI-O: through `crictl` where Kubernetes runs on them, else
//!   `nerdctl`, else containerd's own `ctr`. Asked only while their process runs.
//! - LXD and Incus: their REST API on the local socket, only while their daemon runs (the socket
//!   would start it).
//! - LXC containers (`lxc-ls`), systemd-nspawn machines (systemd's files), and Apptainer or
//!   Singularity (the version only: they have no list of containers).
//!
//! Of a container only the fields of `mdm_core::containers` are kept; its environment, its
//! arguments and an LXD instance's configuration never are.

use super::{api_json, cli_version, find_binary, kubernetes, limited, rfc3339, s, stopped, User};
use crate::sys::Sys;
use mdm_core::containers::{port_string, short_id, Container, Containers, Engine, Image};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Containers looked at one by one where a runtime only lists their IDs.
const MAX_LOOKED_AT: usize = 300;

/// A command and its first arguments.
type Tool = Vec<String>;

fn tool(program: Option<String>, args: &[&str]) -> Option<Tool> {
    program.map(|p| {
        std::iter::once(p)
            .chain(args.iter().map(|a| a.to_string()))
            .collect()
    })
}

fn run(sys: &dyn Sys, tool: &Tool, args: &[&str]) -> Option<String> {
    let mut a: Vec<&str> = tool[1..].iter().map(String::as_str).collect();
    a.extend_from_slice(args);
    let o = limited(sys, &tool[0], &a).ok()?;
    if !o.ok() {
        tracing::debug!(program = %tool[0], error = %o.text(), "container runtime doesn't answer");
        return None;
    }
    Some(o.stdout)
}

/// One containerd or CRI-O to look into.
struct Runtime {
    engine: Engine,
    crictl: Option<Tool>,
    nerdctl: Option<Tool>,
    ctr: Option<Tool>,
}

/// Every containerd and CRI-O on a Linux device, after its clusters were found.
pub(super) fn linux(sys: &dyn Sys, procs: &[(String, u32)], users: &[User], out: &mut Containers) {
    let runs = |name: &str| procs.iter().any(|(n, uid)| n == name && *uid == 0);
    let has = |p: &str| sys.path_exists(Path::new(p));
    let crictl = |program: Option<String>, socket: &str| {
        tool(
            program,
            &[
                "--runtime-endpoint",
                &format!("unix://{socket}"),
                "--timeout",
                "10s",
            ],
        )
    };
    let mut list = Vec::new();

    // The system's own.
    let socket = "/run/containerd/containerd.sock";
    let docker = find_binary(sys, "dockerd").is_some();
    if runs("containerd") && has(socket) {
        let ctr = find_binary(sys, "ctr");
        let mut engine = running("containerd", "containerd", "service");
        engine.version = cli_version(sys, &find_binary(sys, "containerd").unwrap_or_default());
        list.push(Runtime {
            engine,
            crictl: crictl(find_binary(sys, "crictl"), socket),
            nerdctl: tool(find_binary(sys, "nerdctl"), &[]),
            ctr: tool(ctr, &["--address", socket]),
        });
    } else if let Some(bin) = find_binary(sys, "containerd").filter(|_| !docker) {
        let version = cli_version(sys, &bin);
        out.engines
            .push(stopped("containerd", "containerd", version, "service"));
    }

    // What a Kubernetes distribution brings.
    let local = "/usr/local/bin/crictl".to_string();
    let any_crictl = || find_binary(sys, "crictl").or_else(|| has(&local).then(|| local.clone()));
    for k in &out.clusters {
        if k.running != Some(true) {
            continue;
        }
        let (socket, crictl, ctr) = match k.key.as_str() {
            "k3s" => {
                let k3s = kubernetes::k3s_program(sys);
                (
                    "/run/k3s/containerd/containerd.sock",
                    tool(k3s.clone(), &["crictl"]),
                    tool(k3s, &["ctr"]),
                )
            }
            "rke2" => {
                let socket = "/run/k3s/containerd/containerd.sock";
                let bin =
                    |n: &str| Some(format!("/var/lib/rancher/rke2/bin/{n}")).filter(|p| has(p));
                (
                    socket,
                    crictl(bin("crictl"), socket),
                    tool(bin("ctr"), &["--address", socket]),
                )
            }
            "microk8s" => {
                let socket = "/var/snap/microk8s/common/run/containerd.sock";
                let ctr = Some("/snap/microk8s/current/bin/ctr".to_string()).filter(|p| has(p));
                (
                    socket,
                    crictl(any_crictl(), socket),
                    tool(ctr, &["--address", socket]),
                )
            }
            "k0s" => {
                let socket = "/run/k0s/containerd.sock";
                (
                    socket,
                    crictl(any_crictl(), socket),
                    tool(find_binary(sys, "k0s"), &["ctr"]),
                )
            }
            _ => continue,
        };
        if !has(socket) {
            continue;
        }
        let mut engine = running(&format!("containerd:{}", k.key), "containerd", "kubernetes");
        engine.cluster = Some(k.key.clone());
        list.push(Runtime {
            engine,
            crictl,
            nerdctl: None,
            ctr,
        });
    }

    let socket = "/var/run/crio/crio.sock";
    if let Some(bin) = find_binary(sys, "crio") {
        let version = cli_version(sys, &bin);
        if runs("crio") && has(socket) {
            let mut engine = running("crio", "crio", "service");
            engine.version = version;
            list.push(Runtime {
                engine,
                crictl: crictl(any_crictl(), socket),
                nerdctl: None,
                ctr: None,
            });
        } else {
            out.engines
                .push(stopped("crio", "crio", version, "service"));
        }
    }

    // Rootless containerd: only nerdctl, as that person, gets into its own namespaces.
    let (nerdctl, runuser) = (find_binary(sys, "nerdctl"), find_binary(sys, "runuser"));
    for u in users.iter().filter(|u| u.uid >= 1000 && u.uid < 60000) {
        if !has(&format!("/run/user/{}/containerd-rootless", u.uid))
            || !procs
                .iter()
                .any(|(n, uid)| n == "containerd" && *uid == u.uid)
        {
            continue;
        }
        let mut engine = running(&format!("containerd:user:{}", u.name), "containerd", "user");
        engine.user = Some(u.name.clone());
        engine.rootless = Some(true);
        let nerdctl = nerdctl.as_ref().zip(runuser.clone()).map(|(n, r)| {
            [
                &r,
                "-u",
                &u.name,
                "--",
                "env",
                &format!("HOME={}", u.home),
                &format!("XDG_RUNTIME_DIR=/run/user/{}", u.uid),
                n,
            ]
            .iter()
            .map(|a| a.to_string())
            .collect()
        });
        list.push(Runtime {
            engine,
            crictl: None,
            nerdctl,
            ctr: None,
        });
    }

    for r in list {
        look(sys, r, docker, out);
    }
}

/// containerd on Windows: its pipe is there only while it runs. Its programs are used only from
/// `Program Files`, where none but an administrator can put one.
pub(super) fn windows(sys: &dyn Sys, pipes: &[String], out: &mut Containers) {
    if !pipes.iter().any(|p| p == "containerd-containerd") {
        return;
    }
    let program = |name: &str| {
        [
            format!(r"C:\Program Files\containerd\bin\{name}.exe"),
            format!(r"C:\Program Files\containerd\{name}.exe"),
        ]
        .into_iter()
        .find(|p| sys.path_exists(Path::new(p)))
    };
    let mut engine = running("containerd", "containerd", "service");
    engine.version = program("containerd").and_then(|p| cli_version(sys, &p));
    let r = Runtime {
        engine,
        crictl: tool(
            program("crictl"),
            &[
                "--runtime-endpoint",
                "npipe:////./pipe/containerd-containerd",
                "--timeout",
                "10s",
            ],
        ),
        nerdctl: tool(program("nerdctl"), &[]),
        ctr: tool(program("ctr"), &[]),
    };
    look(sys, r, false, out);
}

fn running(key: &str, kind: &str, mode: &str) -> Engine {
    Engine {
        running: Some(true),
        ..stopped(key, kind, None, mode)
    }
}

/// Read one runtime. Any list that doesn't come makes the whole engine "didn't answer".
fn look(sys: &dyn Sys, r: Runtime, docker: bool, out: &mut Containers) {
    let mut e = r.engine;
    let mut got = Containers::default();
    let answered = if e.kind == "crio" {
        r.crictl
            .as_ref()
            .and_then(|c| cri(sys, c, &e.key, &mut got))
    } else {
        containerd(sys, &r.crictl, &r.nerdctl, &r.ctr, &e.key, &mut got)
    };
    match answered {
        Some(namespaces) => {
            // Docker runs its containers in a containerd of its own (namespace `moby`): one that
            // holds nothing else is part of Docker, which is listed already.
            if docker && e.key == "containerd" && namespaces == 0 {
                return;
            }
            if e.version.is_none() {
                e.version = r.ctr.as_ref().and_then(|c| ctr_version(sys, c));
            }
            e.oci_runtimes = got
                .engines
                .drain(..)
                .flat_map(|g| g.oci_runtimes)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            out.containers.append(&mut got.containers);
            out.images.append(&mut got.images);
        }
        // Without any of their programs there is nothing to ask with: not a failure.
        None if r.crictl.is_none() && r.nerdctl.is_none() && r.ctr.is_none() => {}
        None => e.answered = Some(false),
    }
    out.engines.push(e);
}

/// The server's version, the last one `ctr version` prints.
fn ctr_version(sys: &dyn Sys, ctr: &Tool) -> Option<String> {
    run(sys, ctr, &["version"])?
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("Version:"))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Every namespace of a containerd but Docker's; how many there were.
fn containerd(
    sys: &dyn Sys,
    crictl: &Option<Tool>,
    nerdctl: &Option<Tool>,
    ctr: &Option<Tool>,
    key: &str,
    out: &mut Containers,
) -> Option<usize> {
    let names = match (ctr, nerdctl) {
        (Some(c), _) => run(sys, c, &["namespaces", "ls", "-q"])?,
        (None, Some(n)) => run(sys, n, &["namespace", "ls", "-q"])?,
        // Only Kubernetes' own is to be had.
        (None, None) => return cri(sys, crictl.as_ref()?, key, out),
    };
    let mut count = 0;
    for ns in names.split_whitespace() {
        if matches!(ns, "moby" | "plugins.moby") {
            continue;
        }
        count += 1;
        let done = match (crictl, nerdctl, ctr) {
            (Some(c), _, _) if ns == "k8s.io" => cri(sys, c, key, out).is_some(),
            (_, Some(n), _) if ns != "k8s.io" => by_nerdctl(sys, n, ns, key, out).is_some(),
            (_, _, Some(c)) => by_ctr(sys, c, ns, key, out).is_some(),
            _ => true,
        };
        if !done {
            return None;
        }
    }
    Some(count)
}

// ---- crictl: containerd and CRI-O as Kubernetes uses them ----

/// `2026-…Z` from nanoseconds since 1970, as a JSON string or number.
fn from_nanos(v: &Value) -> Option<String> {
    let n = v.as_i64().or_else(|| v.as_str()?.parse().ok())?;
    rfc3339(Some(n / 1_000_000_000))
}

/// The pods' running containers and the images of a CRI runtime.
fn cri(sys: &dyn Sys, crictl: &Tool, key: &str, out: &mut Containers) -> Option<usize> {
    let json =
        |args: &[&str]| -> Option<Value> { serde_json::from_str(&run(sys, crictl, args)?).ok() };
    let images = json(&["images", "-o", "json"])?;
    let containers = json(&["ps", "-o", "json"])?;
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for i in images["images"].as_array().into_iter().flatten() {
        let Some(id) = s(i, "id") else { continue };
        let tags = super::tags(&i["repoTags"]);
        if let Some(t) = tags.first() {
            names.insert(short_id(&id), t.clone());
        }
        out.images.push(Image {
            engine: key.into(),
            id: short_id(&id),
            tags,
            size_bytes: i["size"]
                .as_u64()
                .or_else(|| i["size"].as_str()?.parse().ok()),
            digests: mdm_core::containers::repo_digests(&i["repoDigests"]),
            ..Default::default()
        });
    }
    for c in containers["containers"].as_array().into_iter().flatten() {
        let labels = &c["labels"];
        let image = s(&c["image"], "userSpecifiedImage").or_else(|| s(&c["image"], "image"));
        let held = [image.clone(), s(c, "imageId"), s(c, "imageRef")]
            .into_iter()
            .flatten()
            .find_map(|i| names.get_key_value(&short_id(&i)));
        let mut k = Container {
            engine: key.into(),
            id: s(c, "id").map(|i| short_id(&i)),
            // Kubernetes may know an image by its ID only.
            image: match held {
                Some((_, tag)) => Some(tag.clone()),
                None => image,
            },
            image_id: held.map(|(id, _)| id.clone()),
            state: s(c, "state").map(|s| s.trim_start_matches("CONTAINER_").to_lowercase()),
            created: from_nanos(&c["createdAt"]),
            ..Default::default()
        };
        let Some(name) = s(&c["metadata"], "name") else {
            continue;
        };
        in_pod(&mut k, labels, name);
        out.containers.push(k);
    }
    Some(1)
}

/// Name a container after its pod.
fn in_pod(c: &mut Container, labels: &Value, name: String) {
    c.pod = s(labels, "io.kubernetes.pod.name");
    c.namespace = s(labels, "io.kubernetes.pod.namespace");
    c.name = match (&c.namespace, &c.pod) {
        (Some(ns), Some(pod)) => format!("{ns}/{pod}/{name}"),
        _ => name,
    };
}

// ---- nerdctl ----

/// `47.5 MiB`, `1.2GB`, `10.0 B` → bytes.
fn size(text: &str) -> Option<u64> {
    let text = text.trim();
    let at = text.find(|c: char| c.is_ascii_alphabetic())?;
    let n: f64 = text[..at].trim().parse().ok()?;
    let unit = text[at..].trim();
    let base: f64 = if unit.contains('i') { 1024.0 } else { 1000.0 };
    let power = match unit.chars().next()?.to_ascii_uppercase() {
        'B' => 0,
        'K' => 1,
        'M' => 2,
        'G' => 3,
        'T' => 4,
        _ => return None,
    };
    Some((n * base.powi(power)) as u64)
}

/// One namespace through nerdctl, which prints a JSON object per line.
fn by_nerdctl(
    sys: &dyn Sys,
    nerdctl: &Tool,
    ns: &str,
    key: &str,
    out: &mut Containers,
) -> Option<()> {
    let lines = |args: &[&str]| -> Option<Vec<Value>> {
        let mut a = vec!["--namespace", ns];
        a.extend_from_slice(args);
        let text = run(sys, nerdctl, &a)?;
        Some(
            text.lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect(),
        )
    };
    for c in lines(&["ps", "-a", "--format", "json"])? {
        let id = s(&c, "ID");
        let Some(name) = s(&c, "Names").or_else(|| id.clone()) else {
            continue;
        };
        let status = s(&c, "Status").unwrap_or_default().to_lowercase();
        let mut k = Container {
            engine: key.into(),
            name: named(ns, name),
            id: id.map(|i| short_id(&i)),
            image: s(&c, "Image"),
            state: Some(
                match status.split([' ', '(']).next().unwrap_or("") {
                    "up" => "running",
                    "" => "unknown",
                    word => word,
                }
                .into(),
            ),
            ports: s(&c, "Ports")
                .unwrap_or_default()
                .split(", ")
                .filter(|p| !p.is_empty())
                .map(String::from)
                .collect(),
            project: project(ns),
            ..Default::default()
        };
        let labels = nerdctl_labels(&c["Labels"]);
        if let Some(p) = super::label_project(&labels) {
            k.project = Some(p);
        }
        if kubernetes::from_labels(&mut k, &labels, out) {
            out.containers.push(k);
        }
    }
    for i in lines(&["images", "--format", "json"])? {
        let Some(id) = s(&i, "ID") else { continue };
        let tag = match (s(&i, "Repository"), s(&i, "Tag")) {
            (Some(r), Some(t)) if r != "<none>" && t != "<none>" => Some(format!("{r}:{t}")),
            _ => None,
        };
        // nerdctl says 0 where it can't tell the unpacked size; the packed one is there then.
        let bytes = ["Size", "BlobSize"]
            .iter()
            .filter_map(|k| size(&s(&i, k)?))
            .find(|n| *n > 0);
        add_image(out, key, &id, tag, bytes);
    }
    Some(())
}

/// Labels as `a=b,c=d` text, or as an object.
fn nerdctl_labels(v: &Value) -> Value {
    match v {
        Value::String(t) => Value::Object(
            t.split(',')
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.to_string(), v.into()))
                .collect(),
        ),
        v => v.clone(),
    }
}

/// `default` is where people's own containers are: no need to say so.
fn project(ns: &str) -> Option<String> {
    (ns != "default").then(|| ns.to_string())
}

/// The same name may be used in two namespaces.
fn named(ns: &str, name: String) -> String {
    match project(ns) {
        Some(ns) => format!("{ns}/{name}"),
        None => name,
    }
}

/// One image, with every name it has.
fn add_image(
    out: &mut Containers,
    key: &str,
    id: &str,
    tag: Option<String>,
    size_bytes: Option<u64>,
) {
    let id = short_id(id);
    let at = match out
        .images
        .iter()
        .position(|i| i.engine == key && i.id == id)
    {
        Some(at) => at,
        None => {
            out.images.push(Image {
                engine: key.into(),
                id,
                size_bytes,
                ..Default::default()
            });
            out.images.len() - 1
        }
    };
    out.images[at].tags.extend(tag);
}

// ---- ctr ----

/// One namespace through containerd's own tool. Its lists hold IDs only, so each container's
/// labels are looked up.
fn by_ctr(sys: &dyn Sys, ctr: &Tool, ns: &str, key: &str, out: &mut Containers) -> Option<()> {
    let ask = |args: &[&str]| {
        let mut a = vec!["--namespace", ns];
        a.extend_from_slice(args);
        run(sys, ctr, &a)
    };
    let tasks: BTreeMap<String, String> = ask(&["tasks", "ls"])?
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some((f.first()?.to_string(), f.last()?.to_lowercase()))
        })
        .collect();
    let ids = ask(&["containers", "ls", "-q"])?;
    let mut runtimes = BTreeSet::new();
    for id in ids.split_whitespace().take(MAX_LOOKED_AT) {
        let running = tasks.get(id).map(String::as_str);
        // Kubernetes leaves finished containers behind until it cleans up.
        if ns == "k8s.io" && running != Some("running") {
            continue;
        }
        // Gone since the list was made.
        let Some(info) =
            ask(&["containers", "info", id]).and_then(|t| serde_json::from_str::<Value>(&t).ok())
        else {
            continue;
        };
        let labels = &info["Labels"];
        if let Some(r) = s(&info["Runtime"], "Name") {
            runtimes.insert(r);
        }
        let mut c = Container {
            engine: key.into(),
            name: named(
                ns,
                s(labels, "nerdctl/name").unwrap_or_else(|| short_name(id)),
            ),
            id: Some(short_id(id)),
            image: s(&info, "Image"),
            state: Some(match running {
                Some("stopped") | None => "exited".into(),
                Some(r) => r.into(),
            }),
            ports: nerdctl_ports(labels),
            created: s(&info, "CreatedAt").and_then(|t| {
                let t = chrono::DateTime::parse_from_rfc3339(&t).ok()?;
                rfc3339(Some(t.timestamp()))
            }),
            project: super::label_project(labels).or_else(|| project(ns)),
            ..Default::default()
        };
        if ns == "k8s.io" {
            if s(labels, "io.cri-containerd.kind").as_deref() == Some("sandbox") {
                continue;
            }
            let name = s(labels, "io.kubernetes.container.name").unwrap_or_else(|| c.name.clone());
            in_pod(&mut c, labels, name);
            c.project = None;
        } else if !kubernetes::from_labels(&mut c, labels, out) {
            continue;
        }
        out.containers.push(c);
    }
    out.engines.push(Engine {
        oci_runtimes: runtimes.into_iter().collect(),
        ..Default::default()
    });
    for line in ask(&["images", "ls"])?.lines().skip(1) {
        // REF TYPE DIGEST SIZE(two words) PLATFORMS LABELS
        let f: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = f.iter().skip(1).position(|w| w.starts_with("sha256:")) else {
            continue;
        };
        let at = at + 1;
        let bytes = f
            .get(at + 1)
            .zip(f.get(at + 2))
            .and_then(|(n, unit)| size(&format!("{n} {unit}")));
        // Kubernetes names each image by its tag, its digest and its ID.
        let tag = Some(f[0])
            .filter(|r| !r.contains('@') && !r.starts_with("sha256:"))
            .map(String::from);
        add_image(out, key, f[at], tag, bytes);
    }
    Some(())
}

/// An ID made by a program is long and says nothing; one a person gave is a name.
fn short_name(id: &str) -> String {
    if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        short_id(id)
    } else {
        id.to_string()
    }
}

/// Ports nerdctl notes on the container.
fn nerdctl_ports(labels: &Value) -> Vec<String> {
    s(labels, "nerdctl/ports")
        .and_then(|t| serde_json::from_str::<Vec<Value>>(&t).ok())
        .unwrap_or_default()
        .iter()
        .filter_map(|p| {
            Some(port_string(
                p["HostIP"].as_str(),
                p["HostPort"].as_u64(),
                p["ContainerPort"].as_u64()?,
                p["Protocol"].as_str().unwrap_or("tcp"),
            ))
        })
        .collect()
}

// ---- LXC, LXD, Incus, systemd-nspawn, Apptainer ----

pub(super) fn system_containers(sys: &dyn Sys, procs: &[(String, u32)], out: &mut Containers) {
    for (kind, sockets) in [
        (
            "lxd",
            &[
                "/var/snap/lxd/common/lxd/unix.socket",
                "/var/lib/lxd/unix.socket",
            ][..],
        ),
        ("incus", &["/var/lib/incus/unix.socket"][..]),
    ] {
        let process = if kind == "lxd" { "lxd" } else { "incusd" };
        let running_now = procs.iter().any(|(n, uid)| n == process && *uid == 0);
        let socket = sockets.iter().find(|p| sys.path_exists(Path::new(p)));
        match socket {
            Some(socket) if running_now => instances(sys, kind, socket, out),
            Some(_) => out.engines.push(stopped(kind, kind, None, "service")),
            None => {}
        }
    }
    lxc(sys, out);
    nspawn(sys, out);
    for kind in ["apptainer", "singularity"] {
        // Apptainer also answers to its old name.
        if let Some(bin) = find_binary(sys, kind) {
            let mut e = stopped(kind, kind, cli_version(sys, &bin), "user");
            e.running = None;
            out.engines.push(e);
            break;
        }
    }
}

/// LXD's and Incus's REST API, which are the same here.
fn instances(sys: &dyn Sys, kind: &str, socket: &str, out: &mut Containers) {
    let get = |path: &str| {
        let mut v = api_json(sys, socket, path)?;
        Some(v["metadata"].take()).filter(|m| !m.is_null())
    };
    let mut e = running(kind, kind, "service");
    let list = |what: &str| {
        get(&format!("/1.0/{what}?recursion=1&all-projects=true"))
            .and_then(|v| v.as_array().cloned())
    };
    let answers = get("/1.0").zip(list("instances")).zip(list("images"));
    let Some(((server, instances), images)) = answers else {
        e.answered = Some(false);
        out.engines.push(e);
        return;
    };
    let env = &server["environment"];
    e.version = s(env, "server_version");
    e.api_version = s(&server, "api_version");
    e.storage_driver = s(env, "storage");
    e.kernel = s(env, "kernel_version");
    e.arch = s(env, "kernel_architecture");
    out.engines.push(e);
    for i in &instances {
        let Some(name) = s(i, "name") else { continue };
        let ns = s(i, "project").unwrap_or_else(|| "default".into());
        out.containers.push(Container {
            engine: kind.into(),
            name: named(&ns, name),
            image: s(&i["config"], "image.description"),
            image_id: s(&i["config"], "volatile.base_image").map(|i| short_id(&i)),
            state: s(i, "status").map(|s| s.to_lowercase()),
            created: s(i, "created_at"),
            project: project(&ns),
            kind: (i["type"] == "virtual-machine").then(|| "virtual_machine".into()),
            ..Default::default()
        });
    }
    for i in &images {
        let Some(id) = s(i, "fingerprint") else {
            continue;
        };
        let names = i["aliases"].as_array().into_iter().flatten();
        let mut tags: Vec<String> = names.filter_map(|a| s(a, "name")).collect();
        if tags.is_empty() {
            tags.extend(s(&i["properties"], "description"));
        }
        out.images.push(Image {
            engine: kind.into(),
            id: short_id(&id),
            tags,
            size_bytes: i["size"].as_u64(),
            created: s(i, "created_at"),
            ..Default::default()
        });
    }
}

/// LXC without a manager, and Proxmox VE's containers.
fn lxc(sys: &dyn Sys, out: &mut Containers) {
    let Some(ls) = find_binary(sys, "lxc-ls") else {
        return;
    };
    let any = sys
        .list_subdirs(Path::new("/var/lib/lxc"))
        .is_ok_and(|d| !d.is_empty());
    if !any {
        return;
    }
    let mut e = stopped("lxc", "lxc", None, "service");
    e.running = None;
    e.version = limited(sys, &ls, &["--version"])
        .ok()
        .filter(|o| o.ok())
        .map(|o| o.stdout.trim().to_string())
        .filter(|v| !v.is_empty());
    match limited(sys, &ls, &["--fancy", "--fancy-format", "NAME,STATE"]) {
        Ok(o) if o.ok() => {
            for line in o.stdout.lines().skip(1) {
                let mut f = line.split_whitespace();
                if let (Some(name), Some(state)) = (f.next(), f.next()) {
                    out.containers.push(Container {
                        engine: "lxc".into(),
                        name: name.into(),
                        state: Some(state.to_lowercase()),
                        ..Default::default()
                    });
                }
            }
        }
        _ => e.answered = Some(false),
    }
    out.engines.push(e);
}

/// systemd-nspawn: machines that run, from systemd's own files (asking `machinectl` would start
/// its service), and those kept in `/var/lib/machines`.
fn nspawn(sys: &dyn Sys, out: &mut Containers) {
    let mut found: BTreeMap<String, &str> = BTreeMap::new();
    for d in sys
        .list_subdirs(Path::new("/var/lib/machines"))
        .unwrap_or_default()
    {
        if !d.starts_with('.') {
            found.insert(d, "stopped");
        }
    }
    let dir = Path::new("/run/systemd/machines");
    for f in sys.list_dir(dir).unwrap_or_default() {
        // `unit:…` entries are links to the machines.
        if f.contains(':') {
            continue;
        }
        let text = sys.read_string(&dir.join(&f)).ok().flatten();
        let text = text.unwrap_or_default();
        if text.lines().any(|l| l == "SERVICE=systemd-nspawn") {
            found.insert(f, "running");
        }
    }
    if found.is_empty() {
        return;
    }
    let mut e = stopped("nspawn", "nspawn", None, "service");
    e.running = None;
    out.engines.push(e);
    for (name, state) in found {
        out.containers.push(Container {
            engine: "nspawn".into(),
            name,
            state: Some(state.into()),
            ..Default::default()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::{collect, tests::proc};
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::Platform;

    const CRI_PS: &str = r#"{"containers":[{"id":"aaaaaaaaaaaaaaaa","podSandboxId":"p","metadata":{"name":"runner","attempt":0},
        "image":{"image":"sha256:bbbbbbbbbbbbbbbb","userSpecifiedImage":""},"imageRef":"sha256:bbbbbbbbbbbbbbbb","state":"CONTAINER_RUNNING","createdAt":"1764500000000000000",
        "labels":{"io.kubernetes.container.name":"runner","io.kubernetes.pod.name":"runner-1","io.kubernetes.pod.namespace":"ci"}}]}"#;
    const CRI_IMAGES: &str = r#"{"images":[{"id":"sha256:bbbbbbbbbbbbbbbb","repoTags":["docker.io/library/runner:19"],"repoDigests":["docker.io/library/runner@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"],"size":"1234"}]}"#;

    #[test]
    fn k3s_containerd_through_crictl() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/local/bin/k3s", "");
        sys.put("/run/k3s/containerd/containerd.sock", "");
        // A worker: its cluster isn't asked, its containers are.
        proc(&sys, 10, "k3s-agent", 0);
        proc(&sys, 11, "containerd", 0);
        let k3s = "/usr/local/bin/k3s";
        sys.answer(&format!("{k3s} ctr namespaces ls -q"), 0, "k8s.io\n");
        sys.answer(&format!("{k3s} crictl ps"), 0, CRI_PS);
        sys.answer(&format!("{k3s} crictl images"), 0, CRI_IMAGES);
        sys.answer(
            &format!("{k3s} ctr version"),
            0,
            "Client:\n  Version:  v2.2.2-k3s1\n\nServer:\n  Version:  v2.2.2-k3s1\n  Revision:\n",
        );
        let c = collect(&sys);
        assert_eq!(c.engines.len(), 1);
        let e = &c.engines[0];
        assert_eq!(e.key, "containerd:k3s");
        assert_eq!(e.cluster.as_deref(), Some("k3s"));
        assert_eq!(e.version.as_deref(), Some("v2.2.2-k3s1"));
        assert_eq!(e.answered, None);
        let k = &c.containers[0];
        assert_eq!(k.name, "ci/runner-1/runner");
        assert_eq!(k.namespace.as_deref(), Some("ci"));
        assert_eq!(k.state.as_deref(), Some("running"));
        assert_eq!(k.image.as_deref(), Some("docker.io/library/runner:19"));
        assert_eq!(k.created.as_deref(), Some("2025-11-30T10:53:20Z"));
        assert_eq!(c.images[0].size_bytes, Some(1234));
        assert_eq!(c.images[0].digests, vec!["docker.io/library/runner@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]);

        sys.answer(&format!("{k3s} crictl ps"), 1, "");
        assert_eq!(collect(&sys).engines[0].answered, Some(false));
    }

    #[test]
    fn crio() {
        let sys = FakeSys::new(Platform::Linux);
        for f in ["/usr/bin/crio", "/usr/bin/crictl"] {
            sys.put(f, "");
        }
        sys.answer("/usr/bin/crio --version", 0, "crio version 1.34.1\n");
        assert_eq!(collect(&sys).engines[0].running, Some(false));
        sys.put("/var/run/crio/crio.sock", "");
        proc(&sys, 10, "crio", 0);
        let crictl =
            "/usr/bin/crictl --runtime-endpoint unix:///var/run/crio/crio.sock --timeout 10s";
        sys.answer(&format!("{crictl} ps"), 0, CRI_PS);
        sys.answer(&format!("{crictl} images"), 0, CRI_IMAGES);
        let c = collect(&sys);
        assert_eq!(c.engines[0].version.as_deref(), Some("1.34.1"));
        assert_eq!(c.engines[0].running, Some(true));
        assert_eq!(c.containers.len(), 1);
    }

    const CTR: &str = "/usr/bin/ctr --address /run/containerd/containerd.sock";

    fn with_containerd() -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        for f in [
            "/usr/bin/containerd",
            "/usr/bin/ctr",
            "/run/containerd/containerd.sock",
        ] {
            sys.put(f, "");
        }
        proc(&sys, 10, "containerd", 0);
        sys.answer(
            "/usr/bin/containerd --version",
            0,
            "containerd github.com/containerd/containerd/v2 v2.1.4 75cb2b7\n",
        );
        sys
    }

    #[test]
    fn containerd_through_ctr() {
        let sys = with_containerd();
        sys.answer(
            &format!("{CTR} namespaces ls -q"),
            0,
            "default\nk8s.io\nmoby\n",
        );
        let d = format!("{CTR} --namespace default");
        sys.answer(
            &format!("{d} tasks ls"),
            0,
            "TASK    PID     STATUS\nweb     123     RUNNING\n",
        );
        sys.answer(&format!("{d} containers ls -q"), 0, "web\nold\n");
        sys.answer(&format!("{d} containers info web"), 0, r#"{"ID":"web","Labels":{"nerdctl/name":"shop","nerdctl/ports":"[{\"HostPort\":8080,\"ContainerPort\":80,\"Protocol\":\"tcp\",\"HostIP\":\"0.0.0.0\"}]"},"Image":"docker.io/library/nginx:1","Runtime":{"Name":"io.containerd.runc.v2"},"CreatedAt":"2026-12-01T01:02:03.5Z","Spec":{"process":{"env":["TOKEN=s3cret"]}}}"#);
        sys.answer(
            &format!("{d} containers info old"),
            0,
            r#"{"ID":"old","Image":"x"}"#,
        );
        sys.answer(&format!("{d} images ls"), 0, "REF TYPE DIGEST SIZE PLATFORMS LABELS\n\
            docker.io/library/nginx:1 application/vnd.oci.image.index.v1+json sha256:0123456789abcdef 1.5 MiB linux/amd64 -\n\
            docker.io/library/nginx@sha256:0123456789abcdef application/vnd.oci.image.index.v1+json sha256:0123456789abcdef 1.5 MiB linux/amd64 -\n");
        let k = format!("{CTR} --namespace k8s.io");
        sys.answer(
            &format!("{k} tasks ls"),
            0,
            "TASK PID STATUS\np 1 RUNNING\nc 2 RUNNING\n",
        );
        sys.answer(&format!("{k} containers ls -q"), 0, "p\nc\ndone\n");
        sys.answer(
            &format!("{k} containers info p"),
            0,
            r#"{"ID":"p","Labels":{"io.cri-containerd.kind":"sandbox"}}"#,
        );
        sys.answer(&format!("{k} containers info c"), 0, r#"{"ID":"c","Labels":{"io.kubernetes.container.name":"dns","io.kubernetes.pod.name":"dns-1","io.kubernetes.pod.namespace":"kube-system"}}"#);
        sys.answer(&format!("{k} images ls"), 0, "REF\n");
        let c = collect(&sys);
        assert_eq!(c.engines.len(), 1);
        assert_eq!(c.engines[0].version.as_deref(), Some("v2.1.4"));
        assert_eq!(c.engines[0].oci_runtimes, vec!["io.containerd.runc.v2"]);
        let got: Vec<_> = c
            .containers
            .iter()
            .map(|c| (c.name.as_str(), c.state.as_deref().unwrap()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("kube-system/dns-1/dns", "running"),
                ("old", "exited"),
                ("shop", "running"),
            ]
        );
        assert_eq!(c.containers[2].ports, vec!["0.0.0.0:8080->80/tcp"]);
        assert_eq!(c.images.len(), 1);
        assert_eq!(c.images[0].tags, vec!["docker.io/library/nginx:1"]);
        assert_eq!(c.images[0].size_bytes, Some(1_572_864));
        assert!(!serde_json::to_string(&c).unwrap().contains("s3cret"));
        assert!(!sys.ran().iter().any(|r| r.contains("moby")));
    }

    #[test]
    fn dockers_own_containerd_is_not_listed() {
        let sys = with_containerd();
        sys.put("/usr/bin/dockerd", "");
        sys.answer(&format!("{CTR} namespaces ls -q"), 0, "moby\n");
        let keys: Vec<_> = collect(&sys).engines.into_iter().map(|e| e.key).collect();
        assert_eq!(keys, vec!["docker"]);
    }

    #[test]
    fn rootless_containerd_through_nerdctl() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/passwd", "ann:x:1000:1000::/home/ann:/bin/bash\n");
        for f in [
            "/usr/local/bin/nerdctl",
            "/usr/sbin/runuser",
            "/run/user/1000/containerd-rootless/child_pid",
        ] {
            sys.put(f, "");
        }
        proc(&sys, 10, "containerd", 1000);
        let n = "/usr/sbin/runuser -u ann -- env HOME=/home/ann XDG_RUNTIME_DIR=/run/user/1000 /usr/local/bin/nerdctl";
        sys.answer(&format!("{n} namespace ls -q"), 0, "default\nstaging\n");
        sys.answer(&format!("{n} --namespace default ps"), 0, "{\"ID\":\"0123456789ab\",\"Image\":\"docker.io/library/redis:8\",\"Names\":\"cache\",\"Ports\":\"0.0.0.0:6379->6379/tcp\",\"Status\":\"Up\",\"Labels\":\"a=b,com.docker.compose.project=shop\"}\n{\"ID\":\"1\",\"Names\":\"job\",\"Status\":\"Exited (0) 3 hours ago\"}\n");
        sys.answer(&format!("{n} --namespace default images"), 0, "{\"ID\":\"fedcba987654\",\"Repository\":\"redis\",\"Tag\":\"8\",\"Size\":\"47.5 MiB\"}\n{\"ID\":\"0123456789ab\",\"Repository\":\"busybox\",\"Tag\":\"1\",\"Size\":\"0B\",\"BlobSize\":\"2.5MB\"}\n");
        let c = collect(&sys);
        assert_eq!(c.engines[0].key, "containerd:user:ann");
        assert_eq!(c.engines[0].rootless, Some(true));
        assert_eq!(c.containers[0].name, "cache");
        assert_eq!(c.containers[0].project.as_deref(), Some("shop"));
        assert_eq!(c.containers[0].ports, vec!["0.0.0.0:6379->6379/tcp"]);
        assert_eq!(c.containers[1].state.as_deref(), Some("exited"));
        let bytes = |tag: &str| c.images.iter().find(|i| i.tags == [tag])?.size_bytes;
        assert_eq!(bytes("redis:8"), Some(49_807_360));
        assert_eq!(bytes("busybox:1"), Some(2_500_000));
    }

    #[test]
    fn lxd_and_incus_only_while_they_run() {
        let sys = FakeSys::new(Platform::Linux);
        let socket = "/var/lib/incus/unix.socket";
        sys.put(socket, "");
        sys.api(
            socket,
            "/1.0",
            r#"{"metadata":{"api_version":"1.0","environment":{"server_version":"6.18","storage":"zfs"}}}"#,
        );
        sys.api(socket, "/1.0/instances?recursion=1&all-projects=true", r#"{"metadata":[
            {"name":"web","project":"default","status":"Running","type":"container","config":{"image.description":"Debian 13","user.user-data":"s3cret"}},
            {"name":"win","project":"lab","status":"Stopped","type":"virtual-machine","config":{}}]}"#);
        sys.api(socket, "/1.0/images?recursion=1&all-projects=true", r#"{"metadata":[{"fingerprint":"0123456789abcdef","aliases":[],"size":5,"properties":{"description":"Debian 13"}}]}"#);
        let c = collect(&sys);
        assert_eq!(c.engines[0].running, Some(false));
        assert!(c.containers.is_empty(), "the socket would start it");
        proc(&sys, 10, "incusd", 0);
        let c = collect(&sys);
        assert_eq!(c.engines[0].version.as_deref(), Some("6.18"));
        assert_eq!(c.containers[0].name, "lab/win");
        assert_eq!(c.containers[0].kind.as_deref(), Some("virtual_machine"));
        assert_eq!(c.containers[1].image.as_deref(), Some("Debian 13"));
        assert_eq!(c.images[0].tags, vec!["Debian 13"]);
        assert!(!serde_json::to_string(&c).unwrap().contains("s3cret"));
    }

    #[test]
    fn lxc_nspawn_and_apptainer() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/bin/lxc-ls", "");
        sys.put("/usr/bin/apptainer", "");
        sys.put("/usr/bin/singularity", "");
        sys.answer("/usr/bin/lxc-ls --version", 0, "6.0.5\n");
        sys.answer(
            "/usr/bin/apptainer --version",
            0,
            "apptainer version 1.4.2\n",
        );
        let keys = |c: &Containers| c.engines.iter().map(|e| e.key.clone()).collect::<Vec<_>>();
        assert_eq!(keys(&collect(&sys)), vec!["apptainer"]);
        sys.put("/var/lib/lxc/101/config", "");
        sys.answer(
            "/usr/bin/lxc-ls --fancy",
            0,
            "NAME STATE   \n101  RUNNING \n102  STOPPED \n",
        );
        sys.put("/var/lib/machines/old/etc/os-release", "");
        sys.put(
            "/run/systemd/machines/build",
            "# private\nNAME=build\nCLASS=container\nSERVICE=systemd-nspawn\n",
        );
        sys.put(
            "/run/systemd/machines/qemu-1-x",
            "NAME=x\nCLASS=vm\nSERVICE=libvirt-qemu\n",
        );
        let c = collect(&sys);
        assert_eq!(keys(&c), vec!["apptainer", "lxc", "nspawn"]);
        let got: Vec<_> = c
            .containers
            .iter()
            .map(|c| (c.name.as_str(), c.state.as_deref().unwrap()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("101", "running"),
                ("102", "stopped"),
                ("build", "running"),
                ("old", "stopped")
            ]
        );
    }

    #[test]
    fn containerd_on_windows() {
        let sys = FakeSys::new(Platform::Windows);
        let ctr = r"C:\Program Files\containerd\bin\ctr.exe";
        sys.put(ctr, "");
        assert!(collect(&sys).engines.is_empty());
        *sys.pipes.lock().unwrap() = vec!["containerd-containerd".into()];
        sys.answer(&format!("{ctr} namespaces ls -q"), 0, "");
        sys.answer(
            &format!("{ctr} version"),
            0,
            "Client:\n  Version:  v2.1.0\nServer:\n  Version:  v2.1.4\n",
        );
        let c = collect(&sys);
        assert_eq!(c.engines[0].version.as_deref(), Some("v2.1.4"));
    }

    #[test]
    fn sizes() {
        assert_eq!(size("47.5 MiB"), Some(49_807_360));
        assert_eq!(size("1.5GB"), Some(1_500_000_000));
        assert_eq!(size("10.0 B"), Some(10));
        assert_eq!(size("-"), None);
    }
}
