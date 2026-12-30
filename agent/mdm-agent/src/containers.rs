// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Container engines inventory for Windows and Linux (PLAN.md, Device inventory and change
//! history: container engines): the engines, how each runs, and their containers and images. This
//! file reads Docker and Podman, `runtimes` the other container runtimes (containerd, CRI-O, LXC,
//! LXD, Incus, systemd-nspawn, Apptainer) and `kubernetes` the clusters.
//!
//! Everything here is read-only. The agent never starts, stops, pulls or removes anything, and
//! never wakes an engine that isn't running:
//!
//! - Linux, Docker: the Engine API on its socket, only while a `dockerd` (or Docker Desktop's
//!   `com.docker.backend`) process of that user runs, because `docker.socket` is
//!   systemd-activated and a connection would start the daemon. Rootful `/run/docker.sock`,
//!   rootless `/run/user/<uid>/docker.sock`, Docker Desktop `~/.docker/desktop/docker.sock`.
//!   Installed but stopped: listed with `running: false` and the client version.
//! - Linux, Podman (no daemon): `podman info|ps -a|images --format json`, as root when the
//!   system store `/var/lib/containers/storage` exists, and as each user whose runtime directory
//!   `/run/user/<uid>/libpod` exists (rootless Podman has run in that user's session), through
//!   `runuser`. Users without a session aren't looked at.
//! - Windows: the Engine API on every named pipe an engine serves (`docker_engine`,
//!   `dockerDesktopLinuxEngine`, `dockerDesktopWindowsEngine`, `podman-<machine>`); a pipe only
//!   exists while its engine runs. Engines seen on several pipes (Podman also answers on
//!   `docker_engine` when Docker Desktop isn't there) are listed once. Podman machines are read
//!   from each profile's machine configs (`.config\containers\podman\machine\{wsl,hyperv}`), so
//!   stopped machines are listed too; Docker Desktop installed but not running is found in the
//!   uninstall registry. A Docker Engine a user runs inside their own WSL distribution is not
//!   visible to the service.
//!
//! Reported as the inventory section `containers`. Left out of the enrollment request and dropped
//! when a server refuses it, so a new agent still works with an older server.

use crate::sys::{Output, Sys};
use mdm_core::containers::{port_string, short_id, Container, Containers, Engine, Image};
use mdm_core::Platform;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

pub use mdm_core::containers::SECTION;

pub(crate) mod kubernetes;
mod runtimes;

/// The last report, to fill in what doesn't answer later (in the agent's state folder).
const LAST: &str = "containers-last.json";

/// Every engine and cluster on this machine with what it holds. Empty lists when there is none,
/// so a removed engine also leaves the server's copy (unchanged hashes aren't resent).
pub fn collect(sys: &dyn Sys) -> Containers {
    let mut out = Containers::default();
    match sys.platform() {
        Platform::Windows => windows(sys, &mut out),
        _ => linux(sys, &mut out),
    }
    kubernetes::in_desktop_engines(&mut out);
    mdm_core::containers::fit(out)
}

/// [`collect`] for a report to the server: an engine or cluster that runs but doesn't answer, or
/// that is stopped for now, keeps the lists it had in the last report (`dir` is the agent's state
/// folder), so it doesn't look as if everything on it was removed.
pub fn report(sys: &dyn Sys, dir: &Path) -> Containers {
    let mut now = collect(sys);
    let file = dir.join(LAST);
    let last = sys
        .read_string(&file)
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str::<Containers>(&t).ok());
    if let Some(last) = &last {
        mdm_core::containers::keep_last(&mut now, last);
        now = mdm_core::containers::fit(now);
    }
    // Only where there is something to keep, and only when it changed.
    let matters = !now.clusters.is_empty() || now.engines.iter().any(|e| e.answered.is_some());
    if (matters || last.is_some()) && last.as_ref() != Some(&now) {
        if let Ok(text) = serde_json::to_vec(&now) {
            if let Err(e) = sys.write(&file, &text, 0o600) {
                tracing::debug!(error = %e, "container inventory not kept");
            }
        }
    }
    now
}

/// Run a command that only lists something, stopped after a minute where the system has
/// `timeout`: a runtime that hangs must not hold up the round.
fn limited(sys: &dyn Sys, program: &str, args: &[&str]) -> std::io::Result<Output> {
    const TIMEOUT: &str = "/usr/bin/timeout";
    if !sys.path_exists(Path::new(TIMEOUT)) {
        return sys.run(program, args);
    }
    let mut a = vec!["60", program];
    a.extend_from_slice(args);
    sys.run(TIMEOUT, &a)
}

// ---- Engine API (Docker and Podman's Docker-compatible API) ----

fn api_json(sys: &dyn Sys, endpoint: &str, path: &str) -> Option<Value> {
    match sys.local_get(endpoint, path) {
        Ok(Some(body)) => serde_json::from_str(&body).ok(),
        Ok(None) => None,
        Err(e) => {
            tracing::debug!(endpoint, path, error = %e, "container engine API");
            None
        }
    }
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn rfc3339(unix: Option<i64>) -> Option<String> {
    unix.filter(|t| *t > 0)
        .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

/// What `/version` and `/info` say about an engine.
struct ApiEngine {
    engine: Engine,
    /// `/info` ID, to tell the same engine behind two pipes.
    id: Option<String>,
    desktop: bool,
    rancher: bool,
}

/// Ask an engine API endpoint who it is. `None` when nothing answers.
fn api_engine(sys: &dyn Sys, endpoint: &str) -> Option<ApiEngine> {
    let version = api_json(sys, endpoint, "/version")?;
    let info = api_json(sys, endpoint, "/info").unwrap_or(Value::Null);
    let components: Vec<String> = version["Components"]
        .as_array()
        .map(|c| c.iter().filter_map(|c| s(c, "Name")).collect())
        .unwrap_or_default();
    let podman = components
        .iter()
        .any(|n| n.to_lowercase().contains("podman"));
    let platform = version["Platform"]["Name"].as_str().unwrap_or("");
    let os = s(&info, "OperatingSystem");
    let desktop = platform.contains("Docker Desktop")
        || os.as_deref().is_some_and(|o| o.contains("Docker Desktop"));
    let rancher = os.as_deref().is_some_and(|o| o.contains("Rancher Desktop"));
    let rootless = info["SecurityOptions"].as_array().map(|o| {
        o.iter()
            .filter_map(Value::as_str)
            .any(|o| o.contains("name=rootless"))
    });
    let kernel = s(&info, "KernelVersion").or_else(|| s(&version, "KernelVersion"));
    let oci_runtimes = info["Runtimes"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, _)| name.clone())
        .collect();
    let engine = Engine {
        key: String::new(),
        oci_runtimes,
        kind: if podman { "podman" } else { "docker" }.into(),
        version: s(&version, "Version"),
        api_version: s(&version, "ApiVersion"),
        mode: None,
        rootless,
        vm: None,
        machine: None,
        user: None,
        running: Some(true),
        os,
        kernel,
        arch: s(&info, "Architecture").or_else(|| s(&version, "Arch")),
        storage_driver: s(&info, "Driver"),
        cpus: info["NCPU"].as_u64(),
        memory_bytes: info["MemTotal"].as_u64(),
        ..Default::default()
    };
    Some(ApiEngine {
        engine,
        id: s(&info, "ID"),
        desktop,
        rancher,
    })
}

/// Containers and images of an engine API endpoint.
fn api_lists(sys: &dyn Sys, endpoint: &str, key: &str, out: &mut Containers) {
    if let Some(list) = api_json(sys, endpoint, "/containers/json?all=1") {
        for c in list.as_array().into_iter().flatten() {
            let name = c["Names"]
                .as_array()
                .and_then(|n| n.first())
                .and_then(Value::as_str)
                .map(|n| n.trim_start_matches('/').to_string())
                .or_else(|| s(c, "Id").map(|i| short_id(&i)));
            let Some(name) = name else { continue };
            let ports = c["Ports"]
                .as_array()
                .map(|p| {
                    p.iter()
                        .filter_map(|p| {
                            Some(port_string(
                                p["IP"].as_str(),
                                p["PublicPort"].as_u64(),
                                p["PrivatePort"].as_u64()?,
                                p["Type"].as_str().unwrap_or("tcp"),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut k = Container {
                engine: key.into(),
                name,
                id: s(c, "Id").map(|i| short_id(&i)),
                image: s(c, "Image"),
                image_id: s(c, "ImageID").map(|i| short_id(&i)),
                state: s(c, "State").map(|s| s.to_lowercase()),
                ports,
                created: rfc3339(c["Created"].as_i64()),
                project: label_project(&c["Labels"]),
                ..Default::default()
            };
            if kubernetes::from_labels(&mut k, &c["Labels"], out) {
                out.containers.push(k);
            }
        }
    }
    if let Some(list) = api_json(sys, endpoint, "/images/json") {
        for i in list.as_array().into_iter().flatten() {
            let Some(id) = s(i, "Id") else { continue };
            out.images.push(Image {
                engine: key.into(),
                id: short_id(&id),
                tags: tags(&i["RepoTags"]),
                size_bytes: i["Size"].as_u64(),
                created: rfc3339(i["Created"].as_i64()),
                digests: mdm_core::containers::repo_digests(&i["RepoDigests"]),
                ..Default::default()
            });
        }
    }
}

fn tags(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|t| {
            t.iter()
                .filter_map(Value::as_str)
                .filter(|t| *t != "<none>:<none>")
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn label_project(labels: &Value) -> Option<String> {
    ["com.docker.compose.project", "io.podman.compose.project"]
        .iter()
        .find_map(|k| s(labels, k))
}

// ---- Windows ----

/// Pipes that carry an engine API.
fn engine_pipe(name: &str) -> bool {
    matches!(
        name,
        "docker_engine" | "dockerDesktopLinuxEngine" | "dockerDesktopWindowsEngine"
    ) || name.starts_with("podman")
}

/// The named pipe (and WSL distribution) Podman uses for a machine: its name, with `podman-` in
/// front unless it already starts with `podman`.
fn pipe_name(machine: &str) -> String {
    if machine.starts_with("podman") {
        machine.to_string()
    } else {
        format!("podman-{machine}")
    }
}

/// A Podman machine config found in a profile.
struct MachineConfig {
    name: String,
    user: String,
    vm: String,
    rootful: Option<bool>,
    cpus: Option<u64>,
    memory_bytes: Option<u64>,
}

fn machine_configs(sys: &dyn Sys, homes: &[(String, String)], vms: &[&str]) -> Vec<MachineConfig> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (user, home) in homes {
        for vm in vms {
            // Joined with the home's own separator rather than `Path::join`, so the Windows
            // paths come out the same when the tests run on Linux.
            let sep = if home.contains('\\') { '\\' } else { '/' };
            let dir = format!("{home}{sep}.config{sep}containers{sep}podman{sep}machine{sep}{vm}");
            for f in sys.list_dir(Path::new(&dir)).unwrap_or_default() {
                let Some(stem) = f.strip_suffix(".json") else {
                    continue;
                };
                let Some(v) = sys
                    .read_string(Path::new(&format!("{dir}{sep}{f}")))
                    .ok()
                    .flatten()
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                else {
                    continue;
                };
                let name = s(&v, "Name").unwrap_or_else(|| stem.to_string());
                // One pipe name per machine name: the first profile with it wins.
                if !seen.insert(name.clone()) {
                    continue;
                }
                let res = &v["Resources"];
                out.push(MachineConfig {
                    name,
                    user: user.clone(),
                    vm: (*vm).to_string(),
                    rootful: v["HostUser"]["Rootful"]
                        .as_bool()
                        .or_else(|| v["Rootful"].as_bool()),
                    cpus: res["CPUs"].as_u64().or_else(|| v["CPUs"].as_u64()),
                    // Podman keeps memory in MiB.
                    memory_bytes: res["Memory"]
                        .as_u64()
                        .or_else(|| v["Memory"].as_u64())
                        .map(|m| m * 1024 * 1024),
                });
            }
        }
    }
    out
}

fn windows_homes(sys: &dyn Sys) -> Vec<(String, String)> {
    sys.list_subdirs(Path::new(r"C:\Users"))
        .unwrap_or_default()
        .into_iter()
        .filter(|u| {
            !matches!(
                u.as_str(),
                "Public" | "Default" | "Default User" | "All Users"
            )
        })
        .map(|u| (u.clone(), format!(r"C:\Users\{u}")))
        .collect()
}

fn windows(sys: &dyn Sys, out: &mut Containers) {
    let homes = windows_homes(sys);
    let machines = machine_configs(sys, &homes, &["wsl", "hyperv"]);
    let all_pipes = sys.named_pipes();
    runtimes::windows(sys, &all_pipes, out);
    let mut pipes: Vec<String> = all_pipes.into_iter().filter(|p| engine_pipe(p)).collect();
    // Podman's own pipes first, so an engine also behind `docker_engine` gets its machine name.
    pipes.sort_by_key(|p| (!p.starts_with("podman"), p.clone()));
    let pipe_set: BTreeSet<String> = pipes.iter().cloned().collect();
    let mut seen_ids = BTreeSet::new();
    let mut seen_machines = BTreeSet::new();
    for pipe in pipes {
        let endpoint = format!(r"\\.\pipe\{pipe}");
        let Some(found) = api_engine(sys, &endpoint) else {
            continue;
        };
        if let Some(id) = &found.id {
            if !seen_ids.insert((found.engine.kind.clone(), id.clone())) {
                continue;
            }
        }
        let mut e = found.engine;
        if e.kind == "podman" {
            // A machine's own pipe, or `docker_engine` answered by Podman: then the machine
            // whose pipe is also there (machines that aren't running have no pipe).
            let name = machines
                .iter()
                .find(|m| pipe_name(&m.name) == pipe)
                .or_else(|| {
                    machines.iter().find(|m| {
                        !pipe.starts_with("podman") && pipe_set.contains(&pipe_name(&m.name))
                    })
                })
                .map(|m| m.name.clone())
                .unwrap_or_else(|| pipe.clone());
            let cfg = machines.iter().find(|m| m.name == name);
            e.key = format!("podman:machine:{name}");
            e.mode = Some("podman_machine".into());
            e.machine = Some(name.clone());
            e.vm = Some(cfg.map(|c| c.vm.clone()).unwrap_or_else(|| "wsl".into()));
            e.user = cfg.map(|c| c.user.clone());
            if e.rootless.is_none() {
                e.rootless = cfg.and_then(|c| c.rootful).map(|r| !r);
            }
            seen_machines.insert(name);
        } else if found.desktop {
            let windows_containers = pipe == "dockerDesktopWindowsEngine"
                || e.os.as_deref().is_some_and(|o| o.contains("Windows"));
            e.key = if windows_containers {
                "docker:desktop:windows".into()
            } else {
                "docker:desktop".into()
            };
            e.mode = Some("docker_desktop".into());
            if !windows_containers {
                let wsl = e
                    .kernel
                    .as_deref()
                    .is_some_and(|k| k.to_lowercase().contains("wsl"));
                e.vm = Some(if wsl { "wsl" } else { "hyperv" }.into());
            }
        } else if found.rancher {
            e.key = "docker:rancher-desktop".into();
            e.mode = Some("rancher_desktop".into());
            e.vm = Some("wsl".into());
        } else {
            e.key = "docker".into();
            e.mode = Some("service".into());
        }
        // Podman's API has no engine ID: the same machine behind its own pipe and
        // `docker_engine` is told apart by its key.
        if out.engines.iter().any(|have| have.key == e.key) {
            continue;
        }
        api_lists(sys, &endpoint, &e.key.clone(), out);
        out.engines.push(e);
    }
    // Machines that aren't running.
    for m in machines {
        if seen_machines.contains(&m.name) {
            continue;
        }
        out.engines.push(Engine {
            key: format!("podman:machine:{}", m.name),
            kind: "podman".into(),
            version: None,
            api_version: None,
            mode: Some("podman_machine".into()),
            rootless: m.rootful.map(|r| !r),
            vm: Some(m.vm),
            machine: Some(m.name),
            user: Some(m.user),
            running: Some(false),
            os: None,
            kernel: None,
            arch: None,
            storage_driver: None,
            cpus: m.cpus,
            memory_bytes: m.memory_bytes,
            ..Default::default()
        });
    }
    // Docker Desktop installed but not running.
    if !out
        .engines
        .iter()
        .any(|e| e.key.starts_with("docker:desktop"))
    {
        let key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Docker Desktop";
        if let Ok(Some(crate::sys::RegValue::String(v))) = sys.reg_get(key, "DisplayVersion") {
            out.engines.push(stopped(
                "docker:desktop",
                "docker",
                Some(v),
                "docker_desktop",
            ));
        }
    }
    kubernetes::in_homes(sys, &homes, out);
}

fn stopped(key: &str, kind: &str, version: Option<String>, mode: &str) -> Engine {
    Engine {
        key: key.into(),
        kind: kind.into(),
        version,
        mode: Some(mode.into()),
        running: Some(false),
        ..Default::default()
    }
}

// ---- Linux ----

/// A local account from `/etc/passwd`.
struct User {
    name: String,
    uid: u32,
    home: String,
}

fn users(sys: &dyn Sys) -> Vec<User> {
    sys.read_string(Path::new("/etc/passwd"))
        .ok()
        .flatten()
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some(User {
                name: f.first()?.to_string(),
                uid: f.get(2)?.parse().ok()?,
                home: f.get(5)?.to_string(),
            })
        })
        .collect()
}

/// (process name, owner uid) of every running process, from `/proc`.
pub(crate) fn processes(sys: &dyn Sys) -> Vec<(String, u32)> {
    sys.list_subdirs(Path::new("/proc"))
        .unwrap_or_default()
        .into_iter()
        .filter(|d| d.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|pid| {
            let dir = Path::new("/proc").join(&pid);
            let comm = sys.read_string(&dir.join("comm")).ok().flatten()?;
            let status = sys.read_string(&dir.join("status")).ok().flatten()?;
            let uid = status
                .lines()
                .find_map(|l| l.strip_prefix("Uid:"))?
                .split_whitespace()
                .next()?
                .parse()
                .ok()?;
            Some((comm.trim().to_string(), uid))
        })
        .collect()
}

pub(crate) fn find_binary(sys: &dyn Sys, name: &str) -> Option<String> {
    [
        "/usr/bin",
        "/usr/local/bin",
        "/bin",
        "/usr/sbin",
        "/opt/podman/bin",
    ]
    .iter()
    .map(|d| format!("{d}/{name}"))
    .find(|p| sys.path_exists(Path::new(p)))
}

/// `Docker version 27.3.1, build ce12230` / `podman version 5.2.2` /
/// `containerd github.com/containerd/containerd v1.7.22 7f7fdf5` → the version.
fn cli_version(sys: &dyn Sys, bin: &str) -> Option<String> {
    if bin.is_empty() {
        return None;
    }
    let o = limited(sys, bin, &["--version"]).ok().filter(|o| o.ok())?;
    o.stdout
        .split_whitespace()
        .nth(2)
        .map(|v| v.trim_end_matches(',').to_string())
}

fn linux(sys: &dyn Sys, out: &mut Containers) {
    let users = users(sys);
    let procs = processes(sys);
    let user_of = |uid: u32| users.iter().find(|u| u.uid == uid);

    // Docker: only engines whose daemon runs (never wake a socket-activated one).
    let docker_bin = find_binary(sys, "docker");
    let mut rootful_docker = false;
    let mut daemons: Vec<(String, u32)> = procs
        .iter()
        .filter(|(n, _)| n == "dockerd" || n == "com.docker.backend")
        .cloned()
        .collect();
    daemons.sort();
    daemons.dedup();
    for (name, uid) in daemons {
        let (key, endpoints, mode, user): (String, Vec<String>, &str, Option<&User>) =
            if name == "com.docker.backend" {
                let Some(u) = user_of(uid) else { continue };
                (
                    format!("docker:desktop:{}", u.name),
                    vec![format!("{}/.docker/desktop/docker.sock", u.home)],
                    "docker_desktop",
                    Some(u),
                )
            } else if uid == 0 {
                rootful_docker = true;
                (
                    "docker".into(),
                    vec!["/run/docker.sock".into(), "/var/run/docker.sock".into()],
                    "service",
                    None,
                )
            } else {
                let Some(u) = user_of(uid) else { continue };
                (
                    format!("docker:user:{}", u.name),
                    vec![format!("/run/user/{uid}/docker.sock")],
                    "user",
                    Some(u),
                )
            };
        let found = endpoints
            .iter()
            .find_map(|ep| api_engine(sys, ep).map(|f| (ep.clone(), f)));
        let Some((ep, found)) = found else { continue };
        let mut e = found.engine;
        e.key = key.clone();
        e.mode = Some(mode.into());
        e.user = user.map(|u| u.name.clone());
        if mode == "docker_desktop" {
            e.vm = Some("qemu".into());
        } else if mode == "user" {
            e.rootless = Some(true);
        }
        api_lists(sys, &ep, &key, out);
        out.engines.push(e);
    }
    if !rootful_docker && find_binary(sys, "dockerd").is_some() {
        let version = docker_bin.as_deref().and_then(|b| cli_version(sys, b));
        out.engines
            .push(stopped("docker", "docker", version, "service"));
    }

    kubernetes::collect(sys, &procs, out);
    runtimes::linux(sys, &procs, &users, out);
    runtimes::system_containers(sys, &procs, out);
    podman(sys, &users, out);
    // Last: it fills in clusters found by their containers.
    kubernetes::in_homes(sys, &kubernetes::linux_homes(&users), out);
}

fn podman(sys: &dyn Sys, users: &[User], out: &mut Containers) {
    // Podman: no daemon; its own list commands.
    let Some(podman) = find_binary(sys, "podman") else {
        return;
    };
    let system_store = sys.path_exists(Path::new("/var/lib/containers/storage"));
    if system_store {
        podman_engine(sys, &podman, None, out);
    } else {
        // Installed, never used by root: report it without touching (and creating) the store.
        let mut e = stopped("podman", "podman", cli_version(sys, &podman), "service");
        e.running = None;
        e.rootless = Some(false);
        out.engines.push(e);
    }
    let runuser = find_binary(sys, "runuser");
    for u in users.iter().filter(|u| u.uid >= 1000 && u.uid < 60000) {
        if !sys.path_exists(
            &Path::new("/run/user")
                .join(u.uid.to_string())
                .join("libpod"),
        ) {
            continue;
        }
        let Some(runuser) = &runuser else { break };
        podman_engine(sys, &podman, Some((runuser, u)), out);
    }
}

/// Run one `podman … --format json` command, as root or as a user through `runuser`.
fn podman_json(
    sys: &dyn Sys,
    podman: &str,
    as_user: Option<(&String, &User)>,
    args: &[&str],
) -> Option<Value> {
    let o = match as_user {
        None => sys.run(podman, args),
        Some((runuser, u)) => {
            let home = format!("HOME={}", u.home);
            let xdg = format!("XDG_RUNTIME_DIR=/run/user/{}", u.uid);
            let mut a = vec!["-u", &u.name, "--", "env", &home, &xdg, podman];
            a.extend_from_slice(args);
            sys.run(runuser, &a)
        }
    };
    let o = o.ok().filter(|o| o.ok())?;
    serde_json::from_str(o.stdout.trim()).ok()
}

fn podman_engine(
    sys: &dyn Sys,
    podman: &str,
    as_user: Option<(&String, &User)>,
    out: &mut Containers,
) {
    let key = match as_user {
        None => "podman".to_string(),
        Some((_, u)) => format!("podman:user:{}", u.name),
    };
    let info = podman_json(sys, podman, as_user, &["info", "--format", "json"]);
    let Some(info) = info else {
        if as_user.is_none() {
            let mut e = stopped(&key, "podman", cli_version(sys, podman), "service");
            e.running = None;
            out.engines.push(e);
        }
        return;
    };
    let host = &info["host"];
    let dist = &host["distribution"];
    let os = match (s(dist, "distribution"), s(dist, "version")) {
        (Some(d), Some(v)) => Some(format!("{d} {v}")),
        (d, _) => d,
    };
    out.engines.push(Engine {
        key: key.clone(),
        kind: "podman".into(),
        version: s(&info["version"], "Version"),
        api_version: s(&info["version"], "APIVersion"),
        mode: Some(if as_user.is_some() { "user" } else { "service" }.into()),
        rootless: host["security"]["rootless"]
            .as_bool()
            .or(Some(as_user.is_some())),
        vm: None,
        machine: None,
        user: as_user.map(|(_, u)| u.name.clone()),
        running: None,
        os,
        kernel: s(host, "kernel"),
        arch: s(host, "arch"),
        storage_driver: s(&info["store"], "graphDriverName"),
        cpus: host["cpus"].as_u64(),
        memory_bytes: host["memTotal"].as_u64(),
        oci_runtimes: s(&host["ociRuntime"], "name").into_iter().collect(),
        ..Default::default()
    });
    if let Some(list) = podman_json(sys, podman, as_user, &["ps", "-a", "--format", "json"]) {
        for c in list.as_array().into_iter().flatten() {
            let name = c["Names"]
                .as_array()
                .and_then(|n| n.first())
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| s(c, "Id").map(|i| short_id(&i)));
            let Some(name) = name else { continue };
            let ports = c["Ports"]
                .as_array()
                .map(|p| {
                    p.iter()
                        .flat_map(|p| {
                            let range = p["range"].as_u64().unwrap_or(1).clamp(1, 64);
                            let cp = p["container_port"].as_u64();
                            let hp = p["host_port"].as_u64();
                            (0..range).filter_map(move |i| {
                                Some(port_string(
                                    p["host_ip"].as_str(),
                                    hp.map(|h| h + i),
                                    cp? + i,
                                    p["protocol"].as_str().unwrap_or("tcp"),
                                ))
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut k = Container {
                engine: key.clone(),
                name,
                id: s(c, "Id").map(|i| short_id(&i)),
                image: s(c, "Image"),
                image_id: s(c, "ImageID").map(|i| short_id(&i)),
                state: s(c, "State").map(|s| s.to_lowercase()),
                ports,
                created: rfc3339(c["Created"].as_i64()),
                project: label_project(&c["Labels"]),
                pod: s(c, "PodName"),
                ..Default::default()
            };
            if kubernetes::from_labels(&mut k, &c["Labels"], out) {
                out.containers.push(k);
            }
        }
    }
    if let Some(list) = podman_json(sys, podman, as_user, &["images", "--format", "json"]) {
        for i in list.as_array().into_iter().flatten() {
            let Some(id) = s(i, "Id") else { continue };
            out.images.push(Image {
                engine: key.clone(),
                id: short_id(&id),
                tags: tags(&i["RepoTags"])
                    .into_iter()
                    .chain(tags(&i["Names"]))
                    .collect(),
                size_bytes: i["Size"].as_u64(),
                created: rfc3339(i["Created"].as_i64()),
                digests: mdm_core::containers::repo_digests(&i["RepoDigests"]),
                ..Default::default()
            });
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const PODMAN_VERSION: &str = r#"{"Platform":{"Name":"linux/amd64"},"Components":[{"Name":"Podman Engine","Version":"5.4.0"}],"Version":"5.4.0","ApiVersion":"1.41","Os":"linux","Arch":"amd64","KernelVersion":"6.6.87.2-microsoft-standard-WSL2"}"#;
    const PODMAN_INFO: &str = r#"{"OperatingSystem":"fedora","KernelVersion":"6.6.87.2-microsoft-standard-WSL2","Architecture":"x86_64","NCPU":8,"MemTotal":2000000000,"Driver":"overlay","SecurityOptions":["name=seccomp"]}"#;
    const CONTAINERS: &str = r#"[{"Id":"0123456789abcdef","Names":["/mdm-db"],"Image":"docker.io/library/postgres:17","ImageID":"sha256:fedcba9876543210","State":"running","Status":"Up 3 hours","Created":1764500000,"Ports":[{"IP":"127.0.0.1","PrivatePort":5432,"PublicPort":5432,"Type":"tcp"}],"Labels":{"com.docker.compose.project":"mdm"}}]"#;
    const IMAGES: &str = r#"[{"Id":"sha256:fedcba9876543210","RepoTags":["docker.io/library/postgres:17"],"RepoDigests":["postgres@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"],"Size":450000000,"Created":1764000000}]"#;

    fn windows_with_podman_machine() -> FakeSys {
        let sys = FakeSys::new(Platform::Windows);
        sys.put(
            r"C:\Users\alice\.config\containers\podman\machine\wsl\podman-machine-default.json",
            r#"{"Name":"podman-machine-default","HostUser":{"Rootful":true},"Resources":{"CPUs":8,"Memory":2048,"DiskSize":100},"LastUp":"2026-11-30T19:40:25+08:00"}"#,
        );
        sys.put(
            r"C:\Users\alice\.config\containers\podman\machine\wsl\other.json",
            r#"{"Name":"other","HostUser":{"Rootful":false},"Resources":{"CPUs":2,"Memory":1024}}"#,
        );
        *sys.pipes.lock().unwrap() = vec![
            "docker_engine".into(),
            "podman-machine-default".into(),
            "unrelated".into(),
        ];
        for pipe in ["docker_engine", "podman-machine-default"] {
            let ep = format!(r"\\.\pipe\{pipe}");
            sys.api(&ep, "/version", PODMAN_VERSION);
            sys.api(&ep, "/info", PODMAN_INFO);
            sys.api(&ep, "/containers/json?all=1", CONTAINERS);
            sys.api(&ep, "/images/json", IMAGES);
        }
        sys
    }

    #[test]
    fn windows_podman_machine_listed_once_with_stopped_machine() {
        let sys = windows_with_podman_machine();
        let c = collect(&sys);
        let keys: Vec<_> = c.engines.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "podman:machine:other",
                "podman:machine:podman-machine-default"
            ]
        );
        let e = &c.engines[1];
        assert_eq!(e.kind, "podman");
        assert_eq!(e.version.as_deref(), Some("5.4.0"));
        assert_eq!(e.mode.as_deref(), Some("podman_machine"));
        assert_eq!(e.vm.as_deref(), Some("wsl"));
        assert_eq!(e.rootless, Some(false));
        assert_eq!(e.user.as_deref(), Some("alice"));
        assert_eq!(e.running, Some(true));
        let stopped = &c.engines[0];
        assert_eq!(stopped.running, Some(false));
        assert_eq!(stopped.rootless, Some(true));
        assert_eq!(stopped.memory_bytes, Some(1024 * 1024 * 1024));
        assert_eq!(c.containers.len(), 1);
        let k = &c.containers[0];
        assert_eq!(k.name, "mdm-db");
        assert_eq!(k.id.as_deref(), Some("0123456789ab"));
        assert_eq!(k.state.as_deref(), Some("running"));
        assert_eq!(k.ports, vec!["127.0.0.1:5432->5432/tcp"]);
        assert_eq!(k.project.as_deref(), Some("mdm"));
        assert_eq!(k.created.as_deref(), Some("2025-11-30T10:53:20Z"));
        assert_eq!(c.images[0].tags, vec!["docker.io/library/postgres:17"]);
        assert_eq!(
            c.images[0].digests,
            vec![
                "postgres@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
            ]
        );
        // Read-only: nothing was run.
        assert!(sys.ran().is_empty());
        // And it survives the server's normalisation.
        let v = serde_json::to_value(&c).unwrap();
        mdm_core::inventory::normalize_section(SECTION, &v).unwrap();
    }

    #[test]
    fn windows_docker_desktop_and_stopped_install() {
        let sys = FakeSys::new(Platform::Windows);
        *sys.pipes.lock().unwrap() =
            vec!["docker_engine".into(), "dockerDesktopLinuxEngine".into()];
        for pipe in ["docker_engine", "dockerDesktopLinuxEngine"] {
            let ep = format!(r"\\.\pipe\{pipe}");
            sys.api(&ep, "/version", r#"{"Platform":{"Name":"Docker Desktop 4.36.0 (175267)"},"Components":[{"Name":"Engine"}],"Version":"27.3.1","ApiVersion":"1.47"}"#);
            sys.api(&ep, "/info", r#"{"ID":"dd","OperatingSystem":"Docker Desktop","KernelVersion":"5.15.153.1-microsoft-standard-WSL2","SecurityOptions":["name=seccomp"]}"#);
        }
        let c = collect(&sys);
        assert_eq!(c.engines.len(), 1);
        assert_eq!(c.engines[0].key, "docker:desktop");
        assert_eq!(c.engines[0].vm.as_deref(), Some("wsl"));
        assert_eq!(c.engines[0].rootless, Some(false));

        let sys = FakeSys::new(Platform::Windows);
        assert!(collect(&sys).engines.is_empty());
        sys.registry.lock().unwrap().insert(
            (
                r"HKLM\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\UNINSTALL\DOCKER DESKTOP".into(),
                "displayversion".into(),
            ),
            crate::sys::RegValue::String("4.36.0".into()),
        );
        let c = collect(&sys);
        assert_eq!(c.engines[0].running, Some(false));
        assert_eq!(c.engines[0].version.as_deref(), Some("4.36.0"));
    }

    pub(crate) fn proc(sys: &FakeSys, pid: u32, comm: &str, uid: u32) {
        sys.put(&format!("/proc/{pid}/comm"), &format!("{comm}\n"));
        sys.put(
            &format!("/proc/{pid}/status"),
            &format!("Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        );
    }

    #[test]
    fn linux_docker_only_when_the_daemon_runs() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
        );
        sys.put("/usr/bin/docker", "");
        sys.put("/usr/bin/dockerd", "");
        sys.answer(
            "/usr/bin/docker --version",
            0,
            "Docker version 27.3.1, build ce12230\n",
        );
        // docker.socket exists and would answer, but no dockerd runs: never connect.
        sys.api("/run/docker.sock", "/version", r#"{"Version":"27.3.1"}"#);
        let c = collect(&sys);
        assert_eq!(c.engines.len(), 1);
        assert_eq!(c.engines[0].running, Some(false));
        assert_eq!(c.engines[0].version.as_deref(), Some("27.3.1"));

        proc(&sys, 812, "dockerd", 0);
        proc(&sys, 900, "dockerd", 1000);
        sys.api(
            "/run/docker.sock",
            "/info",
            r#"{"ID":"root","Driver":"overlay2"}"#,
        );
        sys.api("/run/docker.sock", "/containers/json?all=1", CONTAINERS);
        sys.api(
            "/run/user/1000/docker.sock",
            "/version",
            r#"{"Version":"27.3.1"}"#,
        );
        sys.api(
            "/run/user/1000/docker.sock",
            "/info",
            r#"{"ID":"alice","SecurityOptions":["name=rootless"]}"#,
        );
        let c = collect(&sys);
        let keys: Vec<_> = c.engines.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, vec!["docker", "docker:user:alice"]);
        assert_eq!(c.engines[0].running, Some(true));
        assert_eq!(c.engines[0].storage_driver.as_deref(), Some("overlay2"));
        assert_eq!(c.engines[1].rootless, Some(true));
        assert_eq!(c.engines[1].user.as_deref(), Some("alice"));
        assert_eq!(c.containers[0].engine, "docker");
    }

    #[test]
    fn linux_podman_rootful_and_rootless_users_with_a_session() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n");
        sys.put("/usr/bin/podman", "");
        sys.put("/usr/sbin/runuser", "");
        sys.put("/var/lib/containers/storage/overlay/x", "");
        sys.put("/run/user/1000/libpod/tmp/pause.pid", "1");
        sys.answer(
            "/usr/bin/podman info",
            0,
            r#"{"host":{"arch":"amd64","kernel":"6.8.0","cpus":4,"memTotal":8000000000,"distribution":{"distribution":"ubuntu","version":"24.04"},"security":{"rootless":false}},"store":{"graphDriverName":"overlay"},"version":{"Version":"4.9.3","APIVersion":"4.9.3"}}"#,
        );
        sys.answer(
            "/usr/bin/podman ps",
            0,
            r#"[{"Id":"aaaaaaaaaaaaaaaa","Names":["web"],"Image":"docker.io/library/nginx:latest","ImageID":"bbbbbbbbbbbbbbbb","State":"exited","Created":1764500000,"Ports":[{"host_ip":"","container_port":80,"host_port":8080,"range":2,"protocol":"tcp"}],"PodName":"site"}]"#,
        );
        sys.answer("/usr/bin/podman images", 0, r#"[{"Id":"bbbbbbbbbbbbbbbb","RepoTags":null,"Names":["docker.io/library/nginx:latest"],"RepoDigests":["docker.io/library/nginx@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"],"Size":190000000,"Created":1764000000}]"#);
        sys.answer(
            "/usr/sbin/runuser -u alice -- env HOME=/home/alice XDG_RUNTIME_DIR=/run/user/1000 /usr/bin/podman info",
            0,
            r#"{"host":{"security":{"rootless":true}},"version":{"Version":"4.9.3"}}"#,
        );
        sys.answer("/usr/sbin/runuser -u alice -- env HOME=/home/alice XDG_RUNTIME_DIR=/run/user/1000 /usr/bin/podman ps", 0, "[]");
        sys.answer("/usr/sbin/runuser -u alice -- env HOME=/home/alice XDG_RUNTIME_DIR=/run/user/1000 /usr/bin/podman images", 0, "[]");
        let c = collect(&sys);
        let keys: Vec<_> = c.engines.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, vec!["podman", "podman:user:alice"]);
        assert_eq!(c.engines[0].os.as_deref(), Some("ubuntu 24.04"));
        assert_eq!(c.engines[0].rootless, Some(false));
        assert_eq!(c.engines[1].rootless, Some(true));
        assert_eq!(c.engines[1].mode.as_deref(), Some("user"));
        let web = &c.containers[0];
        assert_eq!(
            web.ports,
            vec!["0.0.0.0:8080->80/tcp", "0.0.0.0:8081->81/tcp"]
        );
        assert_eq!(web.pod.as_deref(), Some("site"));
        assert_eq!(c.images[0].tags, vec!["docker.io/library/nginx:latest"]);
        assert_eq!(c.images[0].digests, vec!["docker.io/library/nginx@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]);
        // Only list commands ran, and bob (no session) was never touched.
        for cmd in sys.ran() {
            assert!(
                cmd.contains(" info ") || cmd.contains(" ps -a ") || cmd.contains(" images "),
                "{cmd}"
            );
            assert!(!cmd.contains("bob"));
        }
    }

    #[test]
    fn linux_podman_installed_but_unused_does_not_touch_the_store() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/bin/podman", "");
        sys.answer("/usr/bin/podman --version", 0, "podman version 5.2.2\n");
        let c = collect(&sys);
        assert_eq!(c.engines[0].version.as_deref(), Some("5.2.2"));
        assert_eq!(sys.ran(), vec!["/usr/bin/podman --version"]);
    }

    #[test]
    fn a_cluster_that_is_restarting_keeps_its_lists() {
        let sys = FakeSys::new(Platform::Linux);
        let dir = Path::new("/var/lib/mydm");
        // No cluster: nothing is written.
        report(&sys, dir);
        assert!(sys.list_dir(dir).unwrap().is_empty());

        sys.put("/usr/local/bin/k3s", "");
        proc(&sys, 700, "k3s-server", 0);
        let get = "/usr/local/bin/k3s kubectl --request-timeout=20s get";
        sys.answer(get, 0, r#"{"items":[]}"#);
        sys.answer(
            &format!("{get} --raw /version"),
            0,
            r#"{"gitVersion":"v1.34.6+k3s1"}"#,
        );
        sys.answer(
            &format!("{get} nodes"),
            0,
            r#"{"items":[{"metadata":{"name":"n1"},"status":{}}]}"#,
        );
        assert_eq!(report(&sys, dir).nodes.len(), 1);
        sys.answer(&format!("{get} --raw /version"), 1, "");
        for _ in 0..2 {
            let c = report(&sys, dir);
            assert_eq!(c.clusters[0].answered, Some(false));
            assert_eq!(c.nodes.len(), 1);
        }
        // Uninstalled: gone.
        sys.remove(Path::new("/usr/local/bin/k3s")).unwrap();
        let c = report(&sys, dir);
        assert!(c.clusters.is_empty() && c.nodes.is_empty());
    }

    #[test]
    fn nothing_installed_reports_empty_lists() {
        assert!(collect(&FakeSys::new(Platform::Linux)).engines.is_empty());
    }
}
