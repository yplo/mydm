// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Container engines inventory (PLAN.md, Device inventory and change history: "Container
//! engines"): the Docker and Podman engines on a Windows or Linux device, how each runs (native
//! service, rootless per user, Docker Desktop, Podman machine, WSL or Hyper-V), and the
//! containers and images each holds.
//!
//! Agents report them as the inventory section `containers`, an object with three lists:
//! `engines` keyed by `key`, `containers` keyed by engine and name, `images` keyed by engine and
//! image ID. The agent reads all of it read-only (engine API on a socket or named pipe that is
//! already listening, or the engine's own list commands) and never starts, stops or pulls
//! anything.
//!
//! Only stable facts are reported: a container's `state` (`running`, `exited`, …) but not its
//! "Up 3 hours" status text, so the section's hash changes only when something really changed.
//!
//! Compatibility (owner rule, AGENTS.md rule 5): agents older than this section never send it,
//! and the console shows "not reported" for them. Every field except the keys is optional.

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

/// One container engine. `key` is stable per engine instance, e.g. `docker`, `podman`,
/// `podman:user:alice`, `podman:machine:podman-machine-default`, `docker:desktop`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Engine {
    pub key: String,
    /// `docker` or `podman` (strings, so a newer agent's kind survives an older server).
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    /// How it runs: `service` (system engine), `user` (per-user rootless engine),
    /// `docker_desktop`, `podman_machine`.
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
    /// Anything else a newer agent reports.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// One container, running or not.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    /// Compose project or Podman pod it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// One image held by an engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

/// Parse a `containers` section: last entry wins per key, every list sorted by key and ports
/// sorted, so the same state always hashes the same.
pub fn parse(value: &Value) -> Result<Containers, String> {
    if !value.is_object() {
        return Err(format!("section `{SECTION}` must be a JSON object"));
    }
    let mut c: Containers = serde_json::from_value(value.clone())
        .map_err(|e| format!("section `{SECTION}` is malformed: {e}"))?;
    if c.engines.len() > MAX_ENGINES
        || c.containers.len() > MAX_CONTAINERS
        || c.images.len() > MAX_IMAGES
    {
        return Err(format!(
            "section `{SECTION}` has more than {MAX_ENGINES} engines, {MAX_CONTAINERS} containers or {MAX_IMAGES} images"
        ));
    }
    let mut engines = BTreeMap::new();
    for e in c.engines.drain(..) {
        check_key("engine", &e.key)?;
        engines.insert(e.key.clone(), e);
    }
    let mut containers = BTreeMap::new();
    for mut k in c.containers.drain(..) {
        check_key("container", &k.engine)?;
        check_key("container", &k.name)?;
        if k.ports.len() > MAX_PORTS {
            return Err(format!(
                "section `{SECTION}`: a container has more than {MAX_PORTS} ports"
            ));
        }
        k.ports.sort();
        k.ports.dedup();
        containers.insert((k.engine.clone(), k.name.clone()), k);
    }
    let mut images = BTreeMap::new();
    for mut i in c.images.drain(..) {
        check_key("image", &i.engine)?;
        check_key("image", &i.id)?;
        i.tags.sort();
        i.tags.dedup();
        images.insert((i.engine.clone(), i.id.clone()), i);
    }
    c.engines = engines.into_values().collect();
    c.containers = containers.into_values().collect();
    c.images = images.into_values().collect();
    Ok(c)
}

/// Every engine, container and image by its change-log key (`engine:…`, `container:…`,
/// `image:…`), for diffing.
pub fn items(c: &Containers) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for e in &c.engines {
        out.insert(
            e.item_key(),
            serde_json::to_value(e).expect("engines serialise"),
        );
    }
    for k in &c.containers {
        out.insert(
            k.item_key(),
            serde_json::to_value(k).expect("containers serialise"),
        );
    }
    for i in &c.images {
        out.insert(
            i.item_key(),
            serde_json::to_value(i).expect("images serialise"),
        );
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
}
