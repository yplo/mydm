// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `linux.container_update@1`: moves a container somebody made with Docker or Podman to the
//! approved image and keeps everything else about it (docs/design/helm-and-container-updates.md,
//! "Containers"; contract §80).
//!
//! - The image comes from the content store as an archive and is loaded with the engine's own
//!   `load`; no registry is asked. Loaded images have no registry digest, so a container is
//!   compared by its image ID, the digest of the image's configuration.
//! - What made the container decides how it is replaced:
//!   - **Compose** (`com.docker.compose.*` labels): the image is tagged as the project names it
//!     and Compose makes the service again without pulling. A project that names another tag is
//!     changed only with `edit_compose`, in that one line, with a copy kept to go back to.
//!   - **systemd** (`PODMAN_SYSTEMD_UNIT`, Quadlet and `podman generate systemd`): the image is
//!     tagged as the unit names it and the unit restarts. A unit that names another tag is left
//!     to its owner.
//!   - **Anything else**: made again through the engine's API with the container's own settings,
//!     name, mounts, networks, ports and restart rule, from the new image. What came from the old
//!     image (its environment defaults, command, labels) is left out, so the new one's apply.
//!     The old container is stopped and renamed first, and comes back when the new one fails.
//! - Kubernetes and Swarm containers, containers removed on stop, containers with anonymous
//!   volumes (their data would stay behind) and MyDM's own are refused.
//! - Before anything stops, an undo record goes to disk, so a power cut in the middle ends with
//!   the old container back at the next round.
//! - Nothing of a container's environment is logged, stored or reported: the undo record names
//!   containers and images only.

use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::container_update::{Engine, Update, TYPE_NAME};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct ContainerUpdate;

const DOCKER_SOCKETS: &[&str] = &["/var/run/docker.sock", "/run/docker.sock"];
const PODMAN_SOCKET: &str = "/run/podman/podman.sock";
/// How often the new container is looked at while it proves itself.
const POLL: u64 = 5;
/// A stop, a load or a start may take this long.
const SLOW: Duration = Duration::from_secs(120);
const QUICK: Duration = Duration::from_secs(20);
/// The old container while the new one proves itself.
const OLD: &str = "-mydm-old";

fn report(state: SettingState, detail: impl Into<String>, record: Option<Value>) -> Applied {
    Applied {
        state,
        detail: Some(detail.into()),
        record,
    }
}

/// Where the undo record of one container goes.
fn undo_path(u: &Update) -> PathBuf {
    crate::state::machine_dir()
        .join("container-update")
        .join(format!("{}-{}.json", u.engine.as_str(), u.name))
}

/// How the container was made.
#[derive(Debug, Clone, PartialEq)]
enum Made {
    Compose {
        project: String,
        service: String,
        files: Vec<String>,
        dir: String,
    },
    Unit(String),
    Plain,
}

impl Made {
    fn of(labels: &Value) -> Result<Made, String> {
        let l = |k: &str| labels[k].as_str().map(str::to_string);
        if labels
            .as_object()
            .is_some_and(|o| o.keys().any(|k| k.starts_with("io.kubernetes.")))
        {
            return Err("Kubernetes runs this container: update its app there".into());
        }
        if l("com.docker.swarm.service.name").is_some() || l("com.docker.stack.namespace").is_some()
        {
            return Err("a Swarm service runs this container: update the service".into());
        }
        if let Some(unit) = l("PODMAN_SYSTEMD_UNIT") {
            let ok = unit.ends_with(".service")
                && unit.len() <= 200
                && unit
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@._-".contains(&b));
            return if ok {
                Ok(Made::Unit(unit))
            } else {
                Err("the container's systemd unit has a name MyDM doesn't use".into())
            };
        }
        if let (Some(project), Some(service)) = (
            l("com.docker.compose.project"),
            l("com.docker.compose.service"),
        ) {
            let files: Vec<String> = l("com.docker.compose.project.config_files")
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|f| f.starts_with('/'))
                .map(str::to_string)
                .collect();
            let dir = l("com.docker.compose.project.working_dir").unwrap_or_default();
            if files.is_empty() || !dir.starts_with('/') {
                return Err("Compose didn't record where the project's files are".into());
            }
            let plain = |s: &str| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            };
            if !plain(&project) || !plain(&service) {
                return Err("the Compose project has a name MyDM doesn't use".into());
            }
            return Ok(Made::Compose {
                project,
                service,
                files,
                dir,
            });
        }
        Ok(Made::Plain)
    }
}

/// The engine of a setting, on this device.
struct Api<'a> {
    sys: &'a dyn Sys,
    endpoint: String,
    cli: String,
    /// Podman's socket was started for this round and is stopped again at the end.
    started_socket: bool,
}

impl<'a> Api<'a> {
    fn find(sys: &'a dyn Sys, engine: Engine) -> Result<Api<'a>, Applied> {
        let none = |what: &str| {
            Err(report(
                SettingState::Compliant,
                format!("{what} isn't on this device"),
                None,
            ))
        };
        match engine {
            Engine::Docker => {
                let Some(cli) = crate::containers::find_binary(sys, "docker") else {
                    return none("Docker");
                };
                let runs = crate::containers::processes(sys)
                    .iter()
                    .any(|(n, uid)| n == "dockerd" && *uid == 0);
                if !runs {
                    return Err(report(SettingState::Pending, "Docker isn't running", None));
                }
                let endpoint = DOCKER_SOCKETS
                    .iter()
                    .find(|s| sys.path_exists(Path::new(s)))
                    .map(|s| s.to_string());
                match endpoint {
                    Some(endpoint) => Ok(Api {
                        sys,
                        endpoint,
                        cli,
                        started_socket: false,
                    }),
                    None => Err(Applied::failed("Docker's socket isn't there", None)),
                }
            }
            Engine::Podman => {
                let Some(cli) = crate::containers::find_binary(sys, "podman") else {
                    return none("Podman");
                };
                if !sys.path_exists(Path::new("/var/lib/containers/storage")) {
                    return none("A container of Podman's");
                }
                let mut started_socket = false;
                if !sys.path_exists(Path::new(PODMAN_SOCKET)) {
                    // Podman has no daemon: its API is a socket systemd starts.
                    match sys.run("systemctl", &["start", "podman.socket"]) {
                        Ok(o) if o.ok() => started_socket = true,
                        _ => {
                            return Err(Applied::failed(
                                "Podman's API socket (podman.socket) can't be started",
                                None,
                            ))
                        }
                    }
                }
                Ok(Api {
                    sys,
                    endpoint: PODMAN_SOCKET.into(),
                    cli,
                    started_socket,
                })
            }
        }
    }

    fn call(
        &self,
        method: &'static str,
        path: &str,
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<(u16, Value), String> {
        let bytes = body.map(|b| b.to_string().into_bytes());
        match self
            .sys
            .local_request(&self.endpoint, method, path, bytes.as_deref(), timeout)
        {
            Ok(Some((status, text))) => Ok((
                status,
                serde_json::from_str(&text).unwrap_or(Value::String(text)),
            )),
            Ok(None) => Err("the engine doesn't answer".into()),
            Err(e) => Err(format!("the engine: {e}")),
        }
    }

    /// A call that must succeed. The engine's message names containers and images only.
    fn must(
        &self,
        method: &'static str,
        path: &str,
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<Value, String> {
        let (status, v) = self.call(method, path, body, timeout)?;
        if (200..300).contains(&status) || status == 304 {
            return Ok(v);
        }
        let said = v["message"]
            .as_str()
            .or(v.as_str())
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect::<String>();
        Err(format!("{method} {}: {status} {said}", short_path(path)))
    }

    fn inspect(&self, name: &str) -> Result<Option<Value>, String> {
        match self.call("GET", &format!("/containers/{name}/json"), None, QUICK)? {
            (200, v) => Ok(Some(v)),
            (404, _) => Ok(None),
            (s, _) => Err(format!("inspect {name}: {s}")),
        }
    }

    fn image(&self, id: &str) -> Result<Option<Value>, String> {
        match self.call("GET", &format!("/images/{id}/json"), None, QUICK)? {
            (200, v) => Ok(Some(v)),
            (404, _) => Ok(None),
            (s, _) => Err(format!("image {}: {s}", short(id))),
        }
    }

    /// Give image `id` the name `image` (`repo:tag`).
    fn tag(&self, id: &str, image: &str) -> Result<(), String> {
        let (repo, tag) = split_tag(image).ok_or("the image has no tag")?;
        self.must(
            "POST",
            &format!("/images/{id}/tag?repo={}&tag={}", enc(&repo), enc(&tag)),
            None,
            QUICK,
        )
        .map(|_| ())
    }

    fn done(self) {
        if self.started_socket {
            let _ = self.sys.run("systemctl", &["stop", "podman.socket"]);
        }
    }
}

/// A path for a message: without its query.
fn short_path(p: &str) -> &str {
    p.split('?').next().unwrap_or(p)
}

fn short(id: &str) -> &str {
    let id = id.trim_start_matches("sha256:");
    &id[..id.len().min(12)]
}

/// Percent-encoding for a query value: names of images and containers only hold `/:._-@`.
fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `registry:5000/team/db:17` → (`registry:5000/team/db`, `17`).
fn split_tag(image: &str) -> Option<(String, String)> {
    let at = image.rfind(':').filter(|i| !image[*i..].contains('/'))?;
    Some((image[..at].to_string(), image[at + 1..].to_string()))
}

/// Whether the container is one of MyDM's own: never updated from here.
fn own(c: &Value) -> bool {
    let image = c["Config"]["Image"].as_str().unwrap_or_default();
    let labels = &c["Config"]["Labels"];
    image.contains("mydm/mdm")
        || labels["org.opencontainers.image.source"]
            .as_str()
            .is_some_and(|s| s.contains("yplo/mydm"))
        || labels
            .as_object()
            .is_some_and(|o| o.keys().any(|k| k.starts_with("net.yplo.mydm")))
}

/// What can't be carried over to a new container.
fn refusal(c: &Value) -> Option<String> {
    if c["HostConfig"]["AutoRemove"].as_bool() == Some(true) {
        return Some(
            "the container is removed when it stops (--rm): there is nothing to keep".into(),
        );
    }
    let anonymous = c["Mounts"].as_array().into_iter().flatten().any(|m| {
        m["Type"] == "volume"
            && m["Name"]
                .as_str()
                .is_some_and(|n| n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    if anonymous {
        return Some(
            "the container keeps data in an anonymous volume, which a new container wouldn't get: give the volume a name first"
                .into(),
        );
    }
    if c["HostConfig"]["NetworkMode"]
        .as_str()
        .is_some_and(|m| m.starts_with("container:"))
    {
        return Some("the container shares another container's network".into());
    }
    None
}

/// The new container's settings: the old one's, without what came from the old image.
fn create_body(c: &Value, old_image: &Value, new_image: &str) -> Value {
    let mut cfg = c["Config"].clone();
    let from = &old_image["Config"];
    let o = cfg.as_object_mut();
    if let Some(o) = o {
        o.insert("Image".into(), json!(new_image));
        let own_env: Vec<Value> = o
            .get("Env")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|e| !from["Env"].as_array().is_some_and(|d| d.contains(e)))
            .cloned()
            .collect();
        o.insert("Env".into(), json!(own_env));
        for k in [
            "Cmd",
            "Entrypoint",
            "WorkingDir",
            "User",
            "Healthcheck",
            "Volumes",
            "StopSignal",
        ] {
            if o.get(k) == from.get(k) {
                o.remove(k);
            }
        }
        if let Some(labels) = o.get_mut("Labels").and_then(Value::as_object_mut) {
            labels.retain(|k, v| from["Labels"].get(k) != Some(v));
        }
        // The engine's own name for it, which a new container gets anew.
        let id = c["Id"].as_str().unwrap_or_default();
        if o.get("Hostname")
            .and_then(Value::as_str)
            .is_some_and(|h| !h.is_empty() && id.starts_with(h))
        {
            o.remove("Hostname");
        }
    }
    let mode = c["HostConfig"]["NetworkMode"].as_str().unwrap_or_default();
    let mut endpoints = serde_json::Map::new();
    if let Some(n) = c["NetworkSettings"]["Networks"].get(mode) {
        endpoints.insert(mode.to_string(), endpoint(c, n));
    }
    let mut body = cfg;
    body["HostConfig"] = c["HostConfig"].clone();
    body["NetworkingConfig"] = json!({"EndpointsConfig": endpoints});
    body
}

/// One network's settings for a new container.
fn endpoint(c: &Value, n: &Value) -> Value {
    let id = c["Id"].as_str().unwrap_or_default();
    let aliases: Vec<&Value> = n["Aliases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a.as_str().is_some_and(|a| !id.starts_with(a)))
        .collect();
    json!({"IPAMConfig": n["IPAMConfig"], "Links": n["Links"], "Aliases": aliases})
}

/// What the round learnt about a new container while it proves itself.
#[derive(Debug, PartialEq)]
enum Proof {
    Good,
    Bad(String),
}

impl<'a> Api<'a> {
    /// Whether the container `name` with ID `id` stays up for `seconds`.
    fn prove(&self, name: &str, id: &str, seconds: u32) -> Proof {
        let polls = u64::from(seconds).div_ceil(POLL).max(1);
        let mut restarts = None;
        for i in 0..polls {
            self.sys.pause(Duration::from_secs(POLL));
            let c = match self.inspect(name) {
                Ok(Some(c)) => c,
                Ok(None) => return Proof::Bad("the new container is gone".into()),
                Err(e) => return Proof::Bad(e),
            };
            if c["Id"].as_str() != Some(id) {
                return Proof::Bad("somebody else replaced the new container".into());
            }
            let s = &c["State"];
            let count = c["RestartCount"].as_u64().unwrap_or(0);
            if *restarts.get_or_insert(count) != count || s["Restarting"] == true {
                return Proof::Bad("the new container restarts".into());
            }
            if s["Running"] != true {
                return Proof::Bad(format!(
                    "the new container stopped with exit code {}",
                    s["ExitCode"].as_i64().unwrap_or_default()
                ));
            }
            match s["Health"]["Status"].as_str() {
                Some("unhealthy") => return Proof::Bad("the new container is unhealthy".into()),
                // Podman says "" for an image without a health check.
                Some("healthy") | Some("") | None => {}
                // Still starting at the end: not proven.
                Some(_) if i + 1 == polls => {
                    return Proof::Bad("the new container didn't become healthy in time".into())
                }
                Some(_) => {}
            }
        }
        Proof::Good
    }
}

impl ContainerUpdate {
    fn round(
        &self,
        sys: &dyn Sys,
        id: &str,
        u: &Update,
        archive: Option<String>,
        prev: &Value,
    ) -> Applied {
        let keep = || Some(prev.clone()).filter(|p| p.is_object());
        let api = match Api::find(sys, u.engine) {
            Ok(a) => a,
            Err(a) => {
                return Applied {
                    record: keep(),
                    ..a
                }
            }
        };
        let out = self.with_engine(&api, id, u, archive, prev);
        api.done();
        out
    }

    fn with_engine(
        &self,
        api: &Api,
        id: &str,
        u: &Update,
        archive: Option<String>,
        prev: &Value,
    ) -> Applied {
        let keep = || Some(prev.clone()).filter(|p| p.is_object());
        let sys = api.sys;
        // An update that didn't finish (power cut, agent stopped): back to the old container.
        let undo = undo_path(u);
        if let Ok(Some(bytes)) = sys.read(&undo) {
            let rec: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let back = self.roll_back(api, u, &rec);
            let _ = sys.remove(&undo);
            let mut tried = prev.clone();
            tried["tried"] = rec["tried"].clone();
            return match back {
                Ok(()) => Applied::failed(
                    format!(
                        "the update of {} was interrupted: the container before is back",
                        u.name
                    ),
                    Some(tried),
                ),
                Err(e) => Applied::failed(
                    format!("the interrupted update of {} can't be undone: {e}", u.name),
                    Some(tried),
                ),
            };
        }
        let c = match api.inspect(&u.name) {
            Ok(Some(c)) => c,
            Ok(None) => {
                return report(
                    SettingState::Compliant,
                    format!("no container {} on this device", u.name),
                    None,
                )
            }
            Err(e) => return report(SettingState::Pending, e, keep()),
        };
        if own(&c) {
            return Applied::failed("MyDM's own containers are updated with MyDM", keep());
        }
        let made = match Made::of(&c["Config"]["Labels"]) {
            Ok(m) => m,
            Err(e) => return Applied::failed(e, keep()),
        };
        let runs = c["Config"]["Image"].as_str().unwrap_or_default();
        let same = |a: &str, b: &str| {
            mdm_core::image_ref::ImageRef::parse(a).map(|i| i.address())
                == mdm_core::image_ref::ImageRef::parse(b).map(|i| i.address())
        };
        if !same(runs, &u.image) {
            return Applied::failed(format!("{} runs {runs}, not {}", u.name, u.image), keep());
        }
        let (Some(target), Some(new_image)) = (u.mdm.image_id.as_deref(), u.new_image()) else {
            return report(
                SettingState::Pending,
                "waiting for an approved version of the image",
                keep(),
            );
        };
        let have = c["Image"].as_str().unwrap_or_default().to_string();
        // Docker's containerd image store names an image by its manifest, the others by its
        // configuration: both name exactly the approved image.
        let ids: Vec<&str> = [Some(target), u.mdm.digest.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        if ids.contains(&have.as_str()) {
            let _ = sys.remove(&undo);
            return Applied::ok(false, Some(json!({})));
        }
        let tried = &prev["tried"];
        if tried["image_id"] == target && tried["attempt"] == u.attempt {
            return Applied::failed(
                format!(
                    "the update to {} failed and {} runs as before: {}",
                    u.mdm.tag.as_deref().unwrap_or_default(),
                    u.name,
                    tried["why"].as_str().unwrap_or("see the earlier report")
                ),
                keep(),
            );
        }
        // The version that runs, where it says: never down by itself.
        if !u.allow_downgrade {
            if let (Some(now), Some(want)) = (
                split_tag(runs).map(|t| t.1),
                u.mdm
                    .tag
                    .as_deref()
                    .filter(|_| !u.mdm.version.as_deref().is_some_and(|v| v.contains('+'))),
            ) {
                if mdm_core::helm_release::compare(&now, want) == Some(std::cmp::Ordering::Greater)
                {
                    return report(
                        SettingState::Compliant,
                        format!("{} already runs the newer {now}", u.name),
                        Some(json!({})),
                    );
                }
            }
        }
        let tag_changes = split_tag(runs).map(|t| t.1) != split_tag(&new_image).map(|t| t.1);
        if tag_changes {
            match &made {
                Made::Unit(unit) => {
                    return Applied::failed(
                        format!(
                            "the systemd unit {unit} names {runs}: change its Image= line to {new_image}, or follow that tag"
                        ),
                        keep(),
                    )
                }
                Made::Compose { .. } if !u.edit_compose => {
                    return Applied::failed(
                        format!(
                            "the Compose project names {runs}: change it to {new_image} there, or turn on Change the tag in the Compose file"
                        ),
                        keep(),
                    )
                }
                _ => {}
            }
        }
        if let Some(why) = refusal(&c).filter(|_| made == Made::Plain) {
            return Applied::failed(why, keep());
        }
        let Some(archive) = u.mdm.sha256.as_ref().and(archive) else {
            return report(
                SettingState::Pending,
                "waiting for the image to download",
                keep(),
            );
        };
        if let Some(held) = super::applications::held(
            id,
            &split_tag(runs).map(|t| t.1).unwrap_or_default(),
            u.mdm.tag.as_deref(),
            prev.clone(),
        ) {
            return held;
        }
        // Load the image and check it is the approved one.
        match sys.run(&api.cli, &["load", "-i", &archive]) {
            Ok(o) if o.ok() => {}
            Ok(_) => return Applied::failed("the image can't be loaded", keep()),
            Err(e) => return Applied::failed(format!("{}: {e}", api.cli), keep()),
        }
        let mut loaded = None;
        for i in &ids {
            match api.image(i) {
                Ok(Some(_)) => {
                    loaded = Some(*i);
                    break;
                }
                Ok(None) => {}
                Err(e) => return report(SettingState::Pending, e, keep()),
            }
        }
        let Some(loaded) = loaded else {
            return Applied::failed("the loaded image isn't the approved one", keep());
        };
        let mut record = prev.as_object().cloned().unwrap_or_default();
        record.insert(
            "tried".into(),
            json!({"image_id": target, "attempt": u.attempt}),
        );
        let mut rec = json!({"made": made_name(&made), "old_id": c["Id"], "old_image_id": have,
            "image": runs, "tried": record["tried"]});
        let done = match &made {
            Made::Plain => self.replace(api, u, &c, loaded, &new_image, &mut rec),
            Made::Unit(unit) => self.restart_unit(api, u, unit, loaded, runs, &mut rec),
            Made::Compose {
                project,
                service,
                files,
                dir,
            } => self.compose_up(
                api,
                u,
                (project, service, files, dir),
                loaded,
                runs,
                &new_image,
                &mut rec,
            ),
        };
        let result = match done {
            Ok(()) => {
                let _ = sys.remove(&undo);
                if !u.keep_old_image {
                    // Only when nothing else uses it: the engine refuses otherwise.
                    let _ = api.call("DELETE", &format!("/images/{have}"), None, QUICK);
                }
                record.remove("tried");
                return report(
                    SettingState::Applied,
                    format!("{} runs {new_image}", u.name),
                    Some(Value::Object(record)),
                );
            }
            Err(e) => e,
        };
        let back = self.roll_back(api, u, &rec);
        let _ = sys.remove(&undo);
        record.insert(
            "tried".into(),
            json!({"image_id": target, "attempt": u.attempt, "why": result}),
        );
        let detail = match back {
            Ok(()) => format!(
                "the update of {} failed and the container before is back: {result}",
                u.name
            ),
            Err(e) => format!(
                "the update of {} failed ({result}) and going back failed too: {e}",
                u.name
            ),
        };
        Applied::failed(detail, Some(Value::Object(record)))
    }

    /// Write where the update stands before the next step changes the device.
    fn note(&self, sys: &dyn Sys, u: &Update, rec: &Value) -> Result<(), String> {
        sys.write(&undo_path(u), rec.to_string().as_bytes(), 0o600)
            .map_err(|e| format!("the undo record can't be written: {e}"))
    }

    /// A container nothing else manages, made again from the new image.
    fn replace(
        &self,
        api: &Api,
        u: &Update,
        c: &Value,
        target: &str,
        new_image: &str,
        rec: &mut Value,
    ) -> Result<(), String> {
        api.tag(target, new_image)?;
        let old_image = api
            .image(c["Image"].as_str().unwrap_or_default())?
            .unwrap_or(Value::Null);
        let body = create_body(c, &old_image, new_image);
        let old_id = c["Id"].as_str().unwrap_or_default().to_string();
        let backup = format!("{}{OLD}", u.name);
        rec["backup"] = json!(backup);
        rec["running"] = c["State"]["Running"].clone();
        self.note(api.sys, u, rec)?;
        let stop = c["Config"]["StopTimeout"].as_u64().unwrap_or(10).min(110);
        api.must(
            "POST",
            &format!("/containers/{old_id}/stop?t={stop}"),
            None,
            SLOW,
        )?;
        api.must(
            "POST",
            &format!("/containers/{old_id}/rename?name={}", enc(&backup)),
            None,
            QUICK,
        )?;
        let made = api.must(
            "POST",
            &format!("/containers/create?name={}", enc(&u.name)),
            Some(&body),
            SLOW,
        )?;
        let new_id = made["Id"]
            .as_str()
            .ok_or("the engine made no container")?
            .to_string();
        rec["new_id"] = json!(new_id);
        self.note(api.sys, u, rec)?;
        let primary = c["HostConfig"]["NetworkMode"].as_str().unwrap_or_default();
        for (name, n) in c["NetworkSettings"]["Networks"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| k.as_str() != primary)
        {
            api.must(
                "POST",
                &format!("/networks/{}/connect", enc(name)),
                Some(&json!({"Container": new_id, "EndpointConfig": endpoint(c, n)})),
                QUICK,
            )?;
        }
        if c["State"]["Running"] != true {
            // It was stopped: it stays so, and there is nothing to prove.
            api.must(
                "DELETE",
                &format!("/containers/{old_id}?v=false"),
                None,
                QUICK,
            )?;
            return Ok(());
        }
        api.must("POST", &format!("/containers/{new_id}/start"), None, SLOW)?;
        match api.prove(&u.name, &new_id, u.health_seconds) {
            Proof::Good => {}
            Proof::Bad(why) => return Err(why),
        }
        // Volumes stay: `v=false` removes the container only.
        api.must(
            "DELETE",
            &format!("/containers/{old_id}?v=false"),
            None,
            QUICK,
        )?;
        Ok(())
    }

    /// A container of a systemd unit: the same name for the new image, then the unit restarts.
    fn restart_unit(
        &self,
        api: &Api,
        u: &Update,
        unit: &str,
        target: &str,
        runs: &str,
        rec: &mut Value,
    ) -> Result<(), String> {
        rec["unit"] = json!(unit);
        self.note(api.sys, u, rec)?;
        api.tag(target, runs)?;
        match api.sys.run("systemctl", &["restart", unit]) {
            Ok(o) if o.ok() => {}
            _ => return Err(format!("{unit} doesn't start")),
        }
        self.prove_new(api, u, target)
    }

    /// The container that now goes by the name, which must run the approved image.
    fn prove_new(&self, api: &Api, u: &Update, target: &str) -> Result<(), String> {
        let c = api.inspect(&u.name)?.ok_or("the new container is gone")?;
        if c["Image"].as_str() != Some(target) {
            return Err(
                "the new container doesn't run the approved image: does it pull its own?".into(),
            );
        }
        let id = c["Id"].as_str().unwrap_or_default().to_string();
        match api.prove(&u.name, &id, u.health_seconds) {
            Proof::Good => Ok(()),
            Proof::Bad(why) => Err(why),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn compose_up(
        &self,
        api: &Api,
        u: &Update,
        (project, service, files, dir): (&String, &String, &Vec<String>, &String),
        target: &str,
        runs: &str,
        new_image: &str,
        rec: &mut Value,
    ) -> Result<(), String> {
        rec["compose"] =
            json!({"project": project, "service": service, "files": files, "dir": dir});
        if runs == new_image {
            self.note(api.sys, u, rec)?;
            api.tag(target, runs)?;
        } else {
            let file = image_line_file(api.sys, files, runs)?;
            let backup = format!("{file}.mydm-backup");
            let text = api
                .sys
                .read(Path::new(&file))
                .ok()
                .flatten()
                .ok_or("the Compose file can't be read")?;
            api.sys
                .write(Path::new(&backup), &text, 0o600)
                .map_err(|e| format!("the Compose file can't be copied: {e}"))?;
            rec["edited"] = json!(file);
            self.note(api.sys, u, rec)?;
            let changed = change_image_line(&String::from_utf8_lossy(&text), runs, new_image)
                .ok_or("the Compose file's image line can't be found")?;
            api.sys
                .write(Path::new(&file), changed.as_bytes(), 0o644)
                .map_err(|e| format!("the Compose file can't be written: {e}"))?;
            api.tag(target, new_image)?;
        }
        self.compose(api, project, service, files, dir)?;
        self.prove_new(api, u, target)?;
        if let Some(file) = rec["edited"].as_str() {
            let _ = api.sys.remove(Path::new(&format!("{file}.mydm-backup")));
        }
        Ok(())
    }

    /// `compose up` of one service, never pulling or building.
    fn compose(
        &self,
        api: &Api,
        project: &str,
        service: &str,
        files: &[String],
        dir: &str,
    ) -> Result<(), String> {
        let mut args = vec![
            "compose",
            "--project-name",
            project,
            "--project-directory",
            dir,
        ];
        for f in files {
            args.push("-f");
            args.push(f);
        }
        args.extend([
            "up",
            "-d",
            "--no-deps",
            "--no-build",
            "--pull",
            "never",
            service,
        ]);
        match api.sys.run(&api.cli, &args) {
            Ok(o) if o.ok() => Ok(()),
            // Compose prints the project's own words: never passed on.
            Ok(o) => Err(format!(
                "compose up of {service} ended with code {}",
                o.code
            )),
            Err(e) => Err(format!("{}: {e}", api.cli)),
        }
    }

    /// Put back what ran before.
    fn roll_back(&self, api: &Api, u: &Update, rec: &Value) -> Result<(), String> {
        let old_image = rec["old_image_id"].as_str().unwrap_or_default();
        let image = rec["image"].as_str().unwrap_or_default();
        match rec["made"].as_str() {
            Some("plain") => {
                let backup = rec["backup"].as_str().unwrap_or_default();
                let old_id = rec["old_id"].as_str().unwrap_or_default();
                // The old container is there, under either name; the new one goes.
                if let Some(now) = api.inspect(&u.name)? {
                    if now["Id"].as_str() != Some(old_id) {
                        let id = now["Id"].as_str().unwrap_or_default();
                        api.must(
                            "DELETE",
                            &format!("/containers/{id}?force=true&v=false"),
                            None,
                            SLOW,
                        )?;
                    }
                }
                if !backup.is_empty() && api.inspect(backup)?.is_some() {
                    api.must(
                        "POST",
                        &format!("/containers/{old_id}/rename?name={}", enc(&u.name)),
                        None,
                        QUICK,
                    )?;
                }
                if api.inspect(&u.name)?.is_none() {
                    return Err("the container before is gone".into());
                }
                if rec["running"] != false {
                    api.must("POST", &format!("/containers/{old_id}/start"), None, SLOW)?;
                }
                Ok(())
            }
            Some("unit") => {
                let unit = rec["unit"].as_str().unwrap_or_default();
                api.tag(old_image, image)?;
                match api.sys.run("systemctl", &["restart", unit]) {
                    Ok(o) if o.ok() => Ok(()),
                    _ => Err(format!("{unit} doesn't start")),
                }
            }
            Some("compose") => {
                let c = &rec["compose"];
                let files: Vec<String> = c["files"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|f| f.as_str().map(str::to_string))
                    .collect();
                if let Some(file) = rec["edited"].as_str() {
                    let backup = format!("{file}.mydm-backup");
                    if let Ok(Some(b)) = api.sys.read(Path::new(&backup)) {
                        api.sys
                            .write(Path::new(file), &b, 0o644)
                            .map_err(|e| format!("the Compose file can't be put back: {e}"))?;
                        let _ = api.sys.remove(Path::new(&backup));
                    }
                }
                api.tag(old_image, image)?;
                self.compose(
                    api,
                    c["project"].as_str().unwrap_or_default(),
                    c["service"].as_str().unwrap_or_default(),
                    &files,
                    c["dir"].as_str().unwrap_or_default(),
                )
            }
            _ => Err("the undo record can't be read".into()),
        }
    }
}

fn made_name(m: &Made) -> &'static str {
    match m {
        Made::Plain => "plain",
        Made::Unit(_) => "unit",
        Made::Compose { .. } => "compose",
    }
}

/// The downloaded archive, where the content cache put it.
fn local_path(mdm: &Value) -> Option<String> {
    mdm["local_path"].as_str().map(str::to_string)
}

/// The one Compose file with an `image:` line naming `image`.
fn image_line_file(sys: &dyn Sys, files: &[String], image: &str) -> Result<String, String> {
    let with: Vec<&String> = files
        .iter()
        .filter(|f| {
            sys.read(Path::new(f)).ok().flatten().is_some_and(|t| {
                change_image_line(&String::from_utf8_lossy(&t), image, image).is_some()
            })
        })
        .collect();
    match with.as_slice() {
        [one] => Ok(one.to_string()),
        [] => Err(format!("no Compose file has the line image: {image}")),
        _ => Err(format!(
            "several Compose files name {image}: change it there"
        )),
    }
}

/// The text with its one `image: <old>` line naming `new`; `None` unless exactly one line does.
fn change_image_line(text: &str, old: &str, new: &str) -> Option<String> {
    let mut hits = 0;
    let lines: Vec<String> = text
        .split_inclusive('\n')
        .map(|line| {
            let body = line.trim_end_matches(['\r', '\n']);
            let end = &line[body.len()..];
            let lead = body.len() - body.trim_start().len();
            let Some(rest) = body.trim_start().strip_prefix("image:") else {
                return line.to_string();
            };
            let value = rest.trim();
            let (quote, bare) = match value.chars().next() {
                Some(q @ ('"' | '\'')) if value.len() >= 2 && value.ends_with(q) => {
                    (q.to_string(), &value[1..value.len() - 1])
                }
                _ => (String::new(), value),
            };
            if bare != old {
                return line.to_string();
            }
            hits += 1;
            format!("{}image: {quote}{new}{quote}{end}", &body[..lead])
        })
        .collect();
    (hits == 1).then(|| lines.concat())
}

/// Whether this device has the container a setting is for, so the content cache downloads the
/// image only there.
pub fn wanted_here(value: &Value) -> bool {
    let Ok(u) = Update::of(value) else {
        return false;
    };
    let sys = crate::sys::OsSys::new();
    if let Some(p) = u.mdm.platform.as_deref() {
        let cpu = crate::cpu::native(&sys).unwrap_or_default();
        if mdm_feeds_platform(&cpu) != Some(p) {
            return false;
        }
    }
    let sockets: &[&str] = match u.engine {
        Engine::Docker => DOCKER_SOCKETS,
        // Never start Podman's socket just to look.
        Engine::Podman => &[PODMAN_SOCKET],
    };
    sockets.iter().any(|s| {
        matches!(
            sys.local_get(s, &format!("/containers/{}/json", u.name)),
            Ok(Some(_))
        )
    }) || (u.engine == Engine::Podman && podman_has(&sys, &u.name))
}

fn podman_has(sys: &dyn Sys, name: &str) -> bool {
    crate::containers::find_binary(sys, "podman")
        .is_some_and(|p| matches!(sys.run(&p, &["container", "exists", name]), Ok(o) if o.ok()))
}

/// The image platform of a processor name, as staging writes it.
fn mdm_feeds_platform(cpu: &str) -> Option<&'static str> {
    Some(match mdm_core::arch::normalise(cpu)? {
        "x86_64" => "linux/amd64",
        "aarch64" => "linux/arm64",
        _ => return None,
    })
}

impl Plugin for ContainerUpdate {
    fn name(&self) -> &'static str {
        TYPE_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        match Update::of(value) {
            Ok(u) => self.round(
                sys,
                id,
                &u,
                local_path(&value["mdm"]),
                prev.unwrap_or(&Value::Null),
            ),
            Err(e) => Applied::failed(e, prev.cloned()),
        }
    }
    /// The container is the person's: it keeps running as it is.
    fn remove(&self, _sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::containers::tests::proc;
    use crate::sys::FakeSys;

    const SOCK: &str = "/var/run/docker.sock";
    const TARGET: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ARCHIVE: &str = "/cache/image.tar";

    fn setting(image: &str, tag: &str) -> Value {
        json!({"engine": "docker", "name": "web", "image": image,
            "mdm": {"sha256": "ab".repeat(32), "size": 3, "image_id": TARGET, "tag": tag,
                    "platform": "linux/amd64", "version": tag, "local_path": ARCHIVE}})
    }

    fn container(id: &str, image_id: &str, image: &str, labels: Value, running: bool) -> String {
        json!({"Id": id, "Image": image_id, "RestartCount": 0,
            "Config": {"Image": image, "Hostname": &id[..4],
                       "Env": ["PATH=/usr/bin", "NGINX_VERSION=1.27", "MINE=1"],
                       "Cmd": ["nginx"], "Labels": labels},
            "HostConfig": {"NetworkMode": "bridge", "RestartPolicy": {"Name": "always"},
                           "Binds": ["/srv/www:/usr/share/nginx/html:ro"]},
            "State": {"Running": running, "ExitCode": if running { 0 } else { 1 }},
            "Mounts": [{"Type": "bind", "Source": "/srv/www"}],
            "NetworkSettings": {"Networks": {"bridge": {"Aliases": null},
                                             "backend": {"Aliases": ["web", &id[..4]]}}}})
        .to_string()
    }

    fn device(labels: Value, image: &str) -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/bin/docker", "x");
        sys.put(SOCK, "");
        proc(&sys, 1, "dockerd", 0);
        sys.put(ARCHIVE, "tar");
        sys.api(
            SOCK,
            "/containers/web/json",
            &container("old1old1", "sha256:aaa", image, labels, true),
        );
        sys.api(
            SOCK,
            "/images/sha256:aaa/json",
            &json!({"Config": {"Env": ["PATH=/usr/bin", "NGINX_VERSION=1.27"], "Cmd": ["nginx"],
                "Labels": {"maintainer": "NGINX"}}})
            .to_string(),
        );
        // Loading the archive brings the approved image.
        sys.on("/usr/bin/docker load", |s| {
            s.api(SOCK, &format!("/images/{TARGET}/json"), "{}");
        });
        sys
    }

    fn apply(
        sys: &FakeSys,
        v: &Value,
        prev: Option<&Value>,
    ) -> (SettingState, String, Option<Value>) {
        let a = ContainerUpdate.apply(sys, "web", v, prev);
        (a.state, a.detail.unwrap_or_default(), a.record)
    }

    fn body_of(sys: &FakeSys, prefix: &str) -> Value {
        let inputs = sys.inputs.lock().unwrap();
        let (_, b) = inputs.iter().find(|(l, _)| l.starts_with(prefix)).unwrap();
        serde_json::from_slice(b).unwrap()
    }

    /// The new container runs from the create on, and is `running` once started.
    fn new_container_starts(sys: &FakeSys, running: bool) {
        let made = format!("POST {SOCK}/containers/create");
        sys.answer(&made, 201, r#"{"Id":"new1new1"}"#);
        sys.on(
            &format!("POST {SOCK}/containers/new1new1/start"),
            move |s| {
                s.api(
                    SOCK,
                    "/containers/web/json",
                    &container("new1new1", TARGET, "nginx:1.31-alpine", json!({}), running),
                );
            },
        );
        // The old one goes by its other name once renamed, and back again.
        sys.on(
            &format!("POST {SOCK}/containers/old1old1/rename?name=web-mydm-old"),
            |s| {
                s.api(SOCK, "/containers/web-mydm-old/json", "{}");
            },
        );
        sys.on(
            &format!("POST {SOCK}/containers/old1old1/rename?name=web"),
            |s| {
                // Hooks match by prefix, and this one is a prefix of the rename above.
                let back = format!("POST {SOCK}/containers/old1old1/rename?name=web");
                if s.commands.lock().unwrap().last() != Some(&back) {
                    return;
                }
                s.apis.lock().unwrap().remove(&(
                    SOCK.to_string(),
                    "/containers/web-mydm-old/json".to_string(),
                ));
                s.api(
                    SOCK,
                    "/containers/web/json",
                    &container(
                        "old1old1",
                        "sha256:aaa",
                        "nginx:1.27-alpine",
                        json!({}),
                        true,
                    ),
                );
            },
        );
    }

    #[test]
    fn a_plain_container_gets_the_new_image_and_keeps_its_own_settings() {
        let sys = device(
            json!({"maintainer": "NGINX", "team": "web"}),
            "nginx:1.27-alpine",
        );
        new_container_starts(&sys, true);
        let (state, detail, record) =
            apply(&sys, &setting("nginx:1.27-alpine", "1.31-alpine"), None);
        assert_eq!(state, SettingState::Applied, "{detail}");
        assert_eq!(detail, "web runs nginx:1.31-alpine");
        let ran = sys.ran();
        let at = |p: &str| {
            ran.iter()
                .position(|l| l.starts_with(p))
                .unwrap_or_else(|| panic!("{p}: {ran:?}"))
        };
        assert!(
            at("/usr/bin/docker load -i /cache/image.tar")
                < at(&format!("POST {SOCK}/containers/old1old1/stop"))
        );
        assert!(ran
            .iter()
            .any(|l| l == &format!("POST {SOCK}/images/{TARGET}/tag?repo=nginx&tag=1.31-alpine")));
        assert!(
            at(&format!("POST {SOCK}/containers/old1old1/rename"))
                < at(&format!("POST {SOCK}/containers/create?name=web"))
        );
        let body = body_of(&sys, &format!("POST {SOCK}/containers/create"));
        assert_eq!(body["Image"], "nginx:1.31-alpine");
        assert_eq!(body["Env"], json!(["MINE=1"]), "only what the person set");
        assert!(body.get("Cmd").is_none() && body.get("Hostname").is_none());
        assert_eq!(body["Labels"], json!({"team": "web"}));
        assert_eq!(body["HostConfig"]["RestartPolicy"]["Name"], "always");
        assert_eq!(
            body["HostConfig"]["Binds"][0],
            "/srv/www:/usr/share/nginx/html:ro"
        );
        assert!(body["NetworkingConfig"]["EndpointsConfig"]
            .get("bridge")
            .is_some());
        let net = body_of(&sys, &format!("POST {SOCK}/networks/backend/connect"));
        assert_eq!(
            net["EndpointConfig"]["Aliases"],
            json!(["web"]),
            "not the old container's id"
        );
        assert!(
            at(&format!("DELETE {SOCK}/containers/old1old1?v=false"))
                > at(&format!("POST {SOCK}/containers/new1new1/start"))
        );
        assert!(
            !ran.iter()
                .any(|l| l.starts_with(&format!("DELETE {SOCK}/images"))),
            "the old image stays"
        );
        assert!(sys
            .file(
                undo_path(&Update::of(&setting("nginx:1.27-alpine", "x")).unwrap())
                    .to_str()
                    .unwrap()
            )
            .is_none());
        assert_eq!(record, Some(json!({})));
        let inputs = sys.inputs.lock().unwrap();
        assert!(
            inputs.iter().all(|(l, _)| !l.contains("MINE")),
            "nothing of the environment in a command line"
        );
    }

    #[test]
    fn docker_with_containerd_images_names_the_image_by_its_manifest() {
        const MANIFEST: &str =
            "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let sys = device(json!({}), "nginx:1.27-alpine");
        // An engine answers 404 for an image it doesn't have.
        sys.answer(
            &format!("GET {SOCK}/images/"),
            404,
            r#"{"message":"No such image"}"#,
        );
        // This store doesn't know the configuration's digest, only the manifest's.
        sys.on("/usr/bin/docker load", |s| {
            s.apis
                .lock()
                .unwrap()
                .remove(&(SOCK.to_string(), format!("/images/{TARGET}/json")));
            s.api(SOCK, &format!("/images/{MANIFEST}/json"), "{}");
        });
        new_container_starts(&sys, true);
        let mut v = setting("nginx:1.27-alpine", "1.31-alpine");
        v["mdm"]["digest"] = json!(MANIFEST);
        // The new container runs the image under the ID this engine gives it.
        sys.on(&format!("POST {SOCK}/containers/new1new1/start"), |s| {
            let c = container("new1new1", MANIFEST, "nginx:1.31-alpine", json!({}), true);
            s.api(SOCK, "/containers/web/json", &c);
        });
        let (state, detail, record) = apply(&sys, &v, None);
        assert_eq!(state, SettingState::Applied, "{detail}");
        assert!(sys
            .ran()
            .iter()
            .any(|l| l.starts_with(&format!("POST {SOCK}/images/{MANIFEST}/tag"))));
        // And the next round finds it up to date.
        let (state, _, _) = apply(&sys, &v, record.as_ref());
        assert_eq!(state, SettingState::Compliant);
    }

    #[test]
    fn a_container_that_stops_brings_the_old_one_back_and_is_not_tried_again() {
        let sys = device(json!({}), "nginx:1.27-alpine");
        new_container_starts(&sys, false);
        let v = setting("nginx:1.27-alpine", "1.31-alpine");
        let (state, detail, record) = apply(&sys, &v, None);
        assert_eq!(state, SettingState::Failed);
        assert!(
            detail.contains("the container before is back") && detail.contains("exit code 1"),
            "{detail}"
        );
        let ran = sys.ran();
        assert!(ran
            .iter()
            .any(|l| l == &format!("DELETE {SOCK}/containers/new1new1?force=true&v=false")));
        assert!(ran
            .iter()
            .any(|l| l == &format!("POST {SOCK}/containers/old1old1/rename?name=web")));
        assert!(ran
            .iter()
            .any(|l| l == &format!("POST {SOCK}/containers/old1old1/start")));
        assert!(!ran
            .iter()
            .any(|l| l.starts_with(&format!("DELETE {SOCK}/containers/old1old1"))));
        assert_eq!(record.as_ref().unwrap()["tried"]["image_id"], TARGET);
        // The next round leaves it, until an admin counts the attempt up.
        let n = sys.ran().len();
        let (state, detail, _) = apply(&sys, &v, record.as_ref());
        assert_eq!(state, SettingState::Failed);
        assert!(detail.contains("runs as before"), "{detail}");
        assert!(!sys.ran()[n..].iter().any(|l| l.contains("docker load")));
        let mut again = v.clone();
        again["attempt"] = json!(1);
        apply(&sys, &again, record.as_ref());
        assert!(sys.ran()[n..].iter().any(|l| l.contains("docker load")));
    }

    #[test]
    fn an_update_cut_off_in_the_middle_goes_back_at_the_next_round() {
        let sys = device(json!({}), "nginx:1.27-alpine");
        new_container_starts(&sys, true);
        let v = setting("nginx:1.27-alpine", "1.31-alpine");
        let u = Update::of(&v).unwrap();
        // Power cut after the rename: the new one exists, the old one is web-mydm-old.
        sys.api(SOCK, "/containers/web-mydm-old/json", "{}");
        sys.api(
            SOCK,
            "/containers/web/json",
            &container("new1new1", TARGET, "nginx:1.31-alpine", json!({}), true),
        );
        let rec = json!({"made": "plain", "old_id": "old1old1", "old_image_id": "sha256:aaa",
            "image": "nginx:1.27-alpine", "backup": "web-mydm-old", "running": true,
            "tried": {"image_id": TARGET, "attempt": 0}});
        sys.put(undo_path(&u).to_str().unwrap(), &rec.to_string());
        let (state, detail, record) = apply(&sys, &v, None);
        assert_eq!(state, SettingState::Failed);
        assert!(detail.contains("interrupted"), "{detail}");
        let ran = sys.ran();
        assert!(ran
            .iter()
            .any(|l| l == &format!("DELETE {SOCK}/containers/new1new1?force=true&v=false")));
        assert!(ran
            .iter()
            .any(|l| l == &format!("POST {SOCK}/containers/old1old1/start")));
        assert!(sys.file(undo_path(&u).to_str().unwrap()).is_none());
        assert_eq!(record.unwrap()["tried"]["image_id"], TARGET);
    }

    fn compose_labels() -> Value {
        json!({"com.docker.compose.project": "site", "com.docker.compose.service": "web",
            "com.docker.compose.project.config_files": "/srv/site/compose.yaml",
            "com.docker.compose.project.working_dir": "/srv/site"})
    }

    #[test]
    fn compose_makes_the_service_again_from_the_same_tag() {
        let sys = device(compose_labels(), "nginx:latest");
        sys.on("/usr/bin/docker compose", |s| {
            s.api(
                SOCK,
                "/containers/web/json",
                &container("new1new1", TARGET, "nginx:latest", json!({}), true),
            );
        });
        let (state, detail, _) = apply(&sys, &setting("nginx:latest", "latest"), None);
        assert_eq!(state, SettingState::Applied, "{detail}");
        let ran = sys.ran();
        assert!(ran
            .iter()
            .any(|l| l == &format!("POST {SOCK}/images/{TARGET}/tag?repo=nginx&tag=latest")));
        assert!(ran.iter().any(|l| l == "/usr/bin/docker compose --project-name site --project-directory /srv/site -f /srv/site/compose.yaml up -d --no-deps --no-build --pull never web"), "{ran:?}");
        assert!(
            !ran.iter().any(|l| l.contains("/containers/create")),
            "Compose makes it, not MyDM"
        );
    }

    #[test]
    fn compose_with_another_tag_changes_the_file_only_when_asked() {
        let sys = device(compose_labels(), "nginx:1.27-alpine");
        let file = "services:\n  web:\n    image: \"nginx:1.27-alpine\"\n    environment:\n      SECRET: x\n";
        sys.put("/srv/site/compose.yaml", file);
        let v = setting("nginx:1.27-alpine", "1.31-alpine");
        let (state, detail, _) = apply(&sys, &v, None);
        assert_eq!(state, SettingState::Failed);
        assert!(
            detail.contains("Change the tag in the Compose file"),
            "{detail}"
        );
        assert!(!sys.ran().iter().any(|l| l.contains("docker load")));

        let mut v = v;
        v["edit_compose"] = json!(true);
        // Compose fails: the file and the image come back.
        sys.answer("/usr/bin/docker compose", 1, "");
        let (state, detail, _) = apply(&sys, &v, None);
        assert_eq!(state, SettingState::Failed, "{detail}");
        assert_eq!(sys.file("/srv/site/compose.yaml").as_deref(), Some(file));
        assert!(sys.file("/srv/site/compose.yaml.mydm-backup").is_none());
        assert!(
            sys.ran()
                .iter()
                .any(|l| l
                    == &format!("POST {SOCK}/images/sha256:aaa/tag?repo=nginx&tag=1.27-alpine"))
        );
    }

    #[test]
    fn what_cant_be_carried_over_is_refused() {
        for (labels, why) in [
            (json!({"io.kubernetes.pod.name": "x"}), "Kubernetes"),
            (json!({"com.docker.swarm.service.name": "x"}), "Swarm"),
            (json!({"net.yplo.mydm.role": "server"}), "MyDM's own"),
            (json!({"PODMAN_SYSTEMD_UNIT": "web.service"}), "Image= line"),
        ] {
            let sys = device(labels, "nginx:1.27-alpine");
            let (state, detail, _) =
                apply(&sys, &setting("nginx:1.27-alpine", "1.31-alpine"), None);
            assert_eq!(state, SettingState::Failed, "{why}");
            assert!(detail.contains(why), "{why}: {detail}");
        }
        let sys = device(json!({}), "nginx:1.27-alpine");
        let mut c: Value = serde_json::from_str(&container(
            "old1old1",
            "sha256:aaa",
            "nginx:1.27-alpine",
            json!({}),
            true,
        ))
        .unwrap();
        c["Mounts"] = json!([{"Type": "volume", "Name": "f".repeat(64)}]);
        sys.api(SOCK, "/containers/web/json", &c.to_string());
        let (state, detail, _) = apply(&sys, &setting("nginx:1.27-alpine", "1.31-alpine"), None);
        assert_eq!(state, SettingState::Failed);
        assert!(detail.contains("anonymous volume"), "{detail}");
        c["Mounts"] = json!([]);
        c["HostConfig"]["AutoRemove"] = json!(true);
        sys.api(SOCK, "/containers/web/json", &c.to_string());
        let (_, detail, _) = apply(&sys, &setting("nginx:1.27-alpine", "1.31-alpine"), None);
        assert!(detail.contains("--rm"), "{detail}");
        assert!(!sys.ran().iter().any(|l| l.contains("docker load")));
    }

    #[test]
    fn nothing_to_do_where_the_container_isnt_or_already_runs_the_image() {
        let sys = device(json!({}), "nginx:1.27-alpine");
        sys.api(
            SOCK,
            "/containers/web/json",
            &container("new1new1", TARGET, "nginx:1.31-alpine", json!({}), true),
        );
        let (state, _, _) = apply(&sys, &setting("nginx:1.27-alpine", "1.31-alpine"), None);
        assert_eq!(state, SettingState::Compliant);
        let other = FakeSys::new(Platform::Linux);
        let (state, detail, _) = apply(&other, &setting("nginx:1.27-alpine", "1.31-alpine"), None);
        assert_eq!(state, SettingState::Compliant, "{detail}");
        // A newer version runs: never down by itself.
        let sys = device(json!({}), "nginx:1.32-alpine");
        let (state, detail, _) = apply(&sys, &setting("nginx:1.32-alpine", "1.31-alpine"), None);
        assert_eq!(state, SettingState::Compliant);
        assert!(detail.contains("newer"), "{detail}");
    }

    #[test]
    fn the_image_line_is_changed_alone() {
        let t = "services:\n  web:\n    image: 'nginx:1.27'\n  cache:\n    image: redis:7\r\n";
        assert_eq!(
            change_image_line(t, "nginx:1.27", "nginx:1.31").as_deref(),
            Some("services:\n  web:\n    image: 'nginx:1.31'\n  cache:\n    image: redis:7\r\n")
        );
        assert_eq!(change_image_line(t, "nginx", "x"), None);
        let twice = "a:\n  image: x:1\nb:\n  image: x:1\n";
        assert_eq!(change_image_line(twice, "x:1", "x:2"), None);
    }

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(enc("registry:5000/team/db"), "registry%3A5000%2Fteam%2Fdb");
        assert_eq!(
            split_tag("registry:5000/team/db:17"),
            Some(("registry:5000/team/db".into(), "17".into()))
        );
        assert_eq!(split_tag("registry:5000/team/db"), None);
    }
}
