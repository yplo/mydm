// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `linux.container_update@1` (docs/design/helm-and-container-updates.md, "Containers"): moves one
//! container somebody made with Docker or Podman to the approved image and keeps everything else
//! about it. It never makes a container and never removes one. Server and agent share the checks.
//!
//! The setting names the container and the image, nothing else of it: no environment, mounts,
//! ports or privileges, so a policy can change which image a container runs and nothing more. The
//! image comes from MyDM's content store as an archive (`mdm.sha256`), never from a registry.

use crate::image_ref::{is_digest, is_tag, ImageRef};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const TYPE_NAME: &str = "linux.container_update";

fn sixty() -> u32 {
    60
}
fn yes() -> bool {
    true
}

/// The engine a container runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    Docker,
    /// Rootful Podman.
    Podman,
}

impl Engine {
    pub fn as_str(self) -> &'static str {
        match self {
            Engine::Docker => "docker",
            Engine::Podman => "podman",
        }
    }
}

/// The approved image, filled in by the server from the tracked image's approved version.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Approved {
    /// The archive in the content store.
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    /// The digest of the image's configuration: its ID once loaded.
    #[serde(default)]
    pub image_id: Option<String>,
    /// The tag of the approved version (`1.31-alpine`, `latest`).
    #[serde(default)]
    pub tag: Option<String>,
    /// `linux/amd64`: the archive holds this platform only.
    #[serde(default)]
    pub platform: Option<String>,
    /// The digest of the platform's manifest, for the console.
    #[serde(default)]
    pub digest: Option<String>,
    /// The version as staging lists it, for the console and the downgrade check.
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Update {
    pub engine: Engine,
    /// The container's name.
    pub name: String,
    /// The image as the container names it now (`nginx:1.27-alpine`).
    pub image: String,
    /// How long the new container must stay healthy, or running without a restart, before the
    /// old one is removed.
    #[serde(default = "sixty")]
    pub health_seconds: u32,
    /// Keep the old image on the device after the update.
    #[serde(default = "yes")]
    pub keep_old_image: bool,
    /// Change the tag in the `image:` line of a Compose file that names a fixed version.
    #[serde(default)]
    pub edit_compose: bool,
    /// Go back to an older image: only when an admin rolled the app back.
    #[serde(default)]
    pub allow_downgrade: bool,
    /// Counted up by **Try again** after a failed update.
    #[serde(default)]
    pub attempt: u32,
    #[serde(default)]
    pub mdm: Approved,
}

/// A container name as Docker and Podman allow it.
fn container_name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Update {
    /// The setting, checked.
    pub fn of(value: &Value) -> Result<Update, String> {
        let u: Update = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
        let image = ImageRef::parse(&u.image);
        let m = &u.mdm;
        for (what, ok) in [
            ("name", container_name(&u.name)),
            (
                "image",
                image
                    .as_ref()
                    .is_some_and(|i| !i.is_local() && i.digest.is_none()),
            ),
            ("health_seconds", (10..=300).contains(&u.health_seconds)),
            ("mdm.sha256", m.sha256.as_deref().is_none_or(hex64)),
            ("mdm.image_id", m.image_id.as_deref().is_none_or(is_digest)),
            ("mdm.digest", m.digest.as_deref().is_none_or(is_digest)),
            ("mdm.tag", m.tag.as_deref().is_none_or(is_tag)),
            (
                "mdm.size",
                m.size.is_none_or(|s| s > 0) && m.sha256.is_some() == m.size.is_some(),
            ),
            (
                "mdm.image_id",
                m.sha256.is_none() || (m.image_id.is_some() && m.tag.is_some()),
            ),
        ] {
            if !ok {
                return Err(format!("`{what}` is not valid"));
            }
        }
        for k in [
            "env",
            "environment",
            "mounts",
            "volumes",
            "ports",
            "privileged",
            "command",
            "user",
        ] {
            if value.get(k).is_some() {
                return Err(format!(
                    "`{k}`: a policy changes a container's image, nothing else of it"
                ));
            }
        }
        Ok(u)
    }

    /// The name the new image goes by: the container's repository with the approved tag.
    pub fn new_image(&self) -> Option<String> {
        let tag = self.mdm.tag.as_deref()?;
        let at = self
            .image
            .rfind(':')
            .filter(|i| !self.image[*i..].contains('/'));
        let repo = at.map_or(self.image.as_str(), |i| &self.image[..i]);
        Some(format!("{repo}:{tag}"))
    }
}

/// What is wrong with a published setting of this type; `None` for every other type.
pub fn problem(type_name: &str, value: &Value) -> Option<String> {
    (type_name == TYPE_NAME)
        .then(|| Update::of(value).err())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn approved() -> Value {
        json!({"engine": "docker", "name": "web", "image": "nginx:1.27-alpine",
            "mdm": {"sha256": "a".repeat(64), "size": 100, "image_id": format!("sha256:{}", "b".repeat(64)),
                    "tag": "1.31-alpine", "platform": "linux/amd64"}})
    }

    #[test]
    fn a_setting_names_a_container_and_an_image_only() {
        let u = Update::of(&approved()).unwrap();
        assert_eq!(u.health_seconds, 60);
        assert!(u.keep_old_image && !u.edit_compose);
        assert_eq!(u.new_image().as_deref(), Some("nginx:1.31-alpine"));
        for (k, v) in [
            ("env", json!(["A=b"])),
            ("mounts", json!([])),
            ("privileged", json!(true)),
        ] {
            let mut x = approved();
            x[k] = v;
            assert!(Update::of(&x).unwrap_err().contains("nothing else"), "{k}");
        }
    }

    #[test]
    fn bad_values_are_refused() {
        for (k, v) in [
            ("name", json!("-rm")),
            ("name", json!("a b")),
            ("image", json!("localhost/tool:1")),
            (
                "image",
                json!("nginx@sha256:".to_string() + &"c".repeat(64)),
            ),
            ("engine", json!("lxc")),
            ("health_seconds", json!(1)),
        ] {
            let mut x = approved();
            x[k] = v;
            assert!(Update::of(&x).is_err(), "{k}");
        }
        let mut x = approved();
        x["mdm"]["tag"] = Value::Null;
        assert!(Update::of(&x).is_err(), "an archive without its tag");
    }

    #[test]
    fn manage_makes_a_setting_without_an_archive() {
        let u = Update::of(
            &json!({"engine": "podman", "name": "db", "image": "registry.example:5000/team/db:17"}),
        )
        .unwrap();
        assert_eq!(u.new_image(), None);
        let mut v = serde_json::to_value(&u).unwrap();
        v["mdm"]["tag"] = json!("17.3");
        assert_eq!(
            Update::of(&v).unwrap().new_image().as_deref(),
            Some("registry.example:5000/team/db:17.3"),
            "a port is no tag"
        );
    }
}
