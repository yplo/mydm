// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Agents built into a device image: Yocto Project and other embedded Linux builds
//! (`yocto/meta-mydm`, PLAN.md "Embedded Linux (Yocto Project)").
//!
//! The image recipe writes a marker file, [`MARKER`]. An agent that finds it:
//! - never updates itself: its flavour is `image-<arch>`, which no release lists, because the
//!   agent changes only with a new image (OTA through RAUC, SWUpdate, Mender or a reflash);
//! - never removes itself on unenroll: its files are part of a (often read-only) root file
//!   system; the service stops and waits for a new enrollment instead;
//! - reports the inventory section [`SECTION`]: build configuration and layer revisions from
//!   `/etc/buildinfo` (`image-buildinfo` class), board model, read-only root, and the OTA
//!   updater's view of the slots.
//!
//! Older servers: the section is in `inventory::NEWER_SECTIONS`, so it is left out of
//! enrollment and dropped on a `400`; nothing else changes on the wire.

use crate::sys::Sys;
use serde_json::{json, Map, Value};
use std::path::Path;

/// Written by the image recipe: `key=value` lines (`build_system`, `machine`, `distro`, …).
/// `/usr/lib/mdm/built-in` in images built before 2 Dec 2026 ([`OLD_MARKER`]).
pub const MARKER: &str = "/usr/lib/mydm/built-in";
pub const OLD_MARKER: &str = "/usr/lib/mdm/built-in";
pub const SECTION: &str = mdm_core::inventory::IMAGE_SECTION;

/// What the image recipe recorded, or `None` for an agent installed from a package or the
/// install script.
pub fn built_in(sys: &dyn Sys) -> Option<Map<String, Value>> {
    let text = [MARKER, OLD_MARKER]
        .iter()
        .find_map(|m| sys.read_string(Path::new(m)).ok().flatten())?;
    let mut m = Map::new();
    for l in text.lines() {
        let l = l.trim();
        if l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            let (k, v) = (k.trim(), v.trim());
            if !k.is_empty() && !v.is_empty() && k.len() <= 64 && v.len() <= 256 {
                m.insert(k.to_string(), Value::String(v.to_string()));
            }
        }
    }
    Some(m)
}

/// The `image` section, on Linux devices built from an image (marker or `/etc/buildinfo`).
pub fn collect(sys: &dyn Sys) -> Option<Value> {
    if sys.platform() != mdm_core::Platform::Linux {
        return None;
    }
    let marker = built_in(sys);
    let buildinfo = sys.read_string(Path::new("/etc/buildinfo")).ok().flatten();
    if marker.is_none() && buildinfo.is_none() {
        return None;
    }
    let mut out = Map::new();
    out.insert("agent_built_in".into(), json!(marker.is_some()));
    if let Some(m) = marker {
        for (k, v) in m {
            out.insert(k, v);
        }
    }
    if let Some(b) = buildinfo {
        let (config, layers) = parse_buildinfo(&b);
        for (k, v) in [("distro", "DISTRO"), ("distro_version", "DISTRO_VERSION")] {
            if let Some(x) = config.get(v) {
                out.insert(k.into(), x.clone());
            }
        }
        if !layers.is_empty() {
            out.insert("layers".into(), Value::Array(layers));
        }
    }
    // /etc/version (poky's base-files) holds the build timestamp, e.g. 20261201104512.
    if let Some(v) = sys.read_string(Path::new("/etc/version")).ok().flatten() {
        let v = v.trim();
        if !v.is_empty() && v.len() <= 64 {
            out.insert("build".into(), json!(v));
        }
    }
    if let Some(m) = sys
        .read(Path::new("/proc/device-tree/model"))
        .ok()
        .flatten()
    {
        let m = String::from_utf8_lossy(&m)
            .trim_end_matches('\0')
            .trim()
            .to_string();
        if !m.is_empty() {
            out.insert("board_model".into(), json!(m));
        }
    }
    if let Some(m) = sys.read_string(Path::new("/proc/mounts")).ok().flatten() {
        if let Some(ro) = root_read_only(&m) {
            out.insert("read_only_root".into(), json!(ro));
        }
    }
    if let Some(ota) = ota(sys) {
        out.insert("ota".into(), ota);
    }
    Some(Value::Object(out))
}

/// `/etc/buildinfo` as the `image-buildinfo` class writes it: `KEY = value` lines under
/// "Build Configuration", `layer = branch:revision [-- modified]` under "Layer Revisions".
pub fn parse_buildinfo(text: &str) -> (Map<String, Value>, Vec<Value>) {
    let (mut config, mut layers) = (Map::new(), vec![]);
    let mut in_layers = false;
    for l in text.lines() {
        let l = l.trim();
        if l.starts_with("Layer Revisions") {
            in_layers = true;
            continue;
        }
        if l.starts_with("Build Configuration") {
            in_layers = false;
            continue;
        }
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim().trim_matches('"'));
        if k.is_empty() || k.contains(' ') || k.len() > 64 || v.len() > 256 {
            continue;
        }
        if in_layers {
            let (rev, modified) = match v.split_once("--") {
                Some((r, m)) => (r.trim(), m.trim() == "modified"),
                None => (v, false),
            };
            let (branch, revision) = rev.split_once(':').unwrap_or(("", rev));
            layers.push(
                json!({"name": k, "branch": branch, "revision": revision, "modified": modified}),
            );
        } else {
            config.insert(k.to_string(), json!(v));
        }
    }
    (config, layers)
}

/// Whether `/` is mounted read-only (the last root entry wins, as with an overlay on top).
pub fn root_read_only(mounts: &str) -> Option<bool> {
    let mut ro = None;
    for l in mounts.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 4 && f[1] == "/" {
            ro = Some(f[3].split(',').any(|o| o == "ro"));
        }
    }
    ro
}

/// The OTA updater and what it reports: RAUC slots, Mender's artifact, SWUpdate's versions.
fn ota(sys: &dyn Sys) -> Option<Value> {
    if let Ok(o) = sys.run("rauc", &["status", "--output-format=json"]) {
        if o.ok() {
            if let Ok(v) = serde_json::from_str::<Value>(&o.stdout) {
                return Some(rauc(&v));
            }
        }
    }
    if let Some(a) = sys
        .read_string(Path::new("/etc/mender/artifact_info"))
        .ok()
        .flatten()
    {
        let name = a
            .lines()
            .find_map(|l| l.trim().strip_prefix("artifact_name="))
            .map(str::trim);
        return Some(json!({"tool": "mender", "artifact_name": name}));
    }
    if sys.exists(Path::new("/usr/bin/swupdate")) {
        // /etc/sw-versions: "name version" per line, what SWUpdate compares bundles against.
        let versions: Vec<Value> = sys
            .read_string(Path::new("/etc/sw-versions"))
            .ok()
            .flatten()
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let mut f = l.split_whitespace();
                Some(json!({"name": f.next()?, "version": f.next()?}))
            })
            .take(64)
            .collect();
        return Some(json!({"tool": "swupdate", "versions": versions}));
    }
    None
}

/// `rauc status --output-format=json`, reduced to what an admin needs.
pub fn rauc(v: &Value) -> Value {
    let slots: Vec<Value> = v["slots"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_object)
                .flat_map(|o| o.iter())
                .map(|(name, s)| {
                    json!({
                        "name": name,
                        "class": s["class"],
                        "bootname": s["bootname"],
                        "state": s["state"],
                        "boot_status": s["boot_status"],
                        "bundle_version": s["slot_status"]["bundle"]["version"],
                        "installed_at": s["slot_status"]["installed"]["timestamp"],
                    })
                })
                .take(32)
                .collect()
        })
        .unwrap_or_default();
    json!({
        "tool": "rauc",
        "compatible": v["compatible"],
        "variant": v["variant"],
        "booted": v["booted"],
        "boot_primary": v["boot_primary"],
        "slots": slots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::Platform;

    const BUILDINFO: &str = "-----------------------
Build Configuration:  |
-----------------------
DISTRO = poky
DISTRO_VERSION = 5.0.5
-----------------------
Layer Revisions:      |
-----------------------
meta              = scarthgap:ab12cd34 -- modified
meta-poky         = scarthgap:ab12cd34
meta-mydm         = feature/yocto:99ff
";

    #[test]
    fn buildinfo_config_and_layers() {
        let (c, l) = parse_buildinfo(BUILDINFO);
        assert_eq!(c["DISTRO"], "poky");
        assert_eq!(c["DISTRO_VERSION"], "5.0.5");
        assert_eq!(l.len(), 3);
        assert_eq!(
            l[0],
            json!({"name": "meta", "branch": "scarthgap", "revision": "ab12cd34", "modified": true})
        );
        assert_eq!(l[2]["branch"], "feature/yocto");
        assert_eq!(l[2]["modified"], false);
    }

    #[test]
    fn read_only_root_from_mounts() {
        assert_eq!(
            root_read_only("/dev/root / ext4 ro,relatime 0 0\nproc /proc proc rw 0 0\n"),
            Some(true)
        );
        assert_eq!(
            root_read_only("/dev/vda / ext4 rw,relatime 0 0\n"),
            Some(false)
        );
        assert_eq!(root_read_only("proc /proc proc rw 0 0\n"), None);
    }

    #[test]
    fn rauc_status_is_reduced() {
        let v: Value = serde_json::from_str(r#"{"compatible":"acme-board","variant":"","booted":"A","boot_primary":"rootfs.0",
            "slots":[{"rootfs.0":{"class":"rootfs","device":"/dev/mmcblk0p2","bootname":"A","state":"booted","boot_status":"good",
              "slot_status":{"bundle":{"compatible":"acme-board","version":"2026.11"},"installed":{"timestamp":"2026-11-30T10:00:00Z"}}}},
              {"rootfs.1":{"class":"rootfs","bootname":"B","state":"inactive","boot_status":"good"}}]}"#).unwrap();
        let r = rauc(&v);
        assert_eq!(r["tool"], "rauc");
        assert_eq!(r["booted"], "A");
        assert_eq!(r["slots"][0]["name"], "rootfs.0");
        assert_eq!(r["slots"][0]["bundle_version"], "2026.11");
        assert_eq!(r["slots"][1]["state"], "inactive");
        assert!(r["slots"][0].get("device").is_none());
    }

    #[test]
    fn images_built_before_the_rename_still_count() {
        let img = FakeSys::new(Platform::Linux);
        img.put(OLD_MARKER, "build_system=yocto");
        assert_eq!(built_in(&img).unwrap()["build_system"], "yocto");
    }

    #[test]
    fn section_only_on_image_builds() {
        let plain = FakeSys::new(Platform::Linux);
        assert!(collect(&plain).is_none());
        assert!(built_in(&plain).is_none());

        let img = FakeSys::new(Platform::Linux);
        img.put(
            MARKER,
            "# meta-mydm\nbuild_system=yocto\nmachine=qemux86-64\nbad\n",
        );
        img.put("/etc/buildinfo", BUILDINFO);
        img.put("/etc/version", "20261201104512\n");
        img.put("/proc/mounts", "/dev/root / ext4 ro,relatime 0 0\n");
        let s = collect(&img).unwrap();
        assert_eq!(s["agent_built_in"], true);
        assert_eq!(s["build_system"], "yocto");
        assert_eq!(s["machine"], "qemux86-64");
        assert_eq!(s["distro_version"], "5.0.5");
        assert_eq!(s["build"], "20261201104512");
        assert_eq!(s["read_only_root"], true);
        assert_eq!(s["layers"][1]["name"], "meta-poky");
        // Normalises like any object section on the server.
        mdm_core::inventory::normalize_section(SECTION, &s).unwrap();

        let win = FakeSys::new(Platform::Windows);
        win.put(MARKER, "build_system=yocto\n");
        assert!(collect(&win).is_none());
    }
}
