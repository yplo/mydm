// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The App Store and the MyDM window as an app of the desktop itself (docs/design/
//! native-linux-apps.md): `mydm-agent-gnome`, `mydm-agent-kde` and `mydm-agent-xfce`, each for the
//! desktops found on this machine.
//!
//! They come from the same signed release as the running agent, but never with its update: they need
//! libraries of the desktop (libadwaita, Kirigami), so the distribution's package manager installs
//! them and may refuse, and that must not hold up or roll back an agent update. The tray shows the
//! same windows as a page until the app is there, and wherever it can't be installed.
//!
//! Only where the desktop add-on is installed (`install.sh --desktop no` therefore also declines
//! these). Nothing already installed is ever removed to make room.

use crate::net::{Client, AGENT_VERSION};
use crate::state::State;
use crate::sys::Sys;
use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use mdm_core::release::{AgentRelease, ReleasePackage};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// How often one version is tried on a machine, and how long to wait in between: a package manager
/// that was busy or offline gets another chance, one without the libraries isn't asked for ever.
const TRIES: u32 = 3;
const AGAIN_AFTER_HOURS: i64 = 24;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Try {
    pub version: String,
    pub count: u32,
    pub at: DateTime<Utc>,
}

/// A desktop's name in package names and keys, and how its session files are called.
const DESKTOPS: [(&str, &[&str]); 3] = [
    ("gnome", &["gnome", "ubuntu"]),
    ("kde", &["plasma"]),
    ("xfce", &["xfce", "xubuntu"]),
];

/// The desktops people can sign in to here.
fn desktops(sys: &dyn Sys) -> Vec<&'static str> {
    let sessions: Vec<String> = ["/usr/share/wayland-sessions", "/usr/share/xsessions"]
        .iter()
        .flat_map(|d| sys.list_dir(Path::new(d)).unwrap_or_default())
        .collect();
    DESKTOPS
        .iter()
        .filter(|(_, names)| {
            sessions.iter().any(|s| {
                let stem = s.strip_suffix(".desktop").unwrap_or_default();
                names.iter().any(|n| {
                    // `gnome`, `gnome-xorg`, `plasmax11`; not `ubuntubudgie`.
                    stem == *n
                        || stem.starts_with(&format!("{n}-"))
                        || (*n == "plasma" && stem.starts_with(n))
                })
            })
        })
        .map(|(d, _)| *d)
        .collect()
}

/// The installed version of a package, as the package manager says it.
fn installed(sys: &dyn Sys, kind: &str, name: &str) -> Option<String> {
    let o = match kind {
        "deb" if crate::update::deb_installed(sys, name) => {
            sys.run("dpkg-query", &["-W", "-f=${Version}", name])
        }
        "rpm" | "suse" => sys.run("rpm", &["-q", "--qf", "%{VERSION}", name]),
        _ => return None,
    };
    o.ok()
        .filter(|o| o.ok())
        .map(|o| o.stdout.trim().to_string())
}

/// What to install now: the apps of this machine's desktops that aren't here at `r`'s version.
fn missing<'a>(
    sys: &dyn Sys,
    r: &'a AgentRelease,
    tried: &std::collections::BTreeMap<String, Try>,
    flavour: &str,
    now: DateTime<Utc>,
) -> Vec<(String, &'a ReleasePackage)> {
    let kind = flavour.split('-').next().unwrap_or_default();
    desktops(sys)
        .into_iter()
        .filter_map(|d| Some((format!("mydm-agent-{d}"), r.desktop_app(flavour, d)?)))
        .filter(|(name, _)| {
            let wait = tried.get(name).is_some_and(|t| {
                t.version == r.version
                    && (t.count >= TRIES || (now - t.at).num_hours() < AGAIN_AFTER_HOURS)
            });
            !wait && installed(sys, kind, name).as_deref() != Some(&r.version)
        })
        .collect()
}

/// Hourly, from the release check: `r` is the verified release this agent came from.
pub async fn check(
    client: &Client,
    st: &mut State,
    sys: &dyn Sys,
    state_dir: &Path,
    r: &AgentRelease,
    now: DateTime<Utc>,
    gate: &crate::schedule::Gate,
) -> Result<Option<String>> {
    let flavour = crate::update::flavour(sys);
    if !crate::update::wants_desktop_addon(sys, &flavour) {
        return Ok(None);
    }
    let wanted = missing(sys, r, &st.update.apps, &flavour, now);
    if wanted.is_empty() || running(sys) {
        return Ok(None);
    }
    let d = gate.check(mdm_core::update_schedule::Kind::Agent, &r.version, false);
    if !d.goes() {
        return Ok(None);
    }
    let dir = crate::update::dir(state_dir);
    let mut files = Vec::new();
    for (name, p) in &wanted {
        let count = match st.update.apps.get(name) {
            Some(t) if t.version == r.version => t.count + 1,
            _ => 1,
        };
        // Written down first: a download that fails counts too.
        st.update.apps.insert(
            name.clone(),
            Try {
                version: r.version.clone(),
                count,
                at: now,
            },
        );
        files.push(crate::update::fetch(client, &dir, name, p, &r.version).await?);
    }
    let run = dir.join("desktop-app.sh");
    let script = script(&files, flavour.starts_with("suse"), &dir);
    sys.write(&run, script.as_bytes(), 0o700)?;
    let o = sys.run(
        "systemd-run",
        &[
            "--no-block",
            "--collect",
            &format!("--unit={UNIT}"),
            "sh",
            &run.to_string_lossy(),
        ],
    )?;
    if !o.ok() {
        bail!("systemd-run: {}", o.text());
    }
    let names: Vec<&str> = wanted.iter().map(|(n, _)| n.as_str()).collect();
    Ok(Some(format!(
        "installing {} {AGENT_VERSION}",
        names.join(", ")
    )))
}

const UNIT: &str = "mydm-desktop-app";

/// Whether an earlier round's installation is still going: its script must not be replaced.
fn running(sys: &dyn Sys) -> bool {
    sys.run("systemctl", &["is-active", UNIT])
        .is_ok_and(|o| matches!(o.stdout.trim(), "active" | "activating"))
}

/// With the distribution's package manager, which brings the libraries the apps need. One after
/// the other, so that a refused one doesn't hold up the next; a refusal is only logged. The
/// packages' hashes were checked against the signed release.
fn script(pkgs: &[std::path::PathBuf], zypper: bool, dir: &Path) -> String {
    let mut s = format!(
        r#"#!/bin/sh
# Written by the MyDM agent: the App Store and status window for the desktops here.
export DEBIAN_FRONTEND=noninteractive
out={out}
log={log}
said() {{ echo "$(date -u +%FT%TZ) $1: $2" >> "$log"; }}
"#,
        out = crate::update::sq(&dir.join("desktop-app.log")),
        log = crate::update::sq(&dir.join("update.log")),
    );
    for pkg in pkgs {
        let p = crate::update::sq(pkg);
        let install = match pkg.extension().and_then(|e| e.to_str()) {
            Some("deb") => format!(
                "apt-get install -y --no-remove --no-install-recommends -o DPkg::Lock::Timeout=600 {p}"
            ),
            _ if zypper => {
                format!("zypper --non-interactive install --no-recommends --allow-unsigned-rpm {p}")
            }
            _ => format!("dnf install -y --setopt=install_weak_deps=False {p}"),
        };
        let name = crate::update::sq(Path::new(pkg.file_name().unwrap_or_default()));
        s += &format!(
            r#"if {install} >"$out" 2>&1; then said {name} installed
else said {name} "not installed: $(tail -n 3 "$out" | tr '\n' ' ')"; fi
rm -f {p}
"#
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::Platform;

    fn release(flavours: &[&str]) -> AgentRelease {
        AgentRelease {
            format: mdm_core::release::RELEASE_FORMAT.into(),
            tenant_id: uuid::Uuid::nil(),
            version: "26.12.27".into(),
            issued_at: Utc::now(),
            expires_at: Utc::now(),
            packages: flavours
                .iter()
                .map(|f| ReleasePackage {
                    flavour: f.to_string(),
                    sha256: "a".repeat(64),
                    size: 1,
                    os: vec![],
                })
                .collect(),
            notes: None,
        }
    }

    #[test]
    fn finds_the_desktops() {
        let sys = FakeSys::new(Platform::Linux);
        assert!(desktops(&sys).is_empty());
        sys.put("/usr/share/wayland-sessions/ubuntu.desktop", "x");
        assert_eq!(desktops(&sys), ["gnome"]);
        sys.put("/usr/share/xsessions/plasmax11.desktop", "x");
        sys.put("/usr/share/xsessions/xfce.desktop", "x");
        assert_eq!(desktops(&sys), ["gnome", "kde", "xfce"]);
        let other = FakeSys::new(Platform::Linux);
        other.put("/usr/share/xsessions/cinnamon.desktop", "x");
        other.put("/usr/share/xsessions/ubuntubudgie.desktop", "x");
        assert!(desktops(&other).is_empty());
    }

    #[test]
    fn installs_what_is_missing_and_gives_up_in_time() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/share/wayland-sessions/gnome.desktop", "x");
        sys.answer("dpkg-query", 1, "");
        let r = release(&["deb-x86_64", "deb-desktop-gnome_x86_64"]);
        let mut tried = std::collections::BTreeMap::new();
        let now = Utc::now();
        let hours = |h| now + chrono::Duration::hours(h);
        let ask = |tried: &_, at| {
            let m = missing(&sys, &r, tried, "deb-x86_64", at);
            m.first().map(|n| n.0.clone())
        };
        assert_eq!(ask(&tried, now).as_deref(), Some("mydm-agent-gnome"));
        let mut t = Try {
            version: r.version.clone(),
            count: 1,
            at: now,
        };
        tried.insert("mydm-agent-gnome".into(), t.clone());
        assert_eq!(ask(&tried, hours(1)), None);
        assert!(ask(&tried, hours(25)).is_some());
        t.count = TRIES;
        tried.insert("mydm-agent-gnome".into(), t.clone());
        assert_eq!(ask(&tried, hours(1000)), None);
        // A newer version starts over.
        t.version = "26.12.1".into();
        tried.insert("mydm-agent-gnome".into(), t);
        assert!(ask(&tried, now).is_some());
        // A release without the app, and an architecture it isn't built for.
        let old = release(&["deb-x86_64", "deb-desktop-x86_64"]);
        assert!(missing(&sys, &old, &Default::default(), "deb-x86_64", now).is_empty());
        assert!(missing(&sys, &r, &Default::default(), "deb-i686", now).is_empty());
        // Two desktops: both at once.
        sys.put("/usr/share/xsessions/xfce.desktop", "x");
        let two = release(&["deb-desktop-gnome_x86_64", "deb-desktop-xfce_x86_64"]);
        let all = missing(&sys, &two, &Default::default(), "deb-x86_64", now);
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn leaves_the_right_version_alone() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/share/xsessions/xfce.desktop", "x");
        let r = release(&["rpm-desktop-xfce_x86_64"]);
        sys.answer("rpm", 0, "26.12.26");
        let ask = |s: &FakeSys| {
            !missing(s, &r, &Default::default(), "suse-x86_64", Utc::now()).is_empty()
        };
        assert!(ask(&sys));
        sys.answer("rpm", 0, "26.12.27");
        assert!(!ask(&sys));
    }

    #[test]
    fn the_package_manager_brings_the_libraries_and_removes_nothing() {
        let s = |f: &str, z: bool| script(&[f.into()], z, Path::new("/s"));
        assert!(s("/s/a.deb", false).contains("apt-get install -y --no-remove"));
        assert!(s("/s/a.rpm", false).contains("dnf install -y"));
        assert!(s("/s/a.suse", true).contains("zypper --non-interactive install"));
        assert!(s("/s/it's.deb", false).contains(r"'/s/it'\''s.deb'"));
    }
}
