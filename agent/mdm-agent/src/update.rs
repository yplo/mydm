// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed self-update with rollback (README phase 5; docs/contracts/v1.md §14).
//!
//! At most once an hour the agent fetches `GET /device/v1/agent-release`. It acts only on an
//! `agent_release@1` that verifies with a key of role `release` from its key manifest, is for its
//! tenant, unexpired, newer than itself, not a version that already failed here, and lists a
//! package for its flavour (`msi-x86_64`, `deb-x86_64`, `rpm-x86_64`, `static-x86_64`, …).
//! It downloads that package from `/mdm/agent/{sha256}`, checks the hash and hands over to an
//! update script that runs outside the agent's service (a transient systemd unit or a one-shot
//! SYSTEM scheduled task): the script keeps a copy of the current binary, installs the package,
//! then waits up to 10 minutes for the new agent to finish a sync round (`update-health`, written
//! after every successful round). If it doesn't, the script puts the old binary back, restarts the
//! service and records `rolled-back`; the agent then remembers the version as failed and reports it.

use crate::net::{Client, AGENT_VERSION};
use crate::state::State;
use crate::sys::Sys;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use mdm_core::envelope::Envelope;
use mdm_core::release::{self, AgentRelease};
use mdm_core::updates;
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Seconds between release checks.
pub const CHECK_EVERY_SECS: i64 = 3600;
/// How long the new agent has to complete a sync round before the script rolls back.
pub const HEALTH_WAIT_SECS: u64 = 600;
const TASK: &str = "MyDM Agent update";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UpdateState {
    #[serde(default)]
    pub checked_at: Option<DateTime<Utc>>,
    /// The update handed to the script and not yet confirmed.
    #[serde(default)]
    pub pending: Option<Pending>,
    /// Versions that were rolled back here: never tried again.
    #[serde(default)]
    pub failed: Vec<String>,
    /// The desktops' own apps handed to the package manager (`crate::desktop_app`), by package.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub apps: std::collections::BTreeMap<String, crate::desktop_app::Try>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Pending {
    pub from: String,
    pub to: String,
    pub started_at: DateTime<Utc>,
}

pub fn dir(state_dir: &Path) -> PathBuf {
    state_dir.join("update")
}

/// At the start of a round: when another agent version completed the last one (an update, a
/// rollback, a package installed by hand), everything this version may see or do differently is
/// done in this round instead of hours later: the whole policy is asked for again (the older
/// agent ignored what it didn't know, and the server answers an unchanged state with `304`), the
/// inventory with the version, capabilities and setting types goes out, discovery is read and
/// compliance profiles are tested. Stays due until a round completes.
pub fn new_version(st: &mut State, version: &str) -> bool {
    if st.round_version.as_deref() == Some(version) {
        return false;
    }
    st.etag = None;
    st.inventory_at = None;
    st.discovery_at = None;
    // The older agent stored the key manifest without the roles it didn't know: read it again.
    st.manifest_again = st.trust.has_unknown_roles();
    crate::compliance_profile::force(&mut st.applied, None);
    true
}

/// After a successful round: tell a waiting update script that this version works.
pub fn mark_healthy(state_dir: &Path) {
    let _ = crate::state::write_private(
        &state_dir.join("update-health"),
        format!("{AGENT_VERSION} {}\n", Utc::now().timestamp()).as_bytes(),
    );
}

/// The package flavour this agent was installed from.
pub fn flavour(sys: &dyn Sys) -> String {
    let arch = package_arch(std::env::consts::ARCH);
    let kind = match sys.platform() {
        // The Windows 7, 8 and 8.1 build (`*-win7-windows-msvc`) takes only its own packages:
        // the normal build needs Windows 10 and wouldn't start there.
        Platform::Windows if cfg!(target_vendor = "win7") => "msi-win7_",
        Platform::Windows => "msi-",
        // The FreeBSD agent comes only as a pkg package (the install script uses pkg add).
        Platform::Freebsd => "pkg",
        // Part of a device image (Yocto): it changes only with the image; no release lists
        // this flavour, and `check` doesn't ask.
        _ if crate::image::built_in(sys).is_some() => "image",
        _ if crate::names::PACKAGES.iter().any(|p| deb_installed(sys, p)) => "deb",
        _ if crate::names::PACKAGES.iter().any(|p| rpm_installed(sys, p)) => {
            if sys.exists(Path::new("/etc/SUSE-brand")) {
                "suse"
            } else {
                "rpm"
            }
        }
        _ => "static",
    };
    match kind {
        "msi-" | "msi-win7_" => format!("{kind}{arch}"),
        _ => format!("{kind}-{arch}"),
    }
}

/// Whether a Debian package is installed (`dpkg-query` status).
pub fn deb_installed(sys: &dyn Sys, name: &str) -> bool {
    sys.run("dpkg-query", &["-W", "-f=${Package} ${Status}", name])
        .is_ok_and(|o| {
            o.ok() && o.stdout.starts_with(&format!("{name} ")) && o.stdout.contains(" installed")
        })
}

/// Whether an rpm package is installed (`rpm -q` fails for one that is not).
fn rpm_installed(sys: &dyn Sys, name: &str) -> bool {
    sys.run("rpm", &["-q", name]).is_ok_and(|o| o.ok())
}

/// Whether an update must also install the Linux desktop add-on (`mydm-agent-desktop`, before
/// the rename `mdm-agent-desktop`: tray, status window): when it is installed, or when the tray
/// is there without it (packages before the split carried the tray inside the agent package;
/// updating only the agent would remove it).
pub fn wants_desktop_addon(sys: &dyn Sys, flavour: &str) -> bool {
    let tray = || {
        crate::names::TRAY_BINS
            .iter()
            .any(|t| sys.exists(Path::new(t)))
    };
    match flavour.split('-').next() {
        Some("deb") => {
            crate::names::DESKTOP_PACKAGES
                .iter()
                .any(|p| deb_installed(sys, p))
                || tray()
        }
        Some("rpm" | "suse") => {
            crate::names::DESKTOP_PACKAGES
                .iter()
                .any(|p| rpm_installed(sys, p))
                || tray()
        }
        _ => false,
    }
}

/// A machine with a desktop and no tray yet: installed headless before the desktop was, or by hand
/// (owner, 15 Dec 2026: the tray by default on every desktop). `--desktop no` is remembered.
pub fn lacks_desktop_addon(sys: &dyn Sys, state_dir: &Path) -> bool {
    crate::tray_start::has_desktop(sys)
        && !sys.path_exists(&state_dir.join(crate::tray_start::NO_DESKTOP))
}

/// The architecture as package keys name it (`mdm_core::install::is_package_key`): Rust calls
/// 32-bit x86 `x86`, the packages and the install scripts `i686`.
pub fn package_arch(rust_arch: &str) -> &str {
    match rust_arch {
        "x86" => "i686",
        other => other,
    }
}

/// Settle a pending update from the script's result. Returns a problem to report, if any.
pub fn settle(st: &mut State, state_dir: &Path, now: DateTime<Utc>) -> Option<String> {
    let p = st.update.pending.clone()?;
    let result = std::fs::read_to_string(dir(state_dir).join("result")).unwrap_or_default();
    if AGENT_VERSION == p.to {
        st.update.pending = None;
        let _ = std::fs::remove_file(dir(state_dir).join("result"));
        tracing::info!(from = %p.from, to = %p.to, "agent updated");
        return None;
    }
    if result.trim() == format!("rolled-back {}", p.to) {
        st.update.pending = None;
        st.update.failed.push(p.to.clone());
        let _ = std::fs::remove_file(dir(state_dir).join("result"));
        return Some(format!(
            "update to {} rolled back: the new agent did not complete a sync within {} minutes",
            p.to,
            HEALTH_WAIT_SECS / 60
        ));
    }
    // Still running (or the script died): give up waiting after twice the health window.
    if (now - p.started_at).num_seconds() > 2 * HEALTH_WAIT_SECS as i64 + 300 {
        st.update.pending = None;
        st.update.failed.push(p.to.clone());
        return Some(format!("update to {} did not finish; not retried", p.to));
    }
    None
}

/// Check for a release and start the update when one applies. Returns what happened, if anything.
pub async fn check(
    client: &Client,
    st: &mut State,
    sys: &dyn Sys,
    state_dir: &Path,
    now: DateTime<Utc>,
    gate: &crate::schedule::Gate,
) -> Result<Option<String>> {
    if st.update.pending.is_some()
        || st
            .update
            .checked_at
            .is_some_and(|t| (now - t).num_seconds() < CHECK_EVERY_SECS)
    {
        return Ok(None);
    }
    st.update.checked_at = Some(now);
    if crate::image::built_in(sys).is_some() {
        // Built into the device image: updated by the image's OTA, never by itself.
        return Ok(None);
    }
    let resp = client
        .get("/device/v1/agent-release?publisher=1", None)
        .await?;
    if resp.status == reqwest::StatusCode::NO_CONTENT
        || resp.status == reqwest::StatusCode::NOT_FOUND
    {
        return Ok(None);
    }
    #[derive(Deserialize)]
    struct Body {
        #[serde(default)]
        envelope: Option<Envelope>,
        #[serde(default)]
        envelopes: Vec<Envelope>,
        #[serde(default)]
        publisher: Option<updates::PublisherOffer>,
    }
    let b: Body = resp.ok()?.json()?;
    let signed = if b.envelopes.is_empty() {
        b.envelope.into_iter().collect()
    } else {
        b.envelopes
    };
    let (flavour, os) = (flavour(sys), os_identity());
    let (candidates, refused) =
        verified(&st.trust, st.tenant_id, &signed, b.publisher.as_ref(), now);
    // Newest first: the first verified release with a package for this flavour and OS.
    let chosen = candidates
        .iter()
        .find_map(|r| wanted(r, &st.update.failed, &flavour, &os).map(|p| (r.clone(), p.clone())));
    // The release this agent came from also lists the desktops' own apps.
    let mine = candidates
        .iter()
        .find(|r| r.version == AGENT_VERSION)
        .cloned();
    let Some((r, pkg)) = chosen else {
        if let Some(e) = refused {
            tracing::warn!(error = %e, "an agent release was refused");
        }
        if let Some(r) = mine {
            return crate::desktop_app::check(client, st, sys, state_dir, &r, now, gate).await;
        }
        return Ok(None);
    };
    // Business hours and activity (`mdm.update_schedule@1`): asked again at the next check.
    let d = gate.check(
        mdm_core::update_schedule::Kind::Agent,
        &r.version.to_string(),
        false,
    );
    if !d.goes() {
        return Ok(d
            .detail()
            .map(|h| format!("agent update to {}: {h}", r.version)));
    }
    // Install plans (contract §38): the server may hold this version back (a halted rollout).
    let item = mdm_core::install_plan::PlanItem {
        kind: mdm_core::install_plan::Kind::Agent,
        id: pkg.flavour.clone(),
        version: Some(r.version.to_string()),
        sha256: Some(pkg.sha256.clone()),
        size: Some(pkg.size),
    };
    let merged = crate::agent::held_merged(st, sys.platform());
    if let Some(why) = crate::install_plan::ask_one(client, st, &merged, item).await {
        // Asked again at the next check.
        return Ok(Some(format!("agent update to {}: {why}", r.version)));
    }
    // Agent and desktop add-on go together, in one package transaction.
    let mut wanted_pkgs = vec![(crate::names::PACKAGE, pkg.clone())];
    let required = wants_desktop_addon(sys, &pkg.flavour);
    let addon = r.desktop_addon(&pkg.flavour);
    if required || (addon.is_some() && lacks_desktop_addon(sys, state_dir)) {
        let Some(addon) = addon else {
            tracing::warn!(
                version = %r.version,
                "the release has no desktop add-on for {}; not updating (the tray would be lost)",
                pkg.flavour
            );
            return Ok(None);
        };
        wanted_pkgs.push((crate::names::DESKTOP_PACKAGE, addon.clone()));
    }
    let d = dir(state_dir);
    let mut files = Vec::new();
    for (name, p) in &wanted_pkgs {
        files.push(fetch(client, &d, name, p, &r.version).await?);
    }
    let _ = std::fs::remove_file(d.join("result"));
    // The script closes the trays: they stay closed until it is done.
    crate::tray_watch::hold(true);
    if let Err(e) = start(sys, state_dir, &files, &pkg.flavour, &r.version) {
        crate::tray_watch::hold(false);
        return Err(e);
    }
    st.update.pending = Some(Pending {
        from: AGENT_VERSION.into(),
        to: r.version.clone(),
        started_at: now,
    });
    Ok(Some(format!(
        "updating the agent {AGENT_VERSION} -> {}",
        r.version
    )))
}

/// Every release of the answer that this device may trust, newest first: those signed with a
/// release key, and the versions named for it from an index signed by a publisher key of its key
/// manifest (contract §14.1). Also the last reason one was refused.
fn verified(
    trust: &mdm_core::envelope::TrustStore,
    tenant_id: uuid::Uuid,
    signed: &[Envelope],
    publisher: Option<&updates::PublisherOffer>,
    now: DateTime<Utc>,
) -> (Vec<AgentRelease>, Option<String>) {
    let mut refused = None;
    let mut out = vec![];
    for env in signed {
        match release::open(trust, env, tenant_id, now) {
            Ok(r) => out.push(r),
            Err(e) => refused = Some(e.to_string()),
        }
    }
    if let Some(p) = publisher {
        // The manifest's publisher key first, else MyDM's key built into this agent: the server
        // offers these versions only while the Owner has automatic releases on.
        let opened = match updates::open_index_trusted(trust, p.index.as_bytes(), &p.signature, now)
        {
            Err(updates::IndexError::NotTrusted) => {
                updates::open_index_builtin(trust, p.index.as_bytes(), &p.signature, now)
            }
            other => other,
        };
        match opened {
            Ok((idx, _)) => out.extend(
                p.versions
                    .iter()
                    .filter_map(|v| updates::index_release(&idx, v, tenant_id)),
            ),
            Err(e) => refused = Some(e.to_string()),
        }
    }
    // Stable: of one version, the signed release comes first.
    out.sort_by_key(|r| std::cmp::Reverse(release::parse_version(&r.version)));
    (out, refused)
}

/// Download a package of a signed release into `d`, checked against its hash and size there.
pub async fn fetch(
    client: &Client,
    d: &Path,
    name: &str,
    p: &release::ReleasePackage,
    version: &str,
) -> Result<PathBuf> {
    let bytes = client
        .get(&format!("/mdm/agent/{}", p.sha256), None)
        .await?
        .ok()?
        .body;
    if hex::encode(Sha256::digest(&bytes)) != p.sha256 || bytes.len() as u64 != p.size {
        bail!(
            "downloaded package {} for {version} does not match the signed release",
            p.flavour
        );
    }
    let ext = p.flavour.split('-').next().unwrap_or("bin");
    let file = d.join(format!("{name}-{version}.{ext}"));
    crate::state::write_private(&file, &bytes)?;
    Ok(file)
}

/// The package to install, if this release applies: newer than this agent, not failed here, with
/// a package for this flavour that supports this OS (`os` = id and version, contract §14).
pub fn wanted<'a>(
    r: &'a AgentRelease,
    failed: &[String],
    flavour: &str,
    os: &(String, String),
) -> Option<&'a release::ReleasePackage> {
    if !release::is_newer(&r.version, AGENT_VERSION) || failed.contains(&r.version) {
        return None;
    }
    r.package(flavour).filter(|p| p.supports(&os.0, &os.1))
}

/// This device's OS as release requirements name it (same rule as the server's): `windows` and
/// the build number, or the os-release `ID` and `VERSION_ID`.
pub fn os_identity() -> (String, String) {
    use sysinfo::System;
    let id = System::distribution_id().to_ascii_lowercase();
    let version = if cfg!(windows) {
        System::kernel_version()
    } else {
        System::os_version()
    }
    .unwrap_or_default();
    (if cfg!(windows) { "windows".into() } else { id }, version)
}

/// `pkgs`: the agent package first, then the desktop add-on when there is one (Linux only).
fn start(
    sys: &dyn Sys,
    state_dir: &Path,
    pkgs: &[PathBuf],
    flavour: &str,
    version: &str,
) -> Result<()> {
    let pkg = pkgs.first().context("no package to install")?;
    let d = dir(state_dir);
    let health = state_dir.join("update-health");
    match sys.platform() {
        Platform::Windows => {
            let exe = std::env::current_exe()?;
            let script = windows_script(&exe, pkg, &d, &health, version);
            let file = d.join("update.ps1");
            sys.write(&file, script.as_bytes(), 0o600)?;
            let tr = format!(
                "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\"",
                file.display()
            );
            for args in [
                vec![
                    "/Create", "/TN", TASK, "/RU", "SYSTEM", "/SC", "ONCE", "/ST", "00:00", "/TR",
                    &tr, "/F",
                ],
                vec!["/Run", "/TN", TASK],
            ] {
                let o = sys.run("schtasks.exe", &args)?;
                if !o.ok() {
                    bail!("schtasks {}: {}", args[0], o.text());
                }
            }
        }
        p => {
            let kind = flavour.split('-').next().unwrap_or("static");
            // A static install is replaced in place.
            let bin = match kind {
                "pkg" => crate::names::FREEBSD_BIN,
                "static" => crate::names::STATIC_BIN,
                _ => crate::names::BIN,
            };
            let paths: Vec<&Path> = pkgs.iter().map(|p| p.as_path()).collect();
            let script = linux_script(kind, bin, &paths, &d, &health, version);
            let file = d.join("update.sh");
            sys.write(&file, script.as_bytes(), 0o700)?;
            let f = file.to_string_lossy().into_owned();
            if p == Platform::Freebsd {
                // daemon(8) detaches the script from the service it is about to restart.
                let o = sys.run("daemon", &["-f", "sh", &f])?;
                if !o.ok() {
                    bail!("daemon: {}", o.text());
                }
                return Ok(());
            }
            let o = sys.run(
                "systemd-run",
                &[
                    "--no-block",
                    "--collect",
                    "--unit=mydm-agent-update",
                    "sh",
                    &f,
                ],
            )?;
            if !o.ok() {
                bail!("systemd-run: {}", o.text());
            }
        }
    }
    Ok(())
}

/// Single-quote a path for sh.
pub fn sq(p: &Path) -> String {
    format!("'{}'", p.to_string_lossy().replace('\'', "'\\''"))
}

pub fn linux_script(
    kind: &str,
    bin: &str,
    pkgs: &[&Path],
    d: &Path,
    health: &Path,
    version: &str,
) -> String {
    let all = pkgs.iter().map(|p| sq(p)).collect::<Vec<_>>().join(" ");
    let install = match kind {
        "deb" => format!("dpkg -i {all}"),
        "rpm" | "suse" => format!("rpm -U --replacepkgs {all}"),
        "pkg" => format!("pkg add -f {all}"),
        _ => format!(
            "install -m 0755 {p} {bin}.new && mv -f {bin}.new {bin}",
            p = pkgs.first().map(|p| sq(p)).unwrap_or_default()
        ),
    };
    format!(
        r#"#!/bin/sh
# Written by the MyDM agent: install {version}, keep it only if it completes a sync round.
set -u
d={d}; health={health}; bin={bin}; new={version}
rm -f "$d/update.sh"
log() {{ echo "$(date -u +%FT%TZ) $*" >> "$d/update.log"; }}
cp -p "$bin" "$d/rollback-bin" || {{ log "cannot copy $bin"; exit 1; }}
start=$(date +%s)
sleep 5
ok=0
for i in $(seq 1 60); do {install} && ok=1 && break; log "install failed (package database busy?), retrying"; sleep 30; done
[ "$ok" = 1 ] || {{ log "install of $new failed"; echo "rolled-back $new" > "$d/result"; exit 1; }}
restart() {{ {restart}; }}
restart
log "installed $new; waiting for a sync"
for i in $(seq 1 {checks}); do
  sleep 10
  if [ -f "$health" ]; then
    set -- $(cat "$health")
    if [ "${{1:-}}" = "$new" ] && [ "${{2:-0}}" -ge "$start" ]; then log "$new is healthy"; echo "ok $new" > "$d/result"; exit 0; fi
  fi
done
log "$new did not sync: rolling back"
cp -p "$d/rollback-bin" "$bin.rollback" && mv -f "$bin.rollback" "$bin"
restart
echo "rolled-back $new" > "$d/result"
exit 1
"#,
        d = sq(d),
        health = sq(health),
        checks = HEALTH_WAIT_SECS / 10,
        restart = if kind == "pkg" {
            "service mydm_agent restart"
        } else {
            "systemctl restart mydm-agent.service 2>/dev/null || systemctl restart mdm-agent.service"
        },
    )
}

pub fn windows_script(exe: &Path, pkg: &Path, d: &Path, health: &Path, version: &str) -> String {
    let q = |p: &Path| format!("'{}'", p.to_string_lossy().replace('\'', "''"));
    format!(
        r#"# Written by the MyDM agent: install {version}, keep it only if it completes a sync round.
$d = {d}; $health = {health}; $exe = {exe}; $pkg = {pkg}; $new = '{version}'
Remove-Item (Join-Path $d 'update.ps1') -Force -ErrorAction SilentlyContinue
function Log($m) {{ Add-Content -Path (Join-Path $d 'update.log') -Value ("{{0}} {{1}}" -f (Get-Date -Format s), $m) }}
Copy-Item $exe (Join-Path $d 'rollback-bin.exe') -Force
$start = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
Start-Sleep -Seconds 5
# The tray runs from the install folder in each user session; the new agent starts it again.
Get-Process mydm-tray, mdm-tray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
$code = 1618
for ($i = 0; $i -lt 60 -and $code -eq 1618; $i++) {{
  $p = Start-Process msiexec.exe -ArgumentList '/i', $pkg, '/qn', '/norestart', '/l+v', (Join-Path $d 'msi.log') -Wait -PassThru
  $code = $p.ExitCode
  if ($code -eq 1618) {{ Start-Sleep -Seconds 30 }}
}}
if ($code -ne 0 -and $code -ne 3010) {{ Log "msiexec exited $code"; Set-Content (Join-Path $d 'result') "rolled-back $new"; schtasks.exe /Delete /TN '{task}' /F | Out-Null; exit 1 }}
Start-Service MyDMAgent -ErrorAction SilentlyContinue
Log "installed $new; waiting for a sync"
for ($i = 0; $i -lt {checks}; $i++) {{
  Start-Sleep -Seconds 10
  if (Test-Path $health) {{
    $h = (Get-Content $health -Raw).Trim().Split(' ')
    if ($h[0] -eq $new -and [int64]$h[1] -ge $start) {{ Log "$new is healthy"; Set-Content (Join-Path $d 'result') "ok $new"; schtasks.exe /Delete /TN '{task}' /F | Out-Null; exit 0 }}
  }}
}}
Log "$new did not sync: rolling back"
Stop-Service MyDMAgent -Force -ErrorAction SilentlyContinue
Get-Process mydm-agent, mdm-agent -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 2
Copy-Item (Join-Path $d 'rollback-bin.exe') $exe -Force
Start-Service MyDMAgent
Set-Content (Join-Path $d 'result') "rolled-back $new"
schtasks.exe /Delete /TN '{task}' /F | Out-Null
exit 1
"#,
        d = q(d),
        health = q(health),
        exe = q(exe),
        pkg = q(pkg),
        task = TASK,
        checks = HEALTH_WAIT_SECS / 10,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    fn rel(version: &str) -> AgentRelease {
        AgentRelease {
            format: release::RELEASE_FORMAT.into(),
            tenant_id: uuid::Uuid::nil(),
            version: version.into(),
            issued_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::days(1),
            packages: vec![release::ReleasePackage {
                flavour: "deb-x86_64".into(),
                sha256: "a".repeat(64),
                size: 1,
                os: vec![],
            }],
            notes: None,
        }
    }

    #[test]
    fn another_version_reports_and_syncs_everything() {
        let now = Utc::now();
        let settled = |version: Option<&str>| {
            let mut st = State::default_for_tests();
            st.round_version = version.map(Into::into);
            st.etag = Some("\"e\"".into());
            st.inventory_at = Some(now);
            st.discovery_at = Some(now);
            st.applied.insert(
                "desktop.compliance_profile#p".into(),
                serde_json::json!({"last_run": now}),
            );
            st
        };
        // The same version: nothing extra.
        let mut st = settled(Some("2.0.0"));
        assert!(!new_version(&mut st, "2.0.0"));
        assert!(st.etag.is_some() && st.inventory_at.is_some() && st.discovery_at.is_some());
        // An update, a rollback, and the state of an agent that didn't keep its version.
        for before in [Some("1.9.0"), Some("2.1.0"), None] {
            let mut st = settled(before);
            assert!(new_version(&mut st, "2.0.0"));
            assert!(st.etag.is_none() && st.inventory_at.is_none() && st.discovery_at.is_none());
            assert_eq!(st.applied["desktop.compliance_profile#p"]["force"], true);
            // A round that fails leaves it due for the next one.
            assert!(new_version(&mut st, "2.0.0"));
        }
    }

    #[test]
    fn only_newer_unfailed_releases_with_my_flavour() {
        let os = ("ubuntu".to_string(), "24.04".to_string());
        assert!(wanted(&rel("99.0.0"), &[], "deb-x86_64", &os).is_some());
        assert_eq!(package_arch("x86"), "i686");
        assert_eq!(package_arch("x86_64"), "x86_64");
        assert_eq!(package_arch("aarch64"), "aarch64");
        assert!(mdm_core::install::is_package_key(&format!(
            "msi-{}",
            package_arch(std::env::consts::ARCH)
        )));
        assert!(wanted(&rel("99.0.0"), &[], "rpm-x86_64", &os).is_none());
        assert!(wanted(&rel("99.0.0"), &["99.0.0".into()], "deb-x86_64", &os).is_none());
        assert!(wanted(&rel(AGENT_VERSION), &[], "deb-x86_64", &os).is_none());
        assert!(wanted(&rel("0.0.1"), &[], "deb-x86_64", &os).is_none());
        // A release that dropped this OS: not taken (the device keeps the last one that fits).
        let mut r = rel("99.0.0");
        r.packages[0].os = vec![release::OsRequirement {
            id: "ubuntu".into(),
            min_version: Some("26.04".into()),
            max_version: None,
        }];
        assert!(wanted(&r, &[], "deb-x86_64", &os).is_none());
    }

    /// Only what the key manifest's keys signed, newest first, and only the versions named.
    #[test]
    fn publisher_versions_need_the_manifest_key() {
        use mdm_core::envelope::{b64, KeyManifest, ManifestKey, TrustStore, KEY_MANIFEST_FORMAT};
        use mdm_core::keys::{KeyRole, KeyStatus};
        let now = Utc::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let mut trust = TrustStore::new(uuid::Uuid::nil(), vec![]);
        trust.manifest = Some(KeyManifest {
            format: KEY_MANIFEST_FORMAT.into(),
            tenant_id: uuid::Uuid::nil(),
            version: 1,
            issued_at: now,
            trust_roots: vec![],
            keys: vec![ManifestKey {
                kid: "publisher-1-x".into(),
                role: KeyRole::Publisher,
                alg: "ed25519".into(),
                public_key: b64(key.verifying_key().as_bytes()),
                status: KeyStatus::Next,
                valid_from: now,
                valid_until: now + chrono::Duration::days(1),
            }],
            revoked: vec![],
            require_algs: vec![],
        });
        let pkg = |c: &str| serde_json::json!([{"flavour": "deb-x86_64", "sha256": c.repeat(64), "size": 1, "url": "x"}]);
        let index = serde_json::json!({
            "format": "agent_index@1", "serial": 1, "published_at": now,
            "expires_at": now + chrono::Duration::days(1),
            "agents": [{"version": "98.0.0", "packages": pkg("a")},
                       {"version": "99.0.0", "packages": pkg("b")},
                       {"version": "99.1.0", "packages": pkg("c")}],
        })
        .to_string();
        let offer = |index: String, k: &ed25519_dalek::SigningKey| updates::PublisherOffer {
            signature: updates::sign_index(index.as_bytes(), "index-1", k),
            index,
            versions: vec!["98.0.0".into(), "99.0.0".into(), "97.0.0".into()],
        };
        let versions = |o: &updates::PublisherOffer| {
            let (r, refused) = verified(&trust, uuid::Uuid::nil(), &[], Some(o), now);
            (
                r.into_iter().map(|r| r.version).collect::<Vec<_>>(),
                refused.is_some(),
            )
        };
        let good = offer(index.clone(), &key);
        assert_eq!(
            versions(&good),
            (vec!["99.0.0".to_string(), "98.0.0".into()], false)
        );
        let forged = offer(
            index.clone(),
            &ed25519_dalek::SigningKey::from_bytes(&[6; 32]),
        );
        assert_eq!(versions(&forged), (vec![], true));
        // One changed package hash under the good signature.
        let mut changed = good;
        changed.index = index.replace(&"b".repeat(64), &"d".repeat(64));
        assert_eq!(versions(&changed), (vec![], true));
        // An unsigned envelope, as the server keeps them, is never taken.
        let env: Envelope = serde_json::from_value(serde_json::json!({
            "format": "unsigned", "type": "agent_release", "kid": "publisher-1-x",
            "payload": "", "sig": "",
        }))
        .unwrap();
        let (r, refused) = verified(&trust, uuid::Uuid::nil(), &[env], None, now);
        assert!(r.is_empty() && refused.is_some());
    }

    #[test]
    fn flavour_detection() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("dpkg-query", 0, "mydm-agent install ok installed");
        assert!(flavour(&sys).starts_with("deb-"));
        let rpm = FakeSys::new(Platform::Linux);
        rpm.answer("dpkg-query", 1, "");
        assert!(flavour(&rpm).starts_with("rpm-"));
        let st = FakeSys::new(Platform::Linux);
        st.answer("dpkg-query", 127, "");
        st.answer("rpm", 127, "");
        assert!(flavour(&st).starts_with("static-"));
        assert!(flavour(&FakeSys::new(Platform::Windows)).starts_with("msi-"));
        // A Yocto image with rpm packaging still counts as the image, not as an RHEL rpm.
        let img = FakeSys::new(Platform::Linux);
        img.answer("rpm", 0, "mydm-agent-0.3.1-r0.core2_64");
        img.put(crate::image::MARKER, "build_system=yocto\n");
        assert!(flavour(&img).starts_with("image-"));
    }

    #[test]
    fn desktop_addon_detection() {
        let installed = FakeSys::new(Platform::Linux);
        installed.answer("dpkg-query", 0, "mydm-agent-desktop install ok installed");
        assert!(wants_desktop_addon(&installed, "deb-x86_64"));
        // Only the add-on's own status counts (not mydm-agent's).
        let agent_only = FakeSys::new(Platform::Linux);
        agent_only.answer("dpkg-query", 0, "install ok installed");
        assert!(!wants_desktop_addon(&agent_only, "deb-x86_64"));
        let headless = FakeSys::new(Platform::Linux);
        headless.answer("dpkg-query", 1, "");
        headless.answer("rpm", 1, "");
        assert!(!wants_desktop_addon(&headless, "deb-x86_64"));
        assert!(!wants_desktop_addon(&headless, "rpm-aarch64"));
        assert!(!wants_desktop_addon(&headless, "static-i686"));
        let rpm = FakeSys::new(Platform::Linux);
        rpm.answer("rpm", 0, "mydm-agent-desktop-1.0.0-1.x86_64");
        assert!(wants_desktop_addon(&rpm, "suse-x86_64"));
    }

    /// A desktop without the add-on gets it with the next update, unless it was declined.
    #[test]
    fn desktops_get_the_tray_with_an_update() {
        let state = Path::new("/var/lib/mydm");
        let sys = FakeSys::new(Platform::Linux);
        assert!(!lacks_desktop_addon(&sys, state));
        sys.put("/usr/share/xsessions/xfce.desktop", "[Desktop Entry]\n");
        assert!(lacks_desktop_addon(&sys, state));
        sys.put("/var/lib/mydm/no-desktop-addon", "");
        assert!(!lacks_desktop_addon(&sys, state));
    }

    #[test]
    fn scripts_wait_for_health_and_roll_back() {
        let s = linux_script(
            "deb",
            "/usr/bin/mydm-agent",
            &[Path::new("/var/lib/mdm/update/x.deb")],
            Path::new("/var/lib/mdm/update"),
            Path::new("/var/lib/mdm/update-health"),
            "9.9.9",
        );
        assert!(s.contains("dpkg -i '/var/lib/mdm/update/x.deb'"));
        let both = linux_script(
            "rpm",
            "/usr/bin/mdm-agent",
            &[Path::new("/u/a.rpm"), Path::new("/u/d.rpm")],
            Path::new("/u"),
            Path::new("/h"),
            "9.9.9",
        );
        assert!(both.contains("rpm -U --replacepkgs '/u/a.rpm' '/u/d.rpm'"));
        assert!(s.contains("echo \"rolled-back $new\""));
        assert!(s.contains("for i in $(seq 1 60); do\n  sleep 10"));
        let w = windows_script(
            Path::new(r"C:\Program Files\MyDM\mydm-agent.exe"),
            Path::new(r"C:\ProgramData\MDM\update\x.msi"),
            Path::new(r"C:\ProgramData\MDM\update"),
            Path::new(r"C:\ProgramData\MDM\update-health"),
            "9.9.9",
        );
        assert!(w.contains("'/i', $pkg"));
        assert!(w.contains("Copy-Item (Join-Path $d 'rollback-bin.exe') $exe -Force"));
        // Restarts the unit under its new name, or the old one (static install updated by an
        // older agent).
        assert!(s.contains(
            "systemctl restart mydm-agent.service 2>/dev/null || systemctl restart mdm-agent.service"
        ));
    }
}
