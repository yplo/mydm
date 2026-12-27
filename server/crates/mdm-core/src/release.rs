// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `agent_release@1`: a desktop agent release signed offline with the tenant's release key
//! (`mdm-keytool release-sign`), never by the server (PLAN.md, "Key inventory and rotation":
//! release keys; README phase 5, "signed self-update with rollback"). Devices update only to a
//! release whose envelope verifies with a key of role `release` from their key manifest, whose
//! version is newer than their own, and whose package for their flavour matches the SHA-256 listed
//! here. Contract: docs/contracts/v1.md §14.

use crate::envelope::{Envelope, TrustStore, VerifyError};
use crate::keys::PayloadType;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const RELEASE_FORMAT: &str = "agent_release@1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentRelease {
    pub format: String,
    pub tenant_id: Uuid,
    /// Semantic version of the agent in these packages, e.g. `0.2.0`.
    pub version: String,
    pub issued_at: DateTime<Utc>,
    /// Devices ignore the release after this (a stale signed release can't be replayed forever).
    pub expires_at: DateTime<Utc>,
    pub packages: Vec<ReleasePackage>,
    /// Free text for the console.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasePackage {
    /// `<deb|rpm|suse|static|msi>-<arch>`, as in `agent_releases.flavour`.
    pub flavour: String,
    pub sha256: String,
    pub size: u64,
    /// Operating systems this package supports. Empty: every OS of its platform. Otherwise the
    /// device's OS must match one entry, so a device on an OS a newer agent dropped stays on the
    /// newest release that still lists it (its "maximum agent version").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os: Vec<OsRequirement>,
}

/// One supported operating system: its id (`windows`, or the os-release `ID` such as `ubuntu`,
/// `debian`, `rocky`, `rhel`, `sles`) and an inclusive version range: the Windows build number
/// (e.g. `19045` for Windows 10 22H2) or the os-release `VERSION_ID` (e.g. `22.04`, `9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsRequirement {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version: Option<String>,
}

/// Compare dotted versions numerically part by part (`22.04` < `24.04`, `9` < `9.4`); a part's
/// leading digits count, the rest is ignored.
pub fn compare_os_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let parts = |v: &str| -> Vec<u64> {
        v.split('.')
            .map(|p| {
                p.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse()
                    .unwrap_or(0)
            })
            .collect()
    };
    let (x, y) = (parts(a), parts(b));
    for i in 0..x.len().max(y.len()) {
        match x.get(i).unwrap_or(&0).cmp(y.get(i).unwrap_or(&0)) {
            std::cmp::Ordering::Equal => continue,
            o => return o,
        }
    }
    std::cmp::Ordering::Equal
}

impl ReleasePackage {
    /// Whether this package supports the OS `id` at `version`.
    pub fn supports(&self, id: &str, version: &str) -> bool {
        use std::cmp::Ordering::*;
        self.os.is_empty()
            || self.os.iter().any(|r| {
                r.id.eq_ignore_ascii_case(id)
                    && r.min_version
                        .as_deref()
                        .is_none_or(|m| compare_os_versions(version, m) != Less)
                    && r.max_version
                        .as_deref()
                        .is_none_or(|m| compare_os_versions(version, m) != Greater)
            })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    #[error(transparent)]
    Verify(#[from] VerifyError),
    #[error("not an agent release (format {0})")]
    Format(String),
    #[error("release is for another tenant")]
    Tenant,
    #[error("release expired at {0}")]
    Expired(DateTime<Utc>),
    #[error("invalid version {0:?}")]
    Version(String),
}

/// Parse `1.2.3` (pre-release and build suffixes ignored for ordering) into a comparable tuple.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.split(['-', '+']).next()?;
    let mut it = core.split('.');
    let t = (
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next().unwrap_or("0").parse().ok()?,
    );
    it.next().is_none().then_some(t)
}

/// Whether `candidate` is newer than `current`.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(c), Some(o)) => c > o,
        _ => false,
    }
}

/// Verify a signed release for this device's tenant (signature, role `release`, dates, format).
pub fn open(
    trust: &TrustStore,
    env: &Envelope,
    tenant_id: Uuid,
    now: DateTime<Utc>,
) -> Result<AgentRelease, ReleaseError> {
    if env.payload_type != PayloadType::AgentRelease {
        return Err(ReleaseError::Format(format!("{:?}", env.payload_type)));
    }
    let r: AgentRelease = trust.open(env, now)?;
    if r.format != RELEASE_FORMAT {
        return Err(ReleaseError::Format(r.format));
    }
    if r.tenant_id != tenant_id {
        return Err(ReleaseError::Tenant);
    }
    if now > r.expires_at {
        return Err(ReleaseError::Expired(r.expires_at));
    }
    if parse_version(&r.version).is_none() {
        return Err(ReleaseError::Version(r.version));
    }
    Ok(r)
}

impl AgentRelease {
    pub fn package(&self, flavour: &str) -> Option<&ReleasePackage> {
        self.packages.iter().find(|p| p.flavour == flavour)
    }

    /// The Linux desktop add-on (`mdm-agent-desktop`) for an agent flavour: `deb-x86_64` →
    /// `deb-desktop-x86_64`; SUSE falls back to the rpm add-on. None for kinds without an add-on
    /// (static, msi) or when the release doesn't carry it.
    pub fn desktop_addon(&self, flavour: &str) -> Option<&ReleasePackage> {
        let (kind, arch) = flavour.split_once('-')?;
        match kind {
            "deb" | "rpm" => self.package(&format!("{kind}-desktop-{arch}")),
            "suse" => self
                .package(&format!("suse-desktop-{arch}"))
                .or_else(|| self.package(&format!("rpm-desktop-{arch}"))),
            _ => None,
        }
    }

    /// One desktop's own app (`desktop`: `gnome`, `kde`, `xfce`; docs/design/native-linux-apps.md)
    /// for an agent flavour: `deb-x86_64` → `deb-desktop-gnome_x86_64`; SUSE takes the rpm.
    pub fn desktop_app(&self, flavour: &str, desktop: &str) -> Option<&ReleasePackage> {
        let (kind, arch) = flavour.split_once('-')?;
        let kind = if kind == "suse" { "rpm" } else { kind };
        self.package(&format!("{kind}-desktop-{desktop}_{arch}"))
    }

    /// Agent flavours of kinds with a desktop add-on (deb, rpm, suse) that this release lists
    /// without their add-on. Release tooling refuses to sign such a release: rollout is per device,
    /// so a desktop device updating from it would lose its tray.
    pub fn missing_desktop_addons(&self) -> Vec<String> {
        self.packages
            .iter()
            .filter(|p| {
                matches!(p.flavour.split_once('-'), Some(("deb" | "rpm" | "suse", _)))
                    && !p.flavour.contains("-desktop-")
                    && self.desktop_addon(&p.flavour).is_none()
            })
            .map(|p| p.flavour.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_requirements() {
        let p = ReleasePackage {
            flavour: "deb-x86_64".into(),
            sha256: String::new(),
            size: 0,
            os: vec![
                OsRequirement {
                    id: "ubuntu".into(),
                    min_version: Some("22.04".into()),
                    max_version: None,
                },
                OsRequirement {
                    id: "debian".into(),
                    min_version: Some("12".into()),
                    max_version: Some("13".into()),
                },
            ],
        };
        assert!(p.supports("ubuntu", "24.04"));
        assert!(p.supports("Ubuntu", "22.04"));
        assert!(!p.supports("ubuntu", "20.04"));
        assert!(p.supports("debian", "12"));
        assert!(!p.supports("debian", "14"));
        assert!(!p.supports("rocky", "9"));
        let any = ReleasePackage {
            os: vec![],
            ..p.clone()
        };
        assert!(any.supports("anything", "1"));
        let win = ReleasePackage {
            os: vec![OsRequirement {
                id: "windows".into(),
                min_version: Some("19045".into()),
                max_version: None,
            }],
            ..p
        };
        assert!(win.supports("windows", "26200"));
        assert!(!win.supports("windows", "17763"));
    }

    #[test]
    fn desktop_addons_go_with_their_agent_package() {
        let pkg = |f: &str| ReleasePackage {
            flavour: f.into(),
            sha256: String::new(),
            size: 0,
            os: vec![],
        };
        let rel = |fs: &[&str]| AgentRelease {
            format: RELEASE_FORMAT.into(),
            tenant_id: Uuid::nil(),
            version: "1.0.0".into(),
            issued_at: Utc::now(),
            expires_at: Utc::now(),
            packages: fs.iter().map(|f| pkg(f)).collect(),
            notes: None,
        };
        let r = rel(&[
            "deb-x86_64",
            "deb-desktop-x86_64",
            "rpm-aarch64",
            "rpm-desktop-aarch64",
            "suse-aarch64",
            "static-i686",
            "msi-i686",
        ]);
        assert!(r.missing_desktop_addons().is_empty());
        assert_eq!(
            r.desktop_addon("deb-x86_64").unwrap().flavour,
            "deb-desktop-x86_64"
        );
        assert_eq!(
            r.desktop_addon("suse-aarch64").unwrap().flavour,
            "rpm-desktop-aarch64"
        );
        assert!(r.desktop_addon("static-i686").is_none());
        // A desktop's own app is not the add-on, and may be missing.
        assert!(r.desktop_app("deb-x86_64", "gnome").is_none());
        let with = rel(&[
            "deb-x86_64",
            "deb-desktop-x86_64",
            "deb-desktop-gnome_x86_64",
        ]);
        assert!(with.missing_desktop_addons().is_empty());
        assert_eq!(
            with.desktop_app("deb-x86_64", "gnome").unwrap().flavour,
            "deb-desktop-gnome_x86_64"
        );
        assert!(crate::updates::valid_flavour("deb-desktop-gnome_x86_64"));
        assert!(!crate::install::is_package_key("deb-desktop-gnome_x86_64"));
        assert!(r.desktop_addon("msi-i686").is_none());
        let bad = rel(&[
            "deb-x86_64",
            "deb-desktop-aarch64",
            "rpm-i686",
            "msi-x86_64",
        ]);
        assert_eq!(bad.missing_desktop_addons(), ["deb-x86_64", "rpm-i686"]);
    }

    #[test]
    fn versions_order() {
        assert!(is_newer("0.2.0", "0.1.9"));
        assert!(is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.1.0-rc1", "0.1.0"));
        assert!(!is_newer("garbage", "0.1.0"));
        // A server built from main (scripts/server-version.sh): later releases only, never an
        // older one, which would be a downgrade.
        assert!(is_newer("26.12.13", "26.12.12+g81f4f63"));
        assert!(!is_newer("26.12.2", "26.12.12+g81f4f63"));
        assert!(!is_newer("26.12.12", "26.12.12+g81f4f63"));
        assert_eq!(parse_version("2.3"), Some((2, 3, 0)));
        assert_eq!(parse_version("1.2.3.4"), None);
    }
}
