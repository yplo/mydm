// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Where a compliance profile applies (owner, 31 Dec 2026: "improve compliance checks so that it only
//! checks if applicable"; docs/design/compliance-applicability.md, contract §89). A profile may name
//! the Windows it is for (client or server, a build range) and something that must be installed (any
//! one of registry keys or files). A device it doesn't apply to isn't tested and reports the profile
//! as not applicable, so a Windows Server baseline never counts against a Windows 11 PC, and the
//! Microsoft 365 Apps baseline never against a PC without Office. Absent: the profile applies
//! wherever its platform does, as before.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliesTo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<WindowsTarget>,
    /// Any one of these must be present (an app's key or program); empty: no condition.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installed: Vec<Presence>,
    /// For people: what it is for ("Microsoft 365 Apps").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsTarget {
    /// `client`, `server` or absent for both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<WindowsKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_build: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_build: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowsKind {
    Client,
    Server,
    #[serde(other)]
    Unknown,
}

/// A registry key (`HKLM\…`) or a file path that shows something is installed. A struct of optional
/// fields, not an enum: an entry of a kind a later release adds is read as neither and counts as
/// present, never as an error that would make the whole profile unreadable (rule 1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Presence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

impl Presence {
    pub fn key(k: &str) -> Self {
        Presence {
            key: Some(k.into()),
            file: None,
        }
    }
    pub fn file(f: &str) -> Self {
        Presence {
            key: None,
            file: Some(f.into()),
        }
    }
    /// Neither a key nor a file this release knows.
    pub fn unknown(&self) -> bool {
        self.key.is_none() && self.file.is_none()
    }
}

/// What the device is, as the agent reads it.
#[derive(Debug, Clone, Default)]
pub struct DeviceFacts {
    /// Windows build; 0 when unknown or not Windows.
    pub windows_build: u32,
    /// `Some(true)` on Windows Server; `None` when unknown.
    pub windows_server: Option<bool>,
}

/// `Ok` when the profile applies; else why not, in words. `present` says whether a key or file is
/// there. Anything unknown counts as applying, so nothing is skipped by mistake.
pub fn check(
    a: &AppliesTo,
    d: &DeviceFacts,
    present: &dyn Fn(&Presence) -> bool,
) -> Result<(), String> {
    if let Some(w) = &a.windows {
        match (w.kind, d.windows_server) {
            (Some(WindowsKind::Server), Some(false)) => {
                return Err("for Windows Server, not this Windows".into())
            }
            (Some(WindowsKind::Client), Some(true)) => {
                return Err("for Windows on PCs, not Windows Server".into())
            }
            _ => {}
        }
        if d.windows_build > 0
            && (w.min_build.is_some_and(|m| d.windows_build < m)
                || w.max_build.is_some_and(|m| d.windows_build > m))
        {
            return Err(format!(
                "for Windows builds {}{}, this one is {}",
                w.min_build.map(|b| b.to_string()).unwrap_or_default(),
                match w.max_build {
                    Some(m) if Some(m) != w.min_build => format!(" to {m}"),
                    _ => String::new(),
                },
                d.windows_build
            ));
        }
    }
    let known: Vec<&Presence> = a.installed.iter().filter(|p| !p.unknown()).collect();
    if !known.is_empty() && !known.iter().any(|p| present(p)) {
        return Err(format!(
            "{} is not installed",
            a.label.as_deref().unwrap_or("what it tests")
        ));
    }
    Ok(())
}

/// What a Microsoft security baseline's release says about where it applies (the baseline import).
/// Only builds we are sure of; a release we don't know gets the kind of Windows alone.
pub fn for_ms_baseline(release: &str) -> AppliesTo {
    let r = release.to_lowercase();
    let w = |kind, min: Option<u32>, max: Option<u32>| {
        Some(WindowsTarget {
            kind: Some(kind),
            min_build: min,
            max_build: max,
        })
    };
    if r.contains("edge") {
        return AppliesTo {
            windows: None,
            installed: vec![
                Presence::file(r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"),
                Presence::file(r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"),
            ],
            label: Some("Microsoft Edge".into()),
        };
    }
    if r.contains("365") || r.contains("office") {
        return AppliesTo {
            windows: None,
            installed: vec![
                Presence::key(r"HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration"),
                Presence::key(r"HKLM\SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot"),
            ],
            label: Some("Microsoft 365 Apps".into()),
        };
    }
    let windows = if r.contains("server") {
        if r.contains("2025") {
            w(WindowsKind::Server, Some(26100), Some(26100))
        } else if r.contains("2022") {
            w(WindowsKind::Server, Some(20348), Some(20348))
        } else if r.contains("2019") {
            w(WindowsKind::Server, Some(17763), Some(17763))
        } else {
            w(WindowsKind::Server, None, None)
        }
    } else if r.contains("windows 10") {
        w(WindowsKind::Client, Some(10240), Some(19045))
    } else if r.contains("windows 11") {
        w(WindowsKind::Client, Some(22000), None)
    } else {
        None
    };
    AppliesTo {
        windows,
        installed: vec![],
        label: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pc(build: u32) -> DeviceFacts {
        DeviceFacts {
            windows_build: build,
            windows_server: Some(false),
        }
    }

    #[test]
    fn server_baselines_skip_pcs_and_the_other_way_round() {
        let srv = for_ms_baseline("Windows Server 2025 Security Baseline - 2602");
        let none = |_: &Presence| false;
        assert!(check(&srv, &pc(26300), &none)
            .unwrap_err()
            .contains("Windows Server"));
        let server = DeviceFacts {
            windows_build: 26100,
            windows_server: Some(true),
        };
        assert_eq!(check(&srv, &server, &none), Ok(()));
        let w11 = for_ms_baseline("Windows 11 v26H2 Security Baseline v2");
        assert_eq!(check(&w11, &pc(26300), &none), Ok(()));
        assert!(check(&w11, &server, &none).is_err());
        let w10 = for_ms_baseline("Windows 10 version 22H2 Security Baseline");
        assert!(check(&w10, &pc(26300), &none)
            .unwrap_err()
            .contains("26300"));
        assert_eq!(check(&w10, &pc(19045), &none), Ok(()));
    }

    #[test]
    fn app_baselines_need_the_app() {
        let m365 = for_ms_baseline("Microsoft 365 Apps for Enterprise 2512");
        assert!(check(&m365, &pc(26300), &|_| false)
            .unwrap_err()
            .contains("Microsoft 365 Apps is not installed"));
        assert_eq!(
            check(&m365, &pc(26300), &|p| p
                .key
                .as_deref()
                .is_some_and(|k| k.contains("ClickToRun"))),
            Ok(())
        );
        let edge = for_ms_baseline("Microsoft Edge v151 Security Baseline");
        assert_eq!(check(&edge, &pc(26300), &|p| p.file.is_some()), Ok(()));
    }

    #[test]
    fn unknown_facts_never_skip_a_profile() {
        let srv = for_ms_baseline("Windows Server 2022");
        let unknown = DeviceFacts::default();
        assert_eq!(check(&srv, &unknown, &|_| false), Ok(()));
        assert_eq!(check(&AppliesTo::default(), &pc(1), &|_| false), Ok(()));
        let odd: AppliesTo =
            serde_json::from_value(serde_json::json!({"installed": [{"registry_value": "x"}]}))
                .unwrap();
        assert_eq!(check(&odd, &pc(26300), &|_| false), Ok(()));
    }
}
