// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The upgrade wizard's API (docs/design/key-setup-and-upgrade-wizards.md, "Part 2: the upgrade
//! wizard"): which version this server ran before, the upgrade checks it fails, and the sections of
//! `docs/UPGRADING.md` between the two versions.
//!
//! - **Versions:** `mdm-api` records each start in `server_versions` ([`record_start`]). A new
//!   installation's first version is acknowledged at once, so the wizard opens only after a real
//!   upgrade or while a check fails.
//! - **Checks** ([`CHECKS`]) read this server's state; a release that adds a "By hand" step the
//!   server can check adds an entry there (AGENTS.md rule 7).
//! - **The path** comes from `docs/UPGRADING.md` as built into this binary, so it matches the
//!   running code. Released sections are headed by their version (`## 26.12.14`); "Next release"
//!   is shown by builds that are not a release.
//!
//! Both routes need sign-in, so the version stays hidden from visitors.

use crate::AppState;
use axum::{extract::State, Json};
use mdm_core::release::parse_version;
use mdm_db::{audit, server_versions, settings};
use mdm_http::{ApiError, ApiResult, SERVER_VERSION};
use serde::Serialize;
use serde_json::json;

/// `docs/UPGRADING.md` as this binary was built with it.
pub const UPGRADING: &str = include_str!("../../../../docs/UPGRADING.md");
/// The heading of the section for changes not released yet.
pub const NEXT: &str = "Next release (not released yet)";
/// Actor that acknowledges the first version of a new installation.
pub const NEW_INSTALL: &str = "system:new-installation";

/// One release's part of `UPGRADING.md`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Section {
    /// The heading as written (`26.12.14`, or [`NEXT`]).
    pub title: String,
    /// The release version, `None` for [`NEXT`].
    pub version: Option<String>,
    /// Top-level items in Markdown, each with its sub-items.
    pub items: Vec<String>,
}

/// Splits `UPGRADING.md` into its `##` sections and their top-level `- ` items. Text before the
/// first section, sub-headings and the table of contents are left out.
pub fn sections(md: &str) -> Vec<Section> {
    let mut out: Vec<Section> = vec![];
    let mut item: Option<String> = None;
    let flush = |out: &mut Vec<Section>, item: &mut Option<String>| {
        if let (Some(s), Some(i)) = (out.last_mut(), item.take()) {
            s.items.push(i.trim_end().to_string());
        }
    };
    for line in md.lines() {
        if let Some(h) = line.strip_prefix("## ") {
            flush(&mut out, &mut item);
            let title = h.trim().to_string();
            let version = parse_version(&title).map(|_| title.clone());
            out.push(Section {
                title,
                version,
                items: vec![],
            });
        } else if out.is_empty() || line.starts_with('#') {
            continue;
        } else if let Some(rest) = line.strip_prefix("- ") {
            flush(&mut out, &mut item);
            item = Some(format!("- {rest}\n"));
        } else if let Some(i) = item.as_mut() {
            if line.starts_with(' ') || line.trim().is_empty() {
                i.push_str(line);
                i.push('\n');
            } else {
                flush(&mut out, &mut item);
            }
        }
    }
    flush(&mut out, &mut item);
    out
}

/// Compares two versions by their numbers; `None` when either doesn't parse.
fn cmp(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    Some(parse_version(a)?.cmp(&parse_version(b)?))
}

/// The sections between `previous` (not included) and `current` (included). A build that is not a
/// release (no section of its own) also gets [`NEXT`]. Unknown previous version: only the newest
/// release section up to `current` and [`NEXT`]. A downgrade gets the sections the server went
/// back over, newest first, for their "Rolling back" lines.
pub fn path(all: &[Section], previous: Option<&str>, current: &str) -> (Vec<Section>, bool) {
    use std::cmp::Ordering::*;
    let is_release = all.iter().any(|s| {
        s.version
            .as_deref()
            .is_some_and(|v| cmp(v, current) == Some(Equal))
    });
    let downgrade = previous.is_some_and(|p| cmp(p, current) == Some(Greater));
    let next = || all.iter().filter(|s| s.title == NEXT).cloned();
    if downgrade {
        let p = previous.unwrap_or_default();
        let back = all.iter().filter(|s| {
            s.version
                .as_deref()
                .is_some_and(|v| cmp(v, current) == Some(Greater) && cmp(v, p) != Some(Greater))
        });
        return (back.cloned().collect(), true);
    }
    let up_to_current = |v: &str| matches!(cmp(v, current), Some(Less | Equal));
    let mut out: Vec<Section> = if !is_release {
        next().collect()
    } else {
        vec![]
    };
    match previous {
        Some(p) => out.extend(
            all.iter()
                .filter(|s| {
                    s.version
                        .as_deref()
                        .is_some_and(|v| up_to_current(v) && cmp(v, p) == Some(Greater))
                })
                .cloned(),
        ),
        None => out.extend(
            all.iter()
                .find(|s| s.version.as_deref().is_some_and(up_to_current))
                .cloned(),
        ),
    }
    (out, false)
}

/// Records this start; on a new installation the first version needs no upgrade notes.
pub async fn record_start(st: &AppState) -> anyhow::Result<()> {
    let known = server_versions::list(&st.pool, st.tenant_id).await?;
    let fresh = if known.is_empty() {
        let mut conn = st.pool.acquire().await?;
        mdm_db::setup::is_fresh(&mut conn, st.tenant_id).await?
    } else {
        false
    };
    server_versions::started(&st.pool, st.tenant_id, SERVER_VERSION).await?;
    if fresh {
        let mut conn = st.pool.acquire().await?;
        server_versions::acknowledge(&mut conn, st.tenant_id, SERVER_VERSION, NEW_INSTALL).await?;
    }
    Ok(())
}

/// What a check found.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    NeedsAttention { what: String },
    NotApplicable,
}

#[derive(Serialize)]
pub struct CheckResult {
    pub id: &'static str,
    /// The release that brought it.
    pub since: &'static str,
    pub title: &'static str,
    /// Console address that fixes it.
    pub link: &'static str,
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// One upgrade check.
pub struct Check {
    pub id: &'static str,
    pub since: &'static str,
    pub title: &'static str,
    pub link: &'static str,
}

/// Every upgrade check. Add one whenever a release brings a "By hand" step the server can check.
pub const CHECKS: &[Check] = &[
    Check {
        id: "kek",
        since: "26.12.2",
        title: "Key-encryption key",
        link: "#/settings/key-setup",
    },
    Check {
        id: "signing_keys",
        since: "26.12.2",
        title: "Signing keys and certificate authorities",
        link: "#/settings/key-setup",
    },
    Check {
        id: "ca_pin",
        since: "26.12.2",
        title: "Root CA hash devices pin",
        link: "#/settings/key-setup",
    },
    Check {
        id: "staging_intermediate",
        since: "26.12.2",
        title: "Certificate authority for staging machines",
        link: "#/settings/key-setup",
    },
    Check {
        id: "break_glass",
        since: "26.12.2",
        title: "Emergency Owner account",
        link: "#/settings/accounts",
    },
    Check {
        id: "ca_names",
        since: "26.12.17",
        title: "Certificate authorities name your organization",
        link: "#/settings/cert-authorities",
    },
    Check {
        id: "ca_key_types",
        since: "26.12.17",
        title: "Certificate authorities use ECDSA P-384 and RSA 4096",
        link: "#/settings/cert-authorities",
    },
    Check {
        id: "legacy_edge",
        since: "26.12.17",
        title: "Edges on the central database",
        link: "#/settings/sites",
    },
    Check {
        id: "windows_agent_signed",
        since: "26.12.19",
        title: "Windows computers can install the agent",
        link: "#/settings/devices",
    },
    Check {
        id: "company_admin",
        since: "26.12.23",
        title: "Company administrator and sign-in",
        link: "#/settings/company-admin",
    },
    Check {
        id: "settings_locked_stale",
        since: "26.12.2",
        title: "Settings fixed by environment variables",
        link: "#/settings",
    },
];

fn needs(what: impl Into<String>) -> Outcome {
    Outcome::NeedsAttention { what: what.into() }
}

async fn run(st: &AppState, c: &Check) -> ApiResult<Outcome> {
    Ok(match c.id {
        "kek" => {
            if st.signer.is_some() {
                Outcome::Ok
            } else {
                needs("MDM_KEK is not set: policies can't be signed, commands and offline codes are off")
            }
        }
        "signing_keys" => {
            if st.signer.is_none() {
                Outcome::NotApplicable
            } else if crate::key_setup::state(st).await?.complete {
                Outcome::Ok
            } else {
                needs("signing keys or certificate authorities are missing: open Key setup")
            }
        }
        "ca_pin" => {
            let k = crate::key_setup::state(st).await?;
            if k.pin.mismatch {
                needs("MDM_CA_SHA256 names another root CA than the server's: correct or remove it")
            } else if st.install.is_some() && k.pin.sha256.is_none() {
                needs("no root CA yet, so one-liners and QR codes carry no pin")
            } else if st.install.is_none() {
                Outcome::NotApplicable
            } else {
                Outcome::Ok
            }
        }
        "ca_names" => {
            // Intermediates in use whose subject lacks the Organization or Region setting: make them
            // again (New intermediate, signed offline) to roll the new names out.
            let v = st.settings.get(&st.pool, st.tenant_id).await?;
            let (org, region) = (v.str("branding.organization"), v.str("locale.region"));
            let want = mdm_pki::Org {
                name: Some(org.as_str()),
                country: Some(region.as_str()),
            };
            let cas: Vec<_> = mdm_db::pki::list(&st.pool, st.tenant_id)
                .await?
                .into_iter()
                .filter(|c| c.role != "root" && c.status == "active")
                .collect();
            let stale: Vec<String> = cas
                .iter()
                .filter(|c| {
                    let der = mdm_pki::pem_to_der(c.cert_pem.as_deref().unwrap_or_default());
                    !der.and_then(|d| mdm_pki::names_org(&d, want))
                        .unwrap_or(true)
                })
                .map(|c| c.role.clone())
                .collect();
            if cas.is_empty() || (org.trim().is_empty() && region.trim().is_empty()) {
                Outcome::NotApplicable
            } else if stale.is_empty() {
                Outcome::Ok
            } else {
                needs(format!(
                    "these intermediates don't name the organization and region in Settings yet: {}. Create each again with New intermediate and sign it offline; devices and the server move to the new one by themselves",
                    stale.join(", ")
                ))
            }
        }
        "ca_key_types" => {
            // Servers set up before 26.12.17 have one ECDSA P-256 chain. New ones make P-384 and an
            // RSA 4096 chain beside it, for clients that only take RSA.
            let cas = mdm_db::pki::list(&st.pool, st.tenant_id).await?;
            let key = |c: &mdm_db::pki::Ca| {
                mdm_pki::pem_to_der(c.cert_pem.as_deref().unwrap_or_default())
                    .ok()
                    .and_then(|d| mdm_pki::KeyType::of_cert(&d).ok().flatten())
            };
            let in_use = |c: &&mdm_db::pki::Ca| c.status == "active";
            let ec_root = cas
                .iter()
                .filter(in_use)
                .find(|c| c.role == "root" && c.key_family == mdm_db::pki::ECDSA);
            let Some(ec_root) = ec_root else {
                return Ok(Outcome::NotApplicable);
            };
            let rotating = cas.iter().any(|c| {
                c.role == "root" && c.key_family == mdm_db::pki::ECDSA && c.status == "next"
            });
            let mut todo: Vec<String> = Vec::new();
            if key(ec_root) == Some(mdm_pki::KeyType::EcdsaP256) && !rotating {
                todo.push("the root CA is ECDSA P-256: make its successor with `mydmctl keytool ca-root-next` (P-384) and add it under Roots".into());
            }
            let old: Vec<&str> = cas
                .iter()
                .filter(in_use)
                .filter(|c| c.role != "root" && key(c) == Some(mdm_pki::KeyType::EcdsaP256))
                .map(|c| c.role.as_str())
                .collect();
            if !old.is_empty() {
                todo.push(format!(
                    "these intermediates are ECDSA P-256: {}. Create each again with New intermediate (P-384) and sign it offline",
                    old.join(", ")
                ));
            }
            let rsa_root = cas
                .iter()
                .filter(in_use)
                .any(|c| c.role == "root" && c.key_family == "rsa");
            if !rsa_root {
                todo.push("there is no RSA 4096 root: make one with `mydmctl keytool ca-root-new --key-type rsa-4096`, add it under Roots, then make a server_tls intermediate with key type RSA 4096".into());
            }
            if todo.is_empty() {
                Outcome::Ok
            } else {
                needs(format!(
                    "{}. Until then everything keeps working as it is",
                    todo.join("; ")
                ))
            }
        }
        "staging_intermediate" => {
            let paired = mdm_db::staging_machines::list(&st.pool, st.tenant_id)
                .await?
                .iter()
                .any(|m| m.revoked_at.is_none());
            if !paired {
                Outcome::NotApplicable
            } else if mdm_db::pki::active(&st.pool, st.tenant_id, "staging")
                .await?
                .is_some()
            {
                Outcome::Ok
            } else {
                needs("a staging machine is paired but there is no staging certificate authority")
            }
        }
        "break_glass" => {
            if mdm_db::break_glass::account(&st.pool, st.tenant_id)
                .await?
                .is_some()
            {
                Outcome::Ok
            } else {
                needs("no emergency Owner account: make one and lock its sheet away")
            }
        }
        "legacy_edge" => {
            // Seen within a week: an old edge noted itself at its start and daily while it ran.
            let seen = mdm_db::edges::legacy_edges_seen(&st.pool, st.tenant_id, 7).await?;
            if seen.is_empty() {
                Outcome::NotApplicable
            } else {
                let hosts: Vec<&str> = seen.iter().map(|(h, _)| h.as_str()).collect();
                needs(format!(
                    "an edge on the central database ran on {} in the last week. This release no longer has that edge: it stops once its host gets this image. Add a new edge under Settings → Sites and start the host with MDM_SERVER_URL and the join token",
                    hosts.join(", ")
                ))
            }
        }
        "windows_agent_signed" => {
            if st.install.is_none() {
                return Ok(Outcome::NotApplicable);
            }
            let w = crate::windows_agent::check(st).await?;
            if w.refused {
                needs(format!(
                    "the Windows agent packages are not signed ({}), so the Windows install command and network installs of Windows stop before they install the agent. Use a release with signed packages or, as Owner, turn on Allow an unsigned Windows agent",
                    w.unsigned.join(", ")
                ))
            } else {
                Outcome::Ok
            }
        }
        "company_admin" => {
            if crate::company_admin::undecided(st).await? {
                needs(
                    "decide whether devices get a local administrator named after your \
                     organization, and whether people sign in with their MyDM username",
                )
            } else {
                Outcome::Ok
            }
        }
        "settings_locked_stale" => {
            let bad: Vec<&str> = settings::REGISTRY
                .iter()
                .filter(|d| d.env.is_some() && !d.is_secret())
                .filter(|d| {
                    let set = std::env::var(d.env.unwrap_or_default())
                        .is_ok_and(|v| !v.trim().is_empty());
                    set && d.env_value().is_none_or(|v| d.validate(&v).is_err())
                })
                .filter_map(|d| d.env)
                .collect();
            if bad.is_empty() {
                Outcome::Ok
            } else {
                needs(format!("not a valid value: {}", bad.join(", ")))
            }
        }
        _ => Outcome::NotApplicable,
    })
}

#[derive(Serialize)]
pub struct Upgrade {
    pub current: server_versions::ServerVersion,
    /// The version that ran before this one, when known.
    pub previous: Option<server_versions::ServerVersion>,
    /// The server runs an older release than before.
    pub downgrade: bool,
    /// An admin read this version's notes (or the installation started with it).
    pub acknowledged: bool,
    /// The wizard should open: not acknowledged, or a check needs attention.
    pub show: bool,
    pub checks: Vec<CheckResult>,
    pub sections: Vec<Section>,
}

/// `GET /api/v1/upgrade`: this version and the one before, the upgrade checks and the
/// `UPGRADING.md` sections between them.
pub async fn get_state(State(st): State<AppState>) -> ApiResult<Json<Upgrade>> {
    let all = server_versions::list(&st.pool, st.tenant_id).await?;
    let current = all
        .iter()
        .find(|v| v.version == SERVER_VERSION)
        .cloned()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("this start was not recorded")))?;
    let previous = all.iter().find(|v| v.version != SERVER_VERSION).cloned();
    let (sections, downgrade) = path(
        &sections(UPGRADING),
        previous.as_ref().map(|p| p.version.as_str()),
        SERVER_VERSION,
    );
    let mut checks = vec![];
    for c in CHECKS {
        checks.push(CheckResult {
            id: c.id,
            since: c.since,
            title: c.title,
            link: c.link,
            outcome: run(&st, c).await?,
        });
    }
    let acknowledged = current.acknowledged_at.is_some();
    let attention = checks
        .iter()
        .any(|c| matches!(c.outcome, Outcome::NeedsAttention { .. }));
    Ok(Json(Upgrade {
        show: !acknowledged || attention,
        current,
        previous,
        downgrade,
        acknowledged,
        checks,
        sections,
    }))
}

/// `POST /api/v1/upgrade/acknowledge`: marks this version's upgrade notes as read. Failing checks
/// stay listed until they pass.
pub async fn acknowledge(State(st): State<AppState>) -> ApiResult<axum::http::StatusCode> {
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !server_versions::acknowledge(&mut tx, st.tenant_id, SERVER_VERSION, &actor).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "upgrade.acknowledged",
        &format!("server_version:{SERVER_VERSION}"),
        json!({"version": SERVER_VERSION}),
    )
    .await?;
    tx.commit().await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MD: &str = "# Upgrading\n\nintro\n\n<!-- toc:begin -->\n- [x](#x)\n<!-- toc:end -->\n\n\
## Next release (not released yet)\n\n- **New thing.** text\n  - **By hand:** do it\n- Second\n\n\
## 26.12.20\n\n- Twenty\n\n## 26.12.14\n\n- Fourteen\n  - **Rolling back:** undo\n\n## Baseline\n\n- Base\n";

    #[test]
    fn splits_sections_and_items() {
        let s = sections(MD);
        assert_eq!(
            s.iter().map(|x| x.title.as_str()).collect::<Vec<_>>(),
            [NEXT, "26.12.20", "26.12.14", "Baseline"]
        );
        assert_eq!(s[0].items.len(), 2);
        assert!(s[0].items[0].contains("By hand"));
        assert_eq!(s[0].version, None);
        assert_eq!(s[2].version.as_deref(), Some("26.12.14"));
        assert!(s[2].items[0].contains("Rolling back"));
    }

    fn titles(v: (Vec<Section>, bool)) -> (Vec<String>, bool) {
        (v.0.into_iter().map(|s| s.title).collect(), v.1)
    }

    #[test]
    fn path_between_versions() {
        let s = sections(MD);
        // Release to release: the sections after the previous one, up to this one.
        assert_eq!(
            titles(path(&s, Some("26.12.2"), "26.12.20")),
            (vec!["26.12.20".into(), "26.12.14".into()], false)
        );
        assert_eq!(
            titles(path(&s, Some("26.12.14"), "26.12.20")),
            (vec!["26.12.20".into()], false)
        );
        // A build from main also gets the unreleased section.
        assert_eq!(
            titles(path(&s, Some("26.12.14"), "26.12.21+gabc1234")),
            (vec![NEXT.into(), "26.12.20".into()], false)
        );
        // Unknown previous version: the newest release up to this one.
        assert_eq!(
            titles(path(&s, None, "26.12.20")),
            (vec!["26.12.20".into()], false)
        );
        // Back to an older release.
        assert_eq!(
            titles(path(&s, Some("26.12.20"), "26.12.2")),
            (vec!["26.12.20".into(), "26.12.14".into()], true)
        );
        // The same version again: nothing new.
        assert_eq!(
            titles(path(&s, Some("26.12.20"), "26.12.20")),
            (vec![], false)
        );
    }

    #[test]
    fn the_built_in_file_parses() {
        let s = sections(UPGRADING);
        assert!(s.iter().any(|x| x.title == NEXT || x.version.is_some()));
        assert!(s.iter().all(|x| x.title == NEXT || x.title == "Baseline" || x.version.is_some()),
            "every section of docs/UPGRADING.md is headed by a release version, `{NEXT}` or `Baseline`");
    }
}
