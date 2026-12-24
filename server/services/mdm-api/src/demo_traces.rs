// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Demo mode's sample devices with app origins (owner, 7 Dec 2026: "also add trace samples to the
//! demo"; docs/design/app-provenance-tracing.md, "The chain in the console").
//!
//! Feed, catalog app, policy version and package are the demo server's own. What the Windows apps
//! wrote was recorded on a lab VM (`schema/demo/app-traces.json`, server/deploy/lab-win-traces-test.py);
//! where the demo offers another package than the recorded one, the program hashes, the signer and
//! the changes are left out rather than shown for a version they don't belong to. The devices, the
//! times and "Example Tool" are made up. The devices have no credential, so nothing can sign in as one, and
//! are marked as samples by their names and the asset tag `DEMO-SAMPLE`.

use crate::AppState;
use chrono::{DateTime, Duration, Utc};
use mdm_core::api::InventoryReport;
use mdm_core::provenance::{
    Channel, Installer, PolicySource, Program, Signer, Touched, Trace, SECTION,
};
use mdm_core::secrets::sha256_hex;
use mdm_db::{audit, groups, inventory, policies};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

pub const ASSET_TAG: &str = "DEMO-SAMPLE";
/// Apps per sample device.
const APPS: usize = 4;

/// Host name, platform, group, operating system, and whether it reports traces: one is like a
/// device with an older agent, which only lists its apps.
pub const DEVICES: &[(&str, &str, &str, &str, bool)] = &[
    (
        "SAMPLE-LAPTOP-1",
        "windows",
        "Windows devices",
        "Windows 11 Pro 25H2",
        true,
    ),
    (
        "sample-desktop-1",
        "linux",
        "Linux devices",
        "Ubuntu 24.04 LTS",
        true,
    ),
    (
        "SAMPLE-LAPTOP-2",
        "windows",
        "Windows devices",
        "Windows 11 Pro 25H2",
        false,
    ),
];

/// Windows apps every traced sample device shows (owner, 7 Dec 2026): the samples wait for them.
pub const WANTED: &[&str] = &["Notepad++", "WinMerge", "7-Zip"];

const RECORDED: &str = include_str!("../../../../schema/demo/app-traces.json");

/// An install as the agent on the lab VM reported it, without the lab server's IDs.
#[derive(Debug, Clone, serde::Deserialize)]
struct Recorded {
    /// One of [`WANTED`].
    name: String,
    package_sha256: String,
    trace: Trace,
}

fn recorded() -> anyhow::Result<Vec<Recorded>> {
    #[derive(serde::Deserialize)]
    struct File {
        apps: Vec<Recorded>,
    }
    Ok(serde_json::from_str::<File>(RECORDED)?.apps)
}

/// An app a policy version installs or offers.
#[derive(Debug, Clone)]
struct Offered {
    app_id: Uuid,
    policy: PolicySource,
    sha256: String,
    value: Value,
}

/// What the newest policy versions bring for a platform, one entry per catalog app.
async fn offered(st: &AppState) -> anyhow::Result<BTreeMap<&'static str, Vec<Offered>>> {
    let mut out: BTreeMap<&'static str, BTreeMap<Uuid, Offered>> = BTreeMap::new();
    for (policy_id, _, version, envelope) in
        policies::latest_envelopes(&st.pool, st.tenant_id).await?
    {
        let Ok(payload) = crate::app_updates::payload_of(&envelope) else {
            continue;
        };
        for s in payload.settings {
            let text = |f: &str| s.value.get(f).and_then(Value::as_str);
            let platform = match text("format") {
                Some("deb") => "linux",
                Some("msi" | "exe") => "windows",
                _ => continue,
            };
            let app_id = s.value["mdm"]["app_id"]
                .as_str()
                .and_then(|i| Uuid::parse_str(i).ok());
            let sha256 = s.value["mdm"]["sha256"].as_str().map(String::from);
            let (Some(app_id), Some(sha256)) = (app_id, sha256) else {
                continue;
            };
            out.entry(platform)
                .or_default()
                .entry(app_id)
                .or_insert(Offered {
                    app_id,
                    policy: PolicySource {
                        policy_id,
                        version,
                        setting: s.setting_type.clone(),
                    },
                    sha256,
                    value: s.value,
                });
        }
    }
    Ok(out
        .into_iter()
        .map(|(p, apps)| {
            // On Windows only apps whose install was recorded.
            let mut apps: Vec<Offered> = apps
                .into_values()
                .filter(|o| p != "windows" || WANTED.iter().any(|w| is(o, w)))
                .collect();
            apps.truncate(APPS);
            (p, apps)
        })
        .collect())
}

/// Whether an offered app is the one with this name (some package names carry a version too).
fn is(o: &Offered, name: &str) -> bool {
    ["name", "display_name"]
        .iter()
        .any(|f| o.value[*f].as_str().is_some_and(|v| v.contains(name)))
}

fn trace(platform: &str, o: &Offered, recorded: &[Recorded], at: DateTime<Utc>) -> Trace {
    let text = |f: &str| o.value.get(f).and_then(Value::as_str);
    let name = text("display_name").or(text("name")).unwrap_or("App");
    let package = text("package_name").or(text("name")).unwrap_or("app");
    let found = recorded.iter().find(|r| is(o, &r.name));
    let mut t = match found {
        Some(r) if r.package_sha256 == o.sha256 => r.trace.clone(),
        _ => Trace {
            app_key: if platform == "linux" {
                format!("deb:{package}")
            } else {
                format!("win:{}", text("product_code").unwrap_or(name))
            },
            name: name.into(),
            version: text("version").map(String::from),
            // Where the programs go stays the same from version to version, their hashes don't.
            programs: match found {
                Some(r) => r.trace.programs.clone().map(|mut list| {
                    list.iter_mut().for_each(|p| p.sha256 = None);
                    list
                }),
                None => Some(vec![Program {
                    path: format!("/usr/bin/{package}"),
                    sha256: None,
                    later: false,
                    scan: None,
                    signed: None,
                }]),
            },
            ..Default::default()
        },
    };
    t.channel = Channel::Mdm;
    t.app_id = Some(o.app_id);
    t.policy = Some(o.policy.clone());
    t.installed_at = Some(at);
    t.installer = Some(Installer {
        sha256: Some(o.sha256.clone()),
        ..t.installer.unwrap_or_default()
    });
    t
}

/// An app nobody got from MyDM, to compare with: downloaded and installed by hand.
fn by_hand(platform: &str, at: DateTime<Utc>) -> Trace {
    let linux = platform == "linux";
    let path = if linux {
        "/usr/bin/example-tool"
    } else {
        r"C:\Program Files\Example Tool\example-tool.exe"
    };
    let signer = Signer::By("Example Software Ltd".into());
    Trace {
        app_key: if linux {
            "deb:example-tool".into()
        } else {
            "win:Example Tool".into()
        },
        name: "Example Tool".into(),
        version: Some("2.4".into()),
        channel: if linux {
            Channel::LocalPackage
        } else {
            Channel::UserInstaller
        },
        origin: (!linux).then(|| "downloads.example.com".into()),
        by: Some("sample-user".into()),
        installer: Some(Installer {
            file: Some(if linux {
                "example-tool_2.4_amd64.deb".into()
            } else {
                "example-tool-2.4.exe".into()
            }),
            sha256: Some(sha256_hex(b"demo sample installer")),
            signer: (!linux).then(|| signer.clone()),
            ..Default::default()
        }),
        app_signer: (!linux).then_some(signer),
        installed_at: Some(at),
        touched: Some(vec![if linux {
            Touched {
                area: "systemd_unit".into(),
                item: "/usr/lib/systemd/system/example-tool.service".into(),
                change: "added".into(),
            }
        } else {
            Touched {
                area: "service".into(),
                item: "ExampleToolUpdater".into(),
                change: "added".into(),
            }
        }]),
        programs: Some(vec![Program {
            path: path.into(),
            sha256: Some(sha256_hex(b"demo sample program")),
            later: false,
            scan: None,
            signed: None,
        }]),
        ..Default::default()
    }
}

/// Adds the sample devices once the demo's policies carry the wanted Windows apps and one for
/// Linux, or (`last_call`) whatever is there. Returns the outcome, or `None` while it has to wait.
pub async fn add(st: &AppState, last_call: bool, actor: &str) -> anyhow::Result<Option<String>> {
    let offered = offered(st).await?;
    let ready = ["windows", "linux"]
        .iter()
        .filter(|p| offered.contains_key(*p))
        .count();
    let wanted = offered
        .get("windows")
        .is_some_and(|apps| WANTED.iter().all(|w| apps.iter().any(|o| is(o, w))));
    if !(last_call || ready == 2 && wanted) {
        return Ok(None);
    }
    if ready == 0 {
        return Ok(Some("skipped: no sample app was approved".into()));
    }
    let recorded = recorded()?;
    let groups = groups::list(&st.pool, st.tenant_id).await?;
    let now = Utc::now();
    let mut tx = st.pool.begin().await?;
    let mut added = vec![];
    for (hostname, platform, group, os, traced) in DEVICES {
        let Some(apps) = offered.get(platform) else {
            continue;
        };
        // An admin who deleted the group gets no device for it.
        let Some(group) = groups.iter().find(|g| g.name == *group) else {
            continue;
        };
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO devices (id, tenant_id, platform, status, hostname, os_version,
                                  device_group_id, asset_tag, asset_tag_source, last_seen,
                                  reported_hostname)
             VALUES ($1, $2, $3, 'active', $4, $5, $6, $7, 'admin', now(), $4)",
        )
        .bind(id)
        .bind(st.tenant_id)
        .bind(platform)
        .bind(hostname)
        .bind(os)
        .bind(group.id)
        .bind(ASSET_TAG)
        .execute(&mut *tx)
        .await?;
        let mut traces: Vec<Trace> = apps
            .iter()
            .enumerate()
            .map(|(i, o)| {
                trace(
                    platform,
                    o,
                    &recorded,
                    now - Duration::minutes(10 * i as i64),
                )
            })
            .collect();
        traces.push(by_hand(platform, now - Duration::hours(3)));
        let list: Vec<Value> = traces
            .iter()
            .map(|t| {
                let mut a = json!({"app_key": t.app_key, "name": t.name, "version": t.version,
                                   "source": "user"});
                if let Some(app) = t.app_id {
                    a["origin"] = json!({"channel": "mdm", "app_id": app});
                }
                a
            })
            .collect();
        let mut sections = json!({"apps": list});
        if *traced {
            sections[SECTION] = json!({ "apps": traces });
        }
        let report: InventoryReport = serde_json::from_value(json!({ "sections": sections }))?;
        inventory::apply_report(&mut tx, st.tenant_id, id, &report).await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            actor,
            "device.sample_added",
            &format!("device:{id}"),
            json!({"hostname": hostname, "demo": true}),
        )
        .await?;
        added.push(*hostname);
    }
    tx.commit().await?;
    Ok(Some(format!("added: {}", added.join(", "))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(name: &str, sha256: &str) -> Offered {
        Offered {
            app_id: Uuid::nil(),
            policy: PolicySource {
                policy_id: Uuid::nil(),
                version: 1,
                setting: "desktop.store_app@1".into(),
            },
            sha256: sha256.into(),
            value: json!({"name": name, "display_name": name, "version": "999"}),
        }
    }

    /// Every wanted app has a recorded install, without anything of the lab in it.
    #[test]
    fn recorded_installs_are_complete() {
        let all = recorded().unwrap();
        for w in WANTED {
            let r = all.iter().find(|r| r.name == *w).expect(w);
            assert_eq!(r.package_sha256.len(), 64, "{w}");
            let programs = r.trace.programs.as_ref().expect(w);
            assert!(!programs.is_empty(), "{w}");
            assert!(programs.iter().all(|p| p.sha256.is_some()), "{w}");
            assert!(r.trace.by.is_none() && r.trace.app_id.is_none() && r.trace.policy.is_none());
        }
        assert!(!RECORDED.to_lowercase().contains("\\\\users\\\\"));
    }

    /// The recorded hashes are shown only for the package they were recorded with.
    #[test]
    fn another_package_shows_no_recorded_hashes() {
        let all = recorded().unwrap();
        let r = &all[0];
        let hashed = |sha: &str| {
            let t = trace("windows", &offer(&r.name, sha), &all, Utc::now());
            assert_eq!(t.installer.unwrap().sha256.as_deref(), Some(sha));
            t.programs.unwrap().iter().all(|p| p.sha256.is_some())
        };
        assert!(hashed(&r.package_sha256));
        assert!(!hashed(&"0".repeat(64)));
    }
}
