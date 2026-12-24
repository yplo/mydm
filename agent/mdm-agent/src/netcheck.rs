// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The network troubleshooter on Windows, Linux and FreeBSD (docs/design/network-troubleshooter.md;
//! rules in `mdm_core::netcheck`): diagnostics, and a ladder that relaxes MyDM's own settings one
//! step at a time until MyDM answers.
//!
//! A relaxation is a list of setting keys (`type#id`) kept in `network-relaxed.json`. Every
//! round leaves them out of the merged policy ([`hold_back`]), so the plugins' normal undo takes
//! them away and they come back by themselves the round after the relaxation ends: after a sync
//! took the server's answer ([`contact`]), or after `max_relax_minutes` without contact. The
//! held-back settings are reported `pending` with the reason, never `failed`.
//!
//! Runs by itself from the service loop when a round failed ([`maybe_automatic`]), and on
//! request (`mydm-agent netcheck [--recover]`). Reports go to `network-reports.json` (the last
//! [`mdm_core::netcheck::MAX_REPORTS`]) and to the server with the next sync. Security path:
//! owner's review needed.

use crate::plugins::Plugin;
use crate::state::Store;
use crate::sys::Sys;
use mdm_core::api::SettingReport;
use mdm_core::netcheck::{
    step_for, Check, CheckResult, Config, Outcome, Relaxed, RelaxedStep, Report, Step, StepResult,
    Trigger, LADDER, MAX_REPORTS,
};
use mdm_core::policy::{MergedPolicy, SettingState};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const RELAXED: &str = "network-relaxed.json";
const REPORTS: &str = "network-reports.json";
const LAST_RUN: &str = "network-last-run";
/// The newest report, kept on the device for the tray even when `report` is off.
const LAST_REPORT: &str = "network-last-report.json";

fn path(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

pub fn load_relaxed(dir: &Path) -> Relaxed {
    std::fs::read(path(dir, RELAXED))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_relaxed(dir: &Path, r: &Relaxed) {
    if r.steps.is_empty() {
        let _ = std::fs::remove_file(path(dir, RELAXED));
    } else if let Ok(b) = serde_json::to_vec(r) {
        let _ = std::fs::write(path(dir, RELAXED), b);
    }
}

/// The setting from the merged policy, or the defaults (every step on).
pub fn config(merged: &MergedPolicy) -> Config {
    merged
        .settings
        .iter()
        .find(|m| m.setting.type_name() == "mdm.network_recovery")
        .and_then(|m| serde_json::from_value(m.setting.value.clone()).ok())
        .unwrap_or_default()
}

/// Leaves the relaxed settings out of `merged` for this round and says so: each one `pending`.
pub fn hold_back(dir: &Path, merged: &mut MergedPolicy, now: i64) -> Vec<SettingReport> {
    let mut r = load_relaxed(dir);
    if !r.steps.is_empty() && !r.is_active(now) {
        // Time is up without contact: the full policy again.
        r.end();
        save_relaxed(dir, &r);
    }
    let held = r.held_back(now);
    if held.is_empty() {
        return vec![];
    }
    let mut out = vec![];
    merged.settings.retain(|m| {
        let key = format!("{}#{}", m.setting.type_name(), m.setting.id);
        if !held.contains(&key) {
            return true;
        }
        out.push(SettingReport {
            setting_type: m.setting.setting_type.clone(),
            id: m.setting.id.clone(),
            scope: m.setting.scope,
            state: SettingState::Pending,
            detail: Some("relaxed by the network troubleshooter until MyDM answers".into()),
        });
        false
    });
    out
}

/// A sync took the server's answer: the relaxation ends, the next round applies it all again.
pub fn contact(dir: &Path) {
    let mut r = load_relaxed(dir);
    if !r.steps.is_empty() {
        tracing::info!(
            steps = r.steps.len(),
            "MyDM answered; relaxed settings come back"
        );
        r.end();
        save_relaxed(dir, &r);
    }
}

/// Host and port of the server address.
fn server_host_port(server: &str) -> Option<(String, u16)> {
    let u = reqwest::Url::parse(server).ok()?;
    Some((
        u.host_str()?.trim_matches(['[', ']']).to_string(),
        u.port_or_known_default()?,
    ))
}

fn timed(check: Check, f: impl FnOnce() -> (Outcome, String)) -> CheckResult {
    let t = Instant::now();
    let (outcome, detail) = f();
    CheckResult {
        check,
        outcome,
        detail,
        millis: t.elapsed().as_millis() as u64,
    }
}

/// Whether MyDM answers a TCP connection now (from the agent's own process, so a per-program
/// firewall rule shows).
pub fn reachable(server: &str) -> bool {
    let Some((h, p)) = server_host_port(server) else {
        return false;
    };
    let Ok(addrs) = crate::net::resolve_blocking(&h, p) else {
        return false;
    };
    addrs
        .into_iter()
        .take(4)
        .any(|a: SocketAddr| TcpStream::connect_timeout(&a, Duration::from_secs(5)).is_ok())
}

/// The checks this agent can make (the rest are reported `skipped` with the reason).
pub fn diagnose(sys: &dyn Sys, server: &str) -> Vec<CheckResult> {
    let hp = server_host_port(server);
    // The name in the report is one people can look up themselves.
    let name = |h: &str| mdm_core::device_address::shown(h);
    let mut out = vec![];
    let mut resolved: Vec<SocketAddr> = vec![];
    out.push(timed(Check::NameResolution, || match &hp {
        Some((h, p)) => match crate::net::resolve_blocking(h, *p) {
            Ok(a) => {
                resolved = a;
                if resolved.is_empty() {
                    (
                        Outcome::Failed,
                        format!("{} resolves to no address", name(h)),
                    )
                } else {
                    (
                        Outcome::Ok,
                        format!(
                            "{} is {}",
                            name(h),
                            resolved
                                .iter()
                                .map(|a| a.ip().to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    )
                }
            }
            Err(e) => (Outcome::Failed, format!("{} doesn't resolve: {e}", name(h))),
        },
        None => (Outcome::Failed, "no server address held".into()),
    }));
    out.push(timed(Check::Connection, || {
        if resolved.is_empty() {
            return (Outcome::Skipped, "no address to connect to".into());
        }
        let mut errs = vec![];
        for a in resolved.iter().take(4) {
            match TcpStream::connect_timeout(a, Duration::from_secs(5)) {
                Ok(_) => return (Outcome::Ok, format!("{a} answers")),
                Err(e) => errs.push(format!("{a}: {e}")),
            }
        }
        (Outcome::Failed, format!("no answer ({})", errs.join("; ")))
    }));
    out.push(timed(Check::Proxy, || {
        let vars: Vec<String> = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY"]
            .iter()
            .filter_map(|k| {
                std::env::var(k)
                    .ok()
                    .filter(|v| !v.is_empty())
                    .map(|_| k.to_string())
            })
            .collect();
        if vars.is_empty() {
            (Outcome::Ok, "no proxy set for the agent".into())
        } else {
            (
                Outcome::Warning,
                format!(
                    "a proxy is set ({}); the agent connects directly",
                    vars.join(", ")
                ),
            )
        }
    }));
    out.push(timed(Check::Firewall, || {
        let allow = crate::plugins::server_access::held_allow(sys);
        // A drop in any nftables table wins over MyDM's accept in its own tables: name tables
        // MyDM didn't write that drop or reject outgoing traffic (never touched, only reported).
        let foreign = if sys.platform() == mdm_core::Platform::Linux {
            sys.run("nft", &["list", "ruleset"])
                .ok()
                .filter(|o| o.ok())
                .map(|o| foreign_drops(&o.stdout))
                .unwrap_or_default()
        } else {
            vec![]
        };
        if !foreign.is_empty() {
            (
                Outcome::Warning,
                format!(
                    "outgoing traffic is dropped by nftables tables MyDM didn't write ({}); \
                     MyDM never changes them",
                    foreign.join(", ")
                ),
            )
        } else if allow.is_empty() {
            (
                Outcome::Warning,
                "no MyDM connection rules held (older server, or the policy hasn't arrived)".into(),
            )
        } else {
            (
                Outcome::Ok,
                format!(
                    "MyDM connection opens {} address and port pairs",
                    allow.len()
                ),
            )
        }
    }));
    for c in [
        Check::Link,
        Check::Gateway,
        Check::Route,
        Check::Tls,
        Check::CaptivePortal,
        Check::OtherWays,
    ] {
        out.push(CheckResult {
            check: c,
            outcome: Outcome::Skipped,
            detail: "not checked by this agent yet".into(),
            millis: 0,
        });
    }
    out
}

/// `family name` of each nftables table, other than MyDM's own `inet mydm_*`, with an output
/// chain holding a `drop` or `reject` (a rule or the chain's policy), from `nft list ruleset`.
pub fn foreign_drops(ruleset: &str) -> Vec<String> {
    let mut out = vec![];
    let mut table: Option<String> = None;
    let (mut in_output, mut depth, mut hit) = (false, 0usize, false);
    for line in ruleset.lines().map(str::trim) {
        if depth == 0 {
            if let Some(rest) = line.strip_prefix("table ") {
                table = Some(rest.trim_end_matches('{').trim().to_string());
                hit = false;
            }
        }
        if depth == 1 && line.starts_with("chain ") {
            in_output = false;
        }
        if depth == 2 && line.contains("hook output") {
            in_output = true;
        }
        if depth >= 2
            && in_output
            && line
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|w| w == "drop" || w == "reject")
        {
            hit = true;
        }
        depth += line.matches('{').count();
        depth = depth.saturating_sub(line.matches('}').count());
        if depth == 0 {
            if let Some(t) = table.take() {
                let ours = t.strip_prefix("inet mydm_").is_some();
                if hit && !ours {
                    out.push(t);
                }
            }
        }
    }
    out
}

/// The newest report, kept after it was sent, for the tray (`Status::network_check`).
pub fn last_report(dir: &Path) -> Option<Report> {
    std::fs::read(path(dir, LAST_REPORT))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

fn save_report(dir: &Path, r: &Report, send: bool) {
    if let Ok(b) = serde_json::to_vec(r) {
        let _ = std::fs::write(path(dir, LAST_REPORT), b);
    }
    if !send {
        return;
    }
    let mut all: Vec<Report> = std::fs::read(path(dir, REPORTS))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    all.push(r.clone());
    let n = all.len();
    if n > MAX_REPORTS {
        all.drain(..n - MAX_REPORTS);
    }
    if let Ok(b) = serde_json::to_vec(&all) {
        let _ = std::fs::write(path(dir, REPORTS), b);
    }
}

/// Reports not sent yet; the sync sends them and calls [`reports_sent`].
pub fn pending_reports(dir: &Path) -> Vec<Report> {
    std::fs::read(path(dir, REPORTS))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn reports_sent(dir: &Path) {
    let _ = std::fs::remove_file(path(dir, REPORTS));
}

/// The settings `step` relaxes among `merged`, as keys.
pub fn settings_for(step: Step, merged: &MergedPolicy) -> Vec<String> {
    merged
        .settings
        .iter()
        .filter(|m| step_for(&m.setting.setting_type, &m.setting.id) == Some(step))
        .map(|m| format!("{}#{}", m.setting.type_name(), m.setting.id))
        .collect()
}

/// Runs the diagnostics and, with `recover`, the ladder. `ask` says whether the person agreed to
/// a step that asks first (`None`: nobody to ask, the step runs).
pub fn run(
    store: &Store,
    sys: &dyn Sys,
    plugins: &[Box<dyn Plugin>],
    trigger: Trigger,
    recover: bool,
    ask: &dyn Fn(Step) -> Option<bool>,
) -> anyhow::Result<Report> {
    let now = chrono::Utc::now().timestamp();
    let (server, merged) = {
        let _lock = store.lock()?;
        let st = store
            .load()?
            .ok_or_else(|| anyhow::anyhow!("not enrolled"))?;
        (
            st.server.clone(),
            crate::agent::held_merged(&st, sys.platform()),
        )
    };
    let cfg = config(&merged);
    let mut report = Report {
        started_at: now,
        trigger,
        checks: diagnose(sys, &server),
        steps: vec![],
        recovered_by: None,
    };
    let _ = std::fs::write(path(&store.dir, LAST_RUN), now.to_string());
    if recover && !reachable(&server) {
        let mut relaxed = load_relaxed(&store.dir);
        for step in LADDER {
            if !cfg.may_run(step, trigger) {
                report.steps.push(StepResult {
                    step,
                    ran: false,
                    reached: false,
                    settings: vec![],
                    detail: Some("turned off in the policy".into()),
                });
                continue;
            }
            if step.asks_person() && cfg.ask_person && ask(step) == Some(false) {
                report.steps.push(StepResult {
                    step,
                    ran: false,
                    reached: false,
                    settings: vec![],
                    detail: Some("the person said no".into()),
                });
                continue;
            }
            let settings = match step {
                // Apply the held policy again (MyDM connection first) and try the server.
                Step::Reapply | Step::Clock => vec![],
                s => settings_for(s, &merged),
            };
            if !matches!(step, Step::Reapply | Step::Clock) && settings.is_empty() {
                report.steps.push(StepResult {
                    step,
                    ran: false,
                    reached: false,
                    settings,
                    detail: Some("no MyDM setting of this kind".into()),
                });
                continue;
            }
            if !settings.is_empty() {
                relaxed.steps.push(RelaxedStep {
                    step,
                    settings: settings.clone(),
                    at: now,
                });
                relaxed.until = now + i64::from(cfg.max_relax_minutes) * 60;
                save_relaxed(&store.dir, &relaxed);
                tracing::warn!(
                    ?step,
                    settings = settings.len(),
                    "network troubleshooter relaxes MyDM's settings"
                );
            }
            // The round that takes the relaxed settings away (and puts the rest back).
            let _ = crate::agent::enforce_offline(store, sys, plugins);
            let reached = reachable(&server);
            report.steps.push(StepResult {
                step,
                ran: true,
                reached,
                settings,
                detail: None,
            });
            if reached {
                report.recovered_by = Some(step);
                break;
            }
        }
        if report.recovered_by.is_none() {
            // Nothing helped: everything back at once rather than staying relaxed.
            relaxed.end();
            save_relaxed(&store.dir, &relaxed);
            let _ = crate::agent::enforce_offline(store, sys, plugins);
        }
    }
    save_report(&store.dir, &report, cfg.report);
    Ok(report)
}

/// Called after a failed round: runs the ladder by itself when the setting says it is due.
pub fn maybe_automatic(
    store: &Store,
    sys: &dyn Sys,
    plugins: &[Box<dyn Plugin>],
    last_contact: Option<i64>,
) {
    let now = chrono::Utc::now().timestamp();
    let merged = match store.load() {
        Ok(Some(st)) => crate::agent::held_merged(&st, sys.platform()),
        _ => return,
    };
    let last_run = std::fs::read_to_string(path(&store.dir, LAST_RUN))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    if !config(&merged).automatic_due(now, last_contact, last_run) {
        return;
    }
    // Nobody is asked from the service loop yet (the tray question comes with the tray screen):
    // a step that asks first runs, as the setting's `ask_person` describes for no answer.
    match run(store, sys, plugins, Trigger::Automatic, true, &|_| None) {
        Ok(r) => tracing::info!(recovered_by = ?r.recovered_by, "network troubleshooter ran"),
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "network troubleshooter failed"),
    }
}

/// `mydm-agent netcheck [--recover]`: the report in plain lines.
pub fn print(r: &Report) {
    for c in &r.checks {
        println!(
            "{:<16} {:<8} {}",
            format!("{:?}", c.check),
            format!("{:?}", c.outcome),
            c.detail
        );
    }
    for s in &r.steps {
        println!(
            "step {:<18} {}{}",
            format!("{:?}", s.step),
            if !s.ran {
                "not run"
            } else if s.reached {
                "MyDM answered"
            } else {
                "no answer"
            },
            s.detail
                .as_deref()
                .map(|d| format!(" ({d})"))
                .unwrap_or_default()
        );
    }
    match r.recovered_by {
        Some(s) => println!(
            "Connection back after step {s:?}; the relaxed settings return after the next sync."
        ),
        None if !r.steps.is_empty() => {
            println!("MyDM still can't be reached; every setting is back.")
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::policy::{MergedSetting, Setting};

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mydm-netcheck-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn merged(items: &[(&str, &str)]) -> MergedPolicy {
        MergedPolicy {
            settings: items
                .iter()
                .map(|(t, id)| MergedSetting {
                    setting: serde_json::from_value::<Setting>(
                        serde_json::json!({"type": t, "id": id, "value": {}}),
                    )
                    .unwrap(),
                    policy_id: uuid::Uuid::nil(),
                    policy_version: 1,
                    priority: 0,
                })
                .collect(),
            overridden: vec![],
        }
    }

    #[test]
    fn finds_drop_rules_of_others() {
        let ruleset = "table inet mydm_lockdown {\n\tchain output {\n\t\ttype filter hook output priority 0; policy drop;\n\t\tip daddr . tcp dport { 10.88.0.1 . 18899 } accept comment \"MyDM connection\"\n\t}\n}\n\
            table inet lab_block {\n\tchain out {\n\t\ttype filter hook output priority 0; policy accept;\n\t\tip daddr 10.88.0.1 drop\n\t}\n}\n\
            table ip nat_only {\n\tchain post {\n\t\ttype nat hook postrouting priority 100; policy accept;\n\t\tmasquerade\n\t}\n}\n\
            table inet inbound {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t}\n}\n";
        assert_eq!(foreign_drops(ruleset), vec!["inet lab_block".to_string()]);
        assert!(foreign_drops("").is_empty());
    }

    #[test]
    fn held_back_settings_leave_the_round_and_come_back() {
        let dir = scratch("held");
        let mut m = merged(&[
            ("desktop.firewall@1", "office"),
            ("desktop.password@1", "default"),
        ]);
        assert_eq!(
            settings_for(Step::Firewall, &m),
            vec!["desktop.firewall#office".to_string()]
        );
        save_relaxed(
            dir.as_path(),
            &Relaxed {
                steps: vec![RelaxedStep {
                    step: Step::Firewall,
                    settings: vec!["desktop.firewall#office".into()],
                    at: 0,
                }],
                until: 1000,
            },
        );
        let pending = hold_back(dir.as_path(), &mut m, 10);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].state, SettingState::Pending);
        assert_eq!(m.settings.len(), 1);
        // Time up: the full policy again, the file gone.
        let mut m2 = merged(&[("desktop.firewall@1", "office")]);
        assert!(hold_back(dir.as_path(), &mut m2, 2000).is_empty());
        assert_eq!(m2.settings.len(), 1);
        assert!(!path(dir.as_path(), RELAXED).exists());
    }

    /// The ladder's gate: a person may start recovery, but it relaxes nothing while MyDM answers
    /// (owner, 23 Dec 2026).
    #[test]
    fn reachable_only_while_the_server_answers() {
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = open.local_addr().unwrap().port();
        assert!(reachable(&format!("https://127.0.0.1:{port}/")));
        drop(open);
        assert!(!reachable(&format!("https://127.0.0.1:{port}/")));
        assert!(!reachable("not a url"));
    }

    #[test]
    fn contact_ends_it() {
        let dir = scratch("contact");
        save_relaxed(
            dir.as_path(),
            &Relaxed {
                steps: vec![RelaxedStep {
                    step: Step::Proxy,
                    settings: vec!["x#y".into()],
                    at: 0,
                }],
                until: i64::MAX,
            },
        );
        contact(dir.as_path());
        assert!(load_relaxed(dir.as_path()).steps.is_empty());
        assert_eq!(
            server_host_port("https://mdm.example.org:8443"),
            Some(("mdm.example.org".into(), 8443))
        );
    }
}
