// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Enrollment, the sync round and the run loop (PLAN.md, "Agent core"; README phase 5).

use crate::cert;
use crate::net::{self, Client, Tls};
use crate::plugins::{self, agent_config, Plugin};
use crate::state::{State, Store};
use crate::sync;
use crate::sys::Sys;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use mdm_core::api::{
    AckRequest, CommandResult, ComplianceReport, DeviceEvent, EnrollRequest, EnrollResponse,
    InventoryReportResponse, SyncResponse,
};
use mdm_core::envelope::TrustStore;
use mdm_core::policy::{Command, CommandStatus, CommandType};
use mdm_core::secrets::sha256_hex;
use reqwest::StatusCode;
use std::time::Duration;

pub struct EnrollArgs {
    pub server: String,
    pub token: String,
    pub ca_sha256: Option<String>,
    pub detected: Option<String>,
    /// Lab only: allow `http://`.
    pub allow_http: bool,
    /// Replace an existing enrollment.
    pub reenroll: bool,
}

pub async fn enroll(store: &Store, sys: &dyn Sys, a: EnrollArgs) -> Result<State> {
    if store.load()?.is_some() && !a.reenroll {
        bail!("this device is already enrolled (use --reenroll to replace the enrollment)");
    }
    let server = a.server.trim_end_matches('/').to_string();
    let https = server.starts_with("https://");
    if !https && !a.allow_http {
        bail!("the server address must start with https://");
    }
    let mut roots = vec![];
    if https {
        let pin = a
            .ca_sha256
            .as_deref()
            .context("--ca-sha256 is required for HTTPS enrollment")?;
        roots.push(net::fetch_pinned_root(&server, pin).await?);
    }
    // Device key and CSR; the server ignores the subject and names the certificate after the device.
    let key = rcgen::KeyPair::generate().context("generating the device key")?;
    let csr = rcgen::CertificateParams::new(Vec::<String>::new())?
        .serialize_request(&key)?
        .pem()?;
    let client = Client::new(
        &server,
        https.then(|| Tls {
            roots: &roots,
            identity: None,
        }),
        None,
    )?;
    let mut inv = crate::inventory::collect(sys);
    // Servers before the security tools inventory refuse unknown sections at enrollment; the
    // first regular inventory round sends the newer sections instead.
    for name in crate::inventory::NEWER_SECTIONS {
        inv.remove(*name);
    }
    let req = EnrollRequest {
        token: a.token.trim().to_string(),
        platform: sys.platform(),
        hostname: crate::inventory::hostname(),
        serial: inv
            .get("hardware")
            .and_then(|h| h["serial"].as_str())
            .map(String::from),
        os_version: crate::inventory::os_version(),
        agent_version: Some(net::AGENT_VERSION.into()),
        inventory: Some(mdm_core::api::InventoryReport {
            observed_at: Some(Utc::now()),
            sections: inv,
        }),
        detected: a.detected,
        management_mode: None,
        csr: Some(csr),
    };
    let e: EnrollResponse = client.post("/device/v1/enroll", &req).await?.ok()?.json()?;
    // Check the key manifest against the roots before storing anything.
    let mut trust = TrustStore::new(e.tenant_id, e.trust_roots.clone());
    if let Some(m) = &e.key_manifest {
        trust
            .accept_manifest(m)
            .context("the server's key manifest does not verify against its trust roots")?;
    }
    if let Some(pin) = &a.ca_sha256 {
        let pin = pin.trim().to_ascii_lowercase().replace(':', "");
        for r in net::pem_certs(&e.root_cas)? {
            if sha256_hex(&r) == pin {
                roots = vec![];
                break;
            }
        }
    }
    roots.extend(e.root_cas.iter().cloned());
    roots.dedup();
    let device_key = (!e.certificate_chain.is_empty()).then(|| key.serialize_pem());
    let st = State {
        update: Default::default(),
        disk_pin_needed: None,
        disk_luks_setup: None,
        server,
        ca_sha256: a.ca_sha256,
        root_cas: roots,
        device_id: e.device_id,
        tenant_id: e.tenant_id,
        credential: e.device_credential,
        cert_chain: e.certificate_chain,
        device_key,
        trust,
        etag: None,
        group_revisions: Default::default(),
        group_manifests: Default::default(),
        policies: Default::default(),
        seen_commands: Default::default(),
        merged_sha256: None,
        poll_interval_secs: e.poll_interval_secs.map(u64::from).unwrap_or(300),
        mqtt_port: None,
        applied: Default::default(),
        offline_secret: e.offline_secret,
        inventory_hashes: Default::default(),
        inventory_at: None,
        last_sync: None,
        last_error: None,
        last_settings: vec![],
        last_checked_at: None,
        allow_http: a.allow_http,
        vault: Default::default(),
    };
    store.save(&st)?;
    Ok(st)
}

/// What one round did, for `mdm-agent sync` and the tests.
#[derive(Debug, Default)]
pub struct Round {
    pub not_modified: bool,
    pub commands_run: Vec<(CommandType, CommandStatus)>,
    pub settings: Vec<mdm_core::api::SettingReport>,
    pub problems: Vec<String>,
    pub unenrolled: bool,
    /// The unenroll command asked for the agent itself to be removed (the default).
    pub remove_agent: bool,
    pub reboot_requested: bool,
    /// Credential vault rotations this round: (account, new version, reason).
    pub rotated: Vec<(String, i64, mdm_core::vault::RotateReason)>,
    /// Seconds until the next round.
    pub next_secs: u64,
}

const INVENTORY_EVERY_SECS: i64 = 6 * 3600;

/// One full round: sync, run commands, apply the policy, report, inventory.
/// Holds the state lock for the whole round.
pub async fn round(store: &Store, sys: &dyn Sys, plugins: &[Box<dyn Plugin>]) -> Result<Round> {
    let _lock = store.lock()?;
    round_locked(store, sys, plugins).await
}

async fn round_locked(store: &Store, sys: &dyn Sys, plugins: &[Box<dyn Plugin>]) -> Result<Round> {
    // Lab builds only (set at compile time): an agent that never completes a round, to test the
    // self-update rollback. Release builds never set it.
    if option_env!("MDM_AGENT_LAB_FAIL_SYNC").is_some() {
        bail!("lab build that never syncs (MDM_AGENT_LAB_FAIL_SYNC)");
    }
    let mut st = store.load()?.context("not enrolled")?;
    // App control keeps its book next to the state (also for undoing its pins on unenroll).
    crate::app_control::runtime_for(&store.dir);
    let mut key = store.key_of(&st)?;
    let now = Utc::now();
    // Renew the device certificate at 70 % of its lifetime, with a new key.
    if key.is_some() && cert::renewal_due(&st.cert_chain, now) {
        let client = net::client_for(&st, key.as_deref())?;
        match cert::renew(store, &mut st, &client, "/device/v1/certificate/renew").await {
            Ok(until) => {
                tracing::info!(%until, "device certificate renewed");
                key = store.key_of(&st)?;
            }
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "certificate renewal failed; will retry")
            }
        }
    }
    let client = net::client_for(&st, key.as_deref())?;
    let mut out = Round::default();

    let path = format!("/device/v1/sync?km={}", st.trust.manifest_version());
    let resp = client.get(&path, st.etag.as_deref()).await?;
    if resp.status == StatusCode::UNAUTHORIZED || resp.status == StatusCode::FORBIDDEN {
        if key.is_some() {
            // Most likely the certificate expired while the device was away.
            return Box::pin(recover(store, sys, plugins, st, &client)).await;
        }
        bail!(
            "the server no longer accepts this device ({}); it may have been unenrolled or retired",
            resp.status
        );
    }
    let r: SyncResponse = if resp.status == StatusCode::NOT_MODIFIED {
        out.not_modified = true;
        // Re-merge what is held, so drift is still corrected.
        SyncResponse {
            server_time: now,
            key_manifests: vec![],
            group_manifests: vec![],
            policies: vec![],
            commands: vec![],
            cursor: String::new(),
            poll_interval_secs: st.poll_interval_secs as u32,
        }
    } else {
        let etag = resp.etag.clone();
        let r = resp.ok()?.json()?;
        st.etag = etag;
        r
    };
    let o = sync::apply(&mut st, &r, sys.platform(), now);
    out.problems = o.problems.clone();

    // Commands.
    let mut acks: Vec<CommandResult> = o.acks;
    for c in &o.commands {
        let (status, detail) = run_command(sys, plugins, &store.dir, &mut st, c, &mut out);
        out.commands_run.push((c.command_type, status));
        acks.push(sync::result(c.command_id, status, &detail, Utc::now()));
    }
    // Keep the seen-command list before acking, so a crash never runs a command twice.
    store.save(&st)?;
    if !acks.is_empty() {
        client
            .post("/device/v1/acks", &AckRequest { results: acks })
            .await?
            .ok()?;
    }
    if out.unenrolled {
        out.problems
            .extend(crate::admin_access::end_all(&store.dir, sys, Utc::now()));
        store.clear()?;
        remove_agent(sys, &mut out);
        return Ok(out);
    }

    // Temporary admin rights: report requests, grants and removals; learn decisions.
    if let Err(e) = crate::admin_access::sync(&client, &store.dir).await {
        out.problems.push(format!("admin rights requests: {e:#}"));
    }
    // App control: what training and audit saw, blocks, users' requests and their decisions.
    if let Err(e) = crate::app_control::sync(&client, &store.dir).await {
        out.problems.push(format!("app control reports: {e:#}"));
    }

    // Policy.
    if let Some(m) = &o.merged {
        // App store requests first (they decide which offered packages to fetch), then
        // packages, so app settings can install from the local cache.
        let mut m = m.clone();
        // Driver offers and downloads depend on this PC's hardware: read it once per process.
        crate::drivers::ensure_read(sys, &m);
        let marked = crate::appstore::mark(&store.dir, &mut m);
        let fetched = crate::content::fetch(&client, &store.dir, &m).await;
        out.problems.extend(fetched);
        crate::content::attach(&store.dir, &mut m);
        crate::compliance_profile::prepare(&mut m, &st.device_id.to_string(), &st.applied);
        out.settings = plugins::apply_all(plugins, sys, &m, &mut st.applied);
        // App control: the lists of every held setting together, pins, the program watcher.
        out.problems
            .extend(crate::app_control::configure(&store.dir, sys, &m));
        crate::appstore::settle(&store.dir, &m, &out.settings, &marked);
        st.last_settings = out.settings.clone();
        st.last_checked_at = Some(Utc::now());
        crate::content::prune(&store.dir, &m);
    }
    let numbers = agent_config::numbers(o.merged.as_ref());
    if let Some(p) = numbers.poll_interval_secs {
        st.poll_interval_secs = p;
    }
    if o.merged.is_some() {
        st.mqtt_port = numbers.mqtt_port;
    }
    // Self-update: the outcome of an update this agent (or its predecessor) started.
    let mut update_events = vec![];
    if let Some(p) = crate::update::settle(&mut st, &store.dir, now) {
        tracing::warn!(problem = %p, "agent update");
        update_events.push(DeviceEvent {
            event_type: "agent_update_failed".into(),
            at: now,
            data: serde_json::json!({"detail": p}),
        });
        out.problems.push(p);
    }
    let report = ComplianceReport {
        observed_at: Some(now),
        merged_policy_sha256: st.merged_sha256.clone(),
        settings: out.settings.clone(),
        events: o
            .problems
            .iter()
            .map(|p| DeviceEvent {
                event_type: "verification_failed".into(),
                at: now,
                data: serde_json::json!({"detail": p}),
            })
            .chain(update_events)
            .collect(),
    };
    client.post("/device/v1/reports", &report).await?.ok()?;
    // Compliance profiles: the full per-rule results (docs/contracts/v1.md §20).
    out.problems
        .extend(crate::compliance_profile::upload(&client, &mut st.applied).await);

    // Credential vault: report the versions held, rotate what is due (escrow first).
    let merged = match &o.merged {
        Some(m) => m.clone(),
        None => held_merged(&st, sys.platform()),
    };
    let (accounts, vault_problems) = crate::credentials::targets(&merged, sys);
    out.problems.extend(vault_problems);
    if !accounts.is_empty() {
        let v = crate::credentials::run(&client, &mut st, sys, &accounts, now, &|s| store.save(s))
            .await;
        for p in &v.problems {
            tracing::warn!(problem = %p, "credential vault");
        }
        out.problems.extend(v.problems);
        out.rotated = v.rotated;
    }

    // Disk encryption: encrypt what is due now that its recovery key is stored, add the TPM
    // unlock, and note whether the user must set a startup PIN (docs/contracts/v1.md §22).
    let d = crate::disk_encryption::enforce(sys, &merged, &st);
    for p in &d.problems {
        tracing::warn!(problem = %p, "disk encryption");
    }
    out.problems.extend(d.problems);
    if st.disk_pin_needed != d.pin_needed || st.disk_luks_setup != d.luks_setup {
        st.disk_pin_needed = d.pin_needed;
        st.disk_luks_setup = d.luks_setup;
        store.save(&st)?;
    }

    // Inventory, every few hours (only changed sections).
    if st
        .inventory_at
        .is_none_or(|t| (now - t).num_seconds() > INVENTORY_EVERY_SECS)
    {
        let mut inv =
            crate::inventory::changed(crate::inventory::collect(sys), &st.inventory_hashes);
        let mut resp = client.post("/device/v1/inventory", &inv).await?;
        // A server older than the security tools inventory refuses unknown sections with 400:
        // send the rest again without the newer ones (newer servers ignore unknown sections).
        if resp.status == reqwest::StatusCode::BAD_REQUEST
            && crate::inventory::NEWER_SECTIONS
                .iter()
                .filter(|n| inv.sections.remove(**n).is_some())
                .count()
                > 0
            && !inv.sections.is_empty()
        {
            resp = client.post("/device/v1/inventory", &inv).await?;
        }
        let r: InventoryReportResponse = resp.ok()?.json()?;
        st.inventory_hashes = r.hashes;
        st.inventory_at = Some(now);
    }

    // Self-update last: the update script restarts this service a few seconds after it starts.
    match crate::update::check(&client, &mut st, sys, &store.dir, now).await {
        Ok(Some(m)) => tracing::info!("{m}"),
        Ok(None) => {}
        Err(e) => out.problems.push(format!("agent update: {e:#}")),
    }

    st.last_sync = Some(Utc::now());
    st.last_error = None;
    out.next_secs = st.poll_interval_secs;
    store.save(&st)?;
    crate::update::mark_healthy(&store.dir);
    Ok(out)
}

/// The recovery path (`/device/v1/recover/*`): renew an expired certificate within the grace
/// window and carry on; otherwise collect and run pending unenroll or wipe commands.
async fn recover(
    store: &Store,
    sys: &dyn Sys,
    plugins: &[Box<dyn Plugin>],
    mut st: State,
    client: &net::Client,
) -> Result<Round> {
    match cert::renew(store, &mut st, client, "/device/v1/recover/renew").await {
        Ok(until) => {
            tracing::info!(%until, "expired device certificate replaced through the recovery path");
            return Box::pin(round_locked(store, sys, plugins)).await;
        }
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "recovery renewal refused; collecting unenroll and wipe only")
        }
    }
    let now = Utc::now();
    let path = format!(
        "/device/v1/recover/commands?km={}",
        st.trust.manifest_version()
    );
    let r: SyncResponse = client
        .get(&path, None)
        .await?
        .ok()
        .context("the server no longer accepts this device's certificate, even for recovery")?
        .json()?;
    let mut out = Round::default();
    // Only commands come this way; the held policy stays as it is.
    let mut tmp = st.clone();
    let o = sync::apply(&mut tmp, &r, sys.platform(), now);
    st.trust = tmp.trust;
    st.seen_commands = tmp.seen_commands;
    out.problems = o.problems;
    out.problems
        .push("device certificate expired too long ago: re-enrollment needed".into());
    let mut acks = o.acks;
    for c in o
        .commands
        .iter()
        .filter(|c| matches!(c.command_type, CommandType::Unenroll | CommandType::Wipe))
    {
        let (status, detail) = run_command(sys, plugins, &store.dir, &mut st, c, &mut out);
        out.commands_run.push((c.command_type, status));
        acks.push(sync::result(c.command_id, status, &detail, Utc::now()));
    }
    st.last_error = Some(
        "re-enrollment needed: the device certificate expired more than the grace window ago"
            .into(),
    );
    store.save(&st)?;
    if !acks.is_empty() {
        client
            .post("/device/v1/recover/acks", &AckRequest { results: acks })
            .await?
            .ok()?;
    }
    if out.unenrolled {
        out.problems
            .extend(crate::admin_access::end_all(&store.dir, sys, Utc::now()));
        store.clear()?;
        remove_agent(sys, &mut out);
    }
    out.next_secs = st.poll_interval_secs.max(3600);
    Ok(out)
}

/// After an acknowledged unenroll: start removing the agent's own package.
fn remove_agent(sys: &dyn Sys, out: &mut Round) {
    if !out.remove_agent {
        return;
    }
    match crate::selfremove::start(sys) {
        Ok(m) => tracing::info!("{m}"),
        Err(e) => out.problems.push(format!("self-uninstall: {e}")),
    }
}

/// A local account name as the unlock command accepts it (no shell or PowerShell metacharacters).
fn account_name(s: &str) -> Option<&str> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-$".contains(c));
    ok.then_some(s)
}

fn run_command(
    sys: &dyn Sys,
    plugins: &[Box<dyn Plugin>],
    dir: &std::path::Path,
    st: &mut State,
    c: &Command,
    out: &mut Round,
) -> (CommandStatus, String) {
    let linux = sys.platform() == mdm_core::Platform::Linux;
    // Same params as on Android: `title` (optional) and `body`.
    let param = |k: &str| {
        c.params
            .get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .chars()
            .take(2000)
            .collect::<String>()
    };
    let (title, body) = (param("title"), param("body"));
    let title = if title.is_empty() {
        "Message from IT".to_string()
    } else {
        title
    };
    let text = if body.is_empty() {
        String::new()
    } else {
        format!("{title}: {body}")
    };
    let run = |prog: &str, args: &[&str]| match sys.run(prog, args) {
        Ok(o) if o.ok() => (CommandStatus::Done, String::new()),
        Ok(o) => (
            CommandStatus::Failed,
            format!("{prog} exited {}: {}", o.code, o.text()),
        ),
        Err(e) => (CommandStatus::Failed, format!("{prog}: {e}")),
    };
    match c.command_type {
        CommandType::Sync => (CommandStatus::Done, String::new()),
        CommandType::Message if text.is_empty() => {
            (CommandStatus::Failed, "no message text".into())
        }
        CommandType::Message if linux => {
            // Logged-in terminals get it through wall; a headless server's screen (the system
            // console) gets it too, so it shows at a login prompt.
            let console = sys
                .run(
                    "sh",
                    &["-c", "printf '\\n%s\\n' \"$1\" > /dev/console", "sh", &text],
                )
                .is_ok_and(|o| o.ok());
            match run("wall", &[&text]) {
                // No `wall` (minimal embedded images): the console was the only screen.
                (CommandStatus::Failed, m) if m.starts_with("wall:") && console => {
                    (CommandStatus::Done, String::new())
                }
                r => r,
            }
        }
        CommandType::Message => run("msg.exe", &["*", "/TIME:3600", &text]),
        CommandType::Lock if linux => run("loginctl", &["lock-sessions"]),
        CommandType::Lock => run("tsdiscon.exe", &["console"]),
        CommandType::Reboot => {
            // Acknowledged first; the restart is a minute later.
            out.reboot_requested = true;
            if linux {
                match run("shutdown", &["-r", "+1", "MyDM: restart requested by IT"]) {
                    // No `shutdown` at all (BusyBox-based embedded images): reboot in a minute
                    // from a detached shell.
                    (CommandStatus::Failed, m) if m.starts_with("shutdown:") => run(
                        "sh",
                        &["-c", "(sleep 60; reboot) </dev/null >/dev/null 2>&1 &"],
                    ),
                    r => r,
                }
            } else {
                run(
                    "shutdown.exe",
                    &["/r", "/t", "60", "/c", "MyDM: restart requested by IT"],
                )
            }
        }
        CommandType::UnlockAccount => {
            let Some(name) = account_name(&param("account")).map(String::from) else {
                return (
                    CommandStatus::Failed,
                    "`account` must be a local account name".into(),
                );
            };
            if linux {
                // Failed-login lockouts (pam_faillock); a password locked on purpose stays locked.
                run("faillock", &["--user", &name, "--reset"])
            } else {
                let ps = format!(
                    "$u = [ADSI]'WinNT://./{name},user'; if (-not $u.Path) {{ throw 'no such account' }};                      if ($u.IsAccountLocked) {{ $u.IsAccountLocked = $false; $u.SetInfo(); 'unlocked' }} else {{ 'not locked' }}"
                );
                run(
                    "powershell.exe",
                    &["-NoProfile", "-NonInteractive", "-Command", &ps],
                )
            }
        }
        CommandType::PauseKiosk => {
            let minutes = c
                .params
                .get("minutes")
                .and_then(|m| m.as_i64())
                .unwrap_or(-1);
            if !(0..=1440).contains(&minutes) {
                return (CommandStatus::Failed, "`minutes` must be 0-1440".into());
            }
            match crate::kiosk_unlock::pause(dir, minutes, Utc::now()) {
                Ok(Some(until)) => (CommandStatus::Done, format!("kiosk paused until {until}")),
                Ok(None) => (CommandStatus::Done, "kiosk pause ended".into()),
                Err(e) => (CommandStatus::Failed, format!("{e:#}")),
            }
        }
        CommandType::GrantAdmin | CommandType::RevokeAdmin => {
            let setting = crate::admin_access::setting(&held_merged(st, sys.platform()));
            if c.command_type == CommandType::GrantAdmin {
                crate::admin_access::grant_command(dir, sys, setting.as_ref(), c, Utc::now())
            } else {
                crate::admin_access::revoke_command(dir, sys, c, Utc::now())
            }
        }
        CommandType::AppControlTrain => {
            crate::app_control::train_command(dir, sys, &c.params, Utc::now())
        }
        CommandType::AppControlAllow => {
            crate::app_control::allow_command(dir, &c.params, Utc::now())
        }
        CommandType::AppControlSuspend => {
            crate::app_control::suspend_command(dir, &c.params, Utc::now())
        }
        CommandType::UpdateAgent => {
            // Checked at the end of this round instead of within the hour (contract §14).
            st.update.checked_at = None;
            (
                CommandStatus::Done,
                "looking for an agent update in this round".into(),
            )
        }
        CommandType::ComplianceCheck => {
            let id = c.params.get("setting_id").and_then(|v| v.as_str());
            match crate::compliance_profile::force(&mut st.applied, id) {
                0 => (
                    CommandStatus::Done,
                    "no compliance profile on this device".into(),
                ),
                n => (
                    CommandStatus::Done,
                    format!("{n} compliance profile(s) will be tested in this round"),
                ),
            }
        }
        CommandType::Unenroll => {
            // `params.settings: "keep"` leaves the hardening in place (contract §21).
            let (kept, errors) = match crate::kept::SettingsMode::from_params(&c.params) {
                crate::kept::SettingsMode::Keep => match crate::kept::keep_and_remove_rest(
                    dir,
                    plugins,
                    sys,
                    &mut st.applied,
                    c.command_id,
                    st.device_id,
                ) {
                    Ok(r) => r,
                    // The undo records could not be saved: refuse rather than keep settings
                    // nobody could undo later. The device stays enrolled.
                    Err(e) => {
                        return (
                            CommandStatus::Failed,
                            format!("could not save the kept settings: {e:#}"),
                        )
                    }
                },
                crate::kept::SettingsMode::Remove => {
                    (vec![], plugins::remove_all(plugins, sys, &mut st.applied))
                }
            };
            // App control's pins and policies go with the agent (never kept on unenroll).
            let errors: Vec<String> = errors
                .into_iter()
                .chain(crate::app_control::teardown_all(sys))
                .collect();
            out.unenrolled = true;
            out.remove_agent = !c
                .params
                .get("keep_agent")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut detail = vec![];
            if !kept.is_empty() {
                detail.push(format!("settings kept: {}", kept.join(", ")));
            }
            if !errors.is_empty() {
                detail.push(format!(
                    "some settings could not be undone: {}",
                    errors.join("; ")
                ));
            }
            (CommandStatus::Done, detail.join("; "))
        }
        other => (
            CommandStatus::Unsupported,
            format!("`{}` is not available on this platform yet", other.as_str()),
        ),
    }
}

/// The merged policy from what is held (already verified).
pub fn held_merged(st: &State, platform: mdm_core::Platform) -> mdm_core::policy::MergedPolicy {
    let refs: Vec<mdm_core::policy::PolicyRef> = st
        .group_manifests
        .values()
        .flat_map(|g| g.policies.iter().cloned())
        .collect();
    let held: Vec<mdm_core::policy::PolicyVersion> = st.policies.values().cloned().collect();
    mdm_core::policy::merge(&refs, &held, platform)
}

/// Apply the held, already verified policy without the server (PLAN.md, "devices keep working
/// alone"): used when a round fails, so settings changed by hand are put back while offline.
pub fn enforce_offline(
    store: &Store,
    sys: &dyn Sys,
    plugins: &[Box<dyn Plugin>],
) -> Result<Vec<mdm_core::api::SettingReport>> {
    let _lock = store.lock()?;
    let mut st = store.load()?.context("not enrolled")?;
    let refs: Vec<mdm_core::policy::PolicyRef> = st
        .group_manifests
        .values()
        .flat_map(|g| g.policies.iter().cloned())
        .collect();
    let held: Vec<mdm_core::policy::PolicyVersion> = st.policies.values().cloned().collect();
    let mut merged = mdm_core::policy::merge(&refs, &held, sys.platform());
    let marked = crate::appstore::mark(&store.dir, &mut merged);
    crate::content::attach(&store.dir, &mut merged);
    crate::compliance_profile::prepare(&mut merged, &st.device_id.to_string(), &st.applied);
    let reports = plugins::apply_all(plugins, sys, &merged, &mut st.applied);
    for p in crate::app_control::configure(&store.dir, sys, &merged) {
        tracing::warn!(problem = %p, "app control");
    }
    crate::appstore::settle(&store.dir, &merged, &reports, &marked);
    st.last_settings = reports.clone();
    st.last_checked_at = Some(Utc::now());
    store.save(&st)?;
    Ok(reports)
}

/// Run forever: rounds at the poll interval, exponential backoff with jitter on failure.
pub async fn run(store: &Store, sys: &dyn Sys) -> Result<()> {
    // Renamed binaries (names.rs): an older agent's rollback may have put itself back beside us.
    crate::names::hand_over_after_rollback(&store.dir);
    crate::names::remove_stale_old_binary(&store.dir);
    crate::names::watch_for_rollback(store.dir.clone());
    let plugins = plugins::all();
    let mut failures: u32 = 0;
    // MQTT push wakes the loop early; it only nudges, the round verifies everything.
    let nudge = std::sync::Arc::new(tokio::sync::Notify::new());
    let push = crate::push::run(store, nudge.clone());
    tokio::pin!(push);
    // The user's apps (tray, `mydm-agent status`) read status and ask for a round here.
    let os: std::sync::Arc<dyn Sys> = std::sync::Arc::new(crate::sys::OsSys::new());
    let local = crate::local::Local::new(store.dir.clone(), nudge.clone(), os.clone());
    // Temporary admin rights end on time, with or without the server.
    tokio::spawn(crate::admin_access::watch(
        Store::new(store.dir.clone()),
        os,
    ));
    {
        let local = local.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::local::serve(local).await {
                tracing::warn!(error = %format!("{e:#}"), "local socket stopped");
            }
        });
    }
    // The sign-in surfaces (credential provider, PAM module) hand typed MyDM credentials here.
    crate::signin::spawn(store.dir.clone());
    loop {
        // Installed before enrollment (packages start the service): wait for `mydm-agent enroll`.
        if store.load().ok().flatten().is_none() {
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        local.set_syncing(true);
        let result = round(store, sys, &plugins).await;
        local.set_syncing(false);
        let wait = match result {
            Ok(r) => {
                failures = 0;
                tracing::info!(
                    not_modified = r.not_modified,
                    commands = r.commands_run.len(),
                    settings = r.settings.len(),
                    problems = r.problems.len(),
                    "sync done"
                );
                if r.unenrolled {
                    tracing::info!("unenrolled; stopping");
                    return Ok(());
                }
                r.next_secs
            }
            Err(e) => {
                failures += 1;
                tracing::warn!(error = %format!("{e:#}"), failures, "sync failed");
                let lock = store.lock();
                if let (Ok(_), Ok(Some(mut st))) = (&lock, store.load()) {
                    st.last_error = Some(format!("{e:#}"));
                    let _ = store.save(&st);
                }
                drop(lock);
                match enforce_offline(store, sys, &plugins) {
                    Ok(r) => tracing::info!(settings = r.len(), "held policy enforced offline"),
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "offline enforcement failed")
                    }
                }
                // Retry with backoff, but come back at least every 15 minutes: that is also the
                // offline drift check. The policy's longer cap is for phones on battery.
                let n = agent_config::numbers(None);
                backoff(n.backoff_start_secs, n.backoff_cap_secs.min(900), failures)
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
            _ = nudge.notified() => {}
            _ = &mut push => {}
        }
    }
}

/// Exponential backoff with up to 20 % jitter.
pub fn backoff(start: u64, cap: u64, failures: u32) -> u64 {
    let base = start
        .saturating_mul(1u64 << failures.saturating_sub(1).min(20))
        .min(cap);
    let jitter = (rand_u64() % (base / 5 + 1)) as i64 - (base / 10) as i64;
    (base as i64 + jitter).max(1) as u64
}

fn rand_u64() -> u64 {
    let n = Utc::now().timestamp_subsec_nanos() as u64;
    n.wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407)
}
