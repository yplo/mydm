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
use chrono::{DateTime, Utc};
use mdm_core::api::{
    AckRequest, CommandResult, ComplianceReport, DeviceEvent, EnrollRequest, EnrollResponse,
    InventoryReportResponse, SyncResponse,
};
use mdm_core::envelope::TrustStore;
use mdm_core::local::{RoundError, RoundStep};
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

/// Enrollment for the person who signs in through the sign-in broker (`enroll --signin`).
pub struct SigninMode {
    /// Also open the page in a browser (desktops); the address, code and QR are printed always.
    pub browser: bool,
}

pub async fn enroll(store: &Store, sys: &dyn Sys, a: EnrollArgs) -> Result<State> {
    enroll_with(store, sys, a, None).await
}

/// [`enroll`], with the token's enrollment going through a person's sign-in when `signin` is set
/// (contract §34): the token makes a sign-in request and the ticket enrolls the device.
pub async fn enroll_with(
    store: &Store,
    sys: &dyn Sys,
    a: EnrollArgs,
    signin: Option<SigninMode>,
) -> Result<State> {
    let before = store.load()?;
    if before.is_some() && !a.reenroll {
        bail!("this device is already enrolled (use --reenroll to replace the enrollment)");
    }
    // What this agent did on this machine (certificates it added, apps it installed) is a fact of the
    // machine, not of the enrollment: kept, so that the new enrollment still undoes it when its policy
    // drops the setting. Without it, an earlier enrollment's roots and blocks stayed for good.
    let applied = before.map(|old| old.applied).unwrap_or_default();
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
            revoked: net::NO_REVOKED,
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
    let hostname = crate::inventory::hostname();
    let serial = inv
        .get("hardware")
        .and_then(|h| h["serial"].as_str())
        .map(String::from);
    let os_version = crate::inventory::os_version();
    let signin_ticket = match &signin {
        Some(mode) => Some(
            crate::signin_broker::enrollment_ticket(
                &server,
                https.then_some(roots.as_slice()),
                &a.token,
                &crate::signin_broker::Device {
                    platform: sys.platform(),
                    hostname: hostname.as_deref(),
                    os_version: os_version.as_deref(),
                    serial: serial.as_deref(),
                },
                mode.browser,
            )
            .await?,
        ),
        None => None,
    };
    let req = EnrollRequest {
        token: if signin_ticket.is_some() {
            String::new()
        } else {
            a.token.trim().to_string()
        },
        signin_ticket,
        platform: sys.platform(),
        hostname,
        serial,
        os_version,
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
        last_good_time: None,
        last_good_mono: None,
        time_asked_mono: None,
        clock: None,
        disk_pin_change: None,
        accounts_checked_at: None,
        round_version: None,
        manifest_again: false,
        server,
        ca_sha256: a.ca_sha256,
        root_cas: roots,
        server_trust: None,
        server_trust_done: 0,
        device_id: e.device_id,
        tenant_id: e.tenant_id,
        credential: e.device_credential,
        cert_chain: e.certificate_chain,
        device_key,
        trust,
        etag: None,
        group_revisions: Default::default(),
        group_manifests: Default::default(),
        membership_counter: None,
        policies: Default::default(),
        seen_commands: Default::default(),
        merged_sha256: None,
        discovery_at: None,
        server_device_api: vec![],
        poll_interval_secs: e.poll_interval_secs.map(u64::from).unwrap_or(300),
        mqtt_port: None,
        report_games: false,
        applied,
        offline_secret: e.offline_secret,
        inventory_hashes: Default::default(),
        inventory_at: None,
        inventory_host: None,
        last_sync: None,
        last_ok_started: None,
        last_error: None,
        reenroll_since: None,
        last_settings: vec![],
        last_checked_at: None,
        allow_http: a.allow_http,
        vault: Default::default(),
    };
    if sys.platform() == mdm_core::Platform::Windows {
        plugins::shortcuts::release(sys);
    }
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
    /// This computer is being erased (contract §53).
    pub erasing: bool,
    /// Only the recovery path answered: the held policy was not applied in this round.
    pub recovery_only: bool,
    /// Credential vault rotations this round: (account, new version, reason).
    pub rotated: Vec<(String, i64, mdm_core::vault::RotateReason)>,
    /// Seconds until the next round.
    pub next_secs: u64,
    /// The server is crowded and asked for the next round no sooner than this (contract §37).
    pub next_check_in: Option<u64>,
    /// Packages wait for their turn to download: the server said to ask again after this long
    /// (contract §37.1).
    pub retry_download: Option<u64>,
}

const INVENTORY_EVERY_SECS: i64 = 6 * 3600;

/// Every few hours, and at once when the computer has another host name: on Windows a new name
/// (contract §65) counts only after a restart, long after the command's own round.
fn inventory_due(st: &State, now: DateTime<Utc>, host: Option<&str>) -> bool {
    st.inventory_at
        .is_none_or(|t| (now - t).num_seconds() > INVENTORY_EVERY_SECS)
        || (host.is_some() && host != st.inventory_host.as_deref())
}
const DISCOVERY_EVERY_HOURS: i64 = 24;

/// Ask for signed time and act on it (crate::clock); problems go into the round's list.
/// The held policy's `mdm.signed_time@1`, or its defaults.
fn signed_time_setting(st: &State, sys: &dyn Sys) -> mdm_core::signed_time::Setting {
    let merged = held_merged(st, sys.platform());
    mdm_core::signed_time::Setting::from_value(
        merged
            .settings
            .iter()
            .find(|m| m.setting.setting_type == mdm_core::signed_time::SETTING)
            .map(|m| &m.setting.value),
    )
}

async fn signed_time(
    store: &Store,
    sys: &dyn Sys,
    st: &mut State,
    key: Option<&str>,
    sanity: &crate::clock::Sanity,
    out: &mut Round,
) {
    let setting = signed_time_setting(st, sys);
    let r = match net::time_client_for(st, key) {
        Ok(c) => crate::clock::signed(&c, st, sys, &setting, sanity).await,
        Err(e) => Err(e),
    };
    match r {
        Ok(o) => {
            if let Some(c) = o.corrected {
                tracing::info!(from = %c.from, to = %c.to, "clock corrected");
            }
            // Run the rest of the round on the corrected or signed time.
            crate::clock::check(st);
        }
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "signed time");
            out.problems.push(format!("signed time: {e:#}"));
        }
    }
    let _ = store;
}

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
    crate::update::new_version(&mut st, net::AGENT_VERSION);
    // For troubleshooting (log level debug, mdm.agent_storage@1): one line per round.
    tracing::debug!(device = %st.device_id, "sync round starting");
    // App control keeps its book next to the state (also for undoing its pins on unenroll).
    crate::app_control::runtime_for(&store.dir);
    let mut key = store.key_of(&st)?;
    // Wrong clocks (contract §33): an impossible clock is replaced by the known floor for the
    // agent's own checks, and signed time is asked for when it is impossible or once a day.
    let sanity = crate::clock::check(&st);
    let mut out = Round::default();
    let mut time_asked = false;
    if crate::clock::due(&st, &sanity, &signed_time_setting(&st, sys)) {
        time_asked = true;
        signed_time(store, sys, &mut st, key.as_deref(), &sanity, &mut out).await;
    }
    let now = crate::clock::now();
    // A one-time start from the network that was used or ran out: the console shows it now.
    crate::network_boot::tick(sys, &store.dir, now);
    let ended = crate::network_boot::ended(&store.dir);
    if crate::network_boot::changed(sys, &store.dir) || ended {
        st.inventory_at = None;
    }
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

    let path = format!(
        "/device/v1/sync?km={}&st={}",
        // One back: the held manifest comes again (`update::new_version`).
        st.trust.manifest_version() - i64::from(st.manifest_again),
        st.server_trust_done
    );
    let resp = match client.get(&path, st.etag.as_deref()).await {
        Ok(r) => r,
        Err(e) => {
            // A certificate that looks expired or not yet valid: the clock may be wrong. Ask for
            // signed time now, so the next round runs on it.
            if !time_asked && crate::clock::is_date_error(&e) {
                signed_time(store, sys, &mut st, key.as_deref(), &sanity, &mut out).await;
                store.save(&st)?;
            }
            return Err(e);
        }
    };
    out.next_check_in = resp.next_check_in;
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
            group_membership: None,
            policies: vec![],
            commands: vec![],
            cursor: String::new(),
            poll_interval_secs: st.poll_interval_secs as u32,
            server_trust: None,
        }
    } else {
        let etag = resp.etag.clone();
        let r = resp.ok()?.json()?;
        st.etag = etag;
        r
    };
    crate::round_status::step(RoundStep::Policy);
    let held_before = (!out.not_modified).then(|| held_merged(&st, sys.platform()));
    let o = sync::apply(&mut st, &r, sys.platform(), now);
    let changes = held_before.map_or(0, |b| {
        crate::round_status::changes(&b, &held_merged(&st, sys.platform()))
    });
    out.problems = o.problems.clone();
    // The server's root CA is being replaced (contract §50).
    if let Some(Err(e)) = r
        .server_trust
        .as_ref()
        .map(|env| crate::server_trust::take(&mut st, env, now))
    {
        out.problems.push(e);
    }
    crate::server_trust::finish(&mut st, key.as_deref()).await;

    // Commands.
    let mut acks: Vec<CommandResult> = o.acks;
    let mut erase = None;
    for c in &o.commands {
        let (status, detail) = if c.command_type == CommandType::Wipe {
            match wipe(&client, "/device/v1", sys, &mut st, c, &mut erase, &mut out).await {
                Some(r) => r,
                None => continue,
            }
        } else {
            run_command(sys, plugins, &store.dir, &mut st, c, &mut out)
        };
        if status == CommandStatus::Pending {
            continue; // a removal notice runs: acknowledged when it is carried out
        }
        out.commands_run.push((c.command_type, status));
        acks.push(sync::result(c.command_id, status, &detail, Utc::now()));
    }
    // A removal notice whose command the server no longer hands out is over.
    let handed: Vec<_> = o.commands.iter().map(|c| c.command_id).collect();
    if !out.not_modified {
        if let Err(e) = crate::removal::settle(&store.dir, &handed) {
            out.problems.push(format!("removal notice: {e:#}"));
        }
    }
    // Keep the seen-command list before acking, so a crash never runs a command twice.
    store.save(&st)?;
    // The windows and the store read the saved state: whoever asked for this round has the answer.
    crate::round_status::checked(changes);
    if !acks.is_empty() {
        let sent = send_acks(&client, "/device/v1/acks", acks).await;
        if let Some(p) = erase {
            return finish_erase(store, sys, st, p, sent, out);
        }
        sent?;
    }
    if out.unenrolled {
        out.problems
            .extend(crate::admin_access::end_all(&store.dir, sys, Utc::now()));
        store.clear()?;
        remove_agent(sys, &mut out);
        return Ok(out);
    }

    // The signed discovery document, once a day: which device API versions the server serves
    // and whether ours is going away (contract §8).
    if st
        .discovery_at
        .is_none_or(|t| (now - t).num_hours() >= DISCOVERY_EVERY_HOURS)
    {
        match crate::discovery::check(&client, &st.trust, now).await {
            Ok(d) => {
                st.discovery_at = Some(now);
                st.server_device_api = d.offered;
                out.problems.extend(d.warning);
            }
            Err(e) => tracing::info!(error = %format!("{e:#}"), "discovery not used"),
        }
    }
    // Temporary admin rights: report requests, grants and removals; learn decisions.
    if let Err(e) = crate::admin_access::sync(&client, &store.dir).await {
        out.problems.push(format!("admin rights requests: {e:#}"));
    }
    // App control: what training and audit saw, blocks, users' requests and their decisions.
    if let Err(e) = crate::app_control::sync(&client, &store.dir).await {
        out.problems.push(format!("app control reports: {e:#}"));
    }
    // USB control: devices plugged in, blocks, users' requests and their decisions (§59).
    if let Err(e) = crate::usb_control::sync(&client, &store.dir).await {
        out.problems.push(format!("USB reports: {e:#}"));
    }
    // Listening ports: which were used and from where (docs/design/listening-ports.md).
    if let Err(e) = crate::ports::sync(&client, &store.dir).await {
        out.problems.push(format!("listening ports: {e:#}"));
    }
    // Ransomware protection: programs stopped or reported since the last round (contract §47).
    if let Err(e) = crate::ransomware::sync(&client, &store.dir).await {
        out.problems.push(format!("ransomware reports: {e:#}"));
    }
    // Temporary passwords: changed by the person, or run out (contract §40).
    if let Err(e) = crate::password_reset::sync(&client, &store.dir).await {
        out.problems.push(format!("password resets: {e:#}"));
    }
    // Sign-in factors: report use, then fetch what this device needs to check them offline
    // (contract §35).
    if let Err(e) = crate::signin_factors::sync(&client, &store.dir, &st).await {
        out.problems.push(format!("sign-in factors: {e:#}"));
    }
    // Silent single sign-on: keep the sessions of people signed in to the OS (contract §41).
    crate::device_sso::tick(&store.dir, sys, true).await;

    // MyDM answered: a relaxation by the network troubleshooter ends, so this round applies
    // the whole policy again, and its reports go to the server (docs/design/network-troubleshooter.md).
    crate::netcheck::contact(&store.dir);
    let net_reports = crate::netcheck::pending_reports(&store.dir);
    if !net_reports.is_empty() {
        let body = mdm_core::netcheck::Reports {
            reports: net_reports,
        };
        match client.post("/device/v1/network-reports", &body).await {
            // An older server answers 404: keep them for `mydm-agent netcheck`.
            Ok(r) if r.status.is_success() => crate::netcheck::reports_sent(&store.dir),
            Ok(_) => {}
            Err(e) => out.problems.push(format!("network reports: {e:#}")),
        }
    }

    // Policy.
    let mut round_gate: Option<std::sync::Arc<crate::schedule::Gate>> = None;
    if let Some(m) = &o.merged {
        // App store requests first (they decide which offered packages to fetch), then
        // packages, so app settings can install from the local cache.
        let mut m = m.clone();
        // Driver offers and downloads depend on this PC's hardware: read it once per process.
        crate::drivers::ensure_read(sys, &m);
        crate::fwupd::ensure_read(sys, &m);
        crate::appstore::without_store(&mut m, sys.platform());
        crate::store_restart::required(&store.dir, sys, &m, &st.applied);
        let marked = crate::appstore::mark(&store.dir, &mut m);
        crate::appstore::mark_updates(&mut m, &st.applied);
        plugins::applications::components::mark(sys, &mut m, &st.applied);
        plugins::applications::package_set::mark(sys, &mut m);
        // Installers deleted for space come back once their setting needs them (crate::storage).
        crate::storage::settle(&store.dir, &m, &st.last_settings);
        // What happens to each app, for the store and the tray, until this block ends.
        let _steps = crate::progress::begin(crate::content::steps(&m));
        let fetched = crate::content::fetch(&client, &store.dir, &m).await;
        out.problems.extend(fetched.problems);
        out.retry_download = fetched.retry_after;
        crate::content::attach(&store.dir, &mut m);
        crate::appstore::starting(
            &store.dir,
            &mut m,
            &marked,
            &crate::store_restart::boot(sys),
        );
        crate::compliance_profile::prepare(&mut m, &st.device_id.to_string(), &st.applied);
        plugins::services::set_context(plugins::services::Context {
            online: true,
            last_ok: Some(now.timestamp()),
            now: Utc::now().timestamp(),
            safe_apply_minutes: agent_config::numbers(Some(&m)).safe_apply_minutes,
        });
        // Business hours and activity holds for the plugins that install updates.
        let gate = std::sync::Arc::new(crate::schedule::Gate::load(&store.dir, sys, &m));
        // Asking the person before an update closes an app or the computer restarts (contract §56).
        let prompts = std::sync::Arc::new(crate::install_prompts::Gate::load(
            &store.dir,
            sys,
            &m,
            Utc::now(),
        ));
        // Install plans: ask about new versions before installing them (contract §38).
        let plan = std::sync::Arc::new(
            crate::install_plan::Gate::prepare(&client, &st, &store.dir, &m).await,
        );
        crate::app_control::before_installs(&store.dir, sys, &m);
        let versions =
            crate::store_history::Before::note(sys, &m, &st.applied, crate::clock::now());
        {
            let _current = crate::schedule::enter(gate.clone());
            let _plan = crate::install_plan::enter(plan.clone());
            let _prompts = crate::install_prompts::enter(prompts.clone());
            // What the settings need first (contract §48), then the settings.
            let setup = crate::device_setup::prepare(&store.dir, sys, &m, now);
            let setup_changed = setup.changed;
            let _setup = crate::device_setup::enter(setup);
            let _vault = crate::credentials::enter(&m, &st.vault);
            crate::plugins::server_access::note_own_server(sys, &st.server);
            // Driver packages nothing needs any more (contract §76), before new ones come.
            if crate::driver_store::round(&store.dir, sys, &m, &mut st.applied, now) {
                st.inventory_at = None;
            }
            crate::app_origin::remember_own(&store.dir);
            out.settings = plugins::apply_all(plugins, sys, &m, &mut st.applied);
            crate::content::say_waiting(&mut out.settings, &m, &fetched.waiting);
            if crate::device_setup::settle(&store.dir, sys, &m, &st.applied, now) || setup_changed {
                // The console shows what was set up or waits now, not with the next inventory.
                st.inventory_at = None;
            }
        }
        plan.settle(&out.settings);
        schedule_report(&mut out.settings, &gate);
        crate::store_restart::after_apply(&store.dir, &m, &st.applied, &marked);
        if let Some(r) =
            crate::schedule::restart_round_asking(&store.dir, sys, &gate, Some(&prompts))
        {
            tracing::info!(restart = %r, "update schedule");
        }
        prompts.finish();
        prompts.report(&mut out.settings);
        crate::store_restart::report(&store.dir, sys, &mut out.settings);
        round_gate = Some(gate);
        // MyDM's own service: recovery, service SID, state folder (contract §26.2).
        let p = crate::protection::setting(&m);
        out.problems.extend(crate::protection::baseline(
            sys,
            &store.dir,
            p.service_lock,
            p.report_only,
            now.timestamp(),
        ));
        // "MyDM App Store" in the Start or app menu, unless the admin turned the store off.
        out.problems.extend(crate::store_launcher::apply(
            sys,
            crate::local::ui_options(&m).show_app_store,
        ));
        // What this agent installed for which catalog app: app control's origin rules.
        let before = crate::app_origin::deviations(&store.dir);
        out.problems
            .extend(crate::app_origin::update(&store.dir, sys, &st.applied));
        if !crate::app_origin::deviations(&store.dir).is_subset(&before) {
            // A program that came later: the admin hears of it now, not with the next inventory.
            st.inventory_at = None;
        }
        // Where new apps came from and what came with them.
        out.problems
            .extend(crate::provenance::observe(&store.dir, sys, &m, now));
        // App control: the lists of every held setting together, pins, the program watcher.
        out.problems
            .extend(crate::app_control::configure(&store.dir, sys, &m));
        // USB control: the winning setting, standing enforcement, every device present (§59).
        out.problems
            .extend(crate::usb_control::configure(&store.dir, sys, &m));
        // Listening ports: list and count them, and close them where the policy says so.
        out.problems
            .extend(crate::ports::configure(&store.dir, sys, &m));
        out.problems.extend(crate::ransomware::configure(
            &store.dir, sys, &m, &st.server,
        ));
        st.last_settings = out.settings.clone();
        st.last_checked_at = Some(Utc::now());
        // Saved before the next request: what the plugins changed and what was there before must
        // survive a round that ends here, above all when a setting just cut the device off from
        // the server (safe apply, contract §26.1). The store reads the saved state too: between the
        // two an app just installed would show as not installed.
        store.save(&st)?;
        crate::store_history::record(
            &store.dir,
            sys,
            crate::store_history::Round {
                before: versions,
                merged: &m,
                applied: &st.applied,
                reports: &out.settings,
                marked: &marked,
            },
            crate::clock::now(),
        );
        crate::appstore::settle(&store.dir, &m, &out.settings, &marked);
        if let Err(e) = crate::signin_factors::note_setting(
            &store.dir,
            crate::signin_factors::setting_of(&m).as_ref(),
            Utc::now(),
        ) {
            out.problems.push(format!("sign-in factors: {e:#}"));
        }
        crate::content::prune(&store.dir, &m);
        // Log controls every round, the storage budget at most hourly.
        crate::storage::apply_logging(&crate::storage::Controls::of(Some(&m)), Utc::now());
        crate::storage::run(
            &store.dir,
            &crate::state::log_dir(),
            &m,
            &out.settings,
            Utc::now(),
            false,
        );
    }
    // Scripts: bodies for queued runs and assigned scripts, then finished runs and their acks.
    {
        crate::scripts::runtime_for(&store.dir);
        let platform = crate::scripts::platform_name(sys);
        let held;
        let merged = match &o.merged {
            Some(m) => Some(m),
            None => {
                held = held_merged(&st, sys.platform());
                Some(&held)
            }
        };
        out.problems
            .extend(crate::scripts::fetch(&client, &store.dir, merged, platform).await);
        let (acks, problems) = crate::scripts::upload(&client, &store.dir).await;
        out.problems.extend(problems);
        if !acks.is_empty() {
            match client
                .post(
                    "/device/v1/acks",
                    &AckRequest {
                        results: acks.clone(),
                    },
                )
                .await
                .and_then(|r| r.ok())
            {
                Ok(_) => crate::scripts::acked(&store.dir, &acks),
                Err(e) => out.problems.push(format!("script acks: {e:#}")),
            }
        }
    }
    let numbers = agent_config::numbers(o.merged.as_ref());
    if let Some(p) = numbers.poll_interval_secs {
        st.poll_interval_secs = p;
    }
    if o.merged.is_some() {
        st.mqtt_port = numbers.mqtt_port;
        st.report_games = numbers.report_games;
    }
    crate::net::set_dns_memory_minutes(numbers.dns_memory_minutes);
    // Self-update: the outcome of an update this agent (or its predecessor) started.
    let mut update_events = vec![];
    if let Some(p) = crate::update::settle(&mut st, &store.dir, now) {
        tracing::warn!(problem = %p, "agent update");
        // The update script closed the trays before the install that failed.
        crate::tray_start::after_failed_update();
        update_events.push(DeviceEvent {
            event_type: "agent_update_failed".into(),
            at: now,
            data: serde_json::json!({"detail": p}),
        });
        out.problems.push(p);
    }
    crate::round_status::step(RoundStep::Reporting);
    // Offline codes used or refused since the last report (contract §27).
    let offline_events = crate::kiosk_unlock::pending_events(&store.dir);
    let prompt_events = crate::install_prompts::pending_events(&store.dir);
    let driver_events = crate::driver_store::pending_events(&store.dir);
    let elevation_events = crate::app_elevation::pending_events(&store.dir);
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
            .chain(offline_events.iter().cloned())
            .chain(prompt_events.iter().cloned())
            .chain(driver_events.iter().cloned())
            .chain(elevation_events.iter().cloned())
            .collect(),
    };
    client.post("/device/v1/reports", &report).await?.ok()?;
    crate::install_prompts::events_sent(&store.dir, &prompt_events);
    crate::driver_store::events_sent(&store.dir, &driver_events);
    crate::app_elevation::events_sent(&store.dir, &elevation_events);
    if let Err(e) = crate::kiosk_unlock::events_sent(&store.dir, offline_events.len()) {
        out.problems.push(format!("offline code events: {e:#}"));
    }
    // A code was used offline: a new offline secret, so the used one is spent for good
    // (contract §10, §27.5).
    if crate::kiosk_unlock::secret_due(&store.dir) {
        let before = st.clone();
        match rotate_offline_secret(&client, &mut st).await {
            Ok(()) => {
                store.save(&st)?;
                // Sign-in factors are sealed under a key from the offline secret (contract §35).
                if let Err(e) = crate::signin_factors::reseal(&store.dir, &before, &st) {
                    out.problems.push(format!("sign-in factors: {e:#}"));
                }
                if let Err(e) = crate::kiosk_unlock::secret_rotated(&store.dir) {
                    out.problems.push(format!("offline secret: {e:#}"));
                }
            }
            Err(e) => out.problems.push(format!("offline secret: {e:#}")),
        }
    }
    // Compliance profiles: the full per-rule results (docs/contracts/v1.md §20).
    out.problems
        .extend(crate::compliance_profile::upload(&client, &mut st.applied).await);

    // Credential vault: report the versions held, rotate what is due (escrow first).
    let merged = match &o.merged {
        Some(m) => m.clone(),
        None => held_merged(&st, sys.platform()),
    };
    let (mut accounts, vault_problems) = crate::credentials::targets(&merged, sys);
    out.problems.extend(vault_problems);
    // Break-glass codes (contract §27.3) are vault items too.
    accounts.extend(crate::credentials::breakglass_targets(&merged, &store.dir));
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
    if st.disk_pin_needed != d.pin_needed
        || st.disk_luks_setup != d.luks_setup
        || st.disk_pin_change != d.pin_change
    {
        st.disk_pin_needed = d.pin_needed;
        st.disk_luks_setup = d.luks_setup;
        st.disk_pin_change = d.pin_change;
        store.save(&st)?;
    }

    // Inventory, every few hours (only changed sections).
    let host = crate::inventory::hostname();
    if inventory_due(&st, now, host.as_deref()) {
        let mut all = crate::inventory::collect(sys);
        crate::inventory::add_clock(&mut all, st.clock.as_ref());
        crate::password_reset::add_inventory(&mut all, sys, &store.dir, &st);
        crate::app_origin::annotate(&mut all, &store.dir);
        crate::app_icons::annotate(&mut all, &store.dir, sys);
        if let Some(p) = crate::provenance::section(&store.dir) {
            all.insert(mdm_core::provenance::SECTION.into(), p);
        }
        if let Some(s) = crate::device_setup::section(&store.dir, sys) {
            all.insert(mdm_core::device_setup::SECTION.into(), s);
        }
        if let Some(s) = crate::driver_store::section(&store.dir, sys, &merged, &st.applied, now) {
            all.insert(mdm_core::driver_store::SECTION.into(), s);
        }
        crate::usb_control::take_inventory_due();
        if let Some(s) = crate::usb_control::inventory(&store.dir) {
            all.insert(mdm_core::usb_control::SECTION.into(), s);
        }
        crate::ports::take_inventory_due();
        if let Some(s) = crate::ports::inventory(&store.dir) {
            all.insert(mdm_core::ports::SECTION.into(), s);
        }
        crate::inventory::add_games(&mut all, sys, st.report_games, &st.inventory_hashes);
        let mut inv = crate::inventory::changed(all, &st.inventory_hashes);
        // Nothing changed since the last one: the server refuses a report without sections (400),
        // which would fail the round.
        if !inv.sections.is_empty() {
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
            crate::app_icons::send(&client, &store.dir, &r).await;
            st.inventory_hashes = r.hashes;
        }
        st.inventory_at = Some(now);
        st.inventory_host = host;
        st.accounts_checked_at = Some(now);
    } else if crate::password_reset::accounts_check_due(st.accounts_checked_at, now) {
        // Between inventories: an account made or changed since shows up in the console's
        // password reset within minutes, not at the next inventory (up to 6 hours).
        st.accounts_checked_at = Some(now);
        let mut one = std::collections::BTreeMap::new();
        crate::password_reset::add_inventory(&mut one, sys, &store.dir, &st);
        let inv = crate::inventory::changed(one, &st.inventory_hashes);
        if !inv.sections.is_empty() {
            match client
                .post("/device/v1/inventory", &inv)
                .await
                .and_then(|r| r.ok())
            {
                Ok(resp) => match resp.json::<InventoryReportResponse>() {
                    Ok(r) => st.inventory_hashes = r.hashes,
                    Err(e) => tracing::warn!(error = %format!("{e:#}"), "local accounts report"),
                },
                // Not worth failing the round: the next inventory carries it anyway.
                Err(e) => tracing::warn!(error = %format!("{e:#}"), "local accounts report"),
            }
        }
    }
    // A USB device came or went, or a port was opened or closed: that section goes alone, so the
    // console follows within a round (contract §59.4).
    let mut one = std::collections::BTreeMap::new();
    if crate::usb_control::take_inventory_due() {
        if let Some(v) = crate::usb_control::inventory(&store.dir) {
            one.insert(mdm_core::usb_control::SECTION.to_string(), v);
        }
    }
    if crate::ports::take_inventory_due() {
        if let Some(v) = crate::ports::inventory(&store.dir) {
            one.insert(mdm_core::ports::SECTION.to_string(), v);
        }
    }
    for (name, v) in one {
        let one = std::collections::BTreeMap::from([(name.clone(), v)]);
        let inv = crate::inventory::changed(one, &st.inventory_hashes);
        if inv.sections.is_empty() {
            continue;
        }
        match client
            .post("/device/v1/inventory", &inv)
            .await
            .and_then(|r| r.ok())
        {
            Ok(resp) => match resp.json::<InventoryReportResponse>() {
                Ok(r) => st.inventory_hashes = r.hashes,
                Err(e) => tracing::warn!(error = %format!("{e:#}"), section = %name, "inventory"),
            },
            // An older server refuses the section (400): the full inventory drops it.
            Err(e) => tracing::warn!(error = %format!("{e:#}"), section = %name, "inventory"),
        }
    }

    // How eBPF enforcement runs (BPF LSM on after a restart, programs refused by the verifier):
    // the section goes alone when it changed, so the console doesn't wait for the next inventory
    // (up to 6 hours). Unchanged, `changed` sends nothing.
    if sys.platform() == mdm_core::Platform::Linux && cfg!(target_os = "linux") {
        let mut one = std::collections::BTreeMap::new();
        one.insert(
            mdm_core::inventory::KERNEL_SECURITY_SECTION.to_string(),
            serde_json::to_value(crate::ebpf::inventory(crate::ebpf::controls()))
                .unwrap_or_default(),
        );
        let inv = crate::inventory::changed(one, &st.inventory_hashes);
        if !inv.sections.is_empty() {
            match client
                .post("/device/v1/inventory", &inv)
                .await
                .and_then(|r| r.ok())
            {
                Ok(resp) => match resp.json::<InventoryReportResponse>() {
                    Ok(r) => st.inventory_hashes = r.hashes,
                    Err(e) => tracing::warn!(error = %format!("{e:#}"), "kernel security report"),
                },
                // An older server refuses the section (400): the full inventory drops it.
                Err(e) => tracing::warn!(error = %format!("{e:#}"), "kernel security report"),
            }
        }
    }

    // Removal requests: the server's answer to an open one.
    if let Err(e) = crate::removal::refresh(&client, &store.dir, &merged).await {
        tracing::warn!(error = %format!("{e:#}"), "removal request");
    }

    // Windows 7: the Aero look once the graphics are rated (crate::aero).
    crate::aero::check(sys, &store.dir);

    // Self-update last: the update script restarts this service a few seconds after it starts.
    let gate = round_gate.unwrap_or_else(|| {
        std::sync::Arc::new(crate::schedule::Gate::load(
            &store.dir,
            sys,
            &held_merged(&st, sys.platform()),
        ))
    });
    match crate::update::check(&client, &mut st, sys, &store.dir, now, &gate).await {
        Ok(Some(m)) => tracing::info!("{m}"),
        Ok(None) => {}
        Err(e) => out.problems.push(format!("agent update: {e:#}")),
    }
    gate.save();

    st.last_sync = Some(crate::clock::now());
    st.last_ok_started = Some(now.timestamp());
    st.last_error = None;
    st.round_version = Some(net::AGENT_VERSION.into());
    st.manifest_again = false;
    st.reenroll_since = None;
    crate::contact_loss::contact(&store.dir);
    out.next_secs = st
        .poll_interval_secs
        .min(crate::removal::next_round(&store.dir).unwrap_or(u64::MAX));
    store.save(&st)?;
    crate::update::mark_healthy(&store.dir);
    Ok(out)
}

/// The recovery path (`/device/v1/recover/*`): renew an expired certificate within the grace
/// window and carry on; otherwise collect and run pending unenroll or wipe commands. The user is
/// told "Re-enrollment needed" only when the server gives that as the reason, not for a refusal
/// that may pass (no device CA set up, for example).
async fn recover(
    store: &Store,
    sys: &dyn Sys,
    plugins: &[Box<dyn Plugin>],
    mut st: State,
    client: &net::Client,
) -> Result<Round> {
    let why = match cert::renew(store, &mut st, client, "/device/v1/recover/renew").await {
        Ok(until) => {
            tracing::info!(%until, "expired device certificate replaced through the recovery path");
            return Box::pin(round_locked(store, sys, plugins)).await;
        }
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "recovery renewal refused; collecting unenroll and wipe only");
            if net::refused_with(&e, "reenrollment_needed") {
                st.reenroll_since.get_or_insert_with(Utc::now);
                "re-enrollment needed: the device certificate expired more than the grace window ago"
                    .to_string()
            } else {
                format!("the expired device certificate could not be replaced: {e:#}")
            }
        }
    };
    // Saved before anything else can fail.
    st.last_error = Some(why.clone());
    store.save(&st)?;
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
    let mut out = Round {
        recovery_only: true,
        ..Default::default()
    };
    // Only commands come this way; the held policy stays as it is.
    let mut tmp = st.clone();
    let o = sync::apply(&mut tmp, &r, sys.platform(), now);
    st.trust = tmp.trust;
    st.seen_commands = tmp.seen_commands;
    out.problems = o.problems;
    out.problems.push(why);
    let handed: Vec<_> = o.commands.iter().map(|c| c.command_id).collect();
    if let Err(e) = crate::removal::settle(&store.dir, &handed) {
        out.problems.push(format!("removal notice: {e:#}"));
    }
    let mut acks = o.acks;
    let mut erase = None;
    for c in o
        .commands
        .iter()
        .filter(|c| matches!(c.command_type, CommandType::Unenroll | CommandType::Wipe))
    {
        let (status, detail) = if c.command_type == CommandType::Wipe {
            let api = "/device/v1/recover";
            match wipe(client, api, sys, &mut st, c, &mut erase, &mut out).await {
                Some(r) => r,
                None => continue,
            }
        } else {
            run_command(sys, plugins, &store.dir, &mut st, c, &mut out)
        };
        if status == CommandStatus::Pending {
            continue; // a removal notice runs: acknowledged when it is carried out
        }
        out.commands_run.push((c.command_type, status));
        acks.push(sync::result(c.command_id, status, &detail, Utc::now()));
    }
    store.save(&st)?;
    if !acks.is_empty() {
        let sent = send_acks(client, "/device/v1/recover/acks", acks).await;
        if let Some(p) = erase {
            return finish_erase(store, sys, st, p, sent, out);
        }
        sent?;
    }
    if out.unenrolled {
        out.problems
            .extend(crate::admin_access::end_all(&store.dir, sys, Utc::now()));
        store.clear()?;
        remove_agent(sys, &mut out);
    }
    out.next_secs = st
        .poll_interval_secs
        .max(3600)
        .min(crate::removal::next_round(&store.dir).unwrap_or(u64::MAX));
    Ok(out)
}

/// Whether a `reboot` sent with `when: allowed` has something to wait for: business hours, or the
/// person's answer (Windows and Linux).
fn waits_for_leave(st: &State, sys: &dyn Sys) -> bool {
    let merged = held_merged(st, sys.platform());
    crate::schedule::schedule(&merged).is_some()
        || (matches!(
            sys.platform(),
            mdm_core::Platform::Windows | mdm_core::Platform::Linux
        ) && crate::install_prompts::setting(&merged).is_some())
}

/// `mdm.update_schedule@1`'s report says what it holds back right now.
fn schedule_report(reports: &mut [mdm_core::api::SettingReport], gate: &crate::schedule::Gate) {
    let held = gate.held();
    if held.is_empty() {
        return;
    }
    for r in reports
        .iter_mut()
        .filter(|r| r.setting_type.starts_with("mdm.update_schedule@"))
    {
        r.detail = Some(format!(
            "holding back {} item(s): {}",
            held.len(),
            held.join(", ")
        ));
    }
}

/// After an acknowledged unenroll: start removing the agent's own package.
fn remove_agent(sys: &dyn Sys, out: &mut Round) {
    if !out.remove_agent {
        return;
    }
    crate::tray_watch::hold(true);
    match crate::selfremove::start(sys) {
        Ok(m) => tracing::info!("{m}"),
        Err(e) => {
            crate::tray_watch::hold(false);
            out.problems.push(format!("self-uninstall: {e}"))
        }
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
    // FreeBSD takes the Unix paths (wall, shutdown) where they work there too.
    let freebsd = sys.platform() == mdm_core::Platform::Freebsd;
    let linux = sys.platform() == mdm_core::Platform::Linux || freebsd;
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
        // Shown by the tray as a native notification; without one, the agent delivers it itself
        // (contract §60, user_messages.rs).
        CommandType::Message => crate::user_messages::deliver(
            sys,
            dir,
            &c.command_id.to_string(),
            &title,
            &body,
            None,
            Utc::now(),
        ),
        CommandType::Lock if freebsd => (
            CommandStatus::Failed,
            "FreeBSD has no session manager to lock screens through".into(),
        ),
        CommandType::Lock if linux => run("loginctl", &["lock-sessions"]),
        CommandType::Lock => run("tsdiscon.exe", &["console"]),
        // `when: allowed` with a schedule on the device: restart when business hours and activity
        // allow it, or at the deferral limit (docs/design/business-hours-and-activity-aware-updates.md).
        CommandType::Reboot if param("when") == "allowed" && waits_for_leave(st, sys) => {
            crate::schedule::request_restart(dir, Utc::now());
            (
                CommandStatus::Done,
                "the restart waits until the update schedule allows it".into(),
            )
        }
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
            if freebsd {
                // FreeBSD locks accounts only on purpose (pw lock), never after failed logins.
                (
                    CommandStatus::Failed,
                    "FreeBSD has no failed-login lockout to reset".into(),
                )
            } else if linux {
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
        CommandType::RansomwareAction => crate::ransomware::command(dir, sys, &c.params),
        CommandType::UsbControlAllow => {
            crate::usb_control::allow_command(dir, sys, &c.params, Utc::now())
        }
        CommandType::UsbControlSuspend => {
            crate::usb_control::suspend_command(dir, sys, &c.params, Utc::now())
        }
        CommandType::AppControlSuspend => {
            crate::app_control::suspend_command(dir, &c.params, Utc::now())
        }
        // An admin reset a person's sign-in factors (contract §35.5): drop them now; the list is
        // fetched again later in this round.
        CommandType::ResetSigninFactors => match crate::signin_factors::reset(dir, &c.params) {
            Ok(m) => (CommandStatus::Done, m),
            Err(e) => (CommandStatus::Failed, format!("{e:#}")),
        },
        // A temporary password for a local account (contract §40).
        CommandType::ResetPassword => {
            let r = crate::password_reset::command(sys, dir, st, c);
            // The seal key and the account changed: send the inventory in this round.
            st.inventory_at = None;
            r
        }
        // The computer's own host name (contract §65).
        CommandType::SetHostname => {
            let (status, mut detail, waits) = crate::host_name::command(sys, &c.params);
            if status == CommandStatus::Done {
                // The new name goes out in this round.
                st.inventory_at = None;
            }
            if waits && c.params.get("restart").and_then(|v| v.as_bool()) == Some(true) {
                let mut restart = c.clone();
                restart.command_type = CommandType::Reboot;
                restart.params = serde_json::json!({"when": "allowed"});
                let (r, why) = run_command(sys, plugins, dir, st, &restart, out);
                detail = match (r, why.is_empty()) {
                    (CommandStatus::Done, true) => format!("{detail}; it restarts in a minute"),
                    (CommandStatus::Done, false) => format!("{detail}; {why}"),
                    _ => format!("{detail}; the restart failed: {why}"),
                };
            }
            (status, detail)
        }
        // An approved reinstall over the network: the firmware starts from it once.
        CommandType::NetworkBootOnce => {
            let (status, mut detail, restart) =
                crate::network_boot::command(sys, dir, &c.params, Utc::now());
            if status == CommandStatus::Done {
                // The console shows what the next start does.
                st.inventory_at = None;
            }
            if restart {
                let mut now = c.clone();
                now.command_type = CommandType::Reboot;
                now.params = serde_json::json!({});
                let (r, why) = run_command(sys, plugins, dir, st, &now, out);
                detail = match r {
                    CommandStatus::Done => format!("{detail}; it restarts in a minute"),
                    _ => format!("{detail}; the restart failed: {why}"),
                };
            }
            (status, detail)
        }
        // An admin approved setting up missing dependencies (contract §48): done in this round.
        CommandType::DeviceSetup => crate::device_setup::approve(
            dir,
            sys,
            &held_merged(st, sys.platform()),
            &c.params,
            Utc::now(),
        ),
        // An admin chose driver packages to remove (contract §76).
        CommandType::DriverCleanup => {
            let merged = held_merged(st, sys.platform());
            let r = crate::driver_store::command(
                dir,
                sys,
                &merged,
                &mut st.applied,
                &c.params,
                crate::clock::now(),
            );
            // The device's page shows what is left.
            st.inventory_at = None;
            r
        }
        // Queued for the script watcher; the final ack follows with the result
        // (docs/design/remote-commands-and-scripts.md).
        CommandType::RunScript => crate::scripts::accept(dir, sys, c),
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
            // An approved removal request: tell the people signed in, wait, and carry it out only
            // when the server hands the command out again (crate::removal).
            match crate::removal::hold(dir, c, crate::removal::anyone_signed_in(sys)) {
                Ok(Some((secs, tell))) => {
                    st.seen_commands.remove(&c.command_id);
                    st.etag = None;
                    if tell {
                        let mut message = c.clone();
                        message.command_type = CommandType::Message;
                        message.params = serde_json::json!({"title": "MyDM", "body": format!(
                            "Your IT department approved the request to remove this device from management. It leaves management in about {} minute(s). Save your work now.",
                            secs.div_ceil(60)
                        )});
                        let (told, why) = run_command(sys, plugins, dir, st, &message, out);
                        if told != CommandStatus::Done {
                            out.problems.push(format!("removal notice: {why}"));
                        }
                    }
                    return (CommandStatus::Pending, "the notice is running".into());
                }
                Ok(None) => {}
                Err(e) => out.problems.push(format!("removal notice: {e:#}")),
            }
            // `params.settings: "keep"` leaves the hardening in place (contract §21).
            let keep = crate::kept::SettingsMode::from_params(&c.params)
                == crate::kept::SettingsMode::Keep;
            let (kept, errors) = match unenroll_steps(dir, plugins, sys, st, keep, c.command_id) {
                Ok(r) => r,
                // The undo records could not be saved: refuse rather than keep settings
                // nobody could undo later. The device stays enrolled.
                Err(e) => {
                    return (
                        CommandStatus::Failed,
                        format!("could not save the kept settings: {e:#}"),
                    )
                }
            };
            // Nobody is left to approve a reinstall.
            if let Err(e) = crate::network_boot::clear(sys, dir) {
                out.problems.push(e);
            }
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

/// `POST /device/v1/offline-secret/rotate`: the server makes a new offline secret.
async fn rotate_offline_secret(client: &Client, st: &mut State) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Answer {
        offline_secret: String,
    }
    let a: Answer = client
        .post("/device/v1/offline-secret/rotate", &serde_json::json!({}))
        .await?
        .ok()?
        .json()?;
    if mdm_core::envelope::unb64(&a.offline_secret).is_none_or(|b| b.len() < 16) {
        bail!("the server sent an unusable offline secret");
    }
    st.offline_secret = Some(a.offline_secret);
    Ok(())
}

/// What an unenroll does to the device's settings: keep the hardening (contract §21) or remove
/// every setting, and take app control down. Returns the kept setting types and what couldn't be
/// undone; fails only when kept settings' undo records can't be saved.
fn unenroll_steps(
    dir: &std::path::Path,
    plugins: &[Box<dyn Plugin>],
    sys: &dyn Sys,
    st: &mut State,
    keep: bool,
    id: uuid::Uuid,
) -> Result<(Vec<String>, Vec<String>)> {
    let (kept, errors) = if keep {
        crate::kept::keep_and_remove_rest(dir, plugins, sys, &mut st.applied, id, st.device_id)?
    } else {
        (vec![], plugins::remove_all(plugins, sys, &mut st.applied))
    };
    // App control's pins and policies go with the agent (never kept on unenroll), and so do the
    // packages it installed for settings that aren't kept (contract §48).
    let errors = errors
        .into_iter()
        .chain(crate::device_setup::remove_all(dir, sys, keep))
        .chain(crate::app_control::teardown_all(sys))
        .chain(crate::usb_control::teardown_all(dir, sys))
        .chain(crate::ports::teardown_all(dir, sys))
        .chain(crate::ransomware::teardown_all(sys))
        .chain(crate::store_launcher::forget(sys))
        .collect();
    Ok((kept, errors))
}

/// Unenroll with an offline code or a break-glass code (contract §27.2): the same steps as the
/// `unenroll` command, then one try to tell the server (`offline_unlock.unenroll`, which retires
/// the device), then the agent removes itself. Works with no network.
pub async fn unenroll_offline(store: &Store, sys: &dyn Sys, keep: bool) -> Result<()> {
    let plugins = plugins::all();
    let _lock = store.lock()?;
    let mut st = store.load()?.context("not enrolled")?;
    let (kept, errors) = unenroll_steps(
        &store.dir,
        &plugins,
        sys,
        &mut st,
        keep,
        uuid::Uuid::now_v7(),
    )?;
    let ended = crate::admin_access::end_all(&store.dir, sys, Utc::now());
    let now = Utc::now();
    let mut events = crate::kiosk_unlock::pending_events(&store.dir);
    events.push(DeviceEvent {
        event_type: "offline_unlock.unenroll".into(),
        at: now,
        data: serde_json::json!({"settings_kept": kept, "problems": errors.iter().chain(ended.iter()).collect::<Vec<_>>()}),
    });
    let report = ComplianceReport {
        observed_at: Some(now),
        merged_policy_sha256: None,
        settings: vec![],
        events,
    };
    let told = async {
        let key = store.key_of(&st)?;
        let client = net::client_for(&st, key.as_deref())?;
        client.post("/device/v1/reports", &report).await?.ok()?;
        anyhow::Ok(())
    };
    match tokio::time::timeout(Duration::from_secs(15), told).await {
        Ok(Ok(())) => tracing::info!("offline unenroll reported to the server"),
        _ => tracing::warn!(
            "offline unenroll: the server wasn't reached; retire the device in the console"
        ),
    }
    tracing::warn!(
        kept = kept.len(),
        problems = errors.len(),
        "unenrolled with an offline code"
    );
    store.clear()?;
    let mut out = Round {
        unenrolled: true,
        remove_agent: true,
        ..Round::default()
    };
    remove_agent(sys, &mut out);
    for p in out.problems {
        tracing::warn!(problem = %p, "offline unenroll");
    }
    Ok(())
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
    // Settings the network troubleshooter relaxed stay out until MyDM answers or time is up.
    let relaxed = crate::netcheck::hold_back(&store.dir, &mut merged, Utc::now().timestamp());
    crate::appstore::without_store(&mut merged, sys.platform());
    let marked = crate::appstore::mark(&store.dir, &mut merged);
    crate::appstore::mark_updates(&mut merged, &st.applied);
    plugins::applications::components::mark(sys, &mut merged, &st.applied);
    plugins::applications::package_set::mark(sys, &mut merged);
    let _steps = crate::progress::begin(crate::content::steps(&merged));
    crate::content::attach(&store.dir, &mut merged);
    crate::appstore::starting(
        &store.dir,
        &mut merged,
        &marked,
        &crate::store_restart::boot(sys),
    );
    crate::compliance_profile::prepare(&mut merged, &st.device_id.to_string(), &st.applied);
    plugins::services::set_context(plugins::services::Context {
        online: false,
        last_ok: st.last_ok_started,
        now: Utc::now().timestamp(),
        safe_apply_minutes: agent_config::numbers(Some(&merged)).safe_apply_minutes,
    });
    let gate = std::sync::Arc::new(crate::schedule::Gate::load(&store.dir, sys, &merged));
    let prompts = std::sync::Arc::new(crate::install_prompts::Gate::load(
        &store.dir,
        sys,
        &merged,
        Utc::now(),
    ));
    // Install plans offline: `require` holds new versions, `prefer` installs them (contract §38).
    let plan = std::sync::Arc::new(crate::install_plan::Gate::offline(&store.dir, &merged));
    crate::app_control::before_installs(&store.dir, sys, &merged);
    let versions =
        crate::store_history::Before::note(sys, &merged, &st.applied, crate::clock::now());
    let mut reports = {
        let _current = crate::schedule::enter(gate.clone());
        let _plan = crate::install_plan::enter(plan.clone());
        let _prompts = crate::install_prompts::enter(prompts.clone());
        let now = crate::clock::now();
        let setup = crate::device_setup::prepare(&store.dir, sys, &merged, now);
        let setup_changed = setup.changed;
        let _setup = crate::device_setup::enter(setup);
        let _vault = crate::credentials::enter(&merged, &st.vault);
        crate::plugins::server_access::note_own_server(sys, &st.server);
        if crate::driver_store::round(&store.dir, sys, &merged, &mut st.applied, now) {
            st.inventory_at = None;
        }
        crate::app_origin::remember_own(&store.dir);
        let mut reports = plugins::apply_all(plugins, sys, &merged, &mut st.applied);
        if crate::device_setup::settle(&store.dir, sys, &merged, &st.applied, now) || setup_changed
        {
            st.inventory_at = None;
        }
        reports.extend(relaxed);
        reports
    };
    plan.settle(&reports);
    schedule_report(&mut reports, &gate);
    crate::store_restart::after_apply(&store.dir, &merged, &st.applied, &marked);
    if let Some(r) = crate::schedule::restart_round_asking(&store.dir, sys, &gate, Some(&prompts)) {
        tracing::info!(restart = %r, "update schedule");
    }
    prompts.finish();
    prompts.report(&mut reports);
    crate::store_restart::report(&store.dir, sys, &mut reports);
    gate.save();
    let p = crate::protection::setting(&merged);
    for problem in crate::protection::baseline(
        sys,
        &store.dir,
        p.service_lock,
        p.report_only,
        Utc::now().timestamp(),
    ) {
        tracing::warn!(%problem, "agent protection");
    }
    if let Some(p) =
        crate::store_launcher::apply(sys, crate::local::ui_options(&merged).show_app_store)
    {
        tracing::warn!(problem = %p, "app store menu entry");
    }
    for p in crate::app_origin::update(&store.dir, sys, &st.applied) {
        tracing::warn!(problem = %p, "install origins");
    }
    for p in crate::provenance::observe(&store.dir, sys, &merged, Utc::now()) {
        tracing::warn!(problem = %p, "app provenance");
    }
    for p in crate::app_control::configure(&store.dir, sys, &merged) {
        tracing::warn!(problem = %p, "app control");
    }
    for p in crate::usb_control::configure(&store.dir, sys, &merged) {
        tracing::warn!(problem = %p, "USB control");
    }
    for p in crate::ports::configure(&store.dir, sys, &merged) {
        tracing::warn!(problem = %p, "listening ports");
    }
    for p in crate::ransomware::configure(&store.dir, sys, &merged, &st.server) {
        tracing::warn!(problem = %p, "ransomware protection");
    }
    st.last_settings = reports.clone();
    st.last_checked_at = Some(Utc::now());
    // Before the requests end, so the store never shows an app just installed as not installed.
    store.save(&st)?;
    crate::store_history::record(
        &store.dir,
        sys,
        crate::store_history::Round {
            before: versions,
            merged: &merged,
            applied: &st.applied,
            reports: &reports,
            marked: &marked,
        },
        crate::clock::now(),
    );
    crate::appstore::settle(&store.dir, &merged, &reports, &marked);
    Ok(reports)
}

/// Run forever: rounds at the poll interval, exponential backoff with jitter on failure.
pub async fn run(store: &Store, sys: &dyn Sys) -> Result<()> {
    let plugins = plugins::all();
    let mut failures: u32 = 0;
    let mut was_busy = false;
    // MQTT push wakes the loop early; it only nudges, the round verifies everything.
    let nudge = std::sync::Arc::new(tokio::sync::Notify::new());
    // A new network ends the wait after a failed round, and moves the push connection over.
    let mut networks = crate::network::spawn(store.dir.clone());
    let push = crate::push::run(store, nudge.clone(), networks.clone());
    tokio::pin!(push);
    // The user's apps (tray, `mydm-agent status`) read status and ask for a round here.
    let os: std::sync::Arc<dyn Sys> = std::sync::Arc::new(crate::sys::OsSys::new());
    let local = crate::local::Local::new(store.dir.clone(), nudge.clone(), os.clone());
    // Temporary admin rights end on time, with or without the server.
    tokio::spawn(crate::admin_access::watch(
        Store::new(store.dir.clone()),
        os,
    ));
    // The tray of everyone signed in, started again when it stops.
    tokio::spawn(crate::tray_watch::watch(store.dir.clone()));
    // Scripts: triggers (once, startup, sign-in, schedule) and the run queue.
    tokio::spawn(crate::scripts::watch(store.dir.clone(), nudge.clone()));
    crate::ransomware::on_incident(&store.dir, nudge.clone());
    crate::usb_control::on_block(nudge.clone());
    // BPF LSM programs: loaded and proven at start, checked again daily (docs/design/
    // linux-enforcement-with-ebpf.md); without them fanotify and udev do the work.
    if sys.platform() == mdm_core::Platform::Linux {
        tokio::spawn(async {
            loop {
                let ks = tokio::task::spawn_blocking(crate::ebpf::start).await;
                if let Ok(ks) = ks {
                    tracing::info!(bpf_lsm = ?ks.bpf_lsm, detail = ?ks.detail, "kernel security");
                }
                tokio::time::sleep(std::time::Duration::from_secs(24 * 3600)).await;
            }
        });
    }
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
    // SSO sessions end with the OS sessions that started them.
    crate::device_sso::spawn(store.dir.clone());
    // Offline codes count their time on the monotonic clock: save what is left every minute,
    // and bring a kiosk back as soon as its pause runs out (contract §27.1).
    {
        let dir = store.dir.clone();
        let nudge = nudge.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(Duration::from_secs(60));
            let mut minute = 0u32;
            loop {
                every.tick().await;
                let d = dir.clone();
                let n = nudge.clone();
                let tenth = minute.is_multiple_of(10);
                minute = minute.wrapping_add(1);
                let ended = tokio::task::spawn_blocking(move || {
                    // Temporary passwords (contract §40): changed, or run out.
                    if crate::password_reset::tick(&d, &crate::sys::OsSys::new()) {
                        n.notify_one();
                    }
                    // Second-factor lockouts and bypasses count the same way (contract §35).
                    crate::signin_factors::tick(&d);
                    // A snooze or countdown ended, or nobody uses the computer any more.
                    if crate::install_prompts::tick(&d, &crate::sys::OsSys::new(), Utc::now()) {
                        n.notify_one();
                    }
                    // Messages from IT no tray showed (contract §60).
                    crate::user_messages::tick(&d, &crate::sys::OsSys::new(), Utc::now());
                    crate::removal::tick(&d);
                    // A one-time start from the network that was used or ran out.
                    if crate::network_boot::tick(&crate::sys::OsSys::new(), &d, Utc::now()) {
                        n.notify_one();
                    }
                    // How long the server hasn't answered (contract §57): counted in days, so
                    // every ten minutes is often enough to read the held policy for it.
                    if tenth {
                        if let Ok(Some(st)) = Store::new(d.clone()).load() {
                            let s = crate::contact_loss::setting(&st, &crate::sys::OsSys::new());
                            crate::contact_loss::tick(&d, s.as_ref(), st.last_sync);
                        }
                    }
                    crate::kiosk_unlock::tick(&d)
                })
                .await
                .unwrap_or(false);
                if ended {
                    let d = dir.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let store = Store::new(d);
                        let os = crate::sys::OsSys::new();
                        let plugins = plugins::all();
                        if let Err(e) = enforce_offline(&store, &os, &plugins) {
                            tracing::warn!(error = %format!("{e:#}"), "bringing the kiosk back failed; the next round does it");
                        }
                    })
                    .await;
                }
            }
        });
    }
    // App store installs that waited for this restart, before the sign-in where the policy says so.
    // At every start also what the policy requires (`at_every_start`).
    if crate::store_restart::at_start(store, sys, &plugins, false).await {
        tracing::info!("unenrolled; stopping");
        return Ok(());
    }
    loop {
        // Installed before enrollment (packages start the service): wait for `mydm-agent enroll`.
        if store.load().ok().flatten().is_none() {
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        // **Troubleshoot connection** from the tray (agent_local@1 `network_check`): the person
        // asking is the yes to the steps that ask first.
        if let Some(recover) = local.take_network_check() {
            match crate::netcheck::run(
                store,
                sys,
                &plugins,
                mdm_core::netcheck::Trigger::Person,
                recover,
                &|_| Some(true),
            ) {
                Ok(r) => {
                    tracing::info!(recovered_by = ?r.recovered_by, "network troubleshooter ran for the person")
                }
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "network troubleshooter failed")
                }
            }
            local.network_check_done();
        }
        crate::round_status::begin();
        local.set_syncing(true);
        networks.borrow_and_update();
        let result = round(store, sys, &plugins).await;
        match &result {
            // Only the recovery path answered: the policy wasn't read.
            Ok(r) if r.recovery_only => {
                let again = matches!(store.load(), Ok(Some(s)) if s.reenroll_since.is_some());
                crate::round_status::failed(if again {
                    RoundError::Reenroll
                } else {
                    RoundError::Refused
                });
            }
            Ok(_) => {}
            Err(e) => crate::round_status::failed(crate::round_status::kind(e)),
        }
        crate::round_status::end();
        local.set_syncing(false);
        // Whether the server couldn't be reached, so that a new network is worth a try.
        let mut unreached = false;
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
                if r.recovery_only {
                    // The device can't sync any more, but its settings stay in force.
                    if let Err(e) = enforce_offline(store, sys, &plugins) {
                        tracing::warn!(error = %format!("{e:#}"), "offline enforcement failed")
                    }
                }
                next_wait(&r, unit_random())
            }
            Err(e) => {
                let busy = net::busy_in(&e);
                failures = mdm_core::backoff::count(failures, was_busy, busy.is_some());
                was_busy = busy.is_some();
                tracing::warn!(error = %format!("{e:#}"), failures, "sync failed");
                let lock = store.lock();
                if let (Ok(_), Ok(Some(mut st))) = (&lock, store.load()) {
                    st.last_error = Some(format!("{e:#}"));
                    let _ = store.save(&st);
                }
                drop(lock);
                // Refused because it was being erased, and still here: finish that.
                match crate::erase::again(sys, &store.dir, Utc::now()) {
                    Ok(true) => {
                        tokio::time::sleep(Duration::from_secs(300)).await;
                        continue;
                    }
                    Ok(false) => {}
                    Err(e) => tracing::warn!(error = %format!("{e:#}"), "erase"),
                }
                match enforce_offline(store, sys, &plugins) {
                    Ok(r) => tracing::info!(settings = r.len(), "held policy enforced offline"),
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "offline enforcement failed")
                    }
                }
                // Out of touch long enough: the network troubleshooter (mdm.network_recovery@1).
                let last_contact = store
                    .load()
                    .ok()
                    .flatten()
                    .and_then(|s| s.last_sync)
                    .map(|t| t.timestamp());
                crate::netcheck::maybe_automatic(store, sys, &plugins, last_contact);
                // Retry with backoff, but come back at least every 15 minutes: that is also the
                // offline drift check. The policy's longer cap is for phones on battery.
                let n = agent_config::numbers(None);
                let wait = backoff(n.backoff_start_secs, n.backoff_cap_secs.min(900), failures);
                // A busy server (503/429 with Retry-After) names the earliest retry: wait at
                // least that, spread out, but no longer than the shared limit (contract §37).
                match busy {
                    Some(b) => mdm_core::backoff::after_busy(b.secs, wait, unit_random()),
                    None => {
                        unreached = true;
                        wait
                    }
                }
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
            _ = nudge.notified() => {}
            _ = crate::network::changed(&mut networks), if unreached => failures = 0,
            _ = &mut push => {}
            _ = crate::store_restart::woken(store, sys) => {
                if crate::store_restart::at_start(store, sys, &plugins, true).await {
                    tracing::info!("unenrolled; stopping");
                    return Ok(());
                }
            }
        }
    }
}

/// Exponential backoff with ±20 % jitter, never over `cap` (the shared rule,
/// `mdm_core::backoff::delay`, which the Android agent computes the same way).
pub fn backoff(start: u64, cap: u64, failures: u32) -> u64 {
    mdm_core::backoff::delay(start, cap, failures, unit_random())
}

/// How long to wait after a round that went through. Packages waiting for their turn bring the
/// next round forward, a crowded server's suggestion stretches it (contract §37).
fn next_wait(r: &Round, unit: f64) -> u64 {
    let wait = match r.retry_download {
        Some(s) => r.next_secs.min(mdm_core::backoff::after_busy(s, 0, unit)),
        None => r.next_secs,
    };
    wait.max(r.next_check_in.unwrap_or(0))
}

/// A uniform number in `[0, 1)` for jitter.
pub(crate) fn unit_random() -> f64 {
    (rand_u64() >> 11) as f64 / (1u64 << 53) as f64
}

fn rand_u64() -> u64 {
    let n = Utc::now().timestamp_subsec_nanos() as u64;
    n.wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407)
}

async fn send_acks(client: &net::Client, path: &str, acks: Vec<CommandResult>) -> Result<()> {
    client
        .post(path, &AckRequest { results: acks })
        .await?
        .ok()?;
    Ok(())
}

/// A `wipe` (contract §53): everything up to the point of no return. `None`: the server couldn't
/// be reached, so the command stays open for the next round.
async fn wipe(
    client: &net::Client,
    api: &str,
    sys: &dyn Sys,
    st: &mut State,
    c: &Command,
    erase: &mut Option<crate::erase::Prepared>,
    out: &mut Round,
) -> Option<(CommandStatus, String)> {
    if erase.is_some() {
        return Some((CommandStatus::Done, "the erase is starting already".into()));
    }
    match crate::erase::prepare(client, api, sys, c).await {
        Ok(p) => {
            *erase = Some(p);
            Some((CommandStatus::Done, "the erase is starting".into()))
        }
        Err(crate::erase::Refused::No(why)) => Some((CommandStatus::Failed, why)),
        Err(crate::erase::Refused::Later(why)) => {
            st.seen_commands.remove(&c.command_id);
            // The next sync must carry the command again, not `304`.
            st.etag = None;
            out.problems
                .push(format!("erase not started, next round tries again: {why}"));
            None
        }
    }
}

/// The server answered, or didn't: begin only when it did.
fn finish_erase(
    store: &Store,
    sys: &dyn Sys,
    mut st: State,
    p: crate::erase::Prepared,
    sent: Result<()>,
    mut out: Round,
) -> Result<Round> {
    if let Err(e) = sent {
        crate::erase::undo(sys);
        st.seen_commands.remove(&p.command_id());
        st.etag = None;
        store.save(&st)?;
        return Err(e.context("the erase didn't start: the server didn't confirm it"));
    }
    crate::erase::begin(sys, &store.dir, &p, Utc::now())?;
    out.erasing = true;
    out.next_secs = 600;
    Ok(out)
}
#[cfg(test)]
mod wait_tests {
    use super::*;

    #[test]
    fn another_host_name_makes_the_inventory_due() {
        let now = Utc::now();
        let mut st = State::default_for_tests();
        assert!(inventory_due(&st, now, Some("pc-1")), "never sent");
        st.inventory_at = Some(now);
        st.inventory_host = Some("pc-1".into());
        assert!(!inventory_due(&st, now, Some("pc-1")));
        assert!(!inventory_due(&st, now, None), "unknown isn't another name");
        assert!(inventory_due(&st, now, Some("pc-2")));
        let later = now + chrono::Duration::hours(7);
        assert!(inventory_due(&st, later, Some("pc-1")));
    }

    #[test]
    fn a_turn_to_download_brings_the_next_round_forward() {
        let r = |next_secs, retry_download, next_check_in| Round {
            next_secs,
            retry_download,
            next_check_in,
            ..Default::default()
        };
        assert_eq!(next_wait(&r(3600, None, None), 0.0), 3600);
        assert_eq!(next_wait(&r(3600, Some(130), None), 0.0), 130);
        assert_eq!(next_wait(&r(60, Some(130), None), 0.0), 60);
        // A crowded server still has the last word.
        assert_eq!(next_wait(&r(3600, Some(130), Some(500)), 0.0), 500);
    }
}
