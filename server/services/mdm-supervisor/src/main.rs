// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mdm-supervisor`: PID 1 of the `mdm` container (PLAN.md, "Server deployment (Docker)";
//! ARCHITECTURE.md §4). Starts the services of `MDM_ROLE`, restarts any that exit with a growing
//! delay, reports health, and on SIGTERM/Ctrl-C stops them all. As PID 1 it runs as two processes:
//! `init.rs` collects ended processes and starts the supervisor itself.
//!
//! - Roles: `server` (api, device, broker; plus `mdm-staging` with `MDM_STAGING=connected`, the
//!   interim one-host connected mode), `edge` (device only for now: content and mirror join later),
//!   `staging` (`mdm-staging`, which polls app feeds). `witness` arrives with its service.
//! - Health: `GET /healthz` on `MDM_SUPERVISOR_LISTEN` (default 127.0.0.1:8090) answers 200 while
//!   every service runs, 503 when one keeps failing (5 exits within 5 minutes), so Docker restarts
//!   the container. `GET /status` lists each service's state and restarts.
//! - System status in the web admin (PLAN.md, "First-run setup, recovery and system status in the
//!   web admin"): with `MDM_PUBLIC_LISTEN` set (the image sets `0.0.0.0:8080`), the supervisor
//!   owns the console port. It starts `mdm-api` on `MDM_API_INTERNAL_LISTEN` (default
//!   `127.0.0.1:8079`), forwards to it while it answers, and otherwise serves the status page and
//!   `/system/v1/status|events` itself (`front.rs`), so boot, database updates and failures show in
//!   the browser. Services report progress as `MDM-PROGRESS {json}` lines on standard output
//!   (`mdm_db::report_progress`); all other output passes through unchanged.
//!
//! Interim (phase 1): services run as the supervisor's user, talk TCP on localhost and share the
//! database role. Per-service Unix users with dropped privileges, Unix sockets with peer-UID checks,
//! per-service PostgreSQL roles and the KEK unlock (TPM or passphrase) replace this before go-live.

mod db_login;
mod demo;
mod front;
#[cfg(target_os = "linux")]
mod init;
mod resources;
mod restore;
mod shares;
mod status;

use anyhow::{bail, Context};
use axum::{http::StatusCode, response::IntoResponse, routing::get, Json, Router};
use serde::Serialize;
use status::{State, Status};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize)]
struct ServiceState {
    name: String,
    running: bool,
    restarts: u32,
    last_exit: Option<String>,
    #[serde(skip)]
    recent_exits: VecDeque<Instant>,
    failing: bool,
}

type States = Arc<Mutex<Vec<ServiceState>>>;

fn services_for(role: &str, staging: Option<&str>) -> anyhow::Result<Vec<&'static str>> {
    services_for_with(
        role,
        staging,
        std::env::var("MDM_SERVER_URL").is_ok_and(|v| !v.trim().is_empty()),
    )
}

/// The services of a role. `edge` runs `mdm-edge` (the branch content cache, which talks to the
/// server over HTTPS) and needs `MDM_SERVER_URL`: the interim edge on the central database that ran
/// without it is gone (docs/design/network-edge-and-staging-sites.md, "Migration").
fn services_for_with(
    role: &str,
    staging: Option<&str>,
    edge_server: bool,
) -> anyhow::Result<Vec<&'static str>> {
    Ok(match (role, staging) {
        ("server", Some("connected")) => vec!["mdm-api", "mdm-device", "mdm-broker", "mdm-staging"],
        ("server", None | Some("") | Some("off")) => vec!["mdm-api", "mdm-device", "mdm-broker"],
        ("server", Some(other)) => bail!("MDM_STAGING must be `connected` or `off`, not `{other}`"),
        ("edge", _) if edge_server => vec!["mdm-edge"],
        ("edge", _) => bail!(
            "MDM_ROLE=edge needs MDM_SERVER_URL: the old edge on the central database was removed. \
             Add an edge under Settings → Sites in the console, then start this one with \
             MDM_SERVER_URL and its join token instead of MDM_DATABASE_URL"
        ),
        ("staging", _) => vec!["mdm-staging"],
        (other, _) => {
            bail!("MDM_ROLE `{other}` is not available in this build (server, edge, staging)")
        }
    })
}

fn bin_dir() -> PathBuf {
    std::env::var("MDM_BIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .unwrap_or_default()
        })
}

/// Copy a child's output to ours line by line, turning `MDM-PROGRESS` lines into status steps and
/// `mdm-api`'s `MDM-BACKUP` and `MDM-KEK` lines into the status page's warnings.
fn pump<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    out: R,
    to_stderr: bool,
    idx: usize,
    name: &'static str,
    status: Status,
    roles: Arc<db_login::Roles>,
) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(out).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(step) = status::parse_progress(&line) {
                status.progress(name, step).await;
                continue;
            }
            if let Some(waiting) = status::parse_host_update(&line) {
                status.host_update(waiting).await;
                continue;
            }
            if !to_stderr && name == "mdm-api" {
                if let Some(ready) = db_login::parse(&line) {
                    roles.send_replace(Some(ready));
                    continue;
                }
                if let Some(b) = status::parse_backup(&line) {
                    status.backup(b).await;
                    continue;
                }
                if let Some(missing) = status::parse_kek(&line) {
                    status.kek(missing).await;
                    continue;
                }
            }
            if to_stderr && !line.trim().is_empty() {
                let safe = status::redact(&line);
                status.service(idx, |s| s.last_error = Some(safe)).await;
            }
            use std::io::Write;
            let _ = if to_stderr {
                writeln!(std::io::stderr().lock(), "{line}")
            } else {
                writeln!(std::io::stdout().lock(), "{line}")
            };
        }
    });
}

/// Wait out a restart delay; true when a stop arrived meanwhile, so shutdown never waits for it.
async fn pause(delay: Duration, stop: &mut tokio::sync::watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(delay) => *stop.borrow(),
        _ = stop.changed() => true,
    }
}

/// What demo mode hands a supervised service (demo.rs): a restart signal once the demo keys
/// exist, and the folder whose keys give its CA pin and HTTPS listener.
#[derive(Clone, Default)]
struct DemoHooks {
    restart: Option<Arc<tokio::sync::Notify>>,
    dir: Option<PathBuf>,
}

/// What a service finds in its environment beyond the supervisor's own: extra variables and its
/// database login (db_login.rs), with the channel where `mdm-api`'s answer arrives.
struct ServiceEnv {
    vars: Vec<(String, String)>,
    db_url: Option<String>,
    roles: Arc<db_login::Roles>,
}

/// Run one service forever: start, wait, record the exit, wait 1 s doubling to 60 s, start again.
async fn supervise(
    idx: usize,
    name: &'static str,
    states: States,
    status: Status,
    env: ServiceEnv,
    mut stop: tokio::sync::watch::Receiver<bool>,
    demo: DemoHooks,
) {
    let mut answer = env.roles.subscribe();
    let DemoHooks {
        restart,
        dir: demo_dir,
    } = demo;
    let exe = bin_dir().join(if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    });
    let mut delay = Duration::from_secs(1);
    loop {
        if *stop.borrow() {
            return;
        }
        let started = Instant::now();
        // Demo mode: the CA hash and HTTPS listener once its keys exist (demo.rs).
        let demo_env = demo_dir
            .as_deref()
            .map(demo::service_env)
            .unwrap_or_default();
        // Its own database login once mdm-api has made the roles, the owner's where it can't.
        let own_url = match &env.db_url {
            Some(u) => tokio::select! {
                own = db_login::own_login(&mut answer) => own.then(|| u.clone()),
                _ = stop.changed() => return,
            },
            None => None,
        };
        let mut command = Command::new(&exe);
        shares::give_way(&mut command, name);
        for k in db_login::hidden(name) {
            command.env_remove(k);
        }
        if let Some(u) = own_url {
            command.env("MDM_DATABASE_URL", &u);
            if name == "mdm-staging" {
                command.env("MDM_STAGING_DATABASE_URL", &u);
            }
        }
        let mut child = match command
            .envs(env.vars.iter().map(|(k, v)| (k, v)))
            .envs(demo_env.iter().map(|(k, v)| (k, v)))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(service = name, error = %e, path = %exe.display(), "cannot start service");
                record_exit(&states, &status, idx, format!("spawn failed: {e}")).await;
                if pause(delay, &mut stop).await {
                    return;
                }
                delay = (delay * 2).min(Duration::from_secs(60));
                continue;
            }
        };
        if let Some(o) = child.stdout.take() {
            pump(o, false, idx, name, status.clone(), env.roles.clone());
        }
        if let Some(e) = child.stderr.take() {
            pump(e, true, idx, name, status.clone(), env.roles.clone());
        }
        states.lock().await[idx].running = true;
        status.service(idx, |s| s.running = true).await;
        status.log(format!("{name} started")).await;
        tracing::info!(service = name, pid = child.id(), "started");
        tokio::select! {
            st = child.wait() => {
                let why = match st { Ok(s) => s.to_string(), Err(e) => e.to_string() };
                tracing::warn!(service = name, %why, "service exited");
                // Let the output pumps catch the last lines before reading the error.
                tokio::time::sleep(Duration::from_millis(100)).await;
                let err = status.snapshot().await.services.get(idx).and_then(|s| s.last_error.clone());
                status.log(match err {
                    Some(e) => format!("{name} stopped ({why}): {e}"),
                    None => format!("{name} stopped: {why}"),
                }).await;
                record_exit(&states, &status, idx, why).await;
            }
            _ = async {
                match &restart {
                    Some(r) => r.notified().await,
                    None => std::future::pending().await,
                }
            } => {
                tracing::info!(service = name, "restarting with the demo keys");
                status.log(format!("{name} restarting with the demo keys")).await;
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
                states.lock().await[idx].running = false;
                status.service(idx, |s| s.running = false).await;
                delay = Duration::from_secs(1);
                continue;
            }
            _ = stop.changed() => {
                tracing::info!(service = name, "stopping");
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
                states.lock().await[idx].running = false;
                status.service(idx, |s| s.running = false).await;
                return;
            }
        }
        // A service that ran for a while gets a fresh, short delay.
        if started.elapsed() > Duration::from_secs(60) {
            delay = Duration::from_secs(1);
        }
        if pause(delay, &mut stop).await {
            return;
        }
        delay = (delay * 2).min(Duration::from_secs(60));
    }
}

async fn record_exit(states: &States, status: &Status, idx: usize, why: String) {
    let view = {
        let mut s = states.lock().await;
        let st = &mut s[idx];
        st.running = false;
        st.restarts += 1;
        st.last_exit = Some(why);
        let now = Instant::now();
        st.recent_exits.push_back(now);
        while st
            .recent_exits
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(300))
        {
            st.recent_exits.pop_front();
        }
        st.failing = st.recent_exits.len() >= 5;
        st.clone()
    };
    status
        .service(idx, |s| {
            s.running = false;
            s.restarts = view.restarts;
            s.failing = view.failing;
            s.last_exit = view.last_exit.clone();
        })
        .await;
}

/// Watch the admin API once a second and move the system state along. A late answer alone changes
/// nothing (`front::Watch`): only a process that has gone or a long silence does.
async fn watch_api(front: front::Front) {
    let mut watch = front::Watch::default();
    let mut was_running = false;
    let mut last_ready = false;
    loop {
        let answer = front::ask_api(&front.client, &front.api, front.internal_key.as_deref()).await;
        let ready = watch.ready(answer, std::time::Instant::now());
        front.ready.store(ready, Ordering::Relaxed);
        if ready != last_ready {
            front
                .status
                .log(if ready {
                    "The admin API is answering"
                } else {
                    "The admin API isn't answering"
                })
                .await;
            last_ready = ready;
        }
        let current = front.status.state().await;
        let next = status::next_state(
            current,
            ready,
            front.status.any_failing().await,
            was_running,
        );
        if next == State::Stopping {
            return;
        }
        was_running |= next == State::Running;
        front.status.set_state(next).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Demo mode's key ceremony once the API answers, retried every 30 s until the step is done;
/// then the services restart with the new CA and the enrollment commands are written (demo.rs).
async fn demo_setup(
    front: front::Front,
    dir: PathBuf,
    token: String,
    restart: Arc<tokio::sync::Notify>,
) {
    let api = demo::Api {
        base: front.api.clone(),
        token,
        internal_key: front.internal_key.clone(),
        client: front::client(),
    };
    loop {
        if front.ready.load(Ordering::Relaxed) {
            match demo::ceremony(&api, &dir, &front.status).await {
                Ok(true) => {
                    front
                        .status
                        .log("Demo keys made; restarting the services with them")
                        .await;
                    restart.notify_waiters();
                    break;
                }
                Ok(false) => break,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "demo key ceremony");
                    front
                        .status
                        .log(format!("Demo keys: {}", status::redact(&format!("{e:#}"))))
                        .await;
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
    // Enrollment commands need the restarted API (one-liners carry the CA hash).
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_secs(10)).await;
        if !front.ready.load(Ordering::Relaxed) {
            continue;
        }
        match demo::enrollment_commands(&api, &dir).await {
            Ok(n) => {
                if n > 0 {
                    front
                        .status
                        .log(format!(
                            "Demo enrollment commands written to {}",
                            dir.display()
                        ))
                        .await;
                }
                return;
            }
            Err(e) => tracing::warn!(error = %format!("{e:#}"), "demo enrollment commands"),
        }
    }
}

fn main() -> anyhow::Result<()> {
    // Before any thread starts: PID 1 only starts this program again and collects what ends.
    #[cfg(target_os = "linux")]
    if let Some(code) = init::take_over() {
        std::process::exit(code);
    }
    supervisor()
}

#[tokio::main]
async fn supervisor() -> anyhow::Result<()> {
    // `mdm-supervisor restore …`: put a backup back, then exit (docs/design/backup-upgrade-and-rollback.md).
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // The image's entrypoint is the supervisor, so `docker compose run mdm mdm-supervisor restore …`
    // arrives with its own name first.
    if args.first().map(String::as_str) == Some("mdm-supervisor") {
        args.remove(0);
    }
    if args.first().map(String::as_str) == Some("restore") {
        return tokio::task::spawn_blocking(move || restore::run(&args[1..])).await?;
    }
    if args.first().map(String::as_str) == Some("mark-restored") {
        return tokio::task::spawn_blocking(restore::mark_restored).await?;
    }
    mdm_http::init_tracing();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let role = std::env::var("MDM_ROLE").unwrap_or_else(|_| "server".into());
    let names = services_for(&role, std::env::var("MDM_STAGING").ok().as_deref())?;
    tracing::info!(version = mdm_http::SERVER_VERSION, %role, services = ?names, "mdm-supervisor starting");
    // This log is public on the status page: no version in it.
    let status = Status::new(&role, &names);
    status.log(format!("Supervisor starting ({role})")).await;
    let states: States = Arc::new(Mutex::new(
        names
            .iter()
            .map(|n| ServiceState {
                name: n.to_string(),
                running: false,
                restarts: 0,
                last_exit: None,
                recent_exits: VecDeque::new(),
                failing: false,
            })
            .collect(),
    ));

    // The public console port, when this supervisor owns it.
    let public = std::env::var("MDM_PUBLIC_LISTEN")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let api_internal = std::env::var("MDM_API_INTERNAL_LISTEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8079".into());
    // A fresh key per start that mdm-api requires on every request, so only this supervisor can
    // reach its internal listener (PLAN.md, "Quiet answers to unrecognised traffic").
    let internal_key = public
        .as_ref()
        .map(|_| mdm_core::secrets::generate_secret("mdmint"));

    // Pass-through downloads (PLAN.md, "Pass-through downloads"): where staging's fetch endpoint
    // listens and a fresh key per start, when staging runs beside mdm-device. An address set in
    // the environment wins (several containers on one host network).
    let fetch_listen = std::env::var("MDM_STAGING_FETCH_LISTEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8078".into());
    let fetch_key = (names.contains(&"mdm-staging") && names.contains(&"mdm-device"))
        .then(|| mdm_core::secrets::generate_secret("mdmfetch"));

    // Demo mode (demo.rs): a fresh bootstrap token per start for the key ceremony, never printed,
    // and the services restarted once the demo keys exist.
    let demo_on = demo::requested() && public.is_some() && names.contains(&"mdm-api");
    let demo_dir = demo_on.then(demo::keys_dir);
    let demo_token = demo_on.then(|| mdm_core::secrets::generate_secret("mdmdemo"));
    let restart = Arc::new(tokio::sync::Notify::new());

    let set = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let logins = db_login::Logins::new(&set("MDM_DATABASE_URL").unwrap_or_default(), &names, set)?;
    if logins.is_empty() && names.len() > 1 {
        tracing::warn!(
            "MDM_DATABASE_URL has no password to derive from: every service uses the same database login"
        );
    }
    let roles: Arc<db_login::Roles> = Arc::new(tokio::sync::watch::channel(None).0);
    // Each service's part of the database connections this container may open (shares.rs).
    let pools = shares::pools_from_env(&names).map_err(anyhow::Error::msg)?;
    if !pools.is_empty() {
        tracing::info!(?pools, "database connections");
    }

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut tasks = Vec::new();
    for (i, n) in names.iter().enumerate() {
        let mut env = vec![];
        if *n == "mdm-api" {
            env.extend(logins.for_api());
        }
        if let Some((_, size)) = pools.iter().find(|(s, _)| s == n) {
            env.push(("MDM_DB_POOL".to_string(), size.to_string()));
        }
        if let Some(k) = &fetch_key {
            if *n == "mdm-staging" {
                env.push(("MDM_STAGING_FETCH_LISTEN".to_string(), fetch_listen.clone()));
                env.push(("MDM_STAGING_FETCH_KEY".to_string(), k.clone()));
            }
            if *n == "mdm-device" {
                env.push((
                    "MDM_STAGING_FETCH_URL".to_string(),
                    format!("http://{fetch_listen}"),
                ));
                env.push(("MDM_STAGING_FETCH_KEY".to_string(), k.clone()));
            }
        }
        if public.is_some() && *n == "mdm-api" {
            env.push(("MDM_API_LISTEN".to_string(), api_internal.clone()));
            if let Some(k) = &internal_key {
                env.push(("MDM_INTERNAL_KEY".to_string(), k.clone()));
            }
            if let Some(t) = &demo_token {
                let tokens = std::env::var("MDM_ADMIN_TOKENS")
                    .or_else(|_| std::env::var("MDM_ADMIN_TOKEN"))
                    .unwrap_or_default();
                let all = if tokens.trim().is_empty() {
                    t.clone()
                } else {
                    format!("{tokens},{t}")
                };
                env.push(("MDM_ADMIN_TOKENS".to_string(), all));
            }
        }
        let restarts = (demo_on && ["mdm-api", "mdm-device", "mdm-broker"].contains(n))
            .then(|| restart.clone());
        tasks.push(tokio::spawn(supervise(
            i,
            n,
            states.clone(),
            status.clone(),
            ServiceEnv {
                vars: env,
                db_url: logins.url(n),
                roles: roles.clone(),
            },
            stop_rx.clone(),
            DemoHooks {
                restart: restarts,
                dir: demo_dir.clone(),
            },
        )));
    }

    if let Some(addr) = &public {
        let front = front::Front {
            status: status.clone(),
            ready: Arc::new(AtomicBool::new(false)),
            api: format!("http://{api_internal}"),
            device: names
                .contains(&"mdm-device")
                .then(|| set("MDM_DEVICE_LISTEN").unwrap_or_else(|| "127.0.0.1:8081".into()))
                .and_then(|l| front::local_url(&l)),
            client: front::client(),
            resources: {
                let mut all = names.clone();
                all.push("mdm-supervisor");
                let probe = resources::Probe::new(&all);
                probe.measure_disk_later(Duration::from_secs(30));
                probe
            },
            internal_key: internal_key.clone(),
            trusted: mdm_http::guard::TrustedProxies::from_env(),
        };
        tokio::spawn(watch_api(front.clone()));
        if let (Some(dir), Some(token)) = (demo_dir.clone(), demo_token.clone()) {
            tokio::spawn(demo_setup(front.clone(), dir, token, restart.clone()));
        }
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding {addr}"))?;
        tracing::info!(listen = %addr, api = %api_internal, "console port (status page and admin API)");
        let app = front::router(front);
        tokio::spawn(async move {
            // Drops the client's connection when mdm-api asks for it (protection.answer = drop).
            if let Err(e) =
                mdm_http::serve::serve(listener, app, std::future::pending::<()>()).await
            {
                tracing::error!(error = %e, "console port stopped");
            }
        });
    } else if names.contains(&"mdm-api") {
        // Without the public port nobody watches the API; the state follows the services only.
        let st = status.clone();
        tokio::spawn(async move {
            loop {
                let failing = st.any_failing().await;
                st.set_state(if failing {
                    State::Degraded
                } else {
                    State::Running
                })
                .await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    let listen = std::env::var("MDM_SUPERVISOR_LISTEN").unwrap_or_else(|_| "127.0.0.1:8090".into());
    let s1 = states.clone();
    let s2 = states.clone();
    let app = Router::new()
        .route(
            "/healthz",
            get(move || {
                let s = s1.clone();
                async move {
                    let s = s.lock().await;
                    if s.iter().any(|x| x.failing) {
                        (StatusCode::SERVICE_UNAVAILABLE, "failing")
                    } else {
                        (StatusCode::OK, "ok")
                    }
                }
            }),
        )
        // Service details only for local callers (the container's own tools); anyone who can
        // reach this port from elsewhere gets a bare 404 (PLAN.md, "Quiet answers to
        // unrecognised traffic"). /healthz stays open for external health checks.
        .route(
            "/status",
            get(
                move |axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>| {
                    let s = s2.clone();
                    async move {
                        if !peer.ip().is_loopback() {
                            return mdm_http::guard::not_found();
                        }
                        Json(s.lock().await.clone()).into_response()
                    }
                },
            ),
        )
        .fallback(mdm_http::guard::unrecognised_fallback);
    let app = Router::new()
        .fallback_service(app)
        .layer(axum::middleware::from_fn(mdm_http::guard::hide_405));
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    tracing::info!(%listen, "supervisor health endpoint");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(mdm_http::shutdown_signal())
    .await?;

    // Shutdown signal received: stop every service.
    status.set_state(State::Stopping).await;
    let _ = stop_tx.send(true);
    for t in tasks {
        let _ = t.await;
    }
    tracing::info!("all services stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn edge_role_runs_the_cache_and_needs_a_server() {
        assert_eq!(
            super::services_for_with("edge", None, true).unwrap(),
            ["mdm-edge"]
        );
        let e = super::services_for_with("edge", None, false).unwrap_err();
        assert!(e.to_string().contains("MDM_SERVER_URL"), "{e}");
        assert_eq!(
            super::services_for_with("staging", None, true).unwrap(),
            ["mdm-staging"]
        );
    }
}
