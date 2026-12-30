// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Lab only: load test of the device API with simulated devices
//! (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: load test
//! with simulated devices"). It enrolls devices of every platform, keeps their credentials in a state
//! file, and plays an ordinary day, a policy change and a mass reconnect after an outage.
//! `server/deploy/lab-device-load.sh` sets up a server for it and runs it.
//!
//! ```text
//! MDM_LOAD_ENROLL_TOKEN=... cargo run --release -p mdm-device --example device_load -- \
//!     --server https://127.0.0.1:18953 --ca root.pem --state devices.json --devices 1000
//! ```
//!
//! - `--server URL` (needed; no default): only this machine or a private network, unless
//!   `--allow-public-address`. `--ca FILE`: root certificate (PEM) for https.
//! - `--state FILE` (needed): the devices with their keys. A later run uses them again and enrolls
//!   only what is missing. Lab secrets: keep it out of git.
//! - `MDM_LOAD_ENROLL_TOKEN` or `--token-file FILE`: enrollment tokens, used in turn (one per group).
//! - `--api URL` with `MDM_LOAD_ADMIN_TOKEN` or `--admin-token-file FILE`: for the policy phase.
//! - `--devices N`, `--phases steady,policy,reconnect`, `--interval SECS`, `--speed FACTOR`,
//!   `--steady-secs SECS`, `--outage-rounds N`, `--sources IP,IP`, `--verify-every N`,
//!   `--enroll-at-once N`, `--json FILE`.
//! - Limits: `--max-p95-ms`, `--max-errors` and `--max-busy` (shares), `--max-policy-secs`,
//!   `--max-reconnect-secs`.
//!
//! Exit code: 0 all limits met, 1 a limit missed, 2 not set up right, 3 this machine was the
//! bottleneck, so the run says nothing about the server.

mod client;
mod stats;

use anyhow::{bail, ensure, Context, Result};
use client::{Admin, Ctx, Device, Extra, Fail, Target};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use stats::{Limits, Phase, PhaseReport, Reached, Verdict};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::Instant;
use uuid::Uuid;

/// The policy the policy phase changes, made at the first run.
const POLICY_NAME: &str = "Load test";
/// How long after the reconnect the tool waits for the server to apply the queued reports.
const QUEUE_WAIT: Duration = Duration::from_secs(1800);

struct Args {
    server: String,
    ca: Option<PathBuf>,
    allow_public: bool,
    state: PathBuf,
    token_file: Option<PathBuf>,
    api: Option<String>,
    admin_token_file: Option<PathBuf>,
    devices: usize,
    phases: Vec<Phase>,
    /// Seconds between a device's rounds (the design's 15 minutes) and by how much they are
    /// compressed.
    interval: u64,
    speed: f64,
    /// Length of the steady phase; without it every device plays two rounds.
    steady_secs: Option<u64>,
    /// Failed rounds each device has behind it when the server comes back: 60 + 120 + 240 + 480
    /// seconds of backoff are a 15-minute outage.
    outage_rounds: u32,
    sources: Vec<IpAddr>,
    verify_every: usize,
    enroll_at_once: usize,
    json: Option<PathBuf>,
    limits: Limits,
}

fn args(mut it: impl Iterator<Item = String>) -> Result<Args> {
    let mut a = Args {
        server: String::new(),
        ca: None,
        allow_public: false,
        state: PathBuf::new(),
        token_file: None,
        api: None,
        admin_token_file: None,
        devices: 1000,
        phases: vec![Phase::Steady, Phase::Policy, Phase::Reconnect],
        interval: 900,
        speed: 1.0,
        steady_secs: None,
        outage_rounds: 4,
        sources: vec![],
        verify_every: 100,
        enroll_at_once: 64,
        json: None,
        limits: Limits {
            p95_ms: 1000.0,
            error_share: 0.001,
            busy_share: 0.01,
            policy_secs: 900.0,
            reconnect_secs: 1800.0,
        },
    };
    while let Some(k) = it.next() {
        if k == "--allow-public-address" {
            a.allow_public = true;
            continue;
        }
        let v = it.next().with_context(|| format!("{k} needs a value"))?;
        match k.as_str() {
            "--server" => a.server = v,
            "--ca" => a.ca = Some(v.into()),
            "--state" => a.state = v.into(),
            "--token-file" => a.token_file = Some(v.into()),
            "--api" => a.api = Some(v),
            "--admin-token-file" => a.admin_token_file = Some(v.into()),
            "--devices" => a.devices = v.parse()?,
            "--phases" => a.phases = v.split(',').map(phase).collect::<Result<_>>()?,
            "--interval" => a.interval = v.parse()?,
            "--speed" => a.speed = v.parse()?,
            "--steady-secs" => a.steady_secs = Some(v.parse()?),
            "--outage-rounds" => a.outage_rounds = v.parse()?,
            "--sources" => {
                a.sources = v
                    .split(',')
                    .map(|s| s.trim().parse())
                    .collect::<Result<_, _>>()?
            }
            "--verify-every" => a.verify_every = v.parse()?,
            "--enroll-at-once" => a.enroll_at_once = v.parse()?,
            "--json" => a.json = Some(v.into()),
            "--max-p95-ms" => a.limits.p95_ms = v.parse()?,
            "--max-errors" => a.limits.error_share = v.parse()?,
            "--max-busy" => a.limits.busy_share = v.parse()?,
            "--max-policy-secs" => a.limits.policy_secs = v.parse()?,
            "--max-reconnect-secs" => a.limits.reconnect_secs = v.parse()?,
            _ => bail!("unknown option {k}"),
        }
    }
    ensure!(
        !a.server.is_empty(),
        "--server is needed: the lab server's device address"
    );
    ensure!(
        !a.state.as_os_str().is_empty(),
        "--state is needed: the file with the devices"
    );
    ensure!(a.devices > 0, "--devices must be at least 1");
    ensure!(a.interval > 0, "--interval must be at least 1");
    ensure!(
        a.speed.is_finite() && a.speed > 0.0,
        "--speed must be above 0"
    );
    ensure!(a.enroll_at_once > 0, "--enroll-at-once must be at least 1");
    Ok(a)
}

fn phase(s: &str) -> Result<Phase> {
    Ok(match s.trim() {
        "steady" => Phase::Steady,
        "policy" => Phase::Policy,
        "reconnect" => Phase::Reconnect,
        other => bail!("unknown phase {other}: steady, policy or reconnect"),
    })
}

/// A secret from a file, else from the environment; never from the command line, which every
/// process on the machine can read.
fn secret(file: Option<&Path>, var: &str) -> Result<Option<String>> {
    let text = match file {
        Some(f) => {
            std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?
        }
        None => std::env::var(var).unwrap_or_default(),
    };
    let text = text.trim().to_string();
    Ok((!text.is_empty()).then_some(text))
}

// ---- the state file -------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct Saved {
    format: u32,
    /// The devices belong to this server.
    server: String,
    run: String,
    devices: Vec<Device>,
}

fn load(path: &Path, server: &str) -> Result<Saved> {
    match std::fs::read(path) {
        Ok(b) => {
            let s: Saved = serde_json::from_slice(&b)
                .with_context(|| format!("{} is not a state file", path.display()))?;
            ensure!(
                s.format == 1,
                "{}: unknown format {}",
                path.display(),
                s.format
            );
            ensure!(
                s.server == server,
                "{} holds devices of {}: give each server a file of its own",
                path.display(),
                s.server
            );
            Ok(s)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Saved {
            format: 1,
            server: server.into(),
            // Tells the devices of this file from those of another run on the same server.
            run: Uuid::new_v4().simple().to_string()[..8].to_string(),
            devices: vec![],
        }),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Written beside the old file and moved over it, readable by its owner only: it holds keys.
fn save(path: &Path, s: &Saved) -> Result<()> {
    let new = path.with_extension("new");
    let _ = std::fs::remove_file(&new);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let f = o
        .open(&new)
        .with_context(|| format!("writing {}", new.display()))?;
    let mut w = std::io::BufWriter::new(f);
    serde_json::to_writer(&mut w, s)?;
    std::io::Write::flush(&mut w)?;
    std::fs::rename(&new, path).with_context(|| format!("writing {}", path.display()))
}

// ---- this machine's own limits ---------------------------------------------------------

/// What this machine can't do for the run, from its limits: `open_files` it may have (`None`: not
/// known), `ports` of one address, `sources` addresses. A closed connection keeps its port for a
/// minute, so a burst of every device can need two ports each.
fn too_small(
    devices: usize,
    rounds_per_sec: f64,
    open_files: Option<u64>,
    ports: Option<u64>,
    sources: usize,
) -> Vec<String> {
    let mut out = vec![];
    let files = devices as u64 + 100;
    if open_files.is_some_and(|n| n < files) {
        out.push(format!(
            "it may open {} files and {files} are needed: raise it (ulimit -n)",
            open_files.unwrap_or_default()
        ));
    }
    let needed = (devices as f64 * 2.0).max(rounds_per_sec * 60.0) as u64;
    if let Some(p) = ports {
        let have = p * sources.max(1) as u64;
        if have < needed {
            out.push(format!(
                "it has {have} ports to connect from and about {needed} are needed: give more \
                 addresses with --sources (on loopback 127.0.0.2, 127.0.0.3 and so on)"
            ));
        }
    }
    out
}

/// The soft limit on open files in `/proc/self/limits`.
fn open_files(limits: &str) -> Option<u64> {
    let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
    match line.split_whitespace().nth(3)? {
        "unlimited" => Some(u64::MAX),
        n => n.parse().ok(),
    }
}

/// How many ports `/proc/sys/net/ipv4/ip_local_port_range` allows.
fn port_count(range: &str) -> Option<u64> {
    let mut it = range.split_whitespace().map(|n| n.parse::<u64>());
    let (low, high) = (it.next()?.ok()?, it.next()?.ok()?);
    (high >= low).then(|| high - low + 1)
}

/// Watch how late this program's own timers are: when they are, its latencies are its own.
async fn watch_lag(ctx: Arc<Ctx>) {
    const TICK: Duration = Duration::from_millis(20);
    loop {
        let t = Instant::now();
        tokio::time::sleep(TICK).await;
        ctx.rec.lag(t.elapsed().saturating_sub(TICK));
    }
}

// ---- phases ---------------------------------------------------------------------------

fn units() -> (f64, f64) {
    (rand::random(), rand::random())
}

/// Enroll what is missing up to `a.devices` and give every new device its first sync.
async fn enroll(ctx: &Arc<Ctx>, a: &Args, saved: &mut Saved, tokens: Vec<String>) -> Result<u64> {
    let have: BTreeSet<usize> = saved.devices.iter().map(|d| d.n).collect();
    let missing: Vec<usize> = (0..a.devices).filter(|n| !have.contains(n)).collect();
    if missing.is_empty() {
        return Ok(0);
    }
    ensure!(
        !tokens.is_empty(),
        "{} devices to enroll: give an enrollment token in MDM_LOAD_ENROLL_TOKEN or --token-file",
        missing.len()
    );
    println!("enrolling {} devices", missing.len());
    let tokens = Arc::new(tokens);
    let gate = Arc::new(Semaphore::new(a.enroll_at_once));
    let mut jobs = JoinSet::new();
    for n in missing {
        let (ctx, tokens, gate) = (ctx.clone(), tokens.clone(), gate.clone());
        let sample = a.verify_every > 0 && n % a.verify_every == 0;
        jobs.spawn(async move {
            let _turn = gate.acquire_owned().await.expect("open");
            let token = &tokens[n % tokens.len()];
            let mut tries = 0;
            let mut d = loop {
                tries += 1;
                match ctx.enroll(n, token, sample).await {
                    Ok(d) => break d,
                    // A refused token stays refused.
                    Err(Fail::Status(s)) if (400..500).contains(&s) => return Err(Fail::Status(s)),
                    Err(e) if tries == 5 => return Err(e),
                    Err(Fail::Busy(s)) => tokio::time::sleep(Duration::from_secs(s)).await,
                    Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
                }
            };
            // The agent syncs right after enrolling. A failure is made up for in the next phase.
            let _ = ctx.round(&mut d, Extra::default()).await;
            Ok(d)
        });
    }
    let mut enrolled = 0;
    let mut failed: BTreeMap<String, usize> = BTreeMap::new();
    while let Some(r) = jobs.join_next().await {
        match r.context("a device's task ended")? {
            Ok(d) => {
                saved.devices.push(d);
                enrolled += 1;
                if enrolled % 2000 == 0 {
                    println!("  {enrolled} enrolled");
                    // An enrolled device can't be had again: don't lose it if the run is stopped.
                    save(&a.state, saved)?;
                }
            }
            Err(e) => *failed.entry(e.to_string()).or_default() += 1,
        }
    }
    saved.devices.sort_by_key(|d| d.n);
    save(&a.state, saved)?;
    if !failed.is_empty() {
        for (why, n) in &failed {
            eprintln!("  {n} devices not enrolled: {why}");
        }
        bail!("not every device could enroll (token used up or expired, server not reachable?)");
    }
    Ok(enrolled)
}

/// Wait for every device's task and return the devices in the order they were given.
async fn gather<T: Send + 'static>(jobs: Vec<tokio::task::JoinHandle<T>>) -> Result<Vec<T>> {
    let mut out = Vec::with_capacity(jobs.len());
    for j in jobs {
        out.push(j.await.context("a device's task ended")?);
    }
    Ok(out)
}

/// An ordinary day: every device's rounds spread evenly over the (compressed) interval.
async fn steady(ctx: &Arc<Ctx>, a: &Args, devices: Vec<Device>) -> Result<(Vec<Device>, u64)> {
    let cycle = Duration::from_secs_f64(a.interval as f64 / a.speed);
    let length = a.steady_secs.map_or(cycle * 2, Duration::from_secs);
    // An agent looks at its inventory every 6 hours and for an update every hour.
    let share = |every: f64| (a.interval as f64 / every).min(1.0);
    let (inventory, release) = (share(6.0 * 3600.0), share(3600.0));
    let speed = a.speed;
    let start = Instant::now();
    let end = start + length;
    let rounds = Arc::new(AtomicU64::new(0));
    let count = devices.len();
    let jobs = devices
        .into_iter()
        .enumerate()
        .map(|(i, mut d)| {
            let (ctx, rounds) = (ctx.clone(), rounds.clone());
            tokio::spawn(async move {
                let mut due = start + cycle.mul_f64(i as f64 / count as f64);
                let mut failures = client::Failures::default();
                while due < end {
                    tokio::time::sleep_until(due).await;
                    rounds.fetch_add(1, Ordering::Relaxed);
                    let extra = Extra {
                        inventory: rand::random::<f64>() < inventory,
                        release: rand::random::<f64>() < release,
                    };
                    let r = ctx.round(&mut d, extra).await;
                    due = Instant::now()
                        + match &r.fail {
                            None => {
                                failures = client::Failures::default();
                                let asked = r.next_check_in.unwrap_or(0) as f64 / speed;
                                cycle.max(Duration::from_secs_f64(asked))
                            }
                            // Real seconds: a crowded server needs them whatever the speed is.
                            Some(f) => {
                                let n = failures.add(f);
                                Duration::from_secs(client::wait_after(f, n, units()))
                            }
                        };
                }
                d
            })
        })
        .collect();
    Ok((gather(jobs).await?, rounds.load(Ordering::Relaxed)))
}

/// Every device at the same moment, each until it has what `goal` asks for and has finished its
/// round. `failures`: failed rounds in a row it already has behind it.
async fn all_at_once(
    ctx: &Arc<Ctx>,
    devices: Vec<Device>,
    failures: u32,
    goal: fn(&Device, &HashMap<Uuid, i64>) -> bool,
    revisions: HashMap<Uuid, i64>,
    give_up: Duration,
) -> Result<(Vec<Device>, u64, Reached)> {
    let revisions = Arc::new(revisions);
    let rounds = Arc::new(AtomicU64::new(0));
    let start = Instant::now() + Duration::from_millis(200);
    let jobs = devices
        .into_iter()
        .map(|mut d| {
            let (ctx, rounds, revisions) = (ctx.clone(), rounds.clone(), revisions.clone());
            let mut failures = client::Failures {
                count: failures,
                busy: false,
            };
            tokio::spawn(async move {
                let mut there = None;
                let mut finished = None;
                tokio::time::sleep_until(start).await;
                loop {
                    rounds.fetch_add(1, Ordering::Relaxed);
                    let r = ctx.round(&mut d, Extra::default()).await;
                    if let (None, Some(at), true) = (there, r.synced, goal(&d, &revisions)) {
                        there = Some(Instant::from_std(at).duration_since(start).as_secs_f64());
                    }
                    let wait = match &r.fail {
                        None if there.is_some() => {
                            finished = Some(start.elapsed().as_secs_f64());
                            break;
                        }
                        // Synced, but not what it should have got: ask again.
                        None => 60,
                        Some(f) => {
                            let n = failures.add(f);
                            client::wait_after(f, n, units())
                        }
                    };
                    let wait = Duration::from_secs(wait);
                    if start.elapsed() + wait > give_up {
                        break;
                    }
                    tokio::time::sleep(wait).await;
                }
                (d, (there, finished))
            })
        })
        .collect();
    let (devices, times): (Vec<_>, Vec<_>) = gather(jobs).await?.into_iter().unzip();
    let reached = Reached::new(&times);
    Ok((devices, rounds.load(Ordering::Relaxed), reached))
}

/// Publish a new version of the load test policy and assign it to the devices' groups, beside what
/// they have. Returns the revision each group's devices must come to.
async fn change_policy(admin: &Admin, groups: &BTreeSet<Uuid>) -> Result<HashMap<Uuid, i64>> {
    let policies = admin.call("GET", "/api/v1/policies", None).await?;
    let known = policies
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["name"] == POLICY_NAME)
        .map(|p| p["id"].clone());
    let id = match known {
        Some(id) => id,
        None => admin
            .call(
                "POST",
                "/api/v1/policies",
                Some(
                    json!({"name": POLICY_NAME, "description": "Changed by the device load test"}),
                ),
            )
            .await?["id"]
            .clone(),
    };
    let id = id.as_str().context("the policy has no id")?;
    // Linux' own default or one below: harmless should a real device be in one of the groups.
    let swappiness = 59 + chrono::Utc::now().timestamp() % 2;
    let version = admin
        .call(
            "POST",
            &format!("/api/v1/policies/{id}/versions"),
            Some(json!({"settings": [{
                "type": "linux.sysctl@1", "id": "load-test",
                "value": {"values": {"vm.swappiness": swappiness.to_string()}},
            }]})),
        )
        .await?["version"]
        .as_i64()
        .context("the policy has no version")?;
    let mut out = HashMap::new();
    for g in groups {
        let path = format!("/api/v1/device-groups/{g}/policies");
        let now = admin.call("GET", &path, None).await?;
        let mut assignments: Vec<Value> = now["assignments"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["policy_id"] != id)
            .map(|p| json!({"policy_id": p["policy_id"], "version": p["version"], "priority": p["priority"]}))
            .collect();
        assignments.push(json!({"policy_id": id, "version": version, "priority": 0}));
        let signed = admin
            .call("PUT", &path, Some(json!({ "assignments": assignments })))
            .await?;
        let revision = signed["revision"]
            .as_i64()
            .context("the group has no revision")?;
        out.insert(*g, revision);
    }
    Ok(out)
}

/// Seconds from `start` until the server has applied every report it queued; `None` when it took
/// longer than the tool waits.
async fn queue_empty(admin: &Admin, start: Instant) -> Result<Option<f64>> {
    let deadline = Instant::now() + QUEUE_WAIT;
    loop {
        let q = admin.call("GET", "/api/v1/ingest", None).await?;
        if q["waiting"].as_i64().context("no queue figures")? == 0 {
            return Ok(Some(start.elapsed().as_secs_f64()));
        }
        if Instant::now() > deadline {
            return Ok(None);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

// ---- the run --------------------------------------------------------------------------

/// Set the misses, print the phase and keep it.
fn done(mut p: PhaseReport, limits: &Limits, all: &mut Vec<PhaseReport>) {
    p.misses = stats::misses(&p, limits);
    print!("{}", stats::text(&p));
    all.push(p);
}

async fn run(a: Args) -> Result<Verdict> {
    let ca = match &a.ca {
        Some(f) => {
            Some(std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?)
        }
        None => None,
    };
    let target = Target::new(&a.server, ca.as_deref(), a.allow_public).await?;
    let admin = match (
        &a.api,
        secret(a.admin_token_file.as_deref(), "MDM_LOAD_ADMIN_TOKEN")?,
    ) {
        (Some(url), Some(token)) => Some(Admin {
            target: Target::new(url, ca.as_deref(), a.allow_public).await?,
            token,
        }),
        _ => None,
    };
    ensure!(
        admin.is_some() || !a.phases.contains(&Phase::Policy),
        "the policy phase needs --api and an admin token in MDM_LOAD_ADMIN_TOKEN or \
         --admin-token-file (or leave it out with --phases steady,reconnect)"
    );
    let tokens: Vec<String> = secret(a.token_file.as_deref(), "MDM_LOAD_ENROLL_TOKEN")?
        .unwrap_or_default()
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();

    let rate = a.devices as f64 * a.speed / a.interval as f64;
    let read = |f: &str| std::fs::read_to_string(f).ok();
    let small = too_small(
        a.devices,
        rate,
        read("/proc/self/limits").and_then(|t| open_files(&t)),
        read("/proc/sys/net/ipv4/ip_local_port_range").and_then(|t| port_count(&t)),
        a.sources.len(),
    );
    if !small.is_empty() {
        for s in &small {
            eprintln!("this machine is too small for {} devices: {s}", a.devices);
        }
        return Ok(Verdict::ClientLimited);
    }

    let mut saved = load(&a.state, &target.url)?;
    println!(
        "server {} ({}), {} devices, {}",
        target.url,
        target.ip(),
        a.devices,
        if target.is_https() {
            "one TLS connection with the device certificate per round"
        } else {
            "plain HTTP with the device credential (real agents use TLS: expect better figures)"
        }
    );
    println!(
        "a round every {} s at speed {}: {rate:.1} rounds a second, as many as {:.0} devices make at \
         the real interval",
        a.interval,
        a.speed,
        a.devices as f64 * a.speed
    );
    println!(
        "signatures: 1 device in {} checks every one, the rest only read the answers (checking by \
         all would measure this machine)",
        a.verify_every
    );

    let ctx = Arc::new(Ctx {
        target,
        sources: a.sources.clone(),
        rec: Default::default(),
        version: "0.0.1".into(),
        run: saved.run.clone(),
    });
    let lag = tokio::spawn(watch_lag(ctx.clone()));
    let mut phases = vec![];

    let start = Instant::now();
    let enrolled = enroll(&ctx, &a, &mut saved, tokens).await?;
    let took = start.elapsed();
    let p = ctx
        .rec
        .finish(Phase::Enroll, enrolled as usize, enrolled, took);
    if enrolled > 0 {
        done(p, &a.limits, &mut phases);
    }

    // Devices beyond --devices stay in the file and out of the run.
    let rest = saved.devices.split_off(a.devices.min(saved.devices.len()));
    let mut devices = std::mem::take(&mut saved.devices);
    for phase in &a.phases {
        println!("\nplaying {phase:?}");
        let mut notes = vec![];
        let mut reached = None;
        let mut queue = None;
        let start;
        let rounds;
        match phase {
            Phase::Steady => {
                start = Instant::now();
                (devices, rounds) = steady(&ctx, &a, devices).await?;
            }
            Phase::Policy => {
                let admin = admin.as_ref().context("no admin")?;
                let groups: BTreeSet<Uuid> = devices.iter().filter_map(|d| d.group).collect();
                let without = devices.iter().filter(|d| d.group.is_none()).count();
                ensure!(
                    without == 0,
                    "{without} devices have no group: use tokens with a device group, and play the \
                     steady phase first"
                );
                let revisions = change_policy(admin, &groups).await?;
                notes.push(format!(
                    "a new policy for {} groups; every device is told at once, as push does",
                    groups.len()
                ));
                start = Instant::now();
                let give_up = Duration::from_secs_f64(a.limits.policy_secs * 1.5);
                let goal = |d: &Device, r: &HashMap<Uuid, i64>| {
                    d.group
                        .and_then(|g| r.get(&g))
                        .is_some_and(|want| d.revision >= *want)
                };
                let r;
                (devices, rounds, r) =
                    all_at_once(&ctx, devices, 0, goal, revisions, give_up).await?;
                reached = Some(r);
            }
            Phase::Reconnect => {
                notes.push(format!(
                    "every device has {} failed rounds behind it and comes back at the same moment",
                    a.outage_rounds
                ));
                start = Instant::now();
                let give_up = Duration::from_secs_f64(a.limits.reconnect_secs * 1.5);
                let r;
                (devices, rounds, r) = all_at_once(
                    &ctx,
                    devices,
                    a.outage_rounds,
                    |_, _| true,
                    HashMap::new(),
                    give_up,
                )
                .await?;
                reached = Some(r);
            }
            Phase::Enroll => continue,
        }
        let mut p = ctx
            .rec
            .finish(*phase, devices.len(), rounds, start.elapsed());
        if let (Phase::Reconnect, Some(admin)) = (phase, &admin) {
            queue = queue_empty(admin, start).await?;
            if queue.is_none() {
                notes.push("reports still waited in the server's queue when the tool ended".into());
            }
        }
        p.notes = notes;
        p.reached = reached;
        p.queue_empty_secs = queue;
        done(p, &a.limits, &mut phases);
    }
    lag.abort();

    devices.extend(rest);
    saved.devices = devices;
    save(&a.state, &saved)?;

    let verdict = stats::verdict(&phases);
    println!(
        "\nresult: {}",
        match verdict {
            Verdict::Passed => "every limit met",
            Verdict::Missed => "limits missed",
            Verdict::ClientLimited =>
                "not valid: this machine was the bottleneck; use another one, fewer devices or more --sources",
        }
    );
    if let Some(f) = &a.json {
        let doc = json!({
            "format": 1,
            "at": chrono::Utc::now(),
            "server": ctx.target.url,
            "devices": a.devices,
            "interval_secs": a.interval,
            "speed": a.speed,
            "outage_rounds": a.outage_rounds,
            "verify_every": a.verify_every,
            "limits": a.limits,
            "phases": phases,
            "result": verdict,
        });
        std::fs::write(f, serde_json::to_vec_pretty(&doc)?)
            .with_context(|| format!("writing {}", f.display()))?;
        println!("figures: {}", f.display());
    }
    Ok(verdict)
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let r = match args(std::env::args().skip(1)) {
        Ok(a) => run(a).await,
        Err(e) => Err(e),
    };
    match r {
        Ok(v) => std::process::ExitCode::from(v as u8),
        Err(e) => {
            eprintln!("device_load: {e:#}");
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Args> {
        args(s.split_whitespace().map(str::to_string))
    }

    #[test]
    fn there_is_no_default_server() {
        assert!(parse("--state x.json").is_err());
        assert!(parse("--server http://127.0.0.1:1").is_err());
        let a = parse("--server http://127.0.0.1:1 --state x.json --phases policy,steady").unwrap();
        assert_eq!(a.phases, [Phase::Policy, Phase::Steady]);
        assert!(!a.allow_public);
        assert!(parse("--server x --state y --speed 0").is_err());
        assert!(parse("--server x --state y --token abc").is_err());
    }

    #[test]
    fn this_machines_limits_are_read_and_judged() {
        let limits = "Limit                     Soft Limit           Hard Limit           Units     \n\
                      Max processes             1                    2                    processes \n\
                      Max open files            1024                 524288               files     \n";
        assert_eq!(open_files(limits), Some(1024));
        assert_eq!(open_files(""), None);
        assert_eq!(port_count("32768\t60999\n"), Some(28232));
        assert_eq!(port_count("x"), None);
        assert!(too_small(20_000, 55.0, Some(1_048_576), Some(28_232), 4).is_empty());
        assert_eq!(
            too_small(20_000, 55.0, Some(1024), Some(28_232), 1).len(),
            2
        );
        // Many short connections use up the ports too: each keeps its port for a minute.
        assert_eq!(too_small(100, 1000.0, None, Some(28_232), 1).len(), 1);
        assert!(too_small(100_000, 1.0, None, None, 0).is_empty());
    }

    #[test]
    fn the_state_file_belongs_to_one_server() {
        let dir = std::env::temp_dir().join(format!("device-load-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("state.json");
        let s = load(&f, "https://127.0.0.1:1").unwrap();
        assert!(s.devices.is_empty());
        save(&f, &s).unwrap();
        save(&f, &s).unwrap();
        assert_eq!(load(&f, "https://127.0.0.1:1").unwrap().run, s.run);
        assert!(load(&f, "https://127.0.0.1:2").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&f).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
