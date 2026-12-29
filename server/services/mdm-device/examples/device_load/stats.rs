// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a phase of the load test measured, as text and JSON, and whether it met the limits.

use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Duration;

/// The pseudo-route for opening a connection (TCP and TLS).
pub const CONNECT: &str = "connect";

/// Above this 99th percentile the client itself was too slow to be trusted with latencies.
pub const MAX_CLIENT_LAG_MS: f64 = 100.0;

#[derive(Default)]
struct Route {
    /// Times of the requests that were served, in microseconds. A busy answer is quick, so counting
    /// it here would make a crowded server look fast.
    served_us: Vec<u64>,
    statuses: BTreeMap<u16, u64>,
    /// Requests without an answer, by what went wrong.
    broken: BTreeMap<String, u64>,
}

#[derive(Default)]
struct Seen {
    routes: BTreeMap<&'static str, Route>,
    /// What went wrong on this machine (no sockets or ports left), never the server's fault.
    client: BTreeMap<String, u64>,
    signatures_checked: u64,
    bad_signatures: BTreeMap<String, u64>,
    lag_us: Vec<u64>,
}

/// Collects the figures of the running phase.
#[derive(Default)]
pub struct Recorder(Mutex<Seen>);

impl Recorder {
    fn with(&self, f: impl FnOnce(&mut Seen)) {
        f(&mut self.0.lock().expect("recorder"))
    }

    pub fn answer(&self, route: &'static str, status: u16, took: Duration) {
        self.with(|s| {
            let r = s.routes.entry(route).or_default();
            *r.statuses.entry(status).or_default() += 1;
            if status != 503 {
                r.served_us.push(took.as_micros() as u64);
            }
        })
    }

    /// A connection that was opened.
    pub fn connected(&self, took: Duration) {
        self.with(|s| {
            let r = s.routes.entry(CONNECT).or_default();
            r.served_us.push(took.as_micros() as u64);
        })
    }

    pub fn broken(&self, route: &'static str, why: &str) {
        self.with(|s| {
            let r = s.routes.entry(route).or_default();
            *r.broken.entry(why.to_string()).or_default() += 1;
        })
    }

    pub fn client_error(&self, why: &str) {
        self.with(|s| *s.client.entry(why.to_string()).or_default() += 1)
    }

    /// The signatures of one answer were checked; `Err` holds what was wrong.
    pub fn checked(&self, result: Result<(), String>) {
        self.with(|s| {
            s.signatures_checked += 1;
            if let Err(e) = result {
                *s.bad_signatures.entry(e).or_default() += 1;
            }
        })
    }

    pub fn lag(&self, late: Duration) {
        self.with(|s| s.lag_us.push(late.as_micros() as u64))
    }

    /// End the phase: its report, with the recorder empty for the next one.
    pub fn finish(&self, phase: Phase, devices: usize, rounds: u64, took: Duration) -> PhaseReport {
        let mut seen = std::mem::take(&mut *self.0.lock().expect("recorder"));
        let seconds = took.as_secs_f64();
        let routes = seen
            .routes
            .into_iter()
            .map(|(name, r)| route_report(name, r, seconds))
            .collect();
        PhaseReport {
            phase,
            devices,
            seconds,
            rounds,
            routes,
            reached: None,
            queue_empty_secs: None,
            client_errors: seen.client,
            client_lag_p99_ms: percentile(&mut seen.lag_us, 0.99) / 1000.0,
            signatures_checked: seen.signatures_checked,
            bad_signatures: seen.bad_signatures,
            notes: vec![],
            misses: vec![],
        }
    }
}

/// The nearest-rank percentile (`p` between 0 and 1) in the values' unit; 0 without values.
pub fn percentile(values: &mut [u64], p: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_unstable();
    let rank = (p * values.len() as f64).ceil() as usize;
    values[rank.clamp(1, values.len()) - 1] as f64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Enroll,
    Steady,
    Policy,
    Reconnect,
}

#[derive(Debug, Default, Serialize)]
pub struct RouteReport {
    pub route: String,
    pub requests: u64,
    pub per_second: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    /// Answers `503`.
    pub busy: u64,
    pub busy_share: f64,
    /// Answers a real agent would not expect.
    pub unexpected: u64,
    /// Requests that got no answer.
    pub unanswered: u64,
    pub statuses: BTreeMap<u16, u64>,
    pub unanswered_by: BTreeMap<String, u64>,
}

fn route_report(name: &str, mut r: Route, seconds: f64) -> RouteReport {
    let unanswered: u64 = r.broken.values().sum();
    let answered: u64 = r.statuses.values().sum();
    // Opening a connection has no status.
    let requests = unanswered
        + if name == CONNECT {
            r.served_us.len() as u64
        } else {
            answered
        };
    let busy = r.statuses.get(&503).copied().unwrap_or(0);
    let ms = |v: &mut Vec<u64>, p| percentile(v, p) / 1000.0;
    RouteReport {
        route: name.to_string(),
        requests,
        per_second: requests as f64 / seconds.max(0.001),
        p50_ms: ms(&mut r.served_us, 0.5),
        p95_ms: ms(&mut r.served_us, 0.95),
        p99_ms: ms(&mut r.served_us, 0.99),
        max_ms: ms(&mut r.served_us, 1.0),
        busy,
        busy_share: share(busy, requests),
        unexpected: r
            .statuses
            .iter()
            .filter(|(status, _)| !expected(name, **status))
            .map(|(_, n)| n)
            .sum(),
        unanswered,
        statuses: r.statuses,
        unanswered_by: r.broken,
    }
}

fn share(part: u64, of: u64) -> f64 {
    part as f64 / of.max(1) as f64
}

/// Whether an agent takes this status as a normal answer. The optional routes answer `404` where
/// there is nothing for the device.
fn expected(route: &str, status: u16) -> bool {
    matches!(status, 200..=299 | 304 | 503)
        || (status == 404 && matches!(route, "factors" | "agent-release"))
}

/// When the devices got what the phase is about: the new policy, or the first sync after the outage.
#[derive(Debug, Default, Serialize)]
pub struct Reached {
    pub devices: usize,
    /// Devices that never got there before the tool gave up.
    pub missing: usize,
    pub p50_secs: f64,
    pub p95_secs: f64,
    /// When the last one got there; absent while some are missing.
    pub all_secs: Option<f64>,
    /// When every device had also finished the round (its reports taken); absent while some hadn't.
    pub finished_secs: Option<f64>,
}

impl Reached {
    /// From each device's seconds until it got there and until its round was finished.
    pub fn new(devices: &[(Option<f64>, Option<f64>)]) -> Reached {
        let mut ms: Vec<u64> = devices
            .iter()
            .filter_map(|d| d.0)
            .map(|s| (s * 1000.0) as u64)
            .collect();
        let missing = devices.len() - ms.len();
        let last = |all: Option<Vec<f64>>| all.map(|v| v.into_iter().fold(0.0, f64::max));
        Reached {
            devices: devices.len(),
            missing,
            p50_secs: percentile(&mut ms, 0.5) / 1000.0,
            p95_secs: percentile(&mut ms, 0.95) / 1000.0,
            all_secs: last(devices.iter().map(|d| d.0).collect()),
            finished_secs: last(devices.iter().map(|d| d.1).collect()),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PhaseReport {
    pub phase: Phase,
    pub devices: usize,
    pub seconds: f64,
    /// Rounds the devices began (a sync and what follows it).
    pub rounds: u64,
    pub routes: Vec<RouteReport>,
    pub reached: Option<Reached>,
    /// Until the server had applied every report it had queued, from the start of the phase.
    pub queue_empty_secs: Option<f64>,
    pub client_errors: BTreeMap<String, u64>,
    pub client_lag_p99_ms: f64,
    pub signatures_checked: u64,
    pub bad_signatures: BTreeMap<String, u64>,
    pub notes: Vec<String>,
    /// Limits this phase missed, in words.
    pub misses: Vec<String>,
}

/// What a run must meet (docs/design/scalability-device-side-decisions-queues-and-server-pools.md,
/// "Build spec: load test with simulated devices").
#[derive(Debug, Clone, Serialize)]
pub struct Limits {
    /// Steady phase: 95th percentile of every route.
    pub p95_ms: f64,
    /// Every phase: answers no agent expects; steady phase: also requests without an answer.
    pub error_share: f64,
    /// Steady phase: `503` answers.
    pub busy_share: f64,
    /// Policy phase: every device has the new policy.
    pub policy_secs: f64,
    /// Reconnect phase: every device has synced.
    pub reconnect_secs: f64,
}

/// The limits a phase missed.
pub fn misses(p: &PhaseReport, limits: &Limits) -> Vec<String> {
    let mut out = vec![];
    for r in &p.routes {
        let steady = p.phase == Phase::Steady;
        let failed = r.unexpected + if steady { r.unanswered } else { 0 };
        let failed_share = share(failed, r.requests);
        if failed_share > limits.error_share {
            out.push(format!(
                "{}: {failed} of {} requests failed ({:.2} %, limit {:.2} %)",
                r.route,
                r.requests,
                failed_share * 100.0,
                limits.error_share * 100.0
            ));
        }
        if steady && r.busy_share > limits.busy_share {
            out.push(format!(
                "{}: {:.2} % busy answers (limit {:.2} %)",
                r.route,
                r.busy_share * 100.0,
                limits.busy_share * 100.0
            ));
        }
        if steady && r.p95_ms > limits.p95_ms {
            out.push(format!(
                "{}: 95th percentile {:.0} ms (limit {:.0} ms)",
                r.route, r.p95_ms, limits.p95_ms
            ));
        }
    }
    if !p.bad_signatures.is_empty() {
        out.push("answers with a signature that did not verify".into());
    }
    let limit = match p.phase {
        Phase::Policy => Some((limits.policy_secs, "on the new policy")),
        Phase::Reconnect => Some((limits.reconnect_secs, "synced")),
        Phase::Enroll | Phase::Steady => None,
    };
    if let (Some(r), Some((limit, what))) = (&p.reached, limit) {
        match r.all_secs {
            None => out.push(format!(
                "{} devices not {what} when the tool gave up",
                r.missing
            )),
            Some(s) if s > limit => out.push(format!(
                "all devices {what} after {s:.0} s (limit {limit:.0} s)"
            )),
            Some(_) => {}
        }
    }
    out
}

/// How a run ended; the process's exit code (2 is a usage or setup error).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Passed = 0,
    Missed = 1,
    /// This machine was the bottleneck, so the figures don't say what the server can do.
    ClientLimited = 3,
}

/// Judge the run. A client without sockets or ports sent less than it should have, so even a pass
/// means nothing. A slow client only makes figures worse: a pass still counts, a miss doesn't.
pub fn verdict(phases: &[PhaseReport]) -> Verdict {
    let missed = phases.iter().any(|p| !p.misses.is_empty());
    let out_of_sockets = phases.iter().any(|p| !p.client_errors.is_empty());
    let slow = phases
        .iter()
        .any(|p| !p.misses.is_empty() && p.client_lag_p99_ms > MAX_CLIENT_LAG_MS);
    if out_of_sockets || slow {
        Verdict::ClientLimited
    } else if missed {
        Verdict::Missed
    } else {
        Verdict::Passed
    }
}

fn counts<K: std::fmt::Display>(m: &BTreeMap<K, u64>) -> String {
    m.iter()
        .map(|(k, n)| format!("{k} x{n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A phase as readable text.
pub fn text(p: &PhaseReport) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "\n== {:?}: {} devices, {} rounds in {:.1} s",
        p.phase, p.devices, p.rounds, p.seconds
    );
    let _ = writeln!(
        o,
        "{:<14} {:>9} {:>8} {:>9} {:>9} {:>9} {:>9} {:>7} {:>7} {:>7}",
        "route",
        "requests",
        "per s",
        "p50 ms",
        "p95 ms",
        "p99 ms",
        "max ms",
        "503",
        "errors",
        "lost"
    );
    for r in &p.routes {
        let _ = writeln!(
            o,
            "{:<14} {:>9} {:>8.1} {:>9.1} {:>9.1} {:>9.1} {:>9.1} {:>6.2}% {:>7} {:>7}",
            r.route,
            r.requests,
            r.per_second,
            r.p50_ms,
            r.p95_ms,
            r.p99_ms,
            r.max_ms,
            r.busy_share * 100.0,
            r.unexpected,
            r.unanswered
        );
    }
    for r in &p.routes {
        if r.unexpected > 0 || r.busy > 0 {
            let _ = writeln!(o, "  {} answers: {}", r.route, counts(&r.statuses));
        }
        if r.unanswered > 0 {
            let _ = writeln!(
                o,
                "  {} without an answer: {}",
                r.route,
                counts(&r.unanswered_by)
            );
        }
    }
    if let Some(r) = &p.reached {
        let secs = |s: Option<f64>| s.map_or("never".to_string(), |s| format!("{s:.1} s"));
        let _ = writeln!(
            o,
            "  devices there: {} of {}; half after {:.1} s, 95 % after {:.1} s, all: {}; rounds finished: {}",
            r.devices - r.missing,
            r.devices,
            r.p50_secs,
            r.p95_secs,
            secs(r.all_secs),
            secs(r.finished_secs)
        );
    }
    if let Some(s) = p.queue_empty_secs {
        let _ = writeln!(o, "  every queued report applied after {s:.1} s");
    }
    let _ = writeln!(
        o,
        "  signatures: {} answers checked, {} bad",
        p.signatures_checked,
        p.bad_signatures.values().sum::<u64>()
    );
    if !p.bad_signatures.is_empty() {
        let _ = writeln!(o, "  bad signatures: {}", counts(&p.bad_signatures));
    }
    if !p.client_errors.is_empty() {
        let _ = writeln!(
            o,
            "  THIS MACHINE ran out of sockets or ports: {}",
            counts(&p.client_errors)
        );
    }
    if p.client_lag_p99_ms > MAX_CLIENT_LAG_MS {
        let _ = writeln!(
            o,
            "  THIS MACHINE was overloaded (its own timers {:.0} ms late): the times above include that",
            p.client_lag_p99_ms
        );
    }
    for n in &p.notes {
        let _ = writeln!(o, "  note: {n}");
    }
    for m in &p.misses {
        let _ = writeln!(o, "  MISSED {m}");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        p95_ms: 1000.0,
        error_share: 0.001,
        busy_share: 0.01,
        policy_secs: 900.0,
        reconnect_secs: 1800.0,
    };

    fn report(phase: Phase, fill: impl FnOnce(&Recorder)) -> PhaseReport {
        let r = Recorder::default();
        fill(&r);
        let mut p = r.finish(phase, 100, 100, Duration::from_secs(10));
        p.misses = misses(&p, &LIMITS);
        p
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn percentiles_take_the_nearest_rank() {
        assert_eq!(percentile(&mut [], 0.5), 0.0);
        assert_eq!(percentile(&mut [7], 0.0), 7.0);
        assert_eq!(percentile(&mut [7], 1.0), 7.0);
        let mut v: Vec<u64> = (1..=100).rev().collect();
        assert_eq!(percentile(&mut v, 0.5), 50.0);
        assert_eq!(percentile(&mut v, 0.95), 95.0);
        assert_eq!(percentile(&mut v, 0.99), 99.0);
        assert_eq!(percentile(&mut v, 1.0), 100.0);
    }

    #[test]
    fn busy_answers_count_but_do_not_flatter_the_times() {
        let p = report(Phase::Steady, |r| {
            r.answer("sync", 200, ms(100));
            for _ in 0..3 {
                r.answer("sync", 503, ms(1));
            }
        });
        let s = &p.routes[0];
        assert_eq!((s.requests, s.busy, s.unexpected), (4, 3, 0));
        assert_eq!(s.p50_ms, 100.0);
        assert_eq!(s.busy_share, 0.75);
        assert_eq!(s.per_second, 0.4);
        assert_eq!(p.misses.len(), 1, "{:?}", p.misses);
        assert_eq!(verdict(&[p]), Verdict::Missed);
    }

    #[test]
    fn a_quiet_run_passes() {
        let p = report(Phase::Steady, |r| {
            r.connected(ms(5));
            r.answer("sync", 304, ms(4));
            r.answer("factors", 404, ms(4));
            r.checked(Ok(()));
        });
        assert!(p.misses.is_empty(), "{:?}", p.misses);
        assert_eq!(p.routes[0].requests, 1);
        assert_eq!(verdict(&[p]), Verdict::Passed);
    }

    #[test]
    fn errors_and_slow_answers_miss_the_limits() {
        let p = report(Phase::Steady, |r| {
            r.answer("reports", 500, ms(4));
            r.answer("sync", 200, ms(1500));
            r.broken(CONNECT, "timeout");
        });
        assert_eq!(p.misses.len(), 3, "{:?}", p.misses);
        // Lost connections are part of a reconnect; wrong answers are not.
        let p = report(Phase::Reconnect, |r| {
            r.answer("reports", 500, ms(4));
            r.broken(CONNECT, "timeout");
        });
        assert_eq!(p.misses.len(), 1, "{:?}", p.misses);
        let p = report(Phase::Enroll, |r| r.checked(Err("bad".into())));
        assert_eq!(p.misses.len(), 1);
    }

    #[test]
    fn a_phase_needs_every_device_in_time() {
        let mut p = report(Phase::Reconnect, |_| {});
        p.reached = Some(Reached::new(&[
            (Some(1.0), Some(2.0)),
            (Some(1700.0), Some(1900.0)),
        ]));
        assert!(misses(&p, &LIMITS).is_empty());
        let r = p.reached.as_ref().unwrap();
        assert_eq!((r.all_secs, r.finished_secs), (Some(1700.0), Some(1900.0)));
        p.reached = Some(Reached::new(&[(Some(1801.0), None)]));
        assert_eq!(misses(&p, &LIMITS).len(), 1);
        assert_eq!(p.reached.as_ref().unwrap().finished_secs, None);
        p.reached = Some(Reached::new(&[(Some(1.0), Some(1.0)), (None, None)]));
        assert_eq!(p.reached.as_ref().unwrap().missing, 1);
        assert_eq!(misses(&p, &LIMITS).len(), 1);
    }

    #[test]
    fn the_clients_own_limits_are_not_the_servers() {
        // Without sockets the server got less load than it should have: no pass.
        let p = report(Phase::Steady, |r| r.client_error("no ports left"));
        assert!(p.misses.is_empty());
        assert_eq!(verdict(&[p]), Verdict::ClientLimited);
        // A slow client explains a miss, and can't spoil a pass.
        let late = |r: &Recorder| r.lag(ms(500));
        let p = report(Phase::Steady, late);
        assert_eq!(verdict(&[p]), Verdict::Passed);
        let p = report(Phase::Steady, |r| {
            late(r);
            r.answer("sync", 200, ms(1500));
        });
        assert_eq!(verdict(&[p]), Verdict::ClientLimited);
    }
}
