// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Wrong device clocks and signed server time (docs/contracts/v1.md §33; shared rules in
//! `mdm_core::signed_time`).
//!
//! - **Sanity** ([`check`]): the clock is impossible when it is earlier than this agent's build
//!   date or than the last time known to be right (`State::last_good_time`: the last verified
//!   signed time, moved on by the service's uptime clock). While it is, the agent's own time ([`now`]: TLS certificate checks,
//!   policy expiry, the round) is that floor, or the last signed time plus what passed since.
//! - **Signed time** ([`signed`]): when the clock is impossible, when a certificate looks expired
//!   or not yet valid, and once a day, the agent asks `POST /device/v1/time` (or the recovery
//!   twin) with a fresh nonce over a connection that ignores certificate dates only (the answer
//!   is trusted by its signature, not by TLS), checks it at its own time and sets the system clock
//!   as `mdm.signed_time@1` allows: never with a working time source.
//! - **Reporting**: `State::clock`, sent as `os.clock` in the inventory.

use crate::kiosk_unlock::Mono;
use crate::net::Client;
use crate::state::State;
use crate::sys::Sys;
use anyhow::{bail, Result};
use chrono::{DateTime, Duration, Utc};
use mdm_core::signed_time::{
    self as st_core, ClockReport, Correction, Setting, TimeRequest, TimeResponse,
};
use reqwest::StatusCode;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// Milliseconds added to the system clock for the agent's own time; 0 while the clock is sane.
static OFFSET_MS: AtomicI64 = AtomicI64::new(0);
/// The last verified estimate and when it was made (uptime).
static SIGNED: Mutex<Option<(DateTime<Utc>, Instant)>> = Mutex::new(None);

/// How often a sane clock is compared with the server's signed time.
const DAILY_SECS: u64 = 24 * 3600;

/// Tests only: seconds added to what the system clock reads, to play a wrong clock.
static FAKE_SYSTEM_SECS: AtomicI64 = AtomicI64::new(0);

#[doc(hidden)]
pub fn fake_system_clock(offset_secs: i64) {
    FAKE_SYSTEM_SECS.store(offset_secs, Ordering::Relaxed);
}

fn system_now() -> DateTime<Utc> {
    Utc::now() + Duration::seconds(FAKE_SYSTEM_SECS.load(Ordering::Relaxed))
}

/// The agent's time: the system clock, or, while that is impossible, the best floor known.
pub fn now() -> DateTime<Utc> {
    system_now() + Duration::milliseconds(OFFSET_MS.load(Ordering::Relaxed))
}

/// The floor and whether the clock is impossible.
#[derive(Debug, Clone, Copy)]
pub struct Sanity {
    pub floor: DateTime<Utc>,
    pub impossible: bool,
}

fn elapsed(saved: &Option<(String, u64)>, m: &Mono) -> Option<u64> {
    saved
        .as_ref()
        .filter(|(run, _)| *run == m.run)
        .map(|(_, secs)| m.secs.saturating_sub(*secs))
}

/// Check the system clock against the build date and the last-known-good time, and set the
/// agent's own time ([`now`]) accordingly.
pub fn check(st: &State) -> Sanity {
    let m = Mono::now();
    let build = st_core::build_floor(crate::net::AGENT_VERSION);
    let mut floor = st_core::known_floor(
        build,
        st.last_good_time,
        elapsed(&st.last_good_mono, &m).unwrap_or(0),
    );
    if let Some((t, at)) = *SIGNED.lock().unwrap_or_else(|e| e.into_inner()) {
        floor = floor.max(t + Duration::from_std(at.elapsed()).unwrap_or_default());
    }
    let system = system_now();
    let impossible = st_core::impossible(system, floor);
    let offset = if impossible {
        (floor - system).num_milliseconds()
    } else {
        0
    };
    OFFSET_MS.store(offset, Ordering::Relaxed);
    if impossible {
        tracing::warn!(%system, %floor, "the system clock is impossible; using the known floor");
    }
    Sanity { floor, impossible }
}

/// How long a verified signed time stands in for an impossible clock that may not be set.
const SIGNED_FRESH_SECS: u64 = 3600;
/// The shortest gap after a failed ask while the clock is impossible (the server limits asks).
const RETRY_SECS: u64 = 600;

/// Whether to ask for signed time this round. A sane clock: once a day (counted on [`Mono`], so
/// also once after each start of the service). An impossible one: every
/// round, but not within ten minutes of an ask that failed, and, where `set_clock` is `never`,
/// not while the last verified signed time is less than an hour old (the agent already runs on
/// it).
pub fn due(st: &State, sanity: &Sanity, setting: &Setting) -> bool {
    let m = Mono::now();
    let asked = elapsed(&st.time_asked_mono, &m);
    if !sanity.impossible {
        return asked.is_none_or(|s| s >= DAILY_SECS);
    }
    let good = elapsed(&st.last_good_mono, &m);
    let last_failed = match (asked, good) {
        (Some(a), Some(g)) => g > a,
        (Some(_), None) => true,
        (None, _) => false,
    };
    if last_failed && asked.is_some_and(|s| s < RETRY_SECS) {
        return false;
    }
    !(setting.set_clock == st_core::SetClock::Never && good.is_some_and(|s| s < SIGNED_FRESH_SECS))
}

/// Whether an error looks like a certificate date problem (TLS refused for "expired" or
/// "not yet valid"): then signed time is asked for at once.
pub fn is_date_error(e: &anyhow::Error) -> bool {
    let s = format!("{e:?}");
    s.contains("Expired") || s.contains("NotValidYet") || s.contains("not valid yet")
}

/// The device's time source: (`ntp`, `w32time`, `none` or `unknown`, synced).
pub fn time_source(sys: &dyn Sys) -> (String, Option<bool>) {
    let ok = |o: std::io::Result<crate::sys::Output>| o.ok().filter(|o| o.ok());
    if sys.platform() == mdm_core::Platform::Windows {
        let Some(o) = ok(sys.run("w32tm", &["/query", "/status"])) else {
            return ("unknown".into(), None);
        };
        // "Source: time.windows.com,0x9" when synced; the local CMOS clock or the free-running
        // clock otherwise. Only the English keyword is read; other languages say "unknown".
        let source = o.stdout.lines().find_map(|l| {
            l.trim()
                .strip_prefix("Source:")
                .map(|s| s.trim().to_string())
        });
        return match source {
            Some(s) if s.contains("Local CMOS Clock") || s.contains("Free-running") => {
                ("w32time".into(), Some(false))
            }
            Some(s) if !s.is_empty() => ("w32time".into(), Some(true)),
            _ => ("unknown".into(), None),
        };
    }
    // Linux (systemd-timesyncd, chrony, ntpd) and other Unix systems (ntpd).
    let timedated = ok(sys.run("timedatectl", &["show", "-p", "NTPSynchronized", "--value"]));
    if timedated.as_ref().is_some_and(|o| o.stdout.trim() == "yes") {
        return ("ntp".into(), Some(true));
    }
    if let Some(o) = ok(sys.run("chronyc", &["-n", "tracking"])) {
        let normal = o
            .stdout
            .lines()
            .any(|l| l.starts_with("Leap status") && l.trim_end().ends_with("Normal"));
        return ("ntp".into(), Some(normal));
    }
    if let Some(o) = ok(sys.run("ntpq", &["-pn"])) {
        return (
            "ntp".into(),
            Some(o.stdout.lines().any(|l| l.starts_with('*'))),
        );
    }
    if timedated.is_some() {
        // systemd knows the clock and says it isn't synchronised.
        return ("none".into(), Some(false));
    }
    ("unknown".into(), None)
}

/// What a signed-time check did.
#[derive(Debug, Default)]
pub struct Outcome {
    /// The server's time estimate, when one was checked.
    pub estimate: Option<DateTime<Utc>>,
    pub corrected: Option<Correction>,
    /// The server is older than §33.
    pub not_offered: bool,
}

/// Ask the server for signed time and act on it (§33.3). `client` must be the one from
/// [`crate::net::time_client_for`].
pub async fn signed(
    client: &Client,
    st: &mut State,
    sys: &dyn Sys,
    setting: &Setting,
    sanity: &Sanity,
) -> Result<Outcome> {
    let m = Mono::now();
    st.time_asked_mono = Some((m.run, m.secs));
    let mut raw = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
    let nonce = mdm_core::envelope::b64(&raw);
    let req = TimeRequest {
        nonce: nonce.clone(),
    };
    let started = Instant::now();
    let mut resp = client.post(st_core::PATH, &req).await?;
    if resp.status == StatusCode::UNAUTHORIZED || resp.status == StatusCode::FORBIDDEN {
        resp = client.post(st_core::RECOVER_PATH, &req).await?;
    }
    let rtt = started.elapsed().as_millis() as u64;
    let received = Instant::now();
    if resp.status == StatusCode::NOT_FOUND || resp.status == StatusCode::METHOD_NOT_ALLOWED {
        return Ok(Outcome {
            not_offered: true,
            ..Default::default()
        });
    }
    let r: TimeResponse = resp.ok()?.json()?;
    let p = st_core::verify(
        &st.trust,
        &r.timestamp,
        st.device_id,
        &nonce,
        st.last_good_time,
    )
    .map_err(|e| {
        if e.may_need_manifests() {
            anyhow::anyhow!("{e}; the key manifests are fetched at the next sync")
        } else {
            anyhow::anyhow!("{e}")
        }
    })?;
    let estimate = st_core::estimate(&p, rtt)?;
    // The last-known-good time comes only from a verified timestamp: a round that merely
    // succeeded proves nothing about a clock that runs fast, and a fast clock saved as "good"
    // would make the right time look impossible later.
    let mark = Mono::now();
    st.last_good_time = Some(estimate);
    st.last_good_mono = Some((mark.run, mark.secs));
    *SIGNED.lock().unwrap_or_else(|e| e.into_inner()) = Some((estimate, received));
    let system = system_now();
    let skew = (system - estimate).num_seconds();
    let (source, synced) = time_source(sys);
    let mut report = ClockReport {
        skew_seconds: Some(skew),
        time_source: source,
        synced,
        last_correction: st.clock.as_ref().and_then(|c| c.last_correction.clone()),
    };
    let mut out = Outcome {
        estimate: Some(estimate),
        ..Default::default()
    };
    if let Some(reason) = st_core::decide(setting, sanity.impossible, synced == Some(true), skew) {
        let to = estimate + Duration::from_std(received.elapsed()).unwrap_or_default();
        match sys.set_clock(to) {
            Ok(()) => {
                tracing::warn!(from = %system, %to, ?reason, "system clock set from the server's signed time");
                let c = Correction {
                    from: system,
                    to,
                    at: to,
                    reason,
                };
                report.skew_seconds = Some(0);
                report.last_correction = Some(c.clone());
                out.corrected = Some(c);
                OFFSET_MS.store(0, Ordering::Relaxed);
            }
            Err(e) => {
                st.clock = Some(report);
                bail!("couldn't set the system clock: {e}");
            }
        }
    } else if sanity.impossible {
        // Not allowed to set it: run on the signed time.
        OFFSET_MS.store((estimate - system).num_milliseconds(), Ordering::Relaxed);
    }
    st.clock = Some(report);
    Ok(out)
}

/// `mdm.signed_time@1`: read by each round (above); as a plugin it only checks the value, so the
/// setting is reported applied, not `unsupported`.
pub struct SignedTime;

impl crate::plugins::Plugin for SignedTime {
    fn name(&self) -> &'static str {
        "mdm.signed_time"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [mdm_core::Platform] {
        &[
            mdm_core::Platform::Windows,
            mdm_core::Platform::Linux,
            mdm_core::Platform::Freebsd,
        ]
    }
    fn apply(
        &self,
        _sys: &dyn Sys,
        _id: &str,
        value: &serde_json::Value,
        _prev: Option<&serde_json::Value>,
    ) -> crate::plugins::Applied {
        match value.get("set_clock").and_then(|v| v.as_str()) {
            None | Some("impossible_only" | "when_no_time_source" | "never") => {}
            Some(other) => {
                return crate::plugins::Applied::failed(
                    format!("unknown set_clock `{other}`"),
                    None,
                )
            }
        }
        crate::plugins::Applied::ok(false, None)
    }
    fn remove(&self, _sys: &dyn Sys, _record: &serde_json::Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn set_clock_per_platform() {
        let t = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let s = FakeSys::new(mdm_core::Platform::Freebsd);
        s.set_clock(t).unwrap();
        assert_eq!(s.ran(), vec!["date -u -f %s 1800000000".to_string()]);
        let s = FakeSys::new(mdm_core::Platform::Linux);
        s.set_clock(t).unwrap();
        assert_eq!(s.ran()[0], "date -u -s @1800000000");
    }

    #[test]
    fn time_sources() {
        let s = FakeSys::new(mdm_core::Platform::Linux);
        s.answer("timedatectl show", 0, "yes\n");
        assert_eq!(time_source(&s), ("ntp".into(), Some(true)));
        let s = FakeSys::new(mdm_core::Platform::Linux);
        s.answer("timedatectl show", 0, "no\n");
        s.answer(
            "chronyc -n tracking",
            0,
            "Reference ID    : 7F7F0101 ()\nLeap status     : Not synchronised\n",
        );
        assert_eq!(time_source(&s), ("ntp".into(), Some(false)));
        let s = FakeSys::new(mdm_core::Platform::Windows);
        s.answer(
            "w32tm /query /status",
            0,
            "Leap Indicator: 3(not synchronized)\nSource: Local CMOS Clock\n",
        );
        assert_eq!(time_source(&s), ("w32time".into(), Some(false)));
        let s = FakeSys::new(mdm_core::Platform::Windows);
        s.answer("w32tm /query /status", 0, "Source: time.windows.com,0x9\n");
        assert_eq!(time_source(&s), ("w32time".into(), Some(true)));
    }

    #[test]
    fn date_errors() {
        assert!(is_date_error(&anyhow::anyhow!(
            "invalid peer certificate: Expired"
        )));
        assert!(is_date_error(&anyhow::anyhow!(
            "InvalidCertificate(NotValidYet)"
        )));
        assert!(!is_date_error(&anyhow::anyhow!("connection refused")));
    }
}
