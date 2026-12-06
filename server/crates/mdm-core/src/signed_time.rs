// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed server time and wrong device clocks (`timestamp@1`, docs/contracts/v1.md §33;
//! docs/design/expired-certificates-and-reconnecting.md, "Wrong device clocks").
//!
//! A device asks `POST /device/v1/time` (or `/device/v1/recover/time` when its certificate looks
//! expired) with a fresh nonce; the server answers with a `timestamp` envelope signed by the
//! tenant's **command** key, naming the device and echoing the nonce. The device checks it at the
//! payload's own time ([`verify`]), never moves its clock before what it already knew
//! ([`SLACK_SECS`] before its last-known-good time), and decides with [`decide`] whether to set
//! the system clock. Shared by the server (payload, nonce rules) and every agent.

use crate::envelope::{parse_payload, unb64, Envelope, TrustStore, VerifyError};
use crate::keys::PayloadType;
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The device API route and its recovery twin.
pub const PATH: &str = "/device/v1/time";
pub const RECOVER_PATH: &str = "/device/v1/recover/time";
/// The setting type of §33.3.
pub const SETTING: &str = "mdm.signed_time@1";
/// Payload format version.
pub const VERSION: u32 = 1;
/// Nonce length in bytes, before base64url.
pub const NONCE_MIN: usize = 16;
pub const NONCE_MAX: usize = 64;
/// How far a clock may be behind the last-known-good time before it counts as impossible, and how
/// far a timestamp may be behind it before it is refused.
pub const SLACK_SECS: i64 = 300;
/// The longest round trip a timestamp is accepted after (counted on the agent's uptime clock).
pub const MAX_ROUND_TRIP_SECS: u64 = 30;
/// Default for `max_skew_seconds` and its bounds.
pub const DEFAULT_MAX_SKEW_SECS: u32 = 300;
pub const MIN_MAX_SKEW_SECS: u32 = 60;
pub const MAX_MAX_SKEW_SECS: u32 = 86_400;
/// Default for the server setting `time.max_per_device_hour`.
pub const DEFAULT_MAX_PER_DEVICE_HOUR: i64 = 6;
/// No agent was built before this day: the floor of every build date.
pub const EPOCH_FLOOR: (i32, u32, u32) = (2026, 11, 1);

/// `POST /device/v1/time` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeRequest {
    /// base64url of 16 to 64 random bytes.
    pub nonce: String,
}

/// The answer: one envelope of type `timestamp`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeResponse {
    pub timestamp: Envelope,
}

/// The signed payload (`timestamp@1`). Readers ignore unknown fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampPayload {
    pub v: u32,
    /// Server time when signed.
    pub time: DateTime<Utc>,
    pub device_id: Uuid,
    /// The device's nonce, echoed.
    pub nonce: String,
    /// The newest key manifest version, so a device that is behind knows to fetch it.
    pub kid_manifest_version: i64,
}

/// Whether a nonce is base64url of 16 to 64 bytes.
pub fn valid_nonce(nonce: &str) -> bool {
    nonce.len() <= 100 && unb64(nonce).is_some_and(|b| (NONCE_MIN..=NONCE_MAX).contains(&b.len()))
}

/// Why a timestamp was not used.
#[derive(Debug, thiserror::Error)]
pub enum TimestampError {
    #[error("not a timestamp envelope")]
    WrongType,
    #[error("signature: {0}")]
    Verify(#[from] VerifyError),
    #[error("unsupported timestamp version {0}")]
    Version(u32),
    #[error("the timestamp names another device")]
    Device,
    #[error("the timestamp echoes another nonce")]
    Nonce,
    #[error("the timestamp ({time}) is before the last known good time ({last_good})")]
    Backwards {
        time: DateTime<Utc>,
        last_good: DateTime<Utc>,
    },
    #[error("the answer took {0} s")]
    Slow(u64),
}

impl TimestampError {
    /// The device's key manifest may be too old to know the signing key: fetch manifests, then
    /// check again (§33.5).
    pub fn may_need_manifests(&self) -> bool {
        matches!(
            self,
            TimestampError::Verify(VerifyError::UnknownKey(_) | VerifyError::KeyNotValid(_))
        )
    }
}

/// Check a timestamp: signature by a key of the command role valid at the payload's own time,
/// the device ID and nonce sent, and not before `last_good` minus [`SLACK_SECS`].
pub fn verify(
    trust: &TrustStore,
    env: &Envelope,
    device_id: Uuid,
    nonce: &str,
    last_good: Option<DateTime<Utc>>,
) -> Result<TimestampPayload, TimestampError> {
    if env.payload_type != PayloadType::Timestamp {
        return Err(TimestampError::WrongType);
    }
    // The time to check the key at comes from the payload; it is trusted only once the signature
    // over these same bytes verified at that time.
    let claimed: TimestampPayload = parse_payload(&env.payload_bytes()?)?;
    let bytes = trust.verify(env, claimed.time)?;
    let p: TimestampPayload = parse_payload(&bytes)?;
    if p.v != VERSION {
        return Err(TimestampError::Version(p.v));
    }
    if p.device_id != device_id {
        return Err(TimestampError::Device);
    }
    if p.nonce != nonce {
        return Err(TimestampError::Nonce);
    }
    if let Some(last_good) = last_good {
        if p.time < last_good - Duration::seconds(SLACK_SECS) {
            return Err(TimestampError::Backwards {
                time: p.time,
                last_good,
            });
        }
    }
    Ok(p)
}

/// The device's time estimate: the signed time plus half the round trip, refused when the round
/// trip (on the uptime clock) took longer than [`MAX_ROUND_TRIP_SECS`].
pub fn estimate(p: &TimestampPayload, round_trip_ms: u64) -> Result<DateTime<Utc>, TimestampError> {
    if round_trip_ms > MAX_ROUND_TRIP_SECS * 1000 {
        return Err(TimestampError::Slow(round_trip_ms / 1000));
    }
    Ok(p.time + Duration::milliseconds((round_trip_ms / 2) as i64))
}

/// The date an agent of this version was built at the earliest: a date version `yy.m.d`
/// (release versions are dates, Singapore time, so the day before in UTC to be safe), never
/// earlier than [`EPOCH_FLOOR`].
pub fn build_floor(version: &str) -> DateTime<Utc> {
    let (y, m, d) = EPOCH_FLOOR;
    let floor = Utc.with_ymd_and_hms(y, m, d, 0, 0, 0).unwrap();
    let from_version = crate::release::parse_version(version).and_then(|(yy, mm, dd)| {
        if !(26..100).contains(&yy) {
            return None;
        }
        Utc.with_ymd_and_hms(2000 + yy as i32, mm as u32, dd as u32, 0, 0, 0)
            .single()
            .map(|t| t - Duration::days(1))
    });
    from_version.map_or(floor, |t| t.max(floor))
}

/// The earliest time it can be now: the build floor, or the last-known-good time plus the time
/// that has passed since it was saved (by the uptime clock, `elapsed_secs`; 0 after a restart).
pub fn known_floor(
    build: DateTime<Utc>,
    last_good: Option<DateTime<Utc>>,
    elapsed_secs: u64,
) -> DateTime<Utc> {
    match last_good {
        Some(t) => build.max(t + Duration::seconds(elapsed_secs.min(i64::MAX as u64) as i64)),
        None => build,
    }
}

/// Whether the system clock is impossible: before the floor by more than [`SLACK_SECS`].
pub fn impossible(system: DateTime<Utc>, floor: DateTime<Utc>) -> bool {
    system < floor - Duration::seconds(SLACK_SECS)
}

/// `set_clock` of `mdm.signed_time@1`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetClock {
    /// Correct only an impossible clock (default).
    #[default]
    ImpossibleOnly,
    /// Also correct a clock more than `max_skew_seconds` off, when the device has no working time
    /// source.
    WhenNoTimeSource,
    /// Never set the clock; only report.
    Never,
    #[serde(other)]
    Unknown,
}

/// `mdm.signed_time@1`. Without the setting the defaults apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    #[serde(default)]
    pub set_clock: SetClock,
    #[serde(default = "default_skew")]
    pub max_skew_seconds: u32,
}

fn default_skew() -> u32 {
    DEFAULT_MAX_SKEW_SECS
}

impl Default for Setting {
    fn default() -> Self {
        Setting {
            set_clock: SetClock::ImpossibleOnly,
            max_skew_seconds: DEFAULT_MAX_SKEW_SECS,
        }
    }
}

impl Setting {
    /// The setting from its value, defaults for what is missing or out of range.
    pub fn from_value(v: Option<&serde_json::Value>) -> Setting {
        let mut s: Setting = v
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        if s.set_clock == SetClock::Unknown {
            s.set_clock = SetClock::ImpossibleOnly;
        }
        s.max_skew_seconds = s
            .max_skew_seconds
            .clamp(MIN_MAX_SKEW_SECS, MAX_MAX_SKEW_SECS);
        s
    }
}

/// Why the clock was set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Impossible,
    Skew,
    #[serde(other)]
    Unknown,
}

/// Whether to set the system clock (§33.3 step 3): never with a working time source, never
/// within `max_skew_seconds`, an impossible clock unless `never`, a skewed one only with
/// `when_no_time_source`.
pub fn decide(
    s: &Setting,
    impossible: bool,
    has_time_source: bool,
    skew_secs: i64,
) -> Option<Reason> {
    if s.set_clock == SetClock::Never || has_time_source {
        return None;
    }
    if skew_secs.unsigned_abs() <= u64::from(s.max_skew_seconds) {
        return None;
    }
    if impossible {
        Some(Reason::Impossible)
    } else if s.set_clock == SetClock::WhenNoTimeSource {
        Some(Reason::Skew)
    } else {
        None
    }
}

/// A clock correction, as the inventory reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Correction {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub at: DateTime<Utc>,
    pub reason: Reason,
}

/// The optional `clock` object of the inventory's `os` section (§33.4). Older servers ignore it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockReport {
    /// System clock minus the last signed time (seconds), when a timestamp was checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skew_seconds: Option<i64>,
    /// `ntp`, `w32time`, `network` (Android), `none` or `unknown`.
    pub time_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_correction: Option<Correction>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{b64, KeyManifest, ManifestKey, RootKey, KEY_MANIFEST_FORMAT};
    use crate::keys::{KeyRole, KeyStatus};
    use ed25519_dalek::SigningKey;

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn store(cmd: &SigningKey, revoked: Vec<String>) -> TrustStore {
        let root = SigningKey::from_bytes(&[1; 32]);
        let root_key = RootKey {
            kid: "root-1".into(),
            alg: "ed25519".into(),
            public_key: b64(root.verifying_key().as_bytes()),
            status: KeyStatus::Active,
        };
        let m = KeyManifest {
            format: KEY_MANIFEST_FORMAT.into(),
            tenant_id: crate::DEFAULT_TENANT_ID,
            version: 1,
            issued_at: t("2026-12-01T00:00:00Z"),
            trust_roots: vec![root_key.clone()],
            keys: vec![ManifestKey {
                kid: "command-1".into(),
                role: KeyRole::Command,
                alg: "ed25519".into(),
                public_key: b64(cmd.verifying_key().as_bytes()),
                status: KeyStatus::Active,
                valid_from: t("2026-11-01T00:00:00Z"),
                valid_until: t("2027-01-01T00:00:00Z"),
            }],
            revoked,
            require_algs: vec![],
        };
        let mut ts = TrustStore::new(crate::DEFAULT_TENANT_ID, vec![root_key]);
        let env = Envelope::sign(PayloadType::KeyManifest, "root-1", &root, &m).unwrap();
        assert!(ts.accept_manifest(&env).unwrap());
        ts
    }

    fn stamp(cmd: &SigningKey, time: &str, dev: Uuid, nonce: &str) -> Envelope {
        let p = TimestampPayload {
            v: 1,
            time: t(time),
            device_id: dev,
            nonce: nonce.into(),
            kid_manifest_version: 1,
        };
        Envelope::sign(PayloadType::Timestamp, "command-1", cmd, &p).unwrap()
    }

    #[test]
    fn checks_at_the_payloads_own_time() {
        let cmd = SigningKey::from_bytes(&[3; 32]);
        let ts = store(&cmd, vec![]);
        let dev = Uuid::new_v4();
        let n = b64(&[7; 16]);
        // Whatever the device's clock says (it isn't asked), a key valid at the payload's time.
        let p = verify(
            &ts,
            &stamp(&cmd, "2026-12-05T10:00:00Z", dev, &n),
            dev,
            &n,
            None,
        )
        .unwrap();
        assert_eq!(p.time, t("2026-12-05T10:00:00Z"));
        // A time outside the key's validity is refused.
        assert!(verify(
            &ts,
            &stamp(&cmd, "2027-06-01T00:00:00Z", dev, &n),
            dev,
            &n,
            None
        )
        .is_err());
        // Another device, another nonce, an older time than known.
        assert!(matches!(
            verify(
                &ts,
                &stamp(&cmd, "2026-12-05T10:00:00Z", Uuid::new_v4(), &n),
                dev,
                &n,
                None
            ),
            Err(TimestampError::Device)
        ));
        assert!(matches!(
            verify(
                &ts,
                &stamp(&cmd, "2026-12-05T10:00:00Z", dev, &b64(&[8; 16])),
                dev,
                &n,
                None
            ),
            Err(TimestampError::Nonce)
        ));
        assert!(matches!(
            verify(
                &ts,
                &stamp(&cmd, "2026-12-05T10:00:00Z", dev, &n),
                dev,
                &n,
                Some(t("2026-12-06T00:00:00Z"))
            ),
            Err(TimestampError::Backwards { .. })
        ));
        // Within the slack of the last-known-good time is fine.
        assert!(verify(
            &ts,
            &stamp(&cmd, "2026-12-05T10:00:00Z", dev, &n),
            dev,
            &n,
            Some(t("2026-12-05T10:04:00Z"))
        )
        .is_ok());
        // A forged signature, a key of another role, a revoked key.
        let other = SigningKey::from_bytes(&[4; 32]);
        assert!(verify(
            &ts,
            &stamp(&other, "2026-12-05T10:00:00Z", dev, &n),
            dev,
            &n,
            None
        )
        .is_err());
        let mut wrong_type = stamp(&cmd, "2026-12-05T10:00:00Z", dev, &n);
        wrong_type.payload_type = PayloadType::Command;
        assert!(matches!(
            verify(&ts, &wrong_type, dev, &n, None),
            Err(TimestampError::WrongType)
        ));
        let revoked = store(&cmd, vec!["command-1".into()]);
        assert!(verify(
            &revoked,
            &stamp(&cmd, "2026-12-05T10:00:00Z", dev, &n),
            dev,
            &n,
            None
        )
        .is_err());
    }

    #[test]
    fn unknown_key_asks_for_manifests() {
        let cmd = SigningKey::from_bytes(&[3; 32]);
        let ts = store(&cmd, vec![]);
        let dev = Uuid::new_v4();
        let n = b64(&[7; 16]);
        let mut env = stamp(&cmd, "2026-12-05T10:00:00Z", dev, &n);
        env.kid = "command-2".into();
        assert!(verify(&ts, &env, dev, &n, None)
            .unwrap_err()
            .may_need_manifests());
    }

    #[test]
    fn nonces_and_estimate() {
        assert!(valid_nonce(&b64(&[1; 16])));
        assert!(valid_nonce(&b64(&[1; 64])));
        assert!(!valid_nonce(&b64(&[1; 15])));
        assert!(!valid_nonce(&b64(&[1; 65])));
        assert!(!valid_nonce("not base64!"));
        let p = TimestampPayload {
            v: 1,
            time: t("2026-12-05T10:00:00Z"),
            device_id: Uuid::nil(),
            nonce: String::new(),
            kid_manifest_version: 1,
        };
        assert_eq!(estimate(&p, 2000).unwrap(), t("2026-12-05T10:00:01Z"));
        assert!(estimate(&p, 31_000).is_err());
    }

    #[test]
    fn floors_and_impossible_clocks() {
        assert_eq!(build_floor("26.12.5"), t("2026-12-04T00:00:00Z"));
        assert_eq!(build_floor("0.3.1"), t("2026-11-01T00:00:00Z"));
        assert_eq!(build_floor("26.11.1"), t("2026-11-01T00:00:00Z"));
        let build = build_floor("26.12.5");
        let floor = known_floor(build, Some(t("2026-12-10T00:00:00Z")), 3600);
        assert_eq!(floor, t("2026-12-10T01:00:00Z"));
        assert!(impossible(t("2000-01-01T00:00:00Z"), floor));
        assert!(!impossible(t("2026-12-10T00:56:00Z"), floor));
        assert!(impossible(t("2026-12-10T00:54:00Z"), floor));
        assert!(!impossible(t("2030-01-01T00:00:00Z"), floor));
    }

    #[test]
    fn deciding_to_set_the_clock() {
        let d = Setting::default();
        let skewed = Setting {
            set_clock: SetClock::WhenNoTimeSource,
            max_skew_seconds: 300,
        };
        let never = Setting {
            set_clock: SetClock::Never,
            max_skew_seconds: 300,
        };
        assert_eq!(
            decide(&d, true, false, -800_000_000),
            Some(Reason::Impossible)
        );
        assert_eq!(decide(&d, false, false, 3600), None);
        assert_eq!(decide(&skewed, false, false, 3600), Some(Reason::Skew));
        assert_eq!(decide(&skewed, false, false, -3600), Some(Reason::Skew));
        assert_eq!(decide(&skewed, false, false, 200), None);
        assert_eq!(decide(&skewed, false, true, 3600), None);
        assert_eq!(decide(&d, true, true, -800_000_000), None);
        assert_eq!(decide(&never, true, false, -800_000_000), None);
        // Unknown values and out-of-range numbers fall back to the defaults' meaning.
        let s = Setting::from_value(Some(
            &serde_json::json!({"set_clock": "later", "max_skew_seconds": 5}),
        ));
        assert_eq!(s.set_clock, SetClock::ImpossibleOnly);
        assert_eq!(s.max_skew_seconds, 60);
        assert_eq!(Setting::from_value(None), Setting::default());
    }
}
