// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Quarantine and rollout rules for upstream versions (PLAN.md, "Upstream updates:
//! quarantine, then automatic or manual approval"). Pure functions, so the server, staging and
//! tests share one definition.

use crate::version;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

/// The hold that applies to one tracked app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hold {
    /// Days after the upstream release before a version is ready (0–90).
    pub quarantine_days: u32,
    /// Hours staging must itself have watched a version, whatever the feed's date says.
    pub min_watch_hours: u32,
    /// Count the quarantine from the feed's publish date when it reports one.
    pub trust_feed_dates: bool,
}

impl Default for Hold {
    fn default() -> Self {
        Hold {
            quarantine_days: 7,
            min_watch_hours: 24,
            trust_feed_dates: true,
        }
    }
}

/// What staging knows about the timing of one version.
#[derive(Debug, Clone, Copy)]
pub struct Seen {
    pub published_at: Option<DateTime<Utc>>,
    pub first_seen_at: DateTime<Utc>,
    /// Already on the feed when the app was first tracked.
    pub baseline: bool,
}

/// When a version leaves quarantine.
///
/// The quarantine counts from the feed's publish date when it is trusted and present (and not
/// later than staging first saw it, which would mean a clock problem), otherwise from
/// `first_seen_at`. Every version, the baseline too, must also have been watched for
/// `min_watch_hours`, so a back-dated publish date (or a feed whose address just changed) can't
/// skip the re-checks for withdrawal.
pub fn ready_at(seen: &Seen, hold: &Hold) -> DateTime<Utc> {
    let from = match seen.published_at {
        Some(p) if hold.trust_feed_dates && p <= seen.first_seen_at => p,
        _ => seen.first_seen_at,
    };
    let by_quarantine = from + Duration::days(hold.quarantine_days as i64);
    by_quarantine.max(seen.first_seen_at + Duration::hours(hold.min_watch_hours as i64))
}

/// An approved version, as rollout sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approved {
    pub version: String,
    pub approved_at: DateTime<Utc>,
}

/// Per-group rule for one tracked app.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRule {
    /// Extra days after approval before this group gets a version (rings).
    #[serde(default)]
    pub extra_days: u32,
    /// Hold the group on this version (must be approved).
    #[serde(default)]
    pub pinned_version: Option<String>,
}

/// The version a group should run: its pin if that is approved, otherwise the newest approved
/// version whose approval is at least `extra_days` old. `None` = nothing yet.
pub fn group_target(approved: &[Approved], rule: &GroupRule, now: DateTime<Utc>) -> Option<String> {
    if let Some(pin) = &rule.pinned_version {
        return approved
            .iter()
            .find(|a| version::compare(&a.version, pin).is_eq())
            .map(|a| a.version.clone());
    }
    approved
        .iter()
        .filter(|a| a.approved_at + Duration::days(rule.extra_days as i64) <= now)
        .max_by(|a, b| version::compare(&a.version, &b.version))
        .map(|a| a.version.clone())
}

/// Status of an upstream version. Unknown values from a newer server map to `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Seen, being fetched and converted, waiting out the quarantine.
    Quarantined,
    /// Quarantine passed, waiting for approval.
    Ready,
    Approved,
    Rejected,
    /// Pulled or unlisted upstream, or moderation no longer approves it.
    Withdrawn,
    /// Can't be converted or verified automatically; manual approval only.
    NeedsReview,
    #[serde(other)]
    Unknown,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Quarantined => "quarantined",
            Status::Ready => "ready",
            Status::Approved => "approved",
            Status::Rejected => "rejected",
            Status::Withdrawn => "withdrawn",
            Status::NeedsReview => "needs_review",
            Status::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> Status {
        serde_json::from_value(serde_json::Value::String(s.into())).unwrap_or(Status::Unknown)
    }
}

/// Whether the feed still offers a version in a way that allows automatic approval.
pub fn still_offered(listed: bool, moderated_ok: Option<bool>) -> bool {
    listed && moderated_ok != Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t(d: u32, h: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, d, h, 0, 0).unwrap()
    }

    #[test]
    fn quarantine_counts_from_feed_date_with_minimum_watch() {
        let hold = Hold::default();
        // Published on the 1st, first seen on the 2nd: ready on the 8th.
        let s = Seen {
            published_at: Some(t(1, 0)),
            first_seen_at: t(2, 0),
            baseline: false,
        };
        assert_eq!(ready_at(&s, &hold), t(8, 0));
        // Back-dated by a month: still watched for 24 hours.
        let s = Seen {
            published_at: Some(t(1, 0) - Duration::days(30)),
            first_seen_at: t(20, 0),
            baseline: false,
        };
        assert_eq!(ready_at(&s, &hold), t(21, 0));
        // Baseline versions are watched too.
        let s = Seen {
            baseline: true,
            ..s
        };
        assert_eq!(ready_at(&s, &hold), t(21, 0));
        // A date after first sight (clock problem) or an untrusted feed: from first sight.
        let s = Seen {
            published_at: Some(t(5, 0)),
            first_seen_at: t(2, 0),
            baseline: false,
        };
        assert_eq!(ready_at(&s, &hold), t(9, 0));
        let s = Seen {
            published_at: Some(t(1, 0)),
            first_seen_at: t(2, 0),
            baseline: false,
        };
        assert_eq!(
            ready_at(
                &s,
                &Hold {
                    trust_feed_dates: false,
                    ..hold
                }
            ),
            t(9, 0)
        );
        // No quarantine: the watch still applies.
        assert_eq!(
            ready_at(
                &s,
                &Hold {
                    quarantine_days: 0,
                    ..hold
                }
            ),
            t(3, 0)
        );
    }

    #[test]
    fn group_targets_follow_rings_and_pins() {
        let approved = vec![
            Approved {
                version: "1.9".into(),
                approved_at: t(1, 0),
            },
            Approved {
                version: "1.10".into(),
                approved_at: t(10, 0),
            },
        ];
        let now = t(12, 0);
        assert_eq!(
            group_target(&approved, &GroupRule::default(), now).as_deref(),
            Some("1.10")
        );
        let ring = GroupRule {
            extra_days: 7,
            pinned_version: None,
        };
        assert_eq!(group_target(&approved, &ring, now).as_deref(), Some("1.9"));
        assert_eq!(
            group_target(&approved, &ring, t(17, 0)).as_deref(),
            Some("1.10")
        );
        let pin = GroupRule {
            extra_days: 0,
            pinned_version: Some("1.9".into()),
        };
        assert_eq!(group_target(&approved, &pin, now).as_deref(), Some("1.9"));
        let bad_pin = GroupRule {
            extra_days: 0,
            pinned_version: Some("2.0".into()),
        };
        assert_eq!(group_target(&approved, &bad_pin, now), None);
        assert_eq!(group_target(&[], &GroupRule::default(), now), None);
        assert!(still_offered(true, None));
        assert!(!still_offered(true, Some(false)));
        assert!(!still_offered(false, Some(true)));
        assert_eq!(Status::parse("needs_review"), Status::NeedsReview);
        assert_eq!(Status::parse("later"), Status::Unknown);
    }
}
