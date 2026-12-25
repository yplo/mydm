// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance over time (docs/design/compliance-configuration.md, "Fleet dashboard"): once a day,
//! at or after `cleanup.hour_utc` (UTC), the day's summary is written to `compliance_daily`
//! (`mdm_db::compliance_trend::record`; a second run the same day adds nothing), and
//! `GET /api/v1/compliance/trend` reads it back for the caller's device groups. Pruned by the
//! nightly history prune after `history.compliance_trend_days`. The trend starts on the first day
//! a server with this release writes; nothing is filled in for days before.

use crate::AppState;
use axum::{
    extract::{Query, State},
    Json,
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use mdm_db::compliance_trend as db;
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Days the console asks for when it names none, and the most one answer holds.
const DEFAULT_DAYS: i64 = 90;
const MAX_DAYS: i64 = 3650;

#[derive(Debug, Deserialize)]
pub struct TrendQuery {
    /// Days back from today (default 90, at most 3650).
    #[serde(default)]
    pub days: Option<i64>,
    /// Only this device group (within the caller's groups).
    #[serde(default)]
    pub group_id: Option<Uuid>,
    /// Only this platform.
    #[serde(default)]
    pub platform: Option<String>,
    /// Only this profile; empty: the devices' last policy report. Absent: every profile.
    #[serde(default)]
    pub profile_id: Option<String>,
}

/// One day of one profile; `rate` is `compliant / devices` (devices that reported), `null` when
/// none did. Devices that didn't report are `not_reporting`, never failing. The same rate as the
/// home page's for the same day (`unknown` counts in `devices` there too).
#[derive(Debug, Serialize)]
pub struct Point {
    pub day: NaiveDate,
    /// Empty: the devices' last policy report.
    pub profile_id: String,
    /// Devices that reported: `compliant + non_compliant + unknown`.
    pub devices: i64,
    pub compliant: i64,
    pub non_compliant: i64,
    /// Reported a state that is neither (pending, error, not applicable): in `devices`, so it
    /// lowers the rate, as the home page's `unknown`.
    pub unknown: i64,
    pub not_reporting: i64,
    pub rate: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct Trend {
    /// The first day written (the trend starts there; `null` until the first daily run).
    pub first_day: Option<NaiveDate>,
    /// When the newest day was written.
    pub last_recorded_at: Option<DateTime<Utc>>,
    /// Setting `history.compliance_trend_days` (0 = kept forever).
    pub keep_days: i64,
    /// Oldest day first, then by profile.
    pub points: Vec<Point>,
}

/// The rate of devices that reported; `None` when none did.
pub fn rate(compliant: i64, devices: i64) -> Option<f64> {
    (devices > 0).then_some(compliant as f64 / devices as f64)
}

/// Devices that reported a state other than compliant or non-compliant.
pub fn unknown(devices: i64, compliant: i64, non_compliant: i64) -> i64 {
    (devices - compliant - non_compliant).max(0)
}

/// Compliance per day for the caller's device groups, narrowed by group, platform and profile.
pub async fn get(
    State(st): State<AppState>,
    Query(q): Query<TrendQuery>,
) -> ApiResult<Json<Trend>> {
    mdm_http::check_len("platform", q.platform.as_deref(), 32)?;
    mdm_http::check_len("profile_id", q.profile_id.as_deref(), 200)?;
    let days = q.days.unwrap_or(DEFAULT_DAYS);
    if !(1..=MAX_DAYS).contains(&days) {
        return Err(ApiError::BadRequest(format!(
            "days is between 1 and {MAX_DAYS}"
        )));
    }
    let scope = crate::rbac::scope();
    let since = Utc::now().date_naive() - Duration::days(days - 1);
    let rows = db::trend(
        &st.pool,
        st.tenant_id,
        &db::Filter {
            scope: scope.as_deref(),
            group: q.group_id,
            platform: q.platform.as_deref(),
            profile: q.profile_id.as_deref(),
            since,
        },
    )
    .await?;
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    Ok(Json(Trend {
        first_day: db::first_day(&st.pool, st.tenant_id).await?,
        last_recorded_at: db::last_recorded(&st.pool, st.tenant_id).await?,
        keep_days: v.int("history.compliance_trend_days"),
        points: rows
            .into_iter()
            .map(|r| Point {
                rate: rate(r.compliant, r.devices),
                unknown: unknown(r.devices, r.compliant, r.non_compliant),
                day: r.day,
                profile_id: r.profile_id,
                devices: r.devices,
                compliant: r.compliant,
                non_compliant: r.non_compliant,
                not_reporting: r.not_reporting,
            })
            .collect(),
    }))
}

/// Whether the day's summary is due: at or after the cleanup hour, and not written yet today.
pub fn due(now: DateTime<Utc>, hour_utc: i64, recorded_today: bool) -> bool {
    use chrono::Timelike;
    i64::from(now.hour()) >= hour_utc && !recorded_today
}

async fn tick(st: &AppState, now: DateTime<Utc>) -> ApiResult<()> {
    let s = st.settings.get(&st.pool, st.tenant_id).await?;
    let today = now.date_naive();
    let done = db::recorded(&st.pool, st.tenant_id, today).await?;
    if !due(now, s.int("cleanup.hour_utc"), done) {
        return Ok(());
    }
    let n = db::record(&st.pool, st.tenant_id, today).await?;
    tracing::info!(rows = n, day = %today, "compliance trend recorded");
    Ok(())
}

/// Background loop in `mdm-api`: every 10 minutes, writes the day's summary once it is due.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
        loop {
            interval.tick().await;
            if let Err(e) = tick(&st, Utc::now()).await {
                tracing::warn!(error = ?e, "compliance trend failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn the_day_is_written_once_after_the_cleanup_hour() {
        let at = |h| Utc.with_ymd_and_hms(2026, 12, 16, h, 5, 0).unwrap();
        assert!(!due(at(1), 2, false), "before the hour");
        assert!(due(at(2), 2, false));
        assert!(
            due(at(23), 2, false),
            "a server that was down at the hour catches up"
        );
        assert!(!due(at(3), 2, true), "once a day");
    }

    #[test]
    fn devices_that_did_not_report_are_left_out_of_the_rate() {
        assert_eq!(rate(3, 4), Some(0.75));
        assert_eq!(rate(0, 0), None);
        assert_eq!(unknown(4, 2, 1), 1);
    }
}
