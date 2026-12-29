// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The server certificates MyDM's services show right now (docs/design/root-ca-rotation.md,
//! "Certificate health"): public facts each service reports about its own certificate, never a
//! key. Services report through `mdm_http::served`; certificate health reads [`list`].

use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// The HTTPS device API (`mdm-device`).
pub const DEVICE_API: &str = "device_api";
/// MQTT push (`mdm-broker`).
pub const MQTT: &str = "mqtt";
/// The certificate address of silent sign-in (`mdm-api`).
pub const DEVICE_SSO: &str = "device_sso";
/// The files `mdm-device` writes for a reverse proxy.
pub const REVERSE_PROXY: &str = "reverse_proxy";

/// Issued from the server TLS CA and renewed by the service.
pub const FROM_CA: &str = "ca";
/// Read from files somebody else renews.
pub const FROM_FILE: &str = "file";

/// A row not reported for this many minutes belongs to a service that is gone. Services report
/// every five minutes (`mdm_http::served::EVERY`).
pub const GONE_MINUTES: i32 = 15;

/// Which service reports, and where it runs and listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub service: &'static str,
    pub host: String,
    pub address: String,
}

/// What a service says about one of its certificates.
#[derive(Debug, Clone, PartialEq)]
pub struct Fact {
    pub slot: String,
    /// [`FROM_CA`] or [`FROM_FILE`].
    pub source: &'static str,
    pub names: Vec<String>,
    pub issuer: Option<String>,
    pub key_family: Option<String>,
    /// `None` while the service has no certificate.
    pub sha256: Option<String>,
    pub valid_from: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    pub renews_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
}

/// A certificate in use, as certificate health reads it.
#[derive(Debug, Clone, FromRow)]
pub struct ServedCert {
    pub service: String,
    pub host: String,
    pub address: String,
    pub source: String,
    pub names: Vec<String>,
    pub issuer: Option<String>,
    pub key_family: Option<String>,
    pub sha256: Option<String>,
    pub valid_from: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    pub renews_at: Option<DateTime<Utc>>,
    pub served_since: DateTime<Utc>,
    pub error: Option<String>,
    pub error_since: Option<DateTime<Utc>>,
    pub reported_at: DateTime<Utc>,
}

/// Everything `place` serves now: its rows become exactly `facts`. Rows of services that are gone
/// are deleted on the way. Statements on their own rather than a transaction: a report cut short
/// is made again a minute later.
pub async fn report(
    pool: &PgPool,
    tenant_id: Uuid,
    place: &Place,
    facts: &[Fact],
) -> sqlx::Result<()> {
    for f in facts {
        sqlx::query(
            "INSERT INTO served_certs AS s (tenant_id, service, host, address, slot, source, names,
                    issuer, key_family, fingerprint, valid_from, not_after, renews_at, error,
                    error_since)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                     CASE WHEN $14::text IS NULL THEN NULL ELSE now() END)
             ON CONFLICT (tenant_id, service, host, address, slot) DO UPDATE SET
                    source = EXCLUDED.source, names = EXCLUDED.names, issuer = EXCLUDED.issuer,
                    key_family = EXCLUDED.key_family, fingerprint = EXCLUDED.fingerprint,
                    valid_from = EXCLUDED.valid_from, not_after = EXCLUDED.not_after,
                    renews_at = EXCLUDED.renews_at,
                    served_since = CASE WHEN s.fingerprint IS NOT DISTINCT FROM EXCLUDED.fingerprint
                                        THEN s.served_since ELSE now() END,
                    error = EXCLUDED.error,
                    error_since = CASE WHEN EXCLUDED.error IS NULL THEN NULL
                                       ELSE coalesce(s.error_since, now()) END,
                    reported_at = now()",
        )
        .bind(tenant_id)
        .bind(place.service)
        .bind(&place.host)
        .bind(&place.address)
        .bind(&f.slot)
        .bind(f.source)
        .bind(&f.names)
        .bind(&f.issuer)
        .bind(&f.key_family)
        .bind(&f.sha256)
        .bind(f.valid_from)
        .bind(f.not_after)
        .bind(f.renews_at)
        .bind(&f.error)
        .execute(pool)
        .await?;
    }
    let slots: Vec<String> = facts.iter().map(|f| f.slot.clone()).collect();
    sqlx::query(
        "DELETE FROM served_certs
          WHERE tenant_id = $1
            AND ((service = $2 AND host = $3 AND address = $4 AND slot <> ALL($5))
                 OR reported_at < now() - make_interval(mins => $6))",
    )
    .bind(tenant_id)
    .bind(place.service)
    .bind(&place.host)
    .bind(&place.address)
    .bind(slots)
    .bind(GONE_MINUTES)
    .execute(pool)
    .await?;
    Ok(())
}

/// The certificates of every service that still reports.
pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<ServedCert>> {
    sqlx::query_as(
        "SELECT service, host, address, source, names, issuer, key_family, fingerprint AS sha256,
                valid_from, not_after, renews_at, served_since, error, error_since, reported_at
           FROM served_certs
          WHERE tenant_id = $1 AND reported_at >= now() - make_interval(mins => $2)
          ORDER BY service, host, address, slot",
    )
    .bind(tenant_id)
    .bind(GONE_MINUTES)
    .fetch_all(pool)
    .await
}
