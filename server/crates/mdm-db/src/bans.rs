// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Banned client addresses (PLAN.md, "Quiet answers to unrecognised traffic").
//!
//! An address earns a strike when it goes over a failure limit (sign-in, enrollment) or keeps
//! sending requests the server doesn't recognise. Every strike bans it: the first for the base
//! time, each further one twice as long as the one before, up to a cap. Strikes are forgotten
//! after a quiet period. Server-wide: bans are decided before any tenant is known.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use std::net::IpAddr;

/// A list of IP addresses and CIDR ranges, as `"10.0.0.0/8, 192.168.1.5, fd00::/8"`
/// (the `protection.allowlist` setting, `MDM_TRUSTED_PROXIES`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressRanges(Vec<(IpAddr, u8)>);

/// An IPv4-mapped IPv6 address as plain IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// The key an address is counted and banned under: IPv4 as it is, IPv6 as its /64.
pub fn address_key(ip: IpAddr) -> IpAddr {
    match canonical(ip) {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & (u128::MAX << 64)).into()),
        v4 => v4,
    }
}

impl AddressRanges {
    /// Parse a comma-separated list; the first entry that isn't an address or range is an error.
    pub fn parse(list: &str) -> Result<Self, String> {
        let mut out = Vec::new();
        for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (ip, len) = match item.split_once('/') {
                Some((ip, len)) => (ip, Some(len)),
                None => (item, None),
            };
            let ip: IpAddr = ip
                .parse()
                .map_err(|_| format!("`{item}` is not an address or range"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = match len {
                Some(l) => l
                    .parse::<u8>()
                    .ok()
                    .filter(|l| *l <= max)
                    .ok_or_else(|| format!("`{item}` has a bad prefix length"))?,
                None => max,
            };
            out.push((ip, len));
        }
        Ok(AddressRanges(out))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.0.iter().any(|(net, len)| in_range(ip, *net, *len))
    }
}

fn in_range(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    match (ip, canonical(net)) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Ban {
    pub address: String,
    pub strikes: i32,
    pub reason: String,
    pub banned_until: Option<DateTime<Utc>>,
    pub first_seen: DateTime<Utc>,
    pub last_strike_at: DateTime<Utc>,
    pub lifted_at: Option<DateTime<Utc>>,
    pub lifted_by: Option<String>,
}

/// How long the `strikes`-th ban lasts: `base` doubled for every earlier strike, at most `max`.
pub fn ban_length(strikes: i32, base: Duration, max: Duration) -> Duration {
    let doublings = (strikes.max(1) - 1).min(20) as u32;
    let mins = base.num_minutes().saturating_mul(1i64 << doublings);
    Duration::minutes(mins).min(max)
}

/// Give `address` a strike and ban it. Strikes older than `forget` are dropped first. Returns
/// the strike count and the end of the ban; `None` when the address is already banned (a
/// second process saw the same burst), so a burst counts once.
pub async fn strike(
    conn: &mut PgConnection,
    address: &str,
    reason: &str,
    base: Duration,
    max: Duration,
    forget: Duration,
) -> sqlx::Result<Option<(i32, DateTime<Utc>)>> {
    let now = Utc::now();
    let prev: Option<(i32, Option<DateTime<Utc>>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT strikes, banned_until, last_strike_at FROM address_bans WHERE address = $1 FOR UPDATE",
    )
    .bind(address)
    .fetch_optional(&mut *conn)
    .await?;
    let strikes = match prev {
        Some((_, Some(until), _)) if until > now => return Ok(None),
        Some((s, _, last)) if now - last < forget => s + 1,
        _ => 1,
    };
    let until = now + ban_length(strikes, base, max);
    sqlx::query(
        "INSERT INTO address_bans (address, strikes, reason, banned_until, last_strike_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (address) DO UPDATE SET strikes = $2, reason = $3, banned_until = $4,
             last_strike_at = $5, lifted_at = NULL, lifted_by = NULL",
    )
    .bind(address)
    .bind(strikes)
    .bind(reason)
    .bind(until)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(Some((strikes, until)))
}

/// Addresses banned right now, with the end of their ban.
pub async fn active(pool: &PgPool) -> sqlx::Result<Vec<(String, DateTime<Utc>)>> {
    sqlx::query_as(
        "SELECT address, banned_until FROM address_bans
         WHERE banned_until IS NOT NULL AND banned_until > now()",
    )
    .fetch_all(pool)
    .await
}

/// Every remembered address, banned ones first, then by last strike.
pub async fn list(pool: &PgPool, limit: i64) -> sqlx::Result<Vec<Ban>> {
    sqlx::query_as(
        "SELECT address, strikes, reason, banned_until, first_seen, last_strike_at, lifted_at, lifted_by
         FROM address_bans
         ORDER BY (banned_until IS NOT NULL AND banned_until > now()) DESC, last_strike_at DESC
         LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Lift a ban and forget the address's strikes. `false` when the address isn't known.
pub async fn lift(conn: &mut PgConnection, address: &str, actor: &str) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE address_bans SET banned_until = NULL, strikes = 0, lifted_at = now(), lifted_by = $2
         WHERE address = $1",
    )
    .bind(address)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    Ok(r.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_address_lists() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let t = AddressRanges::parse(" 192.168.1.5 , fd00::/8, 10.0.0.0/8").unwrap();
        assert!(t.contains(ip("192.168.1.5")));
        assert!(!t.contains(ip("192.168.1.6")));
        assert!(t.contains(ip("fd12::1")));
        assert!(t.contains(ip("::ffff:10.9.8.7")));
        assert!(AddressRanges::parse("10.0.0.0/33").is_err());
        assert!(AddressRanges::parse("nope").is_err());
        assert!(AddressRanges::parse("").unwrap().is_empty());
        assert_eq!(address_key(ip("2001:db8:1:2::ff")), ip("2001:db8:1:2::"));
        assert_eq!(address_key(ip("::ffff:1.2.3.4")), ip("1.2.3.4"));
    }

    #[test]
    fn bans_double_up_to_the_cap() {
        let base = Duration::minutes(15);
        let max = Duration::hours(24);
        assert_eq!(ban_length(1, base, max), Duration::minutes(15));
        assert_eq!(ban_length(2, base, max), Duration::minutes(30));
        assert_eq!(ban_length(4, base, max), Duration::minutes(120));
        assert_eq!(ban_length(30, base, max), max);
        assert_eq!(ban_length(0, base, max), base);
    }
}
