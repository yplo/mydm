// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device certificate lifecycle on the agent (PLAN.md, "Expired certificates and reconnecting"):
//! renew at 70 % of the lifetime with a new key, and when the server no longer accepts the
//! certificate (expired while the device was away), use the recovery path: renew within the grace
//! window, otherwise collect pending unenroll and wipe commands.

use crate::net::Client;
use crate::state::{State, Store};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use mdm_core::api::{RenewRequest, RenewResponse};

/// (not before, not after) of the device certificate (first in the chain).
pub fn validity(chain: &[String]) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let der = crate::net::pem_certs(chain.get(..1)?)
        .ok()?
        .into_iter()
        .next()?;
    let (_, c) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    let v = c.validity();
    Some((
        DateTime::from_timestamp(v.not_before.timestamp(), 0)?,
        DateTime::from_timestamp(v.not_after.timestamp(), 0)?,
    ))
}

/// Whether 70 % of the certificate's lifetime has passed.
pub fn renewal_due(chain: &[String], now: DateTime<Utc>) -> bool {
    match validity(chain) {
        Some((nb, na)) => now >= nb + (na - nb) * 7 / 10,
        None => false,
    }
}

/// Ask for a new certificate for a new key at `path` (`/device/v1/certificate/renew` or
/// `/device/v1/recover/renew`); store both on success.
pub async fn renew(
    store: &Store,
    st: &mut State,
    client: &Client,
    path: &str,
) -> Result<DateTime<Utc>> {
    let key = rcgen::KeyPair::generate().context("generating the device key")?;
    let csr = rcgen::CertificateParams::new(Vec::<String>::new())?
        .serialize_request(&key)?
        .pem()?;
    let r: RenewResponse = client
        .post(path, &RenewRequest { csr })
        .await?
        .ok()?
        .json()?;
    anyhow::ensure!(
        !r.certificate_chain.is_empty(),
        "the server sent no certificate"
    );
    // Key and chain in one atomic write, so they never get out of step.
    st.device_key = Some(key.serialize_pem());
    st.cert_chain = r.certificate_chain;
    store.save(st)?;
    Ok(r.not_after)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_at_seventy_percent() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec!["d".into()]).unwrap();
        let start = time::OffsetDateTime::now_utc() - time::Duration::days(100);
        p.not_before = start;
        p.not_after = start + time::Duration::days(365);
        let pem = p.self_signed(&key).unwrap().pem();
        let chain = vec![pem];
        let (nb, na) = validity(&chain).unwrap();
        assert_eq!((na - nb).num_days(), 365);
        assert!(!renewal_due(&chain, Utc::now()));
        assert!(renewal_due(
            &chain,
            Utc::now() + chrono::Duration::days(160)
        ));
        assert!(!renewal_due(&[], Utc::now()));
    }
}
