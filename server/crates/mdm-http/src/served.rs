// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a service says about the server certificate it shows (docs/design/root-ca-rotation.md,
//! "Certificate health"): public facts only, never the key. Reporting is a courtesy to the admin:
//! it runs in the background, gives up after a few seconds and never returns an error, so it can't
//! stop a service from starting, serving or renewing.

use mdm_db::served_certs::{self, Fact, Place, FROM_CA, FROM_FILE};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// How often an unchanged certificate is reported again, so that its row isn't taken for one of a
/// service that is gone ([`served_certs::GONE_MINUTES`]).
pub const EVERY: Duration = Duration::from_secs(5 * 60);

/// The longest a report may hold up the loop that renews the certificate.
const LIMIT: Duration = Duration::from_secs(10);

/// The certificate every client gets, or the preferred one of two.
pub const MAIN: &str = "main";
/// The chain for clients that take only RSA.
pub const RSA: &str = "rsa";

/// Reports for one listener of one service.
pub struct Reporter {
    pool: sqlx::PgPool,
    tenant: Uuid,
    place: Place,
    last: Option<(Instant, Vec<Fact>)>,
    failing: bool,
}

impl Reporter {
    /// `address`: where the service listens, or the folder it writes certificates to.
    pub fn new(pool: sqlx::PgPool, tenant: Uuid, service: &'static str, address: &str) -> Self {
        Reporter {
            pool,
            tenant,
            place: Place {
                service,
                host: host_name(),
                address: clean(address, 300),
            },
            last: None,
            failing: false,
        }
    }

    /// Report as the machine `host` instead of this one (tests).
    pub fn on_host(mut self, host: &str) -> Self {
        self.place.host = host.into();
        self
    }

    /// Everything this listener serves now. Written when something changed, else every [`EVERY`].
    pub async fn report(&mut self, facts: Vec<Fact>) {
        if self
            .last
            .as_ref()
            .is_some_and(|(at, f)| *f == facts && at.elapsed() < EVERY)
        {
            return;
        }
        let write = served_certs::report(&self.pool, self.tenant, &self.place, &facts);
        let failed = match tokio::time::timeout(LIMIT, write).await {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(e.to_string()),
            Err(_) => Some("the database took too long".to_string()),
        };
        match failed {
            None => {
                self.last = Some((Instant::now(), facts));
                self.failing = false;
            }
            // Said once, not every minute.
            Some(e) => {
                if !std::mem::replace(&mut self.failing, true) {
                    tracing::warn!(error = %e, service = self.place.service, "certificate health doesn't get this service's certificate; trying again");
                }
            }
        }
    }

    /// Keep reporting a certificate that stays as it is until the service restarts.
    pub fn keep(mut self, facts: Vec<Fact>) {
        tokio::spawn(async move {
            loop {
                self.report(facts.clone()).await;
                tokio::time::sleep(crate::tls::RECHECK).await;
            }
        });
    }
}

/// A chain issued from the server TLS CA, which the service renews.
pub fn issued(slot: &str, chain: &[Vec<u8>], error: Option<String>) -> Fact {
    fact(slot, FROM_CA, chain, error)
}

/// A chain read from files.
pub fn from_file(chain: &[Vec<u8>], error: Option<String>) -> Fact {
    fact(MAIN, FROM_FILE, chain, error)
}

/// No certificate yet, and why.
pub fn missing(slot: &str, source: &'static str, names: &[String], error: String) -> Fact {
    Fact {
        names: names.iter().map(|n| clean(n, 255)).collect(),
        ..fact(slot, source, &[], Some(error))
    }
}

fn fact(slot: &str, source: &'static str, chain: &[Vec<u8>], error: Option<String>) -> Fact {
    let leaf = chain.first();
    let validity = leaf.and_then(|c| mdm_pki::validity(c).ok());
    Fact {
        slot: slot.into(),
        source,
        names: leaf
            .and_then(|c| mdm_pki::server_names(c).ok())
            .unwrap_or_default()
            .iter()
            .take(100)
            .map(|n| clean(n, 255))
            .collect(),
        issuer: leaf
            .and_then(|c| mdm_pki::inspect(c).ok())
            .map(|i| clean(&i.issuer, 500)),
        key_family: leaf
            .and_then(|c| mdm_pki::family_of(c).ok())
            .map(|f| f.as_str().to_string()),
        sha256: leaf.map(|c| mdm_pki::sha256_hex(c)),
        valid_from: validity.map(|v| v.0),
        not_after: validity.map(|v| v.1),
        renews_at: leaf
            .filter(|_| source == FROM_CA)
            .and_then(|c| crate::tls::renews_at(c)),
        error: error.map(|e| clean(&e, 500)),
    }
}

/// Text PostgreSQL takes and a table shows: no control characters, at most `max` characters.
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect()
}

/// This machine's (or container's) name.
fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|h| clean(h.trim(), 255))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "server".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_come_from_the_certificate() {
        let (root, key) = mdm_pki::new_root("Test Root", 1).unwrap();
        let names = [
            "mdm.lan".to_string(),
            "192.0.2.7".into(),
            "2001:db8::7".into(),
        ];
        let links = mdm_pki::IssuerLinks::default();
        let (leaf, _) = mdm_pki::issue_server_cert(&root, &key, &names, 47, &links).unwrap();
        let chain = [leaf.clone(), root];
        let f = issued(MAIN, &chain, None);
        assert_eq!(f.names, names);
        assert_eq!(
            f.sha256.as_deref(),
            Some(mdm_pki::sha256_hex(&leaf).as_str())
        );
        assert_eq!(f.key_family.as_deref(), Some("ecdsa"));
        assert!(f.issuer.unwrap().contains("Test Root"));
        let (start, end) = mdm_pki::validity(&leaf).unwrap();
        assert_eq!((f.valid_from, f.not_after), (Some(start), Some(end)));
        assert_eq!(f.renews_at, Some(start + (end - start) * 2 / 3));
        // Nobody here renews one from files.
        assert_eq!(from_file(&chain, None).renews_at, None);

        let m = missing(MAIN, FROM_CA, &names[..1], "no\0 CA".into());
        assert_eq!((m.sha256, m.not_after), (None, None));
        assert_eq!(m.names, ["mdm.lan"]);
        assert_eq!(m.error.as_deref(), Some("no  CA"));
        // Unreadable: still a row, with its hash.
        let bad = from_file(&[b"junk".to_vec()], None);
        assert!(bad.sha256.is_some() && bad.not_after.is_none());
    }
}
