// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Following the server's root CA when it is replaced (contract §50,
//! docs/design/root-ca-rotation.md): a verified list's roots are trusted at once, beside those
//! held. The others are dropped only after the server was reached with the listed ones alone, so
//! a mistake on the server never costs the device its connection. The list's revoked CA
//! certificates are refused from the next connection on (`net::revoked_of`), with no trial: a
//! revoked intermediate is never one the server still uses.

use crate::net;
use crate::state::State;
use chrono::{DateTime, Utc};
use mdm_core::envelope::Envelope;
use mdm_core::server_trust::{accept, Held};

/// Take a list from a sync answer. The sync already took the round's key manifests.
pub fn take(st: &mut State, env: &Envelope, now: DateTime<Utc>) -> Result<(), String> {
    let Some(held) = accept(&st.trust, st.server_trust.as_ref(), env, now)
        .map_err(|e| format!("server_trust: {e}"))?
    else {
        return Ok(());
    };
    // A certificate the TLS library can't use would stop every later connection: refuse the list
    // before anything is stored.
    let revoked_keys = held.list.revoked_spki_sha256();
    for r in held.list.trusted() {
        net::check_root(&r.certificate_pem)
            .map_err(|e| format!("server_trust: root {}: {e:#}", r.sha256))?;
        // A root whose key the same list revokes would refuse every chain that presents it.
        let key = net::pem_certs(std::slice::from_ref(&r.certificate_pem))
            .ok()
            .and_then(|c| c.first().and_then(|c| net::spki_sha256(c)));
        if key.is_some_and(|k| revoked_keys.contains(&k)) {
            return Err(format!(
                "server_trust: root {} is both trusted and revoked",
                r.sha256
            ));
        }
    }
    for r in held.list.trusted() {
        if !has(&st.root_cas, &r.sha256) {
            tracing::info!(root = %r.sha256, version = held.list.version, "new root CA of the server trusted");
            st.root_cas.push(r.certificate_pem.clone());
        }
    }
    if !held.list.revoked.is_empty() {
        tracing::info!(
            revoked = held.list.revoked.len(),
            version = held.list.version,
            "revoked CA certificates of the server refused from now on"
        );
    }
    st.server_trust = Some(held);
    Ok(())
}

fn has(pems: &[String], sha256: &str) -> bool {
    pems.iter()
        .any(|p| net::root_sha256(p).is_some_and(|h| h.eq_ignore_ascii_case(sha256)))
}

fn listed(held: &Held, pem: &str) -> bool {
    net::root_sha256(pem).is_some_and(|h| {
        held.list
            .trusted()
            .any(|r| r.sha256.eq_ignore_ascii_case(&h))
    })
}

/// Finish the list held: drop roots it doesn't name, once the server answers without them.
pub async fn finish(st: &mut State, device_key: Option<&str>) {
    let Some(held) = &st.server_trust else {
        return;
    };
    if st.server_trust_done == held.list.version {
        return;
    }
    let keep: Vec<String> = st
        .root_cas
        .iter()
        .filter(|p| listed(held, p))
        .cloned()
        .collect();
    let drops = st.root_cas.len() - keep.len();
    if drops > 0 && st.server.starts_with("https://") {
        let mut trial = st.clone();
        trial.root_cas = keep.clone();
        let reached = match net::client_for(&trial, device_key) {
            Ok(c) => c.get("/device/discovery", None).await.map(|_| ()),
            Err(e) => Err(e),
        };
        if let Err(e) = reached {
            tracing::warn!(error = %format!("{e:#}"), version = held.list.version,
                "the server can't be reached with its new root CAs alone; keeping the old ones");
            return;
        }
        tracing::info!(
            drops,
            version = held.list.version,
            "old root CAs of the server dropped"
        );
    }
    st.server_trust_done = held.list.version;
    st.root_cas = keep;
}
