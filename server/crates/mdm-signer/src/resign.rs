// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signing stored envelopes again when a policy or command key is replaced
//! (docs/design/key-inventory-and-rotation.md, "Signing stored envelopes again").
//!
//! Policy versions, the newest group manifests, the list of trusted roots and open commands get a
//! signature of the role's active Ed25519 key, and of its active ML-DSA-65 key with dual signing.
//! The signatures go to `envelope_signatures`; the stored envelopes and their payloads stay as
//! they are, and `mdm_db::envelope_signatures::attach` puts the new ones on when they are served.
//!
//! The old key may have leaked, so nothing is signed only because it is in the database: the old
//! signature must verify, the payload must be the row's, and the audit log must say that MyDM
//! signed these very bytes, before the old key was revoked. What fails is refused and listed.

use crate::{Signer, SignerError};
use chrono::Duration;
use ed25519_dalek::SigningKey;
use mdm_core::envelope::{parse_payload, verifying_key, Envelope, ExtraSig, PRIMARY_ALG};
use mdm_core::keys::{KeyRole, PayloadType};
use mdm_core::policy::{Command, GroupManifest, PolicyRef, PolicyVersion};
use mdm_core::pq::MlDsaKey;
use mdm_core::server_trust::ServerTrust;
use mdm_db::resign::{self as rows, Wanted};
use mdm_db::{audit, envelope_signatures, keys as dbkeys};
use serde_json::{json, Value};
use std::collections::HashMap;
use uuid::Uuid;

/// Signatures stored in one transaction.
const BATCH: usize = 200;

/// A payload is signed before its transaction commits: how long after the revocation its audit
/// entry may be.
const COMMIT_GRACE_SECS: i64 = 60;

/// A served envelope without a signature of the active keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsigned {
    /// As in the audit log: `policy:<id>`, `device_group:<id>`, `server_trust:<version>`,
    /// `device:<id>`.
    pub target: String,
    pub payload_type: &'static str,
    /// Version, revision or command ID.
    pub item: String,
    pub payload_sha256: String,
    /// The key that signed it.
    pub kid: String,
    /// Why it can't be signed again; `None`: it can, the next round does it.
    pub reason: Option<&'static str>,
}

/// What [`Signer::resign`] did.
#[derive(Debug, Default)]
pub struct Resigned {
    pub added: usize,
    pub refused: Vec<Unsigned>,
}

/// Which row an envelope came from: its payload and its audit entry must say the same.
enum Row {
    Policy {
        id: Uuid,
        version: i64,
        sha256: String,
    },
    Group {
        id: Uuid,
        revision: i64,
    },
    ServerTrust {
        version: i64,
    },
    Command {
        id: Uuid,
        device: Uuid,
        type_name: String,
    },
}

impl Row {
    fn payload_type(&self) -> PayloadType {
        match self {
            Row::Policy { .. } => PayloadType::PolicyVersion,
            Row::Group { .. } => PayloadType::GroupManifest,
            Row::ServerTrust { .. } => PayloadType::ServerTrust,
            Row::Command { .. } => PayloadType::Command,
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Row::Policy { .. } => "policy_version",
            Row::Group { .. } => "group_manifest",
            Row::ServerTrust { .. } => "server_trust",
            Row::Command { .. } => "command",
        }
    }

    fn target(&self) -> String {
        match self {
            Row::Policy { id, .. } => format!("policy:{id}"),
            Row::Group { id, .. } => format!("device_group:{id}"),
            Row::ServerTrust { version } => format!("server_trust:{version}"),
            Row::Command { device, .. } => format!("device:{device}"),
        }
    }

    fn item(&self) -> String {
        match self {
            Row::Policy { version, .. } | Row::ServerTrust { version } => version.to_string(),
            Row::Group { revision, .. } => revision.to_string(),
            Row::Command { id, .. } => id.to_string(),
        }
    }

    /// The audit entry written with the row: its action and what its detail names.
    fn audited(&self) -> (String, Value) {
        match self {
            Row::Policy { version, .. } => ("policy.publish".into(), json!({"version": version})),
            Row::Group { revision, .. } => (
                "device_group.assign_policies".into(),
                json!({"revision": revision}),
            ),
            Row::ServerTrust { version } => (
                "pki.server_trust.publish".into(),
                json!({"version": version}),
            ),
            Row::Command { id, type_name, .. } => (
                format!("device.command.{type_name}"),
                json!({"command_id": id}),
            ),
        }
    }

    /// Whether the payload is this row's.
    fn is(&self, tenant_id: Uuid, payload: &[u8], sha: &str) -> bool {
        match self {
            Row::Policy {
                id,
                version,
                sha256,
            } => {
                sha == sha256
                    && parse_payload::<PolicyVersion>(payload).is_ok_and(|p| {
                        p.tenant_id == tenant_id && p.policy_id == *id && p.version == *version
                    })
            }
            Row::Group { id, revision } => parse_payload::<GroupManifest>(payload).is_ok_and(|g| {
                g.tenant_id == tenant_id && g.group_id == *id && g.revision == *revision
            }),
            Row::ServerTrust { version } => parse_payload::<ServerTrust>(payload)
                .is_ok_and(|t| t.tenant_id == tenant_id && t.version == *version),
            Row::Command {
                id,
                device,
                type_name,
            } => parse_payload::<Command>(payload).is_ok_and(|c| {
                c.tenant_id == tenant_id
                    && c.command_id == *id
                    && c.device_id == *device
                    && c.command_type.as_str() == type_name
            }),
        }
    }
}

/// What one audit entry says about a payload.
#[derive(Debug, PartialEq, Eq)]
enum Says {
    /// MyDM signed these bytes.
    Same,
    /// MyDM signed something else there.
    Other,
    /// Written before the log carried enough to tell.
    Nothing,
}

/// Compare an audit entry's detail with a payload. Group assignments were audited in full before
/// the hash was, so they count too.
fn says(row: &Row, detail: &Value, payload: &[u8], sha: &str) -> Says {
    if let Some(h) = detail.get("sha256") {
        return if h.as_str() == Some(sha) {
            Says::Same
        } else {
            Says::Other
        };
    }
    let (Row::Group { .. }, Some(list)) = (row, detail.get("assignments")) else {
        return Says::Nothing;
    };
    let (Ok(audited), Ok(manifest)) = (
        serde_json::from_value::<Vec<PolicyRef>>(list.clone()),
        parse_payload::<GroupManifest>(payload),
    ) else {
        return Says::Other;
    };
    if audited == manifest.policies {
        Says::Same
    } else {
        Says::Other
    }
}

/// The active keys of a role that can sign: devices know them from the published manifest.
struct Active {
    primary: Option<(dbkeys::SigningKey, SigningKey)>,
    pq: Option<(String, MlDsaKey, String)>,
}

impl Active {
    fn wanted(&self) -> Wanted<'_> {
        Wanted {
            primary: self.primary.as_ref().map(|(k, _)| k.kid.as_str()),
            pq: self.pq.as_ref().map(|(kid, ..)| kid.as_str()),
        }
    }
}

/// One envelope that lacks a signature of an active key.
struct Job {
    row: Row,
    env: Option<Envelope>,
    sha: String,
    need_primary: bool,
    need_pq: bool,
}

impl Job {
    fn unsigned(&self, reason: Option<&'static str>) -> Unsigned {
        Unsigned {
            target: self.row.target(),
            payload_type: self.row.type_name(),
            item: self.row.item(),
            payload_sha256: self.sha.clone(),
            kid: self.env.as_ref().map(|e| e.kid.clone()).unwrap_or_default(),
            reason,
        }
    }
}

impl Signer {
    /// Sign what devices can still be sent again with the active keys of `role` (policy or
    /// command), where such a signature is missing. Safe to repeat and to interrupt: each batch
    /// is stored with its audit entry, and the next call goes on with the rest. A refused
    /// envelope is audited once per new key.
    pub async fn resign(
        &self,
        tenant_id: Uuid,
        role: KeyRole,
        actor: &str,
    ) -> Result<Resigned, SignerError> {
        let mut done = Resigned::default();
        let active = self.active_keys(tenant_id, role).await?;
        let jobs = self.jobs(tenant_id, role, active.wanted()).await?;
        if jobs.is_empty() {
            return Ok(done);
        }
        let known = self.known_keys(tenant_id).await?;
        // The key the audit entries are about: the primary one unless only ML-DSA is active.
        let new_kid = active
            .wanted()
            .primary
            .or(active.wanted().pq)
            .unwrap_or_default()
            .to_string();
        for batch in jobs.chunks(BATCH) {
            let mut signed = vec![];
            let mut refused = vec![];
            for job in batch {
                match self.evidence(tenant_id, role, &known, job).await? {
                    Ok((env, payload)) => signed.push((job, make(&active, job, env, &payload)?)),
                    Err(reason) => refused.push(job.unsigned(Some(reason))),
                }
            }
            let mut tx = self.pool.begin().await?;
            let mut added = 0;
            let mut by_type: HashMap<&'static str, usize> = HashMap::new();
            for (job, sigs) in &signed {
                let Some(env) = &job.env else { continue };
                for x in sigs {
                    if envelope_signatures::add(&mut tx, tenant_id, env, &job.sha, x).await? {
                        added += 1;
                        *by_type.entry(job.row.type_name()).or_default() += 1;
                    }
                }
            }
            if added > 0 {
                audit::append(
                    &mut tx,
                    tenant_id,
                    actor,
                    "signing_key.resign",
                    &format!("signing_key:{new_kid}"),
                    json!({
                        "role": role.as_str(),
                        "ml_dsa_kid": active.pq.as_ref().map(|(kid, ..)| kid),
                        "signatures_added": added,
                        "signed": by_type,
                    }),
                )
                .await?;
            }
            for u in &refused {
                if rows::refusal_known(&mut tx, tenant_id, &u.target, &u.payload_sha256, &new_kid)
                    .await?
                {
                    continue;
                }
                audit::append(
                    &mut tx,
                    tenant_id,
                    actor,
                    "signing_key.resign_refused",
                    &u.target,
                    json!({
                        "payload_type": u.payload_type,
                        "item": u.item,
                        "payload_sha256": u.payload_sha256,
                        "signed_by": u.kid,
                        "kid": new_kid,
                        "reason": u.reason,
                    }),
                )
                .await?;
            }
            tx.commit().await?;
            done.added += added;
            done.refused.append(&mut refused);
        }
        Ok(done)
    }

    /// What devices can be sent that lacks a signature of the active policy and command keys,
    /// with the reason where signing again was or would be refused. Changes nothing.
    pub async fn unsigned(&self, tenant_id: Uuid) -> Result<Vec<Unsigned>, SignerError> {
        let mut out = vec![];
        let known = self.known_keys(tenant_id).await?;
        for role in [KeyRole::Policy, KeyRole::Command] {
            let active = self.active_keys(tenant_id, role).await?;
            for job in self.jobs(tenant_id, role, active.wanted()).await? {
                let reason = self.evidence(tenant_id, role, &known, &job).await?.err();
                out.push(job.unsigned(reason));
            }
        }
        Ok(out)
    }

    async fn active_keys(&self, tenant_id: Uuid, role: KeyRole) -> Result<Active, SignerError> {
        let pq = self.pq_key(tenant_id, role).await?;
        let Some(key) = dbkeys::active(&self.pool, tenant_id, role).await? else {
            return Ok(Active { primary: None, pq });
        };
        let listed = self.latest_manifest(tenant_id).await?.is_some_and(|m| {
            m.keys.iter().any(|k| k.kid == key.kid) && !m.revoked.contains(&key.kid)
        });
        if !listed {
            return Ok(Active { primary: None, pq });
        }
        let (kek_kid, wrapped) = dbkeys::material(&self.pool, tenant_id, &key.kid)
            .await?
            .ok_or_else(|| SignerError::NoMaterial(key.kid.clone()))?;
        let seed: [u8; 32] = self
            .kek
            .unwrap(
                &kek_kid,
                &crate::material_aad(tenant_id, &key.kid),
                &wrapped,
            )?
            .try_into()
            .map_err(|_| SignerError::Decrypt)?;
        Ok(Active {
            primary: Some((key, SigningKey::from_bytes(&seed))),
            pq,
        })
    }

    async fn known_keys(
        &self,
        tenant_id: Uuid,
    ) -> Result<HashMap<String, dbkeys::SigningKey>, SignerError> {
        Ok(dbkeys::list(&self.pool, tenant_id)
            .await?
            .into_iter()
            .map(|k| (k.kid.clone(), k))
            .collect())
    }

    /// The stored envelopes of `role` devices can be sent that lack a signature of its active
    /// keys.
    async fn jobs(
        &self,
        tenant_id: Uuid,
        role: KeyRole,
        w: Wanted<'_>,
    ) -> Result<Vec<Job>, SignerError> {
        let Wanted { primary, pq } = w;
        if primary.is_none() && pq.is_none() {
            return Ok(vec![]);
        }
        let mut found: Vec<(Row, Value)> = vec![];
        match role {
            KeyRole::Policy => {
                for r in rows::policy_versions(&self.pool, tenant_id, w).await? {
                    let row = Row::Policy {
                        id: r.policy_id,
                        version: r.version,
                        sha256: r.payload_sha256,
                    };
                    found.push((row, r.envelope));
                }
                for (id, revision, env) in rows::group_manifests(&self.pool, tenant_id, w).await? {
                    found.push((Row::Group { id, revision }, env));
                }
                if let Some((version, env)) = rows::server_trust(&self.pool, tenant_id, w).await? {
                    found.push((Row::ServerTrust { version }, env));
                }
            }
            KeyRole::Command => {
                for r in rows::commands(&self.pool, tenant_id, w).await? {
                    let row = Row::Command {
                        id: r.id,
                        device: r.device_id,
                        type_name: r.command_type,
                    };
                    found.push((row, r.envelope));
                }
            }
            _ => {}
        }
        let mut jobs: Vec<Job> = found
            .into_iter()
            .map(|(row, v)| {
                let env = rows::envelope_of(v);
                let sha = env
                    .as_ref()
                    .and_then(|e| e.payload_sha256().ok())
                    .unwrap_or_default();
                Job {
                    need_primary: primary.is_some_and(|k| env.as_ref().is_none_or(|e| e.kid != k)),
                    need_pq: pq.is_some_and(|k| {
                        env.as_ref()
                            .is_none_or(|e| e.sigs.iter().all(|x| x.kid != k))
                    }),
                    row,
                    env,
                    sha,
                }
            })
            .collect();
        // Those signed again already.
        let kids: Vec<String> = [primary, pq]
            .into_iter()
            .flatten()
            .map(str::to_string)
            .collect();
        let hashes: Vec<String> = jobs.iter().map(|j| j.sha.clone()).collect();
        let have = rows::have(&self.pool, tenant_id, &kids, &hashes).await?;
        jobs.retain_mut(|j| {
            let has = |kid: Option<&str>| {
                kid.is_some_and(|k| {
                    have.contains(&(j.row.type_name().to_string(), j.sha.clone(), k.to_string()))
                })
            };
            let (has_primary, has_pq) = (has(primary), has(pq));
            j.need_primary &= !has_primary;
            j.need_pq &= !has_pq;
            j.need_primary || j.need_pq
        });
        Ok(jobs)
    }

    /// Whether MyDM itself signed this envelope for its row: the envelope and its payload bytes,
    /// or why it is refused.
    async fn evidence<'j>(
        &self,
        tenant_id: Uuid,
        role: KeyRole,
        known: &HashMap<String, dbkeys::SigningKey>,
        job: &'j Job,
    ) -> Result<Result<(&'j Envelope, Vec<u8>), &'static str>, SignerError> {
        let row = &job.row;
        let Some(env) = &job.env else {
            return Ok(Err("the stored envelope can't be read"));
        };
        if env.payload_type != row.payload_type() {
            return Ok(Err("the stored envelope is of another type"));
        }
        let Some(key) = known
            .get(&env.kid)
            .filter(|k| k.role == role.as_str() && k.algorithm == PRIMARY_ALG)
        else {
            return Ok(Err("signed by a key this server doesn't have for it"));
        };
        let Ok(payload) = verifying_key(&key.public_key).and_then(|k| env.verify_with(&k)) else {
            return Ok(Err("its signature doesn't verify"));
        };
        if !row.is(tenant_id, &payload, &job.sha) {
            return Ok(Err("its content isn't what the database row says"));
        }
        let (action, detail) = row.audited();
        let entries =
            audit::evidence(&self.pool, tenant_id, &row.target(), &action, &detail).await?;
        if entries.is_empty() {
            return Ok(Err("the audit log has no entry for it"));
        }
        let mut proven = false;
        for e in &entries {
            if !e.intact {
                return Ok(Err("its entry in the audit log was changed"));
            }
            match says(row, &e.entry.detail, &payload, &job.sha) {
                Says::Other => return Ok(Err("the audit log says something else was signed")),
                Says::Nothing => {}
                Says::Same => {
                    // Nothing the server wrote after the key was revoked is signed by it.
                    if key
                        .revoked_at
                        .is_some_and(|at| e.entry.at > at + Duration::seconds(COMMIT_GRACE_SECS))
                    {
                        return Ok(Err("signed after its key was revoked"));
                    }
                    proven = true;
                }
            }
        }
        // Entries from before they carried the hash: a key that isn't revoked proves the rest,
        // one that may have leaked doesn't.
        if !proven && key.revoked_at.is_some() {
            return Ok(Err(
                "its key is revoked and the audit log doesn't say what was signed",
            ));
        }
        Ok(Ok((env, payload)))
    }
}

/// The missing signatures over exactly `payload`, each checked with the registered public key.
fn make(
    active: &Active,
    job: &Job,
    env: &Envelope,
    payload: &[u8],
) -> Result<Vec<ExtraSig>, SignerError> {
    let mut out = vec![];
    if let (true, Some((key, private))) = (job.need_primary, &active.primary) {
        let new = Envelope::sign_bytes(env.payload_type, &key.kid, private, payload);
        if new.verify_with(&verifying_key(&key.public_key)?).is_err() {
            return Err(SignerError::SelfCheck(key.kid.clone()));
        }
        out.push(ExtraSig {
            alg: PRIMARY_ALG.into(),
            kid: new.kid,
            sig: new.sig,
        });
    }
    if let (true, Some((kid, private, public))) = (job.need_pq, &active.pq) {
        let mut new = Envelope {
            sigs: vec![],
            ..env.clone()
        };
        new.add_mldsa(kid, private)?;
        if !new.check_mldsa(kid, public) {
            return Err(SignerError::SelfCheck(kid.clone()));
        }
        out.append(&mut new.sigs);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(id: Uuid, revision: i64, policies: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "format": "group_manifest@1", "tenant_id": Uuid::nil(), "group_id": id,
            "revision": revision, "issued_at": "2026-12-25T00:00:00Z", "policies": policies,
        }))
        .unwrap()
    }

    #[test]
    fn a_payload_must_be_its_rows() {
        let id = Uuid::now_v7();
        let bytes = group(id, 3, json!([]));
        assert!(Row::Group { id, revision: 3 }.is(Uuid::nil(), &bytes, ""));
        assert!(!Row::Group { id, revision: 4 }.is(Uuid::nil(), &bytes, ""));
        assert!(!Row::Group { id, revision: 3 }.is(Uuid::now_v7(), &bytes, ""));
        let other = Row::Group {
            id: Uuid::now_v7(),
            revision: 3,
        };
        assert!(!other.is(Uuid::nil(), &bytes, ""));
    }

    #[test]
    fn the_audit_log_decides() {
        let id = Uuid::now_v7();
        let row = Row::Group { id, revision: 3 };
        let refs = json!([{"policy_id": id, "version": 2, "priority": 10, "sha256": "aa"}]);
        let bytes = group(id, 3, refs.clone());
        assert_eq!(says(&row, &json!({"sha256": "h"}), &bytes, "h"), Says::Same);
        assert_eq!(
            says(&row, &json!({"sha256": "x"}), &bytes, "h"),
            Says::Other
        );
        assert_eq!(says(&row, &json!({"sha256": 1}), &bytes, "h"), Says::Other);
        // Entries from before the hash was written name the assignments.
        let d = json!({"revision": 3, "assignments": refs});
        assert_eq!(says(&row, &d, &bytes, "h"), Says::Same);
        assert_eq!(says(&row, &d, &group(id, 3, json!([])), "h"), Says::Other);
        let command = Row::Command {
            id,
            device: id,
            type_name: "lock".into(),
        };
        assert_eq!(
            says(&command, &json!({"command_id": id}), b"{}", "h"),
            Says::Nothing
        );
    }
}
