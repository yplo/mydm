// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Two admins for operations on keys and certificate authorities (setting `keys.two_admin`, off by
//! default; docs/design/key-inventory-and-rotation.md, "Build spec: two admins for key operations";
//! security path). Every such endpoint goes through [`gate`]. With the setting on, the operation is
//! tried, rolled back and stored as a request, which a different Owner approves; then it is done
//! exactly as stored, once, in the transaction that closes the request. What only takes trust away
//! in an emergency ([`alone`]) is done at once by one admin and recorded as such. A request never
//! holds a private key or a secret.

use crate::answers::Items;
use crate::codesign_block::{self as blocks, BlockIn};
use crate::codesign_sides::{self as sides, StopIn, TrustIn, Trusted};
use crate::pki::{IntermediateIn, RootIn, RootStepIn, WithdrawIn};
use crate::policy::{ManifestVersion, NewKey, NewRoot, PublishManifest, Revoke};
use crate::rbac::{actor, PRINCIPAL};
use crate::releases::{NewOfflineKey, NewPublisherKeys};
use crate::{break_glass, key_setup, pki as ca_steps, policy, releases, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::envelope::{parse_payload, Envelope, KeyManifest, PRIMARY_ALG};
use mdm_core::keys::{KeyRole, KeyStatus};
use mdm_db::key_requests::{self as db, KeyRequest, NewKeyRequest};
use mdm_db::settings::{self as reg, Change, Def, Values};
use mdm_db::{audit, keys as dbkeys, pki};
use mdm_http::{page_limit, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sqlx::PgConnection;
use uuid::Uuid;

/// The setting.
pub const TWO_ADMIN: &str = "keys.two_admin";

/// One operation, with everything it needs. `{operation, body}` is what a request stores and what
/// its digest covers.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "operation", content = "body", rename_all = "snake_case")]
pub enum Op {
    GenerateKey(NewKey),
    AddTrustRoot(NewRoot),
    AddReleaseKey(NewOfflineKey),
    AddPublisherKeys(NewPublisherKeys),
    ActivateKey {
        kid: String,
    },
    RetireKey {
        kid: String,
    },
    RevokeKey {
        kid: String,
        revoke: Revoke,
    },
    PublishManifest(PublishManifest),
    AddRoot(RootIn),
    ActivateRoot {
        id: Uuid,
        step: RootStepIn,
    },
    RetireRoot {
        id: Uuid,
        step: RootStepIn,
    },
    CreateIntermediate(IntermediateIn),
    AddIntermediateCertificate {
        id: Uuid,
        certificate_pem: String,
    },
    WithdrawIntermediate {
        id: Uuid,
        withdraw: WithdrawIn,
    },
    /// Windows devices stop trusting one side of code signing (docs/design/rsa-code-signing.md).
    StopSignatures(StopIn),
    TrustSignatures(TrustIn),
    /// Windows devices refuse what a revoked CA signed (docs/design/untrusted-certificates.md).
    BlockIntermediate {
        id: Uuid,
        block: BlockIn,
    },
    UnblockIntermediate {
        id: Uuid,
    },
}

/// How an operation runs; the audit entries of what it does say so.
pub enum Run {
    /// The setting is off.
    Now,
    /// Tried to see whether it can be done; the caller rolls back.
    Try,
    /// In an emergency, by one admin although two are the rule.
    Alone,
    /// Asked for by one admin and approved by the caller.
    Approved { request: Uuid, requested_by: String },
}

impl Run {
    /// The audit detail, with who else took part.
    pub fn detail(&self, mut detail: Value) -> Value {
        match self {
            Run::Now | Run::Try => {}
            Run::Alone => detail["without_second_admin"] = json!(true),
            Run::Approved {
                request,
                requested_by,
            } => {
                detail["request_id"] = json!(request);
                detail["requested_by"] = json!(requested_by);
            }
        }
        detail
    }

    /// Whether a second admin takes part through a request.
    pub fn asks_second_admin(&self) -> bool {
        matches!(self, Run::Try | Run::Approved { .. })
    }
}

/// What an operation made or changed.
pub enum Answer {
    Key(Box<dbkeys::SigningKey>),
    Keys(Vec<dbkeys::SigningKey>),
    Ca { ca: Box<pki::Ca>, added: bool },
    Manifest(ManifestVersion),
    Signatures(Trusted),
}

/// What became of the call: done, or waiting for a second admin.
pub enum Outcome {
    Done(Answer),
    Waiting(Box<KeyRequest>),
}

fn mixed_up<T>() -> ApiResult<T> {
    Err(ApiError::Internal(anyhow::anyhow!(
        "a key operation answered with something else"
    )))
}

impl Outcome {
    pub fn key(self, code: StatusCode) -> ApiResult<Held<dbkeys::SigningKey>> {
        match self {
            Outcome::Done(Answer::Key(k)) => Ok(Held::Done(code, k)),
            Outcome::Waiting(r) => Ok(Held::Waiting(r)),
            Outcome::Done(_) => mixed_up(),
        }
    }

    pub fn publisher_keys<T>(
        self,
        code: StatusCode,
        view: impl FnOnce(Vec<dbkeys::SigningKey>) -> T,
    ) -> ApiResult<Held<T>> {
        match self {
            Outcome::Done(Answer::Keys(k)) => Ok(Held::Done(code, Box::new(view(k)))),
            Outcome::Waiting(r) => Ok(Held::Waiting(r)),
            Outcome::Done(_) => mixed_up(),
        }
    }

    pub fn ca(self, code: StatusCode) -> ApiResult<Held<pki::Ca>> {
        match self {
            Outcome::Done(Answer::Ca { ca, .. }) => Ok(Held::Done(code, ca)),
            Outcome::Waiting(r) => Ok(Held::Waiting(r)),
            Outcome::Done(_) => mixed_up(),
        }
    }

    pub fn manifest(self, code: StatusCode) -> ApiResult<Held<ManifestVersion>> {
        match self {
            Outcome::Done(Answer::Manifest(m)) => Ok(Held::Done(code, Box::new(m))),
            Outcome::Waiting(r) => Ok(Held::Waiting(r)),
            Outcome::Done(_) => mixed_up(),
        }
    }

    pub fn signatures(self, code: StatusCode) -> ApiResult<Held<Trusted>> {
        match self {
            Outcome::Done(Answer::Signatures(t)) => Ok(Held::Done(code, Box::new(t))),
            Outcome::Waiting(r) => Ok(Held::Waiting(r)),
            Outcome::Done(_) => mixed_up(),
        }
    }

    /// Whether a CA is new here (false: a known one was completed).
    pub fn added(&self) -> bool {
        !matches!(self, Outcome::Done(Answer::Ca { added: false, .. }))
    }
}

/// The answer of a key operation: the usual one, or `202 {"request": …}` while it waits for a
/// second admin.
pub enum Held<T> {
    Done(StatusCode, Box<T>),
    Waiting(Box<KeyRequest>),
}

/// The `202` answer.
#[derive(Serialize)]
pub struct WaitingAnswer {
    pub request: KeyRequest,
}

impl<T: Serialize> IntoResponse for Held<T> {
    fn into_response(self) -> Response {
        match self {
            Held::Done(code, v) => (code, Json(v)).into_response(),
            Held::Waiting(r) => {
                (StatusCode::ACCEPTED, Json(WaitingAnswer { request: *r })).into_response()
            }
        }
    }
}

// ---- the operations ----

/// Do `op` in the caller's transaction. `None` only when tried without anything to show. Callers
/// box it and [`after`]: together they hold the state of every key operation, too much to carry on
/// the stack through the request handlers.
async fn perform(
    st: &AppState,
    conn: &mut PgConnection,
    op: &Op,
    run: &Run,
) -> ApiResult<Option<Answer>> {
    let key = |k: dbkeys::SigningKey| Answer::Key(Box::new(k));
    let ca = |c: pki::Ca| Answer::Ca {
        ca: Box::new(c),
        added: true,
    };
    Ok(Some(match op {
        Op::GenerateKey(b) => key(policy::generate_key(st, conn, b, run).await?),
        Op::AddTrustRoot(b) => key(policy::register_trust_root(st, conn, b, run).await?),
        Op::AddReleaseKey(b) => key(releases::register_release_key(st, conn, b, run).await?),
        Op::AddPublisherKeys(b) => {
            Answer::Keys(releases::register_publisher_keys(st, conn, b, run).await?)
        }
        Op::ActivateKey { kid } => key(policy::switch_key(st, conn, kid, run).await?),
        Op::RetireKey { kid } => key(policy::end_key(st, conn, kid, run).await?),
        Op::RevokeKey { kid, revoke } => key(policy::revoke_now(st, conn, kid, revoke, run).await?),
        Op::PublishManifest(b) => Answer::Manifest(policy::store_manifest(st, conn, b, run).await?),
        Op::AddRoot(b) => {
            let (c, added) = ca_steps::register_root(st, conn, b, run).await?;
            Answer::Ca {
                ca: Box::new(c),
                added,
            }
        }
        Op::ActivateRoot { id, step } => ca(ca_steps::switch_root(st, conn, *id, step, run).await?),
        Op::RetireRoot { id, step } => ca(ca_steps::end_root(st, conn, *id, step, run).await?),
        Op::CreateIntermediate(b) => {
            if matches!(run, Run::Try) {
                // Its key is made once it is approved.
                ca_steps::check_intermediate(st, b)?;
                return Ok(None);
            }
            ca(ca_steps::create_intermediate(st, conn, b, run).await?)
        }
        Op::AddIntermediateCertificate {
            id,
            certificate_pem,
        } => ca(ca_steps::activate_intermediate(st, conn, *id, certificate_pem, run).await?),
        Op::WithdrawIntermediate { id, withdraw } => {
            ca(ca_steps::end_intermediate(st, conn, *id, withdraw, run).await?)
        }
        Op::StopSignatures(b) => Answer::Signatures(sides::stop(st, conn, b, run).await?),
        Op::TrustSignatures(b) => Answer::Signatures(sides::allow(st, conn, b, run).await?),
        Op::BlockIntermediate { id, block } => {
            let by = actor();
            ca(blocks::block_in(st, conn, *id, block.confirm_files, &by, run).await?)
        }
        Op::UnblockIntermediate { id } => ca(blocks::unblock_in(st, conn, *id, run).await?),
    }))
}

/// What follows once `op` is committed.
async fn after(st: &AppState, op: &Op, answer: &Answer) -> ApiResult<()> {
    match (op, answer) {
        (Op::ActivateKey { .. }, Answer::Key(k)) => policy::after_switch(st, k).await?,
        // Everything the key signed gets the active key's signature. After the commit: the
        // revocation never waits for it, and devices refuse the old key only once they hold the
        // next manifest.
        (Op::RevokeKey { .. }, Answer::Key(k)) => {
            crate::resign::after_key_change(st, &k.role).await;
        }
        (Op::AddRoot(_) | Op::ActivateRoot { .. } | Op::RetireRoot { .. }, _) => {
            ca_steps::after_root_change(st).await;
        }
        (Op::StopSignatures(_) | Op::TrustSignatures(_), _) => sides::after_change(st).await,
        (Op::BlockIntermediate { .. } | Op::UnblockIntermediate { .. }, _) => {
            blocks::after_change(st).await;
        }
        // Devices refuse it once they take the signed list that names it (contract §50.1).
        (Op::WithdrawIntermediate { .. }, Answer::Ca { ca, .. }) if ca.status == "revoked" => {
            crate::server_trust::publish_now(st).await;
            // Windows devices stop trusting the publishers of a revoked code-signing CA. The
            // revocation stands whatever happens here; `windows_update::round` brings a group
            // it fails for in line within a minute.
            if ca.role == "code_signing" || ca.blocked_at.is_some() {
                if let Err(e) = crate::agent_settings::sync_all(st, &actor()).await {
                    tracing::warn!("code-signing trust not published to the groups yet: {e}");
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn bad(e: impl std::fmt::Display) -> ApiError {
    ApiError::BadRequest(e.to_string())
}

/// The certificate alone: whatever else the text held (a pasted private key) is left out.
fn certificate_only(pem: &str) -> ApiResult<String> {
    let der = mdm_pki::pem_to_der(pem).map_err(bad)?;
    mdm_pki::inspect(&der).map_err(bad)?;
    Ok(mdm_pki::der_to_pem(&der))
}

/// `op` with every default written out, so a changed default can't change what was approved.
fn exact(op: Op, v: &Values) -> ApiResult<Op> {
    let alg = |a: Option<String>| Some(a.unwrap_or_else(|| PRIMARY_ALG.into()));
    Ok(match op {
        Op::GenerateKey(mut b) => {
            b.lifetime_days = b.lifetime_days.or(Some(match b.role {
                KeyRole::Policy => v.int("signing.policy_key_days"),
                _ => v.int("signing.command_key_days"),
            }));
            b.algorithm = alg(b.algorithm);
            Op::GenerateKey(b)
        }
        Op::AddTrustRoot(mut b) => {
            b.lifetime_days = b.lifetime_days.or(Some(3650));
            b.algorithm = alg(b.algorithm);
            Op::AddTrustRoot(b)
        }
        Op::AddReleaseKey(mut b) => {
            b.lifetime_days = b.lifetime_days.or(Some(1095));
            b.algorithm = alg(b.algorithm);
            Op::AddReleaseKey(b)
        }
        Op::AddRoot(b) => Op::AddRoot(RootIn {
            certificate_pem: certificate_only(&b.certificate_pem)?,
            cross_certificate_pem: b
                .cross_certificate_pem
                .filter(|p| !p.trim().is_empty())
                .map(|p| certificate_only(&p))
                .transpose()?,
        }),
        Op::CreateIntermediate(mut b) => {
            b.key_type = b
                .key_type
                .filter(|k| !k.is_empty())
                .or_else(|| Some(mdm_pki::KeyType::EcdsaP384.as_str().into()));
            Op::CreateIntermediate(b)
        }
        Op::AddIntermediateCertificate {
            id,
            certificate_pem,
        } => Op::AddIntermediateCertificate {
            id,
            certificate_pem: certificate_only(&certificate_pem)?,
        },
        op => op,
    })
}

/// `{operation, body}` as stored.
fn stored(op: &Op) -> ApiResult<Value> {
    serde_json::to_value(op).map_err(|e| ApiError::Internal(e.into()))
}

fn digest(op: &Value) -> ApiResult<String> {
    let bytes = mdm_core::canonical::to_canonical(op)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?;
    Ok(mdm_core::secrets::sha256_hex(&bytes))
}

fn manifest_of(env: &Envelope) -> ApiResult<KeyManifest> {
    parse_payload(&env.payload_bytes().map_err(bad)?).map_err(bad)
}

async fn latest_manifest(st: &AppState) -> ApiResult<Option<KeyManifest>> {
    let Some(m) = dbkeys::latest_manifest(&st.pool, st.tenant_id).await? else {
        return Ok(None);
    };
    let env: Envelope = serde_json::from_value(m.body).map_err(|e| ApiError::Internal(e.into()))?;
    manifest_of(&env).map(Some)
}

/// Whether `new` revokes something devices still accept and gives them nothing else to trust: it
/// names no key or root the manifest before didn't, none again that was out of use, none for
/// longer, and requires the same algorithms.
fn only_revokes(old: &KeyManifest, new: &KeyManifest) -> bool {
    let no_more = |was: KeyStatus, is: KeyStatus| !is.verifies() || was.verifies();
    let roots = new.trust_roots.iter().all(|r| {
        old.trust_roots.iter().any(|o| {
            o.kid == r.kid
                && o.alg == r.alg
                && o.public_key == r.public_key
                && no_more(o.status, r.status)
        })
    });
    let keys = new.keys.iter().all(|k| {
        old.keys.iter().any(|o| {
            o.kid == k.kid
                && o.role == k.role
                && o.alg == k.alg
                && o.public_key == k.public_key
                && k.valid_from >= o.valid_from
                && k.valid_until <= o.valid_until
                && no_more(o.status, k.status)
        })
    });
    let same = |a: &[String], b: &[String]| a.iter().all(|x| b.contains(x));
    roots
        && keys
        && new.revoked.iter().any(|k| !old.revoked.contains(k))
        && same(&old.revoked, &new.revoked)
        && same(&old.require_algs, &new.require_algs)
        && same(&new.require_algs, &old.require_algs)
}

/// Whether one admin does this at once although two are the rule: revoking what leaked, and the
/// key manifest that tells devices so. Waiting would leave a leaked key usable, and none of it
/// makes a device trust anything two admins didn't let in before.
async fn alone(st: &AppState, op: &Op) -> ApiResult<bool> {
    Ok(match op {
        Op::RevokeKey { .. } => true,
        Op::RetireRoot { step, .. } => step.compromised,
        Op::WithdrawIntermediate { withdraw, .. } => withdraw.compromised,
        // Of a CA that is revoked already; allowing it again needs both admins.
        Op::BlockIntermediate { .. } => true,
        Op::PublishManifest(b) => match latest_manifest(st).await? {
            Some(old) => only_revokes(&old, &manifest_of(&b.envelope)?),
            None => false,
        },
        _ => false,
    })
}

// ---- in words ----

struct Seen {
    target: String,
    /// The keys or CAs the operation depends on, as they are now.
    state: Value,
    summary: Value,
}

#[derive(Default)]
struct Words(Vec<Value>);

impl Words {
    fn add(&mut self, name: &str, value: impl Into<Value>) {
        self.0.push(json!({"name": name, "value": value.into()}));
    }
    /// Leaves an empty list out.
    fn list(&mut self, name: &str, value: Vec<String>) {
        if !value.is_empty() {
            self.add(name, value);
        }
    }
}

/// SHA-256 of a public key's bytes, as `keytool` prints it.
fn fingerprint(public_key: &str) -> String {
    mdm_core::envelope::unb64(public_key)
        .map(|b| mdm_core::secrets::sha256_hex(&b))
        .unwrap_or_default()
}

fn keys_state<'a>(keys: impl Iterator<Item = &'a dbkeys::SigningKey>) -> Map<String, Value> {
    keys.map(|k| (k.kid.clone(), json!(k.status))).collect()
}

/// What `op` does, to what, and the state it depends on.
async fn describe(st: &AppState, op: &Op) -> ApiResult<Seen> {
    match op {
        Op::GenerateKey(_)
        | Op::AddTrustRoot(_)
        | Op::AddReleaseKey(_)
        | Op::AddPublisherKeys(_)
        | Op::ActivateKey { .. }
        | Op::RetireKey { .. }
        | Op::RevokeKey { .. }
        | Op::PublishManifest(_) => describe_key(st, op).await,
        _ => describe_ca(st, op).await,
    }
}

async fn describe_key(st: &AppState, op: &Op) -> ApiResult<Seen> {
    let all = dbkeys::list(&st.pool, st.tenant_id).await?;
    let mut w = Words::default();
    let of = |role: &str, alg: &str| json!({"keys": keys_state(all.iter().filter(|k| k.role == role && k.algorithm == alg))});
    let find = |kid: &str| all.iter().find(|k| k.kid == kid).ok_or(ApiError::NotFound);
    let algorithm = |a: &Option<String>| a.clone().unwrap_or_else(|| PRIMARY_ALG.into());
    let (target, state) = match op {
        Op::GenerateKey(b) => {
            let alg = algorithm(&b.algorithm);
            w.add("role", b.role.as_str());
            w.add("algorithm", alg.clone());
            w.add("lifetime_days", json!(b.lifetime_days));
            (
                format!("signing_key:{}", b.role.as_str()),
                of(b.role.as_str(), &alg),
            )
        }
        Op::AddTrustRoot(b) => {
            let alg = algorithm(&b.algorithm);
            let sha = fingerprint(&b.public_key);
            w.add("algorithm", alg.clone());
            w.add("fingerprint", sha.clone());
            w.add("lifetime_days", json!(b.lifetime_days));
            (format!("trust_root:{sha}"), of("trust_root", &alg))
        }
        Op::AddReleaseKey(b) => {
            let alg = algorithm(&b.algorithm);
            w.add("kid", b.kid.clone());
            w.add("algorithm", alg.clone());
            w.add("fingerprint", fingerprint(&b.public_key));
            w.add("lifetime_days", json!(b.lifetime_days));
            (format!("signing_key:{}", b.kid), of("release", &alg))
        }
        Op::AddPublisherKeys(b) => {
            let shas: Vec<String> = b.keys.iter().map(|k| fingerprint(&k.public_key)).collect();
            w.add("role", KeyRole::Publisher.as_str());
            w.list("kid", b.keys.iter().map(|k| k.name.clone()).collect());
            w.list("fingerprint", shas.clone());
            w.add("lifetime_days", json!(b.lifetime_days));
            (
                format!("publisher_key:{}", shas.join(",")),
                of(KeyRole::Publisher.as_str(), PRIMARY_ALG),
            )
        }
        Op::ActivateKey { kid } | Op::RetireKey { kid } | Op::RevokeKey { kid, .. } => {
            let k = find(kid)?;
            w.add("kid", kid.clone());
            w.add("role", k.role.clone());
            w.add("algorithm", k.algorithm.clone());
            w.add("status", k.status.clone());
            if matches!(op, Op::ActivateKey { .. }) {
                let now = all.iter().find(|o| {
                    o.role == k.role && o.algorithm == k.algorithm && o.status == "active"
                });
                if let Some(o) = now {
                    w.add("replaces", o.kid.clone());
                }
            }
            if let Op::RevokeKey { revoke, .. } = op {
                w.add("reason", revoke.reason.clone());
                if let Some(r) = &revoke.replacement_kid {
                    w.add("replacement", r.clone());
                }
            }
            (format!("signing_key:{kid}"), of(&k.role, &k.algorithm))
        }
        Op::PublishManifest(b) => {
            let new = manifest_of(&b.envelope)?;
            let old = latest_manifest(st).await?;
            let listed = |m: &KeyManifest| -> Vec<(String, KeyStatus)> {
                m.trust_roots
                    .iter()
                    .map(|r| (r.kid.clone(), r.status))
                    .chain(m.keys.iter().map(|k| (k.kid.clone(), k.status)))
                    .collect()
            };
            let before = old.as_ref().map(listed).unwrap_or_default();
            let now = listed(&new);
            let was = |kid: &str| before.iter().find(|(k, _)| k == kid).map(|(_, s)| *s);
            w.add("version", new.version);
            w.add("signed_by", b.envelope.kid.clone());
            w.list(
                "added",
                now.iter()
                    .filter(|(k, _)| was(k).is_none())
                    .map(|(k, s)| format!("{k} ({})", s.as_str()))
                    .collect(),
            );
            w.list(
                "changed",
                now.iter()
                    .filter_map(|(k, s)| {
                        let old = was(k).filter(|o| o != s)?;
                        Some(format!("{k} ({} → {})", old.as_str(), s.as_str()))
                    })
                    .collect(),
            );
            w.list(
                "removed",
                before
                    .iter()
                    .filter(|(k, _)| !now.iter().any(|(n, _)| n == k))
                    .map(|(k, _)| k.clone())
                    .collect(),
            );
            let revoked_before = old.as_ref().map(|m| m.revoked.clone()).unwrap_or_default();
            w.list(
                "revoked",
                new.revoked
                    .iter()
                    .filter(|k| !revoked_before.contains(k))
                    .cloned()
                    .collect(),
            );
            w.list("required_algorithms", new.require_algs.clone());
            (
                format!("key_manifest:{}", new.version),
                json!({
                    "keys": keys_state(all.iter()),
                    "manifest": old.map(|m| m.version),
                }),
            )
        }
        _ => return mixed_up(),
    };
    Ok(Seen {
        target,
        state,
        summary: Value::Array(w.0),
    })
}

async fn describe_ca(st: &AppState, op: &Op) -> ApiResult<Seen> {
    let cas = pki::list(&st.pool, st.tenant_id).await?;
    let mut w = Words::default();
    let of = |family: &str, roles: &[&str]| {
        let m: Map<String, Value> = cas
            .iter()
            .filter(|c| c.key_family == family && roles.contains(&c.role.as_str()))
            .map(|c| (c.id.to_string(), json!([c.status, c.cert_sha256])))
            .collect();
        json!({ "authorities": m })
    };
    let find = |id: &Uuid| cas.iter().find(|c| c.id == *id).ok_or(ApiError::NotFound);
    let (target, state) = match op {
        Op::AddRoot(b) => {
            let der = mdm_pki::pem_to_der(&b.certificate_pem).map_err(bad)?;
            let info = mdm_pki::inspect(&der).map_err(bad)?;
            let family = mdm_pki::family_of(&der).map_err(bad)?;
            let sha = mdm_pki::sha256_hex(&der);
            w.add("subject", info.subject);
            w.add("sha256", sha.clone());
            w.add("key_family", family.as_str());
            w.add("valid_until", json!(info.not_after));
            w.add("cross_signed", b.cross_certificate_pem.is_some());
            (format!("ca:{sha}"), of(family.as_str(), &["root"]))
        }
        Op::ActivateRoot { id, step } | Op::RetireRoot { id, step } => {
            let c = find(id)?;
            w.add("sha256", json!(c.cert_sha256));
            w.add("key_family", c.key_family.clone());
            w.add("status", c.status.clone());
            if matches!(op, Op::ActivateRoot { .. }) {
                let now = cas.iter().rfind(|o| {
                    o.role == "root" && o.key_family == c.key_family && o.status == "active"
                });
                if let Some(o) = now.filter(|o| o.id != c.id) {
                    w.add("replaces", json!(o.cert_sha256));
                }
            }
            if step.compromised {
                w.add("compromised", true);
            }
            if let Some(n) = step.confirm_missing {
                w.add("devices_left_behind", n);
            }
            (format!("ca:{id}"), of(&c.key_family, &["root"]))
        }
        Op::CreateIntermediate(b) => {
            let (role, key_type) = ca_steps::check_intermediate(st, b)?;
            w.add("role", role.as_str());
            w.add("key_type", key_type.as_str());
            (
                format!("ca:{}", role.as_str()),
                of(key_type.family().as_str(), &[role.as_str()]),
            )
        }
        Op::AddIntermediateCertificate {
            id,
            certificate_pem,
        } => {
            let c = find(id)?;
            let der = mdm_pki::pem_to_der(certificate_pem).map_err(bad)?;
            let info = mdm_pki::inspect(&der).map_err(bad)?;
            w.add("role", c.role.clone());
            w.add("sha256", mdm_pki::sha256_hex(&der));
            w.add("subject", info.subject);
            w.add("issuer", info.issuer);
            w.add("valid_until", json!(info.not_after));
            (
                format!("ca:{id}"),
                of(&c.key_family, &["root", c.role.as_str()]),
            )
        }
        Op::WithdrawIntermediate { id, withdraw } => {
            let c = find(id)?;
            w.add("role", c.role.clone());
            w.add("sha256", json!(c.cert_sha256));
            w.add("key_family", c.key_family.clone());
            w.add("status", c.status.clone());
            if withdraw.compromised {
                w.add("compromised", true);
            }
            if let Some(n) = withdraw.confirm_devices {
                w.add("devices_left_behind", n);
            }
            if withdraw.block {
                w.add("block", true);
            }
            if let Some(n) = withdraw.confirm_files {
                w.add("files_left_behind", n);
            }
            (format!("ca:{id}"), of(&c.key_family, &[c.role.as_str()]))
        }
        Op::BlockIntermediate { id, .. } | Op::UnblockIntermediate { id } => {
            let c = find(id)?;
            w.add("role", c.role.clone());
            w.add("sha256", json!(c.cert_sha256));
            w.add("key_family", c.key_family.clone());
            w.add("status", c.status.clone());
            if let Op::BlockIntermediate {
                block: BlockIn {
                    confirm_files: Some(n),
                },
                ..
            } = op
            {
                w.add("files_left_behind", *n);
            }
            let mut state = of(&c.key_family, &[c.role.as_str()]);
            state["blocked_at"] = json!(c.blocked_at);
            (format!("ca:{id}"), state)
        }
        Op::StopSignatures(StopIn { key_family, .. })
        | Op::TrustSignatures(TrustIn { key_family }) => {
            let stopped = mdm_db::codesign::stopped(&st.pool, st.tenant_id).await?;
            w.add("signatures", key_family.clone());
            if let Op::StopSignatures(StopIn {
                confirm_files: Some(n),
                ..
            }) = op
            {
                w.add("files_left_behind", *n);
            }
            let mut state = json!({ "stopped": stopped.map(|s| s.key_family) });
            for f in ["ecdsa", "rsa"] {
                state[f] = of(f, &["code_signing"]);
            }
            (format!("code_signing:{key_family}"), state)
        }
        _ => return mixed_up(),
    };
    Ok(Seen {
        target,
        state,
        summary: Value::Array(w.0),
    })
}

// ---- the gate ----

fn subject() -> Option<String> {
    PRINCIPAL.try_with(|p| p.subject.clone()).ok().flatten()
}

/// Whether operations are held. Never before the first key manifest: a new installation's key
/// ceremony is one person's work, even when the setting came with an imported file.
async fn held(st: &AppState, v: &Values) -> ApiResult<bool> {
    if !v.bool(TWO_ADMIN) {
        return Ok(false);
    }
    let mut conn = st.pool.acquire().await?;
    Ok(dbkeys::latest_manifest_version(&mut conn, st.tenant_id)
        .await?
        .is_some())
}

/// Do an operation, or with `keys.two_admin` on store it for a second admin.
pub async fn gate(st: &AppState, op: Op) -> ApiResult<Outcome> {
    // Read from the database, not the cache: a setting turned on a moment ago counts.
    let v = reg::load(&st.pool, st.tenant_id).await?;
    if !held(st, &v).await? {
        let mut tx = st.pool.begin().await?;
        let Some(answer) = Box::pin(perform(st, &mut tx, &op, &Run::Now)).await? else {
            return mixed_up();
        };
        tx.commit().await?;
        Box::pin(after(st, &op, &answer)).await?;
        return Ok(Outcome::Done(answer));
    }
    let op = exact(op, &v)?;
    let what = stored(&op)?;
    let digest = digest(&what)?;
    if alone(st, &op).await? {
        return emergency(st, &op, &what, &digest).await;
    }

    // A request names a person, so that its approver can be known to be another one.
    break_glass::normal_account(st).await?;
    let me = Asker {
        actor: actor(),
        subject: subject(),
    };
    if db::approvers(&st.pool, st.tenant_id, me.subject.as_deref()).await? == 0 {
        return Err(ApiError::Conflict(
            "no other Owner can approve this: add a second Owner account, or turn off \
             \"Two-admin approval of key operations\" under Settings, which you can do alone \
             while you are the only Owner"
                .into(),
        ));
    }
    let seen = describe(st, &op).await?;
    let mut tx = st.pool.begin().await?;
    if let Some(r) = db::waiting(&mut tx, st.tenant_id, &digest).await? {
        return Ok(Outcome::Waiting(Box::new(r)));
    }
    // What can't be done now is refused now, not after somebody approved it.
    Box::pin(perform(st, &mut tx, &op, &Run::Try)).await?;
    tx.rollback().await?;

    let hours = v.int("keys.request_hours");
    let mut tx = st.pool.begin().await?;
    let created = db::create(
        &mut tx,
        st.tenant_id,
        &row(&what, &digest, &seen, &me, hours, false)?,
    )
    .await?;
    let Some(r) = created else {
        // Asked for by someone else in the same moment.
        let r = db::waiting(&mut tx, st.tenant_id, &digest).await?;
        return r.map(|r| Outcome::Waiting(Box::new(r))).ok_or_else(|| {
            ApiError::Conflict("this operation was just decided: look again".into())
        });
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &me.actor,
        "key_request.create",
        &format!("key_request:{}", r.id),
        json!({"operation": r.operation, "target": r.target, "digest": r.digest}),
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::Waiting(Box::new(r)))
}

/// The person asking, for a request's row.
struct Asker {
    actor: String,
    subject: Option<String>,
}

/// The row of an operation; `what` is `{operation, body}`.
fn row<'a>(
    what: &'a Value,
    digest: &'a str,
    seen: &'a Seen,
    me: &'a Asker,
    hours: i64,
    emergency: bool,
) -> ApiResult<NewKeyRequest<'a>> {
    let (Some(operation), Some(body)) = (what["operation"].as_str(), what.get("body")) else {
        return mixed_up();
    };
    Ok(NewKeyRequest {
        operation,
        target: &seen.target,
        body,
        digest,
        state: &seen.state,
        summary: &seen.summary,
        requested_by: &me.actor,
        requested_subject: me.subject.as_deref(),
        expires_at: Utc::now() + Duration::hours(hours),
        emergency,
    })
}

/// Done at once by one admin, with a row that says so.
async fn emergency(st: &AppState, op: &Op, what: &Value, digest: &str) -> ApiResult<Outcome> {
    let me = Asker {
        actor: actor(),
        subject: subject(),
    };
    let seen = describe(st, op).await?;
    let mut tx = st.pool.begin().await?;
    let Some(answer) = Box::pin(perform(st, &mut tx, op, &Run::Alone)).await? else {
        return mixed_up();
    };
    let r = db::create(
        &mut tx,
        st.tenant_id,
        &row(what, digest, &seen, &me, 0, true)?,
    )
    .await?
    .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("no row for a key emergency")))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me.actor,
        "key_request.emergency",
        &format!("key_request:{}", r.id),
        json!({"operation": r.operation, "target": r.target, "digest": r.digest,
            "without_second_admin": true}),
    )
    .await?;
    tx.commit().await?;
    Box::pin(after(st, op, &answer)).await?;
    Ok(Outcome::Done(answer))
}

#[derive(Deserialize)]
pub struct RequestsQuery {
    #[serde(default)]
    open: bool,
    limit: Option<i64>,
}

/// Operations on keys and certificate authorities that wait for a second admin (`open=true`), or
/// all of them, newest first, with those one admin did alone in an emergency.
pub async fn requests(
    State(st): State<AppState>,
    Query(q): Query<RequestsQuery>,
) -> ApiResult<Json<Items<KeyRequest>>> {
    let items = db::list(&st.pool, st.tenant_id, q.open, page_limit(q.limit)).await?;
    Ok(Json(Items { items }))
}

/// The request, locked, if it still waits.
async fn open_request(conn: &mut PgConnection, st: &AppState, id: Uuid) -> ApiResult<KeyRequest> {
    let r = db::for_update(conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if r.status != "pending" {
        return Err(ApiError::Conflict(format!("the request is {}", r.status)));
    }
    Ok(r)
}

/// Whether the caller asked for it: the same account, or the same name in the audit log (one
/// person's local account and single sign-on are often called alike).
fn is_mine(r: &KeyRequest) -> bool {
    let me = subject();
    r.requested_by == actor() || (me.is_some() && me == r.requested_subject)
}

#[derive(Deserialize)]
pub struct Approval {
    /// The request's `digest` as the approver saw it.
    digest: String,
}

/// Approve a key operation another admin asked for: it is done now, exactly as stored, or, when it
/// can't be done any more, the request is closed and nothing changes.
pub async fn approve(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<Approval>,
) -> ApiResult<Json<KeyRequest>> {
    // A person with their own, normal account: a token could be the requester's.
    break_glass::normal_account(&st).await?;
    let mut tx = st.pool.begin().await?;
    let r = open_request(&mut tx, &st, id).await?;
    if is_mine(&r) {
        return Err(ApiError::Forbidden {
            code: "second_admin_required",
            message: "a different Owner must approve what you asked for",
        });
    }
    if b.digest != r.digest {
        return Err(ApiError::Conflict(
            "this is not the request you looked at: reload and look again".into(),
        ));
    }
    let what = json!({"operation": r.operation, "body": r.body});
    if digest(&what)? != r.digest {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "key request {id}: what is stored doesn't match its digest"
        )));
    }
    let op: Op = serde_json::from_value(what).map_err(|e| ApiError::Internal(e.into()))?;
    let run = Run::Approved {
        request: id,
        requested_by: r.requested_by.clone(),
    };
    let done = match describe(&st, &op).await {
        Ok(now) if now.state != r.state => {
            drop(tx);
            let why = "the keys or authorities it depends on changed since it was asked for";
            close(&st, &r, "stale", why).await?;
            return Err(ApiError::Conflict(format!(
                "{why}; the request is closed, ask again"
            )));
        }
        Ok(_) => Box::pin(perform(&st, &mut tx, &op, &run)).await,
        Err(e) => Err(e),
    };
    let answer = match done {
        Ok(Some(a)) => a,
        Ok(None) => return mixed_up(),
        // Refused by the same checks as without the setting: it can't be approved later either.
        Err(
            e @ (ApiError::BadRequest(_)
            | ApiError::Conflict(_)
            | ApiError::NotFound
            | ApiError::Forbidden { .. }),
        ) => {
            drop(tx);
            close(&st, &r, "failed", &e.to_string()).await?;
            return Err(ApiError::Conflict(format!(
                "it can't be done: {e}; the request is closed"
            )));
        }
        // The server's own trouble: the request stays open.
        Err(e) => return Err(e),
    };
    let me = actor();
    db::decide(&mut tx, st.tenant_id, id, "done", &me, None).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "key_request.approve",
        &format!("key_request:{id}"),
        json!({"operation": r.operation, "target": r.target, "digest": r.digest,
            "requested_by": r.requested_by}),
    )
    .await?;
    let r = db::for_update(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Box::pin(after(&st, &op, &answer)).await?;
    Ok(Json(r))
}

/// Close a request that can't be done, in its own transaction.
async fn close(st: &AppState, r: &KeyRequest, status: &str, why: &str) -> ApiResult<()> {
    let me = actor();
    let mut tx = st.pool.begin().await?;
    if db::decide(&mut tx, st.tenant_id, r.id, status, &me, Some(why)).await? {
        audit::append(
            &mut tx,
            st.tenant_id,
            &me,
            &format!("key_request.{status}"),
            &format!("key_request:{}", r.id),
            json!({"operation": r.operation, "target": r.target, "reason": why,
                "requested_by": r.requested_by}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Deny a key operation another admin asked for, or withdraw one's own.
pub async fn deny(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let r = open_request(&mut tx, &st, id).await?;
    let status = if is_mine(&r) { "withdrawn" } else { "denied" };
    db::decide(&mut tx, st.tenant_id, id, status, &me, None).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        &format!("key_request.{status}"),
        &format!("key_request:{id}"),
        json!({"operation": r.operation, "target": r.target, "requested_by": r.requested_by}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- turning the setting on and off ----

/// What a settings change does to `keys.two_admin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Switch {
    Unchanged,
    On,
    /// Off by the only Owner there is: nobody could approve it.
    OffAlone,
    /// Off: another Owner must approve that, whatever `settings.two_admin` says.
    Off,
}

/// Why the setting can't be turned on now: it must never hold the first key ceremony, nor leave an
/// organization with requests nobody can approve.
pub async fn cannot_turn_on(st: &AppState) -> ApiResult<Option<&'static str>> {
    if !key_setup::state(st).await?.complete {
        return Ok(Some(
            "finish key setup first (Settings, Key setup): the first keys are made by one person",
        ));
    }
    if db::approvers(&st.pool, st.tenant_id, None).await? < 2 {
        return Ok(Some(
            "add a second Owner account first: one Owner asks and another one approves",
        ));
    }
    Ok(None)
}

/// Checked for every settings change, when it is asked for and when it is approved.
pub async fn switching(
    st: &AppState,
    current: &Values,
    plan: &[(&'static Def, Change)],
) -> ApiResult<Switch> {
    let was = current.bool(TWO_ADMIN);
    let will = match plan.iter().find(|(d, _)| d.key == TWO_ADMIN) {
        Some((_, Change::Value(v))) => v.as_bool().unwrap_or(false),
        Some(_) => false,
        None => was,
    };
    if will == was {
        return Ok(Switch::Unchanged);
    }
    if will {
        return match cannot_turn_on(st).await? {
            Some(why) => Err(ApiError::Conflict(why.into())),
            None => Ok(Switch::On),
        };
    }
    if db::approvers(&st.pool, st.tenant_id, subject().as_deref()).await? == 0 {
        return Ok(Switch::OffAlone);
    }
    // Neither the asker nor the approver may be a token or the emergency account, which one of
    // the two could hold beside their own.
    break_glass::normal_account(st).await?;
    Ok(Switch::Off)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::envelope::{ManifestKey, RootKey};

    fn manifest() -> KeyManifest {
        let now = Utc::now();
        let key = |kid: &str, status| ManifestKey {
            kid: kid.into(),
            role: KeyRole::Policy,
            alg: PRIMARY_ALG.into(),
            public_key: format!("{kid}-public"),
            status,
            valid_from: now,
            valid_until: now + Duration::days(100),
        };
        KeyManifest {
            format: "key_manifest@1".into(),
            tenant_id: Uuid::nil(),
            version: 3,
            issued_at: now,
            trust_roots: vec![RootKey {
                kid: "root-1".into(),
                alg: PRIMARY_ALG.into(),
                public_key: "root-public".into(),
                status: KeyStatus::Active,
            }],
            keys: vec![
                key("policy-1", KeyStatus::Active),
                key("policy-2", KeyStatus::Next),
            ],
            revoked: vec!["policy-0".into()],
            require_algs: vec![],
        }
    }

    /// The emergency manifest: `policy-1` leaked, the announced `policy-2` takes over.
    fn revoking(old: &KeyManifest) -> KeyManifest {
        let mut m = old.clone();
        m.version = 4;
        m.keys.remove(0);
        m.keys[0].status = KeyStatus::Active;
        m.revoked.push("policy-1".into());
        m
    }

    #[test]
    fn a_manifest_that_only_revokes_needs_no_second_admin() {
        let old = manifest();
        assert!(only_revokes(&old, &revoking(&old)));
        assert!(!only_revokes(&old, &old), "it revokes nothing");
        let refused: [fn(&mut KeyManifest); 8] = [
            |m| m.keys[0].kid = "policy-3".into(),
            |m| m.keys[0].public_key = "another".into(),
            |m| m.keys[0].role = KeyRole::Release,
            |m| m.keys[0].valid_until += Duration::days(1),
            |m| m.trust_roots[0].public_key = "another".into(),
            |m| m.revoked.retain(|k| k != "policy-0"),
            |m| m.require_algs = vec!["ml-dsa-65".into()],
            |m| {
                let mut extra = m.trust_roots[0].clone();
                extra.kid = "root-2".into();
                m.trust_roots.push(extra);
            },
        ];
        for (i, change) in refused.iter().enumerate() {
            let mut m = revoking(&old);
            change(&mut m);
            assert!(!only_revokes(&old, &m), "case {i}");
        }
        // A key that was out of use doesn't come back that way.
        let mut before = manifest();
        before.keys[1].status = KeyStatus::Retired;
        assert!(!only_revokes(&before, &revoking(&before)));
    }

    #[test]
    fn a_request_stores_the_certificate_and_nothing_pasted_with_it() {
        let (cert, key) = mdm_pki::new_root("Test Root", 5).unwrap();
        let pasted = format!(
            "{}{}",
            mdm_pki::der_to_pem(&cert),
            mdm_pki::key_to_pem(&key)
        );
        let clean = certificate_only(&pasted).unwrap();
        assert_eq!(clean, mdm_pki::der_to_pem(&cert));
        assert!(!clean.contains("PRIVATE"));
        assert!(certificate_only(&mdm_pki::key_to_pem(&key)).is_err());
    }

    #[test]
    fn what_is_stored_is_read_back_with_the_same_digest() {
        let op = Op::RevokeKey {
            kid: "policy-1".into(),
            revoke: Revoke {
                reason: "leaked".into(),
                replacement_kid: None,
            },
        };
        let what = stored(&op).unwrap();
        assert_eq!(what["operation"], "revoke_key");
        let again: Op = serde_json::from_value(what.clone()).unwrap();
        assert_eq!(
            digest(&what).unwrap(),
            digest(&stored(&again).unwrap()).unwrap()
        );
    }
}
