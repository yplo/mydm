// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Online signing and secrets at rest (PLAN.md, "Key inventory and rotation";
//! docs/contracts/v1.md §3-4).
//!
//! - [`Kek`]: versioned key-encryption keys. Every wrapped item names the
//!   `kid` of the KEK that sealed it, and several KEKs can be loaded at once,
//!   so the KEK rolls by adding a new one first and re-wrapping in the background.
//! - [`Signer`]: generates and holds the tenant's **online** keys (policy and
//!   command), and signs envelopes with the active key of the role that covers
//!   the payload type. It refuses to sign with a key the latest key manifest
//!   does not list, because devices could not verify it.
//! - Trust roots stay **offline** (`mdm-keytool`): the server only stores their
//!   public halves, drafts the next manifest and checks the signed manifest
//!   that comes back.
//!
//! Interim (phase 1 scaffold): this is a library used in-process by `mdm-api`
//! and `mdm-device`, and the KEK comes from the `MDM_KEK` environment variable.
//! It becomes the `mdm-signer` service behind its own Unix socket, database
//! role and peer-UID check, with the KEK unlocked from a TPM or passphrase by
//! `mdm-supervisor`, before any real deployment.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::SigningKey;
use mdm_core::envelope::{
    b64, unb64, Envelope, KeyManifest, ManifestKey, RootKey, TrustStore, VerifyError,
    KEY_MANIFEST_FORMAT,
};
use mdm_core::keys::{KeyRole, KeyStatus, PayloadType};
use mdm_db::keys as dbkeys;
use rand::RngCore;
use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    #[error("no active {0} key")]
    NoActiveKey(KeyRole),
    #[error("key {0} is not in the latest key manifest yet")]
    NotInManifest(String),
    #[error("no key material for {0}")]
    NoMaterial(String),
    #[error("KEK {0} is not loaded")]
    UnknownKek(String),
    #[error("secret could not be decrypted")]
    Decrypt,
    #[error("bad KEK configuration: {0}")]
    Config(String),
    #[error("payload type {0:?} has no online signing role")]
    NoRole(PayloadType),
    #[error("manifest rejected: {0}")]
    Manifest(#[from] VerifyError),
    #[error("manifest rejected: {0}")]
    ManifestRule(String),
    #[error(transparent)]
    Canonical(#[from] mdm_core::canonical::CanonicalError),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error("key {0} made a signature that doesn't verify with its public key")]
    SelfCheck(String),
}

/// Key-encryption keys, newest first. `MDM_KEK=kek-2:<base64url 32 bytes>,kek-1:<…>`.
#[derive(Clone)]
pub struct Kek {
    keys: Arc<Vec<(String, [u8; 32])>>,
}

impl std::fmt::Debug for Kek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kids: Vec<&str> = self.keys.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("Kek").field("kids", &kids).finish()
    }
}

impl Kek {
    pub fn parse(spec: &str) -> Result<Self, SignerError> {
        let mut keys = Vec::new();
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (kid, key) = part
                .split_once(':')
                .ok_or_else(|| SignerError::Config("expected <kid>:<base64url key>".into()))?;
            if kid.is_empty() || kid.contains('$') {
                return Err(SignerError::Config(format!("bad KEK kid `{kid}`")));
            }
            let key: [u8; 32] = unb64(key)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| SignerError::Config(format!("KEK {kid} must be 32 bytes")))?;
            keys.push((kid.to_string(), key));
        }
        if keys.is_empty() {
            return Err(SignerError::Config("no KEK given".into()));
        }
        Ok(Kek {
            keys: Arc::new(keys),
        })
    }

    /// A random KEK spec for tests and first-time setup.
    pub fn generate_spec(kid: &str) -> String {
        let mut k = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut k);
        format!("{kid}:{}", b64(&k))
    }

    /// Key IDs of every KEK held, newest first (never the keys).
    pub fn kids(&self) -> Vec<&str> {
        self.keys.iter().map(|(k, _)| k.as_str()).collect()
    }

    pub fn current_kid(&self) -> &str {
        &self.keys[0].0
    }

    fn key(&self, kid: &str) -> Result<&[u8; 32], SignerError> {
        self.keys
            .iter()
            .find(|(k, _)| k == kid)
            .map(|(_, v)| v)
            .ok_or_else(|| SignerError::UnknownKek(kid.into()))
    }

    /// Encrypt under the current KEK. `aad` binds the item to its owner and
    /// purpose. Returns `(kek_kid, base64url(nonce || ciphertext))`.
    pub fn wrap(&self, aad: &str, plaintext: &[u8]) -> (String, String) {
        let kid = self.current_kid().to_string();
        let cipher = XChaCha20Poly1305::new(self.keys[0].1.as_ref().into());
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .expect("encryption does not fail");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        (kid, b64(&out))
    }

    pub fn unwrap(&self, kek_kid: &str, aad: &str, wrapped: &str) -> Result<Vec<u8>, SignerError> {
        let bytes = unb64(wrapped).ok_or(SignerError::Decrypt)?;
        if bytes.len() < 24 + 16 {
            return Err(SignerError::Decrypt);
        }
        let cipher = XChaCha20Poly1305::new(self.key(kek_kid)?.as_ref().into());
        cipher
            .decrypt(
                XNonce::from_slice(&bytes[..24]),
                Payload {
                    msg: &bytes[24..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| SignerError::Decrypt)
    }

    /// Single-string form for a column: `<kek_kid>$<wrapped>`.
    pub fn seal(&self, aad: &str, plaintext: &[u8]) -> String {
        let (kid, w) = self.wrap(aad, plaintext);
        format!("{kid}${w}")
    }

    pub fn open(&self, aad: &str, sealed: &str) -> Result<Vec<u8>, SignerError> {
        let (kid, w) = sealed.split_once('$').ok_or(SignerError::Decrypt)?;
        self.unwrap(kid, aad, w)
    }

    /// Whether `sealed` was made by an older KEK and should be re-wrapped.
    pub fn needs_rewrap(&self, sealed: &str) -> bool {
        sealed
            .split_once('$')
            .is_some_and(|(kid, _)| kid != self.current_kid())
    }
}

/// Online role that signs a payload type.
pub fn online_role(t: PayloadType) -> Option<KeyRole> {
    [KeyRole::Policy, KeyRole::Command]
        .into_iter()
        .find(|r| r.covers(t))
}

fn material_aad(tenant_id: Uuid, kid: &str) -> String {
    format!("signing_key:{tenant_id}:{kid}")
}

#[derive(Clone, Debug)]
pub struct Signer {
    pub pool: PgPool,
    pub kek: Kek,
}

impl Signer {
    pub fn new(pool: PgPool, kek: Kek) -> Self {
        Signer { pool, kek }
    }

    /// Generate a new online key for `role` as `next` (announce it in the
    /// next manifest before it signs). Runs inside the caller's transaction.
    /// `alg`: `ed25519`, or `ml-dsa-65` for the post-quantum key of dual signing (§29; policy
    /// and command roles only). Vault keys are always X25519.
    pub async fn generate(
        &self,
        conn: &mut PgConnection,
        tenant_id: Uuid,
        role: KeyRole,
        alg: &str,
        valid_from: DateTime<Utc>,
        lifetime: Duration,
    ) -> Result<dbkeys::SigningKey, SignerError> {
        if !matches!(role, KeyRole::Policy | KeyRole::Command | KeyRole::Vault) {
            return Err(SignerError::ManifestRule(format!(
                "{role} keys are offline; use mdm-keytool"
            )));
        }
        let pq = alg == mdm_core::pq::ALG;
        if !(pq || alg == mdm_core::envelope::PRIMARY_ALG) || (pq && role == KeyRole::Vault) {
            return Err(SignerError::ManifestRule(format!(
                "a {role} key can't use the algorithm `{alg}`"
            )));
        }
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let pk = if role == KeyRole::Vault {
            // X25519: the private half opens escrowed passwords; it never signs.
            b64(&mdm_core::vault::public_key_of(&seed))
        } else if pq {
            // ML-DSA-65 from its 32-byte FIPS 204 seed, wrapped like an Ed25519 seed.
            b64(&mdm_core::pq::MlDsaKey::from_seed(&seed).public_key())
        } else {
            b64(SigningKey::from_bytes(&seed).verifying_key().as_bytes())
        };
        let row = dbkeys::add_next(
            conn,
            tenant_id,
            &dbkeys::NewSigningKey {
                role,
                algorithm: if pq {
                    mdm_core::pq::ALG
                } else {
                    mdm_core::envelope::PRIMARY_ALG
                },
                public_key: &pk,
                key_ref: Some("db:signing_key_material"),
                valid_from,
                valid_until: valid_from + lifetime,
            },
        )
        .await?;
        let (kek_kid, wrapped) = self.kek.wrap(&material_aad(tenant_id, &row.kid), &seed);
        dbkeys::store_material(conn, tenant_id, &row.kid, &kek_kid, &wrapped).await?;
        if role == KeyRole::Vault {
            dbkeys::set_algorithm(conn, tenant_id, &row.kid, mdm_core::vault::VAULT_ALG).await?;
            return Ok(dbkeys::SigningKey {
                algorithm: mdm_core::vault::VAULT_ALG.into(),
                ..row
            });
        }
        Ok(row)
    }

    /// The latest manifest's key set, for checking a key is announced.
    async fn latest_manifest(&self, tenant_id: Uuid) -> Result<Option<KeyManifest>, SignerError> {
        let Some(m) = dbkeys::latest_manifest(&self.pool, tenant_id).await? else {
            return Ok(None);
        };
        let env: Envelope =
            serde_json::from_value(m.body).map_err(|e| SignerError::ManifestRule(e.to_string()))?;
        Ok(Some(mdm_core::envelope::parse_payload(
            &env.payload_bytes()?,
        )?))
    }

    /// Sign `payload` (canonicalised) with the active key of the online role
    /// that covers `payload_type`.
    pub async fn sign<T: Serialize>(
        &self,
        tenant_id: Uuid,
        payload_type: PayloadType,
        payload: &T,
    ) -> Result<Envelope, SignerError> {
        let role = online_role(payload_type).ok_or(SignerError::NoRole(payload_type))?;
        let key = dbkeys::active(&self.pool, tenant_id, role)
            .await?
            .ok_or(SignerError::NoActiveKey(role))?;
        let listed = self.latest_manifest(tenant_id).await?.is_some_and(|m| {
            m.keys.iter().any(|k| k.kid == key.kid) && !m.revoked.contains(&key.kid)
        });
        if !listed {
            return Err(SignerError::NotInManifest(key.kid));
        }
        let (kek_kid, wrapped) = dbkeys::material(&self.pool, tenant_id, &key.kid)
            .await?
            .ok_or_else(|| SignerError::NoMaterial(key.kid.clone()))?;
        let seed: [u8; 32] = self
            .kek
            .unwrap(&kek_kid, &material_aad(tenant_id, &key.kid), &wrapped)?
            .try_into()
            .map_err(|_| SignerError::Decrypt)?;
        let sk = SigningKey::from_bytes(&seed);
        let mut env = Envelope::sign(payload_type, &key.kid, &sk, payload)?;
        // Dual signing (docs/contracts/v1.md §29): the role's active ML-DSA-65 key signs too.
        let pq = self.pq_key(tenant_id, role).await?;
        if let Some((pq_kid, pq_key, _)) = &pq {
            env.add_mldsa(pq_kid, pq_key)?;
        }
        // Both keys checked before anything leaves the signer: a wrapped seed that doesn't match
        // its registered public key would otherwise produce envelopes every device refuses.
        if env
            .verify_with(&mdm_core::envelope::verifying_key(&key.public_key)?)
            .is_err()
        {
            return Err(SignerError::SelfCheck(key.kid));
        }
        if let Some((pq_kid, _, pq_public)) = &pq {
            if !env.check_mldsa(pq_kid, pq_public) {
                return Err(SignerError::SelfCheck(pq_kid.clone()));
            }
        }
        Ok(env)
    }

    /// Sign a staging work bundle (docs/design/network-edge-and-staging-sites.md, "Remote
    /// staging: design (phase 2)") with the active **command** key, once a published manifest
    /// lists it: `input` is `mdm_bundle::signing_input` (domain-tagged, so the signature can
    /// never pass as an `envelope@1` one). Returns the key's `kid` and the Ed25519 signature;
    /// checked against the registered public key before it is returned.
    pub async fn sign_bundle(
        &self,
        tenant_id: Uuid,
        input: &[u8],
    ) -> Result<(String, [u8; 64]), SignerError> {
        if !input.starts_with(b"mdm_bundle@1\n") {
            return Err(SignerError::ManifestRule(
                "only domain-tagged bundle manifests are signed here".into(),
            ));
        }
        let role = KeyRole::Command;
        let key = dbkeys::active(&self.pool, tenant_id, role)
            .await?
            .ok_or(SignerError::NoActiveKey(role))?;
        let listed = self.latest_manifest(tenant_id).await?.is_some_and(|m| {
            m.keys.iter().any(|k| k.kid == key.kid) && !m.revoked.contains(&key.kid)
        });
        if !listed {
            return Err(SignerError::NotInManifest(key.kid));
        }
        let (kek_kid, wrapped) = dbkeys::material(&self.pool, tenant_id, &key.kid)
            .await?
            .ok_or_else(|| SignerError::NoMaterial(key.kid.clone()))?;
        let seed: [u8; 32] = self
            .kek
            .unwrap(&kek_kid, &material_aad(tenant_id, &key.kid), &wrapped)?
            .try_into()
            .map_err(|_| SignerError::Decrypt)?;
        let sig = ed25519_dalek::Signer::sign(&SigningKey::from_bytes(&seed), input);
        let vk = mdm_core::envelope::verifying_key(&key.public_key)?;
        if ed25519_dalek::Verifier::verify(&vk, input, &sig).is_err() {
            return Err(SignerError::SelfCheck(key.kid));
        }
        Ok((key.kid, sig.to_bytes()))
    }

    /// The role's active ML-DSA-65 key (kid, key, public key), once a published manifest lists it.
    async fn pq_key(
        &self,
        tenant_id: Uuid,
        role: KeyRole,
    ) -> Result<Option<(String, mdm_core::pq::MlDsaKey, String)>, SignerError> {
        let Some(pq) = dbkeys::active_alg(&self.pool, tenant_id, role, mdm_core::pq::ALG).await?
        else {
            return Ok(None);
        };
        let manifest = self.latest_manifest(tenant_id).await?;
        if !manifest
            .is_some_and(|m| m.keys.iter().any(|k| k.kid == pq.kid) && !m.revoked.contains(&pq.kid))
        {
            return Ok(None);
        }
        let (kek_kid, wrapped) = dbkeys::material(&self.pool, tenant_id, &pq.kid)
            .await?
            .ok_or_else(|| SignerError::NoMaterial(pq.kid.clone()))?;
        let seed: [u8; 32] = self
            .kek
            .unwrap(&kek_kid, &material_aad(tenant_id, &pq.kid), &wrapped)?
            .try_into()
            .map_err(|_| SignerError::Decrypt)?;
        Ok(Some((
            pq.kid,
            mdm_core::pq::MlDsaKey::from_seed(&seed),
            pq.public_key,
        )))
    }

    /// Sign the stored envelopes of `role` again with its active ML-DSA-65 key (dual signing,
    /// §29), so devices that check both keys accept what was signed before the key existed:
    /// policy versions and group manifests (policy role), open commands (command role). The
    /// signatures go to `envelope_signatures` (the stored envelopes stay insert-only) and are
    /// attached when served. Returns how many were added.
    pub async fn backfill(&self, tenant_id: Uuid, role: KeyRole) -> Result<usize, SignerError> {
        let Some((kid, key, public)) = self.pq_key(tenant_id, role).await? else {
            return Ok(0);
        };
        let sql = match role {
            KeyRole::Policy => {
                "SELECT envelope FROM policy_versions WHERE tenant_id = $1
                 UNION ALL SELECT envelope FROM group_manifests WHERE tenant_id = $1
                 UNION ALL SELECT envelope FROM server_trust_versions WHERE tenant_id = $1"
            }
            KeyRole::Command => {
                "SELECT envelope FROM device_commands WHERE tenant_id = $1
                    AND status IN ('queued', 'pending') AND expires_at > now()"
            }
            _ => return Ok(0),
        };
        let rows: Vec<serde_json::Value> = sqlx::query_scalar(sql)
            .bind(tenant_id)
            .fetch_all(&self.pool)
            .await?;
        let mut added = 0;
        let mut conn = self.pool.acquire().await?;
        for v in rows {
            let Ok(mut env) = serde_json::from_value::<Envelope>(v) else {
                continue;
            };
            if !role.covers(env.payload_type) || env.sigs.iter().any(|x| x.kid == kid) {
                continue;
            }
            let sha = env.payload_sha256()?;
            env.sigs.clear();
            env.add_mldsa(&kid, &key)?;
            if !env.check_mldsa(&kid, &public) {
                return Err(SignerError::SelfCheck(kid));
            }
            let x = env.sigs.pop().expect("added above");
            if mdm_db::envelope_signatures::add(&mut conn, tenant_id, &env, &sha, &x).await? {
                added += 1;
            }
        }
        Ok(added)
    }
}

/// The private half of a vault key, for opening escrowed passwords (PLAN.md, "Credential vault").
/// Works for any status as long as the material exists, so versions sealed to a retiring or even
/// revoked key stay readable until they are re-sealed ([`reseal_vault`]).
pub async fn vault_secret(
    pool: &PgPool,
    kek: &Kek,
    tenant_id: Uuid,
    kid: &str,
) -> Result<[u8; 32], SignerError> {
    let key = dbkeys::get(pool, tenant_id, kid)
        .await?
        .filter(|k| k.role == KeyRole::Vault.as_str())
        .ok_or_else(|| SignerError::NoMaterial(kid.into()))?;
    let (kek_kid, wrapped) = dbkeys::material(pool, tenant_id, &key.kid)
        .await?
        .ok_or_else(|| SignerError::NoMaterial(kid.into()))?;
    kek.unwrap(&kek_kid, &material_aad(tenant_id, &key.kid), &wrapped)?
        .try_into()
        .map_err(|_| SignerError::Decrypt)
}

/// Re-seal every stored credential version from vault key `from` to the active vault key, in
/// batches, each version in its own small transaction (PLAN.md key inventory: "every stored version
/// is re-sealed in the background"). Returns how many were moved. Versions that fail to open are
/// left as they are and counted in the error log, never dropped.
pub async fn reseal_vault(
    pool: &PgPool,
    kek: &Kek,
    tenant_id: Uuid,
    from: &str,
) -> Result<usize, SignerError> {
    let to = dbkeys::active(pool, tenant_id, KeyRole::Vault)
        .await?
        .ok_or(SignerError::NoActiveKey(KeyRole::Vault))?;
    if to.kid == from {
        return Ok(0);
    }
    let to_pk: [u8; 32] = unb64(&to.public_key)
        .and_then(|b| b.try_into().ok())
        .ok_or(SignerError::Decrypt)?;
    let old = vault_secret(pool, kek, tenant_id, from).await?;
    let mut moved = 0;
    let mut skipped = std::collections::HashSet::new();
    loop {
        let batch = mdm_db::vault::sealed_with_kid(pool, tenant_id, from, 200).await?;
        let batch: Vec<_> = batch
            .into_iter()
            .filter(|(id, ..)| !skipped.contains(id))
            .collect();
        if batch.is_empty() {
            break;
        }
        for (id, device_id, account, sealed) in batch {
            let aad = mdm_core::vault::aad(tenant_id, device_id, &account);
            let opened = serde_json::from_value::<mdm_core::vault::Sealed>(sealed)
                .ok()
                .and_then(|s| mdm_core::vault::open(&old, &s, &aad).ok());
            let Some(plain) = opened else {
                tracing::error!(%id, kid = from, "vault version does not open; left as it is");
                skipped.insert(id);
                continue;
            };
            let resealed = mdm_core::vault::seal(&to.kid, &to_pk, &aad, &plain);
            let mut tx = pool.begin().await?;
            if mdm_db::vault::replace_sealed(
                &mut tx,
                id,
                from,
                &to.kid,
                &serde_json::to_value(&resealed).expect("serialises"),
            )
            .await?
            {
                moved += 1;
            }
            tx.commit().await?;
        }
    }
    Ok(moved)
}

/// The next key manifest to sign offline: every root and online key still
/// in play, and every revoked kid. Version = latest + 1.
/// `require_algs`: the algorithms every signed payload must carry besides Ed25519 (§29); `None`
/// keeps what the latest published manifest requires.
pub async fn draft_manifest(
    pool: &PgPool,
    tenant_id: Uuid,
    require_algs: Option<Vec<String>>,
) -> Result<KeyManifest, SignerError> {
    let held: Vec<String> = match dbkeys::latest_manifest(pool, tenant_id).await? {
        Some(prev) => {
            let env: Envelope = serde_json::from_value(prev.body)
                .map_err(|e| SignerError::ManifestRule(e.to_string()))?;
            mdm_core::envelope::parse_payload::<KeyManifest>(&env.payload_bytes()?)?.require_algs
        }
        None => vec![],
    };
    let require_algs = require_algs.unwrap_or(held);
    for a in &require_algs {
        if a != mdm_core::pq::ALG {
            return Err(SignerError::ManifestRule(format!(
                "`{a}` can't be required (known: {})",
                mdm_core::pq::ALG
            )));
        }
    }
    let all = dbkeys::list(pool, tenant_id).await?;
    let mut conn = pool.acquire().await?;
    let version = dbkeys::latest_manifest_version(&mut conn, tenant_id)
        .await?
        .unwrap_or(0)
        + 1;
    let status = |s: &str| s.parse::<KeyStatus>().unwrap_or(KeyStatus::Unknown);
    let mut trust_roots = Vec::new();
    let mut keys = Vec::new();
    let mut revoked = Vec::new();
    for k in all {
        let st = status(&k.status);
        if st == KeyStatus::Revoked {
            revoked.push(k.kid);
            continue;
        }
        if !st.verifies() {
            continue;
        }
        let role = k.role.parse::<KeyRole>().unwrap_or(KeyRole::Unknown);
        if role == KeyRole::TrustRoot {
            trust_roots.push(RootKey {
                kid: k.kid,
                alg: k.algorithm,
                public_key: k.public_key,
                status: st,
            });
        } else {
            keys.push(ManifestKey {
                kid: k.kid,
                role,
                alg: k.algorithm,
                public_key: k.public_key,
                status: st,
                valid_from: k.valid_from,
                valid_until: k.valid_until,
            });
        }
    }
    // Requiring ML-DSA before every signer has an active ML-DSA key would stop all signing (the
    // signer adds ML-DSA signatures only with active keys): an active trust root and an active
    // key of each online role (and of the release role, when it has keys) in this manifest.
    if require_algs.iter().any(|a| a == mdm_core::pq::ALG) {
        let pq = mdm_core::pq::ALG;
        if !trust_roots
            .iter()
            .any(|r| r.alg == pq && r.status == KeyStatus::Active)
        {
            return Err(SignerError::ManifestRule(
                "register and activate an ML-DSA-65 trust root before requiring ML-DSA".into(),
            ));
        }
        let mut roles = vec![KeyRole::Policy, KeyRole::Command];
        if keys.iter().any(|k| k.role == KeyRole::Release) {
            roles.push(KeyRole::Release);
        }
        for role in roles {
            if !keys
                .iter()
                .any(|k| k.role == role && k.alg == pq && k.status == KeyStatus::Active)
            {
                return Err(SignerError::ManifestRule(format!(
                    "activate an ML-DSA-65 {role} key before requiring ML-DSA"
                )));
            }
        }
    }
    Ok(KeyManifest {
        format: KEY_MANIFEST_FORMAT.into(),
        tenant_id,
        version,
        issued_at: Utc::now().with_nanosecond_zero(),
        trust_roots,
        keys,
        revoked,
        require_algs,
    })
}

trait NoNanos {
    fn with_nanosecond_zero(self) -> Self;
}
impl NoNanos for DateTime<Utc> {
    fn with_nanosecond_zero(self) -> Self {
        use chrono::Timelike;
        self.with_nanosecond(0).unwrap_or(self)
    }
}

/// Check a manifest signed offline and store it. It must be signed by a
/// root the devices already trust (one in the previous manifest, or for the
/// first manifest a registered root), be the next version and keep the
/// tenant. Returns the stored version.
pub async fn publish_manifest(
    conn: &mut PgConnection,
    pool: &PgPool,
    tenant_id: Uuid,
    env: &Envelope,
) -> Result<i64, SignerError> {
    let roots: Vec<RootKey> = match dbkeys::latest_manifest(pool, tenant_id).await? {
        Some(prev) => {
            let prev_env: Envelope = serde_json::from_value(prev.body)
                .map_err(|e| SignerError::ManifestRule(e.to_string()))?;
            let m: KeyManifest = mdm_core::envelope::parse_payload(&prev_env.payload_bytes()?)?;
            let mut store = TrustStore::new(tenant_id, m.trust_roots.clone());
            store.accept_manifest(&prev_env)?;
            store.roots
        }
        None => dbkeys::list(pool, tenant_id)
            .await?
            .into_iter()
            .filter(|k| {
                k.role == "trust_root" && k.status.parse::<KeyStatus>().is_ok_and(|s| s.verifies())
            })
            .map(|k| RootKey {
                kid: k.kid,
                alg: k.algorithm,
                public_key: k.public_key,
                status: KeyStatus::Active,
            })
            .collect(),
    };
    let mut store = TrustStore::new(tenant_id, roots);
    if let Some(prev) = dbkeys::latest_manifest(pool, tenant_id).await? {
        let prev_env: Envelope = serde_json::from_value(prev.body)
            .map_err(|e| SignerError::ManifestRule(e.to_string()))?;
        store.accept_manifest(&prev_env)?;
    }
    store.accept_manifest(env)?;
    let m = store.manifest.clone().expect("accepted");
    if m.keys.iter().any(|k| k.role == KeyRole::TrustRoot) {
        return Err(SignerError::ManifestRule(
            "trust roots belong in trust_roots, not keys".into(),
        ));
    }
    let body = serde_json::to_value(env).expect("envelope serialises");
    let stored = dbkeys::publish_manifest(
        conn,
        tenant_id,
        m.version,
        KEY_MANIFEST_FORMAT,
        &body,
        &env.kid,
        &env.sig,
    )
    .await?;
    if !stored {
        return Err(SignerError::ManifestRule(
            "a newer manifest was published meanwhile".into(),
        ));
    }
    Ok(m.version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kek_roundtrip_and_roll() {
        let old = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
        let sealed = old.seal("offline_secret:dev1", b"secret");
        assert_eq!(old.open("offline_secret:dev1", &sealed).unwrap(), b"secret");
        // Wrong owner (AAD) fails.
        assert!(old.open("offline_secret:dev2", &sealed).is_err());
        // Roll: new KEK first, old still loaded, old items still open and are flagged.
        let old_spec = format!("kek-1:{}", b64(&old.keys[0].1));
        let both = Kek::parse(&format!("{},{old_spec}", Kek::generate_spec("kek-2"))).unwrap();
        assert_eq!(both.current_kid(), "kek-2");
        assert_eq!(
            both.open("offline_secret:dev1", &sealed).unwrap(),
            b"secret"
        );
        assert!(both.needs_rewrap(&sealed));
        assert!(!both.needs_rewrap(&both.seal("x", b"y")));
        // Old KEK dropped: item can no longer be opened.
        let new_only = Kek::parse(&Kek::generate_spec("kek-2")).unwrap();
        assert!(matches!(
            new_only.open("offline_secret:dev1", &sealed),
            Err(SignerError::UnknownKek(_))
        ));
    }

    #[test]
    fn kek_config_errors() {
        assert!(Kek::parse("").is_err());
        assert!(Kek::parse("nokey").is_err());
        assert!(Kek::parse("k:short").is_err());
        assert!(Kek::parse("a$b:AAAA").is_err());
    }

    #[test]
    fn roles_for_payloads() {
        assert_eq!(
            online_role(PayloadType::PolicyVersion),
            Some(KeyRole::Policy)
        );
        assert_eq!(
            online_role(PayloadType::GroupManifest),
            Some(KeyRole::Policy)
        );
        assert_eq!(online_role(PayloadType::Command), Some(KeyRole::Command));
        assert_eq!(online_role(PayloadType::KeyManifest), None);
        assert_eq!(online_role(PayloadType::AgentRelease), None);
    }
}
