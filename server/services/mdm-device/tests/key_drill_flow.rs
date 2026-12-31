// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The key rotation drill (docs/design/key-inventory-and-rotation.md, "The rotation drill"): the
//! signing keys and their ML-DSA partners, the trust roots, the vault key and the key-encryption
//! key (with everything sealed under it) are rolled over the public API as an admin does it,
//! beside a device that syncs all along and one that was enrolled before and offline throughout.
//! That one then syncs once and must still trust what the server sends. Nobody publishes a policy
//! or sends a command again: the server signs what is stored with the new keys, unless it can't
//! show that MyDM signed it. Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    api::{EnrollResponse, SyncResponse},
    envelope::{b64, unb64, Envelope, KeyManifest, TrustStore, VerifyError, PRIMARY_ALG},
    keys::{signing_kid, KeyRole, PayloadType},
    policy::{Command, CommandType, GroupManifest, GroupMembership, PolicyRef, PolicyVersion},
    pq::{MlDsaKey, ALG},
    release::{AgentRelease, ReleasePackage, RELEASE_FORMAT},
    unlock, vault, DEFAULT_TENANT_ID,
};
use mdm_db::sealed::{self, SEALED};
use mdm_signer::Kek;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::collections::BTreeMap;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const ACCOUNT: &str = "mydm-admin";

/// The offline trust root: an Ed25519 key and its ML-DSA-65 partner.
struct Root {
    key: SigningKey,
    kid: String,
    pq: MlDsaKey,
    pq_kid: String,
}

impl Root {
    fn sign(&self, m: &KeyManifest) -> Envelope {
        let mut env = Envelope::sign(PayloadType::KeyManifest, &self.kid, &self.key, m).unwrap();
        env.add_mldsa(&self.pq_kid, &self.pq).unwrap();
        env
    }
}

/// The online signing keys that belong together, by `kid`.
#[derive(Clone)]
struct KeySet {
    policy: String,
    command: String,
    pq_policy: String,
    pq_command: String,
}

impl KeySet {
    fn all(&self) -> [&str; 4] {
        [
            &self.policy,
            &self.command,
            &self.pq_policy,
            &self.pq_command,
        ]
    }
}

struct Lab {
    admin: Router,
    device: Router,
    root: Root,
    keys: KeySet,
    group: String,
}

/// The policy of the drill and the version its group is assigned.
struct Policy {
    id: String,
    version: i64,
}

struct Agent {
    credential: String,
    id: Uuid,
    trust: TrustStore,
    offline_secret: Vec<u8>,
}

async fn guarded(opts: PgPoolOptions, connect: PgConnectOptions) -> PgPool {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap()
}

/// `mdm-api` as a restart with these key-encryption keys starts it.
fn api_state(pool: &PgPool, kek: &str) -> mdm_api::AppState {
    mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(kek).unwrap())
        // The proxy password is also sealed for mdm-staging, to the feed-credential key.
        .with_feed_seal_key(&format!(
            "feed-1:{}",
            b64(&mdm_core::vault::public_key_of(&[3u8; 32]))
        ))
        .unwrap()
}

/// The two services as a restart with these key-encryption keys starts them.
fn services(pool: &PgPool, kek: &str) -> (Router, Router) {
    let api = mdm_api::router(api_state(pool, kek));
    let kek = Kek::parse(kek).unwrap();
    (
        api,
        mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(pool)).with_kek(kek)),
    )
}

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder().method(m).uri(uri);
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn adm(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(app, m, uri, Some(ADMIN), body).await
}

/// Register the public halves of an offline root: `next`, or `active` for the very first
/// Ed25519 one.
async fn register_root(admin: &Router, seed: u8) -> Root {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let pq = MlDsaKey::from_seed(&[seed; 32]);
    let mut kids = vec![];
    for (public, alg) in [
        (b64(key.verifying_key().as_bytes()), PRIMARY_ALG),
        (b64(&pq.public_key()), ALG),
    ] {
        let (s, v) = adm(
            admin,
            Method::POST,
            "/api/v1/key-manifests/trust-roots",
            Some(json!({"public_key": public, "algorithm": alg})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    Root {
        key,
        kid: kids[0].clone(),
        pq,
        pq_kid: kids[1].clone(),
    }
}

async fn new_key(admin: &Router, role: &str, alg: &str) -> String {
    let (s, v) = adm(
        admin,
        Method::POST,
        "/api/v1/keys",
        Some(json!({"role": role, "algorithm": alg})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["status"], "next");
    v["kid"].as_str().unwrap().to_string()
}

async fn new_key_set(admin: &Router) -> KeySet {
    KeySet {
        policy: new_key(admin, "policy", PRIMARY_ALG).await,
        command: new_key(admin, "command", PRIMARY_ALG).await,
        pq_policy: new_key(admin, "policy", ALG).await,
        pq_command: new_key(admin, "command", ALG).await,
    }
}

/// `activate` or `retire` a key.
async fn step(admin: &Router, kid: &str, what: &str) {
    let (s, v) = adm(
        admin,
        Method::POST,
        &format!("/api/v1/keys/{kid}/{what}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{what} {kid}: {v}");
}

async fn revoke(admin: &Router, kid: &str, replacement: &str) {
    let (s, v) = adm(
        admin,
        Method::POST,
        &format!("/api/v1/keys/{kid}/revoke"),
        Some(json!({"reason": "drill", "replacement_kid": replacement})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "revoke {kid}: {v}");
}

async fn draft(admin: &Router) -> KeyManifest {
    let (s, d) = adm(admin, Method::GET, "/api/v1/key-manifests/draft", None).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    serde_json::from_value(d).unwrap()
}

/// The offline ceremony: the draft signed by both halves of the root, then published.
async fn publish_manifest(l: &Lab) -> i64 {
    publish_signed(&l.admin, &l.root.sign(&draft(&l.admin).await)).await
}

async fn publish_signed(admin: &Router, env: &Envelope) -> i64 {
    let (s, v) = adm(
        admin,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["version"].as_i64().unwrap()
}

/// A server with both halves of its first root and all four signing keys in manifest 1, and a
/// device group.
async fn setup(pool: &PgPool, kek: &str) -> Lab {
    let (admin, device) = services(pool, kek);
    let root = register_root(&admin, 11).await;
    let keys = new_key_set(&admin).await;
    let env = root.sign(&draft(&admin).await);
    assert_eq!(publish_signed(&admin, &env).await, 1);
    for kid in keys.all() {
        step(&admin, kid, "activate").await;
    }
    step(&admin, &root.pq_kid, "activate").await;
    let (_, g) = adm(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Drill"})),
    )
    .await;
    let group = g["id"].as_str().unwrap().to_string();
    Lab {
        admin,
        device,
        root,
        keys,
        group,
    }
}

async fn enroll(l: &Lab) -> Agent {
    let (s, tok) = adm(
        &l.admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "android", "device_group_id": l.group})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let (s, v) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(
            json!({"token": tok["token"], "platform": "android", "management_mode": "fully_managed"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let e: EnrollResponse = serde_json::from_value(v).unwrap();
    let mut trust = TrustStore::new(e.tenant_id, e.trust_roots.clone());
    assert!(trust
        .accept_manifest(e.key_manifest.as_ref().unwrap())
        .unwrap());
    Agent {
        credential: e.device_credential,
        id: e.device_id,
        trust,
        offline_secret: unb64(e.offline_secret.as_deref().unwrap()).unwrap(),
    }
}

/// One sync: every key manifest the device missed is taken in order, each signed by a root it
/// trusts at that point.
async fn sync(l: &Lab, a: &mut Agent) -> SyncResponse {
    let uri = format!("/device/v1/sync?km={}", a.trust.manifest_version());
    let (s, v) = call(&l.device, Method::GET, &uri, Some(&a.credential), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r: SyncResponse = serde_json::from_value(v).unwrap();
    for m in &r.key_manifests {
        assert!(a.trust.accept_manifest(m).unwrap());
    }
    r
}

async fn new_policy(l: &Lab) -> Policy {
    let (s, v) = adm(
        &l.admin,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Drill"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut p = Policy {
        id: v["id"].as_str().unwrap().to_string(),
        version: 0,
    };
    republish(l, &mut p).await;
    p
}

/// Publish the policy as a new version and assign it: both the version and the new group manifest
/// are signed by the active policy keys.
async fn republish(l: &Lab, p: &mut Policy) {
    let (s, v) = adm(
        &l.admin,
        Method::POST,
        &format!("/api/v1/policies/{}/versions", p.id),
        Some(json!({"settings": [{"type": "android.screen_lock@1", "value": {"maximumTimeToLock": format!("{}", 60_000 + p.version)}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    p.version = v["version"].as_i64().unwrap();
    assign(l, p).await;
}

/// Assign the policy's version as it is stored: a rollback, when it isn't the newest.
async fn assign(l: &Lab, p: &Policy) {
    let (s, v) = adm(
        &l.admin,
        Method::PUT,
        &format!("/api/v1/device-groups/{}/policies", l.group),
        Some(json!({"assignments": [{"policy_id": p.id, "version": p.version, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// Send a `lock` command; its ID.
async fn lock(l: &Lab, a: &Agent) -> String {
    let (s, v) = adm(
        &l.admin,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", a.id),
        Some(json!({"type": "lock"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["id"].as_str().unwrap().to_string()
}

/// The device verifies the group manifest, the policy, the command and the signed group list of
/// a sync answer, each signed by both current keys of its role. Returns the first three.
fn check(l: &Lab, a: &Agent, r: &SyncResponse, p: &Policy, command: &str) -> [Envelope; 3] {
    let now = Utc::now();
    let signed_by = |e: &Envelope, kid: &str, pq_kid: &str| {
        assert_eq!(e.kid, kid);
        assert!(
            e.sigs.iter().any(|x| x.alg == ALG && x.kid == pq_kid),
            "no ML-DSA signature by {pq_kid}"
        );
    };

    assert_eq!(r.group_manifests.len(), 1);
    let manifest = r.group_manifests[0].clone();
    let gm: GroupManifest = a.trust.open(&manifest, now).unwrap();
    signed_by(&manifest, &l.keys.policy, &l.keys.pq_policy);
    let want = gm
        .policies
        .iter()
        .find(|x| x.policy_id.to_string() == p.id)
        .expect("the policy is assigned");
    assert_eq!(want.version, p.version);

    let policy = r
        .policies
        .iter()
        .find(|e| e.payload_sha256().unwrap() == want.sha256)
        .expect("the assigned version is sent")
        .clone();
    let pv: PolicyVersion = a.trust.open(&policy, now).unwrap();
    assert_eq!(pv.version, p.version);
    signed_by(&policy, &l.keys.policy, &l.keys.pq_policy);

    let command = r
        .commands
        .iter()
        .find(|e| {
            a.trust
                .open::<Command>(e, now)
                .is_ok_and(|c| c.command_id.to_string() == command)
        })
        .expect("the command verifies")
        .clone();
    signed_by(&command, &l.keys.command, &l.keys.pq_command);

    let list = r.group_membership.as_ref().expect("signed group list");
    let g: GroupMembership = a.trust.open(list, now).unwrap();
    assert_eq!(g.device_id, a.id);
    signed_by(list, &l.keys.command, &l.keys.pq_command);

    [manifest, policy, command]
}

/// What the server lists as not signed by the active keys: type and reason.
async fn unsigned(l: &Lab) -> Vec<(String, String)> {
    let (s, v) = adm(&l.admin, Method::GET, "/api/v1/keys/unsigned", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["payload_type"].as_str().unwrap().to_string(),
                i["reason"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// Only the signatures changed: the device sees the versions it holds.
fn same_payloads(a: &[Envelope; 3], b: &[Envelope; 3]) {
    for (a, b) in a.iter().zip(b) {
        assert_eq!(a.payload, b.payload);
        assert_ne!(a.kid, b.kid);
    }
}

async fn audit_chain_holds(pool: &PgPool) {
    assert_eq!(
        mdm_db::audit::verify_chain(pool, DEFAULT_TENANT_ID)
            .await
            .unwrap(),
        None
    );
}

/// Routine rotation of the policy and command keys and their ML-DSA partners: next, active,
/// retiring, retired.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn signing_keys_roll_past_an_offline_device(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let mut l = setup(&pool, &Kek::generate_spec("kek-1")).await;
    let mut online = enroll(&l).await;
    let mut offline = enroll(&l).await;
    let mut p = new_policy(&l).await;
    republish(&l, &mut p).await;
    let c = lock(&l, &online).await;
    let missed = lock(&l, &offline).await;
    let r = sync(&l, &mut online).await;
    let before = check(&l, &online, &r, &p, &c);

    // Announce the next keys. Nothing is signed by them yet.
    let next = new_key_set(&l.admin).await;
    assert_eq!(publish_manifest(&l).await, 2);
    let r = sync(&l, &mut online).await;
    check(&l, &online, &r, &p, &c);

    // Switch: what the old keys signed still verifies while they are retiring.
    for kid in next.all() {
        step(&l.admin, kid, "activate").await;
    }
    let old = std::mem::replace(&mut l.keys, next);
    assert_eq!(publish_manifest(&l).await, 3);
    let r = sync(&l, &mut online).await;
    for e in r.group_manifests.iter().chain(&r.policies) {
        assert_eq!(e.kid, old.policy, "sent as it was, no new download");
    }
    for e in r
        .group_manifests
        .iter()
        .chain(&r.policies)
        .chain(&r.commands)
    {
        online.trust.verify(e, Utc::now()).unwrap();
    }

    // The new keys signed everything when they were activated, so the old ones can go. Only now
    // devices are sent the new signatures.
    assert!(unsigned(&l).await.is_empty());
    for kid in old.all() {
        step(&l.admin, kid, "retire").await;
    }
    assert_eq!(publish_manifest(&l).await, 4);
    let r = sync(&l, &mut online).await;
    same_payloads(&before, &check(&l, &online, &r, &p, &c));
    let m = online.trust.manifest.as_ref().unwrap();
    for kid in old.all() {
        assert!(m.keys.iter().all(|k| k.kid != kid));
    }
    for e in &before {
        assert!(matches!(
            online.trust.verify(e, Utc::now()),
            Err(VerifyError::UnknownKey(_))
        ));
    }

    // The device away since manifest 1 catches up in one sync; a new one starts at manifest 4.
    assert_eq!(offline.trust.manifest_version(), 1);
    let r = sync(&l, &mut offline).await;
    assert_eq!(r.key_manifests.len(), 3);
    check(&l, &offline, &r, &p, &missed);
    let mut fresh = enroll(&l).await;
    assert_eq!(fresh.trust.manifest_version(), 4);
    let c = lock(&l, &fresh).await;
    let r = sync(&l, &mut fresh).await;
    check(&l, &fresh, &r, &p, &c);

    // A rollback reaches a version only the old keys signed when it was published.
    p.version = 1;
    assign(&l, &p).await;
    for a in [&mut online, &mut offline] {
        let c = lock(&l, a).await;
        let r = sync(&l, a).await;
        check(&l, a, &r, &p, &c);
    }
    audit_chain_holds(&pool).await;
}

/// Emergency: every online signing key leaked. Each is revoked with its replacement in one step.
/// The server signs what they signed with the new ones, so devices go on without anybody
/// publishing a policy or sending a command again.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn leaked_signing_keys_are_replaced_at_once(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let mut l = setup(&pool, &Kek::generate_spec("kek-1")).await;
    let mut online = enroll(&l).await;
    let mut offline = enroll(&l).await;
    let p = new_policy(&l).await;
    let c = lock(&l, &online).await;
    let missed = lock(&l, &offline).await;
    let r = sync(&l, &mut online).await;
    let before = check(&l, &online, &r, &p, &c);

    let next = new_key_set(&l.admin).await;
    assert_eq!(publish_manifest(&l).await, 2);
    for (leaked, replacement) in l.keys.all().into_iter().zip(next.all()) {
        revoke(&l.admin, leaked, replacement).await;
    }
    let old = std::mem::replace(&mut l.keys, next);
    assert_eq!(publish_manifest(&l).await, 3);
    let r = sync(&l, &mut online).await;
    same_payloads(&before, &check(&l, &online, &r, &p, &c));
    for e in &before {
        assert!(matches!(
            online.trust.verify(e, Utc::now()),
            Err(VerifyError::Revoked(_))
        ));
    }

    assert!(unsigned(&l).await.is_empty());
    let r = sync(&l, &mut offline).await;
    check(&l, &offline, &r, &p, &missed);
    let m = offline.trust.manifest.as_ref().unwrap();
    for kid in old.all() {
        assert!(m.revoked.iter().any(|k| k == kid));
    }
    for e in &before {
        assert!(matches!(
            offline.trust.verify(e, Utc::now()),
            Err(VerifyError::Revoked(_))
        ));
    }
    let mut fresh = enroll(&l).await;
    let c = lock(&l, &fresh).await;
    let r = sync(&l, &mut fresh).await;
    check(&l, &fresh, &r, &p, &c);
    audit_chain_holds(&pool).await;
}

async fn signatures(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM envelope_signatures")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The server stopped right after the keys were changed: the background round signs what is left,
/// and a second one finds nothing to do.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_cut_off_round_is_finished_later(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let kek = Kek::generate_spec("kek-1");
    let mut l = setup(&pool, &kek).await;
    let mut a = enroll(&l).await;
    let p = new_policy(&l).await;
    let c = lock(&l, &a).await;
    let next = new_key_set(&l.admin).await;
    publish_manifest(&l).await;
    let mut conn = pool.acquire().await.unwrap();
    for (leaked, replacement) in l.keys.all().into_iter().zip(next.all()) {
        for done in [
            mdm_db::keys::activate(&mut conn, DEFAULT_TENANT_ID, replacement).await,
            mdm_db::keys::revoke(&mut conn, DEFAULT_TENANT_ID, leaked, "drill").await,
        ] {
            assert!(done.unwrap().is_some());
        }
    }
    drop(conn);
    l.keys = next;
    let waiting = unsigned(&l).await;
    assert_eq!(waiting.len(), 3, "{waiting:?}");
    assert!(waiting.iter().all(|(_, reason)| reason.is_empty()));

    let state = api_state(&pool, &kek);
    mdm_api::resign::run_once(&state).await;
    assert!(unsigned(&l).await.is_empty());
    let after = signatures(&pool).await;
    assert_eq!(after, 6, "Ed25519 and ML-DSA for each");
    mdm_api::resign::run_once(&state).await;
    assert_eq!(signatures(&pool).await, after);

    publish_manifest(&l).await;
    let r = sync(&l, &mut a).await;
    check(&l, &a, &r, &p, &c);
    audit_chain_holds(&pool).await;
}

/// The private half of an online key, as somebody who got hold of it has it.
async fn leaked_key(pool: &PgPool, kek: &str, kid: &str) -> SigningKey {
    let (kek_kid, wrapped) = mdm_db::keys::material(pool, DEFAULT_TENANT_ID, kid)
        .await
        .unwrap()
        .unwrap();
    let seed: Vec<u8> = Kek::parse(kek)
        .unwrap()
        .unwrap(
            &kek_kid,
            &format!("signing_key:{DEFAULT_TENANT_ID}:{kid}"),
            &wrapped,
        )
        .unwrap();
    let seed: [u8; 32] = seed.try_into().unwrap();
    SigningKey::from_bytes(&seed)
}

/// Rows somebody wrote into the database with the leaked keys never get a good signature: the
/// audit log doesn't know them. They are listed and audited once; the rest is signed.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn forged_rows_are_not_signed_again(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let kek = Kek::generate_spec("kek-1");
    let mut l = setup(&pool, &kek).await;
    let mut a = enroll(&l).await;
    let p = new_policy(&l).await;
    let c = lock(&l, &a).await;
    let r = sync(&l, &mut a).await;
    let [manifest, policy, command] = check(&l, &a, &r, &p, &c);

    // A policy version and a group manifest that names it, both signed with the leaked key.
    let policy_key = leaked_key(&pool, &kek, &l.keys.policy).await;
    let mut pv: PolicyVersion =
        mdm_core::envelope::parse_payload(&policy.payload_bytes().unwrap()).unwrap();
    pv.version = 2;
    pv.settings.clear();
    let forged_policy =
        Envelope::sign(PayloadType::PolicyVersion, &l.keys.policy, &policy_key, &pv).unwrap();
    let sha = forged_policy.payload_sha256().unwrap();
    sqlx::query(
        "INSERT INTO policy_versions (tenant_id, policy_id, version, payload_sha256, envelope, kid, published_by)
         VALUES ($1, $2, 2, $3, $4, $5, 'somebody')",
    )
    .bind(DEFAULT_TENANT_ID)
    .bind(pv.policy_id)
    .bind(&sha)
    .bind(json!(forged_policy))
    .bind(&l.keys.policy)
    .execute(&pool)
    .await
    .unwrap();
    let mut gm: GroupManifest =
        mdm_core::envelope::parse_payload(&manifest.payload_bytes().unwrap()).unwrap();
    gm.revision += 1;
    gm.policies = vec![PolicyRef {
        policy_id: pv.policy_id,
        version: 2,
        priority: 10,
        sha256: sha,
    }];
    let forged_manifest =
        Envelope::sign(PayloadType::GroupManifest, &l.keys.policy, &policy_key, &gm).unwrap();
    sqlx::query(
        "INSERT INTO group_manifests (tenant_id, group_id, revision, envelope, kid, created_by)
         VALUES ($1, $2, $3, $4, $5, 'somebody')",
    )
    .bind(DEFAULT_TENANT_ID)
    .bind(gm.group_id)
    .bind(gm.revision)
    .bind(json!(forged_manifest))
    .bind(&l.keys.policy)
    .execute(&pool)
    .await
    .unwrap();
    // The open command now says something else under the same ID.
    let command_key = leaked_key(&pool, &kek, &l.keys.command).await;
    let mut cmd: Command =
        mdm_core::envelope::parse_payload(&command.payload_bytes().unwrap()).unwrap();
    assert_eq!(cmd.command_type, CommandType::Lock);
    cmd.params = json!({"message": "call this number"});
    let forged_command =
        Envelope::sign(PayloadType::Command, &l.keys.command, &command_key, &cmd).unwrap();
    sqlx::query("UPDATE device_commands SET envelope = $1 WHERE id = $2")
        .bind(json!(forged_command))
        .bind(cmd.command_id)
        .execute(&pool)
        .await
        .unwrap();

    let next = new_key_set(&l.admin).await;
    publish_manifest(&l).await;
    for (leaked, replacement) in l.keys.all().into_iter().zip(next.all()) {
        revoke(&l.admin, leaked, replacement).await;
    }
    l.keys = next;
    publish_manifest(&l).await;
    let refused = [
        ("policy_version", "the audit log has no entry for it"),
        ("group_manifest", "the audit log has no entry for it"),
        ("command", "the audit log says something else was signed"),
    ]
    .map(|(t, r)| (t.to_string(), r.to_string()));
    assert_eq!(unsigned(&l).await, refused);
    let audited: Vec<(String, String)> = sqlx::query_as(
        "SELECT detail->>'payload_type', detail->>'reason' FROM audit_log
          WHERE action = 'signing_key.resign_refused' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(audited, refused, "each once");
    let signed: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT payload_sha256 FROM envelope_signatures")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(signed, [policy.payload_sha256().unwrap()]);

    // The device takes none of it.
    let r = sync(&l, &mut a).await;
    for e in r.group_manifests.iter().chain(&r.commands) {
        assert!(a.trust.verify(e, Utc::now()).is_err());
    }

    // The one case where a policy is signed again unchanged: MyDM won't, so somebody who looked
    // at it does (`mdm-api/src/unpublished.rs`).
    let uri = format!("/api/v1/policies/{}", p.id);
    let (_, v) = adm(&l.admin, Method::GET, &format!("{uri}/unpublished"), None).await;
    assert_eq!(v["reasons"], json!(["signature"]), "{v}");
    let versions = format!("{uri}/versions");
    let same = json!({"settings": []});
    let (s, v) = adm(&l.admin, Method::POST, &versions, Some(same)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let again = json!({"settings": [], "sign_again": true});
    let (s, v) = adm(&l.admin, Method::POST, &versions, Some(again.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = adm(&l.admin, Method::POST, &versions, Some(again)).await;
    assert_eq!(s, StatusCode::CONFLICT, "the new one is signed: {v}");
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'policy.signed_again'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audited, 1);
    audit_chain_holds(&pool).await;
}

/// Trust root rotation (both algorithms), then the emergency revocation of a root, with a device
/// that holds only the first root.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn trust_roots_roll_past_an_offline_device(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let mut l = setup(&pool, &Kek::generate_spec("kek-1")).await;
    let mut online = enroll(&l).await;
    let mut offline = enroll(&l).await;
    let p = new_policy(&l).await;

    // The old root announces the new one; from the switch on the new root signs.
    let second = register_root(&l.admin, 12).await;
    assert_eq!(publish_manifest(&l).await, 2);
    step(&l.admin, &second.kid, "activate").await;
    step(&l.admin, &second.pq_kid, "activate").await;
    let first = std::mem::replace(&mut l.root, second);
    assert_eq!(publish_manifest(&l).await, 3);
    sync(&l, &mut online).await;
    step(&l.admin, &first.kid, "retire").await;
    step(&l.admin, &first.pq_kid, "retire").await;
    assert_eq!(publish_manifest(&l).await, 4);
    sync(&l, &mut online).await;
    assert!(online.trust.roots.iter().all(|r| r.kid != first.kid));

    // The old root signs nothing any more, neither for the server nor for the device.
    let forged = first.sign(&draft(&l.admin).await);
    let (s, v) = adm(
        &l.admin,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": forged})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(matches!(
        online.trust.accept_manifest(&forged),
        Err(VerifyError::UnknownKey(_))
    ));

    // The second root leaks: the successor it announced replaces it in one step.
    let third = register_root(&l.admin, 13).await;
    assert_eq!(publish_manifest(&l).await, 5);
    revoke(&l.admin, &l.root.kid, &third.kid).await;
    revoke(&l.admin, &l.root.pq_kid, &third.pq_kid).await;
    let leaked = std::mem::replace(&mut l.root, third);
    assert_eq!(publish_manifest(&l).await, 6);
    sync(&l, &mut online).await;
    let forged = leaked.sign(&draft(&l.admin).await);
    assert!(matches!(
        online.trust.accept_manifest(&forged),
        Err(VerifyError::Revoked(_))
    ));

    // The device away since manifest 1 walks from root to root in one sync.
    let c = lock(&l, &offline).await;
    let r = sync(&l, &mut offline).await;
    assert_eq!(r.key_manifests.len(), 5);
    assert_eq!(offline.trust.manifest_version(), 6);
    check(&l, &offline, &r, &p, &c);
    let mut fresh = enroll(&l).await;
    let c = lock(&l, &fresh).await;
    let r = sync(&l, &mut fresh).await;
    check(&l, &fresh, &r, &p, &c);
    audit_chain_holds(&pool).await;
}

/// Announce and activate the first vault key; its `kid`.
async fn first_vault_key(l: &Lab) -> String {
    let kid = new_key(&l.admin, "vault", PRIMARY_ALG).await;
    publish_manifest(l).await;
    step(&l.admin, &kid, "activate").await;
    kid
}

/// Escrow a password as an agent does: sealed to the vault key its key manifest names. The
/// answer and that key's `kid`.
async fn escrow(l: &Lab, a: &Agent, password: &str) -> (StatusCode, String) {
    let m = a.trust.manifest.as_ref().unwrap();
    let key = vault::vault_key(m, Utc::now()).expect("a vault key");
    let pk: [u8; 32] = unb64(&key.public_key).unwrap().try_into().unwrap();
    let aad = vault::aad(DEFAULT_TENANT_ID, a.id, ACCOUNT);
    let body = vault::EscrowRequest {
        account: ACCOUNT.into(),
        epoch: vault::new_epoch(),
        sealed: vault::seal(&key.kid, &pk, &aad, password.as_bytes()),
        reason: vault::RotateReason::Schedule,
        previous_counter: None,
        boot_id: None,
        label: None,
        key_id: None,
    };
    let (s, _) = call(
        &l.device,
        Method::POST,
        "/device/v1/credentials/escrow",
        Some(&a.credential),
        Some(serde_json::to_value(&body).unwrap()),
    )
    .await;
    (s, key.kid.clone())
}

/// The passwords of a device stored under vault key `kid`, opened with its private half.
async fn stored(pool: &PgPool, kek: &str, kid: &str, device: Uuid) -> Vec<String> {
    let kek = Kek::parse(kek).unwrap();
    let secret = mdm_signer::vault_secret(pool, &kek, DEFAULT_TENANT_ID, kid)
        .await
        .unwrap();
    mdm_db::vault::sealed_with_kid(pool, DEFAULT_TENANT_ID, kid, 100)
        .await
        .unwrap()
        .into_iter()
        .filter(|(_, d, ..)| *d == device)
        .map(|(_, d, account, sealed)| {
            let sealed: vault::Sealed = serde_json::from_value(sealed).unwrap();
            let aad = vault::aad(DEFAULT_TENANT_ID, d, &account);
            String::from_utf8(vault::open(&secret, &sealed, &aad).unwrap()).unwrap()
        })
        .collect()
}

/// Activating a vault key re-seals in the background: wait until nothing is left under `kid`.
async fn resealed(pool: &PgPool, kid: &str) {
    for _ in 0..200 {
        let left = mdm_db::vault::sealed_with_kid(pool, DEFAULT_TENANT_ID, kid, 1)
            .await
            .unwrap();
        if left.is_empty() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("stored versions are still sealed to {kid}");
}

/// Vault key rotation: stored passwords move to the new key, and a device that was away seals to
/// the old one until it is retired.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn vault_key_rolls_and_versions_are_resealed(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let kek = Kek::generate_spec("kek-1");
    let l = setup(&pool, &kek).await;
    let v1 = first_vault_key(&l).await;
    let mut online = enroll(&l).await;
    let mut offline = enroll(&l).await;
    assert_eq!(
        escrow(&l, &online, "first password").await,
        (StatusCode::OK, v1.clone())
    );

    let v2 = new_key(&l.admin, "vault", PRIMARY_ALG).await;
    assert_eq!(publish_manifest(&l).await, 3);
    step(&l.admin, &v2, "activate").await;
    resealed(&pool, &v1).await;
    assert_eq!(
        stored(&pool, &kek, &v2, online.id).await,
        ["first password"]
    );

    // The device that missed the change still escrows to the retiring key, and it can be read.
    assert_eq!(
        escrow(&l, &offline, "written while away").await,
        (StatusCode::OK, v1.clone())
    );
    assert_eq!(publish_manifest(&l).await, 4);
    sync(&l, &mut online).await;
    assert_eq!(
        escrow(&l, &online, "second password").await,
        (StatusCode::OK, v2.clone())
    );

    // Retired: nothing new under the old key. One sync and the device uses the new one.
    step(&l.admin, &v1, "retire").await;
    assert_eq!(publish_manifest(&l).await, 5);
    assert_eq!(
        escrow(&l, &offline, "too late").await,
        (StatusCode::CONFLICT, v1.clone())
    );
    sync(&l, &mut offline).await;
    assert_eq!(
        escrow(&l, &offline, "back again").await,
        (StatusCode::OK, v2.clone())
    );
    assert_eq!(stored(&pool, &kek, &v2, offline.id).await, ["back again"]);
    assert_eq!(
        stored(&pool, &kek, &v1, offline.id).await,
        ["written while away"],
        "the history stays readable with the retired key"
    );
    audit_chain_holds(&pool).await;
}

/// An offline code from the console, checked as the device checks it.
async fn unlock_code_works(l: &Lab, a: &Agent) {
    let (s, v) = adm(
        &l.admin,
        Method::POST,
        &format!("/api/v1/devices/{}/unlock-codes", a.id),
        Some(json!({"action": "exit_kiosk", "challenge": "48151623"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(unlock::verify_code(
        &a.offline_secret,
        &a.id.to_string(),
        "exit_kiosk",
        "48151623",
        v["code"].as_str().unwrap(),
    ));
}

/// A new key-encryption key in front of the old one: what the old one sealed is still used, and
/// new keys are sealed under the new one. Removing the old one is the next test.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn key_encryption_keys_work_side_by_side(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let kek1 = Kek::generate_spec("kek-1");
    let both = format!("{},{kek1}", Kek::generate_spec("kek-2"));
    let mut l = setup(&pool, &kek1).await;
    let v1 = first_vault_key(&l).await;
    let mut online = enroll(&l).await;
    let mut offline = enroll(&l).await;
    let mut p = new_policy(&l).await;
    assert_eq!(escrow(&l, &online, "a password").await.0, StatusCode::OK);

    (l.admin, l.device) = services(&pool, &both);
    let c = lock(&l, &online).await;
    let r = sync(&l, &mut online).await;
    check(&l, &online, &r, &p, &c);
    unlock_code_works(&l, &online).await;
    assert_eq!(stored(&pool, &both, &v1, online.id).await, ["a password"]);

    // Signing and vault keys made now are sealed under the new key, and take over.
    let next = new_key_set(&l.admin).await;
    let v2 = new_key(&l.admin, "vault", PRIMARY_ALG).await;
    let under: Vec<String> =
        sqlx::query_scalar("SELECT kek_kid FROM signing_key_material WHERE kid = ANY($1)")
            .bind(
                next.all()
                    .into_iter()
                    .chain([v2.as_str()])
                    .map(str::to_string)
                    .collect::<Vec<_>>(),
            )
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(under, ["kek-2"; 5]);
    assert_eq!(publish_manifest(&l).await, 3);
    for kid in next.all().into_iter().chain([v2.as_str()]) {
        step(&l.admin, kid, "activate").await;
    }
    l.keys = next;
    resealed(&pool, &v1).await;
    assert_eq!(stored(&pool, &both, &v2, online.id).await, ["a password"]);
    republish(&l, &mut p).await;
    let c = lock(&l, &offline).await;
    let r = sync(&l, &mut offline).await;
    check(&l, &offline, &r, &p, &c);
    unlock_code_works(&l, &offline).await;
    audit_chain_holds(&pool).await;
}

/// One item of every kind sealed under the key-encryption key that the drill's own steps don't
/// make, through the services where they can be asked and with their code otherwise. Returns the
/// TOTP secret of the console account `ana`.
async fn seal_the_rest(pool: &PgPool, l: &Lab, a: &Agent, kek: &str) -> String {
    let ok = |s: StatusCode, v: &Value| assert!(s.is_success(), "{s}: {v}");
    let st = api_state(pool, kek);
    let key = Kek::parse(kek).unwrap();
    let post = Method::POST;

    // The code-signing CA, signed by an offline root, and the certificate it issues.
    let (root, root_key) = mdm_pki::new_root("Drill Root", 15).unwrap();
    let body = json!({"certificate_pem": mdm_pki::der_to_pem(&root)});
    let (s, v) = adm(&l.admin, post.clone(), "/api/v1/pki/roots", Some(body)).await;
    ok(s, &v);
    let body = json!({"role": "code_signing"});
    let uri = "/api/v1/pki/intermediates";
    let (s, ca) = adm(&l.admin, post.clone(), uri, Some(body)).await;
    ok(s, &ca);
    let csr = mdm_pki::pem_to_der(ca["csr_pem"].as_str().unwrap()).unwrap();
    let cert = mdm_pki::sign_intermediate(&root, &root_key, &csr, 5).unwrap();
    let uri = format!(
        "/api/v1/pki/intermediates/{}/certificate",
        ca["id"].as_str().unwrap()
    );
    let body = json!({"certificate_pem": mdm_pki::der_to_pem(&cert)});
    let (s, v) = adm(&l.admin, post.clone(), &uri, Some(body)).await;
    ok(s, &v);
    assert!(code_signing(pool, &key).await, "issued now");

    // Single sign-on and SAML keys.
    mdm_api::sso::keys::ensure(&st, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::saml::insert_sp_key(
        &mut conn,
        DEFAULT_TENANT_ID,
        "saml-sp-1",
        "active",
        &key.seal(
            &format!("saml_sp:{DEFAULT_TENANT_ID}:saml-sp-1"),
            b"a SAML key",
        ),
        key.current_kid(),
        b"certificate",
        Utc::now() + chrono::Duration::days(30),
    )
    .await
    .unwrap();
    drop(conn);

    // A secret setting, and a change of it that waits for a second Owner.
    let uri = "/api/v1/settings";
    for (values, status) in [
        (
            json!({"network.proxy_password": "a proxy password"}),
            StatusCode::OK,
        ),
        (json!({"settings.two_admin": true}), StatusCode::OK),
        (
            json!({"auth.session_hours": 4, "network.proxy_password": "the next one"}),
            StatusCode::ACCEPTED,
        ),
    ] {
        let body = json!({"values": values, "reason": "drill"});
        let (s, v) = adm(&l.admin, Method::PATCH, uri, Some(body)).await;
        assert_eq!(s, status, "{v}");
    }

    // What recognises a key of the environment that has no name.
    let tokens = [ADMIN.to_string()];
    let keys = mdm_api::environment_keys::present(&key, &tokens, |_| None);
    mdm_api::environment_keys::record(&st, &keys).await.unwrap();

    // The client secret at the identity provider.
    let body = json!({"issuer": "https://idp.example.org", "client_id": "mydm",
        "client_secret": "a client secret", "role_mappings": [],
        "redirect_uri": "https://mdm.lan/api/v1/auth/oidc/callback"});
    let (s, v) = adm(&l.admin, Method::PUT, "/api/v1/oidc", Some(body)).await;
    ok(s, &v);

    // A console account with an authenticator app and recovery codes.
    let body = json!({"username": "ana", "role": "helpdesk", "password": "correct horse battery"});
    let (s, v) = adm(&l.admin, post.clone(), "/api/v1/users", Some(body)).await;
    ok(s, &v);
    let (s, v) = login(l).await;
    ok(s, &v);
    let totp = v["enroll"]["secret"].as_str().unwrap().to_string();
    let (s, v) = second_factor(l, &v, &totp, 0).await;
    ok(s, &v);

    // The offline secret a device had before, its person's authenticator app, and a token.
    let mut c = pool.begin().await.unwrap();
    let aad = format!("offline_secret:{}", a.id);
    let again = key.seal(&aad, &a.offline_secret);
    mdm_db::devices::set_offline_secret(&mut c, a.id, &again)
        .await
        .unwrap();
    c.commit().await.unwrap();
    let body = json!({"kind": "totp", "account": "ana"});
    let uri = "/device/v1/factors";
    let (s, v) = call(
        &l.device,
        post.clone(),
        uri,
        Some(&a.credential),
        Some(body),
    )
    .await;
    ok(s, &v);
    let body = json!({"format": "csv",
        "data": "serial,secret_hex,kind,counter,model\nA1,3132333435363738393031323334353637383930,hotp,5,T1\n"});
    let uri = "/api/v1/signin-tokens/import";
    let (s, v) = adm(&l.admin, post, uri, Some(body)).await;
    ok(s, &v);
    assert_eq!(v["imported"], json!(["A1"]));

    // What a script wrote, and one run whose output is stored plain.
    let script = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO scripts (id, tenant_id, name, kind, platform, created_by)
         VALUES ($1, $2, 'Drill', 'library', 'linux', 'test')",
    )
    .bind(script)
    .bind(DEFAULT_TENANT_ID)
    .execute(pool)
    .await
    .unwrap();
    for sealed in [true, false] {
        let run = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO script_runs (run_id, tenant_id, device_id, script_id, script_version,
                                      sha256, trigger, state)
             VALUES ($1, $2, $3, $4, 1, 'x', 'manual', 'succeeded')",
        )
        .bind(run)
        .bind(DEFAULT_TENANT_ID)
        .bind(a.id)
        .bind(script)
        .execute(pool)
        .await
        .unwrap();
        let store = |t: &str| match sealed {
            true => key.seal(&mdm_db::scripts::output_aad(run), t.as_bytes()),
            false => t.to_string(),
        };
        sqlx::query(
            "INSERT INTO script_run_output (run_id, tenant_id, sealed, stdout, stderr)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(run)
        .bind(DEFAULT_TENANT_ID)
        .bind(sealed)
        .bind(store("costs $5"))
        .bind(store("a warning"))
        .execute(pool)
        .await
        .unwrap();
    }
    totp
}

/// Whether the code-signing certificate had to be issued: false when the stored one opens and is
/// still used.
async fn code_signing(pool: &PgPool, kek: &Kek) -> bool {
    mdm_http::codesign::in_use(
        pool,
        Some(kek),
        DEFAULT_TENANT_ID,
        mdm_pki::SigningPurpose::CodeSigning,
        mdm_pki::KeyFamily::Ecdsa,
        "Drill",
        "test",
    )
    .await
    .map_err(|e| e.to_string())
    .unwrap()
    .issued
}

async fn login(l: &Lab) -> (StatusCode, Value) {
    let body = json!({"username": "ana", "password": "correct horse battery"});
    call(
        &l.admin,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(body),
    )
    .await
}

/// The second step of a sign-in with the code `offset` periods from now.
async fn second_factor(l: &Lab, first: &Value, secret: &str, offset: i64) -> (StatusCode, Value) {
    use mdm_core::otp;
    let step = Utc::now().timestamp() / otp::TOTP_STEP + offset;
    let secret = otp::base32_decode(secret).unwrap();
    let code = otp::hotp(&secret, step as u64, otp::DIGITS);
    let body = json!({"challenge": first["challenge"], "kind": "totp", "code": code});
    let uri = "/api/v1/auth/login/verify";
    call(&l.admin, Method::POST, uri, None, Some(body)).await
}

/// Everything sealed under `kid`, opened with `kek` alone: entry and item to content.
async fn opened(pool: &PgPool, kek: &str, kid: &str) -> BTreeMap<(&'static str, String), Vec<u8>> {
    let kek = Kek::parse(kek).unwrap();
    let mut all = BTreeMap::new();
    let mut tx = pool.begin().await.unwrap();
    for s in SEALED {
        for i in sealed::batch(&mut tx, s, &[kid.to_string()], &[], 1000)
            .await
            .unwrap()
        {
            let plain = match s.form {
                sealed::Form::Split { .. } => kek.unwrap(&i.kid, &i.aad, &i.value),
                _ => kek.open(&i.aad, &i.value),
            };
            let plain = plain.unwrap_or_else(|e| panic!("{} {}: {e}", s.id, i.key));
            all.insert((s.id, i.key), plain);
        }
    }
    all
}

/// Tables in which some row still names `kid`, whatever the column is called. The audit log says
/// which keys there were and stays as it is; so does `environment_keys`, whose sealed marks
/// [`opened`] looks at.
async fn tables_naming(pool: &PgPool, kid: &str) -> Vec<String> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
          WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'
            AND table_name NOT LIKE 'audit_log%' AND table_name <> 'environment_keys'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut found = vec![];
    for t in tables {
        let there: bool = sqlx::query_scalar(&format!(
            "SELECT EXISTS (SELECT 1 FROM \"{t}\" x WHERE x::text LIKE $1 OR x::text LIKE $2)"
        ))
        .bind(format!("%{kid}%"))
        // A bytea column shows as hex.
        .bind(format!("%{}%", hex::encode(kid)))
        .fetch_one(pool)
        .await
        .unwrap();
        if there {
            found.push(t);
        }
    }
    found
}

async fn key_encryption(l: &Lab) -> Value {
    let (s, v) = adm(&l.admin, Method::GET, "/api/v1/key-encryption", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

/// The end of a key-encryption key's roll: a restart with both, where everything sealed under
/// the old one moves to the new one (`mdm_api::kek_rewrap`), then a restart with the new key
/// only. Every kind of sealed item is there and has the same content afterwards.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_old_key_encryption_key_can_be_removed(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let (kek1, kek2) = (Kek::generate_spec("kek-1"), Kek::generate_spec("kek-2"));
    let both = format!("{kek2},{kek1}");
    let mut l = setup(&pool, &kek1).await;
    let v1 = first_vault_key(&l).await;
    let mut a = enroll(&l).await;
    let mut p = new_policy(&l).await;
    assert_eq!(escrow(&l, &a, "a password").await.0, StatusCode::OK);
    let totp = seal_the_rest(&pool, &l, &a, &kek1).await;

    let before = opened(&pool, &kek1, "kek-1").await;
    // A waiting request isn't moved; `role_approval_flow.rs` has that one.
    let moves = |s: &&sealed::Sealed| !matches!(s.form, sealed::Form::Waiting { .. });
    for s in SEALED.iter().filter(moves) {
        assert!(
            before.keys().any(|(id, _)| *id == s.id),
            "nothing sealed for `{}`: add it to `seal_the_rest`",
            s.id
        );
    }
    assert_eq!(key_encryption(&l).await["state"], "ok");

    // Both keys: the old one is still needed, then everything moves.
    (l.admin, l.device) = services(&pool, &both);
    let v = key_encryption(&l).await;
    assert_eq!(v["state"], "moving", "{v}");
    assert_eq!(v["keys"][1]["kid"], "kek-1");
    assert_eq!(v["keys"][1]["removable"], false);
    let kek = Kek::parse(&both).unwrap();
    let round = mdm_api::kek_rewrap::run_once(&pool, &kek, DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .expect("nobody else is at it");
    assert_eq!(round.moved_total(), before.len() as u64);
    assert_eq!(round.failed_total(), 0);
    let v = key_encryption(&l).await;
    assert_eq!(v["state"], "ok", "{v}");
    assert_eq!(v["keys"][0]["items"], before.len());
    assert_eq!(v["keys"][1]["removable"], true);
    assert_eq!(tables_naming(&pool, "kek-1").await, Vec::<String>::new());

    // The new key alone.
    (l.admin, l.device) = services(&pool, &kek2);
    assert!(
        opened(&pool, &kek2, "kek-2").await == before,
        "same content"
    );
    republish(&l, &mut p).await;
    let c = lock(&l, &a).await;
    let r = sync(&l, &mut a).await;
    check(&l, &a, &r, &p, &c);
    unlock_code_works(&l, &a).await;
    assert_eq!(stored(&pool, &kek2, &v1, a.id).await, ["a password"]);
    assert!(!code_signing(&pool, &Kek::parse(&kek2).unwrap()).await);
    let st = api_state(&pool, &kek2);
    mdm_api::sso::keys::active(&st, DEFAULT_TENANT_ID, "ES256")
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    assert_eq!(
        mdm_api::settings::secret(&st, "network.proxy_password")
            .await
            .map_err(|e| e.to_string())
            .unwrap()
            .as_deref(),
        Some("a proxy password")
    );
    let (_, v) = login(&l).await;
    let (s, v) = second_factor(&l, &v, &totp, 1).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Another round has nothing to do and says nothing.
    let round = mdm_api::kek_rewrap::run_once(&pool, &kek, DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(round.moved_total(), 0);
    let said: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_log WHERE action LIKE 'kek.%' ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(said, ["kek.rewrap_started", "kek.rewrap_finished"]);
    audit_chain_holds(&pool).await;
}

/// What can go wrong while everything moves: another instance is at it, a value doesn't open, a
/// value changes, and a key is taken out of `MDM_KEK` too early.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_key_encryption_key_that_is_still_needed(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let (kek1, kek2) = (Kek::generate_spec("kek-1"), Kek::generate_spec("kek-2"));
    let both = Kek::parse(&format!("{kek2},{kek1}")).unwrap();
    let mut l = setup(&pool, &kek1).await;
    let a = enroll(&l).await;
    let b = enroll(&l).await;
    let run = || mdm_api::kek_rewrap::run_once(&pool, &both, DEFAULT_TENANT_ID);
    let secret_of = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT offline_secret_enc FROM devices WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };

    // Another instance holds the lock.
    let advisory = sqlx::postgres::PgAdvisoryLock::new("mdm.kek_rewrap");
    let held = advisory
        .acquire(pool.acquire().await.unwrap())
        .await
        .unwrap();
    assert!(run().await.unwrap().is_none());
    assert!(secret_of(a.id).await.starts_with("kek-1$"));
    held.release_now().await.unwrap();

    // The secret of `a` is damaged: counted, left as it is, and it stops nothing else.
    sqlx::query("UPDATE devices SET offline_secret_enc = 'kek-1$bm90IGEgc2VjcmV0' WHERE id = $1")
        .bind(a.id)
        .execute(&pool)
        .await
        .unwrap();
    // The row of `b` is held by somebody who stores a new secret under the old key.
    let entry = SEALED.iter().find(|s| s.id == "offline_secrets").unwrap();
    let mut other = pool.begin().await.unwrap();
    let seen = sealed::batch(
        &mut other,
        entry,
        &["kek-1".into()],
        &[a.id.to_string()],
        10,
    )
    .await
    .unwrap();
    assert_eq!(seen.len(), 1);
    let round = run().await.unwrap().unwrap();
    assert_eq!(round.moved["signing_keys"], 4);
    assert!(!round.moved.contains_key("offline_secrets"));
    let failed = ("offline_secrets", DEFAULT_TENANT_ID, "kek-1".to_string());
    assert_eq!(round.failed[&failed], 1);
    let newer = Kek::parse(&kek1)
        .unwrap()
        .seal(&format!("offline_secret:{}", b.id), b"newer");
    sqlx::query("UPDATE devices SET offline_secret_enc = $2 WHERE id = $1")
        .bind(b.id)
        .bind(&newer)
        .execute(&mut *other)
        .await
        .unwrap();
    other.commit().await.unwrap();
    // What was read before that change can't replace it.
    let mut conn = pool.acquire().await.unwrap();
    assert!(
        !sealed::replace(&mut conn, entry, &seen[0], "kek-2$older", "kek-2")
            .await
            .unwrap()
    );
    drop(conn);
    assert_eq!(secret_of(b.id).await, newer);
    // The next round takes the new value.
    assert_eq!(run().await.unwrap().unwrap().moved["offline_secrets"], 1);
    let now = secret_of(b.id).await;
    let aad = format!("offline_secret:{}", b.id);
    assert_eq!(
        Kek::parse(&kek2).unwrap().open(&aad, &now).unwrap(),
        b"newer"
    );
    assert_eq!(secret_of(a.id).await, "kek-1$bm90IGEgc2VjcmV0");

    // So the old key isn't offered for removal, and taking it out anyway is said.
    (l.admin, l.device) = services(&pool, &format!("{kek2},{kek1}"));
    let v = key_encryption(&l).await;
    assert_eq!(
        (&v["state"], &v["keys"][1]["removable"]),
        (&json!("moving"), &json!(false))
    );
    (l.admin, l.device) = services(&pool, &kek2);
    let v = key_encryption(&l).await;
    assert_eq!(v["state"], "missing", "{v}");
    let old = v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == "kek-1")
        .unwrap();
    assert_eq!((&old["loaded"], &old["items"]), (&json!(false), &json!(1)));
    mdm_api::upgrade::record_start(&api_state(&pool, &kek2))
        .await
        .unwrap();
    let (s, v) = adm(&l.admin, Method::GET, "/api/v1/upgrade", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.to_string().contains("MDM_KEK lacks a key"), "{v}");
}

/// An offline release key and its ML-DSA partner, registered as `next`.
struct ReleaseKey {
    key: SigningKey,
    kid: String,
    pq: MlDsaKey,
    pq_kid: String,
}

impl ReleaseKey {
    /// `version` is the first half's; both halves count in one row of versions.
    async fn register(l: &Lab, seed: u8, version: i32) -> ReleaseKey {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let pq = MlDsaKey::from_seed(&[seed; 32]);
        let mut kids = vec![];
        for (n, public, alg) in [
            (0, key.verifying_key().as_bytes().to_vec(), PRIMARY_ALG),
            (1, pq.public_key(), ALG),
        ] {
            let kid = signing_kid(KeyRole::Release, version + n, &public);
            let (s, v) = adm(
                &l.admin,
                Method::POST,
                "/api/v1/key-manifests/offline-keys",
                Some(json!({"role": "release", "public_key": b64(&public), "kid": kid, "algorithm": alg})),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            kids.push(kid);
        }
        ReleaseKey {
            key,
            kid: kids[0].clone(),
            pq,
            pq_kid: kids[1].clone(),
        }
    }

    fn sign(&self, version: &str) -> Envelope {
        let mut env = self.sign_primary(version);
        env.add_mldsa(&self.pq_kid, &self.pq).unwrap();
        env
    }

    fn sign_primary(&self, version: &str) -> Envelope {
        let now = Utc::now();
        let release = AgentRelease {
            format: RELEASE_FORMAT.into(),
            tenant_id: DEFAULT_TENANT_ID,
            version: version.into(),
            issued_at: now,
            expires_at: now + chrono::Duration::days(90),
            packages: vec![ReleasePackage {
                flavour: "deb-x86_64".into(),
                sha256: "a".repeat(64),
                size: 1,
                os: vec![],
            }],
            notes: None,
        };
        Envelope::sign(PayloadType::AgentRelease, &self.kid, &self.key, &release).unwrap()
    }
}

/// What the server says to a signed release. Its package was never uploaded, so one signed with a
/// key the server takes is refused for the package.
async fn offer(l: &Lab, env: &Envelope) -> String {
    let (s, v) = adm(
        &l.admin,
        Method::POST,
        "/api/v1/agent-releases/signed",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    v["error"]["message"].as_str().unwrap().to_string()
}

/// The offline release key and its ML-DSA partner: replaced by a second pair, then a third in a
/// hurry. A device takes releases of the old pair during the overlap and none afterwards.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn release_keys_roll(opts: PgPoolOptions, connect: PgConnectOptions) {
    const TAKEN: &str = "neither uploaded";
    let pool = guarded(opts, connect).await;
    let l = setup(&pool, &Kek::generate_spec("kek-1")).await;
    let first = ReleaseKey::register(&l, 41, 1).await;
    publish_manifest(&l).await;
    for kid in [&first.kid, &first.pq_kid] {
        step(&l.admin, kid, "activate").await;
    }
    publish_manifest(&l).await;
    let mut agent = enroll(&l).await;
    let old = first.sign("27.1.1");
    let opens = |a: &Agent, e: &Envelope| a.trust.open::<AgentRelease>(e, Utc::now());
    assert_eq!(opens(&agent, &old).unwrap().version, "27.1.1");
    assert!(offer(&l, &old).await.contains(TAKEN));
    // The partner is in use, so its signature is not optional.
    assert!(matches!(
        opens(&agent, &first.sign_primary("27.1.1")),
        Err(VerifyError::MissingSignature(_))
    ));

    // Routine: announced, switched, both good during the overlap, then the old pair is retired.
    let second = ReleaseKey::register(&l, 42, 3).await;
    let new = second.sign("27.2.1");
    assert!(offer(&l, &new).await.contains("activate it"));
    publish_manifest(&l).await;
    for kid in [&second.kid, &second.pq_kid] {
        step(&l.admin, kid, "activate").await;
    }
    publish_manifest(&l).await;
    sync(&l, &mut agent).await;
    for e in [&old, &new] {
        opens(&agent, e).unwrap();
        assert!(offer(&l, e).await.contains(TAKEN));
    }
    for kid in [&first.kid, &first.pq_kid] {
        step(&l.admin, kid, "retire").await;
    }
    publish_manifest(&l).await;
    sync(&l, &mut agent).await;
    assert!(opens(&agent, &old).is_err());
    assert!(offer(&l, &old).await.contains("is retired"));
    opens(&agent, &new).unwrap();

    // Leaked: revoked in one step with its replacement.
    let third = ReleaseKey::register(&l, 43, 5).await;
    publish_manifest(&l).await;
    revoke(&l.admin, &second.kid, &third.kid).await;
    revoke(&l.admin, &second.pq_kid, &third.pq_kid).await;
    publish_manifest(&l).await;
    sync(&l, &mut agent).await;
    assert!(matches!(opens(&agent, &new), Err(VerifyError::Revoked(_))));
    assert!(offer(&l, &new).await.contains("is revoked"));
    let last = third.sign("27.2.2");
    assert_eq!(opens(&agent, &last).unwrap().version, "27.2.2");
    assert!(offer(&l, &last).await.contains(TAKEN));
    audit_chain_holds(&pool).await;
}

/// The publisher's index key that automatic agent releases rest on: a second one is pinned beside
/// it and listed by the next key manifest, then the first one is revoked.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn publisher_keys_roll(opts: PgPoolOptions, connect: PgConnectOptions) {
    use mdm_core::updates::{open_index_trusted, sign_index};
    let pool = guarded(opts, connect).await;
    let l = setup(&pool, &Kek::generate_spec("kek-1")).await;
    let (first, second) = (
        SigningKey::from_bytes(&[51; 32]),
        SigningKey::from_bytes(&[52; 32]),
    );
    let pin = |name: &str, k: &SigningKey| format!("{name}:{}", b64(k.verifying_key().as_bytes()));
    // Pins `keys` and registers those the server doesn't have yet.
    let register = |keys: String| {
        let admin = &l.admin;
        async move {
            let body = json!({"values": {"agent_source.keys": keys}});
            let (s, v) = adm(admin, Method::PATCH, "/api/v1/settings", Some(body)).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            let uri = "/api/v1/key-manifests/publisher-keys";
            let (s, v) = adm(admin, Method::POST, uri, None).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            let added = v["added"].as_array().unwrap().clone();
            assert_eq!(added.len(), 1, "{v}");
            added[0]["kid"].as_str().unwrap().to_string()
        }
    };
    let now = Utc::now();
    let index = serde_json::to_vec(&json!({
        "format": "agent_index@1", "serial": 1,
        "published_at": now, "expires_at": now + chrono::Duration::days(30),
        "agents": [{"version": "99.0.0", "packages": [
            {"flavour": "deb-x86_64", "sha256": "a".repeat(64), "size": 1, "url": "a.deb"},
        ]}],
    }))
    .unwrap();
    // The manifest's name of the key that made the device believe the index, if any.
    let believed = |a: &Agent, name: &str, k: &SigningKey| {
        open_index_trusted(&a.trust, &index, &sign_index(&index, name, k), Utc::now())
            .ok()
            .map(|(_, kid)| kid)
    };

    let old = register(pin("index-1", &first)).await;
    publish_manifest(&l).await;
    let mut agent = enroll(&l).await;
    assert_eq!(believed(&agent, "index-1", &first), Some(old.clone()));
    assert_eq!(believed(&agent, "index-2", &second), None);

    // Registered, the second key counts only once the trust root signed a manifest with it.
    let both = format!("{},{}", pin("index-1", &first), pin("index-2", &second));
    let new = register(both).await;
    assert_ne!(old, new);
    sync(&l, &mut agent).await;
    assert_eq!(believed(&agent, "index-2", &second), None);
    publish_manifest(&l).await;
    sync(&l, &mut agent).await;
    assert_eq!(believed(&agent, "index-1", &first), Some(old.clone()));
    assert_eq!(believed(&agent, "index-2", &second), Some(new.clone()));

    // The first one is over.
    let uri = format!("/api/v1/keys/{old}/revoke");
    let body = json!({"reason": "drill"});
    let (s, v) = adm(&l.admin, Method::POST, &uri, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    publish_manifest(&l).await;
    sync(&l, &mut agent).await;
    assert_eq!(believed(&agent, "index-1", &first), None);
    assert_eq!(believed(&agent, "index-2", &second), Some(new));
    audit_chain_holds(&pool).await;
}
