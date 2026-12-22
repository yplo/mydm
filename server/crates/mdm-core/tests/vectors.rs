// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Shared test vectors (schema/test-vectors/). The Java agent's tests read
//! the same files, so both implementations agree byte for byte.
//!
//! Regenerate after an intended change with `MDM_WRITE_VECTORS=1 cargo test -p mdm-core --test vectors`.

use ed25519_dalek::SigningKey;
use mdm_core::canonical::canonicalize;
use mdm_core::envelope::{
    b64, Envelope, KeyManifest, ManifestKey, RootKey, TrustStore, KEY_MANIFEST_FORMAT,
};
use mdm_core::keys::{signing_kid, KeyRole, KeyStatus, PayloadType};
use mdm_core::policy::{
    merge, GroupManifest, PolicyRef, PolicyVersion, GROUP_MANIFEST_FORMAT, POLICY_FORMAT,
};
use mdm_core::unlock::unlock_code;
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use std::path::PathBuf;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../schema/test-vectors")
}

fn check(name: &str, v: &Value) {
    let path = dir().join(name);
    let text = serde_json::to_string_pretty(v).unwrap() + "\n";
    if std::env::var_os("MDM_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(dir()).unwrap();
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let held = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("missing {path:?}; run with MDM_WRITE_VECTORS=1"));
    assert_eq!(
        held.replace("\r\n", "\n"),
        text,
        "{name} differs from the generated vectors"
    );
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn canonical_json() {
    let cases = [
        json!({"b": 2, "a": {"d": [3, 2, 1], "c": "x"}}),
        json!({"\u{E000}": 1, "\u{1F600}": 2, "a": 3}),
        json!(["tab\tquote\"back\\slash", "ctl\u{1}", "é€😀", "/"]),
        json!([
            0,
            -1,
            1.5,
            1e30,
            1e-7,
            0.002,
            9007199254740991i64,
            100,
            333333333.3333333
        ]),
        json!({"empty": {}, "list": [], "t": true, "f": false, "n": null}),
    ];
    let v: Vec<Value> = cases
        .iter()
        .map(|c| json!({"input": c, "canonical": String::from_utf8(canonicalize(c).unwrap()).unwrap()}))
        .collect();
    check(
        "canonical-json.json",
        &json!({"description": "RFC 8785 canonical form (docs/contracts/v1.md §2)", "cases": v}),
    );
}

#[test]
fn offline_unlock() {
    let secret = [0x42u8; 32];
    let device = "0193a5b0-0000-7000-8000-000000000001";
    let mut cases = vec![];
    for (action, challenge) in [
        ("exit_kiosk", "12345678"),
        ("unenroll", "12345678"),
        ("exit_kiosk", "00000001"),
        ("reset_passcode", "99999999"),
        ("exit_lost_mode", "31415926"),
    ] {
        cases.push(json!({"device_id": device, "action": action, "challenge": challenge, "code": unlock_code(&secret, device, action, challenge)}));
    }
    check(
        "offline-unlock.json",
        &json!({"description": "unlock@1 codes (docs/contracts/v1.md §10)", "secret_b64url": b64(&secret), "cases": cases}),
    );
}

#[test]
fn breakglass_codes() {
    use mdm_core::unlock::{breakglass_hash, breakglass_normalise};
    let device = "0193a5b0-0000-7000-8000-000000000001";
    let mut cases = vec![];
    for (action, typed) in [
        ("exit_kiosk", "0123456789ABCDEFGHJK"),
        ("unenroll", "mnpqr-stvwx-yz012-34567"),
        ("reset_passcode", "OIL00 11111 22222 33333"),
        ("exit_lost_mode", "ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ"),
    ] {
        let code = breakglass_normalise(typed).expect("valid code");
        cases.push(json!({"device_id": device, "action": action, "typed": typed, "normalised": code, "hash": breakglass_hash(device, action, &code)}));
    }
    check(
        "breakglass.json",
        &json!({"description": "breakglass@1 code hashes (docs/contracts/v1.md §27.3)", "invalid": ["UUUUU-ABCDE-FGHJK-MNPQR", "0123456789ABCDEFGHJ", "0123456789ABCDEFGHJK0"], "cases": cases}),
    );
}

#[test]
fn envelopes_and_manifest() {
    let (root_k, policy_k, command_k) = (key(1), key(2), key(3));
    let root_kid = signing_kid(KeyRole::TrustRoot, 1, root_k.verifying_key().as_bytes());
    let policy_kid = signing_kid(KeyRole::Policy, 1, policy_k.verifying_key().as_bytes());
    let command_kid = signing_kid(KeyRole::Command, 1, command_k.verifying_key().as_bytes());
    let t = |s: &str| s.parse().unwrap();
    let mk = |kid: &str, role, k: &SigningKey| ManifestKey {
        kid: kid.into(),
        role,
        alg: "ed25519".into(),
        public_key: b64(k.verifying_key().as_bytes()),
        status: KeyStatus::Active,
        valid_from: t("2026-11-01T00:00:00Z"),
        valid_until: t("2028-11-01T00:00:00Z"),
    };
    let root = RootKey {
        kid: root_kid.clone(),
        alg: "ed25519".into(),
        public_key: b64(root_k.verifying_key().as_bytes()),
        status: KeyStatus::Active,
    };
    let manifest = KeyManifest {
        format: KEY_MANIFEST_FORMAT.into(),
        tenant_id: DEFAULT_TENANT_ID,
        version: 1,
        issued_at: t("2026-11-25T00:00:00Z"),
        trust_roots: vec![root.clone()],
        keys: vec![
            mk(&policy_kid, KeyRole::Policy, &policy_k),
            mk(&command_kid, KeyRole::Command, &command_k),
        ],
        revoked: vec![],
        require_algs: vec![],
    };
    let manifest_env =
        Envelope::sign(PayloadType::KeyManifest, &root_kid, &root_k, &manifest).unwrap();

    let policy: PolicyVersion = serde_json::from_value(json!({
        "format": POLICY_FORMAT, "tenant_id": DEFAULT_TENANT_ID, "policy_id": "0193a5b0-0000-7000-8000-0000000000p1".replace("p1", "a1"),
        "version": 1, "name": "Front desk", "published_at": "2026-11-25T00:00:00Z",
        "settings": [
            {"type": "android.password@1", "id": "default", "platforms": ["android"], "scope": "device",
             "value": {"passwordMinimumLength": 6, "passwordQuality": "NUMERIC_COMPLEX"}},
            {"type": "android.screen_lock@1", "value": {"maximumTimeToLock": "60000"}}
        ]
    }))
    .unwrap();
    let policy_env =
        Envelope::sign(PayloadType::PolicyVersion, &policy_kid, &policy_k, &policy).unwrap();
    let group = GroupManifest {
        format: GROUP_MANIFEST_FORMAT.into(),
        tenant_id: DEFAULT_TENANT_ID,
        group_id: "0193a5b0-0000-7000-8000-0000000000b1".parse().unwrap(),
        revision: 1,
        issued_at: t("2026-11-25T00:00:00Z"),
        policies: vec![PolicyRef {
            policy_id: policy.policy_id,
            version: 1,
            priority: 100,
            sha256: policy_env.payload_sha256().unwrap(),
        }],
    };
    let group_env =
        Envelope::sign(PayloadType::GroupManifest, &policy_kid, &policy_k, &group).unwrap();
    let command_env = Envelope::sign(
        PayloadType::Command,
        &command_kid,
        &command_k,
        &json!({"format": "command@1", "tenant_id": DEFAULT_TENANT_ID, "device_id": "0193a5b0-0000-7000-8000-000000000001",
                "command_id": "0193a5b0-0000-7000-8000-0000000000c1", "type": "lock", "params": {},
                "issued_at": "2026-11-25T00:00:00Z", "expires_at": "2026-11-26T00:00:00Z"}),
    )
    .unwrap();
    // A command signed by the policy key: valid signature, wrong role.
    let wrong_role = Envelope::sign(
        PayloadType::Command,
        &policy_kid,
        &policy_k,
        &json!({"format": "command@1"}),
    )
    .unwrap();
    let mut tampered = policy_env.clone();
    tampered.payload = b64(&{
        let mut p = policy_env.payload_bytes().unwrap();
        let i = p.iter().position(|&b| b == b'6').unwrap();
        p[i] = b'4';
        p
    });

    // Sanity: the vectors verify here before Java relies on them.
    let mut store = TrustStore::new(DEFAULT_TENANT_ID, vec![root.clone()]);
    store.accept_manifest(&manifest_env).unwrap();
    let now = t("2026-12-01T00:00:00Z");
    store.verify(&policy_env, now).unwrap();
    store.verify(&group_env, now).unwrap();
    store.verify(&command_env, now).unwrap();
    assert!(store.verify(&wrong_role, now).is_err());
    assert!(store.verify(&tampered, now).is_err());
    let merged = merge(
        &group.policies,
        std::slice::from_ref(&policy),
        Platform::Android,
    );

    check(
        "envelopes.json",
        &json!({
            "description": "envelope@1, key_manifest@1, policy@1, group_manifest@1, command@1 and the merged-policy hash (docs/contracts/v1.md §3-6). Keys are Ed25519 from 32-byte seeds of 0x01 (root), 0x02 (policy), 0x03 (command).",
            "tenant_id": DEFAULT_TENANT_ID,
            "verify_at": "2026-12-01T00:00:00Z",
            "trust_roots": [root],
            "key_manifest": manifest_env,
            "valid": {"policy_version": policy_env, "group_manifest": group_env, "command": command_env},
            "invalid": {"wrong_role": wrong_role, "tampered": tampered},
            "merged_policy_sha256": merged.sha256().unwrap(),
            "merged_settings_canonical": String::from_utf8(mdm_core::canonical::to_canonical(&merged.settings.iter().map(|m| &m.setting).collect::<Vec<_>>()).unwrap()).unwrap()
        }),
    );
}

#[test]
fn vault_seal() {
    use mdm_core::vault::{aad, open, public_key_of, seal_with};
    let secret = [0x42u8; 32];
    let pk = public_key_of(&secret);
    let device: uuid::Uuid = "019ac000-0000-7000-8000-000000000001".parse().unwrap();
    let a = aad(DEFAULT_TENANT_ID, device, "builtin");
    let s = seal_with(
        "vault-1-0000000000000000",
        &pk,
        &a,
        b"Correct-Horse-9-Battery",
        [0x11u8; 32],
        [0x22u8; 24],
    );
    assert_eq!(open(&secret, &s, &a).unwrap(), b"Correct-Horse-9-Battery");
    check(
        "vault-seal.json",
        &json!({"description": "vault_seal@1 (docs/contracts/v1.md §13): X25519 + HKDF-SHA256 + XChaCha20-Poly1305",
            "vault_secret_b64url": b64(&secret), "vault_public_b64url": b64(&pk),
            "ephemeral_secret_b64url": b64(&[0x11u8; 32]),
            "tenant_id": DEFAULT_TENANT_ID, "device_id": device, "account": "builtin", "aad": a,
            "plaintext": "Correct-Horse-9-Battery", "sealed": s}),
    );
}

/// Dual signing with ML-DSA-65 (docs/contracts/v1.md §29): roots and keys of both algorithms, a
/// key manifest that requires ML-DSA (signed by both roots), a dual-signed policy, and the cases a
/// verifier must refuse.
#[test]
fn dual_signing() {
    use mdm_core::pq::{MlDsaKey, ALG};
    let t = |s: &str| s.parse().unwrap();
    let (root_k, policy_k) = (key(1), key(2));
    let (root_q, policy_q) = (
        MlDsaKey::from_seed(&[0x21; 32]),
        MlDsaKey::from_seed(&[0x22; 32]),
    );
    let root_kid = signing_kid(KeyRole::TrustRoot, 1, root_k.verifying_key().as_bytes());
    let root_q_kid = signing_kid(KeyRole::TrustRoot, 2, &root_q.public_key());
    let policy_kid = signing_kid(KeyRole::Policy, 1, policy_k.verifying_key().as_bytes());
    let policy_q_kid = signing_kid(KeyRole::Policy, 2, &policy_q.public_key());
    let roots = vec![
        RootKey {
            kid: root_kid.clone(),
            alg: "ed25519".into(),
            public_key: b64(root_k.verifying_key().as_bytes()),
            status: KeyStatus::Active,
        },
        RootKey {
            kid: root_q_kid.clone(),
            alg: ALG.into(),
            public_key: b64(&root_q.public_key()),
            status: KeyStatus::Active,
        },
    ];
    let mk = |kid: &str, alg: &str, pk: Vec<u8>| ManifestKey {
        kid: kid.into(),
        role: KeyRole::Policy,
        alg: alg.into(),
        public_key: b64(&pk),
        status: KeyStatus::Active,
        valid_from: t("2026-11-01T00:00:00Z"),
        valid_until: t("2028-11-01T00:00:00Z"),
    };
    let manifest = KeyManifest {
        format: KEY_MANIFEST_FORMAT.into(),
        tenant_id: DEFAULT_TENANT_ID,
        version: 1,
        issued_at: t("2026-12-04T00:00:00Z"),
        trust_roots: roots.clone(),
        keys: vec![
            mk(
                &policy_kid,
                "ed25519",
                policy_k.verifying_key().as_bytes().to_vec(),
            ),
            mk(&policy_q_kid, ALG, policy_q.public_key()),
        ],
        revoked: vec![],
        require_algs: vec![ALG.into()],
    };
    let mut manifest_env =
        Envelope::sign(PayloadType::KeyManifest, &root_kid, &root_k, &manifest).unwrap();
    manifest_env.add_mldsa(&root_q_kid, &root_q).unwrap();
    // The same keys without `require_algs`: the active ML-DSA keys alone make ML-DSA mandatory.
    let implicit = KeyManifest {
        require_algs: vec![],
        ..manifest.clone()
    };
    let mut implicit_env =
        Envelope::sign(PayloadType::KeyManifest, &root_kid, &root_k, &implicit).unwrap();
    implicit_env.add_mldsa(&root_q_kid, &root_q).unwrap();
    let body =
        json!({"format": "policy@1", "tenant_id": DEFAULT_TENANT_ID, "version": 1, "settings": []});
    let single = Envelope::sign(PayloadType::PolicyVersion, &policy_kid, &policy_k, &body).unwrap();
    let mut dual = single.clone();
    dual.add_mldsa(&policy_q_kid, &policy_q).unwrap();
    let mut bad_pq = dual.clone();
    let mut raw = mdm_core::envelope::unb64(&bad_pq.sigs[0].sig).unwrap();
    raw[0] ^= 1;
    bad_pq.sigs[0].sig = b64(&raw);

    let mut store = TrustStore::new(DEFAULT_TENANT_ID, roots.clone());
    store.accept_manifest(&manifest_env).unwrap();
    let now = t("2026-12-05T00:00:00Z");
    store.verify(&dual, now).unwrap();
    assert!(store.verify(&single, now).is_err());
    assert!(store.verify(&bad_pq, now).is_err());
    let mut implicit_store = TrustStore::new(DEFAULT_TENANT_ID, roots.clone());
    implicit_store.accept_manifest(&implicit_env).unwrap();
    implicit_store.verify(&dual, now).unwrap();
    assert!(implicit_store.verify(&single, now).is_err());

    check(
        "dual-signing.json",
        &json!({
            "description": "Dual signing with Ed25519 and ML-DSA-65 (docs/contracts/v1.md §29). Ed25519 keys from 32-byte seeds 0x01 (root) and 0x02 (policy); ML-DSA-65 keys from FIPS 204 seeds of 0x21 (root) and 0x22 (policy). The manifest requires ml-dsa-65 and is signed by both roots. A verifier must accept `valid` and refuse every `invalid` envelope (missing_ml_dsa: only Ed25519 while the manifest requires ML-DSA; bad_ml_dsa: the ML-DSA signature altered). Both keys are checked: with `key_manifest_without_require` (no require_algs, the same active ML-DSA keys) `missing_ml_dsa` is refused as well.",
            "tenant_id": DEFAULT_TENANT_ID,
            "verify_at": "2026-12-05T00:00:00Z",
            "trust_roots": roots,
            "key_manifest": manifest_env,
            "key_manifest_without_require": implicit_env,
            "valid": {"policy_version": dual},
            "invalid": {"missing_ml_dsa": single, "bad_ml_dsa": bad_pq}
        }),
    );
}

/// Business hours and activity holds (`mdm_core::update_schedule`); the Android agent's
/// `UpdateScheduleTest` replays these.
#[test]
fn update_schedule() {
    use mdm_core::update_schedule::{decide, week_minute, Activity, Kind, Schedule};
    let quiet = json!({"business_hours": [{"days": ["mon", "tue", "wed", "thu", "fri"], "start": "08:00", "end": "18:00"},
                                       {"days": ["sat"], "start": "22:00", "end": "02:00"}]});
    let window = json!({"maintenance_windows": [{"days": ["sun"], "start": "01:00", "end": "05:00"}],
                        "max_deferral_hours": 48, "security_max_deferral_hours": 6,
                        "applies_to": {"agent_updates": false},
                        "hold_while": {"user_active_minutes": 15, "fullscreen": false}});
    let now = "2026-12-07T12:00:00Z";
    let cases = [
        (Value::Null, "os", false, None, (0, 9, 0), json!({})),
        (quiet.clone(), "os", false, None, (0, 9, 0), json!({})),
        (quiet.clone(), "app", false, None, (4, 17, 59), json!({})),
        (quiet.clone(), "app", false, None, (4, 18, 0), json!({})),
        (quiet.clone(), "restart", false, None, (6, 1, 30), json!({})),
        (
            quiet.clone(),
            "driver",
            false,
            Some("2026-12-04T11:00:00Z"),
            (0, 9, 0),
            json!({}),
        ),
        (
            quiet.clone(),
            "os",
            true,
            Some("2026-12-06T11:00:00Z"),
            (0, 9, 0),
            json!({}),
        ),
        (
            quiet.clone(),
            "os",
            false,
            Some("2026-12-06T11:00:00Z"),
            (0, 9, 0),
            json!({}),
        ),
        (
            quiet.clone(),
            "app",
            false,
            None,
            (0, 20, 0),
            json!({"idle_secs": 120}),
        ),
        (
            quiet.clone(),
            "app",
            false,
            None,
            (0, 20, 0),
            json!({"idle_secs": 1200, "fullscreen": true}),
        ),
        (
            quiet.clone(),
            "app",
            false,
            None,
            (0, 20, 0),
            json!({"call": true}),
        ),
        (
            quiet.clone(),
            "app",
            false,
            None,
            (0, 20, 0),
            json!({"on_battery": true}),
        ),
        (
            quiet.clone(),
            "app",
            false,
            None,
            (0, 20, 0),
            json!({"idle_secs": 1200, "fullscreen": false, "call": false, "on_battery": false}),
        ),
        (window.clone(), "os", false, None, (5, 23, 0), json!({})),
        (window.clone(), "os", false, None, (6, 2, 0), json!({})),
        (
            window.clone(),
            "os",
            false,
            None,
            (6, 2, 0),
            json!({"idle_secs": 600}),
        ),
        (
            window.clone(),
            "os",
            false,
            None,
            (6, 2, 0),
            json!({"idle_secs": 1200, "fullscreen": true}),
        ),
        (window.clone(), "agent", false, None, (5, 23, 0), json!({})),
        (
            window.clone(),
            "os",
            true,
            Some("2026-12-07T05:00:00Z"),
            (5, 23, 0),
            json!({}),
        ),
    ];
    let now_t: chrono::DateTime<chrono::Utc> = now.parse().unwrap();
    let out: Vec<Value> = cases
        .into_iter()
        .map(|(setting, kind, security, since, (d, h, m), activity)| {
            let s = (!setting.is_null()).then(|| Schedule::from_value(&setting));
            let k: Kind = serde_json::from_value(json!(kind)).unwrap();
            let a: Activity = serde_json::from_value(activity.clone()).unwrap();
            let since_t = since.map(|x: &str| x.parse().unwrap());
            let lm = week_minute(d, h, m);
            let decision = decide(s.as_ref(), k, security, since_t, now_t, lm, &a);
            json!({"setting": setting, "kind": kind, "security": security, "since": since,
                   "now": now, "local_minute": lm, "activity": activity,
                   "expected": serde_json::to_value(&decision).unwrap()})
        })
        .collect();
    check("update-schedule.json", &json!({"cases": out}));
}

/// Asking before updates and restarts (`mdm_core::install_prompts`, contract §56); the Android
/// agent's `InstallPromptsTest` replays these.
#[test]
fn install_prompts() {
    use mdm_core::install_prompts::{decide, later, Facts, Kind, Prompts, State};
    let now = "2026-12-21T10:00:00Z";
    let none = json!({});
    let busy = json!({"in_use": true});
    let short = json!({"max_snoozes": 1, "deadline_hours": 4, "countdown_minutes": 30, "restart_min_battery": 50});
    let asked = json!({"first": "2026-12-21T09:00:00Z"});
    let snoozed = json!({"first": "2026-12-21T07:30:00Z", "snoozes": 1,
                         "snoozed_at": "2026-12-21T09:30:00Z", "until": "2026-12-21T10:30:00Z"});
    let counting = json!({"first": "2026-12-18T10:00:00Z", "countdown_at": "2026-12-21T09:50:00Z"});
    let over = json!({"first": "2026-12-18T09:00:00Z", "countdown_at": "2026-12-21T09:45:00Z"});
    let accepted = json!({"accepted": ["app:com.example.notes:7", "restart"]});
    // Set back by a year while it was put off for four hours.
    let clock_back = json!({"first": "2027-12-20T10:00:00Z", "snoozes": 2,
                            "snoozed_at": "2027-12-21T08:00:00Z", "until": "2027-12-21T12:00:00Z"});
    let cases = [
        ("first question", &none, "app", &none, busy.clone()),
        (
            "nobody is using it",
            &none,
            "app",
            &none,
            json!({"in_use": false}),
        ),
        ("not known never holds", &none, "app", &none, none.clone()),
        (
            "a restart always asks",
            &none,
            "restart",
            &none,
            json!({"in_use": false}),
        ),
        ("asked before", &none, "app", &asked, busy.clone()),
        (
            "no snoozes in the policy",
            &json!({"max_snoozes": 0}),
            "app",
            &asked,
            busy.clone(),
        ),
        ("put off", &none, "app", &snoozed, busy.clone()),
        (
            "put off holds while locked too",
            &none,
            "app",
            &snoozed,
            json!({"in_use": false}),
        ),
        (
            "put off, the countdown comes first",
            &short,
            "app",
            &json!({"first": "2026-12-21T06:30:00Z", "snoozes": 1, "snoozed_at": "2026-12-21T09:30:00Z", "until": "2026-12-21T10:30:00Z"}),
            busy.clone(),
        ),
        (
            "snooze over",
            &none,
            "app",
            &json!({"first": "2026-12-21T07:30:00Z", "snoozes": 3, "snoozed_at": "2026-12-21T09:00:00Z", "until": "2026-12-21T10:00:00Z"}),
            busy.clone(),
        ),
        (
            "clock set back while put off",
            &none,
            "app",
            &clock_back,
            busy.clone(),
        ),
        (
            "countdown begins",
            &none,
            "app",
            &json!({"first": "2026-12-18T10:10:00Z"}),
            busy.clone(),
        ),
        (
            "the schedule waited long enough",
            &none,
            "app",
            &none,
            json!({"in_use": true, "overdue": true}),
        ),
        (
            "overdue, nobody is using it",
            &none,
            "app",
            &none,
            json!({"in_use": false, "overdue": true}),
        ),
        ("countdown runs", &none, "app", &counting, busy.clone()),
        (
            "countdown, then put away",
            &none,
            "app",
            &counting,
            json!({"in_use": false}),
        ),
        (
            "countdown of a restart",
            &none,
            "restart",
            &counting,
            json!({"in_use": false, "battery": 80}),
        ),
        ("time is up", &none, "app", &over, busy.clone()),
        (
            "time is up, battery low",
            &none,
            "restart",
            &over,
            json!({"battery": 12, "charging": false}),
        ),
        (
            "time is up, on the charger",
            &none,
            "restart",
            &over,
            json!({"battery": 12, "charging": true}),
        ),
        ("accepted", &none, "app", &accepted, busy.clone()),
        (
            "accepted restart",
            &none,
            "restart",
            &accepted,
            json!({"battery": 30}),
        ),
        (
            "accepted restart, battery low",
            &short,
            "restart",
            &accepted,
            json!({"battery": 49}),
        ),
        (
            "another version than the accepted one",
            &none,
            "other",
            &accepted,
            busy.clone(),
        ),
    ];
    let t: chrono::DateTime<chrono::Utc> = now.parse().unwrap();
    let out: Vec<Value> = cases
        .into_iter()
        .map(|(name, setting, what, state, facts)| {
            let (kind, item) = match what {
                "restart" => (Kind::Restart, "restart"),
                "other" => (Kind::App, "app:com.example.notes:8"),
                _ => (Kind::App, "app:com.example.notes:7"),
            };
            let p = Prompts::from_value(setting);
            let st: State = serde_json::from_value(state.clone()).unwrap();
            let f: Facts = serde_json::from_value(facts.clone()).unwrap();
            let offers: Vec<Value> = later(&p, &st, t, 18 * 60)
                .into_iter()
                .map(|(l, until)| json!({"later": l, "until": until}))
                .collect();
            json!({"name": name, "setting": setting, "kind": kind, "item": item, "state": state,
                   "now": now, "facts": facts, "expected": decide(&p, kind, item, &st, t, &f),
                   "minute_of_day": 18 * 60, "later": offers})
        })
        .collect();
    check("install-prompts.json", &json!({"cases": out}));
}

/// User settings sync `user_sync@1` (docs/contracts/v1.md §36): a vault made from a fixed seed,
/// its password and recovery code, the item ID of a natural key, and a sealed item. Readers check
/// they open the header with the password and the code, compute the same item ID, open the item,
/// and refuse it under another version.
#[test]
fn user_sync() {
    use mdm_core::user_sync::crypto::{new_vault, unlock_password, unlock_recovery, Kdf, Owner};
    use mdm_core::user_sync::ItemPlain;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    let mut rng = StdRng::seed_from_u64(31);
    let o = Owner {
        tenant: DEFAULT_TENANT_ID,
        user: "019ac000-0000-7000-8000-0000000000aa".parse().unwrap(),
    };
    let kdf = Kdf::new(&mut rng, 65_536, 3, 1);
    let password = "correct horse battery staple";
    let (header, u, code) = new_vault(&mut rng, o, password, kdf, true).unwrap();
    let code = code.unwrap();
    let item = ItemPlain {
        provider: "git.credentials@1".into(),
        key: "https://gitlab.example.org/alice".into(),
        value: json!({"username": "alice", "secret": "glpat-example-0000"}),
        value_by_platform: Default::default(),
        platforms: vec![],
        modified_at: "2026-12-05T08:00:00Z".into(),
        device: "019ac000-0000-7000-8000-000000000001".into(),
        deleted: false,
        history: vec![],
    };
    let item_id = u.item_id(&item.provider, &item.key);
    let sealed = u.seal_item(&mut rng, o, &item_id, 1, &item);
    let again = unlock_password(o, &header, password).unwrap();
    assert_eq!(again.open_item(o, &item_id, 1, &sealed).unwrap(), item);
    assert!(again.open_item(o, &item_id, 2, &sealed).is_err());
    assert!(unlock_recovery(o, &header, &code).is_ok());
    check(
        "user-sync.json",
        &json!({"description": "user_sync@1 (docs/contracts/v1.md §36): Argon2id + HKDF-SHA256 + XChaCha20-Poly1305 vault, item IDs and sealed items",
            "tenant_id": o.tenant, "user_id": o.user, "password": password,
            "recovery_code": code.display(), "header": header,
            "item": item, "item_id": item_id, "version": 1, "sealed": sealed,
            "aad_item": mdm_core::user_sync::crypto::item_aad(o, &header.vault_id, &item_id, 1, "udk-1")}),
    );
}

/// Install plans `plan_approval@1` (docs/contracts/v1.md §38): which items a merged policy names,
/// and a signed answer checked with the trust roots and key manifest of `envelopes.json` (command
/// key from seed 0x03). Readers name the same items, accept the answer for the device, nonce and
/// hash it was made for before `expires_at`, and refuse the invalid cases.
#[test]
fn install_plan() {
    use mdm_core::install_plan::{
        build_answer, named_items, verify, HoldReason, PlanItem, PlanRequest, FORMAT,
    };
    use mdm_core::policy::Setting;
    let (root_k, policy_k, command_k) = (key(1), key(2), key(3));
    let root_kid = signing_kid(KeyRole::TrustRoot, 1, root_k.verifying_key().as_bytes());
    let policy_kid = signing_kid(KeyRole::Policy, 1, policy_k.verifying_key().as_bytes());
    let command_kid = signing_kid(KeyRole::Command, 1, command_k.verifying_key().as_bytes());
    let h = |c: char| c.to_string().repeat(64);
    let settings: Vec<Setting> = serde_json::from_value(json!([
        {"type": "desktop.applications@1", "id": "notepad", "value": {"name": "Notepad++", "action": "install", "format": "msi", "version": "8.7.1", "mdm": {"sha256": h('a'), "size": 4096}}},
        {"type": "desktop.applications@1", "id": "old", "value": {"name": "Old", "action": "remove", "format": "msi", "mdm": {"sha256": h('b')}}},
        {"type": "desktop.store_app@1", "id": "meld", "value": {"name": "Meld", "format": "deb", "version": "3.22", "mdm": {"sha256": h('c'), "size": 10}}},
        {"type": "desktop.app_upgrade@1", "id": "7zip", "value": {"name": "7-Zip", "format": "msi", "version": "24.08", "detect": {}, "mdm": {"sha256": h('d')}}},
        {"type": "android.applications@1", "id": "maps", "value": {"packageName": "org.maps", "installType": "FORCE_INSTALLED", "mdm": {"versionCode": 1201, "sha256": h('e'), "size": 77}}},
        {"type": "android.applications@1", "id": "play", "value": {"packageName": "com.play", "installType": "FORCE_INSTALLED"}},
        {"type": "android.applications@1", "id": "blocked", "value": {"packageName": "com.bad", "installType": "BLOCKED", "mdm": {"sha256": h('f')}}},
        {"type": "windows.updates@1", "value": {"mdm": {"sha256": h('1')}, "install": [{"update_id": "AB12CD34-0000-4000-8000-000000000001", "files": []}]}},
        {"type": "windows.driver_updates@1", "value": {"drivers": [
            {"update_id": "0f0e0d0c-0000-4000-8000-000000000002", "version": "31.0.15.5222", "hardware_ids": ["PCI\\VEN_10DE"], "action": "install", "sha256": h('2'), "size": 5},
            {"update_id": "0f0e0d0c-0000-4000-8000-000000000003", "version": "1.0", "hardware_ids": ["X"], "action": "uninstall"}]}},
        {"type": "linux.apk_package@1", "id": "htop", "value": {"name": "htop", "package_name": "htop", "version": "3.3.0-r0", "mdm": {"sha256": h('3')}}},
        {"type": "desktop.runtime@1", "id": "vcredist-x64", "value": {"name": "Visual C++ runtime (x64)", "runtime": "vcredist", "arch": "x64", "format": "exe", "version": "14.52.37029.0", "mdm": {"sha256": h('5'), "size": 6}}},
        {"type": "linux.k3s@1", "id": "k3s", "value": {"version": "v1.37.3+k3s1", "mdm": {"sha256": h('6'), "size": 7}}},
        {"type": "mdm.install_plan@1", "value": {"mode": "require", "approval_hours": 6}}
    ]))
    .unwrap();
    let named = named_items(&settings);
    assert_eq!(named.len(), 9, "{named:?}");
    let device: uuid::Uuid = "0193a5b0-0000-7000-8000-000000000001".parse().unwrap();
    let mut items: Vec<PlanItem> = named[..3].to_vec();
    items.push(PlanItem {
        kind: mdm_core::install_plan::Kind::Agent,
        id: "msi-x86_64".into(),
        version: Some("26.12.6".into()),
        sha256: Some(h('9')),
        size: Some(1),
    });
    let req = PlanRequest {
        v: 1,
        nonce: b64(&[7; 16]),
        merged_policy_sha256: h('4'),
        items: items.clone(),
    };
    let t = |s: &str| s.parse().unwrap();
    let mut n = 0;
    let answer = build_answer(
        DEFAULT_TENANT_ID,
        device,
        &req,
        t("2026-12-06T08:00:00Z"),
        6,
        |_| {
            n += 1;
            match n {
                2 => Err((HoldReason::RolloutHalted, None)),
                4 => Err((HoldReason::NotYet, Some(t("2026-12-06T09:00:00Z")))),
                _ => Ok(()),
            }
        },
    );
    assert_eq!(answer.format, FORMAT);
    let approval =
        Envelope::sign(PayloadType::PlanApproval, &command_kid, &command_k, &answer).unwrap();
    let wrong_role =
        Envelope::sign(PayloadType::PlanApproval, &policy_kid, &policy_k, &answer).unwrap();
    let mut other = answer.clone();
    other.device_id = "0193a5b0-0000-7000-8000-000000000002".parse().unwrap();
    let wrong_device =
        Envelope::sign(PayloadType::PlanApproval, &command_kid, &command_k, &other).unwrap();
    let mut short = answer.clone();
    short.held.pop();
    let incomplete =
        Envelope::sign(PayloadType::PlanApproval, &command_kid, &command_k, &short).unwrap();

    // Sanity against the manifest of envelopes.json.
    let held: Value =
        serde_json::from_str(&std::fs::read_to_string(dir().join("envelopes.json")).unwrap())
            .unwrap();
    let roots: Vec<RootKey> = serde_json::from_value(held["trust_roots"].clone()).unwrap();
    assert_eq!(roots[0].kid, root_kid);
    let manifest: Envelope = serde_json::from_value(held["key_manifest"].clone()).unwrap();
    let mut store = TrustStore::new(DEFAULT_TENANT_ID, roots);
    store.accept_manifest(&manifest).unwrap();
    let now = t("2026-12-06T10:00:00Z");
    verify(&store, &approval, device, &req, now).unwrap();
    for bad in [&wrong_role, &wrong_device, &incomplete] {
        assert!(verify(&store, bad, device, &req, now).is_err());
    }
    assert!(verify(&store, &approval, device, &req, t("2026-12-06T14:00:00Z")).is_err());

    check(
        "install-plan.json",
        &json!({
            "description": "Install plans plan_approval@1 (docs/contracts/v1.md §38): the items a merged policy names (named_items), and a signed answer to a plan, checked with trust_roots and key_manifest from envelopes.json.",
            "settings": settings,
            "named_items": named,
            "device_id": device,
            "request": req,
            "verify_at": "2026-12-06T10:00:00Z",
            "expired_at": "2026-12-06T14:00:00Z",
            "valid": approval,
            "approved": answer.approved,
            "held": answer.held,
            "invalid": {"wrong_role": wrong_role, "wrong_device": wrong_device, "incomplete": incomplete}
        }),
    );
}

/// Shared backoff and busy answers (`mdm_core::backoff`, contract §37); the Android agent's
/// `BackoffTest` replays these.
#[test]
fn backoff() {
    use mdm_core::backoff::{after_busy, delay};
    let mut delays = vec![];
    for (start, cap) in [
        (60u64, 3600u64),
        (60, 259_200),
        (15, 900),
        (100, 100),
        (0, 0),
    ] {
        for failures in [0u32, 1, 2, 3, 7, 12, 50] {
            for unit in [0.0, 0.25, 0.5, 0.999] {
                delays.push(json!({
                    "start": start, "cap": cap, "failures": failures, "unit": unit,
                    "delay": delay(start, cap, failures, unit),
                }));
            }
        }
    }
    let mut busy = vec![];
    for (retry_after, backoff) in [(0u64, 0u64), (30, 600), (120, 60), (300, 60), (86_400, 0)] {
        for unit in [0.0, 0.5, 0.999] {
            busy.push(json!({
                "retry_after": retry_after, "backoff": backoff, "unit": unit,
                "wait": after_busy(retry_after, backoff, unit),
            }));
        }
    }
    check("backoff.json", &json!({"delays": delays, "busy": busy}));
}

/// Counting the time without contact (`mdm_core::contact_loss`, contract §57); the Android agent's
/// `ContactLossTest` replays these.
#[test]
fn contact_loss() {
    use mdm_core::contact_loss::{Clock, Count, Setting};
    const DAY: i64 = 24 * 3600;
    // (operation, start of the machine, monotonic days, system clock days)
    type Step = (&'static str, &'static str, i64, i64);
    let cases: [(&str, serde_json::Value, &[Step]); 7] = [
        (
            "defaults: a notice after 30 days, never a lock",
            json!({}),
            &[
                ("tick", "a", 29, 1029),
                ("tick", "a", 30, 1030),
                ("tick", "a", 900, 1900),
            ],
        ),
        (
            "the lock after a week of notice, ended by a contact",
            json!({"notice_after_days": 10, "lock_after_days": 20}),
            &[
                ("tick", "a", 9, 1009),
                ("tick", "a", 10, 1010),
                ("tick", "a", 19, 1019),
                ("tick", "a", 20, 1020),
                ("contact", "a", 21, 1021),
                ("tick", "a", 30, 1030),
                ("tick", "a", 31, 1031),
            ],
        ),
        (
            "asleep past both limits: the notice still comes first",
            json!({"notice_after_days": 90, "lock_after_days": 14}),
            &[
                ("tick", "a", 60, 1060),
                ("tick", "a", 66, 1066),
                ("tick", "a", 67, 1067),
            ],
        ),
        (
            "an offline code ends the lock until the next contact",
            json!({"notice_after_days": 1, "lock_after_days": 14}),
            &[
                ("tick", "a", 1, 1001),
                ("tick", "a", 14, 1014),
                ("release", "a", 14, 1014),
                ("tick", "a", 100, 1100),
                ("contact", "a", 101, 1101),
                ("tick", "a", 102, 1102),
                ("tick", "a", 115, 1115),
            ],
        ),
        (
            "the system clock moved while running: ignored",
            json!({"notice_after_days": 5}),
            &[
                ("tick", "a", 1, 9000),
                ("tick", "a", 4, 0),
                ("tick", "a", 5, 1005),
            ],
        ),
        (
            "restarts: at most 7 days each, and nothing for a clock set back",
            json!({"notice_after_days": 14, "lock_after_days": 21}),
            &[
                ("tick", "b", 0, 4650),
                ("tick", "c", 0, 0),
                ("tick", "d", 0, 3),
                ("tick", "e", 0, 400),
                ("tick", "f", 0, 407),
            ],
        ),
        (
            "numbers outside the range are brought into it",
            json!({"notice_after_days": 0, "lock_after_days": 2}),
            &[
                ("tick", "a", 1, 1001),
                ("tick", "a", 13, 1013),
                ("tick", "a", 14, 1014),
            ],
        ),
    ];
    let cases: Vec<_> = cases
        .into_iter()
        .map(|(name, value, steps)| {
            let s = Setting::from_value(&value);
            let at = |run: &str, mono: i64, wall: i64| Clock {
                run: run.into(),
                mono: (mono * DAY) as u64,
                wall: wall * DAY,
            };
            let mut c = Count::new(1000 * DAY, &at("a", 0, 1000));
            let steps: Vec<_> = steps
                .iter()
                .map(|(op, run, mono, wall)| {
                    let k = at(run, *mono, *wall);
                    match *op {
                        "contact" => c = Count::new(k.wall, &k),
                        "release" => c.released = true,
                        _ => {}
                    }
                    let stage = c.step(&k, Some(&s));
                    json!({"op": op, "run": run, "mono": k.mono, "wall": k.wall,
                           "counted": c.counted_secs, "stage": stage})
                })
                .collect();
            json!({"name": name, "value": value,
                   "start": {"run": "a", "mono": 0, "wall": 1000 * DAY}, "steps": steps})
        })
        .collect();
    check("contact-loss.json", &json!({ "cases": cases }));
}

/// Storage budget and pruning plan (`mdm_core::storage`); the Android agent's `StorageTest`
/// replays these.
#[test]
fn storage_plan() {
    use mdm_core::storage::{plan, BudgetConfig, Category, Item, Usage, GIB};
    const MIB: u64 = 1 << 20;
    let configs = [
        BudgetConfig::default(),
        BudgetConfig {
            fixed_bytes: 100 * MIB,
            ..BudgetConfig::default()
        },
        BudgetConfig {
            free_percent: 10,
            min_free_bytes: 512 * MIB,
            ..BudgetConfig::default()
        },
        BudgetConfig {
            free_percent: 0,
            start_percent: 0,
            stop_percent: 200,
            ..BudgetConfig::default()
        },
        BudgetConfig {
            free_percent: 250,
            start_percent: 50,
            stop_percent: 60,
            fixed_bytes: 0,
            min_free_bytes: 0,
        },
    ];
    let items = |n: u64| -> Vec<Item> {
        let cats = [
            Category::InfoLog,
            Category::Cache,
            Category::DebugLog,
            Category::AuditSegment,
        ];
        (0..n)
            .map(|i| Item {
                category: cats[(i % 4) as usize],
                id: format!("item-{i}"),
                bytes: (i + 1) * 7 * MIB,
                at: 1_000 + ((i * 37) % 11) as i64,
                protected: i % 5 == 3,
                archived: i % 2 == 1,
            })
            .collect()
    };
    let mut cases = vec![];
    for cfg in &configs {
        for (own, free) in [
            (50 * MIB, 10 * GIB),
            (95 * MIB, 0),
            (300 * MIB, GIB),
            (90 * MIB, 3 * GIB),
            (0, 0),
        ] {
            for pruning in [false, true] {
                for allow_audit in [false, true] {
                    let list = items(12);
                    let usage = Usage {
                        own_bytes: own,
                        free_bytes: free,
                    };
                    let b = cfg.budget(usage);
                    let p = plan(cfg, usage, &list, pruning, allow_audit);
                    cases.push(json!({
                        "config": cfg, "own_bytes": own, "free_bytes": free,
                        "pruning": pruning, "allow_audit": allow_audit,
                        "items": list.iter().map(|i| json!({
                            "category": i.category, "id": i.id, "bytes": i.bytes, "at": i.at,
                            "protected": i.protected, "archived": i.archived,
                        })).collect::<Vec<_>>(),
                        "limit_bytes": b.limit_bytes, "start_bytes": b.start_bytes, "stop_bytes": b.stop_bytes,
                        "delete": p.delete, "freed_bytes": p.freed_bytes,
                        "still_over": p.still_over, "pause_collection": p.pause_collection,
                    }));
                }
            }
        }
    }
    check("storage-plan.json", &json!({ "cases": cases }));
}

/// The signed list of trusted root CAs (docs/contracts/v1.md §50). The certificates are stand-ins:
/// the check compares hashes and leaves X.509 to the agents' TLS code.
#[test]
fn server_trust() {
    use mdm_core::envelope::VerifyError;
    use mdm_core::secrets::sha256_hex;
    use mdm_core::server_trust::{accept, RootStatus};
    let t = |s: &str| s.parse().unwrap();
    let (root_k, policy_k, command_k) = (key(1), key(2), key(3));
    let root_kid = signing_kid(KeyRole::TrustRoot, 1, root_k.verifying_key().as_bytes());
    let policy_kid = signing_kid(KeyRole::Policy, 1, policy_k.verifying_key().as_bytes());
    let command_kid = signing_kid(KeyRole::Command, 1, command_k.verifying_key().as_bytes());
    let mk = |kid: &str, role, k: &SigningKey| ManifestKey {
        kid: kid.into(),
        role,
        alg: "ed25519".into(),
        public_key: b64(k.verifying_key().as_bytes()),
        status: KeyStatus::Active,
        valid_from: t("2026-11-01T00:00:00Z"),
        valid_until: t("2028-11-01T00:00:00Z"),
    };
    let root = RootKey {
        kid: root_kid.clone(),
        alg: "ed25519".into(),
        public_key: b64(root_k.verifying_key().as_bytes()),
        status: KeyStatus::Active,
    };
    let manifest = KeyManifest {
        format: KEY_MANIFEST_FORMAT.into(),
        tenant_id: DEFAULT_TENANT_ID,
        version: 1,
        issued_at: t("2026-11-25T00:00:00Z"),
        trust_roots: vec![root.clone()],
        keys: vec![
            mk(&policy_kid, KeyRole::Policy, &policy_k),
            mk(&command_kid, KeyRole::Command, &command_k),
        ],
        revoked: vec![],
        require_algs: vec![],
    };
    let manifest_env =
        Envelope::sign(PayloadType::KeyManifest, &root_kid, &root_k, &manifest).unwrap();

    let entry = |der: &[u8], status: &str| {
        let std_b64 = b64(der).replace('-', "+").replace('_', "/");
        let pad = "=".repeat((4 - std_b64.len() % 4) % 4);
        json!({"sha256": sha256_hex(der), "status": status, "later": true,
            "certificate_pem": format!("-----BEGIN CERTIFICATE-----\n{std_b64}{pad}\n-----END CERTIFICATE-----\n")})
    };
    let (old, new) = (b"old root \xff\xfe certificate", b"new root certificate");
    let list = |tenant: uuid::Uuid, version: i64, roots: Value| {
        json!({"format": "server_trust@1", "tenant_id": tenant, "version": version,
            "issued_at": "2026-11-25T00:00:00Z", "roots": roots, "later": 1})
    };
    let sign =
        |v: &Value| Envelope::sign(PayloadType::ServerTrust, &policy_kid, &policy_k, v).unwrap();
    let me = DEFAULT_TENANT_ID;
    let announced = sign(&list(
        me,
        2,
        json!([
            entry(old, "active"),
            entry(new, "next"),
            entry(b"x", "not_known_yet")
        ]),
    ));
    let switched = sign(&list(
        me,
        3,
        json!([entry(new, "active"), entry(old, "retiring")]),
    ));
    let retired = sign(&list(me, 4, json!([entry(new, "active")])));
    // §50.1 `revoked`: a leaked intermediate, refused in any chain from now on.
    let leaked = sha256_hex(b"leaked intermediate certificate");
    // §50.6: its key too, so a re-signed copy (another certificate hash) is refused as well.
    let leaked_key = sha256_hex(b"leaked intermediate public key");
    let with_revoked = |version: i64, revoked: Value| {
        let mut v = list(me, version, json!([entry(new, "active")]));
        v["revoked"] = revoked;
        v
    };
    let revoking = sign(&with_revoked(
        5,
        json!([{"sha256": leaked.to_uppercase(), "spki_sha256": leaked_key.to_uppercase(), "later": true}]),
    ));
    let mut wrong_hash = entry(new, "active");
    wrong_hash["sha256"] = json!(sha256_hex(old));
    let invalid = json!({
        "wrong_role": Envelope::sign(PayloadType::ServerTrust, &command_kid, &command_k, &list(me, 5, json!([entry(new, "active")]))).unwrap(),
        "wrong_tenant": sign(&list("0193a5b0-0000-7000-8000-0000000000ff".parse().unwrap(), 5, json!([entry(new, "active")]))),
        "wrong_format": sign(&{ let mut v = list(me, 5, json!([entry(new, "active")])); v["format"] = json!("server_trust@2"); v }),
        "wrong_hash": sign(&list(me, 5, json!([wrong_hash]))),
        "no_usable_root": sign(&list(me, 5, json!([entry(new, "revoked")]))),
        "empty": sign(&list(me, 5, json!([]))),
        "version_zero": sign(&list(me, 0, json!([entry(new, "active")]))),
        "revoked_not_a_hash": sign(&with_revoked(6, json!([{"sha256": "abc"}]))),
        "revoked_and_trusted": sign(&with_revoked(6, json!([{"sha256": sha256_hex(new)}]))),
        "revoked_key_not_a_hash": sign(&with_revoked(6, json!([{"sha256": leaked, "spki_sha256": "abc"}]))),
    });
    // Checked while version 3 is held.
    let while_held = json!({
        "downgrade": announced,
        "conflict": sign(&list(me, 3, json!([entry(old, "active")]))),
    });

    let mut store = TrustStore::new(me, vec![root.clone()]);
    store.accept_manifest(&manifest_env).unwrap();
    let now = t("2026-12-01T00:00:00Z");
    let first = accept(&store, None, &announced, now).unwrap().unwrap();
    let pins: Vec<_> = first.list.trusted().map(|r| r.sha256.clone()).collect();
    assert_eq!(pins, [sha256_hex(old), sha256_hex(new)]);
    assert_eq!(first.list.roots[2].status, RootStatus::Unknown);
    assert!(accept(&store, Some(&first), &announced, now)
        .unwrap()
        .is_none());
    let held = accept(&store, Some(&first), &switched, now)
        .unwrap()
        .unwrap();
    assert_eq!(held.list.version, 3);
    assert!(held.list.revoked.is_empty());
    let last = accept(&store, Some(&held), &retired, now).unwrap().unwrap();
    let last = accept(&store, Some(&last), &revoking, now)
        .unwrap()
        .unwrap();
    assert_eq!(last.list.revoked_sha256(), std::slice::from_ref(&leaked));
    assert_eq!(
        last.list.revoked_spki_sha256(),
        std::slice::from_ref(&leaked_key)
    );
    for (name, env) in invalid.as_object().unwrap() {
        let env: Envelope = serde_json::from_value(env.clone()).unwrap();
        assert!(accept(&store, None, &env, now).is_err(), "{name}");
    }
    let env = |v: &Value| serde_json::from_value::<Envelope>(v.clone()).unwrap();
    assert!(matches!(
        accept(&store, Some(&held), &env(&while_held["downgrade"]), now),
        Err(VerifyError::Downgrade { held: 3, got: 2 })
    ));
    assert!(matches!(
        accept(&store, Some(&held), &env(&while_held["conflict"]), now),
        Err(VerifyError::Conflict(3))
    ));
    // Another payload type never passes for a list.
    let policy_env = Envelope::sign(
        PayloadType::PolicyVersion,
        &policy_kid,
        &policy_k,
        &list(me, 5, json!([entry(new, "active")])),
    )
    .unwrap();
    assert!(accept(&store, None, &policy_env, now).is_err());

    check(
        "server-trust.json",
        &json!({"description": "server_trust@1 (docs/contracts/v1.md §50): accept the valid lists in order, each pins the hashes beside it and refuses those in `revoked` (none when absent, lowercase) and any certificate whose key is in `revoked_keys` (§50.6, lowercase); refuse every invalid one with nothing held, and every while_held one after `switched`. Keys as in envelopes.json. The certificates are stand-ins, not X.509.",
            "tenant_id": me, "verify_at": "2026-12-01T00:00:00Z", "trust_roots": [root], "key_manifest": manifest_env,
            "valid": [
                {"name": "announced", "version": 2, "envelope": announced, "pins": [sha256_hex(old), sha256_hex(new)]},
                {"name": "switched", "version": 3, "envelope": switched, "pins": [sha256_hex(new), sha256_hex(old)]},
                {"name": "retired", "version": 4, "envelope": retired, "pins": [sha256_hex(new)]},
                {"name": "revoking", "version": 5, "envelope": revoking, "pins": [sha256_hex(new)], "revoked": [leaked], "revoked_keys": [leaked_key]}],
            "invalid": invalid, "while_held": while_held}),
    );
}

/// Compliance checks on Android phones (docs/contracts/v1.md §55): the Java twin evaluates the same
/// profiles over the same facts and must come to the same report and the same fixes.
#[test]
fn android_compliance() {
    use mdm_core::compliance::setting::ComplianceSetting;
    use mdm_core::compliance::{
        evaluate, remediation_plan, FileInfo, Observed, Probe, ProbeError, RegistryHive,
        ServiceInfo,
    };

    /// A made-up phone: fact -> number, text, null (not there), `{"unsupported"}` or `{"error"}`.
    struct Phone(Value);
    type Read<T> = Result<Option<T>, ProbeError>;
    impl Probe for Phone {
        fn registry(&mut self, _: RegistryHive, _: &str, _: Option<&str>) -> Read<Observed> {
            unreachable!("not applicable on a phone")
        }
        fn file(&mut self, _: &str, _: bool) -> Read<FileInfo> {
            unreachable!("not applicable on a phone")
        }
        fn service(&mut self, _: &str) -> Read<ServiceInfo> {
            unreachable!("not applicable on a phone")
        }
        fn sysctl(&mut self, _: &str) -> Read<String> {
            unreachable!("not applicable on a phone")
        }
        fn package(&mut self, _: &str) -> Read<String> {
            unreachable!("not applicable on a phone")
        }
        fn android(&mut self, fact: &str) -> Read<Observed> {
            let why = |v: &Value| v.as_str().unwrap().to_string();
            match &self.0[fact] {
                Value::Null => Ok(None),
                Value::Number(n) => Ok(Some(Observed::Int(n.as_i64().unwrap()))),
                Value::String(s) => Ok(Some(Observed::Text(s.clone()))),
                v if v.get("unsupported").is_some() => {
                    Err(ProbeError::Unsupported(why(&v["unsupported"])))
                }
                v => Err(ProbeError::Failed(why(&v["error"]))),
            }
        }
    }

    let rule = |id: &str, fact: &str, expect: Value| {
        json!({"id": id, "title": id,
               "check": {"type": "android", "fact": fact, "expect": expect}})
    };
    let fixed = |mut r: Value, ty: &str, value: Value| {
        r["remediation"] = json!({"setting_type": ty, "value": value});
        r
    };
    let restrictions = "android.restrictions@1";
    let mut rules = vec![
        rule(
            "patch",
            "os.patch_age_days",
            json!({"op": "at_most", "value": 90}),
        ),
        rule("sdk", "os.sdk", json!({"op": "at_least", "value": 31})),
        fixed(
            rule(
                "lock-time",
                "screen_lock.timeout_seconds",
                json!({"op": "between", "min": 1, "max": 120}),
            ),
            "android.screen_lock@1",
            json!({"maximumTimeToLock": "120000"}),
        ),
        fixed(
            rule(
                "debugging",
                "developer.usb_debugging",
                json!({"op": "equals", "value": "off"}),
            ),
            restrictions,
            json!({"debuggingFeaturesAllowed": false}),
        ),
        fixed(
            rule(
                "safe-boot",
                "restriction:safeBootDisabled",
                json!({"op": "equals", "value": "yes"}),
            ),
            restrictions,
            json!({"safeBootDisabled": true, "debuggingFeaturesAllowed": true}),
        ),
        rule(
            "encrypted",
            "encryption",
            json!({"op": "one_of", "values": ["file_based", "active"]}),
        ),
        rule(
            "not-orange",
            "boot.verified_state",
            json!({"op": "not_equals", "value": "orange"}),
        ),
        rule("no-game", "app:org.example.game", json!({"op": "absent"})),
        rule("has-vpn", "app:org.example.vpn", json!({"op": "exists"})),
        rule(
            "vpn-two",
            "app:org.example.vpn",
            json!({"op": "contains", "text": "2."}),
        ),
        rule(
            "locked",
            "boot.bootloader_locked",
            json!({"op": "set_equals", "values": ["YES"]}),
        ),
        rule(
            "newer-op",
            "os.sdk",
            json!({"op": "looks_like", "value": 1}),
        ),
        rule(
            "text-number",
            "encryption",
            json!({"op": "at_least", "value": 1}),
        ),
    ];
    for (id, check) in [
        (
            "newer-check",
            json!({"type": "weather", "expect": {"op": "sunny"}}),
        ),
        (
            "windows-check",
            json!({"type": "registry", "hive": "HKLM", "key": "A", "expect": {"op": "exists"}}),
        ),
        (
            "linux-check",
            json!({"type": "sysctl", "key": "a.b", "expect": {"op": "equals", "value": 0}}),
        ),
    ] {
        rules.push(json!({"id": id, "title": id, "check": check}));
    }
    let mut elsewhere = rule(
        "elsewhere",
        "os.sdk",
        json!({"op": "at_least", "value": 99}),
    );
    elsewhere["platforms"] = json!(["linux"]);
    rules.push(elsewhere);

    let good = json!({
        "os.patch_age_days": 30, "os.sdk": 35, "screen_lock.timeout_seconds": 60,
        "developer.usb_debugging": "off", "restriction:safeBootDisabled": "yes",
        "encryption": "file_based", "boot.verified_state": "green", "boot.bootloader_locked": "yes",
        "app:org.example.vpn": "2.4",
    });
    let bad = json!({
        "os.patch_age_days": 400, "os.sdk": 28, "screen_lock.timeout_seconds": 0,
        "developer.usb_debugging": "on", "restriction:safeBootDisabled": "no",
        "encryption": "inactive", "boot.verified_state": "orange", "boot.bootloader_locked": "no",
        "app:org.example.game": "1.0",
    });
    let unsure = json!({
        "os.patch_age_days": {"error": "no patch date"}, "os.sdk": "35", "screen_lock.timeout_seconds": " 60 ",
        "developer.usb_debugging": {"unsupported": "not read on a personal phone"},
        "restriction:safeBootDisabled": "yes", "encryption": "active",
        "boot.verified_state": {"unsupported": "no key attestation"}, "boot.bootloader_locked": " yes,",
        "app:org.example.vpn": "12.1",
    });
    let device = "0190aaaa-0000-7000-8000-000000000001";
    let now = "2026-12-20T10:00:00Z";
    let tailoring = json!([
        {"rule_id": "patch", "reason": "slow vendor", "expect": {"op": "at_most", "value": 500}},
        {"rule_id": "sdk", "reason": "old phones", "enabled": false},
        {"rule_id": "lock-time", "reason": "shorter", "remediation_value": {"maximumTimeToLock": "30000"}},
        {"rule_id": "encrypted", "reason": "off", "enabled": false},
        {"rule_id": "encrypted", "reason": "and on again", "enabled": true},
    ]);
    let exceptions = json!([
        {"rule_id": "not-orange", "reason": "developer's phone", "approved_by": "ann",
         "expires_at": "2027-01-01T00:00:00Z", "device_ids": [device.to_uppercase()]},
        {"rule_id": "no-game", "reason": "ended", "approved_by": "ann", "expires_at": "2026-12-20T10:00:00Z"},
        {"rule_id": "locked", "reason": "another phone", "approved_by": "ann",
         "expires_at": "2027-01-01T00:00:00Z", "device_ids": ["0190aaaa-0000-7000-8000-000000000002"]},
        {"rule_id": "has-vpn", "reason": "not yet", "approved_by": "bob", "expires_at": "2027-06-30T12:30:00Z"},
    ]);
    let mut cases = vec![];
    for (name, tailoring, exceptions) in [
        ("plain", json!([]), json!([])),
        ("tailored", tailoring, exceptions),
    ] {
        let value = json!({"mode": "enforce", "check_interval_hours": 12, "exceptions": exceptions,
            "profile": {"id": "phones", "version": 7, "name": "Phones", "rules": rules, "tailoring": tailoring}});
        let s: ComplianceSetting = serde_json::from_value(value.clone()).unwrap();
        s.validate().unwrap();
        for (phone, facts) in [("good", &good), ("bad", &bad), ("unsure", &unsure)] {
            let report = evaluate(
                &s.profile,
                Platform::Android,
                &mut Phone(facts.clone()),
                &s.exceptions_for(device),
                now.parse().unwrap(),
            );
            cases.push(json!({
                "name": format!("{name}, {phone}"), "value": value, "facts": facts,
                "plan": remediation_plan(&s.profile, &report), "report": report,
            }));
        }
    }
    check(
        "android-compliance.json",
        &json!({"device_id": device, "now": now, "cases": cases}),
    );
}
