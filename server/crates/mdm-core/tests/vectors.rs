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
