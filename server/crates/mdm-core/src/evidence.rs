// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed compliance evidence reports for auditors (`compliance_evidence@1`, contract §30;
//! docs/design/compliance-configuration.md, "Signed evidence reports").
//!
//! The server writes the report files (CSV), lists each file's SHA-256 and size in a
//! `compliance_evidence@1` payload and signs it with the tenant's online **command** key, the
//! key that already signs the server's statements (commands, approvals, timestamps). The bundle
//! carries the key manifests that list that key, so an auditor checks it offline with nothing
//! but the tenant's trust root public key, obtained from the owner out of band: root → key
//! manifest → command key → payload → file hashes. [`verify_bundle`] does all of it; the
//! `mydmctl compliance verify-evidence` command runs it on a downloaded zip.

use crate::envelope::{parse_payload, Envelope, RootKey, TrustStore, VerifyError};
use crate::keys::PayloadType;
use crate::secrets::sha256_hex;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use uuid::Uuid;

/// `format` of the bundle file (`evidence.json` in the zip).
pub const BUNDLE_FORMAT: &str = "compliance_evidence_bundle@1";
/// Name of the bundle inside the zip.
pub const BUNDLE_FILE: &str = "evidence.json";

/// One report file the signature covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceFile {
    pub name: String,
    pub sha256: String,
    pub size: u64,
    /// Data rows (CSV lines after the header).
    #[serde(default)]
    pub rows: u64,
}

/// The signed statement (`compliance_evidence@1`). Readers ignore unknown fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidencePayload {
    pub v: u32,
    pub tenant_id: Uuid,
    /// What the report holds: `compliance_results` (each device's latest result of every rule).
    pub kind: String,
    /// Server time the data was read and signed.
    pub generated_at: DateTime<Utc>,
    /// Who asked for it, as in the audit log (`local:3`, `token:…`, `oidc:…`).
    pub generated_by: String,
    /// Filters the report was made with (`group_id`, `profile_id`, `framework`), as given.
    #[serde(default)]
    pub filters: BTreeMap<String, Value>,
    /// Devices in the report and how many of them were compliant, not compliant or unknown.
    #[serde(default)]
    pub totals: BTreeMap<String, u64>,
    pub files: Vec<EvidenceFile>,
    /// Key manifest version current when signing.
    pub key_manifest_version: i64,
}

/// `evidence.json`: the signed payload and the manifests an auditor needs to check it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bundle {
    pub format: String,
    pub evidence: Envelope,
    /// Every key manifest of the tenant up to the one current at signing, oldest first, so a
    /// verifier holding any of the tenant's roots (old or new) walks forward to it.
    pub key_manifests: Vec<Envelope>,
}

/// What a successful check found.
#[derive(Debug, Clone)]
pub struct Verified {
    pub payload: EvidencePayload,
    /// Signing key.
    pub kid: String,
    /// Trust root that signed the first manifest of the walk.
    pub root_kid: String,
    pub key_manifest_version: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum EvidenceError {
    #[error("not a compliance evidence bundle (format `{0}`)")]
    Format(String),
    #[error("the evidence is signed as {0:?}, not as compliance evidence")]
    PayloadType(PayloadType),
    #[error("no key manifest in the bundle is signed by the trust roots given: {0}")]
    NoTrustedManifest(String),
    #[error("signature: {0}")]
    Signature(#[from] VerifyError),
    #[error("the evidence names key manifest {named} but the bundle's newest is {got}")]
    ManifestVersion { named: i64, got: i64 },
    #[error("the evidence is for tenant {got}, the trust roots for {want}")]
    Tenant { want: Uuid, got: Uuid },
    #[error("file `{0}` is listed in the evidence but missing")]
    MissingFile(String),
    #[error("file `{name}` was changed: SHA-256 {got}, signed {want}")]
    FileChanged {
        name: String,
        want: String,
        got: String,
    },
    #[error("file `{0}` is not covered by the signature")]
    UnsignedFile(String),
}

/// Checks a bundle and the report files beside it against `roots` (the auditor's copy of the
/// tenant's trust root public keys). `files` holds every other file of the zip by name; a file
/// that isn't listed in the signed payload is refused too, so nothing unsigned rides along.
pub fn verify_bundle(
    bundle: &Bundle,
    tenant_id: Uuid,
    roots: &[RootKey],
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Verified, EvidenceError> {
    if bundle.format != BUNDLE_FORMAT {
        return Err(EvidenceError::Format(bundle.format.clone()));
    }
    let env = &bundle.evidence;
    if env.payload_type != PayloadType::ComplianceEvidence {
        return Err(EvidenceError::PayloadType(env.payload_type));
    }
    // Unverified look at the payload for its time: keys are checked as valid when it was
    // signed (a report stays checkable after its key expired), never for revocation, which
    // TrustStore::verify checks against the newest manifest.
    let claimed: EvidencePayload = parse_payload(&env.payload_bytes()?)?;
    let (store, root_kid) = walk_manifests(&bundle.key_manifests, tenant_id, roots)?;
    let payload: EvidencePayload = parse_payload(&store.verify(env, claimed.generated_at)?)?;
    if payload != claimed {
        return Err(EvidenceError::Signature(VerifyError::BadSignature));
    }
    if payload.tenant_id != tenant_id {
        return Err(EvidenceError::Tenant {
            want: tenant_id,
            got: payload.tenant_id,
        });
    }
    let got = store.manifest_version();
    if payload.key_manifest_version > got {
        return Err(EvidenceError::ManifestVersion {
            named: payload.key_manifest_version,
            got,
        });
    }
    for f in &payload.files {
        let bytes = files
            .get(&f.name)
            .ok_or_else(|| EvidenceError::MissingFile(f.name.clone()))?;
        let h = sha256_hex(bytes);
        if h != f.sha256 || bytes.len() as u64 != f.size {
            return Err(EvidenceError::FileChanged {
                name: f.name.clone(),
                want: f.sha256.clone(),
                got: h,
            });
        }
    }
    if let Some(extra) = files
        .keys()
        .find(|n| !payload.files.iter().any(|f| &f.name == *n))
    {
        return Err(EvidenceError::UnsignedFile(extra.clone()));
    }
    Ok(Verified {
        kid: env.kid.clone(),
        root_kid,
        key_manifest_version: got,
        payload,
    })
}

/// Accepts the bundle's manifests with the given roots: from the newest one the roots sign
/// directly, walking forward to the last. Returns the store and the root that started it.
fn walk_manifests(
    manifests: &[Envelope],
    tenant_id: Uuid,
    roots: &[RootKey],
) -> Result<(TrustStore, String), EvidenceError> {
    let mut last_err = String::from("the bundle has no key manifest");
    for start in (0..manifests.len()).rev() {
        let mut store = TrustStore::new(tenant_id, roots.to_vec());
        let first = &manifests[start];
        if !roots.iter().any(|r| r.kid == first.kid) {
            continue;
        }
        match manifests[start..]
            .iter()
            .try_for_each(|m| store.accept_manifest(m).map(|_| ()))
        {
            Ok(()) => return Ok((store, first.kid.clone())),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(EvidenceError::NoTrustedManifest(last_err))
}

/// CSV field: quoted when it holds a comma, quote or line break; formula prefixes (`=`, `+`,
/// `-`, `@`) get a leading apostrophe so a spreadsheet shows device data as text.
pub fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@']) && s.parse::<f64>().is_err() {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// One CSV line (CRLF, as RFC 4180).
pub fn csv_line<I: IntoIterator<Item = S>, S: AsRef<str>>(fields: I) -> String {
    let mut out = fields
        .into_iter()
        .map(|f| csv_field(f.as_ref()))
        .collect::<Vec<_>>()
        .join(",");
    out.push_str("\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{b64, KeyManifest, ManifestKey, KEY_MANIFEST_FORMAT};
    use crate::keys::{KeyRole, KeyStatus};
    use ed25519_dalek::SigningKey;

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }
    fn root(k: &SigningKey, kid: &str) -> RootKey {
        RootKey {
            kid: kid.into(),
            alg: "ed25519".into(),
            public_key: b64(k.verifying_key().as_bytes()),
            status: KeyStatus::Active,
        }
    }
    fn manifest(
        version: i64,
        roots: Vec<RootKey>,
        cmd: &SigningKey,
        revoked: Vec<String>,
    ) -> KeyManifest {
        KeyManifest {
            format: KEY_MANIFEST_FORMAT.into(),
            tenant_id: crate::DEFAULT_TENANT_ID,
            version,
            issued_at: t("2026-12-01T00:00:00Z"),
            trust_roots: roots,
            keys: vec![ManifestKey {
                kid: "command-1".into(),
                role: KeyRole::Command,
                alg: "ed25519".into(),
                public_key: b64(cmd.verifying_key().as_bytes()),
                status: KeyStatus::Active,
                valid_from: t("2026-11-01T00:00:00Z"),
                valid_until: t("2027-01-01T00:00:00Z"),
            }],
            revoked,
            require_algs: vec![],
        }
    }

    struct Fixture {
        root1: SigningKey,
        root2: SigningKey,
        cmd: SigningKey,
        bundle: Bundle,
        files: BTreeMap<String, Vec<u8>>,
    }

    fn fixture() -> Fixture {
        let root1 = SigningKey::from_bytes(&[1; 32]);
        let root2 = SigningKey::from_bytes(&[2; 32]);
        let cmd = SigningKey::from_bytes(&[3; 32]);
        // Manifest 1 under root 1; manifest 2 (signed by root 1) rotates to root 2; manifest 3
        // is signed by root 2.
        let m1 = manifest(1, vec![root(&root1, "root-1")], &cmd, vec![]);
        let m2 = manifest(2, vec![root(&root2, "root-2")], &cmd, vec![]);
        let m3 = manifest(3, vec![root(&root2, "root-2")], &cmd, vec![]);
        let km = |m: &KeyManifest, k: &SigningKey, kid: &str| {
            Envelope::sign(PayloadType::KeyManifest, kid, k, m).unwrap()
        };
        let csv = csv_line(["device", "rule", "outcome"]) + &csv_line(["pc-1", "r1", "pass"]);
        let files = BTreeMap::from([("results.csv".to_string(), csv.into_bytes())]);
        let payload = EvidencePayload {
            v: 1,
            tenant_id: crate::DEFAULT_TENANT_ID,
            kind: "compliance_results".into(),
            generated_at: t("2026-12-05T02:00:00Z"),
            generated_by: "local:1".into(),
            filters: BTreeMap::new(),
            totals: BTreeMap::from([("devices".to_string(), 1)]),
            files: vec![EvidenceFile {
                name: "results.csv".into(),
                sha256: sha256_hex(&files["results.csv"]),
                size: files["results.csv"].len() as u64,
                rows: 1,
            }],
            key_manifest_version: 3,
        };
        let evidence =
            Envelope::sign(PayloadType::ComplianceEvidence, "command-1", &cmd, &payload).unwrap();
        let bundle = Bundle {
            format: BUNDLE_FORMAT.into(),
            evidence,
            key_manifests: vec![
                km(&m1, &root1, "root-1"),
                km(&m2, &root1, "root-1"),
                km(&m3, &root2, "root-2"),
            ],
        };
        Fixture {
            root1,
            root2,
            cmd,
            bundle,
            files,
        }
    }

    #[test]
    fn verifies_with_the_old_or_the_new_root() {
        let f = fixture();
        let tenant = crate::DEFAULT_TENANT_ID;
        let v = verify_bundle(&f.bundle, tenant, &[root(&f.root1, "root-1")], &f.files).unwrap();
        assert_eq!(v.root_kid, "root-1");
        assert_eq!(v.key_manifest_version, 3);
        assert_eq!(v.kid, "command-1");
        let v = verify_bundle(&f.bundle, tenant, &[root(&f.root2, "root-2")], &f.files).unwrap();
        assert_eq!(v.root_kid, "root-2");
        assert_eq!(v.payload.files[0].rows, 1);
    }

    #[test]
    fn refuses_changed_missing_or_extra_files_and_strangers() {
        let f = fixture();
        let tenant = crate::DEFAULT_TENANT_ID;
        let roots = [root(&f.root2, "root-2")];
        let mut changed = f.files.clone();
        changed.get_mut("results.csv").unwrap().push(b'x');
        assert!(matches!(
            verify_bundle(&f.bundle, tenant, &roots, &changed),
            Err(EvidenceError::FileChanged { .. })
        ));
        assert!(matches!(
            verify_bundle(&f.bundle, tenant, &roots, &BTreeMap::new()),
            Err(EvidenceError::MissingFile(_))
        ));
        let mut extra = f.files.clone();
        extra.insert("notes.txt".into(), b"hi".to_vec());
        assert!(matches!(
            verify_bundle(&f.bundle, tenant, &roots, &extra),
            Err(EvidenceError::UnsignedFile(_))
        ));
        let stranger = SigningKey::from_bytes(&[9; 32]);
        assert!(matches!(
            verify_bundle(&f.bundle, tenant, &[root(&stranger, "root-2")], &f.files),
            Err(EvidenceError::NoTrustedManifest(_))
        ));
        assert!(matches!(
            verify_bundle(&f.bundle, Uuid::nil(), &roots, &f.files),
            Err(EvidenceError::NoTrustedManifest(_))
        ));
    }

    #[test]
    fn refuses_a_forged_or_wrongly_typed_signature() {
        let f = fixture();
        let tenant = crate::DEFAULT_TENANT_ID;
        let roots = [root(&f.root2, "root-2")];
        // Signed by a key the manifest doesn't list.
        let mut forged = f.bundle.clone();
        let payload: EvidencePayload =
            parse_payload(&forged.evidence.payload_bytes().unwrap()).unwrap();
        let other = SigningKey::from_bytes(&[7; 32]);
        forged.evidence = Envelope::sign(
            PayloadType::ComplianceEvidence,
            "command-1",
            &other,
            &payload,
        )
        .unwrap();
        assert!(matches!(
            verify_bundle(&forged, tenant, &roots, &f.files),
            Err(EvidenceError::Signature(VerifyError::BadSignature))
        ));
        // A real command signature over another payload type is not evidence.
        let mut retyped = f.bundle.clone();
        retyped.evidence =
            Envelope::sign(PayloadType::Command, "command-1", &f.cmd, &payload).unwrap();
        assert!(matches!(
            verify_bundle(&retyped, tenant, &roots, &f.files),
            Err(EvidenceError::PayloadType(PayloadType::Command))
        ));
        // A revoked signing key, revoked in a later manifest the bundle carries.
        let mut revoked = f.bundle.clone();
        let m4 = manifest(
            4,
            vec![root(&f.root2, "root-2")],
            &f.cmd,
            vec!["command-1".into()],
        );
        revoked
            .key_manifests
            .push(Envelope::sign(PayloadType::KeyManifest, "root-2", &f.root2, &m4).unwrap());
        assert!(matches!(
            verify_bundle(&revoked, tenant, &roots, &f.files),
            Err(EvidenceError::Signature(VerifyError::Revoked(_)))
        ));
    }

    #[test]
    fn csv_quotes_and_defuses_formulas() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("=cmd()"), "'=cmd()");
        assert_eq!(csv_field("-5"), "-5");
        assert_eq!(csv_line(["a", "b"]), "a,b\r\n");
    }
}
