// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The recovery kit `recovery_kit@1` (docs/design/key-setup-and-upgrade-wizards.md, "The recovery
//! kit"): the offline keys of one server in one JSON document, encrypted with age to a passphrase
//! (scrypt), so `age -d` opens it on any machine and `mydmctl keytool kit-open` turns it back into
//! the files `keytool` uses. Readers ignore fields they don't know.

use crate::ca::RootCaFile;
use crate::keys::KeyFile;
use age::secrecy::SecretString;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

pub const FORMAT: &str = "recovery_kit@1";
/// scrypt work factor of new kits (2^18: about a second in a browser).
pub const WORK_FACTOR: u8 = 18;
/// The highest work factor a kit may ask for when opened (refuses files that would take hours).
pub const MAX_WORK_FACTOR: u8 = 22;
/// Shortest passphrase accepted for a new kit.
pub const MIN_PASSPHRASE: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Server {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Fingerprints {
    /// The Ed25519 trust root's key ID.
    #[serde(default)]
    pub trust_root: String,
    /// The root CA certificate's SHA-256 (the pin devices check).
    #[serde(default)]
    pub root_ca_sha256: String,
    /// The RSA root CA's SHA-256, when the kit has one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub root_ca_rsa_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Kit {
    pub format: String,
    pub made_at: String,
    #[serde(default)]
    pub server: Server,
    /// Trust roots as `keytool root-new` writes them (Ed25519, and ML-DSA-65 when made).
    pub trust_roots: Vec<KeyFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_ca: Option<RootCaFile>,
    /// The RSA 4096 root CA beside the ECDSA one (kits made from 16 Dec 2026 on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_ca_rsa: Option<RootCaFile>,
    /// Root CAs made later to replace one of the two above, in the order they were made (kits made
    /// in the browser's root rotation; `root_ca` and `root_ca_rsa` stay the first ones).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_root_cas: Vec<RootCaFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub release_keys: Vec<KeyFile>,
    #[serde(default)]
    pub fingerprints: Fingerprints,
    /// Fields this version doesn't know, kept so a kit that is extended and saved again loses nothing.
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

impl Kit {
    /// A kit for these keys, with its fingerprints filled in.
    pub fn new(
        made_at: &str,
        server: Server,
        trust_roots: Vec<KeyFile>,
        root_ca: Option<RootCaFile>,
        release_keys: Vec<KeyFile>,
    ) -> Self {
        let fingerprints = Fingerprints {
            trust_root: trust_roots
                .iter()
                .find(|k| k.alg == mdm_core::envelope::PRIMARY_ALG)
                .map(|k| k.kid.clone())
                .unwrap_or_default(),
            root_ca_sha256: root_ca
                .as_ref()
                .map(|r| r.sha256.clone())
                .unwrap_or_default(),
            root_ca_rsa_sha256: String::new(),
        };
        Kit {
            format: FORMAT.into(),
            made_at: made_at.into(),
            server,
            trust_roots,
            root_ca,
            root_ca_rsa: None,
            next_root_cas: vec![],
            release_keys,
            fingerprints,
            other: Default::default(),
        }
    }

    /// The same with an RSA root CA beside the ECDSA one.
    pub fn with_rsa_root(mut self, root: Option<RootCaFile>) -> Self {
        self.fingerprints.root_ca_rsa_sha256 =
            root.as_ref().map(|r| r.sha256.clone()).unwrap_or_default();
        self.root_ca_rsa = root;
        self
    }

    /// Every root CA in the kit, the first ones first.
    pub fn root_cas(&self) -> impl Iterator<Item = &RootCaFile> {
        self.root_ca
            .iter()
            .chain(&self.root_ca_rsa)
            .chain(&self.next_root_cas)
    }

    /// The kit with a next root added and everything else as it was, the old root's key included:
    /// it signs for devices that only know the old root until that one is retired.
    pub fn with_next_root(mut self, root: RootCaFile, made_at: &str) -> Result<Self> {
        if self.root_cas().any(|r| r.sha256 == root.sha256) {
            bail!("the kit holds this root CA already");
        }
        self.next_root_cas.push(root);
        self.made_at = made_at.into();
        Ok(self)
    }
}

/// Whether a passphrase is long enough for a new kit (characters, not bytes).
pub fn passphrase_ok(p: &str) -> bool {
    p.trim().chars().count() >= MIN_PASSPHRASE
}

/// Encrypts the kit to the passphrase (binary age file).
pub fn seal(kit: &Kit, passphrase: &str) -> Result<Vec<u8>> {
    if !passphrase_ok(passphrase) {
        bail!("the passphrase needs at least {MIN_PASSPHRASE} characters");
    }
    let mut r = age::scrypt::Recipient::new(SecretString::from(passphrase.to_owned()));
    r.set_work_factor(WORK_FACTOR);
    let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient))
        .context("setting up the encryption")?;
    let mut out = vec![];
    let mut w = enc.wrap_output(&mut out)?;
    w.write_all(&serde_json::to_vec_pretty(kit)?)?;
    w.finish()?;
    Ok(out)
}

/// Decrypts a kit and checks its format and keys.
pub fn open(file: &[u8], passphrase: &str) -> Result<Kit> {
    let dec = age::Decryptor::new(file).context("not a recovery kit (age file)")?;
    let mut id = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    id.set_max_work_factor(MAX_WORK_FACTOR);
    let mut r = dec
        .decrypt(std::iter::once(&id as &dyn age::Identity))
        .map_err(|_| anyhow::anyhow!("wrong passphrase, or not a recovery kit"))?;
    let mut json = vec![];
    r.read_to_end(&mut json)?;
    let kit: Kit = serde_json::from_slice(&json).context("the kit's contents are damaged")?;
    if kit.format != FORMAT {
        bail!("unsupported kit format {}", kit.format);
    }
    Ok(kit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::keys::KeyRole;

    fn kit() -> Kit {
        let root = crate::keys::from_seed(KeyRole::TrustRoot, 1, "ed25519", &[3; 32]).unwrap();
        let ca = crate::ca::new_root("Kit Root CA", 20).unwrap();
        Kit::new(
            "2026-12-13T08:00:00Z",
            Server {
                console_url: Some("https://mdm.example".into()),
                ..Default::default()
            },
            vec![root],
            Some(ca),
            vec![],
        )
    }

    const PASS: &str = "correct horse battery staple";

    #[test]
    fn a_next_root_is_added_and_nothing_lost() {
        let before = kit();
        let old = before.root_ca.clone().unwrap();
        let next = crate::ca::next_root_ca(&old, 20).unwrap();
        let k = open(&seal(&before, PASS).unwrap(), PASS)
            .unwrap()
            .with_next_root(next.clone(), "2031-01-01T00:00:00Z")
            .unwrap();
        let k = open(&seal(&k, PASS).unwrap(), PASS).unwrap();
        assert_eq!(k.root_cas().collect::<Vec<_>>(), [&old, &next]);
        assert_eq!(k.trust_roots, before.trust_roots);
        assert_eq!(k.server, before.server);
        assert_eq!(k.fingerprints, before.fingerprints);
        assert_eq!(k.made_at, "2031-01-01T00:00:00Z");
        assert!(k.with_next_root(next, "x").is_err(), "not twice");
    }

    #[test]
    fn round_trip_and_wrong_passphrase() {
        let k = kit();
        assert!(k.fingerprints.trust_root.starts_with("trust_root-1-"));
        assert_eq!(k.fingerprints.root_ca_sha256.len(), 64);
        let file = seal(&k, "correct horse battery staple").unwrap();
        assert!(!String::from_utf8_lossy(&file).contains(&k.trust_roots[0].seed));
        assert_eq!(open(&file, "correct horse battery staple").unwrap(), k);
        assert!(open(&file, "correct horse battery stapler").is_err());
        assert!(open(b"not age", "x").is_err());
        assert!(seal(&k, "too short").is_err());
    }

    #[test]
    fn readers_ignore_unknown_fields() {
        let mut v = serde_json::to_value(kit()).unwrap();
        v["backup_keys"] = serde_json::json!([{"kid": "backup-1"}]);
        let k: Kit = serde_json::from_value(v).unwrap();
        assert_eq!(k.format, FORMAT);
        // And they survive being extended and saved again.
        let next = crate::ca::next_root_ca(k.root_ca.as_ref().unwrap(), 20).unwrap();
        let k = k.with_next_root(next, "2031-01-01T00:00:00Z").unwrap();
        let again = open(&seal(&k, PASS).unwrap(), PASS).unwrap();
        assert_eq!(again.other["backup_keys"][0]["kid"], "backup-1");
    }
}
