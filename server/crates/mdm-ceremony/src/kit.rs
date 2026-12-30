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

    /// A kit from the key files `keytool` writes (`keytool kit-make`), given as their JSON in any mix:
    /// trust roots, release keys and root CAs. Each file says what it is, and its private half must
    /// belong to its public one, so a damaged file is found now and not when the kit is needed. The
    /// first root CA of a key family is the kit's own, later ones the roots that followed it.
    pub fn from_key_files(made_at: &str, server: Server, files: &[String]) -> Result<Self> {
        let (mut trust, mut release) = (vec![], vec![]);
        let (mut root, mut rsa, mut next) = (None, None, vec![]);
        for (i, json) in files.iter().enumerate() {
            let n = i + 1;
            // serde's messages can quote what they read, so they are left out: this is a key file.
            if let Ok(ca) = serde_json::from_str::<RootCaFile>(json) {
                let slot = match crate::ca::check_key(&ca).with_context(|| format!("key {n}"))? {
                    crate::ca::KeyType::Rsa4096 => &mut rsa,
                    _ => &mut root,
                };
                match slot {
                    None => *slot = Some(ca),
                    Some(_) => next.push(ca),
                }
                continue;
            }
            let Ok(key) = serde_json::from_str::<KeyFile>(json) else {
                bail!("key {n} is not a trust root, release key or root CA file from keytool");
            };
            match key.check().with_context(|| format!("key {n}"))? {
                mdm_core::keys::KeyRole::TrustRoot => trust.push(key),
                _ => release.push(key),
            }
        }
        let mut kids: Vec<_> = trust.iter().chain(&release).map(|k| &k.kid).collect();
        kids.sort();
        kids.dedup();
        if kids.len() != trust.len() + release.len() {
            bail!("the same key was given twice");
        }
        if trust.is_empty() && root.is_none() && rsa.is_none() {
            bail!("a recovery kit needs a trust root or a root CA");
        }
        let mut kit = Kit::new(made_at, server, trust, root, release).with_rsa_root(rsa);
        for ca in next {
            kit = kit.with_next_root(ca, made_at)?;
        }
        Ok(kit)
    }

    /// Checks that the kit can sign for a server whose root CA has this SHA-256: it holds that root,
    /// and the root may still sign certificate authorities.
    pub fn check_signs(&self, root_sha256: &str) -> Result<()> {
        let want = root_sha256.trim().replace(':', "").to_ascii_lowercase();
        let root = self
            .root_cas()
            .find(|r| r.sha256.eq_ignore_ascii_case(&want))
            .with_context(|| format!("no key here belongs to the server's root CA {want}"))?;
        crate::ca::check_root(root).map(|_| ())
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

    fn text(v: &impl Serialize) -> String {
        serde_json::to_string(v).unwrap()
    }

    /// Key files in any order become the kit the console opens.
    #[test]
    fn a_kit_from_key_files() {
        use crate::ca::{new_root_for, next_root_ca, KeyType};
        let trust = crate::keys::from_seed(KeyRole::TrustRoot, 1, "ed25519", &[3; 32]).unwrap();
        let pq = crate::keys::from_seed(KeyRole::TrustRoot, 2, "ml-dsa-65", &[4; 32]).unwrap();
        let release = crate::keys::from_seed(KeyRole::Release, 1, "ed25519", &[5; 32]).unwrap();
        // The kind of root servers set up on the command line before 16 Dec 2026 have.
        let first = new_root_for("R", None, None, KeyType::EcdsaP256, 15).unwrap();
        let next = next_root_ca(&first, 15).unwrap();
        let files = [
            text(&release),
            text(&first),
            text(&trust),
            text(&next),
            text(&pq),
        ];
        let k = Kit::from_key_files("2026-12-27T00:00:00Z", Server::default(), &files).unwrap();
        assert_eq!(k.trust_roots, [trust.clone(), pq]);
        assert_eq!(k.release_keys, std::slice::from_ref(&release));
        assert_eq!(k.root_ca.as_ref(), Some(&first));
        assert_eq!(k.next_root_cas, [next]);
        assert_eq!(k.fingerprints.trust_root, trust.kid);
        assert_eq!(k.fingerprints.root_ca_sha256, first.sha256);
        assert_eq!(open(&seal(&k, PASS).unwrap(), PASS).unwrap(), k);
        // The P-256 root signs an intermediate from the opened kit.
        let role = mdm_pki::CaRole::DeviceIdentity;
        let (_, csr) = mdm_pki::new_intermediate_csr(role, "t").unwrap();
        let csr = crate::ca::pem("CERTIFICATE REQUEST", &csr);
        crate::ca::sign_intermediate(k.root_ca.as_ref().unwrap(), &csr, 5).unwrap();

        // Whether it can sign for a server, by the fingerprint the server shows.
        k.check_signs(&first.sha256).unwrap();
        k.check_signs(&k.next_root_cas[0].sha256.to_uppercase())
            .unwrap();
        let other = crate::ca::new_root("R", 15).unwrap();
        assert!(k.check_signs(&other.sha256).is_err(), "another server's");
        assert!(k.check_signs("").is_err());
        let ended = new_root_for("R", None, None, KeyType::EcdsaP256, 0).unwrap();
        let old = Kit::from_key_files("t", Server::default(), &[text(&ended)]).unwrap();
        assert!(old.check_signs(&ended.sha256).is_err(), "a root that ended");

        let make = |f: &[String]| Kit::from_key_files("t", Server::default(), f);
        assert!(make(&[text(&first), text(&first)]).is_err(), "root twice");
        assert!(make(&[text(&trust), text(&trust)]).is_err(), "key twice");
        assert!(make(&[text(&release)]).is_err(), "nothing to recover with");
        assert!(make(&[]).is_err());
    }

    /// A private half that isn't the public one's, and files of another kind, are refused without
    /// repeating what is in them.
    #[test]
    fn a_kit_refuses_damaged_key_files() {
        let make = |f: String| {
            let e = Kit::from_key_files("t", Server::default(), &[f]).unwrap_err();
            format!("{e:#}")
        };
        let mut ca = crate::ca::new_root("R", 15).unwrap();
        ca.key = crate::ca::new_root("Other", 15).unwrap().key;
        assert!(make(text(&ca)).contains("not the one of its certificate"));
        let mut key = crate::keys::from_seed(KeyRole::TrustRoot, 1, "ed25519", &[3; 32]).unwrap();
        let good = key.clone();
        key.seed = crate::b64(&[9; 32]);
        assert!(make(text(&key)).contains("inconsistent"));
        let other = KeyFile {
            kid: good.kid.replace("trust_root", "index"),
            ..good
        };
        assert!(make(text(&other)).contains("neither"));
        assert!(!make("{\"secret\": \"hunter2\"}".into()).contains("hunter2"));
    }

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
