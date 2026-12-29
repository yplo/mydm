// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Staging bundles (`bundle_format` 1; docs/design/network-edge-and-staging-sites.md, "Remote
//! staging: design (phase 2)"): what the server and a remote staging machine exchange, over HTTPS
//! or on removable media. A **work** bundle (server to staging) carries the rows staging needs as
//! input; a **results** bundle (staging to server) carries the rows it produced and the files.
//!
//! The container is a tar file: `manifest.json` (the [`Manifest`]), `manifest.sig` (a detached
//! [`Signature`]: Ed25519 over [`SIGNING_DOMAIN`] and the manifest's exact bytes, with the key's
//! `kid`) and
//! `files/<sha256>`. [`write`] makes one; [`read`] checks it as a whole before anything is used:
//! the format, the signature against the caller's keys, the bundle number against the last one
//! imported (no replays), and every file against its SHA-256 and size. Readers ignore manifest
//! fields they don't know (rule 1); a newer `format` is refused.

pub mod parts;

use ed25519_dalek::{Signer, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};

/// The format this build writes and reads.
pub const FORMAT: u32 = 1;
/// Largest manifest read (rows are small; files travel separately).
const MAX_MANIFEST: u64 = 256 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("not a staging bundle: {0}")]
    Format(String),
    #[error("bundle format {0} is newer than this build reads ({FORMAT})")]
    Newer(u32),
    #[error("the bundle's signature doesn't verify (key {0})")]
    Signature(String),
    #[error("the bundle is signed with an unknown or revoked key ({0})")]
    UnknownKey(String),
    #[error("bundle {got} was already imported (the last was {last})")]
    Replay { got: u64, last: u64 },
    #[error("the bundle is for {got}, not {want}")]
    Wrong { got: String, want: String },
    #[error("file {0}: {1}")]
    File(String, String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Which way a bundle goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Server to staging: inputs.
    Work,
    /// Staging to server: results and files.
    Results,
    #[serde(other)]
    Unknown,
}

/// A file a bundle carries, by SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRef {
    pub sha256: String,
    pub size: u64,
}

/// What a bundle says about itself, and its rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub kind: Kind,
    pub tenant: String,
    /// The paired staging machine the bundle is from or for.
    pub staging_id: String,
    /// Grows with every bundle of this kind from this side; a reader refuses one it has seen.
    pub number: u64,
    /// The highest bundle number of the other kind this side has imported (so each side knows
    /// what the other has).
    #[serde(default)]
    pub acknowledged: u64,
    pub created: String,
    /// Rows per table, as JSON objects (columns by name).
    #[serde(default)]
    pub tables: BTreeMap<String, Vec<Value>>,
    #[serde(default)]
    pub files: Vec<FileRef>,
    /// The sender's software version (MyDM's release version), so each side can tell when the
    /// other needs an update. Older senders leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_version: Option<String>,
}

/// A detached signature over the manifest's exact bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub alg: String,
    pub kid: String,
    /// Hex.
    pub sig: String,
}

/// What the reader checks a bundle against.
pub struct Expect<'a> {
    pub kind: Kind,
    pub tenant: &'a str,
    pub staging_id: &'a str,
    /// The highest number already imported from this sender.
    pub last_number: u64,
    /// Valid public keys by `kid` (Ed25519, 32 bytes each).
    pub keys: &'a HashMap<String, [u8; 32]>,
}

/// A bundle that passed every check: its manifest, and where its files are now.
#[derive(Debug)]
pub struct Checked {
    pub manifest: Manifest,
    /// The `kid` of the key that signed it.
    pub kid: String,
    /// Files by SHA-256, as extracted into the caller's directory.
    pub files: HashMap<String, std::path::PathBuf>,
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// What a bundle signature covers: this domain tag, then the manifest's exact bytes. The tag keeps
/// a bundle signature from ever counting as another signature of the same key (the server signs
/// work bundles with its command key, which also signs `envelope@1` payloads).
pub const SIGNING_DOMAIN: &[u8] = b"mdm_bundle@1\n";

/// The manifest as it is written and signed.
pub fn manifest_bytes(manifest: &Manifest) -> Result<Vec<u8>, BundleError> {
    serde_json::to_vec(manifest).map_err(|e| BundleError::Format(e.to_string()))
}

/// The bytes a bundle signature covers ([`SIGNING_DOMAIN`] + the manifest bytes).
pub fn signing_input(manifest_bytes: &[u8]) -> Vec<u8> {
    [SIGNING_DOMAIN, manifest_bytes].concat()
}

/// Write a bundle: the manifest signed with `key` under `kid`, and each listed file from
/// `file_path(sha256)`.
pub fn write<W: Write>(
    out: W,
    manifest: &Manifest,
    kid: &str,
    key: &ed25519_dalek::SigningKey,
    file_path: impl Fn(&str) -> std::path::PathBuf,
) -> Result<W, BundleError> {
    let bytes = manifest_bytes(manifest)?;
    let sig = key.sign(&signing_input(&bytes)).to_bytes();
    write_signed(out, manifest, &bytes, kid, &sig, file_path)
}

/// Write a bundle whose signature was made elsewhere (the server's signer holds its key):
/// `bytes` from [`manifest_bytes`], `sig` over [`signing_input`] of them.
pub fn write_signed<W: Write>(
    out: W,
    manifest: &Manifest,
    bytes: &[u8],
    kid: &str,
    sig: &[u8; 64],
    file_path: impl Fn(&str) -> std::path::PathBuf,
) -> Result<W, BundleError> {
    let sig = Signature {
        alg: "ed25519".into(),
        kid: kid.into(),
        sig: hex::encode(sig),
    };
    let sig = serde_json::to_vec(&sig).map_err(|e| BundleError::Format(e.to_string()))?;
    let bytes = bytes.to_vec();
    let mut tar = tar::Builder::new(out);
    for (name, data) in [("manifest.json", &bytes), ("manifest.sig", &sig)] {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, name, data.as_slice())?;
    }
    for f in &manifest.files {
        if !is_sha256(&f.sha256) {
            return Err(BundleError::File(f.sha256.clone(), "not a SHA-256".into()));
        }
        let mut file = std::fs::File::open(file_path(&f.sha256))?;
        let mut h = tar::Header::new_gnu();
        h.set_size(f.size);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, format!("files/{}", f.sha256), &mut file)?;
    }
    Ok(tar.into_inner()?)
}

/// The manifest of a bundle **without checking anything** (for ordering files before import, or
/// showing what a file is). Never act on what it says: [`read`] checks the bundle.
pub fn peek<R: Read>(input: R) -> Result<Manifest, BundleError> {
    let mut tar = tar::Archive::new(input);
    for entry in tar.entries()? {
        let entry = entry?;
        if entry.path()?.to_string_lossy() == "manifest.json" {
            if entry.size() > MAX_MANIFEST {
                return Err(BundleError::Format("manifest too large".into()));
            }
            return serde_json::from_reader(entry).map_err(|e| BundleError::Format(e.to_string()));
        }
    }
    Err(BundleError::Format("no manifest.json".into()))
}

/// Read and check a bundle. Files are written into `dir` as they stream in (hashed on the way)
/// and kept only when the whole bundle passes; on any failure nothing is kept.
pub fn read<R: Read>(
    input: R,
    expect: &Expect,
    dir: &std::path::Path,
) -> Result<Checked, BundleError> {
    std::fs::create_dir_all(dir)?;
    let mut written: Vec<std::path::PathBuf> = vec![];
    let result = read_inner(input, expect, dir, &mut written);
    if result.is_err() {
        for p in written {
            let _ = std::fs::remove_file(p);
        }
    }
    result
}

/// What reading the tar failed on: a file that isn't one or ends too early is a bad bundle, trouble
/// of the disk or the network stays what it is.
fn unreadable(e: std::io::Error) -> BundleError {
    use std::io::ErrorKind as K;
    let bad = matches!(
        e.kind(),
        K::Other | K::InvalidData | K::InvalidInput | K::UnexpectedEof
    );
    if bad && e.raw_os_error().is_none() {
        return BundleError::Format(e.to_string());
    }
    BundleError::Io(e)
}

fn read_inner<R: Read>(
    input: R,
    expect: &Expect,
    dir: &std::path::Path,
    written: &mut Vec<std::path::PathBuf>,
) -> Result<Checked, BundleError> {
    let mut tar = tar::Archive::new(input);
    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut sig: Option<Signature> = None;
    let mut got: HashMap<String, (std::path::PathBuf, u64, String)> = HashMap::new();
    for entry in tar.entries().map_err(unreadable)? {
        let mut entry = entry.map_err(unreadable)?;
        let path = entry
            .path()
            .map_err(unreadable)?
            .to_string_lossy()
            .to_string();
        match path.as_str() {
            "manifest.json" => {
                if entry.size() > MAX_MANIFEST {
                    return Err(BundleError::Format("manifest too large".into()));
                }
                let mut b = vec![];
                entry.read_to_end(&mut b).map_err(unreadable)?;
                manifest_bytes = Some(b);
            }
            "manifest.sig" => {
                let mut b = vec![];
                entry
                    .take(64 * 1024)
                    .read_to_end(&mut b)
                    .map_err(unreadable)?;
                sig = Some(
                    serde_json::from_slice(&b).map_err(|e| BundleError::Format(e.to_string()))?,
                );
            }
            p => {
                let Some(sha) = p.strip_prefix("files/").filter(|s| is_sha256(s)) else {
                    continue; // unknown entries are ignored
                };
                let dest = dir.join(format!("{sha}.part"));
                written.push(dest.clone());
                let mut out = std::fs::File::create(&dest)?;
                let mut h = Sha256::new();
                let mut size = 0u64;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = entry.read(&mut buf).map_err(unreadable)?;
                    if n == 0 {
                        break;
                    }
                    h.update(&buf[..n]);
                    out.write_all(&buf[..n])?;
                    size += n as u64;
                }
                out.sync_all()?;
                got.insert(sha.to_string(), (dest, size, hex::encode(h.finalize())));
            }
        }
    }
    let bytes = manifest_bytes.ok_or_else(|| BundleError::Format("no manifest.json".into()))?;
    let sig = sig.ok_or_else(|| BundleError::Format("no manifest.sig".into()))?;
    // The signature first: nothing in an unsigned manifest is believed.
    if sig.alg != "ed25519" {
        return Err(BundleError::Signature(sig.kid));
    }
    let key = expect
        .keys
        .get(&sig.kid)
        .ok_or_else(|| BundleError::UnknownKey(sig.kid.clone()))?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(key)
        .map_err(|_| BundleError::UnknownKey(sig.kid.clone()))?;
    let raw: [u8; 64] = hex::decode(&sig.sig)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| BundleError::Signature(sig.kid.clone()))?;
    vk.verify(
        &signing_input(&bytes),
        &ed25519_dalek::Signature::from_bytes(&raw),
    )
    .map_err(|_| BundleError::Signature(sig.kid.clone()))?;
    // Then what it says.
    let format = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| v["format"].as_u64())
        .ok_or_else(|| BundleError::Format("no format".into()))? as u32;
    if format > FORMAT {
        return Err(BundleError::Newer(format));
    }
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|e| BundleError::Format(e.to_string()))?;
    if manifest.kind != expect.kind {
        return Err(BundleError::Wrong {
            got: format!("{:?}", manifest.kind),
            want: format!("{:?}", expect.kind),
        });
    }
    for (got_v, want) in [
        (&manifest.tenant, expect.tenant),
        (&manifest.staging_id, expect.staging_id),
    ] {
        if got_v != want {
            return Err(BundleError::Wrong {
                got: got_v.clone(),
                want: want.into(),
            });
        }
    }
    if manifest.number <= expect.last_number {
        return Err(BundleError::Replay {
            got: manifest.number,
            last: expect.last_number,
        });
    }
    // Every listed file, complete and matching; nothing unlisted kept.
    let mut files = HashMap::new();
    for f in &manifest.files {
        let (path, size, sha) = got
            .remove(&f.sha256)
            .ok_or_else(|| BundleError::File(f.sha256.clone(), "missing".into()))?;
        if sha != f.sha256 || size != f.size {
            return Err(BundleError::File(
                f.sha256.clone(),
                "doesn't match its SHA-256 and size".into(),
            ));
        }
        let done = dir.join(&f.sha256);
        std::fs::rename(&path, &done)?;
        written.retain(|p| p != &path);
        written.push(done.clone());
        files.insert(f.sha256.clone(), done);
    }
    for (_, (path, _, _)) in got {
        let _ = std::fs::remove_file(path);
    }
    written.clear(); // passed: the caller owns the files now
    Ok(Checked {
        manifest,
        kid: sig.kid,
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("mdm-bundle-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn manifest(number: u64, files: Vec<FileRef>) -> Manifest {
        let mut tables = BTreeMap::new();
        tables.insert(
            "app_upstream_versions".to_string(),
            vec![serde_json::json!({"version": "1.2.3"})],
        );
        Manifest {
            format: FORMAT,
            kind: Kind::Results,
            tenant: "t1".into(),
            staging_id: "s1".into(),
            number,
            acknowledged: 4,
            created: "2026-12-05T00:00:00Z".into(),
            tables,
            files,
            sender_version: None,
        }
    }

    fn keys(k: &ed25519_dalek::SigningKey) -> HashMap<String, [u8; 32]> {
        HashMap::from([("staging-1".to_string(), k.verifying_key().to_bytes())])
    }

    fn expect(keys: &HashMap<String, [u8; 32]>, last: u64) -> Expect<'_> {
        Expect {
            kind: Kind::Results,
            tenant: "t1",
            staging_id: "s1",
            last_number: last,
            keys,
        }
    }

    #[test]
    fn a_bundle_round_trips_with_its_files() {
        let src = tmp("src");
        let data = b"installer bytes".to_vec();
        let sha = hex::encode(Sha256::digest(&data));
        std::fs::write(src.join(&sha), &data).unwrap();
        let k = key(1);
        let m = manifest(
            5,
            vec![FileRef {
                sha256: sha.clone(),
                size: data.len() as u64,
            }],
        );
        let out = write(Vec::new(), &m, "staging-1", &k, |s| src.join(s)).unwrap();
        let dst = tmp("dst");
        let ks = keys(&k);
        let c = read(out.as_slice(), &expect(&ks, 4), &dst).unwrap();
        assert_eq!(c.manifest, m);
        assert_eq!(std::fs::read(&c.files[&sha]).unwrap(), data);
    }

    #[test]
    fn bad_bundles_are_refused_and_leave_nothing() {
        let src = tmp("src2");
        let data = b"installer".to_vec();
        let sha = hex::encode(Sha256::digest(&data));
        std::fs::write(src.join(&sha), &data).unwrap();
        let k = key(2);
        let ks = keys(&k);
        let m = manifest(
            5,
            vec![FileRef {
                sha256: sha.clone(),
                size: data.len() as u64,
            }],
        );
        let good = write(Vec::new(), &m, "staging-1", &k, |s| src.join(s)).unwrap();
        let dst = tmp("dst2");
        let leftovers = |d: &std::path::Path| std::fs::read_dir(d).unwrap().count();

        // Not a tar at all, or one that ends too early: a bad bundle, not a fault of the server.
        let junk = vec![b'x'; 2048];
        for bytes in [&b"{}"[..], &junk, &good[..700]] {
            let r = read(bytes, &expect(&ks, 0), &dst);
            assert!(matches!(r, Err(BundleError::Format(_))), "{:?}", r.err());
        }
        assert_eq!(leftovers(&dst), 0);
        // Replayed (number not above the last imported).
        assert!(matches!(
            read(good.as_slice(), &expect(&ks, 5), &dst),
            Err(BundleError::Replay { .. })
        ));
        assert_eq!(leftovers(&dst), 0);
        // Signed by another key, or an unknown kid.
        let other = write(Vec::new(), &m, "staging-1", &key(3), |s| src.join(s)).unwrap();
        assert!(matches!(
            read(other.as_slice(), &expect(&ks, 0), &dst),
            Err(BundleError::Signature(_))
        ));
        let unknown = write(Vec::new(), &m, "staging-9", &k, |s| src.join(s)).unwrap();
        assert!(matches!(
            read(unknown.as_slice(), &expect(&ks, 0), &dst),
            Err(BundleError::UnknownKey(_))
        ));
        // A file that doesn't match what the signed manifest says.
        std::fs::write(src.join(&sha), b"installex").unwrap();
        let swapped = write(Vec::new(), &m, "staging-1", &k, |s| src.join(s)).unwrap();
        assert!(matches!(
            read(swapped.as_slice(), &expect(&ks, 0), &dst),
            Err(BundleError::File(..))
        ));
        assert_eq!(leftovers(&dst), 0, "nothing kept from a refused bundle");
        // A work bundle where results are expected, or for another staging machine.
        let mut w = m.clone();
        w.kind = Kind::Work;
        std::fs::write(src.join(&sha), &data).unwrap();
        let wb = write(Vec::new(), &w, "staging-1", &k, |s| src.join(s)).unwrap();
        assert!(matches!(
            read(wb.as_slice(), &expect(&ks, 0), &dst),
            Err(BundleError::Wrong { .. })
        ));
        let mut o = m.clone();
        o.staging_id = "s2".into();
        let ob = write(Vec::new(), &o, "staging-1", &k, |s| src.join(s)).unwrap();
        assert!(matches!(
            read(ob.as_slice(), &expect(&ks, 0), &dst),
            Err(BundleError::Wrong { .. })
        ));
        // A newer format is refused, unknown fields are not.
        let mut v: Value = serde_json::to_value(&m).unwrap();
        v["format"] = 2.into();
        v["something_new"] = true.into();
        let newer: Manifest = serde_json::from_value(v.clone()).unwrap();
        let nb = write(Vec::new(), &newer, "staging-1", &k, |s| src.join(s)).unwrap();
        assert!(matches!(
            read(nb.as_slice(), &expect(&ks, 0), &dst),
            Err(BundleError::Newer(2))
        ));
    }

    #[test]
    fn unknown_kinds_and_fields_are_read() {
        let m: Manifest = serde_json::from_value(serde_json::json!({
            "format": 1, "kind": "something_else", "tenant": "t", "staging_id": "s", "number": 1,
            "created": "x", "extra": [1, 2]
        }))
        .unwrap();
        assert_eq!(m.kind, Kind::Unknown);
        assert!(m.tables.is_empty() && m.files.is_empty());
    }
}
