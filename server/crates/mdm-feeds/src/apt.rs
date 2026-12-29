// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! APT repositories as a feed (`FeedKind::Apt`; PLAN.md, "Upstream updates", apt sources).
//!
//! A feed is one repository suite as `sources.list` would name it: the base URL, a suite
//! (`noble`, `bookworm`, `stable`) and components (`main`, `universe`), for one architecture.
//! A flat repository (`deb https://repo/ ./`) has no components: its suite is the directory.
//!
//! Integrity does not rest on TLS (AGENTS.md): the `InRelease` file (or `Release` with
//! `Release.gpg`) must carry a valid OpenPGP signature from a key the admin configured
//! (`options.signed_by`, armored public keys). The `Release` file names the SHA-256 of each
//! `Packages` index, and each index names the SHA-256 of each `.deb`, so a downloaded package is
//! tied to the signature. A repository the admin marks `trusted` (unsigned internal repos) is
//! read without a signature, and every version it offers needs review.
//!
//! Options (`app_feeds.options`):
//! `{"suite": "noble", "components": ["main"], "architecture": "amd64", "signed_by": "-----BEGIN
//! PGP PUBLIC KEY BLOCK-----…", "trusted": false}`.

use crate::{
    enc, join, read_capped, Checksum, FeedClient, FeedError, FeedPackage, Format, InstallerPlan,
    Resolved, Result, UpstreamVersion,
};
use chrono::{DateTime, Utc};
use pgp::composed::{CleartextSignedMessage, Deserializable, DetachedSignature, SignedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, Read};

/// Largest compressed `Packages` index downloaded.
pub const MAX_INDEX_COMPRESSED: u64 = 64 << 20;
/// Largest `Packages` index after decompression (Ubuntu's universe is about 80 MB).
pub const MAX_INDEX: u64 = 256 << 20;
/// Largest `options.signed_by` (a keyring with several archive keys).
pub const MAX_KEYRING: usize = 64 * 1024;

/// Review note on every version of a repository read without a signature.
pub const UNSIGNED: &str = "repository is marked trusted: its signature is not checked";

/// A feed's apt options, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AptOptions {
    pub suite: String,
    pub components: Vec<String>,
    pub architecture: String,
    /// Armored public keys; empty only when `trusted`.
    pub signed_by: String,
    pub trusted: bool,
}

fn word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+-~".contains(c))
        && !s.starts_with('.')
}

/// Read and check `options` for an apt feed (also used by the API when a feed is saved).
pub fn options(v: &Value) -> std::result::Result<AptOptions, String> {
    let suite = v["suite"].as_str().unwrap_or("").trim().to_string();
    let components: Vec<String> = match &v["components"] {
        Value::Null => vec![],
        Value::Array(a) => a
            .iter()
            .map(|c| c.as_str().map(|s| s.trim().to_string()))
            .collect::<Option<Vec<_>>>()
            .ok_or("options.components: a list of names")?,
        Value::String(s) => s.split_whitespace().map(str::to_string).collect(),
        _ => return Err("options.components: a list of names".into()),
    };
    let flat = components.is_empty();
    // A flat repository's suite is a directory below the base ("./" or "debian/").
    let suite_ok = if flat {
        suite == "./"
            || suite == "."
            || suite
                .trim_end_matches('/')
                .split('/')
                .all(|p| word(p) && p != "..")
    } else {
        word(&suite)
    };
    if suite.is_empty() || !suite_ok {
        return Err("options.suite: the suite (noble, bookworm, stable) or, for a flat repository without components, its directory (./)".into());
    }
    if components.len() > 16 || !components.iter().all(|c| word(c)) {
        return Err("options.components: up to 16 names (main, universe)".into());
    }
    let architecture = v["architecture"]
        .as_str()
        .unwrap_or("amd64")
        .trim()
        .to_string();
    if !word(&architecture) {
        return Err("options.architecture: amd64, arm64, i386…".into());
    }
    let trusted = v["trusted"].as_bool().unwrap_or(false);
    let signed_by = v["signed_by"].as_str().unwrap_or("").trim().to_string();
    if signed_by.len() > MAX_KEYRING {
        return Err("options.signed_by: at most 64 KB".into());
    }
    if signed_by.is_empty() && !trusted {
        return Err("options.signed_by: the repository's armored public key (as in its .asc or `gpg --armor --export`); or set trusted for an unsigned repository".into());
    }
    if !signed_by.is_empty() {
        keys(&signed_by)?;
    }
    Ok(AptOptions {
        suite,
        components,
        architecture,
        signed_by,
        trusted,
    })
}

/// The public keys in an armored keyring (one or more blocks).
pub fn keys(armored: &str) -> std::result::Result<Vec<SignedPublicKey>, String> {
    let mut out = Vec::new();
    // Several armored blocks one after another (a keyring pasted from several .asc files): the
    // reader stops after the first block, so read each one.
    const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
    let starts: Vec<usize> = armored.match_indices(BEGIN).map(|(i, _)| i).collect();
    let blocks: Vec<&str> = if starts.is_empty() {
        vec![armored]
    } else {
        starts
            .iter()
            .enumerate()
            .map(|(n, &i)| &armored[i..starts.get(n + 1).copied().unwrap_or(armored.len())])
            .collect()
    };
    for block in blocks {
        let (it, _) = SignedPublicKey::from_armor_many(std::io::Cursor::new(block.as_bytes()))
            .map_err(|e| format!("options.signed_by: not an armored public key: {e}"))?;
        for k in it {
            out.push(k.map_err(|e| format!("options.signed_by: {e}"))?);
        }
    }
    if out.is_empty() {
        return Err("options.signed_by: no public key found".into());
    }
    Ok(out)
}

/// Check a cleartext-signed `InRelease` against the keys (primary keys and subkeys) and return
/// the signed text.
pub fn verify_inrelease(text: &str, keys: &[SignedPublicKey]) -> Result<String> {
    let (msg, _) = CleartextSignedMessage::from_string(text)
        .map_err(|e| FeedError::Parse(format!("InRelease: {e}")))?;
    let ok = keys
        .iter()
        .any(|k| msg.verify(k).is_ok() || k.public_subkeys.iter().any(|s| msg.verify(s).is_ok()));
    if !ok {
        return Err(FeedError::Refused(
            "InRelease is not signed by a configured key".into(),
        ));
    }
    // The signed text, with the line endings the file uses.
    Ok(msg.signed_text().replace("\r\n", "\n"))
}

/// Check `Release` against its detached `Release.gpg` (armored or binary).
pub fn verify_detached(release: &[u8], sig: &[u8], keys: &[SignedPublicKey]) -> Result<()> {
    let (sig, _) = DetachedSignature::from_reader_single(std::io::Cursor::new(sig))
        .map_err(|e| FeedError::Parse(format!("Release.gpg: {e}")))?;
    let ok = keys.iter().any(|k| {
        sig.verify(k, release).is_ok()
            || k.public_subkeys
                .iter()
                .any(|s| sig.verify(s, release).is_ok())
    });
    if ok {
        Ok(())
    } else {
        Err(FeedError::Refused(
            "Release is not signed by a configured key".into(),
        ))
    }
}

/// A parsed `Release` file.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Release {
    pub date: Option<DateTime<Utc>>,
    pub valid_until: Option<DateTime<Utc>>,
    /// Path (relative to the `Release` file) → (SHA-256, size).
    pub sha256: HashMap<String, (String, u64)>,
}

fn deb_date(s: &str) -> Option<DateTime<Utc>> {
    // "Thu, 28 Nov 2026 10:11:12 UTC" (RFC 2822 with a zone name apt accepts).
    let s = s.trim().replace(" UTC", " +0000").replace(" GMT", " +0000");
    DateTime::parse_from_rfc2822(&s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

/// Parse a `Release` file (the signed text of `InRelease`).
pub fn parse_release(text: &str) -> Release {
    let mut r = Release::default();
    let mut in_sha = false;
    for line in text.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if in_sha {
                let f: Vec<&str> = line.split_whitespace().collect();
                if let [hash, size, path] = f[..] {
                    if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                        r.sha256.insert(
                            path.to_string(),
                            (hash.to_ascii_lowercase(), size.parse().unwrap_or(0)),
                        );
                    }
                }
            }
            continue;
        }
        in_sha = false;
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "SHA256" => in_sha = true,
            "Date" => r.date = deb_date(v),
            "Valid-Until" => r.valid_until = deb_date(v),
            _ => {}
        }
    }
    r
}

/// One stanza of a `Packages` index (the fields MyDM uses).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AptPackage {
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub maintainer: Option<String>,
    /// The synopsis (first line of `Description`).
    pub description: Option<String>,
    pub section: Option<String>,
    pub homepage: Option<String>,
    pub filename: String,
    pub size: u64,
    pub sha256: Option<String>,
    /// `Pre-Depends` and `Depends`, as written.
    pub depends: Option<String>,
    #[serde(default)]
    pub provides: Option<String>,
    /// Every installation has it: `Essential: yes` or priority `required`.
    #[serde(default)]
    pub essential: bool,
    /// The hardware the package's kernel modules serve, from `Modaliases:` (driver updates on
    /// Linux, docs/design/driver-updates-on-every-platform.md): modalias patterns as modprobe
    /// matches them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modaliases: Vec<String>,
}

/// Parse a `Packages` index. Stanzas without a name, version or file name are skipped.
pub fn parse_packages<R: BufRead>(r: R) -> Result<Vec<AptPackage>> {
    let mut out = Vec::new();
    let mut cur = AptPackage::default();
    let flush = |cur: &mut AptPackage, out: &mut Vec<AptPackage>| {
        let p = std::mem::take(cur);
        if !p.package.is_empty() && !p.version.is_empty() && !p.filename.is_empty() {
            out.push(p);
        }
    };
    for line in r.lines() {
        let line = line.map_err(|e| FeedError::Parse(format!("Packages: {e}")))?;
        if line.trim().is_empty() {
            flush(&mut cur, &mut out);
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // Continuation lines (long descriptions) are not kept.
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        let short = |s: &str, n: usize| Some(s.chars().take(n).collect::<String>());
        match k {
            "Package" => cur.package = v.chars().take(200).collect(),
            "Version" => cur.version = v.chars().take(100).collect(),
            "Architecture" => cur.architecture = v.chars().take(32).collect(),
            "Maintainer" => cur.maintainer = short(v, 200),
            "Description" => cur.description = short(v, 300),
            "Section" => cur.section = short(v, 64),
            "Homepage" => cur.homepage = short(v, 300),
            "Filename" => cur.filename = v.chars().take(500).collect(),
            "Size" => cur.size = v.parse().unwrap_or(0),
            "SHA256" => cur.sha256 = Some(v.to_ascii_lowercase()),
            "Depends" | "Pre-Depends" => {
                let d = match cur.depends.take() {
                    Some(prev) => format!("{prev}, {v}"),
                    None => v.to_string(),
                };
                cur.depends = short(&d, 8000);
            }
            "Provides" => cur.provides = short(v, 8000),
            "Modaliases" => cur.modaliases = crate::modalias::of_apt(v),
            "Essential" => cur.essential |= v == "yes",
            "Priority" => cur.essential |= v == "required",
            _ => {}
        }
    }
    flush(&mut cur, &mut out);
    Ok(out)
}

/// The packages of one feed, from one signed `Release`.
#[derive(Debug, Clone, Default)]
pub struct Index {
    /// SHA-256 of the `Release` text, so an unchanged repository isn't read again.
    pub release_sha256: String,
    pub date: Option<DateTime<Utc>>,
    pub packages: Vec<AptPackage>,
    pub fetched_at: DateTime<Utc>,
    pub signed: bool,
}

impl Index {
    /// Every stanza of one package, newest first.
    pub fn versions_of(&self, id: &str) -> Vec<&AptPackage> {
        let mut v: Vec<&AptPackage> = self
            .packages
            .iter()
            .filter(|p| p.package.eq_ignore_ascii_case(id))
            .collect();
        v.sort_by(|a, b| crate::version::compare(&b.version, &a.version));
        v
    }

    /// The newest stanza of each package, by name.
    pub fn newest(&self) -> Vec<&AptPackage> {
        let mut by: HashMap<&str, &AptPackage> = HashMap::new();
        for p in &self.packages {
            match by.get(p.package.as_str()) {
                Some(o) if crate::version::compare(&p.version, &o.version).is_le() => {}
                _ => {
                    by.insert(p.package.as_str(), p);
                }
            }
        }
        let mut v: Vec<&AptPackage> = by.into_values().collect();
        v.sort_by(|a, b| a.package.cmp(&b.package));
        v
    }
}

/// Where the `Release` files and the indexes live.
fn dist_base(base: &str, o: &AptOptions) -> String {
    if o.components.is_empty() {
        let s = o.suite.trim_start_matches("./").trim_end_matches('/');
        if s.is_empty() || s == "." {
            base.trim_end_matches('/').to_string()
        } else {
            join(base, s)
        }
    } else {
        join(base, &format!("dists/{}", enc(&o.suite)))
    }
}

/// The index paths (relative to the `Release` file) for the configured components.
fn index_stems(o: &AptOptions) -> Vec<String> {
    if o.components.is_empty() {
        vec!["Packages".into()]
    } else {
        o.components
            .iter()
            .map(|c| format!("{c}/binary-{}/Packages", o.architecture))
            .collect()
    }
}

/// A writer that refuses to grow past `max`.
struct Capped {
    buf: Vec<u8>,
    max: u64,
}

impl std::io::Write for Capped {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.buf.len() as u64 + b.len() as u64 > self.max {
            return Err(std::io::Error::other("index too large"));
        }
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Decompress an index by its file name.
pub fn decompress(name: &str, bytes: &[u8], max: u64) -> Result<Vec<u8>> {
    let too_big = |_| FeedError::TooLarge(max);
    if name.ends_with(".gz") {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(bytes)
            .take(max + 1)
            .read_to_end(&mut out)
            .map_err(|e| FeedError::Parse(format!("{name}: {e}")))?;
        if out.len() as u64 > max {
            return Err(FeedError::TooLarge(max));
        }
        Ok(out)
    } else if name.ends_with(".xz") {
        let mut w = Capped {
            buf: Vec::new(),
            max,
        };
        lzma_rs::xz_decompress(&mut std::io::BufReader::new(bytes), &mut w).map_err(|e| {
            if w.buf.len() as u64 >= max {
                too_big(())
            } else {
                FeedError::Parse(format!("{name}: {e}"))
            }
        })?;
        Ok(w.buf)
    } else {
        if bytes.len() as u64 > max {
            return Err(FeedError::TooLarge(max));
        }
        Ok(bytes.to_vec())
    }
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(b))
}

/// Read the repository's signed `Release` and, unless it is the one `prev` was read from, every
/// configured `Packages` index (checked against the hashes `Release` gives).
pub async fn fetch_index(c: &FeedClient, prev: Option<&Index>) -> Result<Index> {
    let o = options(&c.cfg.options).map_err(FeedError::Refused)?;
    let base = dist_base(&c.cfg.url, &o);
    let keys = if o.signed_by.is_empty() {
        vec![]
    } else {
        keys(&o.signed_by).map_err(FeedError::Refused)?
    };
    let release_text = match c.get_cached(&join(&base, "InRelease"), "*/*").await {
        Ok(resp) => {
            let b = read_capped(resp, crate::net::MAX_METADATA).await?;
            let t = String::from_utf8_lossy(&b).into_owned();
            if o.trusted && keys.is_empty() {
                // Unsigned repository: InRelease may still be clearsigned; take its text.
                match CleartextSignedMessage::from_string(&t) {
                    Ok((m, _)) => m.signed_text().replace("\r\n", "\n"),
                    Err(_) => t,
                }
            } else {
                verify_inrelease(&t, &keys)?
            }
        }
        Err(FeedError::NotFound(_)) => {
            let rel = read_capped(
                c.get_cached(&join(&base, "Release"), "*/*").await?,
                crate::net::MAX_METADATA,
            )
            .await?;
            if !(o.trusted && keys.is_empty()) {
                let sig = read_capped(
                    c.get_cached(&join(&base, "Release.gpg"), "*/*").await?,
                    1 << 20,
                )
                .await?;
                verify_detached(&rel, &sig, &keys)?;
            }
            String::from_utf8_lossy(&rel).into_owned()
        }
        Err(e) => return Err(e),
    };
    let release = parse_release(&release_text);
    let now = Utc::now();
    if let Some(until) = release.valid_until {
        if until < now {
            return Err(FeedError::Refused(format!(
                "Release expired on {until} (Valid-Until): the repository or a mirror is stale"
            )));
        }
    }
    let release_sha256 = sha256_hex(release_text.as_bytes());
    if let Some(p) = prev.filter(|p| p.release_sha256 == release_sha256) {
        return Ok(Index {
            fetched_at: now,
            ..p.clone()
        });
    }
    let mut packages = Vec::new();
    for stem in index_stems(&o) {
        // Prefer the smallest download the Release lists, then try the others.
        let candidates: Vec<String> = [".xz", ".gz", ""]
            .iter()
            .map(|ext| format!("{stem}{ext}"))
            .filter(|n| release.sha256.contains_key(n))
            .collect();
        if candidates.is_empty() {
            return Err(FeedError::Parse(format!(
                "Release lists no SHA-256 for {stem}: check the suite, components and architecture"
            )));
        }
        let mut last_err = None;
        let mut got = None;
        for name in candidates {
            let (want, _) = &release.sha256[&name];
            let res = async {
                let b = read_capped(
                    c.get_cached(&join(&base, &name), "*/*").await?,
                    MAX_INDEX_COMPRESSED,
                )
                .await?;
                let actual = sha256_hex(&b);
                if &actual != want {
                    return Err(FeedError::Checksum {
                        expected: want.clone(),
                        actual,
                    });
                }
                decompress(&name, &b, MAX_INDEX)
            }
            .await;
            match res {
                Ok(b) => {
                    got = Some(b);
                    break;
                }
                // A wrong hash is never retried with another file: it is an attack or a broken
                // mirror, and the admin must see it.
                Err(e @ FeedError::Checksum { .. }) => return Err(e),
                Err(e) => last_err = Some(e),
            }
        }
        let bytes = match got {
            Some(b) => b,
            None => return Err(last_err.unwrap_or(FeedError::NotFound(stem))),
        };
        packages.extend(parse_packages(std::io::Cursor::new(bytes))?);
    }
    Ok(Index {
        release_sha256,
        date: release.date,
        packages,
        fetched_at: now,
        signed: !keys.is_empty(),
    })
}

/// Search the index: names and synopses containing every word of `query` (empty = everything),
/// best matches first, then by name.
pub fn search(index: &Index, query: &str, skip: usize, limit: usize) -> Vec<FeedPackage> {
    let words: Vec<String> = query
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let q = query.trim().to_ascii_lowercase();
    let mut hits: Vec<(u8, &AptPackage)> = index
        .newest()
        .into_iter()
        .filter_map(|p| {
            let name = p.package.to_ascii_lowercase();
            let desc = p.description.as_deref().unwrap_or("").to_ascii_lowercase();
            if !words
                .iter()
                .all(|w| name.contains(w.as_str()) || desc.contains(w.as_str()))
            {
                return None;
            }
            let rank = if q.is_empty() {
                3
            } else if name == q {
                0
            } else if name.starts_with(&q) {
                1
            } else if name.contains(&q) {
                2
            } else {
                3
            };
            Some((rank, p))
        })
        .collect();
    hits.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.package.cmp(&b.1.package)));
    hits.into_iter()
        .skip(skip)
        .take(limit)
        .map(|(_, p)| to_feed_package(p))
        .collect()
}

pub fn to_feed_package(p: &AptPackage) -> FeedPackage {
    FeedPackage {
        id: p.package.clone(),
        name: p.package.clone(),
        latest_version: Some(p.version.clone()),
        publisher: p.maintainer.clone(),
        description: p.description.clone(),
    }
}

/// Every version of a package as [`UpstreamVersion`]s. apt has no per-package publish time:
/// staging's own first sighting starts the quarantine.
pub fn versions(index: &Index, id: &str) -> Vec<UpstreamVersion> {
    index
        .versions_of(id)
        .into_iter()
        .map(|p| UpstreamVersion {
            version: p.version.clone(),
            published_at: None,
            listed: true,
            moderated_ok: None,
            prerelease: false,
            download_url: None,
            package_hash: None,
        })
        .collect()
}

/// What one version resolves to: the `.deb` from the repository, checked by its SHA-256.
pub fn resolve(base: &str, index: &Index, id: &str, version: &str) -> Result<Resolved> {
    let p = index
        .versions_of(id)
        .into_iter()
        .find(|p| p.version == version)
        .ok_or_else(|| FeedError::NotFound(format!("{id} {version}")))?;
    let mut review = Vec::new();
    if !index.signed {
        review.push(UNSIGNED.to_string());
    }
    if p.sha256.is_none() {
        review.push("the index gives no SHA-256 for this package".into());
    }
    if p.filename.split('/').any(|s| s == ".." || s.is_empty()) {
        return Err(FeedError::Refused(format!(
            "{id} {version}: unusable file name {}",
            p.filename
        )));
    }
    let dependencies: Vec<String> = p
        .depends
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .take(50)
        .collect();
    Ok(Resolved {
        image: None,
        chart: None,
        id: p.package.clone(),
        version: p.version.clone(),
        name: Some(p.package.clone()),
        publisher: p.maintainer.clone(),
        description: p.description.clone(),
        installer: Some(InstallerPlan {
            format: Format::Deb,
            url: Some(join(base, &p.filename)),
            embedded: None,
            nested: None,
            archive: None,
            checksum: p.sha256.clone().map(|hex| Checksum {
                algorithm: "sha256".into(),
                hex,
            }),
            architecture: Some(p.architecture.clone()),
            scope: Some("machine".into()),
            installer_type: "deb".into(),
            install_args: vec![],
            msi_properties: vec![],
            product_code: None,
            display_name: Some(p.package.clone()),
            display_version: Some(p.version.clone()),
            display_name_prefix: false,
            android: None,
            alpine: None,
            abi: None,
        }),
        review,
        script: None,
        dropped: vec![],
        dependencies,
        icon_url: None,
        project_url: p.homepage.clone(),
        anti_features: vec![],
        package_sets: vec![],
        signer: None,
        license: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PACKAGES: &str = "Package: htop
Version: 3.3.0-4build1
Architecture: amd64
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Depends: libc6 (>= 2.38), libncursesw6 (>= 6), libtinfo6 (>= 6)
Description: interactive processes viewer
 Htop is an ncursed-based process viewer similar to top.
Section: utils
Filename: pool/main/h/htop/htop_3.3.0-4build1_amd64.deb
Size: 171148
SHA256: 0f4a7c5e33a5e0b1f1c0f2d3c4b5a6978877665544332211aabbccddeeff0011

Package: code
Version: 1.95.0-1730000000
Architecture: amd64
Maintainer: Microsoft Corporation <vscode-linux@microsoft.com>
Description: Code editing. Redefined.
Homepage: https://code.visualstudio.com/
Filename: pool/main/c/code/code_1.95.0-1730000000_amd64.deb
Size: 100
SHA256: AA00000000000000000000000000000000000000000000000000000000000000

Package: code
Version: 1.96.1-1734000000
Architecture: amd64
Description: Code editing. Redefined.
Filename: pool/main/c/code/code_1.96.1-1734000000_amd64.deb
Size: 100
SHA256: bb00000000000000000000000000000000000000000000000000000000000000

Package: broken
Version: 1
";

    fn index() -> Index {
        Index {
            release_sha256: "x".into(),
            date: None,
            packages: parse_packages(std::io::Cursor::new(PACKAGES)).unwrap(),
            fetched_at: Utc::now(),
            signed: true,
        }
    }

    #[test]
    fn packages_index_parses() {
        let i = index();
        assert_eq!(i.packages.len(), 3, "stanza without a file is skipped");
        let h = &i.packages[0];
        assert_eq!(h.package, "htop");
        assert_eq!(
            h.description.as_deref(),
            Some("interactive processes viewer")
        );
        assert!(h.depends.as_deref().unwrap().starts_with("libc6"));
        assert_eq!(i.packages[1].sha256.as_deref().unwrap().len(), 64);
        assert!(i.packages[1].sha256.as_deref().unwrap().starts_with("aa"));
    }

    #[test]
    fn versions_and_search() {
        let i = index();
        let v = versions(&i, "code");
        assert_eq!(v[0].version, "1.96.1-1734000000");
        assert_eq!(v.len(), 2);
        assert_eq!(i.newest().len(), 2);
        let all = search(&i, "", 0, 10);
        assert_eq!(
            all.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            ["code", "htop"]
        );
        assert_eq!(all[0].latest_version.as_deref(), Some("1.96.1-1734000000"));
        assert_eq!(search(&i, "process viewer", 0, 10)[0].id, "htop");
        assert_eq!(search(&i, "", 1, 10).len(), 1);
        assert!(search(&i, "nothing-like-this", 0, 10).is_empty());
    }

    #[test]
    fn resolve_points_at_the_pool_file() {
        let i = index();
        let r = resolve("https://repo.example/apt", &i, "code", "1.95.0-1730000000").unwrap();
        let p = r.installer.unwrap();
        assert_eq!(p.format, Format::Deb);
        assert_eq!(
            p.url.as_deref(),
            Some("https://repo.example/apt/pool/main/c/code/code_1.95.0-1730000000_amd64.deb")
        );
        assert_eq!(p.checksum.unwrap().algorithm, "sha256");
        assert!(r.review.is_empty());
        assert_eq!(
            r.project_url.as_deref(),
            Some("https://code.visualstudio.com/")
        );
        let mut unsigned = i.clone();
        unsigned.signed = false;
        assert_eq!(
            resolve("https://r", &unsigned, "htop", "3.3.0-4build1")
                .unwrap()
                .review,
            [UNSIGNED]
        );
        assert!(resolve("https://r", &i, "htop", "9").is_err());
    }

    #[test]
    fn release_parses() {
        let r = parse_release(
            "Origin: Ubuntu\nDate: Thu, 25 Apr 2024 15:10:33 UTC\nValid-Until: Thu, 02 May 2024 15:10:33 UTC\nSHA256:\n 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  1234 main/binary-amd64/Packages.gz\n abc 1 bad\nMD5Sum:\n 0123 1 x\n",
        );
        assert_eq!(r.sha256.len(), 1);
        assert_eq!(r.sha256["main/binary-amd64/Packages.gz"].1, 1234);
        assert!(r.date.is_some() && r.valid_until.is_some());
    }

    #[test]
    fn options_are_checked() {
        assert!(
            options(&json!({"suite": "noble", "components": ["main"]})).is_err(),
            "no key"
        );
        let o = options(&json!({"suite": "noble", "components": "main universe", "trusted": true}))
            .unwrap();
        assert_eq!(o.components, ["main", "universe"]);
        assert_eq!(o.architecture, "amd64");
        assert!(options(&json!({"suite": "../x", "trusted": true})).is_err());
        assert!(options(&json!({"suite": "./", "trusted": true})).is_ok());
        assert!(
            options(&json!({"suite": "noble", "components": ["ma/in"], "trusted": true})).is_err()
        );
        assert!(
            options(&json!({"suite": "noble", "components": ["main"], "signed_by": "nope"}))
                .is_err()
        );
    }

    #[test]
    fn paths() {
        let o =
            options(&json!({"suite": "noble", "components": ["main"], "trusted": true})).unwrap();
        assert_eq!(
            dist_base("https://a/ubuntu/", &o),
            "https://a/ubuntu/dists/noble"
        );
        assert_eq!(index_stems(&o), ["main/binary-amd64/Packages"]);
        let f = options(&json!({"suite": "./", "trusted": true})).unwrap();
        assert_eq!(dist_base("https://a/repo/", &f), "https://a/repo");
        assert_eq!(index_stems(&f), ["Packages"]);
    }

    #[test]
    fn decompresses_and_caps() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(PACKAGES.as_bytes()).unwrap();
        let b = gz.finish().unwrap();
        assert_eq!(
            decompress("Packages.gz", &b, 1 << 20).unwrap(),
            PACKAGES.as_bytes()
        );
        assert!(matches!(
            decompress("Packages.gz", &b, 10),
            Err(FeedError::TooLarge(_))
        ));
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut std::io::Cursor::new(PACKAGES.as_bytes()), &mut xz).unwrap();
        assert_eq!(
            decompress("Packages.xz", &xz, 1 << 20).unwrap(),
            PACKAGES.as_bytes()
        );
        assert!(decompress("Packages.xz", &xz, 10).is_err());
    }
}
