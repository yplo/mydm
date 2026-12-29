// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! FreeBSD pkg repositories as a feed (`FeedKind::Freebsd`; docs/design/freebsd-agent.md,
//! "pkg repositories as app feeds"): FreeBSD's own `quarterly` and `latest` package sets,
//! mirrors, and repositories made with `pkg repo` or poudriere, for one ABI
//! (`FreeBSD:14:amd64`).
//!
//! The catalogue is `packagesite.pkg`: a tar (zstd, xz or gzip) of `packagesite.yaml`, one JSON
//! object per line and package, with its signature:
//!
//! - **fingerprints** (pkg.freebsd.org): `packagesite.yaml.sig`, RSA PKCS#1 v1.5 with SHA-256
//!   over the *hex text* of the file's SHA-256, and `packagesite.yaml.pub`, the PEM key that made
//!   it, accepted when the SHA-256 of that file is one of `options.fingerprints` (the files of
//!   `/usr/share/keys/pkg/trusted` hold the same value).
//! - **public key** (`pkg repo <dir> <key>`): `signature`, the same construction with a zero
//!   byte after it, checked with `options.signed_by` (the `pubkey` of the repository's
//!   configuration).
//!
//! Integrity does not rest on TLS (AGENTS.md): without a matching signature the feed is refused,
//! unless the admin marks it `trusted` (then every version needs review). Every package's
//! checksum (SHA-256, or BLAKE2b in pkg's base32) comes from that signed catalogue, and the
//! downloaded file must match it.
//!
//! Options (`app_feeds.options`): `{"abi": "FreeBSD:14:amd64", "fingerprints": ["b0170035…"],
//! "signed_by": "-----BEGIN PUBLIC KEY-----…", "trusted": false}`. `${ABI}` in the feed's URL
//! stands for the ABI, as in `/etc/pkg/FreeBSD.conf`.

use crate::{
    join, read_capped, Checksum, FeedClient, FeedError, FeedPackage, Format, InstallerPlan,
    Resolved, Result, UpstreamVersion,
};
use chrono::{DateTime, Utc};
use rsa::traits::PublicKeyParts;
use rsa::RsaPublicKey;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

/// Largest compressed catalogue downloaded (FreeBSD's own is about 10 MB).
pub const MAX_INDEX_COMPRESSED: u64 = 64 << 20;
/// Largest catalogue after decompression (FreeBSD's own is about 70 MB).
pub const MAX_INDEX: u64 = 256 << 20;
/// Largest list of PEM keys in the options.
pub const MAX_KEYS: usize = 64 * 1024;

/// Review note on every version of a repository read without a signature.
pub const UNSIGNED: &str = "repository is marked trusted: its catalogue's signature is not checked";

/// A feed's FreeBSD options, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreebsdOptions {
    /// `FreeBSD:<major>:<arch>`, as `pkg config abi` prints it.
    pub abi: String,
    /// SHA-256 of trusted key files, lower-case hex.
    pub fingerprints: Vec<String>,
    /// PEM public keys.
    pub signed_by: String,
    pub trusted: bool,
}

/// An ABI as a feed names it: an OS, its major release and an architecture.
fn abi_ok(s: &str) -> bool {
    let p: Vec<&str> = s.split(':').collect();
    p.len() == 3
        && s.len() <= 64
        && p[0] == "FreeBSD"
        && !p[1].is_empty()
        && p[1].chars().all(|c| c.is_ascii_digit())
        && !p[2].is_empty()
        && p[2].chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Read and check `options` for a FreeBSD feed (also used by the API when a feed is saved).
pub fn options(v: &Value) -> std::result::Result<FreebsdOptions, String> {
    let abi = v["abi"]
        .as_str()
        .unwrap_or("FreeBSD:14:amd64")
        .trim()
        .to_string();
    if !abi_ok(&abi) {
        return Err(
            "options.abi: FreeBSD:14:amd64, FreeBSD:15:aarch64… (as `pkg config abi` prints it)"
                .into(),
        );
    }
    let trusted = v["trusted"].as_bool().unwrap_or(false);
    let mut fingerprints = Vec::new();
    match &v["fingerprints"] {
        Value::Null => {}
        Value::Array(a) if a.len() <= 20 => {
            for f in a {
                let f = f
                    .as_str()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
                    .ok_or("options.fingerprints: each is a SHA-256 in hex (64 characters), the `fingerprint` of a file in /usr/share/keys/pkg/trusted")?;
                fingerprints.push(f);
            }
        }
        _ => return Err("options.fingerprints: a list of at most 20 SHA-256 fingerprints".into()),
    }
    let signed_by = v["signed_by"].as_str().unwrap_or("").trim().to_string();
    if signed_by.len() > MAX_KEYS {
        return Err("options.signed_by: at most 64 KB".into());
    }
    if !signed_by.is_empty() {
        crate::alpine::keys(&signed_by)?;
    }
    if fingerprints.is_empty() && signed_by.is_empty() && !trusted {
        return Err("options.fingerprints (or options.signed_by): the fingerprints of the repository's signing keys (signature_type: fingerprints) or its public key (signature_type: pubkey); or set trusted for a repository that is not signed".into());
    }
    Ok(FreebsdOptions {
        abi,
        fingerprints,
        signed_by,
        trusted,
    })
}

/// The repository's address for its ABI, ending in `/`.
pub fn base_url(url: &str, o: &FreebsdOptions) -> String {
    let url = url.trim().replace("${ABI}", &o.abi);
    format!("{}/", url.trim_end_matches('/'))
}

/// pkg's base32 (`pkg_checksum_encode_base32`): z-base-32's alphabet, bits taken lowest first.
fn base32(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in s.bytes() {
        let v = ALPHABET.iter().position(|a| *a == c)? as u32;
        acc |= v << bits;
        bits += 5;
        if bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    // What is left is padding and must be zero.
    (acc == 0).then_some(out)
}

/// A package's `sum`: plain SHA-256 hex, or `<type>$<digest>` as pkg's `pkg_hash_type` numbers
/// them (0 SHA-256 base32, 1 SHA-256 hex, 2 BLAKE2b base32). `None` for types MyDM doesn't
/// check.
pub fn checksum(sum: &str) -> Option<Checksum> {
    let hex_of = |algorithm: &str, raw: Vec<u8>, len: usize| {
        (raw.len() == len).then(|| Checksum {
            algorithm: algorithm.into(),
            hex: hex::encode(raw),
        })
    };
    match sum.split_once('$') {
        None | Some(("1", _)) => {
            let h = sum.rsplit('$').next()?;
            hex_of("sha256", hex::decode(h).ok()?, 32)
        }
        Some(("0", b)) => hex_of("sha256", base32(b)?, 32),
        Some(("2", b)) => hex_of("blake2b", base32(b)?, 64),
        _ => None,
    }
}

/// One package of the catalogue (the fields MyDM uses).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FreebsdPackage {
    pub name: String,
    pub version: String,
    /// The ABI the package is for; `FreeBSD:14:*` for packages of any processor.
    pub abi: String,
    pub comment: Option<String>,
    pub maintainer: Option<String>,
    pub www: Option<String>,
    pub license: Option<String>,
    pub categories: Vec<String>,
    pub size: u64,
    pub sum: Option<Checksum>,
    /// The file, relative to the repository.
    pub path: String,
    pub depends: Vec<String>,
}

#[derive(Deserialize)]
struct Dep {
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
struct Line {
    name: String,
    version: String,
    #[serde(default)]
    abi: String,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    maintainer: Option<String>,
    #[serde(default)]
    www: Option<String>,
    #[serde(default)]
    sum: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    repopath: Option<String>,
    #[serde(default)]
    pkgsize: u64,
    #[serde(default)]
    licenselogic: Option<String>,
    #[serde(default)]
    licenses: Vec<String>,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    deps: BTreeMap<String, Dep>,
}

fn short(s: Option<String>, n: usize) -> Option<String> {
    s.map(|s| s.trim().chars().take(n).collect::<String>())
        .filter(|s| !s.is_empty())
}

/// Whether a package's ABI fits the feed's (`FreeBSD:14:*` fits every processor; pkg compares
/// without case).
fn abi_fits(pkg: &str, feed: &str) -> bool {
    let (p, f): (Vec<&str>, Vec<&str>) = (pkg.split(':').collect(), feed.split(':').collect());
    p.len() == f.len()
        && p.iter()
            .zip(&f)
            .all(|(a, b)| *a == "*" || a.eq_ignore_ascii_case(b))
}

/// Names, versions and file paths as they may appear in a URL and on pkg's command line.
fn name_ok(s: &str) -> bool {
    s.len() <= 128
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+._-".contains(c))
}
fn version_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+._,-".contains(c))
}
fn path_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 400
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+._-~$,/".contains(c))
        && !s.split('/').any(|p| p.is_empty() || p.starts_with('.'))
}

/// Parse `packagesite.yaml` (one JSON object per line), keeping packages for `abi`. Lines this
/// version can't read, and packages with a name, version or path it wouldn't use, are left out.
pub fn parse_packagesite(text: &str, abi: &str) -> Vec<FreebsdPackage> {
    text.lines()
        .filter_map(|l| serde_json::from_str::<Line>(l.trim()).ok())
        .filter_map(|l| {
            let path = l.repopath.or(l.path)?;
            if !name_ok(&l.name) || !version_ok(&l.version) || !path_ok(&path) {
                return None;
            }
            if !abi_fits(&l.abi, abi) {
                return None;
            }
            let word = if l.licenselogic.as_deref() == Some("or") {
                " or "
            } else {
                " and "
            };
            Some(FreebsdPackage {
                name: l.name,
                version: l.version,
                abi: l.abi,
                comment: short(l.comment, 300),
                maintainer: short(l.maintainer, 200),
                www: short(l.www, 300),
                license: short(Some(l.licenses.join(word)), 200),
                categories: l.categories.into_iter().take(10).collect(),
                size: l.pkgsize,
                sum: checksum(&l.sum),
                path,
                depends: l
                    .deps
                    .into_iter()
                    .take(50)
                    .map(|(n, d)| match d.version {
                        Some(v) => format!("{n}@{v}"),
                        None => n,
                    })
                    .map(|d| d.chars().take(200).collect())
                    .collect(),
            })
        })
        .collect()
}

/// The packages of one feed, from one signed catalogue.
#[derive(Debug, Clone, Default)]
pub struct Index {
    /// SHA-256 of the catalogue file, so an unchanged repository isn't read again.
    pub release_sha256: String,
    pub date: Option<DateTime<Utc>>,
    pub packages: Vec<FreebsdPackage>,
    pub fetched_at: DateTime<Utc>,
    pub signed: bool,
    /// The repository's address, ending in `/`.
    pub base: String,
}

// ---------- versions ----------

/// One component of a version, ordered as pkg orders it (pkg-version(8)): the number (-1 where a
/// component starts with a letter, so `1.rc1` < `1`; -2 for `*`), then the letter or stage word,
/// then the patch number after it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Component {
    n: i64,
    a: i64,
    pl: i64,
}

/// Words that stand for a stage of a release rather than for their first letter alone; they start
/// a component of their own (`10alpha` = `10.a`). `pl` sorts before every letter.
const STAGES: [&str; 6] = ["pl", "snap", "alpha", "beta", "pre", "rc"];

fn number(s: &str) -> (Option<i64>, &str) {
    let end = s.bytes().take_while(u8::is_ascii_digit).count();
    let n = (end > 0).then(|| s[..end].parse().unwrap_or(i64::MAX));
    (n, &s[end..])
}

/// The next component of `s`, and what follows it.
fn component(s: &str) -> (Component, &str) {
    let mut c = Component::default();
    let (n, mut rest) = number(s);
    if n.is_none() && rest.starts_with('*') {
        c.n = -2;
        return (c, rest.find('+').map_or("", |i| &rest[i..]));
    }
    c.n = n.unwrap_or(-1);
    let letters = rest.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
    if letters > 0 {
        let word = rest[..letters].to_ascii_lowercase();
        let stage = STAGES.contains(&word.as_str());
        // After a number a stage word is left for the next component.
        if !(stage && n.is_some()) {
            c.a = match word.as_str() {
                "pl" => 0,
                w => (w.as_bytes()[0] - b'a') as i64 + 2,
            };
            let (pl, r) = number(&rest[letters..]);
            c.pl = pl.unwrap_or(-1);
            rest = r;
        }
    }
    let rest =
        rest.trim_start_matches(|x: char| !x.is_ascii_alphanumeric() && x != '+' && x != '*');
    (c, rest)
}

/// A version split into its epoch (`,N`), revision (`_N`) and the rest.
fn parts(v: &str) -> (u64, u64, &str) {
    let (v, epoch) = match v.rsplit_once(',') {
        Some((a, e)) => (a, e.parse().unwrap_or(0)),
        None => (v, 0),
    };
    let (v, rev) = match v.rsplit_once('_') {
        Some((a, r)) if r.bytes().all(|c| c.is_ascii_digit()) => (a, r.parse().unwrap_or(0)),
        _ => (v, 0),
    };
    (epoch, rev, v)
}

/// Compare versions as `pkg version -t` does: the port epoch first, then the version, then the
/// port revision (`1.0.b1` < `1.0` < `1.0_1` < `1.0.1` < `0.9,1`).
pub fn compare(a: &str, b: &str) -> Ordering {
    let ((ea, ra, mut a), (eb, rb, mut b)) = (parts(a), parts(b));
    if ea != eb {
        return ea.cmp(&eb);
    }
    // Components up to a `+` first; what follows it is compared only when both reached theirs.
    let open = |s: &str| !s.is_empty() && !s.starts_with('+');
    while !a.is_empty() || !b.is_empty() {
        if !open(a) && !open(b) {
            a = a.strip_prefix('+').unwrap_or(a);
            b = b.strip_prefix('+').unwrap_or(b);
            continue;
        }
        let (mut x, mut y) = (Component::default(), Component::default());
        if open(a) {
            (x, a) = component(a);
        }
        if open(b) {
            (y, b) = component(b);
        }
        if x != y {
            return x.cmp(&y);
        }
    }
    ra.cmp(&rb)
}

impl Index {
    /// Every build of one package, newest first.
    pub fn versions_of(&self, id: &str) -> Vec<&FreebsdPackage> {
        let mut v: Vec<&FreebsdPackage> = self.packages.iter().filter(|p| p.name == id).collect();
        v.sort_by(|a, b| compare(&b.version, &a.version));
        v
    }

    /// The newest build of each package, by name.
    pub fn newest(&self) -> Vec<&FreebsdPackage> {
        let mut by: HashMap<&str, &FreebsdPackage> = HashMap::new();
        for p in &self.packages {
            match by.get(p.name.as_str()) {
                Some(o) if compare(&p.version, &o.version).is_le() => {}
                _ => {
                    by.insert(p.name.as_str(), p);
                }
            }
        }
        let mut v: Vec<&FreebsdPackage> = by.into_values().collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }
}

// ---------- the catalogue ----------

/// The tar inside a `.pkg`, whatever it is compressed with.
pub fn unpack(bytes: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;
    if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let err = |e: String| FeedError::Parse(format!("packagesite.pkg: {e}"));
        let mut d =
            ruzstd::decoding::StreamingDecoder::new(bytes).map_err(|e| err(e.to_string()))?;
        let mut out = Vec::new();
        (&mut d)
            .take(MAX_INDEX + 1)
            .read_to_end(&mut out)
            .map_err(|e| err(e.to_string()))?;
        if out.len() as u64 > MAX_INDEX {
            return Err(FeedError::TooLarge(MAX_INDEX));
        }
        return Ok(out);
    }
    let name = if bytes.starts_with(&[0xfd, b'7', b'z', b'X', b'Z']) {
        "packagesite.xz"
    } else if bytes.starts_with(&[0x1f, 0x8b]) {
        "packagesite.gz"
    } else {
        "packagesite.tar"
    };
    crate::apt::decompress(name, bytes, MAX_INDEX)
}

/// Whether `sig` is an RSA signature by `key` over the hex text of `data`'s SHA-256. `pkg repo`
/// with a key file writes the signature with a zero byte after it (pkg 2.9.2).
fn signature_ok(key: &RsaPublicKey, data: &[u8], sig: &[u8]) -> bool {
    let sig = match sig.split_last() {
        Some((0, rest)) if rest.len() == key.size() => rest,
        _ => sig,
    };
    let text = hex::encode(Sha256::digest(data));
    key.verify(
        rsa::Pkcs1v15Sign::new::<Sha256>(),
        &Sha256::digest(text.as_bytes()),
        sig,
    )
    .is_ok()
}

/// Read `packagesite.pkg` (blocking; tests call it directly): its signature must be made by a key
/// the options trust, unless the feed is `trusted`.
pub fn parse_index(bytes: &[u8], o: &FreebsdOptions) -> Result<Index> {
    let tar = unpack(bytes)?;
    let files: HashMap<String, Vec<u8>> = crate::alpine::tar_files(&tar).into_iter().collect();
    drop(tar);
    let yaml = files
        .get("packagesite.yaml")
        .ok_or_else(|| FeedError::Parse("packagesite.pkg has no packagesite.yaml".into()))?;
    let by_fingerprint = || {
        let (sig, pem) = (
            files.get("packagesite.yaml.sig")?,
            files.get("packagesite.yaml.pub")?,
        );
        if !o.fingerprints.contains(&hex::encode(Sha256::digest(pem))) {
            return None;
        }
        let keys = crate::alpine::keys(std::str::from_utf8(pem).ok()?).ok()?;
        keys.iter()
            .any(|k| signature_ok(k, yaml, sig))
            .then_some(())
    };
    let by_key = || {
        let sig = files
            .get("signature")
            .or_else(|| files.get("packagesite.yaml.sig"))?;
        let keys = crate::alpine::keys(&o.signed_by).ok()?;
        keys.iter()
            .any(|k| signature_ok(k, yaml, sig))
            .then_some(())
    };
    let signed = by_fingerprint().is_some() || (!o.signed_by.is_empty() && by_key().is_some());
    if !signed && !(o.trusted && o.fingerprints.is_empty() && o.signed_by.is_empty()) {
        return Err(FeedError::Refused(
            "packagesite.pkg is not signed by a configured key".into(),
        ));
    }
    let text = String::from_utf8_lossy(yaml);
    let packages = parse_packagesite(&text, &o.abi);
    if packages.is_empty() && !text.trim().is_empty() {
        return Err(FeedError::Parse(format!(
            "packagesite.yaml has no package for {}",
            o.abi
        )));
    }
    Ok(Index {
        packages,
        signed,
        fetched_at: Utc::now(),
        ..Default::default()
    })
}

/// Read the repository's signed catalogue (again only when its file changed since `prev`).
pub async fn fetch_index(c: &FeedClient, prev: Option<&Index>) -> Result<Index> {
    let o = options(&c.cfg.options).map_err(FeedError::Refused)?;
    let base = base_url(&c.cfg.url, &o);
    let resp = c.get_cached(&join(&base, "packagesite.pkg"), "*/*").await?;
    let date = resp
        .headers()
        .get(reqwest::header::LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| DateTime::parse_from_rfc2822(v).ok())
        .map(|d| d.with_timezone(&Utc));
    let bytes = read_capped(resp, MAX_INDEX_COMPRESSED).await?;
    let release_sha256 = hex::encode(Sha256::digest(&bytes));
    if let Some(p) = prev.filter(|p| p.release_sha256 == release_sha256) {
        return Ok(Index {
            fetched_at: Utc::now(),
            ..p.clone()
        });
    }
    let i = tokio::task::spawn_blocking(move || parse_index(&bytes, &o))
        .await
        .map_err(|e| FeedError::Parse(format!("catalogue: {e}")))??;
    Ok(Index {
        release_sha256,
        date,
        base,
        ..i
    })
}

/// Search the catalogue: names and descriptions containing every word of `query` (empty =
/// everything), best matches first, then by name.
pub fn search(index: &Index, query: &str, skip: usize, limit: usize) -> Vec<FeedPackage> {
    let q = query.trim().to_ascii_lowercase();
    let words: Vec<&str> = q.split_whitespace().collect();
    let mut hits: Vec<(u8, &FreebsdPackage)> = index
        .newest()
        .into_iter()
        .filter_map(|p| {
            let name = p.name.to_ascii_lowercase();
            let text = p.comment.as_deref().unwrap_or("").to_ascii_lowercase();
            if !words.iter().all(|w| name.contains(w) || text.contains(w)) {
                return None;
            }
            let rank = match () {
                _ if q.is_empty() => 3,
                _ if name == q => 0,
                _ if name.starts_with(&q) => 1,
                _ if name.contains(&q) => 2,
                _ => 3,
            };
            Some((rank, p))
        })
        .collect();
    hits.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.name.cmp(&b.1.name)));
    hits.into_iter()
        .skip(skip)
        .take(limit)
        .map(|(_, p)| FeedPackage {
            id: p.name.clone(),
            name: p.name.clone(),
            latest_version: Some(p.version.clone()),
            publisher: p.maintainer.clone(),
            description: p.comment.clone(),
        })
        .collect()
}

/// Every version of a package, newest first. Staging's own first sighting starts the
/// quarantine, as for apt, rpm and Alpine (build times are the packager's word).
pub fn versions(index: &Index, id: &str) -> Vec<UpstreamVersion> {
    let mut seen = std::collections::HashSet::new();
    index
        .versions_of(id)
        .into_iter()
        .filter(|p| seen.insert(p.version.clone()))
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

/// What one version resolves to: the `.pkg` from the repository with the checksum of the signed
/// catalogue.
pub fn resolve(index: &Index, id: &str, version: &str) -> Result<Resolved> {
    let p = index
        .versions_of(id)
        .into_iter()
        .find(|p| p.version == version)
        .ok_or_else(|| FeedError::NotFound(format!("{id} {version}")))?;
    let mut review = Vec::new();
    if !index.signed {
        review.push(UNSIGNED.to_string());
    }
    if p.sum.is_none() {
        review.push("the catalogue gives no checksum MyDM can check for this package".into());
    }
    // `*` (every processor) maps to no architecture at all, like noarch.
    let architecture = p.abi.rsplit(':').next().filter(|a| *a != "*");
    Ok(Resolved {
        image: None,
        chart: None,
        id: p.name.clone(),
        version: p.version.clone(),
        name: Some(p.name.clone()),
        publisher: p.maintainer.clone(),
        description: p.comment.clone(),
        installer: Some(InstallerPlan {
            format: Format::Freebsd,
            url: Some(join(&index.base, &p.path)),
            embedded: None,
            nested: None,
            archive: None,
            checksum: p.sum.clone(),
            architecture: architecture.map(String::from),
            scope: Some("machine".into()),
            installer_type: "pkg".into(),
            install_args: vec![],
            msi_properties: vec![],
            product_code: None,
            display_name: Some(p.name.clone()),
            display_version: Some(p.version.clone()),
            display_name_prefix: false,
            android: None,
            alpine: None,
            abi: Some(p.abi.clone()),
        }),
        review,
        script: None,
        dropped: vec![],
        dependencies: p.depends.clone(),
        icon_url: None,
        project_url: p.www.clone(),
        anti_features: vec![],
        package_sets: vec![],
        signer: None,
        license: p.license.clone(),
    })
}

// ---------- the package file ----------

/// How much of a package is unpacked to find its manifest, which pkg writes first.
const MANIFEST_MAX: u64 = 8 << 20;

/// The first `MANIFEST_MAX` bytes of the tar inside a `.pkg` file.
fn head(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::{Error, Read, Seek, Write};
    /// Takes what fits and then refuses, which ends the xz decoder early.
    struct Head(Vec<u8>);
    impl Write for Head {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            let n = b.len().min(MANIFEST_MAX as usize - self.0.len());
            self.0.extend_from_slice(&b[..n]);
            if n == 0 && !b.is_empty() {
                return Err(Error::other("enough read"));
            }
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut f = std::io::BufReader::new(std::fs::File::open(path)?);
    let mut magic = [0u8; 6];
    f.read_exact(&mut magic)?;
    f.rewind()?;
    let mut out = Vec::new();
    if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        ruzstd::decoding::StreamingDecoder::new(f)
            .map_err(|e| Error::other(e.to_string()))?
            .take(MANIFEST_MAX)
            .read_to_end(&mut out)?;
    } else if magic == [0xfd, b'7', b'z', b'X', b'Z', 0] {
        let mut h = Head(Vec::new());
        let r = lzma_rs::xz_decompress(&mut f, &mut h);
        if (h.0.len() as u64) < MANIFEST_MAX {
            r.map_err(|e| Error::other(format!("{e:?}")))?;
        }
        out = h.0;
    } else if magic.starts_with(&[0x1f, 0x8b]) {
        flate2::read::GzDecoder::new(f)
            .take(MANIFEST_MAX)
            .read_to_end(&mut out)?;
    } else {
        f.take(MANIFEST_MAX).read_to_end(&mut out)?;
    }
    Ok(out)
}

/// Name and version a `.pkg` file gives itself (`+COMPACT_MANIFEST`, the archive's first member).
pub fn read_manifest(path: &std::path::Path) -> Result<(String, String)> {
    #[derive(Deserialize)]
    struct Manifest {
        name: String,
        version: String,
    }
    let bad = |e: String| FeedError::Parse(format!("not a FreeBSD package: {e}"));
    let tar = head(path).map_err(|e| bad(e.to_string()))?;
    let (_, m) = crate::alpine::tar_files(&tar)
        .into_iter()
        .find(|(n, _)| n.trim_start_matches('/') == "+COMPACT_MANIFEST")
        .ok_or_else(|| bad("no +COMPACT_MANIFEST".into()))?;
    let m: Manifest = serde_json::from_slice(&m).map_err(|e| bad(e.to_string()))?;
    Ok((m.name, m.version))
}

/// Review notes about a downloaded package (blocking): it must be the package and version the
/// catalogue listed, since the agent finds it on the device by that name.
pub fn check_package(path: &std::path::Path, name: &str, version: &str) -> Vec<String> {
    match read_manifest(path) {
        Ok((n, v)) if n == name && v == version => vec![],
        Ok((n, v)) => vec![format!("the .pkg is {n} {v}, not {name} {version}")],
        Err(e) => vec![e.to_string()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn versions_order_like_pkg() {
        use Ordering::*;
        for (a, b, o) in [
            ("1", "2", Less),
            ("2", "2", Equal),
            ("2", "1,1", Less),
            ("1.pl1", "1.alpha1", Less),
            ("1.alpha1", "1.beta1", Less),
            ("1.beta1", "1.pre1", Less),
            ("1.pre1", "1.rc1", Less),
            ("1.rc1", "1", Less),
            ("1.pl1", "1.snap1", Less),
            ("1.snap1", "1.alpha1", Greater),
            ("10alpha", "10", Less),
            ("10", "10a", Less),
            ("10a", "10b", Less),
            ("2.*", "2.9f7", Less),
            ("2.9f7", "3.*", Less),
            ("1.2.3", "1.2.10", Less),
            ("1.0", "1.0_1", Less),
            ("1.0_2", "1.0_10", Less),
            ("1.0_1", "1.0.1", Less),
            ("162.0,2", "163.0", Greater),
            ("1.18.6_1,3", "1.18.7,3", Less),
            ("10", "10.0.0", Equal),
            ("2.3.2", "2.3.2", Equal),
        ] {
            assert_eq!(compare(a, b), o, "{a} vs {b}");
            assert_eq!(compare(b, a), o.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn checksums_of_every_kind_pkg_writes() {
        // tree-2.3.2 of FreeBSD 14's `latest` set and its BLAKE2b.
        let c = checksum("2$mesd3w4pg4xc43xf7ooibh5fa9qkspaicewq5mqpi6sso43h3h799eiwo71pnfsqeja8xz5mji7npiugt575rjz97negdjfnrhw8jsn").unwrap();
        assert_eq!(c.algorithm, "blake2b");
        assert_eq!(c.hex.len(), 128);
        assert!(c.is_strong());
        let hex = "a".repeat(64);
        assert_eq!(checksum(&hex).unwrap().algorithm, "sha256");
        assert_eq!(checksum(&format!("1${hex}")).unwrap().hex, hex);
        for bad in ["", "abc", "9$zz", "2$mesd", "0$!!!!", "5$mesd3w4p"] {
            assert!(checksum(bad).is_none(), "{bad}");
        }
    }

    const LINE: &str = r#"{"name":"tree","origin":"sysutils/tree","version":"2.3.2","comment":"Tree view","maintainer":"a@b","www":"https://example.org/","abi":"FreeBSD:14:amd64","sum":"1$SUM","path":"All/Hashed/tree-2.3.2~2$mesd3w4p.pkg","repopath":"All/Hashed/tree-2.3.2~2$mesd3w4p.pkg","licenselogic":"or","licenses":["GPLv2+","MIT"],"pkgsize":64382,"categories":["sysutils"],"deps":{"pcre2":{"origin":"devel/pcre2","version":"10.46"}},"a_newer_field":{"x":1}}"#;

    fn line() -> String {
        LINE.replace("SUM", &"b".repeat(64))
    }

    #[test]
    fn catalogue_lines_and_abi_filter() {
        let any = line().replace("14:amd64", "14:*").replace("tree", "docs");
        let arm = line().replace("amd64", "aarch64");
        let text = format!("{}\n{any}\n{arm}\nnot json\n", line());
        let p = parse_packagesite(&text, "FreeBSD:14:amd64");
        assert_eq!(p.len(), 2, "{p:?}");
        assert_eq!(p[0].name, "tree");
        assert_eq!(p[0].license.as_deref(), Some("GPLv2+ or MIT"));
        assert_eq!(p[0].depends, ["pcre2@10.46"]);
        let i = Index {
            packages: p,
            signed: true,
            base: "https://pkg.example/FreeBSD:14:amd64/latest/".into(),
            ..Default::default()
        };
        let r = resolve(&i, "tree", "2.3.2").unwrap();
        assert!(r.review.is_empty(), "{:?}", r.review);
        let plan = r.installer.unwrap();
        assert_eq!(
            plan.url.unwrap(),
            "https://pkg.example/FreeBSD:14:amd64/latest/All/Hashed/tree-2.3.2~2$mesd3w4p.pkg"
        );
        assert_eq!(plan.architecture.as_deref(), Some("amd64"));
        assert_eq!(plan.abi.as_deref(), Some("FreeBSD:14:amd64"));
        let docs = resolve(&i, "docs", "2.3.2").unwrap().installer.unwrap();
        assert_eq!(docs.architecture, None);
        assert_eq!(search(&i, "tree", 0, 10)[0].id, "tree");
    }

    #[test]
    fn names_and_paths_stay_usable() {
        for (from, to) in [
            ("All/Hashed/", "../"),
            ("All/Hashed/", "/"),
            ("All/Hashed/", "https://evil/"),
            ("All/Hashed/", "a?b"),
            ("\"tree\"", "\"-y\""),
            ("\"2.3.2\"", "\"2 3\""),
        ] {
            let l = line().replace(from, to);
            assert_ne!(l, line());
            assert!(parse_packagesite(&l, "FreeBSD:14:amd64").is_empty(), "{l}");
        }
    }

    #[test]
    fn options_need_a_fingerprint_a_key_or_trust() {
        assert!(options(&json!({})).is_err());
        let fp = "B0170035af3acc5f3f3ae1859dc717101b4e6c1d0a794ad554928ca0cbb2f438";
        let o = options(&json!({"fingerprints": [fp]})).unwrap();
        assert_eq!(o.abi, "FreeBSD:14:amd64");
        assert_eq!(o.fingerprints[0], fp.to_lowercase());
        assert_eq!(
            base_url("https://pkg.freebsd.org/${ABI}/quarterly/", &o),
            "https://pkg.freebsd.org/FreeBSD:14:amd64/quarterly/"
        );
        for bad in [
            json!({"fingerprints": ["abc"]}),
            json!({"fingerprints": "x"}),
            json!({"trusted": true, "abi": "FreeBSD:14"}),
            json!({"trusted": true, "abi": "FreeBSD:14:../.."}),
            json!({"signed_by": "not a key"}),
        ] {
            assert!(options(&bad).is_err(), "{bad}");
        }
    }
}
