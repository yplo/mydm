// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Alpine (apk) repositories as a feed (`FeedKind::Alpine`; PLAN.md, "Upstream updates", Alpine
//! sources): Alpine's own `main` and `community` repositories, mirrors, and repositories made
//! with `abuild` or `apk mkndx`, as an `/etc/apk/repositories` line names them, for one
//! architecture. Two index formats:
//!
//! - **v2** (`APKINDEX.tar.gz` under `<url>/<arch>/`, every Alpine release): two gzip members,
//!   a signature (`.SIGN.RSA.<key>`, `.SIGN.RSA256.<key>` or `.SIGN.RSA512.<key>`: RSA PKCS#1
//!   v1.5 over the second member's compressed bytes, SHA-1, SHA-256 or SHA-512) and the index
//!   itself (`DESCRIPTION`, `APKINDEX`: `K:value` records). Each package's `C:` is the SHA-1 of
//!   its control member (`Q1` + base64).
//! - **v3** (`packages.adb`, apk-tools 3, read with [`crate::adb`]): an ADB signed with the same
//!   RSA keys; each package's `hashes` is the SHA-256 of a v3 package's ADB (or the SHA-1 of a
//!   v2 package's control member).
//!
//! Integrity does not rest on TLS (AGENTS.md): the index must be signed by a key the admin
//! configured (`options.signed_by`: PEM public keys, the `*.rsa.pub` files of
//! `/etc/apk/keys`), unless the admin marks the feed `trusted` (then every version needs
//! review). A downloaded package is tied to the index: a v2 package's control member must have
//! the index's SHA-1 and carry the SHA-256 (`datahash`) of its data member, and its own
//! signature must come from a configured key (SHA-1 alone is not enough to approve on its own);
//! a v3 package's ADB must have the index's SHA-256, and every file its digest.
//!
//! Options (`app_feeds.options`): `{"architecture": "x86_64", "signed_by": "-----BEGIN PUBLIC
//! KEY-----…", "trusted": false, "index": "v2" | "v3"}`. A URL ending in `.adb` is a v3 index
//! itself; otherwise the index is `<url>/<arch>/APKINDEX.tar.gz` (v2, default) or
//! `<url>/<arch>/packages.adb` (v3).

use crate::{
    adb, join, read_capped, FeedClient, FeedError, FeedPackage, Format, InstallerPlan, Resolved,
    Result, UpstreamVersion,
};
use base64::Engine;
use chrono::{DateTime, Utc};
use rsa::RsaPublicKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashMap;
use std::io::{BufRead, Read};

/// Largest compressed index downloaded (Alpine's community index is about 1.5 MB).
pub const MAX_INDEX_COMPRESSED: u64 = 64 << 20;
/// Largest index after decompression.
pub const MAX_INDEX: u64 = 256 << 20;
/// Largest list of PEM keys in the options.
pub const MAX_KEYS: usize = 64 * 1024;

/// Review note on every version of a repository read without a signature.
pub const UNSIGNED: &str = "repository is marked trusted: its index signature is not checked";
/// Review note for a v2 package whose own signature is not from a configured key.
pub const PACKAGE_UNSIGNED: &str =
    "the package is not signed by a configured key: only the index's SHA-1 ties it to the repository";

/// Index format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IndexFormat {
    V2,
    V3,
}

/// A feed's Alpine options, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlpineOptions {
    pub architecture: String,
    /// PEM public keys; empty only when `trusted`.
    pub signed_by: String,
    pub trusted: bool,
    pub index: IndexFormat,
}

fn arch_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Read and check `options` for an Alpine feed (also used by the API when a feed is saved).
pub fn options(v: &Value) -> std::result::Result<AlpineOptions, String> {
    let architecture = v["architecture"]
        .as_str()
        .unwrap_or("x86_64")
        .trim()
        .to_string();
    if !arch_ok(&architecture) {
        return Err("options.architecture: x86_64, aarch64, x86, armv7, ppc64le, s390x…".into());
    }
    let trusted = v["trusted"].as_bool().unwrap_or(false);
    let signed_by = v["signed_by"].as_str().unwrap_or("").trim().to_string();
    if signed_by.len() > MAX_KEYS {
        return Err("options.signed_by: at most 64 KB".into());
    }
    if signed_by.is_empty() && !trusted {
        return Err("options.signed_by: the repository's public keys (the *.rsa.pub files of /etc/apk/keys, PEM); or set trusted for a repository whose index is not signed".into());
    }
    if !signed_by.is_empty() {
        keys(&signed_by)?;
    }
    let index = match v["index"].as_str() {
        None | Some("v2") => IndexFormat::V2,
        Some("v3") => IndexFormat::V3,
        Some(o) => return Err(format!("options.index: v2 or v3, not {o:?}")),
    };
    Ok(AlpineOptions {
        architecture,
        signed_by,
        trusted,
        index,
    })
}

/// The RSA public keys in a text of PEM blocks (`-----BEGIN PUBLIC KEY-----`, or PKCS#1
/// `-----BEGIN RSA PUBLIC KEY-----`).
pub fn keys(pem: &str) -> std::result::Result<Vec<RsaPublicKey>, String> {
    use rsa::pkcs1::DecodeRsaPublicKey;
    use rsa::pkcs8::DecodePublicKey;
    let mut out = Vec::new();
    let mut cur: Option<(bool, String)> = None;
    for line in pem.lines().map(str::trim) {
        match line {
            "-----BEGIN PUBLIC KEY-----" => cur = Some((false, String::new())),
            "-----BEGIN RSA PUBLIC KEY-----" => cur = Some((true, String::new())),
            "-----END PUBLIC KEY-----" | "-----END RSA PUBLIC KEY-----" => {
                let (pkcs1, b64) = cur.take().ok_or("a PEM end line without its begin line")?;
                let der = base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|e| format!("a public key is not base64: {e}"))?;
                let k = if pkcs1 {
                    RsaPublicKey::from_pkcs1_der(&der)
                } else {
                    RsaPublicKey::from_public_key_der(&der)
                        .map_err(|e| rsa::pkcs1::Error::Pkcs8(rsa::pkcs8::Error::PublicKey(e)))
                }
                .map_err(|e| format!("not an RSA public key: {e}"))?;
                out.push(k);
            }
            l => {
                if let Some((_, b)) = cur.as_mut() {
                    b.push_str(l);
                }
            }
        }
    }
    if out.is_empty() {
        return Err("no PEM public key (-----BEGIN PUBLIC KEY-----)".into());
    }
    Ok(out)
}

/// SHA-256 of a key's SubjectPublicKeyInfo, upper-case hex (pinned for preset keys).
pub fn fingerprint(k: &RsaPublicKey) -> String {
    use rsa::pkcs8::EncodePublicKey;
    let der = k.to_public_key_der().map(|d| d.as_bytes().to_vec());
    hex::encode_upper(Sha256::digest(der.unwrap_or_default()))
}

/// What the index says a package file must be.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    /// `sha1` (v2 control member, or the legacy SHA-256/160 of a v3 ADB), `sha256` or `sha512`.
    pub algorithm: String,
    pub hex: String,
}

/// One package of an index (the fields MyDM uses).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AlpinePackage {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub description: Option<String>,
    pub url: Option<String>,
    pub license: Option<String>,
    pub maintainer: Option<String>,
    pub origin: Option<String>,
    pub build_time: Option<i64>,
    pub size: u64,
    pub identity: Option<Identity>,
    pub depends: Vec<String>,
}

fn short(s: &str, n: usize) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.chars().take(n).collect())
}

/// `Q1` + base64 (SHA-1) or `Q2` + base64 (SHA-256), as v2 indexes write `C:`.
fn identity_of(c: &str) -> Option<Identity> {
    let (alg, b64) = match c.get(..2)? {
        "Q1" => ("sha1", &c[2..]),
        "Q2" => ("sha256", &c[2..]),
        _ => return None,
    };
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    let want = if alg == "sha1" { 20 } else { 32 };
    (raw.len() == want).then(|| Identity {
        algorithm: alg.into(),
        hex: hex::encode(raw),
    })
}

/// Parse the `APKINDEX` text, keeping packages for `arch` and `noarch`.
pub fn parse_apkindex(text: &str, arch: &str) -> Vec<AlpinePackage> {
    let mut out = Vec::new();
    for rec in text.split("\n\n") {
        let mut p = AlpinePackage::default();
        for line in rec.lines() {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            match k {
                "P" => p.name = v.trim().chars().take(200).collect(),
                "V" => p.version = v.trim().chars().take(100).collect(),
                "A" => p.arch = v.trim().chars().take(32).collect(),
                "T" => p.description = short(v, 300),
                "U" => p.url = short(v, 300),
                "L" => p.license = short(v, 200),
                "m" => p.maintainer = short(v, 200),
                "o" => p.origin = short(v, 200),
                "t" => p.build_time = v.trim().parse().ok(),
                "S" => p.size = v.trim().parse().unwrap_or(0),
                "C" => p.identity = identity_of(v.trim()),
                "D" => {
                    p.depends = v
                        .split_whitespace()
                        .filter(|d| !d.starts_with("so:") && !d.starts_with('/'))
                        .take(50)
                        .map(|d| d.chars().take(200).collect())
                        .collect()
                }
                _ => {}
            }
        }
        if !p.name.is_empty() && !p.version.is_empty() && (p.arch == arch || p.arch == "noarch") {
            out.push(p);
        }
    }
    out
}

/// Parse a v3 index's packages, keeping `arch` and `noarch`.
pub fn parse_adb_index(root: &adb::Obj, arch: &str) -> Vec<AlpinePackage> {
    let mut out = Vec::new();
    let Some(pkgs) = root.obj(adb::NDX_PACKAGES) else {
        return out;
    };
    for i in 1..=pkgs.len() {
        let Some(o) = pkgs.obj(i) else { continue };
        let hashes = o.blob(adb::PI_HASHES).unwrap_or_default();
        let identity = match hashes.len() {
            20 => Some("sha1"),
            32 => Some("sha256"),
            64 => Some("sha512"),
            _ => None,
        }
        .map(|a| Identity {
            algorithm: a.into(),
            hex: hex::encode(hashes),
        });
        let mut depends = Vec::new();
        if let Some(d) = o.obj(adb::PI_DEPENDS) {
            for j in 1..=d.len().min(50) {
                if let Some(n) = d.obj(j).and_then(|x| x.text(adb::DEP_NAME, 200)) {
                    if !n.starts_with("so:") && !n.starts_with('/') {
                        depends.push(n);
                    }
                }
            }
        }
        let p = AlpinePackage {
            name: o.text(adb::PI_NAME, 200).unwrap_or_default(),
            version: o.text(adb::PI_VERSION, 100).unwrap_or_default(),
            arch: o.text(adb::PI_ARCH, 32).unwrap_or_else(|| arch.into()),
            description: o.text(adb::PI_DESCRIPTION, 300),
            url: o.text(adb::PI_URL, 300),
            license: o.text(adb::PI_LICENSE, 200),
            maintainer: o.text(adb::PI_MAINTAINER, 200),
            origin: o.text(adb::PI_ORIGIN, 200),
            build_time: o.int(adb::PI_BUILD_TIME).map(|t| t as i64),
            size: o.int(adb::PI_FILE_SIZE).unwrap_or(0),
            identity,
            depends,
        };
        if !p.name.is_empty() && !p.version.is_empty() && (p.arch == arch || p.arch == "noarch") {
            out.push(p);
        }
    }
    out
}

/// The packages of one feed, from one signed index.
#[derive(Debug, Clone, Default)]
pub struct Index {
    /// SHA-256 of the index file, so an unchanged repository isn't read again.
    pub release_sha256: String,
    pub date: Option<DateTime<Utc>>,
    pub packages: Vec<AlpinePackage>,
    pub fetched_at: DateTime<Utc>,
    pub signed: bool,
    pub format: Option<IndexFormat>,
    /// Where package files are, relative to the index's directory (`${name}-${version}.apk`).
    pub pkgname_spec: String,
    /// The URL of the index's directory, ending in `/`.
    pub dir: String,
    pub description: Option<String>,
}

// ---------- versions ----------

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Suffix {
    Alpha,
    Beta,
    Pre,
    Rc,
    None,
    Cvs,
    Svn,
    Git,
    Hg,
    P,
}

/// An apk version split as apk-tools compares it: numbers, an optional letter, suffixes,
/// and the `-rN` revision.
type Split = (Vec<u64>, Option<u8>, Vec<(Suffix, u64)>, u64);

fn split_version(v: &str) -> Split {
    let (main, rev) = match v.rsplit_once("-r") {
        Some((m, r)) if !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()) => {
            (m, r.parse().unwrap_or(0))
        }
        _ => (v, 0),
    };
    let main = main.split('~').next().unwrap_or(main);
    let (head, tail) = match main.find('_') {
        Some(i) => (&main[..i], &main[i + 1..]),
        None => (main, ""),
    };
    let mut nums = Vec::new();
    let mut letter = None;
    for part in head.split('.') {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        nums.push(digits.parse().unwrap_or(0));
        if let Some(c) = part[digits.len()..].bytes().next() {
            letter = Some(c);
        }
    }
    let mut suffixes = Vec::new();
    for s in tail.split('_').filter(|s| !s.is_empty()) {
        let name: String = s.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
        let n = s[name.len()..].parse().unwrap_or(0);
        let k = match name.as_str() {
            "alpha" => Suffix::Alpha,
            "beta" => Suffix::Beta,
            "pre" => Suffix::Pre,
            "rc" => Suffix::Rc,
            "cvs" => Suffix::Cvs,
            "svn" => Suffix::Svn,
            "git" => Suffix::Git,
            "hg" => Suffix::Hg,
            "p" => Suffix::P,
            _ => Suffix::None,
        };
        suffixes.push((k, n));
    }
    (nums, letter, suffixes, rev)
}

/// Compare apk versions (`1.2.3_rc1-r0` < `1.2.3-r0` < `1.2.3_p1-r0` < `1.2.3a-r0` <
/// `1.2.4-r0`).
pub fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    let (na, la, sa, ra) = split_version(a);
    let (nb, lb, sb, rb) = split_version(b);
    let n = na.len().max(nb.len());
    for i in 0..n {
        match (na.get(i), nb.get(i)) {
            (Some(x), Some(y)) if x != y => return x.cmp(y),
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            _ => {}
        }
    }
    if la != lb {
        return la.cmp(&lb);
    }
    let m = sa.len().max(sb.len());
    for i in 0..m {
        let x = sa.get(i).copied().unwrap_or((Suffix::None, 0));
        let y = sb.get(i).copied().unwrap_or((Suffix::None, 0));
        if x != y {
            return x.cmp(&y);
        }
    }
    ra.cmp(&rb)
}

impl Index {
    /// Every build of one package, newest first (the configured architecture before noarch).
    pub fn versions_of(&self, id: &str) -> Vec<&AlpinePackage> {
        let mut v: Vec<&AlpinePackage> = self.packages.iter().filter(|p| p.name == id).collect();
        v.sort_by(|a, b| {
            compare(&b.version, &a.version).then((a.arch == "noarch").cmp(&(b.arch == "noarch")))
        });
        v
    }

    /// The newest build of each package, by name.
    pub fn newest(&self) -> Vec<&AlpinePackage> {
        let mut by: HashMap<&str, &AlpinePackage> = HashMap::new();
        for p in &self.packages {
            match by.get(p.name.as_str()) {
                Some(o) if compare(&p.version, &o.version).is_le() => {}
                _ => {
                    by.insert(p.name.as_str(), p);
                }
            }
        }
        let mut v: Vec<&AlpinePackage> = by.into_values().collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }
}

// ---------- gzip members and tar ----------

/// A buffered reader that hashes every byte its user consumes (the compressed bytes of each
/// gzip member).
struct Tap<R> {
    inner: R,
    sha1: Sha1,
    sha256: Sha256,
    sha512: Sha512,
    n: u64,
}

impl<R: BufRead> Tap<R> {
    fn new(inner: R) -> Self {
        Tap {
            inner,
            sha1: Sha1::new(),
            sha256: Sha256::new(),
            sha512: Sha512::new(),
            n: 0,
        }
    }
    /// The digests of what was consumed since the last call: (sha1, sha256, sha512, length).
    fn digests(&mut self) -> (Vec<u8>, Vec<u8>, Vec<u8>, u64) {
        let out = (
            std::mem::take(&mut self.sha1).finalize().to_vec(),
            std::mem::take(&mut self.sha256).finalize().to_vec(),
            std::mem::take(&mut self.sha512).finalize().to_vec(),
            self.n,
        );
        self.n = 0;
        out
    }
    fn at_end(&mut self) -> std::io::Result<bool> {
        Ok(self.inner.fill_buf()?.is_empty())
    }
}

impl<R: BufRead> Read for Tap<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let avail = self.fill_buf()?;
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for Tap<R> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        self.inner.fill_buf()
    }
    fn consume(&mut self, amt: usize) {
        if amt > 0 {
            if let Ok(b) = self.inner.fill_buf() {
                let b = &b[..amt.min(b.len())];
                self.sha1.update(b);
                self.sha256.update(b);
                self.sha512.update(b);
                self.n += b.len() as u64;
            }
        }
        self.inner.consume(amt);
    }
}

/// Decompress one gzip member from `r` into `out` (at most `max` bytes kept; more is an error).
fn member<R: BufRead>(r: &mut Tap<R>, max: u64, keep: bool) -> Result<Vec<u8>> {
    let mut d = flate2::bufread::GzDecoder::new(r);
    if keep {
        let mut out = Vec::new();
        (&mut d)
            .take(max + 1)
            .read_to_end(&mut out)
            .map_err(|e| FeedError::Parse(format!("gzip: {e}")))?;
        if out.len() as u64 > max {
            return Err(FeedError::TooLarge(max));
        }
        Ok(out)
    } else {
        std::io::copy(&mut d, &mut std::io::sink())
            .map_err(|e| FeedError::Parse(format!("gzip: {e}")))?;
        Ok(vec![])
    }
}

/// Regular files of a tar stream (with or without its end blocks), by name.
pub fn tar_files(b: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut long_name: Option<String> = None;
    while off + 512 <= b.len() {
        let h = &b[off..off + 512];
        if h.iter().all(|&x| x == 0) {
            break;
        }
        let name_end = h[..100].iter().position(|&x| x == 0).unwrap_or(100);
        let mut name = String::from_utf8_lossy(&h[..name_end]).into_owned();
        let size_txt = String::from_utf8_lossy(&h[124..136]);
        let size = u64::from_str_radix(size_txt.trim_matches(|c: char| c == '\0' || c == ' '), 8)
            .unwrap_or(0) as usize;
        let ty = h[156];
        let data_start = off + 512;
        let data_end = (data_start + size).min(b.len());
        if let Some(n) = long_name.take() {
            name = n;
        }
        match ty {
            b'0' | 0 => out.push((name, b[data_start..data_end].to_vec())),
            b'L' => {
                let n = &b[data_start..data_end];
                let end = n.iter().position(|&x| x == 0).unwrap_or(n.len());
                long_name = Some(String::from_utf8_lossy(&n[..end]).into_owned());
            }
            _ => {}
        }
        off = data_start + size.div_ceil(512) * 512;
    }
    out
}

/// A `.SIGN.<type>.<key name>` entry: the digest it signs with.
fn sign_type(name: &str) -> Option<&'static str> {
    let rest = name.strip_prefix(".SIGN.")?;
    let ty = rest.split('.').next()?;
    match ty {
        "RSA" => Some("sha1"),
        "RSA256" => Some("sha256"),
        "RSA512" => Some("sha512"),
        _ => None,
    }
}

fn rsa_ok(alg: &str, digest: &[u8], sig: &[u8], keys: &[RsaPublicKey]) -> bool {
    let scheme = || match alg {
        "sha1" => rsa::Pkcs1v15Sign::new::<Sha1>(),
        "sha256" => rsa::Pkcs1v15Sign::new::<Sha256>(),
        _ => rsa::Pkcs1v15Sign::new::<Sha512>(),
    };
    keys.iter().any(|k| k.verify(scheme(), digest, sig).is_ok())
}

/// A v2 index file: its signature (if any) and whether it verifies, and the index text.
pub struct V2Index {
    pub signed: bool,
    pub apkindex: String,
    pub description: Option<String>,
}

/// Read `APKINDEX.tar.gz`. With `keys`, the signature member must verify with one of them.
pub fn read_apkindex_tar(bytes: &[u8], keys: &[RsaPublicKey]) -> Result<V2Index> {
    let mut tap = Tap::new(bytes);
    let first = member(&mut tap, 1 << 20, true)?;
    let first_digests = tap.digests();
    let files = tar_files(&first);
    let sig = files
        .iter()
        .find_map(|(n, d)| sign_type(n).map(|a| (a, d.clone())));
    let (content, signed) = match sig {
        Some((alg, sig)) => {
            let content = member(&mut tap, MAX_INDEX, true)?;
            let (s1, s256, s512, _) = tap.digests();
            let digest = match alg {
                "sha1" => s1,
                "sha256" => s256,
                _ => s512,
            };
            (content, rsa_ok(alg, &digest, &sig, keys))
        }
        None => {
            let _ = first_digests;
            (first, false)
        }
    };
    if !keys.is_empty() && !signed {
        return Err(FeedError::Refused(
            "APKINDEX.tar.gz is not signed by a configured key".into(),
        ));
    }
    let files = tar_files(&content);
    let apkindex = files
        .iter()
        .find(|(n, _)| n == "APKINDEX")
        .map(|(_, d)| String::from_utf8_lossy(d).into_owned())
        .ok_or_else(|| FeedError::Parse("APKINDEX.tar.gz has no APKINDEX".into()))?;
    let description = files
        .iter()
        .find(|(n, _)| n == "DESCRIPTION")
        .and_then(|(_, d)| short(&String::from_utf8_lossy(d), 200));
    Ok(V2Index {
        signed,
        apkindex,
        description,
    })
}

/// Where the index is, and the directory packages are relative to.
pub fn index_url(url: &str, o: &AlpineOptions) -> (String, String, IndexFormat) {
    let url = url.trim();
    if url.ends_with(".adb") {
        let dir = match url.rfind('/') {
            Some(i) => url[..=i].to_string(),
            None => String::new(),
        };
        return (url.to_string(), dir, IndexFormat::V3);
    }
    let dir = format!("{}/{}/", url.trim_end_matches('/'), o.architecture);
    let file = match o.index {
        IndexFormat::V2 => "APKINDEX.tar.gz",
        IndexFormat::V3 => "packages.adb",
    };
    (join(&dir, file), dir, o.index)
}

/// Read the repository's signed index (again only when its file changed since `prev`).
pub async fn fetch_index(c: &FeedClient, prev: Option<&Index>) -> Result<Index> {
    let o = options(&c.cfg.options).map_err(FeedError::Refused)?;
    let ks = if o.signed_by.is_empty() {
        vec![]
    } else {
        keys(&o.signed_by).map_err(FeedError::Refused)?
    };
    if ks.is_empty() && !o.trusted {
        return Err(FeedError::Refused("no signing key configured".into()));
    }
    let (url, dir, format) = index_url(&c.cfg.url, &o);
    let bytes = read_capped(c.get_cached(&url, "*/*").await?, MAX_INDEX_COMPRESSED).await?;
    let release_sha256 = hex::encode(Sha256::digest(&bytes));
    let now = Utc::now();
    if let Some(p) = prev.filter(|p| p.release_sha256 == release_sha256) {
        return Ok(Index {
            fetched_at: now,
            ..p.clone()
        });
    }
    let mut i = tokio::task::spawn_blocking(move || parse_index(&bytes, format, &ks, &o))
        .await
        .map_err(|e| FeedError::Parse(format!("index: {e}")))??;
    i.release_sha256 = release_sha256;
    i.fetched_at = now;
    i.dir = dir;
    Ok(i)
}

/// Parse and check an index file (blocking; tests call it directly).
pub fn parse_index(
    bytes: &[u8],
    format: IndexFormat,
    ks: &[RsaPublicKey],
    o: &AlpineOptions,
) -> Result<Index> {
    let (packages, signed, spec, description) = match format {
        IndexFormat::V2 => {
            let v = read_apkindex_tar(bytes, ks)?;
            (
                parse_apkindex(&v.apkindex, &o.architecture),
                v.signed,
                None,
                v.description,
            )
        }
        IndexFormat::V3 => {
            let raw = adb::decompress(bytes, MAX_INDEX)?;
            let a = adb::parse(&raw)?;
            if a.schema != adb::SCHEMA_INDEX {
                return Err(FeedError::Parse("packages.adb is not an index".into()));
            }
            let signed = a.signed_by(ks);
            if !ks.is_empty() && !signed {
                return Err(FeedError::Refused(
                    "packages.adb is not signed by a configured key".into(),
                ));
            }
            let root = a
                .root()
                .ok_or_else(|| FeedError::Parse("packages.adb: no root object".into()))?;
            (
                parse_adb_index(&root, &o.architecture),
                signed,
                root.text(adb::NDX_PKGNAME_SPEC, 200),
                root.text(adb::NDX_DESCRIPTION, 200),
            )
        }
    };
    let date = packages
        .iter()
        .filter_map(|p| p.build_time)
        .max()
        .and_then(|t| DateTime::from_timestamp(t, 0));
    Ok(Index {
        release_sha256: String::new(),
        date,
        packages,
        fetched_at: Utc::now(),
        signed,
        format: Some(format),
        pkgname_spec: spec.unwrap_or_else(|| "${name}-${version}.apk".into()),
        dir: String::new(),
        description,
    })
}

/// Search the index: names and descriptions containing every word of `query` (empty =
/// everything), best matches first, then by name.
pub fn search(index: &Index, query: &str, skip: usize, limit: usize) -> Vec<FeedPackage> {
    let words: Vec<String> = query
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let q = query.trim().to_ascii_lowercase();
    let mut hits: Vec<(u8, &AlpinePackage)> = index
        .newest()
        .into_iter()
        .filter_map(|p| {
            let name = p.name.to_ascii_lowercase();
            let desc = p.description.as_deref().unwrap_or("").to_ascii_lowercase();
            if !words
                .iter()
                .all(|w| name.contains(w.as_str()) || desc.contains(w.as_str()))
            {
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
        .map(|(_, p)| to_feed_package(p))
        .collect()
}

pub fn to_feed_package(p: &AlpinePackage) -> FeedPackage {
    FeedPackage {
        id: p.name.clone(),
        name: p.name.clone(),
        latest_version: Some(p.version.clone()),
        publisher: p.maintainer.clone(),
        description: p.description.clone(),
    }
}

/// Every version of a package, newest first. Staging's own first sighting starts the
/// quarantine, as for apt and rpm (build times are the packager's word).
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

/// Package names and versions as they may appear in a file name.
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.starts_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+._-~".contains(c))
}

/// The package file's path relative to the index's directory, from the index's name spec.
pub fn file_path(spec: &str, p: &AlpinePackage) -> Option<String> {
    if !name_ok(&p.name) || !name_ok(&p.version) || !name_ok(&p.arch) {
        return None;
    }
    let path = spec
        .replace("${name}", &p.name)
        .replace("${version}", &p.version)
        .replace("${arch}", &p.arch);
    let ok = !path.contains("${")
        && !path.starts_with('/')
        && !path.contains("://")
        && !path.split('/').any(|s| s == ".." || s.is_empty());
    ok.then_some(path)
}

/// What the downloaded file must be (kept with the installer plan).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlpinePlan {
    pub name: String,
    pub version: String,
    pub identity: Option<Identity>,
}

/// What one version resolves to: the `.apk` from the repository, checked against the index
/// when downloaded ([`verify_package`]).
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
    if p.identity.is_none() {
        review.push("the index gives no checksum for this package".into());
    }
    let path = file_path(&index.pkgname_spec, p)
        .ok_or_else(|| FeedError::Refused(format!("{id} {version}: unusable package file name")))?;
    Ok(Resolved {
        image: None,
        chart: None,
        id: p.name.clone(),
        version: p.version.clone(),
        name: Some(p.name.clone()),
        publisher: p.maintainer.clone(),
        description: p.description.clone(),
        installer: Some(InstallerPlan {
            format: Format::Alpine,
            url: Some(join(&index.dir, &path)),
            embedded: None,
            nested: None,
            archive: None,
            // The file is checked against the index by verify_package, not by one digest.
            checksum: None,
            architecture: Some(p.arch.clone()),
            scope: Some("machine".into()),
            installer_type: "apk".into(),
            install_args: vec![],
            msi_properties: vec![],
            product_code: None,
            display_name: Some(p.name.clone()),
            display_version: Some(p.version.clone()),
            display_name_prefix: false,
            android: None,
            alpine: Some(AlpinePlan {
                name: p.name.clone(),
                version: p.version.clone(),
                identity: p.identity.clone(),
            }),
            abi: None,
        }),
        review,
        script: None,
        dropped: vec![],
        dependencies: p.depends.clone(),
        icon_url: None,
        project_url: p.url.clone(),
        anti_features: vec![],
        package_sets: vec![],
        license: p.license.clone(),
    })
}

/// What a checked package file is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub name: String,
    pub version: String,
    pub arch: Option<String>,
    /// `v2` or `v3`.
    pub format: &'static str,
    /// Review notes: things that don't stop the file being kept but need a person.
    pub review: Vec<String>,
}

fn pkginfo(text: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for l in text.lines() {
        if let Some((k, v)) = l.split_once(" = ") {
            m.entry(k.trim().to_string())
                .or_insert_with(|| v.trim().to_string());
        }
    }
    m
}

/// Check a downloaded package file against what the index says (`plan`) and the feed's keys.
/// Integrity failures are errors (the file is thrown away); a missing package signature or a
/// different name or version is a review note.
pub fn verify_package(
    path: &std::path::Path,
    plan: &AlpinePlan,
    ks: &[RsaPublicKey],
) -> Result<Checked> {
    let mut f = std::io::BufReader::new(std::fs::File::open(path)?);
    let head = f
        .fill_buf()?
        .get(..3)
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    let mut c = if head == b"ADB" {
        verify_v3(f, plan, ks)?
    } else if head.starts_with(&[0x1f, 0x8b]) {
        verify_v2(f, plan, ks)?
    } else {
        return Err(FeedError::Parse("not an apk package".into()));
    };
    if c.name != plan.name {
        c.review
            .push(format!("the file is package {}, not {}", c.name, plan.name));
    }
    if c.version != plan.version {
        c.review.push(format!(
            "the file is version {}, not {}",
            c.version, plan.version
        ));
    }
    Ok(c)
}

fn verify_v2<R: BufRead>(r: R, plan: &AlpinePlan, ks: &[RsaPublicKey]) -> Result<Checked> {
    let mut tap = Tap::new(r);
    let first = member(&mut tap, 1 << 20, true)?;
    let d1 = tap.digests();
    let sig = tar_files(&first)
        .into_iter()
        .find_map(|(n, d)| sign_type(&n).map(|a| (a, d)));
    let (control, dc) = match &sig {
        Some(_) => {
            let c = member(&mut tap, 16 << 20, true)?;
            (c, tap.digests())
        }
        None => (first, d1),
    };
    let files = tar_files(&control);
    let info = files
        .iter()
        .find(|(n, _)| n == ".PKGINFO")
        .map(|(_, d)| pkginfo(&String::from_utf8_lossy(d)))
        .ok_or_else(|| FeedError::Parse("apk package has no .PKGINFO".into()))?;
    // The control member is what the index names.
    match &plan.identity {
        Some(id) => {
            let actual = match id.algorithm.as_str() {
                "sha1" => hex::encode(&dc.0),
                "sha256" => hex::encode(&dc.1),
                "sha512" => hex::encode(&dc.2),
                a => {
                    return Err(FeedError::Refused(format!(
                        "identity algorithm {a} not accepted"
                    )))
                }
            };
            if actual != id.hex {
                return Err(FeedError::Checksum {
                    expected: id.hex.clone(),
                    actual,
                });
            }
        }
        None => return Err(FeedError::Refused("the index gives no checksum".into())),
    }
    let datahash = info
        .get("datahash")
        .cloned()
        .ok_or_else(|| FeedError::Refused("the package names no datahash".into()))?
        .to_ascii_lowercase();
    if tap.at_end()? {
        return Err(FeedError::Parse("apk package has no data".into()));
    }
    member(&mut tap, 0, false)?;
    let dd = tap.digests();
    if hex::encode(&dd.1) != datahash {
        return Err(FeedError::Checksum {
            expected: datahash,
            actual: hex::encode(&dd.1),
        });
    }
    if !tap.at_end()? {
        return Err(FeedError::Parse(
            "apk package: data after its last part".into(),
        ));
    }
    let signed = match &sig {
        Some((alg, s)) => {
            let digest = match *alg {
                "sha1" => &dc.0,
                "sha256" => &dc.1,
                _ => &dc.2,
            };
            rsa_ok(alg, digest, s, ks)
        }
        None => false,
    };
    let mut review = vec![];
    if !signed {
        review.push(PACKAGE_UNSIGNED.to_string());
    }
    Ok(Checked {
        name: info.get("pkgname").cloned().unwrap_or_default(),
        version: info.get("pkgver").cloned().unwrap_or_default(),
        arch: info.get("arch").cloned(),
        format: "v2",
        review,
    })
}

fn verify_v3<R: Read>(r: R, plan: &AlpinePlan, ks: &[RsaPublicKey]) -> Result<Checked> {
    let mut rd = adb::open(r)?;
    let p = adb::read_package(&mut *rd, ks)?;
    let id = plan
        .identity
        .as_ref()
        .ok_or_else(|| FeedError::Refused("the index gives no checksum".into()))?;
    let actual = match id.algorithm.as_str() {
        "sha256" => hex::encode(p.adb_sha256),
        "sha512" => hex::encode(&p.adb_sha512),
        // apk-tools' legacy SHA-256/160 identity.
        "sha1" => hex::encode(&p.adb_sha256[..20]),
        a => {
            return Err(FeedError::Refused(format!(
                "identity algorithm {a} not accepted"
            )))
        }
    };
    if actual != id.hex {
        return Err(FeedError::Checksum {
            expected: id.hex.clone(),
            actual,
        });
    }
    let mut review = vec![];
    if id.algorithm == "sha1" && !p.signed {
        review.push(PACKAGE_UNSIGNED.to_string());
    }
    Ok(Checked {
        name: p.name,
        version: p.version,
        arch: p.arch,
        format: "v3",
        review,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_order_like_apk() {
        use std::cmp::Ordering::*;
        for (a, b, o) in [
            ("1.2.3-r0", "1.2.3-r1", Less),
            ("1.2.3-r9", "1.2.10-r0", Less),
            ("1.2.3_rc1-r0", "1.2.3-r0", Less),
            ("1.2.3_alpha2-r0", "1.2.3_beta1-r0", Less),
            ("1.2.3-r0", "1.2.3_p1-r0", Less),
            ("1.2.3_p1-r0", "1.2.3a-r0", Less),
            ("1.2-r0", "1.2.0-r0", Less),
            ("2.0-r0", "2.0-r0", Equal),
            ("10.1-r0", "9.9-r5", Greater),
            ("1.36.1-r29", "1.36.1-r3", Greater),
        ] {
            assert_eq!(compare(a, b), o, "{a} vs {b}");
        }
    }

    #[test]
    fn apkindex_records_and_architecture_filter() {
        let t = "C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:htop\nV:3.4.1-r0\nA:x86_64\nS:180000\nT:Interactive process viewer\nU:https://htop.dev\nL:GPL-2.0-only\nm:Someone <a@b>\nt:1730000000\nD:so:libc.musl-x86_64.so.1 ncurses-terminfo-base\n\nP:htop\nV:3.4.1-r0\nA:aarch64\n\nP:docs-thing\nV:1-r0\nA:noarch\n\n";
        let p = parse_apkindex(t, "x86_64");
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].name, "htop");
        assert_eq!(p[0].depends, ["ncurses-terminfo-base"]);
        assert_eq!(p[0].identity.as_ref().unwrap().algorithm, "sha1");
        assert_eq!(p[0].identity.as_ref().unwrap().hex.len(), 40);
        assert_eq!(p[1].arch, "noarch");
    }

    #[test]
    fn file_names_stay_inside_the_repository() {
        let p = AlpinePackage {
            name: "htop".into(),
            version: "3.4.1-r0".into(),
            arch: "x86_64".into(),
            ..Default::default()
        };
        assert_eq!(
            file_path("${name}-${version}.apk", &p).unwrap(),
            "htop-3.4.1-r0.apk"
        );
        assert_eq!(
            file_path("${arch}/${name}-${version}.apk", &p).unwrap(),
            "x86_64/htop-3.4.1-r0.apk"
        );
        assert!(file_path("../${name}.apk", &p).is_none());
        assert!(file_path("https://evil/${name}.apk", &p).is_none());
        assert!(file_path("${hash}.apk", &p).is_none());
        let bad = AlpinePackage {
            name: "../x".into(),
            ..p.clone()
        };
        assert!(file_path("${name}-${version}.apk", &bad).is_none());
    }

    #[test]
    fn options_need_a_key_or_trust() {
        assert!(options(&serde_json::json!({})).is_err());
        let o = options(&serde_json::json!({"trusted": true})).unwrap();
        assert_eq!(o.architecture, "x86_64");
        assert_eq!(o.index, IndexFormat::V2);
        assert!(options(&serde_json::json!({"trusted": true, "index": "v9"})).is_err());
        assert!(options(&serde_json::json!({"signed_by": "not a key"})).is_err());
        let o = AlpineOptions {
            architecture: "aarch64".into(),
            signed_by: String::new(),
            trusted: true,
            index: IndexFormat::V2,
        };
        assert_eq!(
            index_url("https://dl-cdn.alpinelinux.org/alpine/v3.23/main/", &o),
            (
                "https://dl-cdn.alpinelinux.org/alpine/v3.23/main/aarch64/APKINDEX.tar.gz".into(),
                "https://dl-cdn.alpinelinux.org/alpine/v3.23/main/aarch64/".into(),
                IndexFormat::V2
            )
        );
        assert_eq!(
            index_url("https://repo.example/x86_64/packages.adb", &o).1,
            "https://repo.example/x86_64/"
        );
    }
}
