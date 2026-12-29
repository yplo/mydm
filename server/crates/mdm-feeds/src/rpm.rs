// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! RPM (yum/dnf) repositories as a feed (`FeedKind::Rpm`; PLAN.md, "Upstream updates", rpm
//! sources): Rocky, Alma, RHEL, Fedora, EPEL and vendor repositories, as a `.repo` file's
//! `baseurl` names them (the directory that holds `repodata/`), for one architecture (plus
//! `noarch`).
//!
//! Integrity does not rest on TLS (AGENTS.md): `repodata/repomd.xml` must carry a valid
//! detached OpenPGP signature (`repomd.xml.asc`) from a key the admin configured
//! (`options.signed_by`, armored public keys, the repository's `gpgkey`). `repomd.xml` names the
//! checksum of the `primary` metadata, and `primary` names the SHA-256 of each `.rpm`, so a
//! downloaded package is tied to the signature, as with apt. Many distributions sign the
//! packages rather than `repomd.xml` (`repo_gpgcheck=0`): such a repository is read only when
//! the admin marks it `trusted`, and every version it offers then needs review, or sets
//! `package_signatures`: then `repomd.xml` may be unsigned, but every downloaded `.rpm` must
//! carry an OpenPGP header signature from a configured key, and the payload digest in that
//! signed header must match the file (what `dnf` checks with `gpgcheck=1`; [`verify_package`]).
//! Fedora and EPEL work this way.
//!
//! Options (`app_feeds.options`): `{"architecture": "x86_64", "signed_by": "-----BEGIN PGP
//! PUBLIC KEY BLOCK-----…", "trusted": false, "package_signatures": false}`.

use crate::{
    join, read_capped, Checksum, FeedClient, FeedError, FeedPackage, Format, InstallerPlan,
    Resolved, Result, UpstreamVersion,
};
use chrono::{DateTime, Utc};
use quick_xml::events::Event;
use serde_json::Value;
use std::collections::HashMap;
use std::io::Read;

/// Largest compressed `primary` metadata downloaded (EPEL's is about 20 MB).
pub const MAX_PRIMARY_COMPRESSED: u64 = 128 << 20;
/// Largest `primary` metadata after decompression.
pub const MAX_PRIMARY: u64 = 512 << 20;

/// Review note on every version of a repository read without a signature.
pub const UNSIGNED: &str = "repository is marked trusted: its repomd.xml signature is not checked";

/// A feed's rpm options, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmOptions {
    pub architecture: String,
    /// Armored public keys; empty only when `trusted`.
    pub signed_by: String,
    pub trusted: bool,
    /// Check each `.rpm`'s own signature; `repomd.xml` may then be unsigned.
    pub package_signatures: bool,
}

fn arch_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Read and check `options` for an rpm feed (also used by the API when a feed is saved).
pub fn options(v: &Value) -> std::result::Result<RpmOptions, String> {
    let architecture = v["architecture"]
        .as_str()
        .unwrap_or("x86_64")
        .trim()
        .to_string();
    if !arch_ok(&architecture) {
        return Err("options.architecture: x86_64, aarch64, ppc64le, s390x…".into());
    }
    let trusted = v["trusted"].as_bool().unwrap_or(false);
    let signed_by = v["signed_by"].as_str().unwrap_or("").trim().to_string();
    if signed_by.len() > crate::apt::MAX_KEYRING {
        return Err("options.signed_by: at most 64 KB".into());
    }
    if signed_by.is_empty() && !trusted {
        return Err("options.signed_by: the repository's armored public key (its gpgkey file, as in /etc/pki/rpm-gpg); or set trusted for a repository whose repomd.xml is not signed".into());
    }
    let package_signatures = v["package_signatures"].as_bool().unwrap_or(false);
    if package_signatures && signed_by.is_empty() {
        return Err("options.signed_by: package_signatures needs the key the packages are signed with (the repository's gpgkey)".into());
    }
    if !signed_by.is_empty() {
        crate::apt::keys(&signed_by)?;
    }
    Ok(RpmOptions {
        architecture,
        signed_by,
        trusted,
        package_signatures,
    })
}

/// What `repomd.xml` says about one metadata file.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RepoFile {
    pub href: String,
    pub algorithm: String,
    pub checksum: String,
}

/// Parsed `repomd.xml`: its revision (a Unix time on most repositories) and the `primary`
/// metadata.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Repomd {
    pub revision: Option<String>,
    pub primary: Option<RepoFile>,
}

fn attr(e: &quick_xml::events::BytesStart, name: &[u8]) -> Option<String> {
    e.attributes()
        .flatten()
        .find(|a| a.key.local_name().as_ref() == name)
        .and_then(|a| a.unescape_value().ok().map(|v| v.into_owned()))
}

/// Element text, with entity and character references resolved.
pub(crate) fn push_ref(out: &mut String, r: &quick_xml::events::BytesRef) {
    if let Ok(Some(c)) = r.resolve_char_ref() {
        out.push(c);
    } else if let Ok(name) = r.decode() {
        if let Some(s) = quick_xml::escape::resolve_predefined_entity(&name) {
            out.push_str(s);
        }
    }
}

pub fn parse_repomd(xml: &[u8]) -> Result<Repomd> {
    let mut r = quick_xml::Reader::from_reader(xml);
    let mut buf = Vec::new();
    let mut out = Repomd::default();
    let mut data: Option<String> = None;
    let mut cur = RepoFile::default();
    let mut tag = Vec::new();
    let mut text = String::new();
    loop {
        match r
            .read_event_into(&mut buf)
            .map_err(|e| FeedError::Parse(format!("repomd.xml: {e}")))?
        {
            Event::Start(e) | Event::Empty(e) => {
                let n = e.local_name().as_ref().to_vec();
                match n.as_slice() {
                    b"data" => {
                        data = attr(&e, b"type");
                        cur = RepoFile::default();
                    }
                    b"checksum" if data.is_some() => {
                        cur.algorithm = attr(&e, b"type").unwrap_or_default().to_ascii_lowercase()
                    }
                    b"location" if data.is_some() => {
                        cur.href = attr(&e, b"href").unwrap_or_default()
                    }
                    _ => {}
                }
                tag = n;
                text.clear();
            }
            Event::Text(t) => text.push_str(&t.decode().unwrap_or_default()),
            Event::GeneralRef(g) => push_ref(&mut text, &g),
            Event::End(e) => {
                match e.local_name().as_ref() {
                    b"revision" if data.is_none() => out.revision = Some(text.trim().to_string()),
                    b"checksum" if data.is_some() && tag == b"checksum" => {
                        cur.checksum = text.trim().to_ascii_lowercase()
                    }
                    b"data" => {
                        if data.as_deref() == Some("primary") {
                            out.primary = Some(std::mem::take(&mut cur));
                        }
                        data = None;
                    }
                    _ => {}
                }
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

/// One package of the `primary` metadata (the fields MyDM uses).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RpmPackage {
    pub name: String,
    pub arch: String,
    /// `[epoch:]version-release`, the epoch only when it isn't 0.
    pub version: String,
    pub summary: Option<String>,
    pub packager: Option<String>,
    pub url: Option<String>,
    pub license: Option<String>,
    pub group: Option<String>,
    pub location: String,
    pub size: u64,
    pub sha256: Option<String>,
    pub requires: Vec<String>,
    /// Every requirement, one per line (`name`, `name >= 1:2.0-1`, a rich one in parentheses),
    /// for [`crate::closure`].
    pub needs: String,
    /// What it provides and the files the metadata lists, one per line.
    pub provides: String,
}

/// `flags` of a `requires` or `provides` entry with its version.
fn entry_line(e: &quick_xml::events::BytesStart<'_>, name: &str) -> String {
    let op = match attr(e, b"flags").as_deref() {
        Some("EQ") => "=",
        Some("GE") => ">=",
        Some("LE") => "<=",
        Some("GT") => ">",
        Some("LT") => "<",
        _ => return name.to_string(),
    };
    let Some(ver) = attr(e, b"ver") else {
        return name.to_string();
    };
    let epoch = attr(e, b"epoch").filter(|e| e != "0");
    let epoch = epoch.map(|e| format!("{e}:")).unwrap_or_default();
    let rel = attr(e, b"rel").map(|r| format!("-{r}")).unwrap_or_default();
    format!("{name} {op} {epoch}{ver}{rel}")
}

/// Entries that never decide which package to take: symbol versions of a library the same list
/// names without one (`libc.so.6(GLIBC_2.34)(64bit)`), rpm's own features, and labels such as
/// bundled code or desktop files. They are most of the metadata, and the index is kept in memory.
fn says_nothing(name: &str) -> bool {
    const LABELS: &[&str] = &[
        "rpmlib(",
        "rtld(",
        "config(",
        "bundled(",
        "application(",
        "mimehandler(",
        "metainfo(",
        "debuginfo(",
    ];
    let versioned = |lib: &str| {
        lib.split_once('(')
            .is_some_and(|(soname, rest)| soname.contains(".so") && !rest.starts_with(')'))
    };
    LABELS.iter().any(|l| name.starts_with(l)) || versioned(name)
}

/// Longest list of requirements or provided names kept per package.
const MAX_LIST: usize = 256 * 1024;

fn add_line(list: &mut String, line: &str) {
    if line.is_empty() || line.contains('\n') || list.len() + line.len() > MAX_LIST {
        return;
    }
    if !list.is_empty() {
        list.push('\n');
    }
    list.push_str(line);
}

fn short(s: &str, n: usize) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.chars().take(n).collect())
}

/// Parse `primary.xml`, keeping packages for `arch` and `noarch` (source packages never).
pub fn parse_primary(xml: &[u8], arch: &str) -> Result<Vec<RpmPackage>> {
    let mut r = quick_xml::Reader::from_reader(xml);
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let mut cur: Option<RpmPackage> = None;
    let mut sum_type = String::new();
    let mut in_requires = false;
    let mut in_provides = false;
    let mut text = String::new();
    loop {
        match r
            .read_event_into(&mut buf)
            .map_err(|e| FeedError::Parse(format!("primary.xml: {e}")))?
        {
            Event::Start(e) | Event::Empty(e) => {
                text.clear();
                let n = e.local_name();
                match n.as_ref() {
                    b"package" => cur = Some(RpmPackage::default()),
                    b"version" => {
                        if let Some(p) = cur.as_mut() {
                            let epoch = attr(&e, b"epoch").unwrap_or_default();
                            let ver = attr(&e, b"ver").unwrap_or_default();
                            let rel = attr(&e, b"rel").unwrap_or_default();
                            let vr = if rel.is_empty() {
                                ver
                            } else {
                                format!("{ver}-{rel}")
                            };
                            p.version = if epoch.is_empty() || epoch == "0" {
                                vr
                            } else {
                                format!("{epoch}:{vr}")
                            };
                            p.version.truncate(100);
                        }
                    }
                    b"checksum" => sum_type = attr(&e, b"type").unwrap_or_default(),
                    b"location" => {
                        if let Some(p) = cur.as_mut() {
                            p.location = attr(&e, b"href").unwrap_or_default();
                            p.location.truncate(500);
                        }
                    }
                    b"size" => {
                        if let Some(p) = cur.as_mut() {
                            p.size = attr(&e, b"package")
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                        }
                    }
                    b"requires" => (in_requires, in_provides) = (true, false),
                    b"provides" => (in_requires, in_provides) = (false, true),
                    // The other lists of entries.
                    b"conflicts" | b"obsoletes" | b"recommends" | b"suggests" | b"supplements"
                    | b"enhances" => (in_requires, in_provides) = (false, false),
                    b"entry" if in_provides => {
                        if let (Some(p), Some(name)) = (cur.as_mut(), attr(&e, b"name")) {
                            if !says_nothing(&name) {
                                add_line(&mut p.provides, &entry_line(&e, &name));
                            }
                        }
                    }
                    b"entry" if in_requires => {
                        if let (Some(p), Some(name)) = (cur.as_mut(), attr(&e, b"name")) {
                            if !says_nothing(&name) {
                                add_line(&mut p.needs, &entry_line(&e, &name));
                            }
                            // Library and file requirements say little to an admin.
                            if p.requires.len() < 50
                                && !name.starts_with('/')
                                && !name.starts_with("rpmlib(")
                                && !name.contains(".so")
                            {
                                p.requires.push(name.chars().take(200).collect());
                            }
                        }
                    }
                    _ => {}
                }
            }
            Event::Text(t) => text.push_str(&t.decode().unwrap_or_default()),
            Event::CData(t) => text.push_str(&String::from_utf8_lossy(&t)),
            Event::GeneralRef(g) => push_ref(&mut text, &g),
            Event::End(e) => {
                let n = e.local_name();
                if let Some(p) = cur.as_mut() {
                    match n.as_ref() {
                        b"name" if p.name.is_empty() => {
                            p.name = text.trim().chars().take(200).collect()
                        }
                        b"arch" => p.arch = text.trim().chars().take(32).collect(),
                        b"summary" => p.summary = short(&text, 300),
                        b"packager" => p.packager = short(&text, 200),
                        b"url" => p.url = short(&text, 300),
                        b"license" => p.license = short(&text, 200),
                        b"group" => p.group = short(&text, 64),
                        b"checksum" if sum_type.eq_ignore_ascii_case("sha256") => {
                            p.sha256 = short(&text.to_ascii_lowercase(), 64)
                        }
                        b"requires" => in_requires = false,
                        b"provides" => in_provides = false,
                        b"file" => add_line(&mut p.provides, text.trim()),
                        _ => {}
                    }
                }
                if n.as_ref() == b"package" {
                    if let Some(p) = cur.take() {
                        let keep = !p.name.is_empty()
                            && !p.version.is_empty()
                            && !p.location.is_empty()
                            && (p.arch == arch || p.arch == "noarch");
                        if keep {
                            out.push(p);
                        }
                    }
                }
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

/// The packages of one feed, from one signed `repomd.xml`.
#[derive(Debug, Clone, Default)]
pub struct Index {
    /// SHA-256 of `repomd.xml`, so an unchanged repository isn't read again.
    pub release_sha256: String,
    pub date: Option<DateTime<Utc>>,
    pub packages: Vec<RpmPackage>,
    pub fetched_at: DateTime<Utc>,
    /// `repomd.xml`'s signature was checked.
    pub signed: bool,
    /// Every package's own signature is checked after download (`package_signatures`).
    pub package_signatures: bool,
}

/// Compare `[epoch:]version-release` strings: epoch first, then the rest.
pub fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    let split = |s: &str| match s.split_once(':') {
        Some((e, rest)) if e.chars().all(|c| c.is_ascii_digit()) => {
            (e.parse::<u64>().unwrap_or(0), rest.to_string())
        }
        _ => (0, s.to_string()),
    };
    let (ea, ra) = split(a);
    let (eb, rb) = split(b);
    ea.cmp(&eb).then_with(|| crate::version::compare(&ra, &rb))
}

impl Index {
    /// Every build of one package, newest first (the configured architecture before noarch).
    pub fn versions_of(&self, id: &str) -> Vec<&RpmPackage> {
        let mut v: Vec<&RpmPackage> = self
            .packages
            .iter()
            .filter(|p| p.name.eq_ignore_ascii_case(id))
            .collect();
        v.sort_by(|a, b| {
            compare(&b.version, &a.version).then((a.arch == "noarch").cmp(&(b.arch == "noarch")))
        });
        v
    }

    /// The newest build of each package, by name.
    pub fn newest(&self) -> Vec<&RpmPackage> {
        let mut by: HashMap<&str, &RpmPackage> = HashMap::new();
        for p in &self.packages {
            match by.get(p.name.as_str()) {
                Some(o) if compare(&p.version, &o.version).is_le() => {}
                _ => {
                    by.insert(p.name.as_str(), p);
                }
            }
        }
        let mut v: Vec<&RpmPackage> = by.into_values().collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }
}

fn decompress(name: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    if name.ends_with(".zst") {
        let mut d = ruzstd::decoding::StreamingDecoder::new(bytes)
            .map_err(|e| FeedError::Parse(format!("{name}: {e}")))?;
        let mut out = Vec::new();
        (&mut d)
            .take(MAX_PRIMARY + 1)
            .read_to_end(&mut out)
            .map_err(|e| FeedError::Parse(format!("{name}: {e}")))?;
        if out.len() as u64 > MAX_PRIMARY {
            return Err(FeedError::TooLarge(MAX_PRIMARY));
        }
        Ok(out)
    } else if name.ends_with(".gz") || name.ends_with(".xz") || name.ends_with(".xml") {
        crate::apt::decompress(name, bytes, MAX_PRIMARY)
    } else {
        Err(FeedError::Parse(format!(
            "{name}: compression not supported (gz, xz, zst)"
        )))
    }
}

/// `href` from the repository: relative, no `..`, no scheme.
fn href_ok(h: &str) -> bool {
    !h.is_empty()
        && !h.starts_with('/')
        && !h.contains("://")
        && !h.split('/').any(|s| s == ".." || s.is_empty())
}

/// Read the repository's signed `repomd.xml` and, unless it is the one `prev` was read from,
/// its `primary` metadata (checked against the checksum `repomd.xml` gives).
pub async fn fetch_index(c: &FeedClient, prev: Option<&Index>) -> Result<Index> {
    let o = options(&c.cfg.options).map_err(FeedError::Refused)?;
    let keys = if o.signed_by.is_empty() {
        vec![]
    } else {
        crate::apt::keys(&o.signed_by).map_err(FeedError::Refused)?
    };
    let base = c.cfg.url.trim_end_matches('/').to_string() + "/";
    let repomd = read_capped(
        c.get_cached(&join(&base, "repodata/repomd.xml"), "*/*")
            .await?,
        crate::net::MAX_METADATA,
    )
    .await?;
    let mut signed = false;
    if !keys.is_empty() {
        let sig = match c.get_cached(&join(&base, "repodata/repomd.xml.asc"), "*/*").await {
            Ok(r) => Some(read_capped(r, 1 << 20).await?),
            // Fedora, EPEL: only the packages are signed, and each one is checked instead.
            Err(FeedError::NotFound(_)) if o.package_signatures => None,
            Err(FeedError::NotFound(_)) => {
                return Err(FeedError::Refused(
                    "repomd.xml is not signed (no repomd.xml.asc): turn on package signature checks (package_signatures) if the repository signs its packages, or mark the feed trusted to read it unsigned".into(),
                ))
            }
            Err(e) => return Err(e),
        };
        if let Some(sig) = sig {
            crate::apt::verify_detached(&repomd, &sig, &keys).map_err(|e| match e {
                FeedError::Refused(_) => {
                    FeedError::Refused("repomd.xml is not signed by a configured key".into())
                }
                FeedError::Parse(m) => FeedError::Parse(m.replace("Release.gpg", "repomd.xml.asc")),
                e => e,
            })?;
            signed = true;
        }
    } else if !o.trusted {
        return Err(FeedError::Refused("no signing key configured".into()));
    }
    let release_sha256 = crate::fetch::digest("sha256", &repomd).unwrap_or_default();
    let now = Utc::now();
    if let Some(p) = prev.filter(|p| {
        p.release_sha256 == release_sha256
            && p.signed == signed
            && p.package_signatures == o.package_signatures
    }) {
        return Ok(Index {
            fetched_at: now,
            ..p.clone()
        });
    }
    let md = parse_repomd(&repomd)?;
    let primary = md
        .primary
        .ok_or_else(|| FeedError::Parse("repomd.xml lists no primary metadata".into()))?;
    if !href_ok(&primary.href) {
        return Err(FeedError::Refused(format!(
            "repomd.xml: unusable primary location {}",
            primary.href
        )));
    }
    let b = read_capped(
        c.get_cached(&join(&base, &primary.href), "*/*").await?,
        MAX_PRIMARY_COMPRESSED,
    )
    .await?;
    let actual = crate::fetch::digest(&primary.algorithm, &b).ok_or_else(|| {
        FeedError::Refused(format!(
            "repomd.xml: checksum type {} is not accepted (sha256, sha512)",
            primary.algorithm
        ))
    })?;
    if actual != primary.checksum {
        return Err(FeedError::Checksum {
            expected: primary.checksum,
            actual,
        });
    }
    let xml = decompress(&primary.href, &b)?;
    let packages = parse_primary(&xml, &o.architecture)?;
    let date = md
        .revision
        .as_deref()
        .and_then(|r| r.parse::<i64>().ok())
        .and_then(|s| DateTime::from_timestamp(s, 0));
    Ok(Index {
        release_sha256,
        date,
        packages,
        fetched_at: now,
        signed,
        package_signatures: o.package_signatures,
    })
}

/// Search the index: names and summaries containing every word of `query` (empty =
/// everything), best matches first, then by name.
pub fn search(index: &Index, query: &str, skip: usize, limit: usize) -> Vec<FeedPackage> {
    let words: Vec<String> = query
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let q = query.trim().to_ascii_lowercase();
    let mut hits: Vec<(u8, &RpmPackage)> = index
        .newest()
        .into_iter()
        .filter_map(|p| {
            let name = p.name.to_ascii_lowercase();
            let desc = p.summary.as_deref().unwrap_or("").to_ascii_lowercase();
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

pub fn to_feed_package(p: &RpmPackage) -> FeedPackage {
    FeedPackage {
        id: p.name.clone(),
        name: p.name.clone(),
        latest_version: Some(p.version.clone()),
        publisher: p.packager.clone(),
        description: p.summary.clone(),
    }
}

/// Every version of a package. rpm metadata has build times, but staging's own first sighting
/// starts the quarantine, as for apt.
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

/// What one version resolves to: the `.rpm` from the repository, checked by its SHA-256.
pub fn resolve(base: &str, index: &Index, id: &str, version: &str) -> Result<Resolved> {
    let p = index
        .versions_of(id)
        .into_iter()
        .find(|p| p.version == version)
        .ok_or_else(|| FeedError::NotFound(format!("{id} {version}")))?;
    let mut review = Vec::new();
    if !index.signed && !index.package_signatures {
        review.push(UNSIGNED.to_string());
    }
    if p.sha256.is_none() {
        review.push("the metadata gives no SHA-256 for this package".into());
    }
    if !href_ok(&p.location) {
        return Err(FeedError::Refused(format!(
            "{id} {version}: unusable location {}",
            p.location
        )));
    }
    let base = base.trim_end_matches('/').to_string() + "/";
    Ok(Resolved {
        image: None,
        chart: None,
        id: p.name.clone(),
        version: p.version.clone(),
        name: Some(p.name.clone()),
        publisher: p.packager.clone(),
        description: p.summary.clone(),
        installer: Some(InstallerPlan {
            format: Format::Rpm,
            url: Some(join(&base, &p.location)),
            embedded: None,
            nested: None,
            archive: None,
            checksum: p.sha256.clone().map(|hex| Checksum {
                algorithm: "sha256".into(),
                hex,
            }),
            architecture: Some(p.arch.clone()),
            scope: Some("machine".into()),
            installer_type: "rpm".into(),
            install_args: vec![],
            msi_properties: vec![],
            product_code: None,
            display_name: Some(p.name.clone()),
            display_version: Some(p.version.clone()),
            display_name_prefix: false,
            android: None,
            alpine: None,
            abi: None,
        }),
        review,
        script: None,
        dropped: vec![],
        dependencies: p.requires.clone(),
        icon_url: None,
        project_url: p.url.clone(),
        anti_features: vec![],
        package_sets: vec![],
        signer: None,
        license: p.license.clone(),
    })
}

/// Largest rpm header (signature or main) read to check a package's signature.
const MAX_HEADER: usize = 64 << 20;

/// Signature header tags holding an OpenPGP signature over the main header: `DSA` (267, also
/// used for ECDSA and EdDSA keys), `RSA` (268), and rpm 6's `OPENPGP` (278, base64 strings).
const SIG_DSA: u32 = 267;
const SIG_RSA: u32 = 268;
const SIG_OPENPGP: u32 = 278;
/// Main header: `PAYLOADDIGEST` (hex digest of the compressed payload) and its algorithm.
const TAG_PAYLOADDIGEST: u32 = 5092;
const TAG_PAYLOADDIGESTALGO: u32 = 5093;

/// One rpm header structure as stored in the file: its tags, and the exact bytes from the magic
/// to the end of its data store (what a header signature covers).
struct RawHeader {
    bytes: Vec<u8>,
    count: usize,
}

impl RawHeader {
    fn read(r: &mut impl Read) -> std::result::Result<RawHeader, String> {
        let mut intro = [0u8; 16];
        r.read_exact(&mut intro)
            .map_err(|_| "not an rpm package (truncated header)".to_string())?;
        if intro[..3] != [0x8E, 0xAD, 0xE8] {
            return Err("not an rpm package (no header magic)".into());
        }
        let count = u32::from_be_bytes(intro[8..12].try_into().unwrap()) as usize;
        let size = u32::from_be_bytes(intro[12..16].try_into().unwrap()) as usize;
        let len = count
            .checked_mul(16)
            .and_then(|n| n.checked_add(size))
            .filter(|n| *n <= MAX_HEADER)
            .ok_or("rpm header too large")?;
        let mut bytes = intro.to_vec();
        bytes.resize(16 + len, 0);
        r.read_exact(&mut bytes[16..])
            .map_err(|_| "rpm header truncated".to_string())?;
        Ok(RawHeader { bytes, count })
    }

    /// `(type, data from its offset, item count)` of each tag.
    fn entries(&self) -> impl Iterator<Item = (u32, u32, &[u8], usize)> {
        let store = 16 + self.count * 16;
        (0..self.count).filter_map(move |i| {
            let e = &self.bytes[16 + i * 16..32 + i * 16];
            let n = |a: usize| u32::from_be_bytes(e[a..a + 4].try_into().unwrap());
            let data = self.bytes.get(store + n(8) as usize..)?;
            Some((n(0), n(4), data, n(12) as usize))
        })
    }

    fn strings(&self, tag: u32) -> Vec<String> {
        let mut out = Vec::new();
        for (t, ty, data, count) in self.entries() {
            // STRING (6), STRING_ARRAY (8), I18NSTRING (9): NUL-terminated strings.
            if t != tag || !matches!(ty, 6 | 8 | 9) {
                continue;
            }
            let mut rest = data;
            for _ in 0..count.max(1) {
                let Some(end) = rest.iter().position(|b| *b == 0) else {
                    break;
                };
                out.push(String::from_utf8_lossy(&rest[..end]).into_owned());
                rest = &rest[end + 1..];
            }
        }
        out
    }

    fn binary(&self, tag: u32) -> Option<&[u8]> {
        self.entries()
            .find(|(t, ty, _, _)| *t == tag && *ty == 7)
            .and_then(|(_, _, data, count)| data.get(..count))
    }

    fn int32(&self, tag: u32) -> Option<u32> {
        self.entries()
            .find(|(t, ty, _, _)| *t == tag && *ty == 4)
            .and_then(|(_, _, data, _)| data.get(..4))
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
    }
}

/// Check a downloaded `.rpm`'s own signature, as `dnf` does with `gpgcheck=1`: an OpenPGP
/// signature in its signature header, made over the main header by one of `keys` (or a
/// subkey), and the payload digest that signed header names equal to the rest of the file. So
/// header and payload are both covered. Packages from rpm older than 4.14 (no payload digest)
/// are refused. Reads the file in a stream; the payload is never held in memory.
pub fn verify_package(
    path: &std::path::Path,
    keys: &[pgp::composed::SignedPublicKey],
) -> std::result::Result<(), String> {
    use sha2::Digest;
    let mut f = std::io::BufReader::new(
        std::fs::File::open(path).map_err(|e| format!("can't read the package: {e}"))?,
    );
    let mut lead = [0u8; 96];
    f.read_exact(&mut lead)
        .map_err(|_| "not an rpm package (no lead)".to_string())?;
    if lead[..4] != [0xED, 0xAB, 0xEE, 0xDB] {
        return Err("not an rpm package (no lead magic)".into());
    }
    let sig = RawHeader::read(&mut f)?;
    // The signature header is padded to a multiple of 8 bytes.
    let pad = (8 - sig.bytes.len() % 8) % 8;
    std::io::copy(&mut (&mut f).take(pad as u64), &mut std::io::sink())
        .map_err(|e| e.to_string())?;
    let main = RawHeader::read(&mut f)?;

    let mut sigs: Vec<Vec<u8>> = [SIG_RSA, SIG_DSA]
        .iter()
        .filter_map(|t| sig.binary(*t).map(<[u8]>::to_vec))
        .collect();
    for s in sig.strings(SIG_OPENPGP) {
        use base64::Engine;
        if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(s.trim()) {
            sigs.push(b);
        } else {
            sigs.push(s.into_bytes()); // armored
        }
    }
    if sigs.is_empty() {
        return Err("the package is not signed".into());
    }
    use pgp::composed::Deserializable;
    let good = sigs.iter().any(|s| {
        let Ok((s, _)) =
            pgp::composed::DetachedSignature::from_reader_single(std::io::Cursor::new(s))
        else {
            return false;
        };
        keys.iter().any(|k| {
            s.verify(k, &main.bytes).is_ok()
                || k.public_subkeys
                    .iter()
                    .any(|sk| s.verify(sk, &main.bytes).is_ok())
        })
    });
    if !good {
        return Err("the package is not signed by a configured key".into());
    }

    let expected = main
        .strings(TAG_PAYLOADDIGEST)
        .into_iter()
        .next()
        .ok_or(
            "the package's signed header has no payload digest (built with rpm older than 4.14)",
        )?
        .to_ascii_lowercase();
    let actual = match main.int32(TAG_PAYLOADDIGESTALGO).unwrap_or(8) {
        8 => {
            let mut h = sha2::Sha256::new();
            std::io::copy(&mut f, &mut h).map_err(|e| e.to_string())?;
            hex::encode(h.finalize())
        }
        10 => {
            let mut h = sha2::Sha512::new();
            std::io::copy(&mut f, &mut h).map_err(|e| e.to_string())?;
            hex::encode(h.finalize())
        }
        a => {
            return Err(format!(
                "payload digest algorithm {a} is not accepted (SHA-256, SHA-512)"
            ))
        }
    };
    if actual != expected {
        return Err("the package's payload doesn't match its signed header".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const REPOMD: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <revision>1764000000</revision>
  <data type="filelists"><checksum type="sha256">aa</checksum><location href="repodata/aa-filelists.xml.gz"/></data>
  <data type="primary">
    <checksum type="sha256">ABCDEF</checksum>
    <open-checksum type="sha256">ffff</open-checksum>
    <location href="repodata/abcdef-primary.xml.zst"/>
  </data>
</repomd>"#;

    pub const PRIMARY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="4">
<package type="rpm">
  <name>htop</name><arch>x86_64</arch>
  <version epoch="0" ver="3.3.0" rel="1.el9"/>
  <checksum type="sha256" pkgid="YES">0F4A</checksum>
  <summary>Interactive process viewer &amp; more</summary>
  <description>Long text</description>
  <packager>Rocky Linux Build System &lt;releng@rockylinux.org&gt;</packager>
  <url>https://htop.dev</url>
  <size package="171148" installed="1" archive="1"/>
  <location href="Packages/h/htop-3.3.0-1.el9.x86_64.rpm"/>
  <format><rpm:license>GPLv2+</rpm:license><rpm:group>Unspecified</rpm:group>
    <rpm:requires><rpm:entry name="libc.so.6()(64bit)"/><rpm:entry name="ncurses-libs"/><rpm:entry name="/bin/sh"/></rpm:requires>
  </format>
</package>
<package type="rpm">
  <name>htop</name><arch>x86_64</arch>
  <version epoch="1" ver="2.0" rel="1.el9"/>
  <checksum type="sha256" pkgid="YES">bb</checksum>
  <location href="Packages/h/htop-2.0-1.el9.x86_64.rpm"/>
</package>
<package type="rpm">
  <name>htop</name><arch>aarch64</arch>
  <version epoch="0" ver="9.0" rel="1"/>
  <location href="Packages/h/htop-9.0-1.aarch64.rpm"/>
</package>
<package type="rpm">
  <name>tzdata</name><arch>noarch</arch>
  <version epoch="0" ver="2026a" rel="1.el9"/>
  <checksum type="sha256" pkgid="YES">cc</checksum>
  <summary>Timezone data</summary>
  <location href="Packages/t/tzdata-2026a-1.el9.noarch.rpm"/>
</package>
</metadata>"#;

    #[test]
    fn repomd_names_the_primary_metadata() {
        let m = parse_repomd(REPOMD.as_bytes()).unwrap();
        assert_eq!(m.revision.as_deref(), Some("1764000000"));
        let p = m.primary.unwrap();
        assert_eq!(p.href, "repodata/abcdef-primary.xml.zst");
        assert_eq!(p.algorithm, "sha256");
        assert_eq!(p.checksum, "abcdef");
    }

    #[test]
    fn primary_packages_for_the_architecture_and_noarch() {
        let pkgs = parse_primary(PRIMARY.as_bytes(), "x86_64").unwrap();
        assert_eq!(pkgs.len(), 3);
        let h = &pkgs[0];
        assert_eq!(h.name, "htop");
        assert_eq!(h.version, "3.3.0-1.el9");
        assert_eq!(h.sha256.as_deref(), Some("0f4a"));
        assert_eq!(
            h.summary.as_deref(),
            Some("Interactive process viewer & more")
        );
        assert_eq!(
            h.packager.as_deref(),
            Some("Rocky Linux Build System <releng@rockylinux.org>")
        );
        assert_eq!(h.license.as_deref(), Some("GPLv2+"));
        assert_eq!(h.size, 171148);
        assert_eq!(h.requires, ["ncurses-libs"]);
        assert_eq!(pkgs[1].version, "1:2.0-1.el9");
        assert_eq!(pkgs[2].arch, "noarch");
    }

    fn index() -> Index {
        Index {
            release_sha256: "x".into(),
            date: None,
            packages: parse_primary(PRIMARY.as_bytes(), "x86_64").unwrap(),
            fetched_at: Utc::now(),
            signed: true,
            package_signatures: false,
        }
    }

    #[test]
    fn the_epoch_wins() {
        assert!(compare("1:2.0-1", "3.3.0-1").is_gt());
        assert!(compare("3.3.0-2", "3.3.0-10").is_lt());
        let i = index();
        assert_eq!(i.versions_of("htop")[0].version, "1:2.0-1.el9");
        assert_eq!(i.newest().len(), 2);
        assert_eq!(versions(&i, "htop").len(), 2);
    }

    #[test]
    fn search_and_resolve() {
        let i = index();
        assert_eq!(search(&i, "zone", 0, 10)[0].id, "tzdata");
        assert_eq!(search(&i, "", 0, 10).len(), 2);
        let r = resolve(
            "https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os",
            &i,
            "htop",
            "3.3.0-1.el9",
        )
        .unwrap();
        let inst = r.installer.unwrap();
        assert_eq!(inst.format, Format::Rpm);
        assert_eq!(
            inst.url.as_deref(),
            Some("https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/Packages/h/htop-3.3.0-1.el9.x86_64.rpm")
        );
        assert_eq!(inst.checksum.unwrap().hex, "0f4a");
        assert!(r.review.is_empty());
        let unsigned = Index { signed: false, ..i };
        let r = resolve("https://x/", &unsigned, "htop", "3.3.0-1.el9").unwrap();
        assert_eq!(r.review, [UNSIGNED]);
    }

    #[test]
    fn needs_and_provides_for_the_closure() {
        let xml = r#"<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm"><package type="rpm">
<name>app</name><arch>x86_64</arch><version epoch="0" ver="1.0" rel="1.el9"/><location href="a.rpm"/>
<format><rpm:provides><rpm:entry name="app" flags="EQ" epoch="0" ver="1.0" rel="1.el9"/><rpm:entry name="config(app)"/><rpm:entry name="libapp.so.1()(64bit)"/></rpm:provides>
<rpm:requires><rpm:entry name="libc.so.6(GLIBC_2.34)(64bit)"/><rpm:entry name="libc.so.6()(64bit)"/><rpm:entry name="lib" flags="GE" epoch="2" ver="3"/><rpm:entry name="rpmlib(FileDigests)"/><rpm:entry name="(a or b)"/></rpm:requires>
<rpm:obsoletes><rpm:entry name="old"/></rpm:obsoletes><file>/usr/bin/app</file></format></package></metadata>"#;
        let p = &parse_primary(xml.as_bytes(), "x86_64").unwrap()[0];
        assert_eq!(p.needs, "libc.so.6()(64bit)\nlib >= 2:3\n(a or b)");
        assert_eq!(
            p.provides,
            "app = 1.0-1.el9\nlibapp.so.1()(64bit)\n/usr/bin/app"
        );
    }

    #[test]
    fn options_need_a_key_or_trust() {
        assert!(options(&json!({})).is_err());
        assert!(options(&json!({"trusted": true})).is_ok());
        assert!(options(&json!({"trusted": true, "architecture": "x86 64"})).is_err());
        assert!(options(&json!({"signed_by": "not a key"})).is_err());
    }

    #[test]
    fn hrefs_stay_inside_the_repository() {
        assert!(href_ok("Packages/h/htop.rpm"));
        assert!(!href_ok("../etc/passwd"));
        assert!(!href_ok("/abs.rpm"));
        assert!(!href_ok("https://evil/x.rpm"));
    }

    const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rpm");

    fn fixture_keys(name: &str) -> Vec<pgp::composed::SignedPublicKey> {
        crate::apt::keys(&std::fs::read_to_string(format!("{FIX}/{name}")).unwrap()).unwrap()
    }

    /// Check `bytes` as a package file. Each call gets its own file: tests run in parallel
    /// and several check the same bytes, so a name from the content alone let one test
    /// delete the file another was about to read.
    fn check(bytes: &[u8], key: &str) -> std::result::Result<(), String> {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mdm-rpm-verify-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::write(&dir, bytes).unwrap();
        let r = verify_package(&dir, &fixture_keys(key));
        let _ = std::fs::remove_file(&dir);
        r
    }

    fn signed_package() -> Vec<u8> {
        std::fs::read(format!("{FIX}/Packages/h/hello-1.0-1.el9.x86_64.rpm")).unwrap()
    }

    #[test]
    fn package_signature_and_payload_digest_check_out() {
        assert_eq!(check(&signed_package(), "key.asc"), Ok(()));
    }

    #[test]
    fn package_signed_by_another_key_is_refused() {
        let e = check(&signed_package(), "other.asc").unwrap_err();
        assert!(e.contains("not signed by a configured key"), "{e}");
    }

    #[test]
    fn changed_payload_is_refused() {
        let mut b = signed_package();
        let n = b.len();
        b[n - 2] ^= 1;
        let e = check(&b, "key.asc").unwrap_err();
        assert!(e.contains("payload doesn't match"), "{e}");
    }

    #[test]
    fn changed_header_is_refused() {
        let mut b = signed_package();
        // The version string "1.0" in the main header becomes "1.1".
        let at = b.windows(4).rposition(|w| w == b"1.0\0").unwrap();
        b[at + 2] = b'1';
        let e = check(&b, "key.asc").unwrap_err();
        assert!(e.contains("not signed by a configured key"), "{e}");
    }

    #[test]
    fn unsigned_package_and_non_packages_are_refused() {
        // Lead, an empty signature header (16 bytes, already 8-aligned), an empty main header.
        let hdr = [0x8E, 0xAD, 0xE8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut b = vec![0xED, 0xAB, 0xEE, 0xDB];
        b.resize(96, 0);
        b.extend_from_slice(&hdr);
        b.extend_from_slice(&hdr);
        let e = check(&b, "key.asc").unwrap_err();
        assert_eq!(e, "the package is not signed");
        assert!(check(b"PK\x03\x04 not an rpm", "key.asc").is_err());
        assert!(check(&signed_package()[..300], "key.asc").is_err());
    }

    #[test]
    fn package_signatures_need_a_key() {
        assert!(options(&json!({"trusted": true, "package_signatures": true})).is_err());
        let key = std::fs::read_to_string(format!("{FIX}/key.asc")).unwrap();
        let o = options(&json!({"signed_by": key, "package_signatures": true})).unwrap();
        assert!(o.package_signatures && !o.trusted);
    }

    #[test]
    fn package_checked_repository_needs_no_unsigned_note() {
        let i = Index {
            signed: false,
            package_signatures: true,
            ..index()
        };
        let r = resolve("https://x/", &i, "htop", "3.3.0-1.el9").unwrap();
        assert!(r.review.is_empty(), "{:?}", r.review);
    }
}
