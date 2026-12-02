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
//! the admin marks it `trusted`, and every version it offers then needs review.
//!
//! Options (`app_feeds.options`): `{"architecture": "x86_64", "signed_by": "-----BEGIN PGP
//! PUBLIC KEY BLOCK-----…", "trusted": false}`.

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
    if !signed_by.is_empty() {
        crate::apt::keys(&signed_by)?;
    }
    Ok(RpmOptions {
        architecture,
        signed_by,
        trusted,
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
fn push_ref(out: &mut String, r: &quick_xml::events::BytesRef) {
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
                    b"requires" => in_requires = true,
                    b"entry" if in_requires => {
                        if let (Some(p), Some(name)) = (cur.as_mut(), attr(&e, b"name")) {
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
    pub signed: bool,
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
        c.get(&join(&base, "repodata/repomd.xml"), "*/*").await?,
        crate::net::MAX_METADATA,
    )
    .await?;
    if !keys.is_empty() {
        let sig = match c.get(&join(&base, "repodata/repomd.xml.asc"), "*/*").await {
            Ok(r) => read_capped(r, 1 << 20).await?,
            Err(FeedError::NotFound(_)) => {
                return Err(FeedError::Refused(
                    "repomd.xml is not signed (no repomd.xml.asc): mark the feed trusted to read it unsigned".into(),
                ))
            }
            Err(e) => return Err(e),
        };
        crate::apt::verify_detached(&repomd, &sig, &keys).map_err(|e| match e {
            FeedError::Refused(_) => {
                FeedError::Refused("repomd.xml is not signed by a configured key".into())
            }
            FeedError::Parse(m) => FeedError::Parse(m.replace("Release.gpg", "repomd.xml.asc")),
            e => e,
        })?;
    } else if !o.trusted {
        return Err(FeedError::Refused("no signing key configured".into()));
    }
    let release_sha256 = crate::fetch::digest("sha256", &repomd).unwrap_or_default();
    let now = Utc::now();
    if let Some(p) = prev.filter(|p| p.release_sha256 == release_sha256) {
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
        c.get(&join(&base, &primary.href), "*/*").await?,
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
        signed: !keys.is_empty(),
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
    if !index.signed {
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
        id: p.name.clone(),
        version: p.version.clone(),
        name: Some(p.name.clone()),
        publisher: p.packager.clone(),
        description: p.summary.clone(),
        installer: Some(InstallerPlan {
            format: Format::Rpm,
            url: Some(join(&base, &p.location)),
            embedded: None,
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
            android: None,
        }),
        review,
        script: None,
        dropped: vec![],
        dependencies: p.requires.clone(),
        icon_url: None,
        project_url: p.url.clone(),
        anti_features: vec![],
        license: p.license.clone(),
    })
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
}
