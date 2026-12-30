// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Container registries as a feed (`FeedKind::Oci`; docs/design/helm-and-container-updates.md,
//! "Finding updates"): Docker Hub, `ghcr.io`, `quay.io`, GitLab and private registries over the OCI
//! distribution API. A tracked image follows one tag, where every new digest is a version, or the
//! newest tag of a pattern (`17.x`), where the tags are versions ([`Follow`]).
//!
//! The digest of a tag is asked with `HEAD`, which Docker Hub doesn't count as a pull. Nothing here
//! downloads layers. Everything a digest names is checked against it.
//!
//! **Sign-in:** a registry answers `401` and names a token server. That address comes from the
//! registry, so the feed's credential goes there only when it is the registry's own host, one of
//! the well-known pairs (`TOKEN_HOSTS`) or the host of `options.auth_url`; any other token server
//! is asked without it.

use crate::{net, rate_limit_wait, read_capped, send_get, version};
use crate::{FeedClient, FeedError, FeedPackage, Resolved, Result, UpstreamVersion};
use chrono::{DateTime, Utc};
use mdm_core::image_ref::{is_digest, is_repository, is_tag, registry_name};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest;
use std::sync::atomic::Ordering;
use std::sync::Mutex;

/// Registries whose token server has another name: (registry host, token server host).
const TOKEN_HOSTS: &[(&str, &str)] = &[
    ("registry-1.docker.io", "auth.docker.io"),
    ("registry.gitlab.com", "gitlab.com"),
];
const MANIFESTS: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
/// Largest manifest (the specification's own limit) and image configuration read.
const MAX_MANIFEST: u64 = 4 << 20;
/// Tag list pages read at most, 1000 tags each.
const MAX_TAG_PAGES: usize = 50;
/// Versions of a pattern kept, newest first.
const MAX_VERSIONS: usize = 200;

/// What a tracked image follows (`prefs.follow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Follow {
    /// One tag: every new digest behind it is a version.
    Tag(String),
    /// The newest tag of this shape.
    Newest(Pattern),
}

impl Follow {
    /// `latest` and `17` are tags; a part that is `x` (`17.x`, `v17.x.x-alpine`) makes a pattern.
    /// Absent: `latest`.
    pub fn parse(s: Option<&str>) -> std::result::Result<Follow, String> {
        let s = s
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("latest");
        if !is_tag(s) {
            return Err("follow is a tag such as latest, or a pattern such as 17.x".into());
        }
        Ok(match Pattern::parse(s)? {
            Some(p) => Follow::Newest(p),
            None => Follow::Tag(s.into()),
        })
    }

    /// What to follow for a container that runs `tag`: the newest version of the same shape within
    /// its major version (`17.1-alpine` gives `17.x-alpine`), or the tag itself where it is no
    /// full version (`latest`, `17`), since such a tag is moved to new images.
    pub fn suggest(tag: &str) -> String {
        let b = tag.as_bytes();
        let digits = |from: usize| b[from..].iter().take_while(|c| c.is_ascii_digit()).count();
        // The first number with a dot and a number after it, at a word's start (`v` allowed).
        let start = (0..b.len()).find(|&i| {
            let at_start = |i: usize| i == 0 || b[i - 1] == b'-';
            let n = digits(i);
            n > 0
                && (at_start(i) || (b[i - 1] == b'v' && at_start(i - 1)))
                && b.get(i + n) == Some(&b'.')
                && digits(i + n + 1) > 0
        });
        let Some(start) = start else {
            return tag.into();
        };
        let mut end = start + digits(start);
        let mut pattern = tag[..end].to_string();
        while b.get(end) == Some(&b'.') && digits(end + 1) > 0 {
            end += 1 + digits(end + 1);
            pattern.push_str(".x");
        }
        // A pre-release moves on to the releases of its shape.
        let released =
            matches!(Pattern::parse(&pattern), Ok(Some(p)) if p.matches(tag) == Some(true));
        if !released {
            pattern.push_str(&tag[end..]);
        }
        match Follow::parse(Some(&pattern)) {
            // `1.2.3x` and the like aren't versions a pattern can describe.
            Ok(Follow::Newest(p)) if p.matches(tag).is_some() => pattern,
            _ => tag.into(),
        }
    }

    /// From a tracked app's `prefs`.
    pub fn of(prefs: &Value) -> std::result::Result<Follow, String> {
        match &prefs["follow"] {
            Value::Null => Follow::parse(None),
            Value::String(s) => Follow::parse(Some(s)),
            _ => Err("follow is text".into()),
        }
    }
}

/// A tag with wildcards for numbers: `v17.x.x-alpine` is `v17.`, a number, `.`, a number,
/// `-alpine`. The major version is always written out, so a pattern never crosses one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    /// The text around the numbers: one more than there are wildcards.
    parts: Vec<String>,
}

impl Pattern {
    /// `Ok(None)`: no wildcard, an ordinary tag.
    fn parse(s: &str) -> std::result::Result<Option<Pattern>, String> {
        let b = s.as_bytes();
        let mut parts = vec![String::new()];
        for (i, c) in s.char_indices() {
            let starts = i == 0 || b[i - 1] == b'.' || b[i - 1] == b'-';
            let ends = matches!(b.get(i + 1), None | Some(b'.') | Some(b'-'));
            if c == 'x' && starts && ends {
                let after_number = i >= 2
                    && b[i - 1] == b'.'
                    && (b[i - 2].is_ascii_digit() || (parts.len() > 1 && b[i - 2] == b'x'));
                if !after_number {
                    return Err(format!(
                        "{s}: write the major version and put x after it, such as 17.x"
                    ));
                }
                parts.push(String::new());
            } else if let Some(p) = parts.last_mut() {
                p.push(c);
            }
        }
        Ok((parts.len() > 1).then_some(Pattern { parts }))
    }

    /// `Some(pre-release)` when the tag has this shape: the same text, with numbers for the
    /// wildcards. A pattern that ends in a wildcard also takes `17.2-rc1`, as a pre-release.
    pub fn matches(&self, tag: &str) -> Option<bool> {
        let (first, others) = self.parts.split_first()?;
        let mut rest = tag.strip_prefix(first.as_str())?;
        for p in others {
            let n = rest.bytes().take_while(u8::is_ascii_digit).count();
            if n == 0 {
                return None;
            }
            rest = rest[n..].strip_prefix(p.as_str())?;
        }
        if rest.is_empty() {
            return Some(false);
        }
        if !self.parts.last()?.is_empty() {
            return None;
        }
        let pre = rest.strip_prefix('-')?.to_ascii_lowercase();
        let number = pre.trim_start_matches(|c: char| c.is_ascii_alphabetic());
        let word = &pre[..pre.len() - number.len()];
        (["rc", "alpha", "beta", "pre", "preview", "dev"].contains(&word)
            && number.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
        .then_some(true)
    }
}

/// What an image says about itself, for the console. Read from the manifest and configuration its
/// digest names.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImageDetails {
    /// Registry and repository in full (`docker.io/library/nginx`).
    pub address: String,
    pub tag: String,
    /// What the tag names: the list of platforms where the image has one, else its manifest.
    pub digest: String,
    /// The digest of each platform's own manifest. Engines report either this or `digest`.
    #[serde(default)]
    pub platforms: Vec<Platform>,
    /// `org.opencontainers.image.version`: the app's version where the tag doesn't say it.
    #[serde(default)]
    pub version: Option<String>,
    /// When the image says it was made. The maker can write anything here.
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
    /// Set once staging downloaded the image for one platform ([`crate::oci_archive`]): the
    /// digest of its configuration, its ID on a device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    /// The platform of that download, `linux/amd64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// The digest of that platform's manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
}

/// One platform an image was built for.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Platform {
    /// `linux/amd64`, `linux/arm/v7`.
    pub platform: String,
    pub digest: String,
}

/// The version of a digest behind a followed tag: when staging first saw it, and the digest. The
/// time orders versions (what follows `+` never does); the digest is kept whole because the
/// registry is asked for it again later.
pub fn digest_version(seen: DateTime<Utc>, digest: &str) -> String {
    format!(
        "{}+{}",
        seen.format("%Y.%m.%d.%H%M%S"),
        digest.trim_start_matches("sha256:")
    )
}

/// The digest of such a version.
pub fn version_digest(version: &str) -> Option<String> {
    let d = format!("sha256:{}", version.rsplit_once('+')?.1);
    is_digest(&d).then_some(d)
}

/// `Bearer realm="…",service="…",scope="…"`: (realm, service, scope).
fn challenge(h: &str) -> Option<(String, Option<String>, Option<String>)> {
    let (scheme, mut rest) = h.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let (mut realm, mut service, mut scope) = (None, None, None);
    loop {
        rest = rest.trim_start_matches([' ', ',']);
        let Some((k, v)) = rest.split_once('=') else {
            break;
        };
        // A quoted value may hold commas (scope="repository:a:pull,push").
        let (v, after) = match v.strip_prefix('"') {
            Some(q) => q.split_once('"')?,
            None => v.split_once(',').unwrap_or((v, "")),
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "realm" => realm = Some(v.to_string()),
            "service" => service = Some(v.to_string()),
            "scope" => scope = Some(v.to_string()),
            _ => {}
        }
        rest = after;
    }
    Some((realm?, service, scope))
}

/// Where an image of a feed is: the registry's host (with its port) and the repository.
struct Location {
    scheme: String,
    host: String,
    repository: String,
}

impl Location {
    /// `id` under the feed's address; a path in the address comes before it
    /// (`https://ghcr.io/org` and `app` is `org/app`).
    fn of(url: &str, id: &str) -> Option<Location> {
        let u = net::parse(url)?;
        let host = u.host_str()?;
        // People write Docker Hub's website or its short name; its API has a host of its own.
        let hub = registry_name(host) == "docker.io";
        let path = u.path().trim_matches('/');
        let path = if path == "v2" {
            ""
        } else {
            path.strip_prefix("v2/").unwrap_or(path)
        };
        let repository = if hub && !id.contains('/') {
            format!("library/{id}")
        } else if hub || path.is_empty() {
            id.to_string()
        } else {
            format!("{path}/{id}")
        };
        let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
        is_repository(&repository).then(|| Location {
            scheme: u.scheme().to_string(),
            host: if hub {
                "registry-1.docker.io".to_string()
            } else {
                format!("{host}{port}")
            },
            repository,
        })
    }
}

/// One repository of a registry, with the token the registry gave for reading it.
pub(crate) struct Repo<'a> {
    c: &'a FeedClient,
    /// `https://registry-1.docker.io`
    origin: String,
    repository: String,
    token: Mutex<Option<String>>,
}

impl<'a> Repo<'a> {
    pub fn new(c: &'a FeedClient, id: &str) -> Result<Repo<'a>> {
        let at = Location::of(&c.cfg.url, id).ok_or_else(|| {
            FeedError::Refused(format!("{}: {id} is not an image name", c.cfg.url))
        })?;
        Ok(Repo {
            c,
            origin: format!("{}://{}", at.scheme, at.host),
            repository: at.repository,
            token: Mutex::new(None),
        })
    }

    /// The image in full, as `mdm_core::image_ref::ImageRef::address` writes it.
    pub fn address(&self) -> String {
        let host = self.origin.split_once("://").map_or("", |(_, h)| h);
        format!("{}/{}", registry_name(host), self.repository)
    }

    fn url(&self, path: &str) -> String {
        format!("{}/v2/{}/{path}", self.origin, self.repository)
    }

    /// Whether the credential may go to this token server.
    fn trusted_realm(&self, realm: &reqwest::Url) -> bool {
        let Some(at) = net::authority(realm) else {
            return false;
        };
        let Some(here) = net::parse(&self.origin) else {
            return false;
        };
        let auth = self.c.cfg.options["auth_url"]
            .as_str()
            .and_then(net::parse)
            .as_ref()
            .and_then(net::authority);
        net::authority(&here).as_deref() == Some(at.as_str())
            || auth.as_deref() == Some(at.as_str())
            || TOKEN_HOSTS
                .iter()
                .any(|(r, t)| here.host_str() == Some(r) && at == format!("{t}:443"))
    }

    async fn sign_in(&self, header: &str, credential: Option<&str>) -> Result<String> {
        let (realm, service, scope) = challenge(header)
            .ok_or_else(|| FeedError::Parse("registry asks for an unknown sign-in".into()))?;
        let mut url = net::parse(&realm)
            .ok_or_else(|| FeedError::Refused(format!("token server {realm}: not a usable URL")))?;
        // Only ever reading, whatever the registry proposes.
        let scope = scope
            .filter(|s| s.ends_with(":pull"))
            .unwrap_or_else(|| format!("repository:{}:pull", self.repository));
        {
            let mut q = url.query_pairs_mut();
            if let Some(s) = &service {
                q.append_pair("service", s);
            }
            q.append_pair("scope", &scope);
        }
        let resp = match credential.filter(|_| self.trusted_realm(&url)) {
            Some(cred) => {
                if !net::allowed(&url, self.c.lab_host()) {
                    return Err(FeedError::Refused(format!("{realm}: only https://")));
                }
                let (user, secret) = cred.split_once(':').unwrap_or(("mydm", cred));
                send_get(self.c.authed.get(url).basic_auth(user, Some(secret))).await?
            }
            None => self.c.get_open(url, "application/json", &[]).await?,
        };
        if !resp.status().is_success() {
            return Err(FeedError::Status {
                status: resp.status().as_u16(),
                url: realm,
            });
        }
        let v: Value = serde_json::from_slice(&read_capped(resp, 1 << 20).await?)
            .map_err(|e| FeedError::Parse(format!("token server: {e}")))?;
        v["token"]
            .as_str()
            .or(v["access_token"].as_str())
            .map(str::to_string)
            .ok_or_else(|| FeedError::Parse("token server gave no token".into()))
    }

    /// One request to the registry, signing in when it asks: with the current credential, then
    /// with the previous one while a change is in progress.
    async fn ask(&self, head: bool, url: &str, accept: &str) -> Result<reqwest::Response> {
        let parsed = net::parse(url)
            .filter(|u| net::allowed(u, self.c.lab_host()))
            .ok_or_else(|| FeedError::Refused(format!("{url}: only https://")))?;
        let mut creds = vec![self.c.cfg.credential.as_deref()];
        if self.c.cfg.credential_prev.is_some() {
            creds.push(self.c.cfg.credential_prev.as_deref());
        }
        let mut next_cred = 0;
        loop {
            let method = if head {
                reqwest::Method::HEAD
            } else {
                reqwest::Method::GET
            };
            let mut req = self
                .c
                .authed
                .request(method, parsed.clone())
                .header("Accept", accept);
            let token = self.token.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(t) = token {
                req = req.bearer_auth(t);
            }
            let resp = send_get(req).await?;
            let st = resp.status().as_u16();
            if let Some(wait) = rate_limit_wait(st, resp.headers(), Utc::now().timestamp()) {
                return Err(FeedError::RateLimited {
                    url: url.into(),
                    retry_after: wait,
                });
            }
            let asked = resp
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            if let (401 | 403, Some(h), Some(cred)) = (st, asked, creds.get(next_cred).copied()) {
                let current = next_cred == 0;
                next_cred += 1;
                match self.sign_in(&h, cred).await {
                    Ok(t) => {
                        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = Some(t);
                        if current && cred.is_some() {
                            self.c.current_accepted.store(true, Ordering::Relaxed);
                        }
                        continue;
                    }
                    // The current credential was refused: the previous one is next.
                    Err(FeedError::Status {
                        status: 401 | 403, ..
                    }) if next_cred < creds.len() => continue,
                    Err(e) => return Err(e),
                }
            }
            if resp.status().is_redirection() && !head {
                // Blobs are often kept elsewhere: followed without the token.
                let next = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|l| l.to_str().ok())
                    .and_then(|l| parsed.join(l).ok())
                    .ok_or_else(|| {
                        FeedError::Parse(format!("{url}: redirect without a location"))
                    })?;
                return self.c.get_open(next, accept, &[]).await;
            }
            if st == 404 {
                return Err(FeedError::NotFound(url.into()));
            }
            if !(200..300).contains(&st) {
                return Err(FeedError::Status {
                    status: st,
                    url: url.into(),
                });
            }
            return Ok(resp);
        }
    }

    /// What a tag names now, or whether a digest is still there.
    pub async fn digest(&self, reference: &str) -> Result<String> {
        let url = self.url(&format!("manifests/{reference}"));
        let resp = self.ask(true, &url, MANIFESTS).await?;
        let said = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .filter(|d| is_digest(d))
            .map(str::to_string);
        match said {
            Some(d) => Ok(d),
            // The header is optional in the specification.
            None => Ok(self.manifest(reference).await?.0),
        }
    }

    /// A manifest with its digest; one asked by digest is checked against it.
    pub async fn manifest(&self, reference: &str) -> Result<(String, Value)> {
        let url = self.url(&format!("manifests/{reference}"));
        self.json(&url, MANIFESTS, Some(reference).filter(|r| is_digest(r)))
            .await
    }

    /// A manifest's own bytes with its digest and JSON, for an archive that carries it as it is.
    /// One asked by digest is checked against it.
    pub(crate) async fn manifest_raw(&self, reference: &str) -> Result<(String, Vec<u8>, Value)> {
        let url = self.url(&format!("manifests/{reference}"));
        let bytes = read_capped(self.ask(false, &url, MANIFESTS).await?, MAX_MANIFEST).await?;
        let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&bytes)));
        if is_digest(reference) && reference != digest {
            return Err(FeedError::Checksum {
                expected: reference.into(),
                actual: digest,
            });
        }
        let v =
            serde_json::from_slice(&bytes).map_err(|e| FeedError::Parse(format!("{url}: {e}")))?;
        Ok((digest, bytes, v))
    }

    /// A blob opened for reading in pieces: the caller counts its bytes and checks its digest.
    pub(crate) async fn open_blob(&self, digest: &str) -> Result<reqwest::Response> {
        if !is_digest(digest) {
            return Err(FeedError::Parse(format!("{digest}: not a SHA-256 digest")));
        }
        let url = self.url(&format!("blobs/{digest}"));
        self.ask(false, &url, "*/*").await
    }

    /// A small JSON blob (an image's configuration), checked against its digest.
    pub async fn json_blob(&self, digest: &str) -> Result<Value> {
        if !is_digest(digest) {
            return Err(FeedError::Parse(format!("{digest}: not a SHA-256 digest")));
        }
        let url = self.url(&format!("blobs/{digest}"));
        Ok(self.json(&url, "*/*", Some(digest)).await?.1)
    }

    /// A blob of at most `max` bytes, checked against its digest.
    pub async fn blob(&self, digest: &str, max: u64) -> Result<Vec<u8>> {
        if !is_digest(digest) {
            return Err(FeedError::Parse(format!("{digest}: not a SHA-256 digest")));
        }
        let url = self.url(&format!("blobs/{digest}"));
        let bytes = read_capped(self.ask(false, &url, "*/*").await?, max).await?;
        let actual = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&bytes)));
        if actual != digest {
            return Err(FeedError::Checksum {
                expected: digest.into(),
                actual,
            });
        }
        Ok(bytes)
    }

    async fn json(&self, url: &str, accept: &str, want: Option<&str>) -> Result<(String, Value)> {
        let bytes = read_capped(self.ask(false, url, accept).await?, MAX_MANIFEST).await?;
        let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&bytes)));
        if let Some(w) = want.filter(|w| *w != digest) {
            return Err(FeedError::Checksum {
                expected: w.into(),
                actual: digest,
            });
        }
        let v =
            serde_json::from_slice(&bytes).map_err(|e| FeedError::Parse(format!("{url}: {e}")))?;
        Ok((digest, v))
    }

    /// Every tag, following the registry's pages on its own host.
    pub async fn tags(&self) -> Result<Vec<String>> {
        let mut url = self.url("tags/list?n=1000");
        let mut out = vec![];
        for _ in 0..MAX_TAG_PAGES {
            let resp = self.ask(false, &url, "application/json").await?;
            let next = resp
                .headers()
                .get(reqwest::header::LINK)
                .and_then(|l| l.to_str().ok())
                .filter(|l| l.contains("next"))
                .and_then(|l| l.split_once('<')?.1.split_once('>'))
                .and_then(|(l, _)| net::parse(&url)?.join(l).ok());
            let v: Value = serde_json::from_slice(&read_capped(resp, net::MAX_METADATA).await?)
                .map_err(|e| FeedError::Parse(format!("{url}: {e}")))?;
            out.extend(
                v["tags"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .filter(|t| is_tag(t))
                    .map(str::to_string),
            );
            match next {
                Some(n) if n.as_str().starts_with(&format!("{}/", self.origin)) => url = n.into(),
                _ => return Ok(out),
            }
        }
        // Half a list could miss the newest version, or make an old one look withdrawn.
        Err(FeedError::Parse(format!(
            "{}: more than {} tags; follow one tag instead",
            self.address(),
            MAX_TAG_PAGES * 1000
        )))
    }
}

fn offered(version: String, prerelease: bool) -> UpstreamVersion {
    UpstreamVersion {
        version,
        // An image's own date can be anything: the quarantine counts from when staging saw it.
        published_at: None,
        listed: true,
        moderated_ok: None,
        prerelease,
        download_url: None,
        package_hash: None,
    }
}

/// The versions of an image under what it follows, newest first. `known` holds the versions
/// recorded earlier: a digest seen before keeps its version, and one that is no longer behind the
/// tag still counts as offered as long as the registry has it.
pub async fn versions(
    c: &FeedClient,
    id: &str,
    follow: &Follow,
    known: &[String],
    now: DateTime<Utc>,
) -> Result<Vec<UpstreamVersion>> {
    let repo = Repo::new(c, id)?;
    let mut out = vec![];
    match follow {
        Follow::Newest(p) => {
            for t in repo.tags().await? {
                if let Some(pre) = p.matches(&t) {
                    out.push(offered(t, pre));
                }
            }
        }
        Follow::Tag(tag) => {
            let current = repo.digest(tag).await?;
            let mut held = false;
            for k in known {
                let Some(d) = version_digest(k) else {
                    continue;
                };
                if d == current {
                    held = true;
                } else {
                    match repo.digest(&d).await {
                        Ok(_) => {}
                        Err(FeedError::NotFound(_)) => continue,
                        Err(e) => return Err(e),
                    }
                }
                out.push(offered(k.clone(), false));
            }
            if !held {
                out.push(offered(digest_version(now, &current), false));
            }
        }
    }
    out.sort_by(|a, b| version::compare(&b.version, &a.version));
    out.truncate(MAX_VERSIONS);
    Ok(out)
}

pub(crate) fn platform_of(m: &Value) -> Option<String> {
    let p = &m["platform"];
    let (os, arch) = (p["os"].as_str()?, p["architecture"].as_str()?);
    // Build attestations are listed as platform "unknown/unknown".
    if os == "unknown" || arch == "unknown" {
        return None;
    }
    Some(match p["variant"].as_str() {
        Some(v) => format!("{os}/{arch}/{v}"),
        None => format!("{os}/{arch}"),
    })
}

/// What to ask the registry for a version, and the tag it goes by: a followed tag's version is
/// its digest, a pattern's is a tag.
pub(crate) fn reference_of(follow: &Follow, version: &str) -> Result<(String, String)> {
    Ok(match follow {
        Follow::Tag(t) => (
            version_digest(version)
                .ok_or_else(|| FeedError::Parse(format!("{version}: no digest in it")))?,
            t.clone(),
        ),
        Follow::Newest(_) if is_tag(version) => (version.to_string(), version.to_string()),
        Follow::Newest(_) => return Err(FeedError::Parse(format!("{version}: not a tag"))),
    })
}

/// What one version is: its digest, platforms and what the image says about itself. No layer is
/// downloaded.
pub async fn resolve(c: &FeedClient, id: &str, follow: &Follow, version: &str) -> Result<Resolved> {
    let repo = Repo::new(c, id)?;
    let (reference, tag) = reference_of(follow, version)?;
    let (digest, top) = repo.manifest(&reference).await?;
    let mut platforms: Vec<Platform> = top["manifests"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| {
            Some(Platform {
                platform: platform_of(m)?,
                digest: m["digest"].as_str().filter(|d| is_digest(d))?.to_string(),
            })
        })
        .take(50)
        .collect();
    // One platform's manifest leads to the words the image gives about itself.
    let pick = platforms
        .iter()
        .find(|p| p.platform == "linux/amd64")
        .or_else(|| platforms.iter().find(|p| p.platform.starts_with("linux/")))
        .or(platforms.first());
    let one = match pick {
        Some(p) => repo.manifest(&p.digest).await?.1,
        None => top.clone(),
    };
    let config = match one["config"]["digest"].as_str() {
        Some(d) => repo.json_blob(d).await?,
        None => Value::Null,
    };
    if let (true, Some(os), Some(arch)) = (
        platforms.is_empty(),
        config["os"].as_str(),
        config["architecture"].as_str(),
    ) {
        platforms.push(Platform {
            platform: format!("{os}/{arch}"),
            digest: digest.clone(),
        });
    }
    let label = |k: &str| {
        let k = format!("org.opencontainers.image.{k}");
        [
            &config["config"]["Labels"],
            &one["annotations"],
            &top["annotations"],
        ]
        .into_iter()
        .find_map(|m| m[&k].as_str())
        .map(|s| s.trim().chars().take(500).collect::<String>())
        .filter(|s| !s.is_empty())
    };
    let link = |k: &str| label(k).filter(|u| net::parse(u).is_some_and(|u| u.scheme() == "https"));
    Ok(Resolved {
        id: id.into(),
        version: version.into(),
        name: label("title"),
        publisher: label("vendor"),
        description: label("description"),
        project_url: link("url").or_else(|| link("source")),
        license: label("licenses"),
        image: Some(ImageDetails {
            address: repo.address(),
            tag,
            digest,
            platforms,
            version: label("version"),
            created: config["created"]
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|t| t.with_timezone(&Utc)),
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// An image by its full name. Registries share no search API, so it is found when its tags can be
/// read, and nothing is found otherwise.
pub async fn lookup(c: &FeedClient, name: &str) -> Result<Vec<FeedPackage>> {
    let name = name.trim().to_ascii_lowercase();
    if !is_repository(&name) {
        return Ok(vec![]);
    }
    let repo = Repo::new(c, &name)?;
    match repo
        .ask(false, &repo.url("tags/list?n=1"), "application/json")
        .await
    {
        Ok(_) => Ok(vec![FeedPackage {
            name: name.rsplit('/').next().unwrap_or(&name).to_string(),
            id: name,
            latest_version: None,
            publisher: None,
            description: Some(repo.address()),
        }]),
        // Registries answer 401 for a repository that doesn't exist.
        Err(
            FeedError::NotFound(_)
            | FeedError::Status {
                status: 401 | 403, ..
            },
        ) => Ok(vec![]),
        Err(e) => Err(e),
    }
}

/// The image `id` of a feed at `url`, written out in full; `None` when it isn't an image name.
pub fn address(url: &str, id: &str) -> Option<String> {
    let c = Location::of(url, id)?;
    Some(format!("{}/{}", registry_name(&c.host), c.repository))
}

/// Check a feed's options: `auth_url`, an https token server the credential may go to.
pub fn options(v: &Value) -> std::result::Result<(), String> {
    match &v["auth_url"] {
        Value::Null => Ok(()),
        Value::String(s) if net::parse(s).is_some_and(|u| u.scheme() == "https") => Ok(()),
        _ => Err("options.auth_url is the https address of the registry's token server".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_a_tag_or_a_pattern() {
        assert_eq!(Follow::parse(None), Ok(Follow::Tag("latest".into())));
        for tag in ["17", "latest", "linux", "8-jdk", "xenial"] {
            assert_eq!(Follow::parse(Some(tag)), Ok(Follow::Tag(tag.into())));
        }
        for bad in ["x", "v.x", "latest.x", "x.x", "a b", "a/b"] {
            assert!(Follow::parse(Some(bad)).is_err(), "{bad}");
        }
        for (pattern, tag, want) in [
            ("17.x", "17.2", Some(false)),
            ("17.x", "18.0", None),
            ("17.x", "17.2.1", None),
            ("17.x", "17", None),
            ("17.x", "17.2-alpine", None),
            ("17.x", "17.2-rc1", Some(true)),
            ("17.x", "117.2", None),
            ("17.x-alpine", "17.2-alpine", Some(false)),
            ("17.x-alpine", "17.2-alpine3", None),
            ("17.x-alpine", "17.2-rc1", None),
            ("v19.x.x", "v19.6.2", Some(false)),
            ("alpine-v19.x.x", "alpine-v19.6.2", Some(false)),
            ("19.6.x", "19.7.1", None),
        ] {
            let Ok(Follow::Newest(p)) = Follow::parse(Some(pattern)) else {
                panic!("{pattern} is a pattern");
            };
            assert_eq!(p.matches(tag), want, "{pattern} {tag}");
        }
    }

    #[test]
    fn suggests_what_to_follow_from_the_tag_in_use() {
        for (tag, want) in [
            ("17.1-alpine", "17.x-alpine"),
            ("17.1", "17.x"),
            ("v19.6.2", "v19.x.x"),
            ("alpine-v19.6.2", "alpine-v19.x.x"),
            ("17.2-alpine3.20", "17.x-alpine3.20"),
            ("17.2-rc1", "17.x"),
            ("latest", "latest"),
            ("17", "17"),
            ("8-jdk", "8-jdk"),
            ("20261203", "20261203"),
            ("sha-1a2b3c", "sha-1a2b3c"),
            ("1.2.3x", "1.2.3x"),
        ] {
            assert_eq!(Follow::suggest(tag), want, "{tag}");
            let Ok(f) = Follow::parse(Some(&Follow::suggest(tag))) else {
                panic!("{tag}");
            };
            if let (Follow::Newest(p), false) = (f, tag.contains("rc")) {
                assert_eq!(p.matches(tag), Some(false), "{tag} fits its own pattern");
            }
        }
    }

    #[test]
    fn digest_versions_keep_order_and_digest() {
        let d = |c: &str| format!("sha256:{}", c.repeat(64));
        let t = |s: &str| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc);
        let a = digest_version(t("2026-12-09T08:00:00Z"), &d("f"));
        let b = digest_version(t("2026-12-10T07:00:00Z"), &d("a"));
        assert!(version::compare(&b, &a).is_gt());
        assert_eq!(version_digest(&a), Some(d("f")));
        assert_eq!(version_digest("17.2"), None);
    }

    #[test]
    fn reads_the_sign_in_challenge() {
        assert_eq!(
            challenge(
                r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:a/b:pull,push""#
            ),
            Some((
                "https://auth.docker.io/token".into(),
                Some("registry.docker.io".into()),
                Some("repository:a/b:pull,push".into())
            ))
        );
        assert_eq!(challenge("Basic realm=\"x\""), None);
        assert_eq!(challenge("Bearer service=\"x\""), None);
    }

    fn client(url: &str, options: Value) -> FeedClient {
        let _ = rustls::crypto::ring::default_provider().install_default();
        FeedClient::new(
            crate::FeedKind::Oci,
            crate::FeedConfig {
                url: url.into(),
                options,
                ..Default::default()
            },
        )
    }

    #[test]
    fn the_credential_goes_only_to_known_token_servers() {
        let ok = |c: &FeedClient, realm: &str| {
            Repo::new(c, "a/b")
                .unwrap()
                .trusted_realm(&net::parse(realm).unwrap())
        };
        let hub = client("https://docker.io", Value::Null);
        assert!(ok(&hub, "https://auth.docker.io/token"));
        assert!(!ok(&hub, "https://auth.docker.io.evil.example/token"));
        assert!(!ok(&hub, "http://auth.docker.io/token"));
        let own = client("https://reg.example", Value::Null);
        assert!(ok(&own, "https://reg.example/token"));
        assert!(!ok(&own, "https://auth.docker.io/token"));
        let named = client(
            "https://reg.example",
            serde_json::json!({"auth_url": "https://sso.example/x"}),
        );
        assert!(ok(&named, "https://sso.example/token"));
        assert!(!ok(&named, "https://sso.example:8443/token"));
    }

    #[test]
    fn addresses_are_written_out_in_full() {
        for (url, id, want) in [
            ("https://docker.io", "nginx", "docker.io/library/nginx"),
            (
                "https://registry-1.docker.io/v2/",
                "gitlab/gitlab-runner",
                "docker.io/gitlab/gitlab-runner",
            ),
            ("https://ghcr.io/org", "app", "ghcr.io/org/app"),
            (
                "https://reg.example:5000",
                "v2x/app",
                "reg.example:5000/v2x/app",
            ),
        ] {
            let c = client(url, Value::Null);
            assert_eq!(Repo::new(&c, id).unwrap().address(), want);
        }
        assert!(Repo::new(&client("https://ghcr.io", Value::Null), "../x").is_err());
    }
}
