// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App feed clients for the staging role, and the rules that hold new upstream versions in
//! quarantine before they may reach devices (PLAN.md, "Upstream updates: quarantine, then
//! automatic or manual approval").
//!
//! Only `mdm-staging` calls feeds (AGENTS.md: nothing else talks to the internet). Everything
//! here is a library so the console's catalog import can search and fetch through the same
//! clients.
//!
//! - [`FeedClient`]: one configured feed of any [`FeedKind`]; `search`, `versions`, `resolve`.
//! - [`version::compare`]: ordering of upstream version strings.
//! - [`hold`]: quarantine, readiness and per-group target selection (pure, no I/O).
//! - [`choco`]: reads a Chocolatey `.nupkg` and turns its install script into one silent
//!   installer, by parsing the script (it is never run).
//! - [`fetch`]: size-capped downloads checked against the feed's checksum.
//! - [`helm`]: chart repositories, for `linux.helm_release@1`.
//! - [`oci`]: container registries, tracked but not installed.

pub mod about;
pub mod adb;
pub mod alpine;
pub mod apt;
pub mod archive;
pub mod authenticode;
pub mod boot_images;
pub mod cache;
pub mod catalog;
pub mod choco;
pub mod closure;
pub mod deps;
pub mod fdroid;
pub mod fetch;
pub mod freebsd;
pub mod helm;
pub mod hold;
pub mod jar;
pub mod lvfs;
pub mod matching;
pub mod modalias;
pub mod msucatalog;
pub mod net;
pub mod nuget_v2;
pub mod nuget_v3;
pub mod oci;
pub mod oci_archive;
pub mod presets;
pub mod progress;
pub mod releases;
pub mod resume;
pub mod rpm;
pub mod scan;
pub mod site_icons;
pub mod sqlite;
pub mod version;
pub mod winget;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum FeedError {
    #[error("feed request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("feed answered {status} for {url}")]
    Status { status: u16, url: String },
    #[error("unexpected feed response: {0}")]
    Parse(String),
    #[error("package not found on the feed: {0}")]
    NotFound(String),
    #[error("download larger than {0} bytes")]
    TooLarge(u64),
    #[error("refused: {0}")]
    Refused(String),
    #[error("checksum mismatch: expected {expected}, got {actual}")]
    Checksum { expected: String, actual: String },
    #[error("file: {0}")]
    Io(#[from] std::io::Error),
    /// The server answered 429 (or GitHub's 403 with no requests left) and asked for a longer
    /// wait than staging spends inside one request; the next check tries again.
    #[error("{url}: the server is limiting requests from this server; it asks to wait {retry_after} s (a GitHub token on a winget feed raises the limit)")]
    RateLimited { url: String, retry_after: u64 },
}

/// Longest wait for a rate limit inside one request, and how often to wait.
const RATE_WAIT_MAX: u64 = 20;
const RATE_RETRIES: u32 = 2;

/// How long a 429 (or GitHub's rate-limit 403) asks to wait, in seconds: `Retry-After`
/// (seconds), else `X-RateLimit-Reset` (Unix time), else 30. `None` when the answer isn't a
/// rate limit.
pub fn rate_limit_wait(status: u16, headers: &reqwest::header::HeaderMap, now: i64) -> Option<u64> {
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).map(str::trim);
    let limited = status == 429 || (status == 403 && h("x-ratelimit-remaining") == Some("0"));
    if !limited {
        return None;
    }
    if let Some(s) = h("retry-after").and_then(|v| v.parse::<u64>().ok()) {
        return Some(s);
    }
    if let Some(reset) = h("x-ratelimit-reset").and_then(|v| v.parse::<i64>().ok()) {
        return Some((reset - now).max(1) as u64);
    }
    Some(30)
}

/// Wait out a short rate limit (true: try again) or give up with [`FeedError::RateLimited`].
async fn rate_limited(url: &str, wait: u64, attempt: &mut u32) -> Result<()> {
    if wait > RATE_WAIT_MAX || *attempt >= RATE_RETRIES {
        return Err(FeedError::RateLimited {
            url: url.into(),
            retry_after: wait,
        });
    }
    *attempt += 1;
    tokio::time::sleep(std::time::Duration::from_secs(wait.max(1))).await;
    Ok(())
}

pub type Result<T> = std::result::Result<T, FeedError>;

/// Feed protocols. Stored as text; unknown values from a newer server map to `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    /// NuGet v2 OData: the Chocolatey community repository and Chocolatey feeds on Nexus,
    /// ProGet, Artifactory.
    NugetV2,
    /// NuGet v3 (`index.json`): Azure Artifacts, GitHub Packages, BaGet.
    NugetV3,
    /// The community `winget-pkgs` repository (or a fork) on GitHub.
    WingetGithub,
    /// A private winget REST source.
    WingetRest,
    /// An APT repository suite (Debian, Ubuntu and vendor repositories): `.deb` packages for
    /// Linux, read from its signed `Packages` index ([`apt`]).
    Apt,
    /// An F-Droid repository (f-droid.org or one made with fdroidserver): Android APKs, read
    /// from its signed index v2 ([`fdroid`]).
    Fdroid,
    /// An RPM repository (yum/dnf: Rocky, Alma, RHEL, Fedora, EPEL, vendor repositories):
    /// `.rpm` packages for Linux, read from its signed `repomd.xml` ([`rpm`]).
    Rpm,
    /// An Alpine (apk) repository: `.apk` packages for Linux, read from its signed
    /// `APKINDEX.tar.gz` (v2) or `packages.adb` (apk-tools v3) ([`alpine`]).
    Alpine,
    /// A FreeBSD pkg repository: `.pkg` packages for FreeBSD, read from its signed
    /// `packagesite.pkg` ([`freebsd`]).
    Freebsd,
    /// A Helm chart repository (`index.yaml`, or charts in a container registry): apps for
    /// Kubernetes ([`helm`]).
    Helm,
    /// A container registry (Docker Hub, ghcr.io, quay.io, GitLab, private ones): images
    /// ([`oci`]).
    Oci,
    #[serde(other)]
    Unknown,
}

impl FeedKind {
    pub fn parse(s: &str) -> FeedKind {
        serde_json::from_value(serde_json::Value::String(s.into())).unwrap_or(FeedKind::Unknown)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            FeedKind::NugetV2 => "nuget_v2",
            FeedKind::NugetV3 => "nuget_v3",
            FeedKind::WingetGithub => "winget_github",
            FeedKind::WingetRest => "winget_rest",
            FeedKind::Apt => "apt",
            FeedKind::Fdroid => "fdroid",
            FeedKind::Rpm => "rpm",
            FeedKind::Alpine => "alpine",
            FeedKind::Freebsd => "freebsd",
            FeedKind::Helm => "helm",
            FeedKind::Oci => "oci",
            FeedKind::Unknown => "unknown",
        }
    }
    /// Chocolatey-style packages (a `.nupkg` with an install script) rather than winget manifests.
    pub fn is_nuget(self) -> bool {
        matches!(self, FeedKind::NugetV2 | FeedKind::NugetV3)
    }
    /// Container images: versions are found and shown, but no setting installs them yet
    /// (docs/design/helm-and-container-updates.md, build step 1). They are never approved, and
    /// nothing but their description is downloaded.
    pub fn tracks_only(self) -> bool {
        self == FeedKind::Oci
    }
    /// The platform its packages install on.
    pub fn platform(self) -> &'static str {
        match self {
            FeedKind::Apt | FeedKind::Rpm | FeedKind::Alpine | FeedKind::Helm | FeedKind::Oci => {
                "linux"
            }
            FeedKind::Fdroid => "android",
            FeedKind::Freebsd => "freebsd",
            _ => "windows",
        }
    }
    /// Feeds whose whole package list staging reads as one signed index (apt, rpm, Alpine,
    /// FreeBSD, F-Droid), kept in `feed_packages` for the package browser, rather than searched on
    /// request.
    pub fn has_index(self) -> bool {
        matches!(
            self,
            FeedKind::Apt | FeedKind::Fdroid | FeedKind::Rpm | FeedKind::Alpine | FeedKind::Freebsd
        )
    }
    /// Feeds without a signed index whose whole catalog staging can still copy for offline
    /// search ([`catalog`]): NuGet v2 (Chocolatey) and the winget community repository.
    pub fn has_catalog(self) -> bool {
        matches!(self, FeedKind::NugetV2 | FeedKind::WingetGithub)
    }
}

/// How to reach one feed.
#[derive(Debug, Clone, Default)]
pub struct FeedConfig {
    pub kind: Option<FeedKind>,
    /// NuGet v2 base (`https://community.chocolatey.org/api/v2/`), NuGet v3 service index,
    /// GitHub repository (`https://github.com/microsoft/winget-pkgs`) or REST source base.
    pub url: String,
    /// API key or token. Sent as `X-NuGet-ApiKey` / basic password (NuGet), `Authorization:
    /// Bearer` (GitHub, winget REST).
    pub credential: Option<String>,
    /// Previous credential, tried on 401/403 while a change is in progress (PLAN.md, Key
    /// inventory and rotation).
    pub credential_prev: Option<String>,
    /// Kind-specific options, e.g. `{"api_url", "raw_url", "branch"}` for `winget_github`.
    pub options: serde_json::Value,
    /// Proxy and extra trusted roots for this feed's traffic.
    pub egress: net::Egress,
}

/// A package found by a search.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FeedPackage {
    pub id: String,
    pub name: String,
    pub latest_version: Option<String>,
    pub publisher: Option<String>,
    pub description: Option<String>,
}

/// One version as the feed lists it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpstreamVersion {
    pub version: String,
    /// When the feed says it was published (NuGet `Published`, winget manifest commit time).
    pub published_at: Option<DateTime<Utc>>,
    /// Listed (not unlisted or deleted) on the feed.
    pub listed: bool,
    /// Moderation verdict where the feed has one (Chocolatey community: `IsApproved`); `None`
    /// where the feed has no moderation.
    pub moderated_ok: Option<bool>,
    pub prerelease: bool,
    /// Where the `.nupkg` downloads from (NuGet feeds).
    pub download_url: Option<String>,
    /// Feed-reported package hash (`PackageHash`, base64) and its algorithm (NuGet v2).
    pub package_hash: Option<(String, String)>,
}

/// Desktop package format, as `desktop.applications@1` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Msi,
    Exe,
    /// A Debian package (apt feeds).
    Deb,
    /// An Android package (F-Droid feeds), for `android.applications@1`.
    Apk,
    /// An RPM package (rpm feeds).
    Rpm,
    /// An Alpine package (Alpine feeds), for `linux.apk_package@1`. Not `Apk`, which is
    /// Android's.
    Alpine,
    /// A FreeBSD package (FreeBSD feeds), for `freebsd.pkg_package@1`.
    Freebsd,
    /// A Helm chart (Helm feeds), for `linux.helm_release@1`.
    Chart,
    /// A zip file or single program without an installer, for `windows.archive_app@1`
    /// ([`InstallerPlan::archive`]).
    Archive,
    /// An MSIX or APPX package or bundle, for `windows.msix_app@1`. The plan's `product_code` is
    /// its package family name, its `display_name` who signed it, once the file was read.
    Msix,
    /// A container image as one archive ([`oci_archive`]), for `linux.container_update@1`.
    Image,
    /// A format a newer staging wrote that this one doesn't know (must-ignore): never installed,
    /// always reviewed.
    #[serde(other)]
    Unknown,
}

/// What an APK must be, from the index that names it (F-Droid).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkPlan {
    pub version_code: i64,
    /// SHA-256 of the signing certificate(s) the repository names, lower-case hex.
    pub signers: Vec<String>,
    pub min_sdk: Option<i64>,
}

/// A checksum the feed published for an installer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checksum {
    /// `sha256`, `sha512`, `blake2b` (512 bits, FreeBSD), `sha1` or `md5`.
    pub algorithm: String,
    pub hex: String,
}

impl Checksum {
    /// Strong enough to approve on its own (PLAN.md: MD5 and SHA-1 aren't).
    pub fn is_strong(&self) -> bool {
        matches!(self.algorithm.as_str(), "sha256" | "sha512" | "blake2b")
    }
}

/// The one installer a version converts to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InstallerPlan {
    pub format: Format,
    /// Download from the vendor (winget, Chocolatey `Install-ChocolateyPackage`)…
    pub url: Option<String>,
    /// …or a file inside the `.nupkg` (Chocolatey embedded installer), as its zip path.
    pub embedded: Option<String>,
    /// The downloaded file is a zip holding the installer at this path (winget `zip` with a
    /// nested installer); `checksum` is the zip's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nested: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive: Option<archive::ArchivePlan>,
    pub checksum: Option<Checksum>,
    pub architecture: Option<String>,
    pub scope: Option<String>,
    /// Installer technology as the source names it (`msi`, `wix`, `inno`, `nullsoft`, `burn`,
    /// `exe`), for the console and to notice a change between versions.
    pub installer_type: String,
    pub install_args: Vec<String>,
    pub msi_properties: Vec<String>,
    pub product_code: Option<String>,
    /// Name under Apps and features (EXE detection).
    pub display_name: Option<String>,
    /// `display_name` is only the start of that name (Chocolatey's `softwareName 'App*'`, or
    /// its package title): Windows lists the app with more after it ("Notepad++ (64-bit x64)").
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub display_name_prefix: bool,
    /// Version under Apps and features, when the source says (winget `AppsAndFeaturesEntries`).
    #[serde(default)]
    pub display_version: Option<String>,
    /// Android packages: version code and signer the downloaded APK must have.
    #[serde(default)]
    pub android: Option<ApkPlan>,
    /// Alpine packages: what the index says the downloaded `.apk` must be.
    #[serde(default)]
    pub alpine: Option<alpine::AlpinePlan>,
    /// FreeBSD packages: the ABI the package is for (`FreeBSD:14:amd64`, `FreeBSD:14:*`).
    #[serde(default)]
    pub abi: Option<String>,
}

/// What a version resolves to: metadata, the installer plan, and why it needs a person.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Resolved {
    pub id: String,
    pub version: String,
    pub name: Option<String>,
    pub publisher: Option<String>,
    pub description: Option<String>,
    pub installer: Option<InstallerPlan>,
    /// Reasons this version can't be approved automatically. Empty = convertible.
    pub review: Vec<String>,
    /// The Chocolatey install script, kept for the console's review and diff.
    pub script: Option<String>,
    /// Script steps left out of the conversion (shims, messages, checks for running programs):
    /// informational, shown to the admin.
    #[serde(default)]
    pub dropped: Vec<String>,
    /// Dependencies the package declares (`id` or `id@range`), shown to the admin.
    pub dependencies: Vec<String>,
    /// The package's icon (nuspec `iconUrl`, winget `Icons`), copied into the app catalog.
    #[serde(default)]
    pub icon_url: Option<String>,
    /// The app's home page (nuspec `projectUrl`, winget `PackageUrl`).
    #[serde(default)]
    pub project_url: Option<String>,
    /// F-Droid's anti-features of this version (Ads, Tracking, NonFreeNet…), shown to the admin.
    #[serde(default)]
    pub anti_features: Vec<String>,
    /// The app's licence, where the feed names one (F-Droid).
    #[serde(default)]
    pub license: Option<String>,
    /// apt and dnf: how working out what the package needs went, per distribution release. The
    /// packages themselves are in the setting (`mdm.package_sets`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_sets: Vec<PackageSetNote>,
    /// Who signed the EXE or MSI as downloaded (staging reads it from the file, before anything
    /// else touches it). None: not known, because an older staging converted it or it is another
    /// kind of package; that is not the same as unsigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<mdm_codesign::publisher::Publisher>,
    /// Container images: digest, platforms and what the image says about itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<oci::ImageDetails>,
    /// Helm charts: what the repository lists for this version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chart: Option<helm::Chart>,
}

/// What is to say about the set of packages an app needs on one distribution release.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PackageSetNote {
    pub release: String,
    /// Needs none of the feeds for this release has.
    #[serde(default)]
    pub missing: Vec<String>,
    /// Feeds that couldn't be read, packages that couldn't be kept, a set that is too large.
    #[serde(default)]
    pub problems: Vec<String>,
}

/// One configured feed, any kind.
pub struct FeedClient {
    pub cfg: FeedConfig,
    pub kind: FeedKind,
    /// Where the credential may go (`host:port`): the feed's own host (and the GitHub API host).
    cred_hosts: Vec<String>,
    /// The feed's host when it is a lab feed on the loopback address over plain HTTP.
    lab_host: Option<String>,
    authed: reqwest::Client,
    open: reqwest::Client,
    /// The apt index read last (apt feeds), shared by `search`, `versions` and `resolve_apt`.
    apt_index: std::sync::Mutex<Option<std::sync::Arc<apt::Index>>>,
    /// The F-Droid index read last (F-Droid feeds).
    fdroid_index: std::sync::Mutex<Option<std::sync::Arc<fdroid::Index>>>,
    /// The current credential was accepted by the feed at least once (so the previous one, kept
    /// during a change, can be retired).
    current_accepted: std::sync::atomic::AtomicBool,
    /// The rpm index read last (rpm feeds).
    rpm_index: std::sync::Mutex<Option<std::sync::Arc<rpm::Index>>>,
    /// The Alpine index read last (Alpine feeds).
    alpine_index: std::sync::Mutex<Option<std::sync::Arc<alpine::Index>>>,
    /// The FreeBSD catalogue read last (FreeBSD feeds).
    freebsd_index: std::sync::Mutex<Option<std::sync::Arc<freebsd::Index>>>,
    /// The chart index read last (Helm feeds).
    helm_index: std::sync::Mutex<Option<std::sync::Arc<helm::Index>>>,
}

impl FeedClient {
    pub fn new(kind: FeedKind, cfg: FeedConfig) -> FeedClient {
        let feed = net::parse(&cfg.url);
        let lab_host = feed
            .as_ref()
            .filter(|_| net::is_lab_url(&cfg.url))
            .and_then(|u| u.host_str().map(str::to_string));
        let mut cred_hosts: Vec<String> =
            feed.as_ref().and_then(net::authority).into_iter().collect();
        if kind == FeedKind::WingetGithub {
            let api = cfg.options["api_url"]
                .as_str()
                .unwrap_or("https://api.github.com");
            if let Some(h) = net::parse(api).as_ref().and_then(net::authority) {
                cred_hosts.push(h);
            }
        }
        FeedClient {
            authed: net::credentialed_client(lab_host.clone(), &cfg.egress),
            open: net::open_client(lab_host.clone(), &cfg.egress),
            cfg,
            kind,
            current_accepted: std::sync::atomic::AtomicBool::new(false),
            cred_hosts,
            lab_host,
            apt_index: std::sync::Mutex::new(None),
            fdroid_index: std::sync::Mutex::new(None),
            rpm_index: std::sync::Mutex::new(None),
            alpine_index: std::sync::Mutex::new(None),
            freebsd_index: std::sync::Mutex::new(None),
            helm_index: std::sync::Mutex::new(None),
        }
    }

    /// Start from a chart index read earlier.
    pub fn with_helm_index(self, index: Option<std::sync::Arc<helm::Index>>) -> FeedClient {
        *self.helm_index.lock().unwrap_or_else(|e| e.into_inner()) = index;
        self
    }

    /// The chart index held, whatever its age.
    pub fn held_helm_index(&self) -> Option<std::sync::Arc<helm::Index>> {
        self.helm_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The chart index: the one held when read less than `max_age` ago, else the repository's
    /// current one (parsed again only when the file changed).
    pub async fn helm_index(
        &self,
        max_age: chrono::Duration,
    ) -> Result<std::sync::Arc<helm::Index>> {
        let held = self.held_helm_index();
        if let Some(i) = &held {
            if Utc::now() - i.fetched_at < max_age {
                return Ok(i.clone());
            }
        }
        let fresh = std::sync::Arc::new(helm::fetch_index(self, held.as_deref()).await?);
        *self.helm_index.lock().unwrap_or_else(|e| e.into_inner()) = Some(fresh.clone());
        Ok(fresh)
    }

    /// Start from an Alpine index read earlier.
    pub fn with_alpine_index(self, index: Option<std::sync::Arc<alpine::Index>>) -> FeedClient {
        *self.alpine_index.lock().unwrap_or_else(|e| e.into_inner()) = index;
        self
    }

    /// The Alpine index: the one held when read less than `max_age` ago, else the repository's
    /// current one (parsed again only when the index file changed).
    pub async fn alpine_index(
        &self,
        max_age: chrono::Duration,
    ) -> Result<std::sync::Arc<alpine::Index>> {
        let held = self
            .alpine_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(i) = &held {
            if Utc::now() - i.fetched_at < max_age {
                return Ok(i.clone());
            }
        }
        let fresh = std::sync::Arc::new(alpine::fetch_index(self, held.as_deref()).await?);
        *self.alpine_index.lock().unwrap_or_else(|e| e.into_inner()) = Some(fresh.clone());
        Ok(fresh)
    }

    /// Resolve an Alpine version to its `.apk`.
    pub async fn resolve_alpine(&self, id: &str, version: &str) -> Result<Resolved> {
        let i = self.alpine_index(chrono::Duration::minutes(10)).await?;
        alpine::resolve(&i, id, version)
    }

    /// Start from a FreeBSD index read earlier.
    pub fn with_freebsd_index(self, index: Option<std::sync::Arc<freebsd::Index>>) -> FeedClient {
        *self.freebsd_index.lock().unwrap_or_else(|e| e.into_inner()) = index;
        self
    }

    /// The FreeBSD index: the one held when read less than `max_age` ago, else the repository's
    /// current one (parsed again only when the catalogue changed).
    pub async fn freebsd_index(
        &self,
        max_age: chrono::Duration,
    ) -> Result<std::sync::Arc<freebsd::Index>> {
        let held = self
            .freebsd_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(i) = &held {
            if Utc::now() - i.fetched_at < max_age {
                return Ok(i.clone());
            }
        }
        let fresh = std::sync::Arc::new(freebsd::fetch_index(self, held.as_deref()).await?);
        *self.freebsd_index.lock().unwrap_or_else(|e| e.into_inner()) = Some(fresh.clone());
        Ok(fresh)
    }

    /// Resolve a FreeBSD version to its `.pkg`.
    pub async fn resolve_freebsd(&self, id: &str, version: &str) -> Result<Resolved> {
        let i = self.freebsd_index(chrono::Duration::minutes(10)).await?;
        freebsd::resolve(&i, id, version)
    }

    /// Start from an apt index read earlier (staging keeps one per feed between rounds).
    pub fn with_apt_index(self, index: Option<std::sync::Arc<apt::Index>>) -> FeedClient {
        *self.apt_index.lock().unwrap_or_else(|e| e.into_inner()) = index;
        self
    }

    /// The apt index: the one held when it was read less than `max_age` ago, else the
    /// repository's current one (read again only when its signed `Release` changed).
    pub async fn apt_index(&self, max_age: chrono::Duration) -> Result<std::sync::Arc<apt::Index>> {
        let held = self
            .apt_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(i) = &held {
            if Utc::now() - i.fetched_at < max_age {
                return Ok(i.clone());
            }
        }
        let fresh = std::sync::Arc::new(apt::fetch_index(self, held.as_deref()).await?);
        *self.apt_index.lock().unwrap_or_else(|e| e.into_inner()) = Some(fresh.clone());
        Ok(fresh)
    }

    /// Start from an rpm index read earlier.
    pub fn with_rpm_index(self, index: Option<std::sync::Arc<rpm::Index>>) -> FeedClient {
        *self.rpm_index.lock().unwrap_or_else(|e| e.into_inner()) = index;
        self
    }

    /// The rpm index: the one held when read less than `max_age` ago, else the repository's
    /// current one (read again only when its signed `repomd.xml` changed).
    pub async fn rpm_index(&self, max_age: chrono::Duration) -> Result<std::sync::Arc<rpm::Index>> {
        let held = self
            .rpm_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(i) = &held {
            if Utc::now() - i.fetched_at < max_age {
                return Ok(i.clone());
            }
        }
        let fresh = std::sync::Arc::new(rpm::fetch_index(self, held.as_deref()).await?);
        *self.rpm_index.lock().unwrap_or_else(|e| e.into_inner()) = Some(fresh.clone());
        Ok(fresh)
    }

    /// Resolve an rpm version to its `.rpm`.
    pub async fn resolve_rpm(&self, id: &str, version: &str) -> Result<Resolved> {
        let i = self.rpm_index(chrono::Duration::minutes(10)).await?;
        rpm::resolve(&self.cfg.url, &i, id, version)
    }

    /// For an rpm feed with `package_signatures`: check a downloaded `.rpm`'s own signature
    /// ([`rpm::verify_package`]). `Some(reason)` when it fails, `None` when it passes or the
    /// feed doesn't ask for it.
    pub async fn check_rpm_package(&self, path: &std::path::Path) -> Result<Option<String>> {
        let o = rpm::options(&self.cfg.options).map_err(FeedError::Refused)?;
        if self.kind != FeedKind::Rpm || !o.package_signatures {
            return Ok(None);
        }
        let keys = apt::keys(&o.signed_by).map_err(FeedError::Refused)?;
        let path = path.to_path_buf();
        let r = tokio::task::spawn_blocking(move || rpm::verify_package(&path, &keys))
            .await
            .map_err(|e| FeedError::Parse(e.to_string()))?;
        Ok(r.err()
            .map(|e| format!("package signature check failed: {e}")))
    }

    /// Start from an F-Droid index read earlier.
    pub fn with_fdroid_index(self, index: Option<std::sync::Arc<fdroid::Index>>) -> FeedClient {
        *self.fdroid_index.lock().unwrap_or_else(|e| e.into_inner()) = index;
        self
    }

    /// The F-Droid index: the one held when read less than `max_age` ago, else the
    /// repository's current one (read again only when its signed entry names another index).
    pub async fn fdroid_index(
        &self,
        max_age: chrono::Duration,
    ) -> Result<std::sync::Arc<fdroid::Index>> {
        let held = self
            .fdroid_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(i) = &held {
            if Utc::now() - i.fetched_at < max_age {
                return Ok(i.clone());
            }
        }
        let fresh = std::sync::Arc::new(fdroid::fetch_index(self, held.as_deref()).await?);
        *self.fdroid_index.lock().unwrap_or_else(|e| e.into_inner()) = Some(fresh.clone());
        Ok(fresh)
    }

    /// Resolve an F-Droid version to its APK for the ABI preference.
    pub async fn resolve_fdroid(
        &self,
        id: &str,
        version: &str,
        abis: &[String],
    ) -> Result<Resolved> {
        let i = self.fdroid_index(chrono::Duration::minutes(10)).await?;
        fdroid::resolve(&self.cfg.url, &i, id, version, abis)
    }

    /// Resolve an apt version to its `.deb`.
    pub async fn resolve_apt(&self, id: &str, version: &str) -> Result<Resolved> {
        let i = self.apt_index(chrono::Duration::minutes(10)).await?;
        apt::resolve(&self.cfg.url, &i, id, version)
    }

    /// Whether `url` goes to a configured host (credential allowed) rather than a feed-supplied one.
    /// Whether the feed accepted the current credential in a request of this client.
    pub fn current_credential_accepted(&self) -> bool {
        self.current_accepted
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn is_configured_host(&self, url: &str) -> bool {
        net::parse(url)
            .as_ref()
            .and_then(net::authority)
            .is_some_and(|h| self.cred_hosts.contains(&h))
    }

    /// The lab feed's loopback host, when this is one.
    pub fn lab_host(&self) -> Option<&str> {
        self.lab_host.as_deref()
    }

    /// Search the feed (console import).
    pub async fn search(&self, query: &str, limit: usize) -> Result<Vec<FeedPackage>> {
        self.search_page(query, 0, limit).await
    }

    /// One page of a search, or of the whole catalog when `query` is empty (the console's
    /// package browser). Feeds that can't page (winget) answer only the first page.
    pub async fn search_page(
        &self,
        query: &str,
        skip: usize,
        limit: usize,
    ) -> Result<Vec<FeedPackage>> {
        match self.kind {
            FeedKind::NugetV2 => nuget_v2::search(self, query, skip, limit).await,
            FeedKind::NugetV3 => nuget_v3::search(self, query, skip, limit).await,
            FeedKind::WingetGithub if skip == 0 => winget::github_search(self, query, limit).await,
            FeedKind::WingetRest if skip == 0 => winget::rest_search(self, query, limit).await,
            FeedKind::WingetGithub | FeedKind::WingetRest => Ok(vec![]),
            FeedKind::Apt => {
                let i = self.apt_index(chrono::Duration::minutes(10)).await?;
                Ok(apt::search(&i, query, skip, limit))
            }
            FeedKind::Fdroid => {
                let i = self.fdroid_index(chrono::Duration::minutes(10)).await?;
                Ok(fdroid::search(&i, query, skip, limit))
            }
            FeedKind::Rpm => {
                let i = self.rpm_index(chrono::Duration::minutes(10)).await?;
                Ok(rpm::search(&i, query, skip, limit))
            }
            FeedKind::Alpine => {
                let i = self.alpine_index(chrono::Duration::minutes(10)).await?;
                Ok(alpine::search(&i, query, skip, limit))
            }
            FeedKind::Freebsd => {
                let i = self.freebsd_index(chrono::Duration::minutes(10)).await?;
                Ok(freebsd::search(&i, query, skip, limit))
            }
            FeedKind::Helm => helm::search(self, query, skip, limit).await,
            FeedKind::Oci if skip == 0 => oci::lookup(self, query).await,
            FeedKind::Oci => Ok(vec![]),
            FeedKind::Unknown => Err(FeedError::Parse("unknown feed kind".into())),
        }
    }

    /// The versions of a tracked app: [`Self::versions`], and for an image those of what it
    /// follows (`prefs.follow`). `known` holds the versions recorded earlier.
    pub async fn tracked_versions(
        &self,
        id: &str,
        prefs: &serde_json::Value,
        known: &[String],
        now: DateTime<Utc>,
    ) -> Result<Vec<UpstreamVersion>> {
        if self.kind != FeedKind::Oci {
            return self.versions(id).await;
        }
        let follow = oci::Follow::of(prefs).map_err(FeedError::Refused)?;
        oci::versions(self, id, &follow, known, now).await
    }

    /// What one version of a chart or image is ([`FeedKind::tracks_only`]); nothing but its
    /// description is downloaded.
    pub async fn describe(
        &self,
        id: &str,
        prefs: &serde_json::Value,
        version: &str,
    ) -> Result<Resolved> {
        match self.kind {
            FeedKind::Helm => helm::resolve(self, id, version).await,
            FeedKind::Oci => {
                let follow = oci::Follow::of(prefs).map_err(FeedError::Refused)?;
                oci::resolve(self, id, &follow, version).await
            }
            _ => Err(FeedError::Parse("not a chart or an image".into())),
        }
    }

    /// Every version the feed lists for a package, newest first.
    pub async fn versions(&self, id: &str) -> Result<Vec<UpstreamVersion>> {
        let mut v = match self.kind {
            FeedKind::NugetV2 => nuget_v2::versions(self, id).await?,
            FeedKind::NugetV3 => nuget_v3::versions(self, id).await?,
            FeedKind::WingetGithub => winget::github_versions(self, id).await?,
            FeedKind::WingetRest => winget::rest_versions(self, id).await?,
            FeedKind::Apt => {
                let i = self.apt_index(chrono::Duration::minutes(10)).await?;
                apt::versions(&i, id)
            }
            FeedKind::Fdroid => {
                let i = self.fdroid_index(chrono::Duration::minutes(10)).await?;
                fdroid::versions(&i, id)
            }
            FeedKind::Rpm => {
                let i = self.rpm_index(chrono::Duration::minutes(10)).await?;
                // Already newest first by epoch, version and release.
                return Ok(rpm::versions(&i, id));
            }
            FeedKind::Alpine => {
                let i = self.alpine_index(chrono::Duration::minutes(10)).await?;
                // Newest first by apk's own version order.
                return Ok(alpine::versions(&i, id));
            }
            FeedKind::Freebsd => {
                let i = self.freebsd_index(chrono::Duration::minutes(10)).await?;
                // Newest first by pkg's own version order.
                return Ok(freebsd::versions(&i, id));
            }
            FeedKind::Helm => helm::versions(self, id).await?,
            FeedKind::Oci => {
                let latest = oci::Follow::Tag("latest".into());
                oci::versions(self, id, &latest, &[], Utc::now()).await?
            }
            FeedKind::Unknown => return Err(FeedError::Parse("unknown feed kind".into())),
        };
        v.sort_by(|a, b| version::compare(&b.version, &a.version));
        Ok(v)
    }

    /// The publish time for one version, where it costs an extra request (winget on GitHub:
    /// the newest commit touching the version's folder). Others return what `versions` gave.
    pub async fn published_at(&self, id: &str, version: &str) -> Result<Option<DateTime<Utc>>> {
        match self.kind {
            FeedKind::WingetGithub => winget::github_published_at(self, id, version).await,
            _ => Ok(None),
        }
    }

    /// Resolve a winget version to its installer plan. NuGet feeds resolve from the downloaded
    /// `.nupkg` with [`choco::convert`] instead.
    pub async fn resolve_winget(
        &self,
        id: &str,
        version: &str,
        prefs: &winget::Prefs,
    ) -> Result<Resolved> {
        match self.kind {
            FeedKind::WingetGithub => winget::github_resolve(self, id, version, prefs).await,
            FeedKind::WingetRest => winget::rest_resolve(self, id, version, prefs).await,
            _ => Err(FeedError::Parse("not a winget feed".into())),
        }
    }

    /// GET under the network rules ([`net`]): a configured host gets the credential (retried once
    /// with the previous one on 401/403) and same-host redirects only; anything else goes
    /// without it, to public addresses only.
    pub(crate) async fn get(&self, url: &str, accept: &str) -> Result<reqwest::Response> {
        self.get_if(url, accept, &[]).await
    }

    /// [`Self::get`] for an index file, through the on-disk cache when `MDM_FEED_CACHE_DIR` is
    /// set ([`cache`]): asks with the stored validators and answers `304 Not Modified` with the
    /// stored body. The caller checks the body (signatures, digests) as for a fresh one.
    pub(crate) async fn get_cached(&self, url: &str, accept: &str) -> Result<reqwest::Response> {
        let Some(dir) = cache::dir() else {
            return self.get(url, accept).await;
        };
        let held = cache::load(&dir, url);
        let cond = held
            .as_ref()
            .map(|(m, _)| cache::conditional(m))
            .unwrap_or_default();
        let resp = self.get_if(url, accept, &cond).await?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some((_, body)) = held {
                return Ok(cache::response(body));
            }
        }
        let header = |n: reqwest::header::HeaderName| {
            resp.headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(String::from)
        };
        let meta = cache::Meta {
            url: url.to_string(),
            etag: header(reqwest::header::ETAG),
            last_modified: header(reqwest::header::LAST_MODIFIED),
        };
        if meta.etag.is_none() && meta.last_modified.is_none() {
            return Ok(resp);
        }
        let body = read_capped(resp, cache::MAX_CACHED).await?;
        // A cache that can't be written only costs the next download.
        let _ = cache::store(&dir, &meta, &body);
        Ok(cache::response(body))
    }

    /// [`Self::get`] with extra request headers (the cache's validators); `304 Not Modified` is
    /// an answer only when they were sent.
    async fn get_if(
        &self,
        url: &str,
        accept: &str,
        cond: &[(reqwest::header::HeaderName, String)],
    ) -> Result<reqwest::Response> {
        let parsed = net::parse(url)
            .ok_or_else(|| FeedError::Refused(format!("not a usable URL: {url}")))?;
        let configured = self.is_configured_host(url);
        if !configured {
            return self.get_open(parsed, accept, cond).await;
        }
        let ok = if configured {
            net::allowed(&parsed, self.lab_host())
        } else {
            net::allowed_open(&parsed, self.lab_host())
        };
        if !ok {
            return Err(FeedError::Refused(format!(
                "{url}: only https:// to public hosts"
            )));
        }
        let mut tried_prev = false;
        let mut cred = if configured {
            self.cfg.credential.clone()
        } else {
            None
        };
        let mut waited = 0;
        loop {
            let client = if configured { &self.authed } else { &self.open };
            let mut req = client.get(parsed.clone()).header("Accept", accept);
            for (n, v) in cond {
                req = req.header(n, v);
            }
            if let Some(c) = &cred {
                req = self.authorize(req, c);
            }
            let resp = send_get(req).await?;
            let st = resp.status().as_u16();
            if st == 304 && !cond.is_empty() {
                return Ok(resp);
            }
            if let Some(wait) = rate_limit_wait(st, resp.headers(), Utc::now().timestamp()) {
                rate_limited(url, wait, &mut waited).await?;
                continue;
            }
            if (st == 401 || st == 403)
                && configured
                && !tried_prev
                && self.cfg.credential_prev.is_some()
            {
                tried_prev = true;
                cred = self.cfg.credential_prev.clone();
                continue;
            }
            // A configured host redirecting elsewhere (a package CDN): follow it as a
            // feed-supplied link, without the credential and under the public-address rules.
            if configured && resp.status().is_redirection() {
                let next = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|l| l.to_str().ok())
                    .and_then(|l| parsed.join(l).ok())
                    .filter(|n| !self.is_configured_host(n.as_str()));
                if let Some(next) = next {
                    return self.get_open(next, accept, cond).await;
                }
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
            if configured && !tried_prev && cred.is_some() {
                self.current_accepted
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
            return Ok(resp);
        }
    }

    /// GET a feed-supplied link: never with the credential, HTTPS only, public addresses only,
    /// checked again on every redirect hop (followed here, at most 10).
    async fn get_open(
        &self,
        mut url: reqwest::Url,
        accept: &str,
        cond: &[(reqwest::header::HeaderName, String)],
    ) -> Result<reqwest::Response> {
        let lab = self.lab_host.is_some();
        let mut waited = 0;
        let mut hops = 0;
        while hops <= 10 {
            if !net::allowed_open(&url, self.lab_host()) {
                return Err(FeedError::Refused(format!(
                    "{url}: only https:// to public hosts"
                )));
            }
            net::check_public_target(&url, lab)
                .await
                .map_err(FeedError::Refused)?;
            let mut req = self.open.get(url.clone()).header("Accept", accept);
            for (n, v) in cond {
                req = req.header(n, v);
            }
            let resp = send_get(req).await?;
            if resp.status() == reqwest::StatusCode::NOT_MODIFIED && !cond.is_empty() {
                return Ok(resp);
            }
            if let Some(wait) = rate_limit_wait(
                resp.status().as_u16(),
                resp.headers(),
                Utc::now().timestamp(),
            ) {
                rate_limited(url.as_str(), wait, &mut waited).await?;
                continue;
            }
            hops += 1;
            if resp.status().is_redirection() {
                let next = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|l| l.to_str().ok())
                    .and_then(|l| url.join(l).ok())
                    .ok_or_else(|| {
                        FeedError::Parse(format!("{url}: redirect without a location"))
                    })?;
                url = next;
                continue;
            }
            let st = resp.status().as_u16();
            if st == 404 {
                return Err(FeedError::NotFound(url.to_string()));
            }
            if !(200..300).contains(&st) {
                return Err(FeedError::Status {
                    status: st,
                    url: url.to_string(),
                });
            }
            return Ok(resp);
        }
        Err(FeedError::Refused(format!("{url}: too many redirects")))
    }

    /// POST JSON to the feed's own host (winget REST search).
    pub(crate) async fn post_json(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let parsed = net::parse(url)
            .ok_or_else(|| FeedError::Refused(format!("not a usable URL: {url}")))?;
        if !self.is_configured_host(url) || !net::allowed(&parsed, self.lab_host()) {
            return Err(FeedError::Refused(format!("{url}: not the feed's host")));
        }
        let mut req = self.authed.post(parsed).json(body);
        if let Some(c) = &self.cfg.credential {
            req = self.authorize(req, c);
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(FeedError::Status {
                status: resp.status().as_u16(),
                url: url.into(),
            });
        }
        let bytes = read_capped(resp, net::MAX_METADATA).await?;
        serde_json::from_slice(&bytes).map_err(|e| FeedError::Parse(format!("{url}: {e}")))
    }

    /// POST a form to the feed's own host and read the answer as text (the Microsoft Update
    /// Catalog's download dialog). No credential is sent.
    pub(crate) async fn post_form_text(&self, url: &str, form: &[(&str, &str)]) -> Result<String> {
        let parsed = net::parse(url)
            .ok_or_else(|| FeedError::Refused(format!("not a usable URL: {url}")))?;
        if !self.is_configured_host(url) || !net::allowed(&parsed, self.lab_host()) {
            return Err(FeedError::Refused(format!("{url}: not the feed's host")));
        }
        let resp = self.authed.post(parsed).form(form).send().await?;
        if !resp.status().is_success() {
            return Err(FeedError::Status {
                status: resp.status().as_u16(),
                url: url.into(),
            });
        }
        let bytes = read_capped(resp, net::MAX_METADATA).await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub(crate) async fn get_text(&self, url: &str, accept: &str) -> Result<String> {
        let bytes = read_capped(self.get(url, accept).await?, net::MAX_METADATA).await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub(crate) async fn get_json(&self, url: &str) -> Result<serde_json::Value> {
        let t = self.get_text(url, "application/json").await?;
        serde_json::from_str(&t).map_err(|e| FeedError::Parse(format!("{url}: {e}")))
    }

    fn authorize(&self, req: reqwest::RequestBuilder, cred: &str) -> reqwest::RequestBuilder {
        match self.kind {
            // NuGet servers take the API key header for reads (Nexus, ProGet) or basic auth
            // with the key as password (Azure Artifacts, GitHub Packages); send both.
            FeedKind::NugetV2 | FeedKind::NugetV3 => req
                .header("X-NuGet-ApiKey", cred)
                .basic_auth("mydm", Some(cred)),
            _ => req.bearer_auth(cred),
        }
    }
}

/// Read a response body, at most `max` bytes.
pub(crate) async fn read_capped(mut resp: reqwest::Response, max: u64) -> Result<Vec<u8>> {
    if resp.content_length().is_some_and(|l| l > max) {
        return Err(FeedError::TooLarge(max));
    }
    progress::started(resp.content_length());
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len() as u64 + chunk.len() as u64 > max {
            return Err(FeedError::TooLarge(max));
        }
        progress::read(chunk.len());
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// MSI properties a feed must not set on its own: they apply transforms or patches, change the
/// action, or point the installer at files elsewhere. A version that sets one needs review.
pub fn risky_msi_property(prop: &str) -> bool {
    let (name, value) = prop.split_once('=').unwrap_or((prop, ""));
    const RISKY: &[&str] = &[
        "TRANSFORMS",
        "PATCH",
        "MSIPATCHREMOVE",
        "MSINEWINSTANCE",
        "ACTION",
        "ADDSOURCE",
        "ADVERTISE",
        "COMPANYNAME",
        "SOURCELIST",
        "MSIINSTANCEGUID",
    ];
    let v = value.to_ascii_lowercase();
    RISKY.contains(&name.trim().to_ascii_uppercase().as_str())
        || v.contains("\\\\")
        || v.contains("://")
}

pub(crate) fn join(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// Percent-encode one URL path or query component.
pub(crate) fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
/// Send a GET, once more when it failed before any answer came: a server that closed an idle
/// kept-alive connection (Apache after a long index download, dl.fedoraproject.org) makes the
/// first request on the reused connection fail with "connection closed before message
/// completed". A GET changes nothing, so repeating it is safe.
async fn send_get(req: reqwest::RequestBuilder) -> reqwest::Result<reqwest::Response> {
    let again = req.try_clone();
    match req.send().await {
        Err(e) if e.is_request() && !e.is_timeout() => match again {
            Some(again) => again.send().await,
            None => Err(e),
        },
        r => r,
    }
}
