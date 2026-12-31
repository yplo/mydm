// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Agent and server updates (PLAN.md, "Agent and server updates from the console").
//!
//! Two parts that devices never see:
//!
//! - **The agent index** (`agent_index@1`): what the MyDM project publishes for each release:
//!   every agent package (flavour `<msi|deb|rpm|suse|static>-<arch>`, SHA-256, size, where to
//!   download it, OS limits) and the server container image (reference and digest). The index
//!   travels as `agent-index.json` plus a detached Ed25519 signature `agent-index.json.sig`
//!   (`{"kid", "sig"}`, the signature over the exact bytes of the JSON file). The server checks it
//!   with the publisher keys pinned in the setting `agent_source.keys` (`kid:public key`, several
//!   at once so the publisher key can roll; AGENTS.md rule 2). It only decides **what staging may
//!   download**: a package is stored only when its SHA-256 and size match the verified index.
//!   A second detached signature over the same bytes, made with an ML-DSA-65 key of its own,
//!   travels in `agent-index.json.pq.sig` ([`PqIndexSignature`]). A server requires it once the
//!   setting `agent_source.pq_keys` (or the image) pins such a key; until then it isn't looked at.
//!   It is a file and a setting apart because servers up to 26.12.24 read at most 4096 bytes of
//!   `.sig` and refuse every index when a key in `agent_source.keys` isn't Ed25519.
//!   Devices still trust nothing but the tenant's own `agent_release@1`, signed offline with the
//!   tenant's release key (docs/contracts/v1.md §14).
//! - **The rollout rule** ([`offered`]): which signed releases the server lists for a device in
//!   `GET /device/v1/agent-release`. Automatic rollout waits `delay_hours` after the release was
//!   stored, then reaches a growing share of devices over `spread_days` (each device has a fixed
//!   bucket 0..100 from its ID, so the same devices go first every time); manual and paused modes
//!   offer only what an admin asked for with **Update now**; a halted release is offered to no one.

use crate::release::{is_newer, parse_version, OsRequirement};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const INDEX_FORMAT: &str = "agent_index@1";
/// Largest index accepted (it lists packages, not their contents).
pub const INDEX_MAX_BYTES: usize = 1024 * 1024;

/// The publisher's index of agent packages and server images.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentIndex {
    pub format: String,
    /// Increases with every published index; staging refuses an index older than the one it
    /// holds (no rollback to an older list).
    pub serial: u64,
    pub published_at: DateTime<Utc>,
    /// Staging stops trusting the index after this (a frozen mirror can't hide new releases
    /// forever); it keeps the packages it already stored.
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub agents: Vec<IndexRelease>,
    #[serde(default)]
    pub server: Vec<ServerImage>,
}

/// One agent version in the index.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IndexRelease {
    pub version: String,
    #[serde(default)]
    pub published_at: Option<DateTime<Utc>>,
    pub packages: Vec<IndexPackage>,
    /// Files of the release that servers don't fetch by themselves (the Android APK, the tray on
    /// its own). Apart from `packages`, because servers up to 26.12.16 refuse a whole index with
    /// a package key they don't know there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_downloads: Vec<IndexPackage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexPackage {
    pub flavour: String,
    pub sha256: String,
    pub size: u64,
    /// Absolute `https://` URL, or a path relative to the index's own URL.
    pub url: String,
    /// Limits carried into the signed `agent_release@1`, where devices enforce them. Not the same
    /// as `supports`: a device whose OS isn't listed here never updates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os: Vec<OsRequirement>,
    /// `windows`, `linux`, `freebsd` or `android`. Absent in indexes up to 26.12.16, like the
    /// next three.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// `x86_64`, `aarch64`, `i686`, or `any` for a package without native code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Which systems the package is made for, oldest and newest release. For people choosing a
    /// package: nothing enforces it, so a distribution that isn't listed is not refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supports: Vec<SupportedOs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One operating system a package supports. No `min_version` or `max_version`: no known limit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportedOs {
    /// As in [`OsRequirement`]: `windows`, `freebsd`, `android`, or the os-release `ID`.
    pub id: String,
    /// Its name for people, e.g. `Windows Server`.
    pub name: String,
    /// Inclusive, in the form [`OsRequirement`] uses: the Windows build number, the os-release
    /// `VERSION_ID`, the FreeBSD or Android release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    /// What people call that version, where it differs (`1809` for Windows build 17763).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_name: Option<String>,
}

/// Every agent file a release has, from `schema/agents/variants.json`: its name, package key and
/// supported systems. The packaging scripts write the names, `keytool index-make` reads them.
#[derive(Debug, Clone, Deserialize)]
pub struct Variant {
    /// Package key with `{arch}`, e.g. `msi-win7_{arch}`.
    pub flavour: String,
    /// File name with `{version}` and `{arch}`.
    pub file: String,
    pub platform: String,
    pub arches: Vec<String>,
    pub supports: Vec<SupportedOs>,
    #[serde(default)]
    pub note: Option<String>,
    /// Goes into [`IndexRelease::other_downloads`].
    #[serde(default)]
    pub download_only: bool,
}

/// One file of a release: a [`Variant`] for one architecture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantFile {
    pub file: String,
    pub flavour: String,
    pub platform: String,
    pub arch: String,
    pub supports: Vec<SupportedOs>,
    pub note: Option<String>,
    pub download_only: bool,
}

/// The files a release `version` consists of.
pub fn variant_files(version: &str) -> Vec<VariantFile> {
    #[derive(Deserialize)]
    struct File {
        variants: Vec<Variant>,
    }
    let f: File = serde_json::from_str(include_str!("../../../../schema/agents/variants.json"))
        .expect("schema/agents/variants.json is checked by a test");
    f.variants
        .iter()
        .flat_map(|v| {
            v.arches.iter().map(move |arch| VariantFile {
                file: v.file.replace("{version}", version).replace("{arch}", arch),
                flavour: v.flavour.replace("{arch}", arch),
                platform: v.platform.clone(),
                arch: arch.clone(),
                supports: v.supports.clone(),
                note: v.note.clone(),
                download_only: v.download_only,
            })
        })
        .collect()
}

/// One server release: the container image to run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerImage {
    pub version: String,
    /// Repository without tag, e.g. `ghcr.io/yplo/mydm`.
    pub image: String,
    /// `sha256:<64 hex>`: the host updater pulls by digest, never by tag.
    pub digest: String,
    /// Oldest running version that may update to this one directly (its migrations assume at
    /// least this schema). Older servers update through the versions in between.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// `agent-index.json.sig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexSignature {
    pub kid: String,
    /// base64url Ed25519 signature over the exact bytes of `agent-index.json`.
    pub sig: String,
}

/// What is added to the index's address (or file name) for its ML-DSA-65 signature.
pub const PQ_SIGNATURE_SUFFIX: &str = ".pq.sig";
/// Its file name beside `agent-index.json`.
pub const PQ_SIGNATURE_FILE: &str = "agent-index.json.pq.sig";
/// Largest such file read (the signature is 4412 characters).
pub const PQ_SIGNATURE_MAX_BYTES: u64 = 16 * 1024;

/// `agent-index.json.pq.sig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqIndexSignature {
    /// `ml-dsa-65` ([`crate::pq::ALG`]).
    pub alg: String,
    pub kid: String,
    /// base64url ML-DSA-65 signature (empty context) over the exact bytes of `agent-index.json`.
    pub sig: String,
}

/// The publisher keys a server pins.
#[derive(Debug, Clone, Default)]
pub struct IndexKeys {
    /// Setting `agent_source.keys`.
    pub ed25519: Vec<(String, VerifyingKey)>,
    /// Setting `agent_source.pq_keys`: ML-DSA-65 public keys. Any entry makes the second
    /// signature mandatory.
    pub ml_dsa: Vec<(String, Vec<u8>)>,
}

impl IndexKeys {
    /// Parse both lists; the error names the setting.
    pub fn parse(keys: &str, pq_keys: &str) -> Result<Self, String> {
        Ok(IndexKeys {
            ed25519: parse_publisher_keys(keys).map_err(|e| format!("agent_source.keys: {e}"))?,
            ml_dsa: parse_publisher_pq_keys(pq_keys)
                .map_err(|e| format!("agent_source.pq_keys: {e}"))?,
        })
    }

    /// Whether an index needs its ML-DSA-65 signature too.
    pub fn needs_ml_dsa(&self) -> bool {
        !self.ml_dsa.is_empty()
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IndexError {
    #[error("no publisher key is pinned (setting agent_source.keys)")]
    NoKeys,
    #[error("publisher key {0} is not pinned in agent_source.keys")]
    UnknownKid(String),
    #[error("bad signature")]
    Signature,
    #[error("the ML-DSA signature agent-index.json.pq.sig is missing, and agent_source.pq_keys (or the image) pins a key for it")]
    MissingPqSignature,
    #[error("publisher key {0} is not pinned in agent_source.pq_keys")]
    UnknownPqKid(String),
    #[error("bad ML-DSA signature")]
    PqSignature,
    #[error("index: {0}")]
    Invalid(String),
    #[error("index expired at {0}")]
    Expired(DateTime<Utc>),
    #[error("index serial {got} is older than the one held ({held})")]
    Rollback { got: u64, held: u64 },
    #[error("the key manifest lists no publisher key that signed this index")]
    NotTrusted,
    #[error(
        "agent releases need an ML-DSA-65 signature of the tenant here, which an automatic release has not"
    )]
    DualSigning,
}

/// The `kid:key` entries of a pinned list, separated by commas or whitespace.
fn key_entries(s: &str) -> Result<Vec<(&str, &str)>, String> {
    let mut out = Vec::new();
    for part in s
        .split([',', ' ', '\n', '\t'])
        .filter(|p| !p.trim().is_empty())
    {
        let (kid, key) = part
            .trim()
            .split_once(':')
            .ok_or_else(|| format!("{part:?}: expected kid:public-key"))?;
        let kid = kid.trim();
        if kid.is_empty() || kid.len() > 64 {
            return Err(format!("{part:?}: bad kid"));
        }
        out.push((kid, key.trim()));
    }
    Ok(out)
}

/// Parse the setting `agent_source.keys`: `kid:<base64url 32 bytes>` separated by commas or
/// whitespace. Bad entries are errors, so a typo can't silently pin nothing.
pub fn parse_publisher_keys(s: &str) -> Result<Vec<(String, VerifyingKey)>, String> {
    key_entries(s)?
        .into_iter()
        .map(|(kid, key)| {
            let vk = crate::envelope::verifying_key(key)
                .map_err(|_| format!("{kid}: not a base64url Ed25519 public key"))?;
            Ok((kid.to_string(), vk))
        })
        .collect()
}

/// Parse the setting `agent_source.pq_keys`: `kid:<base64url 1952 bytes>`, separated the same
/// way. Bad entries are errors, so a typo can't silently turn the requirement off.
pub fn parse_publisher_pq_keys(s: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    key_entries(s)?
        .into_iter()
        .map(|(kid, key)| {
            let pk = crate::envelope::unb64(key)
                .filter(|k| k.len() == crate::pq::PUBLIC_KEY_LEN)
                .ok_or_else(|| format!("{kid}: not a base64url ML-DSA-65 public key"))?;
            Ok((kid.to_string(), pk))
        })
        .collect()
}

/// Which ML-DSA keys count: `set_pq` (setting `agent_source.pq_keys`) when it isn't empty, else
/// the image's `image_pq`. The image's keys are the publisher's own, so they don't apply to a
/// server whose `set_keys` (setting `agent_source.keys`) pins only keys of another publisher. One
/// key shared with the image's `image_keys` is enough for them to apply: when in doubt the
/// second signature is required.
pub fn effective_pq_keys<'a>(
    set_pq: &'a str,
    set_keys: &str,
    image_pq: &'a str,
    image_keys: &str,
) -> &'a str {
    if !set_pq.trim().is_empty() {
        return set_pq;
    }
    let publics = |s: &str| -> Vec<String> {
        s.split([',', ' ', '\n', '\t'])
            .filter_map(|p| p.split_once(':'))
            .map(|(_, k)| k.trim().trim_end_matches('=').to_string())
            .collect()
    };
    let (set, image) = (publics(set_keys), publics(image_keys));
    if set.is_empty() || image.is_empty() || set.iter().any(|k| image.contains(k)) {
        image_pq
    } else {
        ""
    }
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Whether `flavour` is `<kind>-<arch>` (or `<kind>-desktop-<arch>`) with a known package kind and a plain architecture name.
/// The desktop add-on (the tray and its autostart) is `<deb|rpm|suse>-desktop-<arch>`, installed
/// together with the headless agent package where a desktop is present.
pub fn valid_flavour(f: &str) -> bool {
    let Some((kind, arch)) = f.split_once('-') else {
        return false;
    };
    let arch = match arch.strip_prefix("desktop-") {
        Some(a) if matches!(kind, "deb" | "rpm" | "suse") => a,
        Some(_) => return false,
        None => arch,
    };
    matches!(
        kind,
        "msi" | "exe" | "deb" | "rpm" | "suse" | "static" | "pkg"
    ) && !arch.is_empty()
        && arch.len() <= 16
        && arch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The platform a flavour installs on.
pub fn flavour_platform(f: &str) -> &'static str {
    match f.split('-').next() {
        Some("msi" | "exe") => "windows",
        Some("pkg") => "freebsd",
        _ => "linux",
    }
}

/// The ML-DSA half of [`open_index`] for an index read before: a key pinned since then counts for
/// it too. Whatever uses a stored index on its own (automatic releases) asks this each time.
pub fn check_second_signature(
    bytes: &[u8],
    pq_sig: Option<&[u8]>,
    keys: &IndexKeys,
) -> Result<(), IndexError> {
    check_pq(bytes, pq_sig, &keys.ml_dsa)
}

/// Check the content of `agent-index.json.pq.sig` over `bytes`. Without a pinned ML-DSA key it
/// isn't looked at; with one it must be there and valid.
fn check_pq(
    bytes: &[u8],
    pq_sig: Option<&[u8]>,
    keys: &[(String, Vec<u8>)],
) -> Result<(), IndexError> {
    if keys.is_empty() {
        return Ok(());
    }
    let s: PqIndexSignature = serde_json::from_slice(pq_sig.ok_or(IndexError::MissingPqSignature)?)
        .map_err(|e| IndexError::Invalid(format!("{PQ_SIGNATURE_FILE}: {e}")))?;
    if s.alg != crate::pq::ALG {
        return Err(IndexError::Invalid(format!(
            "{PQ_SIGNATURE_FILE}: algorithm {:?}",
            s.alg
        )));
    }
    let (_, pk) = keys
        .iter()
        .find(|(k, _)| *k == s.kid)
        .ok_or(IndexError::UnknownPqKid(s.kid))?;
    let raw = crate::envelope::unb64(&s.sig).ok_or(IndexError::PqSignature)?;
    if !crate::pq::verify(pk, bytes, &raw) {
        return Err(IndexError::PqSignature);
    }
    Ok(())
}

/// Verify `bytes` with the pinned keys, then parse and check the index: against `sig` (Ed25519)
/// always, and against `pq_sig`, the content of `agent-index.json.pq.sig`, when an ML-DSA key is
/// pinned. `held` is the serial staging already has (refuses anything older).
pub fn open_index(
    bytes: &[u8],
    sig: &IndexSignature,
    pq_sig: Option<&[u8]>,
    keys: &IndexKeys,
    held: Option<u64>,
    now: DateTime<Utc>,
) -> Result<AgentIndex, IndexError> {
    if keys.ed25519.is_empty() {
        return Err(IndexError::NoKeys);
    }
    let (_, vk) = keys
        .ed25519
        .iter()
        .find(|(k, _)| *k == sig.kid)
        .ok_or_else(|| IndexError::UnknownKid(sig.kid.clone()))?;
    let raw = crate::envelope::unb64(&sig.sig).ok_or(IndexError::Signature)?;
    let s = Signature::from_slice(&raw).map_err(|_| IndexError::Signature)?;
    vk.verify(bytes, &s).map_err(|_| IndexError::Signature)?;
    check_pq(bytes, pq_sig, &keys.ml_dsa)?;
    read_index(bytes, held, now)
}

/// Parse and check an index whose signature was verified.
fn read_index(
    bytes: &[u8],
    held: Option<u64>,
    now: DateTime<Utc>,
) -> Result<AgentIndex, IndexError> {
    if bytes.len() > INDEX_MAX_BYTES {
        return Err(IndexError::Invalid("too large".into()));
    }
    let idx: AgentIndex =
        serde_json::from_slice(bytes).map_err(|e| IndexError::Invalid(e.to_string()))?;
    if idx.format != INDEX_FORMAT {
        return Err(IndexError::Invalid(format!("format {}", idx.format)));
    }
    if now > idx.expires_at {
        return Err(IndexError::Expired(idx.expires_at));
    }
    if let Some(h) = held {
        if idx.serial < h {
            return Err(IndexError::Rollback {
                got: idx.serial,
                held: h,
            });
        }
    }
    for r in &idx.agents {
        if parse_version(&r.version).is_none() {
            return Err(IndexError::Invalid(format!(
                "agent version {:?}",
                r.version
            )));
        }
        for p in &r.packages {
            if !valid_flavour(&p.flavour) || !hex64(&p.sha256) || p.size == 0 {
                return Err(IndexError::Invalid(format!(
                    "agent {} package {:?}",
                    r.version, p.flavour
                )));
            }
        }
    }
    for s in &idx.server {
        let digest_ok = s.digest.strip_prefix("sha256:").is_some_and(hex64);
        let image_ok = !s.image.is_empty()
            && s.image.len() <= 200
            && s.image
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"./-_:".contains(&b))
            && !s.image.contains("..");
        if parse_version(&s.version).is_none() || !digest_ok || !image_ok {
            return Err(IndexError::Invalid(format!("server {:?}", s.version)));
        }
    }
    Ok(idx)
}

/// What a device does with the publisher's index (docs/contracts/v1.md §14.1): it counts only when
/// a key of role `publisher` from the **key manifest** signed these exact bytes. The trust root
/// signs that manifest offline, so neither the server nor its settings can name another key.
/// Returns the index and the manifest's kid of that key.
///
/// Where the tenant asks for ML-DSA-65 on agent releases (an active release key of that algorithm,
/// or `require_algs`), the index is refused: the manifest delegates an Ed25519 key only, so a
/// device can't check the index's ML-DSA-65 signature. The server does
/// ([`check_second_signature`]).
pub fn open_index_trusted(
    trust: &crate::envelope::TrustStore,
    bytes: &[u8],
    sig: &IndexSignature,
    now: DateTime<Utc>,
) -> Result<(AgentIndex, String), IndexError> {
    use crate::envelope::{PRIMARY_ALG, VALID_FROM_SKEW_HOURS};
    use crate::keys::{KeyRole, KeyStatus};
    let m = trust.manifest.as_ref().ok_or(IndexError::NotTrusted)?;
    let usable =
        |k: &&crate::envelope::ManifestKey| k.status.verifies() && !m.revoked.contains(&k.kid);
    if m.require_algs.iter().any(|a| a != PRIMARY_ALG)
        || m.keys.iter().filter(usable).any(|k| {
            k.role == KeyRole::Release && k.alg != PRIMARY_ALG && k.status == KeyStatus::Active
        })
    {
        return Err(IndexError::DualSigning);
    }
    let raw = crate::envelope::unb64(&sig.sig).ok_or(IndexError::Signature)?;
    let s = Signature::from_slice(&raw).map_err(|_| IndexError::Signature)?;
    // `sig.kid` is the publisher's own name for the key; the manifest has the tenant's.
    let key = m
        .keys
        .iter()
        .filter(usable)
        .filter(|k| {
            k.role == KeyRole::Publisher
                && k.alg == PRIMARY_ALG
                && now <= k.valid_until
                && now >= k.valid_from - Duration::hours(VALID_FROM_SKEW_HOURS)
        })
        .find(|k| {
            crate::envelope::verifying_key(&k.public_key)
                .is_ok_and(|vk| vk.verify_strict(bytes, &s).is_ok())
        })
        .ok_or(IndexError::NotTrusted)?;
    Ok((read_index(bytes, None, now)?, key.kid.clone()))
}

/// MyDM's own agent index keys, built into every agent (`kid:<base64url Ed25519>`, current and
/// next separated by commas): the public halves of the key GitHub's release run signs
/// `agent-index.json` with (repository variable `MDM_AGENT_INDEX_KEYS`). An agent takes versions
/// from an index one of them signed once the tenant's Owner turned automatic releases on, without
/// the publisher's key in the key manifest (owner, 31 Dec 2026: "only require signing key for root
/// ca changes"; docs/design/automatic-agent-releases.md "Built-in publisher key"). A new key is
/// added here a release before GitHub signs with it.
pub const BUILTIN_PUBLISHER_KEYS: &str = "index-1:qGbmCcsVCRl6n3nFc4AFNnZqDm1fhc3khoPTca6geGk";

/// The kid a device names for a version taken through a built-in key: `builtin:<kid>`, so it
/// never passes for a key of the tenant's manifest.
pub const BUILTIN_KID_PREFIX: &str = "builtin:";

/// [`open_index_trusted`] with MyDM's built-in publisher keys ([`BUILTIN_PUBLISHER_KEYS`]) instead
/// of the manifest's. The tenant's trust root still decides: a key manifest that revokes the
/// built-in key (its kid in `revoked`, or a `publisher` key with the same public key that is
/// revoked or retired) turns it off, and so does the tenant's ML-DSA-65 requirement on releases.
/// Returns the index and `builtin:<kid>`.
pub fn open_index_builtin(
    trust: &crate::envelope::TrustStore,
    bytes: &[u8],
    sig: &IndexSignature,
    now: DateTime<Utc>,
) -> Result<(AgentIndex, String), IndexError> {
    let keys = parse_publisher_keys(BUILTIN_PUBLISHER_KEYS).map_err(|_| IndexError::NotTrusted)?;
    open_index_with(trust, bytes, sig, &keys, now)
}

/// See [`open_index_builtin`]; `keys` are the built-in ones (tests pass their own).
pub fn open_index_with(
    trust: &crate::envelope::TrustStore,
    bytes: &[u8],
    sig: &IndexSignature,
    keys: &[(String, VerifyingKey)],
    now: DateTime<Utc>,
) -> Result<(AgentIndex, String), IndexError> {
    use crate::envelope::PRIMARY_ALG;
    use crate::keys::{KeyRole, KeyStatus};
    let mut turned_off: Vec<String> = vec![];
    if let Some(m) = trust.manifest.as_ref() {
        let usable =
            |k: &&crate::envelope::ManifestKey| k.status.verifies() && !m.revoked.contains(&k.kid);
        if m.require_algs.iter().any(|a| a != PRIMARY_ALG)
            || m.keys.iter().filter(usable).any(|k| {
                k.role == KeyRole::Release && k.alg != PRIMARY_ALG && k.status == KeyStatus::Active
            })
        {
            return Err(IndexError::DualSigning);
        }
        turned_off.extend(m.revoked.iter().cloned());
        turned_off.extend(
            m.keys
                .iter()
                .filter(|k| k.role == KeyRole::Publisher && !k.status.verifies())
                .map(|k| k.public_key.clone()),
        );
    }
    let raw = crate::envelope::unb64(&sig.sig).ok_or(IndexError::Signature)?;
    let s = Signature::from_slice(&raw).map_err(|_| IndexError::Signature)?;
    let (kid, _) = keys
        .iter()
        .filter(|(kid, vk)| {
            !turned_off.contains(kid) && !turned_off.contains(&crate::envelope::b64(vk.as_bytes()))
        })
        .find(|(_, vk)| vk.verify_strict(bytes, &s).is_ok())
        .ok_or(IndexError::NotTrusted)?;
    Ok((
        read_index(bytes, None, now)?,
        format!("{BUILTIN_KID_PREFIX}{kid}"),
    ))
}

/// A version of a trusted index as the release a device installs: the same packages, limits and
/// expiry checks as one the tenant signed.
pub fn index_release(
    idx: &AgentIndex,
    version: &str,
    tenant_id: Uuid,
) -> Option<crate::release::AgentRelease> {
    let r = idx.agents.iter().find(|r| r.version == version)?;
    Some(crate::release::AgentRelease {
        format: crate::release::RELEASE_FORMAT.into(),
        tenant_id,
        version: r.version.clone(),
        issued_at: r.published_at.unwrap_or(idx.published_at),
        expires_at: idx.expires_at,
        packages: r
            .packages
            .iter()
            .map(|p| crate::release::ReleasePackage {
                flavour: p.flavour.clone(),
                sha256: p.sha256.clone(),
                size: p.size,
                os: p.os.clone(),
            })
            .collect(),
        notes: r.notes.clone(),
    })
}

/// `GET /device/v1/agent-release?publisher=1`, field `publisher` (docs/contracts/v1.md §14.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublisherOffer {
    /// The exact text of `agent-index.json`.
    pub index: String,
    pub signature: IndexSignature,
    /// The versions rolled out to this device; the index may list others.
    pub versions: Vec<String>,
}

/// What the server does with the newest version of the index while automatic releases are on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoStep {
    Nothing,
    /// Queue this version; its waiting time starts now.
    Queue(String),
    /// The publisher replaced the packages of a version still waiting: queue it afresh.
    Requeue(String),
    /// The publisher took a waiting version off the list: hold it back.
    Withdraw(String),
}

/// A release the server already has, as [`auto_step`] sees it.
#[derive(Debug, Clone)]
pub struct KnownRelease {
    pub version: String,
    /// It came from the index and no device was offered it yet.
    pub waiting: bool,
    pub hashes: std::collections::BTreeSet<String>,
}

/// Decide the next step (see [`AutoStep`]). Never a version at or below one the server has, so a
/// version an admin halted is not queued again.
pub fn auto_step(idx: &AgentIndex, known: &[KnownRelease]) -> AutoStep {
    for k in known.iter().filter(|k| k.waiting) {
        match idx.agents.iter().find(|r| r.version == k.version) {
            Some(r) => {
                let now: std::collections::BTreeSet<String> =
                    r.packages.iter().map(|p| p.sha256.clone()).collect();
                if now != k.hashes {
                    return AutoStep::Requeue(k.version.clone());
                }
            }
            // The index keeps the newest few versions, so one missing between those it lists was
            // taken off on purpose.
            None if idx.agents.iter().any(|r| is_newer(&k.version, &r.version)) => {
                return AutoStep::Withdraw(k.version.clone());
            }
            None => {}
        }
    }
    let Some(newest) = idx
        .agents
        .iter()
        .filter(|r| !r.packages.is_empty())
        .max_by_key(|r| parse_version(&r.version))
    else {
        return AutoStep::Nothing;
    };
    if known.iter().all(|k| is_newer(&newest.version, &k.version)) {
        AutoStep::Queue(newest.version.clone())
    } else {
        AutoStep::Nothing
    }
}

/// Sign an index (publisher side, `mdm-keytool index-sign`).
pub fn sign_index(bytes: &[u8], kid: &str, key: &ed25519_dalek::SigningKey) -> IndexSignature {
    use ed25519_dalek::Signer;
    IndexSignature {
        kid: kid.into(),
        sig: crate::envelope::b64(&key.sign(bytes).to_bytes()),
    }
}

/// The second signature of an index, with the publisher's ML-DSA-65 key.
pub fn sign_index_pq(bytes: &[u8], kid: &str, key: &crate::pq::MlDsaKey) -> PqIndexSignature {
    PqIndexSignature {
        alg: crate::pq::ALG.into(),
        kid: kid.into(),
        sig: crate::envelope::b64(&key.sign(bytes)),
    }
}

/// Resolve a package URL against the index URL: absolute `https://` stays, anything else is a
/// path relative to the index's directory. `None` for other schemes.
pub fn package_url(index_url: &str, url: &str) -> Option<String> {
    if url.starts_with("https://") || url.starts_with("http://") {
        return Some(url.to_string());
    }
    if url.contains("://") || url.starts_with("//") || url.contains("..") {
        return None;
    }
    let base = &index_url[..index_url.rfind('/')? + 1];
    Some(format!("{base}{}", url.trim_start_matches('/')))
}

// ---------------------------------------------------------------------------------------------
// Rollout of signed agent releases to devices.

/// How a group (or the whole server) takes new agent releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutMode {
    /// Every release, after the delay, spread over the rollout days.
    Automatic,
    /// Only what an admin sends with Update now.
    Manual,
    /// Nothing new, not even Update now (for a group under investigation).
    Paused,
    #[serde(other)]
    Unknown,
}

impl RolloutMode {
    pub fn parse(s: &str) -> RolloutMode {
        serde_json::from_value(serde_json::Value::String(s.into())).unwrap_or(RolloutMode::Unknown)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            RolloutMode::Automatic => "automatic",
            RolloutMode::Manual => "manual",
            RolloutMode::Paused => "paused",
            RolloutMode::Unknown => "unknown",
        }
    }
}

/// The rollout rule as it applies to one device (global settings with its group's override).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rollout {
    pub mode: RolloutMode,
    /// Hours after a release is stored before automatic rollout starts.
    pub delay_hours: i64,
    /// Days over which automatic rollout reaches every device (0 = all at once).
    pub spread_days: i64,
    /// Never offer a version above this one (a group kept on a known-good release).
    pub pin: Option<String>,
    /// The highest version an admin sent to this device or its group with Update now.
    pub target: Option<String>,
}

/// A device's fixed place in the rollout order, 0..100.
pub fn bucket(device_id: Uuid) -> u8 {
    let h = Sha256::digest(device_id.as_bytes());
    (u16::from_be_bytes([h[0], h[1]]) % 100) as u8
}

/// Share of devices (0..=100) an automatic rollout reaches `elapsed` after it started.
pub fn share(elapsed: Duration, spread_days: i64) -> u8 {
    if elapsed < Duration::zero() {
        return 0;
    }
    if spread_days <= 0 {
        return 100;
    }
    let total = Duration::days(spread_days).num_seconds().max(1);
    // At least 1 % from the first moment, so the first devices start at once.
    (1 + elapsed.num_seconds().saturating_mul(99) / total).min(100) as u8
}

/// Whether the release `version` (stored at `released_at`, `halted` or not) is offered to this
/// device now.
pub fn offered(
    version: &str,
    released_at: DateTime<Utc>,
    halted: bool,
    rule: &Rollout,
    device_id: Uuid,
    now: DateTime<Utc>,
) -> bool {
    if halted || rule.mode == RolloutMode::Paused {
        return false;
    }
    if rule.pin.as_deref().is_some_and(|p| is_newer(version, p)) {
        return false;
    }
    if rule
        .target
        .as_deref()
        .is_some_and(|t| !is_newer(version, t))
    {
        return true;
    }
    if rule.mode != RolloutMode::Automatic {
        return false;
    }
    let start = released_at + Duration::hours(rule.delay_hours.max(0));
    bucket(device_id) < share(now - start, rule.spread_days)
}

// ---------------------------------------------------------------------------------------------
// Deployment strategy: trial group, A/B test, gradual stages (PLAN.md, "Agent and server updates
// from the console": trial, A/B and gradual deployment). Applies to releases under automatic
// rollout; Update now targets, pins and paused groups work as before.

/// Where an automatic rollout of one release stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Before `delay_hours` have passed: nobody yet.
    Waiting,
    /// Only the trial group's devices.
    Trial,
    /// The trial group plus the A/B share of the fleet (B); the rest stays on its version (A).
    AbTest,
    /// Trial (and A/B) passed; waiting for an admin to promote it to everyone.
    AwaitingPromotion,
    /// A growing share of the fleet, by stages over `spread_days`.
    Gradual,
    /// Every device.
    Complete,
    /// Stopped (by an admin, or because too many devices failed to update).
    Halted,
    #[serde(other)]
    Unknown,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Waiting => "waiting",
            Phase::Trial => "trial",
            Phase::AbTest => "ab_test",
            Phase::AwaitingPromotion => "awaiting_promotion",
            Phase::Gradual => "gradual",
            Phase::Complete => "complete",
            Phase::Halted => "halted",
            Phase::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> Phase {
        serde_json::from_value(serde_json::Value::String(s.into())).unwrap_or(Phase::Unknown)
    }
}

/// The deployment options (global settings `agent_updates.*`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Strategy {
    pub delay_hours: i64,
    /// A trial group is set (`agent_updates.trial_group`).
    pub trial: bool,
    pub trial_hours: i64,
    /// Trial devices that must run the new version before the trial can pass.
    pub trial_min_devices: u32,
    /// Share of the fleet (B) in the A/B test; 0 = no A/B test.
    pub ab_percent: u8,
    pub ab_hours: i64,
    /// After trial and A/B, wait for an admin's Promote before the gradual rollout.
    pub require_promotion: bool,
    /// Halt the release when more than this share of the devices that tried it failed
    /// (at least two failures).
    pub max_failure_percent: u8,
    /// Gradual stages as cumulative percentages, e.g. `[5, 25, 50, 100]`; empty = linear.
    pub stages: Vec<u8>,
    pub spread_days: i64,
}

impl Strategy {
    fn ab(&self) -> bool {
        self.ab_percent > 0 && self.ab_hours > 0
    }
    /// The phase that follows a passed trial or A/B test.
    fn after(&self, from: Phase, promoted: bool) -> Phase {
        if from == Phase::Trial && self.ab() {
            return Phase::AbTest;
        }
        if self.require_promotion && !promoted {
            return Phase::AwaitingPromotion;
        }
        Phase::Gradual
    }
}

/// Parse `agent_updates.stages`: cumulative percentages such as `5,25,50,100` (ascending, 1–100;
/// 100 is added when missing).
pub fn parse_stages(s: &str) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = vec![];
    for p in s.split([',', ' ']).filter(|p| !p.trim().is_empty()) {
        let n: u8 = p
            .trim()
            .trim_end_matches('%')
            .parse()
            .map_err(|_| format!("{p:?} is not a percentage"))?;
        if n == 0 || n > 100 || out.last().is_some_and(|l| *l >= n) {
            return Err("stages must rise from 1 to 100, e.g. 5,25,50,100".into());
        }
        out.push(n);
    }
    if out.last().is_some_and(|l| *l != 100) {
        out.push(100);
    }
    Ok(out)
}

/// Share reached `elapsed` into the gradual phase: stage by stage (each stage the same length of
/// `spread_days`), or linearly without stages.
pub fn staged_share(elapsed: Duration, spread_days: i64, stages: &[u8]) -> u8 {
    if stages.is_empty() {
        return share(elapsed, spread_days);
    }
    if elapsed < Duration::zero() {
        return 0;
    }
    if spread_days <= 0 {
        return 100;
    }
    let step = Duration::days(spread_days).num_seconds().max(1) / stages.len() as i64;
    let i = (elapsed.num_seconds() / step.max(1)) as usize;
    stages[i.min(stages.len() - 1)]
}

/// What the rollout engine knows about a release's health.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Health {
    /// Devices running the new version.
    pub updated: u32,
    /// Devices that tried it and rolled back.
    pub failed: u32,
    /// Trial-group devices running it.
    pub trial_updated: u32,
}

impl Health {
    pub fn failure_percent(&self) -> u32 {
        (self.failed * 100)
            .checked_div(self.updated + self.failed)
            .unwrap_or(0)
    }
}

/// What the engine does with a release this round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Stay,
    Move(Phase),
    Halt(String),
}

/// The next phase of a release: `phase` since `since`, released at `released_at`.
pub fn next_phase(
    s: &Strategy,
    phase: Phase,
    since: DateTime<Utc>,
    released_at: DateTime<Utc>,
    promoted: bool,
    h: &Health,
    now: DateTime<Utc>,
) -> Step {
    if matches!(phase, Phase::Halted | Phase::Complete | Phase::Unknown) {
        return Step::Stay;
    }
    if h.failed >= 2 && h.failure_percent() > s.max_failure_percent as u32 {
        return Step::Halt(format!(
            "{} of {} devices that tried it rolled back ({} %, limit {} %)",
            h.failed,
            h.updated + h.failed,
            h.failure_percent(),
            s.max_failure_percent
        ));
    }
    let elapsed = now - since;
    match phase {
        Phase::Waiting if now >= released_at + Duration::hours(s.delay_hours.max(0)) => {
            Step::Move(if s.trial {
                Phase::Trial
            } else if s.ab() {
                Phase::AbTest
            } else {
                s.after(Phase::AbTest, promoted)
            })
        }
        Phase::Trial
            if elapsed >= Duration::hours(s.trial_hours.max(0))
                && h.trial_updated >= s.trial_min_devices =>
        {
            Step::Move(s.after(Phase::Trial, promoted))
        }
        Phase::AbTest if elapsed >= Duration::hours(s.ab_hours.max(0)) => {
            Step::Move(s.after(Phase::AbTest, promoted))
        }
        Phase::AwaitingPromotion if promoted => Step::Move(Phase::Gradual),
        Phase::Gradual if staged_share(elapsed, s.spread_days, &s.stages) >= 100 => {
            Step::Move(Phase::Complete)
        }
        _ => Step::Stay,
    }
}

/// A release's rollout as the device endpoint sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseState {
    pub phase: Phase,
    pub since: DateTime<Utc>,
    pub strategy: Strategy,
}

/// Where one device stands in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub in_trial: bool,
    pub bucket: u8,
    /// Its group's extra wait, counted from the start of the gradual phase.
    pub extra_delay_hours: i64,
}

/// Whether a device gets the release in its current phase (automatic mode; Update now, pins
/// and paused groups are checked by [`offered`] first).
pub fn offered_in_phase(p: &PhaseState, slot: &Slot, now: DateTime<Utc>) -> bool {
    let ab = if p.strategy.ab() {
        p.strategy.ab_percent
    } else {
        0
    };
    match p.phase {
        Phase::Trial => slot.in_trial,
        Phase::AbTest | Phase::AwaitingPromotion => slot.in_trial || slot.bucket < ab,
        Phase::Gradual => {
            let since = p.since + Duration::hours(slot.extra_delay_hours.max(0));
            slot.in_trial
                || slot.bucket < ab
                || slot.bucket
                    < staged_share(now - since, p.strategy.spread_days, &p.strategy.stages)
        }
        Phase::Complete => now >= p.since + Duration::hours(slot.extra_delay_hours.max(0)),
        Phase::Waiting | Phase::Halted | Phase::Unknown => false,
    }
}

/// [`offered`], with the release's rollout phase when the engine tracks it: a device with an
/// Update now target, a pin or a manual/paused group is decided by the same rules as before;
/// in automatic mode the phase decides.
pub fn offered_with_phase(
    version: &str,
    halted: bool,
    rule: &Rollout,
    phase: &PhaseState,
    slot: &Slot,
    now: DateTime<Utc>,
) -> bool {
    if halted || rule.mode == RolloutMode::Paused {
        return false;
    }
    if rule.pin.as_deref().is_some_and(|p| is_newer(version, p)) {
        return false;
    }
    if rule
        .target
        .as_deref()
        .is_some_and(|t| !is_newer(version, t))
    {
        return true;
    }
    rule.mode == RolloutMode::Automatic && offered_in_phase(phase, slot, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variants_are_consistent() {
        let files = variant_files("26.12.17");
        let mut names: Vec<_> = files.iter().map(|f| &f.file).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), files.len(), "two variants share a file name");
        for f in &files {
            assert!(!f.file.contains('{') && !f.flavour.contains('{'), "{f:?}");
            // The platform is in every name (owner, 15 Dec 2026).
            assert!(f.file.contains(&format!("-{}", f.platform)), "{}", f.file);
            assert!(!f.supports.is_empty(), "{}", f.file);
            if !f.download_only {
                assert!(valid_flavour(&f.flavour), "{}", f.flavour);
                assert!(
                    crate::install::is_package_key(&f.flavour)
                        || crate::install::is_desktop_app(&f.flavour),
                    "neither the install scripts nor the agent know {}",
                    f.flavour
                );
                assert_eq!(flavour_platform(&f.flavour), f.platform);
            }
            for s in &f.supports {
                if let (Some(a), Some(b)) = (&s.min_version, &s.max_version) {
                    assert!(
                        crate::release::compare_os_versions(a, b) != std::cmp::Ordering::Greater,
                        "{}: {s:?}",
                        f.file
                    );
                }
            }
        }
    }

    /// Servers up to 26.12.16 read the same file: what is new sits in fields they ignore.
    #[test]
    fn older_index_still_reads() {
        let p: IndexPackage = serde_json::from_str(
            r#"{"flavour":"deb-x86_64","sha256":"00","size":1,"url":"a.deb"}"#,
        )
        .unwrap();
        assert!(p.platform.is_none() && p.supports.is_empty());
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            serde_json::json!({"flavour": "deb-x86_64", "sha256": "00", "size": 1, "url": "a.deb"})
        );
    }

    fn strategy() -> Strategy {
        Strategy {
            delay_hours: 2,
            trial: true,
            trial_hours: 24,
            trial_min_devices: 2,
            ab_percent: 10,
            ab_hours: 48,
            require_promotion: true,
            max_failure_percent: 5,
            stages: vec![5, 25, 50, 100],
            spread_days: 4,
        }
    }

    #[test]
    fn phases_walk_trial_ab_promotion_gradual() {
        let s = strategy();
        let rel: DateTime<Utc> = "2026-12-01T00:00:00Z".parse().unwrap();
        let h = Health::default();
        let step =
            |p, since, promoted, h: &Health, now| next_phase(&s, p, since, rel, promoted, h, now);
        assert_eq!(
            step(Phase::Waiting, rel, false, &h, rel + Duration::hours(1)),
            Step::Stay
        );
        assert_eq!(
            step(Phase::Waiting, rel, false, &h, rel + Duration::hours(2)),
            Step::Move(Phase::Trial)
        );
        let t0 = rel + Duration::hours(2);
        // The trial needs its time and its devices.
        assert_eq!(
            step(Phase::Trial, t0, false, &h, t0 + Duration::hours(30)),
            Step::Stay
        );
        let ok = Health {
            updated: 3,
            failed: 0,
            trial_updated: 2,
        };
        assert_eq!(
            step(Phase::Trial, t0, false, &ok, t0 + Duration::hours(10)),
            Step::Stay
        );
        assert_eq!(
            step(Phase::Trial, t0, false, &ok, t0 + Duration::hours(24)),
            Step::Move(Phase::AbTest)
        );
        assert_eq!(
            step(Phase::AbTest, t0, false, &ok, t0 + Duration::hours(48)),
            Step::Move(Phase::AwaitingPromotion)
        );
        assert_eq!(
            step(
                Phase::AwaitingPromotion,
                t0,
                false,
                &ok,
                t0 + Duration::days(9)
            ),
            Step::Stay
        );
        assert_eq!(
            step(Phase::AwaitingPromotion, t0, true, &ok, t0),
            Step::Move(Phase::Gradual)
        );
        assert_eq!(
            step(Phase::Gradual, t0, true, &ok, t0 + Duration::days(2)),
            Step::Stay
        );
        assert_eq!(
            step(Phase::Gradual, t0, true, &ok, t0 + Duration::days(3)),
            Step::Move(Phase::Complete)
        );
        // Failures halt it in any phase.
        let bad = Health {
            updated: 20,
            failed: 3,
            trial_updated: 2,
        };
        assert!(matches!(
            step(Phase::Gradual, t0, true, &bad, t0),
            Step::Halt(_)
        ));
        let one = Health {
            updated: 1,
            failed: 1,
            trial_updated: 1,
        };
        assert_eq!(
            step(Phase::Trial, t0, false, &one, t0),
            Step::Stay,
            "one failure is not enough"
        );
        // Without trial or A/B: straight to gradual.
        let plain = Strategy {
            spread_days: 2,
            max_failure_percent: 5,
            ..Default::default()
        };
        assert_eq!(
            next_phase(&plain, Phase::Waiting, rel, rel, false, &h, rel),
            Step::Move(Phase::Gradual)
        );
    }

    #[test]
    fn devices_by_phase() {
        let s = strategy();
        let now: DateTime<Utc> = "2026-12-05T00:00:00Z".parse().unwrap();
        let p = |phase, since| PhaseState {
            phase,
            since,
            strategy: s.clone(),
        };
        let trial = Slot {
            in_trial: true,
            bucket: 90,
            extra_delay_hours: 0,
        };
        let b = Slot {
            in_trial: false,
            bucket: 5,
            extra_delay_hours: 0,
        };
        let a = Slot {
            in_trial: false,
            bucket: 60,
            extra_delay_hours: 0,
        };
        assert!(offered_in_phase(&p(Phase::Trial, now), &trial, now));
        assert!(!offered_in_phase(&p(Phase::Trial, now), &b, now));
        assert!(offered_in_phase(&p(Phase::AbTest, now), &b, now));
        assert!(!offered_in_phase(&p(Phase::AbTest, now), &a, now));
        assert!(offered_in_phase(&p(Phase::AwaitingPromotion, now), &b, now));
        assert!(!offered_in_phase(
            &p(Phase::AwaitingPromotion, now),
            &a,
            now
        ));
        // Gradual: 4 stages over 4 days; bucket 60 needs the 100 % stage (day 3).
        assert!(!offered_in_phase(
            &p(Phase::Gradual, now - Duration::days(2)),
            &a,
            now
        ));
        assert!(offered_in_phase(
            &p(Phase::Gradual, now - Duration::days(3)),
            &a,
            now
        ));
        let late = Slot {
            extra_delay_hours: 48,
            ..a
        };
        assert!(!offered_in_phase(
            &p(Phase::Gradual, now - Duration::days(3)),
            &late,
            now
        ));
        assert!(!offered_in_phase(&p(Phase::Halted, now), &trial, now));
        // Update now still wins in a trial phase; a paused group still gets nothing.
        let mut r = Rollout {
            mode: RolloutMode::Automatic,
            delay_hours: 0,
            spread_days: 0,
            pin: None,
            target: Some("0.5.0".into()),
        };
        assert!(offered_with_phase(
            "0.5.0",
            false,
            &r,
            &p(Phase::Trial, now),
            &a,
            now
        ));
        r.mode = RolloutMode::Paused;
        assert!(!offered_with_phase(
            "0.5.0",
            false,
            &r,
            &p(Phase::Complete, now),
            &a,
            now
        ));
    }

    #[test]
    fn stages_parse_and_step() {
        assert_eq!(parse_stages("5, 25,50").unwrap(), vec![5, 25, 50, 100]);
        assert_eq!(parse_stages("").unwrap(), Vec::<u8>::new());
        assert!(parse_stages("50,10").is_err());
        assert!(parse_stages("0,100").is_err());
        let st = [5, 25, 50, 100];
        assert_eq!(staged_share(Duration::hours(1), 4, &st), 5);
        assert_eq!(staged_share(Duration::hours(25), 4, &st), 25);
        assert_eq!(staged_share(Duration::days(10), 4, &st), 100);
        assert_eq!(staged_share(Duration::hours(-1), 4, &st), 0);
        assert_eq!(Phase::parse("ab_test"), Phase::AbTest);
        assert_eq!(Phase::parse("later"), Phase::Unknown);
    }
    use ed25519_dalek::SigningKey;

    fn idx(serial: u64) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "format": INDEX_FORMAT, "serial": serial,
            "published_at": "2026-12-01T00:00:00Z", "expires_at": "2027-03-01T00:00:00Z",
            "agents": [{"version": "0.5.0", "packages": [
                {"flavour": "msi-x86_64", "sha256": "a".repeat(64), "size": 10, "url": "mdm-agent-0.5.0-x86_64.msi"},
                {"flavour": "deb-aarch64", "sha256": "b".repeat(64), "size": 11, "url": "https://example.org/a.deb",
                 "os": [{"id": "debian", "min_version": "12"}]}]}],
            "server": [{"version": "0.5.0", "image": "ghcr.io/yplo/mydm", "digest": format!("sha256:{}", "c".repeat(64))}],
            "future_field": 1
        }))
        .unwrap()
    }

    fn key(n: u8) -> (SigningKey, IndexKeys) {
        let sk = SigningKey::from_bytes(&[n; 32]);
        let pin = IndexKeys {
            ed25519: vec![(format!("index-{n}"), sk.verifying_key())],
            ml_dsa: vec![],
        };
        (sk, pin)
    }

    /// Both signatures: valid, stripped, tampered, by another key, malformed; and a server that
    /// pins no ML-DSA key, which reads the same release without looking at the second one.
    #[test]
    fn pinned_ml_dsa_key_makes_the_second_signature_mandatory() {
        use crate::pq::MlDsaKey;
        let now = "2026-12-02T00:00:00Z".parse().unwrap();
        let (sk, plain) = key(1);
        let pq = MlDsaKey::from_seed(&[11; 32]);
        let pins = IndexKeys::parse(
            &format!(
                "index-1:{}",
                crate::envelope::b64(sk.verifying_key().as_bytes())
            ),
            &format!("index-pq-1:{}", crate::envelope::b64(&pq.public_key())),
        )
        .unwrap();
        assert!(pins.needs_ml_dsa() && !plain.needs_ml_dsa());
        let b = idx(5);
        let sig = sign_index(&b, "index-1", &sk);
        let second = |bytes: &[u8], kid: &str, k: &MlDsaKey| {
            serde_json::to_vec(&sign_index_pq(bytes, kid, k)).unwrap()
        };
        let good = second(&b, "index-pq-1", &pq);
        assert!(good.len() as u64 <= PQ_SIGNATURE_MAX_BYTES);
        // Too long for the `.sig` older servers read.
        assert!(good.len() > 4096);
        assert_eq!(
            open_index(&b, &sig, Some(&good), &pins, None, now)
                .unwrap()
                .serial,
            5
        );
        let refused =
            |pq_sig: Option<&[u8]>| open_index(&b, &sig, pq_sig, &pins, None, now).unwrap_err();
        assert_eq!(refused(None), IndexError::MissingPqSignature);
        assert_eq!(
            refused(Some(&second(&idx(6), "index-pq-1", &pq))),
            IndexError::PqSignature
        );
        let other = MlDsaKey::from_seed(&[12; 32]);
        assert_eq!(
            refused(Some(&second(&b, "index-pq-1", &other))),
            IndexError::PqSignature
        );
        assert_eq!(
            refused(Some(&second(&b, "index-pq-2", &pq))),
            IndexError::UnknownPqKid("index-pq-2".into())
        );
        assert!(matches!(refused(Some(b"{}")), IndexError::Invalid(_)));
        let mut v: serde_json::Value = serde_json::from_slice(&good).unwrap();
        v["alg"] = "ed25519".into();
        assert!(matches!(
            refused(Some(&serde_json::to_vec(&v).unwrap())),
            IndexError::Invalid(_)
        ));
        // The second signature never replaces the first.
        let (sk2, _) = key(2);
        assert_eq!(
            open_index(
                &b,
                &sign_index(&b, "index-1", &sk2),
                Some(&good),
                &pins,
                None,
                now
            ),
            Err(IndexError::Signature)
        );
        // An index read before the key was pinned.
        let later = |pq_sig: Option<&[u8]>| check_second_signature(&b, pq_sig, &pins);
        assert_eq!(later(None), Err(IndexError::MissingPqSignature));
        assert_eq!(
            later(Some(&second(&b, "index-pq-1", &other))),
            Err(IndexError::PqSignature)
        );
        assert_eq!(later(Some(&good)), Ok(()));
        assert_eq!(check_second_signature(&b, None, &plain), Ok(()));
        for ignored in [None, Some(good.as_slice()), Some(b"nonsense".as_slice())] {
            assert!(open_index(&b, &sig, ignored, &plain, None, now).is_ok());
        }
    }

    /// Why the ML-DSA keys have a list of their own: a server that knows only `agent_source.keys`
    /// refuses the whole list when one entry isn't Ed25519.
    #[test]
    fn pinned_lists_keep_the_algorithms_apart() {
        let (sk, _) = key(1);
        let ed = format!(
            "index-1:{}",
            crate::envelope::b64(sk.verifying_key().as_bytes())
        );
        let pq = format!(
            "index-pq-1:{}",
            crate::envelope::b64(&crate::pq::MlDsaKey::from_seed(&[11; 32]).public_key())
        );
        assert!(parse_publisher_keys(&format!("{ed},{pq}")).is_err());
        let e = IndexKeys::parse(&ed, &ed).unwrap_err();
        assert!(e.starts_with("agent_source.pq_keys: index-1"), "{e}");
        let two = format!("{pq}, index-pq-2:{}", pq.split_once(':').unwrap().1);
        assert_eq!(parse_publisher_pq_keys(&two).unwrap().len(), 2);
        assert!(!IndexKeys::parse(&ed, " ").unwrap().needs_ml_dsa());
    }

    #[test]
    fn the_images_ml_dsa_key_is_for_its_own_publisher() {
        let f = effective_pq_keys;
        assert_eq!(f("", "", "pq:P", "index-1:A"), "pq:P");
        assert_eq!(f("own:Q", "index-1:A", "pq:P", "index-1:A"), "own:Q");
        // The image's publisher pinned by hand, also under another name or beside another key.
        assert_eq!(f("", "index-1:A", "pq:P", "index-1:A"), "pq:P");
        assert_eq!(f("", "x:B, y:A", "pq:P", "index-1:A,index-2:C"), "pq:P");
        // Only another publisher's keys.
        assert_eq!(f("", "x:B", "pq:P", "index-1:A"), "");
        assert_eq!(f("", "x:B", "pq:P", ""), "pq:P");
        assert_eq!(f(" ", "", "", ""), "");
    }

    #[test]
    fn index_verifies_only_with_a_pinned_key() {
        let now = "2026-12-02T00:00:00Z".parse().unwrap();
        let (sk, pins) = key(1);
        let b = idx(5);
        let sig = sign_index(&b, "index-1", &sk);
        let i = open_index(&b, &sig, None, &pins, Some(5), now).unwrap();
        assert_eq!(i.agents[0].packages.len(), 2);
        // Another key, an unknown kid, a changed byte, an older serial, no keys.
        let (sk2, _) = key(2);
        assert_eq!(
            open_index(&b, &sign_index(&b, "index-1", &sk2), None, &pins, None, now),
            Err(IndexError::Signature)
        );
        assert!(matches!(
            open_index(&b, &sign_index(&b, "index-9", &sk), None, &pins, None, now),
            Err(IndexError::UnknownKid(_))
        ));
        let mut t = b.clone();
        t[10] ^= 1;
        assert_eq!(
            open_index(&t, &sig, None, &pins, None, now),
            Err(IndexError::Signature)
        );
        assert!(matches!(
            open_index(&b, &sig, None, &pins, Some(6), now),
            Err(IndexError::Rollback { .. })
        ));
        assert_eq!(
            open_index(&b, &sig, None, &IndexKeys::default(), None, now),
            Err(IndexError::NoKeys)
        );
        let late = "2027-04-01T00:00:00Z".parse().unwrap();
        assert!(matches!(
            open_index(&b, &sig, None, &pins, None, late),
            Err(IndexError::Expired(_))
        ));
    }

    #[test]
    fn two_pinned_keys_while_the_publisher_key_rolls() {
        let (sk1, _) = key(1);
        let (sk2, _) = key(2);
        let text = format!(
            "index-1:{}, index-2:{}",
            crate::envelope::b64(sk1.verifying_key().as_bytes()),
            crate::envelope::b64(sk2.verifying_key().as_bytes())
        );
        let parsed = IndexKeys::parse(&text, "").unwrap();
        assert_eq!(parsed.ed25519.len(), 2);
        let now = "2026-12-02T00:00:00Z".parse().unwrap();
        let b = idx(1);
        assert!(open_index(
            &b,
            &sign_index(&b, "index-2", &sk2),
            None,
            &parsed,
            None,
            now
        )
        .is_ok());
        assert!(parse_publisher_keys("index-1:nonsense").is_err());
        assert!(parse_publisher_keys("").unwrap().is_empty());
    }

    #[test]
    fn package_urls_stay_under_the_index_or_are_absolute() {
        let base = "https://github.com/yplo/mydm/releases/latest/download/agent-index.json";
        assert_eq!(
            package_url(base, "mdm-agent.msi").unwrap(),
            "https://github.com/yplo/mydm/releases/latest/download/mdm-agent.msi"
        );
        assert_eq!(
            package_url(base, "https://x.org/a").unwrap(),
            "https://x.org/a"
        );
        assert!(package_url(base, "../secret").is_none());
        assert!(package_url(base, "file:///etc/passwd").is_none());
    }

    #[test]
    fn flavours() {
        assert!(valid_flavour("msi-x86_64"));
        assert!(valid_flavour("deb-aarch64"));
        assert!(!valid_flavour("apk-x86_64"));
        assert!(!valid_flavour("msi-"));
        assert!(!valid_flavour("msi-x86/64"));
        assert!(valid_flavour("deb-desktop-aarch64"));
        assert!(valid_flavour("rpm-desktop-i686"));
        assert!(!valid_flavour("msi-desktop-x86_64"));
        assert_eq!(flavour_platform("deb-desktop-x86_64"), "linux");
        assert_eq!(flavour_platform("msi-i686"), "windows");
        assert_eq!(flavour_platform("rpm-aarch64"), "linux");
        assert_eq!(flavour_platform("pkg-x86_64"), "freebsd");
        assert!(valid_flavour("pkg-aarch64"));
        assert!(!valid_flavour("pkg-desktop-x86_64"));
    }

    fn rule(mode: RolloutMode) -> Rollout {
        Rollout {
            mode,
            delay_hours: 24,
            spread_days: 4,
            pin: None,
            target: None,
        }
    }

    #[test]
    fn automatic_rollout_waits_then_spreads() {
        let rel: DateTime<Utc> = "2026-12-01T00:00:00Z".parse().unwrap();
        let ids: Vec<Uuid> = (0..2000u32)
            .map(|i| Uuid::from_u128(i as u128 * 7919 + 1))
            .collect();
        let count = |now: DateTime<Utc>| {
            ids.iter()
                .filter(|d| offered("0.5.0", rel, false, &rule(RolloutMode::Automatic), **d, now))
                .count()
        };
        assert_eq!(count(rel + Duration::hours(23)), 0);
        let day2 = count(rel + Duration::hours(48));
        assert!(day2 > 300 && day2 < 800, "{day2}");
        assert_eq!(count(rel + Duration::days(6)), 2000);
        // Monotonic: a device that got it keeps getting it.
        let d = ids[3];
        let first = (0..200)
            .map(|h| rel + Duration::hours(h))
            .position(|t| offered("0.5.0", rel, false, &rule(RolloutMode::Automatic), d, t));
        let first = first.unwrap();
        assert!((first..200).all(|h| offered(
            "0.5.0",
            rel,
            false,
            &rule(RolloutMode::Automatic),
            d,
            rel + Duration::hours(h as i64)
        )));
    }

    #[test]
    fn manual_pause_pin_halt_and_update_now() {
        let rel: DateTime<Utc> = "2026-12-01T00:00:00Z".parse().unwrap();
        let later = rel + Duration::days(30);
        let d = Uuid::from_u128(42);
        assert!(!offered(
            "0.5.0",
            rel,
            false,
            &rule(RolloutMode::Manual),
            d,
            later
        ));
        let mut r = rule(RolloutMode::Manual);
        r.target = Some("0.5.0".into());
        assert!(offered("0.5.0", rel, false, &r, d, rel));
        assert!(offered("0.4.0", rel, false, &r, d, rel));
        assert!(!offered("0.6.0", rel, false, &r, d, rel));
        // Update now skips the delay in automatic mode too.
        let mut a = rule(RolloutMode::Automatic);
        a.target = Some("0.5.0".into());
        assert!(offered("0.5.0", rel, false, &a, d, rel));
        // A halted release and a paused group get nothing, even with a target.
        assert!(!offered("0.5.0", rel, true, &a, d, later));
        let mut p = rule(RolloutMode::Paused);
        p.target = Some("0.5.0".into());
        assert!(!offered("0.5.0", rel, false, &p, d, later));
        // A pin caps the version.
        let mut pinned = rule(RolloutMode::Automatic);
        pinned.pin = Some("0.4.2".into());
        assert!(!offered("0.5.0", rel, false, &pinned, d, later));
        assert!(offered("0.4.2", rel, false, &pinned, d, later));
        assert_eq!(RolloutMode::parse("later"), RolloutMode::Unknown);
    }

    fn trust(
        role: crate::keys::KeyRole,
        status: crate::keys::KeyStatus,
        key: &ed25519_dalek::SigningKey,
        now: DateTime<Utc>,
    ) -> crate::envelope::TrustStore {
        let mut t = crate::envelope::TrustStore::new(Uuid::nil(), vec![]);
        t.manifest = Some(crate::envelope::KeyManifest {
            format: crate::envelope::KEY_MANIFEST_FORMAT.into(),
            tenant_id: Uuid::nil(),
            version: 1,
            issued_at: now,
            trust_roots: vec![],
            keys: vec![crate::envelope::ManifestKey {
                kid: "publisher-1-x".into(),
                role,
                alg: "ed25519".into(),
                public_key: crate::envelope::b64(key.verifying_key().as_bytes()),
                status,
                valid_from: now - Duration::days(1),
                valid_until: now + Duration::days(1),
            }],
            revoked: vec![],
            require_algs: vec![],
        });
        t
    }

    fn one_version(version: &str, sha: char, now: DateTime<Utc>) -> AgentIndex {
        AgentIndex {
            format: INDEX_FORMAT.into(),
            serial: 1,
            published_at: now,
            expires_at: now + Duration::days(30),
            agents: vec![IndexRelease {
                version: version.into(),
                published_at: None,
                packages: vec![IndexPackage {
                    flavour: "static-x86_64".into(),
                    sha256: sha.to_string().repeat(64),
                    size: 1,
                    url: "a".into(),
                    ..Default::default()
                }],
                other_downloads: vec![],
                notes: None,
            }],
            server: vec![],
        }
    }

    /// A device takes the index only from a publisher key its key manifest lists.
    #[test]
    fn index_trusted_only_through_the_manifest() {
        use crate::keys::{KeyRole, KeyStatus};
        let now = Utc::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let other = ed25519_dalek::SigningKey::from_bytes(&[6; 32]);
        let bytes = serde_json::to_vec(&one_version("2.0.0", 'a', now)).unwrap();
        let sig = sign_index(&bytes, "index-1", &key);
        let good = trust(KeyRole::Publisher, KeyStatus::Next, &key, now);
        let (idx, kid) = open_index_trusted(&good, &bytes, &sig, now).unwrap();
        assert_eq!(kid, "publisher-1-x");
        let r = index_release(&idx, "2.0.0", Uuid::nil()).unwrap();
        assert_eq!(r.packages[0].sha256, "a".repeat(64));
        assert_eq!(r.expires_at, idx.expires_at);
        assert!(index_release(&idx, "3.0.0", Uuid::nil()).is_none());

        let refused = |t: &crate::envelope::TrustStore, b: &[u8], s: &IndexSignature, at| {
            open_index_trusted(t, b, s, at).unwrap_err()
        };
        // Another key, even under the publisher's name for the right one.
        let forged = sign_index(&bytes, "index-1", &other);
        assert_eq!(refused(&good, &bytes, &forged, now), IndexError::NotTrusted);
        // A changed package.
        let changed = serde_json::to_vec(&one_version("2.0.0", 'b', now)).unwrap();
        assert_eq!(refused(&good, &changed, &sig, now), IndexError::NotTrusted);
        // No manifest, another role, a key that ended, was revoked or expired.
        let none = crate::envelope::TrustStore::new(Uuid::nil(), vec![]);
        assert_eq!(refused(&none, &bytes, &sig, now), IndexError::NotTrusted);
        for t in [
            trust(KeyRole::Release, KeyStatus::Active, &key, now),
            trust(KeyRole::Command, KeyStatus::Active, &key, now),
            trust(KeyRole::Unknown, KeyStatus::Active, &key, now),
            trust(KeyRole::Publisher, KeyStatus::Retired, &key, now),
            trust(KeyRole::Publisher, KeyStatus::Revoked, &key, now),
        ] {
            assert_eq!(refused(&t, &bytes, &sig, now), IndexError::NotTrusted);
        }
        let mut revoked = good.clone();
        revoked.manifest.as_mut().unwrap().revoked = vec!["publisher-1-x".into()];
        assert_eq!(refused(&revoked, &bytes, &sig, now), IndexError::NotTrusted);
        let late = now + Duration::days(2);
        assert_eq!(refused(&good, &bytes, &sig, late), IndexError::NotTrusted);
        // An index that ran out.
        let mut long = good.clone();
        long.manifest.as_mut().unwrap().keys[0].valid_until = now + Duration::days(90);
        assert!(matches!(
            refused(&long, &bytes, &sig, now + Duration::days(31)),
            IndexError::Expired(_)
        ));
        // Where releases need ML-DSA too, Ed25519 alone is not enough.
        let mut pq = good.clone();
        pq.manifest.as_mut().unwrap().require_algs = vec![crate::pq::ALG.into()];
        assert_eq!(refused(&pq, &bytes, &sig, now), IndexError::DualSigning);
        let mut pq = good;
        let m = pq.manifest.as_mut().unwrap();
        let mut k = m.keys[0].clone();
        (k.role, k.status, k.alg) = (KeyRole::Release, KeyStatus::Active, crate::pq::ALG.into());
        m.keys.push(k);
        assert_eq!(refused(&pq, &bytes, &sig, now), IndexError::DualSigning);
    }

    /// A device also takes the index from a key built into it, without any manifest entry; the
    /// tenant's manifest can still turn that key off, by kid or by public key.
    #[test]
    fn index_trusted_through_a_built_in_key() {
        use crate::keys::{KeyRole, KeyStatus};
        let now = Utc::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let other = ed25519_dalek::SigningKey::from_bytes(&[6; 32]);
        let built_in = vec![("index-1".to_string(), key.verifying_key())];
        let bytes = serde_json::to_vec(&one_version("2.0.0", 'a', now)).unwrap();
        let sig = sign_index(&bytes, "index-1", &key);
        let open = |t: &crate::envelope::TrustStore, s: &IndexSignature| {
            open_index_with(t, &bytes, s, &built_in, now)
        };
        // No manifest at all, or one that knows nothing of the publisher.
        let none = crate::envelope::TrustStore::new(Uuid::nil(), vec![]);
        let (idx, kid) = open(&none, &sig).unwrap();
        assert_eq!(kid, "builtin:index-1");
        assert!(index_release(&idx, "2.0.0", Uuid::nil()).is_some());
        let unrelated = trust(KeyRole::Command, KeyStatus::Active, &other, now);
        assert!(open(&unrelated, &sig).is_ok());
        // Another key, a changed index.
        let forged = sign_index(&bytes, "index-1", &other);
        assert_eq!(open(&none, &forged).unwrap_err(), IndexError::NotTrusted);
        let changed = serde_json::to_vec(&one_version("2.0.0", 'b', now)).unwrap();
        assert_eq!(
            open_index_with(&none, &changed, &sig, &built_in, now).unwrap_err(),
            IndexError::NotTrusted
        );
        // The tenant turns the built-in key off: revoked by kid, or listed revoked or retired.
        let mut by_kid = unrelated.clone();
        by_kid.manifest.as_mut().unwrap().revoked = vec!["index-1".into()];
        assert_eq!(open(&by_kid, &sig).unwrap_err(), IndexError::NotTrusted);
        for status in [KeyStatus::Revoked, KeyStatus::Retired] {
            let t = trust(KeyRole::Publisher, status, &key, now);
            assert_eq!(open(&t, &sig).unwrap_err(), IndexError::NotTrusted);
        }
        // Releases that need ML-DSA too.
        let mut pq = unrelated;
        pq.manifest.as_mut().unwrap().require_algs = vec![crate::pq::ALG.into()];
        assert_eq!(open(&pq, &sig).unwrap_err(), IndexError::DualSigning);
        // The real built-in keys parse.
        assert!(!parse_publisher_keys(BUILTIN_PUBLISHER_KEYS)
            .unwrap()
            .is_empty());
        // Nothing MyDM's key didn't sign passes through the real list.
        assert_eq!(
            open_index_builtin(&none, &bytes, &sig, now).unwrap_err(),
            IndexError::NotTrusted
        );
    }

    #[test]
    fn automatic_releases_queue_replace_and_withdraw() {
        let now = Utc::now();
        let known = |v: &str, waiting, sha: char| KnownRelease {
            version: v.into(),
            waiting,
            hashes: [sha.to_string().repeat(64)].into(),
        };
        let idx = one_version("2.0.0", 'a', now);
        assert_eq!(auto_step(&idx, &[]), AutoStep::Queue("2.0.0".into()));
        assert_eq!(
            auto_step(&idx, &[known("1.0.0", false, 'x')]),
            AutoStep::Queue("2.0.0".into())
        );
        // Known already (signed, halted or waiting unchanged), or older than what is known.
        for k in [
            known("2.0.0", false, 'x'),
            known("2.0.0", true, 'a'),
            known("2.1.0", false, 'x'),
        ] {
            assert_eq!(auto_step(&idx, &[k]), AutoStep::Nothing);
        }
        assert_eq!(
            auto_step(&idx, &[known("2.0.0", true, 'b')]),
            AutoStep::Requeue("2.0.0".into())
        );
        // 2.1.0 waited and is gone while 2.0.0 is still listed.
        assert_eq!(
            auto_step(&idx, &[known("2.1.0", true, 'b')]),
            AutoStep::Withdraw("2.1.0".into())
        );
        // It only fell off the end of the list.
        assert_eq!(
            auto_step(&idx, &[known("1.0.0", true, 'b')]),
            AutoStep::Queue("2.0.0".into())
        );
    }
}
