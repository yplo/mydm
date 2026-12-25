// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Offline key tool, run as `mydmctl keytool <command>` (the `mdm-keytool` binary is a
//! compatibility alias for scripts). Offline trust-root tool (PLAN.md, "Key inventory and rotation";
//! docs/contracts/v1.md §4).
//!
//! The trust root never touches the server. Run this on an offline machine
//! with the root key on removable media or a hardware token:
//!
//! ```text
//! mdm-keytool root-new --version 1 --out root-1.json      # once, at setup (and for a successor root)
//! mdm-keytool manifest-show --in draft.json               # review what you are about to sign
//! mdm-keytool manifest-sign --key root-1.json --in draft.json --out signed.json
//! mdm-keytool release-key-new --version 1 --out release-1.json   # offline release key
//! mdm-keytool release-sign --key release-1.json --tenant <uuid> --version 0.2.0 \
//!     --package msi-x86_64=mydm-agent.msi --package deb-x86_64=mydm-agent.deb \
//!     --os msi-x86_64=windows:19045 --os deb-x86_64=ubuntu:22.04 --out release.json
//! ```
//!
//! `draft.json` comes from `GET /api/v1/key-manifests/draft`; `signed.json`
//! goes back with `POST /api/v1/key-manifests`. The server checks it against
//! the roots devices already trust and refuses anything else.
//!
//! Two-admin custody (2-of-N) is a procedure around this tool for now: the
//! root file is encrypted media held by one admin and unlocked with a second
//! admin present. PKCS#11 token support replaces the file in phase 9.

use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use mdm_core::envelope::{b64, unb64, Envelope, KeyManifest, KEY_MANIFEST_FORMAT};
use mdm_core::keys::{signing_kid, KeyRole, PayloadType};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize)]
struct RootFile {
    kid: String,
    /// `ed25519` (default, files from before dual signing) or `ml-dsa-65` (docs/contracts/v1.md §29).
    #[serde(default = "ed25519_alg")]
    alg: String,
    public_key: String,
    /// The 32-byte seed (Ed25519 seed, or ML-DSA-65's FIPS 204 seed), base64url. Keep offline.
    seed: String,
}

fn ed25519_alg() -> String {
    mdm_core::envelope::PRIMARY_ALG.into()
}

/// A new offline key of `role` and `--alg` (`ed25519` or `ml-dsa-65`).
fn new_key_file(args: &[String], role: KeyRole, version: i32) -> Result<RootFile> {
    let alg = arg(args, "--alg").unwrap_or_else(ed25519_alg);
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let pk = match alg.as_str() {
        a if a == mdm_core::pq::ALG => mdm_core::pq::MlDsaKey::from_seed(&seed).public_key(),
        a if a == mdm_core::envelope::PRIMARY_ALG => SigningKey::from_bytes(&seed)
            .verifying_key()
            .as_bytes()
            .to_vec(),
        other => bail!("--alg {other}: use ed25519 or ml-dsa-65"),
    };
    Ok(RootFile {
        kid: signing_kid(role, version, &pk),
        alg,
        public_key: b64(&pk),
        seed: b64(&seed),
    })
}

/// Sign with every `--key` given: the Ed25519 key signs the envelope, ML-DSA-65 keys add their
/// signatures (dual signing, §29). `want` checks each key file (e.g. its role).
fn sign_with_keys<T: Serialize>(
    args: &[String],
    t: PayloadType,
    payload: &T,
    want: impl Fn(&RootFile) -> Result<()>,
) -> Result<Envelope> {
    let mut files = vec![];
    for (i, a) in args.iter().enumerate() {
        if a == "--key" {
            let path = args.get(i + 1).context("--key FILE")?;
            let f: RootFile = serde_json::from_slice(&std::fs::read(path)?)
                .with_context(|| format!("{path}: not a key file"))?;
            want(&f)?;
            files.push(f);
        }
    }
    let seed = |f: &RootFile| -> Result<[u8; 32]> {
        unb64(&f.seed)
            .and_then(|b| b.try_into().ok())
            .with_context(|| format!("bad seed in the key file of {}", f.kid))
    };
    let primary = files
        .iter()
        .find(|f| f.alg == mdm_core::envelope::PRIMARY_ALG)
        .context("one --key must be an Ed25519 key (it makes the signature every agent checks)")?;
    let sk = SigningKey::from_bytes(&seed(primary)?);
    if b64(sk.verifying_key().as_bytes()) != primary.public_key {
        bail!("key file {} is inconsistent", primary.kid);
    }
    let mut env = Envelope::sign(t, &primary.kid, &sk, payload)?;
    for f in files.iter().filter(|f| f.alg == mdm_core::pq::ALG) {
        let k = mdm_core::pq::MlDsaKey::from_seed(&seed(f)?);
        if b64(&k.public_key()) != f.public_key {
            bail!("key file {} is inconsistent", f.kid);
        }
        env.add_mldsa(&f.kid, &k)?;
    }
    Ok(env)
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn need(args: &[String], name: &str) -> Result<String> {
    arg(args, name).with_context(|| format!("missing {name}"))
}

pub const USAGE: &str = "usage: mydmctl keytool root-new --version N [--alg ed25519|ml-dsa-65] --out FILE | manifest-show --in DRAFT | manifest-sign --key ROOT [--key PQ-ROOT] --in DRAFT --out FILE
       mydmctl keytool release-key-new --version N [--alg ed25519|ml-dsa-65] --out FILE | release-sign --key RELEASE [--key PQ-RELEASE] --tenant UUID --version X.Y.Z --package FLAVOUR=FILE... [--os FLAVOUR=ID[:MIN[:MAX]]...] [--days 90] [--notes TEXT] [--headless-only] --out FILE
       mydmctl keytool release-sign --key RELEASE --tenant UUID --version X.Y.Z --from-index agent-index.json [--index-keys KID:PUB] --out FILE
       mydmctl keytool index-key-new --kid index-1 --out FILE | index-make --version X.Y.Z --dir DIR --base-url URL --serial N [--prev OLD-INDEX] [--keep 5] [--image REPO --digest sha256:HEX] [--min-from X.Y.Z] [--days 120] [--complete [--without FLAVOUR]] --out agent-index.json
       mydmctl keytool index-sign (--key FILE | --key-env VAR) --in agent-index.json [--out agent-index.json.sig]
       mydmctl keytool backup-key-new --kid backup-1 --out FILE
       mydmctl keytool ca-root-new --out ROOT-CA.json [--name NAME] [--organization ORG] [--country CC] [--key-type ecdsa-p384|rsa-4096] [--years 15] | ca-root-next --key OLD-ROOT-CA.json --out NEW-ROOT-CA.json [--years 15] | ca-sign-intermediate --key ROOT-CA.json --csr CSR.pem --out CERT.pem [--years 5]
       mydmctl keytool kit-open --in RECOVERY-KIT.age --out DIR   (passphrase on standard input, or MYDMCTL_KIT_PASSPHRASE)";

/// Wrong usage: the command line was not understood (`mydmctl keytool` and `mdm-keytool` exit 2).
#[derive(Debug)]
pub struct Usage;

impl std::fmt::Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(USAGE)
    }
}

impl std::error::Error for Usage {}

/// Run one offline command; `args` starts with the command name (`root-new`, `release-sign`…).
pub fn run(args: &[String]) -> Result<()> {
    let args = args.to_vec();
    match args.first().map(String::as_str) {
        Some("help" | "--help" | "-h") => {
            println!("{USAGE}");
            Ok(())
        }
        Some("root-new") => root_new(&args),
        Some("manifest-show") => {
            let m = read_manifest(&need(&args, "--in")?)?;
            eprintln!("{}", describe(&m));
            Ok(())
        }
        Some("manifest-sign") => manifest_sign(&args),
        Some("release-key-new") => release_key_new(&args),
        Some("release-sign") => release_sign(&args),
        Some("index-key-new") => index_key_new(&args),
        Some("backup-key-new") => backup_key_new(&args),
        Some("index-make") => index_make(&args),
        Some("index-sign") => index_sign(&args),
        Some("ca-root-new") => ca_root_new(&args),
        Some("ca-root-next") => ca_root_next(&args),
        Some("ca-sign-intermediate") => ca_sign_intermediate(&args),
        Some("kit-open") => kit_open(&args),
        _ => Err(Usage.into()),
    }
}

fn root_new(args: &[String]) -> Result<()> {
    let version: i32 = arg(args, "--version")
        .unwrap_or_else(|| "1".into())
        .parse()?;
    let out = PathBuf::from(need(args, "--out")?);
    if out.exists() {
        bail!("{} exists; refusing to overwrite a root key", out.display());
    }
    let file = new_key_file(args, KeyRole::TrustRoot, version)?;
    std::fs::write(&out, serde_json::to_vec_pretty(&file)?)?;
    // Print only the public half; register it with POST /api/v1/key-manifests/trust-roots.
    println!(
        "{}",
        serde_json::json!({"kid": file.kid, "algorithm": file.alg, "public_key": file.public_key})
    );
    Ok(())
}

/// A release signing key (role `release`, offline). Same file layout as a root; register the
/// public half with `POST /api/v1/key-manifests/offline-keys {"role":"release",...}`, then put it
/// in a key manifest and activate it like any key.
fn release_key_new(args: &[String]) -> Result<()> {
    let version: i32 = arg(args, "--version")
        .unwrap_or_else(|| "1".into())
        .parse()?;
    let out = PathBuf::from(need(args, "--out")?);
    if out.exists() {
        bail!(
            "{} exists; refusing to overwrite a release key",
            out.display()
        );
    }
    let file = new_key_file(args, KeyRole::Release, version)?;
    std::fs::write(&out, serde_json::to_vec_pretty(&file)?)?;
    println!(
        "{}",
        serde_json::json!({"kid": file.kid, "role": "release", "algorithm": file.alg, "public_key": file.public_key})
    );
    Ok(())
}

/// Sign an `agent_release@1` over the packages' SHA-256 (computed here from the files).
fn release_sign(args: &[String]) -> Result<()> {
    use sha2::{Digest, Sha256};
    need(args, "--key")?;
    let tenant: uuid::Uuid = need(args, "--tenant")?.parse().context("--tenant")?;
    let version = need(args, "--version")?;
    if mdm_core::release::parse_version(&version).is_none() {
        bail!("--version must look like 1.2.3");
    }
    let days: i64 = arg(args, "--days").unwrap_or_else(|| "90".into()).parse()?;
    let mut packages = vec![];
    for (i, a) in args.iter().enumerate() {
        if a != "--package" {
            continue;
        }
        let spec = args.get(i + 1).context("--package FLAVOUR=FILE")?;
        let (flavour, file) = spec.split_once('=').context("--package FLAVOUR=FILE")?;
        let bytes = std::fs::read(file).with_context(|| format!("reading {file}"))?;
        packages.push(mdm_core::release::ReleasePackage {
            flavour: flavour.to_string(),
            sha256: hex::encode(Sha256::digest(&bytes)),
            size: bytes.len() as u64,
            os: vec![],
        });
    }
    // --os FLAVOUR=ID[:MIN[:MAX]], repeatable: which OS versions each package supports.
    for (i, a) in args.iter().enumerate() {
        if a != "--os" {
            continue;
        }
        let spec = args.get(i + 1).context("--os FLAVOUR=ID[:MIN[:MAX]]")?;
        let (flavour, req) = spec
            .split_once('=')
            .context("--os FLAVOUR=ID[:MIN[:MAX]]")?;
        let mut it = req.split(':');
        let id = it
            .next()
            .filter(|s| !s.is_empty())
            .context("--os needs an OS id")?;
        let opt = |s: Option<&str>| s.filter(|s| !s.is_empty()).map(String::from);
        let r = mdm_core::release::OsRequirement {
            id: id.to_string(),
            min_version: opt(it.next()),
            max_version: opt(it.next()),
        };
        packages
            .iter_mut()
            .find(|p| p.flavour == flavour)
            .with_context(|| format!("--os {flavour}: no --package with that flavour"))?
            .os
            .push(r);
    }
    // --from-index FILE: the packages of --version as the publisher's agent index lists them
    // (hash, size, OS limits), so signing needs no package files. With --index-keys the index's
    // signature (FILE.sig) is checked first.
    if let Some(path) = arg(args, "--from-index") {
        let bytes = std::fs::read(&path).with_context(|| format!("reading {path}"))?;
        let idx: mdm_core::updates::AgentIndex = match arg(args, "--index-keys") {
            Some(keys) => {
                let keys =
                    mdm_core::updates::parse_publisher_keys(&keys).map_err(anyhow::Error::msg)?;
                let sig: mdm_core::updates::IndexSignature = serde_json::from_slice(
                    &std::fs::read(format!("{path}.sig"))
                        .context("reading the .sig next to the index")?,
                )?;
                mdm_core::updates::open_index(&bytes, &sig, &keys, None, chrono::Utc::now())?
            }
            None => serde_json::from_slice(&bytes).context("not an agent index")?,
        };
        let rel = idx
            .agents
            .iter()
            .find(|r| r.version == version)
            .with_context(|| format!("the index has no agent {version}"))?;
        for p in &rel.packages {
            packages.push(mdm_core::release::ReleasePackage {
                flavour: p.flavour.clone(),
                sha256: p.sha256.clone(),
                size: p.size,
                os: p.os.clone(),
            });
        }
    }
    if packages.is_empty() {
        bail!("at least one --package FLAVOUR=FILE (or --from-index)");
    }
    let now = chrono::Utc::now();
    let release = mdm_core::release::AgentRelease {
        format: mdm_core::release::RELEASE_FORMAT.into(),
        tenant_id: tenant,
        version,
        issued_at: now,
        expires_at: now + chrono::Duration::days(days),
        packages,
        notes: arg(args, "--notes"),
    };
    // A desktop device updating from a release without its add-on would lose its tray (rollout
    // is per device, not per package), so deb/rpm/suse agents ship with mdm-agent-desktop.
    let missing = release.missing_desktop_addons();
    if !missing.is_empty() {
        if args.iter().any(|a| a == "--headless-only") {
            eprintln!(
                "warning: no desktop add-on for {}; desktop devices updating from this release lose their tray",
                missing.join(", ")
            );
        } else {
            bail!(
                "no desktop add-on (<kind>-desktop-<arch>) for {}: add --package for it, or pass --headless-only (lab releases)",
                missing.join(", ")
            );
        }
    }
    let env = sign_with_keys(args, PayloadType::AgentRelease, &release, |k| {
        if !k.kid.starts_with("release-") {
            bail!("{} is not a release key", k.kid);
        }
        Ok(())
    })?;
    std::fs::write(need(args, "--out")?, serde_json::to_vec_pretty(&env)?)?;
    eprintln!(
        "signed agent {} for tenant {} ({} packages) with {}",
        release.version,
        release.tenant_id,
        release.packages.len(),
        std::iter::once(env.kid.clone())
            .chain(env.sigs.iter().map(|x| x.kid.clone()))
            .collect::<Vec<_>>()
            .join(" and ")
    );
    Ok(())
}

/// The publisher's index signing key (agent-index.json.sig). Not a tenant key: it only tells
/// servers which package downloads to accept. Prints the value for the setting `agent_source.keys`.
fn index_key_new(args: &[String]) -> Result<()> {
    let kid = arg(args, "--kid").unwrap_or_else(|| "index-1".into());
    let out = PathBuf::from(need(args, "--out")?);
    if out.exists() {
        bail!(
            "{} exists; refusing to overwrite an index key",
            out.display()
        );
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let pk = SigningKey::from_bytes(&seed).verifying_key();
    let file = RootFile {
        kid: kid.clone(),
        alg: ed25519_alg(),
        public_key: b64(pk.as_bytes()),
        seed: b64(&seed),
    };
    std::fs::write(&out, serde_json::to_vec_pretty(&file)?)?;
    println!("agent_source.keys = {kid}:{}", file.public_key);
    eprintln!(
        "CI secret MDM_INDEX_KEY = the whole file {} (keep it out of the repository)",
        out.display()
    );
    Ok(())
}

/// A backup key (docs/design/backup-upgrade-and-rollback.md): an age X25519 key pair. The file
/// holds the private key and stays offline; the public half goes into `MDM_BACKUP_RECIPIENTS`.
fn backup_key_new(args: &[String]) -> Result<()> {
    let kid = arg(args, "--kid").unwrap_or_else(|| "backup-1".into());
    let out = PathBuf::from(need(args, "--out")?);
    if out.exists() {
        bail!(
            "{} exists; refusing to overwrite a backup key",
            out.display()
        );
    }
    let (file, public) = mdm_backup::new_key(&kid)?;
    write_private(&out, file.as_bytes())?;
    println!("MDM_BACKUP_RECIPIENTS = {kid}:{public}");
    eprintln!(
        "keep {} offline: every backup encrypted to {kid} needs it to be restored",
        out.display()
    );
    Ok(())
}

/// Turns a recovery kit from the console's key setup (`recovery_kit@1`, an age file) back into the
/// files the other commands use: `root-<version>.json` per trust root (`root-pq-<version>.json`
/// for ML-DSA), `root-ca.json`, `root-ca-rsa.json`, `root-ca-2.json` and so on for roots made later
/// to replace one of them, `release-<version>.json`. The passphrase never goes on the command
/// line (process lists): it comes from `MYDMCTL_KIT_PASSPHRASE` or the first line of standard input.
fn kit_open(args: &[String]) -> Result<()> {
    let file = std::fs::read(need(args, "--in")?)?;
    let dir = PathBuf::from(need(args, "--out")?);
    let pass = match std::env::var("MYDMCTL_KIT_PASSPHRASE") {
        Ok(p) => p,
        Err(_) => {
            eprint!("recovery kit passphrase: ");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            line.trim_end_matches(['\r', '\n']).to_string()
        }
    };
    let kit = mdm_ceremony::kit::open(&file, &pass)?;
    std::fs::create_dir_all(&dir)?;
    let written = kit_files(&kit)?;
    for (name, _) in &written {
        if dir.join(name).exists() {
            bail!(
                "{} exists; refusing to overwrite a key",
                dir.join(name).display()
            );
        }
    }
    for (name, data) in &written {
        write_private(&dir.join(name), data)?;
        eprintln!("wrote {}", dir.join(name).display());
    }
    eprintln!(
        "trust root {}, root CA {}: keep these files offline",
        kit.fingerprints.trust_root,
        kit.root_cas()
            .map(|r| r.sha256.as_str())
            .collect::<Vec<_>>()
            .join(" and ")
    );
    Ok(())
}

/// The files a kit holds, by name.
fn kit_files(kit: &mdm_ceremony::kit::Kit) -> Result<Vec<(String, Vec<u8>)>> {
    let version = |kid: &str| kid.split('-').nth(1).unwrap_or("1").to_string();
    let mut written = vec![];
    for k in &kit.trust_roots {
        let pq = if k.alg == mdm_core::pq::ALG {
            "pq-"
        } else {
            ""
        };
        written.push((
            format!("root-{pq}{}.json", version(&k.kid)),
            serde_json::to_vec_pretty(k)?,
        ));
    }
    for k in &kit.release_keys {
        let pq = if k.alg == mdm_core::pq::ALG {
            "pq-"
        } else {
            ""
        };
        written.push((
            format!("release-{pq}{}.json", version(&k.kid)),
            serde_json::to_vec_pretty(k)?,
        ));
    }
    if let Some(ca) = &kit.root_ca {
        written.push(("root-ca.json".into(), serde_json::to_vec_pretty(ca)?));
    }
    if let Some(ca) = &kit.root_ca_rsa {
        written.push(("root-ca-rsa.json".into(), serde_json::to_vec_pretty(ca)?));
    }
    for (i, ca) in kit.next_root_cas.iter().enumerate() {
        written.push((
            format!("root-ca-{}.json", i + 2),
            serde_json::to_vec_pretty(ca)?,
        ));
    }
    Ok(written)
}

/// Write a private key file readable only by its owner (where the OS has modes).
fn write_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    use std::io::Write;
    o.open(path)?.write_all(data)?;
    Ok(())
}

/// The package kind and architecture of a release file. The names the build writes are in
/// `schema/agents/variants.json`; the ones releases up to 26.12.16 used still count:
/// `mydm-agent-<v>-<arch>.msi`, `mydm-agent_<v>_<debarch>.deb`, `mydm-agent-<v>-1.<arch>.rpm`,
/// `mydm-agent-<v>-<arch>` (static), `mydm-agent-<v>-freebsd-<arch>.pkg` (FreeBSD). Anything else (the tray, checksums) is not an agent package.
fn flavour_of(name: &str, version: &str) -> Option<String> {
    if let Some(v) = mdm_core::updates::variant_files(version)
        .into_iter()
        .find(|v| v.file == name)
    {
        return (!v.download_only).then_some(v.flavour);
    }
    // Matched below without the "my" (one set of patterns for agent and desktop add-on).
    let renamed = format!("mdm-agent{}", name.strip_prefix("mydm-agent")?);
    let name = renamed.as_str();
    let deb_arch = |a: &str| {
        match a {
            "amd64" => "x86_64",
            "arm64" => "aarch64",
            "i386" => "i686",
            other => other,
        }
        .to_string()
    };
    // The desktop add-on (`mdm-agent-desktop`) is `<deb|rpm>-desktop-<arch>`.
    if let Some(rest) = name.strip_prefix(&format!("mdm-agent-desktop_{version}_")) {
        let f = format!("deb-desktop-{}", deb_arch(rest.strip_suffix(".deb")?));
        return mdm_core::updates::valid_flavour(&f).then_some(f);
    }
    if let Some(rest) = name.strip_prefix(&format!("mdm-agent-desktop-{version}-")) {
        let arch = rest.strip_suffix(".rpm")?.rsplit('.').next()?;
        let f = format!("rpm-desktop-{arch}");
        return mdm_core::updates::valid_flavour(&f).then_some(f);
    }
    let f = if let Some(rest) = name.strip_prefix(&format!("mdm-agent_{version}_")) {
        format!("deb-{}", deb_arch(rest.strip_suffix(".deb")?))
    } else {
        let rest = name.strip_prefix(&format!("mdm-agent-{version}-"))?;
        if let Some(a) = rest.strip_suffix(".msi") {
            // The Windows 7, 8 and 8.1 build: mydm-agent-<v>-win7-<arch>.msi = msi-win7_<arch>.
            match a.strip_prefix("win7-") {
                Some(arch) => format!("msi-win7_{arch}"),
                None => format!("msi-{a}"),
            }
        } else if let Some(a) = rest.strip_suffix(".pkg") {
            format!("pkg-{}", a.strip_prefix("freebsd-")?)
        } else if let Some(r) = rest.strip_suffix(".rpm") {
            let arch = r.rsplit('.').next()?;
            if r.contains(".suse.") || r.contains(".sles.") {
                format!("suse-{arch}")
            } else {
                format!("rpm-{arch}")
            }
        } else if !rest.contains('.') {
            format!("static-{rest}")
        } else {
            return None;
        }
    };
    mdm_core::updates::valid_flavour(&f).then_some(f)
}

/// Build the agent index for a release from its package files, keeping the newest `--keep`
/// earlier versions from `--prev` (so devices on an OS a new agent dropped still find theirs).
/// `--complete`: refuse when a file of `schema/agents/variants.json` is missing, so a release
/// never goes out without one of its agents; `--without FLAVOUR` accepts that one's absence.
fn index_make(args: &[String]) -> Result<()> {
    use mdm_core::updates::{AgentIndex, IndexPackage, IndexRelease, ServerImage, INDEX_FORMAT};
    use sha2::{Digest, Sha256};
    let version = need(args, "--version")?;
    if mdm_core::release::parse_version(&version).is_none() {
        bail!("--version must look like 1.2.3");
    }
    let dir = PathBuf::from(need(args, "--dir")?);
    let base = need(args, "--base-url")?;
    let base = base.trim_end_matches('/');
    if !base.starts_with("https://") {
        bail!("--base-url must be https://");
    }
    let serial: u64 = need(args, "--serial")?.parse().context("--serial")?;
    let keep: usize = arg(args, "--keep").unwrap_or_else(|| "5".into()).parse()?;
    let days: i64 = arg(args, "--days")
        .unwrap_or_else(|| "120".into())
        .parse()?;
    let mut names: Vec<String> = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    let variants = mdm_core::updates::variant_files(&version);
    if args.iter().any(|a| a == "--complete") {
        let without = arg(args, "--without");
        let missing: Vec<&str> = variants
            .iter()
            .filter(|v| Some(&v.flavour) != without.as_ref())
            .map(|v| v.file.as_str())
            .filter(|f| !names.iter().any(|n| n == f))
            .collect();
        if !missing.is_empty() {
            bail!(
                "the release is not complete, missing: {}",
                missing.join(", ")
            );
        }
    }
    let mut packages: Vec<IndexPackage> = vec![];
    let mut other_downloads = vec![];
    for n in &names {
        let flavour = flavour_of(n, &version);
        // By key too, so a file with an older name gets its platform and systems as well.
        let variant = variants
            .iter()
            .find(|v| v.file == *n || Some(&v.flavour) == flavour.as_ref());
        let download_only = variant.is_some_and(|v| v.download_only);
        let Some(flavour) = flavour.or_else(|| variant.map(|v| v.flavour.clone())) else {
            continue;
        };
        if packages.iter().any(|p| p.flavour == flavour) {
            bail!("two files for {flavour} in {}: {n}", dir.display());
        }
        let bytes = std::fs::read(dir.join(n))?;
        let p = IndexPackage {
            flavour,
            sha256: hex::encode(Sha256::digest(&bytes)),
            size: bytes.len() as u64,
            url: format!("{base}/{n}"),
            os: vec![],
            platform: variant.map(|v| v.platform.clone()),
            arch: variant.map(|v| v.arch.clone()),
            supports: variant.map(|v| v.supports.clone()).unwrap_or_default(),
            note: variant.and_then(|v| v.note.clone()),
        };
        if download_only {
            other_downloads.push(p);
        } else {
            packages.push(p);
        }
    }
    if packages.is_empty() {
        bail!("no agent packages for {version} in {}", dir.display());
    }
    let now = chrono::Utc::now();
    let prev: Option<AgentIndex> = match arg(args, "--prev") {
        Some(p) if std::path::Path::new(&p).exists() => Some(
            serde_json::from_slice(&std::fs::read(&p)?).context("--prev is not an agent index")?,
        ),
        _ => None,
    };
    if let Some(p) = &prev {
        if p.serial >= serial {
            bail!(
                "--serial must be higher than the previous index's {}",
                p.serial
            );
        }
    }
    let mut agents = vec![IndexRelease {
        version: version.clone(),
        published_at: Some(now),
        packages,
        other_downloads,
        notes: arg(args, "--notes"),
    }];
    let mut server = vec![];
    if let Some(image) = arg(args, "--image") {
        server.push(ServerImage {
            version: version.clone(),
            image,
            digest: need(args, "--digest")?,
            min_from: arg(args, "--min-from"),
            published_at: Some(now),
            notes: arg(args, "--notes"),
        });
    }
    if let Some(p) = prev {
        agents.extend(
            p.agents
                .into_iter()
                .filter(|r| r.version != version)
                .take(keep),
        );
        server.extend(
            p.server
                .into_iter()
                .filter(|s| s.version != version)
                .take(keep),
        );
    }
    let idx = AgentIndex {
        format: INDEX_FORMAT.into(),
        serial,
        published_at: now,
        expires_at: now + chrono::Duration::days(days),
        agents,
        server,
    };
    std::fs::write(need(args, "--out")?, serde_json::to_vec_pretty(&idx)?)?;
    eprintln!(
        "agent index {serial}: {} with {} packages, {} earlier versions",
        version,
        idx.agents[0].packages.len(),
        idx.agents.len() - 1
    );
    Ok(())
}

/// Sign agent-index.json with the publisher key: a file (`--key`) or, in CI, an environment
/// variable holding the key file's JSON (`--key-env MDM_INDEX_KEY`).
fn index_sign(args: &[String]) -> Result<()> {
    let raw = match (arg(args, "--key"), arg(args, "--key-env")) {
        (Some(f), _) => std::fs::read(f)?,
        (None, Some(var)) => std::env::var(&var)
            .with_context(|| format!("{var} is not set"))?
            .into_bytes(),
        _ => bail!("--key FILE or --key-env VAR"),
    };
    let key: RootFile = serde_json::from_slice(&raw).context("not an index key file")?;
    let seed: [u8; 32] = unb64(&key.seed)
        .and_then(|b| b.try_into().ok())
        .context("bad seed in key file")?;
    let sk = SigningKey::from_bytes(&seed);
    let input = need(args, "--in")?;
    let bytes = std::fs::read(&input)?;
    let idx: mdm_core::updates::AgentIndex =
        serde_json::from_slice(&bytes).context("not an agent index")?;
    if idx.format != mdm_core::updates::INDEX_FORMAT {
        bail!("not an agent_index@1");
    }
    let sig = mdm_core::updates::sign_index(&bytes, &key.kid, &sk);
    let out = arg(args, "--out").unwrap_or_else(|| format!("{input}.sig"));
    std::fs::write(&out, serde_json::to_vec(&sig)?)?;
    eprintln!("signed agent index {} with {}", idx.serial, key.kid);
    Ok(())
}

fn read_manifest(path: &str) -> Result<KeyManifest> {
    let m: KeyManifest =
        serde_json::from_slice(&std::fs::read(path)?).context("not a key manifest draft")?;
    if m.format != KEY_MANIFEST_FORMAT {
        bail!("unsupported manifest format {}", m.format);
    }
    if m.keys.iter().any(|k| k.role == KeyRole::TrustRoot) {
        bail!("draft lists a trust root among signing keys");
    }
    Ok(m)
}

fn describe(m: &KeyManifest) -> String {
    let mut s = format!(
        "key manifest v{} for tenant {}\n trust roots:\n",
        m.version, m.tenant_id
    );
    for r in &m.trust_roots {
        s += &format!("  {} {:?}\n", r.kid, r.status);
    }
    s += " keys:\n";
    for k in &m.keys {
        s += &format!(
            "  {} {:?} {:?} until {}\n",
            k.kid, k.role, k.status, k.valid_until
        );
    }
    s += &format!(" revoked: {:?}", m.revoked);
    if !m.require_algs.is_empty() {
        s += &format!(
            "
 requires signatures of: {:?} (agents refuse payloads without them)",
            m.require_algs
        );
    }
    s
}

fn manifest_sign(args: &[String]) -> Result<()> {
    need(args, "--key")?;
    let m = read_manifest(&need(args, "--in")?)?;
    eprintln!("{}", describe(&m));
    let env = sign_with_keys(args, PayloadType::KeyManifest, &m, |root| {
        if !root.kid.starts_with("trust_root-") && !root.kid.starts_with("root-") {
            eprintln!("note: {} doesn't look like a trust root", root.kid);
        }
        if !m.trust_roots.iter().any(|r| r.kid == root.kid) && m.version > 1 {
            eprintln!(
                "note: this manifest drops the signing root {} (final step of a root rotation)",
                root.kid
            );
        }
        Ok(())
    })?;
    std::fs::write(need(args, "--out")?, serde_json::to_vec_pretty(&env)?)?;
    Ok(())
}

/// Offline root CA for the X.509 hierarchy (PLAN.md, "Built-in certificate authority"). Kept apart
/// from the Ed25519 trust root: a leaked TLS key can't forge a policy, and the reverse.
#[derive(Serialize, Deserialize)]
struct RootCaFile {
    certificate_pem: String,
    sha256: String,
    /// PKCS#8 private key, base64url. Keep this file offline.
    key: String,
}

fn ca_root_new(args: &[String]) -> Result<()> {
    let out = PathBuf::from(need(args, "--out")?);
    if out.exists() {
        bail!("{} exists; refusing to overwrite a root key", out.display());
    }
    let name = arg(args, "--name").unwrap_or_else(|| "MyDM Root CA".into());
    let years: i64 = arg(args, "--years")
        .unwrap_or_else(|| "15".into())
        .parse()?;
    // O of the root and, through the Organization setting, of its intermediates.
    let (org, country) = (arg(args, "--organization"), arg(args, "--country"));
    if country.is_some() && mdm_pki::country_code(country.as_deref()).is_none() {
        anyhow::bail!("--country takes a two-letter code, e.g. SG");
    }
    let org = mdm_pki::Org {
        name: org.as_deref(),
        country: country.as_deref(),
    };
    let key_type = match arg(args, "--key-type") {
        None => mdm_pki::KeyType::EcdsaP384,
        Some(k) => mdm_pki::KeyType::parse(&k)
            .ok_or_else(|| anyhow::anyhow!("--key-type is ecdsa-p384, rsa-4096 or ecdsa-p256"))?,
    };
    let (cert, key) = mdm_pki::new_root_for(&name, org, key_type, years)?;
    let f = RootCaFile {
        certificate_pem: mdm_pki::der_to_pem(&cert),
        sha256: mdm_pki::sha256_hex(&cert),
        key: b64(&key),
    };
    std::fs::write(&out, serde_json::to_vec_pretty(&f)?)?;
    // Public half: register with POST /api/v1/pki/roots; the sha256 is the devices' pin.
    println!(
        "{}",
        serde_json::json!({"certificate_pem": f.certificate_pem, "sha256": f.sha256})
    );
    Ok(())
}

/// The next root of a rotation, cross-signed by the one in `--key` (docs/design/root-ca-rotation.md).
fn ca_root_next(args: &[String]) -> Result<()> {
    let old: RootCaFile = serde_json::from_slice(&std::fs::read(need(args, "--key")?)?)?;
    let out = PathBuf::from(need(args, "--out")?);
    if out.exists() {
        bail!("{} exists; refusing to overwrite a root key", out.display());
    }
    let years: i64 = arg(args, "--years")
        .unwrap_or_else(|| "15".into())
        .parse()?;
    let next = mdm_pki::next_root(
        &mdm_pki::pem_to_der(&old.certificate_pem)?,
        &unb64(&old.key).context("bad key in root file")?,
        years,
    )?;
    let f = RootCaFile {
        certificate_pem: mdm_pki::der_to_pem(&next.cert),
        sha256: mdm_pki::sha256_hex(&next.cert),
        key: b64(&next.key),
    };
    std::fs::write(&out, serde_json::to_vec_pretty(&f)?)?;
    // Public halves only: the body of POST /api/v1/pki/roots.
    println!(
        "{}",
        serde_json::json!({
            "certificate_pem": f.certificate_pem,
            "cross_certificate_pem": mdm_pki::der_to_pem(&next.cross),
            "sha256": f.sha256,
        })
    );
    Ok(())
}

fn ca_sign_intermediate(args: &[String]) -> Result<()> {
    let root: RootCaFile = serde_json::from_slice(&std::fs::read(need(args, "--key")?)?)?;
    let key = unb64(&root.key).context("bad key in root file")?;
    let cert = mdm_pki::pem_to_der(&root.certificate_pem)?;
    let csr_text = std::fs::read_to_string(need(args, "--csr")?)?;
    let csr = pem_body(&csr_text).context("CSR is not PEM")?;
    let years: i64 = arg(args, "--years").unwrap_or_else(|| "5".into()).parse()?;
    let signed = mdm_pki::sign_intermediate(&cert, &key, &csr, years)?;
    let info = mdm_pki::inspect(&signed)?;
    eprintln!(
        "signed intermediate: {} (until {})",
        info.subject, info.not_after
    );
    std::fs::write(need(args, "--out")?, mdm_pki::der_to_pem(&signed))?;
    Ok(())
}

/// DER inside a PEM block of any label.
fn pem_body(text: &str) -> Option<Vec<u8>> {
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    std_b64(&body)
}

fn std_b64(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_end_matches('=');
    unb64(&s.replace('+', "-").replace('/', "_"))
}

#[cfg(test)]
mod tests {
    /// `kit-open` writes every key of a kit: the RSA root and roots made later too.
    #[test]
    fn kit_open_writes_every_root() {
        use mdm_ceremony::{ca, kit::Kit};
        let first = ca::new_root("R", 20).unwrap();
        let rsa_like = ca::new_root("R (RSA)", 20).unwrap();
        let next = ca::next_root_ca(&first, 20).unwrap();
        let kit = Kit::new("t", Default::default(), vec![], Some(first.clone()), vec![])
            .with_rsa_root(Some(rsa_like.clone()))
            .with_next_root(next.clone(), "t2")
            .unwrap();
        let files = super::kit_files(&kit).unwrap();
        let sha = |f: &(String, Vec<u8>)| {
            let r: super::RootCaFile = serde_json::from_slice(&f.1).unwrap();
            (f.0.clone(), r.sha256)
        };
        assert_eq!(
            files.iter().map(sha).collect::<Vec<_>>(),
            [
                ("root-ca.json".to_string(), first.sha256),
                ("root-ca-rsa.json".to_string(), rsa_like.sha256),
                ("root-ca-2.json".to_string(), next.sha256),
            ]
        );
    }

    /// Dual signing offline (docs/contracts/v1.md §29): an Ed25519 and an ML-DSA-65 root made by
    /// `root-new`, a manifest signed with both by `manifest-sign`, accepted by a verifier whose
    /// held manifest requires ML-DSA; signed with the Ed25519 root alone it is refused.
    #[test]
    fn manifest_sign_with_both_roots() {
        use mdm_core::envelope::{Envelope, KeyManifest, RootKey, TrustStore, VerifyError};
        use mdm_core::keys::KeyStatus;
        let dir = std::env::temp_dir().join(format!("mdm-keytool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().to_string();
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        super::run(&a(&["root-new", "--version", "1", "--out", &p("r1.json")])).unwrap();
        super::run(&a(&[
            "root-new",
            "--version",
            "2",
            "--alg",
            "ml-dsa-65",
            "--out",
            &p("r2.json"),
        ]))
        .unwrap();
        let read = |n: &str| -> super::RootFile {
            serde_json::from_slice(&std::fs::read(p(n)).unwrap()).unwrap()
        };
        let (r1, r2) = (read("r1.json"), read("r2.json"));
        assert_eq!((r1.alg.as_str(), r2.alg.as_str()), ("ed25519", "ml-dsa-65"));
        let roots: Vec<RootKey> = [&r1, &r2]
            .iter()
            .map(|r| RootKey {
                kid: r.kid.clone(),
                alg: r.alg.clone(),
                public_key: r.public_key.clone(),
                status: KeyStatus::Active,
            })
            .collect();
        let draft = |v: i64| KeyManifest {
            format: mdm_core::envelope::KEY_MANIFEST_FORMAT.into(),
            tenant_id: mdm_core::DEFAULT_TENANT_ID,
            version: v,
            issued_at: "2026-12-04T00:00:00Z".parse().unwrap(),
            trust_roots: roots.clone(),
            keys: vec![],
            revoked: vec![],
            require_algs: vec!["ml-dsa-65".into()],
        };
        for v in [1, 2] {
            std::fs::write(
                p(&format!("d{v}.json")),
                serde_json::to_vec(&draft(v)).unwrap(),
            )
            .unwrap();
        }
        super::run(&a(&[
            "manifest-sign",
            "--key",
            &p("r1.json"),
            "--key",
            &p("r2.json"),
            "--in",
            &p("d1.json"),
            "--out",
            &p("m1.json"),
        ]))
        .unwrap();
        super::run(&a(&[
            "manifest-sign",
            "--key",
            &p("r1.json"),
            "--in",
            &p("d2.json"),
            "--out",
            &p("m2.json"),
        ]))
        .unwrap();
        let env = |n: &str| -> Envelope {
            serde_json::from_slice(&std::fs::read(p(n)).unwrap()).unwrap()
        };
        let m1 = env("m1.json");
        assert_eq!((m1.kid.as_str(), m1.sigs.len()), (r1.kid.as_str(), 1));
        let mut store = TrustStore::new(mdm_core::DEFAULT_TENANT_ID, roots.clone());
        assert!(store.accept_manifest(&m1).unwrap());
        assert_eq!(
            store.accept_manifest(&env("m2.json")),
            Err(VerifyError::MissingSignature("ml-dsa-65".into()))
        );
        // An ML-DSA key alone can't sign: one --key must be Ed25519.
        assert!(super::run(&a(&[
            "manifest-sign",
            "--key",
            &p("r2.json"),
            "--in",
            &p("d2.json"),
            "--out",
            &p("m3.json")
        ]))
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A whole release by its file names: the index lists every variant with its systems, files
    /// servers don't fetch apart, and `--complete` names what is missing.
    #[test]
    fn index_make_states_platforms_and_checks_completeness() {
        use mdm_core::updates::{variant_files, AgentIndex};
        let dir = std::env::temp_dir().join(format!("mdm-index-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = variant_files("26.12.17");
        for f in &files {
            std::fs::write(dir.join(&f.file), &f.file).unwrap();
        }
        let out = dir.join("agent-index.json").to_string_lossy().to_string();
        let args: Vec<String> = [
            "index-make",
            "--version",
            "26.12.17",
            "--dir",
            &dir.to_string_lossy(),
            "--base-url",
            "https://example.org/r",
            "--serial",
            "1",
            "--complete",
            "--out",
            &out,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        super::run(&args).unwrap();
        let idx: AgentIndex = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        let r = &idx.agents[0];
        assert_eq!(r.packages.len() + r.other_downloads.len(), files.len());
        let win7 = r
            .packages
            .iter()
            .find(|p| p.flavour == "msi-win7_x86_64")
            .unwrap();
        assert_eq!(
            win7.url,
            "https://example.org/r/mydm-agent-26.12.17-windows7-x86_64.msi"
        );
        assert_eq!(win7.platform.as_deref(), Some("windows"));
        assert_eq!(win7.supports[0].min_version.as_deref(), Some("7601"));
        // Nothing here limits which devices a signed release updates.
        assert!(r.packages.iter().all(|p| p.os.is_empty()));
        assert!(r.other_downloads.iter().any(|p| p.flavour == "apk-any"));

        std::fs::remove_file(dir.join("mydm-agent-26.12.17-windows7-i686.msi")).unwrap();
        let e = super::run(&args).unwrap_err().to_string();
        assert!(e.contains("mydm-agent-26.12.17-windows7-i686.msi"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn release_file_names_map_to_flavours() {
        let f = |n| super::flavour_of(n, "0.5.0");
        for (name, key) in [
            ("mydm-agent-0.5.0-windows-x86_64.msi", "msi-x86_64"),
            ("mydm-agent-0.5.0-windows7-i686.msi", "msi-win7_i686"),
            ("mydm-agent-0.5.0-linux-aarch64.deb", "deb-aarch64"),
            ("mydm-agent-0.5.0-linux-x86_64.rpm", "rpm-x86_64"),
            (
                "mydm-agent-desktop-0.5.0-linux-i686.deb",
                "deb-desktop-i686",
            ),
            (
                "mydm-agent-desktop-0.5.0-linux-x86_64.rpm",
                "rpm-desktop-x86_64",
            ),
            ("mydm-agent-0.5.0-linux-x86_64", "static-x86_64"),
            ("mydm-agent-0.5.0-freebsd-i686.pkg", "pkg-i686"),
        ] {
            assert_eq!(f(name).as_deref(), Some(key), "{name}");
        }
        assert_eq!(f("mydm-tray-0.5.0-linux-x86_64"), None);
        assert_eq!(f("mydm-agent-0.5.0-android.apk"), None);
        // Names of releases up to 26.12.16.
        assert_eq!(
            f("mydm-agent-0.5.0-x86_64.msi").as_deref(),
            Some("msi-x86_64")
        );
        assert_eq!(f("mydm-agent-0.5.0-i686.msi").as_deref(), Some("msi-i686"));
        assert_eq!(
            f("mydm-agent-0.5.0-win7-x86_64.msi").as_deref(),
            Some("msi-win7_x86_64")
        );
        assert_eq!(
            f("mydm-agent_0.5.0_arm64.deb").as_deref(),
            Some("deb-aarch64")
        );
        assert_eq!(
            f("mydm-agent_0.5.0_amd64.deb").as_deref(),
            Some("deb-x86_64")
        );
        assert_eq!(
            f("mydm-agent-0.5.0-1.aarch64.rpm").as_deref(),
            Some("rpm-aarch64")
        );
        assert_eq!(
            f("mydm-agent-0.5.0-x86_64").as_deref(),
            Some("static-x86_64")
        );
        assert_eq!(
            f("mydm-agent-0.5.0-freebsd-aarch64.pkg").as_deref(),
            Some("pkg-aarch64")
        );
        assert_eq!(f("mydm-agent-0.5.0-x86_64.pkg"), None);
        assert_eq!(f("mdm-tray-0.5.0-x86_64"), None);
        // Names from before the baseline release are not agent packages any more.
        assert_eq!(f("mdm-agent-0.5.0-x86_64.msi"), None);
        assert_eq!(f("mydm-tray-0.5.0-x86_64"), None);
        assert_eq!(
            f("mydm-agent-0.5.0-x86_64.msi").as_deref(),
            Some("msi-x86_64")
        );
        assert_eq!(
            f("mydm-agent_0.5.0_amd64.deb").as_deref(),
            Some("deb-x86_64")
        );
        assert_eq!(
            f("mydm-agent-0.5.0-1.aarch64.rpm").as_deref(),
            Some("rpm-aarch64")
        );
        assert_eq!(f("mydm-agent-0.5.0-i686").as_deref(), Some("static-i686"));
        assert_eq!(
            f("mydm-agent-desktop_0.5.0_arm64.deb").as_deref(),
            Some("deb-desktop-aarch64")
        );
        assert_eq!(
            f("mydm-agent-desktop-0.5.0-1.x86_64.rpm").as_deref(),
            Some("rpm-desktop-x86_64")
        );
        assert_eq!(f("mymdm-agent-0.5.0-x86_64.msi"), None);
        assert_eq!(f("mydm-agent-0.4.0-x86_64.msi"), None);
        assert_eq!(f("SHA256SUMS"), None);
        assert_eq!(
            f("mydm-agent-desktop_0.5.0_arm64.deb").as_deref(),
            Some("deb-desktop-aarch64")
        );
        assert_eq!(
            f("mydm-agent-desktop-0.5.0-1.x86_64.rpm").as_deref(),
            Some("rpm-desktop-x86_64")
        );
    }
}
