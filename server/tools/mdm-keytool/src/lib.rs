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
    generate_key(args, |pk| signing_kid(role, version, pk))
}

/// A new key of `--alg`, named by `kid` from its public half.
fn generate_key(args: &[String], kid: impl FnOnce(&[u8]) -> String) -> Result<RootFile> {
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
        kid: kid(&pk),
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

pub const USAGE: &str = "usage: mydmctl keytool root-new --version N [--alg ed25519|ml-dsa-65] --out FILE | manifest-show --in DRAFT | manifest-sign --key ROOT [--key PQ-ROOT] --in DRAFT [--allow-publisher KID:PUB] --out FILE
       mydmctl keytool release-key-new --version N [--alg ed25519|ml-dsa-65] --out FILE | release-sign --key RELEASE [--key PQ-RELEASE] --tenant UUID --version X.Y.Z --package FLAVOUR=FILE... [--os FLAVOUR=ID[:MIN[:MAX]]...] [--days 90] [--notes TEXT] [--headless-only] --out FILE
       mydmctl keytool release-sign --key RELEASE --tenant UUID --version X.Y.Z --from-index agent-index.json [--index-keys KID:PUB [--index-pq-keys KID:PUB]] --out FILE
       mydmctl keytool index-key-new --kid index-1 [--alg ed25519|ml-dsa-65] --out FILE | index-make --version X.Y.Z --dir DIR --base-url URL --serial N [--prev OLD-INDEX] [--keep 5] [--image REPO --digest sha256:HEX] [--min-from X.Y.Z] [--days 120] [--complete [--without FLAVOUR]] --out agent-index.json
       mydmctl keytool index-sign (--key FILE | --key-env VAR) [--key PQ-FILE | --key-env PQ-VAR] --in agent-index.json [--out agent-index.json.sig]
       mydmctl keytool index-verify --in agent-index.json --index-keys KID:PUB [--index-pq-keys KID:PUB]
       mydmctl keytool backup-key-new --kid backup-1 --out FILE
       mydmctl keytool ca-root-new --out ROOT-CA.json [--name NAME] [--organization ORG] [--country CC] [--key-type ecdsa-p384|rsa-4096] [--years 15] | ca-root-next --key OLD-ROOT-CA.json --out NEW-ROOT-CA.json [--years 15] | ca-sign-intermediate --key ROOT-CA.json --csr CSR.pem --out CERT.pem [--years 5]
       mydmctl keytool kit-open --in RECOVERY-KIT.age --out DIR   (passphrase on standard input, or MYDMCTL_KIT_PASSPHRASE)
       mydmctl keytool kit-make --key ROOT-CA.json [--key ROOT.json] [--key RELEASE.json]... [--organization ORG] [--console-url URL] [--server-root SHA256|CERTIFICATE-FILE] --out RECOVERY-KIT.age   (passphrase the same way)";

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
        Some("index-verify") => index_verify(&args),
        Some("ca-root-new") => ca_root_new(&args),
        Some("ca-root-next") => ca_root_next(&args),
        Some("ca-sign-intermediate") => ca_sign_intermediate(&args),
        Some("kit-open") => kit_open(&args),
        Some("kit-make") => kit_make(&args),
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
    write_private(&out, &serde_json::to_vec_pretty(&file)?)?;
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
    write_private(&out, &serde_json::to_vec_pretty(&file)?)?;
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
    // signature (FILE.sig) is checked first, with --index-pq-keys the ML-DSA one (FILE.pq.sig) too.
    if let Some(path) = arg(args, "--from-index") {
        let checked = ["--index-keys", "--index-pq-keys"]
            .iter()
            .any(|k| args.iter().any(|a| a == k));
        let idx = if checked {
            open_signed_index(args, &path)?
        } else {
            let bytes = std::fs::read(&path).with_context(|| format!("reading {path}"))?;
            serde_json::from_slice::<mdm_core::updates::AgentIndex>(&bytes)
                .context("not an agent index")?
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

/// The publisher's index signing key (agent-index.json.sig, or agent-index.json.pq.sig with
/// `--alg ml-dsa-65`). Not a tenant key: it only tells servers which package downloads to accept.
/// Prints the value for the setting `agent_source.keys` or `agent_source.pq_keys`.
fn index_key_new(args: &[String]) -> Result<()> {
    let pq = arg(args, "--alg").as_deref() == Some(mdm_core::pq::ALG);
    let (setting, secret, default_kid) = if pq {
        ("agent_source.pq_keys", "MDM_INDEX_PQ_KEY", "index-pq-1")
    } else {
        ("agent_source.keys", "MDM_INDEX_KEY", "index-1")
    };
    let kid = arg(args, "--kid").unwrap_or_else(|| default_kid.into());
    let out = PathBuf::from(need(args, "--out")?);
    if out.exists() {
        bail!(
            "{} exists; refusing to overwrite an index key",
            out.display()
        );
    }
    let file = generate_key(args, |_| kid.clone())?;
    write_private(&out, &serde_json::to_vec_pretty(&file)?)?;
    println!("{setting} = {kid}:{}", file.public_key);
    eprintln!(
        "CI secret {secret} = the whole file {} (keep it out of the repository)",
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

/// A kit's passphrase, never from the command line (process lists): `MYDMCTL_KIT_PASSPHRASE`, else
/// typed without echo (`new`: twice, since a typing mistake would lock the kit for good), else the
/// first line of standard input.
fn kit_passphrase(new: bool) -> Result<String> {
    use std::io::IsTerminal;
    if let Ok(p) = std::env::var("MYDMCTL_KIT_PASSPHRASE") {
        return Ok(p);
    }
    if !std::io::stdin().is_terminal() {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_string());
    }
    let pass = rpassword::prompt_password("recovery kit passphrase: ")?;
    if new {
        if !mdm_ceremony::kit::passphrase_ok(&pass) {
            bail!(
                "the passphrase needs at least {} characters",
                mdm_ceremony::kit::MIN_PASSPHRASE
            );
        }
        if rpassword::prompt_password("passphrase again: ")? != pass {
            bail!("the passphrases don't match");
        }
    }
    Ok(pass)
}

/// Makes a recovery kit from the files `root-new`, `ca-root-new`, `ca-root-next` and
/// `release-key-new` wrote, so a server whose offline keys were made on the command line can sign
/// in the browser like one set up there. The key files stay as they are. `--server-root` (the
/// server's root CA certificate or its SHA-256, once per root in use) refuses to write a kit that
/// can't sign for that server.
fn kit_make(args: &[String]) -> Result<()> {
    let out = PathBuf::from(need(args, "--out")?);
    if out.exists() {
        bail!("{} exists; refusing to overwrite a kit", out.display());
    }
    let mut files = vec![];
    for (i, a) in args.iter().enumerate() {
        if a == "--key" {
            let path = args.get(i + 1).context("--key FILE")?;
            files.push(std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?);
        }
    }
    let server = mdm_ceremony::kit::Server {
        console_url: arg(args, "--console-url"),
        organization: arg(args, "--organization"),
        ..Default::default()
    };
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let kit = mdm_ceremony::kit::Kit::from_key_files(&now, server, &files)?;
    let roots = server_roots(args)?;
    for r in &roots {
        kit.check_signs(r)?;
    }
    let pass = kit_passphrase(true)?;
    let sealed = mdm_ceremony::kit::seal(&kit, &pass)?;
    // Opened again before it is written: a kit that doesn't open is worse than none.
    if mdm_ceremony::kit::open(&sealed, &pass)? != kit {
        bail!("the new kit doesn't open to the same keys");
    }
    write_private(&out, &sealed)?;
    eprintln!("wrote {}", out.display());
    if kit.trust_roots.is_empty() {
        eprintln!("no trust root in it: it can sign certificate authorities, not key manifests");
    }
    for r in kit.root_cas() {
        eprintln!("root CA {}", r.sha256);
    }
    if roots.is_empty() {
        eprintln!("not compared with a server: --server-root does that");
    } else {
        eprintln!("it can sign for the server with this root CA");
    }
    Ok(())
}

/// The SHA-256 of every `--server-root`: given as such, or of the root in a certificate file.
fn server_roots(args: &[String]) -> Result<Vec<String>> {
    let mut out = vec![];
    for (i, a) in args.iter().enumerate() {
        if a != "--server-root" {
            continue;
        }
        let v = args
            .get(i + 1)
            .context("--server-root SHA256|CERTIFICATE-FILE")?;
        let hex = v.trim().replace(':', "");
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            out.push(hex);
            continue;
        }
        let file = std::fs::read(v).with_context(|| format!("reading {v}"))?;
        let root = mdm_ceremony::formats::certificates(&file, None)?
            .into_iter()
            .find(|c| c.is_root)
            .with_context(|| format!("no root CA certificate in {v}"))?;
        out.push(root.sha256);
    }
    Ok(out)
}

/// Turns a recovery kit from the console's key setup (`recovery_kit@1`, an age file) back into the
/// files the other commands use: `root-<version>.json` per trust root (`root-pq-<version>.json`
/// for ML-DSA), `root-ca.json`, `root-ca-rsa.json`, `root-ca-2.json` and so on for roots made later
/// to replace one of them, `release-<version>.json`. The passphrase never goes on the command
/// line (process lists): it comes from `MYDMCTL_KIT_PASSPHRASE` or the first line of standard input.
fn kit_open(args: &[String]) -> Result<()> {
    let file = std::fs::read(need(args, "--in")?)?;
    let dir = PathBuf::from(need(args, "--out")?);
    let kit = mdm_ceremony::kit::open(&file, &kit_passphrase(false)?)?;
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

/// Write a new private file (a key, a kit) that only its owner can read. The rights are set while the
/// file is still empty. A drive without file rights, such as most USB sticks, gets the file with a
/// warning: whoever holds the stick can read it either way.
fn write_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut file = o
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    #[cfg(windows)]
    if !owner_only(path) {
        eprintln!(
            "other accounts may be able to read {}: Windows couldn't restrict it",
            path.display()
        );
    }
    file.write_all(data)?;
    Ok(())
}

/// Takes the folder's inherited rights off a file and gives it to the person running this alone.
#[cfg(windows)]
fn owner_only(path: &std::path::Path) -> bool {
    let var = |n: &str| std::env::var(n).unwrap_or_default();
    let user = var("USERNAME");
    if user.is_empty() {
        return false;
    }
    let who = match var("USERDOMAIN") {
        d if d.is_empty() => user,
        d => format!("{d}\\{user}"),
    };
    std::process::Command::new(format!("{}\\System32\\icacls.exe", var("SystemRoot")))
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &format!("{who}:F")])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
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

/// The index keys named on the command line: every `--key FILE` and, in CI, every `--key-env VAR`
/// (an environment variable holding the key file's JSON, `--key-env MDM_INDEX_KEY`).
fn index_key_files(args: &[String]) -> Result<Vec<RootFile>> {
    let mut out: Vec<RootFile> = vec![];
    for (i, a) in args.iter().enumerate() {
        let raw = match a.as_str() {
            "--key" => {
                let path = args.get(i + 1).context("--key FILE")?;
                std::fs::read(path).with_context(|| format!("reading {path}"))?
            }
            "--key-env" => {
                let var = args.get(i + 1).context("--key-env VAR")?;
                std::env::var(var)
                    .with_context(|| format!("{var} is not set"))?
                    .into_bytes()
            }
            _ => continue,
        };
        // No detail of a file that may hold a private key.
        let f: RootFile =
            serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("not an index key file"))?;
        if out.iter().any(|o| o.alg == f.alg) {
            bail!("two {} keys: an index takes one of each algorithm", f.alg);
        }
        out.push(f);
    }
    if out.is_empty() {
        bail!("--key FILE or --key-env VAR");
    }
    Ok(out)
}

/// Sign agent-index.json with the publisher's keys, one per algorithm: the Ed25519 key writes
/// `<index>.sig`, the ML-DSA-65 key `<index>.pq.sig`. `--out` names the file when there is one key.
fn index_sign(args: &[String]) -> Result<()> {
    use mdm_core::updates;
    let keys = index_key_files(args)?;
    let input = need(args, "--in")?;
    let bytes = std::fs::read(&input)?;
    let idx: updates::AgentIndex = serde_json::from_slice(&bytes).context("not an agent index")?;
    if idx.format != updates::INDEX_FORMAT {
        bail!("not an agent_index@1");
    }
    let out = arg(args, "--out");
    if out.is_some() && keys.len() > 1 {
        bail!("--out goes with one key; with two, the files are {input}.sig and {input}.pq.sig");
    }
    let mut files = vec![];
    for key in &keys {
        let seed: [u8; 32] = unb64(&key.seed)
            .and_then(|b| b.try_into().ok())
            .context("bad seed in key file")?;
        let (public, sig, suffix) = if key.alg == mdm_core::pq::ALG {
            let k = mdm_core::pq::MlDsaKey::from_seed(&seed);
            (
                k.public_key(),
                serde_json::to_vec(&updates::sign_index_pq(&bytes, &key.kid, &k))?,
                updates::PQ_SIGNATURE_SUFFIX,
            )
        } else if key.alg == mdm_core::envelope::PRIMARY_ALG {
            let k = SigningKey::from_bytes(&seed);
            (
                k.verifying_key().as_bytes().to_vec(),
                serde_json::to_vec(&updates::sign_index(&bytes, &key.kid, &k))?,
                ".sig",
            )
        } else {
            bail!("{}: unknown algorithm {}", key.kid, key.alg);
        };
        if b64(&public) != key.public_key {
            bail!("key file {} is inconsistent", key.kid);
        }
        files.push((
            out.clone().unwrap_or_else(|| format!("{input}{suffix}")),
            sig,
        ));
    }
    for (path, sig) in files {
        std::fs::write(&path, sig).with_context(|| format!("writing {path}"))?;
    }
    eprintln!(
        "signed agent index {} with {}",
        idx.serial,
        keys.iter()
            .map(|k| k.kid.as_str())
            .collect::<Vec<_>>()
            .join(" and ")
    );
    Ok(())
}

/// Read an index and check it as a server does that pins `--index-keys` and `--index-pq-keys`:
/// the signature files next to it must verify, the ML-DSA one too when its key is given.
fn open_signed_index(args: &[String], path: &str) -> Result<mdm_core::updates::AgentIndex> {
    use mdm_core::updates;
    let keys = updates::IndexKeys::parse(
        &need(args, "--index-keys")?,
        &arg(args, "--index-pq-keys").unwrap_or_default(),
    )
    .map_err(anyhow::Error::msg)?;
    // Asked for and empty (an unset variable in a script): don't pass for checked.
    if args.iter().any(|a| a == "--index-pq-keys") && !keys.needs_ml_dsa() {
        bail!("--index-pq-keys holds no key");
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {path}"))?;
    let sig: updates::IndexSignature = serde_json::from_slice(
        &std::fs::read(format!("{path}.sig")).context("reading the .sig next to the index")?,
    )
    .context("not an index signature")?;
    let pq_sig = std::fs::read(format!("{path}{}", updates::PQ_SIGNATURE_SUFFIX)).ok();
    Ok(updates::open_index(
        &bytes,
        &sig,
        pq_sig.as_deref(),
        &keys,
        None,
        chrono::Utc::now(),
    )?)
}

/// Check an index's signatures with the publisher's public keys.
fn index_verify(args: &[String]) -> Result<()> {
    let idx = open_signed_index(args, &need(args, "--in")?)?;
    println!(
        "agent index {}: {} signature valid, {} agent versions, expires {}",
        idx.serial,
        if arg(args, "--index-pq-keys").is_some() {
            "Ed25519 and ML-DSA-65"
        } else {
            "Ed25519"
        },
        idx.agents.len(),
        idx.expires_at.format("%Y-%m-%d")
    );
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
        if k.role == KeyRole::Publisher {
            s += &format!(
                "    public key {}\n    ALLOWS agent versions from this publisher without your release key\n",
                k.public_key
            );
        }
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

/// A publisher key in the manifest lets its holder send agent versions to every device, and the
/// draft comes from the server: someone who took it over could have put their own key there. So
/// the person signing names the key, from a source other than the draft.
fn check_publishers(m: &KeyManifest, allowed: Option<&str>) -> Result<()> {
    let allowed = mdm_core::updates::parse_publisher_keys(allowed.unwrap_or_default())
        .map_err(|e| anyhow::anyhow!("--allow-publisher: {e}"))?;
    for k in m.keys.iter().filter(|k| k.role == KeyRole::Publisher) {
        if !allowed
            .iter()
            .any(|(_, a)| b64(a.as_bytes()) == k.public_key)
        {
            bail!(
                "the draft lets the holder of the publisher key {} ({}) release agent versions to all devices. \
                 If you want that, pass --allow-publisher KID:PUBLIC-KEY with the key from docs/UPDATES.md, \
                 not copied from this message",
                k.kid,
                k.public_key
            );
        }
    }
    Ok(())
}

fn manifest_sign(args: &[String]) -> Result<()> {
    need(args, "--key")?;
    let m = read_manifest(&need(args, "--in")?)?;
    eprintln!("{}", describe(&m));
    check_publishers(&m, arg(args, "--allow-publisher").as_deref())?;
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
    write_private(&out, &serde_json::to_vec_pretty(&f)?)?;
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
    write_private(&out, &serde_json::to_vec_pretty(&f)?)?;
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
    #[cfg(unix)]
    fn only_owner_reads(f: &str) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(f).unwrap().permissions().mode() & 0o077 == 0
    }

    /// One entry, and none inherited from the folder.
    #[cfg(windows)]
    fn only_owner_reads(f: &str) -> bool {
        let out = std::process::Command::new("icacls").arg(f).output();
        let text = String::from_utf8_lossy(&out.unwrap().stdout).into_owned();
        text.matches(":(").count() == 1 && text.contains(":(F)") && !text.contains("(I)")
    }

    /// `kit-make` turns the files the other commands write into a kit, and `kit-open` turns it back.
    #[test]
    fn kit_make_and_open_again() {
        let dir = std::env::temp_dir().join(format!("mdm-kit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().to_string();
        let run = |v: &[&str]| super::run(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        run(&["root-new", "--version", "1", "--out", &p("root-1.json")]).unwrap();
        run(&[
            "ca-root-new",
            "--key-type",
            "ecdsa-p256",
            "--out",
            &p("root-ca.json"),
        ])
        .unwrap();
        std::env::set_var("MYDMCTL_KIT_PASSPHRASE", "correct horse battery staple");
        let (ca, root, kit) = (p("root-ca.json"), p("root-1.json"), p("kit.age"));
        let keys = ["kit-make", "--key", &ca, "--key", &root, "--out", &kit];
        let sha = |f: &str| -> String {
            let r: super::RootCaFile = serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap();
            std::fs::write(p("server.pem"), &r.certificate_pem).unwrap();
            r.sha256
        };
        run(&["ca-root-new", "--out", &p("other.json")]).unwrap();
        let foreign = sha(&p("other.json"));
        let with = |root: &str| run(&[&keys[..], &["--server-root", root]].concat());
        assert!(with(&foreign).is_err());
        assert!(with(&p("server.pem")).is_err());
        assert!(!dir.join("kit.age").exists(), "no kit that can't sign");
        let own = sha(&ca);
        let pem = p("server.pem");
        let make = [&keys[..], &["--server-root", &own, "--server-root", &pem]].concat();
        run(&make).unwrap();
        assert!(run(&make).is_err(), "never over an existing kit");
        for f in [&kit, &ca, &root] {
            assert!(only_owner_reads(f), "{f} is readable by others");
        }
        run(&["kit-open", "--in", &kit, "--out", &p("again")]).unwrap();
        std::env::remove_var("MYDMCTL_KIT_PASSPHRASE");
        for n in ["root-1.json", "root-ca.json"] {
            let read = |f: std::path::PathBuf| -> serde_json::Value {
                serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap()
            };
            assert_eq!(read(dir.join(n)), read(dir.join("again").join(n)), "{n}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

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
    /// A publisher key is signed only when the person named that very key.
    #[test]
    fn a_publisher_key_must_be_named() {
        use mdm_core::keys::KeyStatus;
        let key = |b: u8| {
            super::b64(
                ed25519_dalek::SigningKey::from_bytes(&[b; 32])
                    .verifying_key()
                    .as_bytes(),
            )
        };
        let now = chrono::Utc::now();
        let mut m = super::KeyManifest {
            format: super::KEY_MANIFEST_FORMAT.into(),
            tenant_id: mdm_core::DEFAULT_TENANT_ID,
            version: 2,
            issued_at: now,
            trust_roots: vec![],
            keys: vec![],
            revoked: vec![],
            require_algs: vec![],
        };
        assert!(super::check_publishers(&m, None).is_ok());
        m.keys.push(mdm_core::envelope::ManifestKey {
            kid: "publisher-1-x".into(),
            role: super::KeyRole::Publisher,
            alg: "ed25519".into(),
            public_key: key(1),
            status: KeyStatus::Next,
            valid_from: now,
            valid_until: now,
        });
        assert!(super::describe(&m).contains(&key(1)));
        assert!(super::check_publishers(&m, None).is_err());
        let named = |b| format!("index-1:{}", key(b));
        assert!(super::check_publishers(&m, Some(&named(2))).is_err());
        assert!(super::check_publishers(&m, Some(&named(1))).is_ok());
    }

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

    /// The publisher's side of the index's two signatures: keys of both algorithms, signed with
    /// either or both, checked as a server does.
    #[test]
    fn index_signed_with_both_keys() {
        let dir = std::env::temp_dir().join(format!("mdm-index-pq-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().to_string();
        let run = |v: &[&str]| super::run(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        run(&["index-key-new", "--out", &p("ed.json")]).unwrap();
        run(&[
            "index-key-new",
            "--alg",
            "ml-dsa-65",
            "--out",
            &p("pq.json"),
        ])
        .unwrap();
        assert!(run(&["index-key-new", "--alg", "rsa", "--out", &p("no.json")]).is_err());
        let read = |n: &str| -> super::RootFile {
            serde_json::from_slice(&std::fs::read(p(n)).unwrap()).unwrap()
        };
        let (ed, pq) = (read("ed.json"), read("pq.json"));
        assert_eq!((ed.kid.as_str(), ed.alg.as_str()), ("index-1", "ed25519"));
        assert_eq!(
            (pq.kid.as_str(), pq.alg.as_str()),
            ("index-pq-1", "ml-dsa-65")
        );
        assert_eq!(super::unb64(&pq.seed).unwrap().len(), 32);
        let pin = |f: &super::RootFile| format!("{}:{}", f.kid, f.public_key);
        let (ed_pin, pq_pin) = (pin(&ed), pin(&pq));

        std::fs::write(dir.join("mydm-agent-26.12.17-linux-x86_64.deb"), b"deb").unwrap();
        let index = p("agent-index.json");
        run(&[
            "index-make",
            "--version",
            "26.12.17",
            "--dir",
            &dir.to_string_lossy(),
            "--base-url",
            "https://example.org/r",
            "--serial",
            "1",
            "--out",
            &index,
        ])
        .unwrap();
        let verify = |pq: Option<&str>| {
            let mut a = vec!["index-verify", "--in", &index, "--index-keys", &ed_pin];
            if let Some(k) = pq {
                a.extend(["--index-pq-keys", k]);
            }
            run(&a)
        };
        // Ed25519 alone: as before, and refused once the ML-DSA key is asked for.
        run(&["index-sign", "--key", &p("ed.json"), "--in", &index]).unwrap();
        assert!(!dir.join("agent-index.json.pq.sig").exists());
        verify(None).unwrap();
        let e = verify(Some(&pq_pin)).unwrap_err().to_string();
        assert!(e.contains("agent-index.json.pq.sig is missing"), "{e}");
        // The ML-DSA signature added later, or both at once.
        run(&["index-sign", "--key", &p("pq.json"), "--in", &index]).unwrap();
        verify(Some(&pq_pin)).unwrap();
        std::fs::remove_file(dir.join("agent-index.json.pq.sig")).unwrap();
        std::fs::remove_file(dir.join("agent-index.json.sig")).unwrap();
        let both = |more: &[&str]| {
            let (k1, k2) = (p("ed.json"), p("pq.json"));
            let mut a = vec!["index-sign", "--key", &k1, "--key", &k2, "--in", &index];
            a.extend(more);
            run(&a)
        };
        assert!(both(&["--out", &p("x.sig")]).is_err());
        both(&[]).unwrap();
        verify(Some(&pq_pin)).unwrap();
        // An empty list (an unset variable) and two keys of one algorithm are mistakes.
        assert!(verify(Some("")).is_err());
        assert!(run(&[
            "index-sign",
            "--key",
            &p("ed.json"),
            "--key",
            &p("ed.json"),
            "--in",
            &index
        ])
        .is_err());
        // Signing a release for a tenant from the index checks both as well.
        let release = |out: &str| {
            run(&[
                "release-sign",
                "--key",
                &p("release.json"),
                "--tenant",
                &uuid::Uuid::new_v4().to_string(),
                "--version",
                "26.12.17",
                "--from-index",
                &index,
                "--index-keys",
                &ed_pin,
                "--index-pq-keys",
                &pq_pin,
                "--headless-only",
                "--out",
                &p(out),
            ])
        };
        run(&["release-key-new", "--out", &p("release.json")]).unwrap();
        release("release-1.signed").unwrap();
        // A changed index fails, and so does a release signed from it.
        let mut bytes = std::fs::read(&index).unwrap();
        bytes.push(b'\n');
        std::fs::write(&index, bytes).unwrap();
        assert!(verify(Some(&pq_pin)).is_err());
        assert!(release("release-2.signed").is_err());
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
