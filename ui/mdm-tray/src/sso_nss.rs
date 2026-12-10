// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The work apps certificate on Linux (`crate::sso`): Chrome, Chromium and Edge read the person's
//! own NSS database. NSS's `certutil` makes the key inside it (P-256) and stores the certificate;
//! the key is never written to a file. Which certificates are ours is kept in a small list of
//! names beside the person's data (no secret in it). Needs `certutil` (Debian and Ubuntu
//! `libnss3-tools`, Fedora and RHEL `nss-tools`).

use super::{Held, Pending};
use anyhow::{bail, Context, Result};
use mdm_core::device_sso::{CertificateResponse, KeyProtection, CSR_SUBJECT};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The new key's request file and the name its certificate gets.
pub struct Key {
    nick: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Item {
    nick: String,
    sha256: String,
    not_after: i64,
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .context("no HOME")
}

fn data_home() -> Result<PathBuf> {
    match std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
        Some(p) if p.is_absolute() => Ok(p),
        _ => Ok(home()?.join(".local/share")),
    }
}

fn index_path() -> Result<PathBuf> {
    Ok(data_home()?.join("mydm/work-apps.json"))
}

fn index() -> Vec<Item> {
    index_path()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(items: &[Item]) -> Result<()> {
    let p = index_path()?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&p, serde_json::to_vec_pretty(items)?)?;
    Ok(())
}

/// The database browsers of this person use: the old place where it exists, else the newer one
/// where that exists, else the old place (which every version looks at first).
fn database() -> Result<PathBuf> {
    let old = home()?.join(".pki/nssdb");
    let new = data_home()?.join("pki/nssdb");
    Ok(
        if !old.join("cert9.db").exists() && new.join("cert9.db").exists() {
            new
        } else {
            old
        },
    )
}

fn certutil(db: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let o = Command::new("certutil")
        .arg("-d")
        .arg(format!("sql:{}", db.display()))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .context("certutil (package libnss3-tools or nss-tools)")?;
    if !o.status.success() {
        bail!(
            "certutil: {}",
            String::from_utf8_lossy(&o.stderr)
                .chars()
                .take(300)
                .collect::<String>()
                .trim()
        );
    }
    Ok(o.stdout)
}

pub fn list() -> Result<Vec<Held>> {
    let items = index();
    if items.is_empty() {
        return Ok(vec![]);
    }
    // Somebody may have deleted them or the whole database: only what is there counts.
    let there = certutil(&database()?, &["-L"])
        .map(|o| String::from_utf8_lossy(&o).into_owned())
        .unwrap_or_default();
    Ok(items
        .into_iter()
        .filter(|i| there.lines().any(|l| l.starts_with(&i.nick)))
        .map(|i| Held {
            sha256: i.sha256,
            not_after: i.not_after,
        })
        .collect())
}

pub fn request() -> Result<Pending> {
    let db = database()?;
    if !db.join("cert9.db").exists() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&db)?;
        certutil(&db, &["-N", "--empty-password"])?;
    }
    // certutil wants typing for randomness unless it gets a file; NSS adds the kernel's own.
    let noise = tempfile(&db, &random()?)?;
    let subject = format!("CN={CSR_SUBJECT}");
    let noise_path = noise.0.to_string_lossy().into_owned();
    let pem = certutil(
        &db,
        &[
            "-R",
            "-s",
            &subject,
            "-k",
            "ec",
            "-q",
            "nistp256",
            "-Z",
            "SHA256",
            "-a",
            "-z",
            &noise_path,
        ],
    )?;
    let text = String::from_utf8_lossy(&pem);
    // certutil prints a description before the request.
    let begin = text
        .find("-----BEGIN NEW CERTIFICATE REQUEST-----")
        .or_else(|| text.find("-----BEGIN CERTIFICATE REQUEST-----"))
        .context("certutil made no request")?;
    let csr: String = text[begin..]
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    Ok(Pending {
        csr,
        protection: KeyProtection::Software,
        key: Key {
            nick: format!("{CSR_SUBJECT} {}", uuid::Uuid::new_v4().simple()),
        },
    })
}

pub fn install(p: Pending, c: &CertificateResponse) -> Result<()> {
    let db = database()?;
    let leaf = c.chain.first().context("no certificate in the answer")?;
    let file = tempfile(&db, leaf.as_bytes())?;
    let path = file.0.to_string_lossy().into_owned();
    // Written down first: a certificate that isn't in the list would never be removed.
    let mut items = index();
    items.push(Item {
        nick: p.key.nick.clone(),
        sha256: c.sha256.to_lowercase(),
        not_after: c.not_after.timestamp(),
    });
    save(&items)?;
    certutil(
        &db,
        &["-A", "-n", &p.key.nick, "-t", ",,", "-a", "-i", &path],
    )?;
    Ok(())
}

/// The key stays without a certificate, where nothing uses it: certutil deletes keys only by a
/// certificate's name or a key ID it doesn't give out here.
pub fn discard(_p: Pending) {}

pub fn remove(sha256: &str) -> Result<()> {
    let db = database()?;
    let (gone, left): (Vec<Item>, Vec<Item>) = index()
        .into_iter()
        .partition(|i| i.sha256.eq_ignore_ascii_case(sha256));
    for i in &gone {
        // -F deletes the key with its certificate; without the key only the certificate is left.
        if certutil(&db, &["-F", "-n", &i.nick]).is_err() {
            let _ = certutil(&db, &["-D", "-n", &i.nick]);
        }
    }
    save(&left)
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A short-lived file only the person can read, beside the database.
fn tempfile(dir: &Path, data: &[u8]) -> Result<Temp> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let t = Temp(dir.join(format!(".mydm-{}", uuid::Uuid::new_v4().simple())));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&t.0)?
        .write_all(data)?;
    Ok(t)
}

fn random() -> Result<Vec<u8>> {
    use std::io::Read;
    let mut b = vec![0u8; 64];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}
