// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Authenticode for Windows Installer packages (MSI, MSP, MST): compound files whose signature is
//! the `\x05DigitalSignature` stream of the root storage.
//!
//! The digest is over the contents of every stream, storage by storage, in the order Windows
//! uses (names compared as raw UTF-16LE bytes with their terminator, a longer name first when one
//! is a prefix of the other), each storage's CLSID after its children, skipping empty streams and
//! the signature streams at the root (as osslsigncode's `msi_hash_dir`). The legacy
//! `MsiDigitalSignatureEx` (metadata) variant isn't written.

use crate::Error;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::path::Path;

pub(crate) const SIGNATURE: &str = "\u{5}DigitalSignature";
const SIGNATURE_EX: &str = "\u{5}MsiDigitalSignatureEx";

/// The name as the directory stores it: UTF-16LE with its terminator.
fn raw_name(name: &str) -> Vec<u8> {
    let mut v: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    v.extend([0, 0]);
    v
}

fn hash_order(a: &[u8], b: &[u8]) -> Ordering {
    let n = a.len().min(b.len());
    match a[..n].cmp(&b[..n]) {
        // "apparently the longer wins" (osslsigncode)
        Ordering::Equal => b.len().cmp(&a.len()),
        o => o,
    }
}

/// Whether the package already carries a signature.
pub(crate) fn signed<F: Read + Seek>(comp: &cfb::CompoundFile<F>) -> bool {
    let root = Path::new("/");
    comp.exists(root.join(SIGNATURE)) || comp.exists(root.join(SIGNATURE_EX))
}

pub(crate) fn open(path: &Path) -> Result<cfb::CompoundFile<File>, Error> {
    cfb::open(path).map_err(|e| Error::Malformed(format!("MSI: {e}")))
}

/// The Authenticode SHA-256 digest of a package.
pub(crate) fn digest<F: Read + Seek>(comp: &mut cfb::CompoundFile<F>) -> Result<[u8; 32], Error> {
    let mut h = Sha256::new();
    hash_package(comp, &mut h, u64::MAX)?;
    Ok(h.finalize().into())
}

/// Feed the contents of every stream to a digest. Streams that together hold more than `max`
/// bytes (the file's own length: a crafted package can name the same sectors many times) are
/// refused.
pub(crate) fn hash_package<F: Read + Seek, D: Digest>(
    comp: &mut cfb::CompoundFile<F>,
    h: &mut D,
    max: u64,
) -> Result<(), Error> {
    let clsid = *comp.root_entry().clsid();
    let mut left = max;
    hash_dir(comp, Path::new("/"), 0, clsid, h, &mut left)
}

/// Storages inside each other; Windows Installer packages use one or two levels.
const MAX_DEPTH: u32 = 32;

/// A storage's children in the order they are hashed, without the root's signature streams.
fn kids<F: Read + Seek>(
    comp: &cfb::CompoundFile<F>,
    dir: &Path,
    depth: u32,
) -> Result<Vec<(Vec<u8>, cfb::Entry)>, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Malformed("MSI: storages nested too deep".into()));
    }
    let mut kids: Vec<(Vec<u8>, cfb::Entry)> = comp
        .read_storage(dir)
        .map_err(|e| Error::Malformed(format!("MSI: {e}")))?
        .map(|e| (raw_name(e.name()), e))
        .filter(|(n, _)| depth > 0 || (*n != raw_name(SIGNATURE) && *n != raw_name(SIGNATURE_EX)))
        .collect();
    kids.sort_by(|a, b| hash_order(&a.0, &b.0));
    Ok(kids)
}

fn hash_dir<F: Read + Seek, D: Digest>(
    comp: &mut cfb::CompoundFile<F>,
    dir: &Path,
    depth: u32,
    clsid: uuid::Uuid,
    h: &mut D,
    left: &mut u64,
) -> Result<(), Error> {
    let mut buf = vec![0u8; 1 << 16];
    for (_, e) in kids(comp, dir, depth)? {
        if e.is_stream() {
            if e.is_empty() {
                continue;
            }
            *left = left
                .checked_sub(e.len())
                .ok_or_else(|| Error::Malformed("MSI: streams larger than the file".into()))?;
            let mut s = comp
                .open_stream(e.path())
                .map_err(|e| Error::Malformed(format!("MSI: {e}")))?;
            loop {
                let n = s.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
        } else {
            hash_dir(comp, e.path(), depth + 1, *e.clsid(), h, left)?;
        }
    }
    // CLSID as stored: the GUID's first three fields little-endian.
    h.update(clsid.to_bytes_le());
    Ok(())
}

/// Feed a package's directory (names, sizes, class IDs, state bits, times) to a digest: what the
/// `MsiDigitalSignatureEx` stream holds the digest of (osslsigncode's `msi_prehash_dir`; checked
/// against packages signed by Microsoft).
pub(crate) fn hash_directory<F: Read + Seek, D: Digest>(
    comp: &cfb::CompoundFile<F>,
    h: &mut D,
) -> Result<(), Error> {
    let root = comp.root_entry();
    h.update(root.clsid().to_bytes_le());
    h.update(root.state_bits().to_le_bytes());
    directory_of(comp, Path::new("/"), 0, h)
}

fn directory_of<F: Read + Seek, D: Digest>(
    comp: &cfb::CompoundFile<F>,
    dir: &Path,
    depth: u32,
    h: &mut D,
) -> Result<(), Error> {
    for (name, e) in kids(comp, dir, depth)? {
        h.update(&name[..name.len() - 2]);
        if e.is_stream() {
            h.update((e.len() as u32).to_le_bytes());
        } else {
            h.update(e.clsid().to_bytes_le());
        }
        h.update(e.state_bits().to_le_bytes());
        h.update(file_time(e.created()).to_le_bytes());
        h.update(file_time(e.modified()).to_le_bytes());
        if !e.is_stream() {
            directory_of(comp, e.path(), depth + 1, h)?;
        }
    }
    Ok(())
}

/// A time as the directory stores it: 100-nanosecond steps since 1601.
fn file_time(t: std::time::SystemTime) -> u64 {
    const UNIX_EPOCH: u64 = 116_444_736_000_000_000;
    let steps = |d: std::time::Duration| (d.as_nanos() / 100) as u64;
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => UNIX_EPOCH.saturating_add(steps(d)),
        Err(e) => UNIX_EPOCH.saturating_sub(steps(e.duration())),
    }
}

/// Write `input` with `pkcs7` as its `DigitalSignature` stream to `output`.
pub(crate) fn write(input: &Path, output: &Path, pkcs7: &[u8]) -> Result<(), Error> {
    std::fs::copy(input, output)?;
    let f = OpenOptions::new().read(true).write(true).open(output)?;
    let mut comp = cfb::CompoundFile::open(f).map_err(|e| Error::Malformed(format!("MSI: {e}")))?;
    if signed(&comp) {
        return Err(Error::AlreadySigned);
    }
    let mut s = comp
        .create_stream(Path::new("/").join(SIGNATURE))
        .map_err(|e| Error::Malformed(format!("MSI: {e}")))?;
    s.write_all(pkcs7)?;
    s.flush()?;
    drop(s);
    comp.flush()?;
    Ok(())
}

/// The signature stream of a signed package.
pub(crate) fn read_signature<F: Read + Seek>(
    comp: &mut cfb::CompoundFile<F>,
) -> Result<Vec<u8>, Error> {
    root_stream(comp, SIGNATURE)?.ok_or(Error::Unsigned)
}

/// The digest of the package's directory, where the signer covered that too.
pub(crate) fn directory_digest<F: Read + Seek>(
    comp: &mut cfb::CompoundFile<F>,
) -> Result<Option<Vec<u8>>, Error> {
    root_stream(comp, SIGNATURE_EX)
}

fn root_stream<F: Read + Seek>(
    comp: &mut cfb::CompoundFile<F>,
    name: &str,
) -> Result<Option<Vec<u8>>, Error> {
    let p = Path::new("/").join(name);
    if !comp.exists(&p) {
        return Ok(None);
    }
    let bad = |e: std::io::Error| Error::Malformed(format!("MSI: {e}"));
    if comp.entry(&p).map_err(bad)?.len() > crate::MAX_SIGNATURE {
        return Err(Error::Malformed("MSI: the signature is too large".into()));
    }
    let mut v = vec![];
    comp.open_stream(&p).map_err(bad)?.read_to_end(&mut v)?;
    Ok(Some(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_is_bytewise_little_endian() {
        let mut v = vec![
            raw_name("ab"),
            raw_name("a"),
            raw_name("B"),
            raw_name("\u{4840}x"),
        ];
        v.sort_by(|a, b| hash_order(a, b));
        assert_eq!(
            v,
            vec![
                raw_name("\u{4840}x"),
                raw_name("B"),
                raw_name("a"),
                raw_name("ab")
            ]
        );
    }
}
