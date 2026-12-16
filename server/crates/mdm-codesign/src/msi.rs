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
use std::path::{Path, PathBuf};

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
    let clsid = *comp.root_entry().clsid();
    hash_dir(comp, Path::new("/"), true, clsid, &mut h)?;
    Ok(h.finalize().into())
}

fn hash_dir<F: Read + Seek>(
    comp: &mut cfb::CompoundFile<F>,
    dir: &Path,
    root: bool,
    clsid: uuid::Uuid,
    h: &mut Sha256,
) -> Result<(), Error> {
    let mut kids: Vec<(Vec<u8>, PathBuf, bool, u64, uuid::Uuid)> = comp
        .read_storage(dir)
        .map_err(|e| Error::Malformed(format!("MSI: {e}")))?
        .map(|e| {
            (
                raw_name(e.name()),
                e.path().to_path_buf(),
                e.is_stream(),
                e.len(),
                *e.clsid(),
            )
        })
        .collect();
    kids.sort_by(|a, b| hash_order(&a.0, &b.0));
    let mut buf = vec![0u8; 1 << 20];
    for (name, path, is_stream, len, kid_clsid) in kids {
        if root && (name == raw_name(SIGNATURE) || name == raw_name(SIGNATURE_EX)) {
            continue;
        }
        if is_stream {
            if len == 0 {
                continue;
            }
            let mut s = comp
                .open_stream(&path)
                .map_err(|e| Error::Malformed(format!("MSI: {e}")))?;
            loop {
                let n = s.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
        } else {
            hash_dir(comp, &path, false, kid_clsid, h)?;
        }
    }
    // CLSID as stored: the GUID's first three fields little-endian.
    h.update(clsid.to_bytes_le());
    Ok(())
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
    let p = Path::new("/").join(SIGNATURE);
    if !comp.exists(&p) {
        return Err(Error::Unsigned);
    }
    let mut v = vec![];
    comp.open_stream(&p)
        .map_err(|e| Error::Malformed(format!("MSI: {e}")))?
        .read_to_end(&mut v)?;
    Ok(v)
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
