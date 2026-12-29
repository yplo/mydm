// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Authenticode for PE files (EXE, DLL, SYS): the image digest, and the signature appended as a
//! `WIN_CERTIFICATE` in the certificate table (Microsoft, "Windows Authenticode Portable
//! Executable Signature Format"; byte for byte as osslsigncode does it).
//!
//! The digest covers the whole file except the header checksum, the certificate-table directory
//! entry and the certificate table itself; an unsigned file is padded with zeros to a multiple of
//! 8 bytes first, since the table starts there. Installers that keep their payload after the
//! sections (NSIS, Inno Setup, WiX Burn) stay intact: the payload is covered and the signature
//! goes after it, where those installers expect it.

use crate::Error;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Where the fields Authenticode skips are.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Layout {
    checksum_off: u64,
    certdir_off: u64,
    len: u64,
    /// The certificate table's file offset and size (both 0 when unsigned).
    cert_off: u32,
    cert_size: u32,
}

impl Layout {
    pub(crate) fn signed(&self) -> bool {
        self.cert_size != 0
    }

    /// Whether the certificate table is the last thing in the file, as signing leaves it: the
    /// digest stops where the table starts, so anything after it is covered by nothing.
    pub(crate) fn ends_with_signature(&self) -> bool {
        self.cert_off as u64 + self.cert_size as u64 == self.len
    }
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

pub(crate) fn layout(f: &mut File) -> Result<Layout, Error> {
    let bad = |m: &str| Error::Malformed(format!("PE: {m}"));
    let len = f.metadata()?.len();
    if len > u32::MAX as u64 {
        return Err(bad("files over 4 GB can't carry an Authenticode signature"));
    }
    let mut head = vec![0u8; 4096.min(len as usize)];
    f.seek(SeekFrom::Start(0))?;
    f.read_exact(&mut head)?;
    if head.len() < 0x40 || &head[..2] != b"MZ" {
        return Err(bad("no MZ header"));
    }
    let pe = u32_at(&head, 0x3c) as usize;
    if pe + 24 + 2 > head.len() || &head[pe..pe + 4] != b"PE\0\0" {
        return Err(bad("no PE header"));
    }
    let opt = pe + 24;
    let plus = match u16_at(&head, opt) {
        0x10b => false,
        0x20b => true,
        m => return Err(bad(&format!("unknown optional header magic {m:#x}"))),
    };
    let size_of_opt = u16_at(&head, pe + 20) as usize;
    let nrva_off = opt + if plus { 108 } else { 92 };
    let dirs = opt + if plus { 112 } else { 96 };
    let certdir = dirs + 4 * 8;
    if certdir + 8 > head.len() || certdir + 8 > opt + size_of_opt {
        return Err(bad("the optional header has no certificate table entry"));
    }
    if u32_at(&head, nrva_off) < 5 {
        return Err(bad("the optional header has no certificate table entry"));
    }
    let cert_off = u32_at(&head, certdir);
    let cert_size = u32_at(&head, certdir + 4);
    if cert_size != 0 && (cert_off as u64 + cert_size as u64 > len || cert_off < certdir as u32) {
        return Err(bad("the certificate table lies outside the file"));
    }
    Ok(Layout {
        checksum_off: (opt + 64) as u64,
        certdir_off: certdir as u64,
        len,
        cert_off,
        cert_size,
    })
}

fn hash_range<D: Digest>(f: &mut File, h: &mut D, start: u64, end: u64) -> Result<(), Error> {
    f.seek(SeekFrom::Start(start))?;
    let mut left = end.saturating_sub(start);
    let mut buf = vec![0u8; 1 << 20];
    while left > 0 {
        let n = (buf.len() as u64).min(left) as usize;
        f.read_exact(&mut buf[..n])?;
        h.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(())
}

/// The Authenticode SHA-256 digest of a PE file (signed or not).
pub(crate) fn digest(f: &mut File, l: &Layout) -> Result<[u8; 32], Error> {
    let mut h = Sha256::new();
    hash_file(f, l, &mut h)?;
    Ok(h.finalize().into())
}

/// Feed what Authenticode covers of a PE file (signed or not) to a digest.
pub(crate) fn hash_file<D: Digest>(f: &mut File, l: &Layout, h: &mut D) -> Result<(), Error> {
    let end = if l.signed() { l.cert_off as u64 } else { l.len };
    hash_range(f, h, 0, l.checksum_off)?;
    hash_range(f, h, l.checksum_off + 4, l.certdir_off)?;
    hash_range(f, h, l.certdir_off + 8, end)?;
    if !l.signed() {
        let pad = (8 - l.len % 8) % 8;
        h.update(vec![0u8; pad as usize]);
    }
    Ok(())
}

/// Write `input` with `pkcs7` (a `ContentInfo { signedData }`) as its signature to `output`.
pub(crate) fn write(input: &Path, output: &Path, l: &Layout, pkcs7: &[u8]) -> Result<(), Error> {
    if l.signed() {
        return Err(Error::AlreadySigned);
    }
    std::fs::copy(input, output)?;
    let mut f = OpenOptions::new().read(true).write(true).open(output)?;
    let pad = (8 - l.len % 8) % 8;
    let table_at = l.len + pad;
    let body = pkcs7.len() + (8 - pkcs7.len() % 8) % 8;
    let total = 8 + body;
    if table_at + total as u64 > u32::MAX as u64 {
        return Err(Error::Malformed(
            "PE: the signed file would pass 4 GB".into(),
        ));
    }
    // WIN_CERTIFICATE: dwLength, wRevision 2.0, wCertificateType PKCS_SIGNED_DATA.
    let mut cert = Vec::with_capacity(total);
    cert.extend_from_slice(&(total as u32).to_le_bytes());
    cert.extend_from_slice(&0x0200u16.to_le_bytes());
    cert.extend_from_slice(&0x0002u16.to_le_bytes());
    cert.extend_from_slice(pkcs7);
    cert.resize(total, 0);
    f.seek(SeekFrom::Start(l.len))?;
    f.write_all(&vec![0u8; pad as usize])?;
    f.write_all(&cert)?;
    f.seek(SeekFrom::Start(l.certdir_off))?;
    f.write_all(&(table_at as u32).to_le_bytes())?;
    f.write_all(&(total as u32).to_le_bytes())?;
    let sum = checksum(&mut f, l.checksum_off)?;
    f.seek(SeekFrom::Start(l.checksum_off))?;
    f.write_all(&sum.to_le_bytes())?;
    f.sync_all()?;
    Ok(())
}

/// The PE header checksum (`CheckSumMappedFile`): 16-bit one's-complement-style sum of the file
/// with the checksum field as zero, plus the file length.
fn checksum(f: &mut File, checksum_off: u64) -> Result<u32, Error> {
    let len = f.metadata()?.len();
    f.seek(SeekFrom::Start(0))?;
    let mut sum: u64 = 0;
    let mut buf = vec![0u8; 1 << 20];
    let mut pos: u64 = 0;
    let mut carry: Option<u8> = None;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &mut buf[..n];
        // zero the checksum field where it falls in this chunk
        for i in 0..4u64 {
            let at = checksum_off + i;
            if at >= pos && at < pos + n as u64 {
                chunk[(at - pos) as usize] = 0;
            }
        }
        let mut i = 0;
        if let Some(lo) = carry.take() {
            sum += u16::from_le_bytes([lo, chunk[0]]) as u64;
            sum = (sum & 0xffff) + (sum >> 16);
            i = 1;
        }
        while i + 1 < chunk.len() {
            sum += u16::from_le_bytes([chunk[i], chunk[i + 1]]) as u64;
            sum = (sum & 0xffff) + (sum >> 16);
            i += 2;
        }
        if i < chunk.len() {
            carry = Some(chunk[i]);
        }
        pos += n as u64;
    }
    if let Some(lo) = carry {
        sum += lo as u64;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    Ok((sum as u32).wrapping_add(len as u32))
}

/// The certificate table's signature (`ContentInfo`) of a signed file.
pub(crate) fn read_signature(f: &mut File, l: &Layout) -> Result<Vec<u8>, Error> {
    if !l.signed() || l.cert_size < 8 {
        return Err(Error::Unsigned);
    }
    if l.cert_size as u64 > crate::MAX_SIGNATURE {
        return Err(Error::Malformed("PE: the signature is too large".into()));
    }
    let mut buf = vec![0u8; l.cert_size as usize];
    f.seek(SeekFrom::Start(l.cert_off as u64))?;
    f.read_exact(&mut buf)?;
    let len = (u32_at(&buf, 0) as usize).min(buf.len());
    if len < 8 || u16_at(&buf, 6) != 2 {
        return Err(Error::Malformed(
            "PE: not a PKCS#7 certificate entry".into(),
        ));
    }
    let (el, _) = crate::der::read(&buf[8..len])?;
    Ok(el.raw.to_vec())
}
