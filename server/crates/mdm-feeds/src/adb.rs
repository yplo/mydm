// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! apk-tools v3 "ADB" containers: the `packages.adb` index and v3 `.apk` packages (PLAN.md,
//! "Upstream updates", Alpine sources). Read here without apk-tools, from the format as
//! apk-tools 3 writes it:
//!
//! - an optional compression prefix: `ADB.` (none), `ADBd` (raw deflate) or `ADBc` followed by
//!   the algorithm and level (1 = deflate, 2 = zstd);
//! - a file header: magic `ADB.` and a schema (`indx`, `pckg`), little-endian;
//! - blocks, each 8-byte aligned: a 32-bit header (type in the top two bits, size including the
//!   header below) or, for type 3, a 16-byte extended header with a 64-bit size. Block types:
//!   0 the ADB itself, 1 a signature, 2 file data (packages only);
//! - the ADB starts with `{compat_ver, ver, reserved, root}` and holds 32-bit values: the top
//!   four bits are the type (integer, 32/64-bit integer, 8/16/32-bit-length blob, array,
//!   object), the rest an immediate value or an offset into the ADB. Objects and arrays are a
//!   count (slot 0) followed by values, objects indexed by field number.
//!
//! A signature block is `{sign_ver 0, hash_alg, key id[16], signature}`; the signature is RSA
//! PKCS#1 v1.5 with SHA-512 over `schema (LE u32) ‖ the first 18 bytes of the block ‖
//! hash_alg(ADB)`. The key id is the first 16 bytes of the SHA-512 of the key's PKCS#1 DER;
//! keys are matched by trying each configured one.

use crate::{FeedError, Result};
use rsa::RsaPublicKey;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::io::Read;

pub const MAGIC: &[u8; 4] = b"ADB.";
/// `indx`: a repository index.
pub const SCHEMA_INDEX: u32 = 0x7864_6e69;
/// `pckg`: a v3 package.
pub const SCHEMA_PACKAGE: u32 = 0x676b_6370;

pub const BLOCK_ADB: u32 = 0;
pub const BLOCK_SIG: u32 = 1;
pub const BLOCK_DATA: u32 = 2;
const BLOCK_EXT: u32 = 3;

const TYPE_MASK: u32 = 0xf000_0000;
const VALUE_MASK: u32 = 0x0fff_ffff;
const T_SPECIAL: u32 = 0x0000_0000;
const T_INT: u32 = 0x1000_0000;
const T_INT32: u32 = 0x2000_0000;
const T_INT64: u32 = 0x3000_0000;
const T_BLOB8: u32 = 0x8000_0000;
const T_BLOB16: u32 = 0x9000_0000;
const T_BLOB32: u32 = 0xa000_0000;
const T_ARRAY: u32 = 0xd000_0000;
const T_OBJECT: u32 = 0xe000_0000;

/// Largest ADB block read into memory (the format's own limit: offsets are 28 bits).
pub const MAX_ADB: u64 = VALUE_MASK as u64;
const MAX_SIG: u64 = 4096;

/// Undo the compression prefix of an in-memory ADB file (an index), up to `max` bytes.
pub fn decompress(bytes: &[u8], max: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    open(bytes)?
        .take(max + 1)
        .read_to_end(&mut out)
        .map_err(|e| FeedError::Parse(format!("ADB: {e}")))?;
    if out.len() as u64 > max {
        return Err(FeedError::TooLarge(max));
    }
    Ok(out)
}

/// A reader of the uncompressed ADB file behind any compression prefix.
pub fn open<'a, R: Read + 'a>(mut r: R) -> Result<Box<dyn Read + 'a>> {
    let mut m = [0u8; 4];
    r.read_exact(&mut m)
        .map_err(|_| FeedError::Parse("not an ADB file (too short)".into()))?;
    if &m[..3] != b"ADB" {
        return Err(FeedError::Parse("not an ADB file".into()));
    }
    let alg = match m[3] {
        b'.' => return Ok(Box::new(std::io::Cursor::new(m).chain(r))),
        b'd' => 1,
        b'c' => {
            let mut spec = [0u8; 2];
            r.read_exact(&mut spec)
                .map_err(|_| FeedError::Parse("ADB: truncated compression header".into()))?;
            spec[0]
        }
        _ => return Err(FeedError::Parse("ADB: unknown header".into())),
    };
    match alg {
        0 => Ok(Box::new(r)),
        1 => Ok(Box::new(flate2::read::DeflateDecoder::new(r))),
        2 => Ok(Box::new(
            ruzstd::decoding::StreamingDecoder::new(r)
                .map_err(|e| FeedError::Parse(format!("ADB zstd: {e}")))?,
        )),
        n => Err(FeedError::Parse(format!(
            "ADB: compression {n} is not supported (deflate, zstd)"
        ))),
    }
}

/// One block header read from a stream: (type, payload length, padding after it).
fn read_block_header(r: &mut dyn Read) -> Result<Option<(u32, u64, u64)>> {
    let mut h = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        let n = r
            .read(&mut h[got..])
            .map_err(|e| FeedError::Parse(format!("ADB: {e}")))?;
        if n == 0 {
            if got == 0 {
                return Ok(None);
            }
            return Err(FeedError::Parse("ADB: truncated block header".into()));
        }
        got += n;
    }
    let ts = u32::from_le_bytes(h);
    let (ty, raw, hdr) = if ts >> 30 == BLOCK_EXT {
        let mut x = [0u8; 12];
        r.read_exact(&mut x)
            .map_err(|_| FeedError::Parse("ADB: truncated block header".into()))?;
        let size = u64::from_le_bytes(x[4..12].try_into().unwrap_or_default());
        (ts & 0x3fff_ffff, size, 16u64)
    } else {
        (ts >> 30, (ts & 0x3fff_ffff) as u64, 4u64)
    };
    if raw < hdr {
        return Err(FeedError::Parse("ADB: bad block size".into()));
    }
    let padded = raw.div_ceil(8) * 8;
    Ok(Some((ty, raw - hdr, padded - raw)))
}

fn skip(r: &mut dyn Read, n: u64) -> Result<()> {
    let copied = std::io::copy(&mut r.take(n), &mut std::io::sink())
        .map_err(|e| FeedError::Parse(format!("ADB: {e}")))?;
    if copied != n {
        return Err(FeedError::Parse("ADB: truncated block".into()));
    }
    Ok(())
}

fn read_exact_vec(r: &mut dyn Read, n: u64) -> Result<Vec<u8>> {
    let mut v = Vec::with_capacity(n.min(1 << 20) as usize);
    r.take(n)
        .read_to_end(&mut v)
        .map_err(|e| FeedError::Parse(format!("ADB: {e}")))?;
    if v.len() as u64 != n {
        return Err(FeedError::Parse("ADB: truncated block".into()));
    }
    Ok(v)
}

/// Read the file header; returns the schema.
fn read_file_header(r: &mut dyn Read) -> Result<u32> {
    let mut h = [0u8; 8];
    r.read_exact(&mut h)
        .map_err(|_| FeedError::Parse("ADB: truncated file header".into()))?;
    if &h[..4] != MAGIC {
        return Err(FeedError::Parse("ADB: bad magic".into()));
    }
    Ok(u32::from_le_bytes([h[4], h[5], h[6], h[7]]))
}

/// An ADB with its signatures (an index, or a package's metadata without its file data).
#[derive(Debug, Clone)]
pub struct Adb {
    pub schema: u32,
    pub adb: Vec<u8>,
    pub signatures: Vec<Vec<u8>>,
}

/// Parse an uncompressed ADB file held in memory. Data blocks are refused (indexes have none).
pub fn parse(bytes: &[u8]) -> Result<Adb> {
    let mut r: &[u8] = bytes;
    let schema = read_file_header(&mut r)?;
    let mut adb = None;
    let mut signatures = Vec::new();
    while let Some((ty, len, pad)) = read_block_header(&mut r)? {
        match ty {
            BLOCK_ADB if adb.is_none() => {
                if !(8..=MAX_ADB).contains(&len) {
                    return Err(FeedError::Parse("ADB: bad ADB block".into()));
                }
                adb = Some(read_exact_vec(&mut r, len)?);
            }
            BLOCK_SIG if adb.is_some() => {
                if len > MAX_SIG {
                    return Err(FeedError::Parse("ADB: signature block too large".into()));
                }
                signatures.push(read_exact_vec(&mut r, len)?);
            }
            _ => return Err(FeedError::Parse(format!("ADB: unexpected block {ty}"))),
        }
        skip(&mut r, pad)?;
    }
    let adb = adb.ok_or_else(|| FeedError::Parse("ADB: no ADB block".into()))?;
    check_header(&adb)?;
    Ok(Adb {
        schema,
        adb,
        signatures,
    })
}

fn check_header(adb: &[u8]) -> Result<()> {
    if adb.len() < 8 || adb[0] != 0 {
        return Err(FeedError::Parse("ADB: unsupported ADB version".into()));
    }
    Ok(())
}

/// Whether one signature block verifies `adb` (of `schema`) with `key`.
pub fn signature_ok(schema: u32, adb: &[u8], sig: &[u8], key: &RsaPublicKey) -> bool {
    if sig.len() <= 18 || sig[0] != 0 {
        return false;
    }
    let md: Vec<u8> = match sig[1] {
        3 => Sha256::digest(adb).to_vec(),
        4 => Sha512::digest(adb).to_vec(),
        5 => Sha256::digest(adb)[..20].to_vec(),
        _ => return false,
    };
    let mut h = Sha512::new();
    h.update(schema.to_le_bytes());
    h.update(&sig[..18]);
    h.update(&md);
    key.verify(
        rsa::Pkcs1v15Sign::new::<Sha512>(),
        &h.finalize(),
        &sig[18..],
    )
    .is_ok()
}

impl Adb {
    /// Whether any signature verifies with any of `keys`.
    pub fn signed_by(&self, keys: &[RsaPublicKey]) -> bool {
        self.signatures.iter().any(|s| {
            keys.iter()
                .any(|k| signature_ok(self.schema, &self.adb, s, k))
        })
    }
    pub fn root(&self) -> Option<Obj<'_>> {
        Obj::at(&self.adb, root_val(&self.adb))
    }
}

fn root_val(adb: &[u8]) -> u32 {
    u32::from_le_bytes([adb[4], adb[5], adb[6], adb[7]])
}

fn u32_at(db: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(db.get(off..off + 4)?.try_into().ok()?))
}

/// An object or array inside an ADB.
#[derive(Debug, Clone, Copy)]
pub struct Obj<'a> {
    db: &'a [u8],
    off: usize,
    /// Slots including slot 0 (the count).
    num: usize,
}

impl<'a> Obj<'a> {
    fn at(db: &'a [u8], v: u32) -> Option<Obj<'a>> {
        let t = v & TYPE_MASK;
        if t != T_ARRAY && t != T_OBJECT {
            return None;
        }
        let off = (v & VALUE_MASK) as usize;
        let num = u32_at(db, off)? as usize;
        if num == 0 || num > 0x0100_0000 || off + num * 4 > db.len() {
            return None;
        }
        Some(Obj { db, off, num })
    }
    /// Raw value of slot `i` (null when absent).
    pub fn val(&self, i: usize) -> u32 {
        if i == 0 || i >= self.num {
            return 0;
        }
        u32_at(self.db, self.off + i * 4).unwrap_or(0)
    }
    /// Number of entries of an array (slots after the count).
    pub fn len(&self) -> usize {
        self.num - 1
    }
    pub fn is_empty(&self) -> bool {
        self.num <= 1
    }
    pub fn blob(&self, i: usize) -> Option<&'a [u8]> {
        let v = self.val(i);
        let off = (v & VALUE_MASK) as usize;
        let (hl, len) = match v & TYPE_MASK {
            T_BLOB8 => (1, *self.db.get(off)? as usize),
            T_BLOB16 => (
                2,
                u16::from_le_bytes(self.db.get(off..off + 2)?.try_into().ok()?) as usize,
            ),
            T_BLOB32 => (4, u32_at(self.db, off)? as usize),
            _ => return None,
        };
        self.db.get(off + hl..off + hl + len)
    }
    /// A blob as text (lossy), trimmed, at most `n` characters; `None` when absent or empty.
    pub fn text(&self, i: usize, n: usize) -> Option<String> {
        let s = String::from_utf8_lossy(self.blob(i)?);
        let s = s.trim();
        (!s.is_empty()).then(|| s.chars().take(n).collect())
    }
    pub fn int(&self, i: usize) -> Option<u64> {
        let v = self.val(i);
        let off = (v & VALUE_MASK) as usize;
        match v & TYPE_MASK {
            T_INT => Some((v & VALUE_MASK) as u64),
            T_INT32 => u32_at(self.db, off).map(u64::from),
            T_INT64 => Some(u64::from_le_bytes(
                self.db.get(off..off + 8)?.try_into().ok()?,
            )),
            T_SPECIAL => None,
            _ => None,
        }
    }
    pub fn obj(&self, i: usize) -> Option<Obj<'a>> {
        Obj::at(self.db, self.val(i))
    }
}

// Field numbers (apk-tools `apk_adb.h`).
pub const NDX_DESCRIPTION: usize = 1;
pub const NDX_PACKAGES: usize = 2;
pub const NDX_PKGNAME_SPEC: usize = 3;
pub const PI_NAME: usize = 1;
pub const PI_VERSION: usize = 2;
pub const PI_HASHES: usize = 3;
pub const PI_DESCRIPTION: usize = 4;
pub const PI_ARCH: usize = 5;
pub const PI_LICENSE: usize = 6;
pub const PI_ORIGIN: usize = 7;
pub const PI_MAINTAINER: usize = 8;
pub const PI_URL: usize = 9;
pub const PI_BUILD_TIME: usize = 11;
pub const PI_FILE_SIZE: usize = 13;
pub const PI_PROVIDER_PRIORITY: usize = 14;
pub const PI_DEPENDS: usize = 15;
pub const PI_PROVIDES: usize = 16;
pub const PI_INSTALL_IF: usize = 18;
pub const DEP_NAME: usize = 1;
pub const DEP_VERSION: usize = 2;
pub const DEP_MATCH: usize = 3;
// Bits of `DEP_MATCH` (apk-tools `APK_VERSION_*`, `APK_DEPMASK_*`).
pub const MATCH_EQUAL: u64 = 1;
pub const MATCH_LESS: u64 = 2;
pub const MATCH_GREATER: u64 = 4;
pub const MATCH_FUZZY: u64 = 8;
pub const MATCH_CONFLICT: u64 = 16;
pub const PKG_PKGINFO: usize = 1;
pub const PKG_PATHS: usize = 2;
pub const DI_FILES: usize = 3;
pub const FI_SIZE: usize = 3;
pub const FI_HASHES: usize = 5;
pub const FI_TARGET: usize = 6;

/// What a v3 package says about itself, after its data was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3Package {
    pub name: String,
    pub version: String,
    pub arch: Option<String>,
    /// Digests of the ADB block, for comparing with the index's identity.
    pub adb_sha256: [u8; 32],
    pub adb_sha512: Vec<u8>,
    /// A signature block verified with one of the configured keys.
    pub signed: bool,
}

/// Each file's expected content, per directory: (size, digest, carries a data block). Files with
/// a link target or no content have no data block.
type Expected = Vec<Vec<(u64, Option<Vec<u8>>, bool)>>;

fn expected_files(pkg: &Obj) -> Expected {
    let mut out = Vec::new();
    let Some(paths) = pkg.obj(PKG_PATHS) else {
        return out;
    };
    for d in 1..=paths.len() {
        let mut files = Vec::new();
        if let Some(fs) = paths.obj(d).and_then(|p| p.obj(DI_FILES)) {
            for f in 1..=fs.len() {
                let fo = fs.obj(f);
                let size = fo.and_then(|o| o.int(FI_SIZE)).unwrap_or(0);
                let target = fo.and_then(|o| o.blob(FI_TARGET)).is_some();
                files.push((
                    size,
                    fo.and_then(|o| o.blob(FI_HASHES)).map(<[u8]>::to_vec),
                    size > 0 && !target,
                ));
            }
        }
        out.push(files);
    }
    out
}

/// A file digest by its length (apk-tools picks the algorithm the same way).
enum FileHash {
    Sha1(Sha1),
    Sha256(Sha256),
    Sha512(Sha512),
}

impl FileHash {
    fn for_len(len: usize) -> Option<FileHash> {
        match len {
            20 => Some(FileHash::Sha1(Sha1::new())),
            32 => Some(FileHash::Sha256(Sha256::new())),
            64 => Some(FileHash::Sha512(Sha512::new())),
            _ => None,
        }
    }
    fn update(&mut self, b: &[u8]) {
        match self {
            FileHash::Sha1(h) => h.update(b),
            FileHash::Sha256(h) => h.update(b),
            FileHash::Sha512(h) => h.update(b),
        }
    }
    fn finish(self) -> Vec<u8> {
        match self {
            FileHash::Sha1(h) => h.finalize().to_vec(),
            FileHash::Sha256(h) => h.finalize().to_vec(),
            FileHash::Sha512(h) => h.finalize().to_vec(),
        }
    }
}

/// Read a v3 package from `r` (after [`open`]): its ADB, its signatures, and every data block,
/// each checked against the size and digest the ADB lists for its file. Data is streamed, never
/// held in memory.
pub fn read_package(r: &mut dyn Read, keys: &[RsaPublicKey]) -> Result<V3Package> {
    let schema = read_file_header(r)?;
    if schema != SCHEMA_PACKAGE {
        return Err(FeedError::Parse("not a v3 package (schema)".into()));
    }
    let mut adb: Option<Vec<u8>> = None;
    let mut sigs = Vec::new();
    let mut expected: Expected = Vec::new();
    let mut seen = 0usize;
    let mut last = (0u32, 0u32);
    while let Some((ty, len, pad)) = read_block_header(r)? {
        match ty {
            BLOCK_ADB if adb.is_none() => {
                if !(8..=MAX_ADB).contains(&len) {
                    return Err(FeedError::Parse("ADB: bad ADB block".into()));
                }
                let b = read_exact_vec(r, len)?;
                check_header(&b)?;
                let root = Obj::at(&b, root_val(&b))
                    .ok_or_else(|| FeedError::Parse("v3 package: no root object".into()))?;
                expected = expected_files(&root);
                adb = Some(b);
            }
            BLOCK_SIG if adb.is_some() && seen == 0 => {
                if len > MAX_SIG {
                    return Err(FeedError::Parse("ADB: signature block too large".into()));
                }
                sigs.push(read_exact_vec(r, len)?);
            }
            BLOCK_DATA if adb.is_some() => {
                if len < 8 {
                    return Err(FeedError::Parse("v3 package: short data block".into()));
                }
                let mut h = [0u8; 8];
                r.read_exact(&mut h)
                    .map_err(|_| FeedError::Parse("v3 package: truncated data block".into()))?;
                let pi = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
                let fi = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
                if (pi, fi) <= last {
                    return Err(FeedError::Parse("v3 package: data out of order".into()));
                }
                last = (pi, fi);
                let (size, digest, data) = expected
                    .get((pi as usize).wrapping_sub(1))
                    .and_then(|d| d.get((fi as usize).wrapping_sub(1)))
                    .cloned()
                    .ok_or_else(|| FeedError::Parse("v3 package: data for no file".into()))?;
                if !data {
                    return Err(FeedError::Parse("v3 package: data for a link".into()));
                }
                let n = len - 8;
                if n != size {
                    return Err(FeedError::Parse("v3 package: file size differs".into()));
                }
                let digest = digest
                    .ok_or_else(|| FeedError::Parse("v3 package: a file has no digest".into()))?;
                let mut hasher = FileHash::for_len(digest.len())
                    .ok_or_else(|| FeedError::Parse("v3 package: unknown file digest".into()))?;
                let mut left = n;
                let mut buf = vec![0u8; 64 * 1024];
                while left > 0 {
                    let want = left.min(buf.len() as u64) as usize;
                    r.read_exact(&mut buf[..want])
                        .map_err(|_| FeedError::Parse("v3 package: truncated data".into()))?;
                    hasher.update(&buf[..want]);
                    left -= want as u64;
                }
                if hasher.finish() != digest {
                    return Err(FeedError::Checksum {
                        expected: hex::encode(&digest),
                        actual: "a file of the package differs from its metadata".into(),
                    });
                }
                seen += 1;
            }
            _ => {
                return Err(FeedError::Parse(format!(
                    "v3 package: unexpected block {ty}"
                )))
            }
        }
        skip(r, pad)?;
    }
    let adb = adb.ok_or_else(|| FeedError::Parse("v3 package: no ADB block".into()))?;
    let want = expected.iter().flatten().filter(|f| f.2).count();
    if seen != want {
        return Err(FeedError::Parse(format!(
            "v3 package: {seen} of {want} files have data"
        )));
    }
    let root = Obj::at(&adb, root_val(&adb)).expect("checked when read");
    let info = root
        .obj(PKG_PKGINFO)
        .ok_or_else(|| FeedError::Parse("v3 package: no package info".into()))?;
    let signed = sigs
        .iter()
        .any(|s| keys.iter().any(|k| signature_ok(schema, &adb, s, k)));
    Ok(V3Package {
        name: info.text(PI_NAME, 200).unwrap_or_default(),
        version: info.text(PI_VERSION, 100).unwrap_or_default(),
        arch: info.text(PI_ARCH, 32),
        adb_sha256: Sha256::digest(&adb).into(),
        adb_sha512: Sha512::digest(&adb).to_vec(),
        signed,
    })
}
