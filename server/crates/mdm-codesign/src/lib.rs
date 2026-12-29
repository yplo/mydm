// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Authenticode signing of Windows programs and installers with the MyDM code-signing
//! certificate, and the local RFC 3161 time-stamping authority (docs/design/code-signing.md;
//! owner, 16 Dec 2026: sign uploaded EXEs and MSIs that arrive unsigned, with certificates under
//! the MyDM root, time-stamped, locally if wanted).
//!
//! Pure Rust, runs on the Linux server (AGENTS.md: no Windows tools on the server). Formats: PE
//! (EXE, DLL) and Windows Installer compound files (MSI, MSP, MST). SHA-256 only. Signing is in
//! two steps so the time stamp, which may come over the network, sits between them:
//!
//! ```ignore
//! let p = mdm_codesign::prepare(&input, &signer, &opts)?;      // reads the file, signs
//! let token = tsa_client(p.timestamp_digest()).await?;          // optional
//! let out = p.write(&input, &output, token)?;                   // writes the signed copy
//! ```

pub mod appx;
pub mod cms;
pub mod der;
mod key;
mod msi;
pub mod oids;
mod pe;
pub mod publisher;
pub mod testing;
pub mod tsa;
pub mod verify;

pub use key::{SignKey, Signer};

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a Windows program (EXE, DLL) or Windows Installer package (MSI)")]
    UnknownFormat,
    #[error("the file is signed already")]
    AlreadySigned,
    #[error("the file is not signed")]
    Unsigned,
    #[error("damaged file: {0}")]
    Malformed(String),
    #[error("signing key: {0}")]
    Key(String),
    #[error("time stamp: {0}")]
    Timestamp(String),
    #[error("signature check: {0}")]
    Verify(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// What kind of file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pe,
    Msi,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Pe => "pe",
            Format::Msi => "msi",
        }
    }
}

/// The largest signature read into memory (real ones are some 10 KB).
pub(crate) const MAX_SIGNATURE: u64 = 16 << 20;

const CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// Recognise a file by its first bytes.
pub fn detect(path: &Path) -> Result<Format, Error> {
    let mut head = [0u8; 8];
    let mut f = File::open(path)?;
    let n = f.read(&mut head)?;
    if n == 8 && head == CFB_MAGIC {
        Ok(Format::Msi)
    } else if n >= 2 && &head[..2] == b"MZ" {
        Ok(Format::Pe)
    } else {
        Err(Error::UnknownFormat)
    }
}

/// Whether the file carries an Authenticode signature (any signer; not checked).
pub fn is_signed(path: &Path) -> Result<bool, Error> {
    match detect(path)? {
        Format::Pe => Ok(pe::layout(&mut File::open(path)?)?.signed()),
        Format::Msi => Ok(msi::signed(&msi::open(path)?)),
    }
}

/// How to sign.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Shown as the program name in Windows' prompts (SpcSpOpusInfo), e.g. the product name.
    pub program_name: Option<String>,
    /// A URL shown as "more information" (SpcSpOpusInfo).
    pub more_info_url: Option<String>,
}

/// A file read and signed, waiting for its time stamp.
pub struct Prepared {
    format: Format,
    digest: [u8; 32],
    signed: cms::Signed,
    pe: Option<pe::Layout>,
}

/// The `SpcIndirectDataContent` for a file digest.
fn indirect_data(format: Format, digest: &[u8; 32]) -> Vec<u8> {
    let data = match format {
        Format::Pe => {
            // SpcPeImageData { flags (includeResources set, as osslsigncode), file [0] SpcLink
            // file [2] SpcString unicode "<<<Obsolete>>>" }
            let link = der::ctx(2, &der::bmp(0x80, "<<<Obsolete>>>"));
            der::seq(&[
                &der::oid(oids::SPC_PE_IMAGE_DATA),
                &der::seq(&[&[0x03, 0x02, 0x07, 0x80], &der::ctx(0, &link)]),
            ])
        }
        Format::Msi => {
            // SpcSipInfo { 1, the MSI SIP's GUID, 0, 0, 0, 0, 0 }
            const MSI_SIP: [u8; 16] = [
                0xf1, 0x10, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x46,
            ];
            let z = der::int(0);
            der::seq(&[
                &der::oid(oids::SPC_SIPINFO),
                &der::seq(&[&der::int(1), &der::octets(&MSI_SIP), &z, &z, &z, &z, &z]),
            ])
        }
    };
    der::seq(&[
        &data,
        &der::seq(&[&der::alg_null(oids::SHA256), &der::octets(digest)]),
    ])
}

/// The Authenticode digest of a file, signed or not.
pub fn file_digest(path: &Path) -> Result<(Format, [u8; 32]), Error> {
    let format = detect(path)?;
    let d = match format {
        Format::Pe => {
            let mut f = File::open(path)?;
            let l = pe::layout(&mut f)?;
            pe::digest(&mut f, &l)?
        }
        Format::Msi => msi::digest(&mut msi::open(path)?)?,
    };
    Ok((format, d))
}

/// Read `input`, compute its digest and sign it. Refuses a file that is signed already.
pub fn prepare(input: &Path, signer: &Signer, opts: &Options) -> Result<Prepared, Error> {
    let format = detect(input)?;
    let (digest, layout) = match format {
        Format::Pe => {
            let mut f = File::open(input)?;
            let l = pe::layout(&mut f)?;
            if l.signed() {
                return Err(Error::AlreadySigned);
            }
            (pe::digest(&mut f, &l)?, Some(l))
        }
        Format::Msi => {
            let mut comp = msi::open(input)?;
            if msi::signed(&comp) {
                return Err(Error::AlreadySigned);
            }
            (msi::digest(&mut comp)?, None)
        }
    };
    let idc = indirect_data(format, &digest);
    // Authenticode's messageDigest is over the SpcIndirectDataContent's content octets only (its
    // tag and length left out).
    let idc_content = der::one(&idc)?.content.to_vec();
    let encap = der::seq(&[&der::oid(oids::SPC_INDIRECT_DATA), &der::ctx(0, &idc)]);
    let mut opus: Vec<Vec<u8>> = vec![];
    if let Some(n) = opts.program_name.as_deref().filter(|n| !n.is_empty()) {
        opus.push(der::ctx(0, &der::bmp(0x80, n)));
    }
    if let Some(u) = opts.more_info_url.as_deref().filter(|u| !u.is_empty()) {
        opus.push(der::ctx(1, &der::tlv(0x80, u.as_bytes())));
    }
    let opus_refs: Vec<&[u8]> = opus.iter().map(Vec::as_slice).collect();
    let attrs = vec![
        cms::attribute(oids::SPC_SP_OPUS_INFO, vec![der::seq(&opus_refs)]),
        cms::attribute(
            oids::SPC_STATEMENT_TYPE,
            vec![der::seq(&[&der::oid(oids::SPC_INDIVIDUAL_SP_KEY_PURPOSE)])],
        ),
    ];
    let signed = cms::sign(
        signer,
        1,
        oids::SPC_INDIRECT_DATA,
        encap,
        &idc_content,
        attrs,
    )?;
    Ok(Prepared {
        format,
        digest,
        signed,
        pe: layout,
    })
}

/// What was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub format: Format,
    /// The file's Authenticode digest (SHA-256, hex).
    pub authenticode_sha256: String,
    pub timestamp: Option<tsa::TokenInfo>,
}

impl Prepared {
    pub fn format(&self) -> Format {
        self.format
    }

    /// What a time stamp must cover: the SHA-256 of the signature value.
    pub fn timestamp_digest(&self) -> [u8; 32] {
        Sha256::digest(&self.signed.signature).into()
    }

    /// Write the signed copy of `input` (the same file [`prepare`] read) to `output`, with the
    /// time-stamp token if there is one (checked to cover this signature).
    pub fn write(
        self,
        input: &Path,
        output: &Path,
        token: Option<Vec<u8>>,
    ) -> Result<Outcome, Error> {
        let ts_digest = self.timestamp_digest();
        let mut timestamp = None;
        let mut unsigned = vec![];
        if let Some(t) = token {
            timestamp = Some(tsa::check_token(&t, &ts_digest, None)?);
            unsigned.push(cms::attribute(oids::RFC3161_COUNTER_SIGN, vec![t]));
        }
        let pkcs7 = self.signed.finish(unsigned);
        match (self.format, self.pe) {
            (Format::Pe, Some(l)) => pe::write(input, output, &l, &pkcs7)?,
            _ => msi::write(input, output, &pkcs7)?,
        }
        Ok(Outcome {
            format: self.format,
            authenticode_sha256: hex(&self.digest),
            timestamp,
        })
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A signature found on a file, checked for integrity only: the file's digest matches the signed
/// one and the signer's signature verifies with the certificate it names. Whether that
/// certificate is trusted is not checked here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub format: Format,
    pub signer: String,
    pub signer_cert: Vec<u8>,
    pub timestamp: Option<tsa::TokenInfo>,
}

/// Read and check a file's signature (see [`Found`]).
pub fn check(path: &Path) -> Result<Found, Error> {
    let (format, digest) = file_digest(path)?;
    let sig = match format {
        Format::Pe => {
            let mut f = File::open(path)?;
            let l = pe::layout(&mut f)?;
            pe::read_signature(&mut f, &l)?
        }
        Format::Msi => msi::read_signature(&mut msi::open(path)?)?,
    };
    let bad = |m: &str| Error::Verify(m.to_string());
    let p = cms::parse(&sig)?;
    if p.content_type != oids::SPC_INDIRECT_DATA {
        return Err(bad("not an Authenticode signature"));
    }
    let idc = der::children(der::one(p.content)?.content)?;
    let di = der::children(idc.get(1).ok_or_else(|| bad("no digest"))?.content)?;
    let alg = der::oid_str(der::children(di[0].content)?[0].content);
    if alg != oids::SHA256 {
        return Err(bad("only SHA-256 signatures are checked here"));
    }
    if di.get(1).map(|d| d.content) != Some(&digest[..]) {
        return Err(bad("the file changed after it was signed"));
    }
    let md = p
        .attr(oids::MESSAGE_DIGEST)
        .ok_or_else(|| bad("no message digest"))?;
    if der::one(md)?.content != &Sha256::digest(der::one(p.content)?.content)[..] {
        return Err(bad("the signed attributes don't match the content"));
    }
    let cert = tsa::signer_cert(&p).ok_or_else(|| bad("the signer's certificate is missing"))?;
    verify::signature(cert, &p.signature_alg, &p.signed_attrs_set, p.signature)
        .map_err(|e| bad(&e.to_string()))?;
    let signer = x509_parser::parse_x509_certificate(cert)
        .ok()
        .and_then(|(_, c)| {
            c.subject()
                .iter_common_name()
                .next()
                .and_then(|n| n.as_str().ok().map(str::to_string))
        })
        .unwrap_or_default();
    let timestamp = timestamp_of(&sig, p.signature)?;
    Ok(Found {
        format,
        signer,
        signer_cert: cert.to_vec(),
        timestamp,
    })
}

/// Whether the file is intact and signed in this name (the organization or common name of the
/// signer's certificate). The certificate's own chain isn't judged here: Windows does that where
/// the file is used.
pub fn signed_by(path: &Path, name: &str) -> Result<(), Error> {
    let f = check(path)?;
    let (_, c) = x509_parser::parse_x509_certificate(&f.signer_cert)
        .map_err(|e| Error::Verify(e.to_string()))?;
    let s = c.subject();
    let is = s
        .iter_organization()
        .chain(s.iter_common_name())
        .any(|a| a.as_str().is_ok_and(|v| v == name));
    if is {
        Ok(())
    } else {
        Err(Error::Verify(format!(
            "it is signed by {}, not by {name}",
            f.signer
        )))
    }
}

/// The RFC 3161 counter-signature in a signature's unsigned attributes, checked.
fn timestamp_of(sig: &[u8], signature_value: &[u8]) -> Result<Option<tsa::TokenInfo>, Error> {
    // ContentInfo -> [0] -> SignedData -> last element SignerInfos -> SignerInfo -> [1]
    let top = der::children(der::one(sig)?.content)?;
    let sd = der::children(der::one(top[1].content)?.content)?;
    let infos = der::children(sd.last().map(|e| e.content).unwrap_or_default())?;
    let si = der::children(infos.first().map(|e| e.content).unwrap_or_default())?;
    let Some(unsigned) = si.iter().find(|e| e.tag == 0xa1) else {
        return Ok(None);
    };
    for a in der::children(unsigned.content)? {
        let parts = der::children(a.content)?;
        if parts.len() == 2 && der::oid_str(parts[0].content) == oids::RFC3161_COUNTER_SIGN {
            let token = der::children(parts[1].content)?;
            let t = token
                .first()
                .ok_or_else(|| Error::Verify("empty time stamp".into()))?;
            let d: [u8; 32] = Sha256::digest(signature_value).into();
            return Ok(Some(tsa::check_token(t.raw, &d, None)?));
        }
    }
    Ok(None)
}
