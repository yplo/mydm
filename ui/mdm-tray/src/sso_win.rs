// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The work apps certificate on Windows (`crate::sso`): a P-256 key in the person's CNG key store
//! (the TPM through the Platform Crypto Provider, else Windows' software store), never
//! exportable, and its certificate in the person's own certificate store, where Edge and Chrome
//! find it. Ours are the certificates whose key container has our name.

use super::{Held, Pending};
use anyhow::{bail, Context, Result};
use base64::Engine as _;
use mdm_core::device_sso::{csr_p256, CertificateResponse, KeyProtection, CSR_SUBJECT};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Security::Cryptography::{
    CertAddCertificateContextToStore, CertCloseStore, CertCreateCertificateContext,
    CertDeleteCertificateFromStore, CertDuplicateCertificateContext, CertEnumCertificatesInStore,
    CertFreeCertificateContext, CertGetCertificateContextProperty, CertOpenStore,
    CertSetCertificateContextProperty, NCryptCreatePersistedKey, NCryptDeleteKey, NCryptExportKey,
    NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider, NCryptSignHash,
    CERT_CONTEXT, CERT_FRIENDLY_NAME_PROP_ID, CERT_KEY_PROV_INFO_PROP_ID,
    CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER,
    CRYPT_INTEGER_BLOB, CRYPT_KEY_PROV_INFO, HCERTSTORE, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
    NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG, X509_ASN_ENCODING,
};

const TPM: &str = "Microsoft Platform Crypto Provider";
const SOFTWARE: &str = "Microsoft Software Key Storage Provider";
/// Key containers of ours start with this.
const CONTAINER: &str = "MyDM-work-apps-";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

struct Obj(NCRYPT_HANDLE);
impl Drop for Obj {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

fn check(r: i32, what: &str) -> Result<()> {
    if r != 0 {
        bail!("{what}: 0x{:08x}", r as u32);
    }
    Ok(())
}

fn provider(name: &str) -> Result<Obj> {
    let mut p: NCRYPT_PROV_HANDLE = 0;
    check(
        unsafe { NCryptOpenStorageProvider(&mut p, wide(name).as_ptr(), 0) },
        name,
    )?;
    Ok(Obj(p))
}

pub struct Key {
    container: String,
    provider: &'static str,
}

fn make(prov: &'static str) -> Result<(Key, Obj)> {
    let p = provider(prov)?;
    let container = format!("{CONTAINER}{}", uuid::Uuid::new_v4());
    let mut k: NCRYPT_KEY_HANDLE = 0;
    // Neither provider lets a key out unless an export policy is set, and none is.
    check(
        unsafe {
            NCryptCreatePersistedKey(
                p.0,
                &mut k,
                wide("ECDSA_P256").as_ptr(),
                wide(&container).as_ptr(),
                0,
                0,
            )
        },
        "making a key",
    )?;
    let k = Obj(k);
    check(
        unsafe { NCryptFinalizeKey(k.0, NCRYPT_SILENT_FLAG) },
        "making a key",
    )?;
    Ok((
        Key {
            container,
            provider: prov,
        },
        k,
    ))
}

/// X and Y of the key.
fn public(k: &Obj) -> Result<[u8; 64]> {
    let mut buf = [0u8; 256];
    let mut n = 0u32;
    check(
        unsafe {
            NCryptExportKey(
                k.0,
                0,
                wide("ECCPUBLICBLOB").as_ptr(),
                null(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut n,
                NCRYPT_SILENT_FLAG,
            )
        },
        "reading the public key",
    )?;
    // BCRYPT_ECCKEY_BLOB: magic, length of one coordinate, X, Y.
    if n != 72 || buf[4..8] != 32u32.to_le_bytes() {
        bail!("unexpected public key");
    }
    Ok(buf[8..72].try_into()?)
}

fn sign(k: &Obj, digest: &[u8; 32]) -> Result<[u8; 64]> {
    let mut sig = [0u8; 64];
    let mut n = 0u32;
    check(
        unsafe {
            NCryptSignHash(
                k.0,
                null(),
                digest.as_ptr(),
                32,
                sig.as_mut_ptr(),
                64,
                &mut n,
                NCRYPT_SILENT_FLAG,
            )
        },
        "signing with the key",
    )?;
    if n != 64 {
        bail!("unexpected signature");
    }
    Ok(sig)
}

fn try_request(prov: &'static str, protection: KeyProtection) -> Result<Pending> {
    let (key, k) = make(prov)?;
    let made = public(&k).and_then(|p| csr_p256(&p, |d| sign(&k, d)));
    drop(k);
    match made {
        Ok(der) => Ok(Pending {
            csr: base64::engine::general_purpose::STANDARD.encode(der),
            protection,
            key,
        }),
        Err(e) => {
            delete_key(prov, &key.container);
            Err(e)
        }
    }
}

pub fn request() -> Result<Pending> {
    // No TPM, one without P-256, or Windows 7: the software store.
    try_request(TPM, KeyProtection::Tpm).or_else(|_| try_request(SOFTWARE, KeyProtection::Software))
}

pub fn discard(p: Pending) {
    delete_key(p.key.provider, &p.key.container);
}

fn delete_key(prov: &str, container: &str) {
    if !container.starts_with(CONTAINER) {
        return;
    }
    let Ok(p) = provider(prov) else { return };
    let mut k: NCRYPT_KEY_HANDLE = 0;
    if unsafe { NCryptOpenKey(p.0, &mut k, wide(container).as_ptr(), 0, NCRYPT_SILENT_FLAG) } != 0 {
        return;
    }
    // No NCRYPT_SILENT_FLAG here: the TPM's provider refuses it for a delete (NTE_BAD_FLAGS).
    let r = unsafe { NCryptDeleteKey(k, 0) };
    if r != 0 {
        // Deleting frees the handle; a failed delete doesn't.
        unsafe { NCryptFreeObject(k) };
        eprintln!("mydm-tray: removing a work apps key: 0x{:08x}", r as u32);
    }
}

struct Store(HCERTSTORE);
impl Drop for Store {
    fn drop(&mut self) {
        unsafe { CertCloseStore(self.0, 0) };
    }
}

fn my() -> Result<Store> {
    let s = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_CURRENT_USER,
            wide("MY").as_ptr() as *const _,
        )
    };
    if s.is_null() {
        return Err(std::io::Error::last_os_error()).context("the certificate store");
    }
    Ok(Store(s))
}

unsafe fn text(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// The key container and provider of a certificate, when it is ours.
unsafe fn ours(c: *const CERT_CONTEXT) -> Option<(String, String)> {
    let mut n = 0u32;
    if CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, null_mut(), &mut n) == 0 {
        return None;
    }
    let mut buf = vec![0u64; (n as usize).div_ceil(8)];
    if CertGetCertificateContextProperty(
        c,
        CERT_KEY_PROV_INFO_PROP_ID,
        buf.as_mut_ptr() as *mut _,
        &mut n,
    ) == 0
    {
        return None;
    }
    let i = &*(buf.as_ptr() as *const CRYPT_KEY_PROV_INFO);
    let container = text(i.pwszContainerName);
    container
        .starts_with(CONTAINER)
        .then(|| (container, text(i.pwszProvName)))
}

unsafe fn der<'a>(c: *const CERT_CONTEXT) -> &'a [u8] {
    std::slice::from_raw_parts((*c).pbCertEncoded, (*c).cbCertEncoded as usize)
}

fn sha(b: &[u8]) -> String {
    mdm_core::fido::sha256(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Calls `f` for every certificate of ours: context, its container and provider.
fn each(mut f: impl FnMut(*const CERT_CONTEXT, String, String)) -> Result<()> {
    let s = my()?;
    let mut c: *const CERT_CONTEXT = null();
    loop {
        c = unsafe { CertEnumCertificatesInStore(s.0, c) };
        if c.is_null() {
            return Ok(());
        }
        if let Some((container, prov)) = unsafe { ours(c) } {
            f(c, container, prov);
        }
    }
}

pub fn list() -> Result<Vec<Held>> {
    let mut out = vec![];
    each(|c, _, _| {
        let t = unsafe { (*(*c).pCertInfo).NotAfter };
        let ft = (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
        out.push(Held {
            sha256: sha(unsafe { der(c) }),
            not_after: (ft / 10_000_000) as i64 - 11_644_473_600,
        });
    })?;
    Ok(out)
}

pub fn install(p: Pending, c: &CertificateResponse) -> Result<()> {
    let r = add(&p.key, c);
    if r.is_err() {
        discard(p);
    }
    r
}

fn add(key: &Key, c: &CertificateResponse) -> Result<()> {
    let pem: String = c
        .chain
        .first()
        .context("no certificate in the answer")?
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let der = base64::engine::general_purpose::STANDARD.decode(pem)?;
    let ctx =
        unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32) };
    if ctx.is_null() {
        return Err(std::io::Error::last_os_error()).context("reading the certificate");
    }
    let done = (|| {
        let mut container = wide(&key.container);
        let mut prov = wide(key.provider);
        let info = CRYPT_KEY_PROV_INFO {
            pwszContainerName: container.as_mut_ptr(),
            pwszProvName: prov.as_mut_ptr(),
            dwProvType: 0,
            dwFlags: 0,
            cProvParam: 0,
            rgProvParam: null_mut(),
            dwKeySpec: 0,
        };
        let mut name = wide(CSR_SUBJECT);
        let blob = CRYPT_INTEGER_BLOB {
            cbData: (name.len() * 2) as u32,
            pbData: name.as_mut_ptr() as *mut u8,
        };
        let s = my()?;
        let ok = unsafe {
            CertSetCertificateContextProperty(
                ctx,
                CERT_KEY_PROV_INFO_PROP_ID,
                0,
                &info as *const _ as *const _,
            ) != 0
                && CertSetCertificateContextProperty(
                    ctx,
                    CERT_FRIENDLY_NAME_PROP_ID,
                    0,
                    &blob as *const _ as *const _,
                ) != 0
                && CertAddCertificateContextToStore(
                    s.0,
                    ctx,
                    CERT_STORE_ADD_REPLACE_EXISTING,
                    null_mut(),
                ) != 0
        };
        if !ok {
            return Err(std::io::Error::last_os_error()).context("storing the certificate");
        }
        Ok(())
    })();
    unsafe { CertFreeCertificateContext(ctx) };
    done
}

pub fn remove(sha256: &str) -> Result<()> {
    let mut failed = None;
    let mut keys = vec![];
    each(|c, container, prov| {
        if !sha(unsafe { der(c) }).eq_ignore_ascii_case(sha256) {
            return;
        }
        // Deleting frees the context it gets; the enumeration still needs its own.
        let dup = unsafe { CertDuplicateCertificateContext(c) };
        if unsafe { CertDeleteCertificateFromStore(dup) } == 0 {
            failed = Some(std::io::Error::last_os_error());
        } else {
            keys.push((container, prov));
        }
    })?;
    for (container, prov) in keys {
        delete_key(&prov, &container);
    }
    match failed {
        Some(e) => Err(e).context("removing a certificate"),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A software key in the runner's own key store, deleted again: the request it signs is one
    /// well-formed sequence, and the key can't be exported.
    #[test]
    fn software_key_signs_a_request_and_stays() {
        let p = try_request(SOFTWARE, KeyProtection::Software).unwrap();
        let der = base64::engine::general_purpose::STANDARD
            .decode(&p.csr)
            .unwrap();
        assert_eq!(der[0], 0x30);
        let prov = provider(SOFTWARE).unwrap();
        let open = || {
            let mut k: NCRYPT_KEY_HANDLE = 0;
            let r = unsafe {
                NCryptOpenKey(
                    prov.0,
                    &mut k,
                    wide(&p.key.container).as_ptr(),
                    0,
                    NCRYPT_SILENT_FLAG,
                )
            };
            (r, Obj(k))
        };
        {
            let (r, k) = open();
            assert_eq!(r, 0);
            let mut n = 0u32;
            let r = unsafe {
                NCryptExportKey(
                    k.0,
                    0,
                    wide("ECCPRIVATEBLOB").as_ptr(),
                    null(),
                    null_mut(),
                    0,
                    &mut n,
                    NCRYPT_SILENT_FLAG,
                )
            };
            let mut buf = vec![0u8; n.max(256) as usize];
            let r2 = unsafe {
                NCryptExportKey(
                    k.0,
                    0,
                    wide("ECCPRIVATEBLOB").as_ptr(),
                    null(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut n,
                    NCRYPT_SILENT_FLAG,
                )
            };
            assert!(r != 0 || r2 != 0, "the private key can be exported");
        }
        delete_key(SOFTWARE, &p.key.container);
        assert_ne!(open().0, 0);
    }
}
