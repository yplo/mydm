// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Files, certificates and signatures for tests elsewhere in the workspace (without a Windows
//! toolchain).

use crate::{cms, der, oids, SignKey, Signer};

/// The smallest PE32+ program Windows will load: headers, one `.text` section with `ret`, and
/// `extra` bytes after it (like an installer's payload). Length deliberately not a multiple of 8.
pub fn tiny_exe(extra: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 0x400];
    f[0] = b'M';
    f[1] = b'Z';
    f[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80;
    f[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    f[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    f[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // sections
    f[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
    f[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // executable, large address
    let opt = coff + 20;
    let w16 = |f: &mut Vec<u8>, at: usize, v: u16| f[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let w32 = |f: &mut Vec<u8>, at: usize, v: u32| f[at..at + 4].copy_from_slice(&v.to_le_bytes());
    w16(&mut f, opt, 0x20b);
    w32(&mut f, opt + 4, 0x200); // SizeOfCode
    w32(&mut f, opt + 16, 0x1000); // AddressOfEntryPoint
    w32(&mut f, opt + 20, 0x1000); // BaseOfCode
    f[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
    w32(&mut f, opt + 32, 0x1000); // SectionAlignment
    w32(&mut f, opt + 36, 0x200); // FileAlignment
    w16(&mut f, opt + 40, 6); // OS version
    w16(&mut f, opt + 48, 6); // subsystem version
    w32(&mut f, opt + 56, 0x2000); // SizeOfImage
    w32(&mut f, opt + 60, 0x400); // SizeOfHeaders
    w16(&mut f, opt + 68, 3); // console
    w16(&mut f, opt + 70, 0x8160); // DLL characteristics
    f[opt + 72..opt + 80].copy_from_slice(&0x100000u64.to_le_bytes());
    f[opt + 80..opt + 88].copy_from_slice(&0x1000u64.to_le_bytes());
    f[opt + 88..opt + 96].copy_from_slice(&0x100000u64.to_le_bytes());
    f[opt + 96..opt + 104].copy_from_slice(&0x1000u64.to_le_bytes());
    w32(&mut f, opt + 108, 16); // NumberOfRvaAndSizes
    let sec = opt + 240;
    f[sec..sec + 5].copy_from_slice(b".text");
    w32(&mut f, sec + 8, 1); // VirtualSize
    w32(&mut f, sec + 12, 0x1000);
    w32(&mut f, sec + 16, 0x200); // SizeOfRawData
    w32(&mut f, sec + 20, 0x200); // PointerToRawData
    w32(&mut f, sec + 36, 0x6000_0020); // code, execute, read
    f[0x200] = 0xc3; // ret
    f.extend_from_slice(extra);
    f
}

/// A signer with a certificate of its own, made here: `subject` as (OID, value) in the order of
/// the certificate; `code_signing` false gives one for web servers.
pub fn self_signed(subject: &[(&str, &str)], code_signing: bool) -> Signer {
    let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let point = p256::ecdsa::VerifyingKey::from(&key).to_encoded_point(false);
    let bits = |b: &[u8]| der::tlv(0x03, &[&[0u8], b].concat());
    let parts: Vec<Vec<u8>> = subject
        .iter()
        .map(|(oid, v)| {
            der::set_of(vec![der::seq(&[
                &der::oid(oid),
                &der::tlv(0x0c, v.as_bytes()),
            ])])
        })
        .collect();
    let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let name = der::seq(&parts);
    let alg = der::seq(&[&der::oid(oids::ECDSA_SHA256)]);
    let now = chrono::Utc::now();
    let validity = der::seq(&[
        &der::utc_time(now - chrono::Duration::days(1)),
        &der::utc_time(now + chrono::Duration::days(365)),
    ]);
    let spki = der::seq(&[
        &der::seq(&[
            &der::oid("1.2.840.10045.2.1"),
            &der::oid("1.2.840.10045.3.1.7"),
        ]),
        &bits(point.as_bytes()),
    ]);
    let purpose = if code_signing {
        "1.3.6.1.5.5.7.3.3"
    } else {
        "1.3.6.1.5.5.7.3.1"
    };
    let extensions = der::seq(&[&der::seq(&[
        &der::oid("2.5.29.37"),
        &der::octets(&der::seq(&[&der::oid(purpose)])),
    ])]);
    let tbs = der::seq(&[
        &der::ctx(0, &der::int(2)),
        &der::int(rand::random::<u32>() as u64 + 1),
        &alg,
        &name,
        &validity,
        &name,
        &spki,
        &der::ctx(3, &extensions),
    ]);
    let key = SignKey::P256(key);
    let signature = key.sign(&tbs).expect("signing in memory");
    let cert = der::seq(&[&tbs, &alg, &bits(&signature)]);
    Signer {
        cert,
        chain: vec![],
        key,
    }
}

/// `AppxSignature.p7x` of a package whose block map has this SHA-256.
pub fn appx_signature(signer: &Signer, block_map: &[u8; 32]) -> Vec<u8> {
    let mut digests = b"APPX".to_vec();
    for (tag, hash) in [
        (b"AXPC", &[1u8; 32]),
        (b"AXCD", &[2u8; 32]),
        (b"AXCT", &[3u8; 32]),
        (b"AXBM", block_map),
    ] {
        digests.extend_from_slice(tag);
        digests.extend_from_slice(hash);
    }
    let idc = der::seq(&[
        &der::seq(&[&der::oid(oids::SPC_SIPINFO)]),
        &der::seq(&[&der::alg_null(oids::SHA256), &der::octets(&digests)]),
    ]);
    let content = der::one(&idc).expect("just made").content.to_vec();
    let encap = der::seq(&[&der::oid(oids::SPC_INDIRECT_DATA), &der::ctx(0, &idc)]);
    let signed = cms::sign(signer, 1, oids::SPC_INDIRECT_DATA, encap, &content, vec![])
        .expect("signing in memory");
    [b"PKCX".to_vec(), signed.finish(vec![])].concat()
}
