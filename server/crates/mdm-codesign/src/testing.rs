// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Files for tests elsewhere in the workspace (a program to sign without a Windows toolchain).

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
