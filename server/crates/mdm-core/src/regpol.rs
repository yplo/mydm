// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The `Registry.pol` file format (Microsoft, "Registry Policy File Format"): the signature
//! `PReg`, version 1 (little-endian u32), then entries `[key;value;type;size;data]` where the
//! brackets, semicolons, key and value name are UTF-16LE (names NUL-terminated), `type` and `size`
//! are little-endian u32 and `data` is raw. Value names starting with `**` are instructions
//! (`**del.<name>` deletes a value). Pure Rust so it is unit-tested on any platform; shared by the
//! agent (local group policy) and the server (import of Microsoft's GPO backups, `mdm-admx`).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub value: String,
    pub ty: u32,
    pub data: Vec<u8>,
}

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;
pub const REG_QWORD: u32 = 11;

const SIGNATURE: &[u8] = b"PReg";
const VERSION: u32 = 1;

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(|u| u.to_le_bytes())
        .collect()
}

fn ch(c: char) -> [u8; 2] {
    (c as u16).to_le_bytes()
}

pub fn string_data(s: &str) -> Vec<u8> {
    utf16z(s)
}

pub fn multi_string_data(items: &[String]) -> Vec<u8> {
    let mut out: Vec<u8> = items.iter().flat_map(|s| utf16z(s)).collect();
    out.extend([0, 0]);
    out
}

pub fn encode(entries: &[Entry]) -> Vec<u8> {
    let mut out = SIGNATURE.to_vec();
    out.extend(VERSION.to_le_bytes());
    for e in entries {
        out.extend(ch('['));
        out.extend(utf16z(&e.key));
        out.extend(ch(';'));
        out.extend(utf16z(&e.value));
        out.extend(ch(';'));
        out.extend(e.ty.to_le_bytes());
        out.extend(ch(';'));
        out.extend((e.data.len() as u32).to_le_bytes());
        out.extend(ch(';'));
        out.extend(&e.data);
        out.extend(ch(']'));
    }
    out
}

pub fn decode(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    if bytes.is_empty() {
        return Ok(vec![]);
    }
    if bytes.len() < 8 || &bytes[..4] != SIGNATURE {
        return Err("not a Registry.pol file".into());
    }
    let mut at = 8;
    let mut out = vec![];
    let u16_at = |i: usize| -> Option<u16> {
        Some(u16::from_le_bytes(bytes.get(i..i + 2)?.try_into().ok()?))
    };
    let u32_at = |i: usize| -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(i..i + 4)?.try_into().ok()?))
    };
    let bad = || "damaged Registry.pol".to_string();
    // A NUL-terminated UTF-16 string, then the expected separator.
    let string = |at: &mut usize| -> Result<String, String> {
        let mut units = vec![];
        loop {
            let u = u16_at(*at).ok_or_else(bad)?;
            *at += 2;
            if u == 0 {
                break;
            }
            units.push(u);
        }
        String::from_utf16(&units).map_err(|_| bad())
    };
    let expect = |at: &mut usize, c: char| -> Result<(), String> {
        if u16_at(*at) != Some(c as u16) {
            return Err(bad());
        }
        *at += 2;
        Ok(())
    };
    while at < bytes.len() {
        expect(&mut at, '[')?;
        let key = string(&mut at)?;
        expect(&mut at, ';')?;
        let value = string(&mut at)?;
        expect(&mut at, ';')?;
        let ty = u32_at(at).ok_or_else(bad)?;
        at += 4;
        expect(&mut at, ';')?;
        let size = u32_at(at).ok_or_else(bad)? as usize;
        at += 4;
        expect(&mut at, ';')?;
        let data = bytes.get(at..at + size).ok_or_else(bad)?.to_vec();
        at += size;
        expect(&mut at, ']')?;
        out.push(Entry {
            key,
            value,
            ty,
            data,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_known_bytes() {
        let e = vec![
            Entry {
                key: r"Software\Policies\Microsoft\Windows\Personalization".into(),
                value: "NoLockScreenCamera".into(),
                ty: REG_DWORD,
                data: 1u32.to_le_bytes().to_vec(),
            },
            Entry {
                key: r"Software\Policies\X".into(),
                value: "Name".into(),
                ty: REG_SZ,
                data: string_data("é ok"),
            },
            Entry {
                key: r"Software\Policies\X".into(),
                value: "**del.Old".into(),
                ty: REG_SZ,
                data: string_data(" "),
            },
        ];
        let b = encode(&e);
        assert_eq!(&b[..8], b"PReg\x01\x00\x00\x00");
        assert_eq!(&b[8..10], b"[\x00");
        assert_eq!(decode(&b).unwrap(), e);
        assert_eq!(decode(&[]).unwrap(), vec![]);
        assert!(decode(b"PRex\x01\x00\x00\x00").is_err());
        assert!(decode(&b[..b.len() - 1]).is_err());
    }
}
