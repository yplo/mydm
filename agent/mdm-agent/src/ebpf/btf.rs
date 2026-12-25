// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A small reader of the kernel's BTF (`/sys/kernel/btf/vmlinux`): where a field sits in a kernel
//! structure, and how many parameters a function takes. The BPF programs read kernel memory at
//! the offsets found here (docs/design/linux-enforcement-with-ebpf.md, "Build spec"), since Rust
//! has no CO-RE field relocations and the fields move between kernels.
//!
//! Format: the kernel's `Documentation/bpf/btf.rst`. Only what offsets need is decoded; every
//! other kind is skipped by its size. Members inside anonymous structs and unions are found too.

use std::collections::HashMap;

const MAGIC: u16 = 0xeb9f;

const KIND_INT: u32 = 1;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_ENUM64: u32 = 19;

#[derive(Debug, Clone)]
struct Member {
    name: String,
    type_id: u32,
    /// In bits.
    offset: u32,
}

#[derive(Debug, Clone)]
struct Type {
    kind: u32,
    name: String,
    /// The size of structs and unions; the target of everything that refers to another type.
    size_or_type: u32,
    members: Vec<Member>,
    /// FUNC_PROTO: how many parameters.
    params: u32,
}

/// The parsed type section.
pub struct Btf {
    types: Vec<Type>,
    by_name: HashMap<(u32, String), u32>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn name_at(strs: &[u8], at: u32) -> String {
    let s = strs.get(at as usize..).unwrap_or_default();
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}

impl Btf {
    pub fn parse(b: &[u8]) -> Result<Btf, String> {
        if u16_at(b, 0) != Some(MAGIC) {
            return Err("not BTF (wrong magic, or not little-endian)".into());
        }
        let hdr = u32_at(b, 4).ok_or("short header")? as usize;
        let field = |at| u32_at(b, at).map(|v| v as usize).ok_or("short header");
        let (type_off, type_len, str_off, str_len) =
            (field(8)?, field(12)?, field(16)?, field(20)?);
        let types_b = b
            .get(hdr + type_off..hdr + type_off + type_len)
            .ok_or("type section out of range")?;
        let strs = b
            .get(hdr + str_off..hdr + str_off + str_len)
            .ok_or("string section out of range")?;
        // Type 0 is void.
        let mut types = vec![Type {
            kind: 0,
            name: String::new(),
            size_or_type: 0,
            members: vec![],
            params: 0,
        }];
        let mut at = 0;
        while at < types_b.len() {
            let name_off = u32_at(types_b, at).ok_or("short type")?;
            let info = u32_at(types_b, at + 4).ok_or("short type")?;
            let size_or_type = u32_at(types_b, at + 8).ok_or("short type")?;
            at += 12;
            let vlen = (info & 0xffff) as usize;
            let kind = (info >> 24) & 0x1f;
            let kind_flag = info >> 31 == 1;
            let mut t = Type {
                kind,
                name: name_at(strs, name_off),
                size_or_type,
                members: vec![],
                params: 0,
            };
            match kind {
                KIND_INT | KIND_VAR | KIND_DECL_TAG => at += 4,
                KIND_ARRAY => at += 12,
                KIND_STRUCT | KIND_UNION => {
                    for _ in 0..vlen {
                        let m_name = u32_at(types_b, at).ok_or("short member")?;
                        let m_type = u32_at(types_b, at + 4).ok_or("short member")?;
                        let m_off = u32_at(types_b, at + 8).ok_or("short member")?;
                        // With kind_flag the top 8 bits are a bitfield's size.
                        let offset = if kind_flag {
                            m_off & 0x00ff_ffff
                        } else {
                            m_off
                        };
                        t.members.push(Member {
                            name: name_at(strs, m_name),
                            type_id: m_type,
                            offset,
                        });
                        at += 12;
                    }
                }
                KIND_ENUM => at += 8 * vlen,
                KIND_FUNC_PROTO => {
                    t.params = vlen as u32;
                    at += 8 * vlen;
                }
                KIND_DATASEC | KIND_ENUM64 => at += 12 * vlen,
                _ => {}
            }
            types.push(t);
        }
        if at != types_b.len() {
            return Err("type section ends inside a type".into());
        }
        let mut by_name = HashMap::new();
        for (id, t) in types.iter().enumerate() {
            if !t.name.is_empty() {
                by_name.entry((t.kind, t.name.clone())).or_insert(id as u32);
            }
        }
        Ok(Btf { types, by_name })
    }

    fn get(&self, id: u32) -> Option<&Type> {
        self.types.get(id as usize)
    }

    /// The byte offset of `field` in `struct name`, looking into anonymous members.
    pub fn offset(&self, name: &str, field: &str) -> Option<u32> {
        let id = *self.by_name.get(&(KIND_STRUCT, name.to_string()))?;
        self.find(id, field, 0, 0).map(|bits| bits / 8)
    }

    /// The first of `fields` that `struct name` has, with its byte offset.
    pub fn first_offset(&self, name: &str, fields: &[&str]) -> Option<(String, u32)> {
        fields
            .iter()
            .find_map(|f| self.offset(name, f).map(|o| (f.to_string(), o)))
    }

    fn find(&self, id: u32, field: &str, base_bits: u32, depth: u32) -> Option<u32> {
        let t = self.get(id)?;
        if depth > 8 || !matches!(t.kind, KIND_STRUCT | KIND_UNION) {
            return None;
        }
        for m in &t.members {
            if m.name == field {
                return Some(base_bits + m.offset);
            }
        }
        for m in t.members.iter().filter(|m| m.name.is_empty()) {
            if let Some(bits) = self.find(
                self.resolve(m.type_id),
                field,
                base_bits + m.offset,
                depth + 1,
            ) {
                return Some(bits);
            }
        }
        None
    }

    /// Through typedefs, const, volatile and the like to the type itself.
    fn resolve(&self, mut id: u32) -> u32 {
        for _ in 0..16 {
            match self.get(id) {
                Some(t) if matches!(t.kind, 8..=11 | 18) => id = t.size_or_type,
                _ => break,
            }
        }
        id
    }

    /// How many parameters function `name` takes (its FUNC's FUNC_PROTO).
    pub fn func_params(&self, name: &str) -> Option<u32> {
        let id = *self.by_name.get(&(KIND_FUNC, name.to_string()))?;
        let proto = self.get(self.get(id)?.size_or_type)?;
        (proto.kind == KIND_FUNC_PROTO).then_some(proto.params)
    }
}

/// A BTF blob built in tests.
#[cfg(test)]
pub mod build {
    pub struct Builder {
        types: Vec<u8>,
        strs: Vec<u8>,
        next: u32,
    }

    impl Default for Builder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Builder {
        pub fn new() -> Builder {
            Builder {
                types: vec![],
                strs: vec![0],
                next: 1,
            }
        }
        fn s(&mut self, name: &str) -> u32 {
            if name.is_empty() {
                return 0;
            }
            let at = self.strs.len() as u32;
            self.strs.extend_from_slice(name.as_bytes());
            self.strs.push(0);
            at
        }
        fn head(&mut self, name: &str, kind: u32, vlen: u32, flag: bool, size: u32) -> u32 {
            let n = self.s(name);
            self.types.extend_from_slice(&n.to_le_bytes());
            let info = (kind << 24) | vlen | if flag { 1 << 31 } else { 0 };
            self.types.extend_from_slice(&info.to_le_bytes());
            self.types.extend_from_slice(&size.to_le_bytes());
            self.next += 1;
            self.next - 1
        }
        pub fn int(&mut self, name: &str, size: u32) -> u32 {
            let id = self.head(name, 1, 0, false, size);
            self.types.extend_from_slice(&(size * 8).to_le_bytes());
            id
        }
        pub fn ptr(&mut self, to: u32) -> u32 {
            self.head("", 2, 0, false, to)
        }
        /// Members: (name, type, byte offset).
        pub fn structure(
            &mut self,
            kind: u32,
            name: &str,
            size: u32,
            members: &[(&str, u32, u32)],
        ) -> u32 {
            let names: Vec<u32> = members.iter().map(|m| self.s(m.0)).collect();
            let id = self.head(name, kind, members.len() as u32, false, size);
            for (m, n) in members.iter().zip(names) {
                self.types.extend_from_slice(&n.to_le_bytes());
                self.types.extend_from_slice(&m.1.to_le_bytes());
                self.types.extend_from_slice(&(m.2 * 8).to_le_bytes());
            }
            id
        }
        pub fn func(&mut self, name: &str, params: u32) -> u32 {
            let proto = self.head("", 13, params, false, 0);
            for _ in 0..params {
                self.types.extend_from_slice(&[0; 8]);
            }
            self.head(name, 12, 0, false, proto)
        }
        pub fn finish(self) -> Vec<u8> {
            let mut b = vec![];
            b.extend_from_slice(&0xeb9fu16.to_le_bytes());
            b.extend_from_slice(&[1, 0]);
            b.extend_from_slice(&24u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
            b.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
            b.extend_from_slice(&(self.strs.len() as u32).to_le_bytes());
            b.extend(self.types);
            b.extend(self.strs);
            b
        }
    }
}

#[cfg(test)]
mod tests {
    use super::build::Builder;
    use super::*;

    #[test]
    fn finds_fields_also_inside_anonymous_unions() {
        let mut b = Builder::new();
        let u32t = b.int("unsigned int", 4);
        let u64t = b.int("long unsigned int", 8);
        let anon = b.structure(5, "", 8, &[("i_ino", u64t, 0), ("other", u32t, 0)]);
        b.structure(
            4,
            "inode",
            128,
            &[("i_mode", u32t, 0), ("", anon, 64), ("i_rdev", u32t, 76)],
        );
        b.func("bpf_lsm_inode_setattr", 3);
        let btf = Btf::parse(&b.finish()).unwrap();
        assert_eq!(btf.offset("inode", "i_mode"), Some(0));
        assert_eq!(btf.offset("inode", "i_ino"), Some(64));
        assert_eq!(btf.offset("inode", "i_rdev"), Some(76));
        assert_eq!(btf.offset("inode", "nope"), None);
        assert_eq!(btf.offset("dentry", "d_sb"), None);
        assert_eq!(btf.func_params("bpf_lsm_inode_setattr"), Some(3));
        assert_eq!(btf.func_params("bpf_lsm_file_open"), None);
    }

    #[test]
    fn first_offset_takes_the_name_this_kernel_has() {
        let mut b = Builder::new();
        let i64t = b.int("long long int", 8);
        b.structure(4, "inode", 200, &[("i_ctime_sec", i64t, 96)]);
        let btf = Btf::parse(&b.finish()).unwrap();
        assert_eq!(
            btf.first_offset("inode", &["i_ctime", "__i_ctime", "i_ctime_sec"]),
            Some(("i_ctime_sec".into(), 96))
        );
    }

    #[test]
    fn refuses_what_isnt_btf() {
        assert!(Btf::parse(b"\x7fELF").is_err());
        let mut short = Builder::new().finish();
        short.truncate(20);
        assert!(Btf::parse(&short).is_err());
    }
}
