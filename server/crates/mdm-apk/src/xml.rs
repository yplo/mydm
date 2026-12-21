// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Binary XML files of an APK (icons, vector drawings) as a small tree, and the values of a resource
//! in every configuration. Used by `mdm-pkgicon`; the manifest itself is read in the crate root.

use crate::{
    read_string_pool, table_strings, type_entry, u16_at, u32_at, ApkError, RES_STRING_POOL,
    RES_TABLE, RES_TABLE_PACKAGE, RES_TABLE_TYPE, RES_XML, RES_XML_RESOURCE_MAP,
    RES_XML_START_ELEMENT,
};

const RES_XML_END_ELEMENT: u16 = 0x0103;
/// More than any icon needs.
const MAX_ELEMENTS: usize = 4000;
const MAX_DEPTH: usize = 32;
const MAX_ATTRS: usize = 128;
/// All names and values of one file, and a single value of a resource table (a file name).
const MAX_TEXT: usize = 4 << 20;
const MAX_VALUE: usize = 4096;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Text(String),
    /// A resource ID.
    Ref(u32),
    /// `AARRGGBB`.
    Color(u32),
    /// A plain number or a size, in the unit it is written in.
    Number(f32),
    /// A share of the parent, 1.0 = all of it.
    Fraction(f32),
    Other,
}

#[derive(Debug, Clone, Default)]
pub struct Element {
    pub name: String,
    /// (attribute resource ID or 0, name, value)
    pub attrs: Vec<(u32, String, Value)>,
    pub children: Vec<Element>,
}

impl Element {
    /// An `android:` attribute, by its resource ID (names may be stripped) or its name.
    pub fn attr(&self, id: u32, name: &str) -> Option<&Value> {
        self.attrs
            .iter()
            .find(|(i, n, _)| if *i != 0 { *i == id } else { n == name })
            .map(|(_, _, v)| v)
    }
}

/// 24 bits of mantissa and a radix, as `TypedValue.complexToFloat` reads them.
fn complex(data: u32) -> f32 {
    let scale = [1.0, 1.0 / 128.0, 1.0 / 32768.0, 1.0 / 8_388_608.0][(data >> 4 & 3) as usize];
    ((data & 0xffff_ff00) as i32 >> 8) as f32 * scale
}

pub(crate) fn typed(data_type: u8, data: u32, strings: &[String]) -> Value {
    match data_type {
        0x01 if data != 0 => Value::Ref(data),
        0x03 => strings
            .get(data as usize)
            .map_or(Value::Other, |s| Value::Text(s.clone())),
        0x04 => Value::Number(f32::from_bits(data)),
        0x05 => Value::Number(complex(data)),
        0x06 => Value::Fraction(complex(data)),
        0x1c..=0x1f => Value::Color(data),
        0x10..=0x12 => Value::Number(data as i32 as f32),
        _ => Value::Other,
    }
}

pub fn is_binary_xml(b: &[u8]) -> bool {
    b.starts_with(&[0x03, 0x00, 0x08, 0x00])
}

/// Read a binary XML file. Text content is left out; icons have none.
pub fn parse(b: &[u8]) -> Result<Element, ApkError> {
    if u16_at(b, 0)? != RES_XML {
        return Err(ApkError::Axml("not binary XML"));
    }
    let mut pos = u16_at(b, 2)? as usize;
    let mut strings: Vec<String> = Vec::new();
    let mut ids: Vec<u32> = Vec::new();
    // The last entry is the open element; the first a root that holds the document's.
    let mut open = vec![Element::default()];
    let mut seen = 0;
    let mut text = 0;
    while pos + 8 <= b.len() {
        let ty = u16_at(b, pos)?;
        let header = u16_at(b, pos + 2)? as usize;
        let size = u32_at(b, pos + 4)? as usize;
        if size < 8 || header > size || size > b.len() - pos {
            return Err(ApkError::Axml("bad chunk size"));
        }
        match ty {
            RES_STRING_POOL => strings = read_string_pool(b, pos)?,
            RES_XML_RESOURCE_MAP => {
                ids = (0..(size - header) / 4)
                    .map(|i| u32_at(b, pos + header + i * 4))
                    .collect::<Result<_, _>>()?;
            }
            RES_XML_START_ELEMENT => {
                seen += 1;
                if seen > MAX_ELEMENTS || open.len() > MAX_DEPTH {
                    return Err(ApkError::Axml("too many elements"));
                }
                let ext = pos + header;
                let mut e = Element {
                    name: strings
                        .get(u32_at(b, ext + 4)? as usize)
                        .cloned()
                        .unwrap_or_default(),
                    ..Element::default()
                };
                let start = u16_at(b, ext + 8)? as usize;
                let each = u16_at(b, ext + 10)? as usize;
                let count = u16_at(b, ext + 12)? as usize;
                text += e.name.len();
                if count > MAX_ATTRS {
                    return Err(ApkError::Axml("too many attributes"));
                }
                for i in 0..count {
                    let a = ext + start + i * each;
                    let name = u32_at(b, a + 4)? as usize;
                    let raw = u32_at(b, a + 8)?;
                    let kind = *b.get(a + 15).ok_or(ApkError::Axml("truncated"))?;
                    let mut v = typed(kind, u32_at(b, a + 16)?, &strings);
                    if v == Value::Other {
                        if let Some(s) = strings.get(raw as usize) {
                            v = Value::Text(s.clone());
                        }
                    }
                    let key = strings.get(name).cloned().unwrap_or_default();
                    text += key.len();
                    if let Value::Text(t) = &v {
                        text += t.len();
                    }
                    if text > MAX_TEXT {
                        return Err(ApkError::Axml("too much text"));
                    }
                    e.attrs.push((ids.get(name).copied().unwrap_or(0), key, v));
                }
                open.push(e);
            }
            RES_XML_END_ELEMENT if open.len() > 1 => {
                let e = open.pop().expect("an open element");
                open.last_mut().expect("the root").children.push(e);
            }
            _ => {}
        }
        pos += size;
    }
    while open.len() > 1 {
        let e = open.pop().expect("an open element");
        open.last_mut().expect("the root").children.push(e);
    }
    open.remove(0)
        .children
        .into_iter()
        .next()
        .ok_or(ApkError::Axml("no element"))
}

/// One value of a resource, for one configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    /// Screen density in dpi; 0 = any, 0xfffe = `anydpi`.
    pub density: u16,
    /// Lowest Android version (API level) it is for; 0 = any.
    pub sdk: u16,
    /// For particular languages, night mode, screen sizes…
    pub special: bool,
    pub value: Value,
}

/// A resource table, with its strings read once.
pub struct Table<'a> {
    b: &'a [u8],
    strings: Vec<String>,
}

impl<'a> Table<'a> {
    pub fn read(b: &'a [u8]) -> Result<Self, ApkError> {
        Ok(Self {
            b,
            strings: table_strings(b)?,
        })
    }

    /// Every simple value of resource `id`, in file order.
    pub fn candidates(&self, id: u32) -> Vec<Candidate> {
        let mut out = Vec::new();
        // A damaged table gives what was read up to the damage.
        let _ = self.collect(id, &mut out);
        out
    }

    fn collect(&self, id: u32, out: &mut Vec<Candidate>) -> Result<(), ApkError> {
        let b = self.b;
        if u16_at(b, 0)? != RES_TABLE {
            return Err(ApkError::Axml("not a resource table"));
        }
        let (pkg, ty, entry) = (id >> 24, (id >> 16 & 0xff) as u8, (id & 0xffff) as usize);
        let chunk = |p: usize, end: usize| -> Result<(u16, usize, usize), ApkError> {
            let (t, h, s) = (
                u16_at(b, p)?,
                u16_at(b, p + 2)? as usize,
                u32_at(b, p + 4)? as usize,
            );
            if s < 8 || h < 8 || h > s || s > end - p {
                return Err(ApkError::Axml("bad chunk size"));
            }
            Ok((t, h, s))
        };
        let mut pos = u16_at(b, 2)? as usize;
        while pos + 8 <= b.len() {
            let (t, h, size) = chunk(pos, b.len())?;
            if t == RES_TABLE_PACKAGE && u32_at(b, pos + 8)? == pkg {
                let end = pos + size;
                let mut p = pos + h;
                while p + 8 <= end {
                    let (t, h, s) = chunk(p, end)?;
                    if t == RES_TABLE_TYPE && b.get(p + 8) == Some(&ty) && out.len() < 512 {
                        if let Some((kind, data)) = type_entry(b, p, h, entry)? {
                            let cfg = p + 20;
                            let len = (u32_at(b, cfg)? as usize).min(h.saturating_sub(20));
                            let at = |o: usize| {
                                if o + 2 <= len {
                                    u16_at(b, cfg + o).unwrap_or(0)
                                } else {
                                    0
                                }
                            };
                            // All but the size field, the density (14) and the version (24).
                            let special = (4..len).any(|o| {
                                !matches!(o, 14 | 15 | 24..=27)
                                    && b.get(cfg + o).is_some_and(|x| *x != 0)
                            });
                            let text = (kind == 0x03).then(|| self.strings.get(data as usize));
                            if text.flatten().is_some_and(|t| t.len() > MAX_VALUE) {
                                return Err(ApkError::Axml("value too long"));
                            }
                            out.push(Candidate {
                                density: at(14),
                                sdk: at(24),
                                special,
                                value: typed(kind, data, &self.strings),
                            });
                        }
                    }
                    p += s;
                }
            }
            pos += size;
        }
        Ok(())
    }
}
