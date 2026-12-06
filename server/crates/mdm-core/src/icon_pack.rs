// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icon packages (`.mdmicons`; owner, 5 Dec 2026: icons are bundled into one file per set before
//! distribution). The built-in sets are packages made by `ui/assets/make-icon.py`, and an admin
//! can hand devices a package of their own (`mdm.agent_ui@1` `store_icon_pack`). Layout:
//! `MYDMICONS1\n`, a 4-byte little-endian index length, a JSON index
//! `{"format": 1, "set": "<name>", "icons": {"<kind>": [offset, length], ...}}`, then the
//! pictures, offsets counted from the end of the index. Admin packages come from the content
//! store by a hash in a signed policy, but are still read defensively: every bound is checked,
//! oversized entries are skipped and only PNG or JPEG pictures are handed out. Mirrored by Java
//! `IconPack`.

use std::collections::HashMap;

pub const MAGIC: &[u8] = b"MYDMICONS1\n";
/// The largest package read.
pub const MAX: usize = 16 * 1024 * 1024;
/// The largest index and the largest picture in a package.
const MAX_INDEX: usize = 1024 * 1024;
const MAX_PICTURE: usize = 1024 * 1024;

/// A package's index: where each picture lies in the package's bytes.
#[derive(Debug, Clone)]
pub struct Index {
    pub set: String,
    icons: HashMap<String, (usize, usize)>,
}

/// The media type of a picture by its first bytes (PNG or JPEG), None for anything else.
pub fn media_type(p: &[u8]) -> Option<&'static str> {
    if p.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if p.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else {
        None
    }
}

/// Read a package's index. None when it isn't a package of a format this build knows.
pub fn parse(bytes: &[u8]) -> Option<Index> {
    if bytes.len() > MAX || !bytes.starts_with(MAGIC) {
        return None;
    }
    let start = MAGIC.len() + 4;
    let n = u32::from_le_bytes(bytes.get(MAGIC.len()..start)?.try_into().ok()?) as usize;
    if n > MAX_INDEX {
        return None;
    }
    let end = start.checked_add(n)?;
    let v: serde_json::Value = serde_json::from_slice(bytes.get(start..end)?).ok()?;
    if v["format"].as_u64()? != 1 {
        return None;
    }
    let mut icons = HashMap::new();
    for (kind, e) in v["icons"].as_object()? {
        if kind.len() > 64 {
            continue;
        }
        let (Some(off), Some(len)) = (e[0].as_u64(), e[1].as_u64()) else {
            continue;
        };
        let (off, len) = (off as usize, len as usize);
        let Some(from) = end.checked_add(off) else {
            continue;
        };
        match from.checked_add(len) {
            Some(to) if to <= bytes.len() && len <= MAX_PICTURE => {
                icons.insert(kind.clone(), (from, len));
            }
            _ => {}
        }
    }
    Some(Index {
        set: v["set"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .take(64)
            .collect(),
        icons,
    })
}

impl Index {
    /// The picture of `kind` in the package's `bytes`, when there is one and it is a PNG or JPEG.
    pub fn get<'a>(&self, bytes: &'a [u8], kind: &str) -> Option<&'a [u8]> {
        let (from, len) = *self.icons.get(kind)?;
        let p = bytes.get(from..from + len)?;
        media_type(p).map(|_| p)
    }

    /// The kinds the package has pictures for.
    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.icons.keys().map(String::as_str)
    }
}

/// A package from parts (tests, tools): pictures in name order.
pub fn build(set: &str, pictures: &[(&str, &[u8])]) -> Vec<u8> {
    let mut sorted: Vec<_> = pictures.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut data = vec![];
    let mut icons = serde_json::Map::new();
    for (kind, p) in sorted {
        icons.insert(kind.into(), serde_json::json!([data.len(), p.len()]));
        data.extend_from_slice(p);
    }
    let index = serde_json::to_vec(&serde_json::json!({"format": 1, "set": set, "icons": icons}))
        .unwrap_or_default();
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&(index.len() as u32).to_le_bytes());
    out.extend_from_slice(&index);
    out.extend_from_slice(&data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nA";
    const JPG: &[u8] = &[0xff, 0xd8, 0xff, 0xe0, 1];

    #[test]
    fn reads_what_it_writes() {
        let p = build(
            "ours",
            &[("store", PNG), ("office", JPG), ("bad", b"<svg/>")],
        );
        let i = parse(&p).unwrap();
        assert_eq!(i.set, "ours");
        assert_eq!(i.get(&p, "store"), Some(PNG));
        assert_eq!(i.get(&p, "office"), Some(JPG));
        assert_eq!(i.get(&p, "bad"), None, "not a picture");
        assert_eq!(i.get(&p, "games"), None);
        assert_eq!(i.kinds().count(), 3);
    }

    #[test]
    fn refuses_damaged_packages() {
        assert!(parse(b"").is_none());
        assert!(parse(b"MYDMICONS2\n\0\0\0\0").is_none());
        let mut p = build("x", &[("store", PNG)]);
        p.truncate(p.len() - 3);
        // The index still reads, the cut picture doesn't.
        let i = parse(&p).unwrap();
        assert_eq!(i.get(&p, "store"), None);
        // An index longer than the file.
        let mut q = MAGIC.to_vec();
        q.extend_from_slice(&1000u32.to_le_bytes());
        q.extend_from_slice(b"{}");
        assert!(parse(&q).is_none());
        // Offsets that overflow are skipped.
        let mut r = MAGIC.to_vec();
        let idx = format!(
            "{{\"format\":1,\"set\":\"x\",\"icons\":{{\"store\":[{},5]}}}}",
            u64::MAX
        );
        r.extend_from_slice(&(idx.len() as u32).to_le_bytes());
        r.extend_from_slice(idx.as_bytes());
        assert_eq!(parse(&r).unwrap().kinds().count(), 0);
        // A newer format.
        let s = build("x", &[]);
        let t = String::from_utf8_lossy(&s).replace("\"format\":1", "\"format\":2");
        assert!(parse(t.as_bytes()).is_none());
    }
}
