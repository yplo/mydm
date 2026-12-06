// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The caller's own Windows account picture from settings sync (docs/design/user-settings-sync.md,
//! "Pictures"; `agent_local@1` `usersync_set_account_picture`).
//!
//! Windows keeps a person's account picture as files under `C:\Users\Public\AccountPictures\<SID>`
//! named by the `Image<size>` values of `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\
//! AccountPicture\Users\<SID>`, which the person can't write. This is the one place the service
//! handles a synced value in plain form: it takes a PNG from the person's own `mydm-sync`, only
//! for the account on the other end of the local connection (never a SID from the request),
//! decodes it again, and writes the centre square at every size Windows uses as fresh PNG files.
//! Older pictures MyDM wrote for that account are removed; Windows' own files are left alone.

use crate::sys::{RegValue, Sys};
use mdm_core::picture::{rgb_to_rgba, square, WINDOWS_SIZES};
use std::path::{Path, PathBuf};

/// Largest PNG accepted.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
/// Largest picture decoded (pixels).
const MAX_PIXELS: usize = 4096 * 4096;
const USERS: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AccountPicture\Users";
const PREFIX: &str = "MyDM-";

/// A person's account SID: a local or domain account (`S-1-5-21-…`) or an Entra ID account
/// (`S-1-12-1-…`); never a system or service account.
pub fn person_sid(sid: &str) -> bool {
    (sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-"))
        && sid.len() <= 184
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
}

/// Decodes a PNG to RGBA, refusing anything else.
pub fn decode_png(b: &[u8]) -> Result<(u32, u32, Vec<u8>), &'static str> {
    if b.len() > MAX_BYTES || !b.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err("not a PNG picture");
    }
    let mut d = png::Decoder::new(std::io::Cursor::new(b));
    d.set_transformations(png::Transformations::normalize_to_color8());
    let mut r = d.read_info().map_err(|_| "not a PNG picture")?;
    let (w, h) = (r.info().width, r.info().height);
    if w == 0 || h == 0 || (w as usize) * (h as usize) > MAX_PIXELS {
        return Err("the picture is too large");
    }
    let mut buf = vec![0; r.output_buffer_size()];
    let info = r.next_frame(&mut buf).map_err(|_| "a damaged PNG")?;
    buf.truncate(info.buffer_size());
    let rgba = match info.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => rgb_to_rgba(&buf),
        png::ColorType::Grayscale => buf.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        png::ColorType::GrayscaleAlpha => buf
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|c| [c[0], c[0], c[0], c[1]])
            .collect(),
        _ => return Err("unsupported PNG colours"),
    };
    Ok((w, h, rgba))
}

fn encode_png(rgba: &[u8], size: u32) -> Result<Vec<u8>, &'static str> {
    let mut out = vec![];
    {
        let mut e = png::Encoder::new(&mut out, size, size);
        e.set_color(png::ColorType::Rgba);
        e.set_depth(png::BitDepth::Eight);
        let mut w = e.write_header().map_err(|_| "can't write the picture")?;
        w.write_image_data(rgba)
            .map_err(|_| "can't write the picture")?;
    }
    Ok(out)
}

/// `C:\Users\Public\AccountPictures`.
fn pictures_root() -> PathBuf {
    std::env::var_os("PUBLIC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"))
        .join("AccountPictures")
}

fn hex8(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b)[..4]
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Sets `sid`'s account picture from `png`.
pub fn apply(sys: &dyn Sys, sid: &str, png: &[u8]) -> Result<(), &'static str> {
    apply_in(sys, &pictures_root(), sid, png)
}

pub fn apply_in(sys: &dyn Sys, root: &Path, sid: &str, png: &[u8]) -> Result<(), &'static str> {
    if !person_sid(sid) {
        return Err("only a person's own account picture");
    }
    let (w, h, rgba) = decode_png(png)?;
    let dir = root.join(sid);
    // A new name for every picture, so Windows doesn't show a cached one.
    let tag = hex8(png);
    let mut written = vec![];
    for size in WINDOWS_SIZES {
        let px = square(&rgba, w, h, size).ok_or("the picture has no pixels")?;
        let file = dir.join(format!("{PREFIX}{tag}-Image{size}.png"));
        sys.write(&file, &encode_png(&px, size)?, 0o644)
            .map_err(|_| "can't write the account picture")?;
        written.push((size, file));
    }
    let key = format!(r"{USERS}\{sid}");
    for (size, file) in &written {
        sys.reg_set(
            &key,
            &format!("Image{size}"),
            &RegValue::String(file.to_string_lossy().into_owned()),
        )
        .map_err(|_| "can't record the account picture")?;
    }
    // Pictures MyDM wrote before for this account.
    for name in sys.list_dir(&dir).unwrap_or_default() {
        if name.starts_with(PREFIX) && !name.starts_with(&format!("{PREFIX}{tag}-")) {
            let _ = sys.remove(&dir.join(name));
        }
    }
    tracing::info!(sid, "account picture set from settings sync");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    fn png(w: u32, h: u32) -> Vec<u8> {
        let mut out = vec![];
        let mut e = png::Encoder::new(&mut out, w, h);
        e.set_color(png::ColorType::Rgb);
        e.set_depth(png::BitDepth::Eight);
        e.write_header()
            .unwrap()
            .write_image_data(&vec![200; (w * h * 3) as usize])
            .unwrap();
        out
    }

    #[test]
    fn writes_every_size_for_people_only() {
        let sys = FakeSys::new(mdm_core::Platform::Windows);
        let root = Path::new(r"C:\Users\Public\AccountPictures");
        let sid = "S-1-5-21-1-2-3-1001";
        apply_in(&sys, root, sid, &png(10, 6)).unwrap();
        let key = format!(r"{USERS}\{sid}");
        let Some(RegValue::String(p)) = sys.reg_get(&key, "Image448").unwrap() else {
            panic!("no Image448");
        };
        let b = sys.read(Path::new(&p)).unwrap().unwrap();
        let (w, h, _) = decode_png(&b).unwrap();
        assert_eq!((w, h), (448, 448));
        assert_eq!(
            sys.list_dir(&root.join(sid)).unwrap().len(),
            WINDOWS_SIZES.len()
        );
        // A new picture replaces MyDM's earlier files.
        apply_in(&sys, root, sid, &png(7, 7)).unwrap();
        assert_eq!(
            sys.list_dir(&root.join(sid)).unwrap().len(),
            WINDOWS_SIZES.len()
        );
        // Never for system accounts, never anything but a PNG.
        assert!(apply_in(&sys, root, "S-1-5-18", &png(2, 2)).is_err());
        assert!(apply_in(&sys, root, r"S-1-5-21-1\..\x", &png(2, 2)).is_err());
        assert!(apply_in(&sys, root, sid, b"GIF89a").is_err());
        assert!(person_sid("S-1-12-1-111-222-333-444"));
    }
}
