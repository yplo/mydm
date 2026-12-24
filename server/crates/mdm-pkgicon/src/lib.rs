// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! An app's icon from its package, on the server (docs/design/console-look-and-feel-icons-and-layout.md,
//! "Build spec: app icons from packages"): APK, EXE, MSI, .deb and .rpm in, a square PNG of at most
//! 256 pixels out.
//!
//! Packages come from outside. Sizes are checked before they are used, archives are read as a
//! stream up to a limit, a drawing passes [`svg`]'s gate before it is drawn, and the picture is always
//! drawn again, so nothing from a package is served as it is.

#![cfg_attr(not(feature = "packages"), allow(dead_code))]

#[cfg(feature = "packages")]
mod apk;
#[cfg(feature = "packages")]
mod inno;
#[cfg(feature = "packages")]
mod inside;
#[cfg(feature = "packages")]
pub mod limits;
#[cfg(feature = "packages")]
mod linux;
#[cfg(feature = "packages")]
mod msi_icon;
#[cfg(feature = "packages")]
mod nsis;
mod pe;
pub mod raster;
#[cfg(feature = "packages")]
mod sevenz;
#[cfg(feature = "packages")]
pub mod svg;
#[cfg(feature = "packages")]
mod vector;
#[cfg(feature = "packages")]
mod zipped;

use std::io::{Read, Seek, SeekFrom};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("damaged package: {0}")]
    Damaged(String),
}

pub(crate) fn damaged(e: impl std::fmt::Display) -> Error {
    Error::Damaged(e.to_string())
}

/// How an MSI starts.
#[cfg(feature = "packages")]
const MSI: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// The icon of a program (its first) or an `.ico` file as a PNG of at most `max_px` pixels, for the
/// agent's list of installed apps; `None` when it has none that can be used. Blocking.
pub fn of_file<R: Read + Seek>(mut r: R, max_px: u32) -> Result<Option<Vec<u8>>, Error> {
    /// Largest `.ico` file.
    const MAX_ICO: u64 = 4 << 20;
    let read = move || {
        let mut head = Vec::new();
        r.by_ref().take(4).read_to_end(&mut head)?;
        r.seek(SeekFrom::Start(0))?;
        let ico = if head.starts_with(b"MZ") {
            pe::icon(&mut r)?
        } else if head == [0, 0, 1, 0] {
            let mut b = Vec::new();
            r.take(MAX_ICO).read_to_end(&mut b)?;
            Some(b)
        } else {
            None
        };
        Ok(ico
            .and_then(|b| raster::ico(&b))
            .and_then(|p| raster::finish_at(&p, max_px)))
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(read))
        .unwrap_or_else(|_| Err(Error::Damaged("its reader stopped".into())))
}

/// The icon of the package at `path` as a PNG; `None` when it has none that can be used or isn't a
/// package MyDM knows. Blocking.
#[cfg(feature = "packages")]
pub fn icon(path: &std::path::Path) -> Result<Option<Vec<u8>>, Error> {
    icon_from(std::fs::File::open(path)?)
}

/// [`icon`] from any seekable reader.
#[cfg(feature = "packages")]
pub fn icon_from<R: Read + Seek>(r: R) -> Result<Option<Vec<u8>>, Error> {
    // The libraries that read archives stop in places on damaged ones.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(r)))
        .unwrap_or_else(|_| Err(Error::Damaged("its reader stopped".into())))
}

#[cfg(feature = "packages")]
fn read<R: Read + Seek>(mut r: R) -> Result<Option<Vec<u8>>, Error> {
    let mut head = Vec::new();
    r.by_ref().take(8).read_to_end(&mut head)?;
    r.seek(SeekFrom::Start(0))?;
    let picture = if head.starts_with(b"PK\x03\x04") {
        apk::icon(r)?
    } else if head.starts_with(&MSI) {
        msi_icon::icon(r)?
    } else if head.starts_with(b"MZ") {
        inside::exe(r)?
    } else if head.starts_with(b"!<arch>\n") {
        linux::deb(r)?
    } else if head.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) {
        linux::rpm(r)?
    } else {
        None
    };
    Ok(picture.as_ref().and_then(raster::finish))
}
