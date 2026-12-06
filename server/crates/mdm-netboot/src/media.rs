// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! One reader for installation media: ISO 9660 (Linux media) or UDF (Windows media), picked by
//! what the image holds. Files come back as a list of extents, so callers can stream them
//! (PLAN.md, Network boot installs and recovery: Boot images).

use crate::iso::{Extent, Iso, IsoError};
use crate::udf::Udf;
use std::path::Path;

/// A directory entry: (name, is_dir, size).
pub type Listing = (String, bool, u64);

pub enum Media {
    Iso(Iso),
    Udf(Udf),
}

/// A file inside the media.
#[derive(Debug, Clone)]
pub struct FileRef {
    pub size: u64,
    pub extents: Vec<Extent>,
    /// Small files stored inside their UDF File Entry.
    pub data: Option<Vec<u8>>,
}

impl Media {
    pub fn open(path: &Path) -> Result<Media, IsoError> {
        match Iso::open(path) {
            Ok(i) => Ok(Media::Iso(i)),
            Err(IsoError::Udf) => Ok(Media::Udf(Udf::open(path)?)),
            Err(e) => Err(e),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Media::Iso(_) => "iso9660",
            Media::Udf(_) => "udf",
        }
    }

    /// A regular file by path; `None` if missing or a directory.
    pub fn file(&mut self, path: &str) -> Result<Option<FileRef>, IsoError> {
        Ok(match self {
            Media::Iso(i) => i.find(path)?.filter(|e| !e.is_dir).map(|e| FileRef {
                size: e.extent.size,
                extents: vec![e.extent],
                data: None,
            }),
            Media::Udf(u) => u.find(path)?.filter(|e| !e.is_dir).map(|e| FileRef {
                size: e.size,
                extents: e.extents,
                data: e.data,
            }),
        })
    }

    /// Names in a directory: (name, is_dir, size).
    pub fn list(&mut self, path: &str) -> Result<Option<Vec<Listing>>, IsoError> {
        Ok(match self {
            Media::Iso(i) => i.list(path)?.map(|v| {
                v.into_iter()
                    .map(|e| (e.name, e.is_dir, e.extent.size))
                    .collect()
            }),
            Media::Udf(u) => u
                .list(path)?
                .map(|v| v.into_iter().map(|e| (e.name, e.is_dir, e.size)).collect()),
        })
    }
}
