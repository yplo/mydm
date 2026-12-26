// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The icon of an MSI is that of a program it installs, out of the cabinet inside it: the one with the
//! most different icons, which is the app itself rather than a tool beside it. Without one it is the
//! icon Windows lists the product with, which is sometimes a picture of an installer (PuTTY): the
//! property `ARPPRODUCTICON` names a row of the `Icon` table, whose data is an `.ico` file or a
//! program holding one.

use crate::inside::{guarded, Search};
use crate::{damaged, raster, Error};
use resvg::tiny_skia::Pixmap;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::io::{Cursor, Read, Seek};

const MAX_ICON: u64 = 32 << 20;
/// How many programs are looked at: each one can mean unpacking the cabinet up to it.
const MAX_PROGRAMS: usize = 60;

pub fn icon<R: Read + Seek>(r: R) -> Result<Vec<Pixmap>, Error> {
    let mut pkg = msi::Package::open(r).map_err(damaged)?;
    let mut s = Search::new();
    s.list(listed(&mut pkg)?);
    installed(&mut pkg, &mut s);
    Ok(s.found())
}

/// An MSI inside another installer: its programs count like the others there.
pub fn search<R: Read + Seek>(r: R, s: &mut Search) -> std::io::Result<()> {
    let mut pkg = msi::Package::open(r)?;
    s.list(listed(&mut pkg).unwrap_or_default());
    installed(&mut pkg, s);
    Ok(())
}

/// The icon Windows lists the product with.
fn listed<R: Read + Seek>(pkg: &mut msi::Package<R>) -> Result<Vec<Pixmap>, Error> {
    let mut named = None;
    for row in pkg
        .select_rows(msi::Select::table("Property"))
        .map_err(damaged)?
    {
        if row[0].as_str() == Some("ARPPRODUCTICON") {
            named = row[1].as_str().map(str::to_string);
        }
    }
    // The named icon first, then the others.
    let mut streams: Vec<String> = pkg.streams().filter(|s| s.starts_with("Icon.")).collect();
    streams.sort_by_key(|s| s.strip_prefix("Icon.") != named.as_deref());
    for s in streams.into_iter().take(8) {
        let mut data = Vec::new();
        pkg.read_stream(&s)
            .map_err(damaged)?
            .take(MAX_ICON)
            .read_to_end(&mut data)?;
        let found = if data.starts_with(b"MZ") {
            let ico = crate::pe::icon(&mut Cursor::new(data))?;
            ico.map(|i| raster::ico_sizes(&i)).unwrap_or_default()
        } else if data.starts_with(&[0, 0, 1, 0]) {
            raster::ico_sizes(&data)
        } else {
            let one = raster::picture(&data).map(raster::shrunk);
            one.into_iter().collect()
        };
        if !found.is_empty() {
            return Ok(found);
        }
    }
    Ok(vec![])
}

/// Look at the programs the MSI installs.
fn installed<R: Read + Seek>(pkg: &mut msi::Package<R>, s: &mut Search) {
    for (file, cabinet) in programs(pkg) {
        if s.spent() {
            break;
        }
        // A cabinet that can't be read (a compression nobody uses) is no damaged package.
        let _ = guarded(|| {
            let mut cab = cab::Cabinet::new(pkg.read_stream(&cabinet)?)?;
            let mut r = s.metered(cab.read_file(&file)?);
            s.file(&mut r)
        });
    }
}

/// Every row of `table` with its `columns`; none when the MSI hasn't got them.
fn rows<R: Read + Seek, const N: usize>(
    pkg: &mut msi::Package<R>,
    table: &str,
    columns: [&str; N],
) -> Vec<[msi::Value; N]> {
    let Ok(rows) = pkg.select_rows(msi::Select::table(table).columns(&columns)) else {
        return vec![];
    };
    rows.map(|r| std::array::from_fn(|i| r[i].clone()))
        .collect()
}

/// The programs to look at, as (file, stream of its cabinet), likely ones first: those behind a
/// shortcut, then one named like the product, then the largest.
fn programs<R: Read + Seek>(pkg: &mut msi::Package<R>) -> Vec<(String, String)> {
    let text = |v: &msi::Value| v.as_str().unwrap_or_default().to_string();
    let product = rows(pkg, "Property", ["Property", "Value"])
        .iter()
        .find(|[k, _]| k.as_str() == Some("ProductName"))
        .map(|[_, v]| text(v).to_lowercase())
        .unwrap_or_default();
    let keys: HashMap<String, String> = rows(pkg, "Component", ["Component", "KeyPath"])
        .iter()
        .map(|[c, k]| (text(c), text(k)))
        .collect();
    // A shortcut names its file (`[#file]`), or its component when it is advertised.
    let shown: Vec<String> = rows(pkg, "Shortcut", ["Target", "Component_"])
        .iter()
        .map(|[t, c]| {
            let t = text(t);
            match t.strip_prefix("[#").or(t.strip_prefix("[!")) {
                Some(f) => f.split(']').next().unwrap_or(f).to_string(),
                None => keys.get(&text(c)).cloned().unwrap_or_default(),
            }
        })
        .collect();
    let mut media: Vec<(i32, String)> = rows(pkg, "Media", ["LastSequence", "Cabinet"])
        .iter()
        .map(|[last, cab]| (last.as_int().unwrap_or(0), text(cab)))
        .collect();
    media.sort();
    let mut found: Vec<_> = rows(pkg, "File", ["File", "FileName", "FileSize", "Sequence"])
        .iter()
        .filter_map(|[file, name, size, at]| {
            // `SHORT~1.EXE|Long name.exe`
            let name = text(name).to_lowercase();
            let name = name.rsplit('|').next()?.strip_suffix(".exe")?.to_string();
            let size = size.as_int()?;
            let (_, cabinet) = media.iter().find(|m| m.0 >= at.as_int().unwrap_or(0))?;
            // `#` = inside the MSI.
            let cabinet = cabinet.strip_prefix('#')?.to_string();
            if size <= 0 || name.contains("unins") {
                return None;
            }
            let file = text(file);
            let alike = name.len() > 2 && product.replace(' ', "").contains(&name);
            let shown = shown.iter().position(|s| *s == file).unwrap_or(usize::MAX);
            Some(((shown, Reverse(alike), Reverse(size)), (file, cabinet)))
        })
        .collect();
    found.sort();
    found.into_iter().map(|f| f.1).take(MAX_PROGRAMS).collect()
}
