// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Small installers that ask for gigabytes (found in review, 20 Dec 2026), read under the memory limit
//! the server's reader has: more than that ends this process, and the test with it.

use mdm_pkgicon::limits::{Capped, MEMORY};
use std::io::{Cursor, Write};
use std::time::{Duration, Instant};

#[global_allocator]
static MEMORY_IS_CAPPED: Capped = Capped;

const EXE: &[u8] = include_bytes!("fixtures/icon.exe");

fn number(n: u64) -> Vec<u8> {
    let mut b = vec![0xff];
    b.extend(n.to_le_bytes());
    b
}

/// An archive whose header isn't packed.
fn seven(body: &[u8], header: &[u8]) -> Vec<u8> {
    let mut a = b"7z\xbc\xaf\x27\x1c\0\x04\0\0\0\0".to_vec();
    a.extend((body.len() as u64).to_le_bytes());
    a.extend((header.len() as u64).to_le_bytes());
    a.extend([0; 4]);
    [&a, body, header].concat()
}

/// `folders` folders that each say they have as many files as there are bytes left.
fn many_files(folders: usize) -> Vec<u8> {
    const ROOM: usize = 4 << 20;
    let mut h = b"\x01\x04\x06\0\x01\x09\x01\0\x07\x0b".to_vec();
    h.extend(number(folders as u64));
    h.push(0);
    h.extend([1u8, 1, 0].repeat(folders));
    h.push(0x0c);
    h.extend(vec![1u8; folders]);
    h.extend(b"\0\x08\x0d");
    h.extend(number(ROOM as u64).repeat(folders));
    h.extend(vec![0; ROOM + 100]);
    seven(b"x", &h)
}

/// `data` behind `steps` decoders that each ask for a window of 128 MB.
fn chain(data: &[u8], steps: usize) -> Vec<u8> {
    let (mut sizes, mut packed) = (vec![], data.to_vec());
    for _ in 0..steps {
        sizes.push(packed.len() as u64);
        let mut out = vec![];
        for (i, c) in packed.chunks(1 << 16).enumerate() {
            out.push(if i == 0 { 1 } else { 2 });
            out.extend(((c.len() - 1) as u16).to_be_bytes());
            out.extend(c);
        }
        out.push(0);
        packed = out;
    }
    let mut h = b"\x01\x04\x06\0\x01\x09".to_vec();
    h.extend(number(packed.len() as u64));
    h.extend(b"\0\x07\x0b\x01\0");
    h.push(steps as u8);
    h.extend([0x21u8, 0x21, 1, 30].repeat(steps));
    for i in 1..steps as u8 {
        h.extend([i - 1, i]);
    }
    h.push(0x0c);
    h.extend(sizes.iter().flat_map(|s| number(*s)));
    h.extend([0, 0]);
    seven(&packed, &h)
}

/// A zip archive that lists `n` files, in the form for many of them when `large`.
fn many_listed(n: u32, large: bool) -> Vec<u8> {
    let mut z = b"PK\x03\x04".to_vec();
    z.extend([0; 26]);
    let start = z.len() as u64;
    for i in 0..n {
        z.extend(b"PK\x01\x02");
        z.extend([0; 24]);
        z.extend([8, 0]);
        z.extend([0; 16]);
        z.extend(format!("{i:08x}").bytes());
    }
    let list = z.len() as u64 - start;
    let mut end = [n as u64, n as u64, list, start].map(|v| v.to_le_bytes());
    if large {
        z.extend(b"PK\x06\x06\x2c\0\0\0\0\0\0\0\x2d\0\x2d\0\0\0\0\0\0\0\0\0");
        z.extend(end.concat());
        z.extend(b"PK\x06\x07\0\0\0\0");
        z.extend((start + list).to_le_bytes());
        z.extend([1, 0, 0, 0]);
        end = [[0xff; 8]; 4];
    }
    z.extend(b"PK\x05\x06\0\0\0\0");
    z.extend([&end[0][..2], &end[1][..2], &end[2][..4], &end[3][..4]].concat());
    z.extend([0, 0]);
    z
}

fn zipped(name: &str, data: &[u8]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(Cursor::new(vec![]));
    z.start_file(name, zip::write::SimpleFileOptions::default())
        .unwrap();
    z.write_all(data).unwrap();
    z.finish().unwrap().into_inner()
}

/// One test, since the limit is for the whole process.
#[test]
fn small_installers_that_ask_for_everything() {
    Capped::limit(MEMORY);
    let room = Vec::<u8>::new().try_reserve_exact(MEMORY + (1 << 20));
    assert!(room.is_err(), "the limit holds");

    let own = mdm_pkgicon::icon_from(Cursor::new(EXE)).unwrap();
    let one = chain(EXE, 1);
    let eight = chain(&vec![0; 1 << 20], 8);
    let nested = (0..3).fold(chain(EXE, 2), |a, _| chain(&a, 2));
    for (name, archive) in [
        ("files of one folder", many_files(1)),
        ("files of many folders", many_files(1000)),
        ("one decoder", one),
        ("eight decoders", eight),
        ("decoders in archives in archives", nested),
        (
            "a list in a zip",
            zipped("a.zip", &many_listed(500_000, false)),
        ),
        (
            "a long list in a zip",
            zipped("a.zip", &many_listed(500_000, true)),
        ),
        ("a list that claims more", many_listed(60_000, false)),
        ("zeros", zipped("a.7z", &vec![0; 200 << 20])),
    ] {
        let start = Instant::now();
        let found = mdm_pkgicon::icon_from(Cursor::new([EXE, &archive].concat()));
        // Its own icon is still there, and what can be read was.
        assert_eq!(found.unwrap(), own, "{name}");
        assert!(start.elapsed() < Duration::from_secs(60), "{name}");
    }
    // The same list as an APK's.
    for large in [false, true] {
        let r = mdm_pkgicon::icon_from(Cursor::new(many_listed(500_000, large)));
        assert!(r.map_or(true, |i| i.is_none()));
    }
}
