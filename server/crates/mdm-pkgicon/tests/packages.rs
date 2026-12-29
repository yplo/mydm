// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons out of whole packages (`tests/fixtures/make_fixture.py` makes them), and damaged ones.

use resvg::tiny_skia::Pixmap;
use std::io::{Cursor, Write};

const APK: &[u8] = include_bytes!("fixtures/icon.apk");
const DEB: &[u8] = include_bytes!("fixtures/icon.deb");
const RPM: &[u8] = include_bytes!("fixtures/icon.rpm");
const EXE: &[u8] = include_bytes!("fixtures/icon.exe");
/// Three icons, the first one green.
const EXE3: &[u8] = include_bytes!("fixtures/icons.exe");

const GREEN: [u8; 4] = [0, 160, 64, 255];
const BLUE: [u8; 4] = [0, 64, 200, 255];

fn icon(bytes: &[u8]) -> Option<Pixmap> {
    mdm_pkgicon::icon_from(Cursor::new(bytes))
        .unwrap()
        .map(|png| Pixmap::decode_png(&png).expect("a PNG"))
}

/// The colour at a place given in shares of the width and height.
fn at(p: &Pixmap, x: f32, y: f32) -> [u8; 4] {
    let px = |v: f32, n: u32| ((v * n as f32) as u32).min(n - 1);
    let c = p
        .pixel(px(x, p.width()), px(y, p.height()))
        .unwrap()
        .demultiply();
    [c.red(), c.green(), c.blue(), c.alpha()]
}

#[test]
fn an_adaptive_icon_is_drawn() {
    let p = icon(APK).unwrap();
    assert_eq!((p.width(), p.height()), (512, 512));
    // The middle third of the layers is the white square, the rest the background, and the
    // corners are cut off.
    assert_eq!(at(&p, 0.5, 0.5), [255; 4]);
    assert_eq!(at(&p, 0.3, 0.3), [255; 4]);
    assert_eq!(at(&p, 0.1, 0.5), BLUE);
    assert_eq!(at(&p, 0.0, 0.0)[3], 0);
}

#[test]
fn linux_packages_give_the_icon_of_the_visible_desktop_file() {
    for (name, bytes) in [("deb", DEB), ("rpm", RPM)] {
        let p = icon(bytes).unwrap();
        assert_eq!((p.width(), at(&p, 0.5, 0.5)), (128, GREEN), "{name}");
    }
}

#[test]
fn programs_give_their_first_icon() {
    let p = icon(EXE).unwrap();
    assert_eq!((p.width(), at(&p, 0.5, 0.5)), (32, BLUE));
}

#[test]
fn an_msi_gives_the_icon_it_names() {
    let make = |named: Option<&str>| {
        let mut m = msi::Package::create(msi::PackageType::Installer, Cursor::new(vec![])).unwrap();
        m.create_table(
            "Property",
            vec![
                msi::Column::build("Property").primary_key().id_string(72),
                msi::Column::build("Value").text_string(0),
            ],
        )
        .unwrap();
        if let Some(n) = named {
            let row = vec![msi::Value::from("ARPPRODUCTICON"), msi::Value::from(n)];
            m.insert_rows(msi::Insert::into("Property").row(row))
                .unwrap();
        }
        m.write_stream("Icon.a.ico")
            .unwrap()
            .write_all(b"no picture")
            .unwrap();
        m.write_stream("Icon.b.exe")
            .unwrap()
            .write_all(EXE)
            .unwrap();
        m.into_inner().unwrap().into_inner()
    };
    // Also when the named one can't be read, and when none is named.
    for named in [Some("b.exe"), Some("a.ico"), None] {
        let p = icon(&make(named)).unwrap();
        assert_eq!(at(&p, 0.5, 0.5), BLUE, "{named:?}");
    }
}

/// An MSI that lists no icon, with these files (key, name, content) in a cabinet inside it and a
/// shortcut to each of `shown`.
fn msi_with(files: &[(&str, &str, &[u8])], shown: &[&str]) -> Vec<u8> {
    use msi::{Column, Insert, Value};
    let mut m = msi::Package::create(msi::PackageType::Installer, Cursor::new(vec![])).unwrap();
    let id = |n: &str| Column::build(n).id_string(72);
    let key = |n: &str| Column::build(n).primary_key().id_string(72);
    let text = |n: &str| Column::build(n).text_string(0);
    m.create_table("Property", vec![key("Property"), text("Value")])
        .unwrap();
    m.create_table(
        "File",
        vec![
            key("File"),
            id("Component_"),
            text("FileName"),
            Column::build("FileSize").int32(),
            Column::build("Sequence").int16(),
        ],
    )
    .unwrap();
    m.create_table("Component", vec![key("Component"), id("KeyPath")])
        .unwrap();
    m.create_table(
        "Shortcut",
        vec![key("Shortcut"), id("Component_"), text("Target")],
    )
    .unwrap();
    m.create_table(
        "Media",
        vec![
            Column::build("DiskId").primary_key().int16(),
            Column::build("LastSequence").int16(),
            text("Cabinet"),
        ],
    )
    .unwrap();
    let mut add = |table: &str, row: Vec<Value>| {
        m.insert_rows(Insert::into(table).row(row)).unwrap();
    };
    add("Property", vec!["ProductName".into(), "Some App 2".into()]);
    add(
        "Media",
        vec![1.into(), (files.len() as i32).into(), "#app.cab".into()],
    );
    let mut cab = cab::CabinetBuilder::new();
    let folder = cab.add_folder(cab::CompressionType::MsZip);
    for (i, (file, name, data)) in files.iter().enumerate() {
        let component = format!("c_{file}");
        add(
            "File",
            vec![
                (*file).into(),
                component.as_str().into(),
                (*name).into(),
                (data.len() as i32).into(),
                (i as i32 + 1).into(),
            ],
        );
        add("Component", vec![component.as_str().into(), (*file).into()]);
        folder.add_file(*file);
    }
    for (i, file) in shown.iter().enumerate() {
        // The second way to name a file is the component of an advertised shortcut.
        let target = match i % 2 {
            0 => format!("[#{file}]"),
            _ => "MainFeature".to_string(),
        };
        let row = vec![
            format!("s{i}").into(),
            format!("c_{file}").into(),
            target.into(),
        ];
        add("Shortcut", row);
    }
    let mut w = cab.build(Cursor::new(vec![])).unwrap();
    for (_, _, data) in files {
        w.next_file().unwrap().unwrap().write_all(data).unwrap();
    }
    let cab = w.finish().unwrap().into_inner();
    m.write_stream("app.cab").unwrap().write_all(&cab).unwrap();
    m.into_inner().unwrap().into_inner()
}

#[test]
fn an_msi_without_an_icon_gives_that_of_its_program() {
    let padded = [EXE, &[0; 200_000][..]].concat();
    let none = vec![b'M'; 300_000];
    let files: &[(&str, &str, &[u8])] = &[
        ("f_readme", "README.TXT|read me.txt", b"hello"),
        ("f_tool", "TOOL.EXE|a tool.exe", &none),
        ("f_app", "SOMEAP~1.EXE|SomeApp.exe", &padded),
    ];
    // Behind a shortcut, behind an advertised one, or only by its name.
    for shown in [&["f_app"][..], &["f_tool", "f_app"], &[]] {
        let p = icon(&msi_with(files, shown)).unwrap();
        assert_eq!((p.width(), at(&p, 0.5, 0.5)), (32, BLUE), "{shown:?}");
    }
    assert!(icon(&msi_with(&files[..2], &["f_tool"])).is_none());
}

/// The app itself has more icons than the tools beside it, whatever the shortcuts and names say.
#[test]
fn an_msi_gives_the_icon_of_the_program_with_the_most() {
    // Longer than the main program, which then isn't found by its size.
    let tool = [EXE, &[0; 50_000][..]].concat();
    let files: &[(&str, &str, &[u8])] = &[
        ("f_tool", "someapp.exe", &tool),
        ("f_main", "main.exe", EXE3),
        ("f_other", "other.exe", EXE),
    ];
    for shown in [&[][..], &["f_tool"], &["f_other", "f_tool"]] {
        let p = icon(&msi_with(files, shown)).unwrap();
        assert_eq!(at(&p, 0.5, 0.5), GREEN, "{shown:?}");
    }
}

/// The icon an MSI lists itself with can be a picture of its installer.
#[test]
fn an_msi_shows_the_app_rather_than_the_icon_it_names() {
    let none = [b'M', b'Z', 0, 0];
    for (program, expected) in [(EXE, BLUE), (&none[..], GREEN)] {
        let msi = msi_with(&[("f_app", "app.exe", program)], &["f_app"]);
        let mut m = msi::Package::open(Cursor::new(msi)).unwrap();
        let mut listed = m.write_stream("Icon.setup.exe").unwrap();
        listed.write_all(EXE3).unwrap();
        drop(listed);
        let p = icon(&m.into_inner().unwrap().into_inner()).unwrap();
        assert_eq!(at(&p, 0.5, 0.5), expected);
    }
}

/// The installer's own icon is blue, the app's green; a DLL in it has more icons, a tool fewer.
const INSTALLERS: &[(&str, &[u8])] = &[
    ("nsis-lzma", include_bytes!("fixtures/nsis-lzma.exe")),
    ("nsis-deflate", include_bytes!("fixtures/nsis-deflate.exe")),
    ("nsis-files", include_bytes!("fixtures/nsis-files.exe")),
    (
        "nsis-files-deflate",
        include_bytes!("fixtures/nsis-files-deflate.exe"),
    ),
    ("inno-lzma", include_bytes!("fixtures/inno-lzma.exe")),
    ("inno-lzma2", include_bytes!("fixtures/inno-lzma2.exe")),
    ("7z", include_bytes!("fixtures/7z.exe")),
];

#[test]
fn an_installer_gives_the_icon_of_the_app_in_it() {
    for (name, bytes) in INSTALLERS {
        let p = icon(bytes).unwrap();
        assert_eq!(at(&p, 0.5, 0.5), GREEN, "{name}");
    }
}

fn cab_with(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cab = cab::CabinetBuilder::new();
    let folder = cab.add_folder(cab::CompressionType::MsZip);
    for (name, _) in files {
        folder.add_file(*name);
    }
    let mut w = cab.build(Cursor::new(vec![])).unwrap();
    for (_, data) in files {
        w.next_file().unwrap().unwrap().write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn zip_with(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(Cursor::new(vec![]));
    for (name, data) in files {
        z.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

/// WiX bundles (cabinets with an MSI in them), Squirrel (a package in a zip), an MSI behind a
/// program, and archives in archives.
#[test]
fn archives_behind_a_program_are_searched() {
    let msi = msi_with(&[("f_app", "app.exe", EXE3)], &[]);
    let app: &[(&str, &[u8])] = &[("notes.txt", b"hello"), ("lib/app.exe", EXE3)];
    let seven = &INSTALLERS[6].1[EXE.len()..];
    for (name, archive) in [
        ("msi", msi.clone()),
        ("bundle", cab_with(&[("u0", b"<xml/>"), ("a0", &msi)])),
        ("cabinet", cab_with(&[("app.exe", EXE3)])),
        ("squirrel", zip_with(&[("app.nupkg", &zip_with(app))])),
        ("7z in a zip", zip_with(&[("app.7z", seven)])),
    ] {
        let p = icon(&[EXE, &archive].concat()).unwrap();
        assert_eq!(at(&p, 0.5, 0.5), GREEN, "{name}");
    }
    // Nothing with an icon inside: the installer's own.
    let none = [EXE, &zip_with(&app[..1])].concat();
    assert_eq!(at(&icon(&none).unwrap(), 0.5, 0.5), BLUE);
}

/// Whatever is cut off or changed, the answer is an icon, none, or an error: never a panic, and
/// never a wait.
#[test]
fn damaged_packages_do_no_harm() {
    let msi = msi_with(&[("f_app", "app.exe", EXE)], &["f_app"]);
    let bundle = [EXE, &cab_with(&[("a0", &msi)])].concat();
    let squirrel = [EXE, &zip_with(&[("app.exe", EXE)])].concat();
    let installers = INSTALLERS.iter().map(|i| i.1);
    for bytes in [APK, DEB, RPM, EXE, &msi, &bundle, &squirrel]
        .into_iter()
        .chain(installers)
    {
        let step = (bytes.len() / 150).max(1);
        for i in (0..bytes.len()).step_by(step) {
            let _ = mdm_pkgicon::icon_from(Cursor::new(&bytes[..i]));
            for v in [0x00, 0x7f, 0xff] {
                let mut b = bytes.to_vec();
                b[i] = v;
                let _ = mdm_pkgicon::icon_from(Cursor::new(&b));
            }
        }
    }
    assert!(icon(b"just text, no package").is_none());
    assert!(icon(b"").is_none());
}

/// A .deb whose desktop file names `a.svg`.
fn deb_with(svg: &str) -> Vec<u8> {
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::best(),
    ));
    for (path, data) in [
        (
            "./usr/share/applications/a.desktop",
            "[Desktop Entry]\nName=A\nIcon=a\n",
        ),
        ("./usr/share/icons/hicolor/scalable/apps/a.svg", svg),
    ] {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        tar.append_data(&mut h, path, data.as_bytes()).unwrap();
    }
    ar(&tar.into_inner().unwrap().finish().unwrap())
}

fn ar(data: &[u8]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    writeln!(out, "{:<48}{:<10}`", "data.tar.gz", data.len()).unwrap();
    out.extend(data);
    out
}

/// Found in review, 19 Dec 2026: 410 and 356 bytes that took gigabytes, or overflowed the stack.
/// On a small stack, as the server's threads have.
#[test]
fn small_packages_cannot_take_the_server_down() {
    const HEAD: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64">"#;
    let plain = format!(r#"{HEAD}<circle cx="32" cy="32" r="30" fill="red"/></svg>"#);
    let markers = format!(
        r##"{HEAD}<marker id="m" markerWidth="9" markerHeight="9">{}</marker><path fill="red" marker-mid="url(#m)" d="M0 0{}"/></svg>"##,
        r#"<path d="M0 0H9V9z"/>"#.repeat(2000),
        "H9V9".repeat(2000)
    );
    let nested = format!(
        r#"{HEAD}{}<circle cx="32" cy="32" r="30" fill="red"/>{}</svg>"#,
        r#"<g opacity=".99">"#.repeat(1000),
        "</g>".repeat(1000)
    );
    // Far deeper still: this one already overflowed in the XML library.
    let deeper = format!(
        "{HEAD}{}{}</svg>",
        "<g>".repeat(60_000),
        "</g>".repeat(60_000)
    );
    let all = [plain, markers, nested, deeper].map(|s| deb_with(&s));
    let found = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || all.map(|d| icon(&d).is_some()))
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(found, [true, false, false, false]);
}

/// Names over 100 characters come in records of their own, and are read up to a limit.
#[test]
fn long_names_in_a_deb() {
    let svg = r#"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><circle cx="32" cy="32" r="30"/></svg>"#;
    let name = format!("org.example.{}", "long".repeat(30));
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::fast(),
    ));
    for (path, data) in [
        (
            "usr/share/applications/a.desktop".to_string(),
            format!("[Desktop Entry]\nIcon={name}\n"),
        ),
        (
            format!("usr/share/icons/hicolor/scalable/apps/{name}.svg"),
            svg.to_string(),
        ),
    ] {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        tar.append_data(&mut h, path, data.as_bytes()).unwrap();
    }
    assert!(icon(&ar(&tar.into_inner().unwrap().finish().unwrap())).is_some());
}

/// An `.ico` with a PNG of each size and colour.
fn ico(sizes: &[(u32, [u8; 4])]) -> Vec<u8> {
    let pngs: Vec<Vec<u8>> = sizes
        .iter()
        .map(|(px, c)| {
            let mut p = Pixmap::new(*px, *px).unwrap();
            p.fill(resvg::tiny_skia::Color::from_rgba8(c[0], c[1], c[2], c[3]));
            p.encode_png().unwrap()
        })
        .collect();
    let mut out = vec![0, 0, 1, 0, sizes.len() as u8, 0];
    let mut at = 6 + 16 * sizes.len();
    for ((px, _), png) in sizes.iter().zip(&pngs) {
        out.extend([*px as u8, *px as u8, 0, 0, 1, 0, 32, 0]);
        out.extend((png.len() as u32).to_le_bytes());
        out.extend((at as u32).to_le_bytes());
        at += png.len();
    }
    pngs.iter().for_each(|p| out.extend(p));
    out
}

#[test]
fn every_size_is_kept_the_largest_first() {
    // Drawn differently for each size, as small icons are.
    let sizes = [
        (16, BLUE),
        (256, GREEN),
        (48, BLUE),
        (1024, GREEN),
        (8, BLUE),
    ];
    let mut m = msi::Package::create(msi::PackageType::Installer, Cursor::new(vec![])).unwrap();
    m.create_table(
        "Property",
        vec![
            msi::Column::build("Property").primary_key().id_string(72),
            msi::Column::build("Value").text_string(0),
        ],
    )
    .unwrap();
    m.write_stream("Icon.a.ico")
        .unwrap()
        .write_all(&ico(&sizes))
        .unwrap();
    let msi = m.into_inner().unwrap().into_inner();
    let found = mdm_pkgicon::pictures_from(Cursor::new(&msi)).unwrap();
    let px: Vec<u32> = found.iter().map(|p| p.px).collect();
    assert_eq!(px, [512, 256, 48, 16]);
    for p in &found {
        let png = Pixmap::decode_png(&p.png).unwrap();
        assert_eq!((png.width(), png.height()), (p.px, p.px));
        let colour = if p.px < 100 { BLUE } else { GREEN };
        assert_eq!(at(&png, 0.5, 0.5), colour, "{}", p.px);
    }
    // The way from the process that reads packages.
    let packed = mdm_pkgicon::pack(&found);
    assert_eq!(mdm_pkgicon::unpack(&packed).unwrap(), found);
    assert_eq!(mdm_pkgicon::unpack(&packed[..packed.len() - 1]), None);
    assert_eq!(mdm_pkgicon::unpack(&[]), Some(vec![]));
}
