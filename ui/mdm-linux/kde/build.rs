// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compiles the small Qt part (`cpp/window.cpp`) and packs the QML files into the program.
//! Needs Qt 6.4 or newer to build (`qt6-base-dev`, `qt6-declarative-dev`); Kirigami is only needed
//! to run. A program built with an older Qt 6 runs with every newer one.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Qt's own build tools: beside the libraries, or where `QT_HOST_LIBEXECS` says.
fn tool(name: &str) -> PathBuf {
    println!("cargo:rerun-if-env-changed=QT_HOST_LIBEXECS");
    let set = std::env::var_os("QT_HOST_LIBEXECS").map(PathBuf::from);
    set.into_iter()
        .chain([
            "/usr/lib/qt6/libexec".into(),
            "/usr/lib64/qt6/libexec".into(),
        ])
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("Qt 6's {name} not found; set QT_HOST_LIBEXECS"))
}

fn run(c: &mut Command) {
    let ok = c.status().is_ok_and(|s| s.success());
    assert!(ok, "failed: {c:?}");
}

fn main() {
    println!("cargo:rerun-if-changed=cpp");
    println!("cargo:rerun-if-changed=qml");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let moc = out.join("window.moc");
    run(Command::new(tool("moc"))
        .arg("cpp/window.cpp")
        .arg("-o")
        .arg(&moc));
    let packed = out.join("qml.cpp");
    run(Command::new(tool("rcc"))
        .args(["--name", "mydm", "qml/mydm.qrc", "-o"])
        .arg(&packed));

    let mut b = cc::Build::new();
    b.cpp(true).std("c++17").flag("-fPIC").include(&out);
    for lib in ["Qt6Widgets", "Qt6Qml", "Qt6DBus"] {
        // cc comes first on the link line, so the libraries are named after it below.
        let l = pkg_config::Config::new()
            .atleast_version("6.4")
            .cargo_metadata(false)
            .probe(lib)
            .unwrap_or_else(|e| panic!("{e}"));
        b.includes(&l.include_paths);
    }
    b.file(Path::new("cpp/window.cpp")).file(&packed);
    b.compile("mydmqt");
    for lib in ["Qt6Widgets", "Qt6Qml", "Qt6DBus", "Qt6Gui", "Qt6Core"] {
        println!("cargo:rustc-link-lib={lib}");
    }
}
