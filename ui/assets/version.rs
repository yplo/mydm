// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The version a MyDM program shows, for build scripts through `include!`: MDM_AGENT_VERSION where
// the build sets it (releases, lab builds with a version of their own), otherwise the commit's
// date in the form of a release (`26.12.12`; the server's own, scripts/server-version.sh, adds the
// hash), and the crate version where there is no git (a source archive, a container that sees only
// the files).

/// The version, handed to the crate as `env!("MYDM_VERSION")`.
#[allow(dead_code)]
fn mydm_version() -> String {
    println!("cargo:rerun-if-env-changed=MDM_AGENT_VERSION");
    let dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let version = std::env::var("MDM_AGENT_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            let root = dir
                .ancestors()
                .find(|d| d.join("scripts/server-version.sh").is_file())?;
            // Built again after a commit or a checkout, so the date is never an old one. A path
            // that doesn't exist would make cargo run the build script every time.
            for file in ["logs/HEAD", "HEAD"] {
                let path = mydm_git(root, &["rev-parse", "--git-path", file]).map(|p| root.join(p));
                if let Some(path) = path.filter(|p| p.is_file()) {
                    println!("cargo:rerun-if-changed={}", path.display());
                    break;
                }
            }
            mydm_version_from_git(root)
        })
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap_or_default());
    println!("cargo:rustc-env=MYDM_VERSION={version}");
    version
}

/// The version of the checkout at `root`: its release tag's or its commit's date; none where `root` itself is
/// no checkout (an unpacked archive inside somebody else's repository isn't one).
#[allow(dead_code)]
fn mydm_version_from_git(root: &std::path::Path) -> Option<String> {
    let tag = [
        "describe",
        "--tags",
        "--exact-match",
        "--match",
        "v[0-9]*.[0-9]*.[0-9]*",
    ];
    if let Some(tag) = mydm_git(root, &tag) {
        return Some(tag.trim_start_matches('v').to_string());
    }
    let commit = ["log", "-1", "--date=format-local:%y.%m.%d", "--format=%cd"];
    // Release versions have no leading zeros: 26.01.05 -> 26.1.5.
    Some(mydm_git(root, &commit)?.replace(".0", "."))
}

/// One line of git's output, in Singapore time as releases are named.
#[allow(dead_code)]
fn mydm_git(root: &std::path::Path, args: &[&str]) -> Option<String> {
    if !root.join(".git").exists() {
        return None;
    }
    let out = std::process::Command::new("git")
        .args(["-c", "safe.directory=*"])
        .args(args)
        .current_dir(root)
        .env("TZ", "UTC-8")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .ok()?;
    let line = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !line.is_empty()).then_some(line)
}
