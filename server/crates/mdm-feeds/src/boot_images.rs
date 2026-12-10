// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Linux installation media for network boot (`schema/boot-images/presets.json`; first-run design,
//! "Boot images for network installs"): which ISO each bundled release is, where its signed
//! checksum list is, and the distribution keys that sign it (`schema/boot-images/keys/`, pinned
//! in [`KEYS`]). [`resolve`] reads and checks the list and names the ISO with its SHA-256;
//! staging then downloads it and keeps it only when the hash matches. Windows media are never
//! here. Extra images (`MDM_DEMO_BOOT_IMAGES`) are parsed by [`parse_extra`].
use crate::{FeedClient, FeedError, Result};
use pgp::composed::SignedPublicKey;
use serde::{Deserialize, Serialize};

const PRESETS: &str = include_str!("../../../../schema/boot-images/presets.json");

/// (file name, armored key, primary key fingerprints) of every key the presets use.
pub const KEYS: &[(&str, &str, &[&str])] = &[
    (
        "ubuntu-cdimage.asc",
        include_str!("../../../../schema/boot-images/keys/ubuntu-cdimage.asc"),
        &["843938DF228D22F7B3742BC0D94AA3F0EFE21092"],
    ),
    (
        "debian-cd.asc",
        include_str!("../../../../schema/boot-images/keys/debian-cd.asc"),
        &["DF9B9C49EAA9298432589D76DA87E80D6294BE9B"],
    ),
    (
        "rocky-9.asc",
        include_str!("../../../../schema/boot-images/keys/rocky-9.asc"),
        &["21CB256AE16FC54C6E652949702D426D350D275D"],
    ),
    (
        "rocky-10.asc",
        include_str!("../../../../schema/boot-images/keys/rocky-10.asc"),
        &["FC226859C0860BF0DDB95B085B106C736FEDFC85"],
    ),
    (
        "alma-9.asc",
        include_str!("../../../../schema/boot-images/keys/alma-9.asc"),
        &["BF18AC2876178908D6E71267D36CB86CB86B3716"],
    ),
    (
        "alma-10.asc",
        include_str!("../../../../schema/boot-images/keys/alma-10.asc"),
        &["EE6DB7B98F5BF5EDD9DA0DE5DEE5C11CC2A1E572"],
    ),
    (
        "fedora-45.asc",
        include_str!("../../../../schema/boot-images/keys/fedora-45.asc"),
        &["4F50A6114CD5C6976A7F1179655A4B02F577861E"],
    ),
];

/// One bundled release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preset {
    pub id: String,
    pub name: String,
    /// The boot image's OS family (`ubuntu`, `debian`, `rocky`, `fedora`).
    pub os_family: String,
    pub arch: String,
    /// The folder holding the ISO and its checksum list (ends with `/`).
    pub base_url: String,
    /// The ISO's file name; `*` matches any run of characters, the highest match wins.
    pub iso: String,
    /// The checksum list's file name (a `*` is looked up in the folder's listing).
    pub checksums: String,
    /// Its detached signature; absent when the list is signed inline.
    #[serde(default)]
    pub signature: Option<String>,
    pub keys: Vec<String>,
    /// Rough size, for the wizard and the console.
    #[serde(default)]
    pub approx_mb: u64,
}

/// Every preset, in the file's order.
pub fn all() -> Vec<Preset> {
    #[derive(Deserialize)]
    struct File {
        presets: Vec<Preset>,
    }
    serde_json::from_str::<File>(PRESETS)
        .expect("schema/boot-images/presets.json")
        .presets
}

/// The public keys of a preset.
pub fn keys(p: &Preset) -> std::result::Result<Vec<SignedPublicKey>, String> {
    let mut out = vec![];
    for name in &p.keys {
        let (_, text, _) = KEYS
            .iter()
            .find(|(n, _, _)| n == name)
            .ok_or_else(|| format!("preset {}: no key file {name}", p.id))?;
        out.extend(crate::apt::keys(text)?);
    }
    Ok(out)
}

/// Every bundled key, for checksum lists of extra images.
pub fn all_keys() -> Vec<SignedPublicKey> {
    KEYS.iter()
        .flat_map(|(_, text, _)| crate::apt::keys(text).unwrap_or_default())
        .collect()
}

/// `name` matches `pattern`, where `*` stands for any run of characters.
pub fn glob(pattern: &str, name: &str) -> bool {
    fn go(p: &[u8], n: &[u8]) -> bool {
        match p.split_first() {
            None => n.is_empty(),
            Some((b'*', rest)) => (0..=n.len()).any(|i| go(rest, &n[i..])),
            Some((c, rest)) => n.first() == Some(c) && go(rest, &n[1..]),
        }
    }
    go(pattern.as_bytes(), name.as_bytes())
}

/// (file name, SHA-256) pairs of a checksum list: `sha256  name`, `sha256 *name` (sha256sum)
/// or `SHA256 (name) = sha256` (BSD style, Rocky, Alma, Fedora). Other lines are skipped.
pub fn parse_sums(text: &str) -> Vec<(String, String)> {
    let hex = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    let mut out = vec![];
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("SHA256 (") {
            if let Some((name, sha)) = rest.split_once(") = ") {
                if hex(sha.trim()) {
                    out.push((name.to_string(), sha.trim().to_ascii_lowercase()));
                }
            }
            continue;
        }
        if let Some((sha, name)) = line.split_once(char::is_whitespace) {
            let name = name.trim_start().trim_start_matches('*');
            if hex(sha) && !name.is_empty() {
                out.push((name.to_string(), sha.to_ascii_lowercase()));
            }
        }
    }
    out
}

/// Compares two file names with runs of digits as numbers (`24.04.10` after `24.04.9`).
fn natural(a: &str, b: &str) -> std::cmp::Ordering {
    fn parts(s: &str) -> Vec<(bool, String)> {
        let mut out: Vec<(bool, String)> = vec![];
        for c in s.chars() {
            let d = c.is_ascii_digit();
            match out.last_mut() {
                Some((pd, run)) if *pd == d => run.push(c),
                _ => out.push((d, c.to_string())),
            }
        }
        out
    }
    let (pa, pb) = (parts(a), parts(b));
    for (x, y) in pa.iter().zip(pb.iter()) {
        let o = if x.0 && y.0 {
            let (nx, ny) = (x.1.trim_start_matches('0'), y.1.trim_start_matches('0'));
            nx.len().cmp(&ny.len()).then_with(|| nx.cmp(ny))
        } else if x.1 != y.1 && x.1.starts_with(y.1.as_str()) {
            // `.` then more numbers beats `.iso`: the shorter run is followed by more version.
            std::cmp::Ordering::Less
        } else if x.1 != y.1 && y.1.starts_with(x.1.as_str()) {
            std::cmp::Ordering::Greater
        } else {
            x.1.cmp(&y.1)
        };
        if o != std::cmp::Ordering::Equal {
            return o;
        }
    }
    pa.len().cmp(&pb.len())
}

/// The highest name matching `pattern` (with its hash).
pub fn pick<'a>(entries: &'a [(String, String)], pattern: &str) -> Option<&'a (String, String)> {
    entries
        .iter()
        .filter(|(n, _)| glob(pattern, n))
        .max_by(|a, b| natural(&a.0, &b.0))
}

/// File names a folder listing (HTML) links to.
pub fn listing(html: &str) -> Vec<String> {
    html.split("href=\"")
        .skip(1)
        .filter_map(|s| s.split('"').next())
        .filter(|s| !s.contains('/') && !s.contains('?') && !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// The ISO a preset names today.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Resolved {
    pub file_name: String,
    pub url: String,
    pub sha256: String,
    /// The checksum list it came from, for the audit log.
    pub checksums_url: String,
}

/// Checks a checksum list against `keys`: inline-signed when it starts with a PGP header,
/// otherwise against `signature`. Returns the signed text.
pub fn verify_list(
    text: &str,
    signature: Option<&[u8]>,
    keys: &[SignedPublicKey],
) -> Result<String> {
    if text
        .trim_start()
        .starts_with("-----BEGIN PGP SIGNED MESSAGE-----")
    {
        return crate::apt::verify_inrelease(text, keys).map_err(|_| {
            FeedError::Refused("checksum list is not signed by the release key".into())
        });
    }
    match signature {
        Some(sig) => crate::apt::verify_detached(text.as_bytes(), sig, keys)
            .map(|_| text.to_string())
            .map_err(|_| {
                FeedError::Refused("checksum list is not signed by the release key".into())
            }),
        None => Err(FeedError::Refused("checksum list is not signed".into())),
    }
}

/// Reads the preset's checksum list, checks its signature and names today's ISO.
pub async fn resolve(c: &FeedClient, p: &Preset) -> Result<Resolved> {
    let keys = keys(p).map_err(FeedError::Parse)?;
    let list_name = if p.checksums.contains('*') {
        let html = c.get_text(&p.base_url, "text/html").await?;
        let mut names: Vec<String> = listing(&html)
            .into_iter()
            .filter(|n| glob(&p.checksums, n))
            .collect();
        names.sort_by(|a, b| natural(a, b));
        names
            .pop()
            .ok_or_else(|| FeedError::NotFound(format!("{} in {}", p.checksums, p.base_url)))?
    } else {
        p.checksums.clone()
    };
    let list_url = format!("{}{}", p.base_url, list_name);
    let text = c.get_text(&list_url, "text/plain").await?;
    let sig = match &p.signature {
        Some(s) => Some(
            crate::fetch::download(c, &format!("{}{s}", p.base_url), 1 << 20)
                .await?
                .bytes,
        ),
        None => None,
    };
    let signed = verify_list(&text, sig.as_deref(), &keys)?;
    let entries = parse_sums(&signed);
    let (name, sha) = pick(&entries, &p.iso)
        .ok_or_else(|| FeedError::NotFound(format!("{} in {list_url}", p.iso)))?;
    Ok(Resolved {
        file_name: name.clone(),
        url: format!("{}{}", p.base_url, name),
        sha256: sha.clone(),
        checksums_url: list_url,
    })
}

/// An image beyond the presets (`MDM_DEMO_BOOT_IMAGES`): `family|iso URL|check`, where the check
/// is the ISO's SHA-256 or the URL of a checksum list signed by one of the bundled keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extra {
    pub os_family: String,
    pub url: String,
    pub check: String,
}

/// Parses `MDM_DEMO_BOOT_IMAGES` (entries separated by commas or new lines). Windows media and
/// anything but `https://` are refused.
pub fn parse_extra(spec: &str) -> std::result::Result<Vec<Extra>, String> {
    let mut out = vec![];
    for item in spec
        .split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parts: Vec<&str> = item.split('|').map(str::trim).collect();
        let [family, url, check] = parts[..] else {
            return Err(format!(
                "MDM_DEMO_BOOT_IMAGES: `{item}` is not family|ISO URL|SHA-256 or checksum list URL"
            ));
        };
        if !["ubuntu", "debian", "rocky", "fedora"].contains(&family) {
            return Err(format!(
                "MDM_DEMO_BOOT_IMAGES: OS family `{family}` (ubuntu, debian, rocky or fedora; never Windows)"
            ));
        }
        let https = |u: &str| crate::net::parse(u).is_some_and(|p| p.scheme() == "https");
        if !https(url) {
            return Err(format!(
                "MDM_DEMO_BOOT_IMAGES: `{url}` is not an https:// URL"
            ));
        }
        let sha = check.len() == 64 && check.bytes().all(|b| b.is_ascii_hexdigit());
        if !sha && !https(check) {
            return Err(format!(
                "MDM_DEMO_BOOT_IMAGES: `{check}` is neither a SHA-256 nor an https:// checksum list"
            ));
        }
        out.push(Extra {
            os_family: family.into(),
            url: url.into(),
            check: if sha {
                check.to_ascii_lowercase()
            } else {
                check.into()
            },
        });
    }
    Ok(out)
}

/// The SHA-256 an extra image must have: given, or read from its checksum list (inline-signed,
/// or with a `.gpg`, `.sign` or `.asc` signature beside it) signed by a bundled key.
pub async fn resolve_extra(c: &FeedClient, e: &Extra) -> Result<Resolved> {
    let file_name = e.url.rsplit('/').next().unwrap_or("image.iso").to_string();
    if !e.check.starts_with("https://") {
        return Ok(Resolved {
            file_name,
            url: e.url.clone(),
            sha256: e.check.clone(),
            checksums_url: String::new(),
        });
    }
    let keys = all_keys();
    let text = c.get_text(&e.check, "text/plain").await?;
    let mut sig = None;
    if !text
        .trim_start()
        .starts_with("-----BEGIN PGP SIGNED MESSAGE-----")
    {
        for ext in [".gpg", ".sign", ".asc"] {
            if let Ok(d) = crate::fetch::download(c, &format!("{}{ext}", e.check), 1 << 20).await {
                sig = Some(d.bytes);
                break;
            }
        }
    }
    let signed = verify_list(&text, sig.as_deref(), &keys)?;
    let sha = parse_sums(&signed)
        .into_iter()
        .find(|(n, _)| *n == file_name)
        .map(|(_, s)| s)
        .ok_or_else(|| FeedError::NotFound(format!("{file_name} in {}", e.check)))?;
    Ok(Resolved {
        file_name,
        url: e.url.clone(),
        sha256: sha,
        checksums_url: e.check.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::types::KeyDetails;

    const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/boot-images/");

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{FIX}{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    #[test]
    fn every_key_has_its_pinned_fingerprint() {
        for (name, text, want) in KEYS {
            let keys = crate::apt::keys(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            let got: Vec<String> = keys
                .iter()
                .map(|k| hex::encode_upper(k.fingerprint().as_bytes()))
                .collect();
            assert_eq!(&got, want, "{name}");
        }
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../schema/boot-images/keys"
        );
        for e in std::fs::read_dir(dir).unwrap() {
            let n = e.unwrap().file_name().to_string_lossy().to_string();
            assert!(KEYS.iter().any(|(k, _, _)| *k == n), "{n} is not in KEYS");
        }
    }

    #[test]
    fn presets_are_linux_https_with_known_keys() {
        let all = all();
        assert!(all.len() >= 8);
        for p in &all {
            assert!(
                p.base_url.starts_with("https://") && p.base_url.ends_with('/'),
                "{}",
                p.id
            );
            assert!(["ubuntu", "debian", "rocky", "fedora"].contains(&p.os_family.as_str()));
            assert!(!keys(p).unwrap().is_empty(), "{}", p.id);
            assert!(p.iso.ends_with(".iso"), "{}", p.id);
        }
    }

    /// The real lists as published on 6 Dec 2026 verify with the pinned keys, and pick the ISO
    /// the preset means.
    #[test]
    fn published_lists_verify_and_pick_the_newest_iso() {
        let cases = [
            (
                "ubuntu-24.04",
                "u24.sums",
                Some("u24.gpg"),
                "ubuntu-24.04.5-live-server-amd64.iso",
            ),
            (
                "debian-13",
                "deb.sums",
                Some("deb.sign"),
                "debian-13.8.0-amd64-netinst.iso",
            ),
            (
                "rocky-9",
                "r9.sums",
                Some("r9.asc"),
                "Rocky-9-latest-x86_64-boot.iso",
            ),
            (
                "rocky-10",
                "r10.sums",
                Some("r10.asc"),
                "Rocky-10.3-20261112.0-x86_64-boot.iso",
            ),
            (
                "alma-9",
                "a9.sums",
                None,
                "AlmaLinux-9-latest-x86_64-boot.iso",
            ),
            (
                "alma-10",
                "a10.sums",
                None,
                "AlmaLinux-10-latest-x86_64-boot.iso",
            ),
            (
                "fedora-45",
                "f45.sums",
                None,
                "Fedora-Everything-netinst-x86_64-45-1.4.iso",
            ),
        ];
        let presets = all();
        for (id, list, sig, want) in cases {
            let p = presets.iter().find(|p| p.id == id).unwrap();
            let text = String::from_utf8(fixture(list)).unwrap();
            let sig = sig.map(fixture);
            let signed = verify_list(&text, sig.as_deref(), &keys(p).unwrap())
                .unwrap_or_else(|e| panic!("{id}: {e}"));
            let entries = parse_sums(&signed);
            assert_eq!(
                pick(&entries, &p.iso).map(|e| e.0.as_str()),
                Some(want),
                "{id}"
            );
            // Another release's key doesn't verify it.
            let other = presets.iter().find(|o| o.keys != p.keys).unwrap();
            assert!(
                verify_list(&text, sig.as_deref(), &keys(other).unwrap()).is_err(),
                "{id}"
            );
        }
    }

    #[test]
    fn a_changed_list_is_refused() {
        let p = all().into_iter().find(|p| p.id == "ubuntu-24.04").unwrap();
        let text = String::from_utf8(fixture("u24.sums"))
            .unwrap()
            .replace("c3514bf0", "c3514bf1");
        assert!(verify_list(&text, Some(&fixture("u24.gpg")), &keys(&p).unwrap()).is_err());
        assert!(verify_list(&text, None, &keys(&p).unwrap()).is_err());
    }

    #[test]
    fn names_compare_as_numbers() {
        let e = vec![
            ("x-24.04.9.iso".to_string(), "a".to_string()),
            ("x-24.04.10.iso".to_string(), "b".to_string()),
            ("x-24.04.iso".to_string(), "c".to_string()),
        ];
        assert_eq!(pick(&e, "x-24.04*.iso").unwrap().1, "b");
        assert!(glob(
            "Fedora-*-CHECKSUM",
            "Fedora-Everything-45-1.4-x86_64-CHECKSUM"
        ));
        assert!(!glob("a*b", "acd"));
        assert_eq!(
            listing(r#"<a href="../">..</a><a href="F-CHECKSUM">x</a><a href="?C=N">s</a>"#),
            vec!["F-CHECKSUM"]
        );
    }

    #[test]
    fn extra_images() {
        let ok = parse_extra(&format!(
            "ubuntu|https://example.org/u.iso|{}, rocky|https://example.org/r.iso|https://example.org/CHECKSUM",
            "a".repeat(64)
        ))
        .unwrap();
        assert_eq!(ok.len(), 2);
        assert!(parse_extra("windows|https://example.org/w.iso|https://example.org/s").is_err());
        assert!(parse_extra("ubuntu|http://example.org/u.iso|https://example.org/s").is_err());
        assert!(parse_extra("ubuntu|https://example.org/u.iso|nothash").is_err());
        assert!(parse_extra("ubuntu|https://example.org/u.iso").is_err());
        assert_eq!(parse_extra("").unwrap(), vec![]);
    }
}
