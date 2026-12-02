//! Ready-made feeds (`schema/feeds/presets.json`): Chocolatey, winget, Debian and Ubuntu
//! releases with their updates and security suites, Rocky, Alma and EPEL, vendor repositories
//! (Microsoft, Docker, Google) and F-Droid, each with its publisher's signing keys
//! (`schema/feeds/keys/`, PLAN.md, "Upstream updates", feed presets). Embedded in the binary;
//! the console fills the add-feed form from one, and the admin still adds it as a normal feed.
//!
//! The keys are trust anchors: a change to one is a security-relevant change for the owner to
//! review, and [`KEYS`] pins the fingerprint of every key file.

use serde::Serialize;
use serde_json::Value;

const PRESETS: &str = include_str!("../../../../schema/feeds/presets.json");

/// (file name, armored key, primary key fingerprints) for every key file the presets use.
pub const KEYS: &[(&str, &str, &[&str])] = &[
    (
        "debian-11.asc",
        include_str!("../../../../schema/feeds/keys/debian-11.asc"),
        &["1F89983E0081FDE018F3CC9673A4F27B8DD47936"],
    ),
    (
        "debian-11-security.asc",
        include_str!("../../../../schema/feeds/keys/debian-11-security.asc"),
        &["AC530D520F2F3269F5E98313A48449044AAD5C5D"],
    ),
    (
        "debian-12.asc",
        include_str!("../../../../schema/feeds/keys/debian-12.asc"),
        &["B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8"],
    ),
    (
        "debian-12-security.asc",
        include_str!("../../../../schema/feeds/keys/debian-12-security.asc"),
        &["05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0"],
    ),
    (
        "debian-13.asc",
        include_str!("../../../../schema/feeds/keys/debian-13.asc"),
        &["04B54C3CDCA79751B16BC6B5225629DF75B188BD"],
    ),
    (
        "debian-13-security.asc",
        include_str!("../../../../schema/feeds/keys/debian-13-security.asc"),
        &["5E04A1E3223A19A20706E20F9904613D4CCE68C6"],
    ),
    (
        "ubuntu-2018.asc",
        include_str!("../../../../schema/feeds/keys/ubuntu-2018.asc"),
        &["F6ECB3762474EDA9D21B7022871920D1991BC93C"],
    ),
    (
        "rocky-9.asc",
        include_str!("../../../../schema/feeds/keys/rocky-9.asc"),
        &["21CB256AE16FC54C6E652949702D426D350D275D"],
    ),
    (
        "rocky-8.asc",
        include_str!("../../../../schema/feeds/keys/rocky-8.asc"),
        &["7051C470A929F454CEBE37B715AF5DAC6D745A60"],
    ),
    (
        "alma-9.asc",
        include_str!("../../../../schema/feeds/keys/alma-9.asc"),
        &["BF18AC2876178908D6E71267D36CB86CB86B3716"],
    ),
    (
        "microsoft.asc",
        include_str!("../../../../schema/feeds/keys/microsoft.asc"),
        &["BC528686B50D79E339D3721CEB3E94ADBE1229CF"],
    ),
    (
        "docker.asc",
        include_str!("../../../../schema/feeds/keys/docker.asc"),
        &["9DC858229FC7DD38854AE2D88D81803C0EBFCD88"],
    ),
    (
        "google-linux.asc",
        include_str!("../../../../schema/feeds/keys/google-linux.asc"),
        &["EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796"],
    ),
];

/// One preset as the API serves it: the feed to create, with `options.signed_by` filled in
/// from its key files.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Preset {
    pub id: String,
    pub category: String,
    pub name: String,
    pub kind: String,
    pub url: String,
    pub description: String,
    pub options: Value,
    /// Fingerprints of the keys in `options.signed_by`, for the admin to compare.
    pub fingerprints: Vec<String>,
}

/// Every preset, in the file's order.
pub fn all() -> Vec<Preset> {
    let v: Value = serde_json::from_str(PRESETS).expect("schema/feeds/presets.json is JSON");
    v["presets"]
        .as_array()
        .expect("presets")
        .iter()
        .map(|p| {
            let s = |k: &str| p[k].as_str().unwrap_or_default().to_string();
            let mut options = if p["options"].is_object() {
                p["options"].clone()
            } else {
                serde_json::json!({})
            };
            let mut armored = Vec::new();
            let mut fingerprints = Vec::new();
            for k in p["keys"].as_array().into_iter().flatten() {
                let name = k.as_str().unwrap_or_default();
                let (_, text, fprs) = KEYS
                    .iter()
                    .find(|(n, _, _)| *n == name)
                    .unwrap_or_else(|| panic!("preset {}: no key file {name}", s("id")));
                armored.push(text.trim());
                fingerprints.extend(fprs.iter().map(|f| f.to_string()));
            }
            if !armored.is_empty() {
                options["signed_by"] = Value::String(armored.join("\n"));
            }
            Preset {
                id: s("id"),
                category: s("category"),
                name: s("name"),
                kind: s("kind"),
                url: s("url"),
                description: s("description"),
                options,
                fingerprints,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FeedKind;
    use pgp::types::KeyDetails;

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
        // Every file in keys/ is listed.
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../schema/feeds/keys");
        for e in std::fs::read_dir(dir).unwrap() {
            let n = e.unwrap().file_name().to_string_lossy().to_string();
            assert!(KEYS.iter().any(|(k, _, _)| *k == n), "{n} is not in KEYS");
        }
    }

    #[test]
    fn a_keyring_of_several_blocks_yields_every_key() {
        let p = all().into_iter().find(|p| p.id == "debian-12").unwrap();
        let keys = crate::apt::keys(p.options["signed_by"].as_str().unwrap()).unwrap();
        assert_eq!(keys.len(), 3);
    }

    #[test]
    fn every_preset_is_a_valid_feed() {
        let all = all();
        assert!(all.len() >= 25);
        let mut ids = std::collections::HashSet::new();
        for p in &all {
            assert!(ids.insert(p.id.clone()), "duplicate {}", p.id);
            assert!(p.url.starts_with("https://"), "{}", p.id);
            assert!(!p.name.is_empty() && !p.description.is_empty() && !p.category.is_empty());
            match FeedKind::parse(&p.kind) {
                FeedKind::Apt => {
                    let o =
                        crate::apt::options(&p.options).unwrap_or_else(|e| panic!("{}: {e}", p.id));
                    assert!(!o.trusted, "{}", p.id);
                }
                FeedKind::Rpm => {
                    crate::rpm::options(&p.options).unwrap_or_else(|e| panic!("{}: {e}", p.id));
                }
                FeedKind::Fdroid => {
                    crate::fdroid::options(&p.options).unwrap_or_else(|e| panic!("{}: {e}", p.id));
                }
                FeedKind::NugetV2 | FeedKind::WingetGithub => {
                    assert!(
                        crate::catalog::source(FeedKind::parse(&p.kind), &p.url, &p.options)
                            .is_some()
                    );
                }
                k => panic!("{}: unexpected kind {k:?}", p.id),
            }
        }
    }

    /// Read every apt and rpm preset's signed index (network, about 200 MB of metadata):
    /// `cargo test -p mdm-feeds presets -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn every_signed_preset_verifies_live() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut failed = Vec::new();
        for p in all() {
            let kind = FeedKind::parse(&p.kind);
            if !matches!(kind, FeedKind::Apt | FeedKind::Rpm) {
                continue;
            }
            let c = crate::FeedClient::new(
                kind,
                crate::FeedConfig {
                    kind: Some(kind),
                    url: p.url.clone(),
                    options: p.options.clone(),
                    ..Default::default()
                },
            );
            let n = match kind {
                FeedKind::Apt => c
                    .apt_index(chrono::Duration::zero())
                    .await
                    .map(|i| (i.newest().len(), i.signed)),
                _ => c
                    .rpm_index(chrono::Duration::zero())
                    .await
                    .map(|i| (i.newest().len(), i.signed)),
            };
            match n {
                Ok((n, signed)) => eprintln!("{}: {n} packages, signed {signed}", p.id),
                Err(e) => {
                    eprintln!("{}: {e}", p.id);
                    failed.push(p.id);
                }
            }
        }
        assert!(failed.is_empty(), "{failed:?}");
    }
}
