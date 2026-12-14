// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ready-made feeds (`schema/feeds/presets.json`): Chocolatey, winget, Debian and Ubuntu
//! releases with their updates and security suites, Rocky, Alma, EPEL and Fedora, Alpine, vendor repositories
//! (Microsoft, Docker, Google) and F-Droid, each with its publisher's signing keys
//! (`schema/feeds/keys/`, PLAN.md, "Upstream updates", feed presets). Embedded in the binary;
//! the console fills the add-feed form from one, and the admin still adds it as a normal feed.
//!
//! The keys are trust anchors: a change to one is a security-relevant change for the owner to
//! review, and [`KEYS`] pins the fingerprint of every key file.

use serde::Serialize;
use serde_json::Value;

const PRESETS: &str = include_str!("../../../../schema/feeds/presets.json");

/// (file name, armored key, primary key fingerprints) for every key file the presets use. Alpine
/// keys (`*.rsa.pub`) are PEM RSA keys pinned by the SHA-256 of their SubjectPublicKeyInfo.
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
        "epel-9.asc",
        include_str!("../../../../schema/feeds/keys/epel-9.asc"),
        &["FF8AD1344597106ECE813B918A3872BF3228467C"],
    ),
    (
        "epel-10.asc",
        include_str!("../../../../schema/feeds/keys/epel-10.asc"),
        &["7D8D15CBFC4E62688591FB2633D98517E37ED158"],
    ),
    (
        "fedora-44.asc",
        include_str!("../../../../schema/feeds/keys/fedora-44.asc"),
        &["36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6"],
    ),
    (
        "fedora-45.asc",
        include_str!("../../../../schema/feeds/keys/fedora-45.asc"),
        &["4F50A6114CD5C6976A7F1179655A4B02F577861E"],
    ),
    (
        "microsoft.asc",
        include_str!("../../../../schema/feeds/keys/microsoft.asc"),
        &["BC528686B50D79E339D3721CEB3E94ADBE1229CF"],
    ),
    (
        "microsoft-2025.asc",
        include_str!("../../../../schema/feeds/keys/microsoft-2025.asc"),
        &["AA86F75E427A19DD33346403EE4D7792F748182B"],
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
    (
        "alpine-4a6a0840.rsa.pub",
        include_str!("../../../../schema/feeds/keys/alpine-4a6a0840.rsa.pub"),
        &["4E0C26751A474DB486B0A8F37E37FF02E12465E8CEA8EF08614AC173CB870F28"],
    ),
    (
        "alpine-5243ef4b.rsa.pub",
        include_str!("../../../../schema/feeds/keys/alpine-5243ef4b.rsa.pub"),
        &["40E738CCE781C04CAC98ADF11A1574EFDF84209661F6C93098013A0B4809CA00"],
    ),
    (
        "alpine-5261cecb.rsa.pub",
        include_str!("../../../../schema/feeds/keys/alpine-5261cecb.rsa.pub"),
        &["BB1F0937C138E81A838E0958C4C756547DAC85794E38BF1A5536A0808DCF95F2"],
    ),
    (
        "alpine-58199dcc.rsa.pub",
        include_str!("../../../../schema/feeds/keys/alpine-58199dcc.rsa.pub"),
        &["635A0325AC8C11EC329698586CD2A8E54C18BA376D5D4BC215A489E1A774FB88"],
    ),
    (
        "alpine-6165ee59.rsa.pub",
        include_str!("../../../../schema/feeds/keys/alpine-6165ee59.rsa.pub"),
        &["8A70FC55F1A6FB2A392AD5A3E71AFF82A637B2B33659C046F6B6A909BB5D1AB7"],
    ),
    (
        "alpine-61666e3f.rsa.pub",
        include_str!("../../../../schema/feeds/keys/alpine-61666e3f.rsa.pub"),
        &["06216DB06044F26845FF610F2C253863B9E01FBD4C5557871B8BFA2F5AC96E95"],
    ),
    (
        "alpine-616ae350.rsa.pub",
        include_str!("../../../../schema/feeds/keys/alpine-616ae350.rsa.pub"),
        &["479F16F4170A9EA0C65E1DE854860949B1A549CFA1F43552F7A2E821C9E2F409"],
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
            if name.ends_with(".rsa.pub") {
                let keys = crate::alpine::keys(text).unwrap_or_else(|e| panic!("{name}: {e}"));
                let got: Vec<String> = keys.iter().map(crate::alpine::fingerprint).collect();
                assert_eq!(&got, want, "{name}");
                continue;
            }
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
                    let o =
                        crate::rpm::options(&p.options).unwrap_or_else(|e| panic!("{}: {e}", p.id));
                    // Every rpm preset is checked: repomd.xml's signature or each package's.
                    assert!(!o.trusted, "{}", p.id);
                }
                FeedKind::Alpine => {
                    let o = crate::alpine::options(&p.options)
                        .unwrap_or_else(|e| panic!("{}: {e}", p.id));
                    assert!(!o.trusted, "{}", p.id);
                }
                FeedKind::Freebsd => {
                    let o = crate::freebsd::options(&p.options)
                        .unwrap_or_else(|e| panic!("{}: {e}", p.id));
                    assert!(!o.trusted && o.signed_by.is_empty(), "{}", p.id);
                    // SHA-256 of pkg.freebsd.org.2013102301 (freebsd-src share/keys/pkg/trusted).
                    assert_eq!(
                        o.fingerprints,
                        ["b0170035af3acc5f3f3ae1859dc717101b4e6c1d0a794ad554928ca0cbb2f438"]
                    );
                    // The address is the one for the release the options name.
                    assert!(p.url.contains(&format!("/{}/", o.abi)), "{}", p.id);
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

    /// Read every apt, rpm, Alpine and FreeBSD preset's signed index (network, about 200 MB of metadata):
    /// `cargo test -p mdm-feeds presets -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn every_signed_preset_verifies_live() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut failed = Vec::new();
        for p in all() {
            let kind = FeedKind::parse(&p.kind);
            if !matches!(
                kind,
                FeedKind::Apt | FeedKind::Rpm | FeedKind::Alpine | FeedKind::Freebsd
            ) {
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
                FeedKind::Alpine => c
                    .alpine_index(chrono::Duration::zero())
                    .await
                    .map(|i| (i.newest().len(), i.signed)),
                FeedKind::Freebsd => c
                    .freebsd_index(chrono::Duration::zero())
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
