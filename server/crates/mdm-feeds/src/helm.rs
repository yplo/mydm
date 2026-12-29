// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Helm chart repositories as a feed (`FeedKind::Helm`; docs/design/helm-and-container-updates.md,
//! "Finding updates"): the `index.yaml` of a chart repository, or charts kept in a container
//! registry (`options.oci`), whose tags are the chart's versions. A chart has a version of its own
//! (`0.95.2`) beside the version of the app in it (`appVersion`, `19.6.2`); both are kept.
//!
//! The index names each chart's SHA-256, and a registry the digest of its layer: the downloaded
//! chart is checked against it.

use crate::releases::Release;
use crate::{fetch, net, oci, version};
use crate::{
    Checksum, FeedClient, FeedError, FeedPackage, Format, InstallerPlan, Resolved, Result,
    UpstreamVersion,
};
use chrono::{DateTime, Utc};
use mdm_core::image_ref::is_tag;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Largest index read (Bitnami's was over 20 MB).
const MAX_INDEX: u64 = 48 << 20;
/// Versions of one chart kept, newest first.
const MAX_VERSIONS: usize = 200;

/// One version of a chart, as the index lists it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Chart {
    pub name: String,
    pub version: String,
    /// The version of the app in the chart.
    #[serde(default)]
    pub app_version: Option<String>,
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
    /// SHA-256 of the chart file, or the manifest's digest for a chart in a registry.
    #[serde(default)]
    pub digest: Option<String>,
    /// Where the chart downloads from.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub home: Option<String>,
    #[serde(default)]
    pub deprecated: bool,
    /// Kubernetes versions the chart says it needs (`>=1.25.0-0`).
    #[serde(default)]
    pub kube_version: Option<String>,
    /// What this version changed, one line each (`artifacthub.io/changes`).
    #[serde(default)]
    pub changes: Option<String>,
}

/// A chart repository's index.
#[derive(Debug, Clone)]
pub struct Index {
    pub fetched_at: DateTime<Utc>,
    pub sha256: String,
    pub charts: BTreeMap<String, Vec<Chart>>,
}

/// Whether this feed's charts are in a container registry.
fn in_registry(c: &FeedClient) -> bool {
    c.cfg.options["oci"].as_bool().unwrap_or(false)
}

/// Check a feed's options: `oci` is true or false, the rest as for a registry.
pub fn options(v: &Value) -> std::result::Result<(), String> {
    if !matches!(v["oci"], Value::Null | Value::Bool(_)) {
        return Err("options.oci is true or false".into());
    }
    oci::options(v)
}

/// A chart name: lower-case letters, digits and `-`, also `_` and `.` in older repositories.
pub fn is_chart_name(s: &str) -> bool {
    (1..=200).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Text of a scalar: indexes often leave versions unquoted (`appVersion: 1.10`).
fn text(v: &Value, max: usize) -> Option<String> {
    let s = match v {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    (!s.is_empty()).then(|| s.chars().take(max).collect())
}

/// Read an `index.yaml` that was served at `base`.
/// The changes a chart lists in its annotation: YAML with one text, or one `description` with its
/// `kind`, per change.
fn changes(v: &Value) -> Option<String> {
    let list = crate::winget::parse_yaml_up_to(v.as_str()?, 64 * 1024).ok()?;
    let lines: Vec<String> = list
        .as_array()?
        .iter()
        .take(50)
        .filter_map(|c| {
            let what = text(c, 500).or_else(|| text(&c["description"], 500))?;
            Some(match text(&c["kind"], 20) {
                Some(kind) => format!("- {kind}: {what}"),
                None => format!("- {what}"),
            })
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

pub fn parse(bytes: &[u8], base: &str) -> Result<BTreeMap<String, Vec<Chart>>> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| FeedError::Parse("chart index isn't UTF-8".into()))?;
    let v = crate::winget::parse_yaml_up_to(s, MAX_INDEX)?;
    let entries = v["entries"]
        .as_object()
        .ok_or_else(|| FeedError::Parse("chart index has no entries".into()))?;
    let base = net::parse(&format!("{}/", base.trim_end_matches('/')));
    let mut out = BTreeMap::new();
    for (name, list) in entries {
        if !is_chart_name(name) {
            continue;
        }
        let mut charts: Vec<Chart> = list
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| {
                // A removed entry stays in some indexes.
                if e["removed"].as_bool().unwrap_or(false) {
                    return None;
                }
                let version = text(&e["version"], 128)?;
                let link = e["urls"].as_array().and_then(|u| u.first()?.as_str());
                Some(Chart {
                    name: name.clone(),
                    version,
                    app_version: text(&e["appVersion"], 128),
                    created: e["created"]
                        .as_str()
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|t| t.with_timezone(&Utc)),
                    digest: e["digest"]
                        .as_str()
                        .map(|d| d.trim_start_matches("sha256:").to_ascii_lowercase())
                        .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit())),
                    // Links may be relative to the index.
                    url: link
                        .and_then(|l| base.as_ref()?.join(l).ok())
                        .map(|u| u.to_string()),
                    description: text(&e["description"], 500),
                    home: text(&e["home"], 500)
                        .filter(|h| net::parse(h).is_some_and(|u| u.scheme() == "https")),
                    deprecated: e["deprecated"].as_bool().unwrap_or(false),
                    kube_version: text(&e["kubeVersion"], 100),
                    changes: changes(&e["annotations"]["artifacthub.io/changes"]),
                })
            })
            .collect();
        charts.sort_by(|a, b| version::compare(&b.version, &a.version));
        charts.truncate(MAX_VERSIONS);
        if !charts.is_empty() {
            out.insert(name.clone(), charts);
        }
    }
    Ok(out)
}

/// Read the index; `held` is answered again when the file is the same.
pub async fn fetch_index(c: &FeedClient, held: Option<&Index>) -> Result<Index> {
    let base = c.cfg.url.trim_end_matches('/').to_string();
    let url = format!("{base}/index.yaml");
    let f = fetch::download_cached(c, &url, MAX_INDEX).await?;
    if let Some(h) = held.filter(|h| h.sha256 == f.sha256) {
        return Ok(Index {
            fetched_at: Utc::now(),
            ..h.clone()
        });
    }
    // Tens of megabytes of YAML take seconds to read.
    let charts = tokio::task::spawn_blocking(move || parse(&f.bytes, &base))
        .await
        .map_err(|e| FeedError::Parse(e.to_string()))??;
    Ok(Index {
        fetched_at: Utc::now(),
        sha256: f.sha256,
        charts,
    })
}

async fn charts(c: &FeedClient, id: &str) -> Result<Vec<Chart>> {
    let i = c.helm_index(chrono::Duration::minutes(10)).await?;
    i.charts
        .get(id)
        .cloned()
        .ok_or_else(|| FeedError::NotFound(id.into()))
}

/// Every version of a chart, newest first.
pub async fn releases(c: &FeedClient, id: &str) -> Result<Vec<Release>> {
    let all = charts(c, id).await?;
    Ok(all
        .into_iter()
        .map(|x| Release::new(x.version, x.created, x.changes, None))
        .collect())
}

pub async fn versions(c: &FeedClient, id: &str) -> Result<Vec<UpstreamVersion>> {
    let version = |version: String, created| UpstreamVersion {
        prerelease: version::is_prerelease(&version),
        version,
        published_at: created,
        listed: true,
        moderated_ok: None,
        download_url: None,
        package_hash: None,
    };
    if !in_registry(c) {
        return Ok(charts(c, id)
            .await?
            .into_iter()
            .map(|x| version(x.version, x.created))
            .collect());
    }
    // Only version tags; signatures and attestations are kept as tags too (`sha256-….sig`).
    let mut out: Vec<UpstreamVersion> = oci::Repo::new(c, id)?
        .tags()
        .await?
        .into_iter()
        .filter(|t| is_version_tag(t))
        // A tag can't hold a plus sign: Helm writes `_` for it.
        .map(|t| version(t.replace('_', "+"), None))
        .collect();
    out.sort_by(|a, b| version::compare(&b.version, &a.version));
    out.truncate(MAX_VERSIONS);
    Ok(out)
}

/// `1.2.3`, `v1.2.3-rc.1`: three numbers, then nothing, `-` or `_`.
fn is_version_tag(t: &str) -> bool {
    let t = t.strip_prefix('v').unwrap_or(t);
    let core = t.split(['-', '_']).next().unwrap_or_default();
    core.split('.').count() == 3
        && core
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Download a chart its [`InstallerPlan`] names into the file `path`.
pub async fn download(
    c: &FeedClient,
    id: &str,
    plan: &InstallerPlan,
    path: std::path::PathBuf,
) -> Result<fetch::Spooled> {
    let max = mdm_core::helm_release::MAX_CHART;
    if in_registry(c) {
        let layer = plan.checksum.as_ref().map(|x| format!("sha256:{}", x.hex));
        let layer = layer.ok_or_else(|| FeedError::Parse("the chart has no digest".into()))?;
        let bytes = oci::Repo::new(c, id)?.blob(&layer, max).await?;
        return fetch::spool_reader(&bytes[..], max, path);
    }
    let url = plan.url.as_deref();
    let url = url.ok_or_else(|| FeedError::Parse("the index gives no address".into()))?;
    let f = fetch::download_to(c, url, max, path).await?;
    if let Some(sum) = &plan.checksum {
        f.verify(sum)?;
    }
    Ok(f)
}

/// What one version of a chart is. The chart itself isn't downloaded ([`download`]).
pub async fn resolve(c: &FeedClient, id: &str, version: &str) -> Result<Resolved> {
    let mut layer = None;
    let chart = if in_registry(c) {
        let repo = oci::Repo::new(c, id)?;
        let tag = version.replace('+', "_");
        if !is_tag(&tag) {
            return Err(FeedError::Parse(format!("{version}: not a chart version")));
        }
        let (digest, m) = repo.manifest(&tag).await?;
        // The manifest's configuration is the chart's Chart.yaml as JSON.
        let config = match m["config"]["digest"].as_str() {
            Some(d) if m["config"]["mediaType"] == "application/vnd.cncf.helm.config.v1+json" => {
                repo.json_blob(d).await?
            }
            _ => return Err(FeedError::Parse(format!("{id} {version} is not a chart"))),
        };
        layer = m["layers"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|l| l["mediaType"] == "application/vnd.cncf.helm.chart.content.v1.tar+gzip")
            .and_then(|l| l["digest"].as_str())
            .map(|d| d.trim_start_matches("sha256:").to_string());
        Chart {
            name: id.into(),
            version: version.into(),
            app_version: text(&config["appVersion"], 128),
            created: m["annotations"]["org.opencontainers.image.created"]
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|t| t.with_timezone(&Utc)),
            digest: Some(digest),
            url: Some(format!("oci://{}:{tag}", repo.address())),
            description: text(&config["description"], 500),
            home: text(&config["home"], 500)
                .filter(|h| net::parse(h).is_some_and(|u| u.scheme() == "https")),
            deprecated: config["deprecated"].as_bool().unwrap_or(false),
            kube_version: text(&config["kubeVersion"], 100),
            changes: changes(&config["annotations"]["artifacthub.io/changes"]),
        }
    } else {
        charts(c, id)
            .await?
            .into_iter()
            .find(|x| x.version == version)
            .ok_or_else(|| FeedError::NotFound(format!("{id} {version}")))?
    };
    let mut review = vec![];
    if chart.deprecated {
        review.push("the chart's maker marked it as deprecated".to_string());
    }
    if chart.digest.is_none() {
        review.push("the chart index gives no checksum for this version".to_string());
    }
    Ok(Resolved {
        id: id.into(),
        version: version.into(),
        name: Some(id.into()),
        description: chart.description.clone(),
        project_url: chart.home.clone(),
        review,
        installer: Some(InstallerPlan {
            format: Format::Chart,
            url: chart.url.clone(),
            embedded: None,
            checksum: layer.or_else(|| chart.digest.clone()).map(|hex| Checksum {
                algorithm: "sha256".into(),
                hex,
            }),
            architecture: None,
            scope: None,
            installer_type: "chart".into(),
            install_args: vec![],
            msi_properties: vec![],
            product_code: None,
            display_name: None,
            display_version: None,
            display_name_prefix: false,
            android: None,
            alpine: None,
            abi: None,
            nested: None,
            archive: None,
        }),
        chart: Some(chart),
        ..Default::default()
    })
}

/// Charts whose name or description holds every word of the query; a chart in a registry is
/// looked up by its name.
pub async fn search(
    c: &FeedClient,
    query: &str,
    skip: usize,
    limit: usize,
) -> Result<Vec<FeedPackage>> {
    if in_registry(c) {
        return if skip == 0 {
            oci::lookup(c, query).await
        } else {
            Ok(vec![])
        };
    }
    let i = c.helm_index(chrono::Duration::minutes(10)).await?;
    let q = query.to_lowercase();
    let words: Vec<&str> = q.split_whitespace().collect();
    Ok(i.charts
        .iter()
        .filter_map(|(name, list)| list.first().map(|x| (name, x)))
        .filter(|(name, x)| {
            let d = x.description.as_deref().unwrap_or_default().to_lowercase();
            let n = name.to_lowercase();
            words.iter().all(|w| n.contains(w) || d.contains(w))
        })
        .skip(skip)
        .take(limit)
        .map(|(name, x)| FeedPackage {
            id: name.clone(),
            name: name.clone(),
            latest_version: Some(x.version.clone()),
            publisher: None,
            description: x.description.clone(),
        })
        .collect())
}

/// A chart's address in full, which says whose copy it is (docs/design/helm-and-container-updates.md,
/// "One app, every form"): the repository without scheme and trailing slash, and the chart.
pub fn address(repository: &str, chart: &str) -> Option<String> {
    let r = repository.trim();
    let r = r
        .strip_prefix("https://")
        .or_else(|| r.strip_prefix("oci://"))
        .or_else(|| r.strip_prefix("http://"))?
        .trim_end_matches('/');
    let (host, path) = r.split_once('/').unwrap_or((r, ""));
    if host.is_empty() || !is_chart_name(chart) {
        return None;
    }
    let host = mdm_core::image_ref::registry_name(host);
    Some(if path.is_empty() {
        format!("{host}/{chart}")
    } else {
        format!("{host}/{path}/{chart}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: &str = "apiVersion: v1
entries:
  gitlab-runner:
  - appVersion: 19.6.2
    created: \"2026-12-10T10:00:00.123456789Z\"
    description: GitLab Runner
    digest: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    home: https://docs.gitlab.com/runner/
    name: gitlab-runner
    urls:
    - charts/gitlab-runner-0.95.2.tgz
    version: 0.95.2
  - appVersion: 19.7.0
    created: \"2026-12-18T10:00:00Z\"
    name: gitlab-runner
    urls:
    - https://cdn.example/gitlab-runner-0.96.0.tgz
    version: 0.96.0
  - name: gitlab-runner
    version: 0.10.0
    removed: true
  bad/name:
  - version: 1.0.0
generated: \"2026-12-18T10:00:00Z\"
";

    #[test]
    fn reads_an_index() {
        let i = parse(INDEX.as_bytes(), "https://charts.gitlab.io").unwrap();
        assert_eq!(i.len(), 1);
        let c = &i["gitlab-runner"];
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].version, "0.96.0");
        assert_eq!(c[0].digest, None);
        assert_eq!(
            c[0].url.as_deref(),
            Some("https://cdn.example/gitlab-runner-0.96.0.tgz")
        );
        assert_eq!(c[1].app_version.as_deref(), Some("19.6.2"));
        assert_eq!(
            c[1].url.as_deref(),
            Some("https://charts.gitlab.io/charts/gitlab-runner-0.95.2.tgz")
        );
        assert!(c[1].created.is_some() && c[1].digest.is_some());
        assert!(parse(b"a: 1", "https://x.example").is_err());
    }

    #[test]
    fn version_tags() {
        for t in ["1.2.3", "v1.2.3", "1.2.3-rc.1", "1.2.3_build5"] {
            assert!(is_version_tag(t), "{t}");
        }
        for t in ["latest", "1.2", "sha256-abc.sig", "1.2.x"] {
            assert!(!is_version_tag(t), "{t}");
        }
    }

    #[test]
    fn addresses() {
        assert_eq!(
            address("https://charts.gitlab.io/", "gitlab-runner").as_deref(),
            Some("charts.gitlab.io/gitlab-runner")
        );
        assert_eq!(
            address("oci://Registry-1.docker.io/bitnamicharts", "nginx").as_deref(),
            Some("docker.io/bitnamicharts/nginx")
        );
        assert_eq!(address("stable", "nginx"), None);
    }
}
