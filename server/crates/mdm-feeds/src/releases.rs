// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What each version of a package changed (docs/design/app-lifecycle-and-internal-app-store.md,
//! "Release notes"): Chocolatey and winget give notes per version, F-Droid its "what's new",
//! Helm charts an annotation, and Debian and Ubuntu keep each package's changelog on a server of
//! their own. Many Windows packages only give the address of the notes; where that is a release on
//! GitHub, or the app's home is a repository there, the text is read from GitHub. The other feeds
//! give versions and dates only.

use crate::{
    apt, fdroid, helm, nuget_v2, version, winget, FeedClient, FeedError, FeedKind, Result,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Versions answered at most, newest first, and those read one by one from winget-pkgs.
pub const MAX_RELEASES: usize = 20;
const MAX_MANIFESTS: usize = 8;
/// Characters kept of one version's notes.
const MAX_NOTES: usize = 8000;

/// One version and what the feed says about it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Release {
    pub version: String,
    pub published_at: Option<DateTime<Utc>>,
    /// Plain text or Markdown, as the feed has it.
    pub notes: Option<String>,
    /// The page with the notes.
    pub url: Option<String>,
}

fn link(s: &str) -> Option<String> {
    let s = s.trim();
    let one = !s.is_empty() && s.len() <= 2000 && !s.contains(char::is_whitespace);
    let u = crate::net::parse(s).filter(|_| one)?;
    matches!(u.scheme(), "https" | "http").then(|| u.to_string())
}

impl Release {
    pub fn new(
        version: String,
        published_at: Option<DateTime<Utc>>,
        notes: Option<String>,
        url: Option<String>,
    ) -> Release {
        let mut notes = notes
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty());
        let mut url = url.as_deref().and_then(link);
        // Many packages only give the address of the notes.
        if let Some(l) = notes.as_deref().and_then(link) {
            url = url.or(Some(l));
            notes = None;
        }
        if let Some(n) = notes.as_mut() {
            if let Some((cut, _)) = n.char_indices().nth(MAX_NOTES) {
                n.truncate(cut);
                n.push('…');
            }
        }
        Release {
            version,
            published_at,
            notes,
            url,
        }
    }
}

/// The versions of a changelog as Debian writes it (`deb-changelog(5)`), newest first.
pub fn parse_changelog(text: &str) -> Vec<Release> {
    let mut out: Vec<Release> = Vec::new();
    let mut now: Option<(String, String)> = None;
    for line in text.lines() {
        if let Some(date) = line.strip_prefix(" -- ") {
            if let Some((version, notes)) = now.take() {
                let at = date
                    .split_once(">  ")
                    .and_then(|(_, d)| DateTime::parse_from_rfc2822(d.trim()).ok())
                    .map(|d| d.with_timezone(&Utc));
                out.push(Release::new(version, at, Some(notes), None));
                if out.len() == MAX_RELEASES {
                    break;
                }
            }
        } else if !line.starts_with(char::is_whitespace) && line.contains("; urgency=") {
            let version = line
                .split_once('(')
                .and_then(|(_, r)| r.split_once(')'))
                .map(|(v, _)| v.to_string());
            now = version.map(|v| (v, String::new()));
        } else if let Some((_, notes)) = now.as_mut() {
            notes.push_str(line.strip_prefix("  ").unwrap_or(line.trim_start()));
            notes.push('\n');
        }
    }
    out
}

/// Where Debian and Ubuntu keep the changelog of the package file `filename` (its path in the
/// archive); `None` for other repositories.
fn changelog_url(repository: &str, filename: &str, version: &str) -> Option<String> {
    let host = crate::net::parse(repository)?
        .host_str()?
        .to_ascii_lowercase();
    let of = |domain: &str| host == domain || host.ends_with(&format!(".{domain}"));
    // pool/main/v/vlc/vlc_3.0.21-1_amd64.deb: the folder is named after the source package.
    let dir = filename.trim_start_matches("./").strip_prefix("pool/")?;
    let (dir, _) = dir.rsplit_once('/')?;
    let source = dir.rsplit('/').next()?;
    let version = version.split_once(':').map_or(version, |(_, v)| v);
    // A package only built again (+b1) has the changelog of its source.
    let version = match version.rsplit_once("+b") {
        Some((v, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => v,
        _ => version,
    };
    let odd = |s: &str| s.contains("..") || s.contains(['?', '#', '%', '\\']);
    if odd(dir) || odd(version) || version.contains('/') {
        return None;
    }
    let path = format!("{dir}/{source}_{}", version.replace('+', "%2B"));
    if of("ubuntu.com") {
        Some(format!(
            "https://changelogs.ubuntu.com/changelogs/pool/{path}/changelog"
        ))
    } else if of("debian.org") {
        Some(format!(
            "https://metadata.ftp-master.debian.org/changelogs/{path}_changelog"
        ))
    } else {
        None
    }
}

async fn apt_releases(c: &FeedClient, index: &apt::Index, id: &str) -> Result<Vec<Release>> {
    let all = index.versions_of(id);
    let newest = all
        .iter()
        .max_by(|a, b| version::compare(&a.version, &b.version))
        .ok_or_else(|| FeedError::NotFound(id.into()))?;
    let Some(url) = changelog_url(&c.cfg.url, &newest.filename, &newest.version) else {
        return Ok(vec![]);
    };
    match c.get_text(&url, "text/plain, */*").await {
        Ok(text) => Ok(parse_changelog(&text)),
        // Not there yet for a package published a moment ago.
        Err(FeedError::NotFound(_)) => Ok(vec![]),
        Err(e) => Err(e),
    }
}

/// The repository (`owner/name`) of an address on GitHub, and the tag where it is a release.
fn github_repo(url: &str) -> Option<(String, Option<String>)> {
    let u = crate::net::parse(url)?;
    if !matches!(u.host_str()?, "github.com" | "www.github.com") {
        return None;
    }
    let parts: Vec<&str> = u.path_segments()?.filter(|s| !s.is_empty()).collect();
    let [owner, name, rest @ ..] = parts.as_slice() else {
        return None;
    };
    let name = name.trim_end_matches(".git");
    let plain = |s: &str| {
        let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
        !s.is_empty() && !s.starts_with('.') && s.bytes().all(ok)
    };
    if !plain(owner) || !plain(name) {
        return None;
    }
    let tag = match rest {
        ["releases", "tag", tag @ ..] if !tag.is_empty() => Some(tag.join("/")),
        _ => None,
    };
    Some((format!("{owner}/{name}"), tag))
}

/// Fill in the notes GitHub has (`GET /repos/{repo}/releases`) for releases without any: of the
/// tag they name, or else of the tag that is their version.
fn fill_from_github(out: &mut Vec<Release>, repo: &str, list: &serde_json::Value) {
    // Of an app nothing is known about, the releases themselves are the history.
    let none = out.is_empty();
    for r in list.as_array().into_iter().flatten() {
        if r["draft"].as_bool() == Some(true) || r["prerelease"].as_bool() == Some(true) {
            continue;
        }
        let Some(tag) = r["tag_name"].as_str() else {
            continue;
        };
        let version = tag.strip_prefix(['v', 'V']).unwrap_or(tag);
        let on_web = r["html_url"].as_str().map(str::to_string);
        let at = r["published_at"]
            .as_str()
            .and_then(|d| DateTime::parse_from_rfc3339(d).ok())
            .map(|d| d.with_timezone(&Utc));
        let told = Release::new(
            version.to_string(),
            at,
            r["body"].as_str().map(str::to_string),
            on_web,
        );
        if none {
            out.push(told);
            continue;
        }
        for o in out.iter_mut().filter(|o| o.notes.is_none()) {
            let named = o.url.as_deref().and_then(github_repo);
            let same = match named {
                Some((r, Some(t))) => r.eq_ignore_ascii_case(repo) && t == tag,
                _ => o.version == version,
            };
            if same {
                o.notes = told.notes.clone();
                o.url = told.url.clone().or(o.url.take());
                o.published_at = o.published_at.or(told.published_at);
            }
        }
    }
}

impl FeedClient {
    /// What each version changed, newest first: as the feed says, and from GitHub where the feed
    /// has no text. `home` is the app's website, if known, and
    /// `known` the versions seen before. Empty where nobody says anything.
    pub async fn releases(
        &self,
        id: &str,
        home: Option<&str>,
        known: &[String],
    ) -> Result<Vec<Release>> {
        let mut out = self.feed_releases(id, known).await?;
        if out.iter().any(|r| r.notes.is_some()) {
            return Ok(out);
        }
        let named = out.iter().find_map(|r| github_repo(r.url.as_deref()?));
        let Some((repo, _)) = named.or_else(|| github_repo(home?)) else {
            return Ok(out);
        };
        let url = format!("https://api.github.com/repos/{repo}/releases?per_page=50");
        // The feed's own answer counts too, so a GitHub that says no is no error.
        match self.get_json(&url).await {
            Ok(list) => fill_from_github(&mut out, &repo, &list),
            Err(e) => tracing::debug!(%repo, error = %e, "release notes from GitHub"),
        }
        out.truncate(MAX_RELEASES);
        Ok(out)
    }

    async fn feed_releases(&self, id: &str, known: &[String]) -> Result<Vec<Release>> {
        let hour = chrono::Duration::hours(1);
        let mut out = match self.kind {
            FeedKind::NugetV2 => nuget_v2::releases(self, id).await?,
            FeedKind::WingetGithub => {
                winget::github_releases(self, id, MAX_MANIFESTS, known).await?
            }
            FeedKind::WingetRest => winget::rest_releases(self, id).await?,
            FeedKind::Fdroid => fdroid::releases(&*self.fdroid_index(hour).await?, id),
            FeedKind::Apt => {
                // In the changelog's own order.
                return apt_releases(self, &*self.apt_index(hour).await?, id).await;
            }
            FeedKind::Helm => helm::releases(self, id).await?,
            _ => vec![],
        };
        out.sort_by(|a, b| version::compare(&b.version, &a.version));
        out.truncate(MAX_RELEASES);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(notes: Option<&str>, url: Option<&str>) -> (Option<String>, Option<String>) {
        let own = |s: Option<&str>| s.map(str::to_string);
        let r = Release::new("1".into(), None, own(notes), own(url));
        (r.notes, r.url)
    }

    #[test]
    fn an_address_alone_is_a_link() {
        let page = "https://example.org/notes";
        assert_eq!(release(Some(page), None), (None, Some(page.into())));
        assert_eq!(
            release(Some("Fixes"), Some(page)),
            (Some("Fixes".into()), Some(page.into()))
        );
        let text = "See https://example.org/notes";
        assert_eq!(release(Some(text), None), (Some(text.into()), None));
        assert_eq!(
            release(Some("  "), Some("javascript:alert(1)")),
            (None, None)
        );
        let old = "http://www.7-zip.org/history.txt";
        assert_eq!(release(Some(old), None), (None, Some(old.into())));
    }

    #[test]
    fn long_notes_are_cut() {
        let (notes, _) = release(Some(&"é".repeat(MAX_NOTES + 5)), None);
        assert_eq!(notes.unwrap().chars().count(), MAX_NOTES + 1);
    }

    #[test]
    fn a_debian_changelog() {
        let text = "vlc (3.0.21-1) unstable; urgency=medium\n\n  * New upstream release\n    - Fixes a crash\n\n -- A B <a@b.example>  Mon, 10 Jun 2024 20:00:00 +0200\n\nvlc (3.0.20-3) unstable; urgency=low\n\n  * Rebuild\n\n -- A B <a@b.example>  Tue, 02 Jan 2024 08:00:00 +0000\n";
        let r = parse_changelog(text);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].version, "3.0.21-1");
        assert_eq!(
            r[0].notes.as_deref(),
            Some("* New upstream release\n  - Fixes a crash")
        );
        assert_eq!(
            r[0].published_at.unwrap().to_rfc3339(),
            "2024-06-10T18:00:00+00:00"
        );
        assert_eq!(r[1].version, "3.0.20-3");
        assert!(parse_changelog("<html>nothing</html>").is_empty());
    }

    #[test]
    fn repositories_and_tags_on_github() {
        let of = |u: &str| github_repo(u).map(|(r, t)| (r, t.unwrap_or_default()));
        let some = |r: &str, t: &str| Some((r.to_string(), t.to_string()));
        assert_eq!(
            of("https://github.com/ip7z/7zip/releases/tag/26.06"),
            some("ip7z/7zip", "26.06")
        );
        assert_eq!(of("https://github.com/a/b.git"), some("a/b", ""));
        assert_eq!(of("https://github.com/a/b/issues"), some("a/b", ""));
        assert_eq!(of("https://github.com/a"), None);
        assert_eq!(of("https://github.com.example.org/a/b"), None);
        assert_eq!(of("https://github.com/a/..%2Fb"), None);
    }

    #[test]
    fn text_from_github_for_versions_without_any() {
        let list = serde_json::json!([
            {"tag_name": "v3.0-rc1", "prerelease": true, "body": "Not yet"},
            {"tag_name": "v2.0", "body": "Faster", "published_at": "2026-12-01T00:00:00Z",
             "html_url": "https://github.com/a/b/releases/tag/v2.0"},
            {"tag_name": "old-1", "body": "First", "html_url": "https://github.com/a/b/releases/tag/old-1"},
        ]);
        let new = |v: &str, url: Option<&str>| {
            Release::new(v.into(), None, None, url.map(str::to_string))
        };
        let mut out = vec![
            new("2.0", None),
            new("1.0", Some("https://github.com/a/b/releases/tag/old-1")),
            new("0.9", None),
        ];
        fill_from_github(&mut out, "a/b", &list);
        let notes: Vec<_> = out.iter().map(|r| r.notes.as_deref()).collect();
        assert_eq!(notes, [Some("Faster"), Some("First"), None]);
        assert!(out[0].published_at.is_some());
        let mut out = vec![];
        fill_from_github(&mut out, "a/b", &list);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].version, "2.0");
    }

    #[test]
    fn changelogs_only_of_debian_and_ubuntu() {
        let f = "pool/universe/v/vlc/vlc-bin_3.0.20-3build6_amd64.deb";
        assert_eq!(
            changelog_url("http://sg.archive.ubuntu.com/ubuntu/", f, "1:3.0.20-3build6").unwrap(),
            "https://changelogs.ubuntu.com/changelogs/pool/universe/v/vlc/vlc_3.0.20-3build6/changelog"
        );
        assert_eq!(
            changelog_url("https://deb.debian.org/debian", "pool/main/v/vlc/vlc_3.0.21-0+deb12u1+b2_amd64.deb", "3.0.21-0+deb12u1+b2").unwrap(),
            "https://metadata.ftp-master.debian.org/changelogs/main/v/vlc/vlc_3.0.21-0%2Bdeb12u1_changelog"
        );
        assert_eq!(changelog_url("https://notubuntu.com/", f, "1"), None);
        assert_eq!(changelog_url("https://packages.example.org/", f, "1"), None);
        assert_eq!(
            changelog_url("https://deb.debian.org/debian", "pool/../x/y_1.deb", "1"),
            None
        );
    }
}
