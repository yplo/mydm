// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Container image names written out in full (docs/design/helm-and-container-updates.md, "One app,
//! every form"): `nginx`, `docker.io/nginx` and `index.docker.io/library/nginx:latest` are the same
//! image, `mirror.example/nginx` is another one. Only the whole address says whose image it is, so
//! images are compared by [`ImageRef::address`] and never by their last word.

/// An image name, taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    /// `docker.io`, `registry.gitlab.com`, `localhost:5000`; lower case.
    pub registry: String,
    /// `library/nginx`, `gitlab/gitlab-runner`.
    pub repository: String,
    /// The tag, where the name gives one.
    pub tag: Option<String>,
    /// `sha256:…`, where the name gives one.
    pub digest: Option<String>,
}

/// A registry's host, with Docker Hub under one name.
pub fn registry_name(host: &str) -> String {
    let h = host.trim().to_ascii_lowercase();
    match h.as_str() {
        "index.docker.io"
        | "registry-1.docker.io"
        | "registry.hub.docker.com"
        | "hub.docker.com" => "docker.io".into(),
        _ => h.strip_suffix(":443").unwrap_or(&h).to_string(),
    }
}

/// `sha256:` and 64 lower-case hex digits: the only digests taken.
pub fn is_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A tag as the distribution specification allows it.
pub fn is_tag(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// A registry host with an optional port: dot-separated labels of letters, digits and hyphens,
/// so `..` or `.x` is never taken for a registry.
fn is_host(s: &str) -> bool {
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (s, None),
    };
    port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && host.split('.').all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A repository path as the distribution specification allows it.
pub fn is_repository(s: &str) -> bool {
    let edge = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    s.len() <= 255
        && s.split('/').all(|p| {
            p.starts_with(edge)
                && p.ends_with(edge)
                && p.chars().all(|c| edge(c) || "._-".contains(c))
        })
}

impl ImageRef {
    /// Take a name apart as Docker and Podman do; `None` for an image ID or anything else that
    /// isn't a name.
    pub fn parse(name: &str) -> Option<ImageRef> {
        let name = name.trim();
        let name = name.strip_prefix("docker://").unwrap_or(name);
        let (name, digest) = match name.split_once('@') {
            Some((n, d)) => (n, Some(d.to_string())),
            None => (name, None),
        };
        if digest.as_deref().is_some_and(|d| !is_digest(d)) {
            return None;
        }
        // A colon after the last slash starts the tag; before it, a port.
        let (path, tag) = match name.rsplit_once(':') {
            Some((p, t)) if !t.contains('/') => (p, Some(t.to_string())),
            _ => (name, None),
        };
        if tag.as_deref().is_some_and(|t| !is_tag(t)) {
            return None;
        }
        // `sha256:…` is an image ID, which names no registry.
        if path == "sha256" && tag.is_some() {
            return None;
        }
        let (registry, repository) = match path.split_once('/') {
            Some((h, rest))
                if is_host(h)
                    && (h.contains(['.', ':']) || h.eq_ignore_ascii_case("localhost")) =>
            {
                (registry_name(h), rest.to_string())
            }
            _ => ("docker.io".to_string(), path.to_string()),
        };
        let repository = if registry == "docker.io" && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository
        };
        is_repository(&repository).then_some(ImageRef {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// Registry and repository: the image whatever its tag.
    pub fn address(&self) -> String {
        format!("{}/{}", self.registry, self.repository)
    }

    /// Built or loaded on the device itself: no registry has it.
    pub fn is_local(&self) -> bool {
        self.registry == "localhost"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_names_out_in_full() {
        for (name, address, tag) in [
            ("nginx", "docker.io/library/nginx", None),
            ("nginx:1.27", "docker.io/library/nginx", Some("1.27")),
            ("docker.io/nginx", "docker.io/library/nginx", None),
            (
                "index.docker.io/library/nginx:latest",
                "docker.io/library/nginx",
                Some("latest"),
            ),
            (
                "gitlab/gitlab-runner:alpine-v19.6.2",
                "docker.io/gitlab/gitlab-runner",
                Some("alpine-v19.6.2"),
            ),
            (
                "Registry.GitLab.com/gitlab-org/gitlab-runner",
                "registry.gitlab.com/gitlab-org/gitlab-runner",
                None,
            ),
            ("host:5000/a/b:2", "host:5000/a/b", Some("2")),
            ("host:5000/a", "host:5000/a", None),
        ] {
            let r = ImageRef::parse(name).unwrap();
            assert_eq!((r.address().as_str(), r.tag.as_deref()), (address, tag));
        }
        let d = format!("sha256:{}", "a".repeat(64));
        let r = ImageRef::parse(&format!("docker.io/rancher/k3s:v1@{d}")).unwrap();
        assert_eq!(r.digest.as_deref(), Some(d.as_str()));
        assert!(ImageRef::parse("localhost/mine").unwrap().is_local());
    }

    #[test]
    fn refuses_what_names_no_image() {
        let id = format!("sha256:{}", "a".repeat(64));
        for bad in [
            "",
            "a b",
            "x:",
            "../x",
            "a//b",
            "x@sha256:12",
            "x@md5:12",
            id.as_str(),
        ] {
            assert_eq!(ImageRef::parse(bad), None, "{bad}");
        }
        assert!(!is_tag("-x") && !is_tag("a/b") && is_tag("v1.2_x-3"));
        assert!(is_digest(&id) && !is_digest(&id.to_uppercase()));
    }
}
