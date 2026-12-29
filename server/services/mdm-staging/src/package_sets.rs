// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What an apt, dnf or Alpine package needs, kept with each version of a tracked app, so devices install
//! it without a repository (docs/design/app-dependencies.md "Linux packages"): the packages are
//! worked out from the signed indexes ([`mdm_feeds::closure`]), downloaded, checked against
//! those indexes and scanned like the app itself.
//!
//! Only feeds for the same distribution release and processor are used, and only those whose
//! index or packages are signed. Nothing here stops a version: what can't be had is named, and
//! devices then get it from their own repositories, as before.
//!
//! An Alpine index names a checksum of a part of each file, so a member's SHA-256 is known only
//! once the file is here and [`alpine::verify_package`] has tied it to the index.

use crate::{apt_max_age, Staging, ACTOR};
use anyhow::Context;
use futures_util::StreamExt;
use mdm_core::linux_pkg::{Member, PackageSet, Style, MAX_MEMBERS};
use mdm_db::app_updates as db;
use mdm_feeds::{alpine, apt, closure, rpm, FeedClient, FeedKind, PackageSetNote};
use serde_json::{json, Value};
use std::sync::Arc;

/// A package for several releases (a vendor's `stable`) gets a set for this many of them.
const MAX_RELEASES: usize = 6;
/// Packages of a set downloaded at the same time.
const PARALLEL: usize = 4;
/// Largest set downloaded.
const MAX_BYTES: u64 = 2 << 30;

/// The sets of one version.
#[derive(Debug, Default)]
pub(crate) struct Sets {
    pub sets: Vec<PackageSet>,
    pub notes: Vec<PackageSetNote>,
    /// A scan found something in a member: the reason to reject the version.
    pub reject: Option<String>,
}

enum Index {
    Apt(Arc<apt::Index>),
    Rpm(Arc<rpm::Index>),
    Alpine(Arc<alpine::Index>),
}

struct Repo {
    client: FeedClient,
    index: Index,
}

impl Repo {
    fn signed(&self) -> bool {
        match &self.index {
            Index::Apt(i) => i.signed,
            Index::Rpm(i) => i.signed || i.package_signatures,
            Index::Alpine(i) => i.signed,
        }
    }
}

/// One chosen package, freed from the index it came from.
struct Chosen {
    repo: usize,
    url: String,
    /// For Alpine without its SHA-256 until the file is checked.
    member: Member,
    alpine: Option<alpine::AlpinePlan>,
}

fn architecture(kind: FeedKind, options: &Value) -> Option<String> {
    match kind {
        FeedKind::Apt => apt::options(options).ok().map(|o| o.architecture),
        FeedKind::Rpm => rpm::options(options).ok().map(|o| o.architecture),
        FeedKind::Alpine => alpine::options(options).ok().map(|o| o.architecture),
        _ => None,
    }
}

impl Staging {
    async fn repo(&self, feed: &db::Feed) -> anyhow::Result<Repo> {
        let client = self.client(feed).await?;
        let index = match client.kind {
            FeedKind::Apt => Index::Apt(client.apt_index(apt_max_age()).await?),
            FeedKind::Rpm => Index::Rpm(client.rpm_index(apt_max_age()).await?),
            FeedKind::Alpine => Index::Alpine(client.alpine_index(apt_max_age()).await?),
            _ => anyhow::bail!("not a Linux repository"),
        };
        self.keep_apt_index(feed, &client).await;
        Ok(Repo { client, index })
    }

    /// The sets of `name` `version`, for the release its feed is for, or for the releases this
    /// tenant's devices run when the feed is for any.
    pub(crate) async fn package_sets(
        &self,
        src: &db::Source,
        name: &str,
        version: &str,
    ) -> anyhow::Result<Sets> {
        let mut out = Sets::default();
        let feeds = db::feeds(&self.pool, self.tenant_id).await?;
        let Some(own) = feeds.iter().find(|f| f.id == src.feed_id) else {
            return Ok(out);
        };
        let kind = FeedKind::parse(&own.kind);
        let style = match kind {
            FeedKind::Apt => Style::Deb,
            FeedKind::Rpm => Style::Rpm,
            FeedKind::Alpine => Style::Apk,
            _ => return Ok(out),
        };
        if closure::moving_release(kind, &own.url) {
            out.notes.push(PackageSetNote {
                problems: vec![format!(
                    "{}: latest-stable is another release every half year; use the address of one, such as v3.23",
                    own.name
                )],
                ..Default::default()
            });
            return Ok(out);
        }
        let release_of =
            |f: &db::Feed| closure::release(FeedKind::parse(&f.kind), &f.url, &f.options);
        let arch = architecture(kind, &own.options);
        let releases = match release_of(own) {
            Some(r) => vec![r],
            None => {
                let mut r = db::device_releases(&self.pool, self.tenant_id).await?;
                r.retain(|r| r.0 == style);
                r.into_iter().map(|r| r.1).take(MAX_RELEASES).collect()
            }
        };
        for release in releases {
            let mut note = PackageSetNote {
                release: release.clone(),
                ..Default::default()
            };
            let mut repos = vec![self.repo(own).await?];
            for f in feeds.iter().filter(|f| {
                f.enabled
                    && f.id != own.id
                    && FeedKind::parse(&f.kind) == kind
                    && architecture(kind, &f.options) == arch
                    && release_of(f).as_ref() == Some(&release)
            }) {
                match self.repo(f).await {
                    // Nothing comes from a repository nobody signs, unless the app does (it is
                    // in review then).
                    Ok(r) if r.signed() || !repos[0].signed() => repos.push(r),
                    Ok(_) => note
                        .problems
                        .push(short(&format!("{}: not signed, not used", f.name))),
                    Err(e) => note.problems.push(short(&format!("{}: {e:#}", f.name))),
                }
            }
            let (found, missing, too_many) = choose(style, name, version, &repos).await?;
            note.missing = missing.into_iter().take(50).collect();
            let bytes: u64 = found.iter().map(|c| c.member.size).sum();
            if too_many || bytes > MAX_BYTES {
                note.problems.push(if too_many {
                    format!("needs more than {MAX_MEMBERS} packages")
                } else {
                    format!("the packages it needs are {} MB", bytes >> 20)
                });
                out.notes.push(note);
                continue;
            }
            let mut set = PackageSet {
                release,
                architecture: arch.clone().filter(|_| style == Style::Apk),
                packages: vec![],
            };
            // A few at a time: a set can be a hundred small files, each waiting for its mirror.
            let repos = &repos;
            let kept: Vec<_> = futures_util::stream::iter(found)
                .map(|mut c| async move {
                    let r = self.keep_member(src, &repos[c.repo], &mut c).await;
                    (c, r)
                })
                .buffered(PARALLEL)
                .collect()
                .await;
            for (c, r) in kept {
                match r {
                    Ok(None) => set.packages.push(c.member),
                    // Left out; `block` also rejects the version.
                    Ok(Some((malware, block))) => {
                        let what = format!("{}: {malware}", c.member.name);
                        note.problems.push(short(&what));
                        if block {
                            out.reject.get_or_insert(what);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(package = %c.member.name, error = %format!("{e:#}"), "package of a set not kept");
                        note.problems
                            .push(short(&format!("{}: {e:#}", c.member.name)));
                    }
                }
            }
            note.problems.truncate(20);
            out.notes.push(note);
            out.sets.push(set);
        }
        Ok(out)
    }

    /// An Alpine package file against the signed index and the feed's keys. What makes an app a
    /// person's decision (no signature of its own, another name) leaves a member out.
    async fn check_alpine(
        &self,
        repo: &Repo,
        plan: &alpine::AlpinePlan,
        path: &std::path::Path,
    ) -> anyhow::Result<()> {
        let o = alpine::options(&repo.client.cfg.options).map_err(|e| anyhow::anyhow!(e))?;
        let ks = match o.signed_by.is_empty() {
            true => vec![],
            false => alpine::keys(&o.signed_by).map_err(|e| anyhow::anyhow!(e))?,
        };
        let (plan, path) = (plan.clone(), path.to_path_buf());
        let checked =
            tokio::task::spawn_blocking(move || alpine::verify_package(&path, &plan, &ks))
                .await??;
        // A repository marked trusted signs nothing; the app is in review for it already.
        let mut notes = checked.review.into_iter();
        if let Some(why) = notes.find(|n| repo.signed() || n != alpine::PACKAGE_UNSIGNED) {
            anyhow::bail!(why);
        }
        Ok(())
    }

    /// The SHA-256 of an Alpine package: of the copy kept already, or of one downloaded now.
    async fn alpine_file(
        &self,
        repo: &Repo,
        plan: &alpine::AlpinePlan,
        url: &str,
    ) -> anyhow::Result<(String, u64)> {
        let name = url.rsplit('/').next().unwrap_or_default();
        for b in mdm_db::apps::blobs_named(&self.pool, self.tenant_id, name).await? {
            let Some(path) = self.store.path(&b.sha256) else {
                continue;
            };
            // Only a file that passes the same checks is the one the index means.
            if self.store.exists(&b.sha256).await
                && self.check_alpine(repo, plan, &path).await.is_ok()
            {
                return Ok((b.sha256, b.size as u64));
            }
        }
        let f = self.download_checked(&repo.client, url, None).await?;
        self.check_alpine(repo, plan, f.path()).await?;
        let kept = self
            .store
            .adopt(&f.keep(), self.max_bytes)
            .await
            .map_err(|e| anyhow::anyhow!("content store: {e}"))?;
        Ok((kept.sha256, kept.size))
    }

    /// Download, check, scan and store one member. `Some`: what the malware scan found, and
    /// whether that blocks.
    async fn keep_member(
        &self,
        src: &db::Source,
        repo: &Repo,
        c: &mut Chosen,
    ) -> anyhow::Result<Option<(String, bool)>> {
        let client = &repo.client;
        if let Some(plan) = &c.alpine {
            (c.member.sha256, c.member.size) = self.alpine_file(repo, plan, &c.url).await?;
        }
        let sha = &c.member.sha256;
        let known = self.store.exists(sha).await
            && mdm_db::apps::blob(&self.pool, self.tenant_id, sha)
                .await?
                .is_some();
        if !known && c.alpine.is_none() {
            let checksum = mdm_feeds::Checksum {
                algorithm: "sha256".into(),
                hex: sha.clone(),
            };
            let f = self
                .download_checked(client, &c.url, Some(&checksum))
                .await?;
            if let Some(e) = client.check_rpm_package(f.path()).await? {
                anyhow::bail!(e);
            }
            self.store
                .adopt(&f.keep(), self.max_bytes)
                .await
                .map_err(|e| anyhow::anyhow!("content store: {e}"))?;
        }
        // The distribution's own packages by the hundred: ClamAV here, never VirusTotal's quota.
        let cfg = self.scan_config().await?;
        let mode = src.scan_mode.as_deref().unwrap_or(&cfg.mode);
        if let (true, Some(clamd)) = (mode != "off", &cfg.clamd) {
            let path = self.store.path(sha).context("stored file not found")?;
            let r = clamd.scan_file(&path).await;
            if r.verdict == mdm_feeds::scan::Verdict::Detected {
                if !known {
                    self.store.remove(sha).await?;
                }
                let names = r.names.join(", ");
                return Ok(Some((format!("malware: clamav: {names}"), mode == "block")));
            }
        }
        if !known {
            let mut conn = self.pool.acquire().await?;
            mdm_db::apps::register_blob(
                &mut conn,
                self.tenant_id,
                sha,
                c.member.size as i64,
                "application/octet-stream",
                c.url.rsplit('/').next(),
                ACTOR,
            )
            .await?;
        }
        Ok(None)
    }

    /// Versions an admin asked to work the set out for again (`POST …/versions/{v}/packages`):
    /// approved before MyDM kept one, or with packages that have fixes since.
    pub async fn rework_package_sets(&self) -> anyhow::Result<usize> {
        let mut n = 0;
        for v in db::packages_requested(&self.pool, self.tenant_id).await? {
            let Some(src) = db::source(&self.pool, self.tenant_id, v.source_id).await? else {
                continue;
            };
            let name = v
                .resolved
                .as_ref()
                .and_then(|r| r["id"].as_str())
                .unwrap_or(&src.package_id);
            // A version that may be approved already never loses what it has: when the feeds can't
            // be read or a scan finds something, the sets stay and the problem is shown.
            let (sets, notes, reject) = match self.package_sets(&src, name, &v.version).await {
                Ok(Sets {
                    sets,
                    notes,
                    reject: None,
                }) => (json!(sets), json!(notes), None),
                failed => {
                    let why = match failed {
                        Ok(s) => s.reject.unwrap_or_default(),
                        Err(e) => short(&format!("{e:#}")),
                    };
                    let had = |v: Option<&Value>| v.filter(|v| v.is_array()).cloned();
                    let sets = had(v.setting.as_ref().map(|s| &s["mdm"]["package_sets"]));
                    let notes = had(v.resolved.as_ref().map(|r| &r["package_sets"]));
                    let mut notes: Vec<PackageSetNote> =
                        serde_json::from_value(notes.unwrap_or(json!([]))).unwrap_or_default();
                    if notes.is_empty() {
                        notes.push(PackageSetNote::default());
                    }
                    for n in &mut notes {
                        n.problems = vec![why.clone()];
                    }
                    (sets.unwrap_or(json!([])), json!(notes), Some(why))
                }
            };
            let mut tx = self.pool.begin().await?;
            db::set_package_sets(
                &mut tx,
                self.tenant_id,
                v.source_id,
                &v.version,
                &sets,
                &notes,
            )
            .await?;
            mdm_db::audit::append(
                &mut tx,
                self.tenant_id,
                ACTOR,
                "app_update.packages",
                &format!("app_source:{}", v.source_id),
                json!({"version": v.version, "problem": reject,
                       "sets": sets.as_array().into_iter().flatten().map(|p| json!({
                           "release": p["release"],
                           "packages": p["packages"].as_array().map_or(0, Vec::len)})).collect::<Vec<_>>()}),
            )
            .await?;
            tx.commit().await?;
            n += 1;
        }
        Ok(n)
    }
}

fn short(s: &str) -> String {
    s.chars().take(300).collect()
}

/// Indexes are large: worked through off the async threads.
async fn choose(
    style: Style,
    name: &str,
    version: &str,
    repos: &[Repo],
) -> anyhow::Result<(Vec<Chosen>, Vec<String>, bool)> {
    let held: Vec<(String, Index)> = repos
        .iter()
        .map(|r| {
            let i = match &r.index {
                Index::Apt(i) => Index::Apt(i.clone()),
                Index::Rpm(i) => Index::Rpm(i.clone()),
                Index::Alpine(i) => Index::Alpine(i.clone()),
            };
            // Alpine's files are beside the index, in a folder per architecture.
            let base = match &i {
                Index::Alpine(i) => i.dir.clone(),
                _ => r.client.cfg.url.clone(),
            };
            (base, i)
        })
        .collect();
    let (name, version) = (name.to_string(), version.to_string());
    Ok(tokio::task::spawn_blocking(move || {
        let all = held.iter().enumerate().flat_map(|(n, (_, i))| {
            let it: Box<dyn Iterator<Item = closure::Package<'_>>> = match i {
                Index::Apt(i) => Box::new(closure::from_apt(n, i)),
                Index::Rpm(i) => Box::new(closure::from_rpm(n, i)),
                Index::Alpine(i) => Box::new(closure::from_alpine(n, i)),
            };
            it
        });
        let c = closure::closure(style, &name, &version, all);
        let chosen =
            c.packages
                .into_iter()
                .map(|f| Chosen {
                    repo: f.repo,
                    url: closure::file_url(&held[f.repo].0, f.file),
                    alpine: match &held[f.repo].1 {
                        Index::Alpine(i) => i.packages.iter().find(|p| p.file == f.file).map(|p| {
                            alpine::AlpinePlan {
                                name: p.name.clone(),
                                version: p.version.clone(),
                                identity: p.identity.clone(),
                            }
                        }),
                        _ => None,
                    },
                    member: Member {
                        name: f.name.into(),
                        version: f.version.into(),
                        needed_by: f.needed_by,
                        only_with: f.only_with,
                        sha256: f.sha256.into(),
                        size: f.size,
                    },
                })
                .collect();
        (chosen, c.missing, c.too_many)
    })
    .await?)
}
