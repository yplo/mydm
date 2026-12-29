// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Answers package searches (docs/design/app-lifecycle-and-internal-app-store.md, "Search speed
//! and progress"). Feeds whose list the server holds are searched there; only the others are
//! asked, side by side and each with a time limit, so a slow feed never holds up the rest. How
//! far each feed is goes into the search's row as it happens, with what was found so far.

use crate::{package_json, Staging, PAGE};
use anyhow::Context;
use chrono::{DateTime, Utc};
use futures_util::stream::{FuturesUnordered, StreamExt};
use mdm_db::{app_discovery, app_updates as db};
use mdm_feeds::releases::{Release, MAX_RELEASES};
use mdm_feeds::{matching, FeedKind, FeedPackage};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Feeds asked at the same time in one search, and searches answered at the same time.
const FEEDS_AT_ONCE: usize = 8;
const SEARCHES_AT_ONCE: usize = 4;
/// Best packages kept: of an installed app's search, and of a search in the package browser.
const KEEP_APP: usize = 20;
const KEEP_BROWSER: usize = 100;
/// How long a search waits for the next answer before it looks whether it is still wanted.
const LOOK_AGAIN: Duration = Duration::from_secs(2);
/// Packages read from the stored lists for one search, before they are ranked.
const STORED: i64 = 200;

/// How long a feed has for its release notes: staging may have to read its whole index first.
const RELEASES_LIMIT: Duration = Duration::from_secs(120);

static SEARCHES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(SEARCHES_AT_ONCE);

/// Where one feed is in a search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Waiting,
    Searching,
    Done,
    Failed,
    TimedOut,
}

#[derive(Debug, Clone, Serialize)]
struct Progress {
    feed_id: Uuid,
    feed_name: String,
    state: State,
    /// The server searched its own copy of the list; the feed wasn't asked.
    stored: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    found: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Without a leading publisher word: "Microsoft Visual Studio Code" is listed as "Visual Studio
/// Code".
fn without_publisher(query: &str, publisher: Option<&str>) -> Option<String> {
    let first = query.split_whitespace().next()?;
    let maker = publisher?.split_whitespace().next()?;
    let rest = query.trim_start()[first.len()..].trim();
    (maker.eq_ignore_ascii_case(first) && !rest.is_empty()).then(|| rest.to_string())
}

fn results(found: &[(u32, Value)], feeds: &[Progress], keep: usize) -> Value {
    let packages: Vec<&Value> = found.iter().take(keep).map(|(_, p)| p).collect();
    let errors: Vec<String> = feeds
        .iter()
        .filter_map(|f| Some(format!("{}: {}", f.feed_name, f.error.as_deref()?)))
        .collect();
    json!({"packages": packages, "feed_errors": errors, "feeds": feeds})
}

/// The feed's releases, in its order (newest first), with the dates the server knows; and the
/// versions the server saw that the feed says nothing about, each before the first older one.
fn with_seen<'a>(
    mut told: Vec<Release>,
    seen: impl Iterator<Item = (&'a str, Option<DateTime<Utc>>)>,
) -> Vec<Release> {
    for (version, published_at) in seen {
        if let Some(r) = told.iter_mut().find(|r| r.version == version) {
            r.published_at = r.published_at.or(published_at);
            continue;
        }
        let older = |r: &Release| mdm_feeds::version::compare(&r.version, version).is_lt();
        let at = told.iter().position(older).unwrap_or(told.len());
        told.insert(at, Release::new(version.into(), published_at, None, None));
    }
    told.truncate(MAX_RELEASES);
    told
}

impl Staging {
    /// Answer every waiting package search (PLAN.md, "Installed apps linked to feed packages").
    /// Several of these may run at once: each search is claimed by one of them.
    pub async fn run_lookups(&self) -> anyhow::Result<usize> {
        let mut done = 0;
        loop {
            let _turn = SEARCHES.acquire().await?;
            let Some(l) = app_discovery::claim_lookup(&self.pool, self.tenant_id).await? else {
                break;
            };
            let answer = if let Some(id) = l.source_id {
                self.releases(id).await.map(Some)
            } else if l.feed_id.is_some() {
                self.one_page(&l).await
            } else {
                self.every_feed(&l).await
            };
            let (results, error) = match answer {
                Ok(Some(r)) => (Some(r), None),
                // Nobody wants the answer any more.
                Ok(None) => continue,
                Err(e) => (
                    None,
                    Some(format!("{e:#}").chars().take(500).collect::<String>()),
                ),
            };
            app_discovery::finish_lookup(
                &self.pool,
                self.tenant_id,
                l.id,
                results.as_ref(),
                error.as_deref(),
            )
            .await?;
            done += 1;
        }
        if done > 0 {
            app_discovery::prune_lookups(&self.pool, self.tenant_id).await?;
        }
        Ok(done)
    }

    /// What each version of a tracked app changed: the feed's notes, and the versions the server
    /// saw there that they leave out.
    async fn releases(&self, source_id: Uuid) -> anyhow::Result<Value> {
        let src = db::any_source(&self.pool, self.tenant_id, source_id)
            .await?
            .context("the app is gone")?;
        let feed = db::feed(&self.pool, self.tenant_id, src.feed_id)
            .await?
            .context("feed is gone")?;
        let seen = db::upstream_versions(&self.pool, self.tenant_id, source_id).await?;
        let home = seen
            .iter()
            .filter_map(|v| v.resolved.as_ref()?.get("project_url")?.as_str())
            .find(|u| u.starts_with("https://"));
        let known: Vec<String> = seen.iter().map(|v| v.version.clone()).collect();
        let ask = async {
            let c = self.client(&feed).await?;
            Ok::<_, anyhow::Error>(c.releases(&src.package_id, home, &known).await?)
        };
        let told = tokio::time::timeout(RELEASES_LIMIT, ask)
            .await
            .map_err(|_| {
                anyhow::anyhow!("no answer within {} seconds", RELEASES_LIMIT.as_secs())
            })??;
        let releases = with_seen(
            told,
            seen.iter().map(|v| (v.version.as_str(), v.published_at)),
        );
        Ok(json!({"releases": releases, "project_url": home}))
    }

    async fn search_limit(&self) -> anyhow::Result<Duration> {
        let v = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
        Ok(Duration::from_secs(
            v.int("updates.search_timeout_secs").clamp(5, 120) as u64,
        ))
    }

    /// The package browser: one feed, one page, in the feed's own order.
    async fn one_page(&self, l: &app_discovery::Lookup) -> anyhow::Result<Option<Value>> {
        let feed = db::feed(&self.pool, self.tenant_id, l.feed_id.unwrap_or_default())
            .await?
            .context("feed is gone")?;
        let limit = self.search_limit().await?;
        let ask = async {
            let c = self.client(&feed).await?;
            let pkgs = c
                .search_page(&l.query, l.skip.max(0) as usize, PAGE)
                .await?;
            self.keep_apt_index(&feed, &c).await;
            Ok::<_, anyhow::Error>(pkgs)
        };
        let pkgs = tokio::time::timeout(limit, ask)
            .await
            .map_err(|_| anyhow::anyhow!("no answer within {} seconds", limit.as_secs()))??;
        Ok(Some(json!({
            "packages": pkgs.into_iter().map(|p| package_json(&feed, p, None)).collect::<Vec<_>>(),
            "feed_errors": [], "skip": l.skip, "page_size": PAGE,
        })))
    }

    /// What one feed that isn't stored finds.
    async fn ask_feed(
        &self,
        feed: &db::Feed,
        l: &app_discovery::Lookup,
    ) -> anyhow::Result<Vec<FeedPackage>> {
        let c = self.client(feed).await?;
        if feed.kind == "winget_github" {
            // No name search in the community repository: try the likely ids.
            let mut all = Vec::new();
            for id in matching::winget_candidates(&l.query, l.publisher.as_deref()) {
                all.extend(c.search(&id, 1).await?);
            }
            return Ok(all);
        }
        let mut all = c.search(&l.query, 25).await?;
        self.keep_apt_index(feed, &c).await;
        if let Some(rest) = without_publisher(&l.query, l.publisher.as_deref()) {
            for p in c.search(&rest, 25).await? {
                if !all.iter().any(|a| a.id.eq_ignore_ascii_case(&p.id)) {
                    all.push(p);
                }
            }
        }
        Ok(all)
    }

    /// The packages of the stored lists of `feeds`.
    async fn stored(
        &self,
        feeds: &[&db::Feed],
        l: &app_discovery::Lookup,
    ) -> anyhow::Result<Vec<(Uuid, FeedPackage)>> {
        let ids: Vec<Uuid> = feeds.iter().map(|f| f.id).collect();
        let mut out: Vec<(Uuid, FeedPackage)> = Vec::new();
        let queries = std::iter::once(l.query.clone())
            .chain(without_publisher(&l.query, l.publisher.as_deref()));
        for q in queries {
            let (_, rows) = mdm_db::feed_packages::search_feeds(
                &self.pool,
                self.tenant_id,
                Some(&ids),
                &q,
                None,
                0,
                STORED,
            )
            .await?;
            for p in rows {
                if out
                    .iter()
                    .any(|(f, o)| *f == p.feed_id && o.id.eq_ignore_ascii_case(&p.package_id))
                {
                    continue;
                }
                out.push((
                    p.feed_id,
                    FeedPackage {
                        name: p.name.unwrap_or_else(|| p.package_id.clone()),
                        id: p.package_id,
                        latest_version: Some(p.version),
                        publisher: p.publisher,
                        description: p.description,
                    },
                ));
            }
        }
        Ok(out)
    }

    /// Search every feed that fits, rank what they find and keep the best. `None` when the search
    /// was cancelled.
    async fn every_feed(&self, l: &app_discovery::Lookup) -> anyhow::Result<Option<Value>> {
        let limit = self.search_limit().await?;
        let held: HashSet<Uuid> = mdm_db::feed_packages::states(&self.pool, self.tenant_id)
            .await?
            .into_iter()
            .filter(|s| s.packages > 0)
            .map(|s| s.feed_id)
            .collect();
        let feeds: Vec<db::Feed> = db::feeds(&self.pool, self.tenant_id)
            .await?
            .into_iter()
            .filter(|f| f.enabled)
            // A Windows app is never an apt package: those feeds aren't asked.
            .filter(|f| {
                l.platform
                    .as_deref()
                    .is_none_or(|p| FeedKind::parse(&f.kind).platform() == p)
            })
            .filter(|f| !(l.live_only && held.contains(&f.id)))
            .collect();
        let mut state: Vec<Progress> = feeds
            .iter()
            .map(|f| Progress {
                feed_id: f.id,
                feed_name: f.name.clone(),
                state: State::Waiting,
                stored: held.contains(&f.id),
                found: None,
                ms: None,
                error: None,
            })
            .collect();
        let keep = if l.live_only { KEEP_BROWSER } else { KEEP_APP };
        let mut found: Vec<(u32, Value)> = Vec::new();
        // The browser shows whatever the feed finds; an installed app only what resembles it.
        let add = |found: &mut Vec<(u32, Value)>, feed: &db::Feed, pkgs: Vec<FeedPackage>| {
            for p in pkgs {
                let score = matching::score(&l.query, l.publisher.as_deref(), &p);
                if score > 0 || l.live_only {
                    found.push((score, package_json(feed, p, Some(score))));
                }
            }
            // Stable: packages that fit alike stay in the order they were found.
            found.sort_by_key(|(s, _)| std::cmp::Reverse(*s));
            found.truncate(KEEP_BROWSER);
        };

        let stored: Vec<&db::Feed> = feeds.iter().filter(|f| held.contains(&f.id)).collect();
        if !stored.is_empty() {
            let began = Instant::now();
            let mut rows = self.stored(&stored, l).await?;
            let ms = began.elapsed().as_millis() as u64;
            for (feed, st) in feeds.iter().zip(state.iter_mut()).filter(|(_, s)| s.stored) {
                let (own, rest): (Vec<_>, Vec<_>) =
                    rows.into_iter().partition(|(f, _)| *f == feed.id);
                rows = rest;
                st.state = State::Done;
                st.found = Some(own.len());
                st.ms = Some(ms);
                add(&mut found, feed, own.into_iter().map(|(_, p)| p).collect());
            }
        }

        let mut waiting: VecDeque<usize> = (0..feeds.len()).filter(|i| !state[*i].stored).collect();
        let mut asked = FuturesUnordered::new();
        loop {
            while asked.len() < FEEDS_AT_ONCE {
                let Some(i) = waiting.pop_front() else { break };
                state[i].state = State::Searching;
                let feed = &feeds[i];
                asked.push(async move {
                    let began = Instant::now();
                    let r = tokio::time::timeout(limit, self.ask_feed(feed, l)).await;
                    (i, began.elapsed().as_millis() as u64, r)
                });
            }
            if asked.is_empty() {
                break;
            }
            let so_far = results(&found, &state, keep);
            if !app_discovery::set_lookup_results(&self.pool, self.tenant_id, l.id, &so_far).await?
            {
                return Ok(None);
            }
            // Now and then without an answer too: to notice that the search was stopped.
            let (i, ms, r) = match tokio::time::timeout(LOOK_AGAIN, asked.next()).await {
                Ok(Some(answer)) => answer,
                Ok(None) => break,
                Err(_) => continue,
            };
            let st = &mut state[i];
            st.ms = Some(ms);
            match r {
                Ok(Ok(pkgs)) => {
                    st.state = State::Done;
                    st.found = Some(pkgs.len());
                    add(&mut found, &feeds[i], pkgs);
                }
                Ok(Err(e)) => {
                    st.state = State::Failed;
                    st.error = Some(format!("{e:#}").chars().take(200).collect());
                }
                Err(_) => {
                    st.state = State::TimedOut;
                    st.error = Some(format!("no answer within {} seconds", limit.as_secs()));
                }
            }
        }
        Ok(Some(results(&found, &state, keep)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leading_publisher_is_left_out_for_the_second_search() {
        let w = |q, p| without_publisher(q, p);
        assert_eq!(
            w(
                "Microsoft Visual Studio Code",
                Some("Microsoft Corporation")
            )
            .as_deref(),
            Some("Visual Studio Code")
        );
        assert_eq!(w("Firefox", Some("Firefox")), None);
        assert_eq!(w("WordCraft", Some("Learning Machines LLC")), None);
        assert_eq!(w("Test App", None), None);
    }

    #[test]
    fn a_feed_that_failed_is_named_and_the_others_still_count() {
        let feed = |name: &str, state, error: Option<&str>| Progress {
            feed_id: Uuid::nil(),
            feed_name: name.into(),
            state,
            stored: false,
            found: None,
            ms: None,
            error: error.map(str::to_string),
        };
        let feeds = [
            feed("fast", State::Done, None),
            feed("slow", State::TimedOut, Some("no answer within 20 seconds")),
        ];
        let v = results(
            &[(90, json!({"id": "a"})), (10, json!({"id": "b"}))],
            &feeds,
            1,
        );
        assert_eq!(v["packages"], json!([{"id": "a"}]));
        assert_eq!(
            v["feed_errors"],
            json!(["slow: no answer within 20 seconds"])
        );
        assert_eq!(v["feeds"][1]["state"], "timed_out");
        assert!(v["feeds"][0].get("error").is_none());
    }

    #[test]
    fn seen_versions_join_the_feeds_own_order() {
        let new = |v: &str| Release::new(v.into(), None, None, None);
        // Debian's own order: a release candidate (~rc2) goes before its release.
        let told = vec![new("3.0.20-1"), new("3.0.18-1"), new("3.0.18~rc2-1")];
        let order = |l: Vec<Release>| l.into_iter().map(|r| r.version).collect::<Vec<_>>();
        let at = "2026-12-01T00:00:00Z".parse().ok();
        let seen = [("3.0.20-1", at), ("3.0.19-1", None), ("2.0-1", None)];
        let all = with_seen(told, seen.into_iter());
        assert_eq!(all[0].published_at, at);
        let want = ["3.0.20-1", "3.0.19-1", "3.0.18-1", "3.0.18~rc2-1", "2.0-1"];
        assert_eq!(order(all), want);
    }
}
