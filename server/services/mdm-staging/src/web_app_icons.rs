// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons of web apps, read from their sites (docs/contracts/v1.md §28.3): staging takes a queued
//! `web_app_icon_lookups` row, asks the site for its icons (`mdm_feeds::site_icons`: HTTPS and
//! public addresses only) and stores the files. `mdm-api` then decodes them and makes the icon set.

use crate::{Staging, ACTOR};
use mdm_db::web_apps as db;
use mdm_feeds::{site_icons, FeedError};
use std::time::Duration;

/// The longest a single site may take.
const SITE_TIMEOUT: Duration = Duration::from_secs(90);
/// How often a site that doesn't answer is tried.
const ATTEMPTS: i32 = 3;

/// Whether trying again later may help.
fn passing(e: &FeedError) -> bool {
    match e {
        FeedError::Http(_) | FeedError::RateLimited { .. } => true,
        FeedError::Status { status, .. } => *status >= 500,
        _ => false,
    }
}

/// The error as the console shows it: the feed client's words are about packages.
fn reason(e: &FeedError) -> String {
    match e {
        FeedError::NotFound(m) | FeedError::Refused(m) | FeedError::Parse(m) => m.clone(),
        FeedError::Status { status, url } => format!("{url} answered {status}"),
        FeedError::Http(e) => format!("request failed: {e}"),
        FeedError::RateLimited { url, .. } => format!("{url} is limiting requests"),
        e => e.to_string(),
    }
}

impl Staging {
    /// Works off the queued lookups. Returns how many sites had an icon. `lab` also allows plain
    /// http on 127.0.0.1 (tests only).
    pub async fn web_app_icon_round(&self, lab: bool) -> anyhow::Result<usize> {
        let settings = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
        if !settings.bool("web_apps.detect_icons") {
            return Ok(0);
        }
        let mut found = 0;
        while let Some(job) = db::claim_lookup(&self.pool, self.tenant_id).await? {
            let c = site_icons::client(self.current_egress().await?, lab);
            let (error, retry) = match tokio::time::timeout(
                SITE_TIMEOUT,
                site_icons::find(&c, &job.start_url),
            )
            .await
            {
                Ok(Ok(icons)) => {
                    self.store_icons(&job, icons).await?;
                    found += 1;
                    continue;
                }
                Ok(Err(e)) => (reason(&e), passing(&e)),
                Err(_) => ("the site took too long to answer".to_string(), true),
            };
            let retry = (retry && job.attempts < ATTEMPTS).then_some(10 * job.attempts);
            tracing::info!(web_app = %job.web_app_id, %error, again = retry.is_some(), "no icon found for web app");
            db::lookup_failed(&self.pool, self.tenant_id, job.request_id, &error, retry).await?;
        }
        Ok(found)
    }

    async fn store_icons(
        &self,
        job: &db::LookupJob,
        icons: Vec<site_icons::Found>,
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        let mut files = Vec::with_capacity(icons.len());
        for i in icons {
            let stored = self
                .store
                .put_bytes(&i.bytes, site_icons::MAX_ICON)
                .await
                .map_err(|e| anyhow::anyhow!("content store: {e}"))?;
            mdm_db::apps::register_blob(
                &mut tx,
                self.tenant_id,
                &stored.sha256,
                stored.size as i64,
                i.media_type,
                Some("web-app-icon-source"),
                ACTOR,
            )
            .await?;
            files.push(db::IconFile {
                url: i.url,
                sha256: stored.sha256,
            });
        }
        db::lookup_found(&mut tx, self.tenant_id, job.request_id, &files).await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_say_nothing_about_feeds() {
        let gone = FeedError::Status {
            status: 404,
            url: "https://example.com/".into(),
        };
        assert_eq!(reason(&gone), "https://example.com/ answered 404");
        assert_eq!(reason(&FeedError::NotFound("no icon".into())), "no icon");
    }
}
