// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Substitute app icons (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec:
//! substitute icons"): sharp icons that come with MyDM for well-known apps whose own icon is small,
//! missing or on a solid background. The list and the drawing are `mdm_app_logos`; here an app's one
//! is found by the package it is tracked from, and put into the picture store.

use crate::AppState;
use anyhow::Context;
use mdm_db::{app_updates::Source, apps, package_jobs};
use mdm_feeds::FeedKind;
use mdm_pkgicon::raster;
use std::collections::HashMap;
use std::ops::Deref;
use std::path::Path;
use std::sync::Mutex;

pub use mdm_app_logos::{public_feed, Logo};

/// The icons that come with this server, and which of them are stored.
#[derive(Debug, Default)]
pub struct Set {
    icons: mdm_app_logos::Set,
    /// The stored picture of each icon that was needed since the start, by key.
    stored: Mutex<HashMap<String, String>>,
}

impl Deref for Set {
    type Target = mdm_app_logos::Set;

    fn deref(&self) -> &Self::Target {
        &self.icons
    }
}

impl Set {
    pub fn load(dir: &Path) -> anyhow::Result<Set> {
        Ok(Set {
            icons: mdm_app_logos::Set::load(dir)?,
            stored: Mutex::default(),
        })
    }

    /// The icon for an app from Google Play, by the identifier MyDM gives it (`play:<package>`). An
    /// uploaded APK that only has the same package name isn't one.
    pub fn for_play(&self, identifier: &str) -> Option<&Logo> {
        self.icons
            .for_play(identifier.strip_prefix(crate::play::PREFIX)?)
    }

    pub fn for_source(&self, s: &Source) -> Option<&Logo> {
        self.of(FeedKind::parse(&s.feed_kind), &s.feed_url, &s.package_id)
    }

    /// Put the icon into the picture store, as one read from a package, and return its SHA-256.
    /// `shown`: what the app shows now; when it is this icon already, nothing is written.
    pub async fn store(
        self: &std::sync::Arc<Self>,
        st: &AppState,
        logo: &Logo,
        shown: Option<&str>,
    ) -> anyhow::Result<String> {
        let known = self.stored.lock().unwrap().get(&logo.key).cloned();
        if let Some(sha) = known.filter(|s| shown == Some(s)) {
            return Ok(sha);
        }
        let store = st.content.clone().context("no content store")?;
        let (set, l) = (self.clone(), logo.clone());
        let sizes = tokio::task::spawn_blocking(move || set.draw(&l)).await??;
        let largest = sizes.first().context("no picture")?;
        let file = store
            .put_bytes(&largest.png, raster::MAX_BYTES as u64)
            .await?;
        let mut tx = st.pool.begin().await?;
        apps::register_blob(
            &mut tx,
            st.tenant_id,
            &file.sha256,
            file.size as i64,
            "image/png",
            None,
            "system",
        )
        .await?;
        for p in &sizes {
            package_jobs::keep_picture(
                &mut tx,
                st.tenant_id,
                &file.sha256,
                p.px as i32,
                "image/png",
                &p.png,
            )
            .await?;
        }
        tx.commit().await?;
        let mut stored = self.stored.lock().unwrap();
        stored.insert(logo.key.clone(), file.sha256.clone());
        Ok(file.sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only what MyDM added from Google Play, never an uploaded APK with the same package name.
    #[test]
    fn a_play_app_is_known_by_its_identifier() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../schema/app-logos");
        let set = Set::load(&dir).unwrap();
        let play = |id: &str| set.for_play(id).map(|l| l.key.as_str());
        assert_eq!(play("play:org.telegram.messenger"), Some("telegram"));
        assert_eq!(play("org.telegram.messenger"), None);
        assert_eq!(play("play:org.telegram.messenger.x"), None);
    }
}
