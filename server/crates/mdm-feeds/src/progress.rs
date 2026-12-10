// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Download progress of a feed refresh (docs/design/app-lifecycle-and-internal-app-store.md,
//! "Feed refresh"): staging runs an index or catalog read inside [`scope`] and reads the counter
//! while it runs, so the console can show how far a refresh got. Every body a feed client reads
//! into memory counts its bytes here; outside a scope nothing is counted.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Bytes read so far, and the sum of the sizes the responses announced (`Content-Length`).
#[derive(Debug, Default)]
pub struct Progress {
    pub bytes: AtomicU64,
    pub expected: AtomicU64,
    /// Responses (files or pages) started.
    pub files: AtomicU64,
}

impl Progress {
    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.bytes.load(Ordering::Relaxed),
            self.expected.load(Ordering::Relaxed),
            self.files.load(Ordering::Relaxed),
        )
    }
}

tokio::task_local! {
    static CURRENT: Arc<Progress>;
}

/// Run `f`, counting what the feed clients it calls download into `p`.
pub async fn scope<F: Future>(p: Arc<Progress>, f: F) -> F::Output {
    CURRENT.scope(p, f).await
}

/// A response started; `len` is its announced size.
pub(crate) fn started(len: Option<u64>) {
    let _ = CURRENT.try_with(|p| {
        p.files.fetch_add(1, Ordering::Relaxed);
        if let Some(l) = len {
            p.expected.fetch_add(l, Ordering::Relaxed);
        }
    });
}

/// `n` more bytes read.
pub(crate) fn read(n: usize) {
    let _ = CURRENT.try_with(|p| p.bytes.fetch_add(n as u64, Ordering::Relaxed));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn counts_only_inside_a_scope() {
        read(5);
        let p = Arc::new(Progress::default());
        scope(p.clone(), async {
            started(Some(10));
            read(4);
            read(6);
        })
        .await;
        read(7);
        assert_eq!(p.snapshot(), (10, 10, 1));
    }
}
