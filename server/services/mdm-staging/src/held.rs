// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Package indexes held in memory between rounds, so tracked apps and searches don't download a
//! repository's index again while it is unchanged. A distribution's index takes tens of megabytes
//! once read, and a server has dozens of feeds, so only the indexes of feeds with tracked apps stay
//! ([`Held::sweep`]). Any other is let go some minutes after its last use, down to what tells
//! whether the repository changed ([`Index::stub`]), and read again when something asks for it.

use mdm_feeds::{alpine, apt, fdroid, freebsd, helm, rpm};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Tenant and feed.
pub type Key = (Uuid, Uuid);

/// How long an index nobody tracks an app of stays after its last use: a search or an app's
/// packages asks for the same one several times in a row.
pub const IDLE: Duration = Duration::from_secs(10 * 60);

/// An index as the feed clients read it.
pub trait Index: Sized {
    /// The same index without its packages: the hash and signature state that show whether the
    /// repository changed, and the date an older index is refused by. Never read as fresh. It is
    /// compared only after the repository's signed file (apt `Release`, rpm `repomd.xml`, F-Droid
    /// `entry.jar`) was fetched and its signature checked, and it holds no packages, so nothing is
    /// ever trusted because of it.
    fn stub(&self) -> Option<Self>;
    fn hash(&self) -> &str;
    fn forget_hash(self) -> Self;
    fn is_empty(&self) -> bool;
}

macro_rules! index {
    ($kind:ident, $list:ident $(, $field:ident)*) => {
        impl Index for $kind::Index {
            fn stub(&self) -> Option<Self> {
                Some($kind::Index {
                    release_sha256: self.release_sha256.clone(),
                    date: self.date,
                    $($field: self.$field,)*
                    ..Default::default()
                })
            }
            fn hash(&self) -> &str {
                &self.release_sha256
            }
            fn forget_hash(mut self) -> Self {
                self.release_sha256.clear();
                self
            }
            fn is_empty(&self) -> bool {
                self.$list.is_empty()
            }
        }
    };
}
index!(apt, packages, signed);
index!(rpm, packages, signed, package_signatures);
index!(fdroid, apps);

/// Kinds that leave no stub. Alpine and FreeBSD sign the index file itself, so it is downloaded
/// for every check anyway; read as new, its signature is checked against the feed's keys each time.
/// Charts are never refreshed for the package browser.
macro_rules! no_stub {
    ($kind:ident) => {
        impl Index for $kind::Index {
            fn stub(&self) -> Option<Self> {
                None
            }
            fn hash(&self) -> &str {
                ""
            }
            fn forget_hash(self) -> Self {
                self
            }
            fn is_empty(&self) -> bool {
                false
            }
        }
    };
}
no_stub!(alpine);
no_stub!(freebsd);
no_stub!(helm);

struct Entry<I> {
    index: Option<Arc<I>>,
    stub: Option<I>,
    used: Instant,
}

/// The indexes of one kind of feed.
pub struct Held<I>(Mutex<HashMap<Key, Entry<I>>>);

impl<I> Default for Held<I> {
    fn default() -> Self {
        Held(Mutex::new(HashMap::new()))
    }
}

impl<I: Index> Held<I> {
    fn map(&self) -> MutexGuard<'_, HashMap<Key, Entry<I>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What a client starts from. The index itself while it is held. Else its stub: with its hash
    /// only where `stored`, the hash of the package list in the database, is the same, so an
    /// unchanged repository isn't downloaded for a refresh and comes back without packages; without
    /// the hash for anyone who needs the packages.
    pub fn get(&self, key: Key, stored: Option<&str>) -> Option<Arc<I>> {
        let mut m = self.map();
        let e = m.get_mut(&key)?;
        if let Some(i) = &e.index {
            // A refresh is no use: it comes by itself.
            if stored.is_none() {
                e.used = Instant::now();
            }
            return Some(i.clone());
        }
        let stub = e.stub.as_ref()?.stub()?;
        Some(Arc::new(if stored == Some(stub.hash()) {
            stub
        } else {
            stub.forget_hash()
        }))
    }

    /// Hold what a client read; only its stub unless `whole`.
    pub fn put(&self, key: Key, index: Arc<I>, whole: bool) {
        let mut m = self.map();
        let stub = index.stub();
        // A stub that came back unchanged has nothing new to hold.
        if stub.is_some() && index.is_empty() {
            return;
        }
        m.insert(
            key,
            Entry {
                index: whole.then_some(index),
                stub,
                used: Instant::now(),
            },
        );
    }

    pub fn clear(&self) {
        self.map().clear();
    }

    /// Let go of the indexes that are not `wanted` and were last used [`IDLE`] before `now`, down
    /// to their stubs. Returns how many.
    pub fn sweep(&self, now: Instant, wanted: impl Fn(&Key) -> bool) -> usize {
        let mut gone = 0;
        self.map().retain(|k, e| {
            let idle = now.saturating_duration_since(e.used) >= IDLE;
            if e.index.is_some() && idle && !wanted(k) {
                e.index = None;
                gone += 1;
            }
            e.index.is_some() || e.stub.is_some()
        });
        gone
    }
}

/// Give the memory of dropped indexes back to the system. The C library otherwise keeps it for
/// later, since small pieces still in use lie between the freed ones.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub fn give_back() {
    extern "C" {
        fn malloc_trim(pad: usize) -> i32;
    }
    // SAFETY: glibc's malloc_trim takes no pointer and may be called from any thread.
    unsafe {
        malloc_trim(0);
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn give_back() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(hash: &str, packages: usize) -> Arc<rpm::Index> {
        Arc::new(rpm::Index {
            release_sha256: hash.into(),
            date: chrono::DateTime::from_timestamp(1_800_000_000, 0),
            packages: vec![Default::default(); packages],
            fetched_at: chrono::Utc::now(),
            signed: true,
            package_signatures: true,
        })
    }

    #[test]
    fn only_tracked_or_recently_used_indexes_stay() {
        let h = Held::<rpm::Index>::default();
        let (tracked, other) = ((Uuid::nil(), Uuid::new_v4()), (Uuid::nil(), Uuid::new_v4()));
        h.put(tracked, index("a", 2), true);
        h.put(other, index("b", 2), true);
        let now = Instant::now();
        assert_eq!(h.sweep(now, |k| *k == tracked), 0, "just used");
        assert_eq!(h.sweep(now + 2 * IDLE, |k| *k == tracked), 1);
        assert_eq!(h.sweep(now + 2 * IDLE, |k| *k == tracked), 0, "once");
        assert_eq!(h.get(tracked, None).unwrap().packages.len(), 2);

        // What is left tells a refresh whether the repository changed, and nobody else.
        let stub = h.get(other, Some("b")).unwrap();
        assert_eq!(
            (stub.release_sha256.as_str(), stub.packages.len()),
            ("b", 0)
        );
        assert!(stub.signed && stub.package_signatures);
        assert_eq!(stub.fetched_at, chrono::DateTime::UNIX_EPOCH, "never fresh");
        for stored in [None, Some("older")] {
            let s = h.get(other, stored).unwrap();
            assert_eq!(s.release_sha256, "");
            assert!(s.date.is_some(), "an older index is still refused");
        }
        h.clear();
        assert!(h.get(tracked, None).is_none());
    }

    #[test]
    fn a_stub_is_never_held_as_an_index() {
        let h = Held::<rpm::Index>::default();
        let k = (Uuid::nil(), Uuid::nil());
        h.put(k, index("a", 3), false);
        assert_eq!(h.get(k, None).unwrap().packages.len(), 0);
        h.put(k, index("a", 0), true);
        assert_eq!(h.get(k, None).unwrap().release_sha256, "", "still the stub");
        h.put(k, index("c", 3), true);
        assert_eq!(h.get(k, None).unwrap().packages.len(), 3);
    }

    #[test]
    fn an_index_that_is_signed_itself_leaves_nothing_behind() {
        let h = Held::<alpine::Index>::default();
        let k = (Uuid::nil(), Uuid::nil());
        let read = alpine::Index {
            release_sha256: "a".into(),
            packages: vec![Default::default()],
            signed: true,
            ..Default::default()
        };
        h.put(k, Arc::new(read), true);
        assert_eq!(h.sweep(Instant::now() + 2 * IDLE, |_| false), 1);
        assert!(h.get(k, Some("a")).is_none(), "read and checked as new");
    }
}
