// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! How busy this server is and how much memory is free, for work that can wait
//! (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: icon queue, sizes and
//! refresh"). In a container with a memory limit, free means free below that limit.

use serde::Serialize;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use sysinfo::System;

/// Measured at most this often. The processors' use is that since the measurement before.
const EVERY: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Load {
    /// Use of all processors together, 0 to 100; `None` until it was measured twice.
    pub cpu_percent: Option<u32>,
    /// Bytes that can be used without taking them from anything else.
    pub free_memory: u64,
}

struct Meter {
    sys: System,
    at: Option<Instant>,
    last: Load,
}

/// The load now. Blocking, for a few milliseconds.
pub fn measure() -> Load {
    static METER: OnceLock<Mutex<Meter>> = OnceLock::new();
    let mut m = METER
        .get_or_init(|| {
            Mutex::new(Meter {
                sys: System::new(),
                at: None,
                last: Load::default(),
            })
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if m.at.is_some_and(|t| t.elapsed() < EVERY) {
        return m.last;
    }
    let first = m.at.is_none();
    m.sys.refresh_memory();
    m.sys.refresh_cpu_usage();
    m.at = Some(Instant::now());
    let host = m.sys.available_memory();
    m.last = Load {
        cpu_percent: (!first).then(|| m.sys.global_cpu_usage().round() as u32),
        free_memory: below_limit().map_or(host, |c| c.min(host)),
    };
    m.last
}

/// What is left of this container's memory limit; `None` without one.
fn below_limit() -> Option<u64> {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let v2 = read("/sys/fs/cgroup/memory.max").map(|max| {
        (
            max,
            read("/sys/fs/cgroup/memory.current"),
            read("/sys/fs/cgroup/memory.stat"),
        )
    });
    let (max, used, stat) = v2.or_else(|| {
        let v1 = |f: &str| read(&format!("/sys/fs/cgroup/memory/{f}"));
        Some((
            v1("memory.limit_in_bytes")?,
            v1("memory.usage_in_bytes"),
            v1("memory.stat"),
        ))
    })?;
    left(&max, &used?, &stat.unwrap_or_default())
}

/// `max` less `used`. File contents the kernel keeps in memory count as used there, but it drops
/// them when memory is needed.
fn left(max: &str, used: &str, stat: &str) -> Option<u64> {
    // Version 1 writes "no limit" as a number close to the largest there is.
    let max: u64 = max.trim().parse().ok().filter(|n| *n < 1 << 62)?;
    let used: u64 = used.trim().parse().ok()?;
    let cached = |key: &str| {
        stat.lines()
            .find_map(|l| l.strip_prefix(key)?.trim().parse::<u64>().ok())
    };
    // `total_` in version 1 counts the containers below as well, as its usage does.
    let cached = cached("total_inactive_file ")
        .or_else(|| cached("inactive_file "))
        .unwrap_or(0);
    Some(max.saturating_sub(used.saturating_sub(cached)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_container_has_left() {
        let stat = "anon 100\nfile 500\ninactive_file 300\nactive_file 200\n";
        assert_eq!(left("1000\n", "700\n", stat), Some(600));
        assert_eq!(left("1000", "700", ""), Some(300));
        assert_eq!(left("1000", "2000", ""), Some(0));
        assert_eq!(left("max\n", "700\n", stat), None);
        assert_eq!(left("9223372036854771712", "700", stat), None);
        let v1 = "inactive_file 1\ntotal_inactive_file 300\n";
        assert_eq!(left("1000", "700", v1), Some(600));
    }

    #[test]
    fn this_machine_can_be_measured() {
        assert!(measure().free_memory > 0);
    }
}
