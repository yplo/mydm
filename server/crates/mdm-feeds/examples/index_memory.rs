// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! How much memory the package indexes of the default feeds take: reads every preset with an index
//! once from the internet, as staging's first round does, and prints the process's memory after each
//! one, after all are dropped, and after the C library gave its free memory back.
//!
//!     cargo run --release -p mdm-feeds --example index_memory [hold|drop]
//!
//! `hold` (default) keeps every index, `drop` keeps none. Linux only (`/proc/self/status`).

use mdm_feeds::{presets, FeedClient, FeedConfig, FeedKind};

fn mb(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            l.strip_prefix(field)?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .map_or(0, |kb: u64| kb / 1024)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn trim() {
    extern "C" {
        fn malloc_trim(pad: usize) -> i32;
    }
    // SAFETY: glibc's own function, safe to call from any thread.
    unsafe { malloc_trim(0) };
}
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn trim() {}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let hold = std::env::args().nth(1).as_deref() != Some("drop");
    let now = chrono::Duration::zero();
    let mut held: Vec<FeedClient> = vec![];
    println!("start: {} MB", mb("VmRSS:"));
    for p in presets::all() {
        let kind = FeedKind::parse(&p.kind);
        if !kind.has_index() {
            continue;
        }
        let c = FeedClient::new(
            kind,
            FeedConfig {
                kind: Some(kind),
                url: p.url,
                options: p.options,
                ..FeedConfig::default()
            },
        );
        let read = match kind {
            FeedKind::Fdroid => c.fdroid_index(now).await.map(|_| 0),
            FeedKind::Rpm => c.rpm_index(now).await.map(|i| i.packages.len()),
            FeedKind::Alpine => c.alpine_index(now).await.map(|i| i.packages.len()),
            FeedKind::Freebsd => c.freebsd_index(now).await.map(|_| 0),
            _ => c.apt_index(now).await.map(|i| i.packages.len()),
        };
        match read {
            Ok(n) => println!("{:>5} MB  {:<28} {n} packages", mb("VmRSS:"), p.id),
            Err(e) => println!("{:>5} MB  {:<28} not read: {e}", mb("VmRSS:"), p.id),
        }
        if hold {
            held.push(c);
        }
    }
    println!("all read: {} MB, peak {} MB", mb("VmRSS:"), mb("VmHWM:"));
    drop(held);
    println!("dropped: {} MB", mb("VmRSS:"));
    trim();
    println!("trimmed: {} MB", mb("VmRSS:"));
}
