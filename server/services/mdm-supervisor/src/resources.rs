// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the container has to work with, for the sizing page in the web admin and the sizing step
//! of first-run setup (PLAN.md, "Server sizing and feature recommendations"). Served at
//! `GET /system/v1/resources` on the console port, also before the admin API runs.
//!
//! - Memory: the container's cgroup limit (v2 `memory.max`, v1 `memory.limit_in_bytes`) and use,
//!   the host's total, and the resident memory of each service the supervisor runs.
//! - Disk: size and free space of the volume holding the content store (`MDM_CONTENT_DIR`), and
//!   its write speed, measured once shortly after start with a 32 MiB write and `fsync`.
//! - Network: the fastest link speed the kernel reports for a non-loopback interface (often
//!   unknown inside a container: virtual interfaces report none or a made-up figure, so the
//!   console lets the admin override it).
//!
//! Only coarse figures leave here (MB, GB, Mbit/s): no paths, interface names, process IDs or
//! command lines. The document is versioned like `/system/v1/status` (`v` 1, fields only added).

use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{Disks, ProcessesToUpdate, System};
use tokio::sync::Mutex;

const MB: u64 = 1024 * 1024;
const TEST_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Resources {
    pub v: u32,
    pub measured_at: u64,
    pub memory: Memory,
    pub services: Vec<ServiceMemory>,
    pub disk: Option<Disk>,
    pub network: Network,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Memory {
    /// The container's memory limit; `None` when there is none (then the host's memory is the limit).
    pub limit_mb: Option<u64>,
    /// What the container uses now (cgroup), when known.
    pub used_mb: Option<u64>,
    pub host_total_mb: u64,
    pub host_available_mb: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ServiceMemory {
    pub name: String,
    pub running: bool,
    /// Resident memory; 0 when the service isn't running.
    pub rss_mb: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Disk {
    /// Which volume: `content` (the content store, where downloads and installers go).
    pub volume: &'static str,
    pub total_gb: f64,
    pub free_gb: f64,
    /// Sequential write speed with `fsync`, MB/s; `None` until measured or when it failed.
    pub write_mbps: Option<f64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Network {
    /// Fastest link speed of a non-loopback interface, Mbit/s; `None` when the kernel reports none.
    pub link_mbps: Option<u64>,
}

#[derive(Clone)]
pub struct Probe {
    services: Arc<Vec<&'static str>>,
    content_dir: PathBuf,
    write_mbps: Arc<Mutex<Option<f64>>>,
    cache: Arc<Mutex<Option<(Instant, Resources)>>>,
}

impl Probe {
    pub fn new(services: &[&'static str]) -> Self {
        let content_dir = std::env::var("MDM_CONTENT_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./content"));
        Probe {
            services: Arc::new(services.to_vec()),
            content_dir,
            write_mbps: Arc::new(Mutex::new(None)),
            cache: Arc::new(Mutex::new(None)),
        }
    }

    /// Measure the content volume's write speed once, after the services had time to start.
    pub fn measure_disk_later(&self, after: Duration) {
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            let dir = me.content_dir.clone();
            let r = tokio::task::spawn_blocking(move || write_speed(&dir, TEST_BYTES)).await;
            match r {
                Ok(Ok(mbps)) => {
                    tracing::info!(write_mbps = mbps, "content volume write speed");
                    *me.write_mbps.lock().await = Some(mbps);
                }
                Ok(Err(e)) => tracing::warn!(error = %e, "could not measure the disk write speed"),
                Err(e) => tracing::warn!(error = %e, "disk speed test failed"),
            }
        });
    }

    /// The current figures, measured at most every 5 seconds.
    pub async fn get(&self) -> Resources {
        let mut cache = self.cache.lock().await;
        if let Some((at, r)) = cache.as_ref() {
            if at.elapsed() < Duration::from_secs(5) {
                return r.clone();
            }
        }
        let services = self.services.clone();
        let dir = self.content_dir.clone();
        let write = *self.write_mbps.lock().await;
        let r = tokio::task::spawn_blocking(move || measure(&services, &dir, write))
            .await
            .unwrap_or_else(|_| empty());
        *cache = Some((Instant::now(), r.clone()));
        r
    }
}

fn empty() -> Resources {
    Resources {
        v: 1,
        measured_at: now(),
        memory: Memory {
            limit_mb: None,
            used_mb: None,
            host_total_mb: 0,
            host_available_mb: 0,
        },
        services: vec![],
        disk: None,
        network: Network { link_mbps: None },
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn measure(services: &[&'static str], content: &Path, write_mbps: Option<f64>) -> Resources {
    let mut sys = System::new();
    sys.refresh_memory();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let mut per: Vec<ServiceMemory> = services
        .iter()
        .map(|n| ServiceMemory {
            name: n.to_string(),
            running: false,
            rss_mb: 0,
        })
        .collect();
    for p in sys.processes().values() {
        let name = p.name().to_string_lossy();
        if let Some(s) = per.iter_mut().find(|s| process_matches(&name, &s.name)) {
            s.running = true;
            s.rss_mb += p.memory() / MB;
        }
    }
    let (limit, used) = cgroup_memory();
    Resources {
        v: 1,
        measured_at: now(),
        memory: Memory {
            limit_mb: limit.map(|b| b / MB),
            used_mb: used.map(|b| b / MB),
            host_total_mb: sys.total_memory() / MB,
            host_available_mb: sys.available_memory() / MB,
        },
        services: per,
        disk: disk_of(content).map(|(total, free)| Disk {
            volume: "content",
            total_gb: round1(total as f64 / (1024.0 * MB as f64)),
            free_gb: round1(free as f64 / (1024.0 * MB as f64)),
            write_mbps,
        }),
        network: Network {
            link_mbps: link_speed(),
        },
    }
}

/// A process belongs to a service when its name is the service's binary (`mdm-api`,
/// `mdm-api.exe`); Linux cuts names to 15 characters.
fn process_matches(process: &str, service: &str) -> bool {
    let p = process.strip_suffix(".exe").unwrap_or(process);
    p == service || (p.len() == 15 && service.starts_with(p))
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// Parse a cgroup memory file: a byte count, or `max` / a huge v1 value meaning "no limit".
pub fn parse_limit(text: &str) -> Option<u64> {
    let t = text.trim();
    if t == "max" {
        return None;
    }
    let n: u64 = t.parse().ok()?;
    // cgroup v1 reports "no limit" as a number close to i64::MAX rounded to the page size.
    if n >= (1u64 << 62) {
        return None;
    }
    Some(n)
}

fn cgroup_memory() -> (Option<u64>, Option<u64>) {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    if let Some(max) = read("/sys/fs/cgroup/memory.max") {
        let used = read("/sys/fs/cgroup/memory.current").and_then(|t| t.trim().parse().ok());
        return (parse_limit(&max), used);
    }
    if let Some(max) = read("/sys/fs/cgroup/memory/memory.limit_in_bytes") {
        let used =
            read("/sys/fs/cgroup/memory/memory.usage_in_bytes").and_then(|t| t.trim().parse().ok());
        return (parse_limit(&max), used);
    }
    (None, None)
}

/// Total and available bytes of the disk holding `path`: the mount point with the longest prefix.
fn disk_of(path: &Path) -> Option<(u64, u64)> {
    let full = std::fs::canonicalize(path)
        .or_else(|_| std::env::current_dir())
        .ok()?;
    let full = plain_path(full);
    let disks = Disks::new_with_refreshed_list();
    disks
        .list()
        .iter()
        .filter(|d| full.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map(|d| (d.total_space(), d.available_space()))
}

/// Windows `canonicalize` returns a verbatim path (`\\?\C:\...`) that no mount point is a prefix of.
fn plain_path(p: PathBuf) -> PathBuf {
    match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => p,
    }
}

/// Fastest link speed of a non-loopback interface (Linux `/sys/class/net/*/speed`).
fn link_speed() -> Option<u64> {
    let dir = std::fs::read_dir("/sys/class/net").ok()?;
    dir.filter_map(|e| e.ok())
        .filter(|e| e.file_name() != "lo")
        .filter_map(|e| std::fs::read_to_string(e.path().join("speed")).ok())
        .filter_map(|t| parse_speed(&t))
        .max()
}

/// A link speed in Mbit/s; the kernel writes -1 (or fails the read) when it doesn't know.
pub fn parse_speed(text: &str) -> Option<u64> {
    let n: i64 = text.trim().parse().ok()?;
    (n > 0 && n < 1_000_000).then_some(n as u64)
}

/// Write `bytes` to a temporary file in `dir`, `fsync` it, delete it; MB/s.
pub fn write_speed(dir: &Path, bytes: usize) -> std::io::Result<f64> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!(".mdm-disk-test-{}", std::process::id()));
    let chunk = vec![0x5au8; MB as usize];
    let started = Instant::now();
    let result = (|| {
        let mut f = std::fs::File::create(&path)?;
        let mut left = bytes;
        while left > 0 {
            let n = left.min(chunk.len());
            f.write_all(&chunk[..n])?;
            left -= n;
        }
        f.sync_all()
    })();
    let secs = started.elapsed().as_secs_f64().max(0.001);
    let _ = std::fs::remove_file(&path);
    result?;
    Ok(round1(bytes as f64 / MB as f64 / secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_limits() {
        assert_eq!(parse_limit("max\n"), None);
        assert_eq!(parse_limit("4294967296\n"), Some(4294967296));
        assert_eq!(parse_limit("9223372036854771712"), None);
        assert_eq!(parse_limit("junk"), None);
    }

    #[test]
    fn verbatim_paths_lose_their_prefix() {
        assert_eq!(
            plain_path(PathBuf::from(r"\\?\C:\data\content")),
            PathBuf::from(r"C:\data\content")
        );
        assert_eq!(
            plain_path(PathBuf::from("/var/lib/mdm/content")),
            PathBuf::from("/var/lib/mdm/content")
        );
    }

    #[test]
    fn finds_the_disk_of_an_existing_directory() {
        let dir = std::env::temp_dir().join(format!("mdm-sizing-disk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (total, free) = disk_of(&dir).expect("disk of the temp directory");
        assert!(total > 0 && free <= total);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn link_speeds() {
        assert_eq!(parse_speed("1000\n"), Some(1000));
        assert_eq!(parse_speed("-1"), None);
        assert_eq!(parse_speed(""), None);
    }

    #[test]
    fn process_names() {
        assert!(process_matches("mdm-api", "mdm-api"));
        assert!(process_matches("mdm-api.exe", "mdm-api"));
        assert!(process_matches("mdm-supervisor", "mdm-supervisor"));
        assert!(!process_matches("mdm-api-old", "mdm-api"));
        assert!(!process_matches("mdm-device", "mdm-api"));
    }

    #[test]
    fn measures_a_write_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("mdm-sizing-{}", std::process::id()));
        let mbps = write_speed(&dir, 2 * MB as usize).unwrap();
        assert!(mbps > 0.0);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reports_this_process_and_memory() {
        let p = Probe::new(&["mdm-no-such-service"]);
        let r = p.get().await;
        assert_eq!(r.v, 1);
        assert!(r.memory.host_total_mb > 0);
        assert_eq!(r.services.len(), 1);
        assert!(!r.services[0].running);
        assert_eq!(r.services[0].rss_mb, 0);
    }
}
