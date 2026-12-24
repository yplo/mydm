// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Storage budget, shared by the server and the agents (docs/design/storage-limits-and-logging-controls.md,
//! "Storage budget" and "What goes first").
//!
//! Pure logic over numbers the caller measures: how much the MDM may use on a volume, whether it is
//! time to prune, and which items go, in the design's order (category first, oldest first within
//! it). The caller deletes what the plan names and measures again; nothing here touches a disk.
//!
//! - **Budget:** the MDM's own data plus a share (default 80 %) of the volume's free space above a
//!   minimum that is never used (default 2 GB), or a fixed size. Recalculated by the caller
//!   (hourly by the design), so the budget follows the volume.
//! - **Watermarks:** pruning starts once usage reaches `start_percent` of the budget (default 90)
//!   and stops once it is at or below `stop_percent` (default 80), so it doesn't run constantly.
//! - **Low space:** below the minimum free space, non-essential collection pauses and admins are
//!   alerted ([`Plan::pause_collection`]).
//! - **Never pruned:** protected items (current state, policies in use, keys, unarchived audit
//!   records); audit segments only when the caller allows it and the segment is archived.
//!
//! [`project`] says when pruning will start if usage goes on as measured over the last days.
//!
//! [`RotatingLog`] is the log controls' size limit: a log file that rolls over to `.1`, `.2`, …
//! at a maximum size and keeps a fixed number of old files, so a log never grows without bound.

use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// 1 GiB.
pub const GIB: u64 = 1 << 30;

/// How large the budget is. Settings, so every field has a default that keeps the design's numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BudgetConfig {
    /// Share of the volume's usable free space the MDM may add to what it holds, 1–100.
    pub free_percent: u8,
    /// A fixed budget in bytes instead of the share (0 = use the share).
    pub fixed_bytes: u64,
    /// Free space never used, and the point below which collection pauses.
    pub min_free_bytes: u64,
    /// Pruning starts at this share of the budget…
    pub start_percent: u8,
    /// …and stops at this share.
    pub stop_percent: u8,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            free_percent: 80,
            fixed_bytes: 0,
            min_free_bytes: 2 * GIB,
            start_percent: 90,
            stop_percent: 80,
        }
    }
}

/// What the caller measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// Bytes the MDM's own data takes on the volume (every category, protected items included).
    pub own_bytes: u64,
    /// Free bytes on the volume now.
    pub free_bytes: u64,
}

/// The budget for one volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub limit_bytes: u64,
    /// Prune when usage reaches this.
    pub start_bytes: u64,
    /// Prune down to this.
    pub stop_bytes: u64,
}

impl BudgetConfig {
    /// Values out of range are brought back to something safe (never a budget that prunes
    /// everything because of a typo, never a stop mark above the start mark).
    fn sane(&self) -> (u64, u64, u64) {
        let pct = self.free_percent.clamp(1, 100) as u64;
        let start = self.start_percent.clamp(2, 100) as u64;
        let stop = (self.stop_percent as u64).clamp(1, start - 1);
        (pct, start, stop)
    }

    pub fn budget(&self, u: Usage) -> Budget {
        let (pct, start, stop) = self.sane();
        let limit = if self.fixed_bytes > 0 {
            self.fixed_bytes
        } else {
            let usable = u.free_bytes.saturating_sub(self.min_free_bytes);
            u.own_bytes.saturating_add(mul_pct(usable, pct))
        };
        Budget {
            limit_bytes: limit,
            start_bytes: mul_pct(limit, start),
            stop_bytes: mul_pct(limit, stop),
        }
    }
}

fn mul_pct(v: u64, pct: u64) -> u64 {
    ((v as u128 * pct as u128) / 100) as u64
}

/// What an item is, in the order the design prunes them (lowest first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Installed installers, unassigned app versions, old mirror files, replaced updates.
    Cache,
    DebugLog,
    /// Info and warning logs.
    InfoLog,
    /// USB, process, file and network activity.
    Monitoring,
    /// Inventory change history past its minimum retention.
    InventoryHistory,
    /// Local backups beyond the minimum kept.
    LocalBackup,
    /// Audit log segments: only archived ones, and only when allowed.
    AuditSegment,
}

/// One thing the caller could delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub category: Category,
    /// The caller's name for it (path, row range, hash).
    pub id: String,
    pub bytes: u64,
    /// When it was made or last needed (seconds since the epoch); older goes first.
    pub at: i64,
    /// Never pruned (in use, current state, keys, an unarchived audit segment).
    pub protected: bool,
    /// Audit segments: archived to the backup target with a signed checkpoint.
    pub archived: bool,
}

/// What to do now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Items to delete, in order.
    pub delete: Vec<String>,
    pub freed_bytes: u64,
    /// Usage still above the stop mark after every allowed item: admins should be told.
    pub still_over: bool,
    /// Free space is below the minimum: pause non-essential collection and alert.
    pub pause_collection: bool,
}

/// Whether to prune and what. `pruning` says whether a pruning run is already going (between the
/// marks it continues until the stop mark; otherwise it only starts at the start mark).
pub fn plan(
    cfg: &BudgetConfig,
    usage: Usage,
    items: &[Item],
    pruning: bool,
    allow_audit: bool,
) -> Plan {
    let b = cfg.budget(usage);
    let mut p = Plan {
        pause_collection: usage.free_bytes < cfg.min_free_bytes,
        ..Plan::default()
    };
    // Low free space prunes too, as far as the stop mark or until the minimum is free again.
    let short_by = cfg.min_free_bytes.saturating_sub(usage.free_bytes);
    let over = usage.own_bytes >= b.start_bytes || (pruning && usage.own_bytes > b.stop_bytes);
    if !over && short_by == 0 {
        return p;
    }
    let need = usage.own_bytes.saturating_sub(b.stop_bytes).max(short_by);
    let mut order: Vec<&Item> = items
        .iter()
        .filter(|i| !i.protected)
        .filter(|i| i.category != Category::AuditSegment || (allow_audit && i.archived))
        .collect();
    order.sort_by(|a, b| (a.category, a.at, &a.id).cmp(&(b.category, b.at, &b.id)));
    for i in order {
        if p.freed_bytes >= need {
            break;
        }
        p.delete.push(i.id.clone());
        p.freed_bytes = p.freed_bytes.saturating_add(i.bytes);
    }
    p.still_over = p.freed_bytes < need;
    p
}

/// What was measured on one day, for [`project`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DayUse {
    /// A day number; only differences count (days since the epoch, say).
    pub day: i64,
    pub own_bytes: u64,
    pub free_bytes: u64,
}

/// Days the measurements must span before anything is projected.
pub const PROJECT_MIN_DAYS: i64 = 7;
/// How far ahead [`project`] looks.
pub const PROJECT_MAX_DAYS: u32 = 365;

/// Which limit is reached first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Limit {
    /// The start mark of the budget: pruning starts.
    Budget,
    /// The minimum free space.
    FreeSpace,
}

/// When pruning starts if usage goes on as measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Projection {
    /// The measurements span too few days to say.
    Measuring,
    /// Pruning is due already.
    Reached,
    /// In this many days (at least 1).
    Expected { days: u32, limit: Limit },
    /// Not within [`PROJECT_MAX_DAYS`].
    NotSoon,
}

/// Growth of the MDM's data in bytes a day (least squares, so one large upload doesn't stand for
/// every day); negative when it shrinks. `None` while the days span less than
/// [`PROJECT_MIN_DAYS`].
pub fn growth_per_day(days: &[DayUse]) -> Option<f64> {
    slope(days, |d| d.own_bytes)
}

fn slope(days: &[DayUse], value: impl Fn(&DayUse) -> u64) -> Option<f64> {
    let first = days.iter().map(|d| d.day).min()?;
    let last = days.iter().map(|d| d.day).max()?;
    if last - first < PROJECT_MIN_DAYS {
        return None;
    }
    let n = days.len() as f64;
    let mean_x = days.iter().map(|d| (d.day - first) as f64).sum::<f64>() / n;
    let mean_y = days.iter().map(|d| value(d) as f64).sum::<f64>() / n;
    let (mut xy, mut xx) = (0.0, 0.0);
    for d in days {
        let x = (d.day - first) as f64 - mean_x;
        xy += x * (value(d) as f64 - mean_y);
        xx += x * x;
    }
    Some(xy / xx)
}

/// When pruning starts if the MDM's data and the volume's free space go on as on `days`, asking
/// the same budget as [`plan`] for each day ahead: a budget that follows the free space shrinks
/// as others fill the volume, so dividing what is left by the growth would be too late.
pub fn project(cfg: &BudgetConfig, now: Usage, days: &[DayUse]) -> Projection {
    let limit = |u: Usage| {
        if u.free_bytes < cfg.min_free_bytes {
            Some(Limit::FreeSpace)
        } else if u.own_bytes >= cfg.budget(u).start_bytes {
            Some(Limit::Budget)
        } else {
            None
        }
    };
    if limit(now).is_some() {
        return Projection::Reached;
    }
    let (Some(own), Some(free)) = (growth_per_day(days), slope(days, |d| d.free_bytes)) else {
        return Projection::Measuring;
    };
    let grow = own.max(0.0);
    // What the MDM adds is no longer free, also when something else made room meanwhile.
    let shrink = (-free).max(grow);
    for ahead in 1..=PROJECT_MAX_DAYS {
        let u = Usage {
            own_bytes: now
                .own_bytes
                .saturating_add((grow * ahead as f64).round() as u64),
            free_bytes: now
                .free_bytes
                .saturating_sub((shrink * ahead as f64).round() as u64),
        };
        if let Some(limit) = limit(u) {
            return Projection::Expected { days: ahead, limit };
        }
    }
    Projection::NotSoon
}

/// Default size limit of an agent or service log file.
pub const LOG_MAX_BYTES: u64 = 10 << 20;
/// Default number of rolled-over files kept beside it.
pub const LOG_KEEP: usize = 3;
/// Most rolled-over files the log controls allow (`mdm.agent_storage@1` `log_keep`).
pub const LOG_KEEP_MAX: usize = 20;

/// A log file with a size limit: once a write would take it past `max_bytes`, `name` becomes
/// `name.1` (`name.1` becomes `name.2` and so on, the oldest beyond `keep` is deleted) and a new
/// `name` is started. With `keep` 0 the file is emptied instead. Lines are never split: the check
/// is made before each write, and a single write larger than the limit still goes in whole.
pub struct RotatingLog {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    file: Option<File>,
    size: u64,
}

impl RotatingLog {
    pub fn open(path: &Path, max_bytes: u64, keep: usize) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            path: path.to_path_buf(),
            max_bytes: max_bytes.max(4096),
            keep,
            file: Some(file),
            size,
        })
    }

    /// New limits from the log controls (`mdm.agent_storage@1`). Rolled-over files beyond the new
    /// `keep` are deleted at once; a smaller `max_bytes` takes effect at the next write.
    pub fn set_limits(&mut self, max_bytes: u64, keep: usize) {
        let keep = keep.min(LOG_KEEP_MAX);
        for n in keep + 1..=LOG_KEEP_MAX.max(self.keep) {
            let _ = std::fs::remove_file(self.numbered(n));
        }
        self.max_bytes = max_bytes.max(4096);
        self.keep = keep;
    }

    fn numbered(&self, n: usize) -> PathBuf {
        let mut s = self.path.clone().into_os_string();
        s.push(format!(".{n}"));
        PathBuf::from(s)
    }

    fn roll(&mut self) -> io::Result<()> {
        // Closed first: Windows won't rename a file that is open.
        self.file = None;
        if self.keep == 0 {
            self.file = Some(File::create(&self.path)?);
        } else {
            let _ = std::fs::remove_file(self.numbered(self.keep));
            for n in (1..self.keep).rev() {
                let from = self.numbered(n);
                if from.exists() {
                    std::fs::rename(&from, self.numbered(n + 1))?;
                }
            }
            std::fs::rename(&self.path, self.numbered(1))?;
            self.file = Some(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)?,
            );
        }
        self.size = 0;
        Ok(())
    }
}

impl Write for RotatingLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.size > 0 && self.size + buf.len() as u64 > self.max_bytes {
            // On failure keep logging into the current file rather than losing lines.
            if self.roll().is_err() && self.file.is_none() {
                self.file = Some(
                    OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&self.path)?,
                );
            }
        }
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("log closed"))?;
        let n = f.write(buf)?;
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1 << 20;

    fn item(c: Category, id: &str, mb: u64, at: i64) -> Item {
        Item {
            category: c,
            id: id.into(),
            bytes: mb * MB,
            at,
            protected: false,
            archived: false,
        }
    }

    #[test]
    fn budget_is_own_data_plus_share_of_usable_free_space() {
        let c = BudgetConfig::default();
        // 10 GB free, 2 GB never used: 80 % of 8 GB on top of the 1 GB held.
        let b = c.budget(Usage {
            own_bytes: GIB,
            free_bytes: 10 * GIB,
        });
        assert_eq!(b.limit_bytes, GIB + 8 * GIB * 80 / 100);
        assert_eq!(b.start_bytes, b.limit_bytes * 90 / 100);
        assert_eq!(b.stop_bytes, b.limit_bytes * 80 / 100);
        // Below the minimum, nothing is added.
        let b = c.budget(Usage {
            own_bytes: GIB,
            free_bytes: GIB,
        });
        assert_eq!(b.limit_bytes, GIB);
        // A fixed size wins.
        let f = BudgetConfig {
            fixed_bytes: 5 * GIB,
            ..c
        };
        assert_eq!(
            f.budget(Usage {
                own_bytes: 0,
                free_bytes: 0
            })
            .limit_bytes,
            5 * GIB
        );
    }

    #[test]
    fn bad_values_stay_safe() {
        let c = BudgetConfig {
            free_percent: 0,
            start_percent: 0,
            stop_percent: 200,
            ..BudgetConfig::default()
        };
        let b = c.budget(Usage {
            own_bytes: 100 * MB,
            free_bytes: 10 * GIB,
        });
        assert!(b.limit_bytes > 100 * MB);
        assert!(b.stop_bytes < b.start_bytes);
    }

    #[test]
    fn prunes_between_the_marks_in_category_then_age_order() {
        let c = BudgetConfig {
            fixed_bytes: 1000 * MB,
            min_free_bytes: 0,
            ..BudgetConfig::default()
        };
        let items = vec![
            item(Category::InfoLog, "info-old", 50, 1),
            item(Category::Cache, "cache-new", 50, 9),
            item(Category::DebugLog, "debug", 50, 5),
            item(Category::Cache, "cache-old", 50, 2),
            Item {
                protected: true,
                ..item(Category::Cache, "in-use", 500, 0)
            },
        ];
        // 850 MB used: below the start mark (900), nothing.
        let u = |own| Usage {
            own_bytes: own * MB,
            free_bytes: 10 * GIB,
        };
        assert_eq!(plan(&c, u(850), &items, false, false), Plan::default());
        // 920 MB: down to 800, so 120 MB in order: old cache, new cache, then debug.
        let p = plan(&c, u(920), &items, false, false);
        assert_eq!(p.delete, ["cache-old", "cache-new", "debug"]);
        assert_eq!(p.freed_bytes, 150 * MB);
        assert!(!p.still_over && !p.pause_collection);
        // A run already going continues between the marks.
        let p = plan(&c, u(850), &items, true, false);
        assert_eq!(p.delete, ["cache-old"]);
        // Too much held: everything allowed goes and admins are told.
        let p = plan(&c, u(2000), &items, false, false);
        assert_eq!(p.delete.len(), 4);
        assert!(p.still_over);
    }

    #[test]
    fn audit_segments_only_when_archived_and_allowed() {
        let c = BudgetConfig {
            fixed_bytes: 100 * MB,
            min_free_bytes: 0,
            ..BudgetConfig::default()
        };
        let u = Usage {
            own_bytes: 200 * MB,
            free_bytes: GIB,
        };
        let items = vec![
            Item {
                archived: true,
                ..item(Category::AuditSegment, "seg-archived", 150, 1)
            },
            item(Category::AuditSegment, "seg-live", 150, 0),
        ];
        assert!(plan(&c, u, &items, false, false).delete.is_empty());
        assert_eq!(plan(&c, u, &items, false, true).delete, ["seg-archived"]);
    }

    #[test]
    fn log_rolls_over_and_keeps_a_fixed_number() {
        let dir = std::env::temp_dir().join(format!("mdm-rotlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.log");
        let mut log = RotatingLog::open(&path, 4096, 2).unwrap();
        let line = vec![b'x'; 1000];
        for _ in 0..20 {
            log.write_all(&line).unwrap();
        }
        drop(log);
        let size = |p: &Path| std::fs::metadata(p).map(|m| m.len()).ok();
        assert!(size(&path).unwrap() <= 4096);
        assert_eq!(size(&dir.join("agent.log.1")), Some(4000));
        assert_eq!(size(&dir.join("agent.log.2")), Some(4000));
        assert_eq!(size(&dir.join("agent.log.3")), None);
        // Reopened: the size already there counts.
        let mut log = RotatingLog::open(&path, 4096, 0).unwrap();
        for _ in 0..5 {
            log.write_all(&line).unwrap();
        }
        drop(log);
        assert!(size(&path).unwrap() <= 4096);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn new_limits_drop_extra_old_files() {
        let dir = std::env::temp_dir().join(format!("mdm-rotlog-limits-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.log");
        let mut log = RotatingLog::open(&path, 4096, 3).unwrap();
        for _ in 0..20 {
            log.write_all(&[b'x'; 1000]).unwrap();
        }
        assert!(dir.join("agent.log.3").exists());
        log.set_limits(8192, 1);
        assert!(dir.join("agent.log.1").exists());
        assert!(!dir.join("agent.log.2").exists() && !dir.join("agent.log.3").exists());
        for _ in 0..20 {
            log.write_all(&[b'y'; 1000]).unwrap();
        }
        assert!(!dir.join("agent.log.2").exists());
        assert!(std::fs::metadata(&path).unwrap().len() <= 8192);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn low_free_space_pauses_collection_and_frees_room() {
        let c = BudgetConfig::default();
        let items = vec![
            item(Category::Cache, "c", 600, 1),
            item(Category::Cache, "d", 600, 2),
        ];
        let p = plan(
            &c,
            Usage {
                own_bytes: 1200 * MB,
                free_bytes: GIB,
            },
            &items,
            false,
            false,
        );
        assert!(p.pause_collection);
        // 1 GB short of the 2 GB minimum: both caches go.
        assert_eq!(p.delete, ["c", "d"]);
    }

    /// `n` days of a store growing by `own` MB a day on a volume losing `lost` MB a day, and
    /// where that leaves it today.
    fn history(n: i64, own: u64, lost: u64) -> (Usage, Vec<DayUse>) {
        let days: Vec<DayUse> = (0..n)
            .map(|day| DayUse {
                day,
                own_bytes: (1000 + own * day as u64) * MB,
                free_bytes: 100 * GIB - lost * day as u64 * MB,
            })
            .collect();
        let last = days[days.len() - 1];
        let now = Usage {
            own_bytes: last.own_bytes,
            free_bytes: last.free_bytes,
        };
        (now, days)
    }

    #[test]
    fn projection_needs_a_week_and_some_growth() {
        let c = BudgetConfig::default();
        let (now, days) = history(7, 100, 100);
        assert_eq!(project(&c, now, &days), Projection::Measuring);
        assert_eq!(project(&c, now, &[]), Projection::Measuring);
        let (now, days) = history(8, 0, 0);
        assert_eq!(project(&c, now, &days), Projection::NotSoon);
        assert_eq!(growth_per_day(&days), Some(0.0));
    }

    #[test]
    fn projection_of_a_fixed_budget() {
        // 1000 MB + 100 MB a day for 10 days = 1900 MB now; the start mark is 90 % of 3000 MB.
        let c = BudgetConfig {
            fixed_bytes: 3000 * MB,
            ..Default::default()
        };
        let (now, days) = history(10, 100, 100);
        assert_eq!(
            project(&c, now, &days),
            Projection::Expected {
                days: 8,
                limit: Limit::Budget
            }
        );
        // Over already: no history needed.
        let full = Usage {
            own_bytes: 2900 * MB,
            ..now
        };
        assert_eq!(project(&c, full, &[]), Projection::Reached);
    }

    #[test]
    fn projection_sees_others_fill_the_volume() {
        // The MDM's own data stands still, something else takes 5 GB a day: 55 GB are left above
        // the minimum after 10 days of measuring.
        let c = BudgetConfig {
            fixed_bytes: 50 * GIB,
            ..Default::default()
        };
        let (now, days) = history(10, 0, 5 * 1024);
        assert_eq!(
            project(&c, now, &days),
            Projection::Expected {
                days: 11,
                limit: Limit::FreeSpace
            }
        );
        // With 50 GB of its own, a budget from the free space shrinks with it, so its mark comes
        // before the minimum: 90 % of (50 GB + 80 % of what is left above 2 GB) is under 50 GB.
        let own_bytes = 50 * GIB;
        let days: Vec<DayUse> = days.iter().map(|d| DayUse { own_bytes, ..*d }).collect();
        assert_eq!(
            project(&BudgetConfig::default(), Usage { own_bytes, ..now }, &days),
            Projection::Expected {
                days: 10,
                limit: Limit::Budget
            }
        );
    }
}
