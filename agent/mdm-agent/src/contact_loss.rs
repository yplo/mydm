// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A long time without contact (`mdm.contact_loss@1`, contract §57; rules in
//! `mdm_core::contact_loss`). Windows, Linux and FreeBSD devices only show the notice: the tray
//! reads [`since`] from the status. The count is in `contact-loss.json`, moved on every ten minutes
//! and started again by each full round ([`contact`]).

use crate::kiosk_unlock::Mono;
use crate::state::write_private;
use crate::sys::Sys;
use chrono::{DateTime, Utc};
use mdm_core::contact_loss::{Clock, Count, Setting, SETTING};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static FILE_LOCK: Mutex<()> = Mutex::new(());

/// The file is written this often while nothing changes; a stop of the service loses less.
const SAVE_SECS: u64 = 3600;

fn path(dir: &Path) -> PathBuf {
    dir.join("contact-loss.json")
}

fn read(dir: &Path) -> Option<Count> {
    serde_json::from_slice(&std::fs::read(path(dir)).ok()?).ok()
}

fn write(dir: &Path, c: &Count) {
    let r = serde_json::to_vec(c)
        .map_err(anyhow::Error::from)
        .and_then(|b| write_private(&path(dir), &b));
    if let Err(e) = r {
        tracing::warn!(error = %format!("{e:#}"), "the time without contact could not be saved");
    }
}

/// On Linux the time since boot with sleep included, which the service's own clock leaves out;
/// elsewhere that clock.
fn clock() -> Clock {
    let wall = crate::clock::now().timestamp();
    if cfg!(target_os = "linux") {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok();
        let up = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|u| u.split('.').next()?.trim().parse().ok());
        if let (Some(run), Some(mono)) = (boot, up) {
            return Clock {
                run: run.trim().into(),
                mono,
                wall,
            };
        }
    }
    let m = Mono::now();
    Clock {
        run: m.run,
        mono: m.secs,
        wall,
    }
}

/// A full round with a verified answer.
pub fn contact(dir: &Path) {
    let _g = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let c = clock();
    write(dir, &Count::new(c.wall, &c));
}

/// Count on. `last_sync` is the last contact for a device that counted nothing yet.
pub fn tick(dir: &Path, setting: Option<&Setting>, last_sync: Option<DateTime<Utc>>) {
    tick_at(dir, setting, last_sync, &clock())
}

fn tick_at(dir: &Path, setting: Option<&Setting>, last: Option<DateTime<Utc>>, now: &Clock) {
    let _g = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut c) = read(dir) else {
        write(
            dir,
            &Count::new(last.map_or(now.wall, |t| t.timestamp()), now),
        );
        return;
    };
    let before = c.clone();
    c.step(now, setting);
    if c.notice_secs != before.notice_secs
        || c.run != before.run
        || c.counted_secs - before.counted_secs >= SAVE_SECS
    {
        write(dir, &c);
    }
}

/// The last contact, while the person is told about it.
pub fn since(dir: &Path) -> Option<DateTime<Utc>> {
    let c = read(dir).filter(|c| c.notice_secs.is_some())?;
    DateTime::from_timestamp(c.contact_at, 0)
}

/// The held policy's setting, if it has one.
pub fn setting(st: &crate::state::State, sys: &dyn Sys) -> Option<Setting> {
    crate::agent::held_merged(st, sys.platform())
        .settings
        .iter()
        .find(|m| m.setting.setting_type == SETTING)
        .map(|m| Setting::from_value(&m.setting.value))
}

/// `mdm.contact_loss@1`: read by [`tick`]; as a plugin it says what this device doesn't do.
pub struct ContactLoss;

impl crate::plugins::Plugin for ContactLoss {
    fn name(&self) -> &'static str {
        "mdm.contact_loss"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [mdm_core::Platform] {
        &[
            mdm_core::Platform::Windows,
            mdm_core::Platform::Linux,
            mdm_core::Platform::Freebsd,
        ]
    }
    fn apply(
        &self,
        _sys: &dyn Sys,
        _id: &str,
        value: &serde_json::Value,
        _prev: Option<&serde_json::Value>,
    ) -> crate::plugins::Applied {
        let mut a = crate::plugins::Applied::ok(false, None);
        if Setting::from_value(value).lock_after_days.is_some() {
            a.detail = Some("notice only: locking needs a fully managed Android phone".into());
        }
        a
    }
    fn remove(&self, _sys: &dyn Sys, _record: &serde_json::Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("mydm-contact-loss-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn tells_after_the_days_and_stops_at_a_contact() {
        let d = &dir();
        let s = Setting::from_value(&serde_json::json!({"notice_after_days": 2}));
        let at = |days: u64| Clock {
            run: "a".into(),
            mono: days * 86_400,
            wall: 1_000_000 + days as i64 * 86_400,
        };
        let last = DateTime::from_timestamp(900_000, 0);
        tick_at(d, Some(&s), last, &at(0));
        tick_at(d, Some(&s), last, &at(1));
        assert_eq!(since(d), None);
        tick_at(d, Some(&s), last, &at(2));
        assert_eq!(
            since(d),
            last,
            "since the last contact, not since the count began"
        );
        // The setting is dropped, or the server answers: no notice.
        tick_at(d, None, last, &at(3));
        assert_eq!(since(d), None);
        tick_at(d, Some(&s), last, &at(4));
        assert!(since(d).is_some());
        contact(d);
        assert_eq!(since(d), None);
    }

    #[test]
    fn minutes_add_up_without_a_write_each() {
        let d = &dir();
        let s = Setting::from_value(&serde_json::json!({"notice_after_days": 1}));
        for min in 0..=1440u64 {
            let c = Clock {
                run: "a".into(),
                mono: min * 60,
                wall: 0,
            };
            tick_at(d, Some(&s), None, &c);
        }
        assert!(since(d).is_some());
    }
}
