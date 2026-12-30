// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What an install does now, in words and as a bar (docs/design/
//! progress-and-notifications-on-devices.md, "The step of an install"). The stores, the MyDM
//! window, the start-up view and the notifications all ask [`of`], so they can't differ. The
//! WinUI 3 store gets the same sentences from [`strings`] and picks one the way [`kind`] does
//! (`StepKind` in `ui/mdm-store/StoreWindow.cpp`): change both together.

use crate::i18n::tr;
use mdm_core::local::{InstallPhase, InstallProgress, InstallWait, StoreApp};

/// An install as it is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// A notification's title: "Downloading 7-Zip 24.08", or only the name while nothing moves.
    pub title: String,
    /// "Downloading: 12.0 MB of 32.0 MB"
    pub line: String,
    /// The word on the app's button.
    pub button: String,
    /// The bar while it downloads; `None`: moving without an end.
    pub percent: Option<u8>,
}

impl Step {
    /// The line with the percent, where the bar says no number.
    pub fn full(&self) -> String {
        match self.percent {
            Some(p) => format!("{} ({p} %)", self.line),
            None => self.line.clone(),
        }
    }
}

const KINDS: [&str; 14] = [
    "getting_ready",
    "starting",
    "downloading",
    "downloading_unknown",
    "checking",
    "ready",
    "ready_behind",
    "behind",
    "network",
    "server",
    "retry",
    "round",
    "installing",
    "finishing",
];

fn kind(p: Option<&InstallProgress>) -> &'static str {
    let Some(p) = p else { return "getting_ready" };
    match p.phase {
        InstallPhase::Starting => "starting",
        InstallPhase::Downloading if p.total_bytes.is_some() => "downloading",
        InstallPhase::Downloading => "downloading_unknown",
        InstallPhase::Verifying => "checking",
        InstallPhase::Ready if p.waiting_for.is_some() => "ready_behind",
        InstallPhase::Ready => "ready",
        InstallPhase::Queued if p.waiting_for.is_some() => "behind",
        InstallPhase::Queued => match p.waits {
            Some(InstallWait::Network) => "network",
            Some(InstallWait::Server) => "server",
            Some(InstallWait::Retry) => "retry",
            Some(InstallWait::Round) => "round",
            // An agent before 29 Dec 2026 says this for a downloaded package too.
            Some(InstallWait::Unknown) | None => "getting_ready",
        },
        InstallPhase::Installing => "installing",
        InstallPhase::Finishing => "finishing",
        InstallPhase::Unknown => "getting_ready",
    }
}

/// Title, line and button of a kind, with their `{placeholders}`.
fn words(kind: &str) -> [String; 3] {
    let name = || "{app}".to_string();
    let downloading = || tr("Downloading {name}").replace("{name}", "{app}");
    let installing = || tr("Installing {name}").replace("{name}", "{app}");
    let waits = |line: String| [name(), line, tr("Waiting…")];
    match kind {
        "starting" => [name(), tr("Starting…"), tr("Starting…")],
        "downloading" => [
            downloading(),
            tr("Downloading: {done} of {total}"),
            tr("Downloading…"),
        ],
        "downloading_unknown" => [downloading(), tr("Downloading: {done}"), tr("Downloading…")],
        "checking" => [
            downloading(),
            tr("Checking the download"),
            tr("Downloading…"),
        ],
        "ready" => waits(tr("Downloaded. The installation comes next")),
        "ready_behind" => waits(tr("Downloaded. Waiting for {name} to finish")),
        "behind" => waits(tr("Waiting for {name} to finish")),
        "network" => waits(tr("Waiting for the network")),
        "server" => waits(tr("Waiting for the MyDM server")),
        "retry" => waits(tr("Waiting to try again")),
        "round" => waits(tr("Waiting for the current check to finish")),
        "installing" => [installing(), tr("Installing…"), tr("Installing…")],
        "finishing" => [installing(), tr("Finishing…"), tr("Finishing…")],
        _ => [name(), tr("Getting ready"), tr("Getting ready")],
    }
}

/// How an app that is being installed stands. `size` writes a number of bytes.
pub fn of(a: &StoreApp, size: &dyn Fn(u64) -> String) -> Step {
    let app = match &a.version {
        Some(v) => format!("{} {v}", a.name),
        None => a.name.clone(),
    };
    let p = a.progress.as_ref();
    let [title, line, button] = words(kind(p));
    // Names go in last: one may hold braces of its own.
    let line = line
        .replace("{done}", &size(p.map_or(0, |p| p.done_bytes)))
        .replace("{total}", &size(p.and_then(|p| p.total_bytes).unwrap_or(0)));
    let other = p.and_then(|p| p.waiting_for.as_deref()).unwrap_or_default();
    Step {
        title: title.replace("{app}", &app),
        line: line.replace("{name}", &crate::text::category(other)),
        button,
        percent: p.and_then(|p| p.percent()),
    }
}

/// The sentences by kind, for the store that fills them in itself: `step.<kind>.line` and
/// `step.<kind>.button`.
pub fn strings() -> Vec<(String, String)> {
    KINDS
        .into_iter()
        .flat_map(|k| {
            let [_, line, button] = words(k);
            [
                (format!("step.{k}.line"), line),
                (format!("step.{k}.button"), button),
            ]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::format_size;

    fn said(p: Option<InstallProgress>) -> (String, String, String, Option<u8>) {
        let a = StoreApp {
            name: "7-Zip".into(),
            progress: p,
            ..Default::default()
        };
        let s = of(&a, &format_size);
        (s.title.clone(), s.full(), s.button, s.percent)
    }

    #[test]
    fn every_step_says_what_happens() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        let p = |phase, other: Option<&str>, waits| {
            Some(InstallProgress {
                phase,
                done_bytes: 12_000_000,
                total_bytes: Some(32_000_000),
                waiting_for: other.map(String::from),
                waits,
            })
        };
        use InstallPhase::*;
        for (progress, title, line, button, percent) in [
            // An agent without steps, and one that only says that it waits.
            (None, "7-Zip", "Getting ready", "Getting ready", None),
            (
                p(Queued, None, None),
                "7-Zip",
                "Getting ready",
                "Getting ready",
                None,
            ),
            (
                p(Unknown, None, None),
                "7-Zip",
                "Getting ready",
                "Getting ready",
                None,
            ),
            (
                p(Starting, None, None),
                "7-Zip",
                "Starting…",
                "Starting…",
                None,
            ),
            (
                p(Downloading, None, None),
                "Downloading 7-Zip",
                "Downloading: 12.0 MB of 32.0 MB (37 %)",
                "Downloading…",
                Some(37),
            ),
            (
                p(Verifying, None, None),
                "Downloading 7-Zip",
                "Checking the download",
                "Downloading…",
                None,
            ),
            (
                p(Ready, None, None),
                "7-Zip",
                "Downloaded. The installation comes next",
                "Waiting…",
                None,
            ),
            (
                p(Ready, Some("Git"), None),
                "7-Zip",
                "Downloaded. Waiting for Git to finish",
                "Waiting…",
                None,
            ),
            (
                p(Queued, Some("Git"), None),
                "7-Zip",
                "Waiting for Git to finish",
                "Waiting…",
                None,
            ),
            (
                p(Queued, None, Some(InstallWait::Network)),
                "7-Zip",
                "Waiting for the network",
                "Waiting…",
                None,
            ),
            (
                p(Queued, None, Some(InstallWait::Round)),
                "7-Zip",
                "Waiting for the current check to finish",
                "Waiting…",
                None,
            ),
            (
                p(Installing, None, None),
                "Installing 7-Zip",
                "Installing…",
                "Installing…",
                None,
            ),
            (
                p(Finishing, None, None),
                "Installing 7-Zip",
                "Finishing…",
                "Finishing…",
                None,
            ),
        ] {
            assert_eq!(
                said(progress),
                (title.into(), line.into(), button.into(), percent)
            );
        }
        assert_eq!(
            said(Some(InstallProgress {
                phase: Downloading,
                done_bytes: 1_500,
                ..Default::default()
            }))
            .1,
            "Downloading: 1.5 kB"
        );
    }

    #[test]
    fn the_windows_store_gets_every_sentence() {
        let all = strings();
        assert_eq!(all.len(), 2 * KINDS.len());
        assert!(all.iter().all(|(_, v)| !v.is_empty()));
        for (k, v) in &all {
            assert!(!v.contains("{app}"), "{k}: {v}");
        }
    }
}
