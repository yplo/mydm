// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the tray's **Settings sync** tab shows (`mdm_ui_core::info::SyncSummary`): whether sync is
//! on, set up and open on this device, the last round, storage, conflicts, how many items of each
//! kind are synced, which apps the policy describes were found here, and the parts the person
//! can switch on or off (`crate::choices`). Names and counts only:
//! no value is opened beyond what counting needs, and nothing is sent anywhere.

use crate::engine::Session;
use crate::providers::apps::{Apps, Env};
use crate::transport::{Agent, Refused, Transport};
use chrono::{DateTime, Utc};
use mdm_ui_core::info::{SyncPart, SyncState, SyncSummary};

/// Reads the summary through the agent; `None` when settings sync isn't offered at all (an older
/// agent or server), so the tab is left out.
pub fn collect() -> Option<SyncSummary> {
    let agent = Agent::connect().ok()?;
    match Session::open(agent) {
        Ok(s) => Some(from_session(&s)),
        Err(e) => match e.downcast_ref::<Refused>() {
            Some(Refused::NotLinked) => Some(SyncSummary {
                state: SyncState::NotLinked,
                ..Default::default()
            }),
            Some(Refused::Disabled) => Some(SyncSummary::default()),
            _ => None,
        },
    }
}

pub fn from_session<T: Transport>(s: &Session<T>) -> SyncSummary {
    let state = if !s.has_vault() {
        SyncState::NotSetUp
    } else if s.unlocked.is_none() {
        SyncState::Locked
    } else {
        SyncState::On
    };
    SyncSummary {
        last_sync: s
            .state
            .last_sync
            .as_deref()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.with_timezone(&Utc)),
        used: s.state.used,
        limit: s.state.limit,
        conflicts: s.state.conflicts.len(),
        waiting: s.state.waiting.len(),
        kinds: if state == SyncState::On {
            s.kinds()
        } else {
            vec![]
        },
        apps: Apps::from_setting(&s.status.setting, Env::from_os()).found(),
        parts: if state == SyncState::On {
            parts(s)
        } else {
            vec![]
        },
        apply_pending: cfg!(windows) && crate::providers::shell_layout::apply_pending(),
        state,
    }
}

/// The parts the person can switch, named, with apps found here.
fn parts<T: Transport>(s: &Session<T>) -> Vec<SyncPart> {
    let Ok(local) = s.local() else {
        return vec![];
    };
    let apps = Apps::from_setting(&s.status.setting, Env::from_os()).found_by_id();
    crate::choices::parts(&s.status.setting, &local, &s.status.platform)
        .into_iter()
        .map(|p| {
            let app =
                p.id.strip_prefix("app:")
                    .and_then(|id| apps.iter().find(|(a, _, _)| a == id));
            let label = match (app, p.id.strip_prefix("browser:")) {
                (Some((_, name, _)), _) => name.clone(),
                (None, Some(b)) => crate::choices::BROWSERS
                    .iter()
                    .find(|(x, _)| *x == b)
                    .map(|(_, n)| n.to_string())
                    .unwrap_or_else(|| b.to_string()),
                _ => String::new(),
            };
            SyncPart {
                found: app.map(|(_, _, f)| *f),
                label,
                on: p.on,
                here: p.here,
                id: p.id,
            }
        })
        .collect()
}
