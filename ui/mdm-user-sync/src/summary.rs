// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the tray's **Settings sync** tab shows (`mdm_ui_core::info::SyncSummary`): whether sync is
//! on, set up and open on this device, the last round, storage, conflicts, how many items of each
//! kind are synced and which apps the policy describes were found here. Names and counts only:
//! no value is opened beyond what counting needs, and nothing is sent anywhere.

use crate::engine::Session;
use crate::providers::apps::{Apps, Env};
use crate::transport::{Agent, Refused, Transport};
use chrono::{DateTime, Utc};
use mdm_ui_core::info::{SyncState, SyncSummary};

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
        apply_pending: cfg!(windows) && crate::providers::shell_layout::apply_pending(),
        state,
    }
}
