// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the tile says, and what it tells the user after asking (plain Rust, tested on every
//! platform). Wording goes through `mdm_ui_core::i18n` like the tray's; the catalogs live in
//! `ui/mdm-ui-core/locales`.

use mdm_core::admin_access::{CommandRunState, GrantState};
use mdm_core::local::AdminAccess;
use mdm_ui_core::i18n::{tr, trf};
use uuid::Uuid;

pub fn title() -> String {
    tr("Ask IT for admin rights")
}

pub fn reason_label() -> String {
    tr("Why do you need admin rights?")
}

pub fn duration_label() -> String {
    tr("For how long")
}

/// The program as Windows named it, with its arguments (quoted where they hold spaces).
pub fn command_text(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            if a.is_empty() || a.contains([' ', '\t']) {
                format!("\"{a}\"")
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The program's file name, for short messages.
pub fn program_name(argv: &[String]) -> String {
    argv.first()
        .map(|p| p.rsplit('\\').next().unwrap_or(p).to_string())
        .unwrap_or_default()
}

pub fn program_line(argv: &[String]) -> String {
    trf("Program: {program}", &[("program", &command_text(argv))])
}

/// The line under the fields before the user asks.
pub fn hint(a: &AdminAccess) -> String {
    let granted = a
        .current
        .as_ref()
        .is_some_and(|c| c.state == GrantState::Granted);
    if granted {
        tr("You have admin rights for now: MyDM starts this program for you.")
    } else if a.auto_approve {
        tr("MyDM starts this program with admin rights at once.")
    } else {
        tr("IT approves or declines your request; MyDM then starts the program for you.")
    }
}

/// The tile shows only where the policy turns it on, the prompt names a program, and the user
/// isn't an administrator already.
pub fn show(a: &AdminAccess) -> bool {
    let granted = a
        .current
        .as_ref()
        .is_some_and(|c| c.state == GrantState::Granted);
    a.uac_tile && a.prompt_program.is_some() && !a.already_admin && (a.available || granted)
}

pub fn reason_missing() -> String {
    tr("Say why you need admin rights.")
}

pub fn sent() -> String {
    tr("Sent to IT. Waiting up to a minute for an answer…")
}

pub fn send_failed(e: &str) -> String {
    trf("MyDM couldn't send your request: {error}", &[("error", &e)])
}

/// How a message is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Done,
    Info,
    Problem,
}

/// What the tile tells the user after asking for request `rid` (`launch`: the index of the
/// program in the grant's `launches` when it was asked for during a grant). `None` while there
/// is nothing to say yet; after `timed_out` there always is.
pub fn outcome(
    a: &AdminAccess,
    rid: Uuid,
    launch: Option<usize>,
    program: &str,
    timed_out: bool,
) -> Option<(String, Icon)> {
    let started = || {
        (
            trf(
                "Approved. MyDM is starting {program} with admin rights.",
                &[("program", &program)],
            ),
            Icon::Done,
        )
    };
    let failed = |d: Option<&str>| {
        (
            trf(
                "MyDM couldn't start the program: {detail}",
                &[("detail", &d.unwrap_or("-"))],
            ),
            Icon::Problem,
        )
    };
    let queued = || {
        (
            trf(
                "IT hasn't answered yet. Your request is queued: MyDM starts {program} as soon as it is approved.",
                &[("program", &program)],
            ),
            Icon::Info,
        )
    };
    let c = a.current.as_ref().filter(|c| c.request_id == rid);
    let Some(c) = c else {
        return timed_out.then(queued);
    };
    if let Some(i) = launch {
        let l = c.launches.get(i)?;
        return match l.state {
            CommandRunState::Done => Some(started()),
            CommandRunState::Failed | CommandRunState::Skipped => Some(failed(l.detail.as_deref())),
            _ => timed_out.then(started),
        };
    }
    match c.state {
        GrantState::Requested => timed_out.then(queued),
        GrantState::Denied => Some((
            match c.detail.as_deref().filter(|d| !d.is_empty()) {
                Some(note) => trf("IT declined your request: {note}", &[("note", &note)]),
                None => tr("IT declined your request."),
            },
            Icon::Problem,
        )),
        GrantState::Expired | GrantState::Cancelled => Some((
            tr("Your request was closed without an answer. You can ask again."),
            Icon::Problem,
        )),
        GrantState::Failed => Some(failed(c.detail.as_deref())),
        GrantState::Granted | GrantState::Removed => {
            let cmd = c.command.as_ref()?;
            match cmd.state {
                CommandRunState::Done => Some(started()),
                CommandRunState::Skipped => Some((
                    tr("IT gave you admin rights, but not for this program. Open it again to start it."),
                    Icon::Info,
                )),
                CommandRunState::Failed => Some(failed(cmd.detail.as_deref())),
                _ => timed_out.then(started),
            }
        }
        _ => timed_out.then(queued),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use mdm_core::admin_access::{Launch, QueuedCommand, VIA_UAC_PROMPT};
    use mdm_core::local::AdminRequestStatus;

    fn access(state: GrantState, cmd: Option<CommandRunState>) -> (AdminAccess, Uuid) {
        let rid = Uuid::now_v7();
        let a = AdminAccess {
            uac_tile: true,
            available: state.is_final(),
            prompt_program: Some(vec![r"C:\x\setup.exe".into()]),
            current: Some(AdminRequestStatus {
                request_id: rid,
                state,
                minutes: 30,
                reason: None,
                requested_at: Utc::now(),
                granted_at: None,
                expires_at: None,
                approval: None,
                removed_reason: None,
                detail: Some("Not on a Friday".into()),
                request_expires_at: None,
                command: cmd.map(|s| QueuedCommand {
                    argv: vec![r"C:\x\setup.exe".into()],
                    cwd: None,
                    program_sha256: None,
                    state: s,
                    started_at: None,
                    finished_at: None,
                    exit_code: None,
                    output_tail: None,
                    detail: Some("boom".into()),
                    launch: true,
                    via: Some(VIA_UAC_PROMPT.into()),
                }),
                launches: vec![],
            }),
            ..Default::default()
        };
        (a, rid)
    }

    #[test]
    fn outcomes() {
        mdm_ui_core::i18n::set_language("en");
        let (a, rid) = access(GrantState::Requested, Some(CommandRunState::Queued));
        assert_eq!(outcome(&a, rid, None, "setup.exe", false), None);
        let (m, i) = outcome(&a, rid, None, "setup.exe", true).unwrap();
        assert!(m.contains("queued") && m.contains("setup.exe"), "{m}");
        assert_eq!(i, Icon::Info);
        let (a, rid) = access(GrantState::Granted, Some(CommandRunState::Running));
        assert_eq!(outcome(&a, rid, None, "setup.exe", false), None);
        let (a, rid) = access(GrantState::Granted, Some(CommandRunState::Done));
        assert_eq!(
            outcome(&a, rid, None, "setup.exe", false).unwrap().1,
            Icon::Done
        );
        let (a, rid) = access(GrantState::Granted, Some(CommandRunState::Failed));
        assert!(outcome(&a, rid, None, "s", false)
            .unwrap()
            .0
            .contains("boom"));
        let (a, rid) = access(GrantState::Granted, Some(CommandRunState::Skipped));
        assert_eq!(outcome(&a, rid, None, "s", false).unwrap().1, Icon::Info);
        let (a, rid) = access(GrantState::Denied, Some(CommandRunState::Skipped));
        let (m, i) = outcome(&a, rid, None, "s", false).unwrap();
        assert!(m.contains("Not on a Friday") && i == Icon::Problem, "{m}");
        // Another request than ours: nothing until the time is up.
        let (a, _) = access(GrantState::Granted, Some(CommandRunState::Done));
        assert_eq!(outcome(&a, Uuid::now_v7(), None, "s", false), None);
        // A launch during a grant.
        let (mut a, rid) = access(GrantState::Granted, Some(CommandRunState::Done));
        a.current.as_mut().unwrap().launches.push(Launch {
            id: Uuid::now_v7(),
            argv: vec![r"C:\Windows\System32\mmc.exe".into()],
            program_sha256: None,
            state: CommandRunState::Running,
            started_at: None,
            detail: None,
        });
        assert_eq!(outcome(&a, rid, Some(0), "mmc.exe", false), None);
        a.current.as_mut().unwrap().launches[0].state = CommandRunState::Done;
        assert_eq!(
            outcome(&a, rid, Some(0), "mmc.exe", false).unwrap().1,
            Icon::Done
        );
    }

    #[test]
    fn when_the_tile_shows() {
        let (a, _) = access(GrantState::Expired, None);
        assert!(show(&a));
        let mut b = a.clone();
        b.uac_tile = false;
        assert!(!show(&b));
        let mut b = a.clone();
        b.prompt_program = None;
        assert!(!show(&b));
        let mut b = a.clone();
        b.already_admin = true;
        assert!(!show(&b));
        // During a grant (not "available" for a new request) it still shows.
        let (a, _) = access(GrantState::Granted, None);
        assert!(show(&a));
        // A request waiting for IT: the prompt is Windows' own.
        let (a, _) = access(GrantState::Requested, None);
        assert!(!show(&a));
    }

    #[test]
    fn command_text_quotes_spaces() {
        let argv: Vec<String> = vec![r"C:\Program Files\x\setup tool.exe".into(), "/S".into()];
        assert_eq!(
            command_text(&argv),
            r#""C:\Program Files\x\setup tool.exe" /S"#
        );
        assert_eq!(program_name(&argv), "setup tool.exe");
    }
}
