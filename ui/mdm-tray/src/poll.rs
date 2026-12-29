// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Keeps the status current: asks the agent every few seconds (every second while a round or an
//! app install runs),
//! carries out the menu's actions, and says when something worth a notification happened.

use chrono::{DateTime, Utc};
use mdm_core::app_control::{BlockedItem, BlockedList, UserStyle};
use mdm_core::local::{AdminAccess, Compliance, Status, StoreState, UpdatePrompt};
use mdm_core::removal::{RemovalStatus, RequestState};
use mdm_ui_core::i18n::{tr, trf};
use mdm_ui_core::{prompt, text, Client};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

pub enum Cmd {
    SyncNow,
    /// **Troubleshoot connection…**: run the network troubleshooter with its recovery steps.
    NetworkCheck,
    /// Ask for temporary admin rights for the signed-in user.
    AdminRequest {
        minutes: u32,
        reason: Option<String>,
    },
    /// Withdraw the request or give the rights back.
    AdminEnd,
    /// The app store asked the agent to install an app: poll often so its progress shows.
    Installing,
    /// Set the startup PIN and, on Linux, give the drive's passphrase once (sent to the agent
    /// service, never kept).
    SetStartupPin {
        pin: Option<String>,
        passphrase: Option<String>,
    },
    /// Replace the startup PIN (on Linux with the drive's passphrase); never kept.
    ChangeStartupPin {
        pin: String,
        passphrase: Option<String>,
    },
    /// Change the user's MyDM password (current, new); never kept.
    ChangePassword {
        current: String,
        new: String,
    },
    /// App control: ask for a blocked app to be allowed (its block id, minutes, reason).
    RequestApproval {
        block_id: String,
        minutes: Option<u32>,
        reason: Option<String>,
    },
    /// Ask for the device's removal from management (the reason), or take the request back.
    RequestRemoval(String),
    WithdrawRemoval,
    /// The answer to the question before updates and restarts (contract §56.6): go ahead, or
    /// `later` (one of its kinds). `others_ok`: they were told that somebody else is signed in.
    AnswerPrompt {
        id: String,
        later: Option<String>,
        others_ok: bool,
    },
    Quit,
}

pub enum Event {
    /// New status (`None`: the agent isn't reachable).
    Status(Option<Box<Status>>),
    /// Windows: open this queued program with the administrator prompt (its request was approved).
    /// Only the Windows tray reads the program; Linux commands run in the agent.
    #[cfg_attr(not(windows), allow(dead_code))]
    Launch(Vec<String>),
    /// Temporary admin rights for this user (`None`: not offered by this agent).
    Admin(Option<Box<AdminAccess>>),
    Notify {
        title: String,
        body: String,
        warning: bool,
    },
    /// A message from IT (contract §60): shown as a notification that stays until it is read.
    Message {
        /// Windows: the toast's tag, so the same message replaces its own toast.
        #[cfg_attr(not(windows), allow(dead_code))]
        id: String,
        title: String,
        body: String,
    },
    /// Put the question before updates and restarts in front of the person (again).
    Prompt(Box<UpdatePrompt>),
    /// It is answered or no longer waits: take it off the screen.
    PromptGone,
    /// Restarting would end somebody else's session (the prompt's id): ask once more.
    PromptOthers(String),
    /// App control: a program was just blocked and the policy wants a dialog box.
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    BlockDialog(Box<BlockedItem>, Box<BlockedList>),
}

const EVERY: Duration = Duration::from_secs(5);
const EVERY_BUSY: Duration = Duration::from_secs(1);
/// How often the user's activity is reported while the device has an update schedule.
const ACTIVITY_EVERY: Duration = Duration::from_secs(60);
/// How often the admin rights state is asked for (the agent runs a check each time).
const ADMIN_EVERY: Duration = Duration::from_secs(30);

/// How often the person is reminded of a program only its maker's tool can remove.
const TOOLS_EVERY: Duration = Duration::from_secs(24 * 3600);

/// A sync the user asked for, and what the status looked like then.
struct Asked {
    at: Instant,
    last_sync: Option<DateTime<Utc>>,
}

pub fn run(cmds: Receiver<Cmd>, emit: impl Fn(Event)) {
    let mut client: Option<Client> = None;
    let mut last: Option<Status> = None;
    let mut first = true;
    let mut asked: Option<Asked> = None;
    let mut admin: Option<AdminAccess> = None;
    let mut admin_at: Option<Instant> = None;
    let mut installing_asked = false;
    let mut activity_at: Option<Instant> = None;
    let mut sso_shown = 0;
    // A troubleshooter run the person started: when, and the report shown before it.
    let mut netcheck_asked: Option<(Instant, Option<i64>)> = None;
    // App control blocks already shown (ids), so each is announced once.
    let mut seen_blocks: BTreeSet<String> = BTreeSet::new();
    // Messages from IT already shown (ids), in case the service can't record it.
    let mut seen_messages: BTreeSet<String> = BTreeSet::new();
    // Programs to remove with their maker's tool: when each was last mentioned.
    let mut tools_told: BTreeMap<String, Instant> = BTreeMap::new();
    // The question before updates and restarts: when it was shown, and which one is on screen.
    let mut prompts = prompt::Shown::default();
    let mut prompt_open: Option<String> = None;
    loop {
        let mut now = fetch(&mut client);
        // Messages from IT: each shown once, then the service is told (contract §60). They are
        // taken out of the status so a new message alone doesn't count as a status change.
        if let Some(s) = now.as_mut() {
            for m in std::mem::take(&mut s.messages) {
                if seen_messages.insert(m.id.clone()) {
                    emit(Event::Message {
                        id: m.id.clone(),
                        title: m.title,
                        body: m.body,
                    });
                }
                if let Some(c) = client.as_mut() {
                    let _ = c.message_shown(&m.id);
                }
            }
        }
        for w in now.iter().flat_map(|s| &s.removal_tools) {
            if tools_told
                .get(&w.program)
                .is_none_or(|t| t.elapsed() >= TOOLS_EVERY)
            {
                tools_told.insert(w.program.clone(), Instant::now());
                let names: [(&str, &dyn std::fmt::Display); 2] =
                    [("program", &w.program), ("maker", &w.maker)];
                emit(Event::Notify {
                    title: trf("Your IT department wants {program} removed", &names),
                    body: if w.maker.is_empty() {
                        trf("Choose \"Remove {program}\" in the MyDM menu and follow its uninstaller. Windows asks for an administrator first.", &names)
                    } else {
                        trf("Choose \"Remove {program}\" in the MyDM menu and follow {maker}'s removal tool. Windows asks for an administrator first.", &names)
                    },
                    warning: true,
                });
            }
        }
        blocked_changes(last.as_ref(), now.as_ref(), &mut seen_blocks, first, &emit);
        // An agent that can't be reached for a moment changes nothing about the question.
        if let Some(s) = now.as_ref() {
            prompt_changes(s.prompt.as_ref(), &mut prompts, &mut prompt_open, &emit);
        }
        let admin_due = admin_at.is_none_or(|t| t.elapsed() >= ADMIN_EVERY)
            || admin
                .as_ref()
                .and_then(|a| a.current.as_ref())
                .is_some_and(|c| {
                    c.state == mdm_core::admin_access::GrantState::Requested
                        && admin_at.is_some_and(|t| t.elapsed() >= EVERY)
                });
        if admin_due && now.is_some() {
            let a = client.as_mut().and_then(|c| c.admin_status().ok());
            admin_at = Some(Instant::now());
            if format!("{a:?}") != format!("{admin:?}") {
                if let Some(n) = a.as_ref() {
                    if let Some((title, body, warning)) = text::admin_change(admin.as_ref(), n) {
                        emit(Event::Notify {
                            title,
                            body,
                            warning,
                        });
                    }
                }
                admin = a;
                emit(Event::Admin(admin.clone().map(Box::new)));
            }
            // A program queued with an approved request: open it once, then tell the service.
            let queued = admin
                .as_ref()
                .and_then(|a| a.current.as_ref())
                .filter(|c| c.state == mdm_core::admin_access::GrantState::Granted)
                .and_then(|c| c.command.as_ref())
                // Programs asked for from the administrator prompt are started by the agent itself.
                .filter(|q| {
                    q.launch
                        && !q.from_prompt()
                        && q.state == mdm_core::admin_access::CommandRunState::Queued
                })
                .map(|q| q.argv.clone());
            if let (Some(argv), Some(c)) = (queued, client.as_mut()) {
                if let Ok(a) = c.admin_launched() {
                    emit(Event::Notify {
                        title: trf(
                            "Opening {program} as administrator",
                            &[("program", &argv[0].rsplit(['\\', '/']).next().unwrap_or(&argv[0]))],
                        ),
                        body: tr(
                            "Your request was approved. Confirm the Windows prompt with your own password.",
                        ),
                        warning: false,
                    });
                    emit(Event::Launch(argv));
                    admin = Some(a);
                    emit(Event::Admin(admin.clone().map(Box::new)));
                }
            }
        }
        // Business hours and activity holds: what this user is doing, once a minute.
        if now.as_ref().is_some_and(|s| s.activity_wanted)
            && activity_at.is_none_or(|t| t.elapsed() >= ACTIVITY_EVERY)
        {
            activity_at = Some(Instant::now());
            if let (Some(a), Some(c)) = (crate::activity::now(), client.as_mut()) {
                let _ = c.activity(a);
            }
        }
        // The policy's network drives, connected as this person (crate::drives).
        #[cfg(windows)]
        {
            crate::drives::wanted(now.as_ref());
            if let Some(c) = client.as_mut() {
                if let Some(r) = crate::drives::take_report() {
                    let _ = c.drives_report(r);
                }
            }
        }
        // Signing in to and out of work apps (crate::sso) changes the menu too.
        for (title, body, warning) in crate::sso::take_notes() {
            emit(Event::Notify {
                title,
                body,
                warning,
            });
        }
        let sso = crate::sso::version();
        if first || differs(&last, &now) || std::mem::replace(&mut sso_shown, sso) != sso {
            notify_changes(last.as_ref(), now.as_ref(), &mut asked, &emit);
            emit(Event::Status(now.clone().map(Box::new)));
            first = false;
        }
        // The troubleshooter the person started has a new report: say what it found.
        if let Some((at, before)) = netcheck_asked {
            let n = now.as_ref().and_then(|s| s.network_check.as_ref());
            let fresh = n
                .filter(|n| !n.running)
                .and_then(|n| n.last.as_ref())
                .filter(|r| Some(r.started_at) != before);
            if let Some(r) = fresh {
                let (body, warning) = text::network_check_result(r);
                emit(Event::Notify {
                    title: tr("Troubleshoot connection"),
                    body,
                    warning,
                });
                netcheck_asked = None;
            } else if at.elapsed() > Duration::from_secs(30 * 60) {
                netcheck_asked = None;
            }
        }
        // Every second while a round or an install runs, so progress bars move smoothly.
        let busy = now.as_ref().is_some_and(|s| {
            s.syncing
                || s.apps
                    .iter()
                    .any(|a| a.state == StoreState::Installing && a.restart.is_none())
        }) || asked.is_some()
            || std::mem::take(&mut installing_asked);
        last = now;
        match cmds.recv_timeout(if busy { EVERY_BUSY } else { EVERY }) {
            Ok(Cmd::NetworkCheck) => {
                let before = last
                    .as_ref()
                    .and_then(|s| s.network_check.as_ref())
                    .and_then(|n| n.last.as_ref())
                    .map(|r| r.started_at);
                let r = client
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("the MyDM agent isn't running")))
                    .and_then(|c| c.network_check(true));
                match r {
                    Ok(a) if a.started => netcheck_asked = Some((Instant::now(), before)),
                    Ok(a) => emit(Event::Notify {
                        title: tr("Troubleshoot connection"),
                        body: a.detail.unwrap_or_default(),
                        warning: false,
                    }),
                    Err(e) => {
                        client = None;
                        emit(Event::Notify {
                            title: tr("Troubleshoot connection"),
                            body: format!("{e:#}"),
                            warning: true,
                        })
                    }
                }
            }
            Ok(Cmd::SyncNow) => {
                let r = client
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("the MyDM agent isn't running")))
                    .and_then(|c| c.sync_now());
                match r {
                    Ok(a) if a.started => {
                        asked = Some(Asked {
                            at: Instant::now(),
                            last_sync: last.as_ref().and_then(|s| s.last_sync),
                        })
                    }
                    Ok(a) => emit(Event::Notify {
                        title: tr("Sync not started"),
                        body: a.detail.unwrap_or_default(),
                        warning: false,
                    }),
                    Err(e) => {
                        client = None;
                        emit(Event::Notify {
                            title: tr("Sync not started"),
                            body: format!("{e:#}"),
                            warning: true,
                        })
                    }
                }
            }
            Ok(Cmd::AdminRequest { minutes, reason }) => {
                let r = client
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("the MyDM agent isn't running")))
                    .and_then(|c| c.admin_request(Some(minutes), reason));
                admin_at = None;
                match r {
                    Ok(a) => {
                        if let Some((title, body, warning)) =
                            text::admin_change(Some(&AdminAccess::default()), &a)
                        {
                            emit(Event::Notify {
                                title,
                                body,
                                warning,
                            });
                        }
                        admin = Some(a);
                        emit(Event::Admin(admin.clone().map(Box::new)));
                    }
                    Err(e) => emit(Event::Notify {
                        title: tr("Admin rights not requested"),
                        body: format!("{e:#}").replace("the agent refused: ", ""),
                        warning: true,
                    }),
                }
            }
            Ok(Cmd::RequestApproval {
                block_id,
                minutes,
                reason,
            }) => {
                let r = client
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("the MyDM agent isn't running")))
                    .and_then(|c| c.request_approval(&block_id, minutes, reason.as_deref()));
                match r {
                    Ok(_) => emit(Event::Notify {
                        title: tr("Request sent"),
                        body: tr("Your IT department has been asked. You'll get a notification when they answer."),
                        warning: false,
                    }),
                    Err(e) => emit(Event::Notify {
                        title: tr("Request not sent"),
                        body: format!("{e:#}").replace("the agent refused: ", ""),
                        warning: true,
                    }),
                }
            }
            Ok(c @ (Cmd::RequestRemoval(_) | Cmd::WithdrawRemoval)) => {
                let r = client
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("the MyDM agent isn't running")))
                    .and_then(|a| match &c {
                        Cmd::RequestRemoval(reason) => a.removal_request(reason),
                        _ => a.removal_withdraw(),
                    });
                match (r, &c) {
                    (Ok(_), Cmd::RequestRemoval(_)) => emit(Event::Notify {
                        title: tr("Request sent"),
                        body: tr("Your IT department has been asked. You'll get a notification when they answer."),
                        warning: false,
                    }),
                    (Ok(_), _) => {}
                    (Err(e), _) => emit(Event::Notify {
                        title: tr("Request not sent"),
                        body: format!("{e:#}").replace("the agent refused: ", ""),
                        warning: true,
                    }),
                }
            }
            Ok(Cmd::AnswerPrompt {
                id,
                later,
                others_ok,
            }) => {
                let r = client
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("the MyDM agent isn't running")))
                    .and_then(|c| c.prompt_answer(&id, later.as_deref(), others_ok));
                let failed = match r {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) if e.code == "others" => {
                        emit(Event::PromptOthers(id));
                        None
                    }
                    Ok(Err(e)) => prompt::refusal(&e),
                    Err(e) => {
                        client = None;
                        Some(format!("{e:#}"))
                    }
                };
                if let Some(body) = failed {
                    emit(Event::Notify {
                        title: "MyDM".into(), // product name
                        body,
                        warning: true,
                    });
                }
            }
            Ok(Cmd::AdminEnd) => {
                let r = client
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("the MyDM agent isn't running")))
                    .and_then(|c| c.admin_end());
                admin_at = None;
                match r {
                    Ok(a) => {
                        if let Some((title, body, warning)) = text::admin_change(admin.as_ref(), &a)
                        {
                            emit(Event::Notify {
                                title,
                                body,
                                warning,
                            });
                        }
                        admin = Some(a);
                        emit(Event::Admin(admin.clone().map(Box::new)));
                    }
                    Err(e) => emit(Event::Notify {
                        title: "MyDM".into(), // product name
                        body: format!("{e:#}").replace("the agent refused: ", ""),
                        warning: true,
                    }),
                }
            }
            // The progress notification follows with the next status (asked for at once).
            Ok(Cmd::Installing) => installing_asked = true,
            Ok(Cmd::SetStartupPin { pin, passphrase }) => {
                let with_pin = pin.is_some();
                let r = client
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("the MyDM agent isn't running")))
                    .and_then(|c| c.set_startup_pin(pin.as_deref(), passphrase.as_deref()));
                drop((pin, passphrase));
                match r {
                    Ok(()) if with_pin => emit(Event::Notify {
                        title: tr("Startup PIN set"),
                        body: tr("Type this PIN every time the device starts. If you forget it, your IT support can give you a recovery key."),
                        warning: false,
                    }),
                    Ok(()) => emit(Event::Notify {
                        title: tr("Disk unlock set up"),
                        body: tr("The device now unlocks with its security chip (TPM) at start-up."),
                        warning: false,
                    }),
                    Err(e) => emit(Event::Notify {
                        title: if with_pin {
                            tr("Startup PIN not set")
                        } else {
                            tr("Disk unlock not set up")
                        },
                        body: format!("{e:#}").replace("the agent refused: ", ""),
                        warning: true,
                    }),
                }
            }
            Ok(Cmd::ChangeStartupPin { pin, passphrase }) => {
                let r = client
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("the MyDM agent isn't running")))
                    .and_then(|c| c.change_startup_pin(&pin, passphrase.as_deref()));
                drop((pin, passphrase));
                emit(match r {
                    Ok(()) => Event::Notify {
                        title: tr("Startup PIN changed"),
                        body: tr("From the next start, type the new PIN. If you forget it, your IT support can give you a recovery key."),
                        warning: false,
                    },
                    Err(e) => Event::Notify {
                        title: tr("Startup PIN not changed"),
                        body: format!("{e:#}").replace("the agent refused: ", ""),
                        warning: true,
                    },
                });
            }
            Ok(Cmd::ChangePassword { current, new }) => {
                let r = client
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("the MyDM agent isn't running")))
                    .and_then(|c| c.change_password(&current, &new));
                drop((current, new));
                emit(match r {
                    Ok(()) => Event::Notify {
                        title: tr("Password changed"),
                        body: tr("Use your new password from now on, on this device and wherever you sign in with MyDM."),
                        warning: false,
                    },
                    Err(e) => Event::Notify {
                        title: tr("Password not changed"),
                        body: format!("{e:#}").replace("the agent refused: ", ""),
                        warning: true,
                    },
                });
            }
            Ok(Cmd::Quit) | Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if asked
            .as_ref()
            .is_some_and(|a| a.at.elapsed() > Duration::from_secs(180))
        {
            asked = None;
        }
    }
}

fn fetch(client: &mut Option<Client>) -> Option<Status> {
    for _ in 0..2 {
        if client.is_none() {
            *client = Client::connect().ok();
        }
        match client.as_mut().map(|c| c.status_notifying()) {
            Some(Ok(s)) => return Some(s),
            Some(Err(_)) => *client = None, // the service restarted: reconnect once
            None => return None,
        }
    }
    None
}

/// Status has no PartialEq (wire type); its debug form is a full comparison.
fn differs(a: &Option<Status>, b: &Option<Status>) -> bool {
    steady(a) != steady(b)
}

/// The status without what moves with the clock alone ("in 1 hour" is a later time at every look),
/// which would redraw the menu under the person's pointer every few seconds.
fn steady(s: &Option<Status>) -> String {
    let mut s = s.clone();
    if let Some(p) = s.as_mut().and_then(|s| s.prompt.as_mut()) {
        for l in &mut p.later {
            if l.kind != "tomorrow" {
                l.until = DateTime::UNIX_EPOCH;
            }
        }
    }
    format!("{s:?}")
}

/// The question before updates and restarts (contract §56.6): shown when it is due, and taken off
/// the screen once it is put off, answered (also by somebody else signed in) or about something
/// else.
fn prompt_changes(
    p: Option<&UpdatePrompt>,
    shown: &mut prompt::Shown,
    open: &mut Option<String>,
    emit: &impl Fn(Event),
) {
    let asking = p.filter(|p| p.snoozed_until.is_none());
    if open.is_some() && open.as_deref() != asking.map(|p| p.id.as_str()) {
        *open = None;
        emit(Event::PromptGone);
    }
    if shown.due(p, Utc::now()) {
        if let Some(p) = p {
            *open = Some(p.id.clone());
            emit(Event::Prompt(Box::new(p.clone())));
        }
    }
}

/// What became of a removal request since the last look: declined, taken back by IT, or the
/// device leaves soon.
fn removal_news(
    before: Option<&RemovalStatus>,
    now: Option<&RemovalStatus>,
) -> Option<(String, String)> {
    let now = now?;
    if let Some(secs) = now.leaving_secs {
        return before.is_none_or(|b| b.leaving_secs.is_none()).then(|| {
            (
                tr("This device is leaving management"),
                trf(
                    "It leaves management in {duration}. Save your work now.",
                    &[("duration", &text::leaving_label(secs))],
                ),
            )
        });
    }
    let (was, is) = (before?.request.as_ref()?, now.request.as_ref()?);
    if was.id != is.id || was.state == is.state {
        return None;
    }
    let or_note = |other: String| is.note.clone().unwrap_or(other);
    match is.state {
        RequestState::Declined => Some((
            tr("Removal request declined"),
            or_note(tr("Contact your IT support to find out why.")),
        )),
        RequestState::Cancelled => Some((
            tr("Removal cancelled"),
            tr("Your IT department took the approval back. This device stays managed."),
        )),
        _ => None,
    }
}

fn notify_changes(
    before: Option<&Status>,
    now: Option<&Status>,
    asked: &mut Option<Asked>,
    emit: &impl Fn(Event),
) {
    let Some(now) = now else { return };
    // Out of contact for too long: told when it happens, and again at the next sign-in.
    if now.reenrollment_needed.is_some() && before.is_none_or(|b| b.reenrollment_needed.is_none()) {
        *asked = None; // says more than "Sync finished"
        emit(Event::Notify {
            title: tr("Re-enrollment needed"),
            body: text::reenroll_body(),
            warning: true,
        });
    }
    if before.is_none_or(|b| b.no_contact_since.is_none()) {
        if let Some(body) = text::no_contact_body(now) {
            *asked = None;
            emit(Event::Notify {
                title: tr("No contact for a long time"),
                body,
                warning: true,
            });
        }
    }
    // The policy now asks for a startup PIN.
    if let Some(n) = now
        .startup_pin
        .as_ref()
        .filter(|_| before.is_none_or(|b| b.startup_pin.is_none()))
    {
        let (title, body) = if n.pin {
            (
                tr("Choose a startup PIN"),
                tr("Your IT department asks for a PIN when this device starts. Choose \"Set startup PIN\" in the MyDM menu."),
            )
        } else {
            (
                tr("Set up disk unlock"),
                tr("Your IT department asks you to confirm the drive's passphrase once. Choose \"Set up disk unlock\" in the MyDM menu."),
            )
        };
        emit(Event::Notify {
            title,
            body,
            warning: true,
        });
    }
    if let Some((title, body)) = removal_news(
        before.and_then(|b| b.removal.as_ref()),
        now.removal.as_ref(),
    ) {
        emit(Event::Notify {
            title,
            body,
            warning: true,
        });
    }
    // App store installs that finished.
    if let Some(b) = before {
        for a in &now.apps {
            let before = b.apps.iter().find(|x| x.id == a.id);
            if a.restart.is_some() && before.is_some_and(|x| x.restart.is_none()) {
                let (title, body) = text::restart_notice(a);
                emit(Event::Notify {
                    title,
                    body,
                    warning: false,
                });
                continue;
            }
            if before.map(|x| x.state) != Some(StoreState::Installing) {
                continue;
            }
            match a.state {
                StoreState::Installed => emit(Event::Notify {
                    title: trf("{name} is installed", &[("name", &a.name)]),
                    body: if cfg!(windows) {
                        tr("You can find it in the Start menu.")
                    } else {
                        tr("You can find it in the applications menu.")
                    },
                    warning: false,
                }),
                StoreState::Failed => emit(Event::Notify {
                    title: trf("{name} didn't install", &[("name", &a.name)]),
                    body: a
                        .detail
                        .clone()
                        .unwrap_or_else(|| tr("Try again later, or contact your IT support.")),
                    warning: true,
                }),
                _ => {}
            }
        }
    }
    // The round the user asked for finished.
    if let Some(a) = asked {
        let finished = !now.syncing && (now.last_sync != a.last_sync || now.last_error.is_some());
        if finished {
            *asked = None;
            let (head, tone) = text::headline(Some(now));
            let body = match &now.last_error {
                _ if now.reenrollment_needed.is_some() => text::reenroll_body(),
                Some(_) => tr("Can't reach the server right now. Your settings stay enforced and the agent keeps trying."),
                None => head,
            };
            emit(Event::Notify {
                title: tr("Sync finished"),
                body,
                warning: tone == text::Tone::Attention || now.last_error.is_some(),
            });
            return;
        }
    }
    // Became non-compliant.
    let was = before.map(|b| b.compliance);
    if now.compliance == Compliance::NonCompliant
        && was.is_some_and(|w| w != Compliance::NonCompliant)
    {
        let (head, _) = text::headline(Some(now));
        emit(Event::Notify {
            title: tr("Device settings need attention"),
            body: trf(
                "{status}. Open MyDM in the notification area for details.",
                &[("status", &head)],
            ),
            warning: true,
        });
    }
}

/// App control: a notification (or dialog box) for each new block, as the policy asks, and one
/// when a request for a blocked app was answered. Blocks already there when the tray starts are
/// not announced again.
fn blocked_changes(
    before: Option<&Status>,
    now: Option<&Status>,
    seen: &mut BTreeSet<String>,
    first: bool,
    emit: &impl Fn(Event),
) {
    let Some(list) = now.and_then(|s| s.blocked.as_ref()) else {
        return;
    };
    let old = before.and_then(|s| s.blocked.as_ref());
    for b in &list.items {
        if seen.insert(b.id.clone()) && !first {
            if list.styles.contains(&UserStyle::Notification) {
                let (title, body) = text::blocked_notification(list, b);
                emit(Event::Notify {
                    title,
                    body,
                    warning: true,
                });
            }
            if list.styles.contains(&UserStyle::Dialog) {
                emit(Event::BlockDialog(
                    Box::new(b.clone()),
                    Box::new(list.clone()),
                ));
            }
        }
        if let Some(r) = &b.request {
            let was = old
                .and_then(|o| o.items.iter().find(|x| x.id == b.id))
                .and_then(|x| x.request.as_ref());
            if was.is_some() || !first {
                if let Some((title, body, warning)) = text::request_change(&b.name, was, r) {
                    if was.is_some() {
                        emit(Event::Notify {
                            title,
                            body,
                            warning,
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::local::LaterChoice;
    use std::cell::RefCell;

    fn asked(id: &str) -> UpdatePrompt {
        UpdatePrompt {
            id: id.into(),
            later: vec![LaterChoice {
                kind: "one_hour".into(),
                until: Utc::now(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn a_question_is_shown_once_and_taken_away() {
        let seen = RefCell::new(vec![]);
        let emit = |e: Event| {
            seen.borrow_mut().push(match e {
                Event::Prompt(p) => format!("ask {}", p.id),
                Event::PromptGone => "gone".into(),
                _ => "other".into(),
            })
        };
        let (mut shown, mut open) = (prompt::Shown::default(), None);
        let put_off = UpdatePrompt {
            snoozed_until: Some(Utc::now()),
            ..asked("a")
        };
        for p in [
            Some(asked("a")),
            Some(asked("a")),
            Some(asked("b")),
            Some(put_off),
            None,
        ] {
            prompt_changes(p.as_ref(), &mut shown, &mut open, &emit);
        }
        assert_eq!(*seen.borrow(), ["ask a", "gone", "ask b", "gone"]);
    }

    #[test]
    fn the_clock_alone_is_no_change() {
        let at = |secs| {
            let mut p = asked("a");
            p.later[0].until += chrono::Duration::seconds(secs);
            Some(Status {
                prompt: Some(p),
                ..Default::default()
            })
        };
        assert!(!differs(&at(0), &at(5)));
        assert!(differs(&at(0), &None));
    }
}
