// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the tray says before updates close an app or the computer restarts, and when it says it
//! again (docs/design/progress-and-notifications-on-devices.md, "Build spec: install prompts on
//! Windows and Linux"; contract §56.6). The service decides and keeps the time; this only words it.

use crate::i18n::{tr, trf, trn};
use chrono::{DateTime, Duration, Local, Utc};
use mdm_core::local::{LocalError, UpdatePrompt};

/// A question closed without an answer is shown again after this long.
const AGAIN_HOURS: i64 = 4;

/// One question, ready to be drawn as a toast, a notification or a window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub title: String,
    pub body: String,
    /// The button that goes ahead; `None` while a restart only waits for the charger.
    pub now: Option<String>,
    /// The choices of **Later**: what goes back to the service (`kind`), and its label.
    pub later: Vec<(String, String)>,
    /// The last warning: stays on top until its time has come.
    pub countdown: bool,
}

/// The time as the person reads it: the date too unless it is today.
fn at(t: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let (t, today) = (t.with_timezone(&Local), now.with_timezone(&Local));
    let f = if t.date_naive() == today.date_naive() {
        "%H:%M"
    } else {
        "%Y-%m-%d %H:%M"
    };
    t.format(f).to_string()
}

fn clock(t: DateTime<Utc>) -> String {
    t.with_timezone(&Local).format("%H:%M").to_string()
}

pub fn view(p: &UpdatePrompt, now: DateTime<Utc>) -> View {
    let title = if p.needs_power.is_some() {
        tr("Charge this computer to restart it")
    } else if p.restart {
        tr("This computer needs to restart")
    } else {
        tr("Updates are ready")
    };
    let mut body = vec![];
    if !p.names.is_empty() {
        body.push(p.names.join(", "));
    }
    if let Some(percent) = p.needs_power {
        body.push(trf(
            "The restart starts by itself once the computer is charging or has {percent}% battery.",
            &[("percent", &percent)],
        ));
    } else if let Some(t) = p.countdown_until {
        let time = at(t, now);
        body.push(if p.restart {
            trf(
                "This computer restarts at {time}. Save your work.",
                &[("time", &time)],
            )
        } else {
            trf(
                "These apps close and update at {time}. Save your work.",
                &[("time", &time)],
            )
        });
    } else {
        let deadline = p.deadline.map(|t| at(t, now));
        body.push(match (p.restart, &deadline) {
            (true, Some(time)) => trf(
                "Save your work first. Without an answer it happens by {time}.",
                &[("time", time)],
            ),
            (true, None) => tr("Save your work first."),
            (false, Some(time)) => trf(
                "Installing closes these apps if they are open. Without an answer it happens by {time}.",
                &[("time", time)],
            ),
            (false, None) => tr("Installing closes these apps if they are open."),
        });
        if p.snoozes_left > 0 && !p.later.is_empty() {
            body.push(trn(
                p.snoozes_left as i64,
                "You can put it off {n} more time.",
                "You can put it off {n} more times.",
                &[],
            ));
        }
    }
    if p.restart && p.others_signed_in {
        body.push(tr("Somebody else is signed in too."));
    }
    View {
        title,
        body: body.join("\n"),
        now: p.needs_power.is_none().then(|| now_label(p)),
        later: if p.countdown_until.is_some() {
            vec![]
        } else {
            p.later
                .iter()
                .map(|l| (l.kind.clone(), later_label(&l.kind, l.until, now)))
                .collect()
        },
        countdown: p.countdown_until.is_some(),
    }
}

fn now_label(p: &UpdatePrompt) -> String {
    if p.restart {
        tr("Restart now")
    } else {
        tr("Install now")
    }
}

/// A kind this version doesn't know shows its time.
fn later_label(kind: &str, until: DateTime<Utc>, now: DateTime<Utc>) -> String {
    match kind {
        "one_hour" => tr("In 1 hour"),
        "four_hours" => tr("In 4 hours"),
        "tomorrow" => trf("Tomorrow at {time}", &[("time", &clock(until))]),
        _ => at(until, now),
    }
}

/// The tray menu's entry, there for as long as something waits.
pub fn menu_label(p: &UpdatePrompt, now: DateTime<Utc>) -> String {
    let title = view(p, now).title;
    match p.countdown_until.or(p.snoozed_until) {
        Some(t) => format!("{title} ({})", at(t, now)),
        None => title,
    }
}

/// How long until the countdown ends ("Time left: 12 minutes"); `None`: it isn't counting.
pub fn time_left(p: &UpdatePrompt, now: DateTime<Utc>) -> Option<String> {
    let secs = (p.countdown_until? - now).num_seconds().max(0) as u64;
    Some(trf(
        "Time left: {duration}",
        &[(
            "duration",
            &crate::text::minutes_label(secs.div_ceil(60).max(1) as u32),
        )],
    ))
}

/// The second question before a restart that ends somebody else's session.
pub fn others_question() -> (String, String) {
    (
        tr("Somebody else is signed in too."),
        tr("Restarting closes their programs, and what they haven't saved is lost. Restart anyway?"),
    )
}

/// What the person sees when the service refused the answer (`None`: nothing to say, a new
/// question follows by itself).
pub fn refusal(e: &LocalError) -> Option<String> {
    (e.code != "gone").then(|| tr("Your answer couldn't be taken. Try again from the MyDM menu."))
}

/// When to put the question in front of the person: once per question, again when it was closed
/// without an answer, when a snooze ends and when the countdown begins.
#[derive(Debug, Default)]
pub struct Shown {
    /// The question and whether it was the countdown, and when it was shown.
    last: Option<(String, bool, DateTime<Utc>)>,
}

impl Shown {
    pub fn due(&mut self, p: Option<&UpdatePrompt>, now: DateTime<Utc>) -> bool {
        // Put off, or waiting for the charger: the menu entry says so, nothing pops up.
        let Some(p) = p.filter(|p| p.snoozed_until.is_none()) else {
            self.last = None;
            return false;
        };
        let key = (p.id.clone(), p.countdown_until.is_some());
        let again = match &self.last {
            Some((id, countdown, t)) => {
                (id, *countdown) != (&key.0, key.1)
                    || now < *t
                    || now - *t >= Duration::hours(AGAIN_HOURS)
            }
            None => true,
        };
        if again {
            self.last = Some((key.0, key.1, now));
        }
        again
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::set_language;
    use mdm_core::local::LaterChoice;

    fn asked(now: DateTime<Utc>) -> UpdatePrompt {
        UpdatePrompt {
            id: "a".into(),
            names: vec!["Zoom".into(), "7-Zip".into()],
            deadline: Some(now + Duration::days(3)),
            snoozes_left: 3,
            later: ["one_hour", "tomorrow", "next_week"]
                .map(|k| LaterChoice {
                    kind: k.into(),
                    until: now + Duration::days(1),
                })
                .to_vec(),
            ..UpdatePrompt::default()
        }
    }

    #[test]
    fn words_for_each_state() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set_language("en");
        let now = Utc::now();
        let p = asked(now);
        let v = view(&p, now);
        assert_eq!(v.title, "Updates are ready");
        assert!(v.body.starts_with("Zoom, 7-Zip\nInstalling closes"));
        assert!(v.body.ends_with("You can put it off 3 more times."));
        assert_eq!(v.now.as_deref(), Some("Install now"));
        assert_eq!(v.later[0], ("one_hour".into(), "In 1 hour".into()));
        assert!(v.later[1].1.starts_with("Tomorrow at "));
        assert!(v.later[2].1.contains(':'), "an unknown kind shows its time");
        let restart = UpdatePrompt {
            restart: true,
            others_signed_in: true,
            countdown_until: Some(now + Duration::minutes(15)),
            ..p.clone()
        };
        let v = view(&restart, now);
        assert!(v.countdown && v.later.is_empty());
        assert!(v.body.contains("restarts at") && v.body.contains("Somebody else"));
        assert_eq!(v.now.as_deref(), Some("Restart now"));
        assert_eq!(
            time_left(&restart, now).as_deref(),
            Some("Time left: 15 minutes")
        );
        assert_eq!(time_left(&p, now), None);
        let power = UpdatePrompt {
            restart: true,
            needs_power: Some(30),
            ..UpdatePrompt::default()
        };
        let v = view(&power, now);
        assert!(v.now.is_none() && v.body.contains("30% battery"));
    }

    #[test]
    fn shown_once_then_again_when_it_matters() {
        let now = Utc::now();
        let mut s = Shown::default();
        let p = asked(now);
        assert!(s.due(Some(&p), now));
        assert!(!s.due(Some(&p), now + Duration::hours(1)));
        assert!(s.due(Some(&p), now + Duration::hours(4)));
        let off = UpdatePrompt {
            snoozed_until: Some(now),
            ..p.clone()
        };
        assert!(!s.due(Some(&off), now));
        assert!(s.due(Some(&p), now), "the snooze is over");
        let last = UpdatePrompt {
            countdown_until: Some(now),
            ..p
        };
        assert!(s.due(Some(&last), now));
        assert!(!s.due(None, now));
    }
}
