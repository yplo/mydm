// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the GTK 4 apps (GNOME, Xfce) share.

use crate::{About, Day, Tone};
use chrono::Datelike;
use gtk::prelude::*;
use gtk::{gio, glib, pango};
use mdm_core::local::StoreApp;
use mdm_ui_core::i18n::tr;
use mdm_ui_core::refresh;
use std::rc::Rc;
use std::time::Duration;

/// Run blocking work off the window's thread; `None` when it panicked.
pub async fn off<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    gio::spawn_blocking(f).await.ok()
}

/// The style class of a state.
pub fn class(tone: Tone) -> &'static str {
    match tone {
        Tone::Plain => "dim-label",
        Tone::Good => "success",
        Tone::Attention => "warning",
        Tone::Bad => "error",
    }
}

/// Fetch a picture off this thread and show it.
pub fn draw_icon(image: gtk::Image, get: impl FnOnce() -> Vec<u8> + Send + 'static) {
    let weak = image.downgrade();
    glib::spawn_future_local(async move {
        let bytes = off(get).await.unwrap_or_default();
        if let (Some(i), Some(t)) = (weak.upgrade(), texture(&bytes)) {
            i.set_paintable(Some(&t));
        }
    });
}

pub fn texture(bytes: &[u8]) -> Option<gtk::gdk::Texture> {
    gtk::gdk::Texture::from_bytes(&glib::Bytes::from(bytes)).ok()
}

/// The heading of a day in the history.
pub fn day_title(day: &Day) -> String {
    match day {
        Day::Word(w) => w.clone(),
        Day::Date(d) => {
            glib::DateTime::from_local(d.year(), d.month() as i32, d.day() as i32, 0, 0, 0.0)
                .and_then(|t| t.format("%A, %x"))
                .map(String::from)
                .unwrap_or_else(|_| d.to_string())
        }
    }
}

/// A label that wraps.
pub fn wrapped(text: &str) -> gtk::Label {
    gtk::Label::builder()
        .label(text)
        .wrap(true)
        .wrap_mode(pango::WrapMode::WordChar)
        .xalign(0.0)
        .build()
}

pub fn open_link(link: &str) {
    if let Err(e) = gio::AppInfo::launch_default_for_uri(link, gio::AppLaunchContext::NONE) {
        eprintln!("mydm: {}: {e}", tr("Open"));
    }
}

/// The line that says how a check for changes goes; screen readers read it out.
pub fn check_line() -> gtk::Label {
    gtk::Label::builder()
        .accessible_role(gtk::AccessibleRole::Status)
        .wrap(true)
        .wrap_mode(pango::WrapMode::WordChar)
        .xalign(0.0)
        .visible(false)
        .build()
}

/// Make `button` (**Refresh**, **Sync now**) ask for a check for changes: it is off meanwhile, with
/// a spinner in its place, `line` says how it goes and how it ended, and `over` runs after it. Takes
/// up a check that runs already, so a window can build both anew at any time.
pub fn check_button(button: &gtk::Button, line: &gtk::Label, over: impl Fn() + 'static) {
    let over = Rc::new(over);
    if refresh::shown().is_some() {
        follow_check(button, line, over.clone());
    }
    let line = line.clone();
    button.connect_clicked(move |b| {
        refresh::start();
        follow_check(b, &line, over.clone());
    });
}

fn follow_check(button: &gtk::Button, line: &gtk::Label, over: Rc<dyn Fn()>) {
    let (words, own) = (button.label(), button.child());
    let (button, line) = (button.downgrade(), line.downgrade());
    let mut ran = false;
    let mut show = move || {
        let (Some(b), Some(line)) = (button.upgrade(), line.upgrade()) else {
            return glib::ControlFlow::Break; // drawn anew or closed
        };
        let look = refresh::shown();
        let busy = look.as_ref().is_some_and(|l| l.busy());
        if let (Some(l), true, false) = (&look, busy, ran) {
            let inside = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            let moves = gtk::Settings::default().is_none_or(|s| s.is_gtk_enable_animations());
            if moves {
                inside.append(&gtk::Spinner::builder().spinning(true).build());
            }
            if words.is_some() {
                inside.append(&gtk::Label::new(Some(&l.button)));
            }
            if inside.first_child().is_some() {
                b.set_child(Some(&inside));
            }
            b.set_sensitive(false);
        } else if ran && !busy {
            match &words {
                Some(w) => b.set_label(w),
                None => b.set_child(own.as_ref()),
            }
            b.set_sensitive(true);
            over();
        }
        ran = busy;
        let text = look.as_ref().map_or("", |l| l.text.as_str());
        if line.label() != text {
            line.set_label(text);
        }
        line.set_visible(!text.is_empty());
        let bad = look.as_ref().is_some_and(|l| l.bad());
        line.set_css_classes(&[if bad { "error" } else { "dim-label" }]);
        // A failure stays; another press follows its own check.
        if look.is_none() || bad {
            glib::ControlFlow::Break
        } else {
            glib::ControlFlow::Continue
        }
    };
    if show() == glib::ControlFlow::Continue {
        glib::timeout_add_local(Duration::from_millis(300), show);
    }
}

/// The style class of a tone of `mdm_ui_core::info`.
pub fn tone(t: Option<&str>) -> &'static str {
    match t {
        Some("good") => "success",
        Some("attention") => "warning",
        Some("busy") => "accent",
        _ => "dim-label",
    }
}

/// An app's details: its picture, its name and who makes it, how it stands with its button, the
/// whole description and the facts. Each app puts it into a window of its own style.
pub struct Details {
    pub id: String,
    pub root: gtk::ScrolledWindow,
    pub button: gtk::Button,
    state: gtk::Label,
    bar: gtk::ProgressBar,
    note: gtk::Label,
}

impl Details {
    pub fn new(about: &About, picture: impl FnOnce() -> Vec<u8> + Send + 'static) -> Self {
        let column = |spacing| gtk::Box::new(gtk::Orientation::Vertical, spacing);
        let image = gtk::Image::builder()
            .pixel_size(96)
            .valign(gtk::Align::Start)
            .accessible_role(gtk::AccessibleRole::Presentation)
            .build();
        draw_icon(image.clone(), picture);
        let name = wrapped(&about.name);
        name.set_css_classes(&["title-2"]);
        let line = wrapped(&about.line);
        line.set_css_classes(&["dim-label"]);
        line.set_visible(!about.line.is_empty());
        let state = wrapped("");
        let note = wrapped("");
        note.set_visible(false);
        let bar = gtk::ProgressBar::builder().visible(false).build();
        let button = gtk::Button::builder()
            .halign(gtk::Align::Start)
            .margin_top(6)
            .visible(false)
            .build();
        let words = column(6);
        words.set_hexpand(true);
        words.append(&name);
        words.append(&line);
        words.append(&state);
        words.append(&note);
        words.append(&bar);
        words.append(&button);
        let top = gtk::Box::new(gtk::Orientation::Horizontal, 18);
        top.append(&image);
        top.append(&words);

        let all = column(18);
        all.set_margin_top(18);
        all.set_margin_bottom(24);
        all.set_margin_start(24);
        all.set_margin_end(24);
        all.append(&top);
        if !about.description.is_empty() {
            // A label shows plain text unless told to read markup.
            let text = wrapped(&about.description);
            text.set_selectable(true);
            all.append(&text);
        }
        let grid = gtk::Grid::builder()
            .column_spacing(18)
            .row_spacing(6)
            .build();
        let mut rows = 0;
        let mut fact = |what: &str, value: &gtk::Widget| {
            let l = gtk::Label::builder()
                .label(what)
                .css_classes(["dim-label"])
                .xalign(0.0)
                .valign(gtk::Align::Start)
                .build();
            value.update_relation(&[gtk::accessible::Relation::LabelledBy(&[l.upcast_ref()])]);
            grid.attach(&l, 0, rows, 1, 1);
            grid.attach(value, 1, rows, 1, 1);
            rows += 1;
        };
        for (what, value) in &about.facts {
            let v = wrapped(value);
            v.set_selectable(true);
            fact(what, v.upcast_ref());
        }
        if let Some(w) = &about.website {
            let link = gtk::Label::builder()
                .label(format!(
                    "<a href=\"{0}\">{0}</a>",
                    glib::markup_escape_text(w)
                ))
                .use_markup(true)
                .wrap(true)
                .wrap_mode(pango::WrapMode::WordChar)
                .xalign(0.0)
                .build();
            fact(&tr("Website"), link.upcast_ref());
        }
        all.append(&grid);
        let root = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .focusable(true)
            .child(&all)
            .build();
        root.update_property(&[gtk::accessible::Property::Label(&about.name)]);
        Details {
            id: about.id.clone(),
            root,
            button,
            state,
            bar,
            note,
        }
    }

    /// How it stands, in the app's own style class for the tone.
    pub fn say(&self, words: &str, class: &str, note: Option<&str>) {
        self.state.set_label(words);
        self.state.set_css_classes(&[class]);
        self.state.set_visible(!words.is_empty());
        self.note.set_label(note.unwrap_or_default());
        self.note.set_visible(note.is_some());
    }

    pub fn offer(&self, label: Option<&str>) {
        self.button.set_label(label.unwrap_or_default());
        self.button.set_visible(label.is_some());
    }

    /// An app of the store as it is now.
    pub fn set(&self, a: &StoreApp, class: impl Fn(Tone) -> &'static str) {
        let (words, tone) = crate::state_line(a);
        self.say(&words, class(tone), None);
        self.offer(crate::action(a).as_deref());
        let installing = crate::installing(a);
        self.bar.set_visible(installing);
        if installing {
            match a.progress.as_ref().and_then(|p| p.percent()) {
                Some(n) => self.bar.set_fraction(f64::from(n) / 100.0),
                None => self.bar.pulse(),
            }
        }
    }
}

/// Escape closes the window.
pub fn escape_closes(w: &impl IsA<gtk::Widget>) {
    let keys = gtk::ShortcutController::new();
    keys.add_shortcut(gtk::Shortcut::new(
        gtk::ShortcutTrigger::parse_string("Escape"),
        gtk::ShortcutAction::parse_string("action(window.close)"),
    ));
    w.add_controller(keys);
}
