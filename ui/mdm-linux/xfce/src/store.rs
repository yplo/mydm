// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The App Store window: search and buttons above, filters and categories in a sidebar, and one
//! row per app. More apps load while scrolling.

use crate::look::{class, dress, icon, icon_button};
use gtk::glib;
use gtk::prelude::*;
use mdm_core::local::StoreApp;
use mdm_core::store::{CatalogApp, HistoryEntry, StoreFilter, StorePage};
use mdm_linux_common as common;
use mdm_linux_common::gtk4::{day_title, draw_icon, off, texture, wrapped};
use mdm_linux_common::{View, PAGE};
use mdm_ui_core::about;
use mdm_ui_core::i18n::{tr, trf};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

const FILTERS: [(&str, &str, Option<StoreFilter>); 4] = [
    ("All", "app", None),
    ("Installed", "status", Some(StoreFilter::Installed)),
    ("Available", "update", Some(StoreFilter::Available)),
    ("Updates", "sync", Some(StoreFilter::Updates)),
];

/// A line of the sidebar.
#[derive(Debug, Clone, PartialEq)]
enum Place {
    Filter(usize),
    Category(String),
    Unapproved,
    History,
}

struct AppRow {
    id: String,
    name: String,
    /// It waits for a restart, which the button starts.
    restart: Cell<bool>,
    about: gtk::Label,
    description: gtk::Label,
    state: gtk::Label,
    bar: gtk::ProgressBar,
    button: gtk::Button,
}

struct Store {
    window: gtk::ApplicationWindow,
    side: gtk::ListBox,
    /// What the sidebar shows: each place, its name and its count.
    places: RefCell<Vec<(Place, String, u32)>>,
    place: RefCell<Place>,
    /// While the code itself changes the sidebar.
    filling: Cell<bool>,
    note: gtk::Label,
    /// What went wrong or was done, below the list.
    said: gtk::Label,
    saying: gtk::Revealer,
    list: gtk::ListBox,
    content: gtk::Stack,
    empty: gtk::Label,
    rows: RefCell<Vec<Rc<AppRow>>>,
    query: RefCell<String>,
    icon_set: RefCell<Option<String>>,
    loaded: Cell<u32>,
    total: Cell<u32>,
    /// Counts loads, so a late answer to an earlier question is dropped.
    turn: Cell<u32>,
    timer: RefCell<Option<glib::SourceId>>,
}

pub fn open(app: &gtk::Application, query: &str) {
    let search = gtk::SearchEntry::builder()
        .placeholder_text(tr("Search apps"))
        .text(query)
        .hexpand(true)
        .build();
    let refresh = icon_button("sync", &tr("Refresh"));
    let info = icon_button("info", &tr("About MyDM"));
    let tools = gtk::Box::builder()
        .spacing(6)
        .margin_top(6)
        .margin_bottom(6)
        .margin_start(6)
        .margin_end(6)
        .build();
    tools.append(&search);
    tools.append(&refresh);
    tools.append(&info);

    let side = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::Browse)
        .css_classes(["navigation-sidebar", "mydm-side"])
        .build();
    side.update_property(&[gtk::accessible::Property::Label(&tr("Categories"))]);
    let side_scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .width_request(190)
        .child(&side)
        .build();

    let note = wrapped("");
    note.set_visible(false);
    let said = wrapped("");
    let saying = gtk::Revealer::builder().child(&said).build();
    for l in [&note, &said] {
        l.set_margin_top(6);
        l.set_margin_bottom(6);
        l.set_margin_start(12);
        l.set_margin_end(12);
    }
    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .show_separators(true)
        .css_classes(["mydm-list"])
        .build();
    let empty = wrapped("");
    empty.set_css_classes(&["title-4", "dim-label"]);
    empty.set_xalign(0.5);
    empty.set_justify(gtk::Justification::Center);
    let wait = gtk::Spinner::builder()
        .spinning(true)
        .width_request(32)
        .height_request(32)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .build();
    let scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&list)
        .build();
    let content = gtk::Stack::builder().vexpand(true).hexpand(true).build();
    content.add_named(&wait, Some("wait"));
    content.add_named(&scroll, Some("list"));
    content.add_named(&empty, Some("empty"));
    let right = gtk::Box::new(gtk::Orientation::Vertical, 0);
    right.append(&note);
    right.append(&content);
    right.append(&saying);

    let below = gtk::Paned::builder()
        .start_child(&side_scroll)
        .end_child(&right)
        .resize_start_child(false)
        .shrink_start_child(false)
        .shrink_end_child(false)
        .vexpand(true)
        .build();
    let all = gtk::Box::new(gtk::Orientation::Vertical, 0);
    all.append(&tools);
    all.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
    all.append(&below);
    let window = gtk::ApplicationWindow::builder()
        .application(app)
        .title(tr("App Store"))
        .default_width(900)
        .default_height(680)
        .child(&all)
        .build();
    search.set_key_capture_widget(Some(&window));

    let s = Rc::new(Store {
        window,
        side,
        places: RefCell::default(),
        place: RefCell::new(Place::Filter(0)),
        filling: Cell::new(false),
        note,
        said,
        saying,
        list,
        content,
        empty,
        rows: RefCell::default(),
        query: RefCell::new(query.trim().to_string()),
        icon_set: RefCell::default(),
        loaded: Cell::new(0),
        total: Cell::new(0),
        turn: Cell::new(0),
        timer: RefCell::default(),
    });

    let weak = Rc::downgrade(&s);
    s.side.connect_row_selected(move |_, row| {
        let (Some(s), Some(row)) = (weak.upgrade(), row) else {
            return;
        };
        if s.filling.get() {
            return;
        }
        let place = s
            .places
            .borrow()
            .get(row.index() as usize)
            .map(|p| p.0.clone());
        if let Some(p) = place.filter(|p| *p != *s.place.borrow()) {
            *s.place.borrow_mut() = p;
            s.reload();
        }
    });
    // "Categories" above the first of them.
    let weak = Rc::downgrade(&s);
    s.side.set_header_func(move |row, _| {
        let Some(s) = weak.upgrade() else { return };
        let places = s.places.borrow();
        let first = places
            .iter()
            .position(|p| matches!(p.0, Place::Category(_)));
        if first != Some(row.index() as usize) {
            row.set_header(gtk::Widget::NONE);
        } else if row.header().is_none() {
            let h = wrapped(&tr("Categories"));
            h.set_css_classes(&["heading", "dim-label"]);
            h.set_margin_top(12);
            h.set_margin_bottom(3);
            h.set_margin_start(9);
            row.set_header(Some(&h));
        }
    });
    let weak = Rc::downgrade(&s);
    search.connect_search_changed(move |e| {
        let Some(s) = weak.upgrade() else { return };
        let text = e.text().trim().to_string();
        if *s.query.borrow() != text {
            *s.query.borrow_mut() = text;
            s.reload();
        }
    });
    let weak = Rc::downgrade(&s);
    refresh.connect_clicked(move |_| {
        if let Some(s) = weak.upgrade() {
            s.reload();
        }
    });
    let weak = Rc::downgrade(&s);
    info.connect_clicked(move |_| {
        if let Some(s) = weak.upgrade() {
            about_window(&s.window);
        }
    });
    let weak = Rc::downgrade(&s);
    scroll.connect_edge_reached(move |_, edge| {
        if let (Some(s), gtk::PositionType::Bottom) = (weak.upgrade(), edge) {
            s.more();
        }
    });
    // The window keeps the store alive, and closing it stops the timer.
    let keep = RefCell::new(Some(s.clone()));
    s.window.connect_close_request(move |_| {
        if let Some(s) = keep.borrow_mut().take() {
            s.next_turn();
        }
        glib::Propagation::Proceed
    });
    s.fill_side(&StorePage::default());
    s.reload();
    dress(&s.window);
    s.window.present();
}

impl Store {
    fn say(self: &Rc<Self>, text: &str) {
        self.said.set_label(text);
        self.saying.set_reveal_child(true);
        let (weak, text) = (Rc::downgrade(self), text.to_string());
        glib::timeout_add_seconds_local_once(8, move || {
            if let Some(s) = weak.upgrade().filter(|s| s.said.label() == text) {
                s.saying.set_reveal_child(false);
            }
        });
    }

    fn show_empty(&self, title: &str) {
        self.empty.set_label(title);
        self.content.set_visible_child_name("empty");
    }

    fn next_turn(&self) -> u32 {
        self.turn.set(self.turn.get() + 1);
        if let Some(t) = self.timer.borrow_mut().take() {
            t.remove();
        }
        self.turn.get()
    }

    fn unapproved(&self) -> bool {
        *self.place.borrow() == Place::Unapproved
    }

    fn in_history(&self) -> bool {
        *self.place.borrow() == Place::History
    }

    fn view(&self) -> View {
        let place = self.place.borrow();
        View {
            query: self.query.borrow().clone(),
            category: match &*place {
                Place::Category(c) => Some(c.clone()),
                _ => None,
            },
            filter: match &*place {
                Place::Filter(i) => FILTERS[*i].2,
                _ => None,
            },
        }
    }

    /// Ask again from the start.
    fn reload(self: &Rc<Self>) {
        let history = self.in_history();
        self.note.set_visible(history || self.unapproved());
        if history {
            self.note.set_label(&common::history_note());
            self.load_history(PAGE);
        } else if self.unapproved() {
            self.note.set_label(&tr(
                "These apps aren't approved for this device. You can ask IT for one.",
            ));
            self.clear();
            self.content.set_visible_child_name("wait");
            self.load_catalog(0);
        } else {
            self.load(PAGE);
        }
    }

    /// The first `limit` apps of the view; what is shown stays until the answer is there.
    fn load(self: &Rc<Self>, limit: u32) {
        let turn = self.next_turn();
        let view = self.view();
        let s = self.clone();
        glib::spawn_future_local(async move {
            let asked = view.clone();
            let got = off(move || common::list_from_start(&view, limit))
                .await
                .unwrap_or_else(|| Err(tr("The store can't reach the MyDM agent.")));
            if s.turn.get() != turn {
                return;
            }
            let p = match got {
                Ok(p) => p,
                Err(e) => {
                    s.clear();
                    s.show_empty(&e);
                    return;
                }
            };
            *s.icon_set.borrow_mut() = p.icon_set.clone();
            s.fill_side(&p);
            s.total.set(p.total);
            s.loaded.set(p.apps.len() as u32);
            if p.apps.is_empty() {
                s.clear();
                s.show_empty(&common::nothing(&p, &asked));
                return;
            }
            s.show(p.apps);
        });
    }

    /// What was installed, updated and removed, newest first, under its day.
    fn load_history(self: &Rc<Self>, limit: u32) {
        let turn = self.next_turn();
        let query = self.query.borrow().clone();
        let s = self.clone();
        glib::spawn_future_local(async move {
            let asked = query.clone();
            let got = off(move || common::history(&query, limit))
                .await
                .unwrap_or_else(|| Err(tr("The store can't reach the MyDM agent.")));
            if s.turn.get() != turn {
                return;
            }
            // Further changes go below those shown, so the list doesn't jump.
            let shown = if limit > PAGE {
                s.loaded.get() as usize
            } else {
                0
            };
            if shown == 0 {
                s.clear();
            }
            match got {
                Err(e) => s.show_empty(&e),
                Ok((items, _)) if items.is_empty() => s.show_empty(&common::no_history(&asked)),
                Ok((items, total)) => {
                    s.loaded.set(items.len() as u32);
                    s.total.set(total);
                    for (i, e) in items.iter().enumerate().skip(shown) {
                        let day = common::history_day(e);
                        if i == 0 || common::history_day(&items[i - 1]) != day {
                            s.add_day(&day_title(&day));
                        }
                        s.add_change(e);
                    }
                    s.content.set_visible_child_name("list");
                }
            }
        });
    }

    fn add_day(&self, title: &str) {
        let l = wrapped(title);
        l.add_css_class("heading");
        l.set_margin_top(12);
        l.set_margin_bottom(3);
        l.set_margin_start(12);
        let row = gtk::ListBoxRow::builder()
            .activatable(false)
            .focusable(false)
            .child(&l)
            .build();
        self.list.append(&row);
    }

    fn add_change(&self, e: &HistoryEntry) {
        let (r, image) = self.add(&e.id, &e.name);
        let (of, set) = (e.clone(), self.icon_set.borrow().clone());
        draw_icon(image, move || common::history_icon(&of, set.as_deref()));
        r.words(&common::history_about(e), None);
        let (words, tone) = common::history_line(e);
        r.state.set_label(&words);
        r.state.set_css_classes(&[class(tone)]);
    }

    fn fill_side(&self, p: &StorePage) {
        let c = &p.counts;
        let mut places: Vec<_> = FILTERS
            .iter()
            .zip([c.all, c.installed, c.available, c.updates])
            .enumerate()
            .map(|(i, (f, n))| (Place::Filter(i), tr(f.0), n))
            .collect();
        places.push((Place::History, tr("History"), 0));
        if p.unapproved_allowed {
            places.push((Place::Unapproved, tr("Unapproved apps"), 0));
        }
        places.extend(
            p.categories
                .iter()
                .map(|c| (Place::Category(c.name.clone()), c.name.clone(), c.count)),
        );
        if *self.places.borrow() == places {
            return;
        }
        self.filling.set(true);
        *self.places.borrow_mut() = places;
        while let Some(r) = self.side.first_child() {
            self.side.remove(&r);
        }
        for (place, name, count) in self.places.borrow().iter() {
            let line = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            match place {
                Place::Filter(i) => line.append(&icon(FILTERS[*i].1)),
                Place::Unapproved => line.append(&icon("tag")),
                Place::History => line.append(&icon("clock")),
                Place::Category(_) => {}
            }
            let l = gtk::Label::builder()
                .label(name)
                .ellipsize(gtk::pango::EllipsizeMode::End)
                .xalign(0.0)
                .hexpand(true)
                .build();
            line.append(&l);
            if *count > 0 {
                let n = gtk::Label::new(Some(&count.to_string()));
                n.add_css_class("dim-label");
                line.append(&n);
            }
            let row = gtk::ListBoxRow::builder().child(&line).build();
            self.side.append(&row);
            if *place == *self.place.borrow() {
                self.side.select_row(Some(&row));
            }
        }
        self.side.invalidate_headers();
        self.filling.set(false);
    }

    fn clear(&self) {
        self.rows.borrow_mut().clear();
        while let Some(r) = self.list.first_child() {
            self.list.remove(&r);
        }
    }

    /// Show these apps: rows already there are updated in place, so nothing jumps or loses focus.
    fn show(self: &Rc<Self>, apps: Vec<StoreApp>) {
        let busy = apps.iter().any(common::installing);
        let same = {
            let rows = self.rows.borrow();
            rows.len() == apps.len() && rows.iter().zip(&apps).all(|(r, a)| r.id == a.id)
        };
        if !same {
            self.clear();
            for a in &apps {
                let set = self.icon_set.borrow().clone();
                let (r, image) = self.add(&a.id, &a.name);
                let of = a.clone();
                draw_icon(image, move || common::icon(&of, set.as_deref()));
                let (weak, of) = (Rc::downgrade(self), Rc::downgrade(&r));
                r.button.connect_clicked(move |_| {
                    if let (Some(s), Some(r)) = (weak.upgrade(), of.upgrade()) {
                        s.install(&r);
                    }
                });
                self.rows.borrow_mut().push(r);
            }
        }
        for (r, a) in self.rows.borrow().iter().zip(&apps) {
            r.set(a);
        }
        self.content.set_visible_child_name("list");
        if busy {
            // Look again shortly, so the bars move.
            let weak = Rc::downgrade(self);
            let id = glib::timeout_add_local_once(Duration::from_secs(1), move || {
                if let Some(s) = weak.upgrade() {
                    s.timer.borrow_mut().take();
                    s.load(s.loaded.get().max(PAGE));
                }
            });
            *self.timer.borrow_mut() = Some(id);
        }
    }

    /// An empty row at the end of the list, and its picture.
    fn add(&self, id: &str, name: &str) -> (Rc<AppRow>, gtk::Image) {
        let image = gtk::Image::builder().pixel_size(48).build();
        let title = wrapped(name);
        title.add_css_class("heading");
        let about = wrapped("");
        about.set_css_classes(&["dim-label", "caption"]);
        let description = wrapped("");
        description.set_lines(2);
        description.set_ellipsize(gtk::pango::EllipsizeMode::End);
        let words = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .hexpand(true)
            .valign(gtk::Align::Center)
            .build();
        words.append(&title);
        words.append(&about);
        words.append(&description);
        let state = gtk::Label::builder()
            .xalign(1.0)
            .wrap(true)
            .natural_wrap_mode(gtk::NaturalWrapMode::None)
            .max_width_chars(28)
            .build();
        let bar = gtk::ProgressBar::builder()
            .width_request(140)
            .visible(false)
            .build();
        let side = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .valign(gtk::Align::Center)
            .build();
        side.append(&state);
        side.append(&bar);
        let button = gtk::Button::builder()
            .valign(gtk::Align::Center)
            .visible(false)
            .build();
        let line = gtk::Box::builder()
            .spacing(12)
            .margin_top(9)
            .margin_bottom(9)
            .margin_start(12)
            .margin_end(12)
            .build();
        line.append(&image);
        line.append(&words);
        line.append(&side);
        line.append(&button);
        let row = gtk::ListBoxRow::builder()
            .activatable(false)
            .focusable(false)
            .child(&line)
            .build();
        self.list.append(&row);
        let r = AppRow {
            id: id.into(),
            name: name.into(),
            restart: Cell::new(false),
            about,
            description,
            state,
            bar,
            button,
        };
        (Rc::new(r), image)
    }

    /// Restart the computer, once the person said yes; once more when others are signed in too.
    fn restart(self: &Rc<Self>, others: bool) {
        let (title, body) = mdm_ui_core::text::restart_question(others);
        let d = gtk::MessageDialog::builder()
            .transient_for(&self.window)
            .modal(true)
            .text(title)
            .secondary_text(body)
            .build();
        d.add_button(&tr("Cancel"), gtk::ResponseType::Cancel);
        d.add_button(&tr("Restart now"), gtk::ResponseType::Accept)
            .add_css_class("destructive-action");
        d.set_default_response(gtk::ResponseType::Cancel);
        let weak = Rc::downgrade(self);
        d.connect_response(move |d, answer| {
            d.close();
            let (Some(s), gtk::ResponseType::Accept) = (weak.upgrade(), answer) else {
                return;
            };
            glib::spawn_future_local(async move {
                match off(move || common::restart(others)).await {
                    Some(Ok(true)) => s.restart(true),
                    Some(Ok(false)) => s.say(&tr("Restarting…")),
                    Some(Err(e)) => s.say(&e),
                    None => {}
                }
            });
        });
        d.present();
    }

    fn install(self: &Rc<Self>, r: &Rc<AppRow>) {
        if r.restart.get() {
            return self.restart(false);
        }
        r.button.set_sensitive(false);
        let (s, r, id) = (self.clone(), r.clone(), r.id.clone());
        glib::spawn_future_local(async move {
            if let Some(Err(e)) = off(move || common::install(&id)).await {
                s.say(&trf("Failed: {reason}", &[("reason", &e)]));
            }
            r.button.set_sensitive(true);
            if !s.unapproved() && !s.in_history() {
                s.load(s.loaded.get().max(PAGE));
            }
        });
    }

    /// The next page, when the person scrolled to the end.
    fn more(self: &Rc<Self>) {
        if self.loaded.get() >= self.total.get() {
            return;
        }
        if self.in_history() {
            self.load_history(self.loaded.get() + PAGE);
        } else if self.unapproved() {
            self.load_catalog(self.loaded.get());
        } else {
            self.load(self.loaded.get() + PAGE);
        }
    }

    fn load_catalog(self: &Rc<Self>, offset: u32) {
        let turn = self.next_turn();
        let query = self.query.borrow().clone();
        let s = self.clone();
        glib::spawn_future_local(async move {
            let got = off(move || common::catalog(&query, offset)).await;
            if s.turn.get() != turn {
                return;
            }
            match got.unwrap_or_else(|| Err("?".into())) {
                Err(e) => s.show_empty(&trf(
                    "Unapproved apps can't be listed right now: {reason}",
                    &[("reason", &e)],
                )),
                Ok((items, _)) if items.is_empty() && offset == 0 => {
                    s.show_empty(&tr("No apps match."))
                }
                Ok((items, total)) => {
                    s.loaded.set(offset + items.len() as u32);
                    s.total.set(total);
                    for c in items {
                        s.add_catalog(c);
                    }
                    s.content.set_visible_child_name("list");
                }
            }
        });
    }

    fn add_catalog(self: &Rc<Self>, c: CatalogApp) {
        let (r, image) = self.add(&c.package_id, &c.name);
        let (set, name) = (self.icon_set.borrow().clone(), c.name.clone());
        draw_icon(image, move || {
            common::category_icon(&name, None, set.as_deref())
        });
        r.words(&common::catalog_line(&c), c.description.as_deref());
        if let Some((words, tone)) = common::request_line(&c) {
            r.state.set_label(&words);
            r.state.set_css_classes(&[class(tone)]);
            r.state
                .set_tooltip_text(common::request_note(&c).as_deref());
        }
        if common::can_request(&c) {
            r.offer(&tr("Request"));
            let (weak, button) = (Rc::downgrade(self), r.button.clone());
            button.connect_clicked(move |_| {
                if let Some(s) = weak.upgrade() {
                    s.ask(c.clone(), r.clone());
                }
            });
        }
    }

    /// Ask IT for an app, with an optional reason.
    fn ask(self: &Rc<Self>, c: CatalogApp, r: Rc<AppRow>) {
        let reason = gtk::Entry::builder()
            .placeholder_text(tr("Why do you need it? (optional)"))
            .max_length(mdm_core::store::MAX_REASON as i32)
            .activates_default(true)
            .build();
        let cancel = gtk::Button::with_label(&tr("Cancel"));
        let send = gtk::Button::builder()
            .label(tr("Send request"))
            .css_classes(["suggested-action"])
            .build();
        let bar = gtk::Box::builder()
            .spacing(6)
            .halign(gtk::Align::End)
            .build();
        bar.append(&cancel);
        bar.append(&send);
        let all = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        all.append(&reason);
        all.append(&bar);
        let d = gtk::Window::builder()
            .transient_for(&self.window)
            .modal(true)
            .resizable(false)
            .default_width(400)
            .title(trf("Request {name}", &[("name", &c.name)]))
            .child(&all)
            .default_widget(&send)
            .build();
        let keys = gtk::ShortcutController::new();
        keys.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string("Escape"),
            gtk::ShortcutAction::parse_string("action(window.close)"),
        ));
        d.add_controller(keys);
        let of = d.downgrade();
        cancel.connect_clicked(move |_| {
            if let Some(d) = of.upgrade() {
                d.close();
            }
        });
        let (weak, of) = (Rc::downgrade(self), d.downgrade());
        send.connect_clicked(move |_| {
            let (Some(s), Some(d)) = (weak.upgrade(), of.upgrade()) else {
                return;
            };
            let (c, r, why) = (c.clone(), r.clone(), reason.text().to_string());
            d.close();
            glib::spawn_future_local(async move {
                match off(move || common::ask(&c, &why)).await {
                    Some(Ok(())) => {
                        s.say(&tr("Request sent. IT will look at it."));
                        r.state.set_label(&tr("Requested"));
                        r.state.set_css_classes(&[class(common::Tone::Attention)]);
                        r.state.set_tooltip_text(None);
                        r.button.set_visible(false);
                    }
                    Some(Err(e)) => s.say(&trf("Couldn't send: {reason}", &[("reason", &e)])),
                    None => {}
                }
            });
        });
        d.present();
    }
}

impl AppRow {
    fn words(&self, about: &str, description: Option<&str>) {
        for (l, text) in [
            (&self.about, about),
            (&self.description, description.unwrap_or_default()),
        ] {
            l.set_label(text);
            l.set_visible(!text.is_empty());
        }
    }

    fn offer(&self, label: &str) {
        self.button.set_label(label);
        self.button.set_visible(true);
        // The same word on every row says little to a screen reader.
        self.button
            .update_property(&[gtk::accessible::Property::Label(&format!(
                "{label}: {}",
                self.name
            ))]);
    }

    fn set(&self, a: &StoreApp) {
        let (words, tone) = common::state_line(a);
        self.state.set_label(&words);
        self.state.set_css_classes(&[class(tone)]);
        self.words(&common::meta_line(a), a.description.as_deref());
        self.restart.set(a.restart.is_some());
        let installing = common::installing(a);
        self.bar.set_visible(installing);
        if installing {
            match a.progress.as_ref().and_then(|p| p.percent()) {
                Some(n) => self.bar.set_fraction(f64::from(n) / 100.0),
                None => self.bar.pulse(),
            }
        }
        match common::action(a) {
            Some(label) => self.offer(&label),
            None => self.button.set_visible(false),
        }
    }
}

/// About MyDM (NOTICE: legal notices name MyDM with its link).
fn about_window(parent: &gtk::ApplicationWindow) {
    let d = gtk::AboutDialog::builder()
        .transient_for(parent)
        .modal(true)
        .program_name("MyDM")
        .version(about::VERSION)
        .copyright(about::COPYRIGHT)
        .license_type(gtk::License::Lgpl30Only)
        .website(about::PROJECT_URL)
        .website_label(tr("Source code and license on GitHub"))
        .build();
    d.set_logo(texture(include_bytes!("../../../assets/mydm-128.png")).as_ref());
    d.present();
}
