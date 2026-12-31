// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The App Store window: All, Installed, Available, Updates and History in the header bar, search, a
//! list of categories, and one row per app. More apps load while scrolling.

use adw::prelude::*;
use gtk::glib;
use mdm_core::local::{StoreApp, StoreState};
use mdm_core::store::{CatalogApp, HistoryEntry, StoreFilter};
use mdm_linux_common as common;
use mdm_linux_common::gtk4::{
    check_button, check_line, class, day_title, draw_icon, escape_closes, off, Details,
};
use mdm_linux_common::{View, PAGE};
use mdm_ui_core::about;
use mdm_ui_core::i18n::{tr, trf};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

const FILTERS: [(&str, &str, &str, Option<StoreFilter>); 5] = [
    ("all", "All", "view-grid-symbolic", None),
    (
        "installed",
        "Installed",
        "object-select-symbolic",
        Some(StoreFilter::Installed),
    ),
    (
        "available",
        "Available",
        "folder-download-symbolic",
        Some(StoreFilter::Available),
    ),
    (
        "updates",
        "Updates",
        "software-update-available-symbolic",
        Some(StoreFilter::Updates),
    ),
    (HISTORY, "History", "document-open-recent-symbolic", None),
];
const HISTORY: &str = "history";

struct AppRow {
    app: RefCell<StoreApp>,
    row: adw::ActionRow,
    state: gtk::Label,
    bar: gtk::ProgressBar,
    button: gtk::Button,
}

struct Store {
    window: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    stack: adw::ViewStack,
    pages: Vec<adw::ViewStackPage>,
    search: gtk::SearchEntry,
    bar: gtk::SearchBar,
    categories: gtk::DropDown,
    names: RefCell<Vec<Option<String>>>,
    unapproved: gtk::ToggleButton,
    note: gtk::Label,
    /// **Install all updates**, over All and Updates while the agent counts some.
    update_all: gtk::Button,
    list: gtk::ListBox,
    /// The history: a group for each day.
    days: gtk::Box,
    content: gtk::Stack,
    empty: adw::StatusPage,
    rows: RefCell<Vec<Rc<AppRow>>>,
    /// The open window with an app's details.
    details: RefCell<Option<Rc<Details>>>,
    view: RefCell<View>,
    icon_set: RefCell<Option<String>>,
    loaded: Cell<u32>,
    total: Cell<u32>,
    /// Counts loads, so a late answer to an earlier question is dropped.
    turn: Cell<u32>,
    /// While the code itself changes the category list.
    filling: Cell<bool>,
    timer: RefCell<Option<glib::SourceId>>,
}

pub fn open(app: &adw::Application, query: &str) {
    let stack = adw::ViewStack::new();
    let pages = FILTERS
        .iter()
        .map(|(id, title, icon, _)| {
            // The pages only name the filter; one list below shows the apps.
            stack.add_titled_with_icon(&gtk::Box::default(), Some(id), &tr(title), icon)
        })
        .collect();
    stack.set_visible(false);
    let switcher = adw::ViewSwitcherTitle::builder()
        .stack(&stack)
        .title(tr("App Store"))
        .build();
    let narrow = adw::ViewSwitcherBar::builder().stack(&stack).build();
    switcher
        .bind_property("title-visible", &narrow, "reveal")
        .sync_create()
        .build();

    let find = gtk::ToggleButton::builder()
        .icon_name("system-search-symbolic")
        .tooltip_text(tr("Search apps"))
        .build();
    let refresh = gtk::Button::builder()
        .icon_name("view-refresh-symbolic")
        .tooltip_text(tr("Refresh"))
        .build();
    let info = gtk::Button::builder()
        .icon_name("help-about-symbolic")
        .tooltip_text(tr("About MyDM"))
        .build();
    let header = adw::HeaderBar::builder().title_widget(&switcher).build();
    header.pack_start(&find);
    header.pack_end(&info);
    header.pack_end(&refresh);

    let search = gtk::SearchEntry::builder()
        .placeholder_text(tr("Search apps"))
        .hexpand(true)
        .build();
    let bar = gtk::SearchBar::builder()
        .child(
            &adw::Clamp::builder()
                .maximum_size(480)
                .child(&search)
                .build(),
        )
        .build();
    bar.connect_entry(&search);
    bar.bind_property("search-mode-enabled", &find, "active")
        .bidirectional()
        .sync_create()
        .build();

    let categories = gtk::DropDown::from_strings(&[&tr("All categories")]);
    categories.set_visible(false);
    categories.update_property(&[gtk::accessible::Property::Label(&tr("Categories"))]);
    let unapproved = gtk::ToggleButton::builder()
        .label(tr("Show unapproved apps"))
        .visible(false)
        .halign(gtk::Align::End)
        .hexpand(true)
        .build();
    let tools = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    tools.append(&categories);
    tools.append(&unapproved);
    let note = gtk::Label::builder()
        .css_classes(["dim-label"])
        .wrap(true)
        .xalign(0.0)
        .visible(false)
        .build();
    let update_all = gtk::Button::builder()
        .css_classes(["suggested-action", "pill"])
        .halign(gtk::Align::Start)
        .visible(false)
        .build();
    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .valign(gtk::Align::Start)
        .build();
    let column = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_top(18)
        .margin_bottom(24)
        .margin_start(12)
        .margin_end(12)
        .build();
    let empty = adw::StatusPage::builder()
        .icon_name("system-software-install-symbolic")
        .vexpand(true)
        .build();
    let spinner = gtk::Spinner::builder()
        .spinning(true)
        .width_request(32)
        .height_request(32)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .vexpand(true)
        .build();
    let content = gtk::Stack::builder().vhomogeneous(false).build();
    content.add_named(&spinner, Some("wait"));
    content.add_named(&list, Some("list"));
    content.add_named(&empty, Some("empty"));
    let days = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(18)
        .valign(gtk::Align::Start)
        .build();
    content.add_named(&days, Some(HISTORY));
    let said = check_line();
    column.append(&said);
    column.append(&tools);
    column.append(&note);
    column.append(&update_all);
    column.append(&content);
    let scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .child(
            &adw::Clamp::builder()
                .maximum_size(860)
                .child(&column)
                .build(),
        )
        .build();
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&scroll));

    let all = gtk::Box::new(gtk::Orientation::Vertical, 0);
    all.append(&header);
    all.append(&bar);
    all.append(&stack);
    all.append(&toasts);
    all.append(&narrow);
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title(tr("App Store"))
        .default_width(940)
        .default_height(720)
        .content(&all)
        .build();
    bar.set_key_capture_widget(Some(&window));

    let s = Rc::new(Store {
        window,
        toasts,
        stack,
        pages,
        search,
        bar,
        categories,
        names: RefCell::new(vec![None]),
        unapproved,
        note,
        update_all,
        list,
        days,
        content,
        empty,
        rows: RefCell::default(),
        details: RefCell::default(),
        view: RefCell::new(View {
            query: query.to_string(),
            ..Default::default()
        }),
        icon_set: RefCell::default(),
        loaded: Cell::new(0),
        total: Cell::new(0),
        turn: Cell::new(0),
        filling: Cell::new(false),
        timer: RefCell::default(),
    });
    if !query.is_empty() {
        s.search.set_text(query);
        s.bar.set_search_mode(true);
    }

    let weak = Rc::downgrade(&s);
    s.stack.connect_visible_child_name_notify(move |st| {
        let Some(s) = weak.upgrade() else { return };
        let name = st.visible_child_name().unwrap_or_default();
        s.view.borrow_mut().filter = FILTERS.iter().find(|f| f.0 == name).and_then(|f| f.3);
        // A page of the store proper: leaves the unapproved apps.
        s.unapproved.set_active(false);
        s.reload();
    });
    let weak = Rc::downgrade(&s);
    s.search.connect_search_changed(move |e| {
        let Some(s) = weak.upgrade() else { return };
        let text = e.text().trim().to_string();
        if s.view.borrow().query != text {
            s.view.borrow_mut().query = text;
            s.reload();
        }
    });
    let weak = Rc::downgrade(&s);
    s.categories.connect_selected_notify(move |d| {
        let Some(s) = weak.upgrade() else { return };
        if s.filling.get() {
            return;
        }
        let c = s
            .names
            .borrow()
            .get(d.selected() as usize)
            .cloned()
            .flatten();
        s.view.borrow_mut().category = c;
        s.reload();
    });
    let weak = Rc::downgrade(&s);
    s.unapproved.connect_toggled(move |_| {
        if let Some(s) = weak.upgrade() {
            s.reload();
        }
    });
    let weak = Rc::downgrade(&s);
    // The list comes again once the agent has read the policy.
    check_button(&refresh, &said, move || {
        if let Some(s) = weak.upgrade() {
            s.reload();
        }
    });
    let weak = Rc::downgrade(&s);
    s.update_all.connect_clicked(move |_| {
        if let Some(s) = weak.upgrade() {
            s.install_updates();
        }
    });
    let weak = Rc::downgrade(&s);
    info.connect_clicked(move |_| {
        if let Some(s) = weak.upgrade() {
            about_window(s.window.upcast_ref());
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
            s.turn.set(s.turn.get() + 1);
            if let Some(t) = s.timer.borrow_mut().take() {
                t.remove();
            }
        }
        glib::Propagation::Proceed
    });
    s.reload();
    s.window.present();
}

impl Store {
    fn say(&self, text: &str) {
        // A toast's title is markup.
        self.toasts
            .add_toast(adw::Toast::new(&glib::markup_escape_text(text)));
    }

    fn show_empty(&self, title: &str) {
        self.empty.set_title(&glib::markup_escape_text(title));
        self.content.set_visible_child_name("empty");
    }

    fn next_turn(&self) -> u32 {
        self.turn.set(self.turn.get() + 1);
        if let Some(t) = self.timer.borrow_mut().take() {
            t.remove();
        }
        self.turn.get()
    }

    fn in_history(&self) -> bool {
        self.stack.visible_child_name().as_deref() == Some(HISTORY)
    }

    /// Ask again from the start.
    fn reload(self: &Rc<Self>) {
        // Only over the store's own lists; their answer shows it again.
        if self.in_history() || self.unapproved.is_active() {
            self.update_all.set_visible(false);
        }
        if self.in_history() {
            self.load_history(PAGE);
        } else if self.unapproved.is_active() {
            self.reload_catalog();
        } else {
            self.load(PAGE);
        }
    }

    /// The first `limit` apps of the view; what is shown stays until the answer is there.
    fn load(self: &Rc<Self>, limit: u32) {
        let turn = self.next_turn();
        let view = self.view.borrow().clone();
        let s = self.clone();
        glib::spawn_future_local(async move {
            let asked = view.clone();
            let mut got = off(move || common::list_from_start(&view, limit))
                .await
                .unwrap_or_else(|| Err(tr("The store can't reach the MyDM agent.")));
            if s.turn.get() != turn {
                return;
            }
            s.note.set_visible(false);
            let p = match got.as_mut() {
                Ok(p) => std::mem::take(p),
                Err(e) => {
                    s.update_all.set_visible(false);
                    s.clear();
                    s.show_empty(e);
                    // The agent may just be starting again.
                    s.look_again(false);
                    return;
                }
            };
            *s.icon_set.borrow_mut() = p.icon_set.clone();
            s.pages[3].set_badge_number(p.counts.updates);
            s.pages[3].set_needs_attention(p.counts.updates > 0);
            s.unapproved.set_visible(p.unapproved_allowed);
            match common::update_all(&p, &asked) {
                Some(words) => {
                    s.update_all.set_label(&words);
                    s.update_all.set_visible(true);
                }
                None => s.update_all.set_visible(false),
            }
            let gone = common::category_gone(&p, asked.category.as_deref());
            s.fill_categories(
                common::categories(&p),
                asked.category.as_deref().filter(|_| !gone),
            );
            if gone {
                s.view.borrow_mut().category = None;
                s.reload();
                return;
            }
            s.total.set(p.total);
            s.loaded.set(p.apps.len() as u32);
            if p.apps.is_empty() {
                s.clear();
                s.show_empty(&common::nothing(&p, &asked));
                s.look_again(false);
                return;
            }
            s.show(p.apps);
        });
    }

    /// What was installed, updated and removed, newest first.
    fn load_history(self: &Rc<Self>, limit: u32) {
        let turn = self.next_turn();
        self.categories.set_visible(false);
        self.unapproved.set_visible(false);
        self.note.set_label(&common::history_note());
        self.note.set_visible(true);
        if self.content.visible_child_name().as_deref() != Some(HISTORY) {
            self.content.set_visible_child_name("wait");
        }
        let query = self.view.borrow().query.clone();
        let s = self.clone();
        glib::spawn_future_local(async move {
            let asked = query.clone();
            let got = off(move || common::history(&query, limit))
                .await
                .unwrap_or_else(|| Err(tr("The store can't reach the MyDM agent.")));
            if s.turn.get() != turn {
                return;
            }
            match got {
                Err(e) => s.show_empty(&e),
                Ok((items, _)) if items.is_empty() => s.show_empty(&common::no_history(&asked)),
                Ok((items, total)) => {
                    s.loaded.set(items.len() as u32);
                    s.total.set(total);
                    s.show_history(items);
                }
            }
        });
    }

    fn show_history(&self, items: Vec<HistoryEntry>) {
        while let Some(d) = self.days.first_child() {
            self.days.remove(&d);
        }
        for of_day in items.chunk_by(|a, b| common::history_day(a) == common::history_day(b)) {
            let group = adw::PreferencesGroup::builder()
                .title(glib::markup_escape_text(&day_title(&common::history_day(
                    &of_day[0],
                ))))
                .build();
            for e in of_day {
                let (row, image) = plain_row(&e.name);
                subtitle(&row, &common::history_about(e), None);
                let (of, set) = (e.clone(), self.icon_set.borrow().clone());
                draw_icon(image, move || common::history_icon(&of, set.as_deref()));
                let (words, tone) = common::history_line(e);
                row.add_suffix(&state_label(&words, tone));
                group.add(&row);
            }
            self.days.append(&group);
        }
        self.content.set_visible_child_name(HISTORY);
    }

    fn fill_categories(&self, of: Vec<(String, String, u32)>, current: Option<&str>) {
        let first = tr("All categories");
        let words: Vec<&str> = std::iter::once(first.as_str())
            .chain(of.iter().map(|c| c.1.as_str()))
            .collect();
        let all: Vec<Option<String>> = std::iter::once(None)
            .chain(of.iter().map(|c| Some(c.0.clone())))
            .collect();
        self.categories.set_visible(all.len() > 1);
        if *self.names.borrow() == all {
            return;
        }
        self.filling.set(true);
        self.categories
            .set_model(Some(&gtk::StringList::new(&words)));
        let at = all
            .iter()
            .position(|c| c.as_deref() == current)
            .unwrap_or(0);
        self.categories.set_selected(at as u32);
        *self.names.borrow_mut() = all;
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
        let same = {
            let rows = self.rows.borrow();
            rows.len() == apps.len()
                && rows
                    .iter()
                    .zip(&apps)
                    .all(|(r, a)| r.app.borrow().id == a.id)
        };
        let busy = apps.iter().any(common::installing);
        if let Some(d) = &*self.details.borrow() {
            if let Some(a) = apps.iter().find(|a| a.id == d.id) {
                d.set(a, class);
            }
        }
        if same {
            for (r, a) in self.rows.borrow().iter().zip(apps) {
                r.set(a);
            }
        } else {
            self.clear();
            self.add(apps);
        }
        self.content.set_visible_child_name("list");
        self.look_again(busy);
    }

    /// Look again by itself: shortly while something installs, so the bars move, else now and
    /// then, because an install can also start elsewhere (a required app, the tray).
    fn look_again(self: &Rc<Self>, busy: bool) {
        let weak = Rc::downgrade(self);
        let secs = if busy { 1 } else { 5 };
        let id = glib::timeout_add_local_once(Duration::from_secs(secs), move || {
            if let Some(s) = weak.upgrade() {
                s.timer.borrow_mut().take();
                s.load(s.loaded.get().max(PAGE));
            }
        });
        *self.timer.borrow_mut() = Some(id);
    }

    fn add(self: &Rc<Self>, apps: Vec<StoreApp>) {
        for a in apps {
            let (row, image) = plain_row(&a.name);
            let set = self.icon_set.borrow().clone();
            let of = a.clone();
            draw_icon(image, move || common::icon(&of, set.as_deref()));
            let state = state_label("", common::Tone::Plain);
            let bar = gtk::ProgressBar::builder()
                .valign(gtk::Align::Center)
                .width_request(140)
                .visible(false)
                .build();
            let button = gtk::Button::builder().valign(gtk::Align::Center).build();
            let side = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(6)
                .margin_end(6)
                .valign(gtk::Align::Center)
                .build();
            side.append(&state);
            side.append(&bar);
            row.add_suffix(&side);
            row.add_suffix(&button);
            self.list.append(&row);
            let r = Rc::new(AppRow {
                app: RefCell::new(StoreApp::default()),
                row,
                state,
                bar,
                button,
            });
            r.set(a);
            let (weak, of) = (Rc::downgrade(self), Rc::downgrade(&r));
            r.button.connect_clicked(move |_| {
                if let (Some(s), Some(r)) = (weak.upgrade(), of.upgrade()) {
                    s.install(&r, &r.button);
                }
            });
            r.row.set_activatable(true);
            let (weak, of) = (Rc::downgrade(self), Rc::downgrade(&r));
            r.row.connect_activated(move |_| {
                if let (Some(s), Some(r)) = (weak.upgrade(), of.upgrade()) {
                    s.open_details(&r);
                }
            });
            self.rows.borrow_mut().push(r);
        }
    }

    fn open_details(self: &Rc<Self>, r: &Rc<AppRow>) {
        let a = r.app.borrow().clone();
        let (of, set) = (a.clone(), self.icon_set.borrow().clone());
        let d = Rc::new(Details::new(&common::about(&a), move || {
            common::icon(&of, set.as_deref())
        }));
        d.button.add_css_class("suggested-action");
        d.set(&a, class);
        let (weak, r) = (Rc::downgrade(self), r.clone());
        d.button.connect_clicked(move |b| {
            if let Some(s) = weak.upgrade() {
                s.install(&r, b);
            }
        });
        self.show_details(&d);
        *self.details.borrow_mut() = Some(d);
    }

    fn show_details(self: &Rc<Self>, d: &Rc<Details>) -> adw::Window {
        let all = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let title = adw::WindowTitle::new(&tr("Details"), "");
        all.append(&adw::HeaderBar::builder().title_widget(&title).build());
        all.append(&d.root);
        let w = adw::Window::builder()
            .transient_for(&self.window)
            .modal(true)
            .title(tr("Details"))
            .default_width(620)
            .default_height(560)
            .content(&all)
            .build();
        escape_closes(&w);
        // Not the first text, which would then be selected.
        gtk::prelude::GtkWindowExt::set_focus(&w, Some(&d.root));
        let weak = Rc::downgrade(self);
        w.connect_close_request(move |_| {
            if let Some(s) = weak.upgrade() {
                s.details.borrow_mut().take();
            }
            glib::Propagation::Proceed
        });
        w.present();
        w
    }

    /// Restart the computer, once the person said yes; once more when others are signed in too.
    fn restart(self: &Rc<Self>, others: bool) {
        let (title, body) = mdm_ui_core::text::restart_question(others);
        let d = adw::MessageDialog::builder()
            .transient_for(&self.window)
            .modal(true)
            .heading(title)
            .body(body)
            .default_response("cancel")
            .close_response("cancel")
            .build();
        d.add_response("cancel", &tr("Cancel"));
        d.add_response("restart", &tr("Restart now"));
        d.set_response_appearance("restart", adw::ResponseAppearance::Destructive);
        let weak = Rc::downgrade(self);
        d.connect_response(None, move |_, answer| {
            let (Some(s), "restart") = (weak.upgrade(), answer) else {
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

    /// `button`: the row's, or the one in the details.
    fn install(self: &Rc<Self>, r: &Rc<AppRow>, button: &gtk::Button) {
        if r.app.borrow().restart.is_some() {
            return self.restart(false);
        }
        button.set_sensitive(false);
        let id = r.app.borrow().id.clone();
        let (s, button) = (self.clone(), button.clone());
        glib::spawn_future_local(async move {
            if let Some(Err(e)) = off(move || common::install(&id)).await {
                s.say(&trf("Failed: {reason}", &[("reason", &e)]));
            }
            button.set_sensitive(true);
            if !s.in_history() && !s.unapproved.is_active() {
                s.load(s.loaded.get().max(PAGE));
            }
        });
    }

    /// Ask for every update the policy leaves to the person; the rows then show them installing.
    fn install_updates(self: &Rc<Self>) {
        self.update_all.set_sensitive(false);
        let s = self.clone();
        glib::spawn_future_local(async move {
            if let Some(Err(e)) = off(common::install_updates).await {
                s.say(&trf("Failed: {reason}", &[("reason", &e)]));
            }
            s.update_all.set_sensitive(true);
            if !s.in_history() && !s.unapproved.is_active() {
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
        } else if self.unapproved.is_active() {
            self.load_catalog(self.loaded.get());
        } else {
            self.load(self.loaded.get() + PAGE);
        }
    }

    fn reload_catalog(self: &Rc<Self>) {
        self.clear();
        self.content.set_visible_child_name("wait");
        self.note.set_label(&tr(
            "These apps aren't approved for this device. You can ask IT for one.",
        ));
        self.note.set_visible(true);
        self.categories.set_visible(false);
        self.load_catalog(0);
    }

    fn load_catalog(self: &Rc<Self>, offset: u32) {
        let turn = self.next_turn();
        let query = self.view.borrow().query.clone();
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
        let (row, image) = plain_row(&c.name);
        subtitle(&row, &common::catalog_line(&c), c.description.as_deref());
        let (set, app) = (self.icon_set.borrow().clone(), c.clone());
        draw_icon(image, move || common::catalog_icon(&app, set.as_deref()));
        if let Some((words, tone)) = common::request_line(&c) {
            let l = gtk::Label::builder()
                .label(words)
                .css_classes([class(tone)])
                .build();
            l.set_tooltip_text(common::request_note(&c).as_deref());
            row.add_suffix(&l);
        }
        if common::can_request(&c) {
            let b = gtk::Button::builder()
                .label(tr("Request"))
                .valign(gtk::Align::Center)
                .build();
            let (weak, of) = (Rc::downgrade(self), c.clone());
            b.connect_clicked(move |_| {
                if let Some(s) = weak.upgrade() {
                    s.ask(of.clone());
                }
            });
            row.add_suffix(&b);
        }
        row.set_activatable(true);
        let weak = Rc::downgrade(self);
        row.connect_activated(move |_| {
            let Some(s) = weak.upgrade() else { return };
            let (of, set) = (c.clone(), s.icon_set.borrow().clone());
            let d = Rc::new(Details::new(&common::catalog_about(&c), move || {
                common::catalog_icon(&of, set.as_deref())
            }));
            if let Some((words, tone)) = common::request_line(&c) {
                d.say(&words, class(tone), common::request_note(&c).as_deref());
            }
            if common::can_request(&c) {
                d.offer(Some(&tr("Request")));
            }
            let w = s.show_details(&d);
            let (weak, of, w) = (Rc::downgrade(&s), c.clone(), w.downgrade());
            d.button.connect_clicked(move |_| {
                if let Some(w) = w.upgrade() {
                    w.close();
                }
                if let Some(s) = weak.upgrade() {
                    s.ask(of.clone());
                }
            });
        });
        self.list.append(&row);
    }

    /// Ask IT for an app, with an optional reason.
    fn ask(self: &Rc<Self>, c: CatalogApp) {
        let reason = gtk::Entry::builder()
            .placeholder_text(tr("Why do you need it? (optional)"))
            .max_length(mdm_core::store::MAX_REASON as i32)
            .activates_default(true)
            .build();
        let d = adw::MessageDialog::builder()
            .transient_for(&self.window)
            .modal(true)
            .heading(trf("Request {name}", &[("name", &c.name)]))
            .extra_child(&reason)
            .default_response("send")
            .close_response("cancel")
            .build();
        d.add_response("cancel", &tr("Cancel"));
        d.add_response("send", &tr("Send request"));
        d.set_response_appearance("send", adw::ResponseAppearance::Suggested);
        let weak = Rc::downgrade(self);
        d.connect_response(None, move |_, answer| {
            let (Some(s), "send") = (weak.upgrade(), answer) else {
                return;
            };
            let (c, why) = (c.clone(), reason.text().to_string());
            glib::spawn_future_local(async move {
                match off(move || common::ask(&c, &why)).await {
                    Some(Ok(())) => s.say(&tr("Request sent. IT will look at it.")),
                    Some(Err(e)) => s.say(&trf("Couldn't send: {reason}", &[("reason", &e)])),
                    None => {}
                }
                s.reload();
            });
        });
        d.present();
    }
}

impl AppRow {
    fn set(&self, a: StoreApp) {
        let (words, tone) = common::state_line(&a);
        self.state.set_label(&words);
        self.state.set_css_classes(&["caption", class(tone)]);
        subtitle(&self.row, &common::meta_line(&a), a.description.as_deref());
        let installing = common::installing(&a);
        self.bar.set_visible(installing);
        if installing {
            match a.progress.as_ref().and_then(|p| p.percent()) {
                Some(n) => self.bar.set_fraction(f64::from(n) / 100.0),
                None => self.bar.pulse(),
            }
        }
        match common::action(&a) {
            Some(label) => {
                self.button.set_label(&label);
                self.button.set_visible(true);
                // The same word on every row says little to a screen reader.
                self.button
                    .update_property(&[gtk::accessible::Property::Label(&format!(
                        "{label}: {}",
                        a.name
                    ))]);
                if a.state == StoreState::Available {
                    self.button.add_css_class("suggested-action");
                } else {
                    self.button.remove_css_class("suggested-action");
                }
            }
            None => self.button.set_visible(false),
        }
        *self.app.borrow_mut() = a;
    }
}

fn state_label(words: &str, tone: common::Tone) -> gtk::Label {
    gtk::Label::builder()
        .label(words)
        .css_classes(["caption", class(tone)])
        .xalign(1.0)
        .wrap(true)
        .natural_wrap_mode(gtk::NaturalWrapMode::None)
        .max_width_chars(28)
        .build()
}

fn plain_row(name: &str) -> (adw::ActionRow, gtk::Image) {
    let row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(name))
        .subtitle_lines(2)
        .build();
    let image = gtk::Image::builder()
        .pixel_size(48)
        .margin_top(9)
        .margin_bottom(9)
        .build();
    row.add_prefix(&image);
    (row, image)
}

fn subtitle(row: &adw::ActionRow, about: &str, description: Option<&str>) {
    let text = [about, description.unwrap_or_default()]
        .into_iter()
        .filter(|t| !t.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    row.set_subtitle(&glib::markup_escape_text(&text));
}

/// About MyDM (NOTICE: legal notices name MyDM with its link).
fn about_window(parent: &gtk::Window) {
    let w = adw::AboutWindow::builder()
        .transient_for(parent)
        .modal(true)
        .application_name("MyDM")
        .application_icon("mydm")
        .version(about::VERSION)
        .copyright(about::COPYRIGHT)
        .license_type(gtk::License::Lgpl30Only)
        .website(about::PROJECT_URL)
        .build();
    w.present();
}
