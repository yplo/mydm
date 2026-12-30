// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The MyDM window: the tabs `mdm_ui_core::info` builds (Status, Settings, Settings sync, About),
//! read from the tray (`mydm-tray --info-json`), as GNOME preference groups.

use adw::prelude::*;
use gtk::{gio, glib};
use mdm_linux_common as common;
use mdm_linux_common::gtk4::{check_button, check_line, draw_icon, off, open_link, tone, wrapped};
use mdm_ui_core::info::{choose_action, Info, Row, Tab};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

struct Window {
    window: adw::ApplicationWindow,
    stack: adw::ViewStack,
    shown: RefCell<Option<Info>>,
    first: RefCell<Option<String>>,
    /// "Only on this device" of the settings sync tab.
    here: Rc<Cell<bool>>,
}

pub fn open(app: &adw::Application, tab: &str) {
    let stack = adw::ViewStack::builder().vexpand(true).build();
    let switcher = adw::ViewSwitcherTitle::builder()
        .stack(&stack)
        .title("MyDM")
        .build();
    let narrow = adw::ViewSwitcherBar::builder().stack(&stack).build();
    switcher
        .bind_property("title-visible", &narrow, "reveal")
        .sync_create()
        .build();
    let header = adw::HeaderBar::builder().title_widget(&switcher).build();
    let all = gtk::Box::new(gtk::Orientation::Vertical, 0);
    all.append(&header);
    all.append(&stack);
    all.append(&narrow);
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("MyDM")
        .default_width(720)
        .default_height(720)
        .content(&all)
        .build();
    let w = Rc::new(Window {
        window,
        stack,
        shown: RefCell::default(),
        first: RefCell::new(Some(tab.to_string())),
        here: Rc::default(),
    });
    w.window.present();
    w.load();
    let weak = Rc::downgrade(&w);
    let timer = glib::timeout_add_seconds_local(15, move || match weak.upgrade() {
        Some(w) => {
            w.load();
            glib::ControlFlow::Continue
        }
        None => glib::ControlFlow::Break,
    });
    let keep = RefCell::new(Some((w.clone(), timer)));
    w.window.connect_close_request(move |_| {
        if let Some((_, t)) = keep.borrow_mut().take() {
            t.remove();
        }
        glib::Propagation::Proceed
    });
}

impl Window {
    fn load(self: &Rc<Self>) {
        let w = self.clone();
        glib::spawn_future_local(async move {
            let Some(Some(info)) = off(common::info).await else {
                return;
            };
            // Unchanged: leave the page, its scroll position and the focus alone.
            if w.shown.borrow().as_ref() == Some(&info) {
                return;
            }
            w.draw(&info);
            *w.shown.borrow_mut() = Some(info);
        });
    }

    fn draw(self: &Rc<Self>, info: &Info) {
        let current = self
            .first
            .borrow_mut()
            .take()
            .or_else(|| self.stack.visible_child_name().map(|n| n.to_string()));
        while let Some(c) = self.stack.first_child() {
            self.stack.remove(&c);
        }
        for t in &info.tabs {
            let page = self.page(t);
            self.stack.add_titled_with_icon(
                &page,
                Some(&t.id),
                &t.title,
                symbol(t.icon.as_deref()),
            );
        }
        if let Some(c) = current.filter(|c| info.tabs.iter().any(|t| t.id == *c)) {
            self.stack.set_visible_child_name(&c);
        }
    }

    fn page(self: &Rc<Self>, t: &Tab) -> adw::PreferencesPage {
        let page = adw::PreferencesPage::new();
        if let Some(h) = &t.headline {
            let l = wrapped(h);
            l.set_css_classes(&["title-2", tone(t.tone.as_deref())]);
            let g = adw::PreferencesGroup::new();
            g.add(&l);
            page.add(&g);
        }
        for s in t.sections.iter().filter(|s| !s.rows.is_empty()) {
            let g = adw::PreferencesGroup::builder()
                .title(glib::markup_escape_text(&s.title))
                .build();
            for r in &s.rows {
                g.add(&self.row(r));
            }
            page.add(&g);
        }
        let last = adw::PreferencesGroup::new();
        if let Some(scope) = &t.choice_scope {
            let c = gtk::CheckButton::builder()
                .label(scope)
                .active(self.here.get())
                .build();
            let here = self.here.clone();
            c.connect_toggled(move |c| here.set(c.is_active()));
            last.add(&c);
        }
        if !t.buttons.is_empty() {
            let bar = gtk::Box::builder()
                .spacing(12)
                .halign(gtk::Align::Center)
                .build();
            let said = check_line();
            for b in &t.buttons {
                let x = gtk::Button::builder()
                    .label(&b.label)
                    .css_classes(["pill"])
                    .build();
                match (b.action.as_str(), &b.link) {
                    ("sync_now", _) => {
                        x.add_css_class("suggested-action");
                        let weak = Rc::downgrade(self);
                        check_button(&x, &said, move || {
                            if let Some(w) = weak.upgrade() {
                                w.load();
                            }
                        });
                    }
                    ("open_store", _) => {
                        x.connect_clicked(|_| {
                            if let Ok(me) = std::env::current_exe() {
                                let _ = gio::Subprocess::newv(
                                    &[me.as_os_str(), "--store".as_ref()],
                                    gio::SubprocessFlags::NONE,
                                );
                            }
                        });
                    }
                    ("open", Some(link)) if common::safe_link(link) => {
                        let link = link.clone();
                        x.connect_clicked(move |_| open_link(&link));
                    }
                    // `apply_now` is for Windows.
                    _ => continue,
                }
                bar.append(&x);
            }
            last.add(&said);
            last.add(&bar);
        }
        page.add(&last);
        page
    }

    fn row(self: &Rc<Self>, r: &Row) -> adw::ActionRow {
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(&r.label))
            .build();
        if let Some(id) = r.picture.clone() {
            let i = gtk::Image::builder()
                .pixel_size(32)
                .icon_name(symbol(r.icon.as_deref()))
                .build();
            row.add_prefix(&i);
            draw_icon(i, move || common::picture(&id).unwrap_or_default());
        } else if r.icon.is_some() {
            row.add_prefix(&gtk::Image::from_icon_name(symbol(r.icon.as_deref())));
        }
        if let Some(s) = &r.switch {
            let sw = gtk::Switch::builder()
                .active(s.on)
                .valign(gtk::Align::Center)
                .build();
            let (weak, part) = (Rc::downgrade(self), s.part.clone());
            sw.connect_active_notify(move |sw| {
                if let Some(w) = weak.upgrade() {
                    sw.set_sensitive(false);
                    let a = choose_action(&part, sw.is_active(), w.here.get());
                    w.act(a, 1, sw.clone().upcast());
                }
            });
            row.add_suffix(&sw);
            row.set_activatable_widget(Some(&sw));
            row.set_subtitle(&glib::markup_escape_text(&r.value));
        } else if r.value.chars().count() > 40 {
            row.set_subtitle(&glib::markup_escape_text(&r.value));
        } else if !r.value.is_empty() {
            let l = gtk::Label::new(Some(&r.value));
            l.set_ellipsize(gtk::pango::EllipsizeMode::End);
            l.set_selectable(true);
            l.set_can_focus(false);
            l.set_css_classes(&[tone(r.tone.as_deref())]);
            row.add_suffix(&l);
        }
        row
    }

    /// Run an action of the tray, then read the window again after `secs`.
    fn act(self: &Rc<Self>, action: String, secs: u32, from: gtk::Widget) {
        let w = self.clone();
        glib::spawn_future_local(async move {
            off(move || common::info_action(&action)).await;
            glib::timeout_future_seconds(secs).await;
            from.set_sensitive(true);
            // Draw even when nothing changed: a switch that failed goes back.
            *w.shown.borrow_mut() = None;
            w.load();
        });
    }
}

/// The theme's icon for one of `mdm_ui_core::info::ICONS`.
fn symbol(icon: Option<&str>) -> &'static str {
    match icon.unwrap_or_default() {
        "status" | "shield" => "security-high-symbolic",
        "gear" | "policy" => "emblem-system-symbolic",
        "sync" => "view-refresh-symbolic",
        "clock" => "document-open-recent-symbolic",
        "warning" => "dialog-warning-symbolic",
        "server" | "network" => "network-server-symbolic",
        "device" => "computer-symbolic",
        "phone" => "call-start-symbolic",
        "mail" => "mail-unread-symbolic",
        "web" => "web-browser-symbolic",
        "app" => "application-x-executable-symbolic",
        "certificate" => "application-certificate-symbolic",
        "lock" => "system-lock-screen-symbolic",
        "update" => "software-update-available-symbolic",
        "picture" => "image-x-generic-symbolic",
        "person" => "avatar-default-symbolic",
        "terminal" | "code" => "utilities-terminal-symbolic",
        "storage" => "drive-harddisk-symbolic",
        "bookmark" => "user-bookmarks-symbolic",
        "game" => "input-gaming-symbolic",
        _ => "dialog-information-symbolic",
    }
}
