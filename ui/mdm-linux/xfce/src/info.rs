// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The MyDM window: the tabs `mdm_ui_core::info` builds (Status, Settings, Settings sync, About),
//! read from the tray (`mydm-tray --info-json`), as the tabs of a settings dialog.

use crate::look::{dress, icon, tone};
use gtk::prelude::*;
use gtk::{gio, glib};
use mdm_linux_common as common;
use mdm_linux_common::gtk4::{check_button, check_line, draw_icon, off, open_link, wrapped};
use mdm_ui_core::info::{choose_action, Info, Row, Tab};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

struct Window {
    window: gtk::ApplicationWindow,
    book: gtk::Notebook,
    /// The tabs' ids, in the order shown.
    ids: RefCell<Vec<String>>,
    shown: RefCell<Option<Info>>,
    first: RefCell<Option<String>>,
    /// "Only on this device" of the settings sync tab.
    here: Rc<Cell<bool>>,
}

pub fn open(app: &gtk::Application, tab: &str) {
    let book = gtk::Notebook::builder()
        .scrollable(true)
        .margin_top(6)
        .margin_bottom(6)
        .margin_start(6)
        .margin_end(6)
        .build();
    let window = gtk::ApplicationWindow::builder()
        .application(app)
        .title("MyDM")
        .default_width(620)
        .default_height(620)
        .child(&book)
        .build();
    let w = Rc::new(Window {
        window,
        book,
        ids: RefCell::default(),
        shown: RefCell::default(),
        first: RefCell::new(Some(tab.to_string())),
        here: Rc::default(),
    });
    dress(&w.window);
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
        let current = self.first.borrow_mut().take().or_else(|| {
            let at = self.book.current_page()? as usize;
            self.ids.borrow().get(at).cloned()
        });
        while self.book.n_pages() > 0 {
            self.book.remove_page(Some(0));
        }
        for t in &info.tabs {
            let name = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            name.append(&icon(t.icon.as_deref().unwrap_or("info")));
            name.append(&gtk::Label::new(Some(&t.title)));
            let page = gtk::ScrolledWindow::builder()
                .hscrollbar_policy(gtk::PolicyType::Never)
                .vexpand(true)
                .child(&self.page(t))
                .build();
            self.book.append_page(&page, Some(&name));
        }
        *self.ids.borrow_mut() = info.tabs.iter().map(|t| t.id.clone()).collect();
        let at = info
            .tabs
            .iter()
            .position(|t| Some(&t.id) == current.as_ref());
        self.book.set_current_page(Some(at.unwrap_or(0) as u32));
    }

    fn page(self: &Rc<Self>, t: &Tab) -> gtk::Box {
        let page = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        if let Some(h) = &t.headline {
            let l = wrapped(h);
            l.set_css_classes(&["title-4", tone(t.tone.as_deref())]);
            page.append(&l);
        }
        for s in t.sections.iter().filter(|s| !s.rows.is_empty()) {
            if !s.title.is_empty() {
                let l = wrapped(&s.title);
                l.add_css_class("heading");
                page.append(&l);
            }
            let list = gtk::ListBox::builder()
                .selection_mode(gtk::SelectionMode::None)
                .show_separators(true)
                .css_classes(["mydm-list"])
                .build();
            for r in &s.rows {
                list.append(&self.row(r));
            }
            page.append(&gtk::Frame::builder().child(&list).build());
        }
        if let Some(scope) = &t.choice_scope {
            let c = gtk::CheckButton::builder()
                .label(scope)
                .active(self.here.get())
                .build();
            let here = self.here.clone();
            c.connect_toggled(move |c| here.set(c.is_active()));
            page.append(&c);
        }
        let bar = gtk::Box::builder()
            .spacing(6)
            .halign(gtk::Align::End)
            .build();
        let said = check_line();
        for b in &t.buttons {
            let x = gtk::Button::with_label(&b.label);
            match (b.action.as_str(), &b.link) {
                ("sync_now", _) => {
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
        page.append(&said);
        page.append(&bar);
        page
    }

    fn row(self: &Rc<Self>, r: &Row) -> gtk::ListBoxRow {
        let line = gtk::Box::builder()
            .spacing(12)
            .margin_top(6)
            .margin_bottom(6)
            .margin_start(6)
            .margin_end(6)
            .build();
        if let Some(id) = r.picture.clone() {
            let i = gtk::Image::builder().pixel_size(32).build();
            draw_icon(i.clone(), move || common::picture(&id).unwrap_or_default());
            line.append(&i);
        } else if let Some(name) = &r.icon {
            line.append(&icon(name));
        }
        let words = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .hexpand(true)
            .valign(gtk::Align::Center)
            .build();
        words.append(&wrapped(&r.label));
        line.append(&words);
        let below = r.switch.is_some() || r.value.chars().count() > 40;
        if below && !r.value.is_empty() {
            let l = wrapped(&r.value);
            l.set_css_classes(&["dim-label", "caption"]);
            words.append(&l);
        } else if !r.value.is_empty() {
            let l = gtk::Label::builder()
                .label(&r.value)
                .ellipsize(gtk::pango::EllipsizeMode::End)
                .selectable(true)
                .can_focus(false)
                .css_classes([tone(r.tone.as_deref())])
                .build();
            line.append(&l);
        }
        if let Some(s) = &r.switch {
            let sw = gtk::Switch::builder()
                .active(s.on)
                .valign(gtk::Align::Center)
                .build();
            sw.update_property(&[gtk::accessible::Property::Label(&r.label)]);
            let (weak, part) = (Rc::downgrade(self), s.part.clone());
            sw.connect_active_notify(move |sw| {
                if let Some(w) = weak.upgrade() {
                    sw.set_sensitive(false);
                    let a = choose_action(&part, sw.is_active(), w.here.get());
                    w.act(a, 1, sw.clone().upcast());
                }
            });
            line.append(&sw);
        }
        gtk::ListBoxRow::builder()
            .activatable(false)
            .child(&line)
            .build()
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
