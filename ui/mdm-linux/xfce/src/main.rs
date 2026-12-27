// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydm-xfce`: the MyDM App Store and the MyDM window for Xfce, with plain GTK 4: the
//! window manager's own title bar, the desktop's GTK theme, a sidebar and tabs.
//! It runs as the person, holds no secret and asks the agent for everything over its local socket.
//!
//! `mydm-xfce --store [--search <text>]` opens the store, `mydm-xfce --info [tab]` the MyDM window.

mod info;
mod look;
mod store;

use gtk::glib;
use gtk::prelude::*;
use mdm_linux_common::Open;

fn main() -> glib::ExitCode {
    let Some(what) = Open::from_args("mydm-xfce") else {
        return glib::ExitCode::SUCCESS;
    };
    // The window class on X11; Wayland takes the application id.
    glib::set_prgname(Some(what.app_id()));
    // One window of each kind: opening it again brings it to the front.
    let app = gtk::Application::builder()
        .application_id(what.app_id())
        .build();
    app.connect_activate(move |app| {
        gtk::Window::set_default_icon_name("mydm");
        match (app.active_window(), &what) {
            (Some(w), _) => w.present(),
            (None, Open::Info(tab)) => info::open(app, tab),
            (None, Open::Store(search)) => store::open(app, search),
        }
    });
    app.run_with_args::<&str>(&[])
}
