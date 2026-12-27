// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the GTK 4 apps (GNOME, Xfce) share.

use crate::{Day, Tone};
use chrono::Datelike;
use gtk::prelude::*;
use gtk::{gio, glib, pango};
use mdm_ui_core::i18n::tr;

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

/// The style class of a tone of `mdm_ui_core::info`.
pub fn tone(t: Option<&str>) -> &'static str {
    match t {
        Some("good") => "success",
        Some("attention") => "warning",
        Some("busy") => "accent",
        _ => "dim-label",
    }
}
