// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What GTK themes for Xfce don't bring: MyDM's own line icons, and colours for good and bad.

use gtk::cairo::{Format, ImageSurface};
use gtk::prelude::*;
use mdm_linux_common::Tone;
use mdm_ui_core::info_icons;

/// One of `mdm_ui_core::info::ICONS`, in the colour of the text around it.
pub fn icon(name: &str) -> gtk::DrawingArea {
    let a = gtk::DrawingArea::builder()
        .content_width(16)
        .content_height(16)
        .valign(gtk::Align::Center)
        .halign(gtk::Align::Center)
        .accessible_role(gtk::AccessibleRole::Presentation)
        .build();
    let name = name.to_string();
    a.set_draw_func(move |a, cr, w, h| {
        let (scale, c) = (a.scale_factor(), a.style_context().color());
        let size = w.min(h) * scale;
        let byte = |v: f32| (v * 255.0).round() as u8;
        let px = info_icons::render(
            &name,
            size as u32,
            (byte(c.red()), byte(c.green()), byte(c.blue())),
        );
        // cairo's pixels are whole numbers in the machine's byte order; `render` writes B, G, R, A.
        let px: Vec<u8> = px
            .as_chunks()
            .0
            .iter()
            .flat_map(|p| u32::from_le_bytes(*p).to_ne_bytes())
            .collect();
        let Ok(s) = ImageSurface::create_for_data(px, Format::ARgb32, size, size, size * 4) else {
            return;
        };
        s.set_device_scale(f64::from(scale), f64::from(scale));
        if cr.set_source_surface(&s, 0.0, 0.0).is_ok() {
            let _ = cr.paint_with_alpha(f64::from(c.alpha()));
        }
    });
    a
}

pub fn icon_button(icon_name: &str, words: &str) -> gtk::Button {
    let b = gtk::Button::builder()
        .child(&icon(icon_name))
        .tooltip_text(words)
        .build();
    b.update_property(&[gtk::accessible::Property::Label(words)]);
    b
}

/// The style class of a state. Themes give the usual names (`warning`) a background of their own.
pub fn class(tone: Tone) -> &'static str {
    match tone {
        Tone::Plain => "dim-label",
        Tone::Good => "mydm-good",
        Tone::Attention => "mydm-attention",
        Tone::Bad => "mydm-bad",
    }
}

/// The same for a tone of `mdm_ui_core::info`.
pub fn tone(t: Option<&str>) -> &'static str {
    match t {
        Some("good") => "mydm-good",
        Some("attention") => "mydm-attention",
        _ => "dim-label",
    }
}

/// Add MyDM's colours and spacing, for a light or a dark theme, once the window is drawn.
pub fn dress(window: &gtk::ApplicationWindow) {
    let css = gtk::CssProvider::new();
    gtk::style_context_add_provider_for_display(
        &gtk::prelude::WidgetExt::display(window),
        &css,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
    let set = move |w: &gtk::ApplicationWindow| {
        let c = w.style_context().color();
        // Light text: a dark theme.
        let dark = c.red() + c.green() + c.blue() > 1.5;
        let (good, attention, bad) = match dark {
            true => ("#7bd88f", "#ffb74d", "#ff8a80"),
            false => ("#1f7a34", "#a04f00", "#b71c1c"),
        };
        css.load_from_data(&format!(
            ".mydm-good {{ color: {good}; }} .mydm-attention {{ color: {attention}; }}
             .mydm-bad {{ color: {bad}; }}
             .mydm-side > row {{ padding: 5px 9px; }}
             .mydm-list > row {{ border-color: alpha(currentColor, 0.2); }}"
        ));
    };
    window.connect_map(set.clone());
    // The person changed the theme while the window is open.
    if let Some(s) = gtk::Settings::default() {
        let weak = window.downgrade();
        s.connect_gtk_theme_name_notify(move |_| {
            let (weak, set) = (weak.clone(), set.clone());
            gtk::glib::idle_add_local_once(move || {
                if let Some(w) = weak.upgrade() {
                    set(&w);
                }
            });
        });
    }
}
