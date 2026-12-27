// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! How a list of apps is shown: large icons, tiles, a list or details, as File Explorer's View
//! menu has them. Each person's choice is kept with their language (`i18n::settings_file`), one
//! for the App Store and one for the MyDM window's apps. A place nobody chose for keeps the look
//! that suits its Windows.

use crate::i18n::{self, tr};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppView {
    Icons,
    Tiles,
    List,
    Details,
}

/// Where a choice belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The App Store.
    Store,
    /// The apps on the MyDM window's Settings page.
    Apps,
}

impl AppView {
    /// In the menu's order.
    pub const ALL: [AppView; 4] = [
        AppView::Icons,
        AppView::Tiles,
        AppView::List,
        AppView::Details,
    ];

    pub fn id(self) -> &'static str {
        match self {
            AppView::Icons => "icons",
            AppView::Tiles => "tiles",
            AppView::List => "list",
            AppView::Details => "details",
        }
    }

    pub fn from_id(id: &str) -> Option<AppView> {
        Self::ALL.into_iter().find(|v| v.id() == id)
    }

    pub fn label(self) -> String {
        match self {
            AppView::Icons => tr("Large icons"),
            AppView::Tiles => tr("Tiles"),
            AppView::List => tr("List"),
            AppView::Details => tr("Details"),
        }
    }
}

impl Place {
    pub fn id(self) -> &'static str {
        match self {
            Place::Store => "store",
            Place::Apps => "apps",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Place::Store => "store_view",
            Place::Apps => "apps_view",
        }
    }
}

/// The person's choice for `place`; `None` until they made one.
pub fn saved(place: Place) -> Option<AppView> {
    i18n::saved(place.key())
        .as_ref()
        .and_then(Value::as_str)
        .and_then(AppView::from_id)
}

pub fn save(place: Place, view: AppView) -> std::io::Result<()> {
    i18n::save(place.key(), Value::String(view.id().into()))
}

/// `store=tiles` (`mydm-tray --view`), or `None` when it isn't one.
pub fn parse(text: &str) -> Option<(Place, AppView)> {
    let (place, view) = text.split_once('=')?;
    let place = [Place::Store, Place::Apps]
        .into_iter()
        .find(|p| p.id() == place)?;
    Some((place, AppView::from_id(view)?))
}

/// The View menu for a window that gets its content as JSON (`mydm-tray --info-json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewMenu {
    /// "View".
    pub label: String,
    /// An `AppView` id.
    pub current: String,
    pub options: Vec<ViewOption>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewOption {
    pub id: String,
    pub label: String,
}

pub fn menu(place: Place, otherwise: AppView) -> ViewMenu {
    ViewMenu {
        label: tr("View"),
        current: saved(place).unwrap_or(otherwise).id().into(),
        options: AppView::ALL
            .into_iter()
            .map(|v| ViewOption {
                id: v.id().into(),
                label: v.label(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_go_both_ways() {
        for v in AppView::ALL {
            assert_eq!(AppView::from_id(v.id()), Some(v));
        }
        assert_eq!(parse("store=tiles"), Some((Place::Store, AppView::Tiles)));
        assert_eq!(parse("apps=list"), Some((Place::Apps, AppView::List)));
        for bad in ["", "store", "store=", "store=huge", "other=list"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
