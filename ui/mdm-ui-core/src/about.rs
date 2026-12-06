// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! About MyDM: version, copyright, licence and the project's home, the same in every desktop
//! app (tray menu, web store, WinUI 3 store through `--store-strings`). NOTICE's section 7(b)
//! terms ask legal notices an app shows to name MyDM with this link, so a rebranded build keeps
//! it.

use crate::i18n::trf;

/// Where the source, the licence texts and NOTICE live.
pub const PROJECT_URL: &str = "https://github.com/yplo/mydm";
/// The copyright line of NOTICE (a name, never translated).
pub const COPYRIGHT: &str = "© 2026 MyDM contributors";
/// SPDX identifier of the licence (NOTICE adds attribution terms under GPL-3.0 section 7(b)).
pub const LICENCE: &str = "LGPL-3.0-only";
/// The apps' version: the date version release builds set (`MDM_AGENT_VERSION`, the same as the
/// agent's), otherwise the crate version.
pub const VERSION: &str = match option_env!("MDM_AGENT_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

/// The lines an About view shows, in order: version, copyright, licence.
pub fn lines() -> [String; 3] {
    [
        trf("Version {version}", &[("version", &VERSION)]),
        COPYRIGHT.to_string(),
        trf("License: {license}", &[("license", &LICENCE)]),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn names_mydm_and_its_link() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        let l = super::lines();
        assert!(l[0].starts_with("Version "));
        assert!(l[1].contains("MyDM contributors"));
        assert_eq!(l[2], "License: LGPL-3.0-only");
        assert!(crate::menu::safe_link(super::PROJECT_URL));
    }
}
