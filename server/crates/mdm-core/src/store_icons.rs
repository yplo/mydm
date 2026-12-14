// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The App Store's category icons (owner, 5 Dec 2026: premade icons for categories, bundled with
//! the store, in several sets to choose from in the console). Twenty kinds in every set, drawn by
//! `ui/assets/make-icon.py` (128 px PNG, bundled per set into `ui/assets/icon-packs/<set>.mdmicons`; the styles are described in docs/design/icon-styles.md):
//! `win31` (Windows 3.1: 32 x 32 pixels in the 16 VGA colours), `wacky` (a stylised human acting the icons out), `blocks` (a block with the symbol in little
//! cubes), `comic` (hand-drawn marker
//! outlines, as Comic Sans), `ios` (modern: a flat squircle), `ios_classic` (a glossy rounded tile), `windows7` (the
//! symbol's own shape in several colours and gradients, with gloss and rims), `metro` (a flat
//! square tile), `windows11` (Fluent), `material` (Android's themed icons) and the Linux desktop
//! sets ([`LINUX_SETS`]). `mdm.agent_ui@1` `store_icons` picks a set, `auto` (the default) the one that suits
//! the device ([`resolve`]). A store category (free text from the admin, an app template or a
//! feed) maps to a kind by its words, anything else to `apps`. The agent hands an app's category
//! icon to every store when the app has no icon of its own (`agent_local@1` `store_icon`).

/// The kinds, in the order the stores list them.
pub const KINDS: &[&str] = &[
    "apps",
    "office",
    "development",
    "graphics",
    "media",
    "internet",
    "communication",
    "security",
    "utilities",
    "education",
    "games",
    "science",
    "ai",
    "business",
    "health",
    "travel",
    "shopping",
    "weather",
    "sports",
    "books",
];

/// Words that put a category into a kind; the first kind with a match wins.
const WORDS: &[(&str, &[&str])] = &[
    (
        "office",
        &[
            "office",
            "productivity",
            "document",
            "word",
            "spreadsheet",
            "pdf",
            "writing",
            "notes",
        ],
    ),
    (
        "development",
        &[
            "develop",
            "programming",
            "code",
            "coding",
            "ide",
            "editor",
            "compiler",
            "devops",
            "runtime",
            "git",
        ],
    ),
    (
        "graphics",
        &[
            "graphic", "design", "photo", "image", "drawing", "paint", "3d", "cad", "art",
        ],
    ),
    (
        "media",
        &[
            "media",
            "video",
            "audio",
            "music",
            "sound",
            "player",
            "entertainment",
            "multimedia",
            "podcast",
        ],
    ),
    (
        "internet",
        &[
            "internet", "browser", "web", "network", "download", "ftp", "cloud",
        ],
    ),
    (
        "communication",
        &[
            "communicat",
            "chat",
            "mail",
            "messag",
            "meeting",
            "voip",
            "conferenc",
            "social",
        ],
    ),
    (
        "security",
        &[
            "security",
            "antivirus",
            "password",
            "privacy",
            "encrypt",
            "firewall",
            "vpn",
        ],
    ),
    (
        "utilities",
        &[
            "utilit",
            "tool",
            "system",
            "admin",
            "it_admin",
            "archive",
            "compression",
            "backup",
            "file",
            "maintenance",
        ],
    ),
    (
        "books",
        &["book", "reading", "library", "ebook", "comic", "novel"],
    ),
    (
        "education",
        &[
            "educat",
            "learning",
            "school",
            "teaching",
            "language",
            "reference",
        ],
    ),
    ("games", &["game", "gaming", "play"]),
    (
        "science",
        &[
            "science",
            "engineering",
            "math",
            "research",
            "statistic",
            "chemistry",
            "physics",
        ],
    ),
    (
        "business",
        &[
            "business",
            "finance",
            "accounting",
            "crm",
            "erp",
            "sales",
            "money",
            "marketing",
        ],
    ),
    (
        "health",
        &["health", "medic", "fitness", "wellness", "hospital"],
    ),
    (
        "travel",
        &[
            "travel",
            "trip",
            "flight",
            "hotel",
            "navigat",
            "transport",
            "map",
        ],
    ),
    ("shopping", &["shop", "commerce", "retail", "marketplace"]),
    ("weather", &["weather", "forecast", "climate"]),
    (
        "sports",
        &[
            "sport",
            "football",
            "soccer",
            "basketball",
            "golf",
            "tennis",
        ],
    ),
];

/// Local AI and machine learning (owner, 6 Dec 2026): whole words only, since "ai" and "ml"
/// begin other words ("aid", "air", "mlocate"); checked before [`WORDS`], so "AI & machine
/// learning" isn't taken for education by "learning".
const AI_WORDS: &[&str] = &["ai", "ml", "llm", "llms", "genai", "ai_ml"];

/// Prefixes and phrases that mean AI as well.
const AI_PREFIXES: &[&str] = &[
    "artificial",
    "llama",
    "neural",
    "chatbot",
    "machine_learning",
];
const AI_PHRASES: &[&str] = &[
    "machine learning",
    "machine-learning",
    "deep learning",
    "deep-learning",
    "large language model",
];

/// The kind a category belongs to (`apps` for none or an unknown one).
pub fn kind_for(category: Option<&str>) -> &'static str {
    let Some(c) = category else { return "apps" };
    let c = c.to_lowercase();
    // Words are compared at word starts, so "art" doesn't match "smart" and "ide" not "video".
    let words: Vec<&str> = c
        .split(|ch: char| !ch.is_alphanumeric() && ch != '_')
        .filter(|w| !w.is_empty())
        .collect();
    if AI_PHRASES.iter().any(|p| c.contains(p))
        || words
            .iter()
            .any(|w| AI_WORDS.contains(w) || AI_PREFIXES.iter().any(|p| w.starts_with(p)))
    {
        return "ai";
    }
    for (kind, keys) in WORDS {
        if words.iter().any(|w| keys.iter().any(|k| w.starts_with(k))) {
            return kind;
        }
    }
    "apps"
}

/// Debian and RPM package sections (and groups) that name a kind outright; their short codes
/// (`devel`, `net`, `utils`) don't read as words. Library and language sections stay
/// uncategorised: they are what apps are built from, not apps.
const SECTIONS: &[(&str, &str)] = &[
    ("devel", "development"),
    ("vcs", "development"),
    ("debug", "development"),
    ("interpreters", "development"),
    ("net", "internet"),
    ("web", "internet"),
    ("httpd", "internet"),
    ("mail", "communication"),
    ("news", "communication"),
    ("comm", "communication"),
    ("sound", "media"),
    ("video", "media"),
    ("audio", "media"),
    ("multimedia", "media"),
    ("graphics", "graphics"),
    ("games", "games"),
    ("science", "science"),
    ("math", "science"),
    ("electronics", "science"),
    ("hamradio", "science"),
    ("education", "education"),
    ("editors", "utilities"),
    ("utils", "utilities"),
    ("admin", "utilities"),
    ("shells", "utilities"),
    ("text", "office"),
    ("tex", "office"),
    ("doc", "books"),
];

/// The category a feed package falls in, for the console's filters (owner, 4 Dec 2026:
/// category filters on app lists): its section (an apt or RPM section, an F-Droid category, a
/// Chocolatey or winget tag list) or else its keywords, mapped to one of [`KINDS`]; `None`
/// when nothing matches. A section like `universe/devel` counts by its last part.
pub fn kind_for_package(section: Option<&str>, keywords: Option<&str>) -> Option<&'static str> {
    if let Some(sec) = section {
        let last = sec.rsplit('/').next().unwrap_or(sec).trim().to_lowercase();
        if let Some((_, k)) = SECTIONS.iter().find(|(s, _)| *s == last) {
            return Some(k);
        }
        let k = kind_for(Some(sec));
        if k != "apps" {
            return Some(k);
        }
    }
    // Tags: the first tag that names a kind wins, so `browser chromium tools` is internet.
    for tag in keywords
        .unwrap_or_default()
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|t| !t.is_empty())
    {
        let k = kind_for(Some(tag));
        if k != "apps" {
            return Some(k);
        }
    }
    None
}

/// Status and app icons in the same sets (owner, 5 Dec 2026): the App Store itself, compliant and
/// not compliant, warning, error, information, notifications, messages, settings, camera,
/// payment, phone (calls), password, calendar, maps, news, photo, support, contacts, calculator,
/// notes, IoT, network and files, for the user apps.
pub const EXTRA: &[&str] = &[
    "store",
    "compliant",
    "noncompliant",
    "warning",
    "error",
    "info",
    "notification",
    "message",
    "settings",
    "camera",
    "payment",
    "phone",
    "password",
    "calendar",
    "maps",
    "news",
    "photo",
    "support",
    "contacts",
    "calculator",
    "notes",
    "iot",
    "network",
    "files",
    "mail",
    "user",
    "admin",
    "install",
    "uninstall",
    "delete",
    "permission",
    "request",
    "elevate",
    "update",
    "music",
    "share",
    "microphone",
    "clipboard",
    "text",
    "add",
    "keyboard",
    "mouse",
    "usb",
    "services",
    "emoji",
    "switch",
    "lock",
    "unlock",
];

/// The icon sets, in the order the console offers them.
pub const SETS: &[&str] = &[
    "ios",
    "ios_classic",
    "windows7",
    "metro",
    "windows11",
    "material",
    "gnome",
    "kde",
    "xfce",
    "cinnamon",
    "mate",
    "win31",
    "comic",
    "wacky",
    "blocks",
    "cubie",
];

/// The Linux desktop sets (owner, 5 Dec 2026), each in its desktop's own icon style: GNOME
/// (Adwaita), KDE Plasma (Breeze), Xfce (Tango), Cinnamon (Mint-Y) and MATE (Menta). Windows
/// builds leave their pictures out (they would only add size); there they fall back to
/// `windows11`.
pub const LINUX_SETS: &[&str] = &["gnome", "kde", "xfce", "cinnamon", "mate"];

/// Whether this build carries the pictures of `set`.
pub fn has_set(set: &str) -> bool {
    SETS.contains(&set) && (cfg!(not(windows)) || !LINUX_SETS.contains(&set))
}

/// The set for a choice (`auto`, a set name, or a value from a newer server) on a device:
/// `auto` and unknown values give Windows 7 the `windows7` set, Windows 8 and 8.1 `metro`,
/// Windows 10 and 11 `windows11`, Linux the GNOME set ([`for_desktop`] picks the user's own
/// desktop), and Android `material`. `windows_build` is 0 when unknown.
pub fn resolve(choice: &str, platform: crate::Platform, windows_build: u32) -> &'static str {
    if let Some(s) = SETS.iter().find(|s| **s == choice) {
        return s;
    }
    match platform {
        crate::Platform::Android => "material",
        crate::Platform::Windows if (1..9200).contains(&windows_build) => "windows7",
        crate::Platform::Windows if (9200..10240).contains(&windows_build) => "metro",
        crate::Platform::Linux => "gnome",
        _ => "windows11",
    }
}

/// The set for a choice on a Linux desktop: `auto` (or an unknown value) follows the desktop the
/// user runs, from `XDG_CURRENT_DESKTOP` (a colon-separated list, as `ubuntu:GNOME`, `KDE`,
/// `XFCE`, `X-Cinnamon`, `MATE`); a set the admin picked stays. Desktops without a set of their
/// own (and none given) get the GNOME set.
pub fn for_desktop(choice: &str, desktop: Option<&str>) -> &'static str {
    if let Some(s) = SETS.iter().find(|s| **s == choice) {
        return s;
    }
    for d in desktop.unwrap_or_default().split(':') {
        let d = d.trim().to_ascii_lowercase();
        let set = match d.as_str() {
            "kde" | "plasma" => "kde",
            "xfce" => "xfce",
            "x-cinnamon" | "cinnamon" => "cinnamon",
            "mate" => "mate",
            "gnome" | "unity" | "budgie" | "pantheon" | "gnome-flashback" => "gnome",
            _ => continue,
        };
        return set;
    }
    "gnome"
}

/// The built-in package of a set (`ui/assets/icon-packs/<set>.mdmicons`, made by
/// make-icon.py; [`crate::icon_pack`]), when this build carries it.
pub fn pack(set: &str) -> Option<&'static [u8]> {
    Some(match set {
        "ios" => include_bytes!("../../../../ui/assets/icon-packs/ios.mdmicons"),
        "ios_classic" => include_bytes!("../../../../ui/assets/icon-packs/ios_classic.mdmicons"),
        "windows7" => include_bytes!("../../../../ui/assets/icon-packs/windows7.mdmicons"),
        "metro" => include_bytes!("../../../../ui/assets/icon-packs/metro.mdmicons"),
        "windows11" => include_bytes!("../../../../ui/assets/icon-packs/windows11.mdmicons"),
        "material" => include_bytes!("../../../../ui/assets/icon-packs/material.mdmicons"),
        #[cfg(not(windows))]
        "gnome" => include_bytes!("../../../../ui/assets/icon-packs/gnome.mdmicons"),
        #[cfg(not(windows))]
        "kde" => include_bytes!("../../../../ui/assets/icon-packs/kde.mdmicons"),
        #[cfg(not(windows))]
        "xfce" => include_bytes!("../../../../ui/assets/icon-packs/xfce.mdmicons"),
        #[cfg(not(windows))]
        "cinnamon" => include_bytes!("../../../../ui/assets/icon-packs/cinnamon.mdmicons"),
        #[cfg(not(windows))]
        "mate" => include_bytes!("../../../../ui/assets/icon-packs/mate.mdmicons"),
        "win31" => include_bytes!("../../../../ui/assets/icon-packs/win31.mdmicons"),
        "comic" => include_bytes!("../../../../ui/assets/icon-packs/comic.mdmicons"),
        "wacky" => include_bytes!("../../../../ui/assets/icon-packs/wacky.mdmicons"),
        "blocks" => include_bytes!("../../../../ui/assets/icon-packs/blocks.mdmicons"),
        "cubie" => include_bytes!("../../../../ui/assets/icon-packs/cubie.mdmicons"),
        _ => return None,
    })
}

/// Every built-in package's index, read once.
fn indexes() -> &'static std::collections::HashMap<&'static str, crate::icon_pack::Index> {
    static I: std::sync::OnceLock<
        std::collections::HashMap<&'static str, crate::icon_pack::Index>,
    > = std::sync::OnceLock::new();
    I.get_or_init(|| {
        SETS.iter()
            .filter_map(|s| Some((*s, crate::icon_pack::parse(pack(s)?)?)))
            .collect()
    })
}

/// The PNG of a kind in a set (128 x 128) from the set's package; unknown names give `apps` and
/// `windows11`.
pub fn png_in(set: &str, kind: &str) -> &'static [u8] {
    let set = if has_set(set) { set } else { "windows11" };
    let kind = if KINDS.contains(&kind) || EXTRA.contains(&kind) {
        kind
    } else {
        "apps"
    };
    let get = |s: &str, k: &str| indexes().get(s)?.get(pack(s)?, k);
    get(set, kind)
        .or_else(|| get("windows11", kind))
        .or_else(|| get("windows11", "apps"))
        .unwrap_or_default()
}

/// The PNG of a kind in the `windows11` set.
pub fn png(kind: &str) -> &'static [u8] {
    png_in("windows11", kind)
}

/// The icon for an app in `category` from `set`: (media type, PNG bytes).
pub fn for_category(set: &str, category: Option<&str>) -> (&'static str, &'static [u8]) {
    ("image/png", png_in(set, kind_for(category)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Platform;

    #[test]
    fn auto_follows_the_device() {
        assert_eq!(resolve("auto", Platform::Windows, 7601), "windows7");
        assert_eq!(resolve("auto", Platform::Windows, 9600), "metro");
        assert_eq!(resolve("auto", Platform::Windows, 26100), "windows11");
        assert_eq!(resolve("auto", Platform::Windows, 0), "windows11");
        assert_eq!(resolve("auto", Platform::Linux, 0), "gnome");
        assert_eq!(for_desktop("auto", Some("ubuntu:GNOME")), "gnome");
        assert_eq!(for_desktop("auto", Some("KDE")), "kde");
        assert_eq!(for_desktop("auto", Some("XFCE")), "xfce");
        assert_eq!(for_desktop("auto", Some("X-Cinnamon")), "cinnamon");
        assert_eq!(for_desktop("auto", Some("MATE")), "mate");
        assert_eq!(for_desktop("auto", Some("LXQt")), "gnome");
        assert_eq!(for_desktop("auto", None), "gnome");
        assert_eq!(for_desktop("windows7", Some("KDE")), "windows7");
        assert_eq!(resolve("auto", Platform::Android, 0), "material");
        assert_eq!(resolve("metro", Platform::Android, 0), "metro");
        assert_eq!(
            resolve("ios_classic", Platform::Windows, 26100),
            "ios_classic"
        );
        assert_eq!(
            resolve("something_newer", Platform::Windows, 7601),
            "windows7"
        );
    }

    #[test]
    fn feed_packages_map_to_kinds() {
        assert_eq!(
            kind_for_package(Some("universe/devel"), None),
            Some("development")
        );
        assert_eq!(kind_for_package(Some("net"), None), Some("internet"));
        assert_eq!(
            kind_for_package(Some("non-free/games"), None),
            Some("games")
        );
        assert_eq!(kind_for_package(Some("libs"), None), None);
        assert_eq!(kind_for_package(Some("Multimedia"), None), Some("media"));
        assert_eq!(
            kind_for_package(None, Some("zip compression archiver utility")),
            Some("utilities")
        );
        assert_eq!(
            kind_for_package(Some("python"), Some("browser web")),
            Some("internet")
        );
        assert_eq!(kind_for_package(None, None), None);
        assert_eq!(kind_for_package(None, Some("llm ai chat gguf")), Some("ai"));
        assert!(KINDS.contains(&kind_for_package(Some("graphics"), None).unwrap()));
        for (_, k) in SECTIONS {
            assert!(KINDS.contains(k), "{k}");
        }
    }

    #[test]
    fn categories_map_to_kinds() {
        assert_eq!(kind_for(Some("Office")), "office");
        assert_eq!(kind_for(Some("development")), "development");
        assert_eq!(kind_for(Some("Developer Tools")), "development");
        assert_eq!(kind_for(Some("Video")), "media");
        assert_eq!(kind_for(Some("it_admin")), "utilities");
        assert_eq!(kind_for(Some("Games")), "games");
        assert_eq!(kind_for(Some("Health & Fitness")), "health");
        assert_eq!(kind_for(Some("Maps & Navigation")), "travel");
        assert_eq!(kind_for(Some("Books & Reference")), "books");
        assert_eq!(kind_for(Some("Education")), "education");
        assert_eq!(kind_for(Some("Shopping")), "shopping");
        assert_eq!(kind_for(Some("Weather")), "weather");
        assert_eq!(kind_for(Some("Sports")), "sports");
        assert_eq!(kind_for(Some("ai")), "ai");
        assert_eq!(kind_for(Some("AI & machine learning")), "ai");
        assert_eq!(kind_for(Some("Local AI")), "ai");
        assert_eq!(kind_for(Some("Machine Learning")), "ai");
        assert_eq!(kind_for(Some("LLM tools")), "ai");
        assert_eq!(
            kind_for(Some("First aid")),
            "apps",
            "ai only as a whole word"
        );
        assert_eq!(kind_for(Some("Air travel")), "travel");
        assert_eq!(kind_for(Some("E-learning")), "education");
        assert_eq!(
            kind_for(Some("Smart home")),
            "apps",
            "no match inside words"
        );
        assert_eq!(kind_for(Some("")), "apps");
        assert_eq!(kind_for(None), "apps");
    }

    #[test]
    fn every_kind_has_a_png_of_its_own_in_every_set() {
        for s in SETS.iter().filter(|s| has_set(s)) {
            // Every set this build has comes as a package with every kind, each its own picture.
            let index = crate::icon_pack::parse(pack(s).expect("a package")).expect("readable");
            assert_eq!(index.set, *s);
            let mut seen = std::collections::HashSet::new();
            for k in KINDS.iter().chain(EXTRA) {
                let p = png_in(s, k);
                assert!(p.starts_with(b"\x89PNG\r\n\x1a\n"), "{s} {k}");
                assert!(
                    index.get(pack(s).unwrap(), k).is_some(),
                    "{s} {k} in the package"
                );
                assert!(seen.insert(p), "{s} {k} shares a picture");
            }
        }
        for (k, _) in WORDS {
            assert!(KINDS.contains(k), "{k}");
        }
    }
}
