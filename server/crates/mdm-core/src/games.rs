// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Inventory section `games` (docs/design/games-inventory.md): games installed through launchers
//! and stores, which the app list often doesn't have. Sent only while `mdm.agent_config@1`
//! `report_games` is on, and never by a personal phone. A device without the section doesn't
//! report games; that never means it has none.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const SECTION: &str = "games";

/// Most games one device may report.
pub const MAX_GAMES: usize = 2_000;
const MAX_LAUNCHERS: usize = 50;
/// Longest name, path or key kept, in characters.
pub const MAX_NAME: usize = 200;
pub const MAX_PATH: usize = 1_000;
/// The agent leaves games out beyond this, so the section always fits
/// [`crate::inventory::MAX_SECTION_BYTES`].
const FITS: usize = 900 * 1024;

/// The launcher's list was read.
pub const READ: &str = "read";
/// The launcher is installed, but its list is missing or not in a form the agent knows.
pub const UNREADABLE: &str = "unreadable";

/// A launcher found on the device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Launcher {
    /// `steam`, `epic`, `gog`, `xbox`, `android`; a newer agent's stay as they are.
    pub id: String,
    pub state: String,
    /// Its own entry in the app list, where it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_key: Option<String>,
}

/// One installed game.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Game {
    pub launcher: String,
    /// The launcher's own id for it.
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// Its folder; begins at `~` inside a person's home folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Its entry in the app list, where it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_key: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Games {
    #[serde(default)]
    pub launchers: Vec<Launcher>,
    #[serde(default)]
    pub games: Vec<Game>,
    /// More games were found than are listed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// Reporting was turned off: replaces the list the server holds, once. Counts as not reported.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off: bool,
}

impl Games {
    /// What a device sends once reporting is turned off.
    pub fn turned_off() -> Games {
        Games {
            off: true,
            ..Games::default()
        }
    }

    /// Sorts, removes doubles and cuts to what the server takes.
    pub fn fit(mut self) -> Games {
        for g in &mut self.games {
            g.name = clip(&g.name, MAX_NAME);
            g.path = g.path.as_deref().map(|p| clip(p, MAX_PATH));
        }
        self.sort();
        let mut size = 0;
        let mut kept = 0;
        for g in &self.games {
            size += serde_json::to_vec(g).map_or(0, |v| v.len() + 1);
            if kept == MAX_GAMES || size > FITS {
                self.truncated = true;
                break;
            }
            kept += 1;
        }
        self.games.truncate(kept);
        self
    }

    fn sort(&mut self) {
        let key = |g: &Game| (g.launcher.clone(), g.id.clone());
        self.games.sort_by_key(key);
        self.games.dedup_by_key(|g| key(g));
        self.launchers.sort_by(|a, b| a.id.cmp(&b.id));
        self.launchers.dedup_by(|a, b| a.id == b.id);
    }
}

fn clip(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Checks a section and returns it sorted, without doubles.
pub fn parse(value: &Value) -> Result<Games, String> {
    // serde would take a list as an object without any field.
    if !value.is_object() {
        return Err(format!("section `{SECTION}` must be an object"));
    }
    let mut g: Games = serde_json::from_value(value.clone())
        .map_err(|e| format!("section `{SECTION}` is malformed: {e}"))?;
    if g.games.len() > MAX_GAMES || g.launchers.len() > MAX_LAUNCHERS {
        return Err(format!(
            "section `{SECTION}` has more than {MAX_GAMES} games or {MAX_LAUNCHERS} launchers"
        ));
    }
    let long = |s: &str, max: usize| s.chars().count() > max;
    for x in &g.games {
        if x.id.trim().is_empty() || x.launcher.trim().is_empty() {
            return Err("every game needs a `launcher` and an `id`".into());
        }
        if long(&x.launcher, 50)
            || long(&x.id, MAX_NAME)
            || long(&x.name, MAX_NAME)
            || x.path.as_deref().is_some_and(|p| long(p, MAX_PATH))
            || x.app_key.as_deref().is_some_and(|k| long(k, 512))
        {
            return Err(format!("section `{SECTION}` has a value that is too long"));
        }
    }
    if g.launchers
        .iter()
        .any(|l| l.id.trim().is_empty() || long(&l.id, 50) || long(&l.state, 50))
    {
        return Err(format!("section `{SECTION}` has a malformed launcher"));
    }
    g.sort();
    Ok(g)
}

/// The items of the change history: a game that comes or goes, a launcher that can or can't be
/// read. Sizes change with every update and stay out, as does everything that vanished only
/// because reporting was turned off.
pub fn items(g: &Games) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for x in &g.games {
        out.insert(
            format!("game:{}:{}", x.launcher, x.id),
            json!({"name": x.name, "path": x.path}),
        );
    }
    for l in &g.launchers {
        out.insert(format!("launcher:{}", l.id), json!({"state": l.state}));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn game(id: &str) -> Game {
        Game {
            launcher: "steam".into(),
            id: id.into(),
            name: "Half-Life".into(),
            size_bytes: Some(1),
            path: Some("D:\\Steam\\common\\Half-Life".into()),
            app_key: None,
        }
    }

    #[test]
    fn a_full_list_always_fits_what_the_server_takes() {
        let mut g = Games {
            games: (0..5_000)
                .map(|n| Game {
                    name: "\u{1F3AE}".repeat(500),
                    path: Some("\u{1F3AE}".repeat(5_000)),
                    ..game(&n.to_string())
                })
                .collect(),
            ..Games::default()
        };
        g.games.push(game("1"));
        let g = g.fit();
        assert!(g.truncated && !g.games.is_empty() && g.games.len() < MAX_GAMES);
        let v = serde_json::to_value(&g).unwrap();
        assert!(crate::inventory::normalize_section(SECTION, &v).is_ok());
    }

    #[test]
    fn the_order_of_a_list_and_sizes_are_no_change() {
        let a = Games {
            games: vec![game("70"), game("220"), game("70")],
            ..Games::default()
        };
        let mut b = Games {
            games: vec![game("220"), game("70")],
            ..Games::default()
        };
        let norm = |g: &Games| {
            crate::inventory::normalize_section(SECTION, &serde_json::to_value(g).unwrap()).unwrap()
        };
        assert_eq!(norm(&a), norm(&b));
        b.games[0].size_bytes = Some(9);
        assert_eq!(items(&a), items(&b));
    }

    #[test]
    fn malformed_lists_are_refused_and_newer_launchers_kept() {
        for bad in [
            json!([]),
            json!({"games": [{"launcher": "steam", "id": "", "name": "x"}]}),
            json!({"games": [{"launcher": "steam", "id": "1", "name": "x".repeat(300)}]}),
            json!({"launchers": [{"id": "", "state": "read"}]}),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        let ok = parse(&json!({"launchers": [{"id": "newstore", "state": "asleep", "extra": 1}]}));
        assert_eq!(ok.unwrap().launchers[0].id, "newstore");
        assert!(
            parse(&serde_json::to_value(Games::turned_off()).unwrap())
                .unwrap()
                .off
        );
    }
}
