// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Three-way merge of synced items on the device (docs/design/user-settings-sync.md,
//! "Conflicts and merging").
//!
//! The device keeps the **base** (the item at its last successful sync). On a compare-and-set
//! conflict it has base, ours and theirs, and merges field by field: a field changed on one side
//! takes that side's value; changed to the same value on both, that value; changed differently on
//! both, the provider's [`Rule`] decides: the newer side wins (the other goes to the history), or,
//! for secrets, the person is asked while the device keeps its own value. Objects are merged
//! recursively; arrays are whole values unless the provider merges them with [`merge_set`] or
//! [`merge_ordered`].

use super::{HistoryEntry, ItemPlain};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value};

/// What happens when both sides changed a field to different values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// The later `modified_at` wins; the other value is kept in the history.
    NewerWins,
    /// Ask the person; until they answer, the device keeps its own value.
    Ask,
}

/// A field both sides changed that the person has to decide.
#[derive(Debug, Clone, PartialEq)]
pub struct Conflict {
    /// JSON pointer of the field inside `value` (`""` for the whole value or a delete).
    pub path: String,
    pub ours: Option<Value>,
    pub theirs: Option<Value>,
    pub their_device: String,
    pub their_time: String,
}

/// The merged item and anything left for the person.
#[derive(Debug, Clone, PartialEq)]
pub struct Merged {
    pub item: ItemPlain,
    pub conflicts: Vec<Conflict>,
}

/// Reads an item's time, clamped to at most a day ahead of `now` (a fast clock can't win forever).
pub fn effective_time(item: &ItemPlain, now: DateTime<Utc>) -> DateTime<Utc> {
    let t = DateTime::parse_from_rfc3339(&item.modified_at)
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or(DateTime::<Utc>::MIN_UTC);
    t.min(now + Duration::days(1))
}

fn newer<'a>(ours: &'a ItemPlain, theirs: &'a ItemPlain, now: DateTime<Utc>) -> bool {
    // Ties go to the device ID that sorts last, so every device picks the same side.
    let (a, b) = (effective_time(ours, now), effective_time(theirs, now));
    a > b || (a == b && ours.device >= theirs.device)
}

struct Ctx<'a> {
    rule: &'a dyn Fn(&str) -> Rule,
    ours_newer: bool,
    conflicts: Vec<Conflict>,
    replaced: Vec<Value>,
    their_device: String,
    their_time: String,
}

fn merge_value(
    c: &mut Ctx,
    path: &str,
    base: Option<&Value>,
    ours: Option<&Value>,
    theirs: Option<&Value>,
) -> Option<Value> {
    if ours == theirs {
        return ours.cloned();
    }
    if ours == base {
        return theirs.cloned();
    }
    if theirs == base {
        return ours.cloned();
    }
    if let (Some(Value::Object(o)), Some(Value::Object(t))) = (ours, theirs) {
        let b = match base {
            Some(Value::Object(b)) => Some(b),
            _ => None,
        };
        let mut keys: Vec<&String> = o.keys().chain(t.keys()).collect();
        if let Some(b) = b {
            keys.extend(b.keys());
        }
        keys.sort();
        keys.dedup();
        let mut out = Map::new();
        for k in keys {
            let p = format!("{path}/{}", k.replace('~', "~0").replace('/', "~1"));
            if let Some(v) = merge_value(c, &p, b.and_then(|b| b.get(k)), o.get(k), t.get(k)) {
                out.insert(k.clone(), v);
            }
        }
        return Some(Value::Object(out));
    }
    match (c.rule)(path) {
        Rule::NewerWins => {
            let (win, lose) = if c.ours_newer {
                (ours, theirs)
            } else {
                (theirs, ours)
            };
            if let Some(l) = lose {
                c.replaced.push(l.clone());
            }
            win.cloned()
        }
        Rule::Ask => {
            c.conflicts.push(Conflict {
                path: path.to_string(),
                ours: ours.cloned(),
                theirs: theirs.cloned(),
                their_device: c.their_device.clone(),
                their_time: c.their_time.clone(),
            });
            ours.cloned()
        }
    }
}

/// Merges two versions of one item against their common `base` (None: no base, e.g. a first sync
/// or a long absence). `rule` gives the rule for a JSON pointer inside `value`; `now` is the
/// server's time from the sync answer. The result carries the newer side's `modified_at` and
/// device, a history with the replaced values, and conflicts the person must decide.
pub fn merge_items(
    base: Option<&ItemPlain>,
    ours: &ItemPlain,
    theirs: &ItemPlain,
    rule: &dyn Fn(&str) -> Rule,
    now: DateTime<Utc>,
) -> Merged {
    let ours_newer = newer(ours, theirs, now);
    let mut c = Ctx {
        rule,
        ours_newer,
        conflicts: vec![],
        replaced: vec![],
        their_device: theirs.device.clone(),
        their_time: theirs.modified_at.clone(),
    };
    let (latest, other) = if ours_newer {
        (ours, theirs)
    } else {
        (theirs, ours)
    };
    let mut item = latest.clone();

    // Deleted on one side.
    if ours.deleted || theirs.deleted {
        if ours.deleted && theirs.deleted {
            return Merged {
                item,
                conflicts: vec![],
            };
        }
        let (gone, kept) = if ours.deleted {
            (ours, theirs)
        } else {
            (theirs, ours)
        };
        let kept_changed = match base {
            Some(b) => {
                b.deleted || b.value != kept.value || b.value_by_platform != kept.value_by_platform
            }
            // No base: the later of the delete and the other side's last change wins.
            None => !newer(gone, kept, now),
        };
        if !kept_changed {
            return Merged {
                item: gone.clone(),
                conflicts: vec![],
            };
        }
        let asks = rule("") == Rule::Ask || contains_ask(&kept.value, "", rule);
        let mut item = kept.clone();
        merge_history(&mut item, ours, theirs);
        if asks {
            // Changed on one side, deleted on the other: kept (it comes back), and the person asked.
            let (o, t) = if ours.deleted {
                (None, Some(kept.value.clone()))
            } else {
                (Some(kept.value.clone()), None)
            };
            c.conflicts.push(Conflict {
                path: String::new(),
                ours: o,
                theirs: t,
                their_device: theirs.device.clone(),
                their_time: theirs.modified_at.clone(),
            });
        }
        return Merged {
            item,
            conflicts: c.conflicts,
        };
    }

    let base_value = base.filter(|b| !b.deleted).map(|b| &b.value);
    item.value = merge_value(
        &mut c,
        "",
        base_value,
        Some(&ours.value),
        Some(&theirs.value),
    )
    .unwrap_or(Value::Null);

    let base_pf = base
        .filter(|b| !b.deleted)
        .map(|b| Value::Object(b.value_by_platform.clone()));
    let pf = merge_value(
        &mut c,
        "#platform",
        base_pf.as_ref(),
        Some(&Value::Object(ours.value_by_platform.clone())),
        Some(&Value::Object(theirs.value_by_platform.clone())),
    );
    item.value_by_platform = match pf {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };

    merge_history(&mut item, ours, theirs);
    if !c.replaced.is_empty() {
        item.push_history(HistoryEntry {
            value: other.value.clone(),
            modified_at: other.modified_at.clone(),
            device: other.device.clone(),
        });
    }
    Merged {
        item,
        conflicts: c.conflicts,
    }
}

fn contains_ask(v: &Value, path: &str, rule: &dyn Fn(&str) -> Rule) -> bool {
    if rule(path) == Rule::Ask {
        return true;
    }
    match v {
        Value::Object(m) => m
            .iter()
            .any(|(k, v)| contains_ask(v, &format!("{path}/{k}"), rule)),
        _ => false,
    }
}

fn merge_history(item: &mut ItemPlain, ours: &ItemPlain, theirs: &ItemPlain) {
    let mut all: Vec<HistoryEntry> = ours
        .history
        .iter()
        .chain(theirs.history.iter())
        .cloned()
        .collect();
    all.sort_by(|a, b| b.modified_at.cmp(&a.modified_at));
    all.dedup_by(|a, b| a.value == b.value);
    all.retain(|h| h.value != item.value);
    all.truncate(super::MAX_HISTORY);
    item.history = all;
}

/// Merges arrays as sets (known hosts, extension lists): what either side added is in, what
/// either side removed since the base is out. Order: ours, then theirs' additions.
pub fn merge_set(base: &[Value], ours: &[Value], theirs: &[Value]) -> Vec<Value> {
    let removed = |v: &Value| base.contains(v) && (!ours.contains(v) || !theirs.contains(v));
    let mut out: Vec<Value> = ours.iter().filter(|v| !removed(v)).cloned().collect();
    for v in theirs {
        if !out.contains(v) && !removed(v) {
            out.push(v.clone());
        }
    }
    out
}

/// Merges ordered lists (taskbar pins): the set merge of [`merge_set`], in the order of the side
/// that changed the order most recently (`ours_newer`), with the other side's additions placed
/// after the element they followed there.
pub fn merge_ordered(
    base: &[Value],
    ours: &[Value],
    theirs: &[Value],
    ours_newer: bool,
) -> Vec<Value> {
    let members = merge_set(base, ours, theirs);
    let (lead, other) = if ours_newer {
        (ours, theirs)
    } else {
        (theirs, ours)
    };
    let mut out: Vec<Value> = lead
        .iter()
        .filter(|v| members.contains(v))
        .cloned()
        .collect();
    for (i, v) in other.iter().enumerate() {
        if out.contains(v) || !members.contains(v) {
            continue;
        }
        let after = other[..i]
            .iter()
            .rev()
            .find_map(|p| out.iter().position(|o| o == p));
        match after {
            Some(pos) => out.insert(pos + 1, v.clone()),
            None => out.insert(0, v.clone()),
        }
    }
    out
}

/// Merges text line by line against the base (WinMerge filters, `.ssh/config` blocks are merged
/// by their provider). Line endings must already be normalised to `\n`. Where both sides changed
/// the same region differently, the newer side's lines win and `false` is returned in the second
/// field so the caller keeps the other text in the history.
pub fn merge_text(base: &str, ours: &str, theirs: &str, ours_newer: bool) -> (String, bool) {
    if ours == theirs || theirs == base {
        return (ours.to_string(), true);
    }
    if ours == base {
        return (theirs.to_string(), true);
    }
    let b: Vec<&str> = base.lines().collect();
    let o: Vec<&str> = ours.lines().collect();
    let t: Vec<&str> = theirs.lines().collect();
    let ho = hunks(&b, &o);
    let ht = hunks(&b, &t);
    // Overlapping hunks with different content are a real conflict.
    for x in &ho {
        for y in &ht {
            let overlap = x.0 < y.1.max(y.0 + 1) && y.0 < x.1.max(x.0 + 1);
            if overlap && (x.0, x.1, &x.2) != (y.0, y.1, &y.2) {
                let win = if ours_newer { ours } else { theirs };
                return (win.to_string(), false);
            }
        }
    }
    let mut all: Vec<&(usize, usize, Vec<String>)> = ho.iter().chain(ht.iter()).collect();
    all.sort_by_key(|h| (h.0, h.1));
    all.dedup();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    for (start, end, lines) in all {
        while i < *start {
            out.push(b[i].to_string());
            i += 1;
        }
        out.extend(lines.iter().cloned());
        i = (*end).max(i);
    }
    while i < b.len() {
        out.push(b[i].to_string());
        i += 1;
    }
    let mut s = out.join("\n");
    if ours.ends_with('\n') || theirs.ends_with('\n') {
        s.push('\n');
    }
    (s, true)
}

/// Changed regions of `new` against `old`: (start, end) in `old` and the replacement lines,
/// from a longest-common-subsequence alignment (files here are small).
fn hunks(old: &[&str], new: &[&str]) -> Vec<(usize, usize, Vec<String>)> {
    let (n, m) = (old.len(), new.len());
    let mut l = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            l[i][j] = if old[i] == new[j] {
                l[i + 1][j + 1] + 1
            } else {
                l[i + 1][j].max(l[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < n || j < m {
        if i < n && j < m && old[i] == new[j] {
            i += 1;
            j += 1;
            continue;
        }
        let (si, sj) = (i, j);
        while (i < n || j < m) && !(i < n && j < m && old[i] == new[j]) {
            if j < m && (i == n || l[i][j + 1] >= l[i + 1][j]) {
                j += 1;
            } else {
                i += 1;
            }
        }
        out.push((si, i, new[sj..j].iter().map(|s| s.to_string()).collect()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn it(v: Value, at: &str, dev: &str) -> ItemPlain {
        ItemPlain {
            provider: "browser.bookmarks@1".into(),
            key: "guid-1".into(),
            value: v,
            value_by_platform: Map::new(),
            platforms: vec![],
            modified_at: at.into(),
            device: dev.into(),
            deleted: false,
            history: vec![],
        }
    }

    fn now() -> DateTime<Utc> {
        "2026-12-05T12:00:00Z".parse().unwrap()
    }

    fn newer_wins(_: &str) -> Rule {
        Rule::NewerWins
    }

    fn secret_asks(p: &str) -> Rule {
        if p == "/secret" {
            Rule::Ask
        } else {
            Rule::NewerWins
        }
    }

    #[test]
    fn renamed_here_and_moved_there_keeps_both() {
        let base = it(
            json!({"title": "Docs", "parent": "bar", "url": "https://a"}),
            "2026-12-05T08:00:00Z",
            "a",
        );
        let ours = it(
            json!({"title": "Team docs", "parent": "bar", "url": "https://a"}),
            "2026-12-05T09:00:00Z",
            "a",
        );
        let theirs = it(
            json!({"title": "Docs", "parent": "work", "url": "https://a"}),
            "2026-12-05T10:00:00Z",
            "b",
        );
        let m = merge_items(Some(&base), &ours, &theirs, &newer_wins, now());
        assert_eq!(
            m.item.value,
            json!({"title": "Team docs", "parent": "work", "url": "https://a"})
        );
        assert!(m.conflicts.is_empty());
        assert!(m.item.history.is_empty());
    }

    #[test]
    fn same_field_newer_wins_and_older_goes_to_history() {
        let base = it(json!({"v": 1}), "2026-12-05T08:00:00Z", "a");
        let ours = it(json!({"v": 2}), "2026-12-05T09:00:00Z", "a");
        let theirs = it(json!({"v": 3}), "2026-12-05T10:00:00Z", "b");
        let m = merge_items(Some(&base), &ours, &theirs, &newer_wins, now());
        assert_eq!(m.item.value, json!({"v": 3}));
        assert_eq!(m.item.device, "b");
        assert_eq!(m.item.history[0].value, json!({"v": 2}));
    }

    #[test]
    fn a_clock_far_ahead_does_not_win() {
        let ours = it(json!({"v": 2}), "2026-12-05T11:00:00Z", "a");
        let theirs = it(json!({"v": 3}), "2030-01-01T00:00:00Z", "b");
        // Clamped to now + 1 day, still later than ours, so it wins, but no further than that.
        assert_eq!(effective_time(&theirs, now()), now() + Duration::days(1));
        let m = merge_items(None, &ours, &theirs, &newer_wins, now());
        assert_eq!(m.item.value, json!({"v": 3}));
    }

    #[test]
    fn differing_secrets_are_asked_and_ours_kept_meanwhile() {
        let base = it(
            json!({"user": "alice", "secret": "s0"}),
            "2026-12-05T08:00:00Z",
            "a",
        );
        let ours = it(
            json!({"user": "alice", "secret": "s1"}),
            "2026-12-05T09:00:00Z",
            "a",
        );
        let theirs = it(
            json!({"user": "alice", "secret": "s2"}),
            "2026-12-05T10:00:00Z",
            "b",
        );
        let m = merge_items(Some(&base), &ours, &theirs, &secret_asks, now());
        assert_eq!(m.item.value["secret"], "s1");
        assert_eq!(m.conflicts.len(), 1);
        assert_eq!(m.conflicts[0].path, "/secret");
        assert_eq!(m.conflicts[0].theirs, Some(json!("s2")));
    }

    #[test]
    fn edit_beats_delete_and_unchanged_follows_delete() {
        let base = it(json!({"v": 1}), "2026-12-05T08:00:00Z", "a");
        let mut gone = it(json!(null), "2026-12-05T10:00:00Z", "b");
        gone.deleted = true;
        let edited = it(json!({"v": 2}), "2026-12-05T09:00:00Z", "a");
        let m = merge_items(Some(&base), &edited, &gone, &newer_wins, now());
        assert!(!m.item.deleted);
        assert_eq!(m.item.value, json!({"v": 2}));
        let m = merge_items(Some(&base), &base, &gone, &newer_wins, now());
        assert!(m.item.deleted);
        // A credential changed here and deleted there: kept, and the person is asked.
        let m = merge_items(Some(&base), &edited, &gone, &secret_asks_all, now());
        assert!(!m.item.deleted);
        assert_eq!(m.conflicts.len(), 1);
    }

    fn secret_asks_all(_: &str) -> Rule {
        Rule::Ask
    }

    #[test]
    fn set_and_ordered_lists() {
        let b = [json!("a"), json!("b"), json!("c")];
        let o = [json!("a"), json!("c"), json!("d")]; // removed b, added d
        let t = [json!("c"), json!("a"), json!("b"), json!("e")]; // reordered, added e
        assert_eq!(
            merge_set(&b, &o, &t),
            vec![json!("a"), json!("c"), json!("d"), json!("e")]
        );
        // Theirs reordered more recently; d goes after c, which it followed in ours.
        assert_eq!(
            merge_ordered(&b, &o, &t, false),
            vec![json!("c"), json!("d"), json!("a"), json!("e")]
        );
    }

    #[test]
    fn text_merges_separate_regions_and_flags_overlaps() {
        let base = "one\ntwo\nthree\nfour\n";
        let ours = "ONE\ntwo\nthree\nfour\n";
        let theirs = "one\ntwo\nthree\nFOUR\n";
        assert_eq!(
            merge_text(base, ours, theirs, true),
            ("ONE\ntwo\nthree\nFOUR\n".to_string(), true)
        );
        let theirs2 = "uno\ntwo\nthree\nfour\n";
        assert_eq!(
            merge_text(base, ours, theirs2, false),
            (theirs2.to_string(), false)
        );
        // Insertions at the end on both sides.
        let o3 = "one\ntwo\nthree\nfour\nfive\n";
        assert_eq!(merge_text(base, o3, base, true).0, o3);
    }
}
