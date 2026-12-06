// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Printing answers: `table` (default, readable columns), `wide` (no truncation) or `json`
//! (the server's answer exactly as received, for scripts and `jq`).
//!
//! Tables are built from the JSON itself, so a field the server adds later shows up in
//! `--columns` and `json` without a change here; the per-command defaults only pick what is worth
//! a column.

use serde_json::Value;
use std::io::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    Table,
    Wide,
    Json,
}

pub struct Out {
    pub format: Format,
    /// Overrides the command's default columns.
    pub columns: Option<Vec<String>>,
    pub no_headers: bool,
}

/// Longest cell in `table` format; `wide` shows everything.
const MAX_CELL: usize = 48;

/// The rows of an answer: a bare array, or the array under `items` (paged lists) or another key.
pub fn rows<'a>(v: &'a Value, key: Option<&str>) -> Option<&'a Vec<Value>> {
    if let Some(a) = v.as_array() {
        return Some(a);
    }
    if let Some(k) = key {
        if let Some(a) = v.get(k).and_then(Value::as_array) {
            return Some(a);
        }
    }
    v.get("items").and_then(Value::as_array)
}

impl Out {
    /// A list answer. `cols` are the default columns (dotted paths into each row).
    pub fn list(&self, v: &Value, key: Option<&str>, cols: &[&str]) {
        if self.format == Format::Json {
            return self.json(v);
        }
        let Some(items) = rows(v, key) else {
            return self.object(v);
        };
        let cols: Vec<String> = match &self.columns {
            Some(c) => c.clone(),
            None if !cols.is_empty() => cols.iter().map(|s| s.to_string()).collect(),
            None => guess_columns(items),
        };
        let mut lines: Vec<Vec<String>> = Vec::with_capacity(items.len() + 1);
        if !self.no_headers {
            lines.push(cols.iter().map(|c| c.to_uppercase()).collect());
        }
        for it in items {
            lines.push(cols.iter().map(|c| self.cell(lookup(it, c))).collect());
        }
        print_table(&lines);
        if items.is_empty() && !self.no_headers {
            eprintln!("(none)");
        }
        if let Some(c) = v.get("next_cursor").and_then(Value::as_str) {
            eprintln!("(more: --all, or --cursor {c})");
        }
    }

    /// A single object: `field  value` lines (nested objects and arrays as compact JSON).
    pub fn object(&self, v: &Value) {
        if self.format == Format::Json {
            return self.json(v);
        }
        match v {
            Value::Object(m) => {
                let fields: Vec<(&String, &Value)> = match &self.columns {
                    Some(cols) => m.iter().filter(|(k, _)| cols.contains(k)).collect(),
                    None => m.iter().collect(),
                };
                let lines: Vec<Vec<String>> = fields
                    .into_iter()
                    .map(|(k, val)| vec![k.clone(), self.cell(Some(val))])
                    .collect();
                print_table(&lines);
            }
            Value::Null => {}
            Value::String(s) => println!("{s}"),
            other => println!("{other}"),
        }
    }

    pub fn json(&self, v: &Value) {
        let mut out = std::io::stdout().lock();
        let _ = serde_json::to_writer_pretty(&mut out, v);
        let _ = writeln!(out);
    }

    fn cell(&self, v: Option<&Value>) -> String {
        let s = match v {
            None | Some(Value::Null) => "-".to_string(),
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(a)) if a.iter().all(|x| x.is_string() || x.is_number()) => a
                .iter()
                .map(|x| {
                    x.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| x.to_string())
                })
                .collect::<Vec<_>>()
                .join(","),
            Some(other) => other.to_string(),
        };
        let s = s.replace(['\n', '\r', '\t'], " ");
        if self.format == Format::Table && s.chars().count() > MAX_CELL {
            let mut t: String = s.chars().take(MAX_CELL - 1).collect();
            t.push('…');
            t
        } else {
            s
        }
    }
}

/// `a.b.c` into nested objects; a key that itself contains dots is tried first.
pub fn lookup<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    if let Some(x) = v.get(path) {
        return Some(x);
    }
    let mut cur = v;
    for part in path.split('.') {
        cur = match cur {
            Value::Object(m) => m.get(part)?,
            Value::Array(a) => a.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Columns for an answer with no defaults: the scalar fields of the first row, at most eight.
fn guess_columns(items: &[Value]) -> Vec<String> {
    let Some(Value::Object(m)) = items.first() else {
        return vec!["value".into()];
    };
    m.iter()
        .filter(|(_, v)| !v.is_object() && !v.is_array())
        .map(|(k, _)| k.clone())
        .take(8)
        .collect()
}

fn print_table(lines: &[Vec<String>]) {
    let n = lines.iter().map(Vec::len).max().unwrap_or(0);
    let mut width = vec![0usize; n];
    for l in lines {
        for (i, c) in l.iter().enumerate() {
            width[i] = width[i].max(c.chars().count());
        }
    }
    let mut out = std::io::stdout().lock();
    for l in lines {
        let mut s = String::new();
        for (i, c) in l.iter().enumerate() {
            s.push_str(c);
            if i + 1 < l.len() {
                for _ in c.chars().count()..width[i] + 2 {
                    s.push(' ');
                }
            }
        }
        let _ = writeln!(out, "{}", s.trim_end());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn finds_rows_and_paths() {
        let v = json!({"items": [{"a": {"b": 1}}], "next_cursor": null});
        assert_eq!(rows(&v, None).unwrap().len(), 1);
        assert_eq!(lookup(&rows(&v, None).unwrap()[0], "a.b"), Some(&json!(1)));
        let s = json!({"settings": [1, 2]});
        assert_eq!(rows(&s, Some("settings")).unwrap().len(), 2);
        assert!(rows(&json!({"x": 1}), None).is_none());
        assert_eq!(lookup(&json!({"l": [5, 6]}), "l.1"), Some(&json!(6)));
    }

    #[test]
    fn cells() {
        let o = Out {
            format: Format::Table,
            columns: None,
            no_headers: false,
        };
        assert_eq!(o.cell(None), "-");
        assert_eq!(o.cell(Some(&json!(["a", "b"]))), "a,b");
        assert_eq!(o.cell(Some(&json!("x\ny"))), "x y");
        assert_eq!(
            o.cell(Some(&json!("x".repeat(100)))).chars().count(),
            MAX_CELL
        );
        let w = Out {
            format: Format::Wide,
            ..o
        };
        assert_eq!(w.cell(Some(&json!("x".repeat(100)))).len(), 100);
    }

    #[test]
    fn guesses_scalar_columns() {
        let c = guess_columns(&[json!({"id": 1, "nested": {}, "name": "x"})]);
        assert_eq!(c, vec!["id", "name"]);
    }
}
