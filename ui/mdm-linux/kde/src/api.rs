// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The questions the QML asks, as JSON: `{"op": …}` in, an object out. Words are already in the
//! person's language, so the QML only draws.

use base64::Engine;
use mdm_core::local::StoreApp;
use mdm_core::store::{CatalogApp, HistoryEntry, StoreFilter};
use mdm_linux_common as common;
use mdm_linux_common::{Day, Tone, View};
use mdm_ui_core::about;
use mdm_ui_core::i18n::{tr, trf};
use mdm_ui_core::info::choose_action;
use serde_json::{json, Value};

pub fn answer(question: &[u8]) -> String {
    let q: Value = serde_json::from_slice(question).unwrap_or_default();
    match ask(&q) {
        Ok(v) => v,
        Err(e) => json!({ "error": e }),
    }
    .to_string()
}

fn ask(q: &Value) -> Result<Value, String> {
    let text = |k: &str| q[k].as_str().unwrap_or_default();
    let number = |k: &str| q[k].as_u64().and_then(|n| u32::try_from(n).ok());
    let set = q["icons"].as_str();
    Ok(match text("op") {
        "words" => {
            let mut w = mdm_ui_core::store::strings();
            w.insert("about.lines".into(), json!(about::lines()));
            Value::Object(w)
        }
        "list" => {
            let view = View {
                query: text("query").into(),
                category: q["category"].as_str().map(String::from),
                filter: match text("filter") {
                    "installed" => Some(StoreFilter::Installed),
                    "available" => Some(StoreFilter::Available),
                    "updates" => Some(StoreFilter::Updates),
                    _ => None,
                },
            };
            let limit = number("limit").unwrap_or(common::PAGE);
            let p = common::list_from_start(&view, limit)?;
            let categories = common::categories(&p);
            json!({
                "empty": p.apps.is_empty().then(|| common::nothing(&p, &view)),
                "apps": p.apps.iter().map(app).collect::<Vec<_>>(),
                "busy": p.apps.iter().any(common::installing),
                "total": p.total,
                "counts": p.counts,
                "categories": categories
                    .iter()
                    .map(|(id, name, count)| json!({ "id": id, "name": name, "count": count }))
                    .collect::<Vec<_>>(),
                "gone": common::category_gone(&p, view.category.as_deref()),
                "unapproved": p.unapproved_allowed,
                "icons": p.icon_set,
                // The words of **Install all updates**, or null: no button.
                "update_all": common::update_all(&p, &view),
            })
        }
        "catalog" => {
            let offset = number("offset").unwrap_or(0);
            let (items, total) = common::catalog(text("query"), offset).map_err(|e| {
                trf(
                    "Unapproved apps can't be listed right now: {reason}",
                    &[("reason", &e)],
                )
            })?;
            json!({
                "empty": (items.is_empty() && offset == 0).then(|| tr("No apps match.")),
                "apps": items.iter().map(catalog_app).collect::<Vec<_>>(),
                "total": total,
            })
        }
        "history" => {
            let limit = number("limit").unwrap_or(common::PAGE);
            let (items, total) = common::history(text("query"), limit)?;
            json!({
                "empty": items.is_empty().then(|| common::no_history(text("query"))),
                "apps": items.iter().map(change).collect::<Vec<_>>(),
                "total": total,
            })
        }
        "restart" => {
            let others = q["others"].as_bool().unwrap_or_default();
            if common::restart(others)? {
                json!({ "others": true })
            } else {
                json!({ "said": tr("Restarting…") })
            }
        }
        "install" => {
            common::install(text("id")).map_err(|e| trf("Failed: {reason}", &[("reason", &e)]))?;
            json!({})
        }
        "install_updates" => {
            let asked = common::install_updates()
                .map_err(|e| trf("Failed: {reason}", &[("reason", &e)]))?;
            json!({ "asked": asked })
        }
        "request" => {
            let c: CatalogApp = serde_json::from_str(text("package")).map_err(|e| e.to_string())?;
            common::ask(&c, text("reason"))
                .map_err(|e| trf("Couldn't send: {reason}", &[("reason", &e)]))?;
            json!({ "said": tr("Request sent. IT will look at it."), "state": tr("Requested") })
        }
        "icon" => {
            let own = q["id"].as_str().and_then(common::picture);
            let unapproved: Option<CatalogApp> = serde_json::from_str(text("package")).ok();
            let bytes = own.unwrap_or_else(|| match &unapproved {
                Some(c) => common::catalog_icon(c, set),
                None => common::category_icon(text("name"), q["category"].as_str(), set),
            });
            json!({ "url": data_url(&bytes) })
        }
        "info" => match common::info() {
            Some(i) => json!(i),
            None => return Err(tr("The store can't reach the MyDM agent.")),
        },
        // Refresh and Sync now: start a check for changes, and how it stands.
        "check" => json!({ "look": mdm_ui_core::refresh::start() }),
        "checking" => json!({ "look": mdm_ui_core::refresh::shown() }),
        "choose" => {
            let on = q["on"].as_bool().unwrap_or_default();
            let here = q["here"].as_bool().unwrap_or_default();
            let action = choose_action(text("part"), on, here);
            json!({ "ok": common::info_action(&action) })
        }
        "link" => json!({ "ok": common::safe_link(text("url")) }),
        "store" => {
            let me = std::env::current_exe().map_err(|e| e.to_string())?;
            let mut child = std::process::Command::new(me)
                .arg("--store")
                .spawn()
                .map_err(|e| e.to_string())?;
            // Collect it when it ends.
            std::thread::spawn(move || child.wait());
            json!({})
        }
        other => return Err(format!("unknown question {other:?}")),
    })
}

fn tone(t: Tone) -> &'static str {
    match t {
        Tone::Plain => "plain",
        Tone::Good => "good",
        Tone::Attention => "attention",
        Tone::Bad => "bad",
    }
}

/// One row. A QML list wants the same fields, of the same kind, in every row; `facts` is therefore
/// text: a JSON list of pairs, what it is and the fact.
fn app(a: &StoreApp) -> Value {
    let (state, t) = common::state_line(a);
    let percent = a.progress.as_ref().and_then(|p| p.percent());
    let about = common::about(a);
    json!({
        "id": a.id,
        "name": a.name,
        "about": about.line,
        "description": about.description,
        "category": a.category.clone().unwrap_or_default(),
        "own": a.has_icon,
        "state": state,
        "tone": tone(t),
        "note": "",
        "installing": common::installing(a),
        "restart": a.restart.is_some(),
        "day": "",
        // -1: not known, the bar then only moves.
        "percent": percent.map_or(-1, i64::from),
        "action": common::action(a).unwrap_or_default(),
        "package": "",
        "facts": json!(about.facts).to_string(),
        "website": about.website.unwrap_or_default(),
    })
}

fn catalog_app(c: &CatalogApp) -> Value {
    let (state, t) = common::request_line(c).unwrap_or((String::new(), Tone::Plain));
    let about = common::catalog_about(c);
    json!({
        "id": about.id,
        "name": c.name,
        "about": about.line,
        "description": about.description,
        "category": "",
        "own": false,
        "state": state,
        "tone": tone(t),
        "note": common::request_note(c).unwrap_or_default(),
        "installing": false,
        "restart": false,
        "day": "",
        "percent": -1,
        "action": if common::can_request(c) { tr("Request") } else { String::new() },
        "package": json!(c).to_string(),
        "facts": json!(about.facts).to_string(),
        "website": "",
    })
}

/// One change of the history. `day` is a word (today, yesterday) or a date like 2026-12-25.
fn change(e: &HistoryEntry) -> Value {
    let (state, t) = common::history_line(e);
    json!({
        "id": e.id,
        "name": e.name,
        "about": common::history_about(e),
        "description": "",
        "category": e.kind.clone().unwrap_or_default(),
        "own": true,
        "state": state,
        "tone": tone(t),
        "note": "",
        "installing": false,
        "restart": false,
        "day": match common::history_day(e) {
            Day::Word(w) => w,
            Day::Date(d) => d.to_string(),
        },
        "percent": -1,
        "action": "",
        "package": "",
        "facts": "[]",
        "website": "",
    })
}

/// A picture as a URL the QML can show. The kind is read from the first bytes.
fn data_url(b: &[u8]) -> String {
    let kind = match b {
        [0x89, b'P', b'N', b'G', ..] => "png",
        [0xff, 0xd8, ..] => "jpeg",
        [b'G', b'I', b'F', ..] => "gif",
        [b'R', b'I', b'F', b'F', ..] => "webp",
        [0, 0, 1, 0, ..] => "x-icon",
        _ => return String::new(),
    };
    let data = base64::engine::general_purpose::STANDARD.encode(b);
    format!("data:image/{kind};base64,{data}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_have_the_same_fields() {
        mdm_ui_core::i18n::set_language("en");
        let c = CatalogApp {
            feed_id: Default::default(),
            package_id: "htop".into(),
            name: "htop".into(),
            version: None,
            publisher: None,
            description: None,
            source: Some("Debian".into()),
            app_id: None,
            request: None,
            icon: None,
            icon_kind: None,
        };
        let (a, b) = (app(&StoreApp::default()), catalog_app(&c));
        let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        assert_eq!(keys(&a), keys(&b));
        let e: HistoryEntry = serde_json::from_str(
            r#"{"at":"2026-01-02T12:00:00Z","action":"removed","id":"a","name":"A"}"#,
        )
        .unwrap();
        assert_eq!(keys(&a), keys(&change(&e)));
        assert_eq!(b["about"], "From Debian");
        assert_eq!(b["action"], "Request");
        let back: CatalogApp = serde_json::from_str(b["package"].as_str().unwrap()).unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn odd_questions() {
        assert!(answer(b"not json").contains("unknown question"));
        assert!(answer(br#"{"op":"link","url":"file:///etc/passwd"}"#).contains("false"));
        let icon = answer(br#"{"op":"icon","name":"htop"}"#);
        // The icon sets come from the tray, and there is none beside the test program.
        assert_eq!(icon, r#"{"url":""}"#);
        assert!(data_url(b"\x89PNG\r\n\x1a\n").starts_with("data:image/png;base64,"));
    }
}
