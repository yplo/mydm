// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydmctl pass-through`: pass-through downloads (docs/design/offline-content.md,
//! "Pass-through downloads"): whether new files are passed through and why, the files kept only at
//! their source whose source changed or failed, and Store (keep a copy in the content store again).
//! Uses `GET /api/v1/content/pass-through` and `POST /api/v1/content/{sha256}/store`.

use super::*;

#[derive(Subcommand)]
pub enum PassThroughCmd {
    /// Whether new files are passed through and why, and how much lives only at its source.
    Show,
    /// Files kept only at their source that changed there or could not be fetched.
    Changed,
    /// Keep a copy of these files in the content store again (staging fetches each and keeps it
    /// once its hash matches). Name a file by its SHA-256, by the start of it, or by its file name
    /// as `changed` lists it.
    Store {
        items: Vec<String>,
        /// Every file `changed` lists that isn't requested yet.
        #[arg(long, conflicts_with = "items")]
        all: bool,
    },
}

pub async fn run(ctx: &Ctx, cmd: PassThroughCmd) -> Result<()> {
    let c = ctx.client()?;
    let status = c.get("content/pass-through", &[]).await?;
    match cmd {
        PassThroughCmd::Show => {
            let mut v = status.clone();
            let changed = status["problems"].as_array().map_or(0, Vec::len);
            if let Some(o) = v.as_object_mut() {
                o.remove("problems");
                o.insert("changed".into(), json!(changed));
            }
            ctx.out.object(&v);
        }
        PassThroughCmd::Changed => {
            let feeds = feed_names(&c).await;
            let rows: Vec<Value> = problems(&status)
                .iter()
                .map(|p| {
                    let mut p = p.clone();
                    let feed = p["upstream_feed_id"]
                        .as_str()
                        .and_then(|id| feeds.get(id).cloned());
                    p["source"] =
                        json!(feed.or_else(|| p["upstream_kind"].as_str().map(String::from)));
                    p
                })
                .collect();
            ctx.out.list(
                &json!(rows),
                None,
                &[
                    "filename",
                    "sha256",
                    "source",
                    "upstream_status",
                    "upstream_error",
                    "upstream_checked_at",
                    "size",
                    "store_requested",
                ],
            );
        }
        PassThroughCmd::Store { items, all } => {
            let list = problems(&status);
            let hashes = if all {
                list.iter()
                    .filter(|p| p["store_requested"] != json!(true))
                    .filter_map(|p| p["sha256"].as_str().map(String::from))
                    .collect()
            } else if items.is_empty() {
                bail!("name the files to store, or pass --all");
            } else {
                items
                    .iter()
                    .map(|i| resolve(list, i))
                    .collect::<Result<Vec<_>>>()?
            };
            let mut done = vec![];
            for h in hashes {
                c.post(&format!("content/{h}/store"), &json!({})).await?;
                done.push(json!({"sha256": h, "requested": true}));
            }
            ctx.out.list(&json!(done), None, &["sha256", "requested"]);
        }
    }
    Ok(())
}

fn problems(status: &Value) -> &[Value] {
    status["problems"].as_array().map_or(&[], Vec::as_slice)
}

/// Feed id → name, so files show their feed by name; empty when the role can't list feeds.
async fn feed_names(c: &Client) -> std::collections::HashMap<String, String> {
    c.get("app-feeds", &[])
        .await
        .ok()
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|f| {
            Some((
                f["id"].as_str()?.to_string(),
                f["name"].as_str()?.to_string(),
            ))
        })
        .collect()
}

/// The SHA-256 an admin means: a full hash as given (the server says whether it lives upstream),
/// else the one changed file whose hash starts with it or whose file name it is.
fn resolve(changed: &[Value], item: &str) -> Result<String> {
    let lower = item.to_ascii_lowercase();
    if lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(lower);
    }
    let hits: Vec<&str> = changed
        .iter()
        .filter(|p| {
            p["filename"].as_str() == Some(item)
                || (lower.len() >= 6 && p["sha256"].as_str().is_some_and(|h| h.starts_with(&lower)))
        })
        .filter_map(|p| p["sha256"].as_str())
        .collect();
    match hits.as_slice() {
        [one] => Ok(one.to_string()),
        [] => bail!("no changed file is called {item:?} or has a hash starting with it (see `mydmctl pass-through changed`)"),
        _ => bail!("{item:?} names {} changed files: give more of the hash", hits.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_named_by_hash_prefix_or_file_name() {
        let a = "ab".repeat(32);
        let b = "abcd".to_string() + &"0".repeat(60);
        let changed = vec![
            json!({"sha256": a, "filename": "app-setup.exe"}),
            json!({"sha256": b, "filename": null}),
        ];
        assert_eq!(resolve(&changed, "app-setup.exe").unwrap(), a);
        assert!(resolve(&changed, "abab").is_err(), "too short a prefix");
        assert_eq!(resolve(&changed, "ababab").unwrap(), a);
        assert_eq!(resolve(&changed, "ABCD00").unwrap(), b);
        // A full hash goes to the server as it is, listed or not.
        let other = "f".repeat(64);
        assert_eq!(resolve(&changed, &other).unwrap(), other);
        assert!(resolve(&changed, "other.msi").is_err());
        let twins = vec![
            json!({"sha256": "abcdef".to_string() + &"1".repeat(58)}),
            json!({"sha256": "abcdef".to_string() + &"2".repeat(58)}),
        ];
        assert!(resolve(&twins, "abcdef")
            .unwrap_err()
            .to_string()
            .contains("2 changed files"));
    }
}
