// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Google Play apps in the app catalog (PLAN.md, "App catalog import from Google Play and
//! F-Droid"): by package name only. The server never contacts Google Play: there is no public
//! Play API to search or download from, and redistributing Play APKs is not allowed. The admin
//! pastes package names or Play links (checked here, offline); devices install the app from the
//! Play Store themselves through `android.play_app@1` (offline mode: the agent opens the app's
//! Play Store page for the user; AMAPI mode: managed Google Play installs it). Searching
//! managed Google Play inside the console needs AMAPI mode's enterprise (`mdm-amapi`, phase 13).

use crate::AppState;
use axum::{extract::State, http::StatusCode, Json};
use mdm_db::{apps, audit};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// Catalog identifiers of Play apps: `play:<package name>`.
pub const PREFIX: &str = "play:";

/// The setting type a Play app goes into a policy as.
pub const SETTING_TYPE: &str = "android.play_app@1";

/// The package name in a pasted line: a bare package name, a Play Store link
/// (`https://play.google.com/store/apps/details?id=…&hl=…`) or a `market://details?id=…` link.
/// Anything after the first space, tab, comma or semicolon is ignored.
pub fn package_of(line: &str) -> Option<String> {
    let w = line
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .next()
        .unwrap_or("")
        .trim();
    if w.is_empty() {
        return None;
    }
    let id = if w.contains(':') {
        // A link: parsed, never matched as text.
        let u = reqwest::Url::parse(w).ok()?;
        let play = match u.scheme() {
            "market" => u.host_str() == Some("details"),
            "https" | "http" => {
                u.host_str() == Some("play.google.com") && u.path() == "/store/apps/details"
            }
            _ => false,
        };
        if !play {
            return None;
        }
        u.query_pairs()
            .find(|(k, _)| k == "id")
            .map(|(_, v)| v.into_owned())?
    } else {
        w.to_string()
    };
    mdm_feeds::fdroid::package_name_ok(&id).then_some(id)
}

/// The policy value a Play app suggests (offered in the on-device app store; the admin picks
/// another install type in the policy editor).
pub fn suggested_setting(app: &apps::App) -> Value {
    let pkg = app
        .identifier
        .strip_prefix(PREFIX)
        .unwrap_or(&app.identifier);
    json!({"packageName": pkg, "installType": "AVAILABLE",
           "mdm": {"name": app.name, "app_id": app.id}})
}

#[derive(Serialize)]
pub struct PlayApp {
    app: apps::App,
    package: String,
    /// The setting to put in a policy to offer the app.
    setting_type: &'static str,
    setting: Value,
}

/// What became of one line of the text: `invalid` (with `reason`), `exists` or `added` (with the
/// app as `GET /api/v1/apps/play` lists it).
#[derive(Serialize)]
pub struct AddResult {
    input: String,
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_id: Option<Uuid>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    added: Option<PlayApp>,
}

impl AddResult {
    fn package_name(&self) -> Option<&str> {
        self.package
            .as_deref()
            .or(self.added.as_ref().map(|a| a.package.as_str()))
    }
}

/// Answer of `POST /api/v1/apps/play`.
#[derive(Serialize)]
pub struct AddAnswer {
    /// How many apps were added.
    added: usize,
    results: Vec<AddResult>,
}

fn entry(app: &apps::App) -> PlayApp {
    PlayApp {
        app: app.clone(),
        package: app
            .identifier
            .strip_prefix(PREFIX)
            .unwrap_or(&app.identifier)
            .to_string(),
        setting_type: SETTING_TYPE,
        setting: suggested_setting(app),
    }
}

/// `GET /api/v1/apps/play`: the Play apps in the catalog, each with its suggested policy value.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Vec<PlayApp>>> {
    let all = apps::list_apps(&st.pool, st.tenant_id).await?;
    Ok(Json(
        all.iter()
            .filter(|a| a.platform == "android" && a.identifier.starts_with(PREFIX))
            .map(entry)
            .collect(),
    ))
}

#[derive(Deserialize)]
pub struct PlayItem {
    package: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
pub struct AddPlay {
    /// Package names or Play links, one per line.
    #[serde(default)]
    text: String,
    #[serde(default)]
    packages: Vec<PlayItem>,
}

/// `POST /api/v1/apps/play`: add Play apps to the catalog by package name or Play link. Each
/// ends `added`, `exists` or `invalid`; nothing is fetched from Google.
pub async fn add(
    State(st): State<AppState>,
    Json(b): Json<AddPlay>,
) -> ApiResult<(StatusCode, Json<AddAnswer>)> {
    if b.text.len() > 20_000 {
        return Err(ApiError::BadRequest("text: at most 20 KB".into()));
    }
    let mut items: Vec<(String, Option<String>, Option<String>)> = Vec::new(); // (input, package, name)
    for line in b.text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        items.push((line.to_string(), package_of(line), None));
    }
    for p in &b.packages {
        check_len("name", p.name.as_deref(), 200)?;
        items.push((
            p.package.clone(),
            package_of(&p.package),
            p.name.clone().filter(|n| !n.trim().is_empty()),
        ));
    }
    if items.is_empty() || items.len() > 200 {
        return Err(ApiError::BadRequest(
            "1 to 200 apps: one package name or Google Play link per line".into(),
        ));
    }
    let actor = crate::rbac::actor();
    let existing: std::collections::HashSet<String> = apps::list_apps(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|a| a.platform == "android")
        .map(|a| a.identifier)
        .collect();
    let mut tx = st.pool.begin().await?;
    let mut results = Vec::new();
    let mut added = 0;
    for (input, pkg, name) in items {
        let Some(pkg) = pkg else {
            results.push(AddResult {
                input: input.chars().take(200).collect(),
                result: "invalid",
                reason: Some("not a package name (com.example.app) or a Google Play link"),
                package: None,
                app_id: None,
                added: None,
            });
            continue;
        };
        let ident = format!("{PREFIX}{pkg}");
        // A well-known app added by its package name alone gets its name, and with it its icon.
        let known = st.app_logos.for_play(&ident).map(|l| l.name.as_str());
        let app = apps::upsert_app(
            &mut tx,
            st.tenant_id,
            "android",
            &ident,
            name.as_deref().unwrap_or(known.unwrap_or(&pkg)),
            &actor,
        )
        .await?;
        if existing.contains(&ident)
            || results
                .iter()
                .any(|r| r.package_name() == Some(pkg.as_str()))
        {
            results.push(AddResult {
                input,
                result: "exists",
                reason: None,
                package: Some(pkg),
                app_id: Some(app.id),
                added: None,
            });
            continue;
        }
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "app.play_added",
            &format!("app:{}", app.id),
            json!({"package": pkg, "name": app.name}),
        )
        .await?;
        added += 1;
        results.push(AddResult {
            input,
            result: "added",
            reason: None,
            package: None,
            app_id: Some(app.id),
            added: Some(entry(&app)),
        });
    }
    tx.commit().await?;
    if added > 0 {
        crate::app_approve::after_add(&st).await;
    }
    Ok((
        if added > 0 {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(AddAnswer { added, results }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_names_from_pasted_lines() {
        assert_eq!(
            package_of("com.example.app").as_deref(),
            Some("com.example.app")
        );
        assert_eq!(
            package_of(
                "https://play.google.com/store/apps/details?id=org.mozilla.firefox&hl=en_GB"
            )
            .as_deref(),
            Some("org.mozilla.firefox")
        );
        assert_eq!(
            package_of("market://details?id=com.whatsapp").as_deref(),
            Some("com.whatsapp")
        );
        assert_eq!(
            package_of("com.example.app, Example").as_deref(),
            Some("com.example.app")
        );
        assert_eq!(package_of("https://evil.example/details?id=com.x.y"), None);
        assert_eq!(package_of("not-a-package"), None);
        assert_eq!(
            package_of("https://play.google.com/store/apps/details?hl=en"),
            None
        );
    }
}
