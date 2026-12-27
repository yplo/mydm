// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removal tools of antivirus makers in policies (docs/design/remove-installed-apps.md, part 3):
//! `windows.remove_apps@1` `removal_tools` names a tool of `mdm_core::removal_tools`, publishing
//! fills in its file. The first policy that names one has staging download it; where staging has
//! no internet, an admin uploads the file.

use crate::answers::Items;
use crate::rbac::actor;
use crate::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use mdm_core::policy::Setting;
use mdm_core::removal_tools::{self, Tool, TOOLS};
use mdm_db::{audit, removal_tools as db};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// A stored copy older than this is fetched again in the background: makers keep these current.
const REFRESH_DAYS: i64 = 30;

/// A maker's removal tool, and MyDM's copy of it.
#[derive(Debug, Serialize)]
pub struct RemovalTool {
    id: &'static str,
    maker: &'static str,
    /// Installed names it is for.
    programs: &'static [&'static str],
    /// Where the maker offers it.
    url: &'static str,
    /// MyDM's copy; absent while nothing asked for it.
    copy: Option<db::Stored>,
}

/// `GET /api/v1/removal-tools`: the tools MyDM knows and whether it has them.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Items<RemovalTool>>> {
    let have = db::list(&st.pool, st.tenant_id).await?;
    Ok(Json(Items {
        items: TOOLS
            .iter()
            .map(|t| RemovalTool {
                id: t.id,
                maker: t.maker,
                programs: t.programs,
                url: t.url,
                copy: have.iter().find(|h| h.tool == t.id).cloned(),
            })
            .collect(),
    }))
}

/// Body of `PUT /api/v1/removal-tools/{tool}`.
#[derive(Deserialize)]
pub struct GiveTool {
    /// An uploaded file's SHA-256. Absent: staging downloads the tool from its maker.
    #[serde(default)]
    sha256: Option<String>,
}

/// `PUT /api/v1/removal-tools/{tool}`: use an uploaded file, or have staging download the newest.
pub async fn give(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(b): Json<GiveTool>,
) -> ApiResult<StatusCode> {
    let t = removal_tools::tool(&id).ok_or(ApiError::NotFound)?;
    let me = actor();
    let Some(sha) = b.sha256.map(|s| s.to_ascii_lowercase()) else {
        ask(&st, t, &me).await?;
        return Ok(StatusCode::ACCEPTED);
    };
    let blob = mdm_db::apps::blob(&st.pool, st.tenant_id, &sha)
        .await?
        .ok_or_else(|| ApiError::BadRequest("upload the file first".into()))?;
    let path = st
        .content
        .as_ref()
        .and_then(|c| c.path(&sha))
        .ok_or_else(|| ApiError::BadRequest("the file isn't in the content store".into()))?;
    let signer = t.signer;
    tokio::task::spawn_blocking(move || mdm_codesign::signed_by(&path, signer))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .map_err(|e| ApiError::BadRequest(format!("this isn't {}'s tool: {e}", t.maker)))?;
    let mut tx = st.pool.begin().await?;
    db::set_stored(&mut tx, st.tenant_id, t.id, &sha, blob.size, &me).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "removal_tool.uploaded",
        &format!("content:{sha}"),
        json!({"tool": t.id}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn ask(st: &AppState, t: &Tool, by: &str) -> ApiResult<()> {
    let mut tx = st.pool.begin().await?;
    if db::request(&mut tx, st.tenant_id, t.id, by).await? {
        audit::append(
            &mut tx,
            st.tenant_id,
            by,
            "removal_tool.requested",
            &format!("removal_tool:{}", t.id),
            json!({"url": t.url}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Fill in the files of the tools settings name, never trusting those of the request. A tool that
/// isn't there yet is asked for, and named as a problem.
pub async fn stamp(st: &AppState, settings: &mut [Setting]) -> ApiResult<Vec<String>> {
    let mut problems = vec![];
    let mut have = None;
    for s in settings
        .iter_mut()
        .filter(|s| s.type_name() == "windows.remove_apps")
    {
        for e in s
            .value
            .get_mut("removal_tools")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            // An unknown tool is refused by the schema.
            let Some(t) = e["tool"].as_str().and_then(removal_tools::tool) else {
                continue;
            };
            if have.is_none() {
                have = Some(db::list(&st.pool, st.tenant_id).await?);
            }
            let copy = have.iter().flatten().find(|h| h.tool == t.id);
            match copy.and_then(|c| Some((c.sha256.as_deref()?, c.size?, c.stored_at?))) {
                Some((sha, size, at)) => {
                    e["files"] = json!([{"sha256": sha, "name": t.file, "size": size}]);
                    if chrono::Utc::now() - at > chrono::Duration::days(REFRESH_DAYS) {
                        ask(st, t, &actor()).await?;
                    }
                }
                None => {
                    if let Some(o) = e.as_object_mut() {
                        o.remove("files");
                    }
                    let failed = copy.and_then(|c| c.error.clone());
                    ask(st, t, &actor()).await?;
                    problems.push(match failed {
                        Some(err) => format!("{}'s removal tool couldn't be downloaded ({err}); MyDM tries again now, or upload {} yourself", t.maker, t.file),
                        None => format!("MyDM is downloading {}'s removal tool: publish again in a minute", t.maker),
                    });
                }
            }
        }
    }
    Ok(problems)
}
