// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Upstream app updates on the server: feeds, tracked apps, approval and rollout (PLAN.md,
//! "Upstream updates: quarantine, then automatic or manual approval").
//!
//! Staging (`mdm-staging`) records versions it sees on the feeds and converts them. The engine
//! here moves each version through its states and rolls approved versions out:
//!
//! - quarantined → withdrawn when the feed no longer lists it (or moderation pulls it);
//! - quarantined → needs review when it couldn't be converted or verified;
//! - quarantined → ready when the hold has passed ([`mdm_feeds::hold::ready_at`]);
//! - ready → approved by the tracked app's `automatic` rule, or by an admin;
//! - an approved version withdrawn upstream halts automatic rollout of that app.
//!
//! Rollout changes only `desktop.applications@1` (and `desktop.store_app@1`) settings whose
//! `mdm.app_id` names a tracked app: a new version of the policy each group is on, with that
//! setting's package fields replaced, then the group's manifest re-signed. Agents need nothing
//! new, so older agents keep working.

use crate::answers::Items;
use crate::policy::{sign_group_assignments, sign_policy_version};
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use mdm_codesign::publisher::Publisher;
use mdm_core::{
    envelope::{parse_payload, Envelope},
    policy::{PolicyVersion, Setting},
};
use mdm_db::{app_updates as db, apps, audit, groups, scans::BeforeApproval};
use mdm_feeds::{
    hold::{self, Approved, GroupRule, Hold, Seen, Status},
    version, FeedKind,
};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

/// Actor for the engine's own decisions (each audit entry also names the rule that allowed it).
pub const SYSTEM: &str = "system:app-updates";
/// Setting types a rollout may change.
pub const ROLLOUT_TYPES: &[&str] = &[
    "desktop.applications@1",
    "desktop.store_app@1",
    "desktop.app_upgrade@1",
    // Shared runtimes of the runtime templates (docs/design/runtime-templates.md).
    "desktop.runtime@1",
    // Android apps from F-Droid feeds (PLAN.md, "App catalog import from Google Play and
    // F-Droid"): the APK fields under `mdm` move; agents of every release already read them.
    "android.applications@1",
    // Alpine packages from Alpine feeds (PLAN.md, "Upstream updates", Alpine sources).
    "linux.apk_package@1",
    // FreeBSD packages from pkg repositories (docs/design/freebsd-agent.md).
    "freebsd.pkg_package@1",
    // Guest tools on virtual machines only (contract §49.4).
    "windows.vm_guest_app@1",
    // Helm apps somebody installed (docs/design/helm-and-container-updates.md): only the chart
    // moves, its values stay in the cluster.
    "linux.helm_release@1",
    // Zip files and single programs (docs/design/archive-apps-and-script-packages.md).
    "windows.archive_app@1",
    // MSIX packages (docs/design/msix-apps.md).
    "windows.msix_app@1",
    // Containers somebody made with Docker or Podman (docs/design/helm-and-container-updates.md,
    // "Containers"): only the image moves, nothing else of the container is in the setting.
    "linux.container_update@1",
];

/// Length check with a minimum (trimmed text must not be empty when `min` is 1).
fn check_len(field: &str, v: &str, min: usize, max: usize) -> ApiResult<()> {
    let n = v.trim().chars().count();
    if n < min {
        return Err(ApiError::BadRequest(format!("`{field}` is required")));
    }
    mdm_http::check_len(field, Some(v), max)
}

fn audit_actor() -> String {
    crate::rbac::actor()
}

// ---------- feeds ----------

fn check_url(url: &str, what: &str) -> ApiResult<()> {
    check_len(what, url, 1, 500)?;
    let parsed = mdm_feeds::net::parse(url).ok_or_else(|| {
        ApiError::BadRequest(format!(
            "{what} must be a URL without a user name or password"
        ))
    })?;
    // Plain HTTP only for a lab feed on the loopback address (checked on the parsed host, so
    // `http://localhost.example.com` is refused).
    if parsed.scheme() != "https" && !mdm_feeds::net::is_lab_url(url) {
        return Err(ApiError::BadRequest(format!(
            "{what} must be an https:// URL"
        )));
    }
    Ok(())
}

/// Scheme, host and port of a URL, to notice that a feed now points somewhere else.
fn origin(url: &str) -> Option<String> {
    let u = mdm_feeds::net::parse(url)?;
    Some(format!(
        "{}://{}:{}",
        u.scheme(),
        u.host_str()?.to_ascii_lowercase(),
        u.port_or_known_default()?
    ))
}

#[derive(Deserialize)]
pub struct NewFeed {
    name: String,
    kind: String,
    url: String,
    #[serde(default)]
    options: Option<Value>,
    #[serde(default)]
    credential: Option<String>,
    #[serde(default)]
    poll_minutes: Option<i32>,
    #[serde(default)]
    trust_dates: Option<bool>,
    /// `public` or `private` for the malware scan; left out = worked out from the feed. The
    /// console sends `public` for a feed added from a preset.
    #[serde(default)]
    visibility: Option<String>,
}

pub(crate) fn check_feed_options(kind: FeedKind, options: &Value) -> ApiResult<()> {
    // apt feeds carry the repository's public keys (`signed_by`): a keyring needs more room.
    let max = if kind == FeedKind::Apt || kind == FeedKind::Rpm {
        mdm_feeds::apt::MAX_KEYRING + 4096
    } else if kind == FeedKind::Alpine {
        mdm_feeds::alpine::MAX_KEYS + 4096
    } else if kind == FeedKind::Freebsd {
        mdm_feeds::freebsd::MAX_KEYS + 4096
    } else {
        4096
    };
    if !options.is_object() || options.to_string().len() > max {
        return Err(ApiError::BadRequest(format!(
            "options must be an object under {} KB",
            max / 1024
        )));
    }
    if kind == FeedKind::Apt {
        mdm_feeds::apt::options(options).map_err(ApiError::BadRequest)?;
    }
    if kind == FeedKind::Rpm {
        mdm_feeds::rpm::options(options).map_err(ApiError::BadRequest)?;
    }
    if kind == FeedKind::Alpine {
        mdm_feeds::alpine::options(options).map_err(ApiError::BadRequest)?;
    }
    if kind == FeedKind::Freebsd {
        mdm_feeds::freebsd::options(options).map_err(ApiError::BadRequest)?;
    }
    if kind == FeedKind::Fdroid {
        mdm_feeds::fdroid::options(options).map_err(ApiError::BadRequest)?;
    }
    if kind == FeedKind::Helm {
        mdm_feeds::helm::options(options).map_err(ApiError::BadRequest)?;
    }
    if kind == FeedKind::Oci {
        mdm_feeds::oci::options(options).map_err(ApiError::BadRequest)?;
    }
    for k in ["api_url", "raw_url"] {
        if let Some(u) = options[k].as_str() {
            check_url(u, k)?;
        }
    }
    // Per-feed proxy: "none" (direct) or a proxy URL without credentials.
    match &options["proxy"] {
        Value::Null => {}
        Value::String(p) if p == "none" => {}
        Value::String(p) => mdm_feeds::net::ProxySettings::validate(p)
            .map_err(|e| ApiError::BadRequest(format!("options.proxy: {e}")))?,
        _ => {
            return Err(ApiError::BadRequest(
                "options.proxy is \"none\" or a proxy URL".into(),
            ))
        }
    }
    Ok(())
}

fn seal_credential(st: &AppState, feed_id: Uuid, cred: &str) -> ApiResult<String> {
    check_len("credential", cred, 1, 4096)?;
    let (kid, public) = st.feed_seal_key.as_ref().ok_or_else(|| {
        ApiError::Unavailable(
            "MDM_FEED_SEAL_KEY is not set: feed credentials can't be stored".into(),
        )
    })?;
    Ok(db::seal_credential(
        kid,
        public,
        st.tenant_id,
        feed_id,
        cred,
    ))
}

#[derive(Serialize)]
pub struct FeedView {
    #[serde(flatten)]
    feed: db::Feed,
    /// The feed has a list that can be refreshed.
    refreshable: bool,
    /// The state of that list, once it was read.
    index: Option<mdm_db::feed_packages::IndexState>,
    /// The platform its packages are for.
    platform: &'static str,
    /// Its place among the platform's feeds when several have the same app, from 1; left out for
    /// Linux and FreeBSD feeds, which have no order.
    #[serde(skip_serializing_if = "Option::is_none")]
    order: Option<u32>,
}

/// `GET /api/v1/app-feeds`: every feed, each with what its package list holds (`index`: how many
/// packages, when it was read, a refresh queued or running and how far it got) and whether it has
/// a list to refresh at all (`refreshable`; feeds without one are searched instead).
pub async fn list_feeds(State(st): State<AppState>) -> ApiResult<Json<Vec<FeedView>>> {
    let states: std::collections::HashMap<Uuid, mdm_db::feed_packages::IndexState> =
        mdm_db::feed_packages::states(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .map(|s| (s.feed_id, s))
            .collect();
    let feeds = db::feeds(&st.pool, st.tenant_id).await?;
    let order = crate::feed_order::order_of(&feeds);
    Ok(Json(
        feeds
            .into_iter()
            .map(|f| FeedView {
                refreshable: refreshable(&f),
                index: states.get(&f.id).cloned(),
                platform: FeedKind::parse(&f.kind).platform(),
                order: order.get(&f.id).copied(),
                feed: f,
            })
            .collect(),
    ))
}

/// Whether a feed publishes a list staging can read whole: an index (apt, rpm, Alpine, FreeBSD, F-Droid)
/// or a catalog (Chocolatey community, winget community).
pub(crate) fn refreshable(f: &db::Feed) -> bool {
    let kind = FeedKind::parse(&f.kind);
    kind.has_index()
        || (kind.has_catalog() && mdm_feeds::catalog::source(kind, &f.url, &f.options).is_some())
}

/// `POST /api/v1/app-feeds`. The credential is sealed under the KEK and never returned.
pub async fn create_feed(
    State(st): State<AppState>,
    Json(b): Json<NewFeed>,
) -> ApiResult<(StatusCode, Json<db::Feed>)> {
    check_len("name", &b.name, 1, 100)?;
    if FeedKind::parse(&b.kind) == FeedKind::Unknown {
        return Err(ApiError::BadRequest(
            "kind is nuget_v2, nuget_v3, winget_github, winget_rest, apt, rpm, alpine, freebsd, fdroid, helm or oci".into(),
        ));
    }
    check_url(&b.url, "url")?;
    let options = b.options.unwrap_or_else(|| json!({}));
    check_feed_options(FeedKind::parse(&b.kind), &options)?;
    let poll = b.poll_minutes.unwrap_or(360);
    if !(15..=10080).contains(&poll) {
        return Err(ApiError::BadRequest("poll_minutes is 15 to 10080".into()));
    }
    let visibility = match b.visibility.as_deref() {
        None | Some("auto") => None,
        Some(v @ ("public" | "private")) => Some(v),
        Some(_) => {
            return Err(ApiError::BadRequest(
                "visibility is public, private or auto".into(),
            ))
        }
    };
    let mut tx = st.pool.begin().await?;
    let mut feed = db::create_feed(
        &mut tx,
        st.tenant_id,
        &db::NewFeed {
            name: b.name.trim(),
            kind: &b.kind,
            url: b.url.trim(),
            options: &options,
            credential_enc: None,
            poll_minutes: poll,
            trust_dates: b.trust_dates.unwrap_or(true),
        },
        &audit_actor(),
    )
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            ApiError::Conflict("a feed with this name exists".into())
        }
        e => e.into(),
    })?;
    if let Some(c) = b.credential.as_deref().filter(|c| !c.is_empty()) {
        let sealed = seal_credential(&st, feed.id, c)?;
        feed = db::update_feed(
            &mut tx,
            st.tenant_id,
            feed.id,
            None,
            None,
            Some(Some(&sealed)),
            None,
            None,
            None,
        )
        .await?
        .ok_or(ApiError::NotFound)?;
    }
    if let Some(v) = visibility {
        db::set_feed_visibility(&mut tx, st.tenant_id, feed.id, Some(v)).await?;
        feed.visibility = Some(v.to_string());
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &audit_actor(),
        "app_feed.create",
        &format!("app_feed:{}", feed.id),
        json!({"name": feed.name, "kind": feed.kind, "url": feed.url, "credential": feed.has_credential,
               "visibility": feed.visibility}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(feed)))
}

#[derive(Deserialize)]
pub struct FeedPatch {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    options: Option<Value>,
    /// A new credential (the old one is kept as previous); `""` removes both.
    #[serde(default)]
    credential: Option<String>,
    #[serde(default)]
    poll_minutes: Option<i32>,
    #[serde(default)]
    trust_dates: Option<bool>,
    #[serde(default)]
    enabled: Option<bool>,
    /// Malware scan: `public`, `private`, or `auto` (worked out from the feed). Making a feed
    /// that looks private public needs an Owner.
    #[serde(default)]
    visibility: Option<String>,
}

pub async fn update_feed(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<FeedPatch>,
) -> ApiResult<Json<db::Feed>> {
    if let Some(u) = &b.url {
        check_url(u, "url")?;
    }
    if b.poll_minutes.is_some_and(|p| !(15..=10080).contains(&p)) {
        return Err(ApiError::BadRequest("poll_minutes is 15 to 10080".into()));
    }
    let mut tx = st.pool.begin().await?;
    let before = db::feed(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(o) = &b.options {
        check_feed_options(FeedKind::parse(&before.kind), o)?;
    }
    if let Some(v) = b.visibility.as_deref() {
        if !matches!(v, "public" | "private" | "auto") {
            return Err(ApiError::BadRequest(
                "visibility is public, private or auto".into(),
            ));
        }
        let url = b.url.as_deref().unwrap_or(&before.url);
        if v == "public"
            && mdm_feeds::scan::looks_private(url, before.has_credential)
            && !crate::rbac::grants("setting.edit_security")
        {
            return Err(ApiError::Forbidden {
                code: "forbidden",
                message:
                    "only an Owner can mark a feed with a credential or an intranet address public",
            });
        }
    }
    let api_host = |o: &Value| o["api_url"].as_str().and_then(origin);
    let moved = b
        .url
        .as_deref()
        .is_some_and(|u| origin(u) != origin(&before.url))
        || b.options
            .as_ref()
            .is_some_and(|o| api_host(o) != api_host(&before.options));
    let readdressed = b.url.as_deref().is_some_and(|u| u.trim() != before.url)
        || b.options.as_ref().is_some_and(|o| *o != before.options);
    // A credential never follows the feed to another host: without a new one it is dropped.
    let sealed = match b.credential.as_deref() {
        None if moved && before.has_credential => Some(None),
        None => None,
        Some("") => Some(None),
        Some(c) => Some(Some(seal_credential(&st, id, c)?)),
    };
    let feed = db::update_feed(
        &mut tx,
        st.tenant_id,
        id,
        b.url.as_deref().map(str::trim),
        b.options.as_ref(),
        sealed.as_ref().map(|o| o.as_deref()),
        b.poll_minutes,
        b.trust_dates,
        b.enabled,
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    let feed = match b.visibility.as_deref() {
        Some(v) => {
            let v = (v != "auto").then_some(v);
            db::set_feed_visibility(&mut tx, st.tenant_id, id, v).await?;
            audit::append(
                &mut tx,
                st.tenant_id,
                &audit_actor(),
                "app_feed.visibility",
                &format!("app_feed:{id}"),
                json!({"from": before.visibility, "to": v,
                       "looks_private": mdm_feeds::scan::looks_private(&feed.url, feed.has_credential)}),
            )
            .await?;
            db::Feed {
                visibility: v.map(String::from),
                ..feed
            }
        }
        None => feed,
    };
    if readdressed {
        let reason = format!(
            "the feed's address changed (by {}): check the new feed, then resume",
            audit_actor()
        );
        let n = db::reset_feed_sources(&mut tx, st.tenant_id, id, &reason).await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &audit_actor(),
            "app_feed.readdressed",
            &format!("app_feed:{id}"),
            json!({"from": before.url, "to": feed.url, "options": b.options, "tracked_apps_halted": n,
                   "credential_dropped": moved && before.has_credential && b.credential.is_none()}),
        )
        .await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &audit_actor(),
        "app_feed.update",
        &format!("app_feed:{id}"),
        json!({"url": b.url, "options": b.options, "credential_changed": b.credential.is_some(),
               "poll_minutes": b.poll_minutes, "trust_dates": b.trust_dates, "enabled": b.enabled}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(feed))
}

// ---------- tracked apps ----------

#[derive(Deserialize)]
pub struct NewSource {
    #[serde(default)]
    history_min_approvals: Option<i32>,
    feed_id: Uuid,
    package_id: String,
    /// A second line of a package already tracked, with `prefs` of its own (another processor,
    /// `version_below`): lower-case letters, digits, `.` and `-`, 1 to 40. Absent: the package.
    #[serde(default)]
    variant: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    approval: Option<String>,
    #[serde(default)]
    quarantine_days: Option<i32>,
    #[serde(default)]
    min_watch_hours: Option<i32>,
    #[serde(default)]
    include_prerelease: Option<bool>,
    #[serde(default)]
    prefs: Option<Value>,
    /// Also track what the app needs, now and when a later version needs something new
    /// (docs/design/app-dependencies.md). Default true.
    #[serde(default)]
    track_dependencies: Option<bool>,
}

impl NewSource {
    /// A package `of` needs, tracked with its approval mode and quarantine.
    pub(crate) fn dependency(feed_id: Uuid, package_id: &str, of: &db::Source) -> NewSource {
        NewSource {
            history_min_approvals: Some(of.history_min_approvals),
            feed_id,
            package_id: package_id.to_string(),
            // The package's own line: a line held at an older release is never what is needed.
            variant: None,
            name: None,
            // It follows the setting where `of` does.
            approval: (!of.approval_follows).then(|| of.approval.clone()),
            quarantine_days: Some(of.quarantine_days),
            min_watch_hours: Some(of.min_watch_hours),
            include_prerelease: None,
            // Processor choice and user scope are the app's; names and version sources aren't.
            prefs: Some(json!(["architectures", "allow_user_scope"]
                .iter()
                .filter_map(|k| Some((*k, of.prefs.get(k)?.clone())))
                .collect::<BTreeMap<_, _>>())),
            track_dependencies: Some(of.track_dependencies),
        }
    }
}

/// Given as an app's approval rule: it follows the setting `updates.approval`.
const DEFAULT_APPROVAL: &str = "default";

fn check_approval(a: &str) -> ApiResult<()> {
    match a {
        "manual" | "automatic" | "after_history" => Ok(()),
        _ => Err(ApiError::BadRequest(
            "approval is manual, automatic, after_history or default".into(),
        )),
    }
}

fn check_hold(q: Option<i32>, w: Option<i32>) -> ApiResult<()> {
    if q.is_some_and(|q| !(0..=90).contains(&q)) {
        return Err(ApiError::BadRequest("quarantine_days is 0 to 90".into()));
    }
    if w.is_some_and(|w| !(0..=720).contains(&w)) {
        return Err(ApiError::BadRequest("min_watch_hours is 0 to 720".into()));
    }
    Ok(())
}

pub(crate) fn check_prefs(p: &Value) -> ApiResult<()> {
    if !p.is_object() || p.to_string().len() > 2048 {
        return Err(ApiError::BadRequest(
            "prefs must be an object under 2 KB".into(),
        ));
    }
    if serde_json::from_value::<mdm_feeds::winget::Prefs>(p.clone()).is_err() {
        return Err(ApiError::BadRequest(
            "prefs: architectures is a list of x64, x86, arm64 or neutral; allow_user_scope is true or false".into(),
        ));
    }
    if let Some(v) = p.get("version_source") {
        if !matches!(v.as_str(), Some("display" | "file" | "upstream")) {
            return Err(ApiError::BadRequest(
                "prefs.version_source is display, file or upstream".into(),
            ));
        }
    }
    if let Some(v) = p.get("installer") {
        if !matches!(v.as_str(), Some("msi" | "exe" | "portable")) {
            return Err(ApiError::BadRequest(
                "prefs.installer is msi, exe or portable".into(),
            ));
        }
    }
    if p.get("abis").is_some() {
        mdm_feeds::fdroid::abis(p).map_err(ApiError::BadRequest)?;
    }
    // Only versions below this one are ever offered (the last line for an older Windows).
    if let Some(v) = p.get("version_below") {
        let ok = v.as_str().is_some_and(|s| {
            s.starts_with(|c: char| c.is_ascii_digit())
                && s.len() <= 64
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".+~:_-".contains(c))
        });
        if !ok {
            return Err(ApiError::BadRequest(
                "prefs.version_below is a version, such as 14.50".into(),
            ));
        }
    }
    // Container images: the tag or the pattern of tags the app follows.
    if p.get("follow").is_some() {
        mdm_feeds::oci::Follow::of(p)
            .map_err(|e| ApiError::BadRequest(format!("prefs.follow: {e}")))?;
    }
    if let Some(n) = p.get("display_name") {
        if n.as_str().is_none_or(|s| s.len() > 200) {
            return Err(ApiError::BadRequest(
                "prefs.display_name is text up to 200 characters".into(),
            ));
        }
    }
    Ok(())
}

/// A tracked app in the list.
#[derive(Serialize)]
pub struct SourceRow {
    #[serde(flatten)]
    source: db::Source,
    /// How many things its current version needs that aren't tracked and approved.
    dependencies_missing: usize,
}

pub async fn list_sources(State(st): State<AppState>) -> ApiResult<Json<Vec<SourceRow>>> {
    let ix = crate::app_dependencies::Index::load(&st).await?;
    Ok(Json(
        db::sources(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .map(|source| SourceRow {
                dependencies_missing: ix.unmet(&source),
                source,
            })
            .collect(),
    ))
}

/// `POST /api/v1/app-updates/sources`: track a package. Creates the catalog app that policies
/// name in `mdm.app_id`. Staging records the newest version on its next round (the baseline).
pub async fn create_source(
    State(st): State<AppState>,
    Json(b): Json<NewSource>,
) -> ApiResult<(StatusCode, Json<db::Source>)> {
    let src = track_source(&st, b).await?;
    crate::app_approve::after_add(&st).await;
    Ok((StatusCode::CREATED, Json(src)))
}

/// A tracked package's identifier in the catalog; a variant follows a space, which no package id
/// holds.
fn catalog_key(feed: Uuid, package: &str, variant: &str) -> String {
    let package = package.to_ascii_lowercase();
    match variant {
        "" => format!("feed:{feed}:{package}"),
        v => format!("feed:{feed}:{package} {v}"),
    }
}

/// Tracks a package without approving it in app control: the caller runs
/// [`crate::app_approve::after_add`] once when it has added everything.
pub(crate) async fn track_source(st: &AppState, mut b: NewSource) -> ApiResult<db::Source> {
    // Defaults for new app sources come from the global settings (`updates.*`).
    let defaults = st.settings.get(&st.pool, st.tenant_id).await?;
    // Charts and images change what already runs: approved by hand unless the admin chooses
    // otherwise for that app (owner, 20 Dec 2026), so a new one never follows the setting.
    let workload = match db::feed(&st.pool, st.tenant_id, b.feed_id).await? {
        Some(f) => matches!(FeedKind::parse(&f.kind), FeedKind::Helm | FeedKind::Oci),
        None => false,
    };
    // Without a rule of its own the app follows the setting, now and when it changes.
    let unset = b.approval.as_deref().is_none_or(|a| a == DEFAULT_APPROVAL);
    let follows = unset && !workload;
    if unset {
        b.approval = Some(if workload {
            "manual".into()
        } else {
            defaults.str("updates.approval")
        });
    }
    b.quarantine_days
        .get_or_insert(defaults.int("updates.quarantine_days") as i32);
    b.min_watch_hours
        .get_or_insert(defaults.int("updates.min_watch_hours") as i32);
    let pkg = b.package_id.trim();
    check_len("package_id", pkg, 1, 200)?;
    let variant = b.variant.clone().unwrap_or_default();
    if variant.len() > 40
        || !variant
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
    {
        return Err(ApiError::BadRequest(
            "variant: lower-case letters, digits, . and -, up to 40".into(),
        ));
    }
    let approval = b.approval.clone().unwrap_or_default();
    check_approval(&approval)?;
    check_hold(b.quarantine_days, b.min_watch_hours)?;
    check_history_min(b.history_min_approvals)?;
    let prefs = b.prefs.unwrap_or_else(|| json!({}));
    check_prefs(&prefs)?;
    let feed = db::feed(&st.pool, st.tenant_id, b.feed_id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("no such feed".into()))?;
    let ok = match FeedKind::parse(&feed.kind) {
        // An image is named by its whole path on the registry.
        FeedKind::Oci => mdm_core::image_ref::is_repository(pkg),
        _ => pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c)),
    };
    if !ok {
        return Err(ApiError::BadRequest(
            "package_id: letters, digits, . _ + - only; for an image its path, such as gitlab/gitlab-runner"
                .into(),
        ));
    }
    // The blocklist (PLAN.md, "Installed apps linked to feed packages"): never tracked.
    let blocks = mdm_db::app_discovery::blocklist(&st.pool, st.tenant_id).await?;
    if let Some(bl) = mdm_db::app_discovery::blocked_by(&blocks, feed.id, pkg) {
        return Err(ApiError::Conflict(format!(
            "{pkg} is on the blocklist ({}{})",
            bl.pattern,
            bl.reason
                .as_deref()
                .map(|r| format!(": {r}"))
                .unwrap_or_default()
        )));
    }
    let name = b.name.unwrap_or_else(|| pkg.to_string());
    check_len("name", &name, 1, 200)?;
    let mut tx = st.pool.begin().await?;
    let app = apps::upsert_app(
        &mut tx,
        st.tenant_id,
        FeedKind::parse(&feed.kind).platform(),
        &catalog_key(feed.id, pkg, &variant),
        &name,
        &audit_actor(),
    )
    .await?;
    let new = db::NewSource {
        feed_id: feed.id,
        package_id: pkg,
        variant: &variant,
        app_id: app.id,
        approval: &approval,
        approval_follows: follows,
        quarantine_days: b.quarantine_days.unwrap_or(7),
        min_watch_hours: b.min_watch_hours.unwrap_or(24),
        include_prerelease: b.include_prerelease.unwrap_or(false),
        prefs: &prefs,
    };
    // A package tracked before comes back with its history instead of a second row.
    let again = db::track_again(&mut tx, st.tenant_id, &new).await?;
    let id = match again {
        Some(id) => id,
        None => db::create_source(&mut tx, st.tenant_id, &new, &audit_actor())
            .await
            .map_err(|e| match e {
                sqlx::Error::Database(d) if d.is_unique_violation() => {
                    ApiError::Conflict("this package is already tracked on this feed".into())
                }
                e => e.into(),
            })?,
    };
    if let Some(n) = b.history_min_approvals {
        db::set_history_min(&mut tx, st.tenant_id, id, n).await?;
    }
    let follow = b.track_dependencies.unwrap_or(true);
    db::set_dependencies(&mut tx, st.tenant_id, id, Some(follow), None).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &audit_actor(),
        "app_source.create",
        &format!("app_source:{id}"),
        json!({"feed": feed.name, "package_id": pkg, "variant": variant, "app_id": app.id, "approval": approval, "approval_follows": follows,
               "quarantine_days": b.quarantine_days.unwrap_or(7), "history_min_approvals": b.history_min_approvals,
               "tracked_again": again.is_some(), "track_dependencies": follow}),
    )
    .await?;
    tx.commit().await?;
    db::source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)
}

/// A policy whose newest version still has an app.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyRef {
    pub id: Uuid,
    pub name: String,
    pub version: i64,
    /// The policy's draft takes the app out: devices keep it until the draft is published.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub removed_in_draft: bool,
}

/// Answer of `DELETE /api/v1/app-updates/sources/{id}`.
#[derive(Debug, Serialize)]
pub struct UntrackAnswer {
    pub source_id: Uuid,
    pub app_id: Uuid,
    #[serde(flatten)]
    pub done: db::Untracked,
    /// Policies that still have the app: they keep installing the version they hold.
    pub policies: Vec<PolicyRef>,
}

/// `DELETE /api/v1/app-updates/sources/{id}`: stop tracking an app
/// (docs/design/app-lifecycle-and-internal-app-store.md, "Untracking"). No new versions are
/// fetched, approved or rolled out. Devices keep the app, policies keep the version they hold
/// (`policies` in the answer), and app control entries stay as they are. Tracking the package
/// again picks it up where it was. Audited as `app_source.untrack`.
pub async fn untrack_source(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<UntrackAnswer>> {
    if crate::rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "tracked apps are for every group: not for a caller scoped to some groups",
        });
    }
    let src = db::source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let app = apps::get_app(&st.pool, st.tenant_id, src.app_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let policies: Vec<PolicyRef> = crate::apps::policies_by_app(&st, std::slice::from_ref(&app))
        .await?
        .remove(&app.id)
        .unwrap_or_default();
    let actor = audit_actor();
    let mut tx = st.pool.begin().await?;
    let done = db::untrack(&mut tx, st.tenant_id, id, &actor)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app_source.untrack",
        &format!("app_source:{id}"),
        json!({"feed": src.feed_name, "package_id": src.package_id, "app_id": src.app_id, "done": done,
               "policies": policies.iter().map(|p| p.id).collect::<Vec<_>>()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(UntrackAnswer {
        source_id: id,
        app_id: src.app_id,
        done,
        policies,
    }))
}

#[derive(Deserialize)]
pub struct SourcePatch {
    /// Keep the catalog app's icon and description in step with the feed.
    #[serde(default)]
    sync_details: Option<bool>,
    #[serde(default)]
    history_min_approvals: Option<i32>,
    #[serde(default)]
    approval: Option<String>,
    #[serde(default)]
    quarantine_days: Option<i32>,
    #[serde(default)]
    min_watch_hours: Option<i32>,
    #[serde(default)]
    include_prerelease: Option<bool>,
    #[serde(default)]
    prefs: Option<Value>,
    /// Resume automatic rollout after a halt (an approved version was withdrawn upstream).
    #[serde(default)]
    resume: bool,
    /// Approved versions the nightly cleanup keeps besides the current one (0 to 50; -1 = use
    /// the server setting `updates.keep_previous_approved`).
    #[serde(default)]
    keep_previous_approved: Option<i32>,
    /// Malware scan mode for this app: `off`, `warn`, `block`, or `default` (the setting).
    #[serde(default)]
    scan_mode: Option<String>,
    /// Track what the app needs without asking.
    #[serde(default)]
    track_dependencies: Option<bool>,
    /// Package IDs devices have another way ("Not needed"): the whole list.
    #[serde(default)]
    ignored_dependencies: Option<Vec<String>>,
}

pub async fn update_source(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<SourcePatch>,
) -> ApiResult<Json<db::Source>> {
    let follows = b.approval.as_deref().map(|a| a == DEFAULT_APPROVAL);
    let approval = match (follows, &b.approval) {
        (Some(true), _) => Some(
            st.settings
                .get(&st.pool, st.tenant_id)
                .await?
                .str("updates.approval"),
        ),
        (_, a) => a.clone(),
    };
    if let Some(a) = &approval {
        check_approval(a)?;
    }
    check_hold(b.quarantine_days, b.min_watch_hours)?;
    check_history_min(b.history_min_approvals)?;
    if let Some(p) = &b.prefs {
        check_prefs(p)?;
    }
    if b.scan_mode
        .as_deref()
        .is_some_and(|m| !matches!(m, "off" | "warn" | "block" | "default"))
    {
        return Err(ApiError::BadRequest(
            "scan_mode is off, warn, block or default".into(),
        ));
    }
    if b.keep_previous_approved
        .is_some_and(|k| !(-1..=50).contains(&k))
    {
        return Err(ApiError::BadRequest(
            "keep_previous_approved is 0 to 50, or -1 for the server setting".into(),
        ));
    }
    if let Some(l) = &b.ignored_dependencies {
        if l.len() > 200 {
            return Err(ApiError::BadRequest(
                "ignored_dependencies: at most 200 packages".into(),
            ));
        }
        for id in l {
            check_len("ignored_dependencies", id, 1, 200)?;
        }
    }
    let mut tx = st.pool.begin().await?;
    // Another installer type: versions nobody decided on yet are fetched again as that type.
    if let Some(p) = &b.prefs {
        db::installer_changed(&mut tx, st.tenant_id, id, p["installer"].as_str()).await?;
    }
    if !db::update_source(
        &mut tx,
        st.tenant_id,
        id,
        approval.as_deref(),
        b.quarantine_days,
        b.min_watch_hours,
        b.include_prerelease,
        b.prefs.as_ref(),
        b.resume,
    )
    .await?
    {
        return Err(ApiError::NotFound);
    }
    if let Some(f) = follows {
        db::set_approval_follows(&mut tx, st.tenant_id, id, f).await?;
    }
    if let Some(n) = b.history_min_approvals {
        db::set_history_min(&mut tx, st.tenant_id, id, n).await?;
    }
    if let Some(on) = b.sync_details {
        db::set_sync_details(&mut tx, st.tenant_id, id, on).await?;
    }
    if let Some(k) = b.keep_previous_approved {
        db::set_keep_previous_approved(&mut tx, st.tenant_id, id, (k >= 0).then_some(k)).await?;
    }
    if let Some(m) = b.scan_mode.as_deref() {
        db::set_scan_mode(&mut tx, st.tenant_id, id, (m != "default").then_some(m)).await?;
    }
    if b.track_dependencies.is_some() || b.ignored_dependencies.is_some() {
        db::set_dependencies(
            &mut tx,
            st.tenant_id,
            id,
            b.track_dependencies,
            b.ignored_dependencies.as_deref(),
        )
        .await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &audit_actor(),
        "app_source.update",
        &format!("app_source:{id}"),
        json!({"approval": b.approval, "quarantine_days": b.quarantine_days, "min_watch_hours": b.min_watch_hours,
               "include_prerelease": b.include_prerelease, "prefs": b.prefs, "resume": b.resume,
               "history_min_approvals": b.history_min_approvals, "sync_details": b.sync_details,
               "keep_previous_approved": b.keep_previous_approved, "scan_mode": b.scan_mode,
               "track_dependencies": b.track_dependencies, "ignored_dependencies": b.ignored_dependencies}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        db::source(&st.pool, st.tenant_id, id)
            .await?
            .ok_or(ApiError::NotFound)?,
    ))
}

/// Body of `POST /api/v1/app-updates/follow-approval`.
#[derive(Deserialize)]
pub struct FollowApproval {
    /// The tracked apps to let follow the setting.
    source_ids: Vec<Uuid>,
}

/// Answer of `POST /api/v1/app-updates/follow-approval`.
#[derive(Serialize)]
pub struct Following {
    /// Apps that follow the setting now and didn't before.
    pub changed: Vec<Uuid>,
    /// The setting's present value: their rule now.
    pub approval: String,
}

/// `POST /api/v1/app-updates/follow-approval`: let tracked apps follow the setting
/// `updates.approval` instead of a rule of their own. Apps tracked before they
/// could follow it all have their own, since nothing says which were chosen; an admin switches
/// them over in one step.
pub async fn follow_approval(
    State(st): State<AppState>,
    Json(b): Json<FollowApproval>,
) -> ApiResult<Json<Following>> {
    if crate::rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "tracked apps are for every group: not for a caller scoped to some groups",
        });
    }
    if b.source_ids.is_empty() || b.source_ids.len() > 5000 {
        return Err(ApiError::BadRequest("source_ids: 1 to 5000 apps".into()));
    }
    let approval = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .str("updates.approval");
    let mut tx = st.pool.begin().await?;
    let changed = db::start_following(&mut tx, st.tenant_id, &b.source_ids, &approval).await?;
    if !changed.is_empty() {
        audit::append(
            &mut tx,
            st.tenant_id,
            &audit_actor(),
            "app_source.follow_approval",
            "app_sources",
            json!({"approval": approval, "sources": changed}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(Following { changed, approval }))
}

/// One group that has the tracked app in an assigned policy.
#[derive(Debug, Clone, Serialize)]
pub struct GroupState {
    pub group_id: Uuid,
    pub group_name: String,
    pub policy_id: Uuid,
    pub policy_version: i64,
    pub setting_id: String,
    /// Upstream version the group's policy holds (by package hash), if it came from this feed.
    pub current_version: Option<String>,
    /// Version the group's rule points at.
    pub target_version: Option<String>,
    pub rollout: String,
    pub extra_days: i32,
    pub pinned_version: Option<String>,
    /// A newer target is waiting for a manual rollout (or for the halt to be lifted).
    pub update_available: bool,
}

#[derive(Serialize)]
pub struct SourceVersion {
    #[serde(flatten)]
    version: db::Upstream,
    /// The newest result of each malware scanner; absent when the version wasn't scanned.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scans: Vec<mdm_db::scans::Scan>,
}

/// A device that has a version installed.
#[derive(Serialize)]
pub struct InstalledOn {
    device_id: String,
    hostname: Option<String>,
}

#[derive(Serialize)]
pub struct InstalledVersion {
    version: String,
    devices: i64,
    /// The devices, by name, at most [`NAMED_DEVICES`]. Left out for callers who may not see
    /// devices.
    #[serde(skip_serializing_if = "Option::is_none")]
    on: Option<Vec<InstalledOn>>,
}

/// How many devices of one version an app's page names; the count is always of all.
const NAMED_DEVICES: usize = 200;

#[derive(Serialize)]
pub struct SourceDetail {
    source: db::Source,
    versions: Vec<SourceVersion>,
    /// Groups that have the app in an assigned policy.
    groups: Vec<GroupState>,
    rules: Vec<db::Rule>,
    rollouts: Vec<db::Rollout>,
    /// Devices per installed version, newest first.
    installed: Vec<InstalledVersion>,
    /// The setting `updates.approval`: the rule of apps that follow it.
    approval_default: String,
}

/// `GET /api/v1/app-updates/sources/{id}`: the tracked app, its versions, group states, rules
/// and recent rollouts.
pub async fn get_source(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<SourceDetail>> {
    let src = db::any_source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let versions = db::upstream_versions(&st.pool, st.tenant_id, id).await?;
    let scans = mdm_db::scans::latest_of_source(&st.pool, st.tenant_id, id).await?;
    let hold = hold_of(&src);
    let versions = versions
        .into_iter()
        .map(|mut v| {
            let ready = hold::ready_at(
                &Seen {
                    published_at: v.published_at,
                    first_seen_at: v.first_seen_at,
                    baseline: v.baseline,
                },
                &hold,
            );
            v.ready_at = Some(v.ready_at.unwrap_or(ready));
            SourceVersion {
                scans: scans
                    .iter()
                    .filter(|x| x.version == v.version)
                    .cloned()
                    .collect(),
                version: v,
            }
        })
        .collect();
    let mut conn = st.pool.acquire().await?;
    let plan = plan_rollout(&st, &mut conn, Utc::now(), None).await?;
    drop(conn);
    let groups = plan
        .states
        .into_iter()
        .filter(|g| g.0 == id)
        .map(|g| g.1)
        .collect();
    let rules: Vec<db::Rule> = db::rules(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|r| r.source_id == id)
        .collect();
    let rollouts = db::rollouts(&st.pool, st.tenant_id, id, 50).await?;
    // Where it is installed, by version (from the inventory of linked installed apps; the
    // caller's device-group scope applies).
    let scope: Option<Vec<Uuid>> = crate::rbac::scope();
    // A device counts once per version, also when two entries of its app list are this app.
    let mut installed: BTreeMap<String, BTreeMap<String, Option<String>>> = BTreeMap::new();
    for l in mdm_db::app_discovery::links_for_source(&st.pool, st.tenant_id, id).await? {
        for h in mdm_db::inventory::devices_with_app(
            &st.pool,
            st.tenant_id,
            scope.as_deref(),
            &l.app_key,
        )
        .await?
        {
            if h["platform"] == l.platform.as_str() {
                installed
                    .entry(h["version"].as_str().unwrap_or("").to_string())
                    .or_default()
                    .insert(
                        h["device_id"].as_str().unwrap_or("").to_string(),
                        h["hostname"].as_str().map(str::to_string),
                    );
            }
        }
    }
    let named = crate::rbac::grants("device.view");
    let mut installed: Vec<_> = installed.into_iter().collect();
    installed.sort_by(|a, b| version::compare(&b.0, &a.0));
    let installed = installed
        .into_iter()
        .map(|(version, found)| {
            let devices = found.len() as i64;
            let on = named.then(|| {
                let mut on: Vec<InstalledOn> = found
                    .into_iter()
                    .map(|(device_id, hostname)| InstalledOn {
                        device_id,
                        hostname,
                    })
                    .collect();
                on.sort_by_key(|d| d.hostname.as_deref().map(str::to_lowercase));
                on.truncate(NAMED_DEVICES);
                on
            });
            InstalledVersion {
                version,
                devices,
                on,
            }
        })
        .collect();
    Ok(Json(SourceDetail {
        source: src,
        versions,
        groups,
        rules,
        rollouts,
        installed,
        approval_default: st
            .settings
            .get(&st.pool, st.tenant_id)
            .await?
            .str("updates.approval"),
    }))
}

pub(crate) fn hold_of(src: &db::Source) -> Hold {
    Hold {
        quarantine_days: src.quarantine_days.max(0) as u32,
        min_watch_hours: src.min_watch_hours.max(0) as u32,
        trust_feed_dates: src.trust_dates,
    }
}

// ---------- approval ----------

#[derive(Deserialize, Default)]
pub struct Decision {
    #[serde(default)]
    reason: Option<String>,
    /// Approving: also approve the newest fitting version of everything the version needs that
    /// only waits for a decision or its quarantine (docs/design/app-dependencies.md). A version
    /// still in quarantine needs the same reason and permission as one approved by itself.
    #[serde(default)]
    with_dependencies: bool,
}

pub(crate) fn clean_reason(r: Option<String>) -> ApiResult<Option<String>> {
    let reason = r.map(|r| r.trim().to_string()).filter(|r| !r.is_empty());
    if let Some(r) = &reason {
        check_len("reason", r, 1, 500)?;
    }
    Ok(reason)
}

/// Approve one version inside the caller's transaction. A version still in quarantine, or one
/// that needs review, can be approved by a person with a reason and `policy.publish`; a
/// withdrawn or rejected one can't. Approving at all is for callers not scoped to some groups,
/// since an approved version reaches every group that rolls out automatically.
pub(crate) async fn approve_in(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    ver: &str,
    reason: Option<&str>,
) -> ApiResult<()> {
    let src = db::source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let v = db::upstream(&mut *tx, st.tenant_id, id, ver)
        .await?
        .ok_or(ApiError::NotFound)?;
    // An image is approved once staging downloaded it for the containers MyDM updates
    // (docs/design/helm-and-container-updates.md, "Containers").
    if FeedKind::parse(&src.feed_kind).tracks_only() && v.setting.is_none() {
        return Err(ApiError::Conflict(
            "MyDM only watches this image for new versions: choose Manage on a device's container first, then staging downloads the image so it can be approved"
                .into(),
        ));
    }
    let status = Status::parse(&v.status);
    if crate::rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message:
                "approving a version affects every group: not for a caller scoped to some groups",
        });
    }
    // A version the malware scan rejected (`scan.mode` block) can only be approved by an Owner,
    // with a reason (PLAN.md "Malware scan of staged packages before approval").
    let detected = matches!(status, Status::Rejected)
        && v.status_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("malware:"));
    if detected {
        if !crate::rbac::grants("setting.edit_security") {
            return Err(ApiError::Forbidden {
                code: "forbidden",
                message: "only an Owner can approve a version the malware scan detected",
            });
        }
        if reason.is_none() {
            return Err(ApiError::BadRequest(format!(
                "the malware scan detected {ver}: give a reason to approve it anyway"
            )));
        }
    }
    if matches!(status, Status::Quarantined | Status::NeedsReview)
        && !crate::rbac::grants("policy.publish")
    {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message:
                "approving before the quarantine ends or despite review notes needs policy.publish",
        });
    }
    match status {
        Status::Ready => {}
        Status::Quarantined | Status::NeedsReview if reason.is_some() => {}
        Status::Quarantined | Status::NeedsReview => {
            return Err(ApiError::BadRequest(format!(
                "{ver} is still in quarantine or needs review: give a reason to approve it now"
            )))
        }
        Status::Approved => return Ok(()),
        Status::Rejected if detected => {}
        _ => {
            return Err(ApiError::Conflict(format!(
                "a {} version ({ver}) can't be approved",
                v.status
            )))
        }
    }
    if v.setting.is_none() || v.sha256.is_none() {
        return Err(ApiError::Conflict(format!(
            "{ver} has no converted package: upload one by hand under Apps instead"
        )));
    }
    // Every device would refuse it: approving can't help (Sysinternals Suite, 31 Dec 2026).
    if let Some(s) = v
        .setting
        .as_ref()
        .filter(|s| crate::archive_apps::is_archive(s))
    {
        if let Err(e) = mdm_core::archive_app::Spec::parse(s) {
            return Err(ApiError::Conflict(format!(
                "{ver} can't be installed on any device: {e}"
            )));
        }
    }
    let rule = format!(
        "approved by an admin{}",
        reason.map(|r| format!(": {r}")).unwrap_or_default()
    );
    db::set_status(
        &mut *tx,
        st.tenant_id,
        id,
        ver,
        "approved",
        reason,
        None,
        Some(&audit_actor()),
        Some(&rule),
    )
    .await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        &audit_actor(),
        "app_update.approve",
        &format!("app_source:{id}"),
        json!({"version": ver, "from": v.status, "reason": reason, "sha256": v.sha256}),
    )
    .await?;
    if detected {
        audit::append(
            &mut *tx,
            st.tenant_id,
            &audit_actor(),
            "app_update.approved_despite_detection",
            &format!("app_source:{id}"),
            json!({"version": ver, "detection": v.status_reason, "reason": reason}),
        )
        .await?;
    }
    Ok(())
}

async fn reject_in(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    ver: &str,
    reason: Option<&str>,
) -> ApiResult<()> {
    let v = db::upstream(&mut *tx, st.tenant_id, id, ver)
        .await?
        .ok_or(ApiError::NotFound)?;
    match Status::parse(&v.status) {
        Status::Approved => {
            return Err(ApiError::Conflict(format!(
                "{ver} is approved and can't be rejected: roll groups to another version"
            )))
        }
        Status::Rejected => return Ok(()),
        _ => {}
    }
    db::set_status(
        &mut *tx,
        st.tenant_id,
        id,
        ver,
        "rejected",
        reason,
        None,
        None,
        None,
    )
    .await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        &audit_actor(),
        "app_update.reject",
        &format!("app_source:{id}"),
        json!({"version": ver, "from": v.status, "reason": reason}),
    )
    .await?;
    Ok(())
}

#[derive(Serialize)]
pub struct StatusOut {
    status: &'static str,
    /// Dependencies approved with it (`with_dependencies`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dependencies_approved: Vec<VersionRef>,
    /// Needs that stay unmet: not tracked, in review, or no fitting version yet.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dependencies_missing: Vec<String>,
}

/// `POST …/versions/{version}/approve`.
pub async fn approve(
    State(st): State<AppState>,
    Path((id, ver)): Path<(Uuid, String)>,
    body: Option<Json<Decision>>,
) -> ApiResult<Json<StatusOut>> {
    let b = body.map(|b| b.0).unwrap_or_default();
    let reason = clean_reason(b.reason)?;
    let (mut take, mut left) = (vec![], vec![]);
    if b.with_dependencies {
        let src = db::source(&st.pool, st.tenant_id, id)
            .await?
            .ok_or(ApiError::NotFound)?;
        let this = db::upstream_versions(&st.pool, st.tenant_id, id)
            .await?
            .into_iter()
            .find(|v| v.version == ver)
            .ok_or(ApiError::NotFound)?;
        let ix = crate::app_dependencies::Index::load(&st).await?;
        (take, left) = crate::app_dependencies::to_approve(&ix, &src, &this);
    }
    let mut tx = st.pool.begin().await?;
    for (dep, v) in &take {
        approve_in(&st, &mut tx, *dep, v, reason.as_deref()).await?;
    }
    approve_in(&st, &mut tx, id, &ver, reason.as_deref()).await?;
    tx.commit().await?;
    // An app waiting for its first approval goes into its policies now, not at the next pass.
    if let Err(e) = crate::apps::add_waiting(&st).await {
        tracing::warn!(error = %format!("{e:#}"), "waiting apps not added to policies");
    }
    Ok(Json(StatusOut {
        status: "approved",
        dependencies_approved: take
            .into_iter()
            .map(|(source_id, version)| VersionRef { source_id, version })
            .collect(),
        dependencies_missing: left,
    }))
}

/// `POST …/versions/{version}/reject`.
pub async fn reject(
    State(st): State<AppState>,
    Path((id, ver)): Path<(Uuid, String)>,
    body: Option<Json<Decision>>,
) -> ApiResult<Json<StatusOut>> {
    let reason = clean_reason(body.and_then(|b| b.0.reason))?;
    let mut tx = st.pool.begin().await?;
    reject_in(&st, &mut tx, id, &ver, reason.as_deref()).await?;
    tx.commit().await?;
    Ok(Json(StatusOut {
        status: "rejected",
        dependencies_approved: vec![],
        dependencies_missing: vec![],
    }))
}

#[derive(Serialize, Deserialize)]
pub struct VersionRef {
    source_id: Uuid,
    version: String,
}

#[derive(Deserialize)]
pub struct BulkDecision {
    /// `approve` or `reject`.
    decision: String,
    items: Vec<VersionRef>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Serialize)]
pub struct DecidedMany {
    decided: usize,
    decision: String,
}

/// `POST /api/v1/app-updates/versions/decide`: approve or reject several versions at once, all
/// or nothing (one transaction; the first refusal names the version).
pub async fn decide_many(
    State(st): State<AppState>,
    Json(b): Json<BulkDecision>,
) -> ApiResult<Json<DecidedMany>> {
    if b.items.is_empty() || b.items.len() > 200 {
        return Err(ApiError::BadRequest("items: 1 to 200 versions".into()));
    }
    let reason = clean_reason(b.reason)?;
    let mut tx = st.pool.begin().await?;
    for it in &b.items {
        match b.decision.as_str() {
            "approve" => {
                approve_in(&st, &mut tx, it.source_id, &it.version, reason.as_deref()).await?
            }
            "reject" => {
                reject_in(&st, &mut tx, it.source_id, &it.version, reason.as_deref()).await?
            }
            _ => return Err(ApiError::BadRequest("decision is approve or reject".into())),
        }
    }
    tx.commit().await?;
    Ok(Json(DecidedMany {
        decided: b.items.len(),
        decision: b.decision,
    }))
}

#[derive(Deserialize, Default)]
pub struct CatalogQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    pinned: Option<bool>,
    #[serde(default)]
    feed_id: Option<Uuid>,
    #[serde(default)]
    source_id: Option<Uuid>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    sort: Option<String>,
    /// `app`: page by app instead of by version.
    #[serde(default)]
    by: Option<String>,
    /// `true` leaves out packages for a distribution release no device reports.
    #[serde(default)]
    release_in_use: Option<bool>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Serialize)]
pub struct VersionRow {
    #[serde(flatten)]
    row: db::CatalogRow,
    /// The newest result of each malware scanner; absent when the version wasn't scanned.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scans: Vec<mdm_db::scans::Scan>,
    /// With `by=app`: the app the version belongs to, across feeds and platforms.
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<crate::version_groups::Of>,
}

#[derive(Serialize)]
pub struct VersionPage {
    items: Vec<VersionRow>,
    /// Versions that match, on every page.
    total: i64,
    /// With `by=app`: apps that match, on every page; `limit` and `offset` count these.
    #[serde(skip_serializing_if = "Option::is_none")]
    apps: Option<i64>,
    /// With `release_in_use=true`: versions that match but are for a release no device reports.
    #[serde(skip_serializing_if = "Option::is_none")]
    left_out: Option<i64>,
    limit: i64,
    offset: i64,
}

/// `GET /api/v1/app-updates/versions`: every version of every tracked app, filtered and paged
/// for the console list (PLAN.md, "App and update management in the console"). `by=app` pages by app:
/// a page holds every matching version of its apps, together, and each says which app it is of
/// (`group`, the catalog's own grouping).
pub async fn list_versions(
    State(st): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<CatalogQuery>,
) -> ApiResult<Json<VersionPage>> {
    let statuses: Option<Vec<String>> = match q.status.as_deref() {
        None | Some("") | Some("all") => None,
        Some("unapproved") => Some(vec![
            "quarantined".into(),
            "ready".into(),
            "needs_review".into(),
        ]),
        Some(list) => {
            let v: Vec<String> = list.split(',').map(|x| x.trim().to_string()).collect();
            if v.iter().any(|x| Status::parse(x) == Status::Unknown) {
                return Err(ApiError::BadRequest(
                    "status: unapproved, approved, quarantined, ready, needs_review, rejected or withdrawn".into(),
                ));
            }
            Some(v)
        }
    };
    if let Some(t) = &q.q {
        check_len("q", t, 0, 100)?;
    }
    if let Some(a) = &q.arch {
        check_len("arch", a, 1, 20)?;
    }
    let sort = match q.sort.as_deref().unwrap_or("released") {
        s @ ("released" | "name" | "status" | "seen") => s,
        _ => {
            return Err(ApiError::BadRequest(
                "sort: released, seen, name or status".into(),
            ))
        }
    };
    let by_app = match q.by.as_deref() {
        None | Some("") => false,
        Some("app") => true,
        _ => return Err(ApiError::BadRequest("by: app".into())),
    };
    let mut f = db::CatalogFilter {
        sources: None,
        without_feeds: vec![],
        statuses,
        arch: q.arch.clone(),
        pinned: q.pinned,
        feed_id: q.feed_id,
        source_id: q.source_id,
        text: q.q.clone().filter(|t| !t.trim().is_empty()),
        sort: sort.into(),
        limit: q.limit.unwrap_or(25).clamp(1, 1000),
        offset: q.offset.unwrap_or(0).clamp(0, 1_000_000),
    };
    let mut left_out = None;
    if q.release_in_use == Some(true) {
        let every = db::catalog_order(&st.pool, st.tenant_id, &f).await?.len();
        f.without_feeds = crate::version_groups::unused_feeds(&st).await?;
        let kept = db::catalog_order(&st.pool, st.tenant_id, &f).await?.len();
        left_out = Some(every.saturating_sub(kept) as i64);
    }
    let (items, mut groups, apps, total) = if by_app {
        let p = crate::version_groups::page(&st, &f).await?;
        (p.rows, p.of, Some(p.apps), p.total)
    } else {
        let (items, total) = db::catalog(&st.pool, st.tenant_id, &f).await?;
        (items, Default::default(), None, total)
    };
    // The newest malware scan result per scanner of each version on the page.
    let keys: Vec<(Uuid, String)> = items
        .iter()
        .map(|i| (i.source_id, i.version.clone()))
        .collect();
    let scans = mdm_db::scans::latest_for(&st.pool, st.tenant_id, &keys).await?;
    let items = items
        .into_iter()
        .map(|i| VersionRow {
            scans: scans
                .iter()
                .filter(|x| x.source_id == i.source_id && x.version == i.version)
                .cloned()
                .collect(),
            group: groups.remove(&(i.source_id, i.version.clone())),
            row: i,
        })
        .collect();
    Ok(Json(VersionPage {
        items,
        total,
        apps,
        left_out,
        limit: f.limit,
        offset: f.offset,
    }))
}

#[derive(Deserialize)]
pub struct RescanRequest {
    items: Vec<VersionRef>,
}

#[derive(Serialize)]
pub struct Rescan {
    queued: u64,
    /// Versions without a stored installer.
    skipped: u64,
}

/// `POST /api/v1/app-updates/versions/rescan`: scan the selected versions' stored packages again
/// with the current scanners and signatures (staging does it shortly; results show on the
/// versions). Only converted versions are queued. PLAN.md "Malware scan of staged packages".
pub async fn rescan(
    State(st): State<AppState>,
    Json(b): Json<RescanRequest>,
) -> ApiResult<(StatusCode, Json<Rescan>)> {
    if b.items.is_empty() || b.items.len() > 500 {
        return Err(ApiError::BadRequest("items: 1 to 500 versions".into()));
    }
    let items: Vec<(Uuid, String)> = b
        .items
        .into_iter()
        .map(|i| (i.source_id, i.version))
        .collect();
    let mut tx = st.pool.begin().await?;
    let queued =
        mdm_db::scans::request_rescan(&mut tx, st.tenant_id, &items, &audit_actor()).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &audit_actor(),
        "app_update.rescan_requested",
        "app_updates",
        json!({"asked": items.len(), "queued": queued,
               "versions": items.iter().take(50).map(|(s, v)| json!({"source_id": s, "version": v})).collect::<Vec<_>>()}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(Rescan {
            queued,
            skipped: items.len() as u64 - queued,
        }),
    ))
}

// ---------- group rules ----------

/// Moving a group to another version is publishing and assigning a policy: the caller needs
/// `group.assign` as well as the route's `policy.publish`, and every group must be in their
/// device-group scope.
pub(crate) fn may_move_groups(groups: &[Uuid]) -> ApiResult<()> {
    if !crate::rbac::grants("group.assign") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "moving groups to another app version needs group.assign",
        });
    }
    if let Some(scope) = crate::rbac::scope() {
        if groups.iter().any(|g| !scope.contains(g)) {
            return Err(ApiError::Forbidden {
                code: "forbidden",
                message: "a group is outside your device-group scope",
            });
        }
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct RuleIn {
    #[serde(default = "default_rollout")]
    rollout: String,
    #[serde(default)]
    extra_days: i32,
    #[serde(default)]
    pinned_version: Option<String>,
}

fn default_rollout() -> String {
    "automatic".into()
}

#[derive(Serialize)]
pub struct RuleOut {
    group_id: Uuid,
    rollout: String,
    extra_days: i32,
    pinned_version: Option<String>,
}

pub async fn put_rule(
    State(st): State<AppState>,
    Path((id, group_id)): Path<(Uuid, Uuid)>,
    Json(b): Json<RuleIn>,
) -> ApiResult<Json<RuleOut>> {
    // A rule (above all a pin) moves the group just like a rollout does.
    may_move_groups(&[group_id])?;
    if !matches!(b.rollout.as_str(), "automatic" | "manual") {
        return Err(ApiError::BadRequest(
            "rollout is automatic or manual".into(),
        ));
    }
    if !(0..=90).contains(&b.extra_days) {
        return Err(ApiError::BadRequest("extra_days is 0 to 90".into()));
    }
    let pin = b
        .pinned_version
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    if let Some(p) = pin {
        check_len("pinned_version", p, 1, 64)?;
    }
    let mut tx = st.pool.begin().await?;
    if db::source(&st.pool, st.tenant_id, id).await?.is_none()
        || groups::kind(&mut tx, st.tenant_id, group_id)
            .await?
            .is_none()
    {
        return Err(ApiError::NotFound);
    }
    db::put_rule(
        &mut tx,
        st.tenant_id,
        id,
        group_id,
        &b.rollout,
        b.extra_days,
        pin,
        &audit_actor(),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &audit_actor(),
        "app_update.rule",
        &format!("app_source:{id}"),
        json!({"group_id": group_id, "rollout": b.rollout, "extra_days": b.extra_days, "pinned_version": pin}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(RuleOut {
        group_id,
        pinned_version: pin.map(str::to_string),
        rollout: b.rollout,
        extra_days: b.extra_days,
    }))
}

pub async fn delete_rule(
    State(st): State<AppState>,
    Path((id, group_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    may_move_groups(&[group_id])?;
    let mut tx = st.pool.begin().await?;
    if !db::delete_rule(&mut tx, st.tenant_id, id, group_id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &audit_actor(),
        "app_update.rule_delete",
        &format!("app_source:{id}"),
        json!({"group_id": group_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- engine ----------

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct EngineSummary {
    pub withdrawn: usize,
    pub needs_review: usize,
    pub ready: usize,
    pub approved: usize,
    pub halted: usize,
    pub rolled_out: usize,
    /// Apps of application templates offered in their group's App Store this pass.
    pub template_apps_offered: usize,
    /// Apps added to the policies they waited for (Add to policy before any approval).
    pub policy_adds: usize,
    /// Apps tracked because another tracked app needs them (app_dependencies.rs).
    pub dependencies_tracked: usize,
    /// Versions whose automatic approval waits for something new they need.
    pub waiting_for_dependencies: usize,
    /// Versions whose automatic approval waits for a malware rescan (`scan.max_age_hours`).
    pub waiting_for_rescan: usize,
}

/// The scan settings the engine needs before an automatic approval.
struct ScanRules {
    mode: String,
    max_age_hours: i64,
    require_result: bool,
    private_clamav_only: bool,
}

impl ScanRules {
    async fn load(st: &AppState) -> ApiResult<Self> {
        let v = st.settings.get(&st.pool, st.tenant_id).await?;
        Ok(Self {
            mode: v.str("scan.mode"),
            max_age_hours: v.int("scan.max_age_hours").max(1),
            require_result: v.bool("scan.require_result"),
            private_clamav_only: v.bool("scan.private_clamav_only"),
        })
    }
}

/// The signer staging found on a version's installer; `Unknown` where none was recorded.
fn publisher_of(v: &db::Upstream) -> Publisher {
    v.resolved
        .as_ref()
        .and_then(|r| Publisher::deserialize(r.get("signer")?).ok())
        .unwrap_or(Publisher::Unknown)
}

/// Put a version that was ready into review, with the reasons.
async fn hold_for_review(
    tx: &mut sqlx::PgConnection,
    st: &AppState,
    src: &db::Source,
    version: &str,
    notes: &[String],
) -> ApiResult<()> {
    mdm_db::scans::add_review_notes(tx, st.tenant_id, src.id, version, notes).await?;
    db::set_status(
        tx,
        st.tenant_id,
        src.id,
        version,
        "needs_review",
        Some("see review notes"),
        None,
        None,
        None,
    )
    .await?;
    audit::append(
        tx,
        st.tenant_id,
        SYSTEM,
        "app_update.needs_review",
        &format!("app_source:{}", src.id),
        json!({"version": version, "review": notes}),
    )
    .await?;
    Ok(())
}

/// Whether a version due for automatic approval may go on: with scanning off (for the app, or
/// everywhere) it always may; otherwise the newest results decide, and an old one is queued for
/// staging to scan again (once; the request stays until staging has scanned). Manual approvals
/// never come here.
async fn scans_before_approval(
    tx: &mut sqlx::PgConnection,
    st: &AppState,
    rules: &ScanRules,
    feeds: &HashMap<Uuid, db::Feed>,
    src: &db::Source,
    version: &str,
    now: DateTime<Utc>,
) -> ApiResult<BeforeApproval> {
    let mode = src.scan_mode.as_deref().unwrap_or(&rules.mode);
    if mode == "off" {
        return Ok(BeforeApproval::Go);
    }
    let latest = mdm_db::scans::latest_of_version(tx, st.tenant_id, src.id, version).await?;
    let private = feeds.get(&src.feed_id).is_none_or(|f| {
        mdm_feeds::scan::is_private(f.visibility.as_deref(), &f.url, f.has_credential)
    });
    let gate = mdm_db::scans::Gate {
        max_age: chrono::Duration::hours(rules.max_age_hours),
        require_result: rules.require_result,
        private,
        private_clamav_only: rules.private_clamav_only,
    };
    let decision = mdm_db::scans::before_auto_approval(&latest, now, gate);
    if decision == BeforeApproval::Rescan
        && mdm_db::scans::queue_rescan(tx, st.tenant_id, src.id, version, SYSTEM).await?
    {
        audit::append(
            tx,
            st.tenant_id,
            SYSTEM,
            "app_update.rescan_requested",
            &format!("app_source:{}", src.id),
            json!({"version": version, "reason": "before automatic approval",
                   "max_age_hours": rules.max_age_hours}),
        )
        .await?;
    }
    Ok(decision)
}

/// One engine pass: state changes, automatic approvals, automatic rollouts.
pub async fn run_engine(st: &AppState, now: DateTime<Utc>) -> ApiResult<EngineSummary> {
    let mut sum = EngineSummary::default();
    // What tracked apps need is tracked first, so staging reads it as early as it can.
    match crate::app_dependencies::follow(st).await {
        Ok(n) => sum.dependencies_tracked = n,
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "dependencies not tracked"),
    }
    // A change of the setting reaches the apps at once (settings.rs); this catches an app added
    // by another process that still held the old value.
    let approval = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .str("updates.approval");
    let mut conn = st.pool.acquire().await?;
    db::follow_approval(&mut conn, st.tenant_id, &approval).await?;
    drop(conn);
    let mut tx = st.pool.begin().await?;
    // One engine at a time (several mdm-api processes in a cluster).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.app_updates'))")
        .execute(&mut *tx)
        .await?;
    let all = db::open_and_approved(&st.pool, st.tenant_id).await?;
    let scan = ScanRules::load(st).await?;
    let feeds: HashMap<Uuid, db::Feed> = db::feeds(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|f| (f.id, f))
        .collect();
    let mut needs = crate::app_dependencies::Index::new(
        db::sources(&st.pool, st.tenant_id).await?,
        all.clone(),
    );
    let sources = needs.by_need();
    for src in &sources {
        let hold = hold_of(src);
        // Images: versions go through the quarantine and no further.
        let tracks_only = FeedKind::parse(&src.feed_kind).tracks_only();
        let is_chart = FeedKind::parse(&src.feed_kind) == FeedKind::Helm;
        let mut halted = src.halted_reason.is_some();
        // The last approved version and its signer.
        let mut approved = all
            .iter()
            .filter(|v| v.source_id == src.id && v.status == "approved")
            .max_by_key(|v| v.approved_at)
            .map(|v| (v.version.as_str(), publisher_of(v)));
        for v in all.iter().filter(|v| v.source_id == src.id) {
            let mut status = Status::parse(&v.status);
            let offered = hold::still_offered(v.listed, v.moderated_ok);
            let why_gone = if !v.listed {
                "no longer listed on the feed"
            } else {
                "the feed's moderation no longer approves it"
            };
            match status {
                Status::Quarantined | Status::Ready | Status::NeedsReview if !offered => {
                    db::set_status(
                        &mut tx,
                        st.tenant_id,
                        src.id,
                        &v.version,
                        "withdrawn",
                        Some(why_gone),
                        None,
                        None,
                        None,
                    )
                    .await?;
                    audit::append(
                        &mut tx,
                        st.tenant_id,
                        SYSTEM,
                        "app_update.withdrawn",
                        &format!("app_source:{}", src.id),
                        json!({"version": v.version, "from": v.status, "reason": why_gone}),
                    )
                    .await?;
                    sum.withdrawn += 1;
                    continue;
                }
                Status::Approved if !offered => {
                    if !halted {
                        let reason = format!(
                            "approved version {} was withdrawn upstream ({why_gone})",
                            v.version
                        );
                        db::halt(&mut tx, st.tenant_id, src.id, &reason).await?;
                        audit::append(
                            &mut tx,
                            st.tenant_id,
                            SYSTEM,
                            "app_update.halted",
                            &format!("app_source:{}", src.id),
                            json!({"version": v.version, "reason": reason}),
                        )
                        .await?;
                        tracing::warn!(source = %src.id, version = %v.version, "approved version withdrawn upstream: automatic rollout halted");
                        halted = true;
                        sum.halted += 1;
                    }
                    continue;
                }
                Status::Quarantined if v.converted_at.is_some() && v.convert_error.is_none() => {
                    let review_empty = v.review.as_array().is_none_or(|a| a.is_empty());
                    if !review_empty || (v.setting.is_none() && !tracks_only) {
                        db::set_status(
                            &mut tx,
                            st.tenant_id,
                            src.id,
                            &v.version,
                            "needs_review",
                            Some("see review notes"),
                            None,
                            None,
                            None,
                        )
                        .await?;
                        audit::append(
                            &mut tx,
                            st.tenant_id,
                            SYSTEM,
                            "app_update.needs_review",
                            &format!("app_source:{}", src.id),
                            json!({"version": v.version, "review": v.review}),
                        )
                        .await?;
                        sum.needs_review += 1;
                        continue;
                    }
                    let ready = hold::ready_at(
                        &Seen {
                            published_at: v.published_at,
                            first_seen_at: v.first_seen_at,
                            baseline: v.baseline,
                        },
                        &hold,
                    );
                    if now >= ready {
                        db::set_status(
                            &mut tx,
                            st.tenant_id,
                            src.id,
                            &v.version,
                            "ready",
                            None,
                            Some(ready),
                            None,
                            None,
                        )
                        .await?;
                        audit::append(&mut tx, st.tenant_id, SYSTEM, "app_update.ready", &format!("app_source:{}", src.id),
                            json!({"version": v.version, "ready_at": ready, "quarantine_days": hold.quarantine_days})).await?;
                        sum.ready += 1;
                        status = Status::Ready;
                    }
                }
                _ => {}
            }
            // Staging compares the signer when it converts a version; one converted before the
            // last approval is compared here ("Signer continuity" in
            // docs/design/app-lifecycle-and-internal-app-store.md).
            if status == Status::Ready {
                let changed = approved
                    .as_ref()
                    .and_then(|(version, before)| publisher_of(v).changed_since(before, version));
                if let Some(note) = changed {
                    hold_for_review(&mut tx, st, src, &v.version, &[note]).await?;
                    sum.needs_review += 1;
                    continue;
                }
            }
            // Watched only: nothing was downloaded, so nothing to approve.
            if tracks_only && v.setting.is_none() {
                continue;
            }
            // A chart renames and drops values with a new major version, so the first version of
            // each is approved by a person (docs/design/helm-and-container-updates.md).
            if is_chart
                && !all.iter().any(|x| {
                    x.source_id == src.id
                        && x.status == "approved"
                        && !mdm_core::helm_release::new_major(&x.version, &v.version)
                })
            {
                continue;
            }
            let by_history = if status == Status::Ready
                && src.approval == "after_history"
                && !halted
            {
                let (people, bad) = db::history(&mut tx, st.tenant_id, src.id).await?;
                (bad == 0 && people >= src.history_min_approvals as i64).then(|| {
                    format!(
                        "approved automatically after {} days of quarantine: {people} earlier versions approved by a person, none rejected or pulled",
                        hold.quarantine_days
                    )
                })
            } else {
                None
            };
            // Something new it needs isn't approved yet: it waits here, and goes on by itself
            // once that is there (docs/design/app-dependencies.md).
            let waits = || {
                let before = needs.newest_approved(src.id);
                !needs.holds(src, v, before, &|_, _| true).is_empty()
            };
            if status == Status::Ready
                && (src.approval == "automatic" || by_history.is_some())
                && !halted
                && waits()
            {
                sum.waiting_for_dependencies += 1;
            } else if status == Status::Ready
                && (src.approval == "automatic" || by_history.is_some())
                && !halted
            {
                // Scan again first when the newest result is old, and wait for the answer
                // (docs/design/app-lifecycle-and-internal-app-store.md, "When staging scans").
                match scans_before_approval(&mut tx, st, &scan, &feeds, src, &v.version, now)
                    .await?
                {
                    BeforeApproval::Go => {}
                    BeforeApproval::Rescan => {
                        sum.waiting_for_rescan += 1;
                        continue;
                    }
                    BeforeApproval::Hold(notes) => {
                        hold_for_review(&mut tx, st, src, &v.version, &notes).await?;
                        sum.needs_review += 1;
                        continue;
                    }
                }
                let rule = by_history.unwrap_or_else(|| {
                    format!(
                        "tracked app approves automatically after {} days of quarantine",
                        hold.quarantine_days
                    )
                });
                db::set_status(
                    &mut tx,
                    st.tenant_id,
                    src.id,
                    &v.version,
                    "approved",
                    None,
                    None,
                    Some(SYSTEM),
                    Some(&rule),
                )
                .await?;
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    SYSTEM,
                    "app_update.approve",
                    &format!("app_source:{}", src.id),
                    json!({"version": v.version, "rule": rule, "sha256": v.sha256}),
                )
                .await?;
                sum.approved += 1;
                needs.now_approved(v);
                approved = Some((v.version.as_str(), publisher_of(v)));
            }
        }
    }
    tx.commit().await?;
    // Move trial / A/B / gradual phases on before groups are moved.
    if let Err(e) = crate::deployments::round(st, mdm_db::deployments::APP).await {
        tracing::warn!(error = %format!("{e:#}"), "app deployment round");
    }
    // Application templates: apps whose first version is now approved go into their policy.
    match crate::app_templates::offer_approved(st).await {
        Ok(n) => sum.template_apps_offered = n,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "application template apps not offered")
        }
    }
    // Apps added to a policy before any version was approved go in now.
    match crate::apps::add_waiting(st).await {
        Ok(n) => sum.policy_adds = n,
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "waiting apps not added to policies"),
    }
    sum.rolled_out = rollout(st, now, None, SYSTEM).await?.len();
    Ok(sum)
}

/// `POST /api/v1/app-updates/run`: one engine pass now.
pub async fn run_now(State(st): State<AppState>) -> ApiResult<Json<EngineSummary>> {
    Ok(Json(run_engine(&st, Utc::now()).await?))
}

// ---------- rollout ----------

/// An explicit rollout an admin asked for.
#[derive(Debug, Clone, Deserialize)]
pub struct RolloutRequest {
    pub group_ids: Vec<Uuid>,
    /// An approved version; default the group's target (newest approved, or its pin).
    #[serde(default)]
    pub version: Option<String>,
    /// Keep the version the groups have and only put in the components it needs now
    /// (docs/design/app-dependencies.md, "Add to policies now").
    #[serde(default)]
    pub components_only: bool,
}

struct Plan {
    /// (source id, group) where the app could have components its policy doesn't.
    without_components: BTreeSet<(Uuid, Uuid)>,
    /// (source id, state) for every group that has a tracked app in an assigned policy.
    states: Vec<(Uuid, GroupState)>,
    /// group → policy → (base version, base settings, [(setting index, source, new value, version)]).
    changes: BTreeMap<Uuid, BTreeMap<Uuid, Change>>,
    /// group → its current assignments (policy, version, priority).
    /// Assigned policy versions by (policy, settings as JSON), so a group moves onto a version
    /// another group already runs instead of a new identical one.
    existing: HashMap<(Uuid, String), i64>,
}

struct Change {
    base_version: i64,
    settings: Vec<Setting>,
    edits: Vec<(usize, Uuid, String)>,
}

pub(crate) fn payload_of(envelope: &Value) -> ApiResult<PolicyVersion> {
    let env: Envelope =
        serde_json::from_value(envelope.clone()).map_err(|e| ApiError::Internal(e.into()))?;
    parse_payload(
        &env.payload_bytes()
            .map_err(|e| ApiError::Internal(e.into()))?,
    )
    .map_err(|e| ApiError::Internal(e.into()))
}

/// Merge a converted version into a policy's setting value. Package fields (format, version,
/// product code, hash, size) always follow the new version; switches and the installed name
/// follow it unless the admin changed them from what the previous version brought.
pub fn merge_value(current: &Value, new: &Value, prev: Option<&Value>) -> Value {
    if let Some(chart) = new.get("chart") {
        return merge_chart(current, new, chart);
    }
    if new["mdm"].get("image_id").is_some() {
        return merge_image(current, new);
    }
    let mut out = current.clone();
    for k in ["format", "version", "product_code", "package_name"] {
        match new.get(k) {
            Some(v) => out[k] = v.clone(),
            None => {
                if let Some(o) = out.as_object_mut() {
                    o.remove(k);
                }
            }
        }
    }
    for k in [
        "install_args",
        "msi_properties",
        "display_name",
        "display_name_match",
        "commands",
        "shortcuts",
    ] {
        let customised = match (current.get(k), prev.and_then(|p| p.get(k))) {
            (None, _) => false,
            (Some(c), Some(p)) => c != p,
            (Some(_), None) => prev.is_some(),
        };
        if !customised {
            match new.get(k) {
                Some(v) => out[k] = v.clone(),
                None => {
                    if let Some(o) = out.as_object_mut() {
                        o.remove(k);
                    }
                }
            }
        }
    }
    // An archive's own folder moves with its version; the folder on the device never does.
    if crate::archive_apps::is_archive(new) {
        for k in ["kind", "root"] {
            out[k] = new[k].clone();
        }
    }
    if crate::msix_apps::is_msix(new) {
        for k in ["package_family_name", "kind", "min_windows", "needs"] {
            match new.get(k) {
                Some(v) => out[k] = v.clone(),
                None => {
                    if let Some(o) = out.as_object_mut() {
                        o.remove(k);
                    }
                }
            }
        }
    }
    if !out["mdm"].is_object() {
        out["mdm"] = json!({});
    }
    out["mdm"]["sha256"] = new["mdm"]["sha256"].clone();
    out["mdm"]["size"] = new["mdm"]["size"].clone();
    out["mdm"]["app_id"] = new["mdm"]["app_id"].clone();
    // Android (`android.applications@1`): the version code and signer belong to the APK.
    // …and so do the processor architectures (desktop) and native code ABIs (Android).
    // …and the packages a Linux app needs.
    for k in [
        "versionCode",
        "signingCertSha256",
        "architectures",
        "abis",
        "package_sets",
        "uninstall_key",
    ] {
        match new["mdm"].get(k) {
            Some(v) => out["mdm"][k] = v.clone(),
            None => {
                if let Some(o) = out["mdm"].as_object_mut() {
                    o.remove(k);
                }
            }
        }
    }
    out
}

/// A Helm app's setting with another version of its chart (`linux.helm_release@1`). A setting for
/// another chart stays as it is.
fn merge_chart(current: &Value, new: &Value, chart: &Value) -> Value {
    let mut out = current.clone();
    if &out["chart"] != chart {
        return out;
    }
    let text = |v: &Value| v["version"].as_str().unwrap_or_default().to_string();
    // The engine never goes down by itself: an older version here is an admin's roll back.
    let back = mdm_core::helm_release::compare(&text(new), &text(current))
        == Some(std::cmp::Ordering::Less);
    if let Some(o) = out.as_object_mut() {
        if back {
            o.insert("allow_downgrade".into(), json!(true));
        } else if new["version"] != current["version"] {
            o.remove("allow_downgrade");
        }
        o.insert("version".into(), new["version"].clone());
    }
    if !out["mdm"].is_object() {
        out["mdm"] = json!({});
    }
    for k in ["sha256", "size", "app_id"] {
        out["mdm"][k] = new["mdm"][k].clone();
    }
    out
}

/// A container's setting with another version of its image (`linux.container_update@1`): only
/// the image fields under `mdm` move. The tag goes into them, never into `image`, which stays
/// what the container was made with, so the agent can find the container.
fn merge_image(current: &Value, new: &Value) -> Value {
    let mut out = current.clone();
    let text = |v: &Value| v["mdm"]["version"].as_str().unwrap_or_default().to_string();
    let back = !text(current).is_empty()
        && version::compare(&text(new), &text(current)) == std::cmp::Ordering::Less;
    if let Some(o) = out.as_object_mut() {
        if back {
            o.insert("allow_downgrade".into(), json!(true));
        } else if new["mdm"]["version"] != current["mdm"]["version"] {
            o.remove("allow_downgrade");
        }
    }
    if !out["mdm"].is_object() {
        out["mdm"] = json!({});
    }
    for k in [
        "sha256", "size", "app_id", "image_id", "tag", "platform", "digest", "version",
    ] {
        match new["mdm"].get(k) {
            Some(v) => out["mdm"][k] = v.clone(),
            None => {
                if let Some(o) = out["mdm"].as_object_mut() {
                    o.remove(k);
                }
            }
        }
    }
    out
}

/// Whether version `t` of a tracked image is newer than what a container runs that MyDM never
/// updated: the tag it was made with, where tags are versions. A followed tag's versions are
/// dates of digests, which say nothing about the container's own, so they count as newer and the
/// agent compares image IDs.
fn image_newer(t: &str, image: &str) -> bool {
    if mdm_feeds::oci::version_digest(t).is_some() {
        return true;
    }
    match mdm_core::image_ref::ImageRef::parse(image).and_then(|i| i.tag) {
        Some(tag) => version::compare(t, &tag).is_gt(),
        None => true,
    }
}

async fn plan_rollout(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    now: DateTime<Utc>,
    explicit: Option<&[(Uuid, &RolloutRequest)]>,
) -> ApiResult<Plan> {
    let sources: HashMap<Uuid, db::Source> = db::sources(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|s| (s.app_id, s))
        .collect();
    let versions = db::open_and_approved(&st.pool, st.tenant_id).await?;
    let needs =
        crate::app_dependencies::Index::new(sources.values().cloned().collect(), versions.clone());
    let rules: HashMap<(Uuid, Uuid), db::Rule> = db::rules(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|r| ((r.source_id, r.group_id), r))
        .collect();
    let names = groups::names(&st.pool, st.tenant_id).await?;
    let assigned = db::assigned_policies(&mut *conn, st.tenant_id).await?;
    // A policy has one version in all user groups that have it, so its automatic rollouts follow
    // the rule of one of them, the oldest (docs/design/user-groups.md).
    let user_groups = mdm_db::user_groups::ids(&mut *conn, st.tenant_id).await?;
    let mut leads: HashMap<Uuid, Uuid> = HashMap::new();
    for a in assigned
        .iter()
        .filter(|a| user_groups.contains(&a.group_id))
    {
        leads
            .entry(a.policy_id)
            .and_modify(|g| *g = (*g).min(a.group_id))
            .or_insert(a.group_id);
    }
    // Trial, A/B and gradual deployment (`app_rollout.*`): which groups a version may reach on
    // its own yet. Rollouts an admin starts and pins are not gated.
    let gate = crate::deployments::Gate::load(st, mdm_db::deployments::APP)
        .await
        .map_err(ApiError::Internal)?;
    let mut plan = Plan {
        without_components: BTreeSet::new(),
        states: vec![],
        changes: BTreeMap::new(),
        existing: HashMap::new(),
    };
    let mut payloads: HashMap<(Uuid, i64), PolicyVersion> = HashMap::new();
    for a in &assigned {
        if let std::collections::hash_map::Entry::Vacant(e) =
            payloads.entry((a.policy_id, a.version))
        {
            e.insert(payload_of(&a.envelope)?);
        }
        let payload = &payloads[&(a.policy_id, a.version)];
        plan.existing
            .entry((
                a.policy_id,
                serde_json::to_string(&payload.settings).unwrap_or_default(),
            ))
            .or_insert(a.version);
        for (idx, s) in payload.settings.iter().enumerate() {
            if !ROLLOUT_TYPES.contains(&s.setting_type.as_str()) {
                continue;
            }
            let Some(app_id) = s
                .value
                .pointer("/mdm/app_id")
                .and_then(Value::as_str)
                .and_then(|x| Uuid::parse_str(x).ok())
            else {
                continue;
            };
            let Some(src) = sources.get(&app_id) else {
                continue;
            };
            let mine: Vec<&db::Upstream> =
                versions.iter().filter(|v| v.source_id == src.id).collect();
            let approved: Vec<Approved> = mine
                .iter()
                .filter(|v| v.status == "approved" && v.setting.is_some())
                .filter_map(|v| {
                    Some(Approved {
                        version: v.version.clone(),
                        approved_at: v.approved_at?,
                    })
                })
                .collect();
            let current_sha = s.value.pointer("/mdm/sha256").and_then(Value::as_str);
            // The version the policy holds: same package hash (and the same version string, in
            // case two versions ship identical bytes).
            let same_hash =
                |v: &&&db::Upstream| v.sha256.as_deref() == current_sha && current_sha.is_some();
            let current = mine
                .iter()
                .filter(same_hash)
                .find(|v| v.setting.as_ref().map(|x| &x["version"]) == Some(&s.value["version"]))
                .or_else(|| mine.iter().find(same_hash));
            let rule = rules.get(&(src.id, a.group_id));
            let group_rule = GroupRule {
                extra_days: rule.map(|r| r.extra_days.max(0) as u32).unwrap_or(0),
                pinned_version: rule.and_then(|r| r.pinned_version.clone()),
            };
            let mode = rule
                .map(|r| r.rollout.clone())
                .unwrap_or_else(|| "automatic".into());
            let gated: Vec<Approved> = if group_rule.pinned_version.is_some() {
                approved.clone()
            } else {
                approved
                    .iter()
                    .filter(|x| {
                        gate.allows(
                            &crate::deployments::app_item(src.id, &x.version),
                            a.group_id,
                            Some(a.group_id),
                            now,
                        )
                    })
                    .cloned()
                    .collect()
            };
            let target = hold::group_target(&gated, &group_rule, now);
            let differs = |t: &str| current.map(|c| c.version != t).unwrap_or(true);
            // Never move down on its own, unless a pin says so.
            let not_down = |t: &str| {
                group_rule.pinned_version.is_some()
                    || match current {
                        Some(c) => version::compare(t, &c.version).is_gt(),
                        // A Helm app starts with the version that ran, which may be one MyDM
                        // never had.
                        None if s.setting_type == "linux.helm_release@1" => {
                            mdm_core::helm_release::compare(
                                t,
                                s.value["version"].as_str().unwrap_or_default(),
                            ) == Some(std::cmp::Ordering::Greater)
                        }
                        None if s.setting_type == "linux.container_update@1" => {
                            image_newer(t, s.value["image"].as_str().unwrap_or_default())
                        }
                        None => true,
                    }
            };
            let follows = leads.get(&a.policy_id).is_some_and(|g| *g != a.group_id);
            let auto_move = mode == "automatic" && src.halted_reason.is_none() && !follows;
            let update_available = target.as_deref().is_some_and(|t| differs(t) && not_down(t));
            plan.states.push((
                src.id,
                GroupState {
                    group_id: a.group_id,
                    group_name: names.get(&a.group_id).cloned().unwrap_or_default(),
                    policy_id: a.policy_id,
                    policy_version: a.version,
                    setting_id: s.id.clone(),
                    current_version: current.map(|c| c.version.clone()),
                    target_version: target.clone(),
                    rollout: mode.clone(),
                    extra_days: group_rule.extra_days as i32,
                    pinned_version: group_rule.pinned_version.clone(),
                    update_available,
                },
            ));
            // Components follow the group's deployment phases, like the app itself.
            let may = |s: &db::Source, v: &str| {
                explicit.is_some()
                    || gate.allows(
                        &crate::deployments::app_item(s.id, v),
                        a.group_id,
                        Some(a.group_id),
                        now,
                    )
            };
            let has = crate::app_dependencies::held(&s.value);
            let parts_for = |v: &db::Upstream| {
                needs.components(src, v, has.map(Vec::as_slice).unwrap_or(&[]), &may)
            };
            let lacks = has.is_none()
                && current
                    .and_then(|c| parts_for(c))
                    .is_some_and(|c| !c.list.is_empty());
            if lacks {
                plan.without_components.insert((src.id, a.group_id));
            }
            // What an admin asked for this app and group, when the rollout is an explicit one.
            let asked = explicit.and_then(|x| {
                x.iter()
                    .find(|(sid, r)| *sid == src.id && r.group_ids.contains(&a.group_id))
                    .map(|(_, r)| *r)
            });
            let only_parts = asked.is_some_and(|r| r.components_only);
            let chosen = match asked {
                Some(_) if only_parts => None,
                Some(req) => match &req.version {
                    Some(v) => {
                        if !approved.iter().any(|x| &x.version == v) {
                            return Err(ApiError::BadRequest(format!(
                                "{v} is not an approved version"
                            )));
                        }
                        Some(v.clone()).filter(|t| differs(t))
                    }
                    None => target.clone().filter(|t| differs(t)),
                },
                None if explicit.is_some() => None,
                None if auto_move && update_available => target.clone(),
                None => None,
            };
            // The same version with other components: asked for, or a newer approved version of
            // one the policy already has.
            let refresh = chosen.is_none()
                && if explicit.is_some() {
                    only_parts
                } else {
                    auto_move
                };
            if let (true, Some(c)) = (refresh, current) {
                let mut value = s.value.clone();
                // A version nobody recorded needs for says nothing about what is there, and only
                // an admin adds components to a setting that has none.
                if let Some(parts) = parts_for(c).filter(|_| only_parts || has.is_some()) {
                    crate::app_dependencies::put(&mut value, Some(parts));
                }
                // A Linux version's packages change only when an admin asked for it.
                if let Some(sets) = c
                    .setting
                    .as_ref()
                    .and_then(|s| s["mdm"].get("package_sets"))
                {
                    value["mdm"]["package_sets"] = sets.clone();
                }
                if value != s.value {
                    let ch = plan
                        .changes
                        .entry(a.group_id)
                        .or_default()
                        .entry(a.policy_id)
                        .or_insert_with(|| Change {
                            base_version: a.version,
                            settings: payload.settings.clone(),
                            edits: vec![],
                        });
                    ch.settings[idx].value = value;
                    ch.edits.push((idx, src.id, c.version.clone()));
                }
                continue;
            }
            let Some(t) = chosen else { continue };
            let Some(row) = mine
                .iter()
                .find(|v| v.version == t && v.status == "approved")
            else {
                continue;
            };
            let Some(new) = &row.setting else { continue };
            // On its own, a group never moves to a version whose new dependency it can't get yet.
            if explicit.is_none() && !needs.holds(src, row, current.copied(), &may).is_empty() {
                continue;
            }
            // An installer can't take a zip's or an MSIX package's place in a policy, nor the
            // other way round, nor a package that of another app.
            if !crate::archive_apps::fits(&s.setting_type, new)
                || !crate::msix_apps::fits(&s.setting_type, &s.value, new)
            {
                if explicit.is_some() {
                    return Err(ApiError::Conflict(format!(
                        "{t} of {} comes as {}, unlike the version in the policy: remove the app \
                         from the policy and add it again",
                        src.name,
                        if crate::archive_apps::is_archive(new) {
                            "a zip file or single program"
                        } else if crate::msix_apps::is_msix(new) {
                            "another MSIX package"
                        } else {
                            "an installer"
                        }
                    )));
                }
                continue;
            }
            let mut merged = merge_value(&s.value, new, current.and_then(|c| c.setting.as_ref()));
            mdm_core::msi::for_all_users(&mut merged);
            crate::app_dependencies::put(&mut merged, parts_for(row));
            // Commands an admin chose may name a program the new version doesn't have.
            if crate::archive_apps::is_archive(&merged) {
                if let Some(e) = crate::archive_apps::problem(st, &merged).await {
                    if explicit.is_some() {
                        return Err(ApiError::Conflict(format!("{} {t}: {e}", src.name)));
                    }
                    tracing::warn!(app = %src.name, version = %t, "not rolled out: {e}");
                    continue;
                }
            }
            let ch = plan
                .changes
                .entry(a.group_id)
                .or_default()
                .entry(a.policy_id)
                .or_insert_with(|| Change {
                    base_version: a.version,
                    settings: payload.settings.clone(),
                    edits: vec![],
                });
            ch.settings[idx].value = merged;
            ch.edits.push((idx, src.id, t));
        }
    }
    Ok(plan)
}

/// Every group that has a tracked app in an assigned policy, with the app's source.
pub(crate) async fn group_states(st: &AppState) -> ApiResult<Vec<(Uuid, GroupState)>> {
    let mut conn = st.pool.acquire().await?;
    Ok(plan_rollout(st, &mut conn, Utc::now(), None).await?.states)
}

/// Groups that have a tracked app without components it could have.
pub(crate) async fn groups_without_components(
    st: &AppState,
    id: Uuid,
) -> ApiResult<Vec<(Uuid, String)>> {
    let mut conn = st.pool.acquire().await?;
    let plan = plan_rollout(st, &mut conn, Utc::now(), None).await?;
    drop(conn);
    let names = groups::names(&st.pool, st.tenant_id).await?;
    let scope = crate::rbac::scope();
    Ok(plan
        .without_components
        .into_iter()
        .filter(|(s, g)| *s == id && scope.as_ref().is_none_or(|x| x.contains(g)))
        .map(|(_, g)| (g, names.get(&g).cloned().unwrap_or_default()))
        .collect())
}

/// What a rollout did: (group, source, version, policy, new policy version).
pub type Moved = (Uuid, Uuid, String, Uuid, i64);

/// Apply automatic rollouts (`explicit` = None) or what an admin asked for: one or more apps, each
/// with its groups. Apps of one policy share one new policy version.
pub async fn rollout(
    st: &AppState,
    now: DateTime<Utc>,
    explicit: Option<&[(Uuid, &RolloutRequest)]>,
    actor: &str,
) -> ApiResult<Vec<Moved>> {
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.app_updates.rollout'))")
        .execute(&mut *tx)
        .await?;
    let plan = plan_rollout(st, &mut tx, now, explicit).await?;
    let mut moved = Vec::new();
    // Groups on the same policy version with the same edits share one new policy version.
    let mut published: HashMap<(Uuid, i64, String), i64> = HashMap::new();
    for (group_id, per_policy) in &plan.changes {
        // Read now: signing one user group may have moved a policy in another.
        let mut items: Vec<(Uuid, i64, i32)> =
            mdm_db::policies::assignments(&mut tx, st.tenant_id, *group_id)
                .await?
                .into_iter()
                .map(|a| (a.policy_id, a.version, a.priority))
                .collect();
        for (policy_id, ch) in per_policy {
            let key = (
                *policy_id,
                ch.base_version,
                serde_json::to_string(&ch.settings).unwrap_or_default(),
            );
            let reuse = plan.existing.get(&(key.0, key.2.clone())).copied();
            let new_version = match published.get(&key).copied().or(reuse) {
                Some(v) => v,
                None => {
                    let p =
                        sign_policy_version(st, &mut tx, *policy_id, ch.settings.clone(), actor)
                            .await?;
                    published.insert(key, p.version);
                    p.version
                }
            };
            for it in items.iter_mut().filter(|i| i.0 == *policy_id) {
                it.1 = new_version;
            }
            for (_, source_id, version) in &ch.edits {
                db::record_rollout(
                    &mut tx,
                    st.tenant_id,
                    *source_id,
                    *group_id,
                    version,
                    *policy_id,
                    new_version,
                    actor,
                )
                .await?;
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    actor,
                    "app_update.rollout",
                    &format!("app_source:{source_id}"),
                    json!({"group_id": group_id, "version": version, "policy_id": policy_id,
                           "policy_version": new_version, "from_policy_version": ch.base_version}),
                )
                .await?;
                moved.push((
                    *group_id,
                    *source_id,
                    version.clone(),
                    *policy_id,
                    new_version,
                ));
            }
        }
        sign_group_assignments(st, &mut tx, *group_id, &items, actor).await?;
    }
    tx.commit().await?;
    Ok(moved)
}

/// A group that now gets another version of the app.
#[derive(Serialize)]
pub struct MovedGroup {
    group_id: Uuid,
    version: String,
    policy_id: Uuid,
    policy_version: i64,
}

#[derive(Serialize)]
pub struct MovedOut {
    moved: Vec<MovedGroup>,
}

fn moved_out(moved: Vec<Moved>) -> Vec<MovedGroup> {
    moved
        .into_iter()
        .map(
            |(group_id, _, version, policy_id, policy_version)| MovedGroup {
                group_id,
                version,
                policy_id,
                policy_version,
            },
        )
        .collect()
}

/// `POST /api/v1/app-updates/sources/{id}/rollout`: move groups to the target (or a given
/// approved) version now, whatever their rule says; also how to roll back after a halt.
pub async fn rollout_now(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<RolloutRequest>,
) -> ApiResult<Json<MovedOut>> {
    if req.group_ids.is_empty() || req.group_ids.len() > 500 {
        return Err(ApiError::BadRequest("group_ids: 1 to 500 groups".into()));
    }
    may_move_groups(&req.group_ids)?;
    let uniq: BTreeSet<_> = req.group_ids.iter().collect();
    if uniq.len() != req.group_ids.len() {
        return Err(ApiError::BadRequest("a group is listed twice".into()));
    }
    if db::source(&st.pool, st.tenant_id, id).await?.is_none() {
        return Err(ApiError::NotFound);
    }
    let moved = rollout(&st, Utc::now(), Some(&[(id, &req)]), &audit_actor()).await?;
    Ok(Json(MovedOut {
        moved: moved_out(moved),
    }))
}

// ---------- update all, update selected ----------

/// An app a group's policy holds in an older version than the newest approved one.
#[derive(Debug, Clone, Serialize)]
pub struct OutdatedApp {
    source_id: Uuid,
    app_id: Uuid,
    name: String,
    feed_name: String,
    group_id: Uuid,
    group_name: String,
    policy_id: Uuid,
    /// Absent: the policy holds a package that didn't come from this feed.
    #[serde(skip_serializing_if = "Option::is_none")]
    current_version: Option<String>,
    newest_version: String,
    /// `automatic`: the group moves by itself when its extra days and deployment phase are over.
    rollout: String,
    /// `pinned` (the group is held on a version) or `paused` (the app's rollout is halted).
    #[serde(skip_serializing_if = "Option::is_none")]
    held: Option<&'static str>,
    /// The version a group is pinned to, or why the rollout is paused.
    #[serde(skip_serializing_if = "Option::is_none")]
    held_detail: Option<String>,
}

async fn outdated_apps(st: &AppState) -> ApiResult<Vec<OutdatedApp>> {
    let mut conn = st.pool.acquire().await?;
    let plan = plan_rollout(st, &mut conn, Utc::now(), None).await?;
    drop(conn);
    let sources: HashMap<Uuid, db::Source> = db::sources(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|s| (s.id, s))
        .collect();
    let mut newest: HashMap<Uuid, String> = HashMap::new();
    for v in db::open_and_approved(&st.pool, st.tenant_id).await? {
        if v.status != "approved" || v.setting.is_none() {
            continue;
        }
        match newest.get(&v.source_id) {
            Some(n) if version::compare(&v.version, n).is_le() => {}
            _ => {
                newest.insert(v.source_id, v.version);
            }
        }
    }
    let scope = crate::rbac::scope();
    // One row per app and group, also where several of the group's policies hold the app.
    let mut rows: BTreeMap<(Uuid, Uuid), OutdatedApp> = BTreeMap::new();
    for (source_id, g) in plan.states {
        if scope.as_ref().is_some_and(|s| !s.contains(&g.group_id)) {
            continue;
        }
        let (Some(src), Some(new)) = (sources.get(&source_id), newest.get(&source_id)) else {
            continue;
        };
        if g.current_version
            .as_deref()
            .is_some_and(|c| version::compare(new, c).is_le())
        {
            continue;
        }
        let (held, held_detail) = match (&g.pinned_version, &src.halted_reason) {
            (Some(p), _) => (Some("pinned"), Some(p.clone())),
            (None, Some(why)) => (Some("paused"), Some(why.clone())),
            (None, None) => (None, None),
        };
        rows.entry((source_id, g.group_id)).or_insert(OutdatedApp {
            source_id,
            app_id: src.app_id,
            name: src.name.clone(),
            feed_name: src.feed_name.clone(),
            group_id: g.group_id,
            group_name: g.group_name,
            policy_id: g.policy_id,
            current_version: g.current_version,
            newest_version: new.clone(),
            rollout: g.rollout,
            held,
            held_detail,
        });
    }
    let mut rows: Vec<OutdatedApp> = rows.into_values().collect();
    rows.sort_by_cached_key(|r| (r.name.to_lowercase(), r.group_name.to_lowercase()));
    Ok(rows)
}

/// `GET /api/v1/app-updates/outdated`: every tracked app a device group's policies hold in an
/// older version than the newest approved one (docs/design/app-lifecycle-and-internal-app-store.md,
/// "Updates and forced installs"). With a device-group scope, the caller's groups only.
pub async fn outdated(State(st): State<AppState>) -> ApiResult<Json<Items<OutdatedApp>>> {
    Ok(Json(Items {
        items: outdated_apps(&st).await?,
    }))
}

#[derive(Debug, Deserialize)]
pub struct UpdateItem {
    source_id: Uuid,
    group_id: Uuid,
    /// The version the caller saw as the newest; when another one is the newest by now, the item
    /// is skipped instead of rolling out a version nobody looked at.
    #[serde(default)]
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateRequest {
    /// Everything that is behind, except what is pinned or paused.
    #[serde(default)]
    all: bool,
    /// With `all`: only these device groups.
    #[serde(default)]
    group_ids: Option<Vec<Uuid>>,
    /// Instead of `all`: these apps in these groups. A paused app named here moves too; a pin is
    /// never overridden.
    #[serde(default)]
    items: Vec<UpdateItem>,
}

#[derive(Debug, Serialize)]
pub struct UpdatedApp {
    source_id: Uuid,
    group_id: Uuid,
    version: String,
    policy_id: Uuid,
    policy_version: i64,
}

#[derive(Debug, Serialize)]
pub struct SkippedApp {
    source_id: Uuid,
    group_id: Uuid,
    /// `pinned`, `paused`, `up_to_date` or `changed` (another version is the newest by now).
    reason: &'static str,
}

#[derive(Debug, Serialize)]
pub struct UpdateOut {
    moved: Vec<UpdatedApp>,
    skipped: Vec<SkippedApp>,
}

/// Which of the rows a request moves, and why the others stay.
fn choose(rows: &[OutdatedApp], b: &UpdateRequest) -> (Vec<OutdatedApp>, Vec<SkippedApp>) {
    let mut go = vec![];
    let mut skipped = vec![];
    if b.all {
        for r in rows {
            if b.group_ids
                .as_ref()
                .is_some_and(|g| !g.contains(&r.group_id))
            {
                continue;
            }
            match r.held {
                Some(reason) => skipped.push(SkippedApp {
                    source_id: r.source_id,
                    group_id: r.group_id,
                    reason,
                }),
                None => go.push(r.clone()),
            }
        }
        return (go, skipped);
    }
    let mut seen = BTreeSet::new();
    for i in &b.items {
        if !seen.insert((i.source_id, i.group_id)) {
            continue;
        }
        let row = rows
            .iter()
            .find(|r| r.source_id == i.source_id && r.group_id == i.group_id);
        let reason = match row {
            None => "up_to_date",
            Some(r) if r.held == Some("pinned") => "pinned",
            Some(r) if i.version.as_ref().is_some_and(|v| *v != r.newest_version) => "changed",
            Some(r) => {
                go.push(r.clone());
                continue;
            }
        };
        skipped.push(SkippedApp {
            source_id: i.source_id,
            group_id: i.group_id,
            reason,
        });
    }
    (go, skipped)
}

/// `POST /api/v1/app-updates/update`: move device groups to the newest approved version of several
/// apps at once, all that are behind or the ones listed. Each policy gets one new signed version,
/// and the devices install within their update schedule, as with any rollout.
pub async fn update_many(
    State(st): State<AppState>,
    Json(b): Json<UpdateRequest>,
) -> ApiResult<Json<UpdateOut>> {
    if b.all != b.items.is_empty() || (!b.all && b.group_ids.is_some()) {
        return Err(ApiError::BadRequest(
            "give all (and optionally group_ids) or items".into(),
        ));
    }
    if b.items.len() > 2000 || b.group_ids.as_ref().is_some_and(|g| g.len() > 500) {
        return Err(ApiError::BadRequest(
            "at most 2000 items or 500 groups at once".into(),
        ));
    }
    let named: Vec<Uuid> = match &b.group_ids {
        Some(g) => g.clone(),
        None => b.items.iter().map(|i| i.group_id).collect(),
    };
    may_move_groups(&named)?;
    let (go, skipped) = choose(&outdated_apps(&st).await?, &b);
    let mut per: BTreeMap<(Uuid, String), Vec<Uuid>> = BTreeMap::new();
    for r in go {
        per.entry((r.source_id, r.newest_version))
            .or_default()
            .push(r.group_id);
    }
    let requests: Vec<(Uuid, RolloutRequest)> = per
        .into_iter()
        .map(|((id, version), group_ids)| {
            (
                id,
                RolloutRequest {
                    group_ids,
                    version: Some(version),
                    components_only: false,
                },
            )
        })
        .collect();
    let moved = if requests.is_empty() {
        vec![]
    } else {
        let asked: Vec<(Uuid, &RolloutRequest)> = requests.iter().map(|(id, r)| (*id, r)).collect();
        rollout(&st, Utc::now(), Some(&asked), &audit_actor()).await?
    };
    Ok(Json(UpdateOut {
        moved: moved
            .into_iter()
            .map(
                |(group_id, source_id, version, policy_id, policy_version)| UpdatedApp {
                    source_id,
                    group_id,
                    version,
                    policy_id,
                    policy_version,
                },
            )
            .collect(),
        skipped,
    }))
}

#[derive(Debug, Deserialize)]
pub struct UrgentRequest {
    /// Why it can't wait (required; shown on the version and in the audit log).
    pub reason: String,
    /// Groups to move now; default every group whose policies have the app, except groups
    /// pinned to a version (listed as skipped, so a pin is never overridden unasked).
    #[serde(default)]
    pub group_ids: Option<Vec<Uuid>>,
}

#[derive(Serialize)]
pub struct UrgentOut {
    version: String,
    status: &'static str,
    moved: Vec<MovedGroup>,
    /// Groups left alone because they are pinned to a version.
    skipped_pinned: Vec<Uuid>,
    template_apps_offered: usize,
}

/// `POST /api/v1/app-updates/sources/{id}/versions/{version}/urgent`: an urgent patch. Approves
/// the version at once (skipping what is left of its quarantine, as an early approval with a
/// reason) and moves the groups to it now, past their extra days and deployment phases. The
/// malware scan's verdict still stands: a detected version needs an Owner's approval first.
/// Template apps waiting for a first version are offered too.
pub async fn urgent(
    State(st): State<AppState>,
    Path((id, ver)): Path<(Uuid, String)>,
    Json(b): Json<UrgentRequest>,
) -> ApiResult<Json<UrgentOut>> {
    let reason = clean_reason(Some(b.reason))?
        .ok_or_else(|| ApiError::BadRequest("reason: say why this can't wait".into()))?;
    for perm in ["app.update.approve", "policy.publish"] {
        if !crate::rbac::grants(perm) {
            return Err(ApiError::Forbidden {
                code: "forbidden",
                message: "an urgent release approves and rolls out: needs app.update.approve and policy.publish",
            });
        }
    }
    if db::source(&st.pool, st.tenant_id, id).await?.is_none() {
        return Err(ApiError::NotFound);
    }
    let pinned: BTreeSet<Uuid> = db::rules(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|r| r.source_id == id && r.pinned_version.is_some())
        .map(|r| r.group_id)
        .collect();
    let (groups, skipped): (Vec<Uuid>, Vec<Uuid>) = match &b.group_ids {
        Some(g) => {
            if g.is_empty() || g.len() > 500 {
                return Err(ApiError::BadRequest("group_ids: 1 to 500 groups".into()));
            }
            (g.clone(), vec![])
        }
        None => groups::list(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .map(|g| g.id)
            .partition(|g| !pinned.contains(g)),
    };
    may_move_groups(&groups)?;
    let mut tx = st.pool.begin().await?;
    approve_in(&st, &mut tx, id, &ver, Some(&format!("urgent: {reason}"))).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &audit_actor(),
        "app_update.urgent",
        &format!("app_source:{id}"),
        json!({"version": ver, "reason": reason, "skipped_pinned": skipped}),
    )
    .await?;
    tx.commit().await?;
    let moved = if groups.is_empty() {
        vec![]
    } else {
        let req = RolloutRequest {
            group_ids: groups,
            version: Some(ver.clone()),
            components_only: false,
        };
        rollout(&st, Utc::now(), Some(&[(id, &req)]), &audit_actor()).await?
    };
    let offered = crate::app_templates::offer_approved(&st).await?;
    crate::apps::add_waiting(&st).await?;
    Ok(Json(UrgentOut {
        version: ver,
        status: "approved",
        moved: moved_out(moved),
        skipped_pinned: skipped,
        template_apps_offered: offered,
    }))
}

// ---------- pause, resume, roll back (owner, 30 Nov 2026) ----------

#[derive(Deserialize, Default)]
pub struct PauseRequest {
    #[serde(default)]
    reason: Option<String>,
}

fn unscoped_for(what: &'static str) -> ApiResult<()> {
    if crate::rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: what,
        });
    }
    Ok(())
}

#[derive(Serialize)]
pub struct PauseOut {
    paused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// `POST /api/v1/app-updates/sources/{id}/pause`: stop automatic rollout of this app to every
/// group (PLAN.md, "App and update management in the console", pause and roll back). Groups keep
/// what they have; manual rollouts still work. Undone by `…/resume`.
pub async fn pause(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<PauseRequest>>,
) -> ApiResult<Json<PauseOut>> {
    unscoped_for("pausing affects every group: not for a caller scoped to some groups")?;
    let reason = clean_reason(body.and_then(|b| b.0.reason))?;
    let src = db::source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if src.halted_reason.is_some() {
        return Err(ApiError::Conflict(format!(
            "already paused: {}",
            src.halted_reason.unwrap_or_default()
        )));
    }
    let actor = audit_actor();
    let why = format!(
        "paused by {actor}{}",
        reason
            .as_ref()
            .map(|r| format!(": {r}"))
            .unwrap_or_default()
    );
    let mut tx = st.pool.begin().await?;
    db::halt(&mut tx, st.tenant_id, id, &why).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app_update.pause",
        &format!("app_source:{id}"),
        json!({"reason": reason}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(PauseOut {
        paused: true,
        reason: Some(why),
    }))
}

/// `POST /api/v1/app-updates/sources/{id}/resume`: automatic rollout again.
pub async fn resume(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<PauseOut>> {
    unscoped_for("resuming affects every group: not for a caller scoped to some groups")?;
    let actor = audit_actor();
    let mut tx = st.pool.begin().await?;
    if !db::update_source(
        &mut tx,
        st.tenant_id,
        id,
        None,
        None,
        None,
        None,
        None,
        true,
    )
    .await?
    {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app_update.resume",
        &format!("app_source:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(PauseOut {
        paused: false,
        reason: None,
    }))
}

#[derive(Deserialize, Default)]
pub struct RollbackRequest {
    #[serde(default)]
    reason: Option<String>,
    /// Also pause automatic rollout (default true), so nothing moves on until an admin resumes.
    #[serde(default)]
    pause: Option<bool>,
}

#[derive(Serialize)]
pub struct RolledBack {
    version: String,
    /// The version the groups went back to; null when there is no older approved one.
    to: Option<String>,
    paused: bool,
    moved: Vec<MovedGroup>,
    /// Groups still on the version.
    stayed: Vec<Uuid>,
}

/// `POST /api/v1/app-updates/sources/{id}/versions/{version}/rollback`: take an approved version
/// back. Every group on it moves to the newest approved version older than it (a new signed
/// policy version, as any rollout), the version is marked rejected so no group gets it again, and
/// automatic rollout pauses unless `pause` is false. Groups with no older approved version stay
/// and are listed. Devices install the older package: an installer that refuses to downgrade
/// reports failed, and `desktop.app_upgrade@1` never downgrades.
pub async fn rollback(
    State(st): State<AppState>,
    Path((id, ver)): Path<(Uuid, String)>,
    body: Option<Json<RollbackRequest>>,
) -> ApiResult<Json<RolledBack>> {
    unscoped_for("rolling back affects every group: not for a caller scoped to some groups")?;
    let b = body.map(|b| b.0).unwrap_or_default();
    let reason = clean_reason(b.reason)?;
    let src = db::source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let versions = db::upstream_versions(&st.pool, st.tenant_id, id).await?;
    let this = versions
        .iter()
        .find(|v| v.version == ver)
        .ok_or(ApiError::NotFound)?;
    if this.status != "approved" {
        return Err(ApiError::Conflict(format!(
            "{ver} is {}: only an approved version can be rolled back",
            this.status
        )));
    }
    let previous = versions
        .iter()
        .filter(|v| v.status == "approved" && v.setting.is_some() && v.version != ver)
        .filter(|v| version::compare(&v.version, &ver).is_lt())
        .max_by(|a, b| version::compare(&a.version, &b.version))
        .map(|v| v.version.clone());
    // Groups on this version now.
    let mut conn = st.pool.acquire().await?;
    let plan = plan_rollout(&st, &mut conn, Utc::now(), None).await?;
    drop(conn);
    let on_it: Vec<Uuid> = plan
        .states
        .iter()
        .filter(|(s, g)| *s == id && g.current_version.as_deref() == Some(ver.as_str()))
        .map(|(_, g)| g.group_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let actor = audit_actor();
    let mut moved = Vec::new();
    if let (Some(prev), false) = (&previous, on_it.is_empty()) {
        may_move_groups(&on_it)?;
        let req = RolloutRequest {
            group_ids: on_it.clone(),
            version: Some(prev.clone()),
            components_only: false,
        };
        moved = rollout(&st, Utc::now(), Some(&[(id, &req)]), &actor).await?;
    }
    let moved_groups: BTreeSet<Uuid> = moved.iter().map(|m| m.0).collect();
    let stayed: Vec<Uuid> = on_it
        .iter()
        .filter(|g| !moved_groups.contains(g))
        .copied()
        .collect();
    let why = format!(
        "rolled back by {actor}{}",
        reason
            .as_ref()
            .map(|r| format!(": {r}"))
            .unwrap_or_default()
    );
    let mut tx = st.pool.begin().await?;
    db::set_status(
        &mut tx,
        st.tenant_id,
        id,
        &ver,
        "rejected",
        Some(&why),
        None,
        None,
        None,
    )
    .await?;
    let pause = b.pause.unwrap_or(true);
    if pause && src.halted_reason.is_none() {
        db::halt(&mut tx, st.tenant_id, id, &format!("{ver} {why}")).await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app_update.rollback",
        &format!("app_source:{id}"),
        json!({"version": ver, "to": previous, "reason": reason, "paused": pause,
               "moved": moved.iter().map(|m| m.0).collect::<Vec<_>>(), "stayed": stayed}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(RolledBack {
        version: ver,
        to: previous,
        paused: pause,
        moved: moved_out(moved),
        stayed,
    }))
}

/// Background loop in `mdm-api`: one engine pass every `tick`.
pub fn spawn_engine(st: AppState, tick: std::time::Duration) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tick);
        loop {
            interval.tick().await;
            match run_engine(&st, Utc::now()).await {
                Ok(s) if s != EngineSummary::default() => tracing::info!(?s, "app updates"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = ?e, "app update engine failed"),
            }
            // Driver updates: groups get drivers staging has fetched since the last round.
            match crate::drivers::sync_all(&st, "system").await {
                Ok(0) => {}
                Ok(n) => tracing::info!(groups = n, "driver policies updated"),
                Err(e) => tracing::warn!(error = ?e, "driver policies not updated"),
            }
        }
    });
}

fn check_history_min(n: Option<i32>) -> ApiResult<()> {
    if n.is_some_and(|n| !(1..=50).contains(&n)) {
        return Err(ApiError::BadRequest(
            "history_min_approvals is 1 to 50".into(),
        ));
    }
    Ok(())
}

/// `GET /api/v1/app-updates/sources/{id}/versions/{version}/scans`: every malware scan of a
/// version, newest first (PLAN.md "Malware scan of staged packages before approval").
pub async fn version_scans(
    State(st): State<AppState>,
    Path((id, ver)): Path<(Uuid, String)>,
) -> ApiResult<Json<Vec<mdm_db::scans::Scan>>> {
    db::source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(
        mdm_db::scans::of_version(&st.pool, st.tenant_id, id, &ver).await?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_all_leaves_pinned_and_paused_apps_alone() {
        let id = Uuid::from_u128;
        let row = |app: u128, group: u128, held| OutdatedApp {
            source_id: id(app),
            app_id: id(app),
            name: "App".into(),
            feed_name: "feed".into(),
            group_id: id(group),
            group_name: "Group".into(),
            policy_id: id(9),
            current_version: Some("1.0".into()),
            newest_version: "1.1".into(),
            rollout: "manual".into(),
            held,
            held_detail: None,
        };
        let rows = [
            row(1, 1, None),
            row(1, 2, None),
            row(2, 1, Some("pinned")),
            row(3, 1, Some("paused")),
        ];
        let pick = |v: Value| {
            let (go, skipped) = choose(&rows, &serde_json::from_value(v).unwrap());
            let go: Vec<_> = go.iter().map(|r| (r.source_id, r.group_id)).collect();
            (go, skipped.iter().map(|s| s.reason).collect::<Vec<_>>())
        };
        assert_eq!(
            pick(json!({"all": true})),
            (
                vec![(id(1), id(1)), (id(1), id(2))],
                vec!["pinned", "paused"]
            )
        );
        assert_eq!(
            pick(json!({"all": true, "group_ids": [id(2)]})),
            (vec![(id(1), id(2))], vec![])
        );
        let item = |app: u128, group: u128, v: &str| json!({"source_id": id(app), "group_id": id(group), "version": v});
        // A paused app moves when it is named, a pinned one never; nothing moves to a version the
        // caller didn't see, and a row named twice counts once.
        assert_eq!(
            pick(
                json!({"items": [item(3, 1, "1.1"), item(3, 1, "1.1"), item(2, 1, "1.1"),
                                  item(1, 1, "1.0.5"), item(7, 1, "1.1")]})
            ),
            (
                vec![(id(3), id(1))],
                vec!["pinned", "changed", "up_to_date"]
            )
        );
    }

    #[test]
    fn merge_keeps_admin_changes_and_follows_package() {
        let prev = json!({"format": "exe", "version": "1.0", "install_args": ["/S"], "display_name": "App",
                          "mdm": {"sha256": "a", "size": 1, "app_id": "x"}});
        let new = json!({"format": "exe", "version": "1.1", "install_args": ["/S"], "display_name": "App 1.1",
                         "mdm": {"sha256": "b", "size": 2, "app_id": "x"}});
        // Admin changed the switches but not the name.
        let current = json!({"name": "My App", "action": "install", "format": "exe", "version": "1.0",
                             "install_args": ["/S", "/D=C:/Apps"], "display_name": "App", "uninstall_on_removal": true,
                             "mdm": {"sha256": "a", "size": 1, "app_id": "x"}});
        let m = merge_value(&current, &new, Some(&prev));
        assert_eq!(m["version"], "1.1");
        assert_eq!(m["install_args"], json!(["/S", "/D=C:/Apps"]));
        assert_eq!(m["display_name"], "App 1.1");
        assert_eq!(m["name"], "My App");
        assert_eq!(m["uninstall_on_removal"], true);
        assert_eq!(m["mdm"]["sha256"], "b");
        // MSI to EXE drops the product code.
        let current = json!({"format": "msi", "product_code": "{X}", "mdm": {"sha256": "a"}});
        let m = merge_value(&current, &new, None);
        assert!(m.get("product_code").is_none());
        assert_eq!(m["format"], "exe");
    }
}
