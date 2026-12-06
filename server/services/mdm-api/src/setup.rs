// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Setup at the first start of a new installation (owner, 4 Dec 2026), run by `mdm-api` after
//! its migrations, each step once per tenant (`mdm_db::setup`):
//!
//! - **Default feeds** (`MDM_DEFAULT_FEEDS`, default `all`): every public feed preset
//!   (`schema/feeds/presets.json`) is added as a feed, as **Start from a preset** would add it.
//!   Feeds that need credentials (private vendor repositories) are never presets, so admins add
//!   those by hand. `none` adds nothing. Only on a new installation without feeds.
//! - **Demo data** (`MDM_DEMO=1`): a local console account `demo` with the password `demo`
//!   (Owner), two-step sign-in made optional, fictional device users, and one empty device group
//!   per platform, ready for that platform's devices; sample apps for the App Store (Notepad++
//!   and WinMerge on Windows, their Linux equivalents Geany and Meld, tracked from the winget,
//!   Ubuntu 24.04 universe and EPEL 9 feeds through the application template `development-oss`,
//!   no quarantine, offered once staging has fetched a first version); one kiosk group per
//!   platform with its kiosk policy (from the kiosk templates); the Windows clean-up templates
//!   (preinstalled apps, OneDrive/Office/Copilot, telemetry) on the Windows group; and service
//!   hardening (`windows-services-workstation`) on both Windows groups. The
//!   policies are published and assigned as soon as signing keys exist (a new installation has
//!   none until the admin sets them up). Network boot: the first boot image of each OS family an
//!   admin uploads gets an install profile for the matching group (Ubuntu, Rocky or Debian for
//!   Linux devices, Windows for Windows devices), since MyDM ships no installation media. Only on a
//!   new installation: an existing
//!   site never gets a `demo` account from a stray variable. For trying MyDM out, never for
//!   production; every start with `MDM_DEMO` set logs a warning while the account is enabled.
//!
//! Everything a step makes is audited with the actor `system:setup`.
use crate::rbac::{Principal, Role, PRINCIPAL};
use crate::AppState;
use mdm_core::policy::Setting;
use mdm_db::{audit, end_users, groups, policies, settings, setup, users};
use serde_json::{json, Value};
use std::collections::HashMap;

const ACTOR: &str = "system:setup";

/// Which default feeds a new installation gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultFeeds {
    All,
    None,
}

impl DefaultFeeds {
    /// `MDM_DEFAULT_FEEDS`: `all` (also unset or empty) or `none`.
    pub fn parse(v: Option<&str>) -> Result<Self, String> {
        match v.map(str::trim).unwrap_or("") {
            "" | "all" => Ok(Self::All),
            "none" => Ok(Self::None),
            o => Err(format!(
                "MDM_DEFAULT_FEEDS must be `all` or `none`, not `{o}`"
            )),
        }
    }
}

/// Whether `MDM_DEMO` asks for demo data (`1`, `true`, `yes`, `on`).
pub fn demo_requested(v: Option<&str>) -> Result<bool, String> {
    match v.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("0") | Some("false") | Some("no") | Some("off") => Ok(false),
        Some("1") | Some("true") | Some("yes") | Some("on") => Ok(true),
        Some(o) => Err(format!("MDM_DEMO must be 1 or 0, not `{o}`")),
    }
}

/// The demo account's name and password.
pub const DEMO_USER: &str = "demo";
const DEMO_PASSWORD: &str = "demo";

/// One empty group per platform (name, what goes in it).
pub const DEMO_GROUPS: &[(&str, &str)] = &[
    ("Windows devices", "windows"),
    ("Linux devices", "linux"),
    ("Android devices", "android"),
];

/// One kiosk group per platform (name, platform, the kiosk policy template it gets).
pub const DEMO_KIOSKS: &[(&str, &str, &str)] = &[
    ("Windows kiosks", "windows", "windows-kiosk-autologon"),
    ("Linux kiosks", "linux", "linux-kiosk-autologon"),
    ("Android kiosks", "android", "android-kiosk-hardened"),
];

/// Policies the Windows groups get from the existing templates: the Windows clean-up
/// ("debloat") set, and service hardening (unneeded services off, the agent locked against
/// local administrators with its watchdog) on both Windows groups. Removed apps don't come back
/// when a policy is dropped; services and the agent's permissions do.
pub const DEMO_POLICIES: &[(&str, &str)] = &[
    ("Windows devices", "windows-remove-preinstalled-apps"),
    ("Windows devices", "windows-remove-onedrive-office-copilot"),
    ("Windows devices", "windows-disable-telemetry"),
    ("Windows devices", "windows-services-workstation"),
    ("Windows kiosks", "windows-services-workstation"),
];

/// The demo's theme (owner, 5 Dec 2026): one policy with `desktop.branding@1` (wallpaper, lock
/// screen, screensaver, About details) and `android.branding@1` (home and lock screen), drawn by
/// `branding::demo_theme_png`, on these groups. Each device keeps only its platform's setting.
pub const DEMO_THEME: &str = "MyDM theme";
pub const DEMO_THEME_GROUPS: &[&str] = &["Windows devices", "Linux devices", "Android devices"];

/// Network boot install profiles: (OS family of the boot image, group the installed machines
/// join). Made for the first image of each family once an admin uploads one.
pub const DEMO_BOOT: &[(&str, &str)] = &[
    ("ubuntu", "Linux devices"),
    ("rocky", "Linux devices"),
    ("debian", "Linux devices"),
    ("windows", "Windows devices"),
];

/// Sample App Store apps: the application template and its app keys (each Windows app with its
/// Linux equivalent), and the feed presets to track them from.
pub const DEMO_APP_TEMPLATE: &str = "development-oss";
pub const DEMO_APPS: &[&str] = &["notepadpp", "winmerge"];
const DEMO_FEEDS: &[(&str, &str)] = &[
    ("winget", "winget"),
    ("apt", "ubuntu-24.04-universe"),
    ("dnf", "epel-9"),
];

/// Fictional device users (username, name, department). Addresses use example.org (RFC 2606).
const DEMO_PEOPLE: &[(&str, &str, &str)] = &[
    ("alice.tan", "Alice Tan", "Finance"),
    ("ben.lim", "Ben Lim", "Engineering"),
    ("chloe.ng", "Chloe Ng", "Sales"),
    ("david.kumar", "David Kumar", "IT"),
    ("emma.schmidt", "Emma Schmidt", "Human Resources"),
    ("farah.aziz", "Farah Aziz", "Engineering"),
    ("george.wong", "George Wong", "Operations"),
    ("hana.sato", "Hana Sato", "Marketing"),
];

/// What the first start did, for the log.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub feeds_added: Option<usize>,
    pub demo: bool,
}

/// Runs the setup steps due for this tenant. Errors stop the start, like a failed migration.
pub async fn first_start(st: &AppState, feeds: DefaultFeeds, demo: bool) -> anyhow::Result<Report> {
    let mut report = Report::default();
    let mut tx = st.pool.begin().await?;
    // One process at a time (several mdm-api processes may start together).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('setup_steps', 0))")
        .execute(&mut *tx)
        .await?;
    let fresh = setup::is_fresh(&mut tx, st.tenant_id).await?;

    if setup::outcome(&mut tx, st.tenant_id, "default_feeds")
        .await?
        .is_none()
    {
        let outcome = if !fresh || setup::has_feeds(&mut tx, st.tenant_id).await? {
            "skipped: existing installation".to_string()
        } else if feeds == DefaultFeeds::None {
            "skipped: MDM_DEFAULT_FEEDS=none".to_string()
        } else {
            let n = add_default_feeds(&mut tx, st).await?;
            report.feeds_added = Some(n);
            format!("added {n} feeds")
        };
        setup::claim(&mut tx, st.tenant_id, "default_feeds", &outcome).await?;
    }

    if demo {
        match setup::outcome(&mut tx, st.tenant_id, "demo").await? {
            Some(_) => {}
            None if !fresh => {
                tracing::warn!(
                    "MDM_DEMO is set but this is not a new installation: no demo data added"
                );
            }
            None => {
                add_demo(&mut tx, st).await?;
                setup::claim(&mut tx, st.tenant_id, "demo", "added").await?;
                setup::claim(&mut tx, st.tenant_id, "demo_apps", PENDING).await?;
                setup::claim(&mut tx, st.tenant_id, "demo_policies", PENDING).await?;
                setup::claim(&mut tx, st.tenant_id, "demo_boot", PENDING).await?;
                report.demo = true;
            }
        }
        if users::by_username(&st.pool, st.tenant_id, DEMO_USER)
            .await?
            .is_some_and(|u| u.disabled_at.is_none())
            || report.demo
        {
            tracing::warn!(
                "demo mode: the console account `demo` (password `demo`) is an Owner; never expose this server, and delete the account before real use"
            );
        }
    }
    tx.commit().await?;
    run_pending(st).await?;
    Ok(report)
}

/// Outcome of a step that is waiting to run (the demo's apps and kiosk policies).
const PENDING: &str = "pending";

/// The calls the setup makes through the admin API's own handlers run as this Owner.
fn principal() -> Principal {
    Principal {
        actor: ACTOR.into(),
        role: Role::Owner,
        device_groups: None,
        subject: None,
        session_id: None,
    }
}

/// Runs the steps that wait for something: the demo's sample apps (once, right after the demo
/// data) and its kiosk policies (once signing keys exist). Returns whether one still waits.
pub async fn run_pending(st: &AppState) -> anyhow::Result<bool> {
    let mut conn = st.pool.acquire().await?;
    if setup::take(&mut conn, st.tenant_id, "demo_apps", PENDING, "running").await? {
        let outcome = match PRINCIPAL.scope(principal(), demo_apps(st)).await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "demo apps not added");
                format!("failed: {e}")
            }
        };
        setup::set_outcome(&mut conn, st.tenant_id, "demo_apps", &outcome).await?;
    }
    let mut waiting = false;
    if setup::outcome(&mut conn, st.tenant_id, "demo_boot")
        .await?
        .as_deref()
        == Some(PENDING)
    {
        match PRINCIPAL.scope(principal(), demo_boot(st)).await {
            Ok(true) => {
                setup::set_outcome(&mut conn, st.tenant_id, "demo_boot", "added").await?;
            }
            Ok(false) => waiting = true,
            Err(e) => {
                tracing::warn!(error = %e, "demo boot profiles");
                waiting = true;
            }
        }
    }
    if setup::outcome(&mut conn, st.tenant_id, "demo_policies")
        .await?
        .as_deref()
        == Some(PENDING)
    {
        match demo_policies(st).await {
            Ok(n) => tracing::info!(policies = n, "demo policies published and assigned"),
            Err(e) => {
                tracing::debug!(error = %e, "demo policies wait for signing keys");
                waiting = true;
            }
        }
    }
    Ok(waiting)
}

/// An install profile for the first boot image of each OS family in `DEMO_BOOT` that has none
/// yet (through the boot profile endpoint, default settings). `true` once there is one for
/// Linux and one for Windows, i.e. nothing is left to wait for.
async fn demo_boot(st: &AppState) -> anyhow::Result<bool> {
    let images = mdm_db::boot::images(&st.pool, st.tenant_id).await?;
    let groups = groups::list(&st.pool, st.tenant_id).await?;
    for (family, group) in DEMO_BOOT {
        let profiles = mdm_db::boot::profiles(&st.pool, st.tenant_id).await?;
        let have: Vec<_> = images
            .iter()
            .filter(|i| i.os_family == *family && i.retired_at.is_none())
            .collect();
        // Oldest first: the first image an admin uploaded for this family.
        let Some(image) = have.last() else { continue };
        if profiles
            .iter()
            .any(|p| have.iter().any(|i| i.id == p.image_id))
        {
            continue;
        }
        let gid = groups.iter().find(|g| g.name == *group).map(|g| g.id);
        let body = serde_json::from_value(json!({
            "name": format!("Install {} ({group})", image.name),
            "image_id": image.id,
            "device_group_id": gid,
            "settings": {},
        }))?;
        match crate::boot::create_profile(axum::extract::State(st.clone()), axum::Json(body)).await
        {
            Ok(_) => tracing::info!(image = %image.name, "demo boot profile added"),
            Err(e) => tracing::warn!(image = %image.name, error = ?e, "demo boot profile"),
        }
    }
    let profiles = mdm_db::boot::profiles(&st.pool, st.tenant_id).await?;
    let covered = |fams: &[&str]| {
        profiles.iter().any(|p| {
            images
                .iter()
                .any(|i| i.id == p.image_id && fams.contains(&i.os_family.as_str()))
        })
    };
    Ok(covered(&["ubuntu", "rocky", "fedora", "debian"]) && covered(&["windows"]))
}

/// Retries the waiting steps every minute until none waits (started by `mdm-api` at start).
pub fn spawn_pending(st: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            match run_pending(&st).await {
                Ok(false) => break,
                Ok(true) => {}
                Err(e) => tracing::warn!(error = %e, "setup steps"),
            }
        }
    });
}

/// Applies the sample apps to the Windows and Linux groups through the application template
/// endpoint (tracked with automatic approval and no quarantine).
async fn demo_apps(st: &AppState) -> anyhow::Result<String> {
    let feeds = mdm_db::app_updates::feeds(&st.pool, st.tenant_id).await?;
    let presets = mdm_feeds::presets::all();
    let mut choice = serde_json::Map::new();
    for (kind, preset) in DEMO_FEEDS {
        let name = presets
            .iter()
            .find(|p| p.id == *preset)
            .map(|p| p.name.as_str());
        if let Some(f) = feeds
            .iter()
            .find(|f| Some(f.name.as_str()) == name && f.enabled)
        {
            choice.insert(kind.to_string(), json!([f.id]));
        }
    }
    let groups = groups::list(&st.pool, st.tenant_id).await?;
    let mut out = vec![];
    for (group, platform) in [("Windows devices", "windows"), ("Linux devices", "linux")] {
        let Some(g) = groups.iter().find(|g| g.name == group) else {
            continue;
        };
        let wanted: &[&str] = if platform == "windows" {
            &["winget"]
        } else {
            &["apt", "dnf"]
        };
        if !wanted.iter().any(|k| choice.contains_key(*k)) {
            out.push(format!("{group}: no feed"));
            continue;
        }
        let body = serde_json::from_value(json!({
            "group_id": g.id, "apps": DEMO_APPS, "platforms": [platform], "feeds": choice,
            "quarantine_days": 0, "min_watch_hours": 0,
        }))?;
        match crate::app_templates::apply(
            axum::extract::State(st.clone()),
            axum::extract::Path(DEMO_APP_TEMPLATE.to_string()),
            axum::Json(body),
        )
        .await
        {
            Ok(axum::Json(r)) => out.push(format!("{group}: {}", r["outcomes"])),
            Err(e) => out.push(format!("{group}: {e:?}")),
        }
    }
    Ok(format!("done: {}", out.join("; ")))
}

/// A policy and the settings of the version to sign.
type PolicyToSign = (uuid::Uuid, Vec<Setting>);

/// Publishes the demo's policies from their templates (each kiosk group's kiosk policy, the
/// Windows clean-up set) and assigns them. The policies are made first (reused by name on a
/// retry, since signing reads them outside the transaction); signing and assigning then go in
/// one transaction, so a missing signing key leaves the step pending with nothing published.
async fn demo_policies(st: &AppState) -> anyhow::Result<usize> {
    let groups = groups::list(&st.pool, st.tenant_id).await?;
    let wanted = DEMO_KIOSKS
        .iter()
        .map(|(g, _, t)| (*g, *t))
        .chain(DEMO_POLICIES.iter().copied());
    // group id -> [(policy id, settings)], in order.
    let mut todo: Vec<(uuid::Uuid, Vec<PolicyToSign>)> = vec![];
    for (group, template) in wanted {
        let Some(g) = groups.iter().find(|g| g.name == group) else {
            continue;
        };
        let text = crate::policy::POLICY_TEMPLATES
            .iter()
            .find(|(id, _)| *id == template)
            .map(|(_, t)| *t)
            .ok_or_else(|| anyhow::anyhow!("no policy template {template}"))?;
        let t: Value = serde_json::from_str(text)?;
        let settings: Vec<Setting> = serde_json::from_value(t["settings"].clone())?;
        let name = t["name"].as_str().unwrap_or(template).to_string();
        let pid = demo_policy(st, &name, t["description"].as_str(), template).await?;
        match todo.iter_mut().find(|(gid, _)| *gid == g.id) {
            Some((_, list)) => list.push((pid, settings)),
            None => todo.push((g.id, vec![(pid, settings)])),
        }
    }
    // The theme, on each device group (only where a content store holds its pictures).
    if let Some(theme) = demo_theme(st).await? {
        let pid = demo_policy(
            st,
            DEMO_THEME,
            Some("The demo's wallpaper, lock screen and screensaver (drawn by MyDM)."),
            "demo-theme",
        )
        .await?;
        for group in DEMO_THEME_GROUPS {
            let Some(g) = groups.iter().find(|g| g.name == *group) else {
                continue;
            };
            match todo.iter_mut().find(|(gid, _)| *gid == g.id) {
                Some((_, list)) => list.push((pid, theme.clone())),
                None => todo.push((g.id, vec![(pid, theme.clone())])),
            }
        }
    }
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('setup_steps', 0))")
        .execute(&mut *tx)
        .await?;
    if setup::outcome(&mut tx, st.tenant_id, "demo_policies")
        .await?
        .as_deref()
        != Some(PENDING)
    {
        return Ok(0);
    }
    let mut n = 0;
    // A template on several groups is one policy, signed once and assigned to each.
    let mut signed: HashMap<uuid::Uuid, i64> = HashMap::new();
    for (gid, list) in todo {
        // The group's assignments are signed as one list that replaces what the group had, so
        // what it already has (e.g. the sample apps' policy) is kept.
        let mut items: Vec<(uuid::Uuid, i64, i32)> =
            policies::assignments(&mut tx, st.tenant_id, gid)
                .await?
                .iter()
                .map(|a| (a.policy_id, a.version, a.priority))
                .collect();
        for (pid, settings) in list {
            let version = match signed.get(&pid) {
                Some(v) => *v,
                None => {
                    let v = crate::policy::sign_policy_version(st, &mut tx, pid, settings, ACTOR)
                        .await
                        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                    signed.insert(pid, v.version);
                    n += 1;
                    v.version
                }
            };
            items.retain(|i| i.0 != pid);
            items.push((pid, version, 10));
        }
        crate::policy::sign_group_assignments(st, &mut tx, gid, &items, ACTOR)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    }
    setup::set_outcome(
        &mut tx,
        st.tenant_id,
        "demo_policies",
        &format!("added {n} policies"),
    )
    .await?;
    tx.commit().await?;
    Ok(n)
}

/// The demo policy named `name`, made (and audited) when it doesn't exist yet.
async fn demo_policy(
    st: &AppState,
    name: &str,
    description: Option<&str>,
    template: &str,
) -> anyhow::Result<uuid::Uuid> {
    if let Some(p) = policies::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|p| p.name == name)
    {
        return Ok(p.id);
    }
    let mut tx = st.pool.begin().await?;
    let p = policies::create(&mut tx, st.tenant_id, name, description, ACTOR).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        ACTOR,
        "policy.create",
        &format!("policy:{}", p.id),
        json!({"name": name, "template": template, "demo": true}),
    )
    .await?;
    tx.commit().await?;
    Ok(p.id)
}

/// The theme's pictures in the content store (registered to the tenant, audited) and its two
/// settings; `None` without a content store (`MDM_CONTENT_DIR`), so the other policies still go.
async fn demo_theme(st: &AppState) -> anyhow::Result<Option<Vec<Setting>>> {
    if st.content.is_none() {
        tracing::warn!("demo theme left out: no content store (MDM_CONTENT_DIR)");
        return Ok(None);
    }
    let mut images = vec![];
    for (w, h, name) in [
        (1920, 1080, "mydm-theme-1920x1080.png"),
        (1080, 1920, "mydm-theme-1080x1920.png"),
    ] {
        let png = crate::branding::demo_theme_png(w, h)?;
        let stored = crate::apps::store(st)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?
            .put_bytes(&png, crate::branding::MAX_IMAGE as u64)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let mut tx = st.pool.begin().await?;
        mdm_db::apps::register_blob(
            &mut tx,
            st.tenant_id,
            &stored.sha256,
            stored.size as i64,
            "image/png",
            Some(name),
            ACTOR,
        )
        .await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            ACTOR,
            "content.upload",
            &format!("content:{}", stored.sha256),
            json!({"size": stored.size, "media_type": "image/png", "filename": name, "kind": "image", "demo": true}),
        )
        .await?;
        tx.commit().await?;
        images.push(json!({"sha256": stored.sha256, "size": stored.size, "name": name}));
    }
    let (wide, tall) = (images[0].clone(), images[1].clone());
    Ok(Some(serde_json::from_value(json!([
        {"type": "desktop.branding@1", "value": {
            "wallpaper": {"image": wide, "style": "fill"},
            "lock_screen": {"image": wide},
            "screensaver": {"image": wide, "idle_minutes": 10, "require_password": true},
            "about": {"organization": "MyDM demo", "support_url": "https://github.com/yplo/mydm"}
        }},
        {"type": "android.branding@1", "value": {"home_screen": tall, "lock_screen": tall}}
    ]))?))
}

/// The presets as feeds, in the file's order; a name already taken is left alone.
async fn add_default_feeds(tx: &mut sqlx::PgConnection, st: &AppState) -> anyhow::Result<usize> {
    let mut n = 0;
    for p in mdm_feeds::presets::all() {
        let kind = mdm_feeds::FeedKind::parse(&p.kind);
        // A preset is checked like an admin's feed; one that no longer passes is skipped.
        if let Err(e) = crate::app_updates::check_feed_options(kind, &p.options) {
            tracing::warn!(preset = %p.id, error = ?e, "default feed skipped");
            continue;
        }
        let feed = mdm_db::app_updates::create_feed(
            &mut *tx,
            st.tenant_id,
            &mdm_db::app_updates::NewFeed {
                name: &p.name,
                kind: &p.kind,
                url: &p.url,
                options: &p.options,
                credential_enc: None,
                poll_minutes: 360,
                trust_dates: true,
            },
            ACTOR,
        )
        .await?;
        audit::append(
            &mut *tx,
            st.tenant_id,
            ACTOR,
            "app_feed.create",
            &format!("app_feed:{}", feed.id),
            json!({"name": feed.name, "kind": feed.kind, "url": feed.url, "preset": p.id, "credential": false}),
        )
        .await?;
        n += 1;
    }
    Ok(n)
}

async fn add_demo(tx: &mut sqlx::PgConnection, st: &AppState) -> anyhow::Result<()> {
    let u = users::create(
        &mut *tx,
        st.tenant_id,
        DEMO_USER,
        "Demo admin",
        &crate::accounts::hash_password(DEMO_PASSWORD),
        "owner",
        None,
        false,
        ACTOR,
    )
    .await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        ACTOR,
        "user.create",
        &format!("user:{}", u.id),
        json!({"username": DEMO_USER, "role": "owner", "demo": true}),
    )
    .await?;
    // `demo` signs in with its password alone; it may set up a second step later.
    settings::store(
        &mut *tx,
        st.tenant_id,
        "auth.require_second_factor",
        settings::Change::Value(Value::Bool(false)),
        ACTOR,
    )
    .await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        ACTOR,
        "setting.changed",
        "setting:auth.require_second_factor",
        json!({"key": "auth.require_second_factor", "old": true, "new": false, "demo": true}),
    )
    .await?;
    for (username, name, department) in DEMO_PEOPLE {
        let email = format!("{username}@example.org");
        if let Some(p) = end_users::create(
            &mut *tx,
            st.tenant_id,
            &end_users::Fields {
                username,
                display_name: name,
                email: Some(&email),
                department: Some(department),
                employee_id: None,
                notes: Some("Demo user"),
            },
            ACTOR,
        )
        .await?
        {
            audit::append(
                &mut *tx,
                st.tenant_id,
                ACTOR,
                "end_user.create",
                &format!("end_user:{}", p.id),
                json!({"username": username, "demo": true}),
            )
            .await?;
        }
    }
    let kiosks = DEMO_KIOSKS.iter().map(|(n, p, _)| (*n, *p));
    for (name, platform) in DEMO_GROUPS.iter().copied().chain(kiosks) {
        if let Some(g) = groups::create(&mut *tx, st.tenant_id, name).await? {
            audit::append(
                &mut *tx,
                st.tenant_id,
                ACTOR,
                "device_group.create",
                &format!("device_group:{}", g.id),
                json!({"name": name, "platform": platform, "demo": true}),
            )
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variables() {
        assert_eq!(DefaultFeeds::parse(None), Ok(DefaultFeeds::All));
        assert_eq!(DefaultFeeds::parse(Some(" all ")), Ok(DefaultFeeds::All));
        assert_eq!(DefaultFeeds::parse(Some("none")), Ok(DefaultFeeds::None));
        assert!(DefaultFeeds::parse(Some("some")).is_err());
        assert_eq!(demo_requested(None), Ok(false));
        assert_eq!(demo_requested(Some("1")), Ok(true));
        assert_eq!(demo_requested(Some("TRUE")), Ok(true));
        assert_eq!(demo_requested(Some("0")), Ok(false));
        assert!(demo_requested(Some("maybe")).is_err());
    }
}
