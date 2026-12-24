// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The first-run wizard's setup API (docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md,
//! "Choice 1: new server", build order step 2): on a new installation the console shows the wizard
//! instead of the sign-in page, and the wizard creates the Owner (and optionally a second
//! administrator), the organization's name, region, time zone and language, and whether
//! administrators need two-step sign-in, in one transaction after a review.
//!
//! - **Only on a new installation** (`setup::is_fresh`: no console account, device, group or
//!   policy) and never in demo mode. Once decided (finished, or skipped on an existing
//!   installation) the step `first_run_wizard` is recorded in `setup_steps`, so an upgraded
//!   server never offers it and it never comes back.
//! - **Setup code:** while the wizard is open, every start makes a one-time code (12 characters,
//!   no look-alike letters) and logs it; `MDM_SETUP_CODE` presets it instead (appliances, labs).
//!   Only its hash is kept, in memory. Every call but the status needs it; wrong codes count as
//!   failed sign-ins (rate limit, then a ban).
//! - **App feeds and internet access:** the feeds the first start added from the presets can be
//!   switched off (disabled, not deleted), and the outbound proxy set (`network.proxy_url`,
//!   `network.no_proxy`; fixed by `MDM_PROXY` / `MDM_NO_PROXY`).
//! - **First device groups:** one empty group per platform ticked (`setup::DEMO_GROUPS` names).
//! - **Windows updates:** where PCs get them (`windows_update.source`: not managed, MyDM's built-in
//!   WSUS function, or the organization's own WSUS server with its address), whether the Windows
//!   update catalog is downloaded every week, and whether driver updates are looked up. Devices
//!   get the choice once the signing keys exist (`windows_update.rs`).
//! - **The routes are public and exist only while the wizard is open:** afterwards each answers a
//!   bare `404`, like any unrecognised path.
//!
//! Later steps of the design (addresses, the browser key ceremony, backups, recovery kit) are not
//! here yet: until then keys are set up as before (`server/deploy/lab-setup.sh`, `mydmctl keytool`).
//! Security path: review needed.

use crate::accounts;
use crate::AppState;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use mdm_core::company_admin::{self, Choices};
use mdm_core::secrets::{hash_secret, verify_secret};
use mdm_db::{audit, settings, setup, users};
use mdm_http::{check_len, guard, ApiError, ApiResult};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Mutex;

/// The `setup_steps` entry that records the wizard's outcome.
pub const STEP: &str = "first_run_wizard";
/// Audit actor of what the wizard writes.
pub const ACTOR: &str = "system:setup-wizard";
/// Code alphabet: 32 letters and digits without 0, O, 1 and I.
const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const CODE_LEN: usize = 12;

/// Whether the wizard is open, with the hash of this start's setup code.
#[derive(Default)]
pub struct Wizard {
    code_hash: Mutex<Option<String>>,
    /// The code is `MDM_SETUP_CODE`: not in the log, so the page must not send anyone there.
    preset: std::sync::atomic::AtomicBool,
}

impl Wizard {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.code_hash.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Opens the wizard with this code (tests, and [`open`]).
    pub fn open_with(&self, code: &str) {
        *self.lock() = Some(hash_secret(&normalize(code)));
    }

    /// Whether the code was set in advance (`MDM_SETUP_CODE`).
    pub fn is_preset(&self) -> bool {
        self.preset.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn set_preset(&self, yes: bool) {
        self.preset.store(yes, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn is_open(&self) -> bool {
        self.lock().is_some()
    }

    fn close(&self) {
        *self.lock() = None;
    }

    fn check(&self, code: &str) -> bool {
        let code = normalize(code);
        if code.is_empty() || code.len() > 64 {
            return false;
        }
        self.lock()
            .as_deref()
            .is_some_and(|h| verify_secret(&code, h))
    }
}

/// The code as compared: letters and digits only, upper case (so `abcd-efgh-jklm` and
/// `ABCDEFGHJKLM` are the same code).
pub fn normalize(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// A new setup code, shown as `XXXX-XXXX-XXXX` (60 bits).
pub fn new_code() -> String {
    let mut b = [0u8; CODE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut b);
    // 256 is a multiple of 32, so `& 31` picks every letter equally often.
    let s: String = b
        .iter()
        .map(|x| ALPHABET[(x & 31) as usize] as char)
        .collect();
    format!("{}-{}-{}", &s[..4], &s[4..8], &s[8..])
}

/// `MDM_SETUP_CODE`: unset or empty makes a code at each start; otherwise 12 to 64 letters or
/// digits (dashes and spaces are ignored).
pub fn parse_preset(v: Option<&str>) -> Result<Option<String>, String> {
    match v.map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) if (CODE_LEN..=64).contains(&normalize(s).len()) => Ok(Some(s.to_string())),
        Some(_) => Err("MDM_SETUP_CODE needs 12 to 64 letters or digits".into()),
    }
}

/// How the wizard was left at this start.
#[derive(Debug, PartialEq, Eq)]
pub enum Opened {
    /// Open, with a code made at this start (to log).
    NewCode(String),
    /// Open, with the code from `MDM_SETUP_CODE` (never logged).
    Preset,
    /// Not offered: what `setup_steps` says.
    Closed(String),
}

/// Decides at start whether the wizard is offered; runs after [`crate::setup::first_start`].
pub async fn open(st: &AppState, preset: Option<String>, demo: bool) -> anyhow::Result<Opened> {
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('setup_steps', 0))")
        .execute(&mut *tx)
        .await?;
    if let Some(o) = setup::outcome(&mut tx, st.tenant_id, STEP).await? {
        st.wizard.close();
        return Ok(Opened::Closed(o));
    }
    let skipped = if demo {
        Some("skipped: demo mode")
    } else if !setup::is_fresh(&mut tx, st.tenant_id).await? {
        Some("skipped: existing installation")
    } else {
        None
    };
    if let Some(why) = skipped {
        setup::claim(&mut tx, st.tenant_id, STEP, why).await?;
        tx.commit().await?;
        st.wizard.close();
        return Ok(Opened::Closed(why.into()));
    }
    tx.commit().await?;
    Ok(match preset {
        Some(code) => {
            st.wizard.set_preset(true);
            st.wizard.open_with(&code);
            Opened::Preset
        }
        None => {
            let code = new_code();
            st.wizard.set_preset(false);
            st.wizard.open_with(&code);
            Opened::NewCode(code)
        }
    })
}

/// A variable's value when it is set and not empty.
fn env_set(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// The organization's region when `MDM_REGION` fixes it.
fn region_from_env() -> Option<String> {
    env_set("MDM_REGION").map(|v| v.to_ascii_uppercase())
}

/// `GET /api/v1/setup/wizard` (public, only while open): what the wizard's form needs. Holds no
/// secret and no tenant data.
pub async fn status(State(st): State<AppState>) -> Response {
    if !st.wizard.is_open() {
        return guard::unrecognised();
    }
    let min = match settings::load(&st.pool, st.tenant_id).await {
        Ok(v) => v.int("auth.password_min_length"),
        Err(_) => accounts::MIN_PASSWORD as i64,
    };
    // The feeds the first start added from the public presets (no credentials, public addresses).
    let feeds = mdm_db::app_updates::feeds(&st.pool, st.tenant_id)
        .await
        .unwrap_or_default();
    Json(json!({
        "open": true,
        // Where to find the code, never the code itself.
        "code_preset": st.wizard.is_preset(),
        "regions": settings::REGIONS.iter().filter(|(c, _)| !c.is_empty())
            .map(|(c, n)| json!({"code": c, "name": n})).collect::<Vec<_>>(),
        "region_locked": region_from_env(),
        "password_min_length": min,
        "kek": st.signer.is_some(),
        "feeds": feeds.iter().filter(|f| f.enabled)
            .map(|f| json!({"id": f.id, "name": f.name, "kind": f.kind})).collect::<Vec<_>>(),
        // Staging reads the feeds only when connected (MDM_STAGING=connected).
        "staging": env_set("MDM_STAGING").unwrap_or_else(|| "off".into()),
        "proxy_locked": env_set("MDM_PROXY").is_some(),
        "platforms": crate::setup::DEMO_GROUPS.iter()
            .map(|(name, p)| json!({"platform": p, "group": name})).collect::<Vec<_>>(),
        // MyDM's WSUS function needs the address devices reach it at (MDM_PUBLIC_URL).
        "windows_updates": {
            "sources": ["unmanaged", "mydm", "wsus"],
            "mydm_available": crate::windows_update::mydm_address(&st).is_some(),
        },
        // Names the administrator on devices can't have (company-admin design, "New and
        // existing installations").
        "reserved_accounts": mdm_core::user_signin::RESERVED_NAMES,
    }))
    .into_response()
}

/// What staging's internet check says so far (`waiting`, `reached`, `failed`), without its error
/// text. `None`: there is nothing to check.
fn internet_state(outcome: &str) -> Option<&'static str> {
    match outcome.split(':').next() {
        Some("pending") => Some("waiting"),
        Some("reached") => Some("reached"),
        Some("failed") => Some("failed"),
        _ => None,
    }
}

#[derive(Deserialize)]
pub struct Code {
    code: String,
}

/// `POST /api/v1/setup/wizard/code`: checks the setup code (the wizard's first step).
pub async fn check_code(State(st): State<AppState>, Json(b): Json<Code>) -> Response {
    if !st.wizard.is_open() {
        return guard::unrecognised();
    }
    if st.wizard.check(&b.code) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        ApiError::Unauthorized.into_response()
    }
}

/// Answer of `POST /api/v1/setup/wizard/internet`.
#[derive(Debug, Serialize)]
pub struct Internet {
    /// `waiting`, `reached` or `failed`; `null`: there is nothing to check.
    internet: Option<&'static str>,
}

/// `POST /api/v1/setup/wizard/internet`: whether staging reached the feeds so far, only for who
/// holds the setup code.
pub async fn internet(State(st): State<AppState>, Json(b): Json<Code>) -> Response {
    if !st.wizard.is_open() {
        return guard::unrecognised();
    }
    if !st.wizard.check(&b.code) {
        return ApiError::Unauthorized.into_response();
    }
    let outcome = match st.pool.acquire().await {
        Ok(mut c) => setup::outcome(&mut c, st.tenant_id, "internet_check").await,
        Err(e) => Err(e),
    };
    match outcome {
        Ok(o) => Json(Internet {
            internet: o.as_deref().and_then(internet_state),
        })
        .into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

#[derive(Deserialize)]
pub struct Account {
    username: String,
    #[serde(default)]
    display: Option<String>,
    password: String,
}

#[derive(Deserialize, Default)]
pub struct Organization {
    #[serde(default)]
    name: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    time_zone: String,
    #[serde(default)]
    language: Option<String>,
}

/// Where Windows PCs get updates. Absent: everything stays at its default.
#[derive(Deserialize)]
pub struct WindowsUpdates {
    /// `unmanaged`, `mydm` or `wsus`.
    #[serde(default = "unmanaged")]
    source: String,
    /// The organization's own WSUS server (with `wsus`).
    #[serde(default)]
    wsus_url: String,
    /// Download the Windows update catalog on a schedule.
    #[serde(default = "yes")]
    catalog: bool,
    /// Look up driver updates for the devices' hardware.
    #[serde(default = "yes")]
    drivers: bool,
}

fn unmanaged() -> String {
    "unmanaged".into()
}

#[derive(Deserialize)]
pub struct Apply {
    code: String,
    owner: Account,
    #[serde(default)]
    second_admin: Option<Account>,
    #[serde(default)]
    organization: Organization,
    #[serde(default = "yes")]
    require_second_factor: bool,
    /// Feeds to switch off (ids from the status).
    #[serde(default)]
    feeds_off: Vec<uuid::Uuid>,
    #[serde(default)]
    proxy_url: String,
    #[serde(default)]
    no_proxy: String,
    /// Platforms to make an empty device group for (`windows`, `linux`, `android`).
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    windows_updates: Option<WindowsUpdates>,
    /// The local administrator and the MyDM sign-in in the default policies; absent: both, with
    /// the name made from the organization's name.
    #[serde(default)]
    device_admin: Choices,
}

fn yes() -> bool {
    true
}

/// An IANA time zone name as browsers give it (`Asia/Singapore`, `America/Argentina/Buenos_Aires`,
/// `UTC`); empty means not set.
pub fn valid_time_zone(tz: &str) -> bool {
    tz.is_empty()
        || (tz.len() <= 64
            && tz.starts_with(|c: char| c.is_ascii_uppercase())
            && tz.split('/').all(|p| {
                !p.is_empty()
                    && p.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_+-".contains(c))
            }))
}

/// Stores one setting with its audit entry, validated as the Settings page does.
async fn set(tx: &mut sqlx::PgConnection, st: &AppState, key: &str, v: Value) -> ApiResult<()> {
    let def = settings::find(key).ok_or_else(|| ApiError::BadRequest(format!("`{key}`")))?;
    let v = def.validate(&v).map_err(ApiError::BadRequest)?;
    settings::store(
        &mut *tx,
        st.tenant_id,
        key,
        settings::Change::Value(v.clone()),
        ACTOR,
    )
    .await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        ACTOR,
        "setting.changed",
        &format!("setting:{key}"),
        json!({"key": key, "new": v, "wizard": true}),
    )
    .await?;
    Ok(())
}

fn check_account(a: &Account, min: usize) -> ApiResult<String> {
    let name = accounts::parse_username(&a.username).map_err(ApiError::BadRequest)?;
    check_len("display", a.display.as_deref(), 200)?;
    accounts::check_password(&a.password, min)?;
    if a.password.trim().eq_ignore_ascii_case(&name) {
        return Err(ApiError::BadRequest(
            "the password must not be the username".into(),
        ));
    }
    Ok(name)
}

/// `POST /api/v1/setup/wizard`: applies the wizard's answers in one transaction and closes the
/// wizard. The Owner then signs in as usual (and sets up a second step there when required).
pub async fn apply(State(st): State<AppState>, Json(b): Json<Apply>) -> Response {
    if !st.wizard.is_open() {
        return guard::unrecognised();
    }
    if !st.wizard.check(&b.code) {
        return ApiError::Unauthorized.into_response();
    }
    // Row-level security as for signed-in requests: this tenant only.
    match mdm_db::tenant_scope::scope(st.tenant_id, apply_checked(&st, b)).await {
        Ok(v) => (StatusCode::CREATED, Json(v)).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn apply_checked(st: &AppState, b: Apply) -> ApiResult<Value> {
    // Local accounts keep their second factors sealed under the KEK.
    if st.signer.is_none() {
        return Err(ApiError::Unavailable("MDM_KEK is not set".into()));
    }
    let min = settings::load(&st.pool, st.tenant_id)
        .await?
        .int("auth.password_min_length") as usize;
    let owner = check_account(&b.owner, min)?;
    let second = match &b.second_admin {
        Some(a) => {
            let n = check_account(a, min)?;
            if n == owner {
                return Err(ApiError::BadRequest(
                    "the second administrator needs another username".into(),
                ));
            }
            Some(n)
        }
        None => None,
    };
    let org = &b.organization;
    if !valid_time_zone(org.time_zone.trim()) {
        return Err(ApiError::BadRequest(
            "`time_zone` must be a time zone name such as Europe/Berlin".into(),
        ));
    }

    let groups: Vec<(&str, &str)> = crate::setup::DEMO_GROUPS
        .iter()
        .copied()
        .filter(|(_, p)| b.groups.iter().any(|g| g == p))
        .collect();
    if let Some(g) = b
        .groups
        .iter()
        .find(|g| !crate::setup::DEMO_GROUPS.iter().any(|(_, p)| p == g))
    {
        return Err(ApiError::BadRequest(format!(
            "unknown platform `{g}` in `groups`"
        )));
    }

    if let Some(w) = &b.windows_updates {
        let get = |k: &str| match k {
            "windows_update.source" => json!(w.source),
            "windows_update.wsus_url" => json!(w.wsus_url),
            _ => settings::find(k)
                .map(|d| d.default_value())
                .unwrap_or_default(),
        };
        crate::windows_update::desired(&get, crate::windows_update::mydm_address(st))
            .map_err(|e| ApiError::BadRequest(e.into()))?;
    }

    b.device_admin.validate().map_err(ApiError::BadRequest)?;

    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('setup_steps', 0))")
        .execute(&mut *tx)
        .await?;
    if setup::outcome(&mut tx, st.tenant_id, STEP).await?.is_some()
        || !setup::is_fresh(&mut tx, st.tenant_id).await?
    {
        // Someone set the server up another way meanwhile (the bootstrap token).
        drop(tx);
        st.wizard.close();
        return Err(ApiError::Conflict(
            "this server is already set up; sign in instead".into(),
        ));
    }
    let mut made = vec![];
    for (name, a) in
        std::iter::once((&owner, &b.owner)).chain(second.as_ref().zip(b.second_admin.as_ref()))
    {
        let display = a
            .display
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .unwrap_or(name);
        let u = users::create(
            &mut tx,
            st.tenant_id,
            name,
            display,
            &accounts::hash_password(&a.password),
            "owner",
            None,
            false,
            ACTOR,
        )
        .await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            ACTOR,
            "user.create",
            &format!("user:{}", u.id),
            json!({"username": name, "role": "owner", "wizard": true}),
        )
        .await?;
        made.push(name.clone());
    }
    if !org.name.trim().is_empty() {
        set(&mut tx, st, "branding.organization", json!(org.name.trim())).await?;
    }
    // MDM_REGION wins over the form (the setting is locked to it).
    let region = org.region.trim().to_ascii_uppercase();
    if region_from_env().is_none() && !region.is_empty() {
        set(&mut tx, st, "locale.region", json!(region)).await?;
    }
    if !org.time_zone.trim().is_empty() {
        set(&mut tx, st, "locale.time_zone", json!(org.time_zone.trim())).await?;
    }
    if let Some(l) = org
        .language
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
    {
        set(&mut tx, st, "locale.default", json!(l)).await?;
    }
    if !b.require_second_factor {
        set(&mut tx, st, "auth.require_second_factor", json!(false)).await?;
    }
    // Proxy (MDM_PROXY and MDM_NO_PROXY fix them instead).
    if env_set("MDM_PROXY").is_none() && !b.proxy_url.trim().is_empty() {
        set(&mut tx, st, "network.proxy_url", json!(b.proxy_url.trim())).await?;
        // A check that failed without the proxy says nothing about the way through it.
        let before = setup::outcome(&mut tx, st.tenant_id, "internet_check").await?;
        if before.is_some_and(|o| internet_state(&o) == Some("failed")) {
            setup::set_outcome(&mut tx, st.tenant_id, "internet_check", "pending").await?;
        }
    }
    if env_set("MDM_NO_PROXY").is_none() && !b.no_proxy.trim().is_empty() {
        set(&mut tx, st, "network.no_proxy", json!(b.no_proxy.trim())).await?;
    }
    // Windows updates: only what differs from the defaults is stored.
    let mut source = None;
    if let Some(w) = &b.windows_updates {
        if w.source != "unmanaged" {
            set(&mut tx, st, "windows_update.source", json!(w.source)).await?;
        }
        if w.source == "wsus" {
            set(
                &mut tx,
                st,
                "windows_update.wsus_url",
                json!(w.wsus_url.trim()),
            )
            .await?;
        }
        // With their own WSUS server MyDM takes in no catalog and looks up no drivers anyway
        // (`settings::own_wsus`); their switches keep their defaults for a later change.
        let own = w.source == "wsus";
        if !w.catalog && !own {
            set(&mut tx, st, "os_catalog.mode", json!("manual")).await?;
        }
        if !w.drivers && !own {
            set(&mut tx, st, "drivers.discovery", json!(false)).await?;
        }
        source = Some(w.source.clone());
    }
    // Feeds switched off: disabled, so they can be switched on again under Settings, App feeds.
    let mut off = 0;
    for id in &b.feeds_off {
        let f = mdm_db::app_updates::update_feed(
            &mut tx,
            st.tenant_id,
            *id,
            None,
            None,
            None,
            None,
            None,
            Some(false),
        )
        .await?
        .ok_or_else(|| ApiError::BadRequest(format!("no feed {id}")))?;
        audit::append(
            &mut tx,
            st.tenant_id,
            ACTOR,
            "app_feed.update",
            &format!("app_feed:{}", f.id),
            json!({"name": f.name, "enabled": false, "wizard": true}),
        )
        .await?;
        off += 1;
    }
    let left = mdm_db::app_updates::feeds(&st.pool, st.tenant_id)
        .await?
        .iter()
        .filter(|f| f.enabled && !b.feeds_off.contains(&f.id))
        .count();
    if left == 0 {
        // Nothing for staging to read: the internet check has nothing to wait for.
        if setup::take(
            &mut tx,
            st.tenant_id,
            "internet_check",
            "pending",
            "skipped: no feeds",
        )
        .await?
        {
            tracing::info!("first-run wizard: every feed switched off; internet check skipped");
        }
    }
    let mut made_groups = vec![];
    for (name, platform) in &groups {
        if let Some(g) = mdm_db::groups::create(&mut tx, st.tenant_id, name).await? {
            audit::append(
                &mut tx,
                st.tenant_id,
                ACTOR,
                "device_group.create",
                &format!("device_group:{}", g.id),
                json!({"name": name, "platform": platform, "wizard": true}),
            )
            .await?;
            made_groups.push(json!({"id": g.id, "name": name, "platform": platform}));
        }
    }
    // There are no signing keys yet: the setup step `default_policies` puts the choices into the
    // first version of each default policy once there are.
    let mut device_admin = b.device_admin.clone();
    if device_admin.name.is_empty() {
        device_admin.name = company_admin::account_name(org.name.trim());
    }
    crate::company_admin::record(&mut tx, st.tenant_id, &device_admin).await?;
    let outcome = format!("done: Owner {}", made.join(", "));
    setup::claim(&mut tx, st.tenant_id, STEP, &outcome).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        ACTOR,
        "setup.wizard",
        "setup:first_run_wizard",
        json!({"accounts": made, "require_second_factor": b.require_second_factor,
               "feeds_off": off, "groups": made_groups.len(), "windows_updates": source,
               "device_admin": device_admin}),
    )
    .await?;
    tx.commit().await?;
    st.wizard.close();
    st.settings.invalidate(st.tenant_id);
    tracing::info!(owner = %owner, "first-run wizard finished; the setup code no longer works");
    Ok(
        json!({"username": owner, "require_second_factor": b.require_second_factor,
              "groups": made_groups}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        let c = new_code();
        assert_eq!(c.len(), 14);
        assert_eq!(normalize(&c).len(), 12);
        assert!(normalize(&c).bytes().all(|b| ALPHABET.contains(&b)));
        assert_ne!(new_code(), c);
        assert_eq!(normalize(" abcd-efgh jklm "), "ABCDEFGHJKLM");
        let w = Wizard::default();
        assert!(!w.check(&c));
        w.open_with(&c);
        assert!(w.is_open());
        assert!(w.check(&c.to_lowercase().replace('-', " ")));
        assert!(!w.check("AAAA-AAAA-AAAA"));
        assert!(!w.check(""));
        w.close();
        assert!(!w.check(&c));
    }

    #[test]
    fn presets() {
        assert_eq!(parse_preset(None), Ok(None));
        assert_eq!(parse_preset(Some("  ")), Ok(None));
        assert!(parse_preset(Some("short")).is_err());
        assert_eq!(
            parse_preset(Some("lab1-lab2-lab3")),
            Ok(Some("lab1-lab2-lab3".into()))
        );
    }

    #[test]
    fn time_zones() {
        for ok in [
            "",
            "UTC",
            "Asia/Singapore",
            "America/Argentina/Buenos_Aires",
            "Etc/GMT+8",
        ] {
            assert!(valid_time_zone(ok), "{ok}");
        }
        for bad in [
            "asia/singapore",
            "Asia//X",
            "Asia/Sing apore",
            "../etc",
            "Europe/Berlin;",
        ] {
            assert!(!valid_time_zone(bad), "{bad}");
        }
    }
}
