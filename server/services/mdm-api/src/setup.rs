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
//!   Linux devices, Windows for Windows devices), since MyDM ships no installation media. Three
//!   sample devices show where apps came from (`demo_traces`) once the sample apps are offered. Only on a
//!   new installation: an existing
//!   site never gets a `demo` account from a stray variable. For trying MyDM out, never for
//!   production; every start with `MDM_DEMO` set logs a warning while the account is enabled.
//!
//! Everything a step makes is audited with the actor `system:setup`.
use crate::rbac::{Principal, Role, PRINCIPAL};
use crate::AppState;
use mdm_core::policy::Setting;
use mdm_db::{audit, end_users, groups, policies, settings, setup, users};
use serde::Serialize;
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

/// Devices the demo prepares for an emulator or a VM (name, platform, management mode, group,
/// employee ID of its user). They have no pairing code: a code is shown once, so the person makes
/// one when the emulator or VM runs.
pub const DEMO_WAITING: &[(&str, &str, Option<&str>, &str, &str)] = &[
    (
        "Android emulator",
        "android",
        Some("fully_managed"),
        "Android devices",
        "DEMO-01",
    ),
    ("Windows VM", "windows", None, "Windows devices", "DEMO-02"),
    ("Linux VM", "linux", None, "Linux devices", "DEMO-03"),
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
    ("Windows devices", "windows-compliance-baseline"),
    ("Linux devices", "linux-compliance-baseline"),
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

/// Sample App Store apps from the real feeds: application templates and the app keys taken from
/// each (each Windows app with its Linux equivalent where the template names one), and the feed
/// presets to track them from (several per kind, looked in in order).
pub const DEMO_APP_SETS: &[(&str, &[&str])] = &[
    (
        "development-oss",
        &["notepadpp", "winmerge", "git", "python"],
    ),
    (
        "office-oss",
        &["libreoffice", "firefox", "thunderbird", "keepassxc", "7zip"],
    ),
    ("media-oss", &["vlc"]),
    ("it-admin-oss", &["putty", "wireshark"]),
];
const DEMO_FEEDS: &[(&str, &str)] = &[
    ("winget", "winget"),
    ("apt", "ubuntu-24.04"),
    ("apt", "ubuntu-24.04-universe"),
    ("dnf", "rocky-9-appstream"),
    ("dnf", "epel-9"),
];

/// Android sample apps tracked from F-Droid (package, name), offered on the Android group once
/// a first version passed (no quarantine).
pub const DEMO_FDROID_APPS: &[(&str, &str)] = &[
    ("org.mozilla.fennec_fdroid", "Fennec F-Droid"),
    ("org.videolan.vlc", "VLC"),
    ("org.fdroid.fdroid", "F-Droid"),
    ("com.nextcloud.client", "Nextcloud"),
];

/// Demo people, company names and IT helpdesk per region (owner, 6 Dec 2026: "use an
/// appropriate number for the region configured", "mock names include user names and company
/// names"): schema/demo/regions.json. Every name is made up; phone numbers come from the ranges
/// regulators reserve for fiction, or are an internal extension where a region has none.
const DEMO_REGIONS: &str = include_str!("../../../../schema/demo/regions.json");

#[derive(Debug, serde::Deserialize)]
pub struct DemoRegion {
    pub helpdesk: String,
    pub phone: String,
    pub hours: String,
    pub companies: Vec<String>,
    /// (username, display name)
    pub people: Vec<(String, String)>,
}

#[derive(Debug, serde::Deserialize)]
struct DemoRegions {
    fallback: String,
    regions: std::collections::BTreeMap<String, DemoRegion>,
}

fn demo_regions() -> DemoRegions {
    serde_json::from_str(DEMO_REGIONS).expect("schema/demo/regions.json")
}

/// The demo data for a region code (`locale.region`), or the fallback region's, with the code used.
pub fn demo_region(code: &str) -> (String, DemoRegion) {
    let mut all = demo_regions();
    match all.regions.remove(code) {
        Some(r) => (code.to_string(), r),
        None => {
            let fb = all.fallback.clone();
            let r = all.regions.remove(&fb).expect("fallback region");
            (fb, r)
        }
    }
}

/// Region codes with demo data.
pub fn demo_region_codes() -> Vec<String> {
    demo_regions().regions.into_keys().collect()
}

/// Helpdesk addresses (RFC 2606) the demo uses in every region.
pub const DEMO_HELPDESK_EMAIL: &str = "helpdesk@example.org";
pub const DEMO_HELPDESK_URL: &str = "https://help.example.org";

/// The demo's `mdm.helpdesk@1` setting, from the stored helpdesk settings.
fn demo_helpdesk_setting(v: &settings::Values) -> Value {
    json!({"type": "mdm.helpdesk@1", "value": {
        "name": v.str("helpdesk.name"), "phone": v.str("helpdesk.phone"), "email": v.str("helpdesk.email"),
        "website": v.str("helpdesk.url"), "hours": v.str("helpdesk.hours"),
    }})
}

/// Platforms of the demo's device groups with these names.
fn demo_platforms(groups: &[&str]) -> Vec<&'static str> {
    DEMO_GROUPS
        .iter()
        .filter(|(name, _)| groups.contains(name))
        .map(|(_, platform)| *platform)
        .collect()
}

/// Hand-written demo policies (owner, 6 Dec 2026): (groups, name, description, settings), each
/// published once the signing keys exist, like the template policies. The settings use only
/// what the schemas allow (`demo_settings_validate`).
pub fn demo_custom_policies(
    helpdesk: &Value,
) -> Vec<(&'static [&'static str], &'static str, &'static str, Value)> {
    let mut policies: Vec<(&'static [&'static str], &'static str, &'static str, Value)> = vec![
        (
            &["Windows devices", "Linux devices"],
            "Workstation security",
            "Passwords, screen lock, firewall, rotating local admin password, temporary admin rights on request, offline codes, business hours for updates and the IT helpdesk contact.",
            json!([
                {"type": "desktop.password@1", "value": {"min_length": 12, "complexity": true, "history": 10, "max_age_days": 0, "lockout_threshold": 10, "lockout_minutes": 15, "lockout_window_minutes": 15}},
                {"type": "desktop.screen_lock@1", "value": {"idle_lock_secs": 600}},
                {"type": "desktop.firewall@1", "value": {"default_inbound": "block", "rules": [
                    {"name": "Remote Desktop from IT", "direction": "in", "action": "allow", "protocol": "tcp", "ports": ["3389"], "remote": ["192.0.2.0/24"]},
                    {"name": "SSH from IT", "direction": "in", "action": "allow", "protocol": "tcp", "ports": ["22"], "remote": ["192.0.2.0/24"]}
                ]}},
                {"type": "desktop.credential_rotation@1", "value": {"length": 24, "symbols": true, "rotate_every_days": 30, "after_view_grace_hours": 8}},
                {"type": "desktop.temporary_admin@1", "value": {"allow_requests": true, "default_minutes": 60, "max_minutes": 240, "require_reason": true, "uac_tile": true}},
                {"type": "mdm.offline_codes@1", "value": {"actions": ["exit_kiosk", "unenroll"], "breakglass": ["unenroll"]}},
                {"type": "mdm.update_schedule@1", "value": {
                    "business_hours": [{"days": ["mon", "tue", "wed", "thu", "fri"], "start": "08:00", "end": "18:00"}],
                    "maintenance_windows": [{"days": ["sat"], "start": "02:00", "end": "06:00"}],
                    "max_deferral_hours": 72, "security_max_deferral_hours": 24, "restart": "when_allowed", "restart_warning_minutes": 15
                }}
            ]),
        ),
        (
            &["Android devices"],
            "Phone security",
            "Screen lock with a PIN or password, lock after five minutes, no factory reset or USB file transfer, updates in business hours, and the IT helpdesk contact.",
            json!([
                {"type": "android.password@1", "value": {"passwordQuality": "COMPLEXITY_MEDIUM", "passwordMinimumLength": 6, "maximumFailedPasswordsForWipe": 0}},
                {"type": "android.screen_lock@1", "value": {"maximumTimeToLock": "300000"}},
                {"type": "android.restrictions@1", "value": {"factoryResetDisabled": true, "usbFileTransferDisabled": true, "addUserDisabled": true, "debuggingFeaturesAllowed": false}},
                {"type": "mdm.update_schedule@1", "value": {
                    "business_hours": [{"days": ["mon", "tue", "wed", "thu", "fri"], "start": "08:00", "end": "18:00"}],
                    "max_deferral_hours": 72
                }}
            ]),
        ),
    ];
    for (groups, _, _, settings) in &mut policies {
        let list = settings.as_array_mut().expect("settings list");
        // Every device shows the demo helpdesk (tray menu, Device status, Android Help card).
        list.push(helpdesk.clone());
        // Most of these types also run on other platforms: the policy is for its groups' only.
        let platforms = demo_platforms(groups);
        for s in list {
            s["platforms"] = json!(platforms);
        }
    }
    policies
}

/// Script library entries (name, description, platform, interpreter, body).
pub const DEMO_SCRIPTS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "Clear the print queue",
        "Stops the print spooler, deletes stuck jobs and starts it again.",
        "windows",
        "powershell",
        "Stop-Service Spooler -Force\r\nRemove-Item \"$env:SystemRoot\\System32\\spool\\PRINTERS\\*\" -Force -ErrorAction SilentlyContinue\r\nStart-Service Spooler\r\nGet-Service Spooler\r\n",
    ),
    (
        "Free disk space",
        "Free space on each fixed drive, in GB.",
        "windows",
        "powershell",
        "Get-CimInstance Win32_LogicalDisk -Filter \"DriveType=3\" |\r\n  Select-Object DeviceID, @{n='FreeGB';e={[math]::Round($_.FreeSpace/1GB,1)}}, @{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}}\r\n",
    ),
    (
        "Disk usage report",
        "The ten largest folders under /home.",
        "linux",
        "sh",
        "#!/bin/sh\ndu -xh --max-depth=2 /home 2>/dev/null | sort -rh | head -n 10\n",
    ),
    (
        "Restart the network",
        "Restarts NetworkManager and shows the addresses afterwards.",
        "linux",
        "sh",
        "#!/bin/sh\nsystemctl restart NetworkManager\nsleep 5\nip -brief address\n",
    ),
    (
        "Pending package updates",
        "Lists the packages pkg would upgrade.",
        "freebsd",
        "sh",
        "#!/bin/sh\npkg update -q && pkg upgrade -n\n",
    ),
];

/// Web apps in the catalogue (name, start URL, category, theme colour).
pub const DEMO_WEB_APPS: &[(&str, &str, &str, &str)] = &[
    (
        "MyDM project",
        "https://github.com/yplo/mydm",
        "development",
        "#2563eb",
    ),
    (
        "Wikipedia",
        "https://www.wikipedia.org/",
        "education",
        "#3366cc",
    ),
    (
        "OpenStreetMap",
        "https://www.openstreetmap.org/",
        "travel",
        "#7ebc6f",
    ),
];

/// A branch site whose edge caches content for these groups.
pub const DEMO_SITE: (&str, &[&str]) = ("Branch office", &["Windows devices", "Linux devices"]);

/// Departments of the demo's eight device users, in order; employee IDs `DEMO-01`.. follow it
/// (server/deploy/lab-docs-seed.py gives devices to people by these IDs). The people are drawn at
/// random from the region's list (`demo_region_data`); addresses use example.org (RFC 2606).
pub const DEMO_DEPARTMENTS: &[&str] = &[
    "Finance",
    "Engineering",
    "Sales",
    "IT",
    "Human Resources",
    "Engineering",
    "Operations",
    "Marketing",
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
        // Staging reports whether it reaches the feeds (directly or through the proxy).
        if report.feeds_added.is_some() {
            setup::claim(&mut tx, st.tenant_id, "internet_check", PENDING).await?;
        }
    }

    if demo {
        match setup::outcome(&mut tx, st.tenant_id, "demo").await? {
            // A demo server from before the sample devices gets them too, once (`claim` does
            // nothing when the step is recorded). Only where the demo itself was added.
            Some(o) if o == "added" => {
                setup::claim(&mut tx, st.tenant_id, "demo_traces", PENDING).await?;
            }
            Some(_) => {}
            None if !fresh => {
                tracing::warn!(
                    "MDM_DEMO is set but this is not a new installation: no demo data added"
                );
            }
            None => {
                // Stage 1, the initial setup the first-run wizard will do: the administrator,
                // the signing keys (made by the supervisor's ceremony, demo.rs, since the API
                // never makes offline keys), the agent packages and a group per platform.
                add_demo(&mut tx, st).await?;
                setup::claim(&mut tx, st.tenant_id, "demo", "added").await?;
                // No wizard asks here: the demo's default policies get the company administrator
                // and the MyDM sign-in, as a new installation does by default.
                crate::company_admin::record(
                    &mut tx,
                    st.tenant_id,
                    &mdm_core::company_admin::Choices::default(),
                )
                .await?;
                setup::claim(&mut tx, st.tenant_id, "demo_keys", PENDING).await?;
                // People, company and helpdesk wait for the region (locale.region).
                setup::claim(&mut tx, st.tenant_id, "demo_region", PENDING).await?;
                let agents = agent_source(&mut tx, st).await?;
                setup::claim(&mut tx, st.tenant_id, "agent_source", &agents).await?;
                // Stage 2, the demo add-ons.
                setup::claim(&mut tx, st.tenant_id, "demo_apps", PENDING).await?;
                setup::claim(&mut tx, st.tenant_id, "demo_library", PENDING).await?;
                setup::claim(&mut tx, st.tenant_id, "demo_waiting", PENDING).await?;
                setup::claim(&mut tx, st.tenant_id, "demo_policies", PENDING).await?;
                setup::claim(&mut tx, st.tenant_id, "demo_traces", PENDING).await?;
                setup::claim(&mut tx, st.tenant_id, "demo_boot", PENDING).await?;
                let images = demo_boot_images(&mut tx, st).await?;
                setup::claim(&mut tx, st.tenant_id, "demo_boot_images", &images).await?;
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
    // The built-in default policy per platform (crate::default_policies), on new installations
    // and on upgrade alike; it waits for the first-run wizard and the signing keys.
    setup::claim(&mut tx, st.tenant_id, "default_policies", PENDING).await?;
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
        role: Role::Owner.into(),
        device_groups: None,
        subject: None,
        session_id: None,
        impersonating: None,
    }
}

/// Runs the steps that wait for something: the demo's sample apps (once, right after the demo
/// data) and its kiosk policies (once signing keys exist). Returns whether one still waits.
pub async fn run_pending(st: &AppState) -> anyhow::Result<bool> {
    let mut conn = st.pool.acquire().await?;
    let mut waiting = false;
    report_steps(st).await;
    if setup::outcome(&mut conn, st.tenant_id, "demo_keys")
        .await?
        .as_deref()
        == Some(PENDING)
        && keys_ready(st).await?
    {
        setup::set_outcome(&mut conn, st.tenant_id, "demo_keys", "added").await?;
        tracing::warn!("demo mode: this server runs on DEMO signing keys and a DEMO root CA; never let it manage real devices");
    }
    if setup::outcome(&mut conn, st.tenant_id, "demo_region")
        .await?
        .as_deref()
        == Some(PENDING)
    {
        let region = settings::load(&st.pool, st.tenant_id)
            .await?
            .str("locale.region");
        if region.is_empty() {
            waiting = true;
        } else if setup::take(&mut conn, st.tenant_id, "demo_region", PENDING, "running").await? {
            let outcome = match demo_region_data(st, &region).await {
                Ok(o) => o,
                Err(e) => {
                    tracing::warn!(error = %e, "demo people and helpdesk not added");
                    format!("failed: {e}")
                }
            };
            st.settings.invalidate(st.tenant_id);
            setup::set_outcome(&mut conn, st.tenant_id, "demo_region", &outcome).await?;
        }
    }
    let region_waiting = matches!(
        setup::outcome(&mut conn, st.tenant_id, "demo_region")
            .await?
            .as_deref(),
        Some(PENDING) | Some("running")
    );
    let apps_waiting = setup::outcome(&mut conn, st.tenant_id, "demo_apps")
        .await?
        .as_deref()
        == Some(PENDING)
        && !demo_feeds_read(st).await?;
    if apps_waiting {
        waiting = true;
    } else if setup::take(&mut conn, st.tenant_id, "demo_apps", PENDING, "running").await? {
        let outcome = match PRINCIPAL.scope(principal(), demo_apps(st)).await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "demo apps not added");
                format!("failed: {e}")
            }
        };
        setup::set_outcome(&mut conn, st.tenant_id, "demo_apps", &outcome).await?;
    }
    if setup::take(&mut conn, st.tenant_id, "demo_library", PENDING, "running").await? {
        let outcome = match PRINCIPAL.scope(principal(), demo_library(st)).await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "demo library not added");
                format!("failed: {e}")
            }
        };
        setup::set_outcome(&mut conn, st.tenant_id, "demo_library", &outcome).await?;
    }
    // Their users come with the region.
    if !region_waiting
        && setup::take(&mut conn, st.tenant_id, "demo_waiting", PENDING, "running").await?
    {
        let outcome = match demo_waiting(st).await {
            Ok(n) => format!("added: {n}"),
            Err(e) => {
                tracing::warn!(error = %e, "demo waiting devices not added");
                format!("failed: {e}")
            }
        };
        setup::set_outcome(&mut conn, st.tenant_id, "demo_waiting", &outcome).await?;
    }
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
    if region_waiting {
        // The policies carry the helpdesk contact, which comes with the region.
    } else if setup::outcome(&mut conn, st.tenant_id, "demo_policies")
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
    if st.signer.is_some()
        && setup::outcome(&mut conn, st.tenant_id, "default_policies")
            .await?
            .as_deref()
            == Some(PENDING)
    {
        // Once a policy signing key is active. The defaults don't count for `setup::is_fresh`, so
        // the first-run wizard still opens on a new installation that has them.
        // (Without MDM_KEK nothing can be signed until a restart with it: no point waiting.)
        // While the first-run wizard is open its answers (company administrator, sign-in) decide
        // version 1; a server set up through the API alone gets the defaults with its keys and
        // decides in the upgrade review. (The demo's company, which names the administrator,
        // comes with the region.)
        if st.wizard.is_open()
            || region_waiting
            || !crate::default_policies::policy_key_ready(st).await?
        {
            waiting = true;
        } else {
            match crate::default_policies::ensure(st).await {
                Ok(true) => {
                    setup::set_outcome(&mut conn, st.tenant_id, "default_policies", "added")
                        .await?;
                }
                Ok(false) => waiting = true,
                Err(e) => {
                    tracing::warn!(error = %e, "default agent policies not published yet");
                    waiting = true;
                }
            }
        }
    }
    if let Some(step) = setup::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|s| s.step == "demo_traces" && s.outcome == PENDING)
    {
        let last_call =
            chrono::Utc::now() - step.done_at > chrono::Duration::hours(2 * DEMO_FEED_WAIT_HOURS);
        match crate::demo_traces::add(st, last_call, ACTOR).await {
            Ok(Some(o)) => {
                setup::set_outcome(&mut conn, st.tenant_id, "demo_traces", &o).await?;
            }
            Ok(None) => waiting = true,
            Err(e) => {
                tracing::warn!(error = %e, "demo sample devices");
                waiting = true;
            }
        }
    }
    if setup::outcome(&mut conn, st.tenant_id, "demo_keys")
        .await?
        .as_deref()
        == Some(PENDING)
    {
        waiting = true;
    }
    report_steps(st).await;
    Ok(waiting)
}

/// The setup steps a new installation goes through, in order, with the label the status page
/// shows (first-run design, "Progress and resume"). Stage 1 is the initial setup, stage 2 the
/// demo add-ons.
pub const STEPS: &[(&str, &str)] = &[
    ("first_run_wizard", "First-run setup"),
    ("default_feeds", "App feeds"),
    ("internet_check", "Internet access and feeds read"),
    ("demo", "Administrator and groups"),
    ("demo_keys", "Signing keys and certificates"),
    ("demo_region", "Region: device users, company and helpdesk"),
    ("agent_source", "Agent packages"),
    ("demo_apps", "Sample apps"),
    ("demo_library", "Scripts, web apps, site and app lists"),
    ("demo_waiting", "Waiting devices for an emulator or VMs"),
    ("demo_policies", "Policies"),
    ("demo_traces", "Sample devices with app origins"),
    ("demo_boot_images", "Linux boot images downloaded"),
    ("demo_boot", "Network boot install profiles"),
    ("company_admin", "Device administrator and sign-in"),
    ("default_policies", "Default agent policy per platform"),
];

/// Reports how many of this tenant's recorded steps are finished, as an `MDM-PROGRESS` line the
/// supervisor's status page shows (only while some step still waits).
async fn report_steps(st: &AppState) {
    let Ok(steps) = setup::list(&st.pool, st.tenant_id).await else {
        return;
    };
    let ours: Vec<_> = steps
        .iter()
        .filter(|s| STEPS.iter().any(|(n, _)| *n == s.step))
        .collect();
    let waiting = ours
        .iter()
        .find(|s| s.outcome == PENDING || s.outcome == "running");
    if ours.is_empty() {
        return;
    }
    let done = ours
        .iter()
        .filter(|s| s.outcome != PENDING && s.outcome != "running")
        .count();
    let label = waiting
        .and_then(|w| STEPS.iter().find(|(n, _)| *n == w.step))
        .map(|(_, l)| format!("Setting up: {l}"))
        .unwrap_or_else(|| "Setup finished".into());
    mdm_db::report_progress(&label, done as u64, ours.len() as u64);
}

#[derive(Serialize)]
pub struct SetupStep {
    step: String,
    /// What the step does, in words; null for a step this version doesn't know.
    label: Option<&'static str>,
    outcome: String,
    done_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Serialize)]
pub struct SetupSteps {
    steps: Vec<SetupStep>,
    /// The server made its own demo keys.
    demo_keys: bool,
}

/// `GET /api/v1/setup`: the first-start steps this installation recorded and what each did, in
/// order, with their labels (the supervisor's demo key ceremony waits on `demo_keys`).
pub async fn list_steps(
    axum::extract::State(st): axum::extract::State<AppState>,
) -> mdm_http::ApiResult<axum::Json<SetupSteps>> {
    let steps = setup::list(&st.pool, st.tenant_id).await?;
    let label = |n: &str| STEPS.iter().find(|(s, _)| *s == n).map(|(_, l)| *l);
    Ok(axum::Json(SetupSteps {
        demo_keys: steps.iter().any(|s| s.step == "demo_keys"),
        steps: steps
            .into_iter()
            .map(|s| SetupStep {
                label: label(&s.step),
                step: s.step,
                outcome: s.outcome,
                done_at: s.done_at,
            })
            .collect(),
    }))
}

/// Whether the demo key ceremony finished: an active policy, command and vault key, a published
/// key manifest, and active device identity, server TLS and edge intermediates.
async fn keys_ready(st: &AppState) -> anyhow::Result<bool> {
    let keys = mdm_db::keys::list(&st.pool, st.tenant_id).await?;
    let active = |role: &str| keys.iter().any(|k| k.role == role && k.status == "active");
    if !["policy", "command", "vault"].iter().all(|r| active(r)) {
        return Ok(false);
    }
    for role in ["device_identity", "server_tls", "edge"] {
        if mdm_db::pki::active(&st.pool, st.tenant_id, role)
            .await?
            .is_none()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Where a demo server finds agent packages when the image names no publisher index
/// (`MDM_AGENT_INDEX_URL` unset, e.g. a lab build): the project's releases on GitHub.
pub const PUBLISHER_INDEX_URL: &str =
    "https://github.com/yplo/mydm/releases/latest/download/agent-index.json";
/// The publisher's index signing key (public half; AGENTS.md "Releases and publishing").
pub const PUBLISHER_INDEX_KEYS: &str = "index-1:qGbmCcsVCRl6n3nFc4AFNnZqDm1fhc3khoPTca6geGk";

/// Stage 1 "Agent packages": points `agent_source.*` at the publisher's index when neither the
/// settings nor the image name one, so devices can enroll straight away.
async fn agent_source(tx: &mut sqlx::PgConnection, st: &AppState) -> anyhow::Result<String> {
    let env_set = std::env::var("MDM_AGENT_INDEX_URL").is_ok_and(|v| !v.trim().is_empty());
    let current = st.settings.get(&st.pool, st.tenant_id).await?;
    if env_set || !current.str("agent_source.url").is_empty() {
        return Ok("skipped: the image or the settings name an agent index".into());
    }
    for (key, value) in [
        ("agent_source.url", PUBLISHER_INDEX_URL),
        ("agent_source.keys", PUBLISHER_INDEX_KEYS),
    ] {
        settings::store(
            &mut *tx,
            st.tenant_id,
            key,
            settings::Change::Value(Value::String(value.into())),
            ACTOR,
        )
        .await?;
        audit::append(
            &mut *tx,
            st.tenant_id,
            ACTOR,
            "setting.changed",
            &format!("setting:{key}"),
            json!({"key": key, "old": "", "new": value, "demo": true}),
        )
        .await?;
    }
    Ok("added: the publisher's agent index".into())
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

/// Queues the bundled Linux boot images (schema/boot-images) and the extra ones in
/// `MDM_DEMO_BOOT_IMAGES` (`family|ISO URL|SHA-256 or signed checksum list URL`, comma-separated;
/// `none` queues nothing) for staging to download, check and store; they become boot images
/// through [`spawn_boot_downloads`], and the demo's install profiles follow (`demo_boot`).
async fn demo_boot_images(tx: &mut sqlx::PgConnection, st: &AppState) -> anyhow::Result<String> {
    let spec = std::env::var("MDM_DEMO_BOOT_IMAGES").unwrap_or_default();
    if spec.trim().eq_ignore_ascii_case("none") {
        return Ok("skipped: MDM_DEMO_BOOT_IMAGES=none".into());
    }
    let mut bodies: Vec<_> = mdm_feeds::boot_images::all()
        .iter()
        .map(|p| crate::boot::preset_body(&p.id))
        .collect();
    match mdm_feeds::boot_images::parse_extra(&spec) {
        Ok(extra) => bodies.extend(extra.iter().map(crate::boot::extra_body)),
        Err(e) => tracing::warn!(error = %e, "extra demo boot images ignored"),
    }
    let mut n = 0;
    for b in &bodies {
        if crate::boot::queue_one(&mut *tx, st, b, ACTOR)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?
            .is_some()
        {
            n += 1;
        }
    }
    Ok(format!("queued {n} downloads"))
}

/// Adds the boot images staging downloaded and stored (checked like an upload); one that isn't a
/// usable ISO is marked failed. Returns how many were added.
pub async fn add_downloaded_images(st: &AppState) -> anyhow::Result<usize> {
    PRINCIPAL
        .scope(principal(), crate::boot::add_downloaded(st))
        .await
}

/// Adds the boot images staging downloaded, every minute (started by `mdm-api` at start).
pub fn spawn_boot_downloads(st: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            if let Err(e) = add_downloaded_images(&st).await {
                tracing::warn!(error = %e, "downloaded boot images");
            }
        }
    });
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
/// endpoint (tracked with automatic approval and no quarantine), and tracks the Android ones from
/// F-Droid.
/// Hours the sample apps wait for staging to read the demo's feeds before they are tracked from
/// whichever feed comes first.
const DEMO_FEED_WAIT_HOURS: i64 = 6;

/// Whether the sample apps can be looked up: staging has read (or failed to read) the index of
/// every demo feed, so each app is tracked from the feed that lists it (Geany from Ubuntu's
/// universe, not main). Also true when the internet check failed, or after
/// `DEMO_FEED_WAIT_HOURS`, so an offline demo still gets its apps.
async fn demo_feeds_read(st: &AppState) -> anyhow::Result<bool> {
    let steps = setup::list(&st.pool, st.tenant_id).await?;
    let outcome = |name: &str| steps.iter().find(|s| s.step == name);
    if outcome("internet_check").is_some_and(|s| s.outcome.starts_with("failed")) {
        return Ok(true);
    }
    if outcome("demo_apps").is_some_and(|s| {
        chrono::Utc::now() - s.done_at > chrono::Duration::hours(DEMO_FEED_WAIT_HOURS)
    }) {
        return Ok(true);
    }
    let feeds = mdm_db::app_updates::feeds(&st.pool, st.tenant_id).await?;
    let states = mdm_db::feed_packages::states(&st.pool, st.tenant_id).await?;
    let presets = mdm_feeds::presets::all();
    let read = DEMO_FEEDS.iter().all(|(_, preset)| {
        let Some(name) = presets.iter().find(|p| p.id == *preset).map(|p| &p.name) else {
            return true;
        };
        let Some(feed) = feeds.iter().find(|f| &f.name == name && f.enabled) else {
            return true;
        };
        states
            .iter()
            .any(|s| s.feed_id == feed.id && (s.refreshed_at.is_some() || s.error.is_some()))
    });
    Ok(read)
}

async fn demo_apps(st: &AppState) -> anyhow::Result<String> {
    let feeds = mdm_db::app_updates::feeds(&st.pool, st.tenant_id).await?;
    let presets = mdm_feeds::presets::all();
    let feed_of = |preset: &str| {
        let name = presets
            .iter()
            .find(|p| p.id == preset)
            .map(|p| p.name.as_str());
        feeds
            .iter()
            .find(|f| Some(f.name.as_str()) == name && f.enabled)
            .map(|f| f.id)
    };
    let mut choice = serde_json::Map::new();
    for (kind, preset) in DEMO_FEEDS {
        if let Some(id) = feed_of(preset) {
            let list = choice.entry(kind.to_string()).or_insert_with(|| json!([]));
            if let Some(a) = list.as_array_mut() {
                a.push(json!(id));
            }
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
        for (template, apps) in DEMO_APP_SETS {
            let body = serde_json::from_value(json!({
                "group_id": g.id, "apps": apps, "platforms": [platform], "feeds": choice,
                "quarantine_days": 0, "min_watch_hours": 0,
            }))?;
            match crate::app_templates::apply(
                axum::extract::State(st.clone()),
                axum::extract::Path(template.to_string()),
                axum::Json(body),
            )
            .await
            {
                Ok(axum::Json(r)) => out.push(format!("{group} {template}: {}", json!(r.outcomes))),
                Err(e) => out.push(format!("{group} {template}: {e:?}")),
            }
        }
    }
    if let Some(fdroid) = feed_of("fdroid") {
        for (package, name) in DEMO_FDROID_APPS {
            let body = serde_json::from_value(json!({
                "feed_id": fdroid, "package_id": package, "name": name,
                "approval": "automatic", "quarantine_days": 0, "min_watch_hours": 0,
            }))?;
            match crate::app_updates::create_source(
                axum::extract::State(st.clone()),
                axum::Json(body),
            )
            .await
            {
                Ok(_) => out.push(format!("F-Droid {package}: tracked")),
                Err(e) => out.push(format!("F-Droid {package}: {e:?}")),
            }
        }
    }
    Ok(format!("done: {}", out.join("; ")))
}

/// The demo's library: scripts, web apps, a branch site and app control lists, each through its
/// admin endpoint (validated and audited as an admin's would be). A failure skips that item.
async fn demo_library(st: &AppState) -> anyhow::Result<String> {
    use axum::extract::{Path, State};
    use axum::Json;
    let mut out = vec![];
    for (name, description, platform, interpreter, body) in DEMO_SCRIPTS {
        let b = serde_json::from_value(json!({
            "name": name, "description": description, "platform": platform,
            "interpreter": interpreter, "body": body, "timeout_secs": 300, "note": "Demo script",
        }))?;
        match crate::scripts::create(State(st.clone()), Json(b)).await {
            Ok(_) => out.push(format!("script {name}")),
            Err(e) => out.push(format!("script {name}: {e:?}")),
        }
    }
    for (name, url, category, colour) in DEMO_WEB_APPS {
        let b = serde_json::from_value(json!({
            "name": name, "start_url": url, "category": category, "theme_color": colour,
            "display": "standalone",
        }))?;
        match crate::web_apps::create(State(st.clone()), Json(b)).await {
            Ok(_) => out.push(format!("web app {name}")),
            Err(e) => out.push(format!("web app {name}: {e:?}")),
        }
    }
    let groups = groups::list(&st.pool, st.tenant_id).await?;
    let ids: Vec<uuid::Uuid> = DEMO_SITE
        .1
        .iter()
        .filter_map(|n| groups.iter().find(|g| g.name == *n).map(|g| g.id))
        .collect();
    let b = serde_json::from_value(json!({"name": DEMO_SITE.0, "group_ids": ids}))?;
    match crate::sites::create(State(st.clone()), Json(b)).await {
        Ok(_) => out.push(format!("site {}", DEMO_SITE.0)),
        Err(e) => out.push(format!("site {}: {e:?}", DEMO_SITE.0)),
    }
    // A block list with two well-known entries, and an empty allow list to train.
    let lists = [
        (
            "Blocked tools",
            "windows",
            "block",
            "Programs nobody here needs: remote-control and torrent tools.",
        ),
        (
            "Approved apps (Windows)",
            "windows",
            "allow",
            "Train on the Windows devices, approve what they run, then enforce.",
        ),
        (
            "Approved apps (Linux)",
            "linux",
            "allow",
            "Train on the Linux devices, approve what they run, then enforce.",
        ),
    ];
    for (name, platform, kind, description) in lists {
        let b = serde_json::from_value(json!({
            "name": name, "platform": platform, "kind": kind, "description": description,
        }))?;
        let list = match crate::app_control::create_list(State(st.clone()), Json(b)).await {
            Ok((_, Json(l))) => l,
            Err(e) => {
                out.push(format!("app list {name}: {e:?}"));
                continue;
            }
        };
        out.push(format!("app list {name}"));
        if kind == "block" {
            for (entry, publisher, product) in [
                ("AnyDesk", "philandro Software GmbH", "AnyDesk"),
                ("qBittorrent", "qBittorrent Project", "qBittorrent"),
            ] {
                let b = serde_json::from_value(json!({
                    "name": entry,
                    "match": {"kind": "publisher", "publisher": publisher, "product": product},
                }))?;
                if let Err(e) =
                    crate::app_control::add_entry(State(st.clone()), Path(list.id), Json(b)).await
                {
                    out.push(format!("entry {entry}: {e:?}"));
                }
            }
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
    // The hand-written policies, each on its groups.
    let helpdesk = demo_helpdesk_setting(&settings::load(&st.pool, st.tenant_id).await?);
    for (on, name, description, settings) in demo_custom_policies(&helpdesk) {
        let settings: Vec<Setting> = serde_json::from_value(settings)?;
        let pid = demo_policy(st, name, Some(description), "demo").await?;
        for group in on {
            let Some(g) = groups.iter().find(|g| g.name == *group) else {
                continue;
            };
            match todo.iter_mut().find(|(gid, _)| *gid == g.id) {
                Some((_, list)) => list.push((pid, settings.clone())),
                None => todo.push((g.id, vec![(pid, settings.clone())])),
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
        // Presets are public repositories (the malware scan may send their files).
        mdm_db::app_updates::set_feed_visibility(&mut *tx, st.tenant_id, feed.id, Some("public"))
            .await?;
        audit::append(
            &mut *tx,
            st.tenant_id,
            ACTOR,
            "app_feed.create",
            &format!("app_feed:{}", feed.id),
            json!({"name": feed.name, "kind": feed.kind, "url": feed.url, "preset": p.id, "credential": false,
                   "visibility": "public"}),
        )
        .await?;
        n += 1;
    }
    Ok(n)
}

/// The region's part of the demo, once `locale.region` is set: eight device users drawn at random
/// from the region's people, a company name (`branding.organization`) and the IT helpdesk
/// contact. Returns the outcome recorded for the step.
async fn demo_region_data(st: &AppState, region: &str) -> anyhow::Result<String> {
    use rand::seq::SliceRandom;
    let (code, data) = demo_region(region);
    let (people, company) = {
        let mut rng = rand::thread_rng();
        let people: Vec<(String, String)> = data
            .people
            .choose_multiple(&mut rng, DEMO_DEPARTMENTS.len())
            .cloned()
            .collect();
        let company = data.companies.choose(&mut rng).cloned().unwrap_or_default();
        (people, company)
    };
    let mut tx = st.pool.begin().await?;
    for (key, value) in [
        ("branding.organization", company.as_str()),
        ("helpdesk.name", data.helpdesk.as_str()),
        ("helpdesk.phone", data.phone.as_str()),
        ("helpdesk.email", DEMO_HELPDESK_EMAIL),
        ("helpdesk.url", DEMO_HELPDESK_URL),
        ("helpdesk.hours", data.hours.as_str()),
    ] {
        settings::store(
            &mut tx,
            st.tenant_id,
            key,
            settings::Change::Value(json!(value)),
            ACTOR,
        )
        .await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            ACTOR,
            "setting.changed",
            &format!("setting:{key}"),
            json!({"key": key, "new": value, "demo": true}),
        )
        .await?;
    }
    for (i, ((username, name), department)) in people.iter().zip(DEMO_DEPARTMENTS).enumerate() {
        let email = format!("{username}@example.org");
        let employee_id = format!("DEMO-{:02}", i + 1);
        if let Some(p) = end_users::create(
            &mut tx,
            st.tenant_id,
            &end_users::Fields {
                username,
                display_name: name,
                email: Some(&email),
                department: Some(department),
                employee_id: Some(&employee_id),
                notes: Some("Demo user"),
            },
            ACTOR,
        )
        .await?
        {
            audit::append(
                &mut tx,
                st.tenant_id,
                ACTOR,
                "end_user.create",
                &format!("end_user:{}", p.id),
                json!({"username": username, "demo": true}),
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(format!("added: {code}, {company}"))
}

/// Adds [`DEMO_WAITING`]; a group or person deleted meanwhile is left out.
async fn demo_waiting(st: &AppState) -> anyhow::Result<usize> {
    let mut tx = st.pool.begin().await?;
    for (name, platform, mode, group, employee) in DEMO_WAITING {
        let group_id: Option<uuid::Uuid> = sqlx::query_scalar(
            "SELECT id FROM device_groups WHERE tenant_id = $1 AND name = $2 AND deleted_at IS NULL",
        )
        .bind(st.tenant_id)
        .bind(group)
        .fetch_optional(&mut *tx)
        .await?;
        let user: Option<uuid::Uuid> = sqlx::query_scalar(
            "SELECT id FROM end_users WHERE tenant_id = $1 AND employee_id = $2 LIMIT 1",
        )
        .bind(st.tenant_id)
        .bind(employee)
        .fetch_optional(&mut *tx)
        .await?;
        let id = mdm_db::waiting_devices::create(
            &mut tx,
            st.tenant_id,
            &mdm_db::waiting_devices::NewWaitingDevice {
                name,
                platform,
                management_mode: *mode,
                device_group_id: group_id,
                primary_user_id: user,
                created_by: ACTOR,
            },
        )
        .await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            ACTOR,
            "waiting_device.create",
            &format!("waiting_device:{id}"),
            json!({"name": name, "platform": platform, "device_group_id": group_id, "demo": true}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(DEMO_WAITING.len())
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

    /// Every region the setting `locale.region` offers has demo data with enough people and
    /// companies, unique usernames, and the fallback exists.
    #[test]
    fn every_region_has_demo_data() {
        let codes = demo_region_codes();
        for (code, _) in mdm_db::settings::REGIONS
            .iter()
            .filter(|(c, _)| !c.is_empty())
        {
            assert!(codes.iter().any(|c| c == code), "no demo data for {code}");
        }
        assert_eq!(demo_region("").0, demo_regions().fallback);
        for code in &codes {
            let (_, r) = demo_region(code);
            assert!(
                r.people.len() >= DEMO_DEPARTMENTS.len() + 2,
                "{code}: too few people"
            );
            assert!(r.companies.len() >= 3, "{code}: too few companies");
            let mut names: Vec<_> = r.people.iter().map(|(u, _)| u.as_str()).collect();
            names.sort();
            names.dedup();
            assert_eq!(names.len(), r.people.len(), "{code}: usernames repeat");
            for (u, _) in &r.people {
                assert!(
                    u.bytes().all(|b| b.is_ascii_lowercase() || b == b'.'),
                    "{code}: username {u}"
                );
            }
        }
    }

    /// Every hand-written demo setting passes the schema check publishing makes.
    #[test]
    fn demo_settings_validate() {
        for code in demo_region_codes() {
            let (_, r) = demo_region(&code);
            let helpdesk = json!({"type": "mdm.helpdesk@1", "value": {
                "name": r.helpdesk, "phone": r.phone, "email": DEMO_HELPDESK_EMAIL,
                "website": DEMO_HELPDESK_URL, "hours": r.hours,
            }});
            for (groups, name, _, settings) in demo_custom_policies(&helpdesk) {
                let list: Vec<Setting> = serde_json::from_value(settings).unwrap();
                let want: Vec<mdm_core::Platform> =
                    serde_json::from_value(json!(demo_platforms(groups))).unwrap();
                assert_eq!(
                    want.len(),
                    groups.len(),
                    "{name}: a group without a platform"
                );
                for s in &list {
                    assert_eq!(s.platforms, want, "{name}: {}", s.setting_type);
                    let runs_on = crate::policy::schema_platforms(&s.setting_type).unwrap();
                    assert!(
                        want.iter().all(|p| runs_on.contains(p)),
                        "{name}: {} doesn't run on {want:?}",
                        s.setting_type
                    );
                    crate::policy::validate_setting(s)
                        .unwrap_or_else(|e| panic!("{code} {name}: {e}"));
                }
            }
        }
        for (template, apps) in DEMO_APP_SETS {
            let t = crate::policy::APP_TEMPLATES
                .iter()
                .find(|(id, _)| id == template)
                .unwrap_or_else(|| panic!("no application template {template}"));
            let v: Value = serde_json::from_str(t.1).unwrap();
            for a in *apps {
                assert!(
                    v["apps"].as_array().unwrap().iter().any(|x| x["key"] == *a),
                    "{template}: no app {a}"
                );
            }
        }
    }
}
