// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Global server settings: the registry, validation, storage and a short per-process cache
//! (PLAN.md, Configurable settings -> Global server settings page).
//!
//! Precedence: environment variable (locks the setting) -> value stored for the tenant ->
//! registry default. Every number keeps the value the code used before it became a setting.
//! Keys are never renamed or re-typed (AGENTS.md rule 1): a changed meaning is a new key. Stored
//! keys this release doesn't know are kept and ignored, so a rollback never loses them.
//!
//! Secret settings are sealed by the caller under the KEK (`mdm_signer::Kek::seal`, associated
//! data from [`secret_aad`]) before they reach this module; this module never sees plaintext
//! secrets, never returns them and never writes them to the history.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::{FromRow, PgConnection, PgPool};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Type of a setting's value, with its limits.
#[derive(Debug, Clone, Copy)]
pub enum Kind {
    Integer {
        min: i64,
        max: i64,
        unit: &'static str,
    },
    Boolean,
    /// One of these values, each with a plain-language label.
    Choice(&'static [(&'static str, &'static str)]),
    Text {
        max: usize,
    },
    MultiLine {
        max: usize,
    },
    /// `http://` or `https://`, no credentials in it; empty = unset.
    Url,
    Email,
    /// `#rrggbb`; empty = the theme's own colour.
    Color,
    /// BCP 47 language tag such as `en` or `pt-BR`.
    Language,
    /// Write-only; sealed under the KEK.
    Secret,
    /// Comma-separated IP addresses and CIDR ranges (`crate::bans::AddressRanges`); shown as text.
    AddressList,
}

/// Permission needed to change a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edit {
    /// `setting.edit`: Owner and Admin.
    Admin,
    /// `setting.edit_security`: Owner only (sign-in, vault, signing, outbound proxy).
    Owner,
}

impl Edit {
    pub fn permission(self) -> &'static str {
        match self {
            Edit::Admin => "setting.edit",
            Edit::Owner => "setting.edit_security",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Default {
    Int(i64),
    Bool(bool),
    Str(&'static str),
    /// Secrets: unset.
    None,
}

/// Whether something reads the setting yet.
#[derive(Debug, Clone, Copy)]
pub enum Status {
    /// Takes effect within [`CACHE_TTL`], no restart.
    Live,
    /// Stored and shown, but the work that reads it has not merged yet (what reads it).
    Planned(&'static str),
}

#[derive(Debug, Clone, Copy)]
pub struct Def {
    pub key: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub kind: Kind,
    pub default: Default,
    pub edit: Edit,
    /// Shown before sign-in (`GET /api/v1/auth/branding`).
    pub public: bool,
    /// Environment variable that, when set, wins and locks the setting.
    pub env: Option<&'static str>,
    pub status: Status,
    /// Device-side setting: the field of `mdm.agent_config@1` it fills. Delivered to devices in
    /// the per-group managed policy and can be overridden per device group.
    pub device: Option<&'static str>,
}

/// One choice of a `choice` setting.
#[derive(Debug, Clone, Serialize)]
pub struct ChoiceOption {
    pub value: &'static str,
    pub label: &'static str,
}

/// What kind of value a setting holds, as the console reads it.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum KindView {
    Integer {
        min: i64,
        max: i64,
        unit: &'static str,
    },
    Boolean,
    Choice {
        options: Vec<ChoiceOption>,
    },
    Text {
        max: usize,
        /// Names something the server knows (`pick_of`): the console offers a list instead of a
        /// text field. The value stays text.
        #[serde(skip_serializing_if = "Option::is_none")]
        pick: Option<&'static str>,
    },
    Multiline {
        max: usize,
    },
    Url,
    Email,
    Color,
    Language,
    Secret,
}

/// What a text setting names, so the console can offer a list of it (`console/src/pickSources.ts`):
/// `device_group` (the group's name; its ID works too), `device_group_id` or `time_zone` (IANA).
fn pick_of(key: &str) -> Option<&'static str> {
    match key {
        "agent_updates.trial_group"
        | "app_rollout.trial_group"
        | "os_update_rollout.trial_group" => Some("device_group"),
        "locale.time_zone" => Some("time_zone"),
        k if k.starts_with("enrollment.android_group.") => Some("device_group_id"),
        _ => None,
    }
}

/// A setting as the registry describes it.
#[derive(Debug, Clone, Serialize)]
pub struct Description {
    pub key: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub kind: KindView,
    pub default: Value,
    pub edit_permission: &'static str,
    pub public: bool,
    pub secret: bool,
    pub env: Option<&'static str>,
    /// `live`, or `planned` until the code that reads it lands (`used_by` names it).
    pub status: &'static str,
    pub used_by: Option<&'static str>,
    /// A device-side setting (a field of `mdm.agent_config@1`).
    pub device: bool,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Category {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// lucide icon name for the console.
    pub icon: &'static str,
}

pub const CATEGORIES: &[Category] = &[
    Category { id: "sign_in", title: "Sign-in and sessions", description: "How console sign-in works for local accounts and single sign-on. The bootstrap token always works, whatever these say.", icon: "log-in" },
    Category { id: "user_signin", title: "Device user sign-in", description: "Device users signing in on enrolled devices with their MyDM username and password (setting types desktop.user_signin@1 and android.user_signin@1).", icon: "log-in" },
    Category { id: "web_sso", title: "Single sign-on for web apps", description: "MyDM as the identity provider of the organisation's web apps (OpenID Connect): device users sign in once at /sso/ with their MyDM password, a second factor or an upstream identity provider, and every app registered under Settings, SSO apps signs them in. Off by default; while off the /sso/ addresses don't answer.", icon: "key-round" },
    Category { id: "user_sync", title: "Settings sync", description: "People syncing their credentials and settings between their own devices, end-to-end encrypted with a password only they know (setting types desktop.user_sync@1 and android.user_sync@1). The server stores only ciphertext; these limits are what it can check. A device group or one person can have their own storage limit on the group's or person's page.", icon: "refresh-cw" },
    Category { id: "user_groups", title: "User groups", description: "Policies that follow a person to all their devices (Device users, Groups): who may change what a person's devices get, and how long groups from the identity provider count.", icon: "users" },
    Category { id: "vault", title: "Credential vault", description: "Viewing escrowed admin passwords and BitLocker recovery keys, and how long their history is kept.", icon: "vault" },
    Category { id: "scripts", title: "Scripts", description: "Running commands and scripts on devices: approvals, limits and how long output is kept.", icon: "terminal" },
    Category { id: "admin_access", title: "Temporary admin rights", description: "How device users' requests for temporary admin rights are decided and limited.", icon: "shield-check" },
    Category { id: "signing", title: "Signing and certificates", description: "Default lifetimes for new online signing keys and device certificates. Existing keys and certificates keep theirs.", icon: "key-round" },
    Category { id: "code_signing", title: "Code signing", description: "Windows programs (EXE) and installers (MSI) uploaded to the app catalog without a signature are signed with a certificate from the code-signing CA under the MyDM root, and time-stamped, so Windows shows your organization as their publisher and installs them under rules that require signed software. Needs the code-signing CA (Certificate authorities). Files that are signed already are never changed.", icon: "key-round" },
    Category { id: "enrollment", title: "Enrollment and devices", description: "Defaults for new enrollment tokens and commands, how often devices check in, and upload limits.", icon: "smartphone" },
    Category { id: "android_groups", title: "Android groups by mode", description: "The device group an Android phone joins by its management mode when its QR code or link names no group.", icon: "smartphone" },
    Category { id: "branding", title: "Branding", description: "Name, colour and sign-in message of the console.", icon: "palette" },
    Category { id: "helpdesk", title: "Helpdesk", description: "Who users contact for help. Shown on the console sign-in page. Devices show the contact from the setting Helpdesk details in their policy.", icon: "life-buoy" },
    Category { id: "language", title: "Language", description: "Default language for the console and device screens.", icon: "languages" },
    Category { id: "network", title: "Internet access", description: "Outbound proxy for the parts of the server that may reach the internet (staging feeds, optional AMAPI). Devices never use it.", icon: "globe" },
    Category { id: "server_access", title: "Devices: reaching MyDM", description: "The built-in policy MyDM connection on every device group keeps the agent able to reach MyDM through any firewall other policies set: outbound only, only to MyDM's own addresses. Here you choose where those addresses come from, and add hosts entries or routes where the network needs them.", icon: "shield" },
    Category { id: "agent_timing", title: "Devices: agent timing", description: "How often agents check in, retry and put changed settings back, and the offline unlock limits. Set here for every device; a device group can have its own values below. Delivered to devices in a signed policy (Settings: <group>).", icon: "timer" },
    Category { id: "ports", title: "Devices: incoming ports", description: "Devices list the ports they listen on. They train first: they record which ports are used and close nothing. Then you close ports per device group, and policies with port exceptions open the ones you need.", icon: "shield" },
    Category { id: "approvals", title: "Changes and approvals", description: "How changes to these settings are made.", icon: "shield-check" },
    Category { id: "updates", title: "App updates", description: "Rules for apps tracked from feeds. The approval rule reaches every app that follows it; the other values are given to apps when they are added.", icon: "refresh-cw" },
    Category { id: "windows_update", title: "Windows Update server", description: "Where Windows PCs get Windows updates: MyDM's built-in WSUS function, your own WSUS server, or as each PC is set up. The choice reaches every device group in its Settings policy; a policy with its own Windows Update from the MDM setting wins for its groups.", icon: "server" },
    Category { id: "os_catalog", title: "Windows update catalog", description: "Microsoft's offline catalog of Windows updates (wsusscn2.cab, about 700 MB): how often staging downloads it and MyDM imports it. It needs the staging service; without it, upload the file instead, below.", icon: "database" },
    Category { id: "drivers", title: "Driver updates", description: "Driver updates for Windows devices: staging looks up the hardware devices report in the Microsoft Update Catalog, and keeps a copy of approved drivers for devices to install. Devices never contact Microsoft for drivers.", icon: "cpu" },
    Category { id: "agent_source", title: "Agent packages", description: "Where the server gets Windows and Linux agent packages it doesn't have yet. Packages are downloaded only when first needed (a device, an install script or a signed release asks for one), and only when their hash matches the publisher's signed index.", icon: "package" },
    Category { id: "agent_updates", title: "Agent updates", description: "How devices take new signed agent releases. Each device group can have its own mode, delay and pinned version on the Updates page.", icon: "download" },
    Category { id: "app_rollout", title: "App deployment", description: "How an approved app version reaches device groups: a trial group first, an A/B test on a share of the groups, Promote by hand, then gradual stages. Without these, every group whose rules allow it gets the version at once, as before. Rolling out from the App updates page by hand skips them.", icon: "package-check" },
    Category { id: "os_update_rollout", title: "Windows update deployment", description: "How an approved Windows update reaches devices through the built-in WSUS endpoint: a trial group first, an A/B test on a share of the devices, Promote by hand, then gradual stages. Without these, every approved device gets it at once, as before.", icon: "shield-check" },
    Category { id: "server_updates", title: "Server updates", description: "Updating the server means running a newer container image. A small updater on the container host carries it out: it backs up the database, pulls the image by digest, restarts and goes back to the old image if the new one doesn't start.", icon: "server" },
    Category { id: "app_control", title: "App control", description: "Application allow and block lists: how long training data and events are kept, when switching to enforce warns, and how long users' approval requests wait.", icon: "shield-ban" },
    Category { id: "scan", title: "Malware scan", description: "Staging scans every package it converts with ClamAV (a clamd you run) and/or VirusTotal before a version can be approved. Private feeds (with a credential or on an intranet address) only ever send VirusTotal the file's hash.", icon: "shield-ban" },
    Category { id: "web_apps", title: "Web apps", description: "Web sites installed on devices as apps (Apps, Web apps): which addresses they may use.", icon: "globe" },
    Category { id: "app_icons", title: "App icons", description: "Icons of apps, read in the background from the packages on this server and from the feeds, kept in every size in the database.", icon: "package" },
    Category { id: "content", title: "Content storage", description: "How the server keeps the packages devices download: stored in the content store, or (pass-through) checked once and then streamed from where they came from.", icon: "hard-drive" },
    Category { id: "backup", title: "Backups", description: "Nightly encrypted backups of the database and the content store to MDM_BACKUP_DIR, encrypted to the offline keys in MDM_BACKUP_RECIPIENTS.", icon: "archive" },
    Category { id: "cleanup", title: "Cleanup", description: "The nightly cleanup of replaced Windows updates, old app versions and files nothing uses any more.", icon: "trash-2" },
    Category { id: "storage", title: "Storage budget", description: "How much of the content volume the MDM's files may take. Checked every hour: from the start mark, files nothing uses any more go first, oldest first, until usage is back at the stop mark. The Storage panel below shows what is used and by what.", icon: "hard-drive" },
    Category { id: "syslog", title: "Log forwarding", description: "Sends the audit log to a syslog server or SIEM on your network as it is written.", icon: "send" },
    Category { id: "protection", title: "Unrecognised traffic and bans", description: "Callers without a credential get no answer (or a bare 404, see below) on everything but sign-in, discovery, enrollment and the other public paths. These limits count per client address; going over a sign-in or enrollment limit, or probing, bans the address (each repeat bans twice as long). Banned clients are listed below.", icon: "shield-check" },
    Category { id: "sizing", title: "Server sizing", description: "What this server has to work with. The sizing panel below compares it with the memory, disk and network each feature needs and recommends which to turn on or off. Leave a speed at 0 to use what the server measures.", icon: "gauge" },
];

const PORT_MODES: &[(&str, &str)] = &[
    ("off", "Only list ports"),
    ("train", "Train: record use, close nothing"),
    (
        "enforce",
        "Closed, except where a policy makes an exception",
    ),
];
const SSO_MODES: &[(&str, &str)] = &[
    ("off", "Off"),
    ("upstream", "From your identity provider"),
    ("mydm", "MyDM is the identity provider"),
];

const REPLACE_APPROVAL: &[(&str, &str)] =
    &[("off", "Off"), ("required", "A second admin approves")];

const SSO_PROTOCOLS: &[(&str, &str)] = &[("oidc", "OpenID Connect")];

const SSO_SIGNIN: &[(&str, &str)] = &[
    ("local", "MyDM password"),
    ("upstream", "Upstream identity provider"),
    ("both", "Both"),
];

const SSO_SECOND_FACTOR: &[(&str, &str)] = &[
    ("off", "Off"),
    ("optional", "When the person has one"),
    ("required", "Required"),
];

/// Countries and regions for `locale.region` (ISO 3166-1 alpha-2). Empty: not set yet, the
/// console sets it from the first admin's browser. Demo mode has people, companies and a helpdesk
/// number for each (schema/demo/regions.json; mdm-api's `every_region_has_demo_data`).
pub const REGIONS: &[(&str, &str)] = &[
    ("", "Not set: detect from the first admin's browser"),
    ("AU", "Australia"),
    ("CA", "Canada"),
    ("CN", "China"),
    ("FR", "France"),
    ("DE", "Germany"),
    ("HK", "Hong Kong"),
    ("ID", "Indonesia"),
    ("IE", "Ireland"),
    ("JP", "Japan"),
    ("MY", "Malaysia"),
    ("SG", "Singapore"),
    ("KR", "South Korea"),
    ("SE", "Sweden"),
    ("TW", "Taiwan"),
    ("GB", "United Kingdom"),
    ("US", "United States"),
];

const CODESIGN_KEY_FAMILY: &[(&str, &str)] = &[
    ("auto", "RSA once its CA is in use, else ECDSA"),
    ("ecdsa", "ECDSA"),
];
const CODESIGN_TIMESTAMP: &[(&str, &str)] = &[
    ("local", "MyDM's own time-stamping authority"),
    (
        "url",
        "The server below (MyDM's own if it can't be reached)",
    ),
    ("off", "Off"),
];

const PASS_THROUGH: &[(&str, &str)] = &[
    (
        "off",
        "Off: every file is stored (switched on by itself when space runs low, see below)",
    ),
    ("on", "On: stream feed packages and drivers from upstream"),
];

const SYSLOG_TRANSPORTS: &[(&str, &str)] = &[
    (
        "tls",
        "TLS: encrypted, and the log server's certificate is checked",
    ),
    ("tcp", "TCP: anyone on the way can read the entries"),
    (
        "udp",
        "UDP: anyone on the way can read the entries, and lost ones go unnoticed",
    ),
];
const SYSLOG_FORMATS: &[(&str, &str)] = &[
    ("rfc5424_json", "JSON"),
    ("rfc5424_cef", "CEF (Common Event Format)"),
];
const SCAN_MODE: &[(&str, &str)] = &[
    ("off", "Off: packages are not scanned"),
    (
        "warn",
        "Warn: a detection is a review note; the version can still be approved",
    ),
    ("block", "Block: a detected version is rejected"),
];

/// `server_access.mode`: where the addresses of the policy MyDM connection come from.
const SERVER_ACCESS_MODES: &[(&str, &str)] = &[
    ("dynamic", "Resolved by the server and on each device"),
    ("pinned", "Only the pinned addresses"),
    ("both", "Pinned addresses and what the names resolve to"),
];

const APPROVAL: &[(&str, &str)] = &[
    ("manual", "An admin approves every new version"),
    ("automatic", "Approved automatically after the quarantine"),
    (
        "after_history",
        "Approved automatically once enough earlier versions were approved by a person",
    ),
];

/// PCs get Windows updates and drivers from the organization's own WSUS server
/// (`windows_update.source` = `wsus`; owner, 13 Dec 2026): approvals are made there, so MyDM
/// neither downloads the update catalog nor looks up, downloads or approves updates and drivers.
pub fn own_wsus(values: &Values) -> bool {
    values.str("windows_update.source") == "wsus"
}

const WINDOWS_UPDATE_SOURCES: &[(&str, &str)] = &[
    (
        "unmanaged",
        "Not managed: PCs keep their own Windows Update settings",
    ),
    ("mydm", "MyDM's built-in WSUS function"),
    ("wsus", "Your own WSUS server"),
];
const WINDOWS_UPDATE_INSTALL: &[(&str, &str)] = &[
    (
        "automatic",
        "Download and install automatically at the scheduled hour",
    ),
    (
        "download_notify",
        "Download automatically, let the user install",
    ),
    ("notify", "Tell the user, let them download and install"),
];
const OS_CATALOG_MODES: &[(&str, &str)] =
    &[("automatic", "On a schedule"), ("manual", "Only by hand")];
const STORAGE_MODES: &[(&str, &str)] = &[
    ("report", "Report only"),
    ("prune", "Delete unused files, oldest first"),
];

const QUIET_ANSWERS: &[(&str, &str)] = &[
    ("drop", "No answer: close the connection"),
    ("not_found", "A bare 404 with no body"),
];

const ROLLOUT_MODES: &[(&str, &str)] = &[
    (
        "automatic",
        "Every new release, after the delay, spread over the rollout days",
    ),
    ("manual", "Only versions sent with Update now"),
    ("paused", "No new versions, not even Update now"),
];

const SERVER_UPDATE_MODES: &[(&str, &str)] = &[
    ("manual", "An Owner starts each update with Update now"),
    (
        "automatic",
        "Approved automatically at the hour below once a new image is listed",
    ),
];

const fn def(
    key: &'static str,
    category: &'static str,
    title: &'static str,
    description: &'static str,
    kind: Kind,
    default: Default,
    edit: Edit,
) -> Def {
    Def {
        key,
        category,
        title,
        description,
        kind,
        default,
        edit,
        public: false,
        env: None,
        status: Status::Live,
        device: None,
    }
}

const fn device(mut d: Def, field: &'static str) -> Def {
    d.device = Some(field);
    d
}

const fn int(min: i64, max: i64, unit: &'static str) -> Kind {
    Kind::Integer { min, max, unit }
}

const fn public(mut d: Def) -> Def {
    d.public = true;
    d
}

const fn env(mut d: Def, var: &'static str) -> Def {
    d.env = Some(var);
    d
}

const fn planned(mut d: Def, by: &'static str) -> Def {
    d.status = Status::Planned(by);
    d
}

/// Every server setting. Order is the order on the console page.
pub const REGISTRY: &[Def] = &[
    // Sign-in and sessions
    def("auth.session_hours", "sign_in", "Session length", "How long a console sign-in lasts before the admin must sign in again.", int(1, 168, "hours"), Default::Int(12), Edit::Owner),
    def("auth.idle_minutes", "sign_in", "Idle timeout", "Sign an admin out after this long without using the console (clicks, typing, scrolling in any of its tabs; the console's own refreshes don't count). 0 turns it off.", int(0, 1440, "minutes"), Default::Int(30), Edit::Owner),
    def("auth.idle_warn_minutes", "sign_in", "Sign-out warning", "How long before an automatic sign-out the console warns, so the admin can stay signed in (idle timeout) or save their work (session length).", int(1, 60, "minutes"), Default::Int(2), Edit::Owner),
    def("auth.password_min_length", "sign_in", "Minimum password length", "For local console accounts, checked when a password is set or reset.", int(8, 128, "characters"), Default::Int(10), Edit::Owner),
    def("auth.lockout_failures", "sign_in", "Failed sign-ins before lockout", "Wrong passwords or codes in a row before a local account is locked.", int(3, 100, "attempts"), Default::Int(10), Edit::Owner),
    def("auth.lockout_minutes", "sign_in", "Lockout duration", "How long a locked local account stays locked.", int(1, 1440, "minutes"), Default::Int(15), Edit::Owner),
    def("auth.step_up_minutes", "sign_in", "Second-factor confirmation window", "How long a fresh second-factor check counts for viewing a password or recovery key (used once).", int(1, 15, "minutes"), Default::Int(5), Edit::Owner),
    def("auth.impersonation_minutes", "sign_in", "Sign in as another account: at most", "How long an Owner or Admin can use the console with another account's rights before returning to their own account by itself. 0 turns signing in as another account off.", int(0, 480, "minutes"), Default::Int(60), Edit::Owner),
    def("auth.break_glass_max_age_days", "sign_in", "Emergency account: replace the password after", "The console reminds Owners to replace the emergency account's printed password once it is older than this. 0 turns the reminder off; the password itself never runs out.", int(0, 3650, "days"), Default::Int(365), Edit::Owner),
    def("auth.require_second_factor", "sign_in", "Require two-step sign-in", "Local console accounts must set up a second step (authenticator app, hardware token or security key) at their first sign-in. Off: they may skip it and set it up later under Your account, or choose not to be asked again; every skip is in the audit log. While this is on, that choice doesn't count. Accounts that have a second step always use it, and accounts that must use a security key can never skip.", Kind::Boolean, Default::Bool(true), Edit::Owner),
    def("auth.command_line_sign_in", "sign_in", "Sign in the command line from the console", "People can sign in mydmctl by approving it in the console (mydmctl login --sso). The command line then has their own role and device groups for the session length. Off: mydmctl signs in with a password and second step, or with an API token; command lines that are signed in stay signed in.", Kind::Boolean, Default::Bool(true), Edit::Owner),
    // MyDM as an identity provider for web apps (docs/design/identity-sso-and-sign-in-security.md)
    def("sso.mode", "web_sso", "Single sign-on source", "Where the organisation's web apps get single sign-on. Off: MyDM offers none. Upstream: from your own identity provider (apps are registered there; MyDM's SSO addresses stay off). MyDM: MyDM is the identity provider (apps are registered under SSO apps). Turning MyDM off ends every SSO session and revokes every token; registered apps are kept.", Kind::Choice(SSO_MODES), Default::Str("off"), Edit::Owner),
    def("sso.protocols", "web_sso", "Protocols", "Which protocols MyDM's SSO offers apps. SAML follows in a later release.", Kind::Choice(SSO_PROTOCOLS), Default::Str("oidc"), Edit::Owner),
    def("sso.user_signin", "web_sso", "How people sign in", "MyDM password: device users' MyDM password (the one they use on devices). Upstream: only through the identity provider set up under Single sign-on. Both: either.", Kind::Choice(SSO_SIGNIN), Default::Str("local"), Edit::Owner),
    def("sso.second_factor", "web_sso", "Second factor", "Off: the password is enough (apps can still require one). Optional: asked when the person has one (authenticator app, hardware token, recovery code or browser passkey). Required: people without one can't sign in to apps until they add one on a device.", Kind::Choice(SSO_SECOND_FACTOR), Default::Str("optional"), Edit::Owner),
    def("sso.session_idle_hours", "web_sso", "Session idle timeout", "An SSO session ends after this long without a sign-in to any app. A managed device's session ends after this long without a word from the device.", int(1, 72, "hours"), Default::Int(8), Edit::Owner),
    def("sso.session_max_hours", "web_sso", "Session length", "A browser's SSO session ends this long after the sign-in, whatever happens. On a managed device with silent sign-in the browser then gets a new one without asking, as long as the person is signed in to the device.", int(1, 720, "hours"), Default::Int(24), Edit::Owner),
    def("sso.upstream_new_people", "web_sso", "Add people from the identity provider", "A person who signs in through the upstream identity provider and isn't a device user yet is added as one. Off: only people already linked to it (for example through the sign-in broker) can sign in that way.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def("sso.device_signin", "web_sso", "Sign in silently on managed devices", "People signed in to a managed device's operating system are signed in to SSO apps in its browsers without a prompt (contract section 41). Also needs MDM_SSO_DEVICE_URL and a policy with \"Sign in to work apps with the device\". Turning it off ends these sessions and revokes their certificates.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    // Device user sign-in (PLAN.md, User sign-in on enrolled devices and kiosk hardening)
    def("user_signin.password_min_length", "user_signin", "Minimum device user password length", "Checked when an admin sets a device user's password and when a person picks a new one on a device.", int(8, 128, "characters"), Default::Int(12), Edit::Owner),
    def("user_signin.lockout_failures", "user_signin", "Wrong passwords before lockout", "Wrong passwords in a row, on any device, before a device user is locked.", int(3, 100, "attempts"), Default::Int(10), Edit::Owner),
    def("user_signin.lockout_minutes", "user_signin", "Lockout duration", "How long a locked device user stays locked.", int(1, 1440, "minutes"), Default::Int(15), Edit::Owner),
    def("user_signin.device_failures_per_hour", "user_signin", "Wrong sign-ins per device per hour", "After this many failed sign-ins from one device in an hour (any username), the device must wait, so it can't try many accounts.", int(5, 1000, "attempts"), Default::Int(20), Edit::Owner),
    // Settings sync (docs/design/user-settings-sync.md, "Size limits")
    def("user_sync.max_mb_per_user", "user_sync", "Storage per person", "How much encrypted data each person may store. A device group or one person can have their own value; a person gets their own value, else the largest of their devices' groups, else this. Lowering it keeps what people stored but refuses growth until they are under it.", int(0, 1024, "MB"), Default::Int(10), Edit::Admin),
    def("user_sync.max_total_gb", "user_sync", "Storage for everyone", "When everyone's sync data together reaches this, uploads that grow anyone's data are refused (shrinking and deleting still work). 0 = no limit but the disk.", int(0, 100_000, "GB"), Default::Int(0), Edit::Admin),
    def("user_sync.max_item_kb", "user_sync", "Largest item", "Largest single encrypted item (a credential, a settings file, a KeePass database, a picture).", int(16, 16_384, "KB"), Default::Int(256), Edit::Admin),
    def("user_sync.max_batch_kb", "user_sync", "Largest upload", "Most data one upload from a device may carry; devices split larger changes.", int(256, 16_384, "KB"), Default::Int(2048), Edit::Admin),
    def("user_sync.max_items_per_user", "user_sync", "Items per person", "Most items (and deletions still kept) one person may have.", int(100, 1_000_000, "items"), Default::Int(50_000), Edit::Admin),
    def("user_sync.tombstone_days", "user_sync", "Keep deletions for", "A deleted item is kept as a marker this long so every device removes it too. A device that was away longer compares everything when it comes back.", int(7, 3650, "days"), Default::Int(90), Edit::Admin),
    def("user_sync.kdf_memory_mb", "user_sync", "Key derivation memory", "Memory each device spends turning a person's sync password into a key (Argon2id) when it makes a new vault or the password changes. More is harder to guess offline but slower on small devices. Existing vaults keep theirs until their next password change.", int(64, 1024, "MB"), Default::Int(128), Edit::Owner),
    // User groups (docs/design/user-groups.md)
    def(crate::user_groups::HELPDESK_SETTING, "user_groups", "Helpdesk may change who gets a user group's policies", "Assigning a device to a person whose user groups carry policies, or adding people to such a group, changes what the device gets. Off: that also needs the permission to assign policies to groups, which Helpdesk doesn't have.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def(crate::user_groups::MAX_AGE_SETTING, "user_groups", "Groups from the identity provider count for", "MyDM learns a person's groups at their sign-in, and from Microsoft Entra ID also with the daily check. With a limit, groups that neither confirmed for this long stop counting, and the person's devices lose what those groups gave them until the next sign-in. People added by hand stay. 0: they always count.", int(0, 3650, "days"), Default::Int(0), Edit::Owner),
    def(crate::directory_check::SETTING, "user_groups", "Check groups at Microsoft Entra ID every day", "Asks Microsoft Graph once a day which groups each device user is in, so leaving or joining a group counts before the person signs in again. Somebody the directory no longer knows is in no group. Needs single sign-on with Microsoft Entra ID, and an app registration that may read group memberships (GroupMember.Read.All, and User.Read.All to see disabled accounts).", Kind::Boolean, Default::Bool(false), Edit::Owner),
    // Devices: agent timing (mdm.agent_config@1, delivered in the per-group managed policy)
    device(def("agent.poll_interval_secs", "agent_timing", "Check-in interval", "How often agents sync when push isn't connected. Push delivers changes in seconds anyway.", int(60, 3600, "seconds"), Default::Int(300), Edit::Admin), "poll_interval_secs"),
    device(def("agent.backoff_start_secs", "agent_timing", "First retry after", "After a failed sync; doubles with every further failure.", int(30, 600, "seconds"), Default::Int(60), Edit::Admin), "backoff_start_secs"),
    device(def("agent.backoff_cap_secs", "agent_timing", "Longest retry wait", "Phones on battery wait up to this long; desktops retry at least every 15 minutes.", int(3600, 1_209_600, "seconds"), Default::Int(259_200), Edit::Admin), "backoff_cap_secs"),
    device(def("agent.drift_check_secs", "agent_timing", "Re-check settings every", "How often settings changed on the device are put back, even offline.", int(300, 86400, "seconds"), Default::Int(900), Edit::Admin), "drift_check_secs"),
    device(def("agent.unlock_challenge_minutes", "agent_timing", "Unlock challenge valid for", "How long an offline unlock challenge shown on a device stays valid.", int(5, 60, "minutes"), Default::Int(15), Edit::Admin), "unlock_challenge_minutes"),
    device(def("agent.unlock_failures_before_lockout", "agent_timing", "Wrong unlock codes before a delay", "Wrong offline unlock codes in a row before the device makes the user wait.", int(3, 10, "attempts"), Default::Int(5), Edit::Admin), "unlock_failures_before_lockout"),
    device(def("agent.mqtt_port", "agent_timing", "Push port (MQTT)", "The port devices reach the push broker on. Change it only when the server's 8883 is mapped to another port outside (Docker, firewall, proxy); devices then connect there. Agents too old for this setting keep using 8883 and poll when it is closed.", int(1, 65535, "port"), Default::Int(8883), Edit::Admin), "mqtt_port"),
    device(def("agent.safe_apply_minutes", "agent_timing", "Undo service changes after losing contact for", "If a Windows or Linux device can't reach the server for this long after a service setting changed it, the agent puts the service back (contract §26, §52). 0 turns this off.", int(0, 1440, "minutes"), Default::Int(30), Edit::Admin), "safe_apply_minutes"),
    device(def("agent.dns_memory_minutes", "agent_timing", "Remember a device address without a DNS record for", "When the device address (mydm-device.<console name>) has no DNS record, agents connect to the console's name instead and remember the missing record this long, so they skip that lookup. 0 looks it up for every connection. A record added later is used once this time has passed.", int(0, 1440, "minutes"), Default::Int(60), Edit::Admin), "dns_memory_minutes"),
    device(def("inventory.games", "agent_timing", "Report installed games", "Windows, Linux and Android devices list the games that Steam, Epic Games, GOG, the Xbox app and Android have installed (Apps, Games). The device shows its people that games are reported. Personal phones never report them.", Kind::Boolean, Default::Bool(false), Edit::Admin), "report_games"),
    device(def("ports.hardening", "ports", "Incoming ports", "What Windows and Linux devices do about incoming connections. Train: nothing is closed, and devices record which ports are used, by which program and from which networks. Closed: every incoming connection is dropped unless a policy with port exceptions allows it. Devices always reach MyDM, because outgoing connections aren't touched. Turn closing on per device group, after checking the proposed exceptions under Security, Listening ports.", Kind::Choice(PORT_MODES), Default::Str("train"), Edit::Admin), "port_hardening"),
    def("ports.training_days", "ports", "Train for", "How long a device group should train before you close its ports. MyDM shows when a group is ready; it never closes ports by itself.", int(1, 90, "days"), Default::Int(14), Edit::Admin),
    // Changes and approvals
    def("admin_access.two_admin", "admin_access", "Two-admin approval of admin rights", "A request for temporary admin rights, and an admin's own grant from the console, needs the approval of two different admins before the device is told. The first approval keeps the request waiting.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def("admin_access.max_open_per_device", "admin_access", "Waiting requests per device", "More requests from one device while this many still wait are refused at once (the user is told).", int(1, 50, "requests"), Default::Int(5), Edit::Admin),
    def("admin_access.max_per_day", "admin_access", "Requests per device per day", "Requests from one device beyond this many in 24 hours are refused at once (the user is told).", int(1, 500, "requests"), Default::Int(20), Edit::Admin),
    // Remote commands and scripts (docs/design/remote-commands-and-scripts.md)
    def("scripts.two_admin", "scripts", "Two-admin approval of scripts", "Every new script version, and every command typed into Run command, needs the approval of a different admin before it can run or go into a policy.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def("scripts.adhoc_enabled", "scripts", "Allow free commands", "Admins with the permission may type and run a command that is not in the script library. Off: only library scripts run.", Kind::Boolean, Default::Bool(true), Edit::Owner),
    def("scripts.command_expiry_hours", "scripts", "On-demand runs expire after", "A run a device has not picked up by then never runs.", int(1, 168, "hours"), Default::Int(24), Edit::Admin),
    def("scripts.output_retention_days", "scripts", "Keep script output for", "Output of runs is deleted after this long; the run itself, its exit code and the audit entries stay.", int(1, 3650, "days"), Default::Int(90), Edit::Admin),
    def("scripts.max_group_run_devices", "scripts", "Devices per group run", "A run on a group with more matching devices than this is refused; pick a smaller group.", int(1, 100_000, "devices"), Default::Int(5000), Edit::Admin),
    def("scripts.max_runs_per_device_hour", "scripts", "On-demand runs per device per hour", "More on-demand runs on one device within an hour are refused.", int(1, 1000, "runs"), Default::Int(60), Edit::Admin),
    def("settings.two_admin", "approvals", "Two-admin approval for security settings", "A change to an Owner-only setting (sign-in, vault, signing, proxy) waits until a different Owner approves it. Turning this off needs that approval too. Needs at least two Owners, or an Owner and the bootstrap token.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def("settings.request_hours", "approvals", "Change requests expire after", "An unapproved settings change request is closed after this long.", int(1, 168, "hours"), Default::Int(24), Edit::Owner),
    def("keys.two_admin", "approvals", "Two-admin approval of key operations", "Making, activating and retiring signing keys, publishing a key manifest, and adding, switching, retiring or withdrawing certificate authorities waits until a different Owner approves it. Revoking a key or authority because it leaked still happens at once. Turn it on after key setup is complete and with at least two Owner accounts; turning it off needs another Owner's approval while there is one.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def("keys.request_hours", "approvals", "Key requests expire after", "A key operation nobody has approved by then is never done.", int(1, 168, "hours"), Default::Int(24), Edit::Owner),
    def("roles.two_admin", "approvals", "Two-admin approval of roles and accounts", "Changing a custom role, making an account or API token, giving an account more rights and changing single sign-on wait until a different Owner approves them. Taking rights away is done at once. Turning this off needs that approval too, unless you are the only Owner. Needs two Owner accounts. Make the emergency account first: it can't be made while this is on.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def("roles.request_hours", "approvals", "Role and account requests expire after", "A request for a role or account that nobody approved is closed after this long.", int(1, 168, "hours"), Default::Int(24), Edit::Owner),
    // Credential vault
    env(def("vault.approval_required", "vault", "Four-eyes approval for viewing", "Every password or recovery key view needs a request approved by a different admin.", Kind::Boolean, Default::Bool(false), Edit::Owner), "MDM_VAULT_APPROVAL"),
    def("vault.request_hours", "vault", "View requests expire after", "An unanswered view request is closed after this long.", int(1, 168, "hours"), Default::Int(24), Edit::Owner),
    def("vault.approval_minutes", "vault", "Approved view must be used within", "An approved request can be used once within this time.", int(5, 1440, "minutes"), Default::Int(60), Edit::Owner),
    def("password_reset.admin_approval", "vault", "Second admin for administrator accounts", "Resetting the password of a local administrator account waits until a different admin approves it. Accounts of ordinary people are reset at once.", Kind::Boolean, Default::Bool(true), Edit::Owner),
    def("password_reset.valid_hours", "vault", "Temporary passwords work for", "When nobody changes a temporary password in this time, the device replaces it with one nobody knows.", int(1, 168, "hours"), Default::Int(24), Edit::Owner),
    env(def("vault.retention_days", "vault", "Keep password history for", "Older versions are pruned at the next escrow, except the current one, the one a restored device holds and the newest few. At least the longest VM snapshot or backup retention.", int(1, 36500, "days"), Default::Int(365), Edit::Owner), "MDM_VAULT_RETENTION_DAYS"),
    env(def("vault.keep_min", "vault", "Always keep at least", "Newest versions per account that are never pruned.", int(1, 1000, "versions"), Default::Int(10), Edit::Owner), "MDM_VAULT_KEEP_MIN"),
    // Signing and certificates
    def("signing.policy_key_days", "signing", "Policy key lifetime", "Default lifetime of a new online policy signing key.", int(30, 3650, "days"), Default::Int(730), Edit::Owner),
    def("signing.command_key_days", "signing", "Command key lifetime", "Default lifetime of a new online command signing key.", int(30, 3650, "days"), Default::Int(365), Edit::Owner),
    def("pki.ca_warn_days", "signing", "Warn before a certificate authority ends", "Everyone who can see the keys (permission key.view) gets a warning on every page once the root CA or an intermediate in use ends within this time. Replacing a root takes devices time to learn the next one, so warn early.", int(7, 1095, "days"), Default::Int(180), Edit::Admin),
    def("pki.cert_warn_days", "signing", "Certificates ending soon", "Certificate health counts device, edge and staging certificates that end within this time as ending soon. Agents renew theirs at 70 % of the lifetime, so these are mostly devices that have been offline long.", int(1, 365, "days"), Default::Int(30), Edit::Admin),
    def("pki.key_warn_days", "signing", "Warn before a signing key ends", "Certificate health and the home page warn everyone who can see the keys (permission key.view) once an active policy, command, release or vault key or a trust root ends within this time. Replacing one needs a key manifest signed offline, so warn early.", int(7, 730, "days"), Default::Int(60), Edit::Admin),
    def("pki.kek_max_age_days", "signing", "Replace the key-encryption key after", "The home page and Signing keys remind everyone who can see the keys once the first key in MDM_KEK has been in use this long. Counted from when this server first saw it. 0 turns the reminder off.", int(0, 3650, "days"), Default::Int(365), Edit::Admin),
    def("pki.backup_key_max_age_days", "signing", "Replace the backup key after", "The same reminder for each key in MDM_BACKUP_RECIPIENTS. 0 turns the reminder off.", int(0, 3650, "days"), Default::Int(1095), Edit::Admin),
    def("pki.proxy_key_max_age_days", "signing", "Replace the reverse proxy key after", "The same reminder for each key in MDM_DEVICE_PROXY_KEYS. 0 turns the reminder off.", int(0, 3650, "days"), Default::Int(365), Edit::Admin),
    def("pki.diagnostics_key_max_age_days", "signing", "Replace diagnostics keys after", "The same reminder for each key in MDM_DIAGNOSTIC_KEYS. 0 turns the reminder off.", int(0, 3650, "days"), Default::Int(365), Edit::Admin),
    def("pki.feed_key_max_age_days", "signing", "Replace the feed-credential key after", "The same reminder for the key in MDM_FEED_SEAL_KEY. 0 turns the reminder off.", int(0, 3650, "days"), Default::Int(365), Edit::Admin),
    def("pki.admin_token_max_age_days", "signing", "Replace admin tokens of the environment after", "The same reminder for each token in MDM_ADMIN_TOKENS. It is better to take the token out once there is an Owner account or an emergency account. 0 turns the reminder off.", int(0, 3650, "days"), Default::Int(365), Edit::Admin),
    def("codesign.sign_unsigned", "code_signing", "Sign unsigned uploads", "An uploaded EXE or MSI without an Authenticode signature is signed, and the catalog uses the signed copy. The upload as it came is kept beside it. Off: uploads are used as they are.", Kind::Boolean, Default::Bool(true), Edit::Admin),
    def("codesign.publisher", "code_signing", "Publisher name", "The name Windows shows as the verified publisher of files MyDM signs. Empty: the organization name under Branding, else MyDM. A change issues a new certificate at the next signature; files signed before keep their name.", Kind::Text { max: 48 }, Default::Str(""), Edit::Admin),
    def("codesign.key_family", "code_signing", "Kind of signature", "Which code-signing CA signs uploads and makes time stamps. RSA is what older Windows versions and App Control's publisher rules handle best. Signatures of a kind you stopped trusting are never made, whatever is chosen here.", Kind::Choice(CODESIGN_KEY_FAMILY), Default::Str("auto"), Edit::Owner),
    def("codesign.timestamp", "code_signing", "Time stamps", "A time stamp keeps a signature valid after the signing certificate ends. MyDM: the server's own time-stamping authority (works offline; devices trust it through the MyDM root). Server below: a public time-stamping server, with MyDM's own as the fallback when it can't be reached. Off: signatures end with the certificate (two years).", Kind::Choice(CODESIGN_TIMESTAMP), Default::Str("local"), Edit::Admin),
    def("codesign.timestamp_url", "code_signing", "Time-stamping server", "RFC 3161 address used when Time stamps is set to a server, for example http://timestamp.digicert.com or http://timestamp.sectigo.com. The request goes through the outbound proxy under Internet access, if one is set.", Kind::Url, Default::Str(""), Edit::Admin),
    def("codesign.tsa_public", "code_signing", "Time stamps for other tools", "Answer RFC 3161 time-stamp requests at /pki/tsa on the device address, so your own build tools can time-stamp with MyDM (signtool sign /tr <address>/pki/tsa /td sha256, osslsigncode -ts). Anyone who reaches that address can get time stamps.", Kind::Boolean, Default::Bool(false), Edit::Admin),
    def("codesign.trust_on_devices", "code_signing", "Trust on Windows devices", "Windows devices get the MyDM root in Trusted Root Certification Authorities, the code-signing CA in Intermediate Certification Authorities and the code-signing certificate in Trusted Publishers (setting type windows.code_signing_trust@1, in each group's Settings policy), so files MyDM signs are trusted without a prompt about an unknown publisher.", Kind::Boolean, Default::Bool(true), Edit::Admin),
    def("devices.cert_days", "signing", "Device certificate lifetime", "Lifetime of device certificates issued at enrollment and renewal. Agents renew at 70 %.", int(30, 1095, "days"), Default::Int(365), Edit::Owner),
    // Enrollment and devices
    def("offline_codes.max_per_hour", "enrollment", "Offline codes per device per hour", "How many offline unlock or unenroll codes the console makes for one device, and for one admin, within an hour. Every code is audited.", int(1, 1000, "codes"), Default::Int(10), Edit::Owner),
    def("time.max_per_device_hour", "enrollment", "Signed time requests per device per hour", "How many signed timestamps one device may ask for within an hour. Agents ask when their clock looks impossible, when a certificate looks expired or not yet valid, and once a day (docs/contracts/v1.md §33).", int(1, 60, "requests"), Default::Int(6), Edit::Admin),
    def("install_plans.max_per_device_hour", "enrollment", "Install plan checks per device per hour", "How many install plans one device may ask the server to approve within an hour. Devices whose policy has the Install plan check setting ask before installing new versions (docs/contracts/v1.md §38); above this they get no answer and act as when the server is unreachable.", int(1, 120, "requests"), Default::Int(12), Edit::Admin),
    def("devices.not_seen_days", "enrollment", "Not seen for", "The home page counts a device as not seen when its last contact is longer ago than this. Nothing happens to such devices; it only shows which may be switched off, lost or broken.", int(1, 365, "days"), Default::Int(7), Edit::Admin),
    def("devices.clock_off_secs", "enrollment", "Clock off by more than", "The home page and the device list count a Windows, Linux or FreeBSD device as having a wrong clock when its clock and MyDM's signed time differ by more than this, as the device last reported it. Devices whose agent doesn't report its clock count as not reported, never as wrong. Nothing happens to such devices; point them at a time server, for example MyDM's own.", int(5, 86_400, "seconds"), Default::Int(300), Edit::Admin),
    def("devices.failed_commands_days", "enrollment", "Failed commands shown for", "The home page and the Failed commands page list commands that devices ran and that failed, or refused, within this time. Commands an older agent doesn't know count as unsupported, never as failed.", int(1, 90, "days"), Default::Int(7), Edit::Admin),
    def("enrollment.token_hours", "enrollment", "Enrollment token lifetime", "Default lifetime of a new enrollment token or QR code. One-line commands show the token, so they last an hour unless the admin picks longer.", int(1, 720, "hours"), Default::Int(24), Edit::Admin),
    def("enrollment.token_max_uses", "enrollment", "Enrollment token uses", "Default number of devices one token may enroll.", int(1, 10000, "devices"), Default::Int(1), Edit::Admin),
    def("enrollment.pairing_code_hours", "enrollment", "Pairing code lifetime", "How long the pairing code of a waiting device works. A code enrolls one device and is shown once; a new one can be made any time.", int(1, 720, "hours"), Default::Int(24), Edit::Admin),
    def(ALLOW_UNSIGNED_WINDOWS_AGENT, "enrollment", "Allow an unsigned Windows agent", "The Windows install command stops when the agent's MSI has no Authenticode signature. On: it warns and installs the MSI, as long as its SHA-256 is the one this server wrote into the script. An MSI whose signature is not valid is refused either way. Commands generated before a change stop working.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def("enrollment.android_group.fully_managed", "android_groups", "Group for company Android phones", "Device group a fully managed Android phone joins when its QR code names no group. Empty: no group. Settings → Enrollment → Create a group per mode fills it.", Kind::Text { max: 36 }, Default::Str(""), Edit::Admin),
    def("enrollment.android_group.byod_work_profile", "android_groups", "Group for personal Android phones", "Device group a personal phone with a work profile joins when its link names no group. Empty: no group.", Kind::Text { max: 36 }, Default::Str(""), Edit::Admin),
    def("enrollment.android_group.cope_work_profile", "android_groups", "Group for company phones with personal use", "Device group a company-owned phone with a work profile joins when its QR code names no group. Empty: no group.", Kind::Text { max: 36 }, Default::Str(""), Edit::Admin),
    def("commands.expiry_days", "enrollment", "Command expiry", "Default time a command (lock, reboot, sync, message) waits for an offline device. Wipe and unenroll wait 90 days.", int(1, 90, "days"), Default::Int(7), Edit::Admin),
    def("devices.poll_secs", "enrollment", "Check-in interval", "How often devices check in when push (MQTT) is not available.", int(60, 3600, "seconds"), Default::Int(300), Edit::Admin),
    def("devices.byod_removed_after_days", "enrollment", "Personal phone likely removed after", "A personal phone with a work profile that hasn't been heard from this long (time with work apps turned off not counted) shows as Work profile likely removed. 0: never.", int(0, 365, "days"), Default::Int(30), Edit::Admin),
    def("devices.byod_unenroll_after_days", "enrollment", "Unenroll a likely removed personal phone after", "A personal phone marked Work profile likely removed is unenrolled this long after it was marked. 0: never (an admin confirms instead).", int(0, 3650, "days"), Default::Int(90), Edit::Admin),
    def("devices.replace_approval", "approvals", "Approval before a device is replaced", "With a second admin: Replace device only asks. Another admin approves it on the old device's page, and only then is there a token or QR code for the new hardware, or a wipe of the old one.", Kind::Choice(REPLACE_APPROVAL), Default::Str("off"), Edit::Owner),
    def("devices.max_concurrent", "enrollment", "Device requests at once", "How many check-ins, syncs, reports and acknowledgements one device API process handles at the same time. Beyond this, devices are told to come back later (503 with Retry-After) and keep working on their held policy, so a burst after an outage flattens out instead of piling up. 0 = no limit.", int(0, 100_000, "requests"), Default::Int(400), Edit::Admin),
    def("devices.busy_retry_secs", "enrollment", "Come back after", "How long a device told the server is busy waits before it asks again. Each device adds up to 20 % at random, and the server stretches the check-in interval to this while it is more than three quarters busy.", int(10, 3600, "seconds"), Default::Int(120), Edit::Admin),
    def("ingest.max_waiting", "enrollment", "Reports kept waiting", "While the device API is more than three quarters busy, inventory, reports and compliance results are written to a queue and applied as soon as there is room. This is how many may wait; beyond it devices are told to come back later. 0 = never queue.", int(0, 1_000_000, "reports"), Default::Int(50_000), Edit::Admin),
    def("content.downloads_at_once", "content", "Package downloads at once", "How many package downloads one device API process serves at the same time. Beyond this, devices wait their turn and go on with everything else. Downloads a person asked for in the App Store, critical apps, Windows updates and agent updates never wait. 0 = no limit.", int(0, 10_000, "downloads"), Default::Int(0), Edit::Admin),
    def("content.group_downloads_at_once", "content", "Package downloads at once per group", "The same limit for each device group, so a new app version doesn't fill a site's line. A group's page can set its own number. 0 = no limit.", int(0, 10_000, "downloads"), Default::Int(0), Edit::Admin),
    def("content.pass_through", "content", "Pass-through downloads", "On: feed packages and driver files are checked once on staging, then streamed to devices from where they came from instead of being stored. Saves disk; installs then need the internet link while they run. Uploads, agent releases, images and boot media are always stored.", Kind::Choice(PASS_THROUGH), Default::Str("off"), Edit::Admin),
    def("content.pass_through_auto_below_gb", "content", "Switch pass-through on below", "While the content volume has less than this much free space, pass-through is on whatever the setting above says; it goes off again once free space is 10 % above this. 0 = never.", int(0, 100_000, "GB"), Default::Int(50), Edit::Admin),
    def("content.pass_through_cache_gb", "content", "Pass-through cache", "Recently streamed items kept on disk, so devices installing the same package at once fetch it from the internet once.", int(0, 1000, "GB"), Default::Int(5), Edit::Admin),
    def("edge.revoke_after_mismatch_devices", "content", "Revoke an edge after bad files from", "When this many different devices report, within 24 hours, that a branch edge served a file whose SHA-256 didn't match, the edge is revoked at once (an edge checks every file itself, so this means tampering or a failing disk). 0 = never revoke automatically; the reports are still shown on the Sites page.", int(0, 100, "devices"), Default::Int(3), Edit::Admin),
    def("staging.bundle_part_mb", "content", "Staging bundle part size", "Results bundles from a remote staging machine are uploaded in parts of exactly this size (the last part holds the rest), so a broken connection only costs the part in flight. Fixed for each upload when it starts; a client may ask for another size up to 4096 MB (4 GiB).", int(1, 4096, "MB"), Default::Int(64), Edit::Admin),
    def("staging.bundle_max_gb", "content", "Largest staging bundle", "Largest results bundle a remote staging machine may send as a whole (each file inside it is still limited by Largest upload).", int(1, 4096, "GB"), Default::Int(64), Edit::Admin),
    def("staging.upload_keep_hours", "content", "Keep unfinished staging uploads", "How long the parts of a results bundle upload that hasn't been completed are kept, so it can be resumed. Afterwards they are deleted and the upload starts again.", int(1, 720, "hours"), Default::Int(168), Edit::Admin),
    def("edge.join_token_hours", "content", "Edge join token lifetime", "How long the one-time token for joining a new edge (a branch-site content cache) stays valid.", int(1, 720, "hours"), Default::Int(24), Edit::Admin),
    env(def("content.max_upload_mb", "enrollment", "Largest upload", "Largest app, package or file accepted into the content store.", int(1, 65536, "MB"), Default::Int(4096), Edit::Admin), "MDM_CONTENT_MAX_MB"),
    // Branding
    public(def("branding.product_name", "branding", "Product name", "Shown in the console header, the browser tab and on the sign-in page.", Kind::Text { max: 40 }, Default::Str("MyDM"), Edit::Admin)),
    public(def("branding.organization", "branding", "Organization", "Your organization's name, shown under the product name.", Kind::Text { max: 100 }, Default::Str(""), Edit::Admin)),
    def("branding.short_names", "branding", "Short names", "Short forms of your organization, departments, device groups, makers and models for automatic device names, as name = short form, comma-separated (e.g. Example Pte Ltd = EX, Human Resources = HR, Venus series = UM780). Names not listed are shortened by MyDM.", Kind::Text { max: 2000 }, Default::Str(""), Edit::Admin),
    public(def("branding.accent_color", "branding", "Accent colour", "Colour of buttons and highlights. Empty uses the theme's colour.", Kind::Color, Default::Str(""), Edit::Admin)),
    public(def("branding.sign_in_message", "branding", "Sign-in message", "Text shown on the sign-in page, for example an acceptable-use notice.", Kind::MultiLine { max: 2000 }, Default::Str(""), Edit::Admin)),
    // Helpdesk
    public(def("helpdesk.name", "helpdesk", "Helpdesk name", "For example \"IT Service Desk\".", Kind::Text { max: 100 }, Default::Str(""), Edit::Admin)),
    public(def("helpdesk.email", "helpdesk", "E-mail", "", Kind::Email, Default::Str(""), Edit::Admin)),
    public(def("helpdesk.phone", "helpdesk", "Phone", "", Kind::Text { max: 40 }, Default::Str(""), Edit::Admin)),
    public(def("helpdesk.url", "helpdesk", "Web page", "Support portal or ticket page.", Kind::Url, Default::Str(""), Edit::Admin)),
    public(def("helpdesk.hours", "helpdesk", "Opening hours", "For example \"Mon-Fri 8:00-18:00\".", Kind::Text { max: 100 }, Default::Str(""), Edit::Admin)),
    // Reaching MyDM (docs/design/server-access-policy.md)
    def("server_access.mode", "server_access", "Addresses", "Where the addresses devices may always reach come from. Resolved: the server looks the names up every 15 minutes and the agent again on the device. Pinned: only the addresses below. Both: the addresses below and what the names resolve to.", Kind::Choice(SERVER_ACCESS_MODES), Default::Str("dynamic"), Edit::Owner),
    def("server_access.pinned", "server_access", "Pinned addresses", "IPv4 or IPv6 addresses of the server, comma-separated, for Pinned or Both. Needed when the server is reached by an address that no name resolves to, or by different addresses inside and outside the network.", Kind::Text { max: 2000 }, Default::Str(""), Edit::Owner),
    def("server_access.hosts_entries", "server_access", "Write hosts entries", "Put the pinned addresses in each device's hosts file, in a block marked as MyDM's, so the server's names work without DNS. Off by default: a hosts entry goes stale when the server moves.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def("server_access.routes", "server_access", "Routes", "Routes devices need to reach MyDM, as network via gateway, comma-separated (e.g. 10.20.0.0/16 via 10.0.0.1). A route that leaves MyDM unreachable is undone on the device. Empty: none.", Kind::Text { max: 2000 }, Default::Str(""), Edit::Owner),
    // Language
    public(env(def("locale.region", "language", "Region", "Country or region your organization is in. Empty: the console fills it in from the first admin's browser (its language and region settings). Demo mode picks its people, company names and helpdesk number from it.", Kind::Choice(REGIONS), Default::Str(""), Edit::Admin), "MDM_REGION")),
    public(def("locale.default", "language", "Default language", "Language the console uses for admins who haven't picked one and whose browser language it doesn't have, as a language tag (en, en-GB, zh-CN, ja, de...).", Kind::Language, Default::Str("en"), Edit::Admin)),
    def("locale.time_zone", "language", "Time zone", "Your organization's time zone as a name such as Europe/Berlin or Asia/Singapore, set by first-run setup from the first admin's browser. Devices keep their own clock; empty: not set.", Kind::Text { max: 64 }, Default::Str(""), Edit::Admin),
    // Internet access
    env(def("network.proxy_url", "network", "Proxy", "http:// or https:// address of the outbound proxy, without user name or password. Empty connects directly.", Kind::Url, Default::Str(""), Edit::Owner), "MDM_PROXY"),
    env(def("network.no_proxy", "network", "Bypass the proxy for", "Comma-separated host names or domains reached directly (e.g. .corp.lan, feeds.internal).", Kind::Text { max: 1000 }, Default::Str(""), Edit::Owner), "MDM_NO_PROXY"),
    env(def("network.proxy_username", "network", "Proxy user name", "Leave empty if the proxy needs no sign-in.", Kind::Text { max: 200 }, Default::Str(""), Edit::Owner), "MDM_PROXY_USER"),
    def("network.proxy_password", "network", "Proxy password", "Stored encrypted; it is never shown again.", Kind::Secret, Default::None, Edit::Owner),
    // App updates
    def("updates.approval", "updates", "Approval", "How new versions of tracked apps are approved. A change reaches every app that follows this setting; an app can have its own rule on its page (Rules, Approval of new versions).", Kind::Choice(APPROVAL), Default::Str("manual"), Edit::Admin),
    def("updates.quarantine_days", "updates", "Quarantine", "Days a new upstream version waits before it can be approved automatically.", int(0, 90, "days"), Default::Int(7), Edit::Admin),
    def("updates.min_watch_hours", "updates", "Watch at least", "Hours a version must stay published upstream (not withdrawn) before it is used.", int(0, 720, "hours"), Default::Int(24), Edit::Admin),
    def("updates.remove_user_copies", "updates", "Remove people's own copies of every app", "On: every Windows MSI or EXE app a policy installs or upgrades also removes the copies people installed only for themselves (Remove people's own copies), except apps set to leave copies installed by hand alone. Turning it on publishes a new version of each policy it changes. Off: each app keeps its own choice.", Kind::Boolean, Default::Bool(false), Edit::Admin),
    def("updates.keep_previous_approved", "updates", "Approved versions kept besides the current one", "For each app, how many earlier approved versions stay approved (so groups can roll back to them); older ones are retired by the nightly cleanup. 0 keeps only the current version. Each app can override it. Versions pinned for a group are always kept.", int(0, 50, "versions"), Default::Int(1), Edit::Admin),
    // Windows Update server (docs/design/windows-updates-from-the-wsus-catalog.md)
    def("windows_update.source", "windows_update", "Windows updates come from", "MyDM's built-in WSUS function offers PCs only the updates you approve in MyDM: import the Windows update catalog and approve updates first, or PCs get none. With your own WSUS server you approve updates there, and MyDM only points PCs at it. Not managed puts each PC's previous Windows Update settings back.", Kind::Choice(WINDOWS_UPDATE_SOURCES), Default::Str("unmanaged"), Edit::Admin),
    def("windows_update.wsus_url", "windows_update", "Your WSUS server", "Address with its port, e.g. https://wsus.example:8531 (http://wsus.example:8530 works too, but https keeps others on the network from tampering with the answers). Used when updates come from your own WSUS server.", Kind::Url, Default::Str(""), Edit::Admin),
    def("windows_update.mydm_url", "windows_update", "MyDM's address for Windows Update", "Address of this server's device API as PCs reach it, e.g. https://mdm.example:8443. Empty: MyDM chooses it: the address devices enroll with (MDM_PUBLIC_URL), or behind a reverse proxy the console's address. A name that starts with mydm-device. works only for MyDM's agents, not for Windows. With https, Windows itself must trust the certificate: with MyDM's own CA, add its root to a Trusted certificates setting.", Kind::Url, Default::Str(""), Edit::Admin),
    def("windows_update.install", "windows_update", "Install updates", "How Windows Update installs what the update server offers.", Kind::Choice(WINDOWS_UPDATE_INSTALL), Default::Str("automatic"), Edit::Admin),
    def("windows_update.install_hour", "windows_update", "Scheduled install hour", "Hour of the day, in each PC's own time, when updates install automatically.", int(0, 23, "hour"), Default::Int(3), Edit::Admin),
    def("windows_update.block_microsoft", "windows_update", "Block Microsoft's update servers", "Windows Update never asks Microsoft, even when the update server can't be reached. Microsoft Store updates and Defender definitions that come through Windows Update may stop too.", Kind::Boolean, Default::Bool(false), Edit::Admin),
    // Windows update catalog (docs/design/windows-updates-from-the-wsus-catalog.md)
    def("os_catalog.mode", "os_catalog", "Download the catalog", "On a schedule: staging asks Microsoft for a newer catalog at the interval below, and MyDM imports it; the automatic approval rules then run over its updates. It starts once a Windows device is enrolled or a catalog was imported. By hand: only when an admin presses Download and import now.", Kind::Choice(OS_CATALOG_MODES), Default::Str("automatic"), Edit::Admin),
    def("os_catalog.interval_days", "os_catalog", "Download every", "Days between two downloads on a schedule, counted from the last import. Microsoft usually publishes a new catalog on the second Tuesday of the month, and sometimes in between. A catalog that hasn't changed isn't downloaded again.", int(1, 90, "days"), Default::Int(7), Edit::Admin),
    def("os_catalog.keep_files", "os_catalog", "Catalog files kept", "How many of the newest catalog files stay in the content store (about 700 MB each). After an import, older ones MyDM downloaded itself are deleted, unless a policy still uses them.", int(1, 20, "files"), Default::Int(2), Edit::Admin),
    def("os_catalog.update_policies", "os_catalog", "Move policies to the newest catalog", "After an import, MyDM publishes a new version of each assigned policy whose Windows updates setting names an older catalog, changing only the catalog. PCs then download it (about 700 MB) and scan again, so a PC can turn non-compliant for updates the older catalog didn't know. Policies with unpublished changes and groups left on an older version stay as they are. MyDM signs these versions by itself. Off: the Windows update catalog page lists such policies and moves them when you press the button.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def("os_catalog.download_files", "os_catalog", "Download the files of approved updates", "Staging downloads the files of updates you approve or offer from Microsoft, checks them against the digests in the signed catalog and keeps them, so PCs get them from MyDM. A Windows PC's monthly update alone is often 1 GB or more, so look at the limits below first. Off: only files you add yourself are kept.", Kind::Boolean, Default::Bool(false), Edit::Admin),
    def("os_catalog.files_max_gb", "os_catalog", "Space for update files", "Most space the files of Windows updates may take, those you added yourself included. When it is used up, nothing more is downloaded until files are cleaned up or the limit is raised. The free space of the storage settings is kept as well.", int(1, 100_000, "GB"), Default::Int(100), Edit::Admin),
    def("os_catalog.file_max_mb", "os_catalog", "Largest update file", "Larger files are not downloaded. The largest upload allowed (MDM_CONTENT_MAX_MB, 4096 MB if not set) also counts.", int(1, 65_536, "MB"), Default::Int(8192), Edit::Admin),
    def("os_catalog.files_at_once", "os_catalog", "Update files at a time", "How many update files staging downloads at the same time.", int(1, 8, "files"), Default::Int(2), Edit::Admin),
    // Driver updates (PLAN.md, "Driver updates from Windows Update")
    def("drivers.discovery", "drivers", "Look up driver updates", "Staging searches the Microsoft Update Catalog for the hardware IDs Windows devices report (only the IDs are sent, never device names or users). Off: no lookups; approved drivers already kept are still delivered.", Kind::Boolean, Default::Bool(true), Edit::Admin),
    def("drivers.recheck_days", "drivers", "Look again after", "Days before a hardware ID is searched again. New hardware is searched at the next staging round.", int(1, 90, "days"), Default::Int(7), Edit::Admin),
    def("drivers.cache_max_gb", "drivers", "Space for driver files", "Most space the approved drivers kept for devices may take. An approval that would go over it is refused. 0 turns driver delivery off.", int(0, 10_000, "GB"), Default::Int(20), Edit::Admin),
    def("drivers.cache_max_file_mb", "drivers", "Largest driver file", "Drivers larger than this are not kept (some graphics drivers are over 1 GB).", int(1, 16_384, "MB"), Default::Int(2048), Edit::Admin),
    // Agent packages and updates (PLAN.md, "Agent and server updates from the console")
    def("agent_source.url", "agent_source", "Agent index", "Address of the publisher's signed agent index (agent-index.json, next to it agent-index.json.sig), for example https://github.com/yplo/mydm/releases/latest/download/agent-index.json. Read by staging (MDM_STAGING=connected). Empty: only packages bundled in the server image or uploaded by hand.", Kind::Url, Default::Str(""), Edit::Owner),
    def("agent_source.keys", "agent_source", "Publisher keys", "Public keys the index must be signed with, as kid:key, comma-separated (two while the publisher rolls its key). Also checks the index bundled in the image.", Kind::Text { max: 2000 }, Default::Str(""), Edit::Owner),
    def("agent_source.pq_keys", "agent_source", "Publisher keys (ML-DSA)", "Post-quantum public keys (ML-DSA-65), as kid:key, comma-separated. With a key here, an index must also carry the signature agent-index.json.pq.sig from one of them, wherever it comes from (download, image or uploaded bundle), or it is refused. Empty: the key the server image was built with, if any, while the publisher keys above are the image's.", Kind::Text { max: 8000 }, Default::Str(""), Edit::Owner),
    def("agent_source.check_hours", "agent_source", "Check the index every", "How often staging reads the index for new versions.", int(1, 168, "hours"), Default::Int(6), Edit::Admin),
    def("agent_source.prefetch", "agent_source", "Download new versions at once", "Off: a package is downloaded the first time something needs it. On: every package of a new version is downloaded as soon as the index lists it.", Kind::Boolean, Default::Bool(false), Edit::Admin),
    def("agent_source.remove_old", "agent_source", "Remove replaced packages", "The nightly cleanup removes downloaded agent packages that newer versions replaced, and takes old versions off the list. It keeps the current version, versions devices still run, versions a group is pinned to, releases still rolling out, and the last package for an older system. Packages you uploaded yourself stay. A removed package can be fetched again while the publisher offers it.", Kind::Boolean, Default::Bool(true), Edit::Admin),
    def("agent_source.keep_previous", "agent_source", "Earlier versions kept", "How many versions before the current one stay stored for each package, to go back to. 0 keeps only the current version and those still needed.", int(0, 20, "versions"), Default::Int(1), Edit::Admin),
    def("agent_source.keep_days", "agent_source", "Keep replaced packages for", "A package is removed only once a newer version has been stored this long, and not sooner than this after it was downloaded again.", int(1, 365, "days"), Default::Int(7), Edit::Admin),
    def("agent_updates.mode", "agent_updates", "Rollout", "What devices do when a new signed agent release is published.", Kind::Choice(ROLLOUT_MODES), Default::Str("automatic"), Edit::Admin),
    def(AUTO_RELEASE, "agent_updates", "Release new versions automatically", "New agent versions from MyDM's publisher go to devices without a release signed by you. Devices check the publisher's signature themselves, with the key you allowed once by signing it into the key manifest offline. Off: every version waits for your signature.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def(AUTO_RELEASE_WAIT, "agent_updates", "Wait before an automatic release", "Hours between the server finding a new version and the first device getting it: your time to press Halt. The trial group, stages and spread below follow after it.", int(0, 720, "hours"), Default::Int(24), Edit::Owner),
    def("agent_updates.delay_hours", "agent_updates", "Wait before the first devices update", "Hours after a release is published before automatic rollout starts (time to halt it).", int(0, 720, "hours"), Default::Int(0), Edit::Admin),
    def("agent_updates.spread_days", "agent_updates", "Spread the rollout over", "Days in which automatic rollout reaches every device, a growing share each hour, the same devices first every time. 0: all at once.", int(0, 60, "days"), Default::Int(0), Edit::Admin),
    def("agent_updates.trial_group", "agent_updates", "Trial group", "Device group that gets every new release first. Everyone else waits until the trial has run its time on enough of these devices without failures. Empty: no trial.", Kind::Text { max: 100 }, Default::Str(""), Edit::Admin),
    def("agent_updates.trial_hours", "agent_updates", "Trial lasts", "How long the trial group runs a new release before it can go further.", int(0, 720, "hours"), Default::Int(24), Edit::Admin),
    def("agent_updates.trial_min_devices", "agent_updates", "Trial devices needed", "Trial group devices that must run the new release before the trial can pass.", int(0, 1000, "devices"), Default::Int(1), Edit::Admin),
    def("agent_updates.ab_percent", "agent_updates", "A/B test share", "After the trial, this share of the fleet (B) gets the new release while the rest (A) stays on its version, so the two can be compared (updates that failed, compliance). 0: no A/B test.", int(0, 50, "%"), Default::Int(0), Edit::Admin),
    def("agent_updates.ab_hours", "agent_updates", "A/B test lasts", "How long the A/B test runs before the gradual rollout.", int(0, 720, "hours"), Default::Int(48), Edit::Admin),
    def("agent_updates.require_promotion", "agent_updates", "Promote by hand", "After the trial and the A/B test, wait until an admin presses Promote on the Updates page before rolling out to everyone.", Kind::Boolean, Default::Bool(false), Edit::Admin),
    def("agent_updates.stages", "agent_updates", "Gradual stages", "Shares of the fleet in steps, e.g. 5,25,50,100, each step taking the same part of the rollout days. Empty: a share that grows every hour.", Kind::Text { max: 100 }, Default::Str(""), Edit::Admin),
    def("agent_updates.max_failure_percent", "agent_updates", "Halt when failures exceed", "Stop a release automatically when more than this share of the devices that tried it rolled back (at least two).", int(0, 100, "%"), Default::Int(10), Edit::Admin),
    def("app_rollout.trial_group", "app_rollout", "Trial group", "Device group that gets every newly approved app version first. Empty: no trial.", Kind::Text { max: 100 }, Default::Str(""), Edit::Admin),
    def("app_rollout.trial_hours", "app_rollout", "Trial lasts", "How long the trial group runs it before it can go further.", int(0, 720, "hours"), Default::Int(24), Edit::Admin),
    def("app_rollout.trial_min_devices", "app_rollout", "Trial devices needed", "Trial group devices that must have it before the trial can pass.", int(0, 1000, "devices"), Default::Int(1), Edit::Admin),
    def("app_rollout.ab_percent", "app_rollout", "A/B test share", "Share of the device groups (B) that gets it during the A/B test while the rest (A) waits, so the two can be compared. 0: no A/B test.", int(0, 50, "%"), Default::Int(0), Edit::Admin),
    def("app_rollout.ab_hours", "app_rollout", "A/B test lasts", "How long the A/B test runs.", int(0, 720, "hours"), Default::Int(48), Edit::Admin),
    def("app_rollout.require_promotion", "app_rollout", "Promote by hand", "After the trial and the A/B test, wait until an admin presses Promote on the Updates page.", Kind::Boolean, Default::Bool(false), Edit::Admin),
    def("app_rollout.stages", "app_rollout", "Gradual stages", "Shares of the device groups in steps, e.g. 5,25,50,100, over the rollout days. Empty: a share that grows every hour.", Kind::Text { max: 100 }, Default::Str(""), Edit::Admin),
    def("app_rollout.spread_days", "app_rollout", "Spread the rollout over", "Days in which the gradual rollout reaches everyone. 0: at once.", int(0, 60, "days"), Default::Int(0), Edit::Admin),
    def("app_rollout.max_failure_percent", "app_rollout", "Halt when worse by", "Stop automatically when the compliant share of B falls this many points below A, or (Windows updates) when more than this share of installs fail.", int(0, 100, "%"), Default::Int(10), Edit::Admin),
    def("os_update_rollout.trial_group", "os_update_rollout", "Trial group", "Device group that gets every newly approved Windows update first. Empty: no trial.", Kind::Text { max: 100 }, Default::Str(""), Edit::Admin),
    def("os_update_rollout.trial_hours", "os_update_rollout", "Trial lasts", "How long the trial group runs it before it can go further.", int(0, 720, "hours"), Default::Int(24), Edit::Admin),
    def("os_update_rollout.trial_min_devices", "os_update_rollout", "Trial devices needed", "Trial group devices that must have it before the trial can pass.", int(0, 1000, "devices"), Default::Int(1), Edit::Admin),
    def("os_update_rollout.ab_percent", "os_update_rollout", "A/B test share", "Share of the devices (B) that gets it during the A/B test while the rest (A) waits, so the two can be compared. 0: no A/B test.", int(0, 50, "%"), Default::Int(0), Edit::Admin),
    def("os_update_rollout.ab_hours", "os_update_rollout", "A/B test lasts", "How long the A/B test runs.", int(0, 720, "hours"), Default::Int(48), Edit::Admin),
    def("os_update_rollout.require_promotion", "os_update_rollout", "Promote by hand", "After the trial and the A/B test, wait until an admin presses Promote on the Updates page.", Kind::Boolean, Default::Bool(false), Edit::Admin),
    def("os_update_rollout.stages", "os_update_rollout", "Gradual stages", "Shares of the devices in steps, e.g. 5,25,50,100, over the rollout days. Empty: a share that grows every hour.", Kind::Text { max: 100 }, Default::Str(""), Edit::Admin),
    def("os_update_rollout.spread_days", "os_update_rollout", "Spread the rollout over", "Days in which the gradual rollout reaches everyone. 0: at once.", int(0, 60, "days"), Default::Int(0), Edit::Admin),
    def("os_update_rollout.max_failure_percent", "os_update_rollout", "Halt when worse by", "Stop automatically when the compliant share of B falls this many points below A, or (Windows updates) when more than this share of installs fail.", int(0, 100, "%"), Default::Int(10), Edit::Admin),
    def("server_updates.mode", "server_updates", "Server updates", "Whether a new server image listed in the agent index is installed only when an Owner says so, or automatically.", Kind::Choice(SERVER_UPDATE_MODES), Default::Str("manual"), Edit::Owner),
    def("server_updates.hour_utc", "server_updates", "Automatic updates at", "Hour of the day (UTC) automatic server updates are approved.", int(0, 23, "hour (UTC)"), Default::Int(3), Edit::Owner),
    def("updates.catalog_cache", "updates", "Keep feed catalogs for offline search", "On: staging copies the package list (names, versions, summaries and tags; no packages) of Chocolatey and winget community feeds, so the package browser and the allow-list box find packages by any part of their name, or a near miss, without asking the feed. apt and F-Droid indexes are always kept.", Kind::Boolean, Default::Bool(true), Edit::Admin),
    def("updates.catalog_refresh_hours", "updates", "Read feed catalogs every", "How often staging reads a Chocolatey or winget catalog again. Reading Chocolatey's takes several minutes of slow paging, so keep it at a day or more for the community repository.", int(1, 720, "hours"), Default::Int(24), Edit::Admin),
    def("updates.search_timeout_secs", "updates", "Wait for a feed's search at most", "How long a package search waits for one feed that is asked directly (NuGet v3, private winget sources, and lists not copied yet). The others are searched meanwhile, and the slow one is shown as timed out.", int(5, 120, "seconds"), Default::Int(20), Edit::Admin),
    // App control (PLAN.md, "Application allow and block lists (app control)")
    // Log forwarding (docs/design/syslog-and-siem-forwarding.md)
    def("syslog.enabled", "syslog", "Forward the audit log", "Every new entry goes to the log server below. Older entries can be sent afterwards with Send older entries.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    def("syslog.address", "syslog", "Log server", "Host and port, e.g. logs.corp.lan:6514 (the usual ports: 6514 for TLS, 514 for TCP and UDP). It must have a private address: MyDM never sends its audit log to the internet.", Kind::Text { max: 300 }, Default::Str(""), Edit::Owner),
    def("syslog.transport", "syslog", "Connection", "Use TLS wherever the log server offers it.", Kind::Choice(SYSLOG_TRANSPORTS), Default::Str("tls"), Edit::Owner),
    def("syslog.ca", "syslog", "Certificate authority", "The PEM certificate of the authority that issued the log server's certificate, for TLS. Empty: the authorities this server's system trusts.", Kind::MultiLine { max: 20_000 }, Default::Str(""), Edit::Owner),
    def("syslog.format", "syslog", "Format", "How each entry is written. JSON holds everything; choose CEF for a product that parses it better.", Kind::Choice(SYSLOG_FORMATS), Default::Str("rfc5424_json"), Edit::Owner),
    def("syslog.facility", "syslog", "Syslog facility", "The number the log server sorts messages by. 13 is the one for audit logs; 16 to 23 are for local use.", int(0, 23, "facility"), Default::Int(13), Edit::Owner),
    def("syslog.include_address", "syslog", "Send IP addresses", "Off: IP addresses in the entries are left out. MyDM's own audit log keeps them.", Kind::Boolean, Default::Bool(true), Edit::Owner),
    def("scan.mode", "scan", "Scan packages", "What a detection does. Each tracked app can override it.", Kind::Choice(SCAN_MODE), Default::Str("off"), Edit::Admin),
    env(def("scan.clamd", "scan", "ClamAV (clamd) address", "unix:/run/clamav/clamd.sock or tcp://host:3310 (the scan compose profile runs one). Empty: ClamAV off.", Kind::Text { max: 300 }, Default::Str(""), Edit::Owner), "MDM_CLAMD"),
    def("scan.clamd_max_mb", "scan", "Largest file sent to ClamAV", "Keep it at or below clamd's StreamMaxLength. A larger package is not scanned (an error, never clean).", int(1, 4096, "MB"), Default::Int(100), Edit::Admin),
    def("scan.virustotal_api_key", "scan", "VirusTotal API key", "Stored encrypted; it is never shown again. Empty: VirusTotal off.", Kind::Secret, Default::None, Edit::Owner),
    def("scan.virustotal_api_key_next", "scan", "Next VirusTotal API key", "During a key change: tried when the key above is refused. Move it up once the old key is retired.", Kind::Secret, Default::None, Edit::Owner),
    def("scan.virustotal_threshold", "scan", "Engines that must detect", "VirusTotal reports a file as detected when at least this many engines flag it.", int(1, 100, "engines"), Default::Int(3), Edit::Admin),
    def("scan.virustotal_trusted_engines", "scan", "Trusted engines", "Comma-separated engine names (as VirusTotal shows them) of which one detection is enough.", Kind::Text { max: 1000 }, Default::Str(""), Edit::Admin),
    def("scan.virustotal_submit_url", "scan", "Send public download addresses", "When VirusTotal doesn't know a package from a public feed, send it the package's public download address to fetch and scan. Never for private feeds.", Kind::Boolean, Default::Bool(true), Edit::Admin),
    planned(def("scan.virustotal_upload", "scan", "Upload unknown public packages", "Upload a public feed's package VirusTotal still doesn't know (shares the file with VirusTotal's customers). Never for private feeds.", Kind::Boolean, Default::Bool(false), Edit::Owner), "the upload path of the malware scan"),
    def("scan.virustotal_per_minute", "scan", "VirusTotal requests per minute", "4 on a free key. Lookups over the limit wait for the next round.", int(1, 1000, "requests"), Default::Int(4), Edit::Admin),
    def("scan.require_result", "scan", "Wait for every scanner", "Automatic approval waits until every configured scanner answered; approving an unscanned version by hand needs a reason.", Kind::Boolean, Default::Bool(true), Edit::Admin),
    def("scan.private_clamav_only", "scan", "ClamAV alone for private feeds", "A private package VirusTotal doesn't know is accepted on ClamAV's clean result instead of waiting for review.", Kind::Boolean, Default::Bool(false), Edit::Admin),
    def("scan.max_age_hours", "scan", "Rescan before approval after", "Scan again before automatic approval when the last scan is older, so signatures that arrived during the quarantine count. Automatic approval waits for the new result.", int(1, 720, "hours"), Default::Int(24), Edit::Admin),
    def("web_apps.http_hosts", "web_apps", "Hosts allowed over plain http", "Comma-separated host names (e.g. wiki.corp.lan) whose web apps may start at an http:// address. Every other web app must use https://. Empty: https:// only.", Kind::Text { max: 2000 }, Default::Str(""), Edit::Owner),
    def("web_apps.detect_icons", "web_apps", "Find icons on the sites", "When a web app is added, or its start address changes, staging reads its site once and takes the icon the site offers. Only public https:// sites; an uploaded icon is never replaced. Off: web apps show a drawn icon until one is uploaded.", Kind::Boolean, Default::Bool(true), Edit::Admin),
    def("app_control.observation_days", "app_control", "Keep training data for", "What devices reported running (per program and day) is kept this long for suggestions and the replay check.", int(7, 730, "days"), Default::Int(90), Edit::Admin),
    def("app_control.event_days", "app_control", "Keep block events for", "Blocked, would-block and watched-use events are kept this long.", int(7, 3650, "days"), Default::Int(180), Edit::Admin),
    def("app_control.enforce_warn_percent", "app_control", "Warn before enforcing above", "Switching a list to enforce warns when the replay of recent training data shows blocks on more than this share of devices.", int(0, 100, "%"), Default::Int(5), Edit::Admin),
    def("app_control.max_rows_per_device_day", "app_control", "Program rows per device and day", "The most new programs a device may add to the training data in one day; more are only counted. A backstop for devices that report every build of a program (quiet reporting groups them on newer agents).", int(100, 100_000, "rows"), Default::Int(2000), Edit::Admin),
    def("app_control.request_expiry_hours", "app_control", "Approval requests wait for", "A user's request to allow a blocked app expires when nobody decides it within this time; the user is told.", int(1, 720, "hours"), Default::Int(24), Edit::Admin),
    def("usb_control.request_expiry_hours", "app_control", "USB requests wait for", "A user's request to use a blocked USB device expires when nobody decides it within this time; the user is told.", int(1, 720, "hours"), Default::Int(24), Edit::Admin),
    def("provenance.agreement_percent", "app_control", "Usual when shared by", "Where an app comes from (channel, source, signer, what its install changes) is shown as usual on the app's page when at least this share of the devices that report it agree. Installs that differ are listed there; nothing is blocked.", int(51, 100, "%"), Default::Int(80), Edit::Admin),
    // App packages and icons (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: icon queue, sizes and refresh")
    def("app_icons.refresh_days", "app_icons", "Refresh icons every", "How often staging fetches the icons of tracked apps from their feeds again, and packages that couldn't be read to the end are tried again. An app's icon also follows each new version. 0 never fetches them again.", int(0, 365, "days"), Default::Int(30), Edit::Admin),
    def("app_icons.publish", "app_icons", "Send new icons to devices", "On: when the icon of an app in the App Store changes, MyDM publishes a new version of the assigned policies that offer or install it, with nothing but the icon changed. Policies with a draft or a newer version that isn't assigned are left alone. Off: devices get a new icon with the next version you publish.", Kind::Boolean, Default::Bool(true), Edit::Admin),
    def("app_icons.substitutes", "app_icons", "Sharp icons from MyDM", "On: a well-known app whose own icon is small, missing or on a solid background shows a sharp one that comes with MyDM: the project's own logo, or one drawn after the app's icon. Where the maker's rules allow neither, it shows the icon for its category. Only for apps tracked from a public feed or added from Google Play. Off: such apps show their own small icon, or the one for their category.", Kind::Boolean, Default::Bool(true), Edit::Admin),
    def("app_icons.large_mb", "app_icons", "Large packages from", "Packages over this size are read only while the server has little else to do and enough free memory. Smaller ones are read at once.", int(1, 65536, "MB"), Default::Int(256), Edit::Admin),
    def("app_icons.large_wait_hours", "app_icons", "Large packages wait at most", "After this time a large package is read even when the server is busy, with the memory that is free then.", int(1, 720, "hours"), Default::Int(24), Edit::Admin),
    // Cleanup
    def("cleanup.revoke_superseded_days", "cleanup", "Revoke replaced update approvals after", "An approved Windows update that a newer approved update replaces (for the same groups) has its approval revoked this many days after the newer one was approved. 0 never revokes.", int(0, 365, "days"), Default::Int(30), Edit::Admin),
    def("cleanup.content_grace_days", "cleanup", "Keep unused files for", "Files in the content store that no policy, approval, catalog or app version uses any more are listed (or deleted) only once they are this old.", int(1, 3650, "days"), Default::Int(30), Edit::Admin),
    def("cleanup.delete_files", "cleanup", "Delete unused files", "Off: the nightly cleanup only lists the files it would delete (see the cleanup report). On: it deletes them from the content store. Deleted files can't be brought back.", Kind::Boolean, Default::Bool(false), Edit::Owner),
    // Backups (docs/design/backup-upgrade-and-rollback.md, "First build"); off while MDM_BACKUP_DIR or MDM_BACKUP_RECIPIENTS is unset
    def("backup.hour_utc", "backup", "Run at", "Hour of the day (UTC) the nightly backup runs.", int(0, 23, "hour (UTC)"), Default::Int(2), Edit::Admin),
    def("backup.keep_daily", "backup", "Daily backups kept", "How many days back one backup a day is kept.", int(1, 365, "days"), Default::Int(7), Edit::Owner),
    def("backup.keep_weekly", "backup", "Weekly backups kept", "How many weeks back the newest backup of each week is kept. 0 keeps none beyond the daily ones.", int(0, 520, "weeks"), Default::Int(4), Edit::Owner),
    def("backup.keep_monthly", "backup", "Monthly backups kept", "How many months back the newest backup of each month is kept. 0 keeps none beyond the daily and weekly ones.", int(0, 240, "months"), Default::Int(12), Edit::Owner),
    def("backup.verify_every_run", "backup", "Check every backup", "On: every backup is restored into a scratch database before it is encrypted, to prove it can be restored. Off: once a week (the first backup of each week).", Kind::Boolean, Default::Bool(false), Edit::Admin),
    def("backup.base_every_days", "backup", "Base backup every", "With WAL archiving on (MDM_BACKUP_WAL_DIR), how often a backup also takes a physical base backup for point-in-time recovery. Restores to a time start from the newest base backup before it and replay the WAL after it, so more often means faster restores and bigger backups.", int(1, 90, "days"), Default::Int(7), Edit::Owner),
    def("inventory.retention_days", "cleanup", "Keep past inventories for", "How far back a device's inventory can be shown as it was on a past date. Older full copies are dropped by the nightly cleanup; the newest one before the limit is kept so that date still works. The change log itself is kept.", int(30, 3650, "days"), Default::Int(730), Edit::Admin),
    def("inventory.app_icons", "enrollment", "Icons of installed apps", "On: devices send the icons of the apps they have installed, so the app lists of devices and of the fleet show them. Only pictures the server doesn't have yet are sent, at most 64 KB each. Off: nothing is asked for or shown, and the lists show MyDM's drawings.", Kind::Boolean, Default::Bool(true), Edit::Admin),
    def("ransomware.retention_days", "cleanup", "Keep resolved ransomware incidents for", "Resolved ransomware incidents older than this are deleted by the nightly cleanup. Open ones stay (docs/contracts/v1.md §47).", int(1, 3650, "days"), Default::Int(365), Edit::Admin),
    def("location.retention_days", "cleanup", "Keep device locations for", "Location reports older than this are deleted by the nightly cleanup (docs/contracts/v1.md §42).", int(1, 3650, "days"), Default::Int(30), Edit::Admin),
    def("history.report_days", "cleanup", "Keep settings reports for", "Each device's settings reports older than this are deleted by the nightly cleanup; the newest report of each device stays. 0 keeps them all.", int(0, 3650, "days"), Default::Int(90), Edit::Admin),
    def("history.compliance_days", "cleanup", "Keep compliance results for", "Compliance rule results older than this are deleted; the newest result of each device, setting and rule stays. 0 keeps them all.", int(0, 3650, "days"), Default::Int(365), Edit::Admin),
    def("history.command_days", "cleanup", "Keep finished commands for", "Commands finished or expired longer ago than this are deleted; commands still waiting stay, and so do those a kept script run or password reset names. 0 keeps them all.", int(0, 3650, "days"), Default::Int(365), Edit::Admin),
    def("history.script_run_days", "cleanup", "Keep script run records for", "Finished script runs older than this are deleted with any output left. 0 keeps them all.", int(0, 3650, "days"), Default::Int(365), Edit::Admin),
    def("history.wsus_event_days", "cleanup", "Keep Windows Update events for", "Events from Windows Update clients older than this are deleted. 0 keeps them all.", int(0, 3650, "days"), Default::Int(180), Edit::Admin),
    def("history.usb_event_days", "cleanup", "Keep USB events for", "USB devices plugged in, blocked or allowed by an exception, as devices reported them, are deleted after this. 0 keeps them all.", int(0, 3650, "days"), Default::Int(180), Edit::Admin),
    def("history.port_use_days", "cleanup", "Keep use of incoming ports for", "Incoming connections per port and day, as devices counted them while training or closing ports, are deleted after this. 0 keeps them all.", int(0, 3650, "days"), Default::Int(90), Edit::Admin),
    def("history.signin_event_days", "cleanup", "Keep device sign-in events for", "MyDM sign-ins at devices older than this are deleted. 0 keeps them all.", int(0, 3650, "days"), Default::Int(365), Edit::Admin),
    def("history.request_days", "cleanup", "Keep closed requests for", "Admin rights, app control, USB, App Store, password view and sign-in requests and network boot sessions that were decided, ended or expired longer ago than this are deleted; open ones stay. 0 keeps them all.", int(0, 3650, "days"), Default::Int(365), Edit::Admin),
    def("history.compliance_trend_days", "cleanup", "Keep the compliance trend for", "The daily compliance summary behind Compliance → Over time older than this is deleted. It is small (a row per group, platform and profile a day). 0 keeps it all.", int(0, 3650, "days"), Default::Int(730), Edit::Admin),
    def("history.inventory_change_days", "cleanup", "Keep the inventory change log for", "Inventory changes older than this are deleted, and the device timeline then starts there. 0 keeps the whole log.", int(0, 3650, "days"), Default::Int(0), Edit::Admin),
    def("cleanup.hour_utc", "cleanup", "Run at", "Hour of the day (UTC) the cleanup runs.", int(0, 23, "hour (UTC)"), Default::Int(3), Edit::Admin),
    def("storage.mode", "storage", "When the budget is reached", "Report: the Storage panel and the log warn, nothing is deleted. Delete unused files: files no policy, approval, catalog or app version uses, older than a day, are deleted oldest first until usage is at the stop mark (audited as content.deleted). Files in use are never deleted; when they alone pass the budget, the panel says so.", Kind::Choice(STORAGE_MODES), Default::Str("report"), Edit::Owner),
    def("storage.free_percent", "storage", "Share of free space", "The MDM may use what it holds now plus this share of the content volume's free space above the minimum below. Recalculated every hour, so the budget follows the volume.", int(1, 100, "%"), Default::Int(80), Edit::Admin),
    def("storage.fixed_gb", "storage", "Fixed budget", "A fixed size instead of the share of free space. 0 = use the share.", int(0, 1_000_000, "GB"), Default::Int(0), Edit::Admin),
    def("storage.min_free_gb", "storage", "Minimum free space", "Free space on the content volume the MDM never uses. Below it, the panel warns and (in delete mode) unused files are deleted until it is free again.", int(0, 10_000, "GB"), Default::Int(2), Edit::Admin),
    def("storage.start_percent", "storage", "Start mark", "Pruning starts when the MDM's files reach this share of the budget.", int(2, 100, "%"), Default::Int(90), Edit::Admin),
    def("storage.stop_percent", "storage", "Stop mark", "Pruning stops when the MDM's files are back at this share of the budget (always below the start mark).", int(1, 99, "%"), Default::Int(80), Edit::Admin),
    // Unrecognised traffic and bans (PLAN.md, "Quiet answers to unrecognised traffic")
    def("protection.answer", "protection", "Answer to unrecognised traffic", "What a caller without a credential (on any route but the public ones) and a banned address get. No answer closes the connection without sending a byte. Behind your own reverse proxy that shows as 502 Bad Gateway, which tells a scanner something is there: pick the bare 404 then. A wrong credential always gets 401.", Kind::Choice(QUIET_ANSWERS), Default::Str("drop"), Edit::Owner),
    def("protection.login_failures_per_minute", "protection", "Failed sign-ins per address", "Failed console sign-ins (wrong password, code or single sign-on answer) one address may make in a minute. Successful sign-ins don't count. 0 turns the limit off.", int(0, 10_000, "per minute"), Default::Int(20), Edit::Owner),
    def("protection.enroll_failures_per_minute", "protection", "Failed enrollments per address", "Refused enrollments and certificate recoveries one address may make in a minute. Successful ones don't count, so a rollout behind one NAT is never slowed. 0 turns the limit off.", int(0, 10_000, "per minute"), Default::Int(30), Edit::Owner),
    def("protection.public_requests_per_minute", "protection", "Public requests per address", "Requests to discovery, install scripts, branding and the single sign-on start one address may make in a minute. Going over only delays it (429); it never bans. 0 turns the limit off.", int(0, 100_000, "per minute"), Default::Int(300), Edit::Owner),
    def("protection.probes_per_minute", "protection", "Unrecognised requests per address", "Requests without a valid credential to routes that need one, or to paths that don't exist, one address may send in a minute before it is banned. 0 never bans for probing.", int(0, 10_000, "per minute"), Default::Int(30), Edit::Owner),
    def("protection.ban", "protection", "Ban repeat offenders", "On: an address that goes over a sign-in or enrollment limit, or probes, gets no answer at all for a while, on every route. Off: limits only delay.", Kind::Boolean, Default::Bool(true), Edit::Owner),
    def("protection.ban_minutes", "protection", "First ban", "How long the first ban lasts; every further ban within the forget time lasts twice as long as the one before.", int(1, 1440, "minutes"), Default::Int(15), Edit::Owner),
    def("protection.ban_max_hours", "protection", "Longest ban", "Bans never last longer than this.", int(1, 8760, "hours"), Default::Int(24), Edit::Owner),
    def("protection.forget_hours", "protection", "Forget strikes after", "An address with no new strike for this long starts again at the first ban.", int(1, 8760, "hours"), Default::Int(24), Edit::Owner),
    def("protection.allowlist", "protection", "Never ban", "Comma-separated addresses or ranges (e.g. 10.0.0.0/8, 2001:db8::/32) that are never banned, such as the admins' network or a NAT many devices share. Loopback is never banned. Diagnostics keys work only from these addresses and loopback.", Kind::AddressList, Default::Str(""), Edit::Owner),
    // Server sizing (PLAN.md, "Server sizing and feature recommendations"); read by the console's sizing panel
    def("sizing.memory_target_mb", "sizing", "Memory target", "How much memory the server (the mdm container and, when it runs beside it, PostgreSQL) should stay within. 4096 MB is the recommended default and 2048 MB the minimum for the default features. 0 uses the container's memory limit, or the host's memory when there is none. A container limit lower than this always wins.", int(0, 1_048_576, "MB"), Default::Int(4096), Edit::Admin),
    def("sizing.devices", "sizing", "Devices to plan for", "How many devices the server should be sized for. Memory and disk for the database, push connections and reports grow with it.", int(1, 1_000_000, "devices"), Default::Int(500), Edit::Admin),
    def("sizing.internet_mbps", "sizing", "Internet download speed", "The server's internet download speed, for features that download updates and apps (staging). 0 = unknown; the server can't measure it without downloading, and an offline-only site has none.", int(0, 100_000, "Mbit/s"), Default::Int(0), Edit::Admin),
    def("sizing.lan_mbps", "sizing", "Local network speed", "Speed of the network devices reach the server over, for network boot and large downloads. 0 uses the link speed the server reads from its network card, when it can.", int(0, 400_000, "Mbit/s"), Default::Int(0), Edit::Admin),
    def("sizing.disk_mbps", "sizing", "Disk write speed", "Write speed of the volume that holds the content store and database. 0 uses the speed the server measured shortly after it started.", int(0, 100_000, "MB/s"), Default::Int(0), Edit::Admin),
];

pub fn find(key: &str) -> Option<&'static Def> {
    REGISTRY.iter().find(|d| d.key == key)
}

/// Associated data that binds a sealed secret to its tenant and key.
pub fn secret_aad(tenant_id: Uuid, key: &str) -> String {
    format!("server_setting:{tenant_id}:{key}")
}

impl Def {
    pub fn default_value(&self) -> Value {
        match self.default {
            Default::Int(i) => json!(i),
            Default::Bool(b) => json!(b),
            Default::Str(s) => json!(s),
            Default::None => Value::Null,
        }
    }

    pub fn is_secret(&self) -> bool {
        matches!(self.kind, Kind::Secret)
    }

    /// The value the environment variable sets, if it is set (and parses).
    pub fn env_value(&self) -> Option<Value> {
        let raw = std::env::var(self.env?).ok()?;
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        match self.kind {
            Kind::Boolean => match raw.to_ascii_lowercase().as_str() {
                "required" | "on" | "true" | "1" | "yes" => Some(json!(true)),
                "off" | "false" | "0" | "no" => Some(json!(false)),
                _ => None,
            },
            Kind::Integer { min, max, .. } => {
                raw.parse::<i64>().ok().map(|n| json!(n.clamp(min, max)))
            }
            Kind::Secret => None,
            _ => Some(json!(raw)),
        }
    }

    /// Check and normalise a new value. Secrets come back as the plaintext string, for the
    /// caller to seal.
    pub fn validate(&self, v: &Value) -> Result<Value, String> {
        let bad = |why: &str| Err(format!("`{}` {why}", self.key));
        let text = |max: usize, multiline: bool| -> Result<Value, String> {
            let Some(s) = v.as_str() else {
                return bad("must be text");
            };
            let s = s.trim();
            if s.chars().count() > max {
                return bad(&format!("must be at most {max} characters"));
            }
            if s.chars()
                .any(|c| c.is_control() && !(multiline && (c == '\n' || c == '\t' || c == '\r')))
            {
                return bad("must not contain control characters");
            }
            Ok(json!(s))
        };
        match self.kind {
            Kind::Integer { min, max, unit } => match v.as_i64() {
                Some(n) if (min..=max).contains(&n) => Ok(json!(n)),
                _ => bad(&format!(
                    "must be a whole number from {min} to {max} {unit}"
                )),
            },
            Kind::Boolean => match v.as_bool() {
                Some(b) => Ok(json!(b)),
                None => bad("must be true or false"),
            },
            Kind::Choice(opts) => match v.as_str() {
                Some(s) if opts.iter().any(|(o, _)| *o == s) => Ok(json!(s)),
                _ => bad(&format!(
                    "must be one of {}",
                    opts.iter().map(|(o, _)| *o).collect::<Vec<_>>().join(", ")
                )),
            },
            Kind::Text { max } => text(max, false),
            Kind::MultiLine { max } => text(max, true),
            Kind::Url => {
                let s = text(2048, false)?;
                let u = s.as_str().unwrap_or_default();
                if u.is_empty() {
                    return Ok(s);
                }
                let rest = u
                    .strip_prefix("https://")
                    .or_else(|| u.strip_prefix("http://"));
                let Some(rest) = rest else {
                    return bad("must start with http:// or https://");
                };
                let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                if authority.is_empty() || u.contains(char::is_whitespace) {
                    return bad("must be an address with a host name");
                }
                if authority.contains('@') {
                    return bad("must not contain a user name or password");
                }
                Ok(s)
            }
            Kind::Email => {
                let s = text(254, false)?;
                let e = s.as_str().unwrap_or_default();
                if e.is_empty() {
                    return Ok(s);
                }
                match e.split_once('@') {
                    Some((l, d))
                        if !l.is_empty()
                            && d.contains('.')
                            && !d.contains('@')
                            && !e.contains(char::is_whitespace) =>
                    {
                        Ok(s)
                    }
                    _ => bad("must be an e-mail address"),
                }
            }
            Kind::Color => {
                let s = text(7, false)?;
                let c = s.as_str().unwrap_or_default();
                if c.is_empty()
                    || (c.len() == 7
                        && c.starts_with('#')
                        && c[1..].chars().all(|h| h.is_ascii_hexdigit()))
                {
                    Ok(json!(c.to_ascii_lowercase()))
                } else {
                    bad("must be a colour like #1f6feb")
                }
            }
            Kind::Language => {
                let s = text(35, false)?;
                let l = s.as_str().unwrap_or_default();
                let mut parts = l.split('-');
                let first_ok = parts.next().is_some_and(|p| {
                    (2..=3).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphabetic())
                });
                let rest_ok = parts.all(|p| {
                    (1..=8).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphanumeric())
                });
                if first_ok && rest_ok {
                    Ok(s)
                } else {
                    bad("must be a language tag such as en, de or pt-BR")
                }
            }
            Kind::AddressList => {
                let s = text(2000, false)?;
                crate::bans::AddressRanges::parse(s.as_str().unwrap_or_default())
                    .map(|_| s)
                    .or_else(|e| bad(&format!("must be addresses or ranges: {e}")))
            }
            Kind::Secret => match v.as_str() {
                Some(s) if !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control) => {
                    Ok(json!(s))
                }
                _ => bad("must be 1-1024 characters without control characters"),
            },
        }
    }

    /// Registry entry for the console (no values).
    pub fn describe(&self) -> Description {
        let kind = match self.kind {
            Kind::Integer { min, max, unit } => KindView::Integer { min, max, unit },
            Kind::Boolean => KindView::Boolean,
            Kind::Choice(o) => KindView::Choice {
                options: o
                    .iter()
                    .map(|&(value, label)| ChoiceOption { value, label })
                    .collect(),
            },
            Kind::Text { max } => KindView::Text {
                max,
                pick: pick_of(self.key),
            },
            Kind::MultiLine { max } => KindView::Multiline { max },
            Kind::Url => KindView::Url,
            Kind::Email => KindView::Email,
            Kind::Color => KindView::Color,
            Kind::Language => KindView::Language,
            Kind::Secret => KindView::Secret,
            Kind::AddressList => KindView::Text {
                max: 2000,
                pick: None,
            },
        };
        let (status, used_by) = match self.status {
            Status::Live => ("live", None),
            Status::Planned(by) => ("planned", Some(by)),
        };
        Description {
            key: self.key,
            category: self.category,
            title: self.title,
            description: self.description,
            kind,
            default: self.default_value(),
            edit_permission: self.edit.permission(),
            public: self.public,
            secret: self.is_secret(),
            env: self.env,
            status,
            used_by,
            device: self.device.is_some(),
        }
    }
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Stored {
    pub key: String,
    pub value: Option<Value>,
    #[serde(skip)]
    pub secret_sealed: Option<String>,
    pub version: i32,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Default,
    Database,
    Environment,
}

/// One tenant's stored settings, read through the registry.
#[derive(Debug, Clone, std::default::Default)]
pub struct Values {
    stored: HashMap<String, Stored>,
}

impl Values {
    pub fn from_rows(rows: Vec<Stored>) -> Self {
        Self {
            stored: rows.into_iter().map(|r| (r.key.clone(), r)).collect(),
        }
    }

    pub fn stored(&self, key: &str) -> Option<&Stored> {
        self.stored.get(key)
    }

    /// Current version counter for `key` (0 = never stored).
    pub fn version(&self, key: &str) -> i32 {
        self.stored.get(key).map_or(0, |s| s.version)
    }

    /// Effective value and where it came from. Secrets: `null` (use [`Values::sealed`]).
    pub fn effective(&self, def: &Def) -> (Value, Source) {
        if let Some(v) = def.env_value() {
            return (v, Source::Environment);
        }
        if def.is_secret() {
            return match self.sealed(def.key) {
                Some(_) => (Value::Null, Source::Database),
                None => (Value::Null, Source::Default),
            };
        }
        match self.stored.get(def.key).and_then(|s| s.value.as_ref()) {
            // A stored value that no longer validates (e.g. a range narrowed later) falls back.
            Some(v) if def.validate(v).is_ok() => (v.clone(), Source::Database),
            _ => (def.default_value(), Source::Default),
        }
    }

    pub fn get(&self, key: &str) -> Value {
        match find(key) {
            Some(d) => self.effective(d).0,
            None => Value::Null,
        }
    }

    /// Integer setting (the registry default if unset); panics only on a key missing from the registry in tests.
    pub fn int(&self, key: &str) -> i64 {
        let v = self.get(key).as_i64();
        debug_assert!(v.is_some(), "{key} is not an integer setting");
        v.unwrap_or(0)
    }

    pub fn bool(&self, key: &str) -> bool {
        self.get(key).as_bool().unwrap_or(false)
    }

    pub fn str(&self, key: &str) -> String {
        self.get(key).as_str().unwrap_or_default().to_string()
    }

    /// Sealed secret (`<kek kid>$…`), for the caller to open with the KEK.
    pub fn sealed(&self, key: &str) -> Option<&str> {
        self.stored
            .get(key)
            .and_then(|s| s.secret_sealed.as_deref())
    }

    /// Public settings for the sign-in page.
    pub fn public(&self) -> serde_json::Map<String, Value> {
        REGISTRY
            .iter()
            .filter(|d| d.public && !d.is_secret())
            .map(|d| (d.key.to_string(), self.effective(d).0))
            .collect()
    }
}

/// Whether install.ps1 may install an agent MSI without an Authenticode signature
/// (`crate::apps::install_scripts`).
/// Agent versions from the publisher's index go out without the tenant's signature
/// (docs/design/automatic-agent-releases.md).
pub const AUTO_RELEASE: &str = "agent_updates.auto_release";
pub const AUTO_RELEASE_WAIT: &str = "agent_updates.auto_release_wait_hours";
pub const ALLOW_UNSIGNED_WINDOWS_AGENT: &str = "enrollment.allow_unsigned_windows_agent";

/// How long a process trusts its copy of the settings; changes made by another process show
/// up within this time, changes made by this process at once.
pub const CACHE_TTL: Duration = Duration::from_secs(10);

/// Per-process settings cache, shared by clones.
#[derive(Clone, std::default::Default)]
pub struct Cache(Arc<Mutex<CacheEntries>>);

type CacheEntries = HashMap<Uuid, (Instant, Arc<Values>)>;

impl Cache {
    /// `ex` is the pool, or the connection a caller already holds: never the pool then, or requests
    /// that each hold one connection and wait for another block the service.
    pub async fn get(
        &self,
        ex: impl sqlx::PgExecutor<'_>,
        tenant_id: Uuid,
    ) -> sqlx::Result<Arc<Values>> {
        if let Some(v) = self.held(tenant_id) {
            return Ok(v);
        }
        let v = Arc::new(load(ex, tenant_id).await?);
        self.0
            .lock()
            .expect("settings cache")
            .insert(tenant_id, (Instant::now(), v.clone()));
        Ok(v)
    }

    /// The copy held for the tenant, or `None` when the caller has to read the settings. Only one
    /// caller is told so when a copy gets too old: the others keep using it meanwhile, or every
    /// request of a rush would wait for a connection to read the same rows. A reader that fails
    /// or is cancelled leaves the old copy for one more [`CACHE_TTL`].
    fn held(&self, tenant_id: Uuid) -> Option<Arc<Values>> {
        let mut entries = self.0.lock().expect("settings cache");
        let (at, v) = entries.get_mut(&tenant_id)?;
        if at.elapsed() < CACHE_TTL {
            return Some(v.clone());
        }
        *at = Instant::now();
        None
    }

    pub fn invalidate(&self, tenant_id: Uuid) {
        self.0.lock().expect("settings cache").remove(&tenant_id);
    }
}

const COLS: &str = "key, value, secret_sealed, version, updated_by, updated_at";

pub async fn load(ex: impl sqlx::PgExecutor<'_>, tenant_id: Uuid) -> sqlx::Result<Values> {
    let rows: Vec<Stored> = sqlx::query_as(&format!(
        "SELECT {COLS} FROM server_settings WHERE tenant_id = $1"
    ))
    .bind(tenant_id)
    .fetch_all(ex)
    .await?;
    Ok(Values::from_rows(rows))
}

/// The same, inside a transaction, locking the rows so concurrent edits serialise.
pub async fn load_for_update(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Values> {
    let rows: Vec<Stored> = sqlx::query_as(&format!(
        "SELECT {COLS} FROM server_settings WHERE tenant_id = $1 FOR UPDATE"
    ))
    .bind(tenant_id)
    .fetch_all(conn)
    .await?;
    Ok(Values::from_rows(rows))
}

/// What to store for one key.
pub enum Change {
    Value(Value),
    /// Already sealed under the KEK.
    Secret(String),
    Reset,
}

/// Store a change and its history row; returns the new version. Run inside the caller's
/// transaction together with the audit entry.
pub async fn store(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    key: &str,
    change: Change,
    actor: &str,
) -> sqlx::Result<i32> {
    let (value, sealed, secret, reset) = match change {
        Change::Value(v) => (Some(v), None, false, false),
        Change::Secret(s) => (None, Some(s), true, false),
        Change::Reset => (None, None, false, true),
    };
    // Lock the tenant's settings for the version counter (a key may have no row yet).
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('server_settings:' || $1::text, 0))",
    )
    .bind(tenant_id)
    .execute(&mut *conn)
    .await?;
    let version: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) + 1 FROM server_setting_versions WHERE tenant_id = $1 AND key = $2",
    )
    .bind(tenant_id)
    .bind(key)
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO server_settings (tenant_id, key, value, secret_sealed, version, updated_by, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, now())
         ON CONFLICT (tenant_id, key) DO UPDATE SET value = $3, secret_sealed = $4, version = $5,
             updated_by = $6, updated_at = now()",
    )
    .bind(tenant_id)
    .bind(key)
    .bind(&value)
    .bind(&sealed)
    .bind(version)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO server_setting_versions (tenant_id, key, version, value, secret, reset, changed_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(tenant_id)
    .bind(key)
    .bind(version)
    .bind(&value)
    .bind(secret)
    .bind(reset)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    Ok(version)
}

impl Change {
    /// How a change is kept in a change request (secrets stay sealed).
    pub fn to_json(&self) -> Value {
        match self {
            Change::Value(v) => serde_json::json!({ "value": v }),
            Change::Secret(s) => serde_json::json!({ "sealed": s }),
            Change::Reset => serde_json::json!({ "reset": true }),
        }
    }
    pub fn from_json(v: &Value) -> Option<Change> {
        if let Some(s) = v.get("sealed").and_then(Value::as_str) {
            Some(Change::Secret(s.to_string()))
        } else if v.get("reset").and_then(Value::as_bool) == Some(true) {
            Some(Change::Reset)
        } else {
            v.get("value").map(|x| Change::Value(x.clone()))
        }
    }
}

// ---- two-admin change requests ----

/// A settings change waiting for a second Owner (`settings.two_admin`).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ChangeRequest {
    pub id: Uuid,
    #[serde(skip)]
    pub changes: Value,
    #[serde(skip)]
    pub versions: Value,
    pub summary: Value,
    pub reason: Option<String>,
    pub requested_by: String,
    pub requested_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub status: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
}

const REQ_COLS: &str =
    "id, changes, versions, summary, reason, requested_by, requested_at, expires_at,
    CASE WHEN status = 'pending' AND expires_at <= now() THEN 'expired' ELSE status END AS status,
    decided_by, decided_at";

#[allow(clippy::too_many_arguments)]
pub async fn create_request(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    changes: &Value,
    versions: &Value,
    summary: &Value,
    reason: Option<&str>,
    actor: &str,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<ChangeRequest> {
    sqlx::query_as(&format!(
        "INSERT INTO setting_change_requests (tenant_id, changes, versions, summary, reason, requested_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {REQ_COLS}"
    ))
    .bind(tenant_id)
    .bind(changes)
    .bind(versions)
    .bind(summary)
    .bind(reason)
    .bind(actor)
    .bind(expires_at)
    .fetch_one(conn)
    .await
}

pub async fn list_requests(
    pool: &PgPool,
    tenant_id: Uuid,
    open_only: bool,
    limit: i64,
) -> sqlx::Result<Vec<ChangeRequest>> {
    sqlx::query_as(&format!(
        "SELECT {REQ_COLS} FROM setting_change_requests
          WHERE tenant_id = $1 AND (NOT $2 OR (status = 'pending' AND expires_at > now()))
          ORDER BY requested_at DESC LIMIT $3"
    ))
    .bind(tenant_id)
    .bind(open_only)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// The request, locked for a decision.
pub async fn request_for_update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<ChangeRequest>> {
    sqlx::query_as(&format!(
        "SELECT {REQ_COLS} FROM setting_change_requests WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn decide_request(
    conn: &mut PgConnection,
    id: Uuid,
    status: &str,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE setting_change_requests SET status = $2, decided_by = $3, decided_at = now()
          WHERE id = $1 AND status = 'pending'",
    )
    .bind(id)
    .bind(status)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

// ---- device-side settings: group overrides and the managed per-group policy ----

/// The setting type the device-side settings travel in.
pub const AGENT_CONFIG_TYPE: &str = "mdm.agent_config@1";

/// Device-side settings, in registry order.
pub fn device_settings() -> impl Iterator<Item = &'static Def> {
    REGISTRY.iter().filter(|d| d.device.is_some())
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Override {
    pub device_group_id: Uuid,
    pub key: String,
    pub value: Value,
    pub version: i32,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

pub async fn overrides(
    pool: &PgPool,
    tenant_id: Uuid,
    group_id: Option<Uuid>,
) -> sqlx::Result<Vec<Override>> {
    sqlx::query_as(
        "SELECT device_group_id, key, value, version, updated_by, updated_at FROM server_setting_overrides
          WHERE tenant_id = $1 AND ($2::uuid IS NULL OR device_group_id = $2) ORDER BY device_group_id, key",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_all(pool)
    .await
}

/// Set (`Some`) or remove (`None`) a group's override, with a history row; returns the version.
pub async fn store_override(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    key: &str,
    value: Option<&Value>,
    actor: &str,
) -> sqlx::Result<i32> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('server_setting_overrides:' || $1::text, 0))",
    )
    .bind(group_id)
    .execute(&mut *conn)
    .await?;
    let version: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) + 1 FROM server_setting_override_versions
          WHERE tenant_id = $1 AND device_group_id = $2 AND key = $3",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(key)
    .fetch_one(&mut *conn)
    .await?;
    match value {
        Some(v) => {
            sqlx::query(
                "INSERT INTO server_setting_overrides (tenant_id, device_group_id, key, value, version, updated_by, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, now())
                 ON CONFLICT (tenant_id, device_group_id, key) DO UPDATE
                   SET value = $4, version = $5, updated_by = $6, updated_at = now()",
            )
            .bind(tenant_id)
            .bind(group_id)
            .bind(key)
            .bind(v)
            .bind(version)
            .bind(actor)
            .execute(&mut *conn)
            .await?;
        }
        None => {
            sqlx::query(
                "DELETE FROM server_setting_overrides WHERE tenant_id = $1 AND device_group_id = $2 AND key = $3",
            )
            .bind(tenant_id)
            .bind(group_id)
            .bind(key)
            .execute(&mut *conn)
            .await?;
        }
    }
    sqlx::query(
        "INSERT INTO server_setting_override_versions (tenant_id, device_group_id, key, version, value, changed_by)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(key)
    .bind(version)
    .bind(value)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    Ok(version)
}

/// Where a device-side value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Default,
    Tenant,
    Environment,
    Group,
}

/// Resolve every device-side setting for a group: group override, then the tenant value, then
/// the default. Returns `(key, value, level)` in registry order.
pub fn resolve_device(values: &Values, group: &[Override]) -> Vec<(&'static Def, Value, Level)> {
    device_settings()
        .map(|d| {
            if let Some(o) = group.iter().find(|o| o.key == d.key) {
                if d.validate(&o.value).is_ok() {
                    return (d, o.value.clone(), Level::Group);
                }
            }
            let (v, source) = values.effective(d);
            let level = match source {
                Source::Default => Level::Default,
                Source::Database => Level::Tenant,
                Source::Environment => Level::Environment,
            };
            (d, v, level)
        })
        .collect()
}

/// The `mdm.agent_config@1` value for a group, fully resolved (so a group override never drops
/// the tenant's other values), and whether anything differs from the defaults.
pub fn agent_config(values: &Values, group: &[Override]) -> (Value, bool) {
    let mut out = serde_json::Map::new();
    let mut changed = false;
    for (d, v, level) in resolve_device(values, group) {
        changed |= level != Level::Default;
        out.insert(d.device.unwrap_or(d.key).to_string(), v);
    }
    (Value::Object(out), changed)
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ManagedPolicy {
    pub device_group_id: Uuid,
    pub policy_id: Uuid,
    pub value: Value,
}

pub async fn managed_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<Option<ManagedPolicy>> {
    sqlx::query_as(
        "SELECT device_group_id, policy_id, value FROM settings_managed_policies
          WHERE tenant_id = $1 AND device_group_id = $2",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_optional(conn)
    .await
}

/// Whether a policy is one the Settings page keeps (read-only elsewhere).
pub async fn is_managed_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM settings_managed_policies WHERE tenant_id = $1 AND policy_id = $2)",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_one(conn)
    .await
}

pub async fn store_managed_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    policy_id: Uuid,
    value: &Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO settings_managed_policies (tenant_id, device_group_id, policy_id, value)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, device_group_id) DO UPDATE SET policy_id = $3, value = $4",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(policy_id)
    .bind(value)
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct History {
    pub key: String,
    pub version: i32,
    pub value: Option<Value>,
    pub secret: bool,
    pub reset: bool,
    pub changed_by: String,
    pub changed_at: DateTime<Utc>,
}

pub async fn history(
    pool: &PgPool,
    tenant_id: Uuid,
    key: Option<&str>,
    limit: i64,
) -> sqlx::Result<Vec<History>> {
    sqlx::query_as(
        "SELECT key, version, value, secret, reset, changed_by, changed_at FROM server_setting_versions
          WHERE tenant_id = $1 AND ($2::text IS NULL OR key = $2) ORDER BY id DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(key)
    .bind(limit)
    .fetch_all(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A copy that got too old is read again by one caller; the others keep it meanwhile.
    #[test]
    fn one_caller_reads_old_settings_again() {
        let cache = Cache::default();
        let tenant = Uuid::new_v4();
        assert!(cache.held(tenant).is_none());
        assert!(cache.held(tenant).is_none(), "nothing held: everyone reads");
        let old = Instant::now() - CACHE_TTL;
        let copy = Arc::new(Values::from_rows(vec![]));
        cache.0.lock().unwrap().insert(tenant, (old, copy));
        assert!(cache.held(tenant).is_none());
        assert!(cache.held(tenant).is_some());
        cache.invalidate(tenant);
        assert!(cache.held(tenant).is_none());
    }

    /// Settings that name a group or a time zone tell the console what to list, and nothing else
    /// about them changes: the value is still checked and stored as text.
    #[test]
    fn settings_that_name_something_say_what_to_pick_from() {
        let pick = |key: &str| {
            let d = REGISTRY.iter().find(|d| d.key == key).unwrap();
            let kind = serde_json::to_value(d.describe().kind).unwrap();
            assert_eq!(kind["type"], "text", "{key}");
            kind.get("pick").cloned()
        };
        for kind in ["agent_updates", "app_rollout", "os_update_rollout"] {
            assert_eq!(
                pick(&format!("{kind}.trial_group")),
                Some(json!("device_group"))
            );
        }
        for mode in ["fully_managed", "byod_work_profile", "cope_work_profile"] {
            let key = format!("enrollment.android_group.{mode}");
            assert_eq!(pick(&key), Some(json!("device_group_id")));
        }
        assert_eq!(pick("locale.time_zone"), Some(json!("time_zone")));
        // Left out, not null, where there is nothing to list.
        assert_eq!(pick("helpdesk.name"), None);
    }

    #[test]
    fn registry_is_consistent() {
        let mut seen = std::collections::HashSet::new();
        for d in REGISTRY {
            assert!(seen.insert(d.key), "duplicate key {}", d.key);
            assert!(
                CATEGORIES.iter().any(|c| c.id == d.category),
                "{} has an unknown category",
                d.key
            );
            assert!(d.key.len() <= 100 && d.key.contains('.'));
            if !d.is_secret() {
                assert!(
                    d.validate(&d.default_value()).is_ok(),
                    "default of {} doesn't validate",
                    d.key
                );
            }
            assert!(!(d.public && d.is_secret()), "{} is a public secret", d.key);
        }
        for c in CATEGORIES {
            assert!(
                REGISTRY.iter().any(|d| d.category == c.id),
                "category {} is empty",
                c.id
            );
        }
    }

    #[test]
    fn defaults_keep_the_old_constants() {
        let v = Values::default();
        assert_eq!(v.int("auth.session_hours"), 12);
        assert_eq!(v.int("auth.password_min_length"), 10);
        assert_eq!(v.int("auth.lockout_failures"), 10);
        assert_eq!(v.int("auth.lockout_minutes"), 15);
        assert_eq!(v.int("auth.step_up_minutes"), 5);
        assert!(v.bool("auth.require_second_factor"));
        assert_eq!(v.int("vault.request_hours"), 24);
        assert_eq!(v.int("vault.approval_minutes"), 60);
        assert_eq!(v.int("enrollment.token_hours"), 24);
        assert_eq!(v.int("enrollment.token_max_uses"), 1);
        assert_eq!(v.int("commands.expiry_days"), 7);
        assert_eq!(v.int("signing.policy_key_days"), 730);
        assert_eq!(v.int("signing.command_key_days"), 365);
        assert_eq!(v.int("devices.poll_secs"), 300);
        assert_eq!(v.int("devices.cert_days"), 365);
        assert_eq!(v.str("branding.product_name"), "MyDM");
    }

    #[test]
    fn validation() {
        let d = |k| find(k).unwrap();
        assert!(d("auth.session_hours").validate(&json!(0)).is_err());
        assert!(d("auth.session_hours").validate(&json!(8)).is_ok());
        assert!(d("auth.session_hours").validate(&json!("8")).is_err());
        assert!(d("auth.step_up_minutes").validate(&json!(16)).is_err());
        assert_eq!(
            d("branding.product_name")
                .validate(&json!("  Acme MDM "))
                .unwrap(),
            json!("Acme MDM")
        );
        assert!(d("branding.product_name")
            .validate(&json!("a\u{7}b"))
            .is_err());
        assert!(d("branding.sign_in_message")
            .validate(&json!("line 1\nline 2"))
            .is_ok());
        assert!(
            d("branding.accent_color")
                .validate(&json!("#1F6FEB"))
                .unwrap()
                == json!("#1f6feb")
        );
        assert!(d("branding.accent_color").validate(&json!("blue")).is_err());
        assert!(d("network.proxy_url")
            .validate(&json!("http://proxy.corp:3128"))
            .is_ok());
        assert!(d("network.proxy_url").validate(&json!("")).is_ok());
        assert!(d("network.proxy_url")
            .validate(&json!("http://user:pw@proxy:3128"))
            .is_err());
        assert!(d("network.proxy_url")
            .validate(&json!("ftp://proxy"))
            .is_err());
        assert!(d("helpdesk.email")
            .validate(&json!("help@corp.example"))
            .is_ok());
        assert!(d("helpdesk.email").validate(&json!("help")).is_err());
        assert!(d("locale.default").validate(&json!("pt-BR")).is_ok());
        assert!(d("locale.default").validate(&json!("english")).is_err());
        assert!(d("updates.approval").validate(&json!("automatic")).is_ok());
        assert!(d("updates.approval").validate(&json!("sometimes")).is_err());
        assert!(d("network.proxy_password").validate(&json!("")).is_err());
        assert!(d("network.proxy_password")
            .validate(&json!("s3cret"))
            .is_ok());
    }

    #[test]
    fn stored_values_win_over_defaults_and_invalid_ones_fall_back() {
        let row = |k: &str, v: Value| Stored {
            key: k.into(),
            value: Some(v),
            secret_sealed: None,
            version: 1,
            updated_by: "t".into(),
            updated_at: Utc::now(),
        };
        let v = Values::from_rows(vec![
            row("auth.session_hours", json!(8)),
            row("auth.lockout_minutes", json!(99999)),
            row("some.future_key", json!("kept")),
        ]);
        assert_eq!(
            v.effective(find("auth.session_hours").unwrap()),
            (json!(8), Source::Database)
        );
        assert_eq!(v.int("auth.lockout_minutes"), 15);
        assert_eq!(v.version("some.future_key"), 1);
    }
}
