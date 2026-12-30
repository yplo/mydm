// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Command definitions and what each one sends. Every command maps to one or a few `/api/v1`
//! calls; anything not covered here is reachable through `mydmctl api`.

mod agent_updates;
mod app_rollout;
mod browser_login;
mod keys;
mod pass_through;
mod sso;
mod staging;
mod user_groups;

use crate::client::{ApiError, Client};
use crate::config::{self, Config, Profile};
use crate::output::{self, Format, Out};
use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use reqwest::Method;
use serde_json::{json, Map, Value};
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "mydmctl",
    version = env!("MYDM_VERSION"),
    about = "Manage a MyDM server from the command line (admin API /api/v1)",
    after_help = "Sign in first: `mydmctl login --server https://mdm.example.com`.\n\
                  Environment: MYDMCTL_SERVER, MYDMCTL_TOKEN, MYDMCTL_PROFILE, MYDMCTL_CA_CERT, MYDMCTL_CONFIG.\n\
                  Exit codes: 0 done, 1 failed, 2 wrong usage, 3 not signed in or not allowed, 4 not found."
)]
pub struct Cli {
    /// Saved sign-in to use (default: the current one, see `mydmctl profiles`).
    #[arg(long, global = true, env = "MYDMCTL_PROFILE")]
    profile: Option<String>,
    /// Server address, overriding the profile's (e.g. https://mdm.example.com).
    #[arg(long, global = true, env = "MYDMCTL_SERVER")]
    server: Option<String>,
    /// Read the bearer token from this file (or `-` for stdin) instead of the profile.
    /// MYDMCTL_TOKEN works too. Tokens are never taken as an argument.
    #[arg(long, global = true, value_name = "FILE")]
    token_file: Option<PathBuf>,
    /// Extra root certificate (PEM) to trust for the server's TLS certificate.
    #[arg(long, global = true, value_name = "PEM", env = "MYDMCTL_CA_CERT")]
    ca_cert: Option<PathBuf>,
    /// Output: table (default), wide (no truncation) or json (the server's answer as is).
    #[arg(short = 'o', long, global = true, value_enum, default_value = "table")]
    output: Format,
    /// Columns to show in tables, comma-separated (dotted paths into nested fields work).
    #[arg(long, global = true, value_delimiter = ',')]
    columns: Option<Vec<String>>,
    /// Leave out the table header.
    #[arg(long, global = true)]
    no_headers: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sign in with a console account (password and second step, or through the console with
    /// `--sso`) or save an API token.
    Login(LoginArgs),
    /// End the console session and forget the profile's token.
    Logout,
    /// Who the server says you are: account, role, permissions and device-group scope.
    Whoami,
    /// Saved sign-ins.
    #[command(subcommand)]
    Profiles(ProfilesCmd),
    /// Enrolled devices: list, show, inventory, commands, owner, reinstall.
    #[command(subcommand, alias = "device")]
    Devices(DevicesCmd),
    /// Device groups and the policies assigned to them.
    #[command(subcommand, alias = "group")]
    Groups(GroupsCmd),
    /// Policies, their signed versions, templates and setting types.
    #[command(subcommand, alias = "policy")]
    Policies(PoliciesCmd),
    /// Branch sites, the device groups they serve and their edges (content caches).
    #[command(subcommand, alias = "site")]
    Sites(SitesCmd),
    /// Remote staging machines: pairing, work and results bundles, regular sync of a transfer folder.
    #[command(subcommand)]
    Staging(staging::StagingCmd),
    /// Pass-through downloads: whether they are on, files whose source changed, Store.
    #[command(subcommand)]
    PassThrough(pass_through::PassThroughCmd),
    /// Location sites: places device locations are matched to by Wi-Fi or subnet (contract §42).
    #[command(subcommand, name = "location-sites")]
    LocationSites(LocationSitesCmd),
    /// Ransomware incidents: what devices stopped or reported, and what to do about it.
    #[command(subcommand)]
    Ransomware(RansomwareCmd),
    /// Enrollment tokens, one-line install commands and Android QR codes.
    #[command(subcommand)]
    Enroll(EnrollCmd),
    /// Apps, the content store, agent releases and upstream app updates.
    #[command(subcommand, alias = "app")]
    Apps(AppsCmd),
    /// Games devices report, where that is turned on (setting `inventory.games`).
    #[command(subcommand)]
    Games(GamesCmd),
    /// Windows updates from the update catalog and their approvals.
    #[command(subcommand)]
    Updates(UpdatesCmd),
    /// Agent releases on devices: rollout, halt and resume, pins per group, Update now.
    #[command(subcommand, name = "agent-updates", alias = "agent-update")]
    AgentUpdates(agent_updates::AgentUpdatesCmd),
    /// Windows driver updates: list, add by hand, approve per group.
    #[command(subcommand, alias = "driver")]
    Drivers(DriversCmd),
    /// Firmware of Linux devices: list, approve, go back.
    #[command(subcommand)]
    Firmware(FirmwareCmd),
    /// Network boot: images, install profiles, hardware, pairings, boot codes, sessions.
    #[command(subcommand)]
    Boot(BootCmd),
    /// Device users: the people devices are assigned to.
    #[command(subcommand, alias = "user")]
    Users(UsersCmd),
    /// User groups: policies that follow people to all their devices.
    #[command(subcommand, alias = "user-group")]
    UserGroups(user_groups::UserGroupsCmd),
    /// Settings sync: who syncs, storage, limits, link codes, device links, app definitions
    /// (docs/design/user-settings-sync.md). Shows names and sizes only: the data is encrypted.
    #[command(subcommand)]
    UserSync(UserSyncCmd),
    /// Console accounts (local sign-in) of administrators.
    #[command(subcommand, alias = "admin")]
    Admins(AdminsCmd),
    /// Roles: the built-in ones and your own (Owner).
    #[command(subcommand, alias = "role")]
    Roles(RolesCmd),
    /// Every permission, and whether a custom role may hold it (Owner).
    Permissions,
    /// API tokens for scripts and integrations.
    #[command(subcommand, alias = "token")]
    Tokens(TokensCmd),
    /// Single sign-on to web apps with MyDM as the identity provider: apps, client secrets,
    /// sessions, signing keys.
    #[command(subcommand)]
    Sso(sso::SsoCmd),
    /// The console's SAML identity provider and MyDM's SAML signing keys (Owner).
    #[command(subcommand)]
    Saml(sso::SamlCmd),
    /// Requests for temporary admin rights on Windows and Linux devices.
    #[command(subcommand)]
    AdminAccess(AdminAccessCmd),
    /// Scripts and free commands for Windows, Linux and FreeBSD: the library, approvals, runs and
    /// their output (docs/contracts/v1.md §32).
    #[command(subcommand, alias = "script")]
    Scripts(ScriptsCmd),
    /// App control: allow and block lists (PLAN.md, "Application allow and block lists").
    #[command(subcommand, alias = "app-list")]
    AppLists(AppListsCmd),
    /// App control: training, suggestions, the replay check, events and users' requests.
    #[command(subcommand)]
    AppControl(AppControlCmd),
    /// USB control on Windows and Linux: devices plugged in, blocks, users' requests.
    #[command(subcommand)]
    Usb(UsbCmd),
    /// Global server settings (the console's Settings page).
    #[command(subcommand, alias = "setting")]
    Settings(SettingsCmd),
    /// Compliance profile results.
    #[command(subcommand)]
    Compliance(ComplianceCmd),
    /// Banned client addresses (too many failed sign-ins or enrollments, or probing) and unbanning.
    #[command(subcommand, alias = "ban")]
    Bans(BansCmd),
    /// The emergency Owner account: its state and the sign-ins with it, and confirming one (Owner).
    /// It is made, and its password shown, only in the console.
    #[command(subcommand, name = "break-glass")]
    BreakGlass(BreakGlassCmd),
    /// Certificate authorities: the root CAs and their replacement, and the intermediates
    /// (docs/design/root-ca-rotation.md). Root keys stay offline (`keytool ca-root-next`).
    #[command(subcommand)]
    Pki(PkiCmd),
    /// Signing keys and key manifests: list, create, activate, retire, revoke (Owner). The trust
    /// root signs the manifests offline (`keytool manifest-sign`).
    #[command(subcommand, alias = "key")]
    Keys(keys::KeysCmd),
    /// Hardware OTP tokens for the second factor at the sign-in: import seed files (PSKC or CSV),
    /// assign by serial number, unassign, retire (docs/contracts/v1.md §35.8).
    #[command(subcommand, name = "signin-tokens")]
    SigninTokens(SigninTokensCmd),
    /// Encrypted backups of the database and content store: recent runs, and a run now (Owner).
    #[command(subcommand, alias = "backup")]
    Backups(BackupsCmd),
    /// Storage budget of the content store: usage, unused files, the database's largest tables,
    /// and a check now (deletes unused files when `storage.mode` is `prune`).
    #[command(subcommand)]
    Storage(StorageCmd),
    /// Log forwarding: whether the audit log reaches the log server, a test message, older
    /// entries. Its settings are `settings list --category syslog`.
    #[command(subcommand)]
    Syslog(SyslogCmd),
    /// Device reports that arrived while the server was busy: how many wait, which failed, retry.
    #[command(subcommand)]
    Ingest(IngestCmd),
    /// Windows services across the fleet and the service catalogue (docs/contracts/v1.md §26).
    #[command(subcommand, alias = "service")]
    Services(ServicesCmd),
    /// The service catalogue: every service MyDM knows and what breaks without it (the
    /// same as `services catalog`; contract §26.4 names it this way).
    #[command(name = "service-catalog")]
    ServiceCatalog {
        /// windows or linux.
        #[arg(long, default_value = "windows")]
        platform: String,
    },
    /// Requests from devices for apps the store doesn't offer (unapproved apps).
    #[command(subcommand, name = "store-requests", alias = "store-request")]
    StoreRequests(StoreRequestsCmd),
    /// People's requests to take their device out of management.
    #[command(subcommand, name = "removal-requests", alias = "removal-request")]
    RemovalRequests(RemovalRequestsCmd),
    /// Web sites installed on devices as apps (docs/contracts/v1.md §28).
    #[command(subcommand, name = "web-apps", alias = "web-app")]
    WebApps(WebAppsCmd),
    /// Ready-made sets of free apps applied to a device group (PLAN.md, "Application templates").
    #[command(subcommand, name = "app-templates", alias = "app-template")]
    AppTemplates(AppTemplatesCmd),
    /// The local administrator named after the organization, and the sign-in with a MyDM username,
    /// in the default policies: what publishing would change, publish it, or say "not now".
    #[command(subcommand, name = "company-admin")]
    CompanyAdmin(CompanyAdminCmd),
    /// Recent audit log entries and whether the hash chain is intact.
    Audit {
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Call any admin API endpoint: `mydmctl api GET devices`, `mydmctl api POST device-groups -d '{"name":"x"}'`.
    Api(ApiArgs),
    /// Offline keys, run away from the server: trust roots and key manifests, release keys and
    /// signed agent releases, the agent index, the X.509 root CA. `mydmctl keytool help` lists
    /// the commands. Needs no sign-in and sends nothing.
    #[command(disable_help_flag = true)]
    Keytool {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
        args: Vec<String>,
    },
    /// Version, copyright, licence and where the source is. Needs no sign-in.
    About,
    /// Print the copyright, licence and attribution notice (NOTICE) mydmctl is distributed
    /// under: LGPL-3.0-only with additional terms under GPL-3.0 section 7(b). Needs no sign-in.
    Notices,
}

/// NOTICE, built in so a lone binary carries it (GPL-3.0 section 7(b) terms).
pub const NOTICE: &str = include_str!("../../../../NOTICE");

/// `mydmctl about`: names MyDM with its link, as NOTICE's terms ask of legal notices.
pub fn about_text() -> String {
    format!(
        "mydmctl {}\n\
         © 2026 MyDM contributors\n\
         License: LGPL-3.0-only, with additional terms under GPL-3.0 section 7(b) (mydmctl notices)\n\
         Source code: https://github.com/yplo/mydm\n",
        env!("MYDM_VERSION")
    )
}

// ---------------------------------------------------------------------------------------------

#[derive(Args)]
struct LoginArgs {
    /// Sign in through the web console: open the address shown here in a browser (on any computer),
    /// sign in as usual (identity provider, password or security key) and approve.
    #[arg(long, conflicts_with_all = ["username", "password_stdin", "token_stdin", "factor", "code"])]
    sso: bool,
    /// With --sso: only print the address, don't open a browser.
    #[arg(long, requires = "sso")]
    no_browser: bool,
    /// Console account name (prompted when missing and no token is given).
    #[arg(long, short = 'u')]
    username: Option<String>,
    /// Read the password from the first line of stdin (for scripts).
    #[arg(long)]
    password_stdin: bool,
    /// Save an API token (`mdmapi_…`) read from stdin instead of signing in with a password.
    #[arg(long, conflicts_with_all = ["username", "password_stdin"])]
    token_stdin: bool,
    /// Second step to use: totp (authenticator app), hotp or recovery (a recovery code).
    #[arg(long, value_parser = ["totp", "hotp", "recovery"])]
    factor: Option<String>,
    /// The one-time code (prompted when missing). One-time codes are harmless in the process
    /// list once used; the password never goes on the command line.
    #[arg(long)]
    code: Option<String>,
}

#[derive(Subcommand)]
enum ProfilesCmd {
    /// List saved sign-ins.
    List,
    /// Make a profile the default.
    Use { name: String },
    /// Forget a profile (does not end its session; use `mydmctl logout` for that).
    Remove { name: String },
}

#[derive(Args, Default)]
struct Paging {
    /// Fetch every page.
    #[arg(long)]
    all: bool,
    /// Rows per page (server default and maximum apply).
    #[arg(long)]
    limit: Option<u32>,
    /// Continue after this cursor (printed under a table that has more rows).
    #[arg(long)]
    cursor: Option<String>,
}

#[derive(Subcommand)]
enum NamingCmd {
    /// The default rule and those of the policies.
    List,
    /// Ready-made templates and the placeholders of your own.
    Templates,
    /// Change the default rule, e.g. "{initials}-{model}", and turn it on. A policy with the setting
    /// Device naming overrides it for its groups. Devices already enrolled keep their names.
    Set {
        template: String,
        /// Change the computer's own host name too, once.
        #[arg(long)]
        hostname: bool,
        /// Restart Windows PCs for it when their update schedule allows it.
        #[arg(long, requires = "hostname")]
        restart: bool,
    },
    /// Turn the default rule off; devices keep the names it gave.
    Off,
    /// What a template would call the devices. Changes nothing.
    Preview {
        template: String,
        /// The rule whose devices to list (ID); without it the default rule's.
        #[arg(long)]
        rule: Option<String>,
        #[arg(long)]
        hostname: bool,
    },
    /// Rename the devices a rule covers now, except those an admin named.
    Apply {
        /// The rule's ID.
        rule: String,
        /// Change their host names too.
        #[arg(long)]
        hostname: bool,
        #[arg(long, requires = "hostname")]
        restart: bool,
        #[arg(long)]
        yes: bool,
    },
}

/// Devices prepared before they are handed out.
#[derive(Subcommand)]
enum WaitingCmd {
    /// Those still waiting (with --paired, also those a device has taken over).
    List {
        #[arg(long)]
        paired: bool,
    },
    /// Prepare a device and show its pairing code (once).
    Add {
        /// Becomes the device's asset tag.
        name: String,
        /// windows, linux, android or freebsd.
        #[arg(long)]
        platform: String,
        /// Device group (name or ID).
        #[arg(long)]
        group: Option<String>,
        /// Device user it will belong to (username or ID).
        #[arg(long)]
        user: Option<String>,
        /// Android: fully_managed (default) or cope_work_profile.
        #[arg(long)]
        mode: Option<String>,
        /// Android: save the QR code as SVG here (it is a secret: it holds the code).
        #[arg(long)]
        svg: Option<PathBuf>,
    },
    /// Make a new pairing code; the one before stops working.
    Code {
        id: String,
        /// Android: save the QR code as SVG here (it is a secret: it holds the code).
        #[arg(long)]
        svg: Option<PathBuf>,
    },
    /// Delete a waiting device; its code stops working.
    Delete { id: String },
}

// Parsed once per run, so its size (`List` has many filters) costs nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum DevicesCmd {
    /// Waiting devices and their pairing codes.
    #[command(subcommand)]
    Waiting(WaitingCmd),
    /// Naming rules: templates that name devices by themselves.
    #[command(subcommand)]
    Naming(NamingCmd),
    /// List devices.
    List {
        /// Search hostname, serial, asset tag and IMEI.
        #[arg(long, short = 'q')]
        search: Option<String>,
        /// windows, linux or android.
        #[arg(long)]
        platform: Option<String>,
        /// active, retired, …
        #[arg(long)]
        status: Option<String>,
        /// Device group (name or ID).
        #[arg(long)]
        group: Option<String>,
        /// Only devices of this device user (ID).
        #[arg(long)]
        user: Option<String>,
        /// Only devices assigned to nobody.
        #[arg(long)]
        unassigned: bool,
        /// Only devices whose downloads wait: held back while roaming or on a metered network,
        /// or paused by the user (contract §45).
        #[arg(long)]
        downloads_held: bool,
        /// Leave out retired devices.
        #[arg(long)]
        hide_retired: bool,
        /// Only live devices in this state of their last policy report, as the console's home
        /// page counts them.
        #[arg(long, value_parser = ["compliant", "non_compliant", "pending", "not_reporting"])]
        compliance: Option<String>,
        /// Only live devices last seen like this, as the home page counts them: `not_seen` is
        /// longer ago than the setting `devices.not_seen_days`.
        #[arg(long, value_parser = ["recent", "not_seen", "never"])]
        seen: Option<String>,
        /// `none`: only live Windows, Linux and FreeBSD devices without any compliance profile
        /// result, as the Compliance page counts them.
        #[arg(long, value_parser = ["none"])]
        profile_results: Option<String>,
        /// `waiting`: only live devices whose certificate ended too long ago, asking to come back.
        #[arg(long, value_parser = ["waiting"])]
        reconnect: Option<String>,
        /// Only devices counted by this number of the Compliance page's Services tile.
        #[arg(long, value_parser = ["reporting", "finding", "failed", "rolled_back", "pending_reboot"])]
        services: Option<String>,
        /// Only devices counted by this number of the Security tools page: `reporting`, `stale`,
        /// `with_<category>` or `without_<category>` (antimalware, edr, siem, nac, vulnerability).
        #[arg(long)]
        security: Option<String>,
        /// With `--security stale`: signatures older than this many days (default 7).
        #[arg(long)]
        stale_days: Option<u32>,
        /// Only live devices with this installed app, by its key (`apps installed`).
        #[arg(long)]
        app_key: Option<String>,
        /// With `--app-key`: only this version of the app.
        #[arg(long, requires = "app_key")]
        app_version: Option<String>,
        /// Only active devices whose MyDM agent has this version.
        #[arg(long)]
        agent_version: Option<String>,
        #[command(flatten)]
        paging: Paging,
    },
    /// Commands devices ran or refused that failed within the setting
    /// `devices.failed_commands_days`, newest first (devices in your groups only).
    FailedCommands {
        /// Only this command type (`lock`, `reboot`, …).
        #[arg(long = "type")]
        kind: Option<String>,
        /// Rows per page.
        #[arg(long)]
        limit: Option<u32>,
        /// Rows to skip.
        #[arg(long)]
        offset: Option<u32>,
    },
    /// Show one device.
    Get { id: String },
    /// Inventory sections, or one of them (os, hardware, security_tools, containers, …).
    Inventory {
        id: String,
        section: Option<String>,
        /// The inventory as it was at this time (RFC 3339, e.g. 2026-11-01T00:00:00Z).
        #[arg(long)]
        as_of: Option<String>,
    },
    /// Hardware components (memory, disks, monitors, batteries, …).
    Hardware {
        id: String,
        /// Also components that were removed.
        #[arg(long)]
        removed: bool,
    },
    /// Timeline: inventory changes, hardware and management events, newest first.
    Timeline {
        id: String,
        /// Comma-separated: apps, hardware, security, inventory, management.
        #[arg(long)]
        kinds: Option<String>,
        /// Rows before this time (the previous page's `next_cursor`).
        #[arg(long)]
        before: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Inventory change history.
    Changes {
        id: String,
        #[arg(long)]
        section: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Installed apps.
    Apps { id: String },
    /// How each app got onto the device: feed, policy, installer, programs (`-o json` has every step).
    AppOrigins { id: String },
    /// Compliance reports (per-setting states).
    Reports { id: String },
    /// Commands sent to the device and their results.
    Commands {
        id: String,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Send a signed command: sync, lock, reboot, message, unlock_account,
    /// compliance_check, start_lost_mode, stop_lost_mode, … (`wipe` and `unenroll` have their own
    /// commands).
    Command {
        id: String,
        #[arg(value_name = "TYPE")]
        command_type: String,
        /// Parameters as JSON (`{"text":"…"}`), `@file` or `-` for stdin.
        #[arg(long)]
        params: Option<String>,
        /// Seconds the command stays valid.
        #[arg(long)]
        ttl: Option<i64>,
    },
    /// Ask the device to sync now.
    Sync { id: String },
    /// Lock the device's screen.
    Lock { id: String },
    /// Restart the device.
    Reboot {
        id: String,
        /// Wait until the device's update schedule (business hours, activity) allows it. Agents
        /// without the schedule restart at once.
        #[arg(long)]
        when_allowed: bool,
    },
    /// Show a message on the device.
    Message { id: String, text: String },
    /// Erase the device. Asks for confirmation unless --yes. Computers: see `erase-info`.
    Wipe {
        id: String,
        /// A Linux computer: ID of the boot profile it is reinstalled with.
        #[arg(long)]
        boot_profile: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Whether a device can be erased from MyDM (or why not), and how its last erase went.
    EraseInfo { id: String },
    /// Remove management from the device. Asks for confirmation unless --yes.
    Unenroll {
        id: String,
        /// Keep the security hardening settings on the device (agents that support it).
        #[arg(long)]
        keep_settings: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Replace the device with new hardware (contract §43): prints a one-use token (or QR
    /// data) for it, or waits for a serial. The new hardware gets the group, user and mode.
    Replace {
        id: String,
        /// Link the next enrollment of this serial instead of making a token.
        #[arg(long)]
        serial: Option<String>,
        /// The new hardware's platform when it differs (needs --confirm-platform-change).
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        confirm_platform_change: bool,
        /// wipe_now, wipe_on_contact (default for phones), retire (default for computers) or
        /// overlap.
        #[arg(long)]
        retire_old: Option<String>,
        /// When an old Linux computer is erased: ID of the boot profile it is reinstalled with.
        #[arg(long)]
        boot_profile: Option<String>,
        /// With `overlap`: days the old device stays (default 7).
        #[arg(long)]
        overlap_days: Option<i32>,
        /// How long the token or serial waits (default 72).
        #[arg(long)]
        expires_in_hours: Option<i64>,
        /// Asks for confirmation unless --yes when the old device will be wiped.
        #[arg(long)]
        yes: bool,
    },
    /// What a replacement would carry over, and warnings.
    ReplacePreview { id: String },
    /// Replacements and their state.
    Replacements {
        /// waiting_approval, approved, denied, pending, enrolled, done, cancelled or expired.
        #[arg(long)]
        status: Option<String>,
    },
    /// Cancel a replacement that still waits for approval or its hardware (revokes its token).
    ReplaceCancel { replacement_id: String },
    /// Approve a replacement another admin asked for (setting `devices.replace_approval`).
    ReplaceApprove {
        replacement_id: String,
        /// Asks for confirmation unless --yes: the old device may be erased.
        #[arg(long)]
        yes: bool,
    },
    /// Deny a replacement that waits for approval.
    ReplaceDeny { replacement_id: String },
    /// Start an approved replacement: prints the one-use token (or QR data) for the new hardware.
    ReplaceStart { replacement_id: String },
    /// Where the device has been (newest first; every read is audited).
    Locations {
        id: String,
        /// RFC 3339 times.
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Ask the device for its location now.
    Locate { id: String },
    /// What the network troubleshooter found and relaxed on the device, newest first
    /// (docs/design/network-troubleshooter.md).
    Netcheck { id: String },
    /// Approve installing the packages this Linux device's settings need (contract §48). Only what
    /// its policy allows under "Automatic setup of what settings need".
    Setup {
        id: String,
        /// What to set up, e.g. nftables (repeatable). Default: everything waiting for approval.
        #[arg(long = "recipe")]
        recipes: Vec<String>,
    },
    /// Helm apps on the device's Kubernetes cluster and their updates.
    HelmApps { id: String },
    /// Containers on the device outside Kubernetes and whether their image has an update.
    ContainerImages { id: String },
    /// Put a Helm app into a policy on the chart version it runs: approved versions then update it
    /// and keep its settings.
    ManageHelmApp {
        id: String,
        /// The app's name in Helm.
        name: String,
        #[arg(long)]
        cluster: String,
        #[arg(long)]
        namespace: String,
        /// Policy (name or ID); its next version is published.
        #[arg(long)]
        policy: String,
        /// The tracked chart its updates come from (ID, see `helm-apps -o json`).
        #[arg(long)]
        source: String,
        /// Wait while pods with this label run.
        #[arg(long)]
        wait_for_pods: Option<String>,
        /// Minutes the new version gets to become ready before the old one comes back.
        #[arg(long)]
        timeout_minutes: Option<u32>,
        /// Use the Helm the device has (3.14 or newer) instead of waiting for MyDM's.
        #[arg(long)]
        use_device_helm: bool,
    },
    /// Put a container into a policy: approved versions of its tracked image then replace it with
    /// its settings kept, and the old one comes back when the new one fails.
    ManageContainer {
        id: String,
        /// The container's name.
        name: String,
        /// `docker` or `podman`.
        #[arg(long, default_value = "docker")]
        engine: String,
        /// Policy (name or ID); its next version is published.
        #[arg(long)]
        policy: String,
        /// The tracked image its updates come from (ID, see `container-images -o json`).
        #[arg(long)]
        source: String,
        /// Seconds the new container must stay up and healthy.
        #[arg(long)]
        health_seconds: Option<u32>,
        /// Change the tag in the `image:` line of its Compose file when a version needs another.
        #[arg(long)]
        edit_compose: bool,
        /// Remove the old image once the new container proved itself.
        #[arg(long)]
        remove_old_image: bool,
    },
    /// A device whose certificate ended too long ago asks to come back: show it, let it in once
    /// within 7 days, or take that back.
    Reconnect {
        id: String,
        #[arg(long, conflicts_with = "withdraw")]
        allow: bool,
        #[arg(long)]
        withdraw: bool,
    },
    /// Lost mode: a full-screen message, location every 2 minutes (contract §42).
    #[command(subcommand)]
    LostMode(LostModeCmd),
    /// Rename a device in MyDM, and with --hostname the computer itself (Windows, Linux, FreeBSD).
    Rename {
        id: String,
        /// The new name.
        #[arg(required_unless_present = "reset")]
        name: Option<String>,
        /// Show the host name the device reports again.
        #[arg(long, conflicts_with_all = ["name", "hostname"])]
        reset: bool,
        /// Change the computer's own host name too. Windows uses it after a restart.
        #[arg(long)]
        hostname: bool,
        /// Restart a Windows PC when its update schedule allows it.
        #[arg(long, requires = "hostname")]
        restart: bool,
    },
    /// Change the asset tag or the device user.
    Set {
        id: String,
        #[arg(long)]
        asset_tag: Option<String>,
        /// Device user ID or username.
        #[arg(long, conflicts_with = "no_user")]
        user: Option<String>,
        /// Assign the device to nobody.
        #[arg(long)]
        no_user: bool,
    },
    /// An offline unlock code for a challenge shown on the device.
    UnlockCode {
        id: String,
        /// What the code unlocks (e.g. unlock, reset_passcode, pause).
        #[arg(long)]
        action: String,
        #[arg(long)]
        challenge: String,
    },
    /// Escrowed accounts and BitLocker keys (metadata only; viewing a secret needs the console's
    /// step-up).
    Credentials { id: String },
    /// Local accounts' password resets and their state (resetting one needs the console's
    /// step-up).
    PasswordResets { id: String },
    /// Arm a network-boot reinstall (or --cancel it).
    Reinstall {
        id: String,
        /// Install profile (ID or name); default: the one the device was installed with.
        #[arg(long)]
        profile: Option<String>,
        /// Hours the reinstall stays armed.
        #[arg(long)]
        hours: Option<i64>,
        /// Have the agent start the computer from the network once (UEFI), so nobody has to.
        #[arg(long, conflicts_with_all = ["cancel", "status"])]
        network_start: bool,
        /// With --network-start: restart it in a minute instead of waiting until somebody does.
        #[arg(long, requires = "network_start")]
        restart_now: bool,
        #[arg(long)]
        cancel: bool,
        /// Only show whether one is armed, and whether MyDM can start it from the network.
        #[arg(long, conflicts_with = "cancel")]
        status: bool,
    },
}

#[derive(Subcommand)]
enum GroupsCmd {
    List,
    Create {
        name: String,
    },
    /// Archive a group (devices keep their policies until moved; history is kept).
    Delete {
        group: String,
        #[arg(long)]
        yes: bool,
    },
    /// Policies assigned to a group.
    Policies {
        group: String,
    },
    /// Set the group's policies (replaces the list). Each --policy is NAME_OR_ID[@VERSION][:PRIORITY];
    /// without a version the latest is used.
    Assign {
        group: String,
        #[arg(long = "policy", required = true)]
        policies: Vec<String>,
    },
    /// Remove every policy from the group.
    Unassign {
        group: String,
    },
    /// Agent settings overridden for this group.
    Settings {
        group: String,
    },
    /// How many package downloads of the group run at once; without an option, show it.
    Pacing {
        group: String,
        /// The group's own number, 0 for no limit.
        #[arg(long, conflicts_with = "default")]
        downloads_at_once: Option<u32>,
        /// Follow the server setting again.
        #[arg(long)]
        default: bool,
    },
}

#[derive(Subcommand)]
enum LostModeCmd {
    /// Put the device in lost mode.
    Start {
        id: String,
        /// Shown on the screen (1-200 characters).
        #[arg(long)]
        message: String,
        /// A number to call (digits, spaces, + - ( )).
        #[arg(long)]
        phone: Option<String>,
        #[arg(long)]
        footnote: Option<String>,
        /// Ring at full volume for 2 minutes.
        #[arg(long)]
        play_sound: bool,
        /// Wipe after this many hours in lost mode (asks for confirmation unless --yes).
        #[arg(long)]
        wipe_after_hours: Option<i64>,
        #[arg(long)]
        yes: bool,
    },
    /// Leave lost mode.
    Stop { id: String },
}

#[derive(Subcommand)]
enum RansomwareCmd {
    /// Incidents, newest first; open ones unless --all.
    List {
        /// Resolved ones too.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        limit: Option<i64>,
    },
    /// Say what an incident was and close it.
    Resolve {
        device: String,
        incident: String,
        #[arg(long = "as", value_parser = ["malicious", "false_alarm", "test"])]
        resolution: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Open a resolved incident again.
    Reopen { device: String, incident: String },
    /// Let a program run again on a device, by its SHA-256.
    Release {
        device: String,
        sha256: String,
        #[arg(long)]
        yes: bool,
    },
    /// Cut a device off from the network; only the MyDM server stays reachable.
    Isolate {
        device: String,
        #[arg(long, default_value_t = 240)]
        minutes: i64,
        #[arg(long)]
        yes: bool,
    },
    /// Put a device back on the network.
    Reconnect { device: String },
}

#[derive(Subcommand)]
enum LocationSitesCmd {
    /// Sites with their Wi-Fi networks and subnets.
    List,
    /// Add a site (`-d` JSON: name, building, floor, lat, lon, bssids, ssids, subnets).
    Create {
        /// JSON, `@file` or `-` for stdin.
        #[arg(short = 'd', long)]
        data: String,
    },
    /// Replace a site's fields (same JSON as create).
    Update {
        id: String,
        #[arg(short = 'd', long)]
        data: String,
    },
    Delete {
        id: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum SitesCmd {
    /// Sites with their groups and edges.
    List,
    /// A new site serving these groups (names or IDs).
    Create {
        name: String,
        #[arg(long = "group")]
        groups: Vec<String>,
    },
    /// Set the groups a site serves (replaces the list; a group moves from another site).
    Groups {
        site: String,
        #[arg(long = "group")]
        groups: Vec<String>,
    },
    Rename {
        site: String,
        name: String,
    },
    /// Delete a site: its groups are released and its edges revoked.
    Delete {
        site: String,
        #[arg(long)]
        yes: bool,
    },
    /// Edges of every site.
    Edges,
    /// Add an edge to a site; prints its one-time join token (shown once).
    AddEdge {
        site: String,
        name: String,
        /// The address devices at the site download from (http:// or https://).
        #[arg(long)]
        url: String,
    },
    /// A new join token for an edge (it joins again; its old credential stops working).
    JoinToken {
        edge: String,
    },
    /// Revoke an edge at once.
    RevokeEdge {
        edge: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum PoliciesCmd {
    List,
    /// Show a policy.
    Get {
        policy: String,
    },
    /// Show a published version with its settings (default: the latest).
    Version {
        policy: String,
        version: Option<i64>,
    },
    /// Create an empty policy.
    Create {
        name: String,
        #[arg(long)]
        description: Option<String>,
    },
    /// Rename or describe a policy.
    Update {
        policy: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete (archive) a policy no group has assigned (its signed versions and history stay).
    Delete {
        policy: String,
        #[arg(long)]
        yes: bool,
    },
    /// Whether the policy is on every device group, with the version new groups get, the
    /// priority and the exceptions.
    AllGroups {
        policy: String,
    },
    /// Put the policy on every device group, future ones and devices without a group included,
    /// or change its version, priority or exceptions.
    AllGroupsSet {
        policy: String,
        /// Move every group to this version (an older one rolls back). Default: the newest the
        /// first time, later each group keeps the version it has.
        #[arg(long)]
        version: Option<i64>,
        /// Default: 10 the first time, later as it is.
        #[arg(long, allow_hyphen_values = true)]
        priority: Option<i32>,
        /// A device group (name or ID) that doesn't get it; repeat for more. Replaces the list.
        #[arg(long = "except")]
        except: Vec<String>,
        /// Empty the list of exceptions.
        #[arg(long, conflicts_with = "except")]
        no_exceptions: bool,
        #[arg(long)]
        yes: bool,
    },
    /// No longer put the policy on every device group: the groups keep it as an ordinary
    /// assignment, or lose it with `--unassign`.
    AllGroupsEnd {
        policy: String,
        #[arg(long)]
        unassign: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Publish a new signed version from a JSON file: `{"settings":[…]}` or a bare array
    /// (`-` reads stdin). Get a starting point with `mydmctl policies version <p> -o json`.
    /// Without a change since the latest version there is nothing to sign, and it is refused
    /// (`mydmctl policies unpublished <p>` says what a new version would change).
    Publish {
        policy: String,
        #[arg(long, short = 'f')]
        file: PathBuf,
        /// Sign the same content as a new version: only where the latest one lacks a signature of
        /// the current key and MyDM can't sign it again by itself (`unpublished` says
        /// `signature`). Look at the version first.
        #[arg(long)]
        sign_again: bool,
    },
    /// Whether publishing would change anything, and why.
    Unpublished {
        policy: String,
    },
    /// Show the policy's unpublished draft with what stops it being published, or with `-f`
    /// save a JSON file (as for `publish`) as the draft. Devices get nothing until it is
    /// published (docs/design/policy-drafts-and-install-plans.md).
    Draft {
        policy: String,
        #[arg(long, short = 'f')]
        file: Option<PathBuf>,
    },
    /// Publish the draft as the next signed version (needs `policy.publish`).
    DraftPublish {
        policy: String,
        /// Accept the warnings of Windows service settings that turn off a service Windows or
        /// MyDM relies on.
        #[arg(long)]
        confirm_warnings: bool,
    },
    /// Discard the draft.
    DraftDiscard {
        policy: String,
    },
    /// Ready-made policies.
    Templates,
    /// Create a policy from a template and publish its first version (nothing changes on devices
    /// until it is assigned to a group).
    FromTemplate {
        template: String,
        /// Name for the new policy (default: the template's).
        #[arg(long)]
        name: Option<String>,
    },
    /// Setting types the server knows (type@major), with their platforms.
    SettingTypes,
    /// Preview a stacked policy from a JSON file (`{"stack":{…},"settings":[…]}`, `-` reads
    /// stdin): the resolved settings, where each comes from, relaxed compliance rules and problems
    /// (docs/design/policy-stacking.md). Changes nothing. `publish -f` takes the same file.
    Resolve {
        #[arg(long, short = 'f')]
        file: PathBuf,
        /// The policy the stack is for (checks loops and what a publish would refuse).
        #[arg(long)]
        policy: Option<String>,
    },
    /// What a policy (or with --template, a template) is built from and what is built from it.
    Deps {
        policy: String,
        #[arg(long)]
        template: bool,
    },
    /// Bring the stacked policies built on this policy (or template) up to date with it: drafts,
    /// or with --publish new versions (docs/design/policy-stacking.md).
    RefreshDependents {
        policy: String,
        #[arg(long)]
        template: bool,
        #[arg(long)]
        publish: bool,
        /// Pinned layers move to the latest version too.
        #[arg(long)]
        move_pins: bool,
        /// Only show what would change.
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        confirm_warnings: bool,
    },
    /// Which devices can carry out a version's (default: the latest) or the draft's settings,
    /// from what they last reported; server gaps are printed first
    /// (docs/design/dependency-checks-and-automatic-setup.md). Changes nothing.
    Readiness {
        policy: String,
        version: Option<i64>,
        /// Check the unpublished draft instead of a version.
        #[arg(long, conflicts_with = "version")]
        draft: bool,
        /// Only this group's devices (default: the groups the policy is assigned to).
        #[arg(long)]
        group: Option<String>,
    },
}

#[derive(Subcommand)]
enum EnrollCmd {
    /// Enrollment tokens.
    Tokens,
    /// Create an enrollment token (the secret is shown once).
    CreateToken(TokenOpts),
    /// Revoke an enrollment token.
    RevokeToken { id: String },
    /// A token plus the Linux and Windows one-line install commands.
    OneLiner {
        #[command(flatten)]
        token: TokenOpts,
        /// token (default) or oidc (the user signs in at enrollment).
        #[arg(long)]
        method: Option<String>,
    },
    /// A token plus the Android provisioning QR code.
    AndroidQr {
        /// Device group (name or ID).
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        ttl_hours: Option<i64>,
        #[arg(long)]
        max_uses: Option<i32>,
        /// fully_managed (default) or cope_work_profile.
        #[arg(long)]
        mode: Option<String>,
        /// Wi-Fi to join during setup.
        #[arg(long)]
        wifi_ssid: Option<String>,
        /// NONE, WPA, WEP or EAP.
        #[arg(long, requires = "wifi_ssid")]
        wifi_security: Option<String>,
        /// Read the Wi-Fi password from stdin.
        #[arg(long, requires = "wifi_ssid")]
        wifi_password_stdin: bool,
        /// Save the QR code as SVG here (it is a secret: it holds the token).
        #[arg(long)]
        svg: Option<PathBuf>,
    },
    /// A token plus the link and QR code for personal Android phones (work profile).
    AndroidByod {
        /// Device group (name or ID).
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        description: Option<String>,
        /// Default 168 (7 days), at most 720.
        #[arg(long)]
        ttl_hours: Option<i64>,
        #[arg(long)]
        max_uses: Option<i32>,
        /// Save the QR code as SVG here (it is a secret: it holds the token).
        #[arg(long)]
        svg: Option<PathBuf>,
    },
}

#[derive(Args)]
struct TokenOpts {
    /// windows, linux or android.
    #[arg(long)]
    platform: Option<String>,
    /// Device group (name or ID).
    #[arg(long)]
    group: Option<String>,
    #[arg(long)]
    description: Option<String>,
    /// Devices that may use it (default 1).
    #[arg(long)]
    max_uses: Option<i32>,
    /// Hours it stays valid (default 24, at most 720).
    #[arg(long)]
    ttl_hours: Option<i64>,
}

#[derive(Subcommand)]
enum GamesCmd {
    /// Games with how many devices have them.
    List {
        /// Part of the name.
        #[arg(long, short = 'q')]
        search: Option<String>,
        /// windows, linux or android.
        #[arg(long)]
        platform: Option<String>,
        /// steam, epic, gog, xbox or android.
        #[arg(long)]
        launcher: Option<String>,
        /// Device group (name or ID).
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        limit: Option<i64>,
    },
    /// The devices that have one game.
    Devices {
        /// steam, epic, gog, xbox or android.
        launcher: String,
        /// The launcher's ID of the game (`games list` shows it).
        id: String,
        #[arg(long, default_value = "windows")]
        platform: String,
    },
}

/// What a policy does with other versions of an app and with one somebody uninstalled. Left out:
/// the mode's default.
#[derive(clap::Args, Debug)]
struct ChoiceArgs {
    /// An older version on a device: update it by itself, or offer it for people to update
    /// (default update; store: offer).
    #[arg(long, value_parser = ["update", "offer"])]
    when_older: Option<String>,
    /// A newer version on a device: restore the approved one, or keep the newer one (default
    /// install: restore; other modes and Android: keep). On Android going back deletes the app's
    /// data on the device.
    #[arg(long, value_parser = ["restore", "keep"])]
    when_newer: Option<String>,
    /// With `--when-newer restore` for Android apps: I understand that going back deletes the
    /// app's data on Android devices. Refused without it.
    #[arg(long)]
    accept_android_data_loss: bool,
    /// install: when somebody uninstalls the app, reinstall it (default) or block uninstalling.
    #[arg(long, value_parser = ["reinstall", "block"])]
    when_uninstalled: Option<String>,
}

impl ChoiceArgs {
    /// The request body with the choices made.
    fn with(&self, mut body: Value) -> Value {
        for (k, v) in [
            ("when_older", &self.when_older),
            ("when_newer", &self.when_newer),
            ("when_uninstalled", &self.when_uninstalled),
        ] {
            if let Some(v) = v {
                body[k] = json!(v);
            }
        }
        if self.accept_android_data_loss {
            body["android_data_loss"] = json!(true);
        }
        body
    }
}

#[derive(Subcommand)]
enum AppsCmd {
    /// The app catalog.
    List,
    /// One app with its versions.
    Get { id: String },
    /// Whether the app installed on the devices whose policies have it, or why not.
    Outcomes { id: String },
    /// How the app got onto each device: feed, policy, installer, programs (`-o json` has every step).
    Origins {
        id: String,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// The different ways the app got onto devices, one row for all devices with the same way, and
    /// with `--path` the devices of one.
    Paths {
        id: String,
        /// A way's key: list its devices.
        #[arg(long)]
        path: Option<String>,
        /// With `--path`: part of a device's name, serial number or asset tag.
        #[arg(short, long, requires = "path")]
        q: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        offset: Option<u32>,
    },
    /// Where the app usually comes from, and the installs that differ (`-o json` also has the usual values).
    UsualOrigin { id: String },
    /// Packages the server still has to read for their app icon, and why each waits. Large ones
    /// wait until the server has little else to do (settings `app_icons.*`).
    Waiting {
        /// Only the packages of this catalog app (ID).
        #[arg(long)]
        app: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        offset: Option<u32>,
    },
    /// Read a waiting package now, without waiting for a quiet server.
    ReadNow {
        /// The package's SHA-256, the start of it, or its file name, as `apps waiting` lists them.
        package: String,
    },
    /// Upload an Android APK (returns the app and a ready setting).
    UploadAndroid {
        file: PathBuf,
        /// Display name (default: from the APK).
        #[arg(long)]
        name: Option<String>,
    },
    /// Upload a desktop package (MSI, EXE, MSIX, .deb, .rpm; returns a ready setting and its type).
    UploadDesktop {
        file: PathBuf,
        /// MSI scope: machine (default, every user) or package.
        #[arg(long)]
        scope: Option<String>,
        /// Remove desktop shortcuts the installer adds.
        #[arg(long)]
        remove_desktop_shortcuts: Option<bool>,
    },
    /// Have the server's staging download an installer (MSI, EXE, .deb, .rpm, APK) from a public
    /// https address; add it with `add-download` once it is there.
    FetchUrl {
        url: String,
        /// The SHA-256 the file must have, as its publisher states it.
        #[arg(long)]
        sha256: Option<String>,
    },
    /// Installers fetched from an address: progress, what the file is, who signed it, malware scan.
    Downloads,
    /// Add a downloaded installer as if you had uploaded it (returns a ready setting).
    AddDownload {
        id: String,
        /// MSI and EXE scope: machine (default, every user) or package.
        #[arg(long)]
        scope: Option<String>,
        /// Remove desktop shortcuts the installer adds.
        #[arg(long)]
        remove_desktop_shortcuts: Option<bool>,
        /// Display name of an APK (default: from the APK).
        #[arg(long)]
        name: Option<String>,
    },
    /// Stop a download, or drop a downloaded installer you don't want to add.
    CancelDownload { id: String },
    /// Upload a zip file or a single .exe that needs no installer (lists its programs and returns
    /// a windows.archive_app@1 setting to start from).
    UploadArchive { file: PathBuf },
    /// Apps installed on devices (fleet-wide).
    Installed {
        #[arg(long, short = 'q')]
        search: Option<String>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        /// Only apps the catalog doesn't hold yet.
        #[arg(long)]
        not_in_catalog: bool,
        /// Also say which tracked app, feed package or catalog app each one is.
        #[arg(long)]
        matches: bool,
    },
    /// Uninstall an installed app through a policy: its next version removes the app from the
    /// devices that have the policy, and keeps it removed.
    RemoveInstalled {
        /// windows, linux, android or freebsd.
        platform: String,
        /// The app's key as `installed` lists it.
        app_key: String,
        /// Policy (name or ID).
        policy: String,
        /// Windows: also other versions, where the installed name holds the version.
        #[arg(long)]
        other_versions: bool,
        /// Windows: a switch that makes the program's uninstaller silent where it has no silent
        /// one, for example --switch=/S (repeat for more).
        #[arg(long = "switch", allow_hyphen_values = true)]
        switches: Vec<String>,
        /// Windows: offer the maker's removal tool to the person at the PC where the program can't
        /// be removed silently (McAfee).
        #[arg(long)]
        removal_tool: bool,
        /// Windows: have the person at the PC open the program's own uninstaller where it can't be
        /// removed silently (Norton, Avast, AVG, Kaspersky, ESET, McAfee).
        #[arg(long)]
        ask_person: bool,
        /// Take the policy's own entries that install or offer the app out of it.
        #[arg(long)]
        replace: bool,
        /// Give the groups that have the policy's newest version the new one now.
        #[arg(long)]
        move_groups: bool,
        /// Only show what it would do.
        #[arg(long)]
        dry_run: bool,
    },
    /// Removal tools of antivirus makers: what MyDM has, or get one.
    RemovalTools {
        /// The tool to get, for example mcafee: from its maker, or with --file yours.
        tool: Option<String>,
        /// Where the server has no internet: the tool as you downloaded it from its maker.
        #[arg(long, requires = "tool")]
        file: Option<PathBuf>,
    },
    /// Put an app devices report into the catalog without a feed (see `installed --not-in-catalog`).
    AddFromDevice {
        /// windows, linux, android or freebsd.
        platform: String,
        /// The app's key as `installed` lists it.
        app_key: String,
    },
    /// Files in the content store.
    Content,
    /// Upload a file to the content store (ISOs, scripts, packages referenced by SHA-256).
    Upload {
        file: PathBuf,
        /// Content type (default application/octet-stream).
        #[arg(long)]
        content_type: Option<String>,
    },
    /// Upload a branding image (PNG, JPEG or BMP) for desktop.branding@1 or android.branding@1;
    /// needs only policy.edit. Prints its SHA-256 for the setting's `image`.
    UploadImage { file: PathBuf },
    /// Agent releases.
    Releases,
    /// App feeds (Chocolatey, NuGet, winget, apt), with how many apps each list holds.
    Feeds,
    /// Which feed goes first when several have the same app: name the feeds of one platform in
    /// order. Feeds you leave out come after them. Apps already tracked stay with their feed.
    FeedOrder {
        /// Feeds (names or IDs), first one first.
        #[arg(required_unless_present = "reset", conflicts_with = "reset")]
        feeds: Vec<String>,
        /// Go back to MyDM's own order (winget first).
        #[arg(long)]
        reset: bool,
        #[arg(long, default_value = "windows", value_parser = ["windows", "android"])]
        platform: String,
    },
    /// Read a feed's package list again in the background (`apps feeds` shows the progress).
    RefreshFeed {
        /// Feed (name or ID).
        feed: String,
    },
    /// Packages the feeds offer, from the lists staging keeps (every feed, or one).
    Packages {
        #[arg(long, short = 'q')]
        search: Option<String>,
        /// Only this feed (name or ID).
        #[arg(long)]
        feed: Option<String>,
        /// Leave out portable versions of apps that have an installer version.
        #[arg(long)]
        hide_portable: bool,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Add a catalog app's newest approved version (or an uploaded APK) to a policy and publish it.
    AddToPolicy {
        /// Catalog app ID.
        app: String,
        /// Policy (name or ID).
        policy: String,
        /// install, upgrade or store (default install; Android apps: install or store).
        #[arg(long)]
        mode: Option<String>,
        /// No version approved yet: add it once one is, instead of refusing.
        #[arg(long)]
        when_approved: bool,
        /// install and upgrade: leave copies on devices alone that MyDM didn't install.
        #[arg(long)]
        leave_manual_copies: bool,
        #[command(flatten)]
        choices: ChoiceArgs,
    },
    /// Add several catalog apps to a policy with one new version of it. Apps that can't go in are
    /// listed with the reason; the others go in all the same.
    AddMany {
        /// Policy (name or ID).
        policy: String,
        /// Catalog app IDs.
        #[arg(required = true)]
        apps: Vec<String>,
        /// install, upgrade or store.
        #[arg(long, default_value = "install")]
        mode: String,
        /// Apps without an approved version go in once they have one, instead of failing.
        #[arg(long)]
        when_approved: bool,
        /// Give the new version to the groups that have the policy's newest version now.
        #[arg(long)]
        move_groups: bool,
        /// install and upgrade: leave copies on devices alone that MyDM didn't install.
        #[arg(long)]
        leave_manual_copies: bool,
        #[command(flatten)]
        choices: ChoiceArgs,
    },
    /// Take catalog apps out of the policies that have them, one new version for each policy.
    /// Copies on devices stay unless the app's setting says to uninstall them.
    RemoveFromPolicies {
        /// Catalog app IDs.
        #[arg(required = true)]
        apps: Vec<String>,
        /// Only out of this policy (name or ID; repeatable).
        #[arg(long = "policy")]
        policies: Vec<String>,
        /// Give the new versions to the groups that have a policy's newest version now.
        #[arg(long)]
        move_groups: bool,
        /// Only show the policies, groups and devices.
        #[arg(long)]
        dry_run: bool,
    },
    /// How new versions of several apps are approved.
    ApprovalRule {
        /// default (the server setting), manual, after-quarantine, or immediate: new versions
        /// reach devices without a waiting time and unchecked.
        #[arg(value_parser = ["default", "manual", "after-quarantine", "immediate"])]
        rule: String,
        /// Catalog app IDs.
        #[arg(required = true)]
        apps: Vec<String>,
    },
    /// Deploy the newest version of several apps now: approves it, whatever is left of its
    /// quarantine, and moves every group that has the app, except pinned ones.
    UrgentMany {
        /// Catalog app IDs.
        #[arg(required = true)]
        apps: Vec<String>,
        /// Why it can't wait (kept in the audit log).
        #[arg(long, required_unless_present = "dry_run")]
        reason: Option<String>,
        /// Only show the versions, groups and devices.
        #[arg(long)]
        dry_run: bool,
    },
    /// Take back an add that waits for its first approved version (or that failed).
    CancelAdd {
        /// Catalog app ID.
        app: String,
        /// Policy (name or ID).
        policy: String,
    },
    /// Block a catalog app on its devices: it goes on a block list of its platform, and the
    /// policies that use the list get a new version.
    Block {
        /// Catalog app ID.
        app: String,
        /// Block list ID (default the platform's first block list, or a new one).
        #[arg(long)]
        list: Option<String>,
    },
    /// Take a catalog app off every block list.
    Unblock {
        /// Catalog app ID.
        app: String,
    },
    /// Force an Android app's install now: phones whose policy requires it install this version
    /// also while roaming, on a metered network or during the person's pause. Ends by itself with
    /// the app's next version.
    ForceInstall {
        /// Catalog app ID.
        app: String,
        /// Only this device group (ID; may be repeated). Default: every group whose policy has the app.
        #[arg(long = "group")]
        groups: Vec<String>,
        /// Why (kept in the audit log).
        #[arg(long)]
        reason: Option<String>,
        /// End the force instead: the download rules count again.
        #[arg(long)]
        end: bool,
    },
    /// Approve a catalog app on the allow lists of its platform, as MyDM installs it (apps you add
    /// are approved by themselves on lists with the Catalog rule).
    Allow {
        /// Catalog app ID.
        app: String,
        /// Only this allow list (ID).
        #[arg(long)]
        list: Option<String>,
    },
    /// Remove a catalog app's approval from its allow lists, for good.
    Unallow {
        /// Catalog app ID.
        app: String,
        /// Only this allow list (ID).
        #[arg(long)]
        list: Option<String>,
    },
    /// Change a catalog app's details; policies that use the app take them at their next publish.
    /// An empty value clears a detail (not the name).
    Edit {
        /// Catalog app ID.
        app: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        publisher: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Apps tracked from feeds.
    Sources,
    /// The same app in your other feeds, to track it on more platforms (nothing is tracked).
    Matches {
        /// Feed (name or ID).
        feed: String,
        /// The package in that feed.
        package: String,
    },
    /// Stop tracking an app: no new versions, approvals or rollouts. Devices and policies keep
    /// what they have; track it again from its feed at any time.
    Untrack {
        /// Tracked app (source ID, see `apps sources`).
        source: String,
    },
    /// Let tracked apps follow the setting `updates.approval` instead of a rule of their own.
    FollowApproval {
        /// Tracked apps (source IDs, see `apps sources`).
        #[arg(required_unless_present = "all")]
        sources: Vec<String>,
        /// Every tracked app with a rule of its own, except packages tracked as drivers.
        #[arg(long, conflicts_with = "sources")]
        all: bool,
    },
    /// Which apps the catalog shows as one app on several platforms. Without an option the server
    /// groups the app by itself again.
    Group {
        /// Catalog app ID.
        app: String,
        /// Show it as one app with this catalog app (ID).
        #[arg(long = "with", conflicts_with = "separate")]
        with_app: Option<String>,
        /// Show it on its own.
        #[arg(long)]
        separate: bool,
    },
    /// Versions found upstream (quarantine, approval, rollout).
    Versions {
        /// Tracked app (source ID).
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        status: Option<String>,
    },
    /// What the app needs and whether devices get it: per version for Chocolatey and winget apps,
    /// the packages per distribution release for apt, dnf and Alpine apps.
    Needs {
        /// Tracked app (source ID).
        source: String,
        /// One version; the newest by default.
        #[arg(long)]
        version: Option<String>,
    },
    /// Track what the app needs and nobody tracks yet, with the app's approval and quarantine.
    TrackNeeds {
        source: String,
        /// Only these package IDs.
        #[arg(long = "package")]
        packages: Vec<String>,
    },
    /// Add what the app needs to groups that have it without (Chocolatey, winget). The version
    /// they have stays.
    AddNeeds {
        source: String,
        /// Device groups (IDs).
        #[arg(long = "group", required = true)]
        groups: Vec<String>,
    },
    /// Apps that device groups have in an older version than the newest approved one.
    Outdated {
        /// Only these device groups (IDs; repeat the option).
        #[arg(long = "group")]
        groups: Vec<String>,
    },
    /// Move device groups to the newest approved version: of everything that is behind (--all,
    /// except what is pinned or paused) or of the apps named.
    #[command(group = clap::ArgGroup::new("what").required(true).args(["all", "sources"]))]
    Update {
        /// The apps (source IDs; see `apps outdated -o json`).
        sources: Vec<String>,
        #[arg(long)]
        all: bool,
        /// Only these device groups (IDs; repeat the option).
        #[arg(long = "group")]
        groups: Vec<String>,
    },
    /// Work out again which packages an apt, dnf or Alpine version brings along.
    ReworkPackages { source: String, version: String },
    /// Approve an upstream version.
    Approve {
        source: String,
        version: String,
        #[arg(long)]
        reason: Option<String>,
        /// Also approve what it needs.
        #[arg(long)]
        with_needs: bool,
    },
    /// Reject an upstream version.
    Reject {
        source: String,
        version: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Urgent patch: approve a version now, skipping the rest of its quarantine, and move the
    /// groups to it now (default every group with the app except pinned ones).
    Urgent {
        source: String,
        version: String,
        /// Why it can't wait (required).
        #[arg(long)]
        reason: String,
        /// Only these groups (repeat the option); a pinned group named here moves too.
        #[arg(long = "group")]
        groups: Vec<String>,
    },
    #[command(flatten)]
    Rollout(app_rollout::AppRolloutCmd),
    /// Malware scan results of an upstream version, newest first.
    Scans { source: String, version: String },
    /// Scan stored versions again with the current signatures (staging does it shortly).
    Rescan {
        source: String,
        /// One or more versions of that app.
        #[arg(required = true)]
        versions: Vec<String>,
    },
}

#[derive(Subcommand)]
enum UpdatesCmd {
    /// Updates in the imported catalog.
    List {
        #[arg(long, short = 'q')]
        search: Option<String>,
        #[arg(long)]
        classification: Option<String>,
        /// Only approved (true) or not approved (false).
        #[arg(long)]
        approved: Option<bool>,
        #[arg(long)]
        include_superseded: bool,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// One update.
    Get { id: String },
    /// Imported catalogs (and whether an import is running).
    Catalogs,
    /// Import Microsoft's offline update catalog (wsusscn2.cab): uploads it, then the server reads
    /// it in the background (`updates catalogs` shows when it is done).
    Import { file: PathBuf },
    /// The server's own download of that catalog: what it does now, how it ended last and when it
    /// runs next. `--start` downloads and imports now; the schedule is in the settings
    /// `os_catalog.mode` (automatic or manual) and `os_catalog.interval_days`.
    Download {
        #[arg(long)]
        start: bool,
    },
    /// Files of approved updates the server still lacks and how their download from Microsoft goes:
    /// limits and space used, then the files. `--retry` tries the failed ones again now. The
    /// download is off until the setting `os_catalog.download_files` is on; `os_catalog.files_max_gb`,
    /// `os_catalog.file_max_mb` and `os_catalog.files_at_once` limit it.
    Files {
        #[arg(long)]
        retry: bool,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        offset: Option<u32>,
    },
    /// Policies whose Windows updates setting names an older catalog than the newest imported one,
    /// and why. `--move` publishes a new version of those marked `ready` with the newest catalog
    /// and assigns it to the same groups.
    CatalogPolicies {
        #[arg(long = "move")]
        move_now: bool,
    },
    /// Approvals of updates and apps per group.
    Approvals {
        /// Device group (name or ID).
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        include_revoked: bool,
    },
    /// Approve an update for a group: install (required), optional or uninstall.
    Approve {
        update: String,
        /// Device group (name or ID).
        #[arg(long)]
        group: String,
        #[arg(long, default_value = "install", value_parser = ["install", "optional", "uninstall"])]
        action: String,
        /// Install deadline (RFC 3339).
        #[arg(long)]
        deadline: Option<String>,
    },
    /// Revoke an approval.
    Revoke { approval_id: String },
}

#[derive(Subcommand)]
enum FirmwareCmd {
    /// Firmware for the parts your Linux devices report.
    List {
        /// Count devices of this group only (name or ID).
        #[arg(long)]
        group: Option<String>,
        /// Only firmware that is an update for some device, or approved.
        #[arg(long)]
        needed: bool,
    },
    /// One release with the devices that have the part.
    Show { release_id: String },
    /// Add a firmware file (.cab) signed by the Linux Vendor Firmware Service by hand.
    Add { file: PathBuf },
    /// Approve firmware: install, optional (offered in the App store) or downgrade (go back).
    Approve {
        release_id: String,
        /// Device group (name or ID).
        #[arg(long, required_unless_present = "all_groups")]
        group: Option<String>,
        /// Approve for every group.
        #[arg(long, conflicts_with = "group")]
        all_groups: bool,
        #[arg(long, default_value = "install", value_parser = ["install", "optional", "downgrade"])]
        action: String,
        /// With `--action downgrade`: a version to go back from (repeat for more).
        #[arg(long = "from-version", required_if_eq("action", "downgrade"))]
        from_versions: Vec<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Take an approval back (its ID from `firmware show`). Written firmware stays.
    Revoke { approval_id: String },
}

#[derive(Subcommand)]
enum DriversCmd {
    /// Drivers found for the fleet's hardware or added by hand.
    List {
        /// Count devices of this group only (name or ID).
        #[arg(long)]
        group: Option<String>,
        /// Only drivers that are an update for some device.
        #[arg(long)]
        needed: bool,
    },
    /// Add a driver package (.cab from the Microsoft Update Catalog): uploads it, and the server
    /// checks Microsoft's signature and reads name, version and hardware IDs from it. The options
    /// replace what was read.
    Add {
        file: PathBuf,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        provider: Option<String>,
        /// Driver class, e.g. Net or Display.
        #[arg(long)]
        class: Option<String>,
        /// Hardware ID the driver is for (repeat for more).
        #[arg(long = "hardware-id")]
        hardware_ids: Vec<String>,
        /// Only show what the package says; add nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Approve a driver: install (required), optional (offered in the App store) or uninstall
    /// (roll back).
    Approve {
        update_id: String,
        /// Device group (name or ID).
        #[arg(long, required_unless_present = "all_groups")]
        group: Option<String>,
        /// Approve for every group.
        #[arg(long, conflicts_with = "group")]
        all_groups: bool,
        #[arg(long, default_value = "install", value_parser = ["install", "optional", "uninstall"])]
        action: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Drivers that devices don't get, whatever is approved.
    Blocks,
    /// Block driver updates for a group or all groups: one driver, a class and/or provider, or
    /// every driver with --all-drivers. Windows Update installs no drivers there either.
    Block {
        /// Only this driver.
        #[arg(conflicts_with_all = ["class", "provider", "all_drivers", "package"],
              required_unless_present_any = ["class", "provider", "all_drivers", "package"])]
        update_id: Option<String>,
        /// The platform whose drivers are blocked: windows (default), linux or freebsd.
        #[arg(long, value_parser = ["windows", "linux", "freebsd"])]
        platform: Option<String>,
        /// Linux and FreeBSD: one driver package, held where it is installed.
        #[arg(long, conflicts_with_all = ["class", "provider", "all_drivers"])]
        package: Option<String>,
        /// Drivers of this class, e.g. Display.
        #[arg(long)]
        class: Option<String>,
        /// Drivers of this provider, e.g. NVIDIA.
        #[arg(long)]
        provider: Option<String>,
        /// Every driver.
        #[arg(long, conflicts_with_all = ["class", "provider"])]
        all_drivers: bool,
        /// Device group (name or ID).
        #[arg(long, required_unless_present = "all_groups")]
        group: Option<String>,
        /// Block for every group.
        #[arg(long, conflicts_with = "group")]
        all_groups: bool,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Lift a block (its ID from `drivers blocks`).
    Unblock { block_id: String },
    /// Linux or FreeBSD driver packages from your feeds for hardware that platform's devices
    /// report, with how many devices each is an update for.
    Packages {
        #[arg(long, value_parser = ["linux", "freebsd"])]
        platform: String,
        /// Count devices of this group only (name or ID).
        #[arg(long)]
        group: Option<String>,
    },
    /// Approve a Linux or FreeBSD driver package version: install, or uninstall (roll back where
    /// MyDM installed it). The package is tracked so staging fetches and checks it.
    PackageApprove {
        /// The feed (ID, from `drivers packages`).
        #[arg(long)]
        feed: String,
        package: String,
        version: String,
        #[arg(long, required_unless_present = "all_groups")]
        group: Option<String>,
        #[arg(long, conflicts_with = "group")]
        all_groups: bool,
        #[arg(long, default_value = "install", value_parser = ["install", "uninstall"])]
        action: String,
        /// Its kernel modules are signed with a key the devices' firmware trusts (Secure Boot).
        #[arg(long)]
        signed_for_secure_boot: Option<bool>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Driver packages in a Windows device's driver store: what it no longer needs, or with
    /// --all everything and why it stays.
    Store {
        device_id: String,
        #[arg(long)]
        all: bool,
    },
    /// Remove driver packages a Windows device no longer needs (as `drivers store` lists them).
    /// The device checks each again and keeps what is needed by then.
    Cleanup {
        device_id: String,
        /// Only these, by their number, e.g. oem12.inf (repeat for more). Default: all it lists,
        /// 25 at a time.
        #[arg(long = "package")]
        packages: Vec<String>,
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Packages linked to hardware by hand.
    Links,
    /// Link a feed package to a hardware ID a device of the platform reports (packages that
    /// don't declare their hardware, FreeBSD's above all).
    Link {
        #[arg(long, value_parser = ["linux", "freebsd"])]
        platform: String,
        #[arg(long)]
        feed: String,
        package: String,
        hardware_id: String,
    },
    /// Remove a link (its ID from `drivers links`).
    Unlink { link_id: String },
    /// Remove a driver that was added by hand and isn't approved anywhere.
    Remove {
        update_id: String,
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum BootCmd {
    /// Installation images (ISOs).
    Images,
    /// Register an ISO already in the content store (`mydmctl apps upload <iso>`).
    AddImage {
        name: String,
        /// SHA-256 of the uploaded ISO.
        #[arg(long)]
        sha256: String,
        /// ubuntu, rocky, windows, …
        #[arg(long)]
        os_family: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        kernel_path: Option<String>,
        #[arg(long)]
        initrd_path: Option<String>,
    },
    /// ISOs in the server's boot image folder (`MDM_BOOT_IMAGE_DIR`), with the state of the ones
    /// added from it.
    Folder,
    /// Add an ISO of that folder as a boot image. The server copies and checks it in the
    /// background: `boot folder` shows how it went.
    AddFromFolder {
        /// The path `boot folder` lists.
        path: String,
        /// Default: the file name without `.iso`.
        #[arg(long)]
        name: Option<String>,
        /// ubuntu, rocky, windows, … (default: what the file name says)
        #[arg(long)]
        os_family: Option<String>,
    },
    RetireImage {
        id: String,
    },
    /// Install profiles.
    Profiles,
    /// Create an install profile from a JSON file (`{"name","image_id","device_group_id","settings"}`).
    AddProfile {
        #[arg(long, short = 'f')]
        file: PathBuf,
    },
    /// Replace an install profile from a JSON file.
    UpdateProfile {
        id: String,
        #[arg(long, short = 'f')]
        file: PathBuf,
    },
    RetireProfile {
        id: String,
    },
    /// Known hardware.
    Hosts,
    /// Register hardware so it installs without pairing.
    AddHost {
        #[arg(long)]
        serial: Option<String>,
        #[arg(long)]
        smbios_uuid: Option<String>,
        /// MAC address (repeat for several).
        #[arg(long = "mac")]
        macs: Vec<String>,
        /// Install profile (ID or name).
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        hostname: Option<String>,
    },
    /// Register many machines from a CSV file with a header row: serial, uuid or mac (several
    /// MAC addresses separated by `;`), profile (name or ID) and hostname. Each is erased and
    /// installed at its next network boot; check the file first with --dry-run.
    ImportHosts {
        file: PathBuf,
        /// Install profile (ID or name) for rows that name none.
        #[arg(long)]
        profile: Option<String>,
        /// Check every row and register nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Assign an install profile to machines that already booted, or to enrolled devices. Machines
    /// without an enrolled device are erased and installed at their next network boot.
    #[command(group(clap::ArgGroup::new("what").required(true).args(["profile", "clear"])))]
    AssignProfile {
        /// Install profile (ID or name).
        #[arg(long)]
        profile: Option<String>,
        /// Take the assigned profile away.
        #[arg(long)]
        clear: bool,
        /// Machine ID from `boot hosts` (repeat for several).
        #[arg(long = "host")]
        hosts: Vec<String>,
        /// Enrolled device ID (repeat for several).
        #[arg(long = "device")]
        devices: Vec<String>,
    },
    DeleteHost {
        id: String,
    },
    /// Pairing requests from machines that booted the MDM menu.
    Pairings,
    /// Approve a pairing: give the number the machine shows.
    Approve {
        id: String,
        #[arg(long)]
        number: String,
        /// Install profile (ID or name).
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        hostname: Option<String>,
    },
    Reject {
        id: String,
    },
    /// Boot codes typed at the boot menu.
    Codes,
    /// Create a boot code for an install profile (shown once).
    AddCode {
        /// Install profile (ID or name).
        #[arg(long)]
        profile: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        max_uses: Option<i32>,
        #[arg(long)]
        hours: Option<i64>,
    },
    RevokeCode {
        id: String,
    },
    /// Installs in progress and done.
    Sessions,
    Session {
        id: String,
    },
    CancelSession {
        id: String,
    },
}

#[derive(Subcommand)]
enum UsersCmd {
    List {
        #[arg(long, short = 'q')]
        search: Option<String>,
        #[arg(long)]
        hide_disabled: bool,
        #[command(flatten)]
        paging: Paging,
    },
    Get {
        user: String,
    },
    Create(UserFields),
    Update {
        user: String,
        #[command(flatten)]
        fields: UserFields,
        /// Disable (true) or enable (false) the user.
        #[arg(long)]
        disabled: Option<bool>,
    },
    /// Delete a user (their devices stay enrolled, unassigned).
    Delete {
        user: String,
        #[arg(long)]
        yes: bool,
    },
    /// Import users from a CSV file with a header row: username, display_name, email,
    /// department, employee_id, notes (the console's format). Existing usernames are updated.
    Import {
        file: PathBuf,
    },
}

#[derive(Args, Default)]
struct UserFields {
    /// Username (required on create).
    #[arg(long)]
    username: Option<String>,
    #[arg(long)]
    display_name: Option<String>,
    #[arg(long)]
    email: Option<String>,
    #[arg(long)]
    department: Option<String>,
    #[arg(long)]
    employee_id: Option<String>,
    #[arg(long)]
    notes: Option<String>,
}

#[derive(Subcommand)]
enum UserSyncCmd {
    /// Everyone who syncs or has a linked account, with the totals and group limits.
    List,
    /// One device user: storage, limit, linked accounts and the last 30 days.
    Get { user: String },
    /// Set a person's storage limit in MB (0-1024), or remove it with --clear.
    Limit {
        user: String,
        #[arg(long, conflicts_with = "clear")]
        mb: Option<i32>,
        #[arg(long)]
        clear: bool,
    },
    /// Set a device group's storage limit in MB (0-1024), or remove it with --clear.
    GroupLimit {
        group: String,
        #[arg(long, conflicts_with = "clear")]
        mb: Option<i32>,
        #[arg(long)]
        clear: bool,
    },
    /// A one-time code the person types on a device to link their account there (shown once).
    LinkCode { user: String },
    /// Delete all of a person's synced data; their devices start over with a new sync password.
    Reset {
        user: String,
        #[arg(long)]
        yes: bool,
    },
    /// Accounts on a device linked to device users.
    Links { device: String },
    /// Link an account on a device to a device user.
    Link {
        device: String,
        /// The account's name on the device (as the OS shows it, e.g. alice or DOMAIN\alice).
        #[arg(long)]
        account: String,
        #[arg(long)]
        user: String,
    },
    /// Remove an account's link on a device.
    Unlink {
        device: String,
        #[arg(long)]
        account: String,
    },
    /// App definitions: built in and uploaded.
    Apps,
    /// One app definition with its whole JSON.
    App { id: String },
    /// Upload an app definition (a new app, or a higher version of one) from a JSON file.
    AppUpload { file: PathBuf },
    /// Remove an uploaded app definition.
    AppRemove {
        id: String,
        #[arg(long)]
        yes: bool,
    },
}

/// Built-in roles (PLAN.md, RBAC).
const ROLES: [&str; 7] = [
    "owner",
    "admin",
    "policy_author",
    "app_manager",
    "helpdesk",
    "auditor",
    "read_only",
];

/// A built-in role, or a custom role's key (the server checks that it exists).
fn role_key(s: &str) -> Result<String, String> {
    if ROLES.contains(&s) || s.strip_prefix("custom:").is_some_and(|k| !k.is_empty()) {
        Ok(s.into())
    } else {
        Err(format!(
            "one of {}, or a custom role's key (custom:…, see `mydmctl roles list`)",
            ROLES.join(", ")
        ))
    }
}

#[derive(Subcommand)]
enum RolesCmd {
    /// Built-in and custom roles, and who holds them.
    List,
    /// One role with its permissions and holders.
    Show { key: String },
    /// What each role may do, without who holds it: for every account, not only Owners.
    Rights,
    /// Make a custom role from permissions and/or a copy of another role.
    Create {
        name: String,
        /// Start from this role's permissions (Owner-only ones are left out).
        #[arg(long)]
        copy: Option<String>,
        /// Add a permission (repeat; `mydmctl permissions` lists them).
        #[arg(long = "add")]
        add: Vec<String>,
        /// Leave out a permission of the copied role (repeat).
        #[arg(long = "remove")]
        remove: Vec<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Change a custom role. New permissions sign out everyone who holds it.
    Edit {
        key: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        /// Add a permission (repeat).
        #[arg(long = "add")]
        add: Vec<String>,
        /// Remove a permission (repeat).
        #[arg(long = "remove")]
        remove: Vec<String>,
    },
    /// Delete a custom role nobody holds.
    Delete {
        key: String,
        #[arg(long)]
        yes: bool,
    },
    /// Every change of a custom role.
    History { key: String },
    /// Changes of roles, accounts, API tokens and single sign-on that wait for a second admin.
    Requests {
        /// Only those that still wait.
        #[arg(long)]
        open: bool,
    },
    /// Approve a change another Owner asked for: the server makes it at once. Needs your own
    /// sign-in (`mydmctl login`), not a token.
    Approve {
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Deny a change another Owner asked for, or withdraw your own request.
    Deny { id: String },
}

#[derive(Subcommand)]
enum AdminsCmd {
    List,
    /// Create a console account; the password is read from stdin or prompted.
    Create {
        username: String,
        #[arg(long, value_parser = role_key)]
        role: String,
        #[arg(long)]
        display: Option<String>,
        /// Limit to these device groups (name or ID; repeat).
        #[arg(long = "group")]
        groups: Vec<String>,
        /// The account must sign in with a security key.
        #[arg(long)]
        require_security_key: bool,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Set a new password (stdin or prompt) and/or disable or enable the account. A new password
    /// also removes the second steps, so the person sets one up again.
    Reset {
        id: String,
        #[arg(long)]
        password: bool,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        disabled: Option<bool>,
    },
}

#[derive(Subcommand)]
enum TokensCmd {
    List,
    /// Create an API token (the secret is shown once).
    Create {
        name: String,
        #[arg(long, value_parser = role_key)]
        role: String,
        /// Limit to these device groups (name or ID; repeat).
        #[arg(long = "group")]
        groups: Vec<String>,
        #[arg(long)]
        ttl_days: Option<i64>,
    },
    Revoke {
        id: String,
    },
}

#[derive(Subcommand)]
enum AdminAccessCmd {
    List,
    Approve {
        id: String,
    },
    Deny {
        id: String,
    },
    Revoke {
        id: String,
    },
    /// Grant admin rights on a device to an account for some minutes.
    Grant {
        device: String,
        #[arg(long)]
        account: String,
        #[arg(long)]
        minutes: u32,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Args)]
struct ScriptVersionOpts {
    /// The script file (`-` reads stdin).
    #[arg(long, short = 'f', conflicts_with = "command")]
    file: Option<PathBuf>,
    /// The script text itself, for a one-line command.
    #[arg(long, short = 'c')]
    command: Option<String>,
    /// powershell, pwsh, cmd, sh, bash or python3 (default: the platform's first).
    #[arg(long)]
    interpreter: Option<String>,
    /// system (SYSTEM or root, the default) or user (each signed-in user).
    #[arg(long)]
    run_as: Option<String>,
    /// Seconds before the run is stopped (10-86400, default 600).
    #[arg(long)]
    timeout: Option<u32>,
    /// Output kept per stream, in bytes (1024-1048576, default 65536).
    #[arg(long)]
    output_limit: Option<u32>,
    /// An argument for the script; repeat for several. Never pass secrets here.
    #[arg(long = "arg", allow_hyphen_values = true)]
    args: Vec<String>,
    /// What changed (shown to the approver).
    #[arg(long)]
    note: Option<String>,
    /// Save even though the script looks like it holds a password, key or token.
    #[arg(long)]
    confirm_secrets: bool,
}

impl ScriptVersionOpts {
    fn body(&self) -> Result<Value> {
        let text = match (&self.file, &self.command) {
            (Some(p), _) if p.as_os_str() == "-" => {
                let mut t = String::new();
                std::io::stdin().read_to_string(&mut t)?;
                t
            }
            (Some(p), _) => {
                std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?
            }
            (None, Some(c)) => format!("{c}\n"),
            (None, None) => bail!("give the script with --file or --command"),
        };
        let mut b =
            json!({"body": text, "args": self.args, "confirm_secrets": self.confirm_secrets});
        let m = b.as_object_mut().expect("object");
        for (k, v) in [
            ("interpreter", &self.interpreter),
            ("run_as", &self.run_as),
            ("note", &self.note),
        ] {
            if let Some(v) = v {
                m.insert(k.into(), json!(v));
            }
        }
        if let Some(t) = self.timeout {
            m.insert("timeout_secs".into(), json!(t));
        }
        if let Some(o) = self.output_limit {
            m.insert("output_limit_bytes".into(), json!(o));
        }
        Ok(b)
    }
}

#[derive(Args)]
struct ScriptTarget {
    /// Run on this device.
    #[arg(long, required_unless_present = "group", conflicts_with = "group")]
    device: Option<String>,
    /// Run on every matching device of this group.
    #[arg(long)]
    group: Option<String>,
}

#[derive(Subcommand)]
enum ScriptsCmd {
    /// Scripts in the library (`--adhoc` adds free commands, `--archived` archived ones).
    List {
        #[arg(long)]
        adhoc: bool,
        #[arg(long)]
        archived: bool,
    },
    /// One script and its versions.
    Show { id: String },
    /// A version's settings and its script text.
    Body { id: String, version: i32 },
    /// Add a script to the library with its first version.
    Create {
        #[arg(long)]
        name: String,
        /// windows, linux or freebsd.
        #[arg(long)]
        platform: String,
        #[arg(long)]
        description: Option<String>,
        #[command(flatten)]
        version: ScriptVersionOpts,
    },
    /// Save a new version of a script.
    Version {
        id: String,
        #[command(flatten)]
        version: ScriptVersionOpts,
    },
    /// Versions waiting for a second admin.
    Pending,
    /// Approve a version waiting for a second admin.
    Approve {
        id: String,
        version: i32,
        #[arg(long)]
        note: Option<String>,
    },
    /// Reject a version waiting for a second admin.
    Reject {
        id: String,
        version: i32,
        #[arg(long)]
        note: Option<String>,
    },
    /// Archive a script (its versions can no longer run on demand).
    Archive { id: String },
    /// Run an approved script now on a device or a group.
    Run {
        id: String,
        #[command(flatten)]
        target: ScriptTarget,
        /// Default: the newest approved version.
        #[arg(long)]
        version: Option<i32>,
        /// Replace the version's arguments; repeat for several.
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
        /// system or user.
        #[arg(long)]
        run_as: Option<String>,
        /// Wait for the device's allowed hours instead of running at once.
        #[arg(long)]
        when_allowed: bool,
    },
    /// Type a free command and run it once on a device or a group (needs `script.run_adhoc`).
    Command {
        #[command(flatten)]
        target: ScriptTarget,
        #[command(flatten)]
        version: ScriptVersionOpts,
    },
    /// Run history, newest first.
    Runs {
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        script: Option<String>,
        /// A group run's job id.
        #[arg(long)]
        job: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// One run with its output (needs `script.view_output`; each view is audited).
    Output { run_id: String },
    /// Cancel a run still waiting for approval.
    Cancel { run_id: String },
}

#[derive(Subcommand)]
enum ServicesCmd {
    /// Services seen on the fleet's Windows PCs or Linux devices, with counts per start type and
    /// state.
    List {
        /// windows or linux.
        #[arg(long, default_value = "windows")]
        platform: String,
        /// Part of the name or display name.
        #[arg(long)]
        q: Option<String>,
        /// Only services with this finding: unquoted_path, writable_binary, writable_folder; on
        /// Linux failed, writable_unit, writable_program.
        #[arg(long)]
        finding: Option<String>,
        #[arg(long)]
        offset: Option<u32>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Devices that have a service, with its start type, state and findings there.
    Devices {
        name: String,
        /// windows or linux.
        #[arg(long, default_value = "windows")]
        platform: String,
        #[arg(long)]
        startup: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// The services MyDM knows: what breaks when each is off, which can't be turned off.
    Catalog {
        /// windows or linux.
        #[arg(long, default_value = "windows")]
        platform: String,
    },
}

#[derive(Subcommand)]
enum SyslogCmd {
    /// On or off, how many entries wait, the last error.
    Show,
    /// Send one marked message with the saved settings and say what came of it.
    Test,
    /// Send every entry from a moment on (again), for a log server that is new or lost them.
    Resend {
        /// Start, e.g. 2026-12-01T00:00:00Z.
        #[arg(long)]
        since: String,
    },
}

#[derive(Subcommand)]
enum StorageCmd {
    /// The last check (made now, reporting only, when there is none or it is over an hour old).
    Show,
    /// Check now; in `prune` mode this deletes the planned unused files (audited).
    Check,
    /// What each agent holds on its device (installers, logs, state) as it last reported it,
    /// devices with low space or over their budget first.
    Devices {
        /// Device group (name or ID).
        #[arg(long)]
        group: Option<String>,
        /// At most this many devices (default 50).
        #[arg(long)]
        limit: Option<u32>,
    },
}

#[derive(Subcommand)]
enum IngestCmd {
    /// How many reports wait, since when, and the ones that could not be applied.
    Show,
    /// Put a failed report back in the queue.
    Retry { id: i64 },
}

#[derive(Subcommand)]
enum BackupsCmd {
    /// Recent backup runs, and whether backups are set up.
    List,
    /// Start a backup now (it runs in the background; see `list`).
    Run,
}

#[derive(Subcommand)]
enum CompanyAdminCmd {
    /// What would be added to each default policy, and which devices, users and boot profiles it
    /// concerns. Changes nothing.
    Review {
        /// The account name to look at (default: made from the organization's name).
        #[arg(long)]
        name: Option<String>,
    },
    /// Add it to the default policies and publish them. Every part is optional.
    Publish {
        /// The account name (default: made from the organization's name).
        #[arg(long)]
        name: Option<String>,
        /// Platforms that get the administrator: windows, linux, freebsd (comma separated).
        #[arg(long, value_delimiter = ',')]
        admin: Vec<String>,
        /// Platforms that get the sign-in with a MyDM username: windows, linux.
        #[arg(long, value_delimiter = ',')]
        signin: Vec<String>,
        /// Also disable the built-in Windows Administrator once the new one works.
        #[arg(long)]
        disable_builtin: bool,
        /// Publish for these platforms although some agents are too old to leave an account of
        /// this name alone.
        #[arg(long, value_delimiter = ',')]
        accept_old_agents: Vec<String>,
        /// Boot profiles (ID; repeat) whose typed-in administrators are replaced by this one.
        #[arg(long = "boot-profile")]
        profiles: Vec<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Leave the policies as they are; the upgrade check stops asking.
    NotNow,
}

#[derive(Subcommand)]
enum SigninTokensCmd {
    /// Tokens with their state and user.
    List {
        /// Serial number, model or user.
        #[arg(long)]
        q: Option<String>,
        /// Retired tokens too.
        #[arg(long)]
        retired: bool,
    },
    /// Import a vendor's seed file: PSKC (.xml, .pskc) or CSV. Check it first with --dry-run.
    Import {
        file: String,
        /// `pskc` or `csv` (default: from the file name).
        #[arg(long)]
        format: Option<String>,
        /// Only check what would be imported.
        #[arg(long)]
        dry_run: bool,
        /// The file's seeds are encrypted with a pre-shared key: ask for it (hex), or read it
        /// from standard input when that isn't a terminal.
        #[arg(long)]
        preshared_key: bool,
        /// The file's seeds are encrypted with a password: ask for it, or read it from
        /// standard input.
        #[arg(long, conflicts_with = "preshared_key")]
        password: bool,
    },
    /// Assign a token (serial number or ID) to a device user (username or ID).
    Assign { token: String, user: String },
    /// Take a token from its user (not while it is in use: reset the factor first).
    Unassign { token: String },
    /// Retire a lost, broken or returned token; its seed is erased.
    Retire {
        token: String,
        #[arg(long)]
        reason: String,
    },
}

#[derive(Subcommand)]
enum BreakGlassCmd {
    /// The account, its password's age, and the sign-ins with it.
    Show,
    /// Confirm a sign-in with it (signed in with your own account, not a token).
    Confirm {
        /// The sign-in's ID from `break-glass show`.
        id: String,
        /// Why the account was used.
        #[arg(long)]
        reason: String,
    },
}

#[derive(Subcommand)]
enum PkiCmd {
    /// The certificate authorities, and how many devices know the newest list of roots.
    List,
    /// When each certificate authority ends, and how many device, edge and staging certificates
    /// end soon or have ended; the certificate each of the server's services shows. Warns when a
    /// CA in use ends within the warning time and when a service's certificate needs somebody.
    Health,
    /// Which key-encryption key (`MDM_KEK`) stored secrets are under, and which older key can be
    /// removed.
    KeyEncryption,
    /// Register a root: the line `keytool ca-root-next` (or `ca-root-new`) printed.
    AddRoot {
        /// File with that line, or with the certificate alone (PEM); `-` reads standard input.
        file: String,
    },
    /// Switch to the next root. Refused while devices don't know it, unless you confirm how many.
    ActivateRoot {
        id: String,
        /// Go ahead although this many devices don't know the root yet.
        #[arg(long)]
        confirm_missing: Option<i64>,
    },
    /// Retire a replaced root, or give up the next one.
    RetireRoot {
        id: String,
        /// Its key may be in other hands: devices that know only this root are shut out.
        #[arg(long)]
        compromised: bool,
        #[arg(long)]
        confirm_missing: Option<i64>,
        #[arg(long)]
        yes: bool,
    },
    /// Create an intermediate and write its certificate request, to be signed offline
    /// (`keytool ca-sign-intermediate`).
    NewIntermediate {
        /// device_identity, server_tls, edge, staging, network or code_signing.
        role: String,
        /// ecdsa-p384, or rsa-4096 (server_tls and code_signing only; signed by the RSA root).
        #[arg(long)]
        key_type: Option<String>,
        /// File for the certificate request (default: standard output).
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Revoke an intermediate whose key leaked: every certificate it issued is refused.
    RevokeIntermediate {
        id: String,
        /// Also block it on Windows devices, so Windows refuses what it signed or issued.
        #[arg(long)]
        block: bool,
        /// With --block: go ahead although this many files policies use carry its signature.
        #[arg(long, requires = "block")]
        confirm_files: Option<i64>,
        /// Go ahead although this many devices hold its certificate and must be enrolled again.
        #[arg(long)]
        confirm_devices: Option<i64>,
        #[arg(long)]
        yes: bool,
    },
    /// Block a revoked intermediate on Windows devices: Windows refuses what it signed or issued.
    BlockIntermediate {
        id: String,
        /// Go ahead although this many files policies use carry its signature.
        #[arg(long)]
        confirm_files: Option<i64>,
        #[arg(long)]
        yes: bool,
    },
    /// Take a blocked intermediate off Windows' Untrusted Certificates. It stays revoked.
    UnblockIntermediate {
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Upload an intermediate's certificate signed offline; it is in use from then on.
    UploadIntermediate { id: String, file: String },
    /// Code signing: which kind of signature is used, and both kinds with their CA.
    CodeSigning,
    /// Files with an ecdsa or rsa signature of MyDM's that policies still use.
    SignedFiles {
        /// ecdsa or rsa, or the ID of a code-signing CA.
        kind: String,
    },
    /// Sign the files with an ecdsa or rsa signature again with the other kind, and point the
    /// policies at the new copies.
    SignAgain {
        /// ecdsa or rsa: the signature to replace. Or the ID of a revoked code-signing CA.
        kind: String,
    },
    /// Windows devices stop trusting ecdsa or rsa signatures and that root CA. Refused while
    /// policies use files signed that way, unless you confirm how many.
    StopTrusting {
        /// ecdsa or rsa.
        kind: String,
        #[arg(long)]
        confirm_files: Option<i64>,
        #[arg(long)]
        yes: bool,
    },
    /// Undo stop-trusting.
    TrustAgain {
        /// ecdsa or rsa.
        kind: String,
    },
}

/// A text file, or standard input for `-`.
fn read_text(file: &str) -> Result<String> {
    if file == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        return Ok(s);
    }
    std::fs::read_to_string(file).with_context(|| format!("cannot read {file}"))
}

/// Whether the server holds a key operation for a second admin (`202`, setting `keys.two_admin`):
/// says so and how to go on. The caller then has nothing else to show.
fn waits_for_second_admin(v: &Value) -> bool {
    let Some(id) = v["request"]["id"].as_str() else {
        return false;
    };
    println!("{id}");
    eprintln!(
        "waits for a second admin: a different Owner approves request {id} in the console \
         (Settings, Signing keys) by {}; nothing has changed yet",
        v["request"]["expires_at"].as_str().unwrap_or("?")
    );
    true
}

/// The body that registers a root, from the line `keytool` printed or a certificate alone. A file
/// with the private key is refused: it must not leave the offline machine.
fn root_body(text: &str) -> Result<Value> {
    let refuse =
        "that is the private key file: keep it offline and send only the line the command printed";
    if text.contains("PRIVATE KEY") {
        bail!(refuse);
    }
    if text.trim_start().starts_with("-----BEGIN CERTIFICATE-----") {
        return Ok(json!({ "certificate_pem": text }));
    }
    let v: Value =
        serde_json::from_str(text).context("neither a certificate nor keytool's line")?;
    if v.get("key").is_some() {
        bail!(refuse);
    }
    let cert = v["certificate_pem"]
        .as_str()
        .context("no certificate_pem in the file")?;
    let mut b = json!({ "certificate_pem": cert });
    if let Some(c) = v["cross_certificate_pem"].as_str() {
        b["cross_certificate_pem"] = json!(c);
    }
    Ok(b)
}

#[derive(Subcommand)]
enum BansCmd {
    /// Banned addresses first, then those with strikes on record.
    List {
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Lift a ban and forget the address's strikes (IPv6: any address in the banned /64).
    Unban { address: String },
}

/// Fields of a web app; on `update` only the ones given change.
#[derive(clap::Args)]
struct WebAppFields {
    /// Start address (https://; http:// only for hosts in the setting web_apps.http_hosts).
    #[arg(long)]
    url: Option<String>,
    #[arg(long)]
    short_name: Option<String>,
    #[arg(long)]
    description: Option<String>,
    #[arg(long)]
    publisher: Option<String>,
    #[arg(long)]
    category: Option<String>,
    /// Address prefix that stays in the app window (default: the start address's folder).
    #[arg(long)]
    scope: Option<String>,
    /// standalone, minimal-ui or browser.
    #[arg(long)]
    display: Option<String>,
    /// #rrggbb
    #[arg(long)]
    theme_color: Option<String>,
    /// #rrggbb
    #[arg(long)]
    background_color: Option<String>,
}

impl WebAppFields {
    fn body(&self, name: Option<&str>) -> Value {
        let mut o = serde_json::Map::new();
        let mut put = |k: &str, v: Option<&str>| {
            if let Some(v) = v {
                o.insert(k.into(), Value::String(v.into()));
            }
        };
        put("name", name);
        put("start_url", self.url.as_deref());
        put("short_name", self.short_name.as_deref());
        put("description", self.description.as_deref());
        put("publisher", self.publisher.as_deref());
        put("category", self.category.as_deref());
        put("scope", self.scope.as_deref());
        put("display", self.display.as_deref());
        put("theme_color", self.theme_color.as_deref());
        put("background_color", self.background_color.as_deref());
        Value::Object(o)
    }
}

#[derive(Subcommand)]
enum WebAppsCmd {
    /// Web apps in the catalogue.
    List {
        /// Part of the name, publisher or address.
        #[arg(long)]
        search: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Show a web app (ID or exact name).
    Get { web_app: String },
    /// Add a web app (staging looks for its icon on the site; until then it has a drawn one).
    Create {
        name: String,
        #[command(flatten)]
        fields: WebAppFields,
    },
    /// Change a web app; devices get it with the next published policy version.
    Update {
        web_app: String,
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        fields: WebAppFields,
    },
    /// Upload its icon: a square PNG of at least 512 pixels or an SVG.
    Icon {
        web_app: String,
        #[arg(long, short = 'f')]
        file: PathBuf,
    },
    /// Look for its icon on the site again; the one found replaces the current icon.
    DetectIcon { web_app: String },
    /// The W3C Web App Manifest made from it.
    Manifest { web_app: String },
    /// Delete (archive) a web app no current policy uses.
    Delete {
        web_app: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum AppTemplatesCmd {
    /// Every template: built-in or your own, category, open source or free of charge, app counts.
    List,
    /// A template's apps with their licences, packages and links.
    Show { template: String },
    /// Put a template's apps on a device group: tracked with automatic approval, installed copies
    /// linked, offered in the group's App Store once a version is approved.
    Apply {
        template: String,
        /// Device group (ID or name).
        #[arg(long)]
        group: String,
        /// Only these apps (keys from `show`; repeat the option).
        #[arg(long = "app")]
        apps: Vec<String>,
        /// Include alpha and beta apps.
        #[arg(long)]
        with_preview: bool,
        /// Look only in these feeds, in this order (`winget=<id>`, `apt=<id>`, `dnf=<id>`; repeat).
        #[arg(long = "feed")]
        feeds: Vec<String>,
        /// Show what would happen; change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Only the packages for this platform (`windows` or `linux`; repeat for both).
        #[arg(long = "platform")]
        platforms: Vec<String>,
        /// Quarantine of the apps this adds, in days (default: the server setting).
        #[arg(long)]
        quarantine_days: Option<i32>,
        /// Hours staging must have watched a new version before it is approved.
        #[arg(long)]
        min_watch_hours: Option<i32>,
    },
    /// Copy a template, built-in or your own, into a new one of your own.
    Copy {
        template: String,
        /// Name of the new template.
        #[arg(long)]
        name: String,
    },
    /// Make a template of tracked apps (`apps sources` shows their IDs).
    FromApps {
        #[arg(required = true)]
        sources: Vec<String>,
        #[arg(long)]
        name: String,
    },
    /// Make a template of the apps a group's App Store offers now.
    FromGroup {
        /// Device group (ID or name).
        group: String,
        #[arg(long)]
        name: String,
    },
    /// The template as JSON, to change, keep or give to another server.
    Export {
        template: String,
        /// File to write (default: standard output).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Add a template from a file (`-` for standard input). Always a new one; its feeds must be
    /// presets or feeds of this server.
    Import { file: String },
    /// Replace a template of your own with a file. Groups it was applied to stay as they are.
    Update { template: String, file: String },
    /// Delete a template of your own. What it put on groups stays.
    Delete {
        template: String,
        #[arg(long)]
        yes: bool,
    },
    /// The groups a template of your own was applied to, and what has changed in it since.
    Groups { template: String },
    /// What templates put on a group and where each app stands (waiting, offered, failed).
    Status {
        /// Device group (ID or name).
        group: String,
    },
}

/// Have the server draft a template and store it; what couldn't go in is said on stderr.
async fn store_draft(ctx: &Ctx, c: &Client, from: Value) -> Result<()> {
    let d = c.post("app-templates/draft", &from).await?;
    for s in d["skipped"].as_array().into_iter().flatten() {
        eprintln!(
            "left out: {} ({})",
            s["name"].as_str().unwrap_or("?"),
            s["reason"].as_str().unwrap_or("?")
        );
    }
    let v = c.post("app-templates", &d["template"]).await?;
    ctx.out.object(&v);
    Ok(())
}

fn template_file(file: &str) -> Result<Value> {
    serde_json::from_str(&read_text(file)?).with_context(|| format!("{file} is not JSON"))
}

async fn app_templates(ctx: &Ctx, cmd: AppTemplatesCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        AppTemplatesCmd::List => {
            let v = c.get("app-templates", &[]).await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "name",
                    "own",
                    "licensing",
                    "apps",
                    "windows",
                    "linux",
                    "preview",
                ],
            );
        }
        AppTemplatesCmd::Show { template } => {
            let v = c
                .get(&format!("app-templates/{}", seg(&template)), &[])
                .await?;
            ctx.out.list(
                &v,
                Some("apps"),
                &["key", "name", "licence", "group", "maturity", "homepage"],
            );
        }
        AppTemplatesCmd::Apply {
            template,
            group,
            apps,
            with_preview,
            feeds,
            dry_run,
            platforms,
            quarantine_days,
            min_watch_hours,
        } => {
            let gid = group_id(&c, &group).await?;
            let mut chosen = serde_json::Map::new();
            for f in &feeds {
                let (kind, id) = f
                    .split_once('=')
                    .filter(|(k, _)| ["winget", "apt", "dnf"].contains(k))
                    .ok_or_else(|| anyhow!("--feed is winget=<id>, apt=<id> or dnf=<id>"))?;
                if let Some(a) = chosen
                    .entry(kind.to_string())
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                {
                    a.push(json!(id));
                }
            }
            let mut body = json!({"group_id": gid, "with_preview": with_preview,
                                  "dry_run": dry_run, "feeds": chosen});
            if !apps.is_empty() {
                body["apps"] = json!(apps);
            }
            if !platforms.is_empty() {
                body["platforms"] = json!(platforms);
            }
            if let Some(d) = quarantine_days {
                body["quarantine_days"] = json!(d);
            }
            if let Some(h) = min_watch_hours {
                body["min_watch_hours"] = json!(h);
            }
            let v = c
                .post(&format!("app-templates/{}/apply", seg(&template)), &body)
                .await?;
            ctx.out.list(
                &v,
                Some("results"),
                &[
                    "key",
                    "source",
                    "package_id",
                    "result",
                    "feed_name",
                    "installed_linked",
                ],
            );
        }
        AppTemplatesCmd::Copy { template, name } => {
            store_draft(ctx, &c, json!({"template": template, "name": name})).await?;
        }
        AppTemplatesCmd::FromApps { sources, name } => {
            store_draft(ctx, &c, json!({"sources": sources, "name": name})).await?;
        }
        AppTemplatesCmd::FromGroup { group, name } => {
            let gid = group_id(&c, &group).await?;
            store_draft(ctx, &c, json!({"group_id": gid, "name": name})).await?;
        }
        AppTemplatesCmd::Export { template, out } => {
            let v = c
                .get(&format!("app-templates/{}", seg(&template)), &[])
                .await?;
            match out {
                Some(p) => std::fs::write(&p, serde_json::to_string_pretty(&v)? + "\n")
                    .with_context(|| format!("cannot write {}", p.display()))?,
                None => ctx.out.json(&v),
            }
        }
        AppTemplatesCmd::Import { file } => {
            let v = c
                .post("app-templates/import", &template_file(&file)?)
                .await?;
            for f in v["ignored"].as_array().into_iter().flatten() {
                eprintln!("not known, left out: {}", f.as_str().unwrap_or("?"));
            }
            ctx.out.object(&v["template"]);
        }
        AppTemplatesCmd::Update { template, file } => {
            let path = format!("app-templates/{}", seg(&template));
            let v = c
                .call(Method::PUT, &path, &[], Some(&template_file(&file)?))
                .await?;
            ctx.out.object(&v);
        }
        AppTemplatesCmd::Delete { template, yes } => {
            confirm(yes, &format!("Delete template {template}"), "delete")?;
            let v = c
                .delete(&format!("app-templates/{}", seg(&template)))
                .await?;
            ctx.out.object(&v);
        }
        AppTemplatesCmd::Groups { template } => {
            let v = c
                .get(&format!("app-templates/{}/groups", seg(&template)), &[])
                .await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "group_name",
                    "revision",
                    "current_revision",
                    "added",
                    "changed",
                    "removed",
                    "left_out",
                ],
            );
        }
        AppTemplatesCmd::Status { group } => {
            let gid = group_id(&c, &group).await?;
            let v = c
                .get(&format!("device-groups/{}/app-templates", seg(&gid)), &[])
                .await?;
            ctx.out.list(
                &v,
                None,
                &["template_id", "app_key", "status", "detail", "offered_at"],
            );
        }
    }
    Ok(())
}

/// A web app's ID from an ID or an exact name.
async fn web_app_id(c: &Client, x: &str) -> Result<String> {
    if is_uuid(x) {
        return Ok(x.to_string());
    }
    let v = c
        .get(
            "web-apps",
            &params(&[("q", Some(x.to_string())), ("limit", Some("200".into()))]),
        )
        .await?;
    let hits: Vec<&Value> = v["items"]
        .as_array()
        .map(|a| a.iter().filter(|w| w["name"] == json!(x)).collect())
        .unwrap_or_default();
    match hits.as_slice() {
        [one] => Ok(one["id"].as_str().unwrap_or_default().to_string()),
        [] => Err(anyhow!("no web app named {x}")),
        _ => Err(anyhow!("several web apps are named {x}: use the ID")),
    }
}

async fn web_apps(ctx: &Ctx, cmd: WebAppsCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        WebAppsCmd::List { search, limit } => {
            let v = c
                .get(
                    "web-apps",
                    &params(&[("q", search), ("limit", limit.map(|l| l.to_string()))]),
                )
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &["id", "name", "start_url", "category", "version"],
            );
        }
        WebAppsCmd::Get { web_app } => {
            let id = web_app_id(&c, &web_app).await?;
            ctx.out
                .object(&c.get(&format!("web-apps/{}", seg(&id)), &[]).await?);
        }
        WebAppsCmd::Create { name, fields } => {
            if fields.url.is_none() {
                return Err(anyhow!("--url is required"));
            }
            let v = c.post("web-apps", &fields.body(Some(&name))).await?;
            ctx.out.object(&v);
        }
        WebAppsCmd::Update {
            web_app,
            name,
            fields,
        } => {
            let id = web_app_id(&c, &web_app).await?;
            let v = c
                .call(
                    Method::PATCH,
                    &format!("web-apps/{}", seg(&id)),
                    &[],
                    Some(&fields.body(name.as_deref())),
                )
                .await?;
            ctx.out.object(&v);
        }
        WebAppsCmd::Icon { web_app, file } => {
            let id = web_app_id(&c, &web_app).await?;
            let svg = file
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("svg"));
            let v = c
                .upload(
                    &format!("web-apps/{}/icon", seg(&id)),
                    &[],
                    &file,
                    if svg { "image/svg+xml" } else { "image/png" },
                    &[],
                )
                .await?;
            ctx.out.object(&v);
        }
        WebAppsCmd::DetectIcon { web_app } => {
            let id = web_app_id(&c, &web_app).await?;
            let v = c
                .post(
                    &format!("web-apps/{}/icon/detect", seg(&id)),
                    &serde_json::json!({}),
                )
                .await?;
            ctx.out.object(&v);
        }
        WebAppsCmd::Manifest { web_app } => {
            let id = web_app_id(&c, &web_app).await?;
            let v = c
                .get(&format!("web-apps/{}/manifest", seg(&id)), &[])
                .await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        WebAppsCmd::Delete { web_app, yes } => {
            let id = web_app_id(&c, &web_app).await?;
            confirm(yes, &format!("Delete web app {web_app}"), "delete")?;
            let v = c.delete(&format!("web-apps/{}", seg(&id))).await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}

#[derive(Subcommand)]
enum StoreRequestsCmd {
    /// Requests, newest first (pending only unless --state says otherwise).
    List {
        /// pending, approved or denied; `all` for every state.
        #[arg(long, default_value = "pending")]
        state: String,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Approve: the package is tracked and follows the usual quarantine and approval.
    Approve {
        id: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Deny, with a note the device shows.
    Deny {
        id: String,
        #[arg(long)]
        note: Option<String>,
    },
}

#[derive(Subcommand)]
enum RemovalRequestsCmd {
    /// Requests, newest first (pending only unless --state says otherwise).
    List {
        /// pending, approved, declined, withdrawn, cancelled, completed, failed or closed; `all`
        /// for every state.
        #[arg(long, default_value = "pending")]
        state: String,
        /// Only this device.
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Approve: the device is unenrolled at its next sync, after a notice to the person.
    Approve {
        id: String,
        /// Windows and Linux: keep the security settings on the device.
        #[arg(long)]
        keep_settings: bool,
        /// Windows and Linux: leave the agent installed.
        #[arg(long)]
        keep_agent: bool,
        #[arg(long)]
        note: Option<String>,
    },
    /// Decline, with a note the device shows.
    Decline {
        id: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Take an approval back, as long as the device hasn't left.
    Cancel { id: String },
}

#[derive(Subcommand)]
enum AppListsCmd {
    /// Every list (optionally of one platform).
    List {
        #[arg(long)]
        platform: Option<String>,
    },
    /// One list with its entries, auto-approve rules and versions.
    Get {
        id: String,
    },
    /// A new list: `--platform windows|linux|android --kind allow|block`.
    Create {
        name: String,
        #[arg(long)]
        platform: String,
        #[arg(long)]
        kind: String,
    },
    /// Add an installed app from inventory (its app key, as `mydmctl app-control catalog` shows).
    AddFromInventory {
        list: String,
        #[arg(long)]
        app: String,
    },
    /// Add an entry from a rule given as JSON, e.g. '{"kind":"package","package":"htop"}'.
    Add {
        list: String,
        #[arg(long = "match")]
        rule: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Remove an entry.
    Remove {
        list: String,
        entry: String,
    },
    /// Approve, block or ignore suggested programs by their key (`mydmctl app-control suggest`).
    Decide {
        list: String,
        #[arg(long)]
        state: String,
        #[arg(required = true)]
        keys: Vec<String>,
    },
    /// Approve new versions of the list's catalog apps from the install traces of devices.
    Learn {
        list: String,
        /// Devices that must report the same programs.
        #[arg(long, default_value_t = 5)]
        devices: u32,
        /// Instead of a number: percent of all devices of the list's platform.
        #[arg(long, conflicts_with = "devices")]
        platform_percent: Option<u32>,
        /// Share of the devices with the version that must agree.
        #[arg(long, default_value_t = 80)]
        percent: u32,
        /// Days since the first report.
        #[arg(long, default_value_t = 3)]
        days: u32,
        /// Also approve a file this many days after its first report, when a malware scan after
        /// that is clean and none has warned.
        #[arg(long)]
        scan_days: Option<u32>,
        /// Device group (ID) MyDM installs the list's tracked apps on, to learn their files.
        #[arg(long)]
        train_group: Option<String>,
        /// Publish the list and the policies that use it without asking.
        #[arg(long)]
        update_policies: bool,
    },
    /// Keep the list's apps allowed when they update themselves. Publish the list afterwards.
    SelfUpdate {
        list: String,
        /// Only this catalog app (ID), several times for more; without it everything on the list.
        #[arg(long)]
        app: Vec<String>,
    },
    /// The folders, files, hashes and other rules each entry comes to.
    Files {
        list: String,
    },
    /// The app versions the list learns from install traces, and why one waits.
    Learnt {
        list: String,
    },
    /// Approve or refuse a version from `learnt`: `--state approved|refused`.
    LearntDecide {
        list: String,
        version: String,
        #[arg(long)]
        state: String,
    },
    /// Approve or refuse files of an app that `files` shows as not approved, by SHA-256:
    /// `--state approved|refused`.
    FilesDecide {
        list: String,
        /// The catalog app's ID.
        #[arg(long)]
        app: String,
        #[arg(long)]
        state: String,
        #[arg(required = true)]
        sha256: Vec<String>,
    },
    /// Make the next version.
    Publish {
        list: String,
        #[arg(long)]
        note: Option<String>,
    },
    Delete {
        id: String,
    },
}

#[derive(Subcommand)]
enum AppControlCmd {
    /// Apps seen in training and inventory (`--platform`, `--q`).
    Catalog {
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        q: Option<String>,
    },
    /// The suggested list for a list from what devices ran.
    Suggest {
        list: String,
        #[arg(long, default_value_t = 14)]
        days: u32,
    },
    /// What a list would have blocked in the last days.
    Replay {
        list: String,
        #[arg(long, default_value_t = 14)]
        days: u32,
        /// Check the unpublished draft.
        #[arg(long)]
        draft: bool,
    },
    /// Blocks, would-blocks and watched uses (`--device`, `--kind`).
    Events {
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        kind: Option<String>,
    },
    /// Users' approval requests (`--all` includes finished ones).
    Requests {
        #[arg(long)]
        all: bool,
    },
    /// Approve a request: on the device for `--minutes`, or `--add-to-list <list>` for everyone.
    Approve {
        id: String,
        #[arg(long)]
        minutes: Option<u32>,
        #[arg(long)]
        add_to_list: Option<String>,
    },
    Deny {
        id: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Train one device for a while (`--for 7d`, `2h`, `90m`), or `--stop`.
    Train {
        device: String,
        #[arg(long = "for")]
        duration: Option<String>,
        #[arg(long)]
        stop: bool,
        #[arg(long)]
        note: Option<String>,
    },
    /// Turn enforcement into audit on a device for a while (`--for 1h`; `--for 0` ends it).
    Suspend {
        device: String,
        #[arg(long = "for")]
        duration: String,
    },
}

#[derive(Subcommand)]
enum UsbCmd {
    /// Devices plugged in, blocks, would-blocks and uses allowed by an exception
    /// (`--device`, `--kind`, `--usb-id vvvv:pppp`).
    Events {
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        usb_id: Option<String>,
    },
    /// Every USB model seen in the last days, with devices and blocks.
    Models {
        #[arg(long, default_value_t = 30)]
        days: u32,
    },
    /// Users' requests to use a blocked device (`--all` includes finished ones).
    Requests {
        #[arg(long)]
        all: bool,
    },
    /// Approve a request for `--for` (default what the user asked for); `--any-serial` allows
    /// every device of that model.
    Approve {
        id: String,
        #[arg(long = "for")]
        duration: Option<String>,
        #[arg(long)]
        any_serial: bool,
        #[arg(long)]
        note: Option<String>,
    },
    Deny {
        id: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Allow a device on one computer for a while: `mydmctl usb allow <device> 0781:5581 --for 1d`
    /// (`--serial` narrows it to one stick).
    Allow {
        device: String,
        usb_id: String,
        #[arg(long)]
        serial: Option<String>,
        #[arg(long = "for")]
        duration: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Stop blocking USB devices on a computer for a while (`--for 1h`; `--for 0` ends it).
    Suspend {
        device: String,
        #[arg(long = "for")]
        duration: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

/// `7d`, `12h`, `90m` or plain minutes.
fn minutes_of(s: &str) -> Result<u32> {
    let s = s.trim();
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u32 = n
        .parse()
        .map_err(|_| anyhow::anyhow!("not a duration: {s} (use 7d, 12h or 90m)"))?;
    Ok(match unit {
        "" | "m" => n,
        "h" => n * 60,
        "d" => n * 1440,
        _ => anyhow::bail!("not a duration: {s} (use 7d, 12h or 90m)"),
    })
}

#[derive(Subcommand)]
enum SettingsCmd {
    /// Every setting with its value and where it comes from.
    List {
        /// Only this category.
        #[arg(long)]
        category: Option<String>,
    },
    /// One setting.
    Get {
        key: String,
    },
    /// Change settings: KEY=VALUE … (VALUE is JSON, or a plain string). Owner-only settings may
    /// need a second Owner's approval; the request is then printed.
    Set {
        #[arg(required = true, value_name = "KEY=VALUE")]
        values: Vec<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Put settings back to their defaults.
    Reset {
        #[arg(required = true)]
        keys: Vec<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    History,
    /// Settings as a JSON document (for `import` on another server).
    Export,
    /// Apply an exported document.
    Import {
        file: PathBuf,
    },
    /// Changes waiting for a second Owner.
    Requests {
        #[arg(long)]
        open: bool,
    },
}

/// Which devices the failing-rule report looks at.
#[derive(clap::Args)]
struct FailingScope {
    /// One compliance profile (default all).
    #[arg(long)]
    profile: Option<String>,
    /// Devices of one group (name or ID).
    #[arg(long)]
    group: Option<String>,
    /// Devices of one platform: windows, linux, freebsd or android.
    #[arg(long)]
    platform: Option<String>,
    #[arg(long)]
    limit: Option<i64>,
}

impl FailingScope {
    async fn query(self, c: &Client) -> Result<Vec<(String, String)>> {
        let group = match &self.group {
            Some(g) => Some(group_id(c, g).await?),
            None => None,
        };
        Ok(params(&[
            ("profile_id", self.profile),
            ("group_id", group),
            ("platform", self.platform),
            ("limit", self.limit.map(|n| n.to_string())),
        ]))
    }
}

#[derive(Subcommand)]
enum ComplianceCmd {
    Summary,
    Results {
        #[arg(long)]
        device: Option<String>,
        /// Only results of this compliance profile.
        #[arg(long)]
        profile: Option<String>,
        /// Only devices of this platform.
        #[arg(long, value_parser = ["windows", "linux", "freebsd", "android"])]
        platform: Option<String>,
        /// Only results in this state, as the Compliance page counts them (`unknown`: neither
        /// compliant nor not compliant).
        #[arg(long, value_parser = ["compliant", "non_compliant", "unknown"])]
        state: Option<String>,
        /// At most this many results (1–1000, default 100); the answer's `total` counts them all.
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Rules failing on the most devices across the fleet; devices that report no compliance
    /// results are counted as not reporting, never as failing.
    FailingRules {
        #[command(flatten)]
        scope: FailingScope,
    },
    /// Compliance per day (the daily summary; it starts on the first day a server with this
    /// release wrote one). The rate counts only devices that reported.
    Trend {
        /// Days back from today.
        #[arg(long, default_value_t = 90)]
        days: i64,
        /// Devices of one group (name or ID).
        #[arg(long)]
        group: Option<String>,
        /// Devices of one platform: windows, linux, freebsd or android.
        #[arg(long)]
        platform: Option<String>,
        /// One compliance profile (default all, and the policy report).
        #[arg(long, conflicts_with = "policy_report")]
        profile: Option<String>,
        /// Only the devices' last policy report.
        #[arg(long)]
        policy_report: bool,
    },
    /// The devices whose latest result of a rule is a failure, with the value each found.
    FailingDevices {
        rule_id: String,
        #[command(flatten)]
        scope: FailingScope,
    },
    /// Turn a Microsoft security baseline (Security Compliance Toolkit zip, or a zipped GPO
    /// backup) into a policy: preview by default, `--create-policy` publishes it (unassigned).
    ImportBaseline {
        /// The zip file.
        file: std::path::PathBuf,
        /// Only these GPOs (repeat; default all in the zip).
        #[arg(long = "gpo")]
        gpos: Vec<String>,
        /// Template and profile id (default from the release).
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: Option<String>,
        /// Release the rules cite, e.g. "Windows 11 25H2" (default from the GPO names).
        #[arg(long)]
        release: Option<String>,
        /// Write the whole template (settings and profile) to this file.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        /// Create the policy and publish version 1 (not assigned to any group).
        #[arg(long)]
        create_policy: bool,
    },
    /// Compliance by framework: devices passing, failing and not reporting per framework
    /// release; with a framework, its failing controls (or a device's results).
    Frameworks {
        /// e.g. ms_security_baseline, cis, pci_dss_4.
        framework: Option<String>,
        #[arg(long)]
        release: Option<String>,
        #[arg(long)]
        device: Option<String>,
        /// Passing controls too.
        #[arg(long)]
        all: bool,
    },
    /// Download a signed evidence report for auditors (zip: results.csv, report.pdf,
    /// evidence.json, README.txt): each device's latest result of every rule, signed by the server.
    Evidence {
        /// Where to write the zip.
        #[arg(long, short = 'f')]
        file: std::path::PathBuf,
        /// Only this device group (ID).
        #[arg(long)]
        group: Option<String>,
        /// Only this compliance profile.
        #[arg(long)]
        profile: Option<String>,
        /// Only rules citing this framework (cis, ms_security_baseline, pci_dss_4, …).
        #[arg(long)]
        framework: Option<String>,
    },
    /// Check a signed evidence report offline: trust root -> key manifest -> signing key ->
    /// statement -> file hashes. Needs no server and no sign-in.
    VerifyEvidence {
        /// The evidence zip.
        file: std::path::PathBuf,
        /// The tenant's trust root as `<kid>:<base64url public key>` (repeat for several),
        /// obtained from the owner, never from the report.
        #[arg(long = "root", required = true)]
        roots: Vec<String>,
        /// Tenant ID the report must be for (default: the one the report names).
        #[arg(long)]
        tenant: Option<String>,
    },
    /// Compliance actions: each group's plan and the devices non-compliant or quarantined now.
    Actions,
    /// Run a round of compliance actions now (the server runs one every 5 minutes).
    RunActions,
    /// Show a device group's plan; with --file set it (JSON `{"steps": [...]}`), with --remove
    /// drop it.
    Plan {
        /// Device group ID.
        group: String,
        /// The plan as JSON, `@file` or `-` for stdin.
        #[arg(long, short = 'd')]
        data: Option<String>,
        #[arg(long, conflicts_with = "data")]
        remove: bool,
    },
    /// Quarantine a device by hand (it stays quarantined until released).
    Quarantine {
        device: String,
        /// Network (VLAN name or ID) for the RADIUS server or NAC.
        #[arg(long)]
        vlan: Option<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Release a device from quarantine.
    Release {
        device: String,
    },
    /// What a RADIUS server or NAC gets for a device: allow, quarantine or unknown.
    NacLookup {
        #[arg(long)]
        mac: Option<String>,
        #[arg(long)]
        cert_sha256: Option<String>,
        #[arg(long)]
        serial: Option<String>,
    },
}

#[derive(Args)]
struct ApiArgs {
    /// GET, POST, PUT, PATCH or DELETE.
    method: String,
    /// Path under /api/v1 (`devices`) or from the server root (`/api/versions`).
    path: String,
    /// JSON body, `@file`, or `-` for stdin.
    #[arg(long, short = 'd')]
    data: Option<String>,
    /// Query parameter KEY=VALUE (repeat).
    #[arg(long, short = 'q', value_name = "KEY=VALUE")]
    query: Vec<String>,
}

// ---------------------------------------------------------------------------------------------

struct Ctx {
    out: Out,
    profile_name: String,
    profile: Option<Profile>,
    server: Option<String>,
    token: Option<String>,
    ca_cert: Option<PathBuf>,
}

impl Ctx {
    fn client(&self) -> Result<Client> {
        let server = self
            .server
            .clone()
            .or_else(|| self.profile.as_ref().map(|p| p.server.clone()))
            .ok_or_else(|| {
                anyhow!("no server: sign in with `mydmctl login --server <address>` or set MYDMCTL_SERVER")
            })?;
        let token = self
            .token
            .clone()
            .or_else(|| self.profile.as_ref().and_then(|p| p.token.clone()));
        if token.is_none() {
            bail!("not signed in: run `mydmctl login` (or set MYDMCTL_TOKEN)");
        }
        let ca = self.ca_cert.clone().or_else(|| {
            self.profile
                .as_ref()
                .and_then(|p| p.ca_cert.clone())
                .map(PathBuf::from)
        });
        Client::new(&server, token, ca.as_deref())
    }
}

pub async fn run(cli: Cli) -> Result<()> {
    if let Cmd::Keytool { args } = &cli.cmd {
        // Offline: no profile, no server.
        return mdm_keytool::run(args);
    }
    match cli.cmd {
        Cmd::About => {
            print!("{}", about_text());
            return Ok(());
        }
        Cmd::Notices => {
            print!("{NOTICE}");
            return Ok(());
        }
        _ => {}
    }
    let cfg = Config::load()?;
    let profile_name = cli
        .profile
        .clone()
        .or_else(|| cfg.current.clone())
        .unwrap_or_else(|| config::DEFAULT_PROFILE.to_string());
    let token = match &cli.token_file {
        Some(p) => Some(read_secret_file(p)?),
        None => std::env::var("MYDMCTL_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty()),
    };
    let ctx = Ctx {
        out: Out {
            format: cli.output,
            columns: cli.columns.clone(),
            no_headers: cli.no_headers,
        },
        profile: cfg.profiles.get(&profile_name).cloned(),
        profile_name,
        server: cli.server.clone(),
        token,
        ca_cert: cli.ca_cert.clone(),
    };
    match cli.cmd {
        Cmd::Login(a) => login(&ctx, a).await,
        Cmd::Logout => logout(&ctx).await,
        Cmd::Whoami => {
            let v = ctx.client()?.get("me", &[]).await?;
            ctx.out.object(&v);
            Ok(())
        }
        Cmd::Profiles(c) => profiles(&ctx, c),
        Cmd::Devices(c) => devices(&ctx, c).await,
        Cmd::Groups(c) => groups(&ctx, c).await,
        Cmd::Sites(c) => sites(&ctx, c).await,
        Cmd::Staging(c) => staging::run(&ctx, c).await,
        Cmd::PassThrough(c) => pass_through::run(&ctx, c).await,
        Cmd::LocationSites(c) => location_sites(&ctx, c).await,
        Cmd::Ransomware(c) => ransomware(&ctx, c).await,
        Cmd::Policies(c) => policies(&ctx, c).await,
        Cmd::Enroll(c) => enroll(&ctx, c).await,
        Cmd::Apps(c) => apps(&ctx, c).await,
        Cmd::Games(c) => games(&ctx, c).await,
        Cmd::Updates(c) => updates(&ctx, c).await,
        Cmd::Keys(c) => keys::run(&ctx, c).await,
        Cmd::AgentUpdates(c) => agent_updates::run(&ctx, c).await,
        Cmd::Drivers(c) => drivers(&ctx, c).await,
        Cmd::Firmware(c) => firmware(&ctx, c).await,
        Cmd::Boot(c) => boot(&ctx, c).await,
        Cmd::Users(c) => users(&ctx, c).await,
        Cmd::UserGroups(c) => user_groups::run(&ctx, c).await,
        Cmd::UserSync(c) => user_sync(&ctx, c).await,
        Cmd::Admins(c) => admins(&ctx, c).await,
        Cmd::Roles(c) => roles(&ctx, c).await,
        Cmd::Sso(c) => sso::sso(&ctx, c).await,
        Cmd::Saml(c) => sso::saml(&ctx, c).await,
        Cmd::Permissions => {
            let v = ctx.client()?.get("permissions", &[]).await?;
            ctx.out
                .list(&v, None, &["permission", "area", "title", "assignable"]);
            Ok(())
        }
        Cmd::Tokens(c) => tokens(&ctx, c).await,
        Cmd::AdminAccess(c) => admin_access(&ctx, c).await,
        Cmd::Scripts(c) => scripts(&ctx, c).await,
        Cmd::AppLists(c) => app_lists(&ctx, c).await,
        Cmd::AppControl(c) => app_control(&ctx, c).await,
        Cmd::Usb(c) => usb(&ctx, c).await,
        Cmd::Settings(c) => settings(&ctx, c).await,
        Cmd::Compliance(c) => compliance(&ctx, c).await,
        Cmd::WebApps(c) => web_apps(&ctx, c).await,
        Cmd::AppTemplates(c) => app_templates(&ctx, c).await,
        Cmd::ServiceCatalog { platform } => {
            let v = ctx
                .client()?
                .get("service-catalog", &params(&[("platform", Some(platform))]))
                .await?;
            ctx.out.list(
                &v,
                Some("services"),
                &["name", "display_name", "flags", "what_breaks"],
            );
            Ok(())
        }
        Cmd::Services(sc) => {
            let c = ctx.client()?;
            match sc {
                ServicesCmd::List {
                    platform,
                    q,
                    finding,
                    offset,
                    limit,
                } => {
                    let v = c
                        .get(
                            "services",
                            &params(&[
                                ("platform", Some(platform.clone())),
                                ("q", q),
                                ("finding", finding),
                                ("offset", offset.map(|o| o.to_string())),
                                ("limit", limit.map(|l| l.to_string())),
                            ]),
                        )
                        .await?;
                    let columns: &[&str] = if platform == "linux" {
                        &[
                            "name",
                            "display_name",
                            "devices",
                            "automatic",
                            "disabled",
                            "masked",
                            "running",
                            "failed",
                            "writable",
                        ]
                    } else {
                        &[
                            "name",
                            "display_name",
                            "devices",
                            "automatic",
                            "manual",
                            "disabled",
                            "running",
                            "unquoted_path",
                            "writable",
                        ]
                    };
                    ctx.out.list(&v, Some("items"), columns);
                }
                ServicesCmd::Devices {
                    name,
                    platform,
                    startup,
                    state,
                    finding,
                } => {
                    let v = c
                        .get(
                            &format!("services/{}/devices", seg(&name)),
                            &params(&[
                                ("platform", Some(platform)),
                                ("startup", startup),
                                ("state", state),
                                ("finding", finding),
                            ]),
                        )
                        .await?;
                    ctx.out.list(
                        &v,
                        None,
                        &[
                            "hostname",
                            "device_id",
                            "group_name",
                            "startup",
                            "state",
                            "account",
                            "findings",
                        ],
                    );
                }
                ServicesCmd::Catalog { platform } => {
                    let v = c
                        .get("service-catalog", &params(&[("platform", Some(platform))]))
                        .await?;
                    ctx.out.list(
                        &v,
                        Some("services"),
                        &["name", "display_name", "flags", "what_breaks"],
                    );
                }
            }
            Ok(())
        }
        Cmd::Backups(b) => {
            let c = ctx.client()?;
            match b {
                BackupsCmd::List => {
                    let v = c.get("backups", &[]).await?;
                    if v["configured"] != json!(true) {
                        eprintln!(
                            "backups are not set up: {}",
                            v["problem"].as_str().unwrap_or("")
                        );
                    }
                    ctx.out.list(
                        &v,
                        Some("items"),
                        &["backup_id", "status", "size_bytes", "verified_at", "actor"],
                    );
                }
                BackupsCmd::Run => {
                    c.post("backups/run", &json!({})).await?;
                    eprintln!("backup started");
                }
            }
            Ok(())
        }
        Cmd::CompanyAdmin(cmd) => {
            let c = ctx.client()?;
            let path = "upgrade/company-admin";
            let query = |n: Option<String>| match n {
                Some(n) => vec![("name".to_string(), n)],
                None => vec![],
            };
            match cmd {
                CompanyAdminCmd::Review { name } => {
                    let v = c.get(path, &query(name)).await?;
                    ctx.out.object(&v);
                }
                CompanyAdminCmd::Publish {
                    name,
                    admin,
                    signin,
                    disable_builtin,
                    accept_old_agents,
                    profiles,
                    yes,
                } => {
                    let r = c.get(path, &query(name)).await?;
                    let name = r["name"].as_str().unwrap_or_default().to_string();
                    let mut platforms: Vec<&String> = admin.iter().chain(&signin).collect();
                    platforms.sort();
                    platforms.dedup();
                    if platforms.is_empty() && profiles.is_empty() {
                        bail!("nothing chosen: name platforms with --admin or --signin");
                    }
                    let platforms: Vec<Value> = platforms
                        .into_iter()
                        .map(|p| {
                            json!({"platform": p, "admin": admin.contains(p), "signin": signin.contains(p),
                                   "accept_old_agents": accept_old_agents.contains(p)})
                        })
                        .collect();
                    confirm(
                        yes,
                        &format!("publish the default policies (administrator `{name}`)"),
                        "publish",
                    )?;
                    let body = json!({"name": name, "platforms": platforms,
                                      "disable_builtin": disable_builtin, "profiles": profiles});
                    let v = c.post(path, &body).await?;
                    ctx.out.object(&v);
                }
                CompanyAdminCmd::NotNow => {
                    c.post(&format!("{path}/not-now"), &json!({})).await?;
                    eprintln!("the policies stay as they are");
                }
            }
            Ok(())
        }
        Cmd::Ingest(cmd) => {
            let c = ctx.client()?;
            match cmd {
                IngestCmd::Show => {
                    let v = c.get("ingest", &[]).await?;
                    eprintln!(
                        "{} reports waiting (oldest: {}), {} failed",
                        v["waiting"],
                        v["oldest"].as_str().unwrap_or("-"),
                        v["failed"]
                    );
                    ctx.out.list(
                        &v,
                        Some("failed_items"),
                        &["id", "hostname", "kind", "received_at", "error"],
                    );
                }
                IngestCmd::Retry { id } => {
                    c.post(&format!("ingest/{id}/retry"), &json!({})).await?;
                    eprintln!("report {id} is in the queue again");
                }
            }
            Ok(())
        }
        Cmd::Syslog(cmd) => {
            let c = ctx.client()?;
            let v = match cmd {
                SyslogCmd::Show => c.get("syslog", &[]).await?,
                SyslogCmd::Test => c.post("syslog/test", &json!({})).await?,
                SyslogCmd::Resend { since } => {
                    c.post("syslog/resend", &json!({"since": since})).await?
                }
            };
            if let Some(e) = v["last_error"].as_str() {
                eprintln!("the audit log doesn't reach the log server: {e}");
            }
            ctx.out.object(&v);
            if v["ok"] == json!(false) {
                anyhow::bail!("{}", v["error"].as_str().unwrap_or("the test failed"));
            }
            Ok(())
        }
        Cmd::Storage(cmd) => {
            let c = ctx.client()?;
            let v = match cmd {
                StorageCmd::Show => c.get("storage", &[]).await?,
                StorageCmd::Check => c.post("storage/check", &json!({})).await?,
                StorageCmd::Devices { group, limit } => {
                    let mut q = vec![];
                    if let Some(g) = group {
                        q.push(("group_id".to_string(), group_id(&c, &g).await?));
                    }
                    if let Some(l) = limit {
                        q.push(("limit".to_string(), l.to_string()));
                    }
                    let v = c.get("storage/devices", &q).await?;
                    eprintln!(
                        "{} of {} devices report their storage ({} not yet); {} low on space, {} over budget",
                        v["reporting"], v["devices"], v["not_reporting"], v["low_space"], v["still_over"]
                    );
                    ctx.out.list(
                        &v,
                        Some("items"),
                        &[
                            "hostname",
                            "platform",
                            "own_bytes",
                            "cache_bytes",
                            "log_bytes",
                            "free_bytes",
                            "limit_bytes",
                            "low_space",
                            "still_over",
                            "checked_at",
                        ],
                    );
                    return Ok(());
                }
            };
            if v["still_over"] == json!(true) {
                eprintln!("files in use alone pass the storage budget");
            } else if v["over"] == json!(true) {
                eprintln!(
                    "storage budget reached: {} unused files planned, {} deleted",
                    v["planned_files"], v["deleted_files"]
                );
            } else if let Some(on) = v["projection"]["on"].as_str() {
                eprintln!("at the present growth the storage budget is reached around {on}");
            }
            ctx.out.object(&v);
            Ok(())
        }
        Cmd::SigninTokens(t) => {
            let c = ctx.client()?;
            let cols = [
                "serial",
                "kind",
                "model",
                "state",
                "username",
                "imported_at",
            ];
            match t {
                SigninTokensCmd::List { q, retired } => {
                    let v = c
                        .get(
                            "signin-tokens",
                            &params(&[("q", q), ("retired", retired.then(|| "true".into()))]),
                        )
                        .await?;
                    ctx.out.list(&v, Some("items"), &cols);
                }
                SigninTokensCmd::Import {
                    file,
                    format,
                    dry_run,
                    preshared_key,
                    password,
                } => {
                    let data = std::fs::read_to_string(&file)
                        .with_context(|| format!("reading {file}"))?;
                    let format = format.unwrap_or_else(|| {
                        let f = file.to_ascii_lowercase();
                        if f.ends_with(".xml") || f.ends_with(".pskc") {
                            "pskc".into()
                        } else {
                            "csv".into()
                        }
                    });
                    let secret = |label: &str| -> Result<String> {
                        if std::io::stdin().is_terminal() {
                            prompt_secret(label)
                        } else {
                            read_stdin_line()
                        }
                    };
                    let mut body = json!({"format": format, "data": data, "dry_run": dry_run});
                    if preshared_key {
                        body["preshared_key"] = json!(secret("Pre-shared key (hex)")?.trim());
                    }
                    if password {
                        body["password"] = json!(secret("File password")?);
                    }
                    let v = c.post("signin-tokens/import", &body).await?;
                    if matches!(ctx.out.format, output::Format::Json) {
                        ctx.out.json(&v);
                    } else {
                        let n = v["imported"].as_array().map_or(0, |a| a.len());
                        eprintln!(
                            "{n} token(s) {}",
                            if dry_run {
                                "can be imported"
                            } else {
                                "imported"
                            }
                        );
                        ctx.out.list(&v, Some("skipped"), &["serial", "reason"]);
                    }
                }
                SigninTokensCmd::Assign { token, user } => {
                    let id = token_id(&c, &token).await?;
                    let user = end_user_id(&c, &user).await?;
                    let v = c
                        .post(
                            &format!("signin-tokens/{id}/assign"),
                            &json!({"end_user_id": user}),
                        )
                        .await?;
                    ctx.out.object(&v);
                }
                SigninTokensCmd::Unassign { token } => {
                    let id = token_id(&c, &token).await?;
                    let v = c
                        .post(&format!("signin-tokens/{id}/unassign"), &json!({}))
                        .await?;
                    ctx.out.object(&v);
                }
                SigninTokensCmd::Retire { token, reason } => {
                    let id = token_id(&c, &token).await?;
                    let v = c
                        .post(
                            &format!("signin-tokens/{id}/retire"),
                            &json!({"reason": reason}),
                        )
                        .await?;
                    ctx.out.object(&v);
                }
            }
            Ok(())
        }
        Cmd::BreakGlass(b) => {
            let c = ctx.client()?;
            match b {
                BreakGlassCmd::Show => {
                    let v = c.get("break-glass", &[]).await?;
                    match &v["account"] {
                        Value::Null => eprintln!("there is no emergency account"),
                        a => eprintln!(
                            "account {}, password set {}{}{}",
                            a["username"].as_str().unwrap_or("?"),
                            a["password_set_at"].as_str().unwrap_or("?"),
                            if a["password_used"] == json!(true) {
                                ", used: replace it"
                            } else {
                                ""
                            },
                            if a["password_old"] == json!(true) {
                                ", old: replace it"
                            } else {
                                ""
                            },
                        ),
                    }
                    ctx.out.list(
                        &v,
                        Some("uses"),
                        &[
                            "id",
                            "used_at",
                            "address",
                            "until",
                            "confirmed_by",
                            "reason",
                        ],
                    );
                }
                BreakGlassCmd::Confirm { id, reason } => {
                    c.post(
                        &format!("break-glass/uses/{}/confirm", seg(&id)),
                        &json!({"reason": reason}),
                    )
                    .await?;
                    eprintln!("confirmed");
                }
            }
            Ok(())
        }
        Cmd::Pki(p) => {
            let c = ctx.client()?;
            match p {
                PkiCmd::List => {
                    let v = c.get("pki", &[]).await?;
                    let r = &v["rotation"];
                    if let Some(n) = r["trust_version"].as_i64() {
                        let d = &r["devices"];
                        eprintln!(
                            "list of roots {n}: {} devices know it, {} not yet, {} don't report it",
                            d["current"], d["behind"], d["not_reported"]
                        );
                    }
                    ctx.out.list(
                        &v,
                        Some("authorities"),
                        &["id", "role", "status", "cert_sha256", "not_after"],
                    );
                }
                PkiCmd::Health => {
                    let v = c.get("pki/health", &[]).await?;
                    for i in v["issued"].as_array().into_iter().flatten() {
                        eprintln!(
                            "{} certificates: {} valid, {} end within {} days, {} ended",
                            i["kind"].as_str().unwrap_or("?"),
                            i["valid"],
                            i["ending_soon"],
                            v["cert_warn_days"],
                            i["ended"]
                        );
                    }
                    ctx.out.list(
                        &v,
                        Some("authorities"),
                        &["role", "status", "not_after", "days_left", "state", "warn"],
                    );
                    let warn = v["authorities"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|c| c["warn"] == json!(true)));
                    if warn {
                        eprintln!(
                            "warning: a certificate authority in use ends within {} days; replace it",
                            v["ca_warn_days"]
                        );
                    }
                    // What each service shows now (older servers don't say).
                    for s in v["server_certs"].as_array().into_iter().flatten() {
                        let text = |k: &str| s[k].as_str().unwrap_or("-").to_string();
                        eprintln!(
                            "server certificate {} on {} ({}): {}, ends {}, renews {}, SHA-256 {}",
                            text("service"),
                            text("host"),
                            text("address"),
                            text("state"),
                            text("not_after"),
                            text("renews_at"),
                            text("sha256")
                        );
                        if s["warn"] == json!(true) {
                            let why = match s["error"].as_str() {
                                Some(e) => e.to_string(),
                                None => format!("{} days left; replace it", s["days_left"]),
                            };
                            eprintln!("warning: {} certificate: {why}", text("service"));
                        }
                    }
                    for k in v["keys"].as_array().into_iter().flatten() {
                        if k["warn"] == json!(true) {
                            eprintln!(
                                "warning: {} key {} ends {} ({} days); replace it",
                                k["role"].as_str().unwrap_or("?"),
                                k["kid"].as_str().unwrap_or("?"),
                                k["valid_until"].as_str().unwrap_or("?"),
                                k["days_left"]
                            );
                        }
                    }
                    for k in v["environment_keys"].as_array().into_iter().flatten() {
                        if k["warn"] == json!(true) {
                            eprintln!(
                                "warning: key {} in {} has been in use for {}{} days; {}",
                                k["kid"]
                                    .as_str()
                                    .map_or_else(|| k["position"].to_string(), str::to_string),
                                k["variable"].as_str().unwrap_or("?"),
                                if k["age_known"] == json!(false) {
                                    "at least "
                                } else {
                                    ""
                                },
                                k["days"],
                                if k["action"] == json!("remove") {
                                    "a newer one is there, take it out"
                                } else {
                                    "replace it"
                                }
                            );
                        }
                    }
                }
                PkiCmd::KeyEncryption => {
                    let v = c.get("key-encryption", &[]).await?;
                    ctx.out.list(
                        &v,
                        Some("keys"),
                        &["kid", "loaded", "current", "items", "removable"],
                    );
                    if v["state"] == json!("missing") {
                        eprintln!(
                            "warning: stored secrets need a key that MDM_KEK lacks; put it back after the newest one and restart the server"
                        );
                    }
                }
                PkiCmd::AddRoot { file } => {
                    let v = c.post("pki/roots", &root_body(&read_text(&file)?)?).await?;
                    if waits_for_second_admin(&v) {
                        return Ok(());
                    }
                    ctx.out.object(&v);
                }
                PkiCmd::ActivateRoot {
                    id,
                    confirm_missing,
                } => {
                    let v = c
                        .post(
                            &format!("pki/roots/{}/activate", seg(&id)),
                            &json!({ "confirm_missing": confirm_missing }),
                        )
                        .await?;
                    if waits_for_second_admin(&v) {
                        return Ok(());
                    }
                    ctx.out.object(&v);
                    eprintln!("create and sign each intermediate again, then retire the old root");
                }
                PkiCmd::RetireRoot {
                    id,
                    compromised,
                    confirm_missing,
                    yes,
                } => {
                    confirm(
                        yes,
                        &format!("Retire root {id}: devices stop trusting it"),
                        "retire",
                    )?;
                    let v = c
                        .post(
                            &format!("pki/roots/{}/retire", seg(&id)),
                            &json!({ "compromised": compromised, "confirm_missing": confirm_missing }),
                        )
                        .await?;
                    if waits_for_second_admin(&v) {
                        return Ok(());
                    }
                    ctx.out.object(&v);
                }
                PkiCmd::CodeSigning => {
                    let v = c.get("code-signing", &[]).await?;
                    ctx.out.list(
                        &v,
                        Some("sides"),
                        &["key_family", "ca_id", "stopped_at", "stopped_by"],
                    );
                    eprintln!("signs with {}", v["signs_with"].as_str().unwrap_or("?"));
                }
                PkiCmd::SignedFiles { kind } => {
                    let v = c
                        .get(
                            "code-signing/files",
                            &params(&[(signature_field(&kind), Some(kind))]),
                        )
                        .await?;
                    ctx.out
                        .list(&v, Some("items"), &["filename", "sha256", "policies"]);
                }
                PkiCmd::SignAgain { kind } => loop {
                    let v = c
                        .post(
                            "code-signing/sign-again",
                            &json!({ signature_field(&kind): kind }),
                        )
                        .await?;
                    if v["more"] == true {
                        eprintln!("{} files signed again, more to go", v["signed"]);
                        continue;
                    }
                    ctx.out.object(&v);
                    break;
                },
                PkiCmd::StopTrusting {
                    kind,
                    confirm_files,
                    yes,
                } => {
                    confirm(
                        yes,
                        &format!("Windows devices stop trusting {kind} code signatures"),
                        "stop",
                    )?;
                    let v = c
                        .post(
                            "code-signing/stop-trusting",
                            &json!({ "key_family": kind, "confirm_files": confirm_files }),
                        )
                        .await?;
                    if waits_for_second_admin(&v) {
                        return Ok(());
                    }
                    ctx.out.object(&v);
                }
                PkiCmd::TrustAgain { kind } => {
                    let v = c
                        .post("code-signing/trust-again", &json!({ "key_family": kind }))
                        .await?;
                    if waits_for_second_admin(&v) {
                        return Ok(());
                    }
                    ctx.out.object(&v);
                }
                PkiCmd::NewIntermediate {
                    role,
                    key_type,
                    out,
                } => {
                    let mut body = json!({ "role": role });
                    if let Some(k) = key_type {
                        body["key_type"] = json!(k);
                    }
                    let v = c.post("pki/intermediates", &body).await?;
                    if waits_for_second_admin(&v) {
                        return Ok(());
                    }
                    let csr = v["csr_pem"].as_str().context("no certificate request")?;
                    match out {
                        Some(f) => std::fs::write(&f, csr)
                            .with_context(|| format!("cannot write {}", f.display()))?,
                        None => print!("{csr}"),
                    }
                    eprintln!("intermediate {}", v["id"].as_str().unwrap_or("?"));
                }
                PkiCmd::RevokeIntermediate {
                    id,
                    block,
                    confirm_files,
                    confirm_devices,
                    yes,
                } => {
                    confirm(
                        yes,
                        &format!("revoke intermediate {id}, whose key leaked"),
                        "revoke",
                    )?;
                    let v = c
                        .post(
                            &format!("pki/intermediates/{}/withdraw", seg(&id)),
                            &json!({"compromised": true, "block": block,
                                "confirm_files": confirm_files, "confirm_devices": confirm_devices}),
                        )
                        .await?;
                    if waits_for_second_admin(&v) {
                        return Ok(());
                    }
                    ctx.out.object(&v);
                }
                PkiCmd::BlockIntermediate {
                    id,
                    confirm_files,
                    yes,
                } => {
                    confirm(
                        yes,
                        &format!("Windows devices refuse everything signed or issued by {id}"),
                        "block",
                    )?;
                    let v = c
                        .post(
                            &format!("pki/intermediates/{}/block", seg(&id)),
                            &json!({ "confirm_files": confirm_files }),
                        )
                        .await?;
                    if waits_for_second_admin(&v) {
                        return Ok(());
                    }
                    ctx.out.object(&v);
                }
                PkiCmd::UnblockIntermediate { id, yes } => {
                    confirm(
                        yes,
                        &format!("Windows devices accept what {id} signed or issued again"),
                        "allow",
                    )?;
                    let v = c
                        .post(
                            &format!("pki/intermediates/{}/unblock", seg(&id)),
                            &json!({}),
                        )
                        .await?;
                    if waits_for_second_admin(&v) {
                        return Ok(());
                    }
                    ctx.out.object(&v);
                }
                PkiCmd::UploadIntermediate { id, file } => {
                    let pem = read_text(&file)?;
                    if pem.contains("PRIVATE KEY") {
                        bail!("that file holds a private key: upload only the certificate");
                    }
                    let v = c
                        .post(
                            &format!("pki/intermediates/{}/certificate", seg(&id)),
                            &json!({ "certificate_pem": pem }),
                        )
                        .await?;
                    if waits_for_second_admin(&v) {
                        return Ok(());
                    }
                    ctx.out.object(&v);
                }
            }
            Ok(())
        }
        Cmd::Bans(b) => {
            let c = ctx.client()?;
            match b {
                BansCmd::List { limit } => {
                    let v = c
                        .get(
                            "blocked-addresses",
                            &params(&[("limit", limit.map(|l| l.to_string()))]),
                        )
                        .await?;
                    ctx.out.list(
                        &v,
                        Some("items"),
                        &["address", "banned", "reason", "strikes", "banned_until"],
                    );
                }
                BansCmd::Unban { address } => {
                    c.delete(&format!("blocked-addresses/{}", seg(&address)))
                        .await?;
                    eprintln!("{address} unbanned");
                }
            }
            Ok(())
        }
        Cmd::StoreRequests(r) => {
            let c = ctx.client()?;
            let approve = matches!(r, StoreRequestsCmd::Approve { .. });
            match r {
                StoreRequestsCmd::List {
                    state,
                    device,
                    limit,
                } => {
                    let v = c
                        .get(
                            "store-requests",
                            &params(&[
                                ("state", (state != "all").then_some(state)),
                                ("device_id", device),
                                ("limit", limit.map(|l| l.to_string())),
                            ]),
                        )
                        .await?;
                    ctx.out.list(
                        &v,
                        None,
                        &[
                            "id",
                            "name",
                            "package_id",
                            "hostname",
                            "user_name",
                            "state",
                            "requested_at",
                        ],
                    );
                }
                StoreRequestsCmd::Approve { id, note } | StoreRequestsCmd::Deny { id, note } => {
                    let what = if approve { "approve" } else { "deny" };
                    let body = match note {
                        Some(n) => json!({ "note": n }),
                        None => json!({}),
                    };
                    let v = c
                        .post(&format!("store-requests/{}/{what}", seg(&id)), &body)
                        .await?;
                    ctx.out.object(&v);
                }
            }
            Ok(())
        }
        Cmd::RemovalRequests(r) => {
            let c = ctx.client()?;
            let (id, what, body) = match r {
                RemovalRequestsCmd::List {
                    state,
                    device,
                    limit,
                } => {
                    let v = c
                        .get(
                            "removal-requests",
                            &params(&[
                                ("state", (state != "all").then_some(state)),
                                ("device_id", device),
                                ("limit", limit.map(|l| l.to_string())),
                            ]),
                        )
                        .await?;
                    ctx.out.list(
                        &v,
                        Some("items"),
                        &[
                            "id",
                            "hostname",
                            "platform",
                            "user_name",
                            "reason",
                            "state",
                            "requested_at",
                        ],
                    );
                    return Ok(());
                }
                RemovalRequestsCmd::Approve {
                    id,
                    keep_settings,
                    keep_agent,
                    note,
                } => {
                    let mut body = json!({ "note": note });
                    if keep_settings {
                        body["settings"] = json!("keep");
                    }
                    if keep_agent {
                        body["keep_agent"] = json!(true);
                    }
                    (id, "approve", body)
                }
                RemovalRequestsCmd::Decline { id, note } => {
                    (id, "decline", json!({ "note": note }))
                }
                RemovalRequestsCmd::Cancel { id } => (id, "cancel", json!({})),
            };
            let v = c
                .post(&format!("removal-requests/{}/{what}", seg(&id)), &body)
                .await?;
            ctx.out.object(&v);
            Ok(())
        }
        Cmd::Audit { limit } => {
            let c = ctx.client()?;
            let v = c
                .get("audit", &params(&[("limit", limit.map(|l| l.to_string()))]))
                .await?;
            ctx.out
                .list(&v, None, &["id", "at", "actor", "action", "target"]);
            if ctx.out.format != Format::Json && v["chain_ok"] == json!(false) {
                eprintln!(
                    "warning: the audit hash chain is broken at entry {}",
                    v["first_bad_id"]
                );
            }
            Ok(())
        }
        Cmd::Keytool { .. } | Cmd::About | Cmd::Notices => unreachable!("handled above"),
        Cmd::Api(a) => api(&ctx, a).await,
    }
}

// ---- helpers ---------------------------------------------------------------------------------

/// Query pairs from optional values.
fn params(p: &[(&str, Option<String>)]) -> Vec<(String, String)> {
    p.iter()
        .filter_map(|(k, v)| v.as_ref().map(|v| (k.to_string(), v.clone())))
        .collect()
}

fn flag(on: bool) -> Option<String> {
    on.then(|| "true".to_string())
}

/// Path segment from user input (IDs, names): percent-encoded so it can't change the path.
fn seg(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.chars().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// An ID, or the ID of the one row in `list` whose `field` equals `wanted` (ignoring case).
async fn resolve(c: &Client, wanted: &str, list: &str, field: &str, what: &str) -> Result<String> {
    if is_uuid(wanted) {
        return Ok(wanted.to_string());
    }
    let v = c.get(list, &[]).await?;
    let rows = output::rows(&v, None).cloned().unwrap_or_default();
    let hits: Vec<&Value> = rows
        .iter()
        .filter(|r| {
            r[field]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(wanted))
        })
        .collect();
    match hits.as_slice() {
        [one] => one["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| anyhow!("{what} {wanted:?} has no id")),
        [] => bail!("no {what} named {wanted:?}"),
        _ => bail!("several {what}s are named {wanted:?}; use the ID"),
    }
}

async fn group_id(c: &Client, g: &str) -> Result<String> {
    resolve(c, g, "device-groups", "name", "device group").await
}

async fn policy_id(c: &Client, p: &str) -> Result<String> {
    resolve(c, p, "policies", "name", "policy").await
}

async fn profile_id(c: &Client, p: &str) -> Result<String> {
    resolve(c, p, "boot/profiles", "name", "install profile").await
}

/// A hardware token by ID or serial number.
async fn token_id(c: &Client, t: &str) -> Result<String> {
    if is_uuid(t) {
        return Ok(t.to_string());
    }
    let v = c.get("signin-tokens", &[("q".into(), t.into())]).await?;
    let rows = output::rows(&v, Some("items")).cloned().unwrap_or_default();
    rows.iter()
        .find(|r| {
            r["serial"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(t))
        })
        .and_then(|r| r["id"].as_str().map(str::to_string))
        .ok_or_else(|| anyhow!("no token with serial number {t:?}"))
}

/// A device user by ID or username (the list is searched, so this works for large directories).
async fn end_user_id(c: &Client, u: &str) -> Result<String> {
    if is_uuid(u) {
        return Ok(u.to_string());
    }
    let v = c
        .get(
            "end-users",
            &[("q".into(), u.into()), ("limit".into(), "200".into())],
        )
        .await?;
    let rows = output::rows(&v, None).cloned().unwrap_or_default();
    rows.iter()
        .find(|r| {
            r["username"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(u))
        })
        .and_then(|r| r["id"].as_str().map(str::to_string))
        .ok_or_else(|| anyhow!("no device user {u:?}"))
}

/// JSON from an argument: inline JSON, `@file` or `-` (stdin).
fn json_arg(s: &str) -> Result<Value> {
    let text = if s == "-" {
        let mut t = String::new();
        std::io::stdin().read_to_string(&mut t)?;
        t
    } else if let Some(f) = s.strip_prefix('@') {
        std::fs::read_to_string(f).with_context(|| format!("reading {f}"))?
    } else {
        s.to_string()
    };
    serde_json::from_str(&text).context("not valid JSON")
}

fn json_file(p: &Path) -> Result<Value> {
    if p.as_os_str() == "-" {
        return json_arg("-");
    }
    let t = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
    serde_json::from_str(&t).with_context(|| format!("{} is not valid JSON", p.display()))
}

fn read_secret_file(p: &Path) -> Result<String> {
    let t = if p.as_os_str() == "-" {
        read_stdin_line()?
    } else {
        std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?
    };
    let t = t.trim().to_string();
    if t.is_empty() {
        bail!("{} is empty", p.display());
    }
    Ok(t)
}

fn read_stdin_line() -> Result<String> {
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

fn prompt(label: &str) -> Result<String> {
    use std::io::Write;
    if !std::io::stdin().is_terminal() {
        bail!("{label} needed, but stdin is not a terminal");
    }
    eprint!("{label}: ");
    std::io::stderr().flush()?;
    Ok(read_stdin_line()?.trim().to_string())
}

fn prompt_secret(label: &str) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        bail!("{label} needed, but stdin is not a terminal (use the --…-stdin option)");
    }
    Ok(rpassword::prompt_password(format!("{label}: "))?)
}

/// Destructive actions need `--yes`, or typing the word at a terminal.
/// Whether a signature is named by its kind (ecdsa, rsa) or by the CA that made it.
fn signature_field(kind: &str) -> &'static str {
    // Kinds are short words, IDs are UUIDs.
    if kind.len() == 36 {
        "ca_id"
    } else {
        "key_family"
    }
}

fn confirm(yes: bool, what: &str, word: &str) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!("{what}: add --yes to confirm");
    }
    let answer = prompt(&format!("{what}. Type {word:?} to go ahead"))?;
    if answer != word {
        bail!("cancelled");
    }
    Ok(())
}

/// Says so when a change of roles or accounts waits for a second admin (`202`, the server setting
/// `roles.two_admin`), and how to go on.
pub(crate) fn note_second_owner(v: &Value) {
    if let Some(note) = second_owner_note(v) {
        eprintln!("{note}");
    }
}

fn second_owner_note(v: &Value) -> Option<String> {
    let r = &v["request"];
    let id = r["id"].as_str().filter(|_| r["status"] == "pending")?;
    Some(format!(
        "waits for a second admin: a different Owner approves it by {} in the console (Settings, \
         Roles) or with `mydmctl roles approve {id}`; nothing has changed yet",
        r["expires_at"].as_str().unwrap_or("?")
    ))
}

/// What to say about unsigned Windows agent packages under a one-liner, from the server's
/// `windows_agent` (absent on older servers).
fn unsigned_windows_note(w: &Value) -> Option<String> {
    let keys: Vec<&str> = w["unsigned"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if keys.is_empty() {
        return None;
    }
    let keys = keys.join(", ");
    Some(if w["unsigned_allowed"] == true {
        format!("Windows: {keys} not signed; the command warns and installs, since this server allows it.")
    } else {
        format!(
            "Windows: the command stops for {keys}, which is not signed. Publish a signed agent package or, as Owner, set enrollment.allow_unsigned_windows_agent to true, then make a new command."
        )
    })
}

/// A created secret is shown once: print it where table output would hide it.
fn show_secret(ctx: &Ctx, v: &Value, label: &str) {
    if ctx.out.format == Format::Json {
        return ctx.out.json(v);
    }
    let rest = v
        .get("enrollment_token")
        .or_else(|| v.get("token_info"))
        .or_else(|| v.get("api_token"))
        .unwrap_or(v);
    ctx.out.object(rest);
    if let Some(t) = v["token"].as_str() {
        println!();
        println!("{label} (shown once, keep it secret):");
        println!("{t}");
    }
}

// ---- login -----------------------------------------------------------------------------------

async fn login(ctx: &Ctx, a: LoginArgs) -> Result<()> {
    let server = ctx
        .server
        .clone()
        .or_else(|| ctx.profile.as_ref().map(|p| p.server.clone()))
        .ok_or_else(|| anyhow!("give the server: mydmctl login --server <address>"))?;
    let ca_cert = ctx
        .ca_cert
        .as_ref()
        .map(|p| {
            std::fs::canonicalize(p)
                .unwrap_or_else(|_| p.clone())
                .display()
                .to_string()
        })
        .or_else(|| ctx.profile.as_ref().and_then(|p| p.ca_cert.clone()));
    let ca_path = ca_cert.as_ref().map(PathBuf::from);
    let anon = Client::new(&server, None, ca_path.as_deref())?;
    let (token, username, expires) = if a.sso {
        let (t, expires) = browser_login::sign_in(&anon, !a.no_browser).await?;
        (t, None, expires)
    } else if a.token_stdin || (ctx.token.is_some() && a.username.is_none()) {
        let t = match &ctx.token {
            Some(t) if !a.token_stdin => t.clone(),
            _ => {
                let t = if std::io::stdin().is_terminal() {
                    prompt_secret("API token")?
                } else {
                    read_stdin_line()?
                };
                t.trim().to_string()
            }
        };
        if t.is_empty() {
            bail!("no token given");
        }
        (t, None, None)
    } else {
        let username = match a.username {
            Some(u) => u,
            None => prompt("Username")?,
        };
        let password = if a.password_stdin {
            read_stdin_line()?
        } else {
            prompt_secret("Password")?
        };
        let ch = anon
            .post(
                "/api/v1/auth/login",
                &json!({"username": username, "password": password}),
            )
            .await?;
        let challenge = ch["challenge"]
            .as_str()
            .ok_or_else(|| anyhow!("the server sent no sign-in challenge"))?
            .to_string();
        let factors: Vec<String> = ch["factors"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|f| f.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let (kind, code) = if ch["break_glass"] == json!(true) {
            // The emergency account has no second step; the server's warning is printed below.
            ("break_glass".to_string(), String::new())
        } else if ch.get("enroll").is_some() {
            if ch["skip_allowed"] == json!(true) {
                // Someone who chose not to be asked again isn't reminded here either.
                if ch["skip_remembered"] != json!(true) {
                    eprintln!(
                        "warning: this account has no second step yet; set one up in the console (Your account)"
                    );
                }
                ("skip".to_string(), String::new())
            } else {
                bail!("this account must set up a second step first: sign in to the console once");
            }
        } else {
            let kind = match a.factor {
                Some(f) => f,
                None => ["totp", "hotp", "recovery"]
                    .into_iter()
                    .find(|k| factors.iter().any(|f| f == k))
                    .map(str::to_string)
                    .ok_or_else(|| {
                        anyhow!(
                            "this account signs in only with a security key, which mydmctl can't use \
                             itself: run `mydmctl login --sso` and approve in the console"
                        )
                    })?,
            };
            let code = match a.code {
                Some(c) => c,
                None => {
                    let label = match kind.as_str() {
                        "recovery" => "Recovery code",
                        _ => "Code from your authenticator",
                    };
                    if std::io::stdin().is_terminal() {
                        prompt(label)?
                    } else {
                        read_stdin_line()?
                    }
                }
            };
            (kind, code.trim().to_string())
        };
        let s = anon
            .post(
                "/api/v1/auth/login/verify",
                &json!({"challenge": challenge, "kind": kind, "code": code}),
            )
            .await?;
        if let Some(w) = s["warning"].as_str() {
            eprintln!("warning: {w}");
        }
        if let Some(codes) = s["recovery_codes"].as_array() {
            eprintln!("Recovery codes (shown once, keep them safe):");
            for c in codes {
                eprintln!("  {}", c.as_str().unwrap_or_default());
            }
        }
        let t = s["token"]
            .as_str()
            .ok_or_else(|| anyhow!("the server sent no session"))?
            .to_string();
        let expires = s["expires_at"].as_str().map(str::to_string);
        (t, Some(username), expires)
    };
    // Check the token works before saving it.
    let c = Client::new(&server, Some(token.clone()), ca_path.as_deref())?;
    let me = c.get("me", &[]).await?;
    let mut cfg = Config::load()?;
    cfg.profiles.insert(
        ctx.profile_name.clone(),
        Profile {
            server: c.server().as_str().trim_end_matches('/').to_string(),
            token: Some(token),
            username: username.or_else(|| me["actor"].as_str().map(str::to_string)),
            expires_at: expires,
            ca_cert,
        },
    );
    if cfg.current.is_none()
        || ctx.profile_name == config::DEFAULT_PROFILE && cfg.profiles.len() == 1
    {
        cfg.current = Some(ctx.profile_name.clone());
    }
    cfg.save()?;
    eprintln!(
        "Signed in to {} as {} (role {}); saved as profile {:?} in {}",
        c.server().as_str().trim_end_matches('/'),
        me["actor"].as_str().unwrap_or("?"),
        me["role"].as_str().unwrap_or("?"),
        ctx.profile_name,
        config::path().display()
    );
    if a.sso && ctx.token.is_some() {
        eprintln!("warning: MYDMCTL_TOKEN is set and is used instead of this sign-in while it is");
    }
    Ok(())
}

async fn logout(ctx: &Ctx) -> Result<()> {
    let Some(p) = &ctx.profile else {
        bail!("no saved profile {:?}", ctx.profile_name);
    };
    if let Some(t) = &p.token {
        if t.starts_with("mdmses_") {
            let c = Client::new(
                &p.server,
                Some(t.clone()),
                p.ca_cert.as_deref().map(Path::new),
            )?;
            if let Err(e) = c.call(Method::POST, "/api/v1/auth/logout", &[], None).await {
                eprintln!("warning: the server did not end the session: {e:#}");
            }
        }
    }
    let mut cfg = Config::load()?;
    if let Some(p) = cfg.profiles.get_mut(&ctx.profile_name) {
        p.token = None;
        p.expires_at = None;
    }
    cfg.save()?;
    eprintln!("Signed out of profile {:?}", ctx.profile_name);
    Ok(())
}

fn profiles(ctx: &Ctx, c: ProfilesCmd) -> Result<()> {
    let mut cfg = Config::load()?;
    match c {
        ProfilesCmd::List => {
            let rows: Vec<Value> = cfg
                .profiles
                .iter()
                .map(|(name, p)| {
                    json!({
                        "current": if cfg.current.as_deref() == Some(name) { "*" } else { "" },
                        "name": name,
                        "server": p.server,
                        "user": p.username,
                        "signed_in": p.token.is_some(),
                        "expires_at": p.expires_at,
                    })
                })
                .collect();
            ctx.out.list(
                &Value::Array(rows),
                None,
                &[
                    "current",
                    "name",
                    "server",
                    "user",
                    "signed_in",
                    "expires_at",
                ],
            );
        }
        ProfilesCmd::Use { name } => {
            if !cfg.profiles.contains_key(&name) {
                bail!("no profile {name:?}");
            }
            cfg.current = Some(name);
            cfg.save()?;
        }
        ProfilesCmd::Remove { name } => {
            if cfg.profiles.remove(&name).is_none() {
                bail!("no profile {name:?}");
            }
            if cfg.current.as_deref() == Some(name.as_str()) {
                cfg.current = None;
            }
            cfg.save()?;
        }
    }
    Ok(())
}

// ---- devices ---------------------------------------------------------------------------------

const DEVICE_COLS: &[&str] = &[
    "id",
    "hostname",
    "platform",
    "status",
    "compliance",
    "os_version",
    "agent_version",
    "last_seen",
    "primary_user_name",
];

/// A paged list: one page, or every page with `--all` (merged into one `items` array).
async fn paged(c: &Client, path: &str, mut q: Vec<(String, String)>, p: &Paging) -> Result<Value> {
    if let Some(l) = p.limit {
        q.push(("limit".into(), l.to_string()));
    }
    if let Some(cur) = &p.cursor {
        q.push(("cursor".into(), cur.clone()));
    }
    let mut v = c.get(path, &q).await?;
    if !p.all {
        return Ok(v);
    }
    let mut items = v["items"].as_array().cloned().unwrap_or_default();
    while let Some(next) = v["next_cursor"].as_str().map(str::to_string) {
        let mut q2: Vec<(String, String)> =
            q.iter().filter(|(k, _)| k != "cursor").cloned().collect();
        q2.push(("cursor".into(), next));
        v = c.get(path, &q2).await?;
        items.extend(v["items"].as_array().cloned().unwrap_or_default());
    }
    Ok(json!({"items": items, "next_cursor": null}))
}

async fn command(
    c: &Client,
    ctx: &Ctx,
    id: &str,
    kind: &str,
    params: Option<Value>,
    ttl: Option<i64>,
) -> Result<()> {
    let mut body = json!({"type": kind});
    if let Some(p) = params {
        body["params"] = p;
    }
    if let Some(t) = ttl {
        body["ttl_secs"] = json!(t);
    }
    let v = c
        .post(&format!("devices/{}/commands", seg(id)), &body)
        .await?;
    ctx.out.object(&v);
    Ok(())
}

async fn devices(ctx: &Ctx, cmd: DevicesCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        DevicesCmd::Waiting(cmd) => waiting_devices(ctx, &c, cmd).await?,
        DevicesCmd::Naming(cmd) => naming_rules(ctx, &c, cmd).await?,
        DevicesCmd::List {
            search,
            platform,
            status,
            group,
            user,
            unassigned,
            downloads_held,
            hide_retired,
            compliance,
            seen,
            profile_results,
            reconnect,
            services,
            security,
            stale_days,
            app_key,
            app_version,
            agent_version,
            paging,
        } => {
            let group = match group {
                Some(g) => Some(group_id(&c, &g).await?),
                None => None,
            };
            let user = match user {
                Some(u) => Some(end_user_id(&c, &u).await?),
                None => None,
            };
            let q = params(&[
                ("q", search),
                ("platform", platform),
                ("status", status),
                ("device_group_id", group),
                ("primary_user_id", user),
                ("unassigned", flag(unassigned)),
                ("downloads_held", flag(downloads_held)),
                ("hide_retired", flag(hide_retired)),
                ("compliance", compliance),
                ("seen", seen),
                ("profile_results", profile_results),
                ("reconnect", reconnect),
                ("services", services),
                ("security", security),
                ("stale_days", stale_days.map(|n| n.to_string())),
                ("app_key", app_key),
                ("app_version", app_version),
                ("agent_version", agent_version),
            ]);
            let v = paged(&c, "devices", q, &paging).await?;
            ctx.out.list(&v, None, DEVICE_COLS);
        }
        DevicesCmd::FailedCommands {
            kind,
            limit,
            offset,
        } => {
            let q = params(&[
                ("type", kind),
                ("limit", limit.map(|n| n.to_string())),
                ("offset", offset.map(|n| n.to_string())),
            ]);
            let v = c.get("commands/failed", &q).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "result_at",
                    "hostname",
                    "type",
                    "status",
                    "result_detail",
                    "created_by",
                ],
            );
            eprintln!(
                "{} failed within {} days (setting devices.failed_commands_days)",
                v["total"], v["days"]
            );
        }
        DevicesCmd::Get { id } => {
            let v = c.get(&format!("devices/{}", seg(&id)), &[]).await?;
            ctx.out.object(&v);
        }
        DevicesCmd::Inventory { id, section, as_of } => {
            let v = c
                .get(
                    &format!("devices/{}/inventory", seg(&id)),
                    &params(&[("as_of", as_of)]),
                )
                .await?;
            match section {
                Some(s) => {
                    let part = v
                        .get("sections")
                        .and_then(|x| x.get(&s))
                        .or_else(|| v.get(&s))
                        .cloned()
                        .ok_or_else(|| anyhow!("the device has not reported a {s:?} section"))?;
                    match output::rows(&part, None) {
                        Some(_) => ctx.out.list(&part, None, &[]),
                        None => ctx.out.object(&part),
                    }
                }
                None => ctx.out.object(&v),
            }
        }
        DevicesCmd::Changes { id, section, limit } => {
            let q = params(&[
                ("section", section),
                ("limit", limit.map(|l| l.to_string())),
            ]);
            let v = c
                .get(&format!("devices/{}/inventory/changes", seg(&id)), &q)
                .await?;
            ctx.out.list(&v, None, &[]);
        }
        DevicesCmd::Hardware { id, removed } => {
            let q = params(&[("removed", removed.then(|| "true".to_string()))]);
            let v = c.get(&format!("devices/{}/hardware", seg(&id)), &q).await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "kind",
                    "slot",
                    "model",
                    "serial",
                    "capacity",
                    "first_seen",
                    "removed_at",
                ],
            );
        }
        DevicesCmd::Timeline {
            id,
            kinds,
            before,
            limit,
        } => {
            let q = params(&[
                ("kinds", kinds),
                ("before", before),
                ("limit", limit.map(|l| l.to_string())),
            ]);
            let v = c.get(&format!("devices/{}/timeline", seg(&id)), &q).await?;
            ctx.out
                .list(&v, None, &["at", "kind", "title_key", "actor"]);
        }
        DevicesCmd::Apps { id } => {
            let v = c.get(&format!("devices/{}/apps", seg(&id)), &[]).await?;
            ctx.out
                .list(&v, None, &["name", "version", "publisher", "source"]);
        }
        DevicesCmd::AppOrigins { id } => {
            let v = c
                .get(&format!("devices/{}/app-provenance", seg(&id)), &[])
                .await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "trace.name",
                    "trace.version",
                    "trace.channel",
                    "feed.feed_name",
                    "policy.name",
                    "policy.version",
                    "trace.installer.sha256",
                    "trace.programs.0.path",
                ],
            );
        }
        DevicesCmd::Reports { id } => {
            let v = c.get(&format!("devices/{}/reports", seg(&id)), &[]).await?;
            ctx.out.list(&v, None, &[]);
        }
        DevicesCmd::Commands { id, limit } => {
            let v = c
                .get(
                    &format!("devices/{}/commands", seg(&id)),
                    &params(&[("limit", limit.map(|l| l.to_string()))]),
                )
                .await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "type",
                    "status",
                    "created_at",
                    "acked_at",
                    "created_by",
                ],
            );
        }
        DevicesCmd::Command {
            id,
            command_type,
            params,
            ttl,
        } => {
            if command_type == "wipe" || command_type == "unenroll" {
                bail!("use `mydmctl devices {command_type}`, which asks for confirmation");
            }
            let p = params.as_deref().map(json_arg).transpose()?;
            command(&c, ctx, &id, &command_type, p, ttl).await?;
        }
        DevicesCmd::Sync { id } => command(&c, ctx, &id, "sync", None, None).await?,
        DevicesCmd::Lock { id } => command(&c, ctx, &id, "lock", None, None).await?,
        DevicesCmd::Reboot { id, when_allowed } => {
            let p = when_allowed.then(|| json!({"when": "allowed"}));
            command(&c, ctx, &id, "reboot", p, None).await?
        }
        DevicesCmd::Message { id, text } => {
            command(&c, ctx, &id, "message", Some(json!({"text": text})), None).await?
        }
        DevicesCmd::Wipe {
            id,
            boot_profile,
            yes,
        } => {
            confirm(yes, &format!("Erase device {id}"), "wipe")?;
            let mut body = json!({"type": "wipe"});
            if let Some(p) = boot_profile {
                body["boot_profile_id"] = json!(p);
            }
            let v = c
                .post(&format!("devices/{}/commands", seg(&id)), &body)
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::EraseInfo { id } => {
            let v = c.get(&format!("devices/{}/erase", seg(&id)), &[]).await?;
            ctx.out.object(&v);
        }
        DevicesCmd::Unenroll {
            id,
            keep_settings,
            yes,
        } => {
            confirm(
                yes,
                &format!("Remove management from device {id}"),
                "unenroll",
            )?;
            let p = keep_settings.then(|| json!({"settings": "keep"}));
            command(&c, ctx, &id, "unenroll", p, None).await?
        }
        DevicesCmd::Replace {
            id,
            serial,
            platform,
            confirm_platform_change,
            retire_old,
            boot_profile,
            overlap_days,
            expires_in_hours,
            yes,
        } => {
            if retire_old.as_deref() != Some("retire") {
                confirm(
                    yes,
                    &format!("Replace device {id}; the old device will be erased"),
                    "replace",
                )?;
            }
            let mut body = json!({
                "method": if serial.is_some() { "serial" } else { "token" },
                "confirm_platform_change": confirm_platform_change,
            });
            for (k, v) in [
                ("serial", serial.map(Value::from)),
                ("platform", platform.map(Value::from)),
                ("retire_old", retire_old.map(Value::from)),
                ("boot_profile_id", boot_profile.map(Value::from)),
                ("overlap_days", overlap_days.map(Value::from)),
                ("expires_in_hours", expires_in_hours.map(Value::from)),
            ] {
                if let Some(v) = v {
                    body[k] = v;
                }
            }
            let v = c
                .post(&format!("devices/{}/replace", seg(&id)), &body)
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::ReplacePreview { id } => {
            let v = c
                .get(&format!("devices/{}/replace/preview", seg(&id)), &[])
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::Replacements { status } => {
            let v = c
                .get("replacements", &params(&[("status", status)]))
                .await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "old_hostname",
                    "method",
                    "retire_old",
                    "status",
                    "new_device_id",
                    "expires_at",
                ],
            );
        }
        DevicesCmd::ReplaceApprove {
            replacement_id,
            yes,
        } => {
            confirm(
                yes,
                &format!("Approve replacement {replacement_id}; the old device may be erased"),
                "approve",
            )?;
            let v = c
                .post(
                    &format!("replacements/{}/approve", seg(&replacement_id)),
                    &json!({}),
                )
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::ReplaceDeny { replacement_id } => {
            let v = c
                .post(
                    &format!("replacements/{}/deny", seg(&replacement_id)),
                    &json!({}),
                )
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::ReplaceStart { replacement_id } => {
            let v = c
                .post(
                    &format!("replacements/{}/start", seg(&replacement_id)),
                    &json!({}),
                )
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::ReplaceCancel { replacement_id } => {
            let v = c
                .delete(&format!("replacements/{}", seg(&replacement_id)))
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::Netcheck { id } => {
            let v = c
                .get(&format!("devices/{}/network-reports", seg(&id)), &[])
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "started_at",
                    "trigger",
                    "recovered_by",
                    "relaxed",
                    "received_at",
                ],
            );
        }
        DevicesCmd::Locations {
            id,
            from,
            to,
            limit,
        } => {
            let q = params(&[
                ("from", from),
                ("to", to),
                ("limit", limit.map(|l| l.to_string())),
            ]);
            let v = c
                .get(&format!("devices/{}/locations", seg(&id)), &q)
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "at",
                    "trigger",
                    "lat",
                    "lon",
                    "accuracy_m",
                    "site_name",
                    "source",
                ],
            );
        }
        DevicesCmd::Locate { id } => {
            let v = c
                .post(&format!("devices/{}/locate", seg(&id)), &json!({}))
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::Setup { id, recipes } => {
            let v = c
                .post(
                    &format!("devices/{}/setup", seg(&id)),
                    &json!({ "recipes": recipes }),
                )
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::HelmApps { id } => {
            let v = c
                .get(&format!("devices/{}/helm-apps", seg(&id)), &[])
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "cluster",
                    "namespace",
                    "name",
                    "chart",
                    "version",
                    "sources.0.newest_version",
                    "managed_by",
                ],
            );
        }
        DevicesCmd::ContainerImages { id } => {
            let v = c
                .get(&format!("devices/{}/container-images", seg(&id)), &[])
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &["engine", "name", "image", "status", "sources.0.feed_name"],
            );
        }
        DevicesCmd::ManageHelmApp {
            id,
            name,
            cluster,
            namespace,
            policy,
            source,
            wait_for_pods,
            timeout_minutes,
            use_device_helm,
        } => {
            let policy = policy_id(&c, &policy).await?;
            let v = c
                .post(
                    &format!("devices/{}/helm-apps/manage", seg(&id)),
                    &json!({"cluster": cluster, "namespace": namespace, "name": name,
                            "policy_id": policy, "source_id": source,
                            "wait_for_pods": wait_for_pods, "timeout_minutes": timeout_minutes,
                            "use_device_helm": use_device_helm}),
                )
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::ManageContainer {
            id,
            name,
            engine,
            policy,
            source,
            health_seconds,
            edit_compose,
            remove_old_image,
        } => {
            let policy = policy_id(&c, &policy).await?;
            let v = c
                .post(
                    &format!("devices/{}/container-images/manage", seg(&id)),
                    &json!({"engine": engine, "name": name, "policy_id": policy,
                            "source_id": source, "health_seconds": health_seconds,
                            "edit_compose": edit_compose, "remove_old_image": remove_old_image}),
                )
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::Reconnect {
            id,
            allow,
            withdraw,
        } => {
            let path = format!("devices/{}/reconnect", seg(&id));
            if allow {
                c.post(&path, &json!({})).await?;
            } else if withdraw {
                c.delete(&path).await?;
            }
            ctx.out.object(&c.get(&path, &[]).await?);
        }
        DevicesCmd::LostMode(LostModeCmd::Start {
            id,
            message,
            phone,
            footnote,
            play_sound,
            wipe_after_hours,
            yes,
        }) => {
            if wipe_after_hours.is_some_and(|h| h > 0) {
                confirm(
                    yes,
                    &format!("Lost mode for device {id}; it is erased if still lost after the time given"),
                    "lost",
                )?;
            }
            let mut body = json!({"message": message, "play_sound": play_sound});
            if let Some(p) = phone {
                body["phone"] = json!(p);
            }
            if let Some(f) = footnote {
                body["footnote"] = json!(f);
            }
            if let Some(h) = wipe_after_hours {
                body["wipe_after_hours"] = json!(h);
            }
            let v = c
                .post(&format!("devices/{}/lost-mode", seg(&id)), &body)
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::LostMode(LostModeCmd::Stop { id }) => {
            let v = c.delete(&format!("devices/{}/lost-mode", seg(&id))).await?;
            ctx.out.object(&v);
        }
        DevicesCmd::Rename {
            id,
            name,
            reset: _,
            hostname,
            restart,
        } => {
            let v = c
                .post(
                    &format!("devices/{}/rename", seg(&id)),
                    &json!({"name": name, "change_hostname": hostname, "restart": restart}),
                )
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::Set {
            id,
            asset_tag,
            user,
            no_user,
        } => {
            let mut body = Map::new();
            if let Some(t) = asset_tag {
                body.insert("asset_tag".into(), json!(t));
            }
            if no_user {
                body.insert("primary_user_id".into(), Value::Null);
            } else if let Some(u) = user {
                body.insert("primary_user_id".into(), json!(end_user_id(&c, &u).await?));
            }
            if body.is_empty() {
                bail!("nothing to change: give --asset-tag, --user or --no-user");
            }
            let v = c
                .call(
                    Method::PATCH,
                    &format!("devices/{}", seg(&id)),
                    &[],
                    Some(&Value::Object(body)),
                )
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::UnlockCode {
            id,
            action,
            challenge,
        } => {
            let v = c
                .post(
                    &format!("devices/{}/unlock-codes", seg(&id)),
                    &json!({"action": action, "challenge": challenge}),
                )
                .await?;
            ctx.out.object(&v);
        }
        DevicesCmd::Credentials { id } => {
            let v = c
                .get(&format!("devices/{}/credentials", seg(&id)), &[])
                .await?;
            ctx.out.list(&v, None, &[]);
        }
        DevicesCmd::PasswordResets { id } => {
            let v = c
                .get(&format!("devices/{}/password-resets", seg(&id)), &[])
                .await?;
            ctx.out.list(
                &v,
                Some("resets"),
                &[
                    "requested_at",
                    "account",
                    "status",
                    "requested_by",
                    "reason",
                ],
            );
        }
        DevicesCmd::Reinstall {
            id,
            profile,
            hours,
            network_start,
            restart_now,
            cancel,
            status,
        } => {
            let path = format!("devices/{}/reinstall", seg(&id));
            let v = if status {
                c.get(&path, &[]).await?
            } else if cancel {
                c.delete(&path).await?
            } else {
                let mut body = json!({});
                if let Some(p) = profile {
                    body["profile_id"] = json!(profile_id(&c, &p).await?);
                }
                if let Some(h) = hours {
                    body["hours"] = json!(h);
                }
                if network_start {
                    body["network_start"] = json!(true);
                    body["restart"] = json!(if restart_now { "now" } else { "never" });
                }
                c.post(&path, &body).await?
            };
            ctx.out.object(&v);
        }
    }
    Ok(())
}

// ---- groups and policies ---------------------------------------------------------------------

async fn groups(ctx: &Ctx, cmd: GroupsCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        GroupsCmd::List => {
            let v = c.get("device-groups", &[]).await?;
            ctx.out.list(&v, None, &["id", "name", "created_at"]);
        }
        GroupsCmd::Create { name } => {
            let v = c.post("device-groups", &json!({"name": name})).await?;
            ctx.out.object(&v);
        }
        GroupsCmd::Delete { group, yes } => {
            let id = group_id(&c, &group).await?;
            confirm(yes, &format!("Delete device group {group}"), "delete")?;
            let v = c.delete(&format!("device-groups/{}", seg(&id))).await?;
            ctx.out.object(&v);
        }
        GroupsCmd::Policies { group } => {
            let id = group_id(&c, &group).await?;
            let v = c
                .get(&format!("device-groups/{}/policies", seg(&id)), &[])
                .await?;
            ctx.out.list(
                &v,
                Some("assignments"),
                &["policy_id", "policy_name", "version", "priority"],
            );
        }
        GroupsCmd::Assign { group, policies } => {
            let id = group_id(&c, &group).await?;
            let mut assignments = Vec::new();
            for spec in policies {
                assignments.push(assignment(&c, &spec).await?);
            }
            let v = c
                .call(
                    Method::PUT,
                    &format!("device-groups/{}/policies", seg(&id)),
                    &[],
                    Some(&json!({ "assignments": assignments })),
                )
                .await?;
            ctx.out.list(
                &v,
                Some("assignments"),
                &["policy_id", "policy_name", "version", "priority"],
            );
        }
        GroupsCmd::Unassign { group } => {
            let id = group_id(&c, &group).await?;
            let v = c
                .call(
                    Method::PUT,
                    &format!("device-groups/{}/policies", seg(&id)),
                    &[],
                    Some(&json!({ "assignments": [] })),
                )
                .await?;
            ctx.out.object(&v);
        }
        GroupsCmd::Settings { group } => {
            let id = group_id(&c, &group).await?;
            let v = c.get(&format!("settings/groups/{}", seg(&id)), &[]).await?;
            ctx.out.object(&v);
        }
        GroupsCmd::Pacing {
            group,
            downloads_at_once,
            default,
        } => {
            let path = format!("device-groups/{}/pacing", seg(&group_id(&c, &group).await?));
            let v = if default || downloads_at_once.is_some() {
                let body = json!({ "downloads_at_once": downloads_at_once });
                c.call(Method::PUT, &path, &[], Some(&body)).await?
            } else {
                c.get(&path, &[]).await?
            };
            ctx.out.object(&v);
        }
    }
    Ok(())
}

/// A site by name or ID.
async fn site_id(c: &Client, site: &str) -> Result<String> {
    let v = c.get("sites", &[]).await?;
    v["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["id"] == site || s["name"] == site)
        .and_then(|s| s["id"].as_str().map(str::to_string))
        .ok_or_else(|| anyhow::anyhow!("no site {site}"))
}

/// An edge by name or ID (revoked edges only by ID).
async fn edge_id(c: &Client, edge: &str) -> Result<String> {
    let v = c.get("sites", &[]).await?;
    v["items"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|s| s["edges"].as_array().cloned().unwrap_or_default())
        .find(|e| e["id"] == edge || (e["name"] == edge && e["status"] != "revoked"))
        .and_then(|e| e["id"].as_str().map(str::to_string))
        .ok_or_else(|| anyhow::anyhow!("no edge {edge}"))
}

async fn group_ids(c: &Client, groups: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for g in groups {
        out.push(group_id(c, g).await?);
    }
    Ok(out)
}

async fn location_sites(ctx: &Ctx, cmd: LocationSitesCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        LocationSitesCmd::List => {
            let v = c.get("location-sites", &[]).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "id", "name", "building", "floor", "lat", "lon", "ssids", "subnets",
                ],
            );
        }
        LocationSitesCmd::Create { data } => {
            let v = c.post("location-sites", &json_arg(&data)?).await?;
            ctx.out.object(&v);
        }
        LocationSitesCmd::Update { id, data } => {
            let v = c
                .call(
                    reqwest::Method::PATCH,
                    &format!("location-sites/{}", seg(&id)),
                    &[],
                    Some(&json_arg(&data)?),
                )
                .await?;
            ctx.out.object(&v);
        }
        LocationSitesCmd::Delete { id, yes } => {
            confirm(yes, &format!("Delete location site {id}"), "delete")?;
            c.delete(&format!("location-sites/{}", seg(&id))).await?;
        }
    }
    Ok(())
}

async fn ransomware(ctx: &Ctx, cmd: RansomwareCmd) -> Result<()> {
    let c = ctx.client()?;
    let incident = |device: &str, id: &str, what: &str| {
        format!(
            "devices/{}/ransomware/incidents/{}/{what}",
            seg(device),
            seg(id)
        )
    };
    let actions = |device: &str| format!("devices/{}/ransomware/actions", seg(device));
    match cmd {
        RansomwareCmd::List { all, device, limit } => {
            let q = params(&[
                ("status", (!all).then(|| "open".to_string())),
                ("device_id", device),
                ("limit", limit.map(|l| l.to_string())),
            ]);
            let v = c.get("ransomware/incidents", &q).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "id",
                    "device_id",
                    "hostname",
                    "at",
                    "status",
                    "resolution",
                    "incident.action",
                    "incident.files",
                    "incident.program.path",
                ],
            );
        }
        RansomwareCmd::Resolve {
            device,
            incident: id,
            resolution,
            note,
        } => {
            c.post(
                &incident(&device, &id, "resolve"),
                &json!({"resolution": resolution, "note": note}),
            )
            .await?;
        }
        RansomwareCmd::Reopen {
            device,
            incident: id,
        } => {
            c.post(&incident(&device, &id, "reopen"), &json!({}))
                .await?;
        }
        RansomwareCmd::Release {
            device,
            sha256,
            yes,
        } => {
            confirm(
                yes,
                &format!("Let the program {sha256} run again on device {device}"),
                "release",
            )?;
            let v = c
                .post(
                    &actions(&device),
                    &json!({"action": "release", "sha256": sha256}),
                )
                .await?;
            ctx.out.object(&v);
        }
        RansomwareCmd::Isolate {
            device,
            minutes,
            yes,
        } => {
            confirm(
                yes,
                &format!("Cut device {device} off from the network for {minutes} minutes"),
                "isolate",
            )?;
            let v = c
                .post(
                    &actions(&device),
                    &json!({"action": "isolate", "minutes": minutes}),
                )
                .await?;
            ctx.out.object(&v);
        }
        RansomwareCmd::Reconnect { device } => {
            let v = c
                .post(&actions(&device), &json!({"action": "reconnect"}))
                .await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}

async fn sites(ctx: &Ctx, cmd: SitesCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        SitesCmd::List => {
            let v = c.get("sites", &[]).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &["id", "name", "group_ids", "created_at"],
            );
        }
        SitesCmd::Create { name, groups } => {
            let ids = group_ids(&c, &groups).await?;
            let v = c
                .post("sites", &json!({"name": name, "group_ids": ids}))
                .await?;
            ctx.out.object(&v);
        }
        SitesCmd::Groups { site, groups } => {
            let id = site_id(&c, &site).await?;
            let ids = group_ids(&c, &groups).await?;
            let v = c
                .call(
                    Method::PATCH,
                    &format!("sites/{}", seg(&id)),
                    &[],
                    Some(&json!({"group_ids": ids})),
                )
                .await?;
            ctx.out.object(&v);
        }
        SitesCmd::Rename { site, name } => {
            let id = site_id(&c, &site).await?;
            let v = c
                .call(
                    Method::PATCH,
                    &format!("sites/{}", seg(&id)),
                    &[],
                    Some(&json!({"name": name})),
                )
                .await?;
            ctx.out.object(&v);
        }
        SitesCmd::Delete { site, yes } => {
            let id = site_id(&c, &site).await?;
            confirm(
                yes,
                &format!("Delete site {site} and revoke its edges"),
                "delete",
            )?;
            let v = c.delete(&format!("sites/{}", seg(&id))).await?;
            ctx.out.object(&v);
        }
        SitesCmd::Edges => {
            let v = c.get("sites", &[]).await?;
            let edges: Vec<Value> = v["items"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|s| s["edges"].as_array().cloned().unwrap_or_default())
                .collect();
            ctx.out.list(
                &json!({ "items": edges }),
                Some("items"),
                &["id", "name", "status", "url", "last_seen_at"],
            );
        }
        SitesCmd::AddEdge { site, name, url } => {
            let id = site_id(&c, &site).await?;
            let v = c
                .post(
                    &format!("sites/{}/edges", seg(&id)),
                    &json!({"name": name, "url": url}),
                )
                .await?;
            ctx.out.object(&v);
        }
        SitesCmd::JoinToken { edge } => {
            let id = edge_id(&c, &edge).await?;
            let v = c
                .post(&format!("edges/{}/join-token", seg(&id)), &json!({}))
                .await?;
            ctx.out.object(&v);
        }
        SitesCmd::RevokeEdge { edge, yes } => {
            let id = edge_id(&c, &edge).await?;
            confirm(yes, &format!("Revoke edge {edge}"), "revoke")?;
            let v = c.delete(&format!("edges/{}", seg(&id))).await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}

/// `NAME_OR_ID[@VERSION][:PRIORITY]` into an assignment; no version = the latest published.
async fn assignment(c: &Client, spec: &str) -> Result<Value> {
    let (rest, priority) = match spec.rsplit_once(':') {
        Some((r, p)) => (
            r,
            p.parse::<i32>()
                .with_context(|| format!("{spec:?}: priority must be a number"))?,
        ),
        None => (spec, 0),
    };
    let (name, version) = match rest.rsplit_once('@') {
        Some((n, v)) => (
            n,
            Some(
                v.parse::<i64>()
                    .with_context(|| format!("{spec:?}: version must be a number"))?,
            ),
        ),
        None => (rest, None),
    };
    let id = policy_id(c, name).await?;
    let version = match version {
        Some(v) => v,
        None => c.get(&format!("policies/{}", seg(&id)), &[]).await?["latest_version"]
            .as_i64()
            .ok_or_else(|| anyhow!("policy {name:?} has no published version yet"))?,
    };
    Ok(json!({"policy_id": id, "version": version, "priority": priority}))
}

async fn policies(ctx: &Ctx, cmd: PoliciesCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        PoliciesCmd::List => {
            let v = c.get("policies", &[]).await?;
            ctx.out.list(
                &v,
                None,
                &["id", "name", "latest_version", "created_by", "description"],
            );
        }
        PoliciesCmd::Get { policy } => {
            let id = policy_id(&c, &policy).await?;
            let v = c.get(&format!("policies/{}", seg(&id)), &[]).await?;
            ctx.out.object(&v);
        }
        PoliciesCmd::Version { policy, version } => {
            let id = policy_id(&c, &policy).await?;
            let version = match version {
                Some(v) => v,
                None => c.get(&format!("policies/{}", seg(&id)), &[]).await?["latest_version"]
                    .as_i64()
                    .ok_or_else(|| anyhow!("no published version yet"))?,
            };
            let v = c
                .get(&format!("policies/{}/versions/{version}", seg(&id)), &[])
                .await?;
            if ctx.out.format == Format::Json {
                ctx.out.json(&v);
            } else {
                let settings = v
                    .get("settings")
                    .or_else(|| v.pointer("/payload/settings"))
                    .cloned()
                    .unwrap_or(Value::Array(vec![]));
                ctx.out
                    .list(&settings, None, &["type", "id", "platforms", "scope"]);
            }
        }
        PoliciesCmd::Create { name, description } => {
            let v = c
                .post(
                    "policies",
                    &json!({"name": name, "description": description}),
                )
                .await?;
            ctx.out.object(&v);
        }
        PoliciesCmd::Update {
            policy,
            name,
            description,
        } => {
            let id = policy_id(&c, &policy).await?;
            let v = c
                .call(
                    Method::PATCH,
                    &format!("policies/{}", seg(&id)),
                    &[],
                    Some(&json!({"name": name, "description": description})),
                )
                .await?;
            ctx.out.object(&v);
        }
        PoliciesCmd::Delete { policy, yes } => {
            let id = policy_id(&c, &policy).await?;
            confirm(yes, &format!("Delete policy {policy}"), "delete")?;
            let v = c.delete(&format!("policies/{}", seg(&id))).await?;
            ctx.out.object(&v);
        }
        PoliciesCmd::AllGroups { policy } => {
            let id = policy_id(&c, &policy).await?;
            let v = c
                .get(&format!("policies/{}/all-groups", seg(&id)), &[])
                .await?;
            ctx.out.object(&v);
        }
        PoliciesCmd::AllGroupsSet {
            policy,
            version,
            priority,
            except,
            no_exceptions,
            yes,
        } => {
            let id = policy_id(&c, &policy).await?;
            let mut body = json!({});
            if let Some(v) = version {
                body["version"] = json!(v);
            }
            if let Some(p) = priority {
                body["priority"] = json!(p);
            }
            if no_exceptions || !except.is_empty() {
                body["exceptions"] = json!(group_ids(&c, &except).await?);
            }
            confirm(
                yes,
                &format!("Change what every device group gets from policy {policy}"),
                "change",
            )?;
            let v = c
                .call(
                    Method::PUT,
                    &format!("policies/{}/all-groups", seg(&id)),
                    &[],
                    Some(&body),
                )
                .await?;
            ctx.out.object(&v);
        }
        PoliciesCmd::AllGroupsEnd {
            policy,
            unassign,
            yes,
        } => {
            let id = policy_id(&c, &policy).await?;
            let what = if unassign {
                format!("Take policy {policy} off every device group")
            } else {
                format!("Stop putting policy {policy} on every device group")
            };
            confirm(yes, &what, "end")?;
            let v = c
                .call(
                    Method::DELETE,
                    &format!("policies/{}/all-groups", seg(&id)),
                    &[("unassign".to_string(), unassign.to_string())],
                    None,
                )
                .await?;
            ctx.out.object(&v);
        }
        PoliciesCmd::Unpublished { policy } => {
            let id = policy_id(&c, &policy).await?;
            let v = c
                .get(&format!("policies/{}/unpublished", seg(&id)), &[])
                .await?;
            ctx.out.object(&v);
        }
        PoliciesCmd::Publish {
            policy,
            file,
            sign_again,
        } => {
            let id = policy_id(&c, &policy).await?;
            let doc = json_file(&file)?;
            let settings = match &doc {
                Value::Array(_) => doc.clone(),
                _ => doc
                    .get("settings")
                    .or_else(|| doc.pointer("/payload/settings"))
                    .cloned()
                    .ok_or_else(|| anyhow!("{}: no `settings` array", file.display()))?,
            };
            // A stacked policy's file also carries its layers and exceptions.
            let mut body = json!({ "settings": settings });
            if let Some(stack) = doc.get("stack") {
                body["stack"] = stack.clone();
            }
            if sign_again {
                body["sign_again"] = json!(true);
            }
            let v = c
                .post(&format!("policies/{}/versions", seg(&id)), &body)
                .await?;
            ctx.out.object(&v);
        }
        PoliciesCmd::Resolve { file, policy } => {
            let doc = json_file(&file)?;
            let mut body = json!({
                "stack": doc.get("stack").cloned().ok_or_else(|| anyhow!("{}: no `stack` object", file.display()))?,
                "settings": doc.get("settings").cloned().unwrap_or(json!([])),
            });
            if let Some(p) = policy {
                body["policy_id"] = json!(policy_id(&c, &p).await?);
            }
            let v = c.post("policy-stacks/resolve", &body).await?;
            if ctx.out.format == Format::Json {
                ctx.out.json(&v);
            } else {
                for p in v["problems"].as_array().into_iter().flatten() {
                    println!("problem: {}", p.as_str().unwrap_or_default());
                }
                ctx.out
                    .list(&v, Some("trace"), &["type", "id", "layer", "exceptions"]);
                let relaxed = v["relaxed_rules"].as_array().map(Vec::len).unwrap_or(0);
                println!(
                    "{} settings, {relaxed} compliance rules relaxed",
                    v["settings"].as_array().map(Vec::len).unwrap_or(0)
                );
            }
        }
        PoliciesCmd::Deps { policy, template } => {
            let path = if template {
                format!("policy-templates/{}/dependencies", seg(&policy))
            } else {
                format!(
                    "policies/{}/dependencies",
                    seg(&policy_id(&c, &policy).await?)
                )
            };
            let v = c.get(&path, &[]).await?;
            if ctx.out.format == Format::Json {
                ctx.out.json(&v);
            } else {
                for l in v["built_from"].as_array().into_iter().flatten() {
                    println!(
                        "built from: {} {}",
                        l["kind"].as_str().unwrap_or_default(),
                        l["name"]
                            .as_str()
                            .or(l["template_id"].as_str())
                            .unwrap_or_default()
                    );
                }
                ctx.out.list(
                    &v,
                    Some("used_by"),
                    &[
                        "policy_id",
                        "name",
                        "version",
                        "base_version",
                        "follow_latest",
                        "base_changed",
                        "has_draft",
                    ],
                );
            }
        }
        PoliciesCmd::RefreshDependents {
            policy,
            template,
            publish,
            move_pins,
            dry_run,
            confirm_warnings,
        } => {
            let path = if template {
                format!("policy-templates/{}/refresh-dependents", seg(&policy))
            } else {
                format!(
                    "policies/{}/refresh-dependents",
                    seg(&policy_id(&c, &policy).await?)
                )
            };
            let v = c
                .post(&path, &json!({"publish": publish, "move_pins": move_pins, "dry_run": dry_run, "confirm_warnings": confirm_warnings}))
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "policy_id",
                    "name",
                    "outcome",
                    "version",
                    "changed",
                    "problems",
                ],
            );
        }
        PoliciesCmd::Draft { policy, file } => {
            let id = policy_id(&c, &policy).await?;
            let path = format!("policies/{}/draft", seg(&id));
            let v = match file {
                None => c.get(&path, &[]).await?,
                Some(file) => {
                    let doc = json_file(&file)?;
                    let settings = match &doc {
                        Value::Array(_) => doc.clone(),
                        _ => doc
                            .get("settings")
                            .or_else(|| doc.pointer("/payload/settings"))
                            .cloned()
                            .ok_or_else(|| anyhow!("{}: no `settings` array", file.display()))?,
                    };
                    c.call(
                        Method::PUT,
                        &path,
                        &[],
                        Some(&json!({ "settings": settings })),
                    )
                    .await?
                }
            };
            if let Some(p) = v["problems"].as_array().filter(|p| !p.is_empty()) {
                eprintln!("the draft can't be published yet:");
                for x in p {
                    eprintln!("  {}", x.as_str().unwrap_or_default());
                }
            }
            if v["outdated"] == json!(true) {
                eprintln!(
                    "version {} was published after this draft was started",
                    v["latest_version"]
                );
            }
            ctx.out.object(&v);
        }
        PoliciesCmd::DraftPublish {
            policy,
            confirm_warnings,
        } => {
            let id = policy_id(&c, &policy).await?;
            let v = c
                .post(
                    &format!("policies/{}/draft/publish", seg(&id)),
                    &json!({ "confirm_warnings": confirm_warnings }),
                )
                .await?;
            ctx.out.object(&v);
        }
        PoliciesCmd::DraftDiscard { policy } => {
            let id = policy_id(&c, &policy).await?;
            c.delete(&format!("policies/{}/draft", seg(&id))).await?;
            eprintln!("draft discarded");
        }
        PoliciesCmd::Templates => {
            let v = c.get("policy-templates", &[]).await?;
            ctx.out
                .list(&v, None, &["id", "name", "category", "platforms"]);
        }
        PoliciesCmd::FromTemplate { template, name } => {
            let v = c.get("policy-templates", &[]).await?;
            let t = output::rows(&v, None)
                .and_then(|r| r.iter().find(|t| t["id"] == json!(template)))
                .cloned()
                .ok_or_else(|| {
                    anyhow!("no template {template:?} (see `mydmctl policies templates`)")
                })?;
            let p = c
                .post(
                    "policies",
                    &json!({"name": name.unwrap_or_else(|| t["name"].as_str().unwrap_or(&template).to_string()),
                            "description": t["description"]}),
                )
                .await?;
            let pid = p["id"].as_str().ok_or_else(|| anyhow!("no policy id"))?;
            let pub_v = c
                .post(
                    &format!("policies/{}/versions", seg(pid)),
                    &json!({"settings": t["settings"]}),
                )
                .await?;
            let mut out = p.clone();
            out["latest_version"] = pub_v["version"].clone();
            ctx.out.object(&out);
        }
        PoliciesCmd::SettingTypes => {
            let v = c.get("setting-types", &[]).await?;
            ctx.out
                .list(&v, None, &["type", "title", "category", "platforms"]);
        }
        PoliciesCmd::Readiness {
            policy,
            version,
            draft,
            group,
        } => {
            let id = policy_id(&c, &policy).await?;
            let mut body = json!({"policy_id": id});
            if draft {
                body["draft"] = json!(true);
            } else {
                body["version"] = json!(match version {
                    Some(v) => v,
                    None => c.get(&format!("policies/{}", seg(&id)), &[]).await?["latest_version"]
                        .as_i64()
                        .ok_or_else(|| anyhow!("no published version yet; use --draft"))?,
                });
            }
            if let Some(g) = group {
                body["group_id"] = json!(group_id(&c, &g).await?);
            }
            let v = c.post("readiness", &body).await?;
            if ctx.out.format == Format::Json {
                ctx.out.json(&v);
            } else {
                print_readiness(ctx, &v);
            }
        }
    }
    Ok(())
}

/// A readiness answer as text: server gaps on stderr, then a row per setting.
fn print_readiness(ctx: &Ctx, v: &Value) {
    for o in v["server"].as_array().into_iter().flatten() {
        if o["state"] == "blocked" {
            eprintln!(
                "server not ready: {}: {} ({})",
                o["title"].as_str().unwrap_or(""),
                o["reason"].as_str().unwrap_or(""),
                o["fix"].as_str().unwrap_or("")
            );
        }
    }
    if v["too_many_devices"] == true {
        eprintln!("too many devices to check one by one: give --group");
    }
    let rows: Vec<Value> = v["settings"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            json!({
                "type": s["type"], "id": s["id"], "server": s["server_state"],
                "ready": s["counts"]["ready"], "setup": s["counts"]["setup"],
                "blocked": s["counts"]["blocked"], "not_reported": s["counts"]["not_reported"],
            })
        })
        .collect();
    ctx.out.list(
        &Value::Array(rows),
        None,
        &[
            "type",
            "id",
            "server",
            "ready",
            "setup",
            "blocked",
            "not_reported",
        ],
    );
}

async fn naming_rules(ctx: &Ctx, c: &Client, cmd: NamingCmd) -> Result<()> {
    match cmd {
        NamingCmd::List => {
            let v = c.get("naming-rules", &[]).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "id",
                    "device_group_name",
                    "policy_name",
                    "enabled",
                    "template",
                    "change_hostname",
                    "named_devices",
                ],
            );
        }
        NamingCmd::Templates => {
            let v = c.get("naming-rules", &[]).await?;
            ctx.out.list(&v, Some("presets"), &["name", "template"]);
        }
        NamingCmd::Set {
            template,
            hostname,
            restart,
        } => {
            let b = json!({"enabled": true, "template": template,
                           "change_hostname": hostname, "restart": restart});
            let v = c.call(Method::PUT, "naming-rules", &[], Some(&b)).await?;
            ctx.out.object(&v);
        }
        NamingCmd::Off => {
            let v = c.get("naming-rules", &[]).await?;
            let mut b = v["items"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|r| r["policy_id"].is_null())
                .cloned()
                .context("the server has no default naming rule")?;
            b["enabled"] = json!(false);
            let v = c.call(Method::PUT, "naming-rules", &[], Some(&b)).await?;
            ctx.out.object(&v);
        }
        NamingCmd::Preview {
            template,
            rule,
            hostname,
        } => {
            let b = json!({"rule_id": rule, "template": template, "change_hostname": hostname});
            let v = c.post("naming-rules/preview", &b).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &["device_id", "current", "name", "hostname", "missing"],
            );
        }
        NamingCmd::Apply {
            rule,
            hostname,
            restart,
            yes,
        } => {
            confirm(yes, "Rename the devices this rule covers", "rename")?;
            let v = c
                .post(
                    &format!("naming-rules/{}/apply", seg(&rule)),
                    &json!({"change_hostname": hostname, "restart": restart}),
                )
                .await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}

async fn waiting_devices(ctx: &Ctx, c: &Client, cmd: WaitingCmd) -> Result<()> {
    match cmd {
        WaitingCmd::List { paired } => {
            let q = [("paired".to_string(), paired.to_string())];
            let v = c.get("waiting-devices", &q).await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "name",
                    "platform",
                    "status",
                    "code_expires_at",
                    "primary_user_name",
                ],
            );
        }
        WaitingCmd::Add {
            name,
            platform,
            group,
            user,
            mode,
            svg,
        } => {
            let mut body = json!({"name": name, "platform": platform});
            if let Some(g) = group {
                body["device_group_id"] = json!(group_id(c, &g).await?);
            }
            if let Some(u) = user {
                body["primary_user_id"] = json!(end_user_id(c, &u).await?);
            }
            if let Some(m) = mode {
                body["management_mode"] = json!(m);
            }
            let v = c.post("waiting-devices", &body).await?;
            show_pairing_code(ctx, &v, svg.as_deref())?;
        }
        WaitingCmd::Code { id, svg } => {
            let v = c
                .post(&format!("waiting-devices/{}/code", seg(&id)), &json!({}))
                .await?;
            show_pairing_code(ctx, &v, svg.as_deref())?;
        }
        WaitingCmd::Delete { id } => {
            c.delete(&format!("waiting-devices/{}", seg(&id))).await?;
            eprintln!("Deleted; its pairing code no longer works.");
        }
    }
    Ok(())
}

fn show_pairing_code(ctx: &Ctx, v: &Value, svg: Option<&std::path::Path>) -> Result<()> {
    if let Some(p) = svg {
        match v["qr_svg"].as_str() {
            Some(s) => {
                std::fs::write(p, s).with_context(|| format!("writing {}", p.display()))?;
                eprintln!(
                    "QR code saved to {} (it holds the code: keep it private)",
                    p.display()
                );
            }
            // The code itself must still be shown: it is in this answer only.
            None => eprintln!("The server sent no QR code (only Android has one, once an agent release is uploaded)."),
        }
    }
    if ctx.out.format == Format::Json {
        ctx.out.json(v);
        return Ok(());
    }
    let w = &v["waiting_device"];
    ctx.out.object(w);
    println!();
    println!("Pairing code (shown once, for one device):");
    println!("{}", v["code"].as_str().unwrap_or("-"));
    let command = match w["platform"].as_str() {
        Some("windows") => "windows_powershell",
        Some("linux") => "linux_bash",
        Some("freebsd") => "freebsd_sh",
        _ => "",
    };
    if let Some(line) = v["commands"][command].as_str() {
        println!();
        println!("Command to run on the device (holds the code):");
        println!("{line}");
    }
    if let Some(note) = unsigned_windows_note(&v["windows_agent"]) {
        eprintln!("\n{note}");
    }
    Ok(())
}

// ---- enrollment ------------------------------------------------------------------------------

async fn token_body(c: &Client, t: TokenOpts) -> Result<Value> {
    let group = match t.group {
        Some(g) => Some(group_id(c, &g).await?),
        None => None,
    };
    let mut b = json!({});
    for (k, v) in [
        ("platform", t.platform.map(Value::from)),
        ("device_group_id", group.map(Value::from)),
        ("description", t.description.map(Value::from)),
        ("max_uses", t.max_uses.map(Value::from)),
        ("ttl_hours", t.ttl_hours.map(Value::from)),
    ] {
        if let Some(v) = v {
            b[k] = v;
        }
    }
    Ok(b)
}

async fn enroll(ctx: &Ctx, cmd: EnrollCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        EnrollCmd::Tokens => {
            let v = c.get("enrollment-tokens", &[]).await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "description",
                    "platform",
                    "use_count",
                    "max_uses",
                    "expires_at",
                    "revoked_at",
                ],
            );
        }
        EnrollCmd::CreateToken(t) => {
            let body = token_body(&c, t).await?;
            let v = c.post("enrollment-tokens", &body).await?;
            show_secret(ctx, &v, "Enrollment token");
        }
        EnrollCmd::RevokeToken { id } => {
            let v = c.delete(&format!("enrollment-tokens/{}", seg(&id))).await?;
            ctx.out.object(&v);
        }
        EnrollCmd::OneLiner { token, method } => {
            let mut body = token_body(&c, token).await?;
            if let Some(m) = method {
                body["method"] = json!(m);
            }
            let v = c.post("enrollment/one-liners", &body).await?;
            if ctx.out.format == Format::Json {
                ctx.out.json(&v);
            } else {
                println!("Linux (paste into a shell; holds a secret token):");
                println!("{}", v["commands"]["linux_bash"].as_str().unwrap_or("-"));
                println!();
                println!("Windows (elevated PowerShell; holds a secret token):");
                println!(
                    "{}",
                    v["commands"]["windows_powershell"].as_str().unwrap_or("-")
                );
                if let Some(note) = unsigned_windows_note(&v["windows_agent"]) {
                    eprintln!("\n{note}");
                }
                if let Some(id) = v["enrollment_token"]["id"].as_str() {
                    eprintln!("\nToken {id}; revoke it with `mydmctl enroll revoke-token {id}`.");
                }
            }
        }
        EnrollCmd::AndroidQr {
            group,
            description,
            ttl_hours,
            max_uses,
            mode,
            wifi_ssid,
            wifi_security,
            wifi_password_stdin,
            svg,
        } => {
            let mut body = json!({});
            if let Some(g) = group {
                body["device_group_id"] = json!(group_id(&c, &g).await?);
            }
            for (k, v) in [
                ("description", description.map(Value::from)),
                ("ttl_hours", ttl_hours.map(Value::from)),
                ("max_uses", max_uses.map(Value::from)),
                ("management_mode", mode.map(Value::from)),
            ] {
                if let Some(v) = v {
                    body[k] = v;
                }
            }
            if let Some(ssid) = wifi_ssid {
                let mut w = json!({"ssid": ssid});
                if let Some(s) = wifi_security {
                    w["security"] = json!(s);
                }
                if wifi_password_stdin {
                    w["password"] = json!(read_stdin_line()?);
                }
                body["wifi"] = w;
            }
            let v = c.post("enrollment/android-qr", &body).await?;
            if let Some(p) = &svg {
                let s = v["qr_svg"]
                    .as_str()
                    .ok_or_else(|| anyhow!("the server sent no QR code"))?;
                std::fs::write(p, s).with_context(|| format!("writing {}", p.display()))?;
                eprintln!(
                    "QR code saved to {} (it holds the token: keep it private)",
                    p.display()
                );
            }
            if ctx.out.format == Format::Json {
                ctx.out.json(&v);
            } else {
                ctx.out.object(&v["enrollment_token"]);
                println!();
                println!("Provisioning JSON (holds a secret token):");
                println!("{}", v["provisioning"]);
            }
        }
        EnrollCmd::AndroidByod {
            group,
            description,
            ttl_hours,
            max_uses,
            svg,
        } => {
            let mut body = json!({});
            if let Some(g) = group {
                body["device_group_id"] = json!(group_id(&c, &g).await?);
            }
            for (k, v) in [
                ("description", description.map(Value::from)),
                ("ttl_hours", ttl_hours.map(Value::from)),
                ("max_uses", max_uses.map(Value::from)),
            ] {
                if let Some(v) = v {
                    body[k] = v;
                }
            }
            let v = c.post("enrollment/android-byod", &body).await?;
            if let Some(p) = &svg {
                let s = v["qr_svg"]
                    .as_str()
                    .ok_or_else(|| anyhow!("the server sent no QR code"))?;
                std::fs::write(p, s).with_context(|| format!("writing {}", p.display()))?;
                eprintln!(
                    "QR code saved to {} (it holds the token: keep it private)",
                    p.display()
                );
            }
            if ctx.out.format == Format::Json {
                ctx.out.json(&v);
            } else {
                ctx.out.object(&v["enrollment_token"]);
                println!();
                println!("Enrollment link (holds a secret token):");
                println!("{}", v["link"].as_str().unwrap_or_default());
            }
        }
    }
    Ok(())
}

// ---- apps and updates ------------------------------------------------------------------------

async fn games(ctx: &Ctx, cmd: GamesCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        GamesCmd::List {
            search,
            platform,
            launcher,
            group,
            limit,
        } => {
            let group = match group {
                Some(g) => Some(group_id(&c, &g).await?),
                None => None,
            };
            let q = params(&[
                ("q", search),
                ("platform", platform),
                ("launcher", launcher),
                ("device_group_id", group),
                ("limit", limit.map(|l| l.to_string())),
            ]);
            let v = c.get("games", &q).await?;
            ctx.out
                .list(&v, None, &["platform", "launcher", "id", "name", "devices"]);
            if ctx.out.format != Format::Json {
                eprintln!(
                    "{} of {} devices report games.",
                    v["reporting"], v["devices"]
                );
            }
        }
        GamesCmd::Devices {
            launcher,
            id,
            platform,
        } => {
            let q = params(&[
                ("platform", Some(platform)),
                ("launcher", Some(launcher)),
                ("id", Some(id)),
            ]);
            let v = c.get("games/devices", &q).await?;
            ctx.out.list(&v, None, &["device_id", "hostname", "path"]);
        }
    }
    Ok(())
}

async fn apps(ctx: &Ctx, cmd: AppsCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        AppsCmd::List => {
            let v = c.get("apps", &[]).await?;
            ctx.out.list(
                &v,
                None,
                &["id", "name", "platform", "package", "latest_version"],
            );
        }
        AppsCmd::Get { id } => {
            let v = c.get(&format!("apps/{}", seg(&id)), &[]).await?;
            ctx.out.object(&v);
        }
        AppsCmd::Outcomes { id } => {
            let v = c.get(&format!("apps/{}/outcomes", seg(&id)), &[]).await?;
            ctx.out.object(&v);
        }
        AppsCmd::Origins { id, limit } => {
            let v = c
                .get(
                    &format!("apps/{}/provenance", seg(&id)),
                    &params(&[("limit", limit.map(|l| l.to_string()))]),
                )
                .await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "hostname",
                    "trace.version",
                    "trace.installed_at",
                    "feed.feed_name",
                    "policy.name",
                    "policy.version",
                    "trace.installer.sha256",
                    "trace.programs.0.path",
                ],
            );
        }
        AppsCmd::Paths {
            id,
            path,
            q,
            limit,
            offset,
        } => {
            let query = params(&[
                ("q", q),
                ("limit", limit.map(|l| l.to_string())),
                ("offset", offset.map(|o| o.to_string())),
            ]);
            let base = format!("apps/{}/provenance/paths", seg(&id));
            if let Some(key) = path {
                let v = c
                    .get(&format!("{base}/{}/devices", seg(&key)), &query)
                    .await?;
                ctx.out
                    .list(&v, None, &["device_id", "hostname", "installed_at"]);
            } else {
                let v = c.get(&base, &query).await?;
                ctx.out.list(
                    &v,
                    None,
                    &[
                        "key",
                        "devices",
                        "trace.version",
                        "feed.feed_name",
                        "policy.name",
                        "policy.version",
                        "most_common",
                    ],
                );
            }
        }
        AppsCmd::UsualOrigin { id } => {
            let v = c
                .get(&format!("apps/{}/usual-origin", seg(&id)), &[])
                .await?;
            if ctx.out.format == Format::Json {
                ctx.out.json(&v);
            } else {
                ctx.out.list(
                    &json!({ "items": v["differing"] }),
                    None,
                    &[
                        "hostname",
                        "version",
                        "sensitive",
                        "differences.0.kind",
                        "differences.0.found",
                    ],
                );
                if v["enough"] == json!(false) {
                    eprintln!("Too few devices report the app's origin to say what is usual.");
                }
            }
        }
        AppsCmd::Waiting { app, limit, offset } => {
            let v = c
                .get(
                    "package-jobs",
                    &params(&[
                        ("app", app),
                        ("limit", limit.map(|l| l.to_string())),
                        ("offset", offset.map(|o| o.to_string())),
                    ]),
                )
                .await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "package",
                    "filename",
                    "apps.0.name",
                    "size",
                    "state",
                    "queued_at",
                    "latest_at",
                ],
            );
        }
        AppsCmd::ReadNow { package } => {
            let wanted = package.trim_end_matches('…');
            let mut found = Vec::new();
            let mut offset = 0;
            loop {
                let page = params(&[
                    ("limit", Some("200".to_string())),
                    ("offset", Some(offset.to_string())),
                ]);
                let v = c.get("package-jobs", &page).await?;
                let items = v["items"].as_array().cloned().unwrap_or_default();
                offset += items.len();
                let more = !items.is_empty() && offset < v["total"].as_u64().unwrap_or(0) as usize;
                found.extend(items.into_iter().filter_map(|j| {
                    let sha = j["package"].as_str()?.to_string();
                    let named = j["filename"].as_str() == Some(wanted);
                    (named || (wanted.len() >= 6 && sha.starts_with(wanted))).then_some(sha)
                }));
                if !more {
                    break;
                }
            }
            let sha = match found.as_slice() {
                [sha] => sha,
                [] => anyhow::bail!("no waiting package {wanted} (see `apps waiting`)"),
                _ => anyhow::bail!("several waiting packages match {wanted}: give more of it"),
            };
            let v = c
                .post(&format!("package-jobs/{}/run", seg(sha)), &json!({}))
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::UploadAndroid { file, name } => {
            let extra: Vec<(&str, String)> = name.map(|n| ("x-app-name", n)).into_iter().collect();
            let v = c
                .upload(
                    "apps/android",
                    &[],
                    &file,
                    "application/vnd.android.package-archive",
                    &extra,
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::UploadDesktop {
            file,
            scope,
            remove_desktop_shortcuts,
        } => {
            let q = params(&[
                ("scope", scope),
                (
                    "remove_desktop_shortcuts",
                    remove_desktop_shortcuts.map(|b| b.to_string()),
                ),
            ]);
            let v = c
                .upload("apps/desktop", &q, &file, "application/octet-stream", &[])
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::FetchUrl { url, sha256 } => {
            let v = c
                .post("app-downloads", &json!({"url": url, "sha256": sha256}))
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Downloads => {
            let v = c.get("app-downloads", &[]).await?;
            if v["staging_running"] == json!(false) {
                eprintln!("The staging service isn't running beside the server, so nothing is downloaded.");
            }
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "status",
                    "address",
                    "report.name",
                    "report.version",
                    "report.size",
                    "report.signature",
                    "report.signer",
                    "error",
                ],
            );
        }
        AppsCmd::AddDownload {
            id,
            scope,
            remove_desktop_shortcuts,
            name,
        } => {
            let v = c
                .post(
                    &format!("app-downloads/{}/add", seg(&id)),
                    &json!({"scope": scope, "remove_desktop_shortcuts": remove_desktop_shortcuts,
                            "name": name}),
                )
                .await?;
            let key = if v["android"].is_null() {
                "desktop"
            } else {
                "android"
            };
            ctx.out.object(&v[key]);
        }
        AppsCmd::CancelDownload { id } => {
            let v = c
                .post(&format!("app-downloads/{}/cancel", seg(&id)), &json!({}))
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::UploadArchive { file } => {
            let v = c
                .upload("apps/archive", &[], &file, "application/octet-stream", &[])
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Installed {
            search,
            platform,
            limit,
            not_in_catalog,
            matches,
        } => {
            let q = params(&[
                ("q", search),
                ("platform", platform),
                ("limit", limit.map(|l| l.to_string())),
                ("not_in_catalog", not_in_catalog.then(|| "true".to_string())),
            ]);
            let v = c.get("installed-apps", &q).await?;
            if !matches {
                ctx.out.list(&v, None, &[]);
                return Ok(());
            }
            let apps: Vec<Value> = v
                .as_array()
                .into_iter()
                .flatten()
                .map(|a| json!({"platform": a["platform"], "app_key": a["app_key"]}))
                .collect();
            let mut found = vec![];
            // The server answers for 100 apps at a time.
            for part in apps.chunks(100) {
                let m = c
                    .post("installed-apps/matches", &json!({"apps": part}))
                    .await?;
                found.extend(m.as_array().cloned().unwrap_or_default());
            }
            ctx.out.list(
                &Value::Array(found),
                None,
                &[
                    "platform",
                    "app_key",
                    "package.package_id",
                    "package.feed_name",
                    "package.version",
                    "package.score",
                    "package.source_id",
                    "catalog.name",
                ],
            );
        }
        AppsCmd::RemoveInstalled {
            platform,
            app_key,
            policy,
            other_versions,
            switches,
            removal_tool,
            ask_person,
            replace,
            move_groups,
            dry_run,
        } => {
            let pid = policy_id(&c, &policy).await?;
            let v = c
                .post(
                    "installed-apps/remove",
                    &json!({"platform": platform, "app_key": app_key, "policy_id": pid,
                            "other_versions": other_versions, "switches": switches, "removal_tool": removal_tool, "ask_person": ask_person, "replace": replace,
                            "move_groups": move_groups, "dry_run": dry_run}),
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::RemovalTools { tool, file } => {
            if let Some(t) = tool {
                let sha = match file {
                    Some(f) => {
                        let ct = "application/octet-stream";
                        c.upload("content", &[], &f, ct, &[]).await?["sha256"].clone()
                    }
                    None => Value::Null,
                };
                let path = format!("removal-tools/{t}");
                c.call(Method::PUT, &path, &[], Some(&json!({"sha256": sha})))
                    .await?;
            }
            let v = c.get("removal-tools", &[]).await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "maker",
                    "copy.status",
                    "copy.stored_at",
                    "copy.error",
                    "url",
                ],
            );
        }
        AppsCmd::AddFromDevice { platform, app_key } => {
            let v = c
                .post(
                    "installed-apps/catalog",
                    &json!({"platform": platform, "app_key": app_key}),
                )
                .await?;
            ctx.out.object(&v["app"]);
        }
        AppsCmd::Content => {
            let v = c.get("content", &[]).await?;
            ctx.out.list(
                &v,
                None,
                &["sha256", "size", "media_type", "filename", "created_at"],
            );
        }
        AppsCmd::Upload { file, content_type } => {
            let ct = content_type.unwrap_or_else(|| "application/octet-stream".into());
            let v = c.upload("content", &[], &file, &ct, &[]).await?;
            ctx.out.object(&v);
        }
        AppsCmd::UploadImage { file } => {
            let ext = file
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let ct = match ext.as_str() {
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "bmp" => "image/bmp",
                _ => "application/octet-stream",
            };
            let v = c.upload("content/images", &[], &file, ct, &[]).await?;
            ctx.out.object(&v);
        }
        AppsCmd::Releases => {
            let v = c.get("agent-releases", &[]).await?;
            ctx.out.list(&v, None, &[]);
        }
        AppsCmd::Feeds => {
            let mut v = c.get("app-feeds", &[]).await?;
            // The list state as flat columns: apps in the list and the refresh state.
            if let Some(rows) = v.as_array_mut() {
                for r in rows {
                    let i = r["index"].clone();
                    let state = if i["started_at"].is_string() {
                        "running"
                    } else if i["requested_at"].as_str() > i["refreshed_at"].as_str() {
                        "queued"
                    } else {
                        ""
                    };
                    r["apps"] = i["packages"].clone();
                    r["refresh"] = json!(state);
                }
            }
            ctx.out.list(
                &v,
                None,
                &[
                    "id", "name", "kind", "platform", "order", "enabled", "apps", "refresh",
                ],
            );
        }
        AppsCmd::FeedOrder {
            feeds,
            reset: _,
            platform,
        } => {
            let mut ids = Vec::with_capacity(feeds.len());
            for f in &feeds {
                ids.push(resolve(&c, f, "app-feeds", "name", "feed").await?);
            }
            let v = c
                .call(
                    Method::PUT,
                    "app-feeds/order",
                    &[],
                    Some(&json!({"platform": platform, "feeds": ids})),
                )
                .await?;
            ctx.out.list(&v, Some("feeds"), &["id", "name", "kind"]);
        }
        AppsCmd::RefreshFeed { feed } => {
            let id = resolve(&c, &feed, "app-feeds", "name", "feed").await?;
            let v = c
                .post(&format!("app-feeds/{}/refresh", seg(&id)), &json!({}))
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Packages {
            search,
            feed,
            hide_portable,
            limit,
        } => {
            let q = params(&[
                ("q", search),
                ("hide_portable", flag(hide_portable)),
                ("limit", limit.map(|l| l.to_string())),
            ]);
            let v = match feed {
                Some(f) => {
                    let id = resolve(&c, &f, "app-feeds", "name", "feed").await?;
                    c.get(&format!("app-feeds/{}/packages", seg(&id)), &q)
                        .await?
                }
                None => c.get("feed-packages", &q).await?,
            };
            ctx.out.list(
                &v,
                Some("packages"),
                &["id", "name", "latest_version", "feed_name", "tracked"],
            );
        }
        AppsCmd::AddToPolicy {
            app,
            policy,
            mode,
            when_approved,
            leave_manual_copies,
            choices,
        } => {
            let pid = policy_id(&c, &policy).await?;
            let v = c
                .post(
                    &format!("apps/{}/add-to-policy", seg(&app)),
                    &choices.with(
                        json!({ "policy_id": pid, "mode": mode, "when_approved": when_approved,
                                "leave_manual_copies": leave_manual_copies }),
                    ),
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::AddMany {
            policy,
            apps,
            mode,
            when_approved,
            move_groups,
            leave_manual_copies,
            choices,
        } => {
            let pid = policy_id(&c, &policy).await?;
            let items: Vec<Value> = apps.iter().map(|a| json!({ "app_id": a })).collect();
            let v = c
                .post(
                    "apps/add-to-policy",
                    &choices.with(json!({ "policy_id": pid, "apps": items, "mode": mode,
                                "when_approved": when_approved, "move_groups": move_groups,
                                "leave_manual_copies": leave_manual_copies })),
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::RemoveFromPolicies {
            apps,
            policies,
            move_groups,
            dry_run,
        } => {
            let mut only = vec![];
            for p in &policies {
                only.push(policy_id(&c, p).await?);
            }
            let mut body =
                json!({ "app_ids": apps, "move_groups": move_groups, "preview": dry_run });
            if !only.is_empty() {
                body["policy_ids"] = json!(only);
            }
            let v = c.post("apps/remove-from-policies", &body).await?;
            ctx.out.object(&v);
        }
        AppsCmd::ApprovalRule { rule, apps } => {
            let v = c
                .post(
                    "apps/approval-rule",
                    &json!({ "app_ids": apps, "rule": rule.replace('-', "_") }),
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::UrgentMany {
            apps,
            reason,
            dry_run,
        } => {
            let items: Vec<Value> = apps.iter().map(|a| json!({ "app_id": a })).collect();
            let v = c
                .post(
                    "apps/urgent",
                    &json!({ "apps": items, "reason": reason, "preview": dry_run }),
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::CancelAdd { app, policy } => {
            let pid = policy_id(&c, &policy).await?;
            c.delete(&format!(
                "apps/{}/waiting-policies/{}",
                seg(&app),
                seg(&pid)
            ))
            .await?;
            eprintln!("{app} no longer waits for {policy}");
        }
        AppsCmd::Block { app, list } => {
            let v = c
                .post(
                    &format!("apps/{}/block", seg(&app)),
                    &json!({ "list_id": list }),
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Unblock { app } => {
            let v = c.delete(&format!("apps/{}/block", seg(&app))).await?;
            ctx.out.object(&v);
        }
        AppsCmd::ForceInstall {
            app,
            groups,
            reason,
            end,
        } => {
            let mut body = json!({ "reason": reason });
            if !groups.is_empty() {
                body["group_ids"] = json!(groups);
            }
            let path = format!(
                "apps/{}/force-install{}",
                seg(&app),
                if end { "/end" } else { "" }
            );
            let v = c.post(&path, &body).await?;
            ctx.out.object(&v);
        }
        AppsCmd::Allow { app, list } => {
            let v = c
                .post(
                    &format!("apps/{}/approve", seg(&app)),
                    &json!({ "list_id": list }),
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Unallow { app, list } => {
            let q: Vec<(String, String)> =
                list.into_iter().map(|l| ("list_id".into(), l)).collect();
            let v = c
                .call(
                    Method::DELETE,
                    &format!("apps/{}/approve", seg(&app)),
                    &q,
                    None,
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Edit {
            app,
            name,
            category,
            publisher,
            description,
        } => {
            let body = json!({"name": name, "category": category, "publisher": publisher,
                              "description": description});
            let v = c
                .call(
                    Method::PATCH,
                    &format!("apps/{}", seg(&app)),
                    &[],
                    Some(&body),
                )
                .await?;
            ctx.out.object(&v["app"]);
        }
        AppsCmd::Sources => {
            let v = c.get("app-updates/sources", &[]).await?;
            ctx.out.list(
                &v,
                None,
                &["id", "name", "package_id", "feed_name", "approval"],
            );
        }
        AppsCmd::Matches { feed, package } => {
            let feed = resolve(&c, &feed, "app-feeds", "name", "feed").await?;
            let v = c
                .get(
                    "app-updates/matches",
                    &[("feed_id".into(), feed), ("package_id".into(), package)],
                )
                .await?;
            ctx.out.list(
                &v["packages"],
                None,
                &[
                    "platform",
                    "feed_name",
                    "package_id",
                    "version",
                    "match",
                    "source_id",
                ],
            );
        }
        AppsCmd::Untrack { source } => {
            let v = c
                .delete(&format!("app-updates/sources/{}", seg(&source)))
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::FollowApproval { sources, all } => {
            let ids = if all {
                let v = c.get("app-updates/sources", &[]).await?;
                v.as_array()
                    .into_iter()
                    .flatten()
                    .filter(|s| s["approval_follows"] == false && s["prefs"]["driver"] != true)
                    .filter_map(|s| s["id"].as_str().map(str::to_string))
                    .collect()
            } else {
                sources
            };
            if ids.is_empty() {
                println!("Every tracked app follows the setting already.");
                return Ok(());
            }
            let v = c
                .post("app-updates/follow-approval", &json!({ "source_ids": ids }))
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Group {
            app,
            with_app,
            separate,
        } => {
            let v = c
                .call(
                    Method::PUT,
                    &format!("apps/{}/family", seg(&app)),
                    &[],
                    Some(&json!({"with_app": with_app, "separate": separate})),
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Versions { source, status } => {
            let q = params(&[("source_id", source), ("status", status)]);
            let v = c.get("app-updates/versions", &q).await?;
            ctx.out.list(&v, None, &[]);
        }
        AppsCmd::Needs { source, version } => {
            let v = c
                .get(
                    &format!("app-updates/sources/{}/dependencies", seg(&source)),
                    &[],
                )
                .await?;
            let linux = v["packages"].as_array().is_some_and(|p| !p.is_empty());
            let all = v[if linux { "packages" } else { "versions" }].clone();
            let one = all
                .as_array()
                .and_then(|l| {
                    l.iter()
                        .find(|x| version.as_deref().is_none_or(|w| x["version"] == w))
                })
                .ok_or_else(|| anyhow!("no version with a record of what it needs"))?;
            if one["recorded"] == json!(false) {
                bail!(
                    "MyDM did not record what version {} needs",
                    one["version"].as_str().unwrap_or("?")
                );
            }
            if linux {
                let rows: Vec<Value> = one["sets"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|s| {
                        let of = |p: &Value, state: &str| {
                            json!({"release": s["release"], "name": p["name"],
                                   "version": p["version"], "size": p["size"], "state": state})
                        };
                        let there = s["packages"].as_array().into_iter().flatten();
                        let missing = s["missing"].as_array().into_iter().flatten();
                        there
                            .map(|p| of(p, "ready"))
                            .chain(missing.map(|n| of(&json!({"name": n}), "missing")))
                            .collect::<Vec<_>>()
                    })
                    .collect();
                ctx.out.list(
                    &json!(rows),
                    None,
                    &["release", "name", "version", "size", "state"],
                );
            } else {
                ctx.out.list(
                    &one["needs"],
                    None,
                    &[
                        "package_id",
                        "range",
                        "state",
                        "change",
                        "version",
                        "pending_version",
                    ],
                );
            }
        }
        AppsCmd::TrackNeeds { source, packages } => {
            let body = if packages.is_empty() {
                json!({})
            } else {
                json!({ "package_ids": packages })
            };
            let v = c
                .post(
                    &format!("app-updates/sources/{}/dependencies/track", seg(&source)),
                    &body,
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::AddNeeds { source, groups } => {
            let v = c
                .post(
                    &format!("app-updates/sources/{}/rollout", seg(&source)),
                    &json!({"group_ids": groups, "components_only": true}),
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Outdated { groups } => {
            let mut v = c.get("app-updates/outdated", &[]).await?;
            if !groups.is_empty() {
                if let Some(rows) = v["items"].as_array_mut() {
                    rows.retain(|r| groups.iter().any(|g| r["group_id"] == g.as_str()));
                }
            }
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "name",
                    "group_name",
                    "current_version",
                    "newest_version",
                    "rollout",
                    "held",
                ],
            );
        }
        AppsCmd::Update {
            sources,
            all,
            groups,
        } => {
            let body = if all {
                let mut b = json!({ "all": true });
                if !groups.is_empty() {
                    b["group_ids"] = json!(groups);
                }
                b
            } else {
                let v = c.get("app-updates/outdated", &[]).await?;
                let items: Vec<Value> = v["items"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| sources.iter().any(|s| r["source_id"] == s.as_str()))
                    .filter(|r| groups.is_empty() || groups.iter().any(|g| r["group_id"] == g.as_str()))
                    .map(|r| json!({"source_id": r["source_id"], "group_id": r["group_id"], "version": r["newest_version"]}))
                    .collect();
                if items.is_empty() {
                    ctx.out.object(&json!({"moved": [], "skipped": []}));
                    return Ok(());
                }
                json!({ "items": items })
            };
            let v = c.post("app-updates/update", &body).await?;
            ctx.out.object(&v);
        }
        AppsCmd::ReworkPackages { source, version } => {
            let v = c
                .post(
                    &format!(
                        "app-updates/sources/{}/versions/{}/packages",
                        seg(&source),
                        seg(&version)
                    ),
                    &json!({}),
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Approve {
            source,
            version,
            reason,
            with_needs,
        } => {
            let v = c
                .post(
                    &format!(
                        "app-updates/sources/{}/versions/{}/approve",
                        seg(&source),
                        seg(&version)
                    ),
                    &json!({ "reason": reason, "with_dependencies": with_needs }),
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Urgent {
            source,
            version,
            reason,
            groups,
        } => {
            let mut body = json!({ "reason": reason });
            if !groups.is_empty() {
                body["group_ids"] = json!(groups);
            }
            let v = c
                .post(
                    &format!(
                        "app-updates/sources/{}/versions/{}/urgent",
                        seg(&source),
                        seg(&version)
                    ),
                    &body,
                )
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Rollout(cmd) => app_rollout::run(ctx, &c, cmd).await?,
        AppsCmd::Rescan { source, versions } => {
            let items: Vec<Value> = versions
                .iter()
                .map(|v| json!({"source_id": source, "version": v}))
                .collect();
            let v = c
                .post("app-updates/versions/rescan", &json!({ "items": items }))
                .await?;
            ctx.out.object(&v);
        }
        AppsCmd::Scans { source, version } => {
            let v = c
                .get(
                    &format!(
                        "app-updates/sources/{}/versions/{}/scans",
                        seg(&source),
                        seg(&version)
                    ),
                    &[],
                )
                .await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "scanner",
                    "verdict",
                    "names",
                    "detections",
                    "engines",
                    "scanned_at",
                ],
            );
        }
        AppsCmd::Reject {
            source,
            version,
            reason,
        } => {
            let v = c
                .post(
                    &format!(
                        "app-updates/sources/{}/versions/{}/reject",
                        seg(&source),
                        seg(&version)
                    ),
                    &json!({ "reason": reason }),
                )
                .await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}

async fn updates(ctx: &Ctx, cmd: UpdatesCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        UpdatesCmd::List {
            search,
            classification,
            approved,
            include_superseded,
            limit,
        } => {
            let q = params(&[
                ("q", search),
                ("classification", classification),
                ("approved", approved.map(|b| b.to_string())),
                ("include_superseded", flag(include_superseded)),
                ("limit", limit.map(|l| l.to_string())),
            ]);
            let v = c.get("os-updates", &q).await?;
            ctx.out.list(
                &v,
                None,
                &["update_id", "kb", "title", "classification", "severity"],
            );
        }
        UpdatesCmd::Get { id } => {
            let v = c.get(&format!("os-updates/{}", seg(&id)), &[]).await?;
            ctx.out.object(&v);
        }
        UpdatesCmd::Catalogs => {
            let v = c.get("os-updates/catalogs", &[]).await?;
            ctx.out.list(&v, Some("items"), &[]);
        }
        UpdatesCmd::Import { file } => {
            let b = c
                .upload(
                    "content",
                    &[],
                    &file,
                    "application/vnd.ms-cab-compressed",
                    &[],
                )
                .await?;
            let sha = b["sha256"]
                .as_str()
                .ok_or_else(|| anyhow!("the upload returned no sha256"))?;
            let v = c
                .post("os-updates/import", &json!({ "catalog_sha256": sha }))
                .await?;
            ctx.out.object(&v);
        }
        UpdatesCmd::Download { start } => {
            let path = "os-updates/catalog-sync";
            let v = if start {
                c.post(path, &json!({})).await?
            } else {
                c.get(path, &[]).await?
            };
            ctx.out.object(&v);
        }
        UpdatesCmd::Files {
            retry,
            limit,
            offset,
        } => {
            let path = "os-updates/file-downloads";
            let v = if retry {
                c.post(path, &json!({})).await?
            } else {
                let q = params(&[
                    ("limit", limit.map(|l| l.to_string())),
                    ("offset", offset.map(|o| o.to_string())),
                ]);
                c.get(path, &q).await?
            };
            // The settings and figures first, unless the answer is for a script.
            if ctx.out.format != Format::Json && ctx.out.columns.is_none() {
                let mut summary = v.clone();
                if let Some(m) = summary.as_object_mut() {
                    m.remove("items");
                }
                ctx.out.object(&summary);
            }
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "name",
                    "kb",
                    "status",
                    "progress_done",
                    "progress_total",
                    "last_error",
                ],
            );
        }
        UpdatesCmd::CatalogPolicies { move_now } => {
            let path = "os-updates/catalog-policies";
            if move_now {
                let v = c.post(path, &json!({})).await?;
                ctx.out
                    .list(&v, Some("items"), &["policy_id", "name", "version"]);
            } else {
                let v = c.get(path, &[]).await?;
                ctx.out.list(
                    &v,
                    Some("items"),
                    &["policy_id", "name", "version", "state", "groups"],
                );
            }
        }
        UpdatesCmd::Approvals {
            group,
            include_revoked,
        } => {
            let group = match group {
                Some(g) => Some(group_id(&c, &g).await?),
                None => None,
            };
            let q = params(&[
                ("group_id", group),
                ("include_revoked", flag(include_revoked)),
            ]);
            let v = c.get("update-approvals", &q).await?;
            ctx.out.list(&v, None, &[]);
        }
        UpdatesCmd::Approve {
            update,
            group,
            action,
            deadline,
        } => {
            let gid = group_id(&c, &group).await?;
            let mut body = json!({"item_kind": "os_update", "item_id": update, "group_id": gid, "action": action});
            if let Some(d) = deadline {
                body["deadline"] = json!(d);
            }
            let v = c.post("update-approvals", &body).await?;
            ctx.out.object(&v);
        }
        UpdatesCmd::Revoke { approval_id } => {
            let v = c
                .delete(&format!("update-approvals/{}", seg(&approval_id)))
                .await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}

// ---- driver updates --------------------------------------------------------------------------

async fn firmware(ctx: &Ctx, cmd: FirmwareCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        FirmwareCmd::List { group, needed } => {
            let group = match group {
                Some(g) => Some(group_id(&c, &g).await?),
                None => None,
            };
            let q = params(&[("group_id", group), ("needed", flag(needed))]);
            let v = c.get("firmware", &q).await?;
            ctx.out.list(
                &v,
                Some("firmware"),
                &[
                    "release.release_id",
                    "release.name",
                    "release.version",
                    "release.urgency",
                    "devices_needing",
                    "devices_with_part",
                ],
            );
        }
        FirmwareCmd::Show { release_id } => {
            let v = c
                .get(&format!("firmware/{}", seg(&release_id)), &[])
                .await?;
            ctx.out.object(&v);
        }
        FirmwareCmd::Add { file } => {
            let b = c
                .upload(
                    "content",
                    &[],
                    &file,
                    "application/vnd.ms-cab-compressed",
                    &[],
                )
                .await?;
            let v = c
                .post("firmware/files", &json!({"sha256": b["sha256"]}))
                .await?;
            ctx.out.object(&v);
        }
        FirmwareCmd::Approve {
            release_id,
            group,
            all_groups: _,
            action,
            from_versions,
            reason,
        } => {
            let group = match group {
                Some(g) => Some(group_id(&c, &g).await?),
                None => None,
            };
            let v = c
                .post(
                    "firmware/approve",
                    &json!({"release_id": release_id, "group_id": group, "action": action,
                            "from_versions": from_versions, "reason": reason}),
                )
                .await?;
            ctx.out.object(&v);
        }
        FirmwareCmd::Revoke { approval_id } => {
            c.delete(&format!("update-approvals/{}", seg(&approval_id)))
                .await?;
            println!("Approval taken back.");
        }
    }
    Ok(())
}

/// A device's driver packages as it reported them.
async fn driver_store(c: &Client, device: &str) -> Result<Vec<Value>> {
    let v = c
        .get(&format!("devices/{}/inventory", seg(device)), &[])
        .await?;
    v["sections"]["driver_store"]["data"]["packages"]
        .as_array()
        .cloned()
        .ok_or_else(|| anyhow!("this device doesn't report its driver packages"))
}

/// The old devices whose Windows record goes with the chosen packages.
fn cleanup_devices(store: &[Value], chosen: &[Value]) -> Vec<String> {
    let mut l: Vec<String> = store
        .iter()
        .filter(|p| chosen.iter().any(|c| c["inf"] == p["inf"]))
        .filter_map(|p| p["devices"].as_array())
        .flatten()
        .filter_map(|d| d.as_str().map(str::to_string))
        .collect();
    l.sort();
    l.dedup();
    l
}

/// The packages to remove: those named, or the first 25 of all the device doesn't need.
fn cleanup_choice(store: Vec<Value>, named: &[String]) -> Result<Vec<Value>> {
    const AT_ONCE: usize = 25;
    let may_go = |p: &Value| p["verdict"] == "removable";
    for n in named {
        let known = store
            .iter()
            .find(|p| p["inf"].as_str().is_some_and(|i| i.eq_ignore_ascii_case(n)));
        match known {
            None => bail!("the device reports no driver package {n}"),
            Some(p) if !may_go(p) => bail!(
                "{n} stays on the device ({})",
                p["why"].as_str().unwrap_or("needed")
            ),
            _ => {}
        }
    }
    if named.len() > AT_ONCE {
        bail!("at most {AT_ONCE} packages at a time");
    }
    let chosen: Vec<Value> = store
        .iter()
        .filter(|p| may_go(p))
        .filter(|p| {
            named.is_empty()
                || named
                    .iter()
                    .any(|n| p["inf"].as_str().is_some_and(|i| i.eq_ignore_ascii_case(n)))
        })
        .take(AT_ONCE)
        .map(|p| json!({"inf": p["inf"], "original_name": p["original_name"], "version": p["version"]}))
        .collect();
    if chosen.is_empty() {
        bail!("the device needs all its driver packages");
    }
    Ok(chosen)
}

async fn drivers(ctx: &Ctx, cmd: DriversCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        DriversCmd::List { group, needed } => {
            let group = match group {
                Some(g) => Some(group_id(&c, &g).await?),
                None => None,
            };
            let q = params(&[("group_id", group), ("needed", flag(needed))]);
            let v = c.get("drivers", &q).await?;
            ctx.out.list(
                &v,
                Some("drivers"),
                &[
                    "driver.update_id",
                    "driver.title",
                    "driver.version",
                    "driver.driver_class",
                    "devices_needing",
                    "blocked",
                ],
            );
        }
        DriversCmd::Add {
            file,
            title,
            version,
            provider,
            class,
            hardware_ids,
            dry_run,
        } => {
            let b = c
                .upload(
                    "content",
                    &[],
                    &file,
                    "application/vnd.ms-cab-compressed",
                    &[],
                )
                .await?;
            let sha = b["sha256"]
                .as_str()
                .ok_or_else(|| anyhow!("the upload returned no sha256"))?;
            let read = c.post("drivers/inspect", &json!({ "sha256": sha })).await?;
            if dry_run {
                ctx.out.object(&read);
                return Ok(());
            }
            let body = driver_body(&read, title, version, provider, class, hardware_ids)?;
            let v = c.post("drivers/manual", &body).await?;
            ctx.out.object(&v);
        }
        DriversCmd::Approve {
            update_id,
            group,
            all_groups: _,
            action,
            reason,
        } => {
            let group = match group {
                Some(g) => Some(group_id(&c, &g).await?),
                None => None,
            };
            let v = c
                .post(
                    &format!("drivers/{}/approve", seg(&update_id)),
                    &json!({"group_id": group, "action": action, "reason": reason}),
                )
                .await?;
            ctx.out.object(&v);
        }
        DriversCmd::Blocks => {
            let v = c.get("drivers/blocks", &[]).await?;
            ctx.out.list(
                &v,
                Some("blocks"),
                &[
                    "id",
                    "platform",
                    "device_group_id",
                    "driver_class",
                    "provider",
                    "update_id",
                    "package",
                    "reason",
                ],
            );
        }
        DriversCmd::Block {
            update_id,
            platform,
            package,
            class,
            provider,
            all_drivers,
            group,
            all_groups: _,
            reason,
        } => {
            let group = match group {
                Some(g) => Some(group_id(&c, &g).await?),
                None => None,
            };
            let v = c
                .post(
                    "drivers/blocks",
                    &json!({"group_id": group, "update_id": update_id, "driver_class": class,
                            "provider": provider, "all_drivers": all_drivers, "reason": reason,
                            "platform": platform, "package": package}),
                )
                .await?;
            ctx.out.object(&v);
        }
        DriversCmd::Unblock { block_id } => {
            let v = c
                .delete(&format!("drivers/blocks/{}", seg(&block_id)))
                .await?;
            ctx.out.object(&v);
        }
        DriversCmd::Store { device_id, all } => {
            let mut store = driver_store(&c, &device_id).await?;
            if !all {
                store.retain(|p| p["verdict"] == "removable");
            }
            ctx.out.list(
                &json!({ "packages": store }),
                Some("packages"),
                &[
                    "inf",
                    "original_name",
                    "provider",
                    "class",
                    "version",
                    "date",
                    "size",
                    "verdict",
                    "why",
                    "devices",
                ],
            );
        }
        DriversCmd::Cleanup {
            device_id,
            packages,
            yes,
        } => {
            let store = driver_store(&c, &device_id).await?;
            let chosen = cleanup_choice(store.clone(), &packages)?;
            let mut what = format!("Removes {} driver package(s) from the device", chosen.len());
            let devices = cleanup_devices(&store, &chosen);
            if !devices.is_empty() {
                what.push_str(&format!(
                    " and Windows' record of {}, set up as new if plugged in again",
                    devices.join(", ")
                ));
            }
            confirm(yes, &what, "remove")?;
            let v = c
                .post(
                    &format!("devices/{}/driver-cleanup", seg(&device_id)),
                    &json!({ "packages": chosen }),
                )
                .await?;
            ctx.out.object(&v);
        }
        DriversCmd::Packages { platform, group } => {
            let mut q = vec![("platform".to_string(), platform)];
            if let Some(g) = group {
                q.push(("group_id".to_string(), group_id(&c, &g).await?));
            }
            let v = c.get("drivers/packages", &q).await?;
            ctx.out.list(
                &v,
                Some("packages"),
                &[
                    "package_id",
                    "version",
                    "feed_name",
                    "release",
                    "devices_needing",
                    "devices_keeping_own",
                    "feed_id",
                ],
            );
        }
        DriversCmd::PackageApprove {
            feed,
            package,
            version,
            group,
            all_groups: _,
            action,
            signed_for_secure_boot,
            reason,
        } => {
            let group = match group {
                Some(g) => Some(group_id(&c, &g).await?),
                None => None,
            };
            let v = c
                .post(
                    "drivers/packages/approve",
                    &json!({"feed_id": feed, "package_id": package, "version": version,
                            "group_id": group, "action": action,
                            "signed_for_secure_boot": signed_for_secure_boot, "reason": reason}),
                )
                .await?;
            ctx.out.object(&v);
        }
        DriversCmd::Links => {
            let v = c.get("drivers/packages/links", &[]).await?;
            ctx.out.list(
                &v,
                Some("links"),
                &["id", "platform", "package_id", "hardware_id", "feed_id"],
            );
        }
        DriversCmd::Link {
            platform,
            feed,
            package,
            hardware_id,
        } => {
            let v = c
                .post(
                    "drivers/packages/links",
                    &json!({"platform": platform, "feed_id": feed, "package_id": package,
                            "hardware_id": hardware_id}),
                )
                .await?;
            ctx.out.object(&v);
        }
        DriversCmd::Unlink { link_id } => {
            let v = c
                .delete(&format!("drivers/packages/links/{}", seg(&link_id)))
                .await?;
            ctx.out.object(&v);
        }
        DriversCmd::Remove { update_id, yes } => {
            confirm(yes, &format!("Remove driver {update_id}"), "remove")?;
            let v = c.delete(&format!("drivers/{}", seg(&update_id))).await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}

/// The `drivers/manual` request: what the server read from the package, with the options given on
/// the command line in its place.
fn driver_body(
    read: &Value,
    title: Option<String>,
    version: Option<String>,
    provider: Option<String>,
    class: Option<String>,
    hardware_ids: Vec<String>,
) -> Result<Value> {
    let p = &read["package"];
    let pick =
        |given: Option<String>, key: &str| given.map_or_else(|| p[key].clone(), |g| json!(g));
    let title = pick(title, "title");
    let version = pick(version, "version");
    let ids = if hardware_ids.is_empty() {
        p["hardware_ids"].clone()
    } else {
        json!(hardware_ids)
    };
    if title.as_str().unwrap_or_default().is_empty() {
        bail!("the package names no title: add --title");
    }
    if version.as_str().unwrap_or_default().is_empty() {
        bail!("the package names no version: add --version");
    }
    if ids.as_array().is_none_or(|a| a.is_empty()) {
        bail!("the package lists no hardware IDs: add --hardware-id");
    }
    // The date belongs to the version the package names.
    let date = if version == p["version"] {
        p["date"].clone()
    } else {
        Value::Null
    };
    Ok(json!({
        "sha256": read["sha256"],
        "title": title,
        "version": version,
        "version_date": date,
        "hardware_ids": ids,
        "provider": pick(provider, "provider"),
        "driver_class": pick(class, "class"),
        "architectures": p["architectures"],
    }))
}

#[cfg(test)]
mod driver_tests {
    use super::*;

    #[test]
    fn options_replace_what_the_package_says() {
        let read = json!({"sha256": "ab", "package": {"title": "Intel Net driver", "version": "1.2",
            "date": "2026-02-08", "provider": "Intel", "class": "Net",
            "architectures": ["AMD64"], "hardware_ids": ["PCI\\VEN_8086"]}});
        let b = driver_body(&read, None, None, None, None, vec![]).unwrap();
        assert_eq!(b["title"], "Intel Net driver");
        assert_eq!(b["version_date"], "2026-02-08");
        assert_eq!(b["driver_class"], "Net");
        let b = driver_body(
            &read,
            None,
            Some("1.3".into()),
            None,
            None,
            vec!["X".into()],
        )
        .unwrap();
        assert_eq!(b["version"], "1.3");
        assert!(b["version_date"].is_null());
        assert_eq!(b["hardware_ids"], json!(["X"]));
        let empty = json!({"package": {"title": "a", "version": "1", "hardware_ids": []}});
        let e = driver_body(&empty, None, None, None, None, vec![]).unwrap_err();
        assert!(e.to_string().contains("--hardware-id"));
    }
}

// ---- network boot ----------------------------------------------------------------------------

async fn boot(ctx: &Ctx, cmd: BootCmd) -> Result<()> {
    let c = ctx.client()?;
    let v = match cmd {
        BootCmd::Images => {
            let v = c.get("boot/images", &[]).await?;
            {
                ctx.out.list(
                    &v,
                    None,
                    &["id", "name", "os_family", "version", "size", "created_at"],
                );
                return Ok(());
            }
        }
        BootCmd::AddImage {
            name,
            sha256,
            os_family,
            version,
            kernel_path,
            initrd_path,
        } => {
            c.post(
                "boot/images",
                &json!({"name": name, "sha256": sha256, "os_family": os_family, "version": version,
                        "kernel_path": kernel_path, "initrd_path": initrd_path}),
            )
            .await?
        }
        BootCmd::Folder => {
            let v = c.get("boot/folder", &[]).await?;
            if v["configured"] == false {
                bail!("the server has no boot image folder (MDM_BOOT_IMAGE_DIR)");
            }
            if let Some(e) = v["error"].as_str() {
                bail!("the server can't read its boot image folder: {e}");
            }
            ctx.out.list(
                &v["files"],
                None,
                &["path", "size", "os_family", "last.status", "last.error"],
            );
            return Ok(());
        }
        BootCmd::AddFromFolder {
            path,
            name,
            os_family,
        } => {
            c.post(
                "boot/folder",
                &json!({"path": path, "name": name, "os_family": os_family}),
            )
            .await?
        }
        BootCmd::RetireImage { id } => c.delete(&format!("boot/images/{}", seg(&id))).await?,
        BootCmd::Profiles => {
            let v = c.get("boot/profiles", &[]).await?;
            {
                ctx.out.list(
                    &v,
                    None,
                    &["id", "name", "image_id", "device_group_id", "retired_at"],
                );
                return Ok(());
            }
        }
        BootCmd::AddProfile { file } => c.post("boot/profiles", &json_file(&file)?).await?,
        BootCmd::UpdateProfile { id, file } => {
            c.call(
                Method::PUT,
                &format!("boot/profiles/{}", seg(&id)),
                &[],
                Some(&json_file(&file)?),
            )
            .await?
        }
        BootCmd::RetireProfile { id } => c.delete(&format!("boot/profiles/{}", seg(&id))).await?,
        BootCmd::Hosts => {
            let v = c.get("boot/hosts", &[]).await?;
            {
                ctx.out.list(
                    &v,
                    None,
                    &[
                        "id",
                        "hostname",
                        "serial",
                        "macs",
                        "product",
                        "registered",
                        "profile_id",
                    ],
                );
                return Ok(());
            }
        }
        BootCmd::AddHost {
            serial,
            smbios_uuid,
            macs,
            profile,
            hostname,
        } => {
            let profile = match profile {
                Some(p) => Some(profile_id(&c, &p).await?),
                None => None,
            };
            c.post(
                "boot/hosts",
                &json!({"serial": serial, "smbios_uuid": smbios_uuid, "macs": macs,
                        "profile_id": profile, "hostname": hostname}),
            )
            .await?
        }
        BootCmd::ImportHosts {
            file,
            profile,
            dry_run,
        } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let mut machines = machines_from_csv(&text)?;
            // Names are looked up once each; an unknown one stops the import before it starts.
            let mut ids: std::collections::HashMap<String, String> = Default::default();
            for m in &mut machines {
                let named = m
                    .remove("profile")
                    .and_then(|v| v.as_str().map(String::from));
                if let Some(p) = named.or_else(|| profile.clone()) {
                    if !ids.contains_key(&p) {
                        let id = profile_id(&c, &p).await?;
                        ids.insert(p.clone(), id);
                    }
                    m.insert("profile_id".into(), json!(ids[&p]));
                }
            }
            let v = c
                .post(
                    "boot/hosts/import",
                    &json!({"machines": machines, "dry_run": dry_run}),
                )
                .await?;
            eprintln!(
                "{} {}, {} already registered, {} enrolled, {} not valid",
                v["registered"],
                if dry_run { "to register" } else { "registered" },
                v["existing"],
                v["enrolled"],
                v["invalid"]
            );
            ctx.out.list(&v, Some("rows"), &["row", "result", "error"]);
            // A script must notice machines that were left out.
            if v["invalid"].as_u64().unwrap_or(0) > 0 {
                bail!("{} row(s) not valid; see `error`", v["invalid"]);
            }
            return Ok(());
        }
        BootCmd::AssignProfile {
            profile,
            clear: _,
            hosts,
            devices,
        } => {
            let profile = match profile {
                Some(p) => Some(profile_id(&c, &p).await?),
                None => None,
            };
            let v = c
                .post(
                    "boot/hosts/assign",
                    &json!({"profile_id": profile, "host_ids": hosts, "device_ids": devices}),
                )
                .await?;
            // A script must notice machines that were left out.
            let refused = v["refused"].as_array().map_or(0, Vec::len);
            if refused > 0 {
                ctx.out.object(&v);
                bail!("{refused} machine(s) refused; see `refused`");
            }
            v
        }
        BootCmd::DeleteHost { id } => c.delete(&format!("boot/hosts/{}", seg(&id))).await?,
        BootCmd::Pairings => {
            let v = c.get("boot/pairings", &[]).await?;
            {
                ctx.out.list(
                    &v,
                    None,
                    &[
                        "id",
                        "status",
                        "kind",
                        "client_ip",
                        "hostname",
                        "created_at",
                    ],
                );
                return Ok(());
            }
        }
        BootCmd::Approve {
            id,
            number,
            profile,
            hostname,
        } => {
            let profile = match profile {
                Some(p) => Some(profile_id(&c, &p).await?),
                None => None,
            };
            c.post(
                &format!("boot/pairings/{}/approve", seg(&id)),
                &json!({"number": number, "profile_id": profile, "hostname": hostname}),
            )
            .await?
        }
        BootCmd::Reject { id } => {
            c.post(&format!("boot/pairings/{}/reject", seg(&id)), &json!({}))
                .await?
        }
        BootCmd::Codes => {
            let v = c.get("boot/codes", &[]).await?;
            {
                ctx.out.list(
                    &v,
                    None,
                    &[
                        "id",
                        "description",
                        "profile_id",
                        "use_count",
                        "max_uses",
                        "expires_at",
                        "revoked_at",
                    ],
                );
                return Ok(());
            }
        }
        BootCmd::AddCode {
            profile,
            description,
            max_uses,
            hours,
        } => {
            let pid = profile_id(&c, &profile).await?;
            let v = c
                .post(
                    "boot/codes",
                    &json!({"profile_id": pid, "description": description, "max_uses": max_uses, "hours": hours}),
                )
                .await?;
            if ctx.out.format != Format::Json {
                eprintln!("The code is shown only now.");
            }
            v
        }
        BootCmd::RevokeCode { id } => c.delete(&format!("boot/codes/{}", seg(&id))).await?,
        BootCmd::Sessions => {
            let v = c.get("boot/sessions", &[]).await?;
            {
                ctx.out
                    .list(&v, None, &["id", "kind", "status", "host_id", "created_at"]);
                return Ok(());
            }
        }
        BootCmd::Session { id } => c.get(&format!("boot/sessions/{}", seg(&id)), &[]).await?,
        BootCmd::CancelSession { id } => {
            c.post(&format!("boot/sessions/{}/cancel", seg(&id)), &json!({}))
                .await?
        }
    };
    ctx.out.object(&v);
    Ok(())
}

// ---- people ----------------------------------------------------------------------------------

const USER_FIELDS: &[&str] = &[
    "username",
    "display_name",
    "email",
    "department",
    "employee_id",
    "notes",
];

fn user_body(f: UserFields) -> Value {
    let mut b = json!({});
    for (k, v) in [
        ("username", f.username),
        ("display_name", f.display_name),
        ("email", f.email),
        ("department", f.department),
        ("employee_id", f.employee_id),
        ("notes", f.notes),
    ] {
        if let Some(v) = v {
            b[k] = json!(v);
        }
    }
    b
}

/// CSV with a header row into the import body; headers are matched loosely
/// ("Display name" = display_name), unknown columns are ignored.
fn users_from_csv(text: &str) -> Result<Value> {
    let rows = crate::csv::parse(text).map_err(|e| anyhow!(e))?;
    let Some((head, body)) = rows.split_first() else {
        bail!("the file is empty");
    };
    let cols: Vec<Option<&str>> = head
        .iter()
        .map(|h| {
            let k = h.trim().to_ascii_lowercase().replace([' ', '-'], "_");
            let k = match k.as_str() {
                "user" | "login" | "user_name" => "username".to_string(),
                "name" | "display" | "full_name" => "display_name".to_string(),
                "e_mail" | "mail" => "email".to_string(),
                "employee" | "employee_number" => "employee_id".to_string(),
                _ => k,
            };
            USER_FIELDS.iter().copied().find(|f| *f == k)
        })
        .collect();
    if !cols.contains(&Some("username")) {
        bail!("the header row needs a username column");
    }
    let users: Vec<Value> = body
        .iter()
        .map(|r| {
            let mut u = Map::new();
            for (i, c) in cols.iter().enumerate() {
                if let (Some(k), Some(v)) = (c, r.get(i)) {
                    let v = v.trim();
                    if !v.is_empty() {
                        u.insert(k.to_string(), json!(v));
                    }
                }
            }
            Value::Object(u)
        })
        .collect();
    Ok(json!({ "users": users }))
}

/// CSV with a header row into the machines of `boot/hosts/import`; `profile` is still the name or
/// ID the file gives. MAC addresses may be written with `:`, `-`, `.` or nothing between.
fn machines_from_csv(text: &str) -> Result<Vec<Map<String, Value>>> {
    let rows = crate::csv::parse(text).map_err(|e| anyhow!(e))?;
    let Some((head, body)) = rows.split_first() else {
        bail!("the file is empty");
    };
    let cols: Vec<Option<&str>> = head
        .iter()
        .map(|h| {
            let k = h.trim().to_ascii_lowercase().replace([' ', '-'], "_");
            Some(match k.as_str() {
                "serial" | "serial_number" | "service_tag" => "serial",
                "uuid" | "smbios_uuid" | "system_uuid" => "smbios_uuid",
                "mac" | "macs" | "mac_address" | "mac_addresses" => "macs",
                "profile" | "boot_profile" | "install_profile" => "profile",
                "hostname" | "host_name" | "computer_name" | "name" => "hostname",
                _ => return None,
            })
        })
        .collect();
    if !["serial", "smbios_uuid", "macs"]
        .iter()
        .any(|k| cols.contains(&Some(k)))
    {
        bail!("the header row needs a serial, uuid or mac column");
    }
    let mac = |s: &str| {
        let hex: String = s.chars().filter(|c| !":-.".contains(*c)).collect();
        if hex.len() == 12 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            let pairs: Vec<&str> = (0..6).map(|i| &hex[i * 2..i * 2 + 2]).collect();
            pairs.join(":").to_ascii_lowercase()
        } else {
            s.to_string()
        }
    };
    Ok(body
        .iter()
        .map(|r| {
            let mut m = Map::new();
            for (k, v) in cols.iter().zip(r) {
                let (Some(k), v) = (k, v.trim()) else {
                    continue;
                };
                if *k == "macs" {
                    let macs: Vec<String> = v
                        .split([';', '|', ' '])
                        .filter(|s| !s.is_empty())
                        .map(mac)
                        .collect();
                    m.insert("macs".into(), json!(macs));
                } else if !v.is_empty() {
                    m.insert(k.to_string(), json!(v));
                }
            }
            m
        })
        .collect())
}

async fn users(ctx: &Ctx, cmd: UsersCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        UsersCmd::List {
            search,
            hide_disabled,
            paging,
        } => {
            let q = params(&[("q", search), ("hide_disabled", flag(hide_disabled))]);
            let v = paged(&c, "end-users", q, &paging).await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "username",
                    "display_name",
                    "email",
                    "department",
                    "device_count",
                    "disabled_at",
                ],
            );
        }
        UsersCmd::Get { user } => {
            let id = end_user_id(&c, &user).await?;
            let v = c.get(&format!("end-users/{}", seg(&id)), &[]).await?;
            ctx.out.object(&v);
        }
        UsersCmd::Create(f) => {
            if f.username.is_none() {
                bail!("--username is required");
            }
            let v = c.post("end-users", &user_body(f)).await?;
            ctx.out.object(&v);
        }
        UsersCmd::Update {
            user,
            fields,
            disabled,
        } => {
            let id = end_user_id(&c, &user).await?;
            let mut b = user_body(fields);
            if let Some(d) = disabled {
                b["disabled"] = json!(d);
            }
            let v = c
                .call(
                    Method::PATCH,
                    &format!("end-users/{}", seg(&id)),
                    &[],
                    Some(&b),
                )
                .await?;
            ctx.out.object(&v);
        }
        UsersCmd::Delete { user, yes } => {
            let id = end_user_id(&c, &user).await?;
            confirm(yes, &format!("Delete device user {user}"), "delete")?;
            let v = c.delete(&format!("end-users/{}", seg(&id))).await?;
            ctx.out.object(&v);
        }
        UsersCmd::Import { file } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let v = c.post("end-users/import", &users_from_csv(&text)?).await?;
            ctx.out
                .list(&v, Some("rows"), &["row", "username", "result", "error"]);
        }
    }
    Ok(())
}

/// `{"max_mb": n}` or `{"max_mb": null}`.
fn limit_body(mb: Option<i32>, clear: bool) -> Result<Value> {
    match (mb, clear) {
        (Some(m), _) if !(0..=1024).contains(&m) => bail!("--mb must be 0-1024"),
        (Some(m), _) => Ok(json!({ "max_mb": m })),
        (None, true) => Ok(json!({ "max_mb": null })),
        (None, false) => bail!("give --mb or --clear"),
    }
}

async fn user_sync(ctx: &Ctx, cmd: UserSyncCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        UserSyncCmd::List => {
            let v = c.get("user-sync", &[]).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "username",
                    "display_name",
                    "has_vault",
                    "items",
                    "bytes",
                    "devices",
                    "last_sync_at",
                    "user_sync_max_mb",
                ],
            );
        }
        UserSyncCmd::Get { user } => {
            let id = end_user_id(&c, &user).await?;
            let v = c
                .get(&format!("end-users/{}/user-sync", seg(&id)), &[])
                .await?;
            ctx.out.object(&v);
        }
        UserSyncCmd::Limit { user, mb, clear } => {
            let b = limit_body(mb, clear)?;
            let id = end_user_id(&c, &user).await?;
            let v = c
                .call(
                    Method::PUT,
                    &format!("end-users/{}/user-sync/limit", seg(&id)),
                    &[],
                    Some(&b),
                )
                .await?;
            ctx.out.object(&v);
        }
        UserSyncCmd::GroupLimit { group, mb, clear } => {
            let b = limit_body(mb, clear)?;
            let id = group_id(&c, &group).await?;
            let v = c
                .call(
                    Method::PUT,
                    &format!("device-groups/{}/user-sync/limit", seg(&id)),
                    &[],
                    Some(&b),
                )
                .await?;
            ctx.out.object(&v);
        }
        UserSyncCmd::LinkCode { user } => {
            let id = end_user_id(&c, &user).await?;
            let v = c
                .post(
                    &format!("end-users/{}/user-sync/link-codes", seg(&id)),
                    &json!({}),
                )
                .await?;
            ctx.out.object(&v);
        }
        UserSyncCmd::Reset { user, yes } => {
            let id = end_user_id(&c, &user).await?;
            confirm(
                yes,
                &format!("Delete all synced data of {user} (it can't be read back)"),
                "reset",
            )?;
            let v = c
                .delete(&format!("end-users/{}/user-sync", seg(&id)))
                .await?;
            ctx.out.object(&v);
        }
        UserSyncCmd::Links { device } => {
            let v = c
                .get(&format!("devices/{}/user-sync/links", seg(&device)), &[])
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "os_account",
                    "username",
                    "linked_by",
                    "linked_at",
                    "last_sync_at",
                ],
            );
        }
        UserSyncCmd::Link {
            device,
            account,
            user,
        } => {
            let id = end_user_id(&c, &user).await?;
            let v = c
                .post(
                    &format!("devices/{}/user-sync/links", seg(&device)),
                    &json!({ "os_account": account, "end_user_id": id }),
                )
                .await?;
            ctx.out.object(&v);
        }
        UserSyncCmd::Unlink { device, account } => {
            let v = c
                .call(
                    Method::DELETE,
                    &format!("devices/{}/user-sync/links", seg(&device)),
                    &[("os_account".into(), account)],
                    None,
                )
                .await?;
            ctx.out.object(&v);
        }
        UserSyncCmd::Apps => {
            let v = c.get("user-sync/apps", &[]).await?;
            ctx.out
                .list(&v, Some("items"), &["id", "name", "version", "source"]);
        }
        UserSyncCmd::App { id } => {
            let v = c.get(&format!("user-sync/apps/{}", seg(&id)), &[]).await?;
            ctx.out.object(&v);
        }
        UserSyncCmd::AppUpload { file } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let body: Value = serde_json::from_str(&text)
                .with_context(|| format!("{} isn't JSON", file.display()))?;
            let v = c.post("user-sync/apps", &body).await?;
            ctx.out.object(&v);
        }
        UserSyncCmd::AppRemove { id, yes } => {
            confirm(
                yes,
                &format!("Remove the uploaded app definition {id}"),
                "remove",
            )?;
            let v = c.delete(&format!("user-sync/apps/{}", seg(&id))).await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}

fn new_password(stdin: bool) -> Result<String> {
    if stdin {
        return read_stdin_line();
    }
    let a = prompt_secret("New password")?;
    let b = prompt_secret("Again")?;
    if a != b {
        bail!("the passwords differ");
    }
    Ok(a)
}

async fn admins(ctx: &Ctx, cmd: AdminsCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        AdminsCmd::List => {
            let v = c.get("users", &[]).await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "username",
                    "display",
                    "role",
                    "disabled_at",
                    "last_login_at",
                ],
            );
        }
        AdminsCmd::Create {
            username,
            role,
            display,
            groups,
            require_security_key,
            password_stdin,
        } => {
            let mut ids = Vec::new();
            for g in groups {
                ids.push(group_id(&c, &g).await?);
            }
            let password = new_password(password_stdin)?;
            let v = c
                .post(
                    "users",
                    &json!({"username": username, "role": role, "display": display, "password": password,
                            "device_group_ids": if ids.is_empty() { Value::Null } else { json!(ids) },
                            "require_phishing_resistant": require_security_key}),
                )
                .await?;
            ctx.out.object(&v);
            note_second_owner(&v);
        }
        AdminsCmd::Reset {
            id,
            password,
            password_stdin,
            disabled,
        } => {
            let mut b = json!({});
            if password || password_stdin {
                b["password"] = json!(new_password(password_stdin)?);
            }
            if let Some(d) = disabled {
                b["disabled"] = json!(d);
            }
            if b.as_object().is_some_and(Map::is_empty) {
                bail!("nothing to change: give --password or --disabled");
            }
            let v = c.post(&format!("users/{}/reset", seg(&id)), &b).await?;
            ctx.out.object(&v);
            note_second_owner(&v);
        }
    }
    Ok(())
}

/// `start` with `add` put in and `remove` taken out.
fn edit_permissions(start: &Value, add: Vec<String>, remove: &[String]) -> Vec<String> {
    let mut p: Vec<String> = start
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str().map(String::from))
        .collect();
    p.extend(add);
    p.retain(|x| !remove.contains(x));
    p.sort();
    p.dedup();
    p
}

async fn roles(ctx: &Ctx, cmd: RolesCmd) -> Result<()> {
    let c = ctx.client()?;
    let path = |key: &str| format!("roles/{}", seg(key));
    match cmd {
        RolesCmd::List => {
            let v = c.get("roles", &[]).await?;
            ctx.out
                .list(&v, None, &["key", "name", "built_in", "description"]);
        }
        RolesCmd::Show { key } => ctx.out.object(&c.get(&path(&key), &[]).await?),
        RolesCmd::Rights => {
            let v = c.get("me/roles", &[]).await?;
            ctx.out.list(&v, None, &["key", "name", "permissions"]);
        }
        RolesCmd::Create {
            name,
            copy,
            add,
            remove,
            description,
        } => {
            let mut start = json!([]);
            if let Some(from) = &copy {
                let r = c.get(&path(from), &[]).await?;
                let all = c.get("permissions", &[]).await?;
                let held = r["permissions"].as_array().cloned().unwrap_or_default();
                start = all
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|p| p["assignable"] == true)
                    .map(|p| p["permission"].clone())
                    .filter(|p| held.contains(p) || held.contains(&json!("*")))
                    .collect();
            }
            let v = c
                .post(
                    "roles",
                    &json!({"name": name, "description": description.unwrap_or_default(),
                            "based_on": copy, "permissions": edit_permissions(&start, add, &remove)}),
                )
                .await?;
            ctx.out.object(&v);
            note_second_owner(&v);
        }
        RolesCmd::Edit {
            key,
            name,
            description,
            add,
            remove,
        } => {
            let mut b = json!({});
            if let Some(n) = name {
                b["name"] = json!(n);
            }
            if let Some(d) = description {
                b["description"] = json!(d);
            }
            if !add.is_empty() || !remove.is_empty() {
                let r = c.get(&path(&key), &[]).await?;
                b["permissions"] = json!(edit_permissions(&r["permissions"], add, &remove));
            }
            if b.as_object().is_some_and(Map::is_empty) {
                bail!("nothing to change: give --name, --description, --add or --remove");
            }
            let v = c.patch(&path(&key), &b).await?;
            ctx.out.object(&v);
            note_second_owner(&v);
        }
        RolesCmd::Delete { key, yes } => {
            confirm(yes, &format!("Delete the role {key}"), "delete")?;
            let v = c.delete(&path(&key)).await?;
            ctx.out.object(&v);
            note_second_owner(&v);
        }
        RolesCmd::History { key } => {
            let v = c.get(&format!("{}/history", path(&key)), &[]).await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "version",
                    "action",
                    "name",
                    "permissions",
                    "changed_by",
                    "changed_at",
                ],
            );
        }
        RolesCmd::Requests { open } => {
            let v = c
                .get("role-requests", &params(&[("open", flag(open))]))
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "id",
                    "operation",
                    "target",
                    "requested_by",
                    "expires_at",
                    "status",
                ],
            );
        }
        RolesCmd::Approve { id, yes } => {
            let open = c
                .get("role-requests", &params(&[("open", flag(true))]))
                .await?;
            let r = open["items"]
                .as_array()
                .and_then(|a| a.iter().find(|r| r["id"] == id.as_str()))
                .context("no such request waits")?;
            // What is approved is what is shown here: the digest names it.
            if !yes {
                ctx.out.object(r);
            }
            confirm(yes, "Make this change now", "approve")?;
            let v = c
                .post(
                    &format!("role-requests/{}/approve", seg(&id)),
                    &json!({"digest": r["digest"]}),
                )
                .await?;
            ctx.out.object(&v);
        }
        RolesCmd::Deny { id } => {
            let v = c
                .post(&format!("role-requests/{}/deny", seg(&id)), &json!({}))
                .await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}

async fn tokens(ctx: &Ctx, cmd: TokensCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        TokensCmd::List => {
            let v = c.get("api-tokens", &[]).await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "name",
                    "role",
                    "expires_at",
                    "last_used_at",
                    "revoked_at",
                    "created_by",
                ],
            );
        }
        TokensCmd::Create {
            name,
            role,
            groups,
            ttl_days,
        } => {
            let mut ids = Vec::new();
            for g in groups {
                ids.push(group_id(&c, &g).await?);
            }
            let v = c
                .post(
                    "api-tokens",
                    &json!({"name": name, "role": role, "ttl_days": ttl_days,
                            "device_group_ids": if ids.is_empty() { Value::Null } else { json!(ids) }}),
                )
                .await?;
            show_secret(ctx, &v, "API token");
            note_second_owner(&v);
        }
        TokensCmd::Revoke { id } => {
            let v = c.delete(&format!("api-tokens/{}", seg(&id))).await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}

async fn admin_access(ctx: &Ctx, cmd: AdminAccessCmd) -> Result<()> {
    let c = ctx.client()?;
    let v = match cmd {
        AdminAccessCmd::List => {
            let v = c.get("admin-access", &[]).await?;
            {
                ctx.out.list(
                    &v,
                    None,
                    &[
                        "id",
                        "device_id",
                        "account",
                        "minutes",
                        "status",
                        "requested_at",
                        "reason",
                    ],
                );
                return Ok(());
            }
        }
        AdminAccessCmd::Approve { id } => {
            c.post(&format!("admin-access/{}/approve", seg(&id)), &json!({}))
                .await?
        }
        AdminAccessCmd::Deny { id } => {
            c.post(&format!("admin-access/{}/deny", seg(&id)), &json!({}))
                .await?
        }
        AdminAccessCmd::Revoke { id } => {
            c.post(&format!("admin-access/{}/revoke", seg(&id)), &json!({}))
                .await?
        }
        AdminAccessCmd::Grant {
            device,
            account,
            minutes,
            reason,
        } => {
            c.post(
                &format!("devices/{}/admin-access", seg(&device)),
                &json!({"account": account, "minutes": minutes, "reason": reason}),
            )
            .await?
        }
    };
    ctx.out.object(&v);
    Ok(())
}

async fn scripts(ctx: &Ctx, cmd: ScriptsCmd) -> Result<()> {
    let c = ctx.client()?;
    let target = |t: &ScriptTarget| -> Value {
        match (&t.device, &t.group) {
            (Some(d), _) => json!({"device_id": d}),
            (None, Some(g)) => json!({"group_id": g}),
            (None, None) => json!({}),
        }
    };
    let v = match cmd {
        ScriptsCmd::List { adhoc, archived } => {
            let q = vec![
                ("adhoc".to_string(), adhoc.to_string()),
                ("archived".to_string(), archived.to_string()),
            ];
            let v = c.get("scripts", &q).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "id",
                    "name",
                    "platform",
                    "kind",
                    "approved_version",
                    "latest_version",
                    "created_by",
                ],
            );
            return Ok(());
        }
        ScriptsCmd::Show { id } => c.get(&format!("scripts/{}", seg(&id)), &[]).await?,
        ScriptsCmd::Body { id, version } => {
            let v = c
                .get(&format!("scripts/{}/versions/{version}", seg(&id)), &[])
                .await?;
            if ctx.out.format != Format::Json {
                print!("{}", v["body"].as_str().unwrap_or_default());
                return Ok(());
            }
            v
        }
        ScriptsCmd::Create {
            name,
            platform,
            description,
            version,
        } => {
            let mut b = version.body()?;
            b["name"] = json!(name);
            b["platform"] = json!(platform);
            if let Some(d) = description {
                b["description"] = json!(d);
            }
            c.post("scripts", &b).await?
        }
        ScriptsCmd::Version { id, version } => {
            c.post(&format!("scripts/{}/versions", seg(&id)), &version.body()?)
                .await?
        }
        ScriptsCmd::Pending => {
            let v = c.get("scripts/pending-approvals", &[]).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "script.id",
                    "script.name",
                    "version.version",
                    "version.created_by",
                    "version.created_at",
                    "version.note",
                ],
            );
            return Ok(());
        }
        ScriptsCmd::Approve { id, version, note } => {
            c.post(
                &format!("scripts/{}/versions/{version}/approve", seg(&id)),
                &json!({"note": note}),
            )
            .await?
        }
        ScriptsCmd::Reject { id, version, note } => {
            c.post(
                &format!("scripts/{}/versions/{version}/reject", seg(&id)),
                &json!({"note": note}),
            )
            .await?
        }
        ScriptsCmd::Archive { id } => c.delete(&format!("scripts/{}", seg(&id))).await?,
        ScriptsCmd::Run {
            id,
            target: t,
            version,
            args,
            run_as,
            when_allowed,
        } => {
            let mut b = target(&t);
            if let Some(v) = version {
                b["version"] = json!(v);
            }
            if !args.is_empty() {
                b["args"] = json!(args);
            }
            if let Some(r) = run_as {
                b["run_as"] = json!(r);
            }
            b["when"] = json!(if when_allowed { "allowed" } else { "now" });
            c.post(&format!("scripts/{}/run", seg(&id)), &b).await?
        }
        ScriptsCmd::Command { target: t, version } => {
            let path = match (&t.device, &t.group) {
                (Some(d), _) => format!("devices/{}/run-command", seg(d)),
                (None, Some(g)) => format!("device-groups/{}/run-command", seg(g)),
                (None, None) => bail!("give --device or --group"),
            };
            c.post(&path, &version.body()?).await?
        }
        ScriptsCmd::Runs {
            device,
            script,
            job,
            state,
            limit,
        } => {
            let mut q = Vec::new();
            for (k, v) in [
                ("device_id", device),
                ("script_id", script),
                ("job_id", job),
                ("state", state),
            ] {
                if let Some(v) = v {
                    q.push((k.to_string(), v));
                }
            }
            if let Some(l) = limit {
                q.push(("limit".to_string(), l.to_string()));
            }
            let v = c.get("scripts/runs", &q).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "run_id",
                    "device_name",
                    "script_name",
                    "script_version",
                    "trigger",
                    "state",
                    "exit_code",
                    "queued_at",
                    "detail",
                ],
            );
            return Ok(());
        }
        ScriptsCmd::Output { run_id } => {
            let v = c
                .get(&format!("scripts/runs/{}", seg(&run_id)), &[])
                .await?;
            if ctx.out.format != Format::Json {
                let r = &v["run"];
                println!(
                    "{} on {}: {} (exit {})",
                    r["script_name"].as_str().unwrap_or("?"),
                    r["device_name"].as_str().unwrap_or("?"),
                    r["state"].as_str().unwrap_or("?"),
                    r["exit_code"]
                );
                if let Some(o) = v["stdout"].as_str() {
                    println!("--- stdout ---\n{o}");
                }
                if let Some(e) = v["stderr"].as_str() {
                    println!("--- stderr ---\n{e}");
                }
                if v.get("stdout").is_none() && v.get("output").is_none() {
                    println!("(your role can't see output)");
                }
                return Ok(());
            }
            v
        }
        ScriptsCmd::Cancel { run_id } => {
            c.post(&format!("scripts/runs/{}/cancel", seg(&run_id)), &json!({}))
                .await?
        }
    };
    ctx.out.object(&v);
    Ok(())
}

/// One row per file, folder or other rule of `GET /app-lists/{id}/files`.
fn approved_rows(v: &Value) -> Vec<Value> {
    let many = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let mut rows = vec![];
    for e in many(&v["items"]) {
        for f in many(&e["folders"]) {
            rows.push(
                json!({"app": e["name"], "approved_by": if f["whole"] == 0 { "app's folder, files by hash" } else { "app's folder" }, "what": f["path"],
                             "devices": f["devices"]}),
            );
        }
        for f in many(&e["files"]) {
            for b in many(&f["builds"]) {
                let by = match b["by"].as_str() {
                    Some(by) => by,
                    None if b["refused"] == true => "refused",
                    None => "NOT APPROVED",
                };
                rows.push(
                    json!({"app": e["name"], "approved_by": by, "what": f["path"],
                    "sha256": b["sha256"], "version": b["version"], "devices": b["devices"]}),
                );
            }
        }
        for r in many(&e["rules"]) {
            let kind = r["kind"].as_str().unwrap_or_default();
            if kind == "hash" {
                continue;
            }
            let what: Vec<&str> = [
                "publisher",
                "product",
                "file_name",
                "min_version",
                "package_family",
                "path",
                "package",
                "repo_key",
                "signing_cert_sha256",
            ]
            .iter()
            .filter_map(|k| r[*k].as_str())
            .collect();
            let what = if kind == "origin" && what.is_empty() {
                "installed by MyDM from the catalog".to_string()
            } else {
                what.join(" ")
            };
            let by = format!("rule: {} {kind}", e["action"].as_str().unwrap_or_default());
            rows.push(json!({"app": e["name"], "approved_by": by, "what": what}));
        }
    }
    rows
}

async fn app_lists(ctx: &Ctx, cmd: AppListsCmd) -> Result<()> {
    let c = ctx.client()?;
    let v = match cmd {
        AppListsCmd::List { platform } => {
            let q: Vec<(String, String)> = platform
                .map(|p| vec![("platform".into(), p)])
                .unwrap_or_default();
            let v = c.get("app-lists", &q).await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "name",
                    "platform",
                    "kind",
                    "entries",
                    "version",
                    "unpublished",
                ],
            );
            return Ok(());
        }
        AppListsCmd::Get { id } => c.get(&format!("app-lists/{}", seg(&id)), &[]).await?,
        AppListsCmd::Create {
            name,
            platform,
            kind,
        } => {
            c.post(
                "app-lists",
                &json!({"name": name, "platform": platform, "kind": kind}),
            )
            .await?
        }
        AppListsCmd::AddFromInventory { list, app } => {
            c.post(
                &format!("app-lists/{}/entries", seg(&list)),
                &json!({"app_key": app, "source": "inventory"}),
            )
            .await?
        }
        AppListsCmd::Add { list, rule, name } => {
            let rule: Value =
                serde_json::from_str(&rule).map_err(|e| anyhow::anyhow!("--match is JSON: {e}"))?;
            c.post(
                &format!("app-lists/{}/entries", seg(&list)),
                &json!({"match": rule, "name": name}),
            )
            .await?
        }
        AppListsCmd::Remove { list, entry } => {
            c.delete(&format!("app-lists/{}/entries/{}", seg(&list), seg(&entry)))
                .await?
        }
        AppListsCmd::Decide { list, state, keys } => {
            c.post(
                &format!("app-lists/{}/decisions", seg(&list)),
                &json!({"keys": keys, "state": state}),
            )
            .await?
        }
        AppListsCmd::Learn {
            list,
            devices,
            platform_percent,
            percent,
            days,
            scan_days,
            train_group,
            update_policies,
        } => {
            let mut rule = json!({"kind": "trace", "min_devices": devices, "min_percent": percent,
                                  "min_days": days, "update_policies": update_policies});
            if let Some(p) = platform_percent {
                rule["platform_percent"] = json!(p);
            }
            if let Some(d) = scan_days {
                rule["scan_days"] = json!(d);
            }
            if let Some(g) = train_group {
                rule["train_group"] = json!(g);
            }
            c.post(&format!("app-lists/{}/rules", seg(&list)), &rule)
                .await?
        }
        AppListsCmd::SelfUpdate { list, app } => {
            c.post(
                &format!("app-lists/{}/rules", seg(&list)),
                &json!({"kind": "self_update", "apps": app}),
            )
            .await?
        }
        AppListsCmd::Files { list } => {
            let v = c
                .get(&format!("app-lists/{}/files", seg(&list)), &[])
                .await?;
            ctx.out.list(
                &json!(approved_rows(&v)),
                None,
                &["app", "approved_by", "what", "version", "devices", "sha256"],
            );
            return Ok(());
        }
        AppListsCmd::Learnt { list } => {
            let v = c
                .get(&format!("app-lists/{}/learnt", seg(&list)), &[])
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &["id", "app_name", "version", "state", "devices", "reasons"],
            );
            return Ok(());
        }
        AppListsCmd::LearntDecide {
            list,
            version,
            state,
        } => {
            c.post(
                &format!("app-lists/{}/learnt/{}", seg(&list), seg(&version)),
                &json!({ "state": state }),
            )
            .await?
        }
        AppListsCmd::FilesDecide {
            list,
            app,
            state,
            sha256,
        } => {
            c.post(
                &format!("app-lists/{}/files", seg(&list)),
                &json!({"app_id": app, "files": sha256, "state": state}),
            )
            .await?
        }
        AppListsCmd::Publish { list, note } => {
            c.post(
                &format!("app-lists/{}/publish", seg(&list)),
                &json!({"note": note}),
            )
            .await?
        }
        AppListsCmd::Delete { id } => c.delete(&format!("app-lists/{}", seg(&id))).await?,
    };
    ctx.out.object(&v);
    Ok(())
}

async fn app_control(ctx: &Ctx, cmd: AppControlCmd) -> Result<()> {
    let c = ctx.client()?;
    let v = match cmd {
        AppControlCmd::Catalog { platform, q } => {
            let mut query = vec![];
            if let Some(p) = platform {
                query.push(("platform".to_string(), p));
            }
            if let Some(q) = q {
                query.push(("q".to_string(), q));
            }
            let v = c.get("app-control/catalog", &query).await?;
            ctx.out.list(&v, None, &["source", "name", "platform", "devices", "app_key", "key"]);
            return Ok(());
        }
        AppControlCmd::Suggest { list, days } => {
            let v = c
                .get("app-control/suggest", &[("list_id".into(), list), ("days".into(), days.to_string())])
                .await?;
            ctx.out.list(&v, Some("suggestions"), &["name", "devices", "runs", "state", "auto", "flags", "key"]);
            return Ok(());
        }
        AppControlCmd::Replay { list, days, draft } => {
            let mut q = vec![("list_id".to_string(), list), ("days".to_string(), days.to_string())];
            if draft {
                q.push(("draft".into(), "true".into()));
            }
            c.get("app-control/replay", &q).await?
        }
        AppControlCmd::Events { device, kind } => {
            let mut q = vec![];
            if let Some(d) = device {
                q.push(("device_id".to_string(), d));
            }
            if let Some(k) = kind {
                q.push(("kind".to_string(), k));
            }
            let v = c.get("app-control/events", &q).await?;
            ctx.out.list(&v, None, &["at", "hostname", "kind", "count", "user_name", "mechanism", "program"]);
            return Ok(());
        }
        AppControlCmd::Requests { all } => {
            let v = c.get("app-control/requests", &[("open".into(), (!all).to_string())]).await?;
            ctx.out.list(&v, None, &["id", "hostname", "status", "minutes", "user_name", "reason", "program"]);
            return Ok(());
        }
        AppControlCmd::Approve { id, minutes, add_to_list } => {
            c.post(
                &format!("app-control/requests/{}/approve", seg(&id)),
                &json!({"minutes": minutes, "add_to_list": add_to_list, "publish": add_to_list.is_some()}),
            )
            .await?
        }
        AppControlCmd::Deny { id, note } => {
            c.post(&format!("app-control/requests/{}/deny", seg(&id)), &json!({"note": note})).await?
        }
        AppControlCmd::Train { device, duration, stop, note } => {
            if stop {
                c.delete(&format!("devices/{}/app-control/training", seg(&device))).await?
            } else {
                let minutes = duration.as_deref().map(minutes_of).transpose()?;
                c.post(
                    &format!("devices/{}/app-control/training", seg(&device)),
                    &json!({"minutes": minutes, "note": note}),
                )
                .await?
            }
        }
        AppControlCmd::Suspend { device, duration } => {
            c.post(
                &format!("devices/{}/app-control/suspend", seg(&device)),
                &json!({"minutes": minutes_of(&duration)?}),
            )
            .await?
        }
    };
    ctx.out.object(&v);
    Ok(())
}

async fn usb(ctx: &Ctx, cmd: UsbCmd) -> Result<()> {
    let c = ctx.client()?;
    let v = match cmd {
        UsbCmd::Events {
            device,
            kind,
            usb_id,
        } => {
            let mut q = vec![];
            if let Some(d) = device {
                q.push(("device_id".to_string(), d));
            }
            if let Some(k) = kind {
                q.push(("kind".to_string(), k));
            }
            if let Some(u) = usb_id {
                q.push(("usb_id".to_string(), u));
            }
            let v = c.get("usb/events", &q).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "at",
                    "hostname",
                    "kind",
                    "usb_id",
                    "serial",
                    "count",
                    "user_name",
                    "rule",
                ],
            );
            return Ok(());
        }
        UsbCmd::Models { days } => {
            let v = c
                .get("usb/models", &[("days".into(), days.to_string())])
                .await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "usb_id",
                    "name",
                    "devices",
                    "blocked",
                    "would_block",
                    "last_seen",
                ],
            );
            return Ok(());
        }
        UsbCmd::Requests { all } => {
            let v = c
                .get("usb/requests", &[("open".into(), (!all).to_string())])
                .await?;
            ctx.out.list(
                &v,
                None,
                &[
                    "id",
                    "hostname",
                    "status",
                    "usb_id",
                    "serial",
                    "minutes",
                    "user_name",
                    "reason",
                ],
            );
            return Ok(());
        }
        UsbCmd::Approve {
            id,
            duration,
            any_serial,
            note,
        } => {
            let minutes = duration.as_deref().map(minutes_of).transpose()?;
            c.post(
                &format!("usb/requests/{}/approve", seg(&id)),
                &json!({"minutes": minutes, "any_serial": any_serial, "note": note}),
            )
            .await?
        }
        UsbCmd::Deny { id, note } => {
            c.post(
                &format!("usb/requests/{}/deny", seg(&id)),
                &json!({"note": note}),
            )
            .await?
        }
        UsbCmd::Allow {
            device,
            usb_id,
            serial,
            duration,
            reason,
        } => {
            let (vendor, product) = usb_id
                .split_once(':')
                .ok_or_else(|| anyhow!("{usb_id:?}: write the IDs as vvvv:pppp"))?;
            c.post(
                &format!("devices/{}/usb/allow", seg(&device)),
                &json!({"match": {"vendor_id": vendor, "product_id": product, "serial": serial},
                        "minutes": minutes_of(&duration)?, "reason": reason}),
            )
            .await?
        }
        UsbCmd::Suspend {
            device,
            duration,
            reason,
        } => {
            c.post(
                &format!("devices/{}/usb/suspend", seg(&device)),
                &json!({"minutes": minutes_of(&duration)?, "reason": reason}),
            )
            .await?
        }
    };
    ctx.out.object(&v);
    Ok(())
}

// ---- settings, compliance, raw API -----------------------------------------------------------

/// `KEY=VALUE`, the value read as JSON when it parses (numbers, true/false, null, objects) and as
/// a string otherwise.
fn setting_pair(s: &str) -> Result<(String, Value)> {
    let (k, v) = s
        .split_once('=')
        .ok_or_else(|| anyhow!("{s:?}: write KEY=VALUE"))?;
    let v = serde_json::from_str(v).unwrap_or_else(|_| Value::String(v.to_string()));
    Ok((k.trim().to_string(), v))
}

async fn patch_settings(
    ctx: &Ctx,
    c: &Client,
    values: Map<String, Value>,
    reason: Option<String>,
) -> Result<()> {
    let v = c
        .call(
            Method::PATCH,
            "settings",
            &[],
            Some(&json!({"values": values, "reason": reason})),
        )
        .await?;
    if let Some(r) = v.get("request") {
        eprintln!("This change needs a second Owner's approval; request:");
        ctx.out.object(r);
        return Ok(());
    }
    let keys: Vec<&String> = values.keys().collect();
    let changed: Vec<Value> = output::rows(&v, Some("settings"))
        .map(|r| {
            r.iter()
                .filter(|s| {
                    s["key"]
                        .as_str()
                        .is_some_and(|k| keys.iter().any(|x| *x == k))
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    ctx.out.list(
        &Value::Array(changed),
        None,
        &["key", "value", "source", "version"],
    );
    Ok(())
}

async fn settings(ctx: &Ctx, cmd: SettingsCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        SettingsCmd::List { category } => {
            let mut v = c.get("settings", &[]).await?;
            if let (Some(cat), Some(list)) = (
                &category,
                v.get_mut("settings").and_then(Value::as_array_mut),
            ) {
                list.retain(|s| s["category"].as_str() == Some(cat.as_str()));
            }
            ctx.out.list(
                &v,
                Some("settings"),
                &["key", "value", "source", "category", "can_edit"],
            );
        }
        SettingsCmd::Get { key } => {
            let v = c.get("settings", &[]).await?;
            let s = output::rows(&v, Some("settings"))
                .and_then(|r| r.iter().find(|s| s["key"] == json!(key)))
                .cloned()
                .ok_or_else(|| anyhow!("no setting {key:?}"))?;
            ctx.out.object(&s);
        }
        SettingsCmd::Set { values, reason } => {
            let mut m = Map::new();
            for s in &values {
                let (k, v) = setting_pair(s)?;
                m.insert(k, v);
            }
            patch_settings(ctx, &c, m, reason).await?;
        }
        SettingsCmd::Reset { keys, reason } => {
            let m: Map<String, Value> = keys.into_iter().map(|k| (k, Value::Null)).collect();
            patch_settings(ctx, &c, m, reason).await?;
        }
        SettingsCmd::History => {
            let v = c.get("settings/history", &[]).await?;
            ctx.out.list(&v, None, &[]);
        }
        SettingsCmd::Export => {
            let v = c.get("settings/export", &[]).await?;
            ctx.out.json(&v);
        }
        SettingsCmd::Import { file } => {
            let v = c.post("settings/import", &json_file(&file)?).await?;
            ctx.out.object(&v);
        }
        SettingsCmd::Requests { open } => {
            let v = c
                .get("settings/requests", &params(&[("open", flag(open))]))
                .await?;
            ctx.out.list(&v, None, &[]);
        }
    }
    Ok(())
}

async fn compliance(ctx: &Ctx, cmd: ComplianceCmd) -> Result<()> {
    if let ComplianceCmd::VerifyEvidence {
        file,
        roots,
        tenant,
    } = cmd
    {
        let v = verify_evidence(&file, &roots, tenant.as_deref())?;
        ctx.out.object(&v);
        return Ok(());
    }
    let c = ctx.client()?;
    match cmd {
        ComplianceCmd::VerifyEvidence { .. } => unreachable!(),
        ComplianceCmd::Evidence {
            file,
            group,
            profile,
            framework,
        } => {
            let zip = c
                .post_bytes(
                    "compliance/evidence",
                    &json!({"group_id": group, "profile_id": profile, "framework": framework}),
                )
                .await?;
            std::fs::write(&file, &zip).with_context(|| format!("writing {}", file.display()))?;
            let mut v = verify_shape(&zip)?;
            v["file"] = json!(file.display().to_string());
            ctx.out.object(&v);
        }
        ComplianceCmd::Actions => {
            let v = c.get("compliance/actions", &[]).await?;
            ctx.out.list(
                &v["devices"],
                None,
                &[
                    "device_id",
                    "hostname",
                    "since",
                    "quarantined_at",
                    "quarantine_vlan",
                    "quarantine_source",
                ],
            );
        }
        ComplianceCmd::RunActions => {
            let v = c.post("compliance/actions/run", &json!({})).await?;
            ctx.out.object(&v);
        }
        ComplianceCmd::Plan {
            group,
            data,
            remove,
        } => {
            let path = format!("device-groups/{}/compliance-actions", seg(&group));
            if remove {
                c.delete(&path).await?;
                return Ok(());
            }
            let v = match data {
                Some(d) => {
                    let body = json_arg(&d)?;
                    c.call(Method::PUT, &path, &[], Some(&body)).await?
                }
                None => c.get(&path, &[]).await?,
            };
            ctx.out.object(&v);
        }
        ComplianceCmd::Quarantine {
            device,
            vlan,
            reason,
        } => {
            let v = c
                .post(
                    &format!("devices/{}/quarantine", seg(&device)),
                    &json!({"vlan": vlan, "reason": reason}),
                )
                .await?;
            ctx.out.object(&v);
        }
        ComplianceCmd::Release { device } => {
            c.delete(&format!("devices/{}/quarantine", seg(&device)))
                .await?;
        }
        ComplianceCmd::NacLookup {
            mac,
            cert_sha256,
            serial,
        } => {
            let v = c
                .get(
                    "nac/lookup",
                    &params(&[
                        ("mac", mac),
                        ("cert_sha256", cert_sha256),
                        ("serial", serial),
                    ]),
                )
                .await?;
            ctx.out.object(&v);
        }
        ComplianceCmd::Summary => {
            let v = c.get("compliance/summary", &[]).await?;
            ctx.out.object(&v);
        }
        ComplianceCmd::Results {
            device,
            profile,
            platform,
            state,
            limit,
        } => {
            let q = params(&[
                ("device_id", device),
                ("profile_id", profile),
                ("platform", platform),
                ("state", state),
                ("limit", limit.map(|n| n.to_string())),
            ]);
            let v = c.get("compliance/results", &q).await?;
            ctx.out.list(&v, None, &[]);
        }
        ComplianceCmd::FailingRules { scope } => {
            let q = scope.query(&c).await?;
            let v = c.get("compliance/failing-rules", &q).await?;
            for n in v["not_reporting"].as_array().into_iter().flatten() {
                eprintln!(
                    "{} {} devices report no compliance results (not counted as failing)",
                    n["devices"],
                    n["platform"].as_str().unwrap_or("?")
                );
            }
            ctx.out.list(
                &v,
                Some("items"),
                &["profile_id", "rule_id", "title", "devices", "reporting"],
            );
        }
        ComplianceCmd::Trend {
            days,
            group,
            platform,
            profile,
            policy_report,
        } => {
            let group = match group {
                Some(g) => Some(group_id(&c, &g).await?),
                None => None,
            };
            let profile = if policy_report {
                Some(String::new())
            } else {
                profile
            };
            let q = params(&[
                ("days", Some(days.to_string())),
                ("group_id", group),
                ("platform", platform),
                ("profile_id", profile),
            ]);
            let mut v = c.get("compliance/trend", &q).await?;
            // The policy report has no profile id; name it in the table only, so `-o json`
            // prints the answer as the server sent it.
            if ctx.out.format != Format::Json {
                for p in v["points"].as_array_mut().into_iter().flatten() {
                    if p["profile_id"] == json!("") {
                        p["profile_id"] = json!("(policy report)");
                    }
                }
            }
            ctx.out.list(
                &v,
                Some("points"),
                &[
                    "day",
                    "profile_id",
                    "devices",
                    "compliant",
                    "non_compliant",
                    "unknown",
                    "not_reporting",
                    "rate",
                ],
            );
            match v["first_day"].as_str() {
                Some(d) => eprintln!("trend since {d}; devices not reporting are not in the rate"),
                None => eprintln!("no day written yet: the trend starts after the first daily run"),
            }
        }
        ComplianceCmd::FailingDevices { rule_id, scope } => {
            let mut q = scope.query(&c).await?;
            q.push(("rule_id".into(), rule_id));
            let v = c.get("compliance/failing-rules/devices", &q).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "hostname",
                    "platform",
                    "group_name",
                    "profile_id",
                    "actual",
                    "checked_at",
                ],
            );
        }
        ComplianceCmd::ImportBaseline {
            file,
            gpos,
            id,
            name,
            release,
            out,
            create_policy,
        } => {
            let q = params(&[
                ("gpos", (!gpos.is_empty()).then(|| gpos.join(","))),
                ("id", id),
                ("name", name),
                ("release", release),
            ]);
            let v = c
                .upload(
                    "compliance/baselines/import",
                    &q,
                    &file,
                    "application/zip",
                    &[],
                )
                .await?;
            if let Some(path) = &out {
                std::fs::write(path, serde_json::to_string_pretty(&v["template"])?)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            if v["invalid"].as_array().is_some_and(|a| !a.is_empty()) {
                bail!("settings that wouldn't publish: {}", v["invalid"]);
            }
            let mut summary = json!({
                "id": v["template"]["id"], "name": v["template"]["name"], "release": v["release"],
                "gpos": v["gpos"], "available": v["available"], "rules": v["rules"],
                "enforced": v["enforced"], "report_only": v["report_only"],
                "enforced_unchecked": v["enforced_unchecked"],
                "skipped": v["skipped"].as_array().map(|a| a.len()).unwrap_or(0),
                "sha256": v["sha256"],
            });
            if create_policy {
                let t = &v["template"];
                let p = c
                    .post(
                        "policies",
                        &json!({"name": t["name"], "description": t["description"]}),
                    )
                    .await?;
                let pid = p["id"].as_str().ok_or_else(|| anyhow!("no policy id"))?;
                let pv = c
                    .post(
                        &format!("policies/{}/versions", seg(pid)),
                        &json!({"settings": t["settings"]}),
                    )
                    .await?;
                summary["policy_id"] = p["id"].clone();
                summary["policy_version"] = pv["version"].clone();
            }
            ctx.out.object(&summary);
        }
        ComplianceCmd::Frameworks {
            framework,
            release,
            device,
            all,
        } => match framework {
            None => {
                let v = c.get("compliance/frameworks", &[]).await?;
                ctx.out.list(
                    &v,
                    None,
                    &[
                        "framework",
                        "release",
                        "devices",
                        "passing",
                        "failing",
                        "not_reporting",
                        "failing_controls",
                    ],
                );
            }
            Some(f) => {
                let q = params(&[
                    ("release", release),
                    ("device_id", device.clone()),
                    ("failing", Some((!all).to_string())),
                ]);
                let v = c
                    .get(&format!("compliance/frameworks/{}", seg(&f)), &q)
                    .await?;
                let cols: &[&str] = if device.is_some() {
                    &["ref_id", "outcome", "expected", "actual"]
                } else {
                    &["ref_id", "failing", "passing", "title"]
                };
                ctx.out.list(&v, None, cols);
            }
        },
    }
    Ok(())
}

/// The zip's files by name (at most 64 entries and 1 GiB unpacked).
fn evidence_files(zip: &[u8]) -> Result<std::collections::BTreeMap<String, Vec<u8>>> {
    use std::io::Read;
    let mut a = zip::ZipArchive::new(std::io::Cursor::new(zip)).context("not a zip file")?;
    if a.len() > 64 {
        bail!(
            "the zip holds {} files; an evidence report holds three",
            a.len()
        );
    }
    let mut out = std::collections::BTreeMap::new();
    let mut total = 0u64;
    for i in 0..a.len() {
        let mut f = a.by_index(i)?;
        if f.is_dir() {
            continue;
        }
        let name = f.name().to_string();
        let mut bytes = Vec::new();
        (&mut f).take(1 << 30).read_to_end(&mut bytes)?;
        total += bytes.len() as u64;
        if total > 1 << 30 {
            bail!("the zip unpacks to more than 1 GiB");
        }
        if out.insert(name.clone(), bytes).is_some() {
            bail!("the zip holds `{name}` twice");
        }
    }
    Ok(out)
}

/// What a freshly downloaded report says (not a check: that needs the trust root).
fn verify_shape(zip: &[u8]) -> Result<Value> {
    use mdm_core::evidence::{Bundle, EvidencePayload, BUNDLE_FILE};
    let files = evidence_files(zip)?;
    let bundle: Bundle = serde_json::from_slice(
        files
            .get(BUNDLE_FILE)
            .ok_or_else(|| anyhow!("no {BUNDLE_FILE} in the zip"))?,
    )?;
    let p: EvidencePayload = mdm_core::envelope::parse_payload(&bundle.evidence.payload_bytes()?)?;
    Ok(
        json!({"generated_at": p.generated_at, "kid": bundle.evidence.kid,
              "key_manifest_version": p.key_manifest_version, "totals": p.totals,
              "files": p.files}),
    )
}

/// `compliance verify-evidence`: the whole offline check (`mdm_core::evidence::verify_bundle`).
fn verify_evidence(
    file: &std::path::Path,
    roots: &[String],
    tenant: Option<&str>,
) -> Result<Value> {
    use mdm_core::envelope::RootKey;
    use mdm_core::evidence::{verify_bundle, Bundle, EvidencePayload, BUNDLE_FILE};
    let zip = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let mut files = evidence_files(&zip)?;
    let bundle: Bundle = serde_json::from_slice(
        &files
            .remove(BUNDLE_FILE)
            .ok_or_else(|| anyhow!("no {BUNDLE_FILE} in the zip"))?,
    )
    .context("reading evidence.json")?;
    // The README explains the report and is not signed; everything else must be.
    files.remove("README.txt");
    let roots = roots
        .iter()
        .map(|r| {
            let (kid, key) = r
                .split_once(':')
                .ok_or_else(|| anyhow!("--root {r:?}: expected <kid>:<public key>"))?;
            mdm_core::envelope::verifying_key(key).map_err(|e| anyhow!("--root {kid}: {e}"))?;
            Ok(RootKey {
                kid: kid.to_string(),
                alg: "ed25519".into(),
                public_key: key.to_string(),
                status: mdm_core::keys::KeyStatus::Active,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let tenant = match tenant {
        Some(t) => t.parse().context("--tenant")?,
        None => {
            let p: EvidencePayload =
                mdm_core::envelope::parse_payload(&bundle.evidence.payload_bytes()?)?;
            p.tenant_id
        }
    };
    let v = verify_bundle(&bundle, tenant, &roots, &files)
        .map_err(|e| anyhow!("the evidence does not verify: {e}"))?;
    Ok(
        json!({"verified": true, "tenant_id": tenant, "generated_at": v.payload.generated_at,
              "generated_by": v.payload.generated_by, "signing_key": v.kid,
              "trust_root": v.root_kid, "key_manifest_version": v.key_manifest_version,
              "filters": v.payload.filters, "totals": v.payload.totals,
              "files": v.payload.files}),
    )
}

async fn api(ctx: &Ctx, a: ApiArgs) -> Result<()> {
    let c = ctx.client()?;
    let method = Method::from_bytes(a.method.to_ascii_uppercase().as_bytes())
        .map_err(|_| anyhow!("unknown method {:?}", a.method))?;
    let mut q = Vec::new();
    for p in &a.query {
        let (k, v) = p
            .split_once('=')
            .ok_or_else(|| anyhow!("{p:?}: write KEY=VALUE"))?;
        q.push((k.to_string(), v.to_string()));
    }
    let body = a.data.as_deref().map(json_arg).transpose()?;
    let path = a.path.trim_start_matches("api/v1/");
    let v = match c.call(method, path, &q, body.as_ref()).await {
        Ok(v) => v,
        Err(e) => {
            // Keep the server's error body visible for scripts that asked for JSON.
            if let (Some(api_err), Format::Json) = (e.downcast_ref::<ApiError>(), ctx.out.format) {
                ctx.out
                    .json(&json!({"error": {"code": api_err.code, "message": api_err.message}}));
            }
            return Err(e);
        }
    };
    match output::rows(&v, None) {
        Some(_) => ctx.out.list(&v, None, &[]),
        None => ctx.out.object(&v),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key operation that waits for a second admin is told apart from one that is done.
    #[test]
    fn a_held_key_operation_is_recognised() {
        let held = json!({"request": {"id": "r1", "expires_at": "2026-12-27T00:00:00Z"}});
        assert!(waits_for_second_admin(&held));
        assert!(!waits_for_second_admin(
            &json!({"id": "c1", "csr_pem": "x"})
        ));
    }

    #[test]
    fn says_when_a_role_waits_for_a_second_owner() {
        let held = |status| json!({"request": {"id": "r1", "status": status, "expires_at": "2026-12-27T00:00:00Z"}});
        let note = second_owner_note(&held("pending")).unwrap();
        assert!(note.contains("roles approve r1"));
        assert_eq!(second_owner_note(&held("done")), None);
        assert_eq!(second_owner_note(&json!({"key": "custom:techs"})), None);
        assert_eq!(second_owner_note(&Value::Null), None);
    }

    #[test]
    fn says_when_the_windows_command_stops() {
        let n = |v: Value| unsigned_windows_note(&v);
        assert_eq!(n(Value::Null), None);
        assert_eq!(n(json!({"unsigned": [], "unsigned_allowed": false})), None);
        let refused = n(json!({"unsigned": ["msi-x86_64"], "unsigned_allowed": false})).unwrap();
        assert!(refused.contains("stops for msi-x86_64"));
        let allowed = n(json!({"unsigned": ["msi-x86_64"], "unsigned_allowed": true})).unwrap();
        assert!(allowed.contains("warns and installs"));
    }

    #[test]
    fn driver_cleanup_takes_only_what_may_go() {
        let p = |n: u32, verdict: &str| {
            json!({"inf": format!("oem{n}.inf"), "original_name": "a.inf", "version": "1.0",
                "verdict": verdict, "why": "in_use"})
        };
        let store = vec![p(1, "removable"), p(2, "kept"), p(3, "removable")];
        let named = |l: &[&str]| {
            let l: Vec<String> = l.iter().map(|s| s.to_string()).collect();
            cleanup_choice(store.clone(), &l)
        };
        assert_eq!(named(&[]).unwrap().len(), 2);
        let one = named(&["OEM3.inf"]).unwrap();
        assert_eq!(
            one,
            [json!({"inf": "oem3.inf", "original_name": "a.inf", "version": "1.0"})]
        );
        let kept = named(&["oem1.inf", "oem2.inf"]).unwrap_err().to_string();
        assert!(kept.contains("oem2.inf stays"), "{kept}");
        assert!(named(&["oem9.inf"]).is_err());
        assert!(cleanup_choice(vec![p(2, "kept")], &[]).is_err());
        let many = (0..40).map(|n| p(n, "removable")).collect();
        assert_eq!(cleanup_choice(many, &[]).unwrap().len(), 25);
        let mut dock = p(4, "removable");
        dock["devices"] = json!(["Dock", "Dock"]);
        let store = [p(1, "removable"), dock];
        let chosen = cleanup_choice(store.to_vec(), &[]).unwrap();
        assert_eq!(cleanup_devices(&store, &chosen), ["Dock"]);
        assert!(cleanup_devices(&store, &chosen[..1]).is_empty());
    }

    #[test]
    fn durations_for_training() {
        assert_eq!(minutes_of("7d").unwrap(), 7 * 1440);
        assert_eq!(minutes_of("12h").unwrap(), 720);
        assert_eq!(minutes_of("90m").unwrap(), 90);
        assert_eq!(minutes_of("45").unwrap(), 45);
        assert!(minutes_of("soon").is_err());
        assert!(minutes_of("3w").is_err());
    }

    #[test]
    fn setting_values() {
        assert_eq!(setting_pair("a.b=5").unwrap(), ("a.b".into(), json!(5)));
        assert_eq!(setting_pair("x=true").unwrap().1, json!(true));
        assert_eq!(
            setting_pair("x=hello world").unwrap().1,
            json!("hello world")
        );
        assert_eq!(setting_pair("x=").unwrap().1, json!(""));
        assert!(setting_pair("novalue").is_err());
    }

    #[test]
    fn csv_users() {
        let v = users_from_csv(
            "Username,Display name,E-mail,Shoe size\nalice,Alice A,a@x.org,40\nbob,,,\n",
        )
        .unwrap();
        assert_eq!(
            v,
            json!({"users": [
                {"username": "alice", "display_name": "Alice A", "email": "a@x.org"},
                {"username": "bob"}
            ]})
        );
        assert!(users_from_csv("name\nx\n").is_err());
    }

    #[test]
    fn csv_machines() {
        let v = machines_from_csv(
            "Serial number,MAC address,Profile,Hostname,Room\nA1,00-11-22-AA-BB-CC;001122aabbcd,Office PCs,pc-1,12\nA2,,,,\n",
        )
        .unwrap();
        assert_eq!(
            json!(v),
            json!([
                {"serial": "A1", "macs": ["00:11:22:aa:bb:cc", "00:11:22:aa:bb:cd"],
                 "profile": "Office PCs", "hostname": "pc-1"},
                {"serial": "A2", "macs": []}
            ])
        );
        assert!(machines_from_csv("hostname\npc-1\n").is_err());
    }

    #[test]
    fn ids_and_segments() {
        assert!(is_uuid("0190f3a2-1b2c-7d4e-8f90-0123456789ab"));
        assert!(!is_uuid("laptops"));
        assert_eq!(seg("a b/c"), "a%20b%2Fc");
    }

    /// On a thread with the stack `main` gives the command tree: the 2 MB of a test thread is
    /// too little for an unoptimised build on Windows (stack overflow, 29 Dec 2026).
    #[test]
    fn command_line_parses() {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(command_line_parses_here)
            .unwrap()
            .join()
            .unwrap();
    }

    fn command_line_parses_here() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        let c = Cli::try_parse_from([
            "mydmctl",
            "-o",
            "json",
            "groups",
            "assign",
            "Laptops",
            "--policy",
            "Base@3:10",
        ])
        .unwrap();
        assert!(matches!(c.cmd, Cmd::Groups(GroupsCmd::Assign { .. })));
        assert_eq!(c.output, Format::Json);
        let c = Cli::try_parse_from([
            "mydmctl",
            "sites",
            "add-edge",
            "Branch A",
            "edge1",
            "--url",
            "http://edge1:8081",
        ])
        .unwrap();
        assert!(matches!(c.cmd, Cmd::Sites(SitesCmd::AddEdge { .. })));
        let ok = |args: &[&str]| Cli::try_parse_from([&["mydmctl"][..], args].concat()).is_ok();
        assert!(ok(&[
            "keys",
            "create",
            "policy",
            "--algorithm",
            "ml-dsa-65"
        ]));
        assert!(!ok(&["keys", "create", "trust_root"]), "made offline");
        assert!(!ok(&["keys", "revoke", "policy-1-x"]), "needs a reason");
        assert!(ok(&["apps", "halt", "app"]) && ok(&["apps", "rollout-status", "app"]));
        assert!(!ok(&["apps", "rollout", "app"]), "needs a group");
        assert!(ok(&["agent-updates", "halt", "--all"]));
        assert!(!ok(&["agent-updates", "halt"]) && !ok(&["agent-updates", "set-group", "g"]));
    }
}
