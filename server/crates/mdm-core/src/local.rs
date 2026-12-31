// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `agent_local@1`: what the desktop agent service tells the user's apps (tray, company portal,
//! `mdm-agent status`) over its local socket (PLAN.md, "Optional settings view and app store",
//! "How it works"; ARCHITECTURE.md, privilege split).
//!
//! Transport: a Unix socket (`/run/mdm/agent.sock`) on Linux, the named pipe `\\.\pipe\MyDM.Agent`
//! on Windows. One JSON object per line each way: the client sends a [`Request`], the service
//! answers with one [`Response`] and keeps the connection for further requests.
//!
//! Versioning (PLAN.md, "Versioned APIs and backward compatibility": local agent socket): every
//! request names the protocol major it speaks in `v`. The service answers in that major when it
//! serves it, otherwise with the error code `version` and the list of majors it serves, and the
//! client retries with the highest common one. Within a major, change is additive only, and
//! readers ignore unknown fields and map unknown enum values to `Unknown`.
//!
//! Privilege split: the service answers only with this device's status, never with a secret (no
//! credential, key, offline secret, password or recovery key). The actions are asking for a sync
//! round sooner, which changes no setting; asking to install an app the policy offers in the
//! app store (`desktop.store_app@1`): the service installs only what the signed policy offers,
//! from the content store, with the same checks as required apps; and asking for temporary
//! admin rights for the calling user (docs/contracts/v1.md §18): the service takes the caller's
//! identity from the socket (Unix peer credentials, the named pipe client's token), never from
//! the request, and grants only what the signed policy or an admin's signed command allows; and
//! setting the startup PIN of the system drive when the held policy asks for one
//! (`mdm.disk_encryption@1`, docs/contracts/v1.md §22): the PIN travels only over this local
//! connection, the service hands it straight to the OS and never stores, logs or sends it.

use crate::policy::SettingState;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Protocol majors this build serves, newest first.
pub const VERSIONS: &[u32] = &[1];

/// Named pipe on Windows.
pub const PIPE_NAME: &str = r"\\.\pipe\MyDM.Agent";
/// Unix socket on Linux.
pub const SOCKET_PATH: &str = "/run/mdm/agent.sock";
/// Unix socket on FreeBSD, which has no `/run` (docs/design/freebsd-agent.md).
pub const SOCKET_PATH_FREEBSD: &str = "/var/run/mdm/agent.sock";

/// The default socket path of the system this is built for.
pub const fn default_socket_path() -> &'static str {
    if cfg!(target_os = "freebsd") {
        SOCKET_PATH_FREEBSD
    } else {
        SOCKET_PATH
    }
}
/// Longest request line the service reads.
pub const MAX_LINE: usize = 4096;
/// Longest body that may follow a settings sync request line (`Request::body_len`): the largest
/// upload the server takes, in JSON with base64 (docs/contracts/v1.md §36.5).
pub const MAX_USERSYNC_BODY: u32 = 24 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub v: u32,
    pub op: Op,
    /// `install_app`: the setting id of the offered app; `message_shown`: the message id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// `start_elevated`: the program's full path, as Windows handed it to the launcher. Nothing
    /// else of the request decides who asks or what may start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// `admin_request`: minutes asked for (default: the policy's `default_minutes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes: Option<u32>,
    /// `admin_request`: why (required when the policy says so).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `admin_queue` (Linux): the command to run as root when the request is approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// `admin_queue`: the working directory for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// `set_startup_pin`: the PIN (digits). `factor_start` with `factor_kind` `security_key`
    /// (contract §35.9): the security key's PIN when the person typed one; the key is asked to
    /// make a credential right away and the answer is `factor_confirmed` (no code step), or an
    /// error named by [`crate::signin_factor::KeyProblem::as_str`]. Never logged: its `Debug`
    /// shows nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<Pin>,
    /// `set_startup_pin` on Linux: the drive's current passphrase, which authorises adding the
    /// TPM unlock and the recovery key (`StartupPinNeeded::passphrase`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<Pin>,
    /// `change_password`: the caller's current MyDM password; `factor_start`, `factor_remove`:
    /// the caller's own account password, checked by the service before anything changes
    /// (contract §35.7). Redacted in `Debug`, never logged or stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Pin>,
    /// `change_password`: the new password. Never logged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_password: Option<Pin>,
    /// `request_approval`: the block (`BlockedItem::id`) the user asks to be allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_id: Option<String>,
    /// `store_list`, `store_catalog`, `store_history`: search text (every word must match).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// `store_list`: only apps of this category.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// `store_list`: which apps (default all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<crate::store::StoreFilter>,
    /// `store_list`, `store_catalog`, `store_history`: first item of the page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// `store_list`, `store_catalog`, `store_history`: page size (`store::MAX_PAGE` at most).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// `store_request`: the unapproved package asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<crate::store::PackageRef>,
    /// `store_list`, `store_icon`: the desktop the Linux tray runs in (`XDG_CURRENT_DESKTOP`), so
    /// the `auto` icon set follows it (`store_icons::for_desktop`). Added 5 Dec 2026; older
    /// agents ignore it, older trays leave it out (the GNOME set). Never trusted for anything else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop: Option<String>,
    /// `status`: leave the app store list out (added 2 Dec 2026 for the full-screen store, which
    /// pages through `store_list`; older services ignore it and send the list anyway).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub brief: bool,
    /// `status`: this client shows `Status::prompt` and passes on the answer (the tray; contract
    /// §56.6). The service then counts on it to ask the person. Older services ignore it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prompts: bool,
    /// `prompt_answer`: `now` or `later` (with `id` = the prompt's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    /// `prompt_answer` with `later`: the `kind` of one of `UpdatePrompt::later`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub later: Option<String>,
    /// `prompt_answer`: the person was told that others are signed in too and restarts anyway.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub others_ok: bool,
    /// `status`: this client shows `Status::messages` as notifications and answers
    /// `message_shown` (the tray; contract §60, added 22 Dec 2026). The service then counts on it
    /// to show messages from IT. Older services ignore it; one-shot clients leave it out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notifies: bool,
    /// `network_check`: also try the recovery steps (default: only the checks).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recover: bool,
    /// `factor_confirm`, `factor_remove`: which factor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factor_id: Option<String>,
    /// `factor_start`: `totp` (default) or `hotp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factor_kind: Option<crate::signin_factor::Kind>,
    /// `factor_start`: a name the person gives the factor ("Phone").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// `factor_start`: a hardware token's serial number (contract §35.8; added 6 Dec 2026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// `factor_confirm`: a code from the new factor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// `activity`: what the calling user is doing (input idle time, full screen, a call), for
    /// business hours and activity holds (`mdm.update_schedule@1`). Added 5 Dec 2026.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<crate::update_schedule::Activity>,
    /// Settings sync (`usersync_link`, `usersync_put_vault`, `usersync_push`): a JSON body of
    /// this many bytes follows the request line (at most [`MAX_USERSYNC_BODY`]). The agent puts
    /// the caller's own OS account into it; an `os_account` in the body is replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_len: Option<u32>,
    /// `usersync_pull`: the cursor of the last pull (0 = everything); `usersync_wait`: the cursor
    /// the caller has, so it returns at once when the agent heard of a newer one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    /// `sso_certificate` (contract §41): the certificate request (PEM or base64 DER) the tray
    /// signed with a key in the person's own key store. Added 7 Dec 2026.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csr: Option<String>,
    /// `sso_certificate`: where that key lives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_protection: Option<crate::device_sso::KeyProtection>,
    /// `drives_report` (contract §74): how each mapped drive is doing in the caller's session.
    /// Added 27 Dec 2026.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drives: Option<Vec<crate::mapped_drives::DriveReport>>,
}

impl Request {
    pub fn new(v: u32, op: Op) -> Self {
        Request {
            v,
            op,
            id: None,
            program: None,
            minutes: None,
            reason: None,
            command: None,
            cwd: None,
            pin: None,
            passphrase: None,
            password: None,
            new_password: None,
            block_id: None,
            query: None,
            category: None,
            filter: None,
            offset: None,
            limit: None,
            package: None,
            desktop: None,
            brief: false,
            prompts: false,
            answer: None,
            later: None,
            others_ok: false,
            notifies: false,
            recover: false,
            factor_id: None,
            factor_kind: None,
            label: None,
            serial: None,
            code: None,
            activity: None,
            body_len: None,
            since: None,
            csr: None,
            key_protection: None,
            drives: None,
        }
    }
}

/// A startup PIN on its way from the user's app to the service.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Pin(pub String);

impl std::fmt::Debug for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pin(***)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Which majors the service serves and its version.
    Hello,
    /// The device's enrollment and compliance status.
    Status,
    /// Run a sync round now (the same as an MQTT nudge).
    SyncNow,
    /// Install (or update) an app the policy offers in the app store; `id` names it.
    InstallApp,
    /// Ask for every update the policy leaves to the person (`StoreApp::policy_update`), as
    /// `install_app` would one by one; answers `asked` (added 31 Dec 2026,
    /// docs/design/store-update-all.md). Older services answer `unsupported`.
    InstallUpdates,
    /// Restart the computer now, while an app of the store waits for it (`StoreApp::restart`;
    /// `others_ok` once the person was told that others are signed in). Added 25 Dec 2026.
    RestartNow,
    /// Temporary admin rights: what the calling user may ask for and their current request.
    AdminStatus,
    /// Ask for temporary admin rights for the calling user (`minutes`, `reason`).
    AdminRequest,
    /// Withdraw the calling user's pending request, or end their grant now.
    AdminEnd,
    /// Linux: queue a command with the calling user's pending request, to run as root once it is
    /// approved (`command`, `cwd`; docs/contracts/v1.md §18).
    AdminQueue,
    /// Windows: the tray opened the caller's queued program after the approval.
    AdminLaunched,
    /// Windows, only from the administrator prompt's Ask IT tile (`consent.exe` as SYSTEM): ask
    /// for rights for the prompt's user and the program the prompt is for, which the agent
    /// reads from Windows and starts as the user, elevated, once granted (`minutes`,
    /// `reason`; docs/contracts/v1.md §18).
    AdminPrompt,
    /// Set the startup PIN of the system drive (`pin`), while `Status::startup_pin` says one is
    /// needed.
    SetStartupPin,
    /// Replace the startup PIN of the system drive with `pin`, while `Status::startup_pin_change`
    /// says the user may (added 5 Dec 2026; on Linux with the drive's `passphrase`). Older
    /// services answer `unsupported`.
    ChangeStartupPin,
    /// Change the calling user's MyDM password (`password`, `new_password`), while
    /// `Status::password_change` says their account was made by MyDM sign-in (added 5 Dec 2026).
    /// The account comes from the connection, never from the request; the server checks the
    /// current password, then the agent sets the local account. Needs the server.
    ChangePassword,
    /// App control: ask for a blocked program to be allowed (`block_id`, `minutes`, `reason`).
    /// The program comes from the agent's own record of that block, never from the request.
    RequestApproval,
    /// The app store, one page (`query`, `category`, `filter`, `offset`, `limit`): apps the
    /// policy offers, installed or not (crate::store).
    StoreList,
    /// What was installed, updated and removed in the last year, one page (`query`, `offset`,
    /// `limit`; contract §72, added 26 Dec 2026). Older services answer `unsupported`.
    StoreHistory,
    /// Unapproved apps from the server's feed catalogues (`query`, `offset`, `limit`), only while
    /// the policy lets this device list them. Needs the server; answers `unavailable` offline.
    StoreCatalog,
    /// Ask for an unapproved app (`package`, `reason`); the caller's account comes from the
    /// connection.
    StoreRequest,
    /// The icon of an offered app (`id`), when the policy carries one and it is downloaded.
    StoreIcon,
    /// Second factors at the OS sign-in (contract §35.7): the caller's own factors, whether the
    /// policy asks for one, and how many recovery codes are left. Works offline.
    FactorList,
    /// Start adding a factor for the caller's account (`password`, `factor_kind`, `label`): the
    /// answer's `factor_started` carries the secret for the QR code. Needs the server.
    FactorStart,
    /// Confirm it with a code (`factor_id`, `code`); with the first factor, `factor_confirmed`
    /// carries the recovery codes, shown once. Needs the server.
    FactorConfirm,
    /// Remove one of the caller's factors (`factor_id`, `password`). Needs the server.
    FactorRemove,
    /// What the calling user is doing (`activity`), sent by the tray about once a minute while
    /// the device has an update schedule. Answered empty; older services answer `unsupported`
    /// and the tray stops sending (docs/design/business-hours-and-activity-aware-updates.md).
    Activity,
    /// Settings sync (docs/contracts/v1.md §36.5): the agent relays ciphertext between the
    /// caller's `mydm-sync` and `/device/v1/user-sync/*`, always for the caller's own OS account
    /// (from the connection). Whether the policy turns sync on, with its options, and whether
    /// the caller's account is linked.
    UsersyncStatus,
    /// Ask for the device's removal from management (`reason`), while `Status::removal` says so;
    /// the account comes from the connection (docs/design/removal-requests.md).
    RemovalRequest,
    /// Take the caller's own pending removal request back.
    RemovalWithdraw,
    /// Link the caller's account (body: `{username, password}` or `{code}`).
    UsersyncLink,
    UsersyncUnlink,
    UsersyncGetVault,
    /// Body: `{header, base_header_version}`.
    UsersyncPutVault,
    UsersyncReset,
    /// `since`, `limit`.
    UsersyncPull,
    /// Body: `{header_version, changes}`.
    UsersyncPush,
    /// Waits (up to 25 minutes) until the server nudges that the person's data changed after
    /// `since`; answers with the newest cursor heard of.
    UsersyncWait,
    /// Windows: set the caller's own account picture (body `{"png": base64}`, a PNG of at most
    /// 4 MiB). Windows keeps account pictures under `HKLM` and `C:\Users\Public`, which the
    /// person can't write; the agent writes them only for the account on the other end of the
    /// connection, after decoding the picture again, and only while the policy turns sync on with
    /// `personal.pictures@1`. Added 6 Dec 2026; older agents answer `unknown_op`.
    UsersyncSetAccountPicture,
    /// Silent single sign-on (docs/contracts/v1.md §41; added 7 Dec 2026, older agents answer
    /// `unsupported`): whether the caller is signed in to work apps, always for the caller's own
    /// account and OS session (from the connection). Starts the session at the OS sign-in.
    SsoStatus,
    /// A device-user certificate for a key in the caller's key store (`csr`, `key_protection`).
    SsoCertificate,
    /// **Sign in to work apps** again after signing out of them.
    SsoSignin,
    /// **Sign out of work apps**: ends the caller's SSO session and revokes its certificates.
    SsoSignout,
    /// Windows: how the drives of `Status::mapped_drives` are doing in the caller's session
    /// (`drives`; contract §74, added 27 Dec 2026). Answered empty; it changes nothing on the
    /// device and only shows in the setting's state. Older services answer `unsupported`.
    DrivesReport,
    /// The person's answer to `Status::prompt` (`id`, `answer`, `later`, `others_ok`; contract
    /// §56.6). Answered empty. Errors: `gone` (that question is no longer open), `others`
    /// (somebody else is signed in: ask again with `others_ok`), `refused`.
    PromptAnswer,
    /// The tray showed one of `Status::messages` (`id`) to its person (contract §60, added
    /// 22 Dec 2026). Answered empty, also for an id the service no longer holds; older services
    /// answer `unsupported`.
    MessageShown,
    /// **Troubleshoot connection** (docs/design/network-troubleshooter.md; added 21 Dec 2026,
    /// older agents answer `unsupported`): run the network checks now and, with `recover`, the
    /// steps the policy's `mdm.network_recovery@1` allows. The person asking is the yes to steps
    /// that ask first. Runs in the service's loop; `Status::network_check` shows it running and
    /// then its report. Rate limited like `sync_now`.
    NetworkCheck,
    /// Start `program` with administrator rights without Windows' prompt, for the calling
    /// standard user, when a `windows.app_elevation@1` setting names it and every check holds
    /// (docs/design/app-elevation.md, contract §87; added 31 Dec 2026). Answers `started` (the
    /// process id) or the error `refused` with the reason; older services answer `unsupported`.
    /// Sent by MyDM's launcher, which Windows starts instead of the program.
    StartElevated,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Response {
    pub v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello: Option<Hello>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncAccepted>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install: Option<InstallAccepted>,
    pub admin: Option<AdminAccess>,
    /// `set_startup_pin`: the PIN is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_pin_set: Option<bool>,
    /// `change_password`: the MyDM password and the local account's password are changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_changed: Option<bool>,
    /// `change_password` refused: the shortest new password the server accepts, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_min_length: Option<u32>,
    /// `change_password` refused with `locked`: seconds before the next try.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    /// `request_approval`: the request's state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<crate::app_control::RequestStatus>,
    /// `network_check`: whether a run was started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_check: Option<SyncAccepted>,
    /// `store_list`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<crate::store::StorePage>,
    /// `install_updates`: how many updates were asked for (0 when none waited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<u32>,
    /// `start_elevated`: the started program's process id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<u32>,
    /// `store_history`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<crate::store::HistoryPage>,
    /// `store_catalog`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<crate::store::CatalogPage>,
    /// `store_request`: the request's state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_request: Option<crate::store::RequestStatus>,
    /// `removal_request`, `removal_withdraw`: the request as the server holds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<crate::removal::RemovalAnswer>,
    /// `store_icon`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<AppIcon>,
    /// `factor_list`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factors: Option<crate::signin_factor::MyFactors>,
    /// `factor_start`: the secret to show as a QR code until confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factor_started: Option<crate::signin_factor::FactorStarted>,
    /// `factor_confirm`: done, with recovery codes for the first factor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factor_confirmed: Option<crate::signin_factor::FactorConfirmed>,
    /// `usersync_*`: the server's answer, passed through (ciphertext only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usersync: Option<UserSyncAnswer>,
    /// `sso_status`, `sso_signin`, `sso_signout`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso: Option<crate::device_sso::TrayStatus>,
    /// `sso_certificate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso_certificate: Option<crate::device_sso::CertificateResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<LocalError>,
}

/// The server's answer to a relayed settings sync call.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UserSyncAnswer {
    /// HTTP status of the server's answer (`usersync_status` and `usersync_wait`: 200).
    pub status: u16,
    /// Its JSON body (`null` when empty). `usersync_status`: [`UserSyncStatus`];
    /// `usersync_wait`: `{"cursor": n, "changed": bool}`.
    #[serde(default)]
    pub body: serde_json::Value,
}

/// `usersync_status`: what the policy allows and who the caller syncs as.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UserSyncStatus {
    /// The policy turns sync on for this device (and allows this caller).
    pub enabled: bool,
    /// The merged `desktop.user_sync@1` / `android.user_sync@1` value (options for mydm-sync).
    #[serde(default)]
    pub setting: serde_json::Value,
    /// The caller's OS account as the agent names it.
    pub os_account: String,
    /// The device's MyDM device ID (items name the device that wrote them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// The platform name items use (`windows`, `linux`).
    pub platform: String,
}

/// The user must choose a startup PIN for the system drive (`mdm.disk_encryption@1` with
/// TPM + PIN), which they will type every time the device starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupPinNeeded {
    /// Shortest PIN the policy accepts (digits).
    pub min_length: u32,
    /// Longest PIN.
    #[serde(default = "pin_max")]
    pub max_length: u32,
    /// A PIN is asked for (false: only the passphrase, for a TPM-only unlock on Linux).
    #[serde(default = "yes")]
    pub pin: bool,
    /// The drive's current passphrase is needed too (Linux, once).
    #[serde(default)]
    pub passphrase: bool,
}

/// The calling user's MyDM account, whose password `change_password` changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordChange {
    /// The MyDM user name (what the person signs in with).
    pub username: String,
}

fn pin_max() -> u32 {
    crate::disk_encryption::PIN_MAX
}

/// Temporary admin rights as the calling user sees them (`admin_status`, `admin_request`,
/// `admin_end`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdminAccess {
    /// The policy lets this user ask now.
    pub available: bool,
    /// Why not, when `available` is false.
    #[serde(default)]
    pub unavailable_reason: Option<String>,
    /// The calling account as the device names it.
    #[serde(default)]
    pub account: Option<String>,
    /// The account is an administrator already (not through a temporary grant).
    #[serde(default)]
    pub already_admin: bool,
    #[serde(default)]
    pub default_minutes: u32,
    #[serde(default)]
    pub max_minutes: u32,
    #[serde(default)]
    pub require_reason: bool,
    /// A request is granted at once, without an admin.
    #[serde(default)]
    pub auto_approve: bool,
    /// Longest grant when `auto_approve`.
    #[serde(default)]
    pub auto_approve_max_minutes: u32,
    /// The user's latest request, while it is open or for a day after it ended.
    #[serde(default)]
    pub current: Option<AdminRequestStatus>,
    /// Windows: the policy turns on the Ask IT tile in the administrator prompt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uac_tile: bool,
    /// Answers to the prompt's tile: the program the prompt is for, as the agent read it from
    /// Windows (program, then arguments). Absent: not asked from a prompt, or Windows didn't
    /// say (the tile then can't ask).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_program: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminRequestStatus {
    pub request_id: uuid::Uuid,
    pub state: crate::admin_access::GrantState,
    pub minutes: u32,
    #[serde(default)]
    pub reason: Option<String>,
    pub requested_at: DateTime<Utc>,
    #[serde(default)]
    pub granted_at: Option<DateTime<Utc>>,
    /// When the rights end (an estimate by the device's clock).
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub approval: Option<crate::admin_access::Approval>,
    #[serde(default)]
    pub removed_reason: Option<crate::admin_access::RemovedReason>,
    /// The admin's note, or why it failed.
    #[serde(default)]
    pub detail: Option<String>,
    /// A request nobody decides by then expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_expires_at: Option<DateTime<Utc>>,
    /// The command queued with it (Linux) and how it ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<crate::admin_access::QueuedCommand>,
    /// Programs started from the administrator prompt during the grant (Windows).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub launches: Vec<crate::admin_access::Launch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub versions: Vec<u32>,
    pub agent_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalError {
    /// `version` (answer lists `versions`), `bad_request`, `unsupported`, `not_offered`,
    /// `internal`.
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncAccepted {
    /// False when a round is already running or one was asked for moments ago.
    pub started: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The round to follow in `Status::round`: the one that starts, runs, or was asked for moments
    /// ago (added 29 Dec 2026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round: Option<u64>,
    /// Why none was started (added 29 Dec 2026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<SyncRefused>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncRefused {
    /// A round runs already.
    Running,
    /// One was asked for moments ago.
    TooSoon,
    NotEnrolled,
    /// The policy lets nobody start one here (`mdm.agent_ui@1` `show_sync_button`).
    Off,
    #[serde(other)]
    Unknown,
}

/// A sync round, for whoever asked for one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundStatus {
    /// Goes up with each round, also over a restart of the service.
    pub number: u64,
    #[serde(default)]
    pub step: RoundStep,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    /// Since when policy and app list are up to date. A round may go on installing for long after.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<DateTime<Utc>>,
    /// How many settings (each app is one) are new, different or gone since the round before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RoundError>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundStep {
    #[default]
    Contacting,
    /// Reading what the organization asks for.
    Policy,
    /// Applying it: settings and apps.
    Apps,
    Reporting,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundError {
    /// No answer from the server.
    Unreachable,
    /// The server serves other devices first (contract §37).
    Busy,
    /// The server's certificate isn't accepted.
    Certificate,
    /// The device's certificate ran out too long ago.
    Reenroll,
    /// The server doesn't know this device any more.
    Refused,
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallAccepted {
    /// True when the request is queued for the next round (which starts now).
    pub queued: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One app of the app store: offered by the policy (`desktop.store_app@1`) for this device, or
/// (`required`) one the policy installs by itself.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoreApp {
    /// The setting id; what `install_app` takes.
    pub id: String,
    pub name: String,
    /// The version offered, when the policy names one.
    #[serde(default)]
    pub version: Option<String>,
    /// The version installed, `Some("")` when installed with no version known.
    #[serde(default)]
    pub installed_version: Option<String>,
    pub state: StoreState,
    #[serde(default)]
    pub detail: Option<String>,
    /// `failed`: `detail` in words a store can translate, for the common reasons (added 27 Dec
    /// 2026, only in `store_list`; older agents leave it out and clients show `detail`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<crate::store_failure::Reason>,
    /// `failed`: nothing tries it at the moment, because the next try waits (for the server's
    /// approval, the allowed hours or a download); `detail` is why the last one failed (added 27
    /// Dec 2026, only for `required` apps).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retry_waits: bool,
    /// While `installing`: how far the agent got (added 1 Dec 2026; older agents leave it out and
    /// clients then show an indeterminate bar).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<InstallProgress>,
    /// What is offered: absent for an app, `driver` for an optional driver update (added 2 Dec
    /// 2026; older clients show it like an app, which installs the same way).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The fields below were added 2 Dec 2026 for the full-screen store; older agents leave them
    /// out. The category the admin filed it under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The app's website, an `https://` address (added 30 Dec 2026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    /// An icon can be fetched with `store_icon`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_icon: bool,
    /// The catalogue app (`mdm.app_id`), so unapproved listings can leave out what is offered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Asked for, and the computer has to restart (added 25 Dec 2026). The state stays
    /// `installing`, which is what older clients show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<StoreRestart>,
    /// The organization installs it by itself (added 26 Dec 2026, only in `store_list`): shown so
    /// people see what they have, without a button. `install_app` refuses it. While it isn't
    /// installed its state is `available`, or `installing` with the progress.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
    /// The policy installs this app by itself and leaves its update to the person
    /// (`when_older: offer`): what **Install all updates** asks for while the state is
    /// `update_available` ([`crate::store::waits_for_person`]). Added 31 Dec 2026, only in
    /// `store_list`; optional apps, drivers and firmware never have it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub policy_update: bool,
}

/// What a restart does for an app of the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreRestart {
    /// It is installed; the restart finishes it.
    Finish,
    /// It can't be installed before a restart; the agent tries again after it.
    Retry,
    #[serde(other)]
    Unknown,
}

/// Apps being installed right after a restart, before anyone signs in
/// (`desktop.startup_install@1`): what the full-screen view shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupInstall {
    /// The apps' names.
    pub names: Vec<String>,
    /// The view closes then at the latest; the installation goes on behind it.
    pub until: DateTime<Utc>,
    /// How many of `names` are done.
    #[serde(default)]
    pub done: u32,
    /// The app being installed now, how far it is, and for how many seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<InstallProgress>,
    #[serde(default)]
    pub seconds: u64,
    /// The installs are through: the agent looks whether Windows still asks for a restart.
    #[serde(default)]
    pub checking: bool,
    /// The computer restarts again now: which of at most `restarts_max` further restarts it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restarting: Option<u32>,
    #[serde(default)]
    pub restarts_max: u32,
    /// Apps and updates the policy requires are among them, not only what someone asked for.
    #[serde(default)]
    pub required: bool,
}

/// An app's icon for the store (`store_icon`): PNG, JPEG, GIF, WebP or ICO bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIcon {
    /// `image/png`, `image/jpeg`, `image/gif`, `image/webp`, `image/x-icon`.
    pub media_type: String,
    /// The bytes, base64 (standard alphabet).
    pub data: String,
}

/// Progress of one store install (PLAN.md, "Progress and notifications on devices").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallProgress {
    pub phase: InstallPhase,
    /// Bytes of the package downloaded so far.
    #[serde(default)]
    pub done_bytes: u64,
    /// The package's size, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    /// The app being downloaded or installed now, which this one waits for (added 29 Dec 2026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_for: Option<String>,
    /// What else it waits for (added 29 Dec 2026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waits: Option<InstallWait>,
}

/// Why an install that was asked for doesn't go on, when it isn't another app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallWait {
    /// The MyDM server can't be reached.
    Network,
    /// The server sends to other devices first (contract §37).
    Server,
    /// The last try came to nothing; the next round tries again.
    Retry,
    /// It was asked for while a round ran; the next one, right after it, takes it up.
    Round,
    #[serde(other)]
    Unknown,
}

impl InstallProgress {
    /// Percent downloaded (0 to 100) while the size is known, for the progress bar. No installer
    /// says how far it is, so every other step has none.
    pub fn percent(&self) -> Option<u8> {
        match self.phase {
            InstallPhase::Downloading => self
                .total_bytes
                .filter(|t| *t > 0)
                .map(|t| ((self.done_bytes.min(t) * 100) / t) as u8),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallPhase {
    /// Waiting: `waiting_for` or `waits` says for what. Agents before 29 Dec 2026 send it without
    /// either, also for a package that is downloaded already.
    #[default]
    Queued,
    /// Asked for a moment ago; the agent begins (added 29 Dec 2026).
    Starting,
    Downloading,
    /// Checking the package's SHA-256.
    Verifying,
    /// Downloaded; its installer hasn't started yet (added 29 Dec 2026).
    Ready,
    /// The installer is running.
    Installing,
    /// The installer ended; the agent finishes its round (added 29 Dec 2026).
    Finishing,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreState {
    /// Not installed; can be installed.
    #[default]
    Available,
    /// Installed at the offered version.
    Installed,
    /// Installed, and the policy offers another version.
    UpdateAvailable,
    /// Asked for; the agent is downloading or installing it.
    Installing,
    /// The last install failed (`detail` says why); it can be tried again.
    Failed,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Status {
    pub agent_version: String,
    pub enrolled: bool,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub groups: u32,
    /// First 12 hex digits of the merged policy hash, the revision users can quote to IT.
    #[serde(default)]
    pub policy_revision: Option<String>,
    #[serde(default)]
    pub last_sync: Option<DateTime<Utc>>,
    /// The last round failed with this (the held policy is still enforced).
    #[serde(default)]
    pub last_error: Option<String>,
    /// Since when the server says this device must be enrolled again, because its certificate
    /// expired too long ago (added 20 Dec 2026; older services leave it out).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reenrollment_needed: Option<DateTime<Utc>>,
    /// The last contact with the server, once that is so long ago that `mdm.contact_loss@1` tells
    /// the person (added 20 Dec 2026; older services leave it out).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_contact_since: Option<DateTime<Utc>>,
    /// A round is running now.
    #[serde(default)]
    pub syncing: bool,
    /// What the round that runs does now, or how the last one went (added 29 Dec 2026; older
    /// services only say `syncing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round: Option<RoundStatus>,
    #[serde(default)]
    pub compliance: Compliance,
    /// When the settings below were last checked.
    #[serde(default)]
    pub checked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub settings: Vec<SettingStatus>,
    /// What the admin lets users see and do (`mdm.agent_ui@1`).
    #[serde(default)]
    pub ui: UiOptions,
    /// The app store: apps the policy offers (empty when `ui.show_app_store` is off).
    #[serde(default)]
    pub apps: Vec<StoreApp>,
    /// How to reach the helpdesk (`mdm.helpdesk@1`); only the details the admin filled in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helpdesk: Option<Helpdesk>,
    /// The user must set a startup PIN (`set_startup_pin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_pin: Option<StartupPinNeeded>,
    /// The user may change the startup PIN that is set (`change_startup_pin`; added 5 Dec 2026,
    /// absent from older agents and while the policy's `users_can_change_pin` is off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_pin_change: Option<StartupPinNeeded>,
    /// The calling user's account was made by MyDM sign-in, so its password is changed through
    /// MyDM (`change_password`). Absent for other accounts, whose password is changed in the
    /// OS's own settings (added 5 Dec 2026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_change: Option<PasswordChange>,
    /// App control: this user's recent blocks and how to tell them (absent when app control
    /// isn't on; older agents never send it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<crate::app_control::BlockedList>,
    /// `desktop.signin_factor@1` is on here: the tray offers **Sign-in security…** (contract
    /// §35.7). Added 6 Dec 2026; older agents leave it out and the entry stays hidden.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signin_factors: bool,
    /// The device has an update schedule that holds updates while its user is busy: the tray
    /// sends `activity` reports (added 5 Dec 2026; older services leave it out, so older-agent
    /// trays never send them).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub activity_wanted: bool,
    /// The device reports its installed games (`mdm.agent_config@1` `report_games`), which its
    /// people are told (added 22 Dec 2026; older services leave it out).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub games_reported: bool,
    /// Messages from IT for the caller not shown yet (contract §60, added 22 Dec 2026): those for
    /// everyone and those for the caller's own account. The tray shows each once as a
    /// notification and answers `message_shown`. Older services leave it out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<UserMessage>,
    /// The network troubleshooter: running now, and its last report (added 21 Dec 2026; older
    /// agents leave it out and the tray hides **Troubleshoot connection…**).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_check: Option<NetworkCheckStatus>,
    /// What waits for the person's answer (contract §56.6), only for clients that say they show
    /// it and people signed in at the computer. Older services leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<UpdatePrompt>,
    /// Removal requests: whether one can be sent, the newest one, and a running notice (absent
    /// while the policy doesn't allow them, and from older agents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<crate::removal::RemovalStatus>,
    /// Windows: the network drives of `windows.mapped_drives@1` for whoever is signed in; the
    /// tray connects them as the person (contract §74, added 27 Dec 2026). Empty: none, and those
    /// the tray made go. Absent (older services, other systems): the tray leaves drives alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapped_drives: Option<Vec<crate::mapped_drives::MappedDrive>>,
    /// The agent finishes app store installs before the sign-in (added 25 Dec 2026).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_install: Option<StartupInstall>,
    /// Windows: programs the policy removes that only their maker's removal tool can, opened by
    /// the person here (`windows.remove_apps@1` `removal_tools`, added 25 Dec 2026; older
    /// services leave it out).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removal_tools: Vec<crate::removal_tools::Waiting>,
}

/// A message from IT waiting for the person (contract §60).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserMessage {
    /// Stable for the message: the command id, or the agent's own id for its notices.
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub body: String,
    pub at: DateTime<Utc>,
}

/// `Status::network_check`. The report names checks, outcomes and MyDM's own setting keys only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkCheckStatus {
    #[serde(default)]
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<crate::netcheck::Report>,
}

/// Updates or a restart that wait for the person (contract §56.6). At most one of
/// `countdown_until`, `needs_power` and `snoozed_until` is set; with none of them the person is
/// asked now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePrompt {
    /// Another one once the prompt is about something else.
    pub id: String,
    /// The apps to update.
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub restart: bool,
    /// When it happens anyway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<DateTime<Utc>>,
    #[serde(default)]
    pub snoozes_left: u32,
    /// What **Later** offers now; empty: there is no **Later**.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub later: Vec<LaterChoice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed_until: Option<DateTime<Utc>>,
    /// The last warning: it goes ahead then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub countdown_until: Option<DateTime<Utc>>,
    /// The restart waits for the charger or this much battery, in percent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_power: Option<u32>,
    /// Somebody else is signed in too: **Restart now** needs `others_ok`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub others_signed_in: bool,
}

/// One choice of **Later**: `one_hour`, `four_hours` or `tomorrow` (a client shows the time of one
/// it doesn't know).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaterChoice {
    pub kind: String,
    pub until: DateTime<Utc>,
}

/// Helpdesk details from `mdm.helpdesk@1`. Every field is off (absent) unless the admin set it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Helpdesk {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hours: Option<String>,
}

impl Helpdesk {
    /// From a setting value, keeping only well-formed details (the schema checks them on
    /// publish; checked again because the user's apps open the email address and website).
    pub fn from_value(v: &serde_json::Value) -> Option<Helpdesk> {
        let text = |k: &str, max: usize| {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(str::trim)
                .filter(|s| {
                    !s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
                })
                .map(String::from)
        };
        let h = Helpdesk {
            name: text("name", 80),
            phone: text("phone", 60).filter(|p| {
                p.chars()
                    .all(|c| c.is_ascii_digit() || " +()./-extEXT".contains(c))
            }),
            email: text("email", 254).filter(|e| valid_email(e)),
            website: text("website", 307).filter(|w| valid_website(w)),
            hours: text("hours", 80),
        };
        (h.phone.is_some() || h.email.is_some() || h.website.is_some() || h.hours.is_some())
            .then_some(h)
    }
}

/// A plain address: local@domain.tld, no spaces, quotes or mailto parameters.
pub fn valid_email(e: &str) -> bool {
    let Some((local, domain)) = e.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c))
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-".contains(c))
}

/// An https:// address without spaces or quotes (never another scheme).
pub fn valid_website(w: &str) -> bool {
    w.strip_prefix("https://").is_some_and(|rest| {
        rest.len() >= 3
            && !rest.starts_with('/')
            && !rest
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "\"<>\\^`{|}".contains(c))
    })
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Compliance {
    /// Every setting is applied or unsupported on this device.
    Compliant,
    /// At least one setting failed.
    NonCompliant,
    /// Enrolled, but nothing checked yet.
    Pending,
    /// Not enrolled.
    #[default]
    NotEnrolled,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingStatus {
    #[serde(rename = "type")]
    pub setting_type: String,
    pub id: String,
    pub state: SettingState,
    #[serde(default)]
    pub detail: Option<String>,
    /// What the setting is about, in the person's words: the app's or certificate's name
    /// ([`setting_subject`]; added 25 Dec 2026, absent from older agents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// For a setting that is about one app: what the policy wants of it and what is here (added
    /// 25 Dec 2026, absent from older agents and for other settings).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<SettingApp>,
}

/// One app a setting is about ([`SettingStatus::app`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingApp {
    pub want: AppWant,
    /// The version the policy names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The version found at the last check, `Some("")` when installed with no version known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    /// The policy's version is to replace the installed one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub upgrade: bool,
    /// The catalogue app (`mdm.app_id`): several settings can be about the same app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
}

/// What the policy wants of an app.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppWant {
    /// Installed and kept installed.
    Required,
    /// Offered in the App Store.
    Available,
    /// Upgraded where it is installed, never installed fresh.
    Upgraded,
    /// Removed and kept off.
    Removed,
    #[default]
    #[serde(other)]
    Unknown,
}

/// The name of what a setting is about, for lists of settings: the app it installs or the
/// certificates it trusts. Only for types whose name the device shows anyway; `None` for every
/// other type, so nothing else of a setting's value reaches the user's apps.
pub fn setting_subject(setting_type: &str, value: &serde_json::Value) -> Option<String> {
    let name = |v: &serde_json::Value| {
        let s: String = v
            .get("name")?
            .as_str()?
            .chars()
            .filter(|c| !c.is_control())
            .take(80)
            .collect();
        let s = s.trim().to_string();
        (!s.is_empty()).then_some(s)
    };
    match setting_type.split('@').next().unwrap_or(setting_type) {
        "desktop.applications"
        | "desktop.store_app"
        | "desktop.app_upgrade"
        | "desktop.web_app"
        | "desktop.runtime"
        | "desktop.driver_package"
        | "linux.apk_package"
        | "freebsd.pkg_package"
        | "windows.msix_app"
        | "windows.vm_guest_app" => name(value),
        "desktop.ca_certificates" => {
            let names: Vec<String> = value
                .get("certificates")?
                .as_array()?
                .iter()
                .filter_map(name)
                .collect();
            match names.len() {
                0 => None,
                1..=3 => Some(names.join(", ")),
                n => Some(format!("{}, +{}", names[..2].join(", "), n - 2)),
            }
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiOptions {
    #[serde(default = "yes")]
    pub show_sync_button: bool,
    /// `off` hides the settings list, `basic` and `full` show it.
    #[serde(default = "basic")]
    pub show_settings: String,
    #[serde(default)]
    pub support_contact: Option<String>,
    #[serde(default = "yes")]
    pub show_app_store: bool,
    /// `mdm.agent_ui@1` `store_show_unapproved`: the store may list unapproved apps (added
    /// 2 Dec 2026; absent from older agents means off).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub store_show_unapproved: bool,
    /// `mdm.agent_ui@1` `tray_icon_visible`: the Windows tray keeps its icon out of the
    /// notification area's overflow, once per user (added 5 Dec 2026; absent means on).
    #[serde(default = "yes")]
    pub tray_icon_visible: bool,
    /// `mdm.agent_ui@1` `store_icons`: the App Store's category icon set (`auto`, `ios`,
    /// `windows7`, `metro`, `windows11`; added 5 Dec 2026, absent means `auto`), resolved for the
    /// device by `mdm_core::store_icons::resolve`.
    #[serde(default = "auto")]
    pub store_icons: String,
}

impl Default for UiOptions {
    fn default() -> Self {
        UiOptions {
            show_sync_button: true,
            show_settings: "basic".into(),
            support_contact: None,
            show_app_store: true,
            store_show_unapproved: false,
            tray_icon_visible: true,
            store_icons: "auto".into(),
        }
    }
}

fn yes() -> bool {
    true
}
fn auto() -> String {
    "auto".into()
}
fn basic() -> String {
    "basic".into()
}

/// Overall state from the per-setting states.
pub fn compliance_of(enrolled: bool, settings: &[SettingStatus], checked: bool) -> Compliance {
    if !enrolled {
        return Compliance::NotEnrolled;
    }
    if !checked {
        return Compliance::Pending;
    }
    if settings
        .iter()
        .any(|s| matches!(s.state, SettingState::Failed | SettingState::NotAllowed))
    {
        Compliance::NonCompliant
    } else if settings.iter().any(|s| s.state == SettingState::Pending) {
        Compliance::Pending
    } else {
        Compliance::Compliant
    }
}

impl Response {
    pub fn error(v: u32, code: &str, message: impl Into<String>) -> Self {
        Response {
            v,
            error: Some(LocalError {
                code: code.into(),
                message: message.into(),
                versions: if code == "version" {
                    VERSIONS.to_vec()
                } else {
                    vec![]
                },
            }),
            ..Default::default()
        }
    }
}

/// Plain-language name of a setting type for the user's apps; the type itself when unknown.
pub fn setting_title(setting_type: &str) -> String {
    let base = setting_type.split('@').next().unwrap_or(setting_type);
    let t = match base {
        "mdm.agent_config" => "Agent schedule",
        "mdm.agent_ui" => "Agent app",
        "mdm.helpdesk" => "Helpdesk details",
        "desktop.password" => "Password rules",
        "desktop.screen_lock" => "Screen lock",
        "desktop.firewall" => "Firewall",
        "desktop.port_exceptions" => "Open ports",
        "desktop.ca_certificates" => "Trusted certificates",
        "desktop.network" => "Wi-Fi and network",
        "desktop.time" => "Time and time zone",
        "desktop.hosts_entries" => "Names that lead to MyDM",
        "desktop.applications" => "Managed apps",
        "desktop.store_app" => "App store",
        "desktop.startup_install" => "Restarts for App Store installs",
        "desktop.app_upgrade" => "App upgrades",
        "desktop.credential_rotation" => "Local admin password",
        "linux.directory_signin" => "Sign-in with directory accounts",
        "linux.sysctl" => "Kernel settings",
        "windows.registry" => "Registry settings",
        "windows.group_policy" => "Group policy",
        "windows.updates" => "Windows updates",
        "windows.bitlocker" => "BitLocker",
        "mdm.disk_encryption" => "Disk encryption",
        "desktop.temporary_admin" => "Temporary admin rights",
        "desktop.branding" => "Branding images",
        "desktop.app_control" => "App allow and block lists",
        "desktop.usb_control" => "USB devices",
        "desktop.compliance_profile" => "Compliance checks",
        "desktop.signin_factor" => "Second factor at sign-in",
        "desktop.device_sso" => "Work apps",
        "desktop.user_signin" => "Sign-in with a work account",
        "desktop.user_sync" => "Settings sync",
        "desktop.web_app" => "Web apps",
        "freebsd.pf" => "Firewall (pf)",
        "freebsd.pkg_package" => "FreeBSD packages",
        "freebsd.rc_conf" => "System services",
        "freebsd.sysctl" => "Kernel settings",
        "freebsd.updates" => "System updates",
        "linux.apk_package" => "Alpine packages",
        "desktop.runtime" => "Runtimes",
        "linux.k3s" => "Kubernetes (k3s)",
        "linux.k3s_app" => "Apps on Kubernetes",
        "linux.helm_release" => "Helm app updates",
        "linux.container_update" => "Container image updates",
        "linux.kiosk" => "Kiosk",
        "linux.vm_guest_tools" => "Virtual machine guest tools",
        "windows.archive_app" => "Apps without an installer",
        "windows.msix_app" => "Windows app packages (MSIX)",
        "windows.vm_guest_app" => "Virtual machine guest tools",
        "desktop.serial_console" => "Serial console",
        "windows.kiosk" => "Kiosk",
        "mdm.agent_protection" => "Agent protection",
        "desktop.ransomware_protection" => "Ransomware protection",
        "windows.code_signing_trust" => "Trust in files MyDM signs",
        "windows.untrusted_certificates" => "Blocked certificate authorities",
        "windows.app_elevation" => "Apps that start as administrator",
        "mdm.agent_storage" => "Agent logs and storage budget",
        "mdm.device_setup" => "Automatic setup of what settings need",
        "mdm.content_sources" => "Content sources (branch edges)",
        "mdm.install_plan" => "Install plan check",
        "mdm.offline_codes" => "Offline codes",
        "mdm.removal_request" => "Removal requests",
        "mdm.device_naming" => "Device naming",
        "mdm.script" => "Scripts",
        "mdm.contact_loss" => "Long time without contact",
        "mdm.signed_time" => "Device clock",
        "mdm.server_access" => "Reaching MyDM",
        "mdm.network_recovery" => "Network troubleshooter",
        "mdm.update_schedule" => "Business hours and update timing",
        "mdm.install_prompts" => "Asking before updates and restarts",
        "windows.admin_templates" => "Administrative Templates",
        "windows.driver_updates" => "Driver updates",
        "windows.driver_cleanup" => "Driver cleanup",
        "linux.firmware_updates" => "Firmware updates",
        "desktop.driver_package" => "Driver packages",
        "windows.pinned_apps" => "Pinned apps",
        "windows.mapped_drives" => "Network drives",
        "windows.shortcuts" => "Shortcuts",
        "windows.remove_apps" => "Removed apps",
        "windows.security_policy" => "Security settings",
        "windows.service" => "Windows services",
        "linux.systemd_unit" => "Linux services",
        "windows.update_source" => "Windows Update source",
        _ => return setting_type.to_string(),
    };
    t.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_op_and_fields_are_tolerated() {
        let r: Request = serde_json::from_str(r#"{"v":1,"op":"open_portal","extra":1}"#).unwrap();
        assert_eq!(r.op, Op::Unknown);
        let r: Request = serde_json::from_str(r#"{"v":1,"op":"install_app","id":"7zip"}"#).unwrap();
        // Progress is optional both ways; an unknown phase maps to `unknown`.
        let a: StoreApp = serde_json::from_str(
            r#"{"id":"a","name":"A","state":"installing","progress":{"phase":"unpacking","done_bytes":5}}"#,
        )
        .unwrap();
        assert_eq!(a.progress.unwrap().phase, InstallPhase::Unknown);
        let a: StoreApp =
            serde_json::from_str(r#"{"id":"a","name":"A","state":"installing"}"#).unwrap();
        assert!(a.progress.is_none());
        let p = InstallProgress {
            phase: InstallPhase::Downloading,
            done_bytes: 45,
            total_bytes: Some(120),
            ..Default::default()
        };
        assert_eq!(p.percent(), Some(37));
        // Nothing new for older clients while nothing waits, and no percent for an installer.
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            serde_json::json!({"phase": "downloading", "done_bytes": 45, "total_bytes": 120})
        );
        let p: InstallProgress = serde_json::from_str(
            r#"{"phase":"ready","done_bytes":120,"total_bytes":120,"waiting_for":"Git","waits":"moon"}"#,
        )
        .unwrap();
        assert_eq!((p.phase, p.percent()), (InstallPhase::Ready, None));
        assert_eq!(p.waiting_for.as_deref(), Some("Git"));
        assert_eq!(p.waits, Some(InstallWait::Unknown));
        assert_eq!((r.op, r.id.as_deref()), (Op::InstallApp, Some("7zip")));
        let a: StoreApp = serde_json::from_str(r#"{"id":"a","name":"A","state":"later"}"#).unwrap();
        assert_eq!(a.state, StoreState::Unknown);
        let s: Status = serde_json::from_str(
            r#"{"agent_version":"1","enrolled":true,"compliance":"later","new":[]}"#,
        )
        .unwrap();
        assert_eq!(s.compliance, Compliance::Unknown);
        assert_eq!(s.round, None, "an older agent only says `syncing`");
        let r: RoundStatus =
            serde_json::from_str(r#"{"number":7,"step":"later","error":"later","new":1}"#).unwrap();
        assert_eq!(
            (r.number, r.step, r.error),
            (7, RoundStep::Unknown, Some(RoundError::Other))
        );
        let a: SyncAccepted =
            serde_json::from_str(r#"{"started":false,"refused":"later"}"#).unwrap();
        assert_eq!((a.refused, a.round), (Some(SyncRefused::Unknown), None));
        assert!(s.ui.show_sync_button);
        assert!(s.ui.show_app_store);
        assert!(s.apps.is_empty());
    }

    #[test]
    fn helpdesk_keeps_only_well_formed_details() {
        let v = serde_json::json!({"name": "IT Service Desk", "phone": "+65 6123 4567 ext. 12",
            "email": "help@example.com", "website": "https://help.example.com/portal", "hours": ""});
        let h = Helpdesk::from_value(&v).unwrap();
        assert_eq!(h.email.as_deref(), Some("help@example.com"));
        assert_eq!(h.hours, None, "empty means off");
        let bad = serde_json::json!({"email": "a@b.com?subject=x", "website": "javascript:alert(1)",
            "phone": "call me"});
        assert_eq!(
            Helpdesk::from_value(&bad),
            None,
            "nothing usable: no helpdesk section"
        );
        assert!(!valid_website("http://example.com"));
        assert!(!valid_website("https:///etc/passwd"));
        assert!(valid_website("https://help.example.com"));
        assert_eq!(
            Helpdesk::from_value(&serde_json::json!({})),
            None,
            "off by default"
        );
    }

    #[test]
    fn settings_are_named_after_their_app_or_certificate() {
        use serde_json::json;
        let app = json!({"name": "ArtCraft\n Pro ", "install_args": ["/KEY=secret"]});
        assert_eq!(
            setting_subject("desktop.applications@1", &app).as_deref(),
            Some("ArtCraft Pro")
        );
        assert_eq!(
            setting_subject("desktop.applications@1", &json!({"name": " "})),
            None
        );
        // Other types never hand out their value, whatever fields they have.
        assert_eq!(
            setting_subject("desktop.credential_rotation@1", &json!({"name": "admin"})),
            None
        );
        let certs = |n: usize| {
            let c: Vec<_> = (1..=n)
                .map(|i| json!({"name": format!("CA {i}")}))
                .collect();
            setting_subject("desktop.ca_certificates@1", &json!({ "certificates": c }))
        };
        assert_eq!(certs(0), None);
        assert_eq!(certs(2).as_deref(), Some("CA 1, CA 2"));
        assert_eq!(certs(5).as_deref(), Some("CA 1, CA 2, +3"));
        // An answer from an older agent has no name.
        let s: SettingStatus =
            serde_json::from_value(json!({"type": "a@1", "id": "x", "state": "compliant"}))
                .unwrap();
        assert_eq!((s.name, s.app), (None, None));
        // A want from a newer agent is unknown, not an error.
        let a: SettingApp = serde_json::from_value(json!({"want": "borrowed"})).unwrap();
        assert_eq!(a.want, AppWant::Unknown);
    }

    #[test]
    fn compliance_rolls_up() {
        let s = |state| SettingStatus {
            setting_type: "desktop.firewall@1".into(),
            id: "default".into(),
            state,
            detail: None,
            name: None,
            app: None,
        };
        assert_eq!(compliance_of(false, &[], true), Compliance::NotEnrolled);
        assert_eq!(compliance_of(true, &[], false), Compliance::Pending);
        assert_eq!(
            compliance_of(
                true,
                &[s(SettingState::Applied), s(SettingState::Unsupported)],
                true
            ),
            Compliance::Compliant
        );
        assert_eq!(
            compliance_of(
                true,
                &[s(SettingState::Compliant), s(SettingState::Failed)],
                true
            ),
            Compliance::NonCompliant
        );
        assert_eq!(setting_title("desktop.firewall@1"), "Firewall");
        assert_eq!(setting_title("x.y@1"), "x.y@1");
    }
}
