// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the agent keeps between runs (PLAN.md, "Agent core": local state). One JSON file, written
//! atomically and readable only by the service account. Interim: the device key and secrets sit in
//! files protected by permissions; phase 5 moves the key into the TPM where present.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use mdm_core::envelope::TrustStore;
use mdm_core::policy::{GroupManifest, PolicyVersion};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Where state lives: `MDM_AGENT_DIR`, else the machine's own folder ([`machine_dir`]).
pub fn default_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("MDM_AGENT_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    machine_dir()
}

/// The machine's state folder (AGENTS.md "Names on devices"): `%ProgramData%\MyDM` or
/// `/var/lib/mydm`.
pub fn machine_dir() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into()))
            .join("MyDM")
    } else if cfg!(target_os = "freebsd") {
        // FreeBSD keeps program state under /var/db (hier(7)).
        PathBuf::from("/var/db/mydm")
    } else {
        PathBuf::from("/var/lib/mydm")
    }
}

/// The log folder: `/var/log/mydm` on Linux; on Windows the logs sit in the state folder.
pub fn log_dir() -> PathBuf {
    if cfg!(windows) {
        machine_dir()
    } else {
        PathBuf::from("/var/log/mydm")
    }
}

/// The enrollment file in the state folder.
pub const STATE_FILE: &str = "state.json";

/// A folder that is not a link (a symbolic link or, on Windows, a junction).
pub fn is_real_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    /// `https://mdm.example` (no trailing slash).
    pub server: String,
    /// SHA-256 of the pinned root CA, when enrolled over HTTPS.
    #[serde(default)]
    pub ca_sha256: Option<String>,
    /// Root CA certificates (PEM) trusted for the server and installed on the device.
    #[serde(default)]
    pub root_cas: Vec<String>,
    /// The newest signed list of the server's root CAs (contract §50, crate::server_trust), and
    /// the version this device is done with: 0 until the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_trust: Option<mdm_core::server_trust::Held>,
    #[serde(default)]
    pub server_trust_done: i64,
    pub device_id: Uuid,
    pub tenant_id: Uuid,
    /// Interim bearer credential (used only when there is no device certificate).
    pub credential: String,
    /// Device certificate, then its intermediate (PEM).
    #[serde(default)]
    pub cert_chain: Vec<String>,
    /// The certificate's private key (PKCS#8 PEM), kept in the same file as the chain so the two
    /// always change together. Interim until the key moves into the TPM.
    #[serde(default)]
    pub device_key: Option<String>,
    pub trust: TrustStore,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub group_revisions: BTreeMap<Uuid, i64>,
    #[serde(default)]
    pub group_manifests: BTreeMap<Uuid, GroupManifest>,
    /// Counter of the last signed group list taken (`group_membership@1`, contract §7): a list
    /// whose counter isn't above it is refused, so an old one can't be replayed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership_counter: Option<i64>,
    /// `policy_id#version` → payload.
    #[serde(default)]
    pub policies: BTreeMap<String, PolicyVersion>,
    /// command_id → expiry (unix seconds): commands already run, kept a day past expiry.
    #[serde(default)]
    pub seen_commands: BTreeMap<Uuid, i64>,
    #[serde(default)]
    pub merged_sha256: Option<String>,
    /// When the signed discovery document was last read and verified (contract §8), and the
    /// device API majors it listed.
    #[serde(default)]
    pub discovery_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub server_device_api: Vec<u32>,
    #[serde(default = "default_poll")]
    pub poll_interval_secs: u64,
    /// Push broker port from `mdm.agent_config@1` `mqtt_port` (`None`: 8883).
    #[serde(default)]
    pub mqtt_port: Option<u16>,
    /// `mdm.agent_config@1` `report_games`: the inventory section `games` is sent.
    #[serde(default)]
    pub report_games: bool,
    /// What each plugin changed, by `type#id`, so a dropped setting can be undone.
    #[serde(default)]
    pub applied: BTreeMap<String, Value>,
    /// Offline unlock secret, base64url.
    #[serde(default)]
    pub offline_secret: Option<String>,
    #[serde(default)]
    pub inventory_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub inventory_at: Option<DateTime<Utc>>,
    /// The host name the last inventory carried.
    #[serde(default)]
    pub inventory_host: Option<String>,
    #[serde(default)]
    pub last_sync: Option<DateTime<Utc>>,
    /// When the last successful round started (Unix seconds): safe apply of Windows service
    /// settings (`plugins::services`) only trusts a change once a sync that started after it
    /// worked.
    #[serde(default)]
    pub last_ok_started: Option<i64>,
    #[serde(default)]
    pub last_error: Option<String>,
    /// Since when the server says this device must be enrolled again: its certificate expired
    /// longer ago than the grace window. The next full round clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reenroll_since: Option<DateTime<Utc>>,
    /// Each setting's state from the last time the policy was applied (online or offline), for
    /// the user's apps over the local socket (`crate::local`).
    #[serde(default)]
    pub last_settings: Vec<mdm_core::api::SettingReport>,
    #[serde(default)]
    pub last_checked_at: Option<DateTime<Utc>>,
    /// Lab only: talk plain HTTP (no pinning, no mTLS).
    #[serde(default)]
    pub allow_http: bool,
    /// Credential vault: the version each managed account is set to, by account name. Restored
    /// with the rest of this file from a snapshot, which is how the server spots a rollback.
    #[serde(default)]
    pub vault: BTreeMap<String, VaultAccount>,
    /// Self-update: last check, the update in progress, versions that were rolled back.
    #[serde(default)]
    pub update: crate::update::UpdateState,
    /// Disk encryption (`mdm.disk_encryption@1`): the user must set a startup PIN of at least
    /// this many digits (shown by the tray; the PIN itself is never stored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_pin_needed: Option<u32>,
    /// Linux disk encryption: the user must give the drive's passphrase once (`Some(true)`: and
    /// choose a PIN of `disk_pin_needed` digits). The passphrase itself is never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_luks_setup: Option<bool>,
    /// Wrong clocks (contract §33, crate::clock): the last time known to be right, and where the
    /// service's uptime clock stood then, so the floor moves on while the clock can't be trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_good_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_good_mono: Option<(String, u64)>,
    /// When a signed timestamp was last asked for (uptime clock: run and seconds), and what the
    /// inventory's `os.clock` reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_asked_mono: Option<(String, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<mdm_core::signed_time::ClockReport>,
    /// Disk encryption: a startup PIN is set and the policy lets the user change it to one of at
    /// least this many digits (`change_startup_pin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_pin_change: Option<u32>,
    /// When the agent last looked whether the local accounts changed between inventories
    /// (`password_reset::ACCOUNTS_CHECK_SECS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts_checked_at: Option<DateTime<Utc>>,
    /// The agent version that last completed a round (`update::new_version`); absent before the
    /// first one and in the state of agents that didn't keep it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round_version: Option<String>,
    /// This round asks for the held key manifest again (`update::new_version`).
    #[serde(skip)]
    pub manifest_again: bool,
}

#[cfg(test)]
impl State {
    /// An enrolled-looking state with nothing held, for unit tests.
    pub fn default_for_tests() -> State {
        let nil = "00000000-0000-0000-0000-000000000000";
        serde_json::from_value(serde_json::json!({
            "server": "http://127.0.0.1:1", "device_id": nil, "tenant_id": nil, "credential": "",
            "trust": {"tenant_id": nil, "roots": []}
        }))
        .expect("test state")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultAccount {
    #[serde(default)]
    pub counter: Option<i64>,
    #[serde(default)]
    pub epoch: Option<String>,
    #[serde(default)]
    pub set_at: Option<DateTime<Utc>>,
    /// Escrowed and being set; still here after a crash means the outcome is unknown.
    #[serde(default)]
    pub pending: Option<VaultPending>,
    /// What the OS shows for the password after the agent set it (Linux: SHA-256 of the shadow
    /// hash; Windows: PasswordLastSet), to notice a change made outside the MDM.
    #[serde(default)]
    pub os_marker: Option<String>,
    /// The agent (or MyDM's network install) made the account.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub made: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPending {
    pub counter: i64,
    pub epoch: String,
}

fn default_poll() -> u64 {
    300
}

pub struct Store {
    pub dir: PathBuf,
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Store { dir: dir.into() }
    }
    pub fn state_path(&self) -> PathBuf {
        self.dir.join(STATE_FILE)
    }
    pub fn key_path(&self) -> PathBuf {
        self.dir.join("device-key.pem")
    }

    /// Exclusive lock over a load-change-save of the state, so the service and a `mdm-agent sync`
    /// run by hand never overwrite each other's undo records. Released when dropped.
    pub fn lock(&self) -> Result<std::fs::File> {
        std::fs::create_dir_all(&self.dir).context("creating the state directory")?;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir.join("state.lock"))
            .context("opening state.lock")?;
        f.lock().context("locking the state")?;
        Ok(f)
    }

    pub fn load(&self) -> Result<Option<State>> {
        match std::fs::read(self.state_path()) {
            // A byte-order mark (an editor or PowerShell 5's Set-Content wrote the file) is not corruption.
            Ok(b) => Ok(Some(
                serde_json::from_slice(b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&b))
                    .context("state.json is corrupt")?,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("reading state.json"),
        }
    }

    pub fn save(&self, s: &State) -> Result<()> {
        write_private(&self.state_path(), &serde_json::to_vec_pretty(s)?)
    }

    /// The device key: from the state, or (older layout) from `device-key.pem`.
    pub fn key_of(&self, st: &State) -> Result<Option<String>> {
        match &st.device_key {
            Some(k) => Ok(Some(k.clone())),
            None => self.device_key(),
        }
    }

    pub fn device_key(&self) -> Result<Option<String>> {
        match std::fs::read_to_string(self.key_path()) {
            Ok(k) => Ok(Some(k)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("reading the device key"),
        }
    }

    pub fn save_device_key(&self, pem: &str) -> Result<()> {
        write_private(&self.key_path(), pem.as_bytes())
    }

    /// Forget the enrollment (after unenroll).
    pub fn clear(&self) -> Result<()> {
        crate::password_reset::clear(&self.dir);
        crate::removal::clear(&self.dir);
        crate::store_history::clear(&self.dir);
        for p in [self.state_path(), self.key_path()] {
            match std::fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("removing {}", p.display())),
            }
        }
        Ok(())
    }
}

/// Write through a temporary file and rename, so a crash never leaves half a file; owner-only.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("no parent directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    restrict_dir(dir);
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

/// Create (or empty) a file only the agent can read, in a directory only it can enter, for writing
/// in pieces (large package downloads).
pub fn create_private(path: &Path) -> Result<std::fs::File> {
    let dir = path.parent().context("no parent directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    restrict_dir(dir);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("writing {}", path.display()))
}

#[cfg(unix)]
fn restrict_dir(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
}

/// `%ProgramData%\MyDM` keeps the ACL it inherits; nothing to do here, and a developer run under
/// a user account keeps the inherited ACL.
#[cfg(not(unix))]
fn restrict_dir(_dir: &Path) {}
