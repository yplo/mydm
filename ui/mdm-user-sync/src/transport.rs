// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The calls `mydm-sync` makes (contract docs/contracts/v1.md §36.4 and §36.5): relayed by the
//! agent over `agent_local@1` ([`Agent`]), which fills in the caller's OS account, or answered by
//! an in-memory server with the same compare-and-set rules for tests ([`Memory`]).

use anyhow::{anyhow, Result};
use mdm_core::local::{Op, UserSyncStatus};
use mdm_core::user_sync::crypto::VaultHeader;
use mdm_core::user_sync::wire::{
    Change, ChangeResult, LinkRequest, LinkResponse, PullResponse, PushRequest, PushResponse,
    PutVault, PutVaultResponse, Usage, VaultResponse, WireItem,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// A refusal the client acts on (other failures are plain errors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// This OS account isn't linked to a device user (404 from the server).
    NotLinked,
    /// The policy doesn't turn settings sync on for this device or account.
    Disabled,
    /// The vault was replaced or reset since this device last read it.
    StaleVault,
    /// Over a limit (`which`: item, batch, per_user, items, total).
    OverLimit(String),
    /// The server doesn't serve settings sync (an older server).
    Unavailable,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::NotLinked => write!(f, "this account isn't linked to a MyDM user yet"),
            Refused::Disabled => write!(f, "settings sync isn't turned on for this device"),
            Refused::StaleVault => write!(f, "your sync data was reset or its password changed"),
            Refused::OverLimit(w) => write!(f, "over the sync storage limit ({w})"),
            Refused::Unavailable => write!(
                f,
                "settings sync isn't available on your organisation's server"
            ),
        }
    }
}
impl std::error::Error for Refused {}

/// The settings sync calls.
pub trait Transport {
    fn status(&mut self) -> Result<UserSyncStatus>;
    fn link(&mut self, req: &LinkRequest) -> Result<LinkResponse>;
    fn get_vault(&mut self) -> Result<VaultResponse>;
    fn put_vault(
        &mut self,
        header: &VaultHeader,
        base_header_version: i64,
    ) -> Result<PutVaultResponse>;
    fn reset(&mut self) -> Result<()>;
    fn pull(&mut self, since: i64) -> Result<PullResponse>;
    fn push(&mut self, header_version: i64, changes: Vec<Change>) -> Result<PushResponse>;
    /// Waits for a nudge newer than `cursor`; true when one came.
    fn wait(&mut self, cursor: i64) -> Result<bool>;
}

/// Maps the server's status to a refusal where the client must act on it.
fn check(status: u16, body: &Value) -> Result<()> {
    match status {
        200..=299 => Ok(()),
        404 => Err(Refused::NotLinked.into()),
        403 => Err(Refused::Disabled.into()),
        409 if body["result"] == "stale_vault" => Err(Refused::StaleVault.into()),
        413 | 507 => {
            Err(Refused::OverLimit(body["which"].as_str().unwrap_or("limit").to_string()).into())
        }
        s => Err(anyhow!(
            "the server answered {s}: {}",
            body["error"]["message"].as_str().unwrap_or("")
        )),
    }
}

/// Over the agent's local socket.
pub struct Agent {
    client: mdm_ui_core::Client,
}

impl Agent {
    pub fn connect() -> Result<Agent> {
        Ok(Agent {
            client: mdm_ui_core::Client::connect()?,
        })
    }

    pub fn connect_to(addr: &str, check_server: bool) -> Result<Agent> {
        Ok(Agent {
            client: mdm_ui_core::Client::connect_to(addr, check_server)?,
        })
    }

    fn call(&mut self, op: Op, body: Option<&Value>, since: Option<i64>) -> Result<Value> {
        let a = self.client.usersync(op, body, since).map_err(|e| {
            if e.to_string().contains("(unsupported)") || e.to_string().contains("(unknown_op)") {
                anyhow::Error::from(Refused::Unavailable)
            } else {
                e
            }
        })?;
        check(a.status, &a.body)?;
        Ok(a.body)
    }
}

impl Transport for Agent {
    fn status(&mut self) -> Result<UserSyncStatus> {
        Ok(serde_json::from_value(self.call(
            Op::UsersyncStatus,
            None,
            None,
        )?)?)
    }
    fn link(&mut self, req: &LinkRequest) -> Result<LinkResponse> {
        // A refused link is an answer, not an error.
        let a = self
            .client
            .usersync(Op::UsersyncLink, Some(&serde_json::to_value(req)?), None)?;
        match a.status {
            200..=299 | 401 | 403 | 423 | 429 => Ok(serde_json::from_value(a.body)?),
            _ => {
                check(a.status, &a.body)?;
                Ok(serde_json::from_value(a.body)?)
            }
        }
    }
    fn get_vault(&mut self) -> Result<VaultResponse> {
        Ok(serde_json::from_value(self.call(
            Op::UsersyncGetVault,
            None,
            None,
        )?)?)
    }
    fn put_vault(&mut self, header: &VaultHeader, base: i64) -> Result<PutVaultResponse> {
        let body = serde_json::to_value(PutVault {
            os_account: String::new(),
            header: header.clone(),
            base_header_version: base,
        })?;
        let a = self
            .client
            .usersync(Op::UsersyncPutVault, Some(&body), None)?;
        if a.status == 409 {
            return Ok(serde_json::from_value(a.body)?);
        }
        check(a.status, &a.body)?;
        Ok(serde_json::from_value(a.body)?)
    }
    fn reset(&mut self) -> Result<()> {
        self.call(Op::UsersyncReset, None, None).map(|_| ())
    }
    fn pull(&mut self, since: i64) -> Result<PullResponse> {
        Ok(serde_json::from_value(self.call(
            Op::UsersyncPull,
            None,
            Some(since),
        )?)?)
    }
    fn push(&mut self, header_version: i64, changes: Vec<Change>) -> Result<PushResponse> {
        let body = serde_json::to_value(PushRequest {
            os_account: String::new(),
            header_version,
            changes,
        })?;
        Ok(serde_json::from_value(self.call(
            Op::UsersyncPush,
            Some(&body),
            None,
        )?)?)
    }
    fn wait(&mut self, cursor: i64) -> Result<bool> {
        self.client
            .set_timeout(std::time::Duration::from_secs(26 * 60));
        let b = self.call(Op::UsersyncWait, None, Some(cursor));
        self.client.set_timeout(std::time::Duration::from_secs(30));
        Ok(b?["changed"] == true)
    }
}

/// One stored item: (version, ciphertext, tombstone, seq, device).
pub type Stored = (i64, String, bool, i64, Uuid);

/// What the in-memory server holds for one person (shared by several [`Memory`] devices).
#[derive(Debug, Default)]
pub struct MemoryServer {
    pub header: Option<VaultHeader>,
    pub header_version: i64,
    pub seq: i64,
    pub complete_since: i64,
    pub items: BTreeMap<String, Stored>,
    pub limit: i64,
    /// Largest upload in ciphertext bytes, like `user_sync.max_batch_kb` (0: no limit).
    pub batch_limit: usize,
    /// How many uploads were refused as too large.
    pub refused_batches: usize,
}

/// A device talking to a [`MemoryServer`] (tests): the same compare-and-set as the real server.
#[derive(Clone)]
pub struct Memory {
    pub server: Arc<Mutex<MemoryServer>>,
    pub tenant: Uuid,
    pub user: Uuid,
    pub device: Uuid,
    pub setting: Value,
}

impl Memory {
    pub fn new(server: Arc<Mutex<MemoryServer>>, tenant: Uuid, user: Uuid) -> Memory {
        Memory {
            server,
            tenant,
            user,
            device: Uuid::new_v4(),
            setting: json!({"enabled": true}),
        }
    }

    fn usage(&self, s: &MemoryServer) -> Usage {
        Usage {
            used: s.items.values().map(|i| i.1.len() as i64).sum(),
            limit: if s.limit > 0 { s.limit } else { 10 << 20 },
            server_time: chrono::Utc::now().to_rfc3339(),
        }
    }
}

impl Transport for Memory {
    fn status(&mut self) -> Result<UserSyncStatus> {
        Ok(UserSyncStatus {
            enabled: self.setting["enabled"] == true,
            setting: self.setting.clone(),
            os_account: "tester".into(),
            device_id: Some(self.device.to_string()),
            platform: crate::platform().into(),
        })
    }
    fn link(&mut self, _req: &LinkRequest) -> Result<LinkResponse> {
        Ok(LinkResponse {
            result: "ok".into(),
            tenant_id: Some(self.tenant),
            user_id: Some(self.user),
            username: Some("tester".into()),
            retry_after_secs: None,
        })
    }
    fn get_vault(&mut self) -> Result<VaultResponse> {
        let s = self.server.lock().unwrap();
        Ok(VaultResponse {
            tenant_id: self.tenant,
            user_id: self.user,
            header: s.header.clone(),
            header_version: s.header_version,
            // The floor, so tests run as quickly as the format allows.
            kdf_m_kib: Some(mdm_core::user_sync::crypto::KDF_MIN_MEMORY_KIB),
            usage: self.usage(&s),
        })
    }
    fn put_vault(&mut self, header: &VaultHeader, base: i64) -> Result<PutVaultResponse> {
        let mut s = self.server.lock().unwrap();
        if base != s.header_version {
            return Ok(PutVaultResponse {
                result: "conflict".into(),
                header_version: s.header_version,
            });
        }
        s.header = Some(header.clone());
        s.header_version += 1;
        Ok(PutVaultResponse {
            result: "ok".into(),
            header_version: s.header_version,
        })
    }
    fn reset(&mut self) -> Result<()> {
        let mut s = self.server.lock().unwrap();
        s.header = None;
        s.header_version += 1;
        s.items.clear();
        s.seq += 1;
        s.complete_since = s.seq;
        Ok(())
    }
    fn pull(&mut self, since: i64) -> Result<PullResponse> {
        let s = self.server.lock().unwrap();
        let mut items: Vec<(&String, &Stored)> =
            s.items.iter().filter(|(_, i)| i.3 > since).collect();
        items.sort_by_key(|(_, i)| i.3);
        Ok(PullResponse {
            items: items
                .iter()
                .map(|(id, i)| WireItem {
                    item_id: (*id).clone(),
                    version: i.0,
                    ciphertext: i.1.clone(),
                    tombstone: i.2,
                    device_id: Some(i.4),
                    updated_at: chrono::Utc::now().to_rfc3339(),
                })
                .collect(),
            cursor: s.seq,
            more: false,
            complete_since: s.complete_since,
            usage: self.usage(&s),
        })
    }
    fn push(&mut self, header_version: i64, changes: Vec<Change>) -> Result<PushResponse> {
        let mut s = self.server.lock().unwrap();
        if header_version != s.header_version {
            return Err(Refused::StaleVault.into());
        }
        let bytes: usize = changes.iter().map(|c| c.ciphertext.len()).sum();
        if s.batch_limit > 0 && bytes > s.batch_limit {
            s.refused_batches += 1;
            let usage = self.usage(&s);
            return Ok(PushResponse {
                result: "over_limit".into(),
                which: Some("batch".into()),
                results: vec![],
                usage,
            });
        }
        let mut results = vec![];
        for c in changes {
            let cur = s.items.get(&c.item_id).map(|i| i.0).unwrap_or(0);
            if cur != c.base_version {
                let current = s.items.get(&c.item_id).cloned().map(|i| WireItem {
                    item_id: c.item_id.clone(),
                    version: i.0,
                    ciphertext: i.1,
                    tombstone: i.2,
                    device_id: Some(i.4),
                    updated_at: chrono::Utc::now().to_rfc3339(),
                });
                results.push(ChangeResult {
                    item_id: c.item_id,
                    result: "conflict".into(),
                    version: cur,
                    current,
                });
                continue;
            }
            s.seq += 1;
            let seq = s.seq;
            s.items.insert(
                c.item_id.clone(),
                (cur + 1, c.ciphertext, c.tombstone, seq, self.device),
            );
            results.push(ChangeResult {
                item_id: c.item_id,
                result: "ok".into(),
                version: cur + 1,
                current: None,
            });
        }
        let usage = self.usage(&s);
        Ok(PushResponse {
            result: "ok".into(),
            which: None,
            results,
            usage,
        })
    }
    fn wait(&mut self, cursor: i64) -> Result<bool> {
        Ok(self.server.lock().unwrap().seq > cursor)
    }
}
