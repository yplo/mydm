// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! One sync round (docs/contracts/v1.md §5–7), the Rust twin of the Android `SyncEngine`: verify
//! every envelope against the trust store, refuse downgrades and replays, keep only policies an
//! accepted group manifest references by hash, merge, and hand back the commands to run.

use crate::state::State;
use chrono::{DateTime, Utc};
use mdm_core::api::{CommandResult, SyncResponse};
use mdm_core::envelope::{Envelope, VerifyError};
use mdm_core::keys::PayloadType;
use mdm_core::policy::{
    merge, Command, CommandStatus, CommandType, GroupManifest, GroupMembership, MergedPolicy,
    PolicyRef, PolicyVersion, GROUP_MEMBERSHIP_FORMAT,
};
use mdm_core::Platform;
use std::collections::BTreeMap;

#[derive(Debug, Default)]
pub struct Outcome {
    /// Merged policy from everything held.
    pub merged: Option<MergedPolicy>,
    /// Verified, new, unexpired commands for this device, oldest first.
    pub commands: Vec<Command>,
    /// Results to send without running anything (rejected or unsupported).
    pub acks: Vec<CommandResult>,
    /// Verification problems, reported as events.
    pub problems: Vec<String>,
}

fn expect(env: &Envelope, t: PayloadType) -> Result<(), VerifyError> {
    if env.payload_type == t {
        Ok(())
    } else {
        Err(VerifyError::WrongRole {
            kid: env.kid.clone(),
            payload: env.payload_type,
        })
    }
}

/// A signed group list (`group_membership@1`) this device may take: signed by a command key,
/// for this tenant and device, and newer than the last one taken.
fn membership(st: &State, env: &Envelope, now: DateTime<Utc>) -> Result<GroupMembership, String> {
    expect(env, PayloadType::GroupMembership).map_err(|e| e.to_string())?;
    let m: GroupMembership = st.trust.open(env, now).map_err(|e| e.to_string())?;
    if m.format != GROUP_MEMBERSHIP_FORMAT {
        return Err(format!("unknown format {}", m.format));
    }
    if m.tenant_id != st.trust.tenant_id {
        return Err(VerifyError::WrongTenant.to_string());
    }
    if m.device_id != st.device_id {
        return Err("the list is for another device".into());
    }
    if let Some(held) = st.membership_counter {
        if m.counter <= held {
            return Err(format!(
                "counter {} is not newer than the last one taken ({held})",
                m.counter
            ));
        }
    }
    Ok(m)
}

pub fn key(policy_id: &uuid::Uuid, version: i64) -> String {
    format!("{policy_id}#{version}")
}

/// Apply a sync response to the held state.
pub fn apply(st: &mut State, r: &SyncResponse, platform: Platform, now: DateTime<Utc>) -> Outcome {
    let mut out = Outcome::default();
    st.poll_interval_secs = u64::from(r.poll_interval_secs).max(30);

    // 1. Key manifests first: everything after may be signed by keys they announce.
    for env in &r.key_manifests {
        if let Err(e) = st.trust.accept_manifest(env) {
            out.problems.push(format!("key_manifest: {e}"));
        }
    }

    // 2. Group manifests: verified, same tenant, revision never goes back.
    for env in &r.group_manifests {
        let res = (|| {
            expect(env, PayloadType::GroupManifest)?;
            let gm: GroupManifest = st.trust.open(env, now)?;
            if gm.tenant_id != st.trust.tenant_id {
                return Err(VerifyError::WrongTenant);
            }
            if let Some(held) = st.group_revisions.get(&gm.group_id) {
                if gm.revision < *held {
                    return Err(VerifyError::Downgrade {
                        held: *held,
                        got: gm.revision,
                    });
                }
            }
            Ok(gm)
        })();
        match res {
            Ok(gm) => {
                st.group_revisions.insert(gm.group_id, gm.revision);
                st.group_manifests.insert(gm.group_id, gm);
            }
            Err(e) => out.problems.push(format!("group_manifest: {e}")),
        }
    }
    // The server names every group the device is in now, signed for this device (contract §7):
    // manifests of groups the device left go, and with them those groups' policies (undone below
    // like any unassigned setting). The revisions stay, so an old manifest of such a group is
    // still refused. Without a list, or with one that fails to verify, names another device or
    // tenant, or isn't newer than the last one taken, everything held stays.
    if let Some(env) = &r.group_membership {
        match membership(st, env, now) {
            Ok(m) => {
                st.membership_counter = Some(m.counter);
                let before = st.group_manifests.len();
                st.group_manifests.retain(|g, _| m.group_ids.contains(g));
                if st.group_manifests.len() < before {
                    tracing::info!(
                        dropped = before - st.group_manifests.len(),
                        "group manifests of groups this device left dropped"
                    );
                }
            }
            Err(e) => out.problems.push(format!("group_membership: {e}")),
        }
    }

    // 3. Policies: only those a held group manifest references, with that exact hash.
    let wanted: BTreeMap<String, String> = st
        .group_manifests
        .values()
        .flat_map(|g| g.policies.iter())
        .map(|p| (key(&p.policy_id, p.version), p.sha256.clone()))
        .collect();
    for env in &r.policies {
        let res = (|| {
            expect(env, PayloadType::PolicyVersion)?;
            let p: PolicyVersion = st.trust.open(env, now)?;
            if p.tenant_id != st.trust.tenant_id {
                return Err(VerifyError::WrongTenant);
            }
            Ok((p, env.payload_sha256()?))
        })();
        match res {
            Ok((p, sha)) => {
                let k = key(&p.policy_id, p.version);
                match wanted.get(&k) {
                    None => {} // not referenced: ignore
                    Some(w) if *w == sha => {
                        st.policies.insert(k, p);
                    }
                    Some(_) => out.problems.push(format!(
                        "policy: {k} does not match the hash its group manifest names"
                    )),
                }
            }
            Err(e) => out.problems.push(format!("policy: {e}")),
        }
    }
    st.policies.retain(|k, _| wanted.contains_key(k));

    // 4. Merge everything held.
    let refs: Vec<PolicyRef> = st
        .group_manifests
        .values()
        .flat_map(|g| g.policies.iter().cloned())
        .collect();
    let held: Vec<PolicyVersion> = st.policies.values().cloned().collect();
    let merged = merge(&refs, &held, platform);
    st.merged_sha256 = merged.sha256().ok();
    out.merged = Some(merged);

    // 5. Commands: verified, for this device, unexpired, never run twice.
    let now_s = now.timestamp();
    st.seen_commands.retain(|_, exp| *exp >= now_s - 86_400);
    for env in &r.commands {
        let res = (|| {
            expect(env, PayloadType::Command)?;
            st.trust.open::<Command>(env, now)
        })();
        match res {
            Ok(c) => {
                if st.seen_commands.contains_key(&c.command_id) {
                    continue;
                }
                if c.device_id != st.device_id || c.tenant_id != st.trust.tenant_id {
                    out.problems
                        .push(format!("command {}: not for this device", c.command_id));
                    out.acks.push(result(
                        c.command_id,
                        CommandStatus::Rejected,
                        "not for this device",
                        now,
                    ));
                    continue;
                }
                if c.expires_at < now {
                    out.acks.push(result(
                        c.command_id,
                        CommandStatus::Rejected,
                        "expired",
                        now,
                    ));
                    continue;
                }
                st.seen_commands
                    .insert(c.command_id, c.expires_at.timestamp());
                if c.command_type == CommandType::Unknown {
                    out.acks.push(result(
                        c.command_id,
                        CommandStatus::Unsupported,
                        "unknown command type",
                        now,
                    ));
                    continue;
                }
                out.commands.push(c);
            }
            Err(e) => out.problems.push(format!("command: {e}")),
        }
    }
    out
}

pub fn result(
    id: uuid::Uuid,
    status: CommandStatus,
    detail: &str,
    at: DateTime<Utc>,
) -> CommandResult {
    CommandResult {
        command_id: id,
        status,
        detail: (!detail.is_empty()).then(|| detail.chars().take(2000).collect()),
        at: Some(at),
    }
}
