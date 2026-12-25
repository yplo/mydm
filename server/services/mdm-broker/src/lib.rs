// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mdm-broker`: MQTT push for devices (PLAN.md, "Messaging and push (MQTT)"; contract §11).
//!
//! MQTT only carries small nudges and signed commands; policies and files are still pulled over
//! HTTPS and signature-checked, and every command also waits in the per-device outbox for the next
//! sync, so a lost MQTT message loses nothing.
//!
//! This is a small MQTT 3.1.1 server of our own (packet codec from `rumqttc`), because the ACL rules
//! are the point: a device may subscribe only to its own `mdm/v1/{tenant}/dev/{id}/cmd|msg` topics and
//! its group's `mdm/v1/{tenant}/grp/{group}/notify`, and publish only to its own `ack` and `status`.
//! Identity comes from the TLS client certificate (exact SHA-256 of a live device certificate) or,
//! as the interim fallback, username = device ID and password = device credential.
//!
//! Server side: `mdm-api` writes `NOTIFY mdm_push` in the same transaction as a new command or group
//! manifest (no message bus: PostgreSQL LISTEN/NOTIFY), and this service forwards it to connected
//! devices. QoS 1 out, no persistent sessions: the HTTPS sync is the catch-up path.

use bytes::BytesMut;
use mdm_core::policy::CommandStatus;
use rumqttc::{
    ConnAck, ConnectReturnCode, Packet, PubAck, Publish, QoS, SubAck, SubscribeReasonCode,
};
use serde::Deserialize;
use sqlx::postgres::PgListener;
use sqlx::PgPool;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, RwLock};
use uuid::Uuid;

pub const MAX_PACKET: usize = 256 * 1024;

#[derive(Clone)]
pub struct Session {
    tenant_id: Uuid,
    group_id: Option<Uuid>,
    tx: mpsc::Sender<Publish>,
}

pub type Registry = Arc<RwLock<HashMap<Uuid, Session>>>;

#[derive(Debug, Clone)]
struct Identity {
    device_id: Uuid,
    tenant_id: Uuid,
    group_id: Option<Uuid>,
}

impl Identity {
    fn dev_topic(&self, leaf: &str) -> String {
        format!("mdm/v1/{}/dev/{}/{leaf}", self.tenant_id, self.device_id)
    }
    /// Topics this device may subscribe to.
    fn may_subscribe(&self, t: &str) -> bool {
        t == self.dev_topic("cmd")
            || t == self.dev_topic("msg")
            || self
                .group_id
                .is_some_and(|g| t == format!("mdm/v1/{}/grp/{g}/notify", self.tenant_id))
    }
}

/// Topic for a device's commands (contract §11).
fn cmd_topic(tenant: Uuid, device: Uuid) -> String {
    format!("mdm/v1/{tenant}/dev/{device}/cmd")
}

async fn identify_by_cert(pool: &PgPool, sha: &str) -> anyhow::Result<Option<Identity>> {
    let Some(c) = mdm_db::pki::live_device_cert(pool, sha).await? else {
        return Ok(None);
    };
    let Some(id) = c.device_id else {
        return Ok(None);
    };
    identity(pool, c.tenant_id, id).await
}

async fn identity(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> anyhow::Result<Option<Identity>> {
    Ok(mdm_db::devices::get(pool, tenant_id, id)
        .await?
        .filter(|d| d.status != "retired")
        .map(|d| Identity {
            device_id: d.id,
            tenant_id,
            group_id: d.device_group_id,
        }))
}

async fn read_packet<S: AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut BytesMut,
) -> anyhow::Result<Packet> {
    loop {
        match Packet::read(buf, MAX_PACKET) {
            Ok(p) => return Ok(p),
            Err(rumqttc::Error::InsufficientBytes(_)) => {}
            Err(e) => anyhow::bail!("bad packet: {e:?}"),
        }
        let n = s.read_buf(buf).await?;
        if n == 0 {
            anyhow::bail!("connection closed");
        }
    }
}

async fn write<S: AsyncWrite + Unpin>(
    s: &mut S,
    f: impl FnOnce(&mut BytesMut) -> Result<usize, rumqttc::Error>,
) -> anyhow::Result<()> {
    let mut out = BytesMut::new();
    f(&mut out).map_err(|e| anyhow::anyhow!("encode: {e:?}"))?;
    s.write_all(&out).await?;
    s.flush().await?;
    Ok(())
}

#[derive(Deserialize)]
struct AckMsg {
    #[serde(default)]
    results: Vec<mdm_core::api::CommandResult>,
}

/// One device connection: CONNECT, then subscriptions, nudges out, acks in.
pub async fn handle<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    cert_sha: Option<String>,
    pool: PgPool,
    reg: Registry,
) -> anyhow::Result<()> {
    let mut buf = BytesMut::with_capacity(4096);
    let connect = match tokio::time::timeout(Duration::from_secs(10), read_packet(&mut s, &mut buf))
        .await??
    {
        Packet::Connect(c) => c,
        _ => anyhow::bail!("expected CONNECT"),
    };
    let ident = match &cert_sha {
        Some(sha) => identify_by_cert(&pool, sha).await?,
        None => match &connect.login {
            // Interim: username = device ID, password = bearer credential (until mTLS is mandatory).
            Some(l) => match mdm_db::devices::find_by_credential(
                &pool,
                &mdm_core::secrets::hash_secret_all(&l.password),
            )
            .await?
            {
                Some(d) if d.id.to_string() == l.username => {
                    identity(&pool, d.tenant_id, d.id).await?
                }
                _ => None,
            },
            None => None,
        },
    };
    let Some(ident) = ident else {
        write(&mut s, |b| {
            ConnAck::new(ConnectReturnCode::NotAuthorized, false).write(b)
        })
        .await?;
        anyhow::bail!("unknown device");
    };
    write(&mut s, |b| {
        ConnAck::new(ConnectReturnCode::Success, false).write(b)
    })
    .await?;
    tracing::info!(device = %ident.device_id, via = if cert_sha.is_some() { "certificate" } else { "credential" }, "device connected");
    let (tx, mut rx) = mpsc::channel::<Publish>(64);
    reg.write().await.insert(
        ident.device_id,
        Session {
            tenant_id: ident.tenant_id,
            group_id: ident.group_id,
            tx,
        },
    );
    let _ = touch(&pool, ident.device_id).await;

    let keepalive = Duration::from_secs((connect.keep_alive.max(10) as u64) * 3 / 2);
    let mut subs: HashSet<String> = HashSet::new();
    let mut pkid: u16 = 0;
    let result: anyhow::Result<()> = async {
        loop {
            tokio::select! {
                pkt = tokio::time::timeout(keepalive, read_packet(&mut s, &mut buf)) => {
                    match pkt?? {
                        Packet::Subscribe(sub) => {
                            let codes = sub.filters.iter().map(|f| {
                                if ident.may_subscribe(&f.path) {
                                    subs.insert(f.path.clone());
                                    SubscribeReasonCode::Success(if f.qos == QoS::AtMostOnce { QoS::AtMostOnce } else { QoS::AtLeastOnce })
                                } else {
                                    tracing::warn!(device = %ident.device_id, topic = %f.path, "subscription refused");
                                    SubscribeReasonCode::Failure
                                }
                            }).collect();
                            write(&mut s, |b| SubAck::new(sub.pkid, codes).write(b)).await?;
                        }
                        Packet::Unsubscribe(u) => {
                            for t in &u.topics { subs.remove(t); }
                            write(&mut s, |b| rumqttc::UnsubAck::new(u.pkid).write(b)).await?;
                        }
                        Packet::Publish(p) => {
                            if p.topic == ident.dev_topic("ack") {
                                if let Ok(m) = serde_json::from_slice::<AckMsg>(&p.payload) {
                                    queue_acks(&pool, &ident, m.results).await?;
                                }
                            } else if p.topic == ident.dev_topic("status") {
                                touch(&pool, ident.device_id).await?;
                            } else {
                                anyhow::bail!("publish to a topic this device doesn't own: {}", p.topic);
                            }
                            if p.qos == QoS::AtLeastOnce {
                                write(&mut s, |b| PubAck::new(p.pkid).write(b)).await?;
                            }
                        }
                        Packet::PingReq => write(&mut s, |b| rumqttc::PingResp.write(b)).await?,
                        Packet::PubAck(_) => {}
                        Packet::Disconnect => return Ok(()),
                        other => anyhow::bail!("unexpected packet {other:?}"),
                    }
                }
                Some(mut p) = rx.recv() => {
                    if subs.contains(&p.topic) {
                        pkid = pkid.wrapping_add(1).max(1);
                        p.pkid = pkid;
                        write(&mut s, |b| p.write(b)).await?;
                    }
                }
            }
        }
    }
    .await;
    reg.write().await.remove(&ident.device_id);
    tracing::info!(device = %ident.device_id, "device disconnected");
    result
}

async fn touch(pool: &PgPool, id: Uuid) -> sqlx::Result<()> {
    let mut c = pool.acquire().await?;
    mdm_db::devices::touch(&mut c, id).await
}

/// The longest `detail` of a result that is passed on, in characters.
const MAX_DETAIL: usize = 2000;

/// Hand a device's command results to `mdm-device` through the ingest queue. What follows from a
/// result (an unenrolled device is retired and its certificates revoked, a refused admin right or a
/// password reset is closed) is done there, once for both ways a result can come; this service's
/// login has no rights for it. Results for commands that aren't this device's, or that are closed,
/// are left out, so nobody can fill the queue with them.
async fn queue_acks(
    pool: &PgPool,
    ident: &Identity,
    mut results: Vec<mdm_core::api::CommandResult>,
) -> anyhow::Result<()> {
    results.truncate(500);
    results.retain(|r| !matches!(r.status, CommandStatus::Pending | CommandStatus::Unknown));
    let ids: Vec<Uuid> = results.iter().map(|r| r.command_id).collect();
    let mut open: HashSet<Uuid> = mdm_db::commands::awaiting_result(pool, ident.device_id, &ids)
        .await?
        .into_iter()
        .collect();
    // The first result of a command counts.
    results.retain(|r| open.remove(&r.command_id));
    if results.is_empty() {
        return Ok(());
    }
    for r in &mut results {
        if let Some(d) = &mut r.detail {
            // PostgreSQL's `jsonb` refuses NUL.
            *d = d.chars().filter(|c| *c != '\0').take(MAX_DETAIL).collect();
        }
    }
    let payload = serde_json::to_value(mdm_core::api::AckRequest { results })?;
    mdm_db::ingest::push_acks(pool, ident.tenant_id, ident.device_id, &payload).await?;
    Ok(())
}

/// What `mdm-api` puts on the `mdm_push` channel.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Push {
    Command {
        device_id: Uuid,
        command_id: Uuid,
    },
    Policy {
        tenant_id: Uuid,
        group_id: Uuid,
        revision: i64,
    },
    /// The policies of these devices may have changed without their group's manifest changing: a
    /// user group, its members or a device's user (docs/design/user-groups.md).
    DevicePolicy {
        tenant_id: Uuid,
        device_ids: Vec<Uuid>,
    },
    /// A person's synced settings changed (docs/contracts/v1.md §36.4): nudge their other
    /// devices on their own `msg` topic; the device pulls and decrypts.
    UserSync {
        tenant_id: Uuid,
        device_ids: Vec<Uuid>,
        cursor: i64,
    },
    #[serde(other)]
    Unknown,
}

pub async fn forward(pool: PgPool, reg: Registry) -> anyhow::Result<()> {
    let mut l = PgListener::connect_with(&pool).await?;
    l.listen("mdm_push").await?;
    loop {
        let n = l.recv().await?;
        match serde_json::from_str::<Push>(n.payload()) {
            Ok(Push::Command {
                device_id,
                command_id,
            }) => {
                let Some(sess) = reg.read().await.get(&device_id).cloned() else {
                    continue;
                };
                let env: Option<serde_json::Value> = sqlx::query_scalar(
                    "SELECT envelope FROM device_commands WHERE id = $1 AND device_id = $2",
                )
                .bind(command_id)
                .bind(device_id)
                .fetch_optional(&pool)
                .await?;
                if let Some(env) = env {
                    let body = serde_json::json!({"v": 1, "envelope": env});
                    let _ = sess.tx.try_send(Publish::new(
                        cmd_topic(sess.tenant_id, device_id),
                        QoS::AtLeastOnce,
                        body.to_string(),
                    ));
                }
            }
            Ok(Push::Policy {
                tenant_id,
                group_id,
                revision,
            }) => {
                let topic = format!("mdm/v1/{tenant_id}/grp/{group_id}/notify");
                let body =
                    serde_json::json!({"v": 1, "kind": "policy", "revision": revision}).to_string();
                for s in reg
                    .read()
                    .await
                    .values()
                    .filter(|s| s.tenant_id == tenant_id && s.group_id == Some(group_id))
                {
                    let _ =
                        s.tx.try_send(Publish::new(topic.clone(), QoS::AtLeastOnce, body.clone()));
                }
            }
            Ok(Push::UserSync {
                tenant_id,
                device_ids,
                cursor,
            }) => {
                let body =
                    serde_json::json!({"v": 1, "kind": "user_sync", "cursor": cursor}).to_string();
                let reg = reg.read().await;
                for d in device_ids {
                    if let Some(s) = reg.get(&d).filter(|s| s.tenant_id == tenant_id) {
                        let _ = s.tx.try_send(Publish::new(
                            format!("mdm/v1/{tenant_id}/dev/{d}/msg"),
                            QoS::AtLeastOnce,
                            body.clone(),
                        ));
                    }
                }
            }
            Ok(Push::DevicePolicy {
                tenant_id,
                device_ids,
            }) => {
                let body = serde_json::json!({"v": 1, "kind": "policy"}).to_string();
                let reg = reg.read().await;
                for d in device_ids {
                    if let Some(s) = reg.get(&d).filter(|s| s.tenant_id == tenant_id) {
                        let _ = s.tx.try_send(Publish::new(
                            format!("mdm/v1/{tenant_id}/dev/{d}/msg"),
                            QoS::AtLeastOnce,
                            body.clone(),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}
