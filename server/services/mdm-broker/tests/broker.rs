// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Broker ACLs and push, over an in-memory stream (TLS is exercised in mdm-device's pki_flow).

use bytes::BytesMut;
use mdm_broker::{forward, handle, Registry};
use rumqttc::{
    Connect, Login, Packet, PingReq, Publish, QoS, Subscribe, SubscribeFilter, SubscribeReasonCode,
};
use serde_json::json;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::RwLock;
use uuid::Uuid;

async fn send(
    s: &mut DuplexStream,
    f: impl FnOnce(&mut BytesMut) -> Result<usize, rumqttc::Error>,
) {
    let mut b = BytesMut::new();
    f(&mut b).unwrap();
    s.write_all(&b).await.unwrap();
}

async fn recv(s: &mut DuplexStream, buf: &mut BytesMut) -> Option<Packet> {
    loop {
        if let Ok(p) = Packet::read(buf, 1 << 20) {
            return Some(p);
        }
        let n = tokio::time::timeout(Duration::from_secs(5), s.read_buf(buf))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
    }
}

/// An enrolled device (credential login) in a group.
async fn device(pool: &PgPool) -> (Uuid, Uuid, String) {
    device_in(pool, mdm_core::DEFAULT_TENANT_ID).await
}

/// The same in tenant `t`.
async fn device_in(pool: &PgPool, t: Uuid) -> (Uuid, Uuid, String) {
    let mut c = pool.acquire().await.unwrap();
    let g = mdm_db::groups::create(&mut c, t, &format!("g-{}", Uuid::new_v4()))
        .await
        .unwrap()
        .unwrap();
    let cred = mdm_core::secrets::generate_secret("mdmdev");
    let tok = Uuid::now_v7();
    sqlx::query("INSERT INTO enrollment_tokens (id, tenant_id, token_hash, max_uses, expires_at, created_by) VALUES ($1, $2, $3, 1, now() + interval '1 hour', 't')")
        .bind(tok).bind(t).bind(format!("s1$x{tok}")).execute(&mut *c).await.unwrap();
    let d = mdm_db::devices::insert(
        &mut c,
        &mdm_db::devices::NewDevice {
            tenant_id: t,
            platform: "android",
            hostname: None,
            serial: None,
            serial_source: None,
            os_version: None,
            agent_version: None,
            device_group_id: Some(g.id),
            enrollment_token_id: tok,
            credential_hash: &mdm_core::secrets::hash_secret(&cred),
            enrollment_detected: None,
        },
    )
    .await
    .unwrap();
    (d.id, g.id, cred)
}

/// What mdm-device's worker does with the queue, under that service's own login.
async fn work_off(pool: &PgPool) {
    let device = mdm_db::roles::as_device(pool);
    while mdm_device::ingest::round(&device).await.unwrap() == Some(true) {}
}

/// A signed-in MQTT connection of a device.
async fn connected(pool: &PgPool, dev: Uuid, cred: &str) -> (DuplexStream, BytesMut) {
    let reg: Registry = Arc::new(RwLock::new(HashMap::new()));
    let (mut c, s) = tokio::io::duplex(1 << 16);
    tokio::spawn(handle(s, None, mdm_db::roles::as_broker(pool), reg));
    let mut conn = Connect::new(dev.to_string());
    conn.login = Some(Login::new(dev.to_string(), cred));
    send(&mut c, |b| conn.write(b)).await;
    let mut buf = BytesMut::new();
    assert!(
        matches!(recv(&mut c, &mut buf).await.unwrap(), Packet::ConnAck(a) if a.code == rumqttc::ConnectReturnCode::Success)
    );
    (c, buf)
}

async fn command(pool: &PgPool, dev: Uuid, command_type: &str) -> Uuid {
    let id = Uuid::now_v7();
    let mut c = pool.acquire().await.unwrap();
    mdm_db::commands::insert(
        &mut c,
        &mdm_db::commands::NewCommand {
            id,
            tenant_id: mdm_core::DEFAULT_TENANT_ID,
            device_id: dev,
            command_type,
            params: &json!({}),
            envelope: &json!({"format": "envelope@1", "type": "command"}),
            kid: "k",
            issued_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            created_by: "test",
        },
    )
    .await
    .unwrap();
    id
}

/// Sends the results and waits until the broker has taken them.
async fn acked(c: &mut DuplexStream, buf: &mut BytesMut, dev: Uuid, results: serde_json::Value) {
    let t = mdm_core::DEFAULT_TENANT_ID;
    let mut p = Publish::new(
        format!("mdm/v1/{t}/dev/{dev}/ack"),
        QoS::AtLeastOnce,
        json!({"v": 1, "results": results}).to_string(),
    );
    p.pkid = 7;
    send(c, |b| p.write(b)).await;
    assert!(matches!(recv(c, buf).await.unwrap(), Packet::PubAck(a) if a.pkid == 7));
}

async fn queued(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM ingest_queue")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn status(pool: &PgPool, table: &str, id: Uuid) -> String {
    sqlx::query_scalar(&format!("SELECT status FROM {table} WHERE id = $1"))
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A result over MQTT has the same consequences as one over HTTPS: a finished unenroll retires the
/// device and is audited. Results for closed commands and other devices' commands aren't queued.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_unenroll_reported_over_mqtt_retires_the_device(pool: PgPool) {
    let (dev, _, cred) = device(&pool).await;
    let (other, _, _) = device(&pool).await;
    let theirs = command(&pool, other, "unenroll").await;
    let failed = command(&pool, dev, "unenroll").await;
    let (mut c, mut buf) = connected(&pool, dev, &cred).await;

    // Another device's command, one nobody issued, and a result that isn't final.
    let nothing = json!([
        {"command_id": theirs, "status": "done"},
        {"command_id": Uuid::now_v7(), "status": "done"},
        {"command_id": failed, "status": "pending"},
    ]);
    acked(&mut c, &mut buf, dev, nothing).await;
    assert_eq!(queued(&pool).await, 0);

    // One that failed closes the command and leaves the device enrolled.
    let detail = format!("no\u{0} {}", "x".repeat(3000));
    let result = json!([{"command_id": failed, "status": "failed", "detail": detail}]);
    acked(&mut c, &mut buf, dev, result.clone()).await;
    assert_eq!(queued(&pool).await, 1);
    work_off(&pool).await;
    assert_eq!(queued(&pool).await, 0);
    assert_eq!(status(&pool, "device_commands", failed).await, "failed");
    assert_ne!(status(&pool, "devices", dev).await, "retired");
    acked(&mut c, &mut buf, dev, result).await;
    assert_eq!(queued(&pool).await, 0, "the command is closed");

    let left = command(&pool, dev, "unenroll").await;
    let result = json!([{"command_id": left, "status": "done"}]);
    acked(&mut c, &mut buf, dev, result).await;
    work_off(&pool).await;
    assert_eq!(status(&pool, "device_commands", left).await, "done");
    assert_eq!(status(&pool, "devices", dev).await, "retired");
    assert_ne!(status(&pool, "devices", other).await, "retired");
    let why: serde_json::Value =
        sqlx::query_scalar("SELECT detail FROM audit_log WHERE action = 'device.retire'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(why["command"], json!(left));
    let via: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT detail->>'via' FROM audit_log WHERE action = 'device.command_result' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(via, vec![Some("mqtt".into()), Some("mqtt".into())]);
}

/// An unenroll whose approval an admin took back while the device was already carrying it out.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_cancelled_unenroll_that_ran_is_passed_on(pool: PgPool) {
    let (dev, _, cred) = device(&pool).await;
    let ran = command(&pool, dev, "unenroll").await;
    let lapsed = command(&pool, dev, "unenroll").await;
    sqlx::query(
        "UPDATE device_commands SET status = 'expired',
                result_detail = CASE WHEN id = $1 THEN 'cancelled' END",
    )
    .bind(ran)
    .execute(&pool)
    .await
    .unwrap();
    let (mut c, mut buf) = connected(&pool, dev, &cred).await;
    let result = json!([{"command_id": lapsed, "status": "done"}]);
    acked(&mut c, &mut buf, dev, result).await;
    assert_eq!(queued(&pool).await, 0);
    let result = json!([{"command_id": ran, "status": "done"}]);
    acked(&mut c, &mut buf, dev, result).await;
    assert_eq!(queued(&pool).await, 1);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn acl_and_push(pool: PgPool) {
    let reg: Registry = Arc::new(RwLock::new(HashMap::new()));
    tokio::spawn(forward(mdm_db::roles::as_broker(&pool), reg.clone()));
    let t = mdm_core::DEFAULT_TENANT_ID;
    let (dev, group, cred) = device(&pool).await;
    let (other, _, _) = device(&pool).await;

    // Wrong credential: refused.
    let (mut c, s) = tokio::io::duplex(1 << 16);
    tokio::spawn(handle(
        s,
        None,
        mdm_db::roles::as_broker(&pool),
        reg.clone(),
    ));
    let mut conn = Connect::new("x");
    conn.login = Some(Login::new(dev.to_string(), "nope"));
    send(&mut c, |b| conn.write(b)).await;
    let mut buf = BytesMut::new();
    match recv(&mut c, &mut buf).await.unwrap() {
        Packet::ConnAck(a) => assert_ne!(a.code, rumqttc::ConnectReturnCode::Success),
        p => panic!("{p:?}"),
    }

    // Right credential.
    let (mut c, s) = tokio::io::duplex(1 << 16);
    tokio::spawn(handle(
        s,
        None,
        mdm_db::roles::as_broker(&pool),
        reg.clone(),
    ));
    let mut conn = Connect::new(dev.to_string());
    conn.login = Some(Login::new(dev.to_string(), cred.clone()));
    send(&mut c, |b| conn.write(b)).await;
    let mut buf = BytesMut::new();
    assert!(
        matches!(recv(&mut c, &mut buf).await.unwrap(), Packet::ConnAck(a) if a.code == rumqttc::ConnectReturnCode::Success)
    );

    // Own topics and own group: granted. Another device's topic: refused.
    let mine = format!("mdm/v1/{t}/dev/{dev}/cmd");
    let notify = format!("mdm/v1/{t}/grp/{group}/notify");
    let theirs = format!("mdm/v1/{t}/dev/{other}/cmd");
    let mut sub = Subscribe::new_many(vec![
        SubscribeFilter::new(mine.clone(), QoS::AtLeastOnce),
        SubscribeFilter::new(notify.clone(), QoS::AtLeastOnce),
        SubscribeFilter::new(theirs, QoS::AtLeastOnce),
        SubscribeFilter::new("#".into(), QoS::AtLeastOnce),
    ]);
    sub.pkid = 1;
    send(&mut c, |b| sub.write(b)).await;
    match recv(&mut c, &mut buf).await.unwrap() {
        Packet::SubAck(a) => assert_eq!(
            a.return_codes,
            vec![
                SubscribeReasonCode::Success(QoS::AtLeastOnce),
                SubscribeReasonCode::Success(QoS::AtLeastOnce),
                SubscribeReasonCode::Failure,
                SubscribeReasonCode::Failure,
            ]
        ),
        p => panic!("{p:?}"),
    }
    send(&mut c, |b| PingReq.write(b)).await;
    assert!(matches!(
        recv(&mut c, &mut buf).await.unwrap(),
        Packet::PingResp
    ));

    // A command for this device is pushed when its transaction commits.
    let cmd = Uuid::now_v7();
    let mut tx = pool.begin().await.unwrap();
    mdm_db::commands::insert(
        &mut tx,
        &mdm_db::commands::NewCommand {
            id: cmd,
            tenant_id: t,
            device_id: dev,
            command_type: "lock",
            params: &json!({}),
            envelope: &json!({"format": "envelope@1", "type": "command"}),
            kid: "k",
            issued_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            created_by: "test",
        },
    )
    .await
    .unwrap();
    sqlx::query("SELECT pg_notify('mdm_push', $1)")
        .bind(json!({"kind": "command", "device_id": dev, "command_id": cmd}).to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    match recv(&mut c, &mut buf).await.unwrap() {
        Packet::Publish(p) => {
            assert_eq!(p.topic, mine);
            let v: serde_json::Value = serde_json::from_slice(&p.payload).unwrap();
            assert_eq!(
                (v["v"].clone(), v["envelope"]["type"].clone()),
                (json!(1), json!("command"))
            );
        }
        p => panic!("{p:?}"),
    }
    // Group nudge after a policy change.
    sqlx::query("SELECT pg_notify('mdm_push', $1)")
        .bind(
            json!({"kind": "policy", "tenant_id": t, "group_id": group, "revision": 7}).to_string(),
        )
        .execute(&pool)
        .await
        .unwrap();
    match recv(&mut c, &mut buf).await.unwrap() {
        Packet::Publish(p) => assert_eq!(p.topic, notify),
        p => panic!("{p:?}"),
    }

    // Acks over MQTT are recorded, by mdm-device from the ingest queue.
    let mut ack = Publish::new(
        format!("mdm/v1/{t}/dev/{dev}/ack"),
        QoS::AtLeastOnce,
        json!({"v": 1, "results": [{"command_id": cmd, "status": "done"}]}).to_string(),
    );
    ack.pkid = 5;
    send(&mut c, |b| ack.write(b)).await;
    assert!(matches!(recv(&mut c, &mut buf).await.unwrap(), Packet::PubAck(a) if a.pkid == 5));
    work_off(&pool).await;
    let list = mdm_db::commands::list(&pool, t, dev, 5).await.unwrap();
    assert_eq!(list[0].status, "done");

    // Publishing to another device's topic ends the connection.
    let bad = Publish::new(format!("mdm/v1/{t}/dev/{other}/ack"), QoS::AtMostOnce, "{}");
    send(&mut c, |b| bad.write(b)).await;
    assert!(recv(&mut c, &mut buf).await.is_none());
}

/// A signed-in connection of a device.
async fn connected_in(
    pool: &PgPool,
    reg: &Registry,
    dev: Uuid,
    cred: &str,
) -> (DuplexStream, BytesMut) {
    let (mut c, s) = tokio::io::duplex(1 << 16);
    tokio::spawn(handle(s, None, mdm_db::roles::as_broker(pool), reg.clone()));
    let mut conn = Connect::new(dev.to_string());
    conn.login = Some(Login::new(dev.to_string(), cred.to_string()));
    send(&mut c, |b| conn.write(b)).await;
    let mut buf = BytesMut::new();
    match recv(&mut c, &mut buf).await.unwrap() {
        Packet::ConnAck(a) => assert_eq!(a.code, rumqttc::ConnectReturnCode::Success),
        p => panic!("{p:?}"),
    }
    (c, buf)
}

/// Subscribe to `topics`: which of them were granted.
async fn granted(c: &mut DuplexStream, buf: &mut BytesMut, topics: &[String]) -> Vec<bool> {
    let mut sub = Subscribe::new_many(
        topics
            .iter()
            .map(|t| SubscribeFilter::new(t.clone(), QoS::AtLeastOnce))
            .collect::<Vec<_>>(),
    );
    sub.pkid = 1;
    send(c, |b| sub.write(b)).await;
    match recv(c, buf).await.unwrap() {
        Packet::SubAck(a) => a
            .return_codes
            .iter()
            .map(|r| *r != SubscribeReasonCode::Failure)
            .collect(),
        p => panic!("{p:?}"),
    }
}

/// Cross-tenant isolation (docs/design/multi-tenancy.md, "Testing"): a device of another tenant
/// reads and writes no topic of this one, whatever mix of IDs it names.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn another_tenants_topics_are_closed(pool: PgPool) {
    let reg: Registry = Arc::new(RwLock::new(HashMap::new()));
    tokio::spawn(forward(mdm_db::roles::as_broker(&pool), reg.clone()));
    let ta = mdm_core::DEFAULT_TENANT_ID;
    let tb = Uuid::now_v7();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'second')")
        .bind(tb)
        .execute(&pool)
        .await
        .unwrap();
    let (a, ga, cred_a) = device(&pool).await;
    let (b, gb, cred_b) = device_in(&pool, tb).await;
    let (mut ca, mut buf_a) = connected_in(&pool, &reg, a, &cred_a).await;
    let (mut cb, mut buf_b) = connected_in(&pool, &reg, b, &cred_b).await;

    // A's topics, for A: all granted, so B's refusals below mean something.
    let of_a = [
        format!("mdm/v1/{ta}/dev/{a}/cmd"),
        format!("mdm/v1/{ta}/dev/{a}/msg"),
        format!("mdm/v1/{ta}/grp/{ga}/notify"),
    ];
    assert_eq!(
        granted(&mut ca, &mut buf_a, &of_a).await,
        [true, true, true]
    );
    let mut wanted = of_a.to_vec();
    wanted.extend([
        // One half right, the other of the other tenant.
        format!("mdm/v1/{ta}/dev/{b}/cmd"),
        format!("mdm/v1/{tb}/dev/{a}/cmd"),
        format!("mdm/v1/{ta}/grp/{gb}/notify"),
        format!("mdm/v1/{tb}/grp/{ga}/notify"),
        // Wildcards that would take A's topics in.
        format!("mdm/v1/{ta}/#"),
        "mdm/v1/+/dev/+/cmd".to_string(),
        "mdm/v1/+/grp/+/notify".to_string(),
        "#".to_string(),
        // B's own, last.
        format!("mdm/v1/{tb}/dev/{b}/cmd"),
        format!("mdm/v1/{tb}/grp/{gb}/notify"),
    ]);
    let got = granted(&mut cb, &mut buf_b, &wanted).await;
    for (i, (topic, ok)) in wanted.iter().zip(&got).enumerate() {
        assert_eq!(*ok, i >= wanted.len() - 2, "{topic}");
    }
    assert_eq!(got.len(), wanted.len());

    // A policy change in A's group reaches A's device and not B's.
    sqlx::query("SELECT pg_notify('mdm_push', $1)")
        .bind(json!({"kind": "policy", "tenant_id": ta, "group_id": ga, "revision": 7}).to_string())
        .execute(&pool)
        .await
        .unwrap();
    match recv(&mut ca, &mut buf_a).await.unwrap() {
        Packet::Publish(p) => assert_eq!(p.topic, of_a[2]),
        p => panic!("{p:?}"),
    }
    send(&mut cb, |b| PingReq.write(b)).await;
    let next = recv(&mut cb, &mut buf_b).await.unwrap();
    assert!(matches!(next, Packet::PingResp), "{next:?}");

    // B's ack for A's command, on B's own topic: taken, and changes nothing.
    let cmd = Uuid::now_v7();
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::commands::insert(
        &mut conn,
        &mdm_db::commands::NewCommand {
            id: cmd,
            tenant_id: ta,
            device_id: a,
            command_type: "lock",
            params: &json!({}),
            envelope: &json!({"format": "envelope@1", "type": "command"}),
            kid: "k",
            issued_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            created_by: "test",
        },
    )
    .await
    .unwrap();
    drop(conn);
    let before = mdm_db::commands::list(&pool, ta, a, 5).await.unwrap()[0]
        .status
        .clone();
    let done = json!({"v": 1, "results": [{"command_id": cmd, "status": "done"}]}).to_string();
    let mut ack = Publish::new(
        format!("mdm/v1/{tb}/dev/{b}/ack"),
        QoS::AtLeastOnce,
        done.clone(),
    );
    ack.pkid = 5;
    send(&mut cb, |b| ack.write(b)).await;
    let next = recv(&mut cb, &mut buf_b).await.unwrap();
    assert!(
        matches!(&next, Packet::PubAck(p) if p.pkid == 5),
        "{next:?}"
    );
    assert_eq!(queued(&pool).await, 0);
    let now = mdm_db::commands::list(&pool, ta, a, 5).await.unwrap();
    assert_eq!(now[0].status, before);

    // The same on A's topic: the broker ends the connection, and nothing changes.
    let mut ack = Publish::new(
        format!("mdm/v1/{ta}/dev/{a}/ack"),
        QoS::AtLeastOnce,
        done.clone(),
    );
    ack.pkid = 6;
    send(&mut cb, |b| ack.write(b)).await;
    assert!(recv(&mut cb, &mut buf_b).await.is_none());
    assert_eq!(queued(&pool).await, 0);
    let now = mdm_db::commands::list(&pool, ta, a, 5).await.unwrap();
    assert_eq!(now[0].status, before);

    // A's own ack counts, once mdm-device has worked off the queue.
    let mut ack = Publish::new(format!("mdm/v1/{ta}/dev/{a}/ack"), QoS::AtLeastOnce, done);
    ack.pkid = 7;
    send(&mut ca, |b| ack.write(b)).await;
    let next = recv(&mut ca, &mut buf_a).await.unwrap();
    assert!(
        matches!(&next, Packet::PubAck(p) if p.pkid == 7),
        "{next:?}"
    );
    assert_eq!(queued(&pool).await, 1);
    work_off(&pool).await;
    let now = mdm_db::commands::list(&pool, ta, a, 5).await.unwrap();
    assert_eq!(now[0].status, "done");
}
