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
    let mut c = pool.acquire().await.unwrap();
    let t = mdm_core::DEFAULT_TENANT_ID;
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

    // Acks over MQTT are recorded.
    let mut ack = Publish::new(
        format!("mdm/v1/{t}/dev/{dev}/ack"),
        QoS::AtLeastOnce,
        json!({"v": 1, "results": [{"command_id": cmd, "status": "done"}]}).to_string(),
    );
    ack.pkid = 5;
    send(&mut c, |b| ack.write(b)).await;
    assert!(matches!(recv(&mut c, &mut buf).await.unwrap(), Packet::PubAck(a) if a.pkid == 5));
    let list = mdm_db::commands::list(&pool, t, dev, 5).await.unwrap();
    assert_eq!(list[0].status, "done");

    // Publishing to another device's topic ends the connection.
    let bad = Publish::new(format!("mdm/v1/{t}/dev/{other}/ack"), QoS::AtMostOnce, "{}");
    send(&mut c, |b| bad.write(b)).await;
    assert!(recv(&mut c, &mut buf).await.is_none());
}
