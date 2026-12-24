// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! MQTT push (PLAN.md, "MQTT push"): a TLS connection to the broker with the device certificate,
//! subscribed to the device's own `cmd` and `msg` topics and its groups' `notify` topics. A message
//! is only a nudge: the agent then runs a normal sync round, which fetches and verifies everything,
//! so a lost or forged message can't change anything. Without a certificate or HTTPS there is no
//! push and the agent keeps polling.

use crate::net::{self, Tls};
use crate::network::{self, Changes};
use crate::state::Store;
use anyhow::{bail, Context, Result};
use bytes::BytesMut;
use rumqttc::{
    ConnAck, Connect, ConnectReturnCode, Packet, PingReq, PubAck, Publish, QoS, Subscribe,
    SubscribeFilter,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

/// Default push broker port; `mdm.agent_config@1` `mqtt_port` overrides it.
pub const MQTT_PORT: u16 = 8883;
const KEEPALIVE: Duration = Duration::from_secs(60);
const MAX_PACKET: usize = 256 * 1024;

/// Keep a push connection up for as long as the agent runs; `nudge` wakes the sync loop. On a new
/// network it connects again at once: the old connection would look alive for minutes.
pub async fn run(store: &Store, nudge: Arc<Notify>, mut networks: Changes) {
    let mut failures = 0u32;
    loop {
        let started = std::time::Instant::now();
        networks.borrow_and_update();
        let ended = tokio::select! {
            r = connect_and_listen(store, &nudge) => r,
            _ = network::changed(&mut networks) => {
                failures = 0;
                continue;
            }
        };
        match ended {
            Ok(()) => failures = 0,
            Err(e) => {
                if started.elapsed() > Duration::from_secs(300) {
                    failures = 0;
                }
                failures += 1;
                tracing::debug!(error = %format!("{e:#}"), failures, "push connection ended");
            }
        }
        let wait = crate::agent::backoff(15, 900, failures);
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
            _ = network::changed(&mut networks) => failures = 0,
        }
    }
}

async fn write(
    s: &mut (impl AsyncWriteExt + Unpin),
    f: impl FnOnce(&mut BytesMut) -> Result<usize, rumqttc::Error>,
) -> Result<()> {
    let mut b = BytesMut::new();
    f(&mut b).map_err(|e| anyhow::anyhow!("mqtt encode: {e:?}"))?;
    s.write_all(&b).await?;
    s.flush().await?;
    Ok(())
}

async fn read(s: &mut (impl AsyncReadExt + Unpin), buf: &mut BytesMut) -> Result<Packet> {
    loop {
        match Packet::read(buf, MAX_PACKET) {
            Ok(p) => return Ok(p),
            Err(rumqttc::Error::InsufficientBytes(_)) => {}
            Err(e) => bail!("mqtt decode: {e:?}"),
        }
        if s.read_buf(buf).await? == 0 {
            bail!("broker closed the connection");
        }
    }
}

async fn connect_and_listen(store: &Store, nudge: &Notify) -> Result<()> {
    let Some(st) = store.load()? else {
        bail!("not enrolled");
    };
    let key = store
        .key_of(&st)?
        .context("no device certificate: push needs mTLS")?;
    let url = reqwest::Url::parse(&st.server)?;
    if url.scheme() != "https" || st.cert_chain.is_empty() {
        bail!("push needs an https server and a device certificate");
    }
    let host = url.host_str().context("no host")?.to_string();
    let revoked = net::revoked_of(&st);
    let (cfg, _) = net::tls_config(&Tls {
        roots: &st.root_cas,
        revoked: &revoked,
        identity: Some((&st.cert_chain, &key)),
    })?;
    let tcp = tokio::time::timeout(Duration::from_secs(20), async {
        let addrs = net::resolve(&host, st.mqtt_port.unwrap_or(MQTT_PORT)).await?;
        tokio::net::TcpStream::connect(addrs.as_slice()).await
    })
    .await??;
    let name = rustls::pki_types::ServerName::try_from(host.clone())?;
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await?;

    let (tenant, device) = (st.tenant_id, st.device_id);
    let mut connect = Connect::new(device.to_string());
    connect.keep_alive = KEEPALIVE.as_secs() as u16;
    connect.clean_session = true;
    write(&mut s, |b| connect.write(b)).await?;
    let mut buf = BytesMut::new();
    match tokio::time::timeout(Duration::from_secs(20), read(&mut s, &mut buf)).await?? {
        Packet::ConnAck(ConnAck {
            code: ConnectReturnCode::Success,
            ..
        }) => {}
        other => bail!("broker refused the connection: {other:?}"),
    }
    let mut topics = vec![
        format!("mdm/v1/{tenant}/dev/{device}/cmd"),
        format!("mdm/v1/{tenant}/dev/{device}/msg"),
    ];
    topics.extend(
        st.group_manifests
            .keys()
            .map(|g| format!("mdm/v1/{tenant}/grp/{g}/notify")),
    );
    let sub = Subscribe::new_many(
        topics
            .iter()
            .map(|t| SubscribeFilter::new(t.clone(), QoS::AtLeastOnce)),
    );
    write(&mut s, |b| sub.write(b)).await?;
    let status = Publish::new(
        format!("mdm/v1/{tenant}/dev/{device}/status"),
        QoS::AtMostOnce,
        r#"{"v":1,"online":true}"#,
    );
    write(&mut s, |b| status.write(b)).await?;
    tracing::info!(topics = topics.len(), "push connected");

    let mut ping = tokio::time::interval(KEEPALIVE * 3 / 4);
    ping.tick().await;
    loop {
        tokio::select! {
            p = read(&mut s, &mut buf) => match p? {
                Packet::Publish(p) => {
                    tracing::info!(topic = %p.topic, "push nudge");
                    if p.qos == QoS::AtLeastOnce {
                        write(&mut s, |b| PubAck::new(p.pkid).write(b)).await?;
                    }
                    // A settings sync nudge wakes the person's mydm-sync, not a sync round.
                    if !crate::usersync::take_push(&p.payload) {
                        nudge.notify_one();
                    }
                }
                Packet::Disconnect => bail!("broker disconnected"),
                _ => {}
            },
            _ = ping.tick() => write(&mut s, |b| PingReq.write(b)).await?,
        }
    }
}
