// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Lab only: the phase 0 broker load spike (docs/design/messaging-and-push-mqtt.md, "Load spike").
//!
//! Seeds N devices with their own certificates into a lab database, then connects every one of
//! them to a running `mdm-broker` over TLS with the certificate (mTLS identity, as agents do),
//! subscribes each to its own `cmd` topic and its group's `notify`, keeps them alive with pings and
//! measures: connect rate and failures, the broker's memory and CPU (Linux, `--broker-pid`), a
//! policy nudge fanned out to every device, and a sample of per-device command pushes.
//!
//! ```sh
//! cargo run --release -p mdm-broker --example load -- --db postgres://… --broker 127.0.0.1:8883 \
//!     --devices 20000 --groups 20 --broker-pid $(pidof mdm-broker) [--sources 127.0.0.1,127.0.0.2]
//! ```
//! Run `server/deploy/lab-mqtt-load.sh`, which builds everything and starts the broker. Never point
//! it at a real installation: it writes devices and certificates (all named `load-…`).

use anyhow::Context;
use bytes::BytesMut;
use rumqttc::{Connect, Packet, PingReq, PubAck, QoS, Subscribe, SubscribeFilter};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::DigitallySignedStruct;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Semaphore};
use uuid::Uuid;

struct Args {
    db: String,
    broker: SocketAddr,
    devices: usize,
    groups: usize,
    concurrency: usize,
    hold_secs: u64,
    commands: usize,
    broker_pid: Option<u32>,
    sources: Vec<IpAddr>,
}

fn args() -> anyhow::Result<Args> {
    let mut a = Args {
        db: std::env::var("MDM_DATABASE_URL").unwrap_or_default(),
        broker: "127.0.0.1:8883".parse()?,
        devices: 1000,
        groups: 10,
        concurrency: 500,
        hold_secs: 60,
        commands: 1000,
        broker_pid: None,
        sources: vec![],
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().with_context(|| format!("{k} needs a value"))?;
        match k.as_str() {
            "--db" => a.db = v,
            "--broker" => a.broker = v.parse()?,
            "--devices" => a.devices = v.parse()?,
            "--groups" => a.groups = v.parse()?,
            "--concurrency" => a.concurrency = v.parse()?,
            "--hold" => a.hold_secs = v.parse()?,
            "--commands" => a.commands = v.parse()?,
            "--broker-pid" => a.broker_pid = Some(v.parse()?),
            "--sources" => {
                a.sources = v
                    .split(',')
                    .map(|s| s.trim().parse())
                    .collect::<Result<_, _>>()?
            }
            _ => anyhow::bail!("unknown option {k}"),
        }
    }
    anyhow::ensure!(!a.db.is_empty(), "--db or MDM_DATABASE_URL is needed");
    Ok(a)
}

/// Lab tool: the broker's certificate is the lab server's own; trust is not what is measured.
#[derive(Debug)]
struct AnyServer(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

struct Dev {
    id: Uuid,
    group: Uuid,
    cert: Vec<u8>,
    key: Vec<u8>,
}

/// Devices, groups and certificates in the lab database (reused when already there).
async fn seed(pool: &sqlx::PgPool, a: &Args) -> anyhow::Result<Vec<Dev>> {
    let t = mdm_core::DEFAULT_TENANT_ID;
    let ca: Uuid = sqlx::query_scalar(
        "SELECT id FROM cert_authorities WHERE tenant_id = $1 AND role = 'device_identity' AND status = 'active' LIMIT 1",
    )
    .bind(t)
    .fetch_optional(pool)
    .await?
    .context("no active device identity CA: run lab-setup.sh first")?;
    // Old runs: their certificates are retired so only this run's keys log in.
    sqlx::query("UPDATE issued_certs SET revoked_at = now(), revocation_reason = 'load test' WHERE subject LIKE 'CN=load-%' AND revoked_at IS NULL")
        .execute(pool)
        .await?;
    let mut c = pool.acquire().await?;
    let mut groups = vec![];
    for g in 0..a.groups {
        let name = format!("load-{g}");
        let id: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM device_groups WHERE tenant_id = $1 AND name = $2")
                .bind(t)
                .bind(&name)
                .fetch_optional(&mut *c)
                .await?;
        groups.push(match id {
            Some(id) => id,
            None => {
                mdm_db::groups::create(&mut c, t, &name)
                    .await?
                    .context("group")?
                    .id
            }
        });
    }
    let tok = Uuid::now_v7();
    sqlx::query("INSERT INTO enrollment_tokens (id, tenant_id, token_hash, max_uses, expires_at, created_by) VALUES ($1, $2, $3, 1, now() + interval '1 hour', 'load-test')")
        .bind(tok).bind(t).bind(format!("s1$load{tok}")).execute(&mut *c).await?;

    // Keys and certificates: P-256 like the agents', self-signed (the broker checks the exact
    // SHA-256 against issued_certs; the chain is not what the spike measures).
    let started = Instant::now();
    let n = a.devices;
    let keys = tokio::task::spawn_blocking(move || {
        use rayon_free::par_map;
        par_map(n, |i| {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
            p.distinguished_name
                .push(rcgen::DnType::CommonName, format!("load-{i}"));
            let cert = p.self_signed(&key).unwrap();
            (cert.der().to_vec(), key.serialize_der())
        })
    })
    .await?;
    println!(
        "seed: {} keys and certificates in {:.1} s",
        keys.len(),
        started.elapsed().as_secs_f64()
    );

    let started = Instant::now();
    let mut devs = Vec::with_capacity(n);
    let mut tx = pool.begin().await?;
    for (i, (cert, key)) in keys.into_iter().enumerate() {
        let group = groups[i % groups.len()];
        let d = mdm_db::devices::insert(
            &mut tx,
            &mdm_db::devices::NewDevice {
                tenant_id: t,
                platform: "linux",
                hostname: Some(&format!("load-{i}")),
                serial: None,
                serial_source: None,
                os_version: None,
                agent_version: Some("load"),
                device_group_id: Some(group),
                enrollment_token_id: tok,
                credential_hash: &mdm_core::secrets::hash_secret(&format!("load-{tok}-{i}")),
                enrollment_detected: None,
            },
        )
        .await?;
        let now = chrono::Utc::now();
        mdm_db::pki::record_issued(
            &mut tx,
            t,
            ca,
            Some(d.id),
            &mdm_pki::sha256_hex(&cert),
            &format!("{i:x}"),
            &format!("CN=load-{i}"),
            now,
            now + chrono::Duration::days(2),
        )
        .await?;
        devs.push(Dev {
            id: d.id,
            group,
            cert,
            key,
        });
    }
    tx.commit().await?;
    println!(
        "seed: {} devices in {} groups in {:.1} s",
        devs.len(),
        groups.len(),
        started.elapsed().as_secs_f64()
    );
    Ok(devs)
}

/// A tiny parallel map over the CPUs, so the tool needs no thread-pool crate.
mod rayon_free {
    pub fn par_map<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
        let threads = std::thread::available_parallelism().map_or(4, |p| p.get());
        let chunk = n.div_ceil(threads).max(1);
        let f = &f;
        std::thread::scope(|s| {
            let hs: Vec<_> = (0..n)
                .step_by(chunk)
                .map(|start| {
                    s.spawn(move || (start..(start + chunk).min(n)).map(f).collect::<Vec<T>>())
                })
                .collect();
            hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
        })
    }
}

enum Event {
    Connected(Duration),
    Failed(String),
    Received {
        device: Uuid,
        kind: &'static str,
        at: Instant,
    },
}

async fn read_packet<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut BytesMut,
) -> anyhow::Result<Packet> {
    loop {
        match Packet::read(buf, 1 << 20) {
            Ok(p) => return Ok(p),
            Err(rumqttc::Error::InsufficientBytes(_)) => {}
            Err(e) => anyhow::bail!("bad packet: {e:?}"),
        }
        if s.read_buf(buf).await? == 0 {
            anyhow::bail!("closed");
        }
    }
}

async fn send<S: tokio::io::AsyncWrite + Unpin>(
    s: &mut S,
    f: impl FnOnce(&mut BytesMut) -> Result<usize, rumqttc::Error>,
) -> anyhow::Result<()> {
    let mut b = BytesMut::new();
    f(&mut b).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    s.write_all(&b).await?;
    Ok(())
}

/// One simulated agent: TLS with its certificate, CONNECT, SUBSCRIBE, then pings and receipts.
async fn device(
    d: Dev,
    tenant: Uuid,
    broker: SocketAddr,
    source: Option<IpAddr>,
    gate: Arc<Semaphore>,
    ev: mpsc::UnboundedSender<Event>,
) {
    let permit = gate.acquire_owned().await.unwrap();
    let started = Instant::now();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let setup = async {
        let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServer(provider.clone())))
            .with_client_auth_cert(
                vec![CertificateDer::from(d.cert)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(d.key)),
            )?;
        let sock = if broker.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        if let Some(ip) = source {
            sock.bind(SocketAddr::new(ip, 0))?;
        }
        let tcp = sock.connect(broker).await?;
        let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost")?, tcp)
            .await?;
        let mut buf = BytesMut::with_capacity(1024);
        let mut conn = Connect::new(d.id.to_string());
        conn.keep_alive = 60;
        send(&mut s, |b| conn.write(b)).await?;
        match read_packet(&mut s, &mut buf).await? {
            Packet::ConnAck(a) if a.code == rumqttc::ConnectReturnCode::Success => {}
            p => anyhow::bail!("refused: {p:?}"),
        }
        let mut sub = Subscribe::new_many(vec![
            SubscribeFilter::new(
                format!("mdm/v1/{tenant}/dev/{}/cmd", d.id),
                QoS::AtLeastOnce,
            ),
            SubscribeFilter::new(
                format!("mdm/v1/{tenant}/grp/{}/notify", d.group),
                QoS::AtLeastOnce,
            ),
        ]);
        sub.pkid = 1;
        send(&mut s, |b| sub.write(b)).await?;
        match read_packet(&mut s, &mut buf).await? {
            Packet::SubAck(_) => {}
            p => anyhow::bail!("no SUBACK: {p:?}"),
        }
        anyhow::Ok((s, buf))
    };
    let (mut s, mut buf) = match tokio::time::timeout(Duration::from_secs(120), setup).await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            let _ = ev.send(Event::Failed(format!("{e:#}")));
            return;
        }
        Err(_) => {
            let _ = ev.send(Event::Failed("timed out".into()));
            return;
        }
    };
    drop(permit);
    let _ = ev.send(Event::Connected(started.elapsed()));
    // Pings at a random point of each 60 s keep-alive, as real agents spread out.
    let mut ping = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_millis(fastrand_ms(d.id, 45_000)),
        Duration::from_secs(45),
    );
    loop {
        tokio::select! {
            p = read_packet(&mut s, &mut buf) => match p {
                Ok(Packet::Publish(p)) => {
                    let kind = if p.topic.ends_with("/notify") { "notify" } else { "cmd" };
                    let _ = ev.send(Event::Received { device: d.id, kind, at: Instant::now() });
                    if p.qos == QoS::AtLeastOnce && send(&mut s, |b| PubAck::new(p.pkid).write(b)).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    let _ = ev.send(Event::Failed(format!("dropped: {e:#}")));
                    break;
                }
            },
            _ = ping.tick() => {
                if send(&mut s, |b| PingReq.write(b)).await.is_err() {
                    let _ = ev.send(Event::Failed("dropped on ping".into()));
                    break;
                }
            }
        }
    }
}

fn fastrand_ms(id: Uuid, max: u64) -> u64 {
    (id.as_u128() as u64 ^ (id.as_u128() >> 64) as u64) % max.max(1)
}

/// Resident memory (MB) and CPU seconds of a process (Linux /proc).
fn proc_stats(pid: Option<u32>) -> Option<(f64, f64)> {
    let pid = pid?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let rss_kb: f64 = status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ticks: f64 = f.get(11)?.parse::<f64>().ok()? + f.get(12)?.parse::<f64>().ok()?;
    Some((rss_kb / 1024.0, ticks / 100.0))
}

fn pct(v: &mut [Duration], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort();
    v[((v.len() - 1) as f64 * p).round() as usize].as_secs_f64() * 1000.0
}

fn stats_line(name: &str, v: &mut [Duration]) {
    println!(
        "{name}: n={} p50={:.0} ms p95={:.0} ms p99={:.0} ms max={:.0} ms",
        v.len(),
        pct(v, 0.5),
        pct(v, 0.95),
        pct(v, 0.99),
        pct(v, 1.0)
    );
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let a = args()?;
    let pool = mdm_db::connect(&a.db, 10).await?;
    let t = mdm_core::DEFAULT_TENANT_ID;
    let base = proc_stats(a.broker_pid);
    if let Some((rss, _)) = base {
        println!("broker before: {rss:.1} MB resident");
    }
    let devs = seed(&pool, &a).await?;
    let ids: Vec<(Uuid, Uuid)> = devs.iter().map(|d| (d.id, d.group)).collect();
    let groups: std::collections::BTreeSet<Uuid> = ids.iter().map(|x| x.1).collect();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let gate = Arc::new(Semaphore::new(a.concurrency));
    let started = Instant::now();
    let cpu0 = proc_stats(a.broker_pid).map(|x| x.1);
    for (i, d) in devs.into_iter().enumerate() {
        let source = (!a.sources.is_empty()).then(|| a.sources[i % a.sources.len()]);
        tokio::spawn(device(d, t, a.broker, source, gate.clone(), tx.clone()));
    }
    drop(tx);

    let connected = AtomicUsize::new(0);
    let mut failed = 0usize;
    let mut failures: std::collections::BTreeMap<String, usize> = Default::default();
    let mut connect_times = vec![];
    let mut received: Vec<(Uuid, &'static str, Instant)> = vec![];
    let handle = |e: Event,
                  connect_times: &mut Vec<Duration>,
                  failed: &mut usize,
                  failures: &mut std::collections::BTreeMap<String, usize>,
                  received: &mut Vec<(Uuid, &'static str, Instant)>| match e {
        Event::Connected(d) => {
            connected.fetch_add(1, Ordering::Relaxed);
            connect_times.push(d);
        }
        Event::Failed(why) => {
            *failed += 1;
            let key: String = why.chars().take(80).collect();
            *failures.entry(key).or_default() += 1;
        }
        Event::Received { device, kind, at } => received.push((device, kind, at)),
    };

    // Phase 1: everyone connects (a reconnect storm after a broker restart looks the same).
    let deadline = Instant::now() + Duration::from_secs(600);
    let mut last_report = Instant::now();
    while connected.load(Ordering::Relaxed) + failed < a.devices && Instant::now() < deadline {
        if let Ok(Some(e)) = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
            handle(
                e,
                &mut connect_times,
                &mut failed,
                &mut failures,
                &mut received,
            );
        }
        if last_report.elapsed() > Duration::from_secs(10) {
            last_report = Instant::now();
            println!(
                "  {:.0} s: {} connected, {} failed",
                started.elapsed().as_secs_f64(),
                connected.load(Ordering::Relaxed),
                failed
            );
        }
    }
    let took = started.elapsed().as_secs_f64();
    let n_conn = connected.load(Ordering::Relaxed);
    println!(
        "connect: {n_conn} of {} connected, {failed} failed, in {took:.1} s ({:.0} per second)",
        a.devices,
        n_conn as f64 / took.max(0.001)
    );
    for (why, n) in &failures {
        println!("  failure x{n}: {why}");
    }
    stats_line("connect latency", &mut connect_times);
    let cpu1 = proc_stats(a.broker_pid).map(|x| x.1);
    if let (Some(c0), Some(c1)) = (cpu0, cpu1) {
        println!("broker CPU during connect: {:.1} s", c1 - c0);
    }

    // Phase 2: hold, with keep-alive pings, and watch memory and idle CPU.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let held0 = proc_stats(a.broker_pid);
    let hold_end = Instant::now() + Duration::from_secs(a.hold_secs);
    while Instant::now() < hold_end {
        if let Ok(Some(e)) = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
            handle(
                e,
                &mut connect_times,
                &mut failed,
                &mut failures,
                &mut received,
            );
        }
    }
    let held1 = proc_stats(a.broker_pid);
    if let (Some((rss, c0)), Some((rss1, c1))) = (held0, held1) {
        let per = (rss1 - base.map_or(0.0, |b| b.0)) * 1024.0 / n_conn.max(1) as f64;
        println!(
            "hold {} s: broker {rss:.1} -> {rss1:.1} MB resident ({per:.1} KB per connection), CPU {:.2} s ({:.1} % of one core)",
            a.hold_secs,
            c1 - c0,
            (c1 - c0) * 100.0 / a.hold_secs as f64
        );
    }
    println!(
        "still connected after hold: {}",
        n_conn.saturating_sub(failed)
    );

    // Phase 3: a policy nudge for every group, fanned out to every connected device.
    received.clear();
    let sent = Instant::now();
    for g in &groups {
        sqlx::query("SELECT pg_notify('mdm_push', $1)")
            .bind(
                json!({"kind": "policy", "tenant_id": t, "group_id": g, "revision": 1}).to_string(),
            )
            .execute(&pool)
            .await?;
    }
    let end = Instant::now() + Duration::from_secs(60);
    while received.iter().filter(|r| r.1 == "notify").count() < n_conn && Instant::now() < end {
        if let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
            handle(
                e,
                &mut connect_times,
                &mut failed,
                &mut failures,
                &mut received,
            );
        }
    }
    let mut lat: Vec<Duration> = received
        .iter()
        .filter(|r| r.1 == "notify")
        .map(|r| r.2.duration_since(sent))
        .collect();
    stats_line("policy nudge to every device", &mut lat);

    // Phase 4: per-device commands, written and notified the way mdm-api does it.
    received.clear();
    let sample: Vec<Uuid> = ids
        .iter()
        .step_by((ids.len() / a.commands.max(1)).max(1))
        .take(a.commands)
        .map(|x| x.0)
        .collect();
    let mut txn = pool.begin().await?;
    for dev in &sample {
        let id = Uuid::now_v7();
        mdm_db::commands::insert(
            &mut txn,
            &mdm_db::commands::NewCommand {
                id,
                tenant_id: t,
                device_id: *dev,
                command_type: "sync",
                params: &json!({}),
                envelope: &json!({"format": "envelope@1", "type": "command", "load": true}),
                kid: "load",
                issued_at: chrono::Utc::now(),
                expires_at: chrono::Utc::now() + chrono::Duration::minutes(10),
                created_by: "load-test",
            },
        )
        .await?;
        sqlx::query("SELECT pg_notify('mdm_push', $1)")
            .bind(json!({"kind": "command", "device_id": dev, "command_id": id}).to_string())
            .execute(&mut *txn)
            .await?;
    }
    let sent = Instant::now();
    txn.commit().await?;
    let end = Instant::now() + Duration::from_secs(60);
    while received.iter().filter(|r| r.1 == "cmd").count() < sample.len() && Instant::now() < end {
        if let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
            handle(
                e,
                &mut connect_times,
                &mut failed,
                &mut failures,
                &mut received,
            );
        }
    }
    let mut lat: Vec<Duration> = received
        .iter()
        .filter(|r| r.1 == "cmd")
        .map(|r| r.2.duration_since(sent))
        .collect();
    stats_line(
        &format!("command push ({} commands in one commit)", sample.len()),
        &mut lat,
    );
    if let Some((rss, cpu)) = proc_stats(a.broker_pid) {
        println!("broker at the end: {rss:.1} MB resident, {cpu:.1} s CPU in total");
    }
    Ok(())
}
