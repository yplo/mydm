// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Read-only TFTP server for network boot (RFC 1350, with the blksize, tsize and timeout options of
//! RFC 2347–2349): sends netboot.xyz loaders and the generated iPXE files
//! (PLAN.md, Network boot installs and recovery: Boot chain).
//!
//! Every read request is answered by a [`Source`], which returns the file's bytes or `None`.
//! Writes are refused. Each transfer runs from its own ephemeral port, as the RFC asks, with a
//! retry limit and an upper bound on concurrent transfers.
//!
//! [`Ports::Single`] answers from the listening port instead and tells clients apart by their
//! address. A port published by a container host that relays UDP in a program (Docker with
//! `--iptables=false`, `docker-proxy`) passes back only answers from the port it called, so
//! transfers from an ephemeral port never reach the client there.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Semaphore};

const RRQ: u16 = 1;
const WRQ: u16 = 2;
const DATA: u16 = 3;
const ACK: u16 = 4;
const ERROR: u16 = 5;
const OACK: u16 = 6;

const MAX_TRANSFERS: usize = 64;
const RETRIES: u32 = 5;
/// Files larger than this can't be sent with 16-bit block numbers at 512 bytes without wrapping;
/// we allow wrap-around (as iPXE and firmware do), but cap sizes so a request can't run forever.
const MAX_FILE: usize = 64 * 1024 * 1024;

/// Who is asking, for sources that answer per client (e.g. `MAC-*.ipxe`).
#[derive(Debug, Clone)]
pub struct Request {
    pub path: String,
    pub peer: SocketAddr,
}

pub type SourceFuture = Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>>;

/// Answers read requests.
pub trait Source: Send + Sync + 'static {
    fn get(&self, req: Request) -> SourceFuture;
}

/// Bind a TFTP socket. IPv6 sockets are IPv6-only, so `0.0.0.0:69` and `[::]:69` can listen side
/// by side on every OS (Linux would otherwise make `[::]` take IPv4 too and refuse the second).
pub fn bind(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let domain = socket2::Domain::for_address(addr);
    let s = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    UdpSocket::from_std(s.into())
}

/// Which port a transfer's answers come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ports {
    /// An ephemeral port per transfer (RFC 1350).
    PerTransfer,
    /// The listening port for every transfer (behind a UDP relay; see the module docs).
    Single,
}

/// Serve until the socket fails. Bind the socket yourself (UDP 69 in production).
pub async fn serve(
    socket: UdpSocket,
    source: Arc<dyn Source>,
    ports: Ports,
) -> std::io::Result<()> {
    let limit = Arc::new(Semaphore::new(MAX_TRANSFERS));
    let local_ip = socket.local_addr()?.ip();
    let socket = Arc::new(socket);
    let transfers = Transfers::default();
    let mut buf = [0u8; 1500];
    loop {
        let (n, peer) = socket.recv_from(&mut buf).await?;
        let Some(req) = parse_request(&buf[..n]) else {
            // Single port: an acknowledgement for the transfer of that client.
            transfers.deliver(peer, &buf[..n]);
            continue;
        };
        if req.opcode == WRQ {
            let _ = socket
                .send_to(&error_packet(2, "read-only server"), peer)
                .await;
            continue;
        }
        if ports == Ports::Single && transfers.running(peer, &req) {
            continue; // the request repeated while its transfer runs
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            let _ = socket.send_to(&error_packet(0, "server busy"), peer).await;
            continue;
        };
        let source = source.clone();
        let shared = match ports {
            Ports::PerTransfer => None,
            Ports::Single => Some((socket.clone(), transfers.start(peer, &req))),
        };
        let transfers = transfers.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let result = match shared {
                None => match own_port(local_ip, peer).await {
                    Ok(mut link) => transfer(&mut link, peer, req, source).await,
                    Err(e) => Err(e),
                },
                Some((sock, (id, rx))) => {
                    let mut link = Link::Shared { sock, peer, rx };
                    let r = transfer(&mut link, peer, req, source).await;
                    transfers.end(peer, id);
                    r
                }
            };
            if let Err(e) = result {
                tracing::debug!(%peer, error = %e, "tftp transfer ended");
            }
        });
    }
}

/// The running transfers of a single-port listener, by client address.
#[derive(Clone, Default)]
struct Transfers(Arc<Mutex<(u64, HashMap<SocketAddr, Running>)>>);

struct Running {
    id: u64,
    req: Parsed,
    tx: mpsc::Sender<Vec<u8>>,
}

impl Transfers {
    fn running(&self, peer: SocketAddr, req: &Parsed) -> bool {
        let t = self.0.lock().expect("tftp transfers");
        t.1.get(&peer).is_some_and(|r| r.req == *req)
    }

    /// A new transfer for this client. One it had before ends: its channel closes.
    fn start(&self, peer: SocketAddr, req: &Parsed) -> (u64, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(8);
        let mut t = self.0.lock().expect("tftp transfers");
        t.0 += 1;
        let id = t.0;
        let req = req.clone();
        t.1.insert(peer, Running { id, req, tx });
        (id, rx)
    }

    fn deliver(&self, peer: SocketAddr, packet: &[u8]) {
        let t = self.0.lock().expect("tftp transfers");
        if let Some(r) = t.1.get(&peer) {
            // A full queue means the client floods us: the rest is dropped like any lost packet.
            let _ = r.tx.try_send(packet.to_vec());
        }
    }

    /// Forget a finished transfer, unless the client already started another.
    fn end(&self, peer: SocketAddr, id: u64) {
        let mut t = self.0.lock().expect("tftp transfers");
        if t.1.get(&peer).is_some_and(|r| r.id == id) {
            t.1.remove(&peer);
        }
    }
}

/// How a transfer talks to its client.
enum Link {
    /// Its own socket, connected to the client.
    Own(UdpSocket),
    /// The listening socket; `rx` brings what this client sent to it.
    Shared {
        sock: Arc<UdpSocket>,
        peer: SocketAddr,
        rx: mpsc::Receiver<Vec<u8>>,
    },
}

impl Link {
    async fn send(&self, p: &[u8]) -> std::io::Result<usize> {
        match self {
            Link::Own(s) => s.send(p).await,
            Link::Shared { sock, peer, .. } => sock.send_to(p, peer).await,
        }
    }

    /// The client's next packet, cut to `buf`.
    async fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Link::Own(s) => s.recv(buf).await,
            Link::Shared { rx, .. } => {
                let p = rx.recv().await.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "the client started another transfer",
                    )
                })?;
                let n = p.len().min(buf.len());
                buf[..n].copy_from_slice(&p[..n]);
                Ok(n)
            }
        }
    }
}

async fn own_port(local_ip: std::net::IpAddr, peer: SocketAddr) -> std::io::Result<Link> {
    let sock = UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?;
    sock.connect(peer).await?;
    Ok(Link::Own(sock))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Parsed {
    opcode: u16,
    path: String,
    blksize: Option<usize>,
    tsize: bool,
    timeout: Option<u64>,
}

fn parse_request(p: &[u8]) -> Option<Parsed> {
    if p.len() < 4 {
        return None;
    }
    let opcode = u16::from_be_bytes([p[0], p[1]]);
    if opcode != RRQ && opcode != WRQ {
        return None;
    }
    let mut fields = p[2..]
        .split(|b| *b == 0)
        .map(|f| String::from_utf8_lossy(f).into_owned());
    let path = fields.next()?;
    let mode = fields.next()?.to_ascii_lowercase();
    if mode != "octet" && mode != "netascii" {
        return None;
    }
    let mut out = Parsed {
        opcode,
        path,
        blksize: None,
        tsize: false,
        timeout: None,
    };
    while let (Some(k), Some(v)) = (fields.next(), fields.next()) {
        match k.to_ascii_lowercase().as_str() {
            "blksize" => out.blksize = v.parse::<usize>().ok().map(|b| b.clamp(8, 1468)),
            "tsize" => out.tsize = true,
            "timeout" => out.timeout = v.parse::<u64>().ok().filter(|t| (1..=255).contains(t)),
            _ => {}
        }
    }
    Some(out)
}

fn error_packet(code: u16, msg: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(5 + msg.len());
    p.extend_from_slice(&ERROR.to_be_bytes());
    p.extend_from_slice(&code.to_be_bytes());
    p.extend_from_slice(msg.as_bytes());
    p.push(0);
    p
}

/// Clean a requested path: forward slashes, no leading slash, no `..`.
pub fn clean_path(p: &str) -> Option<String> {
    let p = p.replace('\\', "/");
    let parts: Vec<&str> = p
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if parts.contains(&"..") || parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

async fn transfer(
    sock: &mut Link,
    peer: SocketAddr,
    req: Parsed,
    source: Arc<dyn Source>,
) -> std::io::Result<()> {
    let Some(path) = clean_path(&req.path) else {
        sock.send(&error_packet(2, "access violation")).await?;
        return Ok(());
    };
    let data = match source
        .get(Request {
            path: path.clone(),
            peer,
        })
        .await
    {
        Some(d) if d.len() <= MAX_FILE => d,
        _ => {
            tracing::debug!(%peer, %path, "tftp: not found");
            sock.send(&error_packet(1, "file not found")).await?;
            return Ok(());
        }
    };
    tracing::info!(%peer, %path, bytes = data.len(), "tftp: sending");
    let blksize = req.blksize.unwrap_or(512);
    let wait = Duration::from_secs(req.timeout.unwrap_or(2));
    let mut buf = [0u8; 1600];

    // Options acknowledged first; the client answers with ACK 0.
    if req.blksize.is_some() || req.tsize || req.timeout.is_some() {
        let mut oack = OACK.to_be_bytes().to_vec();
        let mut opt = |k: &str, v: String| {
            oack.extend_from_slice(k.as_bytes());
            oack.push(0);
            oack.extend_from_slice(v.as_bytes());
            oack.push(0);
        };
        if let Some(b) = req.blksize {
            opt("blksize", b.to_string());
        }
        if req.tsize {
            opt("tsize", data.len().to_string());
        }
        if let Some(t) = req.timeout {
            opt("timeout", t.to_string());
        }
        if !send_until_ack(sock, &oack, 0, wait, &mut buf).await? {
            return Ok(()); // client gave up (e.g. it only wanted tsize) or never answered
        }
    }
    let mut block: u16 = 1;
    let mut offset = 0usize;
    loop {
        let end = (offset + blksize).min(data.len());
        let mut pkt = Vec::with_capacity(4 + end - offset);
        pkt.extend_from_slice(&DATA.to_be_bytes());
        pkt.extend_from_slice(&block.to_be_bytes());
        pkt.extend_from_slice(&data[offset..end]);
        if !send_until_ack(sock, &pkt, block, wait, &mut buf).await? {
            return Ok(());
        }
        let last = end - offset < blksize;
        offset = end;
        if last {
            return Ok(());
        }
        block = block.wrapping_add(1);
    }
}

/// Send a packet and wait for the matching ACK, resending on timeout. `false` if the client
/// stopped (error packet or no answer after the retries).
async fn send_until_ack(
    sock: &mut Link,
    pkt: &[u8],
    block: u16,
    wait: Duration,
    buf: &mut [u8],
) -> std::io::Result<bool> {
    for _ in 0..RETRIES {
        sock.send(pkt).await?;
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, sock.recv(buf)).await {
                Err(_) => break, // resend
                Ok(Err(e)) => return Err(e),
                Ok(Ok(n)) if n >= 4 => {
                    let op = u16::from_be_bytes([buf[0], buf[1]]);
                    let b = u16::from_be_bytes([buf[2], buf[3]]);
                    if op == ERROR {
                        return Ok(false);
                    }
                    if op == ACK && b == block {
                        return Ok(true);
                    }
                    // Duplicate ACK of an earlier block: keep waiting.
                }
                Ok(Ok(_)) => {}
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed;
    impl Source for Fixed {
        fn get(&self, req: Request) -> SourceFuture {
            Box::pin(async move {
                match req.path.as_str() {
                    "small.txt" => Some(b"hello".to_vec()),
                    "big.bin" => Some((0..3000u32).map(|i| i as u8).collect()),
                    "exact.bin" => Some(vec![7u8; 1024]),
                    _ => None,
                }
            })
        }
    }

    fn rrq(path: &str, opts: &[(&str, &str)]) -> Vec<u8> {
        let mut p = RRQ.to_be_bytes().to_vec();
        p.extend_from_slice(path.as_bytes());
        p.push(0);
        p.extend_from_slice(b"octet\0");
        for (k, v) in opts {
            p.extend_from_slice(k.as_bytes());
            p.push(0);
            p.extend_from_slice(v.as_bytes());
            p.push(0);
        }
        p
    }

    async fn fetch(server: SocketAddr, path: &str, opts: &[(&str, &str)]) -> Result<Vec<u8>, u16> {
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.send_to(&rrq(path, opts), server).await.unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 2000];
        let mut blksize = 512;
        loop {
            let (n, from) = tokio::time::timeout(Duration::from_secs(5), c.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let op = u16::from_be_bytes([buf[0], buf[1]]);
            let b = u16::from_be_bytes([buf[2], buf[3]]);
            match op {
                ERROR => return Err(b),
                OACK => {
                    let f: Vec<&[u8]> = buf[2..n].split(|x| *x == 0).collect();
                    if let Some(i) = f.iter().position(|k| *k == b"blksize") {
                        blksize = std::str::from_utf8(f[i + 1]).unwrap().parse().unwrap();
                    }
                    c.send_to(&[0, 4, 0, 0], from).await.unwrap();
                }
                DATA => {
                    out.extend_from_slice(&buf[4..n]);
                    c.send_to(&[0, 4, buf[2], buf[3]], from).await.unwrap();
                    if n - 4 < blksize {
                        return Ok(out);
                    }
                }
                _ => panic!("unexpected opcode {op}"),
            }
        }
    }

    #[tokio::test]
    async fn serves_files_with_and_without_options() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(serve(sock, Arc::new(Fixed), Ports::PerTransfer));
        assert_eq!(fetch(addr, "small.txt", &[]).await.unwrap(), b"hello");
        assert_eq!(fetch(addr, "/big.bin", &[]).await.unwrap().len(), 3000);
        let big = fetch(addr, "big.bin", &[("blksize", "1400"), ("tsize", "0")])
            .await
            .unwrap();
        assert_eq!(big, (0..3000u32).map(|i| i as u8).collect::<Vec<_>>());
        // A file that is an exact multiple of the block size ends with an empty block.
        assert_eq!(fetch(addr, "exact.bin", &[]).await.unwrap().len(), 1024);
        assert_eq!(fetch(addr, "missing", &[]).await, Err(1));
        assert_eq!(fetch(addr, "../etc/passwd", &[]).await, Err(2));
    }

    /// Relays UDP as `docker-proxy` does: one connected socket per client towards the server, so
    /// only answers from the port it called come back.
    async fn relay(server: SocketAddr) -> SocketAddr {
        use std::collections::hash_map::Entry;
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = front.local_addr().unwrap();
        tokio::spawn(async move {
            let mut back: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut buf = [0u8; 2000];
            loop {
                let (n, client) = front.recv_from(&mut buf).await.unwrap();
                if let Entry::Vacant(e) = back.entry(client) {
                    let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    s.connect(server).await.unwrap();
                    e.insert(s.clone());
                    let front = front.clone();
                    tokio::spawn(async move {
                        let mut b = [0u8; 2000];
                        while let Ok(n) = s.recv(&mut b).await {
                            front.send_to(&b[..n], client).await.unwrap();
                        }
                    });
                }
                back[&client].send(&buf[..n]).await.unwrap();
            }
        });
        addr
    }

    #[tokio::test]
    async fn single_port_works_behind_a_relay() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = sock.local_addr().unwrap();
        tokio::spawn(serve(sock, Arc::new(Fixed), Ports::Single));
        for addr in [server, relay(server).await] {
            let (a, b, c) = tokio::join!(
                fetch(addr, "big.bin", &[]),
                fetch(addr, "big.bin", &[("blksize", "1400"), ("tsize", "0")]),
                fetch(addr, "exact.bin", &[("blksize", "512")]),
            );
            assert_eq!(a.unwrap(), b.unwrap());
            assert_eq!(c.unwrap().len(), 1024);
            assert_eq!(fetch(addr, "missing", &[]).await, Err(1));
        }
    }

    #[tokio::test]
    async fn single_port_new_request_from_the_same_client_replaces_the_old() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = sock.local_addr().unwrap();
        tokio::spawn(serve(sock, Arc::new(Fixed), Ports::Single));
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 2000];
        // Firmware first asks for the size only, then for the file, from the same port.
        c.send_to(&rrq("big.bin", &[("tsize", "0")]), server)
            .await
            .unwrap();
        let (_, from) = c.recv_from(&mut buf).await.unwrap();
        assert_eq!((from, buf[1]), (server, OACK as u8));
        c.send_to(&rrq("small.txt", &[]), server).await.unwrap();
        let (n, _) = c.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"\0\x03\0\x01hello");
    }

    #[test]
    fn parses_and_cleans() {
        let p = parse_request(&rrq("a/b.efi", &[("blksize", "99999"), ("tsize", "0")])).unwrap();
        assert_eq!(p.blksize, Some(1468));
        assert!(p.tsize);
        assert_eq!(clean_path("\\x\\y.ipxe").as_deref(), Some("x/y.ipxe"));
        assert_eq!(clean_path("a/../b"), None);
        assert!(parse_request(&[0, 1, b'a']).is_none());
    }

    #[tokio::test]
    async fn ipv4_and_ipv6_listeners_side_by_side() {
        // Same port on 0.0.0.0 and [::] must both bind (IPv6-only socket), as for UDP 69.
        let v4 = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = match bind(format!("[::1]:{port}").parse().unwrap()) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => return, // no IPv6 here
            Err(e) => panic!("{e}"),
        };
        assert!(v6.local_addr().unwrap().is_ipv6());
    }
}
