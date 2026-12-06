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

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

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

/// Serve until the socket fails. Bind the socket yourself (UDP 69 in production).
pub async fn serve(socket: UdpSocket, source: Arc<dyn Source>) -> std::io::Result<()> {
    let limit = Arc::new(Semaphore::new(MAX_TRANSFERS));
    let local_ip = socket.local_addr()?.ip();
    let mut buf = [0u8; 1500];
    loop {
        let (n, peer) = socket.recv_from(&mut buf).await?;
        let Some(req) = parse_request(&buf[..n]) else {
            continue;
        };
        if req.opcode == WRQ {
            let _ = socket
                .send_to(&error_packet(2, "read-only server"), peer)
                .await;
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            let _ = socket.send_to(&error_packet(0, "server busy"), peer).await;
            continue;
        };
        let source = source.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = transfer(local_ip, peer, req, source).await {
                tracing::debug!(%peer, error = %e, "tftp transfer ended");
            }
        });
    }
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
    local_ip: std::net::IpAddr,
    peer: SocketAddr,
    req: Parsed,
    source: Arc<dyn Source>,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?;
    sock.connect(peer).await?;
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
        if !send_until_ack(&sock, &oack, 0, wait, &mut buf).await? {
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
        if !send_until_ack(&sock, &pkt, block, wait, &mut buf).await? {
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
    sock: &UdpSocket,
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
        tokio::spawn(serve(sock, Arc::new(Fixed)));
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
