// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! ProxyDHCP server for network boot (PXE 2.1): tells machines that start from the network which
//! boot loader to fetch, beside the site's own DHCP server (UDP 67 and 4011)
//! (docs/design/network-boot-installs-and-recovery-pxe.md, "ProxyDHCP").
//!
//! It never offers an address and answers only clients whose vendor class is `PXEClient`:
//! - a DHCPDISCOVER on port 67 gets a DHCPOFFER with the loader's name and the TFTP server, and
//!   `yiaddr` 0;
//! - a DHCPREQUEST on port 67 is an answer to some DHCP server's offer. It is left alone unless
//!   it names this server;
//! - a DHCPREQUEST on port 4011 (the boot server request) gets a DHCPACK with the same facts.
//!
//! A machine whose firmware MyDM has no loader for gets silence, so another boot server can
//! answer it. Requests come from anyone on the network: every length is checked, a packet with
//! anything malformed is dropped, an answer is never longer than its request, and answers are
//! limited per second.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// The port of PXE boot server requests. Clients always use this one.
pub const BOOT_SERVER_PORT: u16 = 4011;

const SERVER_PORT: u16 = 67;
const CLIENT_PORT: u16 = 68;
/// BOOTP's fixed fields; the magic cookie and the options follow.
const HEADER: usize = 236;
const COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Older relays and clients drop BOOTP messages shorter than this (RFC 1542, 2.1).
const MIN_REPLY: usize = 300;
/// Answers per second, over all clients. A machine asks about four times per start.
const MAX_PER_SECOND: u32 = 50;

const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const ACK: u8 = 5;

const PXE_CLIENT: &[u8] = b"PXEClient";

/// Which of the two ports a packet came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port {
    /// 67, shared with ordinary DHCP.
    Dhcp,
    /// 4011, boot server requests.
    BootServer,
}

/// The loaders for a client architecture (option 93, RFC 4578 and IANA's list), best first.
/// These are the names netboot.xyz's embedded script knows: under any other name the loader opens
/// netboot.xyz's internet menu instead of asking this server. Empty: no loader exists (32-bit
/// UEFI), or the client wants something else than TFTP (UEFI HTTP boot, 15 to 20).
pub fn loaders(arch: u16) -> &'static [&'static str] {
    match arch {
        0 => &[
            "netboot.xyz.kpxe",
            "netboot.xyz-undionly.kpxe",
            "netboot.xyz-legacy.kpxe",
        ],
        7 | 9 => &[
            "netboot.xyz.efi",
            "netboot.xyz-snp.efi",
            "netboot.xyz-snponly.efi",
        ],
        11 => &["netboot.xyz-arm64.efi"],
        _ => &[],
    }
}

/// A well-formed request of a PXE client.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Request {
    len: usize,
    message: u8,
    xid: [u8; 4],
    flags: [u8; 2],
    ciaddr: Ipv4Addr,
    giaddr: Ipv4Addr,
    mac: [u8; 6],
    /// Client architectures, in the client's order.
    archs: Vec<u16>,
    /// iPXE (user class or its own options), whose second DHCP round this is.
    ipxe: bool,
    /// Option 54: the DHCP server a DHCPREQUEST is meant for.
    server_id: Option<Ipv4Addr>,
    /// Option 97, sent back as it came.
    machine_id: Option<Vec<u8>>,
    /// Option 82, sent back as it came (RFC 3046).
    relay_info: Option<Vec<u8>>,
    /// Option 43, sub-option 71: the boot server type asked for, sent back as it came.
    boot_item: Option<[u8; 4]>,
}

/// Split options into code and value; `None` when a length runs past the end, or when the end
/// option is missing although `need_end`. Of a repeated option the first counts (callers use
/// `find`).
fn options(mut p: &[u8], need_end: bool) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    loop {
        match p {
            [] => return (!need_end).then_some(out),
            [255, ..] => return Some(out),
            [0, rest @ ..] => p = rest,
            [code, len, rest @ ..] => {
                let len = usize::from(*len);
                out.push((*code, rest.get(..len)?));
                p = &rest[len..];
            }
            [_] => return None,
        }
    }
}

fn ipv4(b: &[u8]) -> Option<Ipv4Addr> {
    Some(Ipv4Addr::from(<[u8; 4]>::try_from(b).ok()?))
}

/// `None` for everything that isn't a well-formed request of a PXE client.
fn parse(p: &[u8]) -> Option<Request> {
    // A request (op 1) over Ethernet (type 1, 6-byte addresses) with DHCP options.
    if p.len() < HEADER + COOKIE.len()
        || p[..3] != [1, 1, 6]
        || p[HEADER..HEADER + COOKIE.len()] != COOKIE
    {
        return None;
    }
    let opts = options(&p[HEADER + COOKIE.len()..], true)?;
    let get = |code: u8| opts.iter().find(|(c, _)| *c == code).map(|(_, v)| *v);

    let class = get(60)?;
    if !class.starts_with(PXE_CLIENT) {
        return None;
    }
    let message = match get(53)? {
        [m] => *m,
        _ => return None,
    };
    let archs: Vec<u16> = match get(93) {
        Some(v) => match v.as_chunks::<2>() {
            (pairs, []) if !pairs.is_empty() => {
                pairs.iter().map(|b| u16::from_be_bytes(*b)).collect()
            }
            _ => return None,
        },
        // Older firmware gives it only in its vendor class: `PXEClient:Arch:00000:UNDI:002001`.
        None => {
            let digits = class.strip_prefix(b"PXEClient:Arch:")?.get(..5)?;
            vec![std::str::from_utf8(digits).ok()?.parse().ok()?]
        }
    };
    let server_id = match get(54) {
        Some(v) => Some(ipv4(v)?),
        None => None,
    };
    let machine_id = match get(97) {
        // Type 0 and a UUID. Other forms aren't defined, so they aren't sent back.
        Some(v) if v.len() == 17 && v[0] == 0 => Some(v.to_vec()),
        _ => None,
    };
    let mut boot_item = None;
    if let Some(v) = get(43) {
        let sub = options(v, false)?;
        if let Some((_, v)) = sub.iter().find(|(c, _)| *c == 71) {
            boot_item = Some(<[u8; 4]>::try_from(*v).ok()?);
        }
    }
    // RFC 3004 puts a length before each class; iPXE sends the bare name.
    let ipxe = matches!(get(77), Some(b"iPXE" | b"\x04iPXE")) || get(175).is_some();
    let mut mac = [0; 6];
    mac.copy_from_slice(&p[28..34]);
    Some(Request {
        len: p.len(),
        message,
        xid: [p[4], p[5], p[6], p[7]],
        flags: [p[10], p[11]],
        ciaddr: ipv4(&p[12..16])?,
        giaddr: ipv4(&p[24..28])?,
        mac,
        archs,
        ipxe,
        server_id,
        machine_id,
        relay_info: get(82).map(<[u8]>::to_vec),
        boot_item,
    })
}

/// An address one machine can have (so an answer never goes to a group of them).
fn is_host(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast())
}

impl Request {
    /// The type of the answer; `None` when the request isn't for this server.
    fn answer_type(&self, port: Port, server: Ipv4Addr) -> Option<u8> {
        match (port, self.message) {
            (Port::Dhcp, DISCOVER) => Some(OFFER),
            // Accepting another server's address is none of our business (RFC 2131, 4.3.2).
            (Port::Dhcp, REQUEST) => (self.server_id == Some(server)).then_some(ACK),
            (Port::BootServer, REQUEST) => match self.boot_item {
                // Only the bootstrap server (type 0) is here, without signed boot files (the
                // layer's high bit asks for their credentials).
                Some([0, 0, layer, _]) if layer & 0x80 == 0 => Some(ACK),
                Some(_) => None,
                None => Some(ACK),
            },
            _ => None,
        }
    }

    /// Where the answer goes. A client that has no address yet can only be reached by broadcast,
    /// whatever its broadcast flag says: that flag is about answers that bring an address.
    fn destination(&self, port: Port, peer: SocketAddr) -> Option<SocketAddr> {
        let peer_ip = match peer.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => return None,
        };
        let to = match port {
            Port::BootServer if peer_ip.is_unspecified() => return None,
            Port::BootServer => return Some(peer),
            Port::Dhcp if !self.giaddr.is_unspecified() => {
                if !is_host(self.giaddr) {
                    return None;
                }
                (self.giaddr, SERVER_PORT)
            }
            // Only to the address the packet came from, never to one it merely names.
            Port::Dhcp if is_host(self.ciaddr) && self.ciaddr == peer_ip => {
                (self.ciaddr, CLIENT_PORT)
            }
            Port::Dhcp => (Ipv4Addr::BROADCAST, CLIENT_PORT),
        };
        Some(SocketAddrV4::new(to.0, to.1).into())
    }

    /// The answer; `None` if it would be longer than the request.
    fn reply(&self, message: u8, arch: u16, server: Ipv4Addr, file: &str) -> Option<Vec<u8>> {
        let mut p = vec![0u8; HEADER];
        p[..3].copy_from_slice(&[2, 1, 6]);
        p[4..8].copy_from_slice(&self.xid);
        p[10..12].copy_from_slice(&self.flags);
        if message == ACK {
            p[12..16].copy_from_slice(&self.ciaddr.octets());
        }
        // yiaddr (16..20) stays 0: this server has no address to give.
        p[20..24].copy_from_slice(&server.octets());
        p[24..28].copy_from_slice(&self.giaddr.octets());
        p[28..34].copy_from_slice(&self.mac);
        // 128 bytes with a zero at the end; the names are `loaders`' own.
        p.get_mut(108..HEADER - 1)?
            .get_mut(..file.len())?
            .copy_from_slice(file.as_bytes());
        p.extend_from_slice(&COOKIE);

        let mut opt = |code: u8, v: &[u8]| {
            // Values come from the request's own options or from here: at most 255 bytes.
            p.push(code);
            p.push(v.len() as u8);
            p.extend_from_slice(v);
        };
        opt(53, &[message]);
        opt(54, &server.octets());
        opt(60, PXE_CLIENT);
        if let Some(id) = &self.machine_id {
            opt(97, id);
        }
        let mut vendor = Vec::new();
        if arch == 0 && !self.ipxe {
            // Discovery control: take the file named here, look for no other boot server. UEFI
            // gets no option 43: some firmware ignores an offer that carries this, and all of it
            // then asks on port 4011.
            vendor.extend_from_slice(&[6, 1, 8]);
        }
        if let Some(item) = self.boot_item {
            vendor.extend_from_slice(&[71, 4]);
            vendor.extend_from_slice(&item);
        }
        if !vendor.is_empty() {
            vendor.push(255);
            opt(43, &vendor);
        }
        if self.ipxe {
            // iPXE's settings priority: above the site's DHCP answer (0). Routers often name
            // themselves as next server, and the loader would then look for MyDM's menu there.
            opt(175, &[1, 1, 1]);
        }
        if let Some(info) = &self.relay_info {
            opt(82, info);
        }
        p.push(255);
        if p.len() < MIN_REPLY {
            p.resize(MIN_REPLY.min(self.len).max(p.len()), 0);
        }
        (p.len() <= self.len).then_some(p)
    }
}

/// Answers per second; the first beyond the limit is reported.
struct Limit {
    since: Instant,
    count: u32,
}

impl Limit {
    fn allow(&mut self, now: Instant) -> bool {
        if now.duration_since(self.since) >= Duration::from_secs(1) {
            self.since = now;
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        if self.count == MAX_PER_SECOND + 1 {
            tracing::warn!("proxyDHCP: more than {MAX_PER_SECOND} requests in a second, dropping");
        }
        self.count <= MAX_PER_SECOND
    }
}

/// The proxyDHCP server: one for both ports.
pub struct ProxyDhcp {
    server: Ipv4Addr,
    loader_dir: PathBuf,
    limit: Mutex<Limit>,
}

impl ProxyDhcp {
    /// `server`: the address machines reach this server at, for TFTP and for port 4011.
    /// `loader_dir`: only loaders that are in this folder are offered.
    pub fn new(server: Ipv4Addr, loader_dir: PathBuf) -> Self {
        ProxyDhcp {
            server,
            loader_dir,
            limit: Mutex::new(Limit {
                since: Instant::now(),
                count: 0,
            }),
        }
    }

    /// The answer to a packet and where it goes; `None` for silence.
    pub async fn answer(
        &self,
        packet: &[u8],
        port: Port,
        peer: SocketAddr,
    ) -> Option<(Vec<u8>, SocketAddr)> {
        let req = parse(packet)?;
        let message = req.answer_type(port, self.server)?;
        let to = req.destination(port, peer)?;
        // Before the folder is looked at, so a flood costs no disk access either.
        if !self
            .limit
            .lock()
            .expect("proxydhcp limit")
            .allow(Instant::now())
        {
            return None;
        }
        let Some((arch, file)) = self.pick(&req.archs).await else {
            tracing::info!(mac = %mac_text(&req.mac), archs = ?req.archs,
                "proxyDHCP: no loader for this machine's firmware");
            return None;
        };
        let reply = req.reply(message, arch, self.server, file)?;
        tracing::info!(mac = %mac_text(&req.mac), arch, file, ipxe = req.ipxe, ?port,
            "proxyDHCP: answered");
        Some((reply, to))
    }

    /// The first loader that exists for the client's architectures.
    async fn pick(&self, archs: &[u16]) -> Option<(u16, &'static str)> {
        // Firmware names one architecture; a packet full of them must not cost a disk access each.
        for arch in archs.iter().copied().take(4) {
            for file in loaders(arch).iter().copied() {
                let found = tokio::fs::metadata(self.loader_dir.join(file)).await;
                if found.is_ok_and(|m| m.is_file()) {
                    return Some((arch, file));
                }
            }
        }
        None
    }

    /// Answer what arrives on `rx`, through `tx`, for as long as the task runs.
    pub async fn serve(&self, rx: Arc<UdpSocket>, tx: Arc<UdpSocket>, port: Port) {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = match rx.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(e) => {
                    // Windows reports a client's closed port here; nothing is worth ending for.
                    tracing::debug!(error = %e, "proxyDHCP: receiving failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Some((reply, to)) = self.answer(&buf[..n], port, peer).await else {
                continue;
            };
            if let Err(e) = tx.send_to(&reply, to).await {
                tracing::warn!(%to, error = %e, "proxyDHCP: sending failed");
            }
        }
    }
}

fn mac_text(mac: &[u8; 6]) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

/// The sockets of the DHCP port.
pub struct DhcpSockets {
    /// Receives the machines' broadcasts.
    pub any: UdpSocket,
    /// Bound to the server's own address, where this machine has it: Linux sends a broadcast out
    /// of the interface that holds the socket's address, and otherwise by the default route,
    /// which may be another network. It also receives what relays send to that address.
    pub own: Option<UdpSocket>,
}

/// Bind the DHCP port. Fails when another program (a DHCP server) has it.
pub fn bind(addr: SocketAddrV4, server: Ipv4Addr) -> std::io::Result<DhcpSockets> {
    let new = || -> std::io::Result<socket2::Socket> {
        let s = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        s.set_broadcast(true)?;
        s.set_nonblocking(true)?;
        Ok(s)
    };
    let any = new()?;
    // Without address reuse, so this fails beside another DHCP server instead of taking its
    // clients' renewals away from it.
    any.bind(&SocketAddr::V4(addr).into())?;
    let mut own = None;
    if cfg!(unix) && addr.ip().is_unspecified() {
        // Our two sockets may share the port; after that, nobody else may.
        any.set_reuse_address(true)?;
        let s = new()?;
        s.set_reuse_address(true)?;
        let own_addr = SocketAddrV4::new(
            server,
            any.local_addr()?.as_socket().map_or(0, |a| a.port()),
        );
        match s.bind(&SocketAddr::V4(own_addr).into()) {
            Ok(()) => {
                s.set_reuse_address(false)?;
                own = Some(UdpSocket::from_std(s.into())?);
            }
            Err(e) => tracing::info!(address = %server, error = %e,
                "proxyDHCP: this machine or container doesn't hold the boot address itself, so \
                 broadcast answers go out by the default route"),
        }
        any.set_reuse_address(false)?;
    }
    Ok(DhcpSockets {
        any: UdpSocket::from_std(any.into())?,
        own,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 5);
    const NOBODY: &str = "0.0.0.0:68";
    const ALL: [&str; 3] = [
        "netboot.xyz.kpxe",
        "netboot.xyz.efi",
        "netboot.xyz-arm64.efi",
    ];

    /// A folder with these files, removed at the end.
    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str, files: &[&str]) -> Self {
            let d = std::env::temp_dir().join(format!("mydm-pxe-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            for f in files {
                std::fs::write(d.join(f), b"loader").unwrap();
            }
            Dir(d)
        }
        fn server(&self) -> ProxyDhcp {
            ProxyDhcp::new(SERVER, self.0.clone())
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const UUID: [u8; 17] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    fn packet(opts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut p = vec![0u8; HEADER];
        p[..3].copy_from_slice(&[1, 1, 6]);
        p[4..8].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        p[10] = 0x80; // broadcast flag
        p[28..34].copy_from_slice(&[0, 0x0c, 0x29, 1, 2, 3]);
        p.extend_from_slice(&COOKIE);
        for (c, v) in opts {
            p.push(*c);
            p.push(v.len() as u8);
            p.extend_from_slice(v);
        }
        p.push(255);
        p
    }

    /// What firmware sends: its parameter list, vendor class, architecture and UUID.
    fn pxe(message: u8, arch: u16, more: &[(u8, &[u8])]) -> Vec<u8> {
        let class = format!("PXEClient:Arch:{arch:05}:UNDI:003016");
        let arch = arch.to_be_bytes();
        let m = [message];
        let mut o: Vec<(u8, &[u8])> = vec![
            (53, &m),
            (57, &[5, 0xc0]),
            (55, &[7; 35]),
            (97, &UUID),
            (94, &[1, 3, 16]),
            (93, &arch),
            (60, class.as_bytes()),
        ];
        o.extend_from_slice(more);
        packet(&o)
    }

    async fn ask(s: &ProxyDhcp, p: &[u8], port: Port, peer: &str) -> Option<(Vec<u8>, SocketAddr)> {
        s.answer(p, port, peer.parse().unwrap()).await
    }

    fn opt(reply: &[u8], code: u8) -> Option<Vec<u8>> {
        options(&reply[HEADER + 4..], true)
            .unwrap()
            .into_iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| v.to_vec())
    }

    fn file(reply: &[u8]) -> String {
        let f = &reply[108..HEADER];
        let end = f.iter().position(|b| *b == 0).unwrap();
        String::from_utf8(f[..end].to_vec()).unwrap()
    }

    #[tokio::test]
    async fn offers_the_loader_for_each_firmware() {
        let d = Dir::new("each", &ALL);
        let s = d.server();
        for (arch, name) in [
            (0, "netboot.xyz.kpxe"),
            (7, "netboot.xyz.efi"),
            (9, "netboot.xyz.efi"),
            (11, "netboot.xyz-arm64.efi"),
        ] {
            let q = pxe(DISCOVER, arch, &[]);
            let (r, to) = ask(&s, &q, Port::Dhcp, NOBODY).await.unwrap();
            assert_eq!(to, "255.255.255.255:68".parse().unwrap());
            assert_eq!(r[..3], [2, 1, 6]);
            assert_eq!(r[4..8], [0xde, 0xad, 0xbe, 0xef]);
            assert_eq!(r[10..12], [0x80, 0]);
            assert_eq!(r[12..20], [0; 8], "no client address, no offered address");
            assert_eq!(r[20..24], SERVER.octets());
            assert_eq!(r[28..34], q[28..34]);
            assert_eq!(file(&r), name);
            assert_eq!(opt(&r, 53), Some(vec![OFFER]));
            assert_eq!(opt(&r, 54), Some(SERVER.octets().to_vec()));
            assert_eq!(opt(&r, 60), Some(PXE_CLIENT.to_vec()));
            assert_eq!(opt(&r, 97), Some(UUID.to_vec()));
            // Nothing that configures a network: mask, router, DNS, lease time.
            for c in [1, 3, 6, 51] {
                assert_eq!(opt(&r, c), None);
            }
            let vendor = (arch == 0).then(|| vec![6, 1, 8, 255]);
            assert_eq!(opt(&r, 43), vendor, "arch {arch}");
            assert_eq!(opt(&r, 175), None);
            assert!(r.len() >= MIN_REPLY && r.len() <= q.len());
        }
    }

    #[tokio::test]
    async fn silent_without_a_loader() {
        let d = Dir::new("none", &ALL);
        // 32-bit UEFI, and UEFI HTTP boot for x64 and Arm64.
        for arch in [6, 16, 19, 999] {
            let q = pxe(DISCOVER, arch, &[]);
            assert_eq!(ask(&d.server(), &q, Port::Dhcp, NOBODY).await, None);
        }
        // Only what the folder holds: here no Arm64 loader, and the other x64 one.
        let d = Dir::new("some", &["netboot.xyz-snp.efi"]);
        let s = d.server();
        assert_eq!(
            ask(&s, &pxe(DISCOVER, 11, &[]), Port::Dhcp, NOBODY).await,
            None
        );
        let (r, _) = ask(&s, &pxe(DISCOVER, 7, &[]), Port::Dhcp, NOBODY)
            .await
            .unwrap();
        assert_eq!(file(&r), "netboot.xyz-snp.efi");
    }

    #[tokio::test]
    async fn only_pxe_clients_get_an_answer() {
        let d = Dir::new("class", &ALL);
        let s = d.server();
        let pad: (u8, &[u8]) = (55, &[7; 60]);
        for class in [
            None,
            Some(&b"MSFT 5.0"[..]),
            Some(&b"HTTPClient:Arch:00016:UNDI:003001"[..]),
            Some(&b"PXE"[..]),
        ] {
            let mut o: Vec<(u8, &[u8])> = vec![(53, &[DISCOVER]), (93, &[0, 7]), pad];
            if let Some(c) = class {
                o.push((60, c));
            }
            for port in [Port::Dhcp, Port::BootServer] {
                assert_eq!(ask(&s, &packet(&o), port, "10.0.0.9:68").await, None);
            }
        }
        // Old firmware names its architecture only in the class.
        let class: &[u8] = b"PXEClient:Arch:00000:UNDI:002001";
        let q = packet(&[(53, &[DISCOVER]), pad, (60, class)]);
        let (r, _) = ask(&s, &q, Port::Dhcp, NOBODY).await.unwrap();
        assert_eq!(file(&r), "netboot.xyz.kpxe");
        // Neither place: nothing to choose by.
        let q = packet(&[(53, &[DISCOVER]), pad, (60, PXE_CLIENT)]);
        assert_eq!(ask(&s, &q, Port::Dhcp, NOBODY).await, None);
    }

    #[tokio::test]
    async fn requests_to_other_dhcp_servers_are_left_alone() {
        let d = Dir::new("other", &ALL);
        let s = d.server();
        // The client accepts the router's offer, or renews its address.
        let router: &[u8] = &[192, 168, 1, 1];
        for more in [&[(54, router)][..], &[]] {
            let q = pxe(REQUEST, 7, more);
            assert_eq!(ask(&s, &q, Port::Dhcp, NOBODY).await, None);
        }
        let own = SERVER.octets();
        let q = pxe(REQUEST, 7, &[(54, &own)]);
        let (r, _) = ask(&s, &q, Port::Dhcp, NOBODY).await.unwrap();
        assert_eq!(opt(&r, 53), Some(vec![ACK]));
        assert_eq!(r[16..20], [0; 4]);
        // Release, decline, inform and nonsense.
        for m in [0, 2, 4, 5, 7, 8, 200] {
            for port in [Port::Dhcp, Port::BootServer] {
                assert_eq!(ask(&s, &pxe(m, 7, &[]), port, "10.0.0.9:68").await, None);
            }
        }
    }

    #[tokio::test]
    async fn answers_boot_server_requests() {
        let d = Dir::new("4011", &ALL);
        let s = d.server();
        let peer = "192.168.1.77:4011";
        for (arch, name) in [
            (0, "netboot.xyz.kpxe"),
            (7, "netboot.xyz.efi"),
            (11, "netboot.xyz-arm64.efi"),
        ] {
            let mut q = pxe(REQUEST, arch, &[]);
            q[12..16].copy_from_slice(&[192, 168, 1, 77]);
            let (r, to) = ask(&s, &q, Port::BootServer, peer).await.unwrap();
            assert_eq!(to, peer.parse().unwrap());
            assert_eq!(opt(&r, 53), Some(vec![ACK]));
            assert_eq!(r[12..16], [192, 168, 1, 77]);
            assert_eq!(r[16..20], [0; 4]);
            assert_eq!(r[20..24], SERVER.octets());
            assert_eq!(file(&r), name);
        }
        // A request that names the boot server type gets it back.
        let q = pxe(REQUEST, 0, &[(43, &[71, 4, 0, 0, 0, 0, 255])]);
        let (r, _) = ask(&s, &q, Port::BootServer, peer).await.unwrap();
        assert_eq!(opt(&r, 43), Some(vec![6, 1, 8, 71, 4, 0, 0, 0, 0, 255]));
        // Another server type, credentials, a broken item; no address to answer; a discover.
        for v in [
            &[71, 4, 0, 1, 0, 0][..],
            &[71, 4, 0, 0, 0x80, 0],
            &[71, 1, 0],
        ] {
            let q = pxe(REQUEST, 0, &[(43, v)]);
            assert_eq!(ask(&s, &q, Port::BootServer, peer).await, None);
        }
        let q = pxe(REQUEST, 7, &[]);
        assert_eq!(ask(&s, &q, Port::BootServer, NOBODY).await, None);
        let q = pxe(DISCOVER, 7, &[]);
        assert_eq!(ask(&s, &q, Port::BootServer, peer).await, None);
    }

    #[tokio::test]
    async fn ipxe_round_keeps_the_loader_name_and_wins_over_the_router() {
        // netboot.xyz's script goes to MyDM's `menu.ipxe` only if `filename` is a name it knows,
        // so this round names the loader too; the script then loads the menu, never itself.
        let d = Dir::new("ipxe", &ALL);
        let s = d.server();
        for more in [
            &[(77, &b"iPXE"[..])][..],
            &[(77, &b"\x04iPXE"[..])],
            &[(175, &[0xb1, 5, 1, 0x80, 0x86, 0x10, 0x0e][..])],
        ] {
            for (arch, name) in [(0, ALL[0]), (7, ALL[1]), (11, ALL[2])] {
                let q = pxe(DISCOVER, arch, more);
                let (r, _) = ask(&s, &q, Port::Dhcp, NOBODY).await.unwrap();
                assert_eq!(file(&r), name);
                assert_eq!(r[20..24], SERVER.octets());
                assert_eq!(opt(&r, 175), Some(vec![1, 1, 1]));
                assert_eq!(opt(&r, 43), None);
            }
        }
    }

    #[tokio::test]
    async fn relayed_requests_go_back_to_the_relay() {
        let d = Dir::new("relay", &ALL);
        let s = d.server();
        let info: &[u8] = &[1, 4, 0, 0, 0, 7];
        let mut q = pxe(DISCOVER, 7, &[(82, info)]);
        q[24..28].copy_from_slice(&[10, 9, 0, 1]);
        let (r, to) = ask(&s, &q, Port::Dhcp, "10.9.0.1:67").await.unwrap();
        assert_eq!(to, "10.9.0.1:67".parse().unwrap());
        assert_eq!(r[24..28], [10, 9, 0, 1]);
        assert_eq!(opt(&r, 82), Some(info.to_vec()));
        // Never to a group address.
        for ip in [[255; 4], [224, 0, 0, 1], [127, 0, 0, 1]] {
            q[24..28].copy_from_slice(&ip);
            assert_eq!(ask(&s, &q, Port::Dhcp, "10.9.0.1:67").await, None);
        }
    }

    #[test]
    fn unicast_only_to_the_address_a_packet_came_from() {
        let mut q = pxe(DISCOVER, 7, &[]);
        q[12..16].copy_from_slice(&[10, 0, 0, 9]);
        let r = parse(&q).unwrap();
        let to = |peer: &str| r.destination(Port::Dhcp, peer.parse().unwrap()).unwrap();
        assert_eq!(to("10.0.0.9:68"), "10.0.0.9:68".parse().unwrap());
        assert_eq!(to("10.0.0.8:68"), "255.255.255.255:68".parse().unwrap());
    }

    #[tokio::test]
    async fn malformed_packets_are_dropped() {
        let d = Dir::new("bad", &ALL);
        let s = d.server();
        let good = pxe(DISCOVER, 7, &[(43, &[71, 4, 0, 0, 0, 0])]);
        assert!(ask(&s, &good, Port::Dhcp, NOBODY).await.is_some());
        // Cut anywhere, the end option is missing or a length runs over.
        for n in 0..good.len() {
            assert_eq!(parse(&good[..n]), None, "cut to {n}");
        }
        for (at, v) in [(0, 2), (1, 6), (2, 16), (HEADER, 0)] {
            let mut p = good.clone();
            p[at] = v;
            assert_eq!(parse(&p), None, "byte {at}");
        }
        let broken: [(u8, &[u8]); 7] = [
            (53, &[]),
            (53, &[1, 1]),
            (93, &[]),
            (93, &[0, 7, 0]),
            (54, &[1, 2, 3]),
            (43, &[71, 9, 0]),
            (43, &[71]),
        ];
        for (code, v) in broken {
            // The broken option first, as the first of two counts.
            let q = packet(&[
                (code, v),
                (53, &[DISCOVER]),
                (93, &[0, 7]),
                (60, PXE_CLIENT),
                (55, &[7; 60]),
            ]);
            assert_eq!(parse(&q), None, "option {code}");
        }
        // Bytes of every kind after a valid header: whatever comes out, nothing panics and no
        // answer is longer than its question.
        let mut x = 0x2545_f491u32;
        for i in 0..5000usize {
            let mut p = good.clone();
            for _ in 0..=(i % 6) {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                let at = HEADER + 4 + (x as usize >> 8) % (p.len() - HEADER - 4);
                p[at] = x as u8;
            }
            if let Some(r) = parse(&p) {
                if let Some(a) = r.reply(OFFER, 0, SERVER, ALL[0]) {
                    assert!(a.len() <= p.len());
                }
            }
        }
    }

    #[tokio::test]
    async fn never_answers_with_more_than_was_asked() {
        let d = Dir::new("amp", &ALL);
        let q = packet(&[(53, &[DISCOVER]), (93, &[0, 7]), (60, PXE_CLIENT)]);
        assert!(parse(&q).is_some());
        assert_eq!(ask(&d.server(), &q, Port::Dhcp, NOBODY).await, None);
    }

    #[test]
    fn limits_answers_per_second() {
        let t = Instant::now();
        let mut l = Limit { since: t, count: 0 };
        for _ in 0..MAX_PER_SECOND {
            assert!(l.allow(t));
        }
        assert!(!l.allow(t));
        assert!(!l.allow(t + Duration::from_millis(900)));
        assert!(l.allow(t + Duration::from_secs(1)));
    }

    #[tokio::test]
    async fn serves_over_a_socket() {
        let d = Dir::new("socket", &ALL);
        let rx = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = rx.local_addr().unwrap();
        let s = d.server();
        tokio::spawn(async move { s.serve(rx.clone(), rx, Port::BootServer).await });
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.send_to(b"junk", addr).await.unwrap();
        c.send_to(&pxe(REQUEST, 7, &[]), addr).await.unwrap();
        let mut buf = [0u8; 1500];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), c.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, addr);
        assert_eq!(file(&buf[..n]), "netboot.xyz.efi");
    }

    #[tokio::test]
    async fn the_dhcp_port_is_not_shared_with_another_server() {
        let local = Ipv4Addr::LOCALHOST;
        let b = bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), local).unwrap();
        let port = b.any.local_addr().unwrap().port();
        assert_eq!(b.own.is_some(), cfg!(unix));
        assert!(bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port), local).is_err());
    }
}
