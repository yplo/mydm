// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Network changes (docs/design/messaging-and-push-mqtt.md, "Retry early"): new Wi-Fi, a cable
//! plugged in, a VPN coming up. A failed round is then tried again at once instead of waiting out
//! its backoff, and the push connection is made again on the new network.
//!
//! The operating system only says that some address or route changed, which on a container host
//! happens all day. What counts is how this machine reaches its server: the local address the
//! system would use for it. Only a new one is passed on.

use crate::state::Store;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Notify};

/// When to look after an event: addresses, routes and name servers don't arrive together.
const LOOKS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
];
/// A flapping link is passed on at most this often.
const GAP: Duration = Duration::from_secs(30);
/// A whole site comes back at the same moment: its devices spread out over this long.
const SPREAD_MS: f64 = 5000.0;

/// Counts the network changes that gave this device a new way to its server.
pub type Changes = watch::Receiver<u64>;

/// Watch the network for as long as the agent runs.
pub fn spawn(dir: PathBuf) -> Changes {
    let (tx, rx) = watch::channel(0u64);
    let event = Arc::new(Notify::new());
    listen(event.clone());
    tokio::spawn(async move {
        let store = Store::new(dir);
        let mut way = Way::default();
        way.look(&store).await;
        loop {
            event.notified().await;
            for wait in LOOKS {
                tokio::time::sleep(wait).await;
                let new = way.look(&store).await;
                if new {
                    let spread = crate::agent::unit_random() * SPREAD_MS;
                    tokio::time::sleep(Duration::from_millis(spread as u64)).await;
                    tracing::info!("the network changed");
                    tx.send_modify(|n| *n += 1);
                    tokio::time::sleep(GAP).await;
                }
                if new || way.source.is_some() {
                    break;
                }
            }
        }
    });
    rx
}

/// Waits for the next change after the last one seen (`borrow_and_update`); forever when nobody
/// watches the network.
pub async fn changed(rx: &mut Changes) {
    if rx.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// How this machine reaches its server.
#[derive(Default)]
struct Way {
    /// The server's addresses at the last look, so that most events need no name lookup.
    server: Vec<SocketAddr>,
    source: Option<IpAddr>,
}

impl Way {
    /// Look again; true when there is a way to the server and it isn't the last one.
    async fn look(&mut self, store: &Store) -> bool {
        if self.source.is_some() && source_for(&self.server) == self.source {
            return false;
        }
        self.server = server_addresses(store).await.unwrap_or_default();
        self.settle(source_for(&self.server))
    }

    fn settle(&mut self, now: Option<IpAddr>) -> bool {
        let new = now.is_some() && now != self.source;
        self.source = now;
        new
    }
}

async fn server_addresses(store: &Store) -> Option<Vec<SocketAddr>> {
    let st = store.load().ok()??;
    let url = reqwest::Url::parse(&st.server).ok()?;
    let port = url.port_or_known_default()?;
    let host = url.host_str()?.trim_matches(['[', ']']).to_string();
    let found = crate::net::resolve(&host, port);
    tokio::time::timeout(Duration::from_secs(10), found)
        .await
        .ok()?
        .ok()
}

/// The local address the system would use towards the first of these it has a route to.
/// Connecting a UDP socket only looks up the route: nothing is sent.
fn source_for(server: &[SocketAddr]) -> Option<IpAddr> {
    server.iter().find_map(|a| {
        let any = if a.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let s = UdpSocket::bind(any).ok()?;
        s.connect(a).ok()?;
        Some(s.local_addr().ok()?.ip())
    })
}

/// Address changes as Windows reports them (Windows Vista and later), for IPv4 and IPv6.
#[cfg(windows)]
fn listen(event: Arc<Notify>) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        NotifyUnicastIpAddressChange, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    unsafe extern "system" fn on_change(
        context: *const core::ffi::c_void,
        _row: *const MIB_UNICASTIPADDRESS_ROW,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: the context is the Notify leaked below, which lives as long as the process.
        let event = unsafe { &*(context as *const Notify) };
        event.notify_one();
    }

    let context = Arc::into_raw(event) as *const core::ffi::c_void;
    let mut handle = std::ptr::null_mut();
    // SAFETY: the callback matches the expected signature, its context is never freed, and the
    // handle's address is valid for the call. The registration stays until the process ends.
    let rc = unsafe {
        NotifyUnicastIpAddressChange(AF_UNSPEC, Some(on_change), context, false, &mut handle)
    };
    if rc != 0 {
        tracing::warn!(error = rc, "network changes can't be watched");
    }
}

/// Address and route changes as the kernel reports them: a netlink socket on Linux, a routing
/// socket on FreeBSD. NetworkManager, systemd-networkd and everything else end up there.
#[cfg(unix)]
fn listen(event: Arc<Notify>) {
    use std::io::Read;

    let mut socket = match kernel_socket() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "network changes can't be watched");
            return;
        }
    };
    let spawned = std::thread::Builder::new()
        .name("network".into())
        .spawn(move || {
            /// The kernel dropped messages because we were slow: also a change.
            const ENOBUFS: i32 = if cfg!(target_os = "linux") { 105 } else { 55 };
            let mut buf = [0u8; 8192];
            loop {
                match socket.read(&mut buf) {
                    Ok(n) if n > 0 => event.notify_one(),
                    Err(e) if e.raw_os_error() == Some(ENOBUFS) => event.notify_one(),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    other => {
                        tracing::warn!(?other, "network changes are no longer watched");
                        return;
                    }
                }
            }
        });
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "network changes can't be watched");
    }
}

#[cfg(unix)]
extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    #[cfg(target_os = "linux")]
    fn bind(fd: i32, addr: *const SockaddrNl, len: u32) -> i32;
}

/// `struct sockaddr_nl` (linux/netlink.h).
#[cfg(target_os = "linux")]
#[repr(C)]
struct SockaddrNl {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

#[cfg(unix)]
fn open_socket(domain: i32, kind: i32) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    // SAFETY: plain integers in, a new descriptor or -1 out.
    let fd = unsafe { socket(domain, kind, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the descriptor was just opened and belongs to nobody else.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn kernel_socket() -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    const AF_NETLINK: i32 = 16;
    const SOCK_RAW_CLOEXEC: i32 = 3 | 0o2000000;
    /// IPv4 and IPv6 addresses and routes (RTMGRP_*, linux/rtnetlink.h).
    const GROUPS: u32 = 0x10 | 0x40 | 0x100 | 0x400;
    let s = open_socket(AF_NETLINK, SOCK_RAW_CLOEXEC)?;
    let addr = SockaddrNl {
        family: AF_NETLINK as u16,
        pad: 0,
        pid: 0,
        groups: GROUPS,
    };
    // SAFETY: the descriptor is open, and the address and its length describe `addr`.
    let rc = unsafe { bind(s.as_raw_fd(), &addr, size_of::<SockaddrNl>() as u32) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(s)
}

#[cfg(target_os = "freebsd")]
fn kernel_socket() -> std::io::Result<std::fs::File> {
    const PF_ROUTE: i32 = 17;
    const SOCK_RAW_CLOEXEC: i32 = 3 | 0x1000_0000;
    open_socket(PF_ROUTE, SOCK_RAW_CLOEXEC)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_new_way_to_the_server_counts() {
        let a = Some("192.0.2.10".parse().unwrap());
        let b = Some("198.51.100.7".parse().unwrap());
        let mut w = Way::default();
        assert!(!w.settle(None), "still offline");
        assert!(w.settle(a), "the network came up");
        assert!(!w.settle(a), "a container network came up beside it");
        assert!(w.settle(b), "another network");
        assert!(!w.settle(None), "offline: nothing to try yet");
        assert!(w.settle(b), "back on the same network");
    }

    #[test]
    fn the_way_is_the_local_address_the_system_would_use() {
        let to = |s: &str| source_for(&[s.parse().unwrap()]);
        assert_eq!(to("127.0.0.1:443"), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(source_for(&[]), None);
    }

    #[tokio::test]
    async fn a_change_during_a_round_counts_and_an_older_one_does_not() {
        let (tx, mut rx) = watch::channel(0u64);
        let short = Duration::from_millis(50);
        tx.send_modify(|n| *n += 1);
        rx.borrow_and_update(); // a round starts
        assert!(tokio::time::timeout(short, changed(&mut rx)).await.is_err());
        tx.send_modify(|n| *n += 1);
        assert!(tokio::time::timeout(short, changed(&mut rx)).await.is_ok());
        drop(tx); // nobody watches: never a change, and no busy loop
        assert!(tokio::time::timeout(short, changed(&mut rx)).await.is_err());
    }

    /// The system lets the agent listen, whatever changes later.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[test]
    fn the_kernel_socket_opens() {
        kernel_socket().unwrap();
    }
}
