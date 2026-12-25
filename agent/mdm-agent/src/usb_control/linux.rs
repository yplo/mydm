// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Linux USB control watcher (contract §59.3): kernel uevents from a netlink socket (no libudev,
//! no udev daemon needed) start a look at the devices present; a look every 30 seconds covers a
//! socket that can't be opened or a missed event.

use super::Runtime;
use crate::sys::OsSys;
use std::sync::Arc;
use std::time::{Duration, Instant};

const AF_NETLINK: i32 = 16;
const SOCK_DGRAM: i32 = 2;
const SOCK_CLOEXEC: i32 = 0o2000000;
const NETLINK_KOBJECT_UEVENT: i32 = 15;
const SOL_SOCKET: i32 = 1;
const SO_RCVTIMEO: i32 = 20;

#[repr(C)]
struct SockaddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[repr(C)]
struct Timeval {
    tv_sec: i64,
    tv_usec: i64,
}

extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const SockaddrNl, len: u32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, value: *const Timeval, len: u32) -> i32;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
}

/// A netlink socket for kernel uevents, with a receive timeout so the thread also wakes up on
/// its own; `None` where it can't be opened (a container without the right).
fn uevent_socket() -> Option<i32> {
    // SAFETY: plain socket calls on a descriptor this function owns; the structs are repr(C)
    // and live for the duration of each call.
    unsafe {
        let fd = socket(
            AF_NETLINK,
            SOCK_DGRAM | SOCK_CLOEXEC,
            NETLINK_KOBJECT_UEVENT,
        );
        if fd < 0 {
            return None;
        }
        let addr = SockaddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 1,
        };
        if bind(fd, &addr, std::mem::size_of::<SockaddrNl>() as u32) != 0 {
            return None;
        }
        let tv = Timeval {
            tv_sec: 30,
            tv_usec: 0,
        };
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &tv,
            std::mem::size_of::<Timeval>() as u32,
        );
        Some(fd)
    }
}

/// Whether a kernel uevent is about a USB device or interface.
pub fn is_usb_event(msg: &[u8]) -> bool {
    msg.split(|b| *b == 0).any(|kv| kv == b"SUBSYSTEM=usb")
}

/// Whether a kernel uevent is about a block device (a disk or partition coming or changing).
pub fn is_block_event(msg: &[u8]) -> bool {
    msg.split(|b| *b == 0).any(|kv| kv == b"SUBSYSTEM=block")
}

/// Start the watcher thread (once per process).
pub fn watch(rt: Arc<Runtime>) {
    let _ = std::thread::Builder::new()
        .name("usb-control".into())
        .spawn(move || {
            let sys = OsSys::new();
            let fd = uevent_socket();
            if fd.is_none() {
                tracing::info!("USB control: no uevent socket; looking every 30 seconds");
            }
            let mut buf = vec![0u8; 16 * 1024];
            let mut last = Instant::now();
            loop {
                let usb = match fd {
                    Some(fd) => {
                        // SAFETY: the buffer outlives the call and its length is passed.
                        let n = unsafe { recv(fd, buf.as_mut_ptr(), buf.len(), 0) };
                        if n > 0 && is_block_event(&buf[..n as usize]) {
                            // udev marks the disk read-only after this event: the kernel's
                            // eBPF write block follows a moment later.
                            crate::ebpf::sync_read_only_usb_soon();
                        }
                        n > 0 && is_usb_event(&buf[..n as usize])
                    }
                    None => {
                        std::thread::sleep(Duration::from_secs(30));
                        false
                    }
                };
                if usb || last.elapsed() >= Duration::from_secs(30) {
                    if usb {
                        // Let the kernel finish the device's attributes and its other events.
                        std::thread::sleep(Duration::from_millis(150));
                    }
                    rt.rescan(&sys, chrono::Utc::now());
                    rt.flush();
                    crate::ebpf::sync_read_only_usb();
                    last = Instant::now();
                }
            }
        });
}
