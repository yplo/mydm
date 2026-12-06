// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! CTAPHID (FIDO CTAP 2.1 §11.2): messages to a security key in 64-byte HID reports, on a
//! channel the key allocates. The OS side is [`HidDevice`]: one report out, one report in.

use super::{proto, Error, Result};
use std::time::{Duration, Instant};

pub const REPORT: usize = 64;
pub const BROADCAST: u32 = 0xffff_ffff;

pub const PING: u8 = 0x81;
pub const MSG: u8 = 0x83;
pub const INIT: u8 = 0x86;
pub const WINK: u8 = 0x88;
pub const CBOR: u8 = 0x90;
pub const CANCEL: u8 = 0x91;
pub const KEEPALIVE: u8 = 0xbb;
pub const ERROR: u8 = 0xbf;

/// Capability flags of the INIT answer.
pub const CAP_WINK: u8 = 0x01;
pub const CAP_CBOR: u8 = 0x04;
pub const CAP_NMSG: u8 = 0x08;

/// One FIDO HID device as the OS opened it (usage page 0xF1D0). Reports carry no report ID here;
/// the OS layer adds or strips one where it needs to.
pub trait HidDevice: Send {
    fn write(&mut self, report: &[u8; REPORT]) -> std::io::Result<()>;
    /// The next report, or `None` after `timeout`.
    fn read(&mut self, timeout: Duration) -> std::io::Result<Option<[u8; REPORT]>>;
    /// A name for logs (the device path).
    fn name(&self) -> String {
        String::new()
    }
}

/// Split a message into an init packet and continuation packets.
pub fn frame(cid: u32, cmd: u8, data: &[u8]) -> Result<Vec<[u8; REPORT]>> {
    if data.len() > REPORT - 7 + 128 * (REPORT - 5) {
        return Err(proto("message too long for CTAPHID"));
    }
    let mut out = Vec::new();
    let mut p = [0u8; REPORT];
    p[..4].copy_from_slice(&cid.to_be_bytes());
    p[4] = cmd | 0x80;
    p[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
    let n = data.len().min(REPORT - 7);
    p[7..7 + n].copy_from_slice(&data[..n]);
    out.push(p);
    for (seq, chunk) in data[n..].chunks(REPORT - 5).enumerate() {
        let mut p = [0u8; REPORT];
        p[..4].copy_from_slice(&cid.to_be_bytes());
        p[4] = seq as u8;
        p[5..5 + chunk.len()].copy_from_slice(chunk);
        out.push(p);
    }
    Ok(out)
}

/// Reassembles one message from reports of a channel.
#[derive(Default)]
pub struct Assembler {
    cmd: u8,
    want: usize,
    data: Vec<u8>,
    seq: u8,
    started: bool,
}

impl Assembler {
    /// Feed a report of our channel; `Some((cmd, data))` once complete.
    pub fn push(&mut self, p: &[u8; REPORT]) -> Result<Option<(u8, Vec<u8>)>> {
        if p[4] & 0x80 != 0 {
            self.cmd = p[4];
            self.want = u16::from_be_bytes([p[5], p[6]]) as usize;
            let n = self.want.min(REPORT - 7);
            self.data = p[7..7 + n].to_vec();
            self.seq = 0;
            self.started = true;
        } else {
            if !self.started || p[4] != self.seq {
                return Err(proto("CTAPHID continuation out of order"));
            }
            self.seq += 1;
            let n = (self.want - self.data.len()).min(REPORT - 5);
            self.data.extend_from_slice(&p[5..5 + n]);
        }
        if self.data.len() >= self.want {
            self.started = false;
            return Ok(Some((self.cmd, std::mem::take(&mut self.data))));
        }
        Ok(None)
    }
}

/// A channel to one key.
pub struct Channel {
    pub dev: Box<dyn HidDevice>,
    pub cid: u32,
    pub caps: u8,
    pub version: (u8, u8, u8),
}

impl Channel {
    /// Allocate a channel (CTAPHID_INIT on the broadcast channel).
    pub fn open(mut dev: Box<dyn HidDevice>) -> Result<Channel> {
        let nonce: [u8; 8] = rand::random();
        for p in frame(BROADCAST, INIT, &nonce)? {
            dev.write(&p)?;
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut asm = Assembler::default();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Timeout);
            }
            let Some(p) = dev.read(left)? else { continue };
            if u32::from_be_bytes([p[0], p[1], p[2], p[3]]) != BROADCAST {
                continue;
            }
            let Some((cmd, d)) = asm.push(&p)? else {
                continue;
            };
            if cmd != INIT || d.len() < 17 || d[..8] != nonce {
                continue;
            }
            return Ok(Channel {
                dev,
                cid: u32::from_be_bytes([d[8], d[9], d[10], d[11]]),
                version: (d[13], d[14], d[15]),
                caps: d[16],
            });
        }
    }

    pub fn has_cbor(&self) -> bool {
        self.caps & CAP_CBOR != 0
    }

    pub fn has_msg(&self) -> bool {
        self.caps & CAP_NMSG == 0
    }

    /// Send a message and wait for the answer until `timeout` (keepalives while the key waits
    /// for a touch keep the wait going, up to `timeout`).
    pub fn call(&mut self, cmd: u8, data: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        for p in frame(self.cid, cmd, data)? {
            self.dev.write(&p)?;
        }
        let deadline = Instant::now() + timeout;
        let mut asm = Assembler::default();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                // Stop the key waiting for a touch that will no longer count.
                if let Ok(c) = frame(self.cid, CANCEL, &[]) {
                    let _ = self.dev.write(&c[0]);
                }
                return Err(Error::Timeout);
            }
            let Some(p) = self.dev.read(left)? else {
                continue;
            };
            if u32::from_be_bytes([p[0], p[1], p[2], p[3]]) != self.cid {
                continue;
            }
            let Some((c, d)) = asm.push(&p)? else {
                continue;
            };
            match c {
                KEEPALIVE => continue,
                ERROR => {
                    return Err(proto(format!(
                        "CTAPHID error {:#04x}",
                        d.first().copied().unwrap_or(0)
                    )))
                }
                c if c == cmd => return Ok(d),
                c => return Err(proto(format!("unexpected CTAPHID command {c:#04x}"))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        for len in [0usize, 1, 57, 58, 116, 117, 300, 7609] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let ps = frame(7, CBOR, &data).unwrap();
            let mut a = Assembler::default();
            let mut got = None;
            for p in &ps {
                got = a.push(p).unwrap();
            }
            assert_eq!(got, Some((CBOR, data)), "{len}");
        }
        assert!(frame(7, CBOR, &vec![0; 7610]).is_err());
    }
}
