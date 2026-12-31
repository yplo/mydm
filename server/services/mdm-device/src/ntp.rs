// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! MyDM's time service: an NTP server (RFC 5905, server mode) for the network's devices
//! (docs/design/time-synchronization-optional.md; owner approved 30 Dec 2026). Off unless
//! `MDM_NTP_LISTEN` names where to listen (`0.0.0.0:123`, or several, comma-separated).
//!
//! It serves the server's own clock, which the host keeps in sync: an offline MyDM still has a
//! clock to give, where a full NTP daemon would serve nothing until it reached an upstream source.
//! Devices get MyDM's address as their time server through `desktop.time@1`. NTS (secure NTP) is
//! for later.
//!
//! Only client requests (mode 3, versions 1 to 4) are answered, each with one packet of the same
//! size: nothing to amplify. Control and private queries (modes 6 and 7, behind NTP's amplification
//! attacks), broadcasts and anything malformed are dropped without an answer.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Seconds from the NTP era (1 Jan 1900) to the Unix epoch.
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;
/// The stratum MyDM claims: below the host's own sources, which are unknown here.
pub const STRATUM: u8 = 3;
/// Reference ID for a stratum of 2 or more is normally the upstream's address; MyDM names itself.
const REF_ID: [u8; 4] = *b"MYDM";
/// Clock precision as a power of two in seconds (2^-20: about one microsecond).
const PRECISION: i8 = -20;
/// Root dispersion: 10 ms in NTP short format (16.16 seconds), an honest bound for a clock kept by
/// the host's own sync.
const ROOT_DISPERSION: u32 = 655;

/// An NTP timestamp (64 bits: seconds since 1900, then the fraction).
pub fn ntp_time(t: SystemTime) -> u64 {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = d.as_secs() + NTP_UNIX_OFFSET;
    let frac = ((u64::from(d.subsec_nanos())) << 32) / 1_000_000_000;
    (secs << 32) | frac
}

/// The answer to one packet received at `received` and sent at `sent`, or `None` when it isn't a
/// client request to answer.
pub fn answer(request: &[u8], received: SystemTime, sent: SystemTime) -> Option<[u8; 48]> {
    if request.len() < 48 {
        return None;
    }
    let version = (request[0] >> 3) & 0x7;
    let mode = request[0] & 0x7;
    if mode != 3 || !(1..=4).contains(&version) {
        return None;
    }
    let mut out = [0u8; 48];
    // Leap indicator 0 (no warning), the client's version, mode 4 (server).
    out[0] = (version << 3) | 4;
    out[1] = STRATUM;
    // Poll: the client's, as RFC 5905 asks of a server.
    out[2] = request[2];
    out[3] = PRECISION as u8;
    // Root delay 0: MyDM is the root as far as its clients know.
    out[8..12].copy_from_slice(&ROOT_DISPERSION.to_be_bytes());
    out[12..16].copy_from_slice(&REF_ID);
    let rx = ntp_time(received);
    // Reference: when the clock was last set; the host keeps it, so the receive time stands in.
    out[16..24].copy_from_slice(&rx.to_be_bytes());
    // Origin: the client's transmit time, so it can match the answer to its request.
    out[24..32].copy_from_slice(&request[40..48]);
    out[32..40].copy_from_slice(&rx.to_be_bytes());
    out[40..48].copy_from_slice(&ntp_time(sent).to_be_bytes());
    Some(out)
}

/// Listen on every address in `listen` (comma-separated) and answer there.
pub async fn spawn(listen: &str) -> anyhow::Result<()> {
    for a in listen.split(',').map(str::trim).filter(|a| !a.is_empty()) {
        let addr: SocketAddr = a
            .parse()
            .map_err(|_| anyhow::anyhow!("MDM_NTP_LISTEN: `{a}` is not an address:port"))?;
        let sock = tokio::net::UdpSocket::bind(addr)
            .await
            .map_err(|e| anyhow::anyhow!("MDM_NTP_LISTEN {addr}: {e}"))?;
        tracing::info!(listen = %addr, "time service (NTP) listening");
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = match sock.recv_from(&mut buf).await {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::warn!(error = %e, "time service: receive failed");
                        continue;
                    }
                };
                let received = SystemTime::now();
                if let Some(out) = answer(&buf[..n], received, SystemTime::now()) {
                    let _ = sock.send_to(&out, from).await;
                }
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(version: u8, mode: u8, transmit: u64) -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = (version << 3) | mode;
        p[2] = 6;
        p[40..48].copy_from_slice(&transmit.to_be_bytes());
        p
    }

    #[test]
    fn a_client_request_gets_the_servers_time() {
        let t = UNIX_EPOCH + Duration::from_secs(1_798_600_000) + Duration::from_millis(500);
        let out = answer(&request(4, 3, 0x1122_3344_5566_7788), t, t).unwrap();
        assert_eq!(
            out[0],
            (4 << 3) | 4,
            "version 4, server mode, no leap warning"
        );
        assert_eq!(out[1], STRATUM);
        assert_eq!(out[2], 6, "the client's poll");
        assert_eq!(&out[12..16], b"MYDM");
        assert_eq!(
            &out[24..32],
            &0x1122_3344_5566_7788u64.to_be_bytes(),
            "origin = client's transmit"
        );
        let tx = u64::from_be_bytes(out[40..48].try_into().unwrap());
        assert_eq!(tx >> 32, 1_798_600_000 + NTP_UNIX_OFFSET);
        // Half a second in the fraction.
        assert_eq!((tx & 0xffff_ffff) >> 31, 1);
        // Version 3 clients get version 3 back.
        assert_eq!(answer(&request(3, 3, 1), t, t).unwrap()[0], (3 << 3) | 4);
    }

    #[test]
    fn everything_but_a_client_request_is_dropped() {
        let t = SystemTime::now();
        for mode in [0, 1, 2, 4, 5, 6, 7] {
            assert!(answer(&request(4, mode, 1), t, t).is_none(), "mode {mode}");
        }
        assert!(answer(&request(0, 3, 1), t, t).is_none(), "version 0");
        assert!(answer(&request(5, 3, 1), t, t).is_none(), "version 5");
        assert!(answer(&[0x23; 20], t, t).is_none(), "too short");
        // A longer request (extension fields) still gets one 48-byte packet: never more than came in.
        let mut long = request(4, 3, 1);
        long.extend([0u8; 100]);
        assert_eq!(answer(&long, t, t).unwrap().len(), 48);
    }
}
