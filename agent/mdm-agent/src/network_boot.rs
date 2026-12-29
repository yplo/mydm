// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Starting this computer from the network once, for an approved reinstall (command
//! `network_boot_once`, docs/contracts/v1.md). The agent writes UEFI's `BootNext` itself, on
//! Windows through the firmware variable calls and on Linux through efivarfs, so it depends on no
//! tool and on no tool's language. It uses a network entry the firmware already has and never
//! changes the entries or the boot order.
//!
//! The entry is remembered in the state folder and taken out again when the reinstall is
//! cancelled, when its time is up (also offline) and when the device leaves management, but only
//! while `BootNext` still holds what MyDM wrote.

use crate::sys::Sys;
use chrono::{DateTime, Utc};
use mdm_core::network_boot::{self as nb, Action, Entry, Firmware, Params, Report, Restart};
use mdm_core::policy::CommandStatus;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const FILE: &str = "network-boot.json";
const SEEN_FILE: &str = "network-boot-seen.json";
const BOOT_NEXT: &str = "BootNext";
/// Entries outside the boot order are looked for up to this number: firmware numbers its own from
/// the bottom, and every read of a missing one costs time.
const LOOK_UP_TO: u16 = 0x3f;

/// The entry MyDM set and hasn't seen used yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Held {
    number: u16,
    until: DateTime<Utc>,
    /// Used, or run out: kept until the next round has told the server.
    #[serde(default)]
    ended: bool,
}

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn record(dir: &Path) -> Option<Held> {
    serde_json::from_slice(&std::fs::read(path(dir)).ok()?).ok()
}

fn held(dir: &Path) -> Option<Held> {
    record(dir).filter(|h| !h.ended)
}

fn forget(dir: &Path) {
    let _ = std::fs::remove_file(path(dir));
}

// ---- the firmware's entries ----------------------------------------------------------------------

/// A network entry of the firmware.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NetEntry {
    number: u16,
    name: String,
    active: bool,
    ip: Option<u8>,
    mac: Option<[u8; 6]>,
}

impl NetEntry {
    fn view(&self) -> Entry {
        Entry {
            number: format!("{:04X}", self.number),
            name: self.name.clone(),
            ip: self.ip,
            mac: self.mac.map(mac_text),
        }
    }
}

fn mac_text(m: [u8; 6]) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// Reads an `EFI_LOAD_OPTION` (UEFI specification, 3.1.3) and says whether it starts from the
/// network by PXE. `None` for everything else, HTTP boot, iSCSI and Wi-Fi included: MyDM's loader
/// comes over PXE.
fn network_entry(number: u16, data: &[u8]) -> Option<NetEntry> {
    const ACTIVE: u32 = 1;
    let attributes = u32::from_le_bytes(data.get(..4)?.try_into().ok()?);
    let path_len = usize::from(u16_at(data, 4)?);
    let (mut name, mut i) = (vec![], 6);
    loop {
        let c = u16_at(data, i)?;
        i += 2;
        if c == 0 {
            break;
        }
        name.push(c);
    }
    // The firmware's text goes to the console: no control characters, and not without end.
    let name: String = String::from_utf16_lossy(&name)
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect();
    let mut path = data.get(i..i.checked_add(path_len)?)?;
    let (mut mac, mut ip, mut disk) = (None, None, false);
    while path.len() >= 4 {
        let (kind, sub) = (path[0] & 0x7f, path[1]);
        let len = usize::from(u16_at(path, 2)?);
        let node = path.get(4..len)?;
        match (kind, sub) {
            (0x7f, _) => break,
            (3, 11) => mac = Some(node.get(..6)?.try_into().ok()?),
            (3, 12) => ip = Some(4),
            (3, 13) => ip = Some(6),
            // iSCSI, a URI (HTTP boot), Wi-Fi; the legacy BIOS devices of compatibility mode.
            (3, 19) | (3, 24) | (3, 28) | (5, _) => return None,
            // A drive, or a file on one.
            (4, 1) | (4, 2) | (4, 4) => disk = true,
            _ => {}
        }
        path = &path[len..];
    }
    if disk || (mac.is_none() && !sounds_like_pxe(&name)) {
        return None;
    }
    Some(NetEntry {
        number,
        name,
        active: attributes & ACTIVE != 0,
        ip,
        mac,
    })
}

/// Some makers (Lenovo's `PCI LAN`) give their network entry a path only their firmware
/// understands; its name is all there is to go by.
fn sounds_like_pxe(name: &str) -> bool {
    let name = name.to_lowercase();
    let words: Vec<&str> = name.split(|c: char| !c.is_alphanumeric()).collect();
    let has = |list: &[&str]| words.iter().any(|w| list.contains(w));
    has(&["pxe", "pxev4", "pxev6", "lan", "network"])
        && !has(&[
            "http", "https", "httpv4", "httpv6", "wireless", "wifi", "wi",
        ])
}

/// The entry to start from: one of an adapter that is connected now, IPv4 before IPv6 (Ubuntu's
/// and Debian's installers need it), one that is switched on, then the firmware's own order.
fn best(entries: &[NetEntry], order: &[u16], connected: &BTreeSet<String>) -> Option<NetEntry> {
    entries
        .iter()
        .min_by_key(|e| {
            (
                !e.mac.is_some_and(|m| connected.contains(&mac_text(m))),
                e.ip == Some(6),
                !e.active,
                order
                    .iter()
                    .position(|n| *n == e.number)
                    .unwrap_or(usize::MAX),
                e.number,
            )
        })
        .cloned()
}

/// Adapters with an address other computers can reach.
fn connected() -> BTreeSet<String> {
    sysinfo::Networks::new_with_refreshed_list()
        .iter()
        .filter(|(_, d)| {
            d.ip_networks().iter().any(|n| match n.addr {
                std::net::IpAddr::V4(a) => !a.is_loopback() && !a.is_link_local(),
                std::net::IpAddr::V6(a) => !a.is_loopback() && (a.segments()[0] & 0xffc0) != 0xfe80,
            })
        })
        .map(|(_, d)| d.mac_address().to_string().to_lowercase())
        .collect()
}

fn read(sys: &dyn Sys) -> Result<(Report, Option<u16>), String> {
    let var = |n: &str| sys.efi_var(n).map_err(|e| format!("{n}: {e}"));
    let order = var("BootOrder")?.unwrap_or_default();
    let order: Vec<u16> = (0..order.len() / 2)
        .filter_map(|i| u16_at(&order, i * 2))
        .collect();
    let numbers: BTreeSet<u16> = order.iter().copied().chain(0..=LOOK_UP_TO).collect();
    let mut entries = vec![];
    for n in numbers {
        // One entry that can't be read doesn't hide the others.
        if let Ok(Some(data)) = sys.efi_var(&format!("Boot{n:04X}")) {
            entries.extend(network_entry(n, &data));
        }
    }
    let near = if sys.is_real() {
        connected()
    } else {
        BTreeSet::new()
    };
    let entry = best(&entries, &order, &near);
    Ok((
        Report {
            firmware: Firmware::Uefi,
            secure_boot: var("SecureBoot")?.and_then(|v| v.first().map(|b| *b == 1)),
            entry: entry.as_ref().map(NetEntry::view),
            error: None,
            set_until: None,
        },
        entry.map(|e| e.number),
    ))
}

/// What the firmware offers now; the number is the entry's.
fn look(sys: &dyn Sys) -> (Report, Option<u16>) {
    match sys.firmware() {
        Firmware::Uefi => read(sys).unwrap_or_else(|e| {
            let r = Report {
                firmware: Firmware::Uefi,
                error: Some(e),
                ..Default::default()
            };
            (r, None)
        }),
        firmware => (
            Report {
                firmware,
                ..Default::default()
            },
            None,
        ),
    }
}

/// A container sees its host's firmware, which isn't its own to change.
fn own_firmware(sys: &dyn Sys) -> bool {
    matches!(
        sys.platform(),
        mdm_core::Platform::Windows | mdm_core::Platform::Linux
    ) && crate::virtualization::detect(sys).0 != mdm_core::virtualization::Kind::Container
}

/// What the firmware offers. Its setup only changes across a restart, so it is read once per run
/// of the agent.
fn seen(sys: &dyn Sys) -> Option<Report> {
    static SEEN: OnceLock<Option<Report>> = OnceLock::new();
    let fresh = || own_firmware(sys).then(|| look(sys).0);
    if sys.is_real() {
        SEEN.get_or_init(fresh).clone()
    } else {
        fresh()
    }
}

/// Whether the firmware offers something else than when this was last asked: somebody turned
/// network boot on in its setup, and the console, which told them to, shouldn't wait for the next
/// regular inventory.
pub fn changed(sys: &dyn Sys, dir: &Path) -> bool {
    let (Some(now), path) = (seen(sys), dir.join(SEEN_FILE)) else {
        return false;
    };
    let before = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Report>(&b).ok());
    if before.as_ref() == Some(&now) {
        return false;
    }
    let b = serde_json::to_vec(&now).unwrap_or_default();
    if let Err(e) = crate::state::write_private(&path, &b) {
        // Not again in every round.
        tracing::warn!(error = %format!("{e:#}"), "noting what the firmware offers");
        return false;
    }
    true
}

/// The inventory section.
pub fn report(sys: &dyn Sys, dir: &Path) -> Option<Report> {
    let mut r = seen(sys)?;
    r.set_until = held(dir).map(|h| h.until);
    Some(r)
}

// ---- the command ---------------------------------------------------------------------------------

/// One change of `BootNext` at a time: the minute's [`tick`] runs beside the round.
static CHANGING: Mutex<()> = Mutex::new(());

/// Carry out `network_boot_once`. Also says whether the computer has to restart for it now.
pub fn command(
    sys: &dyn Sys,
    dir: &Path,
    params: &serde_json::Value,
    now: DateTime<Utc>,
) -> (CommandStatus, String, bool) {
    let done = |d: String, restart| (CommandStatus::Done, d, restart);
    let r = serde_json::from_value::<Params>(params.clone())
        .map_err(|_| "`action` is missing".to_string())
        .and_then(|p| match p.action {
            Action::Set => set(sys, dir, &p, now).map(|d| done(d, p.restart == Restart::Now)),
            Action::Clear => clear(sys, dir).map(|was| {
                let d = if was {
                    "the computer starts from its own disk again"
                } else {
                    "no start from the network was waiting"
                };
                done(d.into(), false)
            }),
            Action::Unknown => Err("this agent doesn't know that `action`".into()),
        });
    r.unwrap_or_else(|e| (CommandStatus::Failed, e, false))
}

fn set(sys: &dyn Sys, dir: &Path, p: &Params, now: DateTime<Utc>) -> Result<String, String> {
    let until = p.until.ok_or("`until` is missing")?;
    if until <= now {
        return Err("the time for it is over".into());
    }
    if !own_firmware(sys) {
        return Err("a container has no firmware of its own".into());
    }
    let _one = CHANGING.lock().unwrap_or_else(|e| e.into_inner());
    // Read again, not from the report: the device decides on what is true now.
    let (report, number) = look(sys);
    if let Some(o) = nb::obstacle(Some(&report)) {
        return Err(match &report.error {
            Some(e) => format!("{}: {e}", o.text()),
            None => o.text().into(),
        });
    }
    let (Some(number), Some(entry)) = (number, report.entry) else {
        return Err(nb::Obstacle::NoNetworkEntry.text().into());
    };
    // Written down first, so a crash in between still takes it out again.
    let h = Held {
        number,
        until,
        ended: false,
    };
    let b = serde_json::to_vec(&h).map_err(|e| e.to_string())?;
    crate::state::write_private(&path(dir), &b).map_err(|e| format!("{e:#}"))?;
    let set = sys
        .set_efi_var(BOOT_NEXT, Some(&number.to_le_bytes()))
        .map_err(|e| e.to_string())
        // Some firmware takes a write and drops it.
        .and_then(|()| match next(sys) {
            Ok(Some(n)) if n == number => Ok(()),
            Ok(_) => Err("it didn't keep the setting".into()),
            Err(e) => Err(e),
        });
    if let Err(e) = set {
        if let Err(e) = take_out(sys, dir, &h) {
            tracing::warn!(error = %e, "taking the one-time network start out again");
        }
        return Err(format!("the firmware refused the one-time start: {e}"));
    }
    Ok(format!(
        "the next start is from the network, once: {} (Boot{})",
        entry.name, entry.number
    ))
}

fn next(sys: &dyn Sys) -> Result<Option<u16>, String> {
    sys.efi_var(BOOT_NEXT)
        .map(|v| v.and_then(|v| u16_at(&v, 0)))
        .map_err(|e| e.to_string())
}

/// Removes `BootNext` if it is still the one MyDM set; true when it was. The record stays when the
/// firmware refuses, so the next [`tick`] tries again.
fn take_out(sys: &dyn Sys, dir: &Path, h: &Held) -> Result<bool, String> {
    let ours = next(sys)? == Some(h.number);
    if ours {
        sys.set_efi_var(BOOT_NEXT, None)
            .map_err(|e| e.to_string())?;
    }
    forget(dir);
    Ok(ours)
}

/// Take MyDM's one-time entry out, if there is one.
pub fn clear(sys: &dyn Sys, dir: &Path) -> Result<bool, String> {
    let _one = CHANGING.lock().unwrap_or_else(|e| e.into_inner());
    match held(dir) {
        Some(h) => take_out(sys, dir, &h)
            .map_err(|e| format!("the firmware kept the one-time network start: {e}")),
        None => Ok(false),
    }
}

/// Every minute and in every round: an entry whose time is up is taken out, and one the firmware
/// has used is noted. True when a round should tell the server ([`ended`]).
pub fn tick(sys: &dyn Sys, dir: &Path, now: DateTime<Utc>) -> bool {
    let _one = CHANGING.lock().unwrap_or_else(|e| e.into_inner());
    let Some(h) = held(dir) else {
        return false;
    };
    let over = match next(sys) {
        Ok(n) if n != Some(h.number) => true,
        Ok(_) if h.until <= now => match take_out(sys, dir, &h) {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(error = %e, "taking out the one-time network start that ran out");
                false
            }
        },
        _ => false,
    };
    if over {
        let b = serde_json::to_vec(&Held { ended: true, ..h }).unwrap_or_default();
        if let Err(e) = crate::state::write_private(&path(dir), &b) {
            tracing::warn!(error = %format!("{e:#}"), "noting that the network start is over");
        }
    }
    over
}

/// Whether a one-time start ended since the last call, so this round sends the inventory.
pub fn ended(dir: &Path) -> bool {
    let _one = CHANGING.lock().unwrap_or_else(|e| e.into_inner());
    let over = record(dir).is_some_and(|h| h.ended);
    if over {
        forget(dir);
    }
    over
}

// ---- firmware variables of the real computer -----------------------------------------------------

/// The namespace of UEFI's own variables.
#[cfg(any(windows, target_os = "linux"))]
const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

#[cfg(target_os = "linux")]
pub mod os {
    use super::GLOBAL;
    use mdm_core::network_boot::Firmware;
    use std::io;
    use std::path::{Path, PathBuf};

    /// Non-volatile, boot service and runtime access: what the specification asks of `BootNext`.
    const ATTRIBUTES: u32 = 7;

    pub fn firmware(efi: &Path) -> Firmware {
        if efi.exists() {
            Firmware::Uefi
        } else {
            Firmware::Bios
        }
    }

    fn file(efi: &Path, name: &str) -> PathBuf {
        efi.join("efivars").join(format!("{name}-{GLOBAL}"))
    }

    pub fn get(efi: &Path, name: &str) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(file(efi, name)) {
            // Four bytes of attributes, then the value.
            Ok(b) => Ok(b.get(4..).map(<[u8]>::to_vec)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Not mounted: "no such variable" would be wrong.
                if efi.join("efivars").read_dir()?.next().is_none() {
                    return Err(io::Error::other("efivarfs is not mounted"));
                }
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    pub fn set(efi: &Path, name: &str, value: Option<&[u8]>) -> io::Result<()> {
        use std::io::Write;
        let f = file(efi, name);
        let Some(value) = value else {
            return match std::fs::remove_file(f) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                r => r,
            };
        };
        let mut data = ATTRIBUTES.to_le_bytes().to_vec();
        data.extend(value);
        // efivarfs takes a variable in one write.
        let mut o = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(f)?;
        if o.write(&data)? != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

#[cfg(windows)]
pub mod os {
    use super::GLOBAL;
    use mdm_core::network_boot::Firmware;
    use std::io;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, SetLastError, ERROR_ENVVAR_NOT_FOUND, ERROR_INVALID_FUNCTION,
        ERROR_SUCCESS, HANDLE,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::System::WindowsProgramming::{
        GetFirmwareEnvironmentVariableW, SetFirmwareEnvironmentVariableW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn guid() -> Vec<u16> {
        wide(&format!("{{{GLOBAL}}}"))
    }

    /// Firmware variables need a privilege that LocalSystem holds but doesn't have switched on.
    fn privilege() -> io::Result<()> {
        let name = wide("SeSystemEnvironmentPrivilege");
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: plain out-parameters of the right types; the token is closed below.
        unsafe {
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let mut p = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: std::mem::zeroed(),
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let mut r = Ok(());
            if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut p.Privileges[0].Luid)
                == 0
            {
                r = Err(io::Error::last_os_error());
            } else {
                // Succeeds without granting anything where the account lacks the privilege; only
                // the last error tells.
                let ok = AdjustTokenPrivileges(
                    token,
                    0,
                    &p,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                if ok == 0 || GetLastError() != ERROR_SUCCESS {
                    r = Err(io::Error::last_os_error());
                }
            }
            CloseHandle(token);
            r
        }
    }

    pub fn firmware() -> Firmware {
        // Asking for a variable that can't exist: a BIOS answers that the call isn't supported.
        let (name, guid) = (wide(""), wide("{00000000-0000-0000-0000-000000000000}"));
        // SAFETY: both names end in NUL, and a size of 0 writes nothing.
        let e = unsafe {
            SetLastError(ERROR_SUCCESS);
            GetFirmwareEnvironmentVariableW(name.as_ptr(), guid.as_ptr(), std::ptr::null_mut(), 0);
            GetLastError()
        };
        if e == ERROR_INVALID_FUNCTION {
            Firmware::Bios
        } else {
            Firmware::Uefi
        }
    }

    pub fn get(name: &str) -> io::Result<Option<Vec<u8>>> {
        privilege()?;
        let (name, guid) = (wide(name), guid());
        let mut b = vec![0u8; 8 * 1024];
        // SAFETY: both names end in NUL, and the size is the buffer's.
        let n = unsafe {
            SetLastError(ERROR_SUCCESS);
            GetFirmwareEnvironmentVariableW(
                name.as_ptr(),
                guid.as_ptr(),
                b.as_mut_ptr().cast(),
                b.len() as u32,
            )
        };
        if n == 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(c) if c == ERROR_ENVVAR_NOT_FOUND as i32 || c == 0 => Ok(None),
                _ => Err(e),
            };
        }
        b.truncate(n as usize);
        Ok(Some(b))
    }

    pub fn set(name: &str, value: Option<&[u8]>) -> io::Result<()> {
        privilege()?;
        let (name, guid) = (wide(name), guid());
        // A size of 0 removes the variable.
        let v = value.unwrap_or_default();
        // SAFETY: both names end in NUL, and the size is the value's.
        let ok = unsafe {
            SetFirmwareEnvironmentVariableW(
                name.as_ptr(),
                guid.as_ptr(),
                v.as_ptr().cast(),
                v.len() as u32,
            )
        };
        if ok == 0 {
            let e = io::Error::last_os_error();
            // Removing what isn't there.
            if value.is_none() && e.raw_os_error() == Some(ERROR_ENVVAR_NOT_FOUND as i32) {
                return Ok(());
            }
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "network_boot_tests.rs"]
mod tests;
