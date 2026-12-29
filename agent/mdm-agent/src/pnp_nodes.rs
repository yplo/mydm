// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Every device Windows knows, connected or not, with the driver packages its record names
//! (docs/design/driver-cleanup.md). Read from the configuration manager itself: CIM lists only
//! connected devices, and PowerShell takes minutes for the properties of some hundred.
//!
//! All or nothing: a device that can't be read could be the one that uses a package, so any error
//! fails the whole read.

use chrono::{DateTime, Utc};

#[derive(Debug, Clone, PartialEq, Default)]
pub struct PnpNode {
    pub instance_id: String,
    pub present: bool,
    /// The published INF (`oem12.inf`, `usb.inf`).
    pub inf: Option<String>,
    /// Published INFs of the extension packages applied to it.
    pub extensions: Vec<String>,
    pub last_arrival: Option<DateTime<Utc>>,
    pub last_removal: Option<DateTime<Utc>>,
    pub restart_required: bool,
    /// Setup class (`Net`).
    pub class: Option<String>,
    /// What Windows calls it.
    pub name: Option<String>,
    pub driver_version: Option<String>,
}

/// The published INFs in `DEVPKEY_Device_ExtendedConfigurationIds` (`oem12.inf:<hash>:<section>,…`).
#[cfg_attr(not(windows), allow(dead_code))]
fn extension_infs(ids: &[String]) -> Vec<String> {
    let mut l: Vec<String> = ids
        .iter()
        .filter_map(|s| s.split([':', ',']).next())
        .map(|s| s.trim().to_lowercase())
        .filter(|s| s.ends_with(".inf"))
        .collect();
    l.sort();
    l.dedup();
    l
}

/// A Windows file time (100 ns since 1601) as UTC.
#[cfg_attr(not(windows), allow(dead_code))]
fn filetime(t: u64) -> Option<DateTime<Utc>> {
    let secs = i64::try_from(t / 10_000_000).ok()? - 11_644_473_600;
    (secs > 0)
        .then(|| DateTime::from_timestamp(secs, 0))
        .flatten()
}

// `CM_Get_DevNode_PropertyW` isn't there on Windows 7, whose build can't import it.
#[cfg(any(not(windows), target_vendor = "win7"))]
pub fn read() -> std::io::Result<Vec<PnpNode>> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(all(windows, not(target_vendor = "win7")))]
pub use native::read;

#[cfg(all(windows, not(target_vendor = "win7")))]
mod native {
    use super::*;
    use std::collections::HashSet;
    use std::io;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_DevNode_PropertyW, CM_Get_Device_ID_ListW, CM_Get_Device_ID_List_SizeW,
        CM_Locate_DevNodeW, CM_GETIDLIST_FILTER_NONE, CM_GETIDLIST_FILTER_PRESENT,
        CM_LOCATE_DEVNODE_PHANTOM, CR_BUFFER_SMALL, CR_NO_SUCH_VALUE, CR_SUCCESS,
    };
    use windows_sys::Win32::Foundation::DEVPROPKEY;

    const DRIVER: GUID = GUID::from_u128(0xa8b865dd_2e3d_4094_ad97_e593a70c75d6);
    const DEVICE: GUID = GUID::from_u128(0x540b947e_8b40_45bc_a8a2_6a0b894cbda2);
    const DATES: GUID = GUID::from_u128(0x83da6326_97a6_4088_9453_a1923f573b29);
    const fn key(fmtid: GUID, pid: u32) -> DEVPROPKEY {
        DEVPROPKEY { fmtid, pid }
    }
    /// Properties Windows has had since 2000.
    const BASE: GUID = GUID::from_u128(0xa45c254e_df1c_4efd_8020_67d146a850e0);
    const DESCRIPTION: DEVPROPKEY = key(BASE, 2);
    const CLASS: DEVPROPKEY = key(BASE, 9);
    const FRIENDLY_NAME: DEVPROPKEY = key(BASE, 14);
    const DRIVER_VERSION: DEVPROPKEY = key(DRIVER, 3);
    const DRIVER_INF_PATH: DEVPROPKEY = key(DRIVER, 5);
    const EXTENDED_CONFIGURATION_IDS: DEVPROPKEY = key(DEVICE, 15);
    const IS_REBOOT_REQUIRED: DEVPROPKEY = key(DEVICE, 16);
    const LAST_ARRIVAL: DEVPROPKEY = key(DATES, 102);
    const LAST_REMOVAL: DEVPROPKEY = key(DATES, 103);

    fn failed(what: &str, code: u32) -> io::Error {
        io::Error::other(format!("{what} failed ({code})"))
    }

    fn strings(buf: &[u16]) -> Vec<String> {
        buf.split(|c| *c == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect()
    }

    fn ids(flags: u32) -> io::Result<Vec<String>> {
        // Devices come and go between the two calls: a few tries.
        for _ in 0..5 {
            let mut len = 0u32;
            // SAFETY: no filter string is needed with these flags; `len` is owned here.
            let r = unsafe { CM_Get_Device_ID_List_SizeW(&mut len, std::ptr::null(), flags) };
            if r != CR_SUCCESS {
                return Err(failed("listing devices", r));
            }
            let mut buf = vec![0u16; len as usize + 1024];
            // SAFETY: the buffer is as long as the length handed over.
            let r = unsafe {
                CM_Get_Device_ID_ListW(std::ptr::null(), buf.as_mut_ptr(), buf.len() as u32, flags)
            };
            match r {
                CR_SUCCESS => return Ok(strings(&buf)),
                CR_BUFFER_SMALL => continue,
                r => return Err(failed("listing devices", r)),
            }
        }
        Err(failed("listing devices", CR_BUFFER_SMALL))
    }

    /// The raw value; `None` when the device doesn't have it.
    fn property(node: u32, key: &DEVPROPKEY) -> io::Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; 1024];
        for _ in 0..5 {
            let (mut kind, mut len) = (0u32, buf.len() as u32);
            // SAFETY: the buffer is as long as `len` says; all pointers are owned here.
            let r = unsafe {
                CM_Get_DevNode_PropertyW(node, key, &mut kind, buf.as_mut_ptr(), &mut len, 0)
            };
            match r {
                CR_SUCCESS => {
                    buf.truncate(len as usize);
                    return Ok(Some(buf));
                }
                CR_NO_SUCH_VALUE => return Ok(None),
                CR_BUFFER_SMALL => buf.resize(len as usize + 256, 0),
                r => return Err(failed("reading a device", r)),
            }
        }
        Err(failed("reading a device", CR_BUFFER_SMALL))
    }

    fn text(node: u32, key: &DEVPROPKEY) -> io::Result<Vec<String>> {
        let b = property(node, key)?.unwrap_or_default();
        let w: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        Ok(strings(&w))
    }

    fn time(node: u32, key: &DEVPROPKEY) -> io::Result<Option<DateTime<Utc>>> {
        Ok(property(node, key)?
            .and_then(|b| b.try_into().ok())
            .and_then(|b: [u8; 8]| filetime(u64::from_le_bytes(b))))
    }

    pub fn read() -> io::Result<Vec<PnpNode>> {
        let all = ids(CM_GETIDLIST_FILTER_NONE)?;
        // Read second: a device plugged in meanwhile counts as connected.
        let present: HashSet<String> = ids(CM_GETIDLIST_FILTER_PRESENT)?
            .into_iter()
            .map(|s| s.to_uppercase())
            .collect();
        all.into_iter()
            .map(|id| {
                let w: Vec<u16> = id.encode_utf16().chain(Some(0)).collect();
                let mut node = 0u32;
                // SAFETY: NUL-terminated ID, out parameter owned here.
                let r =
                    unsafe { CM_Locate_DevNodeW(&mut node, w.as_ptr(), CM_LOCATE_DEVNODE_PHANTOM) };
                if r != CR_SUCCESS {
                    return Err(failed("finding a device", r));
                }
                let one = |k| Ok::<_, io::Error>(text(node, k)?.into_iter().next());
                Ok(PnpNode {
                    class: one(&CLASS)?,
                    name: match one(&FRIENDLY_NAME)? {
                        Some(n) => Some(n),
                        None => one(&DESCRIPTION)?,
                    },
                    driver_version: one(&DRIVER_VERSION)?,
                    present: present.contains(&id.to_uppercase()),
                    inf: one(&DRIVER_INF_PATH)?,
                    extensions: extension_infs(&text(node, &EXTENDED_CONFIGURATION_IDS)?),
                    last_arrival: time(node, &LAST_ARRIVAL)?,
                    last_removal: time(node, &LAST_REMOVAL)?,
                    restart_required: property(node, &IS_REBOOT_REQUIRED)?
                        .is_some_and(|b| b.first().is_some_and(|v| *v != 0)),
                    instance_id: id,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_packages_by_their_published_name() {
        let l = extension_infs(&[
            "oem9.inf:c14ce8840d9b7d1f:ext_install:30.0.1.2:pci\\ven_8086".into(),
            "OEM12.INF:8a,b".into(),
            "oem9.inf:other".into(),
            "nonsense".into(),
        ]);
        assert_eq!(l, ["oem12.inf", "oem9.inf"]);
    }

    #[test]
    fn file_times() {
        let t = filetime(133_801_632_000_000_000).unwrap();
        assert_eq!(t.to_rfc3339(), "2025-01-01T00:00:00+00:00");
        assert!(filetime(0).is_none());
    }

    /// This PC (Windows, read-only): both connected and absent devices.
    #[test]
    #[ignore]
    fn live_machine() {
        let t = std::time::Instant::now();
        let l = read().expect("Windows 10 or later");
        eprintln!(
            "{} devices, {} absent, {} absent without a date, {} with extensions, {:?}",
            l.len(),
            l.iter().filter(|n| !n.present).count(),
            l.iter()
                .filter(|n| !n.present && n.last_removal.is_none())
                .count(),
            l.iter().filter(|n| !n.extensions.is_empty()).count(),
            t.elapsed()
        );
        assert!(l.iter().any(|n| n.present && n.inf.is_some()));
        let whole = |n: &&PnpNode| n.class.is_some() && n.driver_version.is_some();
        assert!(l.iter().filter(|n| !n.present).any(|n| whole(&n)));
        eprintln!("{:?}", l.iter().find(|n| !n.present && whole(n)));
    }
}
