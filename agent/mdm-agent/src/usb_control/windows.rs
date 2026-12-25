// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows USB control: the native device list (Configuration Manager calls that Windows 7
//! already has, so the Windows 7 build keeps its imports) and the watcher, which looks every
//! two seconds. The policy work is in `winbus.rs`.

use super::winbus::{
    class_of_compatible_ids, ids_of_instance, serial_of_instance, Enumerator, WinDevice, WindowsBus,
};
use super::Runtime;
use crate::sys::OsSys;
use mdm_core::usb_control::{Interface, UsbDevice};
use std::sync::Arc;
use std::time::Duration;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Child, CM_Get_DevNode_Registry_PropertyW, CM_Get_DevNode_Status, CM_Get_Device_IDW,
    CM_Get_Device_ID_ListW, CM_Get_Device_ID_List_SizeW, CM_Get_Sibling, CM_Locate_DevNodeW,
    CM_DRP_COMPATIBLEIDS, CM_DRP_DEVICEDESC, CM_DRP_MFG, CM_GETIDLIST_FILTER_ENUMERATOR,
    CM_GETIDLIST_FILTER_PRESENT, CM_LOCATE_DEVNODE_NORMAL, CM_PROB_FAILED_INSTALL, CR_SUCCESS,
    DN_HAS_PROBLEM,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSUserName,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn multi_sz(buf: &[u16]) -> Vec<String> {
    buf.split(|c| *c == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// Present devices of an enumerator (`USB`, `USBSTOR`).
fn ids(enumerator: &str) -> Vec<String> {
    let filter = wide(enumerator);
    let flags = CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT;
    let mut len = 0u32;
    // SAFETY: the filter is NUL-terminated and the buffer is as long as Windows said.
    unsafe {
        if CM_Get_Device_ID_List_SizeW(&mut len, filter.as_ptr(), flags) != CR_SUCCESS || len == 0 {
            return vec![];
        }
        let mut buf = vec![0u16; len as usize];
        if CM_Get_Device_ID_ListW(filter.as_ptr(), buf.as_mut_ptr(), len, flags) != CR_SUCCESS {
            return vec![];
        }
        multi_sz(&buf)
    }
}

fn devnode(instance: &str) -> Option<u32> {
    let id = wide(instance);
    let mut dn = 0u32;
    // SAFETY: NUL-terminated ID, out parameter owned here.
    (unsafe { CM_Locate_DevNodeW(&mut dn, id.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) } == CR_SUCCESS)
        .then_some(dn)
}

fn property(dn: u32, prop: u32) -> Vec<String> {
    let mut len = 0u32;
    let mut kind = 0u32;
    // SAFETY: the first call asks for the size; the second fills a buffer of that size.
    unsafe {
        CM_Get_DevNode_Registry_PropertyW(dn, prop, &mut kind, std::ptr::null_mut(), &mut len, 0);
        if len == 0 {
            return vec![];
        }
        let mut buf = vec![0u16; (len as usize).div_ceil(2) + 1];
        let mut bytes = (buf.len() * 2) as u32;
        if CM_Get_DevNode_Registry_PropertyW(
            dn,
            prop,
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut bytes,
            0,
        ) != CR_SUCCESS
        {
            return vec![];
        }
        multi_sz(&buf)
    }
}

fn instance_of(dn: u32) -> Option<String> {
    let mut buf = vec![0u16; 512];
    // SAFETY: buffer and its length.
    (unsafe { CM_Get_Device_IDW(dn, buf.as_mut_ptr(), buf.len() as u32, 0) } == CR_SUCCESS)
        .then(|| multi_sz(&buf).into_iter().next())
        .flatten()
}

/// Whether Windows refused to install the device (problem code 28).
fn refused(dn: u32) -> bool {
    let (mut status, mut problem) = (0u32, 0u32);
    // SAFETY: out parameters owned here.
    (unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, dn, 0) } == CR_SUCCESS)
        && status & DN_HAS_PROBLEM != 0
        && problem == CM_PROB_FAILED_INSTALL
}

/// Instance IDs of a devnode's children.
fn children(dn: u32) -> Vec<(u32, String)> {
    let mut out = vec![];
    let mut child = 0u32;
    // SAFETY: out parameters owned here.
    if unsafe { CM_Get_Child(&mut child, dn, 0) } != CR_SUCCESS {
        return out;
    }
    loop {
        if let Some(id) = instance_of(child) {
            out.push((child, id));
        }
        let mut next = 0u32;
        if unsafe { CM_Get_Sibling(&mut next, child, 0) } != CR_SUCCESS {
            break;
        }
        child = next;
    }
    out
}

/// The first `USBSTOR\` device below a devnode (two levels: device, interface, disk).
fn disk_below(dn: u32) -> Option<String> {
    for (c, id) in children(dn) {
        if id.to_ascii_uppercase().starts_with(r"USBSTOR\") {
            return Some(id);
        }
        for (_, id) in children(c) {
            if id.to_ascii_uppercase().starts_with(r"USBSTOR\") {
                return Some(id);
            }
        }
    }
    None
}

pub struct Native;

impl Enumerator for Native {
    fn devices(&self) -> Vec<WinDevice> {
        let mut out = vec![];
        for id in ids("USB") {
            let up = id.to_ascii_uppercase();
            if up.starts_with(r"USB\ROOT_HUB") {
                continue;
            }
            let Some((vid, pid, mi)) = ids_of_instance(&id) else {
                continue;
            };
            if mi.is_some() {
                // An interface: listed with its device.
                continue;
            }
            let Some(dn) = devnode(&id) else { continue };
            let compat = property(dn, CM_DRP_COMPATIBLEIDS);
            let mut device = UsbDevice {
                vendor_id: vid,
                product_id: pid,
                product: property(dn, CM_DRP_DEVICEDESC).into_iter().next(),
                manufacturer: property(dn, CM_DRP_MFG)
                    .into_iter()
                    .next()
                    .filter(|m| !m.starts_with('(')),
                serial: serial_of_instance(&id),
                port: None,
                ..Default::default()
            };
            let mut kids = vec![];
            let mut refused_ids = vec![];
            if refused(dn) {
                refused_ids.push(id.clone());
            }
            if compat
                .iter()
                .any(|c| c.eq_ignore_ascii_case(r"USB\COMPOSITE"))
            {
                for (cdn, cid) in children(dn) {
                    let Some((_, _, Some(n))) = ids_of_instance(&cid) else {
                        continue;
                    };
                    let (class, subclass, protocol) =
                        class_of_compatible_ids(&property(cdn, CM_DRP_COMPATIBLEIDS))
                            .unwrap_or((0xFF, 0, 0));
                    device.interfaces.push(Interface {
                        number: n,
                        class,
                        subclass,
                        protocol,
                        authorized: None,
                    });
                    if refused(cdn) {
                        refused_ids.push(cid.clone());
                    }
                    kids.push((n, cid));
                }
            } else if let Some((class, subclass, protocol)) = class_of_compatible_ids(&compat) {
                device.class = class;
                device.interfaces.push(Interface {
                    number: 0,
                    class,
                    subclass,
                    protocol,
                    authorized: None,
                });
            }
            out.push(WinDevice {
                key: id,
                device,
                children: kids,
                disk: disk_below(dn),
                refused: refused_ids,
            });
        }
        out
    }

    fn active_user(&self) -> Option<(String, String)> {
        // SAFETY: WTS calls with buffers Windows allocates and this function frees.
        unsafe {
            let session = WTSGetActiveConsoleSessionId();
            if session == u32::MAX {
                return None;
            }
            let mut buf: *mut u16 = std::ptr::null_mut();
            let mut len = 0u32;
            if WTSQuerySessionInformationW(
                std::ptr::null_mut(),
                session,
                WTSUserName,
                &mut buf,
                &mut len,
            ) == 0
                || buf.is_null()
            {
                return None;
            }
            let s = std::slice::from_raw_parts(buf, (len as usize) / 2);
            let name = String::from_utf16_lossy(s)
                .trim_end_matches('\0')
                .to_string();
            WTSFreeMemory(buf.cast());
            (!name.is_empty()).then(|| (format!("session:{session}"), name))
        }
    }
}

impl WindowsBus {
    pub fn new() -> Self {
        WindowsBus::with(Arc::new(Native))
    }
}

impl Default for WindowsBus {
    fn default() -> Self {
        Self::new()
    }
}

/// Start the watcher thread (once per process): a look every two seconds; only a change in the
/// list of instance IDs leads to decisions.
pub fn watch(rt: Arc<Runtime>) {
    let _ = std::thread::Builder::new()
        .name("usb-control".into())
        .spawn(move || {
            let sys = OsSys::new();
            let mut last: Vec<String> = vec![];
            let mut ticks = 0u32;
            loop {
                std::thread::sleep(Duration::from_secs(2));
                ticks += 1;
                let mut now_ids = ids("USB");
                now_ids.extend(ids("USBSTOR"));
                now_ids.sort();
                if now_ids != last || ticks >= 15 {
                    last = now_ids;
                    ticks = 0;
                    rt.rescan(&sys, chrono::Utc::now());
                    rt.flush();
                }
            }
        });
}
