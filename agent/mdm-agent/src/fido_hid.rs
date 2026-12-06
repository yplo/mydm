// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The security keys plugged into this machine, opened as FIDO HID devices (usage page 0xF1D0)
//! for `mdm_core::fido` (contract §35.9): `/dev/hidraw*` on Linux, HID device paths on Windows
//! (the agent runs as SYSTEM, which Windows lets open FIDO devices). FreeBSD has none yet: no
//! keys are found there, so security keys can't be added.

use mdm_core::fido::hid::HidDevice;

type Source = Box<dyn Fn() -> Vec<Box<dyn HidDevice>> + Send + Sync>;

/// Where tests put software keys (`mdm_core::fido::soft`) instead of the machine's devices. Only
/// code in this process can set it; nothing in the agent does.
static TEST_DEVICES: std::sync::Mutex<Option<Source>> = std::sync::Mutex::new(None);

#[doc(hidden)]
pub fn set_test_devices(f: Option<Source>) {
    *TEST_DEVICES.lock().unwrap_or_else(|p| p.into_inner()) = f;
}

/// Every FIDO device plugged in now.
pub fn devices() -> Vec<Box<dyn HidDevice>> {
    if let Some(f) = TEST_DEVICES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
    {
        return f();
    }
    imp::devices()
}

/// Whether a HID report descriptor declares the FIDO usage page (Usage Page 0xF1D0, long form).
pub fn is_fido_descriptor(d: &[u8]) -> bool {
    d.windows(3).any(|w| w == [0x06, 0xd0, 0xf1])
}

#[cfg(target_os = "linux")]
mod imp {
    use super::is_fido_descriptor;
    use mdm_core::fido::hid::{HidDevice, REPORT};
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    extern "C" {
        fn poll(fds: *mut PollFd, nfds: std::os::raw::c_ulong, timeout: i32) -> i32;
    }

    struct Hidraw {
        path: String,
        f: File,
    }

    impl HidDevice for Hidraw {
        fn write(&mut self, report: &[u8; REPORT]) -> std::io::Result<()> {
            // Report number 0 first: FIDO devices have no numbered reports.
            let mut b = [0u8; REPORT + 1];
            b[1..].copy_from_slice(report);
            self.f.write_all(&b)
        }

        fn read(&mut self, timeout: Duration) -> std::io::Result<Option<[u8; REPORT]>> {
            let mut p = PollFd {
                fd: self.f.as_raw_fd(),
                events: 1, // POLLIN
                revents: 0,
            };
            let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
            // SAFETY: one valid pollfd for the duration of the call.
            let n = unsafe { poll(&mut p, 1, ms) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    return Ok(None);
                }
                return Err(e);
            }
            if n == 0 {
                return Ok(None);
            }
            let mut b = [0u8; REPORT];
            let got = self.f.read(&mut b)?;
            if got < REPORT {
                return Err(std::io::Error::other("short HID report"));
            }
            Ok(Some(b))
        }

        fn name(&self) -> String {
            self.path.clone()
        }
    }

    pub fn devices() -> Vec<Box<dyn HidDevice>> {
        let mut out: Vec<Box<dyn HidDevice>> = Vec::new();
        let Ok(dir) = std::fs::read_dir("/sys/class/hidraw") else {
            return out;
        };
        let mut names: Vec<String> = dir
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for n in names {
            let d = std::fs::read(format!("/sys/class/hidraw/{n}/device/report_descriptor"))
                .unwrap_or_default();
            if !is_fido_descriptor(&d) {
                continue;
            }
            let path = format!("/dev/{n}");
            match File::options().read(true).write(true).open(&path) {
                Ok(f) => out.push(Box::new(Hidraw { path, f })),
                Err(e) => tracing::debug!(%path, error = %e, "can't open security key"),
            }
        }
        out
    }
}

#[cfg(windows)]
mod imp {
    use mdm_core::fido::hid::{HidDevice, REPORT};
    use std::time::Duration;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
        SetupDiGetDeviceInterfaceDetailW, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT,
        SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W,
    };
    use windows_sys::Win32::Devices::HumanInterfaceDevice::{
        HidD_FreePreparsedData, HidD_GetHidGuid, HidD_GetPreparsedData, HidP_GetCaps, HIDP_CAPS,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_IO_PENDING, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FIDO_USAGE_PAGE: u16 = 0xf1d0;

    struct WinHid {
        path: String,
        h: HANDLE,
        event: HANDLE,
    }

    // SAFETY: the handles are only used by the one thread that holds the device at a time.
    unsafe impl Send for WinHid {}

    impl Drop for WinHid {
        fn drop(&mut self) {
            // SAFETY: both handles were opened by us and are closed once.
            unsafe {
                CloseHandle(self.event);
                CloseHandle(self.h);
            }
        }
    }

    impl WinHid {
        /// One overlapped transfer of a 65-byte report (report ID 0 first): `Ok(None)` when it
        /// didn't finish within `timeout` (then cancelled).
        fn transfer(
            &mut self,
            buf: &mut [u8; REPORT + 1],
            write: bool,
            timeout: Duration,
        ) -> std::io::Result<Option<u32>> {
            // SAFETY: `ov` and `buf` outlive the transfer: on every path we either see it
            // complete or cancel it and wait for the cancellation before returning.
            unsafe {
                let mut ov: OVERLAPPED = std::mem::zeroed();
                ov.hEvent = self.event;
                let mut n = 0u32;
                let ok = if write {
                    WriteFile(self.h, buf.as_ptr(), buf.len() as u32, &mut n, &mut ov)
                } else {
                    ReadFile(self.h, buf.as_mut_ptr(), buf.len() as u32, &mut n, &mut ov)
                };
                if ok == 0 && GetLastError() != ERROR_IO_PENDING {
                    return Err(std::io::Error::last_os_error());
                }
                let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
                let waited = WaitForSingleObject(self.event, ms);
                if waited != WAIT_OBJECT_0 {
                    CancelIoEx(self.h, &ov);
                }
                if GetOverlappedResult(self.h, &ov, &mut n, 1) == 0 {
                    if waited != WAIT_OBJECT_0 {
                        return Ok(None);
                    }
                    return Err(std::io::Error::last_os_error());
                }
                Ok(Some(n))
            }
        }
    }

    impl HidDevice for WinHid {
        fn write(&mut self, report: &[u8; REPORT]) -> std::io::Result<()> {
            let mut b = [0u8; REPORT + 1];
            b[1..].copy_from_slice(report);
            match self.transfer(&mut b, true, Duration::from_secs(5))? {
                Some(_) => Ok(()),
                None => Err(std::io::Error::other(
                    "writing to the security key timed out",
                )),
            }
        }

        fn read(&mut self, timeout: Duration) -> std::io::Result<Option<[u8; REPORT]>> {
            let mut b = [0u8; REPORT + 1];
            match self.transfer(&mut b, false, timeout)? {
                Some(n) if n as usize == REPORT + 1 => {
                    let mut r = [0u8; REPORT];
                    r.copy_from_slice(&b[1..]);
                    Ok(Some(r))
                }
                Some(_) => Err(std::io::Error::other("short HID report")),
                None => Ok(None),
            }
        }

        fn name(&self) -> String {
            self.path.clone()
        }
    }

    fn wide(s: &[u16]) -> Vec<u16> {
        let mut v: Vec<u16> = s.iter().copied().take_while(|c| *c != 0).collect();
        v.push(0);
        v
    }

    /// Open `path` and keep it when it is a FIDO device with 64-byte reports.
    fn open(path: &[u16]) -> Option<WinHid> {
        // SAFETY: plain Win32 calls on a NUL-terminated path; handles closed on every path.
        unsafe {
            let h = CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut pd = 0isize;
            let mut caps: HIDP_CAPS = std::mem::zeroed();
            let fido = HidD_GetPreparsedData(h, &mut pd)
                && {
                    let ok = HidP_GetCaps(pd, &mut caps) >= 0;
                    HidD_FreePreparsedData(pd);
                    ok
                }
                && caps.UsagePage == FIDO_USAGE_PAGE
                && caps.Usage == 1
                && caps.InputReportByteLength as usize == REPORT + 1
                && caps.OutputReportByteLength as usize == REPORT + 1;
            if !fido {
                CloseHandle(h);
                return None;
            }
            let event = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
            if event.is_null() {
                CloseHandle(h);
                return None;
            }
            Some(WinHid {
                path: String::from_utf16_lossy(&path[..path.len() - 1]),
                h,
                event,
            })
        }
    }

    pub fn devices() -> Vec<Box<dyn HidDevice>> {
        let mut out: Vec<Box<dyn HidDevice>> = Vec::new();
        // SAFETY: SetupDi enumeration with buffers sized as Windows asks; the list is freed.
        unsafe {
            let mut guid: GUID = std::mem::zeroed();
            HidD_GetHidGuid(&mut guid);
            let set = SetupDiGetClassDevsW(
                &guid,
                std::ptr::null(),
                std::ptr::null_mut(),
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            );
            if set == -1 {
                return out;
            }
            let mut i = 0;
            loop {
                let mut d: SP_DEVICE_INTERFACE_DATA = std::mem::zeroed();
                d.cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
                if SetupDiEnumDeviceInterfaces(set, std::ptr::null(), &guid, i, &mut d) == 0 {
                    break;
                }
                i += 1;
                let mut need = 0u32;
                SetupDiGetDeviceInterfaceDetailW(
                    set,
                    &d,
                    std::ptr::null_mut(),
                    0,
                    &mut need,
                    std::ptr::null_mut(),
                );
                if need < 8 {
                    continue;
                }
                // u64s, so the buffer is aligned for the detail struct.
                let mut buf = vec![0u64; (need as usize).div_ceil(8)];
                let detail = buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
                (*detail).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
                if SetupDiGetDeviceInterfaceDetailW(
                    set,
                    &d,
                    detail,
                    need,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ) == 0
                {
                    continue;
                }
                let start = std::ptr::addr_of!((*detail).DevicePath) as *const u16;
                let max = (need as usize - 4) / 2;
                let path = wide(std::slice::from_raw_parts(start, max));
                if let Some(dev) = open(&path) {
                    out.push(Box::new(dev));
                }
            }
            SetupDiDestroyDeviceInfoList(set);
        }
        out
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    use mdm_core::fido::hid::HidDevice;

    pub fn devices() -> Vec<Box<dyn HidDevice>> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn fido_descriptor() {
        // The start of a YubiKey's FIDO interface descriptor.
        assert!(super::is_fido_descriptor(&[
            0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01
        ]));
        // A keyboard.
        assert!(!super::is_fido_descriptor(&[
            0x05, 0x01, 0x09, 0x06, 0xa1, 0x01
        ]));
    }
}
