// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows services through the Service Control Manager (contract §26; PLAN.md, Windows service
//! hardening). Plain Win32 calls (advapi32), so it works the same from Windows 7 SP1 to 11 and
//! never depends on PowerShell or WMI. Only [`crate::sys::OsSys`] calls this; plugins go through
//! [`crate::sys::Sys`].

use crate::sys::{SvcChange, SvcInfo};
use mdm_core::services::Recovery;
use std::io;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_SERVICE_ALREADY_RUNNING,
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows_sys::Win32::System::Services::*;

const READ_CONTROL: u32 = 0x20000;
const WRITE_DAC: u32 = 0x40000;
const SERVICE_SID_TYPE_RESTRICTED: u32 = 3;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn from_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// An SCM handle closed on drop.
struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn last() -> io::Error {
    io::Error::last_os_error()
}

fn manager(access: u32) -> io::Result<Handle> {
    let h = unsafe { OpenSCManagerW(null(), null(), access) };
    if h.is_null() {
        return Err(last());
    }
    Ok(Handle(h))
}

/// `Ok(None)` when the service doesn't exist.
fn open(scm: &Handle, name: &str, access: u32) -> io::Result<Option<Handle>> {
    let w = wide(name);
    let h = unsafe { OpenServiceW(scm.0, w.as_ptr(), access) };
    if h.is_null() {
        let e = last();
        if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            return Ok(None);
        }
        return Err(e);
    }
    Ok(Some(Handle(h)))
}

/// Call a Win32 query that fills a buffer and says how big it must be.
/// The buffer is made of `u64`s so the structures inside (which hold pointers) are aligned.
fn sized(mut f: impl FnMut(*mut u8, u32, *mut u32) -> i32) -> io::Result<Vec<u64>> {
    let mut need = 0u32;
    let mut buf: Vec<u64> = vec![0; 64];
    for _ in 0..4 {
        if f(
            buf.as_mut_ptr() as *mut u8,
            (buf.len() * 8) as u32,
            &mut need,
        ) != 0
        {
            return Ok(buf);
        }
        let e = last();
        let code = e.raw_os_error().unwrap_or_default() as u32;
        if code != ERROR_INSUFFICIENT_BUFFER && code != ERROR_MORE_DATA {
            return Err(e);
        }
        buf = vec![0; (need as usize / 8 + 1).max(buf.len() * 2)];
    }
    Err(io::Error::other("buffer kept growing"))
}

fn kind(t: u32) -> &'static str {
    if t & SERVICE_KERNEL_DRIVER != 0 {
        "driver"
    } else if t & SERVICE_FILE_SYSTEM_DRIVER != 0 {
        "file_system"
    } else if t & SERVICE_WIN32_OWN_PROCESS != 0 {
        "own_process"
    } else if t & SERVICE_WIN32_SHARE_PROCESS != 0 {
        "share_process"
    } else {
        "unknown"
    }
}

fn startup(start: u32, delayed: bool) -> &'static str {
    match start {
        SERVICE_BOOT_START => "boot",
        SERVICE_SYSTEM_START => "system",
        SERVICE_AUTO_START if delayed => "automatic_delayed",
        SERVICE_AUTO_START => "automatic",
        SERVICE_DEMAND_START => "manual",
        SERVICE_DISABLED => "disabled",
        _ => "unknown",
    }
}

fn state(s: u32) -> &'static str {
    match s {
        SERVICE_RUNNING => "running",
        SERVICE_STOPPED => "stopped",
        SERVICE_START_PENDING => "start_pending",
        SERVICE_STOP_PENDING => "stop_pending",
        SERVICE_PAUSED | SERVICE_PAUSE_PENDING | SERVICE_CONTINUE_PENDING => "paused",
        _ => "unknown",
    }
}

fn config2(h: &Handle, level: u32) -> io::Result<Vec<u64>> {
    sized(|b, n, need| unsafe { QueryServiceConfig2W(h.0, level, b, n, need) })
}

fn delayed(h: &Handle) -> bool {
    config2(h, SERVICE_CONFIG_DELAYED_AUTO_START_INFO)
        .map(|b| unsafe {
            (*(b.as_ptr() as *const SERVICE_DELAYED_AUTO_START_INFO)).fDelayedAutostart != 0
        })
        .unwrap_or(false)
}

fn sid_type(h: &Handle) -> Option<String> {
    let b = config2(h, SERVICE_CONFIG_SERVICE_SID_INFO).ok()?;
    let t = unsafe { (*(b.as_ptr() as *const SERVICE_SID_INFO)).dwServiceSidType };
    Some(
        match t {
            SERVICE_SID_TYPE_NONE => "none",
            SERVICE_SID_TYPE_UNRESTRICTED => "unrestricted",
            SERVICE_SID_TYPE_RESTRICTED => "restricted",
            _ => "unknown",
        }
        .into(),
    )
}

fn action_name(t: i32) -> String {
    match t {
        SC_ACTION_NONE => "none",
        SC_ACTION_RESTART => "restart",
        SC_ACTION_REBOOT => "reboot",
        _ => "other",
    }
    .into()
}

fn recovery(h: &Handle) -> Option<Recovery> {
    let b = config2(h, SERVICE_CONFIG_FAILURE_ACTIONS).ok()?;
    let fa = unsafe { &*(b.as_ptr() as *const SERVICE_FAILURE_ACTIONSW) };
    let actions: Vec<SC_ACTION> = if fa.lpsaActions.is_null() {
        vec![]
    } else {
        unsafe { std::slice::from_raw_parts(fa.lpsaActions, fa.cActions as usize).to_vec() }
    };
    let at = |i: usize| actions.get(i).or(actions.last());
    let flag = config2(h, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG)
        .map(|b| unsafe {
            (*(b.as_ptr() as *const SERVICE_FAILURE_ACTIONS_FLAG)).fFailureActionsOnNonCrashFailures
                != 0
        })
        .unwrap_or(false);
    Some(Recovery {
        first: at(0)
            .map(|a| action_name(a.Type))
            .unwrap_or_else(|| "none".into()),
        second: at(1)
            .map(|a| action_name(a.Type))
            .unwrap_or_else(|| "none".into()),
        subsequent: at(2)
            .map(|a| action_name(a.Type))
            .unwrap_or_else(|| "none".into()),
        reset_days: if fa.dwResetPeriod == u32::MAX {
            0
        } else {
            fa.dwResetPeriod / 86_400
        },
        restart_delay_secs: actions
            .iter()
            .find(|a| a.Type == SC_ACTION_RESTART)
            .map(|a| a.Delay / 1000)
            .unwrap_or(60),
        on_non_crash_exit: flag,
    })
}

fn dacl(h: &Handle) -> Option<String> {
    let sd = sized(|b, n, need| unsafe {
        QueryServiceObjectSecurity(
            h.0,
            DACL_SECURITY_INFORMATION,
            b as PSECURITY_DESCRIPTOR,
            n,
            need,
        )
    })
    .ok()?;
    let mut out: *mut u16 = null_mut();
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd.as_ptr() as PSECURITY_DESCRIPTOR,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut out,
            null_mut(),
        )
    };
    if ok == 0 || out.is_null() {
        return None;
    }
    let s = unsafe { from_wide(out) };
    unsafe {
        LocalFree(out as _);
    }
    Some(s)
}

fn running_dependents(h: &Handle) -> Vec<String> {
    let mut count = 0u32;
    let Ok(b) = sized(|b, n, need| unsafe {
        EnumDependentServicesW(
            h.0,
            SERVICE_ACTIVE,
            b as *mut ENUM_SERVICE_STATUSW,
            n,
            need,
            &mut count,
        )
    }) else {
        return vec![];
    };
    let items = unsafe {
        std::slice::from_raw_parts(b.as_ptr() as *const ENUM_SERVICE_STATUSW, count as usize)
    };
    items
        .iter()
        .map(|i| unsafe { from_wide(i.lpServiceName) })
        .collect()
}

fn status(h: &Handle) -> io::Result<SERVICE_STATUS_PROCESS> {
    let b = sized(|b, n, need| unsafe {
        QueryServiceStatusEx(h.0, SC_STATUS_PROCESS_INFO, b, n, need)
    })?;
    Ok(unsafe { *(b.as_ptr() as *const SERVICE_STATUS_PROCESS) })
}

/// What `QueryServiceConfigW` says, as an [`SvcInfo`] without the extras.
fn basic(name: &str, h: &Handle) -> io::Result<SvcInfo> {
    let b = sized(|b, n, need| unsafe {
        QueryServiceConfigW(h.0, b as *mut QUERY_SERVICE_CONFIGW, n, need)
    })?;
    let c = unsafe { &*(b.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
    let st = status(h).map(|s| s.dwCurrentState).unwrap_or(0);
    let account = unsafe { from_wide(c.lpServiceStartName) };
    let path = unsafe { from_wide(c.lpBinaryPathName) };
    Ok(SvcInfo {
        name: name.to_string(),
        display_name: unsafe { from_wide(c.lpDisplayName) },
        kind: kind(c.dwServiceType).into(),
        startup: startup(
            c.dwStartType,
            c.dwStartType == SERVICE_AUTO_START && delayed(h),
        )
        .into(),
        state: state(st).into(),
        account: (!account.is_empty()).then_some(account),
        binary_path: (!path.is_empty()).then_some(path),
        sid_type: sid_type(h),
        ..Default::default()
    })
}

pub fn query(name: &str) -> io::Result<Option<SvcInfo>> {
    let scm = manager(SC_MANAGER_CONNECT)?;
    let Some(h) = open(
        &scm,
        name,
        SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_ENUMERATE_DEPENDENTS | READ_CONTROL,
    )?
    else {
        return Ok(None);
    };
    let mut info = basic(name, &h)?;
    info.recovery = recovery(&h);
    info.dacl = dacl(&h);
    info.running_dependents = running_dependents(&h);
    Ok(Some(info))
}

pub fn list() -> io::Result<Vec<SvcInfo>> {
    let scm = manager(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)?;
    let mut count = 0u32;
    let mut resume = 0u32;
    let b = sized(|b, n, need| unsafe {
        resume = 0;
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32 | SERVICE_DRIVER,
            SERVICE_STATE_ALL,
            b,
            n,
            need,
            &mut count,
            &mut resume,
            null(),
        )
    })?;
    let items = unsafe {
        std::slice::from_raw_parts(
            b.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
            count as usize,
        )
    };
    let mut out = vec![];
    for i in items {
        let name = unsafe { from_wide(i.lpServiceName) };
        match open(&scm, &name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS) {
            Ok(Some(h)) => match basic(&name, &h) {
                Ok(s) => out.push(s),
                Err(_) => out.push(SvcInfo {
                    name: name.clone(),
                    display_name: unsafe { from_wide(i.lpDisplayName) },
                    kind: kind(i.ServiceStatusProcess.dwServiceType).into(),
                    startup: "unknown".into(),
                    state: state(i.ServiceStatusProcess.dwCurrentState).into(),
                    ..Default::default()
                }),
            },
            _ => continue,
        }
    }
    Ok(out)
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(last())
    } else {
        Ok(())
    }
}

fn action(name: &str, delay_ms: u32) -> SC_ACTION {
    SC_ACTION {
        Type: match name {
            "restart" => SC_ACTION_RESTART,
            "reboot" => SC_ACTION_REBOOT,
            _ => SC_ACTION_NONE,
        },
        Delay: if name == "none" { 0 } else { delay_ms },
    }
}

/// Wait up to 30 s for a service to reach `want`.
fn wait_for(h: &Handle, want: u32) -> io::Result<()> {
    for _ in 0..60 {
        if status(h)?.dwCurrentState == want {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "the service did not change state within 30 seconds",
    ))
}

fn stop_one(scm: &Handle, name: &str) -> io::Result<()> {
    let Some(h) = open(scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS)? else {
        return Ok(());
    };
    let mut ss: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    if unsafe { ControlService(h.0, SERVICE_CONTROL_STOP, &mut ss) } == 0 {
        let e = last();
        if e.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
            return Err(e);
        }
    }
    wait_for(&h, SERVICE_STOPPED)
}

pub fn change(name: &str, change: &SvcChange) -> io::Result<()> {
    let scm = manager(SC_MANAGER_CONNECT)?;
    let access = match change {
        SvcChange::Startup(_) | SvcChange::SidType(_) | SvcChange::Recovery(_) => {
            SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG | SERVICE_START
        }
        SvcChange::Dacl(_) => WRITE_DAC | READ_CONTROL,
        SvcChange::Start => SERVICE_START | SERVICE_QUERY_STATUS,
        SvcChange::Stop { .. } => {
            SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_ENUMERATE_DEPENDENTS
        }
    };
    let h = open(&scm, name, access)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such service"))?;
    match change {
        SvcChange::Startup(v) => {
            let (start, delayed) = match v.as_str() {
                "disabled" => (SERVICE_DISABLED, false),
                "manual" => (SERVICE_DEMAND_START, false),
                "automatic" => (SERVICE_AUTO_START, false),
                "automatic_delayed" => (SERVICE_AUTO_START, true),
                // Only to put back what a driver had before (contract §26.1: policies never ask).
                "boot" => (SERVICE_BOOT_START, false),
                "system" => (SERVICE_SYSTEM_START, false),
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("start type {other}"),
                    ))
                }
            };
            check(unsafe {
                ChangeServiceConfigW(
                    h.0,
                    SERVICE_NO_CHANGE,
                    start,
                    SERVICE_NO_CHANGE,
                    null(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                    null(),
                )
            })?;
            if start == SERVICE_AUTO_START {
                let info = SERVICE_DELAYED_AUTO_START_INFO {
                    fDelayedAutostart: delayed as i32,
                };
                check(unsafe {
                    ChangeServiceConfig2W(
                        h.0,
                        SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                        &info as *const _ as _,
                    )
                })?;
            }
            Ok(())
        }
        SvcChange::SidType(v) => {
            let t = match v.as_str() {
                "none" => SERVICE_SID_TYPE_NONE,
                "unrestricted" => SERVICE_SID_TYPE_UNRESTRICTED,
                "restricted" => SERVICE_SID_TYPE_RESTRICTED,
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("SID type {other}"),
                    ))
                }
            };
            let info = SERVICE_SID_INFO {
                dwServiceSidType: t,
            };
            check(unsafe {
                ChangeServiceConfig2W(h.0, SERVICE_CONFIG_SERVICE_SID_INFO, &info as *const _ as _)
            })
        }
        SvcChange::Recovery(r) => {
            let delay = r.restart_delay_secs.saturating_mul(1000);
            let mut actions = [
                action(&r.first, delay),
                action(&r.second, delay),
                action(&r.subsequent, delay),
            ];
            // "Reboot" needs SE_SHUTDOWN_NAME in the caller's token; the agent runs as SYSTEM.
            let info = SERVICE_FAILURE_ACTIONSW {
                dwResetPeriod: r.reset_days.saturating_mul(86_400),
                lpRebootMsg: null_mut(),
                lpCommand: null_mut(),
                cActions: actions.len() as u32,
                lpsaActions: actions.as_mut_ptr(),
            };
            check(unsafe {
                ChangeServiceConfig2W(h.0, SERVICE_CONFIG_FAILURE_ACTIONS, &info as *const _ as _)
            })?;
            let flag = SERVICE_FAILURE_ACTIONS_FLAG {
                fFailureActionsOnNonCrashFailures: r.on_non_crash_exit as i32,
            };
            check(unsafe {
                ChangeServiceConfig2W(
                    h.0,
                    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                    &flag as *const _ as _,
                )
            })
        }
        SvcChange::Dacl(sddl) => {
            let w = wide(sddl);
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            check(unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                )
            })?;
            let r = check(unsafe { SetServiceObjectSecurity(h.0, DACL_SECURITY_INFORMATION, sd) });
            unsafe {
                LocalFree(sd as _);
            }
            r
        }
        SvcChange::Start => {
            if unsafe { StartServiceW(h.0, 0, null()) } == 0 {
                let e = last();
                if e.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
                    return Err(e);
                }
            }
            wait_for(&h, SERVICE_RUNNING)
        }
        SvcChange::Stop { dependents } => {
            let deps = running_dependents(&h);
            if !deps.is_empty() {
                if !dependents {
                    return Err(io::Error::other(format!(
                        "dependent services are running: {}",
                        deps.join(", ")
                    )));
                }
                for d in &deps {
                    stop_one(&scm, d)?;
                }
            }
            stop_one(&scm, name)
        }
    }
}
