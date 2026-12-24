// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows local accounts through the network management API (contract §40): listing them and
//! setting a temporary password that must be changed at the next sign-in. Called directly rather
//! than through PowerShell, so a password never reaches another process and Constrained Language
//! Mode doesn't matter. Available from Windows 7 on.

use crate::sys::{LocalUser, PasswordChange};
use std::io;
use std::ptr::{null, null_mut};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserEnum, NetUserGetInfo, NetUserSetInfo, FILTER_NORMAL_ACCOUNT,
    MAX_PREFERRED_LENGTH, UF_ACCOUNTDISABLE, UF_DONT_EXPIRE_PASSWD, UF_LOCKOUT,
    UF_PASSWD_CANT_CHANGE, USER_INFO_24, USER_INFO_3, USER_PRIV_ADMIN,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTSEnumerateSessionsW, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName,
    WTS_SESSION_INFOW,
};

const MORE_DATA: u32 = 234;
const USER_NOT_FOUND: u32 = 2221;

/// A buffer the API allocated, freed when dropped.
struct Buf(*mut u8);

impl Drop for Buf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by the network management API, freed once.
            unsafe { NetApiBufferFree(self.0 as *const _) };
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// SAFETY: `p` is null or a zero-terminated UTF-16 string that outlives the call.
unsafe fn text(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

fn err(code: u32) -> io::Error {
    match code {
        USER_NOT_FOUND => io::Error::new(io::ErrorKind::NotFound, "no such local account"),
        2245 => io::Error::other("Windows' password policy refuses the password"),
        c => io::Error::from_raw_os_error(c as i32),
    }
}

/// SAFETY: `u` came from the API at level 3.
unsafe fn user(u: &USER_INFO_3) -> LocalUser {
    let name = text(u.usri3_name);
    LocalUser {
        microsoft: microsoft(&name),
        full_name: Some(text(u.usri3_full_name)).filter(|s| !s.trim().is_empty()),
        rid: u.usri3_user_id,
        admin: u.usri3_priv == USER_PRIV_ADMIN,
        disabled: u.usri3_flags & UF_ACCOUNTDISABLE != 0,
        never_expires: u.usri3_flags & UF_DONT_EXPIRE_PASSWD != 0,
        cannot_change: u.usri3_flags & UF_PASSWD_CANT_CHANGE != 0,
        must_change: u.usri3_password_expired != 0,
        name,
    }
}

/// Whether the account is linked to a Microsoft account (Windows 8 and later know the level).
fn microsoft(name: &str) -> bool {
    let n = wide(name);
    let mut p: *mut u8 = null_mut();
    // SAFETY: zero-terminated name; the buffer is freed by `Buf`.
    unsafe {
        let r = NetUserGetInfo(null(), n.as_ptr(), 24, &mut p);
        let b = Buf(p);
        r == 0 && !b.0.is_null() && (*(b.0 as *const USER_INFO_24)).usri24_internet_identity != 0
    }
}

pub fn list() -> io::Result<Vec<LocalUser>> {
    let mut out = vec![];
    let mut resume = 0u32;
    loop {
        let (mut p, mut read, mut total) = (null_mut::<u8>(), 0u32, 0u32);
        // SAFETY: out-parameters of the right types; entries are read while `Buf` lives.
        unsafe {
            let r = NetUserEnum(
                null(),
                3,
                FILTER_NORMAL_ACCOUNT,
                &mut p,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            );
            let b = Buf(p);
            if r != 0 && r != MORE_DATA {
                return Err(err(r));
            }
            if !b.0.is_null() {
                let list = std::slice::from_raw_parts(b.0 as *const USER_INFO_3, read as usize);
                out.extend(list.iter().map(|u| user(u)));
            }
            if r == 0 {
                return Ok(out);
            }
        }
    }
}

/// Read the account, change what `c` says, write it back.
pub fn change(name: &str, c: &PasswordChange<'_>) -> io::Result<()> {
    let n = wide(name);
    let mut pw = c.password.map(wide);
    let mut p: *mut u8 = null_mut();
    // SAFETY: the level 3 buffer is ours to change until it is freed; strings outlive the call.
    let r = unsafe {
        let r = NetUserGetInfo(null(), n.as_ptr(), 3, &mut p);
        let b = Buf(p);
        if r != 0 || b.0.is_null() {
            return Err(err(r));
        }
        let u = &mut *(b.0 as *mut USER_INFO_3);
        // NULL leaves the password as it is.
        u.usri3_password = pw.as_mut().map_or(null_mut(), |w| w.as_mut_ptr());
        if let Some(never) = c.never_expires {
            if never {
                u.usri3_flags |= UF_DONT_EXPIRE_PASSWD;
            } else {
                u.usri3_flags &= !UF_DONT_EXPIRE_PASSWD;
            }
        }
        if let Some(enabled) = c.enabled {
            if enabled {
                u.usri3_flags &= !UF_ACCOUNTDISABLE;
            } else {
                u.usri3_flags |= UF_ACCOUNTDISABLE;
            }
        }
        if c.unlock {
            u.usri3_flags &= !UF_LOCKOUT;
        }
        if let Some(must) = c.must_change {
            u.usri3_password_expired = must as u32;
        }
        let mut field = 0u32;
        NetUserSetInfo(null(), n.as_ptr(), 3, b.0, &mut field)
    };
    if let Some(w) = pw.as_mut() {
        w.iter_mut().for_each(|c| *c = 0);
    }
    if r == 0 {
        Ok(())
    } else {
        Err(err(r))
    }
}

/// Whether an account of that name has a session, connected or not. Only the name is compared, so
/// a domain account of the same name counts too.
pub fn signed_in(name: &str) -> io::Result<bool> {
    let mut info: *mut WTS_SESSION_INFOW = null_mut();
    let mut count = 0u32;
    // SAFETY: out-parameters of the right types; every buffer is copied before it is freed.
    unsafe {
        if WTSEnumerateSessionsW(null_mut(), 0, 1, &mut info, &mut count) == 0 {
            return Err(io::Error::last_os_error());
        }
        let ids: Vec<u32> = std::slice::from_raw_parts(info, count as usize)
            .iter()
            .map(|s| s.SessionId)
            .collect();
        WTSFreeMemory(info as *mut _);
        for id in ids {
            let mut p: *mut u16 = null_mut();
            let mut bytes = 0u32;
            if WTSQuerySessionInformationW(null_mut(), id, WTSUserName, &mut p, &mut bytes) == 0 {
                // The session ended since it was listed.
                continue;
            }
            let user = text(p);
            WTSFreeMemory(p as *mut _);
            if user.to_lowercase() == name.to_lowercase() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    #[test]
    fn nobody_is_signed_in_with_a_name_that_does_not_exist() {
        assert!(!super::signed_in("mydm-no-such-user").unwrap());
    }
    /// Reads this PC's real accounts and changes nothing: the built-in Administrator and Guest
    /// always exist.
    #[test]
    fn lists_the_built_in_accounts() {
        let all = super::list().unwrap();
        assert!(all.iter().any(|u| u.rid == 500 && u.admin));
        assert!(all.iter().any(|u| u.rid == 501));
    }
}
